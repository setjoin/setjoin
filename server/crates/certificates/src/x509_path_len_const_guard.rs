//! RFC 5280 §§4.2.1.9 and 6.1.4 for a complete leaf-first DER path.
//! As in ca_chain_depth_guard, require byte-identical chained Names and apply
//! issuer constraints to the independently authorized anchor certificate too.
//! Only non-self-issued intermediates consume the RFC path length budget.
//! The verifier still owns signatures, trust, purpose, other extensions and
//! revocation checks on this same path. Passing this guard grants no trust.
//!
//! Serialize checks and authenticated observations per binding. Restore durable
//! terminal evidence before use after restart. Never take status from the peer.
#![forbid(unsafe_code)]

use der::{
    asn1::{AnyRef, BitStringRef},
    Decode,
};
use setjoin_authz::principals::UserPrincipal;
use sha2::{digest::CtOutput, Digest, Sha256};
use x509_parser::{certificate::X509Certificate, oid_registry as ids, x509::X509Version};

pub use crate::ca_chain_depth_guard::{MAX_CERT_DER_BYTES, MAX_CHAIN_LEN};
pub use crate::x509_name_constraints_guard::{Generation, Status};

const MAX_UNIX_SECS: i64 = 253_402_300_799;
type Pin = CtOutput<Sha256>;

/// Diagnostics carry no identifying data. Inputs and guard state omit Debug.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    Compromised,
    Revoked,
    Unknown,
    Ineligible,
    InvalidClock,
    InvalidPolicy,
    InvalidLength,
    InvalidCertificate,
    InvalidWindow,
    InvalidIssuer,
    InvalidLeaf,
    PathLengthExceeded,
    Cycle,
    Capacity,
}

#[derive(Clone)]
pub struct Binding {
    tenant_id: i64,
    trust_anchor_spki_pin: Pin,
    generation: Generation,
}

impl Binding {
    /// Provision the SHA-256 of the anchor's full DER SubjectPublicKeyInfo.
    /// Rotate the generation even for a reissue with the same key.
    pub fn new(
        tenant_id: i64,
        trust_anchor_spki_pin: [u8; 32],
        generation: Generation,
    ) -> Result<Self, Denial> {
        let pin = Pin::new(trust_anchor_spki_pin.into());
        if tenant_id <= 0 || generation == Generation(0) || pin == Pin::new([0; 32].into()) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            trust_anchor_spki_pin: pin,
            generation,
        })
    }

    fn matches(&self, other: &Self) -> bool {
        (self.tenant_id == other.tenant_id)
            & (self.generation == other.generation)
            & (self.trust_anchor_spki_pin == other.trust_anchor_spki_pin)
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Inclusive physical limit in 2..=MAX_CHAIN_LEN, counting both endpoints
    /// and every self-issued rollover.
    pub max_chain_len: usize,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: Status,
    pub policy: Policy,
}

pub struct X509PathLenConstGuard {
    expected: Binding,
    terminal: Option<Denial>,
    last_now: i64,
}

fn require_direct_user(user: &UserPrincipal, tenant_id: i64) -> Result<(), Denial> {
    if user.domain_id() != Some(tenant_id)
        || user.user().get() <= 0
        || user.generation().0 == 0
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Denial::Ineligible);
    }
    Ok(())
}

impl X509PathLenConstGuard {
    pub fn new(expected: Binding) -> Self {
        Self {
            expected,
            terminal: None,
            last_now: 0,
        }
    }

    /// Apply authenticated evidence even without an actor, policy, path or clock.
    /// Compromise supersedes revocation regardless of arrival order.
    pub fn observe(&mut self, binding: &Binding, status: Status) -> Result<(), Denial> {
        if !self.expected.matches(binding) {
            return Err(Denial::BindingMismatch);
        }
        let reason = match (self.terminal, status) {
            (_, Status::Compromised) => Denial::Compromised,
            (Some(reason), _) => return Err(reason),
            (None, Status::Revoked) => Denial::Revoked,
            (None, Status::Unknown) => return Err(Denial::Unknown),
            (None, Status::Good) => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Check the sealed current tenant principal and path at trusted Unix seconds.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        chain: &[&[u8]],
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate(live, chain, now, |tenant| require_direct_user(user, tenant))
    }

    fn evaluate(
        &mut self,
        live: Live<'_>,
        chain: &[&[u8]],
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.observe(live.binding, live.status)?;
        authorize(self.expected.tenant_id)?;
        if !(self.last_now..=MAX_UNIX_SECS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        if !(2..=MAX_CHAIN_LEN).contains(&live.policy.max_chain_len) {
            return Err(Denial::InvalidPolicy);
        }
        if !(2..=live.policy.max_chain_len).contains(&chain.len()) {
            return Err(Denial::InvalidLength);
        }
        check_path(chain, &self.expected.trust_anchor_spki_pin, now)?;
        self.last_now = now;
        Ok(())
    }
}

fn check_path(chain: &[&[u8]], anchor: &Pin, now: i64) -> Result<(), Denial> {
    let mut seen = Vec::new();
    seen.try_reserve_exact(chain.len())
        .map_err(|_| Denial::Capacity)?;
    let mut parent_subject = None;
    let mut remaining = u32::MAX;
    for (index, &der) in chain.iter().enumerate().rev() {
        if !(1..=MAX_CERT_DER_BYTES).contains(&der.len()) {
            return Err(Denial::InvalidCertificate);
        }
        let cert = crate::certificate::parse(der).map_err(|_| Denial::InvalidCertificate)?;
        if cert.version() != X509Version::V3
            || cert.issuer().iter_attributes().next().is_none()
            || cert.signature_value.unused_bits != 0
            || cert.signature_value.data.is_empty()
            || cert.public_key().subject_public_key.unused_bits != 0
            || cert.public_key().subject_public_key.data.is_empty()
        {
            return Err(Denial::InvalidCertificate);
        }
        let pin = Pin::new(Sha256::digest(cert.public_key().raw));
        if pin == Pin::new([0; 32].into()) {
            return Err(Denial::InvalidCertificate);
        }
        let is_anchor = seen.is_empty();
        if is_anchor && &pin != anchor {
            return Err(Denial::BindingMismatch);
        }
        // Compare every prior SPKI even after a match.
        if seen
            .iter()
            .fold(false, |found, prior| found | (prior == &pin))
        {
            return Err(Denial::Cycle);
        }
        seen.push(pin);
        let start = cert.validity().not_before.timestamp();
        let end = cert.validity().not_after.timestamp();
        if start >= end || !(start..=end).contains(&now) {
            return Err(Denial::InvalidWindow);
        }
        let issuer = cert.issuer().as_raw();
        let subject = cert.tbs_certificate.subject.as_raw();
        if parent_subject.is_some_and(|name| name != issuer) {
            return Err(Denial::InvalidIssuer);
        }
        parent_subject = Some(subject);
        let limit = check_constraints(&cert, index == 0)?;
        if index != 0 {
            // Charge this CA against its ancestors first. Its own constraint
            // restricts only the CAs below it, even when it is self-issued.
            if !is_anchor && issuer != subject {
                remaining = remaining.checked_sub(1).ok_or(Denial::PathLengthExceeded)?;
            }
            if let Some(limit) = limit {
                remaining = remaining.min(limit);
            }
        }
    }
    Ok(())
}

fn check_constraints(cert: &X509Certificate<'_>, leaf: bool) -> Result<Option<u32>, Denial> {
    // Decode complete extension values so malformed tails cannot hide a limit
    // or a keyCertSign bit. DER omits the DEFAULT FALSE cA field.
    let basic = cert
        .get_extension_unique(&ids::OID_X509_EXT_BASIC_CONSTRAINTS)
        .map_err(|_| Denial::InvalidCertificate)?;
    let (ca, limit) = match basic {
        None => (None, None),
        Some(ext) => AnyRef::from_der(ext.value)
            .and_then(|seq| {
                seq.sequence(|r| Ok((Option::<bool>::decode(r)?, Option::<u32>::decode(r)?)))
            })
            .map_err(|_| Denial::InvalidCertificate)?,
    };
    let usage = cert
        .get_extension_unique(&ids::OID_X509_EXT_KEY_USAGE)
        .map_err(|_| Denial::InvalidCertificate)?;
    let key_cert_sign = if let Some(ext) = usage {
        let bits = BitStringRef::from_der(ext.value).map_err(|_| Denial::InvalidCertificate)?;
        if !(1..=9).contains(&bits.bit_len()) || bits.bits().last() != Some(true) {
            return Err(Denial::InvalidCertificate);
        }
        Some(bits.bits().nth(5) == Some(true))
    } else {
        None
    };
    if leaf {
        if ca.is_some() || limit.is_some() || key_cert_sign == Some(true) {
            return Err(Denial::InvalidLeaf);
        }
    } else if ca != Some(true)
        || !basic.is_some_and(|ext| ext.critical)
        || key_cert_sign == Some(false)
    {
        return Err(Denial::InvalidIssuer);
    }
    Ok(limit)
}

#[cfg(test)]
mod tests {
    use super::{Denial::*, *};
    use der::{asn1::ObjectIdentifier, Encode, Tag, TagNumber};

    const GEN: Generation = Generation(7);
    const END: i64 = 1_704_067_200;

    // Synthetic Ed25519 certificates for the path profile. The separate
    // signature verifier would not accept the placeholder signatures.
    fn tagged(tag: Tag, bytes: &[u8]) -> Vec<u8> {
        AnyRef::new(tag, bytes).unwrap().to_der().unwrap()
    }

    fn seq(fields: &[&[u8]]) -> Vec<u8> {
        tagged(Tag::Sequence, &fields.concat())
    }

    fn explicit(n: u32, bytes: &[u8]) -> Vec<u8> {
        tagged(
            Tag::ContextSpecific {
                constructed: true,
                number: TagNumber(n),
            },
            bytes,
        )
    }

    fn oid(value: &str) -> Vec<u8> {
        ObjectIdentifier::new(value).unwrap().to_der().unwrap()
    }

    fn name(id: u8) -> Vec<u8> {
        let cn = tagged(Tag::Utf8String, id.to_string().as_bytes());
        seq(&[&tagged(Tag::Set, &seq(&[&oid("2.5.4.3"), &cn]))])
    }

    fn spki(id: u8) -> Vec<u8> {
        let key = BitStringRef::from_bytes(&[id; 32])
            .unwrap()
            .to_der()
            .unwrap();
        seq(&[&seq(&[&oid("1.3.101.112")]), &key])
    }

    fn cert(key: u8, subject: u8, issuer: u8, extensions: &[u8]) -> Vec<u8> {
        let alg = seq(&[&oid("1.3.101.112")]);
        let dates = seq(&[b"\x17\x0d700101000000Z", b"\x17\x0d240101000000Z"]);
        let tbs = seq(&[
            &explicit(0, &2u8.to_der().unwrap()),
            &subject.to_der().unwrap(),
            &alg,
            &name(issuer),
            &dates,
            &name(subject),
            &spki(key),
            &explicit(3, &seq(&[extensions])),
        ]);
        seq(&[
            &tbs,
            &alg,
            &BitStringRef::from_bytes(&[1; 64])
                .unwrap()
                .to_der()
                .unwrap(),
        ])
    }

    fn extension(id: &str, critical: bool, value: &[u8]) -> Vec<u8> {
        let flag = critical.then_some(true).to_der().unwrap();
        seq(&[&oid(id), &flag, &tagged(Tag::OctetString, value)])
    }

    fn ca(limit: Option<u32>) -> Vec<u8> {
        let value = seq(&[&true.to_der().unwrap(), &limit.to_der().unwrap()]);
        extension("2.5.29.19", true, &value)
    }

    fn usage(key_cert_sign: bool) -> Vec<u8> {
        let bits = if key_cert_sign {
            [3, 2, 2, 4]
        } else {
            [3, 2, 7, 128]
        };
        extension("2.5.29.15", true, &bits)
    }

    fn leaf(issuer: u8) -> Vec<u8> {
        cert(99, 99, issuer, &usage(false))
    }

    fn root(limit: u32) -> Vec<u8> {
        cert(1, 1, 1, &ca(Some(limit)))
    }

    fn binding() -> Binding {
        Binding::new(1, Sha256::digest(spki(1)).into(), GEN).unwrap()
    }

    fn live(binding: &Binding) -> Live<'_> {
        Live {
            binding,
            status: Status::Good,
            policy: Policy {
                max_chain_len: MAX_CHAIN_LEN,
            },
        }
    }

    fn direct(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, 1);
        Ok(())
    }

    fn check(path: &[Vec<u8>]) -> Result<(), Denial> {
        let binding = binding();
        let chain: Vec<_> = path.iter().map(Vec::as_slice).collect();
        X509PathLenConstGuard::new(binding.clone()).evaluate(live(&binding), &chain, 0, direct)
    }

    #[test]
    fn charge_each_intermediate_before_applying_its_own_limit() {
        assert_eq!(check(&[leaf(1), root(0)]), Ok(()));
        let low = cert(3, 3, 2, &ca(Some(0)));
        let high = cert(2, 2, 1, &ca(Some(1)));
        let mut path = [leaf(3), low, high, root(2)];
        assert_eq!(check(&path), Ok(()));
        path[2] = cert(2, 2, 1, &ca(Some(0)));
        assert_eq!(check(&path), Err(PathLengthExceeded));
        for limit in [None, Some(u32::MAX)] {
            path[2] = cert(2, 2, 1, &ca(limit));
            path[3] = root(1);
            assert_eq!(check(&path), Err(PathLengthExceeded));
            path[3] = root(2);
            assert_eq!(check(&path), Ok(()));
        }
    }

    #[test]
    fn self_issued_rollovers_are_free_but_their_own_constraints_apply() {
        let rollover = cert(2, 1, 1, &ca(Some(0)));
        assert_eq!(check(&[leaf(1), rollover.clone(), root(0)]), Ok(()));
        assert_eq!(
            check(&[leaf(3), cert(3, 3, 1, &ca(None)), rollover, root(2)]),
            Err(PathLengthExceeded)
        );
        let mut path = vec![leaf(1)];
        for key in 2..u8::try_from(MAX_CHAIN_LEN).unwrap() {
            path.push(cert(key, 1, 1, &ca(None)));
        }
        path.push(root(0));
        assert_eq!(check(&path), Ok(()));
        path.insert(1, cert(50, 1, 1, &ca(None)));
        assert_eq!(check(&path), Err(InvalidLength));
    }

    #[test]
    fn rollover_after_the_last_permitted_ca_cannot_replenish_the_budget() {
        let issuer = cert(2, 2, 1, &ca(None));
        let rollover = cert(3, 2, 2, &ca(Some(5)));
        let mut path = vec![leaf(2), rollover, issuer, root(1)];
        assert_eq!(check(&path), Ok(()));
        path[0] = leaf(4);
        path.insert(1, cert(4, 4, 2, &ca(None)));
        assert_eq!(check(&path), Err(PathLengthExceeded));
    }

    #[test]
    fn reject_spki_reuse_across_distinct_certificates_and_broken_names() {
        assert_eq!(check(&[cert(1, 99, 1, &usage(false)), root(0)]), Err(Cycle));
        assert_eq!(
            check(&[leaf(2), cert(1, 2, 1, &ca(None)), root(1)]),
            Err(Cycle)
        );
        assert_eq!(
            check(&[
                leaf(1),
                cert(2, 1, 1, &ca(Some(0))),
                cert(2, 1, 1, &ca(None)),
                root(0)
            ]),
            Err(Cycle)
        );
        assert_eq!(check(&[leaf(2), root(0)]), Err(InvalidIssuer));
        assert_eq!(
            check(&[leaf(1), cert(2, 1, 1, &ca(None))]),
            Err(BindingMismatch)
        );
    }

    #[test]
    fn require_critical_ca_and_reject_leaf_signing_or_limits() {
        let end_entity = extension("2.5.29.19", false, &seq(&[]));
        let noncritical = extension("2.5.29.19", false, &seq(&[&true.to_der().unwrap()]));
        for invalid in [
            usage(true),
            end_entity,
            noncritical,
            [ca(None), usage(false)].concat(),
        ] {
            assert_eq!(
                check(&[leaf(1), cert(2, 1, 1, &invalid), root(0)]),
                Err(InvalidIssuer)
            );
            assert_eq!(
                check(&[leaf(1), cert(1, 1, 1, &invalid)]),
                Err(InvalidIssuer)
            );
        }
        let limit_only = extension("2.5.29.19", true, &seq(&[&0u32.to_der().unwrap()]));
        for invalid in [usage(true), ca(None), limit_only] {
            assert_eq!(check(&[cert(9, 9, 1, &invalid), root(0)]), Err(InvalidLeaf));
        }
        let signing_ca = [ca(Some(0)), usage(true)].concat();
        assert_eq!(
            check(&[leaf(2), cert(2, 2, 1, &signing_ca), root(1)]),
            Ok(())
        );
    }

    #[test]
    fn malformed_or_duplicate_constraints_never_mean_unlimited() {
        for invalid in [
            [ca(None), ca(Some(0))].concat(),
            extension("2.5.29.19", true, &[48, 6, 1, 1, 255, 2, 1, 255]),
            extension("2.5.29.19", true, &[48, 5, 1, 1, 255, 5, 0]),
            extension("2.5.29.19", true, &[48, 3, 1, 1, 255, 5, 0]),
        ] {
            assert_eq!(
                check(&[leaf(2), cert(2, 2, 1, &invalid), root(1)]),
                Err(InvalidCertificate)
            );
        }
    }

    #[test]
    fn binding_precedes_every_latch_read_and_write() {
        for invalid in [
            Binding::new(0, [1; 32], GEN),
            Binding::new(-1, [1; 32], GEN),
            Binding::new(1, [0; 32], GEN),
            Binding::new(1, [1; 32], Generation(0)),
        ] {
            assert!(matches!(invalid, Err(InvalidBinding)));
        }
        let pin: [u8; 32] = Sha256::digest(spki(1)).into();
        let expected = binding();
        let mut guard = X509PathLenConstGuard::new(expected.clone());
        let others = [
            Binding::new(2, pin, GEN).unwrap(),
            Binding::new(1, [2; 32], GEN).unwrap(),
            Binding::new(1, pin, Generation(8)).unwrap(),
        ];
        for other in &others {
            assert_eq!(
                guard.observe(other, Status::Compromised),
                Err(BindingMismatch)
            );
        }
        assert_eq!(guard.observe(&expected, Status::Unknown), Err(Unknown));
        assert_eq!(guard.observe(&expected, Status::Good), Ok(()));
        assert_eq!(guard.observe(&expected, Status::Revoked), Err(Revoked));
        for other in &others {
            assert_eq!(
                guard.observe(other, Status::Compromised),
                Err(BindingMismatch)
            );
        }
        assert_eq!(guard.observe(&expected, Status::Good), Err(Revoked));
    }

    #[test]
    fn compromise_dominates_revocation_before_actor_time_policy_or_path() {
        let expected = binding();
        for (status, reason) in [
            (Status::Revoked, Revoked),
            (Status::Compromised, Compromised),
        ] {
            let mut guard = X509PathLenConstGuard::new(expected.clone());
            let invalid = Live {
                binding: &expected,
                status,
                policy: Policy { max_chain_len: 0 },
            };
            assert_eq!(
                guard.evaluate(invalid, &[], -1, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(guard.observe(&expected, Status::Unknown), Err(reason));
            assert_eq!(
                guard.observe(&expected, Status::Compromised),
                Err(Compromised)
            );
            assert_eq!(guard.observe(&expected, Status::Revoked), Err(Compromised));
            assert_eq!(
                guard.evaluate(live(&expected), &[], i64::MAX, |_| unreachable!()),
                Err(Compromised)
            );
        }
    }

    #[test]
    fn only_success_advances_time_and_policy_is_never_clamped() {
        let expected = binding();
        let mut guard = X509PathLenConstGuard::new(expected.clone());
        let mut live = live(&expected);
        let (leaf, root) = (leaf(1), root(0));
        let chain = [leaf.as_slice(), root.as_slice()];
        assert_eq!(guard.evaluate(live, &chain, 5, direct), Ok(()));
        for now in [i64::MIN, -1, 4, MAX_UNIX_SECS + 1, i64::MAX] {
            assert_eq!(guard.evaluate(live, &chain, now, direct), Err(InvalidClock));
        }
        for max_chain_len in [0, 1, MAX_CHAIN_LEN + 1, usize::MAX] {
            live.policy.max_chain_len = max_chain_len;
            assert_eq!(
                guard.evaluate(live, &chain, END, direct),
                Err(InvalidPolicy)
            );
        }
        live.policy.max_chain_len = 2;
        assert_eq!(
            guard.evaluate(live, &chain, END, |_| Err(Ineligible)),
            Err(Ineligible)
        );
        assert_eq!(
            guard.evaluate(live, &chain, END + 1, direct),
            Err(InvalidWindow)
        );
        let rollover = cert(2, 1, 1, &ca(None));
        for path in [
            &[][..],
            &[leaf.as_slice()][..],
            &[leaf.as_slice(), &rollover, &root][..],
        ] {
            assert_eq!(guard.evaluate(live, path, END, direct), Err(InvalidLength));
        }
        for bad in [vec![], vec![0; MAX_CERT_DER_BYTES + 1], leaf.repeat(2)] {
            assert_eq!(
                guard.evaluate(live, &[&bad, &root], END, direct),
                Err(InvalidCertificate)
            );
        }
        assert_eq!(guard.evaluate(live, &chain, 5, direct), Ok(()));
        assert_eq!(guard.evaluate(live, &chain, END, direct), Ok(()));
    }
}
