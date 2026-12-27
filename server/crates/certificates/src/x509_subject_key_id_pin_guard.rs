//! RFC 5280 §§4.2.1.1–2 continuity for a leaf-first DER path, anchor included.
//! Use the exact path authenticated by the verifier. It still owns signatures,
//! validity, CA constraints, purpose, critical extensions and revocation checks.
//! Key identifiers are opaque octets and confer no trust by themselves.
//!
//! Require byte-identical issuer/subject Names and an SKI on each issuer.
//! A leaf SKI is optional. An anchor AKI, if present, must refer to itself.
//! Serialize checks and trusted observations on one guard per binding and
//! restore durable terminal evidence before use after restart.
#![forbid(unsafe_code)]

use der::{
    asn1::{AnyRef, OctetStringRef},
    Decode, Reader, Tag, TagNumber, Tagged,
};
use setjoin_authz::principals::UserPrincipal;
use sha2::{digest::CtOutput, Digest, Sha256};
use x509_parser::{oid_registry as ids, x509::X509Version};

pub use crate::ca_chain_depth_guard::{MAX_CERT_DER_BYTES, MAX_CHAIN_LEN};
pub use crate::x509_name_constraints_guard::{Generation, Status};

/// Local bound on the contents of either KeyIdentifier OCTET STRING.
pub const MAX_KEY_ID_BYTES: usize = 64;
const MAX_UNIX_SECS: i64 = 253_402_300_799;
type Pin = CtOutput<Sha256>;

/// Only fixed denial codes are printable. No path data survives a check.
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
    InvalidKeyIdentifier,
    DuplicateKeyIdentifier,
    KeyIdentifierMismatch,
    IssuerMismatch,
    SerialMismatch,
    AnchorMismatch,
    Capacity,
}

impl From<der::Error> for Denial {
    fn from(_: der::Error) -> Self {
        Self::InvalidCertificate
    }
}

fn nonzero(bytes: [u8; 32]) -> Option<Pin> {
    let pin = Pin::new(bytes.into());
    (pin != Pin::new([0; 32].into())).then_some(pin)
}

#[derive(Clone)]
pub struct Binding {
    tenant_id: i64,
    trust_anchor_spki_pin: Pin,
    generation: Generation,
}

impl Binding {
    /// Provision SHA-256 of the complete anchor DER SubjectPublicKeyInfo
    /// independently of the peer. Rotate generation even on key reuse.
    pub fn new(
        tenant_id: i64,
        trust_anchor_spki_pin: [u8; 32],
        generation: Generation,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 || generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            trust_anchor_spki_pin: nonzero(trust_anchor_spki_pin).ok_or(Denial::InvalidBinding)?,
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
    /// Inclusive certificate count, including both endpoints, 2..=MAX_CHAIN_LEN.
    pub max_chain_len: usize,
}

/// Authenticated status and policy for the configured anchor generation.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: Status,
    pub policy: Policy,
}

pub struct X509SubjectKeyIdPinGuard {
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

impl X509SubjectKeyIdPinGuard {
    pub fn new(expected: Binding) -> Self {
        Self {
            expected,
            terminal: None,
            last_now: 0,
        }
    }

    /// Record trusted evidence without an actor, clock, policy or path.
    /// Compromise supersedes a prior revocation. Neither can be cleared.
    pub fn observe(&mut self, binding: &Binding, status: Status) -> Result<(), Denial> {
        if !self.expected.matches(binding) {
            return Err(Denial::BindingMismatch);
        }
        if matches!(status, Status::Compromised) {
            self.terminal = Some(Denial::Compromised);
        } else if self.terminal.is_none() && matches!(status, Status::Revoked) {
            self.terminal = Some(Denial::Revoked);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if matches!(status, Status::Unknown) {
            return Err(Denial::Unknown);
        }
        Ok(())
    }

    /// Supply trusted nondecreasing Unix seconds. Apply the path and DER
    /// size limits before buffering untrusted input as well.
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

        let mut seen: Vec<Link<'_>> = Vec::new();
        seen.try_reserve(chain.len())
            .map_err(|_| Denial::Capacity)?;
        for &der in chain.iter().rev() {
            let link = Link::parse(der)?;
            if let Some(parent) = seen.last() {
                link.check_issuer(parent)?;
            } else {
                if link.spki != self.expected.trust_anchor_spki_pin {
                    return Err(Denial::AnchorMismatch);
                }
                if link.aki.is_some() {
                    link.check_issuer(&link)?;
                }
            }
            if seen.iter().any(|prior| {
                (prior.spki == link.spki) | (link.ski.is_some() && prior.ski == link.ski)
            }) {
                return Err(Denial::DuplicateKeyIdentifier);
            }
            seen.push(link);
        }
        self.last_now = now;
        Ok(())
    }
}

fn key_identifier(bytes: &[u8]) -> Result<Pin, Denial> {
    if !(1..=MAX_KEY_ID_BYTES).contains(&bytes.len()) {
        return Err(Denial::InvalidKeyIdentifier);
    }
    // A zero identifier still hashes to a nonzero digest.
    if bytes.iter().fold(0, |acc, b| acc | b) == 0 {
        return Err(Denial::InvalidKeyIdentifier);
    }
    nonzero(Sha256::digest(bytes).into()).ok_or(Denial::InvalidKeyIdentifier)
}

struct Link<'a> {
    spki: Pin,
    ski: Option<Pin>,
    aki: Option<&'a [u8]>,
    issuer: &'a [u8],
    subject: &'a [u8],
    serial: &'a [u8],
}

impl<'a> Link<'a> {
    fn parse(der: &'a [u8]) -> Result<Self, Denial> {
        if !(1..=MAX_CERT_DER_BYTES).contains(&der.len()) {
            return Err(Denial::InvalidCertificate);
        }
        // The shared profile rejects duplicate OIDs, critical SKI/AKI and
        // noncanonical or negative serials. Also require a positive serial.
        let cert = crate::certificate::parse(der).map_err(|_| Denial::InvalidCertificate)?;
        let serial = cert.raw_serial();
        if cert.version() != X509Version::V3
            || cert.issuer().iter_attributes().next().is_none()
            || !(1..=20).contains(&serial.len())
            || serial == [0]
            || cert.public_key().subject_public_key.unused_bits != 0
            || cert.public_key().subject_public_key.data.is_empty()
        {
            return Err(Denial::InvalidCertificate);
        }
        let ski = cert
            .get_extension_unique(&ids::OID_X509_EXT_SUBJECT_KEY_IDENTIFIER)
            .map_err(|_| Denial::InvalidCertificate)?
            .map(|ext| key_identifier(<&OctetStringRef>::from_der(ext.value)?.as_bytes()))
            .transpose()?;
        let aki = cert
            .get_extension_unique(&ids::OID_X509_EXT_AUTHORITY_KEY_IDENTIFIER)
            .map_err(|_| Denial::InvalidCertificate)?
            .map(|ext| ext.value);
        Ok(Self {
            spki: nonzero(Sha256::digest(cert.public_key().raw).into())
                .ok_or(Denial::InvalidCertificate)?,
            ski,
            aki,
            issuer: cert.tbs_certificate.issuer.as_raw(),
            subject: cert.tbs_certificate.subject.as_raw(),
            serial,
        })
    }

    fn check_issuer(&self, parent: &Self) -> Result<(), Denial> {
        if self.issuer != parent.subject {
            return Err(Denial::IssuerMismatch);
        }
        let ski = parent.ski.as_ref().ok_or(Denial::InvalidKeyIdentifier)?;
        let aki = self.aki.ok_or(Denial::InvalidKeyIdentifier)?;
        // Decode the entire sequence in order. Repeated tags, unpaired
        // issuer/serial fields and trailing data cannot be silently skipped.
        AnyRef::from_der(aki)?.sequence(|fields| {
            let id = AnyRef::decode(fields)?;
            id.tag().assert_eq(context(0, false))?;
            if &key_identifier(id.value())? != ski {
                return Err(Denial::KeyIdentifierMismatch);
            }
            if !fields.is_finished() {
                // Accept exactly one directoryName identifying the issuer
                // of the parent certificate, which can differ from its subject.
                let names = AnyRef::decode(fields)?;
                names.tag().assert_eq(context(1, true))?;
                let name = AnyRef::from_der(names.value())?;
                name.tag().assert_eq(context(4, true))?;
                if name.value() != parent.issuer {
                    return Err(Denial::IssuerMismatch);
                }
                let serial = AnyRef::decode(fields)?;
                serial.tag().assert_eq(context(2, false))?;
                if serial.value() != parent.serial {
                    return Err(Denial::SerialMismatch);
                }
            }
            Ok(())
        })
    }
}

fn context(number: u32, constructed: bool) -> Tag {
    Tag::ContextSpecific {
        constructed,
        number: TagNumber(number),
    }
}

#[cfg(test)]
mod tests {
    use super::{Denial::*, *};
    use der::{asn1::ObjectIdentifier, Encode};

    const GEN: Generation = Generation(7);
    const ROOT: u8 = 128;
    const CA: u8 = 2;
    const LEAF: u8 = 1;
    const SKI: &str = "2.5.29.14";
    const AKI: &str = "2.5.29.35";

    fn tagged(tag: Tag, data: &[u8]) -> Vec<u8> {
        AnyRef::new(tag, data).unwrap().to_der().unwrap()
    }

    fn seq(fields: &[&[u8]]) -> Vec<u8> {
        tagged(Tag::Sequence, &fields.concat())
    }

    fn oid(id: &str) -> Vec<u8> {
        ObjectIdentifier::new(id).unwrap().to_der().unwrap()
    }

    fn ext(id: &str, value: &[u8]) -> Vec<u8> {
        seq(&[&oid(id), &tagged(Tag::OctetString, value)])
    }

    fn ski(id: &[u8]) -> Vec<u8> {
        ext(SKI, &tagged(Tag::OctetString, id))
    }

    fn aki(id: &[u8]) -> Vec<u8> {
        ext(AKI, &seq(&[&tagged(context(0, false), id)]))
    }

    fn name(index: u8) -> Vec<u8> {
        let cn = tagged(Tag::Utf8String, index.to_string().as_bytes());
        seq(&[&tagged(Tag::Set, &seq(&[&oid("2.5.4.3"), &cn]))])
    }

    fn authority_issuer(index: u8) -> Vec<u8> {
        tagged(context(1, true), &tagged(context(4, true), &name(index)))
    }

    fn spki(index: u8) -> Vec<u8> {
        let key = der::asn1::BitStringRef::from_bytes(&[index; 32])
            .unwrap()
            .to_der()
            .unwrap();
        seq(&[&seq(&[&oid("1.3.101.112")]), &key])
    }

    // Synthetic v3 certificates with distinct names, serials and keys.
    // The path verifier owns signature authentication.
    fn cert(subject: u8, issuer: u8, extensions: &[&[u8]]) -> Vec<u8> {
        let alg = seq(&[&oid("1.3.101.112")]);
        let tbs = seq(&[
            b"\xa0\x03\x02\x01\x02",
            &subject.to_der().unwrap(),
            &alg,
            &name(issuer),
            &seq(&[b"\x17\x0d700101000000Z", b"\x17\x0d300101000000Z"]),
            &name(subject),
            &spki(subject),
            &tagged(context(3, true), &seq(extensions)),
        ]);
        seq(&[&tbs, &alg, b"\x03\x02\x00\x01"])
    }

    fn root() -> Vec<u8> {
        cert(ROOT, ROOT, &[&ski(&[ROOT; 20])])
    }

    fn leaf() -> Vec<u8> {
        cert(LEAF, ROOT, &[&aki(&[ROOT; 20])])
    }

    fn binding() -> Binding {
        Binding::new(1, Sha256::digest(spki(ROOT)).into(), GEN).unwrap()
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

    fn check(chain: &[&[u8]]) -> Result<(), Denial> {
        let pin = binding();
        X509SubjectKeyIdPinGuard::new(pin.clone()).evaluate(live(&pin), chain, 0, direct)
    }

    #[test]
    fn every_hop_uses_the_immediate_parent_and_pinned_anchor() {
        let intermediate = cert(CA, ROOT, &[&ski(&[CA; 20]), &aki(&[ROOT; 20])]);
        let child = cert(LEAF, CA, &[&ski(&[LEAF; 20]), &aki(&[CA; 20])]);
        let anchor = cert(ROOT, ROOT, &[&ski(&[ROOT; 20]), &aki(&[ROOT; 20])]);
        assert_eq!(check(&[&child, &intermediate, &anchor]), Ok(()));
        let skip = cert(LEAF, CA, &[&aki(&[ROOT; 20])]);
        assert_eq!(
            check(&[&skip, &intermediate, &anchor]),
            Err(KeyIdentifierMismatch)
        );
        let wrong_ca = cert(CA, ROOT, &[&ski(&[CA; 20]), &aki(&[LEAF; 20])]);
        assert_eq!(
            check(&[&child, &wrong_ca, &anchor]),
            Err(KeyIdentifierMismatch)
        );
        assert_eq!(check(&[&child, &anchor]), Err(IssuerMismatch));
        assert_eq!(check(&[&child, &intermediate]), Err(AnchorMismatch));
        let bad_anchor = cert(ROOT, ROOT, &[&ski(&[ROOT; 20]), &aki(&[CA; 20])]);
        assert_eq!(check(&[&leaf(), &bad_anchor]), Err(KeyIdentifierMismatch));
    }

    #[test]
    fn authority_pair_matches_parent_issuer_and_exact_serial_including_sign_octet() {
        let with_pair = |id, issuer, serial: &[u8]| {
            ext(
                AKI,
                &seq(&[
                    &tagged(context(0, false), &[id; 20]),
                    &authority_issuer(issuer),
                    &tagged(context(2, false), serial),
                ]),
            )
        };
        let ca = cert(
            CA,
            ROOT,
            &[&ski(&[CA; 20]), &with_pair(ROOT, ROOT, &[0, ROOT])],
        );
        let child = |issuer, serial: &[u8]| cert(LEAF, CA, &[&with_pair(CA, issuer, serial)]);
        assert_eq!(check(&[&child(ROOT, &[CA]), &ca, &root()]), Ok(()));
        assert_eq!(
            check(&[&child(CA, &[CA]), &ca, &root()]),
            Err(IssuerMismatch)
        );
        for bad in [[0, CA].as_slice(), &[], &[0], &[1; 21]] {
            assert!(check(&[&child(ROOT, bad), &ca, &root()]).is_err());
        }
        assert_eq!(
            check(&[&child(ROOT, &[LEAF]), &ca, &root()]),
            Err(SerialMismatch)
        );
        let negative = cert(LEAF, ROOT, &[&with_pair(ROOT, ROOT, &[ROOT])]);
        assert!(check(&[&negative, &root()]).is_err());
    }

    #[test]
    fn no_missing_duplicate_or_reused_identifiers() {
        let s = ski(&[ROOT; 20]);
        let a = aki(&[ROOT; 20]);
        for child in [
            cert(LEAF, ROOT, &[&ski(&[LEAF; 20])]),
            cert(LEAF, ROOT, &[&a, &a]),
            cert(LEAF, ROOT, &[&a, &ski(&[1]), &ski(&[2])]),
        ] {
            assert!(check(&[&child, &root()]).is_err());
        }
        for anchor in [
            cert(ROOT, ROOT, &[&a]),
            cert(ROOT, ROOT, &[&s, &s]),
            cert(ROOT, ROOT, &[&s, &a, &a]),
        ] {
            assert!(check(&[&leaf(), &anchor]).is_err());
        }
        let reused = cert(LEAF, ROOT, &[&s, &a]);
        assert_eq!(check(&[&reused, &root()]), Err(DuplicateKeyIdentifier));
        let cycle = cert(ROOT, ROOT, &[&ski(&[1]), &a]);
        assert_eq!(check(&[&cycle, &root()]), Err(DuplicateKeyIdentifier));
    }

    #[test]
    fn identifiers_are_bounded_nonzero_and_compared_in_full() {
        assert!(nonzero([0; 32]).is_none());
        for id in [&[][..], &[0; 20], &[7; MAX_KEY_ID_BYTES + 1]] {
            let child = cert(LEAF, ROOT, &[&aki(id)]);
            let anchor = cert(ROOT, ROOT, &[&ski(id)]);
            assert_eq!(check(&[&child, &root()]), Err(InvalidKeyIdentifier));
            assert_eq!(check(&[&leaf(), &anchor]), Err(InvalidKeyIdentifier));
            let bad_leaf_ski = cert(LEAF, ROOT, &[&aki(&[ROOT; 20]), &ski(id)]);
            assert_eq!(check(&[&bad_leaf_ski, &root()]), Err(InvalidKeyIdentifier));
        }
        let id = [1; MAX_KEY_ID_BYTES];
        let anchor = cert(ROOT, ROOT, &[&ski(&id)]);
        assert_eq!(check(&[&cert(LEAF, ROOT, &[&aki(&id)]), &anchor]), Ok(()));
        let prefix = cert(LEAF, ROOT, &[&aki(&id[..MAX_KEY_ID_BYTES - 1])]);
        assert_eq!(check(&[&prefix, &anchor]), Err(KeyIdentifierMismatch));
    }

    #[test]
    fn reject_valid_prefixes_duplicate_fields_and_unpaired_authority_details() {
        let key = tagged(context(0, false), &[ROOT; 20]);
        let issuer = authority_issuer(ROOT);
        let serial = tagged(context(2, false), &[0, ROOT]);
        for value in [
            seq(&[]),
            seq(&[&issuer, &serial]),
            seq(&[&key, &key]),
            seq(&[&key, &serial]),
            seq(&[&key, &issuer]),
            seq(&[&key, &serial, &issuer]),
            seq(&[&key, &issuer, &serial, &serial]),
            seq(&[&key, b"\x05\x00"]),
            [seq(&[&key]), vec![0]].concat(),
        ] {
            assert!(check(&[&cert(LEAF, ROOT, &[&ext(AKI, &value)]), &root()]).is_err());
        }
        let trailing = [tagged(Tag::OctetString, &[ROOT; 20]), vec![0]].concat();
        assert!(check(&[&leaf(), &cert(ROOT, ROOT, &[&ext(SKI, &trailing)])]).is_err());
    }

    #[test]
    fn neither_identifier_extension_may_be_critical() {
        let critical =
            |id, value: &[u8]| seq(&[&oid(id), b"\x01\x01\xff", &tagged(Tag::OctetString, value)]);
        let s = critical(SKI, &tagged(Tag::OctetString, &[ROOT; 20]));
        let a = critical(AKI, &seq(&[&tagged(context(0, false), &[ROOT; 20])]));
        assert_eq!(
            check(&[&leaf(), &cert(ROOT, ROOT, &[&s])]),
            Err(InvalidCertificate)
        );
        assert_eq!(
            check(&[&cert(LEAF, ROOT, &[&a]), &root()]),
            Err(InvalidCertificate)
        );
    }

    #[test]
    fn maximum_depth_includes_both_endpoints() {
        let mut path = vec![root()];
        let mut parent = ROOT;
        for index in 1..MAX_CHAIN_LEN {
            let subject = u8::try_from(index).unwrap();
            path.push(cert(
                subject,
                parent,
                &[&ski(&[subject; 20]), &aki(&[parent; 20])],
            ));
            parent = subject;
        }
        let chain: Vec<_> = path.iter().rev().map(Vec::as_slice).collect();
        assert_eq!(check(&chain), Ok(()));
    }

    #[test]
    fn binding_is_checked_before_reading_or_changing_terminal_state() {
        let hash = Sha256::digest(spki(ROOT)).into();
        for bad in [
            Binding::new(0, hash, GEN),
            Binding::new(-1, hash, GEN),
            Binding::new(1, [0; 32], GEN),
            Binding::new(1, hash, Generation(0)),
        ] {
            assert!(matches!(bad, Err(InvalidBinding)));
        }
        let pin = binding();
        let mut guard = X509SubjectKeyIdPinGuard::new(pin.clone());
        let others = [
            Binding::new(2, hash, GEN).unwrap(),
            Binding::new(1, [8; 32], GEN).unwrap(),
            Binding::new(1, hash, Generation(8)).unwrap(),
        ];
        for other in &others {
            assert_eq!(
                guard.observe(other, Status::Compromised),
                Err(BindingMismatch)
            );
        }
        assert_eq!(guard.observe(&pin, Status::Unknown), Err(Unknown));
        assert_eq!(guard.observe(&pin, Status::Good), Ok(()));
        assert_eq!(guard.observe(&pin, Status::Revoked), Err(Revoked));
        for other in &others {
            assert_eq!(
                guard.observe(other, Status::Compromised),
                Err(BindingMismatch)
            );
        }
        assert_eq!(guard.observe(&pin, Status::Unknown), Err(Revoked));
        assert_eq!(guard.observe(&pin, Status::Compromised), Err(Compromised));
        assert_eq!(guard.observe(&pin, Status::Revoked), Err(Compromised));
    }

    #[test]
    fn terminal_evidence_precedes_actor_clock_policy_and_chain() {
        let pin = binding();
        for (status, reason) in [
            (Status::Revoked, Revoked),
            (Status::Compromised, Compromised),
        ] {
            let mut guard = X509SubjectKeyIdPinGuard::new(pin.clone());
            let invalid = Live {
                binding: &pin,
                status,
                policy: Policy { max_chain_len: 0 },
            };
            assert_eq!(guard.evaluate(invalid, &[], -1, |_| panic!()), Err(reason));
            assert_eq!(
                guard.evaluate(live(&pin), &[], i64::MAX, |_| panic!()),
                Err(reason)
            );
            assert_eq!(
                guard.evaluate(live(&pin), &[&leaf(), &root()], 0, direct),
                Err(reason)
            );
        }
    }

    #[test]
    fn invalid_inputs_cannot_advance_the_clock_or_expand_the_budget() {
        let pin = binding();
        let mut guard = X509SubjectKeyIdPinGuard::new(pin.clone());
        let mut current = live(&pin);
        let chain: &[&[u8]] = &[&leaf(), &root()];
        assert_eq!(guard.evaluate(current, chain, 1, direct), Ok(()));
        for now in [-1, 0, MAX_UNIX_SECS + 1, i64::MAX] {
            assert_eq!(
                guard.evaluate(current, chain, now, direct),
                Err(InvalidClock)
            );
        }
        assert_eq!(
            guard.evaluate(current, chain, 50, |_| Err(Ineligible)),
            Err(Ineligible)
        );
        for limit in [0, 1, MAX_CHAIN_LEN + 1, usize::MAX] {
            current.policy.max_chain_len = limit;
            assert_eq!(
                guard.evaluate(current, chain, MAX_UNIX_SECS, direct),
                Err(InvalidPolicy)
            );
        }
        current.policy.max_chain_len = 2;
        assert_eq!(
            guard.evaluate(current, &[&[], &[], &[]], 50, direct),
            Err(InvalidLength)
        );
        assert_eq!(guard.evaluate(current, chain, 1, direct), Ok(()));
        assert_eq!(check(&[]), Err(InvalidLength));
        assert_eq!(check(&[&root()]), Err(InvalidLength));
        assert_eq!(
            check(&[b"".as_slice(); MAX_CHAIN_LEN + 1]),
            Err(InvalidLength)
        );
        assert_eq!(check(&[&[], &root()]), Err(InvalidCertificate));
        assert_eq!(
            check(&[&leaf(), &vec![0; MAX_CERT_DER_BYTES + 1]]),
            Err(InvalidCertificate)
        );
    }
}
