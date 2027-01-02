//! Admission of authenticated direct RFC 5280 v2 CRLs for one CA generation.
//! Provision the expected binding independently. The verifier must authenticate
//! the *same* DER, the actual signer's SPKI, cRLSign authority, issuer name,
//! extensions and coverage. Use one distribution scope per binding. Enforce
//! the wire limit during download too. This profile accepts only the delta
//! indicator as a critical extension. Admission alone grants no trust.
//!
//! Serialize updates and terminal observations on one guard. Persist and replay
//! the accepted history, clock and terminal events before use after restart.
//! Apply deltas to the named complete list and enforce expiry at use time.
//! No serial, issuer name, URI or CRL bytes survive admission.
#![forbid(unsafe_code)]

use der::{
    asn1::{
        AnyRef, BitStringRef, GeneralizedTime, ObjectIdentifier, OctetStringRef, SequenceRef,
        UintRef, UtcTime,
    },
    Decode, Reader, SliceReader, Tag, TagNumber, Tagged,
};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, HashSet};

pub const MAX_REVOKED_ENTRIES: usize = super::crl_delta_freshness_guard::MAX_SERIALS;
pub const MAX_WIRE_BYTES: u64 = super::crl_size_fetch_guard::MAX_DOWNLOAD_BYTES;
const MAX_UNIX_SECS: i64 = 253_402_300_799;
const PERMISSION: &str = "security.write";

/// Only fixed diagnostic codes implement Debug.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    Revoked,
    Compromised,
    Unknown,
    Forbidden,
    InvalidPolicy,
    InvalidClock,
    WireSize,
    EntryLimit,
    Capacity,
    Malformed,
    InvalidWindow,
    Future,
    Expired,
    InvalidNumber,
    NumberRollback,
    UpdateRollback,
    MissingBase,
    WrongBase,
}

impl From<der::Error> for Denial {
    fn from(_: der::Error) -> Self {
        Self::Malformed
    }
}

/// The CA issuance generation is independent of the operator's session.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Generation(pub u64);

#[derive(Clone)]
pub struct Binding {
    tenant_id: i64,
    ca_id: i64,
    generation: Generation,
    issuer_spki_sha256: CtOutput<Sha256>,
}

impl Binding {
    /// Hash the complete DER SubjectPublicKeyInfo of the verified signing key.
    pub fn new(
        tenant_id: i64,
        ca_id: i64,
        generation: Generation,
        issuer_spki_sha256: [u8; 32],
    ) -> Result<Self, Denial> {
        let pin = CtOutput::<Sha256>::new(issuer_spki_sha256.into());
        if tenant_id <= 0
            || ca_id <= 0
            || generation == Generation(0)
            || pin == CtOutput::new([0; 32].into())
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            ca_id,
            generation,
            issuer_spki_sha256: pin,
        })
    }

    fn matches(&self, other: &Self) -> bool {
        (self.tenant_id == other.tenant_id)
            & (self.ca_id == other.ca_id)
            & (self.generation == other.generation)
            & (self.issuer_spki_sha256 == other.issuer_spki_sha256)
    }
}

/// Authenticated CA status, independent of individual revoked certificates.
#[derive(Clone, Copy)]
pub enum Status {
    Good,
    Unknown,
    Revoked,
    Compromised,
}

/// Supply the verified signer's binding and the complete signed CertificateList.
/// Never copy the configured pin into a response without authenticating it.
#[derive(Clone, Copy)]
pub struct VerifiedCrl<'a> {
    pub binding: &'a Binding,
    pub status: Status,
    pub der: &'a [u8],
}

/// Inclusive per-list limits. Both must be positive and within the hard caps.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_revoked_entries: usize,
    pub max_wire_bytes: u64,
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_REVOKED_ENTRIES).contains(&self.max_revoked_entries)
            || !(1..=MAX_WIRE_BYTES).contains(&self.max_wire_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

// Sealed principal facts for a tenant-wide CRL update. The canonical
// PERM_CLASSES assigns security.write exclusively to security.
struct Access<'a> {
    user: (i64, u64),
    admin: (i64, u64),
    domain: Option<i64>,
    admin_scope: Option<i64>,
    direct: bool,
    unconfined: bool,
    roles: usize,
    sod: Option<&'a BTreeSet<String>>,
}

impl Access<'_> {
    fn require_direct_user(
        self,
        tenant: i64,
        permitted: impl FnOnce(&str, bool) -> bool,
    ) -> Result<(), Denial> {
        let expected = "security";
        if self.domain != Some(tenant)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.direct
            || self.user.0 <= 0
            || self.user.1 == 0
            || self.user != self.admin
            || !self.unconfined
            || self.roles == 0
            || self.sod.is_none()
            || self
                .sod
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
        {
            return Err(Denial::Forbidden);
        }
        // Another role could be the only unconfined assignment.
        if !permitted(PERMISSION, self.roles > 1 || self.admin_scope.is_none()) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

// Zero-extended nonnegative INTEGERs retain all 20 octets (RFC 5280 §5.2.3).
type Number = [u8; 20];

#[derive(Clone, Copy)]
struct Update {
    number: Number,
    this_update: i64,
    next_update: i64,
    entries: usize,
    bytes: u64,
}

impl Update {
    fn check(&self, policy: Policy, now: i64) -> Result<(), Denial> {
        if self.bytes > policy.max_wire_bytes {
            return Err(Denial::WireSize);
        }
        if self.entries > policy.max_revoked_entries {
            return Err(Denial::EntryLimit);
        }
        if self.next_update <= self.this_update {
            return Err(Denial::InvalidWindow);
        }
        if self.this_update > now {
            return Err(Denial::Future);
        }
        if now >= self.next_update {
            return Err(Denial::Expired);
        }
        Ok(())
    }
}

struct Chain {
    base: Update,
    latest: Update,
}

pub struct CrlIssuerPinGuard {
    expected: Binding,
    terminal: Option<Denial>,
    last_now: i64,
    chain: Option<Chain>,
}

impl CrlIssuerPinGuard {
    pub fn new(expected: Binding) -> Self {
        Self {
            expected,
            terminal: None,
            last_now: 0,
            chain: None,
        }
    }

    /// Deliver trusted CA events even without a clock, CRL or principals.
    /// The first matching terminal event permanently blocks this generation.
    pub fn observe(&mut self, binding: &Binding, status: Status) -> Result<(), Denial> {
        if !self.expected.matches(binding) {
            return Err(Denial::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match status {
            Status::Good => return Ok(()),
            Status::Unknown => return Err(Denial::Unknown),
            Status::Revoked => Denial::Revoked,
            Status::Compromised => Denial::Compromised,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Admit a new complete CRL or cumulative delta with security.write.
    /// Supply live principals from the same request and trusted Unix seconds.
    /// Never reuse an admission.
    pub fn admit(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        crl: VerifiedCrl<'_>,
        policy: Policy,
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate(crl, policy, now, |tenant| {
            Access {
                user: (user.user().get(), user.generation().0),
                admin: (admin.actor().get(), admin.generation().0),
                domain: user.domain_id(),
                admin_scope: admin.enforced_domain_scope(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                sod: admin.sod_enforced().then(|| admin.active_sod_classes()),
            }
            .require_direct_user(tenant, |permission, global| {
                !admin.has_permission("users.impersonate")
                    && admin.require_permission(permission).is_ok()
                    && (!global || admin.global_any(&[permission]))
            })
        })
    }

    fn evaluate(
        &mut self,
        crl: VerifiedCrl<'_>,
        policy: Policy,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.observe(crl.binding, crl.status)?;
        policy.validate()?;
        if !(self.last_now..=MAX_UNIX_SECS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        authorize(self.expected.tenant_id)?;
        // Even a failed freshness check must prevent rollback past expiry.
        self.last_now = now;
        let Parsed {
            update,
            base_number,
            ..
        } = parse(crl.der, policy)?;
        update.check(policy, now)?;
        if let Some(chain) = &self.chain {
            if update.number <= chain.latest.number {
                return Err(Denial::NumberRollback);
            }
            if update.this_update < chain.latest.this_update {
                return Err(Denial::UpdateRollback);
            }
        }
        let base = match base_number {
            None => update,
            Some(number) => {
                let base = self.chain.as_ref().ok_or(Denial::MissingBase)?.base;
                if number != base.number {
                    return Err(Denial::WrongBase);
                }
                base.check(policy, now)?;
                base
            }
        };
        self.chain = Some(Chain {
            base,
            latest: update,
        });
        Ok(())
    }
}

fn time(reader: &mut SliceReader<'_>) -> Result<i64, Denial> {
    let duration = match Tag::peek(reader)? {
        Tag::UtcTime => UtcTime::decode(reader)?.to_unix_duration(),
        Tag::GeneralizedTime => GeneralizedTime::decode(reader)?.to_unix_duration(),
        _ => return Err(Denial::InvalidWindow),
    };
    i64::try_from(duration.as_secs()).map_err(|_| Denial::InvalidWindow)
}

fn number(value: &[u8]) -> Result<Number, Denial> {
    let integer = AnyRef::from_der(value)?;
    if integer.value().len() > 20 {
        return Err(Denial::InvalidNumber);
    }
    let magnitude = integer.decode_as::<UintRef<'_>>()?;
    let mut result = [0; 20];
    for (out, byte) in result
        .iter_mut()
        .rev()
        .zip(magnitude.as_bytes().iter().rev())
    {
        *out = *byte;
    }
    Ok(result)
}

fn read_extension<'a>(
    reader: &mut SliceReader<'a>,
) -> Result<(ObjectIdentifier, bool, &'a [u8]), Denial> {
    reader.sequence(|extension| {
        let oid = ObjectIdentifier::decode(extension)?;
        let critical = Option::<bool>::decode(extension)?;
        // DER omits DEFAULT FALSE.
        if critical == Some(false) {
            return Err(Denial::Malformed);
        }
        let value = <&OctetStringRef>::decode(extension)?.as_bytes();
        Ok((oid, critical.is_some(), value))
    })
}

fn extensions(reader: &mut SliceReader<'_>) -> Result<(Number, Option<Number>), Denial> {
    let mut current = None;
    let mut base = None;
    while !reader.is_finished() {
        let (oid, critical, value) = read_extension(reader)?;
        // RFC 5280 §§5.2.3–5.2.4, cRLNumber and deltaCRLIndicator.
        match oid.as_bytes() {
            [0x55, 0x1d, 20] if current.is_none() && !critical => current = Some(number(value)?),
            [0x55, 0x1d, 27] if base.is_none() && critical => base = Some(number(value)?),
            [0x55, 0x1d, 20 | 27] => return Err(Denial::InvalidNumber),
            // issuingDistributionPoint can declare an indirect or partial CRL.
            // RFC 5280 §5.2.5 requires it to be critical, which we do not support.
            [0x55, 0x1d, 28] => return Err(Denial::Malformed),
            _ if critical => return Err(Denial::Malformed),
            _ => {}
        }
    }
    Ok((current.ok_or(Denial::InvalidNumber)?, base))
}

fn entry_extensions(reader: &mut SliceReader<'_>) -> Result<bool, Denial> {
    let mut reason = None;
    loop {
        let (oid, critical, value) = read_extension(reader)?;
        // certificateIssuer belongs only on indirect CRLs.
        if critical || oid.as_bytes() == [0x55, 0x1d, 29] {
            return Err(Denial::Malformed);
        }
        if oid.as_bytes() == [0x55, 0x1d, 21] {
            // RFC 5280 §5.3.1 defines a single DER ENUMERATED, skipping 7.
            match value {
                [0x0a, 1, code @ (0..=6 | 8..=10)] if reason.is_none() => reason = Some(*code),
                _ => return Err(Denial::Malformed),
            }
        }
        if reader.is_finished() {
            return Ok(reason == Some(8));
        }
    }
}

// Direct lists only. Borrow canonical serials for this admission only.
// Charge the next entry before decoding it or growing the set.
fn entries<'a>(
    reader: &mut SliceReader<'a>,
    limit: usize,
) -> Result<(HashSet<&'a [u8]>, bool), Denial> {
    let mut seen = HashSet::new();
    let mut has_removal = false;
    if reader.is_finished() {
        return Err(Denial::Malformed);
    }
    while !reader.is_finished() {
        if seen.len() >= limit {
            return Err(Denial::EntryLimit);
        }
        reader.sequence(|entry| {
            let integer = AnyRef::decode(entry)?;
            if integer.value().len() > 20 {
                return Err(Denial::Malformed);
            }
            let serial = integer.decode_as::<UintRef<'_>>()?.as_bytes();
            if serial == [0] {
                return Err(Denial::Malformed);
            }
            time(entry)?;
            if !entry.is_finished() {
                has_removal |= entry.sequence(entry_extensions)?;
            }
            seen.try_reserve(1).map_err(|_| Denial::Capacity)?;
            // Match raw_serial() including canonical DER sign padding.
            if !seen.insert(integer.value()) {
                return Err(Denial::Malformed);
            }
            Ok(())
        })?;
    }
    Ok((seen, has_removal))
}

struct Parsed<'a> {
    update: Update,
    base_number: Option<Number>,
    issuer: &'a [u8],
    serials: HashSet<&'a [u8]>,
}

/// Check a signature-verified full direct list for one certificate. The caller
/// authenticates the signing key and distribution scope before trusting a hit.
pub(crate) fn check_complete(
    der: &[u8],
    issuer_der: &[u8],
    raw_serial: &[u8],
    now: i64,
) -> Result<(Number, i64), Denial> {
    let policy = Policy {
        max_revoked_entries: MAX_REVOKED_ENTRIES,
        max_wire_bytes: MAX_WIRE_BYTES,
    };
    let list = parse(der, policy)?;
    if list.base_number.is_some() || list.issuer != AnyRef::from_der(issuer_der)?.value() {
        return Err(Denial::Malformed);
    }
    list.update.check(policy, now)?;
    if now - list.update.this_update > super::crl_delta_freshness_guard::MAX_AGE_SECS {
        return Err(Denial::Expired);
    }
    if list.serials.contains(raw_serial) {
        return Err(Denial::Revoked);
    }
    Ok((list.update.number, list.update.this_update))
}

fn parse(der: &[u8], policy: Policy) -> Result<Parsed<'_>, Denial> {
    let bytes = u64::try_from(der.len()).map_err(|_| Denial::WireSize)?;
    if !(1..=policy.max_wire_bytes).contains(&bytes) {
        return Err(Denial::WireSize);
    }
    AnyRef::from_der(der)?.sequence(|list| {
        let tbs = AnyRef::decode(list)?;
        let algorithm = <&SequenceRef>::decode(list)?;
        let signature = BitStringRef::decode(list)?;
        if algorithm.as_bytes().is_empty() || signature.as_bytes().is_none_or(<[u8]>::is_empty) {
            return Err(Denial::Malformed);
        }
        tbs.sequence(|fields| {
            if u8::decode(fields)? != 1 || <&SequenceRef>::decode(fields)? != algorithm {
                return Err(Denial::Malformed);
            }
            let issuer = <&SequenceRef>::decode(fields)?.as_bytes();
            if issuer.is_empty() {
                return Err(Denial::Malformed);
            }
            let this_update = time(fields)?;
            let next_update = time(fields)?;
            let (serials, has_removal) = if Tag::peek(fields)? == Tag::Sequence {
                fields.sequence(|r| entries(r, policy.max_revoked_entries))?
            } else {
                (HashSet::new(), false)
            };
            let wrapper = AnyRef::decode(fields)?;
            let explicit = Tag::ContextSpecific {
                constructed: true,
                number: TagNumber(0),
            };
            if wrapper.tag() != explicit {
                return Err(Denial::Malformed);
            }
            let (number, base) = AnyRef::from_der(wrapper.value())?.sequence(extensions)?;
            // removeFromCRL is a delta instruction, never a complete-list revocation.
            if has_removal && base.is_none() {
                return Err(Denial::Malformed);
            }
            Ok(Parsed {
                update: Update {
                    number,
                    this_update,
                    next_update,
                    entries: serials.len(),
                    bytes,
                },
                base_number: base,
                issuer,
                serials,
            })
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::Encode;
    use proptest::{prelude::*, test_runner::RngSeed};
    use std::time::Duration;
    use Denial::*;

    const POLICY: Policy = Policy {
        max_revoked_entries: MAX_REVOKED_ENTRIES,
        max_wire_bytes: MAX_WIRE_BYTES,
    };
    const INVALID: Policy = Policy {
        max_wire_bytes: 0,
        ..POLICY
    };
    const PIN: [u8; 32] = [42; 32];
    const ISSUER: &[u8] = b"\x30\x0c\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01X";

    fn binding() -> Binding {
        Binding::new(7, 3, Generation(2), PIN).unwrap()
    }

    fn guard() -> CrlIssuerPinGuard {
        CrlIssuerPinGuard::new(binding())
    }

    fn wrap(tag: Tag, bytes: &[u8]) -> Vec<u8> {
        AnyRef::new(tag, bytes).unwrap().to_der().unwrap()
    }

    fn utc(seconds: u64) -> Vec<u8> {
        UtcTime::from_unix_duration(Duration::from_secs(seconds))
            .unwrap()
            .to_der()
            .unwrap()
    }

    fn extension(id: u8, critical: bool, integer: &[u8]) -> Vec<u8> {
        let mut data = vec![6, 3, 0x55, 0x1d, id];
        if critical {
            data.extend([1, 1, 0xff]);
        }
        data.extend(wrap(Tag::OctetString, &wrap(Tag::Integer, integer)));
        wrap(Tag::Sequence, &data)
    }

    fn list(times: &[u8], serials: &[u8], extensions: &[u8]) -> Vec<u8> {
        let mut entries = Vec::new();
        for serial in serials {
            let mut entry = serial.to_der().unwrap();
            entry.extend(utc(0));
            entries.extend(wrap(Tag::Sequence, &entry));
        }
        list_with_entries(times, &entries, extensions)
    }

    // Synthetic CertificateList framing. Signature verification is upstream.
    fn list_with_entries(times: &[u8], entries: &[u8], extensions: &[u8]) -> Vec<u8> {
        let algorithm = [0x30, 5, 6, 3, 0x2b, 0x65, 0x70];
        let mut tbs = vec![2, 1, 1];
        tbs.extend(algorithm);
        tbs.extend(ISSUER);
        tbs.extend(times);
        if !entries.is_empty() {
            tbs.extend(wrap(Tag::Sequence, entries));
        }
        let explicit = Tag::ContextSpecific {
            constructed: true,
            number: TagNumber(0),
        };
        tbs.extend(wrap(explicit, &wrap(Tag::Sequence, extensions)));
        let mut outer = wrap(Tag::Sequence, &tbs);
        outer.extend(algorithm);
        outer.extend([3, 2, 0, 1]);
        wrap(Tag::Sequence, &outer)
    }

    fn crl(number: u8, base: Option<u8>, start: u64, end: u64, serials: &[u8]) -> Vec<u8> {
        let mut extensions = extension(20, false, &[number]);
        if let Some(base) = base {
            extensions.extend(extension(27, true, &[base]));
        }
        list(&[utc(start), utc(end)].concat(), serials, &extensions)
    }

    fn check(
        guard: &mut CrlIssuerPinGuard,
        der: &[u8],
        policy: Policy,
        now: i64,
    ) -> Result<(), Denial> {
        let evidence = VerifiedCrl {
            binding: &binding(),
            status: Status::Good,
            der,
        };
        guard.evaluate(evidence, policy, now, |tenant| {
            assert_eq!(tenant, 7);
            Ok(())
        })
    }

    #[test]
    fn binding_precedes_both_observation_and_disclosure() {
        for (tenant, ca, generation, pin) in [
            (0, 3, 2, PIN),
            (-1, 3, 2, PIN),
            (7, 0, 2, PIN),
            (7, -1, 2, PIN),
            (7, 3, 0, PIN),
            (7, 3, 2, [0; 32]),
        ] {
            assert!(matches!(
                Binding::new(tenant, ca, Generation(generation), pin),
                Err(InvalidBinding)
            ));
        }
        let mut other_pin = PIN;
        other_pin[31] ^= 1;
        for other in [
            Binding::new(8, 3, Generation(2), PIN).unwrap(),
            Binding::new(7, 4, Generation(2), PIN).unwrap(),
            Binding::new(7, 3, Generation(3), PIN).unwrap(),
            Binding::new(7, 3, Generation(2), other_pin).unwrap(),
        ] {
            let mut g = guard();
            assert_eq!(g.observe(&other, Status::Compromised), Err(BindingMismatch));
            assert_eq!(g.observe(&binding(), Status::Unknown), Err(Unknown));
            assert_eq!(g.observe(&binding(), Status::Good), Ok(()));
            assert_eq!(g.observe(&binding(), Status::Revoked), Err(Revoked));
            assert_eq!(g.observe(&other, Status::Good), Err(BindingMismatch));
        }
    }

    #[test]
    fn terminal_events_are_clockless_and_precede_every_admission_check() {
        for (status, reason) in [
            (Status::Revoked, Revoked),
            (Status::Compromised, Compromised),
        ] {
            for now in [-1, 0, 99, i64::MAX] {
                let mut g = guard();
                let der = crl(1, None, 0, 200, &[]);
                check(&mut g, &der, POLICY, 100).unwrap();
                let bad = VerifiedCrl {
                    binding: &binding(),
                    status,
                    der: &[],
                };
                assert_eq!(
                    g.evaluate(bad, INVALID, now, |_| unreachable!()),
                    Err(reason)
                );
                assert_eq!(g.observe(&binding(), Status::Unknown), Err(reason));
                assert_eq!(check(&mut g, &der, POLICY, -1), Err(reason));
                assert_eq!(
                    check(&mut g, &crl(2, None, 100, 200, &[]), POLICY, 100),
                    Err(reason)
                );
                assert_eq!(g.last_now, 100);
                assert_eq!(check(&mut guard(), &der, POLICY, 100), Ok(()));
            }
        }
    }

    #[test]
    fn no_clock_poison_from_policy_clock_or_authorization_errors() {
        let mut g = guard();
        let der = crl(1, None, 0, 200, &[]);
        let evidence = VerifiedCrl {
            binding: &binding(),
            status: Status::Good,
            der: &der,
        };
        for policy in [
            INVALID,
            Policy {
                max_wire_bytes: MAX_WIRE_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_revoked_entries: 0,
                ..POLICY
            },
            Policy {
                max_revoked_entries: MAX_REVOKED_ENTRIES + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                g.evaluate(evidence, policy, 150, |_| unreachable!()),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, MAX_UNIX_SECS + 1, i64::MAX] {
            assert_eq!(
                g.evaluate(evidence, POLICY, now, |_| unreachable!()),
                Err(InvalidClock)
            );
        }
        assert_eq!(
            g.evaluate(evidence, POLICY, 150, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(check(&mut g, &der, POLICY, 0), Ok(()));
    }

    #[test]
    fn successive_deltas_always_name_the_latest_complete_crl() {
        let mut g = guard();
        let mut apply = |n, base, start| check(&mut g, &crl(n, base, start, 200, &[]), POLICY, 110);
        assert_eq!(apply(11, Some(10), 110), Err(MissingBase));
        assert_eq!(apply(10, None, 100), Ok(()));
        assert_eq!(apply(11, Some(10), 110), Ok(()));
        for base in [None, Some(10)] {
            assert_eq!(apply(10, base, 110), Err(NumberRollback));
            assert_eq!(apply(11, base, 110), Err(NumberRollback));
            assert_eq!(apply(12, base, 109), Err(UpdateRollback));
        }
        for wrong in [9, 11, 12] {
            assert_eq!(apply(12, Some(wrong), 110), Err(WrongBase));
        }
        assert_eq!(apply(12, Some(10), 110), Ok(()));
        assert_eq!(apply(14, None, 110), Ok(()));
        assert_eq!(apply(15, Some(10), 110), Err(WrongBase));
        assert_eq!(apply(15, Some(14), 110), Ok(()));
    }

    #[test]
    fn half_open_windows_and_expiry_rollback_apply_to_base_and_delta() {
        let mut g = guard();
        let base = crl(1, None, 100, 120, &[]);
        assert_eq!(check(&mut g, &base, POLICY, 99), Err(Future));
        assert_eq!(check(&mut g, &base, POLICY, 100), Ok(()));
        for end in [109, 110] {
            assert_eq!(
                check(&mut g, &crl(2, Some(1), 110, end, &[]), POLICY, 110),
                Err(InvalidWindow)
            );
        }
        assert_eq!(
            check(&mut g, &crl(2, Some(1), 110, 119, &[]), POLICY, 119),
            Err(Expired)
        );
        let delta = crl(2, Some(1), 110, 160, &[]);
        assert_eq!(check(&mut g, &delta, POLICY, 118), Err(InvalidClock));
        assert_eq!(check(&mut g, &delta, POLICY, 119), Ok(()));
        let next = crl(3, Some(1), 120, 160, &[]);
        assert_eq!(check(&mut g, &next, POLICY, 120), Err(Expired));
        assert_eq!(check(&mut g, &next, POLICY, 119), Err(InvalidClock));
        assert_eq!(
            check(&mut g, &crl(3, None, 120, 160, &[]), POLICY, 120),
            Ok(())
        );
    }

    #[test]
    fn actual_counts_and_wire_limits_are_inclusive_and_rechecked_for_the_base() {
        let mut g = guard();
        let base = crl(1, None, 0, 100, &[1, 255]);
        let delta = crl(2, Some(1), 0, 100, &[]);
        let exact = Policy {
            max_wire_bytes: base.len() as u64,
            max_revoked_entries: 2,
        };
        let small = Policy {
            max_wire_bytes: exact.max_wire_bytes - 1,
            ..exact
        };
        let few = Policy {
            max_revoked_entries: 1,
            ..exact
        };
        assert_eq!(check(&mut g, &[], exact, 0), Err(WireSize));
        assert_eq!(check(&mut g, &base, small, 0), Err(WireSize));
        assert_eq!(check(&mut g, &base, few, 0), Err(EntryLimit));
        assert_eq!(check(&mut g, &base, exact, 0), Ok(()));
        assert!(delta.len() < base.len());
        assert_eq!(check(&mut g, &delta, small, 0), Err(WireSize));
        assert_eq!(check(&mut g, &delta, few, 0), Err(EntryLimit));
        assert_eq!(check(&mut g, &delta, exact, 0), Ok(()));
    }

    #[test]
    fn numbers_use_the_full_nonnegative_der_range_without_truncation() {
        let mut g = guard();
        let times = [utc(0), utc(10)].concat();
        let mut apply = |n: &[u8], base: Option<&[u8]>| {
            let mut exts = extension(20, false, n);
            if let Some(base) = base {
                exts.extend(extension(27, true, base));
            }
            check(&mut g, &list(&times, &[], &exts), POLICY, 0)
        };
        for invalid in [&[][..], &[0x80], &[0, 1], &[1; 21]] {
            assert!(apply(invalid, None).is_err());
        }
        // An explicitly encoded zero is distinct from a missing extension.
        assert_eq!(apply(&[0], None), Ok(()));
        assert_eq!(apply(&[0, 128], Some(&[0])), Ok(()));
        let mut high = [1; 20];
        assert_eq!(apply(&high, None), Ok(()));
        let old = high;
        high[0] = 2;
        assert_eq!(apply(&high, Some(&[1; 19])), Err(WrongBase));
        assert_eq!(apply(&high, Some(&old)), Ok(()));
        assert_eq!(apply(&old, None), Err(NumberRollback));
    }

    #[test]
    fn incomplete_ambiguous_and_malformed_lists_fail_closed() {
        let mut g = guard();
        let times = [utc(0), utc(100)].concat();
        let n = extension(20, false, &[3]);
        let d = extension(27, true, &[2]);
        for exts in [
            vec![],
            d.clone(),
            extension(20, true, &[3]),
            [n.clone(), n.clone()].concat(),
            [n.clone(), d.clone(), d].concat(),
            [n.clone(), extension(27, false, &[2])].concat(),
            [n.clone(), extension(99, true, &[1])].concat(),
        ] {
            assert!(check(&mut g, &list(&times, &[], &exts), POLICY, 0).is_err());
        }
        assert_eq!(
            check(&mut g, &list(&utc(0), &[], &n), POLICY, 0),
            Err(InvalidWindow)
        );
        for serials in [&[0][..], &[1, 1]] {
            assert_eq!(
                check(&mut g, &list(&times, serials, &n), POLICY, 0),
                Err(Malformed)
            );
        }
        let mut der = list(&times, &[1], &n);
        for end in 0..der.len() {
            assert!(check(&mut g, &der[..end], POLICY, 0).is_err());
        }
        der.push(0);
        assert_eq!(check(&mut g, &der, POLICY, 0), Err(Malformed));
        assert_eq!(check(&mut g, &crl(1, None, 0, 100, &[]), POLICY, 0), Ok(()));
    }

    #[test]
    fn indirect_crl_cannot_advance_the_direct_list_number() {
        let mut g = guard();
        let times = [utc(0), utc(100)].concat();
        let number = extension(20, false, &[1]);
        for critical in [false, true] {
            let mut idp = vec![6, 3, 0x55, 0x1d, 28];
            if critical {
                idp.extend([1, 1, 0xff]);
            }
            // IssuingDistributionPoint with indirectCRL [4] TRUE.
            idp.extend(wrap(Tag::OctetString, b"\x30\x03\x84\x01\xff"));
            let extensions = [number.clone(), wrap(Tag::Sequence, &idp)].concat();
            let der = list(&times, &[], &extensions);
            assert_eq!(check(&mut g, &der, POLICY, 0), Err(Malformed));
        }
        let direct = list(&times, &[], &number);
        assert_eq!(check(&mut g, &direct, POLICY, 0), Ok(()));
    }

    #[test]
    fn generalized_time_keeps_the_exclusive_deadline() {
        let start = 2_524_608_000;
        let times = [
            wrap(Tag::GeneralizedTime, b"20500101000000Z"),
            wrap(Tag::GeneralizedTime, b"20500101000001Z"),
        ]
        .concat();
        let der = list(&times, &[], &extension(20, false, &[1]));
        assert_eq!(check(&mut guard(), &der, POLICY, start), Ok(()));
        assert_eq!(check(&mut guard(), &der, POLICY, start + 1), Err(Expired));
    }

    fn reason(code: u8) -> Vec<u8> {
        vec![0x30, 10, 6, 3, 0x55, 0x1d, 21, 4, 3, 0x0a, 1, code]
    }

    #[test]
    fn remove_from_crl_requires_a_delta_and_cannot_advance_a_complete_list() {
        let entry = |serial: u8, code: u8| {
            let mut data = serial.to_der().unwrap();
            data.extend(utc(0));
            data.extend(wrap(Tag::Sequence, &reason(code)));
            wrap(Tag::Sequence, &data)
        };
        let times = [utc(0), utc(100)].concat();
        let base = list_with_entries(&times, &entry(1, 6), &extension(20, false, &[1]));
        let changes = [entry(1, 8), entry(2, 1)].concat();
        let number = extension(20, false, &[2]);
        let invalid = list_with_entries(&times, &changes, &number);
        let mut g = guard();
        assert_eq!(check(&mut g, &base, POLICY, 0), Ok(()));
        assert_eq!(check_complete(&base, ISSUER, &[1], 0), Err(Revoked));
        assert_eq!(check(&mut g, &invalid, POLICY, 0), Err(Malformed));
        assert_eq!(check_complete(&invalid, ISSUER, &[1], 0), Err(Malformed));
        let delta = [number, extension(27, true, &[1])].concat();
        let valid = list_with_entries(&times, &changes, &delta);
        assert_eq!(check(&mut g, &valid, POLICY, 0), Ok(()));
    }

    #[test]
    fn direct_entries_refuse_indirect_critical_and_malformed_extensions() {
        let count = |extensions: &[u8]| {
            let mut entry = vec![2, 1, 1];
            entry.extend(utc(0));
            entry.extend(wrap(Tag::Sequence, extensions));
            let encoded = wrap(Tag::Sequence, &entry);
            entries(&mut SliceReader::new(&encoded).unwrap(), 1).map(|(set, _)| set.len())
        };
        assert_eq!(count(&extension(99, false, &[1])), Ok(1));
        for bad in [
            vec![],
            vec![1],
            extension(21, false, &[8]),
            reason(7),
            reason(11),
            [reason(1), reason(8)].concat(),
            extension(29, false, &[1]),
            extension(99, true, &[1]),
        ] {
            assert_eq!(count(&bad), Err(Malformed));
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_0000_5280),
            ..ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_der_and_extension_bodies_cannot_corrupt_the_chain(
            bytes in proptest::collection::vec(any::<u8>(), 0..512),
        ) {
            let base = crl(3, None, 0, 100, &[1]);
            let delta = crl(4, Some(3), 0, 100, &[]);
            let nested = list(&[utc(0), utc(100)].concat(), &[1], &bytes);
            for candidate in [&bytes, &nested] {
                let mut g = guard();
                prop_assert_eq!(check(&mut g, &base, POLICY, 0), Ok(()));
                if check(&mut g, candidate, POLICY, 0).is_err() {
                    prop_assert_eq!(check(&mut g, &delta, POLICY, 0), Ok(()));
                }
            }
        }
    }

    #[test]
    fn tenant_and_single_security_class_must_match_before_permission_lookup() {
        let security = BTreeSet::from(["security".into()]);
        let access = || Access {
            user: (1, 2),
            admin: (1, 2),
            domain: Some(7),
            admin_scope: Some(7),
            direct: true,
            unconfined: true,
            roles: 1,
            sod: Some(&security),
        };
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let wrong = BTreeSet::from(["security.write".into()]);
        for invalid in [
            Access {
                sod: None,
                ..access()
            },
            Access {
                sod: Some(&mixed),
                ..access()
            },
            Access {
                sod: Some(&wrong),
                ..access()
            },
            Access {
                domain: None,
                ..access()
            },
            Access {
                domain: Some(8),
                ..access()
            },
            Access {
                admin_scope: Some(8),
                ..access()
            },
            Access {
                user: (1, 0),
                admin: (1, 0),
                ..access()
            },
            Access {
                admin: (1, 3),
                ..access()
            },
            Access {
                admin: (2, 2),
                ..access()
            },
            Access {
                direct: false,
                ..access()
            },
            Access {
                unconfined: false,
                ..access()
            },
            Access {
                roles: 0,
                ..access()
            },
        ] {
            assert_eq!(
                invalid.require_direct_user(7, |_, _| unreachable!()),
                Err(Forbidden)
            );
        }
        for permission in ["users.impersonate", "security.write.more", "security", "*"] {
            assert_eq!(
                access().require_direct_user(7, |p, _| p == permission),
                Err(Forbidden)
            );
        }
        let scoped = |p: &str, global: bool| p == "security.write" && !global;
        assert_eq!(access().require_direct_user(7, scoped), Ok(()));
        for restricted in [
            Access {
                roles: 2,
                ..access()
            },
            Access {
                admin_scope: None,
                ..access()
            },
        ] {
            assert_eq!(restricted.require_direct_user(7, scoped), Err(Forbidden));
        }
        let multi = Access {
            roles: 2,
            ..access()
        };
        assert_eq!(
            multi.require_direct_user(7, |p, global| global && p == "security.write"),
            Ok(())
        );
    }
}
