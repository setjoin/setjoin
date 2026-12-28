//! RFC 5280 §4.2.1.12 purpose restriction on an authenticated leaf-first DER
//! path. The leaf must name the operation. Every CA, including the pinned
//! anchor, can narrow it. An absent CA EKU imposes no restriction.
//!
//! The path verifier still owns signatures, trust, KeyUsage, path length,
//! identity, other critical extensions and revocation for the same bytes.
//! Serialize checks and trusted observations per anchor generation. Restore
//! the policy floor, clock and terminal evidence before reuse after restart.
#![forbid(unsafe_code)]

use der::{
    asn1::{AnyRef, ObjectIdentifier, OctetStringRef},
    Decode, Reader, SliceReader, Tag, TagNumber, Tagged,
};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;
use x509_parser::{
    asn1_rs::oid, certificate::X509Certificate, oid_registry as ids, x509::X509Version,
};

pub use crate::ca_chain_depth_guard::{MAX_CERT_DER_BYTES, MAX_CHAIN_LEN};
pub use crate::ocsp_responder_pin_guard::Generation;
pub use crate::x509_eku_purpose_pin_guard::MAX_EKUS;

const MAX_UNIX_SECS: i64 = 253_402_300_799;
const MAX_EKU_BYTES: usize = 1024;
type Pin = CtOutput<Sha256>;

/// Only fixed codes are printable. Neither inputs nor state implement Debug.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    Unknown,
    InvalidPolicy,
    InvalidClock,
    InvalidLength,
    InvalidCertificate,
    InvalidWindow,
    InvalidIssuer,
    Cycle,
    ExtendedKeyUsage,
    TooManyEkus,
    DuplicateEku,
    AnyExtendedKeyUsage,
    PurposeMismatch,
    Capacity,
}

impl From<der::Error> for Denial {
    fn from(_: der::Error) -> Self {
        Self::InvalidCertificate
    }
}

#[derive(Clone)]
pub struct Binding {
    tenant_id: i64,
    anchor_spki_pin: Pin,
    generation: Generation,
}

impl Binding {
    /// Independently provision SHA-256 of the full DER SubjectPublicKeyInfo.
    pub fn new(
        tenant_id: i64,
        anchor_spki_pin: [u8; 32],
        generation: Generation,
    ) -> Result<Self, Denial> {
        let pin = Pin::new(anchor_spki_pin.into());
        if tenant_id <= 0 || generation == Generation(0) || pin == Pin::new([0; 32].into()) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            anchor_spki_pin: pin,
            generation,
        })
    }

    fn matches(&self, other: &Self) -> bool {
        (self.tenant_id == other.tenant_id)
            & (self.generation == other.generation)
            & (self.anchor_spki_pin == other.anchor_spki_pin)
    }
}

/// Declaration order is increasing precedence. Only Disabled and higher latch.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub enum Status {
    Good,
    Unknown,
    Quarantined,
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Physical path length including leaf and anchor.
    pub max_chain_len: usize,
    /// Per extension, including unrecognized purposes.
    pub max_ekus: usize,
    /// Once enabled, also rejects a wildcard beside an explicit match.
    /// When disabled, a wildcard only removes that CA's own restriction.
    pub ban_any_extended_key_usage: bool,
}

impl Policy {
    pub const STRICT: Self = Self {
        max_chain_len: MAX_CHAIN_LEN,
        max_ekus: MAX_EKUS,
        ban_any_extended_key_usage: true,
    };

    fn validate(self) -> Result<(), Denial> {
        if !(2..=MAX_CHAIN_LEN).contains(&self.max_chain_len)
            || !(1..=MAX_EKUS).contains(&self.max_ekus)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(&mut self, live: Self) {
        self.max_chain_len = self.max_chain_len.min(live.max_chain_len);
        self.max_ekus = self.max_ekus.min(live.max_ekus);
        self.ban_any_extended_key_usage |= live.ban_any_extended_key_usage;
    }
}

/// Trusted anchor status and policy, independent of the submitted chain.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: Status,
    pub policy: Policy,
}

#[derive(Clone, Copy)]
pub enum Purpose {
    ServerAuth = 1,
    ClientAuth = 2,
    EmailProtection = 4,
}

const ALL: u8 =
    Purpose::ServerAuth as u8 | Purpose::ClientAuth as u8 | Purpose::EmailProtection as u8;

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: &'a Binding,
    /// Select from the actual operation, never from the certificate.
    pub purpose: Purpose,
    pub chain: &'a [&'a [u8]],
}

// Security column of admin-identity's private PERM_CLASSES. Shared reads
// are permitted. The catalog parity test guards against drift.
const WRITE: &str = "security.write";
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    WRITE,
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

struct Access<'a> {
    user: (i64, u64),
    admin: (i64, u64),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        // A union of roles cannot prove that the unconfined assignment
        // itself grants the permission in this tenant.
        if !self.direct
            || self.domain != Some(tenant)
            || self.user.0 <= 0
            || self.user.1 == 0
            || self.user != self.admin
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct X509EkuChainIntersectGuard {
    expected: Binding,
    terminal: Status,
    held_floor: Policy,
    last_now: i64,
}

impl X509EkuChainIntersectGuard {
    pub fn new(expected: Binding, floor: Policy) -> Result<Self, Denial> {
        floor.validate()?;
        Ok(Self {
            expected,
            terminal: Status::Good,
            held_floor: floor,
            last_now: 0,
        })
    }

    /// Deliver authenticated events even without a clock, principal or chain.
    /// Success means no terminal latch. Only check evaluates transient status.
    pub fn observe(&mut self, binding: &Binding, status: Status) -> Result<(), Denial> {
        if !self.expected.matches(binding) {
            return Err(Denial::BindingMismatch);
        }
        if status >= Status::Disabled {
            self.terminal = self.terminal.max(status);
        }
        Err(match self.terminal {
            Status::LegalHold => Denial::LegalHold,
            Status::Immutable => Denial::Immutable,
            Status::Locked => Denial::Locked,
            Status::Compromised => Denial::Compromised,
            Status::Revoked => Denial::Revoked,
            Status::Disabled => Denial::Disabled,
            Status::Good | Status::Unknown | Status::Quarantined => return Ok(()),
        })
    }

    /// Tenant-scoped security administration only. Supply trusted Unix seconds.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate(live, request, now, |tenant| {
            Access {
                user: (user.user().get(), user.generation().0),
                admin: (admin.actor().get(), admin.generation().0),
                domain: user.domain_id(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                global: !admin.global_permissions().is_empty(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(tenant)
        })
    }

    fn evaluate(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if !self.expected.matches(request.binding) {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live.binding, live.status)?;
        authorize(self.expected.tenant_id)?;
        match live.status {
            Status::Quarantined => return Err(Denial::Quarantined),
            Status::Unknown => return Err(Denial::Unknown),
            _ => {}
        }
        live.policy.validate()?;
        if !(self.last_now..=MAX_UNIX_SECS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        // A rejected path must not erase a trusted policy tightening or
        // allow rollback to a time before expiry.
        self.held_floor.tighten(live.policy);
        self.last_now = now;
        check_chain(request, self.held_floor, now)
    }
}

fn check_chain(request: Request<'_>, policy: Policy, now: i64) -> Result<(), Denial> {
    use Denial::*;
    if !(2..=policy.max_chain_len).contains(&request.chain.len()) {
        return Err(InvalidLength);
    }
    let mut seen = Vec::new();
    seen.try_reserve(request.chain.len())
        .map_err(|_| Capacity)?;
    let mut parent = None;
    let mut effective = ALL;
    for (index, &der) in request.chain.iter().enumerate().rev() {
        if !(1..=MAX_CERT_DER_BYTES).contains(&der.len()) {
            return Err(InvalidCertificate);
        }
        let cert = crate::certificate::parse(der).map_err(|_| InvalidCertificate)?;
        let pin = Pin::new(Sha256::digest(cert.public_key().raw));
        if pin == Pin::new([0; 32].into()) {
            return Err(InvalidCertificate);
        }
        if seen.is_empty() && pin != request.binding.anchor_spki_pin {
            return Err(BindingMismatch);
        }
        if seen
            .iter()
            .fold(false, |found, prior| found | (prior == &pin))
        {
            return Err(Cycle);
        }
        seen.push(pin);
        if parent.is_some_and(|name| name != cert.issuer().as_raw()) {
            return Err(InvalidIssuer);
        }
        parent = Some(cert.tbs_certificate.subject.as_raw());
        let validity = cert.validity();
        let start = validity.not_before.timestamp();
        let end = validity.not_after.timestamp();
        if start < 0
            || start >= end
            || end > MAX_UNIX_SECS
            || validity.not_before.to_datetime().nanosecond() != 0
            || validity.not_after.to_datetime().nanosecond() != 0
            || !(start..=end).contains(&now)
        {
            return Err(InvalidWindow);
        }
        // Keep inspecting every certificate even when the intersection is
        // already empty. A later wildcard must never restore a lost purpose.
        effective &= purposes(&cert, index == 0, policy)?;
    }
    if effective & request.purpose as u8 == 0 {
        return Err(PurposeMismatch);
    }
    Ok(())
}

pub(crate) fn purposes(
    cert: &X509Certificate<'_>,
    leaf: bool,
    policy: Policy,
) -> Result<u8, Denial> {
    use Denial::*;
    if cert.version() != X509Version::V3
        || cert.issuer().iter_attributes().next().is_none()
        || cert.signature_value.unused_bits != 0
        || cert.signature_value.data.is_empty()
        || cert.public_key().subject_public_key.unused_bits != 0
        || cert.public_key().subject_public_key.data.is_empty()
    {
        return Err(InvalidCertificate);
    }
    let basic = cert
        .get_extension_unique(&ids::OID_X509_EXT_BASIC_CONSTRAINTS)
        .map_err(|_| InvalidCertificate)?;
    match basic {
        None if leaf => {}
        Some(ext) if leaf && ext.value == [0x30, 0] => {}
        Some(ext) if !leaf && ext.critical => {
            let ca = AnyRef::from_der(ext.value)
                .and_then(|seq| {
                    seq.sequence(|r| {
                        let ca = bool::decode(r)?;
                        Option::<u32>::decode(r)?;
                        Ok(ca)
                    })
                })
                .map_err(|_| InvalidIssuer)?;
            if !ca {
                return Err(InvalidIssuer);
            }
        }
        _ => return Err(InvalidIssuer),
    }
    // A noncanonical extension identifier can look absent to a bytewise
    // lookup. Consume the entire signed extensions field, including each
    // wrapper, so a second value or trailing field cannot go unnoticed.
    AnyRef::from_der(cert.tbs_certificate.as_ref())?.sequence(|tbs| {
        while !tbs.is_finished() {
            let field = AnyRef::decode(tbs)?;
            if matches!(
                field.tag(),
                Tag::ContextSpecific {
                    constructed: true,
                    number: TagNumber(3)
                }
            ) {
                return AnyRef::from_der(field.value())?
                    .sequence(|extensions| extension_purposes(extensions, leaf, policy));
            }
        }
        Err(ExtendedKeyUsage)
    })
}

fn extension_purposes(
    extensions: &mut SliceReader<'_>,
    leaf: bool,
    policy: Policy,
) -> Result<u8, Denial> {
    let mut purposes = None;
    while !extensions.is_finished() {
        extensions.sequence(|fields| {
            let id = canonical_oid(fields).ok_or(Denial::InvalidCertificate)?;
            if Option::<bool>::decode(fields)? == Some(false) {
                return Err(Denial::InvalidCertificate);
            }
            let value = <&OctetStringRef>::decode(fields)?.as_bytes();
            if id.as_bytes() == oid!(raw 2.5.29.37) {
                if purposes.is_some() {
                    return Err(Denial::DuplicateEku);
                }
                purposes = Some(decode_eku(value, leaf, policy)?);
            }
            Ok(())
        })?;
    }
    match purposes {
        Some(mask) => Ok(mask),
        None if leaf => Err(Denial::ExtendedKeyUsage),
        None => Ok(ALL),
    }
}

// Non-minimal base-128 arcs could disguise an extension, wildcard or duplicate.
fn canonical_oid(reader: &mut SliceReader<'_>) -> Option<ObjectIdentifier> {
    let id: ObjectIdentifier = ObjectIdentifier::decode(reader).ok()?;
    (ObjectIdentifier::from_arcs(id.arcs()).ok()? == id).then_some(id)
}

// Decode the complete original sequence. Convenience flags collapse duplicates
// and cannot account for unknown OIDs against the inspection budget.
fn decode_eku(value: &[u8], leaf: bool, policy: Policy) -> Result<u8, Denial> {
    use Denial::*;
    if value.len() > MAX_EKU_BYTES {
        return Err(TooManyEkus);
    }
    let seq = AnyRef::from_der(value).map_err(|_| ExtendedKeyUsage)?;
    if seq.tag() != Tag::Sequence || seq.value().is_empty() {
        return Err(ExtendedKeyUsage);
    }
    let mut reader = SliceReader::new(seq.value()).map_err(|_| ExtendedKeyUsage)?;
    let mut seen = Vec::new();
    seen.try_reserve(policy.max_ekus).map_err(|_| Capacity)?;
    let mut mask = 0;
    while !reader.is_finished() {
        if seen.len() == policy.max_ekus {
            return Err(TooManyEkus);
        }
        let id = canonical_oid(&mut reader).ok_or(ExtendedKeyUsage)?;
        if seen.contains(&id) {
            return Err(DuplicateEku);
        }
        seen.push(id);
        let bytes = id.as_bytes();
        if bytes == oid!(raw 2.5.29.37.0) {
            if policy.ban_any_extended_key_usage {
                return Err(AnyExtendedKeyUsage);
            }
            if !leaf {
                mask = ALL;
            }
        } else if bytes == oid!(raw 1.3.6.1.5.5.7.3.1) {
            mask |= Purpose::ServerAuth as u8;
        } else if bytes == oid!(raw 1.3.6.1.5.5.7.3.2) {
            mask |= Purpose::ClientAuth as u8;
        } else if bytes == oid!(raw 1.3.6.1.5.5.7.3.4) {
            mask |= Purpose::EmailProtection as u8;
        }
    }
    Ok(mask)
}

#[cfg(test)]
mod tests {
    use super::{Denial::*, Purpose::*, *};
    use der::{asn1::BitStringRef, Encode, TagNumber};

    const GEN: Generation = Generation(3);
    const SERVER: &str = "1.3.6.1.5.5.7.3.1";
    const CLIENT: &str = "1.3.6.1.5.5.7.3.2";
    const EMAIL: &str = "1.3.6.1.5.5.7.3.4";
    const OTHER: &str = "1.3.6.1.5.5.7.3.3";
    const ANY: &str = "2.5.29.37.0";
    const RELAXED: Policy = Policy {
        ban_any_extended_key_usage: false,
        ..Policy::STRICT
    };

    fn tagged(tag: Tag, bytes: &[u8]) -> Vec<u8> {
        AnyRef::new(tag, bytes).unwrap().to_der().unwrap()
    }

    fn seq(fields: &[&[u8]]) -> Vec<u8> {
        tagged(Tag::Sequence, &fields.concat())
    }

    fn id(value: &str) -> Vec<u8> {
        ObjectIdentifier::new(value).unwrap().to_der().unwrap()
    }

    fn eku(oids: &[&str]) -> Vec<u8> {
        let body: Vec<_> = oids.iter().flat_map(|s| id(s)).collect();
        seq(&[&id("2.5.29.37"), &tagged(Tag::OctetString, &seq(&[&body]))])
    }

    fn name(n: u8) -> Vec<u8> {
        let cn = tagged(Tag::Utf8String, n.to_string().as_bytes());
        seq(&[&tagged(Tag::Set, &seq(&[&id("2.5.4.3"), &cn]))])
    }

    fn spki(n: u8) -> Vec<u8> {
        let key = BitStringRef::from_bytes(&[n; 32])
            .unwrap()
            .to_der()
            .unwrap();
        seq(&[&seq(&[&id("1.3.101.112")]), &key])
    }

    // Synthetic Ed25519 path with placeholder signatures. Key 1 is the
    // anchor and key 4 is the leaf. No fixture grants cryptographic trust.
    fn cert(key: u8, issuer: u8, extensions: &[u8]) -> Vec<u8> {
        let basic = if key == 4 {
            &b"\x30\x00"[..]
        } else {
            &b"\x30\x03\x01\x01\xff"[..]
        };
        let bc = seq(&[
            &id("2.5.29.19"),
            b"\x01\x01\xff",
            &tagged(Tag::OctetString, basic),
        ]);
        let alg = seq(&[&id("1.3.101.112")]);
        let tbs = seq(&[
            b"\xa0\x03\x02\x01\x02",
            &key.to_der().unwrap(),
            &alg,
            &name(issuer),
            &seq(&[b"\x17\x0d700101000000Z", b"\x17\x0d300101000000Z"]),
            &name(key),
            &spki(key),
            &tagged(
                Tag::ContextSpecific {
                    constructed: true,
                    number: TagNumber(3),
                },
                &seq(&[&bc, extensions]),
            ),
        ]);
        seq(&[&tbs, &alg, b"\x03\x02\x00\x01"])
    }

    fn binding() -> Binding {
        Binding::new(7, Sha256::digest(spki(1)).into(), GEN).unwrap()
    }

    fn live(binding: &Binding) -> Live<'_> {
        Live {
            binding,
            status: Status::Good,
            policy: Policy::STRICT,
        }
    }

    fn request<'a>(binding: &'a Binding, chain: &'a [&'a [u8]]) -> Request<'a> {
        Request {
            binding,
            chain,
            purpose: ServerAuth,
        }
    }

    fn permit(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, 7);
        Ok(())
    }

    fn check(chain: &[&[u8]], purpose: Purpose) -> Result<(), Denial> {
        let b = binding();
        X509EkuChainIntersectGuard::new(b.clone(), Policy::STRICT)
            .unwrap()
            .evaluate(
                live(&b),
                Request {
                    purpose,
                    ..request(&b, chain)
                },
                0,
                permit,
            )
    }

    #[test]
    fn every_ca_and_the_leaf_intersect_without_replenishment() {
        let anchor = cert(1, 1, &[]);
        let upper = cert(2, 1, &eku(&[SERVER, EMAIL]));
        let lower = cert(3, 2, &eku(&[CLIENT, EMAIL]));
        let leaf = cert(4, 3, &eku(&[SERVER, CLIENT, EMAIL, OTHER]));
        let path: &[&[u8]] = &[&leaf, &lower, &upper, &anchor];
        assert_eq!(check(path, EmailProtection), Ok(()));
        for purpose in [ServerAuth, ClientAuth] {
            assert_eq!(check(path, purpose), Err(PurposeMismatch));
        }
        let restricted = cert(1, 1, &eku(&[CLIENT]));
        assert_eq!(
            check(&[&leaf, &lower, &upper, &restricted], EmailProtection),
            Err(PurposeMismatch)
        );
        let no_overlap = cert(4, 3, &eku(&[SERVER, CLIENT]));
        for purpose in [ServerAuth, ClientAuth, EmailProtection] {
            assert_eq!(
                check(&[&no_overlap, &lower, &upper, &anchor], purpose),
                Err(PurposeMismatch)
            );
        }
    }

    #[test]
    fn absent_ca_eku_is_neutral_but_leaf_must_name_the_operation() {
        let anchor = cert(1, 1, &[]);
        let ca = cert(2, 1, &[]);
        let cases = [
            (SERVER, ServerAuth),
            (CLIENT, ClientAuth),
            (EMAIL, EmailProtection),
        ];
        for (oid, _) in cases {
            let leaf = cert(4, 2, &eku(&[oid]));
            for (expected, purpose) in cases {
                let result = if oid == expected {
                    Ok(())
                } else {
                    Err(PurposeMismatch)
                };
                assert_eq!(check(&[&leaf, &ca, &anchor], purpose), result);
            }
        }
        assert_eq!(
            check(&[&cert(4, 1, &[]), &anchor], ServerAuth),
            Err(ExtendedKeyUsage)
        );
        assert_eq!(
            check(&[&cert(4, 1, &eku(&[OTHER])), &anchor], ServerAuth),
            Err(PurposeMismatch)
        );
        assert_eq!(
            check(&[&cert(4, 1, &eku(&[SERVER])), &anchor], ServerAuth),
            Ok(())
        );
    }

    #[test]
    fn strict_ban_includes_mixed_extensions_at_every_depth() {
        for rejected in [1, 2, 4] {
            for oids in [&[ANY][..], &[SERVER, ANY], &[ANY, SERVER]] {
                let ext = |key| {
                    if key == rejected {
                        eku(oids)
                    } else {
                        eku(&[SERVER])
                    }
                };
                let leaf = cert(4, 2, &ext(4));
                let ca = cert(2, 1, &ext(2));
                let anchor = cert(1, 1, &ext(1));
                assert_eq!(
                    check(&[&leaf, &ca, &anchor], ServerAuth),
                    Err(AnyExtendedKeyUsage)
                );
            }
        }
    }

    #[test]
    fn tightening_survives_rejection_and_policy_rollback() {
        let b = binding();
        let mut guard = X509EkuChainIntersectGuard::new(b.clone(), RELAXED).unwrap();
        let relaxed = Live {
            policy: RELAXED,
            ..live(&b)
        };
        let root = cert(1, 1, &[]);
        let ca = cert(2, 1, &eku(&[ANY]));
        let leaf = cert(4, 2, &eku(&[SERVER]));
        let chain: &[&[u8]] = &[&leaf, &ca, &root];
        let req = request(&b, chain);
        assert_eq!(guard.evaluate(relaxed, req, 1, permit), Ok(()));
        let restricted = cert(1, 1, &eku(&[CLIENT]));
        assert_eq!(
            guard.evaluate(relaxed, request(&b, &[&leaf, &ca, &restricted]), 1, permit),
            Err(PurposeMismatch)
        );
        let wildcard = cert(4, 1, &eku(&[ANY]));
        assert_eq!(
            guard.evaluate(relaxed, request(&b, &[&wildcard, &root]), 1, permit),
            Err(PurposeMismatch)
        );
        let strict = Policy {
            max_chain_len: 3,
            max_ekus: 1,
            ..Policy::STRICT
        };
        assert_eq!(
            guard.evaluate(
                Live {
                    policy: strict,
                    ..live(&b)
                },
                req,
                2,
                permit
            ),
            Err(AnyExtendedKeyUsage)
        );
        assert_eq!(
            guard.evaluate(relaxed, req, 3, permit),
            Err(AnyExtendedKeyUsage)
        );
        let many = cert(4, 1, &eku(&[SERVER, CLIENT]));
        assert_eq!(
            guard.evaluate(relaxed, request(&b, &[&many, &root]), 3, permit),
            Err(TooManyEkus)
        );
        assert_eq!(
            guard.evaluate(relaxed, request(&b, &[&leaf, &ca, &ca, &root]), 3, permit),
            Err(InvalidLength)
        );
    }

    #[test]
    fn provisioned_floor_and_clock_are_isolated_by_anchor_generation() {
        let old = binding();
        let new = Binding::new(7, Sha256::digest(spki(1)).into(), Generation(4)).unwrap();
        let mut strict = X509EkuChainIntersectGuard::new(old.clone(), Policy::STRICT).unwrap();
        let mut fresh = X509EkuChainIntersectGuard::new(new.clone(), RELAXED).unwrap();
        let root = cert(1, 1, &[]);
        let leaf = cert(4, 1, &eku(&[ANY, SERVER]));
        let path: &[&[u8]] = &[&leaf, &root];
        let old_live = Live {
            policy: RELAXED,
            ..live(&old)
        };
        let new_live = Live {
            policy: RELAXED,
            ..live(&new)
        };
        assert_eq!(
            strict.evaluate(old_live, request(&old, path), 100, permit),
            Err(AnyExtendedKeyUsage)
        );
        assert_eq!(strict.observe(&old, Status::Revoked), Err(Revoked));
        assert_eq!(
            fresh.observe(&old, Status::Compromised),
            Err(BindingMismatch)
        );
        assert_eq!(
            fresh.evaluate(new_live, request(&new, path), 0, permit),
            Ok(())
        );
    }

    #[test]
    fn duplicate_empty_trailing_and_oversized_ekus_fail_closed() {
        let root = cert(1, 1, &[]);
        let leaf = cert(4, 2, &eku(&[SERVER]));
        let one = eku(&[SERVER]);
        for (ext, reason) in [
            ([one.clone(), one].concat(), InvalidCertificate),
            (eku(&[]), ExtendedKeyUsage),
            (eku(&[SERVER, CLIENT, SERVER]), DuplicateEku),
            (eku(&[OTHER, SERVER, OTHER]), DuplicateEku),
        ] {
            assert_eq!(
                check(&[&leaf, &cert(2, 1, &ext), &root], ServerAuth),
                Err(reason)
            );
            assert_eq!(check(&[&cert(4, 1, &ext), &root], ServerAuth), Err(reason));
        }
        let mut ids = id(SERVER);
        for n in 0..MAX_EKUS - 1 {
            ids.extend(id(&format!("1.2.3.{n}")));
        }
        assert_eq!(
            decode_eku(&seq(&[&ids]), true, Policy::STRICT),
            Ok(ServerAuth as u8)
        );
        ids.extend(id(CLIENT));
        assert_eq!(
            decode_eku(&seq(&[&ids]), true, Policy::STRICT),
            Err(TooManyEkus)
        );
        assert_eq!(
            decode_eku(&[0; MAX_EKU_BYTES + 1], false, Policy::STRICT),
            Err(TooManyEkus)
        );
        for value in [
            id(SERVER),
            [seq(&[&id(SERVER)]), vec![0]].concat(),
            seq(&[&id(SERVER), b"\x05\x00"]),
            seq(&[&id(SERVER), b"\x06\x05\x55\x1d\x25\x80\x00"]),
        ] {
            assert_eq!(
                decode_eku(&value, true, Policy::STRICT),
                Err(ExtendedKeyUsage)
            );
        }
    }

    #[test]
    fn malformed_extension_envelopes_cannot_hide_ca_restrictions() {
        let root = cert(1, 1, &[]);
        let leaf = cert(4, 2, &eku(&[SERVER]));
        let client = tagged(Tag::OctetString, &seq(&[&id(CLIENT)]));
        let server = tagged(Tag::OctetString, &seq(&[&id(SERVER)]));
        for malformed in [
            seq(&[b"\x06\x04\x55\x1d\x80\x25", &client]),
            seq(&[&id("2.5.29.37"), &server, &client]),
        ] {
            let ca = cert(2, 1, &malformed);
            assert_eq!(
                check(&[&leaf, &ca, &root], ServerAuth),
                Err(InvalidCertificate)
            );
        }
    }

    #[test]
    fn reject_invalid_bindings_and_check_the_actual_anchor() {
        for bad in [
            Binding::new(0, [1; 32], GEN),
            Binding::new(-1, [1; 32], GEN),
            Binding::new(7, [0; 32], GEN),
            Binding::new(7, [1; 32], Generation(0)),
        ] {
            assert!(matches!(bad, Err(InvalidBinding)));
        }
        let root = cert(1, 1, &[]);
        let leaf = cert(4, 1, &eku(&[SERVER]));
        assert_eq!(
            check(&[&leaf, &cert(2, 2, &[])], ServerAuth),
            Err(BindingMismatch)
        );
        assert_eq!(
            check(&[&leaf, &cert(2, 1, &[]), &root], ServerAuth),
            Err(InvalidIssuer)
        );
        assert_eq!(check(&[&leaf, &root, &root], ServerAuth), Err(Cycle));
        assert_eq!(
            check(&[&cert(2, 1, &eku(&[SERVER])), &root], ServerAuth),
            Err(InvalidIssuer)
        );
        assert_eq!(check(&[&leaf], ServerAuth), Err(InvalidLength));
        assert_eq!(
            check(&[leaf.as_slice(); MAX_CHAIN_LEN + 1], ServerAuth),
            Err(InvalidLength)
        );
        for bad in [&[][..], &[1], &[0; MAX_CERT_DER_BYTES + 1]] {
            assert_eq!(check(&[bad, &root], ServerAuth), Err(InvalidCertificate));
        }
    }

    #[test]
    fn foreign_bindings_neither_disclose_nor_modify_terminal_state() {
        let b = binding();
        let pin = Sha256::digest(spki(1)).into();
        for other in [
            Binding::new(8, pin, GEN).unwrap(),
            Binding::new(7, [5; 32], GEN).unwrap(),
            Binding::new(7, pin, Generation(4)).unwrap(),
        ] {
            let mut guard = X509EkuChainIntersectGuard::new(b.clone(), Policy::STRICT).unwrap();
            let foreign = Live {
                status: Status::Compromised,
                ..live(&other)
            };
            let quarantine = Live {
                status: Status::Quarantined,
                ..live(&b)
            };
            for status in [Status::Good, Status::Revoked] {
                let result = guard.observe(&b, status);
                assert_eq!(
                    guard.evaluate(foreign, request(&b, &[]), -1, |_| unreachable!()),
                    Err(BindingMismatch)
                );
                assert_eq!(
                    guard.evaluate(quarantine, request(&other, &[]), -1, |_| unreachable!()),
                    Err(BindingMismatch)
                );
                assert_eq!(
                    guard.observe(&other, Status::Compromised),
                    Err(BindingMismatch)
                );
                assert_eq!(guard.observe(&b, Status::Good), result);
            }
        }
    }

    #[test]
    fn clockless_evidence_only_escalates_even_with_invalid_requests() {
        let b = binding();
        let mut guard = X509EkuChainIntersectGuard::new(b.clone(), Policy::STRICT).unwrap();
        for (status, reason) in [
            (Status::Disabled, Disabled),
            (Status::Revoked, Revoked),
            (Status::Compromised, Compromised),
            (Status::Locked, Locked),
            (Status::Immutable, Immutable),
            (Status::LegalHold, LegalHold),
        ] {
            let bad = Live {
                status,
                policy: Policy {
                    max_ekus: 0,
                    ..RELAXED
                },
                ..live(&b)
            };
            assert_eq!(
                guard.evaluate(bad, request(&b, &[]), i64::MAX, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(guard.observe(&b, Status::Good), Err(reason));
            assert_eq!(guard.observe(&b, Status::Disabled), Err(reason));
        }
        let mut restored = X509EkuChainIntersectGuard::new(b.clone(), Policy::STRICT).unwrap();
        assert_eq!(restored.observe(&b, Status::Revoked), Err(Revoked));
        assert_eq!(restored.observe(&b, Status::Compromised), Err(Compromised));
        assert_eq!(restored.observe(&b, Status::Revoked), Err(Compromised));
    }

    #[test]
    fn authorization_precedes_transient_status_clock_policy_and_path() {
        let b = binding();
        let mut guard = X509EkuChainIntersectGuard::new(b.clone(), RELAXED).unwrap();
        let req = request(&b, &[]);
        for (status, reason) in [
            (Status::Quarantined, Quarantined),
            (Status::Unknown, Unknown),
            (Status::Good, InvalidPolicy),
        ] {
            let invalid = Live {
                status,
                policy: Policy {
                    max_chain_len: 0,
                    ..Policy::STRICT
                },
                ..live(&b)
            };
            assert_eq!(
                guard.evaluate(invalid, req, -1, |_| Err(Forbidden)),
                Err(Forbidden)
            );
            assert_eq!(guard.evaluate(invalid, req, 0, permit), Err(reason));
        }
        assert_eq!(
            guard.evaluate(live(&b), req, 10, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(guard.last_now, 0);
        assert!(!guard.held_floor.ban_any_extended_key_usage);
    }

    #[test]
    fn invalid_policy_and_time_cannot_raise_the_floor_or_revive_expired_paths() {
        let b = binding();
        let mut guard = X509EkuChainIntersectGuard::new(b.clone(), RELAXED).unwrap();
        let root = cert(1, 1, &[]);
        let leaf = cert(4, 1, &eku(&[ANY, SERVER]));
        let path: &[&[u8]] = &[&leaf, &root];
        let req = request(&b, path);
        let relaxed = Live {
            policy: RELAXED,
            ..live(&b)
        };
        assert_eq!(guard.evaluate(relaxed, req, 1, permit), Ok(()));
        for now in [-1, 0, MAX_UNIX_SECS + 1, i64::MAX] {
            assert_eq!(
                guard.evaluate(live(&b), req, now, permit),
                Err(InvalidClock)
            );
        }
        for (max_chain_len, max_ekus) in [(1, 1), (usize::MAX, 1), (2, 0), (2, usize::MAX)] {
            let policy = Policy {
                max_chain_len,
                max_ekus,
                ..Policy::STRICT
            };
            assert!(matches!(
                X509EkuChainIntersectGuard::new(b.clone(), policy),
                Err(InvalidPolicy)
            ));
            assert_eq!(
                guard.evaluate(Live { policy, ..live(&b) }, req, MAX_UNIX_SECS, permit),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(guard.evaluate(relaxed, req, 1, permit), Ok(()));
        let end = 1_893_456_000;
        assert_eq!(guard.evaluate(relaxed, req, end, permit), Ok(()));
        assert_eq!(
            guard.evaluate(relaxed, req, end + 1, permit),
            Err(InvalidWindow)
        );
        assert_eq!(guard.evaluate(relaxed, req, end, permit), Err(InvalidClock));
    }

    #[test]
    fn security_permissions_match_the_canonical_catalog() {
        let (_, source) = include_str!("../../domains/admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn only_one_unconfined_tenant_security_assignment_can_authorize() {
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from([WRITE.into(), "users.read".into()]);
        let valid = || Access {
            user: (5, 2),
            admin: (5, 2),
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&classes),
            permissions: &permissions,
        };
        assert_eq!(valid().require_direct_user(7), Ok(()));
        let all = SECURITY_PERMISSIONS.iter().map(|p| p.to_string()).collect();
        assert_eq!(
            Access {
                permissions: &all,
                ..valid()
            }
            .require_direct_user(7),
            Ok(())
        );
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let audit = BTreeSet::from(["audit".into()]);
        for bad in [
            Access {
                direct: false,
                ..valid()
            },
            Access {
                user: (0, 2),
                admin: (0, 2),
                ..valid()
            },
            Access {
                user: (5, 0),
                admin: (5, 0),
                ..valid()
            },
            Access {
                admin: (6, 2),
                ..valid()
            },
            Access {
                admin: (5, 3),
                ..valid()
            },
            Access {
                domain: None,
                ..valid()
            },
            Access {
                domain: Some(8),
                ..valid()
            },
            Access {
                admin_scope: None,
                ..valid()
            },
            Access {
                admin_scope: Some(8),
                ..valid()
            },
            Access {
                roles: 0,
                ..valid()
            },
            Access {
                roles: 2,
                ..valid()
            },
            Access {
                unconfined: false,
                ..valid()
            },
            Access {
                global: true,
                ..valid()
            },
            Access {
                classes: None,
                ..valid()
            },
            Access {
                classes: Some(&mixed),
                ..valid()
            },
            Access {
                classes: Some(&audit),
                ..valid()
            },
        ] {
            assert_eq!(bad.require_direct_user(7), Err(Forbidden));
        }
        for perms in [
            BTreeSet::from(["users.read".into()]),
            BTreeSet::from([WRITE.into(), "users.impersonate".into()]),
            BTreeSet::from([WRITE.into(), "audit.read".into()]),
            BTreeSet::from([WRITE.into(), "unknown".into()]),
        ] {
            assert_eq!(
                Access {
                    permissions: &perms,
                    ..valid()
                }
                .require_direct_user(7),
                Err(Forbidden)
            );
        }
    }
}
