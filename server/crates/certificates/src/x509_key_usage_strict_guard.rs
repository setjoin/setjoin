//! Strict RFC 5280 §§4.2.1.3 and 4.2.1.9 profile for a leaf-first DER path.
//! Apply to the same bytes as the path verifier, which still owns signatures,
//! algorithm suitability, trust, EKU, identity, other extensions and revocation.
//! Serialize trusted observations and checks per anchor generation. Restore
//! terminal evidence, policy and the clock floor before reuse after restart.
#![forbid(unsafe_code)]

use der::{
    asn1::{AnyRef, BitStringRef, ObjectIdentifier, OctetStringRef},
    Decode, Reader, SliceReader, Tag, TagNumber, Tagged,
};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;
use x509_parser::{asn1_rs::oid, certificate::X509Certificate, x509::X509Version};

pub use crate::ca_chain_depth_guard::{MAX_CERT_DER_BYTES, MAX_CHAIN_LEN};
pub use crate::x509_eku_chain_intersect_guard::{Generation, Status};

const MAX_UNIX_SECS: i64 = 253_402_300_799;
type Pin = CtOutput<Sha256>;

// Bit n in the mask is RFC named bit n, as in x509_parser::KeyUsage::flags.
pub const DIGITAL_SIGNATURE: u16 = 1;
pub const NON_REPUDIATION: u16 = 1 << 1;
pub const KEY_ENCIPHERMENT: u16 = 1 << 2;
pub const DATA_ENCIPHERMENT: u16 = 1 << 3;
pub const KEY_AGREEMENT: u16 = 1 << 4;
pub const KEY_CERT_SIGN: u16 = 1 << 5;
pub const CRL_SIGN: u16 = 1 << 6;
pub const ENCIPHER_ONLY: u16 = 1 << 7;
pub const DECIPHER_ONLY: u16 = 1 << 8;

const DIRECTIONS: u16 = ENCIPHER_ONLY | DECIPHER_ONLY;
const LEAF_USAGE: u16 = DIGITAL_SIGNATURE
    | NON_REPUDIATION
    | KEY_ENCIPHERMENT
    | DATA_ENCIPHERMENT
    | KEY_AGREEMENT
    | DIRECTIONS;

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
    BasicConstraints,
    KeyUsage,
    NonCriticalKeyUsage,
    UsageMismatch,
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

#[derive(Clone, Copy)]
pub struct Policy {
    /// Inclusive physical limit including both the leaf and the anchor.
    pub max_chain_len: usize,
    /// Allowed leaf bits. Issuers always require keyCertSign and may only
    /// add cRLSign when explicitly allowed.
    pub allowed_usage: u16,
    pub allow_crl_sign: bool,
    /// Applies to every hop. Even when false, an explicit usage is required.
    pub require_critical_key_usage: bool,
}

impl Policy {
    pub const STRICT: Self = Self {
        max_chain_len: MAX_CHAIN_LEN,
        allowed_usage: LEAF_USAGE,
        allow_crl_sign: true,
        require_critical_key_usage: true,
    };

    fn validate(self) -> Result<Self, Denial> {
        if !(2..=MAX_CHAIN_LEN).contains(&self.max_chain_len)
            || !valid_leaf_mask(self.allowed_usage)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            max_chain_len: self.max_chain_len.min(live.max_chain_len),
            allowed_usage: self.allowed_usage & live.allowed_usage,
            allow_crl_sign: self.allow_crl_sign && live.allow_crl_sign,
            require_critical_key_usage: self.require_critical_key_usage
                || live.require_critical_key_usage,
        }
        .validate()
    }
}

fn valid_leaf_mask(mask: u16) -> bool {
    mask != 0 && mask & !LEAF_USAGE == 0 && (mask & DIRECTIONS == 0 || mask & KEY_AGREEMENT != 0)
}

/// Trusted anchor status and policy, independent of the submitted chain.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: Status,
    pub policy: Policy,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: &'a Binding,
    /// Nonempty mask derived from the intended operation independently of
    /// the leaf. Every requested bit must be present. Unqualified key
    /// agreement requires a key without either direction restriction.
    pub required_usage: u16,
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

pub struct X509KeyUsageStrictGuard {
    expected: Binding,
    terminal: Status,
    held_floor: Policy,
    last_now: i64,
}

impl X509KeyUsageStrictGuard {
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
        let next = self.held_floor.intersect(live.policy)?;
        if !(self.last_now..=MAX_UNIX_SECS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        // A rejected path must not erase a trusted policy tightening or
        // allow rollback to a time before expiry.
        self.held_floor = next;
        self.last_now = now;
        check_chain(request, next, now)
    }
}

fn check_chain(request: Request<'_>, policy: Policy, now: i64) -> Result<(), Denial> {
    use Denial::*;
    if !valid_leaf_mask(request.required_usage)
        || request.required_usage & !policy.allowed_usage != 0
        || request.required_usage & DIRECTIONS == DIRECTIONS
    {
        return Err(UsageMismatch);
    }
    if !(2..=policy.max_chain_len).contains(&request.chain.len()) {
        return Err(InvalidLength);
    }
    let mut seen = Vec::new();
    seen.try_reserve(request.chain.len())
        .map_err(|_| Capacity)?;
    let mut parent = None;
    let mut remaining = u32::MAX;
    for (index, &der) in request.chain.iter().enumerate().rev() {
        if !(1..=MAX_CERT_DER_BYTES).contains(&der.len()) {
            return Err(InvalidCertificate);
        }
        let cert = crate::certificate::parse(der).map_err(|_| InvalidCertificate)?;
        if cert.version() != X509Version::V3
            || cert.issuer().iter_attributes().next().is_none()
            || cert.signature_value.unused_bits != 0
            || cert.signature_value.data.is_empty()
            || cert.public_key().subject_public_key.unused_bits != 0
            || cert.public_key().subject_public_key.data.is_empty()
        {
            return Err(InvalidCertificate);
        }
        let pin = Pin::new(Sha256::digest(cert.public_key().raw));
        if pin == Pin::new([0; 32].into()) {
            return Err(InvalidCertificate);
        }
        let anchor = seen.is_empty();
        if anchor && pin != request.binding.anchor_spki_pin {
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
        let extensions = constraints(&cert)?;
        if policy.require_critical_key_usage && !extensions.critical {
            return Err(NonCriticalKeyUsage);
        }
        let mask = extensions.usage;
        if index == 0 {
            if extensions.ca || mask & (KEY_CERT_SIGN | CRL_SIGN) != 0 {
                return Err(BasicConstraints);
            }
            let required = request.required_usage;
            if mask & !policy.allowed_usage != 0
                || required & !mask != 0
                || (required & KEY_AGREEMENT != 0 && mask & DIRECTIONS != required & DIRECTIONS)
            {
                return Err(UsageMismatch);
            }
        } else {
            if !extensions.ca || mask & KEY_CERT_SIGN == 0 || mask & LEAF_USAGE != 0 {
                return Err(BasicConstraints);
            }
            if !policy.allow_crl_sign && mask & CRL_SIGN != 0 {
                return Err(UsageMismatch);
            }
            // Only non-self-issued intermediate CAs consume an ancestor's limit.
            if !anchor && cert.issuer().as_raw() != cert.subject().as_raw() {
                remaining = remaining.checked_sub(1).ok_or(BasicConstraints)?;
            }
            if let Some(limit) = extensions.path_len {
                remaining = remaining.min(limit);
            }
        }
    }
    Ok(())
}

struct Constraints {
    ca: bool,
    path_len: Option<u32>,
    critical: bool,
    usage: u16,
}

fn constraints(cert: &X509Certificate<'_>) -> Result<Constraints, Denial> {
    // Read the original signed wrappers. Parsed flags alone can hide unknown
    // high bits, malformed defaults and trailing fields.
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
                return AnyRef::from_der(field.value())?.sequence(decode_extensions);
            }
        }
        Err(Denial::KeyUsage)
    })
}

fn decode_extensions(extensions: &mut SliceReader<'_>) -> Result<Constraints, Denial> {
    use Denial::*;
    let mut basic = None;
    let mut usage = None;
    // The shared profile already rejects duplicate extension OIDs.
    while !extensions.is_finished() {
        extensions.sequence(|fields| {
            let id = ObjectIdentifier::decode(fields)?;
            if ObjectIdentifier::from_arcs(id.arcs()).ok() != Some(id) {
                return Err(InvalidCertificate);
            }
            let critical = match Option::<bool>::decode(fields)? {
                Some(false) => return Err(InvalidCertificate), // DEFAULT must be omitted
                flag => flag.is_some(),
            };
            let value = <&OctetStringRef>::decode(fields)?.as_bytes();
            if id.as_bytes() == oid!(raw 2.5.29.15) {
                usage = Some((critical, decode_usage(value)?));
            } else if id.as_bytes() == oid!(raw 2.5.29.19) {
                let (ca, limit) = AnyRef::from_der(value)?.sequence(|r| {
                    Ok::<_, der::Error>((Option::<bool>::decode(r)?, Option::<u32>::decode(r)?))
                })?;
                // cA defaults to FALSE. Only a critical CA may carry pathLen.
                if ca == Some(false)
                    || (ca.is_some() && !critical)
                    || (ca.is_none() && limit.is_some())
                {
                    return Err(BasicConstraints);
                }
                basic = Some((ca.is_some(), limit));
            }
            Ok(())
        })?;
    }
    let (critical, usage) = usage.ok_or(KeyUsage)?;
    let (ca, path_len) = basic.unwrap_or((false, None));
    Ok(Constraints {
        ca,
        path_len,
        critical,
        usage,
    })
}

fn decode_usage(value: &[u8]) -> Result<u16, Denial> {
    let bits = BitStringRef::from_der(value).map_err(|_| Denial::KeyUsage)?;
    // DER named bits end at the last set bit. The only possible second
    // octet is decipherOnly. Check padding before reversing wire bit order.
    let mask = match bits.raw_bytes() {
        [byte] if byte.trailing_zeros() == u32::from(bits.unused_bits()) => {
            u16::from(byte.reverse_bits())
        }
        [byte, 0x80] if bits.unused_bits() == 7 => u16::from(byte.reverse_bits()) | DECIPHER_ONLY,
        _ => return Err(Denial::KeyUsage),
    };
    if mask & DIRECTIONS != 0 && (mask & KEY_AGREEMENT == 0 || mask & DIRECTIONS == DIRECTIONS) {
        return Err(Denial::KeyUsage);
    }
    Ok(mask)
}

#[cfg(test)]
mod tests {
    use super::{Denial::*, *};
    use der::Encode;

    const GEN: Generation = Generation(3);
    const RELAXED: Policy = Policy {
        require_critical_key_usage: false,
        ..Policy::STRICT
    };
    const CA: &[u8] = b"\x30\x03\x01\x01\xff";
    const SIGN: &[u8] = b"\x03\x02\x07\x80";
    const ISSUE: &[u8] = b"\x03\x02\x02\x04";

    fn tagged(tag: Tag, bytes: &[u8]) -> Vec<u8> {
        AnyRef::new(tag, bytes).unwrap().to_der().unwrap()
    }

    fn seq(fields: &[&[u8]]) -> Vec<u8> {
        tagged(Tag::Sequence, &fields.concat())
    }

    fn id(value: &str) -> Vec<u8> {
        ObjectIdentifier::new(value).unwrap().to_der().unwrap()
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
                &seq(&[extensions]),
            ),
        ]);
        seq(&[&tbs, &alg, b"\x03\x02\x00\x01"])
    }

    fn ext(oid: &str, critical: bool, value: &[u8]) -> Vec<u8> {
        let flag: &[u8] = if critical { b"\x01\x01\xff" } else { b"" };
        seq(&[&id(oid), flag, &tagged(Tag::OctetString, value)])
    }

    fn ku(value: &[u8]) -> Vec<u8> {
        ext("2.5.29.15", true, value)
    }

    fn issuer(key: u8, usage: &[u8]) -> Vec<u8> {
        cert(key, 1, &[ext("2.5.29.19", true, CA), ku(usage)].concat())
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
            required_usage: DIGITAL_SIGNATURE,
        }
    }

    fn permit(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, 7);
        Ok(())
    }

    fn guard(b: &Binding, policy: Policy) -> X509KeyUsageStrictGuard {
        X509KeyUsageStrictGuard::new(b.clone(), policy).unwrap()
    }

    fn check(chain: &[&[u8]], required_usage: u16) -> Result<(), Denial> {
        let b = binding();
        guard(&b, Policy::STRICT).evaluate(
            live(&b),
            Request {
                required_usage,
                ..request(&b, chain)
            },
            0,
            permit,
        )
    }

    #[test]
    fn all_nine_named_bits_use_rfc_order_and_canonical_padding() {
        for n in 0..=6 {
            assert_eq!(decode_usage(&[3, 2, 7 - n, 0x80 >> n]), Ok(1 << n));
        }
        assert_eq!(
            decode_usage(&[3, 2, 0, 9]),
            Ok(KEY_AGREEMENT | ENCIPHER_ONLY)
        );
        assert_eq!(
            decode_usage(&[3, 3, 7, 8, 128]),
            Ok(KEY_AGREEMENT | DECIPHER_ONLY)
        );
        for bad in [
            &[][..],
            &[3, 1, 0],
            &[3, 2, 0, 0],
            &[3, 2, 7, 129],
            &[3, 2, 0, 128],
            &[3, 2, 8, 0],
            &[3, 3, 6, 8, 64],
            &[3, 3, 7, 8, 129],
            &[3, 4, 7, 8, 0, 128],
            &[3, 2, 7, 128, 0],
            &[3, 2, 0, 1],
            &[3, 3, 7, 0, 128],
            &[3, 3, 7, 9, 128],
        ] {
            assert_eq!(decode_usage(bad), Err(KeyUsage));
        }
    }

    #[test]
    fn leaf_must_supply_every_requested_bit_and_stay_within_policy() {
        let root = issuer(1, ISSUE);
        let leaf = cert(4, 1, &ku(&[3, 2, 5, 0xa0]));
        let chain: &[&[u8]] = &[&leaf, &root];
        assert_eq!(check(chain, DIGITAL_SIGNATURE | KEY_ENCIPHERMENT), Ok(()));
        for required in [
            0,
            512,
            CRL_SIGN,
            KEY_CERT_SIGN,
            DIGITAL_SIGNATURE | KEY_AGREEMENT,
        ] {
            assert_eq!(check(chain, required), Err(UsageMismatch));
        }
        let agreement = cert(4, 1, &ku(&[3, 3, 7, 8, 128]));
        assert_eq!(
            check(&[&agreement, &root], KEY_AGREEMENT | DECIPHER_ONLY),
            Ok(())
        );
        assert_eq!(
            check(&[&agreement, &root], KEY_AGREEMENT | ENCIPHER_ONLY),
            Err(UsageMismatch)
        );
        assert_eq!(
            check(&[&agreement, &root], KEY_AGREEMENT),
            Err(UsageMismatch)
        );
        let unrestricted = cert(4, 1, &ku(&[3, 2, 3, 8]));
        assert_eq!(check(&[&unrestricted, &root], KEY_AGREEMENT), Ok(()));
    }

    #[test]
    fn ca_and_leaf_roles_cannot_be_spliced() {
        let root = issuer(1, ISSUE);
        let leaf = cert(4, 1, &ku(SIGN));
        let ca = ext("2.5.29.19", true, CA);
        let basic_leaf = ext("2.5.29.19", true, &[0x30, 0]);
        assert_eq!(check(&[&leaf, &root], DIGITAL_SIGNATURE), Ok(()));
        for invalid in [
            cert(1, 1, &ca),
            cert(1, 1, &ku(ISSUE)),
            cert(1, 1, &[basic_leaf.clone(), ku(ISSUE)].concat()),
            cert(1, 1, &[ext("2.5.29.19", false, CA), ku(ISSUE)].concat()),
            issuer(1, SIGN),
            issuer(1, &[3, 2, 1, 2]),
            issuer(1, &[3, 2, 2, 0x84]),
            issuer(1, &[3, 2, 2, 0x24]),
        ] {
            assert!(check(&[&leaf, &invalid], DIGITAL_SIGNATURE).is_err());
        }
        for invalid in [
            cert(4, 1, &basic_leaf),
            cert(4, 1, &[ca, ku(SIGN)].concat()),
            issuer(4, ISSUE),
            cert(4, 1, &ku(&[3, 2, 2, 0x84])),
            cert(4, 1, &ku(&[3, 2, 1, 0x82])),
        ] {
            assert!(check(&[&invalid, &root], DIGITAL_SIGNATURE).is_err());
        }
        for (bit, unused) in [(2, 1), (4, 2)] {
            let invalid = cert(4, 1, &ku(&[3, 2, unused, 0x20 | bit]));
            assert_eq!(
                check(&[&invalid, &root], KEY_ENCIPHERMENT),
                Err(BasicConstraints)
            );
        }
    }

    #[test]
    fn malformed_or_duplicate_extensions_cannot_hide_usage_or_ca_bits() {
        let root = issuer(1, ISSUE);
        let good = cert(
            4,
            1,
            &[ext("2.5.29.19", true, &[0x30, 0]), ku(SIGN)].concat(),
        );
        assert_eq!(check(&[&good, &root], DIGITAL_SIGNATURE), Ok(()));
        for basic in [
            &[0x30, 3, 1, 1, 0][..], // explicit DEFAULT
            &[0x30, 3, 2, 1, 0],     // pathLen on a leaf
            &[0x30, 0, 0],
        ] {
            let bad = cert(4, 1, &[ext("2.5.29.19", true, basic), ku(SIGN)].concat());
            assert!(check(&[&bad, &root], DIGITAL_SIGNATURE).is_err());
        }
        for bad in [
            [ku(SIGN), ku(ISSUE)].concat(),
            ku(&[3, 2, 7, 128, 0]),
            ku(&[3, 3, 6, 128, 64]),
            ku(&[3, 2, 0, 128]),
            seq(&[
                &id("2.5.29.15"),
                b"\x01\x01\xff",
                &tagged(Tag::OctetString, SIGN),
                b"\x05\x00",
            ]),
        ] {
            assert!(check(&[&cert(4, 1, &bad), &root], DIGITAL_SIGNATURE).is_err());
        }
    }

    #[test]
    fn every_hop_including_anchor_must_pass() {
        let root = issuer(1, ISSUE);
        let intermediate = issuer(2, ISSUE);
        let leaf = cert(4, 2, &ku(SIGN));
        assert_eq!(
            check(&[&leaf, &intermediate, &root], DIGITAL_SIGNATURE),
            Ok(())
        );
        let bad = issuer(2, SIGN);
        assert_eq!(
            check(&[&leaf, &bad, &root], DIGITAL_SIGNATURE),
            Err(BasicConstraints)
        );
        let noncritical = cert(
            1,
            1,
            &[ext("2.5.29.19", true, CA), ext("2.5.29.15", false, ISSUE)].concat(),
        );
        assert_eq!(
            check(&[&leaf, &intermediate, &noncritical], DIGITAL_SIGNATURE),
            Err(NonCriticalKeyUsage)
        );
        let limited = cert(
            1,
            1,
            &[
                ext("2.5.29.19", true, &[48, 6, 1, 1, 255, 2, 1, 0]),
                ku(ISSUE),
            ]
            .concat(),
        );
        assert_eq!(
            check(&[&leaf, &intermediate, &limited], DIGITAL_SIGNATURE),
            Err(BasicConstraints)
        );
        assert_eq!(
            check(&[&leaf, &intermediate], DIGITAL_SIGNATURE),
            Err(BindingMismatch)
        );
        assert_eq!(
            check(&[&leaf, &root], DIGITAL_SIGNATURE),
            Err(InvalidIssuer)
        );
        assert_eq!(check(&[&leaf, &root, &root], DIGITAL_SIGNATURE), Err(Cycle));
        assert_eq!(check(&[&leaf], DIGITAL_SIGNATURE), Err(InvalidLength));
        assert_eq!(
            check(
                &[&vec![0; MAX_CERT_DER_BYTES + 1], &root],
                DIGITAL_SIGNATURE
            ),
            Err(InvalidCertificate)
        );
    }

    #[test]
    fn expired_paths_advance_the_clock_only_for_their_own_guard() {
        const END: i64 = 1_893_456_000; // 2030-01-01 UTC
        let b = binding();
        let mut first = guard(&b, Policy::STRICT);
        let rotated = Binding::new(7, Sha256::digest(spki(1)).into(), Generation(4)).unwrap();
        let mut second = guard(&rotated, Policy::STRICT);
        let leaf = cert(4, 1, &ku(SIGN));
        let root = issuer(1, ISSUE);
        let chain: &[&[u8]] = &[&leaf, &root];
        let req = request(&b, chain);
        assert_eq!(first.evaluate(live(&b), req, END, permit), Ok(()));
        assert_eq!(
            first.evaluate(live(&b), req, END + 1, permit),
            Err(InvalidWindow)
        );
        assert_eq!(
            first.evaluate(live(&b), req, END, permit),
            Err(InvalidClock)
        );
        assert_eq!(
            second.evaluate(live(&rotated), request(&rotated, chain), END, permit),
            Ok(())
        );
    }

    #[test]
    fn stale_policy_cannot_undo_any_tightening_even_after_a_rejected_path() {
        let b = binding();
        let mut guard = guard(&b, RELAXED);
        let relaxed = Live {
            policy: RELAXED,
            ..live(&b)
        };
        let strict = Live {
            policy: Policy {
                max_chain_len: 2,
                allowed_usage: DIGITAL_SIGNATURE,
                allow_crl_sign: false,
                require_critical_key_usage: true,
            },
            ..live(&b)
        };
        let root = issuer(1, ISSUE);
        let noncritical = cert(4, 1, &ext("2.5.29.15", false, SIGN));
        let leaf = cert(4, 1, &ku(SIGN));
        let extra = cert(4, 1, &ku(&[3, 2, 5, 0xa0]));
        let crl = issuer(1, &[3, 2, 1, 6]);
        let path: &[&[u8]] = &[&noncritical, &root];
        assert_eq!(
            guard.evaluate(relaxed, request(&b, path), 0, permit),
            Ok(())
        );
        assert_eq!(
            guard.evaluate(strict, request(&b, path), 1, permit),
            Err(NonCriticalKeyUsage)
        );
        assert_eq!(
            guard.evaluate(relaxed, request(&b, path), 1, permit),
            Err(NonCriticalKeyUsage)
        );
        assert_eq!(
            guard.evaluate(relaxed, request(&b, &[&leaf, &crl]), 1, permit),
            Err(UsageMismatch)
        );
        assert_eq!(
            guard.evaluate(relaxed, request(&b, &[&extra, &root]), 1, permit),
            Err(UsageMismatch)
        );
        assert_eq!(
            guard.evaluate(relaxed, request(&b, &[&leaf, &root, &root]), 1, permit),
            Err(InvalidLength)
        );
        assert_eq!(
            guard.evaluate(relaxed, request(&b, &[&leaf, &root]), 0, permit),
            Err(InvalidClock)
        );
        assert_eq!(
            guard.evaluate(relaxed, request(&b, &[&leaf, &root]), 1, permit),
            Ok(())
        );
    }

    #[test]
    fn disjoint_and_invalid_policies_and_bad_clocks_never_commit() {
        let b = binding();
        let floor = Policy {
            allowed_usage: DIGITAL_SIGNATURE | KEY_ENCIPHERMENT,
            ..RELAXED
        };
        let mut guard = guard(&b, floor);
        let tight = Policy {
            max_chain_len: 2,
            allowed_usage: DIGITAL_SIGNATURE,
            allow_crl_sign: false,
            ..Policy::STRICT
        };
        let disjoint = Policy {
            allowed_usage: KEY_AGREEMENT,
            ..tight
        };
        assert!(disjoint.validate().is_ok());
        for policy in [
            disjoint,
            Policy {
                max_chain_len: usize::MAX,
                ..tight
            },
            Policy {
                max_chain_len: 1,
                ..tight
            },
            Policy {
                allowed_usage: 0,
                ..tight
            },
            Policy {
                allowed_usage: DIGITAL_SIGNATURE | KEY_CERT_SIGN,
                ..tight
            },
            Policy {
                allowed_usage: DIGITAL_SIGNATURE | 512,
                ..tight
            },
            Policy {
                allowed_usage: ENCIPHER_ONLY,
                ..tight
            },
        ] {
            assert_eq!(
                guard.evaluate(Live { policy, ..live(&b) }, request(&b, &[]), 50, permit),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX, MAX_UNIX_SECS + 1] {
            assert_eq!(
                guard.evaluate(
                    Live {
                        policy: tight,
                        ..live(&b)
                    },
                    request(&b, &[]),
                    now,
                    permit
                ),
                Err(InvalidClock)
            );
        }
        assert_eq!(guard.last_now, 0);
        assert_eq!(guard.held_floor.allowed_usage, floor.allowed_usage);
        assert_eq!(guard.held_floor.max_chain_len, floor.max_chain_len);
        assert!(guard.held_floor.allow_crl_sign);
        assert!(!guard.held_floor.require_critical_key_usage);
        let leaf = cert(4, 1, &ext("2.5.29.15", false, &[3, 2, 5, 0xa0]));
        let root = issuer(1, &[3, 2, 1, 6]);
        assert_eq!(
            guard.evaluate(
                Live {
                    policy: RELAXED,
                    ..live(&b)
                },
                request(&b, &[&leaf, &root]),
                0,
                permit
            ),
            Ok(())
        );
    }

    #[test]
    fn foreign_bindings_neither_read_nor_write_latches() {
        for invalid in [
            Binding::new(0, [1; 32], GEN),
            Binding::new(7, [0; 32], GEN),
            Binding::new(7, [1; 32], Generation(0)),
        ] {
            assert!(matches!(invalid, Err(InvalidBinding)));
        }
        let b = binding();
        let pin = Sha256::digest(spki(1)).into();
        for other in [
            Binding::new(8, pin, GEN).unwrap(),
            Binding::new(7, pin, Generation(4)).unwrap(),
            Binding::new(7, [1; 32], GEN).unwrap(),
        ] {
            let mut guard = guard(&b, Policy::STRICT);
            let evidence = Live {
                status: Status::LegalHold,
                ..live(&b)
            };
            for prior in [Status::Good, Status::Revoked] {
                let expected = guard.observe(&b, prior);
                assert_eq!(
                    guard.evaluate(evidence, request(&other, &[]), -1, permit),
                    Err(BindingMismatch)
                );
                assert_eq!(
                    guard.evaluate(
                        Live {
                            binding: &other,
                            ..evidence
                        },
                        request(&b, &[]),
                        -1,
                        permit
                    ),
                    Err(BindingMismatch)
                );
                assert_eq!(
                    guard.observe(&other, Status::LegalHold),
                    Err(BindingMismatch)
                );
                assert_eq!(guard.observe(&b, Status::Good), expected);
            }
        }
    }

    #[test]
    fn terminal_evidence_precedes_authorization_and_only_escalates() {
        let b = binding();
        let mut guard = guard(&b, Policy::STRICT);
        let bad = Live {
            status: Status::Disabled,
            policy: Policy {
                allowed_usage: 0,
                ..Policy::STRICT
            },
            ..live(&b)
        };
        assert_eq!(
            guard.evaluate(bad, request(&b, &[]), -1, |_| Err(Forbidden)),
            Err(Disabled)
        );
        for (status, reason) in [
            (Status::Revoked, Revoked),
            (Status::Compromised, Compromised),
            (Status::Locked, Locked),
            (Status::Immutable, Immutable),
            (Status::LegalHold, LegalHold),
        ] {
            assert_eq!(guard.observe(&b, status), Err(reason));
            assert_eq!(guard.observe(&b, Status::Revoked), Err(reason));
            assert_eq!(guard.observe(&b, Status::Good), Err(reason));
        }
    }

    #[test]
    fn authorization_precedes_transient_status_policy_clock_and_path() {
        let b = binding();
        let mut guard = guard(&b, RELAXED);
        let req = Request {
            required_usage: 0,
            ..request(&b, &[])
        };
        for (status, reason) in [
            (Status::Quarantined, Quarantined),
            (Status::Unknown, Unknown),
            (Status::Good, InvalidPolicy),
        ] {
            let bad = Live {
                status,
                policy: Policy {
                    max_chain_len: 0,
                    ..Policy::STRICT
                },
                ..live(&b)
            };
            assert_eq!(
                guard.evaluate(bad, req, i64::MAX, |_| Err(Forbidden)),
                Err(Forbidden)
            );
            assert_eq!(guard.evaluate(bad, req, i64::MAX, permit), Err(reason));
        }
        assert_eq!(
            guard.evaluate(live(&b), req, 10, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(guard.last_now, 0);
        assert!(!guard.held_floor.require_critical_key_usage);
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
