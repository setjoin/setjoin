//! Restrictive RFC 5280 policy profile for an authenticated leaf-first DER path.
//! Check the same path as the signature, trust, purpose and revocation verifier.
//! Require explicit approved policies below the anchor. Unsupported qualifiers
//! fail closed. Even when enabled, mappings stay within the approved set and
//! anyPolicy alone cannot satisfy the leaf. Anchor extensions also constrain it.
//!
//! Serialize trusted observations and checks per anchor generation. Restore
//! the floor, clock and terminal evidence before reuse after restart.
#![forbid(unsafe_code)]

use der::{
    asn1::{AnyRef, ObjectIdentifier, OctetStringRef},
    Decode, Reader, SliceReader, Tag, TagNumber, Tagged,
};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;
use x509_parser::{asn1_rs::oid, certificate::X509Certificate, x509::X509Version};

pub use crate::ca_chain_depth_guard::{MAX_CERT_DER_BYTES, MAX_CHAIN_LEN};
pub use crate::x509_eku_chain_intersect_guard::{Generation, Status};

pub const MAX_POLICIES: usize = 32;
const MAX_OID_TEXT: usize = 128;
const MAX_UNIX_SECS: i64 = 253_402_300_799;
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
    MissingPolicy,
    UnapprovedPolicy,
    TooManyPolicies,
    AnyPolicy,
    PolicyMapping,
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
pub struct Policy<'a> {
    /// Canonical dotted decimal OIDs. Wildcards are never approvals.
    pub approved_oids: &'a [&'a str],
    /// Remaining non-self-issued certificates before each ban. Zero bans
    /// immediately, including mixed extensions and self-issued rollovers.
    pub inhibit_any_policy: usize,
    pub inhibit_policy_mapping: usize,
    /// Per certificatePolicies or policyMappings sequence.
    pub max_policies: usize,
}

impl<'a> Policy<'a> {
    pub const fn strict(approved_oids: &'a [&'a str]) -> Self {
        Self {
            approved_oids,
            inhibit_any_policy: 0,
            inhibit_policy_mapping: 0,
            max_policies: MAX_POLICIES,
        }
    }
}

#[derive(Clone, Copy)]
struct Depth {
    any: usize,
    mapping: usize,
}

struct Floor {
    approved: Vec<ObjectIdentifier>,
    depth: Depth,
    max_policies: usize,
}

impl Floor {
    fn parse(policy: Policy<'_>) -> Result<Self, Denial> {
        use Denial::*;
        if !(1..=MAX_POLICIES).contains(&policy.approved_oids.len())
            || !(1..=MAX_POLICIES).contains(&policy.max_policies)
            || policy.inhibit_any_policy > MAX_CHAIN_LEN
            || policy.inhibit_policy_mapping > MAX_CHAIN_LEN
        {
            return Err(InvalidPolicy);
        }
        let mut approved = Vec::new();
        approved
            .try_reserve(policy.approved_oids.len())
            .map_err(|_| Capacity)?;
        for &text in policy.approved_oids {
            if text.len() > MAX_OID_TEXT
                || text
                    .split('.')
                    .any(|arc| arc.len() > 1 && arc.starts_with('0'))
            {
                return Err(InvalidPolicy);
            }
            let id = ObjectIdentifier::new(text).map_err(|_| InvalidPolicy)?;
            if id.as_bytes() == oid!(raw 2.5.29.32.0) || approved.contains(&id) {
                return Err(InvalidPolicy);
            }
            approved.push(id);
        }
        Ok(Self {
            approved,
            depth: Depth {
                any: policy.inhibit_any_policy,
                mapping: policy.inhibit_policy_mapping,
            },
            max_policies: policy.max_policies,
        })
    }

    fn intersect(&self, policy: Policy<'_>) -> Result<Self, Denial> {
        let mut next = Self::parse(policy)?;
        next.approved.retain(|oid| self.approved.contains(oid));
        if next.approved.is_empty() {
            return Err(Denial::InvalidPolicy);
        }
        next.depth.any = self.depth.any.min(next.depth.any);
        next.depth.mapping = self.depth.mapping.min(next.depth.mapping);
        next.max_policies = self.max_policies.min(next.max_policies);
        Ok(next)
    }

    // One bit per approved OID. Masks never cross a path evaluation.
    fn bit(&self, id: ObjectIdentifier) -> Result<u32, Denial> {
        self.approved
            .iter()
            .position(|oid| *oid == id)
            .and_then(|i| u32::try_from(i).ok())
            .and_then(|i| 1u32.checked_shl(i))
            .ok_or(Denial::UnapprovedPolicy)
    }
}

/// Trusted anchor status and policy, independent of the submitted chain.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: Status,
    pub policy: Policy<'a>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: &'a Binding,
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

pub struct X509PolicyMappingBanGuard {
    expected: Binding,
    terminal: Status,
    held_floor: Floor,
    last_now: i64,
}

impl X509PolicyMappingBanGuard {
    pub fn new(expected: Binding, floor: Policy<'_>) -> Result<Self, Denial> {
        Ok(Self {
            expected,
            terminal: Status::Good,
            held_floor: Floor::parse(floor)?,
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
        check_chain(request, &self.held_floor, now)
    }
}

fn check_chain(request: Request<'_>, floor: &Floor, now: i64) -> Result<(), Denial> {
    use Denial::*;
    if !(2..=MAX_CHAIN_LEN).contains(&request.chain.len()) {
        return Err(InvalidLength);
    }
    let mut seen = Vec::new();
    seen.try_reserve(request.chain.len())
        .map_err(|_| Capacity)?;
    let mut parent = None;
    let mut effective = u32::MAX;
    let mut depth = floor.depth;
    for (index, &der) in request.chain.iter().enumerate().rev() {
        if !(1..=MAX_CERT_DER_BYTES).contains(&der.len()) {
            return Err(InvalidCertificate);
        }
        let cert = crate::certificate::parse(der).map_err(|_| InvalidCertificate)?;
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
        let leaf = index == 0;
        let ext = extensions(&cert, leaf)?;
        effective = ext.apply(floor, depth, effective, anchor, leaf)?;
        if !anchor && cert.issuer().as_raw() != cert.subject().as_raw() {
            // RFC 5280 section 6.1.4 decrements inherited counts before
            // applying this CA's constraints to its children.
            depth.any = depth.any.saturating_sub(1);
            depth.mapping = depth.mapping.saturating_sub(1);
        }
        depth.any = depth.any.min(ext.any_limit);
        depth.mapping = depth.mapping.min(ext.mapping_limit);
    }
    Ok(())
}

struct Extensions<'a> {
    policies: Option<&'a [u8]>,
    mappings: Option<&'a [u8]>,
    any_limit: usize,
    mapping_limit: usize,
}

fn extensions<'a>(cert: &'a X509Certificate<'_>, leaf: bool) -> Result<Extensions<'a>, Denial> {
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
    // Consume the signed wrappers as well as the extension values. A
    // convenience lookup can miss a noncanonical alias or a trailing field.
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
                return AnyRef::from_der(field.value())?.sequence(|r| Extensions::read(r, leaf));
            }
        }
        Err(MissingPolicy)
    })
}

fn canonical_oid(reader: &mut SliceReader<'_>) -> Result<ObjectIdentifier, Denial> {
    let id: ObjectIdentifier = ObjectIdentifier::decode(reader)?;
    if ObjectIdentifier::from_arcs(id.arcs()).ok() != Some(id) {
        return Err(Denial::InvalidCertificate);
    }
    Ok(id)
}

impl<'a> Extensions<'a> {
    fn read(reader: &mut SliceReader<'a>, leaf: bool) -> Result<Self, Denial> {
        use Denial::*;
        let mut ext = Self {
            policies: None,
            mappings: None,
            any_limit: MAX_CHAIN_LEN,
            mapping_limit: MAX_CHAIN_LEN,
        };
        let mut ca = false;
        // The shared certificate profile already rejects duplicate extensions.
        while !reader.is_finished() {
            reader.sequence(|fields| {
                let id = canonical_oid(fields)?;
                let critical = match Option::<bool>::decode(fields)? {
                    Some(false) => return Err(InvalidCertificate),
                    flag => flag.is_some(),
                };
                let value = <&OctetStringRef>::decode(fields)?.as_bytes();
                let bytes = id.as_bytes();
                if bytes == oid!(raw 2.5.29.19) {
                    if leaf {
                        if value != [0x30, 0] {
                            return Err(InvalidIssuer);
                        }
                    } else {
                        ca = critical
                            && AnyRef::from_der(value)?.sequence(|basic| -> Result<_, Denial> {
                                let enabled = bool::decode(basic)?;
                                Option::<u32>::decode(basic)?;
                                Ok(enabled)
                            })?;
                    }
                } else if bytes == oid!(raw 2.5.29.32) {
                    ext.policies = Some(value);
                } else if bytes == oid!(raw 2.5.29.33) {
                    if leaf {
                        return Err(PolicyMapping);
                    }
                    ext.mappings = Some(value);
                } else if bytes == oid!(raw 2.5.29.36) {
                    if leaf || !critical {
                        return Err(InvalidCertificate);
                    }
                    ext.mapping_limit = mapping_limit(value)?;
                } else if bytes == oid!(raw 2.5.29.54) {
                    if leaf || !critical {
                        return Err(InvalidCertificate);
                    }
                    ext.any_limit =
                        usize::try_from(u32::from_der(value)?).map_err(|_| InvalidCertificate)?;
                }
                Ok(())
            })?;
        }
        if !leaf && !ca {
            return Err(InvalidIssuer);
        }
        Ok(ext)
    }

    fn apply(
        &self,
        floor: &Floor,
        depth: Depth,
        inherited: u32,
        anchor: bool,
        leaf: bool,
    ) -> Result<u32, Denial> {
        use Denial::*;
        let Some(policies) = self.policies else {
            return if anchor && self.mappings.is_none() {
                Ok(inherited)
            } else {
                Err(MissingPolicy)
            };
        };
        let mut explicit = 0;
        let mut wildcard = false;
        for id in entries(policies, floor.max_policies, canonical_oid)? {
            if id.as_bytes() == oid!(raw 2.5.29.32.0) {
                if depth.any == 0 {
                    return Err(AnyPolicy);
                }
                wildcard = true;
            } else {
                explicit |= floor.bit(id)?;
            }
        }
        // A wildcard may carry an existing branch through a CA only.
        let active = if wildcard && !leaf {
            inherited
        } else {
            inherited & explicit
        };
        if active == 0 {
            return Err(UnapprovedPolicy);
        }
        let Some(mappings) = self.mappings else {
            return Ok(active);
        };
        if depth.mapping == 0 {
            return Err(PolicyMapping);
        }
        let mut replaced = 0;
        let mut targets = 0;
        for (issuer, subject) in entries(mappings, floor.max_policies, |r| {
            Ok((canonical_oid(r)?, canonical_oid(r)?))
        })? {
            // RFC 5280 section 4.2.1.5 forbids either endpoint being anyPolicy
            // independently of the inhibitAnyPolicy counter.
            if issuer.as_bytes() == oid!(raw 2.5.29.32.0)
                || subject.as_bytes() == oid!(raw 2.5.29.32.0)
            {
                return Err(AnyPolicy);
            }
            let from = floor.bit(issuer)?;
            let to = floor.bit(subject)?;
            if from & explicit == 0 {
                return Err(PolicyMapping);
            }
            // Evaluate all pairs against the same input. A target of one
            // mapping cannot activate another mapping on the same CA.
            if active & from != 0 {
                replaced |= from;
                targets |= to;
            }
        }
        Ok((active & !replaced) | targets)
    }
}

// Both policy lists are nonempty SEQUENCEs of complete, unique SEQUENCEs.
// Reading just the OID in PolicyInformation rejects unsupported qualifiers.
fn entries<T: PartialEq>(
    value: &[u8],
    limit: usize,
    read: impl Fn(&mut SliceReader<'_>) -> Result<T, Denial>,
) -> Result<Vec<T>, Denial> {
    AnyRef::from_der(value)?.sequence(|r| {
        if r.is_finished() {
            return Err(Denial::InvalidCertificate);
        }
        let mut items = Vec::new();
        items.try_reserve(limit).map_err(|_| Denial::Capacity)?;
        while !r.is_finished() {
            if items.len() >= limit {
                return Err(Denial::TooManyPolicies);
            }
            let item = r.sequence(&read)?;
            if items.contains(&item) {
                return Err(Denial::InvalidCertificate);
            }
            items.push(item);
        }
        Ok(items)
    })
}

fn mapping_limit(value: &[u8]) -> Result<usize, Denial> {
    use Denial::InvalidCertificate;
    AnyRef::from_der(value)?.sequence(|r| {
        let mut previous = None;
        let mut limit = MAX_CHAIN_LEN;
        while !r.is_finished() {
            let field = AnyRef::decode(r)?;
            let Tag::ContextSpecific {
                constructed: false,
                number: TagNumber(n),
            } = field.tag()
            else {
                return Err(InvalidCertificate);
            };
            if n > 1 || previous.is_some_and(|last| last >= n) {
                return Err(InvalidCertificate);
            }
            previous = Some(n);
            // [0] requireExplicitPolicy is already enforced at every depth.
            let count = AnyRef::new(Tag::Integer, field.value())?.decode_as::<u32>()?;
            if n == 1 {
                limit = usize::try_from(count).map_err(|_| InvalidCertificate)?;
            }
        }
        previous.map(|_| limit).ok_or(InvalidCertificate)
    })
}

#[cfg(test)]
mod tests {
    use super::{Denial::*, *};
    use der::{asn1::BitStringRef, Encode};

    const GEN: Generation = Generation(3);
    const A: &str = "1.2.3.4";
    const B: &str = "1.2.3.5";
    const C: &str = "1.2.3.6";
    const ANY: &str = "2.5.29.32.0";
    const STRICT: Policy<'static> = Policy::strict(&[A, B]);
    const RELAXED: Policy<'static> = Policy {
        inhibit_any_policy: MAX_CHAIN_LEN,
        inhibit_policy_mapping: MAX_CHAIN_LEN,
        ..STRICT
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

    fn extension(oid: &str, value: &[u8]) -> Vec<u8> {
        seq(&[&id(oid), b"\x01\x01\xff", &tagged(Tag::OctetString, value)])
    }

    fn policies(oids: &[&str]) -> Vec<u8> {
        let body: Vec<_> = oids.iter().flat_map(|oid| seq(&[&id(oid)])).collect();
        extension("2.5.29.32", &seq(&[&body]))
    }

    fn mappings(pairs: &[(&str, &str)]) -> Vec<u8> {
        let body: Vec<_> = pairs
            .iter()
            .flat_map(|(a, b)| seq(&[&id(a), &id(b)]))
            .collect();
        extension("2.5.29.33", &seq(&[&body]))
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
        named_cert(key, key, issuer, extensions)
    }

    fn named_cert(key: u8, subject: u8, issuer: u8, extensions: &[u8]) -> Vec<u8> {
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
            &name(subject),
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
            policy: STRICT,
        }
    }

    fn request<'a>(binding: &'a Binding, chain: &'a [&'a [u8]]) -> Request<'a> {
        Request { binding, chain }
    }

    fn permit(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, 7);
        Ok(())
    }

    fn check(chain: &[&[u8]], policy: Policy<'_>) -> Result<(), Denial> {
        let b = binding();
        X509PolicyMappingBanGuard::new(b.clone(), policy)?.evaluate(
            Live { policy, ..live(&b) },
            request(&b, chain),
            0,
            permit,
        )
    }

    #[test]
    fn strict_requires_a_continuous_explicit_branch_and_rejects_mixed_wildcards() {
        let root = cert(1, 1, &[]);
        let ca = cert(2, 1, &policies(&[A]));
        let leaf = cert(4, 2, &policies(&[A, B]));
        assert_eq!(check(&[&leaf, &ca, &root], STRICT), Ok(()));
        for (oids, reason) in [
            (&[B][..], UnapprovedPolicy),
            (&[A, C], UnapprovedPolicy),
            (&[ANY], AnyPolicy),
            (&[A, ANY], AnyPolicy),
            (&[ANY, A], AnyPolicy),
        ] {
            let ext = policies(oids);
            assert_eq!(check(&[&cert(4, 2, &ext), &ca, &root], STRICT), Err(reason));
            assert_eq!(check(&[&leaf, &ca, &cert(1, 1, &ext)], STRICT), Err(reason));
        }
        let wildcard = cert(2, 1, &policies(&[ANY]));
        assert_eq!(check(&[&leaf, &wildcard, &root], STRICT), Err(AnyPolicy));
        assert_eq!(check(&[&leaf, &wildcard, &root], RELAXED), Ok(()));
        assert_eq!(
            check(&[&cert(4, 1, &policies(&[ANY])), &root], RELAXED),
            Err(UnapprovedPolicy)
        );
        assert_eq!(
            check(&[&leaf, &cert(2, 1, &[]), &root], STRICT),
            Err(MissingPolicy)
        );
        assert_eq!(
            check(&[&cert(4, 1, &[]), &root], STRICT),
            Err(MissingPolicy)
        );
    }

    #[test]
    fn mapping_endpoints_must_be_approved_and_never_wildcards() {
        let root = cert(1, 1, &[]);
        let leaf = cert(4, 2, &policies(&[B]));
        for (pair, reason) in [
            ((A, B), Ok(())),
            ((A, ANY), Err(AnyPolicy)),
            ((ANY, B), Err(AnyPolicy)),
            ((C, B), Err(UnapprovedPolicy)),
            ((A, C), Err(UnapprovedPolicy)),
            ((B, B), Err(PolicyMapping)),
        ] {
            let ext = [policies(&[A]), mappings(&[pair])].concat();
            let ca = cert(2, 1, &ext);
            assert_eq!(check(&[&leaf, &ca, &root], STRICT), Err(PolicyMapping));
            assert_eq!(check(&[&leaf, &ca, &root], RELAXED), reason);
            assert_eq!(
                check(&[&cert(4, 1, &ext), &root], RELAXED),
                Err(PolicyMapping)
            );
        }
    }

    #[test]
    fn mappings_replace_only_active_issuers_and_do_not_cascade_within_a_ca() {
        let policy = Policy {
            approved_oids: &[A, B, C],
            ..RELAXED
        };
        let root = cert(1, 1, &policies(&[A]));
        let ca = cert(
            2,
            1,
            &[policies(&[A, B]), mappings(&[(A, B), (B, C)])].concat(),
        );
        for value in [A, B, C] {
            let leaf = cert(4, 2, &policies(&[value]));
            let result = if value == B {
                Ok(())
            } else {
                Err(UnapprovedPolicy)
            };
            assert_eq!(check(&[&leaf, &ca, &root], policy), result);
        }
    }

    #[test]
    fn inhibit_depth_counts_non_self_issued_cas_and_never_replenishes() {
        let root = cert(1, 1, &[]);
        let leaf = cert(4, 3, &policies(&[B]));
        let upper = cert(2, 1, &policies(&[A, B]));
        let rollover = named_cert(2, 1, 1, &policies(&[A, B]));
        let one = Policy {
            inhibit_any_policy: 1,
            inhibit_policy_mapping: 1,
            ..RELAXED
        };
        for (ext, reason, limit) in [
            (
                policies(&[ANY]),
                AnyPolicy,
                extension("2.5.29.54", b"\x02\x01\x00"),
            ),
            (
                [policies(&[A]), mappings(&[(A, B)])].concat(),
                PolicyMapping,
                extension("2.5.29.36", b"\x30\x06\x80\x01\x00\x81\x01\x00"),
            ),
        ] {
            let ca = cert(3, 2, &ext);
            let first = cert(3, 1, &ext);
            assert_eq!(check(&[&leaf, &first, &root], one), Ok(()));
            assert_eq!(check(&[&leaf, &first, &rollover, &root], one), Ok(()));
            assert_eq!(check(&[&leaf, &ca, &upper, &root], one), Err(reason));
            let limited = cert(2, 1, &[policies(&[A, B]), limit.clone()].concat());
            assert_eq!(check(&[&leaf, &ca, &limited, &root], RELAXED), Err(reason));
            let high = cert(
                2,
                1,
                &[
                    policies(&[A, B]),
                    extension("2.5.29.54", b"\x02\x01\x03"),
                    extension("2.5.29.36", b"\x30\x03\x81\x01\x03"),
                ]
                .concat(),
            );
            assert_eq!(
                check(&[&leaf, &ca, &high, &cert(1, 1, &limit)], RELAXED),
                Err(reason)
            );
        }
    }

    #[test]
    fn reject_incomplete_duplicate_noncanonical_or_unsupported_extensions() {
        let root = cert(1, 1, &[]);
        let leaf = cert(4, 2, &policies(&[A]));
        let one = policies(&[A]);
        for invalid in [
            policies(&[]),
            policies(&[A, A]),
            [one.clone(), one.clone()].concat(),
            extension("2.5.29.32", &seq(&[&seq(&[&id(A), b"\x05\x00"])])),
            extension("2.5.29.32", &seq(&[&seq(&[b"\x06\x04\x2a\x03\x80\x04"])])),
        ] {
            let ca = cert(2, 1, &invalid);
            assert_eq!(
                check(&[&leaf, &ca, &root], RELAXED),
                Err(InvalidCertificate)
            );
        }
        for invalid in [
            seq(&[b"\x06\x04\x55\x1d\x80\x21", b"\x04\x02\x30\x00"]),
            seq(&[&id("2.5.29.33"), b"\x04\x02\x30\x00\x05\x00"]),
            mappings(&[]),
            mappings(&[(A, B), (A, B)]),
            extension("2.5.29.33", &seq(&[&seq(&[&id(A), &id(B), &id(A)])])),
            extension("2.5.29.36", b"\x30\x00"),
            extension("2.5.29.36", b"\x30\x03\x81\x01\xff"),
            extension("2.5.29.36", b"\x30\x06\x81\x01\x01\x80\x01\x00"),
            extension("2.5.29.36", b"\x30\x06\x81\x01\x01\x81\x01\x00"),
            extension("2.5.29.54", b"\x02\x01\xff"),
            extension("2.5.29.54", b"\x02\x01\x00\x05\x00"),
        ] {
            let ca = cert(2, 1, &[one.clone(), invalid].concat());
            assert_eq!(
                check(&[&leaf, &ca, &root], RELAXED),
                Err(InvalidCertificate)
            );
        }
    }

    #[test]
    fn tightening_survives_rejected_paths_and_stale_looser_snapshots() {
        let b = binding();
        let broad = Policy {
            approved_oids: &[A, B, C],
            ..RELAXED
        };
        let mut guard = X509PolicyMappingBanGuard::new(b.clone(), broad).unwrap();
        let stale = Live {
            policy: broad,
            ..live(&b)
        };
        let tight = Live {
            policy: Policy {
                max_policies: 1,
                ..STRICT
            },
            ..live(&b)
        };
        let root = cert(1, 1, &[]);
        let leaf = cert(4, 2, &policies(&[B]));
        let wildcard = cert(2, 1, &policies(&[ANY]));
        let mapped = cert(2, 1, &[policies(&[A]), mappings(&[(A, B)])].concat());
        let many = cert(4, 1, &policies(&[A, B]));
        let removed = cert(4, 1, &policies(&[C]));
        let cases: &[(&[&[u8]], Denial)] = &[
            (&[&leaf, &wildcard, &root], AnyPolicy),
            (&[&leaf, &mapped, &root], PolicyMapping),
            (&[&many, &root], TooManyPolicies),
            (&[&removed, &root], UnapprovedPolicy),
        ];
        for &(path, _) in cases {
            assert_eq!(guard.evaluate(stale, request(&b, path), 0, permit), Ok(()));
        }
        assert_eq!(
            guard.evaluate(tight, request(&b, &[]), 5, permit),
            Err(InvalidLength)
        );
        assert_eq!(
            guard.evaluate(stale, request(&b, &[]), 4, permit),
            Err(InvalidClock)
        );
        for &(path, reason) in cases {
            assert_eq!(
                guard.evaluate(stale, request(&b, path), 5, permit),
                Err(reason)
            );
        }
        let good = cert(4, 1, &policies(&[A]));
        assert_eq!(
            guard.evaluate(stale, request(&b, &[&good, &root]), 5, permit),
            Ok(())
        );
    }

    #[test]
    fn disjoint_intersection_invalid_policy_and_bad_time_never_mutate_state() {
        let b = binding();
        let mut guard = X509PolicyMappingBanGuard::new(b.clone(), RELAXED).unwrap();
        let stale = Live {
            policy: RELAXED,
            ..live(&b)
        };
        let root = cert(1, 1, &[]);
        let leaf = cert(4, 1, &policies(&[A, B, ANY]));
        let chain: &[&[u8]] = &[&leaf, &root];
        let req = request(&b, chain);
        assert_eq!(guard.evaluate(stale, req, 3, permit), Ok(()));
        for policy in [
            Policy {
                max_policies: 1,
                ..Policy::strict(&[C])
            },
            Policy::strict(&[]),
            Policy::strict(&[A, A]),
            Policy::strict(&[A, ANY]),
            Policy::strict(&[A; MAX_POLICIES + 1]),
            Policy {
                max_policies: 0,
                ..STRICT
            },
            Policy {
                max_policies: MAX_POLICIES + 1,
                ..STRICT
            },
            Policy {
                inhibit_policy_mapping: usize::MAX,
                ..STRICT
            },
            Policy {
                inhibit_any_policy: MAX_CHAIN_LEN + 1,
                ..STRICT
            },
        ] {
            assert_eq!(
                guard.evaluate(Live { policy, ..stale }, req, MAX_UNIX_SECS, permit),
                Err(InvalidPolicy)
            );
        }
        for now in [i64::MIN, -1, 2, MAX_UNIX_SECS + 1, i64::MAX] {
            assert_eq!(
                guard.evaluate(live(&b), req, now, permit),
                Err(InvalidClock)
            );
        }
        assert_eq!(guard.last_now, 3);
        assert_eq!(guard.held_floor.depth.mapping, MAX_CHAIN_LEN);
        assert_eq!(guard.held_floor.max_policies, MAX_POLICIES);
        assert_eq!(guard.evaluate(stale, req, 3, permit), Ok(()));
        // A later intersection must use the held subset, not the initial one.
        let subset = Live {
            policy: Policy::strict(&[A, C]),
            ..stale
        };
        assert_eq!(
            guard.evaluate(subset, request(&b, &[]), 4, permit),
            Err(InvalidLength)
        );
        let disjoint = Live {
            policy: Policy::strict(&[B, C]),
            ..stale
        };
        assert_eq!(guard.evaluate(disjoint, req, 8, permit), Err(InvalidPolicy));
        let good = cert(4, 1, &policies(&[A]));
        assert_eq!(
            guard.evaluate(stale, request(&b, &[&good, &root]), 4, permit),
            Ok(())
        );
    }

    #[test]
    fn reject_noncanonical_or_oversized_approvals() {
        for text in [
            "",
            "1.2.",
            "1..2",
            "1.2.03",
            "3.1.2",
            "1.2.4294967296",
            "-0.0",
            "1.2.3\u{c}",
            "1.2.3\u{2002}",
            "1.2.3\u{115f}",
            "1.2.3\u{1160}",
            "1.2.3\u{3164}",
            "1.2.3\u{ffa0}",
            "1.2.3\u{fe00}",
            "1.2.3\u{fe0f}",
            "1.2.3\u{e0100}",
            "1.2.3\u{e01ef}",
            &"1".repeat(MAX_OID_TEXT + 1),
        ] {
            assert!(matches!(
                X509PolicyMappingBanGuard::new(binding(), Policy::strict(&[text])),
                Err(InvalidPolicy)
            ));
        }
    }

    #[test]
    fn list_caps_apply_to_each_sequence_including_mappings() {
        let root = cert(1, 1, &[]);
        let leaf = cert(4, 2, &policies(&[B]));
        let ca = cert(
            2,
            1,
            &[policies(&[A]), mappings(&[(A, A), (A, B)])].concat(),
        );
        let path: &[&[u8]] = &[&leaf, &ca, &root];
        assert_eq!(
            check(
                path,
                Policy {
                    max_policies: 2,
                    ..RELAXED
                }
            ),
            Ok(())
        );
        assert_eq!(
            check(
                path,
                Policy {
                    max_policies: 1,
                    ..RELAXED
                }
            ),
            Err(TooManyPolicies)
        );
        let names: Vec<_> = (0..MAX_POLICIES).map(|n| format!("1.2.3.{n}")).collect();
        let mut ids: Vec<_> = names.iter().map(String::as_str).collect();
        let full = cert(4, 1, &policies(&ids));
        assert_eq!(check(&[&full, &root], Policy::strict(&ids)), Ok(()));
        ids.push(ANY);
        let over = cert(4, 1, &policies(&ids));
        ids.pop();
        assert_eq!(
            check(&[&over, &root], Policy::strict(&ids)),
            Err(TooManyPolicies)
        );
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
        let leaf = cert(4, 1, &policies(&[A]));
        assert_eq!(
            check(&[&leaf, &cert(2, 2, &[])], STRICT),
            Err(BindingMismatch)
        );
        assert_eq!(
            check(&[&leaf, &cert(2, 1, &policies(&[A])), &root], STRICT),
            Err(InvalidIssuer)
        );
        assert_eq!(check(&[&leaf, &root, &root], STRICT), Err(Cycle));
        assert_eq!(
            check(&[&cert(2, 1, &policies(&[A])), &root], STRICT),
            Err(InvalidIssuer)
        );
        assert_eq!(check(&[&leaf], STRICT), Err(InvalidLength));
        assert_eq!(
            check(&[leaf.as_slice(); MAX_CHAIN_LEN + 1], STRICT),
            Err(InvalidLength)
        );
        for bad in [&[][..], &[1], &[0; MAX_CERT_DER_BYTES + 1]] {
            assert_eq!(check(&[bad, &root], STRICT), Err(InvalidCertificate));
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
            let mut guard = X509PolicyMappingBanGuard::new(b.clone(), STRICT).unwrap();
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
        let mut guard = X509PolicyMappingBanGuard::new(b.clone(), STRICT).unwrap();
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
                    max_policies: 0,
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
        let mut restored = X509PolicyMappingBanGuard::new(b.clone(), STRICT).unwrap();
        assert_eq!(restored.observe(&b, Status::Revoked), Err(Revoked));
        assert_eq!(restored.observe(&b, Status::Compromised), Err(Compromised));
        assert_eq!(restored.observe(&b, Status::Revoked), Err(Compromised));
    }

    #[test]
    fn authorization_precedes_transient_status_clock_policy_and_path() {
        let b = binding();
        let mut guard = X509PolicyMappingBanGuard::new(b.clone(), RELAXED).unwrap();
        let req = request(&b, &[]);
        for (status, reason) in [
            (Status::Quarantined, Quarantined),
            (Status::Unknown, Unknown),
            (Status::Good, InvalidPolicy),
        ] {
            let invalid = Live {
                status,
                policy: Policy {
                    max_policies: 0,
                    ..STRICT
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
        assert_eq!(guard.held_floor.depth.any, MAX_CHAIN_LEN);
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
