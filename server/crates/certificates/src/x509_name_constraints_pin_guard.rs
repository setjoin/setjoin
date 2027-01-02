//! RFC 5280 §§4.2.1.10 and 6.1.4 for a leaf-first DER path including its
//! independently pinned anchor. The path verifier must authenticate this same
//! path, including signatures, usage, path length, revocation and other critical
//! extensions. Admission alone grants no trust. Never take live evidence from a peer.
//!
//! Apply the anchor policy to every subordinate. CA extensions tighten only
//! their own path. Require a leaf SAN and support only ASCII DNS, dot-atom
//! rfc822Name and binary IP SANs. Never substitute a subject CN. As in the
//! sibling constraints profile, mailbox comparisons are ASCII case-insensitive.
//!
//! Serialize checks per binding. Persist the policy floor, monotonic clock and
//! terminal observations across restarts. Rotate generation to loosen policy.
#![forbid(unsafe_code)]

use der::{asn1::AnyRef, Decode, Reader, SliceReader, Tag, TagNumber, Tagged};
use setjoin_authz::{
    principals::{AdminPrincipal, UserPrincipal},
    ssrf,
};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::{collections::BTreeSet, fmt::Write, net::IpAddr};
use x509_parser::{certificate::X509Certificate, oid_registry as ids, x509::X509Version};

pub use crate::{
    ca_chain_depth_guard::{MAX_CERT_DER_BYTES, MAX_CHAIN_LEN},
    x509_name_constraints_guard::{Generation, Name, Policy, Subtree, MAX_CONSTRAINTS, MAX_SANS},
    x509_san_wildcard_ban_guard::Status,
};

const MAX_UNIX_SECS: i64 = 253_402_300_799;
type Pin = CtOutput<Sha256>;
const WRITE: &str = "security.write";
// Security column of admin-identity's private PERM_CLASSES, checked below.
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

/// Only fixed denial codes implement Debug. No path, name or key is returned.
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
    Quarantined,
    Unknown,
    Forbidden,
    InvalidPolicy,
    InvalidClock,
    InvalidLength,
    InvalidCertificate,
    InvalidIssuer,
    InvalidWindow,
    InvalidSan,
    SanCount,
    Excluded,
    NotPermitted,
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
    /// Pin SHA-256 of the entire DER SubjectPublicKeyInfo, including parameters.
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
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: Status,
    /// At least one DNS, rfc822Name or network/prefix IP constraint.
    /// The constraint limit bounds the live table, total path subtrees and
    /// each merged table. The name limit applies per certificate.
    pub policy: Policy<'a>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: &'a Binding,
    pub chain: &'a [&'a [u8]],
}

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
        if self.domain != Some(tenant)
            || !self.direct
            || self.user.0 <= 0
            || self.user.1 == 0
            || self.user != self.admin
            // The unconfined assignment and write grant must be the same role.
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self.classes.is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(WRITE)
            || self.permissions.contains("users.impersonate")
            || self.permissions.iter().any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct X509NameConstraintsPinGuard {
    expected: Binding,
    terminal: Status,
    held_floor: Floor,
    last_now: i64,
}

impl X509NameConstraintsPinGuard {
    pub fn new(expected: Binding, policy: Policy<'_>) -> Result<Self, Denial> {
        Ok(Self {
            expected,
            terminal: Status::Good,
            held_floor: Floor::parse(policy)?,
            last_now: 0,
        })
    }

    /// Apply authenticated status without a clock, path, policy or actor.
    /// Only terminal observations latch, with stronger evidence winning.
    pub fn observe(&mut self, binding: &Binding, status: Status) -> Result<(), Denial> {
        if !self.expected.matches(binding) {
            return Err(Denial::BindingMismatch);
        }
        let effective = self.terminal.max(status);
        if effective >= Status::Disabled {
            self.terminal = effective;
        }
        Err(match effective {
            Status::Good => return Ok(()),
            Status::Unknown => Denial::Unknown,
            Status::Quarantined => Denial::Quarantined,
            Status::Disabled => Denial::Disabled,
            Status::Revoked => Denial::Revoked,
            Status::Compromised => Denial::Compromised,
            Status::Locked => Denial::Locked,
            Status::Immutable => Denial::Immutable,
            Status::LegalHold => Denial::LegalHold,
        })
    }

    /// Use sealed principals from the same direct session and trusted Unix seconds.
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
                global: admin.global_any(SECURITY_PERMISSIONS),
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
        let observation = self.observe(live.binding, live.status);
        if matches!(
            observation,
            Ok(()) | Err(Denial::Unknown | Denial::Quarantined)
        ) {
            authorize(self.expected.tenant_id)?;
        }
        observation?;
        if !(self.last_now..=MAX_UNIX_SECS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        // Stage all fallible policy work before publishing either field. A
        // valid tightening survives even a subsequent peer certificate denial.
        let next = self.held_floor.tighten(Floor::parse(live.policy)?)?;
        self.held_floor = next;
        self.last_now = now;
        check_path(
            request.chain,
            &self.expected.anchor_spki_pin,
            &self.held_floor,
            now,
        )
    }
}

struct Floor {
    max_constraints: usize,
    max_sans: usize,
    rules: Rules,
}

impl Floor {
    fn parse(policy: Policy<'_>) -> Result<Self, Denial> {
        let count = policy
            .permitted
            .len()
            .checked_add(policy.excluded.len())
            .ok_or(Denial::InvalidPolicy)?;
        if !(1..=MAX_CONSTRAINTS).contains(&policy.max_constraints)
            || !(1..=MAX_SANS).contains(&policy.max_sans)
            || !(1..=policy.max_constraints).contains(&count)
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut rules = Rules::default();
        for (input, output) in [
            (policy.permitted, &mut rules.permitted),
            (policy.excluded, &mut rules.excluded),
        ] {
            for subtree in input {
                if subtree.minimum != 0 || subtree.maximum.is_some() {
                    return Err(Denial::InvalidPolicy);
                }
                let base = match subtree.base {
                    Name::Dns(s) => text_name(s, false, true),
                    Name::Rfc822(s) => text_name(s, true, true),
                    Name::Ip(s) => network(s),
                    _ => return Err(Denial::InvalidPolicy),
                }
                .map_err(|e| {
                    if e == Denial::Capacity {
                        e
                    } else {
                        Denial::InvalidPolicy
                    }
                })?;
                insert(output, base)?;
            }
        }
        Ok(Self {
            max_constraints: policy.max_constraints,
            max_sans: policy.max_sans,
            rules,
        })
    }

    fn tighten(&self, live: Self) -> Result<Self, Denial> {
        let max_constraints = self.max_constraints.min(live.max_constraints);
        Ok(Self {
            max_constraints,
            max_sans: self.max_sans.min(live.max_sans),
            rules: self.rules.intersect(&live.rules, max_constraints)?,
        })
    }
}

#[derive(Default)]
struct Rules {
    permitted: Vec<Base>,
    excluded: Vec<Base>,
}

// Keep each union free of duplicates and redundant descendants. Replaying a
// policy cannot consume more table space, even at the inclusive hard limit.
fn insert(table: &mut Vec<Base>, base: Base) -> Result<(), Denial> {
    if table.iter().any(|old| old.covers(&base)) {
        return Ok(());
    }
    table.retain(|old| !base.covers(old));
    if table.len() >= MAX_CONSTRAINTS {
        return Err(Denial::InvalidPolicy);
    }
    table.try_reserve(1).map_err(|_| Denial::Capacity)?;
    table.push(base);
    Ok(())
}

impl Rules {
    fn intersect(&self, other: &Self, limit: usize) -> Result<Self, Denial> {
        let mut result = Self::default();
        // Within a form, overlapping subtrees are nested. Select the narrower
        // member in both directions without building a Cartesian product.
        // Absence of a form on either side imposes no restriction on it.
        for (left, right) in [(self, other), (other, self)] {
            for base in &left.permitted {
                if !right.permitted.iter().any(|r| r.same_form(base))
                    || right.permitted.iter().any(|r| r.covers(base))
                {
                    insert(&mut result.permitted, base.try_copy()?)?;
                }
            }
            for base in &left.excluded {
                // A broader rule may arrive after the table reaches capacity.
                if right
                    .excluded
                    .iter()
                    .any(|r| r.covers(base) && !base.covers(r))
                {
                    continue;
                }
                insert(&mut result.excluded, base.try_copy()?)?;
            }
        }
        // Dropping the last entry of ANY constrained form would reopen it.
        if self
            .permitted
            .iter()
            .any(|base| !result.permitted.iter().any(|r| r.same_form(base)))
            || result
                .permitted
                .len()
                .checked_add(result.excluded.len())
                .is_none_or(|n| n > limit)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(result)
    }

    fn check(&self, mut name: Base, not_permitted: &mut bool) -> Result<(), Denial> {
        let denied = |n: &Base| self.excluded.iter().any(|base| base.covers(n));
        if denied(&name) {
            return Err(Denial::Excluded);
        }
        // A mapped SAN must pass both the original IPv6 exclusions and the
        // canonical IPv4 exclusions. Only canonical addresses grant permission.
        if let Base::Ip(ip, _) = &mut name {
            let canonical = ip.to_canonical();
            if canonical != *ip {
                *ip = canonical;
                if denied(&name) {
                    return Err(Denial::Excluded);
                }
            }
        }
        if self.permitted.iter().any(|base| base.same_form(&name))
            && !self.permitted.iter().any(|base| base.covers(&name))
        {
            *not_permitted = true;
        }
        Ok(())
    }
}

enum Base {
    Dns(String),
    Mail(String),
    Ip(IpAddr, u128),
}

impl Base {
    fn try_copy(&self) -> Result<Self, Denial> {
        Ok(match self {
            Self::Dns(s) => Self::Dns(copy_text(s)?),
            Self::Mail(s) => Self::Mail(copy_text(s)?),
            Self::Ip(ip, mask) => Self::Ip(*ip, *mask),
        })
    }

    fn same_form(&self, other: &Self) -> bool {
        std::mem::discriminant(self) == std::mem::discriminant(other)
    }

    fn covers(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Dns(base), Self::Dns(name)) => domain_covers(base, name, true),
            (Self::Mail(base), Self::Mail(name)) => {
                if base.contains('@') {
                    base == name
                } else {
                    domain_covers(
                        base,
                        name.split_once('@').map_or(name.as_str(), |(_, host)| host),
                        false,
                    )
                }
            }
            (Self::Ip(net, mask), Self::Ip(ip, child_mask)) => {
                net.is_ipv4() == ip.is_ipv4()
                    && mask & child_mask == *mask
                    && bits(*ip) & mask == bits(*net)
            }
            _ => false,
        }
    }
}

fn domain_covers(base: &str, name: &str, dns: bool) -> bool {
    if base == name {
        return true;
    }
    // A plain mailbox host is exact. A leading dot in either form requires
    // at least one additional label (and never includes the apex).
    if !dns && !base.starts_with('.') {
        return false;
    }
    let suffix = base.strip_prefix('.').unwrap_or(base);
    name.strip_suffix(suffix)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

fn copy_text(s: &str) -> Result<String, Denial> {
    let mut text = String::new();
    text.try_reserve_exact(s.len())
        .map_err(|_| Denial::Capacity)?;
    text.push_str(s);
    Ok(text)
}

fn text_name(raw: &str, mail: bool, subtree: bool) -> Result<Base, Denial> {
    use Denial::InvalidSan;
    if raw.len() > 254 || !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(InvalidSan);
    }
    let mut text = copy_text(raw)?;
    text.make_ascii_lowercase();
    let host = match text.split_once('@') {
        Some((local, host))
            if mail
                && local.len() <= 64
                && local.split('.').all(|atom| {
                    !atom.is_empty()
                        && atom.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_{}|~\x60".contains(&b)
                        })
                }) =>
        {
            host
        }
        None if subtree => text.strip_prefix('.').unwrap_or(&text),
        None if !mail => &text,
        _ => return Err(InvalidSan),
    };
    if host.len() > 253
        || !host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && !label.starts_with("xn--")
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(InvalidSan);
    }
    // Exclude shortened, hex and octal IPv4 spellings before authz invokes
    // the url::Host::parse special-host parser. No network I/O.
    let last = host.rsplit('.').next().ok_or(InvalidSan)?;
    if last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(InvalidSan);
    }
    let mut probe = String::new();
    probe
        .try_reserve_exact("https://".len() + 253)
        .map_err(|_| Denial::Capacity)?;
    probe.push_str("https://");
    probe.push_str(host);
    if !ssrf::valid_url(&probe) {
        return Err(InvalidSan);
    }
    Ok(if mail {
        Base::Mail(text)
    } else {
        Base::Dns(text)
    })
}

fn bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from(v4.to_bits()),
        IpAddr::V6(v6) => v6.to_bits(),
    }
}

fn network(raw: &str) -> Result<Base, Denial> {
    use Denial::InvalidPolicy;
    if raw.len() > 49 {
        return Err(InvalidPolicy);
    }
    let (address, prefix) = raw.split_once('/').ok_or(InvalidPolicy)?;
    if (prefix.len() > 1 && prefix.starts_with('0')) || !prefix.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(InvalidPolicy);
    }
    let address = address.parse::<IpAddr>().map_err(|_| InvalidPolicy)?;
    let canonical = address.to_canonical();
    // Cross-check textual policy hosts through authz's url::Host::parse
    // path after canonicalization. Its public-address filter must agree
    // with the typed address. Private networks are valid X.509 subtrees.
    let mut probe = String::new();
    probe
        .try_reserve_exact("https://[]".len() + 45)
        .map_err(|_| Denial::Capacity)?;
    match canonical {
        IpAddr::V4(v4) => write!(probe, "https://{v4}"),
        IpAddr::V6(v6) => write!(probe, "https://[{v6}]"),
    }
    .map_err(|_| Denial::Capacity)?;
    if ssrf::valid_url(&probe) == ssrf::blocked(canonical) {
        return Err(InvalidPolicy);
    }
    // Prefix lengths are expressed in the original address family.
    subnet(address, prefix.parse().map_err(|_| InvalidPolicy)?)
}

fn subnet(address: IpAddr, prefix: u32) -> Result<Base, Denial> {
    let width: u32 = if address.is_ipv4() { 32 } else { 128 };
    let remaining = width.checked_sub(prefix).ok_or(Denial::InvalidPolicy)?;
    let ip = address.to_canonical();
    let mask = if remaining == 128 {
        0
    } else {
        u128::MAX
            .checked_shl(remaining)
            .ok_or(Denial::InvalidPolicy)?
    };
    if (ip.is_ipv4() && remaining > 32) || bits(ip) & !mask != 0 {
        return Err(Denial::InvalidPolicy);
    }
    Ok(Base::Ip(ip, mask))
}

fn check_path(chain: &[&[u8]], anchor: &Pin, floor: &Floor, now: i64) -> Result<(), Denial> {
    use Denial::*;
    if !(2..=MAX_CHAIN_LEN).contains(&chain.len()) {
        return Err(InvalidLength);
    }
    let mut seen = Vec::new();
    seen.try_reserve_exact(chain.len()).map_err(|_| Capacity)?;
    let mut issuer = None;
    let mut path_rules = None;
    let mut remaining = floor.max_constraints;
    let mut not_permitted = false;
    for (index, &bytes) in chain.iter().enumerate().rev() {
        if !(1..=MAX_CERT_DER_BYTES).contains(&bytes.len()) {
            return Err(InvalidCertificate);
        }
        let cert = crate::certificate::parse(bytes).map_err(|_| InvalidCertificate)?;
        let pin = Pin::new(Sha256::digest(cert.public_key().raw));
        let root = seen.is_empty();
        if root && &pin != anchor {
            return Err(BindingMismatch);
        }
        if pin == Pin::new([0; 32].into())
            || seen.iter().fold(false, |found, p| found | (p == &pin))
            || cert.version() != X509Version::V3
            || cert.issuer().iter_attributes().next().is_none()
            || cert.public_key().subject_public_key.unused_bits != 0
            || cert.public_key().subject_public_key.data.is_empty()
            || cert.signature_value.unused_bits != 0
            || cert.signature_value.data.is_empty()
        {
            return Err(InvalidCertificate);
        }
        seen.push(pin);
        let start = cert.validity().not_before.timestamp();
        let end = cert.validity().not_after.timestamp();
        if start >= end || !(start..=end).contains(&now) {
            return Err(InvalidWindow);
        }
        if issuer.is_some_and(|dn| dn != cert.issuer().as_raw()) {
            return Err(InvalidIssuer);
        }
        let subject = cert.tbs_certificate.subject.as_raw();
        issuer = Some(subject);
        let leaf = index == 0;
        let basic = cert
            .get_extension_unique(&ids::OID_X509_EXT_BASIC_CONSTRAINTS)
            .map_err(|_| InvalidCertificate)?;
        let (ca, depth) = match basic {
            Some(ext) => AnyRef::from_der(ext.value)?.sequence(|r| -> der::Result<_> {
                Ok((Option::<bool>::decode(r)?, Option::<u32>::decode(r)?))
            })?,
            None => (None, None),
        };
        let signing =
            crate::ca_chain_depth_guard::key_cert_sign(&cert).map_err(|_| InvalidCertificate)?;
        if (leaf && (ca.is_some() || depth.is_some()))
            || (!leaf && (ca != Some(true) || !basic.is_some_and(|b| b.critical)))
            || signing == Some(leaf)
        {
            return Err(InvalidIssuer);
        }
        let rules = path_rules.as_ref().unwrap_or(&floor.rules);
        // Self-issued rollovers are exempt from ancestor name checks only.
        // Their own constraints still bind all subsequent certificates.
        if !root && (leaf || subject != cert.issuer().as_raw()) {
            check_names(&cert, leaf, rules, floor.max_sans, &mut not_permitted)?;
        }
        if let Some(ext) = cert
            .get_extension_unique(&ids::OID_X509_EXT_NAME_CONSTRAINTS)
            .map_err(|_| InvalidCertificate)?
        {
            if leaf || !ext.critical {
                return Err(InvalidCertificate);
            }
            let next = constraints(ext.value, &mut remaining)?;
            path_rules = Some(rules.intersect(&next, floor.max_constraints)?);
        }
    }
    if not_permitted {
        return Err(NotPermitted);
    }
    Ok(())
}

fn check_names(
    cert: &X509Certificate<'_>,
    leaf: bool,
    rules: &Rules,
    limit: usize,
    not_permitted: &mut bool,
) -> Result<(), Denial> {
    let mut remaining = limit;
    let mut check = |name| {
        remaining = remaining.checked_sub(1).ok_or(Denial::SanCount)?;
        rules.check(name, not_permitted)
    };
    let san = cert
        .get_extension_unique(&ids::OID_X509_EXT_SUBJECT_ALT_NAME)
        .map_err(|_| Denial::InvalidCertificate)?;
    if let Some(ext) = san {
        if !ext.critical && cert.subject().iter_attributes().next().is_none() {
            return Err(Denial::InvalidSan);
        }
        AnyRef::from_der(ext.value)?.sequence(|reader| {
            if reader.is_finished() {
                return Err(Denial::SanCount);
            }
            while !reader.is_finished() {
                check(general_name(AnyRef::decode(reader)?, false)?)?;
            }
            Ok(())
        })?;
    } else if leaf {
        return Err(Denial::SanCount);
    }
    // Include legacy subject emailAddress attributes, even alongside SANs.
    for attr in cert.subject().iter_email() {
        check(text_name(
            attr.as_str().map_err(|_| Denial::InvalidSan)?,
            true,
            false,
        )?)?;
    }
    Ok(())
}

// Decode original DER so duplicate fields, empty lists, unsupported forms,
// explicit DEFAULT minimum, maximum and unconsumed bytes all fail closed.
fn constraints(value: &[u8], remaining: &mut usize) -> Result<Rules, Denial> {
    AnyRef::from_der(value)?.sequence(|seq| {
        let mut rules = Rules::default();
        let mut previous = None;
        while !seq.is_finished() {
            let field = AnyRef::decode(seq)?;
            let Tag::ContextSpecific {
                constructed: true,
                number: TagNumber(n),
            } = field.tag()
            else {
                return Err(Denial::InvalidCertificate);
            };
            if previous.is_some_and(|old| old >= n) || field.value().is_empty() {
                return Err(Denial::InvalidCertificate);
            }
            previous = Some(n);
            let table = match n {
                0 => &mut rules.permitted,
                1 => &mut rules.excluded,
                _ => return Err(Denial::InvalidCertificate),
            };
            let mut list = SliceReader::new(field.value())?;
            while !list.is_finished() {
                *remaining = remaining.checked_sub(1).ok_or(Denial::InvalidPolicy)?;
                let base = AnyRef::decode(&mut list)?
                    .sequence(|r| general_name(AnyRef::decode(r)?, true))?;
                insert(table, base)?;
            }
        }
        previous.ok_or(Denial::InvalidCertificate)?;
        Ok(rules)
    })
}

fn general_name(name: AnyRef<'_>, subtree: bool) -> Result<Base, Denial> {
    use Denial::InvalidSan;
    let Tag::ContextSpecific {
        constructed: false,
        number: TagNumber(n),
    } = name.tag()
    else {
        return Err(InvalidSan);
    };
    let raw = name.value();
    match n {
        1 | 2 => text_name(
            std::str::from_utf8(raw).map_err(|_| InvalidSan)?,
            n == 1,
            subtree,
        ),
        7 if subtree => {
            let half = match raw.len() {
                8 => 4,
                32 => 16,
                _ => return Err(InvalidSan),
            };
            let (addr, mask) = raw.split_at_checked(half).ok_or(InvalidSan)?;
            let prefix = match binary_ip(mask)? {
                IpAddr::V4(m) if m.to_bits().leading_ones() == m.to_bits().count_ones() => {
                    m.to_bits().leading_ones()
                }
                IpAddr::V6(m) if m.to_bits().leading_ones() == m.to_bits().count_ones() => {
                    m.to_bits().leading_ones()
                }
                _ => return Err(InvalidSan),
            };
            subnet(binary_ip(addr)?, prefix)
        }
        7 => Ok(Base::Ip(binary_ip(raw)?, u128::MAX)),
        _ => Err(InvalidSan),
    }
}

fn binary_ip(raw: &[u8]) -> Result<IpAddr, Denial> {
    if let Ok(v4) = <[u8; 4]>::try_from(raw) {
        return Ok(v4.into());
    }
    <[u8; 16]>::try_from(raw)
        .map(IpAddr::from)
        .map_err(|_| Denial::InvalidSan)
}

#[cfg(test)]
mod tests {
    use super::{Denial::*, Name::*, *};
    use der::{
        asn1::{BitStringRef, ObjectIdentifier},
        Encode,
    };

    const GEN: Generation = Generation(1);
    const fn rule(base: Name<'_>) -> Subtree<'_> {
        Subtree {
            base,
            minimum: 0,
            maximum: None,
        }
    }

    const POLICY: Policy<'_> = Policy {
        max_sans: MAX_SANS,
        max_constraints: MAX_CONSTRAINTS,
        permitted: &[
            rule(Dns("example.org")),
            rule(Rfc822(".example.org")),
            rule(Ip("192.0.2.0/24")),
            rule(Ip("2001:db8::/32")),
        ],
        excluded: &[rule(Dns("blocked.example.org"))],
    };

    fn binding() -> Binding {
        Binding::new(1, Sha256::digest(spki(1)).into(), GEN).unwrap()
    }

    fn guard() -> X509NameConstraintsPinGuard {
        X509NameConstraintsPinGuard::new(binding(), POLICY).unwrap()
    }

    fn live(b: &Binding) -> Live<'_> {
        Live {
            binding: b,
            status: Status::Good,
            policy: POLICY,
        }
    }

    fn direct(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, 1);
        Ok(())
    }

    #[test]
    fn binding_precedes_all_latch_reads_and_writes() {
        let b = binding();
        let mut g = guard();
        for invalid in [
            Binding::new(0, [1; 32], GEN),
            Binding::new(-1, [1; 32], GEN),
            Binding::new(1, [0; 32], GEN),
            Binding::new(1, [1; 32], Generation(0)),
        ] {
            assert!(matches!(invalid, Err(InvalidBinding)));
        }
        let req = Request {
            binding: &b,
            chain: &[],
        };
        for foreign in [
            Binding {
                tenant_id: 2,
                ..b.clone()
            },
            Binding {
                generation: Generation(2),
                ..b.clone()
            },
            Binding::new(1, [1; 32], GEN).unwrap(),
        ] {
            let mut isolated = guard();
            for status in [Status::Compromised, Status::Quarantined, Status::Good] {
                let record = Live { status, ..live(&b) };
                let other = Request {
                    binding: &foreign,
                    ..req
                };
                assert_eq!(isolated.observe(&foreign, status), Err(BindingMismatch));
                assert_eq!(
                    isolated.evaluate(record, other, -1, |_| unreachable!()),
                    Err(BindingMismatch)
                );
                assert_eq!(
                    isolated.evaluate(
                        Live {
                            binding: &foreign,
                            ..record
                        },
                        req,
                        -1,
                        |_| unreachable!()
                    ),
                    Err(BindingMismatch)
                );
                assert_eq!(isolated.observe(&b, Status::Good), Ok(()));
                assert_eq!(g.observe(&b, Status::Revoked), Err(Revoked));
                assert_eq!(g.evaluate(record, other, 1, direct), Err(BindingMismatch));
                assert_eq!(g.observe(&foreign, status), Err(BindingMismatch));
                assert_eq!(g.observe(&b, Status::Good), Err(Revoked));
            }
        }
    }

    #[test]
    fn terminal_order_and_transient_authorization() {
        let b = binding();
        let mut g = guard();
        let req = Request {
            binding: &b,
            chain: &[],
        };
        for (status, denial) in [
            (Status::Good, InvalidClock),
            (Status::Unknown, Unknown),
            (Status::Quarantined, Quarantined),
        ] {
            let mut record = Live { status, ..live(&b) };
            record.policy.max_constraints = 0;
            assert_eq!(
                g.evaluate(record, req, -1, |_| Err(Forbidden)),
                Err(Forbidden)
            );
            assert_eq!(g.evaluate(record, req, -1, direct), Err(denial));
            assert_eq!(g.observe(&b, Status::Good), Ok(()));
        }
        for (status, denial) in [
            (Status::Disabled, Disabled),
            (Status::Revoked, Revoked),
            (Status::Compromised, Compromised),
            (Status::Locked, Locked),
            (Status::Immutable, Immutable),
            (Status::LegalHold, LegalHold),
        ] {
            let record = Live { status, ..live(&b) };
            assert_eq!(
                g.evaluate(record, req, i64::MAX, |_| unreachable!()),
                Err(denial)
            );
            assert_eq!(g.observe(&b, Status::Disabled), Err(denial));
            assert_eq!(g.observe(&b, Status::Good), Err(denial));
        }
        let mut other = guard();
        assert_eq!(other.observe(&b, Status::Revoked), Err(Revoked));
        assert_eq!(other.observe(&b, Status::Compromised), Err(Compromised));
        assert_eq!(other.observe(&b, Status::Revoked), Err(Compromised));
    }

    #[test]
    fn tenant_security_grant_is_indivisible() {
        let source = include_str!("../../domains/admin-identity/src/roles.rs");
        let (_, source) = source.split_once("const PERM_CLASSES:").unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security.len(), SECURITY_PERMISSIONS.len());
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());

        let all = security.into_iter().map(String::from).collect();
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from([WRITE.into()]);
        let valid = || Access {
            user: (5, 7),
            admin: (5, 7),
            domain: Some(1),
            direct: true,
            admin_scope: Some(1),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&classes),
            permissions: &permissions,
        };
        assert_eq!(valid().require_direct_user(1), Ok(()));
        assert_eq!(
            Access {
                permissions: &all,
                ..valid()
            }
            .require_direct_user(1),
            Ok(())
        );
        for bad in [
            Access {
                domain: None,
                ..valid()
            },
            Access {
                domain: Some(2),
                ..valid()
            },
            Access {
                admin_scope: None,
                ..valid()
            },
            Access {
                admin_scope: Some(2),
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
                direct: false,
                ..valid()
            },
            Access {
                admin: (5, 6),
                ..valid()
            },
            Access {
                admin: (6, 7),
                ..valid()
            },
            Access {
                user: (5, 0),
                admin: (5, 0),
                ..valid()
            },
            Access {
                user: (0, 7),
                admin: (0, 7),
                ..valid()
            },
            Access {
                classes: None,
                ..valid()
            },
            Access {
                classes: Some(&BTreeSet::from(["security".into(), "audit".into()])),
                ..valid()
            },
            Access {
                permissions: &BTreeSet::from(["users.read".into()]),
                ..valid()
            },
            Access {
                permissions: &BTreeSet::from([WRITE.into(), "users.impersonate".into()]),
                ..valid()
            },
            Access {
                permissions: &BTreeSet::from([WRITE.into(), "audit.read".into()]),
                ..valid()
            },
        ] {
            assert_eq!(bad.require_direct_user(1), Err(Forbidden));
        }
    }

    // Synthetic Ed25519 DER. Signature verification is a separate path step.
    fn tagged(tag: Tag, bytes: &[u8]) -> Vec<u8> {
        AnyRef::new(tag, bytes).unwrap().to_der().unwrap()
    }
    fn seq(fields: &[&[u8]]) -> Vec<u8> {
        tagged(Tag::Sequence, &fields.concat())
    }
    fn context(n: u32, constructed: bool, value: &[u8]) -> Vec<u8> {
        tagged(
            Tag::ContextSpecific {
                constructed,
                number: TagNumber(n),
            },
            value,
        )
    }
    fn oid(s: &str) -> Vec<u8> {
        ObjectIdentifier::new(s).unwrap().to_der().unwrap()
    }
    fn name(id: u8) -> Vec<u8> {
        let cn = tagged(Tag::Utf8String, id.to_string().as_bytes());
        seq(&[&tagged(Tag::Set, &seq(&[&oid("2.5.4.3"), &cn]))])
    }
    fn spki(key: u8) -> Vec<u8> {
        let key = BitStringRef::from_bytes(&[key; 32])
            .unwrap()
            .to_der()
            .unwrap();
        seq(&[&seq(&[&oid("1.3.101.112")]), &key])
    }
    fn cert(key: u8, subject: u8, issuer: u8, extensions: &[u8]) -> Vec<u8> {
        let alg = seq(&[&oid("1.3.101.112")]);
        let dates = seq(&[b"\x17\x0d700101000000Z", b"\x17\x0d240101000000Z"]);
        let tbs = seq(&[
            &context(0, true, &2u8.to_der().unwrap()),
            &key.to_der().unwrap(),
            &alg,
            &name(issuer),
            &dates,
            &name(subject),
            &spki(key),
            &context(3, true, &seq(&[extensions])),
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
    fn ext(id: &str, bytes: &[u8]) -> Vec<u8> {
        seq(&[
            &oid(id),
            &true.to_der().unwrap(),
            &tagged(Tag::OctetString, bytes),
        ])
    }
    fn ca(key: u8, subject: u8, extra: &[u8]) -> Vec<u8> {
        let basic = ext("2.5.29.19", &seq(&[&true.to_der().unwrap()]));
        cert(key, subject, 1, &[basic.as_slice(), extra].concat())
    }
    fn san(names: &[Vec<u8>]) -> Vec<u8> {
        ext("2.5.29.17", &tagged(Tag::Sequence, &names.concat()))
    }
    fn dns(s: &str) -> Vec<u8> {
        context(2, false, s.as_bytes())
    }
    fn mail(s: &str) -> Vec<u8> {
        context(1, false, s.as_bytes())
    }
    fn ip(bytes: &[u8]) -> Vec<u8> {
        context(7, false, bytes)
    }
    fn nc(n: u32, names: &[Vec<u8>]) -> Vec<u8> {
        let bases = names.iter().flat_map(|s| seq(&[s])).collect::<Vec<_>>();
        ext("2.5.29.30", &seq(&[&context(n, true, &bases)]))
    }
    fn check(names: &[Vec<u8>], root: &[u8]) -> Result<(), Denial> {
        let b = binding();
        let chain: &[&[u8]] = &[&cert(3, 3, 1, &san(names)), &ca(1, 1, root)];
        guard().evaluate(live(&b), Request { binding: &b, chain }, 0, direct)
    }

    #[test]
    fn matching_san_cannot_mask_trailing_issuer_key_usage_data() {
        let names = [dns("mail.example.org")];
        let usage = [3, 2, 2, 4];
        assert_eq!(check(&names, &ext("2.5.29.15", &usage)), Ok(()));
        assert_eq!(
            check(&names, &ext("2.5.29.15", &usage.repeat(2))),
            Err(InvalidCertificate)
        );
    }

    #[test]
    fn disjoint_live_permits_and_bad_clocks_do_not_poison_state() {
        let b = binding();
        let mut g = guard();
        let chain: &[&[u8]] = &[
            &cert(
                3,
                3,
                1,
                &san(&[dns("example.org"), mail("a@m.example.org")]),
            ),
            &ca(1, 1, &[]),
        ];
        let req = Request { binding: &b, chain };
        assert_eq!(g.evaluate(live(&b), req, 1, direct), Ok(()));
        for (disjoint, overlap) in [
            (Dns("example.net"), Rfc822("m.example.org")),
            (Rfc822("example.org"), Dns("example.org")),
            (Ip("198.51.100.0/24"), Dns("example.org")),
        ] {
            let permitted = [rule(disjoint), rule(overlap)];
            let policy = Policy {
                permitted: &permitted,
                max_sans: 1,
                excluded: &[rule(Dns("x.example.org"))],
                ..POLICY
            };
            assert!(Floor::parse(policy).is_ok());
            assert_eq!(
                g.evaluate(Live { policy, ..live(&b) }, req, 200, direct),
                Err(InvalidPolicy)
            );
            assert_eq!(g.last_now, 1);
            assert_eq!(g.evaluate(live(&b), req, 1, direct), Ok(()));
        }
        let tighter = Policy {
            permitted: &[rule(Dns("mail.example.org"))],
            ..POLICY
        };
        let record = Live {
            policy: tighter,
            ..live(&b)
        };
        for now in [i64::MIN, -1, 0, MAX_UNIX_SECS + 1, i64::MAX] {
            assert_eq!(g.evaluate(record, req, now, direct), Err(InvalidClock));
        }
        let invalid = Policy {
            max_sans: 0,
            ..tighter
        };
        assert_eq!(
            g.evaluate(
                Live {
                    policy: invalid,
                    ..record
                },
                req,
                300,
                direct
            ),
            Err(InvalidPolicy)
        );
        assert_eq!(g.evaluate(live(&b), req, 1, direct), Ok(()));
        assert_eq!(g.evaluate(record, req, 2, direct), Err(NotPermitted));
        assert_eq!(g.evaluate(live(&b), req, 3, direct), Err(NotPermitted));
        assert_eq!(guard().evaluate(live(&b), req, 0, direct), Ok(()));
    }

    #[test]
    fn broader_exclusions_free_capacity_regardless_of_rule_order() {
        let names: Vec<_> = (0..MAX_CONSTRAINTS)
            .map(|i| format!("n{i}.example.org"))
            .collect();
        let excluded: Vec<_> = names.iter().map(|s| rule(Dns(s))).collect();
        let held = Floor::parse(Policy {
            permitted: &[],
            excluded: &excluded,
            ..POLICY
        })
        .unwrap();
        let parent = rule(Dns("example.org"));
        let other = rule(Dns("other.example.net"));
        for rules in [[other, parent], [parent, other]] {
            let live = Floor::parse(Policy {
                permitted: &[],
                excluded: &rules,
                ..POLICY
            })
            .unwrap();
            let merged = held.tighten(live).unwrap();
            assert_eq!(merged.rules.excluded.len(), 2);
            let mut not_permitted = false;
            for (name, expected) in [
                ("new.example.org", Err(Excluded)),
                ("other.example.net", Err(Excluded)),
                ("mail.example.net", Ok(())),
            ] {
                let san = text_name(name, false, false).unwrap();
                assert_eq!(merged.rules.check(san, &mut not_permitted), expected);
            }
            assert!(!not_permitted);
        }
    }

    #[test]
    fn replaying_a_full_table_is_idempotent_and_overflow_is_atomic() {
        let b = binding();
        let policy = Policy {
            max_constraints: 2,
            permitted: &[rule(Dns("example.org"))],
            ..POLICY
        };
        let mut g = X509NameConstraintsPinGuard::new(b.clone(), policy).unwrap();
        let req = Request {
            binding: &b,
            chain: &[
                &cert(3, 3, 1, &san(&[dns("x.example.org")])),
                &ca(1, 1, &[]),
            ],
        };
        let record = Live { policy, ..live(&b) };
        for _ in 0..3 {
            assert_eq!(g.evaluate(record, req, 1, direct), Ok(()));
        }
        let overflow = Policy {
            excluded: &[rule(Dns("x.example.org"))],
            ..policy
        };
        assert_eq!(
            g.evaluate(
                Live {
                    policy: overflow,
                    ..record
                },
                req,
                100,
                direct
            ),
            Err(InvalidPolicy)
        );
        assert_eq!(g.evaluate(record, req, 1, direct), Ok(()));
        let broad = Policy {
            permitted: &[rule(Dns("org"))],
            excluded: &[],
            ..policy
        };
        let blocked = Request {
            binding: &b,
            chain: &[
                &cert(3, 3, 1, &san(&[dns("blocked.example.org")])),
                &ca(1, 1, &[]),
            ],
        };
        assert_eq!(
            g.evaluate(
                Live {
                    policy: broad,
                    ..record
                },
                blocked,
                1,
                direct
            ),
            Err(Excluded)
        );
    }

    #[test]
    fn excluded_beats_any_permission_failure_for_every_form() {
        let exclusions = nc(
            1,
            &[
                mail("admin@m.example.org"),
                ip(&[192, 0, 2, 128, 255, 255, 255, 128]),
            ],
        );
        let outside = dns("badexample.org");
        for denied in [
            dns("a.BLOCKED.example.org"),
            mail("Admin@M.example.org"),
            ip(&[192, 0, 2, 255]),
        ] {
            assert_eq!(
                check(&[outside.clone(), denied.clone()], &exclusions),
                Err(Excluded)
            );
            assert_eq!(
                check(&[denied, outside.clone()], &exclusions),
                Err(Excluded)
            );
        }
        assert_eq!(check(&[outside], &exclusions), Err(NotPermitted));
        assert_eq!(
            check(
                &[
                    dns("example.ORG"),
                    mail("x@m.example.org"),
                    ip(&[192, 0, 2, 127])
                ],
                &exclusions
            ),
            Ok(())
        );
        assert_eq!(check(&[mail("x@example.org")], &[]), Err(NotPermitted));
    }

    #[test]
    fn chain_intersects_each_form_without_retaining_peer_constraints() {
        let root = ca(1, 1, &nc(0, &[dns(".example.org"), mail("m.example.org")]));
        let issuer = ca(
            2,
            2,
            &nc(
                0,
                &[
                    dns("a.example.org"),
                    dns("b.example.org"),
                    mail("x@m.example.org"),
                ],
            ),
        );
        let b = binding();
        let mut g = guard();
        let mut verify = |name: Vec<u8>, authority: &[u8]| {
            let leaf = cert(3, 3, 2, &san(&[name]));
            g.evaluate(
                live(&b),
                Request {
                    binding: &b,
                    chain: &[&leaf, authority, &root],
                },
                0,
                direct,
            )
        };
        for allowed in [
            dns("A.example.org"),
            dns("a.b.example.org"),
            mail("x@M.example.org"),
        ] {
            assert_eq!(verify(allowed, &issuer), Ok(()));
        }
        for denied in [
            dns("example.org"),
            dns("c.example.org"),
            mail("y@m.example.org"),
            mail("x@a.m.example.org"),
        ] {
            assert_eq!(verify(denied, &issuer), Err(NotPermitted));
        }
        assert_eq!(verify(dns("c.example.org"), &ca(2, 2, &[])), Ok(()));
        assert_eq!(
            verify(
                dns("a.example.org"),
                &ca(2, 2, &nc(0, &[dns("example.net")]))
            ),
            Err(InvalidPolicy)
        );
        assert_eq!(
            verify(
                dns("a.example.org"),
                &ca(2, 2, &san(&[dns("blocked.example.org")]))
            ),
            Err(Excluded)
        );
    }

    #[test]
    fn self_issued_rollover_still_constrains_the_leaf_and_anchor_is_pinned() {
        let b = binding();
        let root = ca(1, 1, &[]);
        let rollover = ca(
            2,
            1,
            &[
                san(&[dns("blocked.example.org")]),
                nc(1, &[dns("x.example.org")]),
            ]
            .concat(),
        );
        let leaf = cert(3, 3, 1, &san(&[dns("x.example.org")]));
        let verify =
            |chain: &[&[u8]]| guard().evaluate(live(&b), Request { binding: &b, chain }, 0, direct);
        assert_eq!(verify(&[&leaf, &rollover, &root]), Err(Excluded));
        assert_eq!(verify(&[&leaf, &root]), Ok(()));
        assert_eq!(verify(&[&leaf, &ca(4, 1, &[])]), Err(BindingMismatch));
        assert_eq!(verify(&[&leaf, &ca(1, 2, &[])]), Err(InvalidIssuer));
        assert_eq!(verify(&[&root]), Err(InvalidLength));
        assert_eq!(
            verify(&[root.as_slice(); MAX_CHAIN_LEN + 1]),
            Err(InvalidLength)
        );
        assert_eq!(
            verify(&[&vec![0; MAX_CERT_DER_BYTES + 1], &root]),
            Err(InvalidCertificate)
        );
        assert_eq!(
            verify(&[&cert(3, 3, 1, &ext("2.5.29.19", b"\x30\x00")), &root]),
            Err(SanCount)
        );
    }

    #[test]
    fn canonical_mapped_ip_cannot_escape_either_family_of_exclusions() {
        for cidr in ["0.0.0.0/0", "::/0", "::ffff:192.0.2.0/120", "2001:db8::/32"] {
            assert!(network(cidr).is_ok());
        }
        let mapped = "::ffff:192.0.2.1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        let v4 = nc(1, &[ip(&[192, 0, 2, 0, 255, 255, 255, 0])]);
        let v6 = nc(1, &[ip(&[0; 32])]);
        assert_eq!(check(&[ip(&mapped)], &[]), Ok(()));
        assert_eq!(check(&[ip(&mapped)], &v4), Err(Excluded));
        assert_eq!(check(&[ip(&mapped)], &v6), Err(Excluded));
        assert_eq!(check(&[ip(&[192, 0, 2, 1])], &v6), Ok(()));
        let mut net = [0; 32];
        net[..4].copy_from_slice(&[0x20, 1, 0x0d, 0xb8]);
        net[16..21].copy_from_slice(&[255, 255, 255, 255, 128]);
        let permits = nc(0, &[ip(&net)]);
        for (address, expected) in [
            ("2001:db8:7fff::", Ok(())),
            ("2001:db8:8000::", Err(NotPermitted)),
        ] {
            let octets = address.parse::<std::net::Ipv6Addr>().unwrap().octets();
            assert_eq!(check(&[ip(&octets)], &permits), expected);
        }
        for bad in [
            "192.0.2.1/24",
            "192.0.2.0/33",
            "192.0.2.0/+24",
            "192.0.2.0/024",
            "::/129",
            "::ffff:0:0/95",
        ] {
            assert!(network(bad).is_err());
        }
    }

    #[test]
    fn reject_malformed_unsupported_and_unbounded_inputs() {
        let full = [rule(Dns("example.org")); MAX_CONSTRAINTS];
        assert!(Floor::parse(Policy {
            permitted: &full,
            excluded: &[],
            ..POLICY
        })
        .is_ok());
        for invalid in [
            Policy {
                permitted: &full,
                ..POLICY
            },
            Policy {
                max_constraints: usize::MAX,
                ..POLICY
            },
            Policy {
                max_sans: MAX_SANS + 1,
                ..POLICY
            },
            Policy {
                permitted: &[],
                excluded: &[],
                ..POLICY
            },
            Policy {
                excluded: &[rule(Unsupported)],
                ..POLICY
            },
            Policy {
                excluded: &[Subtree {
                    minimum: 1,
                    ..rule(Dns("a"))
                }],
                ..POLICY
            },
            Policy {
                excluded: &[Subtree {
                    maximum: Some(0),
                    ..rule(Dns("a"))
                }],
                ..POLICY
            },
        ] {
            assert!(matches!(Floor::parse(invalid), Err(InvalidPolicy)));
        }
        let names = vec![dns("example.org"); MAX_SANS];
        assert_eq!(check(&names, &[]), Ok(()));
        assert_eq!(
            check(&vec![dns("example.org"); MAX_SANS + 1], &[]),
            Err(SanCount)
        );
        let field = context(0, true, &seq(&[&dns("example.org")]));
        for bad in [
            seq(&[]),
            seq(&[&field, &field]),
            seq(&[&context(1, true, &[])]),
            seq(&[&context(
                0,
                true,
                &seq(&[&dns("example.org"), b"\x80\x01\x00"]),
            )]),
            seq(&[&context(
                0,
                true,
                &seq(&[&ip(&[192, 0, 2, 0, 255, 0, 255, 0])]),
            )]),
            seq(&[&context(
                0,
                true,
                &seq(&[&context(6, false, b"example.org")]),
            )]),
            [seq(&[&field]), vec![0]].concat(),
        ] {
            assert!(constraints(&bad, &mut 1).is_err());
        }
        assert!(constraints(&seq(&[&field]), &mut 0).is_err());
        assert!(check(
            &[
                dns("example.org"),
                context(6, false, b"https://example.org")
            ],
            &[]
        )
        .is_err());
    }

    #[test]
    fn no_lossy_normalization_or_invisible_names() {
        for s in [
            "",
            "example.org.",
            ".example.org",
            "a..example.org",
            "*.example.org",
            "a-.example.org",
            "xn--bcher-kva.example.org",
            "XN--a.example.org",
            "0Xc0000201",
            "192.0.2.1",
            "0.1",
            "-0.0",
            "a%00.example.org",
            &"a".repeat(255),
        ] {
            assert!(text_name(s, false, false).is_err());
        }
        for s in [
            "a@b.example.org.",
            "a..b@b.example.org",
            "a@@b.example.org",
            "@b.example.org",
            "a@Xn--abc.example.org",
        ] {
            assert!(text_name(s, true, false).is_err());
        }
        for c in [
            ' ',
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2067}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            for subtree in [true, false] {
                assert!(text_name(&format!("a{c}b.example.org"), false, subtree).is_err());
                assert!(text_name(&format!("a{c}b@m.example.org"), true, subtree).is_err());
            }
        }
    }
}
