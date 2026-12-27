//! DNS-only SAN admission for one pinned X.509 leaf. The path verifier owns
//! signatures, trust, validity, usage and revocation for the same DER. Supply
//! the reference host independently. A subject CN never supplies identity.
//!
//! Serialize checks and authenticated events per certificate generation.
//! Restore the policy floor, clock and terminal history before reuse after
//! restart. Only a new generation may relax a restriction.
#![forbid(unsafe_code)]

use crate::acme_challenge_token_guard::{canonical_domain, ChallengeKind};
use der::{asn1::AnyRef, Decode, Reader, Tag, TagNumber, Tagged};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
use x509_parser::{oid_registry::OID_X509_EXT_SUBJECT_ALT_NAME, x509::X509Version};

pub use crate::{
    ca_chain_depth_guard::MAX_CERT_DER_BYTES,
    x509_san_wildcard_ban_guard::{Generation, Status, MAX_SANS},
};

const MAX_UNIX_SECS: i64 = 253_402_300_799;
const MAX_DNS_BYTES: usize = 253;
const MAX_LABELS: usize = 127;
pub const MAX_SUFFIXES: usize = 64;
type PublicSuffix = fn(&str) -> Option<&str>;
type Pin = CtOutput<Sha256>;

// Security column of admin-identity's private PERM_CLASSES, checked below.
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

/// Only fixed codes are printable. No input, pin or name is returned.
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
    InvalidCertificate,
    InvalidReference,
    MissingSan,
    SanCount,
    InvalidSan,
    DuplicateSan,
    NameMismatch,
    Capacity,
}

impl From<der::Error> for Denial {
    fn from(_: der::Error) -> Self {
        Self::InvalidSan
    }
}

#[derive(Clone)]
pub struct Binding {
    tenant_id: i64,
    cert_id: i64,
    generation: Generation,
    thumbprint: Pin,
}

impl Binding {
    /// Independently provision SHA-256 of the entire certificate DER.
    pub fn new(
        tenant_id: i64,
        cert_id: i64,
        generation: Generation,
        thumbprint: [u8; 32],
    ) -> Result<Self, Denial> {
        let thumbprint = Pin::new(thumbprint.into());
        if tenant_id <= 0
            || cert_id <= 0
            || generation == Generation(0)
            || thumbprint == Pin::new([0; 32].into())
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            cert_id,
            generation,
            thumbprint,
        })
    }

    fn matches(&self, other: &Self) -> bool {
        (self.tenant_id == other.tenant_id)
            & (self.cert_id == other.cert_id)
            & (self.generation == other.generation)
            & (self.thumbprint == other.thumbprint)
    }
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub allow_wildcards: bool,
    /// Minimum concrete labels in each name, excluding any "*." prefix.
    pub min_labels: usize,
    pub max_sans: usize,
    /// Each root admits itself and descendants at DNS label boundaries.
    pub allowed_suffixes: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: Status,
    pub policy: Policy<'a>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: &'a Binding,
    pub leaf_der: &'a [u8],
    pub reference: &'a str,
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
        // The session generation belongs to the actor, independently of the
        // certificate. A union of roles cannot prove one unconfined grant.
        if !self.direct
            || self.user.0 <= 0
            || self.user.1 == 0
            || self.user != self.admin
            || self.domain != Some(tenant)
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

pub struct X509SanDnsWildcardGuard {
    expected: Binding,
    public_suffix: PublicSuffix,
    terminal: Status,
    held_floor: Floor,
    last_now: i64,
}

impl X509SanDnsWildcardGuard {
    /// Supply a trusted, local Public Suffix List lookup, including private
    /// rules. Return the longest applicable suffix or None for unknown names.
    pub fn new(
        expected: Binding,
        policy: Policy<'_>,
        public_suffix: PublicSuffix,
    ) -> Result<Self, Denial> {
        Ok(Self {
            expected,
            public_suffix,
            terminal: Status::Good,
            held_floor: Floor::parse(policy, public_suffix)?,
            last_now: 0,
        })
    }

    /// Record authenticated terminal events even without a clock or principal.
    /// Transient status is evaluated only by check. Observation grants no access.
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

    /// Supply sealed principals from the same direct session, authenticated
    /// live evidence and trusted Unix seconds.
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
        if !(self.last_now..=MAX_UNIX_SECS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        // Publish both fields only after all policy checks. A bad leaf or
        // reference cannot undo an authenticated tightening.
        let next = self
            .held_floor
            .intersect(Floor::parse(live.policy, self.public_suffix)?)?;
        self.held_floor = next;
        self.last_now = now;
        self.check_leaf(request)
    }

    fn check_leaf(&self, request: Request<'_>) -> Result<(), Denial> {
        if !(1..=MAX_CERT_DER_BYTES).contains(&request.leaf_der.len()) {
            return Err(Denial::InvalidCertificate);
        }
        if Pin::new(Sha256::digest(request.leaf_der)) != self.expected.thumbprint {
            return Err(Denial::BindingMismatch);
        }
        let reference =
            dns(request.reference, self.public_suffix).ok_or(Denial::InvalidReference)?;
        let leaf =
            crate::certificate::parse(request.leaf_der).map_err(|_| Denial::InvalidCertificate)?;
        if leaf.version() != X509Version::V3 {
            return Err(Denial::InvalidCertificate);
        }
        let san = leaf
            .get_extension_unique(&OID_X509_EXT_SUBJECT_ALT_NAME)
            .map_err(|_| Denial::InvalidSan)?
            .ok_or(Denial::MissingSan)?;
        if !san.critical && leaf.subject().iter_attributes().next().is_none() {
            return Err(Denial::InvalidSan);
        }
        self.check_sans(san.value, &reference)
    }

    fn check_sans(&self, der: &[u8], reference: &str) -> Result<(), Denial> {
        let floor = &self.held_floor;
        AnyRef::from_der(der)?.sequence(|reader| {
            let mut seen = HashSet::new();
            seen.try_reserve(floor.max_sans)
                .map_err(|_| Denial::Capacity)?;
            let mut matched = false;
            while !reader.is_finished() {
                if seen.len() >= floor.max_sans {
                    return Err(Denial::SanCount);
                }
                let name = AnyRef::decode(reader)?;
                if !matches!(
                    name.tag(),
                    Tag::ContextSpecific {
                        constructed: false,
                        number: TagNumber(2)
                    }
                ) || name.value().len() > MAX_DNS_BYTES
                {
                    return Err(Denial::InvalidSan);
                }
                let raw = std::str::from_utf8(name.value()).map_err(|_| Denial::InvalidSan)?;
                let wildcard = raw.strip_prefix("*.");
                if wildcard.is_some() && !floor.allow_wildcards {
                    return Err(Denial::InvalidSan);
                }
                let base =
                    dns(wildcard.unwrap_or(raw), self.public_suffix).ok_or(Denial::InvalidSan)?;
                if base.split('.').count() < floor.min_labels || !floor.permits(&base) {
                    return Err(Denial::InvalidSan);
                }
                // A wildcard consumes exactly one nonempty label. Continue
                // through the complete extension even after finding a match.
                matched |= if wildcard.is_some() {
                    reference
                        .split_once('.')
                        .is_some_and(|(_, rest)| rest == base)
                } else {
                    reference == base
                };
                if !seen.insert((wildcard.is_some(), base)) {
                    return Err(Denial::DuplicateSan);
                }
            }
            if seen.is_empty() {
                return Err(Denial::SanCount);
            }
            if !matched {
                return Err(Denial::NameMismatch);
            }
            Ok(())
        })
    }
}

fn below(name: &str, suffix: &str) -> bool {
    !suffix.is_empty()
        && name
            .strip_suffix(suffix)
            .is_some_and(|left| left.ends_with('.'))
}

fn dns(raw: &str, public_suffix: PublicSuffix) -> Option<String> {
    // HTTP-01's DNS profile rejects IP literals, numeric aliases, non-ASCII,
    // controls and any remaining '*', then uses authz's URL host parser.
    // Reject even valid IDNA A-labels before any host normalization.
    if raw.len() > MAX_DNS_BYTES
        || raw.split('.').any(|label| {
            label
                .get(..4)
                .is_some_and(|p| p.eq_ignore_ascii_case("xn--"))
        })
    {
        return None;
    }
    let name = canonical_domain(ChallengeKind::Http01, raw).ok()?;
    below(&name, public_suffix(&name)?).then_some(name)
}

struct Floor {
    allow_wildcards: bool,
    min_labels: usize,
    max_sans: usize,
    allowed_suffixes: Vec<String>,
}

impl Floor {
    fn parse(policy: Policy<'_>, public_suffix: PublicSuffix) -> Result<Self, Denial> {
        if !(2..=MAX_LABELS).contains(&policy.min_labels)
            || !(1..=MAX_SANS).contains(&policy.max_sans)
            || !(1..=MAX_SUFFIXES).contains(&policy.allowed_suffixes.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut allowed_suffixes = Vec::<String>::new();
        allowed_suffixes
            .try_reserve(policy.allowed_suffixes.len())
            .map_err(|_| Denial::Capacity)?;
        for raw in policy.allowed_suffixes {
            let suffix = dns(raw, public_suffix).ok_or(Denial::InvalidPolicy)?;
            if allowed_suffixes
                .iter()
                .any(|s| *s == suffix || below(&suffix, s))
            {
                continue;
            }
            allowed_suffixes.retain(|s| !below(s, &suffix));
            allowed_suffixes.push(suffix);
        }
        Self {
            allow_wildcards: policy.allow_wildcards,
            min_labels: policy.min_labels,
            max_sans: policy.max_sans,
            allowed_suffixes,
        }
        .validate_depth()
    }

    fn validate_depth(mut self) -> Result<Self, Denial> {
        // Even the shortest additional label costs two bytes including its dot.
        // A stricter depth can make an otherwise shared subtree unreachable.
        self.allowed_suffixes.retain(|root| {
            let extra = self.min_labels.saturating_sub(root.split('.').count());
            extra
                .checked_mul(2)
                .and_then(|bytes| root.len().checked_add(bytes))
                .is_some_and(|len| len <= MAX_DNS_BYTES)
        });
        if self.allowed_suffixes.is_empty() {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn permits(&self, name: &str) -> bool {
        self.allowed_suffixes
            .iter()
            .any(|s| name == s || below(name, s))
    }

    fn intersect(&self, mut live: Self) -> Result<Self, Denial> {
        // Two DNS subtrees overlap iff one contains the other. Keep each
        // narrower root once, including when a stale policy names its parent.
        let mut roots = Vec::new();
        for (left, right) in [(self, &live), (&live, self)] {
            for root in &left.allowed_suffixes {
                if !right.permits(root) || roots.contains(root) {
                    continue;
                }
                if roots.len() >= MAX_SUFFIXES {
                    return Err(Denial::InvalidPolicy);
                }
                let mut copy = String::new();
                copy.try_reserve_exact(root.len())
                    .map_err(|_| Denial::Capacity)?;
                copy.push_str(root);
                roots.try_reserve(1).map_err(|_| Denial::Capacity)?;
                roots.push(copy);
            }
        }
        live.allowed_suffixes = roots;
        live.allow_wildcards &= self.allow_wildcards;
        live.min_labels = self.min_labels.max(live.min_labels);
        live.max_sans = self.max_sans.min(live.max_sans);
        live.validate_depth()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::self_signed::{generate, CertificateParams};
    use der::Encode;
    use proptest::{prelude::*, test_runner::RngSeed};
    use Denial::*;

    const GEN: Generation = Generation(9);
    const PIN: [u8; 32] = [7; 32];
    const POLICY: Policy<'static> = Policy {
        allow_wildcards: true,
        min_labels: 2,
        max_sans: MAX_SANS,
        allowed_suffixes: &["example.com", "example.co.uk", "project.github.io"],
    };

    fn suffix(name: &str) -> Option<&str> {
        [
            "shared.example.com",
            "github.io",
            "co.uk",
            "com",
            "io",
            "uk",
        ]
        .into_iter()
        .find(|s| name == *s || below(name, s))
    }

    fn binding(pin: [u8; 32]) -> Binding {
        Binding::new(1, 2, GEN, pin).unwrap()
    }

    fn guard(b: &Binding) -> X509SanDnsWildcardGuard {
        X509SanDnsWildcardGuard::new(b.clone(), POLICY, suffix).unwrap()
    }

    fn live(b: &Binding) -> Live<'_> {
        Live {
            binding: b,
            status: Status::Good,
            policy: POLICY,
        }
    }

    fn request<'a>(b: &'a Binding, der: &'a [u8]) -> Request<'a> {
        Request {
            binding: b,
            leaf_der: der,
            reference: "Mail.Example.Com",
        }
    }

    fn authorized(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, 1);
        Ok(())
    }

    fn leaf(names: &[&str]) -> (Binding, Vec<u8>) {
        let mut params = CertificateParams::new(1, 1000);
        params.common_name = Some("mail.example.com");
        params.dns_names = names;
        let der = generate(&params).unwrap().certificate_der;
        (binding(Sha256::digest(&der).into()), der)
    }

    fn extension(names: &[&str]) -> Vec<u8> {
        let tag = Tag::ContextSpecific {
            constructed: false,
            number: TagNumber(2),
        };
        let mut encoded = Vec::new();
        for name in names {
            encoded.extend(AnyRef::new(tag, name.as_bytes()).unwrap().to_der().unwrap());
        }
        AnyRef::new(Tag::Sequence, &encoded)
            .unwrap()
            .to_der()
            .unwrap()
    }

    #[test]
    fn binding_fences_both_sources_before_any_latch() {
        for invalid in [
            Binding::new(0, 2, GEN, PIN),
            Binding::new(1, -1, GEN, PIN),
            Binding::new(1, 2, Generation(0), PIN),
            Binding::new(1, 2, GEN, [0; 32]),
        ] {
            assert!(matches!(invalid, Err(InvalidBinding)));
        }
        let b = binding(PIN);
        let mut changed = PIN;
        changed[31] ^= 1;
        for other in [
            Binding::new(3, 2, GEN, PIN).unwrap(),
            Binding::new(1, 3, GEN, PIN).unwrap(),
            Binding::new(1, 2, Generation(10), PIN).unwrap(),
            binding(changed),
        ] {
            let mut g = guard(&b);
            for status in [Status::Compromised, Status::Quarantined] {
                let good = Live { status, ..live(&b) };
                let foreign = Live {
                    status,
                    ..live(&other)
                };
                for (record, req) in [(good, request(&other, &[])), (foreign, request(&b, &[]))] {
                    assert_eq!(
                        g.evaluate(record, req, -1, |_| unreachable!()),
                        Err(BindingMismatch)
                    );
                }
                assert_eq!(g.observe(&b, Status::Good), Ok(()));
            }
            assert_eq!(g.observe(&b, Status::Revoked), Err(Revoked));
            assert_eq!(g.observe(&other, Status::Compromised), Err(BindingMismatch));
            assert_eq!(
                g.evaluate(live(&b), request(&other, &[]), 0, authorized),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(&b, Status::Good), Err(Revoked));
        }
    }

    #[test]
    fn clockless_evidence_only_upgrades_and_precedes_authorization() {
        let b = binding(PIN);
        let mut g = guard(&b);
        for (status, reason) in [
            (Status::Disabled, Disabled),
            (Status::Revoked, Revoked),
            (Status::Compromised, Compromised),
            (Status::Locked, Locked),
            (Status::Immutable, Immutable),
            (Status::LegalHold, LegalHold),
        ] {
            let mut record = Live { status, ..live(&b) };
            record.policy.max_sans = 0;
            assert_eq!(
                g.evaluate(record, request(&b, &[]), i64::MAX, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(g.observe(&b, Status::Quarantined), Err(reason));
            assert_eq!(g.observe(&b, Status::Good), Err(reason));
        }
        let mut independent = guard(&b);
        assert_eq!(independent.observe(&b, Status::Revoked), Err(Revoked));
        assert_eq!(
            independent.observe(&b, Status::Compromised),
            Err(Compromised)
        );
        assert_eq!(independent.observe(&b, Status::Revoked), Err(Compromised));
    }

    #[test]
    fn authorization_precedes_transient_state_policy_clock_and_inventory() {
        let b = binding(PIN);
        let mut g = guard(&b);
        for status in [Status::Quarantined, Status::Unknown, Status::Good] {
            let mut record = Live { status, ..live(&b) };
            record.policy.max_sans = 0;
            assert_eq!(g.observe(&b, status), Ok(()));
            assert_eq!(
                g.evaluate(record, request(&b, &[]), -1, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        for (status, reason) in [
            (Status::Quarantined, Quarantined),
            (Status::Unknown, Unknown),
        ] {
            let record = Live { status, ..live(&b) };
            assert_eq!(
                g.evaluate(record, request(&b, &[]), -1, authorized),
                Err(reason)
            );
        }
        assert_eq!(g.observe(&b, Status::Good), Ok(()));
    }

    #[test]
    fn security_catalog_matches_perm_classes_exactly() {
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
        assert_eq!(security.len(), SECURITY_PERMISSIONS.len());
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn one_tenant_security_role_and_same_direct_session_are_required() {
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from([WRITE.into()]);
        let valid = || Access {
            user: (5, 2),
            admin: (5, 2),
            direct: true,
            domain: Some(1),
            admin_scope: Some(1),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&classes),
            permissions: &permissions,
        };
        let (b, der) = leaf(&["*.example.com"]);
        assert_eq!(
            guard(&b).evaluate(live(&b), request(&b, &der), 1, |tenant| valid()
                .require_direct_user(tenant)),
            Ok(())
        );
        let all = SECURITY_PERMISSIONS.iter().map(|s| s.to_string()).collect();
        assert_eq!(
            Access {
                permissions: &all,
                ..valid()
            }
            .require_direct_user(1),
            Ok(())
        );
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let wrong = BTreeSet::from(["system".into()]);
        for bad in [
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
                direct: false,
                ..valid()
            },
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
                classes: None,
                ..valid()
            },
            Access {
                classes: Some(&mixed),
                ..valid()
            },
            Access {
                classes: Some(&wrong),
                ..valid()
            },
        ] {
            assert_eq!(bad.require_direct_user(1), Err(Forbidden));
        }
        for permissions in [
            BTreeSet::from(["users.read".into()]),
            BTreeSet::from([WRITE.into(), "users.impersonate".into()]),
            BTreeSet::from([WRITE.into(), "audit.read".into()]),
            BTreeSet::from([WRITE.into(), "security.write.extra".into()]),
        ] {
            assert_eq!(
                Access {
                    permissions: &permissions,
                    ..valid()
                }
                .require_direct_user(1),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn pins_entire_der_and_never_falls_back_to_subject() {
        let (b, mut der) = leaf(&["*.example.com"]);
        let mut g = guard(&b);
        assert_eq!(
            g.evaluate(live(&b), request(&b, &der), 0, authorized),
            Ok(())
        );
        *der.last_mut().unwrap() ^= 1;
        assert_eq!(
            g.evaluate(live(&b), request(&b, &der), 0, authorized),
            Err(BindingMismatch)
        );
        for bytes in [&[][..], &vec![0; MAX_CERT_DER_BYTES + 1]] {
            assert_eq!(
                g.evaluate(live(&b), request(&b, bytes), 0, authorized),
                Err(InvalidCertificate)
            );
        }
        let (b, der) = leaf(&[]);
        assert_eq!(
            guard(&b).evaluate(live(&b), request(&b, &der), 1, authorized),
            Err(MissingSan)
        );
        let (b, der) = leaf(&["other.example.com"]);
        assert_eq!(
            guard(&b).evaluate(live(&b), request(&b, &der), 1, authorized),
            Err(NameMismatch)
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5e71_0713_0000_0099),
            ..ProptestConfig::default()
        })]

        #[test]
        fn wildcard_matches_only_immediate_children(
            labels in proptest::collection::vec("[a-z0-9]{1,16}", 0..6),
            raw in proptest::collection::vec(any::<u8>(), 0..512),
        ) {
            let g = guard(&binding(PIN));
            let reference = labels.iter().map(String::as_str)
                .chain(["example.com"]).collect::<Vec<_>>().join(".");
            let _ = g.check_sans(&raw, &reference);
            let result = g.check_sans(&extension(&["*.example.com"]), &reference);
            prop_assert_eq!(result, if labels.len() == 1 { Ok(()) } else { Err(NameMismatch) });
        }
    }

    #[test]
    fn wildcard_consumes_exactly_one_label_and_all_sans_must_pass() {
        let g = guard(&binding(PIN));
        let names = extension(&["*.EXAMPLE.com", "example.co.uk", "*.project.github.io"]);
        for reference in ["a.example.com", "example.co.uk", "mail.project.github.io"] {
            assert_eq!(g.check_sans(&names, reference), Ok(()));
        }
        for reference in [
            "example.com",
            "a.b.example.com",
            "xexample.com",
            "x.example.co.uk",
        ] {
            assert_eq!(g.check_sans(&names, reference), Err(NameMismatch));
        }
        let host = "mail.example.com";
        for invalid in [
            "*",
            "*.",
            "*.com",
            "*.CO.UK",
            "*.github.io",
            "*.shared.example.com",
            "*.*.example.com",
            "foo*.example.com",
            "*foo.example.com",
            "**.example.com",
            "a.*.example.com",
            "a.example.*",
            "*.badexample.com",
            "a.example.com.",
            ".example.com",
            "a..example.com",
            "a_.example.com",
            "-a.example.com",
            "a-.example.com",
            "a@example.com",
            "a.example.com:443",
            "%61.example.com",
            "xn--bcher-kva.example.com",
            "*.XN--BCHER-KVA.example.com",
            "bücher.example.com",
            "а.example.com",
            "0x7f.1",
            "8.8.8.8",
            "-0.0",
            "::ffff:8.8.8.8",
            "*.example.unknown",
        ] {
            let error = g
                .check_sans(&extension(&[host, invalid]), host)
                .unwrap_err();
            assert_eq!(format!("{error:?}"), "InvalidSan");
        }
        assert_eq!(
            g.check_sans(&extension(&[host, "MAIL.example.com"]), host),
            Err(DuplicateSan)
        );
        assert_eq!(
            g.check_sans(&extension(&[host, "*.example.com"]), host),
            Ok(())
        );
        assert_eq!(g.check_sans(&extension(&[]), host), Err(SanCount));
        for malformed in [
            &[0x30, 2, 0x87, 0][..], // iPAddress
            &[0x30, 2, 0xa2, 0],     // constructed dNSName
            &[0x30, 3, 0x82, 1, 0xff],
            &[0x30, 0, 0],
        ] {
            assert_eq!(g.check_sans(malformed, host), Err(InvalidSan));
        }
    }

    #[test]
    fn never_normalize_invisibles_punycode_or_ip_references_into_a_match() {
        let (b, der) = leaf(&["*.example.com"]);
        let mut g = guard(&b);
        for reference in [
            "*.example.com",
            "xn--bcher-kva.example.com",
            "8.8.8.8",
            "0x08080808",
            "a.0XFF",
            "mail.example.com.",
            "a.123",
            "https://mail.example.com",
        ] {
            let req = Request {
                reference,
                ..request(&b, &der)
            };
            assert_eq!(
                g.evaluate(live(&b), req, 0, authorized),
                Err(InvalidReference)
            );
        }
        for ch in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                ' ', '\u{a0}', '\u{34f}', '\u{115f}', '\u{1160}', '\u{200b}', '\u{2028}',
                '\u{202e}', '\u{2066}', '\u{3164}', '\u{feff}', '\u{ffa0}',
            ])
        {
            let raw = format!("ma{ch}il.example.com");
            assert_eq!(
                g.check_sans(&extension(&[&raw]), "mail.example.com"),
                Err(InvalidSan)
            );
        }
    }

    #[test]
    fn inclusive_limits_and_untrusted_suffix_answers() {
        let g = guard(&binding(PIN));
        let label = "a".repeat(63);
        let max = format!("*.{label}.{label}.{label}.{}.example.com", "a".repeat(47));
        assert_eq!(max.len(), MAX_DNS_BYTES);
        let host = max.replacen('*', "a", 1);
        assert_eq!(g.check_sans(&extension(&[&max]), &host), Ok(()));
        for bad in [
            max.replacen(".example", "a.example", 1),
            format!("{label}x.example.com"),
        ] {
            assert_eq!(g.check_sans(&extension(&[&bad]), &host), Err(InvalidSan));
        }
        let names: Vec<_> = (0..=MAX_SANS).map(|n| format!("{n}.example.com")).collect();
        let names: Vec<_> = names.iter().map(String::as_str).collect();
        assert_eq!(
            g.check_sans(&extension(&names[..MAX_SANS]), "0.example.com"),
            Ok(())
        );
        assert_eq!(
            g.check_sans(&extension(&names), "0.example.com"),
            Err(SanCount)
        );
        for answer in [
            None,
            Some(""),
            Some("om"),
            Some(".com"),
            Some("example.com"),
            Some("other.com"),
        ] {
            assert!(!answer.is_some_and(|s| below("example.com", s)));
        }
        assert!(dns("example.com", |_| None).is_none());
        assert!(dns("example.com", |_| Some("om")).is_none());
    }

    #[test]
    fn rejected_inventory_cannot_undo_tightening_on_stale_policy() {
        let (b, der) = leaf(&["*.example.com"]);
        let mut g = guard(&b);
        let req = request(&b, &der);
        let strict = Policy {
            allow_wildcards: false,
            min_labels: 3,
            max_sans: 1,
            allowed_suffixes: &["EXAMPLE.com"],
        };
        assert_eq!(g.evaluate(live(&b), req, 0, authorized), Ok(()));
        assert_eq!(
            g.evaluate(
                Live {
                    policy: strict,
                    ..live(&b)
                },
                req,
                1,
                authorized
            ),
            Err(InvalidSan)
        );
        assert_eq!(g.evaluate(live(&b), req, 2, authorized), Err(InvalidSan));
        let host = "mail.example.com";
        assert_eq!(g.check_sans(&extension(&[host]), host), Ok(()));
        assert_eq!(
            g.check_sans(&extension(&["*.mail.example.com"]), "x.mail.example.com"),
            Err(InvalidSan)
        );
        assert_eq!(
            g.check_sans(&extension(&["example.com"]), "example.com"),
            Err(InvalidSan)
        );
        assert_eq!(
            g.check_sans(&extension(&["a.example.co.uk"]), "a.example.co.uk"),
            Err(InvalidSan)
        );
        assert_eq!(
            g.check_sans(&extension(&[host, "b.example.com"]), host),
            Err(SanCount)
        );
    }

    #[test]
    fn nested_suffixes_intersect_at_label_boundaries_and_disjoint_update_is_atomic() {
        let (b, der) = leaf(&["*.mail.example.com"]);
        let req = Request {
            reference: "a.mail.example.com",
            ..request(&b, &der)
        };
        let mut g = guard(&b);
        let narrow = Policy {
            allowed_suffixes: &["Mail.example.com", "other.com"],
            ..POLICY
        };
        assert_eq!(
            g.evaluate(
                Live {
                    policy: narrow,
                    ..live(&b)
                },
                req,
                1,
                authorized
            ),
            Ok(())
        );
        let disjoint = Policy {
            allowed_suffixes: &["notmail.example.com", "other.com"],
            allow_wildcards: false,
            max_sans: 1,
            min_labels: 4,
        };
        assert!(Floor::parse(disjoint, suffix).is_ok());
        assert_eq!(
            g.evaluate(
                Live {
                    policy: disjoint,
                    ..live(&b)
                },
                req,
                99,
                authorized
            ),
            Err(InvalidPolicy)
        );
        assert_eq!(g.last_now, 1);
        assert_eq!(g.evaluate(live(&b), req, 2, authorized), Ok(()));
        assert_eq!(g.held_floor.max_sans, MAX_SANS);
        assert_eq!(g.held_floor.min_labels, 2);
        assert!(g.held_floor.allow_wildcards);
        assert_eq!(g.held_floor.allowed_suffixes, ["mail.example.com"]);
    }

    #[test]
    fn overlapping_suffixes_must_allow_a_name_at_the_held_depth() {
        let b = binding(PIN);
        let label = "a".repeat(63);
        let long = format!("{label}.{label}.{label}.{}.example.com", "b".repeat(49));
        assert_eq!(long.len(), MAX_DNS_BYTES);
        let initial = Policy {
            min_labels: 7,
            ..POLICY
        };
        let mut g = X509SanDnsWildcardGuard::new(b.clone(), initial, suffix).unwrap();
        let policy = Policy {
            allowed_suffixes: &[&long],
            ..POLICY
        };
        assert!(Floor::parse(policy, suffix).is_ok());
        let record = Live { policy, ..live(&b) };
        assert_eq!(
            g.evaluate(record, request(&b, &[]), 10, authorized),
            Err(InvalidPolicy)
        );
        assert_eq!(g.last_now, 0);
        assert!(g.held_floor.permits("example.com"));
    }

    #[test]
    fn malformed_policy_and_clock_never_poison_state() {
        let (b, der) = leaf(&["*.example.com"]);
        let mut g = guard(&b);
        let req = request(&b, &der);
        assert_eq!(g.evaluate(live(&b), req, 2, authorized), Ok(()));
        let strict = Policy {
            allow_wildcards: false,
            allowed_suffixes: &["example.co.uk"],
            ..POLICY
        };
        for now in [i64::MIN, -1, 1, MAX_UNIX_SECS + 1, i64::MAX] {
            assert_eq!(
                g.evaluate(
                    Live {
                        policy: strict,
                        ..live(&b)
                    },
                    req,
                    now,
                    authorized
                ),
                Err(InvalidClock)
            );
        }
        for policy in [
            Policy {
                max_sans: 0,
                ..strict
            },
            Policy {
                max_sans: MAX_SANS + 1,
                ..strict
            },
            Policy {
                min_labels: 1,
                ..strict
            },
            Policy {
                min_labels: usize::MAX,
                ..strict
            },
            Policy {
                allowed_suffixes: &[],
                ..strict
            },
            Policy {
                allowed_suffixes: &["example.com"; MAX_SUFFIXES + 1],
                ..strict
            },
            Policy {
                allowed_suffixes: &["example.com", "co.uk"],
                ..strict
            },
            Policy {
                allowed_suffixes: &["github.io"],
                ..strict
            },
            Policy {
                allowed_suffixes: &["*.example.com"],
                ..strict
            },
            Policy {
                allowed_suffixes: &["xn--bcher-kva.com"],
                ..strict
            },
        ] {
            assert_eq!(
                g.evaluate(Live { policy, ..live(&b) }, req, MAX_UNIX_SECS, authorized),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(g.last_now, 2);
        assert_eq!(g.evaluate(live(&b), req, 2, authorized), Ok(()));
        assert_eq!(g.evaluate(live(&b), req, MAX_UNIX_SECS, authorized), Ok(()));
    }
}
