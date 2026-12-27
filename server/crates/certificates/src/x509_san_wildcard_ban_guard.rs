//! RFC 5280 / 6125 SAN admission for one authenticated issuer generation.
//! Supply the complete, unmodified SAN inventory from the issuance request.
//! The verifier owns DER decoding, issuer authentication, name authorization
//! and path validation. Never substitute a subject DN or CN for a missing SAN.
//! A wildcard represents exactly one whole leftmost label.
//!
//! Serialize checks and authenticated observations per binding. Restore durable
//! terminal events before use after restart. No names survive a check.
#![forbid(unsafe_code)]

use crate::{
    acme_challenge_token_guard::{canonical_domain, ChallengeKind},
    crl_size_fetch_guard,
};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use sha2::{digest::CtOutput, Sha256};
use std::{
    collections::{BTreeSet, HashSet},
    fmt::Write,
    net::IpAddr,
};

pub use crate::{crl_issuer_pin_guard::Generation, x509_name_constraints_guard::MAX_SANS};

const MAX_UNIX_SECS: i64 = 253_402_300_799;
const MAX_DNS_BYTES: usize = 253;
const MAX_IP_BYTES: usize = 39;
const WRITE: &str = "security.write";

// Security column of admin-identity's private PERM_CLASSES, including shared
// reads. The catalog parity test below checks this projection.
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

/// Only fixed denial codes are printable.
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
    SanCount,
    InvalidSan,
    DuplicateSan,
    Capacity,
}

#[derive(Clone)]
pub struct Binding {
    tenant_id: i64,
    issuer_spki_pin: CtOutput<Sha256>,
    generation: Generation,
}

impl Binding {
    /// Pin SHA-256 of the complete issuer SubjectPublicKeyInfo DER independently.
    pub fn new(
        tenant_id: i64,
        issuer_spki_pin: [u8; 32],
        generation: Generation,
    ) -> Result<Self, Denial> {
        let pin = CtOutput::<Sha256>::new(issuer_spki_pin.into());
        if tenant_id <= 0 || generation == Generation(0) || pin == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            issuer_spki_pin: pin,
            generation,
        })
    }

    fn matches(&self, other: &Self) -> bool {
        (self.tenant_id == other.tenant_id)
            & (self.generation == other.generation)
            & (self.issuer_spki_pin == other.issuer_spki_pin)
    }
}

/// Ordered by increasing priority. Only Disabled and above are terminal.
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
    /// Inclusive combined DNS and IP limit in 1..=MAX_SANS.
    pub max_sans: usize,
    pub allow_wildcards: bool,
}

/// Current authenticated issuer record, independent of the request.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: Status,
    pub policy: Policy,
}

/// Use raw ASCII dNSName and canonical bare IP literals. For decoded
/// iPAddress, require exactly 4 or 16 network-order octets before rendering.
/// Preserve every other GeneralName as Unsupported.
#[derive(Clone, Copy)]
pub enum San<'a> {
    Dns(&'a str),
    Ip(&'a str),
    Unsupported,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: &'a Binding,
    pub sans: &'a [San<'a>],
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
            || self.admin_scope.is_some_and(|id| id != tenant)
            // With multiple roles the unconfined grant could be unrelated
            // to security.write. Global grants cannot establish tenant scope.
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

pub struct X509SanWildcardBanGuard {
    expected: Binding,
    public_suffix: fn(&str) -> Option<&str>,
    terminal: Status,
    last_now: i64,
}

impl X509SanWildcardBanGuard {
    /// Provide a trusted, local Public Suffix List lookup including private
    /// suffixes (e.g. psl::suffix_str). Return None on lookup failure.
    pub fn new(expected: Binding, public_suffix: fn(&str) -> Option<&str>) -> Self {
        Self {
            expected,
            public_suffix,
            terminal: Status::Good,
            last_now: 0,
        }
    }

    /// Record authenticated evidence without a clock or principal. Observation
    /// alone grants no access. A stronger terminal event can upgrade the latch.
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

    /// Check the exact requested names under a direct tenant security grant.
    /// Supply sealed principals from the same session and trusted Unix seconds.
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
        if !(1..=MAX_SANS).contains(&live.policy.max_sans) {
            return Err(Denial::InvalidPolicy);
        }
        if !(self.last_now..=MAX_UNIX_SECS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        self.check_sans(request.sans, live.policy)?;
        self.last_now = now;
        Ok(())
    }

    fn check_sans(&self, sans: &[San<'_>], policy: Policy) -> Result<(), Denial> {
        if !(1..=policy.max_sans).contains(&sans.len()) {
            return Err(Denial::SanCount);
        }
        let mut seen = HashSet::new();
        seen.try_reserve(sans.len()).map_err(|_| Denial::Capacity)?;
        for &san in sans {
            let name = match san {
                San::Dns(raw) => self.dns(raw, policy.allow_wildcards)?,
                San::Ip(raw) => Name::Ip(public_ip(raw)?),
                San::Unsupported => return Err(Denial::InvalidSan),
            };
            if !seen.insert(name) {
                return Err(Denial::DuplicateSan);
            }
        }
        Ok(())
    }

    fn dns(&self, raw: &str, allow_wildcards: bool) -> Result<Name, Denial> {
        if raw.len() > MAX_DNS_BYTES {
            return Err(Denial::InvalidSan);
        }
        let wildcard = raw.strip_prefix("*.");
        if wildcard.is_some() && !allow_wildcards {
            return Err(Denial::InvalidSan);
        }
        // The ordinary host profile requires at least two ASCII LDH labels,
        // rejects numeric aliases, controls, invisibles and any remaining '*',
        // and validates A-labels via authz's HTTPS special-host parser.
        let base = canonical_domain(ChallengeKind::Http01, wildcard.unwrap_or(raw))
            .map_err(|_| Denial::InvalidSan)?;
        if wildcard.is_some() {
            let suffix = (self.public_suffix)(&base).ok_or(Denial::InvalidSan)?;
            if suffix.is_empty()
                || !base
                    .strip_suffix(suffix)
                    .is_some_and(|left| left.ends_with('.'))
            {
                return Err(Denial::InvalidSan);
            }
        }
        Ok(Name::Dns {
            base,
            wildcard: wildcard.is_some(),
        })
    }
}

#[derive(Eq, Hash, PartialEq)]
enum Name {
    Dns { base: String, wildcard: bool },
    Ip(IpAddr),
}

fn public_ip(raw: &str) -> Result<IpAddr, Denial> {
    if raw.len() > MAX_IP_BYTES {
        return Err(Denial::InvalidSan);
    }
    let ip = raw
        .parse::<IpAddr>()
        .map_err(|_| Denial::InvalidSan)?
        .to_canonical();
    // Require a canonical round trip, including rejection of mapped IPv6.
    // Reuse the CRL guard's public-only IP policy and url::Host::parse path
    // after canonicalization. The synthetic authority never leaves memory.
    let (prefix, suffix) = match ip {
        IpAddr::V4(_) => ("https://", ""),
        // The retired 6bone prefix also falls inside 2000::/3.
        IpAddr::V6(v6) if v6.segments().first() == Some(&0x3ffe) => return Err(Denial::InvalidSan),
        IpAddr::V6(_) => ("https://[", "]"),
    };
    let mut probe = String::new();
    probe
        .try_reserve_exact("https://[]".len() + MAX_IP_BYTES)
        .map_err(|_| Denial::Capacity)?;
    write!(probe, "{prefix}{ip}{suffix}").map_err(|_| Denial::Capacity)?;
    if probe
        .strip_prefix(prefix)
        .and_then(|s| s.strip_suffix(suffix))
        != Some(raw)
    {
        return Err(Denial::InvalidSan);
    }
    crl_size_fetch_guard::validate_url(&probe).map_err(|error| match error {
        crl_size_fetch_guard::Denial::Capacity => Denial::Capacity,
        _ => Denial::InvalidSan,
    })?;
    Ok(ip)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use San::{Dns, Ip, Unsupported};

    const PIN: [u8; 32] = [7; 32];
    const GEN: Generation = Generation(3);
    const POLICY: Policy = Policy {
        max_sans: MAX_SANS,
        allow_wildcards: true,
    };
    const NAMES: &[San<'_>] = &[Dns("*.Example.COM"), Dns("example.com"), Ip("8.8.8.8")];

    fn binding() -> Binding {
        Binding::new(1, PIN, GEN).unwrap()
    }

    fn suffix(name: &str) -> Option<&str> {
        ["co.uk", "github.io", "com"]
            .into_iter()
            .find(|&s| name.ends_with(s))
    }

    fn guard() -> X509SanWildcardBanGuard {
        X509SanWildcardBanGuard::new(binding(), suffix)
    }

    fn live(binding: &Binding) -> Live<'_> {
        Live {
            binding,
            status: Status::Good,
            policy: POLICY,
        }
    }

    fn request(binding: &Binding) -> Request<'_> {
        Request {
            binding,
            sans: NAMES,
        }
    }

    fn authorized(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, 1);
        Ok(())
    }

    #[test]
    fn binding_rejects_sentinels_and_fences_both_sources_before_any_latch() {
        for invalid in [
            Binding::new(0, PIN, GEN),
            Binding::new(-1, PIN, GEN),
            Binding::new(1, [0; 32], GEN),
            Binding::new(1, PIN, Generation(0)),
        ] {
            assert!(matches!(invalid, Err(InvalidBinding)));
        }
        let b = binding();
        let mut changed = PIN;
        changed[31] ^= 1;
        for other in [
            Binding::new(2, PIN, GEN).unwrap(),
            Binding::new(1, changed, GEN).unwrap(),
            Binding::new(1, PIN, Generation(4)).unwrap(),
        ] {
            let mut g = guard();
            for status in [Status::Compromised, Status::Quarantined, Status::Good] {
                let evidence = Live { status, ..live(&b) };
                let foreign = Live {
                    binding: &other,
                    ..evidence
                };
                assert_eq!(g.observe(&other, status), Err(BindingMismatch));
                for (record, req) in [(foreign, request(&b)), (evidence, request(&other))] {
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
                g.evaluate(live(&b), request(&other), 1, authorized),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(&b, Status::Good), Err(Revoked));
        }
    }

    #[test]
    fn clockless_evidence_upgrades_and_never_downgrades() {
        let mut g = guard();
        let b = binding();
        for (status, reason) in [
            (Status::Disabled, Disabled),
            (Status::Revoked, Revoked),
            (Status::Compromised, Compromised),
            (Status::Locked, Locked),
            (Status::Immutable, Immutable),
            (Status::LegalHold, LegalHold),
        ] {
            let mut record = live(&b);
            record.status = status;
            record.policy.max_sans = 0;
            let empty = Request {
                binding: &b,
                sans: &[],
            };
            assert_eq!(
                g.evaluate(record, empty, i64::MAX, |_| unreachable!()),
                Err(reason)
            );
            for lower in [
                Status::Good,
                Status::Unknown,
                Status::Quarantined,
                Status::Disabled,
            ] {
                assert_eq!(g.observe(&b, lower), Err(reason));
            }
            assert_eq!(
                g.evaluate(live(&b), request(&b), 0, authorized),
                Err(reason)
            );
        }
        let mut restored = guard();
        assert_eq!(restored.observe(&b, Status::Revoked), Err(Revoked));
        assert_eq!(restored.observe(&b, Status::Compromised), Err(Compromised));
        assert_eq!(restored.observe(&b, Status::Revoked), Err(Compromised));
    }

    #[test]
    fn authorization_precedes_transient_denials_policy_clock_and_inventory() {
        let mut g = guard();
        let b = binding();
        let empty = Request {
            binding: &b,
            sans: &[],
        };
        for status in [Status::Good, Status::Unknown, Status::Quarantined] {
            let mut record = Live { status, ..live(&b) };
            record.policy.max_sans = usize::MAX;
            assert_eq!(
                g.evaluate(record, empty, -1, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        for (status, reason) in [
            (Status::Unknown, Unknown),
            (Status::Quarantined, Quarantined),
        ] {
            let record = Live { status, ..live(&b) };
            assert_eq!(g.evaluate(record, empty, -1, authorized), Err(reason));
            assert_eq!(g.evaluate(live(&b), request(&b), 0, authorized), Ok(()));
        }
    }

    #[test]
    fn only_success_advances_the_per_binding_clock() {
        let mut g = guard();
        let b = binding();
        let req = request(&b);
        assert_eq!(g.evaluate(live(&b), req, 0, authorized), Ok(()));
        assert_eq!(g.evaluate(live(&b), req, 2, authorized), Ok(()));
        for now in [i64::MIN, -1, 1, MAX_UNIX_SECS + 1, i64::MAX] {
            assert_eq!(
                g.evaluate(live(&b), req, now, authorized),
                Err(InvalidClock)
            );
        }
        for max in [0, MAX_SANS + 1, usize::MAX] {
            let mut record = live(&b);
            record.policy.max_sans = max;
            assert_eq!(
                g.evaluate(record, req, MAX_UNIX_SECS, authorized),
                Err(InvalidPolicy)
            );
        }
        let mut small = live(&b);
        small.policy.max_sans = 2;
        assert_eq!(g.evaluate(small, req, 10, authorized), Err(SanCount));
        small.policy.max_sans = 3;
        small.policy.allow_wildcards = false;
        assert_eq!(g.evaluate(small, req, 10, authorized), Err(InvalidSan));
        assert_eq!(
            g.evaluate(live(&b), req, 10, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(g.evaluate(live(&b), req, 2, authorized), Ok(()));
        assert_eq!(g.evaluate(live(&b), req, MAX_UNIX_SECS, authorized), Ok(()));
    }

    #[test]
    fn security_permissions_match_the_canonical_catalog() {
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
    }

    #[test]
    fn requires_one_direct_tenant_security_grant_and_an_exact_permission_subset() {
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
        assert_eq!(valid().require_direct_user(1), Ok(()));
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
        for denied in [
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
                admin: (4, 2),
                ..valid()
            },
            Access {
                admin: (5, 1),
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
            assert_eq!(denied.require_direct_user(1), Err(Forbidden));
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
    fn wildcards_require_a_whole_leftmost_label_below_a_known_suffix() {
        let g = guard();
        for name in [
            "*.Example.COM",
            "*.a.b.co.uk",
            "*.project.github.io",
            "*.xn--bcher-kva.com",
        ] {
            assert_eq!(g.check_sans(&[Dns(name)], POLICY), Ok(()));
        }
        for name in [
            "*",
            "*.",
            "*.com",
            "*.CO.UK",
            "*.github.io",
            "*.example.unknown",
            "*.example.notcom",
            "*.example..com",
            "*.*.example.com",
            "foo*.example.com",
            "*foo.example.com",
            "**.example.com",
            "a.*.example.com",
            "a.example.*",
        ] {
            assert_eq!(g.check_sans(&[Dns(name)], POLICY), Err(InvalidSan));
        }
        for invalid in [
            X509SanWildcardBanGuard::new(binding(), |_| Some("")),
            X509SanWildcardBanGuard::new(binding(), |_| Some("other.com")),
            X509SanWildcardBanGuard::new(binding(), |_| Some(".com")),
            X509SanWildcardBanGuard::new(binding(), |_| Some("EXAMPLE.COM")),
        ] {
            assert_eq!(invalid.check_sans(NAMES, POLICY), Err(InvalidSan));
        }
    }

    #[test]
    fn dns_boundaries_and_ambiguous_hosts() {
        let g = guard();
        let label = "a".repeat(63);
        let max = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(max.len(), MAX_DNS_BYTES);
        assert_eq!(g.check_sans(&[Dns(&max)], POLICY), Ok(()));
        let wildcard = format!("*.{label}.{label}.{label}.{}.com", "b".repeat(55));
        assert_eq!(wildcard.len(), MAX_DNS_BYTES);
        assert_eq!(g.check_sans(&[Dns(&wildcard)], POLICY), Ok(()));
        for name in [
            "",
            "localhost",
            "a.local",
            ".example.com",
            "example.com.",
            "a..example.com",
            "bad_.example.com",
            "-a.example.com",
            "a-.example.com",
            "xn--a.example.com",
            "8.8.8.8",
            "127.1",
            "0x7f.0x1",
            "0177.0.0.1",
            "a.0xFF",
            "a.123",
            "*.8.8.8.8",
            "https://example.com",
            "a@example.com",
            "example.com:443",
            "%61.example.com",
            &format!("{max}a"),
            &format!("*.{label}.{label}.{label}.{}.com", "b".repeat(56)),
            &format!("*.{max}"),
            &format!("{label}x.com"),
        ] {
            assert_eq!(g.check_sans(&[Dns(name)], POLICY), Err(InvalidSan));
        }
    }

    #[test]
    fn denials_expose_only_fixed_codes() {
        let mut g = guard();
        let b = binding();
        for san in [Dns("private*.example.com"), Ip("192.0.2.123"), Unsupported] {
            let req = Request {
                binding: &b,
                sans: &[san],
            };
            let reason = g.evaluate(live(&b), req, 0, authorized).unwrap_err();
            assert_eq!(format!("{reason:?}"), "InvalidSan");
        }
        let foreign = Binding::new(1, [31; 32], GEN).unwrap();
        let reason = g.observe(&foreign, Status::Compromised).unwrap_err();
        assert_eq!(format!("{reason:?}"), "BindingMismatch");
    }

    #[test]
    fn controls_and_invisibles_are_never_stripped_or_folded() {
        for ch in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                ' ', '\u{a0}', '\u{34f}', '\u{115f}', '\u{1160}', '\u{200b}', '\u{2028}',
                '\u{202e}', '\u{2066}', '\u{3164}', '\u{feff}', '\u{ffa0}',
            ])
        {
            let name = format!("ma{ch}il.example.com");
            let ip = format!("8.8.8.8{ch}");
            for san in [Dns(&name), Ip(&ip)] {
                assert_eq!(guard().check_sans(&[san], POLICY), Err(InvalidSan));
            }
        }
    }

    #[test]
    fn ip_ids_are_canonical_native_public_unicast_only() {
        let g = guard();
        assert_eq!(
            g.check_sans(&[Ip("1.1.1.1"), Ip("2606:4700:4700::1111")], POLICY),
            Ok(())
        );
        for raw in [
            "",
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "100.64.0.1",
            "169.254.169.254",
            "168.63.129.16",
            "192.0.2.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "8.8.08.8",
            "8.8.8.8:443",
            "134744072",
            "0x08080808",
            "8.8.8",
            "-0.0",
            "::",
            "::1",
            "fe80::1",
            "fd00:ec2::254",
            "ff02::1",
            "2001:db8::1",
            "3fff::1",
            "3ffe::1",
            "64:ff9b::808:808",
            "2002:808:808::1",
            "::ffff:169.254.169.254",
            "::ffff:808:808",
            "::ffff:8.8.8.8",
            "::8.8.8.8",
            "2606:4700:4700:0:0:0:0:1111",
            "2606:4700:4700::ABCD",
            "[2606:4700:4700::1111]",
            "2606:4700:4700::1111%eth0",
        ] {
            assert_eq!(g.check_sans(&[Ip(raw)], POLICY), Err(InvalidSan));
        }
    }

    #[test]
    fn the_whole_inventory_counts_and_duplicates_are_case_insensitive() {
        let g = guard();
        assert_eq!(g.check_sans(&[], POLICY), Err(SanCount));
        assert_eq!(g.check_sans(NAMES, POLICY), Ok(()));
        for duplicate in [Dns("*.example.com"), Dns("EXAMPLE.COM"), Ip("8.8.8.8")] {
            let mut names = NAMES.to_vec();
            names.push(duplicate);
            assert_eq!(g.check_sans(&names, POLICY), Err(DuplicateSan));
        }
        assert_eq!(
            g.check_sans(&[Dns("a.example.com"), Unsupported], POLICY),
            Err(InvalidSan)
        );
        let names: Vec<_> = (0..MAX_SANS).map(|n| format!("{n}.example.com")).collect();
        let mut sans: Vec<_> = names.iter().map(|s| Dns(s)).collect();
        assert_eq!(g.check_sans(&sans, POLICY), Ok(()));
        sans.push(Ip("8.8.8.8"));
        assert_eq!(g.check_sans(&sans, POLICY), Err(SanCount));
    }
}
