//! RFC 8461 enforcement for one listener generation and one destination.
//! Serialize observations and checks, including on pooled connections. The
//! caller owns durable fences and replay protection across restarts. Start
//! each generation with the strongest approved policy for this destination.
//! The caller owns authenticated HTTPS discovery, STSv1 decoding and PKIX.
//! Check the MX before connecting and admit the actual session before MAIL.
//! On any denial defer without plaintext fallback or external diagnostics.
#![forbid(unsafe_code)]

pub use crate::auth_plain_tls_gate_guard::Transport;
pub use crate::mta_sts_policy_guard::{Mode, MAX_AGE_SECONDS, MAX_MX_PATTERNS};
pub use crate::smtp_auth_mech_floor_guard::{Binding, Evidence};
use rustls_pki_types::DnsName;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

const MAX_REPLAYS: usize = 4096;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const WRITE: &str = "mail.security";

// Security column of admin-identity's PERM_CLASSES, including shared reads.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    WRITE,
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

/// Trusted, complete cache entry with local TLS and inventory limits.
/// Preserve the original successful fetch time across reads and failed refreshes.
/// A zero-age response has no cache lifetime and cannot enter this guard.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub domain: &'a str,
    pub version: &'a str,
    pub mode: Mode,
    pub cached_at: i64,
    pub max_age: u64,
    pub require_tls13: bool,
    pub mx_cap: usize,
    pub mx_patterns: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub evidence: Evidence,
    pub policy: Policy<'a>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub recipient_domain: &'a str,
    pub mx: &'a str,
}

#[derive(Clone, Copy)]
pub struct Session {
    /// Verified requires a current trusted chain and DNS-ID for this exact MX.
    pub transport: Transport,
    /// Server-issued attempt identifier, stable across retries and MX changes.
    pub attempt_digest: [u8; 32],
}

/// Internal reasons only. Never echo names, policies or session details.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Aborted,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    Expired,
    DestinationDenied,
    TlsRequired,
    InvalidDigest,
    Replay,
    Capacity,
}

#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    direct: bool,
    domain: Option<i64>,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        if !self.direct
            || self.user.1 == Generation(0)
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

fn authorize(tenant: i64, user: &UserPrincipal, admin: &AdminPrincipal) -> Result<(), Denial> {
    Access {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        direct: !user.is_guest()
            && user.impersonator().is_none()
            && user.agent_grant_id().is_none(),
        domain: user.domain_id(),
        admin_scope: admin.enforced_domain_scope(),
        roles: admin.role_group_ids().len(),
        unconfined: admin.is_unconfined(),
        global: admin.global_any(&[WRITE]),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .require_direct_user(tenant)
}

type Key = CtOutput<Sha256>;

fn nonzero(bytes: [u8; 32]) -> Result<Key, Denial> {
    let key = Key::new(bytes.into());
    if key == Key::new([0; 32].into()) {
        return Err(Denial::InvalidDigest);
    }
    Ok(key)
}

fn digest(name: &str) -> Result<Key, Denial> {
    nonzero(Sha256::digest(name.as_bytes()).into())
}

// Accept only ASCII DNS names before any URL or IDNA normalization. DNS
// answers can be absolute. The policy grammar forbids trailing dots on MXs.
fn hostname(input: &str, invalid: Denial) -> Result<String, Denial> {
    let name = input.strip_suffix('.').unwrap_or(input);
    if name.len() > 253
        || !name.contains('.')
        || name.ends_with('.')
        || name.contains('_')
        || !name.is_ascii()
        || DnsName::try_from(name).is_err()
    {
        return Err(invalid);
    }
    // reqwest re-exports Url. HTTPS uses url::Host::parse semantics and
    // excludes disguised IP literals, broken A-labels and spelling repairs.
    const PREFIX: &str = "https://";
    let mut buffer = String::new();
    buffer
        .try_reserve(PREFIX.len() + 253)
        .map_err(|_| Denial::Capacity)?;
    buffer.push_str(PREFIX);
    buffer.push_str(name);
    let url = reqwest::Url::parse(&buffer).map_err(|_| invalid)?;
    let canonical = url
        .domain()
        .filter(|host| host.eq_ignore_ascii_case(name))
        .ok_or(invalid)?;
    if psl::domain_str(canonical).is_none() {
        return Err(invalid);
    }
    buffer.clear();
    buffer.push_str(canonical);
    Ok(buffer)
}

// Retain only digests. Stripping exactly one validated label makes wildcard
// matching and wildcard/exact intersection use the same DNS boundary.
#[derive(Clone, Eq, PartialEq)]
enum Pattern {
    Exact { full: Key, tail: Key },
    Wildcard(Key),
}

impl Pattern {
    fn exact(name: &str, invalid: Denial) -> Result<Self, Denial> {
        let host = hostname(name, invalid)?;
        let (_, tail) = host.split_once('.').ok_or(invalid)?;
        Ok(Self::Exact {
            full: digest(&host)?,
            tail: digest(tail)?,
        })
    }

    fn parse(value: &str) -> Result<Self, Denial> {
        if value.len() > 253 || value.ends_with('.') {
            return Err(Denial::InvalidPolicy);
        }
        if let Some(suffix) = value.strip_prefix("*.") {
            let name = hostname(suffix, Denial::InvalidPolicy)?;
            return Ok(Self::Wildcard(digest(&name)?));
        }
        Self::exact(value, Denial::InvalidPolicy)
    }

    fn covers(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Wildcard(suffix), Self::Exact { tail, .. }) => suffix == tail,
            _ => self == other,
        }
    }
}

struct Floor {
    domain: Key,
    max_age: u64,
    require_tls13: bool,
    mx_cap: usize,
    patterns: Vec<Pattern>,
}

impl Floor {
    fn tighten(policy: Policy<'_>, held: Option<&Self>) -> Result<Self, Denial> {
        if policy.version != "STSv1"
            || policy.mode != Mode::Enforce
            || !(1..=MAX_AGE_SECONDS).contains(&policy.max_age)
            || !(1..=MAX_MX_PATTERNS).contains(&policy.mx_cap)
        {
            return Err(Denial::InvalidPolicy);
        }
        let mx_cap = held.map_or(policy.mx_cap, |h| h.mx_cap.min(policy.mx_cap));
        if !(1..=mx_cap).contains(&policy.mx_patterns.len()) {
            return Err(Denial::InvalidPolicy);
        }
        let name = hostname(policy.domain, Denial::InvalidPolicy)?;
        if name.len() > 253 - "_mta-sts.".len() {
            return Err(Denial::InvalidPolicy);
        }
        let domain = digest(&name)?;
        if held.is_some_and(|h| h.domain != domain) {
            return Err(Denial::InvalidPolicy);
        }

        let mut live = Vec::new();
        live.try_reserve(policy.mx_patterns.len())
            .map_err(|_| Denial::Capacity)?;
        for raw in policy.mx_patterns {
            let pattern = Pattern::parse(raw)?;
            if live.contains(&pattern) {
                return Err(Denial::InvalidPolicy);
            }
            live.push(pattern);
        }
        let patterns = match held {
            None => live,
            Some(old) => intersect(&old.patterns, &live, mx_cap)?,
        };
        Ok(Self {
            domain,
            max_age: held.map_or(policy.max_age, |h| h.max_age.min(policy.max_age)),
            require_tls13: policy.require_tls13 || held.is_some_and(|h| h.require_tls13),
            mx_cap,
            patterns,
        })
    }
}

// Any nonempty pairwise intersection is the narrower of the two patterns.
// Consider wildcards first so covered exact names never consume extra slots.
fn intersect(old: &[Pattern], live: &[Pattern], cap: usize) -> Result<Vec<Pattern>, Denial> {
    let mut result: Vec<Pattern> = Vec::new();
    result.try_reserve(cap).map_err(|_| Denial::Capacity)?;
    for wildcard in [true, false] {
        for (candidates, other) in [(old, live), (live, old)] {
            for p in candidates {
                if matches!(p, Pattern::Wildcard(_)) != wildcard
                    || !other.iter().any(|q| q.covers(p))
                    || result.iter().any(|q| q.covers(p))
                {
                    continue;
                }
                if result.len() >= cap {
                    return Err(Denial::InvalidPolicy);
                }
                result.push(p.clone());
            }
        }
    }
    if result.is_empty() {
        return Err(Denial::InvalidPolicy);
    }
    Ok(result)
}

pub struct SmtpMtaStsEnforceGuard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Option<Floor>,
    last_now: i64,
    replays: Vec<(Key, i64)>,
}

impl SmtpMtaStsEnforceGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.listener_id == 0 || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: None,
            last_now: 0,
            replays: Vec::new(),
        })
    }

    /// Clockless lifecycle input. Only stronger matching evidence can replace
    /// a terminal fence. Quarantine is transient and requires authorization.
    pub fn observe(&mut self, binding: Binding, evidence: Evidence) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        for (present, reason) in [
            (evidence.legal_hold, Denial::LegalHold),
            (evidence.immutable, Denial::Immutable),
            (evidence.locked, Denial::Locked),
            (evidence.compromised, Denial::Compromised),
            (evidence.revoked, Denial::Revoked),
            (evidence.disabled, Denial::Disabled),
            (evidence.aborted, Denial::Aborted),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Pre-connect check only. Use fresh sealed principals from the same
    /// admission and nondecreasing Unix seconds for both checks.
    pub fn check_mx(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate(live, request, None, now, |tenant| {
            authorize(tenant, user, admin)
        })
    }

    /// Recheck before MAIL. Each success consumes one attempt until the
    /// original cache deadline, independent of other attempts and refreshes.
    pub fn admit(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        session: Session,
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate(live, request, Some(session), now, |tenant| {
            authorize(tenant, user, admin)
        })
    }

    fn evaluate(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        session: Option<Session>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live.binding, live.evidence)?;
        authorize(self.binding.tenant_id)?;
        if live.evidence.quarantined {
            return Err(Denial::Quarantined);
        }

        let next = Floor::tighten(live.policy, self.held_floor.as_ref())?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now)
            || now < self.last_now
            || !(0..=now).contains(&live.policy.cached_at)
        {
            return Err(Denial::InvalidClock);
        }
        let expires = live
            .policy
            .cached_at
            .checked_add(i64::try_from(next.max_age).map_err(|_| Denial::InvalidPolicy)?)
            .ok_or(Denial::InvalidClock)?;
        // A valid tightening may itself expire this entry. Keep the shorter
        // lifetime so an older policy cannot make the entry usable again.
        let floor = self.held_floor.insert(next);
        self.last_now = now;
        self.replays.retain(|(_, until)| *until > now);
        if now >= expires {
            return Err(Denial::Expired);
        }

        let destination = hostname(request.recipient_domain, Denial::DestinationDenied)?;
        if digest(&destination)? != floor.domain {
            return Err(Denial::DestinationDenied);
        }
        let mx = Pattern::exact(request.mx, Denial::DestinationDenied)?;
        if !floor.patterns.iter().any(|p| p.covers(&mx)) {
            return Err(Denial::DestinationDenied);
        }
        let Some(session) = session else {
            return Ok(());
        };
        match session.transport {
            Transport::Verified(0x0304) => {}
            Transport::Verified(0x0303) if !floor.require_tls13 => {}
            _ => return Err(Denial::TlsRequired),
        }
        let key = nonzero(session.attempt_digest)?;
        if self.replays.iter().any(|(seen, _)| *seen == key) {
            return Err(Denial::Replay);
        }
        if self.replays.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.replays.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.replays.push((key, expires));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        listener_id: 12,
        generation: Generation(3),
    };
    const REQUEST: Request<'static> = Request {
        binding: BINDING,
        recipient_domain: "recipient.test",
        mx: "mail.example.test",
    };
    const SESSION: Session = Session {
        transport: Transport::Verified(0x0304),
        attempt_digest: [1; 32],
    };

    fn live() -> Live<'static> {
        Live {
            binding: BINDING,
            evidence: Evidence::default(),
            policy: Policy {
                domain: "Recipient.TEST.",
                version: "STSv1",
                mode: Mode::Enforce,
                cached_at: 0,
                max_age: 60,
                require_tls13: false,
                mx_cap: 4,
                mx_patterns: &["*.Example.Test"],
            },
        }
    }

    fn guard() -> SmtpMtaStsEnforceGuard {
        SmtpMtaStsEnforceGuard::new(BINDING).unwrap()
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(())
    }

    fn check(g: &mut SmtpMtaStsEnforceGuard, live: Live<'_>, now: i64) -> Result<(), Denial> {
        g.evaluate(live, REQUEST, None, now, allow)
    }

    fn admit(
        g: &mut SmtpMtaStsEnforceGuard,
        live: Live<'_>,
        session: Session,
        now: i64,
    ) -> Result<(), Denial> {
        g.evaluate(live, REQUEST, Some(session), now, allow)
    }

    #[test]
    fn both_bindings_precede_observation_and_all_latches() {
        for binding in [
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                listener_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                SmtpMtaStsEnforceGuard::new(binding),
                Err(InvalidBinding)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                listener_id: 13,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let mut revoked = live();
            revoked.evidence.revoked = true;
            revoked.evidence.quarantined = true;
            let foreign = Request { binding, ..REQUEST };
            assert_eq!(
                g.evaluate(revoked, foreign, None, -1, |_| unreachable!()),
                Err(InvalidBinding)
            );
            assert_eq!(
                check(&mut g, Live { binding, ..revoked }, -1),
                Err(InvalidBinding)
            );
            assert_eq!(check(&mut g, live(), 0), Ok(()));
            assert_eq!(
                g.evaluate(revoked, REQUEST, None, -1, |_| unreachable!()),
                Err(Revoked)
            );
            assert_eq!(
                g.evaluate(live(), foreign, Some(SESSION), 0, allow),
                Err(InvalidBinding)
            );
            assert_eq!(g.observe(binding, Evidence::default()), Err(InvalidBinding));
            assert_eq!(check(&mut g, live(), 0), Err(Revoked));
        }
    }

    #[test]
    fn clockless_observation_only_strengthens_terminal_fences() {
        let mut g = guard();
        let empty = Evidence::default();
        for (evidence, reason) in [
            (
                Evidence {
                    aborted: true,
                    ..empty
                },
                Aborted,
            ),
            (
                Evidence {
                    disabled: true,
                    ..empty
                },
                Disabled,
            ),
            (
                Evidence {
                    revoked: true,
                    aborted: true,
                    ..empty
                },
                Revoked,
            ),
            (
                Evidence {
                    compromised: true,
                    ..empty
                },
                Compromised,
            ),
            (
                Evidence {
                    locked: true,
                    ..empty
                },
                Locked,
            ),
            (
                Evidence {
                    immutable: true,
                    ..empty
                },
                Immutable,
            ),
            (
                Evidence {
                    legal_hold: true,
                    revoked: true,
                    ..empty
                },
                LegalHold,
            ),
        ] {
            assert_eq!(g.observe(BINDING, evidence), Err(reason));
            assert_eq!(g.observe(BINDING, empty), Err(reason));
            assert_eq!(
                g.observe(
                    BINDING,
                    Evidence {
                        aborted: true,
                        ..empty
                    }
                ),
                Err(reason)
            );
        }
    }

    #[test]
    fn sealed_authorization_precedes_quarantine_policy_clock_and_target() {
        let mut g = guard();
        let mut bad = live();
        bad.policy.mx_cap = 0;
        let invalid = Request { mx: "", ..REQUEST };
        for quarantined in [false, true] {
            bad.evidence.quarantined = quarantined;
            assert_eq!(
                g.evaluate(bad, invalid, Some(SESSION), -1, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!(check(&mut g, bad, -1), Err(Quarantined));
        assert!(g.held_floor.is_none());
        assert_eq!(check(&mut g, live(), 0), Ok(()));
    }

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn only_a_single_direct_tenant_security_grant_is_eligible() {
        let actor = (ActorId::new(1).unwrap(), Generation(5));
        let security = set(&["security"]);
        let permissions = set(SECURITY_PERMISSIONS);
        let a = Access {
            user: actor,
            admin: actor,
            direct: true,
            domain: Some(7),
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&security),
            permissions: &permissions,
        };
        assert_eq!(a.require_direct_user(7), Ok(()));
        let zero = (actor.0, Generation(0));
        for denied in [
            Access { direct: false, ..a },
            Access {
                user: zero,
                admin: zero,
                ..a
            },
            Access {
                admin: (actor.0, Generation(1)),
                ..a
            },
            Access {
                admin: (ActorId::new(2).unwrap(), actor.1),
                ..a
            },
            Access { domain: None, ..a },
            Access {
                domain: Some(8),
                ..a
            },
            Access {
                admin_scope: None,
                ..a
            },
            Access {
                admin_scope: Some(8),
                ..a
            },
            Access { roles: 0, ..a },
            Access { roles: 2, ..a },
            Access { global: true, ..a },
            Access {
                unconfined: false,
                ..a
            },
            Access { classes: None, ..a },
            Access {
                classes: Some(&set(&["audit"])),
                ..a
            },
            Access {
                classes: Some(&set(&["security", "system"])),
                ..a
            },
            Access {
                permissions: &set(&["security.write"]),
                ..a
            },
            Access {
                permissions: &set(&[WRITE, "users.impersonate"]),
                ..a
            },
            Access {
                permissions: &set(&[WRITE, "mail.pipeline"]),
                ..a
            },
            Access {
                permissions: &set(&[WRITE, "security.*"]),
                ..a
            },
        ] {
            assert_eq!(denied.require_direct_user(7), Err(Forbidden));
        }
    }

    #[test]
    fn security_subset_matches_the_permission_catalog_in_both_directions() {
        let (_, source) = include_str!("../../../domains/admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let expected: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(expected, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn exact_and_single_label_wildcards_match_only_valid_dns_targets() {
        let mut g = guard();
        let mut l = live();
        l.policy.mx_patterns = &["*.Example.Test", "Relay.Provider.Test"];
        for mx in [
            "MAIL.example.TEST.",
            "a-1.example.test",
            "relay.provider.test",
            "1.example.test",
        ] {
            assert_eq!(
                g.evaluate(l, Request { mx, ..REQUEST }, None, 0, allow),
                Ok(())
            );
        }
        for mx in [
            "example.test",
            ".example.test",
            "a.b.example.test",
            "mail..example.test",
            "mx.badexample.test",
            "mail.example.test.evil",
            "a.relay.provider.test",
            "mail.example.test..",
            "-bad.example.test",
            "bad-.example.test",
            "_a.example.test",
            "xn--.example.test",
            "m%78.example.test",
            "*.example.test",
            "a@example.test",
            &format!("{}.example.test", "m".repeat(64)),
        ] {
            assert_eq!(
                g.evaluate(l, Request { mx, ..REQUEST }, None, 0, allow),
                Err(DestinationDenied)
            );
        }
        let foreign = Request {
            recipient_domain: "other.test",
            ..REQUEST
        };
        assert_eq!(
            g.evaluate(l, foreign, None, 0, allow),
            Err(DestinationDenied)
        );
        l.policy.domain = "other.test";
        assert_eq!(g.evaluate(l, foreign, None, 0, allow), Err(InvalidPolicy));
    }

    #[test]
    fn invisible_and_non_dns_input_never_reaches_normalization() {
        for ch in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{000c}',
            '\u{007f}',
            '\u{0085}',
            '\u{009f}',
            '\u{00a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let bad = format!("ma{ch}il.example.test");
            assert!(matches!(Pattern::parse(&bad), Err(InvalidPolicy)));
            assert!(matches!(
                hostname(&bad, DestinationDenied),
                Err(DestinationDenied)
            ));
        }
        for bad in [
            "",
            "*",
            "*.",
            "*.test",
            "*.co.uk",
            "a*.example.test",
            "*.*.example.test",
            "*.example.test.",
            "127.1",
            "0x7f000001",
            "mx.0x1",
            "[::1]",
            " mail.example.test",
            "-0.0",
        ] {
            assert!(matches!(Pattern::parse(bad), Err(InvalidPolicy)));
        }
    }

    #[test]
    fn disjoint_intersection_is_atomic_even_past_a_replay_deadline() {
        let mut g = guard();
        assert_eq!(admit(&mut g, live(), SESSION, 1), Ok(()));
        for patterns in [
            &["*.other.test"][..],
            &["*.mail.example.test"],
            &["a.b.example.test"],
        ] {
            let mut l = live();
            l.policy = Policy {
                cached_at: 100,
                mx_patterns: patterns,
                mx_cap: 1,
                max_age: 1,
                require_tls13: true,
                ..l.policy
            };
            assert_eq!(check(&mut g, l, 100), Err(InvalidPolicy));
            assert_eq!(g.last_now, 1);
            assert_eq!(g.replays.len(), 1);
        }
        assert_eq!(admit(&mut g, live(), SESSION, 2), Err(Replay));
        let tls12 = Session {
            transport: Transport::Verified(0x0303),
            attempt_digest: [2; 32],
        };
        assert_eq!(admit(&mut g, live(), tls12, 3), Ok(()));
    }

    #[test]
    fn stale_looser_snapshot_never_restores_any_limit_or_new_mx() {
        let mut g = guard();
        let mut tight = live();
        tight.policy.mx_patterns = &["mail.example.test"];
        tight.policy.max_age = 10;
        tight.policy.require_tls13 = true;
        tight.policy.mx_cap = 1;
        let tls12 = Session {
            transport: Transport::Verified(0x0303),
            ..SESSION
        };
        assert_eq!(check(&mut g, live(), 0), Ok(()));
        assert_eq!(admit(&mut g, tight, tls12, 1), Err(TlsRequired));
        assert_eq!(admit(&mut g, live(), tls12, 2), Err(TlsRequired));
        let other = Request {
            mx: "other.example.test",
            ..REQUEST
        };
        assert_eq!(
            g.evaluate(live(), other, None, 3, allow),
            Err(DestinationDenied)
        );
        let mut many = live();
        many.policy.mx_patterns = &["mail.example.test", "other.example.test"];
        assert_eq!(check(&mut g, many, 4), Err(InvalidPolicy));
        assert_eq!(admit(&mut g, live(), SESSION, 9), Ok(()));
        assert_eq!(check(&mut g, live(), 10), Err(Expired));
        assert_eq!(check(&mut g, live(), 9), Err(InvalidClock));
    }

    #[test]
    fn tightening_that_immediately_expires_the_entry_requires_a_real_refresh() {
        let mut g = guard();
        assert_eq!(check(&mut g, live(), 0), Ok(()));
        let mut tight = live();
        tight.policy.max_age = 5;
        assert_eq!(check(&mut g, tight, 5), Err(Expired));
        assert_eq!(check(&mut g, live(), 6), Err(Expired));
        let mut refreshed = live();
        refreshed.policy.cached_at = 6;
        assert_eq!(check(&mut g, refreshed, 10), Ok(()));
        assert_eq!(check(&mut g, refreshed, 11), Err(Expired));
    }

    #[test]
    fn partial_overlap_keeps_only_common_hosts_in_either_order() {
        let mut a = live();
        a.policy.mx_patterns = &["*.example.test", "one.provider.test", "unused.other.test"];
        let mut b = live();
        b.policy.mx_patterns = &["MAIL.example.test", "*.provider.test", "else.where.test"];
        for (first, second) in [(a, b), (b, a)] {
            let mut g = guard();
            assert_eq!(check(&mut g, first, 0), Ok(()));
            assert_eq!(check(&mut g, second, 1), Ok(()));
            for mx in ["one.provider.test", "mail.example.test"] {
                assert_eq!(
                    g.evaluate(first, Request { mx, ..REQUEST }, None, 2, allow),
                    Ok(())
                );
            }
            for mx in [
                "other.provider.test",
                "other.example.test",
                "unused.other.test",
                "else.where.test",
            ] {
                assert_eq!(
                    g.evaluate(second, Request { mx, ..REQUEST }, None, 3, allow),
                    Err(DestinationDenied)
                );
            }
        }
    }

    #[test]
    fn policy_and_clock_failures_cannot_install_or_relax_a_floor() {
        let mut g = guard();
        let p = live().policy;
        for policy in [
            Policy {
                version: "STSv2",
                ..p
            },
            Policy {
                mode: Mode::None,
                ..p
            },
            Policy {
                mode: Mode::Testing,
                ..p
            },
            Policy { max_age: 0, ..p },
            Policy {
                max_age: MAX_AGE_SECONDS + 1,
                ..p
            },
            Policy { mx_cap: 0, ..p },
            Policy {
                mx_cap: usize::MAX,
                ..p
            },
            Policy {
                mx_patterns: &[],
                ..p
            },
            Policy {
                mx_patterns: &["*.example.test", "*.EXAMPLE.TEST"],
                ..p
            },
            Policy {
                mx_patterns: &["*.example.test", "invalid"],
                ..p
            },
        ] {
            assert_eq!(
                check(&mut g, Live { policy, ..live() }, 20),
                Err(InvalidPolicy)
            );
        }
        let mut strict = live();
        strict.policy.require_tls13 = true;
        for (now, cached_at) in [(-1, 0), (i64::MAX, 0), (0, -1), (1, 2), (1, i64::MAX)] {
            strict.policy.cached_at = cached_at;
            assert_eq!(check(&mut g, strict, now), Err(InvalidClock));
        }
        assert!(g.held_floor.is_none());
        assert_eq!(g.last_now, 0);
        assert_eq!(check(&mut g, live(), 1), Ok(()));
        for mode in [Mode::Testing, Mode::None] {
            let mut downgrade = live();
            downgrade.policy.mode = mode;
            assert_eq!(check(&mut g, downgrade, 40), Err(InvalidPolicy));
        }
        assert_eq!(check(&mut g, live(), 2), Ok(()));
    }

    #[test]
    fn sessions_require_verified_tls_and_nonzero_attempts() {
        let mut g = guard();
        for transport in [
            Transport::Cleartext,
            Transport::Unverified,
            Transport::Verified(0x0302),
            Transport::Verified(0x0305),
        ] {
            assert_eq!(
                admit(
                    &mut g,
                    live(),
                    Session {
                        transport,
                        ..SESSION
                    },
                    0
                ),
                Err(TlsRequired)
            );
        }
        assert_eq!(
            admit(
                &mut g,
                live(),
                Session {
                    attempt_digest: [0; 32],
                    ..SESSION
                },
                0
            ),
            Err(InvalidDigest)
        );
        assert!(g.replays.is_empty());
        assert_eq!(admit(&mut g, live(), SESSION, 0), Ok(()));
    }

    #[test]
    fn full_replay_cache_never_evicts_a_live_attempt() {
        let mut g = guard();
        for n in 0..MAX_REPLAYS {
            let key = nonzero(Sha256::digest(n.to_be_bytes()).into()).unwrap();
            g.replays.push((key, 5));
        }
        assert_eq!(admit(&mut g, live(), SESSION, 4), Err(Capacity));
        assert_eq!(g.replays.len(), MAX_REPLAYS);
        assert_eq!(admit(&mut g, live(), SESSION, 5), Ok(()));
        assert_eq!(g.replays.len(), 1);
    }

    #[test]
    fn replay_deadlines_are_per_attempt_and_reclaimed_at_expiry() {
        let mut g = guard();
        let other = Session {
            attempt_digest: [2; 32],
            ..SESSION
        };
        assert_eq!(admit(&mut g, live(), SESSION, 0), Ok(()));
        let mut fresh = live();
        fresh.policy.cached_at = 30;
        assert_eq!(admit(&mut g, fresh, other, 30), Ok(()));
        assert_eq!(admit(&mut g, fresh, SESSION, 59), Err(Replay));
        assert_eq!(admit(&mut g, fresh, SESSION, 60), Ok(()));
        assert_eq!(admit(&mut g, fresh, other, 60), Err(Replay));
        assert_eq!(g.replays.len(), 2);
        fresh.policy.cached_at = 90;
        assert_eq!(admit(&mut g, fresh, other, 90), Ok(()));
        assert_eq!(g.replays.len(), 1);
    }
}
