//! Administrative preflight for one committed guest federation generation.
//! Serialize checks and lifecycle events through the same guard. Require a
//! fresh generation after state loss. The host owns signature, audience and
//! subject verification, DNS and TLS checks, and durable enforcement.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_authz::ssrf;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

pub const MAX_TOKEN_LIFETIME_SECS: i64 = 3_600;
pub const MAX_ALLOWED_PARTNERS: usize = super::cross_tenant_b2b_guard::MAX_RULES_PER_LIST;
const MAX_UTC_SECS: i64 = 253_402_300_799;
const MAX_ISSUER_BYTES: usize = 2_048;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub partner_tenant_id: i64,
    /// Trust generation, independent of the administrator's session generation.
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Provider<'a> {
    /// Exact HTTPS identifier on port 443. Use ASCII DNS A-labels or public
    /// literals and unescaped, unreserved path segments.
    pub issuer: &'a str,
    pub metadata_sha256: [u8; 32],
    pub jwks_sha256: [u8; 32],
}

/// Committed pins for this binding and the host's complete partner allowlist.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    pub allowed_partner_ids: &'a [i64],
    pub provider: Provider<'a>,
    pub max_token_lifetime_secs: i64,
}

/// Verified token scope and the digests of the documents actually used to
/// verify it. Times are UTC Unix seconds. Never pass a bearer token here.
#[derive(Clone, Copy)]
pub struct Claims<'a> {
    pub binding: Binding,
    pub provider: Provider<'a>,
    pub issued_at: i64,
    pub expires_at: i64,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    DomainBlocked,
    LegalHold,
    Immutable,
    Locked,
}

/// Authoritative lifecycle evidence independent of the token and policy.
#[derive(Clone, Copy)]
pub struct LiveTrust<'a> {
    pub binding: Binding,
    pub state: State,
    /// Includes permanent withdrawal, wipe, clone or replay evidence.
    pub revoked: bool,
    pub policy: Option<Policy<'a>>,
}

/// Internal reasons only. Map all failures to one public refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    Revoked,
    DomainBlocked,
    LegalHold,
    Immutable,
    Locked,
}

use Denial::{Forbidden, InvalidPolicy, InvalidTime};

fn valid_generation(generation: Generation) -> bool {
    generation != Generation(0) && i64::try_from(generation.0).is_ok()
}

fn valid_dns(host: &str) -> bool {
    host.contains('.')
        && ![".localhost", ".local", ".internal", ".home.arpa"]
            .iter()
            .any(|suffix| host.ends_with(suffix))
        && host != "home.arpa"
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && (label.get(2..4) != Some("--") || label.starts_with("xn--"))
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

// Accept HTTPS on the default port and unescaped, unreserved path segments.
// Inspect raw bytes before any URL parser can discard controls, decode escapes,
// normalize dot segments or convert a legacy IPv4 spelling to a public address.
fn valid_issuer(raw: &str) -> bool {
    if raw.len() > MAX_ISSUER_BYTES || !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return false;
    }
    let Some(rest) = raw.strip_prefix("https://") else {
        return false;
    };
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    if path.starts_with('/')
        || path.contains("//")
        || path.split('/').any(|segment| {
            matches!(segment, "." | "..")
                || !segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        })
    {
        return false;
    }
    let host = authority.strip_suffix(":443").unwrap_or(authority);
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    match url::Host::parse(host) {
        Ok(url::Host::Domain(name)) => name.eq_ignore_ascii_case(host) && valid_dns(&name),
        Ok(url::Host::Ipv4(ip)) => {
            host.parse::<std::net::Ipv4Addr>() == Ok(ip)
                && ip.octets() != [168, 63, 129, 16] // Azure platform endpoint
                && !ssrf::blocked(ip.into())
        }
        Ok(url::Host::Ipv6(ip)) => {
            // Only global unicast. Exclude Teredo and 6to4 IPv4 tunnels.
            let [prefix, second, ..] = ip.segments();
            (0x2000..=0x3fff).contains(&prefix)
                && !matches!((prefix, second), (0x2001, 0) | (0x2002, _))
                && !ssrf::blocked(ip.into())
        }
        Err(_) => false,
    }
}

type Pin = CtOutput<Sha256>;

struct Pins {
    issuer: Pin,
    metadata: Pin,
    jwks: Pin,
}

impl Pins {
    fn new(provider: Provider<'_>) -> Result<Self, Denial> {
        if !valid_issuer(provider.issuer) {
            return Err(InvalidPolicy);
        }
        let pins = Self {
            issuer: Pin::new(Sha256::digest(provider.issuer.as_bytes())),
            metadata: Pin::new(provider.metadata_sha256.into()),
            jwks: Pin::new(provider.jwks_sha256.into()),
        };
        let zero = Pin::new(Default::default());
        if pins.issuer == zero || pins.metadata == zero || pins.jwks == zero {
            return Err(InvalidPolicy);
        }
        Ok(pins)
    }

    // Exact issuer bytes, including path and trailing slash. Equality to the
    // validated pins also excludes zero digests on all subsequent checks.
    fn matches(&self, provider: Provider<'_>) -> bool {
        provider.issuer.len() <= MAX_ISSUER_BYTES
            && ((self.issuer == Pin::new(Sha256::digest(provider.issuer.as_bytes())))
                & (self.metadata == Pin::new(provider.metadata_sha256.into()))
                & (self.jwks == Pin::new(provider.jwks_sha256.into())))
    }
}

impl Policy<'_> {
    fn validate(&self, binding: Binding, ceiling: i64) -> Result<(), Denial> {
        let ids = self.allowed_partner_ids;
        if self.binding != binding
            || !(1..=ceiling).contains(&self.max_token_lifetime_secs)
            || !(1..=MAX_ALLOWED_PARTNERS).contains(&ids.len())
            || !ids.contains(&binding.partner_tenant_id)
        {
            return Err(InvalidPolicy);
        }
        // Validate even the entries after a match. The small bounded slice
        // avoids an allocation or a tenant-wide cache on the admission path.
        for (i, &id) in ids.iter().enumerate() {
            if id <= 0 || id == binding.tenant_id || ids.iter().take(i).any(|&prior| prior == id) {
                return Err(InvalidPolicy);
            }
        }
        Ok(())
    }
}

fn require_direct_user(
    tenant: i64,
    domain: Option<i64>,
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonated: bool,
    agent: bool,
) -> Result<(), Denial> {
    if domain != Some(tenant)
        || user != admin
        || !valid_generation(user.1)
        || guest
        || impersonated
        || agent
    {
        return Err(Forbidden);
    }
    Ok(())
}

fn require_federation_role(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&BTreeSet<String>>,
    permissions: &BTreeSet<String>,
    global_any: impl Fn(&[&str]) -> bool,
) -> Result<(), Denial> {
    // Both B2B permissions are security-only in admin-identity's PERM_CLASSES.
    let expected = "security";
    if admin_scope.is_some_and(|id| id != tenant)
        || roles == 0
        || !unconfined
        || classes.is_none()
        || classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
        || permissions.contains("users.impersonate")
    {
        return Err(Forbidden);
    }
    // Unconfined reach on another assignment cannot widen an OU/set grant.
    let single_domain_role = roles == 1 && admin_scope == Some(tenant);
    ["security.write", "sharing.manage"]
        .iter()
        .any(|&key| permissions.contains(key) && (single_domain_role || global_any(&[key])))
        .then_some(())
        .ok_or(Forbidden)
}

/// Fixed space per binding. Pin rotation requires a new trust generation.
pub struct GuestFederationTrustGuard {
    binding: Binding,
    pins: Pins,
    ceiling: i64,
    held_floor: i64,
    last_now: i64,
    terminal: Option<Denial>,
}

impl GuestFederationTrustGuard {
    /// Use the original approved policy, never a provider supplied by the token.
    pub fn new(binding: Binding, approved: Policy<'_>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.partner_tenant_id <= 0
            || binding.partner_tenant_id == binding.tenant_id
            || !valid_generation(binding.generation)
        {
            return Err(Forbidden);
        }
        approved.validate(binding, MAX_TOKEN_LIFETIME_SECS)?;
        Ok(Self {
            binding,
            pins: Pins::new(approved.provider)?,
            ceiling: approved.max_token_lifetime_secs,
            held_floor: approved.max_token_lifetime_secs,
            last_now: 0,
            terminal: None,
        })
    }

    /// Deliver matching lifecycle events even without an actor, clock or policy.
    /// A successful observation alone grants no access.
    pub fn observe(&mut self, live: LiveTrust<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Forbidden);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match live.state {
            State::LegalHold => Denial::LegalHold,
            State::Immutable => Denial::Immutable,
            State::Locked => Denial::Locked,
            State::DomainBlocked => Denial::DomainBlocked,
            _ if live.revoked => Denial::Revoked,
            State::Quarantined => return Err(Forbidden),
            State::Active => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Check one verified assertion with fresh principals and server Unix time.
    pub fn authorize(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: LiveTrust<'_>,
        claims: Claims<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, claims, now, |tenant| {
            require_direct_user(
                tenant,
                user.domain_id(),
                (user.user(), user.generation()),
                (admin.actor(), admin.generation()),
                user.is_guest(),
                user.impersonator().is_some(),
                user.agent_grant_id().is_some(),
            )?;
            require_federation_role(
                tenant,
                admin.enforced_domain_scope(),
                admin.role_group_ids().len(),
                admin.is_unconfined(),
                admin.sod_enforced().then(|| admin.active_sod_classes()),
                admin.permissions(),
                |keys| admin.global_any(keys),
            )
        })
    }

    fn check(
        &mut self,
        live: LiveTrust<'_>,
        claims: Claims<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        // A foreign assertion must neither suppress a matching directory
        // event nor learn the terminal reason for this generation.
        let observed = self.observe(live);
        if claims.binding != self.binding {
            return Err(Forbidden);
        }
        observed?;
        if !(self.last_now..=MAX_UTC_SECS).contains(&now) {
            return Err(InvalidTime);
        }
        let lifetime = claims
            .expires_at
            .checked_sub(claims.issued_at)
            .ok_or(InvalidTime)?;
        if claims.issued_at < 0 || claims.expires_at > MAX_UTC_SECS || lifetime <= 0 {
            return Err(InvalidTime);
        }
        authorize(self.binding.tenant_id)?;
        let policy = live.policy.ok_or(InvalidPolicy)?;
        policy.validate(self.binding, self.ceiling)?;
        if !self.pins.matches(policy.provider) {
            return Err(InvalidPolicy);
        }
        if !self.pins.matches(claims.provider) {
            return Err(Forbidden);
        }

        // Retain valid tightening and time even when this token has expired
        // or exceeds the new limit. Rollback cannot restore its eligibility.
        self.held_floor = self.held_floor.min(policy.max_token_lifetime_secs);
        self.last_now = now;
        if lifetime > self.held_floor || !(claims.issued_at..claims.expires_at).contains(&now) {
            return Err(Forbidden);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: Binding = Binding {
        tenant_id: 7,
        partner_tenant_id: 11,
        generation: Generation(3),
    };
    const IDP: Provider<'static> = Provider {
        issuer: "https://login.example.test/realms/Guest",
        metadata_sha256: [1; 32],
        jwks_sha256: [2; 32],
    };
    const POLICY: Policy<'static> = Policy {
        binding: KEY,
        allowed_partner_ids: &[12, 11],
        provider: IDP,
        max_token_lifetime_secs: 3_600,
    };
    const LIVE: LiveTrust<'static> = LiveTrust {
        binding: KEY,
        state: State::Active,
        revoked: false,
        policy: Some(POLICY),
    };
    const CLAIMS: Claims<'static> = Claims {
        binding: KEY,
        provider: IDP,
        issued_at: 0,
        expires_at: 3_600,
    };

    fn guard() -> GuestFederationTrustGuard {
        GuestFederationTrustGuard::new(KEY, POLICY).unwrap()
    }

    fn eligible(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, KEY.tenant_id);
        Ok(())
    }

    fn unexpected(_: i64) -> Result<(), Denial> {
        panic!("actor checked before preflight")
    }

    #[test]
    fn positive_external_ids_and_representable_generations_only() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..KEY
            },
            Binding {
                tenant_id: -1,
                ..KEY
            },
            Binding {
                partner_tenant_id: 0,
                ..KEY
            },
            Binding {
                partner_tenant_id: -1,
                ..KEY
            },
            Binding {
                partner_tenant_id: 7,
                ..KEY
            },
            Binding {
                generation: Generation(0),
                ..KEY
            },
            Binding {
                generation: Generation(u64::MAX),
                ..KEY
            },
        ] {
            let policy = Policy { binding, ..POLICY };
            assert!(matches!(
                GuestFederationTrustGuard::new(binding, policy),
                Err(Forbidden)
            ));
        }
    }

    #[test]
    fn foreign_evidence_cannot_probe_or_set_latches_or_rebind_policy() {
        for binding in [
            Binding {
                tenant_id: 8,
                ..KEY
            },
            Binding {
                partner_tenant_id: 12,
                ..KEY
            },
            Binding {
                generation: Generation(4),
                ..KEY
            },
        ] {
            let mut g = guard();
            let event = LiveTrust {
                binding,
                revoked: true,
                ..LIVE
            };
            let policy = Policy { binding, ..POLICY };
            assert_eq!(g.observe(event), Err(Forbidden));
            assert_eq!(
                g.check(LIVE, Claims { binding, ..CLAIMS }, 25, unexpected),
                Err(Forbidden)
            );
            assert_eq!(
                g.check(
                    LiveTrust {
                        policy: Some(policy),
                        ..LIVE
                    },
                    CLAIMS,
                    25,
                    eligible
                ),
                Err(InvalidPolicy)
            );
            assert_eq!(g.check(LIVE, CLAIMS, 0, eligible), Ok(()));
            let revoked = LiveTrust {
                revoked: true,
                ..LIVE
            };
            let foreign = Claims { binding, ..CLAIMS };
            assert_eq!(g.check(revoked, foreign, -1, unexpected), Err(Forbidden));
            assert_eq!(g.check(LIVE, foreign, 0, unexpected), Err(Forbidden));
            assert_eq!(g.observe(event), Err(Forbidden));
            assert_eq!(g.observe(LIVE), Err(Denial::Revoked));
        }
    }

    #[test]
    fn terminal_events_precede_time_actor_policy_and_quarantine() {
        for (state, revoked, reason) in [
            (State::Active, true, Denial::Revoked),
            (State::Quarantined, true, Denial::Revoked),
            (State::DomainBlocked, false, Denial::DomainBlocked),
            (State::DomainBlocked, true, Denial::DomainBlocked),
            (State::LegalHold, true, Denial::LegalHold),
            (State::Immutable, true, Denial::Immutable),
            (State::Locked, true, Denial::Locked),
        ] {
            let mut g = guard();
            let event = LiveTrust {
                state,
                revoked,
                policy: None,
                ..LIVE
            };
            assert_eq!(g.check(event, CLAIMS, i64::MAX, unexpected), Err(reason));
            let transient = LiveTrust {
                state: State::Quarantined,
                ..LIVE
            };
            assert_eq!(g.check(transient, CLAIMS, -1, unexpected), Err(reason));
            assert_eq!(g.check(LIVE, CLAIMS, 1, unexpected), Err(reason));
            assert_eq!(guard().check(LIVE, CLAIMS, 1, eligible), Ok(()));
        }
        let mut g = guard();
        assert_eq!(
            g.observe(LiveTrust {
                state: State::Quarantined,
                ..LIVE
            }),
            Err(Forbidden)
        );
        assert_eq!(g.check(LIVE, CLAIMS, 1, eligible), Ok(()));
    }

    #[test]
    fn exact_allowlist_validates_all_entries_before_tightening() {
        let mut g = guard();
        for allowed_partner_ids in [
            &[][..],
            &[12],
            &[11, 0],
            &[11, -1],
            &[11, 7],
            &[11, 12, 12],
            &[11; MAX_ALLOWED_PARTNERS + 1],
        ] {
            let policy = Policy {
                allowed_partner_ids,
                max_token_lifetime_secs: 1,
                ..POLICY
            };
            assert!(GuestFederationTrustGuard::new(KEY, policy).is_err());
            assert_eq!(
                g.check(
                    LiveTrust {
                        policy: Some(policy),
                        ..LIVE
                    },
                    CLAIMS,
                    100,
                    eligible
                ),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(g.check(LIVE, CLAIMS, 1, eligible), Ok(()));
    }

    #[test]
    fn no_issuer_aliases_zero_pins_or_coordinated_replacement() {
        let mut g = guard();
        for provider in [
            Provider {
                issuer: "https://login.example.test/realms/guest",
                ..IDP
            },
            Provider {
                issuer: "https://login.example.test/realms/Guest/",
                ..IDP
            },
            Provider {
                issuer: "https://other.example.test/realms/Guest",
                ..IDP
            },
            Provider {
                metadata_sha256: [0; 32],
                ..IDP
            },
            Provider {
                jwks_sha256: [0; 32],
                ..IDP
            },
            Provider {
                metadata_sha256: IDP.jwks_sha256,
                ..IDP
            },
            Provider {
                jwks_sha256: IDP.metadata_sha256,
                ..IDP
            },
        ] {
            let claims = Claims { provider, ..CLAIMS };
            let policy = Policy {
                provider,
                max_token_lifetime_secs: 1,
                ..POLICY
            };
            assert_eq!(g.check(LIVE, claims, 100, eligible), Err(Forbidden));
            assert_eq!(
                g.check(
                    LiveTrust {
                        policy: Some(policy),
                        ..LIVE
                    },
                    claims,
                    100,
                    eligible
                ),
                Err(InvalidPolicy)
            );
            if provider.metadata_sha256 == [0; 32] || provider.jwks_sha256 == [0; 32] {
                assert!(GuestFederationTrustGuard::new(KEY, policy).is_err());
            }
        }
        assert_eq!(g.check(LIVE, CLAIMS, 1, eligible), Ok(()));
    }

    #[test]
    fn issuer_checks_raw_authority_path_and_public_address() {
        for issuer in [
            IDP.issuer,
            "https://idp.example.test",
            "https://xn--bcher-kva.example:443/",
            "https://8.8.8.8/v2.0",
            "https://[2606:4700:4700::1111]/",
        ] {
            assert!(valid_issuer(issuer));
        }
        for issuer in [
            "",
            "http://login.example.test",
            "https:///a.test",
            "https://a.test:80",
            "https://guest@a.test",
            "https://@a.test",
            "https://a.test\\other",
            "https://a.test?x",
            "https://a.test/#x",
            "https://a.test/a/../b",
            "https://a.test/%2e",
            "https://a.test//b",
            "https://%61.test",
            "https://a.test.",
            "https://a..test",
            "https://-a.test",
            "https://a_b.test",
            "https://xn--a.test",
            "https://localhost",
            "https://idp.localhost",
            "https://metadata.google.internal",
            "https://169.254.169.254",
            "https://168.63.129.16",
            "https://100.100.100.200",
            "https://10.0.0.1",
            "https://127.1",
            "https://8.8.2056",
            "https://134744072",
            "https://0x08080808",
            "https://010.010.010.010",
            "https://8.8.8.8.",
            "https://[::1]",
            "https://[::ffff:169.254.169.254]",
            "https://[fd00:ec2::254]",
            "https://[2001:0::1]",
            "https://[2002:7f00:1::1]",
        ] {
            assert!(!valid_issuer(issuer));
        }
        assert!(!valid_issuer(&format!("https://{}.test", "a".repeat(64))));
        assert!(!valid_issuer(&format!(
            "https://a.test/{}",
            "a".repeat(MAX_ISSUER_BYTES)
        )));
        for ch in ('\0'..=' ').chain('\u{7f}'..='\u{9f}').chain([
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ]) {
            assert!(!valid_issuer(&format!("https://a{ch}.test")));
            assert!(!valid_issuer(&format!("https://a.test/a{ch}b")));
        }
    }

    #[test]
    fn full_token_lifetime_inclusive_ceiling_and_exclusive_expiry() {
        let mut g = guard();
        assert_eq!(g.check(LIVE, CLAIMS, 0, eligible), Ok(()));
        assert_eq!(g.check(LIVE, CLAIMS, 3_599, eligible), Ok(()));
        let long = Claims {
            expires_at: 3_601,
            ..CLAIMS
        };
        assert_eq!(g.check(LIVE, long, 3_599, eligible), Err(Forbidden));
        assert_eq!(g.check(LIVE, CLAIMS, 3_600, eligible), Err(Forbidden));
        assert_eq!(g.check(LIVE, CLAIMS, 3_599, unexpected), Err(InvalidTime));
        let short = Claims {
            issued_at: 3_601,
            expires_at: 3_602,
            ..CLAIMS
        };
        assert_eq!(g.check(LIVE, short, 3_600, eligible), Err(Forbidden));
        assert_eq!(g.check(LIVE, short, 3_601, eligible), Ok(()));
    }

    #[test]
    fn tighter_limit_survives_denial_and_later_relaxation() {
        let mut g = guard();
        let strict = LiveTrust {
            policy: Some(Policy {
                max_token_lifetime_secs: 30,
                ..POLICY
            }),
            ..LIVE
        };
        assert_eq!(g.check(strict, CLAIMS, 1, eligible), Err(Forbidden));
        assert_eq!(g.check(LIVE, CLAIMS, 2, eligible), Err(Forbidden));
        assert_eq!(
            g.check(
                LIVE,
                Claims {
                    expires_at: 30,
                    ..CLAIMS
                },
                2,
                eligible
            ),
            Ok(())
        );
    }

    #[test]
    fn bad_policy_clock_or_actor_cannot_poison_time_or_limit() {
        let baseline = Policy {
            max_token_lifetime_secs: 100,
            ..POLICY
        };
        let mut g = GuestFederationTrustGuard::new(KEY, baseline).unwrap();
        let live = |policy| LiveTrust { policy, ..LIVE };
        let strict = live(Some(Policy {
            max_token_lifetime_secs: 1,
            ..POLICY
        }));
        for limit in [-1, 0, 101, 3_601, i64::MAX] {
            let policy = Policy {
                max_token_lifetime_secs: limit,
                ..POLICY
            };
            if limit != 101 {
                assert!(GuestFederationTrustGuard::new(KEY, policy).is_err());
            }
            assert_eq!(
                g.check(live(Some(policy)), CLAIMS, 99, eligible),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(
            g.check(live(None), CLAIMS, 99, eligible),
            Err(InvalidPolicy)
        );
        for now in [-1, MAX_UTC_SECS + 1, i64::MAX] {
            assert_eq!(g.check(strict, CLAIMS, now, unexpected), Err(InvalidTime));
        }
        for (issued_at, expires_at) in [
            (i64::MIN, i64::MAX),
            (-1, 1),
            (0, 0),
            (2, 1),
            (0, MAX_UTC_SECS + 1),
        ] {
            let bad = Claims {
                issued_at,
                expires_at,
                ..CLAIMS
            };
            assert_eq!(g.check(strict, bad, 99, unexpected), Err(InvalidTime));
        }
        assert_eq!(
            g.check(strict, CLAIMS, 99, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!((g.last_now, g.held_floor), (0, 100));
        let claims = Claims {
            expires_at: 100,
            ..CLAIMS
        };
        assert_eq!(g.check(live(Some(baseline)), claims, 1, eligible), Ok(()));
    }

    #[test]
    fn only_direct_local_matching_user_and_admin_sessions() {
        let a = (ActorId::new(19).unwrap(), Generation(2));
        let other = (ActorId::new(20).unwrap(), a.1);
        for (domain, user, admin, guest, impersonated, agent) in [
            (None, a, a, false, false, false),
            (Some(8), a, a, false, false, false),
            (Some(7), a, other, false, false, false),
            (Some(7), a, (a.0, Generation(3)), false, false, false),
            (Some(7), a, a, true, false, false),
            (Some(7), a, a, false, true, false),
            (Some(7), a, a, false, false, true),
        ] {
            assert_eq!(
                require_direct_user(7, domain, user, admin, guest, impersonated, agent),
                Err(Forbidden)
            );
        }
        for generation in [Generation(0), Generation(u64::MAX)] {
            let bad = (a.0, generation);
            assert_eq!(
                require_direct_user(7, Some(7), bad, bad, false, false, false),
                Err(Forbidden)
            );
        }
        assert_eq!(
            require_direct_user(7, Some(7), a, a, false, false, false),
            Ok(())
        );
    }

    #[test]
    fn exact_security_grant_requires_enforcement_and_its_own_reach() {
        let set = |values: &[&str]| {
            values
                .iter()
                .map(|s| s.to_string())
                .collect::<BTreeSet<_>>()
        };
        let write = set(&["security.write"]);
        let security = set(&["security"]);
        for classes in [
            None,
            Some(set(&[])),
            Some(set(&["system"])),
            Some(set(&["security", "audit"])),
        ] {
            assert_eq!(
                require_federation_role(7, Some(7), 1, true, classes.as_ref(), &write, |_| true),
                Err(Forbidden)
            );
        }
        let check = |scope, roles, unconfined, perms: &BTreeSet<String>, global: &str| {
            require_federation_role(
                7,
                scope,
                roles,
                unconfined,
                Some(&security),
                perms,
                |keys| keys == [global],
            )
        };
        for permissions in [
            set(&[
                "security.write.more",
                "sharing.read",
                "sharing.manage.extra",
            ]),
            set(&["security.write", "users.impersonate"]),
        ] {
            assert_eq!(check(Some(7), 1, true, &permissions, ""), Err(Forbidden));
        }
        for (scope, roles, unconfined) in
            [(Some(8), 1, true), (Some(7), 0, true), (Some(7), 1, false)]
        {
            assert_eq!(
                check(scope, roles, unconfined, &write, "security.write"),
                Err(Forbidden)
            );
        }
        assert_eq!(check(Some(7), 1, true, &write, ""), Ok(()));
        assert_eq!(check(None, 1, true, &write, ""), Err(Forbidden));
        assert_eq!(check(None, 1, true, &write, "security.write"), Ok(()));
        assert_eq!(
            check(Some(7), 2, true, &write, "sharing.manage"),
            Err(Forbidden)
        );
        assert_eq!(
            check(
                Some(7),
                2,
                true,
                &set(&["sharing.manage"]),
                "sharing.manage"
            ),
            Ok(())
        );
    }

    #[test]
    fn refusal_contains_no_identity_or_provider_fields() {
        let provider = Provider {
            issuer: "https://guest@example.test",
            ..IDP
        };
        let claims = Claims { provider, ..CLAIMS };
        let error = guard().check(LIVE, claims, 1, eligible).unwrap_err();
        assert_eq!(format!("{error:?}"), "Forbidden");
    }
}
