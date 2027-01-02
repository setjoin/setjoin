//! SAML 2.0 AudienceRestriction admission for one IdP registration generation.
//! Project every restriction and Audience from the single verified assertion.
//! The host verifies signature, issuer, recipient, subject and other Conditions
//! first. Never log these projections or expose denial distinctions to a peer.
//!
//! Use `oidc_logout_uri_pin_provider!` for sealed principals, SHA-256 CtOutput
//! comparisons and canonical HTTPS parsing. Serialize trusted observations,
//! clock samples and consumption. Persist lifecycle and clock evidence, policy
//! floors and unexpired spends atomically across workers and restarts. Preserve
//! replay protection through registration rotation.
#![forbid(unsafe_code)]

use super::oidc_backchannel_logout_guard::Hash;
pub use super::oidc_logout_uri_pin_guard::{LogoutUriProvider as AudienceProvider, State};
use super::saml_assertion_window_guard::MAX_WINDOW_SECONDS;
use setjoin_contracts::ids::Generation;
use std::net::IpAddr;

pub const MAX_AUDIENCES: usize = 32;
pub const MAX_ENTRIES: usize = 256;
const MAX_ENTITY_BYTES: usize = 1024;
const MAX_NOW: i64 = 253_402_300_799;
const ZERO: Hash = [0; 32];
const WRITE: &str = "identity.write";

// Exact security column of admin-identity's PERM_CLASSES, including shared reads.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    WRITE,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Unauthorized,
    Quarantined,
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
    InvalidPolicy,
    InvalidTime,
    InvalidAssertion,
    InvalidAudience,
    Replay,
    Capacity,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    /// Opaque registration key resolved by the verifier.
    pub idp_id: &'a str,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    /// Unique, exact EntityIDs including the registered SP.
    pub allowed_audiences: &'a [&'a str],
    /// Total Audience elements across all restrictions.
    pub max_audiences: usize,
    /// Defaults to false, requiring a single restriction with one Audience.
    pub allow_multiple: bool,
    pub max_window_seconds: i64,
    pub max_entries: usize,
}

impl<'a> Policy<'a> {
    pub const fn new(allowed_audiences: &'a [&'a str]) -> Self {
        Self {
            allowed_audiences,
            max_audiences: MAX_AUDIENCES,
            allow_multiple: false,
            max_window_seconds: MAX_WINDOW_SECONDS,
            max_entries: MAX_ENTRIES,
        }
    }

    fn validate(self, provider: &impl AudienceProvider) -> Result<(), Denial> {
        if !(1..=MAX_AUDIENCES).contains(&self.allowed_audiences.len())
            || !(1..=MAX_AUDIENCES).contains(&self.max_audiences)
            || !(1..=MAX_WINDOW_SECONDS).contains(&self.max_window_seconds)
            || !(1..=MAX_ENTRIES).contains(&self.max_entries)
        {
            return Err(Denial::InvalidPolicy);
        }
        for (index, &pin) in self.allowed_audiences.iter().enumerate() {
            if !valid_entity(provider, pin)
                || self
                    .allowed_audiences
                    .iter()
                    .take(index)
                    .any(|&old| old == pin)
            {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(())
    }
}

/// Trusted authority snapshot and independent digest of the verified assertion.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding<'a>,
    pub state: State,
    pub policy: Policy<'a>,
    pub assertion_sha256: Hash,
}

/// Bind the exact signed element to its verifier registration. Preserve all
/// groups, order and multiplicity. A missing condition projects to an empty slice.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding<'a>,
    pub assertion_sha256: Hash,
    pub not_before: i64,
    pub not_on_or_after: i64,
    pub audience_restrictions: &'a [&'a [&'a str]],
}

fn authorize<P: AudienceProvider>(
    provider: &P,
    user: &P::User,
    admin: &P::Admin,
    tenant: i64,
) -> Result<(), Denial> {
    // The host checks user.domain_id() == Some(tenant) and only supplies
    // classes for admin.sod_enforced(). Session and IdP generations are independent.
    if !provider.require_direct_user(user, tenant) {
        return Err(Denial::Unauthorized);
    }
    let auth = provider.authority(user, admin);
    if auth.user.1 == Generation(0)
        || auth.user != auth.admin
        || auth.admin_scope != Some(tenant)
        || auth.roles != 1
        || !auth.unconfined
        || auth.global_any
        || auth
            .classes
            .is_none_or(|c| c.len() != 1 || !c.contains("security"))
        || auth.permissions.len() > SECURITY_PERMISSIONS.len()
        || !auth.permissions.contains(WRITE)
        || auth.permissions.contains("users.impersonate")
        || auth
            .permissions
            .iter()
            .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
    {
        return Err(Denial::Unauthorized);
    }
    Ok(())
}

fn visible(value: &str, max: usize) -> bool {
    (1..=max).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

// Same public unicast profile as the logout URI guard. Reject mapped v4
// before the URL adapter parses the original host.
fn public_address(ip: IpAddr) -> bool {
    let canonical = ip.to_canonical();
    if canonical != ip {
        return false;
    }
    match canonical {
        IpAddr::V4(v4) => {
            !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_documentation()
                && !matches!(
                    v4.octets(),
                    [0 | 127 | 224..=255, ..]
                        | [100, 64..=127, ..]
                        | [168, 63, 129, 16]
                        | [192, 0, 0, _]
                        | [192, 31, 196, _]
                        | [192, 52, 193, _]
                        | [192, 88, 99, _]
                        | [192, 175, 48, _]
                        | [198, 18 | 19, ..]
                )
        }
        IpAddr::V6(v6) => {
            let [first, second, third, ..] = v6.segments();
            (0x2000..=0x3fff).contains(&first)
                && !matches!(
                    (first, second, third),
                    (0x2001, 0..=0x1ff | 0xdb8, _)
                        | (0x2002 | 0x3ffe, _, _)
                        | (0x2620, 0x4f, 0x8000)
                        | (0x3fff, 0..=0xfff, _)
                )
        }
    }
}

fn public_host(authority: &str) -> bool {
    if authority.contains(['@', '%', '\\']) {
        return false;
    }
    if let Some(literal) = authority.strip_prefix('[') {
        return literal.split_once(']').is_some_and(|(host, _)| {
            host.parse::<std::net::Ipv6Addr>()
                .is_ok_and(|ip| public_address(ip.into()))
        });
    }
    let host = authority
        .split_once(':')
        .map_or(authority, |(host, _)| host);
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return public_address(ip.into());
    }
    host.contains('.')
        && !host.ends_with('.')
        && host != "home.arpa"
        && ![
            ".localhost",
            ".local",
            ".internal",
            ".home.arpa",
            ".lan",
            ".localdomain",
        ]
        .iter()
        .any(|suffix| host.ends_with(suffix))
}

// Strict unescaped URI profile. No percent decoding, case folding, trimming,
// query, fragment or normalization of values used in equality comparisons.
fn valid_entity(provider: &impl AudienceProvider, raw: &str) -> bool {
    if !visible(raw, MAX_ENTITY_BYTES) {
        return false;
    }
    if let Some(urn) = raw.strip_prefix("urn:") {
        return urn.split_once(':').is_some_and(|(nid, name)| {
            (2..=32).contains(&nid.len())
                && !nid.eq_ignore_ascii_case("urn")
                && !nid.starts_with('-')
                && !nid.ends_with('-')
                && nid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !name.is_empty()
                && !name.starts_with('/')
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b":/-._~!$&'()*+,;=@".contains(&b))
        });
    }
    let Some(rest) = raw.strip_prefix("https://") else {
        return false;
    };
    // The DPoP adapter checks url::Host::parse and byte-exact URL round trips,
    // rejecting legacy numeric aliases, malformed labels and dot segments.
    if let Some((authority, path)) = rest.split_once('/') {
        return public_host(authority) && !path.starts_with('/') && provider.canonical_https(raw);
    }
    // URL serialization inserts a root slash for an empty path. Supply it for
    // validation only. The two EntityIDs remain distinct for pinning.
    let mut root = String::new();
    if !public_host(rest) || root.try_reserve_exact(MAX_ENTITY_BYTES + 1).is_err() {
        return false;
    }
    root.push_str(raw);
    root.push('/');
    provider.canonical_https(&root)
}

struct Floor<'a> {
    allowed_audiences: Vec<&'a str>,
    max_audiences: usize,
    allow_multiple: bool,
    max_window_seconds: i64,
    max_entries: usize,
}

struct Spent {
    digest: Hash,
    until: i64,
}

pub struct SamlAudienceRestrictPinGuard<'a, P> {
    binding: Binding<'a>,
    sp_entity_id: &'a str,
    provider: P,
    terminal: State,
    held_floor: Floor<'a>,
    last_now: i64,
    spent: Vec<Spent>,
}

impl<'a, P: AudienceProvider> SamlAudienceRestrictPinGuard<'a, P> {
    /// Provision only from trusted registration data. Rotate to change the SP
    /// or widen policy. An allowed alternative can never substitute for the SP.
    pub fn new(
        binding: Binding<'a>,
        sp_entity_id: &'a str,
        policy: Policy<'a>,
        provider: P,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.generation == Generation(0)
            || !visible(binding.idp_id, 256)
            || !valid_entity(&provider, sp_entity_id)
        {
            return Err(Denial::InvalidBinding);
        }
        policy.validate(&provider)?;
        if !policy.allowed_audiences.contains(&sp_entity_id) {
            return Err(Denial::InvalidPolicy);
        }
        let mut allowed_audiences = Vec::new();
        allowed_audiences
            .try_reserve_exact(policy.allowed_audiences.len())
            .map_err(|_| Denial::Capacity)?;
        allowed_audiences.extend_from_slice(policy.allowed_audiences);
        Ok(Self {
            binding,
            sp_entity_id,
            provider,
            terminal: State::Active,
            held_floor: Floor {
                allowed_audiences,
                max_audiences: policy.max_audiences,
                allow_multiple: policy.allow_multiple,
                max_window_seconds: policy.max_window_seconds,
                max_entries: policy.max_entries,
            },
            last_now: 0,
            spent: Vec::new(),
        })
    }

    /// Import authenticated lifecycle evidence without a clock or session.
    /// Only terminal states latch. Quarantine is transient and private.
    pub fn observe(&mut self, binding: Binding<'_>, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        if state >= State::Disabled {
            self.terminal = self.terminal.max(state);
        }
        Err(match self.terminal {
            State::Active | State::Quarantined => return Ok(()),
            State::Disabled => Denial::Disabled,
            State::Revoked => Denial::Revoked,
            State::Compromised => Denial::Compromised,
            State::Locked => Denial::Locked,
            State::Immutable => Denial::Immutable,
            State::LegalHold => Denial::LegalHold,
        })
    }

    fn refresh(&mut self, policy: Policy<'_>, now: i64) -> Result<(), Denial> {
        policy.validate(&self.provider)?;
        // The held set always contains the immutable SP. Requiring that same
        // member of the intersection rejects both disjoint and SP-less updates.
        if !policy.allowed_audiences.contains(&self.sp_entity_id) {
            return Err(Denial::InvalidPolicy);
        }
        if !(self.last_now..=MAX_NOW).contains(&now) {
            return Err(Denial::InvalidTime);
        }

        let floor = &mut self.held_floor;
        floor
            .allowed_audiences
            .retain(|pin| policy.allowed_audiences.contains(pin));
        floor.max_audiences = floor.max_audiences.min(policy.max_audiences);
        floor.allow_multiple &= policy.allow_multiple;
        floor.max_window_seconds = floor.max_window_seconds.min(policy.max_window_seconds);
        floor.max_entries = floor.max_entries.min(policy.max_entries);
        self.last_now = now;
        self.spent.retain(|entry| now < entry.until);
        Ok(())
    }

    fn check_restrictions(&self, groups: &[&[&str]]) -> Result<(), Denial> {
        let floor = &self.held_floor;
        let cap = if floor.allow_multiple {
            floor.max_audiences
        } else {
            1
        };
        if groups.is_empty() || groups.len() > cap {
            return Err(Denial::InvalidAudience);
        }
        let mut total = 0usize;
        for &group in groups {
            total = total
                .checked_add(group.len())
                .filter(|&n| n <= cap)
                .ok_or(Denial::InvalidAudience)?;
            // Every restriction must independently admit this SP. Exact
            // membership in the validated set also checks every extra URI.
            if group.is_empty() || !group.contains(&self.sp_entity_id) {
                return Err(Denial::InvalidAudience);
            }
            for (i, &audience) in group.iter().enumerate() {
                if !floor.allowed_audiences.contains(&audience)
                    || group.iter().take(i).any(|&old| old == audience)
                {
                    return Err(Denial::InvalidAudience);
                }
            }
        }
        Ok(())
    }

    /// Consume one verified assertion at trusted Unix seconds. A rejected
    /// proof still commits a valid tightening and clock high-water mark.
    pub fn consume(
        &mut self,
        user: &P::User,
        admin: &P::Admin,
        live: &Live<'_>,
        request: &Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        if request.binding != self.binding || live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live.binding, live.state)?;
        authorize(&self.provider, user, admin, self.binding.tenant_id)?;
        let refreshed = self.refresh(live.policy, now);
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        refreshed?;

        let digest = request.assertion_sha256;
        let p = &self.provider;
        if p.ct_eq(digest, ZERO)
            | p.ct_eq(live.assertion_sha256, ZERO)
            | !p.ct_eq(digest, live.assertion_sha256)
        {
            return Err(Denial::InvalidAssertion);
        }
        let start = request.not_before;
        let until = request.not_on_or_after;
        if start < 0
            || until > MAX_NOW
            || !(start..until).contains(&now)
            || until
                .checked_sub(start)
                .is_none_or(|n| n > self.held_floor.max_window_seconds)
        {
            return Err(Denial::InvalidTime);
        }
        self.check_restrictions(request.audience_restrictions)?;
        let mut replay = false;
        for entry in &self.spent {
            replay |= p.ct_eq(entry.digest, digest);
        }
        if replay {
            return Err(Denial::Replay);
        }
        if self.spent.len() >= self.held_floor.max_entries {
            return Err(Denial::Capacity);
        }
        self.spent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.spent.push(Spent { digest, until });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oauth_dpop_proof_guard::DpopProvider;
    use crate::oauth_jar_request_guard::JarProvider;
    use crate::oidc_logout_uri_pin_guard::Authority;
    use setjoin_contracts::ids::ActorId;
    use std::collections::BTreeSet;
    use Denial::*;

    const BINDING: Binding<'static> = Binding {
        tenant_id: 7,
        idp_id: "first",
        generation: Generation(12),
    };
    const SP: &str = "https://sp.example/Entity";
    const ALT: &str = "urn:example:other";
    const THIRD: &str = "urn:example:third";
    const POLICY: Policy<'static> = Policy {
        allow_multiple: true,
        ..Policy::new(&[SP, ALT, THIRD])
    };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        state: State::Active,
        policy: POLICY,
        assertion_sha256: [1; 32],
    };
    const FIRST: Request<'static> = Request {
        binding: BINDING,
        assertion_sha256: LIVE.assertion_sha256,
        not_before: 0,
        not_on_or_after: 100,
        audience_restrictions: &[&[SP]],
    };

    struct Checks;

    impl DpopProvider for Checks {
        fn sha256(&self, raw: &str) -> Hash {
            let hex = setjoin_contracts::command::request_digest_v1(raw);
            setjoin_contracts::ids::Digest::from_hex(&hex).unwrap().0
        }

        fn ct_eq(&self, left: Hash, right: Hash) -> bool {
            left == right
        }

        fn canonical_https(&self, raw: &str) -> bool {
            crate::oauth_dpop_proof_provider!(@uri raw)
        }
    }

    struct User {
        tenant: Option<i64>,
        actor: ActorId,
        generation: Generation,
    }

    fn user() -> User {
        User {
            tenant: Some(7),
            actor: ActorId::new(10).unwrap(),
            generation: Generation(4),
        }
    }

    impl JarProvider for Checks {
        type User = User;

        fn require_direct_user(&self, user: &User, tenant_id: i64) -> bool {
            user.tenant == Some(tenant_id)
        }
    }

    struct Admin {
        actor: ActorId,
        generation: Generation,
        scope: Option<i64>,
        roles: usize,
        unconfined: bool,
        global: bool,
        classes: Option<BTreeSet<String>>,
        permissions: BTreeSet<String>,
    }

    fn admin() -> Admin {
        Admin {
            actor: user().actor,
            generation: user().generation,
            scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(BTreeSet::from(["security".into()])),
            permissions: BTreeSet::from([WRITE.into()]),
        }
    }

    impl AudienceProvider for Checks {
        type Admin = Admin;

        fn authority<'a>(&self, user: &User, admin: &'a Admin) -> Authority<'a> {
            Authority {
                user: (user.actor, user.generation),
                admin: (admin.actor, admin.generation),
                admin_scope: admin.scope,
                roles: admin.roles,
                unconfined: admin.unconfined,
                global_any: admin.global,
                classes: admin.classes.as_ref(),
                permissions: &admin.permissions,
            }
        }
    }

    type Guard = SamlAudienceRestrictPinGuard<'static, Checks>;

    fn guard() -> Guard {
        Guard::new(BINDING, SP, POLICY, Checks).unwrap()
    }

    fn consume(g: &mut Guard, live: Live<'_>, req: Request<'_>, now: i64) -> Result<(), Denial> {
        g.consume(&user(), &admin(), &live, &req, now)
    }

    fn spend(g: &mut Guard, key: u8, start: i64, until: i64, now: i64) -> Result<(), Denial> {
        let assertion_sha256 = [key; 32];
        let req = Request {
            assertion_sha256,
            not_before: start,
            not_on_or_after: until,
            ..FIRST
        };
        consume(
            g,
            Live {
                assertion_sha256,
                ..LIVE
            },
            req,
            now,
        )
    }

    #[test]
    fn invalid_registration_and_foreign_requests_cannot_observe_or_set_latches() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                idp_id: "",
                ..BINDING
            },
            Binding {
                idp_id: &"x".repeat(257),
                ..BINDING
            },
        ] {
            assert!(matches!(
                SamlAudienceRestrictPinGuard::new(binding, SP, POLICY, Checks),
                Err(InvalidBinding)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                generation: Generation(13),
                ..BINDING
            },
            Binding {
                idp_id: "First",
                ..BINDING
            },
        ] {
            let mut g = guard();
            let foreign = Request { binding, ..FIRST };
            let held = Live {
                state: State::LegalHold,
                ..LIVE
            };
            assert_eq!(g.observe(binding, State::LegalHold), Err(InvalidBinding));
            assert_eq!(consume(&mut g, held, foreign, 100), Err(InvalidBinding));
            assert_eq!(
                consume(&mut g, Live { binding, ..held }, FIRST, 100),
                Err(InvalidBinding)
            );
            assert_eq!(consume(&mut g, LIVE, FIRST, 0), Ok(()));
            let quarantine = Live {
                state: State::Quarantined,
                ..LIVE
            };
            assert_eq!(consume(&mut g, quarantine, foreign, 0), Err(InvalidBinding));
            assert_eq!(g.observe(BINDING, State::Revoked), Err(Revoked));
            assert_eq!(consume(&mut g, held, foreign, 0), Err(InvalidBinding));
            assert_eq!(g.observe(binding, State::Active), Err(InvalidBinding));
            assert_eq!(consume(&mut g, LIVE, FIRST, 0), Err(Revoked));
        }
    }

    #[test]
    fn matching_terminal_evidence_latches_without_user_policy_or_clock() {
        let mut g = guard();
        for (state, denial) in [
            (State::Disabled, Disabled),
            (State::Revoked, Revoked),
            (State::Compromised, Compromised),
            (State::Locked, Locked),
            (State::Immutable, Immutable),
            (State::LegalHold, LegalHold),
        ] {
            let bad = Live {
                state,
                policy: Policy::new(&[]),
                ..LIVE
            };
            let foreign = User {
                tenant: None,
                ..user()
            };
            assert_eq!(
                g.consume(&foreign, &admin(), &bad, &FIRST, i64::MAX),
                Err(denial)
            );
            assert_eq!(g.observe(BINDING, State::Active), Err(denial));
            if state >= State::Revoked {
                assert_eq!(g.observe(BINDING, State::Revoked), Err(denial));
            }
        }
    }

    #[test]
    fn authorization_precedes_quarantine_policy_time_proof_and_cache() {
        let mut g = guard();
        let bad = Live {
            state: State::Quarantined,
            policy: Policy::new(&[]),
            ..LIVE
        };
        let req = Request {
            audience_restrictions: &[],
            ..FIRST
        };
        for tenant in [None, Some(8)] {
            let foreign = User { tenant, ..user() };
            assert_eq!(
                g.consume(&foreign, &admin(), &bad, &req, -1),
                Err(Unauthorized)
            );
        }
        let zero = Generation(0);
        assert_eq!(
            g.consume(
                &User {
                    generation: zero,
                    ..user()
                },
                &Admin {
                    generation: zero,
                    ..admin()
                },
                &bad,
                &req,
                -1
            ),
            Err(Unauthorized)
        );
        for invalid in [
            Admin {
                actor: ActorId::new(11).unwrap(),
                ..admin()
            },
            Admin {
                generation: BINDING.generation,
                ..admin()
            },
            Admin {
                scope: None,
                ..admin()
            },
            Admin {
                scope: Some(8),
                ..admin()
            },
            Admin {
                roles: 0,
                ..admin()
            },
            Admin {
                roles: 2,
                ..admin()
            },
            Admin {
                global: true,
                ..admin()
            },
            Admin {
                unconfined: false,
                ..admin()
            },
            Admin {
                classes: None,
                ..admin()
            },
            Admin {
                classes: Some(BTreeSet::from(["audit".into()])),
                ..admin()
            },
            Admin {
                classes: Some(BTreeSet::from(["security".into(), "audit".into()])),
                ..admin()
            },
            Admin {
                permissions: BTreeSet::new(),
                ..admin()
            },
        ] {
            assert_eq!(
                g.consume(&user(), &invalid, &bad, &req, -1),
                Err(Unauthorized)
            );
        }
        assert_eq!(consume(&mut g, bad, req, -1), Err(Quarantined));
        assert_eq!(g.observe(BINDING, State::Quarantined), Ok(()));
        assert_eq!(consume(&mut g, LIVE, FIRST, 0), Ok(()));
        for permission in [
            "users.impersonate",
            "audit.read",
            "identity.write.more",
            "unknown",
        ] {
            let mut invalid = admin();
            invalid.permissions.insert(permission.into());
            let tight = Live {
                policy: Policy::new(&[SP]),
                ..LIVE
            };
            assert_eq!(
                g.consume(&user(), &invalid, &LIVE, &FIRST, 0),
                Err(Unauthorized)
            );
            assert_eq!(
                g.consume(&user(), &invalid, &tight, &req, 101),
                Err(Unauthorized)
            );
            assert_eq!(
                g.consume(
                    &user(),
                    &invalid,
                    &Live {
                        state: State::Active,
                        ..bad
                    },
                    &req,
                    -1
                ),
                Err(Unauthorized)
            );
        }
        assert_eq!(consume(&mut g, LIVE, FIRST, 0), Err(Replay));
        assert!(g.held_floor.allow_multiple);
    }

    #[test]
    fn complete_security_subset_allowed_with_independent_session_generation() {
        let (_, source) = include_str!("../../../domains/admin-identity/src/roles.rs")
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
        let mut all = Admin {
            permissions: security.into_iter().map(String::from).collect(),
            ..admin()
        };
        assert_ne!(user().generation, BINDING.generation);
        assert_eq!(guard().consume(&user(), &all, &LIVE, &FIRST, 0), Ok(()));
        all.permissions.insert("extra".into());
        assert_eq!(
            guard().consume(&user(), &all, &LIVE, &FIRST, 0),
            Err(Unauthorized)
        );
    }

    #[test]
    fn every_group_needs_the_exact_sp_and_only_validated_alternatives() {
        let mut g = guard();
        let invalid: &[&[&[&str]]] = &[
            &[],
            &[&[]],
            &[&[SP], &[]],
            &[&[ALT]],
            &[&[SP], &[ALT]],
            &[&[SP, SP]],
            &[&[SP, ALT, ALT]],
            &[&[SP, "urn:other:sp"]],
            &[&["https://sp.example/entity"]],
            &[&["https://sp.example/Entity/"]],
            &[&["https://sp.example/Entity?x"]],
            &[&[SP, ""]],
        ];
        for &audience_restrictions in invalid {
            let req = Request {
                audience_restrictions,
                ..FIRST
            };
            assert_eq!(consume(&mut g, LIVE, req, 0), Err(InvalidAudience));
        }
        let multi = Request {
            audience_restrictions: &[&[ALT, SP], &[SP, THIRD]],
            ..FIRST
        };
        assert_eq!(consume(&mut g, LIVE, multi, 0), Ok(()));
        assert_eq!(consume(&mut g, LIVE, FIRST, 0), Err(Replay));

        let mut urn = Guard::new(BINDING, ALT, POLICY, Checks).unwrap();
        let wrong = Request {
            audience_restrictions: &[&["urn:example:Other"]],
            ..FIRST
        };
        assert_eq!(consume(&mut urn, LIVE, wrong, 0), Err(InvalidAudience));
        assert_eq!(consume(&mut urn, LIVE, FIRST, 0), Err(InvalidAudience));
        assert_eq!(
            consume(
                &mut urn,
                LIVE,
                Request {
                    audience_restrictions: &[&[ALT]],
                    ..FIRST
                },
                0
            ),
            Ok(())
        );
    }

    #[test]
    fn caps_apply_to_all_elements_before_scanning_and_single_mode_counts_duplicates() {
        let mut g = guard();
        let too_many = &[&[SP][..]; MAX_AUDIENCES + 1];
        let at_limit = &[&[SP][..]; MAX_AUDIENCES];
        let oversized = &[SP; MAX_AUDIENCES + 1];
        for groups in [&too_many[..], &[&oversized[..]][..]] {
            let req = Request {
                audience_restrictions: groups,
                ..FIRST
            };
            assert_eq!(consume(&mut g, LIVE, req, 0), Err(InvalidAudience));
        }
        assert_eq!(
            consume(
                &mut g,
                LIVE,
                Request {
                    audience_restrictions: at_limit,
                    ..FIRST
                },
                0
            ),
            Ok(())
        );
        let mut g = guard();
        let single = Live {
            policy: Policy::new(&[SP, ALT]),
            ..LIVE
        };
        for groups in [
            &[&[SP, SP][..]][..],
            &[&[SP][..], &[SP][..]][..],
            &[&[SP, ALT][..]][..],
        ] {
            let req = Request {
                audience_restrictions: groups,
                ..FIRST
            };
            assert_eq!(consume(&mut g, single, req, 0), Err(InvalidAudience));
        }
        let pair = Request {
            audience_restrictions: &[&[SP, ALT]],
            ..FIRST
        };
        assert_eq!(consume(&mut g, LIVE, pair, 0), Err(InvalidAudience));
        assert_eq!(consume(&mut g, LIVE, FIRST, 0), Ok(()));
    }

    #[test]
    fn empty_https_path_and_root_slash_are_distinct_pins() {
        const ORIGIN: &str = "https://sp.example";
        const ROOT: &str = "https://sp.example/";
        let policy = Policy::new(&[ORIGIN, ROOT]);
        let live = Live { policy, ..LIVE };
        let mut g = Guard::new(BINDING, ORIGIN, policy, Checks).unwrap();
        let wrong = Request {
            audience_restrictions: &[&[ROOT]],
            ..FIRST
        };
        let exact = Request {
            audience_restrictions: &[&[ORIGIN]],
            ..FIRST
        };
        assert_eq!(consume(&mut g, live, wrong, 0), Err(InvalidAudience));
        assert_eq!(consume(&mut g, live, exact, 0), Ok(()));
    }

    #[test]
    fn strict_entity_uri_profile_and_no_invisible_characters() {
        for value in [
            "urn:example:sp",
            "urn:oasis:names:tc:SAML:2.0:assertion",
            "https://sp.example/",
            "https://8.8.8.8/entity",
            "https://[2606:4700:4700::1111]/entity",
        ] {
            assert!(valid_entity(&Checks, value));
        }
        for invalid in [
            "",
            "sp",
            "http://sp.example/",
            "https:///sp",
            "https://user@sp.example/",
            "https://sp.example/#frag",
            "https://sp.example/?query",
            "https://sp.example?query",
            "https://sp.example/%0c",
            "https://sp.example/a/../sp",
            "https://sp.example//sp",
            "https://SP.example/sp",
            "https://sp.local/sp",
            "https://localhost/sp",
            "https://sp.example./sp",
            "https://bad-.example/sp",
            "https://sp.example:0/sp",
            "https://127.1/sp",
            "https://2130706433/sp",
            "https://0x7f000001/sp",
            "https://127.0.0.1/sp",
            "https://[::1]/sp",
            "https://[::ffff:808:808]/sp",
            "https://[2001:db8::1]/sp",
            "urn:",
            "urn:example",
            "urn:example:",
            "urn:a:b",
            "urn:-bad:sp",
            "urn:bad-:sp",
            "urn:urn:sp",
            "urn:example:/sp",
            "urn:example:sp#x",
            "urn:example:sp?x",
            "urn:example:sp\\",
            "urn:example:%0C",
            &"a".repeat(MAX_ENTITY_BYTES + 1),
        ] {
            assert!(!valid_entity(&Checks, invalid));
        }
        for ch in [
            '\0',
            '\x0c',
            '\t',
            '\n',
            ' ',
            '\x7f',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{34f}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{3000}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let bad = format!("{SP}{ch}");
            let urn = format!("{ALT}{ch}");
            assert!(!valid_entity(&Checks, &urn));
            let binding = Binding {
                idp_id: &urn,
                ..BINDING
            };
            assert!(matches!(
                SamlAudienceRestrictPinGuard::new(binding, SP, POLICY, Checks),
                Err(InvalidBinding)
            ));
            assert!(matches!(
                SamlAudienceRestrictPinGuard::new(BINDING, &bad, POLICY, Checks),
                Err(InvalidBinding)
            ));
            let pins = [SP, bad.as_str()];
            let live = Live {
                policy: Policy::new(&pins),
                ..LIVE
            };
            assert_eq!(consume(&mut guard(), live, FIRST, 0), Err(InvalidPolicy));
            let req = Request {
                audience_restrictions: &[&[SP, &bad]],
                ..FIRST
            };
            assert_eq!(consume(&mut guard(), LIVE, req, 0), Err(InvalidAudience));
        }
    }

    #[test]
    fn quarantine_preserves_audience_withdrawal() {
        let mut g = guard();
        let mut paused = LIVE;
        paused.state = State::Quarantined;
        paused.policy.allowed_audiences = &[SP, ALT];
        let removed = Request {
            audience_restrictions: &[&[SP, THIRD]],
            ..FIRST
        };
        assert_eq!(consume(&mut g, paused, FIRST, 1), Err(Quarantined));
        assert_eq!(consume(&mut g, LIVE, removed, 2), Err(InvalidAudience));
        assert_eq!(consume(&mut g, LIVE, FIRST, 2), Ok(()));
    }

    #[test]
    fn malformed_proof_still_tightens_every_limit_against_stale_policy() {
        let mut g = guard();
        let tight = Live {
            policy: Policy {
                allowed_audiences: &[SP, ALT],
                max_audiences: 2,
                max_window_seconds: 10,
                max_entries: 1,
                allow_multiple: true,
            },
            ..LIVE
        };
        let short = Request {
            not_on_or_after: 10,
            ..FIRST
        };
        let missing = Request {
            audience_restrictions: &[],
            ..short
        };
        assert_eq!(consume(&mut g, tight, missing, 1), Err(InvalidAudience));
        assert_eq!(consume(&mut g, LIVE, FIRST, 1), Err(InvalidTime));
        let too_many = Request {
            audience_restrictions: &[&[SP], &[SP, ALT]],
            ..short
        };
        assert_eq!(consume(&mut g, LIVE, too_many, 1), Err(InvalidAudience));
        let removed = Request {
            audience_restrictions: &[&[SP, THIRD]],
            ..short
        };
        assert_eq!(consume(&mut g, LIVE, removed, 1), Err(InvalidAudience));
        let pair = Request {
            audience_restrictions: &[&[SP, ALT]],
            ..short
        };
        assert_eq!(consume(&mut g, LIVE, pair, 1), Ok(()));
        assert_eq!(spend(&mut g, 2, 0, 10, 1), Err(Capacity));
        assert_eq!(spend(&mut g, 2, 10, 20, 10), Ok(()));
    }

    #[test]
    fn disjoint_or_invalid_policy_and_invalid_clock_leave_all_state_intact() {
        let mut g = guard();
        assert_eq!(consume(&mut g, LIVE, FIRST, 1), Ok(()));
        let tight = Policy {
            max_entries: 1,
            max_window_seconds: 1,
            max_audiences: 1,
            ..Policy::new(&[SP])
        };
        let disjoint = Policy {
            allowed_audiences: &["urn:other:only"],
            ..tight
        };
        assert_eq!(disjoint.validate(&Checks), Ok(()));
        for policy in [
            disjoint,
            Policy::new(&[ALT]),
            Policy::new(&[]),
            Policy::new(&[SP, SP]),
            Policy::new(&[SP, "invalid"]),
            Policy::new(&[SP; MAX_AUDIENCES + 1]),
            Policy {
                max_entries: 0,
                ..tight
            },
            Policy {
                max_entries: MAX_ENTRIES + 1,
                ..tight
            },
            Policy {
                max_audiences: 0,
                ..tight
            },
            Policy {
                max_audiences: MAX_AUDIENCES + 1,
                ..tight
            },
            Policy {
                max_window_seconds: 0,
                ..tight
            },
            Policy {
                max_window_seconds: MAX_WINDOW_SECONDS + 1,
                ..tight
            },
        ] {
            assert_eq!(
                consume(&mut g, Live { policy, ..LIVE }, FIRST, 101),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 0, i64::MAX] {
            assert_eq!(
                consume(
                    &mut g,
                    Live {
                        policy: tight,
                        ..LIVE
                    },
                    FIRST,
                    now
                ),
                Err(InvalidTime)
            );
        }
        assert_eq!(consume(&mut g, LIVE, FIRST, 1), Err(Replay));
        let req = Request {
            assertion_sha256: [2; 32],
            audience_restrictions: &[&[SP, THIRD]],
            ..FIRST
        };
        let live = Live {
            assertion_sha256: req.assertion_sha256,
            ..LIVE
        };
        assert_eq!(consume(&mut g, live, req, 1), Ok(()));
        assert!(matches!(
            Guard::new(BINDING, SP, disjoint, Checks),
            Err(InvalidPolicy)
        ));
    }

    #[test]
    fn digest_pins_and_signed_time_are_mandatory_before_consumption() {
        let mut g = guard();
        let mut changed = LIVE.assertion_sha256;
        changed[31] ^= 1;
        for (expected, supplied) in [
            (ZERO, ZERO),
            (ZERO, changed),
            (changed, ZERO),
            (changed, FIRST.assertion_sha256),
        ] {
            let live = Live {
                assertion_sha256: expected,
                ..LIVE
            };
            let req = Request {
                assertion_sha256: supplied,
                ..FIRST
            };
            assert_eq!(consume(&mut g, live, req, 0), Err(InvalidAssertion));
        }
        for (start, end) in [
            (-1, 10),
            (0, 0),
            (2, 1),
            (2, 3),
            (0, i64::MAX),
            (0, MAX_WINDOW_SECONDS + 1),
        ] {
            assert_eq!(spend(&mut g, 1, start, end, 0), Err(InvalidTime));
        }
        assert_eq!(consume(&mut g, LIVE, FIRST, 0), Ok(()));
        assert_eq!(consume(&mut g, LIVE, FIRST, 99), Err(Replay));
        assert_eq!(consume(&mut g, LIVE, FIRST, 100), Err(InvalidTime));
        assert!(g.spent.is_empty());
        assert_eq!(consume(&mut g, LIVE, FIRST, 99), Err(InvalidTime));
    }

    #[test]
    fn shrinking_capacity_preserves_live_keys_and_reclaims_only_expired_entries() {
        let mut g = guard();
        assert_eq!(spend(&mut g, 1, 0, 20, 0), Ok(()));
        assert_eq!(spend(&mut g, 2, 0, 10, 0), Ok(()));
        let live = Live {
            policy: Policy {
                max_entries: 1,
                ..POLICY
            },
            ..LIVE
        };
        let proof = Request {
            not_on_or_after: 20,
            ..FIRST
        };
        assert_eq!(consume(&mut g, live, proof, 1), Err(Replay));
        assert_eq!(spend(&mut g, 2, 0, 10, 1), Err(Replay));
        assert_eq!(spend(&mut g, 3, 0, 30, 1), Err(Capacity));
        assert_eq!(spend(&mut g, 3, 0, 30, 10), Err(Capacity));
        assert_eq!(spend(&mut g, 1, 0, 20, 10), Err(Replay));
        assert_eq!(spend(&mut g, 3, 0, 30, 20), Ok(()));
        assert_eq!(spend(&mut g, 3, 0, 30, 20), Err(Replay));
    }
}
