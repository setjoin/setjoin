//! RP-Initiated Logout 1.0 redirect admission for one registered client generation.
//! Serialize observations and consumption with the session change. Across workers
//! and restarts, the host must durably preserve terminal, policy, clock and spent
//! evidence. Reject duplicate parameters and bind the browser session upstream.
//!
//! Only redirect to the checked registration after logout. Encode state as one
//! query value, never as a destination. Register only endpoints known to be public
//! and free of onward redirects. This local check cannot attest DNS or RP behavior.
//! Never log projections or expose internal denial distinctions to the browser.
#![forbid(unsafe_code)]

use super::oauth_jar_request_guard::JarProvider;
use super::oidc_backchannel_logout_guard::Hash;
pub use super::oidc_nonce_binding_guard::Binding;
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv6Addr};

pub const MAX_URIS: usize = 32;
pub const MAX_URI_BYTES: usize = 2048;
pub const MAX_STATE_BYTES: usize = 512;
pub const MAX_HINT_AGE_SECONDS: i64 = 86_400;
pub const MAX_SPENT: usize = 256;
const MAX_NOW: i64 = 253_402_300_799;
const ZERO: Hash = [0; 32];
const WRITE: &str = "identity.write";

// Security column of admin-identity's PERM_CLASSES, including shared reads.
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
    InvalidRedirect,
    InvalidHint,
    InvalidState,
    Replay,
    Capacity,
}

/// Declaration order is the priority of authoritative evidence.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub enum State {
    Active,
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
    /// Exclusive age in Unix seconds. Widening requires a new generation.
    pub max_hint_age_seconds: i64,
    pub max_state_bytes: usize,
}

/// Committed registration and independent pin for this direct user's session.
/// Never obtain the allowlist or digest from the logout request.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding<'a>,
    pub state: State,
    pub policy: Policy,
    pub registered_uris: &'a [&'a str],
    pub session_id_token_sha256: Hash,
}

/// Output of pinned issuer, signature, audience and subject verification of
/// the exact compact ID token. Take the tenant and generation from the original
/// login and the client from the verified audience. No raw JWT crosses this API.
#[derive(Clone, Copy)]
pub struct VerifiedHint<'a> {
    pub binding: Binding<'a>,
    pub owner: ActorId,
    pub user_generation: Generation,
    pub sha256: Hash,
    pub issued_at: i64,
    pub expires_at: i64,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding<'a>,
    pub post_logout_redirect_uri: &'a str,
    /// None for missing, invalid or ambiguous evidence.
    pub id_token_hint: Option<VerifiedHint<'a>>,
    pub state: Option<&'a str>,
}

/// Trusted projection of sealed principals for the host adapter only.
pub struct Authority<'a> {
    pub user: (ActorId, Generation),
    pub admin: (ActorId, Generation),
    pub admin_scope: Option<i64>,
    pub roles: usize,
    pub unconfined: bool,
    pub classes: Option<&'a BTreeSet<String>>,
    pub permissions: &'a BTreeSet<String>,
    pub global_any: bool,
}

pub trait LogoutUriProvider: JarProvider {
    type Admin;

    fn authority<'a>(&self, user: &Self::User, admin: &'a Self::Admin) -> Authority<'a>;
}

/// Expand in the host with setjoin-authz, url 2 and sha2 0.10 (digest/mac).
/// The JAR adapter supplies the sealed user.domain_id() == Some(tenant_id)
/// check, SHA-256 CtOutput equality and canonical URL parsing.
#[macro_export]
macro_rules! oidc_logout_uri_pin_provider {
    ($name:ident) => {
        $crate::oauth_jar_request_provider!($name);

        impl $crate::oidc_logout_uri_pin_guard::LogoutUriProvider for $name {
            type Admin = ::setjoin_authz::principals::AdminPrincipal;

            fn authority<'a>(
                &self,
                user: &Self::User,
                admin: &'a Self::Admin,
            ) -> $crate::oidc_logout_uri_pin_guard::Authority<'a> {
                $crate::oidc_logout_uri_pin_guard::Authority {
                    user: (user.user(), user.generation()),
                    admin: (admin.actor(), admin.generation()),
                    admin_scope: admin.enforced_domain_scope(),
                    roles: admin.role_group_ids().len(),
                    unconfined: admin.is_unconfined(),
                    classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                    permissions: admin.permissions(),
                    global_any: admin.global_any(&["identity.write"]),
                }
            }
        }
    };
}

fn authorize<P: LogoutUriProvider>(
    provider: &P,
    user: &P::User,
    admin: &P::Admin,
    tenant: i64,
) -> Result<(ActorId, Generation), Denial> {
    if !provider.require_direct_user(user, tenant) {
        return Err(Denial::Unauthorized);
    }
    let auth = provider.authority(user, admin);
    // One tenant-local, unrestricted assignment prevents a second role from
    // lending its reach to a scoped permission. Global writes are ineligible.
    if auth.user != auth.admin
        || auth.user.1 == Generation(0)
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
    Ok(auth.user)
}

fn visible(value: &str, limit: usize) -> bool {
    (1..=limit).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

// Match discovery's native public unicast policy, including cloud platform
// endpoints. Refuse IPv4-mapped literals even for otherwise public addresses.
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

fn public_host(host: &str) -> bool {
    if let Some(literal) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return literal
            .parse::<Ipv6Addr>()
            .is_ok_and(|ip| public_address(ip.into()));
    }
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return public_address(ip.into());
    }
    host.contains('.')
        && !host.contains(':')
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

fn valid_uri(provider: &impl LogoutUriProvider, raw: &str) -> bool {
    if !visible(raw, MAX_URI_BYTES) {
        return false;
    }
    let Some((host, path)) = raw.strip_prefix("https://").and_then(|s| s.split_once('/')) else {
        return false;
    };
    // Only unescaped, unreserved segments. No query, nested authority or
    // normalization. The DPoP adapter checks url::Host::parse and exact URL
    // serialization after the literal address check, rejecting legacy IPs.
    public_host(host)
        && !path.starts_with('/')
        && !path.contains("//")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b))
        && provider.canonical_https(raw)
}

struct Spent {
    digest: Hash,
    until: i64,
}

pub struct OidcLogoutUriPinGuard<'a, P> {
    binding: Binding<'a>,
    provider: P,
    terminal: State,
    held_floor: Policy,
    last_now: i64,
    spent: Vec<Spent>,
}

impl<'a, P: LogoutUriProvider> OidcLogoutUriPinGuard<'a, P> {
    /// Provision from trusted registration data only, never a wire selector.
    pub fn new(binding: Binding<'a>, provider: P) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.generation == Generation(0)
            || !visible(binding.client_id, 256)
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            provider,
            terminal: State::Active,
            held_floor: Policy {
                max_hint_age_seconds: MAX_HINT_AGE_SECONDS,
                max_state_bytes: MAX_STATE_BYTES,
            },
            last_now: 0,
            spent: Vec::new(),
        })
    }

    /// Clockless, authenticated lifecycle events only. A denial commits the
    /// highest matching terminal reason. Quarantine is checked at use time.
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

    fn validate_live(&mut self, live: &Live<'_>, now: i64) -> Result<(), Denial> {
        let policy = live.policy;
        if !(1..=self.held_floor.max_hint_age_seconds).contains(&policy.max_hint_age_seconds)
            || !(1..=self.held_floor.max_state_bytes).contains(&policy.max_state_bytes)
            || !(1..=MAX_URIS).contains(&live.registered_uris.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        if !(self.last_now..=MAX_NOW).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        for (i, &uri) in live.registered_uris.iter().enumerate() {
            if !valid_uri(&self.provider, uri)
                || live
                    .registered_uris
                    .iter()
                    .take(i)
                    .any(|&prior| prior == uri)
            {
                return Err(Denial::InvalidPolicy);
            }
        }
        // Commit a complete authority snapshot together, independent of the
        // browser's proof. A rollback can never resurrect a reclaimed hint.
        self.held_floor = policy;
        self.last_now = now;
        self.spent.retain(|entry| entry.until > now);
        Ok(())
    }

    /// Consume the hint once across all registered redirects and state values.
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
        let owner = authorize(&self.provider, user, admin, self.binding.tenant_id)?;
        let refreshed = self.validate_live(live, now);
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        refreshed?;
        // Exact equality with a fully validated entry also bounds the input.
        if !live
            .registered_uris
            .contains(&request.post_logout_redirect_uri)
        {
            return Err(Denial::InvalidRedirect);
        }
        if request
            .state
            .is_some_and(|s| !visible(s, live.policy.max_state_bytes))
        {
            return Err(Denial::InvalidState);
        }
        let hint = request.id_token_hint.ok_or(Denial::InvalidHint)?;
        if hint.binding != self.binding || (hint.owner, hint.user_generation) != owner {
            return Err(Denial::InvalidHint);
        }
        let pin = live.session_id_token_sha256;
        if self.provider.ct_eq(pin, ZERO)
            | self.provider.ct_eq(hint.sha256, ZERO)
            | !self.provider.ct_eq(hint.sha256, pin)
        {
            return Err(Denial::InvalidHint);
        }
        let until = hint
            .issued_at
            .checked_add(live.policy.max_hint_age_seconds)
            .ok_or(Denial::InvalidTime)?
            .min(hint.expires_at);
        if hint.issued_at < 0
            || hint.expires_at > MAX_NOW
            || !(hint.issued_at..until).contains(&now)
        {
            return Err(Denial::InvalidTime);
        }
        let mut replay = false;
        for entry in &self.spent {
            replay |= self.provider.ct_eq(entry.digest, hint.sha256);
        }
        if replay {
            return Err(Denial::Replay);
        }
        if self.spent.len() >= MAX_SPENT {
            return Err(Denial::Capacity);
        }
        self.spent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.spent.push(Spent {
            digest: hint.sha256,
            until,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oauth_dpop_proof_guard::DpopProvider;

    const BINDING: Binding<'static> = Binding {
        tenant_id: 7,
        client_id: "rp",
        generation: Generation(9),
    };
    const OTHER: Binding<'static> = Binding {
        client_id: "rp2",
        ..BINDING
    };
    const URI: &str = "https://rp.example/Logged-out";
    const SECOND: &str = "https://alt.example/";
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        state: State::Active,
        policy: Policy {
            max_hint_age_seconds: 60,
            max_state_bytes: MAX_STATE_BYTES,
        },
        registered_uris: &[URI, SECOND],
        session_id_token_sha256: [1; 32],
    };

    struct Checks;

    impl DpopProvider for Checks {
        fn sha256(&self, _: &str) -> Hash {
            unreachable!("only verified digest projections are accepted")
        }

        fn ct_eq(&self, left: Hash, right: Hash) -> bool {
            left == right
        }

        fn canonical_https(&self, raw: &str) -> bool {
            crate::oauth_dpop_proof_provider!(@uri raw)
        }
    }

    impl JarProvider for Checks {
        type User = Option<i64>;

        fn require_direct_user(&self, user: &Self::User, tenant_id: i64) -> bool {
            *user == Some(tenant_id)
        }
    }

    struct Admin {
        actor: ActorId,
        generation: Generation,
        scope: Option<i64>,
        roles: usize,
        unconfined: bool,
        classes: Option<BTreeSet<String>>,
        permissions: BTreeSet<String>,
        global: bool,
    }

    fn owner() -> ActorId {
        ActorId::new(23).unwrap()
    }

    fn admin() -> Admin {
        Admin {
            actor: owner(),
            generation: Generation(2),
            scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(BTreeSet::from(["security".into()])),
            permissions: BTreeSet::from([WRITE.into(), "users.read".into()]),
            global: false,
        }
    }

    impl LogoutUriProvider for Checks {
        type Admin = Admin;

        fn authority<'a>(&self, _: &Self::User, admin: &'a Admin) -> Authority<'a> {
            Authority {
                user: (owner(), Generation(2)),
                admin: (admin.actor, admin.generation),
                admin_scope: admin.scope,
                roles: admin.roles,
                unconfined: admin.unconfined,
                classes: admin.classes.as_ref(),
                permissions: &admin.permissions,
                global_any: admin.global,
            }
        }
    }

    fn hint() -> VerifiedHint<'static> {
        VerifiedHint {
            binding: BINDING,
            owner: owner(),
            user_generation: Generation(2),
            sha256: LIVE.session_id_token_sha256,
            issued_at: 100,
            expires_at: 200,
        }
    }

    fn request() -> Request<'static> {
        Request {
            binding: BINDING,
            post_logout_redirect_uri: URI,
            id_token_hint: Some(hint()),
            state: Some("opaque"),
        }
    }

    type Guard = OidcLogoutUriPinGuard<'static, Checks>;

    fn guard() -> Guard {
        Guard::new(BINDING, Checks).unwrap()
    }

    fn consume(g: &mut Guard, live: Live<'_>, req: Request<'_>, now: i64) -> Result<(), Denial> {
        g.consume(&Some(7), &admin(), &live, &req, now)
    }

    #[test]
    fn registration_and_all_three_binding_fields_precede_latches() {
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
                client_id: "",
                ..BINDING
            },
            Binding {
                client_id: "rp\u{c}",
                ..BINDING
            },
            Binding {
                client_id: &"a".repeat(257),
                ..BINDING
            },
        ] {
            assert!(matches!(
                OidcLogoutUriPinGuard::new(binding, Checks),
                Err(Denial::InvalidBinding)
            ));
        }
        let mut g = guard();
        for foreign in [
            OTHER,
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                generation: Generation(10),
                ..BINDING
            },
        ] {
            let bad_request = Request {
                binding: foreign,
                ..request()
            };
            let bad_live = Live {
                binding: foreign,
                state: State::LegalHold,
                ..LIVE
            };
            assert_eq!(
                g.observe(foreign, State::LegalHold),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(
                consume(&mut g, bad_live, request(), -1),
                Err(Denial::InvalidBinding)
            );
            for state in [State::Quarantined, State::LegalHold] {
                assert_eq!(
                    consume(&mut g, Live { state, ..LIVE }, bad_request, -1),
                    Err(Denial::InvalidBinding)
                );
            }
            assert_eq!(g.observe(BINDING, State::Active), Ok(()));
        }
        assert_eq!(g.observe(BINDING, State::Disabled), Err(Denial::Disabled));
        assert_eq!(
            consume(
                &mut g,
                LIVE,
                Request {
                    binding: OTHER,
                    ..request()
                },
                100
            ),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(
            g.observe(OTHER, State::LegalHold),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(g.observe(BINDING, State::Active), Err(Denial::Disabled));
    }

    #[test]
    fn clockless_terminal_evidence_escalates_even_on_denied_requests() {
        let mut g = guard();
        for (state, denial) in [
            (State::Disabled, Denial::Disabled),
            (State::Revoked, Denial::Revoked),
            (State::Compromised, Denial::Compromised),
            (State::Locked, Denial::Locked),
            (State::Immutable, Denial::Immutable),
            (State::LegalHold, Denial::LegalHold),
        ] {
            let live = Live {
                state,
                registered_uris: &[],
                ..LIVE
            };
            assert_eq!(
                g.consume(&None, &admin(), &live, &request(), i64::MAX),
                Err(denial)
            );
            assert_eq!(g.observe(BINDING, State::Active), Err(denial));
            assert_eq!(g.observe(BINDING, State::Disabled), Err(denial));
            assert_eq!(consume(&mut g, LIVE, request(), 100), Err(denial));
        }
        let mut g = guard();
        assert_eq!(
            g.observe(BINDING, State::Compromised),
            Err(Denial::Compromised)
        );
        assert_eq!(g.observe(BINDING, State::Revoked), Err(Denial::Compromised));
    }

    #[test]
    fn authorization_masks_quarantine_policy_clock_inventory_and_replay() {
        let mut g = guard();
        let mut live = Live {
            state: State::Quarantined,
            registered_uris: &[],
            ..LIVE
        };
        live.policy.max_hint_age_seconds = -1;
        for user in [None, Some(8)] {
            assert_eq!(
                g.consume(&user, &admin(), &live, &request(), -1),
                Err(Denial::Unauthorized)
            );
        }
        assert_eq!(
            consume(&mut g, live, request(), -1),
            Err(Denial::Quarantined)
        );
        live.state = State::Active;
        assert_eq!(
            g.consume(&None, &admin(), &live, &request(), -1),
            Err(Denial::Unauthorized)
        );
        assert_eq!(consume(&mut g, LIVE, request(), 100), Ok(()));
        for invalid in [
            Admin {
                actor: ActorId::new(24).unwrap(),
                ..admin()
            },
            Admin {
                generation: Generation(3),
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
                unconfined: false,
                ..admin()
            },
            Admin {
                global: true,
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
                classes: Some(BTreeSet::from(["security".into(), "system".into()])),
                ..admin()
            },
            Admin {
                permissions: BTreeSet::from(["users.read".into()]),
                ..admin()
            },
        ] {
            assert_eq!(
                g.consume(&Some(7), &invalid, &LIVE, &request(), 100),
                Err(Denial::Unauthorized)
            );
        }
        for permission in [
            "users.impersonate",
            "audit.read",
            "identity.write.extra",
            "unknown",
        ] {
            let mut invalid = admin();
            invalid.permissions.insert(permission.into());
            assert_eq!(
                g.consume(&Some(7), &invalid, &LIVE, &request(), 100),
                Err(Denial::Unauthorized)
            );
        }
        assert_eq!(consume(&mut g, LIVE, request(), 100), Err(Denial::Replay));
    }

    #[test]
    fn security_subset_includes_the_entire_canonical_column() {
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
        let all = Admin {
            permissions: security.into_iter().map(String::from).collect(),
            ..admin()
        };
        assert_eq!(
            guard().consume(&Some(7), &all, &LIVE, &request(), 100),
            Ok(())
        );
    }

    #[test]
    fn exact_match_requires_a_valid_complete_inventory() {
        for uri in [
            SECOND,
            "https://rp.example:443/Logged-out",
            "https://RP.example/Logged-out",
            "https://rp.example/logged-out",
            "https://rp.example/Logged-out/",
            "https://rp.example/Logged-out?next=https://other.example/",
            "https://rp.example.other.example/Logged-out",
            &"x".repeat(MAX_URI_BYTES + 1),
        ] {
            let live = Live {
                registered_uris: &[URI],
                ..LIVE
            };
            let req = Request {
                post_logout_redirect_uri: uri,
                ..request()
            };
            assert_eq!(
                consume(&mut guard(), live, req, 100),
                Err(Denial::InvalidRedirect)
            );
        }
        for inventory in [&[][..], &[URI, URI], &[URI; MAX_URIS + 1]] {
            let live = Live {
                registered_uris: inventory,
                ..LIVE
            };
            assert_eq!(
                consume(&mut guard(), live, request(), 100),
                Err(Denial::InvalidPolicy)
            );
        }
        for uri in [
            "http://rp.example/",
            "https://rp.example",
            "https://rp.example./",
            "https://rp.example:8443/",
            "https://rp.example:/",
            "https://user@rp.example/",
            "https://@rp.example/",
            "https://rp.example@other.example/",
            "https://rp.example/#",
            "https://rp.example/logout?redirect=https://other.example/",
            "https://rp.example//other.example",
            "https://rp.example/../out",
            "https://rp.example/./out",
            "https://rp.example/%2f%2fother.example",
            "https://rp.example/%252f",
            "https://rp.example/\\other.example",
            "https://rp.example/\n",
            "https://rp.example/\u{202e}",
            "https://*.example/",
            "https://localhost/",
            "https://rp.localhost/",
            "https://metadata.google.internal/",
            "https://127.1/",
            "https://0x7f000001/",
            "https://2130706433/",
            "https://127.0.0.1/",
            "https://169.254.169.254/",
            "https://168.63.129.16/",
            "https://100.100.100.200/",
            "https://192.0.2.1/",
            "https://[::1]/",
            "https://[::ffff:7f00:1]/",
            "https://[::ffff:a9fe:a9fe]/",
            "https://[fd00:ec2::254]/",
            "https://[2001:db8::1]/",
            "https://[64:ff9b::7f00:1]/",
            "https://[2002:7f00:1::]/",
            &format!("https://rp.example/{}", "x".repeat(MAX_URI_BYTES)),
        ] {
            let live = Live {
                registered_uris: &[URI, uri],
                ..LIVE
            };
            assert_eq!(
                consume(&mut guard(), live, request(), 100),
                Err(Denial::InvalidPolicy)
            );
        }
        for uri in [
            SECOND,
            "https://9.9.9.9/end",
            "https://[2606:4700:4700::1111]/end",
        ] {
            let live = Live {
                registered_uris: &[URI, uri],
                ..LIVE
            };
            let req = Request {
                post_logout_redirect_uri: uri,
                ..request()
            };
            assert_eq!(consume(&mut guard(), live, req, 100), Ok(()));
        }
    }

    #[test]
    fn hint_requires_independent_nonzero_digest_and_exact_verified_scope() {
        let mut g = guard();
        let invalid = Request {
            id_token_hint: None,
            ..request()
        };
        assert_eq!(
            consume(&mut g, LIVE, invalid, 100),
            Err(Denial::InvalidHint)
        );
        let empty = Live {
            session_id_token_sha256: ZERO,
            ..LIVE
        };
        assert_eq!(
            consume(&mut g, empty, request(), 100),
            Err(Denial::InvalidHint)
        );
        for wrong in [
            VerifiedHint {
                binding: OTHER,
                ..hint()
            },
            VerifiedHint {
                binding: Binding {
                    tenant_id: 8,
                    ..BINDING
                },
                ..hint()
            },
            VerifiedHint {
                binding: Binding {
                    generation: Generation(8),
                    ..BINDING
                },
                ..hint()
            },
            VerifiedHint {
                owner: ActorId::new(24).unwrap(),
                ..hint()
            },
            VerifiedHint {
                user_generation: Generation(3),
                ..hint()
            },
            VerifiedHint {
                sha256: ZERO,
                ..hint()
            },
            VerifiedHint {
                sha256: [2; 32],
                ..hint()
            },
        ] {
            let req = Request {
                id_token_hint: Some(wrong),
                ..request()
            };
            assert_eq!(consume(&mut g, LIVE, req, 100), Err(Denial::InvalidHint));
            assert_eq!(consume(&mut g, empty, req, 100), Err(Denial::InvalidHint));
        }
        assert_eq!(consume(&mut g, LIVE, request(), 100), Ok(()));
    }

    #[test]
    fn state_is_optional_bounded_and_visible() {
        let mut g = guard();
        for state in [
            "",
            "a b",
            "a\u{c}",
            "a\u{a0}",
            "a\u{034f}",
            "a\u{200b}",
            "a\u{202e}",
            "a\u{2066}",
            "a\u{115f}",
            "a\u{1160}",
            "a\u{3164}",
            "a\u{ffa0}",
            "a\u{fe00}",
            "a\u{fe0f}",
            "a\u{e0100}",
            "a\u{e01ef}",
            &"a".repeat(MAX_STATE_BYTES + 1),
        ] {
            let req = Request {
                state: Some(state),
                ..request()
            };
            assert_eq!(consume(&mut g, LIVE, req, 100), Err(Denial::InvalidState));
        }
        for state in [None, Some("a".repeat(MAX_STATE_BYTES).as_str())] {
            assert_eq!(
                consume(&mut guard(), LIVE, Request { state, ..request() }, 100),
                Ok(())
            );
        }
    }

    #[test]
    fn quarantine_preserves_hint_age_limit_without_spending_hint() {
        let mut g = guard();
        let mut strict = LIVE;
        strict.policy.max_hint_age_seconds = 10;
        let paused = Live {
            state: State::Quarantined,
            ..strict
        };
        assert_eq!(
            consume(&mut g, paused, request(), 100),
            Err(Denial::Quarantined)
        );
        assert_eq!(
            consume(&mut g, LIVE, request(), 101),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(consume(&mut g, strict, request(), 101), Ok(()));
    }

    #[test]
    fn invalid_authority_cannot_move_either_floor() {
        let mut g = guard();
        let mut strict = LIVE;
        strict.policy.max_state_bytes = 1;
        for now in [-1, i64::MAX] {
            assert_eq!(
                consume(&mut g, strict, request(), now),
                Err(Denial::InvalidTime)
            );
        }
        for age in [0, MAX_HINT_AGE_SECONDS + 1, i64::MAX] {
            let mut bad = strict;
            bad.policy.max_hint_age_seconds = age;
            assert_eq!(
                consume(&mut g, bad, request(), 500),
                Err(Denial::InvalidPolicy)
            );
        }
        for size in [0, MAX_STATE_BYTES + 1, usize::MAX] {
            let mut bad = strict;
            bad.policy.max_state_bytes = size;
            assert_eq!(
                consume(&mut g, bad, request(), 500),
                Err(Denial::InvalidPolicy)
            );
        }
        let bad = Live {
            registered_uris: &[URI, ""],
            ..strict
        };
        assert_eq!(
            consume(&mut g, bad, request(), 500),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(consume(&mut g, LIVE, request(), 100), Ok(()));
        assert_eq!(
            consume(&mut g, strict, request(), 101),
            Err(Denial::InvalidState)
        );
        assert_eq!(
            consume(&mut g, LIVE, request(), 102),
            Err(Denial::InvalidPolicy)
        );
        let widened = Live {
            policy: Policy {
                max_hint_age_seconds: 61,
                ..strict.policy
            },
            ..strict
        };
        assert_eq!(
            consume(&mut g, widened, request(), 102),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(
            consume(&mut g, strict, request(), 100),
            Err(Denial::InvalidTime)
        );
    }

    #[test]
    fn hint_time_is_checked_half_open_and_bounded() {
        for (issued_at, expires_at, now) in [
            (-1, 200, 100),
            (101, 200, 100),
            (100, 100, 100),
            (100, 110, 110),
            (100, 200, 160),
            (100, i64::MAX, 100),
            (i64::MAX, i64::MAX, 100),
        ] {
            let hint = VerifiedHint {
                issued_at,
                expires_at,
                ..hint()
            };
            let req = Request {
                id_token_hint: Some(hint),
                ..request()
            };
            assert_eq!(
                consume(&mut guard(), LIVE, req, now),
                Err(Denial::InvalidTime)
            );
        }
        let epoch = VerifiedHint {
            issued_at: 0,
            ..hint()
        };
        let req = Request {
            id_token_hint: Some(epoch),
            ..request()
        };
        assert_eq!(consume(&mut guard(), LIVE, req, 0), Ok(()));
        assert_eq!(consume(&mut guard(), LIVE, request(), 159), Ok(()));
    }

    #[test]
    fn replay_and_capacity_are_local_and_reclaimed_only_at_expiry() {
        let mut g = guard();
        assert_eq!(consume(&mut g, LIVE, request(), 100), Ok(()));
        let retry = Request {
            post_logout_redirect_uri: SECOND,
            state: None,
            ..request()
        };
        assert_eq!(consume(&mut g, LIVE, retry, 101), Err(Denial::Replay));
        for n in 2..=MAX_SPENT {
            let mut digest = ZERO;
            digest[..8].copy_from_slice(&(n as u64).to_be_bytes());
            let live = Live {
                session_id_token_sha256: digest,
                ..LIVE
            };
            let req = Request {
                id_token_hint: Some(VerifiedHint {
                    sha256: digest,
                    ..hint()
                }),
                ..request()
            };
            assert_eq!(consume(&mut g, live, req, 101), Ok(()));
        }
        let mut other = Guard::new(OTHER, Checks).unwrap();
        let other_live = Live {
            binding: OTHER,
            ..LIVE
        };
        let other_req = Request {
            binding: OTHER,
            id_token_hint: Some(VerifiedHint {
                binding: OTHER,
                ..hint()
            }),
            ..request()
        };
        assert_eq!(consume(&mut other, other_live, other_req, 100), Ok(()));
        let fresh = VerifiedHint {
            issued_at: 159,
            sha256: [3; 32],
            ..hint()
        };
        let live = Live {
            session_id_token_sha256: fresh.sha256,
            ..LIVE
        };
        let req = Request {
            id_token_hint: Some(fresh),
            ..request()
        };
        assert_eq!(
            consume(&mut g, live, req, i64::MAX),
            Err(Denial::InvalidTime)
        );
        assert_eq!(consume(&mut g, live, req, 159), Err(Denial::Capacity));
        assert_eq!(consume(&mut g, LIVE, retry, 159), Err(Denial::Replay));
        assert_eq!(consume(&mut g, live, req, 160), Ok(()));
        assert_eq!(g.spent.len(), 1);
        assert_eq!(
            consume(&mut g, LIVE, request(), 159),
            Err(Denial::InvalidTime)
        );
    }
}
