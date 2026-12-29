//! SAML 2.0 SP-initiated RelayState admission for one registration generation.
//! Use the sibling `oidc_logout_uri_pin_provider!` host adapter for sealed direct
//! users, SoD-enforced admins, SHA-256, CtOutput and canonical URL checks.
//!
//! Serialize issue, observation and consumption with the trusted clock. Reject
//! duplicate parameters before decoding exactly once. Only redirect to the
//! checked server-side path after successful consumption and SAML verification.
//! Keep inputs private and expose one uniform failure. Replicas and restarts
//! require durable atomic issuance, burns, lifecycle, policy and clock floors.
#![forbid(unsafe_code)]

use super::oidc_backchannel_logout_guard::Hash;
pub use super::oidc_logout_uri_pin_guard::{LogoutUriProvider as RelayStateProvider, State};
use setjoin_contracts::ids::{ActorId, Generation};
use std::net::IpAddr;

pub const MAX_RELAY_STATE_BYTES: usize = 80;
pub const MAX_ORIGINS: usize = 32;
pub const MAX_ENTRIES: usize = 256;
pub const MAX_AGE_SECONDS: i64 = 300;
const MIN_TOKEN_BYTES: usize = 22;
const MAX_PATH_BYTES: usize = 512;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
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
    InvalidState,
    Replay,
    Capacity,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub sp_id: &'a str,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    /// Canonical HTTPS origins on the default port, without trailing slash.
    pub origins: &'a [&'a str],
    pub max_relay_state_bytes: usize,
    pub max_age_seconds: i64,
    /// Pending and spent tokens share a bounded inventory.
    pub max_entries: usize,
}

impl<'a> Policy<'a> {
    pub const fn new(origins: &'a [&'a str]) -> Self {
        Self {
            origins,
            max_relay_state_bytes: MAX_RELAY_STATE_BYTES,
            max_age_seconds: 90,
            max_entries: MAX_ENTRIES,
        }
    }

    fn validate(self, provider: &impl RelayStateProvider) -> Result<(), Denial> {
        if !(MIN_TOKEN_BYTES..=MAX_RELAY_STATE_BYTES).contains(&self.max_relay_state_bytes)
            || !(1..=MAX_AGE_SECONDS).contains(&self.max_age_seconds)
            || !(1..=MAX_ENTRIES).contains(&self.max_entries)
            || !(1..=MAX_ORIGINS).contains(&self.origins.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        for (index, &origin) in self.origins.iter().enumerate() {
            if self.origins.iter().take(index).any(|&old| old == origin) {
                return Err(Denial::InvalidPolicy);
            }
            validate_origin(provider, origin)?;
        }
        Ok(())
    }
}

/// Trusted registration, origin from server routing, and original local path
/// from the pending transaction. Bind the current browser independently via
/// SHA-256 of its authenticated tracking cookie or session secret.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding<'a>,
    pub state: State,
    pub policy: Policy<'a>,
    pub origin: &'a str,
    pub return_path: &'a str,
    pub browser_sha256: Hash,
}

/// At issue use the SP's random token and SHA-256 of the AuthnRequest ID.
/// At consumption supply the exact RelayState and SHA-256 of the verified
/// signed InResponseTo. Never infer either binding from RelayState.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding<'a>,
    pub relay_state: &'a str,
    pub request_id_sha256: Hash,
}

type Owner = (ActorId, Generation);

fn authorize<P: RelayStateProvider>(
    provider: &P,
    user: &P::User,
    admin: &P::Admin,
    tenant: i64,
) -> Result<Owner, Denial> {
    if !provider.require_direct_user(user, tenant) {
        return Err(Denial::Unauthorized);
    }
    let auth = provider.authority(user, admin);
    // The adapter exposes classes only when admin.sod_enforced() is true.
    // A second role could supply another assignment's OU or domain reach.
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

// Match the logout URI guard's native public unicast profile. Check mapped
// literals before the host adapter invokes url::Host::parse.
fn public_address(ip: IpAddr) -> bool {
    let canonical = ip.to_canonical();
    if ip != canonical {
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

fn validate_origin(provider: &impl RelayStateProvider, origin: &str) -> Result<(), Denial> {
    let host = origin
        .strip_prefix("https://")
        .filter(|host| (1..=253).contains(&host.len()))
        .ok_or(Denial::InvalidPolicy)?;
    let valid = if let Some(v6) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        v6.parse::<std::net::Ipv6Addr>()
            .is_ok_and(|ip| public_address(ip.into()))
    } else if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        public_address(ip.into())
    } else {
        host.contains('.')
            && !host.ends_with('.')
            && host
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-".contains(&b))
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
    };
    if !valid {
        return Err(Denial::InvalidPolicy);
    }
    // URL serialization requires the root slash. Exact round-trip also
    // rejects legacy numeric hosts and malformed DNS labels.
    let mut url = String::new();
    url.try_reserve_exact("https://".len() + 253 + 1)
        .map_err(|_| Denial::Capacity)?;
    url.push_str(origin);
    url.push('/');
    if !provider.canonical_https(&url) {
        return Err(Denial::InvalidPolicy);
    }
    Ok(())
}

fn valid_path(path: &str) -> bool {
    path.len() <= MAX_PATH_BYTES
        && path.starts_with('/')
        && !path.contains("//")
        && !path.starts_with("/auth/saml/")
        && !path.split('/').any(|segment| matches!(segment, "." | ".."))
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b))
}

struct Floor<'a> {
    origins: Vec<&'a str>,
    max_bytes: usize,
    max_age: i64,
    capacity: usize,
}

struct Entry<'a> {
    token: Hash,
    request_id: Hash,
    browser: Hash,
    owner: Owner,
    origin: &'a str,
    path: Hash,
    issued_at: i64,
    spent: bool,
}

pub struct SamlRelayStatePinGuard<'a, P> {
    binding: Binding<'a>,
    provider: P,
    terminal: State,
    held_floor: Floor<'a>,
    last_now: i64,
    entries: Vec<Entry<'a>>,
}

impl<'a, P: RelayStateProvider> SamlRelayStatePinGuard<'a, P> {
    /// Provision from a trusted registration. Widening requires a new generation.
    pub fn new(binding: Binding<'a>, policy: Policy<'a>, provider: P) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.generation == Generation(0)
            || !(1..=256).contains(&binding.sp_id.len())
            || !binding
                .sp_id
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'\\')
        {
            return Err(Denial::InvalidBinding);
        }
        policy.validate(&provider)?;
        let mut origins = Vec::new();
        origins
            .try_reserve_exact(policy.origins.len())
            .map_err(|_| Denial::Capacity)?;
        origins.extend_from_slice(policy.origins);
        Ok(Self {
            binding,
            provider,
            terminal: State::Active,
            held_floor: Floor {
                origins,
                max_bytes: policy.max_relay_state_bytes,
                max_age: policy.max_age_seconds,
                capacity: policy.max_entries,
            },
            last_now: 0,
            entries: Vec::new(),
        })
    }

    /// Import trusted lifecycle evidence even during a clock or policy outage.
    /// Quarantine is transient and only reported to an authorized caller.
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
        let floor = &mut self.held_floor;
        if !floor.origins.iter().any(|pin| policy.origins.contains(pin)) {
            return Err(Denial::InvalidPolicy);
        }
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        // Commit only a complete, nonempty intersection. Once a slot expires,
        // neither a rollback nor a later policy widening can revive it.
        floor.origins.retain(|pin| policy.origins.contains(pin));
        floor.max_bytes = floor.max_bytes.min(policy.max_relay_state_bytes);
        floor.max_age = floor.max_age.min(policy.max_age_seconds);
        floor.capacity = floor.capacity.min(policy.max_entries);
        self.last_now = now;
        self.entries.retain(|entry| {
            now.checked_sub(entry.issued_at)
                .is_some_and(|age| (0..floor.max_age).contains(&age))
        });
        Ok(())
    }

    fn admit(
        &mut self,
        user: &P::User,
        admin: &P::Admin,
        live: &Live<'_>,
        request: &Request<'_>,
        now: i64,
    ) -> Result<Entry<'a>, Denial> {
        if request.binding != self.binding || live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live.binding, live.state)?;
        let owner = authorize(&self.provider, user, admin, self.binding.tenant_id)?;
        let refreshed = self.refresh(live.policy, now);
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        refreshed?;

        let origin = self
            .held_floor
            .origins
            .iter()
            .copied()
            .find(|pin| *pin == live.origin)
            .ok_or(Denial::InvalidRedirect)?;
        if !valid_path(live.return_path) {
            return Err(Denial::InvalidRedirect);
        }
        let raw = request.relay_state;
        if !(MIN_TOKEN_BYTES..=self.held_floor.max_bytes).contains(&raw.len())
            || !raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(Denial::InvalidState);
        }
        let p = &self.provider;
        let token = p.sha256(raw);
        let path = p.sha256(live.return_path);
        if p.ct_eq(token, ZERO)
            | p.ct_eq(path, ZERO)
            | p.ct_eq(request.request_id_sha256, ZERO)
            | p.ct_eq(live.browser_sha256, ZERO)
        {
            return Err(Denial::InvalidState);
        }
        Ok(Entry {
            token,
            request_id: request.request_id_sha256,
            browser: live.browser_sha256,
            owner,
            origin,
            path,
            issued_at: now,
            spent: false,
        })
    }

    /// Register before sending the AuthnRequest. The server generates a fresh
    /// unpadded base64url token with at least 128 random bits for each request.
    pub fn issue(
        &mut self,
        user: &P::User,
        admin: &P::Admin,
        live: &Live<'_>,
        request: &Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let new = self.admit(user, admin, live, request, now)?;
        let mut duplicate = false;
        for entry in &self.entries {
            duplicate |= self.provider.ct_eq(entry.token, new.token)
                | self.provider.ct_eq(entry.request_id, new.request_id);
        }
        if duplicate {
            return Err(Denial::Replay);
        }
        if self.entries.len() >= self.held_floor.capacity {
            return Err(Denial::Capacity);
        }
        self.entries.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.entries.push(new);
        Ok(())
    }

    /// Admit the exact saved path once. Scan every slot and burn only after
    /// matching all independent pins. Failed proofs cannot spend another flow.
    pub fn consume(
        &mut self,
        user: &P::User,
        admin: &P::Admin,
        live: &Live<'_>,
        request: &Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let proof = self.admit(user, admin, live, request, now)?;
        let p = &self.provider;
        let mut found = None;
        for entry in &mut self.entries {
            if p.ct_eq(entry.token, proof.token)
                & p.ct_eq(entry.request_id, proof.request_id)
                & p.ct_eq(entry.browser, proof.browser)
                & p.ct_eq(entry.path, proof.path)
                & (entry.owner == proof.owner)
                & (entry.origin == proof.origin)
            {
                found = Some(entry);
            }
        }
        let entry = found.ok_or(Denial::InvalidState)?;
        if entry.spent {
            return Err(Denial::Replay);
        }
        entry.spent = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oauth_dpop_proof_guard::DpopProvider;
    use crate::oauth_jar_request_guard::JarProvider;
    use crate::oidc_logout_uri_pin_guard::Authority;
    use std::collections::BTreeSet;

    const BINDING: Binding<'static> = Binding {
        tenant_id: 7,
        sp_id: "urn:example:sp",
        generation: Generation(4),
    };
    const ORIGIN: &str = "https://sp.example";
    const SECOND: &str = "https://secondary.example";
    const POLICY: Policy<'static> = Policy::new(&[ORIGIN, SECOND]);
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        state: State::Active,
        policy: POLICY,
        origin: ORIGIN,
        return_path: "/mail/inbox",
        browser_sha256: [1; 32],
    };
    const FIRST: Request<'static> = Request {
        binding: BINDING,
        relay_state: "aBcD_1234567890-abcdefgh",
        request_id_sha256: [2; 32],
    };
    const NEXT: Request<'static> = Request {
        relay_state: "aBcD_1234567890-abcdefgi",
        request_id_sha256: [3; 32],
        ..FIRST
    };

    #[derive(Default)]
    struct Checks {
        zero_for: Option<&'static str>,
    }

    impl DpopProvider for Checks {
        fn sha256(&self, value: &str) -> Hash {
            if self.zero_for == Some(value) {
                return ZERO;
            }
            let hex = setjoin_contracts::command::request_digest_v1(value);
            setjoin_contracts::ids::Digest::from_hex(&hex).unwrap().0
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
        user: Owner,
        admin: Owner,
        scope: Option<i64>,
        roles: usize,
        unconfined: bool,
        global: bool,
        classes: Option<BTreeSet<String>>,
        permissions: BTreeSet<String>,
    }

    fn admin() -> Admin {
        let owner = (ActorId::new(11).unwrap(), Generation(3));
        Admin {
            user: owner,
            admin: owner,
            scope: Some(7),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(BTreeSet::from(["security".into()])),
            permissions: BTreeSet::from([WRITE.into()]),
        }
    }

    impl RelayStateProvider for Checks {
        type Admin = Admin;

        fn authority<'a>(&self, _: &Self::User, admin: &'a Admin) -> Authority<'a> {
            Authority {
                user: admin.user,
                admin: admin.admin,
                admin_scope: admin.scope,
                roles: admin.roles,
                unconfined: admin.unconfined,
                global_any: admin.global,
                classes: admin.classes.as_ref(),
                permissions: &admin.permissions,
            }
        }
    }

    type Guard = SamlRelayStatePinGuard<'static, Checks>;

    fn guard() -> Guard {
        Guard::new(BINDING, POLICY, Checks::default()).unwrap()
    }

    fn issue(g: &mut Guard, live: Live<'_>, req: Request<'_>, now: i64) -> Result<(), Denial> {
        g.issue(&Some(7), &admin(), &live, &req, now)
    }

    fn consume(g: &mut Guard, live: Live<'_>, req: Request<'_>, now: i64) -> Result<(), Denial> {
        g.consume(&Some(7), &admin(), &live, &req, now)
    }

    #[test]
    fn bindings_precede_all_latches_and_foreign_evidence_is_inert() {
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
                sp_id: "",
                ..BINDING
            },
            Binding {
                sp_id: "sp\u{3164}",
                ..BINDING
            },
        ] {
            assert!(matches!(
                Guard::new(binding, POLICY, Checks::default()),
                Err(Denial::InvalidBinding)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                generation: Generation(5),
                ..BINDING
            },
            Binding {
                sp_id: "urn:example:SP",
                ..BINDING
            },
        ] {
            let mut g = guard();
            let foreign = Request { binding, ..FIRST };
            let held = Live {
                state: State::LegalHold,
                ..LIVE
            };
            assert_eq!(
                g.observe(binding, State::LegalHold),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(issue(&mut g, held, foreign, 0), Err(Denial::InvalidBinding));
            assert_eq!(
                consume(&mut g, Live { binding, ..held }, FIRST, 0),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(issue(&mut g, LIVE, FIRST, 0), Ok(()));
            let quarantine = Live {
                state: State::Quarantined,
                ..LIVE
            };
            assert_eq!(
                consume(&mut g, quarantine, foreign, 0),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(g.observe(BINDING, State::Revoked), Err(Denial::Revoked));
            assert_eq!(
                consume(&mut g, held, foreign, 0),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(
                g.observe(binding, State::Active),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(consume(&mut g, LIVE, FIRST, 0), Err(Denial::Revoked));
        }
    }

    #[test]
    fn clockless_terminal_priority_precedes_authorization() {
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
                policy: Policy::new(&[]),
                ..LIVE
            };
            assert_eq!(
                g.consume(&None, &admin(), &live, &FIRST, i64::MAX),
                Err(denial)
            );
            assert_eq!(g.observe(BINDING, State::Disabled), Err(denial));
            assert_eq!(issue(&mut g, LIVE, FIRST, 0), Err(denial));
        }
        let mut g = guard();
        assert_eq!(
            g.observe(BINDING, State::Compromised),
            Err(Denial::Compromised)
        );
        assert_eq!(g.observe(BINDING, State::Revoked), Err(Denial::Compromised));
    }

    #[test]
    fn direct_tenant_security_authority_before_quarantine_and_validation() {
        let mut g = guard();
        let bad = Live {
            policy: Policy::new(&[]),
            state: State::Quarantined,
            ..LIVE
        };
        let req = Request {
            relay_state: "",
            ..FIRST
        };
        for user in [None, Some(8)] {
            assert_eq!(
                g.issue(&user, &admin(), &bad, &req, -1),
                Err(Denial::Unauthorized)
            );
        }
        let zero = (admin().user.0, Generation(0));
        for invalid in [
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
                user: zero,
                admin: zero,
                ..admin()
            },
            Admin {
                admin: (ActorId::new(12).unwrap(), Generation(3)),
                ..admin()
            },
            Admin {
                admin: (admin().user.0, Generation(4)),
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
                g.consume(&Some(7), &invalid, &bad, &req, -1),
                Err(Denial::Unauthorized)
            );
        }
        for permission in [
            "users.impersonate",
            "audit.read",
            "identity.write.more",
            "unknown",
        ] {
            let mut invalid = admin();
            invalid.permissions.insert(permission.into());
            assert_eq!(
                g.issue(&Some(7), &invalid, &LIVE, &req, -1),
                Err(Denial::Unauthorized)
            );
        }
        assert_eq!(consume(&mut g, bad, req, -1), Err(Denial::Quarantined));
        assert_eq!(issue(&mut g, LIVE, FIRST, 0), Ok(()));
    }

    #[test]
    fn full_canonical_security_subset_is_eligible() {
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
        assert_eq!(guard().issue(&Some(7), &all, &LIVE, &FIRST, 0), Ok(()));
    }

    #[test]
    fn exact_opaque_token_and_independent_csrf_pins_required() {
        let mut g = guard();
        assert_eq!(consume(&mut g, LIVE, FIRST, 1), Err(Denial::InvalidState));
        issue(&mut g, LIVE, FIRST, 1).unwrap();
        let other = (admin().user.0, Generation(8));
        let changed = Admin {
            user: other,
            admin: other,
            ..admin()
        };
        assert_eq!(
            g.consume(&Some(7), &changed, &LIVE, &FIRST, 1),
            Err(Denial::InvalidState)
        );
        for live in [
            Live {
                origin: SECOND,
                ..LIVE
            },
            Live {
                return_path: "/mail/Inbox",
                ..LIVE
            },
            Live {
                browser_sha256: [9; 32],
                ..LIVE
            },
            Live {
                browser_sha256: ZERO,
                ..LIVE
            },
        ] {
            assert_eq!(consume(&mut g, live, FIRST, 1), Err(Denial::InvalidState));
        }
        for req in [
            Request {
                request_id_sha256: ZERO,
                ..FIRST
            },
            Request {
                request_id_sha256: NEXT.request_id_sha256,
                ..FIRST
            },
            Request {
                relay_state: NEXT.relay_state,
                ..FIRST
            },
            Request {
                relay_state: &FIRST.relay_state.to_ascii_lowercase(),
                ..FIRST
            },
        ] {
            assert_eq!(consume(&mut g, LIVE, req, 1), Err(Denial::InvalidState));
        }
        for zero_for in [FIRST.relay_state, LIVE.return_path] {
            g.provider.zero_for = Some(zero_for);
            assert_eq!(consume(&mut g, LIVE, FIRST, 1), Err(Denial::InvalidState));
            assert_eq!(issue(&mut g, LIVE, FIRST, 1), Err(Denial::InvalidState));
        }
        g.provider.zero_for = None;
        assert_eq!(consume(&mut g, LIVE, FIRST, 1), Ok(()));
        assert_eq!(consume(&mut g, LIVE, FIRST, 1), Err(Denial::Replay));
    }

    #[test]
    fn relay_state_byte_limit_and_url_ban() {
        assert_eq!(POLICY.max_relay_state_bytes, 80);
        for length in [MIN_TOKEN_BYTES, 56, 80] {
            let req = Request {
                relay_state: &"x".repeat(length),
                ..FIRST
            };
            let mut g = guard();
            issue(&mut g, LIVE, req, 0).unwrap();
            assert_eq!(consume(&mut g, LIVE, req, 0), Ok(()));
        }
        for raw in [
            "",
            &"x".repeat(MIN_TOKEN_BYTES - 1),
            &"x".repeat(81),
            &"x".repeat(65536),
            "https://evil.test/redirect",
            "https://sp.example/mail",
            "//evil.test/redirect/now",
            "javascript:alert(document)",
            "/mail/inbox/another/page",
            r"\\evil.test\mail\redirect",
            "%2F%2Fevil.test%2Fredirect",
            "aBcD_1234567890-abcdefgh=",
            "aBcD_1234567890-abcdefg ",
        ] {
            let req = Request {
                relay_state: raw,
                ..FIRST
            };
            assert_eq!(issue(&mut guard(), LIVE, req, 0), Err(Denial::InvalidState));
        }
    }

    #[test]
    fn invisible_characters_fail_on_every_text_boundary() {
        for ch in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let raw = format!("{}{ch}", FIRST.relay_state);
            let req = Request {
                relay_state: &raw,
                ..FIRST
            };
            assert_eq!(issue(&mut guard(), LIVE, req, 0), Err(Denial::InvalidState));
            assert!(!valid_path(&format!("/inbox{ch}")));
            assert!(
                validate_origin(&Checks::default(), &format!("https://sp{ch}.example")).is_err()
            );
            let binding = Binding {
                sp_id: &raw,
                ..BINDING
            };
            assert!(matches!(
                SamlRelayStatePinGuard::new(binding, POLICY, Checks::default()),
                Err(Denial::InvalidBinding)
            ));
        }
    }

    #[test]
    fn only_canonical_origins_and_unambiguous_local_paths() {
        for bad in [
            "http://sp.example",
            "https://sp.example/",
            "https://sp.example:443",
            "https://sp.example:8443",
            "https://sp.example.",
            "https://SP.example",
            "https://sp.example@evil.test",
            "https://sp.example?next",
            "https://sp.example#x",
            "https://sp..example",
            "https://-sp.example",
            "https://sp.localhost",
            "https://127.1",
            "https://0x7f000001",
            "https://127.0.0.1",
            "https://[::1]",
            "https://[::ffff:7f00:1]",
            "https://[2001:db8::1]",
            "https://*.example",
            "https://sp.example\\evil.test",
        ] {
            let origins = [ORIGIN, bad];
            let live = Live {
                policy: Policy::new(&origins),
                ..LIVE
            };
            assert_eq!(
                issue(&mut guard(), live, FIRST, 0),
                Err(Denial::InvalidPolicy)
            );
        }
        for origin in [
            "https://sp.example.evil.test",
            "https://SP.example",
            "https://sp.example/",
        ] {
            assert_eq!(
                issue(&mut guard(), Live { origin, ..LIVE }, FIRST, 0),
                Err(Denial::InvalidRedirect)
            );
        }
        for return_path in [
            "",
            "inbox",
            "//evil.test",
            "/\\evil.test",
            "https://evil.test",
            "javascript:alert(1)",
            "/a/../b",
            "/./evil",
            "/a//b",
            "/%2F%2Fevil.test",
            "/%252f",
            "/auth/saml/login",
            "/mail?next=https://evil.test",
            "/mail#x",
            &format!("/{}", "x".repeat(MAX_PATH_BYTES)),
        ] {
            assert_eq!(
                issue(
                    &mut guard(),
                    Live {
                        return_path,
                        ..LIVE
                    },
                    FIRST,
                    0
                ),
                Err(Denial::InvalidRedirect)
            );
        }
        assert!(valid_path("/"));
    }

    #[test]
    fn disjoint_policy_cannot_empty_a_tightened_floor_or_reclaim_tokens() {
        let mut g = guard();
        let narrowed = Live {
            policy: Policy::new(&[ORIGIN, "https://new.example"]),
            ..LIVE
        };
        issue(&mut g, narrowed, FIRST, 10).unwrap();
        issue(&mut g, LIVE, NEXT, 10).unwrap();
        consume(&mut g, LIVE, FIRST, 11).unwrap();
        let disjoint = Live {
            origin: SECOND,
            policy: Policy {
                origins: &[SECOND],
                max_relay_state_bytes: MIN_TOKEN_BYTES,
                max_age_seconds: 1,
                max_entries: 1,
            },
            ..LIVE
        };
        assert_eq!(
            consume(&mut g, disjoint, NEXT, 500),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(g.last_now, 11);
        assert_eq!(g.held_floor.origins, [ORIGIN]);
        assert_eq!(g.held_floor.capacity, MAX_ENTRIES);
        assert_eq!(g.entries.len(), 2);
        assert_eq!(consume(&mut g, LIVE, FIRST, 12), Err(Denial::Replay));
        assert_eq!(consume(&mut g, LIVE, NEXT, 12), Ok(()));
        assert_eq!(
            consume(
                &mut g,
                Live {
                    origin: SECOND,
                    ..LIVE
                },
                NEXT,
                12
            ),
            Err(Denial::InvalidRedirect)
        );
    }

    #[test]
    fn invalid_snapshots_and_extreme_clocks_never_poison_later_admission() {
        let mut g = guard();
        assert_eq!(issue(&mut g, LIVE, FIRST, -1), Err(Denial::InvalidTime));
        issue(&mut g, LIVE, FIRST, 2).unwrap();
        for policy in [
            Policy::new(&[]),
            Policy::new(&[ORIGIN, ORIGIN]),
            Policy::new(&[ORIGIN; MAX_ORIGINS + 1]),
            Policy::new(&[ORIGIN, "https://bad.example/path"]),
            Policy {
                max_entries: 0,
                ..POLICY
            },
            Policy {
                max_entries: usize::MAX,
                ..POLICY
            },
            Policy {
                max_relay_state_bytes: 0,
                ..POLICY
            },
            Policy {
                max_relay_state_bytes: 81,
                ..POLICY
            },
            Policy {
                max_age_seconds: 0,
                ..POLICY
            },
            Policy {
                max_age_seconds: i64::MAX,
                ..POLICY
            },
        ] {
            assert_eq!(
                consume(&mut g, Live { policy, ..LIVE }, FIRST, 500),
                Err(Denial::InvalidPolicy)
            );
        }
        let live = Live {
            policy: Policy::new(&[SECOND]),
            ..LIVE
        };
        for now in [i64::MIN, -1, 1, i64::MAX] {
            assert_eq!(issue(&mut g, live, NEXT, now), Err(Denial::InvalidTime));
        }
        assert_eq!(g.last_now, 2);
        assert_eq!(g.held_floor.origins, POLICY.origins);
        assert_eq!(consume(&mut g, LIVE, FIRST, 3), Ok(()));
    }

    #[test]
    fn replays_are_isolated_and_expiry_reclaims_pending_and_spent_slots() {
        let mut g = guard();
        let live = Live {
            policy: Policy {
                max_entries: 2,
                max_age_seconds: 5,
                ..POLICY
            },
            ..LIVE
        };
        let third = Request {
            relay_state: "abcdef_1234567890-abcdef",
            request_id_sha256: [4; 32],
            ..FIRST
        };
        issue(&mut g, live, FIRST, 0).unwrap();
        issue(&mut g, LIVE, NEXT, 1).unwrap();
        for req in [
            FIRST,
            Request {
                relay_state: NEXT.relay_state,
                ..third
            },
            Request {
                request_id_sha256: FIRST.request_id_sha256,
                ..third
            },
        ] {
            assert_eq!(issue(&mut g, LIVE, req, 2), Err(Denial::Replay));
        }
        consume(&mut g, LIVE, FIRST, 3).unwrap();
        assert_eq!(consume(&mut g, LIVE, FIRST, 4), Err(Denial::Replay));
        assert_eq!(issue(&mut g, LIVE, third, 4), Err(Denial::Capacity));
        assert_eq!(issue(&mut g, LIVE, third, 5), Ok(()));
        assert_eq!(consume(&mut g, LIVE, FIRST, 4), Err(Denial::InvalidTime));
        assert_eq!(consume(&mut g, LIVE, NEXT, 6), Err(Denial::InvalidState));
        assert_eq!(g.entries.len(), 1);
        assert_eq!(consume(&mut g, LIVE, third, 6), Ok(()));
    }

    #[test]
    fn quarantine_preserves_origin_withdrawal_without_spending_other_tokens() {
        let mut g = guard();
        let other = Live {
            origin: SECOND,
            ..LIVE
        };
        issue(&mut g, LIVE, FIRST, 0).unwrap();
        issue(&mut g, other, NEXT, 0).unwrap();
        let paused = Live {
            state: State::Quarantined,
            policy: Policy::new(&[ORIGIN]),
            ..LIVE
        };
        assert_eq!(consume(&mut g, paused, FIRST, 1), Err(Denial::Quarantined));
        assert_eq!(
            consume(&mut g, other, NEXT, 2),
            Err(Denial::InvalidRedirect)
        );
        assert_eq!(consume(&mut g, LIVE, FIRST, 2), Ok(()));
    }

    #[test]
    fn tighter_byte_ceiling_survives_live_policy_widening() {
        let mut g = guard();
        issue(&mut g, LIVE, FIRST, 0).unwrap();
        let live = Live {
            policy: Policy {
                max_relay_state_bytes: MIN_TOKEN_BYTES,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(consume(&mut g, live, FIRST, 1), Err(Denial::InvalidState));
        assert_eq!(consume(&mut g, LIVE, FIRST, 2), Err(Denial::InvalidState));
    }
}
