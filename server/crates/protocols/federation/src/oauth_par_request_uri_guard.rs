//! RFC 9126 admission for one registered client generation. The host authenticates
//! the pushing client, validates the exact redirect against its registration,
//! rejects duplicate or overriding parameters and generates a fresh, never
//! reused random handle (at least 128 bits of entropy, encoded as 22 to 256
//! unreserved ASCII characters). Never dereference a URN.
//! Use the sibling `oidc_logout_uri_pin_provider!` adapter for sealed principals,
//! SHA-256 and CtOutput equality. Never log inputs or expose denial details.
//!
//! Serialize pushes, observations and burns with the stored authorization
//! request. Sample trusted Unix seconds under that lock. Replicas and restarts
//! need durable, atomic state including burns, terminal, clock and policy floors.
#![forbid(unsafe_code)]

use super::oidc_backchannel_logout_guard::Hash;
pub use super::oidc_logout_uri_pin_guard::{Binding, LogoutUriProvider as ParProvider, State};
use setjoin_contracts::ids::{ActorId, Generation};

pub const REQUEST_URI_PREFIX: &str = "urn:ietf:params:oauth:request_uri:";
pub const MAX_TTL_SECS: i64 = 300;
pub const MAX_PENDING: usize = 256;
pub const MAX_REDIRECTS: usize = 32;
const MAX_RECORDS: usize = 1024;
const MAX_NOW: i64 = 253_402_300_799;
const ZERO: Hash = [0; 32];
const WRITE: &str = "identity.write";

// Complete security column of admin-identity's PERM_CLASSES, including shared reads.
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
    InvalidRequest,
    Replay,
    Capacity,
}

/// Trusted client policy. Hash each exact registered redirect URI with SHA-256.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub max_ttl_secs: i64,
    pub max_pending: usize,
    pub redirect_uri_hashes: &'a [Hash],
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding<'a>,
    pub state: State,
    pub policy: Policy<'a>,
}

/// Use the exact authenticated client_id at push and the presented client_id
/// at redemption. Resolve the redirect pin from the stored request at redemption.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding<'a>,
    pub request_uri: &'a str,
    pub redirect_uri_hash: Hash,
}

type Owner = (ActorId, Generation);

fn authorize<P: ParProvider>(
    provider: &P,
    user: &P::User,
    admin: &P::Admin,
    tenant: i64,
) -> Result<Owner, Denial> {
    // The adapter checks user.domain_id() == Some(tenant) and projects classes
    // only if admin.sod_enforced(). Require one tenant-local, unconfined role.
    if !provider.require_direct_user(user, tenant) {
        return Err(Denial::Unauthorized);
    }
    let auth = provider.authority(user, admin);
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

fn contains(provider: &impl ParProvider, pins: &[Hash], hash: Hash) -> bool {
    let mut found = false;
    for &pin in pins {
        found |= provider.ct_eq(pin, hash);
    }
    found
}

impl Policy<'_> {
    fn validate(self, provider: &impl ParProvider) -> Result<(), Denial> {
        if !(1..=MAX_TTL_SECS).contains(&self.max_ttl_secs)
            || !(1..=MAX_PENDING).contains(&self.max_pending)
            || !(1..=MAX_REDIRECTS).contains(&self.redirect_uri_hashes.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        for (index, &pin) in self.redirect_uri_hashes.iter().enumerate() {
            if provider.ct_eq(pin, ZERO)
                || self
                    .redirect_uri_hashes
                    .iter()
                    .take(index)
                    .any(|&p| provider.ct_eq(p, pin))
            {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(())
    }
}

struct Floor {
    max_ttl_secs: i64,
    max_pending: usize,
    redirects: Vec<Hash>,
}

struct Record {
    handle: Hash,
    redirect: Hash,
    owner: Owner,
    issued_at: i64,
    expires_at: i64,
    burned: bool,
}

pub struct OAuthParRequestUriGuard<'a, P> {
    binding: Binding<'a>,
    provider: P,
    terminal: State,
    held_floor: Floor,
    last_now: i64,
    records: Vec<Record>,
}

impl<'a, P: ParProvider> OAuthParRequestUriGuard<'a, P> {
    /// Provision from a trusted registration. Widening requires a new generation.
    pub fn new(binding: Binding<'a>, policy: Policy<'_>, provider: P) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.generation == Generation(0)
            || !(1..=256).contains(&binding.client_id.len())
            || !binding.client_id.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(Denial::InvalidBinding);
        }
        policy.validate(&provider)?;
        let mut redirects = Vec::new();
        redirects
            .try_reserve_exact(policy.redirect_uri_hashes.len())
            .map_err(|_| Denial::Capacity)?;
        redirects.extend_from_slice(policy.redirect_uri_hashes);
        Ok(Self {
            binding,
            provider,
            terminal: State::Active,
            held_floor: Floor {
                max_ttl_secs: policy.max_ttl_secs,
                max_pending: policy.max_pending,
                redirects,
            },
            last_now: 0,
            records: Vec::new(),
        })
    }

    /// Clockless, authenticated lifecycle evidence only. Quarantine is transient.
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
        let provider = &self.provider;
        policy.validate(provider)?;
        let floor = &mut self.held_floor;
        let allowed = |pin: &Hash| contains(provider, policy.redirect_uri_hashes, *pin);
        if !floor.redirects.iter().any(allowed) {
            return Err(Denial::InvalidPolicy);
        }
        if !(self.last_now..=MAX_NOW).contains(&now) {
            return Err(Denial::InvalidTime);
        }

        // Commit a valid snapshot even when the individual request later fails.
        let prior_count = floor.redirects.len();
        floor.redirects.retain(allowed);
        floor.max_ttl_secs = floor.max_ttl_secs.min(policy.max_ttl_secs);
        floor.max_pending = floor.max_pending.min(policy.max_pending);
        self.last_now = now;
        self.records.retain(|r| now < r.expires_at);
        // Retain burns through the original lifetime, including handles retired
        // by a policy change. They no longer occupy a pending slot.
        for record in &mut self.records {
            if record
                .issued_at
                .checked_add(floor.max_ttl_secs)
                .is_none_or(|end| now >= end)
                || (prior_count != floor.redirects.len()
                    && !contains(provider, &floor.redirects, record.redirect))
            {
                record.burned = true;
            }
        }
        Ok(())
    }

    fn check(
        &mut self,
        user: &P::User,
        admin: &P::Admin,
        live: &Live<'_>,
        request: &Request<'_>,
        now: i64,
    ) -> Result<(Owner, Hash), Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live.binding, live.state)?;
        let owner = authorize(&self.provider, user, admin, self.binding.tenant_id)?;
        let refreshed = self.refresh(live.policy, now);
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        refreshed?;
        // Unescaped RFC 3986 unreserved characters only. No normalization,
        // aliases, query strings, fragments or nested URIs.
        let opaque = request
            .request_uri
            .strip_prefix(REQUEST_URI_PREFIX)
            .filter(|s| {
                (22..=256).contains(&s.len())
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
            })
            .ok_or(Denial::InvalidRequest)?;
        let handle = self.provider.sha256(opaque);
        if self.provider.ct_eq(handle, ZERO)
            | self.provider.ct_eq(request.redirect_uri_hash, ZERO)
            | !contains(
                &self.provider,
                &self.held_floor.redirects,
                request.redirect_uri_hash,
            )
        {
            return Err(Denial::InvalidRequest);
        }
        Ok((owner, handle))
    }

    /// Store before releasing the URI. Only the host may choose the URI and TTL.
    pub fn push(
        &mut self,
        user: &P::User,
        admin: &P::Admin,
        live: &Live<'_>,
        request: &Request<'_>,
        ttl_secs: i64,
        now: i64,
    ) -> Result<(), Denial> {
        let (owner, handle) = self.check(user, admin, live, request, now)?;
        if !(1..=self.held_floor.max_ttl_secs).contains(&ttl_secs) {
            return Err(Denial::InvalidTime);
        }
        let expires_at = now
            .checked_add(ttl_secs)
            .filter(|end| *end <= MAX_NOW)
            .ok_or(Denial::InvalidTime)?;
        let mut duplicate = false;
        for r in &self.records {
            duplicate |= self.provider.ct_eq(r.handle, handle);
        }
        if duplicate {
            return Err(Denial::Replay);
        }
        if self.records.len() >= MAX_RECORDS
            || self.records.iter().filter(|r| !r.burned).count() >= self.held_floor.max_pending
        {
            return Err(Denial::Capacity);
        }
        self.records.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.records.push(Record {
            handle,
            redirect: request.redirect_uri_hash,
            owner,
            issued_at: now,
            expires_at,
            burned: false,
        });
        Ok(())
    }

    /// Burn before honoring the stored authorization request, even if the
    /// subsequent response cannot be delivered. Never reconstruct a missing row.
    pub fn consume(
        &mut self,
        user: &P::User,
        admin: &P::Admin,
        live: &Live<'_>,
        request: &Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let (owner, handle) = self.check(user, admin, live, request, now)?;
        let mut matched = None;
        for r in &mut self.records {
            if self.provider.ct_eq(r.handle, handle)
                & self.provider.ct_eq(r.redirect, request.redirect_uri_hash)
                & (r.owner == owner)
            {
                matched = Some(r);
            }
        }
        let record = matched.ok_or(Denial::InvalidRequest)?;
        if record.burned {
            return Err(Denial::Replay);
        }
        record.burned = true;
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
        client_id: "par-client",
        generation: Generation(9),
    };
    const POLICY: Policy<'static> = Policy {
        max_ttl_secs: 60,
        max_pending: 2,
        redirect_uri_hashes: &[[1; 32], [2; 32]],
    };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        state: State::Active,
        policy: POLICY,
    };
    const A: Request<'static> = Request {
        binding: BINDING,
        request_uri: "urn:ietf:params:oauth:request_uri:6esc_11ACC5bwc014ltc14eY22c",
        redirect_uri_hash: [1; 32],
    };
    const B: Request<'static> = Request {
        request_uri: "urn:ietf:params:oauth:request_uri:6esc_11ACC5bwc014ltc14eY22C",
        ..A
    };

    struct Checks;

    impl DpopProvider for Checks {
        fn sha256(&self, opaque: &str) -> Hash {
            if opaque == "zero-digest-test-handle" {
                return ZERO;
            }
            // Unreserved ASCII never needs the v1 command digest's JSON escapes.
            let hex = setjoin_contracts::command::request_digest_v1(opaque);
            setjoin_contracts::ids::Digest::from_hex(&hex).unwrap().0
        }

        fn ct_eq(&self, left: Hash, right: Hash) -> bool {
            left == right
        }

        fn canonical_https(&self, _: &str) -> bool {
            unreachable!("the host supplies verified redirect hashes")
        }
    }

    impl JarProvider for Checks {
        type User = i64;

        fn require_direct_user(&self, user: &i64, tenant_id: i64) -> bool {
            *user == tenant_id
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
        let owner = (ActorId::new(42).unwrap(), Generation(2));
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

    impl ParProvider for Checks {
        type Admin = Admin;

        fn authority<'a>(&self, _: &i64, a: &'a Admin) -> Authority<'a> {
            Authority {
                user: a.user,
                admin: a.admin,
                admin_scope: a.scope,
                roles: a.roles,
                unconfined: a.unconfined,
                global_any: a.global,
                classes: a.classes.as_ref(),
                permissions: &a.permissions,
            }
        }
    }

    type Guard = OAuthParRequestUriGuard<'static, Checks>;

    fn guard() -> Guard {
        Guard::new(BINDING, POLICY, Checks).unwrap()
    }

    fn push(g: &mut Guard, req: Request<'_>, ttl: i64, now: i64) -> Result<(), Denial> {
        g.push(&7, &admin(), &LIVE, &req, ttl, now)
    }

    fn consume(g: &mut Guard, req: Request<'_>, now: i64) -> Result<(), Denial> {
        g.consume(&7, &admin(), &LIVE, &req, now)
    }

    #[test]
    fn foreign_requests_cannot_set_or_read_any_latch() {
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
                client_id: &"a".repeat(257),
                ..BINDING
            },
        ] {
            assert!(matches!(
                OAuthParRequestUriGuard::new(binding, POLICY, Checks),
                Err(Denial::InvalidBinding)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                generation: Generation(10),
                ..BINDING
            },
            Binding {
                client_id: "Par-client",
                ..BINDING
            },
        ] {
            let mut g = guard();
            let foreign = Request { binding, ..A };
            for state in [State::Quarantined, State::LegalHold] {
                let live = Live { state, ..LIVE };
                assert_eq!(g.observe(binding, state), Err(Denial::InvalidBinding));
                assert_eq!(
                    g.push(&7, &admin(), &live, &foreign, 1, 1),
                    Err(Denial::InvalidBinding)
                );
                assert_eq!(
                    g.consume(&7, &admin(), &live, &foreign, 1),
                    Err(Denial::InvalidBinding)
                );
                assert_eq!(
                    g.consume(&7, &admin(), &Live { binding, ..live }, &A, 1),
                    Err(Denial::InvalidBinding)
                );
            }
            assert_eq!(push(&mut g, A, 10, 0), Ok(()));
            assert_eq!(g.observe(BINDING, State::Revoked), Err(Denial::Revoked));
            assert_eq!(consume(&mut g, foreign, 0), Err(Denial::InvalidBinding));
            assert_eq!(
                g.observe(binding, State::LegalHold),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(g.observe(BINDING, State::Active), Err(Denial::Revoked));
        }
    }

    #[test]
    fn clockless_terminal_evidence_escalates_before_authorization() {
        let mut g = guard();
        for (state, denial) in [
            (State::Disabled, Denial::Disabled),
            (State::Revoked, Denial::Revoked),
            (State::Compromised, Denial::Compromised),
            (State::Locked, Denial::Locked),
            (State::Immutable, Denial::Immutable),
            (State::LegalHold, Denial::LegalHold),
        ] {
            let live = Live { state, ..LIVE };
            assert_eq!(g.push(&8, &admin(), &live, &A, 0, i64::MAX), Err(denial));
            assert_eq!(g.observe(BINDING, State::Active), Err(denial));
            assert_eq!(consume(&mut g, A, -1), Err(denial));
        }
        let mut g = guard();
        assert_eq!(
            g.observe(BINDING, State::Compromised),
            Err(Denial::Compromised)
        );
        assert_eq!(g.observe(BINDING, State::Revoked), Err(Denial::Compromised));
    }

    #[test]
    fn authorization_precedes_quarantine_policy_time_and_replay() {
        let mut g = guard();
        push(&mut g, A, 5, 10).unwrap();
        consume(&mut g, A, 10).unwrap();
        let quarantined = Live {
            state: State::Quarantined,
            policy: Policy {
                max_pending: 0,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(g.observe(BINDING, State::Quarantined), Ok(()));
        assert_eq!(
            g.push(&8, &admin(), &quarantined, &A, 0, -1),
            Err(Denial::Unauthorized)
        );
        assert_eq!(
            g.consume(&7, &admin(), &quarantined, &A, -1),
            Err(Denial::Quarantined)
        );
        let zero = (admin().user.0, Generation(0));
        for bad in [
            Admin {
                user: zero,
                admin: zero,
                ..admin()
            },
            Admin {
                admin: (ActorId::new(8).unwrap(), Generation(2)),
                ..admin()
            },
            Admin {
                admin: (admin().user.0, Generation(3)),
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
            Admin {
                permissions: BTreeSet::from([WRITE.into(), "users.impersonate".into()]),
                ..admin()
            },
            Admin {
                permissions: BTreeSet::from([WRITE.into(), "audit.read".into()]),
                ..admin()
            },
        ] {
            for live in [
                quarantined,
                Live {
                    state: State::Active,
                    ..quarantined
                },
            ] {
                assert_eq!(
                    g.consume(&7, &bad, &live, &A, -1),
                    Err(Denial::Unauthorized)
                );
            }
            assert_eq!(
                g.consume(&7, &bad, &LIVE, &A, 10),
                Err(Denial::Unauthorized)
            );
        }
        assert_eq!(consume(&mut g, A, 10), Err(Denial::Replay));
    }

    #[test]
    fn exact_security_permission_column_is_accepted() {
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
        assert_eq!(guard().push(&7, &all, &LIVE, &A, 60, 0), Ok(()));
    }

    #[test]
    fn opaque_handle_is_exact_bounded_and_nonzero() {
        let mut g = guard();
        let mut invalid = vec![
            A.request_uri.to_uppercase(),
            A.request_uri.replacen("urn:", "https:", 1),
            REQUEST_URI_PREFIX.to_owned(),
            format!("{REQUEST_URI_PREFIX}{}", "x".repeat(21)),
            format!("{REQUEST_URI_PREFIX}{}", "x".repeat(257)),
            format!("{REQUEST_URI_PREFIX}zero-digest-test-handle"),
        ];
        for suffix in [
            "?x",
            "#x",
            "/",
            "%41",
            "=",
            " ",
            "\u{c}",
            "\u{a0}",
            "\u{2003}",
            "\u{115f}",
            "\u{1160}",
            "\u{3164}",
            "\u{ffa0}",
            "\u{fe00}",
            "\u{fe0f}",
            "\u{e0100}",
            "\u{e01ef}",
        ] {
            invalid.push(format!("{}{suffix}", A.request_uri));
            let binding = Binding {
                client_id: &format!("id{suffix}"),
                ..BINDING
            };
            if !suffix.bytes().all(|b| b.is_ascii_graphic()) {
                assert!(matches!(
                    OAuthParRequestUriGuard::new(binding, POLICY, Checks),
                    Err(Denial::InvalidBinding)
                ));
            }
        }
        for uri in invalid {
            let request = Request {
                request_uri: &uri,
                ..A
            };
            assert_eq!(push(&mut g, request, 5, 0), Err(Denial::InvalidRequest));
            assert_eq!(consume(&mut g, request, 0), Err(Denial::InvalidRequest));
        }
        assert!(g.records.is_empty());
        for len in [22, 256] {
            let uri = format!("{REQUEST_URI_PREFIX}{}", "x".repeat(len));
            assert_eq!(
                push(
                    &mut g,
                    Request {
                        request_uri: &uri,
                        ..A
                    },
                    5,
                    0
                ),
                Ok(())
            );
        }
    }

    #[test]
    fn one_burn_per_handle_bound_to_owner_and_exact_redirect() {
        let mut g = guard();
        assert_eq!(consume(&mut g, A, 0), Err(Denial::InvalidRequest));
        for hash in [ZERO, [3; 32]] {
            assert_eq!(
                push(
                    &mut g,
                    Request {
                        redirect_uri_hash: hash,
                        ..A
                    },
                    5,
                    0
                ),
                Err(Denial::InvalidRequest)
            );
        }
        push(&mut g, A, 5, 0).unwrap();
        push(&mut g, B, 5, 0).unwrap();
        let other = Request {
            redirect_uri_hash: [2; 32],
            ..A
        };
        assert_eq!(push(&mut g, other, 60, 1), Err(Denial::Replay));
        assert_eq!(consume(&mut g, other, 1), Err(Denial::InvalidRequest));
        let owner = (admin().user.0, Generation(3));
        let changed = Admin {
            user: owner,
            admin: owner,
            ..admin()
        };
        assert_eq!(
            g.consume(&7, &changed, &LIVE, &A, 1),
            Err(Denial::InvalidRequest)
        );
        assert_eq!(consume(&mut g, A, 1), Ok(()));
        assert_eq!(consume(&mut g, A, 1), Err(Denial::Replay));
        assert_eq!(push(&mut g, A, 5, 2), Err(Denial::Replay));
        assert_eq!(consume(&mut g, other, 2), Err(Denial::InvalidRequest));
        assert_eq!(consume(&mut g, B, 4), Ok(()));
        assert_eq!(consume(&mut g, A, 5), Err(Denial::InvalidRequest));
        assert!(g.records.is_empty());
        assert_eq!(consume(&mut g, A, 1), Err(Denial::InvalidTime));
    }

    #[test]
    fn quarantine_preserves_redirect_withdrawal_without_spending_other_handles() {
        let mut g = guard();
        push(&mut g, A, 60, 0).unwrap();
        let removed = Request {
            redirect_uri_hash: [2; 32],
            ..B
        };
        push(&mut g, removed, 60, 0).unwrap();
        let mut paused = LIVE;
        paused.state = State::Quarantined;
        paused.policy.redirect_uri_hashes = &[[1; 32]];
        assert_eq!(
            g.consume(&7, &admin(), &paused, &A, 1),
            Err(Denial::Quarantined)
        );
        assert_eq!(consume(&mut g, removed, 2), Err(Denial::InvalidRequest));
        assert_eq!(push(&mut g, B, 60, 2), Err(Denial::Replay));
        assert_eq!(consume(&mut g, A, 2), Ok(()));
    }

    #[test]
    fn stale_policy_cannot_relax_either_cap_or_restore_removed_redirects() {
        let mut g = guard();
        push(&mut g, A, 60, 0).unwrap();
        let tight = Live {
            policy: Policy {
                max_pending: 1,
                max_ttl_secs: 5,
                redirect_uri_hashes: &[[1; 32]],
            },
            ..LIVE
        };
        // The authority update survives denial of the individual push.
        assert_eq!(
            g.push(&7, &admin(), &tight, &B, 5, 2),
            Err(Denial::Capacity)
        );
        assert_eq!(push(&mut g, B, 6, 3), Err(Denial::InvalidTime));
        assert_eq!(push(&mut g, B, 5, 4), Err(Denial::Capacity));
        assert_eq!(consume(&mut g, A, 5), Err(Denial::Replay));
        assert_eq!(push(&mut g, A, 5, 5), Err(Denial::Replay));
        let removed = Request {
            redirect_uri_hash: [2; 32],
            ..B
        };
        assert_eq!(push(&mut g, removed, 5, 5), Err(Denial::InvalidRequest));
        push(&mut g, B, 5, 5).unwrap();
        assert_eq!(consume(&mut g, B, 10), Err(Denial::InvalidRequest));
        assert_eq!(g.held_floor.max_pending, 1);
        assert_eq!(g.held_floor.max_ttl_secs, 5);
        assert_eq!(g.held_floor.redirects, [[1; 32]]);
    }

    #[test]
    fn removed_redirect_releases_its_slot_without_permitting_rebinding() {
        let mut g = guard();
        let removed = Request {
            redirect_uri_hash: [2; 32],
            ..A
        };
        push(&mut g, removed, 60, 0).unwrap();
        let narrow = Live {
            policy: Policy {
                max_pending: 1,
                redirect_uri_hashes: &[[1; 32], [3; 32]],
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(g.push(&7, &admin(), &narrow, &B, 10, 1), Ok(()));
        assert_eq!(g.held_floor.redirects, [[1; 32]]);
        assert_eq!(consume(&mut g, removed, 1), Err(Denial::InvalidRequest));
        assert_eq!(consume(&mut g, B, 1), Ok(()));
        assert_eq!(push(&mut g, A, 10, 1), Err(Denial::Replay));
    }

    #[test]
    fn disjoint_intersection_never_changes_floor_clock_or_replay_evidence() {
        let mut g = guard();
        push(&mut g, A, 60, 1).unwrap();
        let narrow = Live {
            policy: Policy {
                redirect_uri_hashes: &[[1; 32]],
                ..POLICY
            },
            ..LIVE
        };
        g.consume(&7, &admin(), &narrow, &A, 2).unwrap();
        let disjoint = Live {
            policy: Policy {
                max_ttl_secs: 1,
                max_pending: 1,
                redirect_uri_hashes: &[[2; 32]],
            },
            ..LIVE
        };
        assert_eq!(
            g.push(&7, &admin(), &disjoint, &B, 1, 100),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(
            g.consume(&7, &admin(), &disjoint, &A, 100),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(g.last_now, 2);
        assert_eq!(g.held_floor.max_pending, 2);
        assert_eq!(g.held_floor.max_ttl_secs, 60);
        assert_eq!(g.held_floor.redirects, [[1; 32]]);
        assert_eq!(consume(&mut g, A, 2), Err(Denial::Replay));
        assert_eq!(push(&mut g, B, 60, 2), Ok(()));
    }

    #[test]
    fn invalid_policy_and_clock_never_poison_pending_or_floors() {
        let mut g = guard();
        push(&mut g, A, 60, 1).unwrap();
        let tight = Policy {
            max_ttl_secs: 1,
            max_pending: 1,
            redirect_uri_hashes: &[[2; 32]],
        };
        for policy in [
            Policy {
                max_ttl_secs: 0,
                ..tight
            },
            Policy {
                max_ttl_secs: i64::MAX,
                ..tight
            },
            Policy {
                max_pending: 0,
                ..tight
            },
            Policy {
                max_pending: usize::MAX,
                ..tight
            },
            Policy {
                redirect_uri_hashes: &[],
                ..tight
            },
            Policy {
                redirect_uri_hashes: &[ZERO],
                ..tight
            },
            Policy {
                redirect_uri_hashes: &[[2; 32], [2; 32]],
                ..tight
            },
            Policy {
                redirect_uri_hashes: &[[2; 32]; MAX_REDIRECTS + 1],
                ..tight
            },
        ] {
            assert!(matches!(
                Guard::new(BINDING, policy, Checks),
                Err(Denial::InvalidPolicy)
            ));
            let live = Live { policy, ..LIVE };
            assert_eq!(
                g.consume(&7, &admin(), &live, &A, 100),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [-1, 0, MAX_NOW + 1, i64::MAX] {
            let live = Live {
                policy: tight,
                ..LIVE
            };
            assert_eq!(
                g.consume(&7, &admin(), &live, &A, now),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(g.last_now, 1);
        assert_eq!(g.held_floor.max_pending, 2);
        assert_eq!(g.held_floor.max_ttl_secs, 60);
        assert_eq!(g.held_floor.redirects, POLICY.redirect_uri_hashes);
        assert_eq!(consume(&mut g, A, 60), Ok(()));
        for ttl in [i64::MIN, 0, 61, i64::MAX] {
            assert_eq!(push(&mut g, B, ttl, 60), Err(Denial::InvalidTime));
        }
        assert_eq!(push(&mut g, B, 2, MAX_NOW - 1), Err(Denial::InvalidTime));
        assert_eq!(push(&mut g, B, 1, MAX_NOW - 1), Ok(()));
        assert_eq!(consume(&mut g, B, MAX_NOW), Err(Denial::InvalidRequest));
    }

    #[test]
    fn burned_rows_free_pending_capacity_but_still_obey_the_memory_bound() {
        let mut g = guard();
        for n in 0..MAX_RECORDS {
            let uri = format!("{REQUEST_URI_PREFIX}{n:022}");
            let request = Request {
                request_uri: &uri,
                ..A
            };
            push(&mut g, request, 10, 0).unwrap();
            consume(&mut g, request, 0).unwrap();
        }
        assert_eq!(push(&mut g, A, 10, 9), Err(Denial::Capacity));
        assert_eq!(push(&mut g, A, 10, 10), Ok(()));
        assert_eq!(g.records.len(), 1);
        assert_eq!(push(&mut g, B, 10, 9), Err(Denial::InvalidTime));
    }
}
