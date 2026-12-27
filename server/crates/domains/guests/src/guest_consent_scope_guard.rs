//! One process-local guard per immutable guest/app generation. Serialize issue,
//! use and lifecycle events together. Fan domain blocks out to affected bindings.
//! Restore durable fences before serving after restart. Replacements need a fresh
//! generation. The caller verifies the OAuth exchange and live guest entitlements.
//! Reducers own durable consent, revocation and audit. All times are Unix seconds.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_authz::scope_token_binding_guard::MAX_SCOPE_BYTES;
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

pub use setjoin_authz::delegated_consent_scope_guard::MAX_TTL_SECS;
const MAX_UTC_SECS: i64 = 253_402_300_799;

/// Exact guest capabilities eligible for self-service when policy permits.
pub const SELF_SERVICE: &[&str] = &["chat.read", "meet.join", "drive.preview"];
/// Policy cannot demote these scopes or add arbitrary RBAC permissions.
pub const ADMIN_ONLY: &[&str] = &[
    "chat.write",
    "drive.download",
    "drive.share",
    "offline_access",
];
pub const MAX_SCOPES: usize = SELF_SERVICE.len() + ADMIN_ONLY.len();

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub guest_id: ActorId,
    pub app_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Revoked,
    DomainBlocked,
}

/// Current intersection of tenant policy, app registration and guest rights.
/// The count limits individual requests and grants, independent of catalog size.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub app_id: i64,
    pub allowed_scopes: &'a [&'a str],
    pub max_scopes: usize,
    pub max_ttl_secs: i64,
    pub require_admin: bool,
}

/// Independently resolved lifecycle evidence. Supply even when policy is missing.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub policy: Option<Policy<'a>>,
}

#[derive(Clone, Copy)]
pub enum Operation<'a> {
    Issue {
        granted_scopes: &'a [&'a str],
        ttl_secs: i64,
    },
    Use,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    /// Resolve the app from the verified client and the guest from the session.
    pub binding: Binding,
    pub requested_scopes: &'a [&'a str],
    pub operation: Operation<'a>,
}

/// A live affirmative decision for this binding and scope set. Resolve the
/// signer's two principals from the same direct session. Never infer a decision
/// from role membership or a client-supplied approval flag.
pub struct AdminConsent<'a> {
    pub binding: Binding,
    pub scopes: &'a [&'a str],
    pub approved_at: i64,
    pub expires_at: i64,
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
}

/// Internal outcomes only. Map failures to a uniform external refusal.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    Revoked,
    DomainBlocked,
    Expired,
    InvalidTime,
    InvalidPolicy,
    InvalidTtl,
    InvalidScopes,
    AdminRequired,
    Capacity,
}

fn valid_generation(generation: Generation) -> bool {
    generation != Generation(0) && i64::try_from(generation.0).is_ok()
}

#[derive(Clone, Copy)]
struct Actor {
    id: ActorId,
    generation: Generation,
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            id: user.user(),
            generation: user.generation(),
            domain: user.domain_id(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, tenant_id: i64) -> Result<(), Denial> {
        if self.domain != Some(tenant_id)
            || !valid_generation(self.generation)
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn require_guest(self, binding: Binding) -> Result<(), Denial> {
        self.require_direct_user(binding.tenant_id)?;
        if !self.guest || self.id != binding.guest_id || self.generation != binding.generation {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

struct Approver<'a> {
    actor: Actor,
    admin: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
}

impl Approver<'_> {
    fn check(
        &self,
        binding: Binding,
        permitted: impl FnOnce(&str) -> bool,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        // Exact entry from admin-identity/src/roles.rs PERM_CLASSES.
        let (permission, expected) = ("approvals.manage", "security");
        let tenant = binding.tenant_id;
        self.actor.require_direct_user(tenant)?;
        if self.actor.guest
            || self.actor.id == binding.guest_id
            || self.admin != (self.actor.id, self.actor.generation)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || !permitted(permission)
            // Another assignment's reach cannot widen an OU-only permission.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[permission]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

// Keep only references to catalog constants. No request strings survive issue.
struct Scopes(Vec<&'static str>);

impl Scopes {
    fn parse(names: &[&str], limit: usize) -> Result<Self, Denial> {
        if names.is_empty() || names.len() > limit || names.len() > MAX_SCOPES {
            return Err(Denial::InvalidScopes);
        }
        let mut scopes = Vec::new();
        scopes
            .try_reserve(names.len())
            .map_err(|_| Denial::Capacity)?;
        for name in names {
            if name.len() > MAX_SCOPE_BYTES {
                return Err(Denial::InvalidScopes);
            }
            let known = SELF_SERVICE
                .iter()
                .chain(ADMIN_ONLY)
                .find(|s| *s == name)
                .ok_or(Denial::InvalidScopes)?;
            if scopes.contains(known) {
                return Err(Denial::InvalidScopes);
            }
            scopes.push(*known);
        }
        Ok(Self(scopes))
    }

    fn subset_of(&self, ceiling: &Self) -> bool {
        if self.0.len() > ceiling.0.len() {
            return false;
        }
        self.0.iter().all(|s| ceiling.0.contains(s))
    }

    fn needs_admin(&self) -> bool {
        self.0.iter().any(|s| ADMIN_ONLY.contains(s))
    }
}

impl Policy<'_> {
    fn validate(self, binding: Binding) -> Result<Scopes, Denial> {
        if self.tenant_id != binding.tenant_id
            || self.app_id != binding.app_id
            || !(1..=MAX_SCOPES).contains(&self.max_scopes)
            || !(1..=MAX_TTL_SECS).contains(&self.max_ttl_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        match Scopes::parse(self.allowed_scopes, MAX_SCOPES) {
            Err(Denial::InvalidScopes) => Err(Denial::InvalidPolicy),
            result => result,
        }
    }
}

struct Grant {
    scopes: Scopes,
    issued_at: i64,
    expires_at: i64,
    require_admin: bool,
}

impl Grant {
    fn check_approval(
        &self,
        binding: Binding,
        approval: Binding,
        scopes: &[&str],
        approved_at: i64,
        expires_at: i64,
    ) -> Result<(), Denial> {
        if approval != binding
            || !(0..=self.issued_at).contains(&approved_at)
            || !(self.expires_at..=MAX_UTC_SECS).contains(&expires_at)
            || !self.scopes.subset_of(&Scopes::parse(scopes, MAX_SCOPES)?)
        {
            return Err(Denial::AdminRequired);
        }
        Ok(())
    }
}

impl AdminConsent<'_> {
    fn check(self, binding: Binding, grant: &Grant) -> Result<(), Denial> {
        grant.check_approval(
            binding,
            self.binding,
            self.scopes,
            self.approved_at,
            self.expires_at,
        )?;
        let admin = self.admin;
        Approver {
            actor: self.user.into(),
            admin: (admin.actor(), admin.generation()),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        }
        .check(
            binding,
            |permission| admin.has_permission(permission),
            |keys| admin.global_any(keys),
        )
    }
}

pub struct GuestConsentScopeGuard {
    binding: Binding,
    grant: Option<Grant>,
    terminal: Option<Denial>,
    last_now: i64,
}

impl GuestConsentScopeGuard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.app_id <= 0 || !valid_generation(binding.generation) {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            grant: None,
            terminal: None,
            last_now: 0,
        })
    }

    /// Accept committed evidence without a request, principal, policy or clock.
    /// A foreign event can neither read nor change this binding's terminal state.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::Forbidden);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        match state {
            State::Revoked => self.retire(Denial::Revoked),
            State::DomainBlocked => self.retire(Denial::DomainBlocked),
            State::Quarantined => Err(Denial::Forbidden),
            State::Active => Ok(()),
        }
    }

    fn retire<T>(&mut self, reason: Denial) -> Result<T, Denial> {
        self.grant = None;
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Issue once or authorize one use. Returns the exclusive deadline. Supply
    /// fresh approval evidence on every check of a privileged grant.
    pub fn authorize(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        approval: Option<AdminConsent<'_>>,
        now: i64,
    ) -> Result<i64, Denial> {
        self.evaluate(
            live,
            request,
            now,
            || user.into(),
            |grant| {
                approval
                    .ok_or(Denial::AdminRequired)?
                    .check(live.binding, grant)
            },
        )
    }

    fn evaluate(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        actor: impl FnOnce() -> Actor,
        approve: impl FnOnce(&Grant) -> Result<(), Denial>,
    ) -> Result<i64, Denial> {
        self.observe(live.binding, live.state)?;
        if request.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        if !(self.last_now..=MAX_UTC_SECS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        actor().require_guest(self.binding)?;
        if self
            .grant
            .as_ref()
            .is_some_and(|grant| now >= grant.expires_at)
        {
            return self.retire(Denial::Expired);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        let allowed = policy.validate(self.binding)?;
        let requested = Scopes::parse(request.requested_scopes, policy.max_scopes)?;
        if !requested.subset_of(&allowed) {
            return Err(Denial::InvalidScopes);
        }

        let expires_at = match (&self.grant, request.operation) {
            (
                None,
                Operation::Issue {
                    granted_scopes,
                    ttl_secs,
                },
            ) => {
                if !(1..=policy.max_ttl_secs).contains(&ttl_secs) {
                    return Err(Denial::InvalidTtl);
                }
                let expires_at = now
                    .checked_add(ttl_secs)
                    .filter(|end| *end <= MAX_UTC_SECS)
                    .ok_or(Denial::InvalidTime)?;
                let scopes = Scopes::parse(granted_scopes, policy.max_scopes)?;
                if !scopes.subset_of(&requested) {
                    return Err(Denial::InvalidScopes);
                }
                // A narrowed grant cannot hide a privileged original request.
                let proposal = Grant {
                    require_admin: policy.require_admin || requested.needs_admin(),
                    scopes: requested,
                    issued_at: now,
                    expires_at,
                };
                if proposal.require_admin {
                    approve(&proposal)?;
                }
                self.grant = Some(Grant { scopes, ..proposal });
                expires_at
            }
            (Some(grant), Operation::Use) => {
                // Recheck the entire grant even for a narrower operation.
                if grant.scopes.0.len() > policy.max_scopes
                    || !grant.scopes.subset_of(&allowed)
                    || !requested.subset_of(&grant.scopes)
                {
                    return Err(Denial::InvalidScopes);
                }
                let ttl = grant
                    .expires_at
                    .checked_sub(grant.issued_at)
                    .ok_or(Denial::InvalidTime)?;
                if ttl > policy.max_ttl_secs {
                    return Err(Denial::InvalidTtl);
                }
                if grant.require_admin || policy.require_admin {
                    approve(grant)?;
                }
                grant.expires_at
            }
            _ => return Err(Denial::Forbidden),
        };
        self.last_now = now;
        Ok(expires_at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const READ: &[&str] = &["chat.read"];
    const BOTH: &[&str] = &["chat.read", "meet.join"];
    const RISK: &[&str] = &["chat.read", "offline_access"];

    fn id(n: i64) -> ActorId {
        ActorId::new(n).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            guest_id: id(9),
            app_id: 21,
            generation: Generation(4),
        }
    }

    fn foreign() -> [Binding; 4] {
        [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                guest_id: id(10),
                ..binding()
            },
            Binding {
                app_id: 22,
                ..binding()
            },
            Binding {
                generation: Generation(5),
                ..binding()
            },
        ]
    }

    fn guest() -> Actor {
        Actor {
            id: id(9),
            generation: Generation(4),
            domain: Some(7),
            guest: true,
            impersonated: false,
            agent: false,
        }
    }

    fn guard() -> GuestConsentScopeGuard {
        GuestConsentScopeGuard::new(binding()).unwrap()
    }

    fn policy() -> Policy<'static> {
        Policy {
            tenant_id: 7,
            app_id: 21,
            allowed_scopes: BOTH,
            max_scopes: 2,
            max_ttl_secs: 30,
            require_admin: false,
        }
    }

    fn live(policy: Policy<'_>) -> Live<'_> {
        Live {
            binding: binding(),
            state: State::Active,
            policy: Some(policy),
        }
    }

    fn issue<'a>(requested: &'a [&'a str], granted: &'a [&'a str], ttl: i64) -> Request<'a> {
        Request {
            binding: binding(),
            requested_scopes: requested,
            operation: Operation::Issue {
                granted_scopes: granted,
                ttl_secs: ttl,
            },
        }
    }

    fn access<'a>(scopes: &'a [&'a str]) -> Request<'a> {
        Request {
            binding: binding(),
            requested_scopes: scopes,
            operation: Operation::Use,
        }
    }

    fn no_approval(_: &Grant) -> Result<(), Denial> {
        Err(Denial::AdminRequired)
    }

    fn check(
        guard: &mut GuestConsentScopeGuard,
        policy: Policy<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<i64, Denial> {
        guard.evaluate(live(policy), request, now, guest, no_approval)
    }

    #[test]
    fn equal_and_narrower_sets_pass_but_neither_side_can_expand() {
        let mut g = guard();
        assert_eq!(
            check(&mut g, policy(), access(READ), 0),
            Err(Denial::Forbidden)
        );
        for req in [
            issue(READ, BOTH, 30),
            issue(READ, &["meet.join"], 30),
            issue(RISK, READ, 30),
            issue(&[], READ, 30),
            issue(BOTH, &[], 30),
            issue(&["chat.read", "chat.read"], READ, 30),
            issue(BOTH, &["chat.read", "chat.read"], 30),
        ] {
            assert_eq!(check(&mut g, policy(), req, 11), Err(Denial::InvalidScopes));
        }
        assert_eq!(
            check(
                &mut g,
                policy(),
                issue(BOTH, &["meet.join", "chat.read"], 30),
                0
            ),
            Ok(30)
        );
        assert_eq!(check(&mut g, policy(), access(BOTH), 1), Ok(30));
        assert_eq!(check(&mut g, policy(), access(READ), 2), Ok(30));
        assert_eq!(
            check(&mut g, policy(), issue(READ, READ, 30), 3),
            Err(Denial::Forbidden)
        );

        let mut g = guard();
        assert_eq!(check(&mut g, policy(), issue(BOTH, READ, 30), 0), Ok(30));
        assert_eq!(
            check(&mut g, policy(), access(BOTH), 1),
            Err(Denial::InvalidScopes)
        );
        assert_eq!(
            check(&mut g, policy(), access(&["meet.join"]), 1),
            Err(Denial::InvalidScopes)
        );
        assert_eq!(check(&mut g, policy(), access(READ), 1), Ok(30));
    }

    #[test]
    fn count_and_admin_floors_apply_before_narrowing() {
        let mut g = guard();
        let one = Policy {
            max_scopes: 1,
            ..policy()
        };
        assert_eq!(
            check(&mut g, one, issue(BOTH, READ, 1), 10),
            Err(Denial::InvalidScopes)
        );
        for scope in [
            "chat.write",
            "drive.download",
            "drive.share",
            "offline_access",
        ] {
            let scopes = &["chat.read", scope];
            let p = Policy {
                allowed_scopes: scopes,
                ..policy()
            };
            assert_eq!(
                check(&mut g, p, issue(scopes, READ, 1), 10),
                Err(Denial::AdminRequired)
            );
        }
        assert_eq!(check(&mut g, one, issue(READ, READ, 1), 0), Ok(1));
    }

    #[test]
    fn complete_grant_must_still_fit_live_limits() {
        let mut g = guard();
        assert_eq!(check(&mut g, policy(), issue(BOTH, BOTH, 30), 10), Ok(40));
        for p in [
            Policy {
                allowed_scopes: READ,
                ..policy()
            },
            Policy {
                max_scopes: 1,
                ..policy()
            },
        ] {
            assert_eq!(
                check(&mut g, p, access(READ), 12),
                Err(Denial::InvalidScopes)
            );
        }
        let short = Policy {
            max_ttl_secs: 29,
            ..policy()
        };
        assert_eq!(
            check(&mut g, short, access(READ), 12),
            Err(Denial::InvalidTtl)
        );
        let strict = Policy {
            require_admin: true,
            ..policy()
        };
        assert_eq!(
            check(&mut g, strict, access(READ), 12),
            Err(Denial::AdminRequired)
        );
        assert_eq!(g.last_now, 10);
    }

    #[test]
    fn exact_catalog_only_and_opaque_errors() {
        for bad in [
            "",
            "*",
            "Chat.read",
            "chat.read.more",
            "chat.read ",
            "chat.read\t",
            "chat.read\u{c}",
            "chat.read\u{a0}",
            "chat.read\u{115f}",
            "chat.read\u{1160}",
            "chat.read\u{3164}",
            "chat.read\u{ffa0}",
            "chat.read\u{fe0f}",
            "chat.read\u{e0100}",
            "chat.read\u{202e}",
            "users.impersonate",
            "guest@example.invalid",
            "private app",
            "private-token",
        ] {
            let scopes = &[bad];
            let result = check(&mut guard(), policy(), issue(scopes, scopes, 1), 0);
            assert_eq!(format!("{result:?}"), "Err(InvalidScopes)");
            let p = Policy {
                allowed_scopes: scopes,
                ..policy()
            };
            assert_eq!(
                check(&mut guard(), p, issue(READ, READ, 1), 0),
                Err(Denial::InvalidPolicy)
            );
        }
    }

    #[test]
    fn actor_and_binding_must_be_current_before_admin_lookup() {
        for bad in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                app_id: -1,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
            Binding {
                generation: Generation(u64::MAX),
                ..binding()
            },
        ] {
            assert!(matches!(
                GuestConsentScopeGuard::new(bad),
                Err(Denial::Forbidden)
            ));
        }
        let mut g = guard();
        let p = Policy {
            require_admin: true,
            ..policy()
        };
        for actor in [
            Actor {
                guest: false,
                ..guest()
            },
            Actor {
                generation: Generation(0),
                ..guest()
            },
            Actor {
                generation: Generation(3),
                ..guest()
            },
            Actor {
                id: id(10),
                ..guest()
            },
            Actor {
                domain: None,
                ..guest()
            },
            Actor {
                domain: Some(8),
                ..guest()
            },
            Actor {
                agent: true,
                ..guest()
            },
            Actor {
                impersonated: true,
                ..guest()
            },
        ] {
            assert_eq!(
                g.evaluate(live(p), issue(READ, READ, 1), 10, || actor, |_| panic!()),
                Err(Denial::Forbidden)
            );
        }
        for other in foreign() {
            let req = Request {
                binding: other,
                ..issue(READ, READ, 1)
            };
            assert_eq!(
                g.evaluate(live(p), req, 10, || panic!(), |_| panic!()),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(g.last_now, 0);
        assert!(g.grant.is_none());
    }

    #[test]
    fn matching_terminal_evidence_precedes_every_other_check_and_survives_replay() {
        for (state, reason) in [
            (State::Revoked, Denial::Revoked),
            (State::DomainBlocked, Denial::DomainBlocked),
        ] {
            let mut g = guard();
            for other in foreign() {
                assert_eq!(g.observe(other, state), Err(Denial::Forbidden));
            }
            assert_eq!(check(&mut g, policy(), issue(READ, READ, 10), 0), Ok(10));
            let evidence = Live {
                binding: binding(),
                state,
                policy: None,
            };
            let wrong = Request {
                binding: foreign()[0],
                ..access(&[])
            };
            assert_eq!(
                g.evaluate(evidence, wrong, -1, || panic!(), |_| panic!()),
                Err(reason)
            );
            assert!(g.grant.is_none());
            for other in foreign() {
                assert_eq!(g.observe(other, State::Active), Err(Denial::Forbidden));
            }
            assert_eq!(g.observe(binding(), State::Quarantined), Err(reason));
            assert_eq!(check(&mut g, policy(), access(READ), i64::MAX), Err(reason));
            assert_eq!(check(&mut g, policy(), access(READ), 1), Err(reason));
            let mut early = guard();
            assert_eq!(early.observe(binding(), state), Err(reason));
            assert_eq!(
                check(&mut early, policy(), issue(READ, READ, 1), 0),
                Err(reason)
            );
        }
    }

    #[test]
    fn quarantine_is_transient_and_expiry_is_exclusive_and_final() {
        let mut g = guard();
        assert_eq!(check(&mut g, policy(), issue(READ, READ, 10), 10), Ok(20));
        assert_eq!(
            g.observe(binding(), State::Quarantined),
            Err(Denial::Forbidden)
        );
        assert_eq!(check(&mut g, policy(), access(READ), 19), Ok(20));
        for now in [i64::MIN, -1, 18, i64::MAX] {
            assert_eq!(
                check(&mut g, policy(), access(READ), now),
                Err(Denial::InvalidTime)
            );
            assert_eq!(g.last_now, 19);
        }
        assert_eq!(check(&mut g, policy(), access(READ), 19), Ok(20));
        assert_eq!(
            check(&mut g, policy(), access(READ), 20),
            Err(Denial::Expired)
        );
        assert_eq!(
            check(&mut g, policy(), access(READ), 19),
            Err(Denial::Expired)
        );
        assert_eq!(
            check(&mut g, policy(), issue(READ, READ, 10), 21),
            Err(Denial::Expired)
        );
    }

    #[test]
    fn policy_and_clock_errors_never_commit_and_hard_limits_are_inclusive() {
        let mut g = guard();
        for p in [
            Policy {
                tenant_id: 8,
                ..policy()
            },
            Policy {
                app_id: 22,
                ..policy()
            },
            Policy {
                max_scopes: 0,
                ..policy()
            },
            Policy {
                max_scopes: MAX_SCOPES + 1,
                ..policy()
            },
            Policy {
                max_ttl_secs: 0,
                ..policy()
            },
            Policy {
                max_ttl_secs: MAX_TTL_SECS + 1,
                ..policy()
            },
            Policy {
                allowed_scopes: &[],
                ..policy()
            },
            Policy {
                allowed_scopes: &["chat.read", "chat.read"],
                ..policy()
            },
            Policy {
                allowed_scopes: &["chat.read"; MAX_SCOPES + 1],
                ..policy()
            },
        ] {
            assert_eq!(
                check(&mut g, p, issue(READ, READ, 1), 15),
                Err(Denial::InvalidPolicy)
            );
        }
        for ttl in [i64::MIN, 0, 31, i64::MAX] {
            assert_eq!(
                check(&mut g, policy(), issue(READ, READ, ttl), 15),
                Err(Denial::InvalidTtl)
            );
        }
        for now in [-1, i64::MAX, MAX_UTC_SECS] {
            assert_eq!(
                check(&mut g, policy(), issue(READ, READ, 1), now),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(g.last_now, 0);
        let all = [SELF_SERVICE, ADMIN_ONLY].concat();
        let p = Policy {
            allowed_scopes: &all,
            max_scopes: MAX_SCOPES,
            max_ttl_secs: MAX_TTL_SECS,
            ..policy()
        };
        let start = MAX_UTC_SECS - MAX_TTL_SECS;
        assert_eq!(
            g.evaluate(
                live(p),
                issue(&all, &all, MAX_TTL_SECS),
                start,
                guest,
                |_| Ok(())
            ),
            Ok(MAX_UTC_SECS)
        );
        let invalid = Policy {
            max_scopes: usize::MAX,
            ..p
        };
        assert_eq!(
            check(&mut g, invalid, access(READ), start + 10),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(g.last_now, start);
    }

    #[test]
    fn explicit_approval_covers_binding_scopes_and_lifetime_even_on_narrow_use() {
        let mut g = guard();
        let p = Policy {
            allowed_scopes: RISK,
            ..policy()
        };
        for granted in [RISK, READ] {
            assert_eq!(
                check(&mut g, p, issue(RISK, granted, 10), 10),
                Err(Denial::AdminRequired)
            );
        }
        let req = issue(RISK, RISK, 10);
        for other in foreign() {
            assert_eq!(
                g.evaluate(live(p), req, 10, guest, |grant| grant.check_approval(
                    binding(),
                    other,
                    RISK,
                    9,
                    20
                )),
                Err(Denial::AdminRequired)
            );
        }
        for (scopes, start, end) in [
            (READ, 9, 20),
            (RISK, -1, 20),
            (RISK, 11, 20),
            (RISK, 10, 19),
            (RISK, 9, i64::MAX),
        ] {
            assert_eq!(
                g.evaluate(live(p), req, 10, guest, |grant| grant.check_approval(
                    binding(),
                    binding(),
                    scopes,
                    start,
                    end
                )),
                Err(Denial::AdminRequired)
            );
        }
        assert_eq!(g.last_now, 0);
        let approve = |grant: &Grant| grant.check_approval(binding(), binding(), RISK, 10, 20);
        assert_eq!(g.evaluate(live(p), req, 10, guest, approve), Ok(20));
        assert_eq!(
            check(&mut g, p, access(READ), 11),
            Err(Denial::AdminRequired)
        );
        assert_eq!(
            g.evaluate(live(p), access(READ), 11, guest, approve),
            Ok(20)
        );

        let mut g = guard();
        let strict = Policy {
            require_admin: true,
            ..policy()
        };
        assert_eq!(
            g.evaluate(live(strict), issue(READ, READ, 10), 10, guest, approve),
            Ok(20)
        );
        assert_eq!(
            check(&mut g, policy(), access(READ), 11),
            Err(Denial::AdminRequired)
        );
    }

    #[test]
    fn approval_needs_direct_distinct_admin_exact_class_and_same_assignment_reach() {
        let security = BTreeSet::from(["security".to_owned()]);
        let admin = Actor {
            id: id(11),
            guest: false,
            ..guest()
        };
        let valid = Approver {
            actor: admin,
            admin: (admin.id, admin.generation),
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            classes: Some(&security),
        };
        let exact = |key: &str| key == "approvals.manage";
        let global = |keys: &[&str]| keys == ["approvals.manage"];
        assert_eq!(valid.check(binding(), exact, |_| false), Ok(()));
        for key in [
            "users.impersonate",
            "approvals.manage.extra",
            "approvals",
            "approvals.view",
        ] {
            assert_eq!(
                valid.check(binding(), |p| p == key, global),
                Err(Denial::Forbidden)
            );
        }
        for classes in [
            None,
            Some(BTreeSet::new()),
            Some(BTreeSet::from(["system".to_owned()])),
            Some(BTreeSet::from(["security".to_owned(), "audit".to_owned()])),
        ] {
            let invalid = Approver {
                classes: classes.as_ref(),
                ..valid
            };
            assert_eq!(
                invalid.check(binding(), |_| panic!(), |_| panic!()),
                Err(Denial::Forbidden)
            );
        }
        for invalid in [
            Approver { roles: 0, ..valid },
            Approver {
                unconfined: false,
                ..valid
            },
            Approver {
                admin_scope: Some(8),
                ..valid
            },
            Approver {
                admin: (id(12), admin.generation),
                ..valid
            },
            Approver {
                admin: (admin.id, Generation(0)),
                ..valid
            },
        ] {
            assert_eq!(
                invalid.check(binding(), exact, global),
                Err(Denial::Forbidden)
            );
        }
        for actor in [
            Actor { id: id(9), ..admin },
            Actor {
                guest: true,
                ..admin
            },
            Actor {
                agent: true,
                ..admin
            },
            Actor {
                impersonated: true,
                ..admin
            },
            Actor {
                domain: None,
                ..admin
            },
            Actor {
                domain: Some(8),
                ..admin
            },
            Actor {
                generation: Generation(0),
                ..admin
            },
        ] {
            let invalid = Approver {
                actor,
                admin: (actor.id, actor.generation),
                ..valid
            };
            assert_eq!(
                invalid.check(binding(), exact, global),
                Err(Denial::Forbidden)
            );
        }
        for scoped in [
            Approver { roles: 2, ..valid },
            Approver {
                admin_scope: None,
                ..valid
            },
        ] {
            assert_eq!(
                scoped.check(binding(), exact, |_| false),
                Err(Denial::Forbidden)
            );
            assert_eq!(scoped.check(binding(), exact, global), Ok(()));
        }
    }
}
