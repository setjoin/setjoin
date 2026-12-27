//! One eligible PIM assignment per generation. Serialize admission, use and
//! observation, persist terminal outcomes, and retire the binding on any role
//! change. Restore authoritative state before serving requests after restart.
//! The writer owns eligibility, single-use decisions, audit and target checks.
//! Justifications and tickets stay in its immutable request record.
#![forbid(unsafe_code)]

use crate::principals::{perm_sod_classes, AdminPrincipal, UserPrincipal};
use crate::scope_token_binding_guard::{MAX_SCOPES, MAX_SCOPE_BYTES};
use crate::step_up_amr_floor_guard as step_up;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

pub const MAX_TTL_SECS: i64 = 8 * 60 * 60;
pub const MAX_RENEWALS: u32 = 3;
const APPROVE: &str = "approvals.manage";
const MAX_ACTIVE_ROLES: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub user_id: ActorId,
    pub role_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_ttl_secs: i64,
    /// Zero disables renewal.
    pub max_renewals: u32,
}

#[derive(Clone, Copy)]
pub enum Status {
    /// The exact assignment is current, unconfined by OU, and scoped to
    /// this tenant or global. The session is active and eligible for step-up.
    Eligible,
    Ineligible,
    Revoked,
    Suspended,
}

/// Trusted live assignment and session eligibility, independent of the
/// request and available even when principal resolution fails.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub status: Status,
    pub policy: Policy,
}

/// The server issues a fresh positive ID for each immutable request.
#[derive(Clone, Copy)]
pub struct Request {
    pub request_id: i64,
    pub ttl_secs: i64,
    /// Zero activates, then successive renewals start at one.
    pub renewal: u32,
}

/// Current affirmative decision from the approval store. Resolve both
/// principals from the signer's session. Never accept request-supplied votes.
pub struct Approval<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
    pub operation_digest: [u8; 32],
}

pub struct Authorization<'a> {
    /// The subject's current governed roles, independently of the dormant
    /// assignment. Without sealed evidence of enforced SoD, fail closed.
    pub admin: &'a AdminPrincipal,
    pub approvals: [Approval<'a>; 2],
    /// Use the issuer's guard for this session and operation, including all
    /// prior session revocations. The proof carries the issuer's own digest.
    pub ceremony: &'a mut step_up::StepUpAmrFloorGuard,
    pub proof: step_up::Proof<'a>,
}

/// Internal reasons only. Present a uniform denial to clients.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    Forbidden,
    SodConflict,
    InvalidApproval,
    StepUpRequired,
    InvalidPolicy,
    InvalidTime,
    InvalidTtl,
    RenewalLimit,
    NotActive,
    Expired,
    Revoked,
    Suspended,
}

fn require_direct_user(user: &UserPrincipal, tenant: i64) -> Result<(), Denial> {
    if tenant <= 0
        || user.domain_id() != Some(tenant)
        || user.generation() == Generation(0)
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

// Use authz's exact mirror of PERM_CLASSES, including shared permissions.
// Unknown and unclassifiable permissions (users.impersonate) map to no class.
fn require_class(permission: &str, class: &str) -> Result<(), Denial> {
    if permission.len() > MAX_SCOPE_BYTES || !perm_sod_classes(permission).contains(&class) {
        return Err(Denial::SodConflict);
    }
    Ok(())
}

fn require_sod(
    enforced: bool,
    classes: &BTreeSet<String>,
    permissions: &BTreeSet<String>,
    class: &str,
) -> Result<(), Denial> {
    if !enforced || classes.len() != 1 || !classes.contains(class) || permissions.len() > MAX_SCOPES
    {
        return Err(Denial::SodConflict);
    }
    for permission in permissions {
        require_class(permission, class)?;
    }
    Ok(())
}

// A second, unrelated role can make the union look unconfined. Only a
// single unconfined domain role proves all of its permissions locally.
fn require_scope(
    tenant: i64,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    required: &[&str],
    global_any: impl Fn(&[&str]) -> bool,
) -> Result<(), Denial> {
    if admin_scope.is_some_and(|id| id != tenant)
        || !unconfined
        || !(1..=MAX_ACTIVE_ROLES).contains(&roles)
        || ((roles > 1 || admin_scope.is_none()) && required.iter().any(|&p| !global_any(&[p])))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn require_admin(
    tenant: i64,
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    class: &str,
    required: &[&str],
) -> Result<(), Denial> {
    require_direct_user(user, tenant)?;
    if (admin.actor(), admin.generation()) != (user.user(), user.generation())
        || admin.refused_for_scope(required)
    {
        return Err(Denial::Forbidden);
    }
    require_scope(
        tenant,
        admin.enforced_domain_scope(),
        admin.is_unconfined(),
        admin.role_group_ids().len(),
        required,
        |keys| admin.global_any(keys),
    )?;
    require_sod(
        admin.sod_enforced(),
        admin.active_sod_classes(),
        admin.permissions(),
        class,
    )?;
    for &permission in required {
        require_class(permission, class)?;
        if !admin.has_permission(permission) {
            return Err(Denial::Forbidden);
        }
    }
    Ok(())
}

type Decisions = [(ActorId, [u8; 32]); 2];

fn quorum(subject: ActorId, expected: [u8; 32], decisions: Decisions) -> Result<(), Denial> {
    let [(a, first), (b, second)] = decisions;
    let expected = CtOutput::<Sha256>::new(expected.into());
    if a == b
        || a == subject
        || b == subject
        || expected == CtOutput::new([0; 32].into())
        || expected != CtOutput::new(first.into())
        || expected != CtOutput::new(second.into())
    {
        return Err(Denial::InvalidApproval);
    }
    Ok(())
}

struct Window {
    started: i64,
    expires_at: i64,
    auth_time: i64,
    renewals: u32,
    ceiling: Policy,
}

/// Fixed space. The complete ordered role snapshot comes from the authority.
/// A dormant role is absent from the subject's active RBAC permissions until
/// activation. Each use must prove it has since become active.
pub struct ElevatedPimWindowGuard<'a> {
    binding: Binding,
    class: &'a str,
    permissions: &'a [&'a str],
    window: Option<Window>,
    terminal: Option<Denial>,
    last_now: i64,
}

impl<'a> ElevatedPimWindowGuard<'a> {
    pub fn new(
        binding: Binding,
        class: &'a str,
        permissions: &'a [&'a str],
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.role_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        if !(1..=MAX_SCOPES).contains(&permissions.len()) {
            return Err(Denial::SodConflict);
        }
        let mut remaining = permissions;
        while let Some((&permission, rest)) = remaining.split_first() {
            require_class(permission, class)?;
            if rest.contains(&permission) {
                return Err(Denial::SodConflict);
            }
            remaining = rest;
        }
        Ok(Self {
            binding,
            class,
            permissions,
            window: None,
            terminal: None,
            last_now: 0,
        })
    }

    /// Challenge for the issuer and both approvers. Numeric fields are fixed
    /// width. Validated catalog strings contain no NUL.
    pub fn operation_digest(&self, request: Request) -> Result<[u8; 32], Denial> {
        if request.request_id <= 0 || request.renewal > MAX_RENEWALS {
            return Err(Denial::InvalidBinding);
        }
        if !(1..=MAX_TTL_SECS).contains(&request.ttl_secs) {
            return Err(Denial::InvalidTtl);
        }
        let mut hash = Sha256::new();
        hash.update(b"setjoin.pim.v1\0");
        hash.update(self.binding.tenant_id.to_be_bytes());
        hash.update(self.binding.user_id.get().to_be_bytes());
        hash.update(self.binding.role_id.to_be_bytes());
        hash.update(self.binding.generation.0.to_be_bytes());
        hash.update(request.request_id.to_be_bytes());
        hash.update(request.renewal.to_be_bytes());
        hash.update(request.ttl_secs.to_be_bytes());
        hash.update(self.class.as_bytes());
        for permission in self.permissions {
            hash.update([0]);
            hash.update(permission.as_bytes());
        }
        Ok(hash.finalize().into())
    }

    /// A matching terminal event alone permanently fences this generation.
    /// Success here conveys no permission.
    pub fn observe(&mut self, binding: Binding, status: Status) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match status {
            Status::Eligible => return Ok(()),
            Status::Ineligible => return Err(Denial::Forbidden),
            Status::Revoked => Denial::Revoked,
            Status::Suspended => Denial::Suspended,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    fn preflight(&mut self, live: Live, now: i64) -> Result<(), Denial> {
        self.observe(live.binding, live.status)?;
        let policy = live.policy;
        if !(1..=MAX_TTL_SECS).contains(&policy.max_ttl_secs)
            || policy.max_renewals > MAX_RENEWALS
            || self.window.as_ref().is_some_and(|w| {
                policy.max_ttl_secs > w.ceiling.max_ttl_secs
                    || policy.max_renewals > w.ceiling.max_renewals
            })
        {
            return Err(Denial::InvalidPolicy);
        }
        if now < self.last_now || now.checked_add(step_up::MAX_AGE_SECS).is_none() {
            return Err(Denial::InvalidTime);
        }
        if let Some(w) = &self.window {
            let elapsed = now.checked_sub(w.started).ok_or(Denial::InvalidTime)?;
            if now >= w.expires_at || elapsed >= policy.max_ttl_secs {
                self.terminal = Some(Denial::Expired);
                return Err(Denial::Expired);
            }
            if w.renewals > policy.max_renewals {
                return Err(Denial::RenewalLimit);
            }
        }
        Ok(())
    }

    fn subject(&self, user: &UserPrincipal) -> Result<(), Denial> {
        require_direct_user(user, self.binding.tenant_id)?;
        if (user.user(), user.generation()) != (self.binding.user_id, self.binding.generation) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn require_role(&self, user: &UserPrincipal, admin: &AdminPrincipal) -> Result<(), Denial> {
        let active = self.window.is_some();
        let required = if active { self.permissions } else { &[] };
        require_admin(self.binding.tenant_id, user, admin, self.class, required)?;
        // Even before activation a domain restriction rules out global-only
        // permissions. Approval cannot widen the subject's existing scope.
        if (!active && admin.refused_for_scope(self.permissions))
            || active != admin.role_group_ids().contains(&self.binding.role_id)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    /// Activate or renew only with two fresh decisions and a fresh high
    /// assurance ceremony. Returns the exclusive deadline in Unix seconds.
    pub fn activate(
        &mut self,
        live: Live,
        request: Request,
        authorization: Authorization<'_>,
        now: i64,
    ) -> Result<i64, Denial> {
        let Authorization {
            admin,
            approvals,
            ceremony,
            proof,
        } = authorization;
        self.activate_with(live, request, ceremony, proof, now, |guard, user| {
            guard.require_role(user, admin)?;
            for approval in &approvals {
                require_admin(
                    guard.binding.tenant_id,
                    approval.user,
                    approval.admin,
                    "security",
                    &[APPROVE],
                )?;
            }
            Ok(approvals.map(|a| (a.user.user(), a.operation_digest)))
        })
    }

    fn activate_with(
        &mut self,
        live: Live,
        request: Request,
        ceremony: &mut step_up::StepUpAmrFloorGuard,
        proof: step_up::Proof<'_>,
        now: i64,
        verify_admins: impl FnOnce(&Self, &UserPrincipal) -> Result<Decisions, Denial>,
    ) -> Result<i64, Denial> {
        self.preflight(live, now)?;
        self.subject(proof.user)?;
        if now.checked_add(step_up::MAX_AGE_SECS).is_none() {
            return Err(Denial::InvalidTime);
        }
        let auth = proof.issued.authorized;
        let auth_time = auth.context().auth_time().ok_or(Denial::StepUpRequired)?;
        let window = self.propose(live.policy, request, now, auth_time)?;
        let digest = self.operation_digest(request)?;
        quorum(
            self.binding.user_id,
            digest,
            verify_admins(self, proof.user)?,
        )?;
        let operation = step_up::Binding::new(
            self.binding.tenant_id,
            self.binding.user_id,
            auth.token_id(),
            self.binding.generation,
            digest,
        )
        .map_err(|_| Denial::StepUpRequired)?;
        ceremony
            .check(
                &operation,
                step_up::SessionStatus::ActiveDirectUser,
                proof,
                step_up::Sensitivity::High,
                step_up::MAX_AGE_SECS,
                now,
            )
            .map_err(|_| Denial::StepUpRequired)?;
        let deadline = window.expires_at;
        self.window = Some(window);
        self.last_now = now;
        Ok(deadline)
    }

    fn propose(
        &self,
        policy: Policy,
        request: Request,
        now: i64,
        auth_time: i64,
    ) -> Result<Window, Denial> {
        if !(1..=policy.max_ttl_secs).contains(&request.ttl_secs) {
            return Err(Denial::InvalidTtl);
        }
        let expires_at = now
            .checked_add(request.ttl_secs)
            .ok_or(Denial::InvalidTime)?;
        let expected = if let Some(w) = &self.window {
            if auth_time <= w.auth_time {
                return Err(Denial::StepUpRequired);
            }
            if expires_at <= w.expires_at {
                return Err(Denial::InvalidTtl);
            }
            w.renewals.checked_add(1).ok_or(Denial::RenewalLimit)?
        } else {
            0
        };
        if request.renewal != expected || expected > policy.max_renewals {
            return Err(Denial::RenewalLimit);
        }
        Ok(Window {
            started: now,
            expires_at,
            auth_time,
            renewals: expected,
            ceiling: policy,
        })
    }

    /// Revalidate the entire elevated role before each use. The route still
    /// checks the exact target, requested permission and live resource scope.
    pub fn check(
        &mut self,
        live: Live,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        now: i64,
    ) -> Result<(), Denial> {
        self.preflight(live, now)?;
        self.subject(user)?;
        if self.window.is_none() {
            return Err(Denial::NotActive);
        }
        self.require_role(user, admin)?;
        if let Some(w) = &mut self.window {
            w.ceiling = live.policy;
        }
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{gates::SessionState, principals::AuditMeta, AuthContext, Authorized};
    use step_up::VerifiedFactor::{self, Passkey};

    type Guard = ElevatedPimWindowGuard<'static>;

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn live() -> Live {
        Live {
            binding: Binding {
                tenant_id: 7,
                user_id: actor(11),
                role_id: 5,
                generation: Generation(6),
            },
            status: Status::Eligible,
            policy: Policy {
                max_ttl_secs: 120,
                max_renewals: 2,
            },
        }
    }

    fn guard() -> Guard {
        Guard::new(live().binding, "system", &["users.create", "users.read"]).unwrap()
    }

    fn request(renewal: u32) -> Request {
        Request {
            request_id: 20 + i64::from(renewal),
            renewal,
            ttl_secs: 60,
        }
    }

    fn user() -> UserPrincipal {
        let b = live().binding;
        UserPrincipal::new(
            b.user_id,
            false,
            Some(b.tenant_id),
            Default::default(),
            Default::default(),
            b.generation,
            None,
            AuditMeta::new("", ""),
        )
    }

    fn session(time: i64) -> Authorized {
        Authorized::from_gate(
            AuthContext {
                guest: false,
                user_id: 11,
                email: String::new(),
                mailbox_id: 1,
                domain_scope: Some(7),
                admin: true,
                permissions: Vec::new(),
                roles: Vec::new(),
                auth_time: Some(time),
                actor_id: None,
                mailbox_blocked: false,
            },
            SessionState::default(),
            time,
            "test-session".into(),
            String::new(),
            "aal2".into(),
            vec!["hwk".into()],
            String::new(),
        )
    }

    // Only admin minting requires a database. Feed the two verified signer
    // identities at that boundary and exercise the real session ceremony.
    fn attempt(
        guard: &mut Guard,
        live: Live,
        request: Request,
        now: i64,
        auth: &Authorized,
        factor: VerifiedFactor,
        issued: [u8; 32],
    ) -> Result<i64, Denial> {
        let b = guard.binding;
        let digest = guard.operation_digest(request).unwrap();
        let operation = step_up::Binding::new(
            b.tenant_id,
            b.user_id,
            auth.token_id(),
            b.generation,
            digest,
        )
        .unwrap();
        let proof = step_up::Proof {
            user: &user(),
            issued: step_up::StepUpEvidence {
                authorized: auth,
                tenant_id: b.tenant_id,
                generation: b.generation.0,
                factor,
            },
            operation_digest: issued,
        };
        guard.activate_with(
            live,
            request,
            &mut step_up::StepUpAmrFloorGuard::new(operation),
            proof,
            now,
            |_, _| Ok([(actor(12), digest), (actor(13), digest)]),
        )
    }

    fn activate(g: &mut Guard, live: Live, renewal: u32, now: i64) -> Result<i64, Denial> {
        let r = request(renewal);
        let digest = g.operation_digest(r).unwrap();
        attempt(g, live, r, now, &session(now), Passkey, digest)
    }

    #[test]
    fn validates_binding_and_sealed_direct_membership() {
        let b = live().binding;
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding { role_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(
                Guard::new(invalid, "system", &["users.read"]).err(),
                Some(Denial::InvalidBinding)
            );
        }
        let g = guard();
        assert_eq!(g.subject(&user()), Ok(()));
        let principal = |id, domain, generation, guest, impersonator| {
            UserPrincipal::new(
                id,
                guest,
                domain,
                Default::default(),
                Default::default(),
                generation,
                impersonator,
                AuditMeta::new("", ""),
            )
        };
        for invalid in [
            principal(actor(12), Some(7), b.generation, false, None),
            principal(b.user_id, None, b.generation, false, None),
            principal(b.user_id, Some(8), b.generation, false, None),
            principal(b.user_id, Some(7), Generation(0), false, None),
            principal(b.user_id, Some(7), Generation(5), false, None),
            principal(b.user_id, Some(7), b.generation, true, None),
            principal(b.user_id, Some(7), b.generation, false, Some(actor(9))),
            user().with_agent_grant_id(Some(String::new())),
        ] {
            assert_eq!(g.subject(&invalid), Err(Denial::Forbidden));
        }
    }

    #[test]
    fn exact_classes_cover_shared_permissions_but_never_impersonation() {
        for class in ["system", "security", "audit"] {
            assert!(Guard::new(live().binding, class, &["users.read"]).is_ok());
            for key in [
                "users.impersonate",
                "users.read.all",
                "Users.read",
                "users.*",
                "users",
                "",
            ] {
                assert_eq!(require_class(key, class), Err(Denial::SodConflict));
            }
        }
        assert_eq!(
            require_class("compliance.read", "system"),
            Err(Denial::SodConflict)
        );
        assert_eq!(require_class("approvals.manage", "security"), Ok(()));
        assert_eq!(
            require_class("users.read", "security.extra"),
            Err(Denial::SodConflict)
        );
        for keys in [
            &[][..],
            &["users.read", "users.read"],
            &["users.create", "users.suspend"],
            &["users.read"; MAX_SCOPES + 1],
        ] {
            assert!(matches!(
                Guard::new(live().binding, "system", keys),
                Err(Denial::SodConflict)
            ));
        }
    }

    #[test]
    fn disabled_sod_and_mislabeled_or_mixed_active_roles_fail_closed() {
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from([APPROVE.into(), "users.read".into()]);
        assert_eq!(
            require_sod(true, &classes, &permissions, "security"),
            Ok(())
        );
        let conflict = Err(Denial::SodConflict);
        assert_eq!(
            require_sod(false, &classes, &permissions, "security"),
            conflict
        );
        assert_eq!(
            require_sod(true, &classes, &permissions, "system"),
            conflict
        );
        for invalid in [
            BTreeSet::new(),
            BTreeSet::from(["security".into(), "audit".into()]),
        ] {
            assert_eq!(
                require_sod(true, &invalid, &permissions, "security"),
                conflict
            );
        }
        for key in ["users.create", "users.impersonate", "approvals.manage.more"] {
            let mixed = BTreeSet::from([APPROVE.into(), key.into()]);
            assert_eq!(require_sod(true, &classes, &mixed, "security"), conflict);
        }
    }

    #[test]
    fn a_second_role_cannot_lend_an_ou_permission_global_reach() {
        let keys = &["approvals.view", APPROVE];
        let check = |scope, free, count, global: &[&str]| {
            require_scope(7, scope, free, count, keys, |wanted| {
                wanted.iter().any(|p| global.contains(p))
            })
        };
        assert_eq!(check(Some(7), true, 1, &[]), Ok(()));
        assert_eq!(check(Some(7), true, 2, keys), Ok(()));
        assert_eq!(check(None, true, 1, keys), Ok(()));
        for denied in [
            check(Some(8), true, 1, keys),
            check(Some(7), false, 1, keys),
            check(Some(7), true, 0, keys),
            check(None, true, 1, &[]),
            check(Some(7), true, 2, &["approvals.view"]),
            check(None, true, 2, &[APPROVE]),
        ] {
            assert_eq!(denied, Err(Denial::Forbidden));
        }
    }

    #[test]
    fn exact_quorum_binds_both_independent_votes_to_the_complete_operation() {
        let g = guard();
        let r = request(0);
        let d = g.operation_digest(r).unwrap();
        let a = (actor(12), d);
        let b = (actor(13), d);
        let subject = g.binding.user_id;
        assert_eq!(quorum(subject, d, [a, b]), Ok(()));
        for votes in [
            [a, a],
            [(subject, d), b],
            [a, (subject, d)],
            [(a.0, [0; 32]), b],
        ] {
            assert_eq!(quorum(subject, d, votes), Err(Denial::InvalidApproval));
        }
        for changed in [
            g.operation_digest(Request {
                request_id: 21,
                ..r
            }),
            g.operation_digest(Request { renewal: 1, ..r }),
            g.operation_digest(Request { ttl_secs: 61, ..r }),
            Guard::new(
                Binding {
                    role_id: 6,
                    ..g.binding
                },
                "system",
                g.permissions,
            )
            .unwrap()
            .operation_digest(r),
            Guard::new(g.binding, "system", &["users.read"])
                .unwrap()
                .operation_digest(r),
        ] {
            assert_eq!(
                quorum(subject, d, [a, (b.0, changed.unwrap())]),
                Err(Denial::InvalidApproval)
            );
        }
        assert_eq!(
            g.operation_digest(Request { request_id: 0, ..r }),
            Err(Denial::InvalidBinding)
        );
    }

    #[test]
    fn step_up_requires_a_fresh_matching_high_assurance_ceremony() {
        let mut g = guard();
        let r = request(0);
        let d = g.operation_digest(r).unwrap();
        let mut weak = session(100);
        weak.acr = "aal1".into();
        let mut generic = session(100);
        generic.amr = vec!["mfa".into()];
        for (auth, factor, issued) in [
            (weak, Passkey, d),
            (generic, Passkey, d),
            (session(100), VerifiedFactor::Unconfirmed, d),
            (session(100), VerifiedFactor::Totp, d),
            (session(401), Passkey, d),
            (session(100), Passkey, [0; 32]),
            (
                session(100),
                Passkey,
                g.operation_digest(request(1)).unwrap(),
            ),
            (session(99), Passkey, d),
        ] {
            let result = attempt(&mut g, live(), r, 399, &auth, factor, issued);
            assert_eq!(result, Err(Denial::StepUpRequired));
            assert!(g.window.is_none());
            assert_eq!(g.last_now, 0);
        }
        assert_eq!(
            attempt(&mut g, live(), r, 399, &session(100), Passkey, d),
            Ok(459)
        );
    }

    #[test]
    fn renewals_require_fresh_proof_consecutive_rounds_and_exclusive_expiry() {
        let mut g = guard();
        assert_eq!(activate(&mut g, live(), 0, 100), Ok(160));
        let next = request(1);
        let d = g.operation_digest(next).unwrap();
        assert_eq!(
            attempt(&mut g, live(), next, 101, &session(100), Passkey, d),
            Err(Denial::StepUpRequired)
        );
        for round in [0, 2] {
            assert_eq!(
                activate(&mut g, live(), round, 110),
                Err(Denial::RenewalLimit)
            );
        }
        assert_eq!(activate(&mut g, live(), 1, 110), Ok(170));
        assert_eq!(activate(&mut g, live(), 2, 109), Err(Denial::InvalidTime));
        assert_eq!(activate(&mut g, live(), 2, 169), Ok(229));
        assert_eq!(activate(&mut g, live(), 3, 170), Err(Denial::RenewalLimit));
        assert_eq!(g.last_now, 169);
        assert_eq!(activate(&mut g, live(), 3, 229), Err(Denial::Expired));
        assert_eq!(g.preflight(live(), 170), Err(Denial::Expired));
    }

    #[test]
    fn invalid_policy_does_not_move_time_or_change_the_window() {
        let mut g = guard();
        let mut l = live();
        assert_eq!(activate(&mut g, l, 0, 100), Ok(160));
        for (ttl, cap) in [
            (0, 2),
            (-1, 1),
            (MAX_TTL_SECS + 1, 1),
            (60, MAX_RENEWALS + 1),
            (121, 2),
            (120, 3),
        ] {
            l.policy = Policy {
                max_ttl_secs: ttl,
                max_renewals: cap,
            };
            assert_eq!(g.preflight(l, i64::MAX), Err(Denial::InvalidPolicy));
            assert_eq!(g.last_now, 100);
            assert_eq!(g.preflight(live(), 101), Ok(()));
        }
        l.policy = Policy {
            max_ttl_secs: 55,
            max_renewals: 0,
        };
        assert_eq!(g.preflight(l, 154), Ok(()));
        assert_eq!(g.preflight(l, 155), Err(Denial::Expired));
        assert_eq!(g.preflight(live(), 101), Err(Denial::Expired));
    }

    #[test]
    fn rejects_out_of_range_time_ttl_and_disabled_renewals_without_clamping() {
        let mut g = guard();
        let mut l = live();
        assert_eq!(g.preflight(l, -1), Err(Denial::InvalidTime));
        assert_eq!(g.preflight(l, 0), Ok(()));
        for ttl_secs in [0, -1, 121, i64::MAX] {
            let r = Request {
                ttl_secs,
                ..request(0)
            };
            assert_eq!(
                g.propose(l.policy, r, 100, 100).err(),
                Some(Denial::InvalidTtl)
            );
        }
        assert_eq!(activate(&mut g, l, 0, i64::MAX), Err(Denial::InvalidTime));
        let mut long = l;
        long.policy.max_ttl_secs = MAX_TTL_SECS;
        let max = Request {
            ttl_secs: MAX_TTL_SECS,
            ..request(0)
        };
        let d = g.operation_digest(max).unwrap();
        let now = i64::MAX - MAX_TTL_SECS;
        assert_eq!(
            attempt(&mut g, long, max, now + 1, &session(now), Passkey, d),
            Err(Denial::InvalidTime)
        );
        assert_eq!(
            attempt(&mut guard(), long, max, now, &session(now), Passkey, d),
            Ok(i64::MAX)
        );
        assert_eq!(g.last_now, 0);
        l.policy.max_renewals = 0;
        assert_eq!(activate(&mut g, l, 0, 100), Ok(160));
        assert_eq!(activate(&mut g, l, 1, 110), Err(Denial::RenewalLimit));
    }

    #[test]
    fn only_matching_bindings_can_read_or_set_terminal_state() {
        let mut g = guard();
        let b = g.binding;
        let others = [
            Binding { tenant_id: 8, ..b },
            Binding {
                user_id: actor(12),
                ..b
            },
            Binding { role_id: 6, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                generation: Generation(7),
                ..b
            },
        ];
        for other in others {
            assert_eq!(g.observe(other, Status::Revoked), Err(Denial::WrongBinding));
        }
        assert_eq!(g.observe(b, Status::Ineligible), Err(Denial::Forbidden));
        assert_eq!(g.observe(b, Status::Eligible), Ok(()));
        assert_eq!(g.observe(b, Status::Suspended), Err(Denial::Suspended));
        for other in others {
            assert_eq!(
                g.observe(other, Status::Eligible),
                Err(Denial::WrongBinding)
            );
        }
        assert_eq!(activate(&mut g, live(), 0, 100), Err(Denial::Suspended));
    }

    #[test]
    fn terminal_evidence_wins_before_clock_policy_and_proof_validation() {
        for (status, denial) in [
            (Status::Revoked, Denial::Revoked),
            (Status::Suspended, Denial::Suspended),
        ] {
            let mut g = guard();
            assert_eq!(activate(&mut g, live(), 0, 100), Ok(160));
            let mut l = Live { status, ..live() };
            l.policy.max_ttl_secs = 0;
            assert_eq!(activate(&mut g, l, 1, -1), Err(denial));
            for stale in [
                Status::Ineligible,
                Status::Eligible,
                Status::Revoked,
                Status::Suspended,
            ] {
                assert_eq!(g.observe(l.binding, stale), Err(denial));
            }
            assert_eq!(g.preflight(live(), -1), Err(denial));
            assert_eq!(g.preflight(live(), 101), Err(denial));
        }
    }
}
