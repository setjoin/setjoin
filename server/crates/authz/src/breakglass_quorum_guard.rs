//! Keep one guard per immutable session/role binding and one shared cooldown
//! table per tenant. Serialize checks with use and revocation. The writer must
//! persist decisions (including terminal denials), consume approvals once,
//! enforce target eligibility and audit atomically. Never recreate a binding
//! after state loss. Use trusted Unix seconds and fresh server-side evidence.
#![forbid(unsafe_code)]

use crate::principals::{perm_sod_classes, AdminPrincipal, UserPrincipal};
use crate::scope_token_binding_guard::{MAX_SCOPES, MAX_SCOPE_BYTES};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use subtle::ConstantTimeEq;

pub const MAX_TTL_SECS: i64 = 4 * 60 * 60;
pub const MAX_COOLDOWN_SECS: i64 = 86_400;
pub const MAX_REASON_BYTES: usize = 512;
pub const MAX_REQUESTERS: usize = 4096;
// Same UTC ceiling as the delegated consent guard.
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_ACTIVE_ROLES: usize = 256;
const MANAGE: &str = "roles.manage";
const APPROVE: &str = "approvals.manage";

/// Internal outcomes only. Return a uniform refusal to clients.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    Forbidden,
    InvalidQuorum,
    InvalidPolicy,
    InvalidReason,
    InvalidTtl,
    InvalidClock,
    Capacity,
    Cooldown,
    AlreadyActive,
    Inactive,
    Expired,
    Revoked,
    Compromised,
}

/// Resolve the requester from the session owner and the role from the same
/// tenant. No raw session identifier survives construction.
#[derive(Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    target_role_id: i64,
    session_id: CtOutput<Sha256>,
    generation: Generation,
    requester: ActorId,
}

impl Binding {
    pub fn new(
        tenant_id: i64,
        target_role_id: i64,
        session_id: [u8; 16],
        generation: Generation,
        requester: ActorId,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0
            || target_role_id <= 0
            || generation == Generation(0)
            || bool::from(session_id.ct_eq(&[0; 16]))
        {
            return Err(Denial::InvalidBinding);
        }
        let session_id = CtOutput::<Sha256>::new(Sha256::digest(session_id));
        if session_id == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            target_role_id,
            session_id,
            generation,
            requester,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_ttl_secs: i64,
    /// Quiet period following the original exclusive expiration.
    pub cooldown_secs: i64,
}

#[derive(Clone, Copy)]
pub enum Status {
    Eligible,
    Ineligible,
    Revoked,
    Compromised,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: Status,
    pub policy: Policy,
    /// Complete current role permissions in stable order.
    pub permissions: &'a [&'a str],
}

/// The exact proposal presented to a signer. Only reason and TTL may
/// originate from the client.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Request<'a> {
    pub binding: &'a Binding,
    pub permissions: &'a [&'a str],
    pub ttl_secs: i64,
    pub reason: &'a str,
}

/// Supply a verified affirmative decision from this signer's own session.
pub struct Decision<'a> {
    pub request: Request<'a>,
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
}

pub struct Quorum<'a> {
    pub requester: Decision<'a>,
    pub approvals: [Decision<'a>; 2],
}

fn require_direct_user(user: &UserPrincipal, tenant_id: i64) -> Result<(), Denial> {
    if user.domain_id() != Some(tenant_id)
        || user.generation() == Generation(0)
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

struct Authority<'a> {
    identity: (ActorId, Generation),
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

fn security_permission(key: &str) -> bool {
    key.len() <= MAX_SCOPE_BYTES && perm_sod_classes(key).contains(&"security")
}

impl Authority<'_> {
    fn verify(
        &self,
        user: &UserPrincipal,
        tenant: i64,
        permission: &str,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        require_direct_user(user, tenant)?;
        // Authz's exact mirror of PERM_CLASSES. No wildcard or no-class grant.
        let &[expected] = perm_sod_classes(permission) else {
            return Err(Denial::Forbidden);
        };
        if self.identity != (user.user(), user.generation())
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || !(1..=MAX_ACTIVE_ROLES).contains(&self.roles)
            || expected != "security"
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > MAX_SCOPES
            || !self.permissions.iter().all(|key| security_permission(key))
            || !self.permissions.contains(permission)
            // A second unrestricted role must not lift an OU-only permission.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[permission]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn authorize(
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    tenant: i64,
    permission: &str,
) -> Result<(), Denial> {
    Authority {
        identity: (admin.actor(), admin.generation()),
        admin_scope: admin.enforced_domain_scope(),
        unconfined: admin.is_unconfined(),
        roles: admin.role_group_ids().len(),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .verify(user, tenant, permission, |keys| admin.global_any(keys))
}

fn require_owner(binding: &Binding, user: &UserPrincipal) -> Result<(), Denial> {
    if user.user() != binding.requester || user.generation() != binding.generation {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn require_quorum(
    request: Request<'_>,
    approvals: [(ActorId, Request<'_>); 2],
) -> Result<(), Denial> {
    let [(a, first), (b, second)] = approvals;
    if a == b
        || a == request.binding.requester
        || b == request.binding.requester
        || first != request
        || second != request
    {
        return Err(Denial::InvalidQuorum);
    }
    Ok(())
}

impl Quorum<'_> {
    fn verify(self) -> Result<(), Denial> {
        let signer = self.requester;
        let binding = signer.request.binding;
        require_owner(binding, signer.user)?;
        let [a, b] = self.approvals;
        require_quorum(
            signer.request,
            [(a.user.user(), a.request), (b.user.user(), b.request)],
        )?;
        authorize(signer.user, signer.admin, binding.tenant_id, MANAGE)?;
        for approval in [a, b] {
            authorize(approval.user, approval.admin, binding.tenant_id, APPROVE)?;
        }
        Ok(())
    }
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

fn validate_reason(reason: &str) -> Result<(), Denial> {
    if !(1..=MAX_REASON_BYTES).contains(&reason.len())
        || reason.trim() != reason
        || reason.chars().any(forbidden)
        || !reason.chars().any(char::is_alphanumeric)
    {
        return Err(Denial::InvalidReason);
    }
    Ok(())
}

// Bind the exact approved role contents without retaining permission strings.
// Canonical permission keys cannot contain the NUL separator.
fn role_digest(mut permissions: &[&str]) -> Result<CtOutput<Sha256>, Denial> {
    if !(1..=MAX_SCOPES).contains(&permissions.len()) {
        return Err(Denial::Forbidden);
    }
    let mut hash = Sha256::new();
    while let Some((key, rest)) = permissions.split_first() {
        if !security_permission(key) || rest.contains(key) {
            return Err(Denial::Forbidden);
        }
        hash.update(key.as_bytes());
        hash.update([0]);
        permissions = rest;
    }
    let digest = CtOutput::<Sha256>::new(hash.finalize());
    if digest == CtOutput::new([0; 32].into()) {
        return Err(Denial::Forbidden);
    }
    Ok(digest)
}

/// Share across all roles, sessions and generations for this tenant.
/// Terminal bindings never occupy a separate slot here.
pub struct Cooldowns {
    tenant_id: i64,
    last_now: i64,
    until: HashMap<ActorId, i64>,
}

impl Cooldowns {
    pub fn new(tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            last_now: 0,
            until: HashMap::new(),
        })
    }

    fn record(&mut self, requester: ActorId, now: i64, until: i64) -> Result<(), Denial> {
        if self.until.get(&requester).is_some_and(|end| now < *end) {
            return Err(Denial::Cooldown);
        }
        // Reclaim before applying the cap. Never evict an unexpired fence.
        if self.until.len() >= MAX_REQUESTERS {
            self.until.retain(|_, end| now < *end);
            if self.until.len() >= MAX_REQUESTERS {
                return Err(Denial::Capacity);
            }
        }
        self.until.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.until.insert(requester, until);
        self.last_now = now;
        Ok(())
    }
}

enum Phase {
    Ready,
    Active {
        started_at: i64,
        expires_at: i64,
        role: CtOutput<Sha256>,
    },
    Closed(Denial),
}

pub struct Guard {
    binding: Binding,
    last_now: i64,
    phase: Phase,
}

impl Guard {
    pub fn new(binding: Binding) -> Self {
        Self {
            binding,
            last_now: 0,
            phase: Phase::Ready,
        }
    }

    /// Clockless authority event. A successful observation grants no access.
    pub fn observe(&mut self, binding: &Binding, status: Status) -> Result<(), Denial> {
        if binding != &self.binding {
            return Err(Denial::WrongBinding);
        }
        if let Phase::Closed(reason) = self.phase {
            return Err(reason);
        }
        let reason = match status {
            Status::Eligible => return Ok(()),
            Status::Ineligible => return Err(Denial::Forbidden),
            Status::Revoked => Denial::Revoked,
            Status::Compromised => Denial::Compromised,
        };
        self.phase = Phase::Closed(reason);
        Err(reason)
    }

    /// Returns the effective deadline for an active elevation, or None
    /// for a fresh binding. Commit a tighter deadline only after admission.
    fn validate(&mut self, live: Live<'_>, now: i64) -> Result<Option<i64>, Denial> {
        self.observe(live.binding, live.status)?;
        let policy = live.policy;
        if policy.tenant_id != self.binding.tenant_id {
            return Err(Denial::WrongBinding);
        }
        if !(1..=MAX_TTL_SECS).contains(&policy.max_ttl_secs)
            || !(1..=MAX_COOLDOWN_SECS).contains(&policy.cooldown_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        // A repeat activation at the deadline must also prevent rollback.
        if let Phase::Active {
            started_at,
            expires_at,
            ..
        } = self.phase
        {
            let limit = started_at
                .checked_add(policy.max_ttl_secs)
                .ok_or(Denial::InvalidClock)?;
            let deadline = expires_at.min(limit);
            if now >= deadline {
                self.phase = Phase::Closed(Denial::Expired);
                return Err(Denial::Expired);
            }
            return Ok(Some(deadline));
        }
        Ok(None)
    }

    /// Returns the exclusive deadline. Recheck live access before each use.
    pub fn activate(
        &mut self,
        live: Live<'_>,
        quorum: Quorum<'_>,
        cooldowns: &mut Cooldowns,
        now: i64,
    ) -> Result<i64, Denial> {
        self.activate_with(live, quorum.requester.request, cooldowns, now, || {
            quorum.verify()
        })
    }

    fn activate_with(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        cooldowns: &mut Cooldowns,
        now: i64,
        verify: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<i64, Denial> {
        let active = self.validate(live, now)?;
        if cooldowns.tenant_id != self.binding.tenant_id || request.binding != live.binding {
            return Err(Denial::WrongBinding);
        }
        if active.is_some() {
            return Err(Denial::AlreadyActive);
        }
        if !(1..=live.policy.max_ttl_secs).contains(&request.ttl_secs) {
            return Err(Denial::InvalidTtl);
        }
        if now < cooldowns.last_now {
            return Err(Denial::InvalidClock);
        }
        let expires_at = now
            .checked_add(request.ttl_secs)
            .ok_or(Denial::InvalidClock)?;
        let until = expires_at
            .checked_add(live.policy.cooldown_secs)
            .filter(|end| *end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        validate_reason(request.reason)?;
        let role = role_digest(live.permissions)?;
        if request.permissions != live.permissions {
            return Err(Denial::InvalidQuorum);
        }
        verify()?;
        cooldowns.record(self.binding.requester, now, until)?;
        self.phase = Phase::Active {
            started_at: now,
            expires_at,
            role,
        };
        self.last_now = now;
        Ok(expires_at)
    }

    pub fn check(
        &mut self,
        live: Live<'_>,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_with(live, now, || {
            require_owner(live.binding, user)?;
            authorize(user, admin, live.binding.tenant_id, MANAGE)
        })
    }

    fn check_with(
        &mut self,
        live: Live<'_>,
        now: i64,
        verify: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        let deadline = self.validate(live, now)?.ok_or(Denial::Inactive)?;
        let Phase::Active {
            expires_at, role, ..
        } = &mut self.phase
        else {
            return Err(Denial::Inactive);
        };
        if role_digest(live.permissions)? != *role {
            return Err(Denial::Forbidden);
        }
        verify()?;
        *expires_at = deadline;
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::principals::AuditMeta;
    use Denial::*;

    const POLICY: Policy = Policy {
        tenant_id: 7,
        max_ttl_secs: 60,
        cooldown_secs: 10,
    };
    const ROLE: &[&str] = &["security.write", "users.read"];

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn binding() -> Binding {
        Binding::new(7, 12, [3; 16], Generation(4), actor(11)).unwrap()
    }

    fn live(binding: &Binding) -> Live<'_> {
        Live {
            binding,
            status: Status::Eligible,
            policy: POLICY,
            permissions: ROLE,
        }
    }

    fn request(binding: &Binding) -> Request<'_> {
        Request {
            binding,
            ttl_secs: 60,
            reason: "Recover access",
            permissions: ROLE,
        }
    }

    fn user() -> UserPrincipal {
        UserPrincipal::new(
            actor(11),
            false,
            Some(7),
            Default::default(),
            BTreeSet::new(),
            Generation(4),
            None,
            AuditMeta::new("", ""),
        )
    }

    #[test]
    fn reject_invalid_bindings_and_indirect_or_stale_principals() {
        for (tenant, role, session, generation) in [
            (0, 12, [3; 16], 4),
            (7, -1, [3; 16], 4),
            (7, 12, [0; 16], 4),
            (7, 12, [3; 16], 0),
        ] {
            assert_eq!(
                Binding::new(tenant, role, session, Generation(generation), actor(11)).err(),
                Some(InvalidBinding)
            );
        }
        assert_eq!(require_direct_user(&user(), 7), Ok(()));
        assert_eq!(require_owner(&binding(), &user()), Ok(()));
        let principal = |domain, guest, generation, impersonator| {
            UserPrincipal::new(
                actor(11),
                guest,
                domain,
                Default::default(),
                BTreeSet::new(),
                Generation(generation),
                impersonator,
                AuditMeta::new("", ""),
            )
        };
        for invalid in [
            principal(None, false, 4, None),
            principal(Some(8), false, 4, None),
            principal(Some(7), true, 4, None),
            principal(Some(7), false, 0, None),
            principal(Some(7), false, 4, Some(actor(12))),
            user().with_agent_grant_id(Some(String::new())),
        ] {
            assert_eq!(require_direct_user(&invalid, 7), Err(Forbidden));
        }
        assert_eq!(
            require_owner(&binding(), &principal(Some(7), false, 5, None)),
            Err(Forbidden)
        );
        let other = Binding {
            requester: actor(12),
            ..binding()
        };
        assert_eq!(require_owner(&other, &user()), Err(Forbidden));
    }

    #[test]
    fn exact_permission_single_enforced_class_and_unconfined_reach_are_mandatory() {
        let security = BTreeSet::from(["security".to_string()]);
        let held = BTreeSet::from([
            "roles.manage".into(),
            "approvals.manage".into(),
            "users.read".into(),
        ]);
        let valid = Authority {
            identity: (actor(11), Generation(4)),
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            classes: Some(&security),
            permissions: &held,
        };
        for (required, exact) in [(MANAGE, "roles.manage"), (APPROVE, "approvals.manage")] {
            let verify = |auth: &Authority<'_>, global: bool| {
                auth.verify(&user(), 7, required, |keys| global && keys == [exact])
            };
            assert_eq!(verify(&valid, false), Ok(()));
            for bad in [
                Authority {
                    identity: (actor(12), Generation(4)),
                    ..valid
                },
                Authority {
                    identity: (actor(11), Generation(0)),
                    ..valid
                },
                Authority {
                    admin_scope: Some(8),
                    ..valid
                },
                Authority {
                    unconfined: false,
                    ..valid
                },
                Authority { roles: 0, ..valid },
                Authority {
                    roles: MAX_ACTIVE_ROLES + 1,
                    ..valid
                },
                Authority {
                    classes: None,
                    ..valid
                },
            ] {
                assert_eq!(verify(&bad, true), Err(Forbidden));
            }
            for classes in [
                BTreeSet::new(),
                BTreeSet::from(["audit".into()]),
                BTreeSet::from(["security".into(), "system".into()]),
            ] {
                assert_eq!(
                    verify(
                        &Authority {
                            classes: Some(&classes),
                            ..valid
                        },
                        true
                    ),
                    Err(Forbidden)
                );
            }
            for scoped in [
                Authority { roles: 2, ..valid },
                Authority {
                    admin_scope: None,
                    ..valid
                },
            ] {
                assert_eq!(verify(&scoped, false), Err(Forbidden));
                assert_eq!(verify(&scoped, true), Ok(()));
            }
            let missing = BTreeSet::from(["security.write".into()]);
            assert_eq!(
                verify(
                    &Authority {
                        permissions: &missing,
                        ..valid
                    },
                    true
                ),
                Err(Forbidden)
            );
            for wrong in [
                "*",
                "roles.manage.all",
                "approvals.manage.more",
                "users.impersonate",
                "audit.read",
            ] {
                let mixed = BTreeSet::from([exact.into(), wrong.into()]);
                assert_eq!(
                    verify(
                        &Authority {
                            permissions: &mixed,
                            ..valid
                        },
                        true
                    ),
                    Err(Forbidden)
                );
            }
        }
        assert!(role_digest(ROLE).is_ok());
        for invalid in [
            &[][..],
            &["users.impersonate"],
            &["security.write.other"],
            &["roles.*"],
            &["users.create"],
            &["audit.read"],
            &["security.write", "security.write"],
            &["users.read"; MAX_SCOPES + 1],
        ] {
            assert_eq!(role_digest(invalid).err(), Some(Forbidden));
        }
    }

    #[test]
    fn two_distinct_other_actors_must_approve_the_exact_same_request() {
        let b = binding();
        let r = request(&b);
        let a = actor(12);
        let c = actor(13);
        assert_eq!(require_quorum(r, [(a, r), (c, r)]), Ok(()));
        for (first, second) in [(a, a), (b.requester, c), (a, b.requester)] {
            assert_eq!(
                require_quorum(r, [(first, r), (second, r)]),
                Err(InvalidQuorum)
            );
        }
        let other = Binding {
            target_role_id: 14,
            ..binding()
        };
        for changed in [
            request(&other),
            Request {
                reason: "Different reason",
                ..r
            },
            Request { ttl_secs: 59, ..r },
            Request {
                permissions: &["security.write"],
                ..r
            },
        ] {
            assert_eq!(
                require_quorum(r, [(a, changed), (c, r)]),
                Err(InvalidQuorum)
            );
            assert_eq!(
                require_quorum(r, [(a, r), (c, changed)]),
                Err(InvalidQuorum)
            );
        }
    }

    #[test]
    fn bounded_single_line_reason_and_redacted_errors() {
        assert_eq!(validate_reason("排查登录故障"), Ok(()));
        assert_eq!(validate_reason(&"é".repeat(MAX_REASON_BYTES / 2)), Ok(()));
        assert_eq!(
            validate_reason(&"x".repeat(MAX_REASON_BYTES + 1)),
            Err(InvalidReason)
        );
        for reason in ["", " ", "...", " padded", "trailing "] {
            assert_eq!(validate_reason(reason), Err(InvalidReason));
        }
        let hidden = "\0\t\r\n\u{c}\u{7f}\u{85}\u{9f}\u{a0}\u{ad}\u{34f}\u{61c}\u{115f}\u{1160}\
                      \u{180e}\u{2002}\u{200b}\u{200f}\u{2028}\u{2029}\u{202e}\u{2066}\u{2069}\
                      \u{2800}\u{3000}\u{3164}\u{fe00}\u{fe0f}\u{feff}\u{ffa0}\u{e0100}\u{e01ef}";
        for c in hidden.chars() {
            assert_eq!(
                validate_reason(&format!("incident{c}details")),
                Err(InvalidReason)
            );
        }
        assert_eq!(
            format!("{:?}", validate_reason("private\nmarker").unwrap_err()),
            "InvalidReason"
        );
    }

    #[test]
    fn terminal_observations_beat_invalid_clock_policy_and_missing_authority() {
        let b = binding();
        let mut table = Cooldowns::new(7).unwrap();
        for (status, reason) in [
            (Status::Revoked, Revoked),
            (Status::Compromised, Compromised),
        ] {
            let mut guard = Guard::new(binding());
            let bad = Live {
                status,
                policy: Policy {
                    max_ttl_secs: 0,
                    ..POLICY
                },
                ..live(&b)
            };
            assert_eq!(
                guard.activate_with(bad, request(&b), &mut table, i64::MAX, || unreachable!()),
                Err(reason)
            );
            for other in [
                Binding {
                    tenant_id: 8,
                    ..binding()
                },
                Binding {
                    target_role_id: 13,
                    ..binding()
                },
                Binding {
                    generation: Generation(5),
                    ..binding()
                },
                Binding {
                    requester: actor(12),
                    ..binding()
                },
                Binding::new(7, 12, [4; 16], Generation(4), actor(11)).unwrap(),
            ] {
                assert_eq!(guard.observe(&other, status), Err(WrongBinding));
                let mut unaffected = Guard::new(binding());
                assert_eq!(unaffected.observe(&other, status), Err(WrongBinding));
                assert_eq!(unaffected.observe(&b, Status::Eligible), Ok(()));
            }
            assert_eq!(guard.observe(&b, Status::Ineligible), Err(reason));
            assert_eq!(
                guard.check_with(live(&b), -1, || unreachable!()),
                Err(reason)
            );
            assert_eq!(guard.observe(&b, Status::Eligible), Err(reason));
            let mut active = Guard::new(binding());
            assert_eq!(
                active.activate_with(
                    live(&b),
                    request(&b),
                    &mut Cooldowns::new(7).unwrap(),
                    0,
                    || Ok(())
                ),
                Ok(60)
            );
            assert_eq!(active.check_with(bad, -1, || unreachable!()), Err(reason));
            assert_eq!(active.check_with(live(&b), 1, || Ok(())), Err(reason));
        }
        assert!(table.until.is_empty());
    }

    #[test]
    fn invalid_inputs_cannot_advance_time_or_consume_a_slot() {
        let b = binding();
        let mut guard = Guard::new(binding());
        let mut table = Cooldowns::new(7).unwrap();
        let mut attempt = |policy, ttl_secs, now| {
            guard.activate_with(
                Live { policy, ..live(&b) },
                Request {
                    ttl_secs,
                    ..request(&b)
                },
                &mut table,
                now,
                || unreachable!(),
            )
        };
        for max_ttl_secs in [-1, 0, MAX_TTL_SECS + 1, i64::MAX] {
            assert_eq!(
                attempt(
                    Policy {
                        max_ttl_secs,
                        ..POLICY
                    },
                    1,
                    10
                ),
                Err(InvalidPolicy)
            );
        }
        for cooldown_secs in [-1, 0, MAX_COOLDOWN_SECS + 1, i64::MAX] {
            assert_eq!(
                attempt(
                    Policy {
                        cooldown_secs,
                        ..POLICY
                    },
                    1,
                    10
                ),
                Err(InvalidPolicy)
            );
        }
        for ttl in [-1, 0, 61, i64::MAX] {
            assert_eq!(attempt(POLICY, ttl, 10), Err(InvalidTtl));
        }
        for now in [-1, i64::MAX, i64::MAX - 60, MAX_UNIX_SECONDS - 69] {
            assert_eq!(attempt(POLICY, 60, now), Err(InvalidClock));
        }
        assert_eq!(
            attempt(
                Policy {
                    tenant_id: 8,
                    ..POLICY
                },
                1,
                10
            ),
            Err(WrongBinding)
        );
        assert_eq!(guard.observe(&b, Status::Ineligible), Err(Forbidden));
        assert_eq!(
            guard.activate_with(live(&b), request(&b), &mut table, 10, || Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(
            (guard.last_now, table.last_now, table.until.len()),
            (0, 0, 0)
        );
        let max = Live {
            policy: Policy {
                max_ttl_secs: MAX_TTL_SECS,
                ..POLICY
            },
            ..live(&b)
        };
        let r = Request {
            ttl_secs: MAX_TTL_SECS,
            ..request(&b)
        };
        assert_eq!(
            guard.activate_with(max, r, &mut table, 0, || Ok(())),
            Ok(14_400)
        );
        assert_eq!(guard.check_with(max, 14_399, || Ok(())), Ok(()));
        assert_eq!(guard.check_with(max, 14_400, || Ok(())), Err(Expired));
    }

    #[test]
    fn deadline_is_exclusive_and_cannot_slide_or_revive() {
        let b = binding();
        let mut guard = Guard::new(binding());
        let mut table = Cooldowns::new(7).unwrap();
        assert_eq!(guard.check_with(live(&b), 0, || Ok(())), Err(Inactive));
        assert_eq!(
            guard.activate_with(live(&b), request(&b), &mut table, 10, || Ok(())),
            Ok(70)
        );
        assert_eq!(
            guard.activate_with(live(&b), request(&b), &mut table, 11, || Ok(())),
            Err(AlreadyActive)
        );
        let invalid = Live {
            policy: Policy {
                max_ttl_secs: MAX_TTL_SECS + 1,
                ..POLICY
            },
            ..live(&b)
        };
        assert_eq!(
            guard.check_with(invalid, 90, || unreachable!()),
            Err(InvalidPolicy)
        );
        for now in [9, i64::MAX] {
            assert_eq!(
                guard.check_with(live(&b), now, || unreachable!()),
                Err(InvalidClock)
            );
        }
        assert_eq!(guard.last_now, 10);
        let changed = Live {
            permissions: &["security.write"],
            ..live(&b)
        };
        assert_eq!(guard.check_with(changed, 11, || Ok(())), Err(Forbidden));
        assert_eq!(
            guard.check_with(live(&b), 11, || Err(Forbidden)),
            Err(Forbidden)
        );
        let tight = Live {
            policy: Policy {
                max_ttl_secs: 30,
                ..POLICY
            },
            ..live(&b)
        };
        assert_eq!(guard.check_with(tight, 12, || Ok(())), Ok(()));
        assert_eq!(guard.check_with(live(&b), 39, || Ok(())), Ok(()));
        assert_eq!(guard.check_with(live(&b), 38, || Ok(())), Err(InvalidClock));
        assert_eq!(guard.check_with(live(&b), 40, || Ok(())), Err(Expired));
        assert_eq!(guard.check_with(live(&b), 12, || Ok(())), Err(Expired));
    }

    #[test]
    fn reactivation_cannot_revive_an_expired_binding() {
        let b = binding();
        let mut guard = Guard::new(binding());
        let mut table = Cooldowns::new(7).unwrap();
        assert_eq!(
            guard.activate_with(live(&b), request(&b), &mut table, 0, || Ok(())),
            Ok(60)
        );
        assert_eq!(
            guard.activate_with(live(&b), request(&b), &mut table, 70, || unreachable!()),
            Err(Expired)
        );
        assert_eq!(
            guard.check_with(live(&b), 1, || unreachable!()),
            Err(Expired)
        );
    }

    #[test]
    fn cooldown_follows_requester_across_roles_and_expires_without_latching() {
        let mut table = Cooldowns::new(7).unwrap();
        let b = binding();
        let mut first = Guard::new(binding());
        assert_eq!(
            first.activate_with(live(&b), request(&b), &mut table, 0, || Ok(())),
            Ok(60)
        );
        assert_eq!(first.observe(&b, Status::Revoked), Err(Revoked));
        let other = || Binding {
            requester: actor(22),
            ..binding()
        };
        let mut independent = Guard::new(other());
        assert_eq!(
            independent.activate_with(live(&other()), request(&other()), &mut table, 1, || Ok(())),
            Ok(61)
        );
        let next = || Binding::new(7, 13, [5; 16], Generation(6), actor(11)).unwrap();
        let mut retry = Guard::new(next());
        let mut attempt = |table: &mut Cooldowns, now| {
            retry.activate_with(live(&next()), request(&next()), table, now, || Ok(()))
        };
        assert_eq!(
            attempt(&mut Cooldowns::new(8).unwrap(), 1),
            Err(WrongBinding)
        );
        assert_eq!(attempt(&mut table, 0), Err(InvalidClock));
        assert_eq!(attempt(&mut table, 69), Err(Cooldown));
        assert_eq!(attempt(&mut table, 70), Ok(130));
        assert_eq!(table.until.len(), 2);
    }

    #[test]
    fn full_tenant_reclaims_expired_slots_without_evicting_live_requesters() {
        assert_eq!(Cooldowns::new(0).err(), Some(InvalidBinding));
        let mut table = Cooldowns::new(7).unwrap();
        for i in 0..MAX_REQUESTERS {
            table.record(actor(100 + i as i64), 0, 100).unwrap();
        }
        let b = binding();
        let mut guard = Guard::new(binding());
        assert_eq!(
            guard.activate_with(live(&b), request(&b), &mut table, 99, || Ok(())),
            Err(Capacity)
        );
        assert_eq!(table.until.len(), MAX_REQUESTERS);
        assert_eq!(table.record(actor(100), 99, 200), Err(Cooldown));
        assert_eq!(
            guard.activate_with(live(&b), request(&b), &mut table, 100, || Ok(())),
            Ok(160)
        );
        assert_eq!(table.until.len(), 1);
    }
}
