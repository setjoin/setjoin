//! Admission for one tenant-scoped security role and direct user. Provision
//! from the authority and retire the generation on role changes or state loss.
//! Serialize events, activation and use with the user's other assignments.
//! Persist the floor, clock, replay watermark, window and terminal evidence
//! across replicas and restarts, including changes on denial.
//!
//! The writer owns eligibility, approval verification and atomic consumption,
//! audit and target authorization. Check the active grant before every use.
//! Times are trusted Unix seconds. Only return a uniform refusal to clients.
#![forbid(unsafe_code)]

use crate::principals::{perm_sod_classes, AdminPrincipal, UserPrincipal};
use crate::scope_token_binding_guard::{MAX_SCOPES, MAX_SCOPE_BYTES};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

pub const MAX_JIT_TTL_SECS: i64 = crate::elevated_pim_window_guard::MAX_TTL_SECS;
pub const MAX_JUSTIFICATION_BYTES: usize = 512;
pub const MAX_TICKET_BYTES: usize = 64;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_ACTIVE_ROLES: usize = 256;
const APPROVE: &str = "approvals.manage";
const SECURITY: &str = "security";

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub user_id: ActorId,
    pub role_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub max_jit_ttl_secs: i64,
    pub allowed_permissions: &'a [&'a str],
}

/// Report terminal findings independently even if eligibility is unavailable.
#[derive(Clone, Copy, Default)]
pub struct Status {
    pub eligible: bool,
    pub quarantined: bool,
    pub disabled: bool,
    pub revoked: bool,
    pub compromised: bool,
    pub locked: bool,
    pub immutable: bool,
    pub legal_hold: bool,
}

/// Complete authoritative assignment in stable permission order.
#[derive(Clone, Copy)]
pub struct Role<'a> {
    pub domain_scope: Option<i64>,
    pub unconfined: bool,
    pub sod_class: &'a str,
    pub permissions: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub status: Status,
    pub policy: Policy<'a>,
    pub role: Role<'a>,
    /// One class per concurrent assignment of this user across sessions.
    /// Supply None on incomplete reads, Some(&[]) for a verified empty set.
    pub concurrent_classes: Option<&'a [&'a str]>,
}

/// Immutable proposal. Server IDs strictly increase within the binding.
/// Time awaiting approval counts against the requested lifetime.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub request_id: i64,
    pub issued_at: i64,
    pub ttl_secs: i64,
    pub ticket: &'a str,
    pub justification: &'a str,
}

/// A verified affirmative decision from the store. Resolve both principals
/// from the signer's own session. Never accept a client-supplied digest.
pub struct Approval<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
    pub operation_digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    Forbidden,
    SelfApproval,
    InvalidApproval,
    InvalidTicket,
    InvalidJustification,
    InvalidPolicy,
    InvalidTime,
    InvalidTtl,
    SodConflict,
    Capacity,
    Replay,
    AlreadyActive,
    Inactive,
    Expired,
    Quarantined,
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
}

// Exact PERM_CLASSES mirror from the principal issuer. Shared reads qualify
// only within the security class. Unknown keys and users.impersonate never do.
fn security_permission(key: &str) -> bool {
    key.len() <= MAX_SCOPE_BYTES && perm_sod_classes(key).contains(&SECURITY)
}

fn valid_permissions(mut keys: &[&str]) -> bool {
    if !(1..=MAX_SCOPES).contains(&keys.len()) {
        return false;
    }
    while let Some((&key, rest)) = keys.split_first() {
        if !security_permission(key) || rest.contains(&key) {
            return false;
        }
        keys = rest;
    }
    true
}

fn subset(keys: &[&str], allowed: &[&str]) -> bool {
    if keys.len() > allowed.len() {
        return false;
    }
    keys.iter().all(|key| allowed.contains(key))
}

impl Policy<'_> {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_jit_ttl_secs).contains(&self.max_jit_ttl_secs)
            || !valid_permissions(self.allowed_permissions)
            || !subset(self.allowed_permissions, ceiling.allowed_permissions)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

fn require_direct_user(user: &UserPrincipal, tenant: i64) -> Result<(), Denial> {
    if user.domain_id() != Some(tenant)
        || user.generation() == Generation(0)
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

// Private projection. The dormant subject needs a direct session and an
// independent security approver. Use requires the subject's own active role.
struct Authority<'a> {
    user: &'a UserPrincipal,
    admin: (ActorId, Generation),
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: &'a [i64],
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
    has_global: bool,
}

impl<'a> Authority<'a> {
    fn sealed(user: &'a UserPrincipal, admin: &'a AdminPrincipal) -> Self {
        Self {
            user,
            admin: (admin.actor(), admin.generation()),
            admin_scope: admin.enforced_domain_scope(),
            unconfined: admin.is_unconfined(),
            roles: admin.role_group_ids(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
            has_global: !admin.global_permissions().is_empty(),
        }
    }

    fn authorize(&self, tenant: i64, required: &[&str]) -> Result<(), Denial> {
        require_direct_user(self.user, tenant)?;
        // A second role could lend unrestricted reach to an OU-only grant.
        if self.admin != (self.user.user(), self.user.generation())
            || self.admin_scope != Some(tenant)
            || !self.unconfined
            || self.has_global
            || self.roles.len() != 1
            || self.roles.first().is_none_or(|id| *id <= 0)
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains(SECURITY))
            || self.permissions.len() > MAX_SCOPES
            || !self.permissions.iter().all(|p| security_permission(p))
            || required.len() > self.permissions.len()
            || required.iter().any(|&p| !self.permissions.contains(p))
        {
            return Err(Denial::Forbidden);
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

impl Request<'_> {
    fn validate_text(self) -> Result<(), Denial> {
        let ticket = self.ticket.as_bytes();
        if ticket.len() > MAX_TICKET_BYTES
            || !ticket.first().is_some_and(u8::is_ascii_alphanumeric)
            || !ticket.last().is_some_and(u8::is_ascii_alphanumeric)
            || !ticket
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(Denial::InvalidTicket);
        }
        let note = self.justification;
        if note.len() > MAX_JUSTIFICATION_BYTES
            || note.trim() != note
            || note.chars().any(forbidden)
            || !note.chars().any(char::is_alphanumeric)
        {
            return Err(Denial::InvalidJustification);
        }
        Ok(())
    }

    fn deadline(self, cap: i64) -> Result<i64, Denial> {
        if !(1..=cap).contains(&self.ttl_secs) {
            return Err(Denial::InvalidTtl);
        }
        self.issued_at
            .checked_add(self.ttl_secs)
            .filter(|&end| self.issued_at >= 0 && end <= MAX_UNIX_SECONDS)
            .ok_or(Denial::InvalidTime)
    }
}

struct Floor<'a> {
    max_jit_ttl_secs: i64,
    permissions: Vec<&'a str>,
}

struct Window {
    issued_at: i64,
    expires_at: i64,
}

enum Action<'a> {
    Activate(Request<'a>, [u8; 32]),
    Use(Binding),
}

pub struct AuthzElevatedJitTtlGuard<'a> {
    binding: Binding,
    permissions: &'a [&'a str],
    ceiling: Policy<'a>,
    held_floor: Floor<'a>,
    last_now: i64,
    terminal: Option<Denial>,
    // A per-binding high-water mark rejects every consumed request even
    // after reclaiming its window. No history of tickets or signers.
    last_request_id: i64,
    window: Option<Window>,
}

impl<'a> AuthzElevatedJitTtlGuard<'a> {
    pub fn new(binding: Binding, role: Role<'a>, ceiling: Policy<'a>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.role_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(Policy {
            max_jit_ttl_secs: MAX_JIT_TTL_SECS,
            ..ceiling
        })?;
        if role.domain_scope != Some(binding.tenant_id)
            || !role.unconfined
            || role.sod_class != SECURITY
            || !valid_permissions(role.permissions)
            || !subset(role.permissions, ceiling.allowed_permissions)
        {
            return Err(Denial::Forbidden);
        }
        let mut permissions = Vec::new();
        permissions
            .try_reserve_exact(ceiling.allowed_permissions.len())
            .map_err(|_| Denial::Capacity)?;
        permissions.extend_from_slice(ceiling.allowed_permissions);
        Ok(Self {
            binding,
            permissions: role.permissions,
            ceiling,
            held_floor: Floor {
                max_jit_ttl_secs: ceiling.max_jit_ttl_secs,
                permissions,
            },
            last_now: 0,
            terminal: None,
            last_request_id: 0,
            window: None,
        })
    }

    /// Clockless terminal evidence only. Success grants no access.
    pub fn observe(&mut self, binding: Binding, status: Status) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        let reason = if status.legal_hold || self.terminal == Some(Denial::LegalHold) {
            Denial::LegalHold
        } else if status.immutable || self.terminal == Some(Denial::Immutable) {
            Denial::Immutable
        } else if status.locked || self.terminal == Some(Denial::Locked) {
            Denial::Locked
        } else if status.compromised || self.terminal == Some(Denial::Compromised) {
            Denial::Compromised
        } else if status.revoked || self.terminal == Some(Denial::Revoked) {
            Denial::Revoked
        } else if status.disabled || self.terminal == Some(Denial::Disabled) {
            Denial::Disabled
        } else {
            return Ok(());
        };
        self.terminal = Some(reason);
        self.window = None;
        Err(reason)
    }

    /// Issuer challenge only. Pin the signer's identity and generation as
    /// well as the entire proposal. Validated variable fields exclude NUL.
    pub fn operation_digest(
        &self,
        request: Request<'_>,
        approver: &UserPrincipal,
    ) -> Result<[u8; 32], Denial> {
        if request.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        require_direct_user(approver, self.binding.tenant_id)?;
        if approver.user() == self.binding.user_id {
            return Err(Denial::SelfApproval);
        }
        if request.request_id <= 0 {
            return Err(Denial::InvalidApproval);
        }
        request.deadline(self.ceiling.max_jit_ttl_secs)?;
        request.validate_text()?;
        let mut hash = Sha256::new();
        hash.update(b"setjoin.authz.jit.v1\0security\0");
        hash.update(self.binding.tenant_id.to_be_bytes());
        hash.update(self.binding.user_id.get().to_be_bytes());
        hash.update(self.binding.role_id.to_be_bytes());
        hash.update(self.binding.generation.0.to_be_bytes());
        hash.update(approver.user().get().to_be_bytes());
        hash.update(approver.generation().0.to_be_bytes());
        hash.update(request.request_id.to_be_bytes());
        hash.update(request.issued_at.to_be_bytes());
        hash.update(request.ttl_secs.to_be_bytes());
        hash.update(request.ticket.as_bytes());
        hash.update([0]);
        hash.update(request.justification.as_bytes());
        for key in self.permissions {
            hash.update([0]);
            hash.update(key.as_bytes());
        }
        let digest = CtOutput::<Sha256>::new(hash.finalize());
        if digest == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidApproval);
        }
        Ok(digest.into_bytes().into())
    }

    fn authorize(
        &self,
        action: Action<'_>,
        subject: &UserPrincipal,
        authority: Authority<'_>,
    ) -> Result<(), Denial> {
        let tenant = self.binding.tenant_id;
        require_direct_user(subject, tenant)?;
        if (subject.user(), subject.generation()) != (self.binding.user_id, self.binding.generation)
        {
            return Err(Denial::Forbidden);
        }
        match action {
            Action::Activate(request, approved) => {
                authority.authorize(tenant, &[APPROVE])?;
                let expected = self.operation_digest(request, authority.user)?;
                if CtOutput::<Sha256>::new(approved.into()) != CtOutput::new(expected.into()) {
                    return Err(Denial::InvalidApproval);
                }
            }
            Action::Use(_) => {
                authority.authorize(tenant, self.permissions)?;
                if authority.admin != (subject.user(), subject.generation())
                    || authority.roles != [self.binding.role_id]
                    || authority.permissions.len() != self.permissions.len()
                {
                    return Err(Denial::Forbidden);
                }
            }
        }
        Ok(())
    }

    fn preflight(
        &mut self,
        live: Live<'_>,
        action: Action<'_>,
        subject: &UserPrincipal,
        authority: Authority<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let presented = match action {
            Action::Activate(request, _) => request.binding,
            Action::Use(binding) => binding,
        };
        if presented != self.binding || live.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        self.observe(live.binding, live.status)?;
        self.authorize(action, subject, authority)?;
        if live.status.quarantined {
            return Err(Denial::Quarantined);
        }
        if !live.status.eligible {
            return Err(Denial::Forbidden);
        }

        live.policy.validate(self.ceiling)?;
        let allowed = live.policy.allowed_permissions;
        if !self
            .held_floor
            .permissions
            .iter()
            .any(|p| allowed.contains(p))
        {
            return Err(Denial::InvalidPolicy);
        }
        if now < 0 || now < self.last_now || now > MAX_UNIX_SECONDS {
            return Err(Denial::InvalidTime);
        }
        // Commit only validated authority restrictions. A later refusal
        // cannot resurrect a longer lifetime or a withdrawn permission.
        let cap = self
            .held_floor
            .max_jit_ttl_secs
            .min(live.policy.max_jit_ttl_secs);
        if let Some(window) = &mut self.window {
            let limit = window
                .issued_at
                .checked_add(cap)
                .ok_or(Denial::InvalidTime)?;
            window.expires_at = window.expires_at.min(limit);
            if now >= window.expires_at {
                self.window = None;
            }
        }
        self.held_floor.max_jit_ttl_secs = cap;
        self.held_floor.permissions.retain(|p| allowed.contains(p));
        self.last_now = now;

        if live.role.domain_scope != Some(self.binding.tenant_id)
            || !live.role.unconfined
            || live.role.sod_class != SECURITY
            || live.role.permissions != self.permissions
            || !subset(self.permissions, &self.held_floor.permissions)
        {
            return Err(Denial::Forbidden);
        }
        let classes = live.concurrent_classes.ok_or(Denial::SodConflict)?;
        if classes.len() > MAX_ACTIVE_ROLES || classes.iter().any(|&c| c != SECURITY) {
            return Err(Denial::SodConflict);
        }
        Ok(())
    }

    /// Return the exclusive deadline. The subject's dormant assignment need
    /// not appear in active RBAC until the writer commits this activation.
    pub fn activate(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        subject: &UserPrincipal,
        approval: Approval<'_>,
        now: i64,
    ) -> Result<i64, Denial> {
        self.activate_with(
            live,
            request,
            subject,
            Authority::sealed(approval.user, approval.admin),
            approval.operation_digest,
            now,
        )
    }

    fn activate_with(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        subject: &UserPrincipal,
        approver: Authority<'_>,
        approved: [u8; 32],
        now: i64,
    ) -> Result<i64, Denial> {
        self.preflight(
            live,
            Action::Activate(request, approved),
            subject,
            approver,
            now,
        )?;
        let expires_at = request.deadline(self.held_floor.max_jit_ttl_secs)?;
        if now < request.issued_at {
            return Err(Denial::InvalidTime);
        }
        if now >= expires_at {
            return Err(Denial::Expired);
        }
        if request.request_id <= self.last_request_id {
            return Err(Denial::Replay);
        }
        if self.window.is_some() {
            return Err(Denial::AlreadyActive);
        }
        self.window = Some(Window {
            issued_at: request.issued_at,
            expires_at,
        });
        self.last_request_id = request.request_id;
        Ok(expires_at)
    }

    /// Revalidate the exact activation against the subject's fresh, sealed
    /// administrator role. Old handles cannot use a later activation.
    pub fn check(
        &mut self,
        live: Live<'_>,
        presented: Binding,
        request_id: i64,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_with(
            live,
            presented,
            request_id,
            Authority::sealed(user, admin),
            now,
        )
    }

    fn check_with(
        &mut self,
        live: Live<'_>,
        presented: Binding,
        request_id: i64,
        subject: Authority<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.preflight(live, Action::Use(presented), subject.user, subject, now)?;
        if request_id <= 0 || request_id != self.last_request_id {
            return Err(Denial::Inactive);
        }
        if self.window.is_none() {
            return Err(Denial::Expired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::principals::AuditMeta;
    use Denial::*;

    type Guard = AuthzElevatedJitTtlGuard<'static>;

    const ROLE: Role<'static> = Role {
        domain_scope: Some(7),
        unconfined: true,
        sod_class: "security",
        permissions: &["security.write"],
    };
    const POLICY: Policy<'static> = Policy {
        max_jit_ttl_secs: 60,
        allowed_permissions: &["security.write", "users.read"],
    };

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            user_id: actor(11),
            role_id: 17,
            generation: Generation(3),
        }
    }

    fn live() -> Live<'static> {
        Live {
            binding: binding(),
            status: Status {
                eligible: true,
                ..Status::default()
            },
            policy: POLICY,
            role: ROLE,
            concurrent_classes: Some(&[]),
        }
    }

    fn request() -> Request<'static> {
        Request {
            binding: binding(),
            request_id: 1,
            issued_at: 100,
            ttl_secs: 60,
            ticket: "INC-17",
            justification: "Review incident",
        }
    }

    fn guard() -> Guard {
        Guard::new(binding(), ROLE, POLICY).unwrap()
    }

    fn user(
        id: i64,
        domain: Option<i64>,
        generation: u64,
        guest: bool,
        act: bool,
    ) -> UserPrincipal {
        UserPrincipal::new(
            actor(id),
            guest,
            domain,
            Default::default(),
            Default::default(),
            Generation(generation),
            act.then(|| actor(23)),
            AuditMeta::new("", ""),
        )
    }

    // Project the database-only admin mint at the same private boundary
    // used by activate and check. User principals are real sealed values.
    struct Fixture {
        owner: UserPrincipal,
        signer: UserPrincipal,
        classes: BTreeSet<String>,
        approving: BTreeSet<String>,
        active: BTreeSet<String>,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                owner: user(11, Some(7), 3, false, false),
                signer: user(12, Some(7), 4, false, false),
                classes: BTreeSet::from([SECURITY.into()]),
                approving: BTreeSet::from([APPROVE.into(), "users.read".into()]),
                active: BTreeSet::from(["security.write".into()]),
            }
        }

        fn approver(&self) -> Authority<'_> {
            Authority {
                user: &self.signer,
                admin: (actor(12), Generation(4)),
                admin_scope: Some(7),
                unconfined: true,
                roles: &[18],
                classes: Some(&self.classes),
                permissions: &self.approving,
                has_global: false,
            }
        }

        fn subject(&self) -> Authority<'_> {
            Authority {
                user: &self.owner,
                admin: (actor(11), Generation(3)),
                roles: &[17],
                permissions: &self.active,
                ..self.approver()
            }
        }

        fn activate(
            &self,
            g: &mut Guard,
            l: Live<'_>,
            r: Request<'_>,
            now: i64,
        ) -> Result<i64, Denial> {
            let digest = g.operation_digest(r, &self.signer).unwrap_or_default();
            g.activate_with(l, r, &self.owner, self.approver(), digest, now)
        }

        fn check(&self, g: &mut Guard, l: Live<'_>, now: i64) -> Result<(), Denial> {
            g.check_with(l, binding(), 1, self.subject(), now)
        }
    }

    #[test]
    fn provisioning_enforces_exact_security_catalog_and_nonempty_subsets() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding { role_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(
                Guard::new(invalid, ROLE, POLICY).err(),
                Some(InvalidBinding)
            );
        }
        for max_jit_ttl_secs in [-1, 0, MAX_JIT_TTL_SECS + 1] {
            assert_eq!(
                Guard::new(
                    b,
                    ROLE,
                    Policy {
                        max_jit_ttl_secs,
                        ..POLICY
                    }
                )
                .err(),
                Some(InvalidPolicy)
            );
        }
        for permissions in [
            &[][..],
            &["users.impersonate"],
            &["users.read", "users.read"],
            &["users.create"],
            &["users.read.extra"],
            &["Users.read"],
            &["*"],
            &["users.read"; MAX_SCOPES + 1],
        ] {
            assert_eq!(
                Guard::new(
                    b,
                    ROLE,
                    Policy {
                        allowed_permissions: permissions,
                        ..POLICY
                    }
                )
                .err(),
                Some(InvalidPolicy)
            );
        }
        for role in [
            Role {
                domain_scope: None,
                ..ROLE
            },
            Role {
                unconfined: false,
                ..ROLE
            },
            Role {
                sod_class: "audit",
                ..ROLE
            },
            Role {
                permissions: &["users.suspend"],
                ..ROLE
            },
        ] {
            assert_eq!(Guard::new(b, role, POLICY).err(), Some(Forbidden));
        }
        let exact = Role {
            permissions: POLICY.allowed_permissions,
            ..ROLE
        };
        assert!(Guard::new(b, exact, POLICY).is_ok());
    }

    #[test]
    fn foreign_live_and_presented_bindings_cannot_read_or_set_latches() {
        let f = Fixture::new();
        let b = binding();
        let mut stop = live();
        stop.status.compromised = true;
        stop.status.quarantined = true;
        for other in [
            Binding { tenant_id: 8, ..b },
            Binding {
                user_id: actor(12),
                ..b
            },
            Binding { role_id: 18, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
        ] {
            let mut g = guard();
            let foreign = Request {
                binding: other,
                ..request()
            };
            assert_eq!(g.observe(other, stop.status), Err(WrongBinding));
            assert_eq!(f.activate(&mut g, stop, foreign, -1), Err(WrongBinding));
            assert_eq!(
                f.check(
                    &mut g,
                    Live {
                        binding: other,
                        ..stop
                    },
                    -1
                ),
                Err(WrongBinding)
            );
            assert_eq!(g.observe(b, live().status), Ok(()));
            assert_eq!(g.observe(b, stop.status), Err(Compromised));
            assert_eq!(f.activate(&mut g, live(), foreign, 100), Err(WrongBinding));
            assert_eq!(
                g.check_with(live(), other, 1, f.subject(), 100),
                Err(WrongBinding)
            );
            assert_eq!(g.observe(other, live().status), Err(WrongBinding));
        }
    }

    #[test]
    fn terminal_signals_only_upgrade_even_without_a_clock_or_valid_authority() {
        let f = Fixture::new();
        let mut g = guard();
        let mut l = live();
        assert_eq!(f.activate(&mut g, l, request(), 100), Ok(160));
        l.policy.max_jit_ttl_secs = 0;
        l.status.quarantined = true;
        l.status.disabled = true;
        let invalid = Authority {
            classes: None,
            ..f.subject()
        };
        assert_eq!(g.check_with(l, binding(), 1, invalid, -1), Err(Disabled));
        assert!(g.window.is_none());
        l.status.revoked = true;
        assert_eq!(g.observe(binding(), l.status), Err(Revoked));
        l.status.compromised = true;
        assert_eq!(f.activate(&mut g, l, request(), i64::MAX), Err(Compromised));
        l.status.locked = true;
        assert_eq!(g.observe(binding(), l.status), Err(Locked));
        l.status.immutable = true;
        assert_eq!(g.observe(binding(), l.status), Err(Immutable));
        l.status.legal_hold = true;
        assert_eq!(g.observe(binding(), l.status), Err(LegalHold));
        assert_eq!(f.check(&mut g, live(), 101), Err(LegalHold));
    }

    #[test]
    fn rbac_precedes_quarantine_policy_time_and_inventory() {
        let f = Fixture::new();
        let mut g = guard();
        let mut l = live();
        l.policy.max_jit_ttl_secs = 0;
        l.concurrent_classes = None;
        for quarantined in [true, false] {
            l.status.quarantined = quarantined;
            for owner in [
                user(11, None, 3, false, false),
                user(11, Some(8), 3, false, false),
                user(11, Some(7), 0, false, false),
                user(11, Some(7), 4, false, false),
                user(13, Some(7), 3, false, false),
                user(11, Some(7), 3, true, false),
                user(11, Some(7), 3, false, true),
                user(11, Some(7), 3, false, false).with_agent_grant_id(Some(String::new())),
            ] {
                assert_eq!(
                    g.activate_with(l, request(), &owner, f.approver(), [0; 32], -1),
                    Err(Forbidden)
                );
            }
            let mixed = BTreeSet::from(["security".into(), "audit".into()]);
            let wrong = BTreeSet::from(["security.read".into()]);
            let forbidden = BTreeSet::from([APPROVE.into(), "users.impersonate".into()]);
            let system = BTreeSet::from([APPROVE.into(), "users.create".into()]);
            for a in [
                Authority {
                    admin_scope: None,
                    ..f.approver()
                },
                Authority {
                    admin_scope: Some(8),
                    ..f.approver()
                },
                Authority {
                    roles: &[],
                    ..f.approver()
                },
                Authority {
                    roles: &[17, 18],
                    ..f.approver()
                },
                Authority {
                    unconfined: false,
                    ..f.approver()
                },
                Authority {
                    has_global: true,
                    ..f.approver()
                },
                Authority {
                    admin: (actor(13), Generation(4)),
                    ..f.approver()
                },
                Authority {
                    admin: (actor(12), Generation(5)),
                    ..f.approver()
                },
                Authority {
                    classes: None,
                    ..f.approver()
                },
                Authority {
                    classes: Some(&mixed),
                    ..f.approver()
                },
                Authority {
                    classes: Some(&wrong),
                    ..f.approver()
                },
                Authority {
                    permissions: &f.active,
                    ..f.approver()
                },
                Authority {
                    permissions: &forbidden,
                    ..f.approver()
                },
                Authority {
                    permissions: &system,
                    ..f.approver()
                },
            ] {
                assert_eq!(
                    g.activate_with(l, request(), &f.owner, a, [0; 32], -1),
                    Err(Forbidden)
                );
            }
            let invalid = Authority {
                roles: &[17, 18],
                ..f.subject()
            };
            assert_eq!(g.check_with(l, binding(), 1, invalid, -1), Err(Forbidden));
            let reason = if quarantined {
                Quarantined
            } else {
                InvalidPolicy
            };
            assert_eq!(f.check(&mut g, l, -1), Err(reason));
        }
        assert_eq!(f.activate(&mut g, live(), request(), 100), Ok(160));
    }

    #[test]
    fn only_the_independent_signers_exact_nonzero_pin_is_accepted() {
        let f = Fixture::new();
        let mut g = guard();
        let r = request();
        let digest = g.operation_digest(r, &f.signer).unwrap();
        let self_vote = Authority {
            permissions: &f.approving,
            ..f.subject()
        };
        assert_eq!(
            g.activate_with(live(), r, &f.owner, self_vote, digest, 100),
            Err(SelfApproval)
        );
        assert_eq!(g.operation_digest(r, &f.owner), Err(SelfApproval));
        for changed in [
            Request { request_id: 2, ..r },
            Request {
                ticket: "INC-18",
                ..r
            },
            Request {
                justification: "Another incident",
                ..r
            },
            Request { issued_at: 99, ..r },
            Request { ttl_secs: 59, ..r },
        ] {
            assert_eq!(
                g.activate_with(live(), changed, &f.owner, f.approver(), digest, 100),
                Err(InvalidApproval)
            );
        }
        let other = Guard::new(
            binding(),
            Role {
                permissions: &["users.read"],
                ..ROLE
            },
            POLICY,
        )
        .unwrap();
        for pin in [
            [0; 32],
            other.operation_digest(r, &f.signer).unwrap(),
            g.operation_digest(r, &user(13, Some(7), 4, false, false))
                .unwrap(),
            g.operation_digest(r, &user(12, Some(7), 5, false, false))
                .unwrap(),
        ] {
            assert_eq!(
                g.activate_with(live(), r, &f.owner, f.approver(), pin, 100),
                Err(InvalidApproval)
            );
        }
        assert_eq!(g.last_request_id, 0);
        assert_eq!(f.activate(&mut g, live(), r, 100), Ok(160));
    }

    #[test]
    fn bounded_single_line_text_rejects_invisible_characters_without_echoing_inputs() {
        for ch in [
            '\0',
            '\n',
            '\u{000c}',
            '\u{00a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{3000}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let text = format!("a{ch}b");
            assert_eq!(
                Request {
                    justification: &text,
                    ..request()
                }
                .validate_text(),
                Err(InvalidJustification)
            );
            assert_eq!(
                Request {
                    ticket: &text,
                    ..request()
                }
                .validate_text(),
                Err(InvalidTicket)
            );
        }
        for ticket in [
            "",
            "-a",
            "a_",
            "a b",
            "a/b",
            &"a".repeat(MAX_TICKET_BYTES + 1),
        ] {
            let result = Request {
                ticket,
                ..request()
            }
            .validate_text();
            assert_eq!(format!("{result:?}"), "Err(InvalidTicket)");
        }
        for justification in [
            "",
            " ",
            " note",
            "note ",
            "---",
            &"a".repeat(MAX_JUSTIFICATION_BYTES + 1),
        ] {
            let result = Request {
                justification,
                ..request()
            }
            .validate_text();
            assert_eq!(format!("{result:?}"), "Err(InvalidJustification)");
        }
        assert_eq!(
            Request {
                ticket: &"T".repeat(MAX_TICKET_BYTES),
                justification: &"é".repeat(256),
                ..request()
            }
            .validate_text(),
            Ok(())
        );
    }

    #[test]
    fn invalid_pin_cannot_probe_quarantine_or_advance_the_floor() {
        let f = Fixture::new();
        let mut g = guard();
        let mut l = live();
        l.policy.max_jit_ttl_secs = 1;
        for quarantined in [true, false] {
            l.status.quarantined = quarantined;
            assert_eq!(
                g.activate_with(l, request(), &f.owner, f.approver(), [0; 32], 150),
                Err(InvalidApproval)
            );
        }
        assert_eq!(f.activate(&mut g, live(), request(), 100), Ok(160));
    }

    #[test]
    fn withdrawing_a_permission_survives_a_later_looser_snapshot() {
        let f = Fixture::new();
        let mut g = guard();
        assert_eq!(f.activate(&mut g, live(), request(), 100), Ok(160));
        let mut l = live();
        l.policy.allowed_permissions = &["users.read"];
        assert_eq!(f.check(&mut g, l, 101), Err(Forbidden));
        assert_eq!(f.check(&mut g, live(), 102), Err(Forbidden));
    }

    #[test]
    fn disjoint_policy_does_not_wedge_the_floor_clock_window_or_replay_state() {
        let f = Fixture::new();
        let mut g = guard();
        let mut l = live();
        l.policy.allowed_permissions = ROLE.permissions;
        assert_eq!(f.activate(&mut g, l, request(), 100), Ok(160));
        l.policy = Policy {
            max_jit_ttl_secs: 1,
            allowed_permissions: &["users.read"],
        };
        assert_eq!(l.policy.validate(POLICY), Ok(()));
        assert_eq!(f.check(&mut g, l, 200), Err(InvalidPolicy));
        assert_eq!(f.activate(&mut g, l, request(), 200), Err(InvalidPolicy));
        assert_eq!(g.last_now, 100);
        assert_eq!(g.held_floor.max_jit_ttl_secs, 60);
        assert_eq!(g.held_floor.permissions, ROLE.permissions);
        assert_eq!(g.last_request_id, 1);
        assert_eq!(f.activate(&mut g, live(), request(), 101), Err(Replay));
        assert_eq!(f.check(&mut g, live(), 159), Ok(()));
    }

    #[test]
    fn invalid_policy_and_extreme_or_backwards_clocks_are_inert() {
        let f = Fixture::new();
        let mut g = guard();
        assert_eq!(f.activate(&mut g, live(), request(), 100), Ok(160));
        let mut l = live();
        for policy in [
            Policy {
                max_jit_ttl_secs: 0,
                ..POLICY
            },
            Policy {
                max_jit_ttl_secs: 61,
                ..POLICY
            },
            Policy {
                allowed_permissions: &[],
                ..POLICY
            },
            Policy {
                allowed_permissions: &["users.suspend"],
                ..POLICY
            },
            Policy {
                allowed_permissions: &["security.write", "security.write"],
                ..POLICY
            },
        ] {
            l.policy = policy;
            assert_eq!(f.check(&mut g, l, 200), Err(InvalidPolicy));
        }
        l.policy = Policy {
            max_jit_ttl_secs: 1,
            allowed_permissions: ROLE.permissions,
        };
        for now in [-1, 99, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(f.check(&mut g, l, now), Err(InvalidTime));
        }
        assert_eq!(g.held_floor.permissions, POLICY.allowed_permissions);
        assert_eq!(g.held_floor.max_jit_ttl_secs, 60);
        assert_eq!(g.last_now, 100);
        assert_eq!(f.check(&mut g, live(), 159), Ok(()));
    }

    #[test]
    fn deadlines_are_exclusive_anchored_at_issue_and_never_extended() {
        let f = Fixture::new();
        let mut g = guard();
        let r = request();
        for ttl_secs in [-1, 0, 61, i64::MAX] {
            assert_eq!(
                f.activate(&mut g, live(), Request { ttl_secs, ..r }, 100),
                Err(InvalidTtl)
            );
        }
        for issued_at in [-1, 101, MAX_UNIX_SECONDS, i64::MAX] {
            assert_eq!(
                f.activate(&mut g, live(), Request { issued_at, ..r }, 100),
                Err(InvalidTime)
            );
        }
        assert_eq!(f.activate(&mut g, live(), r, 110), Ok(160));
        let mut l = live();
        l.policy.max_jit_ttl_secs = 20;
        assert_eq!(f.check(&mut g, l, 119), Ok(()));
        assert_eq!(f.check(&mut g, live(), 120), Err(Expired));
        assert_eq!(f.check(&mut g, live(), 119), Err(InvalidTime));
        assert_eq!(f.activate(&mut g, live(), r, 120), Err(InvalidTtl));
        let next = Request {
            request_id: 2,
            issued_at: 120,
            ttl_secs: 20,
            ..r
        };
        assert_eq!(f.activate(&mut g, live(), next, 120), Ok(140));
        assert_eq!(f.check(&mut g, live(), 121), Err(Inactive));
        assert_eq!(g.check_with(live(), binding(), 2, f.subject(), 121), Ok(()));
    }

    #[test]
    fn replay_and_revocation_are_local_and_expired_windows_are_reclaimed() {
        let f = Fixture::new();
        let mut g = guard();
        let r = Request {
            issued_at: 0,
            ttl_secs: 1,
            ..request()
        };
        assert_eq!(f.activate(&mut g, live(), r, 0), Ok(1));
        assert_eq!(
            f.activate(&mut g, live(), Request { request_id: 2, ..r }, 0),
            Err(AlreadyActive)
        );
        assert_eq!(f.activate(&mut g, live(), r, 1), Err(Expired));
        assert!(g.window.is_none());
        let retry = Request { issued_at: 1, ..r };
        assert_eq!(f.activate(&mut g, live(), retry, 1), Err(Replay));
        assert_eq!(
            g.observe(
                binding(),
                Status {
                    revoked: true,
                    ..Status::default()
                }
            ),
            Err(Revoked)
        );
        let b = Binding {
            role_id: 19,
            ..binding()
        };
        let mut other = Guard::new(b, ROLE, POLICY).unwrap();
        let l = Live {
            binding: b,
            ..live()
        };
        assert_eq!(
            f.activate(&mut other, l, Request { binding: b, ..r }, 0),
            Ok(1)
        );
    }

    #[test]
    fn revalidate_active_role_and_complete_concurrent_inventory_on_every_use() {
        let f = Fixture::new();
        let mut g = guard();
        let mut l = live();
        for classes in [
            None,
            Some(&["system"][..]),
            Some(&["security", "audit"]),
            Some(&["unknown"]),
            Some(&["security"; MAX_ACTIVE_ROLES + 1]),
        ] {
            l.concurrent_classes = classes;
            assert_eq!(f.activate(&mut g, l, request(), 100), Err(SodConflict));
        }
        l.concurrent_classes = Some(&["security"]);
        assert_eq!(f.activate(&mut g, l, request(), 100), Ok(160));
        l.concurrent_classes = Some(&["audit"]);
        assert_eq!(f.check(&mut g, l, 101), Err(SodConflict));
        for role in [
            Role {
                domain_scope: Some(9),
                ..ROLE
            },
            Role {
                sod_class: "system",
                ..ROLE
            },
            Role {
                permissions: &["users.read"],
                ..ROLE
            },
            Role {
                unconfined: false,
                ..ROLE
            },
        ] {
            assert_eq!(
                f.check(&mut g, Live { role, ..live() }, 101),
                Err(Forbidden)
            );
        }
        let extra = BTreeSet::from(["security.write".into(), "users.read".into()]);
        for a in [
            Authority {
                roles: &[18],
                ..f.subject()
            },
            Authority {
                permissions: &extra,
                ..f.subject()
            },
            Authority {
                permissions: &f.approving,
                ..f.subject()
            },
        ] {
            assert_eq!(g.check_with(live(), binding(), 1, a, 101), Err(Forbidden));
        }
        assert_eq!(f.check(&mut g, live(), 101), Ok(()));
    }
}
