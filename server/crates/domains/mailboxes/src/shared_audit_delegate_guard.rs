//! Mandatory shared mailbox auditing. Keep one guard per trusted binding
//! across retries. Restore durable fences before use and rotate the generation
//! on release, rebind or loss of the guard.
//!
//! Resolve the snapshot and principals under the mailbox lock. The callback
//! must stage the event for this binding in the same reducer transaction as
//! the operation. Abort both on any failure. Never cache an admission.
#![forbid(unsafe_code)]

use crate::recoverable_items::Hold;
use crate::retention_tag_assign::MAX_RETENTION_DAYS;
use setjoin_authz::principals::{
    AdminPrincipal, DelegatePermission, MailboxAuthority, MailboxPrincipal, UserPrincipal,
};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use std::collections::BTreeSet;

const MAX_TIME: i64 = 253_402_300_799; // Last UTC second of year 9999.
const WRITE: &str = "compliance.write";

// Security column of admin-identity's private roles::PERM_CLASSES. Checked
// against the canonical table below, including the shared read permissions.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    WRITE,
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

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub mailbox_id: MailboxId,
    pub actor_id: ActorId,
    pub generation: Generation,
}

/// Resolve actor bypass and the mailbox policy together. No per-action
/// selection can suppress a mandatory event.
#[derive(Clone, Copy)]
pub struct Policy {
    pub binding: Binding,
    pub enabled: bool,
    pub bypass: bool,
    pub retention_days: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Inactive,
    Revoked,
}

/// Active requires an enabled actor and mailbox with current authority.
/// Report known terminal evidence even if other reads failed.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub hold: Option<Hold>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub state: State,
    pub policy: Option<Policy>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    SendAs,
    SendOnBehalf,
    HardDelete,
    FolderBind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LogonType {
    Delegate,
    Owner,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventKind {
    Mutation(LogonType, Action),
    DisableAudit,
}

/// Fixed metadata for the trusted writer. No mailbox identifiers, addresses,
/// message fields or arbitrary details are available for formatting.
#[must_use]
pub struct AuditEvent {
    binding: Binding,
    pub kind: EventKind,
    pub occurred_at: i64,
    pub retention_days: i64,
}

impl AuditEvent {
    pub fn is_for(&self, binding: Binding) -> bool {
        self.binding == binding
    }
}

/// Internal reasons only. Return a uniform refusal to untrusted callers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Unavailable,
    InvalidTime,
    InvalidPolicy,
    AuditDisabled,
    BypassForbidden,
    AuditFailed,
}

struct Session {
    domain: Option<i64>,
    identity: (ActorId, Generation),
    direct: bool,
}

impl From<&UserPrincipal> for Session {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            domain: user.domain_id(),
            identity: (user.user(), user.generation()),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl Session {
    fn require_direct_user(
        &self,
        binding: Binding,
        authority: (ActorId, Generation),
    ) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(binding.tenant_id)
            || self.identity != (binding.actor_id, binding.generation)
            || authority != self.identity
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn mutation(authority: &MailboxAuthority, action: Action) -> Result<EventKind, Denial> {
    let allowed = match action {
        Action::SendAs => authority.has(DelegatePermission::SendAs),
        Action::SendOnBehalf => authority.has(DelegatePermission::SendOnBehalf),
        Action::HardDelete => authority.can_mutate(),
        Action::FolderBind => authority.can_read(),
    };
    if !allowed {
        return Err(Denial::Forbidden);
    }
    let logon = if authority.is_owner() {
        LogonType::Owner
    } else {
        LogonType::Delegate
    };
    Ok(EventKind::Mutation(logon, action))
}

fn require_writer(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&BTreeSet<String>>,
    permissions: &BTreeSet<String>,
    global_any: impl FnOnce(&[&str]) -> bool,
) -> Result<EventKind, Denial> {
    let expected = "security";
    if admin_scope.is_some_and(|id| id != tenant)
        || roles == 0
        || !unconfined
        || classes.is_none()
        || classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
        || permissions.len() > SECURITY_PERMISSIONS.len()
        || !permissions.contains(WRITE)
        || permissions
            .iter()
            .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        // An unrelated unconfined role cannot lift the writer's OU restriction.
        || ((roles > 1 || admin_scope.is_none()) && !global_any(&[WRITE]))
    {
        return Err(Denial::Forbidden);
    }
    Ok(EventKind::DisableAudit)
}

pub struct SharedAuditDelegateGuard {
    binding: Binding,
    ceiling_days: i64,
    held_floor: i64,
    last_now: i64,
    terminal: Option<Denial>,
}

impl SharedAuditDelegateGuard {
    /// Pin the independently resolved tenant retention ceiling.
    pub fn new(binding: Binding, ceiling_days: i64) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidScope);
        }
        if !(1..=MAX_RETENTION_DAYS).contains(&ceiling_days) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding,
            ceiling_days,
            held_floor: 0,
            last_now: 0,
            terminal: None,
        })
    }

    /// Clockless observation grants no authority. Stronger protections can
    /// supersede previous fences. Clearing a flag never releases a fence.
    pub fn observe(&mut self, live: &Snapshot) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidScope);
        }
        let held = matches!(live.hold, Some(Hold::Litigation | Hold::Discovery));
        for (present, reason) in [
            (held, Denial::LegalHold),
            (live.immutable == Some(true), Denial::Immutable),
            (live.locked == Some(true), Denial::Locked),
            (live.state == State::Revoked, Denial::Revoked),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Derive the logon type from the sealed mailbox authority. The writer
    /// returns true only after staging exactly this event for the mutation.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: &Snapshot,
        action: Action,
        now: i64,
        emit: impl FnOnce(AuditEvent) -> bool,
    ) -> Result<(), Denial> {
        self.check(
            live,
            now,
            |binding| {
                Session::from(user)
                    .require_direct_user(binding, (mailbox.actor(), mailbox.generation()))?;
                if mailbox.mailbox() != binding.mailbox_id
                    || mailbox.impersonator().is_some()
                    || mailbox.agent_grant_id().is_some()
                {
                    return Err(Denial::Forbidden);
                }
                mutation(mailbox.authority(), action)
            },
            emit,
        )
    }

    /// Preflight a policy change under the current policy. The change itself
    /// must be audited. Disabling never permits an unaudited mutation.
    pub fn disable_audit(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot,
        now: i64,
        emit: impl FnOnce(AuditEvent) -> bool,
    ) -> Result<(), Denial> {
        self.check(
            live,
            now,
            |binding| {
                Session::from(user)
                    .require_direct_user(binding, (admin.actor(), admin.generation()))?;
                require_writer(
                    binding.tenant_id,
                    admin.enforced_domain_scope(),
                    admin.role_group_ids().len(),
                    admin.is_unconfined(),
                    admin.sod_enforced().then(|| admin.active_sod_classes()),
                    admin.permissions(),
                    |wanted| admin.global_any(wanted),
                )
            },
            emit,
        )
    }

    fn check(
        &mut self,
        live: &Snapshot,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<EventKind, Denial>,
        emit: impl FnOnce(AuditEvent) -> bool,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        if !(self.last_now..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if live.state != State::Active
            || live.hold != Some(Hold::None)
            || live.immutable != Some(false)
            || live.locked != Some(false)
        {
            return Err(Denial::Unavailable);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.binding != self.binding
            || !(1..=self.ceiling_days).contains(&policy.retention_days)
        {
            return Err(Denial::InvalidPolicy);
        }
        if !policy.enabled {
            return Err(Denial::AuditDisabled);
        }
        if policy.bypass {
            return Err(Denial::BypassForbidden);
        }
        let kind = authorize(self.binding)?;
        let retention_days = self.held_floor.max(policy.retention_days);
        if !emit(AuditEvent {
            binding: self.binding,
            kind,
            occurred_at: now,
            retention_days,
        }) {
            return Err(Denial::AuditFailed);
        }
        self.held_floor = retention_days;
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::*;
    use Denial::*;

    fn binding() -> Binding {
        Binding {
            tenant_id: 17,
            mailbox_id: MailboxId::new(31).unwrap(),
            actor_id: ActorId::new(42).unwrap(),
            generation: Generation(3),
        }
    }

    fn policy() -> Policy {
        Policy {
            binding: binding(),
            enabled: true,
            bypass: false,
            retention_days: 30,
        }
    }

    fn snapshot() -> Snapshot {
        Snapshot {
            binding: binding(),
            hold: Some(Hold::None),
            immutable: Some(false),
            locked: Some(false),
            state: State::Active,
            policy: Some(policy()),
        }
    }

    fn guard() -> SharedAuditDelegateGuard {
        SharedAuditDelegateGuard::new(binding(), 90).unwrap()
    }

    fn refused_before_auth(
        guard: &mut SharedAuditDelegateGuard,
        live: Snapshot,
        now: i64,
        reason: Denial,
    ) {
        let before = (guard.last_now, guard.held_floor);
        assert_eq!(
            guard.check(&live, now, |_| unreachable!(), |_| unreachable!()),
            Err(reason)
        );
        assert_eq!((guard.last_now, guard.held_floor), before);
    }

    #[test]
    fn every_role_and_action_requires_one_matching_event() {
        let delegate = MailboxAuthority::Delegated(BTreeSet::from([
            DelegatePermission::SendAs,
            DelegatePermission::SendOnBehalf,
            DelegatePermission::FullAccess,
        ]));
        for (authority, logon) in [
            (delegate, LogonType::Delegate),
            (MailboxAuthority::Owner, LogonType::Owner),
        ] {
            for action in [SendAs, SendOnBehalf, HardDelete, FolderBind] {
                let mut guard = guard();
                let authorize = |_| mutation(&authority, action);
                assert_eq!(
                    guard.check(&snapshot(), 10, authorize, |_| false),
                    Err(AuditFailed)
                );
                assert_eq!((guard.last_now, guard.held_floor), (0, 0));
                let mut staged = None;
                guard
                    .check(&snapshot(), 0, authorize, |event| {
                        staged = Some(event);
                        true
                    })
                    .unwrap();
                let event = staged.unwrap();
                assert!(event.is_for(binding()));
                assert!(!event.is_for(Binding {
                    tenant_id: 99,
                    ..binding()
                }));
                assert_eq!(event.kind, EventKind::Mutation(logon, action));
                assert_eq!((event.occurred_at, event.retention_days), (0, 30));
            }
        }
    }

    #[test]
    fn explicit_send_modes_and_mutation_rights_are_distinct() {
        use DelegatePermission as Right;
        for (grant, action) in [
            (Right::FullAccess, SendAs),
            (Right::FullAccess, SendOnBehalf),
            (Right::SendAs, SendOnBehalf),
            (Right::SendOnBehalf, SendAs),
            (Right::Read, HardDelete),
            (Right::SendAs, HardDelete),
            (Right::ManageCalendar, FolderBind),
        ] {
            let authority = MailboxAuthority::Delegated(BTreeSet::from([grant]));
            let mut guard = guard();
            assert_eq!(
                guard.check(
                    &snapshot(),
                    1,
                    |_| mutation(&authority, action),
                    |_| unreachable!()
                ),
                Err(Forbidden)
            );
            assert_eq!((guard.last_now, guard.held_floor), (0, 0));
        }
    }

    #[test]
    fn complete_binding_precedes_latches_and_foreign_evidence_cannot_close_guard() {
        let b = binding();
        for bad in [
            Binding { tenant_id: 0, ..b },
            Binding { tenant_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert!(matches!(
                SharedAuditDelegateGuard::new(bad, 90),
                Err(InvalidScope)
            ));
        }
        for foreign in [
            Binding { tenant_id: 18, ..b },
            Binding {
                mailbox_id: MailboxId::new(32).unwrap(),
                ..b
            },
            Binding {
                actor_id: ActorId::new(43).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
        ] {
            let mut guard = guard();
            let wrong = Snapshot {
                binding: foreign,
                hold: Some(Hold::Litigation),
                ..snapshot()
            };
            refused_before_auth(&mut guard, wrong, -1, InvalidScope);
            assert_eq!(guard.observe(&snapshot()), Ok(()));
            let revoked = Snapshot {
                state: State::Revoked,
                ..snapshot()
            };
            assert_eq!(guard.observe(&revoked), Err(Revoked));
            refused_before_auth(&mut guard, wrong, -1, InvalidScope);
            assert_eq!(guard.observe(&snapshot()), Err(Revoked));
        }
    }

    #[test]
    fn simultaneous_and_later_evidence_choose_the_strongest_terminal_fence() {
        let mut persistent = guard();
        let mut live = Snapshot {
            state: State::Revoked,
            policy: None,
            ..snapshot()
        };
        for reason in [Revoked, Locked, Immutable, LegalHold] {
            match reason {
                Locked => live.locked = Some(true),
                Immutable => live.immutable = Some(true),
                LegalHold => live.hold = Some(Hold::Discovery),
                _ => {}
            }
            refused_before_auth(&mut guard(), live, i64::MAX, reason);
            refused_before_auth(&mut persistent, live, -1, reason);
            let stale = Snapshot {
                state: State::Quarantined,
                ..snapshot()
            };
            refused_before_auth(&mut persistent, stale, -1, reason);
            refused_before_auth(&mut persistent, snapshot(), 0, reason);
        }
        let mut guard = guard();
        let held = Snapshot {
            hold: Some(Hold::Litigation),
            ..snapshot()
        };
        assert_eq!(guard.observe(&held), Err(LegalHold));
        refused_before_auth(&mut guard, snapshot(), 1, LegalHold);
    }

    #[test]
    fn incomplete_or_transient_reads_and_bypass_never_admit_or_latch() {
        let mut guard = guard();
        let live = snapshot();
        for missing in [
            Snapshot {
                state: State::Quarantined,
                ..live
            },
            Snapshot {
                state: State::Inactive,
                ..live
            },
            Snapshot { hold: None, ..live },
            Snapshot {
                immutable: None,
                ..live
            },
            Snapshot {
                locked: None,
                ..live
            },
        ] {
            refused_before_auth(&mut guard, missing, 15, Unavailable);
        }
        for (policy, reason) in [
            (
                Policy {
                    enabled: false,
                    ..policy()
                },
                AuditDisabled,
            ),
            (
                Policy {
                    bypass: true,
                    ..policy()
                },
                BypassForbidden,
            ),
        ] {
            refused_before_auth(
                &mut guard,
                Snapshot {
                    policy: Some(policy),
                    ..live
                },
                15,
                reason,
            );
        }
        guard
            .check(
                &live,
                1,
                |_| mutation(&MailboxAuthority::Owner, FolderBind),
                |_| true,
            )
            .unwrap();
    }

    #[test]
    fn invalid_policy_and_clock_cannot_poison_retention_or_time() {
        for ceiling in [-1, 0, MAX_RETENTION_DAYS + 1, i64::MAX] {
            assert!(matches!(
                SharedAuditDelegateGuard::new(binding(), ceiling),
                Err(InvalidPolicy)
            ));
        }
        let mut guard = guard();
        let live = snapshot();
        let owner = |_| mutation(&MailboxAuthority::Owner, SendAs);
        guard.check(&live, 10, owner, |_| true).unwrap();
        for days in [-1, 0, 91, i64::MAX] {
            let policy = Some(Policy {
                retention_days: days,
                ..policy()
            });
            refused_before_auth(
                &mut guard,
                Snapshot { policy, ..live },
                MAX_TIME,
                InvalidPolicy,
            );
        }
        let foreign = Binding {
            actor_id: ActorId::new(43).unwrap(),
            ..binding()
        };
        for policy in [
            None,
            Some(Policy {
                binding: foreign,
                ..policy()
            }),
        ] {
            refused_before_auth(
                &mut guard,
                Snapshot { policy, ..live },
                MAX_TIME,
                InvalidPolicy,
            );
        }
        let stricter = Snapshot {
            policy: Some(Policy {
                retention_days: 90,
                ..policy()
            }),
            ..live
        };
        for now in [-1, 9, MAX_TIME + 1, i64::MAX] {
            refused_before_auth(&mut guard, stricter, now, InvalidTime);
        }
        assert_eq!((guard.last_now, guard.held_floor), (10, 30));
        guard.check(&stricter, 10, owner, |_| true).unwrap();
        guard
            .check(&live, MAX_TIME, owner, |e| e.retention_days == 90)
            .unwrap();
        assert_eq!((guard.last_now, guard.held_floor), (MAX_TIME, 90));
    }

    #[test]
    fn direct_session_requires_matching_sealed_domain_actor_and_generation() {
        let b = binding();
        let identity = (b.actor_id, b.generation);
        let other = (ActorId::new(52).unwrap(), b.generation);
        let user = Session {
            identity,
            domain: Some(b.tenant_id),
            direct: true,
        };
        for bad in [
            Session {
                domain: None,
                ..user
            },
            Session {
                domain: Some(18),
                ..user
            },
            Session {
                direct: false,
                ..user
            },
            Session {
                identity: other,
                ..user
            },
            Session {
                identity: (b.actor_id, Generation(0)),
                ..user
            },
        ] {
            assert_eq!(bad.require_direct_user(b, bad.identity), Err(Forbidden));
        }
        for bad in [other, (b.actor_id, Generation(4))] {
            assert_eq!(user.require_direct_user(b, bad), Err(Forbidden));
        }
        assert_eq!(user.require_direct_user(b, identity), Ok(()));
    }

    #[test]
    fn security_permissions_match_canonical_perm_classes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|row| row.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(name, _)| name.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn disable_requires_enforced_exact_class_and_permission_specific_reach() {
        let security = BTreeSet::from(["security".to_owned()]);
        let grants = BTreeSet::from([WRITE.to_owned()]);
        let tenant = binding().tenant_id;
        let scope = Some(tenant);
        let check = |classes: Option<&BTreeSet<String>>, permissions: &BTreeSet<String>| {
            require_writer(
                tenant,
                scope,
                1,
                true,
                classes,
                permissions,
                |_| unreachable!(),
            )
        };
        assert_eq!(check(None, &grants), Err(Forbidden));
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["audit".into()]),
            BTreeSet::from(["security".into(), "system".into()]),
        ] {
            assert_eq!(check(Some(&classes), &grants), Err(Forbidden));
        }
        for bad in [
            "users.impersonate",
            "compliance.write.extra",
            "audit.read",
            "users.create",
        ] {
            let mixed = BTreeSet::from([WRITE.to_owned(), bad.to_owned()]);
            assert_eq!(check(Some(&security), &mixed), Err(Forbidden));
        }
        assert_eq!(
            check(Some(&security), &BTreeSet::from(["compliance.read".into()])),
            Err(Forbidden)
        );
        let writer = |scope, roles, unconfined, global| {
            require_writer(
                tenant,
                scope,
                roles,
                unconfined,
                Some(&security),
                &grants,
                |wanted| global && wanted == [WRITE],
            )
        };
        assert_eq!(writer(Some(18), 1, true, true), Err(Forbidden));
        assert_eq!(writer(scope, 0, true, true), Err(Forbidden));
        assert_eq!(writer(scope, 1, false, true), Err(Forbidden));
        for (scope, roles) in [(scope, 2), (None, 1)] {
            assert_eq!(writer(scope, roles, true, false), Err(Forbidden));
            assert_eq!(
                writer(scope, roles, true, true),
                Ok(EventKind::DisableAudit)
            );
        }
        let all = SECURITY_PERMISSIONS
            .iter()
            .copied()
            .map(String::from)
            .collect();
        let authorize = |_| check(Some(&security), &all);
        let mut guard = guard();
        assert_eq!(
            guard.check(&snapshot(), 1, authorize, |_| false),
            Err(AuditFailed)
        );
        guard
            .check(&snapshot(), 1, authorize, |event| {
                event.kind == EventKind::DisableAudit
            })
            .unwrap();
    }
}
