//! All-or-nothing preflight for an explicit batch of notebook trash. After
//! Notes admission, resolve the ACL, policy and exact items from live storage.
//! Times are UTC Unix seconds. Serialize calls per notebook and recheck the
//! same items, grants, protections and clock in the deletion transaction.
//! The writer owns durable audit and watermark updates. Blob GC stays separate.
#![forbid(unsafe_code)]

use crate::hierarchy_cycle_guard::Id;
pub use crate::page_history_gc_guard::{Scope, MAX_BATCH_BYTES, MAX_BATCH_COUNT};
use crate::recovery::{Policy, Protection};
use setjoin_authz::principals::UserPrincipal;
use std::collections::HashSet;

/// Trusted lookup for this request. Set `purge_admin_id` only for an explicit
/// permanent-purge grant on this notebook after RBAC and separation-of-duties
/// checks. A generic admin role or notebook membership does not qualify.
#[derive(Clone, Copy)]
pub struct NotebookAcl {
    pub scope: Scope,
    pub owner_id: i64,
    pub purge_admin_id: Option<i64>,
}

pub struct Access {
    acl: NotebookAcl,
    tenant_id: Option<i64>,
    actor_id: i64,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl Access {
    pub fn from_principal(user: &UserPrincipal, acl: NotebookAcl) -> Self {
        Self {
            acl,
            tenant_id: user.domain_id(),
            actor_id: user.user().get(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
        }
    }

    fn require_direct_user(&self) -> Result<(), PurgeError> {
        if self.guest || self.impersonated || self.agent || self.actor_id <= 0 {
            return Err(PurgeError::Forbidden);
        }
        Ok(())
    }

    fn authorize(&self, scope: Scope) -> Result<(), PurgeError> {
        self.require_direct_user()?;
        if self.tenant_id != Some(scope.tenant_id)
            || self.acl.scope != scope
            || self.acl.owner_id <= 0
            || (self.actor_id != self.acl.owner_id
                && self.acl.purge_admin_id != Some(self.actor_id))
        {
            return Err(PurgeError::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct PurgePolicy {
    /// A positive minimum age. The exact deadline is eligible.
    pub grace_secs: i64,
    pub max_batch_count: usize,
    pub max_batch_bytes: u64,
}

/// Use the current trash entry and effective restrictions across all affected
/// content. Missing evidence and session-only section unlocks cannot authorize
/// permanent deletion.
#[derive(Clone, Copy)]
pub struct TrashItem {
    pub scope: Scope,
    pub id: Id,
    pub trashed_at_utc: Option<i64>,
    pub policy: Option<Policy>,
    pub protection: Option<Protection>,
    /// Total logical bytes removed, including attachment references.
    pub bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PurgeError {
    InvalidScope,
    Forbidden,
    InvalidPolicy,
    InvalidTimestamp,
    ClockRollback,
    CountLimit,
    ByteLimit,
    InvalidItem,
    NotTrashed,
    PolicyBlocked(Policy),
    ProtectedSection,
    UnknownProtection,
    GracePeriod,
    Overflow,
    AllocationFailed,
    AuditUnavailable,
}

/// Decision only. Never include identifiers or partial totals on denial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditSummary {
    Admitted { count: usize, total_bytes: u64 },
    Denied(PurgeError),
}

pub struct PurgeGuard {
    scope: Scope,
    last_admitted_utc: i64,
}

impl PurgeGuard {
    /// Restore the trusted watermark for this scope. Use zero for a first run.
    pub fn new(scope: Scope, last_admitted_utc: i64) -> Result<Self, PurgeError> {
        if scope.tenant_id <= 0 || scope.notebook_id == [0; 16] {
            return Err(PurgeError::InvalidScope);
        }
        if last_admitted_utc < 0 {
            return Err(PurgeError::InvalidTimestamp);
        }
        Ok(Self {
            scope,
            last_admitted_utc,
        })
    }

    /// Submit one decision to the trusted audit sink. Only an acknowledged
    /// admission advances the clock. Further batches may use the same second.
    pub fn admit_batch(
        &mut self,
        access: Access,
        policy: PurgePolicy,
        now_utc: i64,
        items: &[TrashItem],
        audit: impl FnOnce(AuditSummary) -> bool,
    ) -> Result<(), PurgeError> {
        let result = self.check_batch(&access, policy, now_utc, items);
        let summary = match result {
            Ok(total_bytes) => AuditSummary::Admitted {
                count: items.len(),
                total_bytes,
            },
            Err(error) => AuditSummary::Denied(error),
        };
        if !audit(summary) {
            return Err(PurgeError::AuditUnavailable);
        }
        result?;
        self.last_admitted_utc = now_utc;
        Ok(())
    }

    fn check_batch(
        &self,
        access: &Access,
        policy: PurgePolicy,
        now_utc: i64,
        items: &[TrashItem],
    ) -> Result<u64, PurgeError> {
        access.authorize(self.scope)?;
        if policy.grace_secs <= 0
            || !(1..=MAX_BATCH_COUNT).contains(&policy.max_batch_count)
            || !(1..=MAX_BATCH_BYTES).contains(&policy.max_batch_bytes)
        {
            return Err(PurgeError::InvalidPolicy);
        }
        if now_utc < 0 {
            return Err(PurgeError::InvalidTimestamp);
        }
        if now_utc < self.last_admitted_utc {
            return Err(PurgeError::ClockRollback);
        }
        if !(1..=policy.max_batch_count).contains(&items.len()) {
            return Err(PurgeError::CountLimit);
        }
        if items.iter().any(|item| item.scope != self.scope) {
            return Err(PurgeError::InvalidScope);
        }

        let mut seen = HashSet::new();
        seen.try_reserve(items.len())
            .map_err(|_| PurgeError::AllocationFailed)?;
        let mut total = 0_u64;
        for item in items {
            if item.id == [0; 16] || item.bytes == 0 || !seen.insert(item.id) {
                return Err(PurgeError::InvalidItem);
            }
            item.check_retention(now_utc, policy.grace_secs)?;
            total = total.checked_add(item.bytes).ok_or(PurgeError::Overflow)?;
            if total > policy.max_batch_bytes {
                return Err(PurgeError::ByteLimit);
            }
        }
        Ok(total)
    }
}

impl TrashItem {
    fn check_retention(&self, now_utc: i64, grace_secs: i64) -> Result<(), PurgeError> {
        match self.policy.ok_or(PurgeError::UnknownProtection)? {
            Policy::Clear => {}
            blocked => return Err(PurgeError::PolicyBlocked(blocked)),
        }
        if self.protection.ok_or(PurgeError::UnknownProtection)? != Protection::Open {
            return Err(PurgeError::ProtectedSection);
        }
        let trashed = self.trashed_at_utc.ok_or(PurgeError::NotTrashed)?;
        if !(0..=now_utc).contains(&trashed) {
            return Err(PurgeError::InvalidTimestamp);
        }
        let deadline = trashed
            .checked_add(grace_secs)
            .ok_or(PurgeError::Overflow)?;
        if now_utc < deadline {
            return Err(PurgeError::GracePeriod);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope = Scope {
        tenant_id: 7,
        notebook_id: [8; 16],
    };
    const POLICY: PurgePolicy = PurgePolicy {
        grace_secs: 10,
        max_batch_count: 2,
        max_batch_bytes: 100,
    };
    const ACL: NotebookAcl = NotebookAcl {
        scope: SCOPE,
        owner_id: 11,
        purge_admin_id: Some(12),
    };

    fn access(actor_id: i64) -> Access {
        Access {
            acl: ACL,
            tenant_id: Some(SCOPE.tenant_id),
            actor_id,
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn item(id: u8) -> TrashItem {
        TrashItem {
            scope: SCOPE,
            id: [id; 16],
            trashed_at_utc: Some(0),
            policy: Some(Policy::Clear),
            protection: Some(Protection::Open),
            bytes: 50,
        }
    }

    fn denied(
        guard: &mut PurgeGuard,
        actor: Access,
        policy: PurgePolicy,
        now: i64,
        items: &[TrashItem],
        error: PurgeError,
    ) {
        let before = guard.last_admitted_utc;
        let mut audit = None;
        let result = guard.admit_batch(actor, policy, now, items, |summary| {
            audit = Some(summary);
            true
        });
        assert_eq!(result, Err(error));
        assert_eq!(audit, Some(AuditSummary::Denied(error)));
        assert_eq!(guard.last_admitted_utc, before);
    }

    #[test]
    fn owner_and_scoped_admin_at_exact_limits_emit_only_totals() -> Result<(), PurgeError> {
        let mut guard = PurgeGuard::new(SCOPE, 0)?;
        for actor in [11, 12] {
            let mut audit = None;
            guard.admit_batch(access(actor), POLICY, 10, &[item(1), item(2)], |summary| {
                audit = Some(summary);
                true
            })?;
            assert_eq!(
                audit,
                Some(AuditSummary::Admitted {
                    count: 2,
                    total_bytes: 100,
                })
            );
        }
        Ok(())
    }

    #[test]
    fn acl_must_be_current_scoped_and_direct() -> Result<(), PurgeError> {
        let mut guard = PurgeGuard::new(SCOPE, 0)?;
        for actor in [
            access(0),
            access(13),
            Access {
                tenant_id: None,
                ..access(11)
            },
            Access {
                tenant_id: Some(8),
                ..access(12)
            },
            Access {
                guest: true,
                ..access(11)
            },
            Access {
                agent: true,
                ..access(12)
            },
            Access {
                impersonated: true,
                ..access(12)
            },
            Access {
                acl: NotebookAcl { owner_id: 0, ..ACL },
                ..access(12)
            },
            Access {
                acl: NotebookAcl {
                    purge_admin_id: None,
                    ..ACL
                },
                ..access(12)
            },
        ] {
            denied(
                &mut guard,
                actor,
                POLICY,
                10,
                &[item(1)],
                PurgeError::Forbidden,
            );
        }
        for scope in [
            Scope {
                tenant_id: 8,
                ..SCOPE
            },
            Scope {
                notebook_id: [9; 16],
                ..SCOPE
            },
        ] {
            let foreign = Access {
                acl: NotebookAcl { scope, ..ACL },
                ..access(12)
            };
            denied(&mut guard, foreign, POLICY, 10, &[], PurgeError::Forbidden);
            let tail = TrashItem { scope, ..item(2) };
            denied(
                &mut guard,
                access(11),
                POLICY,
                10,
                &[item(1), tail],
                PurgeError::InvalidScope,
            );
        }
        Ok(())
    }

    #[test]
    fn any_restriction_vetoes_the_entire_batch_for_both_roles() -> Result<(), PurgeError> {
        let mut guard = PurgeGuard::new(SCOPE, 0)?;
        for actor in [11, 12] {
            for (policy, protection, error) in [
                (
                    Some(Policy::LegalHold),
                    Some(Protection::Open),
                    PurgeError::PolicyBlocked(Policy::LegalHold),
                ),
                (
                    Some(Policy::Retention),
                    Some(Protection::Open),
                    PurgeError::PolicyBlocked(Policy::Retention),
                ),
                (None, Some(Protection::Open), PurgeError::UnknownProtection),
                (Some(Policy::Clear), None, PurgeError::UnknownProtection),
                (
                    Some(Policy::Clear),
                    Some(Protection::Locked),
                    PurgeError::ProtectedSection,
                ),
                (
                    Some(Policy::Clear),
                    Some(Protection::UnlockedFor(actor)),
                    PurgeError::ProtectedSection,
                ),
            ] {
                let tail = TrashItem {
                    policy,
                    protection,
                    ..item(2)
                };
                denied(
                    &mut guard,
                    access(actor),
                    POLICY,
                    100,
                    &[item(1), tail],
                    error,
                );
            }
        }
        Ok(())
    }

    #[test]
    fn validate_scope_and_policy_before_empty_input() -> Result<(), PurgeError> {
        for scope in [
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                tenant_id: -1,
                ..SCOPE
            },
            Scope {
                notebook_id: [0; 16],
                ..SCOPE
            },
        ] {
            assert!(matches!(
                PurgeGuard::new(scope, 0),
                Err(PurgeError::InvalidScope)
            ));
        }
        let mut guard = PurgeGuard::new(SCOPE, 0)?;
        for policy in [
            PurgePolicy {
                grace_secs: -1,
                ..POLICY
            },
            PurgePolicy {
                grace_secs: 0,
                ..POLICY
            },
            PurgePolicy {
                max_batch_count: 0,
                ..POLICY
            },
            PurgePolicy {
                max_batch_count: MAX_BATCH_COUNT + 1,
                ..POLICY
            },
            PurgePolicy {
                max_batch_bytes: 0,
                ..POLICY
            },
            PurgePolicy {
                max_batch_bytes: MAX_BATCH_BYTES + 1,
                ..POLICY
            },
        ] {
            denied(
                &mut guard,
                access(11),
                policy,
                10,
                &[],
                PurgeError::InvalidPolicy,
            );
        }
        denied(
            &mut guard,
            access(11),
            POLICY,
            10,
            &[],
            PurgeError::CountLimit,
        );
        Ok(())
    }

    #[test]
    fn enforce_distinct_ids_and_aggregate_count_and_bytes() -> Result<(), PurgeError> {
        let mut guard = PurgeGuard::new(SCOPE, 0)?;
        denied(
            &mut guard,
            access(11),
            POLICY,
            10,
            &[item(1), item(2), item(3)],
            PurgeError::CountLimit,
        );
        for (tail, error) in [
            (item(0), PurgeError::InvalidItem),
            (item(1), PurgeError::InvalidItem),
            (
                TrashItem {
                    bytes: 0,
                    ..item(2)
                },
                PurgeError::InvalidItem,
            ),
            (
                TrashItem {
                    bytes: 51,
                    ..item(2)
                },
                PurgeError::ByteLimit,
            ),
            (
                TrashItem {
                    bytes: u64::MAX,
                    ..item(2)
                },
                PurgeError::Overflow,
            ),
        ] {
            denied(&mut guard, access(11), POLICY, 10, &[item(1), tail], error);
        }
        Ok(())
    }

    #[test]
    fn grace_runs_from_each_current_trash_entry_and_cannot_wrap() -> Result<(), PurgeError> {
        let mut guard = PurgeGuard::new(SCOPE, 0)?;
        for (trashed_at_utc, now, error) in [
            (None, 20, PurgeError::NotTrashed),
            (Some(-1), 20, PurgeError::InvalidTimestamp),
            (Some(21), 20, PurgeError::InvalidTimestamp),
            (Some(11), 20, PurgeError::GracePeriod),
            (Some(i64::MAX - 9), i64::MAX, PurgeError::Overflow),
        ] {
            let tail = TrashItem {
                trashed_at_utc,
                ..item(2)
            };
            denied(&mut guard, access(12), POLICY, now, &[item(1), tail], error);
        }
        let tail = TrashItem {
            trashed_at_utc: Some(11),
            ..item(2)
        };
        guard.admit_batch(access(12), POLICY, 21, &[item(1), tail], |_| true)
    }

    #[test]
    fn only_acknowledged_admission_advances_the_scoped_clock() -> Result<(), PurgeError> {
        assert!(matches!(
            PurgeGuard::new(SCOPE, -1),
            Err(PurgeError::InvalidTimestamp)
        ));
        let mut guard = PurgeGuard::new(SCOPE, 20)?;
        denied(
            &mut guard,
            access(11),
            POLICY,
            -1,
            &[item(1)],
            PurgeError::InvalidTimestamp,
        );
        denied(
            &mut guard,
            access(11),
            POLICY,
            19,
            &[item(1)],
            PurgeError::ClockRollback,
        );
        assert_eq!(
            guard.admit_batch(access(11), POLICY, 100, &[item(1)], |_| false),
            Err(PurgeError::AuditUnavailable)
        );
        guard.admit_batch(access(11), POLICY, 21, &[item(1)], |_| true)?;
        denied(
            &mut guard,
            access(12),
            POLICY,
            20,
            &[item(2)],
            PurgeError::ClockRollback,
        );
        Ok(())
    }
}
