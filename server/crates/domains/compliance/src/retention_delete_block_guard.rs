//! Preservation preflight for one immutable item. Keep the guard across requests,
//! including refusals. Supply trusted live evidence and UTC Unix seconds. Restore
//! durable protection and clock history before serving an item after restart.
//! A writer must recheck under lock and commit protection and audit together.
//! Expiry only permits disposition review. This guard performs no deletion or I/O.
#![forbid(unsafe_code)]

use crate::hold_scope_resolver::{expiry_after_days, Item};
use crate::retention_label_cascade::Holds;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

const WRITE: &str = "compliance.write";
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// The item generation identifies an incarnation, independent of actor sessions
/// and policy revisions. The retention origin cannot move on extension.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub item: Item,
    pub generation: Generation,
    pub start_unix_seconds: i64,
}

/// Trusted tenant limits, independent of both live and proposed policy.
#[derive(Clone, Copy)]
pub struct Limits {
    pub tenant_id: i64,
    pub minimum_days: i64,
    pub maximum_days: i64,
}

#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub retention_days: i64,
    /// Policy lock, independent of other protections on this item.
    pub locked: bool,
    /// None means incomplete coverage. Only a complete, clear inventory
    /// can support disposition review.
    pub holds: Option<Holds>,
}

#[derive(Clone, Copy)]
pub enum Operation {
    Delete,
    Purge,
    Unlock,
    /// Absolute duration from the original start, in complete 24-hour days.
    Extend {
        retention_days: i64,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum Decision {
    Extended { retain_until_unix_seconds: i64 },
    EligibleForDeletionReview,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    Preserved,
    IncompleteHolds,
    InvalidTime,
    ClockRollback,
    InvalidPolicy,
    Shortening,
    NotAnExtension,
    RetentionActive,
    AlreadyExpired,
}

pub struct RetentionDeleteBlockGuard {
    binding: Binding,
    maximum_days: i64,
    floor_days: i64,
    preserved: bool,
    last_seen: i64,
}

fn require_direct_user(
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain_id: Option<i64>,
    tenant: i64,
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant_id: Option<&str>,
) -> Result<(), Denial> {
    if user != admin
        || user.1 == Generation(0)
        || domain_id != Some(tenant)
        || guest
        || impersonator.is_some()
        || agent_grant_id.is_some()
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn require_scope(
    tenant: i64,
    admin_scope: Option<i64>,
    assignments: usize,
    unconfined: bool,
    sod_classes: Option<&BTreeSet<String>>,
    has_permission: impl FnOnce(&str) -> bool,
    global_any: impl FnOnce(&[&str]) -> bool,
) -> Result<(), Denial> {
    // With multiple roles, an unrelated unconfined assignment cannot
    // establish that the role carrying compliance.write is unconfined.
    if admin_scope.is_some_and(|id| id != tenant)
        || assignments == 0
        || !unconfined
        || sod_classes.is_some_and(|classes| classes.len() != 1 || !classes.contains("security"))
        || !has_permission(WRITE)
        || ((assignments > 1 || admin_scope.is_none()) && !global_any(&[WRITE]))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

impl RetentionDeleteBlockGuard {
    /// Initialize once for a newly resolved item using server-owned limits.
    pub fn new(binding: Binding, limits: Limits) -> Result<Self, Denial> {
        let item = binding.item;
        if item.tenant_id <= 0
            || item.tenant_id != limits.tenant_id
            || item.mailbox_id <= 0
            || item.item_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Denial::Forbidden);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&binding.start_unix_seconds) {
            return Err(Denial::InvalidTime);
        }
        if !(1..=limits.maximum_days).contains(&limits.minimum_days) {
            return Err(Denial::InvalidPolicy);
        }
        expiry_after_days(binding.start_unix_seconds, limits.maximum_days)
            .map_err(|_| Denial::InvalidPolicy)?;
        Ok(Self {
            binding,
            maximum_days: limits.maximum_days,
            floor_days: limits.minimum_days,
            preserved: false,
            last_seen: binding.start_unix_seconds,
        })
    }

    /// Restore or record durable preservation evidence without live principals.
    /// Verifies the binding before updating `preserved` or `floor_days`.
    pub fn observe(&mut self, live: Snapshot) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        self.preserved |= live.locked
            || live
                .holds
                .is_some_and(|h| h.litigation || h.in_place || h.retention_lock);
        if (self.floor_days..=self.maximum_days).contains(&live.retention_days) {
            self.floor_days = live.retention_days;
        }
        Ok(())
    }

    /// Use fresh, sealed principals from the same request for every decision.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Snapshot,
        operation: Operation,
        now: i64,
    ) -> Result<Decision, Denial> {
        self.observe(live)?;
        let tenant = self.binding.item.tenant_id;
        require_direct_user(
            (user.user(), user.generation()),
            (admin.actor(), admin.generation()),
            user.domain_id(),
            tenant,
            user.is_guest(),
            user.impersonator(),
            user.agent_grant_id(),
        )?;
        require_scope(
            tenant,
            admin.enforced_domain_scope(),
            admin.role_group_ids().len(),
            admin.is_unconfined(),
            admin.sod_enforced().then(|| admin.active_sod_classes()),
            |permission| admin.require_permission(permission).is_ok(),
            |permissions| admin.global_any(permissions),
        )?;
        self.check(live, operation, now)
    }

    fn deadline(&self, days: i64) -> Result<i64, Denial> {
        if !(1..=self.maximum_days).contains(&days) {
            return Err(Denial::InvalidPolicy);
        }
        expiry_after_days(self.binding.start_unix_seconds, days).map_err(|_| Denial::InvalidPolicy)
    }

    fn check(
        &mut self,
        live: Snapshot,
        operation: Operation,
        now: i64,
    ) -> Result<Decision, Denial> {
        self.observe(live)?;
        // The ceiling was checked against the immutable start at construction.
        // Remember a stronger protected duration even on a refused request.
        if self.preserved {
            if !matches!(operation, Operation::Extend { retention_days } if retention_days > self.floor_days)
            {
                // A refused purge must not let a later extension rewind time.
                if (self.last_seen..=MAX_UNIX_SECONDS).contains(&now) {
                    self.last_seen = now;
                }
                return Err(Denial::Preserved);
            }
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        if now < self.last_seen {
            return Err(Denial::ClockRollback);
        }
        let until = self.deadline(live.retention_days)?;
        if live.retention_days < self.floor_days {
            return Err(Denial::Shortening);
        }
        // A trusted observation remains current even when hold coverage is
        // incomplete. A retry cannot rewind the clock to reopen an expired term.
        self.floor_days = live.retention_days;
        self.last_seen = now;
        live.holds.ok_or(Denial::IncompleteHolds)?;
        match operation {
            Operation::Unlock => Err(Denial::Preserved),
            Operation::Delete | Operation::Purge if now < until => Err(Denial::RetentionActive),
            Operation::Delete | Operation::Purge => Ok(Decision::EligibleForDeletionReview),
            Operation::Extend { retention_days } => {
                let deadline = self.deadline(retention_days)?;
                if retention_days <= self.floor_days {
                    Err(Denial::NotAnExtension)
                } else if now >= until {
                    Err(Denial::AlreadyExpired)
                } else {
                    self.floor_days = retention_days;
                    Ok(Decision::Extended {
                        retain_until_unix_seconds: deadline,
                    })
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::Operation::*;
    use super::*;

    const DAY: i64 = 86_400;
    const ITEM: Item = Item {
        tenant_id: 7,
        mailbox_id: 11,
        item_id: 13,
    };
    const BINDING: Binding = Binding {
        item: ITEM,
        generation: Generation(2),
        start_unix_seconds: 0,
    };
    const LIMITS: Limits = Limits {
        tenant_id: 7,
        minimum_days: 2,
        maximum_days: 10,
    };
    const CLEAR: Holds = Holds {
        litigation: false,
        in_place: false,
        retention_lock: false,
    };
    const LIVE: Snapshot = Snapshot {
        binding: BINDING,
        retention_days: 2,
        locked: false,
        holds: Some(CLEAR),
    };

    fn guard() -> RetentionDeleteBlockGuard {
        RetentionDeleteBlockGuard::new(BINDING, LIMITS).unwrap()
    }

    fn extend(retention_days: i64) -> Operation {
        Extend { retention_days }
    }

    #[test]
    fn only_direct_same_session_users_in_the_bound_domain() {
        let actor = ActorId::new(1).unwrap();
        let user = (actor, Generation(3));
        let direct = |admin, domain, guest, impersonator, agent| {
            require_direct_user(user, admin, domain, 7, guest, impersonator, agent)
        };
        assert_eq!(direct(user, Some(7), false, None, None), Ok(()));
        for domain in [None, Some(0), Some(8)] {
            assert_eq!(direct(user, domain, false, None, None), Err(Forbidden));
        }
        for admin in [(actor, Generation(4)), (ActorId::new(2).unwrap(), user.1)] {
            assert_eq!(direct(admin, Some(7), false, None, None), Err(Forbidden));
        }
        let zero = (actor, Generation(0));
        assert_eq!(
            require_direct_user(zero, zero, Some(7), 7, false, None, None),
            Err(Forbidden)
        );
        for (guest, impersonator, agent) in [
            (true, None, None),
            (false, Some(actor), None),
            (false, None, Some("")),
        ] {
            assert_eq!(
                direct(user, Some(7), guest, impersonator, agent),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn exact_permission_security_class_and_assignment_reach() {
        let security = BTreeSet::from(["security".to_owned()]);
        let check = |scope, roles, unconfined, classes, permission: &str, global: &str| {
            require_scope(
                7,
                scope,
                roles,
                unconfined,
                classes,
                |required| required == permission,
                |required| required == [global],
            )
        };
        let scoped = Some(7);
        let sod = Some(&security);
        let write = "compliance.write";
        assert_eq!(check(scoped, 1, true, sod, write, ""), Ok(()));
        assert_eq!(check(None, 1, true, None, write, write), Ok(()));
        assert_eq!(check(scoped, 2, true, sod, write, write), Ok(()));
        for denied in [
            check(Some(8), 2, true, sod, write, write),
            check(scoped, 0, true, sod, write, write),
            check(scoped, 1, false, sod, write, write),
            check(scoped, 2, true, sod, write, "compliance.read"),
            check(None, 1, true, sod, write, ""),
            check(scoped, 1, true, sod, "compliance.read", write),
            check(scoped, 1, true, sod, "compliance.write.extra", write),
        ] {
            assert_eq!(denied, Err(Forbidden));
        }
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["audit".to_owned()]),
            BTreeSet::from(["system".to_owned()]),
            BTreeSet::from(["security".to_owned(), "audit".to_owned()]),
        ] {
            assert_eq!(
                require_scope(7, scoped, 1, true, Some(&classes), |_| true, |_| true),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn reject_invalid_binding_limits_and_unrepresentable_deadlines() {
        for item in [
            Item {
                tenant_id: 0,
                ..ITEM
            },
            Item {
                tenant_id: 8,
                ..ITEM
            },
            Item {
                mailbox_id: 0,
                ..ITEM
            },
            Item {
                item_id: -1,
                ..ITEM
            },
        ] {
            assert_eq!(
                RetentionDeleteBlockGuard::new(Binding { item, ..BINDING }, LIMITS).err(),
                Some(Forbidden)
            );
        }
        let zero = Binding {
            generation: Generation(0),
            ..BINDING
        };
        assert_eq!(
            RetentionDeleteBlockGuard::new(zero, LIMITS).err(),
            Some(Forbidden)
        );
        for (minimum_days, maximum_days) in [(0, 2), (3, 2), (1, i64::MAX), (1, i64::MAX / DAY)] {
            let limits = Limits {
                minimum_days,
                maximum_days,
                ..LIMITS
            };
            assert_eq!(
                RetentionDeleteBlockGuard::new(BINDING, limits).err(),
                Some(InvalidPolicy)
            );
        }
        let start = MAX_UNIX_SECONDS - 10 * DAY;
        for (start_unix_seconds, error) in [(-1, InvalidTime), (start + 1, InvalidPolicy)] {
            let binding = Binding {
                start_unix_seconds,
                ..BINDING
            };
            assert_eq!(
                RetentionDeleteBlockGuard::new(binding, LIMITS).err(),
                Some(error)
            );
        }
        let binding = Binding {
            start_unix_seconds: start,
            ..BINDING
        };
        let mut guard = RetentionDeleteBlockGuard::new(binding, LIMITS).unwrap();
        let live = Snapshot { binding, ..LIVE };
        assert_eq!(guard.check(live, extend(10), start - 1), Err(ClockRollback));
        assert_eq!(
            guard.check(live, extend(10), start),
            Ok(Decision::Extended {
                retain_until_unix_seconds: MAX_UNIX_SECONDS
            })
        );
    }

    #[test]
    fn foreign_evidence_can_neither_set_nor_probe_a_latch() {
        let mut guard = guard();
        for binding in [
            Binding {
                item: Item {
                    tenant_id: 8,
                    ..ITEM
                },
                ..BINDING
            },
            Binding {
                item: Item {
                    mailbox_id: 12,
                    ..ITEM
                },
                ..BINDING
            },
            Binding {
                item: Item {
                    item_id: 14,
                    ..ITEM
                },
                ..BINDING
            },
            Binding {
                generation: Generation(3),
                ..BINDING
            },
            Binding {
                start_unix_seconds: 1,
                ..BINDING
            },
        ] {
            let foreign = Snapshot {
                binding,
                locked: true,
                ..LIVE
            };
            assert_eq!(guard.check(foreign, Purge, -1), Err(Forbidden));
            assert_eq!(guard.check(LIVE, Delete, 0), Err(RetentionActive));
            let mut protected = RetentionDeleteBlockGuard::new(BINDING, LIMITS).unwrap();
            let locked = Snapshot {
                locked: true,
                ..LIVE
            };
            assert_eq!(protected.check(locked, Purge, 0), Err(Preserved));
            assert_eq!(protected.check(foreign, Purge, -1), Err(Forbidden));
        }
    }

    #[test]
    fn every_protection_survives_bad_time_bad_policy_and_later_clear_snapshots() {
        for (locked, holds) in [
            (true, None),
            (
                false,
                Some(Holds {
                    litigation: true,
                    ..CLEAR
                }),
            ),
            (
                false,
                Some(Holds {
                    in_place: true,
                    ..CLEAR
                }),
            ),
            (
                false,
                Some(Holds {
                    retention_lock: true,
                    ..CLEAR
                }),
            ),
        ] {
            for (now, retention_days) in [(-1, 0), (i64::MAX, i64::MAX), (3 * DAY, 2)] {
                let mut guard = guard();
                let evidence = Snapshot {
                    locked,
                    holds,
                    retention_days,
                    ..LIVE
                };
                assert_eq!(guard.check(evidence, Purge, now), Err(Preserved));
                for operation in [Delete, Purge, Unlock, extend(1), extend(2)] {
                    assert_eq!(guard.check(LIVE, operation, -1), Err(Preserved));
                    assert_eq!(guard.check(LIVE, operation, 4 * DAY), Err(Preserved));
                }
            }
        }
    }

    #[test]
    fn even_a_failed_extension_latches_and_only_valid_policy_can_raise_the_floor() {
        let mut guard = guard();
        let locked = Snapshot {
            locked: true,
            retention_days: 5,
            ..LIVE
        };
        assert_eq!(guard.check(locked, extend(6), -1), Err(InvalidTime));
        assert_eq!(guard.check(LIVE, extend(4), 0), Err(Preserved));
        assert_eq!(guard.check(LIVE, extend(6), 0), Err(Shortening));
        for retention_days in [i64::MIN, 0, 1, 4, 11, i64::MAX] {
            let bad = Snapshot {
                retention_days,
                ..LIVE
            };
            assert_eq!(guard.check(bad, Delete, i64::MAX), Err(Preserved));
            assert_eq!(guard.floor_days, 5);
        }
        assert_eq!(
            guard.check(locked, extend(6), 0),
            Ok(Decision::Extended {
                retain_until_unix_seconds: 6 * DAY
            })
        );
        assert_eq!(guard.check(locked, extend(7), 0), Err(Shortening));
        assert_eq!(guard.check(LIVE, Purge, 7 * DAY), Err(Preserved));
    }

    #[test]
    fn restored_retention_cannot_be_shortened_without_a_hold() {
        let extended = Snapshot {
            retention_days: 5,
            ..LIVE
        };
        for holds in [Some(CLEAR), None] {
            let mut guard = guard();
            assert_eq!(guard.observe(Snapshot { holds, ..extended }), Ok(()));
            assert_eq!(guard.check(LIVE, Purge, 2 * DAY), Err(Shortening));
            assert_eq!(
                guard.check(extended, Delete, 5 * DAY - 1),
                Err(RetentionActive)
            );
            assert_eq!(
                guard.check(extended, Purge, 5 * DAY),
                Ok(Decision::EligibleForDeletionReview)
            );
        }
    }

    #[test]
    fn extensions_are_strict_and_replays_cannot_reset_the_original_clock() {
        let mut guard = guard();
        for days in [1, 2] {
            assert_eq!(guard.check(LIVE, extend(days), 0), Err(NotAnExtension));
        }
        for days in [i64::MIN, 0, 11, i64::MAX] {
            assert_eq!(guard.check(LIVE, extend(days), DAY), Err(InvalidPolicy));
        }
        assert_eq!(
            guard.check(LIVE, extend(3), DAY),
            Ok(Decision::Extended {
                retain_until_unix_seconds: 3 * DAY
            })
        );
        let extended = Snapshot {
            retention_days: 3,
            ..LIVE
        };
        assert_eq!(guard.check(LIVE, Purge, 2 * DAY), Err(Shortening));
        assert_eq!(guard.check(extended, extend(3), DAY), Err(NotAnExtension));
        assert_eq!(
            guard.check(extended, Delete, 3 * DAY - 1),
            Err(RetentionActive)
        );
        assert_eq!(
            guard.check(extended, extend(4), 3 * DAY),
            Err(AlreadyExpired)
        );
        assert_eq!(
            guard.check(extended, Purge, 3 * DAY),
            Ok(Decision::EligibleForDeletionReview)
        );
    }

    #[test]
    fn expiry_requires_complete_clear_evidence_and_preserves_the_minimum() {
        for operation in [Delete, Purge] {
            let mut guard = guard();
            let missing = Snapshot {
                holds: None,
                ..LIVE
            };
            let short = Snapshot {
                retention_days: 1,
                ..LIVE
            };
            assert_eq!(guard.check(short, operation, DAY), Err(Shortening));
            assert_eq!(
                guard.check(LIVE, operation, 2 * DAY - 1),
                Err(RetentionActive)
            );
            assert_eq!(
                guard.check(missing, operation, 2 * DAY),
                Err(IncompleteHolds)
            );
            assert_eq!(guard.check(LIVE, extend(3), DAY), Err(ClockRollback));
            assert_eq!(
                guard.check(LIVE, operation, 2 * DAY),
                Ok(Decision::EligibleForDeletionReview)
            );
            assert_eq!(guard.check(LIVE, Unlock, 2 * DAY), Err(Preserved));
        }
    }

    #[test]
    fn decisions_and_denials_are_independent_of_item_identity() {
        let other = Item {
            tenant_id: 19,
            mailbox_id: 23,
            item_id: 29,
        };
        let outcomes = |item: Item| {
            let binding = Binding { item, ..BINDING };
            let limits = Limits {
                tenant_id: item.tenant_id,
                ..LIMITS
            };
            let mut guard = RetentionDeleteBlockGuard::new(binding, limits).unwrap();
            let live = Snapshot { binding, ..LIVE };
            let locked = Snapshot {
                locked: true,
                ..live
            };
            [
                guard.check(live, Delete, 0),
                guard.check(live, extend(3), 0),
                guard.check(locked, Purge, 4 * DAY),
            ]
        };
        assert_eq!(outcomes(ITEM), outcomes(other));
    }

    #[test]
    fn invalid_clocks_never_advance_time_and_valid_refusals_prevent_rollback() {
        for locked in [false, true] {
            let mut guard = guard();
            let live = Snapshot { locked, ..LIVE };
            for now in [i64::MIN, -1, MAX_UNIX_SECONDS + 1, i64::MAX] {
                assert_eq!(guard.check(live, extend(3), now), Err(InvalidTime));
            }
            let reason = if locked { Preserved } else { RetentionActive };
            assert_eq!(guard.check(live, Purge, DAY), Err(reason));
            assert_eq!(guard.check(live, extend(3), DAY - 1), Err(ClockRollback));
            assert_eq!(
                guard.check(live, extend(3), DAY),
                Ok(Decision::Extended {
                    retain_until_unix_seconds: 3 * DAY
                })
            );
        }
    }
}
