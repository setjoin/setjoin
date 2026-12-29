//! Automatic primary-to-Online-Archive move preflight. Keep one guard per
//! directory binding across batches and retries. Restore durable fences before
//! reuse after restart. Supply trusted snapshots and recheck under the move
//! lock. The reducer owns reservations, audited copies and source removal.
#![forbid(unsafe_code)]

use crate::archive_mailbox_policy::{ArchiveMailbox, Binding, Error as ArchiveError, State};
use crate::archive_move_quota_guard::{
    self as quota, Attempt, Item, Policy, MAX_BATCH_BYTES, MAX_BATCH_ITEMS,
};
use crate::mailbox_quota::{Disposition, Store};
use crate::recoverable_items::Hold;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::BTreeSet;

const MAX_TIME: i64 = 253_402_300_799; // Last UTC Unix second of year 9999.

/// The directory row independently identifies the binding. Resolve protection
/// across both stores and the entire selection, even on a partial batch read.
/// Report any known hold or lock. Only complete evidence can attest clearance.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub archive: ArchiveMailbox,
    pub hold: Option<Hold>,
    pub locked: Option<bool>,
    pub policy: Option<Policy>,
    pub operation_id: [u8; 16],
    pub items: &'a [Item],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    LegalHold,
    Locked,
    Revoked,
    Forbidden,
    InvalidTime,
    Inactive,
    IncompleteProtection,
    InvalidPolicy,
    InsufficientHeadroom,
    Batch(quota::Error),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct Decision {
    pub batch_items: usize,
    pub batch_bytes: u64,
    pub projected_archive_bytes: u64,
}

struct Authority<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonated: bool,
    agent: bool,
    domain: Option<i64>,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    sod: Option<&'a BTreeSet<String>>,
}

impl Authority<'_> {
    fn require_direct_user(
        &self,
        tenant: i64,
        permitted: impl FnOnce(&str) -> bool,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let [permission] = crate::USERS_CREATE;
        if self.user != self.admin
            || self.user.1 == Generation(0)
            || self.guest
            || self.impersonated
            || self.agent
            || self.domain != Some(tenant)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self.sod.is_some_and(|set| set.len() != 1 || !set.contains("system"))
            || !permitted(permission)
            // An unrelated unrestricted role cannot lift an OU restriction.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[permission]))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct AutoArchiveMoveGuard {
    binding: Binding,
    ceiling_bytes: u64,
    held_floor: u64,
    last_now: i64,
    terminal: Option<Denial>,
}

impl AutoArchiveMoveGuard {
    /// Pin the directory pair and the tenant's maximum receive threshold.
    /// The directory generation is independent of the actor's session.
    pub fn new(binding: Binding, ceiling_bytes: u64) -> Result<Self, Denial> {
        let Binding {
            primary,
            archive,
            generation,
        } = binding;
        if primary.tenant_id <= 0
            || primary.tenant_id != archive.tenant_id
            || primary.mailbox_id <= 0
            || archive.mailbox_id <= 0
            || primary == archive
            || generation == 0
        {
            return Err(Denial::InvalidScope);
        }
        if ceiling_bytes == 0 {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding,
            ceiling_bytes,
            held_floor: 0,
            last_now: 0,
            terminal: None,
        })
    }

    /// Accept lifecycle evidence without a session, clock or readable policy.
    /// Success here only means no terminal fence was observed.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.archive.binding != self.binding {
            return Err(Denial::InvalidScope);
        }
        let held = |hold| matches!(hold, Some(Hold::Litigation | Hold::Discovery));
        // Also honor individual rows if the aggregate is stale. The aggregate
        // covers selections beyond the hard inspection bound.
        let legal_hold = held(live.hold)
            || live
                .items
                .iter()
                .take(MAX_BATCH_ITEMS)
                .any(|item| item.mailbox == self.binding.primary && held(item.hold));
        for (present, reason) in [
            (legal_hold, Denial::LegalHold),
            (live.locked == Some(true), Denial::Locked),
            (live.archive.state == State::Revoked, Denial::Revoked),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Require fresh sealed principals for the same direct session. Never
    /// return the operation ID, source inventory or an authority to delete.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot<'_>,
        now: i64,
    ) -> Result<Decision, Denial> {
        self.check(live, now, |tenant| {
            Authority {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent: user.agent_grant_id().is_some(),
                domain: user.domain_id(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                sod: admin.sod_enforced().then(|| admin.active_sod_classes()),
            }
            .require_direct_user(
                tenant,
                |permission| admin.require_permission(permission).is_ok(),
                |wanted| admin.global_any(wanted),
            )
        })
    }

    fn checked_policy(&self, live: &Snapshot<'_>) -> Result<Policy, Denial> {
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        let quota_at = |bytes| {
            live.archive
                .quotas
                .evaluate(Store::InPlaceArchive, bytes, 0)
        };
        // DenyAll starts at the inclusive receive threshold. A valid reserve
        // must itself fit, and the threshold must not exceed the tenant cap.
        if policy.binding != self.binding
            || !(1..=MAX_BATCH_ITEMS).contains(&policy.max_batch_items)
            || !(1..=MAX_BATCH_BYTES).contains(&policy.max_batch_bytes)
            || policy.min_headroom_bytes < self.held_floor
            || policy.min_headroom_bytes >= live.archive.capacity_bytes
            || !matches!(quota_at(policy.min_headroom_bytes), Ok(tier) if tier != Disposition::DenyAll)
            || quota_at(self.ceiling_bytes) != Ok(Disposition::DenyAll)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(policy)
    }

    fn check(
        &mut self,
        live: &Snapshot<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<Decision, Denial> {
        self.observe(live)?;
        if !(self.last_now..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        let policy = self.checked_policy(live)?;
        // Check scope and overflow before grant or duplicate lookups
        // so a foreign or oversized batch cannot advance our clock or floor.
        if !(1..=policy.max_batch_items).contains(&live.items.len()) {
            return Err(Denial::Batch(quota::Error::BatchCount));
        }
        let bytes = live.items.iter().try_fold(0_u64, |sum, item| {
            if item.mailbox != self.binding.primary {
                return Err(Denial::Batch(quota::Error::InvalidScope));
            }
            sum.checked_add(item.bytes)
                .ok_or(Denial::Batch(quota::Error::Overflow))
        })?;
        if bytes > policy.max_batch_bytes {
            return Err(Denial::Batch(quota::Error::BatchBytes));
        }
        bytes
            .checked_add(policy.min_headroom_bytes)
            .and_then(|required| live.archive.archive_used_bytes.checked_add(required))
            .ok_or(Denial::Batch(quota::Error::Overflow))?;
        authorize(self.binding.primary.tenant_id)?;
        if live.archive.state != State::Active {
            return Err(Denial::Inactive);
        }
        if live.hold != Some(Hold::None) || live.locked != Some(false) {
            return Err(Denial::IncompleteProtection);
        }
        let attempt = Attempt {
            binding: self.binding,
            operation_id: live.operation_id,
        };
        // The shared planner bounds the batch before try_reserve, checks
        // revisions, eligibility, duplicates and byte sums, and never credits
        // proposed expansion. Keep its source-removal API private here.
        let result = quota::plan(
            self.binding.primary,
            &live.archive,
            policy,
            attempt,
            live.items,
            now,
        );
        let decision = match result {
            Ok(plan) => Ok(Decision {
                batch_items: live.items.len(),
                batch_bytes: plan.batch_bytes,
                projected_archive_bytes: plan.projected_archive_bytes,
            }),
            Err(
                quota::Error::InsufficientHeadroom
                | quota::Error::Archive(ArchiveError::ArchiveFull),
            ) => Err(Denial::InsufficientHeadroom),
            Err(error) => return Err(Denial::Batch(error)),
        };
        // A valid tighter reserve still applies when it prevents this move.
        self.held_floor = policy.min_headroom_bytes;
        self.last_now = now;
        decision
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive_mailbox_policy::{AutoExpand, Mailbox};
    use crate::mailbox_quota::{MailboxQuotas, Thresholds};

    const PRIMARY: Mailbox = Mailbox {
        tenant_id: 1,
        mailbox_id: 2,
    };
    const ARCHIVE: Mailbox = Mailbox {
        mailbox_id: 3,
        ..PRIMARY
    };
    const FOREIGN: Mailbox = Mailbox {
        tenant_id: 4,
        ..PRIMARY
    };
    const BINDING: Binding = Binding {
        primary: PRIMARY,
        archive: ARCHIVE,
        generation: 5,
    };
    const POLICY: Policy = Policy {
        binding: BINDING,
        max_batch_items: 2,
        max_batch_bytes: 10,
        min_headroom_bytes: 10,
    };
    const FIRST: Item = Item {
        mailbox: PRIMARY,
        message_id: 6,
        revision: 1,
        eligible_at: 20,
        bytes: 4,
        hold: Some(Hold::None),
    };
    const SECOND: Item = Item {
        message_id: 7,
        bytes: 6,
        ..FIRST
    };
    const ADMITTED: Decision = Decision {
        batch_items: 2,
        batch_bytes: 10,
        projected_archive_bytes: 90,
    };

    fn snapshot() -> Snapshot<'static> {
        let closed = Thresholds::new(0, 0, 0).unwrap();
        Snapshot {
            archive: ArchiveMailbox {
                binding: BINDING,
                state: State::Active,
                quotas: MailboxQuotas {
                    primary: closed,
                    in_place_archive: Thresholds::new(70, 80, 101).unwrap(),
                    recoverable_items: closed,
                },
                primary_used_bytes: 10,
                archive_used_bytes: 80,
                capacity_bytes: 100,
                auto_expand: None,
            },
            hold: Some(Hold::None),
            locked: Some(false),
            policy: Some(POLICY),
            operation_id: [1; 16],
            items: &[FIRST, SECOND],
        }
    }

    fn guard() -> AutoArchiveMoveGuard {
        AutoArchiveMoveGuard::new(BINDING, 101).unwrap()
    }

    fn authorized(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, PRIMARY.tenant_id);
        Ok(())
    }

    fn writer() -> Authority<'static> {
        let identity = (ActorId::new(8).unwrap(), Generation(2));
        Authority {
            user: identity,
            admin: identity,
            guest: false,
            impersonated: false,
            agent: false,
            domain: Some(1),
            admin_scope: Some(1),
            roles: 1,
            unconfined: true,
            sod: None,
        }
    }

    #[test]
    fn direct_same_tenant_session_required_before_grant_lookup() {
        let actor = writer();
        let zero = (actor.user.0, Generation(0));
        for invalid in [
            Authority {
                user: zero,
                admin: zero,
                ..actor
            },
            Authority {
                admin: (actor.user.0, Generation(3)),
                ..actor
            },
            Authority {
                admin: (ActorId::new(9).unwrap(), actor.user.1),
                ..actor
            },
            Authority {
                guest: true,
                ..actor
            },
            Authority {
                impersonated: true,
                ..actor
            },
            Authority {
                agent: true,
                ..actor
            },
            Authority {
                domain: None,
                ..actor
            },
            Authority {
                domain: Some(2),
                ..actor
            },
            Authority {
                admin_scope: Some(2),
                ..actor
            },
            Authority { roles: 0, ..actor },
            Authority {
                unconfined: false,
                ..actor
            },
        ] {
            assert_eq!(
                invalid.require_direct_user(1, |_| unreachable!(), |_| unreachable!()),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn exact_system_class_and_unrestricted_mailbox_write_must_coincide() {
        let system = BTreeSet::from(["system".to_owned()]);
        let mixed = BTreeSet::from(["system".to_owned(), "security".to_owned()]);
        let wrong = BTreeSet::from(["audit".to_owned()]);
        let empty = BTreeSet::new();
        let check = |sod, roles, admin_scope, global| {
            Authority {
                sod,
                roles,
                admin_scope,
                ..writer()
            }
            .require_direct_user(
                1,
                |p| p == "users.create",
                |wanted| global && wanted == ["users.create"],
            )
        };
        for invalid in [&mixed, &wrong, &empty] {
            assert_eq!(
                check(Some(invalid), 1, Some(1), true),
                Err(Denial::Forbidden)
            );
        }
        for sod in [None, Some(&system)] {
            assert_eq!(check(sod, 1, Some(1), false), Ok(()));
            assert_eq!(check(sod, 2, Some(1), false), Err(Denial::Forbidden));
            assert_eq!(check(sod, 2, Some(1), true), Ok(()));
            assert_eq!(check(sod, 1, None, false), Err(Denial::Forbidden));
            assert_eq!(check(sod, 1, None, true), Ok(()));
        }
        assert_eq!(
            writer().require_direct_user(1, |_| false, |_| unreachable!()),
            Err(Denial::Forbidden)
        );
    }

    #[test]
    fn rejects_invalid_directory_pairs_and_isolates_each_binding_before_latch_reads() {
        for binding in [
            Binding {
                generation: 0,
                ..BINDING
            },
            Binding {
                archive: PRIMARY,
                ..BINDING
            },
            Binding {
                archive: FOREIGN,
                ..BINDING
            },
            Binding {
                primary: Mailbox {
                    mailbox_id: 0,
                    ..PRIMARY
                },
                ..BINDING
            },
            Binding {
                archive: Mailbox {
                    mailbox_id: -1,
                    ..ARCHIVE
                },
                ..BINDING
            },
            Binding {
                primary: Mailbox {
                    tenant_id: 0,
                    ..PRIMARY
                },
                archive: Mailbox {
                    tenant_id: 0,
                    ..ARCHIVE
                },
                ..BINDING
            },
        ] {
            assert!(matches!(
                AutoArchiveMoveGuard::new(binding, 101),
                Err(Denial::InvalidScope)
            ));
        }
        assert!(matches!(
            AutoArchiveMoveGuard::new(BINDING, 0),
            Err(Denial::InvalidPolicy)
        ));
        for binding in [
            Binding {
                generation: 6,
                ..BINDING
            },
            Binding {
                primary: Mailbox {
                    mailbox_id: 8,
                    ..PRIMARY
                },
                ..BINDING
            },
            Binding {
                archive: Mailbox {
                    mailbox_id: 8,
                    ..ARCHIVE
                },
                ..BINDING
            },
            Binding {
                primary: FOREIGN,
                archive: Mailbox {
                    tenant_id: 4,
                    ..ARCHIVE
                },
                ..BINDING
            },
        ] {
            let mut g = guard();
            let mut other = snapshot();
            other.archive.binding = binding;
            other.hold = Some(Hold::Discovery);
            assert_eq!(g.observe(&other), Err(Denial::InvalidScope));
            assert_eq!(g.check(&snapshot(), 20, authorized), Ok(ADMITTED));
            assert_eq!(
                g.observe(&Snapshot {
                    locked: Some(true),
                    ..snapshot()
                }),
                Err(Denial::Locked)
            );
            assert_eq!(
                g.check(&other, -1, |_| unreachable!()),
                Err(Denial::InvalidScope)
            );
            assert_eq!(g.observe(&snapshot()), Err(Denial::Locked));
        }
    }

    #[test]
    fn terminal_evidence_precedes_grants_clock_and_policy_and_first_reason_wins() {
        for (hold, locked, state, reason) in [
            (Hold::Litigation, true, State::Revoked, Denial::LegalHold),
            (Hold::Discovery, false, State::Disabled, Denial::LegalHold),
            (Hold::None, true, State::Revoked, Denial::Locked),
            (Hold::None, true, State::Active, Denial::Locked),
            (Hold::None, false, State::Revoked, Denial::Revoked),
        ] {
            let mut bad = Snapshot {
                hold: Some(hold),
                locked: Some(locked),
                policy: None,
                items: &[],
                ..snapshot()
            };
            bad.archive.state = state;
            for now in [-1, 20] {
                let mut g = guard();
                assert_eq!(g.check(&bad, now, |_| unreachable!()), Err(reason));
                assert_eq!((g.last_now, g.held_floor), (0, 0));
                // Higher-priority holds escalate over Locked/Revoked; equal/lower cannot downgrade.
                let later = Snapshot {
                    hold: Some(Hold::Discovery),
                    ..snapshot()
                };
                assert_eq!(g.observe(&later), Err(Denial::LegalHold));
                assert_eq!(
                    g.check(&snapshot(), -1, |_| unreachable!()),
                    Err(Denial::LegalHold)
                );
                assert_eq!(g.check(&snapshot(), 20, authorized), Err(Denial::LegalHold));
            }
        }
        // Locked also escalates over Revoked, and never downgrades back to Revoked.
        let mut g = guard();
        let mut revoked = snapshot();
        revoked.archive.state = State::Revoked;
        assert_eq!(g.observe(&revoked), Err(Denial::Revoked));
        let locked = Snapshot {
            locked: Some(true),
            ..snapshot()
        };
        assert_eq!(g.observe(&locked), Err(Denial::Locked));
        assert_eq!(g.observe(&revoked), Err(Denial::Locked));
    }

    #[test]
    fn held_source_blocks_move_even_if_aggregate_was_clear() {
        let mut g = guard();
        let mut live = snapshot();
        live.items = &[
            FIRST,
            Item {
                hold: Some(Hold::Discovery),
                ..SECOND
            },
        ];
        live.archive.state = State::Revoked;
        assert_eq!(g.observe(&live), Err(Denial::LegalHold));
        assert_eq!(g.check(&snapshot(), 21, authorized), Err(Denial::LegalHold));
    }

    #[test]
    fn requires_complete_protection_and_active_archive_on_every_attempt() {
        let mut g = guard();
        for state in [State::Disabled, State::Unprovisioned] {
            let mut live = snapshot();
            live.archive.state = state;
            assert_eq!(g.check(&live, 30, authorized), Err(Denial::Inactive));
        }
        for live in [
            Snapshot {
                locked: None,
                ..snapshot()
            },
            Snapshot {
                hold: None,
                ..snapshot()
            },
        ] {
            assert_eq!(
                g.check(&live, 30, authorized),
                Err(Denial::IncompleteProtection)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(
                g.check(&snapshot(), now, |_| unreachable!()),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(
            g.check(&snapshot(), 30, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert_eq!(g.check(&snapshot(), 20, authorized), Ok(ADMITTED));
    }

    #[test]
    fn rejects_policy_instead_of_clamping_or_advancing_clock_and_floor() {
        let mut g = guard();
        assert_eq!(g.check(&snapshot(), 20, authorized), Ok(ADMITTED));
        for policy in [
            None,
            Some(Policy {
                binding: Binding {
                    generation: 6,
                    ..BINDING
                },
                ..POLICY
            }),
            Some(Policy {
                max_batch_items: 0,
                ..POLICY
            }),
            Some(Policy {
                max_batch_items: MAX_BATCH_ITEMS + 1,
                min_headroom_bytes: 50,
                ..POLICY
            }),
            Some(Policy {
                max_batch_bytes: 0,
                ..POLICY
            }),
            Some(Policy {
                max_batch_bytes: MAX_BATCH_BYTES + 1,
                ..POLICY
            }),
            Some(Policy {
                min_headroom_bytes: 9,
                ..POLICY
            }),
            Some(Policy {
                min_headroom_bytes: 100,
                ..POLICY
            }),
            Some(Policy {
                min_headroom_bytes: u64::MAX,
                ..POLICY
            }),
        ] {
            let live = Snapshot {
                policy,
                ..snapshot()
            };
            assert_eq!(
                g.check(&live, MAX_TIME, authorized),
                Err(Denial::InvalidPolicy)
            );
        }
        let mut live = snapshot();
        live.policy = Some(Policy {
            min_headroom_bytes: 50,
            ..POLICY
        });
        for cap in [50, 102] {
            live.archive.quotas.in_place_archive = Thresholds::new(10, 20, cap).unwrap();
            assert_eq!(
                g.check(&live, MAX_TIME, authorized),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!((g.last_now, g.held_floor), (20, 10));
        assert_eq!(g.check(&snapshot(), 20, authorized), Ok(ADMITTED));
        assert_eq!(
            g.check(&snapshot(), 19, authorized),
            Err(Denial::InvalidTime)
        );
    }

    #[test]
    fn both_logical_and_confirmed_space_must_cover_batch_and_reserve() {
        let mut live = snapshot();
        live.archive.auto_expand = Some(AutoExpand {
            headroom_bytes: 10,
            chunk_bytes: 50,
            max_bytes: 200,
        });
        assert_eq!(guard().check(&live, 20, authorized), Ok(ADMITTED));
        live.archive.capacity_bytes = 99;
        assert_eq!(
            guard().check(&live, 20, authorized),
            Err(Denial::InsufficientHeadroom)
        );
        live.archive.capacity_bytes = 150;
        live.archive.archive_used_bytes = 81;
        assert_eq!(
            guard().check(&live, 20, authorized),
            Err(Denial::InsufficientHeadroom)
        );

        let mut g = guard();
        live.policy = Some(Policy {
            min_headroom_bytes: 11,
            ..POLICY
        });
        assert_eq!(
            g.check(&live, 25, authorized),
            Err(Denial::InsufficientHeadroom)
        );
        assert_eq!(
            g.check(&snapshot(), 24, authorized),
            Err(Denial::InvalidTime)
        );
        assert_eq!(
            g.check(&snapshot(), 25, authorized),
            Err(Denial::InvalidPolicy)
        );
        live.archive.archive_used_bytes = 79;
        assert!(g.check(&live, 25, authorized).is_ok());
    }

    #[test]
    fn batch_is_atomic_bounded_and_charged_at_full_size() {
        use quota::Error::*;
        let mut g = guard();
        let mut check = |items: &[Item]| {
            g.check(
                &Snapshot {
                    items,
                    ..snapshot()
                },
                30,
                authorized,
            )
        };
        assert_eq!(check(&[]), Err(Denial::Batch(BatchCount)));
        assert_eq!(
            check(&[FIRST; MAX_BATCH_ITEMS + 1]),
            Err(Denial::Batch(BatchCount))
        );
        for (item, error) in [
            (
                Item {
                    mailbox: FOREIGN,
                    hold: Some(Hold::Litigation),
                    ..SECOND
                },
                InvalidScope,
            ),
            (
                Item {
                    mailbox: ARCHIVE,
                    ..SECOND
                },
                InvalidScope,
            ),
            (Item { bytes: 0, ..SECOND }, InvalidItem),
            (Item { bytes: 7, ..SECOND }, BatchBytes),
            (
                Item {
                    bytes: u64::MAX,
                    ..SECOND
                },
                Overflow,
            ),
            (
                Item {
                    message_id: FIRST.message_id,
                    ..SECOND
                },
                DuplicateItem,
            ),
            (
                Item {
                    hold: None,
                    ..SECOND
                },
                UnknownHold,
            ),
            (
                Item {
                    eligible_at: 31,
                    ..SECOND
                },
                NotDue,
            ),
        ] {
            assert_eq!(check(&[FIRST, item]), Err(Denial::Batch(error)));
        }
        assert_eq!(g.check(&snapshot(), 20, authorized), Ok(ADMITTED));
    }

    #[test]
    fn full_archive_cannot_mask_foreign_rows_or_advance_the_clock() {
        let mut g = guard();
        let mut live = snapshot();
        live.archive.capacity_bytes = 120;
        live.archive.archive_used_bytes = 101;
        live.items = &[
            FIRST,
            Item {
                mailbox: FOREIGN,
                ..SECOND
            },
        ];
        assert_eq!(
            g.check(&live, MAX_TIME, |_| unreachable!()),
            Err(Denial::Batch(quota::Error::InvalidScope))
        );
        assert_eq!((g.last_now, g.held_floor), (0, 0));
        assert_eq!(g.check(&snapshot(), 20, authorized), Ok(ADMITTED));
    }

    #[test]
    fn full_archive_only_advances_state_for_a_valid_batch() {
        let mut g = guard();
        let mut live = snapshot();
        live.archive.capacity_bytes = 120;
        live.archive.archive_used_bytes = 101;
        for (second, error) in [
            (FIRST, quota::Error::DuplicateItem),
            (
                Item {
                    hold: None,
                    ..SECOND
                },
                quota::Error::UnknownHold,
            ),
        ] {
            let items = [FIRST, second];
            let invalid = Snapshot {
                items: &items,
                ..live
            };
            assert_eq!(
                g.check(&invalid, MAX_TIME, authorized),
                Err(Denial::Batch(error))
            );
        }
        assert_eq!((g.last_now, g.held_floor), (0, 0));
        assert_eq!(
            g.check(&live, 21, authorized),
            Err(Denial::InsufficientHeadroom)
        );
        assert_eq!((g.last_now, g.held_floor), (21, 10));
        assert_eq!(g.check(&snapshot(), 21, authorized), Ok(ADMITTED));
    }

    #[test]
    fn admits_exact_hard_limits_with_distinct_items() {
        let mut items = [FIRST; MAX_BATCH_ITEMS];
        for (id, item) in (1_i64..).zip(&mut items) {
            item.message_id = id;
            item.bytes = MAX_BATCH_BYTES / u64::try_from(MAX_BATCH_ITEMS).unwrap();
        }
        let cap = MAX_BATCH_BYTES + 1;
        let mut live = Snapshot {
            items: &items,
            policy: Some(Policy {
                max_batch_bytes: MAX_BATCH_BYTES,
                max_batch_items: MAX_BATCH_ITEMS,
                min_headroom_bytes: 0,
                ..POLICY
            }),
            ..snapshot()
        };
        live.archive.quotas.in_place_archive = Thresholds::new(1, 2, cap).unwrap();
        live.archive.capacity_bytes = MAX_BATCH_BYTES;
        live.archive.primary_used_bytes = MAX_BATCH_BYTES;
        live.archive.archive_used_bytes = 0;
        let mut g = AutoArchiveMoveGuard::new(BINDING, cap).unwrap();
        assert_eq!(
            g.check(&live, 20, authorized),
            Ok(Decision {
                batch_items: MAX_BATCH_ITEMS,
                batch_bytes: MAX_BATCH_BYTES,
                projected_archive_bytes: MAX_BATCH_BYTES,
            })
        );
    }

    #[test]
    fn rejects_archive_projection_overflow_without_state_change() {
        let mut g = AutoArchiveMoveGuard::new(BINDING, u64::MAX).unwrap();
        let mut live = snapshot();
        live.archive.quotas.in_place_archive = Thresholds::new(1, 2, u64::MAX).unwrap();
        live.archive.capacity_bytes = u64::MAX;
        live.archive.archive_used_bytes = u64::MAX - 12;
        assert_eq!(
            g.check(&live, 20, |_| unreachable!()),
            Err(Denial::Batch(quota::Error::Overflow))
        );
        assert_eq!((g.last_now, g.held_floor), (0, 0));
    }
}
