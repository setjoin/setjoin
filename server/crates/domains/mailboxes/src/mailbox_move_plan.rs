//! Synchronous relocation planner for a single mailbox store. Share one
//! [Mailbox] across competing requests. Callers supply authorized, complete
//! snapshots and freeze writes for the final sync. A reducer must enforce the
//! same fence and checks with the durable routing change. No I/O occurs here.
#![forbid(unsafe_code)]

use crate::mailbox_quota::{Disposition, MailboxQuotas, Store};
use std::collections::BTreeSet;
use std::sync::{Mutex, MutexGuard, TryLockError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoveState {
    Queued,
    Validating,
    InitialSeeding,
    Synced,
    AutoSuspended,
    Completing,
    Completed,
    Failed,
    RolledBack,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoveError {
    InvalidRoute,
    InvalidHolds,
    InvalidTransition,
    HoldLost,
    QuotaExceeded,
    UsageOverflow,
    BadItemLimitExceeded,
    SyncIncomplete,
    CutoverBusy,
    LockPoisoned,
    StalePlacement,
    EpochOverflow,
}

/// Never truncate an inventory or substitute a count for hold identity.
pub const MAX_DISCOVERY_HOLDS: usize = 1024;

#[derive(Debug, PartialEq, Eq)]
pub struct Holds {
    litigation: bool,
    discovery: BTreeSet<i64>,
}

impl Holds {
    pub fn new(litigation: bool, discovery_ids: &[i64]) -> Result<Self, MoveError> {
        if discovery_ids.len() > MAX_DISCOVERY_HOLDS {
            return Err(MoveError::InvalidHolds);
        }
        let mut discovery = BTreeSet::new();
        for &id in discovery_ids {
            if id <= 0 || !discovery.insert(id) {
                return Err(MoveError::InvalidHolds);
            }
        }
        Ok(Self {
            litigation,
            discovery,
        })
    }

    fn preserves(&self, required: &Self) -> bool {
        (!required.litigation || self.litigation) && self.discovery.is_superset(&required.discovery)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placement {
    pub mailbox_id: i64,
    pub store_id: i64,
    pub epoch: u64,
}

/// The lock covers the mailbox, even for moves to different destinations.
pub struct Mailbox(Mutex<Placement>);

impl Mailbox {
    pub fn new(source: Placement) -> Result<Self, MoveError> {
        if source.mailbox_id <= 0 || source.store_id <= 0 || source.epoch == 0 {
            return Err(MoveError::InvalidRoute);
        }
        Ok(Self(Mutex::new(source)))
    }

    fn lock(&self) -> Result<MutexGuard<'_, Placement>, MoveError> {
        self.0.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => MoveError::CutoverBusy,
            TryLockError::Poisoned(_) => MoveError::LockPoisoned,
        })
    }

    pub fn placement(&self) -> Result<Placement, MoveError> {
        Ok(*self.lock()?)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub source: Placement,
    pub target_store_id: i64,
    pub store: Store,
}

/// Use the same logical store on both sides. Exclude this plan's staged
/// bytes from target usage and include the full mailbox in incoming bytes.
pub struct Preflight {
    pub route: Route,
    pub source_holds: Holds,
    pub target_holds: Holds,
    pub target_quotas: MailboxQuotas,
    pub target_used_bytes: u64,
    pub incoming_bytes: u64,
}

/// Monotonic source sequence and the last sequence fully accounted for on
/// the target, including any permitted bad items. Zero denotes an empty log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncPoint {
    pub source: u64,
    pub copied_through: u64,
}

pub struct MailboxMovePlan<'m> {
    mailbox: &'m Mailbox,
    route: Route,
    required_holds: Holds,
    staged_holds: Option<Holds>,
    bad_item_limit: u32,
    bad_items: u32,
    source_head: u64,
    state: MoveState,
}

impl<'m> MailboxMovePlan<'m> {
    pub fn new(
        mailbox: &'m Mailbox,
        route: Route,
        source_holds: Holds,
        bad_item_limit: u32,
    ) -> Result<Self, MoveError> {
        if route.target_store_id <= 0 || route.target_store_id == route.source.store_id {
            return Err(MoveError::InvalidRoute);
        }
        if mailbox.placement()? != route.source {
            return Err(MoveError::StalePlacement);
        }
        Ok(Self {
            mailbox,
            route,
            required_holds: source_holds,
            staged_holds: None,
            bad_item_limit,
            bad_items: 0,
            source_head: 0,
            state: MoveState::Queued,
        })
    }

    pub fn state(&self) -> MoveState {
        self.state
    }

    pub fn bad_items(&self) -> u32 {
        self.bad_items
    }

    fn require(&self, state: MoveState) -> Result<(), MoveError> {
        if self.state != state {
            return Err(MoveError::InvalidTransition);
        }
        Ok(())
    }

    pub fn start_validation(&mut self) -> Result<(), MoveError> {
        self.require(MoveState::Queued)?;
        self.state = MoveState::Validating;
        Ok(())
    }

    fn check(&self, live: &Preflight) -> Result<(), MoveError> {
        if live.route != self.route {
            return Err(MoveError::InvalidRoute);
        }
        if !live.source_holds.preserves(&self.required_holds)
            || !live.target_holds.preserves(&live.source_holds)
            || self
                .staged_holds
                .as_ref()
                .is_some_and(|holds| !live.target_holds.preserves(holds))
        {
            return Err(MoveError::HoldLost);
        }
        match live
            .target_quotas
            .evaluate(
                self.route.store,
                live.target_used_bytes,
                live.incoming_bytes,
            )
            .map_err(|_| MoveError::UsageOverflow)?
        {
            Disposition::Allow | Disposition::Warn => Ok(()),
            Disposition::DenySend | Disposition::DenyAll => Err(MoveError::QuotaExceeded),
        }
    }

    pub fn start_seeding(&mut self, live: Preflight) -> Result<(), MoveError> {
        self.require(MoveState::Validating)?;
        if self.mailbox.placement()? != self.route.source {
            return Err(MoveError::StalePlacement);
        }
        if let Err(error) = self.check(&live) {
            self.state = MoveState::Failed;
            return Err(error);
        }
        self.required_holds = live.source_holds;
        self.staged_holds = Some(live.target_holds);
        self.state = MoveState::InitialSeeding;
        Ok(())
    }

    fn count_bad_items(&mut self, additional: u32) -> Result<(), MoveError> {
        self.bad_items = self
            .bad_items
            .checked_add(additional)
            .ok_or(MoveError::BadItemLimitExceeded)?;
        if self.bad_items > self.bad_item_limit {
            return Err(MoveError::BadItemLimitExceeded);
        }
        Ok(())
    }

    /// Report newly classified items once. The limit is inclusive and
    /// shared by initial seeding and the final delta.
    pub fn record_bad_items(&mut self, additional: u32) -> Result<(), MoveError> {
        self.require(MoveState::InitialSeeding)?;
        if let Err(error) = self.count_bad_items(additional) {
            self.state = MoveState::Failed;
            return Err(error);
        }
        Ok(())
    }

    pub fn mark_synced(&mut self, point: SyncPoint) -> Result<(), MoveError> {
        self.require(MoveState::InitialSeeding)?;
        if point.source < self.source_head || point.copied_through > point.source {
            return Err(MoveError::SyncIncomplete);
        }
        // A lagging copy still establishes how far a retry must catch up.
        self.source_head = point.source;
        if point.source != point.copied_through {
            return Err(MoveError::SyncIncomplete);
        }
        self.state = MoveState::Synced;
        Ok(())
    }

    pub fn auto_suspend(&mut self) -> Result<(), MoveError> {
        self.require(MoveState::Synced)?;
        self.state = MoveState::AutoSuspended;
        Ok(())
    }

    /// Explicit resume. Compare and reserve under the same mailbox lock.
    /// A competing plan can retry contention, but never reuse an old epoch.
    pub fn begin_cutover(&mut self) -> Result<Cutover<'_, 'm>, MoveError> {
        self.require(MoveState::AutoSuspended)?;
        let mut placement = self.mailbox.lock()?;
        if *placement != self.route.source {
            return Err(MoveError::StalePlacement);
        }
        placement.epoch = placement
            .epoch
            .checked_add(1)
            .ok_or(MoveError::EpochOverflow)?;
        self.route.source = *placement;
        self.state = MoveState::Completing;
        Ok(Cutover {
            plan: self,
            placement,
        })
    }
}

/// Single-use fence. Keep this scope synchronous and short. Until completion
/// the source remains authoritative and no target writes are admitted.
/// Every exit consumes the reserved epoch, including rollback and abandonment.
#[must_use]
pub struct Cutover<'p, 'm> {
    plan: &'p mut MailboxMovePlan<'m>,
    placement: MutexGuard<'m, Placement>,
}

impl Cutover<'_, '_> {
    pub fn state(&self) -> MoveState {
        self.plan.state
    }

    /// Bind final evidence to the reserved epoch, never the seeding epoch.
    pub fn route(&self) -> Route {
        self.plan.route
    }

    /// Read fresh evidence under the fence, bound to [Self::route].
    /// A failed final check leaves the source in place and fails the plan.
    pub fn complete(
        mut self,
        live: Preflight,
        point: SyncPoint,
        additional_bad_items: u32,
    ) -> Result<(), MoveError> {
        self.plan.check(&live)?;
        self.plan.count_bad_items(additional_bad_items)?;
        if point.source < self.plan.source_head || point.copied_through != point.source {
            return Err(MoveError::SyncIncomplete);
        }
        self.placement.store_id = self.plan.route.target_store_id;
        self.plan.state = MoveState::Completed;
        Ok(())
    }

    /// Only the current lock owner can abandon the staged copy. This does
    /// not delete data or release holds on either store.
    pub fn rollback(self) {
        self.plan.state = MoveState::RolledBack;
    }
}

impl Drop for Cutover<'_, '_> {
    fn drop(&mut self) {
        if self.plan.state == MoveState::Completing {
            self.plan.state = MoveState::Failed;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{MoveError::*, MoveState::*, *};
    use crate::mailbox_quota::Thresholds;

    const SOURCE: Placement = Placement {
        mailbox_id: 8,
        store_id: 10,
        epoch: 42,
    };
    const ROUTE: Route = Route {
        source: SOURCE,
        target_store_id: 20,
        store: Store::RecoverableItems,
    };

    fn holds() -> Holds {
        Holds::new(true, &[7, 9]).unwrap()
    }

    fn preflight(route: Route) -> Preflight {
        let other = Thresholds::new(0, 0, 0).unwrap();
        Preflight {
            route,
            source_holds: holds(),
            target_holds: Holds::new(true, &[9, 7, 11]).unwrap(),
            target_quotas: MailboxQuotas {
                primary: other,
                in_place_archive: other,
                recoverable_items: Thresholds::new(80, 90, 100).unwrap(),
            },
            target_used_bytes: 20,
            incoming_bytes: 60,
        }
    }

    fn synced(sequence: u64) -> SyncPoint {
        SyncPoint {
            source: sequence,
            copied_through: sequence,
        }
    }

    fn suspended(mailbox: &Mailbox, route: Route) -> MailboxMovePlan<'_> {
        let mut plan = MailboxMovePlan::new(mailbox, route, holds(), 2).unwrap();
        plan.start_validation().unwrap();
        plan.start_seeding(preflight(route)).unwrap();
        plan.record_bad_items(1).unwrap();
        plan.mark_synced(synced(5)).unwrap();
        plan.auto_suspend().unwrap();
        plan
    }

    #[test]
    fn ordered_move_accepts_warning_and_exact_limit_only_after_resume() {
        let mailbox = Mailbox::new(SOURCE).unwrap();
        let mut plan = MailboxMovePlan::new(&mailbox, ROUTE, holds(), 2).unwrap();
        assert_eq!(plan.state(), Queued);
        assert_eq!(plan.start_seeding(preflight(ROUTE)), Err(InvalidTransition));
        plan.start_validation().unwrap();
        assert_eq!(plan.state(), Validating);
        assert_eq!(plan.record_bad_items(1), Err(InvalidTransition));
        plan.start_seeding(preflight(ROUTE)).unwrap();
        assert_eq!(plan.state(), InitialSeeding);
        plan.record_bad_items(1).unwrap();
        assert_eq!(plan.auto_suspend(), Err(InvalidTransition));
        assert_eq!(
            plan.mark_synced(SyncPoint {
                source: 5,
                copied_through: 4
            }),
            Err(SyncIncomplete)
        );
        assert_eq!(plan.mark_synced(synced(4)), Err(SyncIncomplete));
        assert_eq!(plan.state(), InitialSeeding);
        plan.mark_synced(synced(5)).unwrap();
        assert_eq!(plan.state(), Synced);
        assert!(matches!(plan.begin_cutover(), Err(InvalidTransition)));
        plan.auto_suspend().unwrap();
        assert_eq!(plan.state(), AutoSuspended);
        assert_eq!(mailbox.placement(), Ok(SOURCE));

        let guard = plan.begin_cutover().unwrap();
        assert_eq!(guard.state(), Completing);
        let mut live = preflight(guard.route());
        live.source_holds = Holds::new(true, &[7, 9, 11]).unwrap();
        guard.complete(live, synced(6), 1).unwrap();
        assert_eq!(plan.state(), Completed);
        assert_eq!(plan.bad_items(), 2);
        assert!(matches!(plan.begin_cutover(), Err(InvalidTransition)));
        assert_eq!(
            mailbox.placement(),
            Ok(Placement {
                store_id: 20,
                epoch: 43,
                ..SOURCE
            })
        );
    }

    #[test]
    fn invalid_routes_and_ambiguous_hold_sets_are_rejected() {
        let mailbox = Mailbox::new(SOURCE).unwrap();
        for target_store_id in [-1, 0, SOURCE.store_id] {
            let route = Route {
                target_store_id,
                ..ROUTE
            };
            assert!(matches!(
                MailboxMovePlan::new(&mailbox, route, holds(), 0),
                Err(InvalidRoute)
            ));
        }
        for ids in [&[0][..], &[-1], &[1, 1]] {
            assert_eq!(Holds::new(false, ids), Err(InvalidHolds));
        }
        let mut ids: Vec<_> = (1_i64..).take(MAX_DISCOVERY_HOLDS).collect();
        assert!(Holds::new(false, &ids).is_ok());
        ids.push(i64::MAX);
        assert_eq!(Holds::new(false, &ids), Err(InvalidHolds));
    }

    #[test]
    fn bad_items_accumulate_and_cannot_wrap_or_resume_after_failure() {
        for (limit, first) in [(0, 0), (2, 2), (u32::MAX, u32::MAX)] {
            let mailbox = Mailbox::new(SOURCE).unwrap();
            let mut plan = MailboxMovePlan::new(&mailbox, ROUTE, holds(), limit).unwrap();
            plan.start_validation().unwrap();
            plan.start_seeding(preflight(ROUTE)).unwrap();
            plan.record_bad_items(first).unwrap();
            assert_eq!(plan.record_bad_items(1), Err(BadItemLimitExceeded));
            assert_eq!(plan.state(), Failed);
            assert_eq!(plan.mark_synced(synced(5)), Err(InvalidTransition));
            assert_eq!(mailbox.placement(), Ok(SOURCE));
        }
    }

    #[test]
    fn preflight_rejects_loss_substitution_wrong_store_and_quota_denials() {
        let mailbox = Mailbox::new(SOURCE).unwrap();
        let mut live = preflight(ROUTE);
        let reject = |live, error| {
            let mut plan = MailboxMovePlan::new(&mailbox, ROUTE, holds(), 0).unwrap();
            plan.start_validation().unwrap();
            assert_eq!(plan.start_seeding(live), Err(error));
            assert_eq!(plan.state(), Failed);
            assert_eq!(mailbox.placement(), Ok(SOURCE));
        };
        live.source_holds = Holds::new(false, &[7, 9]).unwrap();
        reject(live, HoldLost);
        for target in [
            Holds::new(false, &[7, 9]).unwrap(),
            Holds::new(true, &[7, 11]).unwrap(),
        ] {
            live = preflight(ROUTE);
            live.target_holds = target;
            reject(live, HoldLost);
        }
        live = preflight(ROUTE);
        live.route.target_store_id = 21;
        reject(live, InvalidRoute);
        for (used, error) in [
            (30, QuotaExceeded),
            (40, QuotaExceeded),
            (u64::MAX, UsageOverflow),
        ] {
            live = preflight(ROUTE);
            live.target_used_bytes = used;
            reject(live, error);
        }
    }

    #[test]
    fn final_checks_fail_closed_and_release_the_lock_without_publishing() {
        let reject = |change: fn(&mut Preflight), point, extra, error| {
            let mailbox = Mailbox::new(SOURCE).unwrap();
            let mut plan = suspended(&mailbox, ROUTE);
            let guard = plan.begin_cutover().unwrap();
            let mut live = preflight(guard.route());
            change(&mut live);
            assert_eq!(guard.complete(live, point, extra), Err(error));
            assert_eq!(plan.state(), Failed);
            assert!(matches!(plan.begin_cutover(), Err(InvalidTransition)));
            assert_eq!(
                mailbox.placement(),
                Ok(Placement {
                    epoch: 43,
                    ..SOURCE
                })
            );
        };
        reject(|p| p.route = ROUTE, synced(5), 0, InvalidRoute);
        reject(|p| p.incoming_bytes = 80, synced(5), 0, QuotaExceeded);
        reject(|p| p.target_holds = holds(), synced(5), 0, HoldLost);
        reject(
            |p| p.source_holds = Holds::new(true, &[7, 9, 13]).unwrap(),
            synced(5),
            0,
            HoldLost,
        );
        reject(|_| {}, synced(4), 0, SyncIncomplete);
        reject(|_| {}, synced(5), 2, BadItemLimitExceeded);
    }

    #[test]
    fn litigation_hold_added_during_suspension_must_reach_the_target() {
        let mailbox = Mailbox::new(SOURCE).unwrap();
        let no_holds = || Holds::new(false, &[]).unwrap();
        let mut plan = MailboxMovePlan::new(&mailbox, ROUTE, no_holds(), 0).unwrap();
        plan.start_validation().unwrap();
        plan.start_seeding(Preflight {
            source_holds: no_holds(),
            target_holds: no_holds(),
            ..preflight(ROUTE)
        })
        .unwrap();
        plan.mark_synced(synced(0)).unwrap();
        plan.auto_suspend().unwrap();
        let guard = plan.begin_cutover().unwrap();
        let live = Preflight {
            source_holds: Holds::new(true, &[]).unwrap(),
            target_holds: no_holds(),
            ..preflight(guard.route())
        };
        assert_eq!(guard.complete(live, synced(0), 0), Err(HoldLost));
        assert_eq!(plan.state(), Failed);
        assert_eq!(mailbox.placement().unwrap().store_id, SOURCE.store_id);
    }

    #[test]
    fn rollback_excludes_competitors_and_fences_the_old_epoch() {
        let mailbox = Mailbox::new(SOURCE).unwrap();
        let mut first = suspended(&mailbox, ROUTE);
        let mut second = suspended(
            &mailbox,
            Route {
                target_store_id: 21,
                ..ROUTE
            },
        );
        let guard = first.begin_cutover().unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| assert!(matches!(second.begin_cutover(), Err(CutoverBusy))));
        });
        assert_eq!(mailbox.placement(), Err(CutoverBusy));
        guard.rollback();
        assert_eq!(first.state(), RolledBack);
        assert!(matches!(first.begin_cutover(), Err(InvalidTransition)));
        assert!(matches!(second.begin_cutover(), Err(StalePlacement)));
        let source = mailbox.placement().unwrap();
        assert_eq!(
            source,
            Placement {
                epoch: 43,
                ..SOURCE
            }
        );
        let mut retry = suspended(&mailbox, Route { source, ..ROUTE });
        drop(retry.begin_cutover().unwrap());
        assert_eq!(retry.state(), Failed);
        assert_eq!(
            mailbox.placement(),
            Ok(Placement {
                epoch: 44,
                ..SOURCE
            })
        );
    }

    #[test]
    fn epoch_exhaustion_never_acquires_a_fence() {
        let source = Placement {
            epoch: u64::MAX,
            ..SOURCE
        };
        let mailbox = Mailbox::new(source).unwrap();
        let mut plan = suspended(&mailbox, Route { source, ..ROUTE });
        assert!(matches!(plan.begin_cutover(), Err(EpochOverflow)));
        assert_eq!(plan.state(), AutoSuspended);
        assert_eq!(mailbox.placement(), Ok(source));
    }
}
