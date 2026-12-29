//! In-memory MRS admission for a bounded batch. Share one budget across
//! competing tenants and one mailbox per placement. The caller supplies
//! authorized snapshots, a common monotonic millisecond clock and quiescent
//! workers at pause and cutover. Checkpoints are local to this batch.
//! The move planner owns hold, quota and placement checks. Durable changes
//! still require the reducer's fence. This module performs no I/O.
#![forbid(unsafe_code)]

use crate::mailbox_move_plan::{
    Holds, Mailbox, MailboxMovePlan, MoveError, Preflight, Route, SyncPoint,
};
use std::collections::BTreeMap;

/// Includes paused and terminal moves. Retaining their identities prevents
/// replay and bounds the number of bandwidth buckets to three per move.
pub const MAX_MOVES: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Bandwidth {
    pub bytes_per_second: u64,
    pub burst_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub per_tenant: usize,
    pub per_database: usize,
    pub tenant_bandwidth: Bandwidth,
    pub database_bandwidth: Bandwidth,
    /// Inclusive across the move, matching MailboxMovePlan.
    pub bad_item_limit: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ThrottleError {
    InvalidPolicy,
    InvalidTenant,
    DuplicateMailbox,
    BatchFull,
    TenantBusy,
    DatabaseBusy,
    StaleCheckpoint,
    InvalidTransition,
    InvalidProgress,
    InvalidCharge,
    ClockRegression,
    RateLimited,
    Overflow,
    Move(MoveError),
}

impl From<MoveError> for ThrottleError {
    fn from(error: MoveError) -> Self {
        Self::Move(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Running,
    Paused,
    BadItemHold,
    CompletionHold,
    Completed,
    Failed,
    Cancelled,
}

/// Return the latest snapshot unchanged with each operation. The revision
/// also fences delayed replies after a pause and resume at the same offset.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Checkpoint {
    pub tenant_id: u64,
    pub route: Route,
    pub state: State,
    pub copied_through: u64,
    pub copied_bytes: u64,
    pub bad_items: u64,
    pub reserved_bytes: u64,
    revision: u64,
}

impl Checkpoint {
    fn next(mut self, state: State) -> Result<Self, ThrottleError> {
        self.revision = self
            .revision
            .checked_add(1)
            .ok_or(ThrottleError::Overflow)?;
        self.state = state;
        Ok(self)
    }
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Resource {
    Tenant(u64),
    Database(i64),
}

#[derive(Clone, Copy)]
struct Bucket {
    at_ms: u64,
    // One byte costs 1000 units so repeated short intervals lose no credit.
    units: u128,
}

impl Bandwidth {
    fn debit(
        self,
        prior: Option<&Bucket>,
        now_ms: u64,
        bytes: u64,
    ) -> Result<Bucket, ThrottleError> {
        let scale = |n: u64| {
            u128::from(n)
                .checked_mul(1000)
                .ok_or(ThrottleError::Overflow)
        };
        let capacity = scale(self.burst_bytes)?;
        let mut available = capacity;
        if let Some(bucket) = prior {
            let elapsed = now_ms
                .checked_sub(bucket.at_ms)
                .ok_or(ThrottleError::ClockRegression)?;
            let refill = u128::from(elapsed)
                .checked_mul(u128::from(self.bytes_per_second))
                .ok_or(ThrottleError::Overflow)?;
            // Clamp before adding, even for the largest elapsed time and rate.
            available = bucket
                .units
                .checked_add(refill.min(capacity))
                .ok_or(ThrottleError::Overflow)?
                .min(capacity);
        }
        Ok(Bucket {
            at_ms: now_ms,
            units: available
                .checked_sub(scale(bytes)?)
                .ok_or(ThrottleError::RateLimited)?,
        })
    }
}

struct Entry<'m> {
    current: Checkpoint,
    mailbox: &'m Mailbox,
    plan: MailboxMovePlan<'m>,
}

pub struct MoveThrottleBudget<'m> {
    policy: Policy,
    moves: BTreeMap<i64, Entry<'m>>,
    buckets: BTreeMap<Resource, Bucket>,
    last_ms: u64,
}

impl<'m> MoveThrottleBudget<'m> {
    pub fn new(policy: Policy) -> Result<Self, ThrottleError> {
        if !(1..=MAX_MOVES).contains(&policy.per_tenant)
            || !(1..=MAX_MOVES).contains(&policy.per_database)
            || [policy.tenant_bandwidth, policy.database_bandwidth]
                .iter()
                .any(|b| b.bytes_per_second == 0 || b.burst_bytes == 0)
        {
            return Err(ThrottleError::InvalidPolicy);
        }
        Ok(Self {
            policy,
            moves: BTreeMap::new(),
            buckets: BTreeMap::new(),
            last_ms: 0,
        })
    }

    pub fn checkpoint(&self, mailbox_id: i64) -> Option<Checkpoint> {
        self.moves.get(&mailbox_id).map(|entry| entry.current)
    }

    // Derive slots from the bounded set of active moves. A database shares
    // its cap across tenants and in both directions.
    fn admit(&self, tenant_id: u64, route: Route) -> Result<(), ThrottleError> {
        let running = self
            .moves
            .values()
            .map(|e| &e.current)
            .filter(|c| c.state == State::Running);
        if running.clone().filter(|c| c.tenant_id == tenant_id).count() >= self.policy.per_tenant {
            return Err(ThrottleError::TenantBusy);
        }
        for db in [route.source.store_id, route.target_store_id] {
            if running
                .clone()
                .filter(|c| c.route.source.store_id == db || c.route.target_store_id == db)
                .count()
                >= self.policy.per_database
            {
                return Err(ThrottleError::DatabaseBusy);
            }
        }
        Ok(())
    }

    pub fn start(
        &mut self,
        tenant_id: u64,
        mailbox: &'m Mailbox,
        required_holds: Holds,
        live: Preflight,
    ) -> Result<Checkpoint, ThrottleError> {
        if tenant_id == 0 {
            return Err(ThrottleError::InvalidTenant);
        }
        let route = live.route;
        let id = route.source.mailbox_id;
        if self.moves.contains_key(&id) {
            return Err(ThrottleError::DuplicateMailbox);
        }
        if self.moves.len() >= MAX_MOVES {
            return Err(ThrottleError::BatchFull);
        }
        self.admit(tenant_id, route)?;
        let mut plan =
            MailboxMovePlan::new(mailbox, route, required_holds, self.policy.bad_item_limit)?;
        plan.start_validation()?;
        plan.start_seeding(live)?;
        let current = Checkpoint {
            tenant_id,
            route,
            state: State::Running,
            copied_through: 0,
            copied_bytes: 0,
            bad_items: 0,
            reserved_bytes: 0,
            revision: 0,
        };
        self.moves.insert(
            id,
            Entry {
                current,
                mailbox,
                plan,
            },
        );
        Ok(current)
    }

    fn require(
        &mut self,
        checkpoint: Checkpoint,
        state: State,
    ) -> Result<&mut Entry<'m>, ThrottleError> {
        let entry = self
            .moves
            .get_mut(&checkpoint.route.source.mailbox_id)
            .filter(|e| e.current == checkpoint)
            .ok_or(ThrottleError::StaleCheckpoint)?;
        if checkpoint.state != state {
            return Err(ThrottleError::InvalidTransition);
        }
        Ok(entry)
    }

    /// Reserve before copying. Only one chunk may be outstanding per move.
    /// Rate limiting advances the clock without spending tokens. Invalid
    /// reservations leave the clock unchanged.
    pub fn reserve_bytes(
        &mut self,
        current: Checkpoint,
        bytes: u64,
        now_ms: u64,
    ) -> Result<Checkpoint, ThrottleError> {
        self.require(current, State::Running)?;
        if current.reserved_bytes != 0 {
            return Err(ThrottleError::InvalidTransition);
        }
        if now_ms < self.last_ms {
            return Err(ThrottleError::ClockRegression);
        }
        current
            .copied_bytes
            .checked_add(bytes)
            .ok_or(ThrottleError::Overflow)?;
        let mut next = current.next(State::Running)?;
        let burst_bytes = self
            .policy
            .tenant_bandwidth
            .burst_bytes
            .min(self.policy.database_bandwidth.burst_bytes);
        if bytes == 0 || bytes > burst_bytes {
            return Err(ThrottleError::InvalidCharge);
        }
        self.last_ms = now_ms;
        next.reserved_bytes = bytes;
        let tenant = Resource::Tenant(current.tenant_id);
        let source = Resource::Database(current.route.source.store_id);
        let target = Resource::Database(current.route.target_store_id);
        let debit = |key, rate: Bandwidth| rate.debit(self.buckets.get(&key), now_ms, bytes);
        let charges = [
            (tenant, debit(tenant, self.policy.tenant_bandwidth)?),
            (source, debit(source, self.policy.database_bandwidth)?),
            (target, debit(target, self.policy.database_bandwidth)?),
        ];
        self.require(current, State::Running)?.current = next;
        self.buckets.extend(charges);
        Ok(next)
    }

    /// Acknowledge a whole reservation or a run of skipped bad items.
    /// An over-limit report retains the last good offset and freezes the
    /// observed count. It requires a new reviewed plan, never ordinary resume.
    pub fn record_progress(
        &mut self,
        current: Checkpoint,
        copied_through: u64,
        additional_bad_items: u32,
    ) -> Result<Checkpoint, ThrottleError> {
        let entry = self.require(current, State::Running)?;
        if copied_through <= current.copied_through
            || (current.reserved_bytes == 0 && additional_bad_items == 0)
        {
            return Err(ThrottleError::InvalidProgress);
        }
        let mut next = current.next(State::Running)?;
        next.bad_items = current
            .bad_items
            .checked_add(u64::from(additional_bad_items))
            .ok_or(ThrottleError::Overflow)?;
        let copied_bytes = current
            .copied_bytes
            .checked_add(current.reserved_bytes)
            .ok_or(ThrottleError::Overflow)?;
        next.reserved_bytes = 0;
        match entry.plan.record_bad_items(additional_bad_items) {
            Ok(()) => {
                next.copied_through = copied_through;
                next.copied_bytes = copied_bytes;
            }
            Err(MoveError::BadItemLimitExceeded) => next.state = State::BadItemHold,
            Err(error) => return Err(error.into()),
        }
        entry.current = next;
        Ok(next)
    }

    /// Stop the worker first. Abandoned bytes are never refunded.
    pub fn pause(&mut self, current: Checkpoint) -> Result<Checkpoint, ThrottleError> {
        let entry = self.require(current, State::Running)?;
        let mut next = current.next(State::Paused)?;
        next.reserved_bytes = 0;
        entry.current = next;
        Ok(next)
    }

    pub fn resume(&mut self, current: Checkpoint) -> Result<Checkpoint, ThrottleError> {
        let entry = self.require(current, State::Paused)?;
        if entry.mailbox.placement()? != current.route.source {
            return Err(MoveError::StalePlacement.into());
        }
        self.admit(current.tenant_id, current.route)?;
        let next = current.next(State::Running)?;
        self.require(current, State::Paused)?.current = next;
        Ok(next)
    }

    pub fn cancel(&mut self, current: Checkpoint) -> Result<Checkpoint, ThrottleError> {
        let entry = self.require(current, current.state)?;
        if matches!(
            current.state,
            State::Cancelled | State::Completed | State::Failed
        ) {
            return Err(ThrottleError::InvalidTransition);
        }
        let mut next = current.next(State::Cancelled)?;
        next.reserved_bytes = 0;
        entry.current = next;
        Ok(next)
    }

    /// Release slots at sync. A normal resume cannot authorize cutover.
    pub fn hold_for_completion(
        &mut self,
        current: Checkpoint,
        point: SyncPoint,
    ) -> Result<Checkpoint, ThrottleError> {
        let entry = self.require(current, State::Running)?;
        if current.reserved_bytes != 0 || point.copied_through != current.copied_through {
            return Err(ThrottleError::InvalidProgress);
        }
        let next = current.next(State::CompletionHold)?;
        entry.plan.mark_synced(point)?;
        entry.plan.auto_suspend()?;
        entry.current = next;
        Ok(next)
    }

    /// Explicit cutover approval. Reacquire both caps for this synchronous
    /// call. Supply fresh evidence under the planner's reserved epoch. No
    /// unbudgeted delta may advance the checkpoint during completion.
    pub fn complete(
        &mut self,
        current: Checkpoint,
        evidence: impl FnOnce(Route) -> (Preflight, SyncPoint),
    ) -> Result<Checkpoint, ThrottleError> {
        self.require(current, State::CompletionHold)?;
        self.admit(current.tenant_id, current.route)?;
        let entry = self.require(current, State::CompletionHold)?;
        let next = current.next(State::Failed)?;
        let fence = entry.plan.begin_cutover()?;
        entry.current = next;
        let (live, point) = evidence(fence.route());
        if point.copied_through != current.copied_through {
            return Err(ThrottleError::InvalidProgress);
        }
        fence.complete(live, point, 0)?;
        entry.current.state = State::Completed;
        Ok(entry.current)
    }
}

#[cfg(test)]
mod tests {
    use super::{ThrottleError::*, *};
    use crate::mailbox_move_plan::Placement;
    use crate::mailbox_quota::{MailboxQuotas, Store, Thresholds};

    const RATE: Bandwidth = Bandwidth {
        bytes_per_second: 3,
        burst_bytes: 10,
    };
    const POLICY: Policy = Policy {
        per_tenant: 1,
        per_database: 1,
        tenant_bandwidth: RATE,
        database_bandwidth: RATE,
        bad_item_limit: 2,
    };

    fn mailbox(mailbox_id: i64, store_id: i64) -> Mailbox {
        Mailbox::new(Placement {
            mailbox_id,
            store_id,
            epoch: 1,
        })
        .unwrap()
    }

    fn holds() -> Holds {
        Holds::new(true, &[1, 2]).unwrap()
    }

    fn live(route: Route) -> Preflight {
        let limits = Thresholds::new(100, 200, 300).unwrap();
        Preflight {
            route,
            source_holds: holds(),
            target_holds: holds(),
            target_quotas: MailboxQuotas {
                primary: limits,
                in_place_archive: limits,
                recoverable_items: limits,
            },
            target_used_bytes: 0,
            incoming_bytes: 10,
        }
    }

    fn start<'m>(
        budget: &mut MoveThrottleBudget<'m>,
        tenant: u64,
        mailbox: &'m Mailbox,
        target_store_id: i64,
    ) -> Result<Checkpoint, ThrottleError> {
        let route = Route {
            source: mailbox.placement()?,
            target_store_id,
            store: Store::Primary,
        };
        budget.start(tenant, mailbox, holds(), live(route))
    }

    fn synced(source: u64) -> SyncPoint {
        SyncPoint {
            source,
            copied_through: source,
        }
    }

    #[test]
    fn invalid_inputs_do_not_enroll_or_spend() -> Result<(), ThrottleError> {
        for policy in [
            Policy {
                per_database: 0,
                ..POLICY
            },
            Policy {
                per_tenant: MAX_MOVES + 1,
                ..POLICY
            },
            Policy {
                tenant_bandwidth: Bandwidth {
                    bytes_per_second: 0,
                    ..RATE
                },
                ..POLICY
            },
            Policy {
                database_bandwidth: Bandwidth {
                    burst_bytes: 0,
                    ..RATE
                },
                ..POLICY
            },
        ] {
            assert!(matches!(
                MoveThrottleBudget::new(policy),
                Err(InvalidPolicy)
            ));
        }
        let a = mailbox(1, 10);
        let mut budget = MoveThrottleBudget::new(POLICY)?;
        assert_eq!(start(&mut budget, 0, &a, 20), Err(InvalidTenant));
        assert_eq!(
            start(&mut budget, 1, &a, 10),
            Err(Move(MoveError::InvalidRoute))
        );
        let cp = start(&mut budget, 1, &a, 20)?;
        assert_eq!(start(&mut budget, 2, &a, 30), Err(DuplicateMailbox));
        for bytes in [0, 11] {
            assert_eq!(budget.reserve_bytes(cp, bytes, 0), Err(InvalidCharge));
        }
        assert_eq!(budget.record_progress(cp, 1, 0), Err(InvalidProgress));
        assert_eq!(budget.reserve_bytes(cp, 10, 0)?.reserved_bytes, 10);
        Ok(())
    }

    #[test]
    fn cancelled_moves_still_count_toward_the_batch_bound() -> Result<(), ThrottleError> {
        let mailboxes: Vec<_> = (1_i64..)
            .take(MAX_MOVES)
            .map(|id| mailbox(id, 10))
            .collect();
        let extra = mailbox(i64::MAX, 10);
        let mut budget = MoveThrottleBudget::new(POLICY)?;
        for mailbox in &mailboxes {
            let cp = start(&mut budget, 1, mailbox, 20)?;
            budget.cancel(cp)?;
        }
        assert_eq!(start(&mut budget, 1, &extra, 20), Err(BatchFull));
        assert_eq!(budget.checkpoint(i64::MAX), None);
        Ok(())
    }

    #[test]
    fn resume_rejects_changed_progress_and_superseded_placement() -> Result<(), ThrottleError> {
        let a = mailbox(1, 10);
        let mut budget = MoveThrottleBudget::new(POLICY)?;
        let first = start(&mut budget, 1, &a, 20)?;
        let paused = budget.pause(first)?;
        let changed = Checkpoint {
            copied_through: 1,
            ..paused
        };
        assert_eq!(budget.resume(changed), Err(StaleCheckpoint));

        let mut competing = MoveThrottleBudget::new(POLICY)?;
        let other = start(&mut competing, 1, &a, 30)?;
        let held = competing.hold_for_completion(other, synced(0))?;
        competing.complete(held, |route| (live(route), synced(0)))?;
        assert_eq!(budget.resume(paused), Err(Move(MoveError::StalePlacement)));
        assert_eq!(budget.checkpoint(1), Some(paused));
        Ok(())
    }

    #[test]
    fn tenant_and_both_database_roles_gate_start_and_resume() -> Result<(), ThrottleError> {
        let (a, b, c) = (mailbox(1, 10), mailbox(2, 30), mailbox(3, 20));
        let mut budget = MoveThrottleBudget::new(POLICY)?;
        let first = start(&mut budget, 1, &a, 20)?;
        assert_eq!(start(&mut budget, 1, &b, 40), Err(TenantBusy));
        for target in [10, 20] {
            assert_eq!(start(&mut budget, 2, &b, target), Err(DatabaseBusy));
        }
        assert_eq!(start(&mut budget, 2, &c, 40), Err(DatabaseBusy));
        let independent = start(&mut budget, 2, &b, 40)?;
        let paused = budget.pause(first)?;
        let other = start(&mut budget, 3, &c, 50)?;
        assert_eq!(budget.resume(paused), Err(DatabaseBusy));
        let cancelled = budget.cancel(other)?;
        assert_eq!(budget.cancel(cancelled), Err(InvalidTransition));
        let resumed = budget.resume(paused)?;
        assert_eq!(budget.pause(first), Err(StaleCheckpoint));
        assert_eq!(budget.resume(paused), Err(StaleCheckpoint));
        assert_eq!(budget.checkpoint(1), Some(resumed));
        assert_eq!(budget.checkpoint(2), Some(independent));
        Ok(())
    }

    #[test]
    fn invalid_charges_cannot_advance_the_shared_clock() -> Result<(), ThrottleError> {
        let a = mailbox(1, 10);
        let smaller = Bandwidth {
            burst_bytes: 5,
            ..RATE
        };
        for (tenant_bandwidth, database_bandwidth) in [(RATE, smaller), (smaller, RATE)] {
            let mut budget = MoveThrottleBudget::new(Policy {
                tenant_bandwidth,
                database_bandwidth,
                ..POLICY
            })?;
            let cp = start(&mut budget, 1, &a, 20)?;
            for bytes in [0, 6] {
                assert_eq!(
                    budget.reserve_bytes(cp, bytes, u64::MAX),
                    Err(InvalidCharge)
                );
            }
            assert_eq!(budget.reserve_bytes(cp, 5, 1)?.reserved_bytes, 5);
        }
        Ok(())
    }

    #[test]
    fn fractional_credit_clock_watermark_and_idle_burst_cap() -> Result<(), ThrottleError> {
        let a = mailbox(1, 10);
        let mut budget = MoveThrottleBudget::new(POLICY)?;
        let first = start(&mut budget, 1, &a, 20)?;
        let chunk = budget.reserve_bytes(first, 10, 0)?;
        let cp = budget.record_progress(chunk, 1, 0)?;
        assert_eq!(budget.reserve_bytes(cp, 1, 333), Err(RateLimited));
        assert_eq!(budget.reserve_bytes(cp, 1, 332), Err(ClockRegression));
        let chunk = budget.reserve_bytes(cp, 1, 500)?;
        let cp = budget.record_progress(chunk, 2, 0)?;
        assert_eq!(budget.reserve_bytes(cp, 1, 666), Err(RateLimited));
        let chunk = budget.reserve_bytes(cp, 1, 667)?;
        let cp = budget.record_progress(chunk, 3, 0)?;
        let chunk = budget.reserve_bytes(cp, 10, u64::MAX)?;
        let cp = budget.record_progress(chunk, 4, 0)?;
        assert_eq!(budget.reserve_bytes(cp, 1, u64::MAX), Err(RateLimited));
        Ok(())
    }

    #[test]
    fn shared_buckets_charge_atomically_across_moves() -> Result<(), ThrottleError> {
        let (a, b, c) = (mailbox(1, 10), mailbox(2, 30), mailbox(3, 40));
        let mut budget = MoveThrottleBudget::new(Policy {
            per_tenant: 2,
            per_database: 2,
            ..POLICY
        })?;
        let first = start(&mut budget, 1, &a, 20)?;
        let same_db = start(&mut budget, 2, &b, 20)?;
        let same_tenant = start(&mut budget, 1, &c, 50)?;
        budget.reserve_bytes(first, 8, 0)?;
        assert_eq!(budget.reserve_bytes(same_db, 3, 0), Err(RateLimited));
        assert_eq!(budget.reserve_bytes(same_tenant, 3, 0), Err(RateLimited));
        budget.cancel(same_db)?;
        let d = mailbox(4, 30);
        let retry = start(&mut budget, 2, &d, 60)?;
        budget.reserve_bytes(retry, 10, 0)?;
        budget.reserve_bytes(same_tenant, 2, 0)?;
        Ok(())
    }

    #[test]
    fn pause_preserves_acknowledged_work_without_refunding_or_replaying(
    ) -> Result<(), ThrottleError> {
        let a = mailbox(1, 10);
        let mut budget = MoveThrottleBudget::new(POLICY)?;
        let first = start(&mut budget, 1, &a, 20)?;
        let chunk = budget.reserve_bytes(first, 6, 0)?;
        let cp = budget.record_progress(chunk, 8, 1)?;
        let pending = budget.reserve_bytes(cp, 4, 0)?;
        assert_eq!(budget.record_progress(pending, 7, 0), Err(InvalidProgress));
        assert_eq!(budget.reserve_bytes(pending, 1, 0), Err(InvalidTransition));
        assert_eq!(
            budget.hold_for_completion(pending, synced(8)),
            Err(InvalidProgress)
        );
        let paused = budget.pause(pending)?;
        assert_eq!(budget.reserve_bytes(paused, 1, 0), Err(InvalidTransition));
        let resumed = budget.resume(paused)?;
        assert_eq!(
            (
                resumed.copied_bytes,
                resumed.copied_through,
                resumed.bad_items
            ),
            (6, 8, 1)
        );
        assert_eq!(budget.reserve_bytes(resumed, 1, 0), Err(RateLimited));
        let retry = budget.reserve_bytes(resumed, 4, 2000)?;
        assert_eq!(budget.record_progress(pending, 9, 0), Err(StaleCheckpoint));
        assert_eq!(budget.record_progress(retry, 9, 0)?.copied_bytes, 10);
        Ok(())
    }

    #[test]
    fn inclusive_limit_and_counter_exhaustion_auto_pause_without_advancing(
    ) -> Result<(), ThrottleError> {
        for limit in [0, 2, u32::MAX] {
            let (a, b) = (mailbox(1, 10), mailbox(2, 10));
            let mut budget = MoveThrottleBudget::new(Policy {
                bad_item_limit: limit,
                ..POLICY
            })?;
            let first = start(&mut budget, 1, &a, 20)?;
            let chunk = budget.reserve_bytes(first, 1, 0)?;
            let cp = budget.record_progress(chunk, 5, limit)?;
            assert_eq!(cp.state, State::Running);
            let paused = budget.pause(cp)?;
            let resumed = budget.resume(paused)?;
            let held = budget.record_progress(resumed, 6, 1)?;
            assert_eq!(held.state, State::BadItemHold);
            assert_eq!(held.bad_items, u64::from(limit) + 1);
            assert_eq!(held.copied_through, 5);
            assert_eq!(budget.resume(held), Err(InvalidTransition));
            assert_eq!(
                budget.hold_for_completion(held, synced(5)),
                Err(InvalidTransition)
            );
            start(&mut budget, 1, &b, 20)?;
        }
        Ok(())
    }

    #[test]
    fn extreme_refill_and_cumulative_bytes_never_wrap() -> Result<(), ThrottleError> {
        let rate = Bandwidth {
            burst_bytes: u64::MAX,
            bytes_per_second: u64::MAX,
        };
        let bucket = rate.debit(None, 0, 1)?;
        assert_eq!(rate.debit(Some(&bucket), u64::MAX, u64::MAX)?.units, 0);
        let a = mailbox(1, 10);
        let mut budget = MoveThrottleBudget::new(Policy {
            tenant_bandwidth: rate,
            database_bandwidth: rate,
            ..POLICY
        })?;
        let first = start(&mut budget, 1, &a, 20)?;
        let chunk = budget.reserve_bytes(first, u64::MAX, 0)?;
        let cp = budget.record_progress(chunk, 1, 0)?;
        assert_eq!(budget.reserve_bytes(cp, 1, 1000), Err(Overflow));
        assert_eq!(budget.last_ms, 0);
        assert_eq!(budget.checkpoint(1), Some(cp));
        Ok(())
    }

    #[test]
    fn completion_requires_sync_explicit_release_and_available_slots() -> Result<(), ThrottleError>
    {
        let (a, b) = (mailbox(1, 10), mailbox(2, 30));
        let mut budget = MoveThrottleBudget::new(POLICY)?;
        let first = start(&mut budget, 1, &a, 20)?;
        let chunk = budget.reserve_bytes(first, 10, 0)?;
        let cp = budget.record_progress(chunk, 5, 2)?;
        let evidence = |route| (live(route), synced(6));
        assert_eq!(budget.complete(cp, evidence), Err(InvalidTransition));
        assert_eq!(
            budget.hold_for_completion(cp, synced(6)),
            Err(InvalidProgress)
        );
        let behind = SyncPoint {
            source: 6,
            copied_through: 5,
        };
        assert_eq!(
            budget.hold_for_completion(cp, behind),
            Err(Move(MoveError::SyncIncomplete))
        );
        // The lagging copy latched source_head = 6; retrying with 5 stays rejected.
        assert_eq!(
            budget.hold_for_completion(cp, synced(5)),
            Err(Move(MoveError::SyncIncomplete))
        );
        let chunk2 = budget.reserve_bytes(cp, 1, 1_000)?;
        let cp = budget.record_progress(chunk2, 6, 1_001)?;
        let held = budget.hold_for_completion(cp, synced(6))?;
        assert_eq!(budget.resume(held), Err(InvalidTransition));
        let other = start(&mut budget, 2, &b, 20)?;
        assert_eq!(budget.complete(held, evidence), Err(DatabaseBusy));
        assert_eq!(a.placement()?, first.route.source);
        budget.cancel(other)?;
        let done = budget.complete(held, evidence)?;
        assert_eq!(done.state, State::Completed);
        assert_eq!(a.placement()?.store_id, 20);
        assert_eq!(budget.complete(held, evidence), Err(StaleCheckpoint));
        Ok(())
    }

    #[test]
    fn lost_hold_or_unbudgeted_delta_fails_under_the_fence() -> Result<(), ThrottleError> {
        for lose_hold in [false, true] {
            let a = mailbox(1, 10);
            let mut budget = MoveThrottleBudget::new(POLICY)?;
            let cp = start(&mut budget, 1, &a, 20)?;
            let held = budget.hold_for_completion(cp, synced(0))?;
            let result = budget.complete(held, |route| {
                assert_eq!(a.placement(), Err(MoveError::CutoverBusy));
                let mut snapshot = live(route);
                if lose_hold {
                    snapshot.target_holds = Holds::new(true, &[1, 3]).unwrap();
                    (snapshot, synced(0))
                } else {
                    (snapshot, synced(1))
                }
            });
            let expected = if lose_hold {
                Move(MoveError::HoldLost)
            } else {
                InvalidProgress
            };
            assert_eq!(result, Err(expected));
            assert_eq!(budget.checkpoint(1).map(|c| c.state), Some(State::Failed));
            assert_eq!(a.placement()?.store_id, 10);
        }
        Ok(())
    }
}
