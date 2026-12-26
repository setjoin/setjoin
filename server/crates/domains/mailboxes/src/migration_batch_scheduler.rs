//! In-memory admission for independent migration waves. The caller supplies
//! monotonic milliseconds, runs each dispatch and reports its outcome. A batch
//! is one atomic unit of work. Only reported successes require compensation.
//! Wave IDs live for the scheduler's lifetime and batch IDs are local to a wave.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Batch {
    pub id: u64,
    pub tenant_id: u64,
    /// Identifies the same source database even across tenants.
    pub source_db_id: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    pub per_tenant: usize,
    pub per_source_db: usize,
    pub initial_backoff_ms: u64,
    /// Ceiling for both exponential backoff and provider hints.
    pub max_backoff_ms: u64,
    /// Includes the first attempt. Rollback gets a fresh attempt budget.
    pub max_attempts: u32,
}

impl Policy {
    fn delay_ms(self, attempt: u32, retry_after_ms: Option<u64>) -> u64 {
        let factor = 1_u64
            .checked_shl(attempt.saturating_sub(1))
            .unwrap_or(u64::MAX);
        self.initial_backoff_ms
            .saturating_mul(factor)
            .max(retry_after_ms.unwrap_or_default())
            .min(self.max_backoff_ms)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Migrate,
    Rollback,
}

/// Return the original dispatch to [`BatchScheduler::finish`]. Its operation
/// and one-based attempt distinguish delayed replies from current work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dispatch {
    pub wave_id: u64,
    pub batch: Batch,
    pub operation: Operation,
    pub attempt: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Success,
    Failed,
    /// HTTP 429 with Retry-After normalized to milliseconds by the caller.
    TooManyRequests {
        retry_after_ms: Option<u64>,
    },
    /// EWS ErrorServerBusy, optionally carrying BackOffMilliseconds.
    ServerBusy {
        retry_after_ms: Option<u64>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaveState {
    Running,
    Paused,
    Cancelling,
    Cancelled,
    Completed,
    Failed,
    RollingBack,
    RolledBack,
    RollbackFailed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchState {
    Queued { ready_at_ms: u64, attempt: u32 },
    Running(Dispatch),
    Completed,
    Failed,
    Cancelled,
    RolledBack,
    RollbackFailed,
}

const READY: BatchState = BatchState::Queued {
    ready_at_ms: 0,
    attempt: 1,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScheduleError {
    InvalidPolicy,
    EmptyWave,
    DuplicateWave,
    DuplicateBatch,
    UnknownWave,
    InvalidTransition,
    StaleDispatch,
}

struct Wave {
    state: WaveState,
    batches: BTreeMap<u64, (Batch, BatchState)>,
    remaining: usize,
    failed: bool,
}

impl Wave {
    fn settle(&mut self) {
        if self.remaining == 0 {
            self.state = match (self.state, self.failed) {
                (WaveState::Cancelling, _) => WaveState::Cancelled,
                (WaveState::RollingBack, true) => WaveState::RollbackFailed,
                (WaveState::RollingBack, false) => WaveState::RolledBack,
                (_, true) => WaveState::Failed,
                (_, false) => WaveState::Completed,
            };
        }
    }
}

type Key = (u64, u64);

pub struct BatchScheduler {
    policy: Policy,
    waves: BTreeMap<u64, Wave>,
    queue: VecDeque<Key>,
    tenants: BTreeMap<u64, usize>,
    sources: BTreeMap<u64, usize>,
    oldest_blocked: Option<Key>,
}

impl BatchScheduler {
    pub fn new(policy: Policy) -> Result<Self, ScheduleError> {
        if policy.per_tenant == 0
            || policy.per_source_db == 0
            || policy.initial_backoff_ms == 0
            || policy.initial_backoff_ms > policy.max_backoff_ms
            || policy.max_attempts == 0
        {
            return Err(ScheduleError::InvalidPolicy);
        }
        Ok(Self {
            policy,
            waves: BTreeMap::new(),
            queue: VecDeque::new(),
            tenants: BTreeMap::new(),
            sources: BTreeMap::new(),
            oldest_blocked: None,
        })
    }

    /// Validate the entire wave before admitting anything, preserving input order.
    pub fn enqueue_wave(&mut self, wave_id: u64, batches: &[Batch]) -> Result<(), ScheduleError> {
        if batches.is_empty() {
            return Err(ScheduleError::EmptyWave);
        }
        if self.waves.contains_key(&wave_id) {
            return Err(ScheduleError::DuplicateWave);
        }
        let mut entries = BTreeMap::new();
        for &batch in batches {
            if entries.insert(batch.id, (batch, READY)).is_some() {
                return Err(ScheduleError::DuplicateBatch);
            }
        }
        self.waves.insert(
            wave_id,
            Wave {
                state: WaveState::Running,
                batches: entries,
                remaining: batches.len(),
                failed: false,
            },
        );
        self.queue.extend(batches.iter().map(|b| (wave_id, b.id)));
        Ok(())
    }

    pub fn wave_state(&self, wave_id: u64) -> Option<WaveState> {
        Some(self.waves.get(&wave_id)?.state)
    }

    pub fn batch_state(&self, wave_id: u64, batch_id: u64) -> Option<BatchState> {
        Some(self.waves.get(&wave_id)?.batches.get(&batch_id)?.1)
    }

    /// Admit at most `limit` attempts. Ready work keeps FIFO priority. Retries
    /// join the tail and neither paused nor sleeping batches reserve capacity.
    ///
    /// After one pass allowing bypass, hold one slot on each resource for the
    /// oldest blocked batch. Otherwise two streams can alternate releases so
    /// that the pair is never free together. With continued polling and finite
    /// running attempts, each continuously ready batch eventually runs.
    #[must_use]
    pub fn dispatch(&mut self, now_ms: u64, limit: usize) -> Vec<Dispatch> {
        let mut work = Vec::new();
        if limit == 0 {
            return work;
        }
        let previous = self.oldest_blocked.take();
        let mut reserved = None;
        let mut skipped = 0_usize;
        for _ in 0..self.queue.len() {
            if work.len() == limit {
                break;
            }
            let Some(key) = self.queue.pop_front() else {
                break;
            };
            if let Some(dispatch) = self.try_dispatch(key, now_ms, previous, &mut reserved) {
                work.push(dispatch);
            } else {
                self.queue.push_back(key);
                skipped = skipped.saturating_add(1);
            }
        }
        // Restore skipped entries ahead of the untouched tail. Every skip
        // appended exactly one entry, so the rotation is bounded by the queue.
        self.queue.rotate_right(skipped.min(self.queue.len()));
        work
    }

    fn try_dispatch(
        &mut self,
        key: Key,
        now_ms: u64,
        previous: Option<Key>,
        reserved: &mut Option<Batch>,
    ) -> Option<Dispatch> {
        let (wave_id, batch_id) = key;
        let wave = self.waves.get_mut(&wave_id)?;
        let operation = match wave.state {
            WaveState::Running => Operation::Migrate,
            WaveState::RollingBack => Operation::Rollback,
            _ => return None,
        };
        let (batch, state) = wave.batches.get_mut(&batch_id)?;
        let BatchState::Queued {
            ready_at_ms,
            attempt,
        } = *state
        else {
            return None;
        };
        if now_ms < ready_at_ms {
            return None;
        }

        let tenant = self.tenants.entry(batch.tenant_id).or_default();
        let source = self.sources.entry(batch.source_db_id).or_default();
        let hold_tenant = reserved.is_some_and(|b| b.tenant_id == batch.tenant_id);
        let hold_source = reserved.is_some_and(|b| b.source_db_id == batch.source_db_id);
        if tenant.saturating_add(usize::from(hold_tenant)) >= self.policy.per_tenant
            || source.saturating_add(usize::from(hold_source)) >= self.policy.per_source_db
        {
            if self.oldest_blocked.is_none() {
                self.oldest_blocked = Some(key);
                if previous == Some(key) {
                    *reserved = Some(*batch);
                }
            }
            return None;
        }
        *tenant = tenant.saturating_add(1);
        *source = source.saturating_add(1);
        let dispatch = Dispatch {
            wave_id,
            batch: *batch,
            operation,
            attempt,
        };
        *state = BatchState::Running(dispatch);
        Some(dispatch)
    }

    /// Only a matching live attempt can release capacity. Throttles back off
    /// the affected batch, leaving independent work eligible for both slots.
    pub fn finish(
        &mut self,
        work: Dispatch,
        outcome: Outcome,
        now_ms: u64,
    ) -> Result<(), ScheduleError> {
        let wave = self
            .waves
            .get_mut(&work.wave_id)
            .ok_or(ScheduleError::UnknownWave)?;
        let (_, state) = wave
            .batches
            .get_mut(&work.batch.id)
            .ok_or(ScheduleError::StaleDispatch)?;
        if *state != BatchState::Running(work) {
            return Err(ScheduleError::StaleDispatch);
        }
        for counter in [
            self.tenants.get_mut(&work.batch.tenant_id),
            self.sources.get_mut(&work.batch.source_db_id),
        ]
        .into_iter()
        .flatten()
        {
            *counter = counter.saturating_sub(1);
        }

        *state = match outcome {
            Outcome::Success => match work.operation {
                Operation::Migrate => BatchState::Completed,
                Operation::Rollback => BatchState::RolledBack,
            },
            _ if wave.state == WaveState::Cancelling => BatchState::Cancelled,
            Outcome::TooManyRequests { retry_after_ms }
            | Outcome::ServerBusy { retry_after_ms }
                if work.attempt < self.policy.max_attempts =>
            {
                let delay = self.policy.delay_ms(work.attempt, retry_after_ms);
                self.queue.push_back((work.wave_id, work.batch.id));
                *state = BatchState::Queued {
                    ready_at_ms: now_ms.saturating_add(delay),
                    attempt: work.attempt.saturating_add(1),
                };
                return Ok(());
            }
            _ => {
                wave.failed = true;
                match work.operation {
                    Operation::Migrate => BatchState::Failed,
                    Operation::Rollback => BatchState::RollbackFailed,
                }
            }
        };
        wave.remaining = wave.remaining.saturating_sub(1);
        wave.settle();
        Ok(())
    }

    /// Stop admissions. Running attempts still settle and keep their permits.
    pub fn pause(&mut self, wave_id: u64) -> Result<(), ScheduleError> {
        self.transition(wave_id, WaveState::Running, WaveState::Paused)
    }

    pub fn resume(&mut self, wave_id: u64) -> Result<(), ScheduleError> {
        self.transition(wave_id, WaveState::Paused, WaveState::Running)
    }

    fn transition(
        &mut self,
        wave_id: u64,
        from: WaveState,
        to: WaveState,
    ) -> Result<(), ScheduleError> {
        let wave = self
            .waves
            .get_mut(&wave_id)
            .ok_or(ScheduleError::UnknownWave)?;
        if wave.state != from {
            return Err(ScheduleError::InvalidTransition);
        }
        wave.state = to;
        Ok(())
    }

    /// Discard queued work, drain live attempts and retain any late successes
    /// so they can be rolled back.
    pub fn cancel(&mut self, wave_id: u64) -> Result<(), ScheduleError> {
        let wave = self
            .waves
            .get_mut(&wave_id)
            .ok_or(ScheduleError::UnknownWave)?;
        if !matches!(wave.state, WaveState::Running | WaveState::Paused) {
            return Err(ScheduleError::InvalidTransition);
        }
        wave.state = WaveState::Cancelling;
        self.queue.retain(|&(id, _)| id != wave_id);
        for (_, state) in wave.batches.values_mut() {
            if matches!(state, BatchState::Queued { .. }) {
                *state = BatchState::Cancelled;
                wave.remaining = wave.remaining.saturating_sub(1);
            }
        }
        wave.settle();
        Ok(())
    }

    /// Compensate successful batches of a settled wave in batch ID order.
    /// Rollback uses the same concurrency and retry policy as migration.
    pub fn rollback(&mut self, wave_id: u64) -> Result<(), ScheduleError> {
        let wave = self
            .waves
            .get_mut(&wave_id)
            .ok_or(ScheduleError::UnknownWave)?;
        if !matches!(
            wave.state,
            WaveState::Completed | WaveState::Failed | WaveState::Cancelled
        ) {
            return Err(ScheduleError::InvalidTransition);
        }
        wave.state = WaveState::RollingBack;
        wave.failed = false;
        for (&id, (_, state)) in &mut wave.batches {
            if *state == BatchState::Completed {
                *state = READY;
                wave.remaining = wave.remaining.saturating_add(1);
                self.queue.push_back((wave_id, id));
            }
        }
        wave.settle();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy = Policy {
        per_tenant: 1,
        per_source_db: 1,
        initial_backoff_ms: 10,
        max_backoff_ms: 50,
        max_attempts: 5,
    };
    const BUSY: Outcome = Outcome::ServerBusy {
        retry_after_ms: None,
    };

    fn batch(id: u64, tenant_id: u64, source_db_id: u64) -> Batch {
        Batch {
            id,
            tenant_id,
            source_db_id,
        }
    }

    fn scheduler(batches: &[Batch]) -> BatchScheduler {
        let mut s = BatchScheduler::new(POLICY).unwrap();
        s.enqueue_wave(1, batches).unwrap();
        s
    }

    fn next(s: &mut BatchScheduler, now_ms: u64) -> Dispatch {
        s.dispatch(now_ms, 1).pop().unwrap()
    }

    #[test]
    fn invalid_inputs_leave_no_partial_wave() {
        for policy in [
            Policy {
                per_tenant: 0,
                ..POLICY
            },
            Policy {
                per_source_db: 0,
                ..POLICY
            },
            Policy {
                initial_backoff_ms: 0,
                ..POLICY
            },
            Policy {
                max_backoff_ms: 9,
                ..POLICY
            },
            Policy {
                max_attempts: 0,
                ..POLICY
            },
        ] {
            assert!(matches!(
                BatchScheduler::new(policy),
                Err(ScheduleError::InvalidPolicy)
            ));
        }
        let mut s = BatchScheduler::new(POLICY).unwrap();
        let b = batch(1, 1, 1);
        assert_eq!(s.enqueue_wave(1, &[]), Err(ScheduleError::EmptyWave));
        assert_eq!(
            s.enqueue_wave(1, &[b, batch(1, 2, 2)]),
            Err(ScheduleError::DuplicateBatch)
        );
        assert_eq!(s.pause(1), Err(ScheduleError::UnknownWave));
        s.enqueue_wave(1, &[b]).unwrap();
        assert_eq!(s.enqueue_wave(1, &[b]), Err(ScheduleError::DuplicateWave));
        assert!(s.dispatch(0, 0).is_empty());
        assert_eq!(next(&mut s, 0).batch, b);
        assert!(s.queue.is_empty());
    }

    #[test]
    fn both_limits_apply_across_waves_and_dispatch_calls() {
        let mut s = BatchScheduler::new(Policy {
            per_tenant: 2,
            ..POLICY
        })
        .unwrap();
        s.enqueue_wave(9, &[batch(4, 1, 1), batch(3, 1, 2), batch(2, 1, 3)])
            .unwrap();
        s.enqueue_wave(1, &[batch(4, 2, 1), batch(1, 3, 4)])
            .unwrap();
        let first = next(&mut s, 0);
        assert_eq!((first.wave_id, first.batch.id), (9, 4));
        let rest = s.dispatch(0, usize::MAX);
        assert_eq!(rest.iter().map(|w| w.batch.id).collect::<Vec<_>>(), [3, 1]);
        assert!(s.dispatch(0, 10).is_empty());
        s.finish(first, Outcome::Success, 0).unwrap();
        let freed = s.dispatch(0, 10);
        assert_eq!(freed.iter().map(|w| w.batch.id).collect::<Vec<_>>(), [2, 4]);
        assert_eq!(freed[1].wave_id, 1);
    }

    #[test]
    fn limited_dispatch_preserves_skipped_work_ahead_of_untouched_tail() {
        let mut s = scheduler(&[
            batch(1, 1, 1),
            batch(2, 1, 2),
            batch(3, 2, 1),
            batch(4, 3, 3),
            batch(5, 4, 4),
        ]);
        let first = next(&mut s, 0);
        assert_eq!(next(&mut s, 0).batch.id, 4);
        s.finish(first, Outcome::Success, 1).unwrap();
        let rest = s.dispatch(1, 3);
        assert_eq!(
            rest.iter().map(|w| w.batch.id).collect::<Vec<_>>(),
            [2, 3, 5]
        );
    }

    #[test]
    fn staggered_releases_cannot_starve_a_waiting_pair() {
        let mut s = scheduler(&[
            batch(1, 1, 2),
            batch(2, 2, 1),
            batch(3, 1, 1),
            batch(4, 1, 3),
            batch(5, 3, 1),
        ]);
        let running = s.dispatch(0, 5);
        assert_eq!(running.len(), 2);
        s.finish(running[0], Outcome::Success, 1).unwrap();
        s.enqueue_wave(2, &[batch(6, 4, 4)]).unwrap();
        // Hold tenant 1 for batch 3 while DB 1 drains. Independent work still runs.
        assert_eq!(next(&mut s, 1).batch.id, 6);
        s.finish(running[1], Outcome::Success, 2).unwrap();
        assert_eq!(next(&mut s, 2).batch.id, 3);
    }

    #[test]
    fn retries_join_tail_but_keep_priority_over_later_arrivals() {
        let mut s = scheduler(&[batch(9, 1, 1), batch(8, 1, 1)]);
        let first = next(&mut s, 0);
        s.finish(first, BUSY, 0).unwrap();
        s.enqueue_wave(2, &[batch(1, 1, 1)]).unwrap();
        let second = next(&mut s, 0);
        assert_eq!(second.batch.id, 8);
        s.finish(second, Outcome::Success, 10).unwrap();
        let retry = next(&mut s, 10);
        assert_eq!((retry.batch.id, retry.attempt), (9, 2));
        assert_eq!(
            s.finish(first, Outcome::Failed, 10),
            Err(ScheduleError::StaleDispatch)
        );
        assert!(s.dispatch(10, 1).is_empty());
        s.finish(retry, Outcome::Success, 10).unwrap();
        assert_eq!(s.wave_state(1), Some(WaveState::Completed));
        assert_eq!(next(&mut s, 10).wave_id, 2);
    }

    #[test]
    fn ews_backoff_respects_larger_hint_cap_deadline_and_attempt_budget() {
        let mut s = scheduler(&[batch(1, 1, 1)]);
        let mut now = 100;
        for (outcome, delay) in [
            (BUSY, 10),
            (
                Outcome::TooManyRequests {
                    retry_after_ms: Some(1),
                },
                20,
            ),
            (
                Outcome::ServerBusy {
                    retry_after_ms: Some(45),
                },
                45,
            ),
            (
                Outcome::TooManyRequests {
                    retry_after_ms: Some(u64::MAX),
                },
                50,
            ),
        ] {
            let work = next(&mut s, now);
            s.finish(work, outcome, now).unwrap();
            now += delay;
            assert!(s.dispatch(now - 1, 1).is_empty());
        }
        let last = next(&mut s, now);
        assert_eq!(last.attempt, 5);
        s.finish(last, BUSY, now).unwrap();
        assert_eq!(s.batch_state(1, 1), Some(BatchState::Failed));
        assert_eq!(s.wave_state(1), Some(WaveState::Failed));
        assert!(s.dispatch(u64::MAX, 1).is_empty());
    }

    #[test]
    fn pause_does_not_release_running_permits_or_reset_backoff() {
        let mut s = scheduler(&[batch(1, 1, 1)]);
        let work = next(&mut s, 0);
        s.pause(1).unwrap();
        s.enqueue_wave(2, &[batch(2, 1, 1)]).unwrap();
        assert!(s.dispatch(0, 1).is_empty());
        s.finish(work, BUSY, 1).unwrap();
        let other = next(&mut s, 1);
        s.finish(other, Outcome::Success, 2).unwrap();
        s.resume(1).unwrap();
        assert!(s.dispatch(10, 1).is_empty());
        s.pause(1).unwrap();
        assert!(s.dispatch(11, 1).is_empty());
        s.resume(1).unwrap();
        assert_eq!(next(&mut s, 11).attempt, 2);
    }

    #[test]
    fn cancellation_drains_and_compensates_only_actual_successes() {
        let mut s = scheduler(&[batch(1, 1, 1), batch(2, 2, 2), batch(3, 1, 1)]);
        let live = s.dispatch(0, 3);
        s.pause(1).unwrap();
        s.cancel(1).unwrap();
        assert_eq!(s.wave_state(1), Some(WaveState::Cancelling));
        assert_eq!(s.batch_state(1, 3), Some(BatchState::Cancelled));
        assert_eq!(s.rollback(1), Err(ScheduleError::InvalidTransition));
        s.finish(live[0], Outcome::Success, 1).unwrap();
        s.finish(live[1], BUSY, 1).unwrap();
        assert_eq!(s.wave_state(1), Some(WaveState::Cancelled));
        assert_eq!(s.resume(1), Err(ScheduleError::InvalidTransition));
        s.rollback(1).unwrap();
        let undo = next(&mut s, 2);
        assert_eq!((undo.batch.id, undo.operation), (1, Operation::Rollback));
        assert_eq!(
            s.finish(live[0], Outcome::Success, 2),
            Err(ScheduleError::StaleDispatch)
        );
        s.finish(undo, BUSY, 2).unwrap();
        assert!(s.dispatch(11, 3).is_empty());
        let retry = next(&mut s, 12);
        s.finish(retry, Outcome::Success, 12).unwrap();
        assert_eq!(s.wave_state(1), Some(WaveState::RolledBack));
        assert_eq!(s.rollback(1), Err(ScheduleError::InvalidTransition));
    }

    #[test]
    fn failed_wave_preserves_partial_success_and_rollback_failure() {
        let mut s = scheduler(&[batch(1, 1, 1), batch(2, 1, 1)]);
        let first = next(&mut s, 0);
        s.finish(first, Outcome::Failed, 1).unwrap();
        let second = next(&mut s, 1);
        s.finish(second, Outcome::Success, 2).unwrap();
        assert_eq!(s.wave_state(1), Some(WaveState::Failed));
        s.rollback(1).unwrap();
        let undo = next(&mut s, 2);
        assert_eq!(undo.batch.id, 2);
        s.finish(undo, Outcome::Failed, 3).unwrap();
        assert_eq!(s.wave_state(1), Some(WaveState::RollbackFailed));
        assert_eq!(s.batch_state(1, 2), Some(BatchState::RollbackFailed));
    }

    #[test]
    fn extreme_attempts_durations_and_deadlines_never_wrap() {
        let policy = Policy {
            max_backoff_ms: u64::MAX,
            max_attempts: u32::MAX,
            ..POLICY
        };
        assert_eq!(policy.delay_ms(64, None), u64::MAX);
        assert_eq!(policy.delay_ms(u32::MAX, None), u64::MAX);
        let mut s = BatchScheduler::new(policy).unwrap();
        s.enqueue_wave(1, &[batch(1, 1, 1)]).unwrap();
        let work = next(&mut s, u64::MAX - 2);
        s.finish(work, BUSY, u64::MAX - 2).unwrap();
        assert!(s.dispatch(u64::MAX - 1, 1).is_empty());
        assert_eq!(next(&mut s, u64::MAX).attempt, 2);
    }
}
