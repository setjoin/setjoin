//! Stage B guard for a durable, tenant-owned worker operation.
//!
//! Pin the original envelope once at enqueue. Keep terminal rows and the immutable payload
//! across queue cleanup. A lost worker may already have dispatched, so external sinks must
//! also deduplicate by the scoped operation key. Reconcile uncertain commits before retrying.
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use setjoin_workqueue::BackoffPolicy;
use sha2::{Digest, Sha256};
use std::{fmt, future::Future, time::Duration};

pub const LEASE_SECS: i64 = 60;
pub const MAX_ATTEMPTS: u8 = 32;
// Pin the schedule for persisted rows even if the queue's defaults change.
const BACKOFF: BackoffPolicy =
    BackoffPolicy::new(Duration::from_secs(30), Duration::from_secs(3600));

#[derive(Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub tenant_id: i64,
    pub owner_id: i64,
    pub job_id: i64,
    /// Immutable enqueue generation. Each acquisition has a separate attempt number.
    pub generation: i64,
    pub operation_key: [u8; 16],
}

/// Live assignment from the verified worker pool, independent of the queue envelope.
#[derive(Clone, Copy)]
pub struct Assignment {
    pub scope: Scope,
    pub worker_id: i64,
}

#[derive(Clone, Copy)]
pub struct Payload<'a> {
    pub scope: Scope,
    pub bytes: &'a [u8],
}

#[derive(Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetryBudget {
    /// Includes the first lease and every timed-out lease.
    pub max_attempts: u8,
    /// Cumulative scheduled delay, excluding execution time and scheduler lag.
    pub max_backoff_secs: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Quarantine {
    PermanentFailure,
    BudgetExhausted,
}

#[derive(Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum State {
    Pending,
    Leased { worker_id: i64, expires_at: i64 },
    RetryAt(i64),
    Completed,
    Quarantined(Quarantine),
}

impl fmt::Debug for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pending => f.write_str("Pending"),
            Self::Leased { .. } => f.write_str("Leased([redacted])"),
            Self::RetryAt(_) => f.write_str("RetryAt([redacted])"),
            Self::Completed => f.write_str("Completed"),
            Self::Quarantined(reason) => f.debug_tuple("Quarantined").field(reason).finish(),
        }
    }
}

/// One durable row. All times are Unix seconds from the store's clock.
#[derive(Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub scope: Scope,
    pub envelope_sha256: [u8; 32],
    pub budget: RetryBudget,
    pub attempt: u8,
    pub changed_at: i64,
    pub state: State,
}

impl fmt::Debug for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Record([redacted])")
    }
}

/// Issued only after the store confirms acquisition. Never reconstruct from a request.
#[must_use]
#[derive(Eq, PartialEq)]
pub struct Lease(Record);

impl fmt::Debug for Lease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Lease([redacted])")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidRecord,
    InvalidClock,
    Busy,
    NotDue,
    LeaseLost,
    AlreadyCompleted,
    Quarantined,
    Unconfirmed,
}

/// Only definite outcomes may be settled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Success,
    TransientFailure,
    PermanentFailure,
}

/// The host supplies durable transactions. Missing evidence, a failed comparison or an
/// uncertain commit must return an error. Never synthesize a pending row on a miss.
pub trait LeaseStore {
    /// Verify current authorization and read by tenant, owner and operation key, independently
    /// of the candidate job, generation and digest. Return the current store time with the row.
    fn load(
        &mut self,
        assignment: Assignment,
    ) -> impl Future<Output = Result<(Record, i64), Denial>> + Send;

    /// Atomically recheck authorization, the full expected row and the time fence at write.
    /// A settlement requires the original lease still live. A new lease must still be live
    /// at commit. Commit effects/receipt or retained dead letter with the state change.
    fn compare_exchange(
        &mut self,
        assignment: Assignment,
        expected: &Record,
        next: &Record,
    ) -> impl Future<Output = Result<(), Denial>> + Send;
}

impl Scope {
    fn pin(self, payload: Payload<'_>) -> Result<[u8; 32], Denial> {
        if self.tenant_id <= 0
            || self.owner_id <= 0
            || self.job_id <= 0
            || self.generation <= 0
            || self.operation_key == [0; 16]
            || payload.scope != self
            || payload.bytes.is_empty()
        {
            return Err(Denial::Forbidden);
        }
        // Fixed-width fields bind the pin to its original scope even if a row is relabeled.
        let mut digest = Sha256::new();
        digest.update(b"setjoin/worker-envelope/v1");
        for id in [self.tenant_id, self.owner_id, self.job_id, self.generation] {
            digest.update(id.to_be_bytes());
        }
        digest.update(self.operation_key);
        digest.update(payload.bytes);
        Ok(digest.finalize().into())
    }
}

impl RetryBudget {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_ATTEMPTS).contains(&self.max_attempts) || self.max_backoff_secs == 0 {
            return Err(Denial::InvalidRecord);
        }
        Ok(())
    }

    // Recompute from the bounded attempt count so a restart cannot reset spent delay.
    fn allows_retry(self, attempt: u8) -> bool {
        attempt > 0
            && attempt < self.max_attempts
            && (1..=attempt).map(backoff_secs).sum::<u64>() <= u64::from(self.max_backoff_secs)
    }

    fn retry_at(self, attempt: u8, failed_at: i64) -> Result<Option<i64>, Denial> {
        if !self.allows_retry(attempt) {
            return Ok(None);
        }
        let seconds = i64::try_from(backoff_secs(attempt)).map_err(|_| Denial::InvalidClock)?;
        failed_at
            .checked_add(seconds)
            .map(Some)
            .ok_or(Denial::InvalidClock)
    }
}

fn backoff_secs(attempt: u8) -> u64 {
    BACKOFF.uncapped_base_delay(i32::from(attempt)).as_secs()
}

impl Record {
    /// Insert once with the trusted enqueue scope. On conflict retain the original row.
    pub fn enqueue(
        scope: Scope,
        payload: Payload<'_>,
        budget: RetryBudget,
        now: i64,
    ) -> Result<Self, Denial> {
        let envelope_sha256 = scope.pin(payload)?;
        budget.validate()?;
        if now <= 0 {
            return Err(Denial::InvalidClock);
        }
        Ok(Self {
            scope,
            envelope_sha256,
            budget,
            attempt: 0,
            changed_at: now,
            state: State::Pending,
        })
    }

    fn validate(&self, now: i64) -> Result<(), Denial> {
        self.budget.validate()?;
        if self.changed_at <= 0 || now < self.changed_at {
            return Err(Denial::InvalidClock);
        }
        if self.attempt > self.budget.max_attempts
            || (self.attempt == 0) != (self.state == State::Pending)
        {
            return Err(Denial::InvalidRecord);
        }
        if self.attempt > 1 && !self.budget.allows_retry(self.attempt - 1) {
            return Err(Denial::InvalidRecord);
        }
        match self.state {
            State::Leased {
                worker_id,
                expires_at,
            } if worker_id <= 0 || self.changed_at.checked_add(LEASE_SECS) != Some(expires_at) => {
                Err(Denial::InvalidRecord)
            }
            State::RetryAt(due)
                if self.budget.retry_at(self.attempt, self.changed_at)? != Some(due) =>
            {
                Err(Denial::InvalidRecord)
            }
            _ => Ok(()),
        }
    }
}

impl Assignment {
    async fn read(
        self,
        store: &mut impl LeaseStore,
        payload: Payload<'_>,
    ) -> Result<(Record, i64), Denial> {
        if self.worker_id <= 0 {
            return Err(Denial::Forbidden);
        }
        let pin = self.scope.pin(payload)?;
        let (row, now) = store.load(self).await?;
        if row.scope != self.scope || row.envelope_sha256 != pin {
            return Err(Denial::Forbidden);
        }
        row.validate(now)?;
        Ok((row, now))
    }

    /// An expired lease consumes its attempt. Start backoff at expiry even after a restart.
    pub async fn claim(
        self,
        store: &mut impl LeaseStore,
        payload: Payload<'_>,
    ) -> Result<Lease, Denial> {
        let (row, now) = self.read(store, payload).await?;
        match row.state {
            State::Completed => return Err(Denial::AlreadyCompleted),
            State::Quarantined(_) => return Err(Denial::Quarantined),
            State::RetryAt(due) if now < due => return Err(Denial::NotDue),
            State::Leased { expires_at, .. } => {
                if now < expires_at {
                    return Err(Denial::Busy);
                }
                let Some(due) = row.budget.retry_at(row.attempt, expires_at)? else {
                    let dead = Record {
                        state: State::Quarantined(Quarantine::BudgetExhausted),
                        changed_at: now,
                        ..row
                    };
                    store.compare_exchange(self, &row, &dead).await?;
                    return Err(Denial::Quarantined);
                };
                if now < due {
                    return Err(Denial::NotDue);
                }
            }
            State::Pending | State::RetryAt(_) => {}
        }
        let next = Record {
            attempt: row.attempt + 1,
            changed_at: now,
            state: State::Leased {
                worker_id: self.worker_id,
                expires_at: now.checked_add(LEASE_SECS).ok_or(Denial::InvalidClock)?,
            },
            ..row
        };
        store.compare_exchange(self, &row, &next).await?;
        Ok(Lease(next))
    }

    /// Repeat immediately before dispatch. A successful check is valid only at the returned
    /// store time. Settlement independently repeats the check under the commit fence.
    pub async fn fence(
        self,
        store: &mut impl LeaseStore,
        payload: Payload<'_>,
        lease: &Lease,
    ) -> Result<i64, Denial> {
        let (row, now) = self.read(store, payload).await?;
        let State::Leased {
            worker_id,
            expires_at,
        } = row.state
        else {
            return Err(Denial::LeaseLost);
        };
        if row != lease.0 || self.worker_id != worker_id || now >= expires_at {
            return Err(Denial::LeaseLost);
        }
        Ok(now)
    }

    pub async fn settle(
        self,
        store: &mut impl LeaseStore,
        payload: Payload<'_>,
        lease: &Lease,
        outcome: Outcome,
    ) -> Result<State, Denial> {
        let now = self.fence(store, payload, lease).await?;
        let row = &lease.0;
        let state = match outcome {
            Outcome::Success => State::Completed,
            Outcome::PermanentFailure => State::Quarantined(Quarantine::PermanentFailure),
            Outcome::TransientFailure => match row.budget.retry_at(row.attempt, now)? {
                Some(due) => State::RetryAt(due),
                None => State::Quarantined(Quarantine::BudgetExhausted),
            },
        };
        let next = Record {
            state,
            changed_at: now,
            ..*row
        };
        store.compare_exchange(self, row, &next).await?;
        Ok(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope = Scope {
        tenant_id: 11,
        owner_id: 22,
        job_id: 9_007_199_254_740_993,
        generation: 44,
        operation_key: [55; 16],
    };
    const WORKER: Assignment = Assignment {
        scope: SCOPE,
        worker_id: 66,
    };
    const PAYLOAD: Payload<'static> = Payload {
        scope: SCOPE,
        bytes: b"original",
    };
    const BUDGET: RetryBudget = RetryBudget {
        max_attempts: 3,
        max_backoff_secs: 90,
    };

    #[derive(Default)]
    enum Fault {
        #[default]
        None,
        Read,
        Conflict,
        LostAck,
    }

    struct Store {
        row: Record,
        now: i64,
        fault: Fault,
        writes: usize,
    }

    impl Store {
        fn new(budget: RetryBudget) -> Self {
            Self {
                row: Record::enqueue(SCOPE, PAYLOAD, budget, 100).unwrap(),
                now: 100,
                fault: Fault::None,
                writes: 0,
            }
        }

        fn reload(&mut self) {
            let persisted = serde_json::to_vec(&self.row).unwrap();
            self.row = serde_json::from_slice(&persisted).unwrap();
            self.fault = Fault::None;
        }
    }

    impl LeaseStore for Store {
        async fn load(&mut self, _: Assignment) -> Result<(Record, i64), Denial> {
            if matches!(self.fault, Fault::Read) {
                return Err(Denial::Unconfirmed);
            }
            // Deliberately allow loading a foreign row to exercise the independent fence.
            Ok((self.row, self.now))
        }

        async fn compare_exchange(
            &mut self,
            assignment: Assignment,
            expected: &Record,
            next: &Record,
        ) -> Result<(), Denial> {
            assert!(assignment.scope == expected.scope);
            assert!(next.scope == expected.scope);
            assert_eq!(next.envelope_sha256, expected.envelope_sha256);
            assert!(next.budget == expected.budget);
            if *expected != self.row || matches!(self.fault, Fault::Conflict) {
                return Err(Denial::LeaseLost);
            }
            self.row = *next;
            self.writes += 1;
            if matches!(self.fault, Fault::LostAck) {
                return Err(Denial::Unconfirmed);
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn invalid_identifiers_never_authorize_even_when_both_sides_agree() {
        let mut store = Store::new(BUDGET);
        for id in [0, -1, i64::MIN] {
            for scope in [
                Scope {
                    tenant_id: id,
                    ..SCOPE
                },
                Scope {
                    owner_id: id,
                    ..SCOPE
                },
                Scope {
                    job_id: id,
                    ..SCOPE
                },
                Scope {
                    generation: id,
                    ..SCOPE
                },
                Scope {
                    operation_key: [0; 16],
                    ..SCOPE
                },
            ] {
                let payload = Payload { scope, ..PAYLOAD };
                assert_eq!(
                    Record::enqueue(scope, payload, BUDGET, 100),
                    Err(Denial::Forbidden)
                );
                store.row.scope = scope;
                let worker = Assignment { scope, ..WORKER };
                assert_eq!(
                    worker.claim(&mut store, payload).await,
                    Err(Denial::Forbidden)
                );
            }
            store.row.scope = SCOPE;
            let worker = Assignment {
                worker_id: id,
                ..WORKER
            };
            assert_eq!(
                worker.claim(&mut store, PAYLOAD).await,
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(store.writes, 0);
    }

    #[tokio::test]
    async fn payload_assignment_and_persisted_scope_must_all_agree() {
        let mut store = Store::new(BUDGET);
        let lease = WORKER.claim(&mut store, PAYLOAD).await.unwrap();
        for scope in [
            Scope {
                tenant_id: 12,
                ..SCOPE
            },
            Scope {
                owner_id: 23,
                ..SCOPE
            },
            Scope {
                job_id: SCOPE.job_id - 1,
                ..SCOPE
            },
            Scope {
                generation: 45,
                ..SCOPE
            },
            Scope {
                operation_key: [56; 16],
                ..SCOPE
            },
        ] {
            let payload = Payload { scope, ..PAYLOAD };
            let foreign = Assignment { scope, ..WORKER };
            assert_eq!(
                WORKER.claim(&mut store, payload).await,
                Err(Denial::Forbidden)
            );
            assert_eq!(
                foreign.fence(&mut store, payload, &lease).await,
                Err(Denial::Forbidden)
            );
            assert_eq!(
                WORKER
                    .settle(&mut store, payload, &lease, Outcome::Success)
                    .await,
                Err(Denial::Forbidden)
            );
            store.row.scope = scope;
            assert_eq!(
                foreign.claim(&mut store, payload).await,
                Err(Denial::Forbidden)
            );
            store.row.scope = SCOPE;
        }
        for bytes in [b"modified".as_slice(), b""] {
            let payload = Payload { bytes, ..PAYLOAD };
            assert_eq!(
                WORKER.fence(&mut store, payload, &lease).await,
                Err(Denial::Forbidden)
            );
        }
        let peer = Assignment {
            worker_id: 67,
            ..WORKER
        };
        assert_eq!(
            peer.fence(&mut store, PAYLOAD, &lease).await,
            Err(Denial::LeaseLost)
        );
        assert_eq!(store.writes, 1);
        assert_eq!(store.row, lease.0);
    }

    #[tokio::test]
    async fn identical_jobs_in_two_tenants_cannot_exchange_lease_tokens() {
        let mut store = Store::new(BUDGET);
        let original = WORKER.claim(&mut store, PAYLOAD).await.unwrap();
        let scope = Scope {
            tenant_id: 12,
            ..SCOPE
        };
        let other = Assignment { scope, ..WORKER };
        let payload = Payload { scope, ..PAYLOAD };
        store.row = Record::enqueue(scope, payload, BUDGET, store.now).unwrap();
        let current = other.claim(&mut store, payload).await.unwrap();
        assert_eq!(
            other
                .settle(&mut store, payload, &original, Outcome::Success)
                .await,
            Err(Denial::LeaseLost)
        );
        assert_eq!(other.fence(&mut store, payload, &current).await, Ok(100));
        assert_eq!(store.writes, 2);
    }

    #[tokio::test]
    async fn expiry_is_exclusive_and_reclaim_fences_the_same_worker() {
        let mut store = Store::new(BUDGET);
        let first = WORKER.claim(&mut store, PAYLOAD).await.unwrap();
        store.now = 159;
        assert_eq!(WORKER.claim(&mut store, PAYLOAD).await, Err(Denial::Busy));
        assert_eq!(WORKER.fence(&mut store, PAYLOAD, &first).await, Ok(159));
        store.now = 160;
        assert_eq!(
            WORKER
                .settle(&mut store, PAYLOAD, &first, Outcome::Success)
                .await,
            Err(Denial::LeaseLost)
        );
        store.now = 189;
        assert_eq!(WORKER.claim(&mut store, PAYLOAD).await, Err(Denial::NotDue));
        store.reload();
        store.now = 190;
        let second = WORKER.claim(&mut store, PAYLOAD).await.unwrap();
        assert_eq!(store.row.attempt, 2);
        assert_eq!(
            WORKER.fence(&mut store, PAYLOAD, &first).await,
            Err(Denial::LeaseLost)
        );
        assert_eq!(WORKER.fence(&mut store, PAYLOAD, &second).await, Ok(190));
        assert_eq!(store.writes, 2);
    }

    #[tokio::test]
    async fn retry_boundaries_and_exhaustion_survive_reload() {
        let mut store = Store::new(BUDGET);
        for due in [130, 190] {
            let lease = WORKER.claim(&mut store, PAYLOAD).await.unwrap();
            assert_eq!(
                WORKER
                    .settle(&mut store, PAYLOAD, &lease, Outcome::TransientFailure)
                    .await,
                Ok(State::RetryAt(due))
            );
            store.reload();
            store.now = due - 1;
            assert_eq!(WORKER.claim(&mut store, PAYLOAD).await, Err(Denial::NotDue));
            store.now = due;
        }
        let last = WORKER.claim(&mut store, PAYLOAD).await.unwrap();
        assert_eq!(
            WORKER
                .settle(&mut store, PAYLOAD, &last, Outcome::TransientFailure)
                .await,
            Ok(State::Quarantined(Quarantine::BudgetExhausted))
        );
        store.reload();
        store.now = i64::MAX;
        assert_eq!(
            WORKER.claim(&mut store, PAYLOAD).await,
            Err(Denial::Quarantined)
        );
        assert_eq!(store.writes, 6);
    }

    #[tokio::test]
    async fn delay_budget_and_abandoned_last_attempt_both_quarantine() {
        let mut store = Store::new(RetryBudget {
            max_backoff_secs: 89,
            ..BUDGET
        });
        let first = WORKER.claim(&mut store, PAYLOAD).await.unwrap();
        WORKER
            .settle(&mut store, PAYLOAD, &first, Outcome::TransientFailure)
            .await
            .unwrap();
        store.now = 130;
        let second = WORKER.claim(&mut store, PAYLOAD).await.unwrap();
        assert_eq!(
            WORKER
                .settle(&mut store, PAYLOAD, &second, Outcome::TransientFailure)
                .await,
            Ok(State::Quarantined(Quarantine::BudgetExhausted))
        );

        let mut store = Store::new(RetryBudget {
            max_attempts: 1,
            ..BUDGET
        });
        let _lost = WORKER.claim(&mut store, PAYLOAD).await.unwrap();
        store.now = 160;
        store.fault = Fault::Conflict;
        assert_eq!(
            WORKER.claim(&mut store, PAYLOAD).await,
            Err(Denial::LeaseLost)
        );
        store.reload();
        assert_eq!(
            WORKER.claim(&mut store, PAYLOAD).await,
            Err(Denial::Quarantined)
        );
        assert_eq!(
            store.row.state,
            State::Quarantined(Quarantine::BudgetExhausted)
        );
        assert_eq!(store.writes, 2);
    }

    #[tokio::test]
    async fn completion_and_permanent_failure_are_terminal_only_for_the_original_payload() {
        for (outcome, state, denial) in [
            (Outcome::Success, State::Completed, Denial::AlreadyCompleted),
            (
                Outcome::PermanentFailure,
                State::Quarantined(Quarantine::PermanentFailure),
                Denial::Quarantined,
            ),
        ] {
            let mut store = Store::new(BUDGET);
            let lease = WORKER.claim(&mut store, PAYLOAD).await.unwrap();
            assert_eq!(
                WORKER.settle(&mut store, PAYLOAD, &lease, outcome).await,
                Ok(state)
            );
            store.reload();
            assert_eq!(WORKER.claim(&mut store, PAYLOAD).await, Err(denial));
            let different = Payload {
                bytes: b"different",
                ..PAYLOAD
            };
            assert_eq!(
                WORKER.claim(&mut store, different).await,
                Err(Denial::Forbidden)
            );
            assert_eq!(
                WORKER.settle(&mut store, PAYLOAD, &lease, outcome).await,
                Err(Denial::LeaseLost)
            );
            assert_eq!(store.writes, 2);
        }
    }

    #[tokio::test]
    async fn lost_races_and_uncertain_commits_never_authorize() {
        let mut store = Store::new(BUDGET);
        store.fault = Fault::Read;
        assert_eq!(
            WORKER.claim(&mut store, PAYLOAD).await,
            Err(Denial::Unconfirmed)
        );
        store.fault = Fault::Conflict;
        assert_eq!(
            WORKER.claim(&mut store, PAYLOAD).await,
            Err(Denial::LeaseLost)
        );
        assert_eq!(store.writes, 0);
        store.fault = Fault::LostAck;
        assert_eq!(
            WORKER.claim(&mut store, PAYLOAD).await,
            Err(Denial::Unconfirmed)
        );
        store.reload();
        assert_eq!(WORKER.claim(&mut store, PAYLOAD).await, Err(Denial::Busy));
        store.now = 190;
        let lease = WORKER.claim(&mut store, PAYLOAD).await.unwrap();
        store.fault = Fault::Conflict;
        assert_eq!(
            WORKER
                .settle(&mut store, PAYLOAD, &lease, Outcome::Success)
                .await,
            Err(Denial::LeaseLost)
        );
        assert_eq!(store.row, lease.0);
        store.fault = Fault::LostAck;
        assert_eq!(
            WORKER
                .settle(&mut store, PAYLOAD, &lease, Outcome::Success)
                .await,
            Err(Denial::Unconfirmed)
        );
        store.reload();
        assert_eq!(
            WORKER.claim(&mut store, PAYLOAD).await,
            Err(Denial::AlreadyCompleted)
        );
        assert_eq!(store.writes, 3);
    }

    #[test]
    fn schedule_caps_without_overflow_and_rejects_invalid_budgets() {
        let budget = RetryBudget {
            max_attempts: MAX_ATTEMPTS,
            max_backoff_secs: u32::MAX,
        };
        assert_eq!(budget.retry_at(7, 100), Ok(Some(2020)));
        assert_eq!(budget.retry_at(8, 100), Ok(Some(3700)));
        assert_eq!(budget.retry_at(31, 100), Ok(Some(3700)));
        assert_eq!(budget.retry_at(32, 100), Ok(None));
        assert_eq!(budget.retry_at(1, i64::MAX), Err(Denial::InvalidClock));
        for invalid in [
            RetryBudget {
                max_attempts: 0,
                ..budget
            },
            RetryBudget {
                max_attempts: MAX_ATTEMPTS + 1,
                ..budget
            },
            RetryBudget {
                max_backoff_secs: 0,
                ..budget
            },
        ] {
            assert_eq!(
                Record::enqueue(SCOPE, PAYLOAD, invalid, 100),
                Err(Denial::InvalidRecord)
            );
        }
    }

    #[tokio::test]
    async fn reject_corrupt_history_clock_rollback_and_time_overflow() {
        let mut store = Store::new(BUDGET);
        for now in [0, 99, i64::MAX - LEASE_SECS + 1] {
            store.now = now;
            assert_eq!(
                WORKER.claim(&mut store, PAYLOAD).await,
                Err(Denial::InvalidClock)
            );
        }
        store.now = 200;
        for (attempt, state) in [
            (1, State::Pending),
            (0, State::Completed),
            (
                1,
                State::Leased {
                    worker_id: 0,
                    expires_at: 160,
                },
            ),
            (
                1,
                State::Leased {
                    worker_id: 66,
                    expires_at: 161,
                },
            ),
            (1, State::RetryAt(129)),
            (3, State::RetryAt(220)),
            (u8::MAX, State::RetryAt(200)),
        ] {
            store.row.attempt = attempt;
            store.row.state = state;
            assert_eq!(
                WORKER.claim(&mut store, PAYLOAD).await,
                Err(Denial::InvalidRecord)
            );
        }
        assert_eq!(store.writes, 0);
    }

    #[tokio::test]
    async fn diagnostics_omit_scope_payload_and_lease_details() {
        let mut store = Store::new(BUDGET);
        let lease = WORKER.claim(&mut store, PAYLOAD).await.unwrap();
        assert_eq!(format!("{lease:?}"), "Lease([redacted])");
        assert_eq!(format!("{:?}", store.row), "Record([redacted])");
        assert_eq!(format!("{:?}", store.row.state), "Leased([redacted])");
    }
}
