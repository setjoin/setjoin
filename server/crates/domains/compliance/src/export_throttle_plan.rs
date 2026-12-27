//! In-memory scheduling for authorized, case-bound exports. Share one plan
//! across workers and supply monotonic milliseconds from one clock. The caller
//! verifies tenant, case, hold status and export size, and owns audit and I/O.
//! Only queue snapshots and fieldless errors are intended for telemetry.
//!
//! Enqueue once, then write the first grant from dispatch and obtain each
//! subsequent grant with reserve. Finish only after the last write succeeds.
//! Cancel on disconnect or failure. Dropping a ticket does not release a slot.
#![forbid(unsafe_code)]

use crate::ediscovery_export_manifest::MAX_EXPORT_BYTES;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

/// Bounds queued and running work together, including all case counts.
pub const MAX_JOBS: usize = 4096;
/// Also bounds idle tenants whose buckets have not yet refilled.
pub const MAX_TENANTS: usize = 1024;
const UNITS_PER_BYTE: u64 = 1000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub per_tenant: usize,
    /// Cases are local to a tenant.
    pub per_case: usize,
    /// Shared by all cases and priorities of each tenant.
    pub bytes_per_second: u64,
    pub burst_bytes: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Priority {
    Standard,
    LegalHold,
}

#[derive(Clone, Copy)]
pub struct ExportJob {
    pub tenant_id: i64,
    pub case_id: i64,
    /// Unique among this tenant's live jobs, across cases.
    pub export_id: i64,
    pub priority: Priority,
    /// Actual bytes to send, excluding duplicate sources in the manifest.
    pub exported_bytes: u64,
}

/// Allocation identity binds callbacks to one admission, even across plans
/// or after reuse of the same export ID.
#[derive(Clone)]
pub struct Ticket(Arc<ExportJob>);

impl Ticket {
    pub fn job(&self) -> &ExportJob {
        &self.0
    }
}

/// Send exactly this many bytes immediately. A failed send must be cancelled.
#[must_use]
pub struct Grant {
    pub ticket: Ticket,
    pub bytes: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct QueueSnapshot {
    pub queued: usize,
    pub queued_legal_hold: usize,
    pub running: usize,
    pub running_legal_hold: usize,
    /// Includes queued work and excludes bytes already granted.
    pub remaining_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanError {
    InvalidPolicy,
    InvalidJob,
    DuplicateJob,
    Capacity,
    ClockRegression,
    InvalidChunk,
    StaleTicket,
    NotRunning,
    Incomplete,
    Exhausted,
    RateLimited,
    Overflow,
}

struct Job {
    ticket: Ticket,
    running: bool,
    remaining: u64,
}

#[derive(Clone, Copy)]
struct Bucket {
    // One byte per second earns one unit per millisecond. Keeping the
    // fraction avoids both rounding up and losing credit on frequent polls.
    units: u64,
    at_ms: u64,
}

impl Bucket {
    fn refill(self, now_ms: u64, rate: u64, capacity: u64) -> Result<Self, PlanError> {
        let elapsed = now_ms
            .checked_sub(self.at_ms)
            .ok_or(PlanError::ClockRegression)?;
        let earned = u128::from(elapsed)
            .checked_mul(u128::from(rate))
            .ok_or(PlanError::Overflow)?;
        let units = earned
            .checked_add(u128::from(self.units))
            .ok_or(PlanError::Overflow)?
            .min(u128::from(capacity));
        Ok(Self {
            units: u64::try_from(units).map_err(|_| PlanError::Overflow)?,
            at_ms: now_ms,
        })
    }
}

pub struct ExportThrottlePlan {
    policy: Policy,
    capacity: u64,
    clock_ms: u64,
    jobs: VecDeque<Job>,
    buckets: BTreeMap<i64, Bucket>,
}

impl ExportThrottlePlan {
    pub fn new(policy: Policy) -> Result<Self, PlanError> {
        if !(1..=MAX_JOBS).contains(&policy.per_tenant)
            || !(1..=policy.per_tenant).contains(&policy.per_case)
            || policy.bytes_per_second == 0
            || !(1..=MAX_EXPORT_BYTES).contains(&policy.burst_bytes)
        {
            return Err(PlanError::InvalidPolicy);
        }
        let capacity = policy
            .burst_bytes
            .checked_mul(UNITS_PER_BYTE)
            .ok_or(PlanError::Overflow)?;
        Ok(Self {
            policy,
            capacity,
            clock_ms: 0,
            jobs: VecDeque::new(),
            buckets: BTreeMap::new(),
        })
    }

    fn check_time(&self, now_ms: u64) -> Result<(), PlanError> {
        if now_ms < self.clock_ms {
            return Err(PlanError::ClockRegression);
        }
        Ok(())
    }

    // Valid polls advance the clock even when empty or rate limited.
    fn observe(&mut self, now_ms: u64) -> Result<(), PlanError> {
        self.check_time(now_ms)?;
        self.clock_ms = now_ms;
        Ok(())
    }

    pub fn enqueue(&mut self, job: ExportJob, now_ms: u64) -> Result<Ticket, PlanError> {
        if job.tenant_id <= 0
            || job.case_id <= 0
            || job.export_id <= 0
            || !(1..=MAX_EXPORT_BYTES).contains(&job.exported_bytes)
        {
            return Err(PlanError::InvalidJob);
        }
        if self.jobs.len() >= MAX_JOBS {
            return Err(PlanError::Capacity);
        }
        if self.jobs.iter().any(|entry| {
            let other = entry.ticket.job();
            other.tenant_id == job.tenant_id && other.export_id == job.export_id
        }) {
            return Err(PlanError::DuplicateJob);
        }
        self.check_time(now_ms)?;
        self.jobs.try_reserve(1).map_err(|_| PlanError::Capacity)?;
        if !self.buckets.contains_key(&job.tenant_id) {
            if self.buckets.len() >= MAX_TENANTS {
                self.reclaim_bucket(now_ms)?;
            }
            self.buckets.insert(
                job.tenant_id,
                Bucket {
                    units: self.capacity,
                    at_ms: now_ms,
                },
            );
        }
        self.clock_ms = now_ms;
        let ticket = Ticket(Arc::new(job));
        self.jobs.push_back(Job {
            ticket: ticket.clone(),
            running: false,
            remaining: job.exported_bytes,
        });
        Ok(ticket)
    }

    // Never restore a burst by evicting a partially depleted idle tenant.
    fn reclaim_bucket(&mut self, now_ms: u64) -> Result<(), PlanError> {
        let live: BTreeSet<_> = self.jobs.iter().map(|j| j.ticket.job().tenant_id).collect();
        for (&id, bucket) in &self.buckets {
            if live.contains(&id) {
                continue;
            }
            let refilled = bucket.refill(now_ms, self.policy.bytes_per_second, self.capacity)?;
            if refilled.units == self.capacity {
                self.buckets.remove(&id);
                return Ok(());
            }
        }
        Err(PlanError::Capacity)
    }

    /// Start one eligible job and debit its first chunk atomically. Legal
    /// holds precede standard exports without preemption. Within each class,
    /// bypass blocked jobs in FIFO order without moving them in the queue.
    pub fn dispatch(&mut self, now_ms: u64, max_bytes: u64) -> Result<Option<Grant>, PlanError> {
        check_chunk(max_bytes)?;
        self.observe(now_ms)?;
        // Derive both counts from the same live set so cancellation and
        // completion cannot leave stale counters behind.
        let mut tenants = BTreeMap::new();
        let mut cases = BTreeMap::new();
        for entry in self.jobs.iter().filter(|j| j.running) {
            let job = entry.ticket.job();
            increment(tenants.entry(job.tenant_id).or_default())?;
            increment(cases.entry((job.tenant_id, job.case_id)).or_default())?;
        }
        for priority in [Priority::LegalHold, Priority::Standard] {
            for entry in self.jobs.iter_mut().filter(|j| !j.running) {
                let job = entry.ticket.job();
                if job.priority != priority {
                    continue;
                }
                let tenant = tenants.get(&job.tenant_id).copied().unwrap_or_default();
                let case = cases
                    .get(&(job.tenant_id, job.case_id))
                    .copied()
                    .unwrap_or_default();
                if tenant >= self.policy.per_tenant || case >= self.policy.per_case {
                    continue;
                }
                let bucket = self
                    .buckets
                    .get_mut(&job.tenant_id)
                    .ok_or(PlanError::Capacity)?;
                match grant(
                    entry,
                    bucket,
                    now_ms,
                    max_bytes,
                    self.policy.bytes_per_second,
                    self.capacity,
                ) {
                    Err(PlanError::RateLimited) => continue,
                    result => return result.map(Some),
                }
            }
        }
        Ok(None)
    }

    /// Reserve up to max_bytes immediately before each subsequent write.
    /// A rate-limited export keeps its slot. Never reuse or bank grants.
    pub fn reserve(
        &mut self,
        ticket: &Ticket,
        now_ms: u64,
        max_bytes: u64,
    ) -> Result<Grant, PlanError> {
        check_chunk(max_bytes)?;
        let (index, entry) = self.lookup(ticket)?;
        if !entry.running {
            return Err(PlanError::NotRunning);
        }
        if entry.remaining == 0 {
            return Err(PlanError::Exhausted);
        }
        self.observe(now_ms)?;
        let entry = self.jobs.get_mut(index).ok_or(PlanError::StaleTicket)?;
        let bucket = self
            .buckets
            .get_mut(&ticket.job().tenant_id)
            .ok_or(PlanError::Capacity)?;
        grant(
            entry,
            bucket,
            now_ms,
            max_bytes,
            self.policy.bytes_per_second,
            self.capacity,
        )
    }

    /// Acknowledge successful delivery of the last granted chunk.
    pub fn finish(&mut self, ticket: &Ticket) -> Result<(), PlanError> {
        self.remove(ticket, true)
    }

    /// Drop queued or stopped work. Never refund potentially sent bytes.
    pub fn cancel(&mut self, ticket: &Ticket) -> Result<(), PlanError> {
        self.remove(ticket, false)
    }

    fn lookup(&self, ticket: &Ticket) -> Result<(usize, &Job), PlanError> {
        self.jobs
            .iter()
            .enumerate()
            .find(|(_, j)| Arc::ptr_eq(&j.ticket.0, &ticket.0))
            .ok_or(PlanError::StaleTicket)
    }

    fn remove(&mut self, ticket: &Ticket, completed: bool) -> Result<(), PlanError> {
        let (index, entry) = self.lookup(ticket)?;
        if completed && !entry.running {
            return Err(PlanError::NotRunning);
        }
        if completed && entry.remaining != 0 {
            return Err(PlanError::Incomplete);
        }
        self.jobs.remove(index).ok_or(PlanError::StaleTicket)?;
        Ok(())
    }

    pub fn snapshot(&self) -> Result<QueueSnapshot, PlanError> {
        let mut s = QueueSnapshot::default();
        for entry in &self.jobs {
            let (total, held) = if entry.running {
                (&mut s.running, &mut s.running_legal_hold)
            } else {
                (&mut s.queued, &mut s.queued_legal_hold)
            };
            increment(total)?;
            if entry.ticket.job().priority == Priority::LegalHold {
                increment(held)?;
            }
            s.remaining_bytes = s
                .remaining_bytes
                .checked_add(entry.remaining)
                .ok_or(PlanError::Overflow)?;
        }
        Ok(s)
    }
}

fn increment(count: &mut usize) -> Result<(), PlanError> {
    *count = count.checked_add(1).ok_or(PlanError::Overflow)?;
    Ok(())
}

fn check_chunk(max_bytes: u64) -> Result<(), PlanError> {
    if !(1..=MAX_EXPORT_BYTES).contains(&max_bytes) {
        return Err(PlanError::InvalidChunk);
    }
    Ok(())
}

fn grant(
    entry: &mut Job,
    bucket: &mut Bucket,
    now_ms: u64,
    max_bytes: u64,
    rate: u64,
    capacity: u64,
) -> Result<Grant, PlanError> {
    if entry.remaining == 0 {
        return Err(PlanError::Exhausted);
    }
    let mut next = bucket.refill(now_ms, rate, capacity)?;
    let bytes = max_bytes
        .min(entry.remaining)
        .min(next.units / UNITS_PER_BYTE);
    if bytes == 0 {
        return Err(PlanError::RateLimited);
    }
    let debit = bytes
        .checked_mul(UNITS_PER_BYTE)
        .ok_or(PlanError::Overflow)?;
    next.units = next.units.checked_sub(debit).ok_or(PlanError::Overflow)?;
    entry.remaining = entry
        .remaining
        .checked_sub(bytes)
        .ok_or(PlanError::Overflow)?;
    *bucket = next;
    entry.running = true;
    Ok(Grant {
        ticket: entry.ticket.clone(),
        bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use PlanError::*;
    use Priority::*;

    const POLICY: Policy = Policy {
        per_tenant: 2,
        per_case: 1,
        bytes_per_second: 3,
        burst_bytes: 10,
    };

    fn job(tenant_id: i64, case_id: i64, export_id: i64, priority: Priority) -> ExportJob {
        ExportJob {
            tenant_id,
            case_id,
            export_id,
            priority,
            exported_bytes: 1,
        }
    }

    fn start(plan: &mut ExportThrottlePlan, now_ms: u64, expected: &Ticket) -> u64 {
        let grant = plan.dispatch(now_ms, MAX_EXPORT_BYTES).unwrap().unwrap();
        assert!(Arc::ptr_eq(&grant.ticket.0, &expected.0));
        grant.bytes
    }

    #[test]
    fn invalid_policy_jobs_and_chunks_fail_closed() {
        for policy in [
            Policy {
                per_tenant: 0,
                ..POLICY
            },
            Policy {
                per_tenant: MAX_JOBS + 1,
                ..POLICY
            },
            Policy {
                per_case: 0,
                ..POLICY
            },
            Policy {
                per_case: 3,
                ..POLICY
            },
            Policy {
                bytes_per_second: 0,
                ..POLICY
            },
            Policy {
                burst_bytes: 0,
                ..POLICY
            },
            Policy {
                burst_bytes: u64::MAX,
                ..POLICY
            },
        ] {
            assert_eq!(ExportThrottlePlan::new(policy).err(), Some(InvalidPolicy));
        }
        let mut plan = ExportThrottlePlan::new(POLICY).unwrap();
        let valid = job(1, 2, 3, Standard);
        for invalid in [
            job(0, 2, 3, LegalHold),
            job(1, -1, 3, Standard),
            job(1, 2, 0, Standard),
            ExportJob {
                exported_bytes: 0,
                ..valid
            },
            ExportJob {
                exported_bytes: MAX_EXPORT_BYTES + 1,
                ..valid
            },
        ] {
            assert_eq!(plan.enqueue(invalid, 0).err(), Some(InvalidJob));
        }
        assert_eq!(plan.snapshot().unwrap(), QueueSnapshot::default());
        let ticket = plan.enqueue(valid, 0).unwrap();
        assert_eq!(
            plan.enqueue(job(1, 4, 3, LegalHold), 0).err(),
            Some(DuplicateJob)
        );
        assert_eq!(plan.dispatch(0, 0).err(), Some(InvalidChunk));
        assert_eq!(plan.reserve(&ticket, 0, 1).err(), Some(NotRunning));
        assert_eq!(plan.finish(&ticket), Err(NotRunning));
        assert_eq!(start(&mut plan, 0, &ticket), 1);
        assert_eq!(plan.enqueue(valid, 0).err(), Some(DuplicateJob));
        assert_eq!(plan.reserve(&ticket, 0, u64::MAX).err(), Some(InvalidChunk));
        assert_eq!(plan.reserve(&ticket, 0, 1).err(), Some(Exhausted));
    }

    #[test]
    fn hold_priority_and_fifo_apply_only_to_eligible_jobs() {
        let mut plan = ExportThrottlePlan::new(POLICY).unwrap();
        let standard = plan.enqueue(job(1, 2, 90, Standard), 0).unwrap();
        let first = plan.enqueue(job(1, 1, 50, LegalHold), 0).unwrap();
        let blocked = plan.enqueue(job(1, 1, 40, LegalHold), 0).unwrap();
        let later = plan.enqueue(job(1, 3, 30, Standard), 0).unwrap();
        assert_eq!(start(&mut plan, 0, &first), 1);
        assert_eq!(start(&mut plan, 0, &standard), 1);
        // Same case and export IDs in a different tenant are independent.
        let foreign = plan.enqueue(job(2, 1, 50, Standard), 0).unwrap();
        assert_eq!(start(&mut plan, 0, &foreign), 1);
        assert!(plan.dispatch(0, 1).unwrap().is_none());
        // Releasing a different case cannot unblock a saturated case.
        plan.finish(&standard).unwrap();
        assert_eq!(start(&mut plan, 0, &later), 1);
        plan.finish(&first).unwrap();
        assert_eq!(start(&mut plan, 0, &blocked), 1);
    }

    #[test]
    fn case_slots_count_running_jobs_until_each_final_write_is_acknowledged() {
        let mut plan = ExportThrottlePlan::new(Policy {
            per_tenant: 3,
            per_case: 2,
            ..POLICY
        })
        .unwrap();
        let first = plan.enqueue(job(1, 1, 1, Standard), 0).unwrap();
        let second = plan.enqueue(job(1, 1, 2, Standard), 0).unwrap();
        let third = plan.enqueue(job(1, 1, 3, Standard), 0).unwrap();
        assert_eq!(start(&mut plan, 0, &first), 1);
        assert_eq!(start(&mut plan, 0, &second), 1);
        assert!(plan.dispatch(0, 1).unwrap().is_none());
        plan.finish(&second).unwrap();
        assert_eq!(start(&mut plan, 0, &third), 1);
    }

    #[test]
    fn holds_cannot_bypass_tenant_slots_or_preempt_running_work() {
        let mut plan = ExportThrottlePlan::new(Policy {
            per_tenant: 1,
            ..POLICY
        })
        .unwrap();
        let active = plan.enqueue(job(1, 1, 1, Standard), 0).unwrap();
        assert_eq!(start(&mut plan, 0, &active), 1);
        let held = plan.enqueue(job(1, 2, 2, LegalHold), 0).unwrap();
        assert!(plan.dispatch(0, 1).unwrap().is_none());
        plan.cancel(&active).unwrap();
        assert_eq!(start(&mut plan, 0, &held), 1);
    }

    #[test]
    fn shared_bucket_preserves_fraction_and_limits_each_write() {
        let mut plan = ExportThrottlePlan::new(POLICY).unwrap();
        let stream = plan
            .enqueue(
                ExportJob {
                    exported_bytes: 13,
                    ..job(1, 1, 1, Standard)
                },
                0,
            )
            .unwrap();
        assert_eq!(plan.dispatch(0, 4).unwrap().unwrap().bytes, 4);
        let held = plan
            .enqueue(
                ExportJob {
                    exported_bytes: 7,
                    ..job(1, 2, 2, LegalHold)
                },
                0,
            )
            .unwrap();
        assert_eq!(start(&mut plan, 0, &held), 6);
        assert_eq!(plan.finish(&held), Err(Incomplete));
        for time in [0, 100, 200, 333] {
            assert_eq!(plan.reserve(&stream, time, 1).err(), Some(RateLimited));
        }
        assert_eq!(plan.reserve(&held, 334, 5).unwrap().bytes, 1);
        plan.finish(&held).unwrap();
        // Two thousandths of a byte carried over from the previous grant.
        assert_eq!(plan.reserve(&stream, 666, 1).err(), Some(RateLimited));
        assert_eq!(plan.reserve(&stream, 667, 4).unwrap().bytes, 1);
        assert_eq!(plan.reserve(&stream, 1000, 4).unwrap().bytes, 1);
        assert_eq!(plan.reserve(&stream, 9000, 10).unwrap().bytes, 7);
        plan.finish(&stream).unwrap();
        assert_eq!(plan.snapshot().unwrap(), QueueSnapshot::default());
    }

    #[test]
    fn cancellation_and_idle_reentry_never_reset_credit() {
        let mut plan = ExportThrottlePlan::new(POLICY).unwrap();
        let first = plan
            .enqueue(
                ExportJob {
                    exported_bytes: 20,
                    ..job(1, 1, 1, Standard)
                },
                0,
            )
            .unwrap();
        assert_eq!(start(&mut plan, 0, &first), 10);
        plan.cancel(&first).unwrap();
        let held = plan.enqueue(job(1, 2, 2, LegalHold), 0).unwrap();
        let other = plan.enqueue(job(2, 2, 2, Standard), 0).unwrap();
        assert_eq!(start(&mut plan, 0, &other), 1);
        assert!(plan.dispatch(333, 1).unwrap().is_none());
        assert_eq!(start(&mut plan, 334, &held), 1);
    }

    #[test]
    fn invalid_requests_cannot_advance_the_shared_clock() {
        let mut plan = ExportThrottlePlan::new(POLICY).unwrap();
        let request = job(1, 1, 1, Standard);
        let stale = plan.enqueue(request, 1).unwrap();
        plan.cancel(&stale).unwrap();
        let ticket = plan.enqueue(request, 2).unwrap();
        let future = u64::MAX;
        assert_eq!(
            plan.enqueue(job(0, 1, 1, Standard), future).err(),
            Some(InvalidJob)
        );
        assert_eq!(plan.enqueue(request, future).err(), Some(DuplicateJob));
        assert_eq!(plan.dispatch(future, 0).err(), Some(InvalidChunk));
        assert_eq!(plan.reserve(&stale, future, 1).err(), Some(StaleTicket));
        assert_eq!(plan.reserve(&ticket, future, 1).err(), Some(NotRunning));
        assert_eq!(start(&mut plan, 3, &ticket), 1);
        assert_eq!(plan.reserve(&ticket, future, 0).err(), Some(InvalidChunk));
        assert_eq!(plan.reserve(&ticket, future, 1).err(), Some(Exhausted));
        assert!(plan.dispatch(4, 1).unwrap().is_none());
    }

    #[test]
    fn clock_regression_after_empty_or_throttled_polls_cannot_mint_tokens() {
        let mut plan = ExportThrottlePlan::new(POLICY).unwrap();
        assert!(plan.dispatch(100, 1).unwrap().is_none());
        let request = ExportJob {
            exported_bytes: 20,
            ..job(1, 1, 1, Standard)
        };
        assert_eq!(plan.enqueue(request, 99).err(), Some(ClockRegression));
        let ticket = plan.enqueue(request, 100).unwrap();
        assert_eq!(start(&mut plan, 100, &ticket), 10);
        assert_eq!(plan.reserve(&ticket, 433, 1).err(), Some(RateLimited));
        let before = plan.snapshot().unwrap();
        assert_eq!(plan.dispatch(432, 1).err(), Some(ClockRegression));
        assert_eq!(
            plan.enqueue(job(2, 1, 1, LegalHold), 432).err(),
            Some(ClockRegression)
        );
        assert_eq!(plan.reserve(&ticket, 0, 1).err(), Some(ClockRegression));
        assert_eq!(plan.snapshot().unwrap(), before);
        assert_eq!(plan.reserve(&ticket, 433, 1).err(), Some(RateLimited));
        assert_eq!(plan.reserve(&ticket, 434, 1).unwrap().bytes, 1);
    }

    #[test]
    fn maximum_elapsed_and_rate_clamp_to_burst_without_overflow_or_repeat_refill() {
        let mut plan = ExportThrottlePlan::new(Policy {
            bytes_per_second: u64::MAX,
            ..POLICY
        })
        .unwrap();
        let ticket = plan
            .enqueue(
                ExportJob {
                    exported_bytes: MAX_EXPORT_BYTES,
                    ..job(1, 1, 1, LegalHold)
                },
                0,
            )
            .unwrap();
        assert_eq!(start(&mut plan, 0, &ticket), 10);
        assert_eq!(
            plan.reserve(&ticket, u64::MAX, MAX_EXPORT_BYTES)
                .unwrap()
                .bytes,
            10
        );
        assert_eq!(plan.reserve(&ticket, u64::MAX, 1).err(), Some(RateLimited));
        assert_eq!(plan.reserve(&ticket, 0, 1).err(), Some(ClockRegression));
    }

    #[test]
    fn stale_and_foreign_callbacks_cannot_touch_a_reused_export_id() {
        let mut plan = ExportThrottlePlan::new(POLICY).unwrap();
        let request = job(1, 1, 1, Standard);
        let old = plan.enqueue(request, 0).unwrap();
        plan.cancel(&old).unwrap();
        let current = plan.enqueue(request, 0).unwrap();
        assert_eq!(start(&mut plan, 0, &current), 1);
        let mut other = ExportThrottlePlan::new(POLICY).unwrap();
        let foreign = other.enqueue(request, 0).unwrap();
        for stale in [old, foreign] {
            assert_eq!(plan.finish(&stale), Err(StaleTicket));
            assert_eq!(plan.cancel(&stale), Err(StaleTicket));
            assert_eq!(plan.reserve(&stale, 0, 1).err(), Some(StaleTicket));
        }
        plan.finish(&current).unwrap();
        assert_eq!(plan.finish(&current), Err(StaleTicket));
    }

    #[test]
    fn snapshot_contains_only_aggregate_counts_and_ungranted_bytes() {
        let mut plan = ExportThrottlePlan::new(POLICY).unwrap();
        let request = ExportJob {
            exported_bytes: 100,
            ..job(2201, 4401, 6601, LegalHold)
        };
        let first = plan.enqueue(request, 0).unwrap();
        let _second = plan.enqueue(job(2201, 4401, 6602, LegalHold), 0).unwrap();
        let _third = plan.enqueue(job(2201, 4402, 6603, Standard), 0).unwrap();
        assert_eq!(start(&mut plan, 0, &first), 10);
        assert_eq!(
            plan.snapshot().unwrap(),
            QueueSnapshot {
                queued: 2,
                queued_legal_hold: 1,
                running: 1,
                running_legal_hold: 1,
                remaining_bytes: 92,
            }
        );
    }

    #[test]
    fn job_capacity_includes_running_jobs_and_recovers_after_completion() {
        let mut plan = ExportThrottlePlan::new(POLICY).unwrap();
        let first = plan.enqueue(job(1, 1, 1, Standard), 0).unwrap();
        assert_eq!(start(&mut plan, 0, &first), 1);
        for id in 2..=i64::try_from(MAX_JOBS).unwrap() {
            plan.enqueue(job(1, 1, id, Standard), 0).unwrap();
        }
        let extra = job(1, 1, i64::MAX, LegalHold);
        assert_eq!(plan.enqueue(extra, 0).err(), Some(Capacity));
        plan.finish(&first).unwrap();
        plan.enqueue(extra, 0).unwrap();
    }

    #[test]
    fn a_full_bucket_with_live_work_is_never_evicted() {
        let mut plan = ExportThrottlePlan::new(POLICY).unwrap();
        for id in 1..=i64::try_from(MAX_TENANTS).unwrap() {
            plan.enqueue(job(id, 1, 1, Standard), 0).unwrap();
        }
        let before = plan.snapshot().unwrap();
        assert_eq!(
            plan.enqueue(job(i64::MAX, 1, 1, LegalHold), u64::MAX).err(),
            Some(Capacity)
        );
        assert_eq!(plan.snapshot().unwrap(), before);
        let grant = plan.dispatch(1, 1).unwrap().unwrap();
        assert_eq!(grant.ticket.job().tenant_id, 1);
    }

    #[test]
    fn only_fully_refilled_idle_tenants_can_be_evicted() {
        let mut plan = ExportThrottlePlan::new(Policy {
            burst_bytes: 1,
            ..POLICY
        })
        .unwrap();
        for id in 1..=i64::try_from(MAX_TENANTS).unwrap() {
            let ticket = plan.enqueue(job(id, 1, 1, Standard), 0).unwrap();
            assert_eq!(start(&mut plan, 0, &ticket), 1);
            plan.finish(&ticket).unwrap();
        }
        let extra = job(i64::MAX, 1, 1, Standard);
        assert_eq!(plan.enqueue(extra, 333).err(), Some(Capacity));
        let ticket = plan.enqueue(extra, 334).unwrap();
        assert_eq!(start(&mut plan, 334, &ticket), 1);
        assert_eq!(plan.buckets.len(), MAX_TENANTS);
    }
}
