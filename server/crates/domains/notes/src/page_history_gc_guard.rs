//! In-memory revision GC for one verified notebook. Supply a complete, consistent
//! storage snapshot for every included page, including its current HEAD. Never
//! combine a partial history with cached pin or hold decisions.
//!
//! A plan deletes nothing. At commit, recheck scope, HEAD, retention, pins and
//! holds atomically with the sweep and persist the scoped clock watermark.
//! Attachment blobs remain under the separate blob GC.
#![forbid(unsafe_code)]

use crate::canonical::{CONTENT_BYTES_MAX, UPLOAD_BYTES_MAX};
use std::cmp::Reverse;

pub const MAX_REVISIONS: usize = 65_536;
pub const MAX_BATCH_COUNT: usize = 1_000;
pub const MAX_BATCH_BYTES: u64 = UPLOAD_BYTES_MAX;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub notebook_id: [u8; 16],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetentionPolicy {
    /// Only ages strictly greater than this window qualify.
    pub retention_secs: i64,
    /// Per page, including HEAD. Gaps in revision numbers do not count.
    pub keep_latest: usize,
    pub max_batch_count: usize,
    pub max_batch_bytes: u64,
}

/// One stored revision joined to its page's current HEAD and hold decision.
/// Times are UTC Unix seconds. Unknown decisions must remain None.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Revision {
    pub scope: Scope,
    pub page_id: [u8; 16],
    pub head_revision: i64,
    pub legal_hold: Option<bool>,
    pub number: i64,
    pub created_at_utc: i64,
    /// Encoded canonical page body, excluding referenced attachments.
    pub content_bytes: u64,
    pub pinned: Option<bool>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GcError {
    InvalidScope,
    InvalidPolicy,
    InvalidTimestamp,
    ClockRollback,
    InvalidHistory,
    UnknownProtection,
    InputLimit,
    AllocationFailed,
    Overflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate {
    pub page_id: [u8; 16],
    pub expected_head: i64,
    pub revision: i64,
    pub content_bytes: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub struct SweepPlan {
    pub scope: Scope,
    pub as_of_utc: i64,
    pub candidates: Vec<Candidate>,
    pub total_bytes: u64,
    /// At least one more candidate can fit in a fresh batch.
    pub has_more: bool,
    /// Eligible rows that cannot fit even in an empty batch under this policy.
    pub oversized_count: usize,
}

pub struct SweepGuard {
    scope: Scope,
    last_sweep_utc: i64,
}

impl SweepGuard {
    /// Bind to the verified scope and its trusted high-water mark. Use zero
    /// only for a known first sweep. Reuse the guard across successive plans.
    pub fn new(scope: Scope, last_sweep_utc: i64) -> Result<Self, GcError> {
        if scope.tenant_id <= 0 || scope.notebook_id == [0; 16] {
            return Err(GcError::InvalidScope);
        }
        if last_sweep_utc < 0 {
            return Err(GcError::InvalidTimestamp);
        }
        Ok(Self {
            scope,
            last_sweep_utc,
        })
    }

    /// Validate the entire snapshot before selecting the oldest fitting rows
    /// across all pages. Only successful plans advance the clock, including
    /// empty plans. Equal timestamps allow retries and consecutive batches.
    pub fn plan_sweep(
        &mut self,
        policy: RetentionPolicy,
        now_utc: i64,
        revisions: &[Revision],
    ) -> Result<SweepPlan, GcError> {
        if policy.retention_secs <= 0
            || !(1..=MAX_REVISIONS).contains(&policy.keep_latest)
            || !(1..=MAX_BATCH_COUNT).contains(&policy.max_batch_count)
            || !(1..=MAX_BATCH_BYTES).contains(&policy.max_batch_bytes)
        {
            return Err(GcError::InvalidPolicy);
        }
        if now_utc < 0 {
            return Err(GcError::InvalidTimestamp);
        }
        if now_utc < self.last_sweep_utc {
            return Err(GcError::ClockRollback);
        }
        if revisions.len() > MAX_REVISIONS {
            return Err(GcError::InputLimit);
        }
        if revisions.iter().any(|row| row.scope != self.scope) {
            return Err(GcError::InvalidScope);
        }

        let eligible = policy.eligible_revisions(now_utc, revisions)?;
        let plan = policy.select_batch(self.scope, now_utc, eligible)?;
        self.last_sweep_utc = now_utc;
        Ok(plan)
    }
}

impl RetentionPolicy {
    fn eligible_revisions(
        self,
        now_utc: i64,
        revisions: &[Revision],
    ) -> Result<Vec<&Revision>, GcError> {
        let mut rows: Vec<&Revision> = Vec::new();
        rows.try_reserve_exact(revisions.len())
            .map_err(|_| GcError::AllocationFailed)?;
        rows.extend(revisions);
        rows.sort_unstable_by_key(|row| (row.page_id, Reverse(row.number)));

        let mut eligible = Vec::new();
        eligible
            .try_reserve_exact(rows.len())
            .map_err(|_| GcError::AllocationFailed)?;
        for page in rows.chunk_by(|a, b| a.page_id == b.page_id) {
            let head = page.first().ok_or(GcError::InvalidHistory)?;
            if head.page_id == [0; 16] || head.number != head.head_revision {
                return Err(GcError::InvalidHistory);
            }
            let held = head.legal_hold.ok_or(GcError::UnknownProtection)?;
            let mut previous = None;
            for (rank, &row) in page.iter().enumerate() {
                let pinned = row.pinned.ok_or(GcError::UnknownProtection)?;
                if row.head_revision != head.number
                    || row.legal_hold.ok_or(GcError::UnknownProtection)? != held
                    || row.number <= 0
                    || previous == Some(row.number)
                    || !(1..=CONTENT_BYTES_MAX as u64).contains(&row.content_bytes)
                {
                    return Err(GcError::InvalidHistory);
                }
                previous = Some(row.number);
                if !(0..=now_utc).contains(&row.created_at_utc) {
                    return Err(GcError::InvalidTimestamp);
                }
                let age = now_utc
                    .checked_sub(row.created_at_utc)
                    .ok_or(GcError::Overflow)?;
                if !held && !pinned && rank >= self.keep_latest && age > self.retention_secs {
                    eligible.push(row);
                }
            }
        }
        Ok(eligible)
    }

    fn select_batch(
        self,
        scope: Scope,
        now_utc: i64,
        mut eligible: Vec<&Revision>,
    ) -> Result<SweepPlan, GcError> {
        eligible.sort_unstable_by_key(|row| (row.created_at_utc, row.page_id, row.number));
        let mut plan = SweepPlan {
            scope,
            as_of_utc: now_utc,
            candidates: Vec::new(),
            total_bytes: 0,
            has_more: false,
            oversized_count: 0,
        };
        plan.candidates
            .try_reserve_exact(eligible.len().min(self.max_batch_count))
            .map_err(|_| GcError::AllocationFailed)?;
        for row in eligible {
            if row.content_bytes > self.max_batch_bytes {
                plan.oversized_count = plan
                    .oversized_count
                    .checked_add(1)
                    .ok_or(GcError::Overflow)?;
                continue;
            }
            let total = plan
                .total_bytes
                .checked_add(row.content_bytes)
                .ok_or(GcError::Overflow)?;
            if plan.candidates.len() >= self.max_batch_count || total > self.max_batch_bytes {
                plan.has_more = true;
                continue;
            }
            plan.candidates.push(Candidate {
                page_id: row.page_id,
                expected_head: row.head_revision,
                revision: row.number,
                content_bytes: row.content_bytes,
            });
            plan.total_bytes = total;
        }
        Ok(plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope = Scope {
        tenant_id: 7,
        notebook_id: [8; 16],
    };
    const POLICY: RetentionPolicy = RetentionPolicy {
        retention_secs: 10,
        keep_latest: 1,
        max_batch_count: 10,
        max_batch_bytes: 100,
    };

    fn row(page: u8, number: i64, created_at_utc: i64) -> Revision {
        Revision {
            scope: SCOPE,
            page_id: [page; 16],
            head_revision: 10,
            legal_hold: Some(false),
            number,
            created_at_utc,
            content_bytes: 20,
            pinned: Some(false),
        }
    }

    fn keys(plan: &SweepPlan) -> Vec<([u8; 16], i64)> {
        plan.candidates
            .iter()
            .map(|c| (c.page_id, c.revision))
            .collect()
    }

    #[test]
    fn latest_is_per_page_by_number_even_with_gaps_and_equal_times() -> Result<(), GcError> {
        let mut guard = SweepGuard::new(SCOPE, 0)?;
        let policy = RetentionPolicy {
            keep_latest: 2,
            ..POLICY
        };
        let mut rows = [
            row(2, 10, 0),
            row(1, 3, 0),
            row(2, 1, 0),
            row(1, 10, 0),
            row(2, 8, 0),
            row(1, 1, 0),
        ];
        let plan = guard.plan_sweep(policy, 100, &rows)?;
        assert_eq!(plan.scope, SCOPE);
        assert_eq!(plan.as_of_utc, 100);
        assert_eq!(keys(&plan), [([1; 16], 1), ([2; 16], 1)]);
        assert!(plan.candidates.iter().all(|c| c.expected_head == 10));
        assert_eq!(plan.total_bytes, 40);
        assert!(!plan.has_more);
        rows.reverse();
        assert_eq!(guard.plan_sweep(policy, 100, &rows)?, plan);
        Ok(())
    }

    #[test]
    fn hold_covers_whole_page_and_pins_and_cutoff_are_inclusive() -> Result<(), GcError> {
        let mut guard = SweepGuard::new(SCOPE, 0)?;
        let rows = [
            Revision {
                legal_hold: Some(true),
                ..row(1, 1, 0)
            },
            Revision {
                legal_hold: Some(true),
                ..row(1, 10, 1)
            },
            Revision {
                pinned: Some(true),
                ..row(2, 1, 0)
            },
            row(2, 2, 89),
            row(2, 3, 90),
            row(2, 4, 91),
            row(2, 10, 100),
            row(3, 10, 0),
        ];
        let plan = guard.plan_sweep(POLICY, 100, &rows)?;
        assert_eq!(keys(&plan), [([2; 16], 2)]);
        assert_eq!(plan.total_bytes, 20);
        assert!(!plan.has_more);
        assert_eq!(plan.oversized_count, 0);
        Ok(())
    }

    #[test]
    fn count_and_byte_limits_apply_across_pages_in_oldest_first_order() -> Result<(), GcError> {
        let mut guard = SweepGuard::new(SCOPE, 0)?;
        let rows = [
            row(1, 1, 2),
            row(1, 2, 2),
            row(1, 10, 2),
            row(2, 1, 1),
            row(2, 10, 2),
        ];
        for policy in [
            RetentionPolicy {
                max_batch_count: 2,
                ..POLICY
            },
            RetentionPolicy {
                max_batch_bytes: 40,
                ..POLICY
            },
        ] {
            let plan = guard.plan_sweep(policy, 100, &rows)?;
            assert_eq!(keys(&plan), [([2; 16], 1), ([1; 16], 1)]);
            assert_eq!(plan.total_bytes, 40);
            assert!(plan.has_more);
        }
        Ok(())
    }

    #[test]
    fn large_rows_do_not_starve_smaller_rows_or_force_endless_retries() -> Result<(), GcError> {
        let mut guard = SweepGuard::new(SCOPE, 0)?;
        let large = Revision {
            content_bytes: 101,
            ..row(1, 1, 1)
        };
        let head = row(1, 10, 10);
        let rows = [
            large,
            Revision {
                content_bytes: 80,
                ..row(1, 2, 2)
            },
            Revision {
                content_bytes: 21,
                ..row(1, 3, 3)
            },
            row(1, 4, 4),
            head,
        ];
        let plan = guard.plan_sweep(POLICY, 100, &rows)?;
        assert_eq!(keys(&plan), [([1; 16], 2), ([1; 16], 4)]);
        assert_eq!(plan.total_bytes, 100);
        assert!(plan.has_more);
        assert_eq!(plan.oversized_count, 1);
        let plan = guard.plan_sweep(POLICY, 100, &[large, head])?;
        assert!(plan.candidates.is_empty());
        assert_eq!(plan.oversized_count, 1);
        assert!(!plan.has_more);
        Ok(())
    }

    #[test]
    fn invalid_scope_or_policy_fails_even_without_candidates() -> Result<(), GcError> {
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
                SweepGuard::new(scope, 0),
                Err(GcError::InvalidScope)
            ));
        }
        let mut guard = SweepGuard::new(SCOPE, 0)?;
        for policy in [
            RetentionPolicy {
                retention_secs: 0,
                ..POLICY
            },
            RetentionPolicy {
                retention_secs: -1,
                ..POLICY
            },
            RetentionPolicy {
                keep_latest: 0,
                ..POLICY
            },
            RetentionPolicy {
                keep_latest: usize::MAX,
                ..POLICY
            },
            RetentionPolicy {
                max_batch_count: 0,
                ..POLICY
            },
            RetentionPolicy {
                max_batch_count: MAX_BATCH_COUNT + 1,
                ..POLICY
            },
            RetentionPolicy {
                max_batch_bytes: 0,
                ..POLICY
            },
            RetentionPolicy {
                max_batch_bytes: MAX_BATCH_BYTES + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                guard.plan_sweep(policy, 100, &[]),
                Err(GcError::InvalidPolicy)
            );
        }
        assert!(guard.plan_sweep(POLICY, 0, &[])?.candidates.is_empty());
        Ok(())
    }

    #[test]
    fn mixed_scope_and_unknown_decisions_reject_the_entire_sweep() -> Result<(), GcError> {
        let mut guard = SweepGuard::new(SCOPE, 0)?;
        let policy = RetentionPolicy {
            max_batch_count: 1,
            ..POLICY
        };
        let sweep = |guard: &mut SweepGuard, tail| {
            guard.plan_sweep(policy, 100, &[row(1, 1, 0), row(1, 10, 1), tail])
        };
        let head = row(2, 10, 0);
        for scope in [
            Scope {
                tenant_id: 9,
                ..SCOPE
            },
            Scope {
                notebook_id: [9; 16],
                ..SCOPE
            },
        ] {
            let other = Revision {
                scope,
                legal_hold: Some(true),
                ..head
            };
            assert_eq!(sweep(&mut guard, other), Err(GcError::InvalidScope));
        }
        for unknown in [
            Revision {
                legal_hold: None,
                ..head
            },
            Revision {
                pinned: None,
                ..head
            },
        ] {
            assert_eq!(sweep(&mut guard, unknown), Err(GcError::UnknownProtection));
        }
        Ok(())
    }

    #[test]
    fn reject_duplicate_stale_missing_or_inconsistent_history() -> Result<(), GcError> {
        let mut guard = SweepGuard::new(SCOPE, 0)?;
        let old = row(1, 1, 0);
        let head = row(1, 10, 0);
        for bad in [
            head,
            row(1, 0, 0),
            row(1, -1, 0),
            row(1, 11, 0),
            row(0, 10, 0),
            Revision {
                head_revision: 9,
                ..old
            },
            Revision {
                legal_hold: Some(true),
                ..old
            },
            Revision {
                content_bytes: 0,
                ..old
            },
            Revision {
                content_bytes: u64::MAX,
                ..old
            },
        ] {
            assert_eq!(
                guard.plan_sweep(POLICY, 100, &[head, bad]),
                Err(GcError::InvalidHistory)
            );
        }
        assert_eq!(
            guard.plan_sweep(POLICY, 100, &[old]),
            Err(GcError::InvalidHistory)
        );
        assert_eq!(
            guard.plan_sweep(POLICY, 100, &[old, head, old]),
            Err(GcError::InvalidHistory)
        );
        Ok(())
    }

    #[test]
    fn clock_rejects_rollback_and_only_advances_after_full_validation() -> Result<(), GcError> {
        assert!(matches!(
            SweepGuard::new(SCOPE, -1),
            Err(GcError::InvalidTimestamp)
        ));
        let mut guard = SweepGuard::new(SCOPE, 10)?;
        assert_eq!(
            guard.plan_sweep(POLICY, -1, &[]),
            Err(GcError::InvalidTimestamp)
        );
        assert_eq!(
            guard.plan_sweep(POLICY, 9, &[]),
            Err(GcError::ClockRollback)
        );
        for time in [i64::MIN, -1, 101] {
            let held = Revision {
                legal_hold: Some(true),
                ..row(2, 10, time)
            };
            assert_eq!(
                guard.plan_sweep(POLICY, 100, &[held]),
                Err(GcError::InvalidTimestamp)
            );
        }
        guard.plan_sweep(POLICY, 11, &[])?;
        assert_eq!(
            guard.plan_sweep(POLICY, 10, &[]),
            Err(GcError::ClockRollback)
        );
        let rows = [row(1, 1, 0), row(1, 10, i64::MAX)];
        let plan = guard.plan_sweep(POLICY, i64::MAX, &rows)?;
        assert_eq!(keys(&plan), [([1; 16], 1)]);
        Ok(())
    }

    #[test]
    fn full_snapshot_respects_hard_limits_and_one_extra_row_rejects_it() -> Result<(), GcError> {
        let mut guard = SweepGuard::new(SCOPE, 0)?;
        let policy = RetentionPolicy {
            max_batch_count: MAX_BATCH_COUNT,
            max_batch_bytes: MAX_BATCH_BYTES,
            ..POLICY
        };
        let mut rows = Vec::new();
        rows.try_reserve_exact(MAX_REVISIONS + 1)
            .map_err(|_| GcError::AllocationFailed)?;
        let head_revision = i64::try_from(MAX_REVISIONS).map_err(|_| GcError::Overflow)?;
        rows.extend((1..=head_revision).map(|number| Revision {
            head_revision,
            content_bytes: CONTENT_BYTES_MAX as u64,
            ..row(1, number, 0)
        }));
        let plan = guard.plan_sweep(policy, 100, &rows)?;
        assert_eq!(plan.total_bytes, MAX_BATCH_BYTES);
        assert!(plan.has_more);

        for row in &mut rows {
            row.content_bytes = 20;
        }
        let plan = guard.plan_sweep(policy, 100, &rows)?;
        assert_eq!(plan.candidates.len(), MAX_BATCH_COUNT);
        assert!(plan.has_more);

        rows.push(row(2, 10, 0));
        assert_eq!(
            guard.plan_sweep(policy, 100, &rows),
            Err(GcError::InputLimit)
        );
        Ok(())
    }
}
