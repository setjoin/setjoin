//! Plan GetItem requests for one folder's validated SyncFolderItems changes.
//! Pass only pending, non-delete IDs. The caller owns I/O, the disposition of
//! quarantined items and the folder checkpoint. Planning never spends attempts.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvalidLimit {
    Items,
    EstimatedBytes,
    Attempts,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FailureAction {
    Retry,
    Quarantine,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuarantineReason {
    AttemptsExhausted,
    ExceedsByteBudget,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuarantinedItem<'a> {
    pub id: &'a str,
    pub estimated_bytes: u64,
    pub failed_attempts: u32,
    pub reason: QuarantineReason,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetItemBatch<'a> {
    pub ids: Vec<&'a str>,
    pub estimated_bytes: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BatchPlan<'a> {
    pub batches: Vec<GetItemBatch<'a>>,
    pub quarantined: Vec<QuarantinedItem<'a>>,
}

/// Keep one planner per folder and migration. Only failed IDs retain state.
pub struct BatchPlanner {
    max_items: usize,
    max_estimated_bytes: u64,
    max_attempts: u32,
    failures: BTreeMap<String, u32>,
}

impl BatchPlanner {
    /// All limits are inclusive. The initial GetItem counts as an attempt.
    pub fn new(
        max_items: usize,
        max_estimated_bytes: u64,
        max_attempts: u32,
    ) -> Result<Self, InvalidLimit> {
        if max_items == 0 {
            return Err(InvalidLimit::Items);
        }
        if max_estimated_bytes == 0 {
            return Err(InvalidLimit::EstimatedBytes);
        }
        if max_attempts == 0 {
            return Err(InvalidLimit::Attempts);
        }
        Ok(Self {
            max_items,
            max_estimated_bytes,
            max_attempts,
            failures: BTreeMap::new(),
        })
    }

    pub fn failed_attempts(&self, id: &str) -> u32 {
        self.failures.get(id).copied().unwrap_or_default()
    }

    /// Record one item-level failure, once per attempted ID. A request-wide
    /// transport error alone gives no evidence that a specific item is bad.
    pub fn record_failure(&mut self, id: &str) -> FailureAction {
        let count = self.failures.entry(id.to_owned()).or_default();
        *count = count.saturating_add(1).min(self.max_attempts);
        if *count == self.max_attempts {
            FailureAction::Quarantine
        } else {
            FailureAction::Retry
        }
    }

    pub fn record_success(&mut self, id: &str) {
        self.failures.remove(id);
    }

    /// Each pair is an opaque ID and its estimated byte cost. Duplicate IDs
    /// keep their first position and largest estimate. An item that cannot fit
    /// even an empty batch is reported once and consumes no batch capacity.
    pub fn plan<'a>(&self, items: &[(&'a str, u64)]) -> BatchPlan<'a> {
        let mut estimates = BTreeMap::new();
        for &(id, bytes) in items {
            let estimate = estimates.entry(id).or_insert(bytes);
            *estimate = (*estimate).max(bytes);
        }

        let mut plan = BatchPlan::default();
        for &(id, _) in items {
            let Some(bytes) = estimates.remove(id) else {
                continue;
            };
            let failed_attempts = self.failed_attempts(id);
            let reason = if failed_attempts >= self.max_attempts {
                Some(QuarantineReason::AttemptsExhausted)
            } else if bytes > self.max_estimated_bytes {
                Some(QuarantineReason::ExceedsByteBudget)
            } else {
                None
            };
            if let Some(reason) = reason {
                plan.quarantined.push(QuarantinedItem {
                    id,
                    estimated_bytes: bytes,
                    failed_attempts,
                    reason,
                });
                continue;
            }

            if let Some(batch) = plan.batches.last_mut() {
                let total = batch.estimated_bytes.checked_add(bytes);
                if let Some(total) = total
                    .filter(|&n| batch.ids.len() < self.max_items && n <= self.max_estimated_bytes)
                {
                    batch.ids.push(id);
                    batch.estimated_bytes = total;
                    continue;
                }
            }
            plan.batches.push(GetItemBatch {
                ids: vec![id],
                estimated_bytes: bytes,
            });
        }
        plan
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn batch<'a>(ids: &[&'a str], estimated_bytes: u64) -> GetItemBatch<'a> {
        GetItemBatch {
            ids: ids.to_vec(),
            estimated_bytes,
        }
    }

    #[test]
    fn rejects_zero_limits() {
        assert_eq!(BatchPlanner::new(0, 1, 1).err(), Some(InvalidLimit::Items));
        assert_eq!(
            BatchPlanner::new(1, 0, 1).err(),
            Some(InvalidLimit::EstimatedBytes)
        );
        assert_eq!(
            BatchPlanner::new(1, 1, 0).err(),
            Some(InvalidLimit::Attempts)
        );
    }

    #[test]
    fn respects_both_inclusive_limits_and_flushes_the_tail() -> Result<(), InvalidLimit> {
        let planner = BatchPlanner::new(2, 10, 3)?;
        assert_eq!(planner.plan(&[]), BatchPlan::default());
        let plan = planner.plan(&[("a", 2), ("b", 1), ("c", 5), ("d", 6), ("e", 4), ("f", 0)]);
        assert_eq!(
            plan.batches,
            [
                batch(&["a", "b"], 3),
                batch(&["c"], 5),
                batch(&["d", "e"], 10),
                batch(&["f"], 0),
            ]
        );
        assert!(plan.quarantined.is_empty());
        Ok(())
    }

    #[test]
    fn deduplicates_across_batches_in_first_seen_order_with_max_cost() -> Result<(), InvalidLimit> {
        let planner = BatchPlanner::new(3, 10, 2)?;
        let items = [("z", 1), ("A", 4), ("a", 6), ("z", 7), ("A", 1)];
        let plan = planner.plan(&items);
        assert_eq!(plan.batches, [batch(&["z"], 7), batch(&["A", "a"], 10)]);
        assert!(plan.quarantined.is_empty());
        assert_eq!(planner.plan(&items), plan);
        Ok(())
    }

    #[test]
    fn only_actual_failures_spend_attempts_and_success_resets_one_id() -> Result<(), InvalidLimit> {
        let mut planner = BatchPlanner::new(2, 10, 2)?;
        let items = [("a", 2), ("bad", 3), ("b", 4), ("bad", 3)];
        assert_eq!(planner.record_failure("bad"), FailureAction::Retry);
        assert_eq!(planner.record_failure("a"), FailureAction::Retry);
        let before = planner.plan(&items);
        assert_eq!(before.batches, [batch(&["a", "bad"], 5), batch(&["b"], 4)]);
        assert_eq!(planner.plan(&items), before);
        planner.record_success("a");
        assert_eq!(planner.failed_attempts("a"), 0);
        assert_eq!(planner.failed_attempts("bad"), 1);

        assert_eq!(planner.record_failure("bad"), FailureAction::Quarantine);
        let after = planner.plan(&items);
        assert_eq!(after.batches, [batch(&["a", "b"], 6)]);
        assert_eq!(
            after.quarantined,
            [QuarantinedItem {
                id: "bad",
                estimated_bytes: 3,
                failed_attempts: 2,
                reason: QuarantineReason::AttemptsExhausted,
            }]
        );
        assert_eq!(planner.record_failure("bad"), FailureAction::Quarantine);
        assert_eq!(planner.plan(&items), after);
        Ok(())
    }

    #[test]
    fn oversized_and_exhausted_items_cannot_block_the_folder() -> Result<(), InvalidLimit> {
        let mut planner = BatchPlanner::new(1, 10, 1)?;
        assert_eq!(planner.record_failure("bad"), FailureAction::Quarantine);
        let items = [("large", 1), ("bad", 2), ("large", 11)];
        let plan = planner.plan(&items);
        assert!(plan.batches.is_empty());
        assert_eq!(
            plan.quarantined,
            [
                QuarantinedItem {
                    id: "large",
                    estimated_bytes: 11,
                    failed_attempts: 0,
                    reason: QuarantineReason::ExceedsByteBudget,
                },
                QuarantinedItem {
                    id: "bad",
                    estimated_bytes: 2,
                    failed_attempts: 1,
                    reason: QuarantineReason::AttemptsExhausted,
                },
            ]
        );
        let mixed = planner.plan(&[("large", 11), ("bad", 2), ("ok", 10)]);
        assert_eq!(mixed.quarantined, plan.quarantined);
        assert_eq!(mixed.batches, [batch(&["ok"], 10)]);
        Ok(())
    }

    #[test]
    fn overflow_splits_batches_and_never_revives_a_poison_item() -> Result<(), InvalidLimit> {
        let mut planner = BatchPlanner::new(usize::MAX, u64::MAX, u32::MAX)?;
        planner.failures.insert("bad".into(), u32::MAX - 1);
        assert_eq!(planner.record_failure("bad"), FailureAction::Quarantine);
        assert_eq!(planner.record_failure("bad"), FailureAction::Quarantine);
        assert_eq!(planner.failed_attempts("bad"), u32::MAX);
        let plan = planner.plan(&[("a", u64::MAX), ("bad", 1), ("b", 1)]);
        assert_eq!(plan.batches, [batch(&["a"], u64::MAX), batch(&["b"], 1)]);
        assert_eq!(plan.quarantined.len(), 1);
        Ok(())
    }
}
