//! Preview one purge batch per trusted channel snapshot. Keep a guard per
//! channel and restore its last successful UTC observation across restarts.
//! Only the applying transaction can authorize deletion. Recheck scope,
//! versions, retention, holds, pins, exports and thread state under lock.
#![forbid(unsafe_code)]

use crate::{
    chat_lifecycle_facade::MAX_PURGE_ROWS,
    reaction_pin_policy::Channel,
    retention_purge_fence::{ChannelPolicy, Message},
    retention_purge_plan::{
        plan_purge_batches, PlanError, Protections, PurgeTarget, MAX_BATCH_SIZE,
    },
};
use std::collections::HashMap;

// Last whole UTC second in year 9999, as in guest_expiry_sweep.
const MAX_UTC_SECS: i64 = 253_402_300_799;

#[derive(Clone, Copy)]
pub struct Policy {
    pub channel: ChannelPolicy,
    /// Ordinary message pins only. Compliance pins always protect a thread.
    pub preserve_pinned: bool,
    /// Protect at least this many newest live messages, including time ties.
    pub keep_latest: usize,
    /// One batch of 1..=MAX_BATCH_SIZE targets at most.
    pub batch_size: usize,
}

#[derive(Clone, Copy)]
pub struct MessageProtection {
    pub pinned: bool,
    pub compliance: Protections,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuardError {
    InvalidScope,
    InvalidTime,
    InvalidLatestCount,
    Plan(PlanError),
    AllocationFailed,
    CountOverflow,
}

/// The only audit projection. Each scanned row contributes to one outcome,
/// in precedence order. Counts describe eligibility, never completed deletes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AuditSummary {
    pub scanned: usize,
    /// Includes holds, unknown evidence, unexpired rows and thread protections.
    pub retained_by_plan: usize,
    pub pinned: usize,
    pub latest: usize,
    pub selected: usize,
    pub deferred: usize,
}

#[must_use]
pub struct PurgeBatch {
    pub channel: Channel,
    pub targets: Vec<PurgeTarget>,
    pub audit: AuditSummary,
}

pub struct ChannelRetentionGuard {
    channel: Channel,
    last_secs: i64,
}

impl ChannelRetentionGuard {
    /// Bind the verified scope independently of policy and message data.
    pub fn new(channel: Channel, last_secs: i64) -> Result<Self, GuardError> {
        if channel.tenant_id <= 0 || channel.channel_id <= 0 {
            return Err(GuardError::InvalidScope);
        }
        if !(0..=MAX_UTC_SECS).contains(&last_secs) {
            return Err(GuardError::InvalidTime);
        }
        Ok(Self { channel, last_secs })
    }

    /// Supply one consistent snapshot and UTC Unix seconds. Return None for
    /// incomplete pin or export evidence. Even rows beyond the cap must pass
    /// validation, and a late compliance pin can veto an earlier candidate.
    ///
    /// Newest is determined by creation time before filtering. A partial page
    /// conservatively keeps its own newest rows. Include the channel's newest
    /// live rows on every page to avoid unnecessarily retaining older rows.
    pub fn plan(
        &mut self,
        policy: Policy,
        now_secs: i64,
        messages: &[Message],
        mut protection: impl FnMut(&Message) -> Option<MessageProtection>,
    ) -> Result<PurgeBatch, GuardError> {
        if policy.channel.tenant_id != self.channel.tenant_id
            || policy.channel.channel_id != self.channel.channel_id
        {
            return Err(GuardError::InvalidScope);
        }
        if !(self.last_secs..=MAX_UTC_SECS).contains(&now_secs) {
            return Err(GuardError::InvalidTime);
        }
        if !(1..=MAX_PURGE_ROWS).contains(&policy.keep_latest) {
            return Err(GuardError::InvalidLatestCount);
        }
        if !(1..=MAX_BATCH_SIZE).contains(&policy.batch_size) {
            return Err(GuardError::Plan(PlanError::InvalidBatchSize));
        }
        if messages.len() > MAX_PURGE_ROWS {
            return Err(GuardError::Plan(PlanError::TooManyRows));
        }

        let mut rows = Vec::new();
        rows.try_reserve_exact(messages.len())
            .map_err(|_| GuardError::AllocationFailed)?;
        let plan = plan_purge_batches(
            policy.channel,
            now_secs,
            policy.batch_size,
            messages,
            |row| {
                let evidence = protection(row)?;
                rows.push((*row, evidence.pinned));
                Some(evidence.compliance)
            },
        )
        .map_err(GuardError::Plan)?;

        // Reorder only exact, versioned targets cleared by the shared planner.
        let mut eligible = HashMap::new();
        eligible
            .try_reserve(messages.len())
            .map_err(|_| GuardError::AllocationFailed)?;
        for batch in plan.batches() {
            for target in batch.targets {
                eligible.insert(target.id, *target);
            }
        }
        rows.sort_unstable_by_key(|(row, _)| (row.created_at_secs, row.target.message_id));
        let latest_from = rows
            .iter()
            .rev()
            .filter(|(row, _)| !row.tombstoned)
            .take(policy.keep_latest)
            .map(|(row, _)| row.created_at_secs)
            .last();

        let mut batch = PurgeBatch {
            channel: self.channel,
            targets: Vec::new(),
            audit: AuditSummary {
                scanned: messages.len(),
                retained_by_plan: messages
                    .len()
                    .checked_sub(eligible.len())
                    .ok_or(GuardError::CountOverflow)?,
                ..AuditSummary::default()
            },
        };
        batch
            .targets
            .try_reserve_exact(policy.batch_size.min(eligible.len()))
            .map_err(|_| GuardError::AllocationFailed)?;
        for (row, pinned) in rows {
            let Some(target) = eligible.get(&row.target.message_id) else {
                continue;
            };
            let count = if pinned && policy.preserve_pinned {
                &mut batch.audit.pinned
            } else if !row.tombstoned && latest_from.is_some_and(|t| row.created_at_secs >= t) {
                &mut batch.audit.latest
            } else if batch.targets.len() == policy.batch_size {
                &mut batch.audit.deferred
            } else {
                batch.targets.push(*target);
                &mut batch.audit.selected
            };
            *count = count.checked_add(1).ok_or(GuardError::CountOverflow)?;
        }
        self.last_secs = now_secs;
        Ok(batch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        message_edit_ledger::MessageKey, retention_purge_fence as fence,
        retention_purge_plan::Holds, thread_summary::Parent,
    };

    const CHANNEL: Channel = Channel {
        tenant_id: 11,
        channel_id: 37,
    };
    const CLEAR: Holds = Holds {
        legal: false,
        litigation: false,
    };
    const LEGAL: Holds = Holds {
        legal: true,
        ..CLEAR
    };
    const POLICY: Policy = Policy {
        channel: ChannelPolicy {
            tenant_id: CHANNEL.tenant_id,
            channel_id: CHANNEL.channel_id,
            tenant_days: Some(30),
            channel_days: Some(1),
            is_gxp: false,
            tenant_holds: Some(CLEAR),
            channel_holds: Some(CLEAR),
        },
        preserve_pinned: true,
        keep_latest: 1,
        batch_size: MAX_BATCH_SIZE,
    };
    const NOW: i64 = 86_500;
    const FREE: MessageProtection = MessageProtection {
        pinned: false,
        compliance: Protections {
            in_active_export: false,
            compliance_thread_pinned: false,
        },
    };

    fn root(id: i64, created_at_secs: i64) -> Message {
        Message {
            tenant_id: CHANNEL.tenant_id,
            target: MessageKey {
                channel_id: CHANNEL.channel_id,
                message_id: id,
            },
            seq: 99,
            created_at_secs,
            holds: Some(CLEAR),
            tombstoned: false,
            parent: Parent::Root,
            has_live_replies: Some(false),
        }
    }

    #[test]
    fn newest_live_rows_and_ties_survive_before_oldest_first_cap() -> Result<(), GuardError> {
        let mut guard = ChannelRetentionGuard::new(CHANNEL, 0)?;
        let mut rows = [
            root(1, 80),
            root(7, 10),
            root(9, 80),
            root(2, 90),
            root(8, 10),
            root(6, 0),
            Message {
                tombstoned: true,
                ..root(3, 99)
            },
        ];
        let policy = Policy {
            keep_latest: 2,
            batch_size: 2,
            ..POLICY
        };
        for _ in 0..2 {
            let batch = guard.plan(policy, NOW, &rows, |_| Some(FREE))?;
            assert_eq!(batch.channel, CHANNEL);
            assert!(batch
                .targets
                .iter()
                .map(|t| (t.id, t.seq))
                .eq([(6, 99), (7, 99)]));
            assert_eq!(
                batch.audit,
                AuditSummary {
                    scanned: 7,
                    latest: 3,
                    selected: 2,
                    deferred: 2,
                    ..AuditSummary::default()
                }
            );
            rows.reverse();
        }
        Ok(())
    }

    #[test]
    fn holds_and_unknown_clearance_survive_disabled_pin_protection() -> Result<(), GuardError> {
        let mut guard = ChannelRetentionGuard::new(CHANNEL, 0)?;
        let rows = [root(1, 0), root(2, 1), root(3, 2), root(4, 3)];
        let pinned = |_: &Message| {
            Some(MessageProtection {
                pinned: true,
                ..FREE
            })
        };
        let mut policy = Policy {
            preserve_pinned: false,
            ..POLICY
        };
        for holds in [
            Some(LEGAL),
            Some(Holds {
                litigation: true,
                ..CLEAR
            }),
            None,
        ] {
            for channel in [
                ChannelPolicy {
                    tenant_holds: holds,
                    ..POLICY.channel
                },
                ChannelPolicy {
                    channel_holds: holds,
                    ..POLICY.channel
                },
            ] {
                policy.channel = channel;
                let batch = guard.plan(policy, NOW, &rows, pinned)?;
                assert!(batch.targets.is_empty());
                assert_eq!(batch.audit.retained_by_plan, rows.len());
            }
            policy.channel = POLICY.channel;
            let held = [
                Message {
                    holds,
                    ..root(1, 0)
                },
                root(2, 1),
                root(3, 2),
            ];
            let batch = guard.plan(policy, NOW, &held, pinned)?;
            assert!(batch.targets.iter().map(|t| t.id).eq([2]));
            assert_eq!(batch.audit.retained_by_plan, 1);
            assert_eq!(batch.audit.latest, 1);
        }
        let batch = guard.plan(POLICY, NOW, &rows, pinned)?;
        assert!(batch.targets.is_empty());
        assert_eq!(batch.audit.pinned, 4);
        Ok(())
    }

    #[test]
    fn late_compliance_pin_and_export_veto_even_with_one_target_limit() -> Result<(), GuardError> {
        let mut guard = ChannelRetentionGuard::new(CHANNEL, 0)?;
        let policy = Policy {
            preserve_pinned: false,
            batch_size: 1,
            ..POLICY
        };
        let reply = |id| Message {
            parent: Parent::ReplyTo(42),
            ..root(id, id)
        };
        let rows = [reply(1), root(2, 2), root(3, 3), reply(4)];
        let batch = guard.plan(policy, NOW, &rows, |row| {
            Some(MessageProtection {
                pinned: false,
                compliance: Protections {
                    compliance_thread_pinned: row.target.message_id == 4,
                    in_active_export: row.target.message_id == 2,
                },
            })
        })?;
        assert_eq!(
            batch.targets,
            [PurgeTarget {
                id: 3,
                seq: 99,
                thread_root_id: 3
            }]
        );
        assert_eq!(batch.audit.retained_by_plan, 3);
        Ok(())
    }

    #[test]
    fn exact_expiry_and_indefinite_retention_follow_channel_policy() -> Result<(), GuardError> {
        let mut guard = ChannelRetentionGuard::new(CHANNEL, 0)?;
        let rows = [root(1, 100), root(2, 101)];
        for (now, expected) in [(NOW - 1, 0), (NOW, 1)] {
            let batch = guard.plan(POLICY, now, &rows, |_| Some(FREE))?;
            assert_eq!(batch.targets.len(), expected);
        }
        for channel in [
            ChannelPolicy {
                is_gxp: true,
                ..POLICY.channel
            },
            ChannelPolicy {
                tenant_days: None,
                channel_days: None,
                ..POLICY.channel
            },
        ] {
            let policy = Policy { channel, ..POLICY };
            let batch = guard.plan(policy, NOW, &rows, |_| Some(FREE))?;
            assert_eq!(batch.audit.retained_by_plan, 2);
            assert!(batch.targets.is_empty());
        }
        Ok(())
    }

    #[test]
    fn invalid_scope_or_policy_fails_even_on_empty_held_channel() -> Result<(), GuardError> {
        let mut guard = ChannelRetentionGuard::new(CHANNEL, 0)?;
        for (tenant_id, channel_id) in [(0, 37), (11, -1)] {
            let channel = Channel {
                tenant_id,
                channel_id,
            };
            assert_eq!(
                ChannelRetentionGuard::new(channel, 0).err(),
                Some(GuardError::InvalidScope)
            );
        }
        let held = ChannelPolicy {
            channel_holds: Some(LEGAL),
            ..POLICY.channel
        };
        for channel in [
            ChannelPolicy {
                tenant_id: 12,
                ..held
            },
            ChannelPolicy {
                channel_id: 38,
                ..held
            },
        ] {
            let policy = Policy { channel, ..POLICY };
            assert_eq!(
                guard.plan(policy, NOW, &[], |_| None).err(),
                Some(GuardError::InvalidScope)
            );
        }
        let invalid = Policy {
            channel: ChannelPolicy {
                tenant_days: Some(0),
                ..held
            },
            ..POLICY
        };
        assert_eq!(
            guard.plan(invalid, NOW, &[], |_| None).err(),
            Some(GuardError::Plan(PlanError::Fence(
                fence::PlanError::InvalidRetention
            )))
        );
        assert_eq!(guard.last_secs, 0);
        Ok(())
    }

    #[test]
    fn bad_tail_never_releases_a_prefix_or_advances_time() -> Result<(), GuardError> {
        let mut guard = ChannelRetentionGuard::new(CHANNEL, 0)?;
        let policy = Policy {
            batch_size: 1,
            ..POLICY
        };
        let mut foreign = root(3, 2);
        foreign.target.channel_id = 38;
        for (tail, reason) in [
            (foreign, fence::PlanError::InvalidScope),
            (
                Message {
                    tenant_id: 12,
                    ..root(3, 2)
                },
                fence::PlanError::InvalidScope,
            ),
            (root(1, 3), fence::PlanError::DuplicateMessage),
            (root(3, -1), fence::PlanError::InvalidTime),
            (root(3, NOW + 1), fence::PlanError::InvalidTime),
        ] {
            let rows = [root(1, 0), root(2, 1), tail];
            assert_eq!(
                guard.plan(policy, NOW, &rows, |_| Some(FREE)).err(),
                Some(GuardError::Plan(PlanError::Fence(reason)))
            );
        }
        let missing = guard.plan(policy, NOW, &[root(1, 0), root(2, 1)], |row| {
            (row.target.message_id == 1).then_some(FREE)
        });
        assert_eq!(
            missing.err(),
            Some(GuardError::Plan(PlanError::MissingProtection))
        );
        assert_eq!(guard.last_secs, 0);
        Ok(())
    }

    #[test]
    fn clock_rejects_rollback_and_out_of_range_without_poisoning_scope() -> Result<(), GuardError> {
        let mut guard = ChannelRetentionGuard::new(CHANNEL, NOW - 1)?;
        let batch = guard.plan(POLICY, NOW, &[], |_| None)?;
        assert_eq!(batch.audit, AuditSummary::default());
        for now in [-1, i64::MIN, MAX_UTC_SECS + 1, i64::MAX] {
            assert_eq!(
                ChannelRetentionGuard::new(CHANNEL, now).err(),
                Some(GuardError::InvalidTime)
            );
            assert_eq!(
                guard.plan(POLICY, now, &[], |_| None).err(),
                Some(GuardError::InvalidTime)
            );
        }
        assert_eq!(
            guard.plan(POLICY, NOW - 1, &[], |_| None).err(),
            Some(GuardError::InvalidTime)
        );
        let retry = guard.plan(POLICY, NOW, &[root(1, 0)], |_| Some(FREE))?;
        assert_eq!(retry.audit.latest, 1);
        Ok(())
    }

    #[test]
    fn snapshot_and_batch_bounds_are_independent() -> Result<(), GuardError> {
        let mut guard = ChannelRetentionGuard::new(CHANNEL, 0)?;
        for batch_size in [0, MAX_BATCH_SIZE + 1, usize::MAX] {
            let policy = Policy {
                batch_size,
                ..POLICY
            };
            assert_eq!(
                guard.plan(policy, NOW, &[], |_| None).err(),
                Some(GuardError::Plan(PlanError::InvalidBatchSize))
            );
        }
        for keep_latest in [0, MAX_PURGE_ROWS + 1, usize::MAX] {
            let policy = Policy {
                keep_latest,
                ..POLICY
            };
            assert_eq!(
                guard.plan(policy, NOW, &[], |_| None).err(),
                Some(GuardError::InvalidLatestCount)
            );
        }
        let mut rows: Vec<_> = (1..=MAX_PURGE_ROWS)
            .map(|id| root(id as i64, id as i64))
            .collect();
        let batch = guard.plan(POLICY, MAX_UTC_SECS, &rows, |_| Some(FREE))?;
        assert_eq!(batch.targets.len(), MAX_BATCH_SIZE);
        assert_eq!(batch.audit.deferred, MAX_PURGE_ROWS - 1 - MAX_BATCH_SIZE);
        rows.push(root(1, 1));
        assert_eq!(
            guard.plan(POLICY, MAX_UTC_SECS, &rows, |_| None).err(),
            Some(GuardError::Plan(PlanError::TooManyRows))
        );
        Ok(())
    }
}
