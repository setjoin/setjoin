//! Pure retention previews. [plan_purge] predicts offline tombstones only.
//! Use [plan_purge_batches] for tenant-scoped removal candidates. A writer
//! must recheck authorization, scope, versions, policy, thread dependencies,
//! holds, exports and compliance pins in the applying transaction.
#![forbid(unsafe_code)]

use crate::{
    chat_lifecycle_facade::MAX_PURGE_ROWS, retention_purge_fence as fence, thread_summary::Parent,
};
use std::collections::HashSet;
use std::num::NonZeroUsize;

const SECONDS_PER_DAY: i64 = 86_400;
pub const MAX_BATCH_SIZE: usize = 512;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConversationKind {
    Channel,
    DirectMessage,
}

/// Supply the shortest active duration within each organization policy tier.
/// Missing durations inherit. With no applicable duration, keep indefinitely.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RetentionPolicy {
    pub org_days: Option<i64>,
    pub channel_days: Option<i64>,
    pub dm_days: Option<i64>,
    pub preserve_pinned: bool,
}

/// Each flag covers any active hold of that kind in the indicated scope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Holds {
    pub legal: bool,
    pub litigation: bool,
}

impl Holds {
    fn active(self) -> bool {
        self.legal || self.litigation
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Conversation {
    pub id: i64,
    pub kind: ConversationKind,
    pub override_days: Option<i64>,
    /// Include organization-wide and conversation-wide holds here.
    pub holds: Holds,
    /// GxP retention is a minimum preservation period, never an expiry.
    pub is_gxp: bool,
    pub change_seq: i64,
    pub last_purged_seq: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Message {
    pub conversation_id: i64,
    pub id: i64,
    pub seq: i64,
    pub created_at_secs: i64,
    pub pinned: bool,
    pub tombstoned: bool,
    pub holds: Holds,
}

/// Keep the original identity and version. Chat offline sync gives deletion
/// priority on a tie and ignores this marker if a newer version has arrived.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tombstone {
    pub id: i64,
    pub seq: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PurgePlan {
    /// Exact targets in (sequence, ID) order. Gaps can contain protected rows.
    pub tombstones: Vec<Tombstone>,
    /// Purge history only. Never use this as a read or replay cursor.
    pub last_purged_seq: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanError {
    TooManyRows,
    AllocationFailed,
    InvalidConversation,
    InvalidRetentionDays,
    TimestampOverflow,
    InvalidMessage,
    DuplicateMessageId,
    InvalidBatchSize,
    MissingProtection,
    Fence(fence::PlanError),
}

/// Follow Chat's explicit override order, even when the override is longer
/// than the default. A conversation override wins over its kind, then the
/// organization fallback. Holds at either scope always veto expiry.
///
/// Times are Unix seconds. Expiry includes the exact end of the last 24-hour
/// day. Only current versions from this snapshot are accepted. Tombstoning
/// leaves every member's read position intact, including across unread gaps.
pub fn plan_purge(
    conversation: Conversation,
    policy: RetentionPolicy,
    now_secs: i64,
    messages: &[Message],
) -> Result<PurgePlan, PlanError> {
    if messages.len() > MAX_PURGE_ROWS {
        return Err(PlanError::TooManyRows);
    }
    if conversation.id <= 0
        || !(0..=conversation.change_seq).contains(&conversation.last_purged_seq)
    {
        return Err(PlanError::InvalidConversation);
    }
    let mut plan = PurgePlan {
        tombstones: Vec::new(),
        last_purged_seq: conversation.last_purged_seq,
    };
    if conversation.holds.active() || conversation.is_gxp {
        return Ok(plan);
    }

    let kind_days = match conversation.kind {
        ConversationKind::Channel => policy.channel_days,
        ConversationKind::DirectMessage => policy.dm_days,
    };
    let Some(days) = conversation.override_days.or(kind_days).or(policy.org_days) else {
        return Ok(plan);
    };
    if days <= 0 {
        return Err(PlanError::InvalidRetentionDays);
    }
    let cutoff = days
        .checked_mul(SECONDS_PER_DAY)
        .and_then(|duration| now_secs.checked_sub(duration))
        .ok_or(PlanError::TimestampOverflow)?;

    let mut seen = HashSet::new();
    seen.try_reserve(messages.len())
        .map_err(|_| PlanError::AllocationFailed)?;
    plan.tombstones
        .try_reserve_exact(messages.len())
        .map_err(|_| PlanError::AllocationFailed)?;
    for message in messages {
        if message.conversation_id != conversation.id
            || message.id <= 0
            || !(1..=conversation.change_seq).contains(&message.seq)
        {
            return Err(PlanError::InvalidMessage);
        }
        // Reject ambiguous snapshots even if only one copy carries a hold.
        if !seen.insert(message.id) {
            return Err(PlanError::DuplicateMessageId);
        }
        if message.holds.active()
            || message.tombstoned
            || (policy.preserve_pinned && message.pinned)
            || message.created_at_secs > cutoff
        {
            continue;
        }
        plan.tombstones.push(Tombstone {
            id: message.id,
            seq: message.seq,
        });
        plan.last_purged_seq = plan.last_purged_seq.max(message.seq);
    }
    plan.tombstones.sort_unstable_by_key(|t| (t.seq, t.id));
    Ok(plan)
}

/// Current server evidence for this exact message and its entire thread.
/// Include active bundles and compliance pins outside the supplied page.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Protections {
    pub in_active_export: bool,
    pub compliance_thread_pinned: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PurgeTarget {
    pub id: i64,
    pub seq: i64,
    pub thread_root_id: i64,
}

#[derive(Debug, Eq, PartialEq)]
pub struct PurgeBatch<'a> {
    pub tenant_id: i64,
    pub channel_id: i64,
    pub targets: &'a [PurgeTarget],
}

pub struct BatchPlan {
    tenant_id: i64,
    channel_id: i64,
    batch_size: NonZeroUsize,
    targets: Vec<PurgeTarget>,
}

impl BatchPlan {
    /// Nonempty batches in ascending message ID order. Protected gaps are
    /// significant. Only the exact versions listed here are candidates.
    pub fn batches(&self) -> impl ExactSizeIterator<Item = PurgeBatch<'_>> {
        self.targets
            .chunks(self.batch_size.get())
            .map(|targets| PurgeBatch {
                tenant_id: self.tenant_id,
                channel_id: self.channel_id,
                targets,
            })
    }
}

/// Supply a trusted tenant/channel policy, UTC Unix seconds and one consistent
/// snapshot of at most [MAX_PURGE_ROWS] rows. The fence validates the complete
/// page and applies inclusive 24-hour retention days. Only full removal
/// decisions can enter a batch of size 1 through [MAX_BATCH_SIZE].
///
/// Return None from `protections` if either fact is unknown. Check even held,
/// deleted and recent rows because a pin on any row protects the whole thread.
pub fn plan_purge_batches(
    policy: fence::ChannelPolicy,
    now_secs: i64,
    batch_size: usize,
    messages: &[fence::Message],
    mut protections: impl FnMut(&fence::Message) -> Option<Protections>,
) -> Result<BatchPlan, PlanError> {
    let batch_size = NonZeroUsize::new(batch_size)
        .filter(|size| size.get() <= MAX_BATCH_SIZE)
        .ok_or(PlanError::InvalidBatchSize)?;
    let preview = fence::plan_purge(policy, now_secs, messages).map_err(PlanError::Fence)?;
    let mut pinned_threads = HashSet::new();
    pinned_threads
        .try_reserve(messages.len())
        .map_err(|_| PlanError::AllocationFailed)?;
    let mut targets = Vec::new();
    targets
        .try_reserve_exact(preview.audit.to_purge)
        .map_err(|_| PlanError::AllocationFailed)?;
    for decision in preview.decisions {
        let row = decision.message;
        let id = row.target.message_id;
        let thread_root_id = match row.parent {
            Parent::Root => id,
            Parent::ReplyTo(root) => root,
            Parent::Unavailable => return Err(PlanError::Fence(fence::PlanError::InvalidThread)),
        };
        let protection = protections(row).ok_or(PlanError::MissingProtection)?;
        if protection.compliance_thread_pinned {
            pinned_threads.insert(thread_root_id);
        }
        if decision.action == fence::Action::Purge && !protection.in_active_export {
            targets.push(PurgeTarget {
                id,
                seq: row.seq,
                thread_root_id,
            });
        }
    }
    // A later sibling can veto an earlier candidate, even across batch boundaries.
    targets.retain(|target| !pinned_threads.contains(&target.thread_root_id));
    Ok(BatchPlan {
        tenant_id: policy.tenant_id,
        channel_id: policy.channel_id,
        batch_size,
        targets,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLEAR: Holds = Holds {
        legal: false,
        litigation: false,
    };
    const CHANNEL: Conversation = Conversation {
        id: 42,
        kind: ConversationKind::Channel,
        override_days: None,
        holds: CLEAR,
        is_gxp: false,
        change_seq: 20,
        last_purged_seq: 8,
    };
    const POLICY: RetentionPolicy = RetentionPolicy {
        org_days: Some(1),
        channel_days: None,
        dm_days: None,
        preserve_pinned: false,
    };

    fn message(id: i64, seq: i64) -> Message {
        Message {
            conversation_id: CHANNEL.id,
            id,
            seq,
            created_at_secs: 0,
            pinned: false,
            tombstoned: false,
            holds: CLEAR,
        }
    }

    const SCOPE: fence::ChannelPolicy = fence::ChannelPolicy {
        tenant_id: 7,
        channel_id: CHANNEL.id,
        tenant_days: Some(30),
        channel_days: Some(1),
        is_gxp: false,
        tenant_holds: Some(CLEAR),
        channel_holds: Some(CLEAR),
    };
    const UNPROTECTED: Protections = Protections {
        in_active_export: false,
        compliance_thread_pinned: false,
    };
    const DUE: i64 = 86_401;

    fn root(id: i64) -> fence::Message {
        fence::Message {
            tenant_id: SCOPE.tenant_id,
            target: crate::message_edit_ledger::MessageKey {
                channel_id: SCOPE.channel_id,
                message_id: id,
            },
            seq: 12,
            created_at_secs: 1,
            holds: Some(CLEAR),
            tombstoned: false,
            parent: Parent::Root,
            has_live_replies: Some(false),
        }
    }

    #[test]
    fn batches_are_scoped_sorted_and_split_after_filtering() -> Result<(), PlanError> {
        let mut rows = [root(9), root(4), root(8), root(2), root(6)];
        for _ in 0..2 {
            let plan = plan_purge_batches(SCOPE, DUE, 2, &rows, |row| {
                Some(Protections {
                    in_active_export: row.target.message_id == 4,
                    compliance_thread_pinned: row.target.message_id == 8,
                })
            })?;
            let target = |id| PurgeTarget {
                id,
                seq: 12,
                thread_root_id: id,
            };
            let mut batches = plan.batches();
            let first = [target(2), target(6)];
            let last = [target(9)];
            for expected in [first.as_slice(), last.as_slice()] {
                assert_eq!(
                    batches.next(),
                    Some(PurgeBatch {
                        tenant_id: SCOPE.tenant_id,
                        channel_id: SCOPE.channel_id,
                        targets: expected,
                    })
                );
            }
            assert_eq!(batches.next(), None);
            rows.reverse();
        }
        Ok(())
    }

    #[test]
    fn pin_on_deleted_reply_also_vetoes_removal_of_an_idle_root() -> Result<(), PlanError> {
        let marker = fence::Message {
            parent: Parent::ReplyTo(1),
            tombstoned: true,
            ..root(2)
        };
        let rows = [root(1), marker];
        let pinned = plan_purge_batches(SCOPE, DUE, 1, &rows, |row| {
            Some(Protections {
                compliance_thread_pinned: row.tombstoned,
                ..UNPROTECTED
            })
        })?;
        assert_eq!(pinned.batches().len(), 0);
        let released = plan_purge_batches(SCOPE, DUE, 1, &rows, |_| Some(UNPROTECTED))?;
        assert_eq!(released.batches().len(), 2);
        Ok(())
    }

    #[test]
    fn pin_on_root_or_late_held_reply_protects_every_sibling() -> Result<(), PlanError> {
        let reply = |id| fence::Message {
            parent: Parent::ReplyTo(1),
            has_live_replies: None,
            ..root(id)
        };
        let held = fence::Message {
            holds: Some(Holds {
                legal: true,
                ..CLEAR
            }),
            ..reply(5)
        };
        let rows = [reply(2), root(3), reply(4), root(1), held];
        for pin in [1, 5] {
            let plan = plan_purge_batches(SCOPE, DUE, 1, &rows, |row| {
                Some(Protections {
                    compliance_thread_pinned: row.target.message_id == pin,
                    ..UNPROTECTED
                })
            })?;
            assert_eq!(
                plan.targets,
                [PurgeTarget {
                    id: 3,
                    seq: 12,
                    thread_root_id: 3
                }]
            );
        }
        let released = plan_purge_batches(SCOPE, DUE, 1, &rows, |_| Some(UNPROTECTED))?;
        // The held reply stays and the live thread root can only be tombstoned.
        assert!(released.targets.iter().map(|t| t.id).eq([2, 3, 4]));
        Ok(())
    }

    #[test]
    fn batches_require_elapsed_utc_days_and_cleared_holds() -> Result<(), PlanError> {
        let count = |policy, now, row| {
            plan_purge_batches(policy, now, MAX_BATCH_SIZE, &[row], |_| Some(UNPROTECTED))
                .map(|plan| plan.batches().len())
        };
        assert_eq!(count(SCOPE, DUE - 1, root(1))?, 0);
        assert_eq!(count(SCOPE, DUE, root(1))?, 1);
        for holds in [
            None,
            Some(Holds {
                legal: true,
                ..CLEAR
            }),
            Some(Holds {
                litigation: true,
                ..CLEAR
            }),
        ] {
            let tenant = fence::ChannelPolicy {
                tenant_holds: holds,
                ..SCOPE
            };
            let channel = fence::ChannelPolicy {
                channel_holds: holds,
                ..SCOPE
            };
            let row = fence::Message { holds, ..root(1) };
            assert_eq!(count(tenant, DUE, root(1))?, 0);
            assert_eq!(count(channel, DUE, root(1))?, 0);
            assert_eq!(count(SCOPE, DUE, row)?, 0);
        }
        assert_eq!(
            count(SCOPE, i64::MIN, root(1)),
            Err(PlanError::Fence(fence::PlanError::InvalidTime))
        );
        let invalid = fence::ChannelPolicy {
            channel_days: Some(0),
            ..SCOPE
        };
        assert_eq!(
            count(invalid, DUE, root(1)),
            Err(PlanError::Fence(fence::PlanError::InvalidRetention))
        );
        Ok(())
    }

    #[test]
    fn no_batch_prefix_on_missing_evidence_foreign_rows_or_duplicates() {
        let rows = [root(1), root(2)];
        let missing = plan_purge_batches(SCOPE, DUE, 1, &rows, |row| {
            (row.target.message_id == 1).then_some(UNPROTECTED)
        });
        assert_eq!(missing.err(), Some(PlanError::MissingProtection));
        let foreign = fence::Message {
            tenant_id: 8,
            ..root(2)
        };
        for (last, error) in [
            (foreign, fence::PlanError::InvalidScope),
            (root(1), fence::PlanError::DuplicateMessage),
        ] {
            let result = plan_purge_batches(SCOPE, DUE, 1, &[root(1), last], |_| Some(UNPROTECTED));
            assert_eq!(result.err(), Some(PlanError::Fence(error)));
        }
    }

    #[test]
    fn snapshot_and_batch_limits_are_independent() -> Result<(), PlanError> {
        for size in [0, MAX_BATCH_SIZE + 1, usize::MAX] {
            assert_eq!(
                plan_purge_batches(SCOPE, DUE, size, &[], |_| Some(UNPROTECTED)).err(),
                Some(PlanError::InvalidBatchSize)
            );
        }
        let mut rows: Vec<_> = (1..=MAX_PURGE_ROWS)
            .rev()
            .map(|id| root(id as i64))
            .collect();
        let full = plan_purge_batches(SCOPE, DUE, MAX_BATCH_SIZE, &rows, |_| Some(UNPROTECTED))?;
        assert_eq!(
            full.batches().len(),
            MAX_PURGE_ROWS.div_ceil(MAX_BATCH_SIZE)
        );
        assert!(full.batches().all(|b| b.targets.len() <= MAX_BATCH_SIZE));
        assert_eq!(full.targets.len(), MAX_PURGE_ROWS);
        rows.push(root(1));
        assert_eq!(
            plan_purge_batches(SCOPE, DUE, 1, &rows, |_| Some(UNPROTECTED)).err(),
            Some(PlanError::Fence(fence::PlanError::TooManyRows))
        );
        let rows = vec![message(1, 1); MAX_PURGE_ROWS + 1];
        assert_eq!(
            plan_purge(CHANNEL, POLICY, DUE, &rows),
            Err(PlanError::TooManyRows)
        );
        Ok(())
    }

    #[test]
    fn explicit_override_then_matching_kind_then_org() {
        let rows = [message(7, 3)];
        let dm = Conversation {
            kind: ConversationKind::DirectMessage,
            ..CHANNEL
        };
        let policy = RetentionPolicy {
            channel_days: Some(3),
            dm_days: Some(2),
            ..POLICY
        };
        for (conversation, rules, expires_at) in [
            (CHANNEL, policy, 259_200_i64),
            (dm, policy, 172_800),
            (
                dm,
                RetentionPolicy {
                    dm_days: None,
                    ..policy
                },
                86_400,
            ),
            (
                Conversation {
                    override_days: Some(4),
                    ..dm
                },
                policy,
                345_600,
            ),
            (
                Conversation {
                    override_days: Some(1),
                    ..CHANNEL
                },
                policy,
                86_400,
            ),
        ] {
            let just_before = expires_at.checked_sub(1).unwrap();
            let before = plan_purge(conversation, rules, just_before, &rows).unwrap();
            assert!(before.tombstones.is_empty());
            let due = plan_purge(conversation, rules, expires_at, &rows).unwrap();
            assert_eq!(due.tombstones, [Tombstone { id: 7, seq: 3 }]);
        }
        let none = plan_purge(dm, RetentionPolicy::default(), i64::MAX, &rows).unwrap();
        assert!(none.tombstones.is_empty());
    }

    #[test]
    fn either_hold_vetoes_expiry_at_both_scopes() {
        for holds in [
            Holds {
                legal: true,
                ..CLEAR
            },
            Holds {
                litigation: true,
                ..CLEAR
            },
            Holds {
                legal: true,
                litigation: true,
            },
        ] {
            let conversation = Conversation {
                override_days: Some(1),
                holds,
                ..CHANNEL
            };
            let rows = [
                message(1, 15),
                Message {
                    holds,
                    ..message(2, 20)
                },
            ];
            let blocked = plan_purge(conversation, POLICY, i64::MAX, &rows).unwrap();
            assert!(blocked.tombstones.is_empty());
            assert_eq!(blocked.last_purged_seq, 8);

            let partial = plan_purge(CHANNEL, POLICY, i64::MAX, &rows).unwrap();
            assert_eq!(partial.tombstones, [Tombstone { id: 1, seq: 15 }]);
            assert_eq!(partial.last_purged_seq, 15);
        }
    }

    #[test]
    fn gxp_floor_never_expires() {
        let gxp = Conversation {
            is_gxp: true,
            override_days: Some(1),
            ..CHANNEL
        };
        let plan = plan_purge(gxp, POLICY, i64::MAX, &[message(1, 20)]).unwrap();
        assert!(plan.tombstones.is_empty());
        assert_eq!(plan.last_purged_seq, 8);
    }

    #[test]
    fn sparse_tombstones_preserve_identity_and_never_rewind_purge_history() {
        let mut rows = [
            Message {
                pinned: true,
                ..message(4, 20)
            },
            message(1, 7),
            Message {
                tombstoned: true,
                ..message(2, 5)
            },
            message(9, 2),
            Message {
                created_at_secs: i64::MAX,
                ..message(8, 10)
            },
        ];
        let preserve = RetentionPolicy {
            preserve_pinned: true,
            ..POLICY
        };
        let plan = plan_purge(CHANNEL, preserve, 86_400, &rows).unwrap();
        assert_eq!(
            plan.tombstones,
            [Tombstone { id: 9, seq: 2 }, Tombstone { id: 1, seq: 7 }]
        );
        assert_eq!(plan.last_purged_seq, 8);
        rows.reverse();
        assert_eq!(plan_purge(CHANNEL, preserve, 86_400, &rows), Ok(plan));
        let unpinned = plan_purge(CHANNEL, POLICY, 86_400, &rows).unwrap();
        assert_eq!(
            unpinned.tombstones.last(),
            Some(&Tombstone { id: 4, seq: 20 })
        );
        assert_eq!(unpinned.last_purged_seq, 20);
    }

    #[test]
    fn invalid_duration_and_timestamp_overflow_never_produce_targets() {
        let rows = [Message {
            created_at_secs: i64::MIN,
            ..message(1, 1)
        }];
        for (days, now, error) in [
            (0, 0, PlanError::InvalidRetentionDays),
            (-1, 0, PlanError::InvalidRetentionDays),
            (i64::MAX, 0, PlanError::TimestampOverflow),
            (1, i64::MIN, PlanError::TimestampOverflow),
        ] {
            let conversation = Conversation {
                override_days: Some(days),
                ..CHANNEL
            };
            assert_eq!(plan_purge(conversation, POLICY, now, &rows), Err(error));
        }
        let now = i64::MIN.checked_add(86_400).unwrap();
        let earliest = plan_purge(CHANNEL, POLICY, now, &rows).unwrap();
        assert_eq!(earliest.tombstones, [Tombstone { id: 1, seq: 1 }]);
    }

    #[test]
    fn reject_conflicting_or_out_of_snapshot_rows_without_partial_results() {
        let first = message(1, 4);
        let held = Message {
            holds: Holds {
                legal: true,
                ..CLEAR
            },
            ..first
        };
        for rows in [[first, held], [held, first]] {
            assert_eq!(
                plan_purge(CHANNEL, POLICY, 86_400, &rows),
                Err(PlanError::DuplicateMessageId)
            );
        }
        for invalid in [
            message(0, 2),
            message(2, 0),
            message(2, 21),
            Message {
                conversation_id: 99,
                ..message(2, 5)
            },
        ] {
            assert_eq!(
                plan_purge(CHANNEL, POLICY, 86_400, &[first, invalid]),
                Err(PlanError::InvalidMessage)
            );
        }
        let invalid = Conversation {
            change_seq: 7,
            ..CHANNEL
        };
        assert_eq!(
            plan_purge(invalid, POLICY, 86_400, &[]),
            Err(PlanError::InvalidConversation)
        );
    }
}
