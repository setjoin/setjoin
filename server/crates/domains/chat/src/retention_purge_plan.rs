//! Pure expiry preview for one channel or DM snapshot. The caller supplies
//! current holds and enabled, already effective policies. A writer must recheck
//! holds and message versions in the transaction that applies any purge.
#![forbid(unsafe_code)]

use std::collections::HashSet;

const SECONDS_PER_DAY: i64 = 86_400;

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
    InvalidConversation,
    InvalidRetentionDays,
    TimestampOverflow,
    InvalidMessage,
    DuplicateMessageId,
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
