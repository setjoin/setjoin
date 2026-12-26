//! Read-only purge preview for one trusted channel snapshot. Supply current
//! legal and litigation/case holds at every scope. Missing or incomplete hold
//! evidence is None. Historical edit-ledger flags cannot establish clearance.
//! The applying transaction must recheck scope, versions, policy, holds and
//! thread dependencies. This preview neither changes nor exposes edit history.
#![forbid(unsafe_code)]

use crate::{
    chat_lifecycle_facade::MAX_PURGE_ROWS, message_edit_ledger::MessageKey,
    retention_purge_plan::Holds, thread_summary::Parent,
};
use std::collections::HashMap;

#[derive(Clone, Copy)]
pub struct ChannelPolicy {
    pub tenant_id: i64,
    pub channel_id: i64,
    /// Enabled, effective tenant default for this conversation kind.
    pub tenant_days: Option<i32>,
    /// An explicit channel override replaces the default in either direction.
    pub channel_days: Option<i32>,
    /// GxP retention is a preservation floor and never authorizes expiry.
    pub is_gxp: bool,
    pub tenant_holds: Option<Holds>,
    pub channel_holds: Option<Holds>,
}

#[derive(Clone, Copy)]
pub struct Message {
    pub tenant_id: i64,
    pub target: MessageKey,
    pub seq: i64,
    pub created_at_secs: i64,
    pub holds: Option<Holds>,
    pub tombstoned: bool,
    pub parent: Parent,
    /// For roots, include live replies outside this batch and hidden from
    /// members. None means absence cannot be established. Replies are leaves.
    pub has_live_replies: Option<bool>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    ActiveHold,
    UnknownHold,
    Retain,
    UnknownReplies,
    KeepTombstone,
    /// Remove expired content but retain the thread root's identity.
    Tombstone,
    /// Eligible for full removal, including an unreferenced expired marker.
    Purge,
}

pub struct Decision<'a> {
    pub message: &'a Message,
    pub action: Action,
}

/// The only projection intended for audit. Each row contributes to one bucket.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AuditCounts {
    pub evaluated: usize,
    pub active_hold: usize,
    pub unknown_hold: usize,
    pub retained: usize,
    pub unknown_replies: usize,
    pub kept_tombstones: usize,
    pub to_tombstone: usize,
    pub to_purge: usize,
}

pub struct PurgePlan<'a> {
    /// Exact, versioned decisions ordered by message ID.
    pub decisions: Vec<Decision<'a>>,
    pub audit: AuditCounts,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanError {
    TooManyRows,
    InvalidScope,
    InvalidRetention,
    InvalidTime,
    InvalidMessage,
    DuplicateMessage,
    InvalidThread,
    AllocationFailed,
    CountOverflow,
}

impl ChannelPolicy {
    fn cutoff(self, now_secs: i64) -> Result<Option<i64>, PlanError> {
        if self.tenant_id <= 0 || self.channel_id <= 0 {
            return Err(PlanError::InvalidScope);
        }
        if now_secs < 0 {
            return Err(PlanError::InvalidTime);
        }
        if self.tenant_days.is_some_and(|days| days <= 0)
            || self.channel_days.is_some_and(|days| days <= 0)
        {
            return Err(PlanError::InvalidRetention);
        }
        let Some(days) = self.channel_days.or(self.tenant_days) else {
            return Ok(None);
        };
        if self.is_gxp {
            return Ok(None);
        }
        i64::from(days)
            .checked_mul(86_400)
            .and_then(|seconds| now_secs.checked_sub(seconds))
            .map(Some)
            .ok_or(PlanError::InvalidTime)
    }
}

fn evaluate(
    policy: ChannelPolicy,
    cutoff: Option<i64>,
    message: &Message,
    live_reply_in_batch: bool,
) -> Action {
    let holds = [policy.tenant_holds, policy.channel_holds, message.holds];
    if holds.iter().flatten().any(|h| h.legal || h.litigation) {
        return Action::ActiveHold;
    }
    if holds.iter().any(Option::is_none) {
        return Action::UnknownHold;
    }
    if cutoff.is_none_or(|limit| message.created_at_secs > limit) {
        return Action::Retain;
    }
    if live_reply_in_batch || message.has_live_replies == Some(true) {
        return if message.tombstoned {
            Action::KeepTombstone
        } else {
            Action::Tombstone
        };
    }
    if message.parent == Parent::Root && message.has_live_replies.is_none() {
        return Action::UnknownReplies;
    }
    Action::Purge
}

impl AuditCounts {
    fn record(&mut self, action: Action) -> Result<(), PlanError> {
        let count = match action {
            Action::ActiveHold => &mut self.active_hold,
            Action::UnknownHold => &mut self.unknown_hold,
            Action::Retain => &mut self.retained,
            Action::UnknownReplies => &mut self.unknown_replies,
            Action::KeepTombstone => &mut self.kept_tombstones,
            Action::Tombstone => &mut self.to_tombstone,
            Action::Purge => &mut self.to_purge,
        };
        *count = count.checked_add(1).ok_or(PlanError::CountOverflow)?;
        Ok(())
    }
}

/// Expiry is inclusive at creation plus the effective number of 24-hour days
/// in Unix seconds. No window means indefinite retention. A live reply still
/// protects its root when both are due, until a fresh snapshot proves removal.
pub fn plan_purge(
    policy: ChannelPolicy,
    now_secs: i64,
    messages: &[Message],
) -> Result<PurgePlan<'_>, PlanError> {
    if messages.len() > MAX_PURGE_ROWS {
        return Err(PlanError::TooManyRows);
    }
    let cutoff = policy.cutoff(now_secs)?;
    // Index even deleted replies to detect nested threads. Never infer that
    // a root has no live replies from a partial page.
    let mut parents = HashMap::new();
    parents
        .try_reserve(messages.len())
        .map_err(|_| PlanError::AllocationFailed)?;
    for message in messages {
        if message.tenant_id != policy.tenant_id || message.target.channel_id != policy.channel_id {
            return Err(PlanError::InvalidScope);
        }
        if message.target.message_id <= 0 || message.seq <= 0 {
            return Err(PlanError::InvalidMessage);
        }
        if !(0..=now_secs).contains(&message.created_at_secs) {
            return Err(PlanError::InvalidTime);
        }
        match message.parent {
            Parent::Root => {}
            Parent::ReplyTo(id) if id > 0 && id != message.target.message_id => {
                *parents.entry(id).or_insert(false) |= !message.tombstoned;
            }
            _ => return Err(PlanError::InvalidThread),
        }
    }

    let mut decisions = Vec::new();
    decisions
        .try_reserve_exact(messages.len())
        .map_err(|_| PlanError::AllocationFailed)?;
    let mut audit = AuditCounts {
        evaluated: messages.len(),
        ..AuditCounts::default()
    };
    for message in messages {
        let replies = parents.get(&message.target.message_id);
        if message.parent != Parent::Root
            && (replies.is_some() || message.has_live_replies == Some(true))
        {
            return Err(PlanError::InvalidThread);
        }
        let action = evaluate(policy, cutoff, message, replies == Some(&true));
        audit.record(action)?;
        decisions.push(Decision { message, action });
    }
    decisions.sort_unstable_by_key(|d| d.message.target.message_id);
    if decisions
        .chunk_by(|a, b| a.message.target.message_id == b.message.target.message_id)
        .any(|rows| rows.len() > 1)
    {
        return Err(PlanError::DuplicateMessage);
    }
    Ok(PurgePlan { decisions, audit })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLEAR: Holds = Holds {
        legal: false,
        litigation: false,
    };
    const LEGAL: Holds = Holds {
        legal: true,
        ..CLEAR
    };
    const POLICY: ChannelPolicy = ChannelPolicy {
        tenant_id: 19,
        channel_id: 71,
        tenant_days: Some(2),
        channel_days: None,
        is_gxp: false,
        tenant_holds: Some(CLEAR),
        channel_holds: Some(CLEAR),
    };
    const DUE: i64 = 172_900;

    fn root(id: i64) -> Message {
        Message {
            tenant_id: POLICY.tenant_id,
            target: MessageKey {
                channel_id: POLICY.channel_id,
                message_id: id,
            },
            seq: id,
            created_at_secs: 100,
            holds: Some(CLEAR),
            tombstoned: false,
            parent: Parent::Root,
            has_live_replies: Some(false),
        }
    }

    fn reply(id: i64, parent: i64) -> Message {
        Message {
            parent: Parent::ReplyTo(parent),
            has_live_replies: None,
            ..root(id)
        }
    }

    fn action(policy: ChannelPolicy, now: i64, row: Message) -> Result<Action, PlanError> {
        let rows = [row];
        let plan = plan_purge(policy, now, &rows)?;
        assert_eq!(plan.decisions.len(), 1);
        Ok(plan.decisions[0].action)
    }

    #[test]
    fn channel_override_and_inclusive_creation_deadline() -> Result<(), PlanError> {
        for (channel_days, deadline) in [(None, DUE), (Some(1), 86_500), (Some(3), 259_300)] {
            let policy = ChannelPolicy {
                channel_days,
                ..POLICY
            };
            assert_eq!(action(policy, deadline - 1, root(1))?, Action::Retain);
            assert_eq!(action(policy, deadline, root(1))?, Action::Purge);
        }
        for policy in [
            ChannelPolicy {
                tenant_days: None,
                ..POLICY
            },
            ChannelPolicy {
                is_gxp: true,
                channel_days: Some(1),
                ..POLICY
            },
        ] {
            assert_eq!(action(policy, i64::MAX, root(1))?, Action::Retain);
        }
        let recent = Message {
            created_at_secs: i64::MAX,
            ..root(1)
        };
        assert_eq!(action(POLICY, i64::MAX, recent)?, Action::Retain);
        Ok(())
    }

    #[test]
    fn every_scope_vetoes_both_purge_and_tombstoning() -> Result<(), PlanError> {
        for (holds, expected) in [
            (None, Action::UnknownHold),
            (Some(LEGAL), Action::ActiveHold),
            (
                Some(Holds {
                    litigation: true,
                    ..CLEAR
                }),
                Action::ActiveHold,
            ),
        ] {
            let tenant = ChannelPolicy {
                tenant_holds: holds,
                ..POLICY
            };
            let channel = ChannelPolicy {
                channel_holds: holds,
                ..POLICY
            };
            for row in [
                root(1),
                Message {
                    has_live_replies: Some(true),
                    ..root(2)
                },
                Message {
                    tombstoned: true,
                    ..root(3)
                },
            ] {
                assert_eq!(action(tenant, DUE, row)?, expected);
                assert_eq!(action(channel, DUE, row)?, expected);
                assert_eq!(action(POLICY, DUE, Message { holds, ..row })?, expected);
            }
        }
        let unknown = ChannelPolicy {
            tenant_holds: None,
            ..POLICY
        };
        let held = Message {
            holds: Some(LEGAL),
            ..root(1)
        };
        assert_eq!(action(unknown, 100, held)?, Action::ActiveHold);
        Ok(())
    }

    #[test]
    fn live_reply_protects_root_until_a_fresh_snapshot() -> Result<(), PlanError> {
        let marker = Message {
            tombstoned: true,
            ..root(1)
        };
        let deleted = Message {
            tombstoned: true,
            ..reply(3, 1)
        };
        let mut rows = [marker, reply(2, 1), deleted];
        for _ in 0..2 {
            let plan = plan_purge(POLICY, DUE, &rows)?;
            assert!(plan
                .decisions
                .iter()
                .map(|d| (d.message.seq, d.action))
                .eq([
                    (1, Action::KeepTombstone),
                    (2, Action::Purge),
                    (3, Action::Purge),
                ]));
            rows.reverse();
        }
        let rows = [marker, deleted];
        assert_eq!(plan_purge(POLICY, DUE, &rows)?.audit.to_purge, 2);
        Ok(())
    }

    #[test]
    fn mixed_page_audits_only_exclusive_counts() -> Result<(), PlanError> {
        let rows = [
            root(10001),
            Message {
                holds: Some(LEGAL),
                ..reply(10002, 10001)
            },
            Message {
                holds: None,
                ..root(10003)
            },
            Message {
                created_at_secs: DUE,
                ..reply(10004, 10001)
            },
            Message {
                has_live_replies: None,
                ..root(10005)
            },
            Message {
                has_live_replies: Some(true),
                tombstoned: true,
                ..root(10006)
            },
            root(10007),
        ];
        let plan = plan_purge(POLICY, DUE, &rows)?;
        assert_eq!(
            plan.audit,
            AuditCounts {
                evaluated: 7,
                active_hold: 1,
                unknown_hold: 1,
                retained: 1,
                unknown_replies: 1,
                kept_tombstones: 1,
                to_tombstone: 1,
                to_purge: 1,
            }
        );
        assert_eq!(plan.decisions[0].action, Action::Tombstone);
        assert_eq!(plan.decisions[4].action, Action::UnknownReplies);
        assert_eq!(plan.decisions[5].action, Action::KeepTombstone);
        assert_eq!(plan.decisions[6].action, Action::Purge);
        Ok(())
    }

    #[test]
    fn invalid_snapshots_never_return_partial_plans() {
        for (row, error) in [
            (
                Message {
                    tenant_id: 20,
                    ..root(2)
                },
                PlanError::InvalidScope,
            ),
            (
                Message {
                    target: MessageKey {
                        channel_id: 72,
                        message_id: 2,
                    },
                    ..root(2)
                },
                PlanError::InvalidScope,
            ),
            (root(0), PlanError::InvalidMessage),
            (Message { seq: 0, ..root(2) }, PlanError::InvalidMessage),
            (
                Message {
                    created_at_secs: -1,
                    ..root(2)
                },
                PlanError::InvalidTime,
            ),
            (
                Message {
                    created_at_secs: DUE + 1,
                    ..root(2)
                },
                PlanError::InvalidTime,
            ),
            (
                Message {
                    holds: Some(LEGAL),
                    ..root(1)
                },
                PlanError::DuplicateMessage,
            ),
            (
                Message {
                    parent: Parent::Unavailable,
                    ..root(2)
                },
                PlanError::InvalidThread,
            ),
            (reply(2, 2), PlanError::InvalidThread),
            (reply(2, 0), PlanError::InvalidThread),
        ] {
            for rows in [[root(1), row], [row, root(1)]] {
                assert_eq!(plan_purge(POLICY, DUE, &rows).err(), Some(error));
            }
        }
        let nested = [root(1), reply(2, 1), reply(3, 2)];
        assert_eq!(
            plan_purge(POLICY, DUE, &nested).err(),
            Some(PlanError::InvalidThread)
        );
    }

    #[test]
    fn validate_policy_clock_and_batch_bounds() -> Result<(), PlanError> {
        for policy in [
            ChannelPolicy {
                tenant_days: Some(0),
                channel_days: Some(1),
                ..POLICY
            },
            ChannelPolicy {
                channel_days: Some(-1),
                ..POLICY
            },
        ] {
            assert_eq!(
                action(policy, DUE, root(1)),
                Err(PlanError::InvalidRetention)
            );
        }
        assert_eq!(
            action(POLICY, i64::MIN, root(1)),
            Err(PlanError::InvalidTime)
        );
        assert_eq!(plan_purge(POLICY, DUE, &[])?.audit, AuditCounts::default());
        let mut rows: Vec<_> = (1..=MAX_PURGE_ROWS).map(|id| root(id as i64)).collect();
        assert_eq!(
            plan_purge(POLICY, DUE, &rows)?.audit.to_purge,
            MAX_PURGE_ROWS
        );
        rows.push(root(1));
        assert_eq!(
            plan_purge(POLICY, DUE, &rows).err(),
            Some(PlanError::TooManyRows)
        );
        Ok(())
    }
}
