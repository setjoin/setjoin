//! G06/G21 Stage B (#1175, #1153). Filter member history and independently
//! fence retention previews. Use fresh server snapshots serialized with grant
//! changes. A case can preserve content but never grants member read access.
#![forbid(unsafe_code)]

use crate::{
    channel_retention_guard::{ChannelRetentionGuard, MessageProtection, Policy, PurgeBatch},
    collaboration_guard::{
        Action, Audience, Binding, Channel, CollaborationGuard, Denied, Principal, Session,
    },
    reaction_pin_policy,
    retention_purge_fence::Message,
    retention_purge_plan::Holds,
};
use std::fmt;

/// Trusted membership snapshot. Generation one is the first admission.
/// Advance the generation on every rejoin and discard the previous window.
#[derive(Clone, Copy)]
pub struct JoinWindow {
    pub binding: Binding,
    /// Exclusive channel high-water mark at admission. Zero for an empty channel.
    pub join_floor_seq: i64,
    pub change_seq: i64,
    /// Explicit first-admission grant from this inclusive sequence through
    /// the join watermark. Omit unless granted to this exact binding.
    pub pre_join_from_seq: Option<i64>,
}

impl fmt::Debug for JoinWindow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JoinWindow([redacted])")
    }
}

#[derive(Clone, Copy)]
pub struct HistoryRow {
    pub channel: Channel,
    pub message_id: i64,
    /// Immutable creation sequence, even after a later edit or replay.
    pub created_seq: i64,
    pub audience: Audience,
    /// Positive member projection. Omit evidence-only copies and deleted bodies.
    pub member_visible: bool,
}

/// Filter before pagination, search, summaries and offline replay. Apply the
/// same check independently to referenced messages, thread roots and attachment
/// sources. The live session's audience and history floor always apply.
pub fn filter_history<'a>(
    guard: &'a CollaborationGuard,
    session: &'a Session,
    binding: Binding,
    window: Option<JoinWindow>,
    rows: &'a [HistoryRow],
) -> impl Iterator<Item = &'a HistoryRow> + 'a {
    let window = window.filter(|w| {
        w.binding == binding
            && (0..=w.change_seq).contains(&w.join_floor_seq)
            && w.pre_join_from_seq.is_none_or(|start| {
                binding.membership_generation == 1 && (1..=w.join_floor_seq).contains(&start)
            })
    });
    rows.iter().filter(move |row| {
        let Some(window) = window else {
            return false;
        };
        let sequence = row.created_seq;
        row.channel == binding.channel
            && row.message_id > 0
            && row.member_visible
            && (1..=window.change_seq).contains(&sequence)
            && (sequence > window.join_floor_seq
                || window
                    .pre_join_from_seq
                    .is_some_and(|start| sequence >= start))
            && guard
                .authorize(
                    session,
                    binding,
                    Action::ReadText {
                        audience: row.audience,
                        sequence,
                    },
                )
                .is_ok()
    })
}

/// Verified operator and exact case revision for the requested channel.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CaseBinding {
    pub channel: Channel,
    pub actor: Principal,
    pub case_id: i64,
    pub case_generation: i64,
}

impl fmt::Debug for CaseBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CaseBinding([redacted])")
    }
}

/// Supply only after current compliance management and case authorization.
/// Load the policy and rows under this same owner and channel generation.
pub struct CaseReview<'a> {
    pub binding: CaseBinding,
    /// Aggregate all applicable cases, including other cases covering these
    /// rows. Missing or incomplete evidence is None.
    pub case_holds: Option<Holds>,
    pub policy: Policy,
    pub messages: &'a [Message],
}

/// Keep one fence per channel incarnation across cases. Restore the last
/// successful UTC observation on reload, including after ownership changes.
pub struct CaseFence {
    channel: Channel,
    retention: ChannelRetentionGuard,
}

impl CaseFence {
    pub fn new(channel: Channel, last_secs: i64) -> Result<Self, Denied> {
        if channel.owner.org_id <= 0 || channel.owner.user_id <= 0 || channel.generation <= 0 {
            return Err(Denied);
        }
        let scope = reaction_pin_policy::Channel {
            tenant_id: channel.owner.tenant_id,
            channel_id: channel.channel_id,
        };
        let retention = ChannelRetentionGuard::new(scope, last_secs).map_err(|_| Denied)?;
        Ok(Self { channel, retention })
    }

    /// Preview only. Pass None for missing or revoked authority. Recheck the
    /// binding, holds, policy and exact target versions under lock at deletion.
    pub fn plan(
        &mut self,
        expected: CaseBinding,
        current: Option<CaseReview<'_>>,
        now_secs: i64,
        protection: impl FnMut(&Message) -> Option<MessageProtection>,
    ) -> Result<PurgeBatch, Denied> {
        let review = current.ok_or(Denied)?;
        if expected.channel != self.channel
            || expected.actor.tenant_id != self.channel.owner.tenant_id
            || expected.actor.org_id != self.channel.owner.org_id
            || expected.actor.user_id <= 0
            || expected.case_id <= 0
            || expected.case_generation <= 0
            || review.binding != expected
        {
            return Err(Denied);
        }
        let holds = review.case_holds.ok_or(Denied)?;
        if holds.legal || holds.litigation {
            return Err(Denied);
        }
        self.retention
            .plan(review.policy, now_secs, review.messages, protection)
            .map_err(|_| Denied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        collaboration_guard::{Access, Membership, Sharing},
        message_edit_ledger::MessageKey,
        retention_purge_fence::ChannelPolicy,
        retention_purge_plan::{Protections, PurgeTarget},
        thread_summary::Parent,
    };

    const OWNER: Principal = Principal {
        tenant_id: 11,
        org_id: 22,
        user_id: 33,
    };
    const CHANNEL: Channel = Channel {
        owner: OWNER,
        channel_id: 44,
        generation: 5,
    };
    const MEMBER: Binding = Binding {
        channel: CHANNEL,
        actor: Principal {
            user_id: 55,
            ..OWNER
        },
        membership_generation: 1,
    };
    const WINDOW: JoinWindow = JoinWindow {
        binding: MEMBER,
        join_floor_seq: 7,
        change_seq: 10,
        pre_join_from_seq: None,
    };

    fn session_for(binding: Binding, floor: i64) -> Result<(CollaborationGuard, Session), Denied> {
        let owner = Membership {
            binding: Binding {
                actor: OWNER,
                ..MEMBER
            },
            access: Access::Post,
            history_floor: 0,
        };
        let member = Membership {
            binding,
            access: Access::ReadOnly,
            history_floor: floor,
        };
        let mut guard = CollaborationGuard::new(CHANNEL, Sharing::Internal, &[owner, member])?;
        let session = guard.admit(binding)?;
        Ok((guard, session))
    }

    fn row(created_seq: i64) -> HistoryRow {
        HistoryRow {
            channel: CHANNEL,
            message_id: 100,
            created_seq,
            audience: Audience::Internal,
            member_visible: true,
        }
    }

    #[test]
    fn join_is_exclusive_and_first_grant_is_bounded_by_live_access() -> Result<(), Denied> {
        let (guard, session) = session_for(MEMBER, 0)?;
        let rows = [10, 7, 8, 5, 4, 11].map(|seq| HistoryRow {
            message_id: 100 - seq,
            ..row(seq)
        });
        let granted = JoinWindow {
            pre_join_from_seq: Some(5),
            ..WINDOW
        };
        let visible = |guard: &CollaborationGuard, session: &Session, window| {
            filter_history(guard, session, MEMBER, window, &rows)
                .map(|r| r.created_seq)
                .collect::<Vec<_>>()
        };
        assert_eq!(visible(&guard, &session, Some(WINDOW)), [10, 8]);
        assert_eq!(visible(&guard, &session, Some(granted)), [10, 7, 8, 5]);
        let (limited, reader) = session_for(MEMBER, 5)?;
        assert_eq!(visible(&limited, &reader, Some(granted)), [10, 7, 8]);
        assert!(visible(&guard, &reader, Some(granted)).is_empty());
        assert!(visible(&guard, &session, None).is_empty());
        Ok(())
    }

    #[test]
    fn revocation_and_rejoin_invalidate_old_sessions_and_history() -> Result<(), Denied> {
        let (mut old, session) = session_for(MEMBER, 0)?;
        let rows = [row(8)];
        old.revoke(MEMBER);
        assert_eq!(
            filter_history(&old, &session, MEMBER, Some(WINDOW), &rows).count(),
            0
        );

        let binding = Binding {
            membership_generation: 2,
            ..MEMBER
        };
        let (guard, current) = session_for(binding, 0)?;
        let rejoined = JoinWindow {
            binding,
            join_floor_seq: 8,
            ..WINDOW
        };
        let rows = [
            row(8),
            HistoryRow {
                message_id: 101,
                ..row(9)
            },
        ];
        let visible = |session: &Session, window| {
            filter_history(&guard, session, binding, Some(window), &rows)
                .map(|r| r.created_seq)
                .collect::<Vec<_>>()
        };
        assert!(visible(&session, rejoined).is_empty());
        assert!(visible(&current, WINDOW).is_empty());
        let replayed = JoinWindow {
            pre_join_from_seq: Some(1),
            ..rejoined
        };
        assert!(visible(&current, replayed).is_empty());
        assert_eq!(visible(&current, rejoined), [9]);
        Ok(())
    }

    fn other_channels() -> [Channel; 5] {
        [
            Channel {
                owner: Principal {
                    tenant_id: 12,
                    ..OWNER
                },
                ..CHANNEL
            },
            Channel {
                owner: Principal {
                    org_id: 23,
                    ..OWNER
                },
                ..CHANNEL
            },
            Channel {
                owner: MEMBER.actor,
                ..CHANNEL
            },
            Channel {
                channel_id: 45,
                ..CHANNEL
            },
            Channel {
                generation: 6,
                ..CHANNEL
            },
        ]
    }

    #[test]
    fn history_checks_actual_row_viewer_and_snapshot_scope() -> Result<(), Denied> {
        let (guard, session) = session_for(MEMBER, 0)?;
        let visible = |binding, window, r| {
            filter_history(&guard, &session, binding, Some(window), &[r]).count()
        };
        for channel in other_channels() {
            let foreign = Binding { channel, ..MEMBER };
            let window = JoinWindow {
                binding: foreign,
                ..WINDOW
            };
            let other = HistoryRow { channel, ..row(8) };
            assert_eq!(visible(MEMBER, WINDOW, other), 0);
            assert_eq!(visible(MEMBER, window, row(8)), 0);
            assert_eq!(visible(foreign, window, other), 0);
        }
        for actor in [
            OWNER,
            Principal {
                tenant_id: 12,
                ..MEMBER.actor
            },
        ] {
            let binding = Binding { actor, ..MEMBER };
            let window = JoinWindow { binding, ..WINDOW };
            assert_eq!(visible(binding, window, row(8)), 0);
            assert_eq!(visible(MEMBER, window, row(8)), 0);
        }
        let granted = JoinWindow {
            pre_join_from_seq: Some(1),
            ..WINDOW
        };
        for hidden in [
            HistoryRow {
                member_visible: false,
                ..row(6)
            },
            HistoryRow {
                audience: Audience::SharedWith(99),
                ..row(8)
            },
            HistoryRow {
                message_id: 0,
                ..row(8)
            },
            HistoryRow {
                message_id: -1,
                ..row(8)
            },
            row(0),
            row(-1),
        ] {
            assert_eq!(visible(MEMBER, granted, hidden), 0);
        }
        Ok(())
    }

    #[test]
    fn malformed_windows_deny_even_new_rows_and_max_sequence_never_wraps() -> Result<(), Denied> {
        let (guard, session) = session_for(MEMBER, 0)?;
        let count = |window, seq| {
            filter_history(&guard, &session, MEMBER, Some(window), &[row(seq)]).count()
        };
        for invalid in [
            JoinWindow {
                join_floor_seq: -1,
                ..WINDOW
            },
            JoinWindow {
                join_floor_seq: 11,
                ..WINDOW
            },
            JoinWindow {
                pre_join_from_seq: Some(0),
                ..WINDOW
            },
            JoinWindow {
                pre_join_from_seq: Some(-1),
                ..WINDOW
            },
            JoinWindow {
                pre_join_from_seq: Some(8),
                ..WINDOW
            },
        ] {
            assert_eq!(count(invalid, 8), 0);
        }
        let empty = JoinWindow {
            join_floor_seq: 0,
            change_seq: 0,
            ..WINDOW
        };
        assert_eq!(count(empty, 1), 0);
        assert_eq!(
            count(
                JoinWindow {
                    change_seq: 1,
                    ..empty
                },
                1
            ),
            1
        );
        let max = JoinWindow {
            join_floor_seq: i64::MAX,
            change_seq: i64::MAX,
            ..WINDOW
        };
        assert_eq!(count(max, i64::MAX), 0);
        assert_eq!(
            count(
                JoinWindow {
                    pre_join_from_seq: Some(i64::MAX),
                    ..max
                },
                i64::MAX
            ),
            1
        );
        Ok(())
    }

    const CASE: CaseBinding = CaseBinding {
        channel: CHANNEL,
        actor: OWNER,
        case_id: 66,
        case_generation: 7,
    };
    const CLEAR: Holds = Holds {
        legal: false,
        litigation: false,
    };
    const DUE: i64 = 86_401;
    const FREE: MessageProtection = MessageProtection {
        pinned: false,
        compliance: Protections {
            in_active_export: false,
            compliance_thread_pinned: false,
        },
    };

    fn messages() -> [Message; 2] {
        [1, 2].map(|id| Message {
            tenant_id: OWNER.tenant_id,
            target: MessageKey {
                channel_id: CHANNEL.channel_id,
                message_id: id,
            },
            seq: id + 10,
            created_at_secs: id,
            holds: Some(CLEAR),
            tombstoned: false,
            parent: Parent::Root,
            has_live_replies: Some(false),
        })
    }

    fn review(messages: &[Message]) -> CaseReview<'_> {
        CaseReview {
            binding: CASE,
            case_holds: Some(CLEAR),
            policy: Policy {
                channel: ChannelPolicy {
                    tenant_id: OWNER.tenant_id,
                    channel_id: CHANNEL.channel_id,
                    tenant_days: Some(1),
                    channel_days: None,
                    is_gxp: false,
                    tenant_holds: Some(CLEAR),
                    channel_holds: Some(CLEAR),
                },
                preserve_pinned: true,
                keep_latest: 1,
                batch_size: 1,
            },
            messages,
        }
    }

    #[test]
    fn case_clearance_cannot_override_retention_or_other_protections() -> Result<(), Denied> {
        let mut fence = CaseFence::new(CHANNEL, 0)?;
        let rows = messages();
        let before = fence.plan(CASE, Some(review(&rows)), DUE - 1, |_| Some(FREE))?;
        assert!(before.targets.is_empty());
        let due = fence.plan(CASE, Some(review(&rows)), DUE, |_| Some(FREE))?;
        assert_eq!(
            due.targets,
            [PurgeTarget {
                id: 1,
                seq: 11,
                thread_root_id: 1
            }]
        );
        assert!(fence
            .plan(CASE, Some(review(&rows)), DUE - 1, |_| Some(FREE))
            .is_err());
        assert!(fence
            .plan(CASE, Some(review(&rows)), DUE, |_| None)
            .is_err());
        let mut export = FREE;
        export.compliance.in_active_export = true;
        for protected in [
            export,
            MessageProtection {
                pinned: true,
                ..FREE
            },
        ] {
            let batch = fence.plan(CASE, Some(review(&rows)), DUE, |_| Some(protected))?;
            assert!(batch.targets.is_empty());
        }
        let mut indefinite = review(&rows);
        indefinite.policy.channel.tenant_days = None;
        let batch = fence.plan(CASE, Some(indefinite), DUE, |_| Some(FREE))?;
        assert!(batch.targets.is_empty());
        Ok(())
    }

    #[test]
    fn active_or_unknown_holds_at_any_scope_veto_expired_content() -> Result<(), Denied> {
        let mut fence = CaseFence::new(CHANNEL, 0)?;
        let rows = messages();
        for evidence in [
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
            let mut case = review(&rows);
            case.case_holds = evidence;
            let mut looked_up = false;
            let result = fence.plan(CASE, Some(case), DUE, |_| {
                looked_up = true;
                Some(FREE)
            });
            assert!(result.is_err());
            assert!(!looked_up);

            let mut tenant = review(&rows);
            tenant.policy.channel.tenant_holds = evidence;
            let mut channel = review(&rows);
            channel.policy.channel.channel_holds = evidence;
            let mut held = rows;
            held[0].holds = evidence;
            for snapshot in [tenant, channel, review(&held)] {
                let batch = fence.plan(CASE, Some(snapshot), DUE, |_| Some(FREE))?;
                assert!(batch.targets.is_empty());
            }
        }
        Ok(())
    }

    #[test]
    fn missing_stale_or_foreign_case_authority_denies_before_lookup() -> Result<(), Denied> {
        let mut fence = CaseFence::new(CHANNEL, 0)?;
        let rows = messages();
        let mut looked_up = false;
        let mut check = |_: &Message| {
            looked_up = true;
            Some(FREE)
        };
        assert!(fence.plan(CASE, None, DUE, &mut check).is_err());
        for mismatch in [
            CaseBinding {
                case_id: 67,
                ..CASE
            },
            CaseBinding {
                case_generation: 8,
                ..CASE
            },
            CaseBinding {
                actor: MEMBER.actor,
                ..CASE
            },
        ] {
            let changed = CaseReview {
                binding: mismatch,
                ..review(&rows)
            };
            assert!(fence.plan(CASE, Some(changed), DUE, &mut check).is_err());
        }
        for channel in other_channels() {
            let binding = CaseBinding { channel, ..CASE };
            let changed = CaseReview {
                binding,
                ..review(&rows)
            };
            assert!(fence.plan(binding, Some(changed), DUE, &mut check).is_err());
        }
        for actor in [
            Principal {
                tenant_id: 12,
                ..OWNER
            },
            Principal {
                org_id: 23,
                ..OWNER
            },
        ] {
            let binding = CaseBinding { actor, ..CASE };
            let changed = CaseReview {
                binding,
                ..review(&rows)
            };
            assert!(fence.plan(binding, Some(changed), DUE, &mut check).is_err());
        }
        assert!(!looked_up);
        Ok(())
    }

    #[test]
    fn invalid_identifiers_and_mixed_snapshots_never_yield_a_partial_batch() -> Result<(), Denied> {
        let mut fence = CaseFence::new(CHANNEL, 0)?;
        let rows = messages();
        for id in [0, -1] {
            for owner in [
                Principal {
                    tenant_id: id,
                    ..OWNER
                },
                Principal {
                    org_id: id,
                    ..OWNER
                },
                Principal {
                    user_id: id,
                    ..OWNER
                },
            ] {
                assert!(CaseFence::new(Channel { owner, ..CHANNEL }, 0).is_err());
            }
            assert!(CaseFence::new(
                Channel {
                    generation: id,
                    ..CHANNEL
                },
                0
            )
            .is_err());
            assert!(CaseFence::new(
                Channel {
                    channel_id: id,
                    ..CHANNEL
                },
                0
            )
            .is_err());
            for binding in [
                CaseBinding {
                    case_id: id,
                    ..CASE
                },
                CaseBinding {
                    case_generation: id,
                    ..CASE
                },
                CaseBinding {
                    actor: Principal {
                        user_id: id,
                        ..OWNER
                    },
                    ..CASE
                },
            ] {
                let current = CaseReview {
                    binding,
                    ..review(&rows)
                };
                assert!(fence
                    .plan(binding, Some(current), DUE, |_| Some(FREE))
                    .is_err());
            }
        }
        let mut foreign = rows;
        foreign[1].tenant_id += 1;
        let mut other = rows;
        other[1].target.channel_id += 1;
        let mut policy = review(&rows);
        policy.policy.channel.tenant_id += 1;
        for snapshot in [review(&foreign), review(&other), policy] {
            assert!(fence
                .plan(CASE, Some(snapshot), DUE, |_| Some(FREE))
                .is_err());
        }
        Ok(())
    }

    #[test]
    fn debug_omits_identities_grants_and_case_details() {
        assert_eq!(format!("{WINDOW:?}"), "JoinWindow([redacted])");
        assert_eq!(format!("{CASE:#?}"), "CaseBinding([redacted])");
    }
}
