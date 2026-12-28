//! Exercise case review through the channel's versioned purge preview.

use setjoin_chat::{
    channel_history_guard::{CaseBinding, CaseFence, CaseReview},
    channel_retention_guard::{AuditSummary, MessageProtection, Policy},
    collaboration_guard::{Channel, Denied, Principal},
    message_edit_ledger::MessageKey,
    reaction_pin_policy::Channel as RetentionScope,
    retention_purge_fence::{ChannelPolicy, Message},
    retention_purge_plan::{Holds, Protections, PurgeTarget},
    thread_summary::Parent,
};

const CHANNEL_ID: i64 = 41;
const NOW: i64 = 86_400 + 30;
const CLEAR: Holds = Holds {
    legal: false,
    litigation: false,
};
const LEGAL: Holds = Holds {
    legal: true,
    ..CLEAR
};
const VETOES: [Option<Holds>; 3] = [
    Some(LEGAL),
    Some(Holds {
        litigation: true,
        ..CLEAR
    }),
    None,
];
const FREE: MessageProtection = MessageProtection {
    pinned: false,
    compliance: Protections {
        in_active_export: false,
        compliance_thread_pinned: false,
    },
};

// All identifiers other than the tenant deliberately coincide.
fn case(tenant_id: i64) -> CaseBinding {
    let owner = Principal {
        tenant_id,
        org_id: 7,
        user_id: 11,
    };
    CaseBinding {
        channel: Channel {
            owner,
            channel_id: CHANNEL_ID,
            generation: 2,
        },
        actor: Principal {
            user_id: 12,
            ..owner
        },
        case_id: 51,
        case_generation: 3,
    }
}

fn message(tenant_id: i64, id: i64, created_at_secs: i64) -> Message {
    Message {
        tenant_id,
        target: MessageKey {
            channel_id: CHANNEL_ID,
            message_id: id,
        },
        seq: 100 + id,
        created_at_secs,
        holds: Some(CLEAR),
        tombstoned: false,
        parent: Parent::Root,
        has_live_replies: Some(false),
    }
}

fn review(binding: CaseBinding, messages: &[Message]) -> CaseReview<'_> {
    CaseReview {
        binding,
        case_holds: Some(CLEAR),
        policy: Policy {
            channel: ChannelPolicy {
                tenant_id: binding.channel.owner.tenant_id,
                channel_id: binding.channel.channel_id,
                tenant_days: Some(30),
                channel_days: Some(1),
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

#[track_caller]
fn assert_denied_before_lookup(
    fence: &mut CaseFence,
    expected: CaseBinding,
    current: CaseReview<'_>,
    now: i64,
) {
    let mut looked_up = false;
    let result = fence.plan(expected, Some(current), now, |_| {
        looked_up = true;
        Some(FREE)
    });
    assert_eq!(result.err(), Some(Denied));
    assert!(!looked_up);
}

#[test]
fn case_hold_vetoes_a_due_preview_until_fresh_clearance() -> Result<(), Denied> {
    let binding = case(1);
    let mut fence = CaseFence::new(binding.channel, 0)?;
    let mut rows = [message(1, 1, 30), message(1, 2, 31)];
    let snapshot = || Some(review(binding, &rows));
    let early = fence.plan(binding, snapshot(), NOW - 1, |_| Some(FREE))?;
    assert!(early.targets.is_empty());
    let due = fence.plan(binding, snapshot(), NOW, |_| Some(FREE))?;
    assert_eq!(
        due.targets,
        [PurgeTarget {
            id: 1,
            seq: 101,
            thread_root_id: 1,
        }]
    );

    for case_holds in VETOES {
        let mut current = review(binding, &rows);
        current.case_holds = case_holds;
        assert_denied_before_lookup(&mut fence, binding, current, NOW);
    }

    // An edit during the hold supersedes the original candidate.
    rows[0].seq = 103;
    let released = CaseBinding {
        case_generation: 4,
        ..binding
    };
    assert_denied_before_lookup(&mut fence, binding, review(released, &rows), NOW + 1);
    let retry = fence.plan(released, Some(review(released, &rows)), NOW + 1, |_| {
        Some(FREE)
    })?;
    assert_eq!(
        retry.targets,
        [PurgeTarget {
            id: 1,
            seq: 103,
            thread_root_id: 1,
        }]
    );
    Ok(())
}

#[test]
fn clearing_the_case_does_not_clear_tenant_channel_or_message_holds() -> Result<(), Denied> {
    let binding = case(1);
    let mut fence = CaseFence::new(binding.channel, 0)?;
    let rows = [message(1, 1, 10), message(1, 2, 20), message(1, 3, 30)];
    for evidence in VETOES {
        let mut tenant = review(binding, &rows);
        tenant.policy.channel.tenant_holds = evidence;
        let mut channel = review(binding, &rows);
        channel.policy.channel.channel_holds = evidence;
        for current in [tenant, channel] {
            let batch = fence.plan(binding, Some(current), NOW, |_| Some(FREE))?;
            assert!(batch.targets.is_empty());
            assert_eq!(
                batch.audit,
                AuditSummary {
                    scanned: 3,
                    retained_by_plan: 3,
                    ..AuditSummary::default()
                }
            );
        }

        let mut mixed = rows;
        mixed[0].holds = evidence;
        let batch = fence.plan(binding, Some(review(binding, &mixed)), NOW, |_| Some(FREE))?;
        assert_eq!(
            batch.targets,
            [PurgeTarget {
                id: 2,
                seq: 102,
                thread_root_id: 2,
            }]
        );
        assert_eq!(
            batch.audit,
            AuditSummary {
                scanned: 3,
                retained_by_plan: 1,
                latest: 1,
                selected: 1,
                ..AuditSummary::default()
            }
        );
    }
    Ok(())
}

#[test]
fn compliance_pin_on_a_held_reply_vetoes_an_earlier_sibling() -> Result<(), Denied> {
    let binding = case(1);
    let mut fence = CaseFence::new(binding.channel, 0)?;
    let reply = Message {
        parent: Parent::ReplyTo(9),
        has_live_replies: None,
        ..message(1, 1, 10)
    };
    let held = Message {
        holds: Some(LEGAL),
        parent: Parent::ReplyTo(9),
        has_live_replies: None,
        ..message(1, 4, 25)
    };
    let rows = [reply, message(1, 2, 20), message(1, 3, 30), held];
    let current = || Some(review(binding, &rows));
    let initial = fence.plan(binding, current(), NOW, |_| Some(FREE))?;
    assert_eq!(
        initial.targets,
        [PurgeTarget {
            id: 1,
            seq: 101,
            thread_root_id: 9,
        }]
    );
    assert_eq!(initial.audit.deferred, 1);

    let incomplete = fence.plan(binding, current(), NOW, |row| {
        (row.target != held.target).then_some(FREE)
    });
    assert_eq!(incomplete.err(), Some(Denied));
    let pinned = fence.plan(binding, current(), NOW, |row| {
        let mut protection = FREE;
        protection.compliance.compliance_thread_pinned = row.target == held.target;
        Some(protection)
    })?;
    assert_eq!(
        pinned.targets,
        [PurgeTarget {
            id: 2,
            seq: 102,
            thread_root_id: 2,
        }]
    );
    assert_eq!(pinned.audit.retained_by_plan, 2);
    assert_eq!(pinned.audit.deferred, 0);
    Ok(())
}

#[test]
fn matching_ids_cannot_transfer_case_clearance_or_rows_between_tenants() -> Result<(), Denied> {
    let local = case(1);
    let other = case(2);
    let mut fence = CaseFence::new(local.channel, 0)?;
    let mut peer = CaseFence::new(other.channel, 0)?;
    let rows = [message(1, 1, 10), message(1, 2, 20), message(1, 3, 30)];
    let foreign = rows.map(|row| Message {
        tenant_id: 2,
        ..row
    });
    let mut held = review(local, &rows);
    held.policy.channel.tenant_holds = Some(LEGAL);
    let blocked = fence.plan(local, Some(held), NOW, |_| Some(FREE))?;
    assert!(blocked.targets.is_empty());
    let allowed = peer.plan(other, Some(review(other, &foreign)), NOW, |_| Some(FREE))?;
    assert_eq!(
        allowed.channel,
        RetentionScope {
            tenant_id: 2,
            channel_id: CHANNEL_ID
        }
    );
    assert_eq!(
        allowed.targets,
        [PurgeTarget {
            id: 1,
            seq: 101,
            thread_root_id: 1,
        }]
    );

    let mut wrong_binding = review(local, &rows);
    wrong_binding.binding = other;
    let wrong_actor = CaseBinding {
        actor: other.actor,
        ..local
    };
    let mut wrong_policy = review(local, &rows);
    wrong_policy.policy.channel.tenant_id = 2;
    let mixed = [rows[0], rows[1], foreign[2]];
    for (expected, current) in [
        (other, review(other, &foreign)),
        (local, wrong_binding),
        (wrong_actor, review(wrong_actor, &rows)),
        (local, wrong_policy),
        (local, review(local, &mixed)),
    ] {
        assert_denied_before_lookup(&mut fence, expected, current, NOW + 60);
    }

    // Rejected reviews must not advance the local clock or release a prefix.
    let retry = fence.plan(local, Some(review(local, &rows)), NOW, |_| Some(FREE))?;
    assert_eq!(
        retry.channel,
        RetentionScope {
            tenant_id: 1,
            channel_id: CHANNEL_ID
        }
    );
    assert_eq!(retry.targets, allowed.targets);
    Ok(())
}
