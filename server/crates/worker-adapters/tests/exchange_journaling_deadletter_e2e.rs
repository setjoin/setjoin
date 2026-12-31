//! #1567. Exercise worker settings, report admission and failure settlement
//! through their public APIs. Decode the pinned bytes with the MIME reader.

use setjoin_compliance::{
    journal_delivery_policy::{
        plan_replay, DeliveryReceipt as PolicyReceipt, Denial as PolicyDenial, FailurePlan,
        ReplayPlan, Severity, MAX_RETENTION_SECONDS,
    },
    journal_envelope_guard::{
        build, Binding, CommitReceipt, Denial, FailureCode, JournalFailureMode, Request, Snapshot,
        State, Target,
    },
    journal_rule::{evaluate, JournalCopy, JournalRule, Message, Participant, Scope},
    journal_wrap_envelope::{Expansion, JournalEnvelope, Recipient, MAX_RECIPIENTS},
    journal_wrap_policy::{Mailbox, Policy, Report},
};
use setjoin_contracts::ids::OperationId;
use setjoin_mime::journal_envelope as mime;
use setjoin_worker_adapters::journaling_worker::{DeliveryReceipt, Settings};
use sha2::{Digest, Sha256};

const NOW: u64 = 1_750_000_000;
const TRANSPORT: OperationId = OperationId([17; 16]);
const BLIND: &str = "Reviewer+Ops@outside.test";
const ORIGINAL: &[u8] = b"From: author@example.test\r\nTo: team@example.test\r\n\
    Cc: editor@example.test\r\nMessage-ID: <draft.9@example.test>\r\n\
    Subject: confidential\r\n\r\nX-MS-Journal-Report:\r\n\x00\xff\r\n";

fn settings() -> Settings<'static> {
    Settings::new(
        11,
        31,
        Policy {
            journal: Mailbox {
                tenant_id: 11,
                mailbox_id: 41,
                address: "archive@example.test",
            },
            alternate_ndr: Mailbox {
                tenant_id: 11,
                mailbox_id: 42,
                address: "failures@example.test",
            },
            alternate_journaled: Some(false),
        },
    )
}

fn snapshot(settings: Settings<'_>) -> Snapshot<'_> {
    let policy = settings.delivery;
    let target = |mailbox| Target {
        mailbox,
        company_id: 21,
        state: State::Active,
    };
    Snapshot {
        binding: Binding {
            tenant_id: policy.tenant_id,
            company_id: 21,
            source_mailbox_id: 22,
            rule_id: policy.rule_id,
            rule_revision: 3,
            journal_mailbox_id: policy.journal_mailbox_id,
            alternate_mailbox_id: settings.routes.alternate_ndr.mailbox_id,
            mode: policy.mode,
        },
        state: State::Active,
        journal: target(settings.routes.journal),
        alternate: target(settings.routes.alternate_ndr),
        alternate_journaled: settings.routes.alternate_journaled,
    }
}

fn metadata() -> JournalEnvelope<'static> {
    JournalEnvelope {
        sender: "bounce@example.test",
        message_id: "<draft.9@example.test>",
        recipients: vec![
            Recipient::To("team@example.test"),
            Recipient::Bcc(BLIND),
            Recipient::Cc("editor@example.test"),
            Recipient::Bcc(BLIND),
        ],
        expanded: vec![
            Expansion {
                list: "Reviewers",
                member: BLIND,
            },
            Expansion {
                list: "Partners",
                member: BLIND,
            },
        ],
        on_behalf_of: Some("author@example.test"),
        timestamp_unix: NOW - 90,
    }
}

fn request<'a>(binding: Binding, envelope: &'a JournalEnvelope<'a>) -> Request<'a, 'static> {
    Request {
        binding,
        transport_id: TRANSPORT,
        already_journaled: false,
        envelope,
        original: ORIGINAL,
    }
}

#[test]
fn overlapping_rules_collapse_copies_but_keep_both_blind_deliveries() -> Result<(), Denial> {
    let live = snapshot(settings());
    let internal = Participant {
        internal: true,
        group_ids: &[],
    };
    let blind = Participant {
        internal: false,
        group_ids: &[7, 8],
    };
    let message = Message {
        message_id: "transport-17",
        sender: internal,
        recipients: &[internal, blind, internal, blind],
        already_journaled: false,
    };
    let rules = [7, 8].map(|group| JournalRule {
        enabled: true,
        scope: Scope::External,
        recipient_group_id: Some(group),
        journal_mailbox_id: 41,
    });
    let distinct = Message {
        message_id: "transport-18",
        ..message
    };
    let copies: Vec<_> = evaluate(&rules, &[message, message, distinct])
        .into_iter()
        .collect();
    assert_eq!(
        copies,
        ["transport-17", "transport-18"].map(|message_id| JournalCopy {
            message_id,
            journal_mailbox_id: live.binding.journal_mailbox_id,
        })
    );

    let p1 = metadata();
    let pending =
        build(live, request(live.binding, &p1))?.plan_failure(live, FailureCode::Transient, NOW)?;
    let report = pending.envelope().report();
    let other = build(
        live,
        Request {
            transport_id: OperationId([18; 16]),
            ..request(live.binding, &p1)
        },
    )?
    .plan_failure(live, FailureCode::Transient, NOW)?;
    let other_report = other.envelope().report();
    assert!(report.bytes == other_report.bytes);
    let receipt = |copy: JournalCopy<'_>, report: &Report<'_>| DeliveryReceipt {
        tenant_id: live.binding.tenant_id,
        journal_mailbox_id: copy.journal_mailbox_id,
        transport_id: copy.message_id.to_owned(),
        report_sha256: Sha256::digest(&report.bytes).into(),
    };
    let first = receipt(copies[0], report);
    let second = receipt(copies[1], other_report);
    assert!(first != second);
    for (event, matching, unrelated) in [(&pending, &first, &second), (&other, &second, &first)] {
        let replay = |saved: &DeliveryReceipt| {
            plan_replay(
                &event.letter().record,
                live.binding.tenant_id,
                event.envelope().report(),
                saved.for_transport(&matching.transport_id),
                NOW + 60,
            )
        };
        assert!(matches!(replay(unrelated), Ok(ReplayPlan::Replay(_))));
        assert!(matches!(replay(matching), Ok(ReplayPlan::AlreadyDelivered)));
    }
    let journaled = Message {
        already_journaled: report.already_journaled,
        ..message
    };
    assert!(evaluate(&rules, &[journaled]).is_empty());
    let (parsed, original) = mime::parse_journal_envelope(&report.bytes)
        .expect("the journal mailbox must be able to decode the pinned report");
    assert_eq!(original, ORIGINAL);
    assert_eq!(parsed.sender, "bounce@example.test");
    assert_eq!(parsed.message_id, "<draft.9@example.test>");
    assert_eq!(parsed.on_behalf_of, Some("author@example.test"));
    assert_eq!(parsed.timestamp_unix, NOW - 90);
    assert_eq!(
        parsed.recipients,
        [
            mime::Recipient::To("team@example.test"),
            mime::Recipient::Bcc(BLIND),
            mime::Recipient::Cc("editor@example.test"),
            mime::Recipient::Bcc(BLIND),
        ]
    );
    assert_eq!(
        parsed.expanded,
        [
            mime::Expansion {
                list: "Reviewers",
                member: BLIND,
            },
            mime::Expansion {
                list: "Partners",
                member: BLIND,
            },
        ]
    );
    let wire = String::from_utf8_lossy(&report.bytes);
    assert!(copies.iter().all(|copy| !wire.contains(copy.message_id)));
    let (headers, _) = wire.split_once("\r\n\r\n").expect("outer MIME headers");
    assert!(headers.contains("\r\nX-MS-Journal-Report:\r\n"));
    assert!(!headers.contains(BLIND) && !headers.contains("confidential"));
    Ok(())
}

#[test]
fn repeated_members_and_expansions_each_consume_the_report_budget() -> Result<(), Denial> {
    let live = snapshot(settings());
    let member = Expansion {
        list: "Reviewers",
        member: BLIND,
    };
    let mut p1 = JournalEnvelope {
        recipients: vec![Recipient::Bcc(BLIND); MAX_RECIPIENTS / 2],
        expanded: vec![member; MAX_RECIPIENTS / 2],
        ..metadata()
    };
    let copy = build(live, request(live.binding, &p1))?;
    let (parsed, _) = mime::parse_journal_envelope(&copy.report().bytes)
        .expect("all duplicate entries fit exactly at the limit");
    assert_eq!(parsed.recipients.len(), MAX_RECIPIENTS / 2);
    assert_eq!(parsed.expanded.len(), MAX_RECIPIENTS / 2);
    p1.recipients.push(Recipient::Bcc(BLIND));
    assert_eq!(
        build(live, request(live.binding, &p1)).err(),
        Some(Denial::InvalidEnvelope)
    );
    Ok(())
}

#[test]
fn deferred_ack_requires_the_exact_commit_and_live_exclusion() -> Result<(), Denial> {
    let live = snapshot(settings());
    assert_eq!(live.binding.mode, JournalFailureMode::DeadLetterWithAlert);
    let p1 = metadata();
    let input = request(live.binding, &p1);
    let pending = build(live, input)?.plan_failure(live, FailureCode::Transient, NOW)?;
    let letter = pending.letter();
    let commit = CommitReceipt {
        binding: live.binding,
        transport_id: TRANSPORT,
        report_sha256: Sha256::digest(&pending.envelope().report().bytes).into(),
        failure_code: FailureCode::Transient,
    };
    assert_eq!(letter.record.tenant_id(), 11);
    assert_eq!(letter.record.rule_id(), 31);
    assert_eq!(letter.record.journal_mailbox_id(), 41);
    assert_eq!(letter.record.report_sha256(), commit.report_sha256);
    assert_eq!(letter.record.original_message_id(), p1.message_id);
    assert_eq!(letter.record.attempt_count(), 1);
    assert_eq!(letter.record.next_retry_after_unix(), Some(NOW + 60));
    assert_eq!(
        serde_json::to_value(letter.alert).expect("serialize operator alert"),
        serde_json::json!({
            "incident_id": letter.alert.incident_id,
            "severity": "Warning",
            "failure_code": "Transient",
        })
    );
    for receipt in [
        None,
        Some(CommitReceipt {
            transport_id: OperationId([18; 16]),
            ..commit
        }),
        Some(CommitReceipt {
            report_sha256: Sha256::digest(ORIGINAL).into(),
            ..commit
        }),
        Some(CommitReceipt {
            failure_code: FailureCode::Terminal,
            ..commit
        }),
    ] {
        assert_eq!(
            pending.confirm_commit(live, receipt),
            Err(Denial::UnconfirmedCommit)
        );
    }
    for coverage in [None, Some(true)] {
        let changed = Snapshot {
            alternate_journaled: coverage,
            ..live
        };
        assert_eq!(build(changed, input).err(), Some(Denial::InvalidRoute));
        assert_eq!(
            pending.confirm_commit(changed, Some(commit)),
            Err(Denial::InvalidRoute)
        );
    }
    pending.confirm_commit(live, Some(commit))
}

#[test]
fn a_receipt_cannot_hide_a_lost_duplicate_or_suppress_another_archive() -> Result<(), Denial> {
    let live = snapshot(settings());
    let p1 = metadata();
    let input = request(live.binding, &p1);
    let pending = build(live, input)?.plan_failure(live, FailureCode::Transient, NOW)?;
    let record = &pending.letter().record;
    let rebuilt = build(live, input)?;
    let receipt = PolicyReceipt {
        tenant_id: 11,
        journal_mailbox_id: 41,
        report_sha256: Sha256::digest(&rebuilt.report().bytes).into(),
    };
    let replay =
        |report: &Report<'_>, saved, now| plan_replay(record, 11, report, Some(saved), now);
    let mut incomplete = metadata();
    incomplete.recipients.truncate(3);
    incomplete.expanded.truncate(1);
    let changed = build(live, request(live.binding, &incomplete))?;
    assert_eq!(
        replay(changed.report(), receipt, NOW + 60).err(),
        Some(PolicyDenial::ReportMismatch)
    );
    assert!(matches!(
        replay(rebuilt.report(), receipt, NOW + 60),
        Ok(ReplayPlan::AlreadyDelivered)
    ));
    let sibling = PolicyReceipt {
        journal_mailbox_id: 43,
        ..receipt
    };
    for unrelated in [
        sibling,
        PolicyReceipt {
            tenant_id: 12,
            ..receipt
        },
        PolicyReceipt {
            report_sha256: Sha256::digest(&changed.report().bytes).into(),
            ..receipt
        },
    ] {
        assert!(matches!(
            replay(rebuilt.report(), unrelated, NOW + 59),
            Ok(ReplayPlan::NotDue)
        ));
    }
    let Ok(ReplayPlan::Replay(attempt)) = replay(rebuilt.report(), sibling, NOW + 60) else {
        panic!("the other archive's receipt must leave this retry due");
    };
    let held = attempt.failed(FailureCode::Terminal, NOW + 61);
    assert_eq!(held.record.attempt_count(), 2);
    assert_eq!(held.record.report_sha256(), receipt.report_sha256);
    assert_eq!(
        held.record.retention_until_unix(),
        NOW + MAX_RETENTION_SECONDS
    );
    assert_eq!(held.record.next_retry_after_unix(), None);
    assert_eq!(held.alert.incident_id, pending.letter().alert.incident_id);
    assert_eq!(held.alert.severity, Severity::Critical);
    assert!(matches!(
        plan_replay(&held.record, 11, rebuilt.report(), None, NOW + 120),
        Ok(ReplayPlan::AlreadyQuarantined)
    ));
    Ok(())
}

#[test]
fn strict_settings_reject_both_failure_classes_and_block_a_pending_ack() -> Result<(), Denial> {
    let mut worker = settings();
    let initial = snapshot(worker);
    let p1 = metadata();
    let input = request(initial.binding, &p1);
    let pending = build(initial, input)?.plan_failure(initial, FailureCode::Transient, NOW)?;
    let commit = CommitReceipt {
        binding: initial.binding,
        transport_id: TRANSPORT,
        report_sha256: pending.letter().record.report_sha256(),
        failure_code: FailureCode::Transient,
    };
    worker.delivery.mode = JournalFailureMode::FailClosedReject;
    let strict = snapshot(worker);
    assert_eq!(
        pending.confirm_commit(strict, Some(commit)),
        Err(Denial::Forbidden)
    );
    assert_eq!(build(strict, input).err(), Some(Denial::Forbidden));
    for code in [FailureCode::Transient, FailureCode::Terminal] {
        let copy = build(strict, request(strict.binding, &p1))?;
        assert!(matches!(
            worker.delivery.plan_failure(Some(copy.report()), code, NOW),
            FailurePlan::RejectPrimary(PolicyDenial::DeliveryFailed(reason)) if reason == code
        ));
        assert_eq!(
            copy.plan_failure(strict, code, NOW).err(),
            Some(Denial::RejectPrimary)
        );
    }
    Ok(())
}
