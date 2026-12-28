//! Follow a selected journal copy through an outage using the public worker APIs.

use setjoin_compliance::{
    journal_delivery_policy::{
        plan_replay, DeliveryReceipt, Denial as ReplayDenial, ReplayPlan, Severity,
    },
    journal_envelope_guard::{
        build, Binding, CommitReceipt, Denial, Envelope, FailureCode, JournalFailureMode, Request,
        Snapshot, State, Target,
    },
    journal_rule::{evaluate, JournalRule, Message, Participant, Scope},
    journal_wrap_envelope::{parse_journal_envelope, Expansion, JournalEnvelope, Recipient},
    journal_wrap_policy::Mailbox,
};
use setjoin_contracts::ids::OperationId;
use sha2::{Digest, Sha256};

const NOW: u64 = 1_750_000_000;
const TRANSPORT: OperationId = OperationId([42; 16]);
const GUEST: &str = "guest@outside.test";
const ORIGINAL: &[u8] = b"From: author@example.test\r\nTo: team@example.test\r\n\
    Cc: editor@example.test\r\n\r\nReview copy\r\n";

fn envelope() -> JournalEnvelope<'static> {
    JournalEnvelope {
        sender: "sender@example.test",
        message_id: "<review@example.test>",
        recipients: vec![
            Recipient::To("team@example.test"),
            Recipient::Cc("editor@example.test"),
            Recipient::Bcc("editor@example.test"),
            Recipient::Bcc(GUEST),
        ],
        expanded: vec![
            Expansion {
                list: "Reviewers",
                member: "editor@example.test",
            },
            Expansion {
                list: "Reviewers",
                member: GUEST,
            },
        ],
        on_behalf_of: Some("author@example.test"),
        timestamp_unix: NOW - 30,
    }
}

fn route(mode: JournalFailureMode) -> Snapshot<'static> {
    let binding = Binding {
        tenant_id: 11,
        company_id: 12,
        source_mailbox_id: 13,
        rule_id: 14,
        rule_revision: 2,
        journal_mailbox_id: 15,
        alternate_mailbox_id: 16,
        mode,
    };
    let target = |mailbox_id, address| Target {
        mailbox: Mailbox {
            tenant_id: binding.tenant_id,
            mailbox_id,
            address,
        },
        company_id: binding.company_id,
        state: State::Active,
    };
    Snapshot {
        binding,
        state: State::Active,
        journal: target(binding.journal_mailbox_id, "archive@example.test"),
        alternate: target(binding.alternate_mailbox_id, "failures@example.test"),
        alternate_journaled: Some(false),
    }
}

fn dispatch<'a>(
    live: Snapshot<'a>,
    envelope: &'a JournalEnvelope<'a>,
) -> Result<Envelope<'a>, Denial> {
    build(
        live,
        Request {
            binding: live.binding,
            transport_id: TRANSPORT,
            already_journaled: false,
            envelope,
            original: ORIGINAL,
        },
    )
}

fn commit_receipt(copy: &Envelope<'_>, failure_code: FailureCode) -> CommitReceipt {
    CommitReceipt {
        binding: copy.binding(),
        transport_id: TRANSPORT,
        report_sha256: Sha256::digest(&copy.report().bytes).into(),
        failure_code,
    }
}

#[test]
fn blind_match_archives_every_delivery_and_expansion_in_order() -> Result<(), Denial> {
    let live = route(JournalFailureMode::default());
    let p1 = envelope();
    let internal = Participant {
        internal: true,
        group_ids: &[],
    };
    let recipients: Vec<_> = p1
        .recipients
        .iter()
        .map(|recipient| match recipient {
            Recipient::Bcc(GUEST) => Participant {
                internal: false,
                group_ids: &[7],
            },
            _ => internal,
        })
        .collect();
    let rule = JournalRule {
        enabled: true,
        scope: Scope::External,
        recipient_group_id: Some(7),
        journal_mailbox_id: live.binding.journal_mailbox_id,
    };
    let message = Message {
        message_id: "transport-42",
        sender: internal,
        recipients: &recipients,
        already_journaled: false,
    };
    let visible = Message {
        recipients: &recipients[..2],
        ..message
    };
    assert!(evaluate(&[rule], &[visible]).is_empty());
    let copies = evaluate(&[rule], &[message, message]);
    assert_eq!(copies.len(), 1);
    let selected = copies.first().expect("blind delivery selects the archive");
    let pending = dispatch(live, &p1)?.plan_failure(live, FailureCode::Transient, NOW)?;
    let copy = pending.envelope();
    let report = copy.report();
    assert_eq!(report.journal.mailbox_id, selected.journal_mailbox_id);
    let (parsed, original) = parse_journal_envelope(&report.bytes).expect("valid journal report");
    assert!(parsed == p1);
    assert_eq!(original, ORIGINAL);
    assert_eq!(
        copy.participants().collect::<Vec<_>>(),
        [
            "sender@example.test",
            "author@example.test",
            "team@example.test",
            "editor@example.test",
            "editor@example.test",
            GUEST,
            "editor@example.test",
            GUEST,
        ]
    );
    let journaled = Message {
        already_journaled: report.already_journaled,
        ..message
    };
    assert!(evaluate(&[rule], &[journaled]).is_empty());
    Ok(())
}

#[test]
fn replay_checks_blind_delivery_and_list_provenance_before_receipts() -> Result<(), Denial> {
    let live = route(JournalFailureMode::default());
    let p1 = envelope();
    let pending = dispatch(live, &p1)?.plan_failure(live, FailureCode::Transient, NOW)?;
    let commit = commit_receipt(pending.envelope(), FailureCode::Transient);
    pending.confirm_commit(live, Some(commit))?;
    let record = &pending.letter().record;
    let report = pending.envelope().report();
    let tenant = live.binding.tenant_id;
    let receipt = DeliveryReceipt {
        tenant_id: tenant,
        journal_mailbox_id: report.journal.mailbox_id,
        report_sha256: commit.report_sha256,
    };
    let due = NOW + 60;
    assert!(matches!(
        plan_replay(record, tenant, report, Some(receipt), due),
        Ok(ReplayPlan::AlreadyDelivered)
    ));

    // Same Internet ID, original bytes and participant addresses in both cases.
    let mut exposed = p1.clone();
    exposed.recipients[3] = Recipient::Cc(GUEST);
    let mut relabeled = p1.clone();
    relabeled.expanded[1].list = "Observers";
    for changed in [exposed, relabeled] {
        let replacement = dispatch(live, &changed)?;
        assert_eq!(
            plan_replay(record, tenant, replacement.report(), Some(receipt), due).err(),
            Some(ReplayDenial::ReportMismatch)
        );
    }
    Ok(())
}

#[test]
fn committed_outage_backs_off_from_each_failure_until_the_tenth_attempt() -> Result<(), Denial> {
    let live = route(JournalFailureMode::default());
    let p1 = envelope();
    let pending = dispatch(live, &p1)?.plan_failure(live, FailureCode::Transient, NOW)?;
    let report = pending.envelope().report();
    let receipt = commit_receipt(pending.envelope(), FailureCode::Transient);
    assert_eq!(
        pending.confirm_commit(live, None),
        Err(Denial::UnconfirmedCommit)
    );
    pending.confirm_commit(live, Some(receipt))?;

    let tenant = live.binding.tenant_id;
    let first = pending.letter();
    let mut record = first.record.clone();
    assert_eq!(record.attempt_count(), 1);
    assert_eq!(first.alert.severity, Severity::Warning);
    let mut failed_at = NOW;
    for delay in [60, 120, 240, 480, 960, 1920, 3600, 3600, 3600] {
        let due = failed_at + delay;
        assert_eq!(record.next_retry_after_unix(), Some(due));
        assert!(matches!(
            plan_replay(&record, tenant, report, None, due - 1),
            Ok(ReplayPlan::NotDue)
        ));
        let Ok(ReplayPlan::Replay(attempt)) = plan_replay(&record, tenant, report, None, due)
        else {
            panic!("retry should be available at its due time");
        };
        failed_at = due + 5;
        let next = attempt.failed(FailureCode::Transient, failed_at);
        assert_eq!(next.record.attempt_count(), record.attempt_count() + 1);
        assert_eq!(next.record.retention_until_unix(), NOW + 7 * 86_400);
        assert_eq!(next.record.report_sha256(), receipt.report_sha256);
        assert_eq!(next.record.original_message_id(), p1.message_id);
        assert_eq!(next.alert.incident_id, first.alert.incident_id);
        assert_eq!(next.alert.failure_code, FailureCode::Transient);
        let severity = if next.record.attempt_count() == 10 {
            Severity::Critical
        } else {
            Severity::Warning
        };
        assert_eq!(next.alert.severity, severity);
        record = next.record;
    }
    assert_eq!(record.attempt_count(), 10);
    assert_eq!(record.next_retry_after_unix(), None);
    assert!(matches!(
        plan_replay(&record, tenant, report, None, failed_at + 3600),
        Ok(ReplayPlan::AlreadyQuarantined)
    ));
    Ok(())
}

#[test]
fn strict_outage_rejects_primary_and_mode_changes_block_deferred_ack() -> Result<(), Denial> {
    let strict = route(JournalFailureMode::FailClosedReject);
    let deferred = route(JournalFailureMode::DeadLetterWithAlert);
    let p1 = envelope();
    for code in [FailureCode::Transient, FailureCode::Terminal] {
        let copy = dispatch(strict, &p1)?;
        let fallback = dispatch(deferred, &p1)?;
        assert_eq!(copy.report().bytes, fallback.report().bytes);
        assert_eq!(
            copy.plan_failure(strict, code, NOW).err(),
            Some(Denial::RejectPrimary)
        );
        assert_eq!(
            dispatch(strict, &p1)?
                .plan_failure(deferred, code, NOW)
                .err(),
            Some(Denial::Forbidden)
        );
        let pending = fallback.plan_failure(deferred, code, NOW)?;
        assert_eq!(pending.letter().record.failure_code(), code);
        let receipt = commit_receipt(pending.envelope(), code);
        pending.confirm_commit(deferred, Some(receipt))?;
        assert_eq!(
            pending.confirm_commit(strict, Some(receipt)),
            Err(Denial::Forbidden)
        );
        if code == FailureCode::Terminal {
            assert_eq!(pending.letter().alert.severity, Severity::Critical);
            assert_eq!(pending.letter().record.next_retry_after_unix(), None);
            assert!(matches!(
                plan_replay(
                    &pending.letter().record,
                    deferred.binding.tenant_id,
                    pending.envelope().report(),
                    None,
                    NOW
                ),
                Ok(ReplayPlan::AlreadyQuarantined)
            ));
        }
    }
    Ok(())
}
