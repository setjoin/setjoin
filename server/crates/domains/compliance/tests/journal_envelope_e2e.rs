//! Exercise the worker's public journal path from queue selection through replay.

use setjoin_compliance::{
    journal_delivery_policy::{
        plan_replay, DeliveryReceipt, Denial as ReplayDenial, ReplayPlan, Severity,
        MAX_RETENTION_SECONDS,
    },
    journal_envelope_guard::{
        build, Binding, CommitReceipt, Denial, FailureCode, JournalFailureMode, Request, Snapshot,
        State, Target, MAX_REPORT_BYTES,
    },
    journal_wrap_envelope::{
        parse_journal_envelope, Expansion, JournalEnvelope, Recipient, MAX_RECIPIENTS,
    },
    journal_wrap_policy::Mailbox,
};
use setjoin_contracts::ids::OperationId;
use sha2::{Digest, Sha256};

const NOW: u64 = 1_730_000_000;
const DELIVERY: OperationId = OperationId([37; 16]);
const ORIGINAL: &[u8] = b"From: author@example.test\r\nSubject: Review\r\n\r\n\
    X-MS-Journal-Report:\r\n\x00\xff\r\n";
const RULE: Binding = Binding {
    tenant_id: 11,
    company_id: 23,
    source_mailbox_id: 31,
    rule_id: 41,
    rule_revision: 5,
    journal_mailbox_id: 61,
    alternate_mailbox_id: 71,
    mode: JournalFailureMode::DeadLetterWithAlert,
};

fn live() -> Snapshot<'static> {
    let target = |mailbox_id, address| Target {
        mailbox: Mailbox {
            tenant_id: RULE.tenant_id,
            mailbox_id,
            address,
        },
        company_id: RULE.company_id,
        state: State::Active,
    };
    Snapshot {
        binding: RULE,
        state: State::Active,
        journal: target(RULE.journal_mailbox_id, "archive@example.test"),
        alternate: target(RULE.alternate_mailbox_id, "failures@example.test"),
        alternate_journaled: Some(false),
    }
}

fn metadata() -> JournalEnvelope<'static> {
    JournalEnvelope {
        sender: "bounce@example.test",
        message_id: "<review-42@example.test>",
        recipients: vec![
            Recipient::To("team@example.test"),
            Recipient::Cc("editor@example.test"),
            Recipient::Bcc("Reviewer@example.test"),
        ],
        expanded: vec![Expansion {
            list: "Team",
            member: "Reviewer@example.test",
        }],
        on_behalf_of: Some("author@example.test"),
        timestamp_unix: NOW - 10,
    }
}

fn queued<'a>(envelope: &'a JournalEnvelope<'a>) -> Request<'a, 'static> {
    Request {
        binding: RULE,
        transport_id: DELIVERY,
        already_journaled: false,
        envelope,
        original: ORIGINAL,
    }
}

#[test]
fn dispatch_preserves_blind_expansion_and_binary_message_without_recursion() -> Result<(), Denial> {
    let p1 = metadata();
    let request = queued(&p1);
    let copy = build(live(), request)?;
    let mut refreshed = live();
    refreshed.journal.mailbox.address = "ARCHIVE@example.test";
    copy.revalidate(refreshed)?;
    assert!(copy.binding() == RULE);
    assert_eq!(copy.transport_id(), DELIVERY);
    let report = copy.report();
    assert_eq!(report.journal.mailbox_id, RULE.journal_mailbox_id);
    assert_eq!(report.alternate_ndr.mailbox_id, RULE.alternate_mailbox_id);
    assert!(report.already_journaled);
    assert_eq!(report.bytes, build(live(), request)?.report().bytes);

    let (parsed, body) = parse_journal_envelope(&report.bytes).expect("canonical report");
    assert!(parsed == p1);
    assert_eq!(body, ORIGINAL);
    let header_end = report
        .bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("outer headers");
    let headers = std::str::from_utf8(&report.bytes[..header_end]).expect("ASCII headers");
    assert!(headers.contains("X-MS-Journal-Report:"));
    assert!(!headers.contains("example.test"));
    assert_eq!(
        copy.participants().collect::<Vec<_>>(),
        [
            "bounce@example.test",
            "author@example.test",
            "team@example.test",
            "editor@example.test",
            "Reviewer@example.test",
            "Reviewer@example.test",
        ]
    );

    // Either the trusted flag or the top-level marker alone must stop rewrapping.
    for recursive in [
        Request {
            already_journaled: report.already_journaled,
            ..request
        },
        Request {
            original: &report.bytes,
            ..request
        },
    ] {
        assert_eq!(
            build(live(), recursive).err(),
            Some(Denial::InvalidEnvelope)
        );
    }
    Ok(())
}

#[test]
fn queued_selection_cannot_follow_a_foreign_route_or_replacement_rule() -> Result<(), Denial> {
    let p1 = metadata();
    let request = queued(&p1);
    let pending = build(live(), request)?.plan_failure(live(), FailureCode::Transient, NOW)?;
    let mut foreign = live();
    foreign.journal.mailbox.tenant_id += 1;
    let mut other_company = live();
    other_company.alternate.company_id += 1;
    let mut moved = live();
    moved.binding.source_mailbox_id += 1;
    let mut revised = live();
    revised.binding.rule_revision += 1;
    for changed in [foreign, other_company, moved, revised] {
        assert_eq!(build(changed, request).err(), Some(Denial::Forbidden));
        assert_eq!(
            pending.envelope().revalidate(changed),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            pending.confirm_commit(changed, None),
            Err(Denial::Forbidden)
        );
    }

    let mut rerouted = live();
    rerouted.alternate.mailbox.address = "replacement@example.test";
    assert_eq!(
        pending.confirm_commit(rerouted, None),
        Err(Denial::InvalidRoute)
    );
    rerouted.alternate.mailbox.address = "reviewer@example.test";
    assert_eq!(
        build(rerouted, request).err(),
        Some(Denial::InvalidEnvelope)
    );
    Ok(())
}

#[test]
fn revocation_precedes_route_errors_and_fail_closed_policy() -> Result<(), Denial> {
    let p1 = metadata();
    let mut strict = live();
    strict.binding.mode = JournalFailureMode::FailClosedReject;
    let request = Request {
        binding: strict.binding,
        ..queued(&p1)
    };
    let mut revoked = strict;
    revoked.alternate_journaled = None;
    assert_eq!(build(revoked, request).err(), Some(Denial::InvalidRoute));
    revoked.state = State::Revoked;
    assert_eq!(build(revoked, request).err(), Some(Denial::Forbidden));
    for code in [FailureCode::Transient, FailureCode::Terminal] {
        assert_eq!(
            build(strict, request)?
                .plan_failure(strict, code, NOW)
                .err(),
            Some(Denial::RejectPrimary)
        );
        assert_eq!(
            build(strict, request)?
                .plan_failure(revoked, code, NOW)
                .err(),
            Some(Denial::Forbidden)
        );
    }
    Ok(())
}

#[test]
fn commit_requires_the_exact_delivery_and_a_still_live_destination() -> Result<(), Denial> {
    let p1 = metadata();
    let request = queued(&p1);
    let copy = build(live(), request)?;
    let receipt = CommitReceipt {
        binding: RULE,
        transport_id: DELIVERY,
        report_sha256: Sha256::digest(&copy.report().bytes).into(),
        failure_code: FailureCode::Transient,
    };
    let pending = copy.plan_failure(live(), FailureCode::Transient, NOW)?;
    assert_eq!(pending.letter().record.original_message_id(), p1.message_id);
    assert_eq!(pending.letter().alert.severity, Severity::Warning);
    for proof in [
        None,
        Some(CommitReceipt {
            transport_id: OperationId([38; 16]),
            ..receipt
        }),
        Some(CommitReceipt {
            binding: Binding {
                tenant_id: 12,
                ..RULE
            },
            ..receipt
        }),
        Some(CommitReceipt {
            failure_code: FailureCode::Terminal,
            ..receipt
        }),
    ] {
        assert_eq!(
            pending.confirm_commit(live(), proof),
            Err(Denial::UnconfirmedCommit)
        );
    }

    let changed = Request {
        original: b"Subject: Revised\r\n\r\nreplacement",
        ..request
    };
    let other = build(live(), changed)?.plan_failure(live(), FailureCode::Transient, NOW)?;
    assert_eq!(
        other.confirm_commit(live(), Some(receipt)),
        Err(Denial::UnconfirmedCommit)
    );

    let mut revoked = live();
    revoked.journal.state = State::Revoked;
    let mut disabled = live();
    disabled.alternate.state = State::Disabled;
    for stale in [revoked, disabled] {
        for proof in [None, Some(receipt)] {
            assert_eq!(pending.confirm_commit(stale, proof), Err(Denial::Forbidden));
        }
    }
    pending.confirm_commit(live(), Some(receipt))
}

#[test]
fn only_a_matching_delivery_preempts_quarantine_at_the_original_deadline() -> Result<(), Denial> {
    let p1 = metadata();
    let pending = build(live(), queued(&p1))?.plan_failure(live(), FailureCode::Transient, NOW)?;
    let first = &pending.letter().record;
    let report = pending.envelope().report();
    pending.confirm_commit(
        live(),
        Some(CommitReceipt {
            binding: RULE,
            transport_id: DELIVERY,
            report_sha256: first.report_sha256(),
            failure_code: FailureCode::Transient,
        }),
    )?;
    let tenant = RULE.tenant_id;
    let due = NOW + 60;
    let expiry = NOW + MAX_RETENTION_SECONDS;
    assert_eq!(first.next_retry_after_unix(), Some(due));
    assert!(matches!(
        plan_replay(first, tenant, report, None, due - 1),
        Ok(ReplayPlan::NotDue)
    ));
    let Ok(ReplayPlan::Replay(attempt)) = plan_replay(first, tenant, report, None, due) else {
        panic!("expected the first retry at its due time");
    };
    let retry = attempt.failed(FailureCode::Transient, due);
    let record = &retry.record;
    assert_eq!(record.attempt_count(), 2);
    assert_eq!(record.next_retry_after_unix(), Some(due + 120));
    assert_eq!(record.retention_until_unix(), expiry);
    assert_eq!(record.report_sha256(), first.report_sha256());
    assert_eq!(retry.alert.incident_id, pending.letter().alert.incident_id);

    let delivered = DeliveryReceipt {
        tenant_id: tenant,
        journal_mailbox_id: RULE.journal_mailbox_id,
        report_sha256: first.report_sha256(),
    };
    let unrelated = DeliveryReceipt {
        journal_mailbox_id: RULE.alternate_mailbox_id,
        ..delivered
    };
    assert!(matches!(
        plan_replay(record, tenant, report, Some(unrelated), expiry - 1),
        Ok(ReplayPlan::Replay(_))
    ));
    let Ok(ReplayPlan::Quarantine(held)) =
        plan_replay(record, tenant, report, Some(unrelated), expiry)
    else {
        panic!("an unrelated receipt must not suppress quarantine");
    };
    assert_eq!(held.alert.severity, Severity::Critical);
    assert_eq!(held.record.next_retry_after_unix(), None);
    assert_eq!(held.record.report_sha256(), first.report_sha256());
    assert!(matches!(
        plan_replay(&held.record, tenant, report, None, expiry),
        Ok(ReplayPlan::AlreadyQuarantined)
    ));
    assert!(matches!(
        plan_replay(record, tenant, report, Some(delivered), expiry),
        Ok(ReplayPlan::AlreadyDelivered)
    ));
    assert_eq!(
        plan_replay(record, tenant + 1, report, Some(delivered), expiry).err(),
        Some(ReplayDenial::TenantMismatch)
    );
    Ok(())
}

#[test]
fn timestamp_and_retry_overflow_never_wrap_to_an_earlier_time() -> Result<(), Denial> {
    let mut p1 = metadata();
    p1.timestamp_unix = 253_402_300_799; // Last second of year 9999.
    for (now, expected_due) in [
        (u64::MAX - 61, Some(u64::MAX - 1)),
        (u64::MAX - 60, None),
        (u64::MAX, None),
    ] {
        let copy = build(live(), queued(&p1))?;
        let pending = copy.plan_failure(live(), FailureCode::Transient, now)?;
        let record = &pending.letter().record;
        assert_eq!(record.retention_until_unix(), u64::MAX);
        assert_eq!(record.next_retry_after_unix(), expected_due);
    }
    for invalid in [253_402_300_800, u64::MAX] {
        p1.timestamp_unix = invalid;
        assert_eq!(
            build(live(), queued(&p1)).err(),
            Some(Denial::InvalidEnvelope)
        );
    }
    Ok(())
}

#[test]
fn recipient_and_expansion_limit_is_all_or_nothing() -> Result<(), Denial> {
    let mut p1 = metadata();
    p1.recipients.resize(
        MAX_RECIPIENTS - p1.expanded.len(),
        Recipient::Bcc("copy@example.test"),
    );
    let copy = build(live(), queued(&p1))?;
    let (parsed, original) = parse_journal_envelope(&copy.report().bytes).expect("at capacity");
    assert!(parsed == p1);
    assert_eq!(original, ORIGINAL);
    assert_eq!(copy.participants().count(), MAX_RECIPIENTS + 2);
    assert_eq!(copy.participants().last(), Some("Reviewer@example.test"));

    p1.expanded.push(Expansion {
        list: "Team",
        member: "last@example.test",
    });
    assert_eq!(
        build(live(), queued(&p1)).err(),
        Some(Denial::InvalidEnvelope)
    );
    Ok(())
}

#[test]
fn report_limit_counts_mime_framing_and_rejects_one_extra_byte() -> Result<(), Denial> {
    let p1 = metadata();
    let request = queued(&p1);
    let framing = build(live(), request)?.report().bytes.len() - ORIGINAL.len();
    let max_body = MAX_REPORT_BYTES - framing;
    // Reuse one allocation and release the full report before the overflow case.
    let mut original = vec![0; MAX_REPORT_BYTES + 1];
    original[..ORIGINAL.len()].copy_from_slice(ORIGINAL);
    original[max_body - 1] = 0xff;
    {
        let exact = Request {
            original: &original[..max_body],
            ..request
        };
        let copy = build(live(), exact)?;
        assert_eq!(copy.report().bytes.len(), MAX_REPORT_BYTES);
        let (_, embedded) = parse_journal_envelope(&copy.report().bytes).expect("full report");
        assert!(embedded == exact.original);
    }
    for oversized in [&original[..=max_body], original.as_slice()] {
        let input = Request {
            original: oversized,
            ..request
        };
        assert_eq!(build(live(), input).err(), Some(Denial::ReportTooLarge));
    }
    Ok(())
}
