//! B12 (#1172). Synthetic recipients, no external delivery.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use setjoin_office_docx::mail_merge::{
    apply_user_draft_edit, compute_data_table_content_sha256,
    delivery::{
        BatchDelivery, DeliveryCounts,
        DeliveryError::*,
        DeliveryStatus, Dispatch, Halt, RecipientState as State,
        SyntheticOutcome::{self, *},
        SyntheticSink, MAX_ATTEMPTS, MAX_OUTSTANDING, MAX_WAVE,
    },
    generate_batch, parse_csv, ApprovalContext, ApprovalDecision, ApprovalError,
    ApprovalPolicy::{self, *},
    ApprovalStatus, BatchApproval, BatchGenerationConfig, BatchOutputLimits, CsvOptions,
    DataVersion, DraftUserEdit, FieldMapping, MailMergeAttachment, MailMergeAttachmentSpec,
    MailMergeBatchResult, MailMergeTemplate, MergeMapping,
};
use setjoin_office_docx::review::ReviewDocument;

const OPERATOR: u128 = 11;
const REVIEWER: u128 = 22;
const DEADLINE: u64 = 50;

fn context(policy: ApprovalPolicy) -> ApprovalContext {
    ApprovalContext {
        batch_id: 7,
        batch_version: 1,
        initiator_id: OPERATOR,
        sender_id: 44,
        sender_email: "sender@example.test".into(),
        can_send: true,
        reviewer_id: (policy == DualReview).then_some(REVIEWER),
        permissions_version: 1,
        policy,
        policy_version: 1,
    }
}

fn generate(count: usize) -> MailMergeBatchResult {
    let mut source = String::from("email,name\n");
    for index in 0..count {
        source.push_str(&format!("User{index}@example.test,Person{index}\n"));
    }
    let table = parse_csv(source.as_bytes(), &CsvOptions::default()).unwrap();
    let review = ReviewDocument::from_paragraphs(["Dear {{name}}"]).unwrap();
    let template = MailMergeTemplate::from_review_document(&review).unwrap();
    let mapping = MergeMapping::new(
        "Hello {{name}}",
        "email",
        vec![FieldMapping::new("name", "name", true)],
    )
    .unwrap();
    let mut config = BatchGenerationConfig::new("Letter to {{name}}", mapping);
    config.expected_source_content_sha256 = compute_data_table_content_sha256(&table);
    config
        .common_attachments
        .push(MailMergeAttachmentSpec::from_bytes(
            "terms.txt",
            "text/plain",
            b"2024-06-15".to_vec(),
        ));
    generate_batch(&template, &table, &config, &Default::default()).unwrap()
}

fn approved(ctx: &ApprovalContext, batch: &MailMergeBatchResult) -> BatchApproval {
    let mut gate = BatchApproval::new(ctx, batch).unwrap();
    gate.decide(OPERATOR, ApprovalDecision::Confirm, ctx, batch)
        .unwrap();
    if ctx.policy == DualReview {
        gate.decide(REVIEWER, ApprovalDecision::Approve, ctx, batch)
            .unwrap();
    }
    gate
}

fn sink(ctx: &ApprovalContext, batch: &MailMergeBatchResult) -> SyntheticSink {
    let gate = BatchApproval::new(ctx, batch).unwrap();
    SyntheticSink::new(gate.snapshot(), DEADLINE, batch.rows.len()).unwrap()
}

fn confirmed<'a>(
    ctx: &ApprovalContext,
    batch: &MailMergeBatchResult,
    sink: &'a mut SyntheticSink,
) -> BatchDelivery<'a> {
    let gate = approved(ctx, batch);
    let digest = gate.snapshot().sha256.clone();
    let mut delivery = BatchDelivery::new(gate, sink).unwrap();
    delivery.confirm(OPERATOR, &digest, ctx, batch, 1).unwrap();
    delivery
}

fn submit(context: &ApprovalContext, outcome: SyntheticOutcome) -> Dispatch<'_> {
    Dispatch::Submit {
        context,
        now: 2,
        outcome,
    }
}

// Independently encode keys from approved drafts, never from queue contents.
fn expected_key(digest: &str, email: &str, content: &str) -> String {
    let mut bytes = b"setjoin/mail-merge/delivery/v1\0".to_vec();
    for field in [digest, &email.to_ascii_lowercase(), content] {
        bytes.extend((field.len() as u64).to_be_bytes());
        bytes.extend(field.as_bytes());
    }
    DataVersion::from_bytes(&bytes).to_string()
}

fn assert_delivered(
    delivery: &BatchDelivery<'_>,
    ctx: &ApprovalContext,
    batch: &MailMergeBatchResult,
    indices: &[usize],
) {
    let gate = BatchApproval::new(ctx, batch).unwrap();
    let digest = &gate.snapshot().sha256;
    let mut expected = BTreeSet::new();
    for (index, row) in batch.rows.iter().enumerate() {
        let draft = &row.item.as_ref().unwrap().draft;
        let key = expected_key(
            digest,
            &draft.recipient_email,
            &draft.compute_content_sha256(),
        );
        let report = &delivery.recipients()[index];
        assert_eq!(report.row_index, row.row_index);
        assert_eq!(report.recipient, draft.recipient_email);
        assert_eq!(report.content_sha256, draft.content_sha256);
        assert_eq!(report.key, key);
        if indices.contains(&index) {
            expected.insert(key);
        }
    }
    let delivered: Vec<_> = delivery.sink().delivered().map(str::to_owned).collect();
    assert_eq!(delivered.len(), indices.len());
    assert_eq!(delivered, expected.into_iter().collect::<Vec<_>>());
}

#[test]
fn both_policies_require_distinct_final_action_for_exact_displayed_snapshot() {
    let batch = generate(2);
    for policy in [SelfConfirm, DualReview] {
        let ctx = context(policy);
        let gate = approved(&ctx, &batch);
        let digest = gate.snapshot().sha256.clone();
        let mut sink = sink(&ctx, &batch);
        let mut delivery = BatchDelivery::new(gate, &mut sink).unwrap();
        assert_eq!(delivery.status(), DeliveryStatus::Unconfirmed);
        assert_eq!(
            delivery.dispatch(&batch, 1, |_| submit(&ctx, Accepted)),
            Err(InvalidTransition)
        );
        assert_eq!(
            delivery.resume(OPERATOR, &ctx, &batch, 1),
            Err(InvalidTransition)
        );
        assert_eq!(
            delivery.confirm(REVIEWER, &digest, &ctx, &batch, 1),
            Err(Approval(ApprovalError::WrongActor))
        );
        assert_eq!(
            delivery.confirm(OPERATOR, &"a".repeat(64), &ctx, &batch, 1),
            Err(SnapshotMismatch)
        );
        assert_eq!(delivery.sink().submissions(), 0);
        delivery
            .confirm(OPERATOR, &digest, &ctx, &batch, 1)
            .unwrap();
        assert_eq!(
            delivery.confirm(OPERATOR, &digest, &ctx, &batch, 1),
            Err(InvalidTransition)
        );
        assert_eq!(
            delivery.dispatch(&batch, 1, |_| submit(&ctx, Accepted)),
            Ok(1)
        );
        assert_delivered(&delivery, &ctx, &batch, &[0]);
        assert_eq!(
            delivery.dispatch(&batch, 1, |_| submit(&ctx, Accepted)),
            Ok(1)
        );
        assert_eq!(
            delivery.dispatch(&batch, MAX_WAVE, |_| submit(&ctx, Accepted)),
            Ok(0)
        );
        assert_eq!(delivery.sink().submissions(), 2);
        assert_delivered(&delivery, &ctx, &batch, &[0, 1]);
    }
}

#[test]
fn missing_review_revoked_and_expired_approval_allow_no_submissions() {
    let batch = generate(1);
    let ctx = context(DualReview);
    for status in [
        ApprovalStatus::AwaitingConfirmation,
        ApprovalStatus::AwaitingReview,
        ApprovalStatus::Revoked,
        ApprovalStatus::Approved,
    ] {
        let mut gate = BatchApproval::new(&ctx, &batch).unwrap();
        if status != ApprovalStatus::AwaitingConfirmation {
            gate.decide(OPERATOR, ApprovalDecision::Confirm, &ctx, &batch)
                .unwrap();
        }
        if status == ApprovalStatus::Revoked {
            gate.decide(REVIEWER, ApprovalDecision::Revoke, &ctx, &batch)
                .unwrap();
        }
        if status == ApprovalStatus::Approved {
            gate.decide(REVIEWER, ApprovalDecision::Approve, &ctx, &batch)
                .unwrap();
        }
        let digest = gate.snapshot().sha256.clone();
        let mut sink = sink(&ctx, &batch);
        let mut delivery = BatchDelivery::new(gate, &mut sink).unwrap();
        let (now, error) = if status == ApprovalStatus::Approved {
            (DEADLINE, Expired)
        } else {
            (1, Approval(ApprovalError::Blocked(status)))
        };
        assert_eq!(
            delivery.confirm(OPERATOR, &digest, &ctx, &batch, now),
            Err(error)
        );
        assert_eq!(
            delivery.confirm(OPERATOR, &digest, &ctx, &batch, 1),
            Err(InvalidTransition)
        );
        assert_eq!(
            delivery.dispatch(&batch, 1, |_| submit(&ctx, Accepted)),
            Err(InvalidTransition)
        );
        assert_eq!(delivery.sink().submissions(), 0);
    }
}

#[test]
fn pause_and_stop_resume_only_pending_even_with_unresolved_receipts() {
    let batch = generate(5);
    for (halt, status) in [
        (Halt::Pause, DeliveryStatus::Paused),
        (Halt::Stop, DeliveryStatus::Stopped),
    ] {
        let ctx = context(SelfConfirm);
        let mut sink = sink(&ctx, &batch);
        let mut delivery = confirmed(&ctx, &batch, &mut sink);
        // CSV row 1 is the header.
        assert_eq!(
            delivery.dispatch(&batch, 5, |row| match row {
                2 => submit(&ctx, Accepted),
                3 => submit(&ctx, InFlight),
                4 => submit(&ctx, ReceiptLost),
                _ => Dispatch::Halt(halt),
            }),
            Ok(3)
        );
        assert_eq!(delivery.status(), status);
        assert_eq!(
            delivery.counts(),
            DeliveryCounts {
                pending: 2,
                in_flight: 1,
                unknown: 1,
                succeeded: 1,
                failed: 0
            }
        );
        assert_eq!(
            delivery.dispatch(&batch, 5, |_| submit(&ctx, Accepted)),
            Err(InvalidTransition)
        );
        assert_eq!(
            delivery.resume(REVIEWER, &ctx, &batch, 3),
            Err(Approval(ApprovalError::WrongActor))
        );
        assert_eq!(delivery.status(), status);
        delivery.resume(OPERATOR, &ctx, &batch, 3).unwrap();
        let mut resumed = Vec::new();
        assert_eq!(
            delivery.dispatch(&batch, 5, |row| {
                resumed.push(row);
                submit(&ctx, Accepted)
            }),
            Ok(2)
        );
        assert_eq!(resumed, [5, 6]);
        assert_eq!(delivery.reconcile(3), Ok(State::InFlight));
        assert_eq!(delivery.reconcile(4), Ok(State::Succeeded));
        assert_eq!(delivery.sink().submissions(), 5);
        assert_delivered(&delivery, &ctx, &batch, &[0, 2, 3, 4]);
    }
}

#[test]
fn cancellation_and_live_b11_revocation_preserve_late_receipts_and_close_the_batch() {
    let batch = generate(3);
    for policy in [SelfConfirm, DualReview] {
        for cancel in [false, true] {
            let ctx = context(policy);
            let mut sink = sink(&ctx, &batch);
            let mut delivery = confirmed(&ctx, &batch, &mut sink);
            assert_eq!(
                delivery.revoke(99, &ctx, &batch),
                Err(Approval(ApprovalError::WrongActor))
            );
            assert_eq!(
                delivery.dispatch(&batch, 3, |row| match row {
                    2 => submit(&ctx, InFlight),
                    _ if cancel => Dispatch::Halt(Halt::Cancel),
                    _ => Dispatch::Revoke {
                        actor_id: ctx.reviewer_id.unwrap_or(OPERATOR),
                        context: &ctx
                    },
                }),
                Ok(1)
            );
            assert_eq!(
                delivery.status(),
                if cancel {
                    DeliveryStatus::Cancelled
                } else {
                    DeliveryStatus::Blocked
                }
            );
            let terminal = delivery.status();
            assert_eq!(
                delivery.revoke(OPERATOR, &ctx, &batch),
                Err(InvalidTransition)
            );
            assert_eq!(delivery.status(), terminal);
            assert_eq!(delivery.counts().in_flight, 1);
            assert_eq!(delivery.counts().pending, 2);
            assert_eq!(
                delivery.resume(OPERATOR, &ctx, &batch, 3),
                Err(InvalidTransition)
            );
            assert_eq!(delivery.halt(Halt::Pause), Err(InvalidTransition));
            assert_eq!(
                delivery.dispatch(&batch, 3, |_| submit(&ctx, Accepted)),
                Err(InvalidTransition)
            );
            let key = delivery.recipients()[0].key.clone();
            delivery.settle(&key, 1, true).unwrap();
            assert_eq!(delivery.counts().in_flight, 1);
            assert_eq!(delivery.reconcile(2), Ok(State::Succeeded));
            assert_eq!(delivery.sink().submissions(), 1);
            assert_delivered(&delivery, &ctx, &batch, &[0]);
            assert!(matches!(
                BatchDelivery::new(approved(&ctx, &batch), &mut sink),
                Err(InvalidTransition)
            ));
        }
    }
}

#[test]
fn drift_and_expiry_between_submissions_stop_the_same_wave() {
    let batch = generate(3);
    let ctx = context(DualReview);
    let mut denied = ctx.clone();
    denied.can_send = false;
    let mut updated = ctx.clone();
    updated.permissions_version += 1;
    for (current, now, error) in [
        (&denied, 3, Approval(ApprovalError::PermissionDenied)),
        (
            &updated,
            3,
            Approval(ApprovalError::Blocked(ApprovalStatus::Invalidated)),
        ),
        (&ctx, DEADLINE, Expired),
    ] {
        let mut sink = sink(&ctx, &batch);
        let mut delivery = confirmed(&ctx, &batch, &mut sink);
        assert_eq!(
            delivery.dispatch(&batch, 3, |row| if row == 2 {
                submit(&ctx, InFlight)
            } else {
                Dispatch::Submit {
                    context: current,
                    now,
                    outcome: Accepted,
                }
            }),
            Err(error)
        );
        assert_eq!(delivery.status(), DeliveryStatus::Blocked);
        assert_eq!(delivery.counts().in_flight, 1);
        assert_eq!(delivery.sink().submissions(), 1);
        assert_delivered(&delivery, &ctx, &batch, &[]);
        assert_eq!(
            delivery.dispatch(&batch, 3, |_| submit(&ctx, Accepted)),
            Err(InvalidTransition)
        );
    }
}

#[test]
fn edit_before_an_immediate_pause_retires_dual_review_even_after_rollback() {
    let mut ctx = context(DualReview);
    let batch = generate(2);
    let mut sink = sink(&ctx, &batch);
    let mut delivery = confirmed(&ctx, &batch, &mut sink);
    assert_eq!(
        delivery.dispatch(&batch, 1, |_| submit(&ctx, ReceiptLost)),
        Ok(1)
    );
    let mut edited = batch.clone();
    apply_user_draft_edit(
        &mut edited.rows[1].item.as_mut().unwrap().draft,
        DraftUserEdit {
            body_text: Some("Revised message".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(edited.batch_state_sha256, batch.batch_state_sha256);
    assert_eq!(
        delivery.dispatch(&edited, 1, |_| Dispatch::Halt(Halt::Pause)),
        Err(Approval(ApprovalError::Blocked(
            ApprovalStatus::Invalidated
        )))
    );
    assert_eq!(delivery.status(), DeliveryStatus::Blocked);
    assert_eq!(
        delivery.resume(OPERATOR, &ctx, &batch, 3),
        Err(InvalidTransition)
    );
    assert_eq!(delivery.reconcile(2), Ok(State::Succeeded));
    assert_eq!(delivery.counts().pending, 1);
    assert_eq!(delivery.sink().submissions(), 1);
    assert_delivered(&delivery, &ctx, &batch, &[0]);

    ctx.batch_version += 1;
    let mut fresh = BatchApproval::new(&ctx, &edited).unwrap();
    fresh
        .decide(OPERATOR, ApprovalDecision::Confirm, &ctx, &edited)
        .unwrap();
    assert_eq!(
        fresh.decide(OPERATOR, ApprovalDecision::Approve, &ctx, &edited),
        Err(ApprovalError::WrongActor)
    );
    assert_eq!(
        fresh.check_release(&ctx, &edited),
        Err(ApprovalError::Blocked(ApprovalStatus::AwaitingReview))
    );
    fresh
        .decide(REVIEWER, ApprovalDecision::Approve, &ctx, &edited)
        .unwrap();
    fresh.check_release(&ctx, &edited).unwrap();
}

#[test]
fn resume_revalidates_actor_grants_sealed_content_and_deadline() {
    let batch = generate(2);
    let ctx = context(DualReview);
    let mut edited = batch.clone();
    let draft = &mut edited.rows[0].item.as_mut().unwrap().draft;
    let attachment =
        MailMergeAttachment::from_bytes("terms.txt", "text/plain", b"changed").unwrap();
    apply_user_draft_edit(
        draft,
        DraftUserEdit {
            attachments: Some(vec![attachment]),
            ..Default::default()
        },
    )
    .unwrap();
    let mut changed = ctx.clone();
    changed.sender_id += 1;
    let mut denied = ctx.clone();
    denied.can_send = false;
    let mut policy = ctx.clone();
    policy.policy = SelfConfirm;
    for (current, data, time) in [
        (&ctx, &edited, 3),
        (&changed, &batch, 3),
        (&denied, &batch, 3),
        (&policy, &batch, 3),
        (&ctx, &batch, DEADLINE),
    ] {
        let mut sink = sink(&ctx, &batch);
        let mut delivery = confirmed(&ctx, &batch, &mut sink);
        delivery.halt(Halt::Pause).unwrap();
        assert!(delivery.resume(OPERATOR, current, data, time).is_err());
        assert_eq!(
            delivery.resume(OPERATOR, &ctx, &batch, 1),
            Err(InvalidTransition)
        );
        assert_eq!(delivery.status(), DeliveryStatus::Blocked);
        assert_eq!(delivery.sink().submissions(), 0);
    }
}

#[test]
fn tampered_or_substituted_rows_cannot_enter_a_confirmed_wave() {
    let batch = generate(2);
    let ctx = context(SelfConfirm);
    let mut missing = batch.clone();
    missing.rows[0].item = None;
    let mut altered = batch.clone();
    altered.rows[1]
        .item
        .as_mut()
        .unwrap()
        .draft
        .body_text
        .clear();
    let mut template = batch.clone();
    template.template_sha256.clear();
    for wrong in [generate(3), missing, altered, template] {
        let mut sink = sink(&ctx, &batch);
        let mut delivery = confirmed(&ctx, &batch, &mut sink);
        assert!(matches!(
            delivery.dispatch(&wrong, 3, |_| submit(&ctx, Accepted)),
            Err(Approval(_))
        ));
        assert_eq!(
            delivery.dispatch(&batch, 2, |_| submit(&ctx, Accepted)),
            Err(InvalidTransition)
        );
        assert_eq!(delivery.sink().submissions(), 0);
    }
}

#[test]
fn partial_success_requires_lookup_and_exact_matching_late_receipts() {
    let batch = generate(6);
    for policy in [SelfConfirm, DualReview] {
        let ctx = context(policy);
        let mut sink = sink(&ctx, &batch);
        let mut delivery = confirmed(&ctx, &batch, &mut sink);
        let outcomes = [
            Accepted,
            ReceiptLost,
            Timeout,
            Disconnected,
            InFlight,
            Rejected,
        ];
        assert_eq!(
            delivery.dispatch(&batch, 6, |row| submit(&ctx, outcomes[row - 2])),
            Ok(6)
        );
        assert_eq!(
            delivery.counts(),
            DeliveryCounts {
                pending: 0,
                in_flight: 1,
                unknown: 3,
                succeeded: 1,
                failed: 1
            }
        );
        assert_delivered(&delivery, &ctx, &batch, &[0, 1]);
        assert_eq!(
            delivery.dispatch(&batch, 6, |_| submit(&ctx, Accepted)),
            Ok(0)
        );
        assert_eq!(delivery.reconcile(usize::MAX), Err(InvalidReceipt));
        assert_eq!(delivery.reconcile(2), Ok(State::Succeeded));
        assert_eq!(delivery.reconcile(3), Ok(State::Succeeded));
        assert_eq!(delivery.reconcile(5), Ok(State::Unknown));
        assert_eq!(delivery.reconcile(6), Ok(State::InFlight));
        assert_eq!(delivery.reconcile(7), Ok(State::Failed));
        assert_eq!(
            delivery.dispatch(&batch, 6, |_| submit(&ctx, Accepted)),
            Ok(0)
        );
        assert_eq!(delivery.sink().submissions(), 6);
        let disconnected = delivery.recipients()[3].key.clone();
        let in_flight = delivery.recipients()[4].key.clone();
        assert_eq!(delivery.settle("unknown", 1, true), Err(InvalidReceipt));
        assert_eq!(delivery.settle(&disconnected, 2, true), Err(InvalidReceipt));
        delivery.settle(&disconnected, 1, false).unwrap();
        delivery.settle(&in_flight, 1, true).unwrap();
        assert_eq!(delivery.settle(&in_flight, 1, false), Err(InvalidReceipt));
        assert_eq!(
            delivery.dispatch(&batch, 6, |_| submit(&ctx, Accepted)),
            Ok(0)
        );
        assert_eq!(delivery.reconcile(6), Ok(State::Succeeded));
        assert_eq!(delivery.reconcile(4), Ok(State::Pending));
        assert_eq!(delivery.reconcile(5), Ok(State::Pending));
        let mut retries = Vec::new();
        assert_eq!(
            delivery.dispatch(&batch, 6, |row| {
                retries.push(row);
                submit(&ctx, Accepted)
            }),
            Ok(2)
        );
        assert_eq!(retries, [4, 5]);
        assert_eq!(
            delivery.settle(&disconnected, 1, false),
            Err(InvalidReceipt)
        );
        assert_eq!(
            delivery.dispatch(&batch, 6, |_| submit(&ctx, Accepted)),
            Ok(0)
        );
        assert_eq!(
            delivery.counts(),
            DeliveryCounts {
                succeeded: 5,
                failed: 1,
                ..Default::default()
            }
        );
        assert_eq!(
            delivery
                .recipients()
                .iter()
                .map(|r| r.attempts)
                .collect::<Vec<_>>(),
            [1, 1, 2, 2, 1, 1]
        );
        assert_eq!(delivery.sink().submissions(), 8);
        assert_delivered(&delivery, &ctx, &batch, &[0, 1, 2, 3, 4]);
    }
}

#[test]
fn duplicate_session_recovers_attempts_and_cannot_replace_the_snapshot() {
    let batch = generate(5);
    let ctx = context(DualReview);
    let mut sink = sink(&ctx, &batch);
    let outcomes = [Accepted, ReceiptLost, InFlight, Disconnected, Timeout];
    {
        let mut first = confirmed(&ctx, &batch, &mut sink);
        first
            .dispatch(&batch, 5, |row| submit(&ctx, outcomes[row - 2]))
            .unwrap();
        assert_delivered(&first, &ctx, &batch, &[0, 1]);
    }
    let mut changed = ctx.clone();
    changed.batch_version += 1;
    assert!(matches!(
        BatchDelivery::new(approved(&changed, &batch), &mut sink),
        Err(SnapshotMismatch)
    ));
    let mut duplicate = confirmed(&ctx, &batch, &mut sink);
    assert_eq!(
        duplicate.dispatch(&batch, 5, |_| submit(&ctx, Accepted)),
        Ok(0)
    );
    assert_eq!(duplicate.sink().submissions(), 5);
    assert_eq!(duplicate.reconcile(3), Ok(State::Succeeded));
    assert_eq!(duplicate.reconcile(4), Ok(State::InFlight));
    assert_eq!(duplicate.reconcile(5), Ok(State::Unknown));
    assert_eq!(duplicate.reconcile(6), Ok(State::Pending));
    assert_eq!(
        duplicate.dispatch(&batch, 5, |_| submit(&ctx, Accepted)),
        Ok(1)
    );
    assert_eq!(duplicate.sink().submissions(), 6);
    assert_delivered(&duplicate, &ctx, &batch, &[0, 1, 4]);
}

#[test]
fn verified_absence_exhausts_a_fixed_attempt_budget_across_reopen() {
    let batch = generate(1);
    let ctx = context(SelfConfirm);
    let mut sink = sink(&ctx, &batch);
    for attempt in 1..=MAX_ATTEMPTS {
        let mut delivery = confirmed(&ctx, &batch, &mut sink);
        if attempt > 1 {
            assert_eq!(
                delivery.dispatch(&batch, 1, |_| submit(&ctx, Accepted)),
                Ok(0)
            );
            assert_eq!(delivery.reconcile(2), Ok(State::Pending));
        }
        assert_eq!(
            delivery.dispatch(&batch, 1, |_| submit(&ctx, Timeout)),
            Ok(1)
        );
        assert_eq!(delivery.recipients()[0].attempts, attempt);
        assert_eq!(delivery.counts().unknown, 1);
    }
    let mut delivery = confirmed(&ctx, &batch, &mut sink);
    assert_eq!(delivery.reconcile(2), Ok(State::Failed));
    assert_eq!(
        delivery.dispatch(&batch, 1, |_| submit(&ctx, Accepted)),
        Ok(0)
    );
    assert_eq!(delivery.sink().submissions(), usize::from(MAX_ATTEMPTS));
    assert_delivered(&delivery, &ctx, &batch, &[]);
    let reopened = confirmed(&ctx, &batch, &mut sink);
    assert_eq!(reopened.counts().failed, 1);
}

#[test]
fn capacity_limits_fail_before_any_partial_submission() {
    let batch = generate(2);
    let ctx = context(SelfConfirm);
    let gate = approved(&ctx, &batch);
    let mut snapshot = gate.snapshot().clone();
    for capacity in [0, BatchOutputLimits::default().max_rows + 1, usize::MAX] {
        assert!(matches!(
            SyntheticSink::new(&snapshot, DEADLINE, capacity),
            Err(LimitExceeded)
        ));
    }
    let mut small = SyntheticSink::new(&snapshot, DEADLINE, 1).unwrap();
    let mut delivery = BatchDelivery::new(gate, &mut small).unwrap();
    assert_eq!(
        delivery.confirm(OPERATOR, &snapshot.sha256, &ctx, &batch, 1),
        Err(LimitExceeded)
    );
    assert_eq!(delivery.sink().submissions(), 0);
    snapshot.sha256.clear();
    assert!(matches!(
        SyntheticSink::new(&snapshot, DEADLINE, 2),
        Err(SnapshotMismatch)
    ));
    let mut sink = sink(&ctx, &batch);
    let mut delivery = confirmed(&ctx, &batch, &mut sink);
    for size in [0, MAX_WAVE + 1, usize::MAX] {
        assert_eq!(
            delivery.dispatch(&batch, size, |_| submit(&ctx, Accepted)),
            Err(LimitExceeded)
        );
    }
    let mut oversized = batch.clone();
    oversized.rows.resize(
        BatchOutputLimits::default().max_rows + 1,
        batch.rows[0].clone(),
    );
    assert_eq!(
        delivery.dispatch(&oversized, 1, |_| submit(&ctx, Accepted)),
        Err(Approval(ApprovalError::LimitExceeded))
    );
    assert_eq!(delivery.sink().submissions(), 0);
}

#[test]
fn unresolved_receipts_apply_backpressure_until_lookup_frees_space() {
    let batch = generate(MAX_OUTSTANDING + 2);
    let ctx = context(SelfConfirm);
    let mut sink = sink(&ctx, &batch);
    let mut delivery = confirmed(&ctx, &batch, &mut sink);
    assert_eq!(
        delivery.dispatch(&batch, MAX_WAVE, |row| submit(
            &ctx,
            if row == 2 { ReceiptLost } else { InFlight }
        )),
        Ok(MAX_OUTSTANDING)
    );
    assert_eq!(
        delivery.dispatch(&batch, 2, |_| submit(&ctx, InFlight)),
        Ok(0)
    );
    assert_eq!(delivery.counts().pending, 2);
    assert_eq!(delivery.reconcile(2), Ok(State::Succeeded));
    assert_eq!(
        delivery.dispatch(&batch, 2, |_| submit(&ctx, InFlight)),
        Ok(1)
    );
    assert_eq!(delivery.counts().in_flight, MAX_OUTSTANDING);
    assert_eq!(delivery.counts().pending, 1);
    assert_delivered(&delivery, &ctx, &batch, &[0]);
    let before = delivery.counts();
    let reopened = confirmed(&ctx, &batch, &mut sink);
    assert_eq!(reopened.counts(), before);
}
