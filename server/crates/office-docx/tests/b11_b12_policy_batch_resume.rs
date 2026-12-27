//! B11 (#1160) approval and B12 (#1172) delivery across a pause.
#![forbid(unsafe_code)]

use setjoin_office_docx::mail_merge::{
    compute_data_table_content_sha256,
    delivery::{
        BatchDelivery, DeliveryError, DeliveryStatus, Dispatch, Halt, RecipientState,
        SyntheticOutcome, SyntheticSink,
    },
    generate_batch, parse_csv, ApprovalContext,
    ApprovalDecision::{Approve, Confirm, Reject},
    ApprovalError, ApprovalPolicy, ApprovalStatus, BatchApproval, BatchGenerationConfig,
    CsvOptions, FieldMapping, MailMergeBatchResult, MailMergeTemplate, MergeMapping,
};
use setjoin_office_docx::review::ReviewDocument;

const INITIATOR: u128 = 11;
const REVIEWER: u128 = 22;
const TEMPLATE: &str = "Dear {{name}}";
const SOURCE: &str = "email,name\nada@example.test,Ada\nbo@example.test,Bo\ncy@example.test,Cy\n";

fn context(policy: ApprovalPolicy) -> ApprovalContext {
    ApprovalContext {
        batch_id: 1,
        batch_version: 1,
        initiator_id: INITIATOR,
        sender_id: 33,
        sender_email: "sender@example.test".into(),
        can_send: true,
        reviewer_id: (policy == ApprovalPolicy::DualReview).then_some(REVIEWER),
        permissions_version: 1,
        policy,
        policy_version: 1,
    }
}

fn generate(text: &str, source: &str) -> MailMergeBatchResult {
    let table = parse_csv(source.as_bytes(), &CsvOptions::default()).unwrap();
    let document = ReviewDocument::from_paragraphs([text]).unwrap();
    let template = MailMergeTemplate::from_review_document(&document).unwrap();
    let mapping = MergeMapping::new(
        "Hello {{name}}",
        "email",
        vec![FieldMapping::new("name", "name", true)],
    )
    .unwrap();
    let mut config = BatchGenerationConfig::new("Notice for {{name}}", mapping);
    config.expected_source_content_sha256 = compute_data_table_content_sha256(&table);
    generate_batch(&template, &table, &config, &Default::default()).unwrap()
}

fn approved(ctx: &ApprovalContext, batch: &MailMergeBatchResult) -> BatchApproval {
    let mut gate = BatchApproval::new(ctx, batch).unwrap();
    gate.decide(INITIATOR, Confirm, ctx, batch).unwrap();
    if ctx.policy == ApprovalPolicy::DualReview {
        gate.decide(REVIEWER, Approve, ctx, batch).unwrap();
    }
    gate.check_release(ctx, batch).unwrap();
    gate
}

fn submit(context: &ApprovalContext, now: u64, outcome: SyntheticOutcome) -> Dispatch<'_> {
    Dispatch::Submit {
        context,
        now,
        outcome,
    }
}

#[test]
fn initiator_cannot_override_missing_or_rejected_dual_review_at_delivery() {
    let ctx = context(ApprovalPolicy::DualReview);
    let batch = generate(TEMPLATE, SOURCE);
    for status in [ApprovalStatus::AwaitingReview, ApprovalStatus::Rejected] {
        let mut gate = BatchApproval::new(&ctx, &batch).unwrap();
        gate.decide(INITIATOR, Confirm, &ctx, &batch).unwrap();
        assert_eq!(
            gate.decide(INITIATOR, Approve, &ctx, &batch),
            Err(ApprovalError::WrongActor)
        );
        if status == ApprovalStatus::Rejected {
            gate.decide(REVIEWER, Reject, &ctx, &batch).unwrap();
        }
        let digest = gate.snapshot().sha256.clone();
        let mut sink = SyntheticSink::new(gate.snapshot(), 50, batch.rows.len()).unwrap();
        let mut delivery = BatchDelivery::new(gate, &mut sink).unwrap();
        assert_eq!(
            delivery.confirm(INITIATOR, &digest, &ctx, &batch, 1),
            Err(DeliveryError::Approval(ApprovalError::Blocked(status)))
        );
        assert_eq!(delivery.status(), DeliveryStatus::Blocked);
        assert_eq!(delivery.sink().submissions(), 0);
    }
}

#[test]
fn repeated_resume_skips_accepted_rows_even_when_a_receipt_was_lost() {
    let batch = generate(TEMPLATE, SOURCE);
    for policy in [ApprovalPolicy::SelfConfirm, ApprovalPolicy::DualReview] {
        let ctx = context(policy);
        let gate = approved(&ctx, &batch);
        let digest = gate.snapshot().sha256.clone();
        let mut sink = SyntheticSink::new(gate.snapshot(), 50, batch.rows.len()).unwrap();
        let mut delivery = BatchDelivery::new(gate, &mut sink).unwrap();
        delivery
            .confirm(INITIATOR, &digest, &ctx, &batch, 1)
            .unwrap();

        // CSV row 1 is the header. Pause after each of the first two recipients.
        for (row, now, outcome) in [
            (2, 2, SyntheticOutcome::Accepted),
            (3, 4, SyntheticOutcome::ReceiptLost),
        ] {
            assert_eq!(
                delivery.dispatch(&batch, 3, |index| {
                    if index == row {
                        submit(&ctx, now, outcome)
                    } else {
                        Dispatch::Halt(Halt::Pause)
                    }
                }),
                Ok(1)
            );
            assert_eq!(delivery.status(), DeliveryStatus::Paused);
            assert_eq!(delivery.sink().delivered().count(), row - 1);
            assert_eq!(
                delivery.resume(REVIEWER, &ctx, &batch, now + 1),
                Err(DeliveryError::Approval(ApprovalError::WrongActor))
            );
            delivery.resume(INITIATOR, &ctx, &batch, now + 1).unwrap();
        }
        assert_eq!(delivery.counts().unknown, 1);
        assert_eq!(
            delivery.dispatch(&batch, 3, |row| {
                assert_eq!(row, 4);
                submit(&ctx, 6, SyntheticOutcome::Accepted)
            }),
            Ok(1)
        );
        assert_eq!(delivery.reconcile(3), Ok(RecipientState::Succeeded));
        assert_eq!(delivery.dispatch(&batch, 3, |_| unreachable!()), Ok(0));
        assert_eq!(delivery.sink().submissions(), 3);
        assert_eq!(delivery.sink().delivered().count(), 3);
        for report in delivery.recipients() {
            assert_eq!(report.attempts, 1);
            assert_eq!(report.state, RecipientState::Succeeded);
            assert!(delivery.sink().delivered().any(|key| key == report.key));
        }
    }
}

#[test]
fn changed_policy_template_or_pending_recipient_permanently_blocks_partial_batch() {
    let ctx = context(ApprovalPolicy::DualReview);
    let batch = generate(TEMPLATE, SOURCE);
    let mut revised = ctx.clone();
    revised.policy_version += 1;
    let template = generate("Updated notice for {{name}}", SOURCE);
    let recipient = generate(TEMPLATE, &SOURCE.replace("cy@", "other@"));

    for (current, candidate) in [(&revised, &batch), (&ctx, &template), (&ctx, &recipient)] {
        let gate = approved(&ctx, &batch);
        let digest = gate.snapshot().sha256.clone();
        // Each replacement is valid on its own, but needs fresh consent.
        assert_ne!(
            BatchApproval::new(current, candidate)
                .unwrap()
                .snapshot()
                .sha256,
            digest
        );
        let mut sink = SyntheticSink::new(gate.snapshot(), 50, batch.rows.len()).unwrap();
        let mut delivery = BatchDelivery::new(gate, &mut sink).unwrap();
        delivery
            .confirm(INITIATOR, &digest, &ctx, &batch, 1)
            .unwrap();
        assert_eq!(
            delivery.dispatch(&batch, 1, |_| submit(&ctx, 2, SyntheticOutcome::Accepted)),
            Ok(1)
        );
        delivery.halt(Halt::Pause).unwrap();
        let accepted = delivery.recipients()[0].key.clone();
        assert_eq!(
            delivery.resume(INITIATOR, current, candidate, 3),
            Err(DeliveryError::Approval(ApprovalError::Blocked(
                ApprovalStatus::Invalidated
            )))
        );
        assert_eq!(delivery.status(), DeliveryStatus::Blocked);
        assert_eq!(
            delivery.resume(INITIATOR, &ctx, &batch, 4),
            Err(DeliveryError::InvalidTransition)
        );
        assert_eq!(
            delivery.dispatch(&batch, 3, |_| unreachable!()),
            Err(DeliveryError::InvalidTransition)
        );
        assert_eq!(delivery.counts().pending, 2);
        assert_eq!(sink.submissions(), 1);
        assert_eq!(sink.delivered().collect::<Vec<_>>(), [accepted]);
        assert!(matches!(
            BatchDelivery::new(approved(&ctx, &batch), &mut sink),
            Err(DeliveryError::InvalidTransition)
        ));
    }
}
