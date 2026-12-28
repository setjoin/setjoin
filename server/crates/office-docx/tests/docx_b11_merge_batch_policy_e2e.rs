//! B11 (#1160) confirmation and review of in-memory mail merge batches.

use setjoin_office_docx::mail_merge::{
    compute_data_table_content_sha256, generate_batch, parse_csv, retry_failed_rows,
    ApprovalContext,
    ApprovalDecision::{Approve, Confirm, Reject, Revoke},
    ApprovalError::{
        Blocked, InvalidBatch, InvalidTransition, PermissionDenied, UnknownPolicy, WrongActor,
    },
    ApprovalPolicy::{self, DualReview, SelfConfirm},
    ApprovalStatus::{
        Approved, AwaitingConfirmation, AwaitingReview, Invalidated, Rejected, Revoked,
    },
    BatchApproval, BatchGenerationConfig, BatchRowError, BatchRowStatus, CsvOptions, DataTable,
    FieldMapping, MailMergeBatchResult, MailMergeTemplate, MergeMapping,
};
use setjoin_office_docx::review::{Attribution, ReviewDocument};
use setjoin_office_docx::Document;

const INITIATOR: u128 = 11;
const REVIEWER: u128 = 22;
const SENDER: u128 = 33;
const LETTER: &str = "Dear {{name}}";

fn context(policy: ApprovalPolicy) -> ApprovalContext {
    ApprovalContext {
        batch_id: 101,
        batch_version: 1,
        initiator_id: INITIATOR,
        sender_id: SENDER,
        sender_email: "notices@example.test".into(),
        can_send: true,
        // A designated reviewer has decision rights only under dual review.
        reviewer_id: Some(REVIEWER),
        permissions_version: 1,
        policy,
        policy_version: 1,
    }
}

fn inputs() -> (DataTable, BatchGenerationConfig) {
    let csv = b"email,name\nada@example.test,Ada\nbo@example.test,Bo\n";
    let table = parse_csv(csv, &CsvOptions::default()).unwrap();
    let mapping = MergeMapping::new(
        "Hello {{name}}",
        "email",
        vec![FieldMapping::new("name", "name", true)],
    )
    .unwrap();
    let mut config = BatchGenerationConfig::new("Notice for {{name}}", mapping);
    config.expected_source_content_sha256 = compute_data_table_content_sha256(&table);
    (table, config)
}

fn generate(review: &ReviewDocument) -> MailMergeBatchResult {
    let (table, config) = inputs();
    let template = MailMergeTemplate::from_review_document(review).unwrap();
    let batch = generate_batch(&template, &table, &config, &Default::default()).unwrap();
    assert_eq!(batch.generated_count(), 2);
    batch
}

fn confirmed(ctx: &ApprovalContext, batch: &MailMergeBatchResult) -> BatchApproval {
    let mut gate = BatchApproval::new(ctx, batch).unwrap();
    gate.check_current(ctx, batch).unwrap();
    assert_eq!(
        gate.check_release(ctx, batch),
        Err(Blocked(AwaitingConfirmation))
    );
    gate.decide(INITIATOR, Confirm, ctx, batch).unwrap();
    gate
}

#[test]
fn self_confirmation_grants_no_rights_to_a_named_reviewer_or_sender() {
    let ctx = context(SelfConfirm);
    let batch = generate(&ReviewDocument::from_text(LETTER).unwrap());
    let mut gate = BatchApproval::new(&ctx, &batch).unwrap();
    for actor in [REVIEWER, SENDER] {
        assert_eq!(gate.decide(actor, Confirm, &ctx, &batch), Err(WrongActor));
        assert_eq!(gate.decide(actor, Reject, &ctx, &batch), Err(WrongActor));
    }
    gate.decide(INITIATOR, Confirm, &ctx, &batch).unwrap();
    assert_eq!(gate.status(), Approved);
    for actor in [REVIEWER, SENDER] {
        assert_eq!(gate.decide(actor, Revoke, &ctx, &batch), Err(WrongActor));
    }
    gate.check_release(&ctx, &batch).unwrap();
    gate.decide(INITIATOR, Revoke, &ctx, &batch).unwrap();
    assert_eq!(gate.check_release(&ctx, &batch), Err(Blocked(Revoked)));
}

#[test]
fn reopening_the_same_snapshot_requires_both_decisions_again() {
    let ctx = context(DualReview);
    let batch = generate(&ReviewDocument::from_text(LETTER).unwrap());
    let snapshot = {
        let mut gate = confirmed(&ctx, &batch);
        gate.decide(REVIEWER, Approve, &ctx, &batch).unwrap();
        gate.check_release(&ctx, &batch).unwrap();
        gate.snapshot().clone()
    };

    let mut reopened = BatchApproval::new(&ctx, &batch).unwrap();
    assert_eq!(reopened.snapshot(), &snapshot);
    assert_eq!(
        reopened.check_release(&ctx, &batch),
        Err(Blocked(AwaitingConfirmation))
    );
    assert_eq!(
        reopened.decide(REVIEWER, Approve, &ctx, &batch),
        Err(InvalidTransition)
    );
    reopened.decide(INITIATOR, Confirm, &ctx, &batch).unwrap();
    assert_eq!(
        reopened.check_release(&ctx, &batch),
        Err(Blocked(AwaitingReview))
    );
    for actor in [INITIATOR, SENDER] {
        assert_eq!(
            reopened.decide(actor, Approve, &ctx, &batch),
            Err(WrongActor)
        );
    }
    reopened.decide(REVIEWER, Approve, &ctx, &batch).unwrap();
    reopened.check_release(&ctx, &batch).unwrap();
}

#[test]
fn withdrawal_or_rejection_while_review_is_pending_blocks_late_approval() {
    let ctx = context(DualReview);
    let batch = generate(&ReviewDocument::from_text(LETTER).unwrap());
    for (actor, decision, terminal) in [
        (INITIATOR, Revoke, Revoked),
        (REVIEWER, Revoke, Revoked),
        (REVIEWER, Reject, Rejected),
    ] {
        let mut gate = confirmed(&ctx, &batch);
        assert_eq!(gate.status(), AwaitingReview);
        assert_eq!(gate.decide(SENDER, decision, &ctx, &batch), Err(WrongActor));
        gate.decide(actor, decision, &ctx, &batch).unwrap();
        assert_eq!(
            gate.decide(REVIEWER, Approve, &ctx, &batch),
            Err(Blocked(terminal))
        );
        assert_eq!(gate.check_release(&ctx, &batch), Err(Blocked(terminal)));
    }
}

#[test]
fn authority_changes_during_review_invalidate_confirmation_even_after_rollback() {
    let ctx = context(DualReview);
    let batch = generate(&ReviewDocument::from_text(LETTER).unwrap());
    let mut denied = ctx.clone();
    denied.can_send = false;
    let mut unknown = ctx.clone();
    unknown.policy = ApprovalPolicy::Unknown;
    let mut reassigned = ctx.clone();
    reassigned.reviewer_id = Some(44);
    let mut self_review = ctx.clone();
    self_review.reviewer_id = Some(INITIATOR);
    let mut restored = ctx.clone();
    restored.permissions_version += 2;
    for (current, error) in [
        (denied, PermissionDenied),
        (unknown, UnknownPolicy),
        (reassigned, Blocked(Invalidated)),
        (self_review, PermissionDenied),
        (restored, Blocked(Invalidated)),
        (context(SelfConfirm), Blocked(Invalidated)),
    ] {
        let mut gate = confirmed(&ctx, &batch);
        assert_eq!(gate.check_current(&current, &batch), Err(error));
        assert_eq!(gate.status(), Invalidated);
        assert_eq!(gate.snapshot().context, ctx);
        assert_eq!(
            gate.decide(REVIEWER, Approve, &ctx, &batch),
            Err(Blocked(Invalidated))
        );
        assert_eq!(gate.check_release(&ctx, &batch), Err(Blocked(Invalidated)));
    }
}

#[test]
fn resolving_a_template_comment_requires_review_even_with_identical_clean_copies() {
    let ctx = context(DualReview);
    let mut letter = ReviewDocument::from_text(LETTER).unwrap();
    let author = Attribution::parse(7, "Editor", "2026-01-02T12:00:00Z").unwrap();
    letter
        .add_comment(author, "Check greeting", 0, 0, 4)
        .unwrap();
    let original = generate(&letter);
    let mut pending = confirmed(&ctx, &original);

    letter.resolve_comment(7).unwrap();
    let resolved = generate(&letter);
    assert_ne!(original.template_sha256, resolved.template_sha256);
    for (index, greeting) in ["Dear Ada", "Dear Bo"].into_iter().enumerate() {
        let before = original.rows[index].item.as_ref().unwrap();
        let after = resolved.rows[index].item.as_ref().unwrap();
        assert_eq!(before.docx, after.docx);
        assert_eq!(before.pdf, after.pdf);
        let doc = Document::open(&after.docx.bytes).unwrap();
        assert_eq!(doc.paragraphs().unwrap()[0].text(), greeting);
    }
    assert_eq!(
        pending.decide(REVIEWER, Approve, &ctx, &resolved),
        Err(Blocked(Invalidated))
    );
    assert_eq!(
        pending.check_release(&ctx, &original),
        Err(Blocked(Invalidated))
    );

    let mut revised = ctx.clone();
    revised.batch_version += 1;
    let mut fresh = confirmed(&revised, &resolved);
    fresh
        .decide(REVIEWER, Approve, &revised, &resolved)
        .unwrap();
    fresh.check_release(&revised, &resolved).unwrap();
}

#[test]
fn a_completed_retry_cannot_reuse_consent_for_the_same_recipient_outputs() {
    let ctx = context(SelfConfirm);
    let letter = ReviewDocument::from_text(LETTER).unwrap();
    let original = generate(&letter);
    let mut gate = confirmed(&ctx, &original);
    gate.check_release(&ctx, &original).unwrap();

    // Leave the second row one byte short without changing the generation config digest.
    let template = MailMergeTemplate::from_review_document(&letter).unwrap();
    let (table, config) = inputs();
    let mut limited = config.clone();
    limited.limits.max_total_batch_bytes = original.total_output_bytes - 1;
    let partial = generate_batch(&template, &table, &limited, &Default::default()).unwrap();
    assert_eq!(partial.generated_count(), 1);
    assert_eq!(partial.rows[1].status, BatchRowStatus::Failed);
    assert_eq!(
        partial.rows[1].errors,
        [BatchRowError::OutputBudgetExceeded {
            bytes: original.total_output_bytes,
            limit: limited.limits.max_total_batch_bytes,
        }]
    );
    assert_eq!(
        BatchApproval::new(&ctx, &partial).unwrap_err(),
        InvalidBatch
    );

    let retry = retry_failed_rows(&partial, &template, &table, &config).unwrap();
    assert_eq!(
        retry.rows[0].status,
        BatchRowStatus::SkippedAlreadySucceeded
    );
    assert_eq!(retry.rows[0].attempt, 1);
    assert_eq!(retry.rows[1].status, BatchRowStatus::Generated);
    assert_eq!(retry.rows[1].attempt, 2);
    assert_eq!(retry.rows[0].item, original.rows[0].item);
    assert_eq!(retry.rows[1].item, original.rows[1].item);
    assert_ne!(retry.batch_state_sha256, original.batch_state_sha256);
    assert_eq!(gate.check_release(&ctx, &retry), Err(Blocked(Invalidated)));
    assert_eq!(
        gate.check_release(&ctx, &original),
        Err(Blocked(Invalidated))
    );
    let mut fresh = confirmed(&ctx, &retry);
    assert_ne!(fresh.snapshot().sha256, gate.snapshot().sha256);
    fresh.check_release(&ctx, &retry).unwrap();
}
