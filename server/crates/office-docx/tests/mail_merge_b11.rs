//! B11 (#1160) acceptance cases. Synthetic B09/B10 inputs only.
#![forbid(unsafe_code)]

use setjoin_office_docx::mail_merge::{
    apply_user_draft_edit, compute_data_table_content_sha256, generate_batch, parse_csv,
    ApprovalContext,
    ApprovalDecision::*,
    ApprovalError::{self, *},
    ApprovalPolicy::{self, *},
    ApprovalStatus::*,
    BatchApproval, BatchGenerationConfig, BatchOutputLimits, BatchRowStatus, CsvOptions,
    DataVersion, DraftUserEdit, FieldMapping, MailMergeAttachment, MailMergeAttachmentSpec,
    MailMergeBatchResult, MailMergeTemplate, MergeMapping,
};
use setjoin_office_docx::review::ReviewDocument;

const SOURCE: &str = "email,name\na@example.test,Ada\nb@example.test,Bo\n";
const TEMPLATE: &str = "Dear {{name}}";
const INITIATOR: u128 = 11;
const REVIEWER: u128 = 22;
const OTHER: u128 = 33;
type ContextEdit = fn(&mut ApprovalContext);

fn context(policy: ApprovalPolicy) -> ApprovalContext {
    ApprovalContext {
        batch_id: 42,
        batch_version: 2,
        initiator_id: INITIATOR,
        sender_id: 44,
        sender_email: "sender@example.test".into(),
        can_send: true,
        reviewer_id: (policy == DualReview).then_some(REVIEWER),
        permissions_version: 3,
        policy,
        policy_version: 4,
    }
}

fn generate(source: &str, text: &str) -> MailMergeBatchResult {
    let table = parse_csv(source.as_bytes(), &CsvOptions::default()).unwrap();
    let review = ReviewDocument::from_paragraphs([text]).unwrap();
    let template = MailMergeTemplate::from_review_document(&review).unwrap();
    let mapping = MergeMapping::new(
        "Hello {{name}}",
        "email",
        vec![FieldMapping::new("name", "name", true)],
    )
    .unwrap();
    let mut config = BatchGenerationConfig::new("Notice for {{name}}", mapping);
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
    gate.decide(INITIATOR, Confirm, ctx, batch).unwrap();
    if ctx.policy == DualReview {
        gate.decide(REVIEWER, Approve, ctx, batch).unwrap();
    }
    gate.check_release(ctx, batch).unwrap();
    gate
}

#[test]
fn only_the_initiator_can_self_confirm() {
    let ctx = context(SelfConfirm);
    let batch = generate(SOURCE, TEMPLATE);
    let mut gate = BatchApproval::new(&ctx, &batch).unwrap();
    assert_eq!(gate.snapshot().context, ctx);
    assert_eq!(
        gate.check_release(&ctx, &batch),
        Err(Blocked(AwaitingConfirmation))
    );
    assert_eq!(gate.decide(OTHER, Confirm, &ctx, &batch), Err(WrongActor));
    assert_eq!(gate.status(), AwaitingConfirmation);
    gate.decide(INITIATOR, Confirm, &ctx, &batch).unwrap();
    assert_eq!(gate.status(), Approved);
    gate.check_release(&ctx, &batch).unwrap();
}

#[test]
fn dual_review_requires_confirmation_then_the_authorized_second_principal() {
    let ctx = context(DualReview);
    let batch = generate(SOURCE, TEMPLATE);
    let mut gate = BatchApproval::new(&ctx, &batch).unwrap();
    assert_eq!(
        gate.decide(REVIEWER, Approve, &ctx, &batch),
        Err(InvalidTransition)
    );
    gate.decide(INITIATOR, Confirm, &ctx, &batch).unwrap();
    for actor in [INITIATOR, OTHER] {
        assert_eq!(gate.decide(actor, Approve, &ctx, &batch), Err(WrongActor));
        assert_eq!(gate.decide(actor, Reject, &ctx, &batch), Err(WrongActor));
        assert_eq!(
            gate.check_release(&ctx, &batch),
            Err(Blocked(AwaitingReview))
        );
    }
    gate.decide(REVIEWER, Approve, &ctx, &batch).unwrap();
    assert_eq!(gate.decide(OTHER, Revoke, &ctx, &batch), Err(WrongActor));
    gate.check_release(&ctx, &batch).unwrap();
}

#[test]
fn rejection_and_withdrawal_are_terminal_even_for_previous_approvers() {
    let batch = generate(SOURCE, TEMPLATE);
    for policy in [SelfConfirm, DualReview] {
        let ctx = context(policy);
        let mut rejected = BatchApproval::new(&ctx, &batch).unwrap();
        if policy == DualReview {
            rejected.decide(INITIATOR, Confirm, &ctx, &batch).unwrap();
        }
        rejected
            .decide(ctx.reviewer_id.unwrap_or(INITIATOR), Reject, &ctx, &batch)
            .unwrap();
        assert_eq!(rejected.check_release(&ctx, &batch), Err(Blocked(Rejected)));
        assert_eq!(
            rejected.decide(REVIEWER, Approve, &ctx, &batch),
            Err(Blocked(Rejected))
        );
        for actor in [Some(INITIATOR), ctx.reviewer_id].into_iter().flatten() {
            let mut gate = approved(&ctx, &batch);
            gate.decide(actor, Revoke, &ctx, &batch).unwrap();
            assert_eq!(gate.check_release(&ctx, &batch), Err(Blocked(Revoked)));
            assert_eq!(
                gate.decide(INITIATOR, Confirm, &ctx, &batch),
                Err(Blocked(Revoked))
            );
        }
    }
}

#[test]
fn invalid_or_missing_authority_fails_closed_at_start_and_release() {
    let batch = generate(SOURCE, TEMPLATE);
    let ctx = context(DualReview);
    let cases: &[(ContextEdit, ApprovalError)] = &[
        (|c| c.policy = ApprovalPolicy::default(), UnknownPolicy),
        (|c| c.policy_version = 0, UnknownPolicy),
        (|c| c.reviewer_id = Some(INITIATOR), PermissionDenied),
        (|c| c.reviewer_id = None, PermissionDenied),
        (|c| c.can_send = false, PermissionDenied),
        (|c| c.permissions_version = 0, PermissionDenied),
        (|c| c.sender_email.clear(), InvalidIdentity),
        (|c| c.initiator_id = 0, InvalidIdentity),
        (|c| c.sender_id = 0, InvalidIdentity),
        (|c| c.reviewer_id = Some(0), InvalidIdentity),
        (|c| c.batch_id = 0, InvalidBatch),
        (|c| c.batch_version = 0, InvalidBatch),
    ];
    for &(edit, error) in cases {
        let mut invalid = ctx.clone();
        edit(&mut invalid);
        assert_eq!(BatchApproval::new(&invalid, &batch).unwrap_err(), error);
        let mut gate = approved(&ctx, &batch);
        assert_eq!(gate.check_release(&invalid, &batch), Err(error));
        assert_eq!(gate.check_release(&ctx, &batch), Err(Blocked(Invalidated)));
    }
}

#[test]
fn identity_permissions_policy_and_revision_changes_require_new_consent() {
    let batch = generate(SOURCE, TEMPLATE);
    let ctx = context(DualReview);
    let edits: &[ContextEdit] = &[
        |c| c.batch_id += 1,
        |c| c.batch_version += 2,
        |c| c.initiator_id = OTHER,
        |c| c.sender_id += 1,
        |c| c.sender_email = "other@example.test".into(),
        |c| c.reviewer_id = Some(OTHER),
        |c| c.permissions_version += 2,
        |c| c.policy = SelfConfirm,
        |c| c.policy_version += 1,
    ];
    for edit in edits {
        let mut changed = ctx.clone();
        edit(&mut changed);
        let mut gate = approved(&ctx, &batch);
        let fresh = BatchApproval::new(&changed, &batch).unwrap();
        assert_ne!(fresh.snapshot().sha256, gate.snapshot().sha256);
        assert_eq!(
            gate.check_release(&changed, &batch),
            Err(Blocked(Invalidated))
        );
        assert_eq!(gate.check_release(&ctx, &batch), Err(Blocked(Invalidated)));
    }
}

#[test]
fn snapshot_has_canonical_field_order_and_binds_every_recipient() {
    let ctx = context(DualReview);
    let batch = generate(SOURCE, TEMPLATE);
    let gate = BatchApproval::new(&ctx, &batch).unwrap();
    // Independent v1 encoding for this two-row fixture. All seals are 64-byte hex.
    let mut wire = b"setjoin/mail-merge/approval/v1\0".to_vec();
    wire.extend(42_u128.to_be_bytes());
    wire.extend(2_u64.to_be_bytes());
    wire.extend(11_u128.to_be_bytes());
    wire.extend(44_u128.to_be_bytes());
    wire.extend(19_u64.to_be_bytes());
    wire.extend(b"sender@example.test");
    wire.push(1);
    wire.extend(22_u128.to_be_bytes());
    wire.extend(3_u64.to_be_bytes());
    wire.push(2);
    wire.extend(4_u64.to_be_bytes());
    wire.extend(64_u64.to_be_bytes());
    wire.extend(batch.batch_state_sha256.as_bytes());
    wire.extend(2_u64.to_be_bytes());
    for row in &batch.rows {
        wire.extend(64_u64.to_be_bytes());
        wire.extend(row.item.as_ref().unwrap().draft.content_sha256.as_bytes());
    }
    assert_eq!(
        gate.snapshot().sha256,
        DataVersion::from_bytes(&wire).as_str()
    );
    let independent = generate(SOURCE, TEMPLATE);
    assert_eq!(
        gate.snapshot(),
        BatchApproval::new(&ctx, &independent).unwrap().snapshot()
    );
}

#[test]
fn different_template_data_or_recipient_order_cannot_reuse_approval() {
    let batch = generate(SOURCE, TEMPLATE);
    for changed in [
        generate(SOURCE, "New {{name}}"),
        generate(&SOURCE.replace("Ada", "Ann"), TEMPLATE),
        generate(&SOURCE.replace("a@", "x@"), TEMPLATE),
        generate(
            "email,name\nb@example.test,Bo\na@example.test,Ada\n",
            TEMPLATE,
        ),
        generate("email,name\na@example.test,Ada\n", TEMPLATE),
    ] {
        for policy in [SelfConfirm, DualReview] {
            let ctx = context(policy);
            let mut gate = approved(&ctx, &batch);
            assert_eq!(
                gate.check_release(&ctx, &changed),
                Err(Blocked(Invalidated))
            );
        }
    }
}

#[test]
fn edits_invalidate_pending_and_completed_approval_and_allow_fresh_review() {
    let batch = generate(SOURCE, TEMPLATE);
    let replacement =
        MailMergeAttachment::from_bytes("terms.txt", "text/plain", b"otherbytes").unwrap();
    for edit in [
        DraftUserEdit {
            subject: Some("Edited notice".into()),
            ..Default::default()
        },
        DraftUserEdit {
            body_text: Some("A much longer message".into()),
            ..Default::default()
        },
        DraftUserEdit {
            attachments: Some(vec![replacement]),
            ..Default::default()
        },
        DraftUserEdit {
            attachments: Some(vec![]),
            ..Default::default()
        },
        // A version-only edit must invalidate even if the final bytes match.
        DraftUserEdit::default(),
    ] {
        let mut changed = batch.clone();
        apply_user_draft_edit(&mut changed.rows[1].item.as_mut().unwrap().draft, edit).unwrap();
        assert_eq!(changed.batch_state_sha256, batch.batch_state_sha256);
        let ctx = context(DualReview);
        let mut pending = BatchApproval::new(&ctx, &batch).unwrap();
        pending.decide(INITIATOR, Confirm, &ctx, &batch).unwrap();
        assert_eq!(
            pending.decide(REVIEWER, Approve, &ctx, &changed),
            Err(Blocked(Invalidated))
        );
        assert_eq!(
            pending.decide(REVIEWER, Approve, &ctx, &batch),
            Err(Blocked(Invalidated))
        );
        for policy in [SelfConfirm, DualReview] {
            let ctx = context(policy);
            let mut gate = approved(&ctx, &batch);
            assert_eq!(
                gate.check_release(&ctx, &changed),
                Err(Blocked(Invalidated))
            );
            let fresh = approved(&ctx, &changed);
            assert_ne!(fresh.snapshot().sha256, gate.snapshot().sha256);
        }
    }
}

#[test]
fn equal_draft_versions_with_different_attachment_bytes_need_separate_reviews() {
    let original = generate(SOURCE, TEMPLATE);
    let edit = |payload: &[u8]| {
        let mut batch = original.clone();
        let attachment =
            MailMergeAttachment::from_bytes("terms.txt", "text/plain", payload).unwrap();
        let draft = &mut batch.rows[0].item.as_mut().unwrap().draft;
        apply_user_draft_edit(
            draft,
            DraftUserEdit {
                attachments: Some(vec![attachment]),
                ..Default::default()
            },
        )
        .unwrap();
        batch
    };
    let first = edit(b"version A");
    let second = edit(b"version B");
    assert_eq!(first.batch_state_sha256, second.batch_state_sha256);
    for policy in [SelfConfirm, DualReview] {
        let ctx = context(policy);
        let mut gate = approved(&ctx, &first);
        assert_eq!(gate.check_release(&ctx, &second), Err(Blocked(Invalidated)));
        assert_ne!(
            gate.snapshot().sha256,
            approved(&ctx, &second).snapshot().sha256
        );
    }
}

#[test]
fn byte_tampering_and_inconsistent_manifests_poison_prior_approval() {
    let ctx = context(DualReview);
    let batch = generate(SOURCE, TEMPLATE);
    let mutations: &[fn(&mut MailMergeBatchResult)] = &[
        |b| b.rows[0].item.as_mut().unwrap().docx.bytes[0] ^= 1,
        |b| b.rows[1].item.as_mut().unwrap().pdf.bytes[0] ^= 1,
        |b| b.rows[0].item.as_mut().unwrap().draft.subject.push('!'),
        |b| b.rows[0].item.as_mut().unwrap().draft.body_text.push('!'),
        |b| b.rows[1].item.as_mut().unwrap().draft.attachments[0].sha256 = "a".repeat(64),
        |b| b.rows[1].item.as_mut().unwrap().draft.attachments[0].filename = "../x".into(),
        |b| b.rows[0].item.as_mut().unwrap().draft.recipient_email = "x@example.test".into(),
        |b| {
            b.rows[0]
                .item
                .as_mut()
                .unwrap()
                .draft
                .source_content_sha256
                .clear()
        },
        |b| b.rows[0].item.as_mut().unwrap().draft.config_sha256.clear(),
        |b| b.rows[1].item.as_mut().unwrap().template_sha256.clear(),
        |b| b.rows[1].item.as_mut().unwrap().data_source_sha256.clear(),
        |b| b.artifact_digests.values_mut().next().unwrap().clear(),
        |b| b.batch_state_sha256.clear(),
        |b| b.template_sha256.clear(),
        |b| b.data_source_sha256 = "A".repeat(64),
        |b| b.rows.swap(0, 1),
        |b| b.rows[1] = b.rows[0].clone(),
        |b| b.rows[0].attempt += 1,
        |b| b.rows[1].item = None,
        |b| b.rows[1].status = BatchRowStatus::Failed,
        |b| b.rows[1].status = BatchRowStatus::SkippedUserModified,
        |b| b.rows.clear(),
    ];
    for (i, mutate) in mutations.iter().enumerate() {
        let mut changed = batch.clone();
        mutate(&mut changed);
        let mut gate = approved(&ctx, &batch);
        assert_eq!(
            gate.check_release(&ctx, &changed),
            Err(InvalidBatch),
            "mutation {i}"
        );
        assert_eq!(gate.status(), Invalidated);
        assert_eq!(
            BatchApproval::new(&ctx, &changed).unwrap_err(),
            InvalidBatch
        );
    }
}

#[test]
fn one_failed_recipient_blocks_the_whole_batch() {
    let batch = generate(&SOURCE.replace("b@example.test", "bad-address"), TEMPLATE);
    assert_eq!(batch.generated_count(), 1);
    assert_eq!(batch.failed_count(), 1);
    assert_eq!(
        BatchApproval::new(&context(SelfConfirm), &batch).unwrap_err(),
        InvalidBatch
    );
}

#[test]
fn oversized_inputs_fail_before_hashing_even_with_small_advertised_totals() {
    let ctx = context(SelfConfirm);
    let mut batch = generate(SOURCE, TEMPLATE);
    let limits = BatchOutputLimits::default();
    batch.total_output_bytes = 1;
    let draft = &mut batch.rows[0].item.as_mut().unwrap().draft;
    draft.attachments.resize(
        limits.max_attachments_per_row + 1,
        draft.attachments[0].clone(),
    );
    assert_eq!(BatchApproval::new(&ctx, &batch).unwrap_err(), LimitExceeded);
    let draft = &mut batch.rows[0].item.as_mut().unwrap().draft;
    draft.attachments.truncate(1);
    draft.attachments[0].filename = "a".repeat(256);
    assert_eq!(BatchApproval::new(&ctx, &batch).unwrap_err(), LimitExceeded);
    let draft = &mut batch.rows[0].item.as_mut().unwrap().draft;
    draft.attachments.clear();
    draft.body_text = "x".repeat(limits.max_artifact_bytes_per_row);
    assert_eq!(BatchApproval::new(&ctx, &batch).unwrap_err(), LimitExceeded);
    batch
        .rows
        .resize(limits.max_rows + 1, batch.rows[1].clone());
    assert_eq!(BatchApproval::new(&ctx, &batch).unwrap_err(), LimitExceeded);
}
