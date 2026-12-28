//! B12 (#1172) cursor behavior from CSV and reviewed drafts through synthetic delivery.

use setjoin_office_docx::mail_merge::{
    compute_data_table_content_sha256,
    delivery::{
        BatchDelivery, DeliveryCounts, DeliveryError, DeliveryStatus, Dispatch, Halt,
        RecipientState, SyntheticOutcome, SyntheticSink,
    },
    generate_batch, parse_csv, ApprovalContext, ApprovalDecision, ApprovalPolicy, BatchApproval,
    BatchGenerationConfig, CsvOptions, FieldMapping, MailMergeBatchResult, MailMergeTemplate,
    MergeMapping,
};
use setjoin_office_docx::review::ReviewDocument;

const DEADLINE: u64 = 50;
const REVIEWER: u128 = 33;
const ROWS: [usize; 5] = [2, 3, 4, 5, 6]; // CSV row 1 contains the headers.

fn generate() -> MailMergeBatchResult {
    let csv = b"email,name\n\
        zoe@example.test,Zoe\n\
        ada@example.test,Ada\n\
        mia@example.test,Mia\n\
        ben@example.test,Ben\n\
        kai@example.test,Kai\n";
    let table = parse_csv(csv, &CsvOptions::default()).unwrap();
    let document = ReviewDocument::from_paragraphs(["Dear {{name}}"]).unwrap();
    let template = MailMergeTemplate::from_review_document(&document).unwrap();
    let mapping = MergeMapping::new(
        "Hello {{name}}",
        "email",
        vec![FieldMapping::new("name", "name", true)],
    )
    .unwrap();
    let mut config = BatchGenerationConfig::new("Notice for {{name}}", mapping);
    config.expected_source_content_sha256 = compute_data_table_content_sha256(&table);
    let batch = generate_batch(&template, &table, &config, &Default::default()).unwrap();
    assert_eq!(batch.rows.len(), ROWS.len());
    batch
}

fn approve(batch: &MailMergeBatchResult) -> (ApprovalContext, BatchApproval) {
    let context = ApprovalContext {
        batch_id: 7,
        batch_version: 1,
        initiator_id: 11,
        sender_id: 22,
        sender_email: "sender@example.test".into(),
        can_send: true,
        reviewer_id: Some(REVIEWER),
        permissions_version: 1,
        policy: ApprovalPolicy::DualReview,
        policy_version: 1,
    };
    let mut approval = BatchApproval::new(&context, batch).unwrap();
    approval
        .decide(
            context.initiator_id,
            ApprovalDecision::Confirm,
            &context,
            batch,
        )
        .unwrap();
    approval
        .decide(REVIEWER, ApprovalDecision::Approve, &context, batch)
        .unwrap();
    (context, approval)
}

fn confirmed<'a>(
    context: &ApprovalContext,
    batch: &MailMergeBatchResult,
    approval: BatchApproval,
    sink: &'a mut SyntheticSink,
) -> BatchDelivery<'a> {
    let digest = approval.snapshot().sha256.clone();
    let mut delivery = BatchDelivery::new(approval, sink).unwrap();
    // The generation seal alone does not bind the operator's approval context.
    assert_eq!(
        delivery.confirm(
            context.initiator_id,
            &batch.batch_state_sha256,
            context,
            batch,
            1
        ),
        Err(DeliveryError::SnapshotMismatch)
    );
    assert_eq!(delivery.status(), DeliveryStatus::Unconfirmed);
    assert_eq!(
        delivery.dispatch(batch, 1, |_| unreachable!()),
        Err(DeliveryError::InvalidTransition)
    );
    assert_eq!(delivery.sink().submissions(), 0);
    delivery
        .confirm(context.initiator_id, &digest, context, batch, 1)
        .unwrap();
    delivery
}

fn submit(context: &ApprovalContext, now: u64, outcome: SyntheticOutcome) -> Dispatch<'_> {
    Dispatch::Submit {
        context,
        now,
        outcome,
    }
}

#[test]
fn pausing_before_any_recipient_leaves_that_row_first_in_the_next_wave() {
    let batch = generate();
    for (cut, &pause_at) in ROWS.iter().enumerate() {
        let (ctx, approval) = approve(&batch);
        let mut sink = SyntheticSink::new(approval.snapshot(), DEADLINE, ROWS.len()).unwrap();
        let mut delivery = confirmed(&ctx, &batch, approval, &mut sink);
        let mut visited = Vec::new();
        assert_eq!(
            delivery.dispatch(&batch, ROWS.len(), |row| {
                visited.push(row);
                if row == pause_at {
                    Dispatch::Halt(Halt::Pause)
                } else {
                    submit(&ctx, 2, SyntheticOutcome::Accepted)
                }
            }),
            Ok(cut)
        );
        assert_eq!(visited, &ROWS[..=cut]);
        assert_eq!(delivery.status(), DeliveryStatus::Paused);
        assert_eq!(
            delivery.counts(),
            DeliveryCounts {
                succeeded: cut,
                pending: ROWS.len() - cut,
                ..Default::default()
            }
        );
        assert_eq!(
            delivery.dispatch(&batch, 2, |_| unreachable!()),
            Err(DeliveryError::InvalidTransition)
        );
        assert_eq!(delivery.sink().submissions(), cut);
        assert_eq!(delivery.sink().delivered().count(), cut);

        delivery.resume(ctx.initiator_id, &ctx, &batch, 3).unwrap();
        for expected in ROWS[cut..].chunks(2) {
            visited.clear();
            assert_eq!(
                delivery.dispatch(&batch, 2, |row| {
                    visited.push(row);
                    submit(&ctx, 4, SyntheticOutcome::Accepted)
                }),
                Ok(expected.len())
            );
            assert_eq!(visited, expected);
        }
        assert_eq!(delivery.dispatch(&batch, 2, |_| unreachable!()), Ok(0));
        assert_eq!(delivery.sink().submissions(), ROWS.len());
        assert_eq!(delivery.sink().delivered().count(), ROWS.len());
        assert_eq!(delivery.recipients().len(), ROWS.len());
        for (report, row) in delivery.recipients().iter().zip(&batch.rows) {
            let draft = &row.item.as_ref().unwrap().draft;
            assert_eq!(report.row_index, row.row_index);
            assert_eq!(report.recipient, draft.recipient_email);
            assert_eq!(report.content_sha256, draft.content_sha256);
            assert_eq!(report.state, RecipientState::Succeeded);
            assert_eq!(report.attempts, 1);
            assert!(delivery.sink().delivered().any(|key| key == report.key));
        }
    }
}

#[test]
fn verified_non_acceptance_reopens_an_earlier_row_before_the_unsent_tail() {
    let batch = generate();
    let (ctx, approval) = approve(&batch);
    let mut sink = SyntheticSink::new(approval.snapshot(), DEADLINE, ROWS.len()).unwrap();
    let mut delivery = confirmed(&ctx, &batch, approval, &mut sink);
    assert_eq!(
        delivery.dispatch(&batch, 4, |row| match row {
            2 => submit(&ctx, 2, SyntheticOutcome::Accepted),
            3 => submit(&ctx, 2, SyntheticOutcome::InFlight),
            4 => submit(&ctx, 2, SyntheticOutcome::Rejected),
            5 => Dispatch::Halt(Halt::Pause),
            _ => unreachable!(),
        }),
        Ok(3)
    );
    let key = delivery.recipients()[1].key.clone();
    delivery.resume(ctx.initiator_id, &ctx, &batch, 3).unwrap();
    assert_eq!(
        delivery.dispatch(&batch, 1, |row| {
            assert_eq!(row, 5);
            submit(&ctx, 4, SyntheticOutcome::Accepted)
        }),
        Ok(1)
    );
    delivery.halt(Halt::Pause).unwrap();
    delivery.settle(&key, 1, false).unwrap();
    assert_eq!(delivery.counts().in_flight, 1);
    assert_eq!(delivery.reconcile(3), Ok(RecipientState::Pending));
    assert_eq!(delivery.status(), DeliveryStatus::Paused);
    assert_eq!(delivery.sink().submissions(), 4);

    delivery.resume(ctx.initiator_id, &ctx, &batch, 5).unwrap();
    let mut resumed = Vec::new();
    assert_eq!(
        delivery.dispatch(&batch, 2, |row| {
            resumed.push(row);
            submit(&ctx, 6, SyntheticOutcome::Accepted)
        }),
        Ok(2)
    );
    assert_eq!(resumed, [3, 6]);
    assert_eq!(delivery.recipients()[1].key, key);
    assert_eq!(delivery.recipients()[1].attempts, 2);
    assert_eq!(delivery.recipients()[2].state, RecipientState::Failed);
    assert_eq!(delivery.recipients()[2].attempts, 1);
    assert_eq!(delivery.counts().succeeded, 4);
    assert_eq!(delivery.sink().submissions(), 6);
    assert_eq!(delivery.sink().delivered().count(), 4);
    assert_eq!(delivery.dispatch(&batch, 1, |_| unreachable!()), Ok(0));
}

#[test]
fn expiry_while_paused_blocks_the_tail_but_preserves_a_lost_acceptance() {
    let batch = generate();
    let (ctx, approval) = approve(&batch);
    let mut sink = SyntheticSink::new(approval.snapshot(), DEADLINE, ROWS.len()).unwrap();
    let mut delivery = confirmed(&ctx, &batch, approval, &mut sink);
    assert_eq!(
        delivery.dispatch(&batch, 1, |row| {
            assert_eq!(row, 2);
            submit(&ctx, DEADLINE - 1, SyntheticOutcome::ReceiptLost)
        }),
        Ok(1)
    );
    delivery.halt(Halt::Pause).unwrap();
    assert_eq!(delivery.counts().unknown, 1);
    assert_eq!(
        delivery.resume(ctx.initiator_id, &ctx, &batch, DEADLINE),
        Err(DeliveryError::Expired)
    );
    assert_eq!(delivery.reconcile(2), Ok(RecipientState::Succeeded));
    assert_eq!(delivery.status(), DeliveryStatus::Blocked);
    assert_eq!(
        delivery.dispatch(&batch, 2, |_| unreachable!()),
        Err(DeliveryError::InvalidTransition)
    );
    assert_eq!(delivery.counts().pending, 4);
    assert_eq!(delivery.sink().submissions(), 1);
    assert_eq!(
        delivery.sink().delivered().collect::<Vec<_>>(),
        [delivery.recipients()[0].key.as_str()]
    );
}
