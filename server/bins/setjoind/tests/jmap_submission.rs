//! Submission behavior through the HTTP gateway.
use crate::jmap_email_oracle::mail_case;

mail_case!(submission_get, "submission-get");
mail_case!(submission_query, "submission-query");
mail_case!(submission_get_cross_tenant, "submission-get-cross-tenant");
mail_case!(submission_get_malformed, "submission-get-malformed");
mail_case!(
    submission_query_cross_tenant,
    "submission-query-cross-tenant"
);
mail_case!(submission_query_clamped, "submission-query-clamped");
mail_case!(submission_cancel, "submission-cancel");
mail_case!(submission_set, "submission-set");
mail_case!(submission_cancel_repeat, "submission-cancel-repeat");
mail_case!(
    submission_cancel_cross_tenant,
    "submission-cancel-cross-tenant"
);
mail_case!(
    submission_cancel_foreign_message,
    "submission-cancel-foreign-message"
);
mail_case!(submission_cancel_invalid, "submission-cancel-invalid");
mail_case!(submission_set_cross_tenant, "submission-set-cross-tenant");
mail_case!(
    submission_set_foreign_message,
    "submission-set-foreign-message"
);
mail_case!(submission_set_invalid, "submission-set-invalid");
mail_case!(
    submission_set_invalid_create,
    "submission-set-invalid-create"
);
mail_case!(submission_set_repeat, "submission-set-repeat");
mail_case!(submission_set_external, "submission-set-external");
mail_case!(submission_set_local, "submission-set-local");
mail_case!(submission_set_patch, "submission-set-patch");
mail_case!(submission_set_undo_window, "submission-set-undo-window");
mail_case!(submission_query_total_page, "submission-query-total-page");
mail_case!(submission_get_missing_id, "submission-get-missing-id");
mail_case!(submission_undo, "submission-undo");
mail_case!(submission_undo_cross_tenant, "submission-undo-cross-tenant");
mail_case!(submission_undo_invalid, "submission-undo-invalid");
mail_case!(submission_undo_repeat, "submission-undo-repeat");
mail_case!(submission_undo_expired, "submission-undo-expired");
mail_case!(submission_undo_shared_id, "submission-undo-shared-id");
mail_case!(submission_recall_sent, "submission-recall-sent");
mail_case!(submission_recall, "submission-recall");
mail_case!(
    submission_recall_cross_tenant,
    "submission-recall-cross-tenant"
);
mail_case!(submission_recall_invalid, "submission-recall-invalid");
mail_case!(submission_recall_repeat, "submission-recall-repeat");
mail_case!(
    submission_recall_sender_denied,
    "submission-recall-sender-denied"
);
mail_case!(submission_recall_alias, "submission-recall-alias");
mail_case!(submission_recall_expired, "submission-recall-expired");
mail_case!(submission_get_invalid_type, "submission-get-invalid-type");
mail_case!(submission_get_case_folded, "submission-get-case-folded");
mail_case!(
    submission_get_missing_account,
    "submission-get-missing-account"
);
mail_case!(
    submission_get_invalid_element,
    "submission-get-invalid-element"
);
mail_case!(
    submission_query_invalid_limit,
    "submission-query-invalid-limit"
);
mail_case!(
    submission_query_position_overflow,
    "submission-query-position-overflow"
);
mail_case!(submission_cancel_missing_id, "submission-cancel-missing-id");
mail_case!(
    submission_cancel_invalid_type,
    "submission-cancel-invalid-type"
);
mail_case!(
    submission_set_invalid_account,
    "submission-set-invalid-account"
);
mail_case!(submission_set_null_create, "submission-set-null-create");
mail_case!(submission_set_db_error, "submission-set-db-error");
mail_case!(submission_get_db_error, "submission-get-db-error");
mail_case!(
    submission_set_invalid_argument_type,
    "submission-set-invalid-argument-type"
);

// Exercise the canonical properties as well as the near-miss inputs.
// The latter are rejected before the SQL and S/MIME processing paths.
mail_case!(
    submission_smime_missing_certificate,
    "submission-smime-canonical"
);
mail_case!(
    submission_attachment_assembly_failure,
    "submission-attachment-canonical"
);
mail_case!(
    submission_set_rejects_nul_in_known_field,
    "submission-set-db-nul"
);

mail_case!(
    submission_set_worker_failure_is_not_a_refusal,
    "submission-set-database-fault"
);

use crate::{common::commit::CommitCut, jmap_email_oracle::run};
use setjoin_conformance::harness::{BoxError, Db};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn submission_smime_preprocessing_runs_natively_in_rust() -> Result<(), BoxError> {
    let db = Db::for_case("submission_smime_preprocessing_runs_natively_in_rust")
        .ok_or("database required")?;
    run(&db, "submission-smime-deferred", None).await?;
    run(&db, "submission-smime-unicode", None).await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn submission_commit_lost_before_send_is_unknown_and_absent() -> Result<(), BoxError> {
    let db = Db::for_case("submission_commit_lost_before_send_is_unknown_and_absent")
        .ok_or("database required")?;
    run(&db, "submission-set", Some(CommitCut::BeforeCommit)).await?;
    run(&db, "submission-set", None).await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn submission_commit_lost_after_commit_is_unknown_and_once() -> Result<(), BoxError> {
    let db = Db::for_case("submission_commit_lost_after_commit_is_unknown_and_once")
        .ok_or("database required")?;
    run(&db, "submission-set", Some(CommitCut::AfterCommit)).await?;
    run(&db, "submission-set", None).await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn submission_attachment_preprocessing_runs_natively_in_rust() -> Result<(), BoxError> {
    let db = Db::for_case("submission_attachment_preprocessing_runs_natively_in_rust")
        .ok_or("database required")?;
    run(&db, "submission-attachment-deferred", None).await?;
    run(&db, "submission-attachment-invalid-id", None).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn submission_identity_rejections_keep_sibling_receipt_and_commit_outcome(
) -> Result<(), BoxError> {
    let db = Db::for_case("submission_identity_rejections").ok_or("database required")?;
    for cut in [
        None,
        Some(CommitCut::BeforeCommit),
        Some(CommitCut::AfterCommit),
    ] {
        run(&db, "submission-identity-mixed", cut).await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_creation_evidence_rolls_back_scheduling_and_receipts() -> Result<(), BoxError> {
    let db = Db::for_case("malformed_creation_evidence").ok_or("database required")?;
    let owner = db.connect().await?;
    let receipts = "SELECT count(*) FROM rust_operation_receipts WHERE family='jmap' AND command='submission.set'";
    let before: i64 = owner.query_one(receipts, &[]).await?.get(0);
    for result in [
        r#"{"created":{"x":null}}"#,
        r#"{"created":{"s":null}}"#,
        r#"{"created":{"s":{}}}"#,
        r#"{"created":{"s":{"id":""}}}"#,
        r#"{"created":{"s":{"id":"1"}},"notCreated":{"s":{"type":"bad"}}}"#,
        r#"{"created":{}}"#,
        r#"{"created":{"other":{"id":"1"}}}"#,
        r#"{"created":{},"notCreated":{"s":{"type":" "}}}"#,
        r#"{"created":{"s":{"id":"1"}},"notCreated":null}"#,
    ] {
        crate::jmap_email_oracle::malformed_submission(&db, result).await?;
        assert_eq!(
            owner.query_one(receipts, &[]).await?.get::<_, i64>(0),
            before
        );
    }
    Ok(())
}
