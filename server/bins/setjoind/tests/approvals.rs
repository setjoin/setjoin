//! Approval policies, decision handlers and committed governance effects.
use crate::common::{self, admin_cases as admin};
use hyper::Request;
use serde_json::json;
use setjoin_conformance::{fixture, harness::Db};

// These tests own the global approval policy, audit and notification windows.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn list_my_approvals_success() -> Result<(), common::BoxError> {
    run_list("success").await
}
async fn run_list(kind: &str) -> Result<(), common::BoxError> {
    let Some(db) = Db::for_case("approvals-list") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "appr1-list").await?;
    let id:i64=owner.query_one("INSERT INTO approval_requests(consumer_type,requester_user_id,subject,payload,approver_kind,approver_ref,created_at,expires_at,domain_id) VALUES('hr.leave',$1,'Leave <one>', '{\"reason\":\"trip\"}', 'user',$1,'2026-10-01T12:00:00Z','2099-11-01T12:00:00Z',$2) RETURNING id",&[&a.user,&a.domain]).await?.get(0);
    let stranger = if kind == "foreign" {
        Some(fixture::account(&owner, "appr1-list-stranger").await?)
    } else {
        None
    };
    let result=async {

        let (addr, server) = common::approval_admin::serve(&db).await?;
        let before = owner
            .query_one(
                "SELECT to_jsonb(a)::text FROM approval_requests a WHERE id=$1",
                &[&id],
            )
            .await?
            .get::<_, String>(0);
        let response = common::send(
            addr,
            Request::get(if kind == "invalid" {
                "/api/me/approvals?limit=bad&user_id=forged"
            } else {
                "/api/me/approvals"
            })
            .header("host", "mail.test")
            .header("x-request-id", admin::REQUEST)
            .header(
                "authorization",
                format!(
                    "Bearer {}",
                    common::recovery_token(stranger.as_ref().map(|s| s.user).unwrap_or(a.user))
                ),
            )
            .body(common::full(""))?,
        )
        .await;

        let list = if stranger.is_some() {
            json!([])
        } else {
            json!([{"id":id,"consumerType":"hr.leave","subject":"Leave <one>","status":"pending",
           "requesterUserId":a.user,"approverKind":"user","approverRef":a.user,"createdAt":"2026-10-01T12:00:00Z",
           "expiresAt":"2099-11-01T12:00:00Z","payload":{"reason":"trip"}}])
        };
        let reply = admin::Reply::read(response).await?;
        reply.expect(200, &json!({"myRequests":list,"pendingForMe":[]}))?;
        let after = owner
            .query_one(
                "SELECT to_jsonb(a)::text FROM approval_requests a WHERE id=$1",
                &[&id],
            )
            .await?
            .get::<_, String>(0);
        if before != after {
            return Err("listing changed the approval".into());
        }
        server.abort();
        Ok::<_, common::BoxError>(())
 }.await;
    owner
        .execute("DELETE FROM approval_requests WHERE id=$1", &[&id])
        .await?;
    common::remove_blob_account(&owner, &a).await?;
    if let Some(s) = stranger.as_ref() {
        common::remove_blob_account(&owner, s).await?;
    }
    result
}

#[tokio::test]
async fn cancel_pending_request_success() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::cancel().await
}

#[tokio::test]
async fn cancel_foreign_request_is_opaque() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::cancel_case("foreign").await
}

#[tokio::test]
async fn cancel_rejects_malformed_identifier() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::cancel_case("invalid").await
}

#[tokio::test]
async fn cancelled_request_cannot_be_cancelled_twice() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::cancel_case("repeat").await
}

#[tokio::test]
async fn approver_applies_hr_request() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "success").await
}

#[tokio::test]
async fn applied_hr_request_cannot_be_decided_twice() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "repeat").await
}

#[tokio::test]
async fn stranger_cannot_decide_another_request() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "foreign").await
}

#[tokio::test]
async fn decision_requires_approve_or_deny() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "bad-decision").await
}

#[tokio::test]
async fn decision_rejects_mixed_case_fields() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "folded-fields").await
}

#[tokio::test]
async fn null_decision_body_is_invalid() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "null-body").await
}

#[tokio::test]
async fn duplicate_decisions_are_invalid() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "duplicates").await
}

#[tokio::test]
async fn unknown_decision_fields_are_rejected() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "unknown-field").await
}

#[tokio::test]
async fn decision_requires_one_json_object() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "trailing-json").await
}

#[tokio::test]
async fn decision_rejects_unicode_key_aliases() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "unicode-fold").await
}

#[tokio::test]
async fn requester_cannot_approve_own_hr_request() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "requester-sod").await
}

#[tokio::test]
async fn approval_viewer_cannot_decide_without_approver_authority() -> Result<(), common::BoxError>
{
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "visible-non-approver").await
}

#[tokio::test]
async fn governed_admin_lists_policies() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_admin::policies_list().await
}

#[tokio::test]
async fn ungoverned_admin_cannot_list_policies() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_admin::policies_list_case("foreign").await
}

#[tokio::test]
async fn policies_reject_unlisted_consumer_filter() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_admin::policies_list_case("invalid").await
}

#[tokio::test]
async fn governed_admin_creates_policy() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_admin::policies_case("create", "success").await
}

#[tokio::test]
async fn ungoverned_admin_cannot_create_policy() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_admin::policies_case("create", "foreign").await
}

#[tokio::test]
async fn policy_creation_requires_object_conditions() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_admin::policies_case("create", "invalid").await
}

#[tokio::test]
async fn repeated_policy_creation_allocates_distinct_priorities() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_admin::policies_case("create", "repeat").await
}

#[tokio::test]
async fn governed_admin_updates_policy() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_admin::policies_case("update", "success").await
}

#[tokio::test]
async fn governed_admin_deletes_policy() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_admin::policies_case("delete", "success").await
}

#[tokio::test]
async fn governed_admin_reorders_policies() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_admin::policies_case("reorder", "success-qualified").await
}

#[tokio::test]
async fn policies_update_foreign() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_admin::policies_case("update", "foreign-qualified").await
}

#[tokio::test]
async fn policies_update_invalid() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_admin::policies_case("update", "invalid").await
}

#[tokio::test]
async fn policies_update_repeat() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_admin::policies_case("update", "repeat").await
}

#[tokio::test]
async fn policies_delete_foreign() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_admin::policies_case("delete", "foreign").await
}

#[tokio::test]
async fn policies_delete_invalid() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_admin::policies_case("delete", "invalid").await
}

#[tokio::test]
async fn policies_delete_repeat() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_admin::policies_case("delete", "repeat").await
}

#[tokio::test]
async fn policies_reorder_foreign() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_admin::policies_case("reorder", "foreign").await
}

#[tokio::test]
async fn policies_reorder_invalid() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_admin::policies_case("reorder", "invalid").await
}

#[tokio::test]
async fn policies_reorder_repeat() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_admin::policies_case("reorder", "repeat").await
}

#[tokio::test]
async fn governed_admin_lists_audit() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_admin::policies_case("audit", "success").await
}

#[tokio::test]
async fn requester_submits_hr_request() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_submit::run("success-qualified").await
}

#[tokio::test]
async fn email_get_is_prefetch_safe() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("email-get", "success").await
}

#[tokio::test]
async fn email_post_records_bound_approver_decision() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("email-post", "success").await
}

#[tokio::test]
async fn notification_delivery_updates_recipient_state() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_notify::run().await
}

#[tokio::test]
async fn email_get_foreign() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("email-get", "foreign").await
}

#[tokio::test]
async fn email_get_invalid() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("email-get", "invalid").await
}

#[tokio::test]
async fn email_post_foreign() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("email-post", "foreign").await
}

#[tokio::test]
async fn email_post_invalid() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("email-post", "invalid").await
}

#[tokio::test]
async fn email_post_repeat() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("email-post", "repeat").await
}

#[tokio::test]
async fn audit_foreign() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_admin::policies_case("audit", "foreign").await
}

#[tokio::test]
async fn submit_foreign() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_submit::run("foreign").await
}

#[tokio::test]
async fn audit_invalid() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_admin::policies_case("audit", "invalid").await
}

#[tokio::test]
async fn submit_invalid() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_submit::run("invalid").await
}

#[tokio::test]
async fn list_foreign() -> Result<(), common::BoxError> {
    run_list("foreign").await
}

#[tokio::test]
async fn list_invalid() -> Result<(), common::BoxError> {
    run_list("invalid").await
}

#[tokio::test]
async fn repeated_hr_submission_creates_another_request() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_submit::run("repeat").await
}

#[tokio::test]
async fn drive_access_approval_requires_epoch() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "drive-access-invalid").await
}

#[tokio::test]
async fn drive_access_missing_detail_rolls_back() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "drive-access-deny-missing").await
}

#[tokio::test]
async fn consumer_rbac_deny() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "consumer-rbac-deny").await
}

#[tokio::test]
async fn consumer_rbac_revoked() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "consumer-rbac-revoked").await
}

#[tokio::test]
async fn consumer_mail_deny() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "consumer-mail-deny").await
}

#[tokio::test]
async fn consumer_group_approve() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "consumer-group-approve").await
}

#[tokio::test]
async fn consumer_drive_export() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "consumer-drive-export").await
}

#[tokio::test]
async fn consumer_drive_share() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "consumer-drive-share").await
}

#[tokio::test]
async fn notify_off() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_notify::run_case("off").await
}

#[tokio::test]
async fn notify_role_group() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_notify::run_case("role-group").await
}

#[tokio::test]
async fn notify_rbac() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_notify::run_case("rbac").await
}

#[tokio::test]
async fn notify_malformed() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_notify::run_case("malformed").await
}

#[tokio::test]
async fn notify_fractional_expiry_uses_unix_seconds() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_notify::run_case("fractional-expiry").await
}

#[tokio::test]
async fn policy_creation_priority_collision_is_conflict() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_admin::policies_case("create", "priority-conflict").await
}

#[tokio::test]
async fn email_signature_rejects_crlf() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("email-get", "signature-crlf").await
}

#[tokio::test]
async fn email_signature_rejects_noncanonical_pad_bits() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("email-get", "signature-pad-bits").await
}

#[tokio::test]
async fn decision_projects_acl_conflict_without_sql_detail() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "project-BZ254").await
}

#[tokio::test]
async fn decision_projects_typed_mail_quota() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "project-BZ001").await
}

#[tokio::test]
async fn decision_projects_bz008() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "project-BZ008").await
}

#[tokio::test]
async fn decision_projects_bz002() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "project-BZ002").await
}

#[tokio::test]
async fn decision_projects_bz004() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "project-BZ004").await
}

#[tokio::test]
async fn decision_projects_bz141() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "project-BZ141").await
}

#[tokio::test]
async fn decision_projects_bz252() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "project-BZ252").await
}

#[tokio::test]
async fn decision_projects_bz253() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "project-BZ253").await
}

#[tokio::test]
async fn decision_projects_bz256() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approvals::request_case("decide", "project-BZ256").await
}

#[tokio::test]
async fn malformed_notification_fields_skip_delivery() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_notify::run_case("folded-rbac").await
}

#[tokio::test]
async fn policies_require_complete_typed_requests() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    for action in ["create", "update", "reorder"] {
        for case in ["trailing", "duplicate", "unknown", "other-operation"] {
            common::approval_admin::policies_case(action, case).await?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn hr_submission_rejects_identity_fields() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    common::approval_submit::run("claimed-identity").await
}

#[test]
fn notification_checks_reject_swapped_or_missing_actions() {
    use common::approval_notify::check_notification;
    let approve = "https://mail.test/approvals/email/approved";
    let deny = "https://mail.test/approvals/email/denied";
    let message = |links: &str| {
        format!("<h2>Approval Request</h2><p>Leave &lt;notify&gt;</p>{links}<p>This approval request expires Sun, 01 Nov 2099 12:00:00 UTC.</p>")
    };
    let buttons = |yes: &str, no: &str| {
        message(&format!(
            r#"<a href="{yes}">Approve</a> <a href="{no}">Deny</a>"#
        ))
    };
    assert!(check_notification(&buttons(approve, deny), approve, deny).is_ok());
    assert!(check_notification(&buttons(deny, approve), approve, deny).is_err());
    let plain = message(&format!("Approve {approve} Deny {deny}"));
    assert!(check_notification(&plain, approve, deny).is_err());
    let extra = buttons(approve, deny) + r#"<a href="/other">Approve</a>"#;
    assert!(check_notification(&extra, approve, deny).is_err());
}
