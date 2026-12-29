//! Drive branches, versions, exports and Office launch at the mounted gateway.
//! Protected saves and scope upgrades require an idle, loaded LANE_TEMPLATE_DB.
//! Their wrapper owns the whole database, including retained versions and faults.
#![forbid(unsafe_code)]
use crate::drive_checks::{clock, notices, patch, push, rows, uuid, Window};
use crate::drive_effects::{id, new_id, one, problem, same_rows, utc, Effects};
use setjoin_conformance::check;
#[path = "common/drive_b_checks.rs"]
mod expect;
#[path = "common/drive_b_isolation.rs"]
mod isolation;
use crate::common;
use crate::drive_wire;
use crate::fixture;
#[path = "common/drive_b_observation.rs"]
mod observation;
use crate::storage_wire;
use common::BoxError;
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
use futures_util::FutureExt;
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_conformance::harness::Db;
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};

#[tokio::test]
async fn activity_success() -> Result<(), BoxError> {
    run("activity", "success").await
}

#[tokio::test]
async fn activity_foreign() -> Result<(), BoxError> {
    run("activity", "foreign").await
}
#[tokio::test]
async fn activity_invalid() -> Result<(), BoxError> {
    run("activity", "invalid").await
}

#[tokio::test]
async fn search_success() -> Result<(), BoxError> {
    run("search", "success").await
}

#[tokio::test]
async fn create_branch_success() -> Result<(), BoxError> {
    run("create_branch", "success").await
}

#[tokio::test]
async fn list_versions_success() -> Result<(), BoxError> {
    run("list_versions", "success").await
}

#[tokio::test]
async fn list_branches_success() -> Result<(), BoxError> {
    run("list_branches", "success").await
}

#[tokio::test]
async fn set_label_success() -> Result<(), BoxError> {
    run("set_label", "success").await
}

#[tokio::test]
async fn remove_label_success() -> Result<(), BoxError> {
    run("remove_label", "success").await
}

#[tokio::test]
async fn resolve_branch_success() -> Result<(), BoxError> {
    run("resolve_branch", "success").await
}

#[tokio::test]
async fn audit_actions_success() -> Result<(), BoxError> {
    run("audit_actions", "success").await
}

#[tokio::test]
async fn create_alarm_success() -> Result<(), BoxError> {
    run("create_alarm", "success").await
}

#[tokio::test]
async fn delete_alarm_success() -> Result<(), BoxError> {
    run("delete_alarm", "success").await
}

#[tokio::test]
async fn patch_branch_success() -> Result<(), BoxError> {
    run("patch_branch", "success").await
}

#[tokio::test]
async fn update_alarm_success() -> Result<(), BoxError> {
    run("update_alarm", "success").await
}

#[tokio::test]
async fn list_alarms_success() -> Result<(), BoxError> {
    run("list_alarms", "success").await
}

#[tokio::test]
async fn verify_audit_success() -> Result<(), BoxError> {
    run("verify_audit", "success").await
}

#[tokio::test]
async fn trash_success() -> Result<(), BoxError> {
    run("trash", "success").await
}

#[tokio::test]
async fn purge_restore_success() -> Result<(), BoxError> {
    run("purge_restore", "success").await
}

#[tokio::test]
async fn office_choices_success() -> Result<(), BoxError> {
    run("office_choices", "success").await
}

#[tokio::test]
async fn office_local_open_success() -> Result<(), BoxError> {
    run("office_local_open", "success").await
}

#[tokio::test]
async fn office_revoke_success() -> Result<(), BoxError> {
    run("office_revoke", "success").await
}

#[tokio::test]
async fn history_success() -> Result<(), BoxError> {
    run("history", "success").await
}

#[tokio::test]
async fn audit_success() -> Result<(), BoxError> {
    run("audit", "success").await
}

#[tokio::test]
async fn put_version_success() -> Result<(), BoxError> {
    run("put_version", "success").await
}

#[tokio::test]
async fn restore_version_success() -> Result<(), BoxError> {
    run("restore_version", "success").await
}

#[tokio::test]
async fn office_launch_success() -> Result<(), BoxError> {
    run("office_launch", "success").await
}

#[tokio::test]
async fn request_export_success() -> Result<(), BoxError> {
    run("request_export", "success").await
}

#[tokio::test]
async fn content_success() -> Result<(), BoxError> {
    run("content", "success").await
}

#[tokio::test]
async fn consume_export_success() -> Result<(), BoxError> {
    run("consume_export", "success").await
}

#[tokio::test]
async fn audit_foreign() -> Result<(), BoxError> {
    run("audit", "foreign").await
}

#[tokio::test]
async fn audit_invalid() -> Result<(), BoxError> {
    run("audit", "invalid").await
}

#[tokio::test]
async fn audit_actions_foreign() -> Result<(), BoxError> {
    run("audit_actions", "foreign").await
}

#[tokio::test]
async fn audit_actions_invalid() -> Result<(), BoxError> {
    run("audit_actions", "invalid").await
}

#[tokio::test]
async fn consume_export_foreign() -> Result<(), BoxError> {
    run("consume_export", "foreign").await
}

#[tokio::test]
async fn consume_export_invalid() -> Result<(), BoxError> {
    run("consume_export", "invalid").await
}

#[tokio::test]
async fn consume_export_repeat() -> Result<(), BoxError> {
    run("consume_export", "repeat").await
}

#[tokio::test]
async fn content_foreign() -> Result<(), BoxError> {
    run("content", "foreign").await
}

#[tokio::test]
async fn content_invalid() -> Result<(), BoxError> {
    run("content", "invalid").await
}

#[tokio::test]
async fn content_repeat() -> Result<(), BoxError> {
    run("content", "repeat").await
}

#[tokio::test]
async fn create_alarm_foreign() -> Result<(), BoxError> {
    run("create_alarm", "foreign").await
}

#[tokio::test]
async fn create_alarm_invalid() -> Result<(), BoxError> {
    run("create_alarm", "invalid").await
}

#[tokio::test]
async fn create_alarm_repeat() -> Result<(), BoxError> {
    run("create_alarm", "repeat").await
}

#[tokio::test]
async fn create_branch_foreign() -> Result<(), BoxError> {
    run("create_branch", "foreign").await
}

#[tokio::test]
async fn create_branch_invalid() -> Result<(), BoxError> {
    run("create_branch", "invalid").await
}

#[tokio::test]
async fn create_branch_repeat() -> Result<(), BoxError> {
    run("create_branch", "repeat").await
}

#[tokio::test]
async fn delete_alarm_foreign() -> Result<(), BoxError> {
    run("delete_alarm", "foreign").await
}

#[tokio::test]
async fn delete_alarm_invalid() -> Result<(), BoxError> {
    run("delete_alarm", "invalid").await
}

#[tokio::test]
async fn delete_alarm_repeat() -> Result<(), BoxError> {
    run("delete_alarm", "repeat").await
}

#[tokio::test]
async fn history_foreign() -> Result<(), BoxError> {
    run("history", "foreign").await
}

#[tokio::test]
async fn history_invalid() -> Result<(), BoxError> {
    run("history", "invalid").await
}

#[tokio::test]
async fn list_alarms_foreign() -> Result<(), BoxError> {
    run("list_alarms", "foreign").await
}

#[tokio::test]
async fn list_alarms_invalid() -> Result<(), BoxError> {
    run("list_alarms", "invalid").await
}

#[tokio::test]
async fn list_branches_foreign() -> Result<(), BoxError> {
    run("list_branches", "foreign").await
}

#[tokio::test]
async fn list_branches_invalid() -> Result<(), BoxError> {
    run("list_branches", "invalid").await
}

#[tokio::test]
async fn list_versions_foreign() -> Result<(), BoxError> {
    run("list_versions", "foreign").await
}

#[tokio::test]
async fn list_versions_invalid() -> Result<(), BoxError> {
    run("list_versions", "invalid").await
}

#[tokio::test]
async fn office_choices_foreign() -> Result<(), BoxError> {
    run("office_choices", "foreign").await
}

#[tokio::test]
async fn office_choices_invalid() -> Result<(), BoxError> {
    run("office_choices", "invalid").await
}

#[tokio::test]
async fn office_launch_foreign() -> Result<(), BoxError> {
    run("office_launch", "foreign").await
}

#[tokio::test]
async fn office_launch_invalid() -> Result<(), BoxError> {
    run("office_launch", "invalid").await
}

#[tokio::test]
async fn office_launch_repeat() -> Result<(), BoxError> {
    run("office_launch", "repeat").await
}

#[tokio::test]
async fn office_local_open_foreign() -> Result<(), BoxError> {
    run("office_local_open", "foreign").await
}

#[tokio::test]
async fn office_local_open_invalid() -> Result<(), BoxError> {
    run("office_local_open", "invalid").await
}

#[tokio::test]
async fn office_local_open_repeat() -> Result<(), BoxError> {
    run("office_local_open", "repeat").await
}

#[tokio::test]
async fn office_revoke_foreign() -> Result<(), BoxError> {
    run("office_revoke", "foreign").await
}

#[tokio::test]
async fn office_revoke_invalid() -> Result<(), BoxError> {
    run("office_revoke", "invalid").await
}

#[tokio::test]
async fn office_revoke_repeat() -> Result<(), BoxError> {
    run("office_revoke", "repeat").await
}

#[tokio::test]
async fn patch_branch_foreign() -> Result<(), BoxError> {
    run("patch_branch", "foreign").await
}

#[tokio::test]
async fn patch_branch_invalid() -> Result<(), BoxError> {
    run("patch_branch", "invalid").await
}

#[tokio::test]
async fn patch_branch_repeat() -> Result<(), BoxError> {
    run("patch_branch", "repeat").await
}

#[tokio::test]
async fn purge_restore_foreign() -> Result<(), BoxError> {
    run("purge_restore", "foreign").await
}

#[tokio::test]
async fn purge_restore_invalid() -> Result<(), BoxError> {
    run("purge_restore", "invalid").await
}

#[tokio::test]
async fn purge_restore_repeat() -> Result<(), BoxError> {
    run("purge_restore", "repeat").await
}

#[tokio::test]
async fn put_version_foreign() -> Result<(), BoxError> {
    run("put_version", "foreign").await
}

#[tokio::test]
async fn put_version_invalid() -> Result<(), BoxError> {
    run("put_version", "invalid").await
}

#[tokio::test]
async fn put_version_repeat() -> Result<(), BoxError> {
    run("put_version", "repeat").await
}

#[tokio::test]
async fn remove_label_foreign() -> Result<(), BoxError> {
    run("remove_label", "foreign").await
}

#[tokio::test]
async fn remove_label_invalid() -> Result<(), BoxError> {
    run("remove_label", "invalid").await
}

#[tokio::test]
async fn remove_label_repeat() -> Result<(), BoxError> {
    run("remove_label", "repeat").await
}

#[tokio::test]
async fn request_export_foreign() -> Result<(), BoxError> {
    run("request_export", "foreign").await
}

#[tokio::test]
async fn request_export_invalid() -> Result<(), BoxError> {
    run("request_export", "invalid").await
}

#[tokio::test]
async fn request_export_repeat() -> Result<(), BoxError> {
    run("request_export", "repeat").await
}

#[tokio::test]
async fn resolve_branch_foreign() -> Result<(), BoxError> {
    run("resolve_branch", "foreign").await
}

#[tokio::test]
async fn resolve_branch_invalid() -> Result<(), BoxError> {
    run("resolve_branch", "invalid").await
}

#[tokio::test]
async fn resolve_branch_repeat() -> Result<(), BoxError> {
    run("resolve_branch", "repeat").await
}

#[tokio::test]
async fn restore_version_foreign() -> Result<(), BoxError> {
    run("restore_version", "foreign").await
}

#[tokio::test]
async fn restore_version_invalid() -> Result<(), BoxError> {
    run("restore_version", "invalid").await
}

#[tokio::test]
async fn restore_version_explicit_base_retry() -> Result<(), BoxError> {
    run("restore_version", "base_retry").await
}

#[tokio::test]
async fn restore_version_after_upgrade_replays_the_scoped_copy() -> Result<(), BoxError> {
    run("restore_version", "scope_copy").await
}

#[tokio::test]
async fn restore_version_after_upgrade_rejects_corrupt_source() -> Result<(), BoxError> {
    run("restore_version", "scope_corrupt").await
}

#[tokio::test]
async fn restore_version_after_upgrade_rolls_back_late_storage_failure() -> Result<(), BoxError> {
    run("restore_version", "scope_refused").await
}

#[tokio::test]
async fn restore_version_repeat() -> Result<(), BoxError> {
    run("restore_version", "repeat").await
}

#[tokio::test]
async fn search_foreign() -> Result<(), BoxError> {
    run("search", "foreign").await
}

#[tokio::test]
async fn search_invalid() -> Result<(), BoxError> {
    run("search", "invalid").await
}

#[tokio::test]
async fn set_label_foreign() -> Result<(), BoxError> {
    run("set_label", "foreign").await
}

#[tokio::test]
async fn set_label_invalid() -> Result<(), BoxError> {
    run("set_label", "invalid").await
}

#[tokio::test]
async fn set_label_repeat() -> Result<(), BoxError> {
    run("set_label", "repeat").await
}

#[tokio::test]
async fn trash_foreign() -> Result<(), BoxError> {
    run("trash", "foreign").await
}

#[tokio::test]
async fn trash_invalid() -> Result<(), BoxError> {
    run("trash", "invalid").await
}

#[tokio::test]
async fn update_alarm_foreign() -> Result<(), BoxError> {
    run("update_alarm", "foreign").await
}

#[tokio::test]
async fn update_alarm_invalid() -> Result<(), BoxError> {
    run("update_alarm", "invalid").await
}

#[tokio::test]
async fn update_alarm_repeat() -> Result<(), BoxError> {
    run("update_alarm", "repeat").await
}

#[tokio::test]
async fn verify_audit_foreign() -> Result<(), BoxError> {
    run("verify_audit", "foreign").await
}

#[tokio::test]
async fn verify_audit_invalid() -> Result<(), BoxError> {
    run("verify_audit", "invalid").await
}

#[tokio::test]
async fn patch_branch_status() -> Result<(), BoxError> {
    run("patch_branch", "status").await
}

#[tokio::test]
async fn patch_branch_both() -> Result<(), BoxError> {
    run("patch_branch", "both").await
}

#[tokio::test]
async fn patch_branch_no_fields() -> Result<(), BoxError> {
    run("patch_branch", "no_fields").await
}

#[tokio::test]
async fn patch_branch_bad_field() -> Result<(), BoxError> {
    run("patch_branch", "bad_field").await
}

#[tokio::test]
async fn update_alarm_enabled() -> Result<(), BoxError> {
    run("update_alarm", "enabled").await
}

#[tokio::test]
async fn update_alarm_json_trailer() -> Result<(), BoxError> {
    run("update_alarm", "json_trailer").await
}

#[tokio::test]
async fn update_alarm_invalid_value() -> Result<(), BoxError> {
    run("update_alarm", "invalid_value").await
}

#[tokio::test]
async fn office_choices_electron() -> Result<(), BoxError> {
    run("office_choices", "electron").await
}

#[tokio::test]
async fn office_choices_bad_platform() -> Result<(), BoxError> {
    run("office_choices", "bad_platform").await
}

#[tokio::test]
async fn office_revoke_bad_launch() -> Result<(), BoxError> {
    run("office_revoke", "bad_launch").await
}

#[tokio::test]
async fn history_bad_limit() -> Result<(), BoxError> {
    run("history", "bad_limit").await
}

#[tokio::test]
async fn history_bad_cursor() -> Result<(), BoxError> {
    run("history", "bad_cursor").await
}

#[tokio::test]
async fn history_page() -> Result<(), BoxError> {
    run("history", "page").await
}

#[tokio::test]
async fn trash_missing_tier() -> Result<(), BoxError> {
    run("trash", "missing_tier").await
}

#[tokio::test]
async fn create_branch_encoded_id() -> Result<(), BoxError> {
    run("create_branch", "encoded_id").await
}

#[tokio::test]
async fn activity_bad_node() -> Result<(), BoxError> {
    run("activity", "bad_node").await
}

#[tokio::test]
async fn activity_bad_before() -> Result<(), BoxError> {
    run("activity", "bad_before").await
}

#[tokio::test]
async fn search_bad_max() -> Result<(), BoxError> {
    run("search", "bad_max").await
}

#[tokio::test]
async fn search_empty_query() -> Result<(), BoxError> {
    run("search", "empty_query").await
}

#[tokio::test]
async fn audit_bad_actor() -> Result<(), BoxError> {
    run("audit", "bad_actor").await
}

#[tokio::test]
async fn audit_bad_before() -> Result<(), BoxError> {
    run("audit", "bad_before").await
}

#[tokio::test]
async fn audit_bad_from() -> Result<(), BoxError> {
    run("audit", "bad_from").await
}

#[tokio::test]
async fn audit_bad_to() -> Result<(), BoxError> {
    run("audit", "bad_to").await
}

#[tokio::test]
async fn audit_bad_max() -> Result<(), BoxError> {
    run("audit", "bad_max").await
}

// history_history_off removed (#762): feature.drive_history is retired and always enabled.

#[tokio::test]
async fn office_choices_office_off() -> Result<(), BoxError> {
    run("office_choices", "office_off").await
}

#[tokio::test]
async fn office_launch_office_off() -> Result<(), BoxError> {
    run("office_launch", "office_off").await
}

#[tokio::test]
async fn office_revoke_office_off() -> Result<(), BoxError> {
    run("office_revoke", "office_off").await
}

#[tokio::test]
async fn office_local_open_local_off() -> Result<(), BoxError> {
    run("office_local_open", "local_off").await
}

#[tokio::test]
async fn activity_feature_off() -> Result<(), BoxError> {
    run("activity", "feature_off").await
}

#[tokio::test]
async fn office_launch_invalid_editor() -> Result<(), BoxError> {
    run("office_launch", "invalid_editor").await
}

#[tokio::test]
async fn create_branch_large_trailer() -> Result<(), BoxError> {
    run("create_branch", "large_trailer").await
}

#[tokio::test]
async fn create_branch_oversize_value() -> Result<(), BoxError> {
    run("create_branch", "oversize_value").await
}

#[tokio::test]
async fn put_version_large_trailer() -> Result<(), BoxError> {
    run("put_version", "large_trailer").await
}

#[tokio::test]
async fn put_version_oversize_value() -> Result<(), BoxError> {
    run("put_version", "oversize_value").await
}

#[tokio::test]
async fn update_alarm_oversize_body() -> Result<(), BoxError> {
    run("update_alarm", "oversize_body").await
}

#[tokio::test]
async fn create_branch_bad_json() -> Result<(), BoxError> {
    run("create_branch", "bad_json").await
}

#[tokio::test]
async fn patch_branch_bad_json() -> Result<(), BoxError> {
    run("patch_branch", "bad_json").await
}

#[tokio::test]
async fn resolve_branch_bad_json() -> Result<(), BoxError> {
    run("resolve_branch", "bad_json").await
}

#[tokio::test]
async fn set_label_bad_json() -> Result<(), BoxError> {
    run("set_label", "bad_json").await
}

#[tokio::test]
async fn put_version_bad_json() -> Result<(), BoxError> {
    run("put_version", "bad_json").await
}

#[tokio::test]
async fn restore_version_bad_json() -> Result<(), BoxError> {
    run("restore_version", "bad_json").await
}

#[tokio::test]
async fn office_launch_bad_json() -> Result<(), BoxError> {
    run("office_launch", "bad_json").await
}

#[tokio::test]
async fn office_local_open_bad_json() -> Result<(), BoxError> {
    run("office_local_open", "bad_json").await
}

#[tokio::test]
async fn content_range() -> Result<(), BoxError> {
    run("content", "range").await
}

#[tokio::test]
async fn content_open_range() -> Result<(), BoxError> {
    run("content", "open_range").await
}

#[tokio::test]
async fn content_invalid_range() -> Result<(), BoxError> {
    run("content", "invalid_range").await
}

#[tokio::test]
async fn content_multi_range() -> Result<(), BoxError> {
    run("content", "multi_range").await
}

#[tokio::test]
async fn content_head() -> Result<(), BoxError> {
    run("content", "head").await
}

#[tokio::test]
async fn consume_export_head() -> Result<(), BoxError> {
    run("consume_export", "head").await
}

#[tokio::test]
async fn content_protected() -> Result<(), BoxError> {
    run("content", "protected").await
}

#[tokio::test]
async fn content_storage_missing() -> Result<(), BoxError> {
    run("content", "storage_missing").await
}

#[tokio::test]
async fn content_json_bytes() -> Result<(), BoxError> {
    run("content", "json_bytes").await
}

#[tokio::test]
async fn content_audit_repeat() -> Result<(), BoxError> {
    run("content", "audit_repeat").await
}

#[tokio::test]
async fn audit_csv() -> Result<(), BoxError> {
    run("audit", "csv").await
}

#[tokio::test]
async fn audit_csv_foreign() -> Result<(), BoxError> {
    run("audit", "csv_foreign").await
}

#[tokio::test]
async fn create_branch_language() -> Result<(), BoxError> {
    run("create_branch", "language").await
}

#[tokio::test]
async fn put_version_worm_success() -> Result<(), BoxError> {
    run("put_version", "worm_success").await
}

#[tokio::test]
async fn put_version_worm_failure() -> Result<(), BoxError> {
    run("put_version", "worm_failure").await
}

#[tokio::test]
async fn restore_version_worm_success() -> Result<(), BoxError> {
    run("restore_version", "worm_success").await
}

#[tokio::test]
async fn restore_version_worm_failure() -> Result<(), BoxError> {
    run("restore_version", "worm_failure").await
}

#[tokio::test]
async fn audit_csv_formula() -> Result<(), BoxError> {
    run("audit", "csv_formula").await
}

#[tokio::test]
async fn audit_csv_pages() -> Result<(), BoxError> {
    run("audit", "csv_pages").await
}

#[tokio::test]
async fn restore_version_whitespace() -> Result<(), BoxError> {
    run("restore_version", "whitespace").await
}

#[tokio::test]
async fn activity_fault() -> Result<(), BoxError> {
    run("activity", "fault").await
}

#[tokio::test]
async fn search_fault() -> Result<(), BoxError> {
    run("search", "fault").await
}

#[tokio::test]
async fn list_versions_fault() -> Result<(), BoxError> {
    run("list_versions", "fault").await
}

#[tokio::test]
async fn list_branches_fault() -> Result<(), BoxError> {
    run("list_branches", "fault").await
}

#[tokio::test]
async fn audit_actions_fault() -> Result<(), BoxError> {
    run("audit_actions", "fault").await
}

#[tokio::test]
async fn list_alarms_fault() -> Result<(), BoxError> {
    run("list_alarms", "fault").await
}

#[tokio::test]
async fn verify_audit_fault() -> Result<(), BoxError> {
    run("verify_audit", "fault").await
}

#[tokio::test]
async fn history_fault() -> Result<(), BoxError> {
    run("history", "fault").await
}

#[tokio::test]
async fn audit_fault() -> Result<(), BoxError> {
    run("audit", "fault").await
}

#[tokio::test]
async fn office_choices_fault() -> Result<(), BoxError> {
    run("office_choices", "fault").await
}

#[tokio::test]
async fn content_fault() -> Result<(), BoxError> {
    run("content", "fault").await
}

#[tokio::test]
async fn consume_export_metadata_fault_after_commit() -> Result<(), BoxError> {
    run("consume_export", "metadata_fault").await
}

#[tokio::test]
async fn consume_export_fault() -> Result<(), BoxError> {
    run("consume_export", "fault").await
}

#[tokio::test]
async fn create_branch_audit_fault() -> Result<(), BoxError> {
    run("create_branch", "audit_fault").await
}

#[tokio::test]
async fn list_versions_partial_rows() -> Result<(), BoxError> {
    run("list_versions", "partial_rows").await
}

#[tokio::test]
async fn office_launch_editor_query() -> Result<(), BoxError> {
    run("office_launch", "editor_query").await
}

#[tokio::test]
async fn put_version_quota() -> Result<(), BoxError> {
    run("put_version", "quota").await
}

#[tokio::test]
async fn put_version_stale() -> Result<(), BoxError> {
    run("put_version", "stale").await
}

#[tokio::test]
async fn put_version_locked() -> Result<(), BoxError> {
    run("put_version", "locked").await
}

#[tokio::test]
async fn put_version_waits_for_branch_checkout() -> Result<(), BoxError> {
    run("put_version", "branch_checkout").await
}

#[tokio::test]
async fn put_version_retries_soft_checkout_on_original_ref() -> Result<(), BoxError> {
    run("put_version", "branch_retry").await
}

/// Start the save after the other editor has escalated their checkout, but
/// before that transaction commits. Release it only when the save is waiting.
async fn during_checkout(
    db: &Db,
    holder: i64,
    file: i64,
    branch: i64,
    save: impl std::future::Future<Output = Result<Reply, BoxError>>,
) -> Result<Reply, BoxError> {
    let mut editor = db.connect_command().await?;
    let tx = editor.transaction().await?;
    let role: String = tx
        .query_one(
            "SELECT current_user::text, set_config('app.current_user_id',$1::bigint::text,true)",
            &[&holder],
        )
        .await?
        .get(0);
    assert_eq!(role, "setjoin_app");
    let mode: String = tx
        .query_one(
            "SELECT drive_file_lock($1,$2,'hard',$3)->>'mode'",
            &[&holder, &file, &branch],
        )
        .await?
        .get(0);
    assert_eq!(mode, "hard");
    let release = async {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                let waiting: bool = tx
                    .query_one(
                        "SELECT EXISTS(SELECT 1 FROM pg_locks WHERE NOT granted
                            AND transactionid = pg_current_xact_id()::xid)",
                        &[],
                    )
                    .await?
                    .get(0);
                if waiting {
                    return Ok::<_, BoxError>(());
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .map_err(|_| "save did not wait for the editor's checkout")??;
        tx.commit().await?;
        Ok::<_, BoxError>(())
    };
    let (response, ()) = tokio::try_join!(save, release)?;
    Ok(response)
}

#[tokio::test]
async fn create_alarm_global() -> Result<(), BoxError> {
    run("create_alarm", "global").await
}

#[tokio::test]
async fn resolve_branch_ff() -> Result<(), BoxError> {
    run("resolve_branch", "ff").await
}

#[tokio::test]
async fn resolve_branch_adopt() -> Result<(), BoxError> {
    run("resolve_branch", "adopt").await
}

#[tokio::test]
async fn resolve_branch_keep_both() -> Result<(), BoxError> {
    run("resolve_branch", "keep_both").await
}

#[tokio::test]
async fn put_version_worm_bookkeeping() -> Result<(), BoxError> {
    run("put_version", "worm_bookkeeping").await
}

#[tokio::test]
async fn put_version_worm_lookup_failure_is_pending() -> Result<(), BoxError> {
    run("put_version", "worm_lookup").await
}

#[tokio::test]
async fn put_version_worm_zero_row_ack_is_pending() -> Result<(), BoxError> {
    run("put_version", "worm_zero_ack").await
}

#[tokio::test]
async fn put_version_worm_replay_ignores_substituted_manifest() -> Result<(), BoxError> {
    run("put_version", "worm_replay").await
}

#[tokio::test]
async fn content_framing() -> Result<(), BoxError> {
    run("content", "framing").await
}

#[tokio::test]
async fn consume_export_framing() -> Result<(), BoxError> {
    run("consume_export", "framing").await
}

#[tokio::test]
async fn consume_export_head_framing() -> Result<(), BoxError> {
    run("consume_export", "head_framing").await
}

#[tokio::test]
async fn restore_version_bad_source() -> Result<(), BoxError> {
    run("restore_version", "bad_source").await
}

#[tokio::test]
async fn remove_label_invalid_utf8() -> Result<(), BoxError> {
    run("remove_label", "invalid_utf8").await
}

#[tokio::test]
async fn content_dirty_type() -> Result<(), BoxError> {
    run("content", "dirty_type").await
}

#[tokio::test]
async fn content_revoked() -> Result<(), BoxError> {
    run("content", "revoked").await
}

#[tokio::test]
async fn restore_version_oversize_whitespace() -> Result<(), BoxError> {
    run("restore_version", "oversize_whitespace").await
}

#[tokio::test]
async fn restore_version_whitespace_cap() -> Result<(), BoxError> {
    run("restore_version", "whitespace_cap").await
}

#[tokio::test]
async fn restore_version_null_body() -> Result<(), BoxError> {
    run("restore_version", "null_body").await
}

#[tokio::test]
async fn update_alarm_null_body() -> Result<(), BoxError> {
    run("update_alarm", "null_body").await
}

#[tokio::test]
async fn patch_branch_null_body() -> Result<(), BoxError> {
    run("patch_branch", "null_body").await
}

#[tokio::test]
async fn create_branch_other_account() -> Result<(), BoxError> {
    run("create_branch", "other_account").await
}
#[tokio::test]
async fn create_alarm_other_account() -> Result<(), BoxError> {
    run("create_alarm", "other_account").await
}
#[tokio::test]
async fn resolve_branch_other_account() -> Result<(), BoxError> {
    run("resolve_branch", "other_account").await
}
#[tokio::test]
async fn set_label_other_account() -> Result<(), BoxError> {
    run("set_label", "other_account").await
}
#[tokio::test]
async fn request_export_other_account() -> Result<(), BoxError> {
    run("request_export", "other_account").await
}
#[tokio::test]
async fn office_launch_other_account() -> Result<(), BoxError> {
    run("office_launch", "other_account").await
}
#[tokio::test]
async fn office_local_open_other_account() -> Result<(), BoxError> {
    run("office_local_open", "other_account").await
}
#[tokio::test]
async fn put_version_other_account() -> Result<(), BoxError> {
    run("put_version", "other_account").await
}
#[tokio::test]
async fn patch_branch_other_account() -> Result<(), BoxError> {
    run("patch_branch", "other_account").await
}
#[tokio::test]
async fn update_alarm_other_account() -> Result<(), BoxError> {
    run("update_alarm", "other_account").await
}
#[tokio::test]
async fn update_alarm_duplicate_threshold() -> Result<(), BoxError> {
    run("update_alarm", "duplicate").await
}
#[tokio::test]
async fn create_branch_trailing_document() -> Result<(), BoxError> {
    run("create_branch", "trailing_document").await
}
async fn run(route: &str, case: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let protected = case.starts_with("worm_") || case.starts_with("scope_");
    let db = if protected {
        match isolation::dispatch()? {
            isolation::Execution::Here(db) => db,
            isolation::Execution::Reaped => return Ok(()),
        }
    } else {
        Db::for_case("drive3-http").ok_or("Drive test database required")?
    };
    let original = db.connect().await?;
    let toggles = original
        .query(
            "SELECT key,enabled FROM feature_toggles WHERE key IN('feature.drive','feature.drive_compliance','feature.office_editing','feature.office_local_open')",
            &[],
        )
        .await?;
    let (c, mut s) = fixture::seed(&db).await?;
    c.execute(
        "UPDATE feature_toggles SET enabled=false WHERE key='feature.office_local_open'",
        &[],
    )
    .await?;
    c.execute(
        "UPDATE mailboxes SET used_bytes=20,sending_quota_reset_at=DATE '2026-11-01' WHERE id=$1",
        &[&s.account.mailbox],
    )
    .await?;
    // Watch the same second account on successful calls as on denials. A write
    // to the wrong owner must be visible even if its HTTP result looks right.
    let foreign = setjoin_conformance::fixture::account(&c, "drive3-foreign").await?;
    assert_ne!(foreign.user, s.account.user);
    assert_ne!(foreign.mailbox, s.account.mailbox);
    let mut private_schema = None;
    let mut commit_wire = None;
    let mut partial_wire = None;
    let mut partial_injected = None;
    let mut race_task = None;
    let mut server = None;
    let exercise = async {
        if case.starts_with("scope_") {
            // Use an authentic whole-file digest before the classification
            // change. The old key remains global and the destination is new.
            c.execute(
                "UPDATE drive_file_versions SET content_sha256='84d89877f0d4041efb6bf91a16f0248f2fd573e6af05c19f96bedb9f882f7882'
                 WHERE id=$1 AND file_node_id=$2 AND author_user_id=$3",
                &[&s.version,&s.node,&s.account.user],
            ).await?;
            c.execute(
                "UPDATE drive_spaces SET classification='gxp',acl_mode='acl',retention_days=30,worm_mode='compliance'
                 WHERE id=$1 AND owner_user_id=$2",
                &[&s.space,&s.account.user],
            ).await?;
        }
        if case.starts_with("worm_") {
            c.batch_execute(
                "UPDATE feature_toggles SET enabled=true WHERE key='feature.drive_compliance'",
            )
            .await?;
            s.space = c
                .query_one(
                    "SELECT drive_space_create($1,'Drive3 WORM','gxp',false,30,'governance')",
                    &[&s.account.user],
                )
                .await?
                .get(0);
            s.node = c
                .query_one(
                    "SELECT drive_node_create($1,$2,NULL,'file','governed.docx')",
                    &[&s.account.user, &s.space],
                )
                .await?
                .get(0);
            c.query_one(
                "SELECT drive_chunk_register($1,$2,'84d89877f0d4041efb6bf91a16f0248f2fd573e6af05c19f96bedb9f882f7882',10)",
                &[&s.account.user, &s.space],
            )
            .await?;
            let value: String = c
                .query_one(
                    "SELECT drive_file_put_version($1,$2,repeat('a',64),10,'application/octet-stream',NULL,'[{\"sha256\":\"84d89877f0d4041efb6bf91a16f0248f2fd573e6af05c19f96bedb9f882f7882\",\"size\":10}]'::jsonb,NULL,NULL)::text",
                    &[&s.account.user, &s.node],
                )
                .await?
                .get(0);
            s.version = serde_json::from_str::<Value>(&value)?["versionId"]
                .as_i64()
                .unwrap();
            c.execute(
                "UPDATE mailboxes SET used_bytes=20 WHERE id=$1",
                &[&s.account.mailbox],
            )
            .await?;
        }

        if matches!(route, "list_versions" | "history") {
            c.execute(
                "UPDATE users SET display_name='Drive author' WHERE id=$1",
                &[&s.account.user],
            )
            .await?;
        }
        if route == "list_versions" && case == "success" {
            let branch: i64 = c
                .query_one(
                    "SELECT drive_branch_create($1,$2,'Draft',$3)",
                    &[&s.account.user, &s.node, &s.version],
                )
                .await?
                .get(0);
            c.query_one(
                "SELECT drive_file_put_version($1,$2,repeat('b',64),0,NULL,$3,'[]',NULL,'laptop',$4)",
                &[&s.account.user, &s.node, &s.version, &branch],
            ).await?;
            for label in ["Reviewed", "Approved"] {
                c.query_one(
                    "SELECT drive_version_label_set($1,$2,$3)",
                    &[&s.account.user, &s.version, &label],
                )
                .await?;
            }
        }
        let _fixture_list_branches: i64 = if route == "list_branches" {
            c.query_one(
                "SELECT drive_branch_create($1,$2,'Fixture branch',$3)",
                &[&s.account.user, &s.node, &s.version],
            )
            .await?
            .get(0)
        } else {
            0
        };
        let _fixture_remove_label: i64 = if route == "remove_label" {
            {
                c.query_one(
                    "SELECT drive_version_label_set($1,$2,'Approved')",
                    &[&s.account.user, &s.version],
                )
                .await?;
                0
            }
        } else {
            0
        };
        let fixture_resolve_branch: i64 = if route == "resolve_branch" {
            c.query_one(
                "SELECT drive_branch_create($1,$2,'Fixture branch',$3)",
                &[&s.account.user, &s.node, &s.version],
            )
            .await?
            .get(0)
        } else {
            0
        };
        let fixture_delete_alarm: i64 = if route == "delete_alarm" {
            c.query_one(
                "SELECT drive_alarm_create($1,$2,'branch.*',5,10)",
                &[&s.account.user, &s.space],
            )
            .await?
            .get(0)
        } else {
            0
        };
        let fixture_patch_branch: i64 = if route == "patch_branch" {
            c.query_one(
                "SELECT drive_branch_create($1,$2,'Fixture branch',$3)",
                &[&s.account.user, &s.node, &s.version],
            )
            .await?
            .get(0)
        } else {
            0
        };
        let fixture_update_alarm: i64 = if route == "update_alarm" {
            c.query_one(
                "SELECT drive_alarm_create($1,$2,'branch.*',5,10)",
                &[&s.account.user, &s.space],
            )
            .await?
            .get(0)
        } else {
            0
        };
        let _fixture_list_alarms: i64 = if route == "list_alarms" {
            c.query_one(
                "SELECT drive_alarm_create($1,$2,'branch.*',5,10)",
                &[&s.account.user, &s.space],
            )
            .await?
            .get(0)
        } else {
            0
        };
        let _fixture_trash: i64 = if route == "trash" {
            {
                c.query_one(
                    "SELECT drive_node_trash($1,$2)",
                    &[&s.account.user, &s.node],
                )
                .await?;
                c.query_one(
                    "SELECT drive_node_destroy($1,$2)",
                    &[&s.account.user, &s.node],
                )
                .await?;
                0
            }
        } else {
            0
        };
        let _fixture_purge_restore: i64 = if route == "purge_restore" {
            {
                c.query_one(
                    "SELECT drive_node_trash($1,$2)",
                    &[&s.account.user, &s.node],
                )
                .await?;
                c.query_one(
                    "SELECT drive_node_destroy($1,$2)",
                    &[&s.account.user, &s.node],
                )
                .await?;
                0
            }
        } else {
            0
        };
        let _fixture_office_local_open: i64 = if route == "office_local_open" {
            {
                c.batch_execute(
                    "UPDATE feature_toggles SET enabled=true WHERE key='feature.office_local_open'",
                )
                .await?;
                0
            }
        } else {
            0
        };
        if route == "put_version" {
            c.query_one(
                "SELECT drive_chunk_register($1,$2,'84d89877f0d4041efb6bf91a16f0248f2fd573e6af05c19f96bedb9f882f7882',10)",
                &[&s.account.user, &s.space],
            )
            .await?;
        }
        if route == "consume_export" {
            use sha2::Digest;
            let hash = format!("{:x}", sha2::Sha256::digest(b"drive3-fixture-export"));
            c.query_one(
                "SELECT drive_export_request($1,$2,'download',$3,60)",
                &[&s.account.user, &s.version, &hash],
            )
            .await?;
        }
        let (method, mut path, canonical, mut wire, status_success) = match route {
            "consume_export" => (
                "GET",
                "/api/drive/export/drive3-fixture-export".into(),
                "/drive/export/{token}",
                String::new(),
                200,
            ),

            "content" => (
                "GET",
                format!("/api/drive/versions/{}/content", s.version),
                "/drive/versions/{id}/content",
                String::new(),
                200,
            ),

            "request_export" => (
                "POST",
                "/api/drive/export".to_owned(),
                "/drive/export",
                json!({"versionId":s.version,"action":"download"}).to_string(),
                200,
            ),

            "office_launch" => (
                "POST",
                format!("/api/drive/files/{}/office/launches", s.node),
                "/drive/files/{id}/office/launches",
                json!({"baseVersionId":s.version,"providerId":"office1","deviceId":"drive3-device"}).to_string(),
                201,
            ),

            "restore_version" => (
                "POST",
                format!("/api/drive/files/{}/versions/{}/restore", s.node, s.version),
                "/drive/files/{id}/versions/{versionId}/restore",
                String::new(),
                201,
            ),

            "put_version" => (
                "POST",
                format!("/api/drive/files/{}/versions", s.node),
                "/drive/files/{id}/versions",
                json!({
                    "contentSha256": "b".repeat(64),
                    "size": 10,
                    "baseVersionId": s.version,
                    "manifest": [{
                        "sha256": "84d89877f0d4041efb6bf91a16f0248f2fd573e6af05c19f96bedb9f882f7882",
                        "size": 10
                    }]
                })
                .to_string(),
                201,
            ),

            "audit" => (
                "GET",
                format!("/api/drive/audit?space={}", s.space),
                "/drive/audit",
                String::new(),
                200,
            ),
            "history" => (
                "GET",
                format!("/api/drive/files/{}/history", s.node),
                "/drive/files/{id}/history",
                String::new(),
                200,
            ),
            "office_revoke" => (
                "DELETE",
                format!(
                    "/api/drive/files/{}/office/launches/{}",
                    s.node,
                    s.launch["launchId"].as_str().unwrap()
                ),
                "/drive/files/{id}/office/launches/{launchId}",
                String::new(),
                200,
            ),

            "office_local_open" => (
                "POST",
                format!("/api/drive/files/{}/office/local-open", s.node),
                "/drive/files/{id}/office/local-open",
                json!({"appId":"libreoffice","deviceId":"drive3-device"}).to_string(),
                200,
            ),

            "office_choices" => (
                "GET",
                format!("/api/drive/files/{}/office/choices", s.node),
                "/drive/files/{id}/office/choices",
                String::new(),
                200,
            ),

            "purge_restore" => (
                "POST",
                format!("/api/drive/nodes/{}/purge-restore", s.node),
                "/drive/nodes/{id}/purge-restore",
                String::new(),
                204,
            ),

            "trash" => (
                "GET",
                format!("/api/drive/spaces/{}/trash?tier=2", s.space),
                "/drive/spaces/{id}/trash",
                String::new(),
                200,
            ),
            "verify_audit" => (
                "GET",
                format!("/api/drive/spaces/{}/audit/verify", s.space),
                "/drive/spaces/{id}/audit/verify",
                String::new(),
                200,
            ),

            "list_alarms" => ("GET", "/api/drive/audit-alarms".to_owned(), "/drive/audit-alarms", String::new(), 200),
            "update_alarm" => (
                "PATCH",
                format!("/api/drive/audit-alarms/{}", fixture_update_alarm),
                "/drive/audit-alarms/{id}",
                json!({"threshold":7}).to_string(),
                204,
            ),

            "patch_branch" => (
                "PATCH",
                format!("/api/drive/branches/{}", fixture_patch_branch),
                "/drive/branches/{id}",
                json!({"name":"Renamed"}).to_string(),
                204,
            ),

            "delete_alarm" => (
                "DELETE",
                format!("/api/drive/audit-alarms/{}", fixture_delete_alarm),
                "/drive/audit-alarms/{id}",
                String::new(),
                204,
            ),

            "create_alarm" => (
                "POST",
                "/api/drive/audit-alarms".to_owned(),
                "/drive/audit-alarms",
                json!({"spaceId":s.space,"actionPattern":"branch.*"}).to_string(),
                201,
            ),

            "audit_actions" => (
                "GET",
                "/api/drive/audit-actions".to_owned(),
                "/drive/audit-actions",
                String::new(),
                200,
            ),
            "resolve_branch" => (
                "POST",
                format!("/api/drive/branches/{}/resolve", fixture_resolve_branch),
                "/drive/branches/{id}/resolve",
                json!({"verb":"discard"}).to_string(),
                200,
            ),

            "remove_label" => (
                "DELETE",
                format!("/api/drive/versions/{}/labels/Approved", s.version),
                "/drive/versions/{id}/labels/{label}",
                String::new(),
                204,
            ),

            "set_label" => (
                "POST",
                format!("/api/drive/versions/{}/labels", s.version),
                "/drive/versions/{id}/labels",
                json!({"label":"Approved"}).to_string(),
                204,
            ),

            "list_branches" => (
                "GET",
                format!("/api/drive/files/{}/branches", s.node),
                "/drive/files/{id}/branches",
                String::new(),
                200,
            ),
            "list_versions" => (
                "GET",
                format!("/api/drive/files/{}/versions", s.node),
                "/drive/files/{id}/versions",
                String::new(),
                200,
            ),
            "create_branch" => (
                "POST",
                format!("/api/drive/files/{}/branches", s.node),
                "/drive/files/{id}/branches",
                json!({"name":"Review","fromVersionId":s.version}).to_string(),
                201,
            ),

            "search" => (
                "GET",
                format!("/api/drive/search?q=proposal{}", if case == "invalid" { "&space=bad" } else { "" }),
                "/drive/search",
                String::new(),
                200,
            ),

            "activity" => (
                "GET",
                format!(
                    "/api/drive/spaces/{}/activity{}",
                    s.space,
                    if case == "invalid" { "?max=bad" } else { "" }
                ),
                "/drive/spaces/{id}/activity",
                String::new(),
                200,
            ),

            _ => return Err("unregistered Drive route".into()),
        };
        let mut extra_headers = Vec::<(&str, String)>::new();
        if case == "invalid" && !matches!(route, "activity" | "search") {
            if canonical.contains("{id}") {
                let mut parts: Vec<String> = path.split('/').map(str::to_owned).collect();
                parts[4] = "invalid".into();
                path = parts.join("/");
            } else if matches!(method, "POST" | "PATCH") {
                wire = "{".into();
            } else if route == "audit" {
                path = "/api/drive/audit?space=bad".into();
            } else if route == "consume_export" {
                path = "/api/drive/export/invalid".into();
            } else {
                path.push_str("?invalid=bad");
            }
        }
        if case == "foreign" && !wire.is_empty() {
            let mut value: Value = serde_json::from_str(&wire)?;
            if value.is_object() {
                value["userId"] = json!(s.account.user);
                value["mailboxId"] = json!(s.account.mailbox);
                value["owner_user_id"] = json!(s.account.user);
                wire = value.to_string();
            }
        }
        if route == "patch_branch" && case == "status" {
            wire = json!({"status":"review"}).to_string();
        }
        if route == "patch_branch" && case == "both" {
            wire = json!({"name":"Renamed","status":"review"}).to_string();
        }
        if route == "patch_branch" && case == "no_fields" {
            wire = json!({"unknown":true}).to_string();
        }
        if route == "patch_branch" && case == "bad_field" {
            wire = json!({"name":3}).to_string();
        }
        if route == "update_alarm" && case == "enabled" {
            wire = json!({"enabled":false}).to_string();
        }
        if route == "update_alarm" && case == "json_trailer" {
            wire = "{\"threshold\":7} {}".into();
        }
        if route == "update_alarm" && case == "invalid_value" {
            wire = json!({"threshold":"abc"}).to_string();
        }
        if route == "office_choices" && case == "electron" {
            path.push_str("?platform=electron");
        }
        if route == "office_choices" && case == "bad_platform" {
            path.push_str("?platform=invalid");
        }
        if route == "office_revoke" && case == "bad_launch" {
            path = path.rsplit_once('/').unwrap().0.to_owned() + "/invalid";
        }
        if route == "history" && case == "bad_limit" {
            path.push_str("?limit=0");
        }
        if route == "history" && case == "bad_cursor" {
            path.push_str("?cursor=invalid");
        }
        if route == "history" && case == "page" {
            path.push_str("?limit=1");
        }
        if route == "trash" && case == "missing_tier" {
            path = path.split('?').next().unwrap().to_owned();
        }
        if route == "create_branch" && case == "encoded_id" {
            let mut parts: Vec<String> = path.split('/').map(str::to_owned).collect();
            parts[4].push_str("%2Fextra");
            path = parts.join("/");
        }
        if route == "activity" && case == "bad_node" {
            path.push_str("?node=invalid");
        }
        if route == "activity" && case == "bad_before" {
            path.push_str("?beforeId=invalid");
        }
        if route == "search" && case == "bad_max" {
            path.push_str("&max=invalid");
        }
        if route == "search" && case == "empty_query" {
            path = "/api/drive/search?q=".into();
        }
        if route == "audit" && case == "bad_actor" {
            path.push_str("&actor=invalid");
        }
        if route == "audit" && case == "bad_before" {
            path.push_str("&beforeId=invalid");
        }
        if route == "audit" && case == "bad_from" {
            path.push_str("&from=invalid");
        }
        if route == "audit" && case == "bad_to" {
            path.push_str("&to=invalid");
        }
        if route == "audit" && case == "bad_max" {
            path.push_str("&max=invalid");
        }
        if route == "office_choices" && case == "office_off" {
            c.batch_execute("UPDATE feature_toggles SET enabled=false WHERE key IN('feature.office_editing','feature.office_local_open')")
                .await?;
        }
        if route == "office_launch" && case == "office_off" {
            c.batch_execute(
                "UPDATE feature_toggles SET enabled=false WHERE key='feature.office_editing'",
            )
            .await?;
        }
        if route == "office_revoke" && case == "office_off" {
            c.batch_execute(
                "UPDATE feature_toggles SET enabled=false WHERE key='feature.office_editing'",
            )
            .await?;
        }
        if route == "office_local_open" && case == "local_off" {
            c.batch_execute(
                "UPDATE feature_toggles SET enabled=false WHERE key='feature.office_local_open'",
            )
            .await?;
        }
        if route == "activity" && case == "feature_off" {
            c.batch_execute("UPDATE feature_toggles SET enabled=false WHERE key='feature.drive'")
                .await?;
        }
        if route == "office_launch" && case == "invalid_editor" {
            c.batch_execute("UPDATE office_provider_policies SET config=config||'{\"editorUrl\":\"https://editor.test/%zz\"}'::jsonb WHERE provider_id='office1'")
                .await?;
        }
        if route == "create_branch" && case == "large_trailer" {
            wire.push_str(&" ".repeat(32 << 10));
        }
        if route == "create_branch" && case == "oversize_value" {
            let mut value: Value = serde_json::from_str(&wire)?;
            value["unknown"] = json!("x".repeat(17 << 10));
            wire = value.to_string();
        }
        if route == "put_version" && case == "large_trailer" {
            wire.push_str(&" ".repeat(2 << 20));
        }
        if route == "put_version" && case == "oversize_value" {
            let mut value: Value = serde_json::from_str(&wire)?;
            value["unknown"] = json!("x".repeat((1 << 20) + 1));
            wire = value.to_string();
        }
        if route == "update_alarm" && case == "oversize_body" {
            wire.push_str(&" ".repeat(17 << 10));
        }
        if route == "create_branch" && case == "bad_json" {
            wire = "{".into();
        }
        if route == "patch_branch" && case == "bad_json" {
            wire = "{".into();
        }
        if route == "resolve_branch" && case == "bad_json" {
            wire = "{".into();
        }
        if route == "set_label" && case == "bad_json" {
            wire = "{".into();
        }
        if route == "put_version" && case == "bad_json" {
            wire = "{".into();
        }
        if route == "restore_version" && case == "bad_json" {
            wire = "{".into();
        }
        if route == "office_launch" && case == "bad_json" {
            wire = "{".into();
        }
        if route == "office_local_open" && case == "bad_json" {
            wire = "{".into();
        }
        if route == "content" && case == "range" {
            extra_headers.push(("range", "bytes=2-5".into()));
        }
        if route == "content" && case == "open_range" {
            extra_headers.push(("range", "bytes=2-".into()));
        }
        if route == "content" && case == "invalid_range" {
            extra_headers.push(("range", "bytes=-3".into()));
        }
        if route == "content" && case == "multi_range" {
            extra_headers.push(("range", "bytes=0-1,4-5".into()));
        }
        if route == "content" && case == "head" {
            extra_headers.push(("__method", "HEAD".into()));
        }
        if route == "consume_export" && case == "head" {
            extra_headers.push(("__method", "HEAD".into()));
        }
        if route == "content" && case == "protected" {
            c.query_one(
                "SELECT drive_space_set_classification($1,$2,'secure')",
                &[&s.account.user, &s.space],
            )
            .await?;
        }

        if route == "content" && case == "audit_repeat" {
            c.execute(
                "UPDATE drive_spaces SET export_policy='{\"audit_reads\":true}' WHERE id=$1",
                &[&s.space],
            )
            .await?;
        }
        if route == "audit" && case == "csv" {
            path.push_str("&format=csv");
        }
        if route == "audit" && case == "csv_foreign" {
            path.push_str("&format=csv");
        }
        if route == "create_branch" && case == "language" {
            wire = "{".into();
            extra_headers.push(("accept-language", "zh-Hans".into()));
        }

        if route == "audit" && case == "csv_formula" {
            path.push_str("&format=csv");
            for note in [
                "=1+1",
                "+SUM(1)",
                "-1",
                "@calc",
                "\tformula",
                "\rformula",
                "'formula",
                "comma,quote\"and\nnewline",
            ] {
                c.query_one(
                    "SELECT drive_access_audit($1,$2,'view','version',$3,NULL,NULL,NULL,$4)",
                    &[&s.account.user, &s.space, &s.version, &note],
                )
                .await?;
            }
        }
        if route == "audit" && case == "csv_pages" {
            path.push_str("&format=csv&max=1");
            c.query(
                "SELECT drive_access_audit($1,$2,'view','version',$3,NULL,NULL,NULL,'page '||i) FROM generate_series(1,1001) i",
                &[&s.account.user, &s.space, &s.version],
            )
            .await?;
        }
        if route == "restore_version" && (case == "base_retry" || case.starts_with("scope_")) {
            wire = json!({"baseVersionId": s.version}).to_string();
        }
        if route == "restore_version" && case == "whitespace" {
            wire = " \n\t".into();
        }

        if route == "office_launch" && case == "editor_query" {
            c.execute(
                "UPDATE office_provider_policies SET config=jsonb_set(config,'{editorUrl}',$1::text::jsonb) WHERE provider_id='office1'",
                &[&json!("https://editor.test/launch?tilde=~&plus=+&empty&=x&a=1&a=2&WOPISrc=old#fragment").to_string()],
            )
            .await?;
        }
        if route == "put_version" && case == "quota" {
            c.execute(
                "UPDATE drive_spaces SET export_policy='{\"upload_max_bytes\":1}' WHERE id=$1",
                &[&s.space],
            )
            .await?;
        }
        if route == "put_version" && case == "stale" {
            c.query_one(
                "SELECT drive_file_put_version($1,$2,repeat('b',64),10,NULL,$3,'[{\"sha256\":\"84d89877f0d4041efb6bf91a16f0248f2fd573e6af05c19f96bedb9f882f7882\",\"size\":10}]'::jsonb,NULL,NULL)",
                &[&s.account.user, &s.node, &s.version],
            )
            .await?;
        }
        let mut checkout_branch = None;
        if route == "put_version" && matches!(case, "locked" | "branch_checkout" | "branch_retry") {
            let other = &foreign;
            c.execute(
                "INSERT INTO drive_space_members(space_id,user_id,role,granted_by) VALUES($1,$2,'editor',$3)",
                &[&s.space, &other.user, &s.account.user],
            )
            .await?;
            if matches!(case, "branch_checkout" | "branch_retry") {
                let branch: i64 = c
                    .query_one(
                        "SELECT drive_branch_create($1,$2,'Checked out',$3)",
                        &[&s.account.user, &s.node, &s.version],
                    )
                    .await?
                    .get(0);
                checkout_branch = Some(branch);
                let mut body: Value = serde_json::from_str(&wire)?;
                body["branchId"] = json!(branch);
                wire = body.to_string();
            }
            let mode = if checkout_branch.is_some() {
                "soft"
            } else {
                "hard"
            };
            c.query_one(
                "SELECT drive_file_lock($1,$2,$3,$4)",
                &[&other.user, &s.node, &mode, &checkout_branch],
            )
            .await?;
        }
        if route == "create_alarm" && case == "global" {
            wire = json!({"actionPattern":"branch.*"}).to_string();
        }
        if route == "resolve_branch" && case == "ff" {
            wire = json!({"verb":"ff"}).to_string();
        }
        if route == "resolve_branch" && case == "adopt" {
            wire = json!({"verb":"adopt"}).to_string();
        }
        if route == "resolve_branch" && case == "keep_both" {
            wire = json!({"verb":"keep_both"}).to_string();
        }

        if route == "content" && case == "framing" {
            extra_headers.push(("__framing", "1".into()));
        }
        if route == "consume_export" && case == "framing" {
            extra_headers.push(("__framing", "1".into()));
        }
        if route == "consume_export" && case == "head_framing" {
            extra_headers.push(("__framing", "1".into()));
            extra_headers.push(("__method", "HEAD".into()));
        }
        if route == "restore_version" && case == "bad_source" {
            let mut parts: Vec<_> = path.split('/').collect();
            parts[6] = "bad";
            path = parts.join("/");
            wire = "{".into();
        }
        if route == "remove_label" && case == "invalid_utf8" {
            c.query_one(
                "SELECT drive_version_label_set($1,$2,$3)",
                &[&s.account.user, &s.version, &"\u{fffd}"],
            )
            .await?;
            path = path.rsplit_once('/').unwrap().0.to_owned() + "/%FF";
        }
        if route == "content" && case == "dirty_type" {
            c.execute(
                "UPDATE drive_file_versions SET content_type=$1 WHERE id=$2",
                &[&"text/plain\r\nX-Drive-Probe: value", &s.version],
            )
            .await?;
        }
        if case == "revoked" {
            let other = &foreign;
            c.execute(
                "INSERT INTO drive_space_members(space_id,user_id,role,granted_by) VALUES($1,$2,'editor',$3)",
                &[&s.space, &other.user, &s.account.user],
            )
            .await?;
            c.execute(
                "UPDATE drive_spaces SET export_policy='{\"audit_reads\":true}' WHERE id=$1",
                &[&s.space],
            )
            .await?;
        }
        if route == "restore_version" && case == "oversize_whitespace" {
            wire = " ".repeat((16 << 10) + 1);
        }
        if route == "restore_version" && case == "whitespace_cap" {
            wire = " ".repeat(16 << 10);
        }
        if case == "duplicate" {
            wire = r#"{"threshold":7,"threshold":9}"#.into();
        }
        if case == "null_body" {
            wire = "null".into();
        }
        if case == "trailing_document" {
            wire.push_str(" {}");
        }
        let io = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
        let observed = io.clone();
        let missing = case == "storage_missing";
        let content_bytes = if case == "json_bytes" {
            "{ \"a\": 1 }"
        } else {
            "0123456789"
        };
        let retention_fail = case == "worm_failure";
        let scope_copy = case.starts_with("scope_");
        let refuse_copy = case == "scope_refused";
        let corrupt_source = case == "scope_corrupt";
        let copied = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let endpoint = common::fake_upstream(move |mut r| {
            let observed = observed.clone();
            let copied = copied.clone();
            async move {
                if r.uri().query() == Some("location=") {
                    return Response::new(common::full("<LocationConstraint>us-east-1</LocationConstraint>"));
                }
                use http_body_util::BodyExt;
                let body = r.body_mut().collect().await.unwrap().to_bytes();
                let is_object = r.uri().path().starts_with("/mailblobs/drive/");
                let range = r.headers().get("range").and_then(|v| v.to_str().ok()).map(str::to_owned);
                let method = r.method().clone();
                let path = r.uri().path().to_owned();
                if r.uri().query() == Some("retention=") {
                    storage_wire::observe(&r, &body).expect("retention SigV4");
                    let xml = std::str::from_utf8(&body).unwrap();
                    let mode = xml.split("<Mode>").nth(1).unwrap().split("</Mode>").next().unwrap();
                    let until = xml.split("<RetainUntilDate>").nth(1).unwrap().split("</RetainUntilDate>").next().unwrap();
                    let parsed = until.parse::<jiff::Timestamp>().unwrap();
                    assert!((parsed.duration_since(jiff::Timestamp::now()) - jiff::SignedDuration::from_hours(30 * 24)).as_secs().abs() < 60);
                    observed
                        .lock()
                        .unwrap()
                        .push(json!({"method":method.as_str(),"path":path,"query":"retention=","mode":mode,"until":until,"signatureValid":true}));
                    return Response::builder().status(if retention_fail { 403 } else { 200 }).body(common::full("")).unwrap();
                }
                if is_object {
                    let signed = storage_wire::observe(&r, &body).is_ok();
                    observed
                        .lock()
                        .unwrap()
                        .push(json!({"method":method.as_str(),"path":path,"range":range,"query":r.uri().query(),"bodyBytes":body.len(),"signatureValid":signed}));
                    if !signed {
                        return Response::builder().status(403).body(common::full("invalid signature")).unwrap();
                    }
                }
                if is_object && missing {
                    return Response::builder().status(404).body(common::full("missing object")).unwrap();
                }
                if is_object && scope_copy {
                    use std::sync::atomic::Ordering;
                    if path.starts_with("/mailblobs/drive/g/") {
                        assert_eq!(method,hyper::Method::GET);
                        if corrupt_source {
                            return Response::new(common::full("012345678X"));
                        }
                    } else if method==hyper::Method::PUT {
                        assert_eq!(r.headers()["if-none-match"],"*");
                        assert_eq!(body.as_ref(),content_bytes.as_bytes());
                        if refuse_copy {
                            return Response::builder().status(403).body(common::full("refused")).unwrap();
                        }
                        assert!(!copied.swap(true,Ordering::SeqCst),"destination was overwritten");
                        return Response::new(common::full(""));
                    } else if !copied.load(Ordering::SeqCst) {
                        return Response::builder().status(404).body(common::full("missing destination")).unwrap();
                    }
                }
                if let Some(range) = range {
                    let (lo, hi) = range.strip_prefix("bytes=").unwrap().split_once('-').unwrap();
                    let lo: usize = lo.parse().unwrap();
                    let hi: usize = hi.parse().unwrap();
                    return Response::builder()
                        .status(206)
                        .header("last-modified", "Tue, 01 Sep 2026 00:00:00 GMT")
                        .header("etag", "\"drive3-content\"")
                        .header("content-range", format!("bytes {lo}-{hi}/10"))
                        .body(common::full(content_bytes[lo..=hi].to_owned()))
                        .unwrap();
                }
                Response::builder()
                    .header("last-modified", "Tue, 01 Sep 2026 00:00:00 GMT")
                    .header("etag", "\"drive3-content\"")
                    .body(common::full(content_bytes))
                    .unwrap()
            }
        })
        .await;
        let mut request_dsn = db.app_dsn().to_owned();
        if matches!(
            case,
            "fault"
                | "metadata_fault"
                | "audit_fault"
                | "worm_bookkeeping"
                | "worm_lookup"
                | "worm_zero_ack"
                | "revoked"
        ) {
            let (schema, dsn) =
                plant_private(&c, &request_dsn, s.account.user, route, case).await?;
            private_schema = Some(schema);
            request_dsn = dsn;
        }
        if matches!(case, "commit_before" | "commit_after") {
            ledger("Plan Drive COMMIT proxy on the assigned request DB")?;
            let cut = if case == "commit_after" {
                common::commit::CommitCut::AfterCommit
            } else {
                common::commit::CommitCut::BeforeCommit
            };
            let (dsn, task) = common::commit::commit_cut_proxy(&request_dsn, cut).await;
            request_dsn = dsn;
            commit_wire = Some(task);
        }
        if case == "partial_rows" {
            ledger("Plan Drive partial-row DB proxy")?;
            let (dsn, injected, task) = drive_wire::partial_rows(&request_dsn).await;
            request_dsn = dsn;
            partial_wire = Some(task);
            partial_injected = Some(injected);
        }
        if let Some(schema) = private_schema.as_ref() {
            if matches!(
                case,
                "fault"
                    | "metadata_fault"
                    | "audit_fault"
                    | "worm_bookkeeping"
                    | "worm_lookup"
                    | "worm_zero_ack"
                    | "revoked"
            ) {
                c.batch_execute(&format!("UPDATE {schema}.control SET armed=true"))
                    .await?;
            }
        }

        io.lock().unwrap().clear();
        let adapter = {
            let __tx_app = common::patient_exec(&request_dsn, 2)?
                .with_audit_keys("22".repeat(32), String::new());
            let __tx_worker = common::patient_worker(db.worker_dsn(), 2)?
                .with_audit_keys("22".repeat(32), String::new());
            setjoin_http_adapters::drive::DriveRoute {
                tx_factory: crate::common::tx_factory_with(&__tx_app, &__tx_worker),
                exec: __tx_app,
                worker: __tx_worker,
                store: Some(std::sync::Arc::new(
                    setjoin_worker_adapters::blob_store::S3Store::new(
                        &format!("http://{endpoint}"),
                        "mailblobs",
                        "test-access",
                        "test-secret",
                    )?,
                )),
                keys: std::sync::Arc::new(common::recovery_keys()),
                issuer: "mailserver".into(),
            }
        };
        let routes = RouteTable::default().with(adapter);
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            routes,
        )?;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        server = Some(tokio::spawn(gateway.serve(listener)));
        let mut notifications = db.listen("drive").await?;
        let mut access = db.listen("drive_access").await?;
        let other = (foreign.user, foreign.mailbox);
        let email: String = c
            .query_one("SELECT email FROM users WHERE id=$1", &[&s.account.user])
            .await?
            .get(0);
        let before = observation::snapshot(&c, &s, other).await?;
        assert_eq!(rows(&before, "other_mailboxes")?.len(), 1);
        if matches!(case, "locked" | "branch_checkout" | "branch_retry") {
            let [lock] = rows(&before, "file_locks")? else {
                return Err("expected a single lock before the save".into());
            };
            assert_eq!(lock["node_id"], s.node);
            assert_eq!(lock["space_id"], s.space);
            assert_eq!(lock["user_id"], foreign.user);
            assert_eq!(
                lock["mode"],
                if checkout_branch.is_some() {
                    "soft"
                } else {
                    "hard"
                }
            );
            assert_eq!(lock["branch_id"], json!(checkout_branch));
            assert_eq!(lock["version_id"], s.version);
            let expiry = lock["expires_at"]
                .as_str()
                .ok_or("lock deadline")?
                .parse::<jiff::Timestamp>()?;
            assert!(expiry > clock(&c).await?);
            let file = one(&before, "files", |f| f["node_id"] == s.node)?;
            assert_eq!(file["head_version_id"], s.version);
        }
        let acting_foreign = matches!(
            case,
            "foreign" | "other_account" | "csv_foreign" | "revoked"
        );
        let credential = fixture::token(
            if acting_foreign {
                foreign.user
            } else {
                s.account.user
            },
            !acting_foreign,
        );
        if case == "revoked" {
            let gate = db.connect().await?;
            let key = i32::try_from(s.account.user)?;
            let other = foreign.user;
            let space = s.space;
            gate.query_one("SELECT pg_advisory_lock(7711,$1)", &[&key])
                .await?;
            ledger("Plan Drive metadata revocation barrier, assigned actor/space only")?;
            race_task = Some(tokio::spawn(async move {
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
                loop {
                    let waiting: bool = gate
                        .query_one("SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' AND classid=7711 AND objid=$1::int::oid AND NOT granted)", &[&key])
                        .await?
                        .get(0);
                    if waiting {
                        break;
                    }
                    if tokio::time::Instant::now() > deadline {
                        return Err::<(), BoxError>("metadata barrier was not reached".into());
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                gate.execute(
                    "DELETE FROM drive_space_members WHERE space_id=$1 AND user_id=$2",
                    &[&space, &other],
                )
                .await?;
                gate.query_one("SELECT pg_advisory_unlock(7711,$1)", &[&key])
                    .await?;
                Ok::<_, BoxError>(())
            }));
        }
        let mut baseline = before;
        let mut cursor = None::<String>;
        let attempts = if matches!(
            case,
            "repeat"
                | "audit_repeat"
                | "branch_retry"
                | "base_retry"
                | "worm_replay"
                | "scope_copy"
        ) {
            2
        } else if matches!((route, case), ("history", "page") | ("content", "framing")) {
            3
        } else {
            1
        };
        let mut issued = std::collections::HashSet::<String>::new();
        for attempt in 0..attempts {
            if case == "worm_replay" && attempt == 1 {
                let mut request: Value = serde_json::from_str(&wire)?;
                request["manifest"][0]["sha256"] = json!("f".repeat(64));
                wire = request.to_string();
            }
            let mut target = path.clone();
            let mut headers = extra_headers.clone();
            if route == "history" && attempt > 0 {
                let mut value = cursor
                    .clone()
                    .ok_or("history page omitted the next cursor")?;
                if attempt == 2 {
                    let index = value.find('.').ok_or("missing cursor delimiter")? + 1;
                    let change = if value.as_bytes()[index] == b'A' {
                        "B"
                    } else {
                        "A"
                    };
                    value.replace_range(index..=index, change);
                }
                target.push_str(&format!("&cursor={value}"));
            }
            if route == "content" && case == "framing" {
                if attempt == 1 {
                    headers.push(("range", "bytes=2-5".into()));
                }
                if attempt == 2 {
                    headers.push(("__method", "HEAD".into()));
                }
            }
            let start = clock(&c).await?;
            let receipts = crate::common::operation_receipts(&c).await?;
            let request = capture(addr, method, &target, &credential, &wire, &headers);
            let escalation = checkout_branch.filter(|_| case == "branch_checkout");
            let response = if let Some(branch) = escalation {
                during_checkout(&db, foreign.user, s.node, branch, request).await?
            } else {
                request.await?
            };
            if let Some(injected) = &partial_injected {
                assert!(
                    injected.load(std::sync::atomic::Ordering::SeqCst),
                    "version row never reached the proxy"
                );
            }
            if let Some(task) = race_task.take() {
                task.await??;
                ledger("Reaped Drive metadata revocation barrier")?;
            }
            if let Some(task) = commit_wire.take() {
                let cut = tokio::time::timeout(std::time::Duration::from_secs(5), task).await???;
                let committed = case == "commit_after";
                assert_eq!(cut == common::commit::CommitCut::AfterCommit, committed);
                assert!(!response.headers.contains_key("x-operation-id"));
                ledger("Reaped Drive branch COMMIT proxy")?;
            }
            assert_eq!(crate::common::operation_receipts(&c).await?, receipts);
            if case == "success" {
                assert_eq!(response.status, status_success);
            }
            let after = observation::snapshot(&c, &s, other).await?;
            let mut effects = Effects::new(
                &baseline,
                &after,
                Window {
                    start,
                    end: clock(&c).await?,
                },
            );
            let instance = target
                .split('?')
                .next()
                .unwrap()
                .trim_start_matches("/api")
                .replace("%2F", "/");
            let calls = std::mem::take(&mut *io.lock().unwrap());
            let request = expect::VersionRequest {
                seed: &s,
                route,
                case,
                path: &instance,
                attempt,
                email: &email,
                other: foreign.user,
            };
            request.verify(&mut effects, &response, &calls, &mut issued)?;
            if route == "history" && case == "page" && attempt == 0 {
                cursor = Some(
                    serde_json::from_slice::<Value>(&response.raw)?["nextCursor"]
                        .as_str()
                        .ok_or("missing history cursor")?
                        .to_owned(),
                );
            }
            same_rows(&effects.wanted, &after)?;
            check::same(
                "Drive notices",
                &json!(effects.drive),
                &notices(&notifications.drain(&c).await?)?,
            )?;
            check::same(
                "access notices",
                &json!(effects.access),
                &notices(&access.drain(&c).await?)?,
            )?;
            baseline = after;
        }
        let metrics = common::send(
            addr,
            Request::builder()
                .uri("/_gateway/metrics")
                .body(common::full(""))?,
        )
        .await;
        assert!(setjoin_conformance::active_metrics(std::str::from_utf8(
            &common::body_bytes(metrics).await
        )?));
        Ok::<_, BoxError>(())
    };
    let result = std::panic::AssertUnwindSafe(exercise).catch_unwind().await;
    if let Some(task) = server {
        task.abort();
        let _ = task.await;
    }
    if let Some(task) = race_task {
        task.abort();
        let _ = task.await;
    }
    if let Some(task) = partial_wire {
        task.abort();
        let _ = task.await;
        ledger("Reaped Drive partial-row DB proxy")?;
    }
    if let Some(task) = commit_wire {
        task.abort();
        let _ = task.await;
        ledger("Reaped Drive failed COMMIT proxy")?;
    }
    if protected {
        // Let the wrapper reap the clone after the process exits. A row cascade
        // would violate retention and could hide the original test failure.
        return result.unwrap_or_else(|panic| std::panic::resume_unwind(panic));
    }
    if let Some(schema) = private_schema {
        c.batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await?;
        ledger(&format!("Removed owned {schema}"))?;
    }
    c.execute(
        "DELETE FROM drive_audit_alarms WHERE space_id=$1 OR created_by=$2",
        &[&s.space, &s.account.user],
    )
    .await?;
    c.execute(
        "DELETE FROM drive_export_grants WHERE space_id=$1",
        &[&s.space],
    )
    .await?;
    fixture::cleanup(&c, &s).await?;
    setjoin_conformance::fixture::remove(&c, &foreign).await?;
    for toggle in toggles {
        c.execute(
            "UPDATE feature_toggles SET enabled=$2 WHERE key=$1",
            &[&toggle.get::<_, String>(0), &toggle.get::<_, bool>(1)],
        )
        .await?;
    }
    match result {
        Ok(r) => r,
        Err(p) => std::panic::resume_unwind(p),
    }
}

struct Reply {
    status: u16,
    headers: hyper::HeaderMap,
    raw: Vec<u8>,
    failed: bool,
}
async fn capture(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    credential: &str,
    wire: &str,
    extra: &[(&str, String)],
) -> Result<Reply, BoxError> {
    let wire_method = extra
        .iter()
        .find(|(k, _)| *k == "__method")
        .map_or(method, |(_, v)| v.as_str());
    let mut request = Request::builder()
        .method(wire_method)
        .uri(path)
        .header("authorization", format!("Bearer {credential}"))
        .header("content-type", "application/json")
        .header("x-request-id", "drive3-versions");
    for (k, v) in extra {
        if !k.starts_with("__") {
            request = request.header(*k, v);
        }
    }
    let mut response = common::send(addr, request.body(common::full(wire.to_owned()))?).await;
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    use http_body_util::BodyExt;
    let mut raw = Vec::new();
    let mut failed = false;
    while let Some(frame) = response.body_mut().frame().await {
        match frame {
            Ok(frame) => {
                if let Some(data) = frame.data_ref() {
                    raw.extend_from_slice(data)
                }
            }
            Err(_) => {
                failed = true;
                break;
            }
        }
    }
    Ok(Reply {
        status,
        headers,
        raw,
        failed,
    })
}
fn ledger(line: &str) -> Result<(), BoxError> {
    use std::io::Write;
    if let Ok(path) = std::env::var("GOFREE_RESOURCE_LEDGER") {
        writeln!(
            std::fs::OpenOptions::new().append(true).open(path)?,
            "{line}"
        )?;
    }
    Ok(())
}
async fn plant_private(
    c: &tokio_postgres::Client,
    dsn: &str,
    actor: i64,
    route: &str,
    kind: &str,
) -> Result<(String, String), BoxError> {
    let schema = format!("drive3_boundary_{actor}");
    ledger(&format!("Plan private schema {schema} on the assigned DB"))?;
    c.batch_execute(&format!(
        "
            CREATE SCHEMA {schema};
            GRANT USAGE ON SCHEMA {schema} TO setjoin_app;
            CREATE TABLE {schema}.control(armed boolean NOT NULL);
            INSERT INTO {schema}.control VALUES(false);
            GRANT SELECT ON {schema}.control TO setjoin_app"
    ))
    .await?;
    let result = async {
        let sql = match kind {
            "revoked" => format!("
                CREATE FUNCTION {schema}.drive_policy_resolve(bigint) RETURNS jsonb
                LANGUAGE plpgsql AS $$
                DECLARE v_out jsonb;
                BEGIN
                    v_out:=public.drive_policy_resolve($1);
                    IF (SELECT armed FROM {schema}.control) THEN
                        PERFORM pg_advisory_lock(7711,{actor});
                        PERFORM pg_advisory_unlock(7711,{actor});
                    END IF;
                    RETURN v_out;
                END $$"),
            "worm_bookkeeping" | "worm_zero_ack" => format!("
                CREATE FUNCTION {schema}.fail() RETURNS trigger
                LANGUAGE plpgsql SECURITY DEFINER AS $$
                BEGIN
                    IF NEW.scope_key IN(SELECT 's'||id FROM public.drive_spaces WHERE owner_user_id={actor})
                       AND NEW.worm_applied_until IS DISTINCT FROM OLD.worm_applied_until
                       AND (SELECT armed FROM {schema}.control) THEN
                        IF '{kind}'='worm_zero_ack' THEN RETURN NULL; END IF;
                        RAISE EXCEPTION 'drive3 retention bookkeeping fault';
                    END IF;
                    RETURN NEW;
                END $$;
                CREATE TRIGGER gofree_drive3_worm_{actor}
                BEFORE UPDATE ON public.drive_chunks
                FOR EACH ROW EXECUTE FUNCTION {schema}.fail()"),
            "audit_fault" => format!("
                CREATE FUNCTION {schema}.fail() RETURNS trigger
                LANGUAGE plpgsql SECURITY DEFINER AS $$
                BEGIN
                    IF NEW.user_id={actor}
                       AND (SELECT armed FROM {schema}.control) THEN
                        RAISE EXCEPTION 'drive3 audit fault';
                    END IF;
                    RETURN NEW;
                END $$;
                CREATE TRIGGER gofree_drive3_audit_{actor}
                BEFORE INSERT ON public.drive_audit_log
                FOR EACH ROW EXECUTE FUNCTION {schema}.fail()"),
            "metadata_fault" => format!("
                CREATE FUNCTION {schema}.rust_drive_content_meta(bigint,bigint) RETURNS jsonb
                LANGUAGE plpgsql AS $$
                BEGIN
                    IF (SELECT armed FROM {schema}.control) THEN
                        RAISE EXCEPTION 'post-commit content metadata fault';
                    END IF;
                    RETURN public.rust_drive_content_meta($1,$2);
                END $$"),
            "fault" | "worm_lookup" => {
                let table = match route {
                    "put_version" => Some("drive_file_versions"),
                    "content" | "consume_export" => Some("drive_file_versions"),
                    "list_branches" => Some("drive_file_branches"),
                    _ => None,
                };
                if let Some(table) = table {
                    format!("
                        CREATE FUNCTION {schema}.fail() RETURNS boolean
                        LANGUAGE plpgsql AS $$
                        BEGIN
                            IF (SELECT armed FROM {schema}.control) THEN
                                RAISE EXCEPTION 'drive3 read fault';
                            END IF;
                            RETURN true;
                        END $$;
                        CREATE VIEW {schema}.{table} AS
                        SELECT t.* FROM public.{table} t WHERE {schema}.fail();
                        GRANT SELECT ON {schema}.{table} TO setjoin_app")
                } else {
                    let name = match route {
                        "activity" => "drive_activity_feed",
                        "search" => "drive_search_nodes",
                        "audit" => "drive_audit_query",
                        "audit_actions" => "drive_audit_actions",
                        "list_versions" => "drive_file_versions_list",
                        "history" => "drive_file_history_query",
                        "office_choices" => "office_choice_query",
                        "list_alarms" | "verify_audit" => "drive_has_admin_perm",
                        _ => return Err("unknown fault route".into()),
                    };
                    let row = c.query_one("
                        SELECT pg_get_function_identity_arguments(p.oid),pg_get_function_result(p.oid),p.pronargs::int
                        FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                        WHERE n.nspname='public' AND p.proname=$1", &[&name]).await?;
                    let args: String = row.get(0);
                    let result: String = row.get(1);
                    let count: i32 = row.get(2);
                    let args_refs = (1..=count).map(|i| format!("${i}")).collect::<Vec<_>>().join(",");
                    format!("
                        CREATE FUNCTION {schema}.{name}({args}) RETURNS {result}
                        LANGUAGE plpgsql AS $$
                        BEGIN
                            IF (SELECT armed FROM {schema}.control) THEN
                                RAISE EXCEPTION 'drive3 read fault';
                            END IF;
                            RETURN public.{name}({args_refs});
                        END $$")
                }
            }
            _ => return Err("unknown Drive fixture fault".into()),
        };
        c.batch_execute(&sql).await?;
        Ok::<_, BoxError>(())
    }
    .await;
    if let Err(e) = result {
        c.batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await?;
        return Err(e);
    }
    let dsn = if dsn.starts_with("postgres://") || dsn.starts_with("postgresql://") {
        format!(
            "{dsn}{}options=-csearch_path%3D{schema}%2Cpublic",
            if dsn.contains('?') { "&" } else { "?" }
        )
    } else {
        format!("{dsn} options='-csearch_path={schema},public'")
    };
    Ok((schema, dsn))
}
#[tokio::test]
async fn branch_commit_before() -> Result<(), BoxError> {
    run("create_branch", "commit_before").await
}
#[tokio::test]
async fn branch_commit_after() -> Result<(), BoxError> {
    run("create_branch", "commit_after").await
}
