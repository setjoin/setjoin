//! Personal spaces, shared membership, node transactions and object storage at the gateway.
use crate::drive_checks::{clock, notices, patch, push, rows, Window};
use crate::drive_effects::{id, new_id, one, same_rows, utc, Effects};
use setjoin_conformance::check;
#[path = "common/drive_core_checks.rs"]
mod expect;
use crate::commit_wire;
use crate::common;
use crate::drive_s3 as storage_wire;
use common::BoxError;
use futures_util::FutureExt;
use http_body_util::BodyExt;
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
#[tokio::test]
async fn list_spaces_success() -> Result<(), BoxError> {
    run("list_spaces", "success").await
}

#[tokio::test]
async fn create_space_success() -> Result<(), BoxError> {
    run("create_space", "success").await
}

#[tokio::test]
async fn patch_space_success() -> Result<(), BoxError> {
    run("patch_space", "success").await
}

#[tokio::test]
async fn list_members_success() -> Result<(), BoxError> {
    run("list_members", "success").await
}

#[tokio::test]
async fn grant_member_success() -> Result<(), BoxError> {
    run("grant_member", "success").await
}

#[tokio::test]
async fn revoke_member_success() -> Result<(), BoxError> {
    run("revoke_member", "success").await
}

#[tokio::test]
async fn grant_member_foreign() -> Result<(), BoxError> {
    run("grant_member", "foreign").await
}

#[tokio::test]
async fn tree_success() -> Result<(), BoxError> {
    run("tree", "success").await
}

#[tokio::test]
async fn nodes_meta_success() -> Result<(), BoxError> {
    run("nodes_meta", "success").await
}

#[tokio::test]
async fn changes_success() -> Result<(), BoxError> {
    run("changes", "success").await
}

#[tokio::test]
async fn access_invalidations_success() -> Result<(), BoxError> {
    run("access_invalidations", "success").await
}

#[tokio::test]
async fn visibility_snapshot_success() -> Result<(), BoxError> {
    run("visibility_snapshot", "success").await
}

#[tokio::test]
async fn create_node_success() -> Result<(), BoxError> {
    run("create_node", "success").await
}

#[tokio::test]
async fn patch_node_success() -> Result<(), BoxError> {
    run("patch_node", "success").await
}

#[tokio::test]
async fn trash_node_success() -> Result<(), BoxError> {
    run("trash_node", "success").await
}

#[tokio::test]
async fn restore_node_success() -> Result<(), BoxError> {
    run("restore_node", "success").await
}

#[tokio::test]
async fn destroy_node_success() -> Result<(), BoxError> {
    run("destroy_node", "success").await
}

#[tokio::test]
async fn head_chunk_success() -> Result<(), BoxError> {
    run("head_chunk", "success").await
}

#[tokio::test]
async fn put_chunk_success() -> Result<(), BoxError> {
    run("put_chunk", "success").await
}

#[tokio::test]
async fn preview_success() -> Result<(), BoxError> {
    run("preview", "success").await
}

#[tokio::test]
async fn list_spaces_success_state_v2() -> Result<(), BoxError> {
    run("list_spaces", "success-state-v2").await
}

#[tokio::test]
async fn list_spaces_foreign_state_v2() -> Result<(), BoxError> {
    run("list_spaces", "foreign-state-v2").await
}

#[tokio::test]
async fn list_spaces_invalid_state_v2() -> Result<(), BoxError> {
    run("list_spaces", "invalid-state-v2").await
}

#[tokio::test]
async fn create_space_success_state_v2() -> Result<(), BoxError> {
    run("create_space", "success-state-v2").await
}

#[tokio::test]
async fn create_space_foreign_state_v2() -> Result<(), BoxError> {
    run("create_space", "foreign-state-v2").await
}

#[tokio::test]
async fn create_space_invalid_state_v2() -> Result<(), BoxError> {
    run("create_space", "invalid-state-v2").await
}

#[tokio::test]
async fn patch_space_success_state_v2() -> Result<(), BoxError> {
    run("patch_space", "success-state-v2").await
}

#[tokio::test]
async fn patch_space_foreign_state_v2() -> Result<(), BoxError> {
    run("patch_space", "foreign-state-v2").await
}

#[tokio::test]
async fn patch_space_invalid_state_v2() -> Result<(), BoxError> {
    run("patch_space", "invalid-state-v2").await
}

#[tokio::test]
async fn list_members_success_state_v2() -> Result<(), BoxError> {
    run("list_members", "success-state-v2").await
}

#[tokio::test]
async fn list_members_foreign_state_v2() -> Result<(), BoxError> {
    run("list_members", "foreign-state-v2").await
}

#[tokio::test]
async fn list_members_invalid_state_v2() -> Result<(), BoxError> {
    run("list_members", "invalid-state-v2").await
}

#[tokio::test]
async fn grant_member_success_state_v2() -> Result<(), BoxError> {
    run("grant_member", "success-state-v2").await
}

#[tokio::test]
async fn grant_member_foreign_state_v2() -> Result<(), BoxError> {
    run("grant_member", "foreign-state-v2").await
}

#[tokio::test]
async fn grant_member_invalid_state_v2() -> Result<(), BoxError> {
    run("grant_member", "invalid-state-v2").await
}

#[tokio::test]
async fn revoke_member_success_state_v2() -> Result<(), BoxError> {
    run("revoke_member", "success-state-v2").await
}

#[tokio::test]
async fn revoke_member_foreign_state_v2() -> Result<(), BoxError> {
    run("revoke_member", "foreign-state-v2").await
}

#[tokio::test]
async fn revoke_member_outsider_state_v2() -> Result<(), BoxError> {
    run("revoke_member", "outsider-state-v2").await
}

#[tokio::test]
async fn revoke_member_invalid_state_v2() -> Result<(), BoxError> {
    run("revoke_member", "invalid-state-v2").await
}

#[tokio::test]
async fn tree_success_state_v2() -> Result<(), BoxError> {
    run("tree", "success-state-v2").await
}

#[tokio::test]
async fn tree_foreign_state_v2() -> Result<(), BoxError> {
    run("tree", "foreign-state-v2").await
}

#[tokio::test]
async fn tree_invalid_state_v2() -> Result<(), BoxError> {
    run("tree", "invalid-state-v2").await
}

#[tokio::test]
async fn nodes_meta_success_state_v2() -> Result<(), BoxError> {
    run("nodes_meta", "success-state-v2").await
}

#[tokio::test]
async fn nodes_meta_foreign_state_v2() -> Result<(), BoxError> {
    run("nodes_meta", "foreign-state-v2").await
}

#[tokio::test]
async fn nodes_meta_invalid_state_v2() -> Result<(), BoxError> {
    run("nodes_meta", "invalid-state-v2").await
}

#[tokio::test]
async fn changes_success_state_v2() -> Result<(), BoxError> {
    run("changes", "success-state-v2").await
}

#[tokio::test]
async fn changes_foreign_state_v2() -> Result<(), BoxError> {
    run("changes", "foreign-state-v2").await
}

#[tokio::test]
async fn changes_invalid_state_v2() -> Result<(), BoxError> {
    run("changes", "invalid-state-v2").await
}

#[tokio::test]
async fn access_invalidations_success_state_v2() -> Result<(), BoxError> {
    run("access_invalidations", "success-state-v2").await
}

#[tokio::test]
async fn access_invalidations_foreign_state_v2() -> Result<(), BoxError> {
    run("access_invalidations", "foreign-state-v2").await
}

#[tokio::test]
async fn access_invalidations_invalid_state_v2() -> Result<(), BoxError> {
    run("access_invalidations", "invalid-state-v2").await
}

#[tokio::test]
async fn visibility_snapshot_success_state_v2() -> Result<(), BoxError> {
    run("visibility_snapshot", "success-state-v2").await
}

#[tokio::test]
async fn visibility_snapshot_foreign_state_v2() -> Result<(), BoxError> {
    run("visibility_snapshot", "foreign-state-v2").await
}

#[tokio::test]
async fn visibility_snapshot_invalid_state_v2() -> Result<(), BoxError> {
    run("visibility_snapshot", "invalid-state-v2").await
}

#[tokio::test]
async fn create_node_success_state_v2() -> Result<(), BoxError> {
    run("create_node", "success-state-v2").await
}

#[tokio::test]
async fn create_node_foreign_state_v2() -> Result<(), BoxError> {
    run("create_node", "foreign-state-v2").await
}

#[tokio::test]
async fn create_node_invalid_state_v2() -> Result<(), BoxError> {
    run("create_node", "invalid-state-v2").await
}

#[tokio::test]
async fn patch_node_success_state_v2() -> Result<(), BoxError> {
    run("patch_node", "success-state-v2").await
}

#[tokio::test]
async fn patch_node_foreign_state_v2() -> Result<(), BoxError> {
    run("patch_node", "foreign-state-v2").await
}

#[tokio::test]
async fn patch_node_invalid_state_v2() -> Result<(), BoxError> {
    run("patch_node", "invalid-state-v2").await
}

#[tokio::test]
async fn trash_node_success_state_v2() -> Result<(), BoxError> {
    run("trash_node", "success-state-v2").await
}

#[tokio::test]
async fn trash_node_foreign_state_v2() -> Result<(), BoxError> {
    run("trash_node", "foreign-state-v2").await
}

#[tokio::test]
async fn trash_node_invalid_state_v2() -> Result<(), BoxError> {
    run("trash_node", "invalid-state-v2").await
}

#[tokio::test]
async fn restore_node_success_state_v2() -> Result<(), BoxError> {
    run("restore_node", "success-state-v2").await
}

#[tokio::test]
async fn restore_node_foreign_state_v2() -> Result<(), BoxError> {
    run("restore_node", "foreign-state-v2").await
}

#[tokio::test]
async fn restore_node_invalid_state_v2() -> Result<(), BoxError> {
    run("restore_node", "invalid-state-v2").await
}

#[tokio::test]
async fn destroy_node_success_state_v2() -> Result<(), BoxError> {
    run("destroy_node", "success-state-v2").await
}

#[tokio::test]
async fn destroy_node_foreign_state_v2() -> Result<(), BoxError> {
    run("destroy_node", "foreign-state-v2").await
}

#[tokio::test]
async fn destroy_node_invalid_state_v2() -> Result<(), BoxError> {
    run("destroy_node", "invalid-state-v2").await
}

#[tokio::test]
async fn head_chunk_success_state_v2() -> Result<(), BoxError> {
    run("head_chunk", "success-state-v2").await
}

#[tokio::test]
async fn head_chunk_foreign_state_v2() -> Result<(), BoxError> {
    run("head_chunk", "foreign-state-v2").await
}

#[tokio::test]
async fn head_chunk_invalid_state_v2() -> Result<(), BoxError> {
    run("head_chunk", "invalid-state-v2").await
}

#[tokio::test]
async fn put_chunk_success_state_v2() -> Result<(), BoxError> {
    run("put_chunk", "success-state-v2").await
}

#[tokio::test]
async fn put_chunk_foreign_state_v2() -> Result<(), BoxError> {
    run("put_chunk", "foreign-state-v2").await
}

#[tokio::test]
async fn put_chunk_invalid_state_v2() -> Result<(), BoxError> {
    run("put_chunk", "invalid-state-v2").await
}

#[tokio::test]
async fn preview_success_state_v2() -> Result<(), BoxError> {
    run("preview", "success-state-v2").await
}

#[tokio::test]
async fn preview_foreign_state_v2() -> Result<(), BoxError> {
    run("preview", "foreign-state-v2").await
}

#[tokio::test]
async fn preview_invalid_state_v2() -> Result<(), BoxError> {
    run("preview", "invalid-state-v2").await
}

#[tokio::test]
async fn patch_space_policy_state() -> Result<(), BoxError> {
    run("patch_space", "policy-state").await
}

#[tokio::test]
async fn patch_space_quota_state() -> Result<(), BoxError> {
    run("patch_space", "quota-state").await
}

#[tokio::test]
async fn grant_member_folder_state() -> Result<(), BoxError> {
    run("grant_member", "folder-state").await
}

#[tokio::test]
async fn list_spaces_admin_denied_state() -> Result<(), BoxError> {
    run("list_spaces", "admin-denied-state").await
}

#[tokio::test]
async fn preview_pending_state() -> Result<(), BoxError> {
    run("preview", "pending-state").await
}

#[tokio::test]
async fn list_spaces_admin_state() -> Result<(), BoxError> {
    run("list_spaces", "admin-state").await
}

#[tokio::test]
async fn preview_audited_state() -> Result<(), BoxError> {
    run("preview", "audited-state").await
}

#[tokio::test]
async fn revoke_member_folder_state() -> Result<(), BoxError> {
    run("revoke_member", "folder-state").await
}

#[tokio::test]
async fn preview_range_state() -> Result<(), BoxError> {
    run("preview", "range-state").await
}

#[tokio::test]
async fn put_chunk_oversize_state() -> Result<(), BoxError> {
    run("put_chunk", "oversize-state").await
}

#[tokio::test]
async fn list_spaces_repeat_state() -> Result<(), BoxError> {
    run("list_spaces", "repeat-state").await
}

#[tokio::test]
async fn create_space_repeat_state() -> Result<(), BoxError> {
    run("create_space", "repeat-state").await
}

#[tokio::test]
async fn patch_space_repeat_state() -> Result<(), BoxError> {
    run("patch_space", "repeat-state").await
}

#[tokio::test]
async fn grant_member_repeat_state() -> Result<(), BoxError> {
    run("grant_member", "repeat-state").await
}

#[tokio::test]
async fn revoke_member_repeat_state() -> Result<(), BoxError> {
    run("revoke_member", "repeat-state").await
}

#[tokio::test]
async fn create_node_repeat_state() -> Result<(), BoxError> {
    run("create_node", "repeat-state").await
}

#[tokio::test]
async fn patch_node_repeat_state() -> Result<(), BoxError> {
    run("patch_node", "repeat-state").await
}

#[tokio::test]
async fn trash_node_repeat_state() -> Result<(), BoxError> {
    run("trash_node", "repeat-state").await
}

#[tokio::test]
async fn restore_node_repeat_state() -> Result<(), BoxError> {
    run("restore_node", "repeat-state").await
}

#[tokio::test]
async fn destroy_node_repeat_state() -> Result<(), BoxError> {
    run("destroy_node", "repeat-state").await
}

#[tokio::test]
async fn put_chunk_repeat_state() -> Result<(), BoxError> {
    run("put_chunk", "repeat-state").await
}

#[tokio::test]
async fn preview_repeat_state() -> Result<(), BoxError> {
    run("preview", "repeat-state").await
}

#[tokio::test]
async fn patch_node_encoded_id_state() -> Result<(), BoxError> {
    run("patch_node", "encoded-id-state").await
}

#[tokio::test]
async fn nodes_meta_too_many_state() -> Result<(), BoxError> {
    run("nodes_meta", "too-many-state").await
}

#[tokio::test]
async fn list_spaces_commit_before_state() -> Result<(), BoxError> {
    run("list_spaces", "commit-before-state").await
}

#[tokio::test]
async fn list_spaces_commit_after_state() -> Result<(), BoxError> {
    run("list_spaces", "commit-after-state").await
}

#[tokio::test]
async fn create_space_overflow_state() -> Result<(), BoxError> {
    run("create_space", "overflow-state").await
}

#[tokio::test]
async fn create_node_json_trailer_state() -> Result<(), BoxError> {
    run("create_node", "json-trailer-state").await
}

#[tokio::test]
async fn create_node_json_oversize_state() -> Result<(), BoxError> {
    run("create_node", "json-oversize-state").await
}

#[tokio::test]
async fn create_node_locale_state() -> Result<(), BoxError> {
    run("create_node", "locale-state").await
}

#[tokio::test]
async fn grant_member_folder_invalid_state() -> Result<(), BoxError> {
    run("grant_member", "folder-invalid-state").await
}

#[tokio::test]
async fn access_invalidations_bad_cursor_state() -> Result<(), BoxError> {
    run("access_invalidations", "bad-cursor-state").await
}

#[tokio::test]
async fn visibility_snapshot_stale_epoch_state() -> Result<(), BoxError> {
    run("visibility_snapshot", "stale-epoch-state").await
}

#[tokio::test]
async fn preview_bad_range_state() -> Result<(), BoxError> {
    run("preview", "bad-range-state").await
}

#[tokio::test]
async fn put_chunk_mismatch_state() -> Result<(), BoxError> {
    run("put_chunk", "mismatch-state").await
}

#[tokio::test]
async fn put_chunk_empty_state() -> Result<(), BoxError> {
    run("put_chunk", "empty-state").await
}

#[tokio::test]
async fn patch_space_bad_id_state() -> Result<(), BoxError> {
    run("patch_space", "bad-id-state").await
}

#[tokio::test]
async fn grant_member_bad_id_state() -> Result<(), BoxError> {
    run("grant_member", "bad-id-state").await
}

#[tokio::test]
async fn revoke_member_bad_id_state() -> Result<(), BoxError> {
    run("revoke_member", "bad-id-state").await
}

#[tokio::test]
async fn tree_bad_id_state() -> Result<(), BoxError> {
    run("tree", "bad-id-state").await
}

#[tokio::test]
async fn changes_missing_space_state() -> Result<(), BoxError> {
    run("changes", "missing-space-state").await
}

#[tokio::test]
async fn access_invalidations_missing_space_state() -> Result<(), BoxError> {
    run("access_invalidations", "missing-space-state").await
}

#[tokio::test]
async fn visibility_snapshot_missing_space_state() -> Result<(), BoxError> {
    run("visibility_snapshot", "missing-space-state").await
}

#[tokio::test]
async fn head_chunk_missing_space_state() -> Result<(), BoxError> {
    run("head_chunk", "missing-space-state").await
}

#[tokio::test]
async fn put_chunk_missing_space_state() -> Result<(), BoxError> {
    run("put_chunk", "missing-space-state").await
}

#[tokio::test]
async fn head_chunk_bad_binding_state() -> Result<(), BoxError> {
    run("head_chunk", "bad-binding-state").await
}

#[tokio::test]
async fn put_chunk_bad_binding_state() -> Result<(), BoxError> {
    run("put_chunk", "bad-binding-state").await
}

#[tokio::test]
async fn visibility_snapshot_bad_after_state() -> Result<(), BoxError> {
    run("visibility_snapshot", "bad-after-state").await
}

#[tokio::test]
async fn visibility_snapshot_bad_max_state() -> Result<(), BoxError> {
    run("visibility_snapshot", "bad-max-state").await
}

#[tokio::test]
async fn patch_node_bad_name_state() -> Result<(), BoxError> {
    run("patch_node", "bad-name-state").await
}

#[tokio::test]
async fn patch_node_bad_parent_state() -> Result<(), BoxError> {
    run("patch_node", "bad-parent-state").await
}

#[tokio::test]
async fn patch_space_bad_retention_state() -> Result<(), BoxError> {
    run("patch_space", "bad-retention-state").await
}

#[tokio::test]
async fn patch_space_bad_worm_state() -> Result<(), BoxError> {
    run("patch_space", "bad-worm-state").await
}

#[tokio::test]
async fn patch_space_bad_vault_state() -> Result<(), BoxError> {
    run("patch_space", "bad-vault-state").await
}

#[tokio::test]
async fn patch_space_bad_classification_state() -> Result<(), BoxError> {
    run("patch_space", "bad-classification-state").await
}

#[tokio::test]
async fn patch_space_empty_patch_state() -> Result<(), BoxError> {
    run("patch_space", "empty-patch-state").await
}

#[tokio::test]
async fn create_node_rate_state() -> Result<(), BoxError> {
    run("create_node", "rate-state").await
}

#[tokio::test]
async fn patch_node_rate_state() -> Result<(), BoxError> {
    run("patch_node", "rate-state").await
}

#[tokio::test]
async fn restore_node_rate_state() -> Result<(), BoxError> {
    run("restore_node", "rate-state").await
}

#[tokio::test]
async fn changes_resync_state() -> Result<(), BoxError> {
    run("changes", "resync-state").await
}

#[tokio::test]
async fn nodes_meta_query_failure_state() -> Result<(), BoxError> {
    run("nodes_meta", "query-failure-state").await
}

#[tokio::test]
async fn list_spaces_query_failure_state() -> Result<(), BoxError> {
    run("list_spaces", "query-failure-state").await
}

#[tokio::test]
async fn tree_query_failure_state() -> Result<(), BoxError> {
    run("tree", "query-failure-state").await
}

#[tokio::test]
async fn put_chunk_storage_init_denied_state() -> Result<(), BoxError> {
    run("put_chunk", "storage-init-denied-state").await
}

#[tokio::test]
async fn put_chunk_storage_copy_denied_state() -> Result<(), BoxError> {
    run("put_chunk", "storage-copy-denied-state").await
}

#[tokio::test]
async fn preview_audit_failure_state() -> Result<(), BoxError> {
    run("preview", "audit-failure-state").await
}

#[tokio::test]
async fn list_members_query_failure_state() -> Result<(), BoxError> {
    run("list_members", "query-failure-state").await
}

#[tokio::test]
async fn head_chunk_query_failure_state() -> Result<(), BoxError> {
    run("head_chunk", "query-failure-state").await
}

#[tokio::test]
async fn patch_space_quota_admin_state() -> Result<(), BoxError> {
    run("patch_space", "quota-admin-state").await
}

#[tokio::test]
async fn patch_space_bad_quota_state() -> Result<(), BoxError> {
    run("patch_space", "bad-quota-state").await
}

#[tokio::test]
async fn patch_node_move_failure_state() -> Result<(), BoxError> {
    run("patch_node", "negative-parent-state").await
}

#[tokio::test]
async fn patch_node_missing_parent_rolls_back_rename() -> Result<(), BoxError> {
    run("patch_node", "move-failure-state").await
}

#[tokio::test]
async fn put_chunk_bound_state() -> Result<(), BoxError> {
    run("put_chunk", "bound-state").await
}

// The mounted PUT must copy and register in the scope selected after the tree wait.
#[tokio::test]
async fn put_chunk_bound_rechecks_scope_after_tree_wait() -> Result<(), BoxError> {
    run("put_chunk", "bound-upgrade-state").await
}

#[tokio::test]
async fn head_chunk_bound_state() -> Result<(), BoxError> {
    run("head_chunk", "bound-state").await
}

#[tokio::test]
async fn list_spaces_worker_query_failure_state() -> Result<(), BoxError> {
    run("list_spaces", "worker-query-failure-state").await
}

#[tokio::test]
async fn list_spaces_worker_row_failure_state() -> Result<(), BoxError> {
    run("list_spaces", "worker-row-failure-state").await
}

#[tokio::test]
async fn list_spaces_permission_failure_state() -> Result<(), BoxError> {
    run("list_spaces", "permission-failure-state").await
}

#[tokio::test]
async fn list_spaces_worm_failure_state() -> Result<(), BoxError> {
    run("list_spaces", "worm-failure-state").await
}

#[tokio::test]
async fn list_spaces_worm_failure_cannot_hide_governed_counts() -> Result<(), BoxError> {
    run("list_spaces", "worm-gxp-failure-state").await
}

#[tokio::test]
async fn preview_query_failure_state() -> Result<(), BoxError> {
    run("preview", "query-failure-state").await
}

#[tokio::test]
async fn preview_unconfigured_store_returns_unavailable_without_audit() -> Result<(), BoxError> {
    run("preview", "missing-store-state").await
}

#[tokio::test]
async fn put_chunk_register_failure_state() -> Result<(), BoxError> {
    run("put_chunk", "register-failure-state").await
}

#[tokio::test]
async fn preview_request_failure_state() -> Result<(), BoxError> {
    run("preview", "request-failure-state").await
}

#[tokio::test]
async fn patch_node_empty_patch_state() -> Result<(), BoxError> {
    run("patch_node", "empty-patch-state").await
}

#[tokio::test]
async fn revoke_member_folder_invalid_state() -> Result<(), BoxError> {
    run("revoke_member", "folder-invalid-state").await
}

#[tokio::test]
async fn nodes_meta_deleted_node_state() -> Result<(), BoxError> {
    run("nodes_meta", "deleted-node-state").await
}

#[tokio::test]
async fn tree_file_lock_state() -> Result<(), BoxError> {
    run("tree", "file-lock-state").await
}

#[tokio::test]
async fn preview_revoked_audit_state() -> Result<(), BoxError> {
    run("preview", "revoked-audit-state").await
}

#[tokio::test]
async fn patch_node_utf8_id_state() -> Result<(), BoxError> {
    run("patch_node", "utf8-id-state").await
}

#[tokio::test]
async fn create_space_uses_current_account() -> Result<(), BoxError> {
    run("create_space", "second-account").await
}
#[tokio::test]
async fn delegated_folder_grant() -> Result<(), BoxError> {
    run("grant_member", "delegated-folder").await
}
#[tokio::test]
async fn delegated_folder_revoke() -> Result<(), BoxError> {
    run("revoke_member", "delegated-folder").await
}

async fn reclassify_during_upload(
    db: &Db,
    observer: &tokio_postgres::Client,
    fixture: &expect::Core<'_>,
    io: &std::sync::Mutex<Vec<Value>>,
    request: impl std::future::Future<Output = Response<hyper::body::Incoming>>,
) -> Result<Response<hyper::body::Incoming>, BoxError> {
    let mut editor = db.connect().await?;
    let tx = editor.transaction().await?;
    let pid: i32 = tx
        .query_one(
            "SELECT drive_tree_lock(id), pg_backend_pid() FROM drive_spaces
             WHERE id=$1 AND owner_user_id=$2 AND classification='regular' AND acl_mode='acl'",
            &[&fixture.space, &fixture.owner],
        )
        .await?
        .try_get(1)?;
    // The editor holds just this space's tree key. Observe a blocked request
    // on that same key before changing the classification in the holder.
    let blocked = async {
        loop {
            let waiter = observer
                .query_opt(
                    "SELECT w.pid FROM pg_catalog.pg_locks h
                     JOIN pg_catalog.pg_locks w USING (locktype,database,classid,objid,objsubid)
                     JOIN pg_catalog.pg_stat_activity a ON a.pid=w.pid
                     WHERE h.pid=$1 AND h.locktype='advisory' AND h.granted AND NOT w.granted
                       AND a.datname=current_database() AND a.usename='setjoin_app'
                       AND h.pid=ANY(pg_catalog.pg_blocking_pids(w.pid))",
                    &[&pid],
                )
                .await?;
            if waiter.is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        {
            let calls = io.lock().map_err(|_| "storage observation failed")?;
            let [start, part, finish] = calls.as_slice() else {
                return Err("expected completed staging only while the tree is locked".into());
            };
            if start["method"] != "POST"
                || start["query"] != "uploads"
                || part["method"] != "PUT"
                || part["query"] != "partNumber=1&uploadId=drive2-upload"
                || part["key"] != start["key"]
                || part["body"]["sha256"] != chunk_sha()
                || part["body"]["length"] != CHUNK.len()
                || part["copy_source"] != ""
                || finish["method"] != "POST"
                || finish["key"] != start["key"]
                || finish["query"] != "uploadId=drive2-upload"
            {
                return Err("unexpected staging sequence while the tree is locked".into());
            }
        }
        Ok::<_, BoxError>(())
    };
    tokio::pin!(request);
    let proof = tokio::select! {
        biased;
        early = &mut request => {
            tx.rollback().await?;
            return Err(format!("upload returned {} before the tree wait", early.status()).into());
        }
        result = tokio::time::timeout(std::time::Duration::from_secs(10), blocked) => {
            result.unwrap_or_else(|_| Err("upload never waited for the tree lock".into()))
        }
    };
    let change = async {
        proof?;
        tx.query_one(
            "SELECT drive_space_set_classification($1,$2,'secure')",
            &[&fixture.owner, &fixture.space],
        )
        .await?;
        Ok::<_, BoxError>(())
    }
    .await;
    let released = match change {
        Ok(()) => tx.commit().await.map_err(BoxError::from),
        Err(error) => tx.rollback().await.map_err(BoxError::from).and(Err(error)),
    };
    // Drain the request after releasing the lock even if the check failed.
    let response = request.await;
    released?;
    Ok(response)
}

fn check_upgraded_upload(
    fixture: &expect::Core<'_>,
    before: &Value,
    after: &Value,
    calls: &[Value],
) -> Result<(), BoxError> {
    let [start, _, _, copy, delete] = calls else {
        return Err("expected one stage, one promotion and one cleanup".into());
    };
    let stage = start["key"].as_str().ok_or("missing upload stage")?;
    assert!(stage.starts_with("/mailblobs/tmp/upload/"));
    let scope = format!("s{}", fixture.space);
    let sha = chunk_sha();
    let key = format!("drive/{scope}/{sha}");
    assert_eq!(copy["method"], "PUT");
    assert_eq!(copy["query"], "");
    assert_eq!(copy["copy_source"], stage.trim_start_matches('/'));
    assert_eq!(copy["key"], format!("/mailblobs/{key}"));
    assert_eq!(delete["method"], "DELETE");
    assert_eq!(delete["key"], stage);
    assert_eq!(delete["query"], "");

    // The concurrent classifier has its own audit and change effects.
    let space = one(after, "spaces", |r| r["id"] == fixture.space)?;
    assert_eq!(space["classification"], "secure");
    let generation = one(before, "generations", |r| r["space_id"] == fixture.space)?;
    // Match across scopes so a second, global claim or binding also fails.
    let uploaded = |r: &Value| r["user_id"] == fixture.owner && r["sha256"] == sha;
    let claim = one(after, "claims", uploaded)?;
    let binding = one(after, "authorizations", uploaded)?;
    let chunk = one(after, "chunks", |_| true)?;
    for row in [claim, binding, chunk] {
        assert_eq!(row["scope_key"], scope);
        assert_eq!(row["sha256"], sha);
    }
    assert_eq!(binding["space_id"], fixture.space);
    assert_eq!(binding["target_node_id"], fixture.node);
    assert_eq!(binding["acl_epoch"], generation["epoch"]);
    assert_eq!(chunk["storage_ref"], key);
    assert_eq!(chunk["size_bytes"], CHUNK.len());
    Ok(())
}

async fn run(route: &str, case: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let case = case.trim_end_matches("-state-v2");
    let db = Db::for_case("drive2").ok_or("Drive requires a disposable database")?;
    let mut c = db.connect().await?;
    let a = fixture::account(&c, "drive2-owner").await?;
    let b = fixture::account(&c, "drive2-foreign").await?;
    let outsider = if route == "revoke_member" && case == "outsider" {
        Some(fixture::account(&c, "drive2-outsider").await?)
    } else {
        None
    };
    let mut cut_task = None;
    let mut fixture_role = None;
    let toggle: bool = c
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key='feature.drive'",
            &[],
        )
        .await?
        .get(0);
    let mut server = None;
    let exercise = async {
        c.execute(
            "UPDATE feature_toggles SET enabled=true WHERE key='feature.drive'",
            &[],
        )
        .await?;
        let space: i64 = c
            .query_one(
                "SELECT drive_space_create($1,'Project','regular')",
                &[&a.user],
            )
            .await?
            .get(0);
        let node: i64 = c
            .query_one(
                "SELECT drive_node_create($1,$2,NULL,'folder','Documents')",
                &[&a.user, &space],
            )
            .await?
            .get(0);
        if matches!(route, "restore_node" | "destroy_node") || case == "deleted-node-state" {
            c.query_one("SELECT drive_node_trash($1,$2)", &[&a.user, &node])
                .await?;
        }
        // Regular spaces deduplicate globally. A seeded chunk would retain its original
        // created_at when PUT creates a new claim, even for a different user.
        let chunk_sha = if route == "put_chunk" {
            chunk_sha()
        } else {
            use sha2::{Digest, Sha256};
            let mut seed = [0; CHUNK.len()];
            seed[..8].copy_from_slice(&space.to_be_bytes());
            format!("{:x}", Sha256::digest(seed))
        };
        if route == "head_chunk" {
            c.query_one(
                "SELECT drive_chunk_register($1,$2,$3,$4)",
                &[&a.user, &space, &chunk_sha, &(CHUNK.len() as i32)],
            )
            .await?;
        }
        let version: i64 = if route == "preview" || case == "file-lock-state" {
            let file: i64 = c
                .query_one(
                    "SELECT drive_node_create($1,$2,NULL,'file','preview.docx')",
                    &[&a.user, &space],
                )
                .await?
                .get(0);
            c.query_one(
                "SELECT drive_chunk_register($1,$2,$3,$4)",
                &[&a.user, &space, &chunk_sha, &(CHUNK.len() as i32)],
            )
            .await?;
            let manifest = json!([{"sha256":chunk_sha,"size":CHUNK.len()}]).to_string();
            let raw: String = c
                .query_one(
                    "SELECT drive_file_put_version($1,$2,$3,$4,'application/vnd.openxmlformats-officedocument.wordprocessingml.document',NULL,$5::text::jsonb,'drive2','preview')::text",
                    &[&a.user, &file, &chunk_sha, &(CHUNK.len() as i64), &manifest],
                )
                .await?
                .get(0);
            let v: Value = serde_json::from_str(&raw)?;
            let version = v["versionId"].as_i64().ok_or("fixture version")?;
            use sha2::{Digest, Sha256};
            let hash = format!("{:x}", Sha256::digest(PREVIEW));
            let manifest = json!([{"sha256":hash,"size":PREVIEW.len()}]).to_string();
            if !matches!(case, "pending-state" | "request-failure-state") {
                c.query_one(
                    "SELECT drive_preview_attach($1,$2,$3::text::jsonb,'ready')",
                    &[&version, &hash, &manifest],
                )
                .await?;
            }
            if matches!(
                case,
                "audited-state"
                    | "repeat-state"
                    | "audit-failure-state"
                    | "missing-store-state"
                    | "revoked-audit-state"
            ) {
                c.query_one(
                    "SELECT drive_space_set_policy($1,$2,'{\"audit_reads\":true}'::jsonb,NULL,NULL,NULL)",
                    &[&a.user, &space],
                )
                .await?;
            }
            if case == "file-lock-state" {
                c.query_one(
                    "SELECT drive_file_lock($1,$2,'soft',NULL,$3,'drive2',480)",
                    &[&a.user, &file, &version],
                )
                .await?;
            }
            version
        } else {
            0
        };
        let destination: i64 = if route == "patch_node" {
            c.query_one(
                "SELECT drive_node_create($1,$2,NULL,'folder','Destination')",
                &[&a.user, &space],
            )
            .await?
            .get(0)
        } else {
            0
        };
        if case == "delegated-folder" {
            c.query_one(
                "SELECT drive_folder_admin_grant($1,$2,$1)",
                &[&a.user, &node],
            )
            .await?;
        }
        let foreign_space: i64 = c
            .query_one(
                "SELECT drive_space_create($1,'Foreign project','regular')",
                &[&b.user],
            )
            .await?
            .get(0);
        if route == "revoke_member" || case == "revoked-audit-state" {
            c.query_one(
                "SELECT drive_member_grant($1,$2,$3,'viewer')",
                &[&a.user, &space, &b.user],
            )
            .await?;
        }
        let io = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
        let endpoint = s3_peer(io.clone(), case).await;
        let mut worker_dsn = db.worker_dsn().to_owned();
        let mut command_dsn = db.app_dsn().to_owned();
        if case == "revoked-audit-state" {
            let schema = format!("drive2_admission_{}", a.user);
            c.batch_execute(&format!(
                "CREATE SCHEMA {schema}; GRANT USAGE ON SCHEMA {schema} TO setjoin_app; CREATE FUNCTION {schema}.drive_policy_resolve(p_space bigint) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$ DECLARE v_policy jsonb; BEGIN v_policy=public.drive_policy_resolve(p_space); IF p_space={space} AND EXISTS(SELECT 1 FROM public.drive_space_members WHERE space_id={space} AND user_id={member}) THEN PERFORM public.drive_member_revoke({owner},{space},{member}); END IF; RETURN v_policy; END; $$",
                space = space,
                member = b.user,
                owner = a.user
            ))
            .await?;
            let base = db.app_dsn();
            command_dsn = format!(
                "{}{}options=-csearch_path%3D{}%2Cpublic",
                base,
                if base.contains('?') { "&" } else { "?" },
                schema
            );
        }
        if matches!(
            case,
            "worker-query-failure-state" | "worker-row-failure-state"
        ) {
            let schema = format!("drive2_worker_{}", a.user);
            c.batch_execute(&format!(
                "CREATE SCHEMA {schema}; GRANT USAGE ON SCHEMA {schema} TO setjoin_worker"
            ))
            .await?;
            if case == "worker-query-failure-state" {
                let columns: String = c
                    .query_one(
                        "SELECT string_agg(quote_ident(attname),',' ORDER BY attnum) FROM pg_attribute WHERE attrelid='public.drive_spaces'::regclass AND attnum>0 AND NOT attisdropped AND attname<>'used_bytes'",
                        &[],
                    )
                    .await?
                    .get(0);
                c.batch_execute(&format!(
                    "CREATE VIEW {schema}.drive_spaces WITH (security_invoker=true) AS SELECT {columns} FROM public.drive_spaces"
                ))
                .await?;
            } else {
                c.batch_execute(&format!("CREATE FUNCTION {schema}.fail(p_name text) RETURNS boolean LANGUAGE plpgsql AS $$ BEGIN IF p_name='Project' THEN RAISE EXCEPTION 'drive2-row-fault'; END IF; RETURN true; END; $$; CREATE VIEW {schema}.drive_spaces WITH (security_invoker=true) AS SELECT t.* FROM public.drive_spaces t WHERE {schema}.fail(t.name)")).await?;
            }
            c.batch_execute(&format!(
                "GRANT SELECT ON {schema}.drive_spaces TO setjoin_worker"
            ))
            .await?;
            worker_dsn = format!(
                "{}{}options=-csearch_path%3D{}%2Cpublic",
                db.worker_dsn(),
                if db.worker_dsn().contains('?') {
                    "&"
                } else {
                    "?"
                },
                schema
            );
        }
        if case.starts_with("commit-") {
            let cut = if case == "commit-after-state" {
                commit_wire::CommitCut::AfterCommit
            } else {
                commit_wire::CommitCut::BeforeCommit
            };
            let (dsn, task) = commit_wire::commit_cut_proxy(&command_dsn, cut).await;
            command_dsn = dsn;
            cut_task = Some(task);
        }
        let mut adapter = {
            let __tx_app = common::patient_exec(
                &command_dsn,
                if case.starts_with("commit-") { 1 } else { 2 },
            )?;
            let __tx_worker = common::patient_worker(&worker_dsn, 2)?;
            setjoin_http_adapters::drive::core::CoreRoute {
                tx_factory: crate::common::tx_factory_with(&__tx_app, &__tx_worker),
                exec: __tx_app,
                worker: __tx_worker,
                keys: std::sync::Arc::new(common::recovery_keys()),
                issuer: "mailserver".into(),
                store: Some(std::sync::Arc::new(
                    setjoin_worker_adapters::blob_store::S3Store::new(
                        &format!("http://{endpoint}"),
                        "mailblobs",
                        "test-access",
                        "test-secret",
                    )?,
                )),
            }
        };
        let forwarded = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
        let fallback = if case == "missing-store-state" {
            adapter.store = None;
            let observed = forwarded.clone();
            Some(
                common::fake_upstream(move |mut r| {
                    let observed = observed.clone();
                    async move {
                        let method = r.method().to_string();
                        let uri = r.uri().to_string();
                        let body = r.body_mut().collect().await.unwrap().to_bytes();
                        observed
                            .lock()
                            .unwrap()
                            .push(json!({"method":method,"uri":uri,"body":String::from_utf8_lossy(&body)}));
                        Response::builder().status(502).body(common::full("{\"forwarded\":true}")).unwrap()
                    }
                })
                .await,
            )
        } else {
            None
        };
        let table = RouteTable::default().with(adapter);
        let config = Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        };
        let gateway = Gateway::new(config, table)?;
        let gateway = crate::common::with_auth_probe(gateway, fallback);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        server = Some(tokio::spawn(gateway.serve(listener)));
        let (method, mut path, mut body) = match route {
            "list_spaces" => ("GET", "/api/drive/spaces".to_owned(), String::new()),
            "create_space" => (
                "POST",
                "/api/drive/spaces".to_owned(),
                json!({"name":"Created project"}).to_string(),
            ),
            "patch_space" => (
                "PATCH",
                format!("/api/drive/spaces/{space}"),
                json!({"classification":"secure"}).to_string(),
            ),
            "list_members" => ("GET", format!("/api/drive/spaces/{space}/members"), String::new()),
            "grant_member" => (
                "POST",
                format!("/api/drive/spaces/{space}/members"),
                json!({"userId":b.user,"role":"viewer"}).to_string(),
            ),
            "revoke_member" => ("DELETE", format!("/api/drive/spaces/{space}/members/{}", b.user), String::new()),
            "tree" => ("GET", format!("/api/drive/spaces/{space}/tree"), String::new()),
            "nodes_meta" => ("GET", format!("/api/drive/nodes?ids={node}"), String::new()),
            "changes" => ("GET", format!("/api/drive/changes?space={space}&since=0"), String::new()),
            "access_invalidations" => ("GET", format!("/api/drive/access-invalidations?space={space}"), String::new()),
            "visibility_snapshot" => ("GET", format!("/api/drive/visibility-snapshot?space={space}"), String::new()),
            "create_node" => (
                "POST",
                "/api/drive/nodes".into(),
                json!({"spaceId":space,"kind":"file","name":"Created file.txt","contentType":"text/plain"}).to_string(),
            ),
            "patch_node" => (
                "PATCH",
                format!("/api/drive/nodes/{node}"),
                json!({"newName":"Renamed docs","newParentId":destination}).to_string(),
            ),
            "trash_node" => ("POST", format!("/api/drive/nodes/{node}/trash"), String::new()),
            "restore_node" => ("POST", format!("/api/drive/nodes/{node}/restore"), String::new()),
            "destroy_node" => ("DELETE", format!("/api/drive/nodes/{node}"), String::new()),
            "head_chunk" => ("HEAD", format!("/api/drive/chunks/{chunk_sha}?space={space}"), String::new()),
            "put_chunk" => (
                "PUT",
                format!("/api/drive/chunks/{chunk_sha}?space={space}"),
                String::from_utf8(CHUNK.to_vec())?,
            ),
            "preview" => ("GET", format!("/api/drive/versions/{version}/preview"), String::new()),
            _ => unreachable!(),
        };
        let canonical = if route == "preview" {
            "/drive/versions/{id}/preview"
        } else if matches!(route, "head_chunk" | "put_chunk") {
            "/drive/chunks/{sha256}"
        } else if route == "destroy_node" {
            "/drive/nodes/{id}"
        } else if route == "restore_node" {
            "/drive/nodes/{id}/restore"
        } else if route == "trash_node" {
            "/drive/nodes/{id}/trash"
        } else if route == "patch_node" {
            "/drive/nodes/{id}"
        } else if route == "create_node" {
            "/drive/nodes"
        } else if route == "visibility_snapshot" {
            "/drive/visibility-snapshot"
        } else if route == "access_invalidations" {
            "/drive/access-invalidations"
        } else if route == "changes" {
            "/drive/changes"
        } else if route == "nodes_meta" {
            "/drive/nodes"
        } else if route == "tree" {
            "/drive/spaces/{id}/tree"
        } else if route == "revoke_member" {
            "/drive/spaces/{id}/members/{userId}"
        } else if matches!(route, "list_members" | "grant_member") {
            "/drive/spaces/{id}/members"
        } else if route == "patch_space" {
            "/drive/spaces/{id}"
        } else {
            "/drive/spaces"
        };
        if case == "foreign" && route == "create_space" {
            body = json!({"name":"Created project","ownerUserId":a.user,"userId":a.user,"mailboxId":a.mailbox}).to_string();
        }
        if case == "invalid" {
            match route {
                "list_spaces" => path.push_str("?admin=invalid"),
                "create_space" | "patch_space" | "create_node" | "patch_node" | "grant_member" => {
                    body = "{".into()
                }
                "revoke_member" => path = format!("/api/drive/spaces/{space}/members/invalid"),
                "list_members" => path = "/api/drive/spaces/invalid/members".into(),
                "tree" => path = format!("/api/drive/spaces/{space}/tree?parent=invalid"),
                "nodes_meta" => path = "/api/drive/nodes?ids=invalid".into(),
                "changes" => path = format!("/api/drive/changes?space={space}&since=invalid"),
                "access_invalidations" => {
                    path = format!("/api/drive/access-invalidations?space={space}&max=0")
                }
                "visibility_snapshot" => {
                    path = format!("/api/drive/visibility-snapshot?space={space}&epoch=invalid")
                }
                "trash_node" => path = "/api/drive/nodes/invalid/trash".into(),
                "restore_node" => path = "/api/drive/nodes/invalid/restore".into(),
                "destroy_node" => path = "/api/drive/nodes/invalid".into(),
                "head_chunk" | "put_chunk" => {
                    path = format!("/api/drive/chunks/invalid?space={space}")
                }
                "preview" => path = "/api/drive/versions/invalid/preview".into(),
                _ => unreachable!(),
            }
        }
        match case {
            "bad-id-state" => {
                path = format!(
                    "/api{}",
                    canonical.replace("{id}", "invalid").replace("{userId}", &b.user.to_string())
                )
            }
            "missing-space-state" => path = path.split('?').next().unwrap().to_owned(),
            "bad-binding-state" => path.push_str("&target=1"),
            "bad-after-state" => path.push_str("&after=-1"),
            "bad-max-state" => path.push_str("&max=0"),
            "bad-name-state" => body = json!({"newName":23}).to_string(),
            "bad-parent-state" => body = json!({"newParentId":"bad"}).to_string(),
            "bad-retention-state" => body = json!({"retentionDays":"bad"}).to_string(),
            "bad-worm-state" => body = json!({"wormMode":23}).to_string(),
            "bad-vault-state" => body = json!({"vaultQuotaMb":true}).to_string(),
            "bad-classification-state" => body = json!({"classification":false}).to_string(),
            "empty-patch-state" => body = "{}".into(),
            "resync-state" => {
                c.execute("DELETE FROM drive_changes WHERE space_id=$1", &[&space]).await?;
            }
            "rate-state" => {
                c.query(
                    "SELECT rate_limit_check('drive:name-mutation:'||$1::bigint::text,120,1,5) FROM generate_series(1,121)",
                    &[&a.user],
                )
                .await?;
            }
            "bound-state" | "bound-upgrade-state" => {
                c.execute(
                    "UPDATE drive_spaces SET acl_mode='acl' WHERE id=$1 AND owner_user_id=$2",
                    &[&space, &a.user],
                )
                .await?;
                let epoch: i64 = c
                    .query_one("SELECT epoch FROM drive_acl_generations WHERE space_id=$1", &[&space])
                    .await?
                    .get(0);
                path.push_str(&format!("&target={node}&aclEpoch={epoch}"));
                if route == "head_chunk" {
                    c.query_one(
                        "SELECT drive_chunk_register_bound($1,$2,$3,$4,$5,$6)",
                        &[&a.user, &space, &node, &epoch, &chunk_sha, &(CHUNK.len() as i32)],
                    )
                    .await?;
                }
            }
            "quota-admin-state" => body = json!({"quotaBytes":1000000}).to_string(),
            "bad-quota-state" => body = json!({"quotaBytes":"bad"}).to_string(),
            "negative-parent-state" => {
                body = json!({"newName":"Invalid parent","newParentId":-1}).to_string()
            }
            "move-failure-state" => {
                // A positive, trashed parent reaches the move reducer after the rename.
                c.query_one("SELECT drive_node_trash($1,$2)", &[&a.user, &destination])
                    .await?;
                body = json!({"newName":"Must roll back","newParentId":destination}).to_string()
            }
            "utf8-id-state" => path = "/api/drive/nodes/%F0%90%80".into(),
            "policy-state" => {
                body =
                    json!({"exportPolicy":{"audit_reads":true},"retentionDays":30,"wormMode":"governance","vaultQuotaMb":100}).to_string()
            }
            "quota-state" => body = json!({"quotaBytes":1000000}).to_string(),
            "folder-state" | "delegated-folder" => path.push_str(&format!("?folder={node}")),
            "admin-denied-state"
            | "admin-state"
            | "worker-query-failure-state"
            | "worker-row-failure-state"
            | "permission-failure-state"
            | "worm-failure-state" | "worm-gxp-failure-state" => path.push_str("?admin=1"),
            "range-state" | "bad-range-state" => {}
            "encoded-id-state" => path = path.replace(&node.to_string(), &format!("{node}%2Fignored")),
            "too-many-state" => path = format!("/api/drive/nodes?ids={}", vec![node.to_string(); 501].join(",")),
            "overflow-state" => {
                let days = i64::from(i32::MAX) + 1;
                body = json!({"name":"Overflow","retentionDays":days}).to_string()
            }
            "json-trailer-state" => body.push_str(&" ".repeat(20000)),
            "json-oversize-state" => body = json!({"spaceId":space,"kind":"file","name":"x".repeat(20000)}).to_string(),
            "locale-state" => body = "{".into(),
            "folder-invalid-state" => path.push_str("?folder=invalid"),
            "bad-cursor-state" => path.push_str("&cursor=invalid"),
            "stale-epoch-state" => path.push_str("&epoch=999"),
            "oversize-state" => body = "x".repeat(4 * 1024 * 1024 + 1),
            "mismatch-state" => body = "wrong hash".into(),
            "empty-state" => {
                use sha2::{Digest, Sha256};
                body.clear();
                path = format!("/api/drive/chunks/{:x}?space={space}", Sha256::digest([]));
            }
            _ => {}
        }
        if matches!(
            case,
            "admin-state"
                | "quota-admin-state"
                | "worker-query-failure-state"
                | "worker-row-failure-state"
                | "permission-failure-state"
                | "worm-failure-state"
                | "worm-gxp-failure-state"
        ) {
            let role: i64 = c
                .query_one(
                    "INSERT INTO admin_role_groups(name,permissions) VALUES('drive2-'||$1::bigint::text,ARRAY['drive.view','drive.manage']) RETURNING id",
                    &[&a.user],
                )
                .await?
                .get(0);
            fixture_role = Some(role);
            c.execute(
                "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)",
                &[&a.user, &role],
            )
            .await?;
        }
        if case == "query-failure-state" {
            let relation = if route == "list_spaces" {
                "drive_spaces"
            } else if route == "list_members" {
                "drive_space_members"
            } else if route == "head_chunk" {
                "drive_chunks"
            } else if route == "preview" {
                "drive_file_versions"
            } else {
                "drive_nodes"
            };
            c.batch_execute(&format!("REVOKE SELECT ON {relation} FROM setjoin_app"))
                .await?;
        }
        if case == "audit-failure-state" {
            c.batch_execute(&format!("CREATE FUNCTION drive2_audit_{0}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'drive2-audit-fault'; END; $$; CREATE TRIGGER drive2_audit_{0} BEFORE INSERT ON drive_audit_log FOR EACH ROW WHEN (NEW.space_id={1} AND NEW.action='preview') EXECUTE FUNCTION drive2_audit_{0}()", a.user, space)).await?;
        }
        if case == "worm-gxp-failure-state" {
            c.execute("UPDATE drive_spaces SET classification='gxp',retention_days=30,worm_mode='compliance'
                       WHERE id=$1 AND owner_user_id=$2", &[&space,&a.user]).await?;
        }
        if matches!(
            case,
            "permission-failure-state"
                | "worm-failure-state"
                | "worm-gxp-failure-state"
                | "request-failure-state"
        ) {
            let name = if case == "permission-failure-state" {
                "drive_has_admin_perm(bigint,text)"
            } else if case == "request-failure-state" {
                "drive_preview_request(bigint,bigint)"
            } else {
                "drive_worm_pending(bigint)"
            };
            c.batch_execute(&format!(
                "ALTER FUNCTION {name} RENAME TO drive2_function_{}",
                a.user
            ))
            .await?;
        }
        if case == "register-failure-state" {
            c.batch_execute(&format!("CREATE FUNCTION drive2_register_{0}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'drive2-register-fault'; END; $$; CREATE TRIGGER drive2_register_{0} BEFORE INSERT ON drive_upload_claims FOR EACH ROW WHEN (NEW.user_id={0}) EXECUTE FUNCTION drive2_register_{0}()", a.user)).await?;
        }
        // Keep repeated attempts in the same rate-limit window.
        if case == "repeat-state" && matches!(route, "create_node" | "patch_node" | "restore_node")
        {
            let second: i32 = c
                .query_one(
                    "SELECT extract(second FROM clock_timestamp())::integer",
                    &[],
                )
                .await?
                .get(0);
            if second >= 45 {
                tokio::time::sleep(std::time::Duration::from_secs((61 - second) as u64)).await;
            }
        }
        let mut notifications = db.listen("drive").await?;
        let send_request = || {
            common::send(
                address,
                Request::builder()
                    .method(method)
                    .uri(&path)
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header(
                        "authorization",
                        format!(
                            "Bearer {}",
                            token(if case == "outsider" {
                                outsider.as_ref().unwrap().user
                            } else if matches!(
                                case,
                                "foreign" | "revoked-audit-state" | "second-account"
                            ) {
                                b.user
                            } else {
                                a.user
                            })
                        ),
                    )
                    .header("content-type", "application/json")
                    .header("x-request-id", "drive2-core")
                    .header(
                        "accept-language",
                        if case == "locale-state" {
                            "zh-CN"
                        } else {
                            "en"
                        },
                    )
                    .header(
                        "range",
                        if case == "range-state" {
                            "bytes=2-8"
                        } else if case == "bad-range-state" {
                            "bytes=-4"
                        } else {
                            ""
                        },
                    )
                    .body(common::full(body.clone()))
                    .unwrap(),
            )
        };
        let mut access = db.listen("drive_access").await?;
        let mut stages = std::collections::HashSet::new();
        let email: String = c
            .query_one("SELECT email FROM users WHERE id=$1", &[&a.user])
            .await?
            .get(0);
        let actual_path = path
            .split('?')
            .next()
            .unwrap()
            .trim_start_matches("/api")
            .replace("%2F", "/");
        let fixture = expect::Core {
            owner: a.user,
            foreign: b.user,
            space,
            foreign_space,
            node,
            version,
            destination,
            route,
            case,
            email: &email,
            path: &actual_path,
        };
        for attempt in 0..if case == "repeat-state" { 2 } else { 1 } {
            let before = snapshot(&c, a.user, b.user).await?;
            let start = clock(&c).await?;
            let receipts = crate::common::operation_receipts(&c).await?;
            let response = if case == "bound-upgrade-state" {
                reclassify_during_upload(&db, &c, &fixture, &io, send_request()).await?
            } else {
                send_request().await
            };
            let headers = response.headers().clone();
            let actual = response.status().as_u16();
            let bytes = common::body_bytes(response).await;
            if let Some(task) = cut_task.take() {
                let cut = tokio::time::timeout(std::time::Duration::from_secs(5), task).await???;
                let committed = case == "commit-after-state";
                assert_eq!(cut == commit_wire::CommitCut::AfterCommit, committed);
                assert!(!headers.contains_key("x-operation-id"));
            }
            assert_eq!(crate::common::operation_receipts(&c).await?, receipts);
            let after = snapshot(&c, a.user, b.user).await?;
            if case == "bound-upgrade-state" {
                fixture.reply(&(201, Value::Null), actual, &headers, &bytes)?;
                let calls = io.lock().map_err(|_| "storage observation failed")?;
                check_upgraded_upload(&fixture, &before, &after, &calls)?;
                let fallback = forwarded
                    .lock()
                    .map_err(|_| "fallback observation failed")?;
                assert!(fallback.is_empty(), "unexpected fallback");
                continue;
            }
            let mut effects = Effects::new(
                &before,
                &after,
                Window {
                    start,
                    end: clock(&c).await?,
                },
            );
            let reply = match (route, case) {
                ("create_space", "overflow-state") | ("patch_node", "negative-parent-state") => {
                    // BZ252 is rejected before the write, but PATCH already took a rate slot.
                    if route == "patch_node" {
                        effects.rate(&format!("drive:name-mutation:{}", a.user))?;
                    }
                    (400, check::problem(400, &actual_path, "invalidArguments"))
                }
                _ => fixture.expected(&mut effects, attempt)?,
            };
            fixture.reply(&reply, actual, &headers, &bytes)?;
            same_rows(&effects.wanted, &after)?;
            check::same(
                "Drive notices",
                &json!(effects.drive),
                &notices(&notifications.drain(&c).await?)?,
            )?;
            check::same(
                "Drive access notices",
                &json!(effects.access),
                &notices(&access.drain(&c).await?)?,
            )?;
            let observed = std::mem::take(&mut *io.lock().unwrap());
            fixture.storage(&reply, &observed, &mut stages)?;
            assert!(forwarded.lock().unwrap().is_empty(), "unexpected fallback");
        }
        let metrics = common::send(
            address,
            Request::builder()
                .uri("/_gateway/metrics")
                .body(common::full(""))?,
        )
        .await;
        let metrics = String::from_utf8(common::body_bytes(metrics).await.to_vec())?;
        assert!(setjoin_conformance::active_metrics(&metrics));
        Ok::<_, BoxError>(())
    };
    let result = std::panic::AssertUnwindSafe(exercise).catch_unwind().await;
    if let Some(task) = server {
        task.abort();
        let _ = task.await;
    }
    if let Some(task) = cut_task {
        task.abort();
        let _ = task.await;
    }
    if case == "revoked-audit-state" {
        c.batch_execute(&format!(
            "DROP SCHEMA IF EXISTS drive2_admission_{} CASCADE",
            a.user
        ))
        .await?;
    }
    if matches!(
        case,
        "worker-query-failure-state" | "worker-row-failure-state"
    ) {
        c.batch_execute(&format!(
            "DROP SCHEMA IF EXISTS drive2_worker_{} CASCADE",
            a.user
        ))
        .await?;
    }
    if matches!(
        case,
        "permission-failure-state"
            | "worm-failure-state"
            | "worm-gxp-failure-state"
            | "request-failure-state"
    ) {
        let (args, name) = if case == "permission-failure-state" {
            ("bigint,text", "drive_has_admin_perm")
        } else if case == "request-failure-state" {
            ("bigint,bigint", "drive_preview_request")
        } else {
            ("bigint", "drive_worm_pending")
        };
        c.batch_execute(&format!(
            "ALTER FUNCTION drive2_function_{}({args}) RENAME TO {name}",
            a.user
        ))
        .await?;
    }
    if case == "query-failure-state" {
        let relation = if route == "list_spaces" {
            "drive_spaces"
        } else if route == "list_members" {
            "drive_space_members"
        } else if route == "head_chunk" {
            "drive_chunks"
        } else if route == "preview" {
            "drive_file_versions"
        } else {
            "drive_nodes"
        };
        c.batch_execute(&format!("GRANT SELECT ON {relation} TO setjoin_app"))
            .await?;
    }
    if case == "audit-failure-state" {
        c.batch_execute(&format!(
            "DROP TRIGGER IF EXISTS drive2_audit_{0} ON drive_audit_log; DROP FUNCTION IF EXISTS drive2_audit_{0}()",
            a.user
        ))
        .await?;
    }
    if case == "register-failure-state" {
        c.batch_execute(&format!(
            "DROP TRIGGER IF EXISTS drive2_register_{0} ON drive_upload_claims; DROP FUNCTION IF EXISTS drive2_register_{0}()",
            a.user
        ))
        .await?;
    }
    let owned_chunks = c
        .query(
            "SELECT scope_key,sha256 FROM drive_chunks t WHERE EXISTS(SELECT 1 FROM drive_upload_claims c WHERE c.scope_key=t.scope_key AND c.sha256=t.sha256 AND c.user_id IN($1,$2)) OR EXISTS(SELECT 1 FROM drive_upload_authorizations ua WHERE ua.scope_key=t.scope_key AND ua.sha256=t.sha256 AND ua.user_id IN($1,$2)) OR EXISTS(SELECT 1 FROM drive_version_chunks vc JOIN drive_file_versions v ON v.id=vc.version_id JOIN drive_spaces s ON s.id=v.space_id WHERE vc.scope_key=t.scope_key AND vc.chunk_sha256=t.sha256 AND s.owner_user_id IN($1,$2))",
            &[&a.user, &b.user],
        )
        .await?;
    remove_spaces(&mut c, &[a.user, b.user]).await?;
    c.execute(
        "DELETE FROM drive_upload_authorizations WHERE user_id IN($1,$2)",
        &[&a.user, &b.user],
    )
    .await?;
    c.execute(
        "DELETE FROM drive_upload_claims WHERE user_id IN($1,$2)",
        &[&a.user, &b.user],
    )
    .await?;
    for row in owned_chunks {
        let scope: String = row.get(0);
        let sha: String = row.get(1);
        c.execute(
            "DELETE FROM drive_chunk_gc_queue WHERE scope_key=$1 AND sha256=$2",
            &[&scope, &sha],
        )
        .await?;
        c.execute(
            "DELETE FROM drive_chunks WHERE scope_key=$1 AND sha256=$2 AND ref_count=0 AND NOT EXISTS(SELECT 1 FROM drive_upload_claims c WHERE c.scope_key=$1 AND c.sha256=$2)",
            &[&scope, &sha],
        )
        .await?;
    }
    c.execute(
        "DELETE FROM rate_limit_counters WHERE key IN('drive:name-mutation:'||$1::bigint::text,'drive:name-mutation:'||$2::bigint::text)",
        &[&a.user, &b.user],
    )
    .await?;
    c.execute(
        "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.drive'",
        &[&toggle],
    )
    .await?;
    c.execute(
        "DELETE FROM admin_role_assignments WHERE user_id IN($1,$2) OR granted_by IN($1,$2)",
        &[&a.user, &b.user],
    )
    .await?;
    if let Some(role) = fixture_role {
        c.execute("DELETE FROM admin_role_groups WHERE id=$1", &[&role])
            .await?;
    }
    fixture::remove(&c, &a).await?;
    fixture::remove(&c, &b).await?;
    if let Some(outsider) = outsider {
        fixture::remove(&c, &outsider).await?;
    }
    match result {
        Ok(r) => r,
        Err(p) => std::panic::resume_unwind(p),
    }
}

async fn remove_spaces(c: &mut tokio_postgres::Client, owners: &[i64]) -> Result<(), BoxError> {
    let tx = c.transaction().await?;
    // Release checkouts, then cascade version deletes while WORM can still read each node.
    tx.execute(
        "DELETE FROM drive_file_locks WHERE space_id IN
         (SELECT id FROM drive_spaces WHERE owner_user_id = ANY($1))",
        &[&owners],
    )
    .await?;
    tx.execute(
        "DELETE FROM drive_files WHERE space_id IN
         (SELECT id FROM drive_spaces WHERE owner_user_id = ANY($1))",
        &[&owners],
    )
    .await?;
    tx.execute(
        "DELETE FROM drive_nodes WHERE space_id IN
         (SELECT id FROM drive_spaces WHERE owner_user_id = ANY($1))",
        &[&owners],
    )
    .await?;
    // Only the fixture's append-only audit rows need triggers suspended.
    tx.batch_execute("SET LOCAL session_replication_role=replica")
        .await?;
    tx.execute(
        "DELETE FROM drive_audit_log WHERE user_id = ANY($1) OR space_id IN
         (SELECT id FROM drive_spaces WHERE owner_user_id = ANY($1))",
        &[&owners],
    )
    .await?;
    tx.execute(
        "DELETE FROM admin_audit_log WHERE user_id = ANY($1)",
        &[&owners],
    )
    .await?;
    tx.batch_execute("SET LOCAL session_replication_role=origin")
        .await?;
    tx.execute(
        "DELETE FROM drive_spaces WHERE owner_user_id = ANY($1)",
        &[&owners],
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

fn token(user: i64) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B, Engine};
    use p256::ecdsa::{signature::Signer, SigningKey};
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let h = B.encode(json!({"alg":"ES256","kid":"test-es256-1","typ":"JWT"}).to_string());
    let b = B.encode(json!({"uid":user,"email":"drive2@test","typ":"access","jti":"drive2-test","fam":"drive2-test","iss":"mailserver","aud":["mailserver-gateway"],"iat":now-10,"exp":now+600}).to_string());
    let s: p256::ecdsa::Signature = SigningKey::from_slice(&[0x11; 32])
        .unwrap()
        .sign(format!("{h}.{b}").as_bytes());
    format!("{h}.{b}.{}", B.encode(s.to_bytes()))
}
async fn snapshot(c: &tokio_postgres::Client, a: i64, b: i64) -> Result<Value, BoxError> {
    let mut v = json!({});
    for (table, query) in [
        ("spaces", "SELECT to_jsonb(t)::text FROM drive_spaces t WHERE owner_user_id IN($1,$2) ORDER BY name,id"),
        (
            "members",
            "SELECT to_jsonb(t)::text FROM drive_space_members t WHERE space_id IN(SELECT id FROM drive_spaces WHERE owner_user_id IN($1,$2)) ORDER BY space_id,role,user_id",
        ),
        ("nodes", "SELECT to_jsonb(t)::text FROM drive_nodes t WHERE space_id IN(SELECT id FROM drive_spaces WHERE owner_user_id IN($1,$2)) ORDER BY id"),
        (
            "changes",
            "SELECT to_jsonb(t)::text FROM drive_changes t WHERE space_id IN(SELECT id FROM drive_spaces WHERE owner_user_id IN($1,$2)) ORDER BY space_id,seq",
        ),
        (
            "generations",
            "SELECT to_jsonb(t)::text FROM drive_acl_generations t WHERE space_id IN(SELECT id FROM drive_spaces WHERE owner_user_id IN($1,$2)) ORDER BY space_id",
        ),
        (
            "closure",
            "SELECT to_jsonb(t)::text FROM drive_node_closure t WHERE space_id IN(SELECT id FROM drive_spaces WHERE owner_user_id IN($1,$2)) ORDER BY space_id,ancestor_id,descendant_id",
        ),
        (
            "files",
            "SELECT to_jsonb(t)::text FROM drive_files t WHERE space_id IN(SELECT id FROM drive_spaces WHERE owner_user_id IN($1,$2)) ORDER BY node_id",
        ),
        (
            "versions",
            "SELECT to_jsonb(t)::text FROM drive_file_versions t WHERE space_id IN(SELECT id FROM drive_spaces WHERE owner_user_id IN($1,$2)) ORDER BY id",
        ),
        (
            "grants",
            "SELECT to_jsonb(t)::text FROM drive_acl_grants t WHERE space_id IN(SELECT id FROM drive_spaces WHERE owner_user_id IN($1,$2)) ORDER BY id",
        ),
        (
            "invalidations",
            "SELECT to_jsonb(t)::text FROM drive_access_invalidations t WHERE space_id IN(SELECT id FROM drive_spaces WHERE owner_user_id IN($1,$2)) ORDER BY created_at,cursor",
        ),
        (
            "audit",
            "SELECT (to_jsonb(t)#-'{after_state,_checksum}')::text FROM drive_audit_log t WHERE space_id IN (SELECT id FROM drive_spaces WHERE owner_user_id IN($1,$2)) ORDER BY space_id,id",
        ),
    ] {
        v[table] = c.query(query, &[&a, &b]).await?.iter().map(|r| serde_json::from_str::<Value>(&r.get::<_, String>(0))).collect::<Result<Vec<_>, _>>()?.into();
    }
    {
        for table in [
            "drive_acl_breaks",
            "drive_acl_cutover_evidence",
            "drive_acl_shadow_state",
            "drive_acl_shadow_mismatches",
            "drive_folder_admins",
            "drive_file_branches",
            "drive_file_locks",
            "drive_access_request_policies",
            "drive_access_request_details",
            "drive_export_grants",
        ] {
            let query = format!("SELECT to_jsonb(t)::text FROM {table} t WHERE space_id IN(SELECT id FROM drive_spaces WHERE owner_user_id IN($1,$2)) ORDER BY to_jsonb(t)::text");
            v[table] = c
                .query(&query, &[&a, &b])
                .await?
                .iter()
                .map(|r| serde_json::from_str::<Value>(&r.get::<_, String>(0)))
                .collect::<Result<Vec<_>, _>>()?
                .into();
        }
        for (table, query) in [
            ("rate", "SELECT to_jsonb(t)::text FROM rate_limit_counters t WHERE key IN('drive:name-mutation:'||$1::bigint::text,'drive:name-mutation:'||$2::bigint::text) ORDER BY key"),
            ("claims", "SELECT to_jsonb(t)::text FROM drive_upload_claims t WHERE user_id IN($1,$2) ORDER BY scope_key,sha256,user_id"),
            ("authorizations", "SELECT to_jsonb(t)::text FROM drive_upload_authorizations t WHERE user_id IN($1,$2) ORDER BY scope_key,sha256,user_id,target_node_id"),
            (
                "chunks",
                "SELECT to_jsonb(t)::text FROM drive_chunks t WHERE EXISTS(SELECT 1 FROM drive_upload_claims c WHERE c.scope_key=t.scope_key AND c.sha256=t.sha256 AND c.user_id IN($1,$2)) OR EXISTS(SELECT 1 FROM drive_upload_authorizations ua WHERE ua.scope_key=t.scope_key AND ua.sha256=t.sha256 AND ua.user_id IN($1,$2)) OR EXISTS(SELECT 1 FROM drive_version_chunks vc JOIN drive_file_versions v ON v.id=vc.version_id JOIN drive_spaces s ON s.id=v.space_id WHERE vc.scope_key=t.scope_key AND vc.chunk_sha256=t.sha256 AND s.owner_user_id IN($1,$2)) ORDER BY scope_key,sha256",
            ),
            ("version_chunks", "SELECT to_jsonb(t)::text FROM drive_version_chunks t JOIN drive_file_versions v ON v.id=t.version_id JOIN drive_spaces s ON s.id=v.space_id WHERE s.owner_user_id IN($1,$2) ORDER BY t.version_id,t.stream,t.ordinal"),
            ("labels", "SELECT to_jsonb(t)::text FROM drive_version_labels t JOIN drive_file_versions v ON v.id=t.version_id JOIN drive_spaces s ON s.id=v.space_id WHERE s.owner_user_id IN($1,$2) ORDER BY t.version_id,t.label"),
            ("watches", "SELECT to_jsonb(t)::text FROM drive_watches t JOIN drive_nodes n ON n.id=t.node_id JOIN drive_spaces s ON s.id=n.space_id WHERE s.owner_user_id IN($1,$2) ORDER BY t.node_id,t.user_id"),
            ("core_audit", "SELECT (to_jsonb(t)-'checksum')::text FROM admin_audit_log t WHERE user_id IN($1,$2) ORDER BY id"),
        ] {
            v[table] = c.query(query, &[&a, &b]).await?.iter().map(|r| serde_json::from_str::<Value>(&r.get::<_, String>(0))).collect::<Result<Vec<_>, _>>()?.into();
        }
    }
    let invalid: i64 = c
        .query_one(
            "SELECT count(*) FROM drive_spaces s CROSS JOIN LATERAL verify_drive_audit_chain(s.id) v WHERE s.owner_user_id IN($1,$2) AND NOT v.valid",
            &[&a, &b],
        )
        .await?
        .get(0);
    assert_eq!(invalid, 0, "Drive audit chain must verify");
    let invalid: i64 = c
        .query_one("SELECT count(*) FROM admin_audit_log t CROSS JOIN LATERAL verify_audit_chain(t.id,t.id) v WHERE t.user_id IN($1,$2) AND NOT v.valid", &[&a, &b])
        .await?
        .get(0);
    assert_eq!(invalid, 0, "invalid core audit chain");
    Ok(v)
}
const CHUNK: &[u8] = b"drive core recorded PUT";
fn chunk_sha() -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(CHUNK))
}
async fn s3_peer(
    io: std::sync::Arc<std::sync::Mutex<Vec<Value>>>,
    case: &str,
) -> std::net::SocketAddr {
    use http_body_util::BodyExt;
    let case = case.to_owned();
    common::fake_upstream(move |r| {
        let io = io.clone();
        let case = case.clone();
        async move {
            if r.uri().query() == Some("location=") {
                return Response::new(common::full("<LocationConstraint>us-east-1</LocationConstraint>"));
            }
            let method = r.method().clone();
            let uri = r.uri().path().to_owned();
            let copy = r.headers().get("x-amz-copy-source").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
            let content = r.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
            let (parts, body) = r.into_parts();
            let bytes = body.collect().await.unwrap().to_bytes();
            let request = Request::from_parts(parts, ());
            {
                let signed = storage_wire::observe(&request, &bytes).unwrap_or_else(|e| {
                    panic!(
                        "{e}; method={} uri={} payload={:?} encoding={:?} bytes={}",
                        request.method(),
                        request.uri(),
                        request.headers().get("x-amz-content-sha256"),
                        request.headers().get("content-encoding"),
                        bytes.len()
                    )
                });
                let mut row = json!({"method":method.as_str(),"query":request.uri().query().unwrap_or(""),"key":uri,"copy_source":copy,"content_type":content,"body":signed["body"],"signature_valid":true});
                if let Some(range) = request.headers().get("range") {
                    row["range"] = range.to_str().unwrap().into();
                }
                io.lock().unwrap().push(row);
            }
            if (case == "storage-init-denied-state" && method == hyper::Method::POST && matches!(request.uri().query(), Some("uploads=" | "uploads"))) || (case == "storage-copy-denied-state" && !copy.is_empty()) {
                return Response::builder().status(403).body(common::full("<Error><Code>AccessDenied</Code><Message>drive2 fixture denial</Message></Error>")).unwrap();
            }
            if method == hyper::Method::POST && matches!(request.uri().query(), Some("uploads=" | "uploads")) {
                return Response::builder()
                    .header("content-type", "application/xml")
                    .body(common::full(format!(
                        "<InitiateMultipartUploadResult><Bucket>mailblobs</Bucket><Key>{}</Key><UploadId>drive2-upload</UploadId></InitiateMultipartUploadResult>",
                        uri.strip_prefix("/mailblobs/").unwrap()
                    )))
                    .unwrap();
            }
            if method == hyper::Method::POST {
                return Response::builder()
                    .header("content-type", "application/xml")
                    .body(common::full(
                        "<CompleteMultipartUploadResult><Location>http://storage.test/temp</Location><Bucket>mailblobs</Bucket><Key>temporary</Key><ETag>drive2</ETag></CompleteMultipartUploadResult>",
                    ))
                    .unwrap();
            }
            if method == hyper::Method::PUT {
                return Response::builder()
                    .header("etag", "\"drive2\"")
                    .body(common::full(if copy.is_empty() {
                        ""
                    } else {
                        "<CopyObjectResult><LastModified>2026-11-01T00:00:00.000Z</LastModified><ETag>\"drive2\"</ETag></CopyObjectResult>"
                    }))
                    .unwrap();
            }
            if method == hyper::Method::DELETE {
                return Response::builder().status(204).body(common::full("")).unwrap();
            }
            let bounds = request.headers().get("range").and_then(|v| v.to_str().ok()).map(|v| {
                let (lo, hi) = v.strip_prefix("bytes=").unwrap().split_once('-').unwrap();
                (lo.parse::<usize>().unwrap(), hi.parse::<usize>().unwrap())
            });
            let data = if let Some((lo, hi)) = bounds { &PREVIEW[lo..=hi] } else { PREVIEW };
            let mut reply = Response::builder()
                .status(if bounds.is_some() { 206 } else { 200 })
                .header("content-type", "application/pdf")
                .header("content-length", data.len().to_string())
                .header("last-modified", "Sun, 01 Nov 2026 00:00:00 GMT")
                .header("etag", "\"drive2\"");
            if let Some((lo, hi)) = bounds {
                reply = reply.header("content-range", format!("bytes {lo}-{hi}/{}", PREVIEW.len()));
            }
            reply.body(common::full(if method == hyper::Method::HEAD { Vec::new() } else { data.to_vec() })).unwrap()
        }
    })
    .await
}
const PREVIEW: &[u8] = b"%PDF-1.7\nDrive2 preview\n%%EOF\n";
#[tokio::test]
async fn drive_core_bounded_paging_http_routes() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("drive2-paging").ok_or("Drive requires a disposable database")?;
    let mut c = db.connect().await?;
    let a = fixture::account(&c, "drive2-paging-owner").await?;
    let prev_toggle: bool = c
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key='feature.drive'",
            &[],
        )
        .await?
        .get(0);
    let mut server = None;
    let res = std::panic::AssertUnwindSafe(async {
        c.execute(
            "UPDATE feature_toggles SET enabled=true WHERE key='feature.drive'",
            &[],
        )
        .await?;
        let space: i64 = c
            .query_one(
                "SELECT drive_space_create($1,'Paging','regular')",
                &[&a.user],
            )
            .await?
            .get(0);
        let _: i64 = c
            .query_one(
                "SELECT drive_node_create($1,$2,NULL,'folder','Docs')",
                &[&a.user, &space],
            )
            .await?
            .get(0);
        let _: i64 = c
            .query_one(
                "SELECT drive_node_create($1,$2,NULL,'folder','Notes')",
                &[&a.user, &space],
            )
            .await?
            .get(0);

        let app = common::patient_exec(db.app_dsn(), 2)?;
        let worker = common::patient_worker(db.worker_dsn(), 2)?;
        let adapter = setjoin_http_adapters::drive::core::CoreRoute {
            tx_factory: crate::common::tx_factory_with(&app, &worker),
            exec: app,
            worker,
            keys: std::sync::Arc::new(common::recovery_keys()),
            issuer: "mailserver".into(),
            store: None,
        };

        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::default().with(adapter),
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        server = Some(tokio::spawn(gateway.serve(listener)));
        let tok = common::recovery_token(a.user);

        for (uri, expect_status) in [
            (
                format!("/api/drive/changes?space={space}&since=0&limit=1"),
                400u16,
            ),
            (
                format!("/api/drive/changes?space={space}&since=0&limit=10&maxBytes=65536"),
                200,
            ),
            (format!("/api/drive/spaces/{space}/tree?limit=1"), 400),
            (
                format!("/api/drive/spaces/{space}/tree?limit=10&maxBytes=65536&offset=-1"),
                400,
            ),
            (
                format!("/api/drive/spaces/{space}/tree?limit=10&maxBytes=65536&offset=0"),
                200,
            ),
            (
                format!("/api/drive/spaces/{space}/tree?limit=1&maxBytes=65536&offset=0"),
                200,
            ),
        ] {
            let req = Request::builder()
                .method("GET")
                .uri(&uri)
                .header("host", "mail.test")
                .header("authorization", format!("Bearer {tok}"))
                .body(common::full(""))?;
            let resp = common::send(addr, req).await;
            assert_eq!(resp.status().as_u16(), expect_status, "GET {uri}");
            if expect_status == 200 {
                let body: Value = serde_json::from_slice(&common::body_bytes(resp).await)?;
                if uri.contains("/changes?") {
                    assert!(
                        body["changed"]
                            .as_array()
                            .is_some_and(|rows| !rows.is_empty()),
                        "GET {uri}: {body}"
                    );
                    assert_eq!(body["hasMore"], json!(false), "GET {uri}: {body}");
                } else if uri.contains("limit=1&") {
                    assert_eq!(
                        body["nodes"].as_array().map(|rows| rows.len()),
                        Some(1),
                        "GET {uri}: {body}"
                    );
                    assert_eq!(body["hasMore"], json!(true), "GET {uri}: {body}");
                } else {
                    let nodes = body["nodes"].as_array().expect("tree nodes array");
                    assert_eq!(nodes.len(), 2, "GET {uri}: {body}");
                    let names: Vec<_> = nodes.iter().filter_map(|n| n["name"].as_str()).collect();
                    assert!(
                        names.contains(&"Docs") && names.contains(&"Notes"),
                        "GET {uri}: {body}"
                    );
                    assert_eq!(body["hasMore"], json!(false), "GET {uri}: {body}");
                }
            }
        }
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;

    if let Some(task) = server {
        task.abort();
        let _ = task.await;
    }
    c.execute(
        "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.drive'",
        &[&prev_toggle],
    )
    .await?;
    remove_spaces(&mut c, &[a.user]).await?;
    fixture::remove(&c, &a).await?;
    match res {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}
