//! Platform administration through the HTTP host and PostgreSQL.
use crate::common;
use crate::platform_oracle;
macro_rules! case {
    ($name:ident, $action:literal, $kind:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            platform_oracle::run($action, $kind).await
        }
    };
}

case!(version_success, "version", "active");
case!(version_missing, "version", "missing");
case!(version_staged, "version", "staged");
case!(version_stale, "version", "stale");
case!(version_denied, "version", "denied");
case!(version_scoped, "version", "scoped");
case!(version_ignored_query, "version", "ignored-query");

case!(schema_version_success, "schema-version", "success");
case!(schema_version_pending, "schema-version", "pending");
case!(schema_version_denied, "schema-version", "denied");
case!(
    schema_version_ignored_query,
    "schema-version",
    "ignored-query"
);

case!(status_success, "status", "success");
case!(status_denied, "status", "denied");
case!(status_ignored_query, "status", "ignored-query");

case!(health_success, "health", "success");
case!(health_denied, "health", "denied");
case!(health_ignored_query, "health", "ignored-query");

case!(backup_list_success, "backup-list", "success");
case!(backup_list_empty, "backup-list", "empty");
case!(backup_list_denied, "backup-list", "denied");
case!(backup_list_scoped, "backup-list", "scoped");
case!(backup_list_ignored_query, "backup-list", "ignored-query");

case!(backup_enqueue_success, "backup-enqueue", "success");
case!(backup_enqueue_repeat, "backup-enqueue", "repeat");
case!(backup_enqueue_denied, "backup-enqueue", "denied");
case!(backup_enqueue_bad_body, "backup-enqueue", "bad-body");

case!(backup_download_success, "backup-download", "success");
case!(backup_download_denied, "backup-download", "denied");
case!(
    backup_download_ignored_query,
    "backup-download",
    "ignored-query"
);

case!(backup_delete_success, "backup-delete", "success");
case!(backup_delete_denied, "backup-delete", "denied");
case!(
    backup_delete_ignored_query,
    "backup-delete",
    "ignored-query"
);

case!(backup_enqueue_write_failure, "backup-enqueue", "db-failure");
case!(backup_list_query_failure, "backup-list", "db-failure");
