//! Client update management and upgrade history.
use crate::common;
use crate::platform_oracle;
macro_rules! case {
    ($name:ident, $action:literal, $kind:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            platform_oracle::updates::run($action, $kind, None).await
        }
    };
}

case!(history_success, "updates-history", "success");
case!(history_empty, "updates-history", "empty");
case!(history_denied, "updates-history", "denied");
case!(history_scoped, "updates-history", "scoped");
case!(history_ignored_query, "updates-history", "ignored-query");
case!(history_null_downtime, "updates-history", "null-downtime");
case!(
    history_rejects_late_failure,
    "updates-history",
    "late-failure"
);
case!(
    history_rejects_missing_version,
    "updates-history",
    "missing-version"
);
case!(
    history_rejects_unreadable_downtime,
    "updates-history",
    "bad-downtime"
);
case!(
    history_rejects_invalid_url,
    "updates-history",
    "invalid-encoding"
);

case!(summary_success, "updates-summary", "success");
case!(summary_empty, "updates-summary", "empty");
case!(summary_denied, "updates-summary", "denied");
case!(summary_scoped, "updates-summary", "scoped");
case!(summary_ignored_query, "updates-summary", "ignored-query");
case!(summary_null_platform, "updates-summary", "null-platform");
case!(
    summary_rejects_unavailable_fleet,
    "updates-summary",
    "missing-fleet"
);
case!(
    summary_rejects_failed_version_query,
    "updates-summary",
    "missing-version"
);
case!(
    summary_rejects_failed_platform_query,
    "updates-summary",
    "missing-platform"
);
case!(
    summary_rejects_unreadable_platform,
    "updates-summary",
    "bad-platform"
);
case!(
    summary_rejects_invalid_url,
    "updates-summary",
    "invalid-encoding"
);

case!(devices_success, "updates-devices", "success");
case!(devices_empty, "updates-devices", "empty");
case!(devices_denied, "updates-devices", "denied");
case!(devices_scoped, "updates-devices", "scoped");
case!(devices_null_seen, "updates-devices", "null-seen");
case!(devices_null_name, "updates-devices", "null-name");
case!(devices_null_os, "updates-devices", "null-os");
case!(
    devices_rejects_unavailable_fleet,
    "updates-devices",
    "missing-fleet"
);
case!(
    devices_rejects_unreadable_platform,
    "updates-devices",
    "bad-platform"
);
case!(devices_paging, "updates-devices", "paging");
case!(devices_bad_paging, "updates-devices", "bad-paging");
case!(devices_big_limit, "updates-devices", "big-limit");
case!(devices_huge_offset, "updates-devices", "huge-offset");
case!(devices_ignored_query, "updates-devices", "ignored-query");
case!(
    devices_rejects_invalid_url,
    "updates-devices",
    "invalid-encoding"
);

case!(push_success, "updates-push", "success");

#[tokio::test]
async fn push_fault_statement_failure() -> Result<(), common::BoxError> {
    platform_oracle::updates::run("updates-push", "success", Some("statement-failure")).await
}

#[tokio::test]
async fn push_fault_no_notify() -> Result<(), common::BoxError> {
    platform_oracle::updates::run("updates-push", "success", Some("no-notify")).await
}

#[tokio::test]
async fn push_fault_commit_before() -> Result<(), common::BoxError> {
    platform_oracle::updates::run("updates-push", "success", Some("commit-before")).await
}

#[tokio::test]
async fn push_fault_commit_after() -> Result<(), common::BoxError> {
    platform_oracle::updates::run("updates-push", "success", Some("commit-after")).await
}

case!(push_repeat, "updates-push", "repeat");
case!(push_denied, "updates-push", "denied");
case!(push_scoped, "updates-push", "scoped");
case!(push_bad_json, "updates-push", "bad-json");
case!(push_bad_type, "updates-push", "bad-type");
case!(push_bad_float, "updates-push", "bad-float");
case!(push_empty_ids, "updates-push", "empty-ids");
case!(push_missing, "updates-push", "missing");
case!(push_null_body, "updates-push", "null-body");
case!(push_array_body, "updates-push", "array-body");
case!(push_empty_body, "updates-push", "empty-body");
case!(push_folded, "updates-push", "folded");
case!(push_unknown_key, "updates-push", "unknown-key");
case!(push_rejects_null_id, "updates-push", "null-id");
case!(push_accepts_ids_only, "updates-push", "ids-only");
case!(push_rejects_zero_id, "updates-push", "zero-id");
case!(push_rejects_negative_id, "updates-push", "negative-id");
case!(push_rejects_nul_version, "updates-push", "nul-version");
case!(push_rejects_nul_message, "updates-push", "nul-message");
case!(push_at_byte_limit, "updates-push", "at-limit");
case!(push_above_byte_limit, "updates-push", "too-large");
case!(push_rejects_invalid_url, "updates-push", "invalid-encoding");

// #238 checks the durable job, outbox entry and both notifications.
case!(push_enqueues_durable_work_item, "updates-push", "durable");

#[tokio::test]
async fn push_rejects_duplicate_keys_trailing_values_and_invalid_text(
) -> Result<(), common::BoxError> {
    for label in [
        "folded-only",
        "null-ids",
        "null-version",
        "null-message",
        "id-overflow",
        "ambiguous-key",
        "actor-key",
        "positional",
        "duplicate-device-ids",
        "escaped-duplicate",
        "trailing",
        "bad-surrogate",
        "bad-utf8",
    ] {
        platform_oracle::updates::run("updates-push", label, None).await?;
    }
    Ok(())
}
