//! #494: actual front-door HTTP plus committed user-owned database effects.
use crate::common;
use crate::identity_self_service_oracle;
macro_rules! case {
    ($name:ident, $route:literal, $kind:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            identity_self_service_oracle::run($route, $kind).await
        }
    };
}
case!(app_list_success, "app-list", "success");
case!(app_list_cross_tenant, "app-list", "cross-tenant");
case!(app_list_invalid_input, "app-list", "invalid-input");
case!(app_list_status_mutant, "app-list", "status-mutant");
case!(app_create_success, "app-create", "success");
case!(app_create_cross_tenant, "app-create", "cross-tenant");
case!(app_create_invalid_input, "app-create", "invalid-input");
case!(app_create_repeat, "app-create", "repeat");
case!(app_create_status_mutant, "app-create", "status-mutant");
case!(app_create_commit_before, "app-create", "commit-before");
case!(app_create_commit_after, "app-create", "commit-after");
case!(app_create_cap, "app-create", "cap");
case!(app_create_db_error, "app-create", "db-error");
case!(app_list_timestamps, "app-list", "timestamps");
case!(app_revoke_success, "app-revoke", "success");
case!(app_revoke_cross_tenant, "app-revoke", "cross-tenant");
case!(app_revoke_invalid_input, "app-revoke", "invalid-input");
case!(app_revoke_repeat, "app-revoke", "repeat");
case!(app_revoke_status_mutant, "app-revoke", "status-mutant");
case!(app_revoke_db_error, "app-revoke", "db-error");
case!(app_list_encoded_path, "app-list", "encoded-path");
case!(dlp_success, "dlp", "success");
case!(dlp_cross_tenant, "dlp", "cross-tenant");
case!(dlp_invalid_input, "dlp", "invalid-input");
case!(dlp_status_mutant, "dlp", "status-mutant");
case!(dlp_violation, "dlp", "violation");
case!(dlp_foreign_policy, "dlp", "foreign-policy");
case!(dlp_db_error, "dlp", "db-error");
case!(dlp_toggle_off, "dlp", "toggle-off");
case!(org_success, "org", "success");
case!(org_cross_tenant, "org", "cross-tenant");
case!(org_invalid_input, "org", "invalid-input");
case!(org_status_mutant, "org", "status-mutant");
case!(org_no_permission, "org", "no-permission");
case!(org_live_deny, "org", "live-deny");
case!(org_prefix_id, "org", "prefix-id");
case!(org_managers, "org", "managers");
case!(org_reports, "org", "reports");
case!(org_unicode_profile, "org", "unicode-profile");
case!(tips_success, "tips", "success");
case!(tips_cross_tenant, "tips", "cross-tenant");
case!(tips_invalid_input, "tips", "invalid-input");
case!(tips_status_mutant, "tips", "status-mutant");
case!(tips_feature_off, "tips", "feature-off");
case!(tips_preference_off, "tips", "preference-off");
case!(tips_ooo, "tips", "ooo");
case!(tips_ooo_indefinite, "tips", "ooo-indefinite");
case!(tips_delegate, "tips", "delegate");
case!(tips_wrong_delegate, "tips", "wrong-delegate");
case!(tips_self_from, "tips", "self-from");
case!(tips_large_audience, "tips", "large-audience");
case!(org_newline_id, "org", "newline-id");
case!(receipt_success, "receipt", "success");
case!(receipt_cross_tenant, "receipt", "cross-tenant");
case!(receipt_invalid_input, "receipt", "invalid-input");
case!(receipt_status_mutant, "receipt", "status-mutant");
case!(receipt_send, "receipt", "send");
case!(receipt_repeat, "receipt", "repeat");
case!(receipt_policy_never, "receipt", "policy-never");
case!(receipt_policy_always, "receipt", "policy-always");
case!(receipt_invalid_body, "receipt", "invalid-body");
case!(receipt_null_body, "receipt", "null-body");
case!(receipt_overflow, "receipt", "overflow");
case!(app_create_control_escapes, "app-create", "control-escapes");

case!(hook_list_success, "hook-list", "success");
case!(hook_list_cross_tenant, "hook-list", "cross-tenant");
case!(hook_list_invalid_input, "hook-list", "invalid-input");
case!(hook_list_status_mutant, "hook-list", "status-mutant");
case!(hook_create_success, "hook-create", "success");
case!(hook_create_cross_tenant, "hook-create", "cross-tenant");
case!(hook_create_invalid_input, "hook-create", "invalid-input");
case!(hook_create_repeat, "hook-create", "repeat");
case!(hook_create_status_mutant, "hook-create", "status-mutant");
case!(hook_create_bad_scope, "hook-create", "bad-scope");
case!(hook_create_unknown_event, "hook-create", "unknown-event");
case!(
    hook_create_duplicate_event,
    "hook-create",
    "duplicate-event"
);
case!(hook_create_unsafe_url, "hook-create", "unsafe-url");
case!(hook_create_db_error, "hook-create", "db-error");
case!(hook_create_cap, "hook-create", "cap");
case!(hook_create_count_error, "hook-create", "count-error");
case!(
    hook_create_cap_status_mutant,
    "hook-create",
    "cap-status-mutant"
);
case!(hook_create_null_body, "hook-create", "null-body");
case!(hook_create_folded_body, "hook-create", "folded-body");
case!(hook_list_db_error, "hook-list", "db-error");
case!(hook_delete_success, "hook-delete", "success");
case!(hook_delete_cross_tenant, "hook-delete", "cross-tenant");
case!(hook_delete_invalid_input, "hook-delete", "invalid-input");
case!(hook_delete_repeat, "hook-delete", "repeat");
case!(hook_delete_status_mutant, "hook-delete", "status-mutant");
case!(hook_delete_db_error, "hook-delete", "db-error");
case!(hook_delete_overflow, "hook-delete", "overflow");
case!(cert_list_success, "cert-list", "success");
case!(cert_list_cross_tenant, "cert-list", "cross-tenant");
case!(cert_list_invalid_input, "cert-list", "invalid-input");
case!(cert_list_status_mutant, "cert-list", "status-mutant");
case!(cert_list_empty, "cert-list", "empty");
case!(cert_list_invalid_cert, "cert-list", "invalid-cert");
case!(cert_list_db_error, "cert-list", "db-error");
case!(cert_list_long_label, "cert-list", "long-label");
case!(cert_upload_success, "cert-upload", "success");
case!(cert_upload_cross_tenant, "cert-upload", "cross-tenant");
case!(cert_upload_invalid_input, "cert-upload", "invalid-input");
case!(cert_upload_repeat, "cert-upload", "repeat");
case!(cert_upload_status_mutant, "cert-upload", "status-mutant");
case!(cert_upload_missing_cert, "cert-upload", "missing-cert");
case!(cert_upload_missing_key, "cert-upload", "missing-key");
case!(cert_upload_invalid_cert, "cert-upload", "invalid-cert");
case!(cert_upload_invalid_key, "cert-upload", "invalid-key");
case!(cert_upload_expired, "cert-upload", "expired");
case!(cert_upload_mismatched_key, "cert-upload", "mismatched-key");
case!(cert_upload_query_label, "cert-upload", "query-label");
case!(cert_upload_default_label, "cert-upload", "default-label");
case!(cert_upload_db_error, "cert-upload", "db-error");
case!(cert_upload_oversize, "cert-upload", "oversize");
case!(cert_upload_bad_query, "cert-upload", "bad-query");
case!(cert_upload_mislabeled, "cert-upload", "mislabeled");
case!(cert_upload_second_cert, "cert-upload", "second-cert");
case!(cert_upload_replace, "cert-upload", "replace");
case!(cert_upload_invalid_utf8, "cert-upload", "invalid-utf8");
case!(cert_delete_success, "cert-delete", "success");
case!(cert_delete_cross_tenant, "cert-delete", "cross-tenant");
case!(cert_delete_invalid_input, "cert-delete", "invalid-input");
case!(cert_delete_repeat, "cert-delete", "repeat");
case!(cert_delete_status_mutant, "cert-delete", "status-mutant");
case!(cert_delete_db_error, "cert-delete", "db-error");
case!(cert_delete_promote_error, "cert-delete", "promote-error");
case!(cert_delete_no_survivor, "cert-delete", "no-survivor");
case!(cert_delete_non_default, "cert-delete", "non-default");
case!(cert_delete_overflow, "cert-delete", "overflow");
case!(cert_delete_missing, "cert-delete", "missing");
case!(cert_delete_commit_before, "cert-delete", "commit-before");
case!(cert_delete_commit_after, "cert-delete", "commit-after");
case!(cert_default_success, "cert-default", "success");
case!(cert_default_cross_tenant, "cert-default", "cross-tenant");
case!(cert_default_invalid_input, "cert-default", "invalid-input");
case!(cert_default_missing, "cert-default", "missing");
case!(cert_default_overflow, "cert-default", "overflow");
case!(cert_default_repeat, "cert-default", "repeat");
case!(cert_default_db_error, "cert-default", "db-error");
case!(cert_default_update_error, "cert-default", "update-error");
case!(cert_default_status_mutant, "cert-default", "status-mutant");
case!(recipient_list_success, "recipient-list", "success");
case!(
    recipient_list_cross_tenant,
    "recipient-list",
    "cross-tenant"
);
case!(
    recipient_list_invalid_input,
    "recipient-list",
    "invalid-input"
);
case!(recipient_list_empty, "recipient-list", "empty");
case!(
    recipient_list_invalid_cert,
    "recipient-list",
    "invalid-cert"
);
case!(recipient_list_sign_only, "recipient-list", "sign-only");
case!(recipient_list_ec, "recipient-list", "ec");
case!(recipient_list_no_dates, "recipient-list", "no-dates");
case!(recipient_list_empty_label, "recipient-list", "empty-label");
case!(recipient_list_db_error, "recipient-list", "db-error");
case!(
    recipient_list_status_mutant,
    "recipient-list",
    "status-mutant"
);
case!(recipient_upload_success, "recipient-upload", "success");
case!(
    recipient_upload_cross_tenant,
    "recipient-upload",
    "cross-tenant"
);
case!(
    recipient_upload_invalid_input,
    "recipient-upload",
    "invalid-input"
);
case!(recipient_upload_repeat, "recipient-upload", "repeat");
case!(recipient_upload_replace, "recipient-upload", "replace");
case!(
    recipient_upload_replace_blank,
    "recipient-upload",
    "replace-blank"
);
case!(
    recipient_upload_missing_cert,
    "recipient-upload",
    "missing-cert"
);
case!(
    recipient_upload_invalid_cert,
    "recipient-upload",
    "invalid-cert"
);
case!(recipient_upload_expired, "recipient-upload", "expired");
case!(recipient_upload_no_email, "recipient-upload", "no-email");
case!(recipient_upload_sign_only, "recipient-upload", "sign-only");
case!(recipient_upload_ec, "recipient-upload", "ec");
case!(recipient_upload_oversize, "recipient-upload", "oversize");
case!(recipient_upload_db_error, "recipient-upload", "db-error");
case!(
    recipient_upload_invalid_utf8,
    "recipient-upload",
    "invalid-utf8"
);
case!(
    recipient_upload_mislabeled,
    "recipient-upload",
    "mislabeled"
);
case!(
    recipient_upload_status_mutant,
    "recipient-upload",
    "status-mutant"
);
case!(recipient_delete_success, "recipient-delete", "success");
case!(
    recipient_delete_cross_tenant,
    "recipient-delete",
    "cross-tenant"
);
case!(
    recipient_delete_invalid_input,
    "recipient-delete",
    "invalid-input"
);
case!(recipient_delete_missing, "recipient-delete", "missing");
case!(recipient_delete_overflow, "recipient-delete", "overflow");
case!(recipient_delete_repeat, "recipient-delete", "repeat");
case!(recipient_delete_db_error, "recipient-delete", "db-error");
case!(
    recipient_delete_status_mutant,
    "recipient-delete",
    "status-mutant"
);
case!(migration_status_success, "migration-status", "success");
case!(
    migration_status_cross_tenant,
    "migration-status",
    "cross-tenant"
);
case!(
    migration_status_invalid_input,
    "migration-status",
    "invalid-input"
);
case!(migration_status_empty, "migration-status", "empty");
case!(
    migration_status_completed_only,
    "migration-status",
    "completed-only"
);
case!(migration_status_db_error, "migration-status", "db-error");
case!(
    migration_status_null_dates,
    "migration-status",
    "null-dates"
);
case!(
    migration_status_status_mutant,
    "migration-status",
    "status-mutant"
);
case!(migration_delete_success, "migration-delete", "success");
case!(
    migration_delete_cross_tenant,
    "migration-delete",
    "cross-tenant"
);
case!(
    migration_delete_invalid_input,
    "migration-delete",
    "invalid-input"
);
case!(migration_delete_repeat, "migration-delete", "repeat");
case!(migration_delete_empty, "migration-delete", "empty");
case!(migration_delete_db_error, "migration-delete", "db-error");
case!(
    migration_delete_status_mutant,
    "migration-delete",
    "status-mutant"
);
case!(hook_create_null_events, "hook-create", "null-events");
case!(migration_start_success, "migration-start", "success");
case!(
    migration_start_cross_tenant,
    "migration-start",
    "cross-tenant"
);
case!(
    migration_start_invalid_input,
    "migration-start",
    "invalid-input"
);
case!(migration_start_imap, "migration-start", "imap");
case!(migration_start_ews, "migration-start", "ews");
case!(migration_start_m365, "migration-start", "m365");
case!(migration_start_no_host, "migration-start", "no-host");
case!(
    migration_start_ews_no_config,
    "migration-start",
    "ews-no-config"
);
case!(
    migration_start_ews_null_config,
    "migration-start",
    "ews-null-config"
);
case!(
    migration_start_ews_bad_config,
    "migration-start",
    "ews-bad-config"
);
case!(
    migration_start_ews_missing_creds,
    "migration-start",
    "ews-missing-creds"
);
case!(
    migration_start_ews_impersonation,
    "migration-start",
    "ews-impersonation"
);
case!(
    migration_start_private_policy,
    "migration-start",
    "private-policy"
);
case!(
    migration_start_invalid_strategy,
    "migration-start",
    "invalid-strategy"
);
case!(
    migration_start_unknown_source,
    "migration-start",
    "unknown-source"
);
case!(migration_start_no_primary, "migration-start", "no-primary");
case!(migration_start_no_mailbox, "migration-start", "no-mailbox");
case!(migration_start_cap, "migration-start", "cap");
case!(migration_start_db_error, "migration-start", "db-error");
case!(
    migration_start_folded_imap,
    "migration-start",
    "folded-imap"
);
case!(
    migration_start_status_mutant,
    "migration-start",
    "status-mutant"
);
case!(
    migration_start_revoked_no_mailbox,
    "migration-start",
    "revoked-no-mailbox"
);
case!(migration_start_repeat, "migration-start", "repeat");

case!(migration_resume_success, "migration-resume", "success");
case!(
    migration_resume_cross_tenant,
    "migration-resume",
    "cross-tenant"
);
case!(
    migration_resume_invalid_input,
    "migration-resume",
    "invalid-input"
);
case!(migration_resume_repeat, "migration-resume", "repeat");
case!(migration_resume_db_error, "migration-resume", "db-error");
case!(migration_resume_empty, "migration-resume", "empty");
case!(
    migration_resume_status_mutant,
    "migration-resume",
    "status-mutant"
);

case!(migration_cancel_success, "migration-cancel", "success");
case!(
    migration_cancel_cross_tenant,
    "migration-cancel",
    "cross-tenant"
);
case!(
    migration_cancel_invalid_input,
    "migration-cancel",
    "invalid-input"
);
case!(migration_cancel_repeat, "migration-cancel", "repeat");
case!(migration_cancel_db_error, "migration-cancel", "db-error");
case!(migration_cancel_stale, "migration-cancel", "stale");
case!(migration_cancel_empty, "migration-cancel", "empty");
case!(
    migration_cancel_status_mutant,
    "migration-cancel",
    "status-mutant"
);

case!(migration_pause_success, "migration-pause", "success");
case!(
    migration_pause_cross_tenant,
    "migration-pause",
    "cross-tenant"
);
case!(
    migration_pause_invalid_input,
    "migration-pause",
    "invalid-input"
);
case!(migration_pause_repeat, "migration-pause", "repeat");
case!(migration_pause_db_error, "migration-pause", "db-error");
case!(migration_pause_stale, "migration-pause", "stale");
case!(migration_pause_empty, "migration-pause", "empty");
case!(
    migration_pause_status_mutant,
    "migration-pause",
    "status-mutant"
);

case!(migration_upload_success, "migration-upload", "success");
case!(
    migration_upload_cross_tenant,
    "migration-upload",
    "cross-tenant"
);
case!(
    migration_upload_invalid_input,
    "migration-upload",
    "invalid-input"
);
case!(migration_upload_repeat, "migration-upload", "repeat");
case!(migration_upload_db_error, "migration-upload", "db-error");
case!(migration_upload_missing, "migration-upload", "missing");
case!(migration_upload_overflow, "migration-upload", "overflow");
case!(migration_upload_bad_form, "migration-upload", "bad-form");
case!(migration_upload_no_file, "migration-upload", "no-file");
case!(
    migration_upload_empty_file,
    "migration-upload",
    "empty-file"
);
case!(migration_upload_ics_only, "migration-upload", "ics-only");
case!(migration_upload_vcf_only, "migration-upload", "vcf-only");
case!(
    migration_upload_store_error,
    "migration-upload",
    "store-error"
);
case!(
    migration_upload_store_vcf_error,
    "migration-upload",
    "store-vcf-error"
);
case!(migration_upload_oversize, "migration-upload", "oversize");
case!(
    migration_upload_status_mutant,
    "migration-upload",
    "status-mutant"
);

case!(
    migration_test_imap_success,
    "migration-test-imap",
    "success"
);
case!(
    migration_test_imap_no_mailbox,
    "migration-test-imap",
    "no-mailbox"
);
case!(
    migration_test_imap_cross_tenant,
    "migration-test-imap",
    "cross-tenant"
);
case!(
    migration_test_imap_invalid_input,
    "migration-test-imap",
    "invalid-input"
);
case!(
    migration_test_imap_private_policy,
    "migration-test-imap",
    "private-policy"
);
case!(
    migration_test_imap_private_cidr,
    "migration-test-imap",
    "private-cidr"
);
case!(
    migration_test_imap_loopback,
    "migration-test-imap",
    "loopback"
);
case!(
    migration_test_imap_link_local,
    "migration-test-imap",
    "link-local"
);
case!(
    migration_test_imap_ipv6_loopback,
    "migration-test-imap",
    "ipv6-loopback"
);
case!(
    migration_test_imap_bad_password,
    "migration-test-imap",
    "bad-password"
);
case!(
    migration_test_imap_no_host,
    "migration-test-imap",
    "no-host"
);
case!(
    migration_test_imap_null_body,
    "migration-test-imap",
    "null-body"
);
case!(
    migration_test_imap_folded_body,
    "migration-test-imap",
    "folded-body"
);
case!(
    migration_test_imap_status_mutant,
    "migration-test-imap",
    "status-mutant"
);
case!(
    migration_test_imap_revoked_no_mailbox,
    "migration-test-imap",
    "revoked-no-mailbox"
);
case!(
    migration_test_imap_tls_loopback,
    "migration-test-imap",
    "tls-loopback"
);
case!(
    migration_test_imap_tls_link_local,
    "migration-test-imap",
    "tls-link-local"
);
case!(
    migration_test_imap_tls_ipv6_loopback,
    "migration-test-imap",
    "tls-ipv6-loopback"
);
case!(
    migration_test_imap_tls_no_host,
    "migration-test-imap",
    "tls-no-host"
);
case!(
    migration_test_imap_tls_cross_tenant,
    "migration-test-imap",
    "tls-cross-tenant"
);
case!(
    migration_test_imap_tls_no_mailbox,
    "migration-test-imap",
    "tls-no-mailbox"
);
case!(
    migration_resume_no_mailbox,
    "migration-resume",
    "no-mailbox"
);
case!(
    migration_cancel_no_mailbox,
    "migration-cancel",
    "no-mailbox"
);
case!(migration_pause_no_mailbox, "migration-pause", "no-mailbox");
case!(
    migration_upload_no_mailbox,
    "migration-upload",
    "no-mailbox"
);
case!(
    migration_status_no_mailbox,
    "migration-status",
    "no-mailbox"
);
case!(
    migration_delete_no_mailbox,
    "migration-delete",
    "no-mailbox"
);
