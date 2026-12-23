//! JMAP mailbox, identity, blob, session and discovery routes.
use crate::jmap_email_oracle::mail_case;

mail_case!(mailbox_get, "mailbox-get");
mail_case!(mailbox_get_ids, "mailbox-get-ids");
mail_case!(mailbox_set, "mailbox-set");
mail_case!(mailbox_get_cross_tenant, "mailbox-get-cross-tenant");
mail_case!(mailbox_get_invalid, "mailbox-get-invalid");
mail_case!(mailbox_query_cross_tenant, "mailbox-query-cross-tenant");
mail_case!(mailbox_query_invalid, "mailbox-query-invalid");
mail_case!(mailbox_changes_cross_tenant, "mailbox-changes-cross-tenant");
mail_case!(mailbox_changes_invalid, "mailbox-changes-invalid");
mail_case!(
    mailbox_query_changes_cross_tenant,
    "mailbox-query-changes-cross-tenant"
);
mail_case!(
    mailbox_query_changes_invalid,
    "mailbox-query-changes-invalid"
);
mail_case!(mailbox_set_cross_tenant, "mailbox-set-cross-tenant");
mail_case!(mailbox_set_invalid, "mailbox-set-invalid");
mail_case!(mailbox_set_repeat, "mailbox-set-repeat");
mail_case!(mailbox_set_rollback, "mailbox-set-rollback");
mail_case!(thread_get_cross_tenant, "thread-get-cross-tenant");
mail_case!(thread_get_invalid, "thread-get-invalid");
mail_case!(thread_changes_cross_tenant, "thread-changes-cross-tenant");
mail_case!(thread_changes_invalid, "thread-changes-invalid");
mail_case!(search_snippet_cross_tenant, "search-snippet-cross-tenant");
mail_case!(search_snippet_invalid, "search-snippet-invalid");
mail_case!(core_echo, "core-echo");
mail_case!(core_echo_cross_tenant, "core-echo-cross-tenant");
mail_case!(core_echo_invalid, "core-echo-invalid");
mail_case!(blob_get_cross_tenant, "blob-get-cross-tenant");
mail_case!(blob_get_invalid, "blob-get-invalid");
mail_case!(blob_copy_cross_tenant, "blob-copy-cross-tenant");
mail_case!(blob_copy_invalid, "blob-copy-invalid");
mail_case!(blob_lookup_cross_tenant, "blob-lookup-cross-tenant");
mail_case!(blob_lookup_invalid, "blob-lookup-invalid");
mail_case!(jmap_session, "jmap-session");
mail_case!(jmap_session_configured, "jmap-session-configured");
mail_case!(jmap_session_purge_zero, "purge-zero");
mail_case!(jmap_session_purge_text_zero, "purge-text-zero");
mail_case!(jmap_session_purge_text_days, "purge-text-days");
mail_case!(jmap_session_purge_mailbox_off, "purge-mailbox-off");
mail_case!(jmap_session_purge_mailbox_days, "purge-mailbox-days");
mail_case!(jmap_session_purge_invalid, "purge-invalid");
mail_case!(jmap_session_purge_negative, "purge-negative");
mail_case!(jmap_session_purge_missing, "purge-missing");
mail_case!(jmap_session_purge_spam_invalid, "purge-spam-invalid");
mail_case!(jmap_session_native, "jmap-session-native");
mail_case!(jmap_session_cross_tenant, "jmap-session-cross-tenant");
mail_case!(jmap_session_invalid, "jmap-session-invalid");
mail_case!(jmap_upload, "jmap-upload");
mail_case!(jmap_session_native_owner, "jmap-session-native-owner");
mail_case!(jmap_download, "jmap-download");
mail_case!(jmap_upload_cross_tenant, "jmap-upload-cross-tenant");
mail_case!(jmap_upload_invalid, "jmap-upload-invalid");
mail_case!(jmap_upload_over_quota, "jmap-upload-over-quota");
mail_case!(jmap_upload_delegated, "jmap-upload-delegated");
mail_case!(jmap_session_admin, "jmap-session-admin");
mail_case!(jmap_download_range, "jmap-download-range");
mail_case!(jmap_download_invalid_range, "jmap-download-invalid-range");
mail_case!(jmap_download_not_modified, "jmap-download-not-modified");
mail_case!(jmap_download_cross_tenant, "jmap-download-cross-tenant");
mail_case!(jmap_download_invalid, "jmap-download-invalid");
mail_case!(jmap_download_delegated, "jmap-download-delegated");
mail_case!(jmap_download_filename, "jmap-download-filename");
mail_case!(jmap_attachment_token, "jmap-attachment-token");
mail_case!(
    jmap_attachment_token_cross_tenant,
    "jmap-attachment-token-cross-tenant"
);
mail_case!(
    jmap_attachment_token_invalid,
    "jmap-attachment-token-invalid"
);
mail_case!(
    jmap_attachment_token_duplicate_account,
    "jmap-attachment-token-duplicate-account"
);
mail_case!(
    jmap_attachment_token_duplicate_hash,
    "jmap-attachment-token-duplicate-hash"
);
mail_case!(
    jmap_attachment_token_escaped_duplicate_account,
    "jmap-attachment-token-escaped-duplicate-account"
);
mail_case!(
    jmap_attachment_token_escaped_duplicate_hash,
    "jmap-attachment-token-escaped-duplicate-hash"
);
mail_case!(
    jmap_attachment_token_policy_denied,
    "jmap-attachment-token-policy-denied"
);
mail_case!(
    jmap_attachment_token_browser,
    "jmap-attachment-token-browser"
);
mail_case!(mailbox_set_database_fault, "mailbox-set-database-fault");
mail_case!(mailbox_get_database_fault, "mailbox-get-database-fault");
mail_case!(identity_get, "identity-get");
mail_case!(identity_get_cross_tenant, "identity-get-cross-tenant");
mail_case!(identity_get_invalid, "identity-get-invalid");
mail_case!(identity_changes, "identity-changes");
mail_case!(
    identity_changes_cross_tenant,
    "identity-changes-cross-tenant"
);
mail_case!(identity_changes_invalid, "identity-changes-invalid");
mail_case!(identity_set, "identity-set");
mail_case!(identity_set_repeat, "identity-set-repeat");
mail_case!(identity_set_cross_tenant, "identity-set-cross-tenant");
mail_case!(identity_set_invalid, "identity-set-invalid");
mail_case!(identity_set_database_fault, "identity-set-database-fault");
mail_case!(mailbox_query, "mailbox-query");
mail_case!(mailbox_changes, "mailbox-changes");
mail_case!(mailbox_query_changes, "mailbox-query-changes");
mail_case!(thread_get, "thread-get");
mail_case!(thread_changes, "thread-changes");
mail_case!(search_snippet, "search-snippet");
mail_case!(blob_get, "blob-get");
mail_case!(blob_copy, "blob-copy");
mail_case!(blob_lookup, "blob-lookup");
mail_case!(blob_get_field_casing, "blob-get-field-casing");
mail_case!(mailbox_query_field_casing, "mailbox-query-field-casing");
mail_case!(
    jmap_session_delegated_send_as,
    "jmap-session-delegated-send-as"
);
mail_case!(jmap_session_delegated_read, "jmap-session-delegated-read");
