//! Message actions through the HTTP gateway.
use crate::jmap_email_oracle::mail_case;

mail_case!(focus_success, "focus-success");
mail_case!(focus_focused, "focus-focused");
mail_case!(focus_repeat, "focus-repeat");
mail_case!(focus_body_quirks, "focus-body-quirks");
mail_case!(focus_cross_tenant, "focus-cross-tenant");
mail_case!(focus_invalid_id, "focus-invalid-id");
mail_case!(focus_invalid_body, "focus-invalid-body");
mail_case!(download_success, "download-success");
mail_case!(download_cross_tenant, "download-cross-tenant");
mail_case!(download_invalid_id, "download-invalid-id");
mail_case!(download_large, "download-large");
mail_case!(download_no_blob, "download-no-blob");
mail_case!(zip_success, "zip-success");
mail_case!(zip_large, "zip-large");
mail_case!(zip_cross_tenant, "zip-cross-tenant");
mail_case!(zip_invalid_id, "zip-invalid-id");
mail_case!(zip_none, "zip-none");
mail_case!(unsubscribe_mailto, "unsubscribe-mailto");
mail_case!(unsubscribe_audit_full, "unsubscribe-audit-full");
mail_case!(unsubscribe_post_failed, "unsubscribe-post-failed");
mail_case!(unsubscribe_private_url, "unsubscribe-private-url");
mail_case!(unsubscribe_bad_header, "unsubscribe-bad-header");
mail_case!(unsubscribe_no_header, "unsubscribe-no-header");
mail_case!(unsubscribe_cross_tenant, "unsubscribe-cross-tenant");
mail_case!(unsubscribe_invalid_id, "unsubscribe-invalid-id");
