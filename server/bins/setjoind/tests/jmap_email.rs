//! Message retrieval, recovery, purge and bundled views.
use crate::jmap_email_oracle::mail_case;

mail_case!(email_get, "email-get");
mail_case!(
    email_get_properties_not_found,
    "email-get-properties-not-found"
);
mail_case!(email_get_cross_tenant, "email-get-cross-tenant");
mail_case!(email_get_foreign_message, "email-get-foreign-message");
mail_case!(email_get_malformed_ids, "email-get-malformed-ids");
mail_case!(email_deleted_query, "email-deleted-query");
mail_case!(
    email_deleted_query_cross_tenant,
    "email-deleted-query-cross-tenant"
);
mail_case!(email_deleted_query_clamped, "email-deleted-query-clamped");
mail_case!(email_bundles, "email-bundles");
mail_case!(email_bundles_cross_tenant, "email-bundles-cross-tenant");
mail_case!(email_bundles_clamped, "email-bundles-clamped");
mail_case!(email_recover, "email-recover");
mail_case!(email_recover_repeat, "email-recover-repeat");
mail_case!(email_recover_cross_tenant, "email-recover-cross-tenant");
mail_case!(
    email_recover_foreign_message,
    "email-recover-foreign-message"
);
mail_case!(email_recover_malformed, "email-recover-malformed");
mail_case!(email_purge, "email-purge");
mail_case!(email_purge_repeat, "email-purge-repeat");
mail_case!(email_purge_cross_tenant, "email-purge-cross-tenant");
mail_case!(email_purge_foreign_message, "email-purge-foreign-message");
mail_case!(email_purge_malformed, "email-purge-malformed");
mail_case!(email_nudges, "email-nudges");
mail_case!(email_nudges_cross_tenant, "email-nudges-cross-tenant");
mail_case!(email_nudges_clamped, "email-nudges-clamped");
mail_case!(email_nudges_later_page, "email-nudges-later-page");
mail_case!(email_nudge_dismiss, "email-nudge-dismiss");
mail_case!(email_nudge_dismiss_repeat, "email-nudge-dismiss-repeat");
mail_case!(
    email_nudge_dismiss_preserves_preferences,
    "email-nudge-dismiss-preserves-preferences"
);
mail_case!(
    email_nudge_dismiss_cross_tenant,
    "email-nudge-dismiss-cross-tenant"
);
mail_case!(
    email_nudge_dismiss_empty_thread,
    "email-nudge-dismiss-empty-thread"
);
mail_case!(
    email_recovery_receipt_disabled,
    "email-recovery-receipt-disabled"
);
mail_case!(
    email_recovery_receipt_cross_tenant,
    "email-recovery-receipt-cross-tenant"
);
mail_case!(
    email_recovery_receipt_invalid,
    "email-recovery-receipt-invalid"
);
