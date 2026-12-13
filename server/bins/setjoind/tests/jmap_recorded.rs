//! JMAP query, changes and keyword writes, including repeated requests.
use crate::jmap_email_oracle::mail_case;

mail_case!(email_changes, "email-changes");
mail_case!(email_changes_cross_tenant, "email-changes-cross-tenant");
mail_case!(
    email_changes_malformed_state,
    "email-changes-malformed-state"
);
mail_case!(email_changes_state_ahead, "email-changes-state-ahead");
mail_case!(inbox_list, "inbox-list");
mail_case!(inbox_list_cross_tenant, "inbox-list-cross-tenant");
mail_case!(inbox_list_invalid_limit, "inbox-list-invalid-limit");
mail_case!(mark_read, "mark-read");
mail_case!(mark_read_cross_tenant, "mark-read-cross-tenant");
mail_case!(mark_read_invalid_seen, "mark-read-invalid-seen");
mail_case!(mark_read_repeat, "mark-read-repeat");
mail_case!(email_query_text, "email-query-text");
mail_case!(email_query_combined_filter, "email-query-combined-filter");
mail_case!(email_query_cross_tenant, "email-query-cross-tenant");
mail_case!(email_query_foreign_tag, "email-query-foreign-tag");
mail_case!(email_query_clamped_paging, "email-query-clamped-paging");
mail_case!(email_query_bad_date, "email-query-bad-date");
mail_case!(email_set_update_flag, "email-set-update-flag");
mail_case!(email_set_update_repeat, "email-set-update-repeat");
mail_case!(email_set_move_label, "email-set-move-label");
mail_case!(email_set_destroy, "email-set-destroy");
mail_case!(email_set_cross_tenant, "email-set-cross-tenant");
mail_case!(email_set_foreign_tag, "email-set-foreign-tag");
mail_case!(email_set_invalid_keyword, "email-set-invalid-keyword");
mail_case!(email_set_destroy_malformed, "email-set-destroy-malformed");
