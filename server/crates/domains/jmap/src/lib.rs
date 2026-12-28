#![forbid(unsafe_code)]
pub mod blob;
pub mod blob_copy_quota_guard;
pub mod blob_upload_rate_guard;
pub mod connections;
pub mod eas_foldersync_cursor_guard;
pub mod email_batch;
pub mod email_changes;
pub mod email_get;
pub mod email_import_mime_cap_guard;
pub mod email_list;
pub mod email_query;
pub mod email_query_budget_guard;
pub mod email_query_sort_cap_guard;
pub mod email_set;
pub mod email_set_batch_cap_guard;
pub mod event_source_cap_guard;
pub mod failure;
pub mod http;
pub mod http_blob;
pub mod identity;
pub mod jmap_batch_limits_guard;
pub mod jmap_blob_copy_cap_guard;
pub mod jmap_blob_copy_quota_guard;
pub mod jmap_email_destroy_hold_guard;
pub mod jmap_email_import_cap_guard;
pub mod jmap_email_parse_cap_guard;
pub mod jmap_email_query_sort_cap_guard;
pub mod jmap_email_submission_cap_guard;
pub mod jmap_identity_set_pin_guard;
pub mod jmap_mailbox_destroy_hold_guard;
pub mod jmap_mailbox_set_acl_guard;
pub mod jmap_push_subscription_cap_guard;
pub mod jmap_push_subscription_pin_guard;
pub mod jmap_query_changes_cap_guard;
pub mod jmap_submission_undo_guard;
pub mod jmap_submission_undo_ttl_guard;
pub mod jmap_vacation_reply_cap_guard;
pub mod mail_task;
pub mod mailbox;
pub mod mailbox_import_quota_guard;
pub mod mailbox_set;
pub mod mailbox_set_acl_guard;
pub mod messages;
#[path = "../../mail/src/my_day.rs"]
pub mod my_day;
pub mod notification_a11y;
pub mod notification_preference_guard;
#[path = "../../mail/src/org_templates.rs"]
pub mod org_templates;
pub mod ports;
pub mod push_state;
pub mod push_sub_pin_guard;
pub mod push_sub_url_pin_guard;
pub mod runtime_guard_chain;
pub mod search_snippet_cap_guard;
pub mod session;
pub mod set_seen;
pub mod sql;
pub mod submission;
pub mod submission_rate_guard;
pub mod submission_undo_window_guard;
pub mod sync_hub;
pub mod thread_changes_cap_guard;
pub mod vacation_response_guard;

pub use email_batch::{email_batch, nudge_dismiss, read_paged, BatchOp, EmailBatch, Paged};
pub use email_changes::{email_changes, ChangesError};
pub use email_get::{email_get, EmailGet, GetOutcome};
pub use email_list::{query_email_list, EmailListPage, EmailListQuery, Focus};
pub use email_query::query_email;
pub use email_set::{
    decode_owned_blob_set, email_set, email_set_batch, snooze_message, EmailSet, SetBatch,
    SetBatchOutcome, SetOutcome, SetPhase, SnoozeOutcome,
};
pub use failure::{classify as classify_failure, Failure};
pub use set_seen::{
    lookup_set_seen, set_message_seen, set_message_seen_empty, EmptySeen, OperationLookup,
    SeenEffect, SetSeenReply,
};
pub use setjoin_authz::principals::TxFactory;
pub use sql::SQL_CONTRACTS;

pub use ports::{Body, BoxError, RequestContext};
pub type BoxFuture<T> = ports::BoxFuture<'static, T>;
use setjoin_http_wire::problem;
