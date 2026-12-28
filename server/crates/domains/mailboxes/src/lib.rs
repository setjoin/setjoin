//! Mailboxes and migration (F05): mailboxes slice.
//!
//! Foundation dependencies only. The actor and mailbox come from sealed
//! principals (`AdminPrincipal` / `AdminPermissionProof` / `UserPrincipal`);
//! request ids name targets but never grant authority. Permissions and domain
//! scope are resolved live from governed grants. Responses render in
//! `encoding/json` field order, HTML-escaped, with the trailing newline of Go's
//! `Encoder`.
#![forbid(unsafe_code)]
pub mod account_switch_guard;
pub mod archive_mailbox_policy;
pub mod archive_move_quota_guard;
pub mod archive_quota_tier_guard;
pub mod archive_retention_hold_guard;
pub mod auto_archive_move_guard;
pub mod auto_forward_gate;
pub mod auto_forward_loop_guard;
#[path = "../../mail/src/classic_directory_calendar.rs"]
pub mod classic_directory_calendar;
#[path = "../../mail/src/classic_sync.rs"]
pub mod classic_sync;
pub mod cutover_preflight;
pub mod cutover_receipt;
pub mod cutover_reconcile;
pub mod delegate_calendar_acl_guard;
pub mod delegate_inbox_guard;
pub mod delegate_send_audit;
pub mod delegate_send_on_behalf_guard;
pub mod delegate_send_policy;
pub mod delegate_sent_items_guard;
pub mod delegation_drift_diff;
pub mod distribution_group;
pub mod exchange;
pub mod exchange_artifact;
pub mod exchange_claim;
pub mod exchange_estate_facts;
pub mod exchange_mailbox_facade;
pub mod folder_acl_inherit_guard;
pub mod folder_permission_cap_guard;
pub mod import_export;
pub mod inbox_quota_warn_guard;
pub mod inbox_rule_quota;
pub mod journal_envelope_integ;
pub mod lifecycle;
pub mod mailbox_alias_collision_guard;
pub mod mailbox_alias_limit_guard;
pub mod mailbox_alias_limit_pin_guard;
pub mod mailbox_delegate_acl_cap_guard;
pub mod mailbox_delegate_audit_pin_guard;
pub mod mailbox_delegate_sendas_cap_guard;
pub mod mailbox_folder_acl_inherit_guard;
pub mod mailbox_imap_folder_depth_guard;
pub mod mailbox_inbox_rule_cap_guard;
pub mod mailbox_inbox_rule_quota_guard;
pub mod mailbox_move_guard;
pub mod mailbox_move_plan;
pub mod mailbox_oof_external_ban_guard;
pub mod mailbox_oof_external_cap_guard;
pub mod mailbox_pop_access_ban_guard;
pub mod mailbox_quota;
pub mod mailbox_quota_warn_guard;
pub mod mailbox_quota_warning_pin_guard;
pub mod mailbox_retention_hold_pin_guard;
pub mod mailbox_retention_tag_cap_guard;
pub mod mailbox_retention_tag_floor_guard;
pub mod mailbox_send_as_audit_guard;
pub mod mailbox_shared_quota_cap_guard;
pub mod mailbox_shared_send_on_behalf_guard;
pub mod mailboxes;
pub mod migration;
pub mod migration_batch_scheduler;
pub mod migration_preflight;
pub mod migration_shadow;
pub mod move_throttle_budget;
pub mod oab_v4;
pub mod online_archive;
pub mod oof_engine;
pub mod oof_external_scope_guard;
pub mod oof_forward_conflict_guard;
pub mod oof_reply_loop_guard;
pub mod oof_reply_rate_cap_guard;
pub mod oof_schedule_window_guard;
pub mod oof_suppression_ledger;
pub mod permission_migrator;
pub mod pf_pst_migrator;
pub mod pop3_retr_budget_guard;
pub mod shared_inbox_rule_cap_guard;
pub use setjoin_mime as mimeutil;
pub mod private_policy;
pub mod pst_header;
pub mod pst_import_batch_guard;
pub mod pst_import_manifest;
pub mod public_folder_acl_depth_guard;
pub mod public_folder_post_rate_guard;
pub mod public_folder_quota_guard;
pub mod recoverable_items;
pub mod recoverable_items_quota_guard;
pub mod recoverable_purges_cap_guard;
pub mod recoverable_quota_guard;
pub mod recoverable_quotas_guard;
pub mod recovery_deleted_items;
pub mod retention_archive_move_guard;
pub mod retention_tag_apply_guard;
pub mod retention_tag_assign;
pub mod retention_tag_guard;
pub mod send_grant_revoke_fence;
pub mod send_limit_velocity_guard;
pub mod send_quota_window;
pub mod send_recipient_quota;
pub mod sent_copy_choice;
pub mod sent_copy_policy;
pub mod shared_archive_quota_guard;
pub mod shared_audit_delegate_guard;
pub mod shared_automap_guard;
pub mod shared_delegation_depth_guard;
pub mod shared_mailbox_automap;
pub mod shared_offline;
pub mod shared_send_on_behalf_guard;
pub mod shared_sendas_policy;
pub mod shared_sendas_policy_guard;
pub mod sql;
#[path = "../../mail/src/standard_client_mail.rs"]
pub mod standard_client_mail;
pub mod three_way_reconcile;
pub mod transport_rule_budget;
pub mod write_fence;
pub mod ziparchive;
pub use sql::SQL_CONTRACTS;

use serde_json::json;
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::CommandEnvelope,
    ids::{ActorId, Digest, Generation, OperationId},
};
use setjoin_pg::{CommandOutcome, Rejection, Row, StatementFailure};
use sha2::{Digest as _, Sha256};

pub const FAMILY: &str = "F05";

/// Go's `admin.ConsoleScopes[ConsoleMail]`, in registration order
/// (`requireMailPerm`, any-of).
pub const MAIL_CONSOLE: [&str; 5] = [
    "domains.read",
    "queue.read",
    "reports.read",
    "mail.pipeline",
    "mail.security",
];
pub const USERS_CREATE: [&str; 1] = ["users.create"];
pub const USERS_DELETE: [&str; 1] = ["users.delete"];
pub const MAIL_EXPORT: [&str; 1] = ["mail.export"];

pub(crate) fn invalid() -> StatementFailure {
    StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid mailboxes result".into(),
    }
}

pub(crate) fn deadline() -> std::time::Instant {
    std::time::Instant::now() + std::time::Duration::from_secs(30)
}

pub(crate) fn envelope(
    actor: ActorId,
    generation: Generation,
    operation: [u8; 16],
    payload: &str,
) -> CommandEnvelope<()> {
    CommandEnvelope {
        operation: OperationId(operation),
        authority: AuthorityKey {
            actor,
            scope: ResourceScope::User(actor),
            generation,
        },
        binding: setjoin_db::lifecycle::accepted_contract(),
        payload_digest: Digest(Sha256::digest(payload.as_bytes()).into()),
        command: (),
    }
}

/// Go writes the same durable console-denial audit row, best effort.
pub async fn console_denied(
    factory: &TxFactory,
    user: &UserPrincipal,
    path: &str,
    permission: &str,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let before = json!({
        "actor": user.audit_meta().email,
        "target": path,
        "missingPermission": permission
    })
    .to_string();
    let env = envelope(user.user(), user.generation(), operation, &before);
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::CONSOLE_DENIED,
            &[&before, &path],
            |rows| {
                if rows.len() == 1 {
                    Ok(())
                } else {
                    Err(invalid())
                }
            },
        )
        .await
}

/// A refusal decided by a reducer, carried through the executor as a rolled-back body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub status: u16,
    pub detail: String,
}
pub fn problem_of(error: &Rejection<StatementFailure>) -> Option<Problem> {
    let (Rejection::Statement(e) | Rejection::Body(e)) = error else {
        return None;
    };
    if e.sqlstate.is_some() {
        return None;
    }
    let v: serde_json::Value = serde_json::from_str(&e.message).ok()?;
    Some(Problem {
        status: v["status"].as_u64()? as u16,
        detail: v["detail"].as_str()?.to_owned(),
    })
}

/// encoding/json HTML escaping of an already rendered document.
pub(crate) fn s(text: &str) -> String {
    serde_json::to_string(text).expect("string")
}
pub(crate) fn done(text: String) -> String {
    text + "\n"
}
pub fn first_bool(rows: &[Row]) -> Result<bool, StatementFailure> {
    rows.first()
        .and_then(|r| r.try_get::<_, bool>(0).ok())
        .ok_or_else(invalid)
}
