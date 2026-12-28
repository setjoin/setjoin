//! Devices (F07): MDM/lockdown (#310), MAM (#311) and offline governance (#312).
//! The gateway hosts the qualified HTTP adapters and dormant MDM observer.
//!
//! Foundation dependencies only. The actor and mailbox come from sealed
//! principals; path ids name targets but never grant authority. Permissions and
//! the domain scope are resolved live from the governed grants via
//! `AdminPrincipal` / `AdminPermissionProof`.
#![forbid(unsafe_code)]
pub mod abq_quarantine_plan;
pub mod activesync_cert_pinning;
pub mod client_version_policy;
pub mod device_presence_link;
pub mod device_sync_guard;
pub mod eas_app_allowlist_guard;
pub mod eas_attach_policy;
pub mod eas_attachment_fetch_cap_guard;
pub mod eas_attachment_fetch_guard;
pub mod eas_autodi_pox_host_pin_guard;
pub mod eas_autodi_redirect_cap_guard;
pub mod eas_autodi_redirect_guard;
pub mod eas_autodi_xml_depth_guard;
pub mod eas_calendar_attendee_cap_guard;
pub mod eas_calendar_sync_cap;
pub mod eas_cert_enroll_guard;
pub mod eas_contacts_sync_cap;
pub mod eas_fetch_item_body_cap_guard;
pub mod eas_folder_sync_cap;
pub mod eas_folder_sync_cap_guard;
pub mod eas_folder_sync_depth_cap_guard;
pub mod eas_get_attach_cap_guard;
pub mod eas_item_estimate_cap_guard;
pub mod eas_item_ops_cap_guard;
pub mod eas_item_ops_export_cap_guard;
pub mod eas_itemops_move_cap_guard;
pub mod eas_mail_sync_window_guard;
pub mod eas_meeting_resp_cap_guard;
pub mod eas_mime_trunc_guard;
pub mod eas_move_items_cap_guard;
pub mod eas_oof_schedule_cap_guard;
pub mod eas_oof_schedule_guard;
pub mod eas_oof_settings_guard;
pub mod eas_partnership_wipe_engine;
pub mod eas_ping_backoff_guard;
pub mod eas_ping_heartbeat_cap_guard;
pub mod eas_ping_heartbeat_guard;
pub mod eas_policy_ack_guard;
pub mod eas_policykey_guard;
pub mod eas_provision_nonce;
pub mod eas_provision_wipe_ack_guard;
pub mod eas_resolve_recipients_guard;
pub mod eas_search_query_cap_guard;
pub mod eas_sendmail_cap_guard;
pub mod eas_settings_dev_info_guard;
pub mod eas_smart_fwd_loop_cap_guard;
pub mod eas_smart_reply_cap_guard;
pub mod eas_smartforward_mime_guard;
pub mod eas_sync_folder_cap;
pub mod eas_sync_heart_beat_cap_guard;
pub mod eas_sync_window_cap_guard;
pub mod eas_sync_window_guard;
pub mod eas_task_sync_cap;
pub mod eas_validate_cert_cap_guard;
pub mod eas_wbxml_depth_guard;
pub mod eas_wipe_command_guard;
pub mod eas_wipe_proof_guard;
pub mod exchange_mobile_policy;
pub mod input;
pub mod lockdown;
pub mod mam;
pub mod mdm;
pub mod mdm_compliance_eval;
pub mod offline;
pub mod remote_wipe_ledger;
pub mod sql;
pub use sql::SQL_CONTRACTS;

use serde_json::json;
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::CommandEnvelope,
    ids::{ActorId, Digest, Generation, OperationId},
};
use setjoin_pg::{CommandOutcome, StatementFailure};
use sha2::{Digest as _, Sha256};

pub const FAMILY: &str = "F07";

/// `permissions.PermMAMRead` / `PermMAMWrite`: the MAM console grants that also
/// gate the MDM and device-lockdown routes.
pub const MAM_READ: [&str; 1] = ["mam.read"];
pub const MAM_WRITE: [&str; 1] = ["mam.write"];

pub(crate) fn invalid() -> StatementFailure {
    StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid devices result".into(),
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

/// encoding/json HTML escaping of an already rendered document.
pub(crate) fn s(text: &str) -> String {
    serde_json::to_string(text).expect("string")
}
pub(crate) fn done(text: String) -> String {
    text + "\n"
}
pub(crate) fn opt(v: &Option<String>) -> Option<String> {
    v.as_deref().map(s)
}
