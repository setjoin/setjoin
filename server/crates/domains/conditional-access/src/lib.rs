//! Conditional access (F03): policies, named locations, authentication strengths, templates,
//! simulation and import/export routes, and the policy document model. Foundation
//! dependencies only (`authz`, `contracts`, `db`, `pg`, `sql-catalog`) and no other family
//! crate. See DOX.md for the two-slice map and per-slice contracts.
//!
//! Authority comes from sealed principals (`UserPrincipal`, `AdminPermissionProof`) minted by
//! `TxFactory`; path ids, query strings and bodies name targets but never grant authority.
//! Responses render in `encoding/json` field order (structs) or sorted key order (maps),
//! HTML-escaped, with the trailing newline of Go's `Encoder`.
#![forbid(unsafe_code)]
pub mod admin_applicability;
pub mod ai_assist;
pub mod ca_browser_persistence_ttl_guard;
pub mod ca_country_geo_block_guard;
pub mod ca_device_compliance_floor_guard;
pub mod ca_device_trust_floor_guard;
pub mod ca_geo_impossible_travel_guard;
pub mod ca_impossible_travel_cap_guard;
pub mod ca_legacy_auth_block_guard;
pub mod ca_legacy_proto_block_guard;
pub mod ca_named_app_exclude_guard;
pub mod ca_named_location_cidr_guard;
pub mod ca_risky_country_block_guard;
pub mod ca_session_risk_stepup_guard;
pub mod ca_session_signin_freq_guard;
pub mod ca_token_binding_pop_guard;
pub mod ca_token_lifetime_cap_guard;
pub mod ca_token_replay_jti_guard;
mod cmd;
pub mod collab_authz_matrix;
pub mod collab_evidence_ledger;
pub mod collab_pilot_gate;
pub mod compliant_device_grace_guard;
pub mod console;
pub mod continuous_access_eval_guard;
pub mod device_cert_pin_guard;
pub mod device_trust_floor_guard;
pub mod dm_migration_boundary;
pub mod exchange;
pub mod exchange_auth_revocation;
pub mod extension_approval;
pub mod first_round_candidate_audit;
pub mod impossible_travel_guard;
pub mod ip_geo_fence_guard;
pub mod j02_candidate_audit;
pub mod legacy_auth_block_guard;
pub mod location_named_range_guard;
pub mod locations;
pub mod mam_policy_floor_guard;
pub mod offline_posture_guard;
pub mod outlook_addin_guard;
pub mod platform_comparison;
pub mod policies;
pub mod policy;
pub mod risk;
pub mod risk_score_policy_guard;
pub mod risk_signin_stepup_guard;
pub mod rolling_candidate_audit;
pub mod session_lifetime_cap_guard;
pub mod signin_freq_window_guard;
pub mod sql;
pub mod strengths;
pub mod token_binding_ip_shift_guard;
pub mod token_protect_pop_guard;
pub mod web_collab_pilot;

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

pub const FAMILY: &str = "F03";

/// `requireCAPolicyRead` (`RequirePermAudited(access.policy_read)`).
pub const POLICY_READ: [&str; 1] = ["access.policy_read"];
/// `requireCAPolicyWrite` (`RequirePermAudited(access.policy_write)`).
pub const POLICY_WRITE: [&str; 1] = ["access.policy_write"];

pub(crate) fn invalid() -> StatementFailure {
    StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid conditional access result".into(),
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

pub fn s(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_else(|_| "\"\"".into())
}

/// Go's `Encoder` output: escaped, with the trailing newline.
pub fn done(text: String) -> String {
    text + "\n"
}
