//! Token-authenticated Office reducer boundary, version handoffs and offline recovery.
#![forbid(unsafe_code)]

pub mod coauthor;
pub mod com_addin;
pub mod com_vsto_boundary;
pub mod craft_sidecar_catalog;
pub mod desktop_handoff;
pub mod docx_caption_xref;
pub mod docx_cjk_pagination;
pub mod docx_coedit_session;
pub mod docx_complex_objects;
pub mod docx_contract_pdf_gate;
pub mod docx_drive_handoff_guard;
pub mod docx_exchange;
pub mod docx_handoff;
pub mod docx_mail_merge_batch;
pub mod docx_mail_merge_plan;
pub mod docx_mail_merge_preview;
pub mod docx_notes_bibliography;
pub mod docx_review_merge;
pub mod docx_review_relay;
pub mod docx_roundtrip;
pub mod docx_style_structure;
pub mod docx_table_pagination;
pub mod docx_toc_outline;
pub mod external_editor;
pub mod native_macro_replay;
pub mod office_a11y_keymap;
pub mod office_addon_inventory;
pub mod office_compat_oracle;
pub mod office_history_restore;
pub mod office_js_caps;
pub mod office_js_sample;
pub mod office_offline_journal;
pub mod offline;
pub mod ooxml_roundtrip;
pub mod pdf_envelope_encryption;
pub mod pdf_oracle_harness;
pub mod pdf_sidecar;
pub mod pdf_wasm_viewport;
pub mod pdf_wasm_viewport_host;
pub mod pdfset_envelope_redaction_guard;
pub mod pptx_3d_transition;
pub mod pptx_animation_timeline;
pub mod pptx_basic_transition;
pub mod pptx_coauthor_policy;
pub mod pptx_compat_365;
pub mod pptx_complex_transition;
pub mod pptx_drive_handoff_guard;
pub mod pptx_handoff;
pub mod pptx_mask_transition;
pub mod pptx_master;
pub mod pptx_media_trim;
pub mod pptx_morph_transition;
pub mod pptx_playback;
pub mod pptx_remote_present;
pub mod pptx_roundtrip;
pub mod pptx_slide_objects;
pub mod pptx_transition_timing;
pub mod pptx_zoom_nav;
pub mod sidecar_admin_policy;
pub mod sql;
pub mod vba_macro_audit;
pub mod version_relay;
pub mod vsto_runtime;
pub mod xlsx_array_stack;
pub mod xlsx_automation_review;
pub mod xlsx_calc_mode;
pub mod xlsx_coauthor_policy;
pub mod xlsx_cross_sheet_recalc;
pub mod xlsx_cube_verify;
pub mod xlsx_data_model_policy;
pub mod xlsx_date_workday_verify;
pub mod xlsx_db_funcs_verify;
pub mod xlsx_drive_handoff_guard;
pub mod xlsx_eng_base_verify;
pub mod xlsx_eng_complex_verify;
pub mod xlsx_entity_fields;
pub mod xlsx_exchange;
pub mod xlsx_external_refresh;
pub mod xlsx_filter_sort;
pub mod xlsx_fin_bonds_verify;
pub mod xlsx_fin_cashflow_verify;
pub mod xlsx_fin_depr_verify;
pub mod xlsx_handoff;
pub mod xlsx_info_funcs_verify;
pub mod xlsx_lambda_eval;
pub mod xlsx_legacy_stats_verify;
pub mod xlsx_logic_error_verify;
pub mod xlsx_lookup_verify;
pub mod xlsx_m365_compat;
pub mod xlsx_m365_text_stats;
pub mod xlsx_math_bounds_verify;
pub mod xlsx_math_matrix_verify;
pub mod xlsx_math_sum_verify;
pub mod xlsx_math_trig_verify;
pub mod xlsx_pivot_chart_bind;
pub mod xlsx_pivot_refresh;
pub mod xlsx_print_area;
pub mod xlsx_rand_sequence;
pub mod xlsx_roundtrip;
pub mod xlsx_scale_limits;
pub mod xlsx_spill_recovery;
pub mod xlsx_stat_cont_verify;
pub mod xlsx_stat_desc_verify;
pub mod xlsx_stat_discrete_verify;
pub mod xlsx_stat_forecast_verify;
pub mod xlsx_stat_spread_verify;
pub mod xlsx_stat_tests_verify;
pub mod xlsx_table_validation;
pub mod xlsx_text_dbcs_verify;
pub mod xlsx_text_format_verify;
pub mod xlsx_web_func_policy;
pub mod xlsx_what_if_verify;
pub use sql::SQL_CONTRACTS;

#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod docx_fixture;
#[cfg(test)]
#[path = "../tests/support/deck.rs"]
mod pptx_fixture;

use serde_json::Value;
use setjoin_authz::principals::{AdminPermissionProof, TxFactory, UserPrincipal};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::CommandEnvelope,
    ids::{ActorId, Digest, Generation, OperationId},
};
use setjoin_pg::{CommandOutcome, ReadWrite, Rejection, Row, StatementFailure, UserTx};
use sha2::{Digest as _, Sha256};

pub fn token_hash(token: &str) -> String {
    format!("{:x}", Sha256::digest(token))
}

pub fn token_hash_bytes(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// Immutable result of the credential-checking reducer. Only this module can
/// mint a launch authority; request JSON can never construct one.
pub struct Launch(Value);
impl std::ops::Deref for Launch {
    type Target = Value;
    fn deref(&self) -> &Value {
        &self.0
    }
}
impl Launch {
    pub fn actor_user_id(&self) -> Option<ActorId> {
        self.0["actorUserId"]
            .as_i64()
            .and_then(|id| ActorId::new(id).ok())
    }

    // Unknown modes must never fall back to space-wide registration.
    fn chunk_acl(&self) -> Option<(bool, i64)> {
        let epoch = self["aclEpoch"].as_i64().filter(|n| *n >= 0)?;
        match self["aclMode"].as_str()? {
            "acl" => Some((true, epoch)),
            "legacy" | "shadow" => Some((false, epoch)),
            _ => None,
        }
    }
}

fn invalid() -> StatementFailure {
    StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid Office authority".into(),
    }
}

fn deadline() -> std::time::Instant {
    std::time::Instant::now() + std::time::Duration::from_secs(30)
}

fn user_envelope(
    actor: ActorId,
    generation: Generation,
    operation: [u8; 16],
) -> CommandEnvelope<()> {
    CommandEnvelope {
        operation: OperationId(operation),
        authority: AuthorityKey {
            actor,
            scope: ResourceScope::User(actor),
            generation,
        },
        binding: setjoin_db::lifecycle::accepted_contract(),
        payload_digest: Digest([0; 32]),
        command: (),
    }
}

fn decode(rows: &[Row]) -> Result<Value, StatementFailure> {
    let [row] = rows else { return Err(invalid()) };
    let raw: &str = row.try_get(0).map_err(|_| invalid())?;
    serde_json::from_str(raw).map_err(|_| invalid())
}

// Registration holds the space row FOR SHARE. A Drive-level duplicate
// neither advances this sequence nor consumes the staged upload claims.
async fn change_seq(
    tx: &mut UserTx<ReadWrite>,
    actor: ActorId,
    launch: &str,
) -> Result<i64, StatementFailure> {
    let rows = tx
        .query_contract(&sql::DOCX_CHANGE_SEQ, &[&actor.get(), &launch])
        .await?;
    rows.first()
        .ok_or_else(invalid)?
        .try_get(0)
        .map_err(|_| invalid())
}

// Only an acknowledged, explicitly requested rollback can reveal the
// earlier commit. A lost connection while rolling back stays Unknown.
fn finish_save<T>(
    outcome: CommandOutcome<T, StatementFailure>,
    replay: Option<T>,
) -> CommandOutcome<T, StatementFailure> {
    match (outcome, replay) {
        (CommandOutcome::RolledBack(Rejection::Body(_)), Some(receipt)) => {
            CommandOutcome::Committed(receipt)
        }
        (other, _) => other,
    }
}

pub async fn wopi_enabled(factory: &TxFactory) -> Result<bool, StatementFailure> {
    let rows = factory
        .run_public_read_contract(&sql::WOPI_ENABLED, &[])
        .await?;
    Ok(rows.first().is_some_and(|r| r.get(0)))
}

/// The opaque launch bearer is the reducer's credential; a URL supplies only
/// the target file. The reducer repeats live membership, launch and fence checks.
pub async fn projection(
    factory: &TxFactory,
    file: i64,
    token: &str,
) -> Result<Launch, StatementFailure> {
    let hash = token_hash(token);
    let rows = factory
        .run_public_read_contract(&sql::WOPI_FILE_QUERY, &[&file, &hash])
        .await?;
    decode(&rows).map(Launch)
}

pub async fn callback_allowed(
    factory: &TxFactory,
    p: &Launch,
    token: &str,
) -> Result<bool, StatementFailure> {
    let launch = p["launchId"].as_str().unwrap_or("");
    let hash = token_hash(token);
    Ok(factory
        .run_public_read_contract(&sql::WOPI_CALLBACK_ALLOWED, &[&launch, &hash])
        .await?[0]
        .get(0))
}

#[allow(clippy::too_many_arguments)]
pub async fn lock(
    factory: &TxFactory,
    user: &UserPrincipal,
    p: &Launch,
    token: &str,
    operation: &str,
    value: &str,
    old: Option<&str>,
    id: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    if p.actor_user_id() != Some(user.user()) {
        return CommandOutcome::RolledBack(Rejection::Body(invalid()));
    }
    let launch = p["launchId"].as_str().unwrap_or("");
    let hash = token_hash(token);
    let env = user_envelope(user.user(), user.generation(), id);
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::WOPI_LOCK_APPLY,
            &[&launch, &hash, &operation, &value, &old],
            |rows| decode(&rows),
        )
        .await
}

/// Match Go's chunk transaction: authorize and lock, promote, register through
/// the existing reducer, then commit. No canonical compensation after Unknown.
pub async fn commit_chunk<F, Fut>(
    factory: &TxFactory,
    user: &UserPrincipal,
    p: &Launch,
    sha: &str,
    size: i32,
    id: [u8; 16],
    promote: F,
) -> CommandOutcome<(), StatementFailure>
where
    F: FnOnce(String) -> Fut + Send,
    Fut: std::future::Future<Output = Result<(), StatementFailure>> + Send,
{
    // Promotion precedes registration and cannot be rolled back by the reducer.
    if p.actor_user_id() != Some(user.user())
        || p["canWrite"] != true
        || !(1..=4 * 1024 * 1024).contains(&size)
        || sha.len() != 64
        || !sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return CommandOutcome::RolledBack(Rejection::Body(invalid()));
    }
    let (Some(space), Some(node), Some((acl, epoch))) = (
        p["spaceId"].as_i64().filter(|n| *n > 0),
        p["fileNodeId"].as_i64().filter(|n| *n > 0),
        p.chunk_acl(),
    ) else {
        return CommandOutcome::RolledBack(Rejection::Body(invalid()));
    };
    let actor = user.user().get();
    let env = user_envelope(user.user(), user.generation(), id);
    factory
        .run_user_effect_write(user, &env, deadline(), async move |tx| {
            let scope: String = if acl {
                let rows = tx
                    .query_contract(&sql::CHUNK_SCOPE_ACL, &[&actor, &space, &node, &epoch])
                    .await?;
                rows.first().ok_or_else(invalid)?.get(0)
            } else {
                tx.query_contract(&sql::CHUNK_UPLOAD_REQUIRE, &[&actor, &space])
                    .await?[0]
                    .get(0)
            };
            tx.query_contract(&sql::CHUNK_ADVISORY_LOCK, &[&scope, &sha])
                .await?;
            promote(format!("drive/{scope}/{sha}")).await?;
            if acl {
                tx.query_contract(
                    &sql::CHUNK_REGISTER_BOUND,
                    &[&actor, &space, &node, &epoch, &sha, &size],
                )
                .await?;
            } else {
                tx.query_contract(&sql::CHUNK_REGISTER, &[&actor, &space, &sha, &size])
                    .await?;
            }
            Ok(())
        })
        .await
}

pub struct Save<'a> {
    pub token: &'a str,
    pub key: &'a str,
    pub sha: &'a str,
    pub size: i64,
    pub manifest: &'a str,
    pub lock: Option<String>,
}

pub async fn save(
    factory: &TxFactory,
    user: &UserPrincipal,
    p: &Launch,
    s: Save<'_>,
    id: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    if p.actor_user_id() != Some(user.user()) {
        return CommandOutcome::RolledBack(Rejection::Body(invalid()));
    }
    let launch = p["launchId"].as_str().unwrap_or("");
    let hash = token_hash(s.token);
    let base = p["versionId"].as_i64().unwrap_or(0);
    let content_type = p["contentType"].as_str();
    let env = user_envelope(user.user(), user.generation(), id);
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::WOPI_SAVE_ACCEPT,
            &[
                &launch,
                &hash,
                &s.key,
                &base,
                &s.sha,
                &s.size,
                &content_type,
                &s.manifest,
                &s.lock,
            ],
            |rows| decode(&rows),
        )
        .await
}

pub async fn reason_required(
    factory: &TxFactory,
    proof: &AdminPermissionProof,
) -> Result<bool, StatementFailure> {
    let rows = factory
        .run_admin_read_contract(proof, &sql::ADMIN_REASON_REQUIRED, &[])
        .await?;
    Ok(rows.first().is_some_and(|r| r.get(0)))
}

pub async fn admin_list(
    factory: &TxFactory,
    proof: &AdminPermissionProof,
) -> Result<String, StatementFailure> {
    let user = proof.actor().get();
    let rows = factory
        .run_admin_read_contract(proof, &sql::ADMIN_LIST, &[&user])
        .await?;
    Ok(rows.first().ok_or_else(invalid)?.get(0))
}

pub struct Configure<'a> {
    pub provider: &'a str,
    pub generation: i64,
    pub profile: &'a str,
    pub entitlement: &'a str,
    pub build: Option<&'a str>,
    pub config: &'a str,
    pub reason: &'a str,
}

pub async fn configure(
    factory: &TxFactory,
    proof: &AdminPermissionProof,
    p: Configure<'_>,
    id: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let env = user_envelope(proof.actor(), proof.generation(), id);
    factory
        .run_admin_audited_reducer_contract(
            proof,
            &env,
            deadline(),
            &sql::ADMIN_CONFIGURE,
            &[
                &p.provider,
                &p.generation,
                &p.profile,
                &p.entitlement,
                &p.build,
                &p.config,
                &p.reason,
            ],
            |rows, _| decode(&rows),
        )
        .await
}

#[allow(clippy::too_many_arguments)]
pub async fn activate(
    factory: &TxFactory,
    proof: &AdminPermissionProof,
    provider: &str,
    generation: i64,
    qualification: &str,
    scope: &str,
    reason: &str,
    id: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let env = user_envelope(proof.actor(), proof.generation(), id);
    factory
        .run_admin_audited_reducer_contract(
            proof,
            &env,
            deadline(),
            &sql::ADMIN_ACTIVATE,
            &[&provider, &generation, &qualification, &scope, &reason],
            |rows, _| decode(&rows),
        )
        .await
}

pub use setjoin_contracts::ids::parse_uuid as uuid;

pub async fn remove(
    factory: &TxFactory,
    proof: &AdminPermissionProof,
    provider: &str,
    reason: &str,
    id: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let env = user_envelope(proof.actor(), proof.generation(), id);
    factory
        .run_admin_audited_reducer_contract(
            proof,
            &env,
            deadline(),
            &sql::ADMIN_REMOVE,
            &[&provider, &reason],
            |rows, _| decode(&rows),
        )
        .await
}

/// The middleware's best-effort system audit is a separate committed write,
/// exactly as in Go. The caller has already verified the access token.
pub async fn console_denied(
    factory: &TxFactory,
    user: &UserPrincipal,
    before: &str,
    path: &str,
    id: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let env = user_envelope(user.user(), user.generation(), id);
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::CONSOLE_DENIED,
            &[&before, &path],
            |_| Ok(()),
        )
        .await
}

pub async fn qualification_target(
    factory: &TxFactory,
    proof: &AdminPermissionProof,
    provider: &str,
    generation: i64,
) -> Result<Value, StatementFailure> {
    let user = proof.actor().get();
    let rows = factory
        .run_admin_read_contract(
            proof,
            &sql::ADMIN_QUALIFICATION_TARGET,
            &[&user, &provider, &generation],
        )
        .await?;
    decode(&rows)
}

pub struct Qualification<'a> {
    pub provider: &'a str,
    pub generation: i64,
    pub profile: &'a str,
    pub config_sha: &'a str,
    pub checks: &'a str,
    pub fingerprint: &'a str,
    pub build: Option<&'a str>,
    pub route_revision: i64,
    pub receipt: i64,
    pub reason: &'a str,
}

pub async fn qualify(
    factory: &TxFactory,
    proof: &AdminPermissionProof,
    p: Qualification<'_>,
    id: [u8; 16],
) -> CommandOutcome<Value, StatementFailure> {
    let env = user_envelope(proof.actor(), proof.generation(), id);
    factory
        .run_admin_audited_reducer_contract(
            proof,
            &env,
            deadline(),
            &sql::ADMIN_QUALIFY,
            &[
                &p.provider,
                &p.generation,
                &p.profile,
                &p.config_sha,
                &p.checks,
                &p.fingerprint,
                &p.build,
                &p.route_revision,
                &p.receipt,
                &p.reason,
            ],
            |rows, _| decode(&rows),
        )
        .await
}

pub async fn reason_missing(
    factory: &TxFactory,
    user: &UserPrincipal,
    ip: &str,
    id: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let actor = user.user().get();
    let env = user_envelope(user.user(), user.generation(), id);
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::REASON_MISSING,
            &[&actor, &ip],
            |_| Ok(()),
        )
        .await
}
