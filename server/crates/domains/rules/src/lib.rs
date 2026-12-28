//! Personal and admin rule operations (F09).
#![forbid(unsafe_code)]
pub mod attachment_ext_block_guard;
pub mod attachment_sandbox_gate;
pub mod authority;
pub mod auto_forward_external_cap_guard;
pub mod auto_reply_loop_guard;
pub mod auto_reply_suppression_guard;
pub mod connector_tls_pin_guard;
pub mod disclaimer_idempotence;
pub mod disclaimer_inject_guard;
pub mod dlp_action_order_guard;
pub mod dlp_override_reason_guard;
pub mod dlp_pattern_gate;
pub mod eas_push_search_scope_guard;
pub mod encrypt_policy_gate;
pub mod exchange_rule_migrator;
pub mod exchange_transport_rules;
pub mod ext_sender_banner_guard;
pub mod extension_policy_guard;
pub mod forward_hop_limit_guard;
pub mod forward_target_guard;
pub mod header_mod_allowlist;
pub mod header_size_cap_guard;
pub mod header_stamp_guard;
pub mod header_stamp_overwrite_guard;
pub mod health;
pub mod hygiene;
pub mod input;
pub mod journal_recipient_fence_guard;
pub mod keyword_scan_budget;
pub mod mail_merge_batch;
pub mod mail_rule_conflict_lint;
pub mod mailflow_loop_depth_guard;
pub mod merge_batch_approval;
pub mod priority_reorder_guard;
pub mod quarantine_action_guard;
pub mod recipient_domain_cap_guard;
pub mod recipient_expand_cap;
pub mod recipient_expand_cap_guard;
pub mod redirect_chain_cap_guard;
pub mod redirect_recipient_cap_guard;
pub mod rule_action_throttle;
pub mod rule_eval_budget;
pub mod rule_health;
pub mod sender_domain_block_guard;
pub mod sender_domain_guard;
pub mod sender_domain_spoof_guard;
pub mod sender_spoof_guard;
pub mod server_delivery;
pub mod sieve_redirect_cap_guard;
pub mod sql;
pub mod subject_prefix_guard;
pub mod subject_regex_cost_guard;
macro_rules! encode_or_rollback {
    ($json:expr) => {
        match $json {
            Ok(value) => value,
            Err(error) => {
                return setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Body(
                    error.into(),
                ))
            }
        }
    };
}

pub mod templates;
pub mod transport_actions;
pub mod transport_attach_exec_ban_guard;
pub mod transport_attach_size_cap_guard;
pub mod transport_auto_fwd_block_guard;
pub mod transport_bcc_copy_cap_guard;
pub mod transport_cc_count_cap_guard;
pub mod transport_disclaimer_cap_guard;
pub mod transport_disclaimer_dup_ban_guard;
pub mod transport_disclaimer_dup_guard;
pub mod transport_disclaimer_html_cap_guard;
pub mod transport_disclaimer_lock_guard;
pub mod transport_dlp_incident_cap_guard;
pub mod transport_dlp_notify_cap_guard;
pub mod transport_dlp_notify_pin_guard;
pub mod transport_encryption_req_guard;
pub mod transport_forward_loop_cap_guard;
pub mod transport_header_inject_cap_guard;
pub mod transport_header_stamp_cap_guard;
pub mod transport_header_strip_pin_guard;
pub mod transport_journal_exclude_cap_guard;
pub mod transport_mod_sender_pin_guard;
pub mod transport_priority_downgrade_guard;
pub mod transport_priority_order_guard;
pub mod transport_priority_spoof_ban_guard;
pub mod transport_redirect_ext_cap_guard;
pub mod transport_redirect_hop_cap_guard;
pub mod transport_redirect_loop_hdr_guard;
pub mod transport_sender_rewrite_pin_guard;
pub mod transport_subject_prefix_cap_guard;
pub mod transport_subject_prepend_cap_guard;
pub mod transport_tls_route_pin_guard;
pub mod triage_hygiene;
pub use sql::SQL_CONTRACTS;

use setjoin_authz::principals::{AdminPermissionProof, MutateCapability, TxFactory, UserPrincipal};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::CommandEnvelope,
    ids::{Digest, Generation, OperationId},
};
use setjoin_edge_contract::generated::{
    AdminDlpReplayInput, AdminDlpReplayResult, AdminRuleInput, AdminRuleUpdateInput,
    AdminTransportReplayInput, AdminTransportReplayResult, DlpReplayAction, RuleInput,
    RuleUpdateInput,
};
use setjoin_pg::{CommandOutcome, Rejection, Row, StatementFailure, ToSql};
use setjoin_sql_catalog::SqlContract;
use sha2::{Digest as _, Sha256};

fn invalid() -> StatementFailure {
    StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid rules result".into(),
    }
}

fn s(v: &str) -> String {
    serde_json::to_string(v).expect("string")
}

fn done(v: String) -> String {
    v + "\n"
}

fn deadline() -> std::time::Instant {
    std::time::Instant::now() + std::time::Duration::from_secs(30)
}

fn rule(r: &Row) -> Result<String, StatementFailure> {
    let id: i64 = r.try_get(0).map_err(|_| invalid())?;
    let mb: Option<i64> = r.try_get(1).map_err(|_| invalid())?;
    let mailbox = mb
        .map(|m| format!(",\"mailboxId\":{m}"))
        .unwrap_or_default();
    let forwarding = if r.len() > 12 {
        let keep: Option<bool> = r.try_get(12).map_err(|_| invalid())?;
        keep.map(|v| format!(",\"forwardingKeepOriginal\":{v}"))
            .unwrap_or_default()
    } else {
        String::new()
    };
    Ok(format!(
        "{{\"id\":{id}{mailbox}{forwarding},\"name\":{},\"enabled\":{},\"priority\":{},\"runOn\":{},\"isTransportRule\":{},\"conditions\":{},\"actions\":{},\"stopProcessing\":{},\"createdAt\":{},\"updatedAt\":{}}}",
        s(r.try_get(2).map_err(|_| invalid())?),
        r.try_get::<_, bool>(3).map_err(|_| invalid())?,
        r.try_get::<_, i32>(4).map_err(|_| invalid())?,
        s(r.try_get(5).map_err(|_| invalid())?),
        r.try_get::<_, bool>(6).map_err(|_| invalid())?,
        templates::raw(r.try_get(7).map_err(|_| invalid())?),
        templates::raw(r.try_get(8).map_err(|_| invalid())?),
        r.try_get::<_, bool>(9).map_err(|_| invalid())?,
        s(r.try_get(10).map_err(|_| invalid())?),
        s(r.try_get(11).map_err(|_| invalid())?)
    ))
}

/// Format stored programs without projecting away legacy JSON fields.
pub fn format_rules_json(rows: &[Row]) -> Result<String, StatementFailure> {
    let items = rows.iter().map(rule).collect::<Result<Vec<_>, _>>()?;
    Ok(done(format!("[{}]", items.join(","))))
}

fn mailbox_envelope(
    mutate: &MutateCapability,
    op: [u8; 16],
    name: &'static str,
    digest_input: &str,
) -> CommandEnvelope<()> {
    CommandEnvelope {
        operation: OperationId(op),
        authority: AuthorityKey {
            actor: mutate.actor(),
            scope: ResourceScope::Mailbox(mutate.mailbox()),
            generation: Generation(1),
        },
        binding: setjoin_db::lifecycle::accepted_contract(),
        payload_digest: Digest(Sha256::digest(format!("{name}:{digest_input}").as_bytes()).into()),
        command: (),
    }
}

pub(crate) fn user_envelope(
    user: &UserPrincipal,
    op: [u8; 16],
    name: &'static str,
    digest_input: &str,
) -> CommandEnvelope<()> {
    CommandEnvelope {
        operation: OperationId(op),
        authority: AuthorityKey {
            actor: user.user(),
            scope: ResourceScope::User(user.user()),
            generation: Generation(1),
        },
        binding: setjoin_db::lifecycle::accepted_contract(),
        payload_digest: Digest(Sha256::digest(format!("{name}:{digest_input}").as_bytes()).into()),
        command: (),
    }
}

pub(crate) fn admin_envelope(
    proof: &AdminPermissionProof,
    op: [u8; 16],
    name: &'static str,
    digest_input: &str,
) -> CommandEnvelope<()> {
    CommandEnvelope {
        operation: OperationId(op),
        authority: AuthorityKey {
            actor: proof.actor(),
            scope: ResourceScope::User(proof.actor()),
            generation: Generation(1),
        },
        binding: setjoin_db::lifecycle::accepted_contract(),
        payload_digest: Digest(Sha256::digest(format!("{name}:{digest_input}").as_bytes()).into()),
        command: (),
    }
}

fn project_text0(rows: Vec<Row>) -> Result<String, StatementFailure> {
    rows.first()
        .and_then(|r| r.try_get::<_, String>(0).ok())
        .ok_or_else(invalid)
}

pub async fn personal_list(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
) -> Result<String, StatementFailure> {
    let uid = user.user().get();
    let mut tx = tx_factory.begin_user_read(user).await?;
    let rows = tx.query_contract(&sql::PERSONAL_LIST, &[&uid]).await?;
    tx.finish().await?;
    format_rules_json(&rows)
}

/// Run a candidate against the signed-in owner's mailbox in one read-only snapshot.
pub async fn replay_personal(
    factory: &TxFactory,
    read: &setjoin_authz::principals::ReadCapability,
    draft: &setjoin_edge_contract::RuleReplayInput,
) -> Result<setjoin_edge_contract::RuleReplayResult, StatementFailure> {
    let mailbox = read.mailbox().get();
    let conditions = input::json(&draft.conditions)?;
    let actions = input::json(&draft.actions)?;
    let mut tx = factory.begin_mailbox_read(read).await?;
    tx.cap_statement_timeout(REPLAY_TIMEOUT).await?;
    let rows = tx
        .query_contract(&sql::PERSONAL_REPLAY, &[&mailbox, &conditions, &actions])
        .await?;
    tx.finish().await?;
    serde_json::from_str(&project_text0(rows)?).map_err(|_| invalid())
}

/// Published limit for clients and checks. The personal create reducer enforces it.
pub const PERSONAL_RULE_CAP: i64 = 100;

#[derive(Debug)]
pub enum CappedError {
    CapReached,
    Statement(StatementFailure),
}

impl From<StatementFailure> for CappedError {
    fn from(err: StatementFailure) -> Self {
        Self::Statement(err)
    }
}

pub async fn personal_create(
    tx_factory: &TxFactory,
    mutate: &MutateCapability,
    r: &RuleInput,
    op: [u8; 16],
) -> CommandOutcome<String, CappedError> {
    let conditions = encode_or_rollback!(input::json(&r.conditions));
    let actions = encode_or_rollback!(input::json(&r.actions));
    let outcome = mailbox_write(
        tx_factory,
        mutate,
        op,
        "personal.create",
        &sql::PERSONAL_CREATE,
        &[
            &mutate.mailbox().get(),
            &mutate.actor().get(),
            &r.name,
            &r.enabled.unwrap_or(false),
            &r.priority.unwrap_or(0),
            &input::run_on_or_default(r.run_on.as_ref()),
            &conditions,
            &actions,
            &r.stop_processing.unwrap_or(false),
        ],
        &format!("{r:?}"),
    )
    .await;
    map_cap(outcome, "23514", "personal_rule_cap")
}

fn map_cap(
    outcome: CommandOutcome<String, StatementFailure>,
    code: &str,
    hint: &str,
) -> CommandOutcome<String, CappedError> {
    match outcome {
        CommandOutcome::Committed(value) => CommandOutcome::Committed(value),
        CommandOutcome::Unknown { operation } => CommandOutcome::Unknown { operation },
        CommandOutcome::RolledBack(Rejection::Statement(e))
            if e.sqlstate.as_deref() == Some(code) && e.hint.as_deref() == Some(hint) =>
        {
            CommandOutcome::RolledBack(Rejection::Body(CappedError::CapReached))
        }
        CommandOutcome::RolledBack(reason) => CommandOutcome::RolledBack(match reason {
            Rejection::Unavailable => Rejection::Unavailable,
            Rejection::Authority(error) => Rejection::Authority(error),
            Rejection::Statement(error) => Rejection::Statement(error),
            Rejection::Body(error) => Rejection::Body(CappedError::Statement(error)),
            Rejection::CommitRefused(error) => Rejection::CommitRefused(error),
        }),
    }
}

pub async fn personal_update(
    tx_factory: &TxFactory,
    mutate: &MutateCapability,
    id: i64,
    r: &RuleUpdateInput,
    op: [u8; 16],
) -> CommandOutcome<String, StatementFailure> {
    let conditions = encode_or_rollback!(input::optional_json(r.conditions.as_ref()));
    let actions = encode_or_rollback!(input::optional_json(r.actions.as_deref()));
    mailbox_write(
        tx_factory,
        mutate,
        op,
        "personal.update",
        &sql::PERSONAL_UPDATE,
        &[
            &mutate.mailbox().get(),
            &mutate.actor().get(),
            &id,
            &r.name,
            &r.enabled,
            &r.priority,
            &r.run_on.as_ref().map(input::run_on),
            &conditions,
            &actions,
            &r.stop_processing,
        ],
        &format!("{id}:{r:?}"),
    )
    .await
}

pub async fn personal_delete(
    tx_factory: &TxFactory,
    mutate: &MutateCapability,
    id: i64,
    op: [u8; 16],
) -> CommandOutcome<String, StatementFailure> {
    mailbox_write(
        tx_factory,
        mutate,
        op,
        "personal.delete",
        &sql::PERSONAL_DELETE,
        &[&mutate.mailbox().get(), &mutate.actor().get(), &id],
        &id.to_string(),
    )
    .await
}

async fn mailbox_write(
    tx_factory: &TxFactory,
    mutate: &MutateCapability,
    op: [u8; 16],
    name: &'static str,
    contract: &'static SqlContract,
    values: &[&(dyn ToSql + Sync)],
    digest: &str,
) -> CommandOutcome<String, StatementFailure> {
    let envelope = mailbox_envelope(mutate, op, name, digest);
    tx_factory
        .run_mailbox_write_contract_pipelined(
            mutate,
            &envelope,
            deadline(),
            contract,
            values,
            project_text0,
        )
        .await
}

/// The reducer returns the existing sweep before enforcing the three-active-sweep
/// limit under the mailbox lock. Cap rejection rolls back the command.
pub async fn apply(
    tx_factory: &TxFactory,
    mutate: &MutateCapability,
    id: i64,
    window: &str,
    op: [u8; 16],
) -> CommandOutcome<String, CappedError> {
    let mb = mutate.mailbox().get();
    let outcome = mailbox_write(
        tx_factory,
        mutate,
        op,
        "personal.apply",
        &sql::APPLY_RETROACTIVE,
        &[&mb, &id, &window],
        &format!("{mb}:{id}:{window}"),
    )
    .await;
    map_cap(outcome, "BZ122", r#"{"type":"rules_retro_cap"}"#)
}

pub async fn apply_status(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    id: &str,
) -> Result<Option<String>, StatementFailure> {
    let uid = user.user().get();
    let rows = tx_factory
        .run_user_read_contract(user, &sql::APPLY_STATUS, &[&id, &uid])
        .await?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let mut out =
        serde_json::json!({"status": row.try_get::<_, String>(0).map_err(|_| invalid())?});
    if let Some(v) = row.try_get::<_, Option<i64>>(1).map_err(|_| invalid())? {
        out["processed"] = serde_json::json!(v)
    }
    if let Some(v) = row.try_get::<_, Option<bool>>(2).map_err(|_| invalid())? {
        out["truncated"] = serde_json::json!(v)
    }
    if let Some(v) = row.try_get::<_, Option<i64>>(3).map_err(|_| invalid())? {
        out["totalEstimate"] = serde_json::json!(v)
    }
    Ok(Some(done(out.to_string())))
}

pub async fn admin_list(
    tx_factory: &TxFactory,
    proof: &AdminPermissionProof,
    mailbox: Option<i64>,
    forwarding: bool,
) -> Result<String, StatementFailure> {
    let mut tx = tx_factory.begin_admin_read(proof).await?;
    let rows = if forwarding {
        tx.query_contract(&sql::ADMIN_FORWARDING_LIST, &[&mailbox])
            .await?
    } else if let Some(mb) = mailbox {
        tx.query_contract(&sql::ADMIN_LIST_BY_MAILBOX, &[&mb])
            .await?
    } else {
        tx.query_contract(&sql::ADMIN_LIST_ALL, &[]).await?
    };
    tx.finish().await?;
    format_rules_json(&rows)
}

pub async fn admin_get(
    tx_factory: &TxFactory,
    proof: &AdminPermissionProof,
    id: i64,
) -> Result<Option<String>, StatementFailure> {
    let rows = tx_factory
        .run_admin_read_contract(proof, &sql::ADMIN_GET, &[&id])
        .await?;
    rows.first().map(|r| rule(r).map(done)).transpose()
}

/// The narrow forwarding form binds the primary mailbox from signed context.
pub async fn admin_forwarding_save(
    tx_factory: &TxFactory,
    proof: &AdminPermissionProof,
    mailbox: i64,
    edit: Option<(i64, String)>,
    address: &str,
    keep: bool,
    op: [u8; 16],
) -> CommandOutcome<String, StatementFailure> {
    let (id, observed) = edit.unzip();
    let digest = format!("{mailbox}:{id:?}:{observed:?}:{address}:{keep}");
    let envelope = admin_envelope(proof, op, "admin.forwarding_save", &digest);
    tx_factory
        .run_admin_audited_reducer_contract(
            proof,
            &envelope,
            deadline(),
            &sql::ADMIN_FORWARDING_SAVE,
            &[&mailbox, &id, &observed, &address, &keep],
            |rows, audited| {
                let value = project_text0(rows)?;
                if audited || matches!(value.as_str(), "invalid" | "missing" | "conflict") {
                    Ok(value)
                } else {
                    Err(invalid())
                }
            },
        )
        .await
}

pub async fn admin_create(
    tx_factory: &TxFactory,
    proof: &AdminPermissionProof,
    r: &AdminRuleInput,
    op: [u8; 16],
) -> CommandOutcome<String, StatementFailure> {
    let conditions = encode_or_rollback!(input::json(&r.conditions));
    let actions = encode_or_rollback!(input::json(&r.actions));
    admin_write(
        tx_factory,
        proof,
        op,
        "admin.create",
        &sql::ADMIN_CREATE,
        &[
            &r.mailbox_id.flatten(),
            &r.name,
            &r.enabled.unwrap_or(false),
            &r.priority.unwrap_or(0),
            &input::run_on_or_default(r.run_on.as_ref()),
            &r.is_transport_rule.unwrap_or(false),
            &conditions,
            &actions,
            &r.stop_processing.unwrap_or(false),
        ],
        &format!("{r:?}"),
    )
    .await
}

pub async fn admin_update(
    tx_factory: &TxFactory,
    proof: &AdminPermissionProof,
    id: i64,
    r: &AdminRuleUpdateInput,
    op: [u8; 16],
) -> CommandOutcome<String, StatementFailure> {
    let conditions = encode_or_rollback!(input::optional_json(r.conditions.as_ref()));
    let actions = encode_or_rollback!(input::optional_json(r.actions.as_deref()));
    // The reducer reserves zero for clearing a nullable mailbox binding.
    let mailbox = r.mailbox_id.map(|value| value.unwrap_or(0));
    admin_write(
        tx_factory,
        proof,
        op,
        "admin.update",
        &sql::ADMIN_UPDATE,
        &[
            &id,
            &mailbox,
            &r.name,
            &r.enabled,
            &r.priority,
            &r.run_on.as_ref().map(input::run_on),
            &r.is_transport_rule,
            &conditions,
            &actions,
            &r.stop_processing,
        ],
        &format!("{id}:{r:?}"),
    )
    .await
}

pub async fn admin_delete(
    tx_factory: &TxFactory,
    proof: &AdminPermissionProof,
    id: i64,
    op: [u8; 16],
) -> CommandOutcome<String, StatementFailure> {
    admin_write(
        tx_factory,
        proof,
        op,
        "admin.delete",
        &sql::ADMIN_DELETE,
        &[&id],
        &id.to_string(),
    )
    .await
}

async fn admin_write(
    tx_factory: &TxFactory,
    proof: &AdminPermissionProof,
    op: [u8; 16],
    name: &'static str,
    contract: &'static SqlContract,
    values: &[&(dyn ToSql + Sync)],
    digest: &str,
) -> CommandOutcome<String, StatementFailure> {
    let envelope = admin_envelope(proof, op, name, digest);
    tx_factory
        .run_admin_audited_reducer_contract(
            proof,
            &envelope,
            deadline(),
            contract,
            values,
            |rows, audited| {
                let value = project_text0(rows)?;
                if audited || value == "false" {
                    Ok(value)
                } else {
                    Err(invalid())
                }
            },
        )
        .await
}

/// Hard ceiling shared by HTTP admission and the server-side read transaction.
pub const REPLAY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// A durable, content-free access audit must commit before reading any mail.
/// The PG capability opens the worker transaction READ ONLY with a local deadline.
async fn replay<T: serde::de::DeserializeOwned>(
    factory: &TxFactory,
    proof: &AdminPermissionProof,
    ip: &str,
    action: &'static str,
    contract: &'static SqlContract,
    values: &[&(dyn ToSql + Sync)],
) -> Result<T, StatementFailure> {
    let audit = setjoin_pg::AuditEvent::new(action, "mail_policy")
        .map_err(|_| invalid())?
        .with_ip(ip.to_owned());
    let rows = factory
        .run_admin_sensitive_read_with(proof, &audit, async move |tx| {
            tx.cap_statement_timeout(REPLAY_TIMEOUT).await?;
            tx.query_contract(contract, values).await
        })
        .await?;
    let raw: &str = rows
        .first()
        .ok_or_else(invalid)?
        .try_get(0)
        .map_err(|_| invalid())?;
    serde_json::from_str(raw).map_err(|_| invalid())
}

pub async fn replay_dlp(
    factory: &TxFactory,
    proof: &AdminPermissionProof,
    ip: &str,
    draft: &AdminDlpReplayInput,
    confidence: f32,
) -> Result<AdminDlpReplayResult, StatementFailure> {
    let action = match draft.action {
        DlpReplayAction::Block => "block",
        DlpReplayAction::Quarantine => "quarantine",
        DlpReplayAction::Warn => "warn",
        DlpReplayAction::NotifyAdmin => "notify_admin",
    };
    replay(
        factory,
        proof,
        ip,
        "dlp.admin_replay",
        &sql::ADMIN_DLP_REPLAY,
        &[
            &draft.regex_patterns,
            &draft.keywords,
            &confidence,
            &draft.blocked_file_types,
            &draft.max_attachment_size,
            &action,
        ],
    )
    .await
}

pub async fn replay_transport(
    factory: &TxFactory,
    proof: &AdminPermissionProof,
    ip: &str,
    draft: &AdminTransportReplayInput,
) -> Result<AdminTransportReplayResult, StatementFailure> {
    let conditions = serde_json::to_string(&draft.conditions).map_err(|_| invalid())?;
    let actions = serde_json::to_string(&draft.actions).map_err(|_| invalid())?;
    replay(
        factory,
        proof,
        ip,
        "rules.admin_replay",
        &sql::ADMIN_TRANSPORT_REPLAY,
        &[&conditions, &actions],
    )
    .await
}
