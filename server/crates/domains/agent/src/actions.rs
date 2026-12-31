//! Out-of-band `PendingAgentAction` confirmation service (`#724`).
//!
//! All `*:act` operations stage immutable payload snapshots (`status = 'pending'`)
//! bound to `AgentGrant` + canonical SHA-256 digest and wait for human approval
//! or rejection strictly over `ProtocolSurface::Http`.

use crate::{
    deadline, mailbox_envelope, map_principal_error, parse_reducer_json_owned, sha256_hex, sql,
    unwrap_user_outcome, user_envelope, AgentError,
};
use serde_json::Value;
use setjoin_authz::policy_gate::{GateAdmission, GateDenial, PolicyGate, ProtocolSurface};
use setjoin_authz::principals::{AgentPrincipal, SubmitCapability, TxFactory, UserPrincipal};
use setjoin_authz::token::KeySource;
use setjoin_contracts::ids::{MailboxId, OperationId};
use setjoin_contracts::{json::parse_json, rfc3339::parse_strict};
use setjoin_edge_contract::generated::{
    AgentConfirmDecisionResponse, AgentConfirmationRequiredPayload, AgentPendingActionResponse,
};
use setjoin_pg::{CommandOutcome, MailboxTx, ReadWrite, Rejection, Row, StatementFailure};

/// Canonical compact JSON serialization with recursively sorted object keys so
/// `payload_sha256` is deterministic across Rust/PG/browser layers.
pub fn canonical_json_string(value: &Value) -> String {
    match value {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into()),
        Value::Array(arr) => {
            let parts: Vec<String> = arr.iter().map(canonical_json_string).collect();
            format!("[{}]", parts.join(","))
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|k| {
                    let ks = serde_json::to_string(k).unwrap_or_else(|_| "\"\"".into());
                    let vs = canonical_json_string(&map[k]);
                    format!("{ks}:{vs}")
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

pub fn confirm_url_for(origin: &str, action_id: &str) -> String {
    let trimmed = origin.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        format!("/agent/confirm/{action_id}")
    } else {
        format!("{trimmed}/agent/confirm/{action_id}")
    }
}

pub fn validate_uuid_param(raw: &str, field: &str) -> Result<String, AgentError> {
    let trimmed = raw.trim();
    if trimmed.len() != 36
        || !trimmed.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
    {
        return Err(AgentError::InvalidArgument(format!(
            "{field} must be a valid UUID"
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Stage a `PendingAgentAction` (`pending`, bounded TTL) under `AgentPrincipal` RLS.
#[allow(clippy::too_many_arguments)]
pub async fn stage_pending_action(
    tx: &TxFactory,
    agent: &AgentPrincipal,
    tool_name: &str,
    required_scope: &str,
    target_mailbox_id: Option<i64>,
    payload: Value,
    summary: &str,
    ttl_seconds: Option<i32>,
    client_ip: &str,
    origin: &str,
) -> Result<AgentConfirmationRequiredPayload, AgentError> {
    let canon = canonical_json_string(&payload);
    let payload_sha256 = sha256_hex(canon.as_bytes());
    let payload_json = canon;

    let uid = agent.user().get();
    let grant_id = agent.grant_id().to_owned();
    let client_id = agent.client_id().to_owned();
    let env = user_envelope(
        agent.user(),
        &format!("stage:{grant_id}:{tool_name}"),
        &payload_sha256,
    );

    let outcome = tx
        .run_agent_write_contract_pipelined(
            agent,
            &env,
            deadline(),
            &sql::PENDING_ACTION_STAGE,
            &[
                &uid,
                &grant_id,
                &client_id,
                &tool_name,
                &required_scope,
                &target_mailbox_id,
                &payload_json,
                &payload_sha256,
                &summary,
                &ttl_seconds,
                &client_ip,
            ],
            parse_reducer_json_owned,
        )
        .await;
    let mut res = unwrap_user_outcome(outcome)?;
    let invalid = || AgentError::Unavailable("invalid staged action".into());
    let action_id = res
        .get("actionId")
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    if validate_uuid_param(action_id, "actionId").as_deref() != Ok(action_id) {
        return Err(invalid());
    }
    let url = confirm_url_for(origin, action_id);
    res["confirmUrl"] = Value::String(url);
    let mut ticket: AgentConfirmationRequiredPayload =
        serde_json::from_value(res).map_err(|_| invalid())?;
    if ticket.status != "pending"
        || ticket.required_scope != required_scope
        || ticket.tool_name != tool_name
        || ticket.payload_sha256 != payload_sha256
        || parse_strict(&ticket.expires_at).is_none()
    {
        return Err(invalid());
    }
    ticket.status = "confirmation_required".into();
    Ok(ticket)
}

fn accepted(status: &str) -> bool {
    matches!(status, "executed" | "awaiting_org_approval")
}

fn parse_action_response(
    mut value: Value,
    expected_id: &str,
) -> Result<AgentPendingActionResponse, AgentError> {
    let invalid = || AgentError::Unavailable("invalid pending action response".into());
    match value.get("status").and_then(Value::as_str) {
        Some("not_found") => return Err(AgentError::NotFound("pending action not found".into())),
        Some("ok") => {}
        _ => return Err(invalid()),
    }
    let fields = value.as_object_mut().ok_or_else(invalid)?;
    let active = fields
        .get("grantActive")
        .and_then(Value::as_bool)
        .ok_or_else(invalid)?;
    let enabled = fields
        .get("featureEnabled")
        .and_then(Value::as_bool)
        .ok_or_else(invalid)?;
    if !enabled {
        return Err(AgentError::FeatureDisabled);
    }
    let status = fields.remove("actionStatus").ok_or_else(invalid)?;
    fields.insert("status".into(), status);
    fields.insert("grantRevoked".into(), Value::Bool(!active));
    fields.insert("agentAccessEnabled".into(), Value::Bool(enabled));
    let operation = fields.remove("operationId").filter(|x| !x.is_null());
    let action: AgentPendingActionResponse =
        serde_json::from_value(value).map_err(|_| invalid())?;
    if action.action_id != expected_id
        || action.status.is_empty()
        || normalize_status_filter(Some(&action.status)).as_deref() != Ok(action.status.as_str())
        || parse_strict(&action.created_at).is_none()
        || parse_strict(&action.expires_at).is_none()
        || action
            .decided_at
            .as_deref()
            .is_some_and(|s| parse_strict(s).is_none())
    {
        return Err(invalid());
    }
    // Legacy actions and those older than receipt retention still resolve by UUID.
    if let Some(operation) = operation {
        let digest = sha256_hex(format!("agent-op:confirm-approve:{expected_id}").as_bytes());
        if !accepted(&action.status) || operation.as_str() != Some(&digest[..32]) {
            return Err(invalid());
        }
    }
    Ok(action)
}

pub fn normalize_status_filter(raw: Option<&str>) -> Result<String, AgentError> {
    let trimmed = raw.unwrap_or("").trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    match trimmed.as_str() {
        "pending"
        | "executing"
        | "executed"
        | "rejected"
        | "expired"
        | "cancelled"
        | "failed"
        | "awaiting_org_approval" => Ok(trimmed),
        _ => Err(AgentError::InvalidArgument(
            "invalid pending action status filter".into(),
        )),
    }
}

fn parse_pending_action_row(r: &setjoin_pg::Row) -> Result<AgentPendingActionResponse, AgentError> {
    let col_err = || AgentError::Unavailable("malformed agent_pending_actions row".into());
    let payload_raw: String = r.try_get(9).map_err(|_| col_err())?;
    let payload = parse_json(payload_raw.as_bytes()).map_err(|_| col_err())?;
    let result_raw: Option<String> = r.try_get(14).map_err(|_| col_err())?;
    let result_summary = result_raw
        .as_deref()
        .map(|s| parse_json(s.as_bytes()))
        .transpose()
        .map_err(|_| col_err())?;

    Ok(AgentPendingActionResponse {
        action_id: r.try_get(0).map_err(|_| col_err())?,
        agent_grant_id: r.try_get(1).map_err(|_| col_err())?,
        grant_name: r.try_get(2).map_err(|_| col_err())?,
        grant_revoked: r.try_get(3).map_err(|_| col_err())?,
        client_id: r.try_get(4).map_err(|_| col_err())?,
        tool_name: r.try_get(5).map_err(|_| col_err())?,
        required_scope: r.try_get(6).map_err(|_| col_err())?,
        summary: r.try_get(7).map_err(|_| col_err())?,
        status: r.try_get(8).map_err(|_| col_err())?,
        payload,
        payload_sha256: r.try_get(10).map_err(|_| col_err())?,
        expires_at: r.try_get(11).map_err(|_| col_err())?,
        created_at: r.try_get(12).map_err(|_| col_err())?,
        decided_at: r.try_get(13).map_err(|_| col_err())?,
        result_summary,
        error_detail: r.try_get(15).map_err(|_| col_err())?,
        agent_access_enabled: Some(true),
    })
}

/// Human-only queue list (`GET /api/v1/agent/actions`, `ProtocolSurface::Http` ONLY).
pub async fn list_user_pending_actions(
    tx: &TxFactory,
    user: &UserPrincipal,
    status_filter: Option<&str>,
    limit: Option<i64>,
) -> Result<setjoin_edge_contract::generated::AgentPendingActionsListResponse, AgentError> {
    if !crate::is_feature_enabled(tx).await? {
        return Err(AgentError::FeatureDisabled);
    }
    let filter = normalize_status_filter(status_filter)?;
    let clamped = limit.unwrap_or(50).clamp(1, 100);
    let uid = user.user().get();

    let count_rows = tx
        .run_user_read_contract(user, &sql::COUNT_OPEN_PENDING_ACTIONS, &[&uid])
        .await
        .map_err(AgentError::from_failure)?;
    let invalid = || AgentError::Unavailable("invalid pending action count".into());
    let [row] = count_rows.as_slice() else {
        return Err(invalid());
    };
    let pending_count: i32 = row.try_get(0).map_err(|_| invalid())?;

    let rows = tx
        .run_user_read_contract(user, &sql::LIST_PENDING_ACTIONS, &[&uid, &filter, &clamped])
        .await
        .map_err(AgentError::from_failure)?;
    let mut actions = Vec::with_capacity(rows.len());
    for row in &rows {
        actions.push(parse_pending_action_row(row)?);
    }

    Ok(
        setjoin_edge_contract::generated::AgentPendingActionsListResponse {
            actions,
            pending_count,
        },
    )
}

/// Agent polling endpoint (`GET /api/v1/agent/actions/{actionId}` + MCP `agent_action_status`).
pub async fn get_agent_action_status(
    tx: &TxFactory,
    agent: &AgentPrincipal,
    action_id: &str,
) -> Result<AgentPendingActionResponse, AgentError> {
    let clean_id = validate_uuid_param(action_id, "actionId")?;
    let uid = agent.user().get();
    // The status reducer takes a row lock to wait for an in-flight decision.
    // PostgreSQL requires a read-write transaction even though status is projected.
    let env = user_envelope(
        agent.user(),
        &format!("action-status:{clean_id}"),
        &clean_id,
    );
    let outcome = tx
        .run_agent_write_contract_pipelined(
            agent,
            &env,
            deadline(),
            &sql::PENDING_ACTION_GET,
            &[&uid, &clean_id],
            parse_reducer_json_owned,
        )
        .await;
    let res = unwrap_user_outcome(outcome)?;
    let action = parse_action_response(res, &clean_id)?;
    if action.agent_grant_id != agent.grant_id()
        || action.grant_revoked
        || !agent.has_scope(&action.required_scope)
    {
        return Err(AgentError::NotFound("pending action not found".into()));
    }
    Ok(action)
}

/// Human-only preview (`GET /api/v1/agent/confirm/{actionId}`, `ProtocolSurface::Http` ONLY).
pub async fn confirm_preview<K: KeySource + 'static>(
    tx: &TxFactory,
    policy_gate: &PolicyGate<K>,
    admission: &GateAdmission,
    action_id: &str,
) -> Result<AgentPendingActionResponse, AgentError> {
    if admission.surface() != ProtocolSurface::Http {
        return Err(AgentError::Forbidden(
            "human confirmation requires an interactive HTTP session".into(),
        ));
    }
    if admission.is_guest() {
        return Err(AgentError::Forbidden(
            "guest accounts cannot access Agent Access confirmations".into(),
        ));
    }
    let clean_id = validate_uuid_param(action_id, "actionId")?;
    let enabled = policy_gate
        .agent_access_enabled()
        .await
        .map_err(|_| AgentError::Unavailable("policy gate unavailable".into()))?;
    if !enabled {
        return Err(AgentError::FeatureDisabled);
    }

    let user: UserPrincipal = admission.mint_user(tx).await.map_err(map_principal_error)?;
    let uid = user.user().get();
    let env = user_envelope(
        user.user(),
        &format!("confirm-preview:{clean_id}"),
        &clean_id,
    );
    let outcome = tx
        .run_user_write_contract_pipelined(
            &user,
            &env,
            deadline(),
            &sql::PENDING_ACTION_GET,
            &[&uid, &clean_id],
            parse_reducer_json_owned,
        )
        .await;
    let res = unwrap_user_outcome(outcome)?;
    parse_action_response(res, &clean_id)
}

#[derive(Clone, Debug)]
pub struct ConfirmDecisionOutcome {
    pub response: AgentConfirmDecisionResponse,
    pub imip_payload: Option<Value>,
}

#[derive(Debug)]
pub enum ConfirmExecution {
    Done(ConfirmDecisionOutcome),
    ExecuteMailSendWorker {
        action_id: String,
        grant_id: String,
        submit_cap: SubmitCapability,
        operation: OperationId,
    },
}

/// Derive the domain app name (`mail`, `calendar`, `drive`, `chat`) for
/// `check_user_app_entitlement` re-evaluation from tool name / required scope.
pub fn app_for_pending_action(tool_name: &str, required_scope: &str) -> Option<&'static str> {
    if let Some((prefix, _)) = required_scope.split_once(':') {
        match prefix {
            "mail" => return Some("mail"),
            "calendar" => return Some("calendar"),
            "drive" => return Some("drive"),
            "chat" => return Some("chat"),
            _ => {}
        }
    }
    if tool_name.starts_with("mail_") {
        Some("mail")
    } else if tool_name.starts_with("calendar_") {
        Some("calendar")
    } else if tool_name.starts_with("drive_") {
        Some("drive")
    } else if tool_name.starts_with("chat_") {
        Some("chat")
    } else {
        None
    }
}

/// Human-only decision (`POST /api/v1/agent/confirm/{actionId}`, `ProtocolSurface::Http` ONLY).
///
/// For `mail_send`, local-recipient fan-out (`send()` -> `deliver()`) writes to recipient
/// mailboxes across tenants, so after verifying `PolicyGate` + `SubmitCapability` on `AppPool`
/// this returns [`ConfirmExecution::ExecuteMailSendWorker`] for `gateway` to execute atomically
/// on `WorkerPool` (mirroring `jmap/submission.rs`).
pub async fn confirm_decide<K: KeySource + 'static>(
    tx: &TxFactory,
    policy_gate: &PolicyGate<K>,
    admission: &GateAdmission,
    action_id: &str,
    decision: &str,
    reason: Option<&str>,
    client_ip: &str,
) -> Result<ConfirmExecution, AgentError> {
    if admission.surface() != ProtocolSurface::Http {
        return Err(AgentError::Forbidden(
            "human confirmation requires an interactive HTTP session".into(),
        ));
    }
    if admission.is_guest() {
        return Err(AgentError::Forbidden(
            "guest accounts cannot decide Agent Access confirmations".into(),
        ));
    }

    let clean_id = validate_uuid_param(action_id, "actionId")?;
    let decision_norm = decision.trim().to_ascii_lowercase();
    if decision_norm != "approve" && decision_norm != "reject" {
        return Err(AgentError::InvalidArgument(
            "decision must be 'approve' or 'reject'".into(),
        ));
    }

    let enabled = policy_gate
        .agent_access_enabled()
        .await
        .map_err(|_| AgentError::Unavailable("policy gate unavailable".into()))?;
    if !enabled {
        return Err(AgentError::FeatureDisabled);
    }

    // Read current metadata so we have the owning agent_grant_id + required_scope before
    // minting the agent-attributed human UserPrincipal and re-evaluating live PolicyGate.
    let plain_user = admission.mint_user(tx).await.map_err(map_principal_error)?;
    let uid = plain_user.user().get();
    let rows = tx
        .run_user_read_contract(
            &plain_user,
            &sql::PENDING_ACTION_DECISION_INPUT,
            &[&uid, &clean_id],
        )
        .await
        .map_err(AgentError::from_failure)?;
    let invalid = || AgentError::Unavailable("invalid pending action metadata".into());
    let row = match rows.as_slice() {
        [] => return Err(AgentError::NotFound("pending action not found".into())),
        [row] => row,
        _ => return Err(invalid()),
    };
    let grant_id: String = row.try_get(0).map_err(|_| invalid())?;
    let required_scope: String = row.try_get(1).map_err(|_| invalid())?;
    let tool_name: String = row.try_get(2).map_err(|_| invalid())?;
    let target_mailbox_id: Option<i64> = row.try_get(3).map_err(|_| invalid())?;
    let current_status: String = row.try_get(4).map_err(|_| invalid())?;
    if current_status != "pending" {
        return Err(AgentError::Conflict(format!(
            "pending action is already in '{current_status}' state"
        )));
    }

    if decision_norm == "reject" {
        let reason_txt = reason.map(str::trim).filter(|s| !s.is_empty());
        let env = user_envelope(
            plain_user.user(),
            &format!("confirm-reject:{clean_id}"),
            &clean_id,
        );
        let outcome = tx
            .run_user_write(&plain_user, &env, deadline(), async |tx| {
                let rows = tx
                    .query_contract(
                        &sql::PENDING_ACTION_REJECT,
                        &[&uid, &clean_id, &reason_txt, &client_ip],
                    )
                    .await?;
                decode_decision(parse_reducer_json_owned(rows)?, &clean_id, false)
            })
            .await;
        return unwrap_user_outcome(outcome)?.map(ConfirmExecution::Done);
    }

    // Live PolicyGate re-evaluation at approval time (feature.agent_access, user enabled,
    // non-guest, active non-expired non-idle grant, live required_scope within org max_scopes,
    // and live user app entitlement).
    let required_app = app_for_pending_action(&tool_name, &required_scope);
    match policy_gate
        .revalidate_agent_grant(uid, &grant_id, &required_scope, required_app)
        .await
    {
        Ok(_) => {}
        Err(GateDenial::AgentAccessDisabled) => {
            return Err(AgentError::FeatureDisabled);
        }
        Err(GateDenial::EntitlementDenied(ent)) if ent == "feature.agent_access" => {
            return Err(AgentError::FeatureDisabled);
        }
        Err(GateDenial::EntitlementDenied(ent)) if Some(ent.as_str()) == required_app => {
            return Err(AgentError::Forbidden(format!(
                "app entitlement denied: {ent}"
            )));
        }
        Err(GateDenial::EntitlementDenied(_)) | Err(GateDenial::SessionRevoked) => {
            // Let reducer or explicit response record cancellation/rejection cleanly;
            // still route through claim_and_execute or return 403 after atomic check.
            // Note: calling claim_and_execute also records 'cancelled' in agent_pending_actions + agent_audit_log!
        }
        Err(GateDenial::InvalidCredential)
        | Err(GateDenial::GuestRefused)
        | Err(GateDenial::GuestInactive)
        | Err(GateDenial::GuestNotFound) => {
            return Err(AgentError::Forbidden(
                "agent grant or account is no longer eligible".into(),
            ));
        }
        Err(GateDenial::Unavailable(msg)) => {
            return Err(AgentError::Unavailable(msg));
        }
        Err(_) => {
            return Err(AgentError::Forbidden(
                "policy gate denied confirmation".into(),
            ));
        }
    }

    // Mint the scoped principal with agent-grant attribution so both
    // app.current_agent_grant_id and (for mail/calendar) app.current_mailbox_id
    // are installed on the PostgreSQL transaction preamble.
    let mut execution = ExecutionResult::default();
    let outcome = match tool_name.as_str() {
        "mail_send" | "mail_trash" | "calendar_propose_mutate" => {
            let raw_mb_id = target_mailbox_id
                .or_else(|| admission.primary_mailbox().map(MailboxId::get))
                .ok_or_else(|| AgentError::Forbidden("target mailbox unavailable".into()))?;
            let mailbox_id = MailboxId::new(raw_mb_id)
                .map_err(|_| AgentError::InvalidArgument("invalid target mailboxId".into()))?;
            let mb_principal = admission
                .mint_mailbox_for_agent_action(tx, mailbox_id, &grant_id)
                .await
                .map_err(map_principal_error)?;
            let env = mailbox_envelope(
                mb_principal.actor(),
                mb_principal.mailbox(),
                &format!("confirm-approve:{clean_id}"),
                &clean_id,
            );
            if tool_name == "mail_send" {
                let submit_cap = mb_principal.require_submit().map_err(map_principal_error)?;
                return Ok(ConfirmExecution::ExecuteMailSendWorker {
                    action_id: clean_id,
                    grant_id,
                    submit_cap,
                    operation: env.operation,
                });
            }
            let claim = async |tx: &mut MailboxTx<ReadWrite>| {
                let context = admission.agent_execution_context(&grant_id);
                let policy = tx
                    .query_contract(
                        &sql::PENDING_ACTION_EXECUTION_POLICY_MAILBOX,
                        &[&uid, &clean_id, &context],
                    )
                    .await?;
                let snapshot = verified_approval_snapshot(admission, &clean_id, &grant_id, policy)?;
                let rows = tx
                    .query_contract(
                        &sql::PENDING_ACTION_CLAIM_AND_EXECUTE_MAILBOX,
                        &[&uid, &clean_id, &client_ip, &context, &snapshot],
                    )
                    .await?;
                execution.decode(rows, &clean_id)
            };
            if tool_name == "mail_trash" {
                let cap = mb_principal.require_mutate().map_err(map_principal_error)?;
                tx.run_mailbox_write(&cap, &env, deadline(), claim).await
            } else {
                let cap = mb_principal
                    .require_manage_calendar()
                    .map_err(map_principal_error)?;
                tx.run_calendar_write(&cap, &env, deadline(), claim).await
            }
        }
        _ => {
            let attributed_user = admission
                .mint_user_for_agent_action(tx, &grant_id)
                .await
                .map_err(map_principal_error)?;
            let env = user_envelope(
                attributed_user.user(),
                &format!("confirm-approve:{clean_id}"),
                &clean_id,
            );
            tx.run_user_write(&attributed_user, &env, deadline(), async |tx| {
                let context = admission.agent_execution_context(&grant_id);
                let policy = tx
                    .query_contract(
                        &sql::PENDING_ACTION_EXECUTION_POLICY,
                        &[&uid, &clean_id, &context],
                    )
                    .await?;
                let snapshot = verified_approval_snapshot(admission, &clean_id, &grant_id, policy)?;
                let rows = tx
                    .query_contract(
                        &sql::PENDING_ACTION_CLAIM_AND_EXECUTE,
                        &[&uid, &clean_id, &client_ip, &context, &snapshot],
                    )
                    .await?;
                execution.decode(rows, &clean_id)
            })
            .await
        }
    };
    execution.finish(outcome).map(ConfirmExecution::Done)
}

/// Retain the reducer's classification across COMMIT. Only the winning
/// transition can carry a receipt, including when its reply is lost.
#[derive(Default)]
pub struct ExecutionResult {
    accepted: bool,
}

/// An expected business denial can commit cancellation and its audit. A bad
/// projection is a statement failure and must abort the transaction instead.
type Decision = Result<ConfirmDecisionOutcome, AgentError>;

const POLICY_DENIED: &str = "approval denied by current access policy";

/// The claim must present these same locked facts on the transaction that read them.
pub fn verified_approval_snapshot(
    admission: &GateAdmission,
    action_id: &str,
    grant_id: &str,
    rows: Vec<Row>,
) -> Result<String, StatementFailure> {
    let denied = || StatementFailure {
        sqlstate: Some("42501".into()),
        hint: None,
        message: POLICY_DENIED.into(),
    };
    let [row] = rows.as_slice() else {
        return Err(denied());
    };
    let snapshot: String = row.try_get(0).map_err(|_| denied())?;
    if !admission.agent_execution_allowed(action_id, grant_id, &snapshot) {
        return Err(denied());
    }
    Ok(snapshot)
}

impl ExecutionResult {
    pub fn decode(
        &mut self,
        rows: Vec<Row>,
        action_id: &str,
    ) -> Result<Decision, StatementFailure> {
        let decision = decode_decision(parse_reducer_json_owned(rows)?, action_id, true)?;
        self.accepted = decision
            .as_ref()
            .is_ok_and(|d| accepted(&d.response.status));
        Ok(decision)
    }

    pub fn finish(self, outcome: CommandOutcome<Decision, StatementFailure>) -> Decision {
        match outcome {
            CommandOutcome::Unknown { operation } if self.accepted => {
                Err(AgentError::UnknownExecution(operation))
            }
            CommandOutcome::RolledBack(
                Rejection::Body(failure) | Rejection::Statement(failure),
            ) if failure.sqlstate.as_deref() == Some("42501") => {
                Err(AgentError::Forbidden(POLICY_DENIED.into()))
            }
            other => unwrap_user_outcome(other)?,
        }
    }
}

fn decode_decision(
    mut res: Value,
    expected_id: &str,
    approve: bool,
) -> Result<Decision, StatementFailure> {
    let invalid = || StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid pending action decision".into(),
    };
    let status = res
        .get("status")
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    if status == "not_found" {
        return Ok(Err(AgentError::NotFound("pending action not found".into())));
    }
    let current = res
        .get("actionStatus")
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    if matches!(status, "expired" | "conflict") {
        if current.is_empty()
            || (status == "expired" && current != status)
            || normalize_status_filter(Some(current)).as_deref() != Ok(current)
        {
            return Err(invalid());
        }
        return Ok(Err(AgentError::Conflict(format!(
            "pending action is already in '{current}' state"
        ))));
    }
    if status != current
        || res.get("actionId").and_then(Value::as_str) != Some(expected_id)
        || res
            .get("decidedAt")
            .and_then(Value::as_str)
            .and_then(parse_strict)
            .is_none()
    {
        return Err(invalid());
    }
    match (approve, status) {
        (true, "cancelled") => {
            let reason = res
                .get("reason")
                .and_then(Value::as_str)
                .ok_or_else(invalid)?;
            return Ok(Err(AgentError::Forbidden(format!(
                "pending action cancelled: {reason}"
            ))));
        }
        (true, "executed" | "awaiting_org_approval" | "failed") => {
            if !res.get("resultSummary").is_some_and(Value::is_object) {
                return Err(invalid());
            }
        }
        (false, "rejected") => {}
        _ => return Err(invalid()),
    }
    // The SQL response strips nullable fields, while Edge requires explicit nulls.
    let fields = res.as_object_mut().ok_or_else(invalid)?;
    fields.entry("resultSummary").or_insert(Value::Null);
    fields.entry("errorDetail").or_insert(Value::Null);
    let mut response: AgentConfirmDecisionResponse =
        serde_json::from_value(res).map_err(|_| invalid())?;
    let imip_payload = response
        .result_summary
        .as_mut()
        .and_then(|s| s.remove("imipPayload"));
    if response
        .result_summary
        .as_ref()
        .is_some_and(|summary| summary.is_empty())
    {
        response.result_summary = None;
    }
    Ok(Ok(ConfirmDecisionOutcome {
        response,
        imip_payload,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_json_sorts_nested_keys_deterministically() {
        let a = json!({"b": 2, "a": {"z": 1, "m": [true, null]}});
        let b = json!({"a": {"m": [true, null], "z": 1}, "b": 2});
        assert_eq!(canonical_json_string(&a), canonical_json_string(&b));
        assert_eq!(
            sha256_hex(canonical_json_string(&a).as_bytes()),
            sha256_hex(canonical_json_string(&b).as_bytes())
        );
    }

    #[test]
    fn validates_uuid_params_strictly() {
        assert!(validate_uuid_param("91000100-0000-4000-8000-00000000A001", "actionId").is_ok());
        assert!(validate_uuid_param("not-a-uuid", "actionId").is_err());
    }

    #[test]
    fn parse_action_response_derives_grant_revoked_from_grant_active() {
        let id = "91000100-0000-4000-8000-00000000a001";
        for active in [false, true] {
            let row = json!({
                "status": "ok", "actionId": id, "agentGrantId": "91000100-0000-4000-8000-00000000a002",
                "actionStatus": if active {"pending"} else {"cancelled"},
                "grantActive": active, "featureEnabled": true, "grantName":"Test",
                "clientId":"personal_token", "toolName":"mail_send", "requiredScope":"mail:act",
                "summary":"Send", "payload":{}, "payloadSha256":"a".repeat(64),
                "createdAt":"2026-01-01T00:00:00Z","expiresAt":"2026-01-01T00:01:00Z",
                "decidedAt":null, "resultSummary":null, "errorDetail":null,
            });
            assert_eq!(
                parse_action_response(row, id).unwrap().grant_revoked,
                !active
            );
        }
    }

    #[test]
    fn validates_pending_action_list_status_filter() {
        assert_eq!(normalize_status_filter(None).unwrap(), "");
        assert_eq!(
            normalize_status_filter(Some("  PENDING ")).unwrap(),
            "pending"
        );
        assert_eq!(
            normalize_status_filter(Some("executed")).unwrap(),
            "executed"
        );
        assert!(normalize_status_filter(Some("bogus_status")).is_err());
    }

    #[test]
    fn derives_app_for_pending_action_across_all_domains() {
        assert_eq!(
            app_for_pending_action("mail_send", "mail:act"),
            Some("mail")
        );
        assert_eq!(
            app_for_pending_action("calendar_propose_mutate", "calendar:act"),
            Some("calendar")
        );
        assert_eq!(
            app_for_pending_action("drive_share", "drive:act"),
            Some("drive")
        );
        assert_eq!(
            app_for_pending_action("chat_post_message", "chat:act"),
            Some("chat")
        );
        assert_eq!(app_for_pending_action("mail_trash", ""), Some("mail"));
    }

    #[test]
    fn approval_refusal_omits_policy_and_operation_details() {
        let refusal = StatementFailure {
            sqlstate: Some("42501".into()),
            message: "confidential policy name".into(),
            hint: Some("confidential evidence".into()),
        };
        for rejection in [
            Rejection::Body(refusal.clone()),
            Rejection::Statement(refusal),
        ] {
            let result = ExecutionResult::default().finish(CommandOutcome::RolledBack(rejection));
            assert!(matches!(
                result,
                Err(AgentError::Forbidden(message))
                    if message == "approval denied by current access policy"
            ));
        }
    }

    #[test]
    fn approval_without_accepted_claim_never_reports_an_execution_receipt() {
        let operation = OperationId([7; 16]);
        let result = ExecutionResult::default().finish(CommandOutcome::Unknown { operation });
        assert!(matches!(result, Err(AgentError::UnknownOutcome(id)) if id == operation));
    }

    #[test]
    fn decision_maps_expired_to_conflict() {
        let res = json!({"status": "expired", "actionStatus": "expired"});
        assert!(matches!(
            decode_decision(res, "91000100-0000-4000-8000-00000000a001", true).unwrap(),
            Err(AgentError::Conflict(ref msg)) if msg.contains("expired")
        ));
    }
}
