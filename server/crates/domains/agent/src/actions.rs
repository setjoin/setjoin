//! Out-of-band `PendingAgentAction` confirmation service (`#724`).
//!
//! All `*:act` operations stage immutable payload snapshots (`status = 'pending'`)
//! bound to `AgentGrant` + canonical SHA-256 digest and wait for human approval
//! or rejection strictly over `ProtocolSurface::Http`.

use crate::{
    deadline, mailbox_envelope, map_principal_error, parse_reducer_json_owned, sha256_hex, sql,
    unwrap_user_outcome, user_envelope, AgentError,
};
use serde_json::{Map, Value};
use setjoin_authz::policy_gate::{GateAdmission, GateDenial, PolicyGate, ProtocolSurface};
use setjoin_authz::principals::{AgentPrincipal, SubmitCapability, TxFactory, UserPrincipal};
use setjoin_authz::token::KeySource;
use setjoin_contracts::ids::MailboxId;
use std::collections::BTreeMap;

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
) -> Result<setjoin_edge_contract::generated::AgentConfirmationRequiredPayload, AgentError> {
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
            None,
            parse_reducer_json_owned,
        )
        .await;
    let res = unwrap_user_outcome(outcome)?;

    let action_id = res
        .get("actionId")
        .and_then(Value::as_str)
        .ok_or_else(|| AgentError::Unavailable("missing staged actionId".into()))?
        .to_owned();
    let expires_at = res
        .get("expiresAt")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();

    Ok(
        setjoin_edge_contract::generated::AgentConfirmationRequiredPayload {
            status: "confirmation_required".into(),
            confirm_url: confirm_url_for(origin, &action_id),
            action_id,
            tool_name: tool_name.to_owned(),
            required_scope: required_scope.to_owned(),
            summary: res
                .get("summary")
                .and_then(Value::as_str)
                .unwrap_or(summary)
                .to_owned(),
            payload_sha256: res
                .get("payloadSha256")
                .and_then(Value::as_str)
                .unwrap_or(&payload_sha256)
                .to_owned(),
            expires_at,
        },
    )
}

fn value_to_btree(val: Option<&Value>) -> BTreeMap<String, Value> {
    match val.and_then(Value::as_object) {
        Some(obj) => obj.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        None => BTreeMap::new(),
    }
}

fn parse_action_response(
    v: &Value,
    agent_access_enabled: Option<bool>,
) -> Result<setjoin_edge_contract::generated::AgentPendingActionResponse, AgentError> {
    let status = v.get("status").and_then(Value::as_str).unwrap_or("");
    if status == "not_found" {
        return Err(AgentError::NotFound("pending action not found".into()));
    }
    let result_summary = v
        .get("resultSummary")
        .filter(|x| x.is_object())
        .map(|x| value_to_btree(Some(x)));
    Ok(
        setjoin_edge_contract::generated::AgentPendingActionResponse {
            action_id: v
                .get("actionId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            agent_grant_id: v
                .get("agentGrantId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            grant_name: v
                .get("grantName")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            grant_revoked: v
                .get("grantRevoked")
                .and_then(Value::as_bool)
                .unwrap_or_else(|| {
                    v.get("grantActive")
                        .and_then(Value::as_bool)
                        .is_some_and(|active| !active)
                }),
            client_id: v
                .get("clientId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            tool_name: v
                .get("toolName")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            required_scope: v
                .get("requiredScope")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            summary: v
                .get("summary")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            status: v
                .get("actionStatus")
                .and_then(Value::as_str)
                .unwrap_or(status)
                .to_owned(),
            payload: value_to_btree(v.get("payload")),
            payload_sha256: v
                .get("payloadSha256")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            expires_at: v
                .get("expiresAt")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            created_at: v
                .get("createdAt")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            decided_at: v
                .get("decidedAt")
                .and_then(Value::as_str)
                .map(str::to_owned),
            result_summary,
            error_detail: v
                .get("errorDetail")
                .and_then(Value::as_str)
                .map(str::to_owned),
            agent_access_enabled,
        },
    )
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

fn parse_pending_action_row(
    r: &setjoin_pg::Row,
) -> Result<setjoin_edge_contract::generated::AgentPendingActionResponse, AgentError> {
    let col_err = || AgentError::Unavailable("malformed agent_pending_actions row".into());
    let payload_raw: String = r.try_get(9).map_err(|_| col_err())?;
    let payload_val = serde_json::from_str::<Value>(&payload_raw).unwrap_or(Value::Null);
    let result_raw: Option<String> = r.try_get(14).map_err(|_| col_err())?;
    let result_summary = result_raw
        .as_deref()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .filter(|v| v.is_object())
        .map(|v| value_to_btree(Some(&v)));

    Ok(
        setjoin_edge_contract::generated::AgentPendingActionResponse {
            action_id: r.try_get(0).map_err(|_| col_err())?,
            agent_grant_id: r.try_get(1).map_err(|_| col_err())?,
            grant_name: r.try_get(2).map_err(|_| col_err())?,
            grant_revoked: r.try_get(3).map_err(|_| col_err())?,
            client_id: r.try_get(4).map_err(|_| col_err())?,
            tool_name: r.try_get(5).map_err(|_| col_err())?,
            required_scope: r.try_get(6).map_err(|_| col_err())?,
            summary: r.try_get(7).map_err(|_| col_err())?,
            status: r.try_get(8).map_err(|_| col_err())?,
            payload: value_to_btree(Some(&payload_val)),
            payload_sha256: r.try_get(10).map_err(|_| col_err())?,
            expires_at: r.try_get(11).map_err(|_| col_err())?,
            created_at: r.try_get(12).map_err(|_| col_err())?,
            decided_at: r.try_get(13).map_err(|_| col_err())?,
            result_summary,
            error_detail: r.try_get(15).map_err(|_| col_err())?,
            agent_access_enabled: Some(true),
        },
    )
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
    let pending_count: i32 = count_rows
        .first()
        .and_then(|r| r.try_get(0).ok())
        .unwrap_or(0);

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
) -> Result<setjoin_edge_contract::generated::AgentPendingActionResponse, AgentError> {
    let clean_id = validate_uuid_param(action_id, "actionId")?;
    let uid = agent.user().get();
    // PENDING_ACTION_GET may lazily transition expired 'pending' rows to 'expired',
    // so run it through read-write agent transaction.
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
            None,
            parse_reducer_json_owned,
        )
        .await;
    let res = unwrap_user_outcome(outcome)?;
    parse_action_response(&res, Some(true))
}

/// Human-only preview (`GET /api/v1/agent/confirm/{actionId}`, `ProtocolSurface::Http` ONLY).
pub async fn confirm_preview<K: KeySource + 'static>(
    tx: &TxFactory,
    policy_gate: &PolicyGate<K>,
    admission: &GateAdmission,
    action_id: &str,
) -> Result<setjoin_edge_contract::generated::AgentPendingActionResponse, AgentError> {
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
            None,
            parse_reducer_json_owned,
        )
        .await;
    let res = unwrap_user_outcome(outcome)?;
    parse_action_response(&res, Some(true))
}

#[derive(Clone, Debug)]
pub struct ConfirmDecisionOutcome {
    pub response: setjoin_edge_contract::generated::AgentConfirmDecisionResponse,
    pub imip_payload: Option<Value>,
}

#[derive(Debug)]
pub enum ConfirmExecution {
    Done(ConfirmDecisionOutcome),
    ExecuteMailSendWorker {
        action_id: String,
        submit_cap: SubmitCapability,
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
    let preview_env = user_envelope(
        plain_user.user(),
        &format!("confirm-read:{clean_id}"),
        &clean_id,
    );
    let preview_outcome = tx
        .run_user_write_contract_pipelined(
            &plain_user,
            &preview_env,
            deadline(),
            &sql::PENDING_ACTION_GET,
            &[&uid, &clean_id],
            None,
            parse_reducer_json_owned,
        )
        .await;
    let preview_val = unwrap_user_outcome(preview_outcome)?;
    let preview_status = preview_val
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("");
    if preview_status == "not_found" {
        return Err(AgentError::NotFound("pending action not found".into()));
    }
    let grant_id = preview_val
        .get("agentGrantId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let required_scope = preview_val
        .get("requiredScope")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let tool_name = preview_val
        .get("toolName")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let target_mailbox_id = preview_val.get("targetMailboxId").and_then(Value::as_i64);
    let current_status = preview_val
        .get("actionStatus")
        .and_then(Value::as_str)
        .unwrap_or(preview_status)
        .to_owned();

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
            .run_user_write_contract_pipelined(
                &plain_user,
                &env,
                deadline(),
                &sql::PENDING_ACTION_REJECT,
                &[&uid, &clean_id, &reason_txt, &client_ip],
                None,
                parse_reducer_json_owned,
            )
            .await;
        let res = unwrap_user_outcome(outcome)?;
        return map_decide_reducer_result(&res).map(ConfirmExecution::Done);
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
        Err(other) => {
            return Err(AgentError::Forbidden(format!(
                "policy gate denied confirmation: {other:?}"
            )));
        }
    }

    // Mint the scoped principal with agent-grant attribution so both
    // app.current_agent_grant_id and (for mail/calendar) app.current_mailbox_id
    // are installed on the PostgreSQL transaction preamble.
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
            match tool_name.as_str() {
                "mail_send" => {
                    let submit_cap = mb_principal.require_submit().map_err(map_principal_error)?;
                    return Ok(ConfirmExecution::ExecuteMailSendWorker {
                        action_id: clean_id,
                        submit_cap,
                    });
                }
                "mail_trash" => {
                    let cap = mb_principal.require_mutate().map_err(map_principal_error)?;
                    tx.run_mailbox_write_contract_pipelined(
                        &cap,
                        &env,
                        deadline(),
                        &sql::PENDING_ACTION_CLAIM_AND_EXECUTE_MAILBOX,
                        &[&uid, &clean_id, &client_ip],
                        None,
                        parse_reducer_json_owned,
                    )
                    .await
                }
                "calendar_propose_mutate" => {
                    let cap = mb_principal
                        .require_manage_calendar()
                        .map_err(map_principal_error)?;
                    tx.run_calendar_write_contract_pipelined(
                        &cap,
                        &env,
                        deadline(),
                        &sql::PENDING_ACTION_CLAIM_AND_EXECUTE_MAILBOX,
                        &[&uid, &clean_id, &client_ip],
                        None,
                        parse_reducer_json_owned,
                    )
                    .await
                }
                _ => unreachable!(),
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
            tx.run_user_write_contract_pipelined(
                &attributed_user,
                &env,
                deadline(),
                &sql::PENDING_ACTION_CLAIM_AND_EXECUTE,
                &[&uid, &clean_id, &client_ip],
                None,
                parse_reducer_json_owned,
            )
            .await
        }
    };
    let res = unwrap_user_outcome(outcome)?;
    map_decide_reducer_result(&res).map(ConfirmExecution::Done)
}

pub fn map_decide_reducer_result(res: &Value) -> Result<ConfirmDecisionOutcome, AgentError> {
    let status = res.get("status").and_then(Value::as_str).unwrap_or("");
    match status {
        "not_found" => Err(AgentError::NotFound("pending action not found".into())),
        "conflict" | "expired" => {
            let cur =
                res.get("actionStatus")
                    .and_then(Value::as_str)
                    .unwrap_or(if status == "expired" {
                        "expired"
                    } else {
                        "decided"
                    });
            Err(AgentError::Conflict(format!(
                "pending action is already in '{cur}' state"
            )))
        }
        "cancelled" => {
            let reason = res
                .get("reason")
                .and_then(Value::as_str)
                .or_else(|| res.get("errorDetail").and_then(Value::as_str))
                .unwrap_or("grant_revoked_or_policy_disallowed");
            Err(AgentError::Forbidden(format!(
                "pending action cancelled: {reason}"
            )))
        }
        _ => {
            let mut summary_obj: Map<String, Value> = res
                .get("resultSummary")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            let imip_payload = summary_obj.remove("imipPayload");
            let result_summary = if summary_obj.is_empty() {
                None
            } else {
                Some(summary_obj.into_iter().collect())
            };
            Ok(ConfirmDecisionOutcome {
                response: setjoin_edge_contract::generated::AgentConfirmDecisionResponse {
                    action_id: res
                        .get("actionId")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned(),
                    status: res
                        .get("actionStatus")
                        .and_then(Value::as_str)
                        .unwrap_or(status)
                        .to_owned(),
                    decided_at: res
                        .get("decidedAt")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned(),
                    result_summary,
                    error_detail: res
                        .get("errorDetail")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                },
                imip_payload,
            })
        }
    }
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
        let inactive = json!({
            "status": "ok",
            "actionId": "91000100-0000-4000-8000-00000000A001",
            "agentGrantId": "91000100-0000-4000-8000-00000000A002",
            "actionStatus": "cancelled",
            "grantActive": false
        });
        assert!(
            parse_action_response(&inactive, Some(true))
                .unwrap()
                .grant_revoked
        );

        let active = json!({
            "status": "ok",
            "actionId": "91000100-0000-4000-8000-00000000A001",
            "agentGrantId": "91000100-0000-4000-8000-00000000A002",
            "actionStatus": "pending",
            "grantActive": true
        });
        assert!(
            !parse_action_response(&active, Some(true))
                .unwrap()
                .grant_revoked
        );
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
    fn map_decide_reducer_result_maps_expired_to_conflict() {
        let res = json!({"status": "expired", "actionStatus": "expired"});
        assert!(matches!(
            map_decide_reducer_result(&res),
            Err(AgentError::Conflict(ref msg)) if msg.contains("expired")
        ));
    }
}
