//! User-scoped `AgentGrant` lifecycle and audit query operations (`ProtocolSurface::Http` ONLY).
use crate::{
    deadline, generate_personal_token, parse_reducer_json, sha256_hex, sql, unwrap_user_outcome,
    user_envelope, AgentError,
};
use serde_json::{json, Value};
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_edge_contract::generated::{
    AgentAuditEntry, AgentAuditListResponse, AgentGrantSummary, AgentGrantsListResponse,
    AgentPolicySummary, CreateAgentGrantRequest, CreateAgentGrantResponse,
    RevokeAgentGrantResponse, UpdateAgentGrantRequest,
};
use setjoin_pg::Row;

fn parse_grant_row(r: &Row) -> Result<AgentGrantSummary, AgentError> {
    let col_err = || AgentError::Unavailable("malformed agent_grants row".into());
    Ok(AgentGrantSummary {
        id: r.try_get(0).map_err(|_| col_err())?,
        name: r.try_get(1).map_err(|_| col_err())?,
        client_id: r.try_get(2).map_err(|_| col_err())?,
        token_kind: r.try_get(3).map_err(|_| col_err())?,
        token_prefix: r.try_get(4).map_err(|_| col_err())?,
        scopes: r.try_get(5).map_err(|_| col_err())?,
        allow_delegated_mailboxes: r.try_get(6).map_err(|_| col_err())?,
        created_at: r.try_get(7).map_err(|_| col_err())?,
        last_used_at: r.try_get(8).map_err(|_| col_err())?,
        expires_at: r.try_get(9).map_err(|_| col_err())?,
        revoked_at: r.try_get(10).map_err(|_| col_err())?,
        revoked_reason: r.try_get(11).map_err(|_| col_err())?,
    })
}

fn parse_policy_row(r: &Row) -> Result<AgentPolicySummary, AgentError> {
    let col_err = || AgentError::Unavailable("malformed agent_org_policies row".into());
    Ok(AgentPolicySummary {
        max_scopes: r.try_get(0).map_err(|_| col_err())?,
        grant_default_ttl_seconds: r.try_get(1).map_err(|_| col_err())?,
        grant_max_ttl_seconds: r.try_get(2).map_err(|_| col_err())?,
        grant_idle_ttl_seconds: r.try_get(3).map_err(|_| col_err())?,
        pending_action_default_ttl_seconds: r.try_get(4).map_err(|_| col_err())?,
        pending_action_max_ttl_seconds: r.try_get(5).map_err(|_| col_err())?,
    })
}

pub async fn list_grants(
    tx: &TxFactory,
    user: &UserPrincipal,
) -> Result<AgentGrantsListResponse, AgentError> {
    if !crate::is_feature_enabled(tx).await? {
        return Err(AgentError::FeatureDisabled);
    }
    let uid = user.user().get();
    let policy_rows = tx
        .run_public_read_contract(&sql::AGENT_ORG_POLICY, &[])
        .await
        .map_err(AgentError::from_failure)?;
    let policy = policy_rows
        .first()
        .ok_or_else(|| AgentError::Unavailable("missing agent_org_policies row".into()))?;
    let policy = parse_policy_row(policy)?;

    let grant_rows = tx
        .run_user_read_contract(user, &sql::LIST_GRANTS, &[&uid])
        .await
        .map_err(AgentError::from_failure)?;
    let mut grants = Vec::with_capacity(grant_rows.len());
    for row in &grant_rows {
        grants.push(parse_grant_row(row)?);
    }
    Ok(AgentGrantsListResponse { grants, policy })
}

pub async fn create_grant(
    tx: &TxFactory,
    user: &UserPrincipal,
    session_claims_json: &str,
    reauth_token: Option<&str>,
    client_ip: &str,
    req: CreateAgentGrantRequest,
) -> Result<CreateAgentGrantResponse, AgentError> {
    if !crate::is_feature_enabled(tx).await? {
        return Err(AgentError::FeatureDisabled);
    }
    let name = req.name.trim().to_owned();
    if name.is_empty() {
        return Err(AgentError::InvalidArgument("name is required".into()));
    }
    let (raw_token, token_hash, token_prefix) = generate_personal_token()?;
    let step_up_hash = reauth_token
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| sha256_hex(s.as_bytes()))
        .unwrap_or_default();

    let uid = user.user().get();
    let allow_delegated = req.allow_delegated_mailboxes.unwrap_or(false);
    let env = user_envelope(
        user.user(),
        &format!("create:{uid}:{token_prefix}"),
        &format!("{name}:{token_hash}"),
    );
    let outcome = tx
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::CREATE_GRANT,
            &[
                &uid,
                &session_claims_json,
                &step_up_hash,
                &name,
                &req.scopes,
                &allow_delegated,
                &req.ttl_seconds,
                &token_hash,
                &token_prefix,
                &client_ip,
            ],
            None,
            |rows| parse_reducer_json(&rows),
        )
        .await;
    let body = unwrap_user_outcome(outcome)?;
    match body.get("status").and_then(Value::as_str) {
        Some("reauth") => {
            let reason = body
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("step_up_required")
                .to_owned();
            let factors = body.get("factors").cloned().unwrap_or_else(|| json!([]));
            Err(AgentError::StepUpRequired {
                reason,
                required_factors: factors,
            })
        }
        Some("created") => {
            let grant_id = body
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| AgentError::Unavailable("missing grant id".into()))?
                .to_owned();
            let rows = tx
                .run_user_read_contract(user, &sql::GET_GRANT, &[&uid, &grant_id])
                .await
                .map_err(AgentError::from_failure)?;
            let row = rows
                .first()
                .ok_or_else(|| AgentError::Unavailable("created grant not readable".into()))?;
            Ok(CreateAgentGrantResponse {
                grant: parse_grant_row(row)?,
                token: raw_token,
            })
        }
        _ => Err(AgentError::Unavailable(
            "unexpected grant_create status".into(),
        )),
    }
}

pub async fn update_grant(
    tx: &TxFactory,
    user: &UserPrincipal,
    session_claims_json: &str,
    reauth_token: Option<&str>,
    client_ip: &str,
    grant_id: &str,
    req: UpdateAgentGrantRequest,
) -> Result<AgentGrantSummary, AgentError> {
    if !crate::is_feature_enabled(tx).await? {
        return Err(AgentError::FeatureDisabled);
    }
    if !is_valid_uuid_ascii(grant_id) {
        return Err(AgentError::NotFound("invalid grant id".into()));
    }
    let step_up_hash = reauth_token
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| sha256_hex(s.as_bytes()))
        .unwrap_or_default();
    let uid = user.user().get();
    let grant_id_owned = grant_id.to_owned();
    let env = user_envelope(
        user.user(),
        &format!("widen:{uid}:{grant_id}"),
        &format!("{grant_id}:{:?}:{:?}", req.name, req.scopes),
    );
    let outcome = tx
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::WIDEN_GRANT,
            &[
                &uid,
                &session_claims_json,
                &step_up_hash,
                &grant_id_owned,
                &req.name,
                &req.scopes,
                &req.allow_delegated_mailboxes,
                &client_ip,
            ],
            None,
            |rows| parse_reducer_json(&rows),
        )
        .await;
    let body = unwrap_user_outcome(outcome)?;
    match body.get("status").and_then(Value::as_str) {
        Some("reauth") => {
            let reason = body
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("step_up_required")
                .to_owned();
            let factors = body.get("factors").cloned().unwrap_or_else(|| json!([]));
            Err(AgentError::StepUpRequired {
                reason,
                required_factors: factors,
            })
        }
        Some("updated") => {
            let rows = tx
                .run_user_read_contract(user, &sql::GET_GRANT, &[&uid, &grant_id_owned])
                .await
                .map_err(AgentError::from_failure)?;
            let row = rows
                .first()
                .ok_or_else(|| AgentError::NotFound("agent grant not found".into()))?;
            parse_grant_row(row)
        }
        _ => Err(AgentError::Unavailable(
            "unexpected grant_widen status".into(),
        )),
    }
}

pub async fn revoke_grant(
    tx: &TxFactory,
    user: &UserPrincipal,
    client_ip: &str,
    grant_id: &str,
) -> Result<RevokeAgentGrantResponse, AgentError> {
    if !crate::is_feature_enabled(tx).await? {
        return Err(AgentError::FeatureDisabled);
    }
    if !is_valid_uuid_ascii(grant_id) {
        return Err(AgentError::NotFound("invalid grant id".into()));
    }
    let uid = user.user().get();
    let grant_id_owned = grant_id.to_owned();
    let env = user_envelope(user.user(), &format!("revoke:{uid}:{grant_id}"), grant_id);
    let outcome = tx
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::REVOKE_GRANT,
            &[&uid, &grant_id_owned, &"user_revoked", &client_ip],
            None,
            |rows| parse_reducer_json(&rows),
        )
        .await;
    let body = unwrap_user_outcome(outcome)?;
    Ok(RevokeAgentGrantResponse {
        revoked: body.get("status").and_then(Value::as_str) == Some("revoked"),
        grant_id: grant_id_owned,
    })
}

pub async fn list_audit(
    tx: &TxFactory,
    user: &UserPrincipal,
    limit: Option<i64>,
) -> Result<AgentAuditListResponse, AgentError> {
    if !crate::is_feature_enabled(tx).await? {
        return Err(AgentError::FeatureDisabled);
    }
    let uid = user.user().get();
    let clamped = limit.unwrap_or(50).clamp(1, 200);
    let rows = tx
        .run_user_read_contract(user, &sql::LIST_AUDIT, &[&uid, &clamped])
        .await
        .map_err(AgentError::from_failure)?;
    let col_err = || AgentError::Unavailable("malformed agent_audit_log row".into());
    let mut entries = Vec::with_capacity(rows.len());
    for r in &rows {
        entries.push(AgentAuditEntry {
            id: r.try_get(0).map_err(|_| col_err())?,
            occurred_at: r.try_get(1).map_err(|_| col_err())?,
            agent_grant_id: r.try_get(2).map_err(|_| col_err())?,
            client_id: r.try_get(3).map_err(|_| col_err())?,
            surface: r.try_get(4).map_err(|_| col_err())?,
            tool_or_action: r.try_get(5).map_err(|_| col_err())?,
            target_type: r.try_get(6).map_err(|_| col_err())?,
            target_ids: r.try_get(7).map_err(|_| col_err())?,
            outcome: r.try_get(8).map_err(|_| col_err())?,
            confirmation_id: r.try_get(9).map_err(|_| col_err())?,
        });
    }
    Ok(AgentAuditListResponse { entries })
}

fn is_valid_uuid_ascii(raw: &str) -> bool {
    let b = raw.as_bytes();
    if b.len() != 36 {
        return false;
    }
    b.iter().enumerate().all(|(i, c)| match i {
        8 | 13 | 18 | 23 => *c == b'-',
        _ => c.is_ascii_hexdigit(),
    })
}
