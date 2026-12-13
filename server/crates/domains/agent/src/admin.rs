//! Organization-wide Agent Access governance & org audit export (#727, ARCH-039).
//!
//! Strictly HTTP Admin surface only: every read/write operates through
//! [`TxFactory`] admin capabilities (`AdminRead`, `AdminSensitiveRead`,
//! `AdminWriteTx` with `SqlAuditPosture::ReducerWritesCoreAudit`) backed by
//! `AdminWorkerPool` and reach-enforced PL/pgSQL reducers.

use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use setjoin_authz::principals::{AdminPermissionProof, TxFactory};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::CommandEnvelope,
    csv::{escape_formula, record},
    ids::{ActorId, Digest, Generation, OperationId},
};
use setjoin_db::lifecycle::accepted_contract;
use setjoin_edge_contract::generated::{
    AdminAgentAuditEntry, AdminAgentAuditResponse, AdminAgentFeatureSetResponse,
    AdminAgentGrantRevokeResponse, AdminAgentGrantsResponse, AdminAgentOAuthClientResponse,
    AdminAgentOAuthClientRevokeResponse, AdminAgentOverviewResponse, AdminAgentPolicySetResponse,
};
pub use setjoin_edge_contract::generated::{
    AdminAgentFeatureSetRequest, AdminAgentGrantRevokeRequest, AdminAgentOAuthClientRevokeRequest,
    AdminAgentOAuthClientUpsertRequest, AdminAgentPolicySetRequest,
};
use setjoin_pg::{AuditEvent, CommandOutcome, ReceiptCommand, Rejection, Row, StatementFailure};
use sha2::{Digest as _, Sha256};

use crate::actions::validate_uuid_param;
use crate::cimd::validate_redirect_uri;
use crate::{sql, AgentError};

pub const FAMILY: &str = "F22";

pub const OVERVIEW_PERMS: &[&str] = &[
    "roles.manage",
    "system.config",
    "access.policy_read",
    "access.policy_write",
    "audit.read",
    "audit.export",
];
pub const FEATURE_PERMS: &[&str] = &["system.config"];
pub const POLICY_WRITE_PERMS: &[&str] = &["roles.manage", "access.policy_write", "system.config"];
pub const GRANTS_READ_PERMS: &[&str] = &["roles.manage", "access.policy_read", "users.read"];
pub const GRANT_REVOKE_PERMS: &[&str] = &["roles.manage", "access.policy_write", "users.suspend"];
pub const AUDIT_READ_PERMS: &[&str] = &["audit.read", "audit.export"];
pub const AUDIT_EXPORT_PERMS: &[&str] = &["audit.export"];

#[derive(Clone, Debug, Default)]
pub struct AuditQueryFilter {
    pub user_id: Option<i64>,
    pub grant_id: Option<String>,
    pub client_id: Option<String>,
    pub tool: Option<String>,
    pub outcome: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub query: Option<String>,
    pub limit: Option<i32>,
    pub offset: Option<i32>,
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

fn envelope(
    actor: ActorId,
    generation: Generation,
    operation: [u8; 16],
    payload: &str,
) -> CommandEnvelope<()> {
    CommandEnvelope {
        operation: OperationId(operation),
        authority: AuthorityKey {
            scope: ResourceScope::User(actor),
            actor,
            generation,
        },
        binding: accepted_contract(),
        payload_digest: Digest(Sha256::digest(payload.as_bytes()).into()),
        command: (),
    }
}

fn receipt(command: &'static str) -> ReceiptCommand {
    ReceiptCommand {
        family: FAMILY,
        command,
    }
}

fn invalid_result(message: &str) -> StatementFailure {
    StatementFailure {
        sqlstate: None,
        hint: None,
        message: message.to_owned(),
    }
}

fn map_outcome<T>(outcome: CommandOutcome<T, StatementFailure>) -> Result<T, AgentError> {
    match outcome {
        CommandOutcome::Committed(value) => Ok(value),
        CommandOutcome::RolledBack(rej) => Err(map_rejection(rej)),
        CommandOutcome::Unknown { operation } => Err(AgentError::UnknownOutcome(operation)),
    }
}

fn map_rejection(rej: Rejection<StatementFailure>) -> AgentError {
    match rej {
        Rejection::Statement(f) | Rejection::Body(f) => map_failure(f),
        Rejection::Unavailable => AgentError::Unavailable("database unavailable".into()),
        Rejection::Authority(e) => AgentError::Unavailable(format!("authority error: {e:?}")),
        Rejection::CommitRefused(code) => {
            AgentError::Unavailable(format!("commit refused: {code}"))
        }
    }
}

fn map_failure(failure: StatementFailure) -> AgentError {
    match failure.sqlstate.as_deref() {
        Some("BZ330") => AgentError::Forbidden(failure.message),
        Some("BZ331") => AgentError::InvalidArgument(failure.message),
        Some("BZ332") => AgentError::NotFound(failure.message),
        _ => AgentError::from_failure(failure),
    }
}

fn parse_json_rows<T: DeserializeOwned>(rows: &[Row]) -> Result<T, StatementFailure> {
    let row = rows
        .first()
        .ok_or_else(|| invalid_result("missing reducer response row"))?;
    let raw: String = row
        .try_get(0)
        .map_err(|_| invalid_result("invalid reducer text column"))?;
    serde_json::from_str::<T>(&raw)
        .map_err(|e| invalid_result(&format!("invalid reducer JSON payload: {e}")))
}

fn trim_opt(s: Option<&str>) -> Option<String> {
    s.map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

fn build_audit_event(
    action: &str,
    target_type: &str,
    ip: Option<&str>,
    reason: Option<&str>,
) -> Result<AuditEvent, AgentError> {
    let mut ev =
        AuditEvent::new(action, target_type).map_err(|e| AgentError::Unavailable(e.to_string()))?;
    if let Some(ip) = trim_opt(ip) {
        ev = ev.with_ip(ip);
    }
    if let Some(reason) = trim_opt(reason) {
        ev = ev.with_notes(reason);
    }
    Ok(ev)
}

fn area_matches(areas: &[String], candidates: &[&str]) -> bool {
    areas.iter().any(|area| {
        let norm = area.trim().to_ascii_lowercase();
        candidates.iter().any(|c| *c == norm)
    })
}

pub async fn reason_required_for(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    candidates: &[&str],
) -> Result<bool, AgentError> {
    let ov = overview(factory, admin).await?;
    Ok(area_matches(
        &ov.audit_policy.reason_required_areas,
        candidates,
    ))
}

/// Inspect organization Agent Access overview (feature flag, org policy, OAuth clients, audit policy).
pub async fn overview(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
) -> Result<AdminAgentOverviewResponse, AgentError> {
    let rows = factory
        .run_admin_read_contract(admin, &sql::ADMIN_OVERVIEW_GET, &[])
        .await
        .map_err(map_failure)?;
    parse_json_rows::<AdminAgentOverviewResponse>(&rows).map_err(map_failure)
}

/// Toggle `feature.agent_access` org-wide; turning OFF cancels open `PendingAgentAction`s.
pub async fn set_feature(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    req: &AdminAgentFeatureSetRequest,
    header_reason: Option<&str>,
    ip: Option<&str>,
    operation: [u8; 16],
) -> Result<AdminAgentFeatureSetResponse, AgentError> {
    let reason = trim_opt(req.reason.as_deref()).or_else(|| trim_opt(header_reason));
    if reason_required_for(factory, admin, &["agent", "system", "security"]).await?
        && reason.is_none()
    {
        return Err(AgentError::InvalidArgument("reason_required".into()));
    }
    let ip_opt = trim_opt(ip);
    let payload = format!("feature:{}:{:?}", req.enabled, reason);
    let env = envelope(admin.actor(), admin.generation(), operation, &payload);
    let outcome = factory
        .run_admin_audited_reducer_contract(
            admin,
            &env,
            deadline(),
            &sql::ADMIN_FEATURE_SET,
            &[&req.enabled, &reason, &ip_opt],
            Some(receipt("agent_admin_feature_set")),
            |rows, _audited| parse_json_rows::<AdminAgentFeatureSetResponse>(&rows),
        )
        .await;
    map_outcome(outcome)
}

/// Update org-wide Agent Access scopes, client allowlist, CIMD settings, TTL caps, and audit retention.
pub async fn set_policy(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    req: &AdminAgentPolicySetRequest,
    header_reason: Option<&str>,
    ip: Option<&str>,
    operation: [u8; 16],
) -> Result<AdminAgentPolicySetResponse, AgentError> {
    let reason = trim_opt(req.reason.as_deref()).or_else(|| trim_opt(header_reason));
    let current = overview(factory, admin).await?;
    if area_matches(
        &current.audit_policy.reason_required_areas,
        &["agent", "roles", "access", "system"],
    ) && reason.is_none()
    {
        return Err(AgentError::InvalidArgument("reason_required".into()));
    }

    let cimd_enabled = req.cimd_enabled.unwrap_or(current.policy.cimd_enabled);
    let grant_default_ttl = req
        .grant_default_ttl_seconds
        .unwrap_or(current.policy.grant_default_ttl_seconds);
    let grant_max_ttl = req
        .grant_max_ttl_seconds
        .unwrap_or(current.policy.grant_max_ttl_seconds);
    let grant_idle_ttl = req
        .grant_idle_ttl_seconds
        .unwrap_or(current.policy.grant_idle_ttl_seconds);
    let pa_default_ttl = req
        .pending_action_default_ttl_seconds
        .unwrap_or(current.policy.pending_action_default_ttl_seconds);
    let pa_max_ttl = req
        .pending_action_max_ttl_seconds
        .unwrap_or(current.policy.pending_action_max_ttl_seconds);
    let retention_days = req
        .audit_retention_days
        .unwrap_or(current.policy.audit_retention_days);

    let ip_opt = trim_opt(ip);
    let payload = format!(
        "policy:{:?}:{cimd_enabled}:{grant_max_ttl}:{pa_max_ttl}:{retention_days}",
        req.max_scopes
    );
    let env = envelope(admin.actor(), admin.generation(), operation, &payload);
    let outcome = factory
        .run_admin_audited_reducer_contract(
            admin,
            &env,
            deadline(),
            &sql::ADMIN_POLICY_SET,
            &[
                &req.max_scopes,
                &req.allowed_client_ids,
                &cimd_enabled,
                &req.cimd_allowed_domains,
                &grant_default_ttl,
                &grant_max_ttl,
                &grant_idle_ttl,
                &pa_default_ttl,
                &pa_max_ttl,
                &retention_days,
                &reason,
                &ip_opt,
            ],
            Some(receipt("agent_admin_policy_set")),
            |rows, _audited| parse_json_rows::<AdminAgentPolicySetResponse>(&rows),
        )
        .await;
    map_outcome(outcome)
}

/// Add or update an admin-allowlisted OAuth 2.1 client.
pub async fn upsert_client(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    req: &AdminAgentOAuthClientUpsertRequest,
    header_reason: Option<&str>,
    ip: Option<&str>,
    operation: [u8; 16],
) -> Result<AdminAgentOAuthClientResponse, AgentError> {
    let reason = trim_opt(req.reason.as_deref()).or_else(|| trim_opt(header_reason));
    if reason_required_for(factory, admin, &["agent", "roles", "access"]).await? && reason.is_none()
    {
        return Err(AgentError::InvalidArgument("reason_required".into()));
    }
    let client_id = req.client_id.trim();
    let client_name = req.client_name.trim();
    if client_id.is_empty() || client_name.is_empty() || req.redirect_uris.is_empty() {
        return Err(AgentError::InvalidArgument(
            "clientId, clientName, and at least one redirectUri are required".into(),
        ));
    }
    let mut validated_uris = Vec::with_capacity(req.redirect_uris.len());
    for raw in &req.redirect_uris {
        let normalized =
            validate_redirect_uri(raw).map_err(|e| AgentError::InvalidArgument(e.to_string()))?;
        validated_uris.push(normalized);
    }

    let ip_opt = trim_opt(ip);
    let payload = format!("client_upsert:{client_id}:{client_name}");
    let env = envelope(admin.actor(), admin.generation(), operation, &payload);
    let outcome = factory
        .run_admin_audited_reducer_contract(
            admin,
            &env,
            deadline(),
            &sql::ADMIN_OAUTH_CLIENT_UPSERT,
            &[
                &client_id,
                &client_name,
                &validated_uris,
                &req.allowed_scopes,
                &reason,
                &ip_opt,
            ],
            Some(receipt("agent_admin_oauth_client_upsert")),
            |rows, _audited| parse_json_rows::<AdminAgentOAuthClientResponse>(&rows),
        )
        .await;
    map_outcome(outcome)
}

/// Revoke an OAuth 2.1 client and optionally revoke active grants bound to it.
pub async fn revoke_client(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    req: &AdminAgentOAuthClientRevokeRequest,
    header_reason: Option<&str>,
    ip: Option<&str>,
    operation: [u8; 16],
) -> Result<AdminAgentOAuthClientRevokeResponse, AgentError> {
    let reason = trim_opt(req.reason.as_deref()).or_else(|| trim_opt(header_reason));
    if reason_required_for(factory, admin, &["agent", "roles", "access"]).await? && reason.is_none()
    {
        return Err(AgentError::InvalidArgument("reason_required".into()));
    }
    let client_id = req.client_id.trim();
    if client_id.is_empty() {
        return Err(AgentError::InvalidArgument("clientId is required".into()));
    }
    let revoke_active_grants = req.revoke_active_grants.unwrap_or(true);
    let ip_opt = trim_opt(ip);
    let payload = format!("client_revoke:{client_id}:{revoke_active_grants}");
    let env = envelope(admin.actor(), admin.generation(), operation, &payload);
    let outcome = factory
        .run_admin_audited_reducer_contract(
            admin,
            &env,
            deadline(),
            &sql::ADMIN_OAUTH_CLIENT_REVOKE,
            &[&client_id, &revoke_active_grants, &reason, &ip_opt],
            Some(receipt("agent_admin_oauth_client_revoke")),
            |rows, _audited| parse_json_rows::<AdminAgentOAuthClientRevokeResponse>(&rows),
        )
        .await;
    map_outcome(outcome)
}

/// Inspect active/recent user AgentGrants within admin reach (audit-before-read via AdminSensitiveRead).
#[allow(clippy::too_many_arguments)]
pub async fn list_grants(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    granted_perms: &[String],
    query: Option<&str>,
    status: Option<&str>,
    user_id: Option<i64>,
    limit: Option<i32>,
    offset: Option<i32>,
    ip: Option<&str>,
) -> Result<AdminAgentGrantsResponse, AgentError> {
    let q_owned = trim_opt(query);
    let status_owned = trim_opt(status);
    let perms_owned = granted_perms.to_vec();
    let lim = limit.unwrap_or(50).clamp(1, 200);
    let off = offset.unwrap_or(0).max(0);
    let audit = build_audit_event("agent_grants.admin_list", "agent_grant", ip, None)?;

    let rows = factory
        .run_admin_sensitive_read_with(admin, &audit, async move |tx| {
            tx.query_contract(
                &sql::ADMIN_GRANTS_LIST,
                &[
                    &admin.actor().get(),
                    &perms_owned,
                    &q_owned,
                    &status_owned,
                    &user_id,
                    &lim,
                    &off,
                ],
            )
            .await
        })
        .await
        .map_err(map_failure)?;

    parse_json_rows::<AdminAgentGrantsResponse>(&rows).map_err(map_failure)
}

/// Emergency-revoke any user's AgentGrant within admin reach.
pub async fn revoke_grant(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    granted_perms: &[String],
    grant_id: &str,
    reason: Option<&str>,
    ip: Option<&str>,
    operation: [u8; 16],
) -> Result<AdminAgentGrantRevokeResponse, AgentError> {
    let grant_id = validate_uuid_param(grant_id, "grantId")?;
    let reason = trim_opt(reason);
    if reason_required_for(factory, admin, &["agent", "roles", "access", "users"]).await?
        && reason.is_none()
    {
        return Err(AgentError::InvalidArgument("reason_required".into()));
    }
    let ip_opt = trim_opt(ip);
    let perms_owned = granted_perms.to_vec();
    let payload = format!("grant_revoke:{grant_id}:{:?}", reason);
    let env = envelope(admin.actor(), admin.generation(), operation, &payload);
    let outcome = factory
        .run_admin_audited_reducer_contract(
            admin,
            &env,
            deadline(),
            &sql::ADMIN_GRANT_REVOKE,
            &[&perms_owned, &grant_id, &reason, &ip_opt],
            Some(receipt("agent_admin_grant_revoke")),
            |rows, _audited| parse_json_rows::<AdminAgentGrantRevokeResponse>(&rows),
        )
        .await;
    map_outcome(outcome)
}

/// Query or export org-wide `agent_audit_log` within admin reach and `audit_policy` retention posture.
pub async fn query_audit(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    granted_perms: &[String],
    filter: &AuditQueryFilter,
    ip: Option<&str>,
    is_export: bool,
    reason: Option<&str>,
) -> Result<AdminAgentAuditResponse, AgentError> {
    let grant_id = match trim_opt(filter.grant_id.as_deref()) {
        Some(gid) => Some(validate_uuid_param(&gid, "grantId")?),
        None => None,
    };
    let reason_trimmed = trim_opt(reason);
    if is_export
        && reason_required_for(
            factory,
            admin,
            &["agent", "audit", "audit.export", "audit_export"],
        )
        .await?
        && reason_trimmed.is_none()
    {
        return Err(AgentError::InvalidArgument("reason_required".into()));
    }

    let action = if is_export {
        "agent_audit.export"
    } else {
        "agent_audit.query"
    };
    let audit = build_audit_event(action, "agent_audit_log", ip, reason_trimmed.as_deref())?;

    let perms_owned = granted_perms.to_vec();
    let user_id = filter.user_id;
    let client_id = trim_opt(filter.client_id.as_deref());
    let tool = trim_opt(filter.tool.as_deref());
    let outcome = trim_opt(filter.outcome.as_deref());
    let from = trim_opt(filter.from.as_deref());
    let to = trim_opt(filter.to.as_deref());
    let q = trim_opt(filter.query.as_deref());
    let lim = if is_export {
        filter.limit.unwrap_or(5000).clamp(1, 5000)
    } else {
        filter.limit.unwrap_or(50).clamp(1, 200)
    };
    let off = filter.offset.unwrap_or(0).max(0);

    let rows = factory
        .run_admin_sensitive_read_with(admin, &audit, async move |tx| {
            tx.query_contract(
                &sql::ADMIN_AUDIT_QUERY,
                &[
                    &admin.actor().get(),
                    &perms_owned,
                    &user_id,
                    &grant_id,
                    &client_id,
                    &tool,
                    &outcome,
                    &from,
                    &to,
                    &q,
                    &lim,
                    &off,
                ],
            )
            .await
        })
        .await
        .map_err(map_failure)?;

    parse_json_rows::<AdminAgentAuditResponse>(&rows).map_err(map_failure)
}

/// Format queried org-wide `agent_audit_log` rows as CSV with spreadsheet formula escaping.
pub fn audit_entries_to_csv(entries: &[AdminAgentAuditEntry]) -> String {
    let mut out = String::from(
        "id,occurred_at,user_id,user_email,agent_grant_id,client_id,surface,tool_or_action,target_type,target_ids,outcome,confirmation_id,metadata\n",
    );
    for entry in entries {
        let target_ids_joined = entry.target_ids.join(" ");
        let metadata_json = serde_json::to_string(&entry.metadata).unwrap_or_else(|_| "{}".into());
        let cells = [
            entry.id.to_string(),
            escape_formula(&entry.occurred_at),
            entry.user_id.map(|id| id.to_string()).unwrap_or_default(),
            escape_formula(&entry.user_email),
            escape_formula(entry.agent_grant_id.as_deref().unwrap_or("")),
            escape_formula(&entry.client_id),
            escape_formula(&entry.surface),
            escape_formula(&entry.tool_or_action),
            escape_formula(entry.target_type.as_deref().unwrap_or("")),
            escape_formula(&target_ids_joined),
            escape_formula(&entry.outcome),
            escape_formula(entry.confirmation_id.as_deref().unwrap_or("")),
            metadata_json,
        ];
        out.push_str(&record(&cells));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn unknown_admin_and_personal_operations_preserve_the_same_identifier() {
        let operation = OperationId([0xab; 16]);
        let error = map_outcome::<()>(CommandOutcome::Unknown { operation })
            .expect_err("unknown admin commit");
        let personal = crate::unwrap_user_outcome::<()>(CommandOutcome::Unknown { operation })
            .expect_err("unknown personal commit");
        assert_eq!(error, personal);
        assert_eq!(personal, AgentError::UnknownOutcome(operation));
        let other = map_outcome::<()>(CommandOutcome::Unknown {
            operation: OperationId([0xcd; 16]),
        })
        .expect_err("different unknown admin commit");
        assert_ne!(error, other);
    }

    #[test]
    fn csv_export_escapes_spreadsheet_formulas() {
        use std::collections::BTreeMap;
        let entries = vec![AdminAgentAuditEntry {
            id: 42,
            occurred_at: "2026-12-04T00:00:00Z".into(),
            user_id: Some(70001),
            user_email: "=cmd|' /C calc'!A0@evil.test".into(),
            agent_grant_id: Some("00000000-0000-0000-0000-000000000001".into()),
            client_id: "+SUM(1,1)".into(),
            surface: "agent".into(),
            tool_or_action: "mail_send".into(),
            target_type: Some("email".into()),
            target_ids: vec!["@evil".into(), "msg-2".into()],
            outcome: "ok".into(),
            confirmation_id: None,
            metadata: BTreeMap::from([("note".into(), json!("-1+1"))]),
        }];

        let csv = audit_entries_to_csv(&entries);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("id,occurred_at,"));
        assert!(lines[1].contains("'=cmd|"));
        assert!(lines[1].contains("'+SUM(1,1)"));
        assert!(lines[1].contains("'@evil msg-2"));
    }

    #[test]
    fn area_matching_is_case_insensitive_and_trimmed() {
        let areas = vec![" Audit ".into(), "roles".into()];
        assert!(area_matches(&areas, &["agent", "audit"]));
        assert!(!area_matches(&areas, &["drive", "mail"]));
    }
}
