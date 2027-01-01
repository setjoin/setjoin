//! Agent Access Door domain crate (`#719`, ARCH-039).
#![forbid(unsafe_code)]

pub mod actions;
pub mod admin;
pub mod agent_connected_access_guard;
pub mod agent_cost_token_budget_guard;
pub mod agent_delegated_scope_cap_guard;
pub mod agent_delegation_depth_guard;
pub mod agent_egress_allow_pin_guard;
pub mod agent_egress_domain_allow_guard;
pub mod agent_egress_domain_pin_guard;
pub mod agent_egress_header_strip_guard;
pub mod agent_file_path_jail_guard;
pub mod agent_grant_scope_cap_guard;
pub mod agent_memory_tenant_fence_guard;
pub mod agent_memory_tenant_pin_guard;
pub mod agent_oauth_consent_guard;
pub mod agent_outbound_url_pin_guard;
pub mod agent_prompt_bound_guard;
pub mod agent_prompt_inj_fence_guard;
pub mod agent_prompt_inject_delim_guard;
pub mod agent_prompt_inject_fence_guard;
pub mod agent_prompt_inject_guard;
pub mod agent_rate_budget_guard;
pub mod agent_sandbox_egress_guard;
pub mod agent_secret_redact_egress_guard;
pub mod agent_sql_readonly_fence_guard;
pub mod agent_tool_allowlist_guard;
pub mod agent_tool_allowlist_pin_guard;
pub mod agent_tool_rate_budget_guard;
pub mod agent_tool_rate_burst_guard;
pub mod agent_tool_scope_pin_guard;
pub mod agent_webhook_egress_guard;
pub mod agent_webhook_sign_pin_guard;
pub mod calendar;
pub mod chat;
pub mod cimd;
pub mod collab_bot_policy;
pub mod drive;
pub mod framing;
pub mod grants;
pub mod mail;
pub mod mcp;
pub mod monthly_report_resume;
pub mod oauth;
pub mod recap_ocr_fence;
pub mod recommendations;
pub mod rules_mcp_bridge;
pub mod sql;
pub mod tool_arg_schema_guard;

pub use setjoin_edge_contract::generated::{
    AgentCalendarFreeBusyRequest, AgentCalendarMutateRequest, AgentChatPostMessageRequest,
    AgentConfirmDecisionRequest, AgentConfirmDecisionResponse, AgentConfirmationRequiredPayload,
    AgentDriveDeleteRequest, AgentDriveSearchRequest, AgentDriveShareRequest,
    AgentDriveWriteDraftRequest, AgentMailOrganizeRequest, AgentMailSearchRequest,
    AgentMailSendRequest, AgentMailTrashRequest, AgentMailUpsertDraftRequest,
    AgentPendingActionResponse, AgentPendingActionsListResponse, CreateAgentGrantRequest,
    UpdateAgentGrantRequest,
};
pub use sql::SQL_CONTRACTS;

use serde_json::Value;
use setjoin_authz::principals::{AgentPrincipal, PrincipalError, TxFactory, UserPrincipal};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::CommandEnvelope,
    ids::{ActorId, Digest, Generation, MailboxId, OperationId},
    rfc3339::parse_strict,
};
use setjoin_pg::{CommandOutcome, Rejection, StatementFailure};
use sha2::{Digest as _, Sha256};
use std::time::{Duration, Instant};

/// Protocol responses must not include diagnostics from the database or blob store.
pub const SERVICE_UNAVAILABLE_DETAIL: &str = "Agent service unavailable";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentError {
    FeatureDisabled,
    StepUpRequired {
        reason: String,
        required_factors: Value,
    },
    InvalidArgument(String),
    Forbidden(String),
    NotFound(String),
    Conflict(String),
    UnknownOutcome(OperationId),
    /// Only a confirmed execution may expose its durable operation ID.
    UnknownExecution(OperationId),
    Unavailable(String),
}

impl AgentError {
    pub fn from_failure(failure: StatementFailure) -> Self {
        match failure.sqlstate.as_deref() {
            Some("BZ330") => Self::Forbidden("agent access disabled or forbidden".into()),
            Some("BZ331") => {
                let detail = failure
                    .hint
                    .as_deref()
                    .and_then(|h| serde_json::from_str::<Value>(h).ok())
                    .and_then(|v| v.get("type").and_then(Value::as_str).map(str::to_owned))
                    .unwrap_or_else(|| "invalid argument".into());
                Self::InvalidArgument(detail)
            }
            Some("BZ332") => Self::NotFound("agent grant not found".into()),
            _ => Self::Unavailable(failure.message),
        }
    }

    pub fn from_outcome_rejection(rej: Rejection<StatementFailure>) -> Self {
        match rej {
            Rejection::Statement(f) | Rejection::Body(f) => Self::from_failure(f),
            Rejection::Unavailable => Self::Unavailable("database unavailable".into()),
            Rejection::Authority(e) => Self::Unavailable(format!("authority error: {e:?}")),
            Rejection::CommitRefused(code) => Self::Unavailable(format!("commit refused: {code}")),
        }
    }
}

pub fn generate_personal_token() -> Result<(String, String, String), AgentError> {
    use ring::rand::{SecureRandom, SystemRandom};
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 24];
    rng.fill(&mut bytes)
        .map_err(|_| AgentError::Unavailable("csprng unavailable".into()))?;
    let hex = hex_encode(&bytes);
    let raw = format!("sja_{hex}");
    let prefix: String = raw.chars().take(12).collect();
    let hash = sha256_hex(raw.as_bytes());
    Ok((raw, hash, prefix))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode(&Sha256::digest(bytes))
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn build_envelope(
    actor: ActorId,
    scope: ResourceScope,
    op_salt: &str,
    digest_input: &str,
) -> CommandEnvelope<()> {
    let op_digest: [u8; 32] = Sha256::digest(format!("agent-op:{op_salt}").as_bytes()).into();
    let mut op = [0u8; 16];
    op.copy_from_slice(&op_digest[..16]);
    CommandEnvelope {
        operation: OperationId(op),
        authority: AuthorityKey {
            actor,
            scope,
            generation: Generation(1),
        },
        binding: setjoin_db::lifecycle::accepted_contract(),
        payload_digest: Digest(Sha256::digest(digest_input.as_bytes()).into()),
        command: (),
    }
}

pub(crate) fn user_envelope(
    actor: ActorId,
    op_salt: &str,
    digest_input: &str,
) -> CommandEnvelope<()> {
    build_envelope(actor, ResourceScope::User(actor), op_salt, digest_input)
}

pub(crate) fn mailbox_envelope(
    actor: ActorId,
    mailbox: MailboxId,
    op_salt: &str,
    digest_input: &str,
) -> CommandEnvelope<()> {
    build_envelope(
        actor,
        ResourceScope::Mailbox(mailbox),
        op_salt,
        digest_input,
    )
}

pub(crate) fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

pub async fn is_feature_enabled(tx: &TxFactory) -> Result<bool, AgentError> {
    let rows = tx
        .run_public_read_contract(&sql::AGENT_FEATURE_ENABLED, &[])
        .await
        .map_err(AgentError::from_failure)?;
    let invalid = || AgentError::Unavailable("invalid agent feature flag".into());
    let [row] = rows.as_slice() else {
        return Err(invalid());
    };
    row.try_get(0).map_err(|_| invalid())
}

pub(crate) fn unwrap_user_outcome<T>(
    outcome: CommandOutcome<T, StatementFailure>,
) -> Result<T, AgentError> {
    match outcome {
        CommandOutcome::Committed(v) => Ok(v),
        CommandOutcome::RolledBack(rej) => Err(AgentError::from_outcome_rejection(rej)),
        CommandOutcome::Unknown { operation } => Err(AgentError::UnknownOutcome(operation)),
    }
}

pub(crate) fn parse_reducer_json(rows: &[setjoin_pg::Row]) -> Result<Value, StatementFailure> {
    let invalid = || StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid agent reducer JSON result".into(),
    };
    let [row] = rows else { return Err(invalid()) };
    let raw: String = row.try_get(0).map_err(|_| invalid())?;
    setjoin_contracts::json::parse_json(raw.as_bytes()).map_err(|_| invalid())
}

pub fn parse_reducer_json_owned(rows: Vec<setjoin_pg::Row>) -> Result<Value, StatementFailure> {
    parse_reducer_json(&rows)
}

pub struct AuditTarget<'a>(pub Option<&'a str>, pub &'a [String]);

pub async fn record_agent_audit(
    tx: &TxFactory,
    agent: &AgentPrincipal,
    tool_or_action: &str,
    AuditTarget(target_type, target_ids): AuditTarget<'_>,
    outcome_label: &str,
    metadata: &Value,
    client_ip: &str,
) -> Result<i64, AgentError> {
    let uid = agent.user().get();
    let grant_id = agent.grant_id().to_owned();
    let client_id = agent.client_id().to_owned();
    let meta_json = metadata.to_string();
    let confirmation_id: Option<String> = None;
    let env = user_envelope(
        agent.user(),
        &format!("audit:{grant_id}:{tool_or_action}"),
        &meta_json,
    );
    let outcome = tx
        .run_agent_write_contract_pipelined(
            agent,
            &env,
            deadline(),
            &sql::RECORD_AUDIT,
            &[
                &uid,
                &grant_id,
                &client_id,
                &"agent",
                &tool_or_action,
                &target_type,
                &target_ids,
                &outcome_label,
                &confirmation_id,
                &meta_json,
                &client_ip,
            ],
            |rows| {
                rows.first()
                    .and_then(|r| r.try_get::<_, i64>(0).ok())
                    .ok_or_else(|| StatementFailure {
                        sqlstate: None,
                        hint: None,
                        message: "missing agent audit row id".into(),
                    })
            },
        )
        .await;
    unwrap_user_outcome(outcome)
}

#[allow(dead_code)]
fn _require_user(_: &UserPrincipal) {}

pub(crate) fn map_principal_error(err: PrincipalError) -> AgentError {
    match err {
        PrincipalError::InvalidTarget => {
            AgentError::InvalidArgument("invalid target mailbox".into())
        }
        PrincipalError::GuestRefused
        | PrincipalError::Forbidden(_)
        | PrincipalError::MailboxBlocked
        | PrincipalError::ImpersonationRefused
        | PrincipalError::SodViolation(_) => AgentError::Forbidden("mailbox access denied".into()),
        PrincipalError::Unavailable(msg) => AgentError::Unavailable(msg),
    }
}

pub(crate) fn parse_positive_id_str(raw: &str, field: &str) -> Result<i64, AgentError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AgentError::InvalidArgument(format!(
            "{field} must be a positive integer"
        )));
    }
    trimmed
        .parse::<i64>()
        .ok()
        .filter(|&v| v > 0)
        .ok_or_else(|| AgentError::InvalidArgument(format!("{field} must be a positive integer")))
}

pub(crate) fn parse_optional_positive_id(
    raw: Option<&str>,
    field: &str,
) -> Result<Option<i64>, AgentError> {
    raw.map(|id| parse_positive_id_str(id, field)).transpose()
}

pub(crate) fn validate_rfc3339_arg(
    raw: Option<&str>,
    field: &str,
) -> Result<Option<String>, AgentError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    if parse_strict(s).is_none() {
        return Err(AgentError::InvalidArgument(format!(
            "{field} must be a valid RFC 3339 timestamp"
        )));
    }
    Ok(Some(s.to_owned()))
}

pub(crate) fn parse_strict_utc_secs(raw: &str) -> Option<i64> {
    let p = parse_strict(raw)?;
    let y = i64::from(p.year);
    let m = i64::from(p.month);
    let d = i64::from(p.day);
    // Howard Hinnant civil-from-days / days-from-civil algorithm.
    let y_adj = y - if m <= 2 { 1 } else { 0 };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs =
        days * 86_400 + i64::from(p.hour) * 3_600 + i64::from(p.minute) * 60 + i64::from(p.second)
            - i64::from(p.offset_secs);
    Some(secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_personal_token_has_sja_prefix_and_sha256_hex() {
        let (raw1, hash1, prefix1) = generate_personal_token().unwrap();
        let (raw2, hash2, _) = generate_personal_token().unwrap();
        assert!(raw1.starts_with("sja_"));
        assert_eq!(raw1.len(), 52);
        assert_eq!(prefix1, &raw1[..12]);
        assert_eq!(hash1.len(), 64);
        assert_eq!(hash1, sha256_hex(raw1.as_bytes()));
        assert_ne!(raw1, raw2);
        assert_ne!(hash1, hash2);
    }

    #[test]
    fn maps_bz_codes_to_domain_errors() {
        assert!(matches!(
            AgentError::from_failure(StatementFailure {
                sqlstate: Some("BZ330".into()),
                hint: None,
                message: "disabled".into(),
            }),
            AgentError::Forbidden(_)
        ));
        assert!(matches!(
            AgentError::from_failure(StatementFailure {
                sqlstate: Some("BZ331".into()),
                hint: Some(r#"{"type":"invalid_scope"}"#.into()),
                message: "bad scope".into(),
            }),
            AgentError::InvalidArgument(ref s) if s == "invalid_scope"
        ));
        assert!(matches!(
            AgentError::from_failure(StatementFailure {
                sqlstate: Some("BZ332".into()),
                hint: None,
                message: "not found".into(),
            }),
            AgentError::NotFound(_)
        ));
    }

    #[test]
    fn blank_mutation_targets_are_not_omitted() {
        for field in ["draftId", "calendarId", "eventId", "parentMessageId"] {
            assert_eq!(parse_optional_positive_id(None, field), Ok(None));
            assert_eq!(parse_optional_positive_id(Some("42"), field), Ok(Some(42)));
            for raw in ["", "  "] {
                assert!(matches!(
                    parse_optional_positive_id(Some(raw), field),
                    Err(AgentError::InvalidArgument(_))
                ));
            }
        }
    }

    #[test]
    fn optional_timestamps_reject_blank_or_padded_values() {
        let valid = "2026-01-01T00:00:00Z";
        assert_eq!(validate_rfc3339_arg(None, "after"), Ok(None));
        assert_eq!(
            validate_rfc3339_arg(Some(valid), "after"),
            Ok(Some(valid.to_owned()))
        );
        for raw in ["", "  ", " 2026-01-01T00:00:00Z "] {
            assert!(matches!(
                validate_rfc3339_arg(Some(raw), "after"),
                Err(AgentError::InvalidArgument(_))
            ));
        }
    }

    #[test]
    fn parse_positive_id_str_accepts_positive_digits_and_rejects_invalid() {
        assert_eq!(parse_positive_id_str(" 42 ", "id").unwrap(), 42);
        assert!(parse_positive_id_str("0", "id").is_err());
        assert!(parse_positive_id_str("-5", "id").is_err());
        assert!(parse_positive_id_str("", "id").is_err());
        assert!(parse_positive_id_str("12a", "id").is_err());
    }
}
