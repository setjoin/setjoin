//! Approvals family (F10). Reducers own business authority.
#![forbid(unsafe_code)]
pub mod email;
pub mod erp_approval_policy_engine;
pub mod file_freeze_gate;
pub mod governance;
pub mod notify;
pub mod sql;
pub mod team_freeze_gate;
pub use sql::SQL_CONTRACTS;

use serde::Serialize;
use setjoin_authz::{
    principals::{TxFactory, UserPrincipal},
    AuthContext,
};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::CommandEnvelope,
    ids::{Digest, Generation, OperationId},
};
use setjoin_pg::{CommandOutcome, Row, StatementFailure};
use sha2::{Digest as _, Sha256};

fn deadline() -> std::time::Instant {
    std::time::Instant::now() + std::time::Duration::from_secs(30)
}

fn envelope(user: &UserPrincipal, operation: [u8; 16], digest_bytes: &[u8]) -> CommandEnvelope<()> {
    CommandEnvelope {
        operation: OperationId(operation),
        authority: AuthorityKey {
            actor: user.user(),
            scope: ResourceScope::User(user.user()),
            generation: Generation(1),
        },
        binding: setjoin_db::lifecycle::accepted_contract(),
        payload_digest: Digest(Sha256::digest(digest_bytes).into()),
        command: (),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Item {
    id: i64,
    consumer_type: String,
    subject: String,
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    requester_user_id: Option<i64>,
    approver_kind: String,
    approver_ref: i64,
    created_at: String,
    expires_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    decided_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    decided_by_user_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    decision_comment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    payload: Option<Box<serde_json::value::RawValue>>,
}

fn timestamp(mut value: String) -> String {
    if value.ends_with('Z') && value.contains('.') {
        value.pop();
        while value.ends_with('0') {
            value.pop();
        }
        if value.ends_with('.') {
            value.pop();
        }
        value.push('Z');
    }
    value
}

fn item(r: &Row) -> Result<Item, StatementFailure> {
    let ct: String = column(r, 1)?;
    let payload: Option<Box<serde_json::value::RawValue>> =
        if matches!(ct.as_str(), "guest.invite" | "drive.access") {
            Some(serde_json::value::RawValue::from_string(column(r, 12)?).map_err(|_| invalid())?)
        } else {
            None
        };
    Ok(Item {
        id: column(r, 0)?,
        consumer_type: ct,
        subject: column(r, 2)?,
        status: column(r, 3)?,
        requester_user_id: column(r, 4)?,
        approver_kind: column(r, 5)?,
        approver_ref: column(r, 6)?,
        created_at: timestamp(column(r, 7)?),
        expires_at: timestamp(column(r, 8)?),
        decided_at: column::<Option<String>>(r, 9)?.map(timestamp),
        decided_by_user_id: column(r, 10)?,
        decision_comment: column(r, 11)?,
        payload,
    })
}

fn invalid() -> StatementFailure {
    StatementFailure {
        hint: None,
        sqlstate: None,
        message: "invalid approval result".into(),
    }
}

/// Each list query binds the authenticated user in the same statement.
pub async fn my_approvals(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
) -> Result<String, StatementFailure> {
    let uid = user.user().get();
    let pending = tx_factory
        .run_user_read_contract(user, &sql::MY_APPROVALS_PENDING, &[&uid])
        .await?;
    let mine = tx_factory
        .run_user_read_contract(user, &sql::MY_APPROVALS_MINE, &[&uid])
        .await?;
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Lists {
        my_requests: Vec<Item>,
        pending_for_me: Vec<Item>,
    }
    serde_json::to_string(&Lists {
        my_requests: mine.iter().map(item).collect::<Result<_, _>>()?,
        pending_for_me: pending.iter().map(item).collect::<Result<_, _>>()?,
    })
    .map(|s| compact_json(&s) + "\n")
    .map_err(|_| invalid())
}

/// Compact raw JSON fields without rewriting whitespace inside strings.
pub fn compact_json(s: &str) -> String {
    let (mut compact, mut quoted, mut escaped) = (String::with_capacity(s.len()), false, false);
    for ch in s.chars() {
        if quoted {
            compact.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                quoted = false;
            }
        } else if ch == '"' {
            quoted = true;
            compact.push(ch);
        } else if !ch.is_ascii_whitespace() {
            compact.push(ch);
        }
    }
    compact
}

fn column<T: tokio_postgres::types::FromSqlOwned>(
    row: &Row,
    index: usize,
) -> Result<T, StatementFailure> {
    row.try_get(index).map_err(|_| invalid())
}

pub fn result_text(rows: &[Row]) -> Result<String, StatementFailure> {
    let [row] = rows else { return Err(invalid()) };
    column(row, 0)
}

pub fn validated_mail_status(
    consumer: &str,
    status: String,
    decision: &str,
) -> Result<String, StatementFailure> {
    if !matches!(consumer, "mail.external_send" | "mail.group_moderation") {
        return Err(invalid());
    }
    if (consumer, decision, status.as_str()) == ("mail.external_send", "approve", "apply_failed") {
        return Ok(status);
    }
    validated_status(status, decision)
}

pub fn validated_status(status: String, decision: &str) -> Result<String, StatementFailure> {
    if matches!(
        (decision, status.as_str()),
        ("approve", "applied") | ("deny", "denied")
    ) {
        Ok(status)
    } else {
        Err(invalid())
    }
}

/// Decode before COMMIT so a missing or malformed projection rolls back every effect.
pub async fn cancel_request(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    request: i64,
    operation: [u8; 16],
) -> CommandOutcome<String, StatementFailure> {
    let uid = user.user().get();
    let env = envelope(user, operation, &request.to_be_bytes());
    tx_factory
        .run_user_write(user, &env, deadline(), async |tx| {
            let rows = tx
                .query_contract(&sql::CANCEL_REQUEST, &[&request, &uid])
                .await?;
            let status = result_text(&rows)?;
            if status != "cancelled" {
                return Err(invalid());
            }
            Ok(status)
        })
        .await
}

/// Limit personal routing to the requester, active reviewer or scoped audit reader.
pub async fn visible_consumer(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    request: i64,
) -> Result<Option<String>, StatementFailure> {
    let uid = user.user().get();
    let rows = tx_factory
        .run_user_read_contract(user, &sql::VISIBLE_CONSUMER, &[&request, &uid])
        .await?;
    match rows.as_slice() {
        [] => Ok(None),
        [row] => column(row, 0).map(Some),
        _ => Err(invalid()),
    }
}

pub async fn decide_consumer(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    consumer: &str,
    request: i64,
    decision: &str,
    comment: Option<&str>,
    operation: [u8; 16],
) -> CommandOutcome<String, StatementFailure> {
    let contract = match consumer {
        "rbac.jit_activation" => &sql::DECIDE_RBAC,
        "drive.export" => &sql::DECIDE_DRIVE_EXPORT,
        "drive.share" => &sql::DECIDE_DRIVE_SHARE,
        _ => return CommandOutcome::RolledBack(setjoin_pg::Rejection::Body(invalid())),
    };
    let uid = user.user().get();
    let digest = format!("{request}:{decision}:{comment:?}");
    let env = envelope(user, operation, digest.as_bytes());
    tx_factory
        .run_user_write(user, &env, deadline(), async |tx| {
            let rows = tx
                .query_contract(contract, &[&request, &uid, &decision, &comment])
                .await?;
            validated_status(result_text(&rows)?, decision)
        })
        .await
}

/// Live request-time projection, never authority from signed permission claims.
pub struct AdminAuthority {
    manage: bool,
    view: bool,
    domain_scope: Option<i64>,
}
impl AdminAuthority {
    pub fn can_manage(&self) -> bool {
        self.manage
    }
    pub fn can_view(&self) -> bool {
        self.view
    }
    pub fn domain_scope(&self) -> Option<i64> {
        self.domain_scope
    }
}
fn signed_admin_authority(permissions: &[String], domain_scope: Option<i64>) -> AdminAuthority {
    let manage = permissions.iter().any(|p| p == "approvals.manage");
    let view = manage || permissions.iter().any(|p| p == "approvals.view");
    AdminAuthority {
        manage,
        view,
        domain_scope,
    }
}

pub async fn admin_authority(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    actor: &AuthContext,
) -> Result<AdminAuthority, StatementFailure> {
    let uid = user.user().get();
    let rows = tx_factory
        .run_user_read_contract(user, &sql::ADMIN_AUTHORITY, &[&uid])
        .await?;
    let [row] = rows.as_slice() else {
        return Err(invalid());
    };
    let domain: i64 = column(row, 1)?;
    let mut authority = AdminAuthority {
        manage: column::<bool>(row, 0)? && domain == 0,
        view: domain >= 0,
        domain_scope: (domain > 0).then_some(domain),
    };
    // A delegated token may restrict a live grant. It can never replace one.
    if !actor.signed_admin() {
        let token = signed_admin_authority(actor.signed_permissions(), actor.signed_domain_scope());
        authority.manage &= token.manage && token.domain_scope.is_none();
        authority.view &= token.view;
        if let Some(scope) = token.domain_scope {
            authority.view &= scope > 0 && (domain == 0 || domain == scope);
            authority.domain_scope = Some(scope);
        }
    }
    Ok(authority)
}

pub fn valid_consumer(value: &str) -> bool {
    matches!(
        value,
        "rbac.jit_activation"
            | "mail.external_send"
            | "mail.group_moderation"
            | "guest.invite"
            | "drive.export"
            | "drive.share"
    )
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Policy {
    id: i64,
    consumer_type: String,
    name: String,
    enabled: bool,
    priority: i32,
    conditions: Box<serde_json::value::RawValue>,
    requires_approval: bool,
    approver_spec: Box<serde_json::value::RawValue>,
    created_at: String,
    updated_at: String,
}

pub async fn policies(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    consumer: &str,
) -> Result<String, StatementFailure> {
    let uid = user.user().get();
    let rows = tx_factory
        .run_user_read_contract(user, &sql::POLICIES_LIST, &[&consumer, &uid])
        .await?;
    let mut policies = vec![];
    for r in rows {
        policies.push(Policy {
            id: column(&r, 0)?,
            consumer_type: column(&r, 1)?,
            name: column(&r, 2)?,
            enabled: column(&r, 3)?,
            priority: column(&r, 4)?,
            conditions: serde_json::value::RawValue::from_string(column(&r, 5)?)
                .map_err(|_| invalid())?,
            requires_approval: column(&r, 6)?,
            approver_spec: serde_json::value::RawValue::from_string(column(&r, 7)?)
                .map_err(|_| invalid())?,
            created_at: column(&r, 8)?,
            updated_at: column(&r, 9)?,
        });
    }
    serde_json::to_string(&policies)
        .map(|s| compact_json(&s) + "\n")
        .map_err(|_| invalid())
}

/// Denied console requests use a system audit with the verified display email.
pub async fn console_denied(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    email: &str,
    path: &str,
    permission: &str,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let before =
        serde_json::json!({"actor":email,"target":path,"missingPermission":permission}).to_string();
    let env = envelope(user, operation, before.as_bytes());
    tx_factory
        .run_user_write(user, &env, deadline(), async |tx| {
            let rows = tx
                .query_contract(&sql::CONSOLE_DENIED, &[&before, &path])
                .await?;
            if rows.len() != 1 {
                return Err(invalid());
            }
            Ok(())
        })
        .await
}

pub enum PolicyChange {
    Create(String),
    Update(i64, String),
    Delete(i64),
    Reorder(String),
}

/// One user transaction for mutation, audit, generation and notification intent.
/// The reducer owns authority and business rules. Validate its sole scalar before commit.
pub async fn change_policy(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    change: PolicyChange,
    ip: &str,
    operation: [u8; 16],
) -> CommandOutcome<i64, StatementFailure> {
    let uid = user.user().get();
    let digest = match &change {
        PolicyChange::Create(body) => format!("create:{body}"),
        PolicyChange::Update(id, body) => format!("update:{id}:{body}"),
        PolicyChange::Delete(id) => format!("delete:{id}"),
        PolicyChange::Reorder(body) => format!("reorder:{body}"),
    };
    let env = envelope(user, operation, digest.as_bytes());
    tx_factory
        .run_user_write(user, &env, deadline(), async |tx| {
            let rows = match &change {
                PolicyChange::Create(body) => {
                    tx.query_contract(&sql::POLICY_CREATE, &[&uid, body, &ip])
                        .await?
                }
                PolicyChange::Update(id, body) => {
                    tx.query_contract(&sql::POLICY_UPDATE, &[&uid, id, body, &ip])
                        .await?
                }
                PolicyChange::Delete(id) => {
                    tx.query_contract(&sql::POLICY_DELETE, &[&uid, id, &ip])
                        .await?
                }
                PolicyChange::Reorder(body) => {
                    tx.query_contract(&sql::POLICY_REORDER, &[&uid, body, &ip])
                        .await?
                }
            };
            let [row] = rows.as_slice() else {
                return Err(invalid());
            };
            let result: i64 = column(row, 0)?;
            match &change {
                PolicyChange::Create(_) if result > 0 => Ok(result),
                PolicyChange::Update(..) | PolicyChange::Delete(_) if matches!(result, 0 | 1) => {
                    Ok(result)
                }
                PolicyChange::Reorder(_) if result == 1 => Ok(result),
                _ => Err(invalid()),
            }
        })
        .await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AuditItem {
    id: i64,
    consumer_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    requester_user_id: Option<i64>,
    subject: String,
    status: String,
    approver_kind: String,
    approver_ref: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    decided_by_user_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    decided_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    decision_comment: Option<String>,
    created_at: String,
    expires_at: String,
}

fn audit_domain_param(domain: Option<i64>) -> Result<i64, StatementFailure> {
    match domain {
        None => Ok(0),
        Some(id) if id > 0 => Ok(id),
        Some(_) => Err(invalid()),
    }
}

pub async fn audit_requests(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    domain: Option<i64>,
    limit: i64,
    offset: i64,
) -> Result<String, StatementFailure> {
    let uid = user.user().get();
    let domain = audit_domain_param(domain)?;
    let rows = tx_factory
        .run_user_read_contract(
            user,
            &sql::AUDIT_REQUESTS,
            &[&uid, &domain, &limit, &offset],
        )
        .await?;
    let items = rows
        .iter()
        .map(|r| {
            Ok(AuditItem {
                id: column(r, 0)?,
                consumer_type: column(r, 1)?,
                requester_user_id: column(r, 2)?,
                subject: column(r, 3)?,
                status: column(r, 4)?,
                approver_kind: column(r, 5)?,
                approver_ref: column(r, 6)?,
                decided_by_user_id: column(r, 7)?,
                decided_at: column(r, 8)?,
                decision_comment: column(r, 9)?,
                created_at: column(r, 10)?,
                expires_at: column(r, 11)?,
            })
        })
        .collect::<Result<Vec<_>, StatementFailure>>()?;
    serde_json::to_string(&items)
        .map(|s| compact_json(&s) + "\n")
        .map_err(|_| invalid())
}

/// The Drive reducer resolves omitted limits from the original request.
pub struct DriveDecision<'a> {
    pub capabilities: Option<&'a [String]>,
    pub propagation: Option<&'a str>,
    pub expires_at: Option<&'a str>,
    pub max_uses: Option<i64>,
    pub expected_epoch: Option<i64>,
}

pub async fn decide_drive_access(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    request: i64,
    decision: &str,
    comment: Option<&str>,
    body: DriveDecision<'_>,
    operation: [u8; 16],
) -> CommandOutcome<String, StatementFailure> {
    let uid = user.user().get();
    let digest = format!(
        "{request}:{decision}:{comment:?}:{:?}:{:?}:{:?}:{:?}:{:?}",
        body.capabilities, body.propagation, body.expires_at, body.max_uses, body.expected_epoch
    );
    let env = envelope(user, operation, digest.as_bytes());
    tx_factory
        .run_user_write(user, &env, deadline(), async |tx| {
            let rows = tx
                .query_contract(
                    &sql::DECIDE_DRIVE_ACCESS,
                    &[
                        &request,
                        &uid,
                        &decision,
                        &comment,
                        &body.capabilities,
                        &body.propagation,
                        &body.expires_at,
                        &body.max_uses,
                        &body.expected_epoch,
                    ],
                )
                .await?;
            validated_status(result_text(&rows)?, decision)
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::{audit_domain_param, signed_admin_authority};

    #[test]
    fn only_absent_audit_scope_disables_the_domain_filter() {
        assert_eq!(audit_domain_param(None).ok(), Some(0));
        for id in [1, i64::MAX] {
            assert_eq!(audit_domain_param(Some(id)).ok(), Some(id));
        }
        for id in [i64::MIN, -1, 0] {
            assert!(audit_domain_param(Some(id)).is_err());
        }
    }

    #[test]
    fn non_admin_authority_reads_signed_permissions_and_domain_scope() {
        let none = signed_admin_authority(&[], None);
        assert!(!none.can_view());
        assert!(!none.can_manage());
        assert_eq!(none.domain_scope(), None);

        let unrelated = signed_admin_authority(&["users.read".into()], Some(7));
        assert!(!unrelated.can_view());
        assert!(!unrelated.can_manage());
        assert_eq!(unrelated.domain_scope(), Some(7));

        let view = signed_admin_authority(&["approvals.view".into()], Some(42));
        assert!(view.can_view());
        assert!(!view.can_manage());
        assert_eq!(view.domain_scope(), Some(42));

        let manage = signed_admin_authority(&["approvals.manage".into()], None);
        assert!(manage.can_view());
        assert!(manage.can_manage());
        assert_eq!(manage.domain_scope(), None);
    }
}

#[cfg(test)]
mod delegated_mail_outcomes {
    #[test]
    fn ordinary_mail_results_require_a_held_mail_consumer() {
        for (decision, status) in [("approve", "applied"), ("deny", "denied")] {
            for (consumer, accepted) in [
                ("mail.external_send", true),
                ("mail.group_moderation", true),
                ("mail.external_send ", false),
                ("mail.unknown", false),
                ("drive.share", false),
                ("", false),
            ] {
                assert_eq!(
                    super::validated_mail_status(consumer, status.into(), decision).is_ok(),
                    accepted,
                    "{consumer:?} / {decision}"
                );
            }
        }
    }

    #[test]
    fn only_external_approval_can_commit_apply_failed() {
        for (consumer, decision, accepted) in [
            ("mail.external_send", "approve", true),
            ("mail.external_send", "deny", false),
            ("mail.group_moderation", "approve", false),
        ] {
            assert_eq!(
                super::validated_mail_status(consumer, "apply_failed".into(), decision).is_ok(),
                accepted
            );
        }
    }
}
