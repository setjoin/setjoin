//! Admin identity (F01): users slice.
//!
//! Foundation dependencies only. The actor and mailbox come from the sealed auth
//! context / capability principals; request ids name targets but never grant
//! authority. Permissions and domain scope are resolved live through `PolicyGate`.
//! JSON strings use standard JSON escaping. Clients read named fields.
#![forbid(unsafe_code)]
pub mod access_reviews;
pub mod address_book_policy;
pub mod admin_api_ip_allow_guard;
pub mod admin_api_ip_allowlist_guard;
pub mod admin_api_key_scope_cap_guard;
pub mod admin_audit_retention_guard;
pub mod admin_audit_sink_pin_guard;
pub mod admin_breakglass_alert_pin_guard;
pub mod admin_breakglass_notify_pin_guard;
pub mod admin_consent_grant_pin_guard;
pub mod admin_emergency_rotate_guard;
pub mod admin_jit_approval_ttl_guard;
pub mod admin_jit_elevation_cap_guard;
pub mod admin_jit_elevation_ttl_guard;
pub mod admin_mixed_scope_guard;
pub mod admin_role_assign_cap_guard;
pub mod admin_role_elevation_quorum_guard;
pub mod admin_role_expiry_guard;
pub mod admin_role_expiry_sweep_guard;
pub mod admin_session_geo_pin_guard;
pub mod admin_session_idle_pin_guard;
pub mod api_key_rotation_guard;
pub mod api_key_scope_floor_guard;
pub mod audit_export_scope_guard;
pub mod break_glass_account_guard;
pub mod break_glass_use_guard;
pub mod estate_delegate_collector_guard;
pub mod idv2;
pub mod idv2_ops;
pub mod idv2_source;
pub mod idv2_transitions;
pub mod idv2_upgrade;
pub mod idv2_writes;
pub mod just_in_time_approval_guard;
pub mod lifecycle;
pub mod mfa_exemption_policy_guard;
pub mod migration_identity_disposition;
pub mod org_policies;
pub mod password_policy_floor_guard;
pub mod privilege_escalation_guard;
pub mod role_assign_quorum_guard;
pub mod roles;
pub mod scope_sets;
pub mod service_acct_scopes_guard;
pub mod service_principal_cert_pin_guard;
pub mod sod;
pub mod sod_matrix_change_guard;
pub mod sql;
pub mod team_cutover_delta;

/// Static typed SQL contract catalog for `setjoin-admin-identity` (#546d).
pub use sql::SQL_CONTRACTS;

use serde_json::json;
use setjoin_authz::principals::{AdminPermissionProof, TxFactory, UserPrincipal};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::CommandEnvelope,
    ids::{ActorId, Digest, Generation, OperationId},
};
use setjoin_pg::{CommandOutcome, Row, StatementFailure};
use sha2::{Digest as _, Sha256};

/// Receipt family identifier for F01 Admin Identity.
pub const FAMILY: &str = "F01";

/// Go's `admin.ConsoleScopes[ConsoleAuth]`, in registration order.
pub const AUTH_CONSOLE: [&str; 4] = [
    "users.read",
    "identity.write",
    "access.policy_read",
    "access.policy_write",
];
/// `requireSignInPerm`: the Auth console scopes followed by the Logs console's.
pub const SIGN_IN: [&str; 5] = [
    "users.read",
    "identity.write",
    "access.policy_read",
    "access.policy_write",
    "audit.read",
];
pub const USERS_CREATE: [&str; 1] = ["users.create"];
pub const APPS: [&str; 8] = [
    "mail", "calendar", "contacts", "tasks", "chat", "drive", "meet", "notes",
];

pub(crate) fn invalid() -> StatementFailure {
    StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid admin identity result".into(),
    }
}

// A rolled-back command can only report an HTTP error.
fn problem_status(value: &serde_json::Value) -> Option<u16> {
    let status = u16::try_from(value.as_u64()?).ok()?;
    (400..=599).contains(&status).then_some(status)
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
            scope: ResourceScope::User(actor),
            actor,
            generation,
        },
        binding: setjoin_db::lifecycle::accepted_contract(),
        payload_digest: Digest(Sha256::digest(payload.as_bytes()).into()),
        command: (),
    }
}

pub(crate) fn count(rows: &[Row]) -> Result<i64, StatementFailure> {
    rows.first()
        .and_then(|r| r.try_get(0).ok())
        .ok_or_else(invalid)
}

/// Public row-count projection for worker-bypass `F01` commands (`set_quota`,
/// `remove_alias`, `set_app_access`).
pub fn parse_count(rows: &[Row]) -> Result<i64, StatementFailure> {
    count(rows)
}

/// Public alias-id projection for worker-bypass `USER_ALIAS_ADD`.
pub fn parse_alias_id(rows: &[Row]) -> Result<Option<i64>, StatementFailure> {
    match rows {
        [] => Ok(None),
        [row] => row.try_get::<_, Option<i64>>(0).map_err(|_| invalid()),
        _ => Err(invalid()),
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

/// Result of enforcing an absent reason header. A refusal is durable only
/// after the audit statement has committed.
pub enum ReasonFailure {
    Read,
    Required,
    Audit,
    Unknown(OperationId),
}

pub async fn check_missing_reason(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    user: &UserPrincipal,
    ip: &str,
    permission: &str,
    operation: [u8; 16],
) -> Result<(), ReasonFailure> {
    let (area, _) = permission.split_once('.').ok_or(ReasonFailure::Read)?;
    let policy = factory
        .run_admin_read_contract(admin, &sql::REASON_REQUIRED_AREA, &[&area])
        .await
        .map_err(|_| ReasonFailure::Read)?;
    let [row] = policy.as_slice() else {
        return Err(ReasonFailure::Read);
    };
    if !row.try_get::<_, bool>(0).map_err(|_| ReasonFailure::Read)? {
        return Ok(());
    }
    let actor = user.user().get();
    let env = envelope(
        user.user(),
        user.generation(),
        operation,
        &format!("{ip}:{permission}"),
    );
    let result = factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::MISSING_REASON_AUDIT,
            &[&actor, &ip, &permission],
            // audit_write returns void. Only the row count is meaningful here.
            |rows| match rows.len() {
                1 => Ok(()),
                _ => Err(invalid()),
            },
        )
        .await;
    Err(match result {
        CommandOutcome::Committed(()) => ReasonFailure::Required,
        CommandOutcome::RolledBack(_) => ReasonFailure::Audit,
        CommandOutcome::Unknown { operation } => ReasonFailure::Unknown(operation),
    })
}

pub(crate) fn s(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_else(|_| "\"\"".into())
}

pub(crate) fn done(text: String) -> String {
    text + "\n"
}

/// Escape LIKE/ILIKE metacharacters (`\`, `%`, `_`) so user queries match literals.
pub(crate) fn escape_like(q: &str) -> String {
    let mut out = String::with_capacity(q.len());
    for ch in q.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// A failed scan invalidates the entire response, including rows decoded before it.
fn decode_rows<T>(
    rows: &[Row],
    decode: impl FnMut(&Row) -> Option<T>,
) -> Result<Vec<T>, StatementFailure> {
    rows.iter()
        .map(decode)
        .collect::<Option<_>>()
        .ok_or_else(invalid)
}

/// Return the page only when every user has a matching flags row.
pub async fn users(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    actor: i64,
    domain_scope: i64,
    q: &str,
    limit: i64,
    offset: i64,
) -> Result<String, StatementFailure> {
    let pattern = (!q.is_empty()).then(|| format!("%{}%", escape_like(q)));
    let rows = factory
        .run_admin_read_contract(
            admin,
            &sql::USERS_LIST,
            &[&pattern, &domain_scope, &limit, &offset],
        )
        .await?;
    if rows.is_empty() {
        return Ok(done("[]".into()));
    }
    let ids = decode_rows(&rows, |row| row.try_get::<_, i64>(0).ok())?;
    let flags = factory
        .run_admin_read_contract(admin, &sql::USERS_FLAGS, &[&ids, &actor])
        .await?;
    if flags.len() != rows.len() {
        return Err(invalid());
    }
    let mut by_id = std::collections::HashMap::with_capacity(flags.len());
    for flag in flags {
        let id: i64 = flag.try_get(0).map_err(|_| invalid())?;
        let is_self: bool = flag.try_get(1).map_err(|_| invalid())?;
        let manageable: bool = flag.try_get(2).map_err(|_| invalid())?;
        let mailbox: Option<i64> = flag.try_get(3).map_err(|_| invalid())?;
        by_id.insert(id, (is_self, manageable, mailbox));
    }
    let out = decode_rows(&rows, |row| {
        let id = row.try_get::<_, i64>(0).ok()?;
        let (is_self, manageable, mailbox) = by_id.remove(&id)?;
        Some(format!(
            "{{\"id\":{id},\"email\":{},\"displayName\":{},\"enabled\":{},\"isLocalAdmin\":{}{},\"createdAt\":{}{},\"manageable\":{manageable},\"isSelf\":{is_self}}}",
            s(&row.try_get::<_, String>(1).ok()?),
            s(&row.try_get::<_, String>(2).ok()?),
            row.try_get::<_, bool>(3).ok()?,
            row.try_get::<_, bool>(4).ok()?,
            row.try_get::<_, Option<i64>>(5).ok()?
                .map(|d| format!(",\"departmentId\":{d}"))
                .unwrap_or_default(),
            s(&row.try_get::<_, String>(6).ok()?),
            mailbox.map(|m| format!(",\"mailboxId\":{m}")).unwrap_or_default()
        ))
    })?;
    Ok(done(format!("[{}]", out.join(","))))
}

/// `GET /admin/users/{id}`; `None` is Go's 404 (missing or out of scope).
pub async fn user(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    domain_scope: i64,
    id: i64,
) -> Result<Option<String>, StatementFailure> {
    let rows = factory
        .run_admin_read_contract(admin, &sql::USER_GET, &[&id, &domain_scope])
        .await?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let department = row
        .try_get::<_, Option<i64>>(5)
        .map_err(|_| invalid())?
        .map(|d| format!(",\"departmentId\":{d}"))
        .unwrap_or_default();
    let rendered = format!(
        "{{\"id\":{},\"email\":{},\"displayName\":{},\"enabled\":{},\"isLocalAdmin\":{}{},\"createdAt\":{},\"manageable\":false,\"isSelf\":false}}",
        row.try_get::<_, i64>(0).map_err(|_| invalid())?,
        s(&row.try_get::<_, String>(1).map_err(|_| invalid())?),
        s(&row.try_get::<_, String>(2).map_err(|_| invalid())?),
        row.try_get::<_, bool>(3).map_err(|_| invalid())?,
        row.try_get::<_, bool>(4).map_err(|_| invalid())?,
        department,
        s(&row.try_get::<_, String>(6).map_err(|_| invalid())?),
    );
    Ok(Some(done(rendered)))
}

/// `GET /admin/users/{id}/aliases`: map rows, so keys sort alphabetically.
pub async fn aliases(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    domain_scope: i64,
    id: i64,
) -> Result<String, StatementFailure> {
    let rows = factory
        .run_admin_read_contract(admin, &sql::USER_ALIASES, &[&id, &domain_scope])
        .await?;
    let out: Vec<String> = decode_rows(&rows, |r| {
        Some(format!(
            "{{\"email\":{},\"id\":{},\"isPrimary\":{}}}",
            s(&r.try_get::<_, String>(1).ok()?),
            r.try_get::<_, i64>(0).ok()?,
            r.try_get::<_, bool>(2).ok()?
        ))
    })?;
    Ok(done(format!("[{}]", out.join(","))))
}

/// `GET /admin/users/{id}/quota`; `Ok(None)` is 404 (missing or out of scope), `Err` is 500.
pub async fn quota(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    domain_scope: i64,
    id: i64,
) -> Result<Option<String>, StatementFailure> {
    let rows = factory
        .run_admin_read_contract(admin, &sql::USER_QUOTA, &[&id, &domain_scope])
        .await?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    Ok(Some(done(format!(
        "{{\"quotaBytes\":{},\"usedBytes\":{},\"sendingQuotaDay\":{},\"sendingSentToday\":{}}}",
        row.try_get::<_, i64>(0).map_err(|_| invalid())?,
        row.try_get::<_, i64>(1).map_err(|_| invalid())?,
        row.try_get::<_, i32>(2).map_err(|_| invalid())?,
        row.try_get::<_, i32>(3).map_err(|_| invalid())?
    ))))
}

/// `GET /admin/users/{id}/app-passwords`.
pub async fn app_passwords(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    domain_scope: i64,
    id: i64,
) -> Result<String, StatementFailure> {
    let rows = factory
        .run_admin_read_contract(admin, &sql::USER_APP_PASSWORDS, &[&id, &domain_scope])
        .await?;
    let out: Vec<String> = decode_rows(&rows, |r| {
        let optional = |i: usize, key: &str| -> Option<String> {
            r.try_get::<_, Option<String>>(i)
                .ok()?
                .map(|v| format!(",\"{key}\":{}", s(&v)))
                .or(Some(String::new()))
        };
        Some(format!(
            "{{\"id\":{},\"name\":{},\"createdAt\":{}{}{}{}}}",
            r.try_get::<_, i64>(0).ok()?,
            s(&r.try_get::<_, String>(1).ok()?),
            s(&r.try_get::<_, String>(2).ok()?),
            optional(3, "lastUsedAt")?,
            optional(4, "expiresAt")?,
            optional(5, "revokedAt")?
        ))
    })?;
    Ok(done(format!("[{}]", out.join(","))))
}

/// `GET /admin/users/{id}/app-access`; an error is Go's 500.
pub async fn app_access(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    domain_scope: i64,
    id: i64,
) -> Result<String, StatementFailure> {
    let guest_rows = factory
        .run_admin_read_contract(admin, &sql::USER_IS_GUEST_IN_SCOPE, &[&id, &domain_scope])
        .await?;
    let guest: bool = guest_rows
        .first()
        .and_then(|r| r.try_get(0).ok())
        .ok_or_else(invalid)?;
    let rows = factory
        .run_admin_read_contract(admin, &sql::USER_APP_ENTITLEMENTS, &[&id, &domain_scope])
        .await?;
    let explicit: Vec<(String, bool)> = decode_rows(&rows, |r| {
        Some((
            r.try_get::<_, String>(0).ok()?,
            r.try_get::<_, bool>(1).ok()?,
        ))
    })?;
    let out: Vec<String> = APPS
        .iter()
        .map(|app| {
            let enabled = explicit
                .iter()
                .rev()
                .find(|(a, _)| a == app)
                .map(|(_, e)| *e)
                .unwrap_or(!guest);
            format!("{{\"app\":{},\"enabled\":{enabled}}}", s(app))
        })
        .collect();
    Ok(done(format!("[{}]", out.join(","))))
}

/// `GET /admin/users/{id}/sessions`; the target must exist inside the scope.
pub async fn sessions(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    domain_scope: i64,
    id: i64,
) -> Result<Option<String>, StatementFailure> {
    let exists = factory
        .run_admin_read_contract(admin, &sql::USER_EXISTS_IN_SCOPE, &[&id, &domain_scope])
        .await?;
    if !exists
        .first()
        .and_then(|r| r.try_get::<_, bool>(0).ok())
        .ok_or_else(invalid)?
    {
        return Ok(None);
    }
    let rows = factory
        .run_admin_read_contract(admin, &sql::USER_SESSIONS, &[&id, &domain_scope])
        .await?;
    let out: Vec<String> = decode_rows(&rows, |r| {
        Some(format!(
                "{{\"id\":{},\"kind\":{},\"client_id\":{},\"device\":{},\"location\":{},\"last_used_at\":{},\"auth_method\":{}}}",
                s(&r.try_get::<_, String>(0).ok()?),
                s(&r.try_get::<_, String>(1).ok()?),
                s(&r.try_get::<_, String>(2).ok()?),
                s(&r.try_get::<_, String>(3).ok()?),
                s(&r.try_get::<_, String>(4).ok()?),
                s(&r.try_get::<_, String>(5).ok()?),
                s(&r.try_get::<_, String>(6).ok()?)
            ))
    })?;
    Ok(Some(done(format!("{{\"sessions\":[{}]}}", out.join(",")))))
}

/// Go's primary-mailbox resolution before an alias insert: `(mailbox, domain)`.
pub async fn primary_mailbox(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    domain_scope: i64,
    user: i64,
) -> Option<(i64, i64)> {
    let rows = factory
        .run_admin_read_contract(admin, &sql::USER_PRIMARY_MAILBOX, &[&user, &domain_scope])
        .await
        .ok()?;
    let row = rows.first()?;
    Some((row.try_get(0).ok()?, row.try_get(1).ok()?))
}

/// Owner-approved security fix 2026-11-05 (#373): whether `email` belongs to the domain that
/// owns `mailbox`. A domain-scoped admin (`domain_scope > 0`) may only bind such addresses;
/// the domain is read from the mailbox row, never from the request.
pub async fn alias_domain_allowed(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    domain_scope: i64,
    mailbox: i64,
    email: &str,
) -> bool {
    if domain_scope == 0 {
        return true;
    }
    factory
        .run_admin_read_contract(
            admin,
            &sql::ALIAS_DOMAIN_ALLOWED,
            &[&mailbox, &domain_scope, &email],
        )
        .await
        .ok()
        .and_then(|rows| rows.first().and_then(|r| r.try_get::<_, bool>(0).ok()))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::escape_like;

    #[test]
    fn rolled_back_commands_only_report_error_statuses() {
        use super::{lifecycle, roles, scope_sets};
        use setjoin_pg::{Rejection, StatementFailure};

        for (status, expected) in [
            (200, None),
            (399, None),
            (400, Some(400)),
            (409, Some(409)),
            (599, Some(599)),
            (600, None),
            (65_536 + 204, None),
            (65_536 + 403, None),
            (u64::MAX, None),
        ] {
            let failure = StatementFailure {
                sqlstate: None,
                hint: None,
                message: serde_json::json!({"status": status, "detail": "refused"}).to_string(),
            };
            for error in [
                Rejection::Statement(failure.clone()),
                Rejection::Body(failure),
            ] {
                assert_eq!(roles::problem_of(&error).map(|p| p.status), expected);
                assert_eq!(lifecycle::problem_of(&error).map(|p| p.status), expected);
                assert_eq!(scope_sets::problem_of(&error).map(|p| p.status), expected);
            }
        }
    }

    #[test]
    fn escape_like_escapes_wildcards_and_backslash() {
        assert_eq!(escape_like("alice"), "alice");
        assert_eq!(escape_like("100%_done\\ok"), "100\\%\\_done\\\\ok");
        assert_eq!(escape_like("%%%"), "\\%\\%\\%");
        assert_eq!(escape_like(""), "");
    }
}
