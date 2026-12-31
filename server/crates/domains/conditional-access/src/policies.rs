//! Conditional access (F03) slice `policies`: the policy lifecycle routes. Reads run via
//! `AdminReadTx`; writes run via `AdminWriteTx` (`ReducerWritesCoreAudit`) with in-tx reach and
//! priority checks.
use super::cmd::{one_i64, one_text, one_void, run_checked_audited, PolicyLock};
use super::{done, invalid, s, sql};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory};
use setjoin_pg::{CommandOutcome, Rejection, StatementFailure};
use std::collections::{BTreeMap, HashSet};

/// Stable public error fields for a conditional access operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Projected {
    pub status: u16,
    pub detail: String,
}

/// Match only recognized reducer classes. SQL messages and hints are internal.
pub fn project(error: &StatementFailure) -> Projected {
    let (status, detail) = match error.sqlstate.as_deref().unwrap_or_default() {
        "23505" if error.message.contains("ca_policies_priority_unique_idx") => {
            (409, "another active policy already uses this priority")
        }
        "23514" => (400, "invalid conditional access document"),
        "BZ080" => (409, "policy would lock out administrators"),
        "BZ081" => (404, "policy not found"),
        "BZ082" => (400, "at least one break-glass administrator is required"),
        "BZ085" => (400, "unknown policy template"),
        "BZ086" => (404, "policy audit entry not found"),
        "BZ087" => (409, "another active policy already uses this priority"),
        "BZ088" => (422, "unsupported policy schema version"),
        "BZ090" => (422, "invalid policy import"),
        "BZ091" => (404, "policy reference not found"),
        "BZ092" => (422, "mode must be merge, replace or prune"),
        "BZ093" => (409, "another active location already uses this name"),
        "BZ094" => (400, "built-in authentication strengths cannot be deleted"),
        "BZ095" => (409, "device state conflict"),
        "BZ097" => (400, "invalid conditional access request"),
        "BZ098" => (400, "invalid session control"),
        _ => (500, "request failed"),
    };
    Projected {
        status,
        detail: detail.into(),
    }
}

/// The projection of a rejected command or read.
pub fn project_rejection(error: &Rejection<StatementFailure>) -> Projected {
    match error {
        Rejection::Statement(e) | Rejection::Body(e) => project(e),
        _ => Projected {
            status: 500,
            detail: "request failed".into(),
        },
    }
}

/// Whitespace outside strings removed: `json.Marshal` of a `RawMessage` compacts it.
pub fn compact(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let (mut quoted, mut escaped) = (false, false);
    for c in text.chars() {
        if quoted {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                quoted = false;
            }
        } else if c == '"' {
            quoted = true;
            out.push(c);
        } else if !c.is_ascii_whitespace() {
            out.push(c);
        }
    }
    out
}

/// Owner decision 2026-11-06 (#467, #510): whether the caller may give a policy `priority` (or
/// rebuild the `audit` snapshot's priority).
pub async fn priority_allowed(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    priority: Option<i64>,
    audit: Option<i64>,
) -> Result<bool, StatementFailure> {
    let user = admin.actor().get();
    let ahead_flag = false;
    let rows = factory
        .run_admin_read_contract(
            admin,
            &sql::PRIORITY_ALLOWED,
            &[&user, &priority, &audit, &ahead_flag],
        )
        .await?;
    rows.first()
        .and_then(|r| r.try_get::<_, bool>(0).ok())
        .ok_or_else(invalid)
}

/// The refusal of an unreachable policy or scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    Allowed,
    /// The stored policy is outside the caller's reach: indistinguishable from missing.
    NotFound,
    /// The policy about to be written is scoped outside the caller's reach.
    Forbidden,
}

/// Read-side check run before a mutation to choose 404 or 403; the mutation repeats the same
/// predicate inside its own `AdminWriteTx`.
pub async fn gate(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    id: Option<i64>,
    audit: Option<i64>,
    scope: Option<(&str, &str)>,
    read: bool,
) -> Result<Gate, StatementFailure> {
    let user = admin.actor().get();
    let open_flag = false;
    let (scope_type, scope_target) = scope.map_or((None, None), |(a, b)| (Some(a), Some(b)));
    let contract = if read {
        &sql::POLICY_GATE_READ
    } else {
        &sql::POLICY_GATE_WRITE
    };
    let rows = factory
        .run_admin_read_contract(
            admin,
            contract,
            &[&user, &id, &audit, &scope_type, &scope_target, &open_flag],
        )
        .await?;
    match rows
        .first()
        .and_then(|r| r.try_get::<_, String>(0).ok())
        .as_deref()
    {
        Some("ok") => Ok(Gate::Allowed),
        Some("row") => Ok(Gate::NotFound),
        Some("scope") => Ok(Gate::Forbidden),
        _ => Err(invalid()),
    }
}

/// Return the same response for missing and unreachable policies.
pub fn not_found() -> Projected {
    Projected {
        status: 404,
        detail: "policy not found".into(),
    }
}

/// Whether the caller reaches `user` for the policy-console reads.
pub async fn user_in_reach(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    user: i64,
) -> Result<bool, StatementFailure> {
    let actor_id = admin.actor().get();
    let rows = factory
        .run_admin_read_contract(admin, &sql::USER_IN_REACH, &[&actor_id, &user])
        .await?;
    rows.first()
        .and_then(|r| r.try_get::<_, bool>(0).ok())
        .ok_or_else(invalid)
}

/// Whether the caller holds `access.policy_write` (or, for `read`, `access.policy_read`)
/// organization-wide.
pub async fn org_wide(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    read: bool,
) -> Result<bool, StatementFailure> {
    let user = admin.actor().get();
    let contract = if read {
        &sql::ORG_WIDE_READ
    } else {
        &sql::ORG_WIDE_WRITE
    };
    let rows = factory
        .run_admin_read_contract(admin, contract, &[&user])
        .await?;
    rows.first()
        .and_then(|r| r.try_get::<_, bool>(0).ok())
        .ok_or_else(invalid)
}

/// `GET /admin/conditional-access/policies`: live policies by priority, tombstones too with
/// `?include_deleted=1`. Only the policies in the caller's reach are listed.
pub async fn list(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    include_deleted: bool,
) -> Result<String, StatementFailure> {
    let user = admin.actor().get();
    let open_flag = false;
    let rows = factory
        .run_admin_read_contract(
            admin,
            &sql::POLICY_LIST,
            &[&user, &open_flag, &include_deleted],
        )
        .await?;
    let bad = |_| invalid();
    let mut out = Vec::new();
    for r in &rows {
        let raw = |index: usize| -> Result<String, StatementFailure> {
            Ok(compact(&r.try_get::<_, String>(index).map_err(bad)?))
        };
        let deleted: Option<String> = r.try_get(14).map_err(bad)?;
        out.push(format!(
            "{{\"id\":{},\"priority\":{},\"name\":{},\"description\":{},\"state\":{},\"scope_type\":{},\"scope_target\":{},\"conditions\":{},\"actions\":{},\"exclude_users\":{},\"exclude_groups\":{},\"session_control\":{},\"created_at\":{},\"updated_at\":{},\"deleted_at\":{}}}",
            r.try_get::<_, i64>(0).map_err(bad)?,
            r.try_get::<_, i32>(1).map_err(bad)?,
            s(&r.try_get::<_, String>(2).map_err(bad)?),
            s(&r.try_get::<_, String>(3).map_err(bad)?),
            s(&r.try_get::<_, String>(4).map_err(bad)?),
            s(&r.try_get::<_, String>(5).map_err(bad)?),
            s(&r.try_get::<_, String>(6).map_err(bad)?),
            raw(7)?,
            raw(8)?,
            raw(9)?,
            raw(10)?,
            raw(11)?,
            s(&r.try_get::<_, String>(12).map_err(bad)?),
            s(&r.try_get::<_, String>(13).map_err(bad)?),
            deleted.map(|d| s(&d)).unwrap_or_else(|| "null".into()),
        ));
    }
    Ok(done(format!("[{}]", out.join(","))))
}

/// The validated create or update request.
pub struct Policy<'a> {
    pub name: &'a str,
    pub description: &'a str,
    pub state: &'a str,
    pub scope_type: &'a str,
    pub scope_target: &'a str,
    pub priority: Option<i64>,
    /// Raw JSON texts (`json.RawMessage`), `None` when the field was absent.
    pub conditions: Option<&'a str>,
    pub actions: Option<&'a str>,
    pub exclude_users: Option<&'a str>,
    pub exclude_groups: Option<&'a str>,
    pub session_control: Option<&'a str>,
}

const DEFAULT_ACTIONS: &str = r#"{"action":"allow"}"#;

fn first_non_empty<'a>(value: &'a str, default: &'a str) -> &'a str {
    if value.is_empty() {
        default
    } else {
        value
    }
}

impl Policy<'_> {
    /// Compact embedded documents without rounding numbers. Missing state defaults to off.
    fn document(&self) -> String {
        let raw = |value: Option<&str>, default: &str| compact(value.unwrap_or(default));
        let priority = self
            .priority
            .map(|p| format!("\"priority\":{p},"))
            .unwrap_or_default();
        format!(
            "{{\"actions\":{},\"conditions\":{},\"description\":{},\"exclude_groups\":{},\"exclude_users\":{},\"name\":{},{priority}\"scope_target\":{},\"scope_type\":{},\"state\":{}}}",
            raw(self.actions, DEFAULT_ACTIONS),
            raw(self.conditions, "{}"),
            s(self.description),
            raw(self.exclude_groups, "[]"),
            raw(self.exclude_users, "[]"),
            s(self.name),
            s(self.scope_target),
            s(first_non_empty(self.scope_type, "global")),
            s(first_non_empty(self.state, "off")),
        )
    }
}

/// `POST|PUT /admin/conditional-access/policies[/{id}]`: the reducer's persisted row, jsonb
/// text verbatim (no newline).
pub async fn save(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    ip: &str,
    id: Option<i64>,
    policy: &Policy<'_>,
    operation: [u8; 16],
) -> CommandOutcome<String, StatementFailure> {
    let actor_id = admin.actor().get();
    let document = policy.document();
    let actions = compact(policy.actions.unwrap_or(DEFAULT_ACTIONS));
    let session = policy.session_control.map(compact);
    let scope_type = first_non_empty(policy.scope_type, "global");
    let open_flag = false;
    let ahead_flag = false;
    run_checked_audited(
        factory,
        admin,
        operation,
        &format!("{id:?}:{ip}:{document}:{actions}:{session:?}"),
        id.map_or(PolicyLock::FenceOnly, PolicyLock::Row),
        &sql::POLICY_SAVE_CHECK,
        &[
            &actor_id,
            &id,
            &scope_type,
            &policy.scope_target,
            &policy.priority,
            &open_flag,
            &ahead_flag,
        ],
        &sql::POLICY_SAVE,
        &[&ip, &id, &document, &actions, &session],
        one_text,
    )
    .await
}

/// `DELETE .../policies/{id}` (soft delete).
pub async fn soft_delete(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    policy: i64,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let actor_id = admin.actor().get();
    let open_flag = false;
    run_checked_audited(
        factory,
        admin,
        operation,
        &policy.to_string(),
        PolicyLock::Row(policy),
        &sql::POLICY_ROW_REACH_WRITE,
        &[&actor_id, &policy, &open_flag],
        &sql::POLICY_SOFT_DELETE,
        &[&policy],
        one_void,
    )
    .await
}

pub async fn restore(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    policy: i64,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let actor_id = admin.actor().get();
    let open_flag = false;
    run_checked_audited(
        factory,
        admin,
        operation,
        &policy.to_string(),
        PolicyLock::Row(policy),
        &sql::POLICY_ROW_REACH_WRITE,
        &[&actor_id, &policy, &open_flag],
        &sql::POLICY_RESTORE,
        &[&policy],
        one_void,
    )
    .await
}

/// `POST .../policies/restore-from-audit`: the rebuilt policy's new id.
pub async fn restore_from_audit(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    audit: i64,
    operation: [u8; 16],
) -> CommandOutcome<i64, StatementFailure> {
    let actor_id = admin.actor().get();
    let open_flag = false;
    let ahead_flag = false;
    run_checked_audited(
        factory,
        admin,
        operation,
        &audit.to_string(),
        PolicyLock::FenceOnly,
        &sql::POLICY_RESTORE_FROM_AUDIT_CHECK,
        &[&actor_id, &audit, &open_flag, &ahead_flag],
        &sql::POLICY_RESTORE_FROM_AUDIT,
        &[&audit],
        one_i64,
    )
    .await
}

/// `POST .../policies/reorder`: priorities restepped by ten in the supplied order.
pub async fn reorder(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    ip: &str,
    ids: &Vec<i64>,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let actor_id = admin.actor().get();
    let open_flag = false;
    let write_contract = &sql::POLICY_REORDER;
    run_checked_audited(
        factory,
        admin,
        operation,
        &format!("{ip}:{ids:?}"),
        PolicyLock::Rows(ids),
        &sql::POLICY_REORDER_CHECK,
        &[&actor_id, ids, &open_flag],
        write_contract,
        &[&ip, ids],
        one_void,
    )
    .await
}

pub enum PromotionCheck {
    Preview(Preview),
    Confirmed,
}

/// Both STABLE calls share one snapshot. Confirmation only needs the summary.
pub async fn impact(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    policy: i64,
    confirm: bool,
) -> Result<PromotionCheck, Projected> {
    let actor = admin.actor().get();
    let rows = factory
        .run_admin_read_contract(admin, &sql::POLICY_IMPACT_7D, &[&policy, &actor, &confirm])
        .await
        .map_err(|e| project(&e))?;
    let failed = || Projected {
        status: 500,
        detail: "impact read failed".into(),
    };
    let row = match rows.as_slice() {
        [] => return Err(not_found()),
        [row] => row,
        _ => return Err(failed()),
    };
    let summary = row.try_get(0).map_err(|_| failed())?;
    let list = row.try_get(1).map_err(|_| failed())?;
    parse_impact(summary, list, actor, confirm).ok_or_else(failed)
}

/// `ca_policy_promote`: the promoted policy's jsonb text, verbatim.
pub async fn promote(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    policy: i64,
    operation: [u8; 16],
) -> CommandOutcome<String, StatementFailure> {
    let actor_id = admin.actor().get();
    let open_flag = false;
    run_checked_audited(
        factory,
        admin,
        operation,
        &policy.to_string(),
        PolicyLock::Row(policy),
        &sql::POLICY_ROW_REACH_WRITE,
        &[&actor_id, &policy, &open_flag],
        &sql::POLICY_PROMOTE,
        &[&policy],
        one_text,
    )
    .await
}

/// The promotion dialog shows affected users and the reporting window.
pub struct Preview {
    pub total: i64,
    self_locked_out: bool,
    blocked: Vec<(i64, String, bool)>,
    admins: BTreeMap<i64, String>,
}

impl Preview {
    pub fn fields(&self) -> serde_json::Value {
        use serde_json::json;
        let blocked: Vec<_> = self
            .blocked
            .iter()
            .map(|(id, address, admin)| json!({"id":id,"address":address,"is_admin":admin}))
            .collect();
        let admins: Vec<_> = self
            .admins
            .iter()
            .map(|(id, address)| json!({"id":id,"address":address}))
            .collect();
        json!({
            "would_block_users": self.total, "would_block_admins": admins.len(),
            "self_locked_out": self.self_locked_out, "blocked_users": blocked, "admin_users": admins,
            "shown": blocked.len(), "total": self.total, "window": "7d"
        })
    }
}

fn count(value: &serde_json::Value, name: &str) -> Option<i64> {
    value.get(name)?.as_i64().filter(|n| *n >= 0)
}

fn parse_summary(text: &str) -> Option<(i64, i64)> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let events = count(&value, "would_block")?;
    let admins = count(&value, "would_block_admins")?;
    (value.get("window")?.as_str()? == "7d" && admins <= events).then_some((events, admins))
}

fn parse_impact(
    summary: &str,
    list: Option<&str>,
    actor: i64,
    confirm: bool,
) -> Option<PromotionCheck> {
    let (events, admin_count) = parse_summary(summary)?;
    if confirm {
        return list.is_none().then_some(PromotionCheck::Confirmed);
    }
    let preview = parse_list(list?, actor)?;
    if events < preview.total
        || (events == 0) != (preview.total == 0)
        || usize::try_from(admin_count).ok()? != preview.admins.len()
    {
        return None;
    }
    Some(PromotionCheck::Preview(preview))
}

const JS_MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

fn person(value: &serde_json::Value) -> Option<(i64, String)> {
    let id = value.get("id")?.as_i64()?;
    let address = value.get("address")?.as_str()?;
    if !(1..=JS_MAX_SAFE_INTEGER).contains(&id) || address.trim().is_empty() {
        return None;
    }
    Some((id, address.to_owned()))
}

fn parse_list(text: &str, actor: i64) -> Option<Preview> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let users = value.get("users")?.as_array()?;
    let shown = count(&value, "shown")?;
    let total = count(&value, "total")?;
    if total > JS_MAX_SAFE_INTEGER
        || shown != total.min(200)
        || usize::try_from(shown).ok()? != users.len()
    {
        return None;
    }

    let mut admins = BTreeMap::new();
    for row in value.get("admin_users")?.as_array()? {
        let (id, address) = person(row)?;
        if row
            .get("is_admin")
            .is_some_and(|flag| flag.as_bool() != Some(true))
            || admins.insert(id, address).is_some()
        {
            return None;
        }
    }

    let mut seen = HashSet::new();
    let mut blocked = Vec::with_capacity(users.len());
    let mut represented = admins.len();
    for row in users {
        let (id, address) = person(row)?;
        let is_admin = row.get("is_admin")?.as_bool()?;
        if !seen.insert(id) || admins.get(&id) != is_admin.then_some(&address) {
            return None;
        }
        if !is_admin {
            represented += 1;
        }
        blocked.push((id, address, is_admin));
    }
    if represented > usize::try_from(total).ok()? {
        return None;
    }
    Some(Preview {
        total,
        self_locked_out: seen.contains(&actor) || admins.contains_key(&actor),
        blocked,
        admins,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failure(code: &str, hint: Option<&str>, message: &str) -> StatementFailure {
        StatementFailure {
            sqlstate: Some(code.into()),
            hint: hint.map(Into::into),
            message: message.into(),
        }
    }

    #[test]
    fn known_errors_only_expose_public_reasons() {
        for (code, status) in [
            ("BZ080", 409),
            ("BZ081", 404),
            ("BZ086", 404),
            ("BZ087", 409),
            ("BZ098", 400),
            ("23514", 400),
        ] {
            assert_eq!(
                project(&failure(code, Some("do this"), "msg")).status,
                status
            );
        }
        let dup_priority = project(&failure(
            "23505",
            None,
            r#"duplicate key value violates unique constraint "ca_policies_priority_unique_idx""#,
        ));
        assert_eq!(
            (dup_priority.status, dup_priority.detail.as_str()),
            (409, "another active policy already uses this priority")
        );
        let dup_other = project(&failure(
            "23505",
            None,
            r#"duplicate key value violates unique constraint "named_locations_name_unique_idx""#,
        ));
        assert_eq!(
            (dup_other.status, dup_other.detail.as_str()),
            (500, "request failed")
        );
        for hint in [None, Some(""), Some("internal database detail")] {
            assert_eq!(
                project(&failure("BZ087", hint, "database diagnostic")).detail,
                "another active policy already uses this priority"
            );
            assert_eq!(
                project(&failure("23514", hint, "database diagnostic")).detail,
                "invalid conditional access document"
            );
        }
        let other = project(&failure("22003", None, "integer out of range"));
        assert_eq!(
            (other.status, other.detail.as_str()),
            (500, "request failed")
        );
    }

    #[test]
    fn serialized_document_has_explicit_defaults_and_unescaped_text() {
        let policy = Policy {
            name: "n<&>",
            description: "",
            state: "",
            scope_type: "",
            scope_target: "",
            priority: Some(5),
            conditions: Some("{ \"a\": 1 }"),
            actions: None,
            exclude_users: None,
            exclude_groups: Some("[1, 2]"),
            session_control: None,
        };
        assert_eq!(
            policy.document(),
            "{\"actions\":{\"action\":\"allow\"},\"conditions\":{\"a\":1},\"description\":\"\",\"exclude_groups\":[1,2],\"exclude_users\":[],\"name\":\"n<&>\",\"priority\":5,\"scope_target\":\"\",\"scope_type\":\"global\",\"state\":\"off\"}"
        );
    }

    #[test]
    fn summary_and_list_require_typed_counts_and_people() {
        assert_eq!(
            parse_summary(r#"{"window":"7d","would_block":3,"would_block_admins":1}"#),
            Some((3, 1))
        );
        for body in [
            r#"{}"#,
            r#"{"would_block":"x"}"#,
            r#"{"would_block":1,"would_block_admins":null,"window":"7d"}"#,
            r#"{"would_block":-1,"would_block_admins":0,"window":"7d"}"#,
            r#"{"would_block":1,"would_block_admins":2,"window":"7d"}"#,
            r#"{"would_block":1,"would_block_admins":0,"window":"24h"}"#,
        ] {
            assert!(parse_impact(body, None, 4, true).is_none());
        }
        for body in [
            r#"{}"#,
            r#"{"users":[null],"shown":1,"total":1,"admin_users":[]}"#,
            r#"{"users":[],"admin_users":null,"shown":0,"total":0}"#,
            r#"{"users":[],"admin_users":[],"shown":1,"total":1}"#,
            r#"{"users":[],"admin_users":[],"shown":0,"total":1}"#,
        ] {
            assert!(parse_list(body, 4).is_none());
        }
        let list = parse_list(
            r#"{"users":[{"id":4,"address":"a@x","is_admin":true}],"shown":1,"total":1,"admin_users":[{"id":4,"address":"a@x"}]}"#,
            4,
        )
        .unwrap();
        assert_eq!(list.blocked, vec![(4, "a@x".to_string(), true)]);
        assert_eq!(list.admins, BTreeMap::from([(4, "a@x".to_string())]));
        assert_eq!((list.fields()["shown"].as_i64(), list.total), (Some(1), 1));
    }

    fn preview_fields(summary: &str, list: &str, actor: i64) -> serde_json::Value {
        match parse_impact(summary, Some(list), actor, false) {
            Some(PromotionCheck::Preview(preview)) => preview.fields(),
            _ => panic!("valid preview rejected"),
        }
    }

    #[test]
    fn promotion_counts_distinct_blocked_users_and_checks_both_lists() {
        use serde_json::json;
        // Webmail's PromoteDialog requires total to match the number of people.
        let summary =
            r#"{"window":"7d","would_block":5,"would_block_admins":1,"distinct_users":3}"#;
        let users = json!([
            {"id":4,"address":"a@x","is_admin":true},
            {"id":5,"address":"b@x","is_admin":false}
        ]);
        let admins = json!([{"id":4,"address":"a@x"}]);
        let list = json!({"users":users,"shown":2,"total":2,"admin_users":admins}).to_string();
        for (actor, risk) in [(4, true), (5, true), (6, false)] {
            assert_eq!(
                preview_fields(summary, &list, actor),
                json!({
                    "would_block_users":2, "would_block_admins":1, "window":"7d",
                    "self_locked_out":risk, "blocked_users":users, "admin_users":admins,
                    "shown":2, "total":2
                })
            );
        }
        assert!(matches!(
            parse_impact(summary, None, 4, true),
            Some(PromotionCheck::Confirmed)
        ));
        assert!(parse_impact(summary, Some(&list), 4, true).is_none());
        assert!(parse_impact(summary, None, 4, false).is_none());
        for invalid in [
            r#"{"window":"7d","would_block":1,"would_block_admins":1}"#,
            r#"{"window":"7d","would_block":5,"would_block_admins":0}"#,
        ] {
            assert!(parse_impact(invalid, Some(&list), 4, false).is_none());
        }
        let empty = r#"{"users":[],"shown":0,"total":0,"admin_users":[]}"#;
        let events = r#"{"window":"7d","would_block":1,"would_block_admins":0}"#;
        assert!(parse_impact(events, Some(empty), 4, false).is_none());
        let clean = r#"{"window":"7d","would_block":0,"would_block_admins":0}"#;
        assert_eq!(
            preview_fields(clean, empty, 4),
            json!({
                "would_block_users":0, "would_block_admins":0, "window":"7d",
                "self_locked_out":false, "blocked_users":[], "admin_users":[], "shown":0, "total":0
            })
        );
    }

    #[test]
    fn promotion_rejects_incomplete_or_contradictory_identities() {
        use serde_json::json;
        let user = json!({"id":4,"address":"a@x","is_admin":true});
        let admin = json!({"id":4,"address":"a@x"});
        for (users, admins) in [
            (json!([user, user]), json!([admin])),
            (json!([user]), json!([admin, admin])),
            (json!([user]), json!([])),
            (json!([user]), json!([{"id":4,"address":"b@x"}])),
            (
                json!([user]),
                json!([{"id":4,"address":"a@x","is_admin":false}]),
            ),
            (
                json!([{"id":4,"address":"a@x","is_admin":false}]),
                json!([admin]),
            ),
            (json!([{"id":4,"address":"a@x"}]), json!([])),
            (
                json!([{"id":4,"address":"   ","is_admin":false}]),
                json!([]),
            ),
            (
                json!([{"id":0,"address":"a@x","is_admin":false}]),
                json!([]),
            ),
            (
                json!([{"id":9_007_199_254_740_992_i64,"address":"a@x","is_admin":false}]),
                json!([]),
            ),
        ] {
            let total = users.as_array().unwrap().len();
            let list = json!({"users":users,"shown":total,"total":total,"admin_users":admins});
            assert!(parse_list(&list.to_string(), 4).is_none(), "{list}");
        }
    }

    #[test]
    fn promotion_warns_about_an_admin_after_the_sample_cap() {
        use serde_json::json;
        let users: Vec<_> = (1..=200)
            .map(|id| json!({"id":id,"address":format!("{id}@x"),"is_admin":false}))
            .collect();
        let mut list = json!({
            "users":users,"shown":200,"total":201,
            "admin_users":[{"id":201,"address":"admin@x"}]
        });
        let summary = r#"{"window":"7d","would_block":202,"would_block_admins":1}"#;
        let fields = preview_fields(summary, &list.to_string(), 201);
        assert_eq!(fields["would_block_users"], 201);
        assert_eq!(fields["would_block_admins"], 1);
        assert_eq!(fields["shown"], 200);
        assert_eq!(fields["self_locked_out"], true);
        list["total"] = json!(200);
        assert!(parse_impact(summary, Some(&list.to_string()), 201, false).is_none());
        list["total"] = json!(201);
        list["shown"] = json!(199);
        list["users"].as_array_mut().unwrap().truncate(199);
        assert!(parse_impact(summary, Some(&list.to_string()), 201, false).is_none());
    }
}
