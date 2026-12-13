//! MAM console. Registry ids and authoritative device ids are distinct namespaces.
use super::{command, deadline, done, envelope, invalid, sql, StatementFailure};
use serde_json::{json, Value};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory, UserPrincipal};
use setjoin_pg::{CommandOutcome, Rejection};

/// Both Posture C policy layers under the verified admin proof.
pub async fn list_policies(
    factory: &TxFactory,
    proof: &AdminPermissionProof,
) -> Result<String, StatementFailure> {
    let rows = factory
        .run_admin_read_contract(proof, &sql::MAM_LIST_POLICIES, &[])
        .await?;
    let row = rows.first().ok_or_else(invalid)?;
    let parse = |i| -> Result<Value, StatementFailure> {
        let text: Option<String> = row.try_get(i).map_err(|_| invalid())?;
        text.map(|s| serde_json::from_str(&s).map_err(|_| invalid()))
            .unwrap_or(Ok(Value::Null))
    };
    Ok(done(
        json!({"global":parse(0)?,"groups":parse(1)?}).to_string(),
    ))
}

fn policy_values(value: Option<Value>) -> Result<serde_json::Map<String, Value>, String> {
    match value {
        Some(Value::Object(map)) if map.values().all(Value::is_string) => Ok(map),
        _ => Err("invalid policies".into()),
    }
}

pub fn policies(body: &[u8]) -> Result<serde_json::Map<String, Value>, String> {
    let mut fields = super::input::object(body)?;
    let values = fields.remove("policies");
    if !fields.is_empty() {
        return Err("unknown field".into());
    }
    policy_values(values)
}

pub async fn set_global(
    factory: &TxFactory,
    user: &UserPrincipal,
    policies: &serde_json::Map<String, Value>,
    operation: [u8; 16],
) -> CommandOutcome<i64, StatementFailure> {
    let payload = json!(policies).to_string();
    let env = envelope(user.user(), user.generation(), operation, &payload);
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::MAM_SET_GLOBAL,
            &[&payload],
            Some(command("mam_global_policy_set")),
            |rows| {
                rows.first()
                    .ok_or_else(invalid)?
                    .try_get(0)
                    .map_err(|_| invalid())
            },
        )
        .await
}

/// A separate transaction, matching Go's checked post-commit notification.
pub async fn notify(
    factory: &TxFactory,
    user: &UserPrincipal,
    device: i64,
    version: i64,
    action: &str,
    mut operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    operation[15] ^= 0x80;
    let payload = format!(
        "{{\"device_id\":{device},\"version\":{version},\"action\":{}}}",
        super::s(action)
    );
    let env = envelope(user.user(), user.generation(), operation, &payload);
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::MAM_NOTIFY,
            &[&payload],
            Some(command("mam_policy_notify")),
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

#[allow(clippy::type_complexity)]
pub fn group(body: &[u8]) -> Result<(String, i64, serde_json::Map<String, Value>), String> {
    let mut fields = super::input::object(body)?;
    let group = fields
        .remove("group_type")
        .and_then(|s| s.as_str().map(str::to_owned))
        .ok_or("invalid group_type")?;
    let id = fields
        .remove("group_id")
        .and_then(|n| n.as_i64())
        .ok_or("invalid group_id")?;
    let policies = policy_values(fields.remove("policies"))?;
    if !fields.is_empty() {
        return Err("unknown field".into());
    }
    Ok((group, id, policies))
}

pub async fn set_group(
    factory: &TxFactory,
    user: &UserPrincipal,
    group: &str,
    id: i64,
    policies: &serde_json::Map<String, Value>,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let payload = json!(policies).to_string();
    let env = envelope(
        user.user(),
        user.generation(),
        operation,
        &format!("{group}\n{id}\n{payload}"),
    );
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::MAM_SET_GROUP,
            &[&group, &id, &payload],
            Some(command("mam_group_policy_set")),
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

pub async fn delete_group(
    factory: &TxFactory,
    user: &UserPrincipal,
    group: &str,
    id: i64,
    key: &str,
    operation: [u8; 16],
) -> CommandOutcome<bool, StatementFailure> {
    let env = envelope(
        user.user(),
        user.generation(),
        operation,
        &format!("{group}\n{id}\n{key}"),
    );
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::MAM_DELETE_GROUP,
            &[&group, &id, &key],
            Some(command("mam_group_policy_delete")),
            |rows| Ok(!rows.is_empty()),
        )
        .await
}

/// Stable registry ids, enriched only by state with the same owner/fingerprint.
pub async fn list_devices(
    factory: &TxFactory,
    proof: &AdminPermissionProof,
    domain_scope: i64,
) -> Result<String, StatementFailure> {
    let rows = factory
        .run_admin_read_contract(proof, &sql::MAM_LIST_DEVICES, &[&domain_scope])
        .await?;
    let mut devices = vec![];
    for row in &rows {
        let text =
            |i| -> Result<String, StatementFailure> { row.try_get(i).map_err(|_| invalid()) };
        let date = |i| -> Result<String, StatementFailure> {
            let v: Option<String> = row.try_get(i).map_err(|_| invalid())?;
            Ok(v.as_deref().map(super::s).unwrap_or_else(|| "null".into()))
        };
        let id: i64 = row.try_get(0).map_err(|_| invalid())?;
        let user: i64 = row.try_get(1).map_err(|_| invalid())?;
        let wipe: bool = row.try_get(8).map_err(|_| invalid())?;
        devices.push(format!(
            "{{\"id\":{id},\"user_id\":{user},\"platform\":{},\"device_name\":{},\"os_version\":{},\"app_version\":{},\"compliance_status\":{},\"last_checkin_at\":{},\"wipe_requested\":{wipe},\"created_at\":{}}}",
            super::s(&text(2)?),
            super::s(&text(3)?),
            super::s(&text(4)?),
            super::s(&text(5)?),
            super::s(&text(6)?),
            date(7)?,
            date(9)?
        ));
    }
    Ok(done(format!(
        "{{\"devices\":[{}],\"total\":{}}}",
        devices.join(","),
        devices.len()
    )))
}

/// None hides missing/out-of-scope registry ids alike; Some(0) is registry-only.
pub async fn resolve(
    factory: &TxFactory,
    proof: &AdminPermissionProof,
    registry: i64,
    domain_scope: i64,
) -> Result<Option<i64>, StatementFailure> {
    let rows = factory
        .run_admin_read_contract(proof, &sql::MAM_RESOLVE, &[&registry, &domain_scope])
        .await?;
    rows.first()
        .map(|row| row.try_get(0).map_err(|_| invalid()))
        .transpose()
}

pub async fn events(
    factory: &TxFactory,
    proof: &AdminPermissionProof,
    device: i64,
    limit: i64,
    domain_scope: i64,
) -> Result<String, StatementFailure> {
    if device == 0 {
        return Ok("{\"events\":[],\"total\":0}\n".into());
    }
    let rows = factory
        .run_admin_read_contract(proof, &sql::MAM_EVENTS, &[&device, &limit, &domain_scope])
        .await?;
    let mut events = vec![];
    for row in &rows {
        let id: i64 = row.try_get(0).map_err(|_| invalid())?;
        let text =
            |i| -> Result<String, StatementFailure> { row.try_get(i).map_err(|_| invalid()) };
        let mut out = format!(
            "{{\"device_id\":{id},\"event_type\":{},\"severity\":{}",
            super::s(&text(1)?),
            super::s(&text(2)?)
        );
        let details: Option<String> = row.try_get(3).map_err(|_| invalid())?;
        if let Some(details) = details {
            if let Some(object) = event_details_json(&details)? {
                out.push_str(",\"details\":");
                out.push_str(&object);
            }
        }
        out.push_str(&format!(",\"occurred_at\":{}}}", super::s(&text(4)?)));
        events.push(out);
    }
    Ok(done(format!(
        "{{\"events\":[{}],\"total\":{}}}",
        events.join(","),
        events.len()
    )))
}

/// One evidence INSERT transaction, separately acknowledged before notification.
/// Domain scope is re-derived in this statement; it never trusts stale resolution.
#[allow(clippy::too_many_arguments)]
pub async fn log_event(
    factory: &TxFactory,
    user: &UserPrincipal,
    device: i64,
    domain_scope: i64,
    event: &str,
    severity: &str,
    details: &Value,
    operation: [u8; 16],
) -> CommandOutcome<bool, StatementFailure> {
    let details = details.to_string();
    let env = envelope(
        user.user(),
        user.generation(),
        operation,
        &format!("{device}\n{domain_scope}\n{event}\n{severity}\n{details}"),
    );
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::MAM_LOG_EVENT,
            &[&device, &event, &severity, &details, &domain_scope],
            Some(command("mam_device_event")),
            |rows| Ok(!rows.is_empty()),
        )
        .await
}

pub async fn set_device(
    factory: &TxFactory,
    user: &UserPrincipal,
    device: i64,
    domain_scope: i64,
    policies: &serde_json::Map<String, Value>,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let payload = json!(policies).to_string();
    let env = envelope(
        user.user(),
        user.generation(),
        operation,
        &format!("{device}\n{domain_scope}\n{payload}"),
    );
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::MAM_SET_DEVICE,
            &[&device, &domain_scope, &payload],
            Some(command("mam_device_policy_set")),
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

pub fn out_of_scope(error: &Rejection<StatementFailure>) -> bool {
    matches!(error, Rejection::Statement(e) | Rejection::Body(e) if e.sqlstate.as_deref() == Some("BZ081"))
}

pub async fn delete_device(
    factory: &TxFactory,
    user: &UserPrincipal,
    device: i64,
    domain_scope: i64,
    key: &str,
    operation: [u8; 16],
) -> CommandOutcome<bool, StatementFailure> {
    let env = envelope(
        user.user(),
        user.generation(),
        operation,
        &format!("{device}\n{domain_scope}\n{key}"),
    );
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::MAM_DELETE_DEVICE,
            &[&device, &key, &domain_scope],
            Some(command("mam_device_policy_delete")),
            |rows| Ok(!rows.is_empty()),
        )
        .await
}

/// The details column is JSONB. Keep decimal and integer tokens intact instead
/// of converting through a binary floating-point number during serialization.
fn event_details_json(raw: &str) -> Result<Option<String>, StatementFailure> {
    let compact = setjoin_http_wire::input::compact_json(raw).ok_or_else(invalid)?;
    match compact.as_str() {
        "{}" | "null" => Ok(None),
        s if s.starts_with('{') => Ok(Some(compact)),
        _ => Err(invalid()),
    }
}

#[cfg(test)]
mod tests {
    use super::event_details_json;
    #[test]
    fn event_details_preserves_exact_64bit_integers() {
        let fields = r#"{"big":9007199254740993,"max_i64":9223372036854775807,"max_u64":18446744073709551615,"small":1e-7,"precise":1.23456789012345678901234567}"#;
        assert_eq!(event_details_json(fields).unwrap().as_deref(), Some(fields));
    }
    #[test]
    fn event_details_only_includes_nonempty_objects() {
        for missing in ["{ }", "null"] {
            assert!(event_details_json(missing).unwrap().is_none());
        }
        for invalid in ["[]", "42", "{", "{} {}"] {
            assert!(event_details_json(invalid).is_err());
        }
    }
}
