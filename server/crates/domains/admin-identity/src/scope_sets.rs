//! Admin identity (F01) slice `scope-sets`: named governed scope containers.
use super::{deadline, done, envelope, invalid, s, sql};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory};
use setjoin_pg::{CommandOutcome, Rejection, Row, StatementFailure};

/// `scope_sets.manage`: the only gate of every route in this slice.
pub const SCOPE_SETS_MANAGE: [&str; 1] = ["scope_sets.manage"];

/// A refusal decided by a reducer, carried through the executor as a rolled-back body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub status: u16,
    pub detail: String,
}

pub fn problem_of(error: &Rejection<StatementFailure>) -> Option<Problem> {
    let (Rejection::Statement(e) | Rejection::Body(e)) = error else {
        return None;
    };
    let text = match e.sqlstate.as_deref() {
        None => &e.message,
        Some("22023") if e.message == "initial scope set member rejected" => e.hint.as_ref()?,
        _ => return None,
    };
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    let status = super::problem_status(&v["status"])?;
    if e.sqlstate.is_some() && !matches!(status, 400 | 403 | 404) {
        return None;
    }
    Some(Problem {
        status,
        detail: v["detail"].as_str()?.to_owned(),
    })
}

fn set_json(row: &Row) -> Result<String, StatementFailure> {
    let bad = |_| invalid();
    let domain = row.try_get::<_, Option<i64>>(2).map_err(bad)?;
    let by = row.try_get::<_, Option<i64>>(4).map_err(bad)?;
    Ok(format!(
        "{{\"id\":{},\"name\":{}{},\"description\":{}{},\"createdAt\":{},\"updatedAt\":{}}}",
        row.try_get::<_, i64>(0).map_err(bad)?,
        s(&row.try_get::<_, String>(1).map_err(bad)?),
        domain
            .map(|d| format!(",\"domainId\":{d}"))
            .unwrap_or_default(),
        s(&row.try_get::<_, String>(3).map_err(bad)?),
        by.map(|d| format!(",\"createdBy\":{d}"))
            .unwrap_or_default(),
        s(&row.try_get::<_, String>(5).map_err(bad)?),
        s(&row.try_get::<_, String>(6).map_err(bad)?),
    ))
}

/// `GET /admin/scope-sets`: a scan failure is Go's 500.
pub async fn list(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
) -> Result<String, StatementFailure> {
    let user = admin.actor().get();
    let rows = factory
        .run_admin_read_contract(admin, &sql::SCOPE_SETS_LIST, &[&user])
        .await?;
    let out = rows.iter().map(set_json).collect::<Result<Vec<_>, _>>()?;
    Ok(done(format!("[{}]", out.join(","))))
}

/// `GET /admin/scope-sets/{id}`; `None` is Go's 404.
pub async fn get(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    id: i64,
) -> Result<Option<String>, StatementFailure> {
    let user = admin.actor().get();
    let rows = factory
        .run_admin_read_contract(admin, &sql::SCOPE_SET_GET, &[&user, &id])
        .await?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let set = set_json(row)?;
    let members = factory
        .run_admin_read_contract(admin, &sql::SCOPE_SET_MEMBERS, &[&id])
        .await?;
    let bad = |_| invalid();
    let mut out = Vec::new();
    for m in &members {
        let by = m.try_get::<_, Option<i64>>(2).map_err(bad)?;
        let label = m.try_get::<_, Option<String>>(4).map_err(bad)?;
        out.push(format!(
            "{{\"memberType\":{},\"memberId\":{}{},\"addedAt\":{}{}}}",
            s(&m.try_get::<_, String>(0).map_err(bad)?),
            m.try_get::<_, i64>(1).map_err(bad)?,
            by.map(|b| format!(",\"addedBy\":{b}")).unwrap_or_default(),
            s(&m.try_get::<_, String>(3).map_err(bad)?),
            label
                .map(|l| format!(",\"label\":{}", s(&l)))
                .unwrap_or_default(),
        ));
    }
    Ok(Some(done(format!(
        "{{\"members\":[{}],\"set\":{set}}}",
        out.join(",")
    ))))
}

fn verdict(rows: &[Row], success: &[u64]) -> Result<u16, StatementFailure> {
    let text: String = rows
        .first()
        .and_then(|r| r.try_get(0).ok())
        .ok_or_else(invalid)?;
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|_| invalid())?;
    match v["status"].as_u64() {
        Some(status) if success.contains(&status) => Ok(status as u16),
        Some(_) if v["detail"].is_string() => Err(StatementFailure {
            sqlstate: None,
            hint: None,
            message: text,
        }),
        _ => Err(invalid()),
    }
}

/// `POST /admin/scope-sets` after the edge validation; the new set id.
pub async fn create(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    name: &str,
    domain: Option<i64>,
    description: &str,
    ip: &str,
    operation: [u8; 16],
) -> CommandOutcome<i64, StatementFailure> {
    let env = envelope(
        admin.actor(),
        admin.generation(),
        operation,
        &format!("{name}:{domain:?}:{description}"),
    );
    factory
        .run_admin_audited_reducer_contract(
            admin,
            &env,
            deadline(),
            &sql::SCOPE_SET_CREATE,
            &[&name, &domain, &description, &ip],
            |rows, _audited| match rows.as_slice() {
                [row] => match row.try_get::<_, Option<i64>>(0).map_err(|_| invalid())? {
                    Some(id) => Ok(id),
                    None => Err(StatementFailure {
                        sqlstate: None,
                        hint: None,
                        message: "{\"status\":403,\"detail\":\"scope set domain is outside your administrative scope\"}".into(),
                    }),
                },
                _ => Err(invalid()),
            },
        )
        .await
}

fn created_with_members(text: &str, audited: bool) -> Result<i64, StatementFailure> {
    let v: serde_json::Value = serde_json::from_str(text).map_err(|_| invalid())?;
    match v["status"].as_u64() {
        Some(201) if audited => v["id"].as_i64().filter(|id| *id > 0).ok_or_else(invalid),
        Some(403) if v["detail"].is_string() => Err(StatementFailure {
            sqlstate: None,
            hint: None,
            message: text.to_owned(),
        }),
        _ => Err(invalid()),
    }
}

/// Create the set and its initial memberships in one audited command.
#[allow(clippy::too_many_arguments)]
pub async fn create_with_members(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    name: &str,
    domain: Option<i64>,
    description: &str,
    members: &str,
    ip: &str,
    operation: [u8; 16],
) -> CommandOutcome<i64, StatementFailure> {
    let env = envelope(
        admin.actor(),
        admin.generation(),
        operation,
        &format!("{name}:{domain:?}:{description}:{members}"),
    );
    factory
        .run_admin_audited_reducer_contract(
            admin,
            &env,
            deadline(),
            &sql::SCOPE_SET_CREATE_WITH_MEMBERS,
            &[&name, &domain, &description, &members, &ip],
            |rows, audited| match rows.as_slice() {
                [row] => created_with_members(row.try_get(0).map_err(|_| invalid())?, audited),
                _ => Err(invalid()),
            },
        )
        .await
}

/// `PUT /admin/scope-sets/{id}`: a missing set is Go's 404.
pub async fn update(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    id: i64,
    name: Option<&str>,
    description: Option<&str>,
    ip: &str,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let env = envelope(
        admin.actor(),
        admin.generation(),
        operation,
        &format!("{id}:{name:?}:{description:?}"),
    );
    factory
        .run_admin_audited_reducer_contract(
            admin,
            &env,
            deadline(),
            &sql::SCOPE_SET_UPDATE,
            &[&id, &name, &description, &ip],
            |rows, _audited| match rows.as_slice() {
                [row] => {
                    if row.try_get::<_, bool>(0).map_err(|_| invalid())? {
                        Ok(())
                    } else {
                        Err(StatementFailure {
                            sqlstate: None,
                            hint: None,
                            message: "{\"status\":404,\"detail\":\"scope set not found\"}".into(),
                        })
                    }
                }
                _ => Err(invalid()),
            },
        )
        .await
}

pub async fn delete(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    id: i64,
    ip: &str,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let env = envelope(
        admin.actor(),
        admin.generation(),
        operation,
        &id.to_string(),
    );
    factory
        .run_admin_audited_reducer_contract(
            admin,
            &env,
            deadline(),
            &sql::SCOPE_SET_DELETE,
            &[&id, &ip],
            |rows, _audited| verdict(&rows, &[204]).map(|_| ()),
        )
        .await
}

/// `POST /admin/scope-sets/{id}/members`: 201 added, 200 already a member.
#[allow(clippy::too_many_arguments)]
pub async fn add_member(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    set: i64,
    member_type: &str,
    member: i64,
    ip: &str,
    operation: [u8; 16],
) -> CommandOutcome<u16, StatementFailure> {
    let env = envelope(
        admin.actor(),
        admin.generation(),
        operation,
        &format!("{set}:{member_type}:{member}"),
    );
    factory
        .run_admin_audited_reducer_contract(
            admin,
            &env,
            deadline(),
            &sql::SCOPE_SET_MEMBER_ADD,
            &[&set, &member_type, &member, &ip],
            |rows, _audited| verdict(&rows, &[200, 201]),
        )
        .await
}

#[allow(clippy::too_many_arguments)]
pub async fn remove_member(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    set: i64,
    member_type: &str,
    member: i64,
    ip: &str,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let env = envelope(
        admin.actor(),
        admin.generation(),
        operation,
        &format!("{set}:{member_type}:{member}"),
    );
    factory
        .run_admin_audited_reducer_contract(
            admin,
            &env,
            deadline(),
            &sql::SCOPE_SET_MEMBER_REMOVE,
            &[&set, &member_type, &member, &ip],
            |rows, _audited| verdict(&rows, &[204]).map(|_| ()),
        )
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_members_require_an_audited_creation_and_valid_id() {
        let created = r#"{"status":201,"id":42}"#;
        assert_eq!(created_with_members(created, true), Ok(42));
        assert!(created_with_members(created, false).is_err());
        assert!(created_with_members(r#"{"status":201,"id":0}"#, true).is_err());
        assert!(created_with_members(r#"{"status":201}"#, true).is_err());
        let refusal = r#"{"status":403,"detail":"domain denied"}"#;
        let err = created_with_members(refusal, false).unwrap_err();
        assert_eq!(
            problem_of(&Rejection::Body(err)).map(|p| p.status),
            Some(403)
        );
    }

    #[test]
    fn initial_member_errors_require_the_tagged_sqlstate_and_public_status() {
        let rejected = |code: &str, message: &str, hint: &str| {
            problem_of(&Rejection::Statement(StatementFailure {
                sqlstate: Some(code.into()),
                message: message.into(),
                hint: Some(hint.into()),
            }))
        };
        let tag = "initial scope set member rejected";
        let hint = r#"{"status":404,"detail":"group not found"}"#;
        assert_eq!(
            rejected("22023", tag, hint),
            Some(Problem {
                status: 404,
                detail: "group not found".into(),
            })
        );
        assert_eq!(rejected("22023", "unrelated", hint), None);
        assert_eq!(rejected("XX000", tag, hint), None);
        assert_eq!(rejected("22023", tag, "malformed"), None);
        for status in [201, 500, 65_536 + 400] {
            let hint = serde_json::json!({"status": status, "detail": "internal"}).to_string();
            assert_eq!(rejected("22023", tag, &hint), None);
        }
    }
}
