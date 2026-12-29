//! Shared OIDC/SAML link management. Only a verified session supplies the owner.
use crate::session::Session;
use serde_json::{json, Value};
use setjoin_pg::{AuthDb, StatementFailure, Type};

pub fn fresh(session: &Session) -> bool {
    now().is_some_and(|at| fresh_at(session, at, 300))
}

pub(crate) fn now() -> Option<i64> {
    let elapsed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    i64::try_from(elapsed.as_secs()).ok()
}

pub(crate) fn fresh_at(session: &Session, now: i64, seconds: i64) -> bool {
    matches!(session.text("acr"), "aal2" | "aal3")
        && session
            .claims()
            .get("iat")
            .and_then(Value::as_i64)
            .is_some_and(|iat| recent(iat, now, seconds))
}

fn recent(iat: i64, now: i64, seconds: i64) -> bool {
    now.checked_sub(iat)
        .is_some_and(|age| (0..=seconds).contains(&age))
}

pub async fn unlink(
    exec: &AuthDb,
    session: &Session,
    link: i64,
    reason: &str,
) -> setjoin_pg::CommandOutcome<String, StatementFailure> {
    // Signature validation preserves Go's raw uid claim. A nonpositive owner
    // cannot enter a typed user command; Go's owned reducer returns BZ234.
    let actor = match setjoin_contracts::ids::ActorId::new(session.user()) {
        Ok(actor) => actor,
        Err(_) => {
            return setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Body(
                StatementFailure {
                    sqlstate: Some("BZ234".into()),
                    hint: None,
                    message: "identity link not found".into(),
                },
            ))
        }
    };
    let operation = setjoin_contracts::ids::OperationId(*uuid::Uuid::new_v4().as_bytes());
    exec.run_user_command_contract(
        actor,
        operation,
        &crate::sql::IDENTITY_LINKS_L48,
        &[
            (&session.user(), Type::INT8),
            (&link, Type::INT8),
            (&reason, Type::TEXT),
        ],
        unlink_result,
    )
    .await
}

pub async fn list(exec: &AuthDb, session: &Session) -> Result<Value, StatementFailure> {
    let Ok(actor) = setjoin_contracts::ids::ActorId::new(session.user()) else {
        return Ok(json!([]));
    };
    // Fail closed on any row-iteration or decode failure (#315).
    let rows = exec
        .read_user_scoped_contract(
            actor,
            &crate::sql::IDENTITY_LINKS_L69,
            &[(&session.user(), Type::INT8)],
        )
        .await?;
    let mut items = Vec::new();
    for row in rows {
        let decode = || -> Result<Value, StatementFailure> {
            let error = || StatementFailure {
                sqlstate: None,
                hint: None,
                message: "identity links unavailable".into(),
            };
            let id: String = row.try_get(0).map_err(|_| error())?;
            let kind: String = row.try_get(1).map_err(|_| error())?;
            let name: String = row.try_get(2).map_err(|_| error())?;
            let state: String = row.try_get(3).map_err(|_| error())?;
            let seen: String = row.try_get(4).map_err(|_| error())?;
            Ok(
                json!({"id":id,"kind":kind,"displayName":name,"state":state,"lastSeenAt":format!("{}Z",seen.trim_end_matches('0').trim_end_matches('.'))}),
            )
        };
        items.push(decode()?);
    }
    Ok(json!({"items":items}))
}

fn unlink_result(rows: &[setjoin_pg::Row]) -> Result<String, StatementFailure> {
    rows.first()
        .and_then(|r| r.try_get(0).ok())
        .ok_or_else(|| StatementFailure {
            sqlstate: None,
            hint: None,
            message: "invalid identity unlink result".into(),
        })
}

#[cfg(test)]
#[test]
fn link_freshness_rejects_future_and_stale_issuance() {
    for limit in [300, 900] {
        assert!(recent(1000, 1000, limit));
        assert!(recent(1000 - limit, 1000, limit));
        for iat in [i64::MIN, 999 - limit, 1001, i64::MAX] {
            assert!(!recent(iat, 1000, limit));
        }
    }
}

#[cfg(test)]
pub(super) fn check_unlink_projection(
    text: &[setjoin_pg::Row],
    wrong_type: &[setjoin_pg::Row],
    null: &[setjoin_pg::Row],
) {
    assert_eq!(unlink_result(text).as_deref(), Ok("local"));
    for rows in [&[][..], wrong_type, null] {
        assert_eq!(
            unlink_result(rows),
            Err(StatementFailure {
                sqlstate: None,
                hint: None,
                message: "invalid identity unlink result".into(),
            })
        );
    }
}
