//! Slice `settings-c` (#308): self-service session and account-security routes.
use super::{deadline, done, invalid, s, user_envelope};
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_pg::{CommandOutcome, Row, SqlContract, StatementFailure};

pub async fn sessions_list(
    factory: &TxFactory,
    user: &UserPrincipal,
    jti: &str,
) -> Result<String, StatementFailure> {
    let uid = user.user().get();
    let rows = factory
        .run_user_read_contract(user, &crate::sql::SESSIONS_LIST, &[&uid, &jti])
        .await?;
    let render = |r: &Row| -> Option<String> {
        Some(format!(
            "{{\"id\":{},\"kind\":{},\"client_id\":{},\"device\":{},\"location\":{},\"last_used_at\":{},\"auth_method\":{},\"current\":{}}}",
            s(&r.try_get::<_, String>(0).ok()?),
            s(&r.try_get::<_, String>(1).ok()?),
            s(&r.try_get::<_, String>(2).ok()?),
            s(&r.try_get::<_, String>(3).ok()?),
            s(&r.try_get::<_, String>(4).ok()?),
            s(&r.try_get::<_, String>(5).ok()?),
            s(&r.try_get::<_, String>(6).ok()?),
            r.try_get::<_, bool>(7).ok()?
        ))
    };
    let items = super::render_rows(&rows, render)?;
    Ok(done(format!("{{\"sessions\":[{}]}}", items)))
}

pub async fn devices_list(
    factory: &TxFactory,
    user: &UserPrincipal,
) -> Result<String, StatementFailure> {
    let uid = user.user().get();
    let rows = factory
        .run_user_read_contract(user, &crate::sql::DEVICES_LIST, &[&uid])
        .await?;
    let render = |r: &Row| -> Option<String> {
        Some(format!(
            "{{\"device_fingerprint\":{},\"device_name\":{},\"platform\":{},\"last_seen\":{},\"trust_tier\":{},\"created_at\":{},\"has_active_session\":false,\"is_current_device\":false}}",
            s(&r.try_get::<_, String>(0).ok()?),
            s(&r.try_get::<_, String>(1).ok()?),
            s(&r.try_get::<_, String>(2).ok()?),
            s(&r.try_get::<_, String>(3).ok()?),
            s(&r.try_get::<_, String>(4).ok()?),
            s(&r.try_get::<_, String>(5).ok()?)
        ))
    };
    let items = super::render_rows(&rows, render)?;
    Ok(done(format!("{{\"devices\":[{items}]}}")))
}

fn history_event_id(
    id: Option<i64>,
    total: i64,
    offset: i64,
    row_count: usize,
) -> Result<Option<i64>, StatementFailure> {
    match id {
        Some(_) if total > offset => Ok(id),
        // Only a page past the last visible event can carry a count without an event.
        None if row_count == 1 && total > 0 && offset >= total => Ok(None),
        _ => Err(invalid()),
    }
}

pub async fn login_history(
    factory: &TxFactory,
    user: &UserPrincipal,
    jti: &str,
    outcome: &str,
    limit: i64,
    offset: i64,
) -> Result<String, StatementFailure> {
    let uid = user.user().get();
    let rows = factory
        .run_user_read_contract(
            user,
            &crate::sql::LOGIN_HISTORY,
            &[&uid, &limit, &offset, &jti, &outcome],
        )
        .await?;
    let mut total = 0_i64;
    let mut items = vec![];
    for r in &rows {
        total = r.try_get(12).map_err(|_| invalid())?;
        let id = r.try_get(0).map_err(|_| invalid())?;
        let Some(id) = history_event_id(id, total, offset, rows.len())? else {
            continue;
        };
        let one = || -> Option<String> {
            let reason = r.try_get::<_, String>(10).ok()?;
            Some(format!(
                "{{\"id\":{id},\"occurred_at\":{},\"source_ip\":{},\"location\":{},\"device_name\":{},\"platform\":{},\"client\":{},\"protocol\":{},\"auth_method\":{},\"success\":{}{},\"current\":{}}}",
                s(&r.try_get::<_, String>(1).ok()?),
                s(&r.try_get::<_, String>(2).ok()?),
                s(&r.try_get::<_, String>(3).ok()?),
                s(&r.try_get::<_, String>(4).ok()?),
                s(&r.try_get::<_, String>(5).ok()?),
                s(&r.try_get::<_, String>(6).ok()?),
                s(&r.try_get::<_, String>(7).ok()?),
                s(&r.try_get::<_, String>(8).ok()?),
                r.try_get::<_, bool>(9).ok()?,
                if reason.is_empty() {
                    String::new()
                } else {
                    format!(",\"fail_reason\":{}", s(&reason))
                },
                r.try_get::<_, bool>(11).ok()?
            ))
        };
        items.push(one().ok_or_else(invalid)?);
    }
    let row = factory
        .run_user_read_contract(user, &crate::sql::LOGIN_HISTORY_SUMMARY, &[&uid])
        .await?
        .into_iter()
        .next()
        .ok_or_else(invalid)?;
    Ok(done(format!(
        "{{\"failed_distinct\":{{\"count\":{},\"locations\":{},\"since\":{}}},\"items\":[{}],\"total\":{total}}}",
        row.try_get::<_, i64>(0).map_err(|_| invalid())?,
        row.try_get::<_, i64>(1).map_err(|_| invalid())?,
        s(&row.try_get::<_, String>(2).map_err(|_| invalid())?),
        items.join(",")
    )))
}

async fn one_value<T>(
    factory: &TxFactory,
    user: &UserPrincipal,
    contract: &'static SqlContract,
    get: impl Fn(&Row) -> Option<T>,
) -> Result<T, StatementFailure> {
    let uid = user.user().get();
    let rows = factory
        .run_user_read_contract(user, contract, &[&uid])
        .await?;
    rows.first().and_then(get).ok_or_else(invalid)
}

pub async fn security_score(
    factory: &TxFactory,
    user: &UserPrincipal,
) -> Result<String, StatementFailure> {
    let mut score = 50;
    let mut checks: Vec<String> = vec![];
    let totp = one_value(factory, user, &crate::sql::SECURITY_SCORE_TOTP, |r| {
        r.try_get::<_, bool>(0).ok()
    })
    .await?;
    if totp {
        score += 20;
        checks.push("{\"name\":\"TOTP enabled\",\"pass\":true,\"points\":20}".into());
    } else {
        checks.push("{\"action\":\"Enable two-factor authentication\",\"name\":\"TOTP enabled\",\"pass\":false,\"points\":0}".into());
    }
    let backup = one_value(
        factory,
        user,
        &crate::sql::SECURITY_SCORE_BACKUP_CODES,
        |r| r.try_get::<_, i32>(0).ok(),
    )
    .await?;
    if backup > 0 {
        score += 15;
        checks.push(format!(
            "{{\"name\":\"Backup codes\",\"pass\":true,\"points\":15,\"remaining\":{backup}}}"
        ));
    } else {
        checks.push("{\"action\":\"Generate backup codes\",\"name\":\"Backup codes\",\"pass\":false,\"points\":0}".into());
    }
    let fails = one_value(
        factory,
        user,
        &crate::sql::SECURITY_SCORE_FAILED_LOGINS,
        |r| r.try_get::<_, i64>(0).ok(),
    )
    .await?;
    if fails == 0 {
        score += 10;
        checks.push("{\"name\":\"No recent failed logins\",\"pass\":true,\"points\":10}".into());
    } else {
        checks.push(format!("{{\"name\":\"No recent failed logins\",\"pass\":false,\"points\":0,\"recent_fails\":{fails}}}"));
    }
    let devices = one_value(
        factory,
        user,
        &crate::sql::SECURITY_SCORE_DEVICE_COUNT,
        |r| r.try_get::<_, i64>(0).ok(),
    )
    .await?;
    if devices <= 5 {
        score += 5;
        checks.push(format!("{{\"device_count\":{devices},\"name\":\"Device count <= 5\",\"pass\":true,\"points\":5}}"));
    } else {
        checks.push(format!("{{\"action\":\"Review and remove unused devices\",\"device_count\":{devices},\"name\":\"Device count <= 5\",\"pass\":false,\"points\":0}}"));
    }
    Ok(done(format!(
        "{{\"checks\":[{}],\"score\":{}}}",
        checks.join(","),
        score.min(100)
    )))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Revoked {
    Revoked,
    NotFound,
}

pub async fn session_revoke(
    factory: &TxFactory,
    user: &UserPrincipal,
    id: &str,
    operation: [u8; 16],
) -> CommandOutcome<Revoked, StatementFailure> {
    let uid = user.user().get();
    let env = user_envelope(user, operation, &format!("session.revoke:{id}"));
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &crate::sql::SESSION_REVOKE_ONE,
            &[&uid, &id],
            |rows| match rows
                .first()
                .and_then(|r| r.try_get::<_, String>(0).ok())
                .as_deref()
            {
                Some("revoked") => Ok(Revoked::Revoked),
                Some("not_found") => Ok(Revoked::NotFound),
                _ => Err(invalid()),
            },
        )
        .await
}

pub async fn sessions_revoke_all(
    factory: &TxFactory,
    user: &UserPrincipal,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let uid = user.user().get();
    let env = user_envelope(user, operation, "sessions.revoke_all");
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &crate::sql::SESSIONS_REVOKE_ALL,
            &[&uid],
            |rows| rows.first().map(|_| ()).ok_or_else(invalid),
        )
        .await
}

pub async fn secure_account(
    factory: &TxFactory,
    user: &UserPrincipal,
    ip: &str,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let uid = user.user().get();
    let env = user_envelope(user, operation, &format!("account.secure:{ip}"));
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &crate::sql::SECURE_ACCOUNT_SELF,
            &[&uid, &ip],
            |rows| rows.first().map(|_| ()).ok_or_else(invalid),
        )
        .await
}

#[cfg(test)]
mod tests {
    use super::history_event_id;
    use crate::sql::LOGIN_HISTORY;
    use setjoin_sql_catalog::RlsCheck;

    #[test]
    fn login_history_suppresses_zero_matches_after_the_page_join() {
        assert!(matches!(
            LOGIN_HISTORY.rls_check,
            RlsCheck::PrepareExplainAndRlsDenyProbe
        ));
        let sql = LOGIN_HISTORY.sql;
        assert!(sql.contains("FROM login_events WHERE user_id = $1"));
        assert!(sql.contains("COUNT(*) AS total FROM matching"));
        assert!(sql.contains("FROM counts LEFT JOIN"));
        assert!(sql.contains("FROM matching ORDER BY occurred_at DESC, id DESC"));
        assert!(sql.contains("ON TRUE WHERE counts.total > 0"));
    }

    #[test]
    fn login_history_accepts_a_missing_event_only_beyond_a_nonempty_result() {
        assert!(matches!(history_event_id(Some(7), 3, 2, 1), Ok(Some(7))));
        for offset in [3, 4] {
            assert!(matches!(history_event_id(None, 3, offset, 1), Ok(None)));
        }
        assert!(history_event_id(None, 0, 0, 1).is_err());
        assert!(history_event_id(None, 3, 2, 1).is_err());
        assert!(history_event_id(None, 3, 3, 2).is_err());
    }
}
