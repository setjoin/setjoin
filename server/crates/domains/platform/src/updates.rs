//! Platform slice `updates-deploy`, group `updates`: the upgrade history list and the
//! client update management routes (`/admin/updates/*`).
use super::{done, invalid, s, sql};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory};
use setjoin_pg::{Row, StatementFailure};

/// `GET /admin/system/upgrade/status`: the 50 newest attempts; any query fault is Go's `200 []`.
pub async fn history(factory: &TxFactory, admin: &AdminPermissionProof) -> String {
    let Ok(rows) = factory
        .run_admin_read_contract(admin, &sql::UPDATES_HISTORY, &[])
        .await
    else {
        return done("[]".into());
    };
    let mut out = Vec::new();
    for r in &rows {
        let text = |i: usize| {
            r.try_get::<_, String>(i)
                .map(|t| s(&t))
                .unwrap_or_else(|_| s(""))
        };
        let completed = r
            .try_get::<_, Option<String>>(7)
            .ok()
            .flatten()
            .map_or("null".to_owned(), |t| s(&t));
        let ms = r.try_get::<_, Option<i32>>(8).ok().flatten().unwrap_or(0);
        let mut entry = format!(
            "{{\"id\":{},\"from_version\":{},\"to_version\":{},\"mode\":{},\"ddl_classification\":{},\"status\":{},\"started_at\":{},\"completed_at\":{},\"downtime_ms\":{ms}",
            r.try_get::<_, i64>(0).unwrap_or(0),
            text(1),
            text(2),
            text(3),
            text(4),
            text(5),
            text(6),
            completed,
        );
        if let Ok(message) = r.try_get::<_, String>(9) {
            if !message.is_empty() {
                entry += &format!(",\"error_message\":{}", s(&message));
            }
        }
        out.push(entry + "}");
    }
    done(format!("[{}]", out.join(",")))
}

fn list(items: Vec<String>) -> String {
    if items.is_empty() {
        "null".into()
    } else {
        format!("[{}]", items.join(","))
    }
}

fn effective(reach: i64) -> i64 {
    if setjoin_contracts::mutants::on("updates-devices-unscoped") {
        0
    } else {
        reach
    }
}

/// `GET /admin/updates/summary`: every sub-query fails soft to its zero value.
pub async fn summary(factory: &TxFactory, admin: &AdminPermissionProof, reach: i64) -> String {
    let reach = effective(reach);
    let perms: Vec<String> = crate::SYSTEM_CONSOLE
        .iter()
        .map(|p| (*p).to_owned())
        .collect();
    let total = match factory
        .run_admin_read_contract(admin, &sql::UPDATES_DEVICES_TOTAL, &[&reach, &perms])
        .await
    {
        Ok(rows) => rows
            .first()
            .and_then(|r| r.try_get::<_, i64>(0).ok())
            .unwrap_or(0),
        Err(_) => 0,
    };
    let mut versions = Vec::new();
    if let Ok(rows) = factory
        .run_admin_read_contract(admin, &sql::UPDATES_DEVICES_BY_VERSION, &[&reach, &perms])
        .await
    {
        for r in &rows {
            versions.push(format!(
                "{{\"version\":{},\"count\":{}}}",
                s(&r.try_get::<_, String>(0).unwrap_or_default()),
                r.try_get::<_, i64>(1).unwrap_or(0)
            ));
        }
    }
    let mut platforms = Vec::new();
    if let Ok(rows) = factory
        .run_admin_read_contract(admin, &sql::UPDATES_DEVICES_BY_PLATFORM, &[&reach, &perms])
        .await
    {
        for r in &rows {
            platforms.push(format!(
                "{{\"platform\":{},\"count\":{}}}",
                s(&r.try_get::<_, String>(0).unwrap_or_default()),
                r.try_get::<_, i64>(1).unwrap_or(0)
            ));
        }
    }
    done(format!(
        "{{\"total_devices\":{total},\"up_to_date\":{total},\"outdated\":0,\"critical\":0,\"by_version\":{},\"by_platform\":{}}}",
        list(versions),
        list(platforms)
    ))
}

/// `GET /admin/updates/devices`.
pub async fn devices(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    reach: i64,
    limit: i64,
    offset: i64,
) -> Result<String, StatementFailure> {
    let reach = effective(reach);
    let perms: Vec<String> = crate::SYSTEM_CONSOLE
        .iter()
        .map(|p| (*p).to_owned())
        .collect();
    let rows = factory
        .run_admin_read_contract(
            admin,
            &sql::UPDATES_DEVICES_LIST,
            &[&limit, &offset, &reach, &perms],
        )
        .await?;
    let mut entries = Vec::with_capacity(rows.len());
    for r in &rows {
        let opt = |i: usize| {
            r.try_get::<_, Option<String>>(i)
                .ok()
                .flatten()
                .unwrap_or_default()
        };
        entries.push(format!(
            "{{\"id\":{},\"name\":{},\"platform\":{},\"os_version\":{},\"app_version\":{},\"last_seen\":{},\"status\":\"up_to_date\"}}",
            r.try_get::<_, i64>(0).map_err(|_| invalid())?,
            s(&opt(1)),
            s(&opt(2)),
            s(&opt(3)),
            s(&opt(4)),
            s(&opt(5)),
        ));
    }
    Ok(done(format!(
        "{{\"devices\":[{}],\"limit\":{limit},\"offset\":{offset}}}",
        entries.join(",")
    )))
}

/// Validate the single-row result of `sql::UPDATES_PUSH_NOTIFY`.
pub fn parse_push(rows: &[Row]) -> Result<i64, StatementFailure> {
    match rows {
        [row] => row.try_get::<_, i64>(0).map_err(|_| invalid()),
        _ => Err(invalid()),
    }
}
