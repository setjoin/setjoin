//! Platform slice `updates-deploy`, group `updates`: the upgrade history list and the
//! client update management routes (`/admin/updates/*`).
use super::{done, invalid, sql};
use serde_json::{json, Value};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory};
use setjoin_pg::{Row, StatementFailure};

/// Return the 50 newest upgrade attempts after a complete read.
pub async fn history(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
) -> Result<String, StatementFailure> {
    let rows = factory
        .run_admin_read_contract(admin, &sql::UPDATES_HISTORY, &[])
        .await?;
    let mut entries = Vec::with_capacity(rows.len());
    for row in &rows {
        let text = |i: usize| row.try_get::<_, &str>(i).map_err(|_| invalid());
        let id: i64 = row.try_get(0).map_err(|_| invalid())?;
        let completed: Option<&str> = row.try_get(7).map_err(|_| invalid())?;
        let downtime: Option<i32> = row.try_get(8).map_err(|_| invalid())?;
        let mut entry = json!({
            "id": id,
            "from_version": text(1)?,
            "to_version": text(2)?,
            "mode": text(3)?,
            "ddl_classification": text(4)?,
            "status": text(5)?,
            "started_at": text(6)?,
            "completed_at": completed,
            "downtime_ms": downtime.unwrap_or(0),
        });
        let message = text(9)?;
        if !message.is_empty() {
            entry["error_message"] = json!(message);
        }
        entries.push(entry);
    }
    Ok(done(Value::Array(entries).to_string()))
}

fn distribution(rows: &[Row], field: &str) -> Result<Value, StatementFailure> {
    if rows.is_empty() {
        return Ok(Value::Null);
    }
    let mut groups = Vec::with_capacity(rows.len());
    for row in rows {
        let label: &str = row.try_get(0).map_err(|_| invalid())?;
        let count: i64 = row.try_get(1).map_err(|_| invalid())?;
        groups.push(json!({(field): label, "count": count}));
    }
    Ok(Value::Array(groups))
}

fn effective(reach: i64) -> i64 {
    if setjoin_contracts::mutants::on("updates-devices-unscoped") {
        0
    } else {
        reach
    }
}

/// Count reachable devices and return both distributions only after all reads succeed.
pub async fn summary(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    reach: i64,
) -> Result<String, StatementFailure> {
    let reach = effective(reach);
    let perms: Vec<String> = crate::SYSTEM_CONSOLE
        .iter()
        .map(|p| (*p).to_owned())
        .collect();
    let totals = factory
        .run_admin_read_contract(admin, &sql::UPDATES_DEVICES_TOTAL, &[&reach, &perms])
        .await?;
    let [row] = totals.as_slice() else {
        return Err(invalid());
    };
    let total: i64 = row.try_get(0).map_err(|_| invalid())?;
    let versions = factory
        .run_admin_read_contract(admin, &sql::UPDATES_DEVICES_BY_VERSION, &[&reach, &perms])
        .await?;
    let by_version = distribution(&versions, "version")?;
    let platforms = factory
        .run_admin_read_contract(admin, &sql::UPDATES_DEVICES_BY_PLATFORM, &[&reach, &perms])
        .await?;
    let by_platform = distribution(&platforms, "platform")?;
    Ok(done(
        json!({
            "total_devices": total,
            "up_to_date": total,
            "outdated": 0,
            "critical": 0,
            "by_version": by_version,
            "by_platform": by_platform,
        })
        .to_string(),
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
    for row in &rows {
        let text = |i: usize| {
            row.try_get::<_, Option<&str>>(i)
                .map(Option::unwrap_or_default)
                .map_err(|_| invalid())
        };
        let id: i64 = row.try_get(0).map_err(|_| invalid())?;
        entries.push(json!({
            "id": id,
            "name": text(1)?,
            "platform": text(2)?,
            "os_version": text(3)?,
            "app_version": text(4)?,
            "last_seen": text(5)?,
            "status": "up_to_date",
        }));
    }
    Ok(done(
        json!({
            "devices": entries,
            "limit": limit,
            "offset": offset,
        })
        .to_string(),
    ))
}

/// Validate the single-row result of `sql::UPDATES_PUSH_NOTIFY`.
pub fn parse_push(rows: &[Row]) -> Result<i64, StatementFailure> {
    match rows {
        [row] => row.try_get::<_, i64>(0).map_err(|_| invalid()),
        _ => Err(invalid()),
    }
}
