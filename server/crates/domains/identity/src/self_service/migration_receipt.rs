//! Optional owner receipt projection for the latest migration job.
use crate::sql::SELF_SERVICE_LATEST_RECEIPT;
use serde_json::{json, Map, Value};
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_pg::StatementFailure;

const MAX_SAFE_COUNT: u64 = 9_007_199_254_740_991;
const MAX_SOURCE_BYTES: usize = 128;
const SOURCE_CATEGORIES: [&str; 5] = ["imap", "ics", "vcf", "ews", "m365"];
const STATUSES: [&str; 8] = [
    "pending",
    "testing",
    "fetching",
    "importing",
    "paused",
    "completed",
    "cancelled",
    "failed",
];

/// Reads the latest owned migration receipt, or `None` when no job exists.
pub async fn latest(
    factory: &TxFactory,
    principal: &UserPrincipal,
) -> Result<Option<String>, StatementFailure> {
    let user = principal.user().get();
    let rows = factory
        .run_user_read_contract(principal, &SELF_SERVICE_LATEST_RECEIPT, &[&user])
        .await?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let id: i64 = decode(row.try_get(0))?;
    let status: String = decode(row.try_get(1))?;
    let source: Option<String> = decode(row.try_get(2))?;
    let counters: [Option<String>; 7] = [
        decode(row.try_get(3))?,
        decode(row.try_get(4))?,
        decode(row.try_get(5))?,
        decode(row.try_get(6))?,
        decode(row.try_get(7))?,
        decode(row.try_get(8))?,
        decode(row.try_get(9))?,
    ];
    let counts = counters.each_ref().map(|count| count.as_deref());
    let value = project(id, &status, source.as_deref(), counts)?;
    let mut line = serde_json::to_string(&value).map_err(|_| failure())?;
    line.push('\n');
    Ok(Some(line))
}

// Keep column errors opaque even when the driver includes details about the row.
fn decode<T, E>(column: Result<T, E>) -> Result<T, StatementFailure> {
    column.map_err(|_| failure())
}

fn project(
    id: i64,
    status: &str,
    source: Option<&str>,
    counters: [Option<&str>; 7],
) -> Result<Value, StatementFailure> {
    if id <= 0 || !STATUSES.contains(&status) {
        return Err(failure());
    }
    let counts = counters.map(parse_count);
    let mut progress = Map::new();
    insert_counts(
        &mut progress,
        "connector",
        &[
            ("imported", counts[2]),
            ("items_done", counts[0]),
            ("items_failed", counts[1]),
        ],
    );
    insert_counts(
        &mut progress,
        "ics",
        &[("imported", counts[3]), ("skipped", counts[4])],
    );
    insert_counts(
        &mut progress,
        "vcf",
        &[("imported", counts[5]), ("skipped", counts[6])],
    );
    Ok(json!({
        "projection": "latest",
        "status": status,
        "id": id.to_string(),
        "sources": source_categories(source),
        "progress": Value::Object(progress),
    }))
}

fn source_categories(source: Option<&str>) -> Vec<&'static str> {
    let Some(source) = source.filter(|source| source.len() <= MAX_SOURCE_BYTES) else {
        return Vec::new();
    };
    let mut seen = [false; SOURCE_CATEGORIES.len()];
    for segment in source.split('|') {
        let segment = segment.trim();
        let index = match SOURCE_CATEGORIES
            .iter()
            .position(|category| *category == segment)
        {
            Some(index) => index,
            None => return Vec::new(),
        };
        seen[index] = true;
    }
    SOURCE_CATEGORIES
        .into_iter()
        .zip(seen)
        .filter_map(|(category, present)| present.then_some(category))
        .collect()
}

fn parse_count(raw: Option<&str>) -> Option<u64> {
    let raw = raw?;
    if raw.is_empty() || raw.len() > 16 || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let value = raw.parse::<u64>().ok()?;
    (value <= MAX_SAFE_COUNT).then_some(value)
}

fn insert_counts(progress: &mut Map<String, Value>, name: &str, fields: &[(&str, Option<u64>)]) {
    let mut object = Map::new();
    for (field, value) in fields {
        if let Some(value) = *value {
            object.insert((*field).into(), json!(value));
        }
    }
    if !object.is_empty() {
        progress.insert(name.into(), Value::Object(object));
    }
}

fn failure() -> StatementFailure {
    StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid migration receipt row".into(),
    }
}

#[cfg(test)]
mod tests;
