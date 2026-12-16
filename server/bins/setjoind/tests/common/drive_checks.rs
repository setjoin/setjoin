//! Shared assertions for live Drive and Office requests and their database effects.
use crate::common::{self, BoxError};
use hyper::{body::Incoming, Response};
use jiff::Timestamp;
use serde_json::{json, Value};
use setjoin_conformance::check;
use tokio_postgres::Client;

#[test]
fn generated_deadline_must_be_based_on_the_same_statement() -> Result<(), BoxError> {
    let start: Timestamp = "2026-11-01T10:00:00Z".parse()?;
    let end: Timestamp = "2026-11-01T10:00:05Z".parse()?;
    let period = Window { start, end };
    let mut row = json!({"created_at":"2026-11-01T10:00:01.0001+00:00","expires_at":"2026-11-01T10:05:01.0001+00:00"});
    let stamp = period.time(&row, "created_at")?;
    period.expires(&row, "expires_at", &stamp, 300)?;
    row["expires_at"] = json!("2026-11-01T10:05:01.0002Z");
    assert!(period.expires(&row, "expires_at", &stamp, 300).is_err());
    assert!(period.time(&row, "expires_at").is_err());
    Ok(())
}
pub async fn clock(c: &Client) -> Result<Timestamp, BoxError> {
    let stamp: String = c
        .query_one("SELECT to_jsonb(clock_timestamp())#>>'{}'", &[])
        .await?
        .get(0);
    Ok(stamp.parse()?)
}
#[derive(Clone, Copy)]
pub struct Window {
    pub start: Timestamp,
    pub end: Timestamp,
}
impl Window {
    pub fn time(&self, row: &Value, key: &str) -> Result<Value, BoxError> {
        self.deadline(row, key, 0)
    }
    pub fn deadline(&self, row: &Value, key: &str, seconds: u64) -> Result<Value, BoxError> {
        let at = row[key]
            .as_str()
            .ok_or_else(|| format!("missing timestamp {key}"))?
            .parse::<Timestamp>()?;
        let duration = std::time::Duration::from_secs(seconds);
        if !(self.start.checked_add(duration)?..=self.end.checked_add(duration)?).contains(&at) {
            return Err(format!("{key} is outside the request window").into());
        }
        Ok(row[key].clone())
    }
    pub fn expires(
        &self,
        row: &Value,
        key: &str,
        stamp: &Value,
        seconds: u64,
    ) -> Result<Value, BoxError> {
        let expires = self.deadline(row, key, seconds)?;
        let base = stamp
            .as_str()
            .ok_or("missing timestamp")?
            .parse::<Timestamp>()?;
        if base.checked_add(std::time::Duration::from_secs(seconds))?
            != expires
                .as_str()
                .ok_or("missing expiry")?
                .parse::<Timestamp>()?
        {
            return Err(format!("{key} has wrong interval").into());
        }
        Ok(expires)
    }
}
pub fn uuid(value: &Value) -> Result<&str, BoxError> {
    let text = value.as_str().ok_or("missing UUID")?;
    if text.len() != 36
        || !text.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            14 => b == b'4',
            19 => matches!(b, b'8' | b'9' | b'a' | b'b'),
            _ => b.is_ascii_hexdigit() && !b.is_ascii_uppercase(),
        })
    {
        return Err("expected generated UUID v4".into());
    }
    Ok(text)
}
pub fn rows<'a>(state: &'a Value, table: &str) -> Result<&'a [Value], BoxError> {
    Ok(state[table]
        .as_array()
        .ok_or_else(|| format!("missing table {table}"))?
        .as_slice())
}
pub fn push(state: &mut Value, table: &str, row: Value) -> Result<(), BoxError> {
    state[table]
        .as_array_mut()
        .ok_or_else(|| format!("missing table {table}"))?
        .push(row);
    Ok(())
}
pub fn appended<'a>(before: &Value, after: &'a Value, table: &str) -> Result<&'a Value, BoxError> {
    let prev = rows(before, table)?;
    let current = rows(after, table)?;
    let [new] = current
        .get(prev.len()..)
        .ok_or_else(|| format!("rows disappeared from {table}"))?
    else {
        return Err(format!("expected one new {table} row").into());
    };
    if let Some(id) = new["id"].as_i64() {
        if id <= 0
            || prev
                .iter()
                .any(|r| r["id"].as_i64().is_some_and(|seen| seen >= id))
        {
            return Err(format!("nonmonotonic {table} ID").into());
        }
    }
    Ok(new)
}
pub fn patch(row: &mut Value, changes: Value) -> Result<(), BoxError> {
    let map = row.as_object_mut().ok_or("expected a row object")?;
    for (key, value) in changes.as_object().ok_or("expected fields")? {
        *map.get_mut(key)
            .ok_or_else(|| format!("missing field {key}"))? = value.clone();
    }
    Ok(())
}
pub fn notices(raw: &[String]) -> Result<Value, BoxError> {
    Ok(json!(raw
        .iter()
        .map(|s| serde_json::from_str::<Value>(s))
        .collect::<Result<Vec<_>, _>>()?))
}
pub async fn json_reply(
    response: Response<Incoming>,
    request_id: &str,
    status: u16,
    extra: &[(&str, &str)],
    wanted: &Value,
) -> Result<(), BoxError> {
    let actual = response.status().as_u16();
    let headers = response.headers().clone();
    let bytes = common::body_bytes(response).await;
    let media = match status {
        204 => None,
        400.. => Some("application/problem+json"),
        _ => Some("application/json"),
    };
    check::reply(actual, &headers, &bytes, status, media)?;
    check::api_headers(&headers, request_id, extra)?;
    if status == 204 {
        assert!(wanted.is_null());
    } else {
        check::same("HTTP response", wanted, &serde_json::from_slice(&bytes)?)?;
    }
    Ok(())
}
