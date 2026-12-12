//! Shared checks for the real HTTP listener and its disposable PostgreSQL database.
use crate::common::{self, BoxError};
use hyper::{body::Incoming, HeaderMap, Response};
use serde_json::{json, Value};
use setjoin_conformance::check;
use tokio_postgres::Client;

pub struct Reply {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: bytes::Bytes,
}

impl Reply {
    pub async fn read(response: Response<Incoming>) -> Self {
        Self {
            status: response.status().as_u16(),
            headers: response.headers().clone(),
            body: common::body_bytes(response).await,
        }
    }

    pub fn api(
        &self,
        id: &str,
        status: u16,
        media: Option<&str>,
        extra: &[(&str, &str)],
    ) -> Result<(), BoxError> {
        check::reply(self.status, &self.headers, &self.body, status, media)?;
        check::api_headers(&self.headers, id, extra)?;
        Ok(())
    }

    pub fn json(
        &self,
        id: &str,
        status: u16,
        value: &Value,
        extra: &[(&str, &str)],
    ) -> Result<(), BoxError> {
        let media = if status >= 400 {
            "application/problem+json"
        } else {
            "application/json"
        };
        self.api(id, status, Some(media), extra)?;
        if status >= 400 {
            common::problem_bytes::check(status, &self.body)?;
        }
        check::same(
            "response",
            value,
            &setjoin_http_wire::input::parse_json(&self.body)?,
        )?;
        Ok(())
    }
}

pub async fn scoped(c: &Client, sql: &str, ids: &[i64]) -> Result<Vec<Value>, BoxError> {
    c.query(sql, &[&ids])
        .await?
        .iter()
        .map(|r| serde_json::from_str(&r.get::<_, String>(0)).map_err(Into::into))
        .collect()
}

pub async fn clock(c: &Client) -> Result<jiff::Timestamp, BoxError> {
    let stamp: String = c
        .query_one("SELECT to_jsonb(clock_timestamp()) #>> '{}'", &[])
        .await?
        .get(0);
    Ok(stamp.parse()?)
}

pub struct Window(pub jiff::Timestamp, pub jiff::Timestamp);

impl Window {
    pub fn stamp(&self, v: &Value) -> Result<Value, BoxError> {
        let ts: jiff::Timestamp = v.as_str().ok_or("missing timestamp")?.parse()?;
        if !(self.0..=self.1).contains(&ts) {
            return Err("timestamp outside request".into());
        }
        Ok(v.clone())
    }
}

pub fn row<'a>(rows: &'a Value, key: &str, id: &Value) -> Result<&'a Value, BoxError> {
    let mut matches = rows
        .as_array()
        .ok_or("expected row list")?
        .iter()
        .filter(|r| r.get(key) == Some(id));
    let r = matches.next().ok_or_else(|| format!("missing {key}"))?;
    if matches.next().is_some() {
        return Err(format!("duplicate {key}").into());
    }
    Ok(r)
}

pub fn increment(value: &mut Value) -> Result<i64, BoxError> {
    let n = value.as_i64().ok_or("missing counter")? + 1;
    *value = json!(n);
    Ok(n)
}

/// Compare command publication per request. A repeat may have its own
/// receipt, while an acknowledged no-op can roll back without one.
pub struct Receipts {
    family: &'static str,
    initial: Vec<String>,
}
impl Receipts {
    pub async fn start(c: &Client, family: &'static str) -> Result<Self, BoxError> {
        let initial = c
            .query(
                "SELECT operation_id::text FROM rust_operation_receipts WHERE family=$1",
                &[&family],
            )
            .await?
            .iter()
            .map(|r| r.get(0))
            .collect();
        Ok(Self { family, initial })
    }
    pub async fn check(self, c: &Client, window: &Window, wanted: &[&str]) -> Result<(), BoxError> {
        let rows = c
            .query(
                "SELECT command,to_jsonb(committed_at)#>>'{}'
                 FROM rust_operation_receipts
                 WHERE family=$1 AND operation_id::text<>ALL($2)
                 ORDER BY committed_at",
                &[&self.family, &self.initial],
            )
            .await?;
        let commands = rows
            .iter()
            .map(|r| r.get::<_, String>(0))
            .collect::<Vec<_>>();
        if commands != wanted {
            return Err(format!(
                "{} receipts expected {wanted:?}, got {commands:?}",
                self.family
            )
            .into());
        }
        for row in rows {
            window.stamp(&json!(row.get::<_, String>(1)))?;
        }
        Ok(())
    }
}

pub async fn audit_id(c: &Client) -> Result<i64, BoxError> {
    Ok(
        c.query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
            .await?
            .get(0),
    )
}

pub fn denied(path: &str, permission: &str) -> Value {
    json!({
        "user_id":null,"action":"console.denied","target_type":"console","target_id":null,"ip":null,
        "before_state":{"actor":"x@test","missingPermission":permission,"target":path},
        "after_state":null,"notes":path,
    })
}

pub async fn audits(
    c: &Client,
    last: i64,
    window: &Window,
    wanted: Vec<Value>,
) -> Result<(), BoxError> {
    let mut prior = last;
    let rows = c
        .query(
            "SELECT to_jsonb(a)::text FROM admin_audit_log a WHERE id>$1 ORDER BY id",
            &[&last],
        )
        .await?;
    if rows.len() != wanted.len() {
        return Err(format!("expected {} audits, got {}", wanted.len(), rows.len()).into());
    }
    for (row, mut want) in rows.iter().zip(wanted) {
        let actual: Value = serde_json::from_str(&row.get::<_, String>(0))?;
        prior = actual["id"]
            .as_i64()
            .filter(|n| *n > prior)
            .ok_or("invalid audit id")?;
        want["id"] = json!(prior);
        want["occurred_at"] = window.stamp(&actual["occurred_at"])?;
        let checksum = actual["checksum"].as_str().ok_or("missing checksum")?;
        if checksum.len() != 64 || !checksum.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err("invalid audit checksum".into());
        }
        want["checksum"] = json!(checksum);
        check::same("audit", &want, &actual)?;
    }
    Ok(())
}

pub async fn notices(
    c: &Client,
    listener: &mut setjoin_conformance::harness::Listener,
    expected: Vec<Value>,
) -> Result<(), BoxError> {
    let events = listener
        .drain(c)
        .await?
        .into_iter()
        .map(|s| serde_json::from_str::<Value>(&s))
        .collect::<Result<Vec<_>, _>>()?;
    check::same(
        "notifications",
        &Value::Array(expected),
        &Value::Array(events),
    )?;
    Ok(())
}

/// Verify an uncertain COMMIT over the proxy, including the receipt keyed by the
/// operation that the caller can look up. Never retry a write to find its outcome.
pub async fn unknown(
    c: &Client,
    reply: &Reply,
    id: &str,
    family: &str,
    committed: bool,
) -> Result<(), BoxError> {
    let op = reply
        .headers
        .get("x-operation-id")
        .ok_or("lost commit has no operation id")?
        .to_str()?;
    if op.len() != 32 || !op.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("invalid operation id".into());
    }
    reply.json(
        id,
        503,
        &check::problem(503, "", "operation outcome unknown"),
        &[("x-operation-id", op)],
    )?;
    let exists: bool = c
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM rust_operation_receipts
             WHERE family=$1 AND operation_id=$2::text::uuid)",
            &[&family, &op],
        )
        .await?
        .get(0);
    if exists != committed {
        return Err("wrong operation receipt disposition".into());
    }
    Ok(())
}

pub async fn jsonb(c: &Client, want: &Value) -> Result<String, BoxError> {
    Ok(
        c.query_one("SELECT $1::text::jsonb::text", &[&want.to_string()])
            .await?
            .get(0),
    )
}

impl Reply {
    /// HEAD repeats the GET metadata but carries no body. A streaming GET
    /// has no declared length and its HEAD reply cannot supply one either.
    pub fn json_stream(
        &self,
        id: &str,
        status: u16,
        body: &str,
        head: bool,
        chunked: bool,
    ) -> Result<(), BoxError> {
        let extra = if chunked && !head {
            &[("transfer-encoding", "chunked")][..]
        } else {
            &[]
        };
        check::api_headers(&self.headers, id, extra)?;
        check::header(&self.headers, "content-type", Some("application/json"))?;
        let len = (!chunked).then(|| body.len().to_string());
        check::header(&self.headers, "content-length", len.as_deref())?;
        if self.status != status {
            return Err(format!("HTTP {} instead of {status}", self.status).into());
        }
        if head {
            if !self.body.is_empty() {
                return Err("HEAD sent a response body".into());
            }
        } else {
            let got = setjoin_http_wire::input::parse_json(&self.body)?;
            check::same("stream", &serde_json::from_str(body)?, &got)?;
        }
        Ok(())
    }
}
