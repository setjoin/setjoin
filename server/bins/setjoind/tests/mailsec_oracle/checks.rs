//! Observable HTTP and transactional effects for one attempt.
use super::{common, fixture::Account, BoxError, Req, Seed};
use hyper::HeaderMap;
use serde_json::{json, Value};
use setjoin_conformance::{check, harness::Db};
use tokio_postgres::Client;

pub const REQUEST_ID: &str = "mail-administration";

pub struct Case<'a> {
    pub jmap_base: Option<&'a str>,
    pub a: &'a Account,
    pub b: &'a Account,
    pub domains: &'a [String; 2],
    pub seed: &'a Seed,
    pub req: &'a Req,
    pub action: &'a str,
    pub label: &'a str,
    pub repeat: bool,
    pub before: &'a Value,
    pub after: &'a Value,
    pub start: jiff::Timestamp,
    pub end: jiff::Timestamp,
}

impl Case<'_> {
    pub fn generated(&self, stamp: &Value) -> Result<Value, BoxError> {
        generated(&(self.start..=self.end), stamp)
    }

    pub fn denied(&self, effects: &mut Effects, permission: &str) -> Reply {
        let path = percent_encoding::percent_decode_str(&self.req.path)
            .decode_utf8()
            .expect("valid fixture path");
        let required = if self.label == "scoped" {
            format!(
                "{permission} (domain-scoped principal; org-wide-only surface, domain={})",
                self.b.domain
            )
        } else {
            permission.to_owned()
        };
        effects.receipt = Some("console.denied");
        effects.audit = Some(json!({
            "user_id": null, "ip": null, "action": "console.denied", "target_type": "console", "target_id": null,
            "before_state":{"actor":"x@test","target":path,"missingPermission":required},
            "after_state": null, "notes": path
        }));
        Reply::problem(403, "Forbidden")
    }
}

pub const MAIL_READ: &str = "domains.read|queue.read|reports.read|mail.pipeline|mail.security";

pub fn generated(
    interval: &std::ops::RangeInclusive<jiff::Timestamp>,
    value: &Value,
) -> Result<Value, BoxError> {
    if !interval.contains(&stamp(value)?) {
        return Err("generated time is outside the request interval".into());
    }
    Ok(value.clone())
}

pub fn rows(value: &Value) -> Result<&[Value], BoxError> {
    value
        .as_array()
        .map(|a| a.as_slice())
        .ok_or_else(|| "expected database rows".into())
}

pub fn unique<'a>(table: &'a Value, field: &str, key: &Value) -> Result<&'a Value, BoxError> {
    let mut selected = rows(table)?.iter().filter(|r| r.get(field) == Some(key));
    let row = selected
        .next()
        .ok_or_else(|| format!("missing row keyed by {field}"))?;
    if selected.next().is_some() {
        return Err(format!("ambiguous row keyed by {field}").into());
    }
    Ok(row)
}

pub fn new_id(row: &Value, prior: &Value) -> Result<i64, BoxError> {
    let id = row["id"]
        .as_i64()
        .filter(|id| *id > 0)
        .ok_or("missing generated id")?;
    if rows(prior)?.iter().any(|r| r["id"] == id) {
        return Err("id belongs to a previously existing row".into());
    }
    Ok(id)
}

enum Body {
    Json(Value),
    Csv(String),
    Empty,
}

pub struct Reply {
    status: u16,
    body: Body,
    extra: Vec<(&'static str, String)>,
}

impl Reply {
    pub fn json(status: u16, value: Value) -> Self {
        Self {
            status,
            body: Body::Json(value),
            extra: Vec::new(),
        }
    }

    pub fn csv(document: String, filename: &str) -> Self {
        Self {
            status: 200,
            body: Body::Csv(document),
            extra: Vec::new(),
        }
        .header(
            "content-disposition",
            format!("attachment; filename={filename}"),
        )
    }

    pub fn problem(status: u16, detail: &str) -> Self {
        Self::json(status, check::problem(status, "", detail))
    }

    pub fn at(status: u16, path: &str, detail: &str) -> Self {
        Self::json(status, check::problem(status, path, detail)).header("content-language", "en")
    }

    pub fn empty(status: u16) -> Self {
        Self {
            status,
            body: Body::Empty,
            extra: Vec::new(),
        }
    }

    pub fn header(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.extra.push((name, value.into()));
        self
    }

    pub fn verify(self, status: u16, headers: &HeaderMap, bytes: &[u8]) -> Result<(), BoxError> {
        let media = match &self.body {
            Body::Json(_) if self.status >= 400 => Some("application/problem+json"),
            Body::Json(_) => Some("application/json"),
            Body::Csv(_) => Some("text/csv"),
            Body::Empty => None,
        };
        let extra: Vec<_> = self
            .extra
            .iter()
            .map(|(key, value)| (*key, value.as_str()))
            .collect();
        verify_http(status, headers, bytes, self.status, media, extra)?;
        match self.body {
            Body::Json(expected) => {
                if status >= 400 {
                    common::problem_bytes::check(status, bytes)?;
                }
                let body: Value = setjoin_http_wire::input::parse_json(bytes)?;
                check::same("HTTP response", &expected, &body)?;
            }
            Body::Csv(expected) if bytes != expected.as_bytes() => {
                return Err("unexpected CSV export".into())
            }
            Body::Csv(_) => {}
            Body::Empty if !bytes.is_empty() => return Err("expected an empty response".into()),
            Body::Empty => {}
        }
        Ok(())
    }
}

pub fn verify_http(
    status: u16,
    headers: &HeaderMap,
    bytes: &[u8],
    expected: u16,
    media: Option<&str>,
    mut extra: Vec<(&str, &str)>,
) -> Result<(), BoxError> {
    if bytes.len() > 2048 && expected == 200 {
        if expected != status {
            return Err(format!("expected HTTP {expected}, got {status}").into());
        }
        check::header(headers, "content-length", None)?;
        check::header(headers, "content-type", media)?;
        extra.push(("transfer-encoding", "chunked"));
    } else {
        check::reply(status, headers, bytes, expected, media)?;
    }
    check::api_headers(headers, REQUEST_ID, &extra)?;
    Ok(())
}

pub struct Effects {
    pub rows: Value,
    pub audit: Option<Value>,
    pub receipt: Option<&'static str>,
    pub notifications: Vec<Value>,
}

impl Effects {
    pub fn unchanged(before: &Value) -> Self {
        Self {
            rows: before.clone(),
            audit: None,
            receipt: None,
            notifications: Vec::new(),
        }
    }

    pub fn notify(&mut self, channel: &str, payload: Value) {
        self.notifications
            .push(json!({"channel":channel,"payload":payload}));
    }

    pub async fn verify(
        mut self,
        owner: &Client,
        after: &Value,
        interval: std::ops::RangeInclusive<jiff::Timestamp>,
        mut window: Window,
        fault: Option<&str>,
    ) -> Result<(), BoxError> {
        let sent = window.changes(owner).await?;
        // Each trigger must produce exactly its specified discrepancy. All
        // unaffected state, receipts and response fields remain mandatory.
        if let Some(channel) = match fault {
            Some("no-notify") => Some(format!("tag:{}", window.mailbox)),
            Some("no-policy-notify") => Some("config_changed".into()),
            Some("no-smime-notify") => Some("smime_trust_changed".into()),
            _ => None,
        } {
            let removed = self
                .notifications
                .iter()
                .position(|e| {
                    e["channel"] == channel
                        && (channel != "config_changed"
                            || e["payload"]["key"] == "outbound_tls_policy")
                })
                .ok_or("notification failure fixture requires a real notification")?;
            self.notifications.remove(removed);
        }
        check::same(
            "notifications",
            &Value::Array(self.notifications),
            &Value::Array(sent),
        )?;
        let audit = owner
            .query(
                "SELECT to_jsonb(a)::text FROM admin_audit_log a WHERE id > $1 ORDER BY id",
                &[&window.audit_id],
            )
            .await?;
        if fault == Some("no-audit") {
            self.audit
                .take()
                .ok_or("audit failure fixture requires an audit")?;
        }
        match (self.audit, audit.as_slice()) {
            (None, []) => {}
            (Some(mut expected), [actual]) => {
                let row: Value = serde_json::from_str(actual.get(0))?;
                if row["id"].as_i64().is_none_or(|id| id <= window.audit_id)
                    || row["checksum"].as_str().is_none_or(str::is_empty)
                {
                    return Err("invalid audit id or checksum".into());
                }
                expected["id"] = row["id"].clone();
                expected["checksum"] = row["checksum"].clone();
                expected["occurred_at"] = generated(&interval, &row["occurred_at"])?;
                check::same("admin audit", &expected, &row)?;
            }
            _ => return Err("unexpected admin audit count".into()),
        }
        let receipts = owner
            .query(
                "SELECT command, to_jsonb(committed_at)::text FROM rust_operation_receipts
             WHERE family='F06' AND operation_id::text<>ALL($1)",
                &[&window.receipts],
            )
            .await?;
        match (self.receipt, receipts.as_slice()) {
            (None, []) => {}
            (Some(expected), [receipt]) => {
                if expected != receipt.get::<_, &str>(0) {
                    return Err("unexpected receipt command".into());
                }
                generated(&interval, &serde_json::from_str(receipt.get(1))?)?;
            }
            _ => return Err("unexpected operation receipt count".into()),
        }
        check::same("committed state", &self.rows, after)?;
        Ok(())
    }
}

pub async fn time(owner: &Client) -> Result<jiff::Timestamp, BoxError> {
    let r = owner
        .query_one("SELECT to_jsonb(clock_timestamp())#>>'{}'", &[])
        .await?;
    Ok(r.get::<_, &str>(0).parse()?)
}

pub async fn receipt_ids(owner: &Client) -> Result<Vec<String>, BoxError> {
    Ok(owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F06'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect())
}

/// Separate observations for each call, including first and repeated attempts.
pub struct Window {
    mailbox: i64,
    pub audit_id: i64,
    pub receipts: Vec<String>,
    channels: Vec<(String, setjoin_conformance::harness::Listener)>,
}

impl Window {
    pub async fn listen(
        db: &Db,
        owner: &Client,
        a: &Account,
        other: Option<&Account>,
    ) -> Result<Self, BoxError> {
        let audit_id = owner
            .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
            .await?
            .get(0);
        let receipts = receipt_ids(owner).await?;
        let mut channels = Vec::new();
        for name in [
            "admin:alert".to_owned(),
            format!("tag:{}", a.mailbox),
            "spam_train".into(),
            "sender_control".into(),
            "config_changed".into(),
            "smime_trust_changed".into(),
            "sync".into(),
        ]
        .into_iter()
        .chain(other.map(|account| format!("tag:{}", account.mailbox)))
        {
            let listener = db.listen(&name).await?;
            channels.push((name, listener));
        }
        Ok(Self {
            mailbox: a.mailbox,
            audit_id,
            receipts,
            channels,
        })
    }

    async fn changes(&mut self, owner: &Client) -> Result<Vec<Value>, BoxError> {
        let mut events = Vec::new();
        for (channel, listener) in &mut self.channels {
            for data in listener.drain(owner).await? {
                let payload = if channel == "smime_trust_changed" || channel == "sync" {
                    Value::String(data)
                } else {
                    serde_json::from_str(&data)?
                };
                events.push(json!({"channel":channel,"payload":payload}));
            }
        }
        Ok(events)
    }
}

/// Observe the actor and comparison account together, retaining every stored column.
pub async fn scoped_rows(owner: &Client, sql: &str, ids: &[i64]) -> Result<Vec<Value>, BoxError> {
    owner
        .query(sql, &[&ids])
        .await?
        .iter()
        .map(|row| serde_json::from_str(row.get(0)).map_err(Into::into))
        .collect()
}

pub fn stamp(value: &Value) -> Result<jiff::Timestamp, BoxError> {
    Ok(value.as_str().ok_or("expected timestamp")?.parse()?)
}

pub fn utc(value: &Value) -> Result<String, BoxError> {
    Ok(stamp(value)?.to_string())
}

pub fn utc_seconds(value: &Value) -> Result<String, BoxError> {
    Ok(stamp(value)?.strftime("%Y-%m-%dT%H:%M:%SZ").to_string())
}

/// Build the exported document from the expected field values, including
/// spreadsheet-safe leading characters and CSV quoting.
pub fn csv_record(cells: impl IntoIterator<Item = impl AsRef<str>>) -> String {
    let mut line = String::new();
    for (i, cell) in cells.into_iter().enumerate() {
        if i != 0 {
            line.push(',');
        }
        let cell = cell.as_ref();
        let apostrophe = cell.starts_with(['=', '+', '-', '@', '\t', '\r', '\'']);
        let quotes = cell.contains([',', '\r', '\n', '"'])
            || cell == "\\."
            || (!apostrophe && cell.starts_with(char::is_whitespace));
        if quotes {
            line.push('"');
        }
        if apostrophe {
            line.push('\'');
        }
        line.push_str(&cell.replace('"', "\"\""));
        if quotes {
            line.push('"');
        }
    }
    line.push('\n');
    line
}

pub fn increment(row: &mut Value, field: &str, change: i64) -> Result<i64, BoxError> {
    let next = row[field]
        .as_i64()
        .ok_or_else(|| format!("missing {field}"))?
        + change;
    row[field] = json!(next);
    Ok(next)
}
