//! Shared HTTP and database assertions for administration cases.
use crate::common::{self, BoxError};
use hyper::{body::Incoming, HeaderMap, Response};
use serde_json::{json, Value};
use setjoin_conformance::{
    check,
    harness::{Db, Listener},
};
use tokio_postgres::Client;

pub const REQUEST: &str = "admin-contract";

pub struct Reply {
    pub status: u16,
    pub headers: HeaderMap,
    pub bytes: Vec<u8>,
}

impl Reply {
    pub async fn read(response: Response<Incoming>) -> Result<Self, BoxError> {
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let bytes = common::body_bytes_unchecked(response).await.to_vec();
        Ok(Self {
            status,
            headers,
            bytes,
        })
    }

    pub fn json(&self) -> Result<Value, BoxError> {
        Ok(setjoin_http_wire::input::parse_json(&self.bytes)?)
    }

    pub fn empty(&self, status: u16) -> Result<(), BoxError> {
        check::reply(self.status, &self.headers, &self.bytes, status, None)?;
        check::api_headers(&self.headers, REQUEST, &[])?;
        if !self.bytes.is_empty() {
            return Err("expected an empty body".into());
        }
        Ok(())
    }
    pub fn expect(&self, status: u16, value: &Value) -> Result<(), BoxError> {
        self.with_headers(status, value, &[])
    }

    pub fn with_headers(
        &self,
        status: u16,
        value: &Value,
        extra: &[(&str, &str)],
    ) -> Result<(), BoxError> {
        let mut fields = extra.to_vec();
        let media = match status {
            204 | 304 => None,
            400..=599 => {
                if value.get("instance").is_some_and(|v| v != "") {
                    fields.push(("content-language", "en"));
                }
                Some("application/problem+json")
            }
            _ => Some("application/json"),
        };
        if self.status != status {
            return Err(format!("wanted HTTP {status}, got {}", self.status).into());
        }
        if self.bytes.len() > 2048 && self.headers.contains_key("transfer-encoding") {
            check::header(&self.headers, "content-length", None)?;
            check::header(&self.headers, "content-type", media)?;
            fields.push(("transfer-encoding", "chunked"));
        } else {
            check::reply(self.status, &self.headers, &self.bytes, status, media)?;
        }
        check::api_headers(&self.headers, REQUEST, &fields)?;
        if status >= 400 {
            common::problem_bytes::check(status, &self.bytes)?;
        }
        if media.is_some() {
            check::same("response", value, &self.json()?)?;
        } else if !value.is_null() || !self.bytes.is_empty() {
            return Err("unexpected body".into());
        }
        Ok(())
    }

    pub fn problem(&self, expected: &Value) -> Result<(), BoxError> {
        self.expect(
            expected["status"]
                .as_u64()
                .ok_or("problem status")?
                .try_into()?,
            expected,
        )
    }
}

pub fn reducer(status: u16, path: &str, code: &str, detail: &str) -> Value {
    let mut value = check::problem(status, path, detail);
    value["type"] = json!(format!(
        "https://setjoin.com/problems/reducer/{}",
        code.to_lowercase()
    ));
    value["code"] = json!(code);
    value["retryable"] = json!(false);
    value["remediation"] = json!(match status {
        400 => "Correct the request fields and retry.",
        403 => "Complete the required authorization, approval, or recovery step before retrying.",
        409 => "Refresh current state, resolve the conflict, and retry.",
        404 => "Refresh the target identifier and retry only if the resource still exists.",
        422 => "Correct the requested operation using the documented runbook and retry.",
        507 => "Reduce usage or raise the applicable quota before retrying.",
        _ => panic!("no reducer remediation for {status}"),
    });
    value
}

pub fn typed(status: u16, path: &str, kind: &str, title: &str, detail: &str) -> Value {
    let mut value = check::problem(status, path, detail);
    value["type"] = json!(format!("https://setjoin.com/errors/{kind}"));
    value["title"] = json!(title);
    value
}

pub fn audit(user: i64, action: &str, entity: &str, target: i64) -> Value {
    json!({"user_id":user,"action":action,"ip":null,"target_type":entity,"target_id":target,"before_state":null,"after_state":null,"notes":null})
}

pub fn denied(path: &str, permission: &str) -> Value {
    json!({"user_id":null,"action":"console.denied","target_type":"console","target_id":null,"ip":null,
        "before_state":{"actor":"x@test","missingPermission":permission,"target":path},"after_state":null,"notes":path})
}

/// Compare each event in ID order. IDs, signatures and database timestamps
/// receive separate checks, and all business fields must match exactly.
pub struct Window<'a> {
    pub db: &'a Client,
    pub started: String,
    pub audits: Vec<Value>,
    pub alerts: Vec<Value>,
    last: i64,
    listen: Listener,
}
impl<'a> Window<'a> {
    pub async fn open(db: &Db, owner: &'a Client) -> Result<Self, BoxError> {
        let listen = db.listen("admin:alert").await?;
        let row = owner
            .query_one(
                "SELECT coalesce(max(id),0),clock_timestamp()::text FROM admin_audit_log",
                &[],
            )
            .await?;
        Ok(Self {
            db: owner,
            started: row.get(1),
            last: row.get(0),
            audits: Vec::new(),
            alerts: Vec::new(),
            listen,
        })
    }

    pub async fn collect(mut self) -> Result<Self, BoxError> {
        for row in self.db.query("SELECT to_jsonb(a)::text, occurred_at BETWEEN $2::text::timestamptz AND clock_timestamp() FROM admin_audit_log a WHERE id>$1 ORDER BY id",&[&self.last,&self.started]).await?{
            let value:Value=serde_json::from_str(row.get(0))?;
            let id=value["id"].as_i64().ok_or("audit ID")?;
            if id<=self.last || !row.get::<_,bool>(1)|| value["checksum"].as_str().is_none_or(str::is_empty){
                return Err("audit sequence, checksum or timestamp is invalid".into());
            }
            self.last=id;
            self.audits.push(value);
        }
        for message in self.listen.drain(self.db).await? {
            self.alerts.push(serde_json::from_str(&message)?);
        }
        Ok(self)
    }

    pub fn verify(&self, audits: &[Value], alerts: &[Value]) -> Result<(), BoxError> {
        if self.audits.len() != audits.len() {
            return Err(format!(
                "expected {} audit rows, found {}",
                audits.len(),
                self.audits.len()
            )
            .into());
        }
        for (got, want) in self.audits.iter().zip(audits) {
            let mut expected = want.clone();
            for k in ["id", "occurred_at", "checksum"] {
                expected[k] = got[k].clone();
            }
            check::same("audit", &expected, got)?;
        }
        check::same("alerts", &json!(alerts), &json!(self.alerts))?;
        Ok(())
    }

    pub async fn timestamp(&self, field: &Value) -> Result<Value, BoxError> {
        let value = field.as_str().ok_or("missing generated timestamp")?;
        if !self
            .db
            .query_one(
                "SELECT $1::text::timestamptz BETWEEN $2::text::timestamptz AND clock_timestamp()",
                &[&value, &self.started],
            )
            .await?
            .get::<_, bool>(0)
        {
            return Err("timestamp outside command window".into());
        }
        Ok(field.clone())
    }
}
