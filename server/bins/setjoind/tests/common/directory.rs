//! Shared LDAPS test peer setup and checks for the directory sync adapters.
use crate::common::{admin_cases as admin, BoxError};
use serde_json::{json, Value};
use setjoin_conformance::check;

// The TLS library reads the fixture trust path from the process environment.
// The serial guard outlives this scope, including errors during setup.
pub(crate) struct TestCa(Option<std::ffi::OsString>);
impl TestCa {
    pub(super) fn set(path: &std::path::Path) -> Self {
        let prior = Self(std::env::var_os("SSL_CERT_FILE"));
        std::env::set_var("SSL_CERT_FILE", path);
        prior
    }
}
impl Drop for TestCa {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            std::env::set_var("SSL_CERT_FILE", path);
        } else {
            std::env::remove_var("SSL_CERT_FILE");
        }
    }
}

pub(crate) fn peer_ca() -> Result<TestCa, BoxError> {
    let ca = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/conformance/directory-sync/ldap-fixture/ca.pem")
        .canonicalize()?;
    Ok(TestCa::set(&ca))
}

// The lane runs each case in a private database. Make only the selected
// read unavailable and restore it before any assertion on the response.
pub(super) async fn send(
    owner: &tokio_postgres::Client,
    case: &str,
    address: std::net::SocketAddr,
    request: hyper::Request<crate::common::TestBody>,
) -> Result<admin::Reply, BoxError> {
    let change = match case {
        "log-unavailable" => Some((
            "ALTER TABLE identity_sync_log RENAME COLUMN users_checked TO hidden_users_checked",
            "ALTER TABLE identity_sync_log RENAME COLUMN hidden_users_checked TO users_checked",
        )),
        "conflicts-unavailable" => Some((
            "ALTER TABLE sync_conflicts RENAME COLUMN resolved_at TO hidden_resolved_at",
            "ALTER TABLE sync_conflicts RENAME COLUMN hidden_resolved_at TO resolved_at",
        )),
        _ => None,
    };
    if let Some((offline, _)) = change {
        owner.batch_execute(offline).await?;
    }
    let response = crate::common::send(address, request).await;
    if let Some((_, online)) = change {
        owner.batch_execute(online).await?;
    }
    admin::Reply::read(response).await
}

pub(super) fn health(case: &str, r: admin::Reply) -> Result<(), BoxError> {
    let expected = match case {
        "success" | "error" => {
            json!({"checked":5,"created":1,"disabled":3,"errors":i32::from(case=="error"),"lastSync":"2026-10-01T10:00:00Z","pendingConflicts":i32::from(case=="success"),"skipped":4,"status":if case=="success" {"healthy"} else {"error"},"updated":2})
        }
        "disabled" | "unconfigured" => {
            json!({"checked":0,"created":0,"disabled":0,"errors":0,"lastSync":null,"pendingConflicts":0,"skipped":0,"status":"unknown","updated":0})
        }
        "invalid" => return r.problem(&check::problem(400, "", "invalid URL encoding")),
        "log-unavailable" | "conflicts-unavailable" => {
            return r.problem(&check::problem(500, "", "database error"))
        }
        _ => return Err("missing directory health contract".into()),
    };
    r.expect(200, &expected)
}

pub(super) fn sync_reply(
    r: admin::Reply,
    [checked, created, updated, disabled, skipped, errors]: [i32; 6],
) -> Result<(), BoxError> {
    let body = r.json()?;
    let elapsed = body["duration"].as_str().ok_or("missing cycle duration")?;
    let number = ["ns", "µs", "ms", "s"]
        .iter()
        .find_map(|suffix| elapsed.strip_suffix(suffix))
        .ok_or("missing cycle unit")?
        .parse::<f64>()?;
    if !number.is_finite() || number < 0.0 {
        return Err("invalid cycle duration".into());
    }
    r.expect(200,&json!({"checked":checked,"created":created,"disabled":disabled,"duration":elapsed,"errors":errors,"skipped":skipped,"updated":updated}))
}

pub(super) fn sorted(rows: &mut Value) -> Result<(), BoxError> {
    rows.as_array_mut()
        .ok_or("expected rows")?
        .sort_by_cached_key(Value::to_string);
    Ok(())
}

pub(super) async fn receipt(
    w: &admin::Window<'_>,
    command: &str,
    committed: bool,
) -> Result<(), BoxError> {
    let expected = i64::from(committed);
    let count:i64=w.db.query_one("SELECT count(*) FROM rust_operation_receipts WHERE family='F02' AND command=$1 AND committed_at>=$2::text::timestamptz",&[&command,&w.started]).await?.get(0);
    if count != expected {
        return Err(format!("expected {expected} {command} receipts, got {count}").into());
    }
    Ok(())
}

pub(super) async fn audits(
    window: &admin::Window<'_>,
    source: &str,
    domain: &str,
    domain_id: i64,
    mutations: &[(&str, bool)],
) -> Result<(), BoxError> {
    let mut expected = Vec::new();
    for &(name, disabled) in mutations {
        let email = format!("{name}@{domain}");
        let row=window.db.query_one("SELECT u.id,m.id FROM users u LEFT JOIN mailboxes m ON m.user_id=u.id AND m.domain_id=u.domain_id AND m.email=u.email WHERE u.domain_id=$1 AND u.email=$2",&[&domain_id,&email]).await?;
        let user: i64 = row.get(0);
        let mut event = json!({"action":"account_provision","user_id":null,"target_id":user,"target_type":"user","ip":null,"notes":source,"before_state":null,"after_state":null});
        if disabled {
            let after = &window
                .audits
                .get(expected.len())
                .ok_or("missing disable audit")?["after_state"];
            let start = window.timestamp(&after["not_before"]).await?;
            let end = after["expires_at"]
                .as_str()
                .ok_or("missing revocation expiry")?;
            if !window
                .db
                .query_one("SELECT $1::text::timestamptz > clock_timestamp()", &[&end])
                .await?
                .get::<_, bool>(0)
            {
                return Err("invalid session revocation expiry".into());
            }
            event["action"] = json!("revoke_user_sessions");
            event["notes"] = Value::Null;
            event["after_state"] = json!({"user_id":user,"scope":"all","jti":null,"family_id":null,"not_before":start,"expires_at":end});
        } else {
            let mailbox: i64 = row.try_get(1)?;
            event["after_state"] = json!({"email":email,"guest":false,"sync_source":source,"domain_id":domain_id,"mailbox_id":mailbox});
        }
        expected.push(event);
    }
    window.verify(&expected, &[])
}

pub(super) async fn batch_log(
    w: &admin::Window<'_>,
    source: &str,
    log: &mut Vec<Value>,
    actual: &Value,
    count: usize,
) -> Result<(), BoxError> {
    let id = actual["sync_log"][log.len()]["details"]["batchId"]
        .as_str()
        .ok_or("missing batch ID")?;
    let key = format!("legacy:{source}");
    let batch=w.db.query_one("SELECT encode(b.remote_cursor_digest,'hex') FROM identity_source_batches b JOIN identity_sources s ON s.id=b.source_id WHERE s.source_key=$3 AND b.batch_id=$1::text::uuid AND b.state='completed' AND b.entry_count=$2 AND b.applied_count=$2 AND b.remote_cursor=s.committed_cursor AND b.remote_cursor_digest=s.committed_cursor_digest", &[&id,&i32::try_from(count)?,&key]).await?;
    let digest: String = batch.get(0);
    log.push(json!({"checked":count,"created":count,"updated":0,"disabled":0,"error":null,"skipped":0,"source":source,"details":{"batchId":id,"cursorDigest":digest,"quarantined":0}}));
    Ok(())
}
// Compare configuration in memory. Never include a stored value in a failure.
pub(super) async fn config_rows(
    source: &str,
    c: &tokio_postgres::Client,
    codec: &setjoin_config_secret::ConfigSecretCodec,
) -> Result<Value, BoxError> {
    let prefix = format!("{source}_sync_");
    let protected = format!("{prefix}password_enc");
    let mut config = serde_json::Map::new();
    for row in c
        .query(
            "SELECT key,value::text,encrypted FROM system_config WHERE starts_with(key,$1)",
            &[&prefix],
        )
        .await?
    {
        let (name, raw, sealed): (String, String, bool) = (row.get(0), row.get(1), row.get(2));
        if sealed != (name == protected) {
            return Err("unexpected directory sealing flag".into());
        }
        let encoded = if sealed {
            codec
                .decrypt(&name, raw.as_bytes())
                .map_err(|_| "stored directory value did not open")?
        } else {
            raw.into_bytes()
        };
        config.insert(
            name,
            serde_json::from_slice(&encoded).map_err(|_| "invalid directory config JSON")?,
        );
    }
    Ok(Value::Object(config))
}
