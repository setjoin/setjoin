//! F19 sends one or two authenticated requests to the real HTTP adapter. Each
//! step checks the complete reply and independently observes both tenants,
//! including the committed outbox before draining its four live channels.
use super::{a, b, c, p, Group, Seed};

use crate::common::{self, BoxError};
use futures_util::FutureExt;
use hyper::{HeaderMap, Request};
use jiff::Timestamp;
use serde_json::{json, Value};
use setjoin_admin_adapters::user_settings::UserSettingsRoute;
use setjoin_conformance::{
    check,
    fixture::{self, Account},
    harness::Db,
};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::{panic::AssertUnwindSafe, sync::Arc};
use tokio_postgres::Client;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const REQUEST_ID: &str = "settings-contract";

pub(super) enum Reply {
    Json(Value),
    TextOk,
    Deleted,
    Problem(u16, &'static str),
}

impl Reply {
    fn check(self, status: u16, headers: &HeaderMap, raw: &[u8]) -> Result<(), BoxError> {
        let (want, media, body) = match self {
            Self::Json(doc) => (200, Some("application/json"), Some(doc)),
            Self::TextOk => (
                200,
                Some("text/plain; charset=utf-8"),
                Some(json!({"status":"ok"})),
            ),
            Self::Problem(code, detail) => (
                code,
                Some("application/problem+json"),
                Some(check::problem(code, "", detail)),
            ),
            Self::Deleted => (204, None, None),
        };
        check::reply(status, headers, raw, want, media)?;
        check::api_headers(headers, REQUEST_ID, &[])?;
        if let Some(doc) = body {
            if want >= 400 {
                common::problem_bytes::check(status, raw)?;
            }
            let actual: Value = setjoin_http_wire::input::parse_json(raw)?;
            check::same("response", &doc, &actual)?;
            if want == 200 {
                let wire = std::str::from_utf8(raw)?;
                if !wire.ends_with('\n') {
                    return Err("missing final newline".into());
                }
                literal_text(&doc, wire)?;
            }
        }
        Ok(())
    }
}

fn literal_text(doc: &Value, wire: &str) -> Result<(), BoxError> {
    let plain = doc.to_string();
    for ch in ['<', '>', '&', '\u{2028}', '\u{2029}'] {
        if plain.matches(ch).count() != wire.matches(ch).count() {
            return Err("escaped plain JSON text".into());
        }
    }
    Ok(())
}

pub(super) struct Case<'a> {
    pub(super) actor: &'a Account,
    pub(super) seed: &'a Seed,
    pub(super) action: &'a str,
    pub(super) label: &'a str,
    pub(super) second: bool,
    pub(super) start: Timestamp,
    pub(super) end: Timestamp,
    pub(super) after: &'a Value,
    pub(super) raw: &'a [u8],
    pub(super) intent_time: Option<Value>,
}

pub(super) fn stamp(value: &Value) -> Result<Timestamp, BoxError> {
    Ok(value.as_str().ok_or("missing timestamp")?.parse()?)
}

impl Case<'_> {
    pub(super) fn generated(&self, value: &Value) -> Result<Value, BoxError> {
        if !(self.start..=self.end).contains(&stamp(value)?) {
            return Err("timestamp outside the request".into());
        }
        Ok(value.clone())
    }
}

pub(super) struct Changes {
    pub(super) rows: Value,
    pub(super) receipt: Option<&'static str>,
    pub(super) audit: Option<Value>,
    pub(super) event: Option<(String, Value)>,
}

impl Changes {
    fn new(rows: Value) -> Self {
        Self {
            rows,
            receipt: None,
            audit: None,
            event: None,
        }
    }
    pub(super) fn committed(&mut self, command: &'static str, reply: Reply) -> Reply {
        self.receipt = Some(command);
        reply
    }
}

/// Only the database chooses the sequence value. Bind it to a unique business
/// key in the caller and require a genuinely new key before comparing all fields.
pub(super) fn inserted_id(before: &Value, row: &Value) -> Result<i64, BoxError> {
    let id = row["id"].as_i64().ok_or("missing generated id")?;
    if id <= 0
        || before
            .as_array()
            .ok_or("expected rows")?
            .iter()
            .any(|old| old["id"] == id)
    {
        return Err("expected a new row ID".into());
    }
    Ok(id)
}

pub(super) fn unique(rows: &Value, matches: impl Fn(&Value) -> bool) -> Result<&Value, BoxError> {
    let mut found = rows
        .as_array()
        .ok_or("expected rows")?
        .iter()
        .filter(|row| matches(row));
    let first = found.next().ok_or("expected one matching row")?;
    if found.next().is_some() {
        return Err("ambiguous matching row".into());
    }
    Ok(first)
}

async fn now(owner: &Client) -> Result<Timestamp, BoxError> {
    let text: String = owner
        .query_one("SELECT to_jsonb(clock_timestamp())::text", &[])
        .await?
        .get(0);
    stamp(&serde_json::from_str(&text)?)
}

async fn rows(owner: &Client, sql: &str, ids: &[i64]) -> Result<Value, BoxError> {
    let mut out = vec![];
    for row in owner.query(sql, &[&ids]).await? {
        out.push(serde_json::from_str::<Value>(&row.get::<_, String>(0))?);
    }
    Ok(Value::Array(out))
}

async fn snapshot(
    owner: &Client,
    actor: &Account,
    other: &Account,
    seed: &Seed,
) -> Result<Value, BoxError> {
    let mut users = vec![actor.user, other.user];
    users.extend_from_slice(&seed.extra_users);
    let mailboxes = [actor.mailbox, other.mailbox];
    let tables:&[(&str,&str,&[i64])]=&[
        ("users",
          "SELECT (to_jsonb(u)||jsonb_build_object('view_is_sql_null',u.view_prefs IS NULL))::text FROM users u WHERE id=ANY($1) ORDER BY id",
          &users),
        ("mailboxes",
          "SELECT to_jsonb(m)::text FROM mailboxes m WHERE user_id=ANY($1) ORDER BY id",
          &users),
        ("mailbox_audit",
          "SELECT to_jsonb(a)::text FROM mailbox_audit_log a WHERE mailbox_id=ANY($1) ORDER BY id",
          &mailboxes),
        ("imap",
          "SELECT to_jsonb(i)::text FROM user_imap_settings i WHERE user_id=ANY($1) ORDER BY user_id",
          &users),
        ("signatures",
          "SELECT to_jsonb(s)::text FROM user_signatures s WHERE user_id=ANY($1) ORDER BY id",
          &users),
        ("notifications",
          "SELECT to_jsonb(p)::text FROM user_notification_prefs p WHERE user_id=ANY($1) ORDER BY id",
          &users),
        ("vip",
          "SELECT to_jsonb(v)::text FROM vip_senders v WHERE user_id=ANY($1) ORDER BY user_id,sender_email COLLATE \"C\"",
          &users),
        ("vacation",
          "SELECT to_jsonb(v)::text FROM vacation_settings v WHERE mailbox_id=ANY($1) ORDER BY mailbox_id",
          &mailboxes),
        ("delegation",
          "SELECT to_jsonb(d)::text FROM approval_delegations d WHERE delegator_user_id=ANY($1) ORDER BY id",
          &users),
        ("offline",
          "SELECT to_jsonb(d)::text FROM user_devices d WHERE user_id=ANY($1) ORDER BY id",
          &users),
        ("policies",
          "SELECT to_jsonb(p)::text FROM offline_policies p WHERE scope_type='global' OR (scope_type='user' AND scope_id=ANY($1)) ORDER BY id",
          &users),
        ("sessions",
          "SELECT to_jsonb(s)::text FROM sessions s WHERE user_id=ANY($1) ORDER BY id",
          &users),
        ("tokens",
          "SELECT to_jsonb(t)::text FROM oauth_tokens t WHERE user_id=ANY($1) ORDER BY id",
          &users),
        ("revocations",
          "SELECT to_jsonb(r)::text FROM session_revocations r WHERE user_id=ANY($1) ORDER BY id",
          &users),
        ("registry",
          "SELECT to_jsonb(r)::text FROM device_registry r WHERE user_id=ANY($1) ORDER BY id",
          &users),
        ("devices",
          "SELECT to_jsonb(d)::text FROM devices d WHERE user_id=ANY($1) ORDER BY id",
          &users),
        ("events",
          "SELECT to_jsonb(e)::text FROM login_events e WHERE user_id=ANY($1) ORDER BY id",
          &users),
    ];
    let mut accounts = serde_json::Map::new();
    for &(name, sql, ids) in tables {
        accounts.insert(name.to_owned(), rows(owner, sql, ids).await?);
    }
    Ok(Value::Object(accounts))
}

struct Watermark {
    audit: i64,
    intent: i64,
    receipts: Vec<String>,
}

impl Watermark {
    async fn read(owner: &Client) -> Result<Self, BoxError> {
        let row = owner
            .query_one(
                "SELECT (SELECT COALESCE(max(id),0) FROM admin_audit_log),
        (SELECT COALESCE(max(id),0) FROM notify_intents),
        ARRAY(SELECT operation_id::text FROM rust_operation_receipts WHERE family='F19')",
                &[],
            )
            .await?;
        Ok(Self {
            audit: row.get(0),
            intent: row.get(1),
            receipts: row.get(2),
        })
    }

    async fn check_commit(
        &self,
        owner: &Client,
        case: &Case<'_>,
        expected: &Changes,
    ) -> Result<(), BoxError> {
        let receipts = owner
            .query(
                "SELECT command, to_jsonb(committed_at)::text FROM rust_operation_receipts
            WHERE family='F19' AND operation_id::text<>ALL($1)",
                &[&self.receipts],
            )
            .await?;
        match (expected.receipt, receipts.as_slice()) {
            (None, []) => {}
            (Some(command), [row]) if row.get::<_, String>(0) == command => {
                case.generated(&serde_json::from_str(&row.get::<_, String>(1))?)?;
            }
            _ => return Err("unexpected committed operation".into()),
        }

        let audits = owner
            .query(
                "SELECT to_jsonb(a)::text FROM admin_audit_log a WHERE id>$1 ORDER BY id",
                &[&self.audit],
            )
            .await?;
        match (&expected.audit, audits.as_slice()) {
            (None, []) => {}
            (Some(fields), [record]) => {
                let row: Value = serde_json::from_str(&record.get::<_, String>(0))?;
                let mut want = fields.clone();
                if row["id"].as_i64().is_none_or(|id| id <= self.audit)
                    || row["checksum"].as_str().is_none_or(str::is_empty)
                {
                    return Err("invalid audit sequence or checksum".into());
                }
                want["id"] = row["id"].clone();
                want["checksum"] = row["checksum"].clone();
                want["occurred_at"] = case.generated(
                    case.intent_time
                        .as_ref()
                        .ok_or("missing audit transaction time")?,
                )?;
                check::same("audit", &want, &row)?;
            }
            _ => return Err("unexpected audit count".into()),
        }
        Ok(())
    }
    async fn cleanup(&self, owner: &Client) -> Result<(), BoxError> {
        owner.execute(
          "DELETE FROM rust_operation_receipts WHERE family='F19' AND operation_id::text<>ALL($1)",
          &[&self.receipts]
        ).await?;
        owner
            .execute("DELETE FROM notify_intents WHERE id>$1", &[&self.intent])
            .await?;
        owner
            .batch_execute("BEGIN; SET LOCAL session_replication_role=replica")
            .await?;
        owner
            .execute("DELETE FROM admin_audit_log WHERE id>$1", &[&self.audit])
            .await?;
        owner.batch_execute("COMMIT").await?;
        Ok(())
    }
}

// The harness owns this private test database exclusively. Hide just the
// selected column while the app runs its query. Restore it before assertions,
// even if the client panics. This tests real PostgreSQL failures, without
// making success depend on a timing race.
fn missing_column(action: &str, label: &str) -> Option<(&'static str, &'static str)> {
    match (action, label) {
        ("view-get" | "undo-get" | "newsletter-get", "read-error") => Some(("users", "view_prefs")),
        ("vacation-get" | "vacation-put" | "sync-put", "mailbox-read-error") => {
            Some(("mailboxes", "is_primary"))
        }
        ("sync-put", "device-read-error") => Some(("user_devices", "fingerprint_hash")),
        ("sync-put", "refresh-error") => Some(("user_app_entitlements", "enabled")),
        ("delegation-get", "read-error") => Some(("approval_delegations", "starts_at")),
        ("devices-list", "read-error") => Some(("device_registry", "device_hash")),
        ("security-score", "read-error") => Some(("login_events", "success")),
        _ => None,
    }
}

async fn observe(
    owner: &Client,
    db: &Db,
    actor: &Account,
    other: &Account,
    seed: &Seed,
    test: &Test<'_>,
) -> Result<(), BoxError> {
    let Test {
        group,
        action,
        label,
        check_case,
    } = *test;
    let req = match group {
        Group::Mail => a::request(action, label, seed),
        Group::Preferences => b::request(action, label, seed),
        Group::Account => c::request(action, label, seed),
        Group::Profile => p::request(action, label, seed),
    };
    let token = match group {
        Group::Preferences => b::token(action, label, actor.user),
        Group::Account => c::token(action, label, actor.user),
        _ => common::recovery_token(actor.user),
    };
    let exec =
        common::patient_exec(db.app_dsn(), 4)?.with_audit_keys("22".repeat(32), String::new());
    let mut route =
        UserSettingsRoute::new(exec, Arc::new(common::recovery_keys()), "mailserver".into());
    if label != "worker-unavailable" {
        let worker = common::patient_worker(
            db.worker
                .as_deref()
                .ok_or("settings tests require DB_WORKER_DSN")?,
            4,
        )?
        .with_audit_keys("22".repeat(32), String::new());
        route = route.with_worker(worker);
    }
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        RouteTable::default().with(route),
    )?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(gateway.serve(listener));
    let requests = async {
        let attempts = if label == "repeat" { 2 } else { 1 };
        for step in 0..attempts {
            let mut expected = Changes::new(snapshot(owner, actor, other, seed).await?);
            let mark = Watermark::read(owner).await?;
            let mut listeners = vec![];
            for channel in [
                "admin:alert".to_owned(),
                "session_revoke".to_owned(),
                format!("tag:{}", actor.mailbox),
                format!("tag:{}", other.mailbox),
            ] {
                let events = db.listen(&channel).await?;
                listeners.push((channel, events));
            }
            let request = Request::builder()
                .method(req.method)
                .uri(format!("/api{}{}", req.path, req.query))
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("content-type", "application/json")
                .header("x-request-id", REQUEST_ID)
                .header("authorization", format!("Bearer {token}"))
                .body(common::full(req.body.clone()))?;
            let start = now(owner).await?;
            let fault = missing_column(action, label);
            if let Some((table, column)) = fault {
                owner
                    .batch_execute(&format!(
                        "ALTER TABLE {table} RENAME COLUMN {column} TO settings_unavailable"
                    ))
                    .await?;
            }
            let response = AssertUnwindSafe(common::send(address, request))
                .catch_unwind()
                .await;
            if let Some((table, column)) = fault {
                owner
                    .batch_execute(&format!(
                        "ALTER TABLE {table} RENAME COLUMN settings_unavailable TO {column}"
                    ))
                    .await?;
            }
            let response = response.unwrap_or_else(|panic| std::panic::resume_unwind(panic));
            let status = response.status().as_u16();
            let headers = response.headers().clone();
            let raw = common::body_bytes_unchecked(response).await;
            let end = now(owner).await?;
            let after = snapshot(owner, actor, other, seed).await?;
            let mut intents = vec![];
            let mut intent_time = None;
            let queued=owner.query(
                "SELECT channel,payload,to_jsonb(created_at)::text FROM notify_intents WHERE id>$1 ORDER BY id",
                &[&mark.intent],
            ).await?;
            for row in queued {
                let channel: String = row.get(0);
                let payload: String = row.get(1);
                let value: Value = setjoin_http_wire::input::parse_json(payload.as_bytes())?;
                let at: Value = serde_json::from_str(&row.get::<_, String>(2))?;
                if intent_time.replace(at).is_some() {
                    return Err("unexpected additional notification".into());
                }
                intents.push((channel, value));
            }
            let case = Case {
                actor,
                seed,
                action,
                label,
                second: step == 1,
                start,
                end,
                after: &after,
                raw: &raw,
                intent_time,
            };
            if let Some(at) = &case.intent_time {
                case.generated(at)?;
            }
            let reply = if label == "ignored-query" {
                // Each original invalid query includes a malformed percent escape.
                Reply::Problem(400, "invalid URL encoding")
            } else if label == "mailbox-read-error" {
                // Member admission also needs the primary mailbox. Its 503
                // takes precedence over the settings handler's read.
                Reply::Problem(503, "service unavailable")
            } else if fault.is_some() && label != "refresh-error" {
                Reply::Problem(500, "database error")
            } else {
                check_case(&case, &mut expected)?
            };
            reply.check(status, &headers, &raw)?;
            check::same("account state", &expected.rows, &after)?;
            mark.check_commit(owner, &case, &expected).await?;
            let mut pushed = vec![];
            for (channel, mut events) in listeners {
                for payload in events.drain(owner).await? {
                    pushed.push((
                        channel.clone(),
                        setjoin_http_wire::input::parse_json::<Value>(payload.as_bytes())?,
                    ));
                }
            }
            let events = json!(expected.event.into_iter().collect::<Vec<_>>());
            check::same("notification intents", &events, &json!(intents))?;
            check::same("notifications", &events, &json!(pushed))?;
            eprintln!(
                "checked {action}/{label} request {} of {attempts} HTTP {status}",
                step + 1
            );
        }
        let metrics = common::send(
            address,
            Request::get("/_gateway/metrics").body(common::full(""))?,
        )
        .await;
        if !setjoin_conformance::active_metrics(std::str::from_utf8(
            &common::body_bytes(metrics).await,
        )?) {
            return Err("invalid host metrics".into());
        }
        Ok::<_, BoxError>(())
    };
    let result = AssertUnwindSafe(requests).catch_unwind().await;
    server.abort();
    let _ = server.await;
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

pub(super) type Check = fn(&Case<'_>, &mut Changes) -> Result<Reply, BoxError>;
struct Test<'a> {
    group: Group,
    action: &'a str,
    label: &'a str,
    check_case: Check,
}

pub(super) async fn run(
    group: Group,
    action: &str,
    label: &str,
    check_case: Check,
) -> Result<(), BoxError> {
    let _guard = SERIAL.lock().await;
    let Some(db) = Db::for_case("user-settings-http") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let mark = Watermark::read(&owner).await?;
    let actor = fixture::account(&owner, "settings-actor").await?;
    let other = match fixture::account(&owner, "settings-other").await {
        Ok(other) => other,
        Err(error) => {
            common::remove_blob_account(&owner, &actor).await?;
            return Err(error);
        }
    };
    let test = Test {
        group,
        action,
        label,
        check_case,
    };
    let mut committed = false;
    let mut extra_users = vec![];
    let result = AssertUnwindSafe(async {
        owner.batch_execute("BEGIN").await?;
        let seed = match group {
            Group::Mail => a::seed(&owner, &actor, &other, action, label).await?,
            Group::Preferences => b::seed(&owner, &actor, &other, action, label).await?,
            Group::Account => c::seed(&owner, &actor, &other, action, label).await?,
            Group::Profile => p::seed(&owner, &actor, &other, action, label).await?,
        };
        extra_users.clone_from(&seed.extra_users);
        owner.batch_execute("COMMIT").await?;
        committed = true;
        observe(&owner, &db, &actor, &other, &seed, &test).await
    })
    .catch_unwind()
    .await;
    if !committed {
        owner.batch_execute("ROLLBACK").await?;
    }
    if committed && label == "late-decode" {
        owner
            .batch_execute(&format!("DROP TABLE login_events_settings_{}", actor.user))
            .await?;
    }
    if committed && label == "insert-refused" {
        owner
            .batch_execute(&format!(
                "ALTER TABLE user_signatures DROP CONSTRAINT IF EXISTS settings_reject_alias_{}",
                actor.user
            ))
            .await?;
    }
    if committed && label == "audit-refused" {
        owner
            .batch_execute(&format!(
                "ALTER TABLE admin_audit_log DROP CONSTRAINT IF EXISTS settings_reject_audit_{}",
                actor.user
            ))
            .await?;
    }
    if committed && label == "notify-refused" {
        owner
            .batch_execute(&format!(
                "ALTER TABLE notify_intents DROP CONSTRAINT IF EXISTS settings_reject_notice_{}",
                actor.user
            ))
            .await?;
    }
    mark.cleanup(&owner).await?;
    let users = &[actor.user, other.user][..];
    owner
        .execute(
            "DELETE FROM approval_delegations WHERE delegator_user_id=ANY($1)",
            &[&users],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM users WHERE domain_id=$1 AND id=ANY($2)",
            &[&actor.domain, &extra_users],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM offline_policies WHERE scope_type='user' AND scope_id=$1",
            &[&actor.user],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM mailboxes WHERE user_id=ANY($1) AND id<>ALL($2)",
            &[&users, &&[actor.mailbox, other.mailbox][..]],
        )
        .await?;
    for sql in [
        "DELETE FROM sessions WHERE user_id=ANY($1)",
        "DELETE FROM login_events WHERE user_id=ANY($1)",
        "DELETE FROM device_registry WHERE user_id=ANY($1)",
        "DELETE FROM devices WHERE user_id=ANY($1)",
        "DELETE FROM oauth_tokens WHERE user_id=ANY($1)",
        "DELETE FROM session_revocations WHERE user_id=ANY($1)",
    ] {
        owner.execute(sql, &[&users]).await?;
    }
    for account in [&actor, &other] {
        common::remove_blob_account(&owner, account).await?;
    }
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

#[test]
fn generated_rows_require_one_match_and_a_new_positive_id() {
    let old = json!([{"id":10,"user_id":4}]);
    let fresh = json!({"id":11,"user_id":4});
    assert_eq!(inserted_id(&old, &fresh).unwrap(), 11);
    assert!(inserted_id(&old, &old[0]).is_err());
    assert!(inserted_id(&old, &json!({"id":0})).is_err());
    assert!(inserted_id(&old, &json!({"user_id":4})).is_err());
    assert!(unique(&old, |r| r["user_id"] == 5).is_err());
    let ambiguous = json!([old[0], fresh]);
    assert!(unique(&ambiguous, |r| r["user_id"] == 4).is_err());
    assert_eq!(unique(&ambiguous, |r| r["id"] == 11).unwrap(), &fresh);
}

#[test]
fn plain_json_keeps_literals_even_when_other_fields_contain_backslashes() {
    let doc = json!({"text":"<a> & <b>","example":r"\u003c"});
    let upper = r#"{"text":"\u003Ca> & <b>","example":"\\u003c"}"#;
    assert!(literal_text(&doc, &doc.to_string()).is_ok());
    assert!(literal_text(&doc, upper).is_err());
    assert!(literal_text(&json!("<"), r#""\u003C""#).is_err());
    assert!(literal_text(&json!("&"), r#""\u0026""#).is_err());
}
