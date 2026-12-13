//! Each request uses an isolated clone. Check the live subscription and delivery
//! projections, command receipts, and encrypted fixture round trips without logging values.
use crate::common::admin_cases as admin;
use crate::common::{self, BoxError};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_admin_adapters::platform_webhooks::PlatformWebhooksRoute;
use setjoin_config_secret::{open_column, seal_column, CryptoProfile};
use setjoin_conformance::check;
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoin_platform::webhook_secret::SecretCodec;
use setjoind::{Config, Gateway, RouteTable};
use std::sync::Arc;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
/// Local round-trip fixture for the existing synthetic envelope codec.
const MASTER: &[u8] = b"blobs1-test-jwt-secret-for-recording";
const OLD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const PREV: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
fn route(action: &str) -> (&'static str, &'static str) {
    match action {
        "list" => ("GET", "/admin/webhooks"),
        "create" => ("POST", "/admin/webhooks"),
        "delete" => ("DELETE", "/admin/webhooks/{id}"),
        "rotate" => ("POST", "/admin/webhooks/{id}/rotate-secret"),
        "deliveries" => ("GET", "/admin/webhooks/{id}/deliveries"),
        "events" => ("GET", "/admin/webhooks/events"),
        _ => panic!("unknown webhooks action {action}"),
    }
}

/// The permissions that satisfy an action's gate.
fn granted(action: &str) -> Vec<&'static str> {
    match action {
        "create" | "delete" | "rotate" => vec!["system.config"],
        _ => vec!["backup.read"],
    }
}

fn hex_ok(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

struct Seed {
    id: i64,
    created: String,
    item: Value,
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
async fn subscription(
    owner: &tokio_postgres::Client,
    label: &'static str,
    user: Option<i64>,
    minute: u32,
    scope: &str,
    active: bool,
    types: &str,
    cells: (Option<&str>, Option<(&str, Option<&str>)>, Option<&str>),
) -> Result<Seed, BoxError> {
    // cells: (legacy plaintext, (sealed secret, key id), legacy prev plaintext)
    let (legacy, sealed, prev_legacy) = cells;
    let (enc, key): (Option<Vec<u8>>, Option<String>) = match sealed {
        Some((secret, key)) => (
            Some(seal_column(
                secret.as_bytes(),
                MASTER,
                CryptoProfile::Standard,
            )?),
            key.map(str::to_owned),
        ),
        None => (None, None),
    };
    let created = if minute == 59 {
        "2026-10-01T10:59:00.123456Z".to_string()
    } else {
        format!("2026-10-01T10:{minute:02}:00Z")
    };
    let id: i64 = owner
        .query_one(
            "INSERT INTO webhook_subscriptions(user_id,url,secret,prev_secret,secret_enc,secret_key_id,event_types,scope,is_active,created_at,updated_at) \
             VALUES($1,$2,$3,$4,$5,$6,$7::text::jsonb,$8,$9,$10::text::timestamptz,$10::text::timestamptz) RETURNING id",
            &[&user, &format!("https://plat4-{label}.example/hook?x=<&>"), &legacy, &prev_legacy, &enc, &key, &types, &scope, &active, &created],
        )
        .await?
        .get(0);
    let mut item = json!({"id":id,"url":format!("https://plat4-{label}.example/hook?x=<&>"),"eventTypes":serde_json::from_str::<Value>(types)?,"scope":scope,"isActive":active,"createdAt":created,"updatedAt":created});
    if let Some(user) = user {
        item["userId"] = json!(user);
    }
    Ok(Seed { id, created, item })
}

fn classify(opened: Option<String>, returned: &Option<String>, prior: &Option<String>) -> Value {
    match opened {
        None => json!("<unopenable>"),
        Some(text) if returned.as_deref() == Some(text.as_str()) => json!("<returned>"),
        Some(text) if prior.as_deref() == Some(text.as_str()) => json!("<previous>"),
        Some(text) if text == OLD => json!("<seed:old>"),
        Some(text) if text == PREV => json!("<seed:prev>"),
        Some(_) => json!("<other>"),
    }
}

async fn snapshot(
    owner: &tokio_postgres::Client,
    prior: &Option<String>,
    returned: &Option<String>,
) -> Result<Value, BoxError> {
    let rows = owner
        .query(
            "SELECT id,user_id,url,secret,prev_secret,secret_enc,secret_key_id,prev_secret_enc,prev_secret_key_id,event_types::text,scope,is_active,\
             (SELECT count(*) FROM webhook_deliveries d WHERE d.subscription_id=s.id) FROM webhook_subscriptions s ORDER BY id",
            &[],
        )
        .await?;
    let mut out = Vec::new();
    for row in &rows {
        let (secret, prev): (Option<String>, Option<String>) = (row.get(3), row.get(4));
        let envelopes: [(Option<Vec<u8>>, Option<String>); 2] =
            [(row.get(5), row.get(6)), (row.get(7), row.get(8))];
        let open = |cell: &(Option<Vec<u8>>, Option<String>)| -> Value {
            match cell {
                (None, key) => json!({"cell":"null","key":key}),
                (Some(bytes), key) => {
                    let opened = open_column(bytes, MASTER)
                        .ok()
                        .and_then(|b| String::from_utf8(b).ok());
                    json!({"cell":"sealed","key":key,"opens_to":classify(opened,returned,prior)})
                }
            }
        };
        let user: Option<i64> = row.get(1);
        out.push(json!({
            "url": row.get::<_, String>(2),
            "user": user,
            "id":row.get::<_,i64>(0),
            "legacy_secret": secret.map(|s| classify(Some(s), returned,prior)),
            "legacy_prev_secret": prev.map(|s| classify(Some(s), returned,prior)),
            "secret_enc": open(&envelopes[0]),
            "prev_secret_enc": open(&envelopes[1]),
            "event_types":serde_json::from_str::<Value>(&row.get::<_,String>(9))?,
            "scope": row.get::<_, String>(10),
            "is_active": row.get::<_, bool>(11),
            "deliveries": row.get::<_, i64>(12),
        }));
    }
    Ok(json!(out))
}

pub async fn run(action: &str, kind: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    run_inner(action, kind).await
}

async fn run_inner(action: &str, label: &str) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("plat4-http") else {
        return Err("webhook tests require an isolated clone".into());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "plat4-admin").await?;
    let b = fixture::account(&owner, "plat4-other").await?;
    let (permissions, scope): (Vec<&str>, Option<i64>) = match label {
        "denied" => (vec!["users.read"], None),
        "scoped" => (granted(action), Some(b.domain)),
        _ => (granted(action), None),
    };
    let role = format!("plat4-role-{}", a.user);
    owner
        .execute(
            "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,$2,$3)",
            &[&role, &permissions, &scope],
        )
        .await?;
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,eligible) SELECT $1,id,$1,false FROM admin_role_groups WHERE name=$2",
            &[&a.user, &role],
        )
        .await?;
    // These fixtures own all subscription rows in the clone.
    owner
        .query_one(
            "SELECT 1 WHERE NOT EXISTS(SELECT 1 FROM webhook_subscriptions)",
            &[],
        )
        .await?;
    let all = r#"["user.created","user.updated"]"#;
    let mut seeds: Vec<Seed> = Vec::new();
    let mut deliveries = Vec::<Value>::new();
    let me = Some(a.user);
    let other = Some(b.user);
    match (action, label) {
        ("list", "success" | "ignored-query" | "scoped") => {
            seeds.push(
                subscription(
                    &owner,
                    "a",
                    me,
                    1,
                    "self",
                    true,
                    all,
                    (None, Some((OLD, Some("v1"))), None),
                )
                .await?,
            );
            seeds.push(
                subscription(
                    &owner,
                    "b",
                    None,
                    2,
                    "organization",
                    false,
                    r#"["mail.received"]"#,
                    (Some(OLD), None, None),
                )
                .await?,
            );
            seeds.push(
                subscription(
                    &owner,
                    "c",
                    other,
                    59,
                    "self",
                    true,
                    r#"[]"#,
                    (None, None, None),
                )
                .await?,
            );
            seeds.push(
                subscription(
                    &owner,
                    "d",
                    me,
                    30,
                    "organization",
                    true,
                    r#"["user.deleted","auth.login"]"#,
                    (None, Some((OLD, Some("v1"))), None),
                )
                .await?,
            );
        }
        ("list", "later-invalid") => {
            seeds.push(
                subscription(
                    &owner,
                    "invalid",
                    me,
                    1,
                    "self",
                    true,
                    r#"[42]"#,
                    (None, None, None),
                )
                .await?,
            );
            seeds.push(
                subscription(&owner, "ok", me, 2, "self", true, all, (None, None, None)).await?,
            );
        }
        ("list", "odd-types") => {
            seeds.push(
                subscription(
                    &owner,
                    "a",
                    me,
                    1,
                    "self",
                    true,
                    r#"[1,"user.created",null,{"x":1}]"#,
                    (None, None, None),
                )
                .await?,
            );
            seeds.push(
                subscription(
                    &owner,
                    "b",
                    me,
                    2,
                    "self",
                    true,
                    r#"{"not":"a list"}"#,
                    (None, None, None),
                )
                .await?,
            );
            seeds.push(
                subscription(
                    &owner,
                    "c",
                    me,
                    3,
                    "self",
                    true,
                    r#"null"#,
                    (None, None, None),
                )
                .await?,
            );
            seeds.push(
                subscription(
                    &owner,
                    "d",
                    me,
                    4,
                    "self",
                    true,
                    r#""text""#,
                    (None, None, None),
                )
                .await?,
            );
        }
        ("deliveries", l) if l != "empty" && l != "denied" => {
            seeds.push(
                subscription(
                    &owner,
                    "a",
                    if l == "other-owner" { other } else { me },
                    1,
                    "self",
                    true,
                    all,
                    (None, Some((OLD, Some("v1"))), None),
                )
                .await?,
            );
            seeds.push(
                subscription(
                    &owner,
                    "b",
                    me,
                    2,
                    "self",
                    true,
                    all,
                    (None, Some((OLD, Some("v1"))), None),
                )
                .await?,
            );
            let sub = seeds[0].id;
            for (event, code, latency, attempt, status, error, minute) in [
                (
                    "evt_one",
                    Some(200i32),
                    Some(12i32),
                    1i32,
                    "success",
                    Some(""),
                    10u32,
                ),
                (
                    "evt_two",
                    Some(503),
                    Some(1500),
                    2,
                    "failed",
                    Some("upstream <busy> & slow"),
                    11,
                ),
                ("evt_three", None, None, 0, "pending", None, 12),
                (
                    "evt_four",
                    Some(0),
                    Some(0),
                    3,
                    "exhausted",
                    Some("circuit breaker open"),
                    13,
                ),
            ] {
                let id: i64 = owner
                    .query_one(
                        "INSERT INTO webhook_deliveries(subscription_id,event_id,event_type,request_body,response_code,latency_ms,attempt,status,error_message,created_at) \
                         VALUES($1,$2,'user.created','{}'::jsonb,$3,$4,$5,$6,$7,$8::text::timestamptz) RETURNING id",
                        &[&sub, &event, &code, &latency, &attempt, &status, &error, &format!("2026-10-01T10:{minute:02}:00Z")],
                    )
                    .await?
                    .get(0);
                let mut entry = json!({"id":id,"eventId":event,"eventType":"user.created","attempt":attempt,"status":status,"createdAt":format!("2026-10-01T10:{minute:02}:00Z")});
                if let Some(v) = code {
                    entry["responseCode"] = json!(v);
                }
                if let Some(v) = latency {
                    entry["latencyMs"] = json!(v);
                }
                if let Some(v) = error {
                    entry["errorMessage"] = json!(v);
                }
                deliveries.push(entry);
            }
            // A delivery of another subscription never shows.
            owner
                .execute(
                    "INSERT INTO webhook_deliveries(subscription_id,event_id,event_type,request_body,attempt,status) VALUES($1,'evt_alien','user.created','{}'::jsonb,1,'success')",
                    &[&seeds[1].id],
                )
                .await?;
        }
        ("deliveries", "empty") => {
            seeds.push(
                subscription(&owner, "a", me, 1, "self", true, all, (None, None, None)).await?,
            );
        }
        ("delete", "success" | "repeat") => {
            seeds.push(
                subscription(
                    &owner,
                    "a",
                    me,
                    1,
                    "self",
                    true,
                    all,
                    (None, Some((OLD, Some("v1"))), None),
                )
                .await?,
            );
            seeds.push(
                subscription(
                    &owner,
                    "b",
                    me,
                    2,
                    "organization",
                    true,
                    all,
                    (None, Some((OLD, Some("v1"))), None),
                )
                .await?,
            );
            owner
                .execute("INSERT INTO webhook_deliveries(subscription_id,event_id,event_type,request_body,attempt,status) VALUES($1,'evt_cascade','user.created','{}'::jsonb,1,'success')", &[&seeds[0].id])
                .await?;
        }
        ("delete", "other-owner") => {
            seeds.push(
                subscription(
                    &owner,
                    "a",
                    other,
                    1,
                    "organization",
                    true,
                    all,
                    (None, Some((OLD, Some("v1"))), None),
                )
                .await?,
            );
            seeds.push(
                subscription(
                    &owner,
                    "b",
                    me,
                    2,
                    "self",
                    true,
                    all,
                    (None, Some((OLD, Some("v1"))), None),
                )
                .await?,
            );
        }
        ("delete", _) => {
            seeds.push(
                subscription(
                    &owner,
                    "a",
                    me,
                    1,
                    "self",
                    true,
                    all,
                    (None, Some((OLD, Some("v1"))), None),
                )
                .await?,
            );
        }
        ("rotate", "success" | "repeat" | "scoped" | "denied") => {
            seeds.push(
                subscription(
                    &owner,
                    "a",
                    me,
                    1,
                    "self",
                    true,
                    all,
                    (None, Some((OLD, Some("v1"))), None),
                )
                .await?,
            );
            seeds.push(
                subscription(
                    &owner,
                    "b",
                    me,
                    2,
                    "self",
                    true,
                    all,
                    (None, Some((PREV, Some("v1"))), None),
                )
                .await?,
            );
        }
        ("rotate", "legacy") => {
            seeds.push(
                subscription(
                    &owner,
                    "a",
                    me,
                    1,
                    "self",
                    true,
                    all,
                    (Some(OLD), None, Some(PREV)),
                )
                .await?,
            );
        }
        ("rotate", "malformed") => {
            seeds.push(
                subscription(&owner, "a", me, 1, "self", true, all, (None, None, None)).await?,
            );
        }
        ("rotate", "unknown-key") => {
            seeds.push(
                subscription(
                    &owner,
                    "a",
                    me,
                    1,
                    "self",
                    true,
                    all,
                    (None, Some((OLD, Some("v2"))), None),
                )
                .await?,
            );
        }
        ("rotate", "no-key-id") => {
            seeds.push(
                subscription(
                    &owner,
                    "a",
                    me,
                    1,
                    "self",
                    true,
                    all,
                    (None, Some((OLD, None)), None),
                )
                .await?,
            );
        }
        ("rotate", "other-owner") => {
            seeds.push(
                subscription(
                    &owner,
                    "a",
                    other,
                    1,
                    "organization",
                    true,
                    all,
                    (None, Some((OLD, Some("v1"))), None),
                )
                .await?,
            );
        }
        ("rotate", "missing" | "bad-id") => {
            seeds.push(
                subscription(
                    &owner,
                    "a",
                    me,
                    1,
                    "self",
                    true,
                    all,
                    (None, Some((OLD, Some("v1"))), None),
                )
                .await?,
            );
        }
        _ => {}
    }

    if label == "failed-read" {
        owner.batch_execute("ALTER TABLE webhook_deliveries RENAME TO unavailable_deliveries; CREATE VIEW webhook_deliveries AS SELECT id,subscription_id,nullif(event_id,'evt_one') AS event_id,event_type,response_code,latency_ms,attempt,status,error_message,created_at FROM unavailable_deliveries; GRANT SELECT ON webhook_deliveries TO setjoin_app, setjoin_worker").await?;
    }
    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let receipts = owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F08'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get::<_, String>(0))
        .collect::<Vec<_>>();
    let patient = std::time::Duration::from_secs(30);
    let exec = setjoin_pg::AppPool::from_dsn_with(
        db.app.as_deref().unwrap_or(&db.dsn),
        4,
        setjoin_pg::Timeouts {
            pool_wait: patient,
            create: patient,
            statement: patient,
        },
    )
    .map_err(|e| e.0)?
    .with_audit_keys("22".repeat(32), String::new());
    let worker_exec = setjoin_pg::WorkerPool::from_dsn_with(
        &db.dsn,
        4,
        setjoin_pg::Timeouts {
            pool_wait: patient,
            create: patient,
            statement: patient,
        },
    )
    .map_err(|e| e.0)?
    .with_audit_keys("22".repeat(32), String::new());
    let adapter = PlatformWebhooksRoute {
        tx_factory: crate::common::tx_factory_with(&exec, &Some(&worker_exec)),
        exec,
        worker: Some(worker_exec),
        keys: Arc::new(common::recovery_keys()),
        issuer: "mailserver".into(),
        codec: SecretCodec::new(MASTER, CryptoProfile::Standard),
    };
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        RouteTable::default().with(adapter),
    )?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(gateway.serve(listener));
    let (method, pattern) = route(action);
    let query = if label == "ignored-query" {
        "?limit=-1&q=%00&x=%zz"
    } else {
        ""
    };

    let result=async{
        let types25: Vec<_> = catalog()
            .iter()
            .map(|item| item["type"].as_str().unwrap().to_owned())
            .collect();
        let good = r#"{"url":"https://plat4-new.example/hook","eventTypes":["user.created","mail.sent"],"scope":"organization"}"#;
        let same = |text: &str| text.to_owned();
        let body=match (action,label) {
       ("create","duplicate-url")=>r#"{"url":"https://plat4-new.example/hook","url":"https://plat4-extra.example/hook","eventTypes":["user.created"]}"#.to_owned(),
       ("create","extra-field")=>r#"{"url":"https://plat4-new.example/hook","eventTypes":["user.created"],"owner":99}"#.to_owned(),
       ("create","null-scope")=>r#"{"url":"https://plat4-new.example/hook","eventTypes":["user.created"],"scope":null}"#.to_owned(),
       ("create","array")=>r#"["https://plat4-new.example/hook",["user.created"],"self"]"#.to_owned(),
        ("create", "default") => same(r#"{"url":"https://plat4-new.example/hook","eventTypes":["user.created"]}"#),
        ("create", "bad-json") => same(r#"{"url":"#),
        ("create", "empty-body") => same(""),
        ("create", "missing-url") => same(r#"{"eventTypes":["user.created"]}"#),
        ("create", "empty-url") => same(r#"{"url":"","eventTypes":["user.created"]}"#),
        ("create", "missing-types") => same(r#"{"url":"https://plat4-new.example/hook"}"#),
        ("create", "null-types") => same(r#"{"url":"https://plat4-new.example/hook","eventTypes":null}"#),
        ("create", "empty-types") => same(r#"{"url":"https://plat4-new.example/hook","eventTypes":[]}"#),
        ("create", "bad-scope") => same(r#"{"url":"https://plat4-new.example/hook","eventTypes":["user.created"],"scope":"everyone"}"#),
        ("create", "unknown-event") => same(r#"{"url":"https://plat4-new.example/hook","eventTypes":["user.created","nope.event"]}"#),
        ("create", "duplicate-event") => same(r#"{"url":"https://plat4-new.example/hook","eventTypes":["user.created","mail.sent","user.created"]}"#),
        ("create", "too-many") => {
            let mut list = types25.clone();
            list.push("user.created".into());
            same(&json!({"url":"https://plat4-new.example/hook","eventTypes":list}).to_string())
        }
        ("create", "all-types") => same(&json!({"url":"https://plat4-new.example/hook","eventTypes":types25,"scope":"self"}).to_string()),
        ("create", "folded") => same(r#"{"URL":"https://plat4-new.example/hook","EVENTTYPES":["user.created"],"Scope":"organization","extra":[1,2]}"#),
        ("create", "trailing-data") => same(r#"{"url":"https://plat4-new.example/hook","eventTypes":["user.created"]} trailing"#),
        ("create", "wrong-type") => same(r#"{"url":5,"eventTypes":["user.created"]}"#),
        ("create", "null-element") => same(r#"{"url":"https://plat4-new.example/hook","eventTypes":[null]}"#),
        ("create", "markup-url") => same(r#"{"url":"https://plat4-new.example/h?a=<b>&c= ","eventTypes":["user.created"]}"#),
        ("create", _) => same(good),
        _ => String::new(),
    };
        let first = |n: usize| seeds.get(n).map(|s| s.id);
        let concrete_id: String = match (action, label) {
            (_, "bad-id") => "abc".into(),
            (_, "missing") => "999999999".into(),
            ("deliveries", "empty") => first(0).unwrap().to_string(),
            ("list" | "create" | "events", _) => String::new(),
            _ => first(0).map_or("0".into(), |n| n.to_string()),
        };

        let concrete = pattern.replace("{id}", &concrete_id);
        let send = |body: String| {
            let uri = format!("/api{concrete}{query}");
            let token = crate::platform_oracle::admin_token(a.user);
            async move {
                let request = Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("content-type", "application/json")
                    .header("x-request-id", admin::REQUEST)
                    .header("authorization", format!("Bearer {token}"));
                Ok::<_, BoxError>(common::send(address, request.body(common::full(body))?).await)
            }
        };

        deliveries.reverse();
        seeds.sort_by(|l, r| r.created.cmp(&l.created));
        let mut previous = None;
        for turn in 0..=usize::from(label == "repeat") {
            let mut expected = snapshot(&owner, &previous, &None).await?;
            let before = crate::platform_oracle::commands(&owner).await?;
            let window = admin::Window::open(&db, &owner).await?;
            let response = send(body.clone()).await?;
            let answer = admin::Reply::read(response).await?;
            let observed = window.collect().await?;
            let mut command = None;
            let mut audit = Vec::new();
            let mut returned = None;
            let fail = |code, detail: &str| answer.problem(&check::problem(code, "", detail));
            let id = concrete_id.parse::<i64>().ok();
            match (action, label) {
                (_, "denied") => {
                    fail(403, "Forbidden")?;
                    let perm = if matches!(action, "create" | "delete" | "rotate") {
                        "system.config"
                    } else {
                        "system.config|system.upgrade|backup.read|mail.offline_policy"
                    };
                    audit.push(admin::denied(&concrete, perm));
                    command = Some("console.denied");
                }
                (_, "ignored-query") => fail(400, "invalid URL encoding")?,
                (_, "bad-id") => fail(400, "invalid webhook id")?,
                ("events", _) => answer.expect(200, &json!(catalog()))?,
                ("list", "odd-types" | "later-invalid") => fail(500, "database error")?,
                ("list", _) => {
                    let items: Vec<_> = seeds
                        .iter()
                        .filter(|s| s.item["scope"] == "organization" || s.item["userId"] == a.user)
                        .map(|s| &s.item)
                        .collect();
                    answer.expect(200, &json!(items))?;
                }
                ("deliveries", "failed-read") => fail(500, "query failed")?,
                ("deliveries", "success") => answer.expect(200, &json!(deliveries))?,
                ("deliveries", "missing" | "empty" | "other-owner") => {
                    answer.expect(200, &json!([]))?
                }
                ("create", "bad-scope") => fail(400, "scope must be self or organization")?,
                ("create", "unknown-event") => fail(400, "unknown event type")?,
                ("create", "duplicate-event") => fail(400, "duplicate event type")?,
                ("create", "too-many") => fail(400, "eventTypes exceeds the catalog")?,
                ("create", "success" | "repeat" | "default" | "all-types" | "markup-url") => {
                    let input: Value = serde_json::from_str(&body)?;
                    let scope = input["scope"].as_str().unwrap_or("self");
                    let result = answer.json()?;
                    let new = result["id"]
                        .as_i64()
                        .filter(|i| *i > 0)
                        .ok_or("missing created subscription id")?;
                    let generated = generated_value(&result, &previous)?;
                    answer.expect(
                        201,
                        &json!({"id":new,"url":input["url"],"scope":scope,"secret":generated}),
                    )?;
                    // A second creation is independent. The first sealed value stays in its own row.
                    if turn > 0 {
                        expected[0]["secret_enc"]["opens_to"] = json!("<previous>");
                    }
                    expected
                        .as_array_mut()
                        .ok_or("missing subscriptions")?
                        .push(json!({
                            "id":new,"url":input["url"],"user":a.user,"scope":scope,
                            "is_active":true,"event_types":input["eventTypes"],"deliveries":0,
                            "legacy_secret":null,"legacy_prev_secret":null,
                            "secret_enc":{"cell":"sealed","key":"v1","opens_to":"<returned>"},
                            "prev_secret_enc":{"cell":"null","key":null}
                        }));
                    returned = Some(generated);
                    command = Some("webhook_create");
                }
                (
                    "create",
                    "bad-json" | "empty-body" | "missing-url" | "empty-url" | "missing-types"
                    | "empty-types" | "null-types" | "folded" | "trailing-data" | "wrong-type"
                    | "null-element" | "duplicate-url" | "null-scope" | "extra-field" | "array",
                ) => fail(400, "url and eventTypes required")?,
                ("delete", _) => {
                    let id = id.ok_or("delete id")?;
                    command = Some("webhook_delete");
                    if turn > 0 || matches!(label, "missing" | "other-owner") {
                        fail(404, "not found")?;
                    } else {
                        answer.empty(204)?;
                        let rows = expected.as_array_mut().ok_or("missing subscriptions")?;
                        let target = rows
                            .iter()
                            .position(|r| r["id"] == id && r["user"] == a.user)
                            .ok_or("missing owned subscription")?;
                        rows.remove(target);
                        let count: i64 = owner
                            .query_one(
                                "SELECT count(*) FROM webhook_deliveries WHERE subscription_id=$1",
                                &[&id],
                            )
                            .await?
                            .get(0);
                        if count != 0 {
                            return Err("deleted subscription still has deliveries".into());
                        }
                    }
                }
                ("rotate", "unknown-key") => fail(500, "previous secret cannot be opened")?,
                ("rotate", "no-key-id") => fail(500, "stored secret has no key id")?,
                ("rotate", "missing" | "other-owner") => fail(404, "not found")?,
                ("rotate", "success" | "repeat" | "legacy" | "malformed") => {
                    let id = id.ok_or("rotate id")?;
                    let generated = generated_value(&answer.json()?, &previous)?;
                    answer.expect(200, &json!({"secret":generated}))?;
                    let row = expected
                        .as_array_mut()
                        .ok_or("missing subscriptions")?
                        .iter_mut()
                        .find(|r| r["id"] == id && r["user"] == a.user)
                        .ok_or("missing rotation target")?;
                    row["legacy_secret"] = Value::Null;
                    row["legacy_prev_secret"] = Value::Null;
                    row["secret_enc"] = json!({"cell":"sealed","key":"v1","opens_to":"<returned>"});
                    row["prev_secret_enc"] = if matches!(label, "legacy" | "malformed") {
                        json!({"cell":"null","key":"v1"})
                    } else {
                        json!({"cell":"sealed","key":"v1","opens_to":if turn==0{"<seed:old>"}else{"<previous>"}})
                    };
                    returned = Some(generated);
                    command = Some("webhook_rotate_secret");
                }
                _ => return Err("unexpected webhook case".into()),
            }
            let after = snapshot(&owner, &previous, &returned).await?;
            check::same("subscription effects", &expected, &after)?;
            previous = returned;
            observed.verify(&audit, &[])?;
            let now = crate::platform_oracle::commands(&owner).await?;
            let added: Vec<_> = now
                .iter()
                .filter(|(id, _)| !before.contains_key(*id))
                .map(|(_, cmd)| cmd.as_str())
                .collect();
            if added != command.into_iter().collect::<Vec<_>>()
                || before.iter().any(|(id, cmd)| now.get(id) != Some(cmd))
            {
                return Err(format!("expected receipt {command:?}, got {added:?}").into());
            }
        }
        let metrics = common::send(
            address,
            Request::get("/_gateway/metrics").body(common::full(""))?,
        )
        .await;
        if !setjoin_conformance::active_metrics(&String::from_utf8(
            common::body_bytes(metrics).await.to_vec(),
        )?) {
            return Err("webhook host metrics absent".into());
        }
        Ok::<_, BoxError>(())
    }.await;
    server.abort();
    let _ = server.await;
    if label == "failed-read" {
        owner.batch_execute("DROP VIEW webhook_deliveries; ALTER TABLE unavailable_deliveries RENAME TO webhook_deliveries").await?;
    }
    owner
        .execute(
            "DELETE FROM webhook_subscriptions WHERE url LIKE 'https://plat4-%'",
            &[],
        )
        .await?;
    owner.execute("DELETE FROM rust_operation_receipts WHERE family='F08' AND operation_id::text<>ALL($1)", &[&receipts]).await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE user_id=$1",
            &[&a.user],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE name=$1", &[&role])
        .await?;
    for account in [&a, &b] {
        common::remove_blob_account(&owner, account).await?;
    }
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; COMMIT;")).await?;
    result
}

fn generated_value(result: &Value, previous: &Option<String>) -> Result<String, BoxError> {
    result["secret"]
        .as_str()
        .filter(|s| hex_ok(s) && Some(*s) != previous.as_deref() && *s != OLD && *s != PREV)
        .map(str::to_owned)
        .ok_or_else(|| "expected a new one-time value".into())
}

fn catalog() -> Vec<Value> {
    let mut rows = vec![];
    for (source,category,types) in [
       ("auth","admin","user.created user.deleted user.updated auth.login_failed auth.login"),
       ("gateway","admin","mailbox.quota_warning system.health_alert migration.completed migration.failed"),
       ("gateway","mailbox","mail.received mail.sent mail.rule_triggered calendar.invitation"),
       ("lifecycle","admin","mailbox.suspended mailbox.resumed mailbox.detached mailbox.reconnected mailbox.purge_scheduled mailbox.purge_cancelled mailbox.purged"),
       ("mailwork","mailbox","mailwork.claimed mailwork.assigned mailwork.handed_off mailwork.completed mailwork.sla_breached"),
    ]{
       for kind in types.split_whitespace(){
           rows.push(json!({"source":format!("mailserver/{source}"),"category":category,"type":kind}));
       }
    }
    rows
}
