//! Platform admin role fixtures with live request, commit and notification checks.
use crate::common::admin_cases as admin;
use setjoin_conformance::check;
use tokio_postgres::Client;
mod settings;
mod system;
use settings::verify_group;
pub mod airgap;
pub mod deploy;
pub mod updates;
use crate::common::{self, BoxError};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_admin_adapters::platform::PlatformRoute;
use setjoin_conformance::{fixture, golden, harness::Db};
use setjoin_http_adapters::TrustedProxies;

use setjoind::{Config, Gateway, RouteTable};
use std::sync::Arc;

pub mod alerts;
pub mod apps;
pub mod auth_admin;
mod b;
pub mod branding;
pub mod dns;
pub mod domains;
pub mod federation;
pub mod monitor;
pub mod setup;
pub mod terms;

pub static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
pub fn admin_token(user: i64) -> String {
    admin_token_with(user, &[0x11; 32], |_| {})
}

/// [`admin_token`] with edited claims, signed by `key` (`[0x11; 32]` is the key Go and Rust
/// trust; any other key forges the signature).
#[allow(dead_code)]
pub fn admin_token_with(user: i64, key: &[u8; 32], edit: impl FnOnce(&mut Value)) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use p256::ecdsa::{signature::Signer, SigningKey};
    let source = common::recovery_token(user);
    let fields = source.split('.').collect::<Vec<_>>();
    let mut claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(fields[1]).unwrap()).unwrap();
    claims["admin"] = json!(true);
    claims["perms"] = json!(["forged.permission"]);
    edit(&mut claims);
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    let key = SigningKey::from_slice(key).unwrap();
    let signature: p256::ecdsa::Signature = key.sign(format!("{}.{payload}", fields[0]).as_bytes());
    format!(
        "{}.{payload}.{}",
        fields[0],
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}

fn timestamp_like(s: &str) -> bool {
    let b = s.as_bytes();
    s.len() >= 19
        && b[4] == b'-'
        && b[7] == b'-'
        && (b[10] == b'T' || b[10] == b' ')
        && b[13] == b':'
}

fn uuid_at(b: &[u8]) -> bool {
    b.len() >= 36
        && b[..36].iter().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                *c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}
fn is_uuid(s: &str) -> bool {
    s.len() == 36 && uuid_at(s.as_bytes())
}
/// Every UUID in a rendered text becomes `<uuid>`.
pub fn mask_uuids(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < b.len() {
        if uuid_at(&b[i..]) {
            out.push_str("<uuid>");
            i += 36;
        } else {
            let ch = text[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Mask run-specific identities (by key) and run-time timestamps.
fn mask(v: &mut Value, users: &[(i64, &str)]) {
    match v {
        Value::Object(map) => {
            for (k, x) in map.iter_mut() {
                if let Some(n) = x.as_i64() {
                    if matches!(
                        k.as_str(),
                        "user_id"
                            | "actor_id"
                            | "actor"
                            | "granted_by"
                            | "updated_by"
                            | "opened_by"
                            | "approved_by"
                            | "closed_by"
                            | "affected_user_id"
                            | "uploading_user_id"
                            | "fork_consented_by"
                    ) {
                        if let Some((_, name)) = users.iter().find(|(i, _)| *i == n) {
                            *x = json!(name);
                        }
                    }
                } else {
                    mask(x, users);
                }
            }
        }
        Value::Array(xs) => xs.iter_mut().for_each(|x| mask(x, users)),
        Value::String(s) => {
            if timestamp_like(s) && !s.starts_with("2026-10-0") {
                *s = "<timestamp>".into();
            } else if is_uuid(s)
                && !matches!(
                    s.as_str(),
                    "aaaaaaaa-0000-4000-8000-000000000001" | "bbbbbbbb-0000-4000-8000-000000000002"
                )
            {
                // Authored recovery-set/proof fixture inputs remain observable;
                // only generated UUIDs are run-specific normalization targets.
                *s = "<uuid>".into();
            }
        }
        _ => {}
    }
}
fn masked(
    mut v: Value,
    users: &[(i64, &str)],
    names: &dyn Fn(&str) -> String,
) -> Result<Value, BoxError> {
    v = serde_json::from_str(&names(&v.to_string()))?;
    mask(&mut v, users);
    Ok(v)
}

/// Schema-load values that differ on every fresh database: the grant-authority
/// timestamps, the deployment identity and the AD password row's encrypted flag. Pinned on both sides of a comparison so a
/// freshly loaded database replays the goldens recorded on an older load.
fn pin_load_values(body: &str) -> String {
    // Go flips the AD password row to encrypted once it has run against a database; a
    // freshly loaded schema carries the seed's `false`.
    let mut out = body.replace(
        "\"encrypted\":true,\"key\":\"ad_sync_password_enc\"",
        "\"encrypted\":false,\"key\":\"ad_sync_password_enc\"",
    );
    for (marker, width) in [
        ("\"authorized_at\":\"", 20usize),
        ("\"key\":\"identity.deployment_id\",\"value\":\"", 36),
    ] {
        let mut from = 0;
        while let Some(i) = out[from..].find(marker) {
            let start = from + i + marker.len();
            if out.len() < start + width || !out.is_char_boundary(start + width) {
                break;
            }
            out.replace_range(start..start + width, &"0".repeat(width));
            from = start + width;
        }
    }
    out
}

const SEEDS: &[(i64, &str, &str)] = &[
    (9001, "completed", "2026-10-01T10:00:00Z"),
    (9002, "failed", "2026-10-01T11:00:00Z"),
    (9003, "pending", "2026-10-01T12:00:00Z"),
];

async fn rows(c: &tokio_postgres::Client, sql: &str) -> Result<Vec<Value>, BoxError> {
    c.query(sql, &[])
        .await?
        .iter()
        .map(|r| serde_json::from_str(&r.get::<_, String>(0)).map_err(Into::into))
        .collect()
}
const WRITABLE: [&str; 17] = [
    "identity_source",
    "deleted_items_purge_days",
    "spam_purge_days",
    "smtp_retry_max",
    "greylist_duration",
    "max_message_bytes",
    "dkim_selector",
    "vacation_default_subject",
    "password_min_length",
    "password_require_uppercase",
    "password_require_lowercase",
    "password_require_digit",
    "password_require_special",
    "mfa_enforcement_mode",
    "worm_retention_days",
    "worm_mode",
    "worm_legal_hold_enabled",
];

fn route(action: &str) -> (&'static str, &'static str) {
    if let Some(found) = b::route(action) {
        return found;
    }
    match action {
        "version" => ("GET", "/admin/system/version"),
        "schema-version" => ("GET", "/admin/system/schema-version"),
        "status" => ("GET", "/admin/system/status"),
        "health" => ("GET", "/admin/system/health"),
        "backup-list" => ("GET", "/admin/system/backup/list"),
        "backup-enqueue" => ("POST", "/admin/system/backup"),
        "backup-download" => ("GET", "/admin/system/backup/download"),
        "backup-delete" => ("DELETE", "/admin/system/backup"),
        "config-list" => ("GET", "/admin/system/config"),
        "config-get" => ("GET", "/admin/system/config/{key}"),
        "config-set" => ("PUT", "/admin/system/config/{key}"),
        "config-export" => ("GET", "/admin/system/config/export"),
        "config-import" => ("POST", "/admin/system/config/import"),
        _ => panic!("unknown F08 action {action}"),
    }
}

/// The permissions that satisfy an action's gate.
fn granted(action: &str) -> Vec<&'static str> {
    if b::handles(action) {
        return b::granted(action);
    }
    match action {
        "backup-enqueue" | "backup-delete" => vec!["backup.write"],
        "config-set" | "config-import" => vec!["system.config"],
        _ => vec!["backup.read"],
    }
}

pub async fn run(action: &str, label: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("plat1-http") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "plat1-admin").await?;
    let b = fixture::account(&owner, "plat1-other").await?;
    // Persona: the governed role the caller holds.
    let (permissions, scope): (Vec<&str>, Option<i64>) = match label {
        "denied" if b::handles(action) => (b::denied(action), None),
        "denied" => (vec!["users.read"], None),
        "scoped" => (granted(action), Some(b.domain)),
        _ => (granted(action), None),
    };
    let role = format!("plat1-role-{}", a.user);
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
    let is_config = action.starts_with("config");
    let touched: Vec<String> = WRITABLE
        .iter()
        .map(|k| k.to_string())
        .chain(["assist.api_key".to_string()])
        .collect();

    let originals=rows(&owner,"SELECT to_jsonb(c)::text FROM system_config c WHERE key LIKE 'plat1.%' OR key='assist.api_key'").await?;
    let saved=owner.query("SELECT to_jsonb(c)::text FROM system_config c WHERE key=ANY($1) AND key<>'assist.api_key'",&[&touched]).await?;
    let old_runs = rows(
        &owner,
        "SELECT to_jsonb(b)::text FROM backup_runs b ORDER BY id",
    )
    .await?;
    let mut undo: Vec<String> = vec![];
    let mut migration = None;
    let audit_start: i64 = owner
        .query_one("SELECT coalesce(max(id),0) FROM admin_audit_log", &[])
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
    let result = async {
        if is_config {
            owner
                .execute("DELETE FROM system_config WHERE key LIKE 'plat1.%'", &[])
                .await?;
            for (key, value, encrypted, description) in [
                ("plat1.large", "9007199254740993", false, ""),
                (
                    "plat1.string",
                    "\"hello <b> & \\u2028 \\b é\"",
                    false,
                    "a string",
                ),
                ("plat1.number", "1.50", false, ""),
                ("plat1.big", "12345678901234567890", false, ""),
                ("plat1.huge", "1e25", false, ""),
                ("plat1.small", "0.0000001", false, ""),
                (
                    "plat1.nested",
                    "{\"b\":[1,2,{\"z\":null,\"a\":\"<&>\"}],\"a\":true}",
                    false,
                    "nested <desc>",
                ),
                ("plat1.null", "null", false, ""),
                ("plat1.flag_enc", "\"cipher\"", false, ""),
                ("plat1.secret", "\"cipher2\"", true, ""),
            ] {
                owner
                    .execute("INSERT INTO system_config(key,value,encrypted,description) VALUES($1,$2::text::jsonb,$3,NULLIF($4,''))", &[&key, &value, &encrypted, &description])
                    .await?;
            }
            if action == "config-set" && label == "overwrite" {
                owner
                    .execute("DELETE FROM system_config WHERE key='spam_purge_days'", &[])
                    .await?;
                owner.execute("INSERT INTO system_config(key,value,encrypted) VALUES('spam_purge_days','7'::jsonb,true)", &[]).await?;
            }
            if matches!(action, "config-set" | "config-import") && label != "overwrite" {
                owner
                    .execute("DELETE FROM system_config WHERE key = ANY($1)", &[&touched])
                    .await?;
            }
        }
        owner.execute("DELETE FROM backup_runs", &[]).await?;
        if matches!(
            (action, label),
            ("backup-list", "success" | "ignored-query" | "scoped") | ("backup-enqueue", "repeat")
        ) {
            for (id, status, created) in SEEDS {
                owner
                    .execute(
                        "INSERT INTO backup_runs(id,status,created_at,blob_count,blob_total_size,config_size,manifest_timestamp,blobs_copied,blobs_skipped,started_at,completed_at) OVERRIDING SYSTEM VALUE VALUES($1::bigint,$2::text,$3::text::timestamptz,($1::bigint)::int,$1::bigint*10,NULL,CASE WHEN $2::text='completed' THEN '20261001T100000Z' END,1,2,$3::text::timestamptz,CASE WHEN $2::text='completed' THEN $3::text::timestamptz END)",
                        &[id, status, created],
                    )
                    .await?;
            }
        }
        let pending_migration = (action, label) == ("schema-version", "pending");
        if b::handles(action) {
            b::seed(&owner, &a, action, label, b::Phase::Before, &mut undo).await?;
        }
        let patient = std::time::Duration::from_secs(30);
        let exec = setjoin_pg::AppPool::from_dsn_with(
            db.app_dsn(),
            4,
            setjoin_pg::Timeouts {
                pool_wait: patient,
                create: patient,
                statement: patient,
            },
        )
        .map_err(|e| e.0)?
        .with_audit_keys("22".repeat(32), String::new());
        let worker = setjoin_pg::WorkerPool::from_dsn_with(
            db.worker_dsn(),
            4,
            setjoin_pg::Timeouts {
                pool_wait: patient,
                create: patient,
                statement: patient,
            },
        )
        .map_err(|e| e.0)?
        .with_audit_keys("22".repeat(32), String::new());

        let adapter = PlatformRoute::new(exec, Arc::new(common::recovery_keys()), "mailserver".into())
            .with_worker(worker)
            .with_overrides(setjoin_platform::features::Overrides {
                dnssec: false,
                ..Default::default()
            });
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
        let b::Wire {
            query,
            body,
            key,
            headers: extra,
        } = request_data(action, label);
        let key = key.as_str();
        let concrete = pattern.replace("{key}", key).replace("{slug}", key);
        let send = |body: String| {
            let uri = format!("/api{concrete}{query}");
            let token = admin_token(a.user);
            let extra = extra.clone();
            async move {
                let request = Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("content-type", "application/json")
                    .header("x-request-id", admin::REQUEST)
                    .header("authorization", format!("Bearer {token}"));
                let request = extra
                    .iter()
                    .fold(request, |r, (k, v)| r.header(k.as_str(), v.as_str()));
                Ok::<_, BoxError>(common::send(address, request.body(common::full(body))?).await)
            }
        };
        let response = async {
            if pending_migration {
                let deleted=owner.query_one("DELETE FROM schema_migrations WHERE version=(SELECT max(version) FROM schema_migrations) RETURNING to_jsonb(schema_migrations)::text",&[]).await?;
                migration = Some(deleted.get::<_, String>(0));
            }
            if label == "named" {
                owner
                    .execute("DELETE FROM system_config WHERE key='assist.api_key'", &[])
                    .await?;
                owner.execute("INSERT INTO system_config(key,value) VALUES('assist.api_key','\"sk-test\"'::jsonb)", &[]).await?;
            }
            if b::handles(action) {
                b::seed(&owner, &a, action, label, b::Phase::After, &mut undo).await?;
            }

            if label == "db-failure" {
                let (alter,restore)=match action{
         "config-get"=>("ALTER TABLE system_config RENAME COLUMN encrypted TO fixture_hidden","ALTER TABLE system_config RENAME COLUMN fixture_hidden TO encrypted"),
         "backup-list"=>("ALTER TABLE backup_runs RENAME COLUMN manifest_timestamp TO fixture_hidden","ALTER TABLE backup_runs RENAME COLUMN fixture_hidden TO manifest_timestamp"),
         "backup-enqueue"=>("ALTER TABLE backup_runs ADD CONSTRAINT fixture_no_pending CHECK(status<>'pending') NOT VALID","ALTER TABLE backup_runs DROP CONSTRAINT fixture_no_pending"),
         "config-import"=>("ALTER TABLE system_config ADD CONSTRAINT fixture_no_write CHECK(key<>'deleted_items_purge_days') NOT VALID","ALTER TABLE system_config DROP CONSTRAINT fixture_no_write"),
         _=>return Err("unrecognized database failure".into()),
         };
                owner.batch_execute(alter).await?;
                undo.push(restore.to_owned());
            }
            let mut backups = db.listen("backup_run").await?;
            let mut changes = db.listen("config_changed").await?;
            let mut extras = vec![];
            if b::handles(action) {
                for channel in b::channels(action)
                    .iter()
                    .filter(|c| !matches!(**c, "admin:alert" | "backup_run" | "config_changed"))
                {
                    extras.push((channel.to_string(), db.listen(channel).await?));
                }
            }

            for index in 0..=usize::from(label == "repeat") {
                let again = index == 1;
                let svc = admin::Window::open(&db, &owner).await?;
                let mut state = system::State::load(&owner).await?;
                let before_b = if b::handles(action) {
                    Some(settings::Snapshot::read(&owner, &a, &b, action).await?)
                } else {
                    None
                };
                let prior = commands(&owner).await?;
                let reply = admin::Reply::read(send(body.clone()).await?).await?;
                let window = svc.collect().await?;
                let mut notify = vec![];
                for event in backups.drain(&owner).await? {
                    notify.push(json!({"channel":"backup_run","payload":event}));
                }
                for event in changes.drain(&owner).await? {
                    notify.push(json!({"channel":"config_changed","payload":serde_json::from_str::<Value>(&event)?}));
                }
                for (channel, listener) in &mut extras {
                    for event in listener.drain(&owner).await? {
                        notify.push(
                            json!({"channel":channel,"payload":serde_json::from_str::<Value>(&event)?}),
                        );
                    }
                }
                let mut expected = Effects::default();
                if let Some(before) = before_b {
                    verify_group(
                        &a,
                        &b,
                        action,
                        label,
                        &concrete,
                        key,
                        again,
                        &window,
                        &reply,
                        before,
                        &mut expected,
                        &mut state,
                    )
                    .await?;
                } else {
                    state
                        .verify(
                            action,
                            label,
                            &concrete,
                            key,
                            again,
                            &window,
                            &reply,
                            &mut expected,
                        )
                        .await?;
                }
                window.verify(&expected.audit, &expected.alerts)?;
                check::same(
                    "platform notifications",
                    &json!(expected.notify),
                    &json!(notify),
                )?;
                check::same(
                    "platform configuration and backup runs",
                    &state.json(),
                    &system::State::load(&owner).await?.json(),
                )?;
                let now = commands(&owner).await?;
                let mut added: Vec<_> = now
                    .iter()
                    .filter(|(k, _)| !prior.contains_key(*k))
                    .map(|(_, name)| name.as_str())
                    .collect();
                added.sort();
                expected.commands.sort();
                if added != expected.commands || now.len() != prior.len() + added.len() {
                    return Err(format!("expected {:?}, received {added:?}", expected.commands).into());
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
                return Err("invalid host metrics".into());
            }
            Ok::<_, BoxError>(())
        }
        .await;
        server.abort();
        let _ = server.await;
        response
    }
    .await;
    for statement in &undo {
        owner.batch_execute(statement).await?;
    }
    if let Some(record) = migration {
        owner.execute("INSERT INTO schema_migrations SELECT * FROM jsonb_populate_record(NULL::schema_migrations,$1::text::jsonb)",&[&record]).await?;
    }
    if is_config {
        owner
            .execute(
                "DELETE FROM system_config WHERE key LIKE 'plat1.%' OR key=ANY($1)",
                &[&touched],
            )
            .await?;
        let mut original = originals;
        for row in saved {
            original.push(serde_json::from_str(&row.get::<_, String>(0))?)
        }
        owner.execute("INSERT INTO system_config SELECT * FROM jsonb_populate_recordset(NULL::system_config,$1::text::jsonb)",&[&json!(original).to_string()]).await?;
    }
    owner.execute("DELETE FROM backup_runs", &[]).await?;
    if !old_runs.is_empty() {
        owner.execute("INSERT INTO backup_runs SELECT * FROM jsonb_populate_recordset(NULL::backup_runs,$1::text::jsonb)",&[&json!(old_runs).to_string()]).await?;
    }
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

#[derive(Default)]
struct Effects {
    audit: Vec<Value>,
    alerts: Vec<Value>,
    notify: Vec<Value>,
    commands: Vec<&'static str>,
}

impl Effects {
    fn denied(&mut self, path: &str, permission: &str) {
        self.audit.push(admin::denied(path, permission));
        self.commands.push("console.denied");
    }
}

async fn commands(owner: &Client) -> Result<std::collections::BTreeMap<String, String>, BoxError> {
    Ok(owner
        .query(
            "SELECT operation_id::text,command FROM rust_operation_receipts WHERE family='F08'",
            &[],
        )
        .await?
        .into_iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect())
}
fn record(path: &std::path::Path, value: &Value) -> Result<(), BoxError> {
    if std::env::var_os("GOFREE_VERIFY_GO").is_some() {
        let expected: Value = serde_json::from_slice(&std::fs::read(path)?)?;
        golden::compare(&expected, value)?;
        Ok(())
    } else {
        golden::record(path, value).map_err(Into::into)
    }
}

/// Wave 2.4 (#551) retired `blobs.ref_count` in V293. Normalize immutable
/// frozen-Go storage effects in memory without mutating golden JSON files.
pub(super) fn normalize_storage_v289_effects(action: &str, effects: &mut Value) {
    let Some(items) = effects.as_array_mut() else {
        return;
    };
    if action == "storage-reconcile" {
        for item in items {
            for phase in ["before", "after"] {
                if let Some(rows) = item.get_mut(phase).and_then(Value::as_array_mut) {
                    for row in rows {
                        if let Some(blobs) = row.get_mut("blobs").and_then(Value::as_array_mut) {
                            for b in blobs {
                                if let Some(obj) = b.as_object_mut() {
                                    obj.remove("count");
                                }
                            }
                        }
                    }
                }
            }
        }
    } else if action == "storage-dr-start" {
        for item in items {
            for phase in ["before", "after"] {
                if let Some(rows) = item.get_mut(phase).and_then(Value::as_array_mut) {
                    for row in rows {
                        if let Some(details) = row.get_mut("details").and_then(Value::as_array_mut)
                        {
                            details.retain(|d| d["issue"] != "refcount_drift");
                        }
                        if let Some(obj) = row.as_object_mut() {
                            if obj.contains_key("drift") {
                                obj.insert("drift".into(), json!(0));
                            }
                        }
                    }
                }
            }
        }
    }
}

pub mod jobs_storage;

fn request_data(action: &str, label: &str) -> b::Wire {
    if b::handles(action) {
        return b::wire(action, label);
    }
    let query = match (action, label) {
        ("config-import", "exported") => "?format=export".into(),
        ("config-import", "wrong-format") => "?format=bad".into(),
        ("config-list", "success") => "?prefix=plat1.".to_string(),
        ("config-list", "like") => "?prefix=plat1.s%25".to_string(),
        ("config-list", "none") => "?prefix=zzz.nothing.".to_string(),
        (_, "ignored-query") => "?limit=-1&q=%00&x=%zz".to_string(),
        _ => String::new(),
    };
    let body = match (action, label) {
        ("backup-enqueue", "bad-body") => r#"{"garbage":"#.into(),
        ("config-import", l) => {
            let same = |text: &str| text.to_string();
            let item = "{\"key\":\"deleted_items_purge_days\",\"value\":\"1\"}";
            match l {
                    "bad-json" => same("[{\"key\":"),
                    "not-array" => same("{\"a\":1}"),
                    "empty-body" => same(""),
                    "bare-item" => same("[5]"),
                    "missing-comma" => same("[{\"key\":\"worm_mode\",\"value\":\"1\"}{\"key\":\"b\"}]"),
                    "trailing-comma" => same("[{\"key\":\"\"},]"),
                    "unterminated" => same("[{\"key\":\"deleted_items_purge_days\",\"value\":\"2\"}"),
                    "disallowed" => same("[{\"key\":\"deleted_items_purge_days\",\"value\":\"1\"},{\"key\":\"plat1.string\",\"value\":\"2\"}]"),
                    "too-many" => format!("[{}]", vec![item; 513].join(",")),
                    "oversize" => format!("[{{\"key\":\"deleted_items_purge_days\",\"value\":\"1\",\"description\":\"{}\"}}]", "x".repeat(4 << 20)),

"nested"=>same(r#"[{"key":"worm_mode","value":"{\"a\":1,\"a\":2}"}]"#),
"unknown"=>same(r#"[{"key":"worm_mode","value":"1","typo":true}]"#),
"bad-description"=>same(r#"[{"key":"worm_mode","value":"1","description":5}]"#),
"bad-key"=>same(r#"[{"key":"","value":"1"}]"#),
"unexpected-tail"=>same(r#"[{"key":"worm_mode","value":"1"}]{}"#),
"exported"=>same(r#"[{"key":"deleted_items_purge_days","value":9007199254740993,"description":"d1"},{"key":"spam_purge_days","value":"007","description":"literal"},{"key":"plat1.string","value":"not writable","description":""},{"key":"smtp_retry_max","value":"[ENCRYPTED]","description":"hidden"}]"#),
"wrong-format"=>same(r#"[{"key":"spam_purge_days","value":"30"}]"#),
"redacted"=>same(r#"[{"key":"smtp_retry_max","value":"[ENCRYPTED]"}]"#),
"folded" => same("[{\"key\":\"worm_mode\",\"key\":\"worm_mode\",\"value\":\"1\",\"value\":\"2\"}]"),
                    "null-only" => same("[null]"),
                    "empty-array" => same("[]"),
                    "trailing-data" => same("[] garbage"),
                    "description-null" => same("[{\"key\":\"spam_purge_days\",\"value\":\"7\",\"description\":null}]"),
                    "success"|"repeat"|"scoped"|"db-failure"=>same(r#"[{"key":"deleted_items_purge_days","value":"30","description":"d1"},{"key":"spam_purge_days","value":"\"abc\""},{"key":"smtp_retry_max","value":"[ENCRYPTED]"}]"#),
_ => same("[{\"key\":\"deleted_items_purge_days\",\"value\":\"30\",\"description\":\"d1\"},{\"key\":\"spam_purge_days\",\"value\":\"\\\"abc\\\"\"},{\"key\":\"\",\"value\":\"x\"},null,{\"key\":\"smtp_retry_max\",\"value\":\"[ENCRYPTED]\"},{\"key\":\"greylist_duration\",\"value\":5},{\"key\":\"dkim_selector\",\"value\":\"not json\"},{\"key\":\"worm_mode\",\"value\":\"1\",\"description\":5}]"),
                }
        }
        ("config-set", l) => {
            let same = |text: &str| text.to_string();
            match l {
                "bad-json" => same("{\"value\":"),
                "array-body" => same("[1]"),
                "bad-bool" => same("{\"value\":\"maybe\"}"),
                "no-bool" => same("{\"value\":5}"),

                "unknown" => same(r#"{"value":7,"unexpected":false}"#),
                "duplicate" => same(r#"{"value":{"n":1,"n":2}}"#),
                "missing-required" => same(r#"{"Value":42}"#),
                "out-of-range" => same(r#"{"value":1e999}"#),
                "large" => same(r#"{"value":9007199254740993}"#),
                "no-value" => same("{}"),
                "null-value" => same("{\"value\":null,\"encrypted\":null}"),
                "encrypted" => same("{\"value\":\"x\",\"encrypted\":true}"),
                "bool-upper" => same("{\"value\":\"TRUE\"}"),
                "bool-json" => same("{\"value\":false}"),
                "folded" => {
                    same("{\"VALUE\":{\"b\":2,\"a\":[1,2]},\"Encrypted\":false,\"x\":1} trailing")
                }
                "oversize" => format!("{{\"value\":\"{}\"}}", "x".repeat(1 << 20)),
                "typed-encrypted" => same("{\"value\":1,\"encrypted\":\"yes\"}"),
                _ => same("{\"value\":30}"),
            }
        }
        _ => String::new(),
    };
    let key = match (action, label) {
        ("config-get", "success") => "plat1.nested",
        ("config-get", "large") => "plat1.large",
        ("config-get", "string") => "plat1.string",
        ("config-get", "number") => "plat1.big",
        ("config-get", "secret") => "plat1.secret",
        ("config-get", "suffix") => "plat1.flag_enc",
        ("config-get", "named") => "assist.api_key",
        ("config-get", "null") => "plat1.null",
        ("config-get", "missing") => "plat1.absent",
        ("config-get", _) => "plat1.string",
        ("config-set", "not-writable") => "plat1.string",
        ("config-set", "bool-upper" | "bool-json" | "bad-bool" | "no-bool") => {
            "worm_legal_hold_enabled"
        }
        ("config-set", "overwrite") => "spam_purge_days",
        ("config-set", _) => "deleted_items_purge_days",
        _ => "",
    };

    b::Wire {
        query,
        body,
        key: key.to_owned(),
        headers: vec![],
    }
}
