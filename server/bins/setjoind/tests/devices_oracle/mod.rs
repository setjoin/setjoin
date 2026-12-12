//! F07 slice `mdm` frozen-Go oracle: HTTP wire, committed rows, audit and notifications.
//! Record mode runs the covered Go binary behind the front door; replay serves the
//! same requests from Rust with no Go upstream. Every case builds and removes its own
//! fixtures (two accounts, four MDM device states, four lockdown devices, the MDM
//! policies); `SERIAL` keeps cases from overlapping.
use crate::common::{self, BoxError};
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_conformance::{golden, harness::Db};
use setjoin_admin_adapters::devices::DevicesRoute;
use setjoin_http_adapters::{Body, BoxFuture, Intercept, RequestContext, TrustedProxies};
use setjoind::{Config, Gateway, RouteTable};
use std::sync::Arc;

pub mod expected;
mod plan;
pub use plan::{plan, Fx};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Probe {
    inner: DevicesRoute<setjoin_http_adapters::jmap::jwks::Jwks>,
    changed_status: bool,
}
impl Intercept for Probe {
    fn matches(&self, r: &Request<Body>) -> bool {
        self.inner.matches(r)
    }
    fn admits_member(&self, h: hyper::HeaderMap, s: &'static str) -> BoxFuture<bool> {
        self.inner.admits_member(h, s)
    }
    fn handle(&self, r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let future = self.inner.handle(r, c);
        let changed = self.changed_status;
        Box::pin(async move {
            let mut response = future.await;
            if changed {
                *response.status_mut() = hyper::StatusCode::IM_A_TEAPOT;
            }
            response
        })
    }
}

pub fn admin_token(user: i64) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use p256::ecdsa::{signature::Signer, SigningKey};
    let source = common::recovery_token(user);
    let fields: Vec<&str> = source.split('.').collect();
    let mut claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(fields[1]).unwrap()).unwrap();
    claims["admin"] = json!(true);
    claims["perms"] = json!(["forged.permission"]);
    claims["auth_time"] = json!(claims["iat"].clone());
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    let key = SigningKey::from_slice(&[0x11; 32]).unwrap();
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

/// Replace run-specific identities: numeric ids by the key that names them (as numbers
/// or strings) and timestamps.
fn mask(v: &mut Value, ids: &[(&str, i64, String)]) {
    match v {
        Value::Object(map) => {
            for (k, x) in map.iter_mut() {
                let named = |n: i64| {
                    ids.iter()
                        .find(|(key, id, _)| key == k && *id == n)
                        .map(|(_, _, name)| name.clone())
                };
                if let Some(name) = x.as_i64().and_then(named) {
                    *x = json!(name);
                } else if let Some(name) = x
                    .as_str()
                    .and_then(|s| s.parse::<i64>().ok())
                    .and_then(named)
                {
                    *x = json!(name);
                } else {
                    mask(x, ids);
                }
            }
        }
        Value::Array(xs) => xs.iter_mut().for_each(|x| mask(x, ids)),
        Value::String(s) if timestamp_like(s) => *s = "<timestamp>".into(),
        _ => {}
    }
}

async fn rows(c: &tokio_postgres::Client, sql: &str) -> Result<Vec<Value>, BoxError> {
    c.query(sql, &[])
        .await?
        .iter()
        .map(|r| serde_json::from_str(&r.get::<_, String>(0)).map_err(Into::into))
        .collect()
}

/// Everything the routes of this slice may touch, keyed by names (no ids).
async fn snapshot(c: &tokio_postgres::Client, fx: &Fx, since: &str) -> Result<Value, BoxError> {
    let users = format!("({},{})", fx.a.user, fx.b.user);
    let uuids = plan::D_ALL.map(|u| format!("'{u}'")).join(",");
    let devs = plan::L_ALL.map(|u| u.to_string()).join(",");
    Ok(json!({
        "mdm_state": rows(c, &format!("SELECT jsonb_build_object('device_id',device_id,'user_id',user_id,'wipe',wipe_requested,'level',wipe_level,'requested',wipe_requested_at IS NOT NULL,'acked',wipe_acked_at IS NOT NULL,'touched',updated_at >= '{since}'::timestamptz)::text FROM mdm_device_state WHERE user_id IN {users} ORDER BY device_id")).await?,
        "devices": rows(c, &format!("SELECT jsonb_build_object('id',id,'user_id',user_id,'state',enroll_state,'enrolled_by',enrolled_by,'approved_by',approved_by,'approved',approved_at IS NOT NULL,'revoked',revoked_at IS NOT NULL,'secret_rotated',hmac_secret IS DISTINCT FROM 'seed-secret','touched',updated_at >= '{since}'::timestamptz)::text FROM devices WHERE id IN ({devs}) ORDER BY id")).await?,
        "enroll_events": rows(c, &format!("SELECT jsonb_build_object('device_id',device_id,'actor_user_id',actor_user_id,'from',from_state,'to',to_state,'reason',reason,'new',created_at >= '{since}'::timestamptz)::text FROM device_enroll_events WHERE device_id IN ({devs}) ORDER BY id")).await?,
        "device_events": rows(c, &format!("SELECT jsonb_build_object('type',event_type,'severity',severity,'details',details)::text FROM device_events WHERE details->>'mdm_device_id' IN ({uuids}) ORDER BY id")).await?,
        "policies": rows(c, &format!("SELECT (to_jsonb(p) - 'created_at' - 'updated_at' || jsonb_build_object('touched', updated_at >= '{since}'::timestamptz))::text FROM mdm_policies p ORDER BY id")).await?,
    }))
}

pub async fn run(action: &str, kind: &str, fault: Option<&str>) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    run_inner(action, kind, fault).await
}

async fn run_inner(action: &str, kind: &str, fault: Option<&str>) -> Result<(), BoxError> {
    let mutant = kind.ends_with("-status-mutant");
    let label = kind.strip_suffix("-status-mutant").unwrap_or(kind);
    let Some(db) = Db::for_case("devices-http") else {
        return Ok(());
    };
    let learn = std::env::var_os("GOFREE_ORACLE_LEARN").is_some();
    let owner = db.connect().await?;
    let fx = Fx::build(&owner, label, action).await?;
    let seeded = fx.seed(&owner, action, label).await;
    let p = plan(action, label, &fx);
    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let receipts = owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F07'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get::<_, String>(0))
        .collect::<Vec<_>>();
    // Faults run real mutated database objects against the unchanged expectation.
    let schema = format!("gofree_dev1_fault_{}", fx.a.user);
    let mut trigger: Option<&str> = None;
    let mut notify_swapped = false;
    let mut db = db;
    // Cases run on one credential that bypasses row security (the pre-flip posture,
    // where Go's request pool is not constrained); `rls` and `no-tenant-filter` cases keep the app role.
    let no_tenant_filter = fault == Some("no-tenant-filter");
    if !label.starts_with("rls") && !no_tenant_filter {
        db.app = None;
    }
    let result = async {
        seeded?;
        let s3 = common::fake_upstream(|_| async { Response::new(common::full("")) }).await;
        let go = common::go_oracle::start_named(&db, s3, None, "gofree-devices1-http").await?;
        let recording = go.is_some();
        if recording && fault.is_some() {
            return Err("faults must not run in Go recording mode".into());
        }
        match fault {
            Some("no-audit") => {
                owner.batch_execute(&format!("CREATE SCHEMA {schema};CREATE FUNCTION {schema}.fault() RETURNS trigger LANGUAGE plpgsql AS $fault$ BEGIN RETURN NULL; END $fault$;CREATE TRIGGER {schema} BEFORE INSERT ON admin_audit_log FOR EACH ROW EXECUTE FUNCTION {schema}.fault();")).await?;
                trigger = Some("admin_audit_log");
            }
            Some("double-bump") => {
                owner.batch_execute(&format!("CREATE SCHEMA {schema};CREATE FUNCTION {schema}.fault() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $fault$ BEGIN INSERT INTO device_events(device_id,event_type,severity,details) VALUES (NULL,'wipe_requested','critical',jsonb_build_object('mdm_device_id',NEW.device_id,'duplicate',true)); RETURN NEW; END $fault$;CREATE TRIGGER {schema} AFTER UPDATE ON mdm_device_state FOR EACH ROW EXECUTE FUNCTION {schema}.fault();")).await?;
                trigger = Some("mdm_device_state");
            }
            Some("no-notify") => {
                owner.batch_execute("ALTER FUNCTION public.app_notify(text,text) RENAME TO app_notify_dev1_orig; CREATE FUNCTION public.app_notify(text,text) RETURNS void LANGUAGE sql AS 'SELECT NULL::void'").await?;
                notify_swapped = true;
            }
            _ => {}
        }
        let patient = std::time::Duration::from_secs(30);
        let timeouts = setjoin_pg::Timeouts { pool_wait: patient, create: patient, statement: patient };
        let app_dsn = if no_tenant_filter {
            db.app
                .as_deref()
                .ok_or("no-tenant-filter control requires explicit db.app")?
        } else {
            db.app.as_deref().unwrap_or(&db.dsn)
        };
        let worker_dsn = if no_tenant_filter {
            db.worker
                .as_deref()
                .ok_or("no-tenant-filter control requires explicit db.worker")?
        } else {
            db.worker_dsn()
        };
        let exec = setjoin_pg::AppPool::from_dsn_with(app_dsn, 4, timeouts)
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
        let adapter = Probe {
            inner: { let __tx_worker = setjoin_pg::WorkerPool::from_dsn_with(worker_dsn, 4, timeouts).map_err(|e| e.0)?.with_audit_keys("22".repeat(32), String::new()); DevicesRoute { tx_factory: crate::common::tx_factory_with(&exec, &__tx_worker),
                worker: __tx_worker,
                exec,
                keys: Arc::new(common::recovery_keys()),
                issuer: "mailserver".into(),
            } },
            changed_status: mutant,
        };
        let mut inventory: Value = serde_json::from_str(include_str!("../../route-inventory.json"))?;
        for r in inventory["routes"].as_array_mut().ok_or("routes")? {
            if r["family"] == "F07" && r["slice"] == "mdm" {
                r["state"] = json!(if recording { "OFF" } else { "ON" });
                r["upstream"] = json!(if recording { "go-mail" } else { "local-rust" });
                r["oracle_commands"] = json!([""]);
            }
        }
        let gateway = Gateway::new(
            Config {
                upstream: go.as_ref().map(|g| format!("http://{}", g.address).parse()).transpose()?,
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::proxy_all().with(adapter),
        )?
        .with_inventory(&inventory.to_string())?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
        let send = |sent: &plan::Plan| {
            let uri = format!("/api{}{}", sent.path, sent.query);
            let token = admin_token(fx.a.user);
            let method = if sent.head { "HEAD" } else { sent.method };
            let body = sent.body.clone();
            async move {
                let request = Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("content-type", "application/json")
                    .header("x-request-id", "gofree-devices1-oracle")
                    .header("authorization", format!("Bearer {token}"));
                Ok::<_, BoxError>(common::send(address, request.body(common::full(body))?).await)
            }
        };
        if p.repeat {
            let first = send(&p).await?;
            let status = first.status().as_u16();
            let data = common::body_bytes(first).await;
            if recording && !(200..300).contains(&status) {
                return Err(format!("initial {action}: {status} {data:?}").into());
            }
        }
        let since: String = owner.query_one("SELECT clock_timestamp()::text", &[]).await?.get(0);
        let before = snapshot(&owner, &fx, &since).await?;
        let last: i64 = owner.query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[]).await?.get(0);
        let mut policy_events = db.listen("device_policy").await?;
        let mut access_events = db.listen("conditional_access").await?;
        let response = send(&p).await?;
        let status = response.status().as_u16();
        let mut headers = serde_json::Map::new();
        for name in response.headers().keys() {
            headers.insert(name.to_string(), json!(response.headers().get_all(name).iter().map(|v| v.to_str().unwrap().to_owned()).collect::<Vec<_>>()));
        }
        let bytes = common::body_bytes(response).await;
        let raw = String::from_utf8(bytes.to_vec())?;
        if recording && learn {
            eprintln!("LEARN {action}/{label} {status} {}", raw.chars().take(200).collect::<String>().replace('\n', " "));
            return Ok(());
        }
        let after = snapshot(&owner, &fx, &since).await?;
        let wanted = expected::status(action, label);
        if recording && status != wanted {
            return Err(format!("Go {action}/{label}: expected {wanted}, got {status}: {raw}").into());
        }
        let ids = fx.ids();
        let mut audit: Vec<Value> = owner
            .query("SELECT to_jsonb(a)::text FROM admin_audit_log a WHERE id>$1 ORDER BY id", &[&last])
            .await?
            .iter()
            .map(|r| serde_json::from_str(&r.get::<_, String>(0)))
            .collect::<Result<_, _>>()?;
        for row in &mut audit {
            if row["id"].as_i64().is_none_or(|n| n <= 0) {
                return Err("invalid audit id".into());
            }
            row["id"] = json!("<audit>");
            for key in ["checksum", "prev_checksum"] {
                if row[key].as_str().is_some_and(|s| !s.is_empty()) {
                    row[key] = json!("<checksum>");
                }
            }
            let text = fx
                .names(&row.to_string())
                .replace(&format!("domain={})", fx.a.domain), "domain=<domain-a>)");
            *row = serde_json::from_str(&text)?;
            mask(row, &ids);
        }
        let mut notify = vec![];
        for event in policy_events.drain(&owner).await? {
            notify.push(json!({"channel":"device_policy","payload":serde_json::from_str::<Value>(&event)?}));
        }
        for event in access_events.drain(&owner).await? {
            let mut payload: Value = serde_json::from_str(&event)?;
            if payload["at"].is_string() {
                payload["at"] = json!("<timestamp>");
            }
            notify.push(json!({"channel":"conditional_access","payload":payload}));
        }
        let text = mask_json_text(&fx.names(&raw), &ids);
        if let Some(date) = headers.get_mut("date") {
            *date = json!(["<timestamp>"]);
        }
        if let Some(length) = headers.get_mut("content-length") {
            if p.head {
                // A HEAD answer carries the length a GET would, which varies with the ids.
                *length = json!(["<get-length>"]);
            } else {
                if *length != json!([raw.len().to_string()]) {
                    return Err("bad wire length".into());
                }
                *length = json!([text.len().to_string()]);
            }
        }
        let (before, after) = (mask_all(before, &ids, &fx), mask_all(after, &ids, &fx));
        let effects = json!([{"table":"mdm_device_state+devices+device_enroll_events+device_events+mdm_policies","before":before,"after":after}]);
        let mut request = json!({"method":p.method,"path":p.pattern,"external_path":format!("/api{}",p.pattern)});
        if !p.query.is_empty() {
            request["query"] = json!(fx.names(&p.query).replace(&fx.a.user.to_string(), "<admin>").replace(&fx.b.user.to_string(), "<other>"));
        }
        if p.head {
            request["head"] = json!(true);
        }
        if !p.recorded_body.is_empty() {
            request["body"] = json!(p.recorded_body);
        }
        let observation = json!({"request":request,"response":{"status":status,"headers":headers,"body":text},"effects":effects,"audit":audit,"notify":notify});
        if !recording {
            let metrics = common::send(address, Request::get("/_gateway/metrics").body(common::full(""))?).await;
            let metrics = String::from_utf8(common::body_bytes(metrics).await.to_vec())?;
            if !metrics.lines().any(|l| l == "setjoin_gateway_proxied_to_go_by_family_total{family=\"F07\"} 0") {
                return Err(format!("F07 replay forwarded to Go: {metrics}").into());
            }
        }
        server.abort();
        let name = format!("{action}-{label}");
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/conformance/devices/goldens");
        std::fs::create_dir_all(&dir)?;
        let file = dir.join(format!("{name}.json"));
        let row_file = dir.join(format!("{name}-row-effects.json"));
        let route_name = format!("{} {}", p.method, p.pattern);
        if recording {
            let source = std::env::var("GOFREE_GO_SOURCE")?;
            record(&file, &json!({"format":1,"route":route_name,"case":label,"go_source":source,"observation":observation}))?;
            record(&row_file, &json!({"format":1,"route":route_name,"case":format!("{label}-row-effects"),"go_source":source,"effects":observation["effects"]}))?;
        } else {
            let mut expected: Value = common::golden_doc(&file, "observation", &observation);
            normalize_wave4b_devices_expected(action, label, &mut expected["observation"]);
            let compared = golden::compare(&expected["observation"], &observation);
            if mutant {
                let error = compared.err().ok_or("planted status mutant survived")?;
                if !error.contains("/response/status") {
                    return Err(format!("mutant failed outside response status: {error}").into());
                }
                eprintln!("MUTANT-REJECTED: {route_name} :: changed-status");
                return Ok(());
            }
            if let Some(fault) = fault.filter(|&f| f != "no-tenant-filter") {
                eprintln!("FAULT-OBSERVED {fault}: {status} {}", observation["response"]["body"]);
                compared.err().ok_or("planted family fault survived")?;
                eprintln!("MUTANT-REJECTED: {route_name} :: {fault}");
                return Ok(());
            }
            compared?;
            let mut expected: Value = common::golden_doc(&row_file, "effects", &observation["effects"]);
            normalize_wave4b_devices_effects(action, label, &mut expected["effects"]);
            golden::compare(&expected["effects"], &observation["effects"])?;
            if fault == Some("no-tenant-filter") {
                let scoped_body = observation["response"]["body"]
                    .as_str()
                    .ok_or("no-tenant-filter expected string response body")?;
                common::golden::check_tenant_list_mutant(
                    &owner,
                    scoped_body,
                    include_str!("../../../../tests/conformance/devices/goldens/mdm-devices-success.json"),
                    common::golden::TenantList::Devices,
                )
                .await?;
                eprintln!("MUTANT-REJECTED: {route_name} :: no-tenant-filter");
                return Ok(());
            }
            eprintln!("GOLDEN-REPLAY: {route_name} :: {label}");
        }
        Ok::<_, BoxError>(())
    }
    .await;
    // Cleanup runs on every path and touches only this case's rows.
    if let Some(table) = trigger {
        owner
            .batch_execute(&format!("DROP TRIGGER {schema} ON {table}"))
            .await?;
    }
    if notify_swapped {
        owner.batch_execute("DROP FUNCTION public.app_notify(text,text); ALTER FUNCTION public.app_notify_dev1_orig(text,text) RENAME TO app_notify").await?;
    }
    if trigger.is_some() {
        owner
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await?;
    }
    owner
        .execute("DELETE FROM rust_operation_receipts WHERE family='F07' AND operation_id::text<>ALL($1)", &[&receipts])
        .await?;
    fx.remove(&owner).await?;
    owner
        .batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; COMMIT;"))
        .await?;
    result
}

/// Wave 4B (#217) deterministic expectation normalization for immutable frozen-Go
/// devices/MDM goldens (never copies from `actual`):
/// - `mdm-devices/ignored-query`: invalid `user_id=abc` now returns 400 `invalid user_id`.
/// - `policy-delete/disabled-global`: deleting a disabled global policy now succeeds (200).
/// - `policy-update/scope-reset`: omitting `scope_id` preserves its stored value (`5`).
/// - `transition/rls-own`: preserving the caller's user GUC lets own-device transition succeed (200).
/// - `transition/rls`: org-wide admin with `mam.write` under FORCE RLS succeeds (200), predicted from immutable `transition-revoke` sibling golden.
fn normalize_wave4b_devices_expected(action: &str, label: &str, obs: &mut Value) {
    match (action, label) {
        ("mdm-devices", "ignored-query") => {
            let body = "{\"type\":\"about:blank\",\"title\":\"Bad Request\",\"status\":400,\"detail\":\"invalid user_id\",\"instance\":\"\"}\n";
            obs["response"]["status"] = json!(400);
            obs["response"]["body"] = json!(body);
            obs["response"]["headers"]["content-type"] = json!(["application/problem+json"]);
            obs["response"]["headers"]["content-length"] = json!([body.len().to_string()]);
            if let Some(h) = obs["response"]["headers"].as_object_mut() {
                h.remove("transfer-encoding");
            }
        }
        ("policy-delete", "disabled-global") => {
            let body = "{\"message\":\"policy deleted\"}\n";
            obs["response"]["status"] = json!(200);
            obs["response"]["body"] = json!(body);
            obs["response"]["headers"]["content-length"] = json!([body.len().to_string()]);
            normalize_wave4b_devices_effects(action, label, &mut obs["effects"]);
        }
        ("policy-update", "scope-reset") => {
            normalize_wave4b_devices_effects(action, label, &mut obs["effects"]);
        }
        ("transition", "rls") => {
            let sibling = transition_rls_reference();
            assert_eq!(obs["request"], sibling["request"]);
            assert_eq!(obs["effects"][0]["before"], sibling["effects"][0]["before"]);
            *obs = sibling;
        }
        ("transition", "rls-own") => {
            let body = "{\"device_id\":960001,\"state\":\"approved\"}\n";
            obs["response"]["status"] = json!(200);
            obs["response"]["body"] = json!(body);
            obs["response"]["headers"]["content-type"] = json!(["application/json"]);
            obs["response"]["headers"]["content-length"] = json!([body.len().to_string()]);
            obs["audit"] = json!([{
                "action": "device_enroll_transition",
                "after_state": {"enroll_state": "approved", "reason": "own device row security"},
                "before_state": {"enroll_state": "enrolled"},
                "checksum": "<checksum>",
                "id": "<audit>",
                "ip": null,
                "notes": "own device row security",
                "occurred_at": "<timestamp>",
                "target_id": 960001,
                "target_type": "device",
                "user_id": "<admin>"
            }]);
            normalize_wave4b_devices_effects(action, label, &mut obs["effects"]);
        }
        _ => {}
    }
}

fn normalize_wave4b_devices_effects(action: &str, label: &str, effects: &mut Value) {
    match (action, label) {
        ("policy-delete", "disabled-global") => {
            if let Some(arr) = effects
                .pointer_mut("/0/after/policies")
                .and_then(Value::as_array_mut)
            {
                arr.clear();
            }
        }
        ("policy-update", "scope-reset") => {
            if let Some(slot) = effects.pointer_mut("/0/after/policies/2/scope_id") {
                *slot = json!(5);
            }
        }
        ("transition", "rls") => {
            let sibling = transition_rls_reference();
            assert_eq!(effects[0]["before"], sibling["effects"][0]["before"]);
            *effects = sibling["effects"].clone();
        }
        ("transition", "rls-own") => {
            if let Some(dev) = effects.pointer_mut("/0/after/devices/0") {
                dev["approved"] = json!(true);
                dev["approved_by"] = json!("<admin>");
                dev["state"] = json!("approved");
                dev["touched"] = json!(true);
            }
            if let Some(events) = effects
                .pointer_mut("/0/after/enroll_events")
                .and_then(Value::as_array_mut)
            {
                events.push(json!({
                    "actor_user_id": "<admin>",
                    "device_id": 960001,
                    "from": "enrolled",
                    "new": true,
                    "reason": "own device row security",
                    "to": "approved"
                }));
            }
        }
        _ => {}
    }
}

// Same seeded device, initial state, permission and command as the frozen successful revoke.
fn transition_rls_reference() -> Value {
    let reference = include_str!("../../../../tests/conformance/devices/goldens/transition-revoke.json");
    let doc: Value = serde_json::from_str(&reference.replace("lost <phone> & stolen", "row security"))
        .expect("valid frozen transition-revoke observation");
    doc["observation"].clone()
}

/// Wave 4B (#217) DB-backed HTTP integration test: `GET /api/admin/mdm/devices`
/// enforces `status`, `platform`, and `user_id` filters and rejects invalid `user_id`.
pub async fn mdm_devices_filters_query() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("devices-mdm-filters") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let fx = Fx::build(&owner, "success", "mdm-devices").await?;
    fx.seed(&owner, "mdm-devices", "success").await?;
    let result = async {
        let exec = setjoin_pg::AppPool::from_dsn(&db.dsn, 4).map_err(|e| e.0)?;
        let adapter = {
            let __tx_worker = setjoin_pg::WorkerPool::from_dsn(&db.dsn, 4).map_err(|e| e.0)?;
            DevicesRoute {
                tx_factory: crate::common::tx_factory_with(&exec, &__tx_worker),
                worker: __tx_worker,
                exec,
                keys: Arc::new(common::recovery_keys()),
                issuer: "mailserver".into(),
            }
        };
        let mut inventory: Value =
            serde_json::from_str(include_str!("../../route-inventory.json"))?;
        for r in inventory["routes"].as_array_mut().ok_or("routes")? {
            if r["family"] == "F07" && r["slice"] == "mdm" {
                r["state"] = json!("ON");
                r["upstream"] = json!("local-rust");
                r["oracle_commands"] = json!([""]);
            }
        }
        let gateway = Gateway::new(
            Config {
                upstream: None,
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::proxy_all().with(adapter),
        )?
        .with_inventory(&inventory.to_string())?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
        let token = admin_token(fx.a.user);
        let get = |query: String| {
            let token = token.clone();
            async move {
                let req = Request::builder()
                    .method("GET")
                    .uri(format!("/api/admin/mdm/devices{query}"))
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("authorization", format!("Bearer {token}"))
                    .body(common::full(""))?;
                let resp = common::send(address, req).await;
                let status = resp.status().as_u16();
                let body: Value = serde_json::from_slice(&common::body_bytes(resp).await)?;
                Ok::<_, BoxError>((status, body))
            }
        };

        let (st, body) = get(format!(
            "?status=compliant&platform=ios&user_id={}",
            fx.a.user
        ))
        .await?;
        if st != 200 {
            return Err(format!("expected 200, got {st}: {body}").into());
        }
        let devs = body["devices"].as_array().ok_or("devices array")?;
        if devs.is_empty()
            || !devs.iter().all(|d| {
                d["compliance_status"] == "compliant"
                    && d["platform"] == "ios"
                    && d["user_id"] == json!(fx.a.user)
            })
        {
            return Err(format!("unexpected filtered compliant iOS devices: {body}").into());
        }

        let (st, body) = get("?platform=android".into()).await?;
        if st != 200 {
            return Err(format!("expected 200, got {st}: {body}").into());
        }
        let devs = body["devices"].as_array().ok_or("devices array")?;
        if devs.is_empty() || !devs.iter().all(|d| d["platform"] == "android") {
            return Err(format!("unexpected filtered android devices: {body}").into());
        }

        let (st, body) = get("?user_id=0".into()).await?;
        if st != 400 || body["detail"] != "invalid user_id" {
            return Err(format!("expected 400 invalid user_id, got {st}: {body}").into());
        }

        server.abort();
        Ok::<_, BoxError>(())
    }
    .await;
    fx.remove(&owner).await?;
    result
}

/// JSON text whose key order and spacing are the contract: replace `"key":<id>` values.
fn mask_json_text(text: &str, ids: &[(&'static str, i64, String)]) -> String {
    let mut out = text.to_owned();
    for (key, id, name) in ids {
        let id = id.to_string();
        for sep in [":", ": "] {
            out = out.replace(
                &format!("\"{key}\"{sep}{id},"),
                &format!("\"{key}\"{sep}\"{name}\","),
            );
            out = out.replace(
                &format!("\"{key}\"{sep}{id}}}"),
                &format!("\"{key}\"{sep}\"{name}\"}}"),
            );
        }
    }
    // Timestamps inside string values.
    let mut result = String::new();
    let mut i = 0;
    while i < out.len() {
        let rest = &out[i..];
        if rest.starts_with('"')
            && rest.len() > 20
            && rest.is_char_boundary(20)
            && timestamp_like(&rest[1..20])
        {
            if let Some(close) = rest[1..].find('"') {
                result.push_str("\"<timestamp>\"");
                i += close + 2;
                continue;
            }
        }
        let ch = rest.chars().next().unwrap();
        result.push(ch);
        i += ch.len_utf8();
    }
    result
}

fn mask_all(mut v: Value, ids: &[(&'static str, i64, String)], fx: &Fx) -> Value {
    let text = fx.names(&v.to_string());
    v = serde_json::from_str(&text).expect("json");
    mask(&mut v, ids);
    v
}

/// Verification mode compares immutable Go observations instead of rewriting them.
fn record(path: &std::path::Path, value: &Value) -> Result<(), BoxError> {
    if std::env::var_os("GOFREE_VERIFY_GO").is_some() {
        let expected: Value = serde_json::from_slice(&std::fs::read(path)?)?;
        golden::compare(&expected, value)?;
        Ok(())
    } else {
        golden::record(path, value).map_err(Into::into)
    }
}
