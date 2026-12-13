//! MAM policy, device evidence, scope checks and commit outcomes.
use crate::admin_cases as admin;
use crate::common::{self, BoxError};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_admin_adapters::devices::DevicesRoute;
use setjoin_conformance::{check, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::sync::Arc;

pub mod expected;
mod plan;
pub use plan::{plan, Fx};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[path = "../common/drive_commit.rs"]
mod commit_wire;
struct CutTask(tokio::task::JoinHandle<std::io::Result<commit_wire::CommitCut>>);
impl Drop for CutTask {
    fn drop(&mut self) {
        self.0.abort();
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
    Ok(json!({
        "policies": rows(c, &format!("SELECT jsonb_build_object('device_id',device_id,'policy_key',policy_key,'policy_value',policy_value,'touched',updated_at >= '{since}'::timestamptz)::text FROM device_policy ORDER BY device_id NULLS FIRST,policy_key,id")).await?,
        "groups": rows(c, &format!("SELECT jsonb_build_object('group_type',group_type,'group_id',group_id,'policy_key',policy_key,'policy_value',policy_value,'touched',updated_at >= '{since}'::timestamptz)::text FROM device_policy_groups ORDER BY group_type,group_id,policy_key")).await?,
        "events": rows(c, &format!("SELECT jsonb_build_object('device_id',device_id,'type',event_type,'severity',severity,'details',details)::text FROM device_events WHERE device_id IN (SELECT id FROM devices WHERE user_id IN {users}) ORDER BY id")).await?,
    }))
}

/// Compare each returned timestamp with a separately queried fixture column.
async fn time(db: &tokio_postgres::Client, sql: &str, id: i64) -> Result<String, BoxError> {
    let raw: String = db.query_one(sql, &[&id]).await?.get(0);
    Ok(raw.parse::<jiff::Timestamp>()?.to_string())
}

async fn read_body(
    db: &tokio_postgres::Client,
    fx: &Fx,
    action: &str,
    label: &str,
) -> Result<Value, BoxError> {
    match action {
        "policies" if label == "empty" => Ok(json!({"global":null,"groups":null})),
        "policies" => {
            let global = time(
                db,
                "SELECT to_jsonb(updated_at)#>>'{}' FROM device_policy WHERE id=$1",
                981001,
            )
            .await?;
            let group = time(
                db,
                "SELECT to_jsonb(updated_at)#>>'{}' FROM device_policy_groups WHERE id=$1",
                982001,
            )
            .await?;
            Ok(
                json!({"global":[{"id":981001,"policy_key":"require_pin","policy_value":"true","updated_at":global}],
         "groups":[{"id":982001,"group_type":"role","group_id":5,"policy_key":"pin_length","policy_value":"6","updated_at":group}]}),
            )
        }
        "devices" => {
            let mut list = vec![];
            if label != "empty" {
                for (id, user, platform, name, os, app, compliance, wipe) in [
                    (
                        983001,
                        fx.a.user,
                        "ios",
                        "Own <phone> & device",
                        "17.2",
                        "2.1",
                        "compliant",
                        false,
                    ),
                    (
                        983002,
                        fx.b.user,
                        "android",
                        "Other phone",
                        "14",
                        "2.0",
                        "non_compliant",
                        true,
                    ),
                    (983003, fx.a.user, "unknown", "", "", "", "unknown", false),
                    (983004, fx.a.user, "unknown", "", "", "", "unknown", false),
                ] {
                    if matches!(label, "foreign" | "rls-scoped") && user == fx.b.user {
                        continue;
                    }
                    let (checked, created) = if id < 983003 {
                        let by_user="SELECT to_jsonb(last_checkin_at)#>>'{}',to_jsonb(created_at)#>>'{}' FROM mdm_device_state WHERE user_id=$1";
                        let row = db.query_one(by_user, &[&user]).await?;
                        (
                            row.get::<_, String>(0)
                                .parse::<jiff::Timestamp>()?
                                .to_string(),
                            row.get::<_, String>(1)
                                .parse::<jiff::Timestamp>()?
                                .to_string(),
                        )
                    } else {
                        (time(db,"SELECT to_jsonb(last_seen)#>>'{}' FROM device_registry WHERE id=$1",id).await?,
             time(db,"SELECT to_jsonb(first_seen)#>>'{}' FROM device_registry WHERE id=$1",id).await?)
                    };
                    list.push(json!({"id":id,"user_id":user,"platform":platform,"device_name":name,"os_version":os,"app_version":app,"compliance_status":compliance,"last_checkin_at":checked,"created_at":created,"wipe_requested":wipe}));
                }
            }
            Ok(json!({"devices":list,"total":list.len()}))
        }
        "events" => {
            let mut events = Vec::new();
            if !matches!(
                label,
                "scope-error" | "registry-only" | "no-fingerprint" | "no-events"
            ) {
                let times=db.query("SELECT to_jsonb(occurred_at)#>>'{}' FROM device_events WHERE device_id=984001 ORDER BY occurred_at DESC",&[]).await?;
                let mut stamps = times.iter().map(|r| {
                    r.get::<_, String>(0)
                        .parse::<jiff::Timestamp>()
                        .map(|t| t.to_string())
                });
                if label == "numeric-details" {
                    let at = stamps.next().ok_or("numeric event")??;
                    let details: Value = serde_json::from_str(
                        r#"{"big":9007199254740993,"decimal":1.23456789012345678901234567,"fixed":100000000000000000000,"nested":[1.0,{"minus":0.0}],"scientific":1000000000000000000000,"small":0.0000001,"whole":1.0}"#,
                    )?;
                    events.push(json!({"device_id":984001,"event_type":"device_locked","severity":"warn","details":details,"occurred_at":at}));
                }
                let at = stamps.next().ok_or("unlocked event")??;
                events.push(json!({"device_id":984001,"event_type":"device_unlocked","severity":"info","occurred_at":at}));
                if !matches!(label, "limit-one" | "offset") {
                    let at = stamps.next().ok_or("locked event")??;
                    events.push(json!({"device_id":984001,"event_type":"device_locked","severity":"warn","details":{"locked_by":"seed"},"occurred_at":at}));
                }
            }
            Ok(json!({"events":events,"total":events.len()}))
        }
        _ => Err("unknown MAM read".into()),
    }
}

fn apply_policy(action: &str, label: &str, state: &mut Value) -> Result<(), BoxError> {
    let policy = state["policies"].as_array_mut().ok_or("policies")?;
    match action {
        "global" if label != "empty-map" => {
            policy[0]["policy_value"] = if label == "html" {
                expected::keys(label)["require_pin"].clone()
            } else {
                json!("false")
            };
            policy[0]["touched"] = json!(true);
        }
        "device-set" => {
            let keys = expected::keys(label);
            for (name, value) in keys.as_object().ok_or("expected object")? {
                if let Some(row) = policy
                    .iter_mut()
                    .find(|v| v["device_id"] == 984001 && v["policy_key"] == *name)
                {
                    row["policy_value"] = value.clone();
                    row["touched"] = json!(true);
                } else {
                    let index = policy
                        .iter()
                        .position(|v| v["device_id"] == 984001)
                        .unwrap_or(policy.len());
                    policy.insert(index,json!({"device_id":984001,"policy_key":name,"policy_value":value,"touched":true}));
                }
            }
        }
        "device-delete" => policy
            .retain(|v| v["device_id"] != 984001 || v["policy_key"] != expected::policy_key(label)),
        "group" if label != "empty-map" => {
            let group = match label {
                "negative-id" => -5,
                "zero-id" => 0,
                _ => 5,
            };
            let row = json!({"group_type":"role","group_id":group,"policy_key":"pin_length","policy_value":"8","touched":true});
            let groups = state["groups"].as_array_mut().ok_or("group collection")?;
            if group == 5 {
                groups[0] = row;
            } else {
                groups.insert(0, row);
            }
        }
        "group-delete" => {
            let name = if label == "escaped-key" {
                expected::policy_key(label)
            } else {
                "pin_length"
            };
            state["groups"]
                .as_array_mut()
                .ok_or("group collection")?
                .retain(|r| r["policy_key"] != name);
        }
        _ => {}
    }
    Ok(())
}

fn evidence(action: &str, label: &str, state: &mut Value) -> Result<&'static str, BoxError> {
    let (kind, level, details, notice) = match action {
        "lock" => (
            "device_locked",
            "warn",
            json!({"locked_by":"admin"}),
            "device_locked",
        ),
        "unlock" => (
            "device_unlocked",
            "info",
            json!({"unlocked_by":"admin"}),
            "device_unlocked",
        ),
        "device-set" => (
            "policy_applied",
            "info",
            json!({"keys":expected::keys(label),"source":"admin"}),
            "policy_updated",
        ),
        "group" | "group-delete" => return Ok("group_policy_updated"),
        _ => return Ok("policy_updated"),
    };
    state["events"]
        .as_array_mut()
        .ok_or("events")?
        .push(json!({"device_id":984001,"type":kind,"severity":level,"details":details}));
    Ok(notice)
}
pub async fn run(action: &str, kind: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let fault = match kind {
        "policy-error" => Some("policy-error"),
        "event-error" => Some("event-error"),
        "notify-error" => Some("notify-error"),
        "read-error" => Some("read-error"),
        "group-read-error" => Some("group-read-error"),
        "resolve-error" => Some("resolve-error"),
        "events-error" => Some("events-error"),
        "scope-error" => Some("scope-error"),
        "evidence-scope-error" => Some("evidence-scope-error"),
        _ => None,
    };
    let label = kind;
    let cut = match label {
        "commit-before" => Some(commit_wire::CommitCut::BeforeCommit),
        "commit-after" => Some(commit_wire::CommitCut::AfterCommit),
        _ => None,
    };
    let Some(db) = Db::for_case("mam-http") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let fx = Fx::build(&owner, label, action).await?;
    let seeded = fx.seed(&owner, action, label).await;
    let p = plan(action, label);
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
    let schema = format!("mam_failure_{}", fx.a.user);
    let mut trigger: Option<&str> = None;
    let mut private = false;
    let fault_setup: Result<(), BoxError> = async {
        if fault.is_some() {
            owner.batch_execute(&format!("CREATE SCHEMA {schema}; GRANT USAGE ON SCHEMA {schema} TO setjoin_app, setjoin_worker")).await?;
        }
        match fault {
            Some("notify-error") => {
                owner.batch_execute(&format!("CREATE FUNCTION {schema}.pg_notify(p_channel text,p_payload text) RETURNS void LANGUAGE plpgsql AS $f$ BEGIN IF p_channel='device_policy' THEN RAISE EXCEPTION 'fixture notification rejected'; END IF; PERFORM pg_catalog.pg_notify(p_channel,p_payload); END $f$")).await?;
                private=true;
            }
            Some("policy-error"|"event-error") => {
                let table=if fault==Some("event-error") {"device_events"} else if matches!(action,"group"|"group-delete") {"device_policy_groups"} else {"device_policy"};
                owner.batch_execute(&format!("CREATE FUNCTION {schema}.fault() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN RAISE EXCEPTION 'fixture write rejected'; END $f$; CREATE TRIGGER {schema} BEFORE INSERT OR UPDATE OR DELETE ON {table} FOR EACH ROW EXECUTE FUNCTION {schema}.fault()")).await?;
                trigger=Some(table);
            }
            Some("read-error"|"group-read-error"|"resolve-error"|"events-error") => {
                let (table,column,typ)=match fault {
                    Some("group-read-error")=>("device_policy_groups","policy_key","text"),
                    Some("events-error")=>("device_events","event_type","text"),
                    Some("resolve-error")=>("device_registry","id","bigint"),
                    _ if action=="policies"=>("device_policy","policy_key","text"),
                    _=>("device_registry","id","bigint"),
                };
                let columns:String=owner.query_one("SELECT string_agg(quote_ident(column_name),',' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_schema='public' AND table_name=$1 AND column_name<>$2",&[&table,&column]).await?.get(0);
                owner.batch_execute(&format!("CREATE FUNCTION {schema}.bad() RETURNS {typ} LANGUAGE plpgsql AS $f$ BEGIN RAISE EXCEPTION 'fixture read rejected'; END $f$; CREATE VIEW {schema}.{table} AS SELECT {columns},{schema}.bad() AS {column} FROM public.{table}; GRANT SELECT ON {schema}.{table} TO setjoin_app, setjoin_worker")).await?;
                private=true;
            }
            Some("scope-error"|"evidence-scope-error") => {
                let predicate=if fault==Some("evidence-scope-error") || matches!(action,"lock"|"unlock") {
                    "current_query() ILIKE '%INSERT INTO device_events%'"
                } else if action=="device-set" {
                    "(current_query() ILIKE '%INSERT INTO device_policy%' OR current_query() ILIKE '%rust_mam_device_policy_set%')"
                } else if action=="device-delete" {
                    "current_query() ILIKE '%DELETE FROM device_policy%'"
                } else {
                    "current_query() ILIKE '%FROM device_events%'"
                };
                let columns:String=owner.query_one("SELECT string_agg(quote_ident(column_name),',' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_schema='public' AND table_name='users' AND column_name<>'domain_id'",&[]).await?.get(0);
                owner.batch_execute(&format!("CREATE VIEW {schema}.users AS SELECT {columns},CASE WHEN {predicate} THEN {}::bigint ELSE domain_id END AS domain_id FROM public.users; GRANT SELECT ON {schema}.users TO setjoin_app, setjoin_worker",fx.b.domain)).await?;
                private=true;
            }
            None=>{},
            Some(other)=>return Err(format!("unknown MAM fault {other}").into()),
        }
        Ok(())
    }.await;
    let mut db = db;
    if private {
        let with_fault_schema = |dsn: &str| {
            let separator = if dsn.contains('?') { "&" } else { "?" };
            format!("{dsn}{separator}options=-csearch_path%3D{schema}%2Cpg_catalog%2Cpublic")
        };
        db.app = Some(with_fault_schema(db.app_dsn()));
        db.worker = Some(with_fault_schema(db.worker_dsn()));
    }

    let result = async {
        seeded?;
        fault_setup?;
        let patient = std::time::Duration::from_secs(30);
        let timeouts = setjoin_pg::Timeouts {
            pool_wait: patient,
            create: patient,
            statement: patient,
        };
        let mut wire = None;
        let request_dsn = if let Some(cut) = cut {
            let (dsn, task) = commit_wire::commit_cut_proxy(db.app_dsn(), cut).await;
            wire = Some(CutTask(task));
            dsn
        } else {
            db.app_dsn().to_owned()
        };
        let exec = setjoin_pg::AppPool::from_dsn_with(
            &request_dsn,
            if cut.is_some() { 1 } else { 4 },
            timeouts,
        )
        .map_err(|e| e.0)?
        .with_audit_keys("22".repeat(32), String::new());
        let worker = setjoin_pg::WorkerPool::from_dsn_with(db.worker_dsn(), 4, timeouts)
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
        let adapter = DevicesRoute {
            tx_factory: crate::common::tx_factory_with(&exec, &worker),
            worker,
            exec,
            keys: Arc::new(common::recovery_keys()),
            issuer: "mailserver".into(),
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
        let send = |sent: &plan::Plan, head: bool| {
            let uri = format!("/api{}{}", sent.path, sent.query);
            let token = admin_token(fx.a.user);
            let method = if head { "HEAD" } else { sent.method };
            let body = sent.body.clone();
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

        for step in 0..if p.repeat { 2 } else { 1 } {
            let label = if p.repeat && step == 0 {
                "success"
            } else {
                label
            };
            let window = admin::Window::open(&db, &owner).await?;
            let mut before = snapshot(&owner, &fx, &window.started).await?;
            let mut policy_events = db.listen("device_policy").await?;
            let mut access_events = db.listen("conditional_access").await?;
            let reply = admin::Reply::read(send(&p, false).await?).await?;
            if p.head {
                let head = admin::Reply::read(send(&p, true).await?).await?;
                check::reply(
                    head.status,
                    &head.headers,
                    &reply.bytes,
                    200,
                    Some("application/json"),
                )?;
                check::api_headers(&head.headers, admin::REQUEST, &[])?;
                if !head.bytes.is_empty() {
                    return Err("nonempty HEAD response".into());
                }
            }
            let window = window.collect().await?;
            let mut audit = vec![];
            let mut alerts = vec![];
            let status = expected::status(action, label);
            let changed = if let Some(cut) = cut {
                let outcome = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    &mut wire.as_mut().ok_or("missing wire proxy")?.0,
                )
                .await???;
                if outcome != cut {
                    return Err("unexpected COMMIT cut".into());
                }
                let op = reply
                    .headers
                    .get("x-operation-id")
                    .ok_or("operation ID")?
                    .to_str()?;
                if op.len() != 32 || !op.bytes().all(|c| c.is_ascii_hexdigit()) {
                    return Err("invalid operation ID".into());
                }
                reply.with_headers(
                    503,
                    &expected::failure(action, label, 503),
                    &[("x-operation-id", op)],
                )?;
                let committed:bool=owner.query_one("SELECT EXISTS(SELECT 1 FROM rust_operation_receipts WHERE family='F07' AND operation_id=$1::text::uuid)",&[&op]).await?.get(0);
                if committed != (cut == commit_wire::CommitCut::AfterCommit) {
                    return Err("missing or unexpected receipt".into());
                }
                committed
            } else if status != 200 {
                reply.problem(&expected::failure(action, label, status))?;
                if status == 403 {
                    audit.push(admin::denied(
                        &p.path,
                        if plan::is_read(action) {
                            "mam.read"
                        } else {
                            "mam.write"
                        },
                    ));
                }
                label == "notify-error"
                    || (action == "device-set"
                        && matches!(label, "event-error" | "evidence-scope-error"))
            } else if plan::is_read(action) {
                reply.expect(200, &read_body(&owner, &fx, action, label).await?)?;
                if label == "numeric-details" {
                    let bytes = std::str::from_utf8(&reply.bytes)?;
                    if !bytes.contains(r#""decimal":1.23456789012345678901234567"#) {
                        return Err("event detail decimal was rounded".into());
                    }
                }
                false
            } else {
                reply.expect(200, &expected::applied(action, label))?;
                true
            };
            if changed {
                apply_policy(action, label, &mut before)?;
                if !matches!(label, "event-error" | "evidence-scope-error") {
                    let event = evidence(action, label, &mut before)?;
                    if status == 200 && cut.is_none() {
                        let version = i64::from(action == "global");
                        let device =
                            if matches!(action, "lock" | "unlock" | "device-set" | "device-delete") {
                                984001
                            } else {
                                0
                            };
                        alerts.push(json!({"device_id":device,"version":version,"action":event}));
                    }
                }
            }
            let events = policy_events
                .drain(&owner)
                .await?
                .iter()
                .map(|e| serde_json::from_str::<Value>(e))
                .collect::<Result<Vec<_>, _>>()?;
            check::same(
                "device policy notifications",
                &json!(alerts),
                &json!(events),
            )?;
            check::same(
                "access notifications",
                &json!([]),
                &json!(access_events.drain(&owner).await?),
            )?;
            check::same(
                "mobile policies and evidence",
                &before,
                &snapshot(&owner, &fx, &window.started).await?,
            )?;
            window.verify(&audit, &[])?;
        }

        let metrics = common::send(
            address,
            Request::get("/_gateway/metrics").body(common::full(""))?,
        )
        .await;
        let text = String::from_utf8(common::body_bytes(metrics).await.to_vec())?;
        if !setjoin_conformance::active_metrics(&text) {
            return Err("invalid host metrics".into());
        }
        server.abort();
        Ok::<_, BoxError>(())
    }
    .await;
    // Cleanup runs on every path and touches only this case's rows.
    if let Some(table) = trigger {
        owner
            .batch_execute(&format!("DROP TRIGGER {schema} ON {table}"))
            .await?;
    }
    if fault.is_some() {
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
