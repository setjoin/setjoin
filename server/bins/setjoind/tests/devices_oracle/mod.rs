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

/// Everything the routes of this slice may touch, including out-of-scope rows.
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

pub async fn run(action: &str, label: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("devices-http") else {
        return Ok(());
    };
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

    if label == "read-error" {
        owner
            .batch_execute(
                "ALTER TABLE mdm_device_state RENAME COLUMN app_version TO unavailable_version",
            )
            .await?;
    }
    let result = async {
        seeded?;
        let patient = std::time::Duration::from_secs(30);
        let timeouts = setjoin_pg::Timeouts {
            pool_wait: patient,
            create: patient,
            statement: patient,
        };
        let exec = setjoin_pg::AppPool::from_dsn_with(db.app_dsn(), 4, timeouts)
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
        let adapter = {
            let __tx_worker = setjoin_pg::WorkerPool::from_dsn_with(db.worker_dsn(), 4, timeouts)
                .map_err(|e| e.0)?
                .with_audit_keys("22".repeat(32), String::new());
            DevicesRoute {
                tx_factory: crate::common::tx_factory_with(&exec, &__tx_worker),
                worker: __tx_worker,
                exec,
                keys: Arc::new(common::recovery_keys()),
                issuer: "mailserver".into(),
            }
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

        for second in [false, true].into_iter().take(1 + usize::from(p.repeat)) {
            let window = admin::Window::open(&db, &owner).await?;
            let mut before = snapshot(&owner, &fx, &window.started).await?;
            let mut policy_events = db.listen("device_policy").await?;
            let mut access_events = db.listen("conditional_access").await?;
            let mut audit = vec![];
            let mut policy = vec![];
            let mut revoked = false;
            let (status, expected) = if let Some(error) = expected::rejection(action, label, second)
            {
                let status = u16::try_from(error["status"].as_u64().ok_or("problem status")?)?;
                if status == 403 {
                    let perm = if label == "foreign" {
                        format!(
                            "org-wide-only surface (domain-scoped principal; domain={})",
                            fx.a.domain
                        )
                    } else if plan::is_read(action) {
                        "mam.read".to_owned()
                    } else {
                        "mam.write".to_owned()
                    };
                    audit.push(admin::denied(&p.path, &perm));
                }
                (status, error)
            } else if plan::is_read(action) {
                (200, expected::read(&owner, &fx, action, label).await?)
            } else if action == "transition" {
                let body = expected::transition(&fx, label, &mut before, &mut audit)?;
                revoked = body["state"] == "revoked";
                (200, body)
            } else if action == "mdm-wipe" {
                (
                    202,
                    expected::arm(&fx, label, second, &mut before, &mut audit, &mut policy)?,
                )
            } else {
                expected::mutate_policy(&p, action, label, second, &mut before["policies"])?
            };
            let reply = admin::Reply::read(send(&p, false).await?).await?;
            reply.expect(status, &expected)?;
            if p.head {
                let head = admin::Reply::read(send(&p, true).await?).await?;
                if reply.bytes.len() > 2048 {
                    check::header(&reply.headers, "transfer-encoding", Some("chunked"))?;
                    if head.status != 200 {
                        return Err("HEAD status".into());
                    }
                    check::header(&head.headers, "content-length", None)?;
                    check::header(&head.headers, "content-type", Some("application/json"))?;
                } else {
                    check::reply(
                        head.status,
                        &head.headers,
                        &reply.bytes,
                        200,
                        Some("application/json"),
                    )?;
                }
                check::api_headers(&head.headers, admin::REQUEST, &[])?;
                if !head.bytes.is_empty() {
                    return Err("nonempty HEAD response".into());
                }
            }
            let window = window.collect().await?;
            let events = policy_events
                .drain(&owner)
                .await?
                .iter()
                .map(|e| serde_json::from_str::<Value>(e))
                .collect::<Result<Vec<_>, _>>()?;
            check::same("device notifications", &json!(policy), &json!(events))?;
            let changes = access_events
                .drain(&owner)
                .await?
                .iter()
                .map(|e| serde_json::from_str::<Value>(e))
                .collect::<Result<Vec<_>, _>>()?;
            let access = if revoked {
                let at = window
                    .timestamp(&changes.first().ok_or("missing revocation")?["at"])
                    .await?;
                json!([{"reason":"device_revoked","at":at}])
            } else {
                json!([])
            };
            check::same("access notifications", &access, &json!(changes))?;
            check::same(
                "device state",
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

    if label == "read-error" {
        owner
            .batch_execute(
                "ALTER TABLE mdm_device_state RENAME COLUMN unavailable_version TO app_version",
            )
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
        let exec = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4).map_err(|e| e.0)?;
        let adapter = {
            let __tx_worker =
                setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4).map_err(|e| e.0)?;
            DevicesRoute {
                tx_factory: crate::common::tx_factory_with(&exec, &__tx_worker),
                worker: __tx_worker,
                exec,
                keys: Arc::new(common::recovery_keys()),
                issuer: "mailserver".into(),
            }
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
