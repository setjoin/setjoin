//! Live Exchange assessment requests and worker effects on two isolated domains.
use crate::common::{self, BoxError};
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_conformance::{check, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
mod artifact;
#[path = "../drive_workers_oracle/fake_s3.rs"]
#[allow(dead_code)]
mod fake_s3;
mod plan;
pub mod worker;
use plan::{plan, Fx};
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

mod commands;
mod http;
mod state;
const REQUEST_ID: &str = "exchange-assessment";
pub async fn run(action: &str, kind: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("exchange-http") else {
        return Ok(());
    };
    let c = db.connect().await?;
    let fx = Fx::build(&c, action, kind).await?;
    let p = plan(action, kind, &fx);
    let audit_start = state::audit_start(&c).await?;
    let receipts: Vec<String> = c
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F05'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();

    let result = async {
        let storage = if matches!(action, "bundle" | "publish") {
            let store = fake_s3::DriveS3::start().await;
            *fx.storage.lock().unwrap() = Some(store.addr);
            if kind == "put-denied" {
                store.reject_put();
            }
            Some(store)
        } else {
            None
        };
        let exec = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4)
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
        let worker = setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4)
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
        let adapter = setjoin_http_adapters::exchange::ExchangeRoute {
            tx_factory: crate::common::tx_factory_with(&exec, &worker),
            exec,
            worker,
            keys: std::sync::Arc::new(common::recovery_keys()),
            issuer: "mailserver".into(),
            artifacts: setjoin_http_adapters::exchange::Artifacts {
                signer: Some(std::sync::Arc::new(
                    setjoin_mailboxes::exchange_artifact::ReceiptSigner::from_pkcs8(
                        &[
                            &[
                                0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65,
                                0x70, 0x04, 0x22, 0x04, 0x20,
                            ][..],
                            &[0x22; 32],
                        ]
                        .concat(),
                        "blobs1-test-continuity",
                    )?,
                )),
                store: if let Some(store) = &storage {
                    let s3 = store.addr;
                    Some(std::sync::Arc::new(
                        setjoin_worker_adapters::recovery_worker::S3Store::new(
                            &format!("http://{s3}"),
                            "mailblobs",
                            "test-access",
                            "test-secret",
                        )?,
                    ))
                } else {
                    None
                },
                master: "22".repeat(32),
                profile: setjoin_mailboxes::exchange_artifact::Profile::parse(&fx.profile),
            },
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

        let result = async {
            let registry = http::registry(&c).await?;

            for attempt in 0..if kind == "repeat" { 2 } else { 1 } {
                let k = if kind == "repeat" && attempt == 0 {
                    "success"
                } else {
                    kind
                };
                let watch = state::Watch::start(&db, &c, &fx).await?;
                let response = send_request(address, &fx, &p, kind).await?;
                let mut effects = watch.finish(&c, &fx).await?;
                let put = storage
                    .as_ref()
                    .map(|s| artifact::storage(&fx, s, action, k, &effects))
                    .transpose()?
                    .flatten();
                let (status, wanted) =
                    if let Some(problem) = http::refusal(action, k, &p.path, &fx, &mut effects)? {
                        (
                            problem["status"].as_u64().ok_or("missing problem status")? as u16,
                            problem,
                        )
                    } else if matches!(p.method, "GET" | "HEAD") {
                        (
                            200,
                            http::read(&fx, action, k, &effects.expected, &registry)?,
                        )
                    } else if let Some(s) = &storage {
                        let reply =
                            artifact::committed(&fx, &mut effects, action, k, put.as_ref()).await?;
                        // The test fetches the committed envelope independently after inspecting the adapter calls.
                        if let Some(upload) = put {
                            check::same(
                                "artifact readback",
                                &json!([{"method":"GET","path":upload["path"]}]),
                                &json!(s.take_log()),
                            )?;
                        }
                        reply
                    } else {
                        commands::apply(&c, &fx, &registry, &mut effects, action, k).await?
                    };
                effects.command(action, k, status)?;
                if p.method == "HEAD" {
                    let get = plan::Plan {
                        method: "GET",
                        pattern: p.pattern,
                        path: p.path.clone(),
                        body: p.body.clone(),
                    };
                    let read = send_request(address, &fx, &get, kind).await?;
                    let length = http::verify(read, k, status, &wanted, None).await?;
                    http::verify(response, k, status, &wanted, Some(length)).await?;
                    check::same(
                        "state after GET",
                        &effects.expected,
                        &state::state(&c, &fx).await?,
                    )?;
                } else {
                    http::verify(response, k, status, &wanted, None).await?;
                }
                watch.verify(&c, effects).await?;
            }
            let metrics = common::send(
                address,
                Request::get("/_gateway/metrics").body(common::full(""))?,
            )
            .await;
            let metrics = String::from_utf8(common::body_bytes(metrics).await.to_vec())?;
            if !setjoin_conformance::active_metrics(&metrics) {
                return Err("invalid host metrics".into());
            }
            Ok::<_, BoxError>(())
        }
        .await;
        server.abort();
        result
    }
    .await;
    c.execute(
        "DELETE FROM rust_operation_receipts WHERE family='F05' AND operation_id::text<>ALL($1)",
        &[&receipts],
    )
    .await?;
    fx.remove(&c).await?;
    c.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; COMMIT;")).await?;
    result
}
fn token(user: i64, kind: &str) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use p256::ecdsa::{signature::Signer, SigningKey};
    let source = common::recovery_token(user);
    let f: Vec<_> = source.split('.').collect();
    let mut claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(f[1]).unwrap()).unwrap();
    claims["admin"] = json!(true);
    claims["acr"] = json!("aal2");
    claims["amr"] = json!(["pwd", "otp", "mfa"]);
    if kind == "denied" {
        claims["perms"] = json!(plan::PERMS);
    }
    if kind == "weak-aal" {
        claims["amr"] = json!(["pwd"]);
    }
    if kind == "stale-aal" {
        claims["iat"] = json!(claims["iat"].as_i64().unwrap() - 600);
    }
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    let key = SigningKey::from_slice(&[0x11; 32]).unwrap();
    let sig: p256::ecdsa::Signature = key.sign(format!("{}.{payload}", f[0]).as_bytes());
    format!(
        "{}.{payload}.{}",
        f[0],
        URL_SAFE_NO_PAD.encode(sig.to_bytes())
    )
}

async fn send_request(
    address: std::net::SocketAddr,
    fx: &Fx,
    p: &plan::Plan,
    kind: &str,
) -> Result<Response<hyper::body::Incoming>, BoxError> {
    let mut request = Request::builder()
        .method(p.method)
        .uri(format!("/api{}", p.path))
        .header("host", "mail.test")
        .header("origin", "http://mail.test")
        .header("content-type", "application/json")
        .header(
            "authorization",
            format!("Bearer {}", token(fx.a.user, kind)),
        )
        .header("x-request-id", REQUEST_ID)
        .header("idempotency-key", plan::KEY);
    if p.pattern.ends_with("/bundle") {
        use sha2::{Digest, Sha256};
        let generation = match kind {
            "bad-generation" => "0",
            "stale-generation" => "2",
            _ => "1",
        };
        let digest = match kind {
            "invalid" => "e".repeat(64),
            "bad-sha" => "wrong".into(),
            _ => format!("{:x}", Sha256::digest(p.body.as_bytes())),
        };
        request = request
            .header("x-run-generation", generation)
            .header("x-content-sha256", digest);
    }
    if kind != "reason-required" {
        request = request.header("x-audit-reason", "Exchange assessment test");
    }
    if kind == "locale-invalid" {
        request = request.header("accept-language", "zh-CN, en;q=0.5");
    }
    Ok(common::send(address, request.body(common::full(p.body.clone()))?).await)
}
