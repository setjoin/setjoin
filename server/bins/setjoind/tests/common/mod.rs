//! Fake upstream and a gateway launcher for the black-box proxy tests.
//!
//! The fake upstream is a plain hyper server whose behaviour per request is a
//! test-supplied closure; the gateway under test is the real
//! `setjoind::Gateway` bound to an ephemeral loopback port.
#![allow(dead_code)]

pub mod admin_cases;
pub mod approval_admin;
pub mod approvals;
pub mod boot;
pub mod commit;
pub mod go_oracle;
pub mod golden;
pub mod mux_oracle;
pub mod problem_bytes;
pub mod recovery;
pub mod s3;
pub mod webhook_receiver;

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use tokio::net::TcpListener;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Scope a reversible read failure to one request against the private lane database.
/// Restore the schema before the caller checks the response and the database state.
pub async fn with_read_fixture<T>(
    owner: &tokio_postgres::Client,
    change: Option<(&str, &str)>,
    request: impl Future<Output = T>,
) -> Result<T, BoxError> {
    if let Some((setup, _)) = change {
        owner.batch_execute(setup).await?;
    }
    let result = request.await;
    if let Some((_, restore)) = change {
        owner.batch_execute(restore).await?;
    }
    Ok(result)
}

/// Frozen pre-V322 fixtures never compose a reply. Assert both new fields
/// are present and NULL before comparing every legacy column byte-for-byte.
pub fn legacy_message_row(raw: &str) -> Result<serde_json::Value, BoxError> {
    let mut row: serde_json::Value = serde_json::from_str(raw)?;
    let fields = row.as_object_mut().ok_or("invalid message row")?;
    for field in ["reply_parent_id", "reply_parent_received_at"] {
        if fields.remove(field) != Some(serde_json::Value::Null) {
            return Err(format!("missing or non-null {field} in a non-reply fixture").into());
        }
    }
    Ok(row)
}

/// Load the assigned worker database's session revocations before admitting test requests.
pub async fn loaded_denylist(
    db: &setjoin_conformance::harness::Db,
) -> Result<Arc<setjoin_authz::session_denylist::SessionDenylist>, BoxError> {
    let worker_db = setjoin_pg::AdminWorkerPool::from_dsn(db.worker_dsn(), 2)?;
    let denylist = Arc::new(setjoin_authz::session_denylist::SessionDenylist::new(
        worker_db,
    ));
    denylist.refresh_once().await?;
    Ok(denylist)
}

/// Wire the route's DAV credential adapters to its worker-backed revocation view.
pub fn dav_policy_gate<K: setjoin_authz::token::KeySource + 'static>(
    tx: &setjoin_authz::principals::TxFactory,
    keys: Arc<K>,
    issuer: &str,
    basic: &setjoin_http_adapters::dav_auth::DavBasicAuth,
    denylist: Arc<setjoin_authz::session_denylist::SessionDenylist>,
) -> Arc<setjoin_authz::policy_gate::PolicyGate<K>> {
    let mut gate =
        setjoin_authz::policy_gate::PolicyGate::from_tx_factory(tx.clone(), keys, issuer)
            .with_password_cache(basic.password_cache.clone())
            .with_guest_allowlist(Arc::new(
                setjoin_http_adapters::http_gate::GatewayGuestAllowlist,
            ))
            .with_denylist(denylist);
    if let Some(chain) = &basic.chain {
        gate = gate.with_auth_chain(chain.clone());
    }
    if let Some(kerberos) = &basic.kerberos {
        gate = gate.with_kerberos(kerberos.clone());
    }
    if let Some(threat) = &basic.threat {
        gate = gate.with_threat(Arc::new(setjoin_http_adapters::dav_auth::ThreatBridge(
            threat.clone(),
        )));
    }
    Arc::new(gate)
}

/// The identity source rows and `feature.identity_*` toggles as a case found them. The AD and
/// LDAP oracles force a paused baseline for their own cases; they must hand the global rows
/// back (the seeded `legacy:ad` is active), or every later suite sees a polluted inventory (#421).
pub async fn identity_baseline_save(
    c: &tokio_postgres::Client,
) -> Result<(String, String), BoxError> {
    let sources: String = c
        .query_one("SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY id),'[]'::jsonb)::text FROM identity_sources s WHERE source_key LIKE 'legacy:%'", &[])
        .await?
        .get(0);
    let toggles: String = c
        .query_one("SELECT coalesce(jsonb_agg(jsonb_build_object('key',key,'enabled',enabled)),'[]'::jsonb)::text FROM feature_toggles WHERE key LIKE 'feature.identity%'", &[])
        .await?
        .get(0);
    Ok((sources, toggles))
}

pub async fn identity_baseline_restore(
    c: &tokio_postgres::Client,
    saved: &(String, String),
) -> Result<(), BoxError> {
    c.execute(
        "UPDATE identity_sources s SET state=r.state, committed_cursor=r.committed_cursor, committed_cursor_digest=r.committed_cursor_digest, \
         pending_cursor=r.pending_cursor, pending_cursor_digest=r.pending_cursor_digest, last_success_at=r.last_success_at, \
         last_failure_at=r.last_failure_at, last_error_code=r.last_error_code \
         FROM jsonb_populate_recordset(NULL::identity_sources, $1::text::jsonb) r WHERE s.id=r.id",
        &[&saved.0],
    )
    .await?;
    c.execute(
        "UPDATE feature_toggles t SET enabled=(j->>'enabled')::boolean FROM jsonb_array_elements($1::text::jsonb) j WHERE t.key=j->>'key'",
        &[&saved.1],
    )
    .await?;
    Ok(())
}

/// A request executor whose pool/statement deadlines survive a CPU-starved shared host.
/// The adapters' default 1 s pool wait / 2 s statement deadline forwards the request
/// to Go on a loaded host and masquerades as a parity failure (#368, #421). Only the
/// deadlines are widened; every assertion is unchanged.
pub fn patient_exec(dsn: &str, size: usize) -> Result<setjoin_pg::AppPool, BoxError> {
    let patient = std::time::Duration::from_secs(30);
    Ok(setjoin_pg::AppPool::from_dsn_with(
        dsn,
        size,
        setjoin_pg::Timeouts {
            pool_wait: patient,
            create: patient,
            statement: patient,
        },
    )
    .map_err(|e| e.0)?)
}

#[allow(dead_code)]
pub fn patient_worker(dsn: &str, size: usize) -> Result<setjoin_pg::WorkerPool, BoxError> {
    let patient = std::time::Duration::from_secs(30);
    Ok(setjoin_pg::WorkerPool::from_dsn_with(
        dsn,
        size,
        setjoin_pg::Timeouts {
            pool_wait: patient,
            create: patient,
            statement: patient,
        },
    )
    .map_err(|e| e.0)?)
}

/// Delete only this committed oracle fixture. Release message-partition locks
/// before removing its mailbox/user pair. Those two stay in one transaction
/// because primary-mailbox enforcement is deferred until commit.
pub async fn remove_blob_account(
    owner: &tokio_postgres::Client,
    account: &setjoin_conformance::fixture::Account,
) -> Result<(), BoxError> {
    // Match the conformance harness's narrowly scoped append-only audit cleanup.
    owner
        .batch_execute(&format!(
            "BEGIN; SET LOCAL session_replication_role=replica; \
         DELETE FROM mailbox_audit_log WHERE mailbox_id={}; COMMIT;",
            account.mailbox
        ))
        .await?;
    owner
        .execute(
            "DELETE FROM messages WHERE mailbox_id=$1",
            &[&account.mailbox],
        )
        .await?;
    owner
        .batch_execute(&format!(
            "DELETE FROM message_trace WHERE details->>'mailbox_id'='{}'",
            account.mailbox
        ))
        .await?;
    owner
        .batch_execute(&format!(
            "BEGIN; DELETE FROM mailboxes WHERE id={}; DELETE FROM users WHERE id={}; COMMIT;",
            account.mailbox, account.user
        ))
        .await?;
    owner
        .execute("DELETE FROM domains WHERE id=$1", &[&account.domain])
        .await?;
    Ok(())
}

pub type TestBody = BoxBody<Bytes, BoxError>;
type Handler = Arc<
    dyn Fn(Request<Incoming>) -> Pin<Box<dyn Future<Output = Response<TestBody>> + Send>>
        + Send
        + Sync,
>;

pub fn full(bytes: impl Into<Bytes>) -> TestBody {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}

/// A transport belongs to the recording adapter that requested it.
pub fn replay_client(addr: SocketAddr) -> setjoin_http_adapters::Upstream {
    setjoin_http_adapters::Upstream::new(format!("http://{addr}").parse().unwrap()).unwrap()
}

/// Starts a fake upstream that answers every request with `handler`.
pub async fn fake_upstream<F, Fut>(handler: F) -> SocketAddr
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<TestBody>> + Send + 'static,
{
    let handler: Handler = Arc::new(move |req| Box::pin(handler(req)));
    setjoin_tls::install_default_provider();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let handler = handler.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req| {
                    let handler = handler.clone();
                    async move { Ok::<_, Infallible>(handler(req).await) }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });
    addr
}

/// Start the real gateway with a remote auth endpoint. Local handlers own all other clients.
pub async fn gateway(upstream: SocketAddr, trusted: &str, routes: RouteTable) -> SocketAddr {
    gateway_with(
        upstream,
        trusted,
        routes,
        setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
    )
    .await
}

/// [`gateway`] with an explicit upstream response-header timeout.
pub async fn gateway_with(
    upstream: SocketAddr,
    trusted: &str,
    routes: RouteTable,
    header_timeout: std::time::Duration,
) -> SocketAddr {
    let config = Config {
        trusted_proxies: TrustedProxies::parse(trusted).unwrap(),
        upstream_header_timeout: header_timeout,
        edge_limit: None,
    };
    start(config, routes, upstream).await
}

/// [`gateway`] with the front-door core budget a Rust route installs.
pub async fn gateway_limited(
    upstream: SocketAddr,
    routes: RouteTable,
    limit: setjoin_http_adapters::jmap::limit::EdgeLimit,
) -> SocketAddr {
    let config = Config {
        trusted_proxies: TrustedProxies::parse("").unwrap(),
        upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
        edge_limit: Some(limit),
    };
    start(config, routes, upstream).await
}

/// Attach a real remote-auth probe so a misplaced dispatch is observable.
pub fn with_auth_probe(gateway: Gateway, auth: Option<SocketAddr>) -> Gateway {
    match auth {
        Some(addr) => gateway
            .with_rust_auth_upstream(format!("http://{addr}").parse().unwrap())
            .unwrap(),
        None => gateway,
    }
}

async fn start(config: Config, routes: RouteTable, auth: SocketAddr) -> SocketAddr {
    let gateway = with_auth_probe(Gateway::new(config, routes).unwrap(), Some(auth));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(gateway.serve(listener));
    addr
}

/// Sends one request through a fresh client connection and returns the
/// response with its streaming body.
pub async fn send(addr: SocketAddr, req: Request<TestBody>) -> Response<Incoming> {
    within(async move { send_inner(addr, req).await }).await
}

/// Fails the test instead of hanging when the gateway stalls. A guard against a hang,
/// not a latency assertion: generous enough for a CPU-starved shared host.
pub async fn within<T>(fut: impl Future<Output = T>) -> T {
    tokio::time::timeout(std::time::Duration::from_secs(60), fut)
        .await
        .expect("gateway test step timed out")
}

async fn send_inner(addr: SocketAddr, req: Request<TestBody>) -> Response<Incoming> {
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender.send_request(req).await.unwrap()
}

/// Read a raw body for tests that verify their own framing and format.
pub async fn body_bytes_unchecked(resp: Response<Incoming>) -> Bytes {
    resp.into_body().collect().await.unwrap().to_bytes()
}

pub async fn body_bytes(resp: Response<Incoming>) -> Bytes {
    let status = resp.status().as_u16();
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    problem_bytes::check_if_problem(status, content_type.as_deref(), &bytes);
    bytes
}

/// An edge budget of `limit` per hour. Over budget is always Go's 429 (#357).
pub fn edge(limit: u64) -> setjoin_http_adapters::jmap::limit::EdgeLimit {
    use setjoin_http_adapters::jmap::limit::{EdgeLimit, Limiter};
    EdgeLimit::new(Limiter::new(limit, 3600))
}

/// Public fixture key accepted by the covered Go HTTP recorder as well.
pub fn recovery_keys() -> setjoin_http_adapters::jmap::jwks::Jwks {
    use setjoin_http_adapters::jmap::jwks::Jwks;
    let doc = include_bytes!("../../../../tests/conformance/jmap/test-jwks.json");
    Jwks::with_fetch(Box::new(move || Box::pin(async move { Ok(doc.to_vec()) })))
}

pub fn recovery_token(user: i64) -> String {
    recovery_token_with(user, serde_json::json!({}))
}

pub fn sign_test_es256(claims: &serde_json::Value) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use p256::ecdsa::{signature::Signer, SigningKey};
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","kid":"test-es256-1","typ":"JWT"}"#);
    let claims = URL_SAFE_NO_PAD.encode(claims.to_string());
    let key = SigningKey::from_slice(&[0x11; 32]).unwrap();
    let signature: p256::ecdsa::Signature = key.sign(format!("{header}.{claims}").as_bytes());
    format!(
        "{header}.{claims}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}

/// A recovery access token whose claims also carry the members of `extra` (e.g. `device`).
pub fn recovery_token_with(user: i64, extra: serde_json::Value) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use p256::ecdsa::{signature::Signer, SigningKey};
    use serde_json::json;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let header =
        URL_SAFE_NO_PAD.encode(json!({"alg":"ES256","kid":"test-es256-1","typ":"JWT"}).to_string());
    let mut claims = json!({"uid":user,"email":"x@test","typ":"access","jti":"blobs1-test","fam":"blobs1-test","iss":"mailserver","aud":["mailserver-gateway"],"iat":now-10,"exp":now+600});
    if let (Some(map), Some(more)) = (claims.as_object_mut(), extra.as_object()) {
        map.extend(more.clone());
    }
    let claims = URL_SAFE_NO_PAD.encode(claims.to_string());
    let key = SigningKey::from_slice(&[0x11; 32]).unwrap();
    let signature: p256::ecdsa::Signature = key.sign(format!("{header}.{claims}").as_bytes());
    format!(
        "{header}.{claims}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}

pub mod approval_submit;

pub mod approval_notify;

/// Owner-approved security fixes (2026-11-05): a frozen-Go baseline replaced by a
/// reviewed expectation pinned (path, sha256, reason) in the family's divergences.json.
/// `SECFIX3_WRITE_SECURITY=1` writes the expectation from the actual document for
/// review against the baseline diff; it is never used in CI, and a run that does so always
/// fails (the returned document cannot equal any replay).
#[allow(dead_code)]
pub fn security_expected(
    family: &std::path::Path,
    baseline: &std::path::Path,
    actual: &serde_json::Value,
) -> serde_json::Value {
    use sha2::{Digest, Sha256};
    if std::env::var_os("SECFIX3_WRITE_SECURITY").is_some() {
        std::fs::create_dir_all(family.join("security")).unwrap();
        let text = format!("{}\n", serde_json::to_string_pretty(actual).unwrap());
        std::fs::write(
            family.join("security").join(baseline.file_name().unwrap()),
            text,
        )
        .unwrap();
        // Regenerating must never pass silently: hand back a document no replay can equal, so
        // the run fails (review the written diff, then rerun without the variable).
        return serde_json::json!({"REGENERATED": "SECFIX3_WRITE_SECURITY wrote this expectation: review the diff and rerun without it"});
    }
    let entries: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(family.join("divergences.json")).unwrap())
            .unwrap();
    let relative = baseline.strip_prefix(family).unwrap().to_str().unwrap();
    let entry = entries
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["baseline"] == relative)
        .expect("reviewed security divergence");
    assert_eq!(entry["reviewed"], true);
    let reason = entry["reason"].as_str().unwrap();
    assert!(
        [
            "2026-11-05",
            "2026-11-06",
            "2026-11-07",
            "2026-11-26",
            "2026-11-28"
        ]
        .iter()
        .any(|day| {
            reason.contains(&format!("owner-approved security fix {day}"))
                || reason.contains(&format!("owner-approved functional fix {day}"))
                || reason.contains(&format!("owner-approved post-parity fix {day}"))
        }) || reason.contains("post-Go fix 2026-11-28"),
        "unreviewed divergence reason: {reason}"
    );
    let raw_baseline = std::fs::read(baseline).unwrap();
    assert_eq!(
        entry["sha256"],
        format!("{:x}", Sha256::digest(&raw_baseline))
    );
    if let Some(expectation) = entry.get("expectation").and_then(|v| v.as_str()) {
        return serde_json::from_str(&std::fs::read_to_string(family.join(expectation)).unwrap())
            .unwrap();
    }
    let mut doc: serde_json::Value = serde_json::from_slice(&raw_baseline).unwrap();
    for r in entry["replace"]
        .as_array()
        .expect("divergence must have expectation or replace")
    {
        let pointer = r["pointer"].as_str().expect("replace pointer");
        *doc.pointer_mut(pointer)
            .unwrap_or_else(|| panic!("{relative}: stale pointer {pointer}")) = r["value"].clone();
    }
    doc
}

/// The document a replay compares with. A baseline pinned in its family's divergences.json
/// (an owner-approved security fix) is compared against the reviewed expectation under
/// `security/`; every other golden stays the immutable frozen-Go recording. `key` is
/// `observation` (response, effects, audit) or `effects` (row-effects file) and `actual`
/// the value the run produced (written out only with `SECFIX3_WRITE_SECURITY=1`).
#[allow(dead_code)]
pub fn is_pinned(baseline: &std::path::Path) -> bool {
    let family = baseline.parent().unwrap().parent().unwrap();
    let relative = baseline.strip_prefix(family).unwrap().to_str().unwrap();
    std::fs::read_to_string(family.join("divergences.json"))
        .ok()
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
        .is_some_and(|entries| {
            entries
                .as_array()
                .is_some_and(|a| a.iter().any(|e| e["baseline"] == relative))
        })
}

#[allow(dead_code)]
pub fn golden_doc(
    baseline: &std::path::Path,
    key: &str,
    actual: &serde_json::Value,
) -> serde_json::Value {
    let family = baseline.parent().unwrap().parent().unwrap();
    let pinned = is_pinned(baseline);
    if pinned {
        let stem = baseline.file_stem().unwrap().to_str().unwrap();
        let mut doc = serde_json::json!({"format": 1, "case": stem});
        doc[key] = actual.clone();
        return security_expected(family, baseline, &doc);
    }
    serde_json::from_slice(&std::fs::read(baseline).unwrap()).unwrap()
}

#[allow(dead_code)]
pub trait AsWorkerExec {
    fn as_worker_exec(&self) -> Option<&setjoin_pg::WorkerPool>;
}

impl AsWorkerExec for setjoin_pg::WorkerPool {
    fn as_worker_exec(&self) -> Option<&setjoin_pg::WorkerPool> {
        Some(self)
    }
}

impl AsWorkerExec for &setjoin_pg::WorkerPool {
    fn as_worker_exec(&self) -> Option<&setjoin_pg::WorkerPool> {
        Some(*self)
    }
}

impl<T: AsWorkerExec> AsWorkerExec for Option<T> {
    fn as_worker_exec(&self) -> Option<&setjoin_pg::WorkerPool> {
        self.as_ref().and_then(AsWorkerExec::as_worker_exec)
    }
}

/// Derive a test-scoped [`setjoin_authz::principals::TxFactory`] from test
/// pools so routes constructed directly in tests receive an explicit
/// `TxFactory` rather than building one per request.
#[allow(dead_code)]
pub fn tx_factory(
    app: &setjoin_pg::AppPool,
    worker: Option<&setjoin_pg::WorkerPool>,
) -> setjoin_authz::principals::TxFactory {
    setjoin_authz::principals::TxFactory::without_listener(
        app.clone(),
        worker.map(setjoin_pg::WorkerPool::admin_pool),
    )
}

#[allow(dead_code)]
pub fn tx_factory_with<W: AsWorkerExec>(
    app: &setjoin_pg::AppPool,
    worker: &W,
) -> setjoin_authz::principals::TxFactory {
    tx_factory(app, worker.as_worker_exec())
}

/// Confirm the exact registered methods on a group of native admin paths.
/// Exercise the same immutable EdgeContract table used to dispatch requests.
pub fn assert_admin_routes(family: usize, paths: &[&str], expected: usize) {
    let routes = admin_routes(family, paths);
    assert_eq!(routes.len(), expected, "{paths:?}");
}

pub fn admin_routes(
    family: usize,
    paths: &[&str],
) -> Vec<setjoin_edge_contract::routes::EdgeRoute<'static>> {
    use setjoin_edge_contract::routes::{edge_routes, Target};
    let mut seen = std::collections::BTreeSet::new();
    edge_routes()
        .filter(|r| {
            r.scope.gateway()
                && paths.iter().any(|base| {
                    r.path == *base
                        || r.path
                            .strip_prefix(*base)
                            .is_some_and(|tail| tail.starts_with('/'))
                })
        })
        .inspect(|route| {
            assert_eq!(route.family, family, "{route:?}");
            assert_eq!(route.target, Target::LocalRust, "{route:?}");
            assert!(
                seen.insert((route.method, route.path)),
                "duplicate {route:?}"
            );
        })
        .collect()
}

/// Channel/conversation operations and the other chat operations have
/// independent adapters and negative dispatch tests.
pub fn chat_routes(channels: bool) -> Vec<setjoin_edge_contract::routes::EdgeRoute<'static>> {
    use setjoin_edge_contract::routes::{edge_routes, App, Scope, Target};
    edge_routes()
        .filter(|r| {
            let is_channel = r.path.starts_with("/chat/channels")
                || matches!(
                    r.path,
                    "/chat/conversations" | "/chat/dm" | "/chat/dm/federated"
                );
            r.family == 12 && r.scope == Scope::Nested(App::Chat) && is_channel == channels
        })
        .inspect(|route| assert_eq!(route.target, Target::LocalRust))
        .collect()
}

/// Confirm the method and owner at the actual compiled dispatch boundary.
pub fn assert_native_route(family: usize, method: &str, path: &str) {
    use setjoin_edge_contract::routes::{edge_routes, Target};
    let mut matching =
        edge_routes().filter(|r| r.scope.gateway() && r.method == method && r.path == path);
    let registered = matching
        .next()
        .unwrap_or_else(|| panic!("missing {method} {path}"));
    assert_eq!(registered.family, family, "{registered:?}");
    assert_eq!(registered.target, Target::LocalRust, "{registered:?}");
    assert!(matching.next().is_none(), "duplicate {method} {path}");
}
