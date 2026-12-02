//! Shared test harness for `setjoind` end-to-end integration suites (#543).

#![allow(dead_code)]

use std::io::Read;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use tokio_postgres::NoTls;

/// Shared test JWT secret used across suites sharing one disposable DB
/// (because `signing_keys.private_key_enc` is sealed under `JWT_SECRET`).
pub const TEST_JWT_SECRET: &str = "setjoind-test-jwt-secret-at-least-32-bytes-long!!";
pub const TEST_DB_ENC_KEY: &str = "setjoind-test-db-enc-key-32-bytes!!";
pub const TEST_INTERNAL_KEY: &str = "setjoind-internal-api-key-32-bytes-long!!";

/// RAII child process wrapper that always kills and reaps on drop.
pub struct OwnedChild {
    pub child: Child,
}

impl OwnedChild {
    pub fn spawn(cmd: &mut Command) -> Self {
        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn setjoind");
        Self { child }
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn send_sigterm(&self) {
        unsafe {
            libc::kill(self.child.id() as libc::pid_t, libc::SIGTERM);
        }
    }

    pub fn wait_exit(&mut self, timeout: Duration) -> Option<std::process::ExitStatus> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.child.try_wait().expect("try_wait") {
                return Some(status);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub fn read_stderr(&mut self) -> String {
        let mut buf = String::new();
        if let Some(stderr) = self.child.stderr.as_mut() {
            let _ = stderr.read_to_string(&mut buf);
        }
        buf
    }

    pub fn read_stdout(&mut self) -> String {
        let mut buf = String::new();
        if let Some(stdout) = self.child.stdout.as_mut() {
            let _ = stdout.read_to_string(&mut buf);
        }
        buf
    }
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// Path to the compiled `setjoind` executable.
pub fn setjoind_bin() -> &'static str {
    env!("CARGO_BIN_EXE_setjoind")
}

/// Command invoking `setjoind --subsystems=http,protocols,workers` directly.
pub fn setjoin_tokio_server_cmd() -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(setjoind_bin());
    cmd.arg("--subsystems=http,protocols,workers");
    cmd
}

pub fn setjoin_server_cmd() -> Command {
    let mut cmd = Command::new(setjoind_bin());
    cmd.arg("--subsystems=http,protocols,workers");
    cmd
}

/// Required live PostgreSQL owner DSN (`TEST_DB_DSN` or `DB_DSN`).
pub fn test_db_dsn() -> String {
    let dsn = std::env::var("TEST_DB_DSN")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("DB_DSN").ok().filter(|s| !s.is_empty()))
        .expect("TEST_DB_DSN (or DB_DSN) must point to a live schema-loaded PostgreSQL database");
    let direct = std::env::var("DB_DIRECT_DSN")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| dsn.clone());
    setjoin_conformance::harness::ensure_exclusive_db_ownership(&direct)
        .expect("acquire exclusive test DB lock");
    dsn
}

/// Constrained runtime app DSN (`DB_APP_DSN` when set, else [`test_db_dsn`]).
/// Required under Wave 1.9 (`#547`) fail-closed `FORCE RLS` startup enforcement.
pub fn app_db_dsn() -> String {
    std::env::var("DB_APP_DSN")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(test_db_dsn)
}

/// Cross-tenant worker DSN (`DB_WORKER_DSN` when set, else [`test_db_dsn`]).
pub fn worker_db_dsn() -> String {
    std::env::var("DB_WORKER_DSN")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(test_db_dsn)
}

/// Reserve a free loopback port and drop the listener immediately.
pub fn free_addr() -> SocketAddr {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local_addr")
}

/// Create a pre-populated 0600 `config.env` file inside `dir` so
/// `setjoin_boot::secrets::bootstrap` never attempts to write `/etc/mail/config.env`.
pub fn temp_config_file(dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("config.env");
    std::fs::write(&path, "# test config.env\n").expect("write temp config.env");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .expect("chmod 0600 temp config.env");
    path
}

/// Bind a temporary Unix datagram socket for `NOTIFY_SOCKET` inspection.
pub fn bind_notify_socket(dir: &Path) -> (PathBuf, UnixDatagram) {
    let path = dir.join("notify.sock");
    let sock = UnixDatagram::bind(&path).expect("bind notify socket");
    sock.set_nonblocking(true).expect("nonblocking notify sock");
    (path, sock)
}

/// Wait until a specific `sd_notify` message (e.g. `"READY=1"` or `"STOPPING=1"`)
/// arrives on `sock`, failing early with child stderr if `proc` exits.
pub fn wait_notify(
    sock: &UnixDatagram,
    proc: &mut OwnedChild,
    expected: &str,
    timeout: Duration,
) -> Vec<String> {
    let deadline = Instant::now() + timeout;
    let mut seen = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        match sock.recv(&mut buf) {
            Ok(n) => {
                let msg = String::from_utf8_lossy(&buf[..n]).into_owned();
                seen.push(msg.clone());
                if msg == expected {
                    return seen;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => panic!("notify recv error: {e}"),
        }
        if let Some(status) = proc.child.try_wait().expect("try_wait") {
            let stderr = proc.read_stderr();
            panic!(
                "setjoind exited early ({status}) before {expected:?}; seen={seen:?}\nstderr:\n{stderr}"
            );
        }
        if Instant::now() >= deadline {
            let _ = proc.child.kill();
            let _ = proc.child.wait();
            let stderr = proc.read_stderr();
            panic!("timed out waiting for {expected:?}; seen={seen:?}\nstderr:\n{stderr}");
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}

/// Drain any immediately queued datagrams from `sock`.
pub fn drain_notify(sock: &UnixDatagram) -> Vec<String> {
    let mut out = Vec::new();
    let mut buf = [0u8; 256];
    while let Ok(n) = sock.recv(&mut buf) {
        out.push(String::from_utf8_lossy(&buf[..n]).into_owned());
    }
    out
}

/// Seed an enabled test user + primary mailbox in PostgreSQL for real login + JMAP tests.
pub async fn seed_test_user(dsn: &str, email: &str, password: &str) -> i64 {
    let (client, conn) = tokio_postgres::connect(dsn, NoTls)
        .await
        .expect("connect test DB");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let domain = email.split('@').nth(1).unwrap_or("example.test");
    let username = email.split('@').next().unwrap_or("testuser");
    let domain_row = client
        .query_one(
            "INSERT INTO domains (name, is_local) VALUES ($1, TRUE)
             ON CONFLICT (name) DO UPDATE SET is_local = TRUE
             RETURNING id",
            &[&domain],
        )
        .await
        .expect("seed domain");
    let domain_id: i64 = domain_row.get(0);

    let hash = bcrypt::hash_with_result(password, 4)
        .expect("bcrypt hash")
        .format_for_version(bcrypt::Version::TwoA);

    let user_id: i64 = match client
        .query_opt(
            "SELECT id FROM users WHERE lower(email) = lower($1) LIMIT 1",
            &[&email],
        )
        .await
        .expect("lookup user")
    {
        Some(row) => {
            let id: i64 = row.get(0);
            client
                .execute(
                    "UPDATE users SET password_hash = $1, enabled = TRUE, must_change_password = FALSE, mfa_exempt = TRUE WHERE id = $2",
                    &[&hash, &id],
                )
                .await
                .expect("update user");
            id
        }
        None => client
            .query_one(
                "INSERT INTO users (username, domain_id, email, password_hash, display_name, enabled, is_local_admin, must_change_password, mfa_exempt)
                 VALUES ($1, $2, $3, $4, $5, TRUE, FALSE, FALSE, TRUE)
                 RETURNING id",
                &[&username, &domain_id, &email, &hash, &"Test User"],
            )
            .await
            .expect("insert user")
            .get(0),
    };

    if client
        .query_opt(
            "SELECT id FROM mailboxes WHERE user_id = $1 AND is_primary = TRUE LIMIT 1",
            &[&user_id],
        )
        .await
        .expect("lookup primary mailbox")
        .is_none()
    {
        client
            .execute(
                "INSERT INTO mailboxes (domain_id, user_id, email, display_name, is_primary, enabled)
                 VALUES ($1, $2, $3, $4, TRUE, TRUE)",
                &[&domain_id, &user_id, &email, &"Test User"],
            )
            .await
            .expect("seed primary mailbox");
    }

    user_id
}

/// Wait until a loopback TCP endpoint answers an HTTP GET on `path`.
pub async fn wait_http_ready(addr: SocketAddr, path: &str, timeout: Duration) {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .expect("http client");
    let url = format!("http://{addr}{path}");
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(resp) = client.get(&url).send().await {
            if resp.status().is_success() {
                return;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for HTTP readiness on {url}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

// --- Migrated from bins/setjoind/tests/common/mod.rs ---

pub mod approval_admin;
pub mod approvals;
pub mod boot;
pub mod commit;
pub mod go_oracle;
pub mod golden;
#[path = "../../src/inventory.rs"]
pub mod inventory;
pub mod mux_oracle;
pub mod problem_bytes;
pub mod recovery;
pub mod s3;
pub mod webhook_receiver;

use std::convert::Infallible;
use std::future::Future;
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
use setjoind::{Config, Gateway, RouteTable, TrustedProxies};
use tokio::net::TcpListener;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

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

/// Starts a fake upstream that answers every request with `handler`.
pub async fn fake_upstream<F, Fut>(handler: F) -> SocketAddr
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<TestBody>> + Send + 'static,
{
    let handler: Handler = Arc::new(move |req| Box::pin(handler(req)));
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

/// Starts the real gateway in front of `upstream`.
pub async fn gateway(upstream: SocketAddr, trusted: &str, routes: RouteTable) -> SocketAddr {
    gateway_with(
        upstream,
        trusted,
        routes,
        setjoind::proxy::DEFAULT_HEADER_TIMEOUT,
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
        upstream: Some(format!("http://{upstream}").parse().unwrap()),
        trusted_proxies: TrustedProxies::parse(trusted).unwrap(),
        upstream_header_timeout: header_timeout,
        edge_limit: None,
    };
    start(config, routes).await
}

/// [`gateway`] with the front-door core budget a Rust route installs.
pub async fn gateway_limited(
    upstream: SocketAddr,
    routes: RouteTable,
    limit: setjoind::jmap::limit::EdgeLimit,
) -> SocketAddr {
    let config = Config {
        upstream: Some(format!("http://{upstream}").parse().unwrap()),
        trusted_proxies: TrustedProxies::parse("").unwrap(),
        upstream_header_timeout: setjoind::proxy::DEFAULT_HEADER_TIMEOUT,
        edge_limit: Some(limit),
    };
    start(config, routes).await
}

async fn start(config: Config, routes: RouteTable) -> SocketAddr {
    let gateway = Gateway::new(config, routes).unwrap();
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

/// Unchecked read, for bodies a fake Go upstream replays (not Rust-written).
pub async fn body_bytes_unchecked(resp: Response<Incoming>) -> Bytes {
    resp.into_body().collect().await.unwrap().to_bytes()
}

pub async fn body_bytes(resp: Response<Incoming>) -> Bytes {
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    problem_bytes::check_if_problem(content_type.as_deref(), &bytes);
    bytes
}

/// An edge budget of `limit` per hour. Over budget is always Go's 429 (#357).
pub fn edge(limit: u64) -> setjoind::jmap::limit::EdgeLimit {
    use setjoind::jmap::limit::{EdgeLimit, Limiter};
    EdgeLimit::new(Limiter::new(limit, 3600))
}

/// Public fixture key accepted by the covered Go HTTP recorder as well.
pub fn recovery_keys() -> setjoind::jmap::jwks::Jwks {
    use setjoind::jmap::jwks::Jwks;
    let doc = include_bytes!("../../../../tests/conformance/jmap/test-jwks.json");
    Jwks::with_fetch(Box::new(move || Box::pin(async move { Ok(doc.to_vec()) })))
}

pub fn recovery_token(user: i64) -> String {
    recovery_token_with(user, serde_json::json!({}))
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

pub mod approval_probe;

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
    let app_pool = app.clone();
    let groups = Arc::new(setjoin_authz::groups::GroupResolver::new(app_pool.clone()));
    match worker {
        Some(wp) => {
            setjoin_authz::principals::TxFactory::with_admin_pool(app_pool, wp.admin_pool(), groups)
        }
        None => setjoin_authz::principals::TxFactory::with_group_resolver(app_pool, groups),
    }
}

#[allow(dead_code)]
pub fn tx_factory_with<W: AsWorkerExec>(
    app: &setjoin_pg::AppPool,
    worker: &W,
) -> setjoin_authz::principals::TxFactory {
    tx_factory(app, worker.as_worker_exec())
}
