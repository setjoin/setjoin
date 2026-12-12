//! Executable `/rtc` registration (#410). The signal proxy uses the configured LiveKit
//! address, defaulting to `127.0.0.1:7880`. Without LiveKit, the root mux answers.
//! The legacy global kill switch and inventory rollback must fail at startup.
use crate::common;
use crate::common::boot::Child;
use crate::common::boot::CommandBootExt;
#[path = "common/meet_fixture.rs"]
mod meet_fixture;
use common::BoxError;
use futures_util::FutureExt;
use hyper::{Request, Response};
use meet_fixture::ledger;
use serde_json::Value;
use setjoin_conformance::harness::Db;
use std::{
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Native,
    Kill,
    Rollback,
    Unconfigured,
    ForeignCredential,
    ActiveGuest,
}

// The executable's readiness worker and signal proxy share the configured LiveKit address.
fn sfu_response(
    req: Request<hyper::body::Incoming>,
    signal_hits: &AtomicUsize,
    signal_body: &'static str,
) -> Response<common::TestBody> {
    match (req.method(), req.uri().path()) {
        (&hyper::Method::POST, "/twirp/livekit.RoomService/ListRooms") => {
            Response::new(common::full(r#"{"rooms":[]}"#))
        }
        (&hyper::Method::POST, "/twirp/livekit.Egress/ListEgress") => {
            Response::new(common::full(r#"{"items":[]}"#))
        }
        _ => {
            signal_hits.fetch_add(1, Ordering::SeqCst);
            Response::new(common::full(signal_body))
        }
    }
}

#[tokio::test]
async fn executable_proxies_rtc_without_go() -> Result<(), BoxError> {
    run(Mode::Native).await
}
#[tokio::test]
async fn executable_global_kill_returns_rtc_to_go() -> Result<(), BoxError> {
    run(Mode::Kill).await
}
#[tokio::test]
async fn executable_inventory_rollback_returns_rtc_to_go() -> Result<(), BoxError> {
    run(Mode::Rollback).await
}
#[tokio::test]
async fn executable_without_livekit_answers_the_root_mux_natively() -> Result<(), BoxError> {
    run(Mode::Unconfigured).await
}
#[tokio::test]
async fn executable_unverified_credential_proxies_natively() -> Result<(), BoxError> {
    run(Mode::ForeignCredential).await
}
#[tokio::test]
async fn executable_active_guest_proxies_rtc_natively() -> Result<(), BoxError> {
    run(Mode::ActiveGuest).await
}

#[tokio::test]
async fn executable_proxies_rtc_to_configured_livekit_url_port() -> Result<(), BoxError> {
    use std::os::unix::process::CommandExt;
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("meet5-rtc-custom-url") else {
        return Ok(());
    };
    let sfu_hits = Arc::new(AtomicUsize::new(0));
    let seen = sfu_hits.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let sfu_addr = listener.local_addr()?;
    assert_ne!(
        sfu_addr.port(),
        7880,
        "test requires a non-default SFU port"
    );
    let sfu = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let seen = seen.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req| {
                    std::future::ready(Ok::<_, std::convert::Infallible>(sfu_response(
                        req, &seen, "custom-sfu",
                    )))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    let jwks = common::fake_upstream(|_| async {
        Response::builder()
            .header("content-type", "application/json")
            .body(common::full(
                include_bytes!("../../../tests/conformance/jmap/test-jwks.json").as_slice(),
            ))
            .unwrap()
    })
    .await;
    let reserved = setjoin_conformance::ports::listener().await;
    let address = reserved.local_addr()?;
    drop(reserved);
    let mut command = Command::new(env!("CARGO_BIN_EXE_setjoin-server"));
    command.arg0("gofree-meet5-gateway-custom-rtc").env_clear();
    for (key, value) in [
        ("GATEWAY_LISTEN", address.to_string()),
        ("GATEWAY_ENABLED", "true".into()),
        ("GATEWAY_AUTH_UPSTREAM", format!("http://{jwks}")),
        ("DB_DSN", db.app_dsn().to_owned()),
        ("DB_WORKER_DSN", db.worker_dsn().to_owned()),
        ("DB_DIRECT_DSN", db.direct.clone()),
        ("DB_ENCRYPTION_KEY", "22".repeat(32)),
        (
            "AUTHSERVER_JWKS_URL",
            format!("http://{jwks}/.well-known/jwks.json"),
        ),
        ("CORE_RATE_LIMIT", "100000".into()),
        ("ADMIN_RATE_LIMIT", "100000".into()),
        ("LIVEKIT_API_KEY", "meet5-key".into()),
        (
            "LIVEKIT_API_SECRET",
            "meet5-secret-meet5-secret-meet5-secret".into(),
        ),
        ("LIVEKIT_URL", format!("ws://{sfu_addr}")),
    ] {
        command.env(key, value);
    }
    let mut child = Owned(
        command
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn_boot()?,
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = child.0.try_wait()? {
            sfu.abort();
            return Err(format!("gateway exited: {status}").into());
        }
        if tokio::net::TcpStream::connect(address).await.is_ok() {
            break;
        }
        if tokio::time::Instant::now() > deadline {
            sfu.abort();
            return Err("gateway startup timeout".into());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let req = Request::builder()
        .method("GET")
        .uri("/rtc/rtc/validate?access_token=good")
        .header("host", "mail.test")
        .body(common::full(""))?;
    let resp = common::send(address, req).await;
    let status = resp.status().as_u16();
    let body = common::body_bytes(resp).await;
    drop(child);
    sfu.abort();
    let _ = sfu.await;
    if status != 200 || body.as_ref() != b"custom-sfu" {
        return Err(format!(
            "expected 200 custom-sfu, got {status} {}",
            String::from_utf8_lossy(&body)
        )
        .into());
    }
    if sfu_hits.load(Ordering::SeqCst) != 1 {
        return Err("expected configured LIVEKIT_URL SFU to receive 1 request".into());
    }
    Ok(())
}

struct GuestCleanup {
    saved_toggle: Option<Option<bool>>,
    domain: Option<i64>,
    users: Vec<i64>,
}

impl GuestCleanup {
    fn new() -> Self {
        Self {
            saved_toggle: None,
            domain: None,
            users: Vec::new(),
        }
    }

    async fn seed(&mut self, owner: &tokio_postgres::Client) -> Result<(i64, i64), BoxError> {
        let prev: Option<bool> = owner
            .query_opt(
                "SELECT enabled FROM feature_toggles WHERE key='feature.guest_accounts'",
                &[],
            )
            .await?
            .map(|r| r.get(0));
        self.saved_toggle = Some(prev);
        owner
            .execute(
                "INSERT INTO feature_toggles(key,enabled) VALUES('feature.guest_accounts',true) ON CONFLICT(key) DO UPDATE SET enabled=true",
                &[],
            )
            .await?;
        let domain: i64 = owner
            .query_one(
                "INSERT INTO domains(name,is_local) VALUES('meet5-guest-'||gen_random_uuid()::text||'.test',true) RETURNING id",
                &[],
            )
            .await?
            .get(0);
        self.domain = Some(domain);
        let mut active_user = 0;
        let mut inactive_user = 0;
        for (slot, status) in [
            (&mut active_user, "active"),
            (&mut inactive_user, "expired"),
        ] {
            let row = owner
                .query_one(
                    "INSERT INTO users(username,domain_id,email,display_name,password_hash) VALUES('meet5-guest-'||gen_random_uuid()::text,(SELECT id FROM domains WHERE name='guest.invalid'),'meet5-guest-'||gen_random_uuid()::text||'@example.test','meet5 guest','x') RETURNING id, email",
                    &[],
                )
                .await?;
            let user: i64 = row.get(0);
            let guest_email: String = row.get(1);
            self.users.push(user);
            owner
                .execute(
                    "INSERT INTO guest_accounts(user_id,invited_email,invited_by_email,host_domain_id,status) VALUES($1,$2,'inviter@example.test',$3,$4)",
                    &[&user, &guest_email, &domain, &status],
                )
                .await?;
            *slot = user;
        }
        Ok((active_user, inactive_user))
    }

    async fn cleanup(&self, owner: &tokio_postgres::Client) -> Result<(), BoxError> {
        if let Some(saved_toggle) = self.saved_toggle {
            if let Some(prev) = saved_toggle {
                owner
                    .execute(
                        "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.guest_accounts'",
                        &[&prev],
                    )
                    .await?;
            } else {
                owner
                    .execute(
                        "DELETE FROM feature_toggles WHERE key='feature.guest_accounts'",
                        &[],
                    )
                    .await?;
            }
        }
        for user in &self.users {
            owner
                .execute("DELETE FROM guest_accounts WHERE user_id=$1", &[user])
                .await?;
            owner
                .execute("DELETE FROM users WHERE id=$1", &[user])
                .await?;
        }
        if let Some(domain) = self.domain {
            owner
                .execute("DELETE FROM domains WHERE id=$1", &[&domain])
                .await?;
        }
        Ok(())
    }
}

type Probe = (
    &'static str,
    &'static str,
    Vec<(&'static str, String)>,
    u16,
    Option<&'static str>,
);

fn guest_probes(active_user: i64, inactive_user: i64) -> Vec<Probe> {
    let active_auth = format!("Bearer {}", common::recovery_token(active_user));
    let scoped_active_auth = format!(
        "Bearer {}",
        common::recovery_token_with(active_user, serde_json::json!({"scp": "rtc"}))
    );
    let inactive_auth = format!("Bearer {}", common::recovery_token(inactive_user));
    let scoped_inactive_auth = format!(
        "Bearer {}",
        common::recovery_token_with(inactive_user, serde_json::json!({"scp": "rtc"}))
    );
    vec![
        (
            "GET",
            "/rtc/rtc/validate?access_token=good",
            vec![("authorization", active_auth.clone())],
            200,
            Some("success"),
        ),
        (
            "GET",
            "/rtc",
            vec![("authorization", active_auth.clone())],
            200,
            Some("success"),
        ),
        (
            "GET",
            "/api/rtc/rtc/validate?access_token=good",
            vec![("authorization", active_auth.clone())],
            200,
            Some("success"),
        ),
        (
            "GET",
            "/api/%72tc/rtc/validate?access_token=good",
            vec![("authorization", active_auth.clone())],
            200,
            Some("success"),
        ),
        (
            "GET",
            "/api/%72tc/rtc/validate?access_token=good",
            vec![("authorization", scoped_active_auth)],
            200,
            Some("success"),
        ),
        (
            "GET",
            "/api/%72tc/rtc/validate?access_token=good",
            vec![("authorization", scoped_inactive_auth)],
            401,
            None,
        ),
        (
            "POST",
            "/rtc",
            vec![("authorization", active_auth)],
            404,
            Some("404 page not found\n"),
        ),
        (
            "GET",
            "/rtc",
            vec![("authorization", inactive_auth.clone())],
            401,
            None,
        ),
        (
            "GET",
            "/rtc/%ZZ",
            vec![("authorization", inactive_auth.clone())],
            400,
            Some(""),
        ),
        (
            "POST",
            "/rtc/%+a",
            vec![
                ("origin", "https://evil.example".to_owned()),
                ("authorization", inactive_auth),
            ],
            400,
            Some(""),
        ),
    ]
}

async fn run_probes(
    address: std::net::SocketAddr,
    probes: &[Probe],
) -> Result<(usize, usize), BoxError> {
    let mut count = 0;
    let mut expected_sfu = 0;
    for (method, uri, headers, want, text) in probes {
        let mut request = Request::builder()
            .method(*method)
            .uri(*uri)
            .header("host", "mail.test");
        for (k, v) in headers {
            request = request.header(*k, v.as_str());
        }
        let response = common::send(address, request.body(common::full(""))?).await;
        let status = response.status().as_u16();
        let body = common::body_bytes(response).await;
        let body_ok = match text {
            Some(exact) => body == exact.as_bytes(),
            None => String::from_utf8_lossy(&body).contains("Unauthorized"),
        };
        if status != *want || !body_ok {
            return Err(format!(
                "{method} {uri}: {status} {}",
                String::from_utf8_lossy(&body)
            )
            .into());
        }
        if *want == 200 {
            expected_sfu += 1;
        }
        count += 1;
    }
    Ok((count, expected_sfu))
}

#[tokio::test]
async fn standalone_rtc_route_enforces_guest_belt_natively() -> Result<(), BoxError> {
    use setjoin_http_adapters::{rtc::RtcRoute, TrustedProxies};
    use setjoind::{Config, Gateway, RouteTable};
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("meet5-rtc-standalone-guest") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let mut guest_cleanup = GuestCleanup::new();
    struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);
    impl<T> Drop for AbortOnDrop<T> {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let result = std::panic::AssertUnwindSafe(async {
        let (active_user, inactive_user) = guest_cleanup.seed(&owner).await?;
        let go_hits = Arc::new(AtomicUsize::new(0));
        let go_seen = go_hits.clone();
        let go = common::fake_upstream(move |_| {
            let go_seen = go_seen.clone();
            async move {
                go_seen.fetch_add(1, Ordering::SeqCst);
                Response::builder()
                    .status(218)
                    .body(common::full("from go"))
                    .unwrap()
            }
        })
        .await;
        let sfu_hits = Arc::new(AtomicUsize::new(0));
        let sfu_seen = sfu_hits.clone();
        let sfu_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let sfu_addr = sfu_listener.local_addr()?;
        let _sfu = AbortOnDrop(tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = sfu_listener.accept().await else {
                    return;
                };
                let sfu_seen = sfu_seen.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |_req| {
                        let sfu_seen = sfu_seen.clone();
                        async move {
                            sfu_seen.fetch_add(1, Ordering::SeqCst);
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(200)
                                    .body(common::full("success"))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                        .await;
                });
            }
        }));
        let patient = Duration::from_secs(30);
        let exec = setjoin_pg::AppPool::from_dsn_with(
            db.app.as_deref().unwrap_or(&db.dsn),
            2,
            setjoin_pg::Timeouts {
                pool_wait: patient,
                create: patient,
                statement: patient,
            },
        )
        .map_err(|e| e.0)?;
        let rtc = RtcRoute::new(
            exec,
            Arc::new(common::recovery_keys()),
            "mailserver".into(),
            true,
            sfu_addr,
        );
        let gateway = Gateway::new(
            Config {
                upstream: Some(format!("http://{go}").parse()?),
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::proxy_all().with(rtc),
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let _server = AbortOnDrop(tokio::spawn(gateway.serve(listener)));
        let probes = guest_probes(active_user, inactive_user);
        let (_, expected_sfu) = run_probes(address, &probes).await?;
        let unclean_req = Request::builder()
            .method("GET")
            .uri("/rtc//validate")
            .header("host", "mail.test")
            .header(
                "authorization",
                format!("Bearer {}", common::recovery_token(inactive_user)),
            )
            .body(common::full(""))?;
        let unclean_resp = common::send(address, unclean_req).await;
        if unclean_resp.status().as_u16() != 307 {
            return Err(format!(
                "expected 307 before guest check, got {}",
                unclean_resp.status()
            )
            .into());
        }
        owner
            .execute(
                "UPDATE feature_toggles SET enabled=false WHERE key='feature.guest_accounts'",
                &[],
            )
            .await?;
        let off_req = Request::builder()
            .method("GET")
            .uri("/rtc")
            .header("host", "mail.test")
            .header(
                "authorization",
                format!("Bearer {}", common::recovery_token(active_user)),
            )
            .body(common::full(""))?;
        let off_resp = common::send(address, off_req).await;
        let off_status = off_resp.status().as_u16();
        let off_body = common::body_bytes(off_resp).await;
        if off_status != 404 || off_body.as_ref() != b"404 page not found\n" {
            return Err(format!(
                "program-OFF guest: {off_status} {}",
                String::from_utf8_lossy(&off_body)
            )
            .into());
        }
        let broken_exec = setjoin_pg::AppPool::from_dsn_with(
            "postgres://setjoin:x@127.0.0.1:1/x",
            1,
            setjoin_pg::Timeouts {
                pool_wait: Duration::from_millis(100),
                create: Duration::from_millis(100),
                statement: Duration::from_millis(100),
            },
        )
        .map_err(|e| e.0)?;
        let broken_gateway = Gateway::new(
            Config {
                upstream: None,
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::proxy_all().with(RtcRoute::new(
                broken_exec,
                Arc::new(common::recovery_keys()),
                "mailserver".into(),
                true,
                sfu_addr,
            )),
        )?;
        let broken_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let broken_addr = broken_listener.local_addr()?;
        let _broken_server = AbortOnDrop(tokio::spawn(broken_gateway.serve(broken_listener)));
        let unavail_req = Request::builder()
            .method("GET")
            .uri("/rtc")
            .header("host", "mail.test")
            .header(
                "authorization",
                format!("Bearer {}", common::recovery_token(active_user)),
            )
            .body(common::full(""))?;
        let unavail_resp = common::send(broken_addr, unavail_req).await;
        if unavail_resp.status().as_u16() != 503 {
            return Err(format!(
                "expected 503 when DB unavailable, got {}",
                unavail_resp.status()
            )
            .into());
        }
        if go_hits.load(Ordering::SeqCst) != 0 {
            return Err("expected zero Go hits".into());
        }
        if sfu_hits.load(Ordering::SeqCst) != expected_sfu {
            return Err("unexpected SFU request count".into());
        }
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    guest_cleanup.cleanup(&owner).await?;
    match result {
        Ok(r) => r,
        Err(p) => std::panic::resume_unwind(p),
    }
}

struct Owned(Child);
impl Drop for Owned {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            // The unreaped Child owns this PID; it cannot be reused by another task.
            unsafe {
                libc::kill(self.0.id() as i32, libc::SIGTERM);
            }
            for _ in 0..50 {
                if self.0.try_wait().ok().flatten().is_some() {
                    return;
                }
                #[allow(
                    clippy::disallowed_methods,
                    reason = "synchronous test harness polling/teardown"
                )]
                std::thread::sleep(Duration::from_millis(100));
            }
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

async fn run(mode: Mode) -> Result<(), BoxError> {
    use std::os::unix::process::CommandExt;
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("meet5-rtc-executable") else {
        return Ok(());
    };
    let to_go = matches!(mode, Mode::Kill | Mode::Rollback);
    let owner = if matches!(mode, Mode::ActiveGuest | Mode::Unconfigured) {
        Some(db.connect().await?)
    } else {
        None
    };
    let mut guest_cleanup = GuestCleanup::new();
    let result = std::panic::AssertUnwindSafe(async {
        let mut guest_ids = None;
        if let Some(owner) = &owner {
            guest_ids = Some(guest_cleanup.seed(owner).await?);
        }
        let go_hits = Arc::new(AtomicUsize::new(0));
        let observed = go_hits.clone();
        let go = common::fake_upstream(move |_| {
            let observed = observed.clone();
            async move {
                observed.fetch_add(1, Ordering::SeqCst);
                Response::builder().status(218).body(common::full("from go")).unwrap()
            }
        })
        .await;
        // Go's hard-coded SFU signal address; a busy port is a test failure.
        let sfu_hits = Arc::new(AtomicUsize::new(0));
        let seen = sfu_hits.clone();
        let sfu_requests = Arc::new(AtomicUsize::new(0));
        let requests = sfu_requests.clone();
        // The previous case's SFU task may still be unwinding its listener: wait briefly for
        // the port, then fail (a port held by something else stays a failure).
        let mut attempts = 0;
        let listener = loop {
            match tokio::net::TcpListener::bind("127.0.0.1:7880").await {
                Ok(listener) => break listener,
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse && attempts < 100 => {
                    attempts += 1;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(error) => return Err(error.into()),
            }
        };
        let sfu = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else { return };
                let seen = seen.clone();
                let requests = requests.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |req| {
                        requests.fetch_add(1, Ordering::SeqCst);
                        std::future::ready(Ok::<_, std::convert::Infallible>(sfu_response(
                            req, &seen, "success",
                        )))
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        let jwks = common::fake_upstream(|_| async {
            Response::builder()
                .header("content-type", "application/json")
                .body(common::full(
                    include_bytes!("../../../tests/conformance/jmap/test-jwks.json").as_slice(),
                ))
                .unwrap()
        })
        .await;
        let reserved = setjoin_conformance::ports::listener().await;
        let address = reserved.local_addr()?;
        drop(reserved);
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../test-results/gofree-meet5");
        std::fs::create_dir_all(&dir)?;
        let tag = format!("{}", std::process::id());
        let log = std::fs::File::create(dir.join(format!("gofree-meet5-rtc-exec-{tag}.log")))?;
        let mut command = Command::new(env!("CARGO_BIN_EXE_setjoin-server"));
        command.arg0("gofree-meet5-gateway").env_clear();
        for (key, value) in [
            ("GATEWAY_LISTEN", address.to_string()),
            ("GATEWAY_ENABLED", (mode != Mode::Kill).to_string()),
            ("GATEWAY_AUTH_UPSTREAM", format!("http://{jwks}")),
            ("DB_DSN", db.app_dsn().to_owned()),
            ("DB_WORKER_DSN", db.worker_dsn().to_owned()),
            ("DB_DIRECT_DSN", db.direct.clone()),
            ("DB_ENCRYPTION_KEY", "22".repeat(32)),
            ("AUTHSERVER_JWKS_URL", format!("http://{jwks}/.well-known/jwks.json")),
            ("CORE_RATE_LIMIT", "100000".into()),
            ("ADMIN_RATE_LIMIT", "100000".into()),
        ] {
            command.env(key, value);
        }
        let mut _spa_guard = None;
        if mode == Mode::Unconfigured {
            struct RemoveDir(std::path::PathBuf);
            impl Drop for RemoveDir {
                fn drop(&mut self) {
                    let _ = std::fs::remove_dir_all(&self.0);
                }
            }
            let spa_dir = dir.join(format!("spa-{tag}"));
            std::fs::create_dir_all(spa_dir.join("_app"))?;
            std::fs::write(spa_dir.join("index.html"), "<html>spa</html>")?;
            std::fs::write(
                spa_dir.join("_app/version.json"),
                r#"{"version":"rtc-test-1"}"#,
            )?;
            std::fs::write(
                spa_dir.join("static-representations.v1.json"),
                r#"{"schemaVersion":1,"buildId":"rtc-test-1","assets":[{"path":"/index.html","identityBytes":16,"identitySha256":"188de08849366011502c4c7899a28cea27d7895d8ae936327be5febcc8103b0e"},{"path":"/_app/version.json","identityBytes":24,"identitySha256":"33b90da906b6b41be35ccdad735e0c5aa9b7cd1228cdb46e75815b28d66892a8"}]}"#,
            )?;
            command.env("WEBSITE_DIR", &spa_dir);
            _spa_guard = Some(RemoveDir(spa_dir));
        } else {
            command
                .env("LIVEKIT_API_KEY", "meet5-key")
                .env("LIVEKIT_API_SECRET", "meet5-secret-meet5-secret-meet5-secret")
                .env("LIVEKIT_URL", "ws://127.0.0.1:7880");
        }
        if to_go {
            command.env("GATEWAY_UPSTREAM", format!("http://{go}"));
        }
        let rollback_file = dir.join(format!("gofree-meet5-rollback-{tag}.json"));
        if mode == Mode::Rollback {
            let mut inventory: Value = serde_json::from_str(setjoind::inventory::BUNDLED)?;
            let mut flipped = 0;
            for row in inventory["routes"].as_array_mut().unwrap() {
                if row["family"] == "F13"
                    && row["state"] == "ON"
                    && row["path"].as_str().is_some_and(|p| p == "/rtc" || p == "/rtc/")
                {
                    row["state"] = "OFF".into();
                    row["upstream"] = "go-mail".into();
                    flipped += 1;
                }
            }
            assert_eq!(flipped, 2, "both /rtc rows are ON in the bundled inventory");
            std::fs::write(&rollback_file, inventory.to_string())?;
            command.env("GATEWAY_ROUTE_INVENTORY", &rollback_file);
        }
        if let Ok(path) = std::env::var("LLVM_PROFILE_FILE") {
            command.env("LLVM_PROFILE_FILE", path);
        }
        ledger(&format!("Plan gofree-meet5-gateway executable at {address}, assigned DB only; fake SFU on 127.0.0.1:7880"))?;
        let mut child = Owned(
            command
                .stdout(Stdio::from(log.try_clone()?))
                .stderr(Stdio::from(log))
                .spawn_boot()?,
        );
        ledger(&format!("Started gofree-meet5-gateway PID {}", child.0.id()))?;
        if to_go {
            let mut exited = None;
            for _ in 0..500 {
                if let Some(status) = child.0.try_wait()? {
                    exited = Some(status);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let pid = child.0.id();
            drop(child);
            sfu.abort();
            let _ = sfu.await;
            if mode == Mode::Rollback && rollback_file.exists() {
                std::fs::remove_file(&rollback_file)?;
            }
            ledger(&format!("Stopped/reaped gofree-meet5-gateway PID {pid}; fake SFU closed"))?;
            if !exited.is_some_and(|s| !s.success()) {
                return Err(format!("gateway rollback/kill should have been rejected: {exited:?}").into());
            }
            if go_hits.load(Ordering::SeqCst) != 0 || sfu_requests.load(Ordering::SeqCst) != 0 {
                return Err("unexpected Go or SFU request count".into());
            }
            return Ok::<_, BoxError>(());
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = child.0.try_wait()? {
                return Err(format!("gateway exited: {status}").into());
            }
            if tokio::net::TcpStream::connect(address).await.is_ok() {
                break;
            }
            if tokio::time::Instant::now() > deadline {
                return Err("gateway startup timeout".into());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let probes: Vec<Probe> = match mode {
            Mode::ForeignCredential => vec![(
                "GET",
                "/rtc/rtc/validate?access_token=good",
                vec![("authorization", "Bearer not-a-token".to_owned())],
                200,
                Some("success"),
            )],
            Mode::ActiveGuest => {
                let (active_user, inactive_user) = guest_ids.unwrap();
                guest_probes(active_user, inactive_user)
            }
            Mode::Unconfigured => {
                let (_, inactive_user) = guest_ids.unwrap();
                let inactive_auth = format!("Bearer {}", common::recovery_token(inactive_user));
                vec![
                    ("GET", "/rtc", vec![], 200, Some("<html>spa</html>")),
                    (
                        "GET",
                        "/rtc/rtc/validate?access_token=good",
                        vec![("authorization", inactive_auth.clone())],
                        200,
                        Some("<html>spa</html>"),
                    ),
                    ("POST", "/%72tc", vec![], 404, Some("404 page not found\n")),
                    (
                        "GET",
                        "/api/rtc/rtc/validate?access_token=good",
                        vec![],
                        404,
                        Some("404 page not found\n"),
                    ),
                    (
                        "GET",
                        "/api/%72tc/rtc/validate?access_token=good",
                        vec![],
                        404,
                        Some("404 page not found\n"),
                    ),
                    (
                        "GET",
                        "/api/rtc/rtc/validate?access_token=good",
                        vec![("authorization", inactive_auth)],
                        401,
                        None,
                    ),
                ]
            }
            Mode::Native => vec![
                ("GET", "/rtc/rtc/validate?access_token=good", vec![], 200, Some("success")),
                ("GET", "/rtc", vec![], 200, Some("success")),
                ("GET", "/api/rtc/rtc/validate?access_token=good", vec![], 200, Some("success")),
                ("GET", "/api/%72tc/rtc/validate?access_token=good", vec![], 200, Some("success")),
            ],
            Mode::Kill | Mode::Rollback => vec![
                ("GET", "/rtc/rtc/validate?access_token=good", vec![], 218, Some("from go")),
                ("GET", "/rtc", vec![], 218, Some("from go")),
                ("GET", "/api/rtc/rtc/validate?access_token=good", vec![], 218, Some("from go")),
                ("GET", "/api/%72tc/rtc/validate?access_token=good", vec![], 218, Some("from go")),
            ],
        };
        let (count, expected_sfu) = run_probes(address, &probes).await?;
        if mode != Mode::Kill {
            let metrics = common::send(
                address,
                Request::builder().uri("/_gateway/metrics").body(common::full(""))?,
            )
            .await;
            let text = String::from_utf8(common::body_bytes(metrics).await.to_vec())?;
            let n = if to_go { count } else { 0 };
            if !text.contains(&format!("setjoin_gateway_proxied_to_go_total {n}\n")) {
                return Err(format!("proxy counters: {text}").into());
            }
        }
        if go_hits.load(Ordering::SeqCst) != if to_go { count } else { 0 } {
            return Err("unexpected Go request count".into());
        }
        let expected_sfu = if mode == Mode::Unconfigured { 0 } else { expected_sfu };
        if sfu_hits.load(Ordering::SeqCst) != expected_sfu {
            return Err("unexpected SFU request count".into());
        }
        let pid = child.0.id();
        drop(child);
        sfu.abort();
        let _ = sfu.await;
        ledger(&format!("Stopped/reaped gofree-meet5-gateway PID {pid}; fake SFU closed"))?;
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    if let Some(owner) = &owner {
        guest_cleanup.cleanup(owner).await?;
    }
    match result {
        Ok(r) => r,
        Err(p) => std::panic::resume_unwind(p),
    }
}
