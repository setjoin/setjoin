//! In-process `setjoind::run_subsystems` boot & graceful shutdown coverage.
use std::sync::Arc;
use std::time::Duration;

use setjoin_boot::Subsystems;
use setjoin_conformance::harness::Db;
use setjoin_http_adapters::configuration::{Runtime as ConfigRuntime, Settings};
use setjoind::activation::{capture_from_env, SdNotify};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream, UnixDatagram};
use tokio_util::sync::CancellationToken;

async fn cancel_on_sd_ready(sock: UnixDatagram, stop: CancellationToken, label: &str) {
    let mut buf = [0u8; 1024];
    let ready = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let n = sock.recv(&mut buf).await.expect("recv sd_notify");
            let msg = String::from_utf8_lossy(&buf[..n]);
            if msg.split('\n').any(|line| line == "READY=1") {
                return;
            }
        }
    })
    .await;
    stop.cancel();
    ready.unwrap_or_else(|_| panic!("{label}: timed out waiting for SdNotify READY=1"));
}

async fn run_in_child(case: &'static str) -> bool {
    if std::env::var("SETJOIN_IN_PROCESS_BOOT_CHILD").as_deref() != Ok(case) {
        let db = Db::for_case("setjoind_in_process_boot")
            .expect("database fixture required (set TEST_DB_DSN or DB_DSN)");
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg_path = crate::host_fixture::temp_config_file(tmp.path());
        let exe = std::env::current_exe().expect("current_exe");
        let app_dsn = db.app_dsn().to_owned();
        let worker_dsn = db.worker_dsn().to_owned();
        let direct_dsn = db.direct.clone();
        let owner_dsn = db.dsn.clone();

        let output = tokio::task::spawn_blocking(move || {
            let _keep_tmp = &tmp;
            std::process::Command::new(exe)
                .args(["--exact", case, "--nocapture", "--test-threads=1"])
                .env("SETJOIN_IN_PROCESS_BOOT_CHILD", case)
                .env("DB_DSN", app_dsn)
                .env("DB_WORKER_DSN", worker_dsn)
                .env("DB_DIRECT_DSN", direct_dsn)
                .env("DB_OWNER_DSN", owner_dsn)
                .env_remove("SETJOIN_CONFIG")
                .env("CONFIG_PATH", &cfg_path)
                .env("LISTEN_ADDR", "127.0.0.1:0")
                .env("GATEWAY_LISTEN", "127.0.0.1:0")
                .env("JWT_SECRET", crate::host_fixture::TEST_JWT_SECRET)
                .env("JWT_SIGNING_ALG", "ES256")
                .env("CRYPTO_ALGORITHM_PROFILE", "standard")
                .env("DB_ENCRYPTION_KEY", crate::host_fixture::TEST_DB_ENC_KEY)
                .env("AUDIT_HMAC_KEY", "setjoind-inproc-hmac-key-32-bytes!!")
                .env("INTERNAL_API_KEY", crate::host_fixture::TEST_INTERNAL_KEY)
                .env("RUST_WORKERS_ON", "")
                .env_remove("NOTIFY_SOCKET")
                .output()
                .expect("spawn in_process_boot child")
        })
        .await
        .expect("spawn_blocking join");

        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "in_process_boot child failed (status={:?}):\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return true;
    }
    false
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn setjoind_run_subsystems_boots_and_shuts_down_in_process() {
    if run_in_child("in_process_boot::setjoind_run_subsystems_boots_and_shuts_down_in_process")
        .await
    {
        return;
    }
    let sock_dir = tempfile::tempdir().expect("notify tempdir");

    // Child branch: environment variables were set cleanly before process start.
    // 1. Unified auth + http in-process boot & graceful shutdown (cancel only after READY=1)
    let sub_both = Subsystems {
        http: true,
        auth: true,
        protocols: false,
        workers: false,
    };
    let env_vec: Vec<(String, String)> = std::env::vars().collect();
    let settings = Settings::load_ordered(&env_vec).expect("Settings::load_ordered");
    settings.install_startup_environment();
    let cfg = Arc::new(ConfigRuntime::new_ordered(env_vec, settings).expect("ConfigRuntime"));
    let captured = capture_from_env().expect("capture_from_env");
    let activated = captured.into_activated().expect("into_activated");
    let posture = Arc::new(
        setjoin_boot::run_for_subsystems(sub_both, true)
            .await
            .expect("boot posture"),
    );
    let sock_path1 = sock_dir.path().join("notify1.sock");
    let sock1 = UnixDatagram::bind(&sock_path1).expect("bind notify1.sock");
    let notify1 = SdNotify::from_socket(Some(sock_path1.to_string_lossy().into_owned()));
    let stop1 = CancellationToken::new();
    let ready1_task = tokio::spawn(cancel_on_sd_ready(sock1, stop1.clone(), "auth+http"));
    let res1 =
        setjoind::run_subsystems(sub_both, cfg, activated, notify1, stop1, posture.clone()).await;
    ready1_task.await.expect("ready1 watcher");
    assert!(res1.is_ok(), "run_subsystems(auth+http) failed: {res1:?}");

    // 2. Auth-only in-process boot & graceful shutdown (cancel only after READY=1)
    let sub_auth = Subsystems {
        http: false,
        auth: true,
        protocols: false,
        workers: false,
    };
    let env_vec2: Vec<(String, String)> = std::env::vars().collect();
    let settings2 = Settings::load_ordered(&env_vec2).expect("Settings::load_ordered 2");
    let cfg2 = Arc::new(ConfigRuntime::new_ordered(env_vec2, settings2).expect("ConfigRuntime 2"));
    let activated2 = capture_from_env().unwrap().into_activated().unwrap();
    let sock_path2 = sock_dir.path().join("notify2.sock");
    let sock2 = UnixDatagram::bind(&sock_path2).expect("bind notify2.sock");
    let notify2 = SdNotify::from_socket(Some(sock_path2.to_string_lossy().into_owned()));
    let stop2 = CancellationToken::new();
    let ready2_task = tokio::spawn(cancel_on_sd_ready(sock2, stop2.clone(), "auth-only"));
    let res2 = setjoind::run_subsystems(sub_auth, cfg2, activated2, notify2, stop2, posture).await;
    ready2_task.await.expect("ready2 watcher");
    assert!(res2.is_ok(), "run_subsystems(auth-only) failed: {res2:?}");
}

#[tokio::test]
async fn cancelled_startup_closes_activated_ports_without_starting_peers_or_notifying() {
    use setjoind::activation::Activated;
    use setjoind::runtime::{run_with_options, RuntimeOptions};
    use std::future::{poll_fn, Future};
    use std::task::Poll;
    use tokio::net::TcpListener;

    if run_in_child(
        "in_process_boot::cancelled_startup_closes_activated_ports_without_starting_peers_or_notifying",
    )
    .await
    {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (path, socket) = crate::host_fixture::bind_notify_socket(tmp.path());
    let notify = SdNotify::from_socket(Some(path.to_string_lossy().into_owned()));
    let env = std::env::vars().collect::<Vec<_>>();
    let settings = Settings::load_ordered(&env).unwrap();
    let cfg = Arc::new(ConfigRuntime::new_ordered(env, settings).unwrap());
    let mut unwanted = Vec::new();
    for selected in ["auth", "auth,http", "http,workers"] {
        let subsystems = Subsystems::parse(selected).unwrap();
        let posture = Arc::new(
            setjoin_boot::run_for_subsystems(subsystems, true)
                .await
                .unwrap(),
        );
        for during_preflight in [false, true] {
            let stop = CancellationToken::new();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let mut activated = Activated::default();
            let (ran, mut started) = tokio::sync::oneshot::channel();
            let mut host = Box::pin(async {
                if subsystems.auth {
                    activated.auth = Some(listener);
                    setjoind::run_subsystems(
                        subsystems,
                        cfg.clone(),
                        activated,
                        notify.clone(),
                        stop.clone(),
                        posture.clone(),
                    )
                    .await
                } else {
                    activated.http = Some(listener);
                    let mut options = RuntimeOptions::new(
                        subsystems,
                        activated,
                        notify.clone(),
                        stop.clone(),
                        posture.clone(),
                    );
                    options.extra_tasks.push(Box::pin(async move {
                        let _ = ran.send(());
                    }));
                    run_with_options(cfg.clone(), options).await
                }
            });
            if during_preflight {
                // Yield exactly once at the first asynchronous startup step.
                let first = poll_fn(|cx| Poll::Ready(host.as_mut().poll(cx))).await;
                assert!(first.is_pending());
            }
            stop.cancel();
            tokio::time::timeout(Duration::from_secs(20), host)
                .await
                .expect("cancelled boot")
                .unwrap();
            TcpListener::bind(addr).await.expect("listener released");
            let events = crate::host_fixture::drain_notify(&socket);
            // Closed proves the deferred peer was dropped. Empty could mean
            // the host detached a task that simply has not been polled yet.
            let deferred = started.try_recv();
            if !events.is_empty()
                || deferred != Err(tokio::sync::oneshot::error::TryRecvError::Closed)
            {
                unwanted.push((selected, during_preflight, events, deferred));
            }
        }
    }
    assert!(unwanted.is_empty(), "cancelled host started: {unwanted:?}");
}

// READY is a synchronization boundary. On a single-threaded runtime, send
// the signal before a newly spawned task gets another turn to register it.
#[tokio::test]
async fn auth_accepts_sigint_as_soon_as_readiness_is_announced() {
    use std::future::{poll_fn, Future};
    use std::task::Poll;

    if run_in_child("in_process_boot::auth_accepts_sigint_as_soon_as_readiness_is_announced").await
    {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (path, socket) = crate::host_fixture::bind_notify_socket(tmp.path());
    let notify = SdNotify::from_socket(Some(path.to_string_lossy().into_owned()));
    let subsystems = Subsystems::parse("auth").unwrap();
    let env = std::env::vars().collect::<Vec<_>>();
    let settings = Settings::load_ordered(&env).unwrap();
    let cfg = Arc::new(ConfigRuntime::new_ordered(env, settings).unwrap());
    let posture = Arc::new(
        setjoin_boot::run_for_subsystems(subsystems, true)
            .await
            .unwrap(),
    );
    let mut host = Box::pin(setjoind::run_subsystems(
        subsystems,
        cfg,
        Default::default(),
        notify,
        CancellationToken::new(),
        posture,
    ));
    tokio::time::timeout(
        Duration::from_secs(20),
        poll_fn(|cx| {
            if let Poll::Ready(result) = host.as_mut().poll(cx) {
                panic!("host stopped before readiness: {result:?}");
            }
            let mut msg = [0; 64];
            match socket.recv(&mut msg) {
                Ok(n) => {
                    assert_eq!(&msg[..n], b"READY=1");
                    Poll::Ready(())
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => Poll::Pending,
                Err(err) => panic!("readiness socket: {err}"),
            }
        }),
    )
    .await
    .expect("auth readiness");
    // SAFETY: this isolated test process signals only its own thread.
    assert_eq!(unsafe { libc::raise(libc::SIGINT) }, 0);
    tokio::time::timeout(Duration::from_secs(30), host)
        .await
        .expect("auth drain")
        .unwrap();
    assert_eq!(crate::host_fixture::drain_notify(&socket), ["STOPPING=1"]);
}

// A TLS preflight failure after accepting ownership of activated sockets
// must close all local copies and cancel the shared host without READY.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_tls_failure_cancels_the_host_and_closes_every_activated_listener() {
    use setjoind::activation::Activated;
    use tokio::net::TcpListener;

    if run_in_child(
        "in_process_boot::auth_tls_failure_cancels_the_host_and_closes_every_activated_listener",
    )
    .await
    {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let mut env = std::env::vars().collect::<Vec<_>>();
    for (key, file) in [
        ("TLS_CERT", "absent-cert.pem"),
        ("TLS_KEY", "absent-key.pem"),
    ] {
        env.push((
            key.into(),
            tmp.path().join(file).to_string_lossy().into_owned(),
        ));
    }
    let settings = Settings::load_ordered(&env).unwrap();
    let cfg = Arc::new(ConfigRuntime::new_ordered(env, settings).unwrap());
    for selected in ["auth", "auth,http"] {
        let subsystems = Subsystems::parse(selected).unwrap();
        let posture = Arc::new(
            setjoin_boot::run_for_subsystems(subsystems, true)
                .await
                .unwrap(),
        );
        let path = tmp.path().join(format!("{selected}.sock"));
        let socket = std::os::unix::net::UnixDatagram::bind(&path).unwrap();
        socket.set_nonblocking(true).unwrap();
        let notify = SdNotify::from_socket(Some(path.to_string_lossy().into_owned()));
        let stop = CancellationToken::new();
        let auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut addrs = vec![auth.local_addr().unwrap()];
        let mut activated = Activated {
            auth: Some(auth),
            ..Activated::default()
        };
        if subsystems.http {
            let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
            addrs.push(http.local_addr().unwrap());
            activated.http = Some(http);
        }
        let err = setjoind::run_subsystems(
            subsystems,
            cfg.clone(),
            activated,
            notify,
            stop.clone(),
            posture,
        )
        .await
        .unwrap_err();
        assert!(err.contains("absent-cert.pem"), "{err}");
        for addr in addrs {
            TcpListener::bind(addr)
                .await
                .expect("activated descriptor closed");
        }
        assert!(crate::host_fixture::drain_notify(&socket).is_empty());
        assert!(
            stop.is_cancelled(),
            "{selected}: host still running after failed startup"
        );
    }
}

// ARCH-037 gives all subsystems one drain budget. Keep this runtime alive
// past shutdown so process exit cannot mask a detached listener.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn workers_and_listeners_drain_together_and_release_a_stalled_listener() {
    use setjoind::activation::Activated;
    use setjoind::runtime::{run_with_options, spawn_listen_hub, RuntimeOptions};
    use tokio::net::TcpListener;
    use tokio::sync::{oneshot, Barrier};
    use tokio::time::timeout;

    if run_in_child(
        "in_process_boot::workers_and_listeners_drain_together_and_release_a_stalled_listener",
    )
    .await
    {
        return;
    }
    let subsystems = Subsystems::parse("http,workers").unwrap();
    let env = std::env::vars().collect::<Vec<_>>();
    let settings = Settings::load_ordered(&env).unwrap();
    let cfg = Arc::new(ConfigRuntime::new_ordered(env, settings).unwrap());
    let posture = Arc::new(
        setjoin_boot::run_for_subsystems(subsystems, true)
            .await
            .unwrap(),
    );
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("drain.sock");
    let socket = UnixDatagram::bind(&path).unwrap();
    let notify = SdNotify::from_socket(Some(path.to_string_lossy().into_owned()));
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http.local_addr().unwrap();
    let activated = Activated {
        http: Some(http),
        ..Activated::default()
    };
    let stop = CancellationToken::new();
    let mut options = RuntimeOptions::new(subsystems, activated, notify, stop.clone(), posture);
    let budget = Duration::from_secs(3);
    options.drain_timeout = budget;
    let (hub, _guard) = spawn_listen_hub(std::env::var("DB_DIRECT_DSN").unwrap()).unwrap();
    timeout(Duration::from_secs(5), hub.wait_connected())
        .await
        .expect("LISTEN connection")
        .unwrap();
    options.listen_hub = Some(hub.clone());

    let blocked = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let blocked_addr = blocked.local_addr().unwrap();
    let cooperative = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cooperative_addr = cooperative.local_addr().unwrap();
    let rendezvous = Arc::new(Barrier::new(2));
    let (drained, mut settled) = oneshot::channel();
    let peer = rendezvous.clone();
    let cancel = stop.clone();
    let settling_hub = hub.clone();
    options.extra_tasks.push(Box::pin(async move {
        cancel.cancelled().await;
        peer.wait().await;
        // A worker still starting when shutdown arrives must be able to
        // finish its initial subscription before LISTEN is torn down.
        let subscribed = settling_hub.subscribe("session_revoke").await;
        drop(cooperative);
        drained.send(subscribed.map(drop)).unwrap();
    }));
    let cancel = stop.clone();
    options.extra_tasks.push(Box::pin(async move {
        cancel.cancelled().await;
        rendezvous.wait().await;
        let _listener = blocked;
        std::future::pending::<()>().await;
    }));
    let mut host = Box::pin(run_with_options(cfg, options));
    let mut message = [0; 128];
    tokio::select! {
        result = &mut host => panic!("host exited before readiness: {result:?}"),
        ready = timeout(Duration::from_secs(20), socket.recv(&mut message)) => {
            assert_eq!(&message[..ready.unwrap().unwrap()], b"READY=1");
        }
    }
    stop.cancel();
    let result = timeout(budget, host).await.expect("one shared deadline");
    let n = timeout(Duration::from_secs(1), socket.recv(&mut message))
        .await
        .expect("STOPPING notification")
        .unwrap();
    assert_eq!(&message[..n], b"STOPPING=1");
    settled
        .try_recv()
        .expect("the cooperative peer finished")
        .expect("LISTEN stays up until the workers finish");
    result.expect("worker settlement");
    assert!(matches!(
        timeout(Duration::from_secs(1), hub.subscribe("session_revoke"))
            .await
            .expect("LISTEN actor stopped"),
        Err(setjoin_pg::ListenHubError::Closed)
    ));
    for addr in [http_addr, cooperative_addr, blocked_addr] {
        TcpListener::bind(addr)
            .await
            .unwrap_or_else(|e| panic!("listener {addr} leaked: {e}"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drain_reports_aborted_task_panic_and_exhausted_hard_deadline() {
    use setjoind::activation::Activated;
    use setjoind::runtime::{run_with_options, spawn_listen_hub, RuntimeOptions};

    if run_in_child("in_process_boot::drain_reports_aborted_task_panic_and_exhausted_hard_deadline")
        .await
    {
        return;
    }

    struct PanicOnDrop;
    impl Drop for PanicOnDrop {
        fn drop(&mut self) {
            if !std::thread::panicking() {
                panic!("forced cleanup panic during abort reap");
            }
        }
    }

    let subsystems = Subsystems::parse("http").unwrap();
    let env = std::env::vars().collect::<Vec<_>>();
    let settings = Settings::load_ordered(&env).unwrap();
    let cfg = Arc::new(ConfigRuntime::new_ordered(env, settings).unwrap());
    let posture = Arc::new(
        setjoin_boot::run_for_subsystems(subsystems, true)
            .await
            .unwrap(),
    );

    // Case 1: task panics during post-timeout abort reaping; cooperative drain
    // timeout + abort must not swallow the reap JoinError.
    let tmp1 = tempfile::tempdir().unwrap();
    let socket1 = UnixDatagram::bind(tmp1.path().join("drain1.sock")).unwrap();
    let notify1 = SdNotify::from_socket(Some(
        tmp1.path()
            .join("drain1.sock")
            .to_string_lossy()
            .into_owned(),
    ));
    let http1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stop1 = CancellationToken::new();
    let mut opts1 = RuntimeOptions::new(
        subsystems,
        Activated {
            http: Some(http1),
            ..Activated::default()
        },
        notify1,
        stop1.clone(),
        posture.clone(),
    );
    opts1.drain_timeout = Duration::from_secs(3);
    opts1.extra_tasks.push(Box::pin(async move {
        let _guard = PanicOnDrop;
        std::future::pending::<()>().await;
    }));
    let mut host1 = Box::pin(run_with_options(cfg.clone(), opts1));
    let mut msg = [0; 128];
    tokio::select! {
        res = &mut host1 => panic!("host1 exited early: {res:?}"),
        ready = tokio::time::timeout(Duration::from_secs(20), socket1.recv(&mut msg)) => {
            assert_eq!(&msg[..ready.unwrap().unwrap()], b"READY=1");
        }
    }
    stop1.cancel();
    let err1 = tokio::time::timeout(Duration::from_secs(10), host1)
        .await
        .expect("host1 settled")
        .expect_err("task panic during post-timeout reap must fail shutdown");
    assert!(
        err1.contains("background task join error"),
        "unexpected error for task reap panic: {err1}"
    );

    // Case 2: hard deadline already exhausted after cooperative drain (50ms > 40ms)
    // leaves no budget for ListenHub shutdown, so shutdown must fail deterministically
    // without background-task races rather than silently returning Ok(()).
    use setjoin_authz::auth_authority::{
        AgentTokenMintRequest, AgentTokenMintResponse, AuthAuthority, AuthAuthorityError, AuthBody,
        AuthFuture, AuthRequestMeta, DisableOutcome, DisableTarget, DriveTokenRequest,
        DriveTokenResponse,
    };
    use setjoin_authz::es256::VerifyingKey;

    struct HoldingAuthAuthority {
        entered: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    }
    impl HoldingAuthAuthority {
        fn new(entered: tokio::sync::oneshot::Sender<()>) -> Self {
            Self {
                entered: std::sync::Mutex::new(Some(entered)),
            }
        }
    }
    impl AuthAuthority for HoldingAuthAuthority {
        fn handle_http<'a>(
            &'a self,
            _req: hyper::Request<AuthBody>,
            _meta: AuthRequestMeta,
        ) -> AuthFuture<'a, Result<hyper::Response<AuthBody>, AuthAuthorityError>> {
            if let Some(tx) = self
                .entered
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                let _ = tx.send(());
            }
            Box::pin(std::future::pending())
        }
        fn verifying_key<'a>(&'a self, _kid: &'a str) -> AuthFuture<'a, Option<VerifyingKey>> {
            Box::pin(async { None })
        }
        fn jwks_json<'a>(&'a self) -> AuthFuture<'a, Result<String, AuthAuthorityError>> {
            Box::pin(async { Err(AuthAuthorityError::Unconfigured("test stub".into())) })
        }
        fn disable_user_sessions<'a>(
            &'a self,
            _target: DisableTarget,
        ) -> AuthFuture<'a, Result<DisableOutcome, AuthAuthorityError>> {
            Box::pin(async { Err(AuthAuthorityError::Unconfigured("test stub".into())) })
        }
        fn introspect_token<'a>(
            &'a self,
            _token: &'a str,
        ) -> AuthFuture<'a, Result<serde_json::Value, AuthAuthorityError>> {
            Box::pin(async { Err(AuthAuthorityError::Unconfigured("test stub".into())) })
        }
        fn revoke_token<'a>(
            &'a self,
            _token: &'a str,
        ) -> AuthFuture<'a, Result<(), AuthAuthorityError>> {
            Box::pin(async { Err(AuthAuthorityError::Unconfigured("test stub".into())) })
        }
        fn mint_drive_token<'a>(
            &'a self,
            _req: DriveTokenRequest,
        ) -> AuthFuture<'a, Result<DriveTokenResponse, AuthAuthorityError>> {
            Box::pin(async { Err(AuthAuthorityError::Unconfigured("test stub".into())) })
        }
        fn mint_agent_token<'a>(
            &'a self,
            _req: AgentTokenMintRequest,
        ) -> AuthFuture<'a, Result<AgentTokenMintResponse, AuthAuthorityError>> {
            Box::pin(async { Err(AuthAuthorityError::Unconfigured("test stub".into())) })
        }
        fn reload<'a>(&'a self) -> AuthFuture<'a, Result<(), AuthAuthorityError>> {
            Box::pin(async { Ok(()) })
        }
        fn is_in_process(&self) -> bool {
            true
        }
    }

    let tmp2 = tempfile::tempdir().unwrap();
    let socket2 = UnixDatagram::bind(tmp2.path().join("drain2.sock")).unwrap();
    let notify2 = SdNotify::from_socket(Some(
        tmp2.path()
            .join("drain2.sock")
            .to_string_lossy()
            .into_owned(),
    ));
    let http2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = http2.local_addr().unwrap();
    let stop2 = CancellationToken::new();
    let (hub, _hub_guard) = spawn_listen_hub(std::env::var("DB_DIRECT_DSN").unwrap()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), hub.wait_connected())
        .await
        .expect("LISTEN connection")
        .unwrap();
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let mut opts2 = RuntimeOptions::new(
        subsystems,
        Activated {
            http: Some(http2),
            ..Activated::default()
        },
        notify2,
        stop2.clone(),
        posture,
    );
    opts2.drain_timeout = Duration::from_millis(40);
    opts2.listen_hub = Some(hub);
    opts2.auth_authority = Some(Arc::new(HoldingAuthAuthority::new(entered_tx)));
    let mut host2 = Box::pin(run_with_options(cfg, opts2));
    tokio::select! {
        res = &mut host2 => panic!("host2 exited early: {res:?}"),
        ready = tokio::time::timeout(Duration::from_secs(20), socket2.recv(&mut msg)) => {
            assert_eq!(&msg[..ready.unwrap().unwrap()], b"READY=1");
        }
    }
    let stall_fut = async {
        let mut stalled_http = TcpStream::connect(addr2).await.unwrap();
        stalled_http
            .write_all(
                b"GET /auth/password-policy HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), entered_rx)
            .await
            .expect("HTTP request entered HoldingAuthAuthority")
            .unwrap();
        stalled_http
    };
    let stalled_http = tokio::select! {
        res = &mut host2 => panic!("host2 exited during stall setup: {res:?}"),
        stream = stall_fut => stream,
    };
    stop2.cancel();
    let err2 = tokio::time::timeout(Duration::from_secs(10), host2)
        .await
        .expect("host2 settled")
        .expect_err("exhausted hard deadline skipping ListenHub shutdown must fail");
    drop(stalled_http);
    assert_eq!(
        err2,
        "listen hub shutdown skipped: hard drain deadline exceeded"
    );
}

#[test]
fn http_follower_with_unbuilt_search_index_serves_health_and_releases_listener() {
    use crate::workers_standalone::{
        configure_runtime, in_fixture_child, reserved_address, run_fixture_child,
    };
    use setjoind::activation::Activated;
    use setjoind::runtime::{run_with_options, RuntimeOptions};
    use tokio::io::AsyncReadExt;
    use tokio::time::timeout;

    const CASE: &str = "in_process_boot::http_follower_with_unbuilt_search_index_serves_health_and_releases_listener";
    if !in_fixture_child(CASE) {
        let _serial = crate::worker_supervisor::lock_worker_fixture();
        let tmp = tempfile::tempdir().unwrap();
        let index = tmp.path().join("search");
        std::fs::create_dir(&index).unwrap();
        let storage = reserved_address();
        let stderr = run_fixture_child(CASE, |cmd| {
            configure_runtime(cmd, &storage);
            cmd.env("TMPDIR", tmp.path())
                .env("NETWORK_MODE", "airgap")
                .env("GEOIP_DB_PATH", tmp.path().join("absent.mmdb"))
                .env("SETJOIN_SEARCH_TIER2_ENABLED", "true")
                .env("SETJOIN_SEARCH_INDEX_DIR", &index);
        });
        let fallbacks = stderr
            .lines()
            .filter(|line| {
                line.starts_with("setjoind: Tier-2 search enabled but degraded (")
                    && line.ends_with("falling back to Tier-1 PostgreSQL baseline")
            })
            .count();
        assert_eq!(fallbacks, 1);
        assert!(!stderr.contains("HTTP-only search worker pool failed"));
        assert!(!stderr.contains("Tier-2 search facade AppPool"));
        assert!(!index.join("CURRENT").try_exists().unwrap());
        return;
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let subsystems = Subsystems::parse("http").unwrap();
        let env = std::env::vars().collect::<Vec<_>>();
        let settings = Settings::load_ordered(&env).unwrap();
        assert_eq!(settings.string("network.mode"), "airgap");
        let cfg = Arc::new(ConfigRuntime::new_ordered(env, settings).unwrap());
        let posture = Arc::new(setjoin_boot::run_for_subsystems(subsystems, true).await.unwrap());
        let path = std::env::temp_dir().join("follower.sock");
        let socket = UnixDatagram::bind(&path).unwrap();
        let notify = SdNotify::from_socket(Some(path.to_str().unwrap().to_owned()));
        let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = http.local_addr().unwrap();
        let activated = Activated { http: Some(http), ..Activated::default() };
        let stop = CancellationToken::new();
        let options = RuntimeOptions::new(subsystems, activated, notify, stop.clone(), posture);
        let mut host = Box::pin(run_with_options(cfg, options));
        let mut message = [0;128];
        tokio::select! {
            _ = &mut host => panic!("HTTP follower exited before the health check"),
            () = crate::common::within(async {
                let n = timeout(Duration::from_secs(20), socket.recv(&mut message)).await.unwrap().unwrap();
                assert_eq!(&message[..n], b"READY=1");
                let mut stream = TcpStream::connect(addr).await.unwrap();
                stream.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
                let mut response = Vec::new();
                stream.take(4096).read_to_end(&mut response).await.unwrap();
                assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
                assert!(response.ends_with(b"\r\n\r\nok\n"));
            }) => {}
        }
        stop.cancel();
        host.await.expect("HTTP follower shutdown");
        let n = timeout(Duration::from_secs(1), socket.recv(&mut message)).await.unwrap().unwrap();
        assert_eq!(&message[..n], b"STOPPING=1");
        assert_eq!(socket.try_recv(&mut message).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
        let _released = TcpListener::bind(addr).await.expect("HTTP listener released");
    });
}
