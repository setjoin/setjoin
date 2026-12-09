use crate::common;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
struct Owned(Child);
impl Drop for Owned {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
#[tokio::test]
async fn auth_binary_serves_health_and_readiness_on_its_own_listener() {
    let db = setjoin_conformance::harness::Db::for_case("IDLOGIN1-startup").unwrap();
    let fixture_lock = db.connect().await.unwrap();
    fixture_lock
        .query_one(
            "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
            &[],
        )
        .await
        .unwrap();
    common::signing_key(&fixture_lock).await;

    // 1. Wave 1.9 (#547): setjoin-auth unconditionally refuses to start on
    //    superuser TEST_DB_DSN (exit 1 before binding any listener).
    let super_out = Command::new(env!("CARGO_BIN_EXE_setjoin-auth"))
        .arg0("gofree-idlogin1-auth-super-refuse")
        .env("DB_DSN", &db.dsn)
        .env("DB_WORKER_DSN", db.worker_dsn())
        .env("JWT_SECRET", "idlogin1-fixture-secret-at-least-32-bytes")
        .env("LISTEN_ADDR", "127.0.0.1:0")
        .env_remove("SETJOIN_CONFIG")
        .env("CRYPTO_ALGORITHM_PROFILE", "standard")
        .output()
        .unwrap();
    assert_eq!(
        super_out.status.code(),
        Some(1),
        "superuser DB_DSN must refuse boot: {}",
        String::from_utf8_lossy(&super_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&super_out.stderr)
            .contains("native-RLS boot check FAILED — refusing to start"),
        "{}",
        String::from_utf8_lossy(&super_out.stderr)
    );

    // 2. Non-superuser BYPASSRLS role (DB_WORKER_DSN as DB_DSN) also refuses boot.
    if let Some(worker_dsn) = db.worker.as_deref() {
        let bypass_out = Command::new(env!("CARGO_BIN_EXE_setjoin-auth"))
            .arg0("gofree-idlogin1-auth-bypass-refuse")
            .env("DB_DSN", worker_dsn)
            .env("DB_WORKER_DSN", &db.dsn)
            .env("JWT_SECRET", "idlogin1-fixture-secret-at-least-32-bytes")
            .env("LISTEN_ADDR", "127.0.0.1:0")
            .env_remove("SETJOIN_CONFIG")
            .env("CRYPTO_ALGORITHM_PROFILE", "standard")
            .output()
            .unwrap();
        assert_eq!(
            bypass_out.status.code(),
            Some(1),
            "BYPASSRLS DB_DSN must refuse boot: {}",
            String::from_utf8_lossy(&bypass_out.stderr)
        );
    }

    // 3. Unset DB_WORKER_DSN (falls back to DB_DSN -> shared app/worker role) refuses boot.
    let shared_out = Command::new(env!("CARGO_BIN_EXE_setjoin-auth"))
        .arg0("gofree-idlogin1-auth-shared-worker-refuse")
        .env("DB_DSN", db.app_dsn())
        .env_remove("DB_WORKER_DSN")
        .env("JWT_SECRET", "idlogin1-fixture-secret-at-least-32-bytes")
        .env("LISTEN_ADDR", "127.0.0.1:0")
        .env_remove("SETJOIN_CONFIG")
        .env("CRYPTO_ALGORITHM_PROFILE", "standard")
        .output()
        .unwrap();
    assert_eq!(
        shared_out.status.code(),
        Some(1),
        "omitted DB_WORKER_DSN must refuse boot: {}",
        String::from_utf8_lossy(&shared_out.stderr)
    );

    // 4. Primary health & readiness proof: constrained DB_APP_DSN + distinct
    //    DB_WORKER_DSN boots cleanly and returns 200 {"status":"ok"}.
    let listener = setjoin_conformance::ports::std_listener();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let mut child = Owned(
        Command::new(env!("CARGO_BIN_EXE_setjoin-auth"))
            .arg0(format!(
                "{}-auth",
                std::env::var("GOFREE_RESOURCE_PREFIX")
                    .unwrap_or_else(|_| "gofree-idlogin1".into())
            ))
            .env("DB_DSN", db.app_dsn())
            .env("DB_DIRECT_DSN", db.app_dsn())
            .env("DB_WORKER_DSN", db.worker_dsn())
            .env("JWT_SECRET", "idlogin1-fixture-secret-at-least-32-bytes")
            .env("LISTEN_ADDR", addr.to_string())
            .env_remove("SETJOIN_CONFIG")
            .env("CRYPTO_ALGORITHM_PROFILE", "standard")
            // Go never reads this profile-inapplicable file.
            .env(
                "SM2_PRIVATE_KEY_FILE",
                "/gofree-idlogin1-nonexistent-standard-key",
            )
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut connected = false;
    for _ in 0..100 {
        if let Ok(mut stream) = tokio::net::TcpStream::connect(addr).await {
            stream
                .write_all(b"GET /health HTTP/1.1\r\nHost: auth.test\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await.unwrap();
            assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200"));
            assert!(
                response.ends_with(br#"{"status":"ok"}"#),
                "expected ok on constrained DB_APP_DSN, got: {}",
                String::from_utf8_lossy(&response)
            );
            connected = true;
            break;
        }
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "auth process exited before readiness"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(connected, "auth process never bound its listener");
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /ready HTTP/1.1\r\nHost: auth.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200"));
}

#[test]
fn invalid_crypto_profile_is_rejected_before_serving() {
    let mut child = Owned(
        Command::new(env!("CARGO_BIN_EXE_setjoin-auth"))
            .arg0(format!(
                "{}-invalid-profile",
                std::env::var("GOFREE_RESOURCE_PREFIX")
                    .unwrap_or_else(|_| "gofree-idlogin1".into())
            ))
            .env("DB_DSN", std::env::var("TEST_DB_DSN").unwrap())
            .env("JWT_SECRET", "idlogin1-fixture-secret-at-least-32-bytes")
            .env("LISTEN_ADDR", "127.0.0.1:0")
            .env("CRYPTO_ALGORITHM_PROFILE", "typo")
            .env_remove("SETJOIN_CONFIG")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    for _ in 0..100 {
        if let Some(status) = child.0.try_wait().unwrap() {
            use std::io::Read;
            let mut stderr = String::new();
            child
                .0
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut stderr)
                .unwrap();
            assert!(!status.success());
            assert!(stderr.contains("CRYPTO_ALGORITHM_PROFILE"), "{stderr}");
            return;
        }
        #[allow(
            clippy::disallowed_methods,
            reason = "synchronous test harness polling/teardown"
        )]
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    panic!("invalid crypto profile reached the serving process");
}

#[test]
fn weak_database_encryption_key_is_rejected_before_listening() {
    let f: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap();
    let mut child = Owned(
        Command::new(env!("CARGO_BIN_EXE_setjoin-auth"))
            .arg0(format!(
                "{}-invalid-db-key",
                std::env::var("GOFREE_RESOURCE_PREFIX")
                    .unwrap_or_else(|_| "gofree-idlogin3".into())
            ))
            .env("DB_DSN", std::env::var("TEST_DB_DSN").unwrap())
            .env("JWT_SECRET", f["secret"].as_str().unwrap())
            .env("DB_ENCRYPTION_KEY", "weak")
            .env("LISTEN_ADDR", "127.0.0.1:0")
            .env("CRYPTO_ALGORITHM_PROFILE", "standard")
            .env_remove("SETJOIN_CONFIG")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    for _ in 0..250 {
        if let Some(status) = child.0.try_wait().unwrap() {
            use std::io::Read;
            let mut stderr = String::new();
            child
                .0
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut stderr)
                .unwrap();
            assert!(!status.success());
            assert!(
                stderr.contains("DB_ENCRYPTION_KEY must be at least 32 characters or empty"),
                "{stderr}"
            );
            return;
        }
        #[allow(
            clippy::disallowed_methods,
            reason = "synchronous test harness polling/teardown"
        )]
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    panic!("weak configured encryption key was accepted");
}

#[tokio::test]
async fn auth_runtime_shared_tasks_start_without_go_workers_off() {
    let db = setjoin_conformance::harness::Db::for_case("AUTHRT-startup").unwrap();
    let c = db.connect().await.unwrap();
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await
    .unwrap();
    common::signing_key(&c).await;
    let listener = setjoin_conformance::ports::std_listener();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let mut child = Owned(
        Command::new(env!("CARGO_BIN_EXE_setjoin-auth"))
            .arg0("gofree-authrt-guard")
            .env("DB_DSN", db.app_dsn())
            .env("DB_DIRECT_DSN", db.app_dsn())
            .env("DB_WORKER_DSN", db.worker_dsn())
            .env("JWT_SECRET", "idlogin1-fixture-secret-at-least-32-bytes")
            .env("LISTEN_ADDR", addr.to_string())
            .env_remove("SETJOIN_CONFIG")
            .env("RUST_WORKERS_ON", "auth-runtime")
            .env("GO_WORKERS_OFF", "")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut connected = false;
    for _ in 0..100 {
        if let Ok(mut stream) = tokio::net::TcpStream::connect(addr).await {
            stream
                .write_all(b"GET /health HTTP/1.1\r\nHost: auth.test\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await.unwrap();
            assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200"));
            connected = true;
            break;
        }
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "auth-runtime exited without GO_WORKERS_OFF"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        connected,
        "auth-runtime did not bind its listener without GO_WORKERS_OFF"
    );
}

#[tokio::test]
async fn auth_runtime_refuses_a_missing_seeded_security_control() {
    let db = setjoin_conformance::harness::Db::for_case("AUTHRT-seed-tripwire").unwrap();
    let owner = db.connect().await.unwrap();
    owner
        .query_one(
            "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
            &[],
        )
        .await
        .unwrap();
    common::signing_key(&owner).await;
    let before: String = owner
        .query_one(
            "SELECT to_jsonb(t)::text FROM feature_toggles t WHERE key='feature.smime_verify'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "DELETE FROM feature_toggles WHERE key='feature.smime_verify'",
            &[],
        )
        .await
        .unwrap();
    let mut child = Owned(
        Command::new(env!("CARGO_BIN_EXE_setjoin-auth"))
            .arg0("gofree-authrt-seed-guard")
            .env("DB_DSN", db.app_dsn())
            .env("DB_DIRECT_DSN", db.app_dsn())
            .env("DB_WORKER_DSN", db.worker_dsn())
            .env("JWT_SECRET", "idlogin1-fixture-secret-at-least-32-bytes")
            .env("LISTEN_ADDR", "127.0.0.1:0")
            .env("CRYPTO_ALGORITHM_PROFILE", "standard")
            .env_remove("SETJOIN_CONFIG")
            .env("RUST_WORKERS_ON", "")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let status = tokio::time::timeout(std::time::Duration::from_secs(3), async {
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                break status;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await
        }
    })
    .await;
    if status.is_err() {
        let _ = child.0.kill();
        let _ = child.0.wait();
    }
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut child.0.stderr.take().unwrap(), &mut stderr).unwrap();
    owner.execute("INSERT INTO feature_toggles SELECT * FROM jsonb_populate_record(NULL::feature_toggles,$1::text::jsonb)",&[&before]).await.unwrap();
    assert!(
        status.is_ok_and(|s| !s.success()),
        "auth started with a missing seeded security control"
    );
    assert!(stderr.contains("feature.smime_verify"), "{stderr}");
}

#[tokio::test]
async fn auth_runtime_refuses_missing_toggle_registry_state() {
    let db = setjoin_conformance::harness::Db::for_case("AUTHRT-registry-tripwire").unwrap();
    let owner = db.connect().await.unwrap();
    owner
        .query_one(
            "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
            &[],
        )
        .await
        .unwrap();
    common::signing_key(&owner).await;
    let before: String = owner
        .query_one(
            "SELECT to_jsonb(t)::text FROM feature_toggle_registry_state t WHERE singleton",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "DELETE FROM feature_toggle_registry_state WHERE singleton",
            &[],
        )
        .await
        .unwrap();
    let mut child = Owned(
        Command::new(env!("CARGO_BIN_EXE_setjoin-auth"))
            .arg0("gofree-authrt-registry-guard")
            .env("DB_DSN", db.app_dsn())
            .env("DB_DIRECT_DSN", db.app_dsn())
            .env("DB_WORKER_DSN", db.worker_dsn())
            .env("JWT_SECRET", "idlogin1-fixture-secret-at-least-32-bytes")
            .env("LISTEN_ADDR", "127.0.0.1:0")
            .env("CRYPTO_ALGORITHM_PROFILE", "standard")
            .env_remove("SETJOIN_CONFIG")
            .env("RUST_WORKERS_ON", "")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let status = tokio::time::timeout(std::time::Duration::from_secs(3), async {
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                break status;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await
        }
    })
    .await;
    if status.is_err() {
        let _ = child.0.kill();
        let _ = child.0.wait();
    }
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut child.0.stderr.take().unwrap(), &mut stderr).unwrap();
    owner.execute("INSERT INTO feature_toggle_registry_state SELECT * FROM jsonb_populate_record(NULL::feature_toggle_registry_state,$1::text::jsonb)",&[&before]).await.unwrap();
    assert!(
        status.is_ok_and(|s| !s.success()),
        "auth started with missing toggle registry state"
    );
    assert!(stderr.contains("registry state"), "{stderr}");
}

#[tokio::test]
async fn auth_server_load_shared_wires_policy_runtime_and_gate() {
    let db = setjoin_conformance::harness::Db::for_case("t679-auth-policy-runtime").unwrap();
    let owner = db.connect().await.unwrap();
    let prev_signing_keys: Vec<(String, String, String, Vec<u8>, String)> = owner
        .query(
            "SELECT kid, alg, public_jwk::text, private_key_enc, status FROM signing_keys",
            &[],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4)))
        .collect();
    common::signing_key(&owner).await;
    let user = setjoin_conformance::fixture::account(&owner, "t679-auth-rt")
        .await
        .unwrap();

    let app_pool = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4).unwrap();
    let admin_pool = setjoin_pg::AdminWorkerPool::from_dsn(db.worker_dsn(), 2).unwrap();
    let mut cfg =
        setjoin_auth::Config::for_secret("idlogin1-fixture-secret-at-least-32-bytes".into());
    cfg.dsn = db.app_dsn().to_owned();
    cfg.worker_dsn = Some(db.worker_dsn().to_owned());

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let hub = setjoin_pg::ListenHub::spawn_with_watch(&db.direct, stop_rx).expect("ListenHub");
    let server = setjoin_auth::AuthServer::load_shared_with_hub(
        app_pool,
        Some(admin_pool.clone()),
        cfg,
        false,
        Some(hub.clone()),
    )
    .await
    .expect("load auth with shared ListenHub");
    let runtime = server.policy_runtime().expect("policy runtime wired");
    runtime
        .listen_hub()
        .expect("shared hub")
        .wait_connected()
        .await
        .expect("connected");
    let gate = server.policy_gate().expect("PolicyGate wired");

    let rows = setjoin_authz::policy_runtime::pre_auth_read(
        Some(&admin_pool),
        "SELECT id FROM users WHERE id = $1",
        &[(&user.user, setjoin_pg::Type::INT8)],
    )
    .await
    .expect("shared PolicyRuntime pre_auth_read");
    assert_eq!(rows[0].get::<_, i64>(0), user.user);

    let denied = gate
        .admit(&setjoin_authz::policy_gate::GateRequest {
            surface: setjoin_authz::policy_gate::ProtocolSurface::Http,
            credential: setjoin_authz::policy_gate::GateCredential::Jwt {
                token: "invalid.jwt.token",
                from_cookie: false,
            },
            client_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            user_agent: "t679",
            method: "GET",
            path: "/auth/me",
            scheme: "https",
            allowed_origin_host: "",
            production: false,
            headers: None,
            body: Some(&[]),
            tls_active: true,
            require_tls: false,
            drive_path: false,
            required_app: None,
            now_secs: None,
        })
        .await
        .unwrap_err();
    assert_eq!(
        denied,
        setjoin_authz::policy_gate::GateDenial::InvalidCredential
    );

    let _ = stop_tx.send(true);
    drop(server);
    hub.shutdown().await;
    owner
        .execute("DELETE FROM signing_keys", &[])
        .await
        .unwrap();
    for (kid, alg, jwk, enc, status) in prev_signing_keys {
        owner
            .execute(
                "INSERT INTO signing_keys(kid, alg, public_jwk, private_key_enc, status) \
                 VALUES($1, $2, $3::text::jsonb, $4, $5)",
                &[&kid, &alg, &jwk, &enc, &status],
            )
            .await
            .unwrap();
    }
    setjoin_conformance::fixture::remove(&owner, &user)
        .await
        .unwrap();
}
