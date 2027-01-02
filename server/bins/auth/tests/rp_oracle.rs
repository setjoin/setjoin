//! Relying-party login, explicit linking, callback and provider refresh.
use crate::rp::*;

#[tokio::test]
async fn enabled_rp_rejects_unknown_provider() {
    use std::os::unix::process::CommandExt;

    const PROBE: &str = "idfed2-config-probe";
    if std::env::args_os().next() == Some(PROBE.into()) {
        let config = Config::from_env().unwrap();
        assert!(config.oidc_rp_enabled);
        assert_eq!(config.signing_alg, "ES256");
        return;
    }

    // Exercise the already-locked suite path even when this test runs alone.
    // Only the parent can reuse the harness's process-lifetime advisory lock.
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("IDFED2-rp").expect("assigned DB required");
    let secret = fixture()["secret"].as_str().unwrap().to_owned();
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .arg0(PROBE)
        .args([
            "--exact",
            "rp_oracle::enabled_rp_rejects_unknown_provider",
            "--nocapture",
        ])
        .env_remove("SETJOIN_CONFIG")
        // Config requires a nonempty DSN. Fail fast if the probe ever tries to connect.
        .env_remove("TEST_DB_DSN")
        .env_remove("DB_DIRECT_DSN")
        .env_remove("DB_APP_DSN")
        .env_remove("DB_WORKER_DSN")
        .env("DB_DSN", "config-probe-only")
        .env("OIDC_ENABLED", "true")
        .env("JWT_SECRET", &secret)
        .env("CRYPTO_ALGORITHM_PROFILE", "standard")
        .output()
        .unwrap();
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"),
        "the RP startup child must pass exactly once"
    );

    let c = db.connect().await.unwrap();
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await
    .unwrap();
    common::signing_key(&c).await;
    let mut config = Config::for_secret(secret);
    config.signing_alg = "ES256".into();
    config.dsn = db.app_dsn().to_owned();
    config.worker_dsn = Some(db.worker_dsn().to_owned());
    config.direct_dsn = db.direct.clone();
    config.oidc_rp_enabled = true;
    let auth = AuthServer::load(
        setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4).unwrap(),
        config,
    )
    .await
    .unwrap();
    let r = auth
        .handle(
            Request::builder()
                .uri("/auth/oidc/login?provider=missing")
                .body(body(""))
                .unwrap(),
        )
        .await;
    let (head, body) = r.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    let (status, _, problem) = common::factors::problem(400, flows::LOGIN, "unknown OIDC provider");
    assert_eq!(head.status, status);
    check::header(
        &head.headers,
        "content-type",
        Some("application/problem+json"),
    )
    .unwrap();
    check::header(&head.headers, "cache-control", Some("no-store")).unwrap();
    check::same(
        "startup problem",
        &problem,
        &serde_json::from_slice(&bytes).unwrap(),
    )
    .unwrap();
}

#[tokio::test]
async fn login_success() {
    flows::login("success").await.unwrap();
}

#[tokio::test]
async fn login_cross_tenant() {
    flows::login("cross-tenant").await.unwrap();
}
#[tokio::test]
async fn login_invalid_input() {
    flows::login("invalid-input").await.unwrap();
}
#[tokio::test]
async fn login_head() {
    flows::login("head").await.unwrap();
}
#[tokio::test]
async fn callback_invalid_input() {
    flows::callback_guard("invalid-input").await.unwrap();
}

#[tokio::test]
async fn callback_verifier_guards() {
    for kind in ["missing-verifier", "bad-verifier"] {
        flows::callback_guard(kind).await.unwrap();
    }
}

#[tokio::test]
async fn callback_provider_guards() {
    for kind in ["missing-provider", "unknown-provider", "redirect-mismatch"] {
        flows::callback_guard(kind).await.unwrap();
    }
}
#[tokio::test]
async fn callback_unverified_email() {
    flows::token_claims("unverified-email").await.unwrap();
}

#[tokio::test]
async fn callback_pkce_mismatch() {
    flows::token_claims("pkce-mismatch").await.unwrap();
}

#[tokio::test]
async fn callback_id_token_checks() {
    for kind in [
        "bad-nonce",
        "missing-nonce-cookie",
        "bad-signature",
        "bad-issuer",
        "bad-audience",
        "multi-audience-no-azp",
        "multi-audience-azp",
        "bad-azp",
        "expired",
        "future-iat",
        "bad-at-hash",
        "valid-at-hash",
    ] {
        flows::token_claims(kind).await.unwrap();
    }
}

#[tokio::test]
async fn callback_verified_assertion_guards() {
    for kind in ["no-email", "invalid-groups", "unknown-user"] {
        flows::token_claims(kind).await.unwrap();
    }
}

#[tokio::test]
async fn callback_success() {
    settlement::run("success").await.unwrap();
}

#[tokio::test]
async fn rp_ssrf_private_issuer() {
    for host in ["127.0.0.1", "localhost"] {
        let _serial = SERIAL.lock().await;
        for outer in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let counter = hits.clone();
            let (stop, rx) = oneshot::channel();
            let addr = listener.local_addr().unwrap();
            let task = tokio::spawn(async move {
                tokio::pin!(rx);
                loop {
                    tokio::select! {_=&mut rx=>break,accepted=listener.accept()=>{let (_stream,_)=accepted.unwrap();counter.fetch_add(1,std::sync::atomic::Ordering::SeqCst);}}
                }
            });
            let peer = Server {
                stop: Some(stop),
                task,
                addr,
            };
            let env = flows::Env::issuer(outer, &format!("https://{host}:{}", addr.port()))
                .await
                .unwrap();
            let result = async {
                flows::unavailable(&env).await?;
                if hits.load(std::sync::atomic::Ordering::SeqCst) != 0 {
                    return Err("unexpected private issuer connection".into());
                }
                Ok::<(), Err>(())
            }
            .await;
            env.close().await.unwrap();
            peer.close().await;
            result.unwrap();
        }
    }
}

#[tokio::test]
async fn callback_account_guards() {
    for kind in [
        "cross-tenant",
        "address-collision",
        "disabled",
        "profile-invalid",
        "profile-conflict",
    ] {
        settlement::run(kind).await.unwrap();
    }
}

#[tokio::test]
async fn oidc_rp_worker_seed_and_tick() {
    let _serial = SERIAL.lock().await;
    let env = flows::Env::worker_test().await.unwrap();
    let result = async {
        flows::login_flow(&env).await?;
        // The DELETE trigger must invalidate the running registry.
        let removed = env
            .c
            .execute(
                "DELETE FROM system_config WHERE key='oidc_provider_idfed2_config'",
                &[],
            )
            .await?;
        if removed != 1 {
            return Err("OIDC fixture provider was not deleted".into());
        }
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let response = request(
                env.gw.addr,
                "GET",
                "/auth/oidc/login?provider=idfed2",
                String::new(),
                &[],
            )
            .await?;
            if response.0 == 400 {
                common::factors::verify(
                    flows::LOGIN,
                    response,
                    common::factors::problem(400, flows::LOGIN, "unknown OIDC provider"),
                )?;
                break;
            }
            flows::flow(response, "GET", None)?;
            if tokio::time::Instant::now() > deadline {
                return Err("deleted provider stayed available".into());
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        Ok::<(), Err>(())
    }
    .await;
    env.close().await.unwrap();
    result.unwrap();
}
#[tokio::test]
async fn callback_profile_update() {
    settlement::run("jit").await.unwrap();
}

#[tokio::test]
async fn callback_group_mappings() {
    for kind in [
        "groups-first",
        "groups-failure",
        "groups-remove",
        "groups-absent",
    ] {
        settlement::run(kind).await.unwrap();
    }
}

#[tokio::test]
async fn callback_jit_create() {
    settlement::run("jit-create").await.unwrap();
}

#[tokio::test]
async fn callback_normalized_identity() {
    for kind in ["normalized", "normalized-stale"] {
        settlement::run(kind).await.unwrap();
    }
}

#[tokio::test]
async fn link_success() {
    link::begin("success").await.unwrap();
}
#[tokio::test]
async fn link_cross_tenant() {
    link::begin("cross-tenant").await.unwrap();
}
#[tokio::test]
async fn link_invalid_input() {
    link::begin("invalid-input").await.unwrap();
}
#[tokio::test]
async fn link_no_session() {
    link::begin("no-session").await.unwrap();
}
#[tokio::test]
async fn callback_explicit_link() {
    for kind in [
        "success",
        "cross-session",
        "no-session",
        "inactive-session",
        "bad-flow",
        "mapping-failure",
        "replay",
        "revoked-elevation",
        "foreign-subject",
    ] {
        link::callback(kind).await.unwrap();
    }
}

#[tokio::test]
async fn callback_cross_tenant() {
    settlement::run("cross-tenant").await.unwrap();
}
#[tokio::test]
async fn callback_repeat() {
    settlement::run("repeat").await.unwrap();
}
#[tokio::test]
async fn link_repeat() {
    link::begin("repeat").await.unwrap();
}
#[tokio::test]
async fn alias_success() {
    mux::run("alias", "success").await.unwrap();
}
#[tokio::test]
async fn alias_cross_tenant() {
    mux::run("alias", "cross-tenant").await.unwrap();
}
#[tokio::test]
async fn alias_invalid_input() {
    mux::run("alias", "invalid-input").await.unwrap();
}
#[tokio::test]
async fn alias_head() {
    mux::run("alias", "head").await.unwrap();
}
#[tokio::test]
async fn mux_success() {
    mux::run("mux", "success").await.unwrap();
}
#[tokio::test]
async fn mux_cross_tenant() {
    mux::run("mux", "cross-tenant").await.unwrap();
}
#[tokio::test]
async fn mux_invalid_input() {
    mux::run("mux", "invalid-input").await.unwrap();
}

#[tokio::test]
async fn callback_client_secret() {
    flows::token_claims("client-secret").await.unwrap();
}
