use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hyper::{
    header::{HeaderName, HeaderValue},
    HeaderMap,
};
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde_json::json;
use setjoin_auth::policy_composition::{PolicyRuntime, PolicyRuntimeConfig};
use setjoin_authz::{
    policy_gate::{GateCredential, GateDenial, GateRequest, ProtocolSurface},
    token::KeySource,
};
use setjoin_conformance::{fixture, harness::Db};
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;

struct TestEs256Keys {
    kp: Arc<EcdsaKeyPair>,
    vk: setjoin_authz::es256::VerifyingKey,
}

impl TestEs256Keys {
    fn new() -> Self {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let vk = setjoin_authz::es256::VerifyingKey::from_sec1(kp.public_key().as_ref()).unwrap();
        Self {
            kp: Arc::new(kp),
            vk,
        }
    }

    fn sign(&self, claims: &serde_json::Value) -> String {
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"JWT","kid":"auth-rt-es256"}"#);
        let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
        let signing_input = format!("{header}.{payload}");
        let rng = ring::rand::SystemRandom::new();
        let sig = self.kp.sign(&rng, signing_input.as_bytes()).unwrap();
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
    }
}

impl KeySource for TestEs256Keys {
    async fn key(&self, kid: &str) -> Option<setjoin_authz::es256::VerifyingKey> {
        (kid == "auth-rt-es256").then_some(self.vk)
    }
}

#[tokio::test]
async fn policy_runtime_admits_valid_jwt_and_refreshes_denylist_revocation() {
    let Some(db) = Db::for_case("auth_policy_runtime_integration_762") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    let app_dsn = db.app.clone().unwrap_or_else(|| db.dsn.clone());
    let worker_dsn = std::env::var("DB_WORKER_DSN")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| db.dsn.clone());
    let issuer = "https://auth.policy-runtime-762.test";

    let keys = Arc::new(TestEs256Keys::new());
    let (stop_tx, stop_rx) = watch::channel(false);
    let runtime = PolicyRuntime::build(
        PolicyRuntimeConfig::new(&app_dsn, &worker_dsn, issuer)
            .with_direct_dsn(&db.direct)
            .with_pool_sizes(4, 2)
            .with_denylist_refresh(Duration::from_millis(20)),
        keys.clone(),
        None,
        stop_rx,
    )
    .await
    .expect("auth PolicyRuntime::build");

    runtime
        .listen_hub()
        .expect("ListenHub active")
        .wait_connected()
        .await
        .expect("ListenHub connected");

    let user = fixture::account(&owner, "auth-rt762").await.unwrap();
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let jwt = keys.sign(&json!({
        "iss": issuer,
        "sub": user.user.to_string(),
        "uid": user.user,
        "typ": "access",
        "aud": ["mailserver-gateway"],
        "jti": "jti-auth-rt-762",
        "fam": "fam-auth-rt-762",
        "iat": now_ts,
        "exp": now_ts + 900,
    }));

    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("host"),
        HeaderValue::from_static("mail.762.test"),
    );
    headers.insert(
        HeaderName::from_static("origin"),
        HeaderValue::from_static("https://mail.762.test"),
    );

    let req = GateRequest {
        surface: ProtocolSurface::Http,
        credential: GateCredential::Jwt {
            token: &jwt,
            from_cookie: false,
        },
        client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        user_agent: "auth-policy-runtime-test",
        scheme: "https",
        method: "GET",
        path: "/api/user/me",
        headers: Some(&headers),
        body: b"",
        tls_active: true,
        require_tls: true,
        production: true,
        allowed_origin_host: "",
        required_app: None,
        drive_path: false,
        now_secs: Some(now_ts as f64),
    };

    assert!(
        runtime.policy_gate().admit(&req).await.is_ok(),
        "valid ES256 JWT must be admitted with live PolicyDenylist"
    );

    // Allow the periodic denylist refresh tick to run before Postgres writes a revocation.
    tokio::time::sleep(Duration::from_millis(60)).await;

    owner
        .execute(
            "INSERT INTO session_revocations(user_id, scope, not_before, expires_at, reason) \
             VALUES($1, 'all', now() + interval '1 minute', now() + interval '1 hour', 'test-rt-762')",
            &[&user.user],
        )
        .await
        .unwrap();

    let revoked = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match runtime.policy_gate().admit(&req).await {
                Err(GateDenial::SessionRevoked) => break true,
                Ok(_) => tokio::time::sleep(Duration::from_millis(20)).await,
                Err(other) => {
                    panic!("unexpected denial while waiting for denylist tick: {other:?}")
                }
            }
        }
    })
    .await
    .expect("denylist refresh tick must revoke cached JWT");
    assert!(revoked);

    drop(stop_tx);
    tokio::time::sleep(Duration::from_millis(20)).await;
    runtime.shutdown().await;
    let _ = owner
        .execute(
            "DELETE FROM session_revocations WHERE user_id = $1",
            &[&user.user],
        )
        .await;
    let _ = fixture::remove(&owner, &user).await;
}
