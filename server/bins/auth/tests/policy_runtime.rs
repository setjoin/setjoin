use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hyper::{
    header::{HeaderName, HeaderValue},
    HeaderMap,
};
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde_json::json;
use setjoin_authz::{
    policy_gate::{GateCredential, GateDenial, GateRequest, ProtocolSurface},
    policy_runtime::{PolicyRuntime, PolicyRuntimeConfig},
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
    verify_revocation(&db, Some(&db.direct)).await;
    verify_revocation(&db, None).await;
}

async fn verify_revocation(db: &Db, direct: Option<&str>) {
    const ISSUER: &str = "https://auth.policy-runtime-762.test";
    let mut config = PolicyRuntimeConfig::new(
        db.app_dsn(),
        db.worker.as_deref().expect("DB_WORKER_DSN"),
        ISSUER,
    )
    .with_pool_sizes(4, 2)
    .with_denylist_refresh(Duration::from_millis(20));
    if let Some(direct) = direct {
        config = config.with_direct_dsn(direct);
    }
    let keys = Arc::new(TestEs256Keys::new());
    let (stop_tx, stop_rx) = watch::channel(false);
    let runtime = PolicyRuntime::build(config, keys.clone(), None, stop_rx)
        .await
        .expect("auth PolicyRuntime::build");
    assert_eq!(runtime.listen_hub().is_some(), direct.is_some());
    if let Some(hub) = runtime.listen_hub() {
        hub.wait_connected().await.expect("ListenHub connected");
    }

    check_durable_revocation(db, &runtime, &keys, ISSUER).await;
    if let Some(hub) = runtime.listen_hub() {
        hub.shutdown().await;
        check_durable_revocation(db, &runtime, &keys, ISSUER).await;
    }
    if direct.is_some() {
        stop_tx.send_replace(true);
    } else {
        drop(stop_tx);
    }
    runtime.shutdown().await;
}

async fn check_durable_revocation(
    db: &Db,
    runtime: &PolicyRuntime<TestEs256Keys>,
    keys: &TestEs256Keys,
    issuer: &str,
) {
    let owner = db.connect().await.unwrap();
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
        body: Some(b""),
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

    owner
        .execute(
            "INSERT INTO session_revocations(user_id, scope, not_before, expires_at, reason) \
             VALUES($1, 'all', now() + interval '1 minute', now() + interval '1 hour', 'test-rt-762')",
            &[&user.user],
        )
        .await
        .unwrap();

    let issued_at = jiff::Timestamp::from_second(now_ts).unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while !runtime.denylist().is_revoked(
            user.user,
            "jti-auth-rt-762",
            "fam-auth-rt-762",
            issued_at,
        ) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("denylist refresh tick must load durable revocation");
    assert!(matches!(
        runtime.policy_gate().admit(&req).await,
        Err(GateDenial::SessionRevoked)
    ));

    owner
        .execute(
            "DELETE FROM session_revocations WHERE user_id = $1",
            &[&user.user],
        )
        .await
        .unwrap();
    fixture::remove(&owner, &user).await.unwrap();
}
