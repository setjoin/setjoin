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

#[tokio::test]
async fn ca_listener_with_listen_hub_receives_ca_and_group_notifications() {
    use hyper::{Method, Request};
    use setjoin_auth::{body, AuthServer, Config, ConnectionMeta};
    use setjoin_authz::groups::NOTIFY_CHANNEL;
    use setjoin_pg::{AppPool, ListenHub};
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;
    use std::net::SocketAddr;
    use std::sync::Mutex;

    const OIDC_ISSUER: &str = "https://idp.calistener.test";
    const OIDC_CLIENT: &str = "setjoin-ca-listener";
    const OIDC_REDIRECT: &str = "https://auth.calistener.test/auth/oidc/callback";
    const CFG_KEY: &str = "oidc_provider_calistener_config";

    struct FakeOidcHttp {
        key: setjoin_identity::oidc::SigningKey,
        codes: Mutex<BTreeMap<String, (String, String, String, String)>>,
    }
    impl FakeOidcHttp {
        fn new() -> Self {
            Self {
                key: crate::common::oidc::signing_key().unwrap(),
                codes: Mutex::new(BTreeMap::new()),
            }
        }
        fn issue_code(&self, verifier: &str, nonce: &str, sub: &str, email: &str) -> String {
            let code = format!("code-{}", uuid::Uuid::new_v4());
            let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
            self.codes.lock().unwrap().insert(
                code.clone(),
                (
                    challenge,
                    nonce.to_owned(),
                    sub.to_owned(),
                    email.to_owned(),
                ),
            );
            code
        }
    }
    impl setjoin_identity::rp::Http for FakeOidcHttp {
        fn send(&self, request: hyper::Request<Vec<u8>>) -> setjoin_identity::rp::HttpFuture<'_> {
            let path = request.uri().path().to_owned();
            let raw = request.into_body();
            let (status, body_json) = match path.as_str() {
                "/.well-known/openid-configuration" => (
                    200,
                    json!({
                        "issuer": OIDC_ISSUER,
                        "authorization_endpoint": format!("{OIDC_ISSUER}/authorize"),
                        "token_endpoint": format!("{OIDC_ISSUER}/token"),
                        "jwks_uri": format!("{OIDC_ISSUER}/keys"),
                        "response_types_supported": ["code"],
                        "subject_types_supported": ["public"],
                        "id_token_signing_alg_values_supported": ["RS256"],
                        "token_endpoint_auth_methods_supported": ["client_secret_basic"],
                        "code_challenge_methods_supported": ["S256"]
                    })
                    .to_string(),
                ),
                "/keys" => (200, self.key.jwks()),
                "/token" => {
                    let fields = setjoin_identity::issuance::query(&String::from_utf8_lossy(&raw));
                    let code = fields.get("code").cloned().unwrap_or_default();
                    let entry = self.codes.lock().unwrap().remove(&code);
                    match entry {
                        Some((challenge, nonce, sub, email))
                            if fields.get("code_verifier").is_some_and(|v| {
                                URL_SAFE_NO_PAD.encode(Sha256::digest(v.as_bytes())) == challenge
                            }) =>
                        {
                            let now = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap()
                                .as_secs();
                            let claims = json!({
                                "iss": OIDC_ISSUER,
                                "sub": sub,
                                "aud": OIDC_CLIENT,
                                "iat": now,
                                "exp": now + 300,
                                "nonce": nonce,
                                "email": email,
                                "email_verified": true,
                                "groups": []
                            });
                            let id_token = self.key.sign(&claims).unwrap();
                            (
                                200,
                                json!({
                                    "access_token": "oidc-upstream-access",
                                    "token_type": "Bearer",
                                    "expires_in": 300,
                                    "id_token": id_token
                                })
                                .to_string(),
                            )
                        }
                        _ => (400, json!({"error": "invalid_grant"}).to_string()),
                    }
                }
                _ => (404, json!({"error": "not_found"}).to_string()),
            };
            Box::pin(async move {
                hyper::Response::builder()
                    .status(status)
                    .header("content-type", "application/json")
                    .body(body_json.into_bytes())
                    .map_err(std::io::Error::other)
            })
        }
    }

    let db = Db::for_case("auth_ca_listener_listen_hub")
        .expect("database fixture required (set TEST_DB_DSN or DB_DSN)");
    let owner = db.connect().await.unwrap();
    crate::common::signing_key(&owner).await;

    let keys_json: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap();
    let secret = keys_json["secret"].as_str().unwrap().to_owned();
    let mut cfg = Config::for_secret(secret);
    cfg.signing_alg = "ES256".into();
    cfg.db_encryption_key =
        "2222222222222222222222222222222222222222222222222222222222222222".into();
    cfg.dsn = db.app_dsn().into();
    cfg.worker_dsn = Some(db.worker_dsn().into());
    cfg.direct_dsn = db.direct.clone();
    cfg.oidc_rp_enabled = true;
    let peer: SocketAddr = "192.0.2.52:40000".parse().unwrap();
    cfg.trusted_proxies
        .push(format!("{}/32", peer.ip()).parse().unwrap());

    let toggles = [
        ("feature.conditional_access", true),
        ("feature.rate_limit", false),
        ("feature.device_trust_enforcement", false),
        ("feature.token_binding", false),
        ("feature.require_mfa", false),
    ];
    let mut saved_toggles = Vec::with_capacity(toggles.len());
    for (k, _) in toggles {
        let orig: Option<bool> = owner
            .query_opt("SELECT enabled FROM feature_toggles WHERE key = $1", &[&k])
            .await
            .unwrap()
            .map(|r| r.get(0));
        saved_toggles.push((k, orig));
    }
    let old_oidc_cfg: Option<(String, bool)> = owner
        .query_opt(
            "SELECT value::text, encrypted FROM system_config WHERE key = $1",
            &[&CFG_KEY],
        )
        .await
        .unwrap()
        .map(|r| (r.get(0), r.get(1)));

    let user = fixture::account(&owner, "auth-ca-listener").await.unwrap();
    let email: String = owner
        .query_one("SELECT email FROM users WHERE id = $1", &[&user.user])
        .await
        .unwrap()
        .get(0);
    let sub = format!("calistener-sub-{}", user.user);
    let group_id: i64 = 980_000_000 + user.user;
    let mut policy_ids: Vec<i64> = Vec::new();
    let fake_idp = Arc::new(FakeOidcHttp::new());

    let test_res: Result<(), String> = async {
        for (k, val) in toggles {
            owner
                .execute(
                    "INSERT INTO feature_toggles(key, enabled) VALUES($1, $2) \
                     ON CONFLICT(key) DO UPDATE SET enabled = EXCLUDED.enabled",
                    &[&k, &val],
                )
                .await
                .map_err(|e| e.to_string())?;
        }
        owner
            .execute(
                "UPDATE users SET oidc_subject = $2, oidc_issuer = $3, mfa_exempt = true WHERE id = $1",
                &[&user.user, &sub, &OIDC_ISSUER],
            )
            .await
            .map_err(|e| e.to_string())?;
        owner
            .query_one(
                "SELECT identity_auth_link($1, $1, 'oidc', $2, $3, 'oidc:calistener', 'ca listener oidc')",
                &[&user.user, &OIDC_ISSUER, &sub],
            )
            .await
            .map_err(|e| e.to_string())?;
        let doc = json!({
            "name": "calistener",
            "provider_url": OIDC_ISSUER,
            "client_id": OIDC_CLIENT,
            "client_secret": "",
            "redirect_url": OIDC_REDIRECT,
            "enabled": true,
            "jit_enabled": false,
            "group_claim": "groups",
            "group_mappings": []
        })
        .to_string();
        owner
            .execute(
                "INSERT INTO system_config(key, value, encrypted) VALUES($1, $2::text::jsonb, false) \
                 ON CONFLICT(key) DO UPDATE SET value = EXCLUDED.value, encrypted = false",
                &[&CFG_KEY, &doc],
            )
            .await
            .map_err(|e| e.to_string())?;

        let app = AppPool::from_dsn(db.app_dsn(), 4).unwrap();
        let server = Arc::new(
            AuthServer::load_with_rp_http(app, cfg, fake_idp.clone())
                .await?
                // Exercise the server's CA listeners with real HTTP admission.
                .with_local_http_threat_gate_dsns(db.app_dsn(), db.worker_dsn())
                .await
                .map_err(|e| e.to_string())?,
        );
        let (stop_tx, stop_rx) = watch::channel(false);
        let hub = ListenHub::spawn_with_watch(&db.direct, stop_rx).unwrap();
        hub.wait_connected().await.unwrap();

        let do_oidc_login = || {
            let server = Arc::clone(&server);
            let fake_idp = Arc::clone(&fake_idp);
            let email = email.clone();
            let sub = sub.clone();
            async move {
                let mut req_in = Request::builder()
                    .method(Method::GET)
                    .uri("/auth/oidc/login?provider=calistener")
                    .header("host", "auth.calistener.test")
                    .header("origin", "https://auth.calistener.test")
                    .header("x-forwarded-proto", "https")
                    .header("user-agent", "CaListenerTest/1.0")
                    .body(body(Vec::new()))
                    .unwrap();
                req_in.extensions_mut().insert(ConnectionMeta { peer, tls: false });
                let r_in = server.handle(req_in).await;
                let (mut state, mut nonce, mut verifier) = (String::new(), String::new(), String::new());
                let mut pairs = Vec::new();
                for sc in r_in.headers().get_all("set-cookie") {
                    let nv = sc.to_str().unwrap().split(';').next().unwrap().to_owned();
                    if let Some(v) = nv.strip_prefix("oidc_state=") {
                        state = v.to_owned();
                    }
                    if let Some(v) = nv.strip_prefix("oidc_nonce=") {
                        nonce = v.to_owned();
                    }
                    if let Some(v) = nv.strip_prefix("oidc_verifier=") {
                        verifier = v.to_owned();
                    }
                    pairs.push(nv);
                }
                let code = fake_idp.issue_code(&verifier, &nonce, &sub, &email);
                let cb = format!("/auth/oidc/callback?code={code}&state={state}");
                let mut req_cb = Request::builder()
                    .method(Method::GET)
                    .uri(&cb)
                    .header("host", "auth.calistener.test")
                    .header("origin", "https://auth.calistener.test")
                    .header("x-forwarded-proto", "https")
                    .header("user-agent", "CaListenerTest/1.0")
                    .header("cookie", pairs.join("; "))
                    .body(body(Vec::new()))
                    .unwrap();
                req_cb.extensions_mut().insert(ConnectionMeta { peer, tls: false });
                let reply = server.handle(req_cb).await;
                if reply.status() == 403 {
                    assert!(reply.headers().contains_key("x-ca-correlation-id"));
                }
                reply.status().as_u16()
            }
        };

        let listener = server
            .start_ca_listener_with_hub(&hub)
            .await
            .expect("hub CA listener starts");

        // Local CA ownership still requires threat admission on callbacks.
        let mut rejected = Request::get("/auth/oidc/callback")
            .header("x-captcha-token", "bogus-token")
            .body(body(""))
            .unwrap();
        rejected.extensions_mut().insert(ConnectionMeta { peer, tls: false });
        let denied = server.handle(rejected).await;
        assert_eq!(denied.status(), 403);
        assert_eq!(denied.headers()["x-threat-reason"], "captcha");
        assert!(!denied.headers().contains_key("x-ca-correlation-id"));

        // 1. Baseline OIDC login succeeds (303)
        assert_eq!(do_oidc_login().await, 303, "baseline OIDC login before CA policy");

        // 2. Insert user-scoped block policy -> NOTIFY 'conditional_access' -> returns 403
        let p_user: i64 = owner
            .query_one(
                r#"INSERT INTO conditional_access_policies
                 (priority, name, description, state, scope_type, scope_target, conditions, actions, session_control)
                 VALUES (91001, $1, 'ca listener user block', 'on', 'user', $2, '{}'::jsonb, '{"action":"block","reason":"ca-user-block"}'::jsonb, '{}'::jsonb)
                 RETURNING id"#,
                &[&format!("ca-hub-user-{}", user.user), &user.user.to_string()],
            )
            .await
            .map_err(|e| e.to_string())?
            .get(0);
        policy_ids.push(p_user);
        owner
            .execute("SELECT pg_notify('conditional_access', 'reload')", &[])
            .await
            .map_err(|e| e.to_string())?;
        tokio::time::timeout(Duration::from_secs(3), async {
            while do_oidc_login().await != 403 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .map_err(|_| "hub CA listener did not reload user block policy to 403".to_owned())?;

        // 3. Replace user policy with group-scoped block policy -> NOTIFY reload -> returns 303 (warms empty group cache)
        owner
            .execute("DELETE FROM conditional_access_policies WHERE id = $1", &[&p_user])
            .await
            .map_err(|e| e.to_string())?;
        let p_group: i64 = owner
            .query_one(
                r#"INSERT INTO conditional_access_policies
                 (priority, name, description, state, scope_type, scope_target, conditions, actions, session_control)
                 VALUES (91002, $1, 'ca listener group block', 'on', 'group', $2, '{}'::jsonb, '{"action":"block","reason":"ca-group-block"}'::jsonb, '{}'::jsonb)
                 RETURNING id"#,
                &[&format!("ca-hub-group-{}", user.user), &group_id.to_string()],
            )
            .await
            .map_err(|e| e.to_string())?
            .get(0);
        policy_ids.push(p_group);
        owner
            .execute("SELECT pg_notify('conditional_access', 'reload')", &[])
            .await
            .map_err(|e| e.to_string())?;
        tokio::time::timeout(Duration::from_secs(3), async {
            while do_oidc_login().await != 303 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .map_err(|_| "hub CA listener did not reload to 303 when user is not in blocked group".to_owned())?;

        // 4. Add user to group + NOTIFY group invalidation channel -> returns 403
        owner
            .execute(
                "INSERT INTO user_group_members (user_id, group_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                &[&user.user, &group_id],
            )
            .await
            .map_err(|e| e.to_string())?;
        owner
            .execute(r#"SELECT pg_notify($1, '{"all":true}')"#, &[&NOTIFY_CHANNEL])
            .await
            .map_err(|e| e.to_string())?;
        tokio::time::timeout(Duration::from_secs(3), async {
            while do_oidc_login().await != 403 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .map_err(|_| "hub CA listener did not invalidate group cache on NOTIFY_CHANNEL".to_owned())?;

        drop(listener);
        let _ = stop_tx.send(true);
        hub.shutdown().await;

        // 5. Direct LISTEN fallback (`start_ca_listener`): delete policy and verify NOTIFY reloads to 303
        let direct_listener = server
            .start_ca_listener()
            .expect("direct CA listener starts");
        owner
            .execute("DELETE FROM conditional_access_policies WHERE id = $1", &[&p_group])
            .await
            .map_err(|e| e.to_string())?;
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let _ = owner
                    .execute("SELECT pg_notify('conditional_access', 'reload')", &[])
                    .await;
                let _ = owner
                    .execute(r#"SELECT pg_notify($1, '{"all":true}')"#, &[&NOTIFY_CHANNEL])
                    .await;
                if do_oidc_login().await == 303 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .map_err(|_| "direct CA listener did not reload after policy deletion".to_owned())?;

        drop(direct_listener);
        Ok(())
    }
    .await;

    let _ = match old_oidc_cfg {
        Some((v, enc)) => {
            owner
                .execute(
                    "INSERT INTO system_config(key, value, encrypted) VALUES($1, $2::text::jsonb, $3) \
                     ON CONFLICT(key) DO UPDATE SET value = EXCLUDED.value, encrypted = EXCLUDED.encrypted",
                    &[&CFG_KEY, &v, &enc],
                )
                .await
        }
        None => owner.execute("DELETE FROM system_config WHERE key = $1", &[&CFG_KEY]).await,
    };
    if !policy_ids.is_empty() {
        let _ = owner
            .execute(
                "DELETE FROM conditional_access_policies WHERE id = ANY($1)",
                &[&policy_ids],
            )
            .await;
    }
    let _ = owner
        .execute(
            "DELETE FROM user_group_members WHERE user_id = $1",
            &[&user.user],
        )
        .await;
    let _ = owner
        .execute("DELETE FROM sessions WHERE user_id = $1", &[&user.user])
        .await;
    let _ = owner
        .batch_execute(&format!(
            "BEGIN; SET LOCAL ca.signin_log_prune='on'; DELETE FROM ca_signin_log WHERE user_id = {}; COMMIT",
            user.user
        ))
        .await;
    let uid = user.user;
    let _ = owner
        .batch_execute(&format!(
            "BEGIN; ALTER TABLE identity_link_events DISABLE TRIGGER identity_link_events_append_only;\
             DELETE FROM identity_auth_shadow_link_evidence WHERE user_id={uid};\
             DELETE FROM identity_shadow_divergences WHERE user_id={uid};\
             DELETE FROM identity_read_cohort WHERE user_id={uid};\
             DELETE FROM identity_entitlement_grants WHERE user_id={uid};\
             DELETE FROM identity_attribute_authority WHERE user_id={uid};\
             DELETE FROM user_lifecycle_authorities WHERE user_id={uid};\
             DELETE FROM identity_auth_link_elevations WHERE user_id={uid};\
             DELETE FROM identity_link_events WHERE user_id={uid};\
             DELETE FROM user_identity_links WHERE user_id={uid};\
             ALTER TABLE identity_link_events ENABLE TRIGGER identity_link_events_append_only; COMMIT"
        ))
        .await;
    for (k, orig) in saved_toggles {
        match orig {
            Some(v) => {
                let _ = owner
                    .execute(
                        "UPDATE feature_toggles SET enabled = $1 WHERE key = $2",
                        &[&v, &k],
                    )
                    .await;
            }
            None => {
                let _ = owner
                    .execute("DELETE FROM feature_toggles WHERE key = $1", &[&k])
                    .await;
            }
        }
    }
    let _ = fixture::remove(&owner, &user).await;
    let _ = owner
        .execute(
            "WITH s AS (SELECT x.id FROM identity_sources x WHERE x.provider_key='oidc:calistener' \
             AND NOT EXISTS (SELECT 1 FROM user_identity_links l WHERE l.source_id=x.id)), \
             a AS (DELETE FROM identity_auth_shadow_hours WHERE source_id IN (SELECT id FROM s)), \
             b AS (DELETE FROM identity_auth_shadow_link_evidence WHERE source_id IN (SELECT id FROM s)), \
             d AS (DELETE FROM identity_shadow_divergences WHERE source_id IN (SELECT id FROM s)) \
             DELETE FROM identity_sources WHERE id IN (SELECT id FROM s)",
            &[],
        )
        .await;
    test_res.unwrap();
}
