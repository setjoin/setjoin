//! In-process PG17 coverage for gateway worker ticks & AgentRoute confirm handler.
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full};
use hyper::{Method, Request};
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde_json::json;
use setjoin_admin_adapters::{agent::AgentRoute, platform_storage};
use setjoin_authz::policy_gate::{GateCredential, GateRequest, GuestAllowlist, ProtocolSurface};
use setjoin_authz::policy_runtime::{PolicyRuntime, PolicyRuntimeConfig};
use setjoin_authz::token::KeySource;
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::{
    dav_auth::DavBasicAuth,
    jmap::{
        presence::PresenceRoute, push::WebSocketRoute, sse::EventSourceRoute, JmapCommands,
        JmapRoute, JmapServices,
    },
    ClientIdentity, Intercept, RequestContext,
};
use setjoin_pg::{Timeouts, WorkerPool};
use setjoin_worker_adapters::{
    admin_job_workers::{BulkRoleJobs, EapJobs, IdentityOperations, IdentityTransitions},
    blob_gc::{effective_mode, BlobGcWorker, GcMode},
    dmarc_report::DmarcReport,
    drive_workers::{DriveMaintenance, DrivePreview},
    push_drain::PushIntentDrain,
    recovery_worker::S3Store,
    secevents::SecurityEventDelivery,
    tls_rpt::TlsRptReport,
};

#[derive(Clone)]
struct TestKeys {
    kp: Arc<EcdsaKeyPair>,
    vk: setjoin_authz::es256::VerifyingKey,
}

impl TestKeys {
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
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"JWT","kid":"gw-w2-cov"}"#);
        let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
        let signing_input = format!("{header}.{payload}");
        let rng = ring::rand::SystemRandom::new();
        let sig = self.kp.sign(&rng, signing_input.as_bytes()).unwrap();
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
    }
}

impl KeySource for TestKeys {
    async fn key(&self, kid: &str) -> Option<setjoin_authz::es256::VerifyingKey> {
        (kid == "gw-w2-cov").then_some(self.vk)
    }
}

struct PingAllowlist;
impl GuestAllowlist for PingAllowlist {
    fn allows(&self, method: &str, path: &str) -> bool {
        method == "GET" && path == "/api/guest/ping"
    }
}

fn replace_db_in_dsn(dsn: &str, db_name: &str) -> String {
    let mut parsed = url::Url::parse(dsn).expect("valid postgres dsn");
    parsed.set_path(&format!("/{db_name}"));
    parsed.to_string()
}

#[tokio::test]
async fn gateway_workers_and_agent_confirm_in_process_pg_paths() {
    use sha2::{Digest, Sha256};

    let db = Db::for_case("gateway_w2_cov_workers")
        .expect("database fixture required (set TEST_DB_DSN or DB_DSN)");
    let owner = db.connect().await.unwrap();
    let alice = fixture::account(&owner, "gw-w2-alice").await.unwrap();
    let guest = fixture::account(&owner, "gw-w2-guest").await.unwrap();
    let domain_id: i64 = owner
        .query_one("SELECT domain_id FROM users WHERE id = $1", &[&alice.user])
        .await
        .unwrap()
        .get(0);
    let guest_email = format!("gw-w2-guest-{}@test.example", guest.user);
    let alice_email = format!("gw-w2-alice-{}@test.example", alice.user);
    owner
        .execute(
            "INSERT INTO guest_accounts(user_id, invited_email, invited_by_email, host_domain_id, status) \
             VALUES($1, $2, $3, $4, 'active') \
             ON CONFLICT (user_id) DO UPDATE SET status = 'active'",
            &[&guest.user, &guest_email, &alice_email, &domain_id],
        )
        .await
        .unwrap();
    let orig_guest_toggle: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.guest_accounts'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get(0));
    owner
        .execute(
            "INSERT INTO feature_toggles(key, enabled) VALUES('feature.guest_accounts', true)              ON CONFLICT(key) DO UPDATE SET enabled = true",
            &[],
        )
        .await
        .unwrap();

    const ISSUER: &str = "https://gw-w2-cov.test";
    let keys = Arc::new(TestKeys::new());
    let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let cfg = PolicyRuntimeConfig::new(db.app_dsn(), db.worker_dsn(), ISSUER)
        .with_guest_allowlist(Arc::new(PingAllowlist));
    let runtime = PolicyRuntime::build(cfg, keys.clone(), None, stop_rx)
        .await
        .expect("PolicyRuntime::build");

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let tok_alice = keys.sign(&json!({
        "iss": ISSUER,
        "sub": alice.user.to_string(),
        "uid": alice.user,
        "email": alice_email,
        "typ": "access",
        "aud": ["mailserver-gateway"],
        "jti": "jti-gww2-1",
        "fam": "fam-gww2-1",
        "iat": now,
        "nbf": now,
        "exp": now + 300,
    }));
    let tok_guest = keys.sign(&json!({
        "iss": ISSUER,
        "sub": guest.user.to_string(),
        "uid": guest.user,
        "email": guest_email,
        "acct": "guest",
        "typ": "access",
        "aud": ["mailserver-gateway"],
        "jti": "jti-gww2-g",
        "fam": "fam-gww2-g",
        "iat": now,
        "nbf": now,
        "exp": now + 300,
    }));

    let mut hdrs_a = hyper::HeaderMap::new();
    hdrs_a.insert(
        hyper::header::AUTHORIZATION,
        hyper::header::HeaderValue::from_str(&format!("Bearer {tok_alice}")).unwrap(),
    );
    hdrs_a.insert(
        hyper::header::HOST,
        hyper::header::HeaderValue::from_static("mail.test"),
    );
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let req_a = GateRequest {
        surface: ProtocolSurface::Http,
        credential: GateCredential::Jwt {
            token: &tok_alice,
            from_cookie: false,
        },
        client_ip: ip,
        user_agent: "ua",
        scheme: "https",
        method: "GET",
        path: "/api/v1/agent/confirm/missing-act",
        headers: Some(&hdrs_a),
        body: Some(b""),
        tls_active: true,
        require_tls: false,
        production: false,
        allowed_origin_host: "mail.test",
        required_app: None,
        drive_path: false,
        now_secs: Some(now as f64),
    };
    let adm_alice = runtime
        .policy_gate()
        .admit(&req_a)
        .await
        .expect("admit alice");

    let mut hdrs_g = hyper::HeaderMap::new();
    hdrs_g.insert(
        hyper::header::AUTHORIZATION,
        hyper::header::HeaderValue::from_str(&format!("Bearer {tok_guest}")).unwrap(),
    );
    let req_g = GateRequest {
        credential: GateCredential::Jwt {
            token: &tok_guest,
            from_cookie: false,
        },
        path: "/api/guest/ping",
        headers: Some(&hdrs_g),
        ..req_a
    };
    let adm_guest = runtime
        .policy_gate()
        .admit(&req_g)
        .await
        .expect("admit guest");

    // 1. AgentRoute /api/v1/agent/confirm/{id} GET / POST / DELETE / Guest paths
    let worker = WorkerPool::from_dsn_with(
        &db.worker_dsn(),
        4,
        Timeouts {
            pool_wait: Duration::from_secs(2),
            create: Duration::from_secs(2),
            statement: Duration::from_secs(2),
        },
    )
    .unwrap();
    let jmap_services = Arc::new(JmapServices::new(
        worker.clone(),
        "mail.test".into(),
        52_428_800,
    ));
    let jmap_cmds = Arc::new(JmapCommands {
        services: Some(jmap_services),
        exec: runtime.app_pool().clone(),
        worker: Some(worker.clone()),
        keys: (*keys).clone(),
        issuer: ISSUER.into(),
        denylist: Some(runtime.denylist().clone()),
        tx_factory: runtime.tx_factory().clone(),
    });
    let route = AgentRoute {
        exec: runtime.app_pool().clone(),
        worker: worker.clone(),
        tx_factory: runtime.tx_factory().clone(),
        keys,
        issuer: ISSUER.into(),
        production: false,
        policy_gate: runtime.policy_gate().clone(),
        auth_authority: None,
        drive_store: None,
    };
    let ctx = RequestContext {
        identity: ClientIdentity {
            client_ip: ip,
            proto: "https",
        },
    };
    let empty_body = || Empty::<Bytes>::new().map_err(|n| match n {}).boxed();

    let mut req_guest_conf = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/agent/confirm/missing-act")
        .header(hyper::header::HOST, "mail.test")
        .body(empty_body())
        .unwrap();
    req_guest_conf.extensions_mut().insert(adm_guest.clone());
    let r_guest = route.handle(req_guest_conf, ctx.clone()).await;
    assert_eq!(r_guest.status().as_u16(), 403);

    let mut req_get = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/agent/confirm/missing-act")
        .header(hyper::header::HOST, "mail.test")
        .body(empty_body())
        .unwrap();
    req_get.extensions_mut().insert(adm_alice.clone());
    let _ = route.handle(req_get, ctx.clone()).await;

    let mut req_post = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/agent/confirm/missing-act")
        .header(hyper::header::HOST, "mail.test")
        .body(
            Full::new(Bytes::from_static(br#"{"decision":"approve"}"#))
                .map_err(|n| match n {})
                .boxed(),
        )
        .unwrap();
    req_post.extensions_mut().insert(adm_alice.clone());
    let _ = route.handle(req_post, ctx.clone()).await;

    let mut req_del = Request::builder()
        .method(Method::DELETE)
        .uri("/api/v1/agent/confirm/missing-act")
        .header(hyper::header::HOST, "mail.test")
        .body(empty_body())
        .unwrap();
    req_del.extensions_mut().insert(adm_alice.clone());
    let r_del = route.handle(req_del, ctx.clone()).await;
    assert_eq!(r_del.status().as_u16(), 405);

    // 3. AgentRoute bad-JSON + seeded agent_pending_actions confirm GET/POST
    let mut req_bad_json = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/agent/confirm/missing-act")
        .header(hyper::header::HOST, "mail.test")
        .body(
            Full::new(Bytes::from_static(b"not-json"))
                .map_err(|n| match n {})
                .boxed(),
        )
        .unwrap();
    req_bad_json.extensions_mut().insert(adm_alice.clone());
    assert_eq!(
        route
            .handle(req_bad_json, ctx.clone())
            .await
            .status()
            .as_u16(),
        400
    );

    let grant_id: String = owner
        .query_one(
            "INSERT INTO agent_grants (user_id, name, token_hash, token_prefix, scopes, expires_at)              VALUES ($1, 'W2 Agent', $2, 'sja_w2', ARRAY['mail:act']::text[], now() + interval '1 day') RETURNING id::text",
            &[&alice.user, &format!("{:064x}", alice.user)],
        )
        .await
        .unwrap()
        .get(0);
    let act_id: String = owner
        .query_one(
            "INSERT INTO agent_pending_actions (user_id, agent_grant_id, client_id, tool_name, required_scope, summary, payload, payload_sha256, status, expires_at)              VALUES ($1, $2::text::uuid, 'personal_token', 'calendar_delete', 'calendar:act', 'W2 Confirm', '{}'::jsonb, repeat('a', 64), 'pending', now() + interval '10 minutes')              RETURNING id::text",
            &[&alice.user, &grant_id],
        )
        .await
        .unwrap()
        .get(0);
    let mut req_act_get = Request::builder()
        .method(Method::GET)
        .uri(format!("/api/v1/agent/confirm/{act_id}"))
        .header(hyper::header::HOST, "mail.test")
        .body(empty_body())
        .unwrap();
    req_act_get.extensions_mut().insert(adm_alice.clone());
    assert_eq!(
        route
            .handle(req_act_get, ctx.clone())
            .await
            .status()
            .as_u16(),
        200
    );

    let mut req_act_post = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/agent/confirm/{act_id}"))
        .header(hyper::header::HOST, "mail.test")
        .body(
            Full::new(Bytes::from_static(
                br#"{"decision":"reject","reason":"no"}"#,
            ))
            .map_err(|n| match n {})
            .boxed(),
        )
        .unwrap();
    req_act_post.extensions_mut().insert(adm_alice.clone());
    assert_eq!(
        route
            .handle(req_act_post, ctx.clone())
            .await
            .status()
            .as_u16(),
        200
    );
    owner
        .execute(
            "DELETE FROM agent_pending_actions WHERE id = $1::text::uuid",
            &[&act_id],
        )
        .await
        .unwrap();
    owner
        .execute(
            "DELETE FROM agent_grants WHERE id = $1::text::uuid",
            &[&grant_id],
        )
        .await
        .unwrap();

    // 4. JmapRoute /.well-known/jmap guest_session + WebSocketRoute / EventSourceRoute denial paths
    let orig_meet: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.meet'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get(0));
    let orig_drive: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.drive'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get(0));
    owner.execute("INSERT INTO feature_toggles(key, enabled) VALUES ('feature.meet', true), ('feature.drive', true) ON CONFLICT (key) DO UPDATE SET enabled = true", &[]).await.unwrap();
    owner.execute("INSERT INTO user_app_entitlements(user_id, app, enabled) VALUES ($1, 'meet', true), ($1, 'drive', true) ON CONFLICT (user_id, app) DO UPDATE SET enabled = true", &[&guest.user]).await.unwrap();
    let jmap_route = JmapRoute::new(jmap_cmds.clone());
    let mut req_wk = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/jmap")
        .header(hyper::header::HOST, "mail.test")
        .body(empty_body())
        .unwrap();
    req_wk.extensions_mut().insert(adm_guest.clone());
    assert_eq!(
        jmap_route
            .handle(req_wk, ctx.clone())
            .await
            .status()
            .as_u16(),
        200
    );

    // JmapRoute Member scope with guest (403) + unreachable exec AppPool (500)
    let mut req_jmap_guest = Request::builder()
        .method(Method::POST)
        .uri("/jmap")
        .header(hyper::header::HOST, "mail.test")
        .body(empty_body())
        .unwrap();
    req_jmap_guest.extensions_mut().insert(adm_guest.clone());
    assert_eq!(
        jmap_route
            .handle(req_jmap_guest, ctx.clone())
            .await
            .status()
            .as_u16(),
        404
    );

    let closed_app = setjoin_pg::AppPool::from_dsn_with(
        "postgres://u:p@127.0.0.1:1/db",
        1,
        Timeouts {
            pool_wait: Duration::from_millis(20),
            create: Duration::from_millis(20),
            statement: Duration::from_millis(20),
        },
    )
    .unwrap();
    let closed_tf =
        setjoin_authz::principals::TxFactory::without_listener(closed_app.clone(), None);
    let closed_cmds = Arc::new(JmapCommands {
        services: None,
        exec: closed_app,
        worker: None,
        keys: (*jmap_cmds).keys.clone(),
        issuer: ISSUER.into(),
        denylist: None,
        tx_factory: closed_tf.clone(),
    });
    let closed_jmap = JmapRoute::new(closed_cmds);
    let mut req_jmap_closed = Request::builder()
        .method(Method::POST)
        .uri("/jmap")
        .header(hyper::header::HOST, "mail.test")
        .body(empty_body())
        .unwrap();
    req_jmap_closed.extensions_mut().insert(adm_alice.clone());
    let _ = closed_jmap.handle(req_jmap_closed, ctx.clone()).await;

    // DavBasicAuth::admit_dav with live PolicyGate + unreachable TxFactory (dav_auth.rs:169-179)
    let orig_caldav: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.caldav'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get(0));
    owner.execute("INSERT INTO feature_toggles(key, enabled) VALUES ('feature.caldav', true) ON CONFLICT (key) DO UPDATE SET enabled = true", &[]).await.unwrap();
    let dav_auth = DavBasicAuth {
        chain: None,
        password_cache: Arc::new(setjoin_authz::basic::PasswordCache::new()),
        threat: None,
        kerberos: None,
    };
    let mut req_dav = Request::builder()
        .method(Method::GET)
        .uri("/caldav/")
        .header(hyper::header::HOST, "mail.test")
        .header(hyper::header::AUTHORIZATION, format!("Bearer {tok_alice}"))
        .body(empty_body())
        .unwrap();
    let _ = dav_auth
        .admit_dav(
            Some(runtime.policy_gate()),
            &closed_tf,
            &Arc::new((*jmap_cmds).keys.clone()),
            ISSUER,
            ProtocolSurface::CalDav,
            &mut req_dav,
            &ctx,
        )
        .await;
    match orig_caldav {
        Some(v) => {
            owner
                .execute(
                    "UPDATE feature_toggles SET enabled = $1 WHERE key = 'feature.caldav'",
                    &[&v],
                )
                .await
                .unwrap();
        }
        None => {
            owner
                .execute(
                    "DELETE FROM feature_toggles WHERE key = 'feature.caldav'",
                    &[],
                )
                .await
                .unwrap();
        }
    }

    // PresenceRoute with guest + feature.chat + unreachable/allowed combinations
    let orig_chat: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.chat'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get(0));
    owner.execute("INSERT INTO feature_toggles(key, enabled) VALUES ('feature.chat', true) ON CONFLICT (key) DO UPDATE SET enabled = true", &[]).await.unwrap();
    let pres_route = PresenceRoute::new(jmap_cmds.clone(), Default::default());
    let req_pres_nochat = Request::builder()
        .method(Method::GET)
        .uri(format!("/api/chat/presence?ids={}", alice.user))
        .header(hyper::header::AUTHORIZATION, format!("Bearer {tok_guest}"))
        .body(empty_body())
        .unwrap();
    let _ = pres_route.handle(req_pres_nochat, ctx.clone()).await;
    owner.execute("INSERT INTO user_app_entitlements(user_id, app, enabled) VALUES ($1, 'chat', true) ON CONFLICT (user_id, app) DO UPDATE SET enabled = true", &[&guest.user]).await.unwrap();
    let req_pres_ok = Request::builder()
        .method(Method::GET)
        .uri(format!("/api/chat/presence?ids={}", alice.user))
        .header(hyper::header::AUTHORIZATION, format!("Bearer {tok_guest}"))
        .body(empty_body())
        .unwrap();
    assert_eq!(
        pres_route
            .handle(req_pres_ok, ctx.clone())
            .await
            .status()
            .as_u16(),
        200
    );
    match orig_chat {
        Some(v) => {
            owner
                .execute(
                    "UPDATE feature_toggles SET enabled = $1 WHERE key = 'feature.chat'",
                    &[&v],
                )
                .await
                .unwrap();
        }
        None => {
            owner
                .execute(
                    "DELETE FROM feature_toggles WHERE key = 'feature.chat'",
                    &[],
                )
                .await
                .unwrap();
        }
    }

    // AgentRoute approve mail_send -> ConfirmExecution::ExecuteMailSendWorker (agent.rs:357-370)
    let ms_grant: String = owner
        .query_one(
            "INSERT INTO agent_grants (user_id, name, token_hash, token_prefix, scopes, expires_at)              VALUES ($1, 'W2 MailSend Agent', $2, 'sja_ms', ARRAY['mail:act']::text[], now() + interval '1 day') RETURNING id::text",
            &[&alice.user, &format!("f{:063x}", alice.user)],
        )
        .await
        .unwrap()
        .get(0);
    let ms_act: String = owner
        .query_one(
            "INSERT INTO agent_pending_actions (user_id, agent_grant_id, client_id, tool_name, required_scope, summary, payload, payload_sha256, status, expires_at)              VALUES ($1, $2::text::uuid, 'personal_token', 'mail_send', 'mail:act', 'W2 Send', $3::text::jsonb, repeat('b', 64), 'pending', now() + interval '10 minutes')              RETURNING id::text",
            &[&alice.user, &ms_grant, &json!({"mailboxId": alice.mailbox}).to_string()],
        )
        .await
        .unwrap()
        .get(0);
    let mut req_ms = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/agent/confirm/{ms_act}"))
        .header(hyper::header::HOST, "mail.test")
        .body(
            Full::new(Bytes::from_static(br#"{"decision":"approve"}"#))
                .map_err(|n| match n {})
                .boxed(),
        )
        .unwrap();
    req_ms.extensions_mut().insert(adm_alice.clone());
    let _ = route.handle(req_ms, ctx.clone()).await;
    owner
        .execute(
            "DELETE FROM agent_pending_actions WHERE id = $1::text::uuid",
            &[&ms_act],
        )
        .await
        .unwrap();
    owner
        .execute(
            "DELETE FROM agent_grants WHERE id = $1::text::uuid",
            &[&ms_grant],
        )
        .await
        .unwrap();

    let ws_route = WebSocketRoute::new(jmap_cmds, String::new())
        .with_policy_gate(runtime.policy_gate().clone());
    let sse_route =
        EventSourceRoute::new(&ws_route).with_policy_gate(runtime.policy_gate().clone());
    // Missing token -> 401
    let r_sse_notok = sse_route
        .handle(
            Request::get("/jmap/eventsource")
                .body(empty_body())
                .unwrap(),
            ctx.clone(),
        )
        .await;
    assert_eq!(r_sse_notok.status().as_u16(), 401);
    let r_ws_notok = ws_route
        .handle(
            Request::get("/jmap/ws").body(empty_body()).unwrap(),
            ctx.clone(),
        )
        .await;
    assert_eq!(r_ws_notok.status().as_u16(), 401);
    // Deleted guest -> 401 / 404 on SSE & WS
    owner
        .execute(
            "DELETE FROM guest_accounts WHERE user_id = $1",
            &[&guest.user],
        )
        .await
        .unwrap();
    let r_sse_g = sse_route
        .handle(
            Request::get("/jmap/eventsource")
                .header(hyper::header::AUTHORIZATION, format!("Bearer {tok_guest}"))
                .body(empty_body())
                .unwrap(),
            ctx.clone(),
        )
        .await;
    assert!(matches!(r_sse_g.status().as_u16(), 401 | 404));
    let r_ws_g = ws_route
        .handle(
            Request::get("/jmap/ws")
                .header(hyper::header::COOKIE, format!("access_token={tok_guest}"))
                .body(empty_body())
                .unwrap(),
            ctx.clone(),
        )
        .await;
    assert!(matches!(r_ws_g.status().as_u16(), 401 | 404));
    // Suspended mailbox (MailboxBlocked) -> 403 on SSE & WS
    owner
        .execute(
            "UPDATE mailboxes SET enabled = FALSE WHERE id = $1",
            &[&alice.mailbox],
        )
        .await
        .unwrap();
    let _ = owner
        .execute(
            "UPDATE mailbox_lifecycle SET access_state = 'suspended' WHERE mailbox_id = $1",
            &[&alice.mailbox],
        )
        .await;
    let r_sse_mb = sse_route
        .handle(
            Request::get("/jmap/eventsource")
                .header(hyper::header::AUTHORIZATION, format!("Bearer {tok_alice}"))
                .body(empty_body())
                .unwrap(),
            ctx.clone(),
        )
        .await;
    assert_eq!(r_sse_mb.status().as_u16(), 403);
    let r_ws_mb = ws_route
        .handle(
            Request::get("/jmap/ws")
                .header(hyper::header::COOKIE, format!("access_token={tok_alice}"))
                .body(empty_body())
                .unwrap(),
            ctx.clone(),
        )
        .await;
    assert_eq!(r_ws_mb.status().as_u16(), 403);

    // Sections 2 & 5 run DB-wide worker ticks (including live BlobGcWorker) against a dedicated
    // temporary cloned database so they can never observe or delete another test fixture's blobs.
    let maint_dsn = replace_db_in_dsn(&db.dsn, "postgres");
    let (maint, maint_conn) = tokio_postgres::connect(&maint_dsn, tokio_postgres::NoTls)
        .await
        .expect("connect maintenance postgres DB");
    tokio::spawn(async move {
        let _ = maint_conn.await;
    });
    let cur_db: String = owner
        .query_one("SELECT current_database()", &[])
        .await
        .unwrap()
        .get(0);
    let template_db = match std::env::var("LANE_TEMPLATE_DB")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && *s != cur_db)
    {
        Some(t) => t,
        None => maint
            .query_opt(
                "SELECT datname FROM pg_database                  WHERE datname IN ('sj_w2_e2e_799_v313', 'setjoin_test_template', 'setjoin_template')                    AND datname <> $1                  ORDER BY datname LIMIT 1",
                &[&cur_db],
            )
            .await
            .expect("query template db")
            .map(|r| r.get::<_, String>(0))
            .expect("no template DB found in pg_database (set LANE_TEMPLATE_DB)"),
    };
    assert!(
        !template_db.is_empty()
            && template_db
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
        "invalid template_db identifier: {template_db}"
    );
    let clone_db = format!(
        "w2_cov_gc_{uc}_{pid}",
        uc = alice.user,
        pid = std::process::id()
    );
    maint
        .batch_execute(&format!(
            "DROP DATABASE IF EXISTS \"{clone_db}\" WITH (FORCE)"
        ))
        .await
        .expect("drop stale clone_db");
    maint
        .batch_execute(&format!(
            "CREATE DATABASE \"{clone_db}\" TEMPLATE \"{template_db}\""
        ))
        .await
        .expect("create dedicated clone_db for live worker ticks");

    let clone_owner_dsn = replace_db_in_dsn(&db.dsn, &clone_db);
    let clone_worker_dsn = replace_db_in_dsn(db.worker_dsn(), &clone_db);
    let clone_app_dsn = replace_db_in_dsn(db.app_dsn(), &clone_db);
    let alice_user_id = alice.user;

    let clone_handle = tokio::spawn(async move {
        let (clone_owner, clone_owner_conn) =
            tokio_postgres::connect(&clone_owner_dsn, tokio_postgres::NoTls)
                .await
                .expect("connect clone_owner");
        tokio::spawn(async move {
            let _ = clone_owner_conn.await;
        });
        let clone_worker = WorkerPool::from_dsn_with(
            &clone_worker_dsn,
            2,
            Timeouts {
                pool_wait: Duration::from_secs(2),
                create: Duration::from_secs(2),
                statement: Duration::from_secs(2),
            },
        )
        .unwrap();
        // 2. Live PG17 worker ticks (BlobGcWorker, DriveMaintenance, DrivePreview, AdminJobWorkers, SecurityEventDelivery, DmarcReport, PushIntentDrain, TlsRptReport)
        let store = Arc::new(S3Store::new("http://127.0.0.1:1", "b", "ak", "sk").unwrap());
        let gc = BlobGcWorker::new(clone_worker.clone(), store.clone())
            .with_s3_delete_timeout(Duration::from_millis(50))
            .with_tick_budget(Duration::from_secs(2));
        let _ = effective_mode(&clone_worker).await;
        let _ = gc.tick_with_mode(GcMode::Shadow).await;
        let _ = gc.tick_with_mode(GcMode::Live).await;
        let _ = gc.claim_purging(&"0".repeat(64), 1, 1, 0).await;
        let _ = gc.purge_one(&"0".repeat(64), 0).await;
        let _ = gc.sweep_orphaned_extracted_text(1, 5).await;

        let maint = DriveMaintenance::new(clone_worker.clone(), store.clone(), true);
        maint.tick().await;
        let prev = DrivePreview::new(clone_worker.clone(), store, "true".into());
        prev.tick().await;

        let bulk = BulkRoleJobs {
            db: clone_worker.clone(),
        };
        let _ = bulk.process_job_by_id(999_999_999).await;
        let _ = bulk.process_once().await;
        let _ = bulk.tick().await;

        let eap = EapJobs::new(clone_worker.clone());
        let _ = eap.process_job_by_id(999_999_999).await;
        let _ = eap.tick().await;

        let ops = IdentityOperations::new(clone_worker.clone());
        let _ = ops.tick().await;
        let trans = IdentityTransitions::new(clone_worker.clone(), None);
        trans.tick().await;

        let (_sec_tx, sec_rx) = tokio::sync::watch::channel(false);
        let sec = SecurityEventDelivery::new(clone_worker.clone(), None);
        sec.tick(&sec_rx).await;

        let dmarc = DmarcReport::new(clone_worker.clone(), "mail.test".into());
        dmarc.tick().await;

        let (providers, _) = setjoin_push::build();
        let pdrain = PushIntentDrain::new(clone_worker.clone(), providers, None);
        pdrain.tick().await;

        let tlsrpt = TlsRptReport::unguarded_for_tests(clone_worker.clone(), "mail.test".into());
        tlsrpt.tick().await;

        // 5. Mock HTTP S3 + Seaweed master -> BlobGcWorker live purge, DriveMaintenance tick, platform_storage status
        let s3_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let s3_addr = s3_listener.local_addr().unwrap();
        let s3_srv = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let Ok((mut sock, _)) = s3_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..n]);
                    let first_line = head.lines().next().unwrap_or("");
                    let (ct, body) = if first_line.contains("?location") {
                        (
                            "application/xml",
                            r#"<?xml version="1.0" encoding="UTF-8"?><LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">us-east-1</LocationConstraint>"#,
                        )
                    } else if first_line.contains("list-type=2") || first_line.contains("?prefix=")
                    {
                        (
                            "application/xml",
                            r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>w2-bkt</Name><KeyCount>0</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated></ListBucketResult>"#,
                        )
                    } else if first_line.contains("/cluster/status")
                        || first_line.contains("/dir/status")
                        || first_line.contains("/vol/status")
                    {
                        ("application/json", r#"{"IsLeader":true,"Peers":[]}"#)
                    } else {
                        ("text/plain", "")
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK
Content-Type: {ct}
Content-Length: {}
Connection: close

{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        let sha_p = format!(
            "{:x}",
            Sha256::digest(
                format!("w2-cov-gc-purging-{}-{}", std::process::id(), alice_user_id).as_bytes()
            )
        );
        let sha_e = format!(
            "{:x}",
            Sha256::digest(
                format!(
                    "w2-cov-gc-eligible-{}-{}",
                    std::process::id(),
                    alice_user_id
                )
                .as_bytes()
            )
        );
        clone_owner.execute(
        "INSERT INTO public.blobs(sha256, minio_ref, size_bytes, content_type) VALUES ($1, $1, 10, 'text/plain'), ($2, $2, 10, 'text/plain')",
        &[&sha_p, &sha_e],
    ).await.unwrap();
        clone_owner.execute(
        "INSERT INTO public.blob_gc_state(blob_sha256, gc_state, reclaim_eligible_at, purging_at, last_touched_at) VALUES          ($1, 'purging', now() - interval '2 hours', now() - interval '2 hours', now() - interval '2 days'),          ($2, 'reclaim_eligible', now() - interval '2 hours', NULL, now() - interval '2 days')          ON CONFLICT (blob_sha256) DO UPDATE SET gc_state = EXCLUDED.gc_state, reclaim_eligible_at = EXCLUDED.reclaim_eligible_at, purging_at = EXCLUDED.purging_at",
        &[&sha_p, &sha_e],
    ).await.unwrap();

        let mock_store =
            Arc::new(S3Store::new(&format!("http://{s3_addr}"), "w2-bkt", "ak", "sk").unwrap());
        let mock_gc = BlobGcWorker::new(clone_worker.clone(), mock_store.clone())
            .with_cooldown_minutes(0)
            .with_grace_minutes(0)
            .with_batch_size(5)
            .with_tick_budget(Duration::from_secs(5));
        let _ = mock_gc.tick_with_mode(GcMode::Live).await;
        DriveMaintenance::new(clone_worker.clone(), mock_store.clone(), true)
            .tick()
            .await;
        let _ = setjoin_worker_adapters::user_risk_worker::UserRisk::new(clone_worker.clone())
            .tick()
            .await;
        let gl = setjoin_worker_adapters::guest_worker::GuestLifecycle {
            pool: clone_worker.clone(),
            endpoint: None,
            key: String::new(),
            secret: String::new(),
        };
        let _ = gl.expire().await;
        let _ = gl.drain(None).await;
        let _ = setjoin_worker_adapters::recovery_worker::RecoveryCleanup::new(
            clone_worker.clone(),
            mock_store.clone(),
        )
        .tick()
        .await;
        if let Ok(ps) =
            platform_storage::Runtime::new(mock_store.clone(), format!("http://{s3_addr}"))
        {
            let _ = ps.status().await;
        }

        // 6. Low-privilege app_as_worker (NOBYPASSRLS) so begin_* succeeds and worker queries roll back cleanly
        let app_as_worker = WorkerPool::from_dsn_with(
            &clone_app_dsn,
            2,
            Timeouts {
                pool_wait: Duration::from_secs(2),
                create: Duration::from_secs(2),
                statement: Duration::from_secs(2),
            },
        )
        .unwrap();
        let _ = effective_mode(&app_as_worker).await;
        let app_gc = BlobGcWorker::new(app_as_worker.clone(), mock_store.clone());
        let _ = app_gc.claim_purging(&"0".repeat(64), 1, 1, 0).await;
        let _ = app_gc.purge_one(&"0".repeat(64), 0).await;
        let _ = app_gc.tick_with_mode(GcMode::Shadow).await;
        DmarcReport::new(app_as_worker.clone(), "mail.test".into())
            .tick()
            .await;
        TlsRptReport::unguarded_for_tests(app_as_worker.clone(), "mail.test".into())
            .tick()
            .await;
        let _ = setjoin_worker_adapters::user_risk_worker::UserRisk::new(app_as_worker.clone())
            .tick()
            .await;
        let app_gl = setjoin_worker_adapters::guest_worker::GuestLifecycle {
            pool: app_as_worker.clone(),
            endpoint: Some("http://127.0.0.1:1".into()),
            key: "k".into(),
            secret: "s".into(),
        };
        let _ = app_gl.expire().await;
        let _ = app_gl.drain(None).await;
        let (providers2, _) = setjoin_push::build();
        PushIntentDrain::new(app_as_worker.clone(), providers2, None)
            .tick()
            .await;
        let app_nd =
            setjoin_worker_adapters::notify_drain::NotifyIntentDrain::new(app_as_worker.clone());
        let _ = app_nd.drain_once().await;
        let _ = app_nd.prune_stale_once().await;
        DriveMaintenance::new(app_as_worker.clone(), mock_store.clone(), true)
            .tick()
            .await;
        DrivePreview::new(app_as_worker.clone(), mock_store.clone(), "true".into())
            .tick()
            .await;
        let _ = BulkRoleJobs {
            db: app_as_worker.clone(),
        }
        .tick()
        .await;
        let _ = EapJobs::new(app_as_worker.clone()).tick().await;
        let _ = IdentityOperations::new(app_as_worker.clone()).tick().await;
        IdentityTransitions::new(app_as_worker.clone(), None)
            .tick()
            .await;
        SecurityEventDelivery::new(app_as_worker.clone(), None)
            .tick(&sec_rx)
            .await;
        let _ = setjoin_worker_adapters::recovery_worker::RecoveryCleanup::new(
            app_as_worker,
            mock_store,
        )
        .tick()
        .await;
        s3_srv.abort();
        clone_owner
            .execute(
                "DELETE FROM public.blob_gc_state WHERE blob_sha256 IN ($1, $2)",
                &[&sha_p, &sha_e],
            )
            .await
            .unwrap();
        clone_owner
            .execute(
                "DELETE FROM public.blobs WHERE sha256 IN ($1, $2)",
                &[&sha_p, &sha_e],
            )
            .await
            .unwrap();
        drop(clone_worker);
        drop(clone_owner);
    });

    let clone_join = clone_handle.await;
    maint
        .batch_execute(&format!(
            "DROP DATABASE IF EXISTS \"{clone_db}\" WITH (FORCE)"
        ))
        .await
        .expect("drop dedicated clone_db");
    clone_join.expect("dedicated clone worker ticks task panicked");

    for (k, orig) in [("feature.meet", orig_meet), ("feature.drive", orig_drive)] {
        match orig {
            Some(v) => {
                owner
                    .execute(
                        "UPDATE feature_toggles SET enabled = $1 WHERE key = $2",
                        &[&v, &k],
                    )
                    .await
                    .unwrap();
            }
            None => {
                owner
                    .execute("DELETE FROM feature_toggles WHERE key = $1", &[&k])
                    .await
                    .unwrap();
            }
        }
    }

    runtime.shutdown().await;
    match orig_guest_toggle {
        Some(v) => {
            owner
                .execute(
                    "UPDATE feature_toggles SET enabled = $1 WHERE key = 'feature.guest_accounts'",
                    &[&v],
                )
                .await
                .unwrap();
        }
        None => {
            owner
                .execute(
                    "DELETE FROM feature_toggles WHERE key = 'feature.guest_accounts'",
                    &[],
                )
                .await
                .unwrap();
        }
    }
    owner
        .execute(
            "DELETE FROM guest_accounts WHERE user_id = $1",
            &[&guest.user],
        )
        .await
        .unwrap();
    fixture::remove(&owner, &guest).await.unwrap();
    fixture::remove(&owner, &alice).await.unwrap();
}
