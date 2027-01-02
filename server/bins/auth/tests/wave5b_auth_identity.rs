//! Wave 5B targeted DB-backed regression tests for #277, #286, #299, #306, #315, #331.
use crate::common;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use http_body_util::BodyExt;
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_auth::{body, AuthServer, Body, Config};
use setjoin_conformance::{fixture, harness::Db};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

type Err = Box<dyn std::error::Error + Send + Sync>;

fn keys_fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap()
}

fn req(method: &str, uri: &str, payload: &str, headers: &[(&str, &str)]) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let mut r = b.body(body(payload.to_owned())).unwrap();
    r.extensions_mut().insert(setjoin_auth::ConnectionMeta {
        peer: "127.0.0.1:40000".parse().unwrap(),
        tls: false,
    });
    r
}

async fn read(resp: Response<Body>) -> (u16, hyper::HeaderMap, String) {
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

fn access_jwt_full(
    uid: i64,
    email: &str,
    fam: &str,
    iat: i64,
    auth_time: Option<i64>,
    acr: &str,
    amr: &[&str],
) -> String {
    let keys = keys_fixture();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut claims = json!({
        "uid": uid,
        "email": email,
        "typ": "access",
        "iss": "mailserver",
        "aud": ["mailserver-gateway"],
        "iat": iat,
        "nbf": iat.min(now),
        "exp": now + 3600,
        "jti": format!("wave5b-jti-{}", uuid::Uuid::new_v4()),
        "fam": fam,
        "acr": acr,
        "amr": amr,
    });
    if let Some(at) = auth_time {
        claims["auth_time"] = json!(at);
    }
    let _ = keys;
    common::sign_es256_fixture(&claims.to_string())
}

fn access_jwt(uid: i64, email: &str, auth_time: i64, acr: &str, amr: &[&str]) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    access_jwt_full(
        uid,
        email,
        &uuid::Uuid::new_v4().to_string(),
        now,
        Some(auth_time),
        acr,
        amr,
    )
}

#[tokio::test]
async fn wave5b_277_version_fails_closed_and_webpush_dedups_and_requires_https() {
    let db = Db::for_case("WAVE5B-277").expect("DB required");
    let c = db.connect().await.unwrap();
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('wave5b-auth-identity',0))",
        &[],
    )
    .await
    .unwrap();
    common::signing_key(&c).await;
    let a = fixture::account(&c, "wave5b-277").await.unwrap();
    let email: String = c
        .query_one("SELECT email FROM users WHERE id=$1", &[&a.user])
        .await
        .unwrap()
        .get(0);

    let res: Result<(), Err> = async {
        let app_dsn = db.app.as_deref().unwrap_or(&db.dsn);
        let exec = setjoin_pg::AppPool::from_dsn(app_dsn, 4).map_err(|e| e.0)?;
        let mut cfg = Config::for_secret(keys_fixture()["secret"].as_str().unwrap().into());
        cfg.dsn = app_dsn.to_owned();
        cfg.worker_dsn = Some(db.worker_dsn().to_owned());
        cfg.db_encryption_key = "wave5b-enc-key".into();
        let server = AuthServer::load(exec, cfg)
            .await?
            .with_threat_gate_dsns(app_dsn, db.worker_dsn())
            .await?;

        // 1. #277: GET /api/v1/version must return 500 on client_versions query or decode failure
        // (never silently returning up_to_date).
        c.batch_execute(
            "CREATE TABLE IF NOT EXISTS client_versions(version text,sha256 text,release_notes text,file_path text,release_date timestamptz,platform text,app text); \
             DELETE FROM client_versions; \
             GRANT SELECT ON client_versions TO setjoin_app; \
             INSERT INTO client_versions VALUES('not-a-semver','abc','notes','app.dmg',now(),'mac','mail');",
        )
        .await?;
        let (st, _, raw) = read(server.handle(req("GET", "/api/v1/version?platform=mac&app=mail&client=1.0.0", "", &[])).await).await;
        assert_eq!(st, 500, "client_versions query failure must fail closed, got {st}: {raw}");
        assert!(!raw.contains("up_to_date"), "must not falsely claim up_to_date: {raw}");

        // Also verify row decode error (NULL release_date) fails closed with 500.
        c.batch_execute(
            "UPDATE client_versions SET version='2.5.0', release_date = NULL WHERE platform='mac' AND app='mail';",
        )
        .await?;
        let (st_dec, _, raw_dec) = read(server.handle(req("GET", "/api/v1/version?platform=mac&app=mail&client=1.0.0", "", &[])).await).await;
        assert_eq!(st_dec, 500, "client_versions decode failure must fail closed, got {st_dec}: {raw_dec}");
        assert!(!raw_dec.contains("up_to_date"), "must not falsely claim up_to_date: {raw_dec}");
        c.batch_execute("DROP TABLE IF EXISTS client_versions;").await?;

        // 2. #277: POST /auth/device/register rejects http:// WebPush endpoint and writes 0 rows.
        let tok = access_jwt(a.user, &email, 1700000000, "aal1", &["pwd"]);
        let authz = format!("Bearer {tok}");
        let http_payload = json!({
            "provider": "webpush",
            "device_name": "Wave5B Browser",
            "push_token": r#"{"endpoint":"http://push.example.org/send","keys":{"auth":"a","p256dh":"b"}}"#
        })
        .to_string();
        let (st, _, raw) = read(
            server
                .handle(req(
                    "POST",
                    "/auth/device/register",
                    &http_payload,
                    &[("authorization", &authz), ("content-type", "application/json")],
                ))
                .await,
        )
        .await;
        assert_eq!(st, 400, "http webpush must be rejected: {raw}");
        let count: i64 = c
            .query_one("SELECT count(*) FROM push_devices WHERE user_id=$1", &[&a.user])
            .await?
            .get(0);
        assert_eq!(count, 0);

        // 3. #277: identical HTTPS WebPush registration is deduplicated; distinct endpoint still inserts.
        let https_payload_1 = json!({
            "provider": "webpush",
            "device_name": "Wave5B Browser",
            "push_token": r#"{"endpoint":"https://push.example.org/send/1","keys":{"auth":"a","p256dh":"b"}}"#
        })
        .to_string();
        let https_payload_2 = json!({
            "provider": "webpush",
            "device_name": "Wave5B Browser 2",
            "push_token": r#"{"endpoint":"https://push.example.org/send/2","keys":{"auth":"c","p256dh":"d"}}"#
        })
        .to_string();
        for payload in [&https_payload_1, &https_payload_1] {
            let (st, _, raw) = read(
                server
                    .handle(req(
                        "POST",
                        "/auth/device/register",
                        payload,
                        &[("authorization", &authz), ("content-type", "application/json")],
                    ))
                    .await,
            )
            .await;
            assert_eq!(st, 204, "https webpush must succeed: {raw}");
        }
        let count_after_repeat: i64 = c
            .query_one("SELECT count(*) FROM push_devices WHERE user_id=$1", &[&a.user])
            .await?
            .get(0);
        assert_eq!(count_after_repeat, 1, "identical repeat must not create duplicate row");

        let (st, _, raw) = read(
            server
                .handle(req(
                    "POST",
                    "/auth/device/register",
                    &https_payload_2,
                    &[("authorization", &authz), ("content-type", "application/json")],
                ))
                .await,
        )
        .await;
        assert_eq!(st, 204, "distinct https webpush must succeed: {raw}");
        let count_after_distinct: i64 = c
            .query_one("SELECT count(*) FROM push_devices WHERE user_id=$1", &[&a.user])
            .await?
            .get(0);
        assert_eq!(count_after_distinct, 2);

        Ok(())
    }
    .await;

    let _ = c
        .batch_execute("DROP TABLE IF EXISTS client_versions;")
        .await;
    let _ = c
        .execute("DELETE FROM push_devices WHERE user_id=$1", &[&a.user])
        .await;
    let _ = fixture::remove(&c, &a).await;
    res.unwrap();
}

#[tokio::test]
async fn wave5b_299_replay_retention_and_push_finish_found_check() {
    let db = Db::for_case("WAVE5B-299").expect("DB required");
    let c = db.connect().await.unwrap();
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('wave5b-auth-identity',0))",
        &[],
    )
    .await
    .unwrap();
    let a = fixture::account(&c, "wave5b-299").await.unwrap();
    let old_hash = vec![0x11_u8; 32];
    let fresh_hash = vec![0x22_u8; 32];
    let nonce = vec![0x33_u8; 32];

    let res: Result<(), Err> = async {
        // 1. #299: webauthn_login_replays retention prune via worker role + audit + BZ040 guard + app refusal.
        c.execute(
            "INSERT INTO webauthn_login_replays(user_id, challenge_hash, created_at) VALUES($1, $2, now() - interval '2 hours'), ($1, $3, now())",
            &[&a.user, &old_hash, &fresh_hash],
        )
        .await?;

        let app_dsn = db.app.as_deref().unwrap_or(&db.dsn);
        let app_pool = setjoin_pg::AppPool::from_dsn(app_dsn, 2).map_err(|e| e.0)?;
        let app_err = app_pool
            .run_autocommit_query("SELECT rust_identity_webauthn_replays_prune(3600)", &[])
            .await
            .expect_err("setjoin_app must not execute worker-only replay prune");
        assert_eq!(app_err.sqlstate.as_deref(), Some("42501"));

        let worker_pool = setjoin_pg::AdminWorkerPool::from_dsn(db.worker_dsn(), 2).map_err(|e| e.0)?;
        let low_err = worker_pool
            .run_autocommit_query("SELECT rust_identity_webauthn_replays_prune(60)", &[])
            .await
            .expect_err("max_age < 600 must fail with BZ040");
        assert_eq!(low_err.sqlstate.as_deref(), Some("BZ040"));

        let audit_before: i64 = c
            .query_one("SELECT COALESCE(MAX(id), 0) FROM admin_audit_log WHERE action='webauthn_login_replays_pruned'", &[])
            .await?
            .get(0);
        let rows = worker_pool
            .run_autocommit_query("SELECT rust_identity_webauthn_replays_prune(3600)", &[])
            .await
            .map_err(|e| e.message)?;
        let deleted: i64 = rows[0].try_get(0)?;
        assert!(deleted >= 1, "expired replay row must be pruned, got {deleted}");

        let old_exists: bool = c
            .query_one("SELECT EXISTS(SELECT 1 FROM webauthn_login_replays WHERE challenge_hash=$1)", &[&old_hash])
            .await?
            .get(0);
        let fresh_exists: bool = c
            .query_one("SELECT EXISTS(SELECT 1 FROM webauthn_login_replays WHERE challenge_hash=$1)", &[&fresh_hash])
            .await?
            .get(0);
        assert!(!old_exists, "old replay must be deleted");
        assert!(fresh_exists, "fresh replay must remain");

        let audit_after: i64 = c
            .query_one("SELECT count(*) FROM admin_audit_log WHERE id > $1 AND action='webauthn_login_replays_pruned'", &[&audit_before])
            .await?
            .get(0);
        assert_eq!(audit_after, 1, "prune must emit audit row");

        // 2. #299: rust_identity_push_approval_finish checks FOUND on accepted branch.
        let ch_id: i64 = c
            .query_one(
                "INSERT INTO push_mfa_challenges(user_id, nonce, challenge_code, session_id, expires_at, verified_at) VALUES($1, $2, '42', 'tok-1', now() + interval '2 minutes', now()) RETURNING id",
                &[&a.user, &nonce],
            )
            .await?
            .get(0);
        let status: String = c
            .query_one(
                "SELECT rust_identity_push_approval_finish($1, $2, 'accepted')",
                &[&a.user, &ch_id],
            )
            .await?
            .get(0);
        assert_eq!(status, "invalid", "already-verified challenge must not return accepted");

        Ok(())
    }
    .await;

    let _ = c
        .execute(
            "DELETE FROM webauthn_login_replays WHERE challenge_hash = ANY($1)",
            &[&vec![old_hash, fresh_hash]],
        )
        .await;
    let _ = c
        .execute(
            "DELETE FROM push_mfa_challenges WHERE user_id=$1",
            &[&a.user],
        )
        .await;
    let _ = fixture::remove(&c, &a).await;
    res.unwrap();
}

#[tokio::test]
async fn wave5b_286_expired_webauthn_cookie_refused() {
    let db = Db::for_case("WAVE5B-286").expect("DB required");
    let c = db.connect().await.unwrap();
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('wave5b-auth-identity',0))",
        &[],
    )
    .await
    .unwrap();
    common::signing_key(&c).await;
    let a = fixture::account(&c, "wave5b-286").await.unwrap();

    let res: Result<(), Err> = async {
        let app_dsn = db.app.as_deref().unwrap_or(&db.dsn);
        let exec = setjoin_pg::AppPool::from_dsn(app_dsn, 4).map_err(|e| e.0)?;
        let secret = keys_fixture()["secret"].as_str().unwrap().to_owned();
        let mut cfg = Config::for_secret(secret.clone());
        cfg.dsn = app_dsn.to_owned();
        cfg.worker_dsn = Some(db.worker_dsn().to_owned());
        cfg.webauthn_rp_id = "localhost".into();
        cfg.webauthn_rp_origin = "http://localhost".into();
        let server = AuthServer::load(exec, cfg)
            .await?
            .with_threat_gate_dsns(app_dsn, db.worker_dsn())
            .await?;

        let codec = setjoin_identity::webauthn::CookieCipher::new(secret.as_bytes());
        for bad_expires in ["0001-01-01T00:00:00Z", "2020-01-01T00:00:00Z"] {
            let sess = json!({
                "challenge": "dGVzdC1jaGFsbGVuZ2U",
                "rpId": "localhost",
                "user_id": "dGVzdA==",
                "expires": bad_expires
            });
            let cookies = format!(
                "wa_login_sess={}; wa_login_uid={}",
                codec.seal(sess.to_string().as_bytes())?,
                codec.seal(a.user.to_string().as_bytes())?,
            );
            let (st, _, raw) = read(
                server
                    .handle(req(
                        "POST",
                        "/auth/webauthn/login/finish",
                        "{}",
                        &[("cookie", &cookies), ("content-type", "application/json")],
                    ))
                    .await,
            )
            .await;
            assert!(
                st == 400 || st == 401,
                "expired login cookie ({bad_expires}) must be rejected, got {st}: {raw}"
            );
        }
        Ok(())
    }
    .await;

    let _ = fixture::remove(&c, &a).await;
    res.unwrap();
}

#[tokio::test]
async fn wave5b_306_prompt_login_and_max_age_enforced_at_op_complete() {
    let db = Db::for_case("WAVE5B-306").expect("DB required");
    let c = db.connect().await.unwrap();
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('wave5b-auth-identity',0))",
        &[],
    )
    .await
    .unwrap();
    common::signing_key(&c).await;
    let a = fixture::account(&c, "wave5b-306").await.unwrap();
    let email: String = c
        .query_one("SELECT email FROM users WHERE id=$1", &[&a.user])
        .await
        .unwrap()
        .get(0);
    let client_id = format!("wave5b-306-client-{}", a.user);
    let tmp = std::env::temp_dir().join(format!("wave5b-oidc-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp).unwrap();

    let res: Result<(), Err> = async {
        c.execute(
            "INSERT INTO oidc_clients(id, name, secret, client_type, redirect_uris, grant_types, scopes, enabled) VALUES($1, 'Wave5B', '', 'public', ARRAY['https://rp.wave5b.test/cb'], ARRAY['authorization_code','refresh_token'], ARRAY['openid','email','profile','offline_access'], true)",
            &[&client_id],
        )
        .await?;

        let app_dsn = db.app.as_deref().unwrap_or(&db.dsn);
        let exec = setjoin_pg::AppPool::from_dsn(app_dsn, 4).map_err(|e| e.0)?;
        let mut cfg = Config::for_secret(keys_fixture()["secret"].as_str().unwrap().into());
        cfg.dsn = app_dsn.to_owned();
        cfg.direct_dsn = db.dsn.clone();
        cfg.worker_dsn = Some(db.worker_dsn().to_owned());
        cfg.oidc_enabled = true;
        cfg.oidc_hostname = "auth.wave5b.test".into();
        cfg.oidc_private_key = tmp.join("oidc_key.pem").to_str().unwrap().into();
        cfg.oidc_public_key = tmp.join("oidc_pub.pem").to_str().unwrap().into();
        let server = AuthServer::load(exec, cfg)
            .await?
            .with_threat_gate_dsns(app_dsn, db.worker_dsn())
            .await?;

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs() as i64;
        let shared_fam = uuid::Uuid::new_v4().to_string();
        let stale_tok = access_jwt_full(
            a.user,
            &email,
            &shared_fam,
            now - 600,
            Some(now - 600),
            "aal2",
            &["pwd", "otp"],
        );
        let fresh = |family: &str, explicit_time: bool| {
            let issued = jiff::Timestamp::now().as_second();
            let (level, methods): (_, &[&str]) = if explicit_time {
                ("aal2", &["pwd", "otp"])
            } else {
                ("aal1", &["pwd"])
            };
            format!("Bearer {}",access_jwt_full(
                a.user, &email, family, issued, explicit_time.then_some(issued), level, methods,
            ))
        };
        let stale_auth = format!("Bearer {stale_tok}");
        let fresh_auth = fresh(&shared_fam, true);
        let challenge =
            B64.encode(Sha256::digest(b"wave5b-verifier-0123456789012345678901234567890"));

        // 1. prompt=none with valid session returns consent_required to redirect_uri, never /op/complete.
        let q_none = format!(
            "/authorize?client_id={client_id}&redirect_uri=https%3A%2F%2Frp.wave5b.test%2Fcb&response_type=code&scope=openid&state=s1&code_challenge={challenge}&code_challenge_method=S256&prompt=none"
        );
        let (st, hdrs, raw_none) = read(
            server
                .handle(req("GET", &q_none, "", &[("authorization", &fresh_auth)]))
                .await,
        )
        .await;
        assert_eq!(st, 302, "prompt=none failed: {raw_none}");
        let loc = hdrs.get("location").and_then(|v| v.to_str().ok()).unwrap_or("");
        assert!(
            loc.contains("error=consent_required"),
            "authenticated prompt=none must return consent_required, got {loc}"
        );

        // 2. prompt=none with stale session + max_age=60 returns login_required.
        let q_none_age = format!("{q_none}&max_age=60");
        let (st, hdrs, _) = read(
            server
                .handle(req("GET", &q_none_age, "", &[("authorization", &stale_auth)]))
                .await,
        )
        .await;
        assert_eq!(st, 302);
        let loc = hdrs.get("location").and_then(|v| v.to_str().ok()).unwrap_or("");
        assert!(
            loc.contains("error=login_required"),
            "stale prompt=none+max_age must return login_required, got {loc}"
        );

        // 3. prompt=login + max_age=60 redirects stale session GET /op/complete back to login,
        //    strictly rejects stale POST with 401 (same CSRF family), and succeeds with fresh session.
        let q_login = format!(
            "/authorize?client_id={client_id}&redirect_uri=https%3A%2F%2Frp.wave5b.test%2Fcb&response_type=code&scope=openid&state=s2&code_challenge={challenge}&code_challenge_method=S256&prompt=login&max_age=60"
        );
        let (st, hdrs, _) = read(server.handle(req("GET", &q_login, "", &[])).await).await;
        assert_eq!(st, 302);
        let complete_url = hdrs.get("location").unwrap().to_str()?.to_owned();
        assert!(complete_url.starts_with("/auth/oidc/op/complete?id="));

        // Stale session redirected to login handoff on GET
        let (st, hdrs, _) = read(
            server
                .handle(req("GET", &complete_url, "", &[("authorization", &stale_auth)]))
                .await,
        )
        .await;
        assert_eq!(st, 302);
        let login_loc = hdrs.get("location").and_then(|v| v.to_str().ok()).unwrap_or("");
        assert!(
            login_loc.starts_with("/?continue="),
            "stale session must reauth, got {login_loc}"
        );

        let fresh_auth = fresh(&shared_fam, true);
        let (st, _, page) = read(
            server
                .handle(req("GET", &complete_url, "", &[("authorization", &fresh_auth)]))
                .await,
        )
        .await;
        assert_eq!(st, 200, "fresh session should see consent page: {page}");
        let req_id = complete_url.split("id=").nth(1).unwrap();
        let csrf = page
            .split("name=\"csrf\" value=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();

        // POST with stale session sharing the same CSRF family must be strictly rejected with 401
        let form = format!("id={req_id}&csrf={csrf}");
        let (st_stale_post, _, raw) = read(
            server
                .handle(req(
                    "POST",
                    "/auth/oidc/op/complete",
                    &form,
                    &[
                        ("authorization", &stale_auth),
                        ("content-type", "application/x-www-form-urlencoded"),
                        ("sec-fetch-site", "same-origin"),
                    ],
                ))
                .await,
        )
        .await;
        assert_eq!(
            st_stale_post, 401,
            "stale POST with matching CSRF family must return 401, got {st_stale_post}: {raw}"
        );

        // POST with fresh session succeeds -> 302 /authorize/callback?id=...
        let (st_ok_post, hdrs_ok, raw_ok) = read(
            server
                .handle(req(
                    "POST",
                    "/auth/oidc/op/complete",
                    &form,
                    &[
                        ("authorization", &fresh_auth),
                        ("content-type", "application/x-www-form-urlencoded"),
                        ("sec-fetch-site", "same-origin"),
                    ],
                ))
                .await,
        )
        .await;
        assert_eq!(st_ok_post, 302, "fresh POST must succeed: {raw_ok}");
        assert!(hdrs_ok
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .starts_with("/authorize/callback?id="));

        // 4. Real /auth/login-style tokens without "auth_time" fall back to "iat":
        //    stale iat is rejected and fresh iat is accepted (no infinite login loop).
        let iat_fam = uuid::Uuid::new_v4().to_string();
        let iat_stale = format!(
            "Bearer {}",
            access_jwt_full(a.user, &email, &iat_fam, now - 600, None, "aal1", &["pwd"])
        );
        let iat_fresh = fresh(&iat_fam, false);

        // prompt=none + max_age=60 with iat-only tokens
        let (st, hdrs, _) = read(
            server
                .handle(req("GET", &q_none_age, "", &[("authorization", &iat_stale)]))
                .await,
        )
        .await;
        assert_eq!(st, 302);
        assert!(hdrs
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .contains("error=login_required"));

        let (st, hdrs, _) = read(
            server
                .handle(req("GET", &q_none_age, "", &[("authorization", &iat_fresh)]))
                .await,
        )
        .await;
        assert_eq!(st, 302);
        assert!(
            hdrs.get("location")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .contains("error=consent_required"),
            "fresh iat-only token must pass max_age check under prompt=none"
        );

        // prompt=login + max_age=60 with iat-only tokens on GET & POST /auth/oidc/op/complete
        let (st, hdrs, _) = read(server.handle(req("GET", &q_login, "", &[])).await).await;
        assert_eq!(st, 302);
        let complete_url2 = hdrs.get("location").unwrap().to_str()?.to_owned();
        let req_id2 = complete_url2.split("id=").nth(1).unwrap();

        let (st, hdrs, _) = read(
            server
                .handle(req("GET", &complete_url2, "", &[("authorization", &iat_stale)]))
                .await,
        )
        .await;
        assert_eq!(st, 302);
        assert!(hdrs
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .starts_with("/?continue="));

        let iat_fresh = fresh(&iat_fam, false);
        let (st, _, page2) = read(
            server
                .handle(req("GET", &complete_url2, "", &[("authorization", &iat_fresh)]))
                .await,
        )
        .await;
        assert_eq!(st, 200, "fresh iat-only token must render consent page: {page2}");
        let csrf2 = page2
            .split("name=\"csrf\" value=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        let form2 = format!("id={req_id2}&csrf={csrf2}");

        let (st_iat_stale_post, _, raw) = read(
            server
                .handle(req(
                    "POST",
                    "/auth/oidc/op/complete",
                    &form2,
                    &[
                        ("authorization", &iat_stale),
                        ("content-type", "application/x-www-form-urlencoded"),
                        ("sec-fetch-site", "same-origin"),
                    ],
                ))
                .await,
        )
        .await;
        assert_eq!(
            st_iat_stale_post, 401,
            "stale iat-only POST must return 401, got {st_iat_stale_post}: {raw}"
        );

        let (st_iat_fresh_post, hdrs_iat_ok, raw_iat_ok) = read(
            server
                .handle(req(
                    "POST",
                    "/auth/oidc/op/complete",
                    &form2,
                    &[
                        ("authorization", &iat_fresh),
                        ("content-type", "application/x-www-form-urlencoded"),
                        ("sec-fetch-site", "same-origin"),
                    ],
                ))
                .await,
        )
        .await;
        assert_eq!(st_iat_fresh_post, 302, "fresh iat-only POST must succeed: {raw_iat_ok}");
        assert!(hdrs_iat_ok
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .starts_with("/authorize/callback?id="));

        Ok(())
    }
    .await;

    let _ = c
        .execute(
            "DELETE FROM oidc_auth_requests WHERE client_id=$1",
            &[&client_id],
        )
        .await;
    let _ = c
        .execute("DELETE FROM oidc_clients WHERE id=$1", &[&client_id])
        .await;
    let _ = fixture::remove(&c, &a).await;
    let _ = std::fs::remove_dir_all(&tmp);
    res.unwrap();
}

#[tokio::test]
async fn wave5b_315_saml_metadata_and_stored_urls_honored() {
    let db = Db::for_case("WAVE5B-315").expect("DB required");
    let c = db.connect().await.unwrap();
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('wave5b-auth-identity',0))",
        &[],
    )
    .await
    .unwrap();
    let entity = "wave5b-saml-idp";
    let custom_sso = "https://idp.wave5b.test/custom-sso";
    let custom_acs = "https://sp.wave5b.test/custom/acs/endpoint";
    let metadata_xml = r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="wave5b-saml-idp"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.wave5b.test/metadata-sso"/></IDPSSODescriptor></EntityDescriptor>"#;

    let tmp = std::env::temp_dir().join(format!("wave5b-saml-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp).unwrap();
    let cert_path = tmp.join("sp.crt");
    let key_path = tmp.join("sp.key");
    let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
    let pkey = openssl::pkey::PKey::from_rsa(rsa).unwrap();
    let mut name = openssl::x509::X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "sp.wave5b.test").unwrap();
    let name = name.build();
    let mut builder = openssl::x509::X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&pkey).unwrap();
    builder
        .set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&openssl::asn1::Asn1Time::days_from_now(365).unwrap())
        .unwrap();
    builder
        .sign(&pkey, openssl::hash::MessageDigest::sha256())
        .unwrap();
    std::fs::write(&cert_path, builder.build().to_pem().unwrap()).unwrap();
    std::fs::write(&key_path, pkey.private_key_to_pem_pkcs8().unwrap()).unwrap();

    let res: Result<(), Err> = async {
        c.execute(
            "INSERT INTO saml_sp_registrations(idp_entity_id, idp_metadata_url, idp_sso_url, idp_cert_enc, sp_entity_id, sp_acs_url, group_mappings) VALUES($1, $2, $3, pgp_sym_encrypt('cert', $4), 'https://sp.wave5b.test/ignored', $5, '[]')",
            &[&entity, &metadata_xml, &custom_sso, &"wave5b-saml-enc", &custom_acs],
        )
        .await?;

        let app_dsn = db.app.as_deref().unwrap_or(&db.dsn);
        let exec = setjoin_pg::AppPool::from_dsn(app_dsn, 4).map_err(|e| e.0)?;
        let mut cfg = Config::for_secret(keys_fixture()["secret"].as_str().unwrap().into());
        cfg.dsn = app_dsn.to_owned();
        cfg.worker_dsn = Some(db.worker_dsn().to_owned());
        cfg.db_encryption_key = "wave5b-saml-enc".into();
        cfg.saml_enabled = true;
        cfg.saml_cert_file = cert_path.to_str().unwrap().into();
        cfg.saml_key_file = key_path.to_str().unwrap().into();
        let server = AuthServer::load(exec, cfg).await?;

        // 1. GET & HEAD /auth/saml/{idp}/metadata return 200 XML containing custom sp_acs_url and SP cert.
        let (st, hdrs, xml) = read(server.handle(req("GET", "/auth/saml/wave5b-saml-idp/metadata", "", &[])).await).await;
        assert_eq!(st, 200, "SAML metadata must return 200, got {xml}");
        assert_eq!(hdrs.get("content-type").and_then(|v| v.to_str().ok()), Some("application/samlmetadata+xml"));
        assert!(xml.contains("SPSSODescriptor"), "{xml}");
        assert!(xml.contains(custom_acs), "metadata must advertise stored sp_acs_url: {xml}");

        let (st_h, hdrs_h, body_h) = read(server.handle(req("HEAD", "/auth/saml/wave5b-saml-idp/metadata", "", &[])).await).await;
        assert_eq!(st_h, 200);
        assert!(body_h.is_empty());
        assert_eq!(
            hdrs_h.get("content-length").and_then(|v| v.to_str().ok()),
            Some(xml.len().to_string().as_str())
        );

        // 2. GET /auth/saml/{idp}/login honors stored idp_sso_url instead of metadata SSO URL.
        let (st_l, hdrs_l, _) = read(server.handle(req("GET", "/auth/saml/wave5b-saml-idp/login", "", &[])).await).await;
        assert_eq!(st_l, 302);
        let loc = hdrs_l.get("location").and_then(|v| v.to_str().ok()).unwrap_or("");
        assert!(
            loc.starts_with(custom_sso),
            "SAML login must redirect to stored idp_sso_url ({custom_sso}), got {loc}"
        );
        let sc = hdrs_l.get("set-cookie").and_then(|v| v.to_str().ok()).unwrap_or("");
        assert!(
            sc.contains("Path=/custom/acs/endpoint"),
            "tracking cookie must scope to stored sp_acs_url path: {sc}"
        );

        Ok(())
    }
    .await;

    let _ = c
        .execute(
            "DELETE FROM saml_sp_registrations WHERE idp_entity_id=$1",
            &[&entity],
        )
        .await;
    let _ = std::fs::remove_dir_all(&tmp);
    res.unwrap();
}

struct MockOidcIdp {
    issuer: String,
    key: openssl::pkey::PKey<openssl::pkey::Private>,
    kid: String,
    codes: Mutex<std::collections::BTreeMap<String, (String, String)>>,
}

impl MockOidcIdp {
    fn new(issuer: &str) -> Self {
        let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
        let key = openssl::pkey::PKey::from_rsa(rsa).unwrap();
        Self {
            issuer: issuer.to_owned(),
            key,
            kid: "wave5b-kid".into(),
            codes: Mutex::new(Default::default()),
        }
    }
    fn jwks(&self) -> Value {
        let rsa = self.key.rsa().unwrap();
        json!({
            "keys": [{
                "kty": "RSA",
                "alg": "RS256",
                "use": "sig",
                "kid": self.kid,
                "n": B64.encode(rsa.n().to_vec()),
                "e": B64.encode(rsa.e().to_vec()),
            }]
        })
    }
    fn sign_id_token(&self, claims: &Value) -> String {
        let h = B64.encode(json!({"alg":"RS256","typ":"JWT","kid":self.kid}).to_string());
        let p = B64.encode(claims.to_string());
        let input = format!("{h}.{p}");
        let mut s =
            openssl::sign::Signer::new(openssl::hash::MessageDigest::sha256(), &self.key).unwrap();
        s.set_rsa_padding(openssl::rsa::Padding::PKCS1).unwrap();
        let sig = s.sign_oneshot_to_vec(input.as_bytes()).unwrap();
        format!("{input}.{}", B64.encode(sig))
    }
}

impl setjoin_identity::rp::Http for MockOidcIdp {
    fn send(&self, request: hyper::Request<Vec<u8>>) -> setjoin_identity::rp::HttpFuture<'_> {
        let uri = request.uri().to_string();
        let body = request.into_body();
        Box::pin(async move {
            let reply = if uri.ends_with("/.well-known/openid-configuration") {
                json!({
                    "issuer": self.issuer,
                    "authorization_endpoint": format!("{}/auth", self.issuer),
                    "token_endpoint": format!("{}/token", self.issuer),
                    "jwks_uri": format!("{}/jwks", self.issuer),
                    "id_token_signing_alg_values_supported": ["RS256"]
                })
                .to_string()
            } else if uri.ends_with("/jwks") {
                self.jwks().to_string()
            } else if uri.ends_with("/token") {
                let form = setjoin_identity::issuance::query(&String::from_utf8_lossy(&body));
                let code = form.get("code").cloned().unwrap_or_default();
                let (nonce, email) = self
                    .codes
                    .lock()
                    .unwrap()
                    .get(&code)
                    .cloned()
                    .unwrap_or_default();
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as i64;
                let id_token = self.sign_id_token(&json!({
                    "iss": self.issuer,
                    "sub": "wave5b-rp-sub",
                    "aud": "wave5b-rp-client",
                    "exp": now + 300,
                    "iat": now,
                    "nonce": nonce,
                    "email": email,
                    "email_verified": true
                }));
                json!({
                    "access_token": "idp-access-token",
                    "token_type": "Bearer",
                    "expires_in": 300,
                    "id_token": id_token
                })
                .to_string()
            } else {
                return Ok(hyper::Response::builder()
                    .status(404)
                    .body(Vec::new())
                    .unwrap());
            };
            Ok(hyper::Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(reply.into_bytes())
                .unwrap())
        })
    }
}

#[tokio::test]
async fn wave5b_331_oidc_providers_single_default_and_303_return_to() {
    let db = Db::for_case("WAVE5B-331").expect("DB required");
    let c = db.connect().await.unwrap();
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('wave5b-auth-identity',0))",
        &[],
    )
    .await
    .unwrap();
    common::signing_key(&c).await;
    let a = fixture::account(&c, "wave5b-331").await.unwrap();
    let email: String = c
        .query_one("SELECT email FROM users WHERE id=$1", &[&a.user])
        .await
        .unwrap()
        .get(0);
    let issuer = "https://idp.wave5b331.test";
    let cfg_key = "oidc_provider_wave5b331_config";
    let saved: Vec<(String, String, bool)> = c
        .query("SELECT key, value::text, encrypted FROM system_config WHERE key LIKE 'oidc_provider_%'", &[])
        .await
        .unwrap()
        .into_iter()
        .map(|r| (r.get(0), r.get(1), r.get(2)))
        .collect();

    let res: Result<(), Err> = async {
        c.execute("DELETE FROM system_config WHERE key LIKE 'oidc_provider_%'", &[]).await?;
        let kf = keys_fixture();
        let master = kf["secret"].as_str().unwrap().as_bytes();
        let sealed = B64.encode(
            setjoin_config_secret::seal_column(
                b"wave5b-rp-secret",
                master,
                setjoin_config_secret::CryptoProfile::Standard,
            )
                .map_err(|e| e.to_string())?,
        );
        let provider_cfg = json!({
            "name": "okta-wave5b",
            "provider_url": issuer,
            "client_id": "wave5b-rp-client",
            "client_secret": sealed,
            "redirect_url": "https://auth.wave5b331.test/auth/oidc/callback",
            "enabled": true,
            "jit_enabled": false,
            "group_claim": "groups",
            "group_mappings": []
        });
        c.execute(
            "INSERT INTO system_config(key, value, encrypted) VALUES($1, $2::text::jsonb, false)",
            &[&cfg_key, &provider_cfg.to_string()],
        )
        .await?;
        c.execute(
            "UPDATE users SET oidc_subject='wave5b-rp-sub', oidc_issuer=$2 WHERE id=$1",
            &[&a.user, &issuer],
        )
        .await?;
        c.query_one(
            "SELECT identity_auth_link($1,$1,'oidc',$2,'wave5b-rp-sub','oidc:okta-wave5b','wave5b-331 fixture')",
            &[&a.user, &issuer],
        )
        .await?;

        let app_dsn = db.app.as_deref().unwrap_or(&db.dsn);
        let exec = setjoin_pg::AppPool::from_dsn(app_dsn, 4).map_err(|e| e.0)?;
        let mut cfg = Config::for_secret(keys_fixture()["secret"].as_str().unwrap().into());
        cfg.dsn = app_dsn.to_owned();
        cfg.worker_dsn = Some(db.worker_dsn().to_owned());
        cfg.oidc_rp_enabled = true;
        cfg.signing_alg = "ES256".into();
        let idp = Arc::new(MockOidcIdp::new(issuer));
        let server = AuthServer::load_with_rp_http(exec, cfg, idp.clone())
            .await?
            .with_threat_gate_dsns(app_dsn, db.worker_dsn())
            .await?;

        // 1. GET /auth/oidc/providers lists configured provider
        let (st, hdrs, raw) = read(server.handle(req("GET", "/auth/oidc/providers", "", &[])).await).await;
        assert_eq!(st, 200);
        assert_eq!(hdrs.get("cache-control").and_then(|v| v.to_str().ok()), Some("no-store"));
        let list: Value = serde_json::from_str(&raw)?;
        assert_eq!(list, json!({"providers": [{"name": "okta-wave5b"}]}));

        // 2. GET /auth/oidc/login WITHOUT ?provider= defaults to the sole provider & accepts return_to=/mail
        let (st, hdrs, _) = read(
            server
                .handle(req("GET", "/auth/oidc/login?return_to=%2Fmail", "", &[]))
                .await,
        )
        .await;
        assert_eq!(st, 302, "single provider default must redirect");
        let mut cookies = Vec::new();
        let (mut state, mut nonce) = (String::new(), String::new());
        for h in hdrs.get_all("set-cookie") {
            let s = h.to_str()?;
            let nv = s.split(';').next().unwrap();
            cookies.push(nv.to_owned());
            if let Some(v) = nv.strip_prefix("oidc_state=") {
                state = v.to_owned();
            } else if let Some(v) = nv.strip_prefix("oidc_nonce=") {
                nonce = v.to_owned();
            }
        }
        assert!(
            cookies.iter().any(|c| c.starts_with("oidc_return_to=")),
            "return_to cookie must be set: {cookies:?}"
        );

        // 3. Callback redirects 303 to /mail, sets access_token cookie, empty body (no raw tokens), clears oidc_return_to.
        idp.codes
            .lock()
            .unwrap()
            .insert("code-1".into(), (nonce, email.clone()));
        let cb_uri = format!("/auth/oidc/callback?code=code-1&state={state}");
        let cookie_hdr = cookies.join("; ");
        let (st_cb, hdrs_cb, body_cb) = read(
            server
                .handle(req("GET", &cb_uri, "", &[("cookie", &cookie_hdr)]))
                .await,
        )
        .await;
        assert_eq!(st_cb, 303, "callback must redirect 303, got {body_cb}");
        assert_eq!(hdrs_cb.get("location").and_then(|v| v.to_str().ok()), Some("/mail"));
        assert!(body_cb.is_empty(), "303 callback must not leak tokens in body: {body_cb}");
        let set_cookies: Vec<String> = hdrs_cb
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect();
        assert!(set_cookies.iter().any(|c| c.starts_with("access_token=") && c.contains("HttpOnly")));
        assert!(set_cookies.iter().any(|c| c.starts_with("oidc_return_to=;") && c.contains("Max-Age=0")));

        // 4. Open redirect return_to=https://evil.example is ignored -> defaults to /apps.
        let (st2, hdrs2, _) = read(
            server
                .handle(req(
                    "GET",
                    "/auth/oidc/login?provider=okta-wave5b&return_to=https%3A%2F%2Fevil.example%2Fphish",
                    "",
                    &[],
                ))
                .await,
        )
        .await;
        assert_eq!(st2, 302);
        let cookies2: Vec<String> = hdrs2
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned())
            .collect();
        assert!(
            !cookies2.iter().any(|c| c.starts_with("oidc_return_to=")),
            "external return_to must be ignored: {cookies2:?}"
        );

        // 5. Stale oidc_return_to cookie is cleared when /auth/oidc/login is called without a valid return_to.
        let (st3, hdrs3, _) = read(
            server
                .handle(req(
                    "GET",
                    "/auth/oidc/login?provider=okta-wave5b",
                    "",
                    &[("cookie", "oidc_return_to=%2Fstale")],
                ))
                .await,
        )
        .await;
        assert_eq!(st3, 302);
        let clear_cookies: Vec<String> = hdrs3
            .get_all("set-cookie")
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect();
        assert!(
            clear_cookies
                .iter()
                .any(|c| c.starts_with("oidc_return_to=;") && c.contains("Max-Age=0")),
            "stale oidc_return_to must be cleared: {clear_cookies:?}"
        );

        Ok(())
    }
    .await;

    let _ = c
        .execute(
            "DELETE FROM system_config WHERE key LIKE 'oidc_provider_%'",
            &[],
        )
        .await;
    for (k, v, enc) in saved {
        let _ = c
            .execute(
                "INSERT INTO system_config(key, value, encrypted) VALUES($1, $2::text::jsonb, $3) ON CONFLICT(key) DO UPDATE SET value=excluded.value, encrypted=excluded.encrypted",
                &[&k, &v, &enc],
            )
            .await;
    }
    let _ = c
        .execute("DELETE FROM sessions WHERE user_id=$1", &[&a.user])
        .await;
    let _ = c
        .execute("DELETE FROM oauth_tokens WHERE user_id=$1", &[&a.user])
        .await;
    let _ = c
        .batch_execute(&format!(
            "BEGIN;ALTER TABLE identity_link_events DISABLE TRIGGER identity_link_events_append_only;\
             DELETE FROM identity_auth_shadow_link_evidence WHERE user_id={0};\
             DELETE FROM identity_shadow_divergences WHERE user_id={0};\
             DELETE FROM identity_read_cohort WHERE user_id={0};\
             DELETE FROM identity_entitlement_grants WHERE user_id={0};\
             DELETE FROM identity_attribute_authority WHERE user_id={0};\
             DELETE FROM user_lifecycle_authorities WHERE user_id={0};\
             DELETE FROM identity_auth_link_elevations WHERE user_id={0};\
             DELETE FROM identity_link_events WHERE user_id={0};\
             DELETE FROM user_identity_links WHERE user_id={0};\
             ALTER TABLE identity_link_events ENABLE TRIGGER identity_link_events_append_only;COMMIT",
            a.user
        ))
        .await;
    let _ = c
        .execute(
            "WITH s AS (SELECT x.id FROM identity_sources x WHERE x.provider_key='oidc:okta-wave5b' AND NOT EXISTS (SELECT 1 FROM user_identity_links l WHERE l.source_id=x.id)), a AS (DELETE FROM identity_auth_shadow_hours WHERE source_id IN (SELECT id FROM s)), b AS (DELETE FROM identity_auth_shadow_link_evidence WHERE source_id IN (SELECT id FROM s)), d AS (DELETE FROM identity_shadow_divergences WHERE source_id IN (SELECT id FROM s)) DELETE FROM identity_sources WHERE id IN (SELECT id FROM s)",
            &[],
        )
        .await;
    let _ = fixture::remove(&c, &a).await;
    res.unwrap();
}
