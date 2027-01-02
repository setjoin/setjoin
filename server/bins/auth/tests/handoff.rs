//! Check real auth dispatch, including method errors and the caller's
//! durable device proof and token binding on password login.
use crate::common;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use http_body_util::BodyExt;
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_auth::{body, AuthServer, Config};
use setjoin_conformance::check;
use setjoin_conformance::{fixture, harness::Db};
use sha2::{Digest, Sha256};
type Error = Box<dyn std::error::Error + Send + Sync>;
async fn check_unmatched_handoff() -> Result<(), Error> {
    let db = Db::for_case("IDLOGIN1-handoff").unwrap();
    let c = db.connect().await?;
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await?;
    common::signing_key(&c).await;
    let flags:String=c.query_one("SELECT coalesce(jsonb_agg(to_jsonb(t)),'[]')::text FROM feature_toggles t WHERE key IN ('feature.rate_limit','feature.conditional_access','feature.token_binding')",&[]).await?.get(0);
    c.execute("INSERT INTO feature_toggles(key,enabled) VALUES('feature.rate_limit',false),('feature.conditional_access',true),('feature.token_binding',false) ON CONFLICT(key) DO UPDATE SET enabled=EXCLUDED.enabled",&[]).await?;
    let a = fixture::account(&c, "idlogin1-handoff").await?;
    c.execute(
        "UPDATE users SET password_hash=$1,mfa_exempt=true,totp_enabled=false,push_mfa_enabled=$2 WHERE id=$3",
        &[
            &bcrypt::hash("Password1!", 4)?,
            &false,
            &a.user,
        ],
    )
    .await?;
    let email: String = c
        .query_one("SELECT email FROM users WHERE id=$1", &[&a.user])
        .await?
        .get(0);
    let result = async {
        let f: Value = serde_json::from_str(include_str!(
            "../../../tests/conformance/identity-login/keys.json"
        ))?;
        let mut cfg = Config::for_secret(f["secret"].as_str().unwrap().into());
        cfg.signing_alg = "ES256".into();
        let exec = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 2).map_err(|e| e.0)?;
        let server = AuthServer::load(exec, cfg)
            .await?
            .with_threat_gate_dsns(db.app_dsn(), db.worker_dsn())
            .await?;
        // Conditional access is enabled for this login.
        let ca_raw = json!({"email": email, "password": "Password1!"}).to_string();
        let ca_resp = server
            .handle(
                Request::post("/auth/login?next=%2F")
                    .header("host", "auth.idlogin1.test")
                    .body(body(ca_raw))?,
            )
            .await;
        verify_login(ca_resp, &c, &a, &email, None).await?;
        // Unmatched routes and method errors carry different Allow headers.
        for (method, target, want_status, want_allow, want_body) in [
            (
                "POST",
                "/auth/unmatched-owner?next=%2F",
                404,
                None,
                "404 page not found\n",
            ),
            (
                "GET",
                "/auth/unmatched-owner",
                404,
                None,
                "404 page not found\n",
            ),
            ("HEAD", "/auth/unmatched-owner", 404, None, ""),
            (
                "GET",
                "/auth/login",
                405,
                Some("POST"),
                "Method Not Allowed\n",
            ),
            ("HEAD", "/auth/login", 405, Some("POST"), ""),
            (
                "POST",
                "/auth/password-policy",
                405,
                Some("GET"),
                "Method Not Allowed\n",
            ),
            (
                "POST",
                "/device/policy",
                405,
                Some("GET"),
                "Method Not Allowed\n",
            ),
            (
                "POST",
                "/health",
                405,
                Some("GET, HEAD"),
                "Method Not Allowed\n",
            ),
            (
                "POST",
                "/auth/password",
                405,
                Some("PUT"),
                "Method Not Allowed\n",
            ),
            (
                "GET",
                "/auth/identity-links/42",
                405,
                Some("DELETE"),
                "Method Not Allowed\n",
            ),
            (
                "GET",
                "/auth/admin/users/42/impersonate",
                405,
                Some("POST"),
                "Method Not Allowed\n",
            ),
            (
                "GET",
                "/auth/scim/disable",
                404,
                None,
                "404 page not found\n",
            ),
            (
                "GET",
                "/auth/agent/token",
                404,
                None,
                "404 page not found\n",
            ),
            ("HEAD", "/admin/reload", 404, None, ""),
            (
                "POST",
                "/.well-known/setjoin",
                405,
                Some("GET, HEAD"),
                "Method Not Allowed\n",
            ),
            ("HEAD", "/.well-known/unknown", 404, None, ""),
        ] {
            let response = server
                .handle(
                    Request::builder()
                        .method(method)
                        .uri(target)
                        .header("host", "auth.idlogin1.test")
                        .body(body(if method == "POST" {
                            "{deliberately-not-decoded".to_owned()
                        } else {
                            String::new()
                        }))?,
                )
                .await;
            assert_eq!(
                response.status().as_u16(),
                want_status,
                "{method} {target} status"
            );
            assert_eq!(
                response
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok()),
                Some("text/plain; charset=utf-8"),
                "{method} {target} content-type"
            );
            assert_eq!(
                response
                    .headers()
                    .get("x-content-type-options")
                    .and_then(|v| v.to_str().ok()),
                Some("nosniff"),
                "{method} {target} nosniff"
            );
            assert_eq!(
                response
                    .headers()
                    .get("allow")
                    .and_then(|v| v.to_str().ok()),
                want_allow,
                "{method} {target} allow"
            );
            if method == "HEAD" {
                assert_eq!(
                    response
                        .headers()
                        .get("content-length")
                        .and_then(|v| v.to_str().ok()),
                    Some("19"),
                    "{method} {target} content-length"
                );
            }
            let returned = response.into_body().collect().await?.to_bytes();
            assert_eq!(
                &returned[..],
                want_body.as_bytes(),
                "{method} {target} body"
            );
        }
        drop(server);

        let mut internal_cfg = Config::for_secret(f["secret"].as_str().unwrap().into());
        internal_cfg.internal_api_key = "handoff-internal-key".into();
        let authorization = format!("Bearer {}", internal_cfg.internal_api_key);
        let exec2 = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 2).map_err(|e| e.0)?;
        let internal_server = AuthServer::load(exec2, internal_cfg)
            .await?
            .with_threat_gate(db.worker_dsn())
            .await?;
        for path in ["/auth/scim/disable", "/auth/agent/token", "/admin/reload"] {
            let reply = internal_server
                .handle(
                    Request::get(path)
                        .header("host", "auth.idlogin1.test")
                        .body(body(""))?,
                )
                .await;
            assert_eq!(reply.status().as_u16(), 405, "{path}");
            assert_eq!(
                reply.headers().get("allow").and_then(|v| v.to_str().ok()),
                Some("POST"),
                "{path}"
            );
            let returned = reply.into_body().collect().await?.to_bytes();
            assert_eq!(&returned[..], b"Method Not Allowed\n", "{path}");
        }
        // The dedicated listener checks its configured gate before validating
        // the request. An empty document cannot issue anything.
        for (authorization, expected) in [
            ("Bearer unrelated-fixture", 401),
            ("Bearer handoff-internal-key", 400),
        ] {
            let reply = internal_server
                .handle(
                    Request::post("/auth/agent/token")
                        .header("host", "auth.idlogin1.test")
                        .header("authorization", authorization)
                        .header("content-type", "application/json")
                        .body(body("{}"))?,
                )
                .await;
            assert_eq!(reply.status().as_u16(), expected);
        }
        check_agent_mint(&internal_server, &authorization, a.user, &email).await?;
        drop(internal_server);
        Ok::<_, Error>(())
    }
    .await;
    c.execute("DELETE FROM sessions WHERE user_id=$1", &[&a.user])
        .await?;
    c.execute("DELETE FROM auth_event_log WHERE email=$1", &[&email])
        .await?;
    c.execute("DELETE FROM login_events WHERE user_id=$1", &[&a.user])
        .await?;
    c.batch_execute(&format!("BEGIN;SET LOCAL ca.signin_log_prune='on';DELETE FROM ca_signin_log WHERE user_id={};COMMIT", a.user)).await?;
    fixture::remove(&c, &a).await?;
    c.execute("DELETE FROM feature_toggles WHERE key IN ('feature.rate_limit','feature.conditional_access','feature.token_binding')",&[]).await?;
    c.execute("INSERT INTO feature_toggles SELECT * FROM jsonb_populate_recordset(NULL::feature_toggles,$1::text::jsonb)",&[&flags]).await?;
    result
}

async fn check_agent_mint(
    server: &AuthServer,
    authorization: &str,
    user: i64,
    email: &str,
) -> Result<(), Error> {
    let input = json!({
        "user_id": user, "email": email, "grant_id": "grant", "client_id": "client",
        "resource": "mailserver-gateway", "jti": "request",
        "scopes": ["mail:read", "mail:send"]
    });
    let request = |raw: String| {
        Request::post("/auth/agent/token")
            .header("authorization", authorization)
            .header("content-type", "application/json")
            .body(body(raw))
    };
    let reply = server.handle(request(input.to_string())?).await;
    assert_eq!(reply.status(), 200);
    let doc: Value = serde_json::from_slice(&reply.into_body().collect().await?.to_bytes())?;
    let token = doc["access_token"].as_str().ok_or("missing agent token")?;
    let claims = common::fixture_keyset()
        .validate(
            token,
            "mailserver",
            jiff::Timestamp::now().as_second() as f64,
        )
        .ok_or("invalid agent signature or issuer")?;
    assert_eq!(claims["uid"], user);
    assert_eq!(claims["typ"], "agent_access");
    assert_eq!(claims["aud"], json!(["mailserver-gateway"]));
    assert_eq!(claims["scope"], "mail:read mail:send");

    let mut invalid = vec![input.to_string().replacen('{', r#"{"user\u005fid":0,"#, 1)];
    for scope in [
        json!(1),
        json!(""),
        json!("mail:read mail:send"),
        json!("a\"b"),
        json!("a\\b"),
    ] {
        let mut bad = input.clone();
        bad["scopes"][1] = scope;
        invalid.push(bad.to_string());
    }
    for raw in invalid {
        let reply = server.handle(request(raw)?).await;
        assert_eq!(reply.status(), 400);
        assert_eq!(reply.headers()["cache-control"], "no-store");
        let doc: Value = serde_json::from_slice(&reply.into_body().collect().await?.to_bytes())?;
        assert!(doc.get("access_token").is_none());
    }
    Ok(())
}

async fn verify_login(
    response: Response<setjoin_auth::Body>,
    c: &tokio_postgres::Client,
    account: &fixture::Account,
    email: &str,
    jkt: Option<&str>,
) -> Result<(), Error> {
    if response.status() != 200 {
        return Err(format!("login status {}", response.status()).into());
    }
    check::header(response.headers(), "content-type", Some("application/json"))?;
    let (head, body) = response.into_parts();
    let doc: Value = serde_json::from_slice(&body.collect().await?.to_bytes())?;
    let access = doc["access_token"].as_str().ok_or("missing access token")?;
    let refresh = doc["refresh_token"]
        .as_str()
        .ok_or("missing refresh token")?;
    check::same(
        "login body",
        &json!({"access_token":access,"refresh_token":refresh,"expires_in":3600}),
        &doc,
    )?;
    check::header(
        &head.headers,
        "set-cookie",
        Some(&format!(
            "access_token={access}; Path=/; Max-Age=3600; HttpOnly; SameSite=Strict"
        )),
    )?;
    let now = jiff::Timestamp::now().as_second();
    let keys = common::fixture_keyset();
    let mut family = None;
    for (kind, token, seconds) in [("access", access, 3600), ("refresh", refresh, 2_592_000)] {
        let claims = Value::Object(
            keys.validate(token, "mailserver", now as f64)
                .ok_or("invalid signature or issuer")?,
        );
        if claims["uid"] != account.user
            || claims["typ"] != kind
            || claims["email"] != email
            || claims["exp"] != claims["iat"].as_i64().ok_or("missing issuance time")? + seconds
            || claims.get("cnf").cloned() != jkt.map(|value| json!({"jkt":value}))
        {
            return Err("wrong login identity, binding or lifetime".into());
        }
        let current = uuid::Uuid::parse_str(claims["fam"].as_str().ok_or("missing family")?)?;
        if family
            .replace(current)
            .is_some_and(|previous| previous != current)
        {
            return Err("different session families".into());
        }
        let hash = Sha256::digest(token).to_vec();
        if kind == "access" {
            let id = claims["jti"].as_str().ok_or("no session identifier")?;
            c.query_one(
                "SELECT 1 FROM sessions WHERE user_id=$1 AND token_hash=$2 AND id=$3",
                &[&account.user, &hash, &id],
            )
            .await?;
        } else {
            c.query_one("SELECT 1 FROM oauth_tokens WHERE user_id=$1 AND token_hash=$2 AND token_type='refresh' AND family_id=$3::text::uuid AND revoked_at IS NULL",
                &[&account.user,&hash,&current.to_string()]).await?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn unmatched_and_wrong_method_routes_return_distinct_errors() {
    check_unmatched_handoff().await.unwrap();
}
#[tokio::test]
async fn device_login_consumes_the_nonce() {
    let db = Db::for_case("IDLOGIN1-handoff-device").unwrap();
    let c = db.connect().await.unwrap();
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await
    .unwrap();
    common::signing_key(&c).await;
    let flags: String = c
        .query_one(
            "SELECT coalesce(jsonb_agg(to_jsonb(t)),'[]')::text FROM feature_toggles t WHERE key IN ('feature.rate_limit','feature.conditional_access','feature.device_trust_enforcement','feature.token_binding')",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    c.execute(
        "INSERT INTO feature_toggles(key,enabled) VALUES('feature.rate_limit',false),('feature.conditional_access',false),('feature.device_trust_enforcement',false),('feature.token_binding',false) ON CONFLICT(key) DO UPDATE SET enabled=EXCLUDED.enabled",
        &[],
    )
    .await
    .unwrap();
    let a = fixture::account(&c, "idlogin1-handoff-device")
        .await
        .unwrap();
    c.execute(
        "UPDATE users SET password_hash=$1,mfa_exempt=true,totp_enabled=false,push_mfa_enabled=false WHERE id=$2",
        &[&bcrypt::hash("Password1!", 4).unwrap(), &a.user],
    )
    .await
    .unwrap();
    let email: String = c
        .query_one("SELECT email FROM users WHERE id=$1", &[&a.user])
        .await
        .unwrap()
        .get(0);
    let f: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap();
    let device_secret = "handoff-device-secret-350";
    let sealed = setjoin_config_secret::seal_column(
        device_secret.as_bytes(),
        f["secret"].as_str().unwrap().as_bytes(),
        setjoin_config_secret::CryptoProfile::Standard,
    )
    .unwrap();
    let device_id: i64 = c
        .query_one(
            "INSERT INTO devices(user_id,fingerprint,hmac_secret_enc,hmac_secret_key_id,enroll_state) VALUES($1,'handoff-device-350',$2,'v1','approved') RETURNING id",
            &[&a.user, &sealed],
        )
        .await
        .unwrap()
        .get(0);
    let result: Result<(), Error> = async {
        let mut cfg = Config::for_secret(f["secret"].as_str().unwrap().into());
        cfg.signing_alg = "ES256".into();
        let exec = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 2).map_err(|e| e.0)?;
        let server = AuthServer::load(exec, cfg)
            .await?
            .with_threat_gate(db.worker_dsn())
            .await?;
        let path = "/auth/login?next=%2F";
        let raw = json!({"email": email, "password": "Password1!"}).to_string();
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs()
            .to_string();
        let nonce = format!("handoff-nonce-{}", uuid::Uuid::new_v4());
        let hash = format!("{:x}", Sha256::digest(raw.as_bytes()));
        let challenge = format!("{device_id}:{ts}:POST:{path}:{hash}:{nonce}");
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, device_secret.as_bytes());
        let mac: String = ring::hmac::sign(&key, challenge.as_bytes())
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let response = server
            .handle(
                Request::post(path)
                    .header("host", "auth.idlogin1.test")
                    .header("x-device-id", device_id.to_string())
                    .header("x-device-timestamp", ts)
                    .header("x-device-nonce", nonce.as_str())
                    .header("x-device-body-sha256", hash)
                    .header("x-device-hmac", mac)
                    .body(body(raw))?,
            )
            .await;
        verify_login(response, &c, &a, &email, None).await?;
        let claimed: i64 = c
            .query_one(
                "SELECT count(*) FROM device_auth_nonces WHERE device_id=$1 AND nonce=$2",
                &[&device_id, &nonce],
            )
            .await?
            .get(0);
        drop(server);
        assert_eq!(claimed, 1, "device proof nonce must be consumed natively");
        Ok(())
    }
    .await;
    let _ = c
        .execute(
            "DELETE FROM device_auth_nonces WHERE device_id=$1",
            &[&device_id],
        )
        .await;
    let _ = c
        .execute("DELETE FROM devices WHERE id=$1", &[&device_id])
        .await;
    let _ = c
        .execute("DELETE FROM sessions WHERE user_id=$1", &[&a.user])
        .await;
    let _ = c
        .execute("DELETE FROM auth_event_log WHERE email=$1", &[&email])
        .await;
    let _ = c
        .execute("DELETE FROM login_events WHERE user_id=$1", &[&a.user])
        .await;
    let _ = fixture::remove(&c, &a).await;
    c.execute(
        "DELETE FROM feature_toggles WHERE key IN ('feature.rate_limit','feature.conditional_access','feature.device_trust_enforcement','feature.token_binding')",
        &[],
    )
    .await
    .unwrap();
    c.execute(
        "INSERT INTO feature_toggles SELECT * FROM jsonb_populate_recordset(NULL::feature_toggles,$1::text::jsonb)",
        &[&flags],
    )
    .await
    .unwrap();
    result.unwrap();
}

#[tokio::test]
async fn a_single_dpop_key_binds_both_credentials_and_duplicates_fail() {
    let db = Db::for_case("IDLOGIN1-handoff-dpop").unwrap();
    let c = db.connect().await.unwrap();
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await
    .unwrap();
    common::signing_key(&c).await;
    let flags: String = c
        .query_one(
            "SELECT coalesce(jsonb_agg(to_jsonb(t)),'[]')::text FROM feature_toggles t WHERE key IN ('feature.rate_limit','feature.conditional_access','feature.token_binding')",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    c.execute(
        "INSERT INTO feature_toggles(key,enabled) VALUES('feature.rate_limit',false),('feature.conditional_access',false),('feature.token_binding',true) ON CONFLICT(key) DO UPDATE SET enabled=EXCLUDED.enabled",
        &[],
    )
    .await
    .unwrap();
    let a = fixture::account(&c, "idlogin1-handoff-dpop").await.unwrap();
    c.execute(
        "UPDATE users SET password_hash=$1,mfa_exempt=true,totp_enabled=false,push_mfa_enabled=false WHERE id=$2",
        &[&bcrypt::hash("Password1!", 4).unwrap(), &a.user],
    )
    .await
    .unwrap();
    let email: String = c
        .query_one("SELECT email FROM users WHERE id=$1", &[&a.user])
        .await
        .unwrap()
        .get(0);
    let result: Result<(), Error> = async {
        let f: Value = serde_json::from_str(include_str!(
            "../../../tests/conformance/identity-login/keys.json"
        ))?;
        let mut cfg = Config::for_secret(f["secret"].as_str().unwrap().into());
        cfg.signing_alg = "ES256".into();
        let exec = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 2).map_err(|e| e.0)?;
        let server = AuthServer::load(exec, cfg)
            .await?
            .with_threat_gate(db.worker_dsn())
            .await?;
        let jwk = &f["jwks"]["keys"][0];
        // RFC 7638 includes just the public EC parameters, serialized in lexical order.
        let canonical = json!({"crv":jwk["crv"],"kty":"EC","x":jwk["x"],"y":jwk["y"]});
        let expected_jkt = URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.to_string()));
        let since: String = c
            .query_one("SELECT clock_timestamp()::text", &[])
            .await?
            .get(0);
        let before = common::factors::scoped_snapshot(&c, &[a.user], &[a.mailbox], &since).await?;
        let raw = format!(
            r#"{{"email":{},"password":"Password1!","dpop_jwk":{},"dpop_jwk":{{}}}}"#,
            serde_json::to_string(&email)?,
            jwk
        );
        let response = server
            .handle(
                Request::post("/auth/login?next=%2F")
                    .header("host", "auth.idlogin1.test")
                    .body(body(raw))?,
            )
            .await;
        let (status, fields, expected) =
            common::factors::problem(400, "/auth/login", "invalid JSON");
        if response.status().as_u16() != status {
            return Err("duplicate dpop_jwk was accepted".into());
        }
        check::header(
            response.headers(),
            "content-type",
            fields["content-type"].as_str(),
        )?;
        check::same(
            "duplicate binding problem",
            &expected,
            &serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?,
        )?;
        let after = common::factors::scoped_snapshot(&c, &[a.user], &[a.mailbox], &since).await?;
        check::same(
            "duplicate binding must leave state unchanged",
            &before,
            &after,
        )?;
        let input = json!({"email":email,"password":"Password1!","dpop_jwk":jwk});
        let response = server
            .handle(
                Request::post("/auth/login?next=%2F")
                    .header("host", "auth.idlogin1.test")
                    .body(body(input.to_string()))?,
            )
            .await;
        verify_login(response, &c, &a, &email, Some(&expected_jkt)).await?;
        Ok(())
    }
    .await;
    let _ = c
        .execute("DELETE FROM sessions WHERE user_id=$1", &[&a.user])
        .await;
    let _ = c
        .execute("DELETE FROM auth_event_log WHERE email=$1", &[&email])
        .await;
    let _ = c
        .execute("DELETE FROM login_events WHERE user_id=$1", &[&a.user])
        .await;
    let _ = fixture::remove(&c, &a).await;
    c.execute(
        "DELETE FROM feature_toggles WHERE key IN ('feature.rate_limit','feature.conditional_access','feature.token_binding')",
        &[],
    )
    .await
    .unwrap();
    c.execute(
        "INSERT INTO feature_toggles SELECT * FROM jsonb_populate_recordset(NULL::feature_toggles,$1::text::jsonb)",
        &[&flags],
    )
    .await
    .unwrap();
    result.unwrap();
}
