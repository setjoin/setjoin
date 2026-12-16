//! End-to-end Issue #720 ("Agent Access 2: OAuth 2.1 + PKCE, RFC 9728 / RFC 8707,
//! and CIMD Authentication for MCP") tests against live `setjoind --subsystems=all` + PG17.

use crate::host_fixture as common;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, Value};
use std::process::Command;
use std::time::Duration;
use tokio_postgres::NoTls;

const JWT_SECRET: &str = common::TEST_JWT_SECRET;
// RFC 7636 Appendix B test vector:
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

async fn db_connect(dsn: &str) -> tokio_postgres::Client {
    let (client, conn) = tokio_postgres::connect(dsn, NoTls)
        .await
        .expect("connect test DB");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    client
}

fn decode_jwt_part(part: &str) -> Value {
    let bytes = URL_SAFE_NO_PAD
        .decode(part)
        .expect("base64url decode JWT part");
    serde_json::from_slice(&bytes).expect("parse JWT JSON")
}

async fn assert_invalid_oauth(request: reqwest::RequestBuilder) {
    let response = request.send().await.expect("invalid OAuth request");
    assert_eq!(response.status(), 400, "{}", response.url().path());
    assert_eq!(response.headers()["content-type"], "application/json");
    assert_eq!(response.headers()["cache-control"], "no-store");
    let error: Value = response.json().await.unwrap();
    assert_eq!(error["error"], "invalid_request");
    assert!(error["error_description"].is_string());
    assert!(error.get("type").is_none());
    assert!(!error.to_string().contains("private-marker"));
}

async fn mint_oauth_stepup(
    client: &reqwest::Client,
    base: &str,
    human_jwt: &str,
    password: &str,
) -> String {
    let reauth = client
        .post(format!("{base}/auth/mfa/reauth"))
        .header("authorization", format!("Bearer {human_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({ "password": password, "operation": "agent.grant.create" }).to_string())
        .send()
        .await
        .expect("mfa reauth");
    assert_eq!(reauth.status(), 200);
    reauth.json::<Value>().await.unwrap()["reauth_token"]
        .as_str()
        .expect("reauth_token")
        .to_owned()
}

#[tokio::test]
async fn agent_oauth21_end_to_end() {
    let _agent_guard = common::AGENT_E2E_LOCK.lock().await;
    let owner_dsn = common::test_db_dsn();
    let app_dsn = common::app_db_dsn();
    let worker_dsn = common::worker_db_dsn();
    let email = "agent720-e2e@example.test";
    let password = "AgentOAuthPassword123!";
    let user_id = common::seed_test_user(&owner_dsn, email, password).await;

    let owner = db_connect(&owner_dsn).await;
    owner
        .execute("DELETE FROM auth_attempts", &[])
        .await
        .expect("clear auth_attempts");
    owner
        .execute("DELETE FROM rate_limit_counters", &[])
        .await
        .expect("clear rate_limit_counters");
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = FALSE WHERE key = 'feature.agent_access'",
            &[],
        )
        .await
        .expect("disable feature.agent_access");
    owner
        .execute(
            "INSERT INTO agent_oauth_clients (client_id, client_name, source_kind, redirect_uris) \
             VALUES ('test-mcp-cli', 'Test MCP CLI', 'allowlist', ARRAY['http://127.0.0.1:4199/callback']) \
             ON CONFLICT (client_id) DO UPDATE SET redirect_uris = EXCLUDED.redirect_uris, revoked_at = NULL",
            &[],
        )
        .await
        .expect("seed allowlisted OAuth client");

    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg_path = common::temp_config_file(tmp.path());
    let (notify_path, notify_sock) = common::bind_notify_socket(tmp.path());
    let http_addr = common::free_addr();

    let mut cmd = Command::new(common::setjoind_bin());
    cmd.env_clear()
        .arg("--subsystems=all")
        .env("DB_DSN", &app_dsn)
        .env("DB_WORKER_DSN", &worker_dsn)
        .env("DB_DIRECT_DSN", &app_dsn)
        .env("CONFIG_PATH", &cfg_path)
        .env("NOTIFY_SOCKET", &notify_path)
        .env("GATEWAY_LISTEN", http_addr.to_string())
        .env("LISTEN_ADDR", "0.0.0.0:1")
        .env("JWT_SECRET", JWT_SECRET)
        .env("JWT_SIGNING_ALG", "ES256")
        .env("DB_ENCRYPTION_KEY", common::TEST_DB_ENC_KEY)
        .env("INTERNAL_API_KEY", common::TEST_INTERNAL_KEY);

    let mut proc = common::OwnedChild::spawn(&mut cmd);
    common::wait_notify(&notify_sock, &mut proc, "READY=1", Duration::from_secs(20));

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .expect("http client");
    let base = format!("http://{http_addr}");
    let resource = format!("{base}/mcp");

    // 1. Login human member session
    let login_resp = client
        .post(format!("{base}/auth/login"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({ "email": email, "password": password }).to_string())
        .send()
        .await
        .expect("login");
    assert_eq!(login_resp.status(), 200);
    let login_json: Value = login_resp.json().await.expect("login json");
    let human_jwt = login_json["access_token"]
        .as_str()
        .expect("access_token")
        .to_owned();

    // 2. Dark-by-default: feature.agent_access = FALSE fails closed on discovery, OAuth, and /mcp
    for path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
        "/.well-known/oauth-authorization-server/api/v1/agent/oauth",
    ] {
        let r = client.get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(r.status(), 403, "{path} must fail closed while OFF");
    }
    let mcp_off = client
        .post(format!("{base}/mcp"))
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(mcp_off.status(), 403);
    assert!(
        mcp_off.headers().get("www-authenticate").is_none(),
        "must not emit WWW-Authenticate discovery challenge while feature.agent_access is OFF"
    );

    // 3. Enable feature.agent_access -> RFC 9728 / RFC 8414 discovery + WWW-Authenticate challenges
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = TRUE WHERE key = 'feature.agent_access'",
            &[],
        )
        .await
        .unwrap();

    for pr_path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let r = client.get(format!("{base}{pr_path}")).send().await.unwrap();
        assert_eq!(r.status(), 200);
        let v: Value = r.json().await.unwrap();
        assert_eq!(v["resource"], resource);
        assert_eq!(
            v["authorization_servers"],
            json!([format!("{base}/api/v1/agent/oauth")])
        );
        assert_eq!(v["bearer_methods_supported"], json!(["header"]));
    }

    let as_meta = client
        .get(format!(
            "{base}/.well-known/oauth-authorization-server/api/v1/agent/oauth"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(as_meta.status(), 200);
    let as_json: Value = as_meta.json().await.unwrap();
    assert_eq!(as_json["issuer"], format!("{base}/api/v1/agent/oauth"));
    assert_eq!(
        as_json["authorization_endpoint"],
        format!("{base}/agent/oauth/authorize")
    );
    assert_eq!(as_json["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(
        as_json["client_id_metadata_document_supported"],
        json!(true)
    );
    assert!(as_json.get("registration_endpoint").is_none());

    // Unauthorized /mcp returns 401 + RFC 9728 WWW-Authenticate
    let unauth_mcp = client
        .post(format!("{base}/mcp"))
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_mcp.status(), 401);
    let www = unauth_mcp
        .headers()
        .get("www-authenticate")
        .expect("WWW-Authenticate missing on 401 /mcp")
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        www.contains(&format!(
            "resource_metadata=\"{base}/.well-known/oauth-protected-resource/mcp\""
        )),
        "unexpected WWW-Authenticate: {www}"
    );

    let bad_tok_mcp = client
        .post(format!("{base}/mcp"))
        .header("authorization", "Bearer bad.jwt.token")
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_tok_mcp.status(), 401);
    let www_bad = bad_tok_mcp
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(www_bad.contains("error=\"invalid_token\""));

    // Open DCR strictly forbidden & internal /auth/agent/token blocked on public listener
    let dcr = client
        .post(format!("{base}/api/v1/agent/oauth/register"))
        .header("content-type", "application/json")
        .body(r#"{"client_name":"rogue"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(dcr.status(), 403);

    let internal_mint = client
        .post(format!("{base}/auth/agent/token"))
        .header(
            "authorization",
            format!("Bearer {}", common::TEST_INTERNAL_KEY),
        )
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(internal_mint.status(), 404);

    // 4. Rejections on /authorize & /token (unauth, plain PKCE, wrong resource, unapproved client,
    //    bad redirect_uri, token passthrough, PKCE verifier mismatch + single-use burn)
    let unauth_authz = client
        .get(format!(
            "{base}/api/v1/agent/oauth/authorize?client_id=test-mcp-cli&redirect_uri=http://127.0.0.1:4199/callback&response_type=code&resource={resource}&code_challenge={PKCE_CHALLENGE}&code_challenge_method=S256"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_authz.status(), 401);

    let plain_pkce = client
        .post(format!("{base}/api/v1/agent/oauth/authorize"))
        .header("authorization", format!("Bearer {human_jwt}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "client_id": "test-mcp-cli",
                "redirect_uri": "http://127.0.0.1:4199/callback",
                "response_type": "code",
                "resource": resource,
                "code_challenge": PKCE_VERIFIER,
                "code_challenge_method": "plain",
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(plain_pkce.status(), 400);

    let bad_resource = client
        .post(format!("{base}/api/v1/agent/oauth/authorize"))
        .header("authorization", format!("Bearer {human_jwt}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "client_id": "test-mcp-cli",
                "redirect_uri": "http://127.0.0.1:4199/callback",
                "response_type": "code",
                "resource": "https://other.example/mcp",
                "code_challenge": PKCE_CHALLENGE,
                "code_challenge_method": "S256",
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(bad_resource.status(), 400);

    let evil_client = client
        .post(format!("{base}/api/v1/agent/oauth/authorize"))
        .header("authorization", format!("Bearer {human_jwt}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "client_id": "unregistered-evil",
                "redirect_uri": "http://127.0.0.1:4199/callback",
                "response_type": "code",
                "resource": resource,
                "code_challenge": PKCE_CHALLENGE,
                "code_challenge_method": "S256",
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(evil_client.status(), 403);

    // Token passthrough rejection
    let passthrough = client
        .post(format!("{base}/api/v1/agent/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("subject_token", "eyJhbGciOiJFUzI1NiJ9.e30.sig"),
            ("client_id", "test-mcp-cli"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(passthrough.status(), 400);

    let token_exchange = client
        .post(format!("{base}/api/v1/agent/oauth/token"))
        .form(&[(
            "grant_type",
            "urn:ietf:params:oauth:grant-type:token-exchange",
        )])
        .send()
        .await
        .unwrap();
    assert_eq!(token_exchange.status(), 400);

    // Valid OAuth /authorize POST WITHOUT X-Reauth-Token MUST return 403 reauth_required!
    let no_stepup = client
        .post(format!("{base}/api/v1/agent/oauth/authorize"))
        .header("authorization", format!("Bearer {human_jwt}"))
        .header("x-request-id", "agent-oauth-consent")
        .header("content-type", "application/json")
        .body(
            json!({
                "client_id": "test-mcp-cli",
                "redirect_uri": "http://127.0.0.1:4199/callback",
                "response_type": "code",
                "resource": resource,
                "code_challenge": PKCE_CHALLENGE,
                "code_challenge_method": "S256",
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(no_stepup.status(), 403);
    assert_eq!(no_stepup.headers()["x-request-id"], "agent-oauth-consent");
    assert_eq!(
        no_stepup.headers()["content-type"],
        "application/problem+json"
    );
    let no_stepup_json: Value = no_stepup.json().await.unwrap();
    assert_eq!(no_stepup_json["type"], "reauth_required");
    assert_eq!(no_stepup_json["required_factors"], json!([]));

    // 5. Form-POST /authorize issues 302 redirect; wrong PKCE verifier burns the code
    let stepup_1 = mint_oauth_stepup(&client, &base, &human_jwt, password).await;
    let authorize = format!("{base}/api/v1/agent/oauth/authorize");
    let auth_fields = format!(
        "client_id=test-mcp-cli&redirect_uri=http://127.0.0.1:4199/callback&response_type=code&resource={resource}&code_challenge={PKCE_CHALLENGE}&code_challenge_method=S256"
    );
    for suffix in [
        "%63lient_id=private-marker",
        "state=private-marker%FF",
        "state=private-marker%GG",
    ] {
        assert_invalid_oauth(
            client
                .get(format!("{authorize}?{auth_fields}&{suffix}"))
                .bearer_auth(&human_jwt),
        )
        .await;
    }
    // All these form parameters follow a complete authorization command.
    // Only the subsequent valid request may consume the proof.
    for suffix in [
        b"&%63lient_id=private-marker".as_slice(),
        b"&state=private-marker%GG",
        b"&state=%C3%28",
        b"&extension=\xff",
        b"&extension=private-marker;other",
        b"&allow_delegated_mailboxes=unknown",
        b"&reauth_token=private-marker&reauthToken=duplicate",
    ] {
        assert_invalid_oauth(
            client
                .post(&authorize)
                .bearer_auth(&human_jwt)
                .header("x-reauth-token", &stepup_1)
                .header("origin", &base)
                .header(
                    "content-type",
                    "application/x-www-form-urlencoded; charset=utf-8",
                )
                .body([auth_fields.as_bytes(), suffix].concat()),
        )
        .await;
    }
    let form_authz = client
        .post(format!("{base}/api/v1/agent/oauth/authorize"))
        .header("authorization", format!("Bearer {human_jwt}"))
        .header("x-reauth-token", stepup_1)
        .header("origin", &base)
        .form(&[
            ("client_id", "test-mcp-cli"),
            ("redirect_uri", "http://127.0.0.1:4199/callback"),
            ("response_type", "code"),
            ("resource", &resource),
            ("code_challenge", PKCE_CHALLENGE),
            ("code_challenge_method", "S256"),
            ("state", "st-302"),
            ("ui_locales", "de en"),
            ("allow_delegated_mailboxes", "off"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(form_authz.status(), 302);
    let loc = form_authz
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let burned_code = loc
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_owned();

    let bad_verifier = client
        .post(format!("{base}/api/v1/agent/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", burned_code.as_str()),
            ("redirect_uri", "http://127.0.0.1:4199/callback"),
            ("client_id", "test-mcp-cli"),
            ("resource", resource.as_str()),
            (
                "code_verifier",
                "wrong-verifier-that-is-at-least-43-bytes-long-abc",
            ),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_verifier.status(), 400);

    // Even with the RIGHT verifier afterwards, burned code cannot be replayed
    let replay_burned = client
        .post(format!("{base}/api/v1/agent/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", burned_code.as_str()),
            ("redirect_uri", "http://127.0.0.1:4199/callback"),
            ("client_id", "test-mcp-cli"),
            ("resource", resource.as_str()),
            ("code_verifier", PKCE_VERIFIER),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(replay_burned.status(), 400);

    // 6. Full happy flow: GET preview (including ephemeral loopback port) -> POST /authorize JSON (with step-up) -> POST /token -> ES256 JWT + act + MCP + isolation
    let preview = client
        .get(format!(
            "{base}/api/v1/agent/oauth/authorize?client_id=test-mcp-cli&redirect_uri=http://127.0.0.1:4299/callback&response_type=code&resource={resource}&code_challenge={PKCE_CHALLENGE}&code_challenge_method=S256&scope=mail:read+drive:read&state=st-ok"
        ))
        .header("authorization", format!("Bearer {human_jwt}"))
        .send()
        .await
        .unwrap();
    assert_eq!(preview.status(), 200);

    let stepup_2 = mint_oauth_stepup(&client, &base, &human_jwt, password).await;
    let consent = json!({
        "clientId":"test-mcp-cli",
        "redirectUri":"http://127.0.0.1:4299/callback",
        "responseType":"code",
        "resource":resource,
        "codeChallenge":PKCE_CHALLENGE,
        "codeChallengeMethod":"S256",
        "scope":"mail:read drive:read",
        "state":"st-ok",
        "allowDelegatedMailboxes":null,
        "extension":{"locale":"de"}
    });
    let mut prefix = consent.to_string();
    assert_eq!(prefix.pop(), Some('}'));
    for suffix in [
        r#","client_id":"private-marker"}"#,
        r#","sta\u0074e":"private-marker"}"#,
        r#","other":{"x":0,"\u0078":1}}"#,
        r#","reauthToken":true}"#,
        r#","allow_delegated_mailboxes":true}"#,
        r#"} {}"#,
    ] {
        assert_invalid_oauth(
            client
                .post(&authorize)
                .bearer_auth(&human_jwt)
                .header("x-reauth-token", &stepup_2)
                .header("content-type", "application/json")
                .body(format!("{prefix}{suffix}")),
        )
        .await;
    }
    let authz_json: Value = client
        .post(format!("{base}/api/v1/agent/oauth/authorize"))
        .header("authorization", format!("Bearer {human_jwt}"))
        .header("x-reauth-token", stepup_2)
        .header("content-type", "application/json")
        .body(consent.to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(authz_json["state"], "st-ok");
    let code = authz_json["code"].as_str().expect("code").to_owned();

    // A malformed exchange must fail before redemption. Both encodings use
    // the same live code as the successful request below.
    let token = format!("{base}/api/v1/agent/oauth/token");
    let exchange = format!(
        "grant_type=authorization_code&code={code}&redirect_uri=http://127.0.0.1:4299/callback&client_id=test-mcp-cli&resource={resource}&code_verifier={PKCE_VERIFIER}"
    );
    for suffix in [
        b"&%67rant_type=private-marker".as_slice(),
        b"&locale=private-marker%2G",
        b"&%FF=1",
        b"&locale=\xff",
        b"&locale=de;other",
    ] {
        assert_invalid_oauth(
            client
                .post(&token)
                .header("content-type", "application/x-www-form-urlencoded")
                .body([exchange.as_bytes(), suffix].concat()),
        )
        .await;
    }
    let mut exchange_json = json!({
        "grant_type":"authorization_code",
        "code":code,
        "redirect_uri":"http://127.0.0.1:4299/callback",
        "client_id":"test-mcp-cli",
        "resource":resource,
        "code_verifier":PKCE_VERIFIER,
    })
    .to_string();
    assert_eq!(exchange_json.pop(), Some('}'));
    for suffix in [
        r#","grant_\u0074ype":"authorization_code"}"#,
        r#","locale":"de","locale":"en"}"#,
        r#","extra":"\uD800"}"#,
        r#","refresh_token":false}"#,
        r#","subject_token":null}"#,
        r#"} []"#,
    ] {
        assert_invalid_oauth(
            client
                .post(&token)
                .header("content-type", "application/json")
                .body(format!("{exchange_json}{suffix}")),
        )
        .await;
    }
    for body in [r#"["authorization_code"]"#, "{}", r#"{"grant_type":null}"#] {
        assert_invalid_oauth(
            client
                .post(&token)
                .header("content-type", "application/json")
                .body(body),
        )
        .await;
    }
    let tok_resp = client
        .post(&token)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", "http://127.0.0.1:4299/callback"),
            ("client_id", "test-mcp-cli"),
            ("resource", resource.as_str()),
            ("code_verifier", PKCE_VERIFIER),
            ("locale", "de"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(tok_resp.status(), 200);
    let tok_json: Value = tok_resp.json().await.unwrap();
    assert_eq!(tok_json["token_type"], "Bearer");
    assert_eq!(tok_json["expires_in"], 900);
    let agent_jwt = tok_json["access_token"].as_str().unwrap().to_owned();
    let r1 = tok_json["refresh_token"].as_str().unwrap().to_owned();

    // Decode & verify ES256 header + RFC 8707 aud + RFC 8693 act + 15m TTL
    let parts: Vec<&str> = agent_jwt.split('.').collect();
    assert_eq!(parts.len(), 3);
    let hdr = decode_jwt_part(parts[0]);
    let claims = decode_jwt_part(parts[1]);
    assert_eq!(hdr["alg"], "ES256");
    assert_eq!(claims["typ"], "agent_access");
    assert_eq!(claims["sub"], user_id.to_string());
    assert_eq!(claims["aud"], json!([resource]));
    assert_eq!(claims["act"]["client_id"], "test-mcp-cli");
    let grant_id = claims["act"]["grant_id"].as_str().unwrap().to_owned();
    assert_eq!(
        claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
        900
    );

    // Call /api/v1/agent/me and /mcp with Agent ES256 JWT
    let me_resp = client
        .get(format!("{base}/api/v1/agent/me"))
        .header("authorization", format!("Bearer {agent_jwt}"))
        .send()
        .await
        .unwrap();
    assert_eq!(me_resp.status(), 200);
    let me_json: Value = me_resp.json().await.unwrap();
    assert_eq!(me_json["grantId"], grant_id);
    assert_eq!(me_json["tokenKind"], "oauth_client");

    let mcp_init = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {agent_jwt}"))
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(mcp_init.status(), 200);

    // Strict surface isolation: Agent OAuth JWT rejected on human endpoints,
    // and human JWT rejected on Agent endpoints
    for p in ["/api/v1/agent/grants", "/auth/me"] {
        let r = client
            .get(format!("{base}{p}"))
            .header("authorization", format!("Bearer {agent_jwt}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401, "agent_access JWT must fail on {p}");
    }
    let human_on_agent = client
        .get(format!("{base}/api/v1/agent/me"))
        .header("authorization", format!("Bearer {human_jwt}"))
        .send()
        .await
        .unwrap();
    assert_eq!(human_on_agent.status(), 401);

    // 7. Refresh rotation R1 -> R2, then R1 reuse revokes ENTIRE family AND bound AgentGrant
    let rot_resp = client
        .post(&token)
        .header("content-type", "application/json; charset=utf-8")
        .body(
            json!({
                "grant_type":"refresh_token",
                "refresh_token":r1,
                "client_id":"test-mcp-cli",
                "resource":null,
                "scope":null,
                "locale":"de",
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(rot_resp.status(), 200);
    let rot_json: Value = rot_resp.json().await.unwrap();
    let agent_jwt_2 = rot_json["access_token"].as_str().unwrap().to_owned();
    let r2 = rot_json["refresh_token"].as_str().unwrap().to_owned();

    // Reuse spent R1 -> 400 invalid_grant
    let reuse_r1 = client
        .post(format!("{base}/api/v1/agent/oauth/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", r1.as_str()),
            ("client_id", "test-mcp-cli"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(reuse_r1.status(), 400);

    // R2 is now revoked too, AND agent_jwt_2 fails closed immediately on /mcp!
    let use_r2 = client
        .post(format!("{base}/api/v1/agent/oauth/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", r2.as_str()),
            ("client_id", "test-mcp-cli"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(use_r2.status(), 400);

    let revoked_mcp = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {agent_jwt_2}"))
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(revoked_mcp.status(), 401);

    // 7b. Revoking a live OAuth grant via DELETE /api/v1/agent/grants/{grantId} immediately
    //     invalidates both its ES256 access JWT and its active refresh token.
    let stepup_3 = mint_oauth_stepup(&client, &base, &human_jwt, password).await;
    let authz_3: Value = client
        .post(format!("{base}/api/v1/agent/oauth/authorize"))
        .header("authorization", format!("Bearer {human_jwt}"))
        .header("x-reauth-token", stepup_3)
        .header("content-type", "application/json")
        .body(
            json!({
                "client_id": "test-mcp-cli",
                "redirect_uri": "http://127.0.0.1:4199/callback",
                "response_type": "code",
                "resource": resource,
                "code_challenge": PKCE_CHALLENGE,
                "code_challenge_method": "S256",
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code_3 = authz_3["code"].as_str().unwrap().to_owned();
    let tok_3: Value = client
        .post(format!("{base}/api/v1/agent/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code_3.as_str()),
            ("redirect_uri", "http://127.0.0.1:4199/callback"),
            ("client_id", "test-mcp-cli"),
            ("resource", resource.as_str()),
            ("code_verifier", PKCE_VERIFIER),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let jwt_3 = tok_3["access_token"].as_str().unwrap().to_owned();
    let refresh_3 = tok_3["refresh_token"].as_str().unwrap().to_owned();
    let grant_3_id = decode_jwt_part(jwt_3.split('.').nth(1).unwrap())["act"]["grant_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let del_grant = client
        .delete(format!("{base}/api/v1/agent/grants/{grant_3_id}"))
        .header("authorization", format!("Bearer {human_jwt}"))
        .send()
        .await
        .unwrap();
    assert_eq!(del_grant.status(), 200);

    let after_del_mcp = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {jwt_3}"))
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(after_del_mcp.status(), 401);

    let after_del_refresh = client
        .post(format!("{base}/api/v1/agent/oauth/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_3.as_str()),
            ("client_id", "test-mcp-cli"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(after_del_refresh.status(), 400);

    // 7c. Replaying an already-exchanged authorization code MUST revoke the grant and refresh tokens it minted.
    let stepup_4 = mint_oauth_stepup(&client, &base, &human_jwt, password).await;
    let authz_4: Value = client
        .post(format!("{base}/api/v1/agent/oauth/authorize"))
        .header("authorization", format!("Bearer {human_jwt}"))
        .header("x-reauth-token", stepup_4)
        .header("content-type", "application/json")
        .body(
            json!({
                "client_id": "test-mcp-cli",
                "redirect_uri": "http://127.0.0.1:4199/callback",
                "response_type": "code",
                "resource": resource,
                "code_challenge": PKCE_CHALLENGE,
                "code_challenge_method": "S256",
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code_4 = authz_4["code"].as_str().unwrap().to_owned();
    let tok_4: Value = client
        .post(format!("{base}/api/v1/agent/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code_4.as_str()),
            ("redirect_uri", "http://127.0.0.1:4199/callback"),
            ("client_id", "test-mcp-cli"),
            ("resource", resource.as_str()),
            ("code_verifier", PKCE_VERIFIER),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let jwt_4 = tok_4["access_token"].as_str().unwrap().to_owned();
    let refresh_4 = tok_4["refresh_token"].as_str().unwrap().to_owned();

    let code_4_replay = client
        .post(format!("{base}/api/v1/agent/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code_4.as_str()),
            ("redirect_uri", "http://127.0.0.1:4199/callback"),
            ("client_id", "test-mcp-cli"),
            ("resource", resource.as_str()),
            ("code_verifier", PKCE_VERIFIER),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(code_4_replay.status(), 400);

    let after_replay_mcp = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {jwt_4}"))
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":4,"method":"ping"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(after_replay_mcp.status(), 401);

    let after_replay_refresh = client
        .post(format!("{base}/api/v1/agent/oauth/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_4.as_str()),
            ("client_id", "test-mcp-cli"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(after_replay_refresh.status(), 400);

    // 8. CIMD SSRF literal / loopback blocking even when cimd_enabled = TRUE
    owner
        .execute(
            "UPDATE agent_org_policies SET cimd_enabled = TRUE WHERE id = 1",
            &[],
        )
        .await
        .unwrap();
    for ssrf_cid in [
        "https://127.0.0.1/client.json",
        "https://169.254.169.254/latest/meta-data",
        "https://localhost/client.json",
    ] {
        let resp = client
            .post(format!("{base}/api/v1/agent/oauth/authorize"))
            .header("authorization", format!("Bearer {human_jwt}"))
            .header("content-type", "application/json")
            .body(
                json!({
                    "client_id": ssrf_cid,
                    "redirect_uri": "http://127.0.0.1:4199/callback",
                    "response_type": "code",
                    "resource": resource,
                    "code_challenge": PKCE_CHALLENGE,
                    "code_challenge_method": "S256",
                })
                .to_string(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 403, "SSRF CIMD must be blocked: {ssrf_cid}");
    }

    let finish_result = proc.finish_checked(&notify_sock).await;
    // Cleanup DB fixtures
    owner
        .execute(
            "UPDATE agent_org_policies SET cimd_enabled = FALSE WHERE id = 1",
            &[],
        )
        .await
        .unwrap();
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = FALSE WHERE key = 'feature.agent_access'",
            &[],
        )
        .await
        .unwrap();
    let _ = owner
        .execute("DELETE FROM agent_grants WHERE user_id = $1", &[&user_id])
        .await;
    let _ = owner
        .execute(
            "DELETE FROM agent_oauth_auth_requests WHERE user_id = $1",
            &[&user_id],
        )
        .await;
    let _ = owner
        .execute(
            "DELETE FROM agent_oauth_clients WHERE client_id = 'test-mcp-cli'",
            &[],
        )
        .await;
    finish_result.expect("test host must stop cleanly");
}
