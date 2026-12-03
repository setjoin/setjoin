//! End-to-end Issue #719 ("Agent Access 1: Foundation") tests against live
//! `setjoind --subsystems=all` + PostgreSQL 17.
//!
//! Covers:
//! 1. Dark-by-default `feature.agent_access = FALSE` fail-closed across `/mcp` and `/api/v1/agent/*`.
//! 2. Step-up gated `POST /api/v1/agent/grants` (default read-only scopes, `sja_...` shown once, SHA-256 hash only in DB, replay refused).
//! 3. Strict `/mcp` `Origin` and `Sec-Fetch-Site: cross-site` validation (`403`, zero CORS headers).
//! 4. Streamable HTTP MCP handshake (`initialize`, `notifications/initialized`, `tools/list`, `tools/call` + SSE) and `GET /api/v1/agent/me`.
//! 5. Strict surface isolation (`sja_...` rejected on HTTP/JMAP/settings; human JWT rejected on `/mcp` and `/api/v1/agent/me`).
//! 6. Step-up gated widening (`PATCH`), immediate revocation (`DELETE`), immediate disabled-user fail-closed, and metadata-only `GET /api/v1/agent/audit`.

use crate::common;
use serde_json::{json, Value};
use std::process::Command;
use std::time::Duration;
use tokio_postgres::NoTls;

const JWT_SECRET: &str = common::TEST_JWT_SECRET;

async fn db_connect(dsn: &str) -> tokio_postgres::Client {
    let (client, conn) = tokio_postgres::connect(dsn, NoTls)
        .await
        .expect("connect test DB");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    client
}

#[tokio::test]
async fn agent_access_foundation_end_to_end() {
    let _agent_guard = common::AGENT_E2E_LOCK.lock().await;
    let owner_dsn = common::test_db_dsn();
    let app_dsn = common::app_db_dsn();
    let worker_dsn = common::worker_db_dsn();
    let email = "agent719-e2e@example.test";
    let password = "AgentPassword123!";
    let user_id = common::seed_test_user(&owner_dsn, email, password).await;

    let owner = db_connect(&owner_dsn).await;
    // Ensure dark-by-default baseline before starting server.
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = FALSE WHERE key = 'feature.agent_access'",
            &[],
        )
        .await
        .expect("disable feature.agent_access");

    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg_path = common::temp_config_file(tmp.path());
    let (notify_path, notify_sock) = common::bind_notify_socket(tmp.path());
    let http_addr = common::free_addr();

    let mut cmd = Command::new(common::setjoind_bin());
    cmd.env_clear()
        .arg("--subsystems=all")
        .env("DB_DSN", &app_dsn)
        .env("DB_WORKER_DSN", &worker_dsn)
        .env("DB_OWNER_DSN", &owner_dsn)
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
        .timeout(Duration::from_secs(5))
        .build()
        .expect("http client");
    let base = format!("http://{http_addr}");

    // Authenticate interactive human session via InProcessAuthAuthority.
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
    let access_token = login_json["access_token"].as_str().expect("access_token");

    // 1. Dark-by-default: while feature.agent_access is OFF, all endpoints fail closed.
    for (method, path) in [
        ("GET", "/mcp"),
        ("POST", "/mcp"),
        ("GET", "/api/v1/agent/me"),
        ("GET", "/api/v1/agent/grants"),
        ("POST", "/api/v1/agent/grants"),
    ] {
        let req = match method {
            "POST" => client
                .post(format!("{base}{path}"))
                .header("content-type", "application/json")
                .header("sec-fetch-site", "same-origin")
                .body(json!({"name": "early"}).to_string()),
            _ => client.get(format!("{base}{path}")),
        }
        .header("authorization", format!("Bearer {access_token}"));
        let resp = req.send().await.expect("dark fail-closed probe");
        assert_eq!(
            resp.status(),
            403,
            "{method} {path} must fail closed (403) while feature.agent_access=FALSE"
        );
    }

    // Enable feature.agent_access live (PolicyGate & agent handlers read live per request).
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = TRUE WHERE key = 'feature.agent_access'",
            &[],
        )
        .await
        .expect("enable feature.agent_access");

    // 2. Grant creation WITHOUT step-up MUST return 403 reauth_required.
    let no_stepup = client
        .post(format!("{base}/api/v1/agent/grants"))
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({"name": "CLI Agent"}).to_string())
        .send()
        .await
        .expect("no step-up create");
    assert_eq!(no_stepup.status(), 403);
    let no_stepup_json: Value = no_stepup.json().await.expect("reauth json");
    assert_eq!(no_stepup_json["type"], "reauth_required");

    // Step-up via /auth/mfa/reauth for operation agent.grant.create.
    let reauth_create = client
        .post(format!("{base}/auth/mfa/reauth"))
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({ "password": password, "operation": "agent.grant.create" }).to_string())
        .send()
        .await
        .expect("mfa reauth create");
    assert_eq!(reauth_create.status(), 200);
    let reauth_create_json: Value = reauth_create.json().await.expect("reauth create json");
    let stepup_create_tok = reauth_create_json["reauth_token"]
        .as_str()
        .expect("reauth_token");

    // Mint grant with step-up (omits scopes -> defaults to read-only).
    let created_resp = client
        .post(format!("{base}/api/v1/agent/grants"))
        .header("authorization", format!("Bearer {access_token}"))
        .header("x-reauth-token", stepup_create_tok)
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({"name": "CLI Agent"}).to_string())
        .send()
        .await
        .expect("create grant");
    assert_eq!(created_resp.status(), 201);
    let created: Value = created_resp.json().await.expect("created json");
    let raw_sja = created["token"].as_str().expect("raw sja token");
    assert!(raw_sja.starts_with("sja_"));
    let grant_id = created["grant"]["id"]
        .as_str()
        .expect("grant id")
        .to_owned();
    assert_eq!(
        created["grant"]["scopes"],
        json!(["mail:read", "calendar:read", "drive:read", "chat:read"])
    );
    assert_eq!(created["grant"]["allowDelegatedMailboxes"], false);

    // Replay of consumed single-use step-up MUST fail.
    let replay_resp = client
        .post(format!("{base}/api/v1/agent/grants"))
        .header("authorization", format!("Bearer {access_token}"))
        .header("x-reauth-token", stepup_create_tok)
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({"name": "Replay"}).to_string())
        .send()
        .await
        .expect("replay");
    assert_eq!(replay_resp.status(), 403);

    // DB stores ONLY SHA-256 hash, never raw token; list_grants never leaks token or tokenHash.
    let db_hash: (String, bool) = owner
        .query_one(
            "SELECT token_hash, token_hash = encode(sha256($2::bytea), 'hex') \
               FROM agent_grants WHERE id = $1::text::uuid",
            &[&grant_id, &raw_sja.as_bytes()],
        )
        .await
        .map(|r| (r.get(0), r.get(1)))
        .expect("verify sha256 token_hash");
    assert_eq!(db_hash.0.len(), 64);
    assert!(
        db_hash.1,
        "stored token_hash must equal SHA-256 of sja_ token"
    );
    assert_ne!(db_hash.0, raw_sja);

    let list_resp = client
        .get(format!("{base}/api/v1/agent/grants"))
        .header("authorization", format!("Bearer {access_token}"))
        .send()
        .await
        .expect("list grants");
    assert_eq!(list_resp.status(), 200);
    let list_text = list_resp.text().await.expect("list text");
    assert!(
        !list_text.contains(raw_sja),
        "list must never return secret token"
    );
    assert!(
        !list_text.contains(&db_hash.0),
        "list must never expose token_hash"
    );

    // 3. Strict Origin & Sec-Fetch-Site validation + zero CORS headers on /mcp.
    for (bad_header, val) in [
        ("origin", "https://evil.example"),
        ("origin", "null"),
        ("origin", ""),
        ("sec-fetch-site", "cross-site"),
    ] {
        let mut req = client
            .post(format!("{base}/mcp"))
            .header("authorization", format!("Bearer {raw_sja}"))
            .header("content-type", "application/json")
            .header(bad_header, val);
        if bad_header == "sec-fetch-site" {
            req = req.header("origin", &base);
        }
        let resp = req
            .body(json!({"jsonrpc":"2.0","id":1,"method":"ping"}).to_string())
            .send()
            .await
            .expect("bad origin /mcp");
        assert_eq!(resp.status(), 403, "{bad_header}={val} must return 403");
        assert!(
            resp.headers().get("access-control-allow-origin").is_none(),
            "/mcp must never emit Access-Control-Allow-Origin"
        );
    }

    // 4. Valid MCP handshake + tools/list + tools/call (JSON and SSE) + /api/v1/agent/me.
    let init_resp = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {raw_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-03-26", "capabilities": {} }
            })
            .to_string(),
        )
        .send()
        .await
        .expect("mcp initialize");
    assert_eq!(init_resp.status(), 200);
    assert!(init_resp
        .headers()
        .get("access-control-allow-origin")
        .is_none());
    let init_json: Value = init_resp.json().await.expect("init json");
    assert_eq!(init_json["result"]["protocolVersion"], "2025-03-26");

    let notif_resp = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {raw_sja}"))
        .header("content-type", "application/json")
        .body(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }).to_string())
        .send()
        .await
        .expect("mcp initialized notification");
    assert_eq!(notif_resp.status(), 202);

    let list_tools_resp = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {raw_sja}"))
        .header("content-type", "application/json")
        .body(json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }).to_string())
        .send()
        .await
        .expect("tools/list");
    assert_eq!(list_tools_resp.status(), 200);
    let tools_json: Value = list_tools_resp.json().await.expect("tools json");
    let tools = tools_json["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert!(tools.iter().any(|t| t["name"] == "agent_who_am_i"));

    let sse_call_resp = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {raw_sja}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "agent_who_am_i", "arguments": {} }
            })
            .to_string(),
        )
        .send()
        .await
        .expect("tools/call sse");
    assert_eq!(sse_call_resp.status(), 200);
    let ct = sse_call_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        ct.starts_with("text/event-stream"),
        "expected SSE content-type, got {ct}"
    );
    let sse_body = sse_call_resp.text().await.expect("sse text");
    assert!(sse_body.contains("event: message\ndata: "));
    assert!(sse_body.contains(&grant_id));

    let agent_me_resp = client
        .get(format!("{base}/api/v1/agent/me"))
        .header("authorization", format!("Bearer {raw_sja}"))
        .send()
        .await
        .expect("agent/me");
    assert_eq!(agent_me_resp.status(), 200);
    let agent_me_json: Value = agent_me_resp.json().await.expect("agent/me json");
    assert_eq!(agent_me_json["userId"], user_id);
    assert_eq!(agent_me_json["grantId"], grant_id);

    // 5. Strict surface isolation: sja_ rejected on human/JMAP/settings; JWT rejected on /mcp & /agent/me.
    for human_path in [
        "/api/v1/agent/grants",
        "/api/v1/agent/audit",
        "/.well-known/jmap",
        "/api/settings/rules-list",
    ] {
        let resp = client
            .get(format!("{base}{human_path}"))
            .header("authorization", format!("Bearer {raw_sja}"))
            .send()
            .await
            .expect("sja on non-Agent surface");
        assert_eq!(resp.status(), 401, "sja_ must fail (401) on {human_path}");
    }
    for agent_path in ["/mcp", "/api/v1/agent/me"] {
        let resp = client
            .get(format!("{base}{agent_path}"))
            .header("authorization", format!("Bearer {access_token}"))
            .send()
            .await
            .expect("jwt on Agent surface");
        assert_eq!(
            resp.status(),
            401,
            "human JWT must fail (401) on {agent_path}"
        );
    }

    // 6. Widening requires fresh step-up ('agent.grant.widen').
    let no_stepup_widen = client
        .patch(format!("{base}/api/v1/agent/grants/{grant_id}"))
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({"scopes": ["mail:read", "mail:write_local"]}).to_string())
        .send()
        .await
        .expect("widen without stepup");
    assert_eq!(no_stepup_widen.status(), 403);

    let reauth_widen = client
        .post(format!("{base}/auth/mfa/reauth"))
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({ "password": password, "operation": "agent.grant.widen" }).to_string())
        .send()
        .await
        .expect("reauth widen");
    assert_eq!(reauth_widen.status(), 200);
    let stepup_widen_tok = reauth_widen.json::<Value>().await.unwrap()["reauth_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let widen_ok = client
        .patch(format!("{base}/api/v1/agent/grants/{grant_id}"))
        .header("authorization", format!("Bearer {access_token}"))
        .header("x-reauth-token", &stepup_widen_tok)
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({"scopes": ["mail:read", "mail:write_local"]}).to_string())
        .send()
        .await
        .expect("widen ok");
    assert_eq!(widen_ok.status(), 200);
    assert_eq!(
        widen_ok.json::<Value>().await.unwrap()["scopes"],
        json!(["mail:read", "mail:write_local"])
    );

    // 7. Disabling user immediately fails closed; re-enabling restores until revoked.
    owner
        .execute(
            "UPDATE users SET enabled = FALSE WHERE id = $1",
            &[&user_id],
        )
        .await
        .unwrap();
    let disabled_mcp = client
        .get(format!("{base}/api/v1/agent/me"))
        .header("authorization", format!("Bearer {raw_sja}"))
        .send()
        .await
        .unwrap();
    assert_eq!(disabled_mcp.status(), 401);
    owner
        .execute("UPDATE users SET enabled = TRUE WHERE id = $1", &[&user_id])
        .await
        .unwrap();

    // Revoking grant immediately invalidates sja_.
    let del_resp = client
        .delete(format!("{base}/api/v1/agent/grants/{grant_id}"))
        .header("authorization", format!("Bearer {access_token}"))
        .header("sec-fetch-site", "same-origin")
        .send()
        .await
        .expect("revoke grant");
    assert_eq!(del_resp.status(), 200);

    let after_revoke = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {raw_sja}"))
        .header("content-type", "application/json")
        .body(json!({"jsonrpc":"2.0","id":4,"method":"ping"}).to_string())
        .send()
        .await
        .expect("after revoke");
    assert_eq!(after_revoke.status(), 401);

    // Audit endpoint returns metadata-only rows with zero raw secret leakage.
    let audit_resp = client
        .get(format!("{base}/api/v1/agent/audit"))
        .header("authorization", format!("Bearer {access_token}"))
        .send()
        .await
        .expect("list audit");
    assert_eq!(audit_resp.status(), 200);
    let audit_text = audit_resp.text().await.expect("audit text");
    assert!(!audit_text.contains(raw_sja));
    let audit_json: Value = serde_json::from_str(&audit_text).unwrap();
    let entries = audit_json["entries"].as_array().expect("entries array");
    assert!(
        entries.len() >= 5,
        "expected multiple metadata-only audit rows: {audit_json}"
    );

    // Restore toggle OFF cleanly.
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = FALSE WHERE key = 'feature.agent_access'",
            &[],
        )
        .await
        .unwrap();
}
