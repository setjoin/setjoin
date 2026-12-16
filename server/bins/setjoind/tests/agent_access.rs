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

use crate::host_fixture as common;
use serde_json::{json, Value};
use std::process::Command;
use std::time::Duration;
use tokio_postgres::NoTls;

#[path = "agent_access/execution.rs"]
mod execution;
#[path = "agent_access/invitations.rs"]
mod invitations;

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

async fn clear_rate_limits(owner: &tokio_postgres::Client) {
    owner
        .execute("DELETE FROM auth_attempts", &[])
        .await
        .expect("clear auth_attempts");
    owner
        .execute("DELETE FROM rate_limit_counters", &[])
        .await
        .expect("clear rate_limit_counters");
}

async fn assert_invalid_agent_json(request: reqwest::RequestBuilder, body: &[u8]) {
    let response = request
        .header("x-request-id", "agent-invalid-command")
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(body.to_vec())
        .send()
        .await
        .expect("invalid Agent command");
    let path = response.url().path().to_owned();
    assert_eq!(response.status(), 400, "{path}");
    assert_eq!(
        response.headers()["content-type"],
        "application/problem+json"
    );
    assert_eq!(response.headers()["x-request-id"], "agent-invalid-command");
    let problem: Value = response.json().await.unwrap();
    assert_eq!(problem["status"], 400);
    assert_eq!(problem["code"], "invalid_json", "{path}");
    assert_eq!(problem["instance"], path);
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
    clear_rate_limits(&owner).await;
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
        .header("x-request-id", "grant-step-up")
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({"name": "CLI Agent"}).to_string())
        .send()
        .await
        .expect("no step-up create");
    assert_eq!(no_stepup.status(), 403);
    assert_eq!(no_stepup.headers()["x-request-id"], "grant-step-up");
    assert_eq!(no_stepup.headers()["cache-control"], "no-store");
    assert_eq!(
        no_stepup
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/problem+json")
    );
    let no_stepup_json: Value = no_stepup.json().await.expect("reauth json");
    assert_eq!(no_stepup_json["type"], "reauth_required");
    assert_eq!(no_stepup_json["status"], 403);
    assert_eq!(no_stepup_json["instance"], "/api/v1/agent/grants");
    assert_eq!(no_stepup_json["required_factors"], json!([]));
    assert!(no_stepup_json["title"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));
    assert!(no_stepup_json["detail"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));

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

    // A malformed command must not consume the single-use proof. Repeat
    // Webmail's matching header and body token on the accepted retry.
    for body in [
        br#"["CLI Agent",null,null,null,null]"#.as_slice(),
        br#"{"name":"CLI Agent","Scopes":["mail:act"]}"#,
        br#"{"name":"CLI Agent","extra":null}"#,
        br#"{"name":"CLI Agent","\u006eame":"duplicate"}"#,
        br#"{"name":"CLI Agent","extra":"\uD800"}"#,
        b"{\"name\":\"CLI Agent\",\"extra\":\"\xff\"}",
        br#"{"name":"CLI Agent"} {}"#,
        br#"{"name":null}"#,
    ] {
        assert_invalid_agent_json(
            client
                .post(format!("{base}/api/v1/agent/grants"))
                .bearer_auth(access_token)
                .header("x-reauth-token", stepup_create_tok),
            body,
        )
        .await;
    }

    // Mint grant with step-up (omits scopes -> defaults to read-only).
    let created_resp = client
        .post(format!("{base}/api/v1/agent/grants"))
        .header("authorization", format!("Bearer {access_token}"))
        .header("x-reauth-token", stepup_create_tok)
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(
            json!({"name": "CLI Agent", "ttlSeconds": null, "reauthToken": stepup_create_tok})
                .to_string(),
        )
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

    assert_invalid_agent_json(
        client
            .patch(format!("{base}/api/v1/agent/grants/{grant_id}"))
            .bearer_auth(access_token),
        br#"{"name":"Unwanted change","scopes_typo":null}"#,
    )
    .await;
    for (path, body) in [
        ("mail/search", r#"{"query":"abc","Limit":1}"#),
        ("calendar/freebusy", r#"["a","b",null,null,null]"#),
        ("drive/search", r#"[null,null,null,null]"#),
        ("mail/drafts", r#"{"to":[[null,"a@example.test"]]}"#),
        (
            "mail/send",
            r#"{"cc":[{"email":"a@example.test","extra":1}]}"#,
        ),
        ("mail/organize", r#"{"messageIds":[],"mark_read":true}"#),
        ("mail/trash", r#"{"messageIds":[],"unknown":false}"#),
        (
            "calendar/events",
            r#"{"action":"create","attendees":[[null,"a@example.test",null]]}"#,
        ),
        (
            "calendar/events",
            r#"{"action":"create","attendees":[{"email":"a@example.test","extra":null}]}"#,
        ),
        ("drive/drafts", r#"{"content":"notes","node_id":1}"#),
        (
            "drive/share",
            r#"{"spaceId":1,"role":"reader","extra":null}"#,
        ),
        ("drive/delete", r#"{"nodeId":"1","Permanent":true}"#),
        ("chat/messages", r#"{"body":"text","channel_id":"1"}"#),
    ] {
        assert_invalid_agent_json(
            client
                .post(format!("{base}/api/v1/agent/{path}"))
                .bearer_auth(raw_sja),
            body.as_bytes(),
        )
        .await;
    }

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
    assert!(list_text.contains("CLI Agent"));
    assert!(!list_text.contains("Unwanted change"));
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

    // MCP retains JSON-RPC error bodies, including an unknown id when the
    // document cannot be parsed and a known id for invalid tool parameters.
    let mcp = || {
        client
            .post(format!("{base}/mcp"))
            .bearer_auth(raw_sja)
            .header("content-type", "application/json")
    };
    for body in [
        br#"{"jsonrpc":"2.0","id":7,"method":"ping","m\u0065thod":"ping"}"#.as_slice(),
        br#"{"jsonrpc":"2.0","id":7,"method":"ping","params":{"x":0,"\u0078":1}}"#,
        br#"{"jsonrpc":"2.0","id":7,"method":"ping","extra":"\uD800"}"#,
        br#"{"jsonrpc":"2.0","id":7,"method":"ping"} {}"#,
        b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\",\"extra\":\"\xff\"}",
    ] {
        let response = mcp().body(body).send().await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["content-type"], "application/json");
        let rpc: Value = response.json().await.unwrap();
        assert_eq!(rpc["jsonrpc"], "2.0");
        assert_eq!(rpc["error"]["code"], -32700);
        assert_eq!(rpc.get("id"), Some(&Value::Null));
    }

    let positional: Value = mcp().body(
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"agent_who_am_i","arguments":[]}}"#
    ).send().await.unwrap().json().await.unwrap();
    assert_eq!(positional["id"], 7);
    assert_eq!(positional["error"]["code"], -32602);

    let tool_audit = "SELECT count(*) FROM agent_audit_log WHERE agent_grant_id=$1::text::uuid
        AND tool_or_action IN ('mail_search','calendar_list','calendar_freebusy','calendar_propose_mutate')";
    let before: i64 = owner
        .query_one(tool_audit, &[&grant_id])
        .await
        .unwrap()
        .get(0);

    for (tool, args) in [
        ("agent_who_am_i", json!({"unexpected":true})),
        (
            "mail_search",
            json!({"unreadOnly":false,"unread_only":true}),
        ),
        ("mail_search", json!({"limit": 2147483648_i64})),
        ("mail_search", json!({"hasAttachment":1})),
        ("mail_search", json!({"after":" "})),
        ("mail_search", json!({"before":"2026-02-30T01:01:01Z"})),
        ("calendar_list", json!({"start":"today"})),
        ("calendar_list", json!({"end":""})),
        (
            "calendar_freebusy",
            json!({"start":" ","end":"2026-01-01T00:00:00Z"}),
        ),
        (
            "calendar_freebusy",
            json!({"start":"2026-01-01T00:00:00Z","end":"tomorrow"}),
        ),
        (
            "calendar_propose_mutate",
            json!({"action":"create","start":" "}),
        ),
        (
            "mail_send",
            json!({"to":[{"email":"a@example.test"}],"ttlSeconds":"later"}),
        ),
        ("mail_trash", json!({"messageIds":["1",{}]})),
        ("drive_search", json!({"spaceIds":[1,false]})),
        (
            "mail_organize",
            json!({"messageIds":["1"],"addTags":["x",3]}),
        ),
        ("mail_upsert_draft", json!({"to":[[null,"a@example.test"]]})),
        (
            "mail_send",
            json!({"cc":[{"email":"a@example.test","extra":1}]}),
        ),
        (
            "calendar_propose_mutate",
            json!({"action":"create","attendees":[[null,"a@example.test",null]]}),
        ),
    ] {
        let rpc: Value = mcp()
            .body(
                json!({
                    "jsonrpc":"2.0", "id":8, "method":"tools/call",
                    "params":{"name":tool,"arguments":args}
                })
                .to_string(),
            )
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(rpc["id"], 8);
        assert_eq!(rpc["result"]["isError"], true, "{tool}");
        let detail: Value =
            serde_json::from_str(rpc["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(detail["error"], "invalid_arguments", "{tool}");
    }

    assert_eq!(
        owner
            .query_one(tool_audit, &[&grant_id])
            .await
            .unwrap()
            .get::<_, i64>(0),
        before,
        "invalid arguments must not reach tool handlers"
    );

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
                "params": { "name": "agent_who_am_i", "arguments": {}, "_meta":{"progressToken":"read"} }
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

    for (path, bearer) in [
        ("actions?limit=1&%6cimit=2", access_token),
        ("audit?limit=2147483648", access_token),
        ("calendar/list?mailboxId=bad", raw_sja),
        ("calendar/list?ownerEmail=a&ownerEmail=b", raw_sja),
        ("chat/channels?limit=1;offset=0", raw_sja),
        ("chat/channels?offset=9223372036854775808", raw_sja),
        ("mail/threads/%FF", raw_sja),
    ] {
        let response = client
            .get(format!("{base}/api/v1/agent/{path}"))
            .bearer_auth(bearer)
            .header("x-request-id", "agent-invalid-url")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 400, "{path}");
        assert_eq!(response.headers()["x-request-id"], "agent-invalid-url");
        assert_eq!(
            response.headers()["content-type"],
            "application/problem+json"
        );
        let error: Value = response.json().await.unwrap();
        assert_eq!(error["status"], 400);
    }

    let head = client
        .head(format!("{base}/mcp"))
        .header("x-request-id", "agent-head")
        .send()
        .await
        .unwrap();
    assert_eq!(head.status(), 401);
    assert_eq!(head.headers()["x-request-id"], "agent-head");
    assert!(head.headers()["www-authenticate"]
        .to_str()
        .unwrap()
        .contains("resource_metadata="));
    assert!(head.bytes().await.unwrap().is_empty());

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

    let finish_result = proc.finish_checked(&notify_sock).await;
    // Restore toggle OFF cleanly.
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = FALSE WHERE key = 'feature.agent_access'",
            &[],
        )
        .await
        .unwrap();
    finish_result.expect("test host must stop cleanly");
}

async fn mint_grant_with_jwt(
    client: &reqwest::Client,
    base: &str,
    jwt: &str,
    password: &str,
    name: &str,
    scopes: &[&str],
    allow_delegated_mailboxes: bool,
) -> (String, String) {
    let reauth_resp = client
        .post(format!("{base}/auth/mfa/reauth"))
        .header("authorization", format!("Bearer {jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({ "password": password, "operation": "agent.grant.create" }).to_string())
        .send()
        .await
        .expect("mfa reauth");
    assert_eq!(reauth_resp.status(), 200);
    let stepup = reauth_resp.json::<Value>().await.unwrap()["reauth_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let created_resp = client
        .post(format!("{base}/api/v1/agent/grants"))
        .header("authorization", format!("Bearer {jwt}"))
        .header("x-reauth-token", stepup)
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(
            json!({
                "name": name,
                "scopes": scopes,
                "allowDelegatedMailboxes": allow_delegated_mailboxes
            })
            .to_string(),
        )
        .send()
        .await
        .expect("create grant");
    assert_eq!(created_resp.status(), 201);
    let created: Value = created_resp.json().await.unwrap();
    let sja = created["token"].as_str().unwrap().to_owned();
    let grant_id = created["grant"]["id"].as_str().unwrap().to_owned();
    (sja, grant_id)
}

async fn login_and_mint_grant(
    client: &reqwest::Client,
    base: &str,
    email: &str,
    password: &str,
    name: &str,
    scopes: &[&str],
    allow_delegated_mailboxes: bool,
) -> (String, String, String) {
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
    let jwt = login_json["access_token"]
        .as_str()
        .expect("access_token")
        .to_owned();
    let (sja, grant_id) = mint_grant_with_jwt(
        client,
        base,
        &jwt,
        password,
        name,
        scopes,
        allow_delegated_mailboxes,
    )
    .await;
    (jwt, sja, grant_id)
}

#[tokio::test]
async fn agent_read_mail_and_calendar_end_to_end() {
    let _agent_guard = common::AGENT_E2E_LOCK.lock().await;
    let owner_dsn = common::test_db_dsn();
    let app_dsn = common::app_db_dsn();
    let worker_dsn = common::worker_db_dsn();

    let alice_email = "alice721@example.test";
    let bob_email = "bob721@example.test";
    let carol_email = "carol721@example.test";
    let password = "Agent721Password!";
    let alice_uid = common::seed_test_user(&owner_dsn, alice_email, password).await;
    let bob_uid = common::seed_test_user(&owner_dsn, bob_email, password).await;
    let _carol_uid = common::seed_test_user(&owner_dsn, carol_email, password).await;

    let owner = db_connect(&owner_dsn).await;
    clear_rate_limits(&owner).await;
    let alice_mb: i64 = owner
        .query_one(
            "SELECT id FROM mailboxes WHERE user_id = $1 AND is_primary = TRUE",
            &[&alice_uid],
        )
        .await
        .unwrap()
        .get(0);
    let bob_mb: i64 = owner
        .query_one(
            "SELECT id FROM mailboxes WHERE user_id = $1 AND is_primary = TRUE",
            &[&bob_uid],
        )
        .await
        .unwrap()
        .get(0);

    // Ensure clean mailbox data for Alice & Bob.
    owner
        .execute(
            "DELETE FROM messages WHERE mailbox_id = ANY($1::bigint[])",
            &[&vec![alice_mb, bob_mb]],
        )
        .await
        .unwrap();
    owner
        .execute(
            "DELETE FROM calendars WHERE mailbox_id = ANY($1::bigint[])",
            &[&vec![alice_mb, bob_mb]],
        )
        .await
        .unwrap();
    owner
        .execute(
            "DELETE FROM mailbox_delegates WHERE mailbox_id = $1",
            &[&alice_mb],
        )
        .await
        .unwrap();

    // Ensure Alice has an Inbox folder id.
    let alice_folder_id: i64 = owner
        .query_one(
            "SELECT id FROM folders WHERE mailbox_id = $1 ORDER BY id LIMIT 1",
            &[&alice_mb],
        )
        .await
        .unwrap()
        .get(0);

    // Seed 28 normal Inbox messages for Alice (tests 25-item list cap).
    for i in 0..28 {
        let msg_id_hdr = format!("<msg721-cap-{i}@example.test>");
        let subject = format!("Cap Message {i:02}");
        let row = owner
            .query_one(
                "INSERT INTO messages (mailbox_id, folder_id, message_id, subject, from_addr, from_name, body_text, thread_id, raw_ref, size_bytes, received_at)
                 VALUES ($1, $2, $3, $4, 'sender@example.test', 'Sender', 'Plain body', $5, $6, 128, now() - ($7::int * interval '1 minute'))
                 RETURNING id, received_at::text",
                &[
                    &alice_mb,
                    &alice_folder_id,
                    &msg_id_hdr,
                    &subject,
                    &format!("thread-cap-{i}"),
                    &format!("blob-cap-{i}"),
                    &i,
                ],
            )
            .await
            .unwrap();
        let mid: i64 = row.get(0);
        let rec_str: String = row.get(1);
        owner
            .execute(
                "SELECT tag_message($1, $2::text::timestamptz, 'Inbox', $3, 'test', TRUE)",
                &[&mid, &rec_str, &alice_mb],
            )
            .await
            .unwrap();
    }

    // Seed Spam and Quarantined messages (plus one normal message in the same thread).
    let mixed_thread = "thread-mixed-721";
    let clean_row = owner
        .query_one(
            "INSERT INTO messages (mailbox_id, folder_id, message_id, subject, from_addr, from_name, body_text, body_html, thread_id, raw_ref, size_bytes, has_attachments)
             VALUES ($1, $2, '<clean@example.test>', 'Clean\u{202E}Subj', 'friend@example.test', 'Friend\u{200B}', NULL,
                     '<style>p{display:none}</style><script>alert(1)</script><p>Safe\u{202E}Body\u{200B}\u{FEFF}&#x202E;Text</p>',
                     $3, 'blob-clean', 512, TRUE)
             RETURNING id, received_at::text",
            &[&alice_mb, &alice_folder_id, &mixed_thread],
        )
        .await
        .unwrap();
    let clean_mid: i64 = clean_row.get(0);
    let clean_rec: String = clean_row.get(1);
    owner
        .execute(
            "SELECT tag_message($1, $2::text::timestamptz, 'Inbox', $3, 'test', TRUE)",
            &[&clean_mid, &clean_rec, &alice_mb],
        )
        .await
        .unwrap();
    owner
        .execute(
            "INSERT INTO blobs (sha256, minio_ref, size_bytes, content_type)
             VALUES ('sha-pdf', 's3://test/sha-pdf', 1024, 'application/pdf'),
                    ('sha-exe', 's3://test/sha-exe', 2048, 'application/x-msdownload')
             ON CONFLICT (sha256) DO NOTHING",
            &[],
        )
        .await
        .unwrap();
    owner
        .execute(
            "INSERT INTO message_attachments (message_id, received_at, blob_sha256, filename, content_type, disposition, size_bytes)
             VALUES ($1, $2::text::timestamptz, 'sha-pdf', 'report.pdf', 'application/pdf', 'attachment', 1024),
                    ($1, $2::text::timestamptz, 'sha-exe', 'invoice.pdf.exe', 'application/x-msdownload', 'attachment', 2048)",
            &[&clean_mid, &clean_rec],
        )
        .await
        .unwrap();

    // S/MIME encrypted message in the same thread (must fail closed / redact plaintext).
    let smime_row = owner
        .query_one(
            "INSERT INTO messages (mailbox_id, folder_id, message_id, subject, from_addr, body_text, crypto_type, thread_id, raw_ref, size_bytes, received_at)
             VALUES ($1, $2, '<smime@example.test>', 'Encrypted', 'sec@example.test', 'TOP_SECRET_CIPHER_LEAK', 'smime-encrypted', $3, 'blob-smime', 256, now() + interval '1 second')
             RETURNING id, received_at::text",
            &[&alice_mb, &alice_folder_id, &mixed_thread],
        )
        .await
        .unwrap();
    let smime_mid: i64 = smime_row.get(0);
    let smime_rec: String = smime_row.get(1);
    owner
        .execute(
            "SELECT tag_message($1, $2::text::timestamptz, 'Inbox', $3, 'test', TRUE)",
            &[&smime_mid, &smime_rec, &alice_mb],
        )
        .await
        .unwrap();

    // Spam message in the SAME thread.
    let spam_row = owner
        .query_one(
            "INSERT INTO messages (mailbox_id, folder_id, message_id, subject, from_addr, body_text, thread_id, raw_ref, size_bytes, received_at)
             VALUES ($1, $2, '<spam@example.test>', 'SECRET_SPAM_99', 'spammer@evil.test', 'Buy now', $3, 'blob-spam', 100, now() + interval '2 seconds')
             RETURNING id, received_at::text",
            &[&alice_mb, &alice_folder_id, &mixed_thread],
        )
        .await
        .unwrap();
    let spam_mid: i64 = spam_row.get(0);
    let spam_rec: String = spam_row.get(1);
    owner
        .execute(
            "SELECT tag_message($1, $2::text::timestamptz, 'Spam', $3, 'test', TRUE)",
            &[&spam_mid, &spam_rec, &alice_mb],
        )
        .await
        .unwrap();

    // Quarantined message in the SAME thread.
    let quar_row = owner
        .query_one(
            "INSERT INTO messages (mailbox_id, folder_id, message_id, subject, from_addr, body_text, thread_id, raw_ref, size_bytes, received_at)
             VALUES ($1, $2, '<quar@example.test>', 'SECRET_QUARANTINE_99', 'malware@evil.test', 'Bad payload', $3, 'blob-quar', 100, now() + interval '3 seconds')
             RETURNING id",
            &[&alice_mb, &alice_folder_id, &mixed_thread],
        )
        .await
        .unwrap();
    let quar_mid: i64 = quar_row.get(0);
    owner
        .execute(
            "SELECT quarantine_message($1, $2, 'malware detected', 'virus', 'EICAR', FALSE)",
            &[&quar_mid, &alice_mb],
        )
        .await
        .unwrap();

    // Large thread testing 64 KiB/item UTF-8 boundary and 256 KiB/response caps.
    let big_thread = "thread-big-721";
    let huge_emoji = "🚀".repeat(20_000); // 80,000 bytes
    for idx in 0..6 {
        let r = owner
            .query_one(
                "INSERT INTO messages (mailbox_id, folder_id, message_id, subject, from_addr, body_text, thread_id, raw_ref, size_bytes, received_at)
                 VALUES ($1, $2, $3, 'Big Msg', 'big@example.test', $4, $5, $6, 80000, now() + ($7::int * interval '1 second'))
                 RETURNING id, received_at::text",
                &[
                    &alice_mb,
                    &alice_folder_id,
                    &format!("<big-{idx}@example.test>"),
                    &huge_emoji,
                    &big_thread,
                    &format!("blob-big-{idx}"),
                    &idx,
                ],
            )
            .await
            .unwrap();
        let mid: i64 = r.get(0);
        let rec: String = r.get(1);
        owner
            .execute(
                "SELECT tag_message($1, $2::text::timestamptz, 'Inbox', $3, 'test', TRUE)",
                &[&mid, &rec, &alice_mb],
            )
            .await
            .unwrap();
    }

    // Seed Alice calendar & events (PUBLIC, CONFIDENTIAL, PRIVATE, plus 27 extra for 25-item cap).
    let alice_cal_id: i64 = owner
        .query_one(
            "INSERT INTO calendars (mailbox_id, name, timezone, is_default)
             VALUES ($1, 'Alice Calendar', 'UTC', TRUE)
             RETURNING id",
            &[&alice_mb],
        )
        .await
        .unwrap()
        .get(0);
    let _bob_cal_id: i64 = owner
        .query_one(
            "INSERT INTO calendars (mailbox_id, name, timezone, is_default)
             VALUES ($1, 'Bob Calendar', 'UTC', TRUE)
             RETURNING id",
            &[&bob_mb],
        )
        .await
        .unwrap()
        .get(0);

    let _pub_ev_id: i64 = owner
        .query_one(
            "INSERT INTO calendar_events (calendar_id, uid, title, description, location, start_at, end_at, classification)
             VALUES ($1, 'uid-pub-1', 'Team Sync', '<script>evil()</script>Agenda\u{202E}One', 'Room A', '2026-12-05T10:00:00Z', '2026-12-05T11:00:00Z', 'PUBLIC')
             RETURNING id",
            &[&alice_cal_id],
        )
        .await
        .unwrap()
        .get(0);
    let conf_ev_id: i64 = owner
        .query_one(
            "INSERT INTO calendar_events (calendar_id, uid, title, description, location, start_at, end_at, classification)
             VALUES ($1, 'uid-conf-1', 'Board M&A', 'Secret deal terms', 'Boardroom 9', '2026-12-05T12:00:00Z', '2026-12-05T13:00:00Z', 'CONFIDENTIAL')
             RETURNING id",
            &[&alice_cal_id],
        )
        .await
        .unwrap()
        .get(0);
    let priv_ev_id: i64 = owner
        .query_one(
            "INSERT INTO calendar_events (calendar_id, uid, title, description, location, start_at, end_at, classification)
             VALUES ($1, 'uid-priv-1', 'Doctor Visit', 'Clinic notes', 'Hospital', '2026-12-05T14:00:00Z', '2026-12-05T15:00:00Z', 'PRIVATE')
             RETURNING id",
            &[&alice_cal_id],
        )
        .await
        .unwrap()
        .get(0);
    for idx in 0..27 {
        owner
            .execute(
                "INSERT INTO calendar_events (calendar_id, uid, title, start_at, end_at, classification)
                 VALUES ($1, $2, $3, '2026-12-06T09:00:00Z'::timestamptz + ($4::int * interval '1 hour'), '2026-12-06T09:30:00Z'::timestamptz + ($4::int * interval '1 hour'), 'PUBLIC')",
                &[&alice_cal_id, &format!("uid-extra-{idx}"), &format!("Extra {idx:02}"), &idx],
            )
            .await
            .unwrap();
    }

    // Grant Bob 'read' on Alice's calendar (for CONFIDENTIAL/PRIVATE redaction testing)
    // and 'read' on Alice's mailbox (for mailbox_delegates opt-in testing).
    owner
        .execute(
            "INSERT INTO calendar_acls (calendar_id, user_id, permission) VALUES ($1, $2, 'read')",
            &[&alice_cal_id, &bob_uid],
        )
        .await
        .unwrap();
    owner
        .execute(
            "INSERT INTO mailbox_delegates (mailbox_id, user_id, permission, granted_by) VALUES ($1, $2, 'read', $3)",
            &[&alice_mb, &bob_uid, &alice_uid],
        )
        .await
        .unwrap();

    // Enable feature.agent_access and start setjoind.
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = TRUE WHERE key = 'feature.agent_access'",
            &[],
        )
        .await
        .unwrap();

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
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client");
    let base = format!("http://{http_addr}");

    let (alice_jwt, alice_sja, _) = login_and_mint_grant(
        &client,
        &base,
        alice_email,
        password,
        "Alice Read",
        &["mail:read", "calendar:read"],
        false,
    )
    .await;
    let (_, alice_cal_only_sja, _) = login_and_mint_grant(
        &client,
        &base,
        alice_email,
        password,
        "Alice Cal Only",
        &["calendar:read"],
        false,
    )
    .await;
    let (_, bob_sja_no_del, _) = login_and_mint_grant(
        &client,
        &base,
        bob_email,
        password,
        "Bob No Delegated",
        &["mail:read", "calendar:read"],
        false,
    )
    .await;
    let (_, bob_sja_del, _) = login_and_mint_grant(
        &client,
        &base,
        bob_email,
        password,
        "Bob Delegated",
        &["mail:read", "calendar:read"],
        true,
    )
    .await;
    let (_, carol_sja, _) = login_and_mint_grant(
        &client,
        &base,
        carol_email,
        password,
        "Carol Read",
        &["mail:read", "calendar:read"],
        true,
    )
    .await;
    // Carol only has 'manage_calendar' delegate on Alice (not mail 'read'): must be denied mail_search.
    owner
        .execute(
            "INSERT INTO mailbox_delegates (mailbox_id, user_id, permission, granted_by) VALUES ($1, $2, 'manage_calendar', $3)",
            &[&alice_mb, &_carol_uid, &alice_uid],
        )
        .await
        .unwrap();

    // 1. Verify /mcp tools/list exposes all 5 new read tools with exact annotations.
    let tools_resp = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {alice_sja}"))
        .header("content-type", "application/json")
        .body(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(tools_resp.status(), 200);
    let tools_json: Value = tools_resp.json().await.unwrap();
    let tools = tools_json["result"]["tools"].as_array().unwrap();
    for name in [
        "mail_search",
        "mail_get_thread",
        "calendar_list",
        "calendar_get",
        "calendar_freebusy",
    ] {
        let tool = tools
            .iter()
            .find(|t| t["name"] == name)
            .unwrap_or_else(|| panic!("missing tool {name} in tools/list"));
        assert_eq!(tool["annotations"]["readOnlyHint"], true, "{name}");
        assert_eq!(tool["annotations"]["destructiveHint"], false, "{name}");
        assert_eq!(tool["annotations"]["idempotentHint"], true, "{name}");
        assert_eq!(tool["annotations"]["openWorldHint"], false, "{name}");
    }

    // 2. Scope enforcement & surface isolation.
    let denied_rest = client
        .post(format!("{base}/api/v1/agent/mail/search"))
        .header("authorization", format!("Bearer {alice_cal_only_sja}"))
        .header("content-type", "application/json")
        .body(json!({}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(denied_rest.status(), 403);

    let denied_mcp = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {alice_cal_only_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "jsonrpc":"2.0","id":2,"method":"tools/call",
                "params":{"name":"mail_search","arguments":{}}
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(denied_mcp["result"]["isError"], true);

    let jwt_on_mail = client
        .post(format!("{base}/api/v1/agent/mail/search"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .header("content-type", "application/json")
        .body(json!({}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(jwt_on_mail.status(), 401);

    // 3. mail_search: 25-item cap, metadata-first, Spam & Quarantined hard-excluded.
    let search_rest: Value = client
        .post(format!("{base}/api/v1/agent/mail/search"))
        .header("authorization", format!("Bearer {alice_sja}"))
        .header("content-type", "application/json")
        .body(json!({"limit": 100}).to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(search_rest["items"].as_array().unwrap().len(), 25);
    assert_eq!(search_rest["hasMore"], true);
    let search_text = search_rest.to_string();
    assert!(!search_text.contains("SECRET_SPAM_99"));
    assert!(!search_text.contains("SECRET_QUARANTINE_99"));
    assert!(search_rest["items"][0].get("body").is_none());

    for bad_q in ["SECRET_SPAM_99", "SECRET_QUARANTINE_99"] {
        let r: Value = client
            .post(format!("{base}/api/v1/agent/mail/search"))
            .header("authorization", format!("Bearer {alice_sja}"))
            .header("content-type", "application/json")
            .body(json!({"query": bad_q}).to_string())
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r["items"].as_array().unwrap().len(), 0, "{bad_q} leaked");
    }
    for bad_folder in ["Spam", "Quarantined"] {
        let r: Value = client
            .post(format!("{base}/api/v1/agent/mail/search"))
            .header("authorization", format!("Bearer {alice_sja}"))
            .header("content-type", "application/json")
            .body(json!({"folder": bad_folder}).to_string())
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            r["items"].as_array().unwrap().len(),
            0,
            "folder={bad_folder} leaked"
        );
    }

    // 4. mail_get_thread: framing, HTML/script/bidi/zero-width stripping, executable exclusion,
    //    S/MIME redaction, Spam/Quarantined exclusion.
    let thread_resp: Value = client
        .get(format!("{base}/api/v1/agent/mail/threads/{mixed_thread}"))
        .header("authorization", format!("Bearer {alice_sja}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let thread_msgs = thread_resp["messages"].as_array().unwrap();
    assert_eq!(
        thread_msgs.len(),
        2,
        "Spam and Quarantined must be excluded"
    );
    let m0 = &thread_msgs[0];
    assert_eq!(m0["body"]["untrusted_content"], true);
    assert_eq!(m0["body"]["source"], "mail");
    let c0 = m0["body"]["content"].as_str().unwrap();
    assert!(c0.contains("SafeBodyText"), "got {c0:?}");
    assert!(!c0.contains("<script"));
    assert!(!c0.contains("alert(1)"));
    assert!(!c0.contains('\u{202E}'));
    assert!(!c0.contains('\u{200B}'));
    assert!(!c0.contains('\u{FEFF}'));
    let atts = m0["attachments"].as_array().unwrap();
    assert_eq!(atts.len(), 1);
    assert_eq!(atts[0]["filename"], "report.pdf");

    let m1 = &thread_msgs[1];
    assert_eq!(m1["smimeEncrypted"], true);
    assert_eq!(m1["body"]["untrusted_content"], true);
    assert_eq!(m1["body"]["source"], "mail:smime_encrypted");
    assert!(!m1["body"]["content"]
        .as_str()
        .unwrap()
        .contains("TOP_SECRET_CIPHER_LEAK"));

    // 5. 64 KiB/item & 256 KiB/response caps on big thread.
    let big_resp = client
        .get(format!("{base}/api/v1/agent/mail/threads/{big_thread}"))
        .header("authorization", format!("Bearer {alice_sja}"))
        .send()
        .await
        .unwrap();
    assert_eq!(big_resp.status(), 200);
    let big_bytes = big_resp.bytes().await.unwrap();
    assert!(
        big_bytes.len() <= 256 * 1024,
        "response exceeded 256 KiB: {}",
        big_bytes.len()
    );
    let big_json: Value = serde_json::from_slice(&big_bytes).unwrap();
    assert_eq!(big_json["truncated"], true);
    for msg in big_json["messages"].as_array().unwrap() {
        let content = msg["body"]["content"].as_str().unwrap();
        assert!(content.len() <= 64 * 1024);
    }

    // 6. mailbox_delegates default-deny vs opt-in.
    let del_denied = client
        .post(format!("{base}/api/v1/agent/mail/search"))
        .header("authorization", format!("Bearer {bob_sja_no_del}"))
        .header("content-type", "application/json")
        .body(json!({"mailboxId": alice_mb}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(del_denied.status(), 403);

    let del_allowed = client
        .post(format!("{base}/api/v1/agent/mail/search"))
        .header("authorization", format!("Bearer {bob_sja_del}"))
        .header("content-type", "application/json")
        .body(json!({"mailboxId": alice_mb, "limit": 5}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(del_allowed.status(), 200);
    let del_json: Value = del_allowed.json().await.unwrap();
    assert_eq!(del_json["mailboxId"], alice_mb);
    assert_eq!(del_json["items"].as_array().unwrap().len(), 5);

    // manage_calendar alone on mailbox_delegates MUST still be denied mail_search even with opt-in!
    let cal_delegate_mail_denied = client
        .post(format!("{base}/api/v1/agent/mail/search"))
        .header("authorization", format!("Bearer {carol_sja}"))
        .header("content-type", "application/json")
        .body(json!({"mailboxId": alice_mb}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(cal_delegate_mail_denied.status(), 403);

    // 7. Calendar: 25-item cap, owner vs CONFIDENTIAL/PRIVATE viewer redaction, freebusy.
    let alice_cal_list: Value = client
        .get(format!("{base}/api/v1/agent/calendar/list?limit=50"))
        .header("authorization", format!("Bearer {alice_sja}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(alice_cal_list["events"].as_array().unwrap().len(), 25);
    assert_eq!(alice_cal_list["hasMore"], true);

    // Owner sees full CONFIDENTIAL event.
    let owner_conf: Value = client
        .get(format!("{base}/api/v1/agent/calendar/events/{conf_ev_id}"))
        .header("authorization", format!("Bearer {alice_sja}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(owner_conf["title"], "Board M&A");
    assert_eq!(owner_conf["location"], "Boardroom 9");
    assert_eq!(owner_conf["redacted"], false);
    assert_eq!(owner_conf["body"]["untrusted_content"], true);
    assert_eq!(owner_conf["body"]["source"], "calendar");
    assert_eq!(owner_conf["body"]["content"], "Secret deal terms");

    // Bob (shared 'read' ACL) sees redacted 'Busy' for CONFIDENTIAL and PRIVATE in calendar_list + calendar_get.
    let bob_shared_list: Value = client
        .get(format!(
            "{base}/api/v1/agent/calendar/list?ownerEmail={alice_email}&limit=25"
        ))
        .header("authorization", format!("Bearer {bob_sja_no_del}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bob_list_str = bob_shared_list.to_string();
    assert!(bob_list_str.contains("Team Sync"));
    assert!(!bob_list_str.contains("Board M&A"));
    assert!(!bob_list_str.contains("Doctor Visit"));

    // Oracle check: searching confidential title on shared calendar returns 0.
    let bob_probe: Value = client
        .get(format!(
            "{base}/api/v1/agent/calendar/list?ownerEmail={alice_email}&query=Board"
        ))
        .header("authorization", format!("Bearer {bob_sja_no_del}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bob_probe["events"].as_array().unwrap().len(), 0);

    for hidden_id in [conf_ev_id, priv_ev_id] {
        // Test WITHOUT ownerEmail via MCP tools/call AND WITH ownerEmail via REST.
        let mcp_ev = client
            .post(format!("{base}/mcp"))
            .header("authorization", format!("Bearer {bob_sja_no_del}"))
            .header("content-type", "application/json")
            .body(
                json!({
                    "jsonrpc":"2.0","id":10,"method":"tools/call",
                    "params":{"name":"calendar_get","arguments":{"event_id": hidden_id.to_string()}}
                })
                .to_string(),
            )
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap();
        assert_eq!(mcp_ev["result"]["isError"], false);
        let ev_text = mcp_ev["result"]["content"][0]["text"].as_str().unwrap();
        let ev_json: Value = serde_json::from_str(ev_text).unwrap();
        assert_eq!(ev_json["title"], "Busy");
        assert_eq!(ev_json["redacted"], true);
        assert!(ev_json["location"].is_null());
        assert!(ev_json["body"].is_null());
        assert!(!ev_text.contains("Secret deal terms"));
        assert!(!ev_text.contains("Clinic notes"));
    }

    // Carol (no ACL) cannot read Alice's event (404).
    let carol_denied = client
        .get(format!("{base}/api/v1/agent/calendar/events/{conf_ev_id}"))
        .header("authorization", format!("Bearer {carol_sja}"))
        .send()
        .await
        .unwrap();
    assert_eq!(carol_denied.status(), 404);

    // Freebusy with sharing.defaults ON: Bob sees busy intervals, Carol ('none') gets empty intervals.
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = TRUE WHERE key = 'sharing.defaults'",
            &[],
        )
        .await
        .unwrap();
    let bob_fb: Value = client
        .post(format!("{base}/api/v1/agent/calendar/freebusy"))
        .header("authorization", format!("Bearer {bob_sja_no_del}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "start": "2026-12-05T00:00:00Z",
                "end": "2026-12-05T23:59:59Z",
                "emails": [alice_email]
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!bob_fb["entries"][0]["intervals"]
        .as_array()
        .unwrap()
        .is_empty());

    let carol_fb: Value = client
        .post(format!("{base}/api/v1/agent/calendar/freebusy"))
        .header("authorization", format!("Bearer {carol_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "start": "2026-12-05T00:00:00Z",
                "end": "2026-12-05T23:59:59Z",
                "emails": [alice_email]
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(carol_fb["entries"][0]["intervals"]
        .as_array()
        .unwrap()
        .is_empty());

    // 8. Verify metadata-only agent_audit_log recorded every read and zero sensitive bodies leaked.
    let alice_audit: Value = client
        .get(format!("{base}/api/v1/agent/audit?limit=50"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let audit_str = alice_audit.to_string();
    assert!(!audit_str.contains("Secret deal terms"));
    assert!(!audit_str.contains("TOP_SECRET_CIPHER_LEAK"));
    assert!(!audit_str.contains("SafeBodyText"));
    let tools_seen: Vec<&str> = alice_audit["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["toolOrAction"].as_str())
        .collect();
    for expected in [
        "mail_search",
        "mail_get_thread",
        "calendar_list",
        "calendar_get",
    ] {
        assert!(
            tools_seen.contains(&expected),
            "expected {expected} in Alice audit log: {tools_seen:?}"
        );
    }

    let finish_result = proc.finish_checked(&notify_sock).await;
    // Restore toggles cleanly.
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = FALSE WHERE key IN ('feature.agent_access', 'sharing.defaults')",
            &[],
        )
        .await
        .unwrap();
    finish_result.expect("test host must stop cleanly");
}

async fn spawn_agent_mock_s3(
    objects: std::collections::HashMap<String, Vec<u8>>,
) -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    agent_bucket(objects, None).await
}

async fn agent_bucket(
    objects: std::collections::HashMap<String, Vec<u8>>,
    invitations: Option<tokio::sync::mpsc::UnboundedSender<invitations::Upload>>,
) -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper::{Request, Response};
    use hyper_util::rt::TokioIo;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock S3");
    let addr = listener.local_addr().expect("mock S3 addr");
    let map = Arc::new(Mutex::new(objects));
    let gets = Arc::new(Mutex::new(Vec::new()));
    let gets_clone = gets.clone();

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let map = map.clone();
            let gets = gets_clone.clone();
            let invitations = invitations.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let map = map.clone();
                    let gets = gets.clone();
                    let invitations = invitations.clone();
                    async move {
                        let method = req.method().clone();
                        let path = req.uri().path().to_owned();
                        let query = req.uri().query().map(str::to_owned);
                        let body_bytes = req
                            .into_body()
                            .collect()
                            .await
                            .map(|c| c.to_bytes())
                            .unwrap_or_default();

                        if query.as_deref() == Some("location=") {
                            return Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(200)
                                    .header("content-type", "application/xml")
                                    .body(Full::new(Bytes::from_static(
                                        b"<LocationConstraint>us-east-1</LocationConstraint>",
                                    )))
                                    .unwrap(),
                            );
                        }
                        if method == hyper::Method::GET
                            && query.as_deref().is_some_and(|q| q.contains("uploads"))
                        {
                            return Ok(Response::builder()
                                .status(200)
                                .header("content-type", "application/xml")
                                .body(Full::new(Bytes::from_static(
                                    b"<ListMultipartUploadsResult><Bucket>mailblobs</Bucket><IsTruncated>false</IsTruncated></ListMultipartUploadsResult>",
                                )))
                                .unwrap());
                        }
                        if matches!(method, hyper::Method::HEAD | hyper::Method::PUT)
                            && path == "/mailblobs"
                        {
                            return Ok(Response::builder()
                                .status(200)
                                .body(Full::new(Bytes::new()))
                                .unwrap());
                        }
                        if method == hyper::Method::PUT && path.starts_with("/mailblobs/") {
                            if let (Some(uploads), Some(key)) =
                                (invitations, path.strip_prefix("/mailblobs/imip/"))
                            {
                                let (accept, decision) = tokio::sync::oneshot::channel();
                                uploads
                                    .send(invitations::Upload {
                                        key: format!("imip/{key}"),
                                        body: body_bytes.clone(),
                                        accept,
                                    })
                                    .expect("invitation observer");
                                if !decision.await.unwrap_or(false) {
                                    return Ok(Response::builder()
                                        .status(403)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap());
                                }
                            }
                            map.lock()
                                .unwrap()
                                .insert(path.clone(), body_bytes.to_vec());
                            return Ok(Response::builder()
                                .status(200)
                                .header("etag", "\"mock-etag-723\"")
                                .body(Full::new(Bytes::new()))
                                .unwrap());
                        }

                        if method == hyper::Method::GET && path.starts_with("/mailblobs/drive/") {
                            gets.lock().unwrap().push(path.clone());
                        }
                        let found = map.lock().unwrap().get(&path).cloned();
                        if let Some(bytes) = found {
                            Ok(Response::builder()
                                .status(200)
                                .header("content-length", bytes.len().to_string())
                                .body(Full::new(Bytes::from(bytes)))
                                .unwrap())
                        } else {
                            Ok(Response::builder()
                                .status(404)
                                .body(Full::new(Bytes::from_static(b"not found")))
                                .unwrap())
                        }
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    (addr, gets)
}

async fn seed_drive_file_with_chunks(
    owner: &tokio_postgres::Client,
    space_id: i64,
    user_id: i64,
    name: &str,
    content_type: &str,
    chunks: &[(&str, usize)],
    objects: &mut std::collections::HashMap<String, Vec<u8>>,
    chunk_payloads: &[Vec<u8>],
) -> i64 {
    let node_id: i64 = owner
        .query_one(
            "SELECT public.drive_node_create($1, $2, NULL, 'file', $3, $4)",
            &[&user_id, &space_id, &name, &content_type],
        )
        .await
        .expect("drive_node_create")
        .get(0);

    let total_size: i64 = chunks.iter().map(|(_, s)| *s as i64).sum();
    let scope_key: String = owner
        .query_one(
            "SELECT CASE WHEN classification = 'regular' THEN 'g' ELSE 's' || id::text END FROM drive_spaces WHERE id = $1",
            &[&space_id],
        )
        .await
        .unwrap()
        .get(0);
    let file_sha = "b".repeat(64);
    let ver_id: i64 = owner
        .query_one(
            "INSERT INTO drive_file_versions (file_node_id, space_id, content_sha256, size_bytes, content_type, author_user_id)
             VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
            &[&node_id, &space_id, &file_sha, &total_size, &content_type, &user_id],
        )
        .await
        .expect("insert drive_file_version")
        .get(0);

    for (ord, ((sha, size), payload)) in chunks.iter().zip(chunk_payloads.iter()).enumerate() {
        let storage_ref = format!("drive/{scope_key}/{sha}");
        owner
            .execute(
                "INSERT INTO drive_chunks (scope_key, sha256, size_bytes, ref_count, storage_ref)
                 VALUES ($1, $2, $3, 1, $4)
                 ON CONFLICT (scope_key, sha256) DO NOTHING",
                &[&scope_key, sha, &(*size as i32), &storage_ref],
            )
            .await
            .expect("insert drive_chunks");
        owner
            .execute(
                "INSERT INTO drive_version_chunks (version_id, stream, ordinal, scope_key, chunk_sha256)
                 VALUES ($1, 'content', $2, $3, $4)",
                &[&ver_id, &(ord as i32), &scope_key, sha],
            )
            .await
            .expect("insert drive_version_chunks");
        objects.insert(format!("/mailblobs/{storage_ref}"), payload.clone());
    }
    owner
        .execute(
            "UPDATE drive_files SET head_version_id = $2, size_bytes = $3 WHERE node_id = $1",
            &[&node_id, &ver_id, &total_size],
        )
        .await
        .expect("update drive_files head_version_id");

    node_id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_access_drive_and_chat_read_tools_end_to_end() {
    let _agent_guard = common::AGENT_E2E_LOCK.lock().await;
    let owner_dsn = common::test_db_dsn();
    let app_dsn = common::app_db_dsn();
    let worker_dsn = common::worker_db_dsn();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();

    let alice_email = format!("agent722-alice-{nonce}@example.test");
    let bob_email = format!("agent722-bob-{nonce}@example.test");
    let password = "AgentPassword123!";
    let alice_uid = common::seed_test_user(&owner_dsn, &alice_email, password).await;
    let bob_uid = common::seed_test_user(&owner_dsn, &bob_email, password).await;

    let owner = db_connect(&owner_dsn).await;
    clear_rate_limits(&owner).await;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = TRUE WHERE key = 'feature.drive_compliance'",
            &[],
        )
        .await
        .unwrap();

    // Seed Drive spaces: regular, secure, gxp, chat-bound, meeting-bound, and Bob's regular space.
    let reg_space: i64 = owner
        .query_one(
            "SELECT public.drive_space_create($1, 'Alice Regular 722', 'regular', FALSE)",
            &[&alice_uid],
        )
        .await
        .unwrap()
        .get(0);
    let sec_space: i64 = owner
        .query_one(
            "SELECT public.drive_space_create($1, 'Alice Secure 722', 'secure', FALSE)",
            &[&alice_uid],
        )
        .await
        .unwrap()
        .get(0);
    let gxp_space: i64 = owner
        .query_one(
            "SELECT public.drive_space_create($1, 'Alice GxP 722', 'gxp', FALSE, 365, 'governance')",
            &[&alice_uid],
        )
        .await
        .unwrap()
        .get(0);
    let bob_space: i64 = owner
        .query_one(
            "SELECT public.drive_space_create($1, 'Bob Regular 722', 'regular', FALSE)",
            &[&bob_uid],
        )
        .await
        .unwrap()
        .get(0);

    // Seed Chat channels for Alice: local, Federated DM, Federated room, plus 27 extra for 25-item cap.
    let local_ch: i64 = owner
        .query_one(
            "INSERT INTO chat_channels (kind, name, topic, visibility, created_by)
             VALUES ('channel', 'Eng Local 722', '<b>Topic</b>', 'private', $1) RETURNING id",
            &[&alice_uid],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "INSERT INTO chat_channel_members (channel_id, user_id, role) VALUES ($1, $2, 'owner')",
            &[&local_ch, &alice_uid],
        )
        .await
        .unwrap();

    let fed_dm_ch: i64 = owner
        .query_one(
            "INSERT INTO chat_channels (kind, visibility, created_by, change_seq, federated_peer_domain, federated_remote_id, federated_local_key)
             VALUES ('dm', 'private', $1, 100, 'bravo.test', 'ext@bravo.test', $2) RETURNING id",
            &[&alice_uid, &format!("fed-dm-722-{nonce}")],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "INSERT INTO chat_channel_members (channel_id, user_id, role) VALUES ($1, $2, 'owner')",
            &[&fed_dm_ch, &alice_uid],
        )
        .await
        .unwrap();

    let fed_room_ch: i64 = owner
        .query_one(
            "INSERT INTO chat_channels (kind, name, visibility, created_by, change_seq, federated_room_id, federated_peer_domain)
             VALUES ('channel', 'Shared Fed Room', 'private', $1, 99, $2, 'hub.test') RETURNING id",
            &[&alice_uid, &format!("room-e2e-722-{nonce}")],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "INSERT INTO chat_channel_members (channel_id, user_id, role) VALUES ($1, $2, 'owner')",
            &[&fed_room_ch, &alice_uid],
        )
        .await
        .unwrap();

    for idx in 0..27 {
        let cid: i64 = owner
            .query_one(
                "INSERT INTO chat_channels (kind, name, visibility, created_by)
                 VALUES ('channel', $2, 'private', $1) RETURNING id",
                &[&alice_uid, &format!("Cap Channel {idx:02}")],
            )
            .await
            .unwrap()
            .get(0);
        owner
            .execute(
                "INSERT INTO chat_channel_members (channel_id, user_id, role) VALUES ($1, $2, 'owner')",
                &[&cid, &alice_uid],
            )
            .await
            .unwrap();
    }

    // Seed Chat messages: local, Federated DM (clean + spam_quarantined), Federated room (including big emoji msg).
    owner
        .execute(
            "INSERT INTO chat_messages (channel_id, seq, author_id, body)
             VALUES ($1, 1, $2, '<script>evil()</script>LocalMsg722\u{202E}')",
            &[&local_ch, &alice_uid],
        )
        .await
        .unwrap();
    owner
        .execute(
            "INSERT INTO chat_messages (channel_id, seq, author_id, federated_sender_addr, federated_origin_domain, body, spam_quarantined)
             VALUES
               ($1, 1, NULL, 'ext@bravo.test', 'bravo.test', 'FED_DM_SECRET_PAYLOAD_722<script>bad()</script>', FALSE),
               ($1, 2, NULL, 'spam@bravo.test', 'bravo.test', 'SPAM_QUARANTINE_HIDE_722', TRUE)",
            &[&fed_dm_ch],
        )
        .await
        .unwrap();
    let big_fed_body = format!("FED_ROOM_PAYLOAD_722_{}", "🚀".repeat(20_000));
    owner
        .execute(
            "INSERT INTO chat_messages (channel_id, seq, author_id, federated_sender_addr, federated_origin_domain, body, spam_quarantined)
             VALUES ($1, 1, NULL, 'carol@charlie.test', 'charlie.test', $2, FALSE)",
            &[&fed_room_ch, &big_fed_body],
        )
        .await
        .unwrap();

    // Seed Chat-bound Drive space (DES-009) and Meeting-bound Drive space (DES-009 Extension).
    let chat_bound_space: i64 = owner
        .query_one(
            "INSERT INTO drive_spaces (name, is_personal, classification, owner_user_id, chat_channel_id)
             VALUES ('Chat Bound 722', FALSE, 'regular', $1, $2) RETURNING id",
            &[&alice_uid, &local_ch],
        )
        .await
        .unwrap()
        .get(0);
    let chat_bound_node: i64 = owner
        .query_one(
            "INSERT INTO drive_nodes (space_id, parent_id, kind, name, created_by)
             VALUES ($1, NULL, 'file', 'chat_bound_secret.txt', $2) RETURNING id",
            &[&chat_bound_space, &alice_uid],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "INSERT INTO drive_files (node_id, space_id, content_type) VALUES ($1, $2, 'text/plain')",
            &[&chat_bound_node, &chat_bound_space],
        )
        .await
        .unwrap();

    let meet_id: i64 = owner
        .query_one(
            "INSERT INTO meetings (title, owner_user_id) VALUES ('Meet 722', $1) RETURNING id",
            &[&alice_uid],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "INSERT INTO meeting_participants (meeting_id, user_id, identity, role, joined_at)
             VALUES ($1, $2, $3, 'host', now())",
            &[&meet_id, &alice_uid, &format!("u-{alice_uid}")],
        )
        .await
        .unwrap();
    let meet_bound_space: i64 = owner
        .query_one(
            "INSERT INTO drive_spaces (name, is_personal, classification, owner_user_id, meeting_id)
             VALUES ('Meet Bound 722', FALSE, 'regular', $1, $2) RETURNING id",
            &[&alice_uid, &meet_id],
        )
        .await
        .unwrap()
        .get(0);
    let meet_bound_node: i64 = owner
        .query_one(
            "INSERT INTO drive_nodes (space_id, parent_id, kind, name, created_by)
             VALUES ($1, NULL, 'file', 'meeting_transcript_secret.txt', $2) RETURNING id",
            &[&meet_bound_space, &alice_uid],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "INSERT INTO drive_files (node_id, space_id, content_type) VALUES ($1, $2, 'text/plain')",
            &[&meet_bound_node, &meet_bound_space],
        )
        .await
        .unwrap();

    // Seed Drive files + mock S3 chunks:
    // 1. Regular plain text file (with HTML/script/bidi injection attempt)
    // 2. Multi-chunk 12 MiB text file (3 x 4 MiB chunks -> must stop after chunk 0!)
    // 3. Binary PDF (`application/pdf`), octet-stream (`application/octet-stream`), script (`run.sh` as `text/plain`), NUL-byte fake `text/plain`
    // 4. Secure space file & GxP space file & Bob's regular file
    // 5. 27 extra regular files to verify 25-item drive_search cap
    let mut s3_objects = std::collections::HashMap::new();
    let clean_bytes = b"<script>evil()</script>DRIVE_SECRET_TEXT_722\xE2\x80\xAEend".to_vec();
    let clean_sha = format!("{:064x}", 1);
    let reg_text_node = seed_drive_file_with_chunks(
        &owner,
        reg_space,
        alice_uid,
        "notes-722.txt",
        "text/plain; charset=utf-8",
        &[(&clean_sha, clean_bytes.len())],
        &mut s3_objects,
        &[clean_bytes],
    )
    .await;

    let chunk_4m = vec![b'Z'; 4 * 1024 * 1024];
    let c0_sha = format!("{:064x}", 10);
    let c1_sha = format!("{:064x}", 11);
    let c2_sha = format!("{:064x}", 12);
    let big_text_node = seed_drive_file_with_chunks(
        &owner,
        reg_space,
        alice_uid,
        "huge-log-722.txt",
        "text/plain",
        &[
            (&c0_sha, chunk_4m.len()),
            (&c1_sha, chunk_4m.len()),
            (&c2_sha, chunk_4m.len()),
        ],
        &mut s3_objects,
        &[chunk_4m.clone(), chunk_4m.clone(), chunk_4m],
    )
    .await;

    let pdf_sha = format!("{:064x}", 20);
    let pdf_node = seed_drive_file_with_chunks(
        &owner,
        reg_space,
        alice_uid,
        "report.pdf",
        "application/pdf",
        &[(&pdf_sha, 8)],
        &mut s3_objects,
        &[b"%PDF-1.7".to_vec()],
    )
    .await;

    let sh_sha = format!("{:064x}", 21);
    let sh_node = seed_drive_file_with_chunks(
        &owner,
        reg_space,
        alice_uid,
        "run.sh",
        "text/plain",
        &[(&sh_sha, 12)],
        &mut s3_objects,
        &[b"#!/bin/sh\nid".to_vec()],
    )
    .await;

    let nul_sha = format!("{:064x}", 22);
    let nul_node = seed_drive_file_with_chunks(
        &owner,
        reg_space,
        alice_uid,
        "disguised.txt",
        "text/plain",
        &[(&nul_sha, 10)],
        &mut s3_objects,
        &[b"\x7fELF\x00\x01\x02\x03\x04\x05".to_vec()],
    )
    .await;

    let sec_sha = format!("{:064x}", 30);
    let sec_node = seed_drive_file_with_chunks(
        &owner,
        sec_space,
        alice_uid,
        "secure_vault_722.txt",
        "text/plain",
        &[(&sec_sha, 14)],
        &mut s3_objects,
        &[b"SECURE_BODY_722".to_vec()],
    )
    .await;

    let gxp_sha = format!("{:064x}", 31);
    let gxp_node = seed_drive_file_with_chunks(
        &owner,
        gxp_space,
        alice_uid,
        "gxp_record_722.txt",
        "text/plain",
        &[(&gxp_sha, 11)],
        &mut s3_objects,
        &[b"GXP_BODY_722".to_vec()],
    )
    .await;

    let bob_sha = format!("{:064x}", 32);
    let bob_node = seed_drive_file_with_chunks(
        &owner,
        bob_space,
        bob_uid,
        "bob_private.txt",
        "text/plain",
        &[(&bob_sha, 11)],
        &mut s3_objects,
        &[b"BOB_BODY_722".to_vec()],
    )
    .await;

    for idx in 0..27 {
        owner
            .execute(
                "SELECT public.drive_node_create($1, $2, NULL, 'file', $3, 'text/plain')",
                &[&alice_uid, &reg_space, &format!("extra-file-{idx:02}.txt")],
            )
            .await
            .unwrap();
    }

    let (s3_addr, s3_gets) = spawn_agent_mock_s3(s3_objects).await;

    owner
        .execute(
            "UPDATE feature_toggles SET enabled = TRUE WHERE key IN ('feature.agent_access', 'feature.drive', 'feature.chat')",
            &[],
        )
        .await
        .unwrap();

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
        .env("INTERNAL_API_KEY", common::TEST_INTERNAL_KEY)
        .env("S3_ENDPOINT", format!("http://{s3_addr}"))
        .env("S3_BUCKET", "mailblobs")
        .env("S3_ACCESS_KEY", "test-access")
        .env("S3_SECRET_KEY", "test-secret");

    let mut proc = common::OwnedChild::spawn(&mut cmd);
    common::wait_notify(&notify_sock, &mut proc, "READY=1", Duration::from_secs(20));

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client");
    let base = format!("http://{http_addr}");

    let (alice_jwt, alice_sja, _) = login_and_mint_grant(
        &client,
        &base,
        &alice_email,
        password,
        "Alice DriveChat",
        &["drive:read", "chat:read"],
        false,
    )
    .await;
    let (_, alice_drive_only_sja, _) = login_and_mint_grant(
        &client,
        &base,
        &alice_email,
        password,
        "Alice Drive Only",
        &["drive:read"],
        false,
    )
    .await;
    let (_, bob_sja, _) = login_and_mint_grant(
        &client,
        &base,
        &bob_email,
        password,
        "Bob DriveChat",
        &["drive:read", "chat:read"],
        false,
    )
    .await;

    // 1. /mcp tools/list exposes all 4 new tools with exact readOnlyHint annotations.
    let tools_json: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {alice_sja}"))
        .header("content-type", "application/json")
        .body(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}).to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tools = tools_json["result"]["tools"].as_array().unwrap();
    for name in [
        "drive_search",
        "drive_read_text",
        "chat_list_channels",
        "chat_read_messages",
    ] {
        let tool = tools
            .iter()
            .find(|t| t["name"] == name)
            .unwrap_or_else(|| panic!("missing tool {name} in /mcp tools/list"));
        assert_eq!(tool["annotations"]["readOnlyHint"], true, "{name}");
        assert_eq!(tool["annotations"]["destructiveHint"], false, "{name}");
        assert_eq!(tool["annotations"]["idempotentHint"], true, "{name}");
        assert_eq!(tool["annotations"]["openWorldHint"], false, "{name}");
    }

    // 2. Scope enforcement & surface isolation.
    let chat_denied = client
        .get(format!("{base}/api/v1/agent/chat/channels"))
        .header("authorization", format!("Bearer {alice_drive_only_sja}"))
        .send()
        .await
        .unwrap();
    assert_eq!(chat_denied.status(), 403);

    let jwt_on_drive = client
        .post(format!("{base}/api/v1/agent/drive/search"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .header("content-type", "application/json")
        .body(json!({}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(jwt_on_drive.status(), 401);

    // 3. drive_search: 25-item cap, excludes secure, gxp, chat-bound, and meeting-bound spaces.
    let dsearch: Value = client
        .post(format!("{base}/api/v1/agent/drive/search"))
        .header("authorization", format!("Bearer {alice_sja}"))
        .header("content-type", "application/json")
        .body(json!({"limit": 100}).to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dsearch["items"].as_array().unwrap().len(), 25);
    assert_eq!(dsearch["hasMore"], true);
    let dsearch_str = dsearch.to_string();
    for forbidden_name in [
        "secure_vault_722.txt",
        "gxp_record_722.txt",
        "chat_bound_secret.txt",
        "meeting_transcript_secret.txt",
        "bob_private.txt",
    ] {
        assert!(
            !dsearch_str.contains(forbidden_name),
            "drive_search leaked excluded/foreign file {forbidden_name}"
        );
    }

    // Direct spaceId probe on secure, gxp, chat-bound, meeting-bound -> 403 without leaking sensitive metadata;
    // foreign spaceId -> 404.
    for (excl_space, leak_word) in [
        (sec_space, "Secure"),
        (gxp_space, "GxP"),
        (chat_bound_space, "Chat Bound"),
        (meet_bound_space, "Meet Bound"),
    ] {
        let resp = client
            .post(format!("{base}/api/v1/agent/drive/search"))
            .header("authorization", format!("Bearer {alice_sja}"))
            .header("content-type", "application/json")
            .body(json!({"spaceId": excl_space}).to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 403);
        let body = resp.text().await.unwrap();
        assert!(!body.contains(leak_word));
        assert!(!body.contains("gxp"));
        assert!(!body.contains("secure"));
    }
    let foreign_space_resp = client
        .post(format!("{base}/api/v1/agent/drive/search"))
        .header("authorization", format!("Bearer {alice_sja}"))
        .header("content-type", "application/json")
        .body(json!({"spaceId": bob_space}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(foreign_space_resp.status(), 404);

    // 4. drive_read_text: hard-excludes secure, gxp, chat-bound, meeting-bound, foreign.
    for excl_node in [sec_node, gxp_node, chat_bound_node, meet_bound_node] {
        let resp = client
            .get(format!("{base}/api/v1/agent/drive/files/{excl_node}/text"))
            .header("authorization", format!("Bearer {alice_sja}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 403);
        let text = resp.text().await.unwrap();
        assert!(!text.contains("SECURE_BODY_722"));
        assert!(!text.contains("GXP_BODY_722"));
    }
    let foreign_node_resp = client
        .get(format!("{base}/api/v1/agent/drive/files/{bob_node}/text"))
        .header("authorization", format!("Bearer {alice_sja}"))
        .send()
        .await
        .unwrap();
    assert_eq!(foreign_node_resp.status(), 404);

    // 5. drive_read_text: allowlists text MIME, rejects PDF/script/NUL binary, frames & sanitizes text.
    for bad_node in [pdf_node, sh_node, nul_node] {
        let resp = client
            .get(format!("{base}/api/v1/agent/drive/files/{bad_node}/text"))
            .header("authorization", format!("Bearer {alice_sja}"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            400,
            "binary/script node {bad_node} must be rejected"
        );
    }

    let read_ok: Value = client
        .get(format!(
            "{base}/api/v1/agent/drive/files/{reg_text_node}/text"
        ))
        .header("authorization", format!("Bearer {alice_sja}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(read_ok["body"]["untrusted_content"], true);
    assert_eq!(read_ok["body"]["source"], "drive");
    assert_eq!(read_ok["body"]["truncated"], false);
    assert_eq!(read_ok["body"]["content"], "DRIVE_SECRET_TEXT_722end");

    // 6. drive_read_text streaming cap on 12 MiB (3 x 4 MiB chunks) via MCP: stops in chunk 0, never touches chunk 1/2!
    s3_gets.lock().unwrap().clear();
    let big_mcp: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {alice_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "jsonrpc":"2.0","id":2,"method":"tools/call",
                "params":{"name":"drive_read_text","arguments":{"node_id": big_text_node}}
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(big_mcp["result"]["isError"], false);
    let big_payload: Value =
        serde_json::from_str(big_mcp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(big_payload["body"]["untrusted_content"], true);
    assert_eq!(big_payload["body"]["truncated"], true);
    assert_eq!(
        big_payload["body"]["content"].as_str().unwrap().len(),
        64 * 1024
    );
    let fetched_paths = s3_gets.lock().unwrap().clone();
    assert!(
        fetched_paths.iter().all(|p| p.ends_with(&c0_sha)),
        "expected streaming cap to never request chunk1/chunk2, got {fetched_paths:?}"
    );

    // 7. chat_list_channels: 25-item cap, metadata-first, federated flags & [EXTERNAL FEDERATED] provenance.
    let ch_list_resp = client
        .get(format!("{base}/api/v1/agent/chat/channels?limit=50"))
        .header("authorization", format!("Bearer {alice_sja}"))
        .send()
        .await
        .unwrap();
    let ch_list_status = ch_list_resp.status();
    let ch_list: Value = ch_list_resp.json().await.unwrap();
    assert_eq!(ch_list_status, 200, "chat/channels failed: {ch_list}");
    assert_eq!(ch_list["channels"].as_array().unwrap().len(), 25);
    assert_eq!(ch_list["hasMore"], true);
    let ch_list_str = ch_list.to_string();
    assert!(!ch_list_str.contains("FED_DM_SECRET_PAYLOAD_722"));
    assert!(!ch_list_str.contains("LocalMsg722"));

    let dm_chan = ch_list["channels"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == fed_dm_ch.to_string())
        .expect("federated DM in channel list");
    assert_eq!(dm_chan["federated"], true);
    assert_eq!(dm_chan["federatedKind"], "federated_dm");
    assert!(dm_chan["provenance"]
        .as_str()
        .unwrap()
        .contains("[EXTERNAL FEDERATED]"));

    // 8. chat_read_messages: local vs Federated DM vs Federated room [EXTERNAL FEDERATED] provenance,
    //    spam exclusion, 64 KiB cap, and non-member denial.
    let fed_dm_msgs: Value = client
        .get(format!(
            "{base}/api/v1/agent/chat/channels/{fed_dm_ch}/messages"
        ))
        .header("authorization", format!("Bearer {alice_sja}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fed_dm_msgs["federated"], true);
    assert_eq!(fed_dm_msgs["federatedKind"], "federated_dm");
    assert!(fed_dm_msgs["provenance"]
        .as_str()
        .unwrap()
        .contains("[EXTERNAL FEDERATED]"));
    let dm_items = fed_dm_msgs["messages"].as_array().unwrap();
    assert_eq!(dm_items.len(), 1, "spam_quarantined row must be excluded");
    assert!(!fed_dm_msgs.to_string().contains("SPAM_QUARANTINE_HIDE_722"));
    assert_eq!(dm_items[0]["body"]["untrusted_content"], true);
    assert_eq!(dm_items[0]["body"]["source"], "chat:federated_dm");
    let dm_content = dm_items[0]["body"]["content"].as_str().unwrap();
    assert!(dm_content.starts_with("[EXTERNAL FEDERATED] "));
    assert!(dm_content.contains("FED_DM_SECRET_PAYLOAD_722"));
    assert!(!dm_content.contains("<script"));

    // Federated room via MCP tools/call + 64 KiB UTF-8 boundary check.
    let fed_room_mcp: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {alice_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "jsonrpc":"2.0","id":3,"method":"tools/call",
                "params":{"name":"chat_read_messages","arguments":{"channel_id": fed_room_ch}}
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fed_room_mcp["result"]["isError"], false);
    let room_json: Value = serde_json::from_str(
        fed_room_mcp["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(room_json["federated"], true);
    assert_eq!(room_json["federatedKind"], "federated_room");
    let room_msg = &room_json["messages"][0];
    assert_eq!(room_msg["body"]["untrusted_content"], true);
    assert_eq!(room_msg["body"]["source"], "chat:federated_room");
    assert!(room_msg["body"]["truncated"] == true);
    assert!(room_msg["body"]["content"]
        .as_str()
        .unwrap()
        .starts_with("[EXTERNAL FEDERATED] "));
    assert!(room_msg["body"]["content"].as_str().unwrap().len() <= 64 * 1024);

    // Non-member Bob denied on Alice's channel.
    let bob_denied = client
        .get(format!(
            "{base}/api/v1/agent/chat/channels/{fed_dm_ch}/messages"
        ))
        .header("authorization", format!("Bearer {bob_sja}"))
        .send()
        .await
        .unwrap();
    assert_eq!(bob_denied.status(), 403);

    // 9. Verify metadata-only agent_audit_log recorded every Drive/Chat read with zero bodies leaked.
    let alice_audit: Value = client
        .get(format!("{base}/api/v1/agent/audit?limit=50"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let audit_str = alice_audit.to_string();
    for secret in [
        "DRIVE_SECRET_TEXT_722",
        "SECURE_BODY_722",
        "GXP_BODY_722",
        "FED_DM_SECRET_PAYLOAD_722",
        "FED_ROOM_PAYLOAD_722",
        "LocalMsg722",
    ] {
        assert!(
            !audit_str.contains(secret),
            "agent_audit_log leaked sensitive body content {secret}"
        );
    }
    let tools_seen: Vec<&str> = alice_audit["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["toolOrAction"].as_str())
        .collect();
    for expected in [
        "drive_search",
        "drive_read_text",
        "chat_list_channels",
        "chat_read_messages",
    ] {
        assert!(
            tools_seen.contains(&expected),
            "expected {expected} in Alice audit log: {tools_seen:?}"
        );
    }

    let finish_result = proc.finish_checked(&notify_sock).await;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = FALSE WHERE key IN ('feature.agent_access', 'feature.drive_compliance', 'feature.chat')",
            &[],
        )
        .await
        .unwrap();
    finish_result.expect("test host must stop cleanly");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_write_local_and_audit_attribution_end_to_end() {
    let _agent_guard = common::AGENT_E2E_LOCK.lock().await;
    let owner_dsn = common::test_db_dsn();
    let app_dsn = common::app_db_dsn();
    let worker_dsn = common::worker_db_dsn();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();

    let alice_email = format!("agent723-alice-{nonce}@example.test");
    let bob_email = format!("agent723-bob-{nonce}@example.test");
    let password = "AgentPassword123!";
    let alice_uid = common::seed_test_user(&owner_dsn, &alice_email, password).await;
    let bob_uid = common::seed_test_user(&owner_dsn, &bob_email, password).await;

    let owner = db_connect(&owner_dsn).await;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = TRUE WHERE key IN ('feature.agent_access', 'feature.drive', 'feature.chat', 'feature.drive_compliance')",
            &[],
        )
        .await
        .unwrap();

    let alice_mb: i64 = owner
        .query_one(
            "SELECT id FROM mailboxes WHERE user_id = $1 AND is_primary = TRUE",
            &[&alice_uid],
        )
        .await
        .unwrap()
        .get(0);
    let bob_mb: i64 = owner
        .query_one(
            "SELECT id FROM mailboxes WHERE user_id = $1 AND is_primary = TRUE",
            &[&bob_uid],
        )
        .await
        .unwrap()
        .get(0);

    // Grant Alice full_access delegation over Bob's mailbox so allow_delegated_mailboxes is exercised.
    owner
        .execute(
            "DELETE FROM mailbox_delegates WHERE mailbox_id = $1 AND user_id = $2",
            &[&bob_mb, &alice_uid],
        )
        .await
        .unwrap();
    owner
        .execute(
            "INSERT INTO mailbox_delegates (mailbox_id, user_id, permission, granted_by)
             VALUES ($1, $2, 'full_access', $3)",
            &[&bob_mb, &alice_uid, &bob_uid],
        )
        .await
        .unwrap();

    // Ensure Alice tags (Inbox, Spam, Quarantined, custom Work723) and messages exist.
    let inbox_tag: i64 = owner
        .query_one(
            "SELECT id FROM tags WHERE mailbox_id = $1 AND name = 'Inbox' AND exclusive_group = 'location'",
            &[&alice_mb],
        )
        .await
        .unwrap()
        .get(0);
    let spam_tag: i64 = owner
        .query_one(
            "SELECT id FROM tags WHERE mailbox_id = $1 AND name = 'Spam' AND exclusive_group = 'location'",
            &[&alice_mb],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "INSERT INTO tags (mailbox_id, name, tag_type, exclusive_group)
             SELECT $1, 'Quarantined', 'system', 'quarantine'
             WHERE NOT EXISTS (SELECT 1 FROM tags WHERE mailbox_id = $1 AND name = 'Quarantined')",
            &[&alice_mb],
        )
        .await
        .unwrap();
    let quar_tag: i64 = owner
        .query_one(
            "SELECT id FROM tags WHERE mailbox_id = $1 AND name = 'Quarantined' AND exclusive_group = 'quarantine'",
            &[&alice_mb],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "INSERT INTO tags (mailbox_id, name, tag_type, exclusive_group)
             SELECT $1, 'Work723', 'user', NULL
             WHERE NOT EXISTS (SELECT 1 FROM tags WHERE mailbox_id = $1 AND name = 'Work723')",
            &[&alice_mb],
        )
        .await
        .unwrap();

    let inbox_row = owner
        .query_one(
            "INSERT INTO messages (mailbox_id, folder_id, message_id, subject, from_addr, body_text, thread_id, raw_ref, size_bytes, received_at)
             VALUES ($1, $2, $3, 'Inbox 723', $4, 'Clean body', $5, 'raw', 64, now())
             RETURNING id, received_at::text",
            &[
                &alice_mb,
                &inbox_tag,
                &format!("<inbox723-{nonce}@example.test>"),
                &bob_email,
                &format!("th723-in-{nonce}"),
            ],
        )
        .await
        .unwrap();
    let inbox_msg_id: i64 = inbox_row.get(0);
    let inbox_rec: String = inbox_row.get(1);
    owner
        .execute(
            "INSERT INTO message_tags (message_id, received_at, tag_id, added_by, is_primary)
             VALUES ($1, $2::text::timestamptz, $3, 'delivery', TRUE)",
            &[&inbox_msg_id, &inbox_rec, &inbox_tag],
        )
        .await
        .unwrap();

    let spam_row = owner
        .query_one(
            "INSERT INTO messages (mailbox_id, folder_id, message_id, subject, from_addr, body_text, thread_id, raw_ref, size_bytes, received_at)
             VALUES ($1, $2, $3, 'Spam 723', $4, 'Spam body', $5, 'raw', 64, now())
             RETURNING id, received_at::text",
            &[
                &alice_mb,
                &spam_tag,
                &format!("<spam723-{nonce}@example.test>"),
                &bob_email,
                &format!("th723-sp-{nonce}"),
            ],
        )
        .await
        .unwrap();
    let spam_msg_id: i64 = spam_row.get(0);
    let spam_rec: String = spam_row.get(1);
    owner
        .execute(
            "INSERT INTO message_tags (message_id, received_at, tag_id, added_by, is_primary)
             VALUES ($1, $2::text::timestamptz, $3, 'rule', TRUE)",
            &[&spam_msg_id, &spam_rec, &spam_tag],
        )
        .await
        .unwrap();

    let quar_row = owner
        .query_one(
            "INSERT INTO messages (mailbox_id, folder_id, message_id, subject, from_addr, body_text, thread_id, raw_ref, size_bytes, received_at)
             VALUES ($1, $2, $3, 'Quar 723', $4, 'Quar body', $5, 'raw', 64, now())
             RETURNING id, received_at::text",
            &[
                &alice_mb,
                &quar_tag,
                &format!("<quar723-{nonce}@example.test>"),
                &bob_email,
                &format!("th723-qr-{nonce}"),
            ],
        )
        .await
        .unwrap();
    let quar_msg_id: i64 = quar_row.get(0);
    let quar_rec: String = quar_row.get(1);
    owner
        .execute(
            "INSERT INTO message_tags (message_id, received_at, tag_id, added_by, is_primary)
             VALUES ($1, $2::text::timestamptz, $3, 'rule', TRUE)",
            &[&quar_msg_id, &quar_rec, &quar_tag],
        )
        .await
        .unwrap();

    // Seed Alice's calendar + an existing event WITH a non-organizer attendee.
    let alice_cal_id: i64 = match owner
        .query_opt(
            "SELECT id FROM calendars WHERE mailbox_id = $1 AND is_default = TRUE LIMIT 1",
            &[&alice_mb],
        )
        .await
        .unwrap()
    {
        Some(row) => row.get(0),
        None => owner
            .query_one(
                "INSERT INTO calendars (mailbox_id, name, is_default) VALUES ($1, 'Primary', TRUE) RETURNING id",
                &[&alice_mb],
            )
            .await
            .unwrap()
            .get(0),
    };
    let existing_att_ev: i64 = owner
        .query_one(
            "INSERT INTO calendar_events (calendar_id, uid, title, start_at, end_at, organizer_email, is_meeting, etag, jmap_state)
             VALUES ($1, $2, 'Existing Attendee Sync', now() + interval '1 day', now() + interval '1 day 1 hour', $3, TRUE, 'etag723', 1)
             RETURNING id",
            &[&alice_cal_id, &format!("att-723-{nonce}"), &alice_email],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "INSERT INTO event_attendees (event_id, email, name, role, status)
             VALUES ($1, $2, 'Bob', 'required', 'needs-action')",
            &[&existing_att_ev, &bob_email],
        )
        .await
        .unwrap();

    // Seed Drive spaces: regular, secure, gxp, chat-bound, meeting-bound.
    let reg_space: i64 = owner
        .query_one(
            "SELECT public.drive_space_create($1, 'Alice Regular 723', 'regular', FALSE)",
            &[&alice_uid],
        )
        .await
        .unwrap()
        .get(0);
    let sec_space: i64 = owner
        .query_one(
            "SELECT public.drive_space_create($1, 'Alice Secure 723', 'secure', FALSE)",
            &[&alice_uid],
        )
        .await
        .unwrap()
        .get(0);
    let gxp_space: i64 = owner
        .query_one(
            "SELECT public.drive_space_create($1, 'Alice GxP 723', 'gxp', FALSE, 365, 'governance')",
            &[&alice_uid],
        )
        .await
        .unwrap()
        .get(0);
    let ch_id: i64 = owner
        .query_one(
            "INSERT INTO chat_channels (kind, name, visibility, created_by)
             VALUES ('channel', 'BoundCh 723', 'private', $1) RETURNING id",
            &[&alice_uid],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "INSERT INTO chat_channel_members (channel_id, user_id, role) VALUES ($1, $2, 'owner')",
            &[&ch_id, &alice_uid],
        )
        .await
        .unwrap();
    let chat_bound_space: i64 = owner
        .query_one(
            "INSERT INTO drive_spaces (name, is_personal, classification, owner_user_id, chat_channel_id)
             VALUES ('Chat Bound 723', FALSE, 'regular', $1, $2) RETURNING id",
            &[&alice_uid, &ch_id],
        )
        .await
        .unwrap()
        .get(0);
    let meet_id: i64 = owner
        .query_one(
            "INSERT INTO meetings (title, owner_user_id) VALUES ('Meet 723', $1) RETURNING id",
            &[&alice_uid],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "INSERT INTO meeting_participants (meeting_id, user_id, identity, role, joined_at)
             VALUES ($1, $2, $3, 'host', now())",
            &[&meet_id, &alice_uid, &format!("u-{alice_uid}")],
        )
        .await
        .unwrap();
    let meet_bound_space: i64 = owner
        .query_one(
            "INSERT INTO drive_spaces (name, is_personal, classification, owner_user_id, meeting_id)
             VALUES ('Meet Bound 723', FALSE, 'regular', $1, $2) RETURNING id",
            &[&alice_uid, &meet_id],
        )
        .await
        .unwrap()
        .get(0);

    let (s3_addr, _) = spawn_agent_mock_s3(std::collections::HashMap::new()).await;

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
        .env("INTERNAL_API_KEY", common::TEST_INTERNAL_KEY)
        .env("S3_ENDPOINT", format!("http://{s3_addr}"))
        .env("S3_BUCKET", "mailblobs")
        .env("S3_ACCESS_KEY", "test-access")
        .env("S3_SECRET_KEY", "test-secret");

    let mut proc = common::OwnedChild::spawn(&mut cmd);
    common::wait_notify(&notify_sock, &mut proc, "READY=1", Duration::from_secs(20));

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client");
    let base = format!("http://{http_addr}");

    clear_rate_limits(&owner).await;

    let (alice_jwt, alice_read_sja, _) = login_and_mint_grant(
        &client,
        &base,
        &alice_email,
        password,
        "Alice ReadOnly 723",
        &["mail:read", "calendar:read", "drive:read"],
        false,
    )
    .await;
    let (alice_write_sja, alice_write_grant_id) = mint_grant_with_jwt(
        &client,
        &base,
        &alice_jwt,
        password,
        "Alice WriteLocal 723",
        &[
            "mail:read",
            "mail:write_local",
            "calendar:read",
            "calendar:write_local",
            "drive:read",
            "drive:write_local",
        ],
        false,
    )
    .await;
    let (alice_delegated_sja, alice_delegated_grant_id) = mint_grant_with_jwt(
        &client,
        &base,
        &alice_jwt,
        password,
        "Alice Delegated 723",
        &["mail:read", "mail:write_local"],
        true,
    )
    .await;

    // 1. Read-only grant denied (403) on all write_local endpoints.
    for (path, body) in [
        ("/api/v1/agent/mail/drafts", json!({"subject": "Nope"})),
        (
            "/api/v1/agent/mail/organize",
            json!({"messageIds": [inbox_msg_id.to_string()], "markRead": true}),
        ),
        (
            "/api/v1/agent/calendar/events",
            json!({
                "action": "create",
                "title": "Nope",
                "start": "2026-12-05T10:00:00Z",
                "end": "2026-12-05T11:00:00Z"
            }),
        ),
        (
            "/api/v1/agent/drive/drafts",
            json!({"spaceId": reg_space, "name": "nope.txt", "content": "hi"}),
        ),
    ] {
        let resp = client
            .post(format!("{base}{path}"))
            .header("authorization", format!("Bearer {alice_read_sja}"))
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 403, "read-only grant should fail on {path}");
    }

    // 2. MCP tools/list exposes write_local tools with accurate non-destructive annotations.
    let mcp_list: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {alice_write_sja}"))
        .header("content-type", "application/json")
        .body(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}).to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mcp_tools = mcp_list["result"]["tools"].as_array().unwrap();
    for expected in [
        "mail_upsert_draft",
        "mail_organize",
        "calendar_propose_mutate",
        "drive_write_draft",
    ] {
        let t = mcp_tools
            .iter()
            .find(|t| t["name"] == expected)
            .unwrap_or_else(|| panic!("missing MCP tool {expected}"));
        assert_eq!(t["annotations"]["readOnlyHint"], false);
        assert_eq!(t["annotations"]["destructiveHint"], false);
        assert_eq!(t["annotations"]["openWorldHint"], false);
    }

    // 3. mail_upsert_draft create (REST) + update (MCP) + delegated mailbox check + mailbox_audit_log attribution.
    let draft_resp = client
        .post(format!("{base}/api/v1/agent/mail/drafts"))
        .header("authorization", format!("Bearer {alice_write_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "to": [{"name": "Bob", "email": bob_email}],
                "subject": "Agent Draft 723",
                "bodyText": "AGENT_DRAFT_BODY_SECRET_723_V1"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(draft_resp.status(), 200);
    let draft_json: Value = draft_resp.json().await.unwrap();
    assert_eq!(draft_json["created"], true);
    let draft_id_str = draft_json["draftId"].as_str().unwrap().to_owned();
    let draft_id: i64 = draft_id_str.parse().unwrap();

    let draft_mcp_update: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {alice_write_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "mail_upsert_draft",
                    "arguments": {
                        "draft_id": draft_id_str,
                        "in_reply_to": inbox_msg_id.to_string(),
                        "subject": "Agent Draft 723 Updated",
                        "body_text": "AGENT_DRAFT_BODY_SECRET_723_V2"
                    }
                }
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(draft_mcp_update["result"]["isError"], false);

    // A text edit preserves the parent selected through MCP. An explicit
    // empty reference detaches the draft and restores its original thread.
    for (change, expected_thread) in [
        (
            json!({"draftId": draft_id_str, "subject": "Still a reply"}),
            json!(format!("th723-in-{nonce}")),
        ),
        (
            json!({"draftId": draft_id_str, "inReplyTo": ""}),
            draft_json["threadId"].clone(),
        ),
    ] {
        let edited = client
            .post(format!("{base}/api/v1/agent/mail/drafts"))
            .header("authorization", format!("Bearer {alice_write_sja}"))
            .header("content-type", "application/json")
            .body(change.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(edited.status(), 200);
        assert_eq!(
            edited.json::<Value>().await.unwrap()["threadId"],
            expected_thread
        );
    }

    // Delegated mailbox: denied without allow_delegated_mailboxes, allowed with it.
    let deleg_denied = client
        .post(format!("{base}/api/v1/agent/mail/drafts"))
        .header("authorization", format!("Bearer {alice_write_sja}"))
        .header("content-type", "application/json")
        .body(json!({"mailboxId": bob_mb, "subject": "Shared", "bodyText": "no"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(deleg_denied.status(), 403);

    let deleg_ok = client
        .post(format!("{base}/api/v1/agent/mail/drafts"))
        .header("authorization", format!("Bearer {alice_delegated_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({"mailboxId": bob_mb, "subject": "Shared Ok", "bodyText": "Delegated"})
                .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(deleg_ok.status(), 200);
    let deleg_draft_id: i64 = deleg_ok.json::<Value>().await.unwrap()["draftId"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let alice_draft_audit_grant: String = owner
        .query_one(
            "SELECT details->>'agent_grant_id' FROM mailbox_audit_log
              WHERE mailbox_id = $1 AND message_id = $2 ORDER BY id DESC LIMIT 1",
            &[&alice_mb, &draft_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(alice_draft_audit_grant, alice_write_grant_id);

    let deleg_audit_grant: String = owner
        .query_one(
            "SELECT details->>'agent_grant_id' FROM mailbox_audit_log
              WHERE mailbox_id = $1 AND message_id = $2 ORDER BY id DESC LIMIT 1",
            &[&bob_mb, &deleg_draft_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(deleg_audit_grant, alice_delegated_grant_id);

    // 4. mail_organize: clean organize succeeds + attributes mailbox_audit_log; rejects Trash, Spam, Quarantined.
    let snooze_until: String = owner
        .query_one(
            "SELECT to_char((now() + interval '1 day') AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let org_ok = client
        .post(format!("{base}/api/v1/agent/mail/organize"))
        .header("authorization", format!("Bearer {alice_write_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "messageIds": [inbox_msg_id.to_string()],
                "markRead": true,
                "flagged": true,
                "addTags": ["Work723"],
                "archive": true,
                "snoozeUntil": snooze_until
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(org_ok.status(), 200);

    let org_audit_grant: String = owner
        .query_one(
            "SELECT details->>'agent_grant_id' FROM mailbox_audit_log
              WHERE mailbox_id = $1 AND details->>'operation' = 'agent_mail_organize'
              ORDER BY id DESC LIMIT 1",
            &[&alice_mb],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(org_audit_grant, alice_write_grant_id);

    for bad_org in [
        json!({"messageIds": [inbox_msg_id.to_string()], "moveToFolder": "Trash"}),
        json!({"messageIds": [inbox_msg_id.to_string()], "addTags": ["Spam"]}),
        json!({"messageIds": [inbox_msg_id.to_string()], "removeTags": ["Quarantined"]}),
        json!({"messageIds": [spam_msg_id.to_string()], "markRead": true}),
        json!({"messageIds": [quar_msg_id.to_string()], "markRead": true}),
    ] {
        let r = client
            .post(format!("{base}/api/v1/agent/mail/organize"))
            .header("authorization", format!("Bearer {alice_write_sja}"))
            .header("content-type", "application/json")
            .body(bad_org.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 403, "expected 403 for {bad_org}");
    }

    // 5. calendar_propose_mutate: create & update own non-attendee event; reject attendees/existing-attendee/delete/shared.
    let cal_create = client
        .post(format!("{base}/api/v1/agent/calendar/events"))
        .header("authorization", format!("Bearer {alice_write_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "action": "create",
                "title": "Solo Event Secret 723",
                "start": "2026-12-06T09:00:00Z",
                "end": "2026-12-06T10:00:00Z"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(cal_create.status(), 200);
    let own_ev_id = cal_create.json::<Value>().await.unwrap()["eventId"]
        .as_str()
        .unwrap()
        .to_owned();

    let cal_update = client
        .post(format!("{base}/api/v1/agent/calendar/events"))
        .header("authorization", format!("Bearer {alice_write_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "action": "update",
                "eventId": own_ev_id,
                "title": "Solo Event Secret 723 v2"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(cal_update.status(), 200);

    let cal_audit_rows: i64 = owner
        .query_one(
            "SELECT count(*)::bigint FROM mailbox_audit_log
              WHERE mailbox_id = $1
                AND action = 'calendar_event_write_local'
                AND details->>'operation' IN ('agent_calendar_create', 'agent_calendar_update')
                AND details->>'agent_grant_id' = $2",
            &[&alice_mb, &alice_write_grant_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        cal_audit_rows, 2,
        "calendar write_local create + update must write mailbox_audit_log with agent_grant_id"
    );

    for bad_cal in [
        json!({
            "action": "create",
            "title": "Smuggled Invite",
            "start": "2026-12-06T12:00:00Z",
            "end": "2026-12-06T13:00:00Z",
            "attendees": [{"email": bob_email}]
        }),
        json!({
            "action": "update",
            "eventId": existing_att_ev.to_string(),
            "title": "Tamper Attendee Event"
        }),
        json!({
            "action": "delete",
            "eventId": own_ev_id
        }),
        json!({
            "action": "create",
            "mailboxId": bob_mb,
            "title": "Cross Mailbox",
            "start": "2026-12-06T14:00:00Z",
            "end": "2026-12-06T15:00:00Z"
        }),
    ] {
        let r = client
            .post(format!("{base}/api/v1/agent/calendar/events"))
            .header("authorization", format!("Bearer {alice_write_sja}"))
            .header("content-type", "application/json")
            .body(bad_cal.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 403, "expected 403 for {bad_cal}");
    }

    // 6. drive_write_draft: create & update in regular space, verify round-trip read, intact audit chain, excluded spaces.
    let drive_create = client
        .post(format!("{base}/api/v1/agent/drive/drafts"))
        .header("authorization", format!("Bearer {alice_write_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "spaceId": reg_space,
                "name": "agent-draft-723.md",
                "contentType": "text/markdown",
                "content": "AGENT_DRIVE_DRAFT_SECRET_723_V1"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(drive_create.status(), 200);
    let dc_json: Value = drive_create.json().await.unwrap();
    assert_eq!(dc_json["created"], true);
    let draft_node_id = dc_json["nodeId"].as_str().unwrap().to_owned();
    let v1_head = dc_json["headVersionId"].as_str().unwrap().to_owned();

    let drive_update = client
        .post(format!("{base}/api/v1/agent/drive/drafts"))
        .header("authorization", format!("Bearer {alice_write_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "nodeId": draft_node_id,
                "baseVersionId": v1_head,
                "content": "AGENT_DRIVE_DRAFT_SECRET_723_V2"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(drive_update.status(), 200);
    let du_json: Value = drive_update.json().await.unwrap();
    assert_eq!(du_json["created"], false);
    assert_eq!(du_json["conflict"], false);

    let read_back: Value = client
        .get(format!(
            "{base}/api/v1/agent/drive/files/{draft_node_id}/text"
        ))
        .header("authorization", format!("Bearer {alice_write_sja}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(read_back["body"]["content"]
        .as_str()
        .unwrap()
        .contains("AGENT_DRIVE_DRAFT_SECRET_723_V2"));

    let drive_audit_grant: String = owner
        .query_one(
            "SELECT after_state->>'agent_grant_id' FROM drive_audit_log
              WHERE space_id = $1 ORDER BY id DESC LIMIT 1",
            &[&reg_space],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(drive_audit_grant, alice_write_grant_id);

    for bad_space in [sec_space, gxp_space, chat_bound_space, meet_bound_space] {
        let r = client
            .post(format!("{base}/api/v1/agent/drive/drafts"))
            .header("authorization", format!("Bearer {alice_write_sja}"))
            .header("content-type", "application/json")
            .body(
                json!({
                    "spaceId": bad_space,
                    "name": "blocked.txt",
                    "content": "should fail"
                })
                .to_string(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 403, "space {bad_space} must be excluded");
    }

    let bad_ext = client
        .post(format!("{base}/api/v1/agent/drive/drafts"))
        .header("authorization", format!("Bearer {alice_write_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "spaceId": reg_space,
                "name": "evil.sh",
                "content": "#!/bin/sh\nid"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(bad_ext.status(), 400);

    // 7. Pooled GUC isolation: run non-agent human HTTP Drive action immediately on the same pool;
    // resulting drive_audit_log row MUST NOT inherit agent_grant_id, and chain must remain valid=TRUE!
    let trash_resp = client
        .post(format!("{base}/api/drive/nodes/{draft_node_id}/trash"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .header("sec-fetch-site", "same-origin")
        .send()
        .await
        .unwrap();
    assert!(
        trash_resp.status().is_success(),
        "human trash failed: {}",
        trash_resp.status()
    );
    let latest_has_grant: bool = owner
        .query_one(
            "SELECT after_state ? 'agent_grant_id' FROM drive_audit_log
              WHERE space_id = $1 ORDER BY id DESC LIMIT 1",
            &[&reg_space],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        !latest_has_grant,
        "pooled non-agent transaction inherited stale app.current_agent_grant_id!"
    );
    let chain_valid: bool = owner
        .query_one(
            "SELECT bool_and(valid) FROM public.verify_drive_audit_chain($1)",
            &[&reg_space],
        )
        .await
        .unwrap()
        .get(0);
    assert!(chain_valid, "drive_audit_log chain broken");

    // 8. Metadata-only agent_audit_log recorded every write_local call without leaking bodies.
    let audit_resp: Value = client
        .get(format!("{base}/api/v1/agent/audit?limit=100"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let audit_dump = audit_resp.to_string();
    for secret in [
        "AGENT_DRAFT_BODY_SECRET_723",
        "AGENT_DRIVE_DRAFT_SECRET_723",
        "Solo Event Secret 723",
    ] {
        assert!(!audit_dump.contains(secret), "audit leaked {secret}");
    }
    let tools_seen: Vec<&str> = audit_resp["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["toolOrAction"].as_str())
        .collect();
    for expected in [
        "mail_upsert_draft",
        "mail_organize",
        "calendar_propose_mutate",
        "drive_write_draft",
    ] {
        assert!(
            tools_seen.contains(&expected),
            "missing {expected} in audit log: {tools_seen:?}"
        );
    }

    let finish_result = proc.finish_checked(&notify_sock).await;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = FALSE WHERE key IN ('feature.agent_access', 'feature.drive_compliance', 'feature.chat')",
            &[],
        )
        .await
        .unwrap();
    finish_result.expect("test host must stop cleanly");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_pending_action_confirmation_flow_724() {
    let _agent_guard = common::AGENT_E2E_LOCK.lock().await;
    let owner_dsn = common::test_db_dsn();
    let app_dsn = common::app_db_dsn();
    let worker_dsn = common::worker_db_dsn();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();

    let alice_email = format!("agent724-alice-{nonce}@example.test");
    let bob_email = format!("agent724-bob-{nonce}@example.test");
    let password = "AgentPassword123!";
    let alice_uid = common::seed_test_user(&owner_dsn, &alice_email, password).await;
    let bob_uid = common::seed_test_user(&owner_dsn, &bob_email, password).await;

    let owner = db_connect(&owner_dsn).await;
    let worker = db_connect(&worker_dsn).await;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = TRUE WHERE key = 'feature.agent_access'",
            &[],
        )
        .await
        .unwrap();

    let alice_mb: i64 = owner
        .query_one(
            "SELECT id FROM mailboxes WHERE user_id = $1 AND is_primary = TRUE",
            &[&alice_uid],
        )
        .await
        .unwrap()
        .get(0);
    let _bob_mb: i64 = owner
        .query_one(
            "SELECT id FROM mailboxes WHERE user_id = $1 AND is_primary = TRUE",
            &[&bob_uid],
        )
        .await
        .unwrap()
        .get(0);

    let inbox_tag: i64 = owner
        .query_one(
            "SELECT id FROM tags WHERE mailbox_id = $1 AND name = 'Inbox' AND exclusive_group = 'location'",
            &[&alice_mb],
        )
        .await
        .unwrap()
        .get(0);
    let spam_tag: i64 = owner
        .query_one(
            "SELECT id FROM tags WHERE mailbox_id = $1 AND name = 'Spam' AND exclusive_group = 'location'",
            &[&alice_mb],
        )
        .await
        .unwrap()
        .get(0);

    let inbox_msg_row = owner
        .query_one(
            "INSERT INTO messages (mailbox_id, folder_id, message_id, subject, from_addr, body_text, thread_id, raw_ref, size_bytes, received_at)
             VALUES ($1, $2, $3, 'Trash Me 724', $4, 'Clean', $5, 'raw', 64, now())
             RETURNING id, received_at::text",
            &[
                &alice_mb,
                &inbox_tag,
                &format!("<in724-{nonce}@example.test>"),
                &bob_email,
                &format!("th724-in-{nonce}"),
            ],
        )
        .await
        .unwrap();
    let inbox_msg_id: i64 = inbox_msg_row.get(0);
    let inbox_rec: String = inbox_msg_row.get(1);
    owner
        .execute(
            "INSERT INTO message_tags (message_id, received_at, tag_id, added_by, is_primary)
             VALUES ($1, $2::text::timestamptz, $3, 'delivery', TRUE)",
            &[&inbox_msg_id, &inbox_rec, &inbox_tag],
        )
        .await
        .unwrap();

    let reject_msg_row = owner
        .query_one(
            "INSERT INTO messages (mailbox_id, folder_id, message_id, subject, from_addr, body_text, thread_id, raw_ref, size_bytes, received_at)
             VALUES ($1, $2, $3, 'Keep Me 724', $4, 'Keep', $5, 'raw', 64, now())
             RETURNING id, received_at::text",
            &[
                &alice_mb,
                &inbox_tag,
                &format!("<keep724-{nonce}@example.test>"),
                &bob_email,
                &format!("th724-keep-{nonce}"),
            ],
        )
        .await
        .unwrap();
    let reject_msg_id: i64 = reject_msg_row.get(0);
    let reject_rec: String = reject_msg_row.get(1);
    owner
        .execute(
            "INSERT INTO message_tags (message_id, received_at, tag_id, added_by, is_primary)
             VALUES ($1, $2::text::timestamptz, $3, 'delivery', TRUE)",
            &[&reject_msg_id, &reject_rec, &inbox_tag],
        )
        .await
        .unwrap();

    let spam_row = owner
        .query_one(
            "INSERT INTO messages (mailbox_id, folder_id, message_id, subject, from_addr, body_text, thread_id, raw_ref, size_bytes, received_at)
             VALUES ($1, $2, $3, 'Spam 724', $4, 'Spam', $5, 'raw', 64, now())
             RETURNING id, received_at::text",
            &[
                &alice_mb,
                &spam_tag,
                &format!("<spam724-{nonce}@example.test>"),
                &bob_email,
                &format!("th724-sp-{nonce}"),
            ],
        )
        .await
        .unwrap();
    let spam_msg_id: i64 = spam_row.get(0);
    let spam_rec: String = spam_row.get(1);
    owner
        .execute(
            "INSERT INTO message_tags (message_id, received_at, tag_id, added_by, is_primary)
             VALUES ($1, $2::text::timestamptz, $3, 'rule', TRUE)",
            &[&spam_msg_id, &spam_rec, &spam_tag],
        )
        .await
        .unwrap();

    if owner
        .query_opt(
            "SELECT id FROM calendars WHERE mailbox_id = $1 AND is_default = TRUE LIMIT 1",
            &[&alice_mb],
        )
        .await
        .unwrap()
        .is_none()
    {
        owner
            .execute(
                "INSERT INTO calendars (mailbox_id, name, is_default) VALUES ($1, 'Primary', TRUE)",
                &[&alice_mb],
            )
            .await
            .unwrap();
    }

    let (uploads, mut invitations) = tokio::sync::mpsc::unbounded_channel();
    let (s3_addr, _) = agent_bucket(std::collections::HashMap::new(), Some(uploads)).await;

    // The same operator policy applies to Alice's Agent token and human confirmation.
    // The committed MMDB resolves the fixture client at 203.0.113.5 to US.
    let original_ca: bool = owner
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.conditional_access'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let geo_policies: Vec<i64> = owner
        .query(
            r#"INSERT INTO conditional_access_policies(priority, name, state, scope_type, scope_target, conditions, actions)
               VALUES (-680, 'agent724 allow US', 'on', 'user', $1, '{"country_in":["US"]}', '{"action":"allow"}'),
                      (-679, 'agent724 require US', 'on', 'user', $1, '{}', '{"action":"block"}')
               RETURNING id"#,
            &[&alice_uid.to_string()],
        )
        .await.unwrap().iter().map(|row| row.get(0)).collect();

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
        .env("GATEWAY_TRUSTED_PROXIES", "127.0.0.1/32")
        .env(
            "GEOIP_DB_PATH",
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../tests/conformance/authzgates/us.mmdb"),
        )
        .env("GATEWAY_LISTEN", http_addr.to_string())
        .env("LISTEN_ADDR", "0.0.0.0:1")
        .env("JWT_SECRET", JWT_SECRET)
        .env("JWT_SIGNING_ALG", "ES256")
        .env("DB_ENCRYPTION_KEY", common::TEST_DB_ENC_KEY)
        .env("INTERNAL_API_KEY", common::TEST_INTERNAL_KEY)
        .env("S3_ENDPOINT", format!("http://{s3_addr}"))
        .env("S3_BUCKET", "mailblobs")
        .env("S3_ACCESS_KEY", "test-access")
        .env("S3_SECRET_KEY", "test-secret");

    let mut proc = common::OwnedChild::spawn(&mut cmd);
    common::wait_notify(&notify_sock, &mut proc, "READY=1", Duration::from_secs(20));

    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert("x-forwarded-for", "203.0.113.5".parse().unwrap());
    let client = reqwest::Client::builder()
        .default_headers(headers)
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client");
    let base = format!("http://{http_addr}");

    clear_rate_limits(&owner).await;

    let (alice_jwt, alice_act_sja, alice_act_grant_id) = login_and_mint_grant(
        &client,
        &base,
        &alice_email,
        password,
        "Alice Act 724",
        &[
            "mail:read",
            "mail:write_local",
            "mail:act",
            "calendar:read",
            "calendar:write_local",
            "calendar:act",
        ],
        false,
    )
    .await;
    let (second_grant_token, _) = mint_grant_with_jwt(
        &client,
        &base,
        &alice_jwt,
        password,
        "Alice Other Grant",
        &["mail:act"],
        false,
    )
    .await;
    let (bob_jwt, _, _) = login_and_mint_grant(
        &client,
        &base,
        &bob_email,
        password,
        "Bob ReadOnly 724",
        &["mail:read"],
        false,
    )
    .await;

    owner
        .execute(
            "UPDATE feature_toggles SET enabled = TRUE WHERE key = 'feature.conditional_access'",
            &[],
        )
        .await
        .unwrap();

    let before_stage = crate::common::operation_receipts(&owner).await.unwrap();
    // 1. MCP mail_send stages PendingAgentAction and returns -32042 URL-mode elicitation.
    let mcp_send: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {alice_act_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "jsonrpc": "2.0",
                "id": 42,
                "method": "tools/call",
                "params": {
                    "name": "mail_send",
                    "arguments": {
                        "to": [{"email": bob_email, "name": "Bob"}],
                        "subject": format!("Agent Send 724 {nonce}"),
                        "body_text": "Confirmed body 724"
                    }
                }
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mcp_send["error"]["code"], -32042, "{mcp_send}");
    let action_id = mcp_send["error"]["data"]["action_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let confirm_url = mcp_send["error"]["data"]["confirm_url"].as_str().unwrap();
    assert!(confirm_url.ends_with(&format!("/agent/confirm/{action_id}")));
    assert_eq!(mcp_send["error"]["data"]["elicitations"][0]["mode"], "url");

    // 2. Agent token rejected on /api/v1/agent/confirm/{actionId}; foreign Bob gets 404.
    let agent_confirm_get = client
        .get(format!("{base}/api/v1/agent/confirm/{action_id}"))
        .header("authorization", format!("Bearer {alice_act_sja}"))
        .send()
        .await
        .unwrap();
    assert!(
        agent_confirm_get.status() == 401 || agent_confirm_get.status() == 403,
        "agent token must not access confirm GET: {}",
        agent_confirm_get.status()
    );
    let agent_confirm_post = client
        .post(format!("{base}/api/v1/agent/confirm/{action_id}"))
        .header("authorization", format!("Bearer {alice_act_sja}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({"decision": "approve"}).to_string())
        .send()
        .await
        .unwrap();
    assert!(
        agent_confirm_post.status() == 401 || agent_confirm_post.status() == 403,
        "agent token must not approve: {}",
        agent_confirm_post.status()
    );
    let bob_confirm_get = client
        .get(format!("{base}/api/v1/agent/confirm/{action_id}"))
        .header("authorization", format!("Bearer {bob_jwt}"))
        .send()
        .await
        .unwrap();
    assert_eq!(bob_confirm_get.status(), 404);

    // Invalid decisions must leave the action pending for its owner.
    for decision in [
        r#"["approve",null]"#,
        r#"{"decision":"approve","Reason":"unexpected"}"#,
        r#"{"decision":"approve","decision":"reject"}"#,
    ] {
        assert_invalid_agent_json(
            client
                .post(format!("{base}/api/v1/agent/confirm/{action_id}"))
                .bearer_auth(&alice_jwt),
            decision.as_bytes(),
        )
        .await;
    }

    // 3. Agent polls status via REST GET /api/v1/agent/actions/{actionId} -> pending.
    let poll_pending: Value = client
        .get(format!("{base}/api/v1/agent/actions/{action_id}"))
        .header("authorization", format!("Bearer {alice_act_sja}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(poll_pending["status"], "pending");

    // 4. Human Alice previews & concurrently attempts double-Approve (exactly one 200 executed, one 409 conflict).
    let preview_resp: Value = client
        .get(format!("{base}/api/v1/agent/confirm/{action_id}"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(preview_resp["toolName"], "mail_send");
    assert_eq!(preview_resp["status"], "pending");

    assert_eq!(
        crate::common::operation_receipts(&owner).await.unwrap(),
        before_stage
    );
    let req1 = client
        .post(format!("{base}/api/v1/agent/confirm/{action_id}"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({"decision": "approve"}).to_string())
        .send();
    let req2 = client
        .post(format!("{base}/api/v1/agent/confirm/{action_id}"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({"decision": "approve"}).to_string())
        .send();
    let (r1, r2) = tokio::join!(req1, req2);
    let (r1, r2) = (r1.unwrap(), r2.unwrap());
    let statuses = [r1.status().as_u16(), r2.status().as_u16()];
    assert!(
        statuses == [200, 409] || statuses == [409, 200],
        "expected one 200 and one 409, got {statuses:?}"
    );
    let win_resp = if r1.status() == 200 { r1 } else { r2 };
    let win_json: Value = win_resp.json().await.unwrap();
    assert_eq!(win_json["status"], "executed");
    let poll = |grant: &str| {
        client
            .get(format!("{base}/api/v1/agent/actions/{action_id}"))
            .bearer_auth(grant)
            .send()
    };
    let committed = poll(&alice_act_sja).await.unwrap();
    assert_eq!(committed.status(), 200);
    assert_eq!(
        committed.json::<Value>().await.unwrap()["status"],
        "executed"
    );
    assert_eq!(poll(&second_grant_token).await.unwrap().status(), 404);
    execution::assert_effects(&owner, &alice_act_grant_id).await;

    // Verify dual-layer audit attribution on mailbox_audit_log + agent_audit_log.
    let mb_audit_grant: String = owner
        .query_one(
            "SELECT details->>'agent_grant_id' FROM mailbox_audit_log
              WHERE mailbox_id = $1 AND details->>'operation' = 'agent_mail_send'
              ORDER BY id DESC LIMIT 1",
            &[&alice_mb],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(mb_audit_grant, alice_act_grant_id);

    // 5. Draft-swap protection: upsert draft -> stage mail_send -> modify draft -> approve fails cleanly.
    let draft_resp: Value = client
        .post(format!("{base}/api/v1/agent/mail/drafts"))
        .header("authorization", format!("Bearer {alice_act_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "to": [{"email": bob_email}],
                "subject": "Original Draft 724",
                "bodyText": "Approved content"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let draft_id = draft_resp["draftId"].as_str().unwrap().to_owned();

    let send_draft_stage = client
        .post(format!("{base}/api/v1/agent/mail/send"))
        .header("authorization", format!("Bearer {alice_act_sja}"))
        .header("content-type", "application/json")
        .body(json!({"draftId": draft_id}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(send_draft_stage.status(), 202);
    let send_draft_ticket: Value = send_draft_stage.json().await.unwrap();
    let draft_action_id = send_draft_ticket["actionId"].as_str().unwrap().to_owned();

    // Mutate draft after staging!
    let tamper_draft = client
        .post(format!("{base}/api/v1/agent/mail/drafts"))
        .header("authorization", format!("Bearer {alice_act_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "draftId": draft_id,
                "to": [{"email": bob_email}],
                "subject": "Original Draft 724",
                "bodyText": "Tampered malicious content"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(tamper_draft.status(), 200);

    let approve_tampered: Value = client
        .post(format!("{base}/api/v1/agent/confirm/{draft_action_id}"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({"decision": "approve"}).to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(approve_tampered["status"], "failed");
    assert!(approve_tampered["errorDetail"]
        .as_str()
        .unwrap_or("")
        .contains("draft_modified_after_staging"));

    // 6. mail_trash excludes Spam (403), stages Inbox message (202), executes on Approve, keeps on Reject.
    let spam_trash = client
        .post(format!("{base}/api/v1/agent/mail/trash"))
        .header("authorization", format!("Bearer {alice_act_sja}"))
        .header("content-type", "application/json")
        .body(json!({"messageIds": [spam_msg_id.to_string()]}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(spam_trash.status(), 403);

    let trash_stage = client
        .post(format!("{base}/api/v1/agent/mail/trash"))
        .header("authorization", format!("Bearer {alice_act_sja}"))
        .header("content-type", "application/json")
        .body(json!({"messageIds": [inbox_msg_id.to_string()]}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(trash_stage.status(), 202);
    let trash_ticket: Value = trash_stage.json().await.unwrap();
    let trash_action_id = trash_ticket["actionId"].as_str().unwrap();

    let trash_approve: Value = client
        .post(format!("{base}/api/v1/agent/confirm/{trash_action_id}"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({"decision": "approve"}).to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(trash_approve["status"], "executed");

    let reject_stage: Value = client
        .post(format!("{base}/api/v1/agent/mail/trash"))
        .header("authorization", format!("Bearer {alice_act_sja}"))
        .header("content-type", "application/json")
        .body(json!({"messageIds": [reject_msg_id.to_string()]}).to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let reject_action_id = reject_stage["actionId"].as_str().unwrap();
    let reject_done: Value = client
        .post(format!("{base}/api/v1/agent/confirm/{reject_action_id}"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({"decision": "reject", "reason": "no_thanks"}).to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reject_done["status"], "rejected");

    // 7. calendar:act create attendee meeting (202) -> approve -> cancel (202) -> approve.
    let calendar_times = owner
        .query_one(
            "SELECT to_char((now() + interval '2 days') AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),
                    to_char((now() + interval '2 days 1 hour') AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')",
            &[],
        )
        .await
        .unwrap();
    let calendar_start: String = calendar_times.get(0);
    let calendar_end: String = calendar_times.get(1);
    invitations::Flow {
        client: &client,
        base: &base,
        agent: &alice_act_sja,
        human: &alice_jwt,
        owner: &owner,
        mailbox: alice_mb,
        sender: &alice_email,
        recipient: &bob_email,
        uploads: &mut invitations,
    }
    .exercise(&calendar_start, &calendar_end)
    .await;

    // 8. 10-pending limit + ScheduleRunner expiry/30d purge retaining audit + grant revoke cascade cancel.
    let mut staged_ids = Vec::new();
    for i in 0..10 {
        let r = client
            .post(format!("{base}/api/v1/agent/mail/send"))
            .header("authorization", format!("Bearer {alice_act_sja}"))
            .header("content-type", "application/json")
            .body(
                json!({
                    "to": [{"email": bob_email}],
                    "subject": format!("Cap {i}"),
                    "bodyText": "Cap body"
                })
                .to_string(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 202, "staging #{i}");
        let v: Value = r.json().await.unwrap();
        staged_ids.push(v["actionId"].as_str().unwrap().to_owned());
    }
    let eleventh = client
        .post(format!("{base}/api/v1/agent/mail/send"))
        .header("authorization", format!("Bearer {alice_act_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({"to": [{"email": bob_email}], "subject": "Cap 11", "bodyText": "x"}).to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(eleventh.status(), 400);

    // Backdate one staged action past expires_at and run worker sweep -> moves to expired.
    let exp_id = &staged_ids[0];
    owner
        .execute(
            "UPDATE agent_pending_actions SET expires_at = now() - interval '1 minute' WHERE id = $1::text::uuid",
            &[exp_id],
        )
        .await
        .unwrap();
    let sweep_res: Value = serde_json::from_str(
        &worker
            .query_one(
                "SELECT public.expire_and_purge_agent_pending_actions()::text",
                &[],
            )
            .await
            .unwrap()
            .get::<_, String>(0),
    )
    .unwrap();
    assert!(sweep_res["expired"].as_i64().unwrap() >= 1);

    // Expired pending action MUST fail with 409 application/problem+json on confirm_decide.
    let exp_decide_id = &staged_ids[2];
    owner
        .execute(
            "UPDATE agent_pending_actions SET expires_at = now() - interval '1 minute' WHERE id = $1::text::uuid",
            &[exp_decide_id],
        )
        .await
        .unwrap();
    let exp_decide_resp = client
        .post(format!("{base}/api/v1/agent/confirm/{exp_decide_id}"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({"decision": "approve"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(exp_decide_resp.status(), 409);
    assert_eq!(
        exp_decide_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/problem+json")
    );
    let exp_prob: Value = exp_decide_resp.json().await.unwrap();
    assert_eq!(exp_prob["status"], 409);
    assert_eq!(
        exp_prob["instance"],
        format!("/api/v1/agent/confirm/{exp_decide_id}")
    );

    // Live app-entitlement revocation after staging MUST fail closed (403) on confirm_decide.
    let ent_stage_id = &staged_ids[3];
    owner
        .execute(
            "SELECT public.set_app_entitlement($1, 'mail', FALSE, $1)",
            &[&alice_uid],
        )
        .await
        .unwrap();
    let ent_denied = client
        .post(format!("{base}/api/v1/agent/confirm/{ent_stage_id}"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({"decision": "approve"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(
        ent_denied.status(),
        403,
        "revoking user mail entitlement after staging must fail closed on confirm_decide"
    );
    assert_eq!(
        ent_denied
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/problem+json")
    );
    let ent_status: String = owner
        .query_one(
            "SELECT status FROM agent_pending_actions WHERE id = $1::text::uuid",
            &[ent_stage_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(ent_status, "pending");
    assert_eq!(poll(&alice_act_sja).await.unwrap().status(), 404);
    owner
        .execute(
            "SELECT public.set_app_entitlement($1, 'mail', TRUE, $1)",
            &[&alice_uid],
        )
        .await
        .unwrap();

    // Revoking AgentGrant immediately cancels remaining open pending actions.
    let rev_resp = client
        .delete(format!("{base}/api/v1/agent/grants/{alice_act_grant_id}"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .header("sec-fetch-site", "same-origin")
        .send()
        .await
        .unwrap();
    assert_eq!(rev_resp.status(), 200);
    let open_after_revoke: i64 = owner
        .query_one(
            "SELECT count(*) FROM agent_pending_actions WHERE agent_grant_id = $1::text::uuid AND status = 'pending'",
            &[&alice_act_grant_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(open_after_revoke, 0);
    assert_eq!(poll(&alice_act_sja).await.unwrap().status(), 401);
    execution::assert_effects(&owner, &alice_act_grant_id).await;
    let cancelled_preview: Value = client
        .get(format!("{base}/api/v1/agent/confirm/{}", staged_ids[1]))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cancelled_preview["status"], "cancelled");
    assert_eq!(cancelled_preview["grantRevoked"], true);

    // Backdate decided_at > 30 days on rejected action and run sweep -> purged while audit survives.
    owner
        .execute(
            "UPDATE agent_pending_actions SET decided_at = now() - interval '31 days' WHERE id = $1::text::uuid",
            &[&reject_action_id],
        )
        .await
        .unwrap();
    worker
        .execute(
            "SELECT public.expire_and_purge_agent_pending_actions()",
            &[],
        )
        .await
        .unwrap();
    let purged_exists: bool = owner
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM agent_pending_actions WHERE id = $1::text::uuid)",
            &[&reject_action_id],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!purged_exists);
    let audit_retained: bool = owner
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM agent_audit_log WHERE confirmation_id = $1::text::uuid)",
            &[&reject_action_id],
        )
        .await
        .unwrap()
        .get(0);
    assert!(audit_retained);

    let finish_result = proc.finish_checked(&notify_sock).await;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = FALSE WHERE key = 'feature.agent_access'",
            &[],
        )
        .await
        .unwrap();
    owner
        .execute(
            "DELETE FROM conditional_access_policies WHERE id = ANY($1)",
            &[&geo_policies],
        )
        .await
        .unwrap();
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = $1 WHERE key = 'feature.conditional_access'",
            &[&original_ca],
        )
        .await
        .unwrap();
    finish_result.expect("test host must stop cleanly");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_drive_and_chat_act_confirmation_flow_725() {
    let _agent_guard = common::AGENT_E2E_LOCK.lock().await;
    let owner_dsn = common::test_db_dsn();
    let app_dsn = common::app_db_dsn();
    let worker_dsn = common::worker_db_dsn();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();

    let alice_email = format!("agent725-alice-{nonce}@example.test");
    let bob_email = format!("agent725-bob-{nonce}@example.test");
    let password = "AgentPassword123!";
    let alice_uid = common::seed_test_user(&owner_dsn, &alice_email, password).await;
    let bob_uid = common::seed_test_user(&owner_dsn, &bob_email, password).await;

    let owner = db_connect(&owner_dsn).await;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = TRUE WHERE key IN ('feature.agent_access', 'feature.drive', 'feature.drive_compliance', 'feature.chat', 'feature.federation')",
            &[],
        )
        .await
        .unwrap();

    // Seed Drive spaces: regular, drift, approval, secure, gxp, chat_bound, meet_bound.
    let reg_space: i64 = owner
        .query_one(
            "SELECT public.drive_space_create($1, $2, 'regular', FALSE)",
            &[&alice_uid, &format!("Regular 725 {nonce}")],
        )
        .await
        .unwrap()
        .get(0);
    let drift_space: i64 = owner
        .query_one(
            "SELECT public.drive_space_create($1, $2, 'regular', FALSE)",
            &[&alice_uid, &format!("Drift 725 {nonce}")],
        )
        .await
        .unwrap()
        .get(0);
    let approval_space: i64 = owner
        .query_one(
            "SELECT public.drive_space_create($1, $2, 'regular', FALSE, NULL, NULL, '{\"share\":\"approval\"}'::jsonb)",
            &[&alice_uid, &format!("Approval 725 {nonce}")],
        )
        .await
        .unwrap()
        .get(0);
    let sec_space: i64 = owner
        .query_one(
            "SELECT public.drive_space_create($1, $2, 'secure', FALSE)",
            &[&alice_uid, &format!("Secure 725 {nonce}")],
        )
        .await
        .unwrap()
        .get(0);
    let gxp_space: i64 = owner
        .query_one(
            "SELECT public.drive_space_create($1, $2, 'gxp', FALSE, 365, 'governance')",
            &[&alice_uid, &format!("GxP 725 {nonce}")],
        )
        .await
        .unwrap()
        .get(0);

    let reg_node: i64 = owner
        .query_one(
            "SELECT public.drive_node_create($1, $2, NULL, 'file', 'trash-me-725.txt', 'text/plain')",
            &[&alice_uid, &reg_space],
        )
        .await
        .unwrap()
        .get(0);
    let drift_node: i64 = owner
        .query_one(
            "SELECT public.drive_node_create($1, $2, NULL, 'file', 'drift-725.txt', 'text/plain')",
            &[&alice_uid, &drift_space],
        )
        .await
        .unwrap()
        .get(0);
    let sec_node: i64 = owner
        .query_one(
            "SELECT public.drive_node_create($1, $2, NULL, 'file', 'sec-725.txt', 'text/plain')",
            &[&alice_uid, &sec_space],
        )
        .await
        .unwrap()
        .get(0);
    let gxp_node: i64 = owner
        .query_one(
            "SELECT public.drive_node_create($1, $2, NULL, 'file', 'gxp-725.txt', 'text/plain')",
            &[&alice_uid, &gxp_space],
        )
        .await
        .unwrap()
        .get(0);

    // Seed Chat channels: local, Federated DM, Federated room, archived.
    let ch_local: i64 = owner
        .query_one(
            "INSERT INTO chat_channels (kind, name, visibility, created_by)
             VALUES ('channel', $1, 'private', $2) RETURNING id",
            &[&format!("local-725-{nonce}"), &alice_uid],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "INSERT INTO chat_channel_members (channel_id, user_id, role) VALUES ($1, $2, 'owner')",
            &[&ch_local, &alice_uid],
        )
        .await
        .unwrap();

    let ch_fed_dm: i64 = owner
        .query_one(
            "INSERT INTO chat_channels (kind, visibility, created_by, federated_peer_domain, federated_remote_id, federated_local_key)
             VALUES ('dm', 'private', $1, 'bravo.test', 'peer@bravo.test', $2) RETURNING id",
            &[&alice_uid, &format!("dm-725-{nonce}")],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "INSERT INTO chat_channel_members (channel_id, user_id, role) VALUES ($1, $2, 'owner')",
            &[&ch_fed_dm, &alice_uid],
        )
        .await
        .unwrap();

    let ch_fed_room: i64 = owner
        .query_one(
            "INSERT INTO chat_channels (kind, name, visibility, created_by, federated_room_id, federated_peer_domain)
             VALUES ('channel', $1, 'private', $2, $3, 'hub.test') RETURNING id",
            &[
                &format!("fed-room-725-{nonce}"),
                &alice_uid,
                &format!("room-725-{nonce}"),
            ],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "INSERT INTO chat_channel_members (channel_id, user_id, role) VALUES ($1, $2, 'owner')",
            &[&ch_fed_room, &alice_uid],
        )
        .await
        .unwrap();

    let ch_archived: i64 = owner
        .query_one(
            "INSERT INTO chat_channels (kind, name, visibility, created_by, is_archived)
             VALUES ('channel', $1, 'private', $2, TRUE) RETURNING id",
            &[&format!("arch-725-{nonce}"), &alice_uid],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "INSERT INTO chat_channel_members (channel_id, user_id, role) VALUES ($1, $2, 'owner')",
            &[&ch_archived, &alice_uid],
        )
        .await
        .unwrap();

    // Chat-bound & meeting-bound spaces + chat_message_attachments immutable node.
    let chat_bound_space: i64 = owner
        .query_one(
            "INSERT INTO drive_spaces (name, is_personal, classification, owner_user_id, chat_channel_id)
             VALUES ($1, FALSE, 'regular', $2, $3) RETURNING id",
            &[&format!("ChatBound 725 {nonce}"), &alice_uid, &ch_local],
        )
        .await
        .unwrap()
        .get(0);
    let chat_bound_node: i64 = owner
        .query_one(
            "INSERT INTO drive_nodes (space_id, parent_id, kind, name, created_by)
             VALUES ($1, NULL, 'file', 'chat-bound-725.txt', $2) RETURNING id",
            &[&chat_bound_space, &alice_uid],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "INSERT INTO drive_files (node_id, space_id, content_type) VALUES ($1, $2, 'text/plain')",
            &[&chat_bound_node, &chat_bound_space],
        )
        .await
        .unwrap();

    let meet_id: i64 = owner
        .query_one(
            "INSERT INTO meetings (title, owner_user_id) VALUES ($1, $2) RETURNING id",
            &[&format!("Meet 725 {nonce}"), &alice_uid],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "INSERT INTO meeting_participants (meeting_id, user_id, identity, role, joined_at)
             VALUES ($1, $2, $3, 'host', now())",
            &[&meet_id, &alice_uid, &format!("u-{alice_uid}")],
        )
        .await
        .unwrap();
    let meet_bound_space: i64 = owner
        .query_one(
            "INSERT INTO drive_spaces (name, is_personal, classification, owner_user_id, meeting_id)
             VALUES ($1, FALSE, 'regular', $2, $3) RETURNING id",
            &[&format!("MeetBound 725 {nonce}"), &alice_uid, &meet_id],
        )
        .await
        .unwrap()
        .get(0);
    let meet_bound_node: i64 = owner
        .query_one(
            "INSERT INTO drive_nodes (space_id, parent_id, kind, name, created_by)
             VALUES ($1, NULL, 'file', 'meet-bound-725.txt', $2) RETURNING id",
            &[&meet_bound_space, &alice_uid],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "INSERT INTO drive_files (node_id, space_id, content_type) VALUES ($1, $2, 'text/plain')",
            &[&meet_bound_node, &meet_bound_space],
        )
        .await
        .unwrap();

    let chat_att_node: i64 = owner
        .query_one(
            "SELECT public.drive_node_create($1, $2, NULL, 'file', 'att-immutable-725.txt', 'text/plain')",
            &[&alice_uid, &reg_space],
        )
        .await
        .unwrap()
        .get(0);
    let ver_json: Value = serde_json::from_str(
        &owner
            .query_one(
                "SELECT public.drive_file_put_version($1, $2, repeat('c', 64), 0, 'text/plain', NULL, '[]'::jsonb, NULL, 'chat', NULL)::text",
                &[&alice_uid, &chat_att_node],
            )
            .await
            .unwrap()
            .get::<_, String>(0),
    )
    .unwrap();
    let chat_att_ver_id: i64 = ver_json["versionId"].as_i64().unwrap();
    let att_msg_json: Value = serde_json::from_str(
        &owner
            .query_one(
                "SELECT public.chat_message_send($1, $2, 'Attachment ref seed')::text",
                &[&alice_uid, &ch_local],
            )
            .await
            .unwrap()
            .get::<_, String>(0),
    )
    .unwrap();
    let att_msg_id: i64 = att_msg_json["messageId"].as_i64().unwrap();
    owner
        .execute(
            "INSERT INTO chat_message_attachments (channel_id, message_id, file_node_id, version_id, filename, content_type, size_bytes, ordinal)
             VALUES ($1, $2, $3, $4, 'att-immutable-725.txt', 'text/plain', 0, 0)",
            &[&ch_local, &att_msg_id, &chat_att_node, &chat_att_ver_id],
        )
        .await
        .unwrap();

    let (s3_addr, _) = spawn_agent_mock_s3(std::collections::HashMap::new()).await;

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
        .env("INTERNAL_API_KEY", common::TEST_INTERNAL_KEY)
        .env("S3_ENDPOINT", format!("http://{s3_addr}"))
        .env("S3_BUCKET", "mailblobs")
        .env("S3_ACCESS_KEY", "test-access")
        .env("S3_SECRET_KEY", "test-secret");

    let mut proc = common::OwnedChild::spawn(&mut cmd);
    common::wait_notify(&notify_sock, &mut proc, "READY=1", Duration::from_secs(20));

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client");
    let base = format!("http://{http_addr}");

    clear_rate_limits(&owner).await;

    let (alice_jwt, alice_act_sja, alice_act_grant_id) = login_and_mint_grant(
        &client,
        &base,
        &alice_email,
        password,
        "Alice Act 725",
        &[
            "drive:read",
            "drive:write_local",
            "drive:act",
            "chat:read",
            "chat:act",
        ],
        false,
    )
    .await;
    let (_, alice_ro_sja, _) = login_and_mint_grant(
        &client,
        &base,
        &alice_email,
        password,
        "Alice RO 725",
        &["drive:read", "chat:read"],
        false,
    )
    .await;
    let (_bob_jwt, _, _) = login_and_mint_grant(
        &client,
        &base,
        &bob_email,
        password,
        "Bob RO 725",
        &["drive:read"],
        false,
    )
    .await;

    // 1. Read-only token denied 403 on all *:act endpoints.
    for (path, body) in [
        (
            "/api/v1/agent/drive/share",
            json!({"spaceId": reg_space, "granteeEmail": bob_email, "role": "viewer"}),
        ),
        (
            "/api/v1/agent/drive/delete",
            json!({"nodeId": reg_node.to_string(), "permanent": false}),
        ),
        (
            "/api/v1/agent/chat/messages",
            json!({"action": "post", "channelId": ch_local.to_string(), "body": "denied"}),
        ),
    ] {
        let r = client
            .post(format!("{base}{path}"))
            .header("authorization", format!("Bearer {alice_ro_sja}"))
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 403, "expected 403 on {path}");
    }

    // 2. Hard exclusions at staging time: secure, gxp, chat_bound, meet_bound + chat attachment ref.
    for excl_sp in [sec_space, gxp_space, chat_bound_space, meet_bound_space] {
        let r = client
            .post(format!("{base}/api/v1/agent/drive/share"))
            .header("authorization", format!("Bearer {alice_act_sja}"))
            .header("content-type", "application/json")
            .body(
                json!({"spaceId": excl_sp, "granteeEmail": bob_email, "role": "viewer"})
                    .to_string(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 403, "excluded space {excl_sp} share");
    }
    for excl_nd in [
        sec_node,
        gxp_node,
        chat_bound_node,
        meet_bound_node,
        chat_att_node,
    ] {
        let r = client
            .post(format!("{base}/api/v1/agent/drive/delete"))
            .header("authorization", format!("Bearer {alice_act_sja}"))
            .header("content-type", "application/json")
            .body(json!({"nodeId": excl_nd.to_string(), "permanent": false}).to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 403, "excluded/protected node {excl_nd} delete");
    }

    // 3. drive_share direct grant via REST -> 202 confirmation_required -> human Approve -> executed + drive_audit_log.
    let share_resp = client
        .post(format!("{base}/api/v1/agent/drive/share"))
        .header("authorization", format!("Bearer {alice_act_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "spaceId": reg_space,
                "granteeEmail": bob_email,
                "role": "editor"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(share_resp.status(), 202);
    let share_ticket: Value = share_resp.json().await.unwrap();
    let share_action_id = share_ticket["actionId"].as_str().unwrap().to_owned();
    assert_eq!(share_ticket["toolName"], "drive_share");

    let share_approve = client
        .post(format!("{base}/api/v1/agent/confirm/{share_action_id}"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({"decision": "approve"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(share_approve.status(), 200);
    let share_dec: Value = share_approve.json().await.unwrap();
    assert_eq!(share_dec["status"], "executed", "{share_dec}");
    let bob_role: String = owner
        .query_one(
            "SELECT role FROM drive_space_members WHERE space_id = $1 AND user_id = $2",
            &[&reg_space, &bob_uid],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(bob_role, "editor");

    // 4. drive_share with org approval hold -> awaiting_org_approval.
    let app_stage: Value = client
        .post(format!("{base}/api/v1/agent/drive/share"))
        .header("authorization", format!("Bearer {alice_act_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "spaceId": approval_space,
                "granteeEmail": bob_email,
                "role": "viewer"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let app_action_id = app_stage["actionId"].as_str().unwrap();
    let app_dec: Value = client
        .post(format!("{base}/api/v1/agent/confirm/{app_action_id}"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({"decision": "approve"}).to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(app_dec["status"], "awaiting_org_approval", "{app_dec}");

    // 5. Reclassification drift fail-closed: stage share + delete on regular drift_space, reclassify to secure, approve both -> failed.
    let drift_share_stage: Value = client
        .post(format!("{base}/api/v1/agent/drive/share"))
        .header("authorization", format!("Bearer {alice_act_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({"spaceId": drift_space, "granteeUserId": bob_uid, "role": "viewer"}).to_string(),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let drift_del_stage: Value = client
        .post(format!("{base}/api/v1/agent/drive/delete"))
        .header("authorization", format!("Bearer {alice_act_sja}"))
        .header("content-type", "application/json")
        .body(json!({"nodeId": drift_node.to_string(), "permanent": false}).to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    owner
        .execute(
            "SELECT public.drive_space_set_classification($1, $2, 'secure')",
            &[&alice_uid, &drift_space],
        )
        .await
        .unwrap();

    for aid in [
        drift_share_stage["actionId"].as_str().unwrap(),
        drift_del_stage["actionId"].as_str().unwrap(),
    ] {
        let dec: Value = client
            .post(format!("{base}/api/v1/agent/confirm/{aid}"))
            .header("authorization", format!("Bearer {alice_jwt}"))
            .header("content-type", "application/json")
            .header("sec-fetch-site", "same-origin")
            .body(json!({"decision": "approve"}).to_string())
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(dec["status"], "failed", "{dec}");
    }
    let drift_member_ct: i64 = owner
        .query_one(
            "SELECT count(*) FROM drive_space_members WHERE space_id = $1 AND user_id = $2",
            &[&drift_space, &bob_uid],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(drift_member_ct, 0);

    // 6. MCP drive_delete -> -32042 elicitation -> approve -> trashed + drive_audit_log + verify_drive_audit_chain.
    let mcp_del: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {alice_act_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "jsonrpc": "2.0",
                "id": 7251,
                "method": "tools/call",
                "params": {
                    "name": "drive_delete",
                    "arguments": {
                        "node_id": reg_node.to_string(),
                        "permanent": false
                    }
                }
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mcp_del["error"]["code"], -32042, "{mcp_del}");
    let del_action_id = mcp_del["error"]["data"]["action_id"].as_str().unwrap();
    let del_dec: Value = client
        .post(format!("{base}/api/v1/agent/confirm/{del_action_id}"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({"decision": "approve"}).to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del_dec["status"], "executed", "{del_dec}");

    let drive_audit_ok: bool = owner
        .query_one(
            "SELECT (
                EXISTS (SELECT 1 FROM drive_audit_log WHERE space_id = $1 AND action = 'member.grant' AND after_state->>'agent_grant_id' = $2)
                AND EXISTS (SELECT 1 FROM drive_audit_log WHERE space_id = $1 AND action = 'node.trash' AND after_state->>'agent_grant_id' = $2)
                AND (SELECT bool_and(valid) FROM public.verify_drive_audit_chain($1))
            )",
            &[&reg_space, &alice_act_grant_id],
        )
        .await
        .unwrap()
        .get(0);
    assert!(drive_audit_ok);

    // 7. Chat *:act: Federated DM post (REST 202), Federated room post (MCP -32042), edit, delete -> verify_chat_audit_chain.
    let dm_stage_resp = client
        .post(format!("{base}/api/v1/agent/chat/messages"))
        .header("authorization", format!("Bearer {alice_act_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "action": "post",
                "channelId": ch_fed_dm.to_string(),
                "body": "Hello federated DM 725"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(dm_stage_resp.status(), 202);
    let dm_ticket: Value = dm_stage_resp.json().await.unwrap();
    let dm_action_id = dm_ticket["actionId"].as_str().unwrap();
    assert!(
        dm_ticket["summary"]
            .as_str()
            .unwrap()
            .contains("[EXTERNAL FEDERATED"),
        "expected external federated marker in summary: {dm_ticket}"
    );

    let dm_preview: Value = client
        .get(format!("{base}/api/v1/agent/confirm/{dm_action_id}"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dm_preview["payload"]["federated"], true);
    assert_eq!(dm_preview["payload"]["federatedPeerDomain"], "bravo.test");

    let dm_dec: Value = client
        .post(format!("{base}/api/v1/agent/confirm/{dm_action_id}"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({"decision": "approve"}).to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dm_dec["status"], "executed", "{dm_dec}");

    // Archived channel rejected 403 at staging.
    let arch_resp = client
        .post(format!("{base}/api/v1/agent/chat/messages"))
        .header("authorization", format!("Bearer {alice_act_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({"action": "post", "channelId": ch_archived.to_string(), "body": "no"})
                .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(arch_resp.status(), 403);

    // MCP Federated room post -> edit -> delete.
    let mcp_room_post: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {alice_act_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "jsonrpc": "2.0",
                "id": 7252,
                "method": "tools/call",
                "params": {
                    "name": "chat_post_message",
                    "arguments": {
                        "action": "post",
                        "channel_id": ch_fed_room.to_string(),
                        "body": "Initial room msg 725"
                    }
                }
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mcp_room_post["error"]["code"], -32042, "{mcp_room_post}");
    assert!(mcp_room_post["error"]["data"]["summary"]
        .as_str()
        .unwrap()
        .contains("[EXTERNAL FEDERATED"));
    let room_post_aid = mcp_room_post["error"]["data"]["action_id"]
        .as_str()
        .unwrap();
    let room_post_dec: Value = client
        .post(format!("{base}/api/v1/agent/confirm/{room_post_aid}"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({"decision": "approve"}).to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(room_post_dec["status"], "executed", "{room_post_dec}");
    let room_msg_id = room_post_dec["resultSummary"]["messageId"]
        .as_str()
        .unwrap()
        .to_owned();

    // Thread reply preserving parentMessageId across precheck -> stage -> approve -> chat_messages.parent_id
    let reply_stage: Value = client
        .post(format!("{base}/api/v1/agent/chat/messages"))
        .header("authorization", format!("Bearer {alice_act_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "action": "post",
                "channelId": ch_fed_room.to_string(),
                "parentMessageId": room_msg_id,
                "body": "Threaded reply msg 725"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let reply_aid = reply_stage["actionId"].as_str().unwrap();
    let reply_dec: Value = client
        .post(format!("{base}/api/v1/agent/confirm/{reply_aid}"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({"decision": "approve"}).to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reply_dec["status"], "executed", "{reply_dec}");
    let reply_msg_id: i64 = reply_dec["resultSummary"]["messageId"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let saved_parent_id: Option<i64> = owner
        .query_one(
            "SELECT parent_message_id FROM chat_messages WHERE id = $1",
            &[&reply_msg_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        saved_parent_id,
        Some(room_msg_id.parse::<i64>().unwrap()),
        "staged chat reply must preserve parentMessageId -> chat_messages.parent_message_id"
    );

    // Edit
    let edit_stage: Value = client
        .post(format!("{base}/api/v1/agent/chat/messages"))
        .header("authorization", format!("Bearer {alice_act_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "action": "edit",
                "messageId": room_msg_id,
                "body": "Edited room msg 725"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let edit_aid = edit_stage["actionId"].as_str().unwrap();
    let edit_dec: Value = client
        .post(format!("{base}/api/v1/agent/confirm/{edit_aid}"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({"decision": "approve"}).to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(edit_dec["status"], "executed", "{edit_dec}");

    // Delete
    let del_msg_stage: Value = client
        .post(format!("{base}/api/v1/agent/chat/messages"))
        .header("authorization", format!("Bearer {alice_act_sja}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "action": "delete",
                "messageId": room_msg_id
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let del_msg_aid = del_msg_stage["actionId"].as_str().unwrap();
    let del_msg_dec: Value = client
        .post(format!("{base}/api/v1/agent/confirm/{del_msg_aid}"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({"decision": "approve"}).to_string())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del_msg_dec["status"], "executed", "{del_msg_dec}");

    let chat_audit_ok: bool = owner
        .query_one(
            "SELECT (
                EXISTS (SELECT 1 FROM chat_audit_log WHERE channel_id = $1 AND action = 'message.send' AND after_state->>'agent_grant_id' = $3)
                AND EXISTS (SELECT 1 FROM chat_audit_log WHERE channel_id = $2 AND action = 'message.send' AND after_state->>'agent_grant_id' = $3)
                AND EXISTS (SELECT 1 FROM chat_audit_log WHERE channel_id = $2 AND action = 'message.edit' AND after_state->>'agent_grant_id' = $3)
                AND EXISTS (SELECT 1 FROM chat_audit_log WHERE channel_id = $2 AND action = 'message.delete' AND after_state->>'agent_grant_id' = $3)
                AND (SELECT bool_and(valid) FROM public.verify_chat_audit_chain($1))
                AND (SELECT bool_and(valid) FROM public.verify_chat_audit_chain($2))
            )",
            &[&ch_fed_dm, &ch_fed_room, &alice_act_grant_id],
        )
        .await
        .unwrap()
        .get(0);
    assert!(chat_audit_ok);
    execution::assert_effects(&owner, &alice_act_grant_id).await;

    let finish_result = proc.finish_checked(&notify_sock).await;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = FALSE WHERE key IN ('feature.agent_access', 'feature.drive', 'feature.drive_compliance', 'feature.chat', 'feature.federation')",
            &[],
        )
        .await
        .unwrap();
    finish_result.expect("test host must stop cleanly");
}

#[tokio::test]
async fn agent_pending_actions_list_and_session_capability_726() {
    let _agent_guard = common::AGENT_E2E_LOCK.lock().await;
    let owner_dsn = common::test_db_dsn();
    let app_dsn = common::app_db_dsn();
    let worker_dsn = common::worker_db_dsn();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();

    let alice_email = format!("agent726-alice-{nonce}@example.test");
    let bob_email = format!("agent726-bob-{nonce}@example.test");
    let password = "AgentPassword123!";
    let _alice_uid = common::seed_test_user(&owner_dsn, &alice_email, password).await;
    let _bob_uid = common::seed_test_user(&owner_dsn, &bob_email, password).await;

    let owner = db_connect(&owner_dsn).await;
    clear_rate_limits(&owner).await;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = FALSE WHERE key = 'feature.agent_access'",
            &[],
        )
        .await
        .unwrap();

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
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let base = format!("http://{http_addr}");

    let login_json = |email: &str| {
        let client = client.clone();
        let base = base.clone();
        let email = email.to_owned();
        let password = password.to_owned();
        async move {
            let resp = client
                .post(format!("{base}/auth/login"))
                .header("content-type", "application/json")
                .header("sec-fetch-site", "same-origin")
                .body(json!({ "email": email, "password": password }).to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
            resp.json::<Value>().await.unwrap()["access_token"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };

    let alice_jwt = login_json(&alice_email).await;
    let bob_jwt = login_json(&bob_email).await;

    // 1. Toggle OFF: /.well-known/jmap reports agent_access = false, GET /api/v1/agent/actions -> 403.
    let jmap_off: Value = client
        .get(format!("{base}/.well-known/jmap"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        jmap_off["effectiveCapabilities"]["features"]["agent_access"],
        json!(false)
    );
    let actions_off = client
        .get(format!("{base}/api/v1/agent/actions"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .send()
        .await
        .unwrap();
    assert_eq!(actions_off.status(), 403);

    // 2. Toggle ON: /.well-known/jmap reports agent_access = true.
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = TRUE WHERE key = 'feature.agent_access'",
            &[],
        )
        .await
        .unwrap();
    let jmap_on: Value = client
        .get(format!("{base}/.well-known/jmap"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        jmap_on["effectiveCapabilities"]["features"]["agent_access"],
        json!(true)
    );

    // Mint grants for Alice and Bob, stage actions for each.
    let (alice_sja, alice_grant_id) = mint_grant_with_jwt(
        &client,
        &base,
        &alice_jwt,
        password,
        "Alice UI Grant",
        &["mail:read", "mail:act"],
        false,
    )
    .await;
    let (bob_sja, _bob_grant_id) = mint_grant_with_jwt(
        &client,
        &base,
        &bob_jwt,
        password,
        "Bob UI Grant",
        &["mail:read", "mail:act"],
        false,
    )
    .await;

    // Agent token is rejected on human list endpoint GET /api/v1/agent/actions.
    let agent_list_rejected = client
        .get(format!("{base}/api/v1/agent/actions"))
        .header("authorization", format!("Bearer {alice_sja}"))
        .send()
        .await
        .unwrap();
    assert!(
        agent_list_rejected.status() == 401 || agent_list_rejected.status() == 403,
        "sja_ token must be rejected on human /api/v1/agent/actions"
    );

    let stage = |sja: &str, to_addr: &str, subj: &str| {
        let client = client.clone();
        let base = base.clone();
        let sja = sja.to_owned();
        let to_addr = to_addr.to_owned();
        let subj = subj.to_owned();
        async move {
            let r = client
                .post(format!("{base}/api/v1/agent/mail/send"))
                .header("authorization", format!("Bearer {sja}"))
                .header("content-type", "application/json")
                .body(
                    json!({
                        "to": [{"email": to_addr}],
                        "subject": subj,
                        "bodyText": "Body 726"
                    })
                    .to_string(),
                )
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 202);
            r.json::<Value>().await.unwrap()["actionId"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };

    let alice_action_1 = stage(&alice_sja, &bob_email, "Alice Pending 1").await;
    let alice_action_2 = stage(&alice_sja, &bob_email, "Alice Pending 2").await;
    let _bob_action = stage(&bob_sja, &alice_email, "Bob Pending").await;

    // Alice lists her open pending actions -> sees 2 (never Bob's).
    let list_1: Value = client
        .get(format!("{base}/api/v1/agent/actions?status=pending"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_1["pendingCount"], 2);
    let ids_1: Vec<&str> = list_1["actions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["actionId"].as_str().unwrap())
        .collect();
    assert!(ids_1.contains(&alice_action_1.as_str()));
    assert!(ids_1.contains(&alice_action_2.as_str()));
    assert_eq!(ids_1.len(), 2);

    // The last row is malformed. Neither endpoint can substitute an empty payload.
    let last = ids_1.last().unwrap();
    let payload: String = owner
        .query_one(
            "SELECT payload::text FROM public.agent_pending_actions WHERE id=$1::text::uuid",
            &[last],
        )
        .await
        .unwrap()
        .get(0);
    let set_payload =
        "UPDATE public.agent_pending_actions SET payload=$2::text::jsonb WHERE id=$1::text::uuid";
    owner.execute(set_payload, &[last, &"[]"]).await.unwrap();
    for path in [
        "actions?status=pending".to_owned(),
        format!("confirm/{last}"),
    ] {
        let failed = client
            .get(format!("{base}/api/v1/agent/{path}"))
            .bearer_auth(&alice_jwt)
            .send()
            .await
            .unwrap();
        assert_eq!(failed.status(), 503, "{path}");
        let error = failed.json::<Value>().await.unwrap();
        assert!(error.get("actions").is_none());
        assert!(error.get("payload").is_none());
    }
    owner.execute(set_payload, &[last, &payload]).await.unwrap();

    // Reject one action -> pendingCount drops to 1.
    let rej = client
        .post(format!("{base}/api/v1/agent/confirm/{alice_action_1}"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({"decision": "reject", "reason": "skip"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(rej.status(), 200);

    let list_2: Value = client
        .get(format!("{base}/api/v1/agent/actions?status=pending"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_2["pendingCount"], 1);
    assert_eq!(
        list_2["actions"].as_array().unwrap()[0]["actionId"],
        alice_action_2
    );

    // Revoking grant clears remaining open action -> pendingCount drops to 0.
    let rev = client
        .delete(format!("{base}/api/v1/agent/grants/{alice_grant_id}"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .header("sec-fetch-site", "same-origin")
        .send()
        .await
        .unwrap();
    assert_eq!(rev.status(), 200);

    let list_3: Value = client
        .get(format!("{base}/api/v1/agent/actions"))
        .header("authorization", format!("Bearer {alice_jwt}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_3["pendingCount"], 0);

    let finish_result = proc.finish_checked(&notify_sock).await;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = FALSE WHERE key = 'feature.agent_access'",
            &[],
        )
        .await
        .unwrap();
    finish_result.expect("test host must stop cleanly");
}
