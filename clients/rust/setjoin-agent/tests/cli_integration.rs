use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use tempfile::TempDir;
use tiny_http::{Header, Response, Server, StatusCode};

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_setjoin-agent")
}

#[derive(Clone, Debug)]
struct RecordedReq {
    method: String,
    url: String,
    headers: HashMap<String, String>,
    body: String,
}

struct MockServer {
    base_url: String,
    requests: Arc<Mutex<Vec<RecordedReq>>>,
    shutdown: Arc<Mutex<bool>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(&RecordedReq) -> (u16, Vec<(&'static str, String)>, String) + Send + Sync + 'static,
    {
        let server = Server::http("127.0.0.1:0").expect("bind mock http");
        let port = server.server_addr().to_ip().expect("ip").port();
        let base_url = format!("http://127.0.0.1:{port}");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let shutdown = Arc::new(Mutex::new(false));

        let reqs_clone = Arc::clone(&requests);
        let shut_clone = Arc::clone(&shutdown);
        let handler = Arc::new(handler);

        let handle = thread::spawn(move || {
            while !*shut_clone.lock().unwrap() {
                match server.recv_timeout(std::time::Duration::from_millis(50)) {
                    Ok(Some(mut req)) => {
                        let mut body = String::new();
                        let _ = req.as_reader().read_to_string(&mut body);
                        let mut headers = HashMap::new();
                        for h in req.headers() {
                            headers.insert(
                                h.field.as_str().as_str().to_ascii_lowercase(),
                                h.value.as_str().to_owned(),
                            );
                        }
                        let recorded = RecordedReq {
                            method: req.method().as_str().to_owned(),
                            url: req.url().to_owned(),
                            headers,
                            body,
                        };
                        reqs_clone.lock().unwrap().push(recorded.clone());
                        let (status, resp_headers, resp_body) = handler(&recorded);
                        let mut response =
                            Response::from_string(resp_body).with_status_code(StatusCode(status));
                        for (k, v) in resp_headers {
                            if let Ok(hdr) = Header::from_bytes(k.as_bytes(), v.as_bytes()) {
                                response.add_header(hdr);
                            }
                        }
                        let _ = req.respond(response);
                    }
                    Ok(None) => {}
                    Err(_) => break,
                }
            }
        });

        Self {
            base_url,
            requests,
            shutdown,
            handle: Some(handle),
        }
    }

    fn requests(&self) -> Vec<RecordedReq> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        *self.shutdown.lock().unwrap() = true;
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn login_with_personal_token_verifies_me_and_persists_session() {
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("session.json");

    let srv = MockServer::start(|req| {
        if req.method == "GET" && req.url == "/api/v1/agent/me" {
            let auth = req
                .headers
                .get("authorization")
                .cloned()
                .unwrap_or_default();
            if auth == "Bearer sja_test_secret_token" {
                return (
                    200,
                    vec![("Content-Type", "application/json".into())],
                    json!({
                        "userId": 42,
                        "grantId": "grant-1",
                        "clientId": "personal-cli",
                        "tokenKind": "personal",
                        "scopes": ["mail:read", "calendar:read"],
                        "allowDelegatedMailboxes": false
                    })
                    .to_string(),
                );
            }
            return (
                401,
                vec![("Content-Type", "application/json".into())],
                json!({"type":"unauthorized","status":401,"detail":"bad token"}).to_string(),
            );
        }
        (404, vec![], "not found".into())
    });

    // Invalid prefix must fail without writing config.
    let bad = Command::new(bin_path())
        .args([
            "login",
            "--server",
            &srv.base_url,
            "--token",
            "bad_prefix_token",
            "--config",
            cfg_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!bad.status.success(), "non-sja token must fail");
    assert!(!cfg_path.exists(), "failed login must not write session");

    // Valid sja_ token succeeds and saves session.
    let out = Command::new(bin_path())
        .args([
            "login",
            "--server",
            &srv.base_url,
            "--token",
            "sja_test_secret_token",
            "--config",
            cfg_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "login failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["auth_kind"], "token");
    assert_eq!(parsed["server_url"], srv.base_url);
    assert_eq!(parsed["grant_id"], "grant-1");

    let saved: Value = serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert_eq!(saved["access_token"], "sja_test_secret_token");
    assert_eq!(saved["server_url"], srv.base_url);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "session file must be 0600 on Unix");
    }
}

#[test]
fn login_oauth_pkce_s256_rfc8707_loopback_and_refresh_rotation() {
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("oauth-session.json");

    let captured_challenge = Arc::new(Mutex::new(String::new()));
    let captured_challenge_srv = Arc::clone(&captured_challenge);

    let srv = MockServer::start(move |req| {
        if req.method == "GET" && req.url == "/.well-known/oauth-protected-resource/mcp" {
            let host = req.headers.get("host").cloned().unwrap_or_default();
            let base = format!("http://{host}");
            return (
                200,
                vec![("Content-Type", "application/json".into())],
                json!({
                    "resource": format!("{base}/mcp"),
                    "authorization_servers": [format!("{base}/api/v1/agent/oauth")],
                    "scopes_supported": ["mail:read", "mail:write_local"],
                    "bearer_methods_supported": ["header"],
                    "resource_name": "Setjoin MCP Server"
                })
                .to_string(),
            );
        }
        if req.method == "GET"
            && req.url == "/.well-known/oauth-authorization-server/api/v1/agent/oauth"
        {
            let host = req.headers.get("host").cloned().unwrap_or_default();
            let base = format!("http://{host}");
            return (
                200,
                vec![("Content-Type", "application/json".into())],
                json!({
                    "issuer": format!("{base}/api/v1/agent/oauth"),
                    "authorization_endpoint": format!("{base}/api/v1/agent/oauth/authorize"),
                    "token_endpoint": format!("{base}/api/v1/agent/oauth/token"),
                    "code_challenge_methods_supported": ["S256"],
                    "grant_types_supported": ["authorization_code", "refresh_token"]
                })
                .to_string(),
            );
        }
        if req.method == "POST" && req.url == "/api/v1/agent/oauth/token" {
            let params: HashMap<String, String> = url::form_urlencoded::parse(req.body.as_bytes())
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            let host = req.headers.get("host").cloned().unwrap_or_default();
            let expected_resource = format!("http://{host}/mcp");
            assert_eq!(
                params.get("resource").map(String::as_str),
                Some(expected_resource.as_str())
            );

            match params.get("grant_type").map(String::as_str) {
                Some("authorization_code") => {
                    assert_eq!(params.get("code").map(String::as_str), Some("code-xyz"));
                    assert_eq!(
                        params.get("client_id").map(String::as_str),
                        Some("setjoin-agent-cli")
                    );
                    let verifier = params.get("code_verifier").expect("code_verifier");
                    let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
                    assert_eq!(
                        computed,
                        *captured_challenge_srv.lock().unwrap(),
                        "PKCE S256 verifier must match authorize code_challenge"
                    );
                    return (
                        200,
                        vec![("Content-Type", "application/json".into())],
                        json!({
                            "access_token": "jwt-access-1",
                            "token_type": "Bearer",
                            "expires_in": 900,
                            "refresh_token": "rt-1",
                            "scope": "mail:read"
                        })
                        .to_string(),
                    );
                }
                Some("refresh_token") => {
                    assert_eq!(
                        params.get("refresh_token").map(String::as_str),
                        Some("rt-1")
                    );
                    assert_eq!(
                        params.get("client_id").map(String::as_str),
                        Some("setjoin-agent-cli")
                    );
                    return (
                        200,
                        vec![("Content-Type", "application/json".into())],
                        json!({
                            "access_token": "jwt-access-2",
                            "token_type": "Bearer",
                            "expires_in": 900,
                            "refresh_token": "rt-2",
                            "scope": "mail:read"
                        })
                        .to_string(),
                    );
                }
                other => panic!("unexpected grant_type: {other:?}"),
            }
        }
        if req.method == "GET" && req.url == "/api/v1/agent/me" {
            let auth = req
                .headers
                .get("authorization")
                .cloned()
                .unwrap_or_default();
            if auth == "Bearer jwt-access-1" {
                // Force a 401 to exercise grant-bound refresh_token rotation!
                return (
                    401,
                    vec![("Content-Type", "application/json".into())],
                    json!({"type":"unauthorized","status":401,"detail":"expired"}).to_string(),
                );
            }
            if auth == "Bearer jwt-access-2" {
                return (
                    200,
                    vec![("Content-Type", "application/json".into())],
                    json!({
                        "userId": 42,
                        "grantId": "grant-oauth-1",
                        "clientId": "setjoin-agent-cli",
                        "tokenKind": "oauth",
                        "scopes": ["mail:read"],
                        "allowDelegatedMailboxes": false
                    })
                    .to_string(),
                );
            }
        }
        (404, vec![], "not found".into())
    });

    let mut child = Command::new(bin_path())
        .args([
            "login",
            "--server",
            &srv.base_url,
            "--client-id",
            "setjoin-agent-cli",
            "--scope",
            "mail:read",
            "--no-browser",
            "--config",
            cfg_path.to_str().unwrap(),
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Read authorize URL from stderr and simulate browser redirect to loopback callback.
    let stderr = child.stderr.take().unwrap();
    let mut reader = BufReader::new(stderr);
    let auth_url_line;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap();
        assert!(n > 0, "expected authorize URL on stderr before EOF");
        if let Some(url_str) = line.trim().strip_prefix("AUTHORIZE_URL=") {
            auth_url_line = url_str.to_owned();
            break;
        }
        if let Some(idx) = line.find("http://") {
            auth_url_line = line[idx..].trim().to_owned();
            break;
        }
    }

    let parsed_auth = url::Url::parse(&auth_url_line).expect("valid authorize url");
    let qp: HashMap<String, String> = parsed_auth
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    assert_eq!(qp.get("response_type").map(String::as_str), Some("code"));
    assert_eq!(
        qp.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    assert_eq!(
        qp.get("resource").map(String::as_str),
        Some(format!("{}/mcp", srv.base_url).as_str())
    );
    let challenge = qp.get("code_challenge").expect("code_challenge").clone();
    assert_eq!(challenge.len(), 43);
    *captured_challenge.lock().unwrap() = challenge;

    let redirect_uri = qp.get("redirect_uri").expect("redirect_uri");
    let state = qp.get("state").expect("state");
    let mut callback_url = url::Url::parse(redirect_uri).unwrap();
    callback_url
        .query_pairs_mut()
        .append_pair("code", "code-xyz")
        .append_pair("state", state);

    let resp = ureq::get(callback_url.as_str())
        .call()
        .expect("loopback callback");
    assert_eq!(resp.status(), 200);

    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "oauth login failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let login_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(login_json["auth_kind"], "oauth");

    // Now invoke `whoami --json`: first call returns 401 on jwt-access-1, CLI must refresh using rt-1 and retry with jwt-access-2!
    let who = Command::new(bin_path())
        .args(["whoami", "--config", cfg_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        who.status.success(),
        "whoami failed after refresh: {}",
        String::from_utf8_lossy(&who.stderr)
    );
    let who_json: Value = serde_json::from_slice(&who.stdout).unwrap();
    assert_eq!(who_json["grantId"], "grant-oauth-1");

    // Verify rotated refresh_token was persisted.
    let saved: Value = serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
    assert_eq!(saved["access_token"], "jwt-access-2");
    assert_eq!(saved["refresh_token"], "rt-2");
}

#[test]
fn domain_commands_all_four_domains_and_action_status_match_openapi_routes() {
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("session.json");

    let srv = MockServer::start(|req| {
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some("Bearer sja_domain_tok")
        );
        let ok = |v: Value| {
            (
                200,
                vec![("Content-Type", "application/json".into())],
                v.to_string(),
            )
        };
        match (req.method.as_str(), req.url.as_str()) {
            ("GET", "/api/v1/agent/me") => ok(json!({
                "userId": 1, "grantId": "g1", "clientId": "cli", "tokenKind": "personal",
                "scopes": ["mail:read", "mail:write_local"], "allowDelegatedMailboxes": false
            })),
            ("POST", "/api/v1/agent/mail/search") => {
                let body: Value = serde_json::from_str(&req.body).unwrap();
                assert_eq!(body["query"], "invoice");
                assert_eq!(body["unreadOnly"], true);
                assert_eq!(body["limit"], 10);
                ok(json!({ "mailboxId": 1, "items": [], "hasMore": false, "truncated": false }))
            }
            ("GET", "/api/v1/agent/mail/threads/thr-1?mailboxId=7") => ok(json!({
                "threadId": "thr-1", "mailboxId": 7, "messages": [], "hasMore": false, "truncated": false
            })),
            ("POST", "/api/v1/agent/mail/drafts") => {
                let body: Value = serde_json::from_str(&req.body).unwrap();
                assert_eq!(body["to"][0]["name"], "Bob");
                assert_eq!(body["to"][0]["email"], "bob@example.com");
                assert_eq!(body["subject"], "Hi");
                assert_eq!(body["bodyText"], "Hello");
                ok(json!({
                    "draftId": "d1", "threadId": "t1", "mailboxId": 1,
                    "subject": "Hi", "created": true, "state": "draft"
                }))
            }
            ("POST", "/api/v1/agent/mail/organize") => {
                let body: Value = serde_json::from_str(&req.body).unwrap();
                assert_eq!(body["messageIds"], json!(["m1", "m2"]));
                assert_eq!(body["markRead"], true);
                assert_eq!(body["addTags"], json!(["work"]));
                assert_eq!(body["archive"], true);
                ok(json!({ "mailboxId": 1, "updatedIds": ["m1", "m2"], "state": "ok" }))
            }
            ("GET", "/api/v1/agent/calendar/list?after=2026-12-01T00%3A00%3A00Z&limit=5") => {
                ok(json!({
                    "calendars": [], "events": [], "hasMore": false, "truncated": false
                }))
            }
            ("GET", "/api/v1/agent/calendar/events/evt-9?ownerEmail=alice%40example.com") => {
                ok(json!({
                    "id": "evt-9", "calendarId": "1", "uid": null, "title": "Sync",
                    "location": null, "start": null, "end": null, "allDay": false,
                    "timezone": null, "status": "confirmed", "freeBusyStatus": "busy",
                    "privacy": "public", "recurrenceRule": null, "isMeeting": false,
                    "meetingUrl": null, "isReadOnly": false, "redacted": false,
                    "organizer": null, "attendees": [], "body": null
                }))
            }
            ("POST", "/api/v1/agent/calendar/freebusy") => {
                let body: Value = serde_json::from_str(&req.body).unwrap();
                assert_eq!(body["emails"], json!(["bob@example.com"]));
                assert_eq!(body["calendarIds"], json!([3]));
                ok(
                    json!({ "start": body["start"], "end": body["end"], "entries": [], "truncated": false }),
                )
            }
            ("POST", "/api/v1/agent/calendar/events") => {
                let body: Value = serde_json::from_str(&req.body).unwrap();
                assert_eq!(body["action"], "create");
                assert_eq!(body["title"], "Focus");
                ok(
                    json!({ "action": "create", "eventId": "evt-new", "calendarId": "1", "state": "created" }),
                )
            }
            ("POST", "/api/v1/agent/drive/search") => {
                let body: Value = serde_json::from_str(&req.body).unwrap();
                assert_eq!(body["query"], "roadmap");
                assert_eq!(body["spaceId"], 11);
                assert_eq!(body["limit"], 10);
                ok(json!({ "items": [], "hasMore": false, "truncated": false }))
            }
            ("GET", "/api/v1/agent/drive/files/55/text?versionId=2") => ok(json!({
                "nodeId": "55", "spaceId": 11, "spaceName": "Team", "versionId": "2",
                "name": "notes.md", "contentType": "text/markdown", "sizeBytes": 7,
                "body": { "untrusted_content": true, "source": "drive", "truncated": false, "content": "# Hello" }
            })),
            ("POST", "/api/v1/agent/drive/drafts") => {
                let body: Value = serde_json::from_str(&req.body).unwrap();
                assert_eq!(body["spaceId"], 11);
                assert_eq!(body["name"], "notes.md");
                assert_eq!(body["content"], "# Draft");
                ok(json!({
                    "nodeId": "55", "spaceId": 11, "versionId": "3", "headVersionId": "3",
                    "branchId": "main", "created": true, "conflict": false, "sizeBytes": 7,
                    "contentType": "text/plain"
                }))
            }
            ("GET", "/api/v1/agent/chat/channels?query=eng&limit=10") => ok(json!({
                "channels": [], "hasMore": false, "truncated": false
            })),
            ("GET", "/api/v1/agent/chat/channels/99/messages?beforeSeq=50&limit=20") => ok(json!({
                "channelId": "99", "kind": "channel", "name": "eng",
                "federated": false, "federatedKind": null, "federatedPeerDomain": null,
                "federatedRoomId": null, "provenance": null, "messages": [],
                "hasMore": false, "truncated": false
            })),
            ("GET", "/api/v1/agent/actions/act-123") => ok(json!({
                "actionId": "act-123", "agentGrantId": "g1", "grantName": "CLI",
                "grantRevoked": false, "clientId": "cli", "toolName": "mail_send",
                "requiredScope": "mail:act", "summary": "Send email", "status": "executed",
                "payload": {}, "payloadSha256": "abc", "expiresAt": "2026-12-04T00:00:00Z",
                "createdAt": "2026-12-03T23:45:00Z", "decidedAt": "2026-12-03T23:46:00Z",
                "resultSummary": {"sent": true}, "errorDetail": null
            })),
            other => (404, vec![], format!("unexpected {other:?}")),
        }
    });

    let login = Command::new(bin_path())
        .args([
            "login",
            "--server",
            &srv.base_url,
            "--token",
            "sja_domain_tok",
            "--config",
            cfg_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(login.status.success());

    let cases: &[&[&str]] = &[
        &[
            "mail",
            "search",
            "--query",
            "invoice",
            "--unread-only",
            "--limit",
            "10",
            "--json",
        ],
        &["mail", "thread", "thr-1", "--mailbox-id", "7", "--json"],
        &[
            "mail",
            "upsert-draft",
            "--to",
            "Bob <bob@example.com>",
            "--subject",
            "Hi",
            "--body-text",
            "Hello",
            "--json",
        ],
        &[
            "mail",
            "organize",
            "--message-id",
            "m1",
            "--message-id",
            "m2",
            "--archive",
            "--mark-read",
            "true",
            "--add-tag",
            "work",
            "--json",
        ],
        &[
            "calendar",
            "list",
            "--after",
            "2026-12-01T00:00:00Z",
            "--limit",
            "5",
            "--json",
        ],
        &[
            "calendar",
            "get",
            "evt-9",
            "--owner-email",
            "alice@example.com",
            "--json",
        ],
        &[
            "calendar",
            "freebusy",
            "--start",
            "2026-12-01T00:00:00Z",
            "--end",
            "2026-12-02T00:00:00Z",
            "--email",
            "bob@example.com",
            "--calendar-id",
            "3",
            "--json",
        ],
        &[
            "calendar",
            "propose-mutate",
            "--action",
            "create",
            "--title",
            "Focus",
            "--start",
            "2026-12-01T10:00:00Z",
            "--end",
            "2026-12-01T11:00:00Z",
            "--json",
        ],
        &[
            "drive",
            "search",
            "--query",
            "roadmap",
            "--space-id",
            "11",
            "--limit",
            "10",
            "--json",
        ],
        &["drive", "read-text", "55", "--version-id", "2", "--json"],
        &[
            "drive",
            "write-draft",
            "--space-id",
            "11",
            "--name",
            "notes.md",
            "--content",
            "# Draft",
            "--json",
        ],
        &[
            "chat", "channels", "--query", "eng", "--limit", "10", "--json",
        ],
        &[
            "chat",
            "messages",
            "99",
            "--before-seq",
            "50",
            "--limit",
            "20",
            "--json",
        ],
        &["action-status", "act-123", "--json"],
    ];

    for args in cases {
        let out = Command::new(bin_path())
            .arg("--config")
            .arg(&cfg_path)
            .args(*args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "cmd {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("cmd {:?} non-json stdout: {e}", args));
        assert!(parsed.is_object(), "cmd {:?} returned non-object", args);
    }
}

#[test]
fn act_commands_return_structured_confirmation_required_with_zero_stdin_prompt() {
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("session.json");

    let srv = MockServer::start(|req| {
        if req.method == "GET" && req.url == "/api/v1/agent/me" {
            return (
                200,
                vec![("Content-Type", "application/json".into())],
                json!({
                    "userId": 1, "grantId": "g1", "clientId": "cli", "tokenKind": "personal",
                    "scopes": ["mail:act", "calendar:act", "drive:act", "chat:act"],
                    "allowDelegatedMailboxes": false
                })
                .to_string(),
            );
        }
        assert!(
            !req.url.contains("/confirm/"),
            "CLI must NEVER call /confirm/ directly"
        );
        let tool = match req.url.as_str() {
            "/api/v1/agent/mail/send" => "mail_send",
            "/api/v1/agent/mail/trash" => "mail_trash",
            "/api/v1/agent/calendar/events" => "calendar_propose_mutate",
            "/api/v1/agent/drive/share" => "drive_share",
            "/api/v1/agent/drive/delete" => "drive_delete",
            "/api/v1/agent/chat/messages" => "chat_post_message",
            other => panic!("unexpected act route: {other}"),
        };
        (
            202,
            vec![("Content-Type", "application/json".into())],
            json!({
                "status": "confirmation_required",
                "actionId": "act-confirm-1",
                "toolName": tool,
                "requiredScope": "act",
                "summary": format!("Stage {tool}"),
                "payloadSha256": "deadbeef",
                "expiresAt": "2026-12-04T00:15:00Z",
                "confirmUrl": "https://mail.example/agent/confirm/act-confirm-1"
            })
            .to_string(),
        )
    });

    let login = Command::new(bin_path())
        .args([
            "login",
            "--server",
            &srv.base_url,
            "--token",
            "sja_act_tok",
            "--config",
            cfg_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(login.status.success());

    let act_cases: &[&[&str]] = &[
        &[
            "mail",
            "send",
            "--to",
            "bob@example.com",
            "--subject",
            "Hi",
            "--body-text",
            "Body",
            "--json",
        ],
        &["mail", "trash", "--message-id", "m1", "--json"],
        &[
            "calendar",
            "propose-mutate",
            "--action",
            "create",
            "--title",
            "Meeting",
            "--attendee",
            "bob@example.com",
            "--json",
        ],
        &[
            "drive",
            "share",
            "--space-id",
            "11",
            "--grantee-email",
            "bob@example.com",
            "--role",
            "viewer",
            "--json",
        ],
        &[
            "drive",
            "delete",
            "--node-id",
            "55",
            "--space-id",
            "11",
            "--json",
        ],
        &[
            "chat",
            "post-message",
            "--action",
            "post",
            "--channel-id",
            "99",
            "--body",
            "Hello team",
            "--json",
        ],
        &[
            "chat",
            "post-message",
            "--action",
            "edit",
            "--channel-id",
            "99",
            "--message-id",
            "501",
            "--body",
            "Edited",
            "--json",
        ],
        &[
            "chat",
            "post-message",
            "--action",
            "delete",
            "--channel-id",
            "99",
            "--message-id",
            "501",
            "--json",
        ],
    ];

    for args in act_cases {
        let out = Command::new(bin_path())
            .arg("--config")
            .arg(&cfg_path)
            .args(*args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "act cmd {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(parsed["status"], "confirmation_required");
        assert_eq!(parsed["action_id"], "act-confirm-1");
        assert_eq!(
            parsed["confirm_url"],
            "https://mail.example/agent/confirm/act-confirm-1"
        );
        assert_eq!(parsed["expires_at"], "2026-12-04T00:15:00Z");
        assert!(parsed["summary"].as_str().unwrap().starts_with("Stage "));
    }

    assert!(
        srv.requests().iter().all(|r| !r.url.contains("/confirm/")),
        "no confirm request allowed"
    );
}

#[test]
fn mcp_stdio_forwards_json_and_sse_and_handles_notifications() {
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("session.json");

    let srv = MockServer::start(|req| {
        if req.method == "GET" && req.url == "/api/v1/agent/me" {
            return (
                200,
                vec![("Content-Type", "application/json".into())],
                json!({
                    "userId": 1, "grantId": "g1", "clientId": "cli", "tokenKind": "personal",
                    "scopes": ["mail:read", "mail:act"], "allowDelegatedMailboxes": false
                })
                .to_string(),
            );
        }
        if req.method == "POST" && req.url == "/mcp" {
            assert_eq!(
                req.headers.get("authorization").map(String::as_str),
                Some("Bearer sja_mcp_tok")
            );
            let accept = req.headers.get("accept").map(String::as_str).unwrap_or("");
            assert!(accept.contains("application/json"));
            assert!(accept.contains("text/event-stream"));

            let rpc: Value = serde_json::from_str(&req.body).unwrap();
            let method = rpc["method"].as_str().unwrap_or("");
            match method {
                "initialize" => {
                    return (
                        200,
                        vec![("Content-Type", "application/json".into())],
                        json!({
                            "jsonrpc": "2.0",
                            "id": rpc["id"],
                            "result": { "protocolVersion": "2025-03-26" }
                        })
                        .to_string(),
                    );
                }
                "notifications/initialized" => {
                    return (202, vec![], String::new());
                }
                "tools/call" => {
                    // Return text/event-stream SSE response with keepalive comment + multi-line data frame
                    let payload = serde_json::to_string_pretty(&json!({
                        "jsonrpc": "2.0",
                        "id": rpc["id"],
                        "error": {
                            "code": -32042,
                            "message": "This request requires human confirmation.",
                            "data": {
                                "action_id": "act-sse-1",
                                "confirm_url": "https://mail.example/agent/confirm/act-sse-1"
                            }
                        }
                    }))
                    .unwrap();
                    let mut sse = String::from(": keepalive\n\nevent: message\n");
                    for line in payload.lines() {
                        sse.push_str("data: ");
                        sse.push_str(line);
                        sse.push('\n');
                    }
                    sse.push('\n');
                    return (
                        200,
                        vec![("Content-Type", "text/event-stream; charset=utf-8".into())],
                        sse,
                    );
                }
                _ => {
                    return (
                        200,
                        vec![("Content-Type", "application/json".into())],
                        json!({
                            "jsonrpc": "2.0",
                            "id": rpc["id"],
                            "error": { "code": -32601, "message": "Method not found" }
                        })
                        .to_string(),
                    );
                }
            }
        }
        (404, vec![], "not found".into())
    });

    let login = Command::new(bin_path())
        .args([
            "login",
            "--server",
            &srv.base_url,
            "--token",
            "sja_mcp_tok",
            "--config",
            cfg_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(login.status.success());

    let mut child = Command::new(bin_path())
        .args(["mcp-stdio", "--config", cfg_path.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        use std::io::Write;
        let mut stdin = child.stdin.take().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","method":"notifications/initialized"})
        )
        .unwrap();
        writeln!(stdin, "{{not-valid-json").unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"mail_send","arguments":{}}})
        )
        .unwrap();
        stdin.flush().unwrap();
    }

    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "mcp-stdio failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout_str = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<Value> = stdout_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("stdout line must be valid JSON-RPC"))
        .collect();

    // 1: initialize (JSON), notification produces 0 lines, 2: parse error (-32700), 3: tools/call (SSE -> -32042)
    assert_eq!(lines.len(), 3, "expected 3 stdout lines, got: {stdout_str}");
    assert_eq!(lines[0]["id"], 1);
    assert_eq!(lines[0]["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(lines[1]["error"]["code"], -32700);
    assert_eq!(lines[2]["id"], 2);
    assert_eq!(lines[2]["error"]["code"], -32042);
    assert_eq!(lines[2]["error"]["data"]["action_id"], "act-sse-1");
}
