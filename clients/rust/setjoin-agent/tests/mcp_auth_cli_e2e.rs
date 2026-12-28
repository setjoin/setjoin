use serde_json::{json, Value};
use setjoin_agent::auth::random_state;
use setjoin_agent::config::{load_session, save_session, AuthKind, SessionConfig};
use std::fs;
use std::io::{self, Cursor, Write};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tiny_http::{Header, Request, Response, Server};

type Reply = Response<Cursor<Vec<u8>>>;

fn reply(status: u16, body: impl Into<String>) -> Reply {
    Response::from_string(body)
        .with_status_code(status)
        .with_header(Header::from_bytes("Content-Type", "application/json").unwrap())
}

fn sse(body: &str) -> Reply {
    reply(200, body).with_header(
        Header::from_bytes("Content-Type", "text/event-stream; charset=utf-8").unwrap(),
    )
}

struct Call {
    method: String,
    path: String,
    authorization: Option<String>,
    accept: Option<String>,
    content_type: Option<String>,
    body: String,
}

impl Call {
    fn read(req: &mut Request) -> Self {
        let body = io::read_to_string(req.as_reader()).unwrap();
        let header = |name| {
            req.headers()
                .iter()
                .find(|h| h.field.equiv(name))
                .map(|h| h.value.as_str().to_owned())
        };
        Self {
            method: req.method().as_str().to_owned(),
            path: req.url().to_owned(),
            authorization: header("Authorization"),
            accept: header("Accept"),
            content_type: header("Content-Type"),
            body,
        }
    }

    fn assert_bearer(&self, token: &str) {
        assert!(self.authorization.as_ref() == Some(&format!("Bearer {token}")));
        assert!(!self.path.contains(token) && !self.body.contains(token));
    }

    fn assert_mcp(&self, token: &str, input: &str) {
        self.assert_bearer(token);
        assert_eq!(self.method, "POST");
        assert_eq!(self.path, "/mcp");
        assert_eq!(self.content_type.as_deref(), Some("application/json"));
        assert_eq!(
            self.accept.as_deref(),
            Some("application/json, text/event-stream")
        );
        assert_eq!(self.body, input);
    }
}

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
    calls: Vec<Call>,
}

impl Run {
    fn assert_hidden(&self, value: &str) {
        assert!(!self.stdout.contains(value), "token appeared on stdout");
        assert!(!self.stderr.contains(value), "token appeared on stderr");
    }

    fn assert_failure(&self, reason: &str) {
        assert_eq!(self.code, Some(1), "{reason}");
        assert!(self.stdout.is_empty(), "{reason}");
        assert!(self.stderr.starts_with("error: "), "{reason}");
        assert!(self.stderr.contains(reason), "expected {reason}");
    }

    fn frames(&self) -> Vec<Value> {
        assert_eq!(self.code, Some(0));
        assert!(self.stdout.ends_with('\n'));
        self.stdout
            .lines()
            .map(|line| serde_json::from_str(line).expect("one JSON value per stdout line"))
            .collect()
    }
}

struct Fixture {
    dir: TempDir,
    server: Server,
    base: String,
}

impl Fixture {
    fn new() -> Self {
        let server = Server::http((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let base = format!("http://{}", server.server_addr().to_ip().unwrap());
        Self {
            dir: TempDir::new().unwrap(),
            server,
            base,
        }
    }

    fn config(&self) -> PathBuf {
        self.dir.path().join("session.json")
    }

    fn cli(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_setjoin-agent"));
        cmd.current_dir(self.dir.path())
            .env_remove("SETJOIN_AGENT_TOKEN")
            .env_remove("SETJOIN_AGENT_SERVER")
            .env_remove("SETJOIN_AGENT_CONFIG")
            .arg("--config")
            .arg(self.config())
            .args(args);
        cmd
    }

    fn direct(&self, args: &[&str], token: &str) -> Command {
        let mut cmd = self.cli(args);
        cmd.env("SETJOIN_AGENT_SERVER", &self.base)
            .env("SETJOIN_AGENT_TOKEN", token);
        cmd
    }

    // Drain both pipes while serving HTTP, including unexpected requests on rejection paths.
    fn run(&self, mut cmd: Command, input: &str, replies: Vec<Reply>) -> Run {
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        let out = thread::spawn(move || io::read_to_string(stdout).unwrap());
        let err = thread::spawn(move || io::read_to_string(stderr).unwrap());
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();

        let expected = replies.len();
        let mut replies = replies.into_iter();
        let mut calls = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(20);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                child.wait().unwrap();
                panic!("agent failed to exit after stdin EOF");
            }
            if let Some(mut req) = self.server.recv_timeout(Duration::from_millis(10)).unwrap() {
                calls.push(Call::read(&mut req));
                req.respond(
                    replies
                        .next()
                        .unwrap_or_else(|| reply(500, "unexpected request")),
                )
                .unwrap();
            }
        };
        let run = Run {
            code: status.code(),
            stdout: out.join().unwrap(),
            stderr: err.join().unwrap(),
            calls,
        };
        assert_eq!(run.calls.len(), expected, "HTTP request count");
        run
    }
}

const LIST: &str = r#"{"jsonrpc":"2.0","id":"list","method":"tools/list"}"#;

#[test]
fn excessive_json_nesting_is_rejected_locally_without_losing_the_next_line() {
    let f = Fixture::new();
    let token = random_state();
    let nested = format!("{}0{}", "[".repeat(128), "]".repeat(128));
    let deep = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"ping","params":{nested}}}"#);
    let result = json!({"jsonrpc":"2.0","id":"list","result":{"tools":[]}});
    let run = f.run(
        f.direct(&["mcp-stdio"], &token),
        &format!("{deep}\n{LIST}\n"),
        vec![reply(200, result.to_string())],
    );
    run.assert_hidden(&token);
    run.calls[0].assert_mcp(&token, LIST);
    assert!(run.stderr.is_empty());
    assert_eq!(
        run.frames(),
        [
            json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}),
            result,
        ]
    );
}

#[test]
fn stdio_recovers_at_line_boundaries_and_keeps_notification_errors_off_stdout() {
    let f = Fixture::new();
    let token = random_state();
    let notify = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    let cancelled = r#"{"jsonrpc":"2.0","id":null,"method":"notifications/cancelled"}"#;
    let ping = r#"{"jsonrpc":"2.0","id":0,"method":"ping"}"#;
    let input = format!(" \t\r\n{{bad\r\n{notify}\n{cancelled}\n  {LIST}  \n{ping}");
    let run = f.run(
        f.direct(&["mcp-stdio"], &token),
        &input,
        vec![
            reply(202, "ignored"),
            reply(403, "denied"),
            reply(429, "slow down"),
            sse(concat!(
                ": heartbeat\r\n\r\ndata: [DONE]\r\n\r\n",
                "event: message\r\ndata: {\"jsonrpc\":\"2.0\",\r\n",
                "data:\"method\":\"notifications/tools/list_changed\"}\r\n\r\n",
                "data: {\"jsonrpc\":\"2.0\",\"id\":0,\"result\":{}}"
            )),
        ],
    );
    run.assert_hidden(&token);
    for (call, expected) in run.calls.iter().zip([notify, cancelled, LIST, ping]) {
        call.assert_mcp(&token, expected);
    }
    assert_eq!(run.stderr.trim(), "mcp-stdio HTTP 403: denied");
    assert_eq!(
        run.frames(),
        [
            json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}),
            json!({"jsonrpc":"2.0","id":"list","error":{
                "code":-32000,"message":"HTTP 429 from /mcp",
                "data":{"status":429,"body":"slow down"}
            }}),
            json!({"jsonrpc":"2.0","method":"notifications/tools/list_changed"}),
            json!({"jsonrpc":"2.0","id":0,"result":{}}),
        ]
    );
    assert!(!f.config().exists());
}

#[test]
fn mcp_response_read_limit_accepts_exactly_eight_mib_and_rejects_truncated_json() {
    const LIMIT: usize = 8 * 1024 * 1024;
    let f = Fixture::new();
    let token = random_state();
    let result = json!({"jsonrpc":"2.0","id":"list","result":{"tools":[]}});
    let encoded = result.to_string();
    // Move the closing brace across the HTTP read limit without inflating stdout.
    for size in [LIMIT, LIMIT + 1] {
        let mut body = " ".repeat(size - encoded.len());
        body.push_str(&encoded);
        assert_eq!(body.len(), size);
        let run = f.run(
            f.direct(&["mcp-stdio"], &token),
            LIST,
            vec![reply(200, body)],
        );
        run.assert_hidden(&token);
        run.calls[0].assert_mcp(&token, LIST);
        if size == LIMIT {
            let frames = run.frames();
            assert_eq!(frames.len(), 1);
            assert_eq!(frames[0], result);
            assert!(run.stderr.is_empty());
        } else {
            run.assert_failure("JSON error: EOF");
        }
    }
}

#[test]
fn malformed_sse_discards_partial_events_and_stops_before_the_next_request() {
    let f = Fixture::new();
    let token = random_state();
    let run = f.run(
        f.direct(&["mcp-stdio"], &token),
        &format!("{LIST}\n{LIST}\n"),
        vec![sse("data: {\"id\":1}\n\ndata: {\n\n")],
    );
    run.assert_hidden(&token);
    run.calls[0].assert_mcp(&token, LIST);
    run.assert_failure("JSON error:");
}

#[test]
fn personal_login_trims_the_token_and_failed_replacement_preserves_the_session() {
    let f = Fixture::new();
    let token = format!("sja_{}", random_state());
    let login = f.run(
        f.direct(&["login", "--json"], &format!("  {token}  ")),
        "",
        vec![reply(
            200,
            json!({
                "grantId":"personal", "scopes":["mail:read"], "access_token":token
            })
            .to_string(),
        )],
    );
    login.assert_hidden(&token);
    assert_eq!(login.code, Some(0));
    assert!(login.stderr.is_empty());
    let me = &login.calls[0];
    assert_eq!(me.method, "GET");
    assert_eq!(me.path, "/api/v1/agent/me");
    me.assert_bearer(&token);
    let public: Value = serde_json::from_str(&login.stdout).unwrap();
    assert_eq!(public["grant_id"], "personal");
    assert!(public.get("access_token").is_none());
    let saved = load_session(&f.config()).unwrap();
    assert!(saved.access_token == token);
    assert_eq!(saved.auth_kind, AuthKind::Token);
    assert!(saved.refresh_token.is_none());
    assert_eq!(saved.resource, Some(format!("{}/mcp", f.base)));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(f.config()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let original = fs::read(f.config()).unwrap();
    let replacement = format!("sja_{}", random_state());
    let direct = f.run(
        f.direct(&["whoami", "--token", &replacement], &token),
        "",
        vec![reply(200, "{}")],
    );
    direct.assert_hidden(&token);
    direct.assert_hidden(&replacement);
    assert_eq!(direct.code, Some(0));
    direct.calls[0].assert_bearer(&replacement);
    assert!(fs::read(f.config()).unwrap() == original);

    let redirect = reply(307, "redirect refused")
        .with_header(Header::from_bytes("Location", format!("{}/other", f.base)).unwrap());
    for (response, reason) in [
        (redirect, "API error (HTTP 307)"),
        (reply(401, "denied"), "API error (HTTP 401)"),
        (reply(200, "{"), "JSON error:"),
    ] {
        let failed = f.run(f.direct(&["login"], &replacement), "", vec![response]);
        failed.assert_hidden(&token);
        failed.assert_hidden(&replacement);
        failed.assert_failure(reason);
        failed.calls[0].assert_bearer(&replacement);
        assert!(fs::read(f.config()).unwrap() == original);
    }
    let refresh = f.run(f.cli(&["refresh"]), "", vec![]);
    refresh.assert_hidden(&token);
    refresh.assert_failure("cannot refresh a personal");
    assert!(fs::read(f.config()).unwrap() == original);
    let logout = f.run(f.cli(&["logout"]), "", vec![]);
    logout.assert_hidden(&token);
    assert_eq!(logout.code, Some(0));
    assert!(!f.config().exists());
}

#[test]
fn mcp_refresh_rotates_both_tokens_and_retries_a_401_only_once() {
    let f = Fixture::new();
    let old_access = random_state();
    let old_refresh = random_state();
    let new_access = random_state();
    let new_refresh = random_state();
    let session = SessionConfig {
        server_url: f.base.clone(),
        auth_kind: AuthKind::Oauth,
        access_token: old_access.clone(),
        refresh_token: Some(old_refresh.clone()),
        client_id: Some("fixture".into()),
        resource: Some(format!("{}/mcp", f.base)),
        token_endpoint: Some(format!("{}/rotate", f.base)),
        expires_at_epoch_secs: None,
        scopes: vec![],
    };
    save_session(&f.config(), &session).unwrap();
    let rotated = json!({"access_token":new_access, "refresh_token":new_refresh});
    let run = f.run(
        f.cli(&["mcp-stdio"]),
        LIST,
        vec![
            reply(401, "expired"),
            reply(200, rotated.to_string()),
            reply(401, "denied"),
        ],
    );
    for value in [&old_access, &old_refresh, &new_access, &new_refresh] {
        run.assert_hidden(value);
    }
    assert!(run.stderr.is_empty());
    run.calls[0].assert_mcp(&old_access, LIST);
    let refresh = &run.calls[1];
    assert_eq!(refresh.method, "POST");
    assert_eq!(refresh.path, "/rotate");
    assert!(refresh.authorization.is_none());
    assert_eq!(
        refresh.content_type.as_deref(),
        Some("application/x-www-form-urlencoded")
    );
    let form: std::collections::HashMap<_, _> =
        url::form_urlencoded::parse(refresh.body.as_bytes())
            .into_owned()
            .collect();
    assert_eq!(form.len(), 4);
    assert_eq!(form["grant_type"], "refresh_token");
    assert!(form["refresh_token"] == old_refresh);
    assert_eq!(form["client_id"], "fixture");
    assert_eq!(form["resource"], format!("{}/mcp", f.base));
    run.calls[2].assert_mcp(&new_access, LIST);
    assert_eq!(
        run.frames(),
        [json!({"jsonrpc":"2.0","id":"list","error":{
            "code":-32000,"message":"HTTP 401 from /mcp",
            "data":{"status":401,"body":"denied"}
        }})]
    );
    let saved = load_session(&f.config()).unwrap();
    assert!(saved.access_token == new_access);
    assert!(saved.refresh_token.as_ref() == Some(&new_refresh));
}

#[test]
fn invalid_login_and_incomplete_auth_fail_before_any_request_or_session_write() {
    let f = Fixture::new();
    for invalid in [
        format!("invalid_{}", random_state()),
        format!("sja_{}", &random_state()[..3]),
    ] {
        let run = f.run(f.direct(&["login"], &invalid), "", vec![]);
        run.assert_hidden(&invalid);
        run.assert_failure("personal token must be a valid");
        assert!(!f.config().exists());
    }
    let token = random_state();
    let mut no_server = f.cli(&["mcp-stdio"]);
    no_server.env("SETJOIN_AGENT_TOKEN", &token);
    let run = f.run(no_server, "", vec![]);
    run.assert_hidden(&token);
    run.assert_failure("--server is required when using --token directly");
    let missing = f.run(f.cli(&["mcp-stdio"]), "", vec![]);
    missing.assert_failure("no saved session");
    assert!(!f.config().exists());
    let broken = format!(r#"{{"access_token":"{token}","#);
    fs::write(f.config(), &broken).unwrap();
    let corrupt = f.run(f.cli(&["whoami"]), "", vec![]);
    corrupt.assert_hidden(&token);
    corrupt.assert_failure("config error: invalid session file");
    assert!(fs::read_to_string(f.config()).unwrap() == broken);
}

#[test]
fn cli_rejects_invalid_flags_and_domain_arguments_before_dispatch() {
    let f = Fixture::new();
    let token = format!("sja_{}", random_state());
    let cases: &[(&[&str], &str)] = &[
        (
            &["mcp-stdio", "extra"],
            "unexpected mcp-stdio argument 'extra'",
        ),
        (&["whoami", "--token"], "--token requires a value"),
        (
            &["login", "--redirect-port", "65536"],
            "invalid port '65536'",
        ),
        (
            &["mail", "trash"],
            "mail trash requires at least one --message-id",
        ),
        (&["mail", "send", "--confirm"], "unknown flag '--confirm'"),
        (
            &["calendar", "freebusy", "--start", "today"],
            "calendar freebusy requires --end",
        ),
        (
            &["drive", "delete", "item", "--permanent=maybe"],
            "expected boolean, got 'maybe'",
        ),
        (
            &["chat", "messages", "room", "--limit=2147483648"],
            "expected 32-bit integer",
        ),
        (
            &["action-status", "one", "two"],
            "unexpected positional argument 'two'",
        ),
    ];
    for &(args, reason) in cases {
        let run = f.run(f.direct(args, &token), "", vec![]);
        run.assert_hidden(&token);
        run.assert_failure(&format!("invalid arguments: {reason}"));
        assert!(!f.config().exists());
    }
    for (server, reason) in [
        (
            f.base.replace("http:", "ftp:"),
            "server URL must be http(s) with host",
        ),
        (
            format!("{}/?q=1", f.base),
            "server URL must not include query or fragment",
        ),
        (
            format!("{}/#part", f.base),
            "server URL must not include query or fragment",
        ),
    ] {
        let run = f.run(
            f.direct(&["whoami", "--server", &server], &token),
            "",
            vec![],
        );
        run.assert_hidden(&token);
        run.assert_failure(reason);
        assert!(!f.config().exists());
    }
}
