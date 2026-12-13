//! asrbotd loopback control, admission and process lifecycle. The sidecar
//! protocol (#211, #356, ARCH-041) uses JSON errors and an empty health probe.

mod support;

use serde_json::{json, Value};
use std::time::Duration;
use support::backend::{free_port, spawn, wait_ready, Proc};
use support::hold_ws::HoldWs;
use support::raw_http::{self, Request};

const TOKEN: &str = "control-token";
const AUTH: &str = "Bearer control-token";
const START: &[u8] = br#"{"room":"room-a","token":"t"}"#;
const STOP: &[u8] = br#"{"room":"room-a"}"#;

enum Reply<'a> {
    Healthy,
    Rooms(&'a [&'a str]),
    Accepted,
    Unauthorized,
    Invalid,
    Busy,
    MalformedTarget,
    Redirect(&'a str),
    Missing,
    Method(&'a str),
    Unavailable,
}

use Reply::*;

struct Bot {
    proc: Proc,
    port: u16,
    joins: HoldWs,
}

impl Bot {
    async fn start(capacity: u8) -> Self {
        let joins = HoldWs::start().await;
        let port = free_port();
        let proc = spawn(&[
            ("ASR_LISTEN".into(), format!("127.0.0.1:{port}")),
            ("ASR_TOKEN".into(), TOKEN.into()),
            ("LIVEKIT_URL".into(), joins.url()),
            ("ASR_MAX_MEETINGS".into(), capacity.to_string()),
            ("FUNASR_URL".into(), "ws://127.0.0.1:1".into()),
        ]);
        wait_ready(port).await;
        Self { proc, port, joins }
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        auth: Option<&str>,
        body: &[u8],
        want: Reply<'_>,
    ) {
        let headers: Vec<_> = auth.map(|v| ("Authorization", v)).into_iter().collect();
        let response = raw_http::send(
            self.port,
            &Request {
                method,
                path,
                headers: &headers,
                body,
            },
        )
        .await
        .expect("HTTP response");
        let mut expected = vec![("connection", "close".to_owned())];
        let json_reply = |value: Value| ("application/json", format!("{value}\n"));
        let plain = "text/plain; charset=utf-8";
        let (status, (kind, content)) = match want {
            Healthy => (200, ("", String::new())),
            Rooms(rooms) => (200, json_reply(json!({"rooms":rooms}))),
            Accepted => (200, json_reply(json!({}))),
            Unauthorized => (401, json_reply(json!({"error":"unauthorized"}))),
            Invalid => (400, json_reply(json!({"error":"bad_request"}))),
            Busy => (409, json_reply(json!({"error":"busy"}))),
            MalformedTarget => (400, (plain, "400 Bad Request".into())),
            Redirect(location) => {
                expected.push(("location", location.to_owned()));
                let kind = if method == "POST" {
                    ""
                } else {
                    "text/html; charset=utf-8"
                };
                let html = if method == "GET" {
                    format!(
                        "<a href=\"{}\">Temporary Redirect</a>.\n\n",
                        location.replace('&', "&amp;")
                    )
                } else {
                    String::new()
                };
                (307, (kind, html))
            }
            Missing => (404, (plain, "404 page not found\n".into())),
            Method(allowed) => {
                expected.push(("allow", allowed.to_owned()));
                (405, (plain, "Method Not Allowed\n".into()))
            }
            Unavailable => (503, (plain, "FunASR unavailable\n".into())),
        };
        if !kind.is_empty() {
            expected.push(("content-type", kind.into()));
        }
        if kind == plain && status != 400 {
            expected.push(("x-content-type-options", "nosniff".into()));
        }
        if !matches!(want, MalformedTarget) && !(method == "HEAD" && content.is_empty()) {
            expected.push(("content-length", content.len().to_string()));
        }
        expected.sort();
        let expected: Vec<_> = expected
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect();
        assert_eq!(response.status, status, "{method} {path}");
        assert_eq!(response.headers, expected, "{method} {path}");
        assert_eq!(
            response.body,
            if method == "HEAD" { "" } else { &content },
            "{method} {path}"
        );
    }

    async fn post(&self, path: &str, body: &[u8], reply: Reply<'_>) {
        self.request("POST", path, Some(AUTH), body, reply).await;
    }

    async fn rooms(&self, expected: &[&str]) {
        self.request("GET", "/status", Some(AUTH), b"", Rooms(expected))
            .await;
    }

    async fn drain(&mut self) {
        self.joins.release();
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let response = raw_http::send(
                    self.port,
                    &Request {
                        method: "GET",
                        path: "/status",
                        headers: &[("Authorization", AUTH)],
                        body: b"",
                    },
                )
                .await
                .unwrap();
                assert_eq!(response.status, 200);
                let body: Value = serde_json::from_str(&response.body).unwrap();
                if body == json!({"rooms":[]}) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("connections must release their admission");
        self.rooms(&[]).await;
    }

    async fn finish(mut self) {
        self.joins.release();
        self.proc.terminate();
        let (code, lines) = self.proc.finish().await;
        assert_eq!(code, 0);
        assert_eq!(lines.first().unwrap()["msg"], "asrbotd listening");
        assert_eq!(
            lines.last().unwrap(),
            &json!({"level":"INFO","msg":"shutting down"})
        );
        assert!(lines.iter().all(|v| !v.to_string().contains(TOKEN)));
    }
}

#[tokio::test]
async fn only_liveness_is_public_and_auth_precedes_decoding() {
    let bot = Bot::start(2).await;
    bot.request("GET", "/healthz", None, b"", Healthy).await;
    for auth in [
        None,
        Some("Bearer wrong"),
        Some(TOKEN),
        Some("Bearer  control-token"),
        Some("bearer control-token"),
        Some("Bearer "),
        Some("Bearer control"),
    ] {
        bot.request("GET", "/status", auth, b"", Unauthorized).await;
    }
    bot.request("POST", "/start", None, START, Unauthorized)
        .await;
    bot.request("POST", "/stop", None, STOP, Unauthorized).await;
    bot.rooms(&[]).await;
    bot.request("POST", "/start", None, b"not json", Unauthorized)
        .await;
    bot.request("GET", "/readyz", None, b"", Unauthorized).await;
    bot.request("GET", "/readyz", Some(AUTH), b"", Unavailable)
        .await;
    bot.finish().await;
}

#[tokio::test]
async fn routing_preserves_methods_escaping_queries_and_head_semantics() {
    let bot = Bot::start(2).await;
    for path in ["//status", "/a/../status", "/./status"] {
        bot.request("GET", path, Some(AUTH), b"", Redirect("/status"))
            .await;
    }
    for path in [
        "/status/",
        "/healthz/",
        "/",
        "/nope",
        "/STATUS",
        "/status%2F",
    ] {
        bot.request("GET", path, Some(AUTH), b"", Missing).await;
    }
    for path in ["/status?x=1", "/st%61tus"] {
        bot.request("GET", path, Some(AUTH), b"", Rooms(&[])).await;
    }
    bot.request(
        "GET",
        "//status?x=1&y=2",
        Some(AUTH),
        b"",
        Redirect("/status?x=1&y=2"),
    )
    .await;
    for path in ["/st%zz", "/st%E2%82", "/status?x=%ff"] {
        bot.request("GET", path, Some(AUTH), b"", MalformedTarget)
            .await;
    }
    bot.request("POST", "//start", Some(AUTH), b"", Redirect("/start"))
        .await;
    bot.request("HEAD", "//status", Some(AUTH), b"", Redirect("/status"))
        .await;
    for (method, path, allow) in [
        ("POST", "/status", "GET, HEAD"),
        ("GET", "/start", "POST"),
        ("DELETE", "/healthz", "GET, HEAD"),
        ("OPTIONS", "/start", "POST"),
        ("PUT", "/stop", "POST"),
        ("GET", "/stop", "POST"),
    ] {
        bot.request(method, path, Some(AUTH), b"", Method(allow))
            .await;
    }
    bot.request("HEAD", "/healthz", Some(AUTH), b"", Healthy)
        .await;
    bot.request("HEAD", "/status", Some(AUTH), b"", Rooms(&[]))
        .await;
    bot.request("HEAD", "/status", None, b"", Unauthorized)
        .await;
    bot.request("OPTIONS", "/status", None, b"", Method("GET, HEAD"))
        .await;
    bot.request("GET", "/healthz", Some(AUTH), b"", Healthy)
        .await;
    bot.finish().await;
}

#[tokio::test]
async fn strict_start_never_admits_an_ambiguous_room() {
    let mut bot = Bot::start(40).await;
    for value in [
        "",
        "{}",
        r#"{"room":"a"}"#,
        r#"{"token":"t"}"#,
        r#"{"room":null,"token":null}"#,
        "null",
        "[]",
        r#"["room","token"]"#,
        r#"{"room":5,"token":"t"}"#,
        r#"{"room":"a","token":{"x":1}}"#,
        r#"{"room":"a","token":true}"#,
        r#"{"room":"","token":""}"#,
        r#"{"room":"a","token":"t""#,
        r#"{"room":"a","token":"t",}"#,
        r#"{"room":"a\x","token":"t"}"#,
        r#"{"room":"a","token":"t","x":}"#,
        "{\"room\":\"a\nb\",\"token\":\"t\"}",
        "{'room':'a','token':'t'}",
        r#"{"ROOM":"upper","Token":"t"}"#,
        r#"{"room":"a","room":"b","token":"t"}"#,
        r#"{"room":"a","ro\u006fm":"b","token":"t"}"#,
        r#"{"room":"extra","token":"t","x":[1,2.5e3,true,null,{"y":"z"}]}"#,
        r#"{"room":"sur\ud800rogate","token":"t"}"#,
        r#"{"room":"kelvin","to\u212Aen":"t"}"#,
        r#"{"room":"a","token":"t"} {}"#,
    ] {
        bot.post("/start", value.as_bytes(), Invalid).await;
    }
    bot.post(
        "/start",
        b"{\"room\":\"bad\xffbyte\",\"token\":\"t\"}",
        Invalid,
    )
    .await;
    bot.post(
        "/start",
        b"{\"room\":\"bad\xe2\x82\",\"token\":\"t\"}",
        Invalid,
    )
    .await;
    for value in [
        format!(r#"{{"room":"big2","token":"{}"}}"#, "x".repeat(9000)),
        format!(
            r#"{{"room":"trail","token":"t"}} {}"#,
            "garbage".repeat(4000)
        ),
        format!(
            r#"{{"room":"deep","token":"t","x":{}{}}}"#,
            "[".repeat(4000),
            "]".repeat(4000)
        ),
        format!(
            r#"{{"room":"deep2","token":"t","x":{}{}}}"#,
            "[".repeat(5000),
            "]".repeat(5000)
        ),
    ] {
        bot.post("/start", value.as_bytes(), Invalid).await;
    }
    let mut body = br#"{"room":"big","token":"t"}"#.to_vec();
    body.resize(8193, b' ');
    bot.post("/start", &body, Invalid).await;
    bot.rooms(&[]).await;
    for value in [
        r#"{"room":"r<1>&\u2028end","token":"t"}"#,
        r#"{"room":"café-😀","token":"t"}"#,
        r#"{"room":"q\"uote\\back","token":"t"}"#,
    ] {
        bot.post("/start", value.as_bytes(), Accepted).await;
        bot.joins.wait_for_join().await;
    }
    bot.post("/start", &body[..8192], Accepted).await;
    bot.joins.wait_for_join().await;
    for value in [
        "",
        r#"{"token":"x"}"#,
        r#"{"room":5}"#,
        r#"{"room":null}"#,
        r#"{"ROOM":"never","extra":1}"#,
        r#"{"room":"big","token":"t"}"#,
        r#"{"room":"big","room":"big"}"#,
        r#"["big"]"#,
    ] {
        bot.post("/stop", value.as_bytes(), Invalid).await;
    }
    bot.post("/stop", br#"{"room":"never-started"}"#, Accepted)
        .await;
    bot.rooms(&["big", "café-😀", "q\"uote\\back", "r<1>&\u{2028}end"])
        .await;
    bot.drain().await;
    bot.finish().await;
}

#[tokio::test]
async fn stopping_keeps_capacity_and_duplicate_active_starts_share_one_join() {
    let mut bot = Bot::start(1).await;
    let other = br#"{"room":"room-b","token":"t"}"#;
    bot.post("/start", START, Accepted).await;
    bot.joins.wait_for_join().await;
    bot.post("/start", other, Busy).await;
    bot.post("/start", br#"{"room":"room-a","token":"other"}"#, Accepted)
        .await;
    bot.rooms(&["room-a"]).await;
    bot.post("/start", br#"{"room":"room-c"}"#, Invalid).await;
    bot.post("/stop", STOP, Accepted).await;
    bot.rooms(&["room-a"]).await;
    bot.post("/start", START, Busy).await;
    bot.post("/start", other, Busy).await;
    bot.post("/stop", STOP, Accepted).await;
    bot.drain().await;
    bot.post("/start", other, Accepted).await;
    bot.joins.wait_for_join().await;
    bot.rooms(&["room-b"]).await;
    bot.drain().await;
    bot.finish().await;
}

#[tokio::test]
async fn zero_capacity_refuses_all_rooms() {
    let bot = Bot::start(0).await;
    bot.post("/start", START, Busy).await;
    bot.rooms(&[]).await;
    bot.finish().await;
}

#[tokio::test]
async fn startup_refuses_non_loopback_missing_tokens_and_occupied_sockets() {
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied = busy.local_addr().unwrap().to_string();
    for (addr, token, reason) in [
        ("0.0.0.0:7890", TOKEN, "must bind loopback only"),
        (":7890", TOKEN, "has no host"),
        ("example.com:7890", TOKEN, "is not an IP or \"localhost\""),
        ("127.0.0.1", TOKEN, "missing port in address"),
        ("::1:7890", TOKEN, "too many colons in address"),
        ("127.0.0.1:7890", "", "ASR_TOKEN is required"),
        (occupied.as_str(), TOKEN, "address already in use"),
    ] {
        let proc = spawn(&[
            ("ASR_LISTEN".into(), addr.into()),
            ("ASR_TOKEN".into(), token.into()),
            ("LIVEKIT_URL".into(), "ws://127.0.0.1:1".into()),
        ]);
        let (code, lines) = proc.finish().await;
        assert_eq!(code, 1, "{addr}");
        assert_eq!(lines.len(), 1, "{addr}");
        let msg = if addr == occupied {
            "control server failed"
        } else {
            "refusing to start"
        };
        let err = lines[0]["err"].as_str().unwrap();
        assert!(err.contains(reason), "{addr}: {err}");
        if !token.is_empty() {
            assert!(err.contains(addr));
        }
        assert!(!err.contains(TOKEN));
        assert_eq!(lines[0], json!({"level":"ERROR","msg":msg,"err":err}));
    }
}

async fn normal_stop(interrupt: bool) {
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let mut env = vec![
        ("ASR_LISTEN".into(), addr.clone()),
        ("ASR_TOKEN".into(), TOKEN.into()),
        ("LIVEKIT_URL".into(), "ws://livekit.example:7880".into()),
        ("FUNASR_URL".into(), "ws://funasr.example:10096".into()),
    ];
    if !interrupt {
        env.push(("ASR_MAX_MEETINGS".into(), "3".into()));
        env.push(("ASR_MAX_ACTIVE_TRACKS".into(), "5".into()));
    }
    let proc = spawn(&env);
    wait_ready(port).await;
    if interrupt {
        proc.interrupt()
    } else {
        proc.terminate()
    }
    let (code, lines) = proc.finish().await;
    assert_eq!(code, 0);
    let (max_meetings, max_active_tracks) = if interrupt { (2, 4) } else { (3, 5) };
    assert_eq!(
        lines,
        [
            json!({"level":"INFO","msg":"asrbotd listening","addr":addr,"livekit_url":"ws://livekit.example:7880","funasr_url":"ws://funasr.example:10096","max_meetings":max_meetings,"max_active_tracks":max_active_tracks}),
            json!({"level":"INFO","msg":"shutting down"})
        ]
    );
}

#[tokio::test]
async fn graceful_stop_on_sigterm() {
    normal_stop(false).await;
}

#[tokio::test]
async fn graceful_stop_on_sigint() {
    normal_stop(true).await;
}
