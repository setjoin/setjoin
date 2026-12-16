//! The signal proxy must preserve both ends of each HTTP or WebSocket session.
//! The loopback SFU owns room admission, frame responses and server closes.
use crate::common;
#[path = "common/meet_fixture.rs"]
mod meet_fixture;
use common::BoxError;
use futures_util::{FutureExt, SinkExt, StreamExt};
use http_body_util::{combinators::BoxBody, BodyExt, Full, StreamBody};
use hyper::body::{Bytes, Frame, Incoming};
use hyper::HeaderMap;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use setjoin_conformance::check;
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::{rtc::RtcRoute, TrustedProxies};
use setjoind::{Config, Gateway, RouteTable};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio_tungstenite::tungstenite::{protocol::Role, Message};
use tokio_tungstenite::WebSocketStream;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
#[derive(Default)]
struct Transcript {
    messages: Mutex<Vec<Value>>,
    closed: tokio::sync::Notify,
}
type Sfu = Arc<Transcript>;
type SfuBody = BoxBody<Bytes, Infallible>;

macro_rules! cases {
    ($($name:ident = $case:literal;)*) => {$(
        #[tokio::test]
        async fn $name() -> Result<(), BoxError> {
            run($case).await
        }
    )*};
}

cases! {
    bare_ws_session = "bare-ws-session";
    bare_ws_bad_token = "bare-ws-bad-token";
    bare_other_room = "bare-other-room";
    bare_server_close = "bare-server-close";
    bare_plain_get = "bare-plain-get";
    bare_post_body = "bare-post-body";
    bare_upstream_down = "bare-upstream-down";
    sub_ws_session = "sub-ws-session";
    sub_validate_denied = "sub-validate-denied";
    sub_other_room = "sub-other-room";
    sub_unclean_redirect = "sub-unclean-redirect";
    sub_escaped_path = "sub-escaped-path";
    sub_gzip_decoded = "sub-gzip-decoded";
    sub_gzip_client = "sub-gzip-client";
    sub_spoofed_headers = "sub-spoofed-headers";
    sub_response_headers = "sub-response-headers";
    sub_chunked = "sub-chunked";
    sub_head = "sub-head";
    sub_upgrade_mismatch = "sub-upgrade-mismatch";
    sub_member_cookie = "sub-member-cookie";
}

/// The request path a case sends through the front door.
fn target(case: &str) -> &'static str {
    match case {
        "bare-ws-session" => "/rtc?access_token=good&auto_subscribe=1",
        "bare-ws-bad-token" => "/rtc?access_token=bad",
        "bare-other-room" => "/rtc?access_token=room-b",
        "bare-server-close" => "/rtc?access_token=good&close=1",
        "bare-plain-get" => "/rtc",
        "bare-post-body" => "/rtc",
        "bare-upstream-down" => "/rtc?access_token=good",
        "sub-ws-session" => "/rtc/rtc/v1?access_token=good&protocol=15&sdk=js",
        "sub-validate-denied" => "/rtc/rtc/validate?access_token=bad",
        "sub-other-room" => "/rtc/rtc/validate?access_token=room-b",
        "sub-unclean-redirect" => "/rtc//rtc/./x/../v1?access_token=good",
        "sub-escaped-path" => "/rtc/rtc/a%20b%2Fc%21?x=1&y=%20",
        "sub-gzip-decoded" | "sub-gzip-client" => "/rtc/gzip",
        "sub-spoofed-headers" => "/rtc/echo",
        "sub-response-headers" => "/rtc/headers",
        "sub-chunked" => "/rtc/chunked",
        "sub-head" => "/rtc/echo",
        "sub-upgrade-mismatch" => "/rtc/mismatch",
        "sub-member-cookie" => "/rtc/rtc/v1?access_token=good",
        _ => unreachable!("unknown case"),
    }
}

fn websocket(case: &str) -> bool {
    matches!(
        case,
        "bare-ws-session"
            | "bare-ws-bad-token"
            | "bare-other-room"
            | "bare-server-close"
            | "bare-upstream-down"
            | "sub-ws-session"
            | "sub-upgrade-mismatch"
            | "sub-member-cookie"
    )
}

async fn sfu(events: Sfu) -> Result<SocketAddr, BoxError> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let events = events.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req| {
                    let events = events.clone();
                    async move { Ok::<_, Infallible>(peer(req, events).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });
    Ok(addr)
}

fn full(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Response<SfuBody> {
    let mut b = Response::builder().status(status);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    b.body(Full::new(Bytes::copy_from_slice(body)).boxed())
        .unwrap()
}

async fn peer(mut req: Request<Incoming>, events: Sfu) -> Response<SfuBody> {
    let target = req
        .uri()
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_owned();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or("").to_owned();
    let mut headers = serde_json::Map::new();
    for (k, v) in req.headers() {
        let name = k.as_str();
        let value = v.to_str().unwrap_or("<binary>");
        let slot = headers.entry(name.to_owned()).or_insert(json!([]));
        slot.as_array_mut().unwrap().push(json!(value));
    }
    let wants_upgrade = req.headers().contains_key("upgrade");
    let method = req.method().to_string();
    let key = req
        .headers()
        .get("sec-websocket-key")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let on_upgrade = hyper::upgrade::on(&mut req);
    let accept_gzip = req
        .headers()
        .get("accept-encoding")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("gzip"));
    let body = req.into_body().collect().await.unwrap().to_bytes();
    let note = |extra: Value| {
        let mut entry = json!({"method":method,"target":target,"headers":headers,
            "body":body.to_vec()});
        entry
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().cloned().unwrap_or_default());
        events
            .messages
            .lock()
            .unwrap()
            .push(json!({"request":entry}));
    };
    let token = query
        .split('&')
        .find_map(|p| p.strip_prefix("access_token="))
        .unwrap_or("");
    if path == "/mismatch" {
        note(json!({}));
        return full(101, &[("connection", "upgrade"), ("upgrade", "h2c")], b"");
    }
    if wants_upgrade {
        note(json!({}));
        match token {
            "good" => {}
            "room-b" => {
                return full(
                    403,
                    &[("content-type", "text/plain; charset=utf-8")],
                    b"permission denied\n",
                )
            }
            _ => {
                return full(
                    401,
                    &[("content-type", "text/plain; charset=utf-8")],
                    b"invalid token\n",
                )
            }
        }
        let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(
            key.unwrap_or_default().as_bytes(),
        );
        let close_first = query.contains("close=1");
        tokio::spawn(async move {
            let Ok(upgraded) = on_upgrade.await else {
                return;
            };
            let mut ws =
                WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, None).await;
            if close_first {
                let _ = ws.send(Message::Text("hello from sfu".into())).await;
                let _ = ws
                    .close(Some(tokio_tungstenite::tungstenite::protocol::CloseFrame {
                        code: 4000.into(),
                        reason: "sfu says bye".into(),
                    }))
                    .await;
            }
            while let Some(Ok(msg)) = ws.next().await {
                let seen = match &msg {
                    Message::Text(t) => json!({"text": t.as_str()}),
                    Message::Binary(b) => json!({"binary": b.to_vec()}),
                    Message::Ping(p) => json!({"ping": p.to_vec()}),
                    Message::Pong(p) => json!({"pong": p.to_vec()}),
                    Message::Close(c) => {
                        json!({"close": c.as_ref().map(|c| json!({"code":u16::from(c.code),"reason":c.reason.as_str()}))})
                    }
                    Message::Frame(_) => continue,
                };
                events.messages.lock().unwrap().push(seen);
                if matches!(&msg, Message::Close(_)) {
                    events.closed.notify_one();
                }
                match msg {
                    Message::Text(t) if t.as_str() == "ping-me" => {
                        let _ = ws.send(Message::Ping(vec![9, 9].into())).await;
                    }
                    Message::Text(t) => {
                        let _ = ws.send(Message::Text(format!("echo:{t}").into())).await;
                    }
                    Message::Binary(b) => {
                        let mut doubled = b.to_vec();
                        doubled.reverse();
                        let _ = ws.send(Message::Binary(doubled.into())).await;
                    }
                    _ => {}
                }
            }
        });
        return full(
            101,
            &[
                ("connection", "Upgrade"),
                ("upgrade", "websocket"),
                ("sec-websocket-accept", &accept),
                ("sec-websocket-protocol", "livekit"),
                ("x-sfu-node", "node-1"),
            ],
            b"",
        );
    }
    note(json!({}));
    match path.as_str() {
        "/rtc/v1" | "/validate" | "/v1/validate" => match token {
            "good" => full(
                200,
                &[("content-type", "text/plain; charset=utf-8")],
                b"success",
            ),
            "room-b" => full(
                403,
                &[("content-type", "text/plain; charset=utf-8")],
                b"permission denied\n",
            ),
            _ => full(
                401,
                &[("content-type", "text/plain; charset=utf-8")],
                b"invalid token\n",
            ),
        },
        "/gzip" => {
            if accept_gzip {
                use std::io::Write;
                let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
                z.write_all(b"compressed signal answer").unwrap();
                full(
                    200,
                    &[
                        ("content-type", "text/plain; charset=utf-8"),
                        ("content-encoding", "gzip"),
                    ],
                    &z.finish().unwrap(),
                )
            } else {
                full(
                    200,
                    &[("content-type", "text/plain; charset=utf-8")],
                    b"plain signal answer",
                )
            }
        }
        "/headers" => full(
            200,
            &[
                ("content-type", "application/json"),
                ("x-content-type-options", "sfu-value"),
                ("cache-control", "max-age=60"),
                ("set-cookie", "a=1; Path=/"),
                ("set-cookie", "b=2; Path=/"),
                ("keep-alive", "timeout=5"),
                ("x-sfu-node", "node-2"),
                ("location", "/elsewhere"),
            ],
            b"{}",
        ),
        "/chunked" => {
            let chunks = futures_util::stream::iter(
                ["one,", "two,", "three"].map(|c| Ok::<_, Infallible>(Frame::data(Bytes::from(c)))),
            );
            Response::builder()
                .status(200)
                .header("content-type", "text/plain; charset=utf-8")
                .body(BodyExt::boxed(StreamBody::new(chunks)))
                .unwrap()
        }
        _ => full(
            200,
            &[
                ("content-type", "application/json"),
                ("x-sfu-node", "node-3"),
            ],
            json!({"path":path}).to_string().as_bytes(),
        ),
    }
}

/// Everything the client saw of a plain (non-upgrade) answer.
async fn plain(
    addr: SocketAddr,
    method: &str,
    case: &str,
    extra: &[(&str, &str)],
    body: &'static str,
) -> Result<Value, BoxError> {
    let mut b = Request::builder()
        .method(method)
        .uri(target(case))
        .header("host", "mail.test")
        .header("x-request-id", "meet5-rtc");
    for (k, v) in extra {
        b = b.header(*k, *v);
    }
    let resp = common::send(addr, b.body(common::full(body))?).await;
    let (parts, body) = resp.into_parts();
    verify_http(
        case,
        parts.status.as_u16(),
        parts.headers,
        &body.collect().await?.to_bytes(),
    )?;
    Ok(json!([]))
}

fn verify_http(case: &str, code: u16, mut headers: HeaderMap, body: &[u8]) -> Result<(), BoxError> {
    const TEXT: &str = "text/plain; charset=utf-8";
    const JSON: &str = "application/json";
    let mut extra = vec![];
    let (status, content, expected) = match case {
        "bare-ws-bad-token" => (401, Some(TEXT), b"invalid token\n".to_vec()),
        "bare-other-room" => (403, Some(TEXT), b"permission denied\n".to_vec()),
        "bare-upstream-down" | "sub-upgrade-mismatch" => (502, None, vec![]),
        "sub-unclean-redirect" => {
            let location = "/rtc/rtc/v1?access_token=good";
            extra.push(("location", location));
            (
                307,
                Some("text/html; charset=utf-8"),
                format!("<a href=\"{location}\">Temporary Redirect</a>.\n\n").into_bytes(),
            )
        }
        "sub-gzip-client" | "sub-gzip-decoded" => {
            let msg = b"compressed signal answer";
            if case == "sub-gzip-client" {
                use std::io::Read;
                extra.push(("content-encoding", "gzip"));
                let mut plain = vec![];
                flate2::read::GzDecoder::new(body).read_to_end(&mut plain)?;
                assert_eq!(plain, msg);
                check::reply(code, &headers, body, 200, Some(TEXT))?;
                check::api_headers(&headers, "meet5-rtc", &extra)?;
                return Ok(());
            }
            (200, Some(TEXT), msg.to_vec())
        }
        "sub-response-headers" => {
            let values = |name: &str| {
                headers
                    .get_all(name)
                    .iter()
                    .map(|s| s.to_str().unwrap())
                    .collect::<Vec<_>>()
            };
            assert_eq!(values("set-cookie"), ["a=1; Path=/", "b=2; Path=/"]);
            assert_eq!(values("x-content-type-options"), ["nosniff", "sfu-value"]);
            headers.remove("set-cookie");
            headers.insert("x-content-type-options", "nosniff".parse()?);
            extra.extend([("x-sfu-node", "node-2"), ("location", "/elsewhere")]);
            (200, Some(JSON), b"{}".to_vec())
        }
        "sub-chunked" => {
            extra.push(("transfer-encoding", "chunked"));
            check::header(&headers, "content-length", None)?;
            (200, Some(TEXT), b"one,two,three".to_vec())
        }
        "bare-plain-get"
        | "bare-post-body"
        | "sub-head"
        | "sub-spoofed-headers"
        | "sub-escaped-path"
        | "sub-validate-denied"
        | "sub-other-room" => {
            extra.push(("x-sfu-node", "node-3"));
            let path = match case {
                "bare-plain-get" | "bare-post-body" => "/",
                "sub-escaped-path" => "/rtc/a%20b/c%21",
                "sub-validate-denied" | "sub-other-room" => "/rtc/validate",
                _ => "/echo",
            };
            let entity = serde_json::to_vec(&json!({"path":path}))?;
            if case == "sub-head" {
                check::header(&headers, "content-length", Some(&entity.len().to_string()))?;
            }
            (
                200,
                Some(JSON),
                if case == "sub-head" { vec![] } else { entity },
            )
        }
        _ => return Err(format!("unexpected HTTP response in {case}").into()),
    };
    assert_eq!(code, status, "{case}");
    assert_eq!(body, expected, "{case}");
    check::header(&headers, "content-type", content)?;
    if !matches!(case, "sub-chunked" | "sub-head") {
        check::reply(code, &headers, body, status, content)?;
    }
    check::api_headers(&headers, "meet5-rtc", &extra)?;
    Ok(())
}

fn signal_frames(server_close: bool) -> (Vec<Value>, Vec<Value>) {
    if server_close {
        let close = json!({"close":{"code":4000,"reason":"sfu says bye"}});
        return (
            vec![close.clone()],
            vec![json!({"text":"hello from sfu"}), close],
        );
    }
    let close = json!({"close":{"code":1000,"reason":"client done"}});
    (
        vec![
            json!({"text":"hello"}),
            json!({"binary":[1,2,3]}),
            json!({"text":"ping-me"}),
            json!({"pong":[9,9]}),
            close.clone(),
        ],
        vec![
            json!({"text":"echo:hello"}),
            json!({"binary":[3,2,1]}),
            json!({"ping":[9,9]}),
            close,
        ],
    )
}

fn verify_frames(server_close: bool, sent: &[Value], received: &[Value]) -> Result<(), String> {
    let (up, down) = signal_frames(server_close);
    check::same("SFU frames", &json!(up), &json!(sent))?;
    check::same("client frames", &json!(down), &json!(received))
}

/// One WebSocket session through the front door.
async fn session(
    addr: SocketAddr,
    case: &str,
    extra: &[(&str, &str)],
    client_key: &mut Option<String>,
) -> Result<Value, BoxError> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let mut request = format!("ws://mail.test{}", target(case)).into_client_request()?;
    let key = request.headers()["sec-websocket-key"].to_str()?.to_owned();
    let expected_accept =
        tokio_tungstenite::tungstenite::handshake::derive_accept_key(key.as_bytes());
    *client_key = Some(key);
    {
        let h = request.headers_mut();
        h.insert("origin", "http://mail.test".parse()?);
        h.insert("x-request-id", "meet5-rtc".parse()?);
        h.insert("sec-websocket-protocol", "livekit".parse()?);
        for (k, v) in extra {
            h.append(
                hyper::header::HeaderName::from_bytes(k.as_bytes())?,
                v.parse()?,
            );
        }
    }
    let stream = tokio::net::TcpStream::connect(addr).await?;
    let handshake = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tokio_tungstenite::client_async(request, stream),
    )
    .await?;
    let (mut ws, response) = match handshake {
        Ok(pair) => pair,
        Err(tokio_tungstenite::tungstenite::Error::Http(response)) => {
            let (parts, body) = response.into_parts();
            verify_http(
                case,
                parts.status.as_u16(),
                parts.headers,
                body.as_deref().unwrap_or_default(),
            )?;
            return Ok(json!([]));
        }
        Err(other) => return Err(other.into()),
    };
    assert_eq!(response.status(), 101);
    let mut headers = response.into_parts().0.headers;
    check::header(&headers, "cache-control", None)?;
    check::header(&headers, "content-type", None)?;
    check::header(&headers, "content-length", None)?;
    check::header(&headers, "sec-websocket-accept", Some(&expected_accept))?;
    headers.remove("sec-websocket-accept");
    // An upgraded stream omits the HTTP body cache directive; check the common fields too.
    headers.insert("cache-control", "no-store".parse()?);
    check::api_headers(
        &headers,
        "meet5-rtc",
        &[
            ("connection", "upgrade"),
            ("upgrade", "websocket"),
            ("sec-websocket-protocol", "livekit"),
            ("x-sfu-node", "node-1"),
        ],
    )?;
    let mut seen = Vec::new();
    let mut script: Vec<Message> = vec![
        Message::Text("hello".into()),
        Message::Binary(vec![1, 2, 3].into()),
        Message::Text("ping-me".into()),
    ];
    if case.contains("server-close") {
        script.clear();
    }
    let mut expect: i32 = match case {
        "bare-server-close" => 0,
        _ => 3,
    };
    for message in script {
        ws.send(message).await?;
    }
    let mut closing = false;
    loop {
        let next = tokio::time::timeout(std::time::Duration::from_secs(5), ws.next()).await;
        match next {
            Ok(Some(Ok(Message::Text(t)))) => {
                seen.push(json!({"text":t.as_str()}));
                expect = expect.saturating_sub(1);
            }
            Ok(Some(Ok(Message::Binary(b)))) => {
                seen.push(json!({"binary":b.to_vec()}));
                expect = expect.saturating_sub(1);
            }
            Ok(Some(Ok(Message::Ping(p)))) => {
                // Flush tungstenite's queued pong before sending our close frame.
                ws.flush().await?;
                seen.push(json!({"ping":p.to_vec()}));
                expect = expect.saturating_sub(1);
            }
            Ok(Some(Ok(Message::Pong(p)))) => seen.push(json!({"pong":p.to_vec()})),
            Ok(Some(Ok(Message::Close(c)))) => {
                let _ = ws.flush().await;
                seen.push(json!({"close":c.map(|c| json!({"code":u16::from(c.code),"reason":c.reason.as_str()}))}));
                break;
            }
            Ok(Some(Ok(Message::Frame(_)))) => {}
            Ok(Some(Err(error))) => {
                seen.push(json!({"error":format!("{error}")}));
                break;
            }
            Ok(None) => {
                seen.push(json!("eof"));
                break;
            }
            Err(_) => {
                seen.push(json!("timeout"));
                break;
            }
        }
        if expect == 0 && !closing && !case.contains("server-close") {
            closing = true;
            ws.send(Message::Close(Some(
                tokio_tungstenite::tungstenite::protocol::CloseFrame {
                    code: 1000.into(),
                    reason: "client done".into(),
                },
            )))
            .await?;
        }
    }
    Ok(json!(seen))
}

fn verify_peer(
    case: &str,
    addr: SocketAddr,
    cookie: &str,
    events: &[Value],
    client: &Value,
    client_key: Option<&str>,
) -> Result<(), BoxError> {
    let frames = client.as_array().ok_or("expected a frame list")?;
    if matches!(case, "sub-unclean-redirect" | "bare-upstream-down") {
        assert!(events.is_empty() && frames.is_empty());
        return Ok(());
    }
    let (request, upstream) = events.split_first().ok_or("missing SFU request")?;
    let mut h = json!({"host":[addr.to_string()],"x-forwarded-host":["mail.test"],"x-forwarded-for":["127.0.0.1"],"x-forwarded-proto":["http"],"x-request-id":["meet5-rtc"]});
    if case != "sub-head" {
        h["accept-encoding"] = json!(["gzip"]);
    }
    let (method, body) = match case {
        "bare-post-body" => {
            h["content-type"] = json!(["text/plain"]);
            h["content-length"] = json!(["signal body".len().to_string()]);
            ("POST", b"signal body".to_vec())
        }
        "sub-head" => ("HEAD", vec![]),
        _ => ("GET", vec![]),
    };
    if case == "sub-spoofed-headers" {
        h["user-agent"] = json!(["meet5/1"]);
        h["x-custom"] = json!(["kept"]);
    }
    if websocket(case) {
        h["connection"] = json!(["Upgrade"]);
        h["upgrade"] = json!(["websocket"]);
        h["sec-websocket-protocol"] = json!(["livekit"]);
        h["origin"] = json!(["http://mail.test"]);
        h["sec-websocket-version"] = json!(["13"]);
        h["sec-websocket-key"] = json!([client_key.ok_or("upgrade key")?]);
        if case == "sub-member-cookie" {
            h["cookie"] = json!([cookie]);
        }
    }
    let dest = match case {
        "sub-escaped-path" => "/rtc/a%20b/c%21?x=1&y=%20".to_owned(),
        _ => {
            let bare = target(case).strip_prefix("/rtc").ok_or("RTC mount")?;
            if bare.starts_with('/') {
                bare.to_owned()
            } else {
                format!("/{bare}")
            }
        }
    };
    let wanted = json!({"request":{"method":method,"target":dest,"headers":h,"body":body}});
    check::same("SFU request", &wanted, request)?;
    if matches!(
        case,
        "bare-ws-session" | "bare-server-close" | "sub-ws-session" | "sub-member-cookie"
    ) {
        verify_frames(case == "bare-server-close", upstream, frames)?;
    } else {
        assert!(upstream.is_empty() && frames.is_empty());
    }
    Ok(())
}

async fn run(case: &'static str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("meet5-rtc") else {
        return Ok(());
    };
    let c = db.connect().await?;
    let member = fixture::account(&c, "meet5-member").await?;
    let events: Sfu = Arc::default();
    let down = case.ends_with("upstream-down");
    let sfu_addr = if down {
        // A port nothing listens on: bind then release.
        let l = setjoin_conformance::ports::listener().await;
        let a = l.local_addr()?;
        drop(l);
        a
    } else {
        sfu(events.clone()).await?
    };
    let result = std::panic::AssertUnwindSafe(async {
        let exec = patient(db.app.as_deref().ok_or("RTC app pool required")?)?;
        let route = RtcRoute::new(
            exec,
            Arc::new(common::recovery_keys()),
            "mailserver".into(),
            true,
            sfu_addr,
        );
        let routes = RouteTable::default().with(route);
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            routes,
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
        let cookie = format!(
            "access_token={}",
            meet_fixture::token(member.user, "meet5-rtc")
        );
        let mut client_key = None;
        let client = match case {
            "bare-post-body" => {
                plain(
                    addr,
                    "POST",
                    case,
                    &[("content-type", "text/plain")],
                    "signal body",
                )
                .await?
            }
            "bare-plain-get" => plain(addr, "GET", case, &[], "").await?,
            "sub-head" => plain(addr, "HEAD", case, &[], "").await?,
            "sub-gzip-client" => {
                plain(addr, "GET", case, &[("accept-encoding", "gzip")], "").await?
            }
            "sub-spoofed-headers" => {
                plain(
                    addr,
                    "GET",
                    case,
                    &[
                        ("x-forwarded-for", "9.9.9.9"),
                        ("x-forwarded-host", "evil.test"),
                        ("x-forwarded-proto", "https"),
                        ("forwarded", "for=8.8.8.8"),
                        ("connection", "x-hop, keep-alive"),
                        ("x-hop", "dropped"),
                        ("te", "trailers, deflate"),
                        ("user-agent", "meet5/1"),
                        ("x-custom", "kept"),
                    ],
                    "",
                )
                .await?
            }
            "sub-member-cookie" => {
                session(addr, case, &[("cookie", &cookie)], &mut client_key).await?
            }
            c if websocket(c) => session(addr, c, &[], &mut client_key).await?,
            _ => plain(addr, "GET", case, &[], "").await?,
        };
        if matches!(
            case,
            "bare-ws-session" | "bare-server-close" | "sub-ws-session" | "sub-member-cookie"
        ) {
            tokio::time::timeout(std::time::Duration::from_secs(5), events.closed.notified())
                .await?;
        }
        server.abort();
        let _ = server.await;
        let upstream = events.messages.lock().unwrap().clone();
        verify_peer(
            case,
            sfu_addr,
            &cookie,
            &upstream,
            &client,
            client_key.as_deref(),
        )
    })
    .catch_unwind()
    .await;
    fixture::remove(&c, &member).await?;
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

fn patient(dsn: &str) -> Result<setjoin_pg::AppPool, BoxError> {
    let wait = std::time::Duration::from_secs(30);
    Ok(setjoin_pg::AppPool::from_dsn_with(
        dsn,
        2,
        setjoin_pg::Timeouts {
            pool_wait: wait,
            create: wait,
            statement: wait,
        },
    )
    .map_err(|e| e.0)?
    .with_audit_keys("22".repeat(32), String::new()))
}

#[test]
fn signal_transcript_requires_the_exact_frame_order_and_close() {
    let (sent, received) = signal_frames(false);
    assert_eq!(sent.len(), 5);
    assert_eq!(received.len(), 4);
    let mut swapped = sent.clone();
    swapped.swap(1, 2);
    assert!(verify_frames(false, &swapped, &received).is_err());
    assert!(verify_frames(false, &sent, &received[..3]).is_err());
    assert!(verify_frames(false, &sent, &received).is_ok());
}
