//! Assertions on the public push connection and complete event envelopes.
use super::*;
use futures_util::{SinkExt, StreamExt};
use hyper::HeaderMap;
use std::time::Duration;
use tokio_tungstenite::{tungstenite::Message, MaybeTlsStream, WebSocketStream};

pub type Socket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;
pub const REQUEST_ID: &str = "jmap-push-test";

/// The client library also verifies the handshake challenge against the
/// random key it generated. Check HTTP status and multiplicity here.
pub fn upgrade(response: &hyper::Response<Option<Vec<u8>>>) -> Result<(), BoxError> {
    if response.status() != 101 {
        return Err("expected a WebSocket upgrade".into());
    }
    let headers = response.headers();
    check::header(headers, "connection", Some("Upgrade"))?;
    check::header(headers, "upgrade", Some("websocket"))?;
    check::header(headers, "content-length", None)?;
    check::header(headers, "transfer-encoding", None)?;
    let accept = headers
        .get("sec-websocket-accept")
        .ok_or("missing upgrade challenge")?
        .to_str()?;
    check::header(headers, "sec-websocket-accept", Some(accept))?;
    let date = headers
        .get("date")
        .ok_or("missing handshake date")?
        .to_str()?;
    httpdate::parse_http_date(date).map_err(|_| "invalid date")?;
    check::header(headers, "date", Some(date))?;
    for name in headers.keys() {
        if !matches!(
            name.as_str(),
            "connection" | "upgrade" | "sec-websocket-accept" | "date"
        ) {
            return Err(format!("unexpected upgrade header {name}").into());
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub enum Failure {
    Plain(u16, &'static str),
    Unauthorized,
    Version,
}

impl Failure {
    pub fn check(self, actual: u16, headers: &HeaderMap, bytes: &[u8]) -> Result<(), BoxError> {
        let (status, text, extra) = match self {
            Self::Unauthorized => {
                framed(
                    actual,
                    headers,
                    bytes,
                    401,
                    "application/problem+json",
                    REQUEST_ID,
                    &[],
                )?;
                check::same(
                    "push problem",
                    &check::problem(401, "", "Unauthorized"),
                    &serde_json::from_slice(bytes)?,
                )?;
                return Ok(());
            }
            Self::Plain(status, text) => (status, text, &[][..]),
            Self::Version => (400, "Bad Request\n", &[("sec-websocket-version", "13")][..]),
        };
        framed(
            actual,
            headers,
            bytes,
            status,
            "text/plain; charset=utf-8",
            REQUEST_ID,
            extra,
        )?;
        if bytes != text.as_bytes() {
            return Err(format!("unexpected push refusal for HTTP {status}").into());
        }
        Ok(())
    }
}

pub fn unsupported() -> Value {
    json!({"@type":"error","type":"urn:ietf:params:jmap:error:unknownType","status":400,"detail":"unknown @type"})
}

pub async fn text(socket: &mut Socket) -> Result<String, BoxError> {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match socket.next().await.ok_or("no WebSocket frame")?? {
                Message::Ping(_) => socket.flush().await?,
                Message::Text(s) => return Ok(s.to_string()),
                _ => return Err("expected a WebSocket text frame".into()),
            }
        }
    })
    .await?
}

pub async fn frame(socket: &mut Socket, want: &Value) -> Result<(), BoxError> {
    let raw = text(socket).await?;
    check::same("push frame", want, &serde_json::from_str(&raw)?)?;
    Ok(())
}

/// An ignored request must not leave a reply queued before this barrier.
pub async fn ready(socket: &mut Socket) -> Result<(), BoxError> {
    socket
        .send(Message::Text(r#"{"@type":"ready"}"#.into()))
        .await?;
    frame(socket, &unsupported()).await
}

pub fn change(mailbox: i64, email: i64, boxes: i64, threads: i64, all: bool) -> Value {
    let mut types =
        json!({"Email":email.to_string(),"Mailbox":boxes.to_string(),"Thread":threads.to_string()});
    if all {
        for name in ["Calendar", "CalendarEvent", "Contact", "Task"] {
            types[name] = json!("0");
        }
    }
    json!({"@type":"StateChange","changed":{mailbox.to_string():types}})
}

pub async fn active(address: std::net::SocketAddr) -> Result<(), BoxError> {
    let response = crate::common::send(
        address,
        hyper::Request::builder()
            .uri(format!("http://{address}/_gateway/metrics"))
            .body(crate::common::full(""))?,
    )
    .await;
    if response.status() != 200
        || !setjoin_conformance::active_metrics(std::str::from_utf8(
            &crate::common::body_bytes(response).await,
        )?)
    {
        return Err("missing active gateway metrics".into());
    }
    Ok(())
}

use hyper::{body::Incoming, Response};
use setjoin_conformance::fixture;

pub fn stream_headers(response: &Response<Incoming>, head: bool) -> Result<(), BoxError> {
    if response.status() != 200 {
        return Err(format!("expected an SSE stream, got {}", response.status()).into());
    }
    let headers = response.headers();
    check::header(headers, "content-length", None)?;
    check::header(headers, "content-type", Some("text/event-stream"))?;
    check::header(headers, "transfer-encoding", (!head).then_some("chunked"))?;
    let mut extra = vec![("connection", "keep-alive"), ("x-accel-buffering", "no")];
    if !head {
        extra.push(("transfer-encoding", "chunked"));
    }
    check::api_headers_with_cache(headers, REQUEST_ID, "no-cache", &extra)?;
    Ok(())
}

pub fn event(name: &str, data: &str) -> String {
    format!("event: {name}\ndata: {data}\n\n")
}

pub fn initial_state(account: &fixture::Account) -> String {
    event("state", &change(account.mailbox, 0, 0, 0, true).to_string())
}

pub fn expect_frame(wanted: &str, observed: &str) -> Result<(), BoxError> {
    if wanted != observed {
        let kind = wanted.lines().next().unwrap_or("empty response");
        return Err(format!(
            "invalid SSE frame for {kind}, expected {} bytes, got {}",
            wanted.len(),
            observed.len()
        )
        .into());
    }
    Ok(())
}
