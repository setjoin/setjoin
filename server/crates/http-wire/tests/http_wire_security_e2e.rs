#![forbid(unsafe_code)]
#![cfg(feature = "wire")]

use std::convert::Infallible;

use bytes::Bytes;
use futures_util::stream;
use http_body_util::{BodyExt, StreamBody};
use hyper::{
    body::{Frame, Incoming},
    header::HeaderValue,
    server::conn::http1,
    service::service_fn,
    Request,
};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use setjoin_http_wire::{
    input::{read_body, read_bounded_json, JsonBodyError},
    parse_ranges, response,
};
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn problem_detail_cannot_split_http_headers_or_override_status() {
    const DETAIL: &str = "invalid \"status\":200\r\nX-Injected: yes\r\n\r\nextra";
    let (mut client, server) = duplex(8192);
    let handler = service_fn(|_: Request<Incoming>| async {
        Ok::<_, Infallible>(response::instance_problem::<Infallible>(
            400,
            DETAIL,
            "/items",
            Some("en\r\nX-Injected: language"),
            "https",
            "id\r\nX-Injected: request",
        ))
    });
    let serve = tokio::spawn(http1::Builder::new().serve_connection(TokioIo::new(server), handler));
    client
        .write_all(b"GET /items HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut wire = String::new();
    client.read_to_string(&mut wire).await.unwrap();
    serve.await.unwrap().unwrap();

    let (headers, body) = wire.split_once("\r\n\r\n").unwrap();
    let headers = headers.to_ascii_lowercase();
    assert!(headers.starts_with("http/1.1 400 "));
    for forbidden in [
        "x-injected:",
        "content-language:",
        "x-request-id:",
        "transfer-encoding:",
    ] {
        assert!(!headers.contains(forbidden), "{forbidden}");
    }
    for expected in [
        "content-type: application/problem+json",
        "cache-control: no-store",
        "x-content-type-options: nosniff",
    ] {
        assert!(headers.lines().any(|line| line == expected), "{expected}");
    }
    let lengths: Vec<_> = headers
        .lines()
        .filter_map(|line| line.strip_prefix("content-length: "))
        .collect();
    assert_eq!(lengths, [body.len().to_string()]);
    assert!(!body.contains('\r'));
    assert_eq!(body.lines().count(), 1);
    assert_eq!(
        serde_json::from_str::<Value>(body).unwrap(),
        json!({
            "type": "about:blank", "title": "Bad Request", "status": 400,
            "detail": DETAIL, "instance": "/items"
        })
    );
}

#[test]
fn request_id_limit_is_in_bytes_and_invalid_ids_are_replaced() {
    let valid = "a".repeat(64);
    let inbound = HeaderValue::from_str(&valid).unwrap();
    assert_eq!(response::request_id(Some(&inbound), [0; 16]), valid);
    let valid = "é".repeat(32);
    let inbound = HeaderValue::from_str(&valid).unwrap();
    assert_eq!(response::request_id(Some(&inbound), [0; 16]), valid);
    for invalid in [
        HeaderValue::from_str(&format!("{}é", "a".repeat(63))).unwrap(),
        HeaderValue::from_str("a\u{0080}b").unwrap(),
        HeaderValue::from_str("a\u{00a0}b").unwrap(),
        HeaderValue::from_str("a\u{2028}b").unwrap(),
        HeaderValue::from_static("a\tb"),
        HeaderValue::from_static("a b"),
        HeaderValue::from_bytes(b"\xff").unwrap(),
    ] {
        assert_eq!(
            response::request_id(Some(&invalid), [0; 16]),
            "00000000-0000-4000-8000-000000000000"
        );
    }
}

#[tokio::test]
async fn invalid_operation_header_preserves_only_safe_correlation() {
    for operation in [
        "abc\rX-Injected: yes",
        "abc\nX-Injected: yes",
        "abc\r\nX-Injected: yes",
    ] {
        let reply = response::unknown_effect::<Infallible>(operation, "https", "req-7");
        assert_eq!(reply.status(), 503);
        assert_eq!(reply.headers()["x-request-id"], "req-7");
        assert!(!reply.headers().contains_key("x-operation-id"));
        assert!(!reply.headers().contains_key("x-injected"));
        let bytes = reply.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap(),
            json!({
                "type": "about:blank", "title": "Service Unavailable", "status": 503,
                "detail": "operation outcome unknown", "instance": ""
            })
        );
    }
}

fn split_request(
    first: &'static [u8],
    second: &'static [u8],
) -> Request<impl hyper::body::Body<Data = Bytes> + Unpin> {
    let frames =
        [first, second].map(|part| Ok::<_, Infallible>(Frame::data(Bytes::from_static(part))));
    Request::new(StreamBody::new(stream::iter(frames)))
}

#[tokio::test]
async fn cumulative_limit_includes_whitespace_after_a_complete_document() {
    let request = || split_request(b"{}", b" ");
    assert_eq!(read_body(&mut request(), 2).await, Err(413));
    assert_eq!(
        read_bounded_json::<Value>(&mut request(), 2).await,
        Err(JsonBodyError::TooLarge)
    );
    assert_eq!(
        read_bounded_json::<Value>(&mut request(), 3).await,
        Ok(json!({}))
    );
}

#[tokio::test]
async fn json_validation_spans_frame_boundaries_and_checks_the_entire_document() {
    use JsonBodyError::{Invalid, Trailing};
    for (first, second, error) in [
        (
            &br#"{"rows":[{"id":1,"\u00"#[..],
            &br#"69d":2}]}"#[..],
            Invalid,
        ),
        (br#"{"v":"\uD800"#, br#""}"#, Invalid),
        (b"{\"v\":\"\xc3", b"(\"}", Invalid),
        (b"{\"v\":", b"}", Invalid),
        (b"{}", b"\r\n[]", Trailing),
    ] {
        let mut request = split_request(first, second);
        assert_eq!(
            read_bounded_json::<Value>(&mut request, first.len() + second.len()).await,
            Err(error),
            "{first:?} {second:?}"
        );
    }
    let mut valid = split_request(b"{\"v\":\"\xc3", b"\xa9\"}");
    assert_eq!(
        read_bounded_json::<Value>(&mut valid, 10).await,
        Ok(json!({"v": "é"}))
    );
}

#[test]
fn ranges_clip_signed_maximum_but_reject_overflow_even_after_a_valid_member() {
    assert_eq!(
        parse_ranges("bytes=8-,6-9223372036854775807,-9223372036854775807", 8),
        Ok(vec![(6, 2), (0, 8)])
    );
    assert_eq!(parse_ranges("bytes=8-,9-10", 8), Err(true));
    assert_eq!(parse_ranges("bytes=0-", 0), Err(true));
    for header in [
        "bytes=0-1,2-9223372036854775808",
        "bytes=0-1,9223372036854775808-",
        "bytes=0-1,-9223372036854775808",
        "bytes=0-1,6-5",
    ] {
        assert_eq!(parse_ranges(header, 8), Err(false), "{header}");
    }
}
