use std::convert::Infallible;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::{body::Incoming, server::conn::http1, service::service_fn, Request, Response};
use hyper_util::rt::TokioIo;
use setjoin_http_wire::problem::{set_body, Problem};
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn replacing_a_problem_body_preserves_status_headers_and_framing() {
    const PREFIX: &str =
        r#"{"type":"about:blank","title":"Payload Too Large","status":413,"detail":""#;
    const SUFFIX: &str = "\",\"instance\":\"/x\"}\n";
    for method in ["GET", "HEAD"] {
        for size in [2048, 2049] {
            let (mut client, server) = duplex(16 * 1024);
            let handler = service_fn(move |_: Request<Incoming>| async move {
                let empty = Empty::<Bytes>::new().boxed();
                let mut reply = Response::builder()
                    .status(413)
                    .header("content-type", "application/problem+json")
                    .header("x-request-id", "wire-probe")
                    .body(empty)
                    .unwrap();
                let headers = reply.headers_mut();
                if size == 2048 {
                    headers.insert("content-length", "0".parse().unwrap());
                } else {
                    headers.insert("transfer-encoding", "chunked".parse().unwrap());
                    headers.insert("trailer", "x-checksum".parse().unwrap());
                }
                let detail = "x".repeat(size - PREFIX.len() - SUFFIX.len());
                set_body(&mut reply, Problem::new(413, &detail).instance("/x").body());
                Ok::<_, Infallible>(reply)
            });
            let serve =
                tokio::spawn(http1::Builder::new().serve_connection(TokioIo::new(server), handler));
            let request =
                format!("{method} /x HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            client.write_all(request.as_bytes()).await.unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).await.unwrap();
            serve.await.unwrap().unwrap();
            let (headers, body) = response.split_once("\r\n\r\n").unwrap();
            assert!(headers.starts_with("HTTP/1.1 413 "));
            assert!(headers
                .lines()
                .any(|line| line == "content-type: application/problem+json"));
            assert!(headers
                .lines()
                .any(|line| line == "x-request-id: wire-probe"));
            assert!(headers
                .lines()
                .any(|line| line == format!("content-length: {size}")));
            assert!(!headers.contains("transfer-encoding:"));
            assert!(!headers.contains("trailer:"));
            if method == "HEAD" {
                assert!(body.is_empty());
            } else {
                let detail = "x".repeat(size - PREFIX.len() - SUFFIX.len());
                assert_eq!(body, format!("{PREFIX}{detail}{SUFFIX}"));
            }
        }
    }
}

#[tokio::test]
async fn ordinary_unknown_outcomes_preserve_request_id_without_promising_lookup() {
    use setjoin_http_wire::response::{unknown_commit, unknown_outcome};
    for (response, detail) in [
        (
            unknown_outcome::<Infallible>("https", "req"),
            "operation outcome unknown",
        ),
        (
            unknown_commit::<Infallible>("https", "req"),
            "commit outcome unknown",
        ),
    ] {
        assert_eq!(response.status(), 503);
        assert!(!response.headers().contains_key("x-operation-id"));
        assert_eq!(response.headers()["x-request-id"], "req");
        assert_eq!(
            response.headers()["content-type"],
            "application/problem+json"
        );
        assert_eq!(response.headers()["cache-control"], "no-store");
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({
                "type": "about:blank", "title": "Service Unavailable",
                "status": 503, "detail": detail, "instance": ""
            })
        );
    }
}

#[tokio::test]
async fn uncertain_durable_effect_reports_the_lookup_id_without_claiming_success() {
    let id = "be46e66346e04516a0347a24782089f1";
    let response = setjoin_http_wire::response::unknown_effect::<Infallible>(id, "https", "req");
    assert_eq!(response.status(), 503);
    assert_eq!(response.headers()["x-operation-id"], id);
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(response.headers()["x-request-id"], "req");
    assert_eq!(
        response.headers()["content-type"],
        "application/problem+json"
    );
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["status"], 503);
    assert_eq!(value["detail"], "operation outcome unknown");
}

#[tokio::test]
async fn problem_responses_use_standard_titles_plain_json_and_keep_extensions() {
    use setjoin_http_wire::response::render_problem;
    let problem = Problem::new(413, "too large <&> \u{2028}公告")
        .instance("/files/a&b")
        .remediation("reduce")
        .retryable(false)
        .holder_id(5)
        .code("quota");
    let response = render_problem::<Infallible>(&problem, Some("en"), "https", "req-413");
    assert_eq!(response.status(), 413);
    for (name, value) in [
        ("content-type", "application/problem+json"),
        ("content-language", "en"),
        ("cache-control", "no-store"),
        ("x-request-id", "req-413"),
        ("x-content-type-options", "nosniff"),
    ] {
        assert_eq!(response.headers()[name], value);
    }
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body = std::str::from_utf8(&bytes).unwrap();
    assert!(body.contains("too large <&> \u{2028}公告"), "{body}");
    let fields: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        fields,
        serde_json::json!({
            "type":"about:blank",
            "status":413,
            "title":hyper::StatusCode::PAYLOAD_TOO_LARGE.canonical_reason().unwrap(),
            "detail":"too large <&> \u{2028}公告",
            "instance":"/files/a&b",
            "remediation":"reduce",
            "retryable":false,
            "holderId":5,
            "code":"quota"
        })
    );
}
