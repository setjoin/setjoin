use std::convert::Infallible;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::{body::Incoming, server::conn::http1, service::service_fn, Request, Response};
use hyper_util::rt::TokioIo;
use setjoin_http_wire::problem::{set_body, Problem};
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn replacing_a_problem_body_preserves_status_headers_and_go_bytes() {
    const PREFIX: &str =
        r#"{"type":"about:blank","title":"Request Entity Too Large","status":413,"detail":""#;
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
async fn unknown_commit_reports_the_lookup_id_without_claiming_success() {
    let id = "be46e66346e04516a0347a24782089f1";
    let response = setjoin_http_wire::response::unknown_outcome::<Infallible>(id, "https", "req");
    assert_eq!(response.status(), 503);
    assert_eq!(response.headers()["x-operation-id"], id);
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
