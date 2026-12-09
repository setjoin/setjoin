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
