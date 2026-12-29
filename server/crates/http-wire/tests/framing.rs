use std::convert::Infallible;

use hyper::{body::Incoming, server::conn::http1, service::service_fn, Request, StatusCode};
use hyper_util::rt::TokioIo;
use setjoin_http_wire::response;
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn wire_responses_preserve_http1_transfer_and_headers() {
    for method in ["GET", "HEAD"] {
        for size in [2048, 2049] {
            for media in [
                "application/json",
                "application/problem+json",
                "text/plain; charset=utf-8",
            ] {
                let (mut client, server) = duplex(16 * 1024);
                let handler = service_fn(move |_: Request<Incoming>| async move {
                    let body = "x".repeat(size);
                    let reply = if media == "application/problem+json" {
                        response::problem_response::<Infallible>(
                            body,
                            StatusCode::BAD_REQUEST,
                            Some("fr"),
                            "https",
                            "id",
                        )
                    } else if media == "text/plain; charset=utf-8" {
                        response::plain_response::<Infallible>(body, StatusCode::OK, "https", "id")
                    } else {
                        response::json_response::<Infallible>(body, StatusCode::OK, "https", "id")
                    };
                    Ok::<_, Infallible>(reply)
                });
                let serve = tokio::spawn(
                    http1::Builder::new().serve_connection(TokioIo::new(server), handler),
                );
                let request =
                    format!("{method} / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
                client.write_all(request.as_bytes()).await.unwrap();
                let mut reply = String::new();
                client.read_to_string(&mut reply).await.unwrap();
                serve.await.unwrap().unwrap();
                let (headers, body) = reply.split_once("\r\n\r\n").unwrap();
                assert!(headers.starts_with(if media == "application/problem+json" {
                    "HTTP/1.1 400 "
                } else {
                    "HTTP/1.1 200 "
                }));
                assert!(headers
                    .lines()
                    .any(|h| h == format!("content-type: {media}")));
                assert_eq!(
                    headers.lines().any(|h| h == "content-language: fr"),
                    media == "application/problem+json"
                );
                for expected in [
                    "x-request-id: id",
                    "cache-control: no-store",
                    "x-content-type-options: nosniff",
                ] {
                    assert!(headers.lines().any(|h| h == expected));
                }
                assert!(headers.contains("connect-src 'self' wss: https:;"));
                assert_eq!(
                    headers.lines().any(|h| h.starts_with("content-length: ")),
                    size == 2048
                );
                if size == 2048 {
                    assert!(headers.lines().any(|h| h == "content-length: 2048"));
                }
                assert_eq!(
                    headers.lines().any(|h| h == "transfer-encoding: chunked"),
                    size > 2048 && method == "GET"
                );
                if method == "HEAD" {
                    assert_eq!(body, "");
                } else if size == 2048 {
                    assert_eq!(body, "x".repeat(size));
                } else {
                    assert_eq!(body, format!("801\r\n{}\r\n0\r\n\r\n", "x".repeat(size)));
                }
            }
        }
    }
}

#[tokio::test]
async fn no_content_has_no_media_type_or_body_and_keeps_security_headers() {
    use http_body_util::BodyExt;
    let reply = response::no_content::<Infallible>("http", "observed");
    assert_eq!(reply.status(), StatusCode::NO_CONTENT);
    assert!(!reply.headers().contains_key("content-type"));
    assert_eq!(reply.headers()["x-request-id"], "observed");
    assert!(reply.headers()["content-security-policy"]
        .to_str()
        .unwrap()
        .contains("connect-src 'self' wss: https: http:;"));
    assert!(reply
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .is_empty());
}

#[test]
fn large_json_marks_the_transfer_before_header_inspection() {
    for (size, head, expected) in [
        (2048, false, false),
        (2049, false, true),
        (2049, true, false),
    ] {
        let response =
            response::chunked_json_response("x".repeat(size), 201, head, "https", "operation");
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(response.headers()["content-type"], "application/json");
        assert_eq!(response.headers()["x-request-id"], "operation");
        assert_eq!(
            response.headers().contains_key("transfer-encoding"),
            expected
        );
    }
}

#[tokio::test]
async fn bodyless_statuses_suppress_json_and_replacement_content() {
    use http_body_util::BodyExt;
    use setjoin_http_wire::problem::set_body;

    for status in [100, 204, 205, 304] {
        for size in [2048, 2049] {
            let mut reply =
                response::chunked_json_response("x".repeat(size), status, false, "https", "id");
            assert_eq!(reply.status(), status);
            assert!(!reply.headers().contains_key("transfer-encoding"));
            assert!(reply.body_mut().frame().await.is_none());

            reply
                .headers_mut()
                .insert("content-length", "7".parse().unwrap());
            set_body(&mut reply, "problem".into());
            assert_eq!(reply.status(), status);
            assert!(!reply.headers().contains_key("content-length"));
            assert!(reply.body_mut().frame().await.is_none());
        }
    }
}

#[tokio::test]
async fn empty_successes_keep_their_status_without_a_json_media_type() {
    use http_body_util::BodyExt;
    for status in [StatusCode::OK, StatusCode::ACCEPTED] {
        let reply = response::empty_response::<Infallible>(status, "https", "job");
        assert_eq!(reply.status(), status);
        assert_eq!(reply.headers()["cache-control"], "no-store");
        assert_eq!(reply.headers()["x-request-id"], "job");
        assert!(!reply.headers().contains_key("content-type"));
        assert!(reply
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty());
    }
}
