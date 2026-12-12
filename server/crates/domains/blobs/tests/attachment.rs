//! Exact-blob transfer checks, performed before streaming.
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::json;
use serde_json::Value;
use setjoin_blobs::{
    http::attachment::{
        serve_attachment, AttachmentAuthCheck, AttachmentAuthStore, AttachmentContext,
    },
    store::{BoxFuture, S3Store},
};
use sha2::{Digest, Sha256};
use std::sync::Arc;

struct MockAttachmentDb {
    check: Result<Option<AttachmentAuthCheck>, ()>,
    policy: Option<String>,
    meta: Option<(i64, String)>,
}

impl AttachmentAuthStore for MockAttachmentDb {
    fn check_device_and_revocation<'a>(
        &'a self,
        _origin_iat: i64,
        _origin_jti: &'a str,
        _family: &'a str,
        _fingerprint: &'a [u8],
        _platform: &'a str,
    ) -> BoxFuture<'a, Result<Option<AttachmentAuthCheck>, ()>> {
        let res = self.check.clone();
        Box::pin(async move { res })
    }
    fn effective_policy_snapshot(
        &self,
        _mailbox_id: i64,
        _device_id: i64,
    ) -> BoxFuture<'_, Option<String>> {
        let p = self.policy.clone();
        Box::pin(async move { p })
    }
    fn can_read_mailbox(&self, _account_id: i64) -> BoxFuture<'_, bool> {
        Box::pin(async { false })
    }
    fn attachment_metadata<'a>(
        &'a self,
        _hash: &'a str,
        _delegated_account: i64,
    ) -> BoxFuture<'a, Option<(i64, String)>> {
        let m = self.meta.clone();
        Box::pin(async move { m })
    }
}

fn valid_claims(hash: &str, policy_raw: &str) -> Value {
    let gen = format!("{:x}", Sha256::digest(policy_raw.as_bytes()));
    json!({
        "fam": "fam-1",
        "device": { "id": "fp-1", "platform": "desktop" },
        "attachment": {
            "sha256": hash,
            "account_id": 20,
            "mailbox_id": 20,
            "device_id": 5,
            "device_fingerprint": "fp-1",
            "origin_jti": "jti-1",
            "origin_iat": 1700000000,
            "policy_generation": gen,
        }
    })
}

#[tokio::test]
async fn rejects_revoked_token_with_401_and_stale_policy_with_409() {
    let hash = "a".repeat(64);
    let policy_raw = r#"{"allowed":true,"syncQoS":{"backgroundAllowed":true,"effective":{"automaticNetwork":"any","attachmentPrefetch":"always"}}}"#;
    let s3 = Arc::new(
        S3Store::new("http://127.0.0.1:9", "test", "ak", "sk")
            .unwrap()
            .with_region("us-east-1".into()),
    );
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("/mail-attachment/{hash}"))
        .body(Full::new(Bytes::new()).map_err(|n| match n {}).boxed())
        .unwrap();
    let ctx = AttachmentContext {
        mailbox_scope_id: 20,
        claims: valid_claims(&hash, policy_raw),
    };
    let revoked_db = MockAttachmentDb {
        check: Ok(Some(AttachmentAuthCheck {
            revoked: true,
            device_id: Some(5),
        })),
        policy: Some(policy_raw.into()),
        meta: Some((5, "text/plain".into())),
    };
    assert_eq!(
        serve_attachment(&req, "https", &ctx, &revoked_db, s3.clone())
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );

    let stale_ctx = AttachmentContext {
        mailbox_scope_id: 20,
        claims: valid_claims(&hash, "other-policy"),
    };
    let active_db = MockAttachmentDb {
        check: Ok(Some(AttachmentAuthCheck {
            revoked: false,
            device_id: Some(5),
        })),
        policy: Some(policy_raw.into()),
        meta: Some((5, "text/plain".into())),
    };
    assert_eq!(
        serve_attachment(&req, "https", &stale_ctx, &active_db, s3.clone())
            .await
            .status(),
        StatusCode::CONFLICT
    );
    let mut wrong_mailbox = valid_claims(&hash, policy_raw);
    wrong_mailbox["attachment"]["mailbox_id"] = json!(21);
    let wrong_mailbox = AttachmentContext {
        mailbox_scope_id: 20,
        claims: wrong_mailbox,
    };
    assert_eq!(
        serve_attachment(&req, "https", &wrong_mailbox, &active_db, s3.clone())
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let bad_policy = MockAttachmentDb {
        policy: Some("{}".into()),
        ..active_db
    };
    assert_eq!(
        serve_attachment(&req, "https", &ctx, &bad_policy, s3)
            .await
            .status(),
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn streams_verified_attachment_when_s3_size_matches() {
    let payload = Bytes::from_static(b"attachment-bytes");
    let hash = "b".repeat(64);
    let policy_raw = r#"{"allowed":true,"syncQoS":{"backgroundAllowed":true,"effective":{"automaticNetwork":"any","attachmentPrefetch":"always"}}}"#;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let payload_s = payload.clone();
    let server = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let data = payload_s.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req| {
                    let data = data.clone();
                    async move {
                        let body = if *req.method() == Method::HEAD {
                            Bytes::new()
                        } else {
                            data.clone()
                        };
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(200)
                                .header("content-length", data.len().to_string())
                                .body(Full::new(body))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                )
                .serve_connection(TokioIo::new(stream), svc)
                .await;
            });
        }
    });
    let s3 = Arc::new(
        S3Store::new(&format!("http://{addr}"), "test", "ak", "sk")
            .unwrap()
            .with_region("us-east-1".into()),
    );
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("/mail-attachment/{hash}"))
        .body(Full::new(Bytes::new()).map_err(|n| match n {}).boxed())
        .unwrap();
    let ctx = AttachmentContext {
        mailbox_scope_id: 20,
        claims: valid_claims(&hash, policy_raw),
    };
    let db = MockAttachmentDb {
        check: Ok(Some(AttachmentAuthCheck {
            revoked: false,
            device_id: Some(5),
        })),
        policy: Some(policy_raw.into()),
        meta: Some((payload.len() as i64, "application/pdf".into())),
    };
    let resp = serve_attachment(&req, "https", &ctx, &db, s3).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap(),
        "application/pdf"
    );
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, payload);
    server.abort();
}
