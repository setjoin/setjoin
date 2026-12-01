//! Native exact-blob bearer route (`/mail-attachment/{sha256}`) (#683).

use std::sync::Arc;

use hyper::{header::HeaderValue, Method, Request, Response, StatusCode};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    content::serve_ranges,
    store::{Body, BoxFuture, S3Store},
};

use super::request_id_for;

/// Authorized attachment-transfer context extracted by the gateway after HS256+HKDF admission.
pub struct AttachmentContext {
    pub user_id: i64,
    pub mailbox_scope_id: i64,
    pub claims: Value,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentAuthCheck {
    pub features_enabled: bool,
    pub revoked: bool,
    pub device_id: Option<i64>,
}

/// Narrow database seam for `/mail-attachment/{sha256}`, keeping `WorkerPool`
/// and `AppPool` inside `bins/setjoind`.
pub trait AttachmentAuthStore: Send + Sync {
    fn check_device_and_revocation<'a>(
        &'a self,
        user_id: i64,
        origin_iat: i64,
        origin_jti: &'a str,
        family: &'a str,
        fingerprint: &'a [u8],
        platform: &'a str,
    ) -> BoxFuture<'a, Result<Option<AttachmentAuthCheck>, ()>>;
    fn effective_policy_snapshot(
        &self,
        mailbox_id: i64,
        device_id: i64,
    ) -> BoxFuture<'_, Option<(String, Value)>>;
    fn can_read_mailbox(&self, account_id: i64) -> BoxFuture<'_, bool>;
    fn attachment_metadata<'a>(
        &'a self,
        hash: &'a str,
        user_id: i64,
        delegated_account: i64,
    ) -> BoxFuture<'a, Option<(i64, String)>>;
}

pub fn matches_attachment_route(method: &Method, path: &str) -> bool {
    matches!(*method, Method::GET | Method::HEAD)
        && path
            .strip_prefix("/mail-attachment/")
            .is_some_and(|t| !t.is_empty() && !t.contains('/'))
}

pub async fn serve_attachment(
    req: &Request<Body>,
    scheme: &str,
    ctx: &AttachmentContext,
    db: &dyn AttachmentAuthStore,
    store: Arc<S3Store>,
) -> Response<Body> {
    let request_id = request_id_for(req.headers());
    let problem = |status: u16, detail: &str| {
        setjoin_http_wire::bare_problem(status, detail, scheme, &request_id)
    };
    let target = req
        .uri()
        .path()
        .strip_prefix("/mail-attachment/")
        .unwrap_or("");
    let claim = &ctx.claims["attachment"];
    let device = &ctx.claims["device"];
    let hash = String::from_utf8(setjoin_http_wire::unescape_percent(target)).ok();
    if hash
        .as_deref()
        .is_none_or(|h| Some(h) != claim["sha256"].as_str())
    {
        return problem(401, "invalid attachment transfer token");
    }
    let hash = hash.unwrap();
    let valid_hash = hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    let (
        Some(account),
        Some(mailbox),
        Some(device_id),
        Some(fingerprint),
        Some(origin),
        Some(origin_iat),
    ) = (
        claim["account_id"].as_i64().filter(|v| *v > 0),
        claim["mailbox_id"].as_i64().filter(|v| *v > 0),
        claim["device_id"].as_i64().filter(|v| *v > 0),
        claim["device_fingerprint"].as_str(),
        claim["origin_jti"].as_str().filter(|s| !s.is_empty()),
        claim["origin_iat"].as_i64().filter(|v| *v > 0),
    )
    else {
        return problem(401, "Unauthorized");
    };
    if !valid_hash || device["id"] != fingerprint {
        return problem(401, "Unauthorized");
    }
    if !device["platform"].is_null() && !device["platform"].is_string() {
        return problem(401, "Unauthorized");
    }
    let platform = device["platform"].as_str().unwrap_or("");
    let family = ctx.claims["fam"].as_str().unwrap_or("");
    let Ok(Some(check)) = db
        .check_device_and_revocation(
            ctx.user_id,
            origin_iat,
            origin,
            family,
            fingerprint.as_bytes(),
            platform,
        )
        .await
    else {
        return problem(503, "service unavailable");
    };
    if !check.features_enabled {
        return problem(404, "Not Found");
    }
    if check.revoked {
        return problem(401, "Unauthorized");
    }
    if !matches!(platform, "desktop" | "ios" | "android") || check.device_id != Some(device_id) {
        return problem(403, "Forbidden");
    }
    let Some((raw_policy, policy)) = db.effective_policy_snapshot(mailbox, device_id).await else {
        return problem(409, "Conflict");
    };
    if policy["syncQoS"]["mode"] == "off" {
        return problem(404, "Not Found");
    }
    if policy["allowed"] != true
        || policy["syncQoS"]["mode"] != "execute"
        || policy["syncQoS"]["effective"]["automaticNetwork"] == "never"
        || claim["policy_generation"] != format!("{:x}", Sha256::digest(raw_policy.as_bytes()))
    {
        return problem(409, "Conflict");
    }
    let delegated = if account != ctx.mailbox_scope_id && db.can_read_mailbox(account).await {
        account
    } else {
        0
    };
    let Some((size, content_type)) = db.attachment_metadata(&hash, ctx.user_id, delegated).await
    else {
        return problem(404, "Not Found");
    };
    // Always stats live S3 metadata, even when a normal blob GET populated the
    // process's small-object cache.
    if store.stat_size(&hash).await.ok().flatten() != Some(size as u64) {
        return setjoin_http_wire::plain_response(
            404,
            "404 page not found\n".into(),
            scheme,
            &request_id,
        );
    }
    let mut response =
        setjoin_http_wire::json_response(String::new(), StatusCode::OK, scheme, &request_id);
    let content_type = content_type
        .parse()
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
    let headers = response.headers_mut();
    headers.insert("content-type", content_type);
    headers.insert("content-length", HeaderValue::from(size as u64));
    headers.insert(
        "content-disposition",
        format!("attachment; filename=\"{hash}\"")
            .parse()
            .unwrap_or_else(|_| HeaderValue::from_static("attachment")),
    );
    headers.insert(
        "etag",
        format!("\"{hash}\"")
            .parse()
            .unwrap_or_else(|_| HeaderValue::from_static("\"\"")),
    );
    headers.insert("accept-ranges", HeaderValue::from_static("bytes"));
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    headers.insert(
        "cache-control",
        HeaderValue::from_static("private, max-age=31536000, immutable, no-transform"),
    );
    serve_ranges(req, response, store, &hash, size as u64, None)
        .await
        .unwrap_or_else(|_| problem(500, "Internal Server Error"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use serde_json::json;

    struct MockAttachmentDb {
        check: Result<Option<AttachmentAuthCheck>, ()>,
        policy: Option<(String, Value)>,
        meta: Option<(i64, String)>,
    }

    impl AttachmentAuthStore for MockAttachmentDb {
        fn check_device_and_revocation<'a>(
            &'a self,
            _user_id: i64,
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
        ) -> BoxFuture<'_, Option<(String, Value)>> {
            let p = self.policy.clone();
            Box::pin(async move { p })
        }
        fn can_read_mailbox(&self, _account_id: i64) -> BoxFuture<'_, bool> {
            Box::pin(async { false })
        }
        fn attachment_metadata<'a>(
            &'a self,
            _hash: &'a str,
            _user_id: i64,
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
        let policy_raw = r#"{"allowed":true,"syncQoS":{"mode":"execute","effective":{"automaticNetwork":"always"}}}"#;
        let policy_val: Value = serde_json::from_str(policy_raw).unwrap();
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
            user_id: 10,
            mailbox_scope_id: 20,
            claims: valid_claims(&hash, policy_raw),
        };
        let revoked_db = MockAttachmentDb {
            check: Ok(Some(AttachmentAuthCheck {
                features_enabled: true,
                revoked: true,
                device_id: Some(5),
            })),
            policy: Some((policy_raw.into(), policy_val.clone())),
            meta: Some((5, "text/plain".into())),
        };
        assert_eq!(
            serve_attachment(&req, "https", &ctx, &revoked_db, s3.clone())
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );

        let stale_ctx = AttachmentContext {
            user_id: 10,
            mailbox_scope_id: 20,
            claims: valid_claims(&hash, "other-policy"),
        };
        let active_db = MockAttachmentDb {
            check: Ok(Some(AttachmentAuthCheck {
                features_enabled: true,
                revoked: false,
                device_id: Some(5),
            })),
            policy: Some((policy_raw.into(), policy_val)),
            meta: Some((5, "text/plain".into())),
        };
        assert_eq!(
            serve_attachment(&req, "https", &stale_ctx, &active_db, s3)
                .await
                .status(),
            StatusCode::CONFLICT
        );
    }

    #[tokio::test]
    async fn streams_verified_attachment_when_s3_size_matches() {
        let payload = Bytes::from_static(b"attachment-bytes");
        let hash = "b".repeat(64);
        let policy_raw = r#"{"allowed":true,"syncQoS":{"mode":"execute","effective":{"automaticNetwork":"always"}}}"#;
        let policy_val: Value = serde_json::from_str(policy_raw).unwrap();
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
                                    .body(Full::new(body).map_err(|n| match n {}).boxed())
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
            user_id: 10,
            mailbox_scope_id: 20,
            claims: valid_claims(&hash, policy_raw),
        };
        let db = MockAttachmentDb {
            check: Ok(Some(AttachmentAuthCheck {
                features_enabled: true,
                revoked: false,
                device_id: Some(5),
            })),
            policy: Some((policy_raw.into(), policy_val)),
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
}
