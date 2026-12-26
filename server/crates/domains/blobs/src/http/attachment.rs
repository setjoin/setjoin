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
    pub mailbox_scope_id: i64,
    pub claims: Value,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentAuthCheck {
    pub revoked: bool,
    pub device_id: Option<i64>,
}

/// Bound to the principal verified for this exact transfer token.
pub trait AttachmentAuthStore: Send + Sync {
    fn check_device_and_revocation<'a>(
        &'a self,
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
    ) -> BoxFuture<'_, Option<String>>;
    fn can_read_mailbox(&self, account_id: i64) -> BoxFuture<'_, bool>;
    fn attachment_metadata<'a>(
        &'a self,
        hash: &'a str,
        requested_account: i64,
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
    let problem = |status: u16, detail: &str| super::problem(status, detail, scheme, &request_id);
    let target = req
        .uri()
        .path()
        .strip_prefix("/mail-attachment/")
        .unwrap_or("");
    let claim = &ctx.claims["attachment"];
    let device = &ctx.claims["device"];
    let Some(hash) = String::from_utf8(setjoin_http_wire::query::unescape_percent(target))
        .ok()
        .filter(|h| Some(h.as_str()) == claim["sha256"].as_str())
    else {
        return problem(401, "invalid attachment transfer token");
    };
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
    if !valid_hash || mailbox != ctx.mailbox_scope_id || device["id"] != fingerprint {
        return problem(401, "Unauthorized");
    }
    if !device["platform"].is_null() && !device["platform"].is_string() {
        return problem(401, "Unauthorized");
    }
    let platform = device["platform"].as_str().unwrap_or("");
    let family = ctx.claims["fam"].as_str().unwrap_or("");
    let Ok(Some(check)) = db
        .check_device_and_revocation(origin_iat, origin, family, fingerprint.as_bytes(), platform)
        .await
    else {
        return problem(503, "service unavailable");
    };
    if check.revoked {
        return problem(401, "Unauthorized");
    }
    if !matches!(platform, "desktop" | "ios" | "android") || check.device_id != Some(device_id) {
        return problem(403, "Forbidden");
    }
    let Some(raw_policy) = db.effective_policy_snapshot(mailbox, device_id).await else {
        return problem(503, "service unavailable");
    };
    let Ok(policy) = serde_json::from_str::<Value>(&raw_policy) else {
        return problem(503, "service unavailable");
    };
    if !allows_native_prefetch(&policy)
        || claim["policy_generation"] != format!("{:x}", Sha256::digest(raw_policy.as_bytes()))
    {
        return problem(409, "Conflict");
    }
    let delegated = account != ctx.mailbox_scope_id;
    if delegated && !db.can_read_mailbox(account).await {
        return problem(404, "Not Found");
    }
    let Some((size, content_type)) = db.attachment_metadata(&hash, account).await else {
        return problem(404, "Not Found");
    };
    // Always stats live S3 metadata, even when a normal blob GET populated the
    // process's small-object cache.
    if store.stat_size(&hash).await.ok().flatten() != Some(size as u64) {
        return setjoin_http_wire::response::plain_response(
            "404 page not found\n".into(),
            StatusCode::NOT_FOUND,
            scheme,
            &request_id,
        );
    }
    let mut response = setjoin_http_wire::response::json_response(
        String::new(),
        StatusCode::OK,
        scheme,
        &request_id,
    );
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
        HeaderValue::from_static(if delegated {
            "private, no-store"
        } else {
            "private, max-age=31536000, immutable, no-transform"
        }),
    );
    serve_ranges(req, response, store, &hash, size as u64, None)
        .await
        .unwrap_or_else(|_| problem(500, "Internal Server Error"))
}

pub fn allows_native_prefetch(policy: &serde_json::Value) -> bool {
    let qos = &policy["syncQoS"];
    policy["allowed"] == true
        && qos["backgroundAllowed"] == true
        && matches!(
            qos["effective"]["automaticNetwork"].as_str(),
            Some("unmetered" | "any")
        )
        && matches!(
            qos["effective"]["attachmentPrefetch"].as_str(),
            Some("unmetered" | "always")
        )
}
