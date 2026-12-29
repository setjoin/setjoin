//! `/api/blobs/{sha256}` download and upload orchestration (#357, #549, #683).

use std::sync::Arc;

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::{header::HeaderValue, Request, Response, StatusCode};
use setjoin_pg::{CommandOutcome, StatementFailure};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use crate::{
    content::serve_ranges,
    retention::{
        self, Config as WormConfig, WormArmPayload, WORK_KIND_WORM_ARM, WORM_MAX_ATTEMPTS,
    },
    store::{
        BlobDownload, BlobReadError, Body, BoxFuture, ObjectStore, S3Store, DEFAULT_S3_HTTP_TIMEOUT,
    },
};

use super::{hex_lower, random_bytes_16, request_id_for};

/// S3 produces a bucket-qualified reference for accounting. Test byte stores
/// must supply this explicitly too.
pub trait BlobUploadStore: ObjectStore {
    fn blob_reference(&self, hash: &str) -> String;
}

impl BlobUploadStore for S3Store {
    fn blob_reference(&self, hash: &str) -> String {
        S3Store::blob_reference(self, hash)
    }
}

/// Already bound to the member verified by the host. An HTTP request cannot
/// provide an alternate identity for ownership checks or accounting.
pub trait BlobHttpStore: Send + Sync {
    fn blob_owned<'a>(&'a self, hash: &'a str) -> BoxFuture<'a, Result<bool, ()>>;
    fn enqueue_worm_arm<'a>(
        &'a self,
        kind: &'a str,
        payload_text: &'a str,
        idempotency_key: &'a str,
        delay_secs: f64,
        priority: i16,
        max_attempts: i32,
    ) -> BoxFuture<'a, Result<i64, ()>>;
    fn cancel_work_item(&self, work_item_id: i64) -> BoxFuture<'_, ()>;
    fn expedite_work_item(&self, work_item_id: i64) -> BoxFuture<'_, ()>;
    fn record_worm_lock<'a>(
        &'a self,
        hash: &'a str,
        retain_until: &'a str,
    ) -> BoxFuture<'a, Result<(), ()>>;
    fn account_upload<'a>(
        &'a self,
        hash: &'a str,
        blob_ref: &'a str,
        size: i64,
        content_type: &'a str,
        temp_key: Option<&'a str>,
        operation: [u8; 16],
    ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>>;
    fn complete_promote_recover<'a>(
        &'a self,
        work_item_id: i64,
        hash: &'a str,
        temp_key: &'a str,
        operation: [u8; 16],
    ) -> BoxFuture<'a, bool>;
}

/// Returns `true` if `path` matches `/api/blobs/{single_segment}` under GET/HEAD/PUT.
pub fn matches_blob_route(method: &hyper::Method, path: &str) -> bool {
    matches!(
        *method,
        hyper::Method::GET | hyper::Method::HEAD | hyper::Method::PUT
    ) && path
        .strip_prefix("/api/blobs/")
        .is_some_and(|hash| !hash.is_empty() && !hash.contains('/'))
}

pub async fn serve_blob(
    req: &Request<Body>,
    scheme: &str,
    db: &dyn BlobHttpStore,
    store: Arc<S3Store>,
) -> Response<Body> {
    let raw = req
        .uri()
        .path()
        .strip_prefix("/api/blobs/")
        .unwrap_or_default();
    if raw.is_empty() || raw.contains('/') {
        let rid = request_id_for(req.headers());
        return setjoin_http_wire::response::plain_response(
            "404 page not found\n".into(),
            StatusCode::NOT_FOUND,
            scheme,
            &rid,
        );
    }
    let Ok(hash) = String::from_utf8(setjoin_http_wire::query::unescape_percent(raw)) else {
        return text(req, scheme, 400, "invalid blob ID\n");
    };
    if !is_valid_sha256_hex(&hash) {
        return text(req, scheme, 404, "blob not found\n");
    }
    match db.blob_owned(&hash).await {
        Ok(true) => {}
        Ok(false) => return text(req, scheme, 404, "blob not found\n"),
        Err(()) => return text(req, scheme, 500, "internal error\n"),
    }
    let full_if_no_range = req
        .headers()
        .get("range")
        .is_none_or(|v| v.as_bytes().is_empty());
    let object = match store.download(&hash, full_if_no_range).await {
        Ok(blob) => blob,
        Err(BlobReadError::Unavailable) => return text(req, scheme, 404, "blob not found\n"),
        Err(BlobReadError::Incomplete) => return text(req, scheme, 500, "internal error\n"),
    };
    let request_id = request_id_for(req.headers());
    let mut response = setjoin_http_wire::response::json_response(
        String::new(),
        StatusCode::OK,
        scheme,
        &request_id,
    );
    response.headers_mut().insert(
        "content-security-policy",
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    let (total, content_type, modified, buffered) = match object {
        BlobDownload::Buffered {
            bytes,
            content_type,
            modified,
        } => (
            bytes.len() as u64,
            content_type,
            modified,
            Some(Bytes::from(bytes)),
        ),
        BlobDownload::Streaming {
            size,
            content_type,
            modified,
        } => (size, content_type, modified, None),
    };
    if let Ok(value) = HeaderValue::from_bytes(content_type.as_bytes()) {
        response.headers_mut().insert("content-type", value);
    }
    if let Some(modified) = modified
        .and_then(|v| jiff::fmt::rfc2822::parse(&v).ok())
        .map(|v| v.timestamp())
        .filter(|v| v.as_second() != 0)
    {
        let stamp = modified
            .to_zoned(jiff::tz::TimeZone::UTC)
            .strftime("%a, %d %b %Y %H:%M:%S GMT")
            .to_string();
        if let Ok(value) = HeaderValue::from_str(&stamp) {
            response.headers_mut().insert("last-modified", value);
        }
    }
    serve_ranges(req, response, store, &hash, total, buffered)
        .await
        .unwrap_or_else(|_| text(req, scheme, 500, "internal error\n"))
}

pub async fn upload_blob(
    req: Request<Body>,
    scheme: &str,
    db: &dyn BlobHttpStore,
    store: &dyn BlobUploadStore,
) -> Response<Body> {
    upload_blob_with_config(req, scheme, db, store, retention::config()).await
}

pub async fn upload_blob_with_config(
    mut req: Request<Body>,
    scheme: &str,
    db: &dyn BlobHttpStore,
    store: &dyn BlobUploadStore,
    worm_config: WormConfig,
) -> Response<Body> {
    let worm = match worm_config {
        WormConfig::Off => None,
        WormConfig::On(mut worm) if worm.days > 0 => {
            let Some(mode) = retention::canonical_mode(&worm.mode) else {
                return text(&req, scheme, 500, "upload failed\n");
            };
            worm.mode = mode.to_owned();
            Some(worm)
        }
        _ => return text(&req, scheme, 500, "upload failed\n"),
    };
    let Some(operation) = random_bytes_16() else {
        return text(&req, scheme, 500, "upload failed\n");
    };
    let request_id =
        setjoin_http_wire::response::request_id(req.headers().get("x-request-id"), operation);
    let reply = |status: u16, body: &str| {
        let code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut response =
            setjoin_http_wire::response::json_response(body.to_owned(), code, scheme, &request_id);
        response.headers_mut().remove("content-type");
        if !body.is_empty() {
            response.headers_mut().insert(
                "content-type",
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
        }
        response
    };
    let raw_hash = req
        .uri()
        .path()
        .strip_prefix("/api/blobs/")
        .unwrap_or_default();
    if raw_hash.is_empty() || raw_hash.contains('/') {
        return reply(404, "404 page not found\n");
    }
    let hash =
        String::from_utf8(setjoin_http_wire::query::unescape_percent(raw_hash)).unwrap_or_default();
    if !is_valid_sha256_hex(&hash) {
        return reply(400, "invalid blob ID\n");
    }
    const MAX_UPLOAD_BYTES: i64 = 100 << 20;
    if req
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .is_some_and(|n| n > MAX_UPLOAD_BYTES as u64)
    {
        return reply(500, "upload failed\n");
    }
    let content_type = req
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty())
        .unwrap_or("application/octet-stream")
        .to_owned();
    let op_hex = hex_lower(&operation);
    let temp_key = format!("{}{}", retention::BLOB_STAGING_PREFIX, op_hex);
    let path = std::env::temp_dir().join(format!("setjoin-blob-upload-{op_hex}"));
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let Ok(mut file) = options.open(&path).await else {
        return reply(500, "upload failed\n");
    };
    let temporary = UploadTemporary(path);
    let mut hasher = Sha256::new();
    let mut size = 0i64;
    while let Some(frame) = req.body_mut().frame().await {
        let Ok(frame) = frame else {
            return reply(500, "upload failed\n");
        };
        if let Ok(data) = frame.into_data() {
            size += data.len() as i64;
            if size > MAX_UPLOAD_BYTES || file.write_all(&data).await.is_err() {
                return reply(500, "upload failed\n");
            }
            hasher.update(&data);
        }
    }
    if file.flush().await.is_err() {
        return reply(500, "upload failed\n");
    }
    if store
        .put_file(&temp_key, &temporary.0, size as u64, &content_type)
        .await
        .is_err()
    {
        let _ = store
            .delete_blob_checked(&temp_key, DEFAULT_S3_HTTP_TIMEOUT)
            .await;
        return reply(500, "upload failed\n");
    }
    if format!("{:x}", hasher.finalize()) != hash {
        let _ = store
            .delete_blob_checked(&temp_key, DEFAULT_S3_HTTP_TIMEOUT)
            .await;
        return reply(400, "sha256 mismatch\n");
    }

    let upload = Spool {
        path: &temporary.0,
        hash: &hash,
        size,
        content_type: &content_type,
    };
    match publish_staged(db, store, upload, operation, temp_key, worm, false).await {
        Ok(()) => reply(201, ""),
        Err(PublicationError::Quota) => reply(413, "storage quota exceeded\n"),
        Err(PublicationError::Unknown) => reply(503, "upload outcome unknown\n"),
        Err(PublicationError::Unavailable) => reply(500, "upload failed\n"),
    }
}

/// Trusted upload orchestrators supply a private spool and its measured digest.
pub struct Spool<'a> {
    pub path: &'a std::path::Path,
    pub hash: &'a str,
    pub size: i64,
    pub content_type: &'a str,
}

#[derive(Debug)]
pub enum PublicationError {
    Quota,
    Unknown,
    Unavailable,
}

pub async fn publish_spool(
    db: &dyn BlobHttpStore,
    store: &dyn BlobUploadStore,
    upload: Spool<'_>,
) -> Result<(), PublicationError> {
    if !is_valid_sha256_hex(upload.hash) || !(1..=(100 << 20)).contains(&upload.size) {
        return Err(PublicationError::Unavailable);
    }
    let worm = match retention::config() {
        WormConfig::On(worm) => Some(worm),
        WormConfig::Off => None,
        WormConfig::Invalid => return Err(PublicationError::Unavailable),
    };
    let operation = random_bytes_16().ok_or(PublicationError::Unavailable)?;
    let temp_key = format!(
        "{}{}",
        retention::BLOB_STAGING_PREFIX,
        hex_lower(&operation)
    );
    if store
        .put_file(
            &temp_key,
            upload.path,
            upload.size as u64,
            upload.content_type,
        )
        .await
        .is_err()
    {
        let _ = store
            .delete_blob_checked(&temp_key, DEFAULT_S3_HTTP_TIMEOUT)
            .await;
        return Err(PublicationError::Unavailable);
    }
    publish_staged(db, store, upload, operation, temp_key, worm, true).await
}

async fn publish_staged(
    db: &dyn BlobHttpStore,
    store: &dyn BlobUploadStore,
    upload: Spool<'_>,
    operation: [u8; 16],
    temp_key: String,
    worm: Option<retention::Worm>,
    retain_pending: bool,
) -> Result<(), PublicationError> {
    let hash = upload.hash.to_owned();
    let content_type = upload.content_type;
    let size = upload.size;
    let worm_armed = if let Some(worm) = &worm {
        let retain_until = retention::retain_until(jiff::Timestamp::now(), worm.days);
        let payload = WormArmPayload {
            sha256: hash.clone(),
            object_key: hash.clone(),
            mode: worm.mode.clone(),
            retain_days: worm.days,
            retain_until: retain_until.clone(),
            version_id: None,
        };
        let Ok(payload_text) = serde_json::to_string(&payload) else {
            let _ = store
                .delete_blob_checked(&temp_key, DEFAULT_S3_HTTP_TIMEOUT)
                .await;
            return Err(PublicationError::Unavailable);
        };
        let idem = retention::worm_idempotency_key(&hash, &retain_until);
        let Ok(work_item_id) = db
            .enqueue_worm_arm(
                WORK_KIND_WORM_ARM,
                &payload_text,
                &idem,
                300.0_f64,
                0_i16,
                WORM_MAX_ATTEMPTS,
            )
            .await
        else {
            let _ = store
                .delete_blob_checked(&temp_key, DEFAULT_S3_HTTP_TIMEOUT)
                .await;
            return Err(PublicationError::Unavailable);
        };
        Some((work_item_id, worm.mode.clone(), retain_until))
    } else {
        None
    };

    let blob_ref = store.blob_reference(&hash);
    let (promote_work_item_id, verify_work_item_id) = match db
        .account_upload(
            &hash,
            &blob_ref,
            size,
            content_type,
            Some(&temp_key),
            operation,
        )
        .await
    {
        CommandOutcome::Committed(raw) => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct PromotionJobs {
                promote_work_item_id: Option<i64>,
                verify_work_item_id: Option<i64>,
            }
            if !raw.trim_start().starts_with('{') {
                return Err(PublicationError::Unavailable);
            }
            let jobs: PromotionJobs =
                serde_json::from_str(&raw).map_err(|_| PublicationError::Unavailable)?;
            if jobs.promote_work_item_id.is_some_and(|id| id <= 0)
                || jobs.verify_work_item_id.is_some_and(|id| id <= 0)
                || jobs
                    .promote_work_item_id
                    .is_some_and(|id| jobs.verify_work_item_id == Some(id))
            {
                return Err(PublicationError::Unavailable);
            }
            (jobs.promote_work_item_id, jobs.verify_work_item_id)
        }
        CommandOutcome::RolledBack(error) => {
            if let Some((work_item_id, _, _)) = worm_armed {
                db.cancel_work_item(work_item_id).await;
            }
            let _ = store
                .delete_blob_checked(&temp_key, DEFAULT_S3_HTTP_TIMEOUT)
                .await;
            return if error.log_summary().contains("BZ001") {
                Err(PublicationError::Quota)
            } else {
                Err(PublicationError::Unavailable)
            };
        }
        CommandOutcome::Unknown { .. } => {
            return Err(PublicationError::Unknown);
        }
    };

    // Only a confirmed accounting commit may publish the canonical key.
    let promoted = store.promote_object(&temp_key, &hash).await;
    if promoted.is_err() {
        // A failed Notes publish must leave the committed recovery job its staging object.
        if retain_pending && promote_work_item_id.is_some() {
            return Err(PublicationError::Unavailable);
        }
        let cancelled_recover = settle_promote_recover(
            db,
            store,
            promote_work_item_id,
            verify_work_item_id,
            &hash,
            &temp_key,
            operation,
        )
        .await;
        if verify_work_item_id.is_none() && cancelled_recover {
            if let Some((work_item_id, _, _)) = worm_armed {
                db.cancel_work_item(work_item_id).await;
            }
        }
        return Err(PublicationError::Unavailable);
    }
    let _ = settle_promote_recover(
        db,
        store,
        promote_work_item_id,
        verify_work_item_id,
        &hash,
        &temp_key,
        operation,
    )
    .await;

    if let Some((work_item_id, mode, retain_until)) = worm_armed {
        match retention::apply_until(store, &mode, &hash, &retain_until).await {
            Ok(()) => {
                if db.record_worm_lock(&hash, &retain_until).await.is_ok() {
                    db.cancel_work_item(work_item_id).await;
                } else {
                    eprintln!(
                        "worm lock record failed key={hash}; expediting blob.worm_arm for durable retry"
                    );
                    db.expedite_work_item(work_item_id).await;
                }
            }
            Err(_) => {
                eprintln!("retention policy apply failed, expediting durable retry");
                db.expedite_work_item(work_item_id).await;
            }
        }
    }
    Ok(())
}

async fn settle_promote_recover(
    db: &dyn BlobHttpStore,
    store: &dyn BlobUploadStore,
    promote_work_item_id: Option<i64>,
    verify_work_item_id: Option<i64>,
    hash: &str,
    temp_key: &str,
    operation: [u8; 16],
) -> bool {
    let cancelled_recover = match promote_work_item_id {
        Some(wid) => {
            db.complete_promote_recover(wid, hash, temp_key, operation)
                .await
        }
        None => true,
    };
    if verify_work_item_id.is_none() && cancelled_recover {
        let _ = store
            .delete_blob_checked(temp_key, DEFAULT_S3_HTTP_TIMEOUT)
            .await;
    }
    cancelled_recover
}

fn is_valid_sha256_hex(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn text(req: &Request<Body>, scheme: &str, status: u16, body: &str) -> Response<Body> {
    let request_id = request_id_for(req.headers());
    setjoin_http_wire::response::plain_response(
        body.to_owned(),
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        scheme,
        &request_id,
    )
}

struct UploadTemporary(std::path::PathBuf);
impl Drop for UploadTemporary {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}
