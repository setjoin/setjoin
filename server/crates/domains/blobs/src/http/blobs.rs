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

/// Narrow database & work-queue seam for `/api/blobs/{sha256}`, keeping `WorkerPool`
/// and `TxFactory` inside `bins/setjoind`.
pub trait BlobHttpStore: Send + Sync {
    fn blob_owned<'a>(&'a self, hash: &'a str, user_id: i64) -> BoxFuture<'a, Result<bool, ()>>;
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
    user_id: i64,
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
        return setjoin_http_wire::plain_response(404, "404 page not found\n".into(), scheme, &rid);
    }
    let Ok(hash) = String::from_utf8(setjoin_http_wire::unescape_percent(raw)) else {
        return text(req, scheme, 500, "internal error\n");
    };
    match db.blob_owned(&hash, user_id).await {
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
    let mut response =
        setjoin_http_wire::json_response(String::new(), StatusCode::OK, scheme, &request_id);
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
    store: &dyn ObjectStore,
) -> Response<Body> {
    upload_blob_with_config(req, scheme, db, store, retention::config()).await
}

pub async fn upload_blob_with_config(
    mut req: Request<Body>,
    scheme: &str,
    db: &dyn BlobHttpStore,
    store: &dyn ObjectStore,
    worm_config: WormConfig,
) -> Response<Body> {
    let worm = match worm_config {
        WormConfig::Off => None,
        WormConfig::On(worm) => Some(worm),
        WormConfig::Invalid => return text(&req, scheme, 500, "upload failed\n"),
    };
    let Some(operation) = random_bytes_16() else {
        return text(&req, scheme, 500, "upload failed\n");
    };
    let request_id = setjoin_http_wire::request_id(req.headers().get("x-request-id"), operation);
    let reply = |status: u16, body: &str| {
        let code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut response =
            setjoin_http_wire::json_response(body.to_owned(), code, scheme, &request_id);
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
    let hash = String::from_utf8(setjoin_http_wire::unescape_percent(raw_hash)).unwrap_or_default();
    if !is_valid_sha256_hex(&hash) {
        return reply(400, "invalid blob ID\n");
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
            if size > 100 << 20 || file.write_all(&data).await.is_err() {
                return reply(500, "upload failed\n");
            }
            hasher.update(&data);
        }
    }
    if file.flush().await.is_err()
        || store
            .put_file(&temp_key, &temporary.0, size as u64, &content_type)
            .await
            .is_err()
    {
        return reply(500, "upload failed\n");
    }
    if format!("{:x}", hasher.finalize()) != hash {
        let _ = store
            .delete_blob_checked(&temp_key, DEFAULT_S3_HTTP_TIMEOUT)
            .await;
        return reply(400, "sha256 mismatch\n");
    }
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
            return reply(500, "upload failed\n");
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
            return reply(500, "upload failed\n");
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
            &content_type,
            Some(&temp_key),
            operation,
        )
        .await
    {
        CommandOutcome::Committed(raw) => {
            let parsed = serde_json::from_str::<serde_json::Value>(&raw).ok();
            let promote_id = parsed
                .as_ref()
                .and_then(|v| v.get("promoteWorkItemId"))
                .and_then(serde_json::Value::as_i64);
            let verify_id = parsed
                .as_ref()
                .and_then(|v| v.get("verifyWorkItemId"))
                .and_then(serde_json::Value::as_i64);
            (promote_id, verify_id)
        }
        CommandOutcome::RolledBack(error) => {
            if let Some((work_item_id, _, _)) = worm_armed {
                db.cancel_work_item(work_item_id).await;
            }
            let _ = store
                .delete_blob_checked(&temp_key, DEFAULT_S3_HTTP_TIMEOUT)
                .await;
            return if error.log_summary().contains("BZ001") {
                reply(413, "storage quota exceeded\n")
            } else {
                reply(500, "upload failed\n")
            };
        }
        CommandOutcome::Unknown { operation } => {
            let mut response = reply(503, "upload outcome unknown\n");
            if let Ok(value) = setjoin_pg::operation_hex(operation).parse::<HeaderValue>() {
                response.headers_mut().insert("x-operation-id", value);
            }
            return response;
        }
    };

    let promoted = store.promote_object(&temp_key, &hash).await;
    if promoted.is_err() {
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
        return reply(500, "upload failed\n");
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
            Err(e) => {
                eprintln!("retention policy apply failed key={hash}: {e}");
                db.expedite_work_item(work_item_id).await;
            }
        }
    }
    reply(201, "")
}

async fn settle_promote_recover(
    db: &dyn BlobHttpStore,
    store: &dyn ObjectStore,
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
    setjoin_http_wire::plain_response(status, body.to_owned(), scheme, &request_id)
}

struct UploadTemporary(std::path::PathBuf);
impl Drop for UploadTemporary {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::retention::Worm as WormPolicy;
    use crate::store::RetentionError;
    use http_body_util::{BodyExt, Full};
    use hyper::{service::service_fn, Method};
    use hyper_util::rt::TokioIo;
    use setjoin_pg::Rejection;
    use std::{
        collections::HashMap,
        sync::{Arc, Mutex},
    };

    #[derive(Default)]
    struct MockBlobDb {
        owned: bool,
        account_outcome: Mutex<Option<CommandOutcome<String, StatementFailure>>>,
        enqueued: Mutex<Vec<String>>,
        canceled: Mutex<Vec<i64>>,
        expedited: Mutex<Vec<i64>>,
        worm_locks: Mutex<Vec<(String, String)>>,
        record_worm_ok: bool,
    }

    impl BlobHttpStore for MockBlobDb {
        fn blob_owned<'a>(
            &'a self,
            _hash: &'a str,
            _user_id: i64,
        ) -> BoxFuture<'a, Result<bool, ()>> {
            let owned = self.owned;
            Box::pin(async move { Ok(owned) })
        }
        fn enqueue_worm_arm<'a>(
            &'a self,
            kind: &'a str,
            _payload_text: &'a str,
            _idempotency_key: &'a str,
            _delay_secs: f64,
            _priority: i16,
            _max_attempts: i32,
        ) -> BoxFuture<'a, Result<i64, ()>> {
            self.enqueued.lock().unwrap().push(kind.to_owned());
            Box::pin(async { Ok(42) })
        }
        fn cancel_work_item(&self, work_item_id: i64) -> BoxFuture<'_, ()> {
            self.canceled.lock().unwrap().push(work_item_id);
            Box::pin(async {})
        }
        fn expedite_work_item(&self, work_item_id: i64) -> BoxFuture<'_, ()> {
            self.expedited.lock().unwrap().push(work_item_id);
            Box::pin(async {})
        }
        fn record_worm_lock<'a>(
            &'a self,
            hash: &'a str,
            retain_until: &'a str,
        ) -> BoxFuture<'a, Result<(), ()>> {
            self.worm_locks
                .lock()
                .unwrap()
                .push((hash.to_owned(), retain_until.to_owned()));
            let ok = self.record_worm_ok;
            Box::pin(async move {
                if ok {
                    Ok(())
                } else {
                    Err(())
                }
            })
        }
        fn account_upload<'a>(
            &'a self,
            _hash: &'a str,
            _blob_ref: &'a str,
            _size: i64,
            _content_type: &'a str,
            _temp_key: Option<&'a str>,
            _operation: [u8; 16],
        ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>> {
            let outcome = self
                .account_outcome
                .lock()
                .unwrap()
                .take()
                .unwrap_or_else(|| CommandOutcome::Committed("{}".into()));
            Box::pin(async move { outcome })
        }
        fn complete_promote_recover<'a>(
            &'a self,
            _work_item_id: i64,
            _hash: &'a str,
            _temp_key: &'a str,
            _operation: [u8; 16],
        ) -> BoxFuture<'a, bool> {
            Box::pin(async { true })
        }
    }

    #[derive(Default)]
    struct MockObjects {
        objects: Mutex<HashMap<String, Vec<u8>>>,
        removed: Mutex<Vec<String>>,
        retained: Mutex<Vec<(String, String)>>,
        fail_promote: bool,
    }

    impl ObjectStore for MockObjects {
        fn put_file<'a>(
            &'a self,
            key: &'a str,
            path: &'a std::path::Path,
            _size: u64,
            _content_type: &'a str,
        ) -> BoxFuture<'a, Result<(), String>> {
            let bytes = std::fs::read(path).unwrap();
            self.objects.lock().unwrap().insert(key.to_owned(), bytes);
            Box::pin(async { Ok(()) })
        }
        fn remove<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), String>> {
            self.removed.lock().unwrap().push(key.to_owned());
            self.objects.lock().unwrap().remove(key);
            Box::pin(async { Ok(()) })
        }
        fn promote_object<'a>(
            &'a self,
            from: &'a str,
            to: &'a str,
        ) -> BoxFuture<'a, Result<(), String>> {
            if self.fail_promote {
                return Box::pin(async { Err("promote failed".into()) });
            }
            let mut map = self.objects.lock().unwrap();
            if let Some(v) = map.get(from).cloned() {
                map.insert(to.to_owned(), v);
            }
            Box::pin(async { Ok(()) })
        }
        fn retain_object<'a>(
            &'a self,
            key: &'a str,
            mode: &'a str,
            _until: &'a str,
        ) -> BoxFuture<'a, Result<(), RetentionError>> {
            self.retained
                .lock()
                .unwrap()
                .push((key.to_owned(), mode.to_owned()));
            Box::pin(async { Ok(()) })
        }
    }

    fn sha256_hex(data: &[u8]) -> String {
        hex_lower(&Sha256::digest(data))
    }

    #[tokio::test]
    async fn upload_rejects_sha256_mismatch_and_deletes_staging_object() {
        let wrong_hash = "0".repeat(64);
        let req = Request::builder()
            .method(Method::PUT)
            .uri(format!("/api/blobs/{wrong_hash}"))
            .body(
                Full::new(Bytes::from_static(b"hello blob"))
                    .map_err(|n| match n {})
                    .boxed(),
            )
            .unwrap();
        let db = MockBlobDb::default();
        let store = MockObjects::default();
        let resp = upload_blob_with_config(req, "https", &db, &store, WormConfig::Off).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(store.removed.lock().unwrap().len(), 1);
        assert!(db.enqueued.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn upload_arms_worm_promotes_and_cancels_deferred_work_when_recorded() {
        let payload = b"worm protected bytes";
        let hash = sha256_hex(payload);
        let req = Request::builder()
            .method(Method::PUT)
            .uri(format!("/api/blobs/{hash}"))
            .header("content-type", "text/plain")
            .body(
                Full::new(Bytes::from_static(payload))
                    .map_err(|n| match n {})
                    .boxed(),
            )
            .unwrap();
        let db = MockBlobDb {
            record_worm_ok: true,
            account_outcome: Mutex::new(Some(CommandOutcome::Committed(
                r#"{"promoteWorkItemId":9}"#.into(),
            ))),
            ..Default::default()
        };
        let store = MockObjects::default();
        let resp = upload_blob_with_config(
            req,
            "https",
            &db,
            &store,
            WormConfig::On(WormPolicy {
                mode: "GOVERNANCE".into(),
                days: 7,
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert_eq!(
            db.enqueued.lock().unwrap().as_slice(),
            &[WORK_KIND_WORM_ARM]
        );
        assert_eq!(db.canceled.lock().unwrap().as_slice(), &[42]);
        assert_eq!(db.worm_locks.lock().unwrap().len(), 1);
        assert!(store.objects.lock().unwrap().contains_key(&hash));
        assert!(!store.removed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn upload_maps_bz001_quota_error_to_413_and_cancels_worm() {
        let payload = b"too much";
        let hash = sha256_hex(payload);
        let req = Request::builder()
            .method(Method::PUT)
            .uri(format!("/api/blobs/{hash}"))
            .body(
                Full::new(Bytes::from_static(payload))
                    .map_err(|n| match n {})
                    .boxed(),
            )
            .unwrap();
        let db = MockBlobDb {
            account_outcome: Mutex::new(Some(CommandOutcome::RolledBack(
                Rejection::CommitRefused("BZ001".into()),
            ))),
            ..Default::default()
        };
        let store = MockObjects::default();
        let resp = upload_blob_with_config(
            req,
            "https",
            &db,
            &store,
            WormConfig::On(WormPolicy {
                mode: "COMPLIANCE".into(),
                days: 30,
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(db.canceled.lock().unwrap().as_slice(), &[42]);
        assert!(!store.objects.lock().unwrap().contains_key(&hash));
    }

    #[tokio::test]
    async fn serve_returns_404_when_unowned_and_200_with_csp_when_owned() {
        let payload = Bytes::from_static(b"streamed blob body");
        let hash = sha256_hex(&payload);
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
                                    .header("content-type", "application/octet-stream")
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
            .uri(format!("/api/blobs/{hash}"))
            .body(Full::new(Bytes::new()).map_err(|n| match n {}).boxed())
            .unwrap();
        let unowned_db = MockBlobDb {
            owned: false,
            ..Default::default()
        };
        let r404 = serve_blob(&req, "https", 7, &unowned_db, s3.clone()).await;
        assert_eq!(r404.status(), StatusCode::NOT_FOUND);

        let owned_db = MockBlobDb {
            owned: true,
            ..Default::default()
        };
        let r200 = serve_blob(&req, "https", 7, &owned_db, s3).await;
        assert_eq!(r200.status(), StatusCode::OK);
        assert_eq!(
            r200.headers()
                .get("content-security-policy")
                .unwrap()
                .to_str()
                .unwrap(),
            "default-src 'none'; sandbox"
        );
        let body = r200.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, payload);
        server.abort();
    }
}
