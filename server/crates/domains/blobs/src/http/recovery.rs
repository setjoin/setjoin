//! Client-assisted recovery HTTP handlers (`/api/recovery/incidents`,
//! `/api/recovery/uploads/{session}`, `/api/recovery/artifacts/{artifact}/fork-consent`,
//! `/api/recovery/uploads/{session}/items/{item}`, and `.../commit`) (#683).

use http_body_util::BodyExt;
use hyper::{header::HeaderValue, Method, Request, Response, StatusCode};
use serde::Deserialize;
use setjoin_pg::{CommandOutcome, Rejection, StatementFailure};
use sha2::{Digest as _, Sha256};
use tokio::io::AsyncWriteExt;

use crate::{
    parse_chunk_range, recovery_uuid, retention,
    store::{Body, BoxFuture, ObjectStore, DEFAULT_S3_HTTP_TIMEOUT},
    BeginUpload, ChunkRecord, ExistingChunk, FinalizeItem, ItemCommit, Quarantine, QuarantineChunk,
    UploadItem,
};

use super::{hex_lower, random_bytes_16, request_id_for};

/// Narrow database & reducer seam for recovery endpoints, keeping `WorkerPool`,
/// `TxFactory`, and `UserPrincipal` inside `bins/setjoind`.
pub trait RecoveryDbStore: Send + Sync {
    fn read_item_for_commit<'a>(
        &'a self,
        session: &'a str,
        item: &'a str,
    ) -> BoxFuture<'a, Result<Option<ItemCommit>, StatementFailure>>;
    fn read_item_chunks<'a>(
        &'a self,
        session: &'a str,
        item: &'a str,
    ) -> BoxFuture<'a, Result<Vec<QuarantineChunk>, StatementFailure>>;
    fn reactivate_blob_v2<'a>(
        &'a self,
        digest: &'a str,
        staging_key: Option<&'a str>,
    ) -> BoxFuture<'a, Result<bool, ()>>;
    fn has_pending_promote_verify<'a>(&'a self, staging_key: &'a str) -> BoxFuture<'a, bool>;
    fn verify_item<'a>(
        &'a self,
        session: &'a str,
        item: &'a str,
        digest: &'a str,
        staging_key: Option<&'a str>,
        operation: [u8; 16],
    ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>>;
    fn read_upload_item<'a>(
        &'a self,
        session: &'a str,
        item: &'a str,
    ) -> BoxFuture<'a, Result<Option<UploadItem>, StatementFailure>>;
    fn read_chunk_at<'a>(
        &'a self,
        session: &'a str,
        item: &'a str,
        start: i64,
    ) -> BoxFuture<'a, Result<Option<ExistingChunk>, StatementFailure>>;
    fn record_chunk<'a>(
        &'a self,
        record: ChunkRecord<'a>,
        operation: [u8; 16],
    ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>>;
    fn fork_consent<'a>(
        &'a self,
        artifact: &'a str,
        device: &'a str,
        operation: [u8; 16],
    ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>>;
    fn abort_upload<'a>(
        &'a self,
        session: &'a str,
        operation: [u8; 16],
    ) -> BoxFuture<'a, CommandOutcome<Vec<String>, StatementFailure>>;
    fn user_incidents(&self) -> BoxFuture<'_, Result<String, StatementFailure>>;
    fn begin_upload<'a>(
        &'a self,
        cmd: BeginUpload<'a>,
        operation: [u8; 16],
    ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>>;
    fn read_finalize_item<'a>(
        &'a self,
        session: &'a str,
    ) -> BoxFuture<'a, Result<Option<FinalizeItem>, StatementFailure>>;
    fn read_replay_finalize<'a>(
        &'a self,
        session: &'a str,
    ) -> BoxFuture<'a, Result<Option<String>, StatementFailure>>;
    fn quarantine<'a>(
        &'a self,
        cmd: Quarantine<'a>,
        operation: [u8; 16],
    ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>>;
}

pub fn matches_recovery_route(method: &Method, path: &str) -> bool {
    (matches!(*method, Method::GET | Method::HEAD) && path == "/api/recovery/incidents")
        || (*method == Method::DELETE && abort_target(path).is_some())
        || (*method == Method::POST && fork_target(path).is_some())
        || (*method == Method::POST && commit_target(path).is_some())
        || (*method == Method::PUT && chunk_target(path).is_some())
}

pub async fn handle_recovery(
    mut req: Request<Body>,
    scheme: &str,
    db: &dyn RecoveryDbStore,
    store: Option<&dyn ObjectStore>,
) -> Response<Body> {
    if *req.method() == Method::POST && commit_target(req.uri().path()).is_some() {
        return try_commit(&mut req, scheme, db, store).await;
    }
    if *req.method() == Method::PUT {
        return try_chunk(&mut req, scheme, db, store).await;
    }
    if *req.method() == Method::POST {
        if store.is_none() {
            let id = request_id_for(req.headers());
            return problem(404, "client-assisted recovery is disabled", scheme, &id);
        }
        let Some(operation) = random_bytes_16() else {
            let id = setjoin_http_wire::request_id(req.headers().get("x-request-id"), [0; 16]);
            return problem(500, "recovery control operation failed", scheme, &id);
        };
        let request_id =
            setjoin_http_wire::request_id(req.headers().get("x-request-id"), operation);
        let Some(raw_artifact) = fork_target(req.uri().path()) else {
            return problem(404, "not found", scheme, &request_id);
        };
        let Some(artifact) = recovery_uuid(raw_artifact) else {
            return problem(400, "invalid recovery identifier", scheme, &request_id);
        };
        let mut bytes = Vec::new();
        let mut oversized = false;
        while let Some(frame) = req.body_mut().frame().await {
            let Ok(frame) = frame else {
                return problem(400, "invalid recovery request", scheme, &request_id);
            };
            if let Some(data) = frame.data_ref() {
                let remaining = (1 << 20usize) - bytes.len();
                bytes.extend_from_slice(&data[..data.len().min(remaining)]);
                if data.len() > remaining {
                    oversized = true;
                    break;
                }
            }
        }
        let mut decoder = serde_json::Deserializer::from_slice(&bytes);
        let Ok(value) = ForkRequest::deserialize(&mut decoder) else {
            return problem(400, "invalid recovery request", scheme, &request_id);
        };
        if oversized || decoder.end().is_err() {
            return problem(
                400,
                "recovery request must contain exactly one JSON object",
                scheme,
                &request_id,
            );
        }
        let Some(device) = recovery_uuid(&value.device_id) else {
            return problem(400, "invalid recovery device id", scheme, &request_id);
        };
        return match db.fork_consent(&artifact, &device, operation).await {
            CommandOutcome::Committed(json) => {
                setjoin_http_wire::json_response(json, StatusCode::OK, scheme, &request_id)
            }
            CommandOutcome::RolledBack(rejection) => {
                eprintln!(
                    "recovery fork consent rejected: {}",
                    rejection.log_summary()
                );
                rejection_response(
                    &rejection,
                    req.uri().path(),
                    scheme,
                    &request_id,
                    "recovery control operation failed",
                    500,
                )
            }
            CommandOutcome::Unknown { operation } => {
                unknown_outcome(operation, scheme, &request_id)
            }
        };
    }
    if *req.method() == Method::DELETE {
        let Some(store) = store else {
            let id = request_id_for(req.headers());
            return problem(404, "client-assisted recovery is disabled", scheme, &id);
        };
        let Some(operation) = random_bytes_16() else {
            let id = setjoin_http_wire::request_id(req.headers().get("x-request-id"), [0; 16]);
            return problem(500, "recovery upload abort failed", scheme, &id);
        };
        let request_id =
            setjoin_http_wire::request_id(req.headers().get("x-request-id"), operation);
        let Some(raw_session) = abort_target(req.uri().path()) else {
            return problem(404, "not found", scheme, &request_id);
        };
        let Some(session) = recovery_uuid(raw_session) else {
            return problem(400, "invalid recovery identifier", scheme, &request_id);
        };
        return match db.abort_upload(&session, operation).await {
            CommandOutcome::Committed(keys) => {
                for key in keys {
                    if store.remove(&key).await.is_err() {
                        eprintln!("aborted recovery chunk cleanup deferred");
                    }
                }
                setjoin_http_wire::no_content(scheme, &request_id)
            }
            CommandOutcome::RolledBack(rejection) => {
                eprintln!("recovery abort rejected: {}", rejection.log_summary());
                rejection_response(
                    &rejection,
                    req.uri().path(),
                    scheme,
                    &request_id,
                    "recovery upload abort failed",
                    500,
                )
            }
            CommandOutcome::Unknown { operation } => {
                unknown_outcome(operation, scheme, &request_id)
            }
        };
    }
    let request_id = request_id_for(req.headers());
    match db.user_incidents().await {
        Ok(json) => setjoin_http_wire::json_response(json, StatusCode::OK, scheme, &request_id),
        Err(err) => rejection_response(
            &Rejection::Statement(err),
            req.uri().path(),
            scheme,
            &request_id,
            "recovery control operation failed",
            500,
        ),
    }
}

async fn try_commit(
    req: &mut Request<Body>,
    scheme: &str,
    db: &dyn RecoveryDbStore,
    store: Option<&dyn ObjectStore>,
) -> Response<Body> {
    let Some(store) = store else {
        let id = request_id_for(req.headers());
        return problem(404, "client-assisted recovery is disabled", scheme, &id);
    };
    let Some(operation) = random_bytes_16() else {
        let id = setjoin_http_wire::request_id(req.headers().get("x-request-id"), [0; 16]);
        return problem(400, "mail recovery operation failed", scheme, &id);
    };
    let request_id = setjoin_http_wire::request_id(req.headers().get("x-request-id"), operation);
    let Some((raw_session, raw_item)) = commit_target(req.uri().path()) else {
        return problem(404, "not found", scheme, &request_id);
    };
    let Some(session) = decoded_uuid(raw_session) else {
        return problem(400, "invalid recovery identifier", scheme, &request_id);
    };
    let item = String::from_utf8(setjoin_http_wire::unescape_percent(raw_item)).unwrap_or_default();
    let failed = || problem(400, "mail recovery operation failed", scheme, &request_id);
    if item.is_empty() || item.len() > 256 || item.contains(['/', '\0', '\r', '\n']) {
        return failed();
    }
    let Ok(Some(meta)) = db.read_item_for_commit(&session, &item).await else {
        return failed();
    };
    if meta.status == "verified" {
        let value = serde_json::json!({
            "itemId": item,
            "status": "verified",
            "objectRef": meta.object_ref,
            "replayed": true
        });
        return setjoin_http_wire::json_response(
            setjoin_http_wire::go_json(&value),
            StatusCode::OK,
            scheme,
            &request_id,
        );
    }
    let Ok(chunks) = db.read_item_chunks(&session, &item).await else {
        return failed();
    };
    let op_hex = hex_lower(&operation);
    let path = std::env::temp_dir().join(format!("setjoin-recovery-item-{op_hex}"));
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let Ok(mut file) = options.open(&path).await else {
        return failed();
    };
    let temporary = OwnedTemporary(path);
    let mut full = Sha256::new();
    let mut offset = 0i64;
    for chunk in &chunks {
        if chunk.start != offset || chunk.size <= 0 || chunk.size > 256 << 10 {
            return failed();
        }
        let Ok(bytes) = store.read(&chunk.key, chunk.size as usize + 1).await else {
            return failed();
        };
        if bytes.len() != chunk.size as usize
            || format!("{:x}", Sha256::digest(&bytes)) != chunk.digest
        {
            return failed();
        }
        if file.write_all(&bytes).await.is_err() {
            return failed();
        }
        full.update(&bytes);
        offset += i64::from(chunk.size);
    }
    if offset != meta.size || format!("{:x}", full.finalize()) != meta.digest {
        return failed();
    }
    if file.flush().await.is_err() {
        return failed();
    }
    let content_type = if meta.role == "raw" {
        "message/rfc822"
    } else {
        "application/octet-stream"
    };
    let staging_key = format!("{}{}", retention::BLOB_STAGING_PREFIX, op_hex);
    if store
        .put_file(&staging_key, &temporary.0, meta.size as u64, content_type)
        .await
        .is_err()
    {
        return failed();
    }
    let Ok(was_purging) = db
        .reactivate_blob_v2(&meta.digest, Some(&staging_key))
        .await
    else {
        return failed();
    };
    if store
        .put_file(&meta.digest, &temporary.0, meta.size as u64, content_type)
        .await
        .is_err()
    {
        if !was_purging {
            let _ = store
                .delete_blob_checked(&staging_key, DEFAULT_S3_HTTP_TIMEOUT)
                .await;
        }
        return failed();
    }
    let verify_outcome = db
        .verify_item(&session, &item, &meta.digest, Some(&staging_key), operation)
        .await;
    if !was_purging && !db.has_pending_promote_verify(&staging_key).await {
        let _ = store
            .delete_blob_checked(&staging_key, DEFAULT_S3_HTTP_TIMEOUT)
            .await;
    }
    match verify_outcome {
        CommandOutcome::Committed(raw) => {
            for chunk in chunks {
                if store.remove(&chunk.key).await.is_err() {
                    eprintln!("verified recovery chunk cleanup deferred");
                }
            }
            match serde_json::from_str::<serde_json::Value>(&raw) {
                Ok(mut value) => {
                    value["objectRef"] = meta.digest.into();
                    setjoin_http_wire::json_response(
                        setjoin_http_wire::go_json(&value),
                        StatusCode::OK,
                        scheme,
                        &request_id,
                    )
                }
                Err(_) => failed(),
            }
        }
        CommandOutcome::RolledBack(rejection) => {
            eprintln!(
                "recovery item verification rejected: {}",
                rejection.log_summary()
            );
            rejection_response(
                &rejection,
                req.uri().path(),
                scheme,
                &request_id,
                "mail recovery operation failed",
                400,
            )
        }
        CommandOutcome::Unknown { operation } => unknown_outcome(operation, scheme, &request_id),
    }
}

async fn try_chunk(
    req: &mut Request<Body>,
    scheme: &str,
    db: &dyn RecoveryDbStore,
    store: Option<&dyn ObjectStore>,
) -> Response<Body> {
    let Some(store) = store else {
        let id = request_id_for(req.headers());
        return problem(404, "client-assisted recovery is disabled", scheme, &id);
    };
    let Some(operation) = random_bytes_16() else {
        let id = setjoin_http_wire::request_id(req.headers().get("x-request-id"), [0; 16]);
        return problem(400, "mail recovery operation failed", scheme, &id);
    };
    let request_id = setjoin_http_wire::request_id(req.headers().get("x-request-id"), operation);
    let Some((raw_session, raw_item)) = chunk_target(req.uri().path()) else {
        return problem(404, "not found", scheme, &request_id);
    };
    let Some(session) = decoded_uuid(raw_session) else {
        return problem(400, "invalid recovery identifier", scheme, &request_id);
    };
    let item = String::from_utf8(setjoin_http_wire::unescape_percent(raw_item)).unwrap_or_default();
    let failed = || problem(400, "mail recovery operation failed", scheme, &request_id);
    if item.is_empty() || item.len() > 256 || item.contains(['/', '\0', '\r', '\n']) {
        return failed();
    }
    let Some(range) = req
        .headers()
        .get("content-range")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_chunk_range)
        .filter(|range| range.fits_chunk_limit())
    else {
        return failed();
    };
    let mut bytes = Vec::new();
    while let Some(frame) = req.body_mut().frame().await {
        let Ok(frame) = frame else {
            return failed();
        };
        if let Some(data) = frame.data_ref() {
            if bytes.len() + data.len() > 256 << 10 {
                return failed();
            }
            bytes.extend_from_slice(data);
        }
    }
    if bytes.len() as i64 != range.end - range.start + 1 {
        return failed();
    }
    let digest = format!("{:x}", Sha256::digest(&bytes));
    let Ok(Some(upload)) = db.read_upload_item(&session, &item).await else {
        return failed();
    };
    if range.total != upload.size || !upload.available {
        return failed();
    }
    match db.read_chunk_at(&session, &item, range.start).await {
        Ok(Some(existing)) => {
            return if existing.size as usize == bytes.len() && existing.digest == digest {
                setjoin_http_wire::no_content(scheme, &request_id)
            } else {
                failed()
            };
        }
        Err(_) => return failed(),
        Ok(None) => {}
    }
    if range.start != upload.next_offset {
        return failed();
    }
    let key = format!(
        "recovery-quarantine/{}/{session}/{:x}/{}-{digest}",
        upload.incident,
        Sha256::digest(item.as_bytes()),
        range.start
    );
    if store
        .put(&key, &bytes, "application/octet-stream")
        .await
        .is_err()
    {
        return failed();
    }
    let record = ChunkRecord {
        session: &session,
        item: &item,
        start: range.start,
        size: bytes.len() as i32,
        digest: &digest,
        key: &key,
    };
    match db.record_chunk(record, operation).await {
        CommandOutcome::Committed(_) => setjoin_http_wire::no_content(scheme, &request_id),
        CommandOutcome::RolledBack(rejection) => {
            if matches!(
                db.read_chunk_at(&session, &item, range.start).await,
                Ok(None)
            ) {
                let _ = store.remove(&key).await;
            }
            eprintln!(
                "recovery chunk record rejected: {}",
                rejection.log_summary()
            );
            rejection_response(
                &rejection,
                req.uri().path(),
                scheme,
                &request_id,
                "mail recovery operation failed",
                400,
            )
        }
        CommandOutcome::Unknown { operation } => unknown_outcome(operation, scheme, &request_id),
    }
}

pub(crate) fn problem(status: u16, detail: &str, scheme: &str, request_id: &str) -> Response<Body> {
    setjoin_http_wire::bare_problem(status, detail, scheme, request_id)
}

pub(crate) fn unknown_outcome(
    operation: setjoin_contracts::ids::OperationId,
    scheme: &str,
    request_id: &str,
) -> Response<Body> {
    let mut response = problem(503, "recovery upload outcome unknown", scheme, request_id);
    if let Ok(value) = setjoin_pg::operation_hex(operation).parse::<HeaderValue>() {
        response.headers_mut().insert("x-operation-id", value);
    }
    response
}

pub(crate) fn rejection_response(
    rejection: &Rejection<StatementFailure>,
    path: &str,
    scheme: &str,
    request_id: &str,
    fallback: &str,
    fallback_status: u16,
) -> Response<Body> {
    let state = match rejection {
        Rejection::Statement(error) | Rejection::Body(error) => error.sqlstate.as_deref(),
        _ => None,
    };
    let (code, detail, status, remediation) = match state {
        Some("BZ002") => (
            "BZ002",
            "access denied",
            403,
            "Complete the required authorization, approval, or recovery step before retrying.",
        ),
        Some("BZ003") => (
            "BZ003",
            "not authorized to send from this address",
            403,
            "Complete the required authorization, approval, or recovery step before retrying.",
        ),
        Some("BZ251") => (
            "BZ251",
            "invalidArguments",
            400,
            "Correct the request fields and retry.",
        ),
        _ => return problem(fallback_status, fallback, scheme, request_id),
    };
    let instance = path.strip_prefix("/api").unwrap_or(path);
    setjoin_http_wire::reducer_problem(
        status,
        code,
        detail,
        remediation,
        instance,
        Some("en"),
        scheme,
        request_id,
    )
}

#[derive(Default)]
struct ForkRequest {
    device_id: String,
}

impl<'de> Deserialize<'de> for ForkRequest {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct Fields;
        impl<'de> serde::de::Visitor<'de> for Fields {
            type Value = ForkRequest;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a recovery fork request")
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(ForkRequest::default())
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut fields: M,
            ) -> Result<Self::Value, M::Error> {
                let mut result = ForkRequest::default();
                while let Some(name) = fields.next_key::<String>()? {
                    if !name.eq_ignore_ascii_case("deviceId") {
                        return Err(serde::de::Error::unknown_field(&name, &["deviceId"]));
                    }
                    if let Some(value) = fields.next_value::<Option<String>>()? {
                        result.device_id = value;
                    }
                }
                Ok(result)
            }
        }
        decoder.deserialize_any(Fields)
    }
}

fn abort_target(path: &str) -> Option<&str> {
    path.strip_prefix("/api/recovery/uploads/")
        .filter(|target| !target.is_empty() && !target.contains('/'))
}

fn fork_target(path: &str) -> Option<&str> {
    path.strip_prefix("/api/recovery/artifacts/")?
        .strip_suffix("/fork-consent")
        .filter(|target| !target.is_empty() && !target.contains('/'))
}

fn chunk_target(path: &str) -> Option<(&str, &str)> {
    let (session, item) = path
        .strip_prefix("/api/recovery/uploads/")?
        .split_once("/items/")?;
    (!session.is_empty() && !session.contains('/') && !item.is_empty() && !item.contains('/'))
        .then_some((session, item))
}

fn commit_target(path: &str) -> Option<(&str, &str)> {
    chunk_target(path.strip_suffix("/commit")?)
}

fn decoded_uuid(raw: &str) -> Option<String> {
    recovery_uuid(&String::from_utf8(setjoin_http_wire::unescape_percent(raw)).ok()?)
}

struct OwnedTemporary(std::path::PathBuf);
impl Drop for OwnedTemporary {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use std::{collections::HashMap, sync::Mutex};

    #[derive(Default)]
    struct MockRecoveryDb {
        upload_item: Mutex<Option<UploadItem>>,
        chunk_at: Mutex<Option<ExistingChunk>>,
        commit_item: Mutex<Option<ItemCommit>>,
        commit_chunks: Mutex<Vec<QuarantineChunk>>,
        fork_outcome: Mutex<Option<CommandOutcome<String, StatementFailure>>>,
        record_chunk_outcome: Mutex<Option<CommandOutcome<String, StatementFailure>>>,
        verify_outcome: Mutex<Option<CommandOutcome<String, StatementFailure>>>,
    }

    impl RecoveryDbStore for MockRecoveryDb {
        fn read_item_for_commit<'a>(
            &'a self,
            _session: &'a str,
            _item: &'a str,
        ) -> BoxFuture<'a, Result<Option<ItemCommit>, StatementFailure>> {
            let item = self.commit_item.lock().unwrap().take();
            Box::pin(async move { Ok(item) })
        }
        fn read_item_chunks<'a>(
            &'a self,
            _session: &'a str,
            _item: &'a str,
        ) -> BoxFuture<'a, Result<Vec<QuarantineChunk>, StatementFailure>> {
            let chunks = std::mem::take(&mut *self.commit_chunks.lock().unwrap());
            Box::pin(async move { Ok(chunks) })
        }
        fn reactivate_blob_v2<'a>(
            &'a self,
            _digest: &'a str,
            _staging_key: Option<&'a str>,
        ) -> BoxFuture<'a, Result<bool, ()>> {
            Box::pin(async { Ok(false) })
        }
        fn has_pending_promote_verify<'a>(&'a self, _staging_key: &'a str) -> BoxFuture<'a, bool> {
            Box::pin(async { false })
        }
        fn verify_item<'a>(
            &'a self,
            _session: &'a str,
            _item: &'a str,
            _digest: &'a str,
            _staging_key: Option<&'a str>,
            _operation: [u8; 16],
        ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>> {
            let out = self
                .verify_outcome
                .lock()
                .unwrap()
                .take()
                .unwrap_or_else(|| CommandOutcome::Committed(r#"{"status":"verified"}"#.into()));
            Box::pin(async move { out })
        }
        fn read_upload_item<'a>(
            &'a self,
            _session: &'a str,
            _item: &'a str,
        ) -> BoxFuture<'a, Result<Option<UploadItem>, StatementFailure>> {
            let item = self.upload_item.lock().unwrap().take();
            Box::pin(async move { Ok(item) })
        }
        fn read_chunk_at<'a>(
            &'a self,
            _session: &'a str,
            _item: &'a str,
            _start: i64,
        ) -> BoxFuture<'a, Result<Option<ExistingChunk>, StatementFailure>> {
            let c = self.chunk_at.lock().unwrap().take();
            Box::pin(async move { Ok(c) })
        }
        fn record_chunk<'a>(
            &'a self,
            _record: ChunkRecord<'a>,
            _operation: [u8; 16],
        ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>> {
            let out = self
                .record_chunk_outcome
                .lock()
                .unwrap()
                .take()
                .unwrap_or_else(|| CommandOutcome::Committed(String::new()));
            Box::pin(async move { out })
        }
        fn fork_consent<'a>(
            &'a self,
            _artifact: &'a str,
            _device: &'a str,
            _operation: [u8; 16],
        ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>> {
            let out = self
                .fork_outcome
                .lock()
                .unwrap()
                .take()
                .unwrap_or_else(|| CommandOutcome::Committed("{}".into()));
            Box::pin(async move { out })
        }
        fn abort_upload<'a>(
            &'a self,
            _session: &'a str,
            _operation: [u8; 16],
        ) -> BoxFuture<'a, CommandOutcome<Vec<String>, StatementFailure>> {
            Box::pin(async { CommandOutcome::Committed(vec!["k1".into()]) })
        }
        fn user_incidents(&self) -> BoxFuture<'_, Result<String, StatementFailure>> {
            Box::pin(async { Ok(r#"{"incidents":[]}"#.into()) })
        }
        fn begin_upload<'a>(
            &'a self,
            _cmd: BeginUpload<'a>,
            _operation: [u8; 16],
        ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>> {
            Box::pin(async { CommandOutcome::Committed("{}".into()) })
        }
        fn read_finalize_item<'a>(
            &'a self,
            _session: &'a str,
        ) -> BoxFuture<'a, Result<Option<FinalizeItem>, StatementFailure>> {
            Box::pin(async { Ok(None) })
        }
        fn read_replay_finalize<'a>(
            &'a self,
            _session: &'a str,
        ) -> BoxFuture<'a, Result<Option<String>, StatementFailure>> {
            Box::pin(async { Ok(None) })
        }
        fn quarantine<'a>(
            &'a self,
            _cmd: Quarantine<'a>,
            _operation: [u8; 16],
        ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>> {
            Box::pin(async { CommandOutcome::Committed("{}".into()) })
        }
    }

    #[derive(Default)]
    struct MockStore {
        blobs: Mutex<HashMap<String, Vec<u8>>>,
        removed: Mutex<Vec<String>>,
    }

    impl ObjectStore for MockStore {
        fn read<'a>(&'a self, key: &'a str, _max: usize) -> BoxFuture<'a, Result<Vec<u8>, String>> {
            let val = self.blobs.lock().unwrap().get(key).cloned();
            Box::pin(async move { val.ok_or_else(|| "not found".into()) })
        }
        fn put<'a>(
            &'a self,
            key: &'a str,
            bytes: &'a [u8],
            _ct: &'a str,
        ) -> BoxFuture<'a, Result<(), String>> {
            self.blobs
                .lock()
                .unwrap()
                .insert(key.to_owned(), bytes.to_vec());
            Box::pin(async { Ok(()) })
        }
        fn put_file<'a>(
            &'a self,
            key: &'a str,
            path: &'a std::path::Path,
            _size: u64,
            _ct: &'a str,
        ) -> BoxFuture<'a, Result<(), String>> {
            let data = std::fs::read(path).unwrap();
            self.blobs.lock().unwrap().insert(key.to_owned(), data);
            Box::pin(async { Ok(()) })
        }
        fn remove<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), String>> {
            self.removed.lock().unwrap().push(key.to_owned());
            self.blobs.lock().unwrap().remove(key);
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn fork_consent_maps_bz003_rejection_with_reducer_problem() {
        let session = "11111111-1111-4111-8111-111111111111";
        let device = "22222222-2222-4222-8222-222222222222";
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/recovery/artifacts/{session}/fork-consent"))
            .body(
                Full::new(Bytes::from(format!(r#"{{"deviceId":"{device}"}}"#)))
                    .map_err(|n| match n {})
                    .boxed(),
            )
            .unwrap();
        let db = MockRecoveryDb {
            fork_outcome: Mutex::new(Some(CommandOutcome::RolledBack(Rejection::Statement(
                StatementFailure {
                    sqlstate: Some("BZ003".into()),
                    message: "not allowed".into(),
                    hint: None,
                },
            )))),
            ..Default::default()
        };
        let store = MockStore::default();
        let resp = handle_recovery(req, "https", &db, Some(&store)).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["code"], "BZ003");
        assert_eq!(json["status"], 403);
    }

    #[tokio::test]
    async fn chunk_upload_cleans_orphan_object_on_rollback_and_replays_idempotently() {
        let session = "11111111-1111-4111-8111-111111111111";
        let chunk = b"hello-chunk";
        let digest = format!("{:x}", Sha256::digest(chunk));
        let req = Request::builder()
            .method(Method::PUT)
            .uri(format!("/api/recovery/uploads/{session}/items/raw"))
            .header("content-range", format!("bytes 0-10/{}", chunk.len()))
            .body(
                Full::new(Bytes::from_static(chunk))
                    .map_err(|n| match n {})
                    .boxed(),
            )
            .unwrap();
        let db = MockRecoveryDb {
            upload_item: Mutex::new(Some(UploadItem {
                incident: "inc-1".into(),
                size: chunk.len() as i64,
                next_offset: 0,
                available: true,
            })),
            record_chunk_outcome: Mutex::new(Some(CommandOutcome::RolledBack(
                Rejection::Statement(StatementFailure {
                    sqlstate: Some("BZ251".into()),
                    message: "bad".into(),
                    hint: None,
                }),
            ))),
            ..Default::default()
        };
        let store = MockStore::default();
        let resp = handle_recovery(req, "https", &db, Some(&store)).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(store.removed.lock().unwrap().len(), 1);

        let replay_req = Request::builder()
            .method(Method::PUT)
            .uri(format!("/api/recovery/uploads/{session}/items/raw"))
            .header("content-range", format!("bytes 0-10/{}", chunk.len()))
            .body(
                Full::new(Bytes::from_static(chunk))
                    .map_err(|n| match n {})
                    .boxed(),
            )
            .unwrap();
        let replay_db = MockRecoveryDb {
            upload_item: Mutex::new(Some(UploadItem {
                incident: "inc-1".into(),
                size: chunk.len() as i64,
                next_offset: chunk.len() as i64,
                available: true,
            })),
            chunk_at: Mutex::new(Some(ExistingChunk {
                size: chunk.len() as i32,
                digest,
                key: "k".into(),
            })),
            ..Default::default()
        };
        let replay_resp = handle_recovery(replay_req, "https", &replay_db, Some(&store)).await;
        assert_eq!(replay_resp.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn commit_assembles_chunks_verifies_digest_and_cleans_chunk_objects() {
        let session = "11111111-1111-4111-8111-111111111111";
        let chunk = b"full-item-bytes";
        let digest = format!("{:x}", Sha256::digest(chunk));
        let store = MockStore::default();
        store
            .blobs
            .lock()
            .unwrap()
            .insert("chunk-key-0".into(), chunk.to_vec());
        let db = MockRecoveryDb {
            commit_item: Mutex::new(Some(ItemCommit {
                role: "raw".into(),
                digest: digest.clone(),
                size: chunk.len() as i64,
                status: "uploading".into(),
                object_ref: String::new(),
            })),
            commit_chunks: Mutex::new(vec![QuarantineChunk {
                start: 0,
                size: chunk.len() as i32,
                digest: digest.clone(),
                key: "chunk-key-0".into(),
            }]),
            verify_outcome: Mutex::new(Some(CommandOutcome::Committed(
                r#"{"itemId":"raw","status":"verified"}"#.into(),
            ))),
            ..Default::default()
        };
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/recovery/uploads/{session}/items/raw/commit"))
            .body(Full::new(Bytes::new()).map_err(|n| match n {}).boxed())
            .unwrap();
        let resp = handle_recovery(req, "https", &db, Some(&store)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body: serde_json::Value =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(body["objectRef"], digest);
        assert!(store.blobs.lock().unwrap().contains_key(&digest));
        assert!(store
            .removed
            .lock()
            .unwrap()
            .contains(&"chunk-key-0".to_string()));
    }
}
