//! Blob ownership, upload transactions and durable staging through the public interface.
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{service::service_fn, Method};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use setjoin_blobs::retention::Worm as WormPolicy;
use setjoin_blobs::store::RetentionError;
use setjoin_blobs::{
    http::blobs::{serve_blob, upload_blob_with_config, BlobHttpStore, BlobUploadStore},
    retention::{Config as WormConfig, WORK_KIND_WORM_ARM},
    store::{BoxError, BoxFuture, ObjectStore, S3Store},
};
use setjoin_pg::Rejection;
use setjoin_pg::{CommandOutcome, StatementFailure};
use sha2::{Digest, Sha256};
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
    fn blob_owned<'a>(&'a self, hash: &'a str) -> BoxFuture<'a, Result<bool, ()>> {
        assert!(setjoin_blobs::gc::is_bare_sha256(hash));
        let owned = self.owned;
        Box::pin(async move { Ok(owned) })
    }
    fn enqueue_worm_arm<'a>(
        &'a self,
        kind: &'a str,
        payload_text: &'a str,
        _idempotency_key: &'a str,
        _delay_secs: f64,
        _priority: i16,
        _max_attempts: i32,
    ) -> BoxFuture<'a, Result<i64, ()>> {
        let payload: setjoin_blobs::retention::WormArmPayload =
            serde_json::from_str(payload_text).unwrap();
        assert!(matches!(payload.mode.as_str(), "governance" | "compliance"));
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
    fail_after_put: bool,
    fail_promote: bool,
}

impl BlobUploadStore for MockObjects {
    fn blob_reference(&self, hash: &str) -> String {
        format!("s3://test/{hash}")
    }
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
        if self.fail_after_put {
            return Box::pin(async { Err("upload acknowledgement lost".into()) });
        }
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
    format!("{:x}", Sha256::digest(data))
}

#[tokio::test]
async fn failed_staging_acknowledgement_cleans_only_the_temporary_key_before_accounting() {
    let bytes = b"shared blob";
    let hash = sha256_hex(bytes);
    let req = Request::builder()
        .method(Method::PUT)
        .uri(format!("/api/blobs/{hash}"))
        .body(
            Full::new(Bytes::from_static(bytes))
                .map_err(|n| match n {})
                .boxed(),
        )
        .unwrap();
    let db = MockBlobDb {
        account_outcome: Mutex::new(Some(CommandOutcome::Committed("{}".into()))),
        ..Default::default()
    };
    let store = MockObjects {
        objects: Mutex::new(HashMap::from([(hash.clone(), bytes.to_vec())])),
        fail_after_put: true,
        ..Default::default()
    };
    let response = upload_blob_with_config(req, "https", &db, &store, WormConfig::Off).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(db.account_outcome.lock().unwrap().is_some());
    let removed = store.removed.lock().unwrap();
    assert_eq!(removed.len(), 1);
    assert!(removed[0].starts_with("tmp/blob-upload/"));
    let objects = store.objects.lock().unwrap();
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[&hash].as_slice(), bytes);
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
async fn invalid_worm_policy_rejects_upload_before_staging_or_accounting() {
    let bytes = b"protected upload";
    let hash = sha256_hex(bytes);
    for (mode, days) in [("legal", 7), ("", 7), ("governance", 0), ("compliance", -1)] {
        let req = Request::builder()
            .method(Method::PUT)
            .uri(format!("/api/blobs/{hash}"))
            .body(
                Full::new(Bytes::from_static(bytes))
                    .map_err(|n| match n {})
                    .boxed(),
            )
            .unwrap();
        let db = MockBlobDb {
            account_outcome: Mutex::new(Some(CommandOutcome::Committed("{}".into()))),
            ..Default::default()
        };
        let store = MockObjects::default();
        let config = WormConfig::On(WormPolicy {
            mode: mode.into(),
            days,
        });
        let response = upload_blob_with_config(req, "https", &db, &store, config).await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(db.account_outcome.lock().unwrap().is_some());
        assert!(db.enqueued.lock().unwrap().is_empty());
        assert!(store.objects.lock().unwrap().is_empty());
        assert!(store.removed.lock().unwrap().is_empty());
    }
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
    assert_eq!(
        store.retained.lock().unwrap().as_slice(),
        &[(hash.clone(), "governance".to_owned())]
    );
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
        account_outcome: Mutex::new(Some(CommandOutcome::RolledBack(Rejection::CommitRefused(
            "BZ001".into(),
        )))),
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
async fn malformed_download_digests_are_rejected_before_ownership_lookup() {
    let db = MockBlobDb::default();
    let store = Arc::new(S3Store::new("https://objects.example.com", "test", "", "").unwrap());
    for method in [Method::GET, Method::HEAD] {
        for (raw, status) in [
            ("a".repeat(63), StatusCode::NOT_FOUND),
            ("A".repeat(64), StatusCode::NOT_FOUND),
            (format!("{}%00", "a".repeat(63)), StatusCode::NOT_FOUND),
            (format!("{}%2F", "a".repeat(63)), StatusCode::NOT_FOUND),
            ("%FF".to_owned(), StatusCode::BAD_REQUEST),
        ] {
            let req = Request::builder()
                .method(method.clone())
                .uri(format!("/api/blobs/{raw}"))
                .body(Full::new(Bytes::new()).map_err(|n| match n {}).boxed())
                .unwrap();
            let response = serve_blob(&req, "https", &db, store.clone()).await;
            assert_eq!(response.status(), status, "{method} {raw}");
        }
    }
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
        .uri(format!("/api/blobs/{hash}"))
        .body(Full::new(Bytes::new()).map_err(|n| match n {}).boxed())
        .unwrap();
    let unowned_db = MockBlobDb {
        owned: false,
        ..Default::default()
    };
    let r404 = serve_blob(&req, "https", &unowned_db, s3.clone()).await;
    assert_eq!(r404.status(), StatusCode::NOT_FOUND);

    let owned_db = MockBlobDb {
        owned: true,
        ..Default::default()
    };
    let r200 = serve_blob(&req, "https", &owned_db, s3).await;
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

#[tokio::test]
async fn a_missing_digest_is_rejected_without_staging_or_accounting() {
    let db = MockBlobDb::default();
    let store = MockObjects::default();
    let req = Request::builder()
        .method(Method::PUT)
        .uri("/api/blobs/")
        .body(Full::new(Bytes::new()).map_err(|n| match n {}).boxed())
        .unwrap();
    let response = upload_blob_with_config(req, "https", &db, &store, WormConfig::Off).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert!(store.objects.lock().unwrap().is_empty());
    assert!(store.removed.lock().unwrap().is_empty());
    assert!(db.enqueued.lock().unwrap().is_empty());
}

#[tokio::test]
async fn malformed_committed_job_ids_cannot_release_staging() {
    let bytes = b"committed upload";
    let digest = sha256_hex(bytes);
    for receipt in [
        "{",
        "[9,null]",
        r#"{"promoteWorkItemId":"9"}"#,
        r#"{"promoteWorkItemId":9,"verifyWorkItemId":false}"#,
        r#"{"promoteWorkItemId":0}"#,
        r#"{"promoteWorkItemId":9,"verifyWorkItemId":9}"#,
        r#"{"verifyWorkItemId":8,"verifyWorkItemId":null}"#,
    ] {
        let db = MockBlobDb {
            account_outcome: Mutex::new(Some(CommandOutcome::Committed(receipt.into()))),
            ..Default::default()
        };
        let store = MockObjects::default();
        let req = Request::builder()
            .method(Method::PUT)
            .uri(format!("/api/blobs/{digest}"))
            .body(
                Full::new(Bytes::from_static(bytes))
                    .map_err(|n| match n {})
                    .boxed(),
            )
            .unwrap();
        let response = upload_blob_with_config(req, "https", &db, &store, WormConfig::Off).await;
        assert_eq!(
            response.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "{receipt}"
        );
        assert!(store.removed.lock().unwrap().is_empty());
        let objects = store.objects.lock().unwrap();
        assert_eq!(objects.len(), 1);
        let (key, data) = objects.iter().next().unwrap();
        assert!(key.starts_with("tmp/blob-upload/"));
        assert_eq!(data, bytes);
    }
}

#[tokio::test]
async fn uncertain_upload_commit_retains_staging_for_reconciliation() -> Result<(), BoxError> {
    let bytes = b"unconfirmed commit";
    let digest = sha256_hex(bytes);
    let db = MockBlobDb {
        account_outcome: Mutex::new(Some(CommandOutcome::Unknown {
            operation: setjoin_contracts::ids::OperationId([7; 16]),
        })),
        ..Default::default()
    };
    let store = MockObjects::default();
    let req = Request::builder()
        .method(Method::PUT)
        .uri(format!("/api/blobs/{digest}"))
        .body(
            Full::new(Bytes::from_static(bytes))
                .map_err(|n| match n {})
                .boxed(),
        )
        .unwrap();
    let response = upload_blob_with_config(req, "https", &db, &store, WormConfig::Off).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!response.headers().contains_key("x-operation-id"));
    let body = response.into_body().collect().await?.to_bytes();
    assert_eq!(body.as_ref(), b"upload outcome unknown\n");
    let objects = store.objects.lock().unwrap();
    assert_eq!(objects.len(), 1);
    assert!(objects
        .keys()
        .next()
        .unwrap()
        .starts_with("tmp/blob-upload/"));
    assert_eq!(objects.values().next().unwrap(), bytes);
    assert!(store.removed.lock().unwrap().is_empty());
    Ok(())
}
