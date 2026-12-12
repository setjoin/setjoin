use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, StatusCode};
use setjoin_blobs::{
    http::recovery::{handle_recovery, RecoveryDbStore},
    store::{BoxFuture, ObjectStore},
    ChunkRecord, ExistingChunk, ItemCommit, QuarantineChunk, UploadItem,
};
use setjoin_pg::{CommandOutcome, Rejection, StatementFailure};
use sha2::{Digest, Sha256};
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
        record_chunk_outcome: Mutex::new(Some(CommandOutcome::RolledBack(Rejection::Statement(
            StatementFailure {
                sqlstate: Some("BZ251".into()),
                message: "bad".into(),
                hint: None,
            },
        )))),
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

#[tokio::test]
async fn uncertain_verification_keeps_staging_and_recoverable_chunks() {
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
        verify_outcome: Mutex::new(Some(CommandOutcome::Unknown {
            operation: setjoin_contracts::ids::OperationId([1; 16]),
        })),
        ..Default::default()
    };
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/recovery/uploads/{session}/items/raw/commit"))
        .body(Full::new(Bytes::new()).map_err(|n| match n {}).boxed())
        .unwrap();
    let resp = handle_recovery(req, "https", &db, Some(&store)).await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let state = store.blobs.lock().unwrap();
    assert!(state.contains_key("chunk-key-0"));
    assert!(state.keys().any(|k| k.starts_with("tmp/blob-upload/")));
    assert!(store.removed.lock().unwrap().is_empty());
}

mod begin {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use setjoin_blobs::{
        http::{
            recovery::RecoveryBeginStore,
            recovery_begin::{handle_begin, ReceiptKeys},
        },
        BeginUpload,
    };

    struct StubBeginDb;
    impl RecoveryBeginStore for StubBeginDb {
        fn begin_upload<'a>(
            &'a self,
            _cmd: BeginUpload<'a>,
            _op: [u8; 16],
        ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>> {
            Box::pin(async { CommandOutcome::Committed(r#"{"status":"accepted"}"#.into()) })
        }
    }

    #[tokio::test]
    async fn verifies_signed_receipt_and_rejects_tampered_artifact_identity() {
        let seed = [7u8; 32];
        let kp = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let keys = ReceiptKeys::single("k1", kp.public_key().as_ref().to_vec());
        let install = "11111111-1111-4111-8111-111111111111";
        let boot = "22222222-2222-4222-8222-222222222222";
        let raw_hash = "a".repeat(64);
        let now = jiff::Timestamp::now()
            .to_zoned(jiff::tz::TimeZone::UTC)
            .strftime("%Y-%m-%dT%H:%M:%SZ")
            .to_string();
        // Sign independently serialized canonical wire bytes.
        let canonical = format!(
            r#"{{"v":1,"installationId":"{install}","accountId":"42","originalMessageId":"msg-1","eligibility":"received","rawMimeSha256":"{raw_hash}","rawMimeSize":"123","blobs":null,"timelineGeneration":"1","stateWatermark":"0","bootEpoch":"{boot}","issuedAt":"{now}","keyId":"k1"}}"#
        );
        let claims: serde_json::Value = serde_json::from_str(&canonical).unwrap();
        let sig = URL_SAFE_NO_PAD.encode(kp.sign(canonical.as_bytes()).as_ref());
        let artifact = format!(
            "{:x}",
            Sha256::digest(format!("v1\0{install}\x0042\0msg-1\0{raw_hash}"))
        );
        let idem = "33333333-3333-4333-8333-333333333333";
        let make_body = |art: &str| {
            serde_json::json!({
                "sessionId": "44444444-4444-4444-8444-444444444444",
                "incidentId": "55555555-5555-4555-8555-555555555555",
                "accountId": "42",
                "deviceId": "66666666-6666-4666-8666-666666666666",
                "artifactIdentity": art,
                "eligibility": "received",
                "receipt": { "claims": claims, "signature": sig },
                "inventory": [{ "itemId": "raw", "role": "raw", "sha256": raw_hash, "size": "123" }],
                "consentedAt": now,
                "idempotencyKey": idem,
            })
            .to_string()
        };

        let bad_req = Request::builder()
            .method(Method::POST)
            .uri("/api/recovery/uploads")
            .header("idempotency-key", idem)
            .body(
                Full::new(Bytes::from(make_body(&"f".repeat(64))))
                    .map_err(|n| match n {})
                    .boxed(),
            )
            .unwrap();
        let bad_resp = handle_begin(bad_req, "https", Some(&keys), &StubBeginDb).await;
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

        let ok_req = Request::builder()
            .method(Method::POST)
            .uri("/api/recovery/uploads")
            .header("idempotency-key", idem)
            .body(
                Full::new(Bytes::from(make_body(&artifact)))
                    .map_err(|n| match n {})
                    .boxed(),
            )
            .unwrap();
        let ok_resp = handle_begin(ok_req, "https", Some(&keys), &StubBeginDb).await;
        assert_eq!(ok_resp.status(), StatusCode::CREATED);
    }
}

mod finalize {
    use super::*;
    use serde_json::Value;
    use setjoin_blobs::{
        http::{
            recovery::RecoveryFinalizeStore,
            recovery_finalize::{handle_finalize, MalwareScanner},
        },
        FinalizeItem, Quarantine,
    };
    use std::{future::Future, pin::Pin};

    struct MockFinalizeDb {
        item: FinalizeItem,
        captured: Mutex<Option<(String, String, Option<String>)>>,
    }

    impl RecoveryFinalizeStore for MockFinalizeDb {
        fn read_finalize_item<'a>(
            &'a self,
            _s: &'a str,
        ) -> BoxFuture<'a, Result<Option<FinalizeItem>, StatementFailure>> {
            let item = FinalizeItem {
                status: self.item.status.clone(),
                eligibility: self.item.eligibility.clone(),
                reference: self.item.reference.clone(),
                size: self.item.size,
            };
            Box::pin(async move { Ok(Some(item)) })
        }
        fn read_replay_finalize<'a>(
            &'a self,
            _s: &'a str,
        ) -> BoxFuture<'a, Result<Option<String>, StatementFailure>> {
            Box::pin(async { Ok(None) })
        }
        fn quarantine<'a>(
            &'a self,
            cmd: Quarantine<'a>,
            _op: [u8; 16],
        ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>> {
            *self.captured.lock().unwrap() = Some((
                cmd.malware.to_owned(),
                cmd.parsed.to_owned(),
                cmd.rejection.map(str::to_owned),
            ));
            Box::pin(async { CommandOutcome::Committed(r#"{"status":"quarantined"}"#.into()) })
        }
    }

    struct StubStore(Vec<u8>);
    impl ObjectStore for StubStore {
        fn read<'a>(
            &'a self,
            _key: &'a str,
            _maximum: usize,
        ) -> BoxFuture<'a, Result<Vec<u8>, String>> {
            let bytes = self.0.clone();
            Box::pin(async move { Ok(bytes) })
        }
        fn remove<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
    }

    struct StubScanner(String);
    impl MalwareScanner for StubScanner {
        fn scan<'a>(
            &'a self,
            _raw: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
            let sig = self.0.clone();
            Box::pin(async move { Ok(sig) })
        }
    }

    #[tokio::test]
    async fn finalize_projects_mime_for_clean_mail_and_flags_infected_mail() {
        let session = "11111111-1111-4111-8111-111111111111";
        let raw_mail = b"From: Alice <alice@example.com>\r\nTo: Bob <bob@example.com>\r\nSubject: Hello\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHi Bob\r\n";
        let db = MockFinalizeDb {
            item: FinalizeItem {
                status: "verified".into(),
                eligibility: "received".into(),
                reference: Some("obj-ref".into()),
                size: raw_mail.len() as i64,
            },
            captured: Mutex::new(None),
        };
        let store = StubStore(raw_mail.to_vec());
        let clean_req = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/recovery/uploads/{session}/finalize"))
            .body(Full::new(Bytes::new()).map_err(|n| match n {}).boxed())
            .unwrap();
        let resp = handle_finalize(
            clean_req,
            "https",
            &db,
            Some(&store),
            Some(&StubScanner(String::new())),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CREATED);
        let (malware, parsed_str, reason) = db.captured.lock().unwrap().clone().unwrap();
        assert_eq!(malware, "clean");
        assert!(reason.is_none());
        let parsed: Value = serde_json::from_str(&parsed_str).unwrap();
        assert_eq!(parsed["fromAddr"], "alice@example.com");
        assert_eq!(parsed["subject"], "Hello");
        assert_eq!(parsed["bodyText"], "Hi Bob");

        let bad_req = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/recovery/uploads/{session}/finalize"))
            .body(Full::new(Bytes::new()).map_err(|n| match n {}).boxed())
            .unwrap();
        let resp_bad = handle_finalize(
            bad_req,
            "https",
            &db,
            Some(&store),
            Some(&StubScanner("Eicar-Test-Signature".into())),
        )
        .await;
        assert_eq!(resp_bad.status(), StatusCode::CREATED);
        let (malware2, _, reason2) = db.captured.lock().unwrap().clone().unwrap();
        assert_eq!(malware2, "infected");
        assert_eq!(reason2.as_deref(), Some("malware_detected"));
    }
}
