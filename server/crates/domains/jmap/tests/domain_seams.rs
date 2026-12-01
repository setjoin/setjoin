//! Crate-level behavioral interface tests for deepened `setjoin-jmap` (#685)
//! using mock ports (no real DB or S3 required).

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_contracts::ids::{ActorId, MailboxId};
use setjoin_jmap::blob::Blob;
use setjoin_jmap::http::blob::{classify as classify_blob, response_call as blob_response_call};
use setjoin_jmap::http::messages_zip::{entries_allowed, entry_name, MAX_ENTRIES};
use setjoin_jmap::http::presence::{filter_presence_map, parse_user_ids_query};
use setjoin_jmap::ports::{
    Body, BoxFuture, DecryptKeyPair, FamilyWorkerRead, FamilyWorkerWrite, JmapObjectStore,
    JmapScope, JmapWorkerPort, SignCandidateRow, SmimeAttachmentRow, SmimeDraftRow, SmimeSenderRow,
};
use setjoin_jmap::submission::{ProcessedSize, RecallSource};
use setjoin_pg::{CommandOutcome, StatementFailure};

struct MockStore {
    objects: Mutex<HashMap<String, Vec<u8>>>,
    promoted: Mutex<Vec<(String, String)>>,
    deleted: Mutex<Vec<String>>,
}

impl MockStore {
    fn new() -> Self {
        Self {
            objects: Mutex::new(HashMap::new()),
            promoted: Mutex::new(Vec::new()),
            deleted: Mutex::new(Vec::new()),
        }
    }
}

impl JmapObjectStore for MockStore {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move {
            self.objects
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .ok_or_else(|| format!("missing object {key}"))
        })
    }

    fn get_range<'a>(
        &'a self,
        key: &'a str,
        start: u64,
        end_inclusive: u64,
    ) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move {
            let data = self
                .objects
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .ok_or_else(|| format!("missing object {key}"))?;
            let s = start as usize;
            let e = (end_inclusive as usize).saturating_add(1).min(data.len());
            Ok(if s < e {
                data[s..e].to_vec()
            } else {
                Vec::new()
            })
        })
    }

    fn head<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<u64>, String>> {
        Box::pin(async move {
            Ok(self
                .objects
                .lock()
                .unwrap()
                .get(key)
                .map(|v| v.len() as u64))
        })
    }

    fn stat_size<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<u64>, String>> {
        self.head(key)
    }

    fn read<'a>(
        &'a self,
        key: &'a str,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move {
            let data = self
                .objects
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .ok_or_else(|| format!("missing object {key}"))?;
            if data.len() > max_bytes {
                return Err("too large".into());
            }
            Ok(data)
        })
    }

    fn digest_object<'a>(
        &'a self,
        key: &'a str,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<(String, usize), String>> {
        Box::pin(async move {
            use sha2::Digest;
            let data = self.read(key, max_bytes).await?;
            let hex = sha2::Sha256::digest(&data)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            Ok((hex, data.len()))
        })
    }

    fn stream_blob<'a>(
        &'a self,
        key: &'a str,
        _len: u64,
        range: Option<(u64, u64)>,
    ) -> BoxFuture<'a, Result<Body, String>> {
        Box::pin(async move {
            use http_body_util::{BodyExt, Full};
            let data = match range {
                Some((s, e)) => self.get_range(key, s, e).await?,
                None => self.get(key).await?,
            };
            Ok(Full::new(bytes::Bytes::from(data))
                .map_err(|n| match n {})
                .boxed())
        })
    }

    fn blob_object<'a>(
        &'a self,
        sha: &'a str,
    ) -> BoxFuture<'a, Result<Box<dyn tokio::io::AsyncRead + Unpin + Send>, String>> {
        Box::pin(async move {
            let data = self.get(sha).await?;
            Ok(Box::new(std::io::Cursor::new(data))
                as Box<dyn tokio::io::AsyncRead + Unpin + Send>)
        })
    }

    fn put<'a>(
        &'a self,
        key: &'a str,
        body: &'a [u8],
        _content_type: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.objects
                .lock()
                .unwrap()
                .insert(key.to_owned(), body.to_vec());
            Ok(())
        })
    }

    fn put_file<'a>(
        &'a self,
        key: &'a str,
        path: &'a Path,
        _size: u64,
        _content_type: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
            self.objects.lock().unwrap().insert(key.to_owned(), bytes);
            Ok(())
        })
    }

    fn promote<'a>(
        &'a self,
        temp_key: &'a str,
        final_key: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let mut map = self.objects.lock().unwrap();
            let val = map
                .remove(temp_key)
                .ok_or_else(|| "missing temp".to_owned())?;
            map.insert(final_key.to_owned(), val);
            self.promoted
                .lock()
                .unwrap()
                .push((temp_key.to_owned(), final_key.to_owned()));
            Ok(())
        })
    }

    fn delete_blob_checked<'a>(
        &'a self,
        key: &'a str,
        _timeout: Duration,
    ) -> BoxFuture<'a, Result<(), ()>> {
        Box::pin(async move {
            self.objects.lock().unwrap().remove(key);
            self.deleted.lock().unwrap().push(key.to_owned());
            Ok(())
        })
    }

    fn blob_reference(&self, hash: &str) -> String {
        format!("s3://mock/{hash}")
    }

    fn staging_prefix(&self) -> &'static str {
        "staging/"
    }

    fn default_http_timeout(&self) -> Duration {
        Duration::from_secs(5)
    }

    fn complete_promote_recover<'a>(
        &'a self,
        _tx: &'a TxFactory,
        _user: &'a UserPrincipal,
        _work_item_id: i64,
        _hash: &'a str,
        _temp_key: &'a str,
        _operation: [u8; 16],
    ) -> BoxFuture<'a, Result<bool, ()>> {
        Box::pin(async { Ok(true) })
    }
}

struct MockWorker {
    owned: HashMap<String, Blob>,
}

impl JmapWorkerPort for MockWorker {
    fn blob_owned<'a>(
        &'a self,
        ids: &'a [String],
        _user_id: i64,
    ) -> BoxFuture<'a, Result<HashMap<String, Blob>, ()>> {
        Box::pin(async move {
            let mut out = HashMap::new();
            for id in ids {
                if let Some(info) = self.owned.get(id) {
                    out.insert(
                        id.clone(),
                        Blob {
                            size: info.size,
                            content_type: info.content_type.clone(),
                        },
                    );
                }
            }
            Ok(out)
        })
    }

    fn owned_blob_hashes<'a>(
        &'a self,
        _user_id: i64,
        hashes: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<String>, StatementFailure>> {
        Box::pin(async move {
            Ok(hashes
                .iter()
                .filter(|h| self.owned.contains_key(*h))
                .cloned()
                .collect())
        })
    }

    fn submission_create<'a>(
        &'a self,
        _mailbox: i64,
        _actor: i64,
        _operation: [u8; 16],
        _create: Option<&'a str>,
        _processed_refs: Option<&'a str>,
        _is_encrypted: Option<&'a str>,
        _processed_sizes: &'a [ProcessedSize],
    ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>> {
        Box::pin(async { CommandOutcome::Committed("{}".into()) })
    }

    fn recall_source<'a>(
        &'a self,
        _actor_id: i64,
        _message_id: i64,
    ) -> BoxFuture<'a, Result<Option<RecallSource>, ()>> {
        Box::pin(async { Ok(None) })
    }

    fn recall_submission<'a>(
        &'a self,
        _operation: [u8; 16],
        _message_id: &'a str,
        _actor: i64,
        _mailbox: i64,
    ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>> {
        Box::pin(async {
            CommandOutcome::Committed("{\"type\":\"recalled\",\"recalled\":true}".into())
        })
    }

    fn enqueue_imip_outbound<'a>(
        &'a self,
        _message_id: &'a str,
        _from: &'a str,
        _recipients: &'a [String],
        _raw_ref: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }

    fn load_decrypt_keys<'a>(
        &'a self,
        _scope: JmapScope,
    ) -> BoxFuture<'a, Result<Vec<DecryptKeyPair>, ()>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn load_sign_candidates<'a>(
        &'a self,
        _scope: JmapScope,
    ) -> BoxFuture<'a, Result<Vec<SignCandidateRow>, String>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn canon_recipient_email<'a>(
        &'a self,
        _scope: JmapScope,
        raw: &'a str,
    ) -> BoxFuture<'a, String> {
        Box::pin(async move { raw.trim().to_ascii_lowercase() })
    }

    fn is_cert_revoked<'a>(
        &'a self,
        _scope: JmapScope,
        _fingerprint: &'a str,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async { false })
    }

    fn resolve_encrypt_cert_pems<'a>(
        &'a self,
        _scope: JmapScope,
        _email: &'a str,
    ) -> BoxFuture<'a, Vec<String>> {
        Box::pin(async { Vec::new() })
    }

    fn load_smime_draft<'a>(
        &'a self,
        _scope: JmapScope,
        _email_id: i64,
    ) -> BoxFuture<'a, Result<Option<SmimeDraftRow>, String>> {
        Box::pin(async { Ok(None) })
    }

    fn load_smime_attachments<'a>(
        &'a self,
        _scope: JmapScope,
        _email_id: i64,
        _received_at: std::time::SystemTime,
    ) -> BoxFuture<'a, Result<Vec<SmimeAttachmentRow>, String>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn load_smime_sender<'a>(
        &'a self,
        _scope: JmapScope,
        _email_id: i64,
    ) -> BoxFuture<'a, Result<Option<SmimeSenderRow>, String>> {
        Box::pin(async { Ok(None) })
    }

    fn domain_journaling_required<'a>(
        &'a self,
        _scope: JmapScope,
        _domain_id: i64,
    ) -> BoxFuture<'a, Result<bool, ()>> {
        Box::pin(async { Ok(false) })
    }

    fn domain_journal_cert<'a>(
        &'a self,
        _scope: JmapScope,
        _domain_id: i64,
    ) -> BoxFuture<'a, Result<Option<String>, ()>> {
        Box::pin(async { Ok(None) })
    }

    fn reactivate_blob_gc<'a>(
        &'a self,
        _sha256: &'a str,
    ) -> BoxFuture<'a, Result<(), StatementFailure>> {
        Box::pin(async { Ok(()) })
    }

    fn owned_message<'a>(
        &'a self,
        _user_id: i64,
        _message_id: i64,
    ) -> BoxFuture<'a, Result<Option<setjoin_jmap::messages::Owned>, ()>> {
        Box::pin(async { Ok(None) })
    }

    fn message_zip_source<'a>(
        &'a self,
        _user_id: i64,
        _message_id: i64,
    ) -> BoxFuture<'a, Result<setjoin_jmap::messages::ZipSource, ()>> {
        Box::pin(async { Err(()) })
    }

    fn message_unsubscribe_source<'a>(
        &'a self,
        _user_id: i64,
        _raw_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<(String, String)>, ()>> {
        Box::pin(async { Ok(None) })
    }

    fn download_allowed<'a>(
        &'a self,
        _tx: &'a TxFactory,
        _user: &'a UserPrincipal,
        _primary_mailbox: Option<i64>,
        _account: &'a str,
        _hash: &'a str,
    ) -> BoxFuture<'a, Result<bool, ()>> {
        Box::pin(async { Ok(false) })
    }

    fn family_worker_read<'a>(
        &'a self,
        _actor: i64,
        _kind: FamilyWorkerRead,
    ) -> BoxFuture<'a, Result<String, StatementFailure>> {
        Box::pin(async { Ok("{}".into()) })
    }

    fn family_worker_write<'a>(
        &'a self,
        _actor: i64,
        _operation: [u8; 16],
        _kind: FamilyWorkerWrite<'a>,
    ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>> {
        Box::pin(async { CommandOutcome::Committed("{}".into()) })
    }

    fn toggle_state<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Option<bool>> {
        Box::pin(async { Some(false) })
    }
}

#[tokio::test]
async fn blob_get_and_copy_use_injected_worker_port_and_enforce_not_found() {
    let mut owned = HashMap::new();
    owned.insert(
        "deadbeef".to_owned(),
        Blob {
            size: 42,
            content_type: "text/plain".to_owned(),
        },
    );
    let worker = MockWorker { owned };
    let scope = JmapScope {
        actor: ActorId::new(10).unwrap(),
        mailbox: Some(MailboxId::new(10).unwrap()),
    };

    let get_req = classify_blob(
        br#"{"using":["urn:ietf:params:jmap:blob"],"methodCalls":[["Blob/get",{"accountId":"10","ids":["deadbeef","missing"]},"c1"]]}"#,
    )
    .expect("Blob/get classified");
    let (method, json_text) = blob_response_call(&worker, scope, &get_req).await;
    assert_eq!(method, "Blob/get");
    let parsed: serde_json::Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(parsed["list"][0]["blobId"], "deadbeef");
    assert_eq!(parsed["list"][0]["size"], 42);
    assert_eq!(parsed["notFound"], serde_json::json!(["missing"]));

    let copy_req = classify_blob(
        br#"{"using":["urn:ietf:params:jmap:blob"],"methodCalls":[["Blob/copy",{"fromAccountId":"10","toAccountId":"20","ids":["deadbeef","missing"]},"c2"]]}"#,
    )
    .expect("Blob/copy classified");
    let (method, json_text) = blob_response_call(&worker, scope, &copy_req).await;
    assert_eq!(method, "Blob/copy");
    let parsed: serde_json::Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(parsed["list"][0]["blobId"], "deadbeef");
    assert_eq!(parsed["notCopied"][0]["id"], "missing");
    assert_eq!(parsed["notCopied"][0]["type"], "blobNotFound");
}

#[tokio::test]
async fn mock_object_store_promotes_and_cleans_up_staging_keys() {
    let store = MockStore::new();
    store
        .put("staging/op1", b"payload", "application/octet-stream")
        .await
        .unwrap();
    assert_eq!(store.head("staging/op1").await.unwrap(), Some(7));
    store.promote("staging/op1", "finalhash").await.unwrap();
    assert_eq!(store.get("finalhash").await.unwrap(), b"payload");
    assert_eq!(store.get_range("finalhash", 1, 3).await.unwrap(), b"ayl");
    store
        .delete_blob_checked("finalhash", store.default_http_timeout())
        .await
        .unwrap();
    assert_eq!(store.head("finalhash").await.unwrap(), None);
}

#[test]
fn messages_zip_and_presence_filters_preserve_boundaries() {
    assert_eq!(entry_name("."), "attachment");
    assert_eq!(entry_name(".."), "attachment");
    assert!(entries_allowed(MAX_ENTRIES));
    assert!(!entries_allowed(MAX_ENTRIES + 1));

    // Presence query ignores invalid %-escapes and semicolon pairs like Go URL.Query.
    assert_eq!(
        parse_user_ids_query("foo=1&userIds=bad%ZZ&bar=2;baz&userIds=10,20"),
        Ok(vec![("10".into(), 10), ("20".into(), 20)])
    );

    let mut online = HashMap::new();
    online.insert(10, true);
    online.insert(20, true);
    let admitted = [10i64].into_iter().collect();
    let out = filter_presence_map(
        vec![("10".into(), 10), ("20".into(), 20)],
        true,
        &admitted,
        |uid| *online.get(&uid).unwrap_or(&false),
    );
    assert_eq!(out["10"], serde_json::json!(true));
    assert_eq!(out["20"], serde_json::json!(false));
}
