//! Thin gateway adapter wiring `setjoin_jmap::http` + `sync_hub` + `Intercept` (#685).
pub mod sync_hub;

pub use setjoin_jmap::http::{
    account, batch, blob, changes, csrf, envelope, family, gates, get, hub, jwks, limit, list,
    mailbox_set, messages_zip, other, query, random, reply, seen, set, submission, token, transfer,
    ws_request, PRECHECK_TIMEOUT,
};

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use futures_util::Stream;
use hyper::header::HeaderMap;
use hyper::{Request, Response};
use serde_json::Value;
use setjoin_authz::clientip::ClientIdentity;
use setjoin_authz::policy_gate::{
    check_push_app_entitlement, GateAdmission, GateDenial, GateRequest, PolicyGate, ProtocolSurface,
};
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_authz::push::{authenticate_detailed, http_admission_allowed, revoked, PushAuthError};
use setjoin_authz::session_denylist::SessionDenylist;
use setjoin_authz::token::KeySource as AuthzKeySource;
use setjoin_authz::Authorized;
use setjoin_blobs::store::ObjectStore as _;
use setjoin_contracts::ids::{ActorId, OperationId};
use setjoin_jmap::blob::Blob;
use setjoin_jmap::messages::{Owned, ZipSource};
use setjoin_jmap::ports::{
    AdmissionScope, AttachOutcome, AttachResult, Body, BoxFuture, DecryptKeyPair, FamilyWorkerRead,
    FamilyWorkerWrite, JmapAdmissionPort, JmapObjectStore, JmapPresencePort, JmapPushPolicyGate,
    JmapScope, JmapSearchPort, JmapSyncConnection, JmapSyncHub, JmapSyncWakeups, JmapWorkerPort,
    PushAuthOutcome, RequestContext as DomainRequestContext, ScopeDenied, ScopeDescriptor,
    ScopeKind, ScopeRevocationEvent, SignCandidateRow, SmimeAttachmentRow, SmimeDraftRow,
    SmimeSenderRow, SplitSyncRegistration, SyncControlMessage, SyncWakeupFrame,
};
use setjoin_jmap::submission::{ProcessedSize, RecallSource};
use setjoin_pg::{AppPool, CommandOutcome, Rejection, Row, StatementFailure, Type, WorkerPool};
use tokio::sync::mpsc;

use self::token::KeySource;
use crate::routes::{BoxFuture as RouteBoxFuture, Intercept, RequestContext};

struct ReqwestStreamRead {
    stream: Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>,
    buf: Bytes,
}

impl tokio::io::AsyncRead for ReqwestStreamRead {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if !self.buf.is_empty() {
                let n = self.buf.len().min(out.remaining());
                out.put_slice(&self.buf[..n]);
                let _ = self.buf.split_to(n);
                return Poll::Ready(Ok(()));
            }
            match self.stream.as_mut().poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Ok(chunk))) => {
                    self.buf = chunk;
                }
                Poll::Ready(Some(Err(err))) => {
                    return Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::Other, err)));
                }
            }
        }
    }
}

struct GatewayJmapObjectStore(Arc<crate::recovery_worker::S3Store>);

impl JmapObjectStore for GatewayJmapObjectStore {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move { self.0.smtp_raw(key).await })
    }

    fn get_range<'a>(
        &'a self,
        key: &'a str,
        start: u64,
        end_inclusive: u64,
    ) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move {
            let len = end_inclusive.saturating_sub(start).saturating_add(1);
            self.0.read_range(key, start, len).await
        })
    }

    fn head<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<u64>, String>> {
        Box::pin(async move { self.0.stat_size(key).await })
    }

    fn stat_size<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<u64>, String>> {
        Box::pin(async move { self.0.stat_size(key).await })
    }

    fn read<'a>(
        &'a self,
        key: &'a str,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move { self.0.as_ref().read(key, max_bytes).await })
    }

    fn digest_object<'a>(
        &'a self,
        key: &'a str,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<(String, usize), String>> {
        Box::pin(async move {
            let (len, sha) = self.0.digest_object(key, max_bytes as u64).await?;
            Ok((sha, len as usize))
        })
    }

    fn stream_blob<'a>(
        &'a self,
        key: &'a str,
        len: u64,
        range: Option<(u64, u64)>,
    ) -> BoxFuture<'a, Result<Body, String>> {
        Box::pin(async move {
            self.0
                .stream_blob(key, len, range)
                .await
                .map_err(|_| "unavailable".to_owned())
        })
    }

    fn blob_object<'a>(
        &'a self,
        sha: &'a str,
    ) -> BoxFuture<'a, Result<Box<dyn tokio::io::AsyncRead + Unpin + Send>, String>> {
        Box::pin(async move {
            let resp = self.0.blob_object(sha).await?;
            let reader = ReqwestStreamRead {
                stream: Box::pin(resp.bytes_stream()),
                buf: Bytes::new(),
            };
            Ok(Box::new(reader) as Box<dyn tokio::io::AsyncRead + Unpin + Send>)
        })
    }

    fn put<'a>(
        &'a self,
        key: &'a str,
        body: &'a [u8],
        content_type: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move { self.0.as_ref().put(key, body, content_type).await })
    }

    fn put_file<'a>(
        &'a self,
        key: &'a str,
        path: &'a std::path::Path,
        size: u64,
        content_type: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.0
                .as_ref()
                .put_file(key, path, size, content_type)
                .await
        })
    }

    fn promote<'a>(
        &'a self,
        temp_key: &'a str,
        final_key: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move { self.0.promote(temp_key, final_key).await })
    }

    fn delete_blob_checked<'a>(
        &'a self,
        key: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<(), ()>> {
        Box::pin(async move {
            self.0
                .as_ref()
                .delete_blob_checked(key, timeout)
                .await
                .map(|_| ())
                .map_err(|_| ())
        })
    }

    fn blob_reference(&self, hash: &str) -> String {
        self.0.blob_reference(hash)
    }

    fn staging_prefix(&self) -> &'static str {
        setjoin_blobs::retention::BLOB_STAGING_PREFIX
    }

    fn default_http_timeout(&self) -> Duration {
        setjoin_blobs::store::DEFAULT_S3_HTTP_TIMEOUT
    }

    fn complete_promote_recover<'a>(
        &'a self,
        tx: &'a TxFactory,
        user: &'a UserPrincipal,
        work_item_id: i64,
        hash: &'a str,
        temp_key: &'a str,
        operation: [u8; 16],
    ) -> BoxFuture<'a, Result<bool, ()>> {
        Box::pin(async move {
            setjoin_blobs::complete_promote_recover(
                tx,
                user,
                work_item_id,
                hash,
                temp_key,
                operation,
            )
            .await
            .map_err(|_| ())
        })
    }
}

struct GatewayJmapPresencePort;

impl JmapPresencePort for GatewayJmapPresencePort {
    fn chat_entitled<'a>(
        &'a self,
        tx: &'a TxFactory,
        user_id: i64,
    ) -> BoxFuture<'a, Result<bool, ()>> {
        Box::pin(async move {
            let rows = tx
                .app_pool()
                .run_public_read_pipelined(
                    "SELECT check_user_app_entitlement($1,'chat')",
                    &[(&user_id, Type::INT8)],
                )
                .await
                .map_err(|_| ())?;
            Ok(rows.first().and_then(|row| row.try_get::<_, bool>(0).ok()) == Some(true))
        })
    }

    fn chat_co_member_ids<'a>(
        &'a self,
        tx: &'a TxFactory,
        user_id: i64,
        candidate_ids: &'a [i64],
    ) -> BoxFuture<'a, Result<Vec<i64>, ()>> {
        Box::pin(async move {
            let actor = ActorId::new(user_id).map_err(|_| ())?;
            let principal = tx
                .mint_capability_user(actor, "", "")
                .await
                .map_err(|_| ())?;
            let rows = tx
                .run_user_read_pipelined(
                    &principal,
                    "SELECT DISTINCT m2.user_id FROM chat_channel_members m1 JOIN chat_channel_members m2 ON m2.channel_id=m1.channel_id WHERE m1.user_id=$1 AND m2.user_id=ANY($2)",
                    &[(&user_id, Type::INT8), (&candidate_ids, Type::INT8_ARRAY)],
                )
                .await
                .map_err(|_| ())?;
            Ok(rows
                .iter()
                .filter_map(|r| r.try_get::<_, i64>(0).ok())
                .collect())
        })
    }

    fn feature_enabled<'a>(&'a self, tx: &'a TxFactory, key: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            tx.app_pool()
                .run_public_read_pipelined(
                    "SELECT coalesce((SELECT enabled FROM feature_toggles WHERE key=$1),false)",
                    &[(&key, Type::TEXT)],
                )
                .await
                .is_ok_and(|r| {
                    r.first().and_then(|row| row.try_get::<_, bool>(0).ok()) == Some(true)
                })
        })
    }
}

struct GatewayJmapSearchPort(Arc<crate::search_facade::GatewaySearchFacade>);

impl JmapSearchPort for GatewayJmapSearchPort {
    fn try_mail_query<'a>(
        &'a self,
        scope: JmapScope,
        filter: Option<&'a str>,
        sort: Option<&'a str>,
        position: i32,
        limit: i32,
    ) -> BoxFuture<'a, Option<String>> {
        Box::pin(async move {
            let mb = scope.mailbox?;
            let auth = setjoin_pg::MailboxAuthContext::from_authenticated_session(
                scope.actor,
                mb,
                setjoin_contracts::ids::Generation(1),
            );
            self.0
                .try_mail_query(&auth, filter, sort, position, limit)
                .await
        })
    }
}

struct GatewayPushPolicyGate<G: AuthzKeySource + 'static>(Arc<PolicyGate<G>>);

impl<G: AuthzKeySource + 'static> JmapPushPolicyGate for GatewayPushPolicyGate<G> {
    fn check_optional_guest_belt<'a>(
        &'a self,
        headers: &'a HeaderMap,
        method: &'a str,
        path: &'a str,
        surface: ProtocolSurface,
    ) -> BoxFuture<'a, Result<(), GateDenial>> {
        Box::pin(
            self.0
                .check_optional_guest_belt(headers, method, path, surface),
        )
    }

    fn admit<'a>(
        &'a self,
        req: &'a GateRequest<'a>,
    ) -> BoxFuture<'a, Result<GateAdmission, GateDenial>> {
        Box::pin(self.0.admit(req))
    }

    fn revalidate_push_session<'a>(
        &'a self,
        admission: &'a GateAdmission,
        subscribed_apps: &'a [&'a str],
        now_secs: i64,
    ) -> BoxFuture<'a, Result<(), GateDenial>> {
        Box::pin(
            self.0
                .revalidate_push_session(admission, subscribed_apps, now_secs),
        )
    }

    fn revalidate_push_frame<'a>(
        &'a self,
        admission: &'a GateAdmission,
    ) -> BoxFuture<'a, Result<(), GateDenial>> {
        Box::pin(self.0.revalidate_push_frame(admission))
    }
}

struct GatewaySyncWakeups(Arc<sync_hub::WakeupMailbox>);

impl JmapSyncWakeups for GatewaySyncWakeups {
    fn next_one(&self) -> BoxFuture<'_, SyncWakeupFrame> {
        Box::pin(async move {
            let w = self.0.next_one().await;
            SyncWakeupFrame {
                ws_frame: w.to_ws_frame(),
                sse_frame: w.to_sse_frame(),
            }
        })
    }
}

fn to_hub_kind(k: ScopeKind) -> sync_hub::ScopeKind {
    match k {
        ScopeKind::Mailbox => sync_hub::ScopeKind::Mailbox,
        ScopeKind::Space => sync_hub::ScopeKind::Space,
        ScopeKind::Channel => sync_hub::ScopeKind::Channel,
    }
}

fn from_hub_kind(k: sync_hub::ScopeKind) -> ScopeKind {
    match k {
        sync_hub::ScopeKind::Mailbox => ScopeKind::Mailbox,
        sync_hub::ScopeKind::Space => ScopeKind::Space,
        sync_hub::ScopeKind::Channel => ScopeKind::Channel,
    }
}

fn to_hub_desc(s: &ScopeDescriptor) -> sync_hub::ScopeDescriptor {
    sync_hub::ScopeDescriptor {
        kind: to_hub_kind(s.kind),
        raw_id: s.raw_id.clone(),
    }
}

fn from_hub_desc(s: sync_hub::ScopeDescriptor) -> ScopeDescriptor {
    ScopeDescriptor {
        kind: from_hub_kind(s.kind),
        raw_id: s.raw_id,
    }
}

struct GatewaySyncConnection {
    hub: Arc<sync_hub::SyncWakeupHub>,
    guard: sync_hub::HubConnectionGuard,
}

impl JmapSyncConnection for GatewaySyncConnection {
    fn connection_id(&self) -> u64 {
        self.guard.id
    }

    fn begin_attach_op(&self) -> u64 {
        self.hub.begin_attach_op(self.guard.id)
    }

    fn attach_guest_default_scopes(&self) -> BoxFuture<'_, AttachResult> {
        Box::pin(async move {
            let res = self.guard.attach_guest_default_scopes().await;
            AttachResult {
                attached: res.attached.into_iter().map(from_hub_desc).collect(),
                denied: res
                    .denied
                    .into_iter()
                    .map(|d| ScopeDenied {
                        scope_kind: from_hub_kind(d.scope_kind),
                        scope_id: d.scope_id,
                        reason: d.reason,
                    })
                    .collect(),
            }
        })
    }

    fn detach_scopes<'a>(
        &'a self,
        scopes: &'a [ScopeDescriptor],
    ) -> BoxFuture<'a, Vec<ScopeDescriptor>> {
        Box::pin(async move {
            let hub_scopes: Vec<_> = scopes.iter().map(to_hub_desc).collect();
            self.guard
                .detach_scopes(&hub_scopes)
                .into_iter()
                .map(from_hub_desc)
                .collect()
        })
    }

    fn attach_scopes_checked<'a>(
        &'a self,
        scopes: &'a [ScopeDescriptor],
        seq: u64,
        check_revoked: BoxFuture<'a, bool>,
    ) -> BoxFuture<'a, AttachOutcome> {
        Box::pin(async move {
            let hub_scopes: Vec<_> = scopes.iter().map(to_hub_desc).collect();
            let out = self
                .hub
                .attach_scopes_with_seq_checked(self.guard.id, &hub_scopes, seq, || check_revoked)
                .await;
            AttachOutcome {
                result: AttachResult {
                    attached: out.result.attached.into_iter().map(from_hub_desc).collect(),
                    denied: out
                        .result
                        .denied
                        .into_iter()
                        .map(|d| ScopeDenied {
                            scope_kind: from_hub_kind(d.scope_kind),
                            scope_id: d.scope_id,
                            reason: d.reason,
                        })
                        .collect(),
                },
                session_revoked: out.session_revoked,
            }
        })
    }
}

struct GatewaySyncHub(Arc<sync_hub::SyncWakeupHub>);

impl JmapSyncHub for GatewaySyncHub {
    fn register_connection(
        &self,
        user_id: i64,
        primary_mailbox: Option<i64>,
        is_guest: bool,
        on_restart: Arc<dyn Fn(&'static str) + Send + Sync>,
    ) -> SplitSyncRegistration {
        let (guard, mut raw_ctrl_rx, wakeups, ephemeral_rx) = self
            .0
            .register_connection(user_id, primary_mailbox, is_guest, on_restart)
            .split();
        let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Some(msg) = raw_ctrl_rx.recv().await {
                let mapped = match msg {
                    sync_hub::ControlMessage::ScopeRevoked(ev) => {
                        SyncControlMessage::ScopeRevoked(ScopeRevocationEvent {
                            scope_kind: from_hub_kind(ev.scope_kind),
                            scope_id: ev.scope_id,
                            reason: ev.reason,
                            subtree_anchor_id: ev.subtree_anchor_id,
                        })
                    }
                    sync_hub::ControlMessage::SessionRevoked => SyncControlMessage::SessionRevoked,
                    sync_hub::ControlMessage::OfflineWipe(p) => SyncControlMessage::OfflineWipe(p),
                    sync_hub::ControlMessage::Restart(r) => SyncControlMessage::Restart(r),
                };
                if ctrl_tx.send(mapped).is_err() {
                    break;
                }
            }
        });
        SplitSyncRegistration {
            conn: Arc::new(GatewaySyncConnection {
                hub: self.0.clone(),
                guard,
            }),
            control_rx: ctrl_rx,
            wakeups: Arc::new(GatewaySyncWakeups(wakeups)),
            ephemeral_rx,
        }
    }

    fn shutdown(&self) {
        self.0.shutdown();
    }
}

struct GatewayJmapWorkerPort {
    worker: WorkerPool,
}

impl GatewayJmapWorkerPort {
    async fn worker_read_contract(
        &self,
        contract: &'static setjoin_pg::SqlContract,
        values: &[&(dyn setjoin_pg::ToSql + Sync)],
    ) -> Result<Vec<Row>, StatementFailure> {
        let mut tx = self.worker.begin_repeatable_read_only().await?;
        let rows = tx.query_contract(contract, values).await;
        let _ = tx.rollback().await;
        rows
    }

    async fn worker_mailbox_read(
        &self,
        scope: JmapScope,
        sql: &'static str,
        params: &[setjoin_pg::Param<'_>],
    ) -> Result<Vec<Row>, StatementFailure> {
        self.worker
            .run_read_only_pipelined(Some(scope.actor), scope.mailbox, sql, params)
            .await
    }
}

fn canonicalize_addr(raw: &str) -> String {
    let s = raw.trim();
    let addr = if let (Some(l), Some(r)) = (s.rfind('<'), s.rfind('>')) {
        if r > l + 1 {
            &s[l + 1..r]
        } else {
            s
        }
    } else {
        s
    };
    addr.trim().to_ascii_lowercase()
}

fn extract_json_emails(val: &Value) -> Vec<String> {
    let Some(arr) = val.as_array() else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|v| v.get("email").and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn first_text(rows: &[Row]) -> Result<String, StatementFailure> {
    let failure = |message: &str| StatementFailure {
        sqlstate: None,
        message: message.to_owned(),
        hint: None,
    };
    let row = rows
        .first()
        .ok_or_else(|| failure("missing reducer result"))?;
    let value: Option<String> = row
        .try_get(0)
        .map_err(|_| failure("reducer result is not text"))?;
    Ok(value.unwrap_or_else(|| "null".to_owned()))
}

impl JmapWorkerPort for GatewayJmapWorkerPort {
    fn blob_owned<'a>(
        &'a self,
        ids: &'a [String],
        user_id: i64,
    ) -> BoxFuture<'a, Result<HashMap<String, Blob>, ()>> {
        Box::pin(async move {
            let rows = self
                .worker_read_contract(&setjoin_jmap::sql::BLOB_OWNED, &[&ids, &user_id])
                .await
                .map_err(|_| ())?;
            Ok(setjoin_jmap::blob::decode_owned(&rows)
                .into_iter()
                .collect())
        })
    }

    fn owned_blob_hashes<'a>(
        &'a self,
        user_id: i64,
        hashes: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<String>, StatementFailure>> {
        Box::pin(async move {
            let rows = self
                .worker_read_contract(
                    &setjoin_jmap::sql::EMAIL_SET_OWNED_BLOBS,
                    &[&hashes, &user_id],
                )
                .await?;
            Ok(setjoin_jmap::email_set::decode_owned_blob_set(&rows))
        })
    }

    fn recall_source<'a>(
        &'a self,
        actor_id: i64,
        message_id: i64,
    ) -> BoxFuture<'a, Result<Option<RecallSource>, ()>> {
        Box::pin(async move {
            let rows = self
                .worker_read_contract(
                    &setjoin_jmap::sql::SUBMISSION_RECALL_SOURCE,
                    &[&message_id, &actor_id],
                )
                .await
                .map_err(|_| ())?;
            setjoin_jmap::submission::decode_recall_source(&rows).map_err(|_| ())
        })
    }

    fn submission_create<'a>(
        &'a self,
        mailbox: i64,
        actor: i64,
        operation: [u8; 16],
        create: Option<&'a str>,
        processed_refs: Option<&'a str>,
        is_encrypted: Option<&'a str>,
        processed_sizes: &'a [ProcessedSize],
    ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>> {
        Box::pin(async move {
            let op = OperationId(operation);
            let mut tx = match self.worker.begin_read_write().await {
                Ok(tx) => tx,
                Err(e) => return CommandOutcome::RolledBack(Rejection::Statement(e)),
            };
            let body: Result<String, StatementFailure> = async {
                let res_text = if processed_sizes.is_empty() {
                    let rows = tx
                        .query_contract(
                            &setjoin_jmap::sql::SUBMISSION_SET,
                            &[&mailbox, &actor, &create, &processed_refs, &is_encrypted],
                        )
                        .await?;
                    setjoin_jmap::submission::decode_submission_result(&rows)?
                } else {
                    let _ = tx
                        .query_contract(&setjoin_jmap::sql::SUBMISSION_PRELOCK_USER, &[&mailbox])
                        .await?;
                    let _ = tx
                        .query_contract(&setjoin_jmap::sql::SUBMISSION_PRELOCK_MAILBOX, &[&mailbox])
                        .await?;
                    let mut orig_sizes: Vec<(String, i64, String, i64)> = Vec::new();
                    for item in processed_sizes {
                        let rows = tx
                            .query_contract(
                                &setjoin_jmap::sql::SUBMISSION_LOCK_DRAFT,
                                &[&item.email_id, &mailbox],
                            )
                            .await?;
                        if let Some((orig_ref, orig_size)) =
                            setjoin_jmap::submission::decode_draft_lock(&rows)?
                        {
                            tx.execute_contract(
                                &setjoin_jmap::sql::SUBMISSION_UPDATE_DRAFT_SIZE,
                                &[&item.size_bytes, &item.email_id, &mailbox],
                            )
                            .await?;
                            orig_sizes.push((
                                item.creation_id.clone(),
                                item.email_id,
                                orig_ref,
                                orig_size,
                            ));
                        }
                    }
                    let rows = tx
                        .query_contract(
                            &setjoin_jmap::sql::SUBMISSION_SET_WITH_NOT_CREATED,
                            &[&mailbox, &actor, &create, &processed_refs, &is_encrypted],
                        )
                        .await?;
                    let (res_text, not_created_keys) =
                        setjoin_jmap::submission::decode_submission_with_not_created(&rows)?;
                    for (cid, email_id, orig_ref, orig_size) in orig_sizes {
                        if not_created_keys.iter().any(|k| k == &cid) {
                            tx.execute_contract(
                                &setjoin_jmap::sql::SUBMISSION_RESTORE_DRAFT_SIZE,
                                &[&orig_size, &email_id, &mailbox, &orig_ref],
                            )
                            .await?;
                        }
                    }
                    res_text
                };
                tx.record_receipt(
                    op,
                    setjoin_pg::ReceiptCommand {
                        family: "jmap",
                        command: "submission.set",
                    },
                )
                .await?;
                Ok(res_text)
            }
            .await;
            match body {
                Ok(res_text) => match tx.commit().await {
                    Ok(()) => CommandOutcome::Committed(res_text),
                    Err(e) => {
                        if let Some(code) = e.sqlstate.as_deref() {
                            if setjoin_pg::commit_failure_observation(Some(code))
                                == setjoin_contracts::command::CommitObservation::RolledBack
                            {
                                return CommandOutcome::RolledBack(Rejection::CommitRefused(
                                    code.to_owned(),
                                ));
                            }
                        }
                        CommandOutcome::Unknown { operation: op }
                    }
                },
                Err(e) => {
                    let _ = tx.rollback().await;
                    CommandOutcome::RolledBack(Rejection::Statement(e))
                }
            }
        })
    }

    fn recall_submission<'a>(
        &'a self,
        operation: [u8; 16],
        message_id: &'a str,
        actor: i64,
        mailbox: i64,
    ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>> {
        Box::pin(async move {
            let op = OperationId(operation);
            let mut wtx = match self.worker.begin_read_write().await {
                Ok(tx) => tx,
                Err(e) => return CommandOutcome::RolledBack(Rejection::Statement(e)),
            };
            let op_hex = setjoin_pg::operation_hex(op);
            let body: Result<String, StatementFailure> = async {
                let rows = wtx
                    .query_contract(&setjoin_jmap::sql::SUBMISSION_RECALL, &[&message_id, &actor, &mailbox])
                    .await?;
                let raw = rows
                    .first()
                    .and_then(|r| r.try_get::<_, String>(0).ok())
                    .ok_or_else(|| StatementFailure {
                        hint: None,
                        sqlstate: None,
                        message: "recall reducer returned no row".into(),
                    })?;
                wtx.execute(
                    "INSERT INTO public.rust_operation_receipts(operation_id, family, command) VALUES ($1::text::uuid, $2, $3)",
                    &[
                        (&op_hex, Type::TEXT),
                        (&"jmap", Type::TEXT),
                        (&"email_submission.recall", Type::TEXT),
                    ],
                )
                .await?;
                Ok(raw)
            }
            .await;
            match body {
                Ok(raw) => match wtx.commit().await {
                    Ok(()) => CommandOutcome::Committed(raw),
                    Err(_) => CommandOutcome::Unknown { operation: op },
                },
                Err(e) => {
                    let _ = wtx.rollback().await;
                    CommandOutcome::RolledBack(Rejection::Statement(e))
                }
            }
        })
    }

    fn enqueue_imip_outbound<'a>(
        &'a self,
        message_id: &'a str,
        from: &'a str,
        recipients: &'a [String],
        raw_ref: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let mut tx = self
                .worker
                .begin_read_write()
                .await
                .map_err(|e| e.message)?;
            tx.execute(
                "INSERT INTO outbound_queue (message_id, from_addr, rcpt_addrs, raw_ref, status) VALUES ($1, $2, $3, $4, 'pending')",
                &[(&message_id, Type::TEXT), (&from, Type::TEXT), (&recipients, Type::TEXT_ARRAY), (&raw_ref, Type::TEXT)],
            )
            .await
            .map_err(|e| e.message)?;
            tx.commit().await.map_err(|e| e.message)
        })
    }

    fn load_decrypt_keys<'a>(
        &'a self,
        scope: JmapScope,
    ) -> BoxFuture<'a, Result<Vec<DecryptKeyPair>, ()>> {
        Box::pin(async move {
            let uid = scope.actor.get();
            let rows = self
                .worker_mailbox_read(
                    scope,
                    "SELECT cert_pem, pgp_sym_decrypt(private_key_enc::bytea, current_setting('app.encryption_key')) FROM user_smime_certs WHERE user_id = $1 AND private_key_enc IS NOT NULL ORDER BY is_default DESC, created_at DESC",
                    &[(&uid, Type::INT8)],
                )
                .await
                .map_err(|_| ())?;
            let mut out = Vec::with_capacity(rows.len());
            for r in rows {
                let cert_pem: String = r.try_get(0).map_err(|_| ())?;
                let key_pem: String = r.try_get(1).map_err(|_| ())?;
                out.push(DecryptKeyPair { cert_pem, key_pem });
            }
            Ok(out)
        })
    }

    fn load_sign_candidates<'a>(
        &'a self,
        scope: JmapScope,
    ) -> BoxFuture<'a, Result<Vec<SignCandidateRow>, String>> {
        Box::pin(async move {
            let uid = scope.actor.get();
            let rows = self
                .worker_mailbox_read(
                    scope,
                    "SELECT cert_pem, pgp_sym_decrypt(private_key_enc::bytea, current_setting('app.encryption_key')), is_default FROM user_smime_certs WHERE user_id = $1 AND private_key_enc IS NOT NULL AND (expires_at IS NULL OR expires_at > now()) ORDER BY is_default DESC, created_at DESC",
                    &[(&uid, Type::INT8)],
                )
                .await
                .map_err(|e| e.message)?;
            Ok(rows
                .into_iter()
                .map(|r| SignCandidateRow {
                    cert_pem: r.get(0),
                    key_pem: r.get(1),
                    is_default: r.get(2),
                })
                .collect())
        })
    }

    fn canon_recipient_email<'a>(
        &'a self,
        scope: JmapScope,
        raw: &'a str,
    ) -> BoxFuture<'a, String> {
        Box::pin(async move {
            let c = canonicalize_addr(raw);
            if c.is_empty() {
                return c;
            }
            if let Ok(rows) = self
                .worker_mailbox_read(
                    scope,
                    "SELECT a2.email FROM aliases a1 JOIN aliases a2 ON a2.mailbox_id = a1.mailbox_id AND a2.is_primary = TRUE WHERE a1.email = $1 LIMIT 1",
                    &[(&c, Type::TEXT)],
                )
                .await
            {
                if let Some(row) = rows.first() {
                    let cp = canonicalize_addr(row.get::<_, &str>(0));
                    if !cp.is_empty() { return cp; }
                }
            }
            c
        })
    }

    fn is_cert_revoked<'a>(
        &'a self,
        scope: JmapScope,
        fingerprint: &'a str,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            self.worker_mailbox_read(
                scope,
                "SELECT EXISTS(SELECT 1 FROM smime_revocation_blocklist WHERE fingerprint = $1) OR EXISTS(SELECT 1 FROM smime_cert_revocations WHERE fingerprint = $1)",
                &[(&fingerprint, Type::TEXT)],
            )
            .await
            .is_ok_and(|r| r.first().and_then(|row| row.try_get::<_, bool>(0).ok()) == Some(true))
        })
    }

    fn resolve_encrypt_cert_pems<'a>(
        &'a self,
        scope: JmapScope,
        email: &'a str,
    ) -> BoxFuture<'a, Vec<String>> {
        Box::pin(async move {
            let uid = scope.actor.get();
            let mut pems = Vec::new();
            if let Ok(rows) = self
                .worker_mailbox_read(
                    scope,
                    "SELECT sc.cert_pem FROM user_smime_certs sc JOIN users u ON u.id = sc.user_id WHERE lower(u.email) = $1 ORDER BY sc.is_default DESC, sc.created_at DESC",
                    &[(&email, Type::TEXT)],
                )
                .await
            {
                for r in rows {
                    if let Ok(pem) = r.try_get::<_, String>(0) { pems.push(pem); }
                }
            }
            if let Ok(rows) = self
                .worker_mailbox_read(
                    scope,
                    "SELECT cert_pem FROM recipient_smime_certs WHERE owner_user_id = $1 AND email = $2 ORDER BY last_seen DESC",
                    &[(&uid, Type::INT8), (&email, Type::TEXT)],
                )
                .await
            {
                for r in rows {
                    if let Ok(pem) = r.try_get::<_, String>(0) { pems.push(pem); }
                }
            }
            pems
        })
    }

    fn load_smime_draft<'a>(
        &'a self,
        scope: JmapScope,
        email_id: i64,
    ) -> BoxFuture<'a, Result<Option<SmimeDraftRow>, String>> {
        Box::pin(async move {
            let mb = scope.mailbox.map_or(0, |m| m.get());
            let rows = self
                .worker_mailbox_read(
                    scope,
                    "SELECT COALESCE(from_addr, ''), COALESCE(raw_ref, ''), received_at, COALESCE(has_attachments, FALSE) FROM messages WHERE id = $1 AND mailbox_id = $2",
                    &[(&email_id, Type::INT8), (&mb, Type::INT8)],
                )
                .await
                .map_err(|e| e.message)?;
            Ok(rows.first().map(|r| SmimeDraftRow {
                from_addr: r.get(0),
                raw_ref: r.get(1),
                received_at: r.get(2),
                has_attachments: r.get(3),
            }))
        })
    }

    fn load_smime_attachments<'a>(
        &'a self,
        scope: JmapScope,
        email_id: i64,
        received_at: SystemTime,
    ) -> BoxFuture<'a, Result<Vec<SmimeAttachmentRow>, String>> {
        Box::pin(async move {
            let mb = scope.mailbox.map_or(0, |m| m.get());
            let rows = self
                .worker_mailbox_read(
                    scope,
                    "SELECT ma.blob_sha256, COALESCE(ma.filename, 'attachment'), COALESCE(ma.content_type, 'application/octet-stream'), COALESCE(ma.disposition, 'attachment'), COALESCE(ma.content_id, '') FROM message_attachments ma JOIN messages m ON m.id = ma.message_id AND m.received_at = ma.received_at WHERE ma.message_id = $1 AND ma.received_at = $2 AND m.mailbox_id = $3 ORDER BY ma.id",
                    &[(&email_id, Type::INT8), (&received_at, Type::TIMESTAMPTZ), (&mb, Type::INT8)],
                )
                .await
                .map_err(|e| e.message)?;
            Ok(rows
                .into_iter()
                .map(|r| SmimeAttachmentRow {
                    blob_sha256: r.get(0),
                    filename: r.get(1),
                    content_type: r.get(2),
                    disposition: r.get(3),
                    content_id: r.get(4),
                })
                .collect())
        })
    }

    fn load_smime_sender<'a>(
        &'a self,
        scope: JmapScope,
        email_id: i64,
    ) -> BoxFuture<'a, Result<Option<SmimeSenderRow>, String>> {
        Box::pin(async move {
            let mb = scope.mailbox.map_or(0, |m| m.get());
            let rows = self
                .worker_mailbox_read(
                    scope,
                    "SELECT COALESCE(m.from_addr, ''), mb.domain_id, COALESCE(m.to_addrs, '[]'::jsonb)::text, COALESCE(m.cc_addrs, '[]'::jsonb)::text, COALESCE(m.bcc_addrs, '[]'::jsonb)::text FROM messages m JOIN mailboxes mb ON mb.id = m.mailbox_id WHERE m.id = $1 AND m.mailbox_id = $2",
                    &[(&email_id, Type::INT8), (&mb, Type::INT8)],
                )
                .await
                .map_err(|e| e.message)?;
            let Some(row) = rows.first() else {
                return Ok(None);
            };
            let from_addr: String = row.get(0);
            let domain_id: i64 = row.get(1);
            let mut recipients = Vec::new();
            for col in [2usize, 3, 4] {
                let raw: String = row.get(col);
                if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                    recipients.extend(extract_json_emails(&v));
                }
            }
            Ok(Some(SmimeSenderRow {
                from_addr,
                domain_id,
                recipients,
            }))
        })
    }

    fn domain_journaling_required<'a>(
        &'a self,
        scope: JmapScope,
        domain_id: i64,
    ) -> BoxFuture<'a, Result<bool, ()>> {
        Box::pin(async move {
            let rows = self
                .worker_mailbox_read(
                    scope,
                    "SELECT journaling_required_for_domain($1)",
                    &[(&domain_id, Type::INT8)],
                )
                .await
                .map_err(|_| ())?;
            Ok(rows
                .first()
                .is_some_and(|r| r.try_get::<_, bool>(0).unwrap_or(false)))
        })
    }

    fn domain_journal_cert<'a>(
        &'a self,
        scope: JmapScope,
        domain_id: i64,
    ) -> BoxFuture<'a, Result<Option<String>, ()>> {
        Box::pin(async move {
            let rows = self
                .worker_mailbox_read(
                    scope,
                    "SELECT COALESCE(journal_cert_pem_for_domain($1), '')",
                    &[(&domain_id, Type::INT8)],
                )
                .await
                .map_err(|_| ())?;
            let pem: String = rows
                .first()
                .and_then(|r| r.try_get::<_, String>(0).ok())
                .unwrap_or_default();
            Ok((!pem.is_empty()).then_some(pem))
        })
    }

    fn reactivate_blob_gc<'a>(
        &'a self,
        sha256: &'a str,
    ) -> BoxFuture<'a, Result<(), StatementFailure>> {
        Box::pin(async move {
            let mut tx = self.worker.begin_read_write().await?;
            if let Err(e) = tx
                .execute(
                    "SELECT public.blob_gc_reactivate($1)",
                    &[(&sha256, Type::TEXT)],
                )
                .await
            {
                let _ = tx.rollback().await;
                return Err(e);
            }
            tx.commit().await
        })
    }

    fn owned_message<'a>(
        &'a self,
        user_id: i64,
        message_id: i64,
    ) -> BoxFuture<'a, Result<Option<Owned>, ()>> {
        Box::pin(async move {
            let rows = self
                .worker_read_contract(
                    &setjoin_jmap::sql::MESSAGES_OWNED_MESSAGE,
                    &[&message_id, &user_id],
                )
                .await
                .map_err(|_| ())?;
            setjoin_jmap::messages::decode_owned_message(&rows).map_err(|_| ())
        })
    }

    fn message_zip_source<'a>(
        &'a self,
        user_id: i64,
        message_id: i64,
    ) -> BoxFuture<'a, Result<ZipSource, ()>> {
        Box::pin(async move {
            let rows = self
                .worker_read_contract(
                    &setjoin_jmap::sql::MESSAGES_ZIP_SOURCE,
                    &[&message_id, &user_id],
                )
                .await
                .map_err(|_| ())?;
            setjoin_jmap::messages::decode_zip_source(&rows).map_err(|_| ())
        })
    }

    fn message_unsubscribe_source<'a>(
        &'a self,
        user_id: i64,
        raw_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<(String, String)>, ()>> {
        Box::pin(async move {
            let rows = self
                .worker_read_contract(
                    &setjoin_jmap::sql::MESSAGES_UNSUBSCRIBE_SOURCE,
                    &[&raw_id, &user_id],
                )
                .await
                .map_err(|_| ())?;
            setjoin_jmap::messages::decode_unsubscribe_source(&rows).map_err(|_| ())
        })
    }

    fn download_allowed<'a>(
        &'a self,
        tx_factory: &'a TxFactory,
        user: &'a UserPrincipal,
        primary_mailbox: Option<i64>,
        account: &'a str,
        hash: &'a str,
    ) -> BoxFuture<'a, Result<bool, ()>> {
        Box::pin(async move {
            let delegated = if let Some(acct) = account
                .parse::<i64>()
                .ok()
                .filter(|n| *n > 0 && primary_mailbox.is_none_or(|m| m != *n))
            {
                if setjoin_jmap::http_blob::account_read(tx_factory, user, primary_mailbox, acct)
                    .await
                    .unwrap_or(false)
                {
                    acct
                } else {
                    0
                }
            } else {
                0
            };
            let uid = user.user().get();
            let rows = self
                .worker_read_contract(
                    &setjoin_jmap::sql::HTTP_BLOB_DOWNLOAD_ALLOWED,
                    &[&hash, &uid, &delegated],
                )
                .await
                .map_err(|_| ())?;
            Ok(setjoin_jmap::http_blob::decode_download_allowed(&rows))
        })
    }

    fn family_worker_read<'a>(
        &'a self,
        actor: i64,
        kind: FamilyWorkerRead,
    ) -> BoxFuture<'a, Result<String, StatementFailure>> {
        Box::pin(async move {
            let actor_id = ActorId::new(actor).map_err(|_| StatementFailure {
                sqlstate: None,
                hint: None,
                message: "invalid actor id".into(),
            })?;
            const CAL_DELEGATES: &str = "SELECT coalesce(jsonb_agg(jsonb_build_object('email',x.email,'name',x.name,'permission',x.permission) ORDER BY x.name),'[]'::jsonb)::text FROM (SELECT mb.email::text AS email, COALESCE(u.display_name, mb.email)::text AS name, d.permission FROM mailbox_delegates d JOIN mailboxes mb ON mb.id = d.mailbox_id LEFT JOIN users u ON u.id = mb.user_id WHERE d.user_id = $1 AND d.permission IN ('full_access','manage_calendar')) x";
            let rows = match kind {
                FamilyWorkerRead::TaskListGet => {
                    self.worker
                        .run_read_only_pipelined(
                            Some(actor_id),
                            None,
                            "SELECT task_list_get($1)::text",
                            &[(&actor, Type::INT8)],
                        )
                        .await?
                }
                FamilyWorkerRead::TaskListTasks { list } => {
                    self.worker
                        .run_read_only_pipelined(
                            Some(actor_id),
                            None,
                            "SELECT task_list_tasks($1,$2)::text",
                            &[(&actor, Type::INT8), (&list, Type::INT8)],
                        )
                        .await?
                }
                FamilyWorkerRead::TaskListRoster { list } => {
                    self.worker
                        .run_read_only_pipelined(
                            Some(actor_id),
                            None,
                            "SELECT task_list_get_roster($1,$2)::text",
                            &[(&actor, Type::INT8), (&list, Type::INT8)],
                        )
                        .await?
                }
                FamilyWorkerRead::TasksAssignedToMe => {
                    self.worker
                        .run_read_only_pipelined(
                            Some(actor_id),
                            None,
                            "SELECT tasks_assigned_to_me($1)::text",
                            &[(&actor, Type::INT8)],
                        )
                        .await?
                }
                FamilyWorkerRead::CalendarDelegates => {
                    self.worker
                        .run_read_only_pipelined(
                            Some(actor_id),
                            None,
                            CAL_DELEGATES,
                            &[(&actor, Type::INT8)],
                        )
                        .await?
                }
            };
            first_text(&rows)
        })
    }

    fn family_worker_write<'a>(
        &'a self,
        actor: i64,
        operation: [u8; 16],
        kind: FamilyWorkerWrite<'a>,
    ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>> {
        Box::pin(async move {
            let Ok(actor_id) = ActorId::new(actor) else {
                return CommandOutcome::RolledBack(Rejection::Statement(StatementFailure {
                    sqlstate: None,
                    hint: None,
                    message: "invalid actor id".into(),
                }));
            };
            let op = OperationId(operation);
            let deadline = Instant::now() + Duration::from_secs(30);
            let decode = |rows: &[Row]| first_text(rows);
            match kind {
                FamilyWorkerWrite::TaskListCreate { name, color } => {
                    self.worker.run_user_write(actor_id, op, deadline, "SELECT task_list_create($1,$2,$3)::text", &[(&actor, Type::INT8), (&name, Type::TEXT), (&color, Type::TEXT)], decode).await
                }
                FamilyWorkerWrite::TaskListUpdate { list, patch } => {
                    self.worker.run_user_write(actor_id, op, deadline, "SELECT task_list_update($1,$2,$3::text::jsonb)::text", &[(&actor, Type::INT8), (&list, Type::INT8), (&patch, Type::TEXT)], decode).await
                }
                FamilyWorkerWrite::TaskListDelete { list } => {
                    self.worker.run_user_write(actor_id, op, deadline, "SELECT task_list_delete($1,$2)::text", &[(&actor, Type::INT8), (&list, Type::INT8)], decode).await
                }
                FamilyWorkerWrite::TaskListAddMember { list, email } => {
                    self.worker.run_user_write(actor_id, op, deadline, "SELECT task_list_add_member($1,$2,$3)::text", &[(&actor, Type::INT8), (&list, Type::INT8), (&email, Type::TEXT)], decode).await
                }
                FamilyWorkerWrite::TaskListRemoveMember { list, member } => {
                    self.worker.run_user_write(actor_id, op, deadline, "SELECT task_list_remove_member($1,$2,$3)::text", &[(&actor, Type::INT8), (&list, Type::INT8), (&member, Type::INT8)], decode).await
                }
                FamilyWorkerWrite::TaskListTaskSet { list, creates, updates, destroys } => {
                    self.worker.run_user_write(actor_id, op, deadline, "SELECT task_list_task_set($1,$2,$3::text::jsonb,$4::text::jsonb,$5::text::jsonb)::text", &[(&actor, Type::INT8), (&list, Type::INT8), (&creates, Type::TEXT), (&updates, Type::TEXT), (&destroys, Type::TEXT)], decode).await
                }
                FamilyWorkerWrite::TaskAssigneeSetStatus { task, status } => {
                    self.worker.run_user_write(actor_id, op, deadline, "SELECT task_assignee_set_status($1,$2,$3)::text", &[(&actor, Type::INT8), (&task, Type::INT8), (&status, Type::TEXT)], decode).await
                }
            }
        })
    }

    fn toggle_state<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Option<bool>> {
        Box::pin(async move {
            let rows = tokio::time::timeout(
                PRECHECK_TIMEOUT,
                self.worker.run_read_only_pipelined(
                    None,
                    None,
                    "SELECT s.mode::text, ft.enabled FROM feature_toggle_registry_state s LEFT JOIN feature_toggles ft ON ft.key = $1 WHERE s.singleton",
                    &[(&key, Type::TEXT)],
                ),
            )
            .await
            .ok()?
            .ok()?;
            let row = rows.first()?;
            matches!(
                row.get::<_, Option<String>>(0).as_deref(),
                Some("observe" | "enforce")
            )
            .then(|| row.get::<_, Option<bool>>(1) == Some(true))
        })
    }
}

struct GatewayKeyAdapter<K: KeySource + 'static>(Arc<JmapCommands<K>>);

impl<K: KeySource + 'static> KeySource for GatewayKeyAdapter<K> {
    fn legacy_keys(&self) -> Option<&setjoin_authz::legacy_jwt::LegacyKeys> {
        self.0.keys.legacy_keys()
    }
    fn key(
        &self,
        kid: &str,
    ) -> impl std::future::Future<Output = Option<token::VerifyingKey>> + Send {
        self.0.keys.key(kid)
    }
}

struct GatewayJmapAdmissionPort<K: KeySource + 'static> {
    commands: Arc<JmapCommands<K>>,
    direct_dsn: String,
    lazy_sync_hub: Arc<std::sync::Mutex<Option<Arc<sync_hub::SyncWakeupHub>>>>,
    devices: Arc<setjoin_authz::device_cache::DeviceCache>,
    worker: Option<WorkerPool>,
}

impl<K: KeySource + 'static> JmapAdmissionPort for GatewayJmapAdmissionPort<K> {
    fn admit_http<'a>(
        &'a self,
        req: Request<Body>,
        ctx: &'a DomainRequestContext,
        scope: AdmissionScope,
    ) -> BoxFuture<'a, Result<(Request<Body>, Authorized), Response<Body>>> {
        Box::pin(async move {
            let route_ctx = RequestContext {
                identity: ctx.identity.clone(),
            };
            let deny_scope = match scope {
                AdmissionScope::Member => crate::deny::Scope::Member,
                AdmissionScope::User => crate::deny::Scope::User,
            };
            if let Some(admission) = req.extensions().get::<GateAdmission>().cloned() {
                if deny_scope == crate::deny::Scope::Member && admission.is_guest() {
                    return Err(crate::deny::native(
                        crate::deny::Refusal::Guest,
                        req.headers(),
                        &route_ctx,
                    ));
                }
                let authorized = match admission.to_authorized(&self.commands.exec, false).await {
                    Ok(auth) => auth,
                    Err(_) => {
                        return Err(crate::http_gate::problem(
                            req.headers(),
                            &ctx.identity,
                            503,
                            "service unavailable",
                        ))
                    }
                };
                return Ok((req, authorized));
            }
            let authorized = match crate::deny::admit(
                &self.commands.exec,
                &self.commands.keys,
                &self.commands.issuer,
                &req,
                deny_scope,
            )
            .await
            {
                Ok(auth) => auth,
                Err(refusal) => return Err(crate::deny::answer(refusal, req, &route_ctx).await),
            };
            if let Some(denylist) = &self.commands.denylist {
                let Ok(issued) = jiff::Timestamp::from_second(authorized.issued_at()) else {
                    return Err(crate::http_gate::problem(
                        req.headers(),
                        &ctx.identity,
                        503,
                        "service unavailable",
                    ));
                };
                if denylist.is_revoked(
                    authorized.context().user_id(),
                    authorized.token_id(),
                    authorized.token_family(),
                    issued,
                ) {
                    return Err(crate::deny::native_or_unauthorized(
                        crate::deny::Refusal::Revoked,
                        req.headers(),
                        &route_ctx,
                    ));
                }
            }
            Ok((req, authorized))
        })
    }

    fn gate_problem(
        &self,
        headers: &HeaderMap,
        identity: &ClientIdentity,
        status: u16,
        detail: &str,
    ) -> Response<Body> {
        crate::http_gate::problem(headers, identity, status, detail)
    }

    fn unauthorized(&self, headers: &HeaderMap, ctx: &DomainRequestContext) -> Response<Body> {
        let route_ctx = RequestContext {
            identity: ctx.identity.clone(),
        };
        crate::deny::unauthorized(headers, &route_ctx)
    }

    fn check_push_app_entitlement<'a>(
        &'a self,
        user_id: i64,
        is_guest: bool,
        app: &'a str,
    ) -> BoxFuture<'a, Result<bool, ()>> {
        Box::pin(async move {
            check_push_app_entitlement(self.commands.tx_factory.app_pool(), user_id, is_guest, app)
                .await
                .map_err(|_| ())
        })
    }

    fn record_continuity_signer_missing(&self) {
        crate::metrics::CONTINUITY_SIGNER_MISSING.store(1, std::sync::atomic::Ordering::Relaxed);
    }

    fn safe_http_client(&self, timeout: Duration) -> reqwest::Client {
        crate::webhook::safe_http_client(timeout)
    }

    fn push_http_admission_allowed<'a>(&'a self) -> BoxFuture<'a, bool> {
        Box::pin(http_admission_allowed(&self.commands.exec))
    }

    fn push_authenticate_and_check_revoked<'a>(
        &'a self,
        token: &'a str,
    ) -> BoxFuture<'a, PushAuthOutcome> {
        Box::pin(async move {
            let identity = match authenticate_detailed(
                &self.commands.exec,
                &self.commands.keys,
                &self.commands.issuer,
                token,
            )
            .await
            {
                Ok(id) => id,
                Err(PushAuthError::GuestUnavailable) => return PushAuthOutcome::Unavailable,
                Err(PushAuthError::GuestInactive) => return PushAuthOutcome::RevokedOrInactive,
                Err(PushAuthError::Invalid) => return PushAuthOutcome::Invalid,
            };
            if revoked(&self.commands.exec, &identity).await {
                PushAuthOutcome::RevokedOrInactive
            } else {
                PushAuthOutcome::Admitted(identity)
            }
        })
    }

    fn default_push_policy_gate(&self) -> Arc<dyn JmapPushPolicyGate> {
        let mut gate = PolicyGate::from_tx_factory(
            self.commands.tx_factory.clone(),
            Arc::new(GatewayKeyAdapter(self.commands.clone())),
            self.commands.issuer.clone(),
        )
        .with_guest_allowlist(Arc::new(crate::http_gate::GatewayGuestAllowlist))
        .with_device_revocation(self.devices.clone().into_revocation_view(
            self.commands.exec.clone(),
            self.worker.as_ref().map(|w| w.admin_pool()),
        ));
        if let Some(denylist) = &self.commands.denylist {
            gate = gate.with_denylist(Arc::new(crate::http_gate::WorkersDenylistView(
                denylist.clone(),
            )));
        }
        Arc::new(GatewayPushPolicyGate(Arc::new(gate)))
    }

    fn resolve_lazy_sync_hub(&self) -> Option<Arc<dyn JmapSyncHub>> {
        if self.direct_dsn.trim().is_empty() {
            return None;
        }
        let mut guard = self
            .lazy_sync_hub
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = guard.as_ref() {
            return Some(Arc::new(GatewaySyncHub(existing.clone())));
        }
        let created = sync_hub::SyncWakeupHub::from_direct_dsn(
            &self.direct_dsn,
            self.commands.tx_factory.clone(),
            self.commands.worker.clone(),
        )?;
        *guard = Some(created.clone());
        Some(Arc::new(GatewaySyncHub(created)))
    }

    fn toggle_state<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Option<bool>> {
        Box::pin(async move {
            let rows = tokio::time::timeout(
                PRECHECK_TIMEOUT,
                self.commands.tx_factory.app_pool().run_autocommit_query(
                    "SELECT s.mode::text, ft.enabled FROM feature_toggle_registry_state s LEFT JOIN feature_toggles ft ON ft.key = $1 WHERE s.singleton",
                    &[(&key, Type::TEXT)],
                ),
            )
            .await
            .ok()?
            .ok()?;
            let row = rows.first()?;
            matches!(
                row.get::<_, Option<String>>(0).as_deref(),
                Some("observe" | "enforce")
            )
            .then(|| row.get::<_, Option<bool>>(1) == Some(true))
        })
    }

    fn command_authorization<'a>(
        &'a self,
        identity: &'a setjoin_authz::push::PushIdentity,
    ) -> BoxFuture<'a, Option<Authorized>> {
        Box::pin(identity.command_authorization(&self.commands.exec))
    }
}

pub struct JmapServices {
    pub worker: WorkerPool,
    pub store: Option<Arc<crate::recovery_worker::S3Store>>,
    pub continuity_boot: Option<String>,
    pub continuity_signer: Option<Arc<family::ContinuitySigner>>,
    pub attachment_signer: Option<Arc<transfer::Signer>>,
    pub grace: i32,
    pub quota: i64,
    pub hostname: String,
    pub max_upload: i64,
    pub decrypt_limiter: Option<Arc<limit::Limiter>>,
    pub encrypt_algorithm: setjoin_smtp::smime::EncryptAlgorithm,
    pub search_facade: Option<Arc<crate::search_facade::GatewaySearchFacade>>,
}

impl JmapServices {
    pub fn new(worker: WorkerPool, hostname: String, max_upload: i64) -> Self {
        Self {
            worker,
            hostname,
            max_upload,
            store: None,
            continuity_boot: None,
            continuity_signer: None,
            attachment_signer: None,
            grace: 1440,
            quota: 0,
            decrypt_limiter: Some(Arc::new(limit::Limiter::new(120, 60))),
            encrypt_algorithm: setjoin_smtp::smime::EncryptAlgorithm::from_env(),
            search_facade: None,
        }
    }

    pub fn with_search_facade(
        mut self,
        facade: Arc<crate::search_facade::GatewaySearchFacade>,
    ) -> Self {
        self.search_facade = Some(facade);
        self
    }

    pub fn from_env(worker: WorkerPool) -> Self {
        let mut services = Self::new(
            worker,
            std::env::var("HOSTNAME").unwrap_or_else(|_| "localhost".into()),
            std::env::var("MAX_UPLOAD_SIZE")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(52428800),
        );
        services.attachment_signer = transfer::Signer::from_env().map(Arc::new);
        match setjoin_jmap::http::recovery::continuity_from_env() {
            Some((boot, signer)) => {
                services.continuity_boot = Some(boot);
                services.continuity_signer = Some(Arc::new(signer));
            }
            None => {
                eprintln!(
                    "setjoin-gateway: continuity signing key unavailable; Continuity/* disabled"
                );
                crate::metrics::CONTINUITY_SIGNER_MISSING
                    .store(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        services.store = crate::recovery_worker::S3Store::from_env()
            .ok()
            .map(Arc::new);
        services.grace = std::env::var("BLOB_RECLAIM_GRACE_MINUTES")
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|v| *v > 0)
            .unwrap_or(1440);
        services.quota = std::env::var("BLOB_USER_QUOTA_BYTES")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        services
    }

    pub(crate) fn to_domain(&self) -> Arc<setjoin_jmap::http::JmapServices> {
        Arc::new(setjoin_jmap::http::JmapServices {
            worker: Arc::new(GatewayJmapWorkerPort {
                worker: self.worker.clone(),
            }),
            store: self
                .store
                .clone()
                .map(|s| Arc::new(GatewayJmapObjectStore(s)) as Arc<dyn JmapObjectStore>),
            continuity_boot: self.continuity_boot.clone(),
            continuity_signer: self.continuity_signer.clone(),
            attachment_signer: self.attachment_signer.clone(),
            grace: self.grace,
            quota: self.quota,
            hostname: self.hostname.clone(),
            max_upload: self.max_upload,
            decrypt_limiter: self.decrypt_limiter.clone(),
            encrypt_algorithm: self.encrypt_algorithm.clone(),
            search_facade: self
                .search_facade
                .clone()
                .map(|f| Arc::new(GatewayJmapSearchPort(f)) as Arc<dyn JmapSearchPort>),
        })
    }
}

pub struct JmapCommands<K: KeySource = jwks::Jwks> {
    pub services: Option<Arc<JmapServices>>,
    pub exec: AppPool,
    pub worker: Option<WorkerPool>,
    pub keys: K,
    pub issuer: String,
    pub denylist: Option<Arc<SessionDenylist>>,
    pub tx_factory: TxFactory,
}

fn to_domain_commands<K: KeySource + 'static>(
    commands: &Arc<JmapCommands<K>>,
    direct_dsn: String,
    lazy_sync_hub: Arc<std::sync::Mutex<Option<Arc<sync_hub::SyncWakeupHub>>>>,
    devices: Arc<setjoin_authz::device_cache::DeviceCache>,
    worker_override: Option<WorkerPool>,
) -> Arc<setjoin_jmap::http::JmapCommands<GatewayKeyAdapter<K>>> {
    let worker_pool = worker_override.or_else(|| commands.worker.clone());
    Arc::new(setjoin_jmap::http::JmapCommands {
        services: commands.services.as_ref().map(|s| s.to_domain()),
        worker: commands.worker.as_ref().map(|w| {
            Arc::new(GatewayJmapWorkerPort { worker: w.clone() }) as Arc<dyn JmapWorkerPort>
        }),
        presence: Arc::new(GatewayJmapPresencePort),
        admission: Arc::new(GatewayJmapAdmissionPort {
            commands: commands.clone(),
            direct_dsn,
            lazy_sync_hub,
            devices,
            worker: worker_pool,
        }),
        keys: GatewayKeyAdapter(commands.clone()),
        issuer: commands.issuer.clone(),
        denylist: commands.denylist.clone(),
        tx_factory: commands.tx_factory.clone(),
    })
}

pub struct JmapRoute<K: KeySource + 'static = jwks::Jwks> {
    pub commands: Arc<JmapCommands<K>>,
    domain_cache: OnceLock<Arc<setjoin_jmap::http::JmapCommands<GatewayKeyAdapter<K>>>>,
}

impl<K: KeySource + 'static> JmapRoute<K> {
    pub fn new(commands: Arc<JmapCommands<K>>) -> Self {
        Self {
            commands,
            domain_cache: OnceLock::new(),
        }
    }

    fn domain(&self) -> setjoin_jmap::http::JmapRoute<GatewayKeyAdapter<K>> {
        let cached = self.domain_cache.get_or_init(|| {
            to_domain_commands(
                &self.commands,
                String::new(),
                Arc::new(std::sync::Mutex::new(None)),
                Default::default(),
                None,
            )
        });
        setjoin_jmap::http::JmapRoute(Arc::clone(cached))
    }
}

impl<K: KeySource + 'static> Intercept for JmapRoute<K> {
    fn requires_session(&self, req: &Request<Body>) -> bool {
        self.domain().requires_session(req)
    }

    fn matches(&self, req: &Request<Body>) -> bool {
        self.domain().matches(req)
    }

    fn handle(&self, req: Request<Body>, ctx: RequestContext) -> RouteBoxFuture<Response<Body>> {
        let domain = self.domain();
        Box::pin(async move {
            domain
                .handle(
                    req,
                    DomainRequestContext {
                        identity: ctx.identity,
                    },
                )
                .await
        })
    }
}

pub mod presence {
    use super::*;

    pub struct PresenceRoute<K: KeySource + 'static> {
        pub commands: Arc<JmapCommands<K>>,
        pub registry: setjoin_jmap::connections::ConnectionRegistry,
        domain_cache: OnceLock<Arc<setjoin_jmap::http::JmapCommands<GatewayKeyAdapter<K>>>>,
    }

    impl<K: KeySource + 'static> PresenceRoute<K> {
        pub fn new(
            commands: Arc<JmapCommands<K>>,
            registry: setjoin_jmap::connections::ConnectionRegistry,
        ) -> Self {
            Self {
                commands,
                registry,
                domain_cache: OnceLock::new(),
            }
        }

        pub(super) fn domain(
            &self,
        ) -> setjoin_jmap::http::presence::PresenceRoute<GatewayKeyAdapter<K>> {
            let cached = self.domain_cache.get_or_init(|| {
                to_domain_commands(
                    &self.commands,
                    String::new(),
                    Arc::new(std::sync::Mutex::new(None)),
                    Default::default(),
                    None,
                )
            });
            setjoin_jmap::http::presence::PresenceRoute {
                commands: Arc::clone(cached),
                registry: self.registry.clone(),
            }
        }
    }

    impl<K: KeySource + 'static> Intercept for PresenceRoute<K> {
        fn matches(&self, r: &Request<Body>) -> bool {
            self.domain().matches(r)
        }

        fn handle(&self, r: Request<Body>, c: RequestContext) -> RouteBoxFuture<Response<Body>> {
            let domain = self.domain();
            Box::pin(async move {
                domain
                    .handle(
                        r,
                        DomainRequestContext {
                            identity: c.identity,
                        },
                    )
                    .await
            })
        }
    }
}

pub mod push {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    pub struct WebSocketRoute<K: KeySource + 'static> {
        pub commands: Arc<JmapCommands<K>>,
        pub hub: Arc<super::hub::PushHub>,
        pub sync_hub: Option<Arc<super::sync_hub::SyncWakeupHub>>,
        pub(super) disable_sync_hub: bool,
        pub(super) direct_dsn: String,
        pub(super) lazy_sync_hub:
            Arc<std::sync::Mutex<Option<Arc<super::sync_hub::SyncWakeupHub>>>>,
        pub registry: setjoin_jmap::connections::ConnectionRegistry,
        pub production: bool,
        pub allowed_host: String,
        pub worker: Option<WorkerPool>,
        pub max_clients: usize,
        pub(super) clients: Arc<AtomicUsize>,
        pub(super) devices: Arc<setjoin_authz::device_cache::DeviceCache>,
        pub(super) policy_gate: Option<Arc<dyn JmapPushPolicyGate>>,
        domain_cache: OnceLock<setjoin_jmap::http::push::WebSocketRoute<GatewayKeyAdapter<K>>>,
    }

    impl<K: KeySource + 'static> WebSocketRoute<K> {
        pub fn with_device_cache(
            mut self,
            devices: Arc<setjoin_authz::device_cache::DeviceCache>,
        ) -> Self {
            self.devices = devices;
            self
        }

        pub fn with_policy_gate<G: AuthzKeySource + 'static>(
            mut self,
            policy_gate: Arc<PolicyGate<G>>,
        ) -> Self {
            self.policy_gate = Some(Arc::new(GatewayPushPolicyGate(policy_gate)));
            self
        }

        pub fn with_listen_hub(mut self, hub: setjoin_pg::ListenHub) -> Self {
            self.disable_sync_hub = false;
            self.sync_hub = Some(super::sync_hub::SyncWakeupHub::with_listen_hub(
                hub.clone(),
                self.commands.tx_factory.clone(),
                self.commands.worker.clone(),
            ));
            self.hub = super::hub::PushHub::with_listen_hub(hub);
            self
        }

        pub fn with_sync_hub(mut self, sync_hub: Arc<super::sync_hub::SyncWakeupHub>) -> Self {
            self.disable_sync_hub = false;
            self.sync_hub = Some(sync_hub);
            self
        }

        pub fn without_sync_hub(mut self) -> Self {
            self.disable_sync_hub = true;
            self.sync_hub = None;
            self
        }

        pub fn new(commands: Arc<JmapCommands<K>>, direct_dsn: String) -> Self {
            Self {
                commands,
                hub: super::hub::PushHub::new(direct_dsn.clone()),
                sync_hub: None,
                disable_sync_hub: false,
                direct_dsn,
                lazy_sync_hub: Arc::new(std::sync::Mutex::new(None)),
                registry: Default::default(),
                production: false,
                allowed_host: String::new(),
                worker: None,
                max_clients: 1000,
                clients: Arc::new(AtomicUsize::new(0)),
                devices: Default::default(),
                policy_gate: None,
                domain_cache: OnceLock::new(),
            }
        }

        pub(super) fn domain(
            &self,
        ) -> &setjoin_jmap::http::push::WebSocketRoute<GatewayKeyAdapter<K>> {
            self.domain_cache.get_or_init(|| {
                let cmds = to_domain_commands(
                    &self.commands,
                    self.direct_dsn.clone(),
                    self.lazy_sync_hub.clone(),
                    self.devices.clone(),
                    self.worker.clone(),
                );
                let mut ws =
                    setjoin_jmap::http::push::WebSocketRoute::new(cmds, self.direct_dsn.clone());
                ws.hub = self.hub.clone();
                ws.sync_hub = self
                    .sync_hub
                    .clone()
                    .map(|sh| Arc::new(GatewaySyncHub(sh)) as Arc<dyn JmapSyncHub>);
                ws.disable_sync_hub = self.disable_sync_hub;
                ws.registry = self.registry.clone();
                ws.production = self.production;
                ws.allowed_host = self.allowed_host.clone();
                ws.max_clients = self.max_clients;
                ws.clients = self.clients.clone();
                ws.devices = self.devices.clone();
                ws.policy_gate = self.policy_gate.clone();
                ws
            })
        }
    }

    impl<K: KeySource + 'static> Intercept for WebSocketRoute<K> {
        fn owns_policy_gate(&self, _req: &Request<Body>) -> bool {
            true
        }

        fn matches(&self, r: &Request<Body>) -> bool {
            self.domain().matches(r)
        }

        fn shutdown(&self) {
            self.domain().shutdown();
            if let Ok(guard) = self.lazy_sync_hub.lock() {
                if let Some(hub) = guard.as_ref() {
                    hub.shutdown();
                }
            }
        }

        fn handle(&self, r: Request<Body>, c: RequestContext) -> RouteBoxFuture<Response<Body>> {
            self.domain().handle(
                r,
                DomainRequestContext {
                    identity: c.identity,
                },
            )
        }
    }
}

pub mod sse {
    use super::*;

    pub struct EventSourceRoute<K: KeySource + 'static> {
        pub commands: Arc<JmapCommands<K>>,
        pub hub: Arc<super::hub::PushHub>,
        pub sync_hub: Option<Arc<super::sync_hub::SyncWakeupHub>>,
        disable_sync_hub: bool,
        direct_dsn: String,
        lazy_sync_hub: Arc<std::sync::Mutex<Option<Arc<super::sync_hub::SyncWakeupHub>>>>,
        pub registry: setjoin_jmap::connections::ConnectionRegistry,
        clients: Arc<std::sync::atomic::AtomicUsize>,
        max_clients: usize,
        production: bool,
        allowed_host: String,
        keepalive_interval: Option<Duration>,
        stream_write_deadline: Option<Duration>,
        devices: Arc<setjoin_authz::device_cache::DeviceCache>,
        worker: Option<WorkerPool>,
        policy_gate: Option<Arc<dyn JmapPushPolicyGate>>,
        domain_cache: OnceLock<setjoin_jmap::http::sse::EventSourceRoute<GatewayKeyAdapter<K>>>,
    }

    impl<K: KeySource + 'static> EventSourceRoute<K> {
        pub fn new(ws: &super::push::WebSocketRoute<K>) -> Self {
            Self {
                commands: ws.commands.clone(),
                hub: ws.hub.clone(),
                sync_hub: ws.sync_hub.clone(),
                disable_sync_hub: ws.disable_sync_hub,
                direct_dsn: ws.direct_dsn.clone(),
                lazy_sync_hub: ws.lazy_sync_hub.clone(),
                registry: ws.registry.clone(),
                clients: ws.clients.clone(),
                max_clients: ws.max_clients,
                production: ws.production,
                allowed_host: ws.allowed_host.clone(),
                keepalive_interval: Some(setjoin_jmap::http::sse::DEFAULT_KEEPALIVE_INTERVAL),
                stream_write_deadline: None,
                devices: ws.devices.clone(),
                worker: ws.worker.clone(),
                policy_gate: ws.policy_gate.clone(),
                domain_cache: OnceLock::new(),
            }
        }

        pub fn with_policy_gate<G: AuthzKeySource + 'static>(
            mut self,
            policy_gate: Arc<PolicyGate<G>>,
        ) -> Self {
            self.policy_gate = Some(Arc::new(GatewayPushPolicyGate(policy_gate)));
            self
        }

        pub fn with_keepalive_interval(mut self, interval: Option<Duration>) -> Self {
            self.keepalive_interval = interval.filter(|d| !d.is_zero());
            self
        }

        pub fn with_stream_write_deadline(mut self, deadline: Option<Duration>) -> Self {
            self.stream_write_deadline = deadline.filter(|d| !d.is_zero());
            self
        }

        pub fn with_sync_hub(mut self, sync_hub: Arc<super::sync_hub::SyncWakeupHub>) -> Self {
            self.disable_sync_hub = false;
            self.sync_hub = Some(sync_hub);
            self
        }

        fn domain(&self) -> &setjoin_jmap::http::sse::EventSourceRoute<GatewayKeyAdapter<K>> {
            self.domain_cache.get_or_init(|| {
                let cmds = to_domain_commands(
                    &self.commands,
                    self.direct_dsn.clone(),
                    self.lazy_sync_hub.clone(),
                    self.devices.clone(),
                    self.worker.clone(),
                );
                let mut ws =
                    setjoin_jmap::http::push::WebSocketRoute::new(cmds, self.direct_dsn.clone());
                ws.hub = self.hub.clone();
                ws.sync_hub = self
                    .sync_hub
                    .clone()
                    .map(|sh| Arc::new(GatewaySyncHub(sh)) as Arc<dyn JmapSyncHub>);
                ws.disable_sync_hub = self.disable_sync_hub;
                ws.registry = self.registry.clone();
                ws.production = self.production;
                ws.allowed_host = self.allowed_host.clone();
                ws.max_clients = self.max_clients;
                ws.clients = self.clients.clone();
                ws.devices = self.devices.clone();
                ws.policy_gate = self.policy_gate.clone();
                let mut es = setjoin_jmap::http::sse::EventSourceRoute::new(&ws);
                es = es.with_keepalive_interval(self.keepalive_interval);
                es = es.with_stream_write_deadline(self.stream_write_deadline);
                es
            })
        }
    }

    impl<K: KeySource + 'static> Intercept for EventSourceRoute<K> {
        fn owns_policy_gate(&self, _req: &Request<Body>) -> bool {
            true
        }

        fn matches(&self, r: &Request<Body>) -> bool {
            self.domain().matches(r)
        }

        fn shutdown(&self) {
            self.domain().shutdown();
            if let Ok(guard) = self.lazy_sync_hub.lock() {
                if let Some(hub) = guard.as_ref() {
                    hub.shutdown();
                }
            }
        }

        fn handle(&self, r: Request<Body>, c: RequestContext) -> RouteBoxFuture<Response<Body>> {
            self.domain().handle(
                r,
                DomainRequestContext {
                    identity: c.identity,
                },
            )
        }
    }
}

#[cfg(test)]
mod route_cache_tests {
    use super::*;

    #[test]
    fn jmap_and_presence_routes_cache_domain_commands() {
        let exec = AppPool::from_dsn("postgres://nobody@127.0.0.1:1/none", 1).expect("lazy pool");
        let commands = Arc::new(JmapCommands {
            services: None,
            exec: exec.clone(),
            worker: None,
            keys: jwks::Jwks::new("http://127.0.0.1:1/jwks".parse().unwrap()).unwrap(),
            issuer: "mailserver".into(),
            denylist: None,
            tx_factory: TxFactory::new(exec),
        });
        let jmap_route = JmapRoute::new(commands.clone());
        assert!(Arc::ptr_eq(&jmap_route.domain().0, &jmap_route.domain().0));

        let presence_route = presence::PresenceRoute::new(
            commands,
            setjoin_jmap::connections::ConnectionRegistry::default(),
        );
        assert!(Arc::ptr_eq(
            &presence_route.domain().commands,
            &presence_route.domain().commands
        ));
    }
}
