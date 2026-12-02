//! Narrow injected ports for `setjoin-jmap` (#685).
//!
//! Keeps `WorkerPool`, `WorkerTx`, `AppPool`, `S3Store`, `setjoin-blobs`,
//! `setjoin-chat`, `SyncWakeupHub`, `PolicyGate`, and `GatewaySearchFacade`
//! outside `crates/domains/jmap`.

use std::collections::HashMap;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use hyper::header::HeaderMap;
use hyper::{Request, Response};
use setjoin_authz::clientip::ClientIdentity;
use setjoin_authz::policy_gate::{GateAdmission, GateDenial, GateRequest, ProtocolSurface};
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_authz::Authorized;
use setjoin_contracts::ids::{ActorId, MailboxId};
use setjoin_pg::{CommandOutcome, StatementFailure};

use crate::blob::Blob;
use crate::submission::ProcessedSize;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type Body = BoxBody<Bytes, BoxError>;
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Request metadata extracted at the HTTP front door.
#[derive(Clone, Debug)]
pub struct RequestContext {
    pub identity: ClientIdentity,
}

/// Authenticated actor + optional mailbox scope passed across worker ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JmapScope {
    pub actor: ActorId,
    pub mailbox: Option<MailboxId>,
}

impl JmapScope {
    pub fn authority(
        self,
        generation: setjoin_contracts::ids::Generation,
    ) -> setjoin_contracts::authority::AuthorityKey {
        setjoin_contracts::authority::AuthorityKey {
            actor: self.actor,
            scope: self.mailbox.map_or(
                setjoin_contracts::authority::ResourceScope::User(self.actor),
                setjoin_contracts::authority::ResourceScope::Mailbox,
            ),
            generation,
        }
    }
}

/// Result of push/presence bearer authentication + revocation + guest checks.
#[derive(Clone)]
pub enum PushAuthOutcome {
    Admitted(setjoin_authz::push::PushIdentity),
    Invalid,
    RevokedOrInactive,
    Unavailable,
}

/// HTTP admission scope required by a JMAP endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionScope {
    Member,
    User,
}

/// Raw decrypted S/MIME key pair returned by `JmapWorkerPort`.
#[derive(Clone, Debug)]
pub struct DecryptKeyPair {
    pub cert_pem: String,
    pub key_pem: String,
}

/// Raw S/MIME signing candidate returned by `JmapWorkerPort`.
#[derive(Clone, Debug)]
pub struct SignCandidateRow {
    pub cert_pem: String,
    pub key_pem: String,
    pub is_default: bool,
}

/// Draft row loaded by `JmapWorkerPort` for S/MIME assembly/encryption.
#[derive(Clone, Debug)]
pub struct SmimeDraftRow {
    pub from_addr: String,
    pub raw_ref: String,
    pub received_at: std::time::SystemTime,
    pub has_attachments: bool,
}

/// Attachment row loaded by `JmapWorkerPort` for S/MIME assembly.
#[derive(Clone, Debug)]
pub struct SmimeAttachmentRow {
    pub blob_sha256: String,
    pub filename: String,
    pub content_type: String,
    pub disposition: String,
    pub content_id: String,
}

/// Sender info row loaded by `JmapWorkerPort` for S/MIME encryption.
#[derive(Clone, Debug)]
pub struct SmimeSenderRow {
    pub from_addr: String,
    pub domain_id: i64,
    pub recipients: Vec<String>,
}

/// Family worker-pool read variants (mirrors `seam::call::WorkerRead`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FamilyWorkerRead {
    TaskListGet,
    TaskListTasks { list: i64 },
    TaskListRoster { list: i64 },
    TasksAssignedToMe,
    CalendarDelegates,
}

/// Family worker-pool write variants (mirrors `seam::call::WorkerWrite`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FamilyWorkerWrite<'a> {
    TaskListCreate {
        name: &'a str,
        color: Option<&'a str>,
    },
    TaskListUpdate {
        list: i64,
        patch: &'a str,
    },
    TaskListDelete {
        list: i64,
    },
    TaskListAddMember {
        list: i64,
        email: &'a str,
    },
    TaskListRemoveMember {
        list: i64,
        member: i64,
    },
    TaskListTaskSet {
        list: i64,
        creates: Option<&'a str>,
        updates: Option<&'a str>,
        destroys: Option<&'a str>,
    },
    TaskAssigneeSetStatus {
        task: i64,
        status: &'a str,
    },
}

/// Object-store + blob-promotion port (breaks `jmap/upload -> setjoin-blobs`).
pub trait JmapObjectStore: Send + Sync {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Vec<u8>, String>>;
    fn get_range<'a>(
        &'a self,
        key: &'a str,
        start: u64,
        end_inclusive: u64,
    ) -> BoxFuture<'a, Result<Vec<u8>, String>>;
    fn head<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<u64>, String>>;
    fn stat_size<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<u64>, String>>;
    fn read<'a>(&'a self, key: &'a str, max_bytes: usize)
        -> BoxFuture<'a, Result<Vec<u8>, String>>;
    fn digest_object<'a>(
        &'a self,
        key: &'a str,
        max_bytes: usize,
    ) -> BoxFuture<'a, Result<(String, usize), String>>;
    fn stream_blob<'a>(
        &'a self,
        key: &'a str,
        len: u64,
        range: Option<(u64, u64)>,
    ) -> BoxFuture<'a, Result<Body, String>>;
    fn blob_object<'a>(
        &'a self,
        sha: &'a str,
    ) -> BoxFuture<'a, Result<Box<dyn tokio::io::AsyncRead + Unpin + Send>, String>>;
    fn put<'a>(
        &'a self,
        key: &'a str,
        body: &'a [u8],
        content_type: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn put_file<'a>(
        &'a self,
        key: &'a str,
        path: &'a Path,
        size: u64,
        content_type: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn promote<'a>(
        &'a self,
        temp_key: &'a str,
        final_key: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn delete_blob_checked<'a>(
        &'a self,
        key: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<(), ()>>;
    fn blob_reference(&self, hash: &str) -> String;
    fn staging_prefix(&self) -> &'static str;
    fn default_http_timeout(&self) -> Duration;
    fn complete_promote_recover<'a>(
        &'a self,
        tx: &'a TxFactory,
        user: &'a UserPrincipal,
        work_item_id: i64,
        hash: &'a str,
        temp_key: &'a str,
        operation: [u8; 16],
    ) -> BoxFuture<'a, Result<bool, ()>>;
}

/// Narrow worker-pool and cross-domain DB port (keeps `WorkerPool` in `setjoind`).
pub trait JmapWorkerPort: Send + Sync {
    fn blob_owned<'a>(
        &'a self,
        ids: &'a [String],
        user_id: i64,
    ) -> BoxFuture<'a, Result<HashMap<String, Blob>, ()>>;

    fn owned_blob_hashes<'a>(
        &'a self,
        user_id: i64,
        hashes: &'a [String],
    ) -> BoxFuture<'a, Result<Vec<String>, StatementFailure>>;

    fn recall_source<'a>(
        &'a self,
        actor_id: i64,
        message_id: i64,
    ) -> BoxFuture<'a, Result<Option<crate::submission::RecallSource>, ()>>;

    fn submission_create<'a>(
        &'a self,
        mailbox: i64,
        actor: i64,
        operation: [u8; 16],
        create: Option<&'a str>,
        processed_refs: Option<&'a str>,
        is_encrypted: Option<&'a str>,
        processed_sizes: &'a [ProcessedSize],
    ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>>;

    fn recall_submission<'a>(
        &'a self,
        operation: [u8; 16],
        message_id: &'a str,
        actor: i64,
        mailbox: i64,
    ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>>;

    fn enqueue_imip_outbound<'a>(
        &'a self,
        message_id: &'a str,
        from: &'a str,
        recipients: &'a [String],
        raw_ref: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;

    fn load_decrypt_keys<'a>(
        &'a self,
        scope: JmapScope,
    ) -> BoxFuture<'a, Result<Vec<DecryptKeyPair>, ()>>;

    fn load_sign_candidates<'a>(
        &'a self,
        scope: JmapScope,
    ) -> BoxFuture<'a, Result<Vec<SignCandidateRow>, String>>;

    fn canon_recipient_email<'a>(&'a self, scope: JmapScope, raw: &'a str)
        -> BoxFuture<'a, String>;

    fn is_cert_revoked<'a>(&'a self, scope: JmapScope, fingerprint: &'a str)
        -> BoxFuture<'a, bool>;

    fn resolve_encrypt_cert_pems<'a>(
        &'a self,
        scope: JmapScope,
        email: &'a str,
    ) -> BoxFuture<'a, Vec<String>>;

    fn load_smime_draft<'a>(
        &'a self,
        scope: JmapScope,
        email_id: i64,
    ) -> BoxFuture<'a, Result<Option<SmimeDraftRow>, String>>;

    fn load_smime_attachments<'a>(
        &'a self,
        scope: JmapScope,
        email_id: i64,
        received_at: std::time::SystemTime,
    ) -> BoxFuture<'a, Result<Vec<SmimeAttachmentRow>, String>>;

    fn load_smime_sender<'a>(
        &'a self,
        scope: JmapScope,
        email_id: i64,
    ) -> BoxFuture<'a, Result<Option<SmimeSenderRow>, String>>;

    fn domain_journaling_required<'a>(
        &'a self,
        scope: JmapScope,
        domain_id: i64,
    ) -> BoxFuture<'a, Result<bool, ()>>;

    fn domain_journal_cert<'a>(
        &'a self,
        scope: JmapScope,
        domain_id: i64,
    ) -> BoxFuture<'a, Result<Option<String>, ()>>;

    fn reactivate_blob_gc<'a>(
        &'a self,
        sha256: &'a str,
    ) -> BoxFuture<'a, Result<(), StatementFailure>>;

    fn owned_message<'a>(
        &'a self,
        user_id: i64,
        message_id: i64,
    ) -> BoxFuture<'a, Result<Option<crate::messages::Owned>, ()>>;

    fn message_zip_source<'a>(
        &'a self,
        user_id: i64,
        message_id: i64,
    ) -> BoxFuture<'a, Result<crate::messages::ZipSource, ()>>;

    fn message_unsubscribe_source<'a>(
        &'a self,
        user_id: i64,
        raw_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<(String, String)>, ()>>;

    fn download_allowed<'a>(
        &'a self,
        tx: &'a TxFactory,
        user: &'a UserPrincipal,
        primary_mailbox: Option<i64>,
        account: &'a str,
        hash: &'a str,
    ) -> BoxFuture<'a, Result<bool, ()>>;

    fn family_worker_read<'a>(
        &'a self,
        actor: i64,
        kind: FamilyWorkerRead,
    ) -> BoxFuture<'a, Result<String, StatementFailure>>;

    fn family_worker_write<'a>(
        &'a self,
        actor: i64,
        operation: [u8; 16],
        kind: FamilyWorkerWrite<'a>,
    ) -> BoxFuture<'a, CommandOutcome<String, StatementFailure>>;

    fn toggle_state<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Option<bool>>;
}

/// Narrow port for `/chat/presence` cross-domain queries (breaks `jmap -> chat`).
pub trait JmapPresencePort: Send + Sync {
    fn chat_entitled<'a>(
        &'a self,
        tx: &'a TxFactory,
        user_id: i64,
    ) -> BoxFuture<'a, Result<bool, ()>>;

    fn chat_co_member_ids<'a>(
        &'a self,
        tx: &'a TxFactory,
        user_id: i64,
        candidate_ids: &'a [i64],
    ) -> BoxFuture<'a, Result<Vec<i64>, ()>>;

    fn feature_enabled<'a>(&'a self, tx: &'a TxFactory, key: &'a str) -> BoxFuture<'a, bool>;
}

/// Narrow port for `Email/query` search facade delegation.
pub trait JmapSearchPort: Send + Sync {
    fn try_mail_query<'a>(
        &'a self,
        scope: JmapScope,
        filter: Option<&'a str>,
        sort: Option<&'a str>,
        position: i32,
        limit: i32,
    ) -> BoxFuture<'a, Option<String>>;
}

/// Narrow port for HTTP admission, SSRF outbound HTTP, and gateway metrics.
pub trait JmapAdmissionPort: Send + Sync {
    fn admit_http<'a>(
        &'a self,
        req: Request<Body>,
        ctx: &'a RequestContext,
        scope: AdmissionScope,
    ) -> BoxFuture<'a, Result<(Request<Body>, Authorized), Response<Body>>>;

    fn gate_problem(
        &self,
        headers: &HeaderMap,
        identity: &ClientIdentity,
        status: u16,
        detail: &str,
    ) -> Response<Body>;

    fn unauthorized(&self, headers: &HeaderMap, ctx: &RequestContext) -> Response<Body>;

    fn check_push_app_entitlement<'a>(
        &'a self,
        user_id: i64,
        is_guest: bool,
        app: &'a str,
    ) -> BoxFuture<'a, Result<bool, ()>>;

    fn record_continuity_signer_missing(&self);

    fn safe_http_client(&self, timeout: Duration) -> reqwest::Client;

    fn push_http_admission_allowed<'a>(&'a self) -> BoxFuture<'a, bool>;

    fn push_authenticate_and_check_revoked<'a>(
        &'a self,
        token: &'a str,
    ) -> BoxFuture<'a, PushAuthOutcome>;

    fn default_push_policy_gate(&self) -> Arc<dyn JmapPushPolicyGate>;

    fn resolve_lazy_sync_hub(&self) -> Option<Arc<dyn JmapSyncHub>>;

    fn toggle_state<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Option<bool>>;

    fn command_authorization<'a>(
        &'a self,
        identity: &'a setjoin_authz::push::PushIdentity,
    ) -> BoxFuture<'a, Option<setjoin_authz::Authorized>>;
}

/// Push `PolicyGate` seam shared between WebSocket and EventSource routes.
pub trait JmapPushPolicyGate: Send + Sync + 'static {
    fn check_optional_guest_belt<'a>(
        &'a self,
        headers: &'a HeaderMap,
        method: &'a str,
        path: &'a str,
        surface: ProtocolSurface,
    ) -> BoxFuture<'a, Result<(), GateDenial>>;

    fn admit<'a>(
        &'a self,
        req: &'a GateRequest<'a>,
    ) -> BoxFuture<'a, Result<GateAdmission, GateDenial>>;

    fn revalidate_push_session<'a>(
        &'a self,
        admission: &'a GateAdmission,
        subscribed_apps: &'a [&'a str],
        now_secs: i64,
    ) -> BoxFuture<'a, Result<(), GateDenial>>;

    fn revalidate_push_frame<'a>(
        &'a self,
        admission: &'a GateAdmission,
    ) -> BoxFuture<'a, Result<(), GateDenial>>;
}

// ---- SyncWakeupHub wire types & traits (implementation stays in setjoind) ----

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ScopeKind {
    Mailbox,
    Space,
    Channel,
}

impl ScopeKind {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "mailbox" => Some(Self::Mailbox),
            "space" => Some(Self::Space),
            "channel" => Some(Self::Channel),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mailbox => "mailbox",
            Self::Space => "space",
            Self::Channel => "channel",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ScopeDescriptor {
    pub kind: ScopeKind,
    pub raw_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeDenied {
    pub scope_kind: ScopeKind,
    pub scope_id: String,
    pub reason: &'static str,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AttachResult {
    pub attached: Vec<ScopeDescriptor>,
    pub denied: Vec<ScopeDenied>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AttachOutcome {
    pub result: AttachResult,
    pub session_revoked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeRevocationEvent {
    pub scope_kind: ScopeKind,
    pub scope_id: String,
    pub reason: Option<String>,
    pub subtree_anchor_id: Option<String>,
}

impl ScopeRevocationEvent {
    pub fn to_event_json(&self) -> serde_json::Value {
        let mut obj = serde_json::Map::new();
        obj.insert(
            "scopeKind".into(),
            serde_json::json!(self.scope_kind.as_str()),
        );
        obj.insert("scopeId".into(), serde_json::json!(self.scope_id));
        if let Some(anchor) = &self.subtree_anchor_id {
            obj.insert("subtreeAnchorId".into(), serde_json::json!(anchor));
        }
        if let Some(reason) = &self.reason {
            obj.insert("reason".into(), serde_json::json!(reason));
        }
        serde_json::Value::Object(obj)
    }

    pub fn to_ws_frame(&self) -> String {
        format!(
            "{}\n",
            serde_json::json!({"@type": "ScopeRevoked", "event": self.to_event_json()})
        )
    }

    pub fn to_sse_frame(&self) -> String {
        format!("event: scope_revoked\ndata: {}\n\n", self.to_event_json())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncControlMessage {
    ScopeRevoked(ScopeRevocationEvent),
    SessionRevoked,
    OfflineWipe(String),
    Restart(&'static str),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncWakeupFrame {
    pub ws_frame: String,
    pub sse_frame: String,
}

pub fn format_scope_attach_response(request_id: &str, result: &AttachResult) -> String {
    let attached: Vec<serde_json::Value> = result
        .attached
        .iter()
        .map(|s| {
            serde_json::json!({
                "scopeKind": s.kind.as_str(),
                "scopeId": s.raw_id
            })
        })
        .collect();
    let denied: Vec<serde_json::Value> = result
        .denied
        .iter()
        .map(|d| {
            serde_json::json!({
                "scopeKind": d.scope_kind.as_str(),
                "scopeId": d.scope_id,
                "reason": d.reason
            })
        })
        .collect();
    let mut obj = serde_json::Map::new();
    obj.insert("@type".into(), serde_json::json!("ScopeAttachResponse"));
    if !request_id.is_empty() {
        obj.insert("requestId".into(), serde_json::json!(request_id));
    }
    obj.insert("attached".into(), serde_json::Value::Array(attached));
    obj.insert("denied".into(), serde_json::Value::Array(denied));
    serde_json::Value::Object(obj).to_string()
}

pub fn format_scope_detach_response(request_id: &str, detached: &[ScopeDescriptor]) -> String {
    let items: Vec<serde_json::Value> = detached
        .iter()
        .map(|s| {
            serde_json::json!({
                "scopeKind": s.kind.as_str(),
                "scopeId": s.raw_id
            })
        })
        .collect();
    let mut obj = serde_json::Map::new();
    obj.insert("@type".into(), serde_json::json!("ScopeDetachResponse"));
    if !request_id.is_empty() {
        obj.insert("requestId".into(), serde_json::json!(request_id));
    }
    obj.insert("detached".into(), serde_json::Value::Array(items));
    serde_json::Value::Object(obj).to_string()
}

pub trait JmapSyncWakeups: Send + Sync {
    fn next_one(&self) -> BoxFuture<'_, SyncWakeupFrame>;
}

pub trait JmapSyncConnection: Send + Sync {
    fn connection_id(&self) -> u64;
    fn begin_attach_op(&self) -> u64;
    fn attach_guest_default_scopes(&self) -> BoxFuture<'_, AttachResult>;
    fn detach_scopes<'a>(
        &'a self,
        scopes: &'a [ScopeDescriptor],
    ) -> BoxFuture<'a, Vec<ScopeDescriptor>>;
    fn attach_scopes_checked<'a>(
        &'a self,
        scopes: &'a [ScopeDescriptor],
        seq: u64,
        check_revoked: BoxFuture<'a, bool>,
    ) -> BoxFuture<'a, AttachOutcome>;
}

pub struct SplitSyncRegistration {
    pub conn: Arc<dyn JmapSyncConnection>,
    pub control_rx: tokio::sync::mpsc::UnboundedReceiver<SyncControlMessage>,
    pub wakeups: Arc<dyn JmapSyncWakeups>,
    pub ephemeral_rx: tokio::sync::mpsc::Receiver<String>,
}

impl SplitSyncRegistration {
    #[allow(clippy::type_complexity)]
    pub fn split(
        self,
    ) -> (
        Arc<dyn JmapSyncConnection>,
        tokio::sync::mpsc::UnboundedReceiver<SyncControlMessage>,
        Arc<dyn JmapSyncWakeups>,
        tokio::sync::mpsc::Receiver<String>,
    ) {
        (self.conn, self.control_rx, self.wakeups, self.ephemeral_rx)
    }
}

pub trait JmapSyncHub: Send + Sync {
    fn register_connection(
        &self,
        user_id: i64,
        primary_mailbox: Option<i64>,
        is_guest: bool,
        on_restart: Arc<dyn Fn(&'static str) + Send + Sync>,
    ) -> SplitSyncRegistration;

    fn shutdown(&self);
}
