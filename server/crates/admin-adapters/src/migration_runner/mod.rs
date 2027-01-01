//! Go's in-process migration job runner (`migration.Orchestrator`, #431): the
//! job state machine behind `POST /admin/migration/{start,jobs/{id}/...}`, the
//! IMAP connector (`imap.rs`), `importMailItem` and the source factories. Every
//! write to `migration_jobs` is one `migration_orchestrate` reducer call; the
//! runner uses the worker credential (`DB_WORKER_DSN`). See the crate DOX.
#![forbid(unsafe_code)]

use crate::blob_store::ObjectStore;
use serde_json::{json, Value};
use setjoin_mailboxes::migration as codec;
use setjoin_pg::{Param, Row, StatementFailure, Type, WorkerPool, WorkerSessionLock, WorkerTx};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::watch;

pub mod adaptive_throttle_policy;
mod auxiliary;
pub mod contact_task_migrator;
pub mod cutover_checkpoint;
pub mod cutover_orchestrator;
pub mod cutover_readiness;
pub mod delta_checkpoint;
pub mod ews;
pub mod ews_batch_plan;
pub mod ews_cutover;
pub mod ews_oof_rule_migrator;
mod ews_series;
pub mod ews_throttle_budget;
mod ews_xml;
pub mod exchange_migration_engine;
mod folder_i18n;
pub mod hybrid_coexistence_plan;
pub mod imap;
pub mod m365;
mod microsoft;
pub mod parity_diff_report;
pub mod pf_mail_routing;
pub mod pst_chunk_ledger;
pub mod pst_export_plan;
pub mod public_folder_planner;

pub use imap::{ImapConfig, ImapConnector};

type BoxFut<T> = Pin<Box<dyn Future<Output = T> + Send>>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ItemKind {
    Mail,
    Calendar,
    Contact,
}
impl ItemKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ItemKind::Mail => "mail",
            ItemKind::Calendar => "calendar",
            ItemKind::Contact => "contact",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Change {
    Upsert,
    Move,
    Delete,
}
impl Change {
    pub fn as_str(self) -> &'static str {
        match self {
            Change::Upsert => "upsert",
            Change::Move => "move",
            Change::Delete => "delete",
        }
    }
}

/// Initial mail state, excluded from the raw version and operation identity.
/// Microsoft dates are independent instants. IMAP does not supply them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MailFlags {
    pub is_read: bool,
    pub is_flagged: bool,
    pub received_at: Option<jiff::Timestamp>,
    pub sent_at: Option<jiff::Timestamp>,
}

impl MailFlags {
    // Receipt time selects the message and membership partition.
    fn message_date(self) -> Option<String> {
        self.received_at
            .or(self.sent_at)
            .map(|date| date.to_string())
    }

    fn sent_date(self) -> Option<String> {
        self.sent_at.map(|date| date.to_string())
    }
}

const MAX_MAIL_CATEGORIES: usize = 64;
const MAX_CATEGORY_BYTES: usize = 1024; // Same bound as microsoft::validate_label.
const CATEGORY_PREFIX: &str = "Category/";

struct MailTag {
    id: i64,
    accepts_category: bool,
}

impl MailTag {
    fn from_row(row: &Row) -> Result<Self, String> {
        Ok(Self {
            id: row.try_get(0).map_err(|e| e.to_string())?,
            accepts_category: row.try_get(1).map_err(|e| e.to_string())?,
        })
    }
}

fn mail_categories(tags: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    tags.iter()
        .skip(1) // The first tag describes the folder.
        .map(|name| name.trim())
        .filter(|name| {
            !name.is_empty()
                && name.len() <= MAX_CATEGORY_BYTES
                && !name.contains(char::is_control)
                && seen.insert(*name)
        })
        .take(MAX_MAIL_CATEGORIES)
        // Reserve the prefix for collisions with system tags. Escape literal
        // prefixes so "Trash" and "Category/Trash" stay distinct.
        .map(|name| {
            if name.starts_with(CATEGORY_PREFIX) {
                format!("{CATEGORY_PREFIX}{name}")
            } else {
                name.to_owned()
            }
        })
        .collect()
}

/// Go's `SourceObject`.
#[derive(Clone, Debug)]
pub struct SourceItem {
    pub kind: ItemKind,
    pub change: Change,
    pub object_id: String,
    pub version: String,
    pub folder_id: String,
    pub raw: Vec<u8>,
    pub ics: String,
    pub vcf: String,
    pub folder_path: Vec<String>,
    /// Primary folder tag followed by the source's categories, in wire order.
    pub tags: Vec<String>,
    pub flags: MailFlags,
    pub uid: u32,
    pub uid_validity: u32,
}

struct MailPayload<'a> {
    to: &'a str,
    cc: &'a str,
    bcc: &'a str,
    size: i64,
    flags: MailFlags,
}

impl SourceItem {
    fn meeting_series(
        &self,
        checkpoint: &Checkpoint,
    ) -> Result<Option<ews_series::Series>, &'static str> {
        if self.kind != ItemKind::Calendar || self.change == Change::Delete {
            return Ok(None);
        }
        match checkpoint {
            Checkpoint::Delta {
                kind: "ews_sync_state",
                ..
            } => ews_series::parse(&self.ics).map(Some),
            // Graph emits a detached VEVENT for each move or cancellation.
            Checkpoint::Delta {
                kind: "m365_delta_link",
                ..
            } if self.ics.contains("\r\nRECURRENCE-ID") => ews_series::parse(&self.ics).map(Some),
            _ => Ok(None),
        }
    }

    fn imap_folder_path(&self) -> Vec<String> {
        // LIST maps special-use and localized folders to a canonical tag.
        // Otherwise the connector's first tag is just a leaf, not a path.
        let special = ["Sent", "Drafts", "Trash", "Spam", "Archive"];
        let path = match self.tags.first() {
            Some(tag) if self.folder_path.len() <= 1 || special.contains(&tag.as_str()) => {
                std::slice::from_ref(tag)
            }
            _ => &self.folder_path[..],
        };
        // Reserve '/' for qualification even when LIST uses another delimiter.
        path.iter()
            .map(|segment| segment.replace('%', "%25").replace('/', "%2F"))
            .collect()
    }

    fn mail_payload<'a>(
        &self,
        fields: Option<&'a setjoin_mailboxes::mimeutil::ImportFields>,
    ) -> MailPayload<'a> {
        match fields {
            Some(f) if self.change != Change::Delete => MailPayload {
                to: &f.to_json,
                cc: &f.cc_json,
                bcc: &f.bcc_json,
                size: self.raw.len() as i64,
                flags: self.flags,
            },
            _ => MailPayload {
                to: "[]",
                cc: "[]",
                bcc: "[]",
                size: 0,
                flags: MailFlags::default(),
            },
        }
    }
}

/// The cursor a closed page proposes (Go's `SourceCheckpointSnapshot`).
#[derive(Clone, Debug)]
pub enum Checkpoint {
    Imap {
        folder: String,
        uid: u32,
        uid_validity: u32,
    },
    /// `(scope, legacy scope, kind, value)` and the legacy `delta` patch.
    Delta {
        scope: String,
        legacy_scope: String,
        kind: &'static str,
        value: Value,
        legacy: Value,
    },
}

impl Checkpoint {
    /// `(scope, legacy_scope, kind, value)`.
    fn candidate(&self) -> (String, String, String, Value) {
        match self {
            Checkpoint::Imap {
                folder,
                uid,
                uid_validity,
            } => (
                folder.clone(),
                folder.clone(),
                "imap_uid".into(),
                json!({"uid": uid, "uidValidity": uid_validity}),
            ),
            Checkpoint::Delta {
                scope,
                legacy_scope,
                kind,
                value,
                ..
            } => (
                scope.clone(),
                legacy_scope.clone(),
                (*kind).into(),
                value.clone(),
            ),
        }
    }
    fn legacy_patch(&self) -> Option<Value> {
        match self {
            Checkpoint::Imap { folder, uid, .. } => {
                Some(json!({"cursor_uids": {folder.clone(): uid}}))
            }
            Checkpoint::Delta { legacy, .. } => Some(legacy.clone()),
        }
    }
}

pub struct Batch {
    pub items: Vec<SourceItem>,
    pub checkpoint: Checkpoint,
}

/// `dedupeSourceBatch`.
/// Owner-approved security fix 2026-11-05 (#547): after defaults are merged, a job that is not
/// administrator-created never runs in clear. This covers an omitted mode that inherited the
/// administrator's `none` and jobs created before the self-service routes refused it.
fn refuse_plaintext(cfg: &ImapConfig, admin_job: bool) -> Result<(), String> {
    if !admin_job && cfg.tls_mode == "none" {
        return Err("plaintext IMAP (tls_mode none) is not allowed for a self-service job".into());
    }
    Ok(())
}

fn dedupe(items: Vec<SourceItem>) -> Vec<SourceItem> {
    let mut seen = std::collections::HashSet::new();
    let mut uids: HashMap<String, std::collections::HashSet<u32>> = HashMap::new();
    let mut out = vec![];
    for item in items {
        let key = format!(
            "{}\0{}\0{}\0{}\0{}",
            item.kind.as_str(),
            item.object_id,
            item.version,
            item.change.as_str(),
            item.folder_id
        );
        if !seen.insert(key) {
            continue;
        }
        if item.uid != 0
            && !uids
                .entry(item.folder_id.clone())
                .or_default()
                .insert(item.uid)
        {
            continue;
        }
        out.push(item);
    }
    out
}

/// How a connector reaches a host: resolution and the connection are separate so the
/// SSRF policy judges exactly the addresses that are dialed. Tests replace both.
type Resolve = Arc<dyn Fn(String) -> BoxFut<Result<Vec<IpAddr>, String>> + Send + Sync>;
type Connect = Arc<dyn Fn(SocketAddr) -> BoxFut<Result<Box<dyn imap::Io>, String>> + Send + Sync>;

#[derive(Clone)]
pub struct Dialer {
    resolve: Resolve,
    connect: Connect,
}

pub const UNSAFE: &str = "URL is not allowed (must be http/https to a public host)";

impl Dialer {
    pub fn system() -> Self {
        Dialer {
            resolve: Arc::new(|host| {
                Box::pin(async move {
                    if let Ok(ip) = host.parse::<IpAddr>() {
                        return Ok(vec![ip]);
                    }
                    tokio::net::lookup_host((host.as_str(), 0))
                        .await
                        .map(|a| a.map(|s| s.ip()).collect())
                        .map_err(|e| e.to_string())
                })
            }),
            connect: Arc::new(|address| {
                Box::pin(async move {
                    let stream = tokio::time::timeout(
                        std::time::Duration::from_secs(10),
                        tokio::net::TcpStream::connect(address),
                    )
                    .await
                    .map_err(|_| format!("dial tcp {address}: i/o timeout"))?
                    .map_err(|e| format!("dial tcp {address}: {}", imap::dial_error(&e)))?;
                    Ok(Box::new(stream) as Box<dyn imap::Io>)
                })
            }),
        }
    }

    /// A seam for tests: names resolve through `resolve`, connections go to `connect`.
    pub fn custom(
        resolve: impl Fn(String) -> BoxFut<Result<Vec<IpAddr>, String>> + Send + Sync + 'static,
        connect: impl Fn(SocketAddr) -> BoxFut<Result<Box<dyn imap::Io>, String>>
            + Send
            + Sync
            + 'static,
    ) -> Self {
        Dialer {
            resolve: Arc::new(resolve),
            connect: Arc::new(connect),
        }
    }

    /// Go's `ssrf.DialContextWithPrivatePolicy`: every answer must pass the policy.
    pub async fn dial(
        &self,
        host: &str,
        port: u16,
        private_hosts: &[String],
        private_cidrs: &[String],
    ) -> Result<Box<dyn imap::Io>, String> {
        setjoin_mailboxes::private_policy::compile_private_policy(private_hosts, private_cidrs)
            .map_err(|e| format!("invalid IMAP source policy: {e}"))?;
        let ips = (self.resolve)(host.to_owned()).await.unwrap_or_default();
        if ips.is_empty() {
            return Err(UNSAFE.into());
        }
        for ip in &ips {
            if !setjoin_mailboxes::private_policy::dial_allowed(
                private_hosts,
                private_cidrs,
                host,
                *ip,
            ) {
                return Err(UNSAFE.into());
            }
        }
        let mut last = UNSAFE.to_owned();
        for ip in ips {
            match (self.connect)(SocketAddr::new(ip, port)).await {
                Ok(stream) => return Ok(stream),
                Err(e) => last = e,
            }
        }
        Err(last)
    }
}

/// The per-job control block (`jobState`): cooperative cancel, cooperative pause,
/// and a race-free resume handoff flag (#229, #317).
struct JobState {
    cancel: watch::Sender<bool>,
    pause: watch::Sender<bool>,
    resume_requested: AtomicBool,
}

impl JobState {
    fn cancelled(&self) -> bool {
        *self.cancel.borrow()
    }
    fn paused(&self) -> bool {
        *self.pause.borrow()
    }
    fn request_cancel(&self) {
        self.cancel.send_replace(true);
    }
    fn request_pause(&self) {
        self.pause.send_replace(true);
    }
    fn clear_pause(&self) {
        self.pause.send_replace(false);
    }
    async fn wait_cancel(&self) {
        let mut rx = self.cancel.subscribe();
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }
    async fn wait_pause(&self) {
        let mut rx = self.pause.subscribe();
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }
}

pub struct Config {
    pub db: WorkerPool,
    pub store: Arc<dyn ObjectStore>,
    /// Raw `DB_ENCRYPTION_KEY`.
    pub root: String,
    pub dialer: Dialer,
    /// Go's `terminalEventDispatcher`: terminal `migration.*` events go through it.
    /// `None` is Go's nil dispatcher (events are not delivered).
    pub dispatcher: Option<crate::webhook::Dispatcher>,
}

#[allow(dead_code)] // `root`/`system_key`: the sealed EWS/M365 profiles (next milestones)
pub struct Inner {
    db: WorkerPool,
    store: Arc<dyn ObjectStore>,
    root: String,
    key: Option<[u8; 32]>,
    system_key: Option<[u8; 32]>,
    dialer: Dialer,
    provider_client: Option<reqwest::Client>,
    dispatcher: Option<crate::webhook::Dispatcher>,
    active: Mutex<HashMap<i64, Arc<JobState>>>,
    stopping: std::sync::atomic::AtomicBool,
}

#[derive(Clone)]
pub struct Orchestrator(pub Arc<Inner>);

fn format_pg_error(err: StatementFailure) -> String {
    match err.sqlstate.as_deref() {
        Some(code) => format!("ERROR: {} (SQLSTATE {code})", err.message),
        None => err.message,
    }
}

/// Pooled worker SQL helper backed by [`WorkerPool`] short transactions.
struct Db(WorkerPool);

impl Db {
    async fn begin(&self) -> Result<WorkerTx, String> {
        self.0
            .begin_read_write_bounded(std::time::Duration::from_secs(30))
            .await
            .map_err(format_pg_error)
    }

    async fn finish<T>(tx: WorkerTx, result: Result<T, String>) -> Result<T, String> {
        match result {
            Ok(value) => {
                tx.commit().await.map_err(format_pg_error)?;
                Ok(value)
            }
            Err(error) => {
                let _ = tx.rollback().await;
                Err(error)
            }
        }
    }

    async fn query(&self, sql: &str, params: &[Param<'_>]) -> Result<Vec<Row>, String> {
        let mut tx = self.begin().await?;
        let result = tx.query(sql, params).await.map_err(format_pg_error);
        Self::finish(tx, result).await
    }
}

struct JobRow {
    user_id: i64,
    target_mailbox_id: Option<i64>,
    source_type: String,
    config_enc: Option<Vec<u8>>,
    status: String,
    conflict_strategy: String,
}

fn hash_color(name: &str) -> String {
    use sha2::{Digest, Sha256};
    format!("#{}", imap::hex(&Sha256::digest(name.as_bytes())[..3]))
}

// Only qualify an IMAP name when another parent already uses it.
fn qualified_imap_name(path: &[String]) -> String {
    match path {
        [root] => format!("/{root}"),
        _ => path.join("/"),
    }
}

/// `migrationOperationID`: a version-5 UUID over the object identity.
fn operation_id(job: i64, item: &SourceItem) -> String {
    let key = format!(
        "{job}\0{}\0{}\0{}\0{}",
        item.kind.as_str(),
        item.object_id,
        item.version,
        item.change.as_str()
    );
    let mut context = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    // NameSpaceOID
    context.update(&[
        0x6b, 0xa7, 0xb8, 0x12, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30,
        0xc8,
    ]);
    context.update(key.as_bytes());
    // Graph can omit the change key on a removal. A stale removal from
    // the old folder must not consume the current folder's delete receipt.
    if item.kind == ItemKind::Mail && item.change == Change::Delete && item.version.is_empty() {
        context.update(b"\0");
        context.update(item.folder_id.as_bytes());
    }
    let digest = context.finish();
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest.as_ref()[..16]);
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = imap::hex(&b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// Progress counters of one connector phase (`phaseProgress`).
#[derive(Default)]
struct Progress {
    items_done: i64,
    items_failed: i64,
    imported: i64,
    updated: i64,
    moved: i64,
    deleted: i64,
    unchanged: i64,
    replayed: i64,
    current_folder: Option<String>,
    /// Go's `currentFolder` (starts empty, so an empty path never reports).
    tracked_folder: String,
}
impl Progress {
    fn json(&self) -> Value {
        let mut m = serde_json::Map::new();
        m.insert("items_done".into(), self.items_done.into());
        m.insert("items_failed".into(), self.items_failed.into());
        m.insert("imported".into(), self.imported.into());
        m.insert("updated".into(), self.updated.into());
        m.insert("moved".into(), self.moved.into());
        m.insert("deleted".into(), self.deleted.into());
        m.insert("unchanged".into(), self.unchanged.into());
        m.insert("replayed".into(), self.replayed.into());
        if let Some(folder) = &self.current_folder {
            m.insert("current_folder".into(), folder.clone().into());
        }
        Value::Object(m)
    }
    fn count(&mut self, outcome: &str) {
        match outcome {
            "imported" => self.imported += 1,
            "updated" => self.updated += 1,
            "moved" => self.moved += 1,
            "deleted" => self.deleted += 1,
            "unchanged" => self.unchanged += 1,
            "replayed" => self.replayed += 1,
            _ => {}
        }
    }
}

enum Source {
    Imap(ImapConnector),
    Ews(ews::EwsConnector),
    M365(m365::M365Connector),
}

impl Source {
    async fn identity(&mut self) -> Result<(String, String, String), String> {
        match self {
            Source::Imap(c) => c.identity().map(|(k, d)| ("imap".to_owned(), k, d)),
            Source::Ews(c) => c.identity().map(|(k, d)| ("ews".into(), k, d)),
            Source::M365(c) => c.identity().await.map(|(k, d)| ("m365".into(), k, d)),
        }
    }
    async fn next_batch(&mut self) -> Result<Option<Batch>, String> {
        match self {
            Source::Imap(c) => c.next_batch().await,
            Source::Ews(c) => c.next_batch().await,
            Source::M365(c) => c.next_batch().await,
        }
    }
}

/// Why a connector phase ended without finishing.
enum Stop {
    Cancelled,
    Paused,
    Failed(String),
}

#[derive(Debug, PartialEq, Eq)]
enum PauseAction {
    Paused,
    Rejected(String),
    Retry(std::time::Duration),
    Fail(String),
}

fn pause_action(attempt: u8, result: Result<String, String>) -> PauseAction {
    let error = match result {
        Ok(status) if status == "paused" => return PauseAction::Paused,
        Ok(status) => format!("unexpected pause status {status:?}"),
        // Match format_pg_error's suffix. The reducer rejects inactive or missing
        // jobs, and its unconditional fail transition could overwrite a saved pause.
        Err(e) if e.ends_with("(SQLSTATE BZ048)") || e.ends_with("(SQLSTATE BZ049)") => {
            return PauseAction::Rejected(e);
        }
        Err(e) => e,
    };
    match attempt {
        1 => PauseAction::Retry(std::time::Duration::from_millis(50)),
        2 => PauseAction::Retry(std::time::Duration::from_millis(100)),
        _ => PauseAction::Fail(error),
    }
}

impl Orchestrator {
    pub fn new(config: Config) -> Self {
        Self::with_provider_client(config, None)
    }
    /// Supply a trusted HTTPS transport to the provider oracle, keeping endpoint selection in the connector.
    pub fn with_provider_client(config: Config, provider_client: Option<reqwest::Client>) -> Self {
        Orchestrator(Arc::new(Inner {
            key: codec::derive_key(&config.root, "migration"),
            system_key: codec::derive_key(&config.root, "system"),
            db: config.db,
            store: config.store,
            root: config.root,
            dialer: config.dialer,
            provider_client,
            dispatcher: config.dispatcher,
            active: Mutex::new(HashMap::new()),
            stopping: Default::default(),
        }))
    }

    /// `StartJob`: begin a job on a background task.
    pub fn start_job(&self, id: i64) -> Result<(), String> {
        let mut active = self
            .0
            .active
            .lock()
            .map_err(|_| "active jobs unavailable")?;
        self.start_job_locked(&mut active, id)
    }

    fn start_job_locked(
        &self,
        active: &mut HashMap<i64, Arc<JobState>>,
        id: i64,
    ) -> Result<(), String> {
        if active.contains_key(&id) {
            return Err(format!("job {id} is already running"));
        }
        let (cancel, _) = watch::channel(false);
        let (pause, _) = watch::channel(false);
        let js = Arc::new(JobState {
            cancel,
            pause,
            resume_requested: AtomicBool::new(false),
        });
        active.insert(id, js.clone());
        let inner = self.0.clone();
        tokio::spawn(async move {
            inner.clone().run_job(id, js.clone()).await;
            // Cleanup can remove this task even if the lock is poisoned. Admission
            // and resume still reject a poisoned map.
            let mut active = inner.active.lock().unwrap_or_else(PoisonError::into_inner);
            if active.get(&id).is_some_and(|cur| Arc::ptr_eq(cur, &js)) {
                active.remove(&id);
            }
        });
        Ok(())
    }

    fn state(&self, id: i64) -> Option<Arc<JobState>> {
        self.0
            .active
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&id)
            .cloned()
    }

    pub fn cancel_job(&self, id: i64) -> Result<(), String> {
        let js = self
            .state(id)
            .ok_or_else(|| format!("job {id} is not running"))?;
        js.request_cancel();
        Ok(())
    }

    pub fn pause_job(&self, id: i64) -> Result<(), String> {
        let js = self
            .state(id)
            .ok_or_else(|| format!("job {id} is not running"))?;
        js.request_pause();
        Ok(())
    }

    /// `ResumeJob`: if the job is currently pausing/tearing down, request a race-free
    /// resume before it leaves `active`; if it is already running normally, acknowledge;
    /// if its task already exited (e.g. paused), start it again (#229, #317).
    pub fn resume_job(&self, id: i64) -> Result<(), String> {
        let mut active = self
            .0
            .active
            .lock()
            .map_err(|_| "active jobs unavailable")?;
        match active.get(&id).cloned() {
            Some(js) => {
                if js.paused() {
                    js.resume_requested.store(true, Ordering::SeqCst);
                }
                Ok(())
            }
            None => self.start_job_locked(&mut active, id),
        }
    }

    pub fn is_running(&self, id: i64) -> bool {
        self.state(id).is_some()
    }

    /// `Shutdown`: ask every running job to pause cleanly and exit (#229, #317).
    pub fn shutdown(&self) {
        self.0.stopping.store(true, Ordering::SeqCst);
        let jobs: Vec<_> = self
            .0
            .active
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        for js in jobs {
            js.request_pause();
        }
    }

    /// Store raw migration inputs; the HTTP caller first proves job ownership.
    pub async fn store_upload(
        &self,
        id: i64,
        ics: Option<&[u8]>,
        vcf: Option<&[u8]>,
    ) -> Result<(), String> {
        for (suffix, data) in [("ics", ics), ("vcf", vcf)] {
            if let Some(data) = data.filter(|bytes| !bytes.is_empty()) {
                self.0
                    .store
                    .put(
                        &format!("migration/upload/{id}/{suffix}"),
                        data,
                        "application/octet-stream",
                    )
                    .await
                    .map_err(|error| format!("store {suffix} upload: {error}"))?;
            }
        }
        Ok(())
    }

    pub fn encryption_key(&self) -> Option<[u8; 32]> {
        self.0.key
    }

    pub fn dialer(&self) -> Dialer {
        self.0.dialer.clone()
    }

    pub fn ews(&self, cfg: ews::EwsConfig) -> Result<ews::EwsConnector, String> {
        match &self.0.provider_client {
            Some(c) => ews::EwsConnector::with_client(cfg, c.clone()),
            None => ews::EwsConnector::new(cfg),
        }
    }
    pub fn m365(&self, cfg: m365::M365Config) -> Result<m365::M365Connector, String> {
        match &self.0.provider_client {
            Some(c) => Ok(m365::M365Connector::with_client(cfg, c.clone())),
            None => m365::M365Connector::new(cfg),
        }
    }

    /// Test seam (#536): the legacy-arm calendar/contact projection of one source object for
    /// the job's target mailbox (the `mail_migration_source_identity` OFF path).
    #[doc(hidden)]
    pub async fn project_legacy_aux(
        &self,
        id: i64,
        mailbox: i64,
        item: &SourceItem,
    ) -> Result<String, String> {
        let db = self.0.db();
        self.0
            .import_aux_item(&db, id, mailbox, item, false, None)
            .await
    }

    pub fn worker(&self) -> &WorkerPool {
        &self.0.db
    }

    /// Go's `orchestrate`, the one seam every job mutation (and its terminal webhook
    /// event) flows through; the runner's phases and the oracle both enter here.
    pub async fn orchestrate(
        &self,
        id: i64,
        phase: &str,
        patch: Option<Value>,
    ) -> Result<String, String> {
        let db = self.0.db();
        self.0.orchestrate(&db, id, phase, patch).await
    }

    /// `RecoverStuckJobs` at startup.
    pub async fn recover_stuck(&self) -> Result<usize, String> {
        let rows = self
            .0
            .db()
            .query("SELECT migration_recover_stuck()::text", &[])
            .await?;
        let text: String = rows[0].get(0);
        let v: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        let count = v["ids"].as_array().map_or(0, Vec::len);
        if count > 0 {
            for event in v["terminal_events"].as_array().into_iter().flatten() {
                let job = event["job_id"].as_i64().unwrap_or_default();
                self.0.dispatch_terminal_event(job, event).await;
            }
        }
        Ok(count)
    }
}

impl Inner {
    fn db(&self) -> Db {
        Db(self.db.clone())
    }

    /// `orchestrate`: the single seam for every `migration_jobs` mutation. The
    /// reducer's own error is returned; Go callers ignore it.
    async fn orchestrate(
        &self,
        db: &Db,
        id: i64,
        phase: &str,
        patch: Option<Value>,
    ) -> Result<String, String> {
        let patch = patch.map_or_else(|| "null".to_owned(), |v| v.to_string());
        let rows = db
            .query(
                "SELECT migration_orchestrate($1, $2, $3::text::jsonb)::text",
                &[
                    (&id, Type::INT8),
                    (&phase, Type::TEXT),
                    (&patch, Type::TEXT),
                ],
            )
            .await
            .inspect_err(|e| {
                eprintln!("migration: orchestrate failed job_id={id} phase={phase} error={e}")
            })?;
        let text: String = rows[0].get(0);
        let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        self.dispatch_terminal_event(id, &v).await;
        Ok(v["status"].as_str().unwrap_or_default().to_owned())
    }

    /// `dispatchTerminalEvent`: the reducer names the terminal event; one it already
    /// enrolled in the publication outbox is not dispatched again. A mailbox-scoped job
    /// fans out to the mailbox's subscribers, any other to the subject user's.
    async fn dispatch_terminal_event(&self, job_id: i64, event: &Value) {
        let kind = event["event_type"].as_str().unwrap_or_default();
        let user = event["subject_user_id"].as_i64().unwrap_or_default();
        let Some(dispatcher) = &self.dispatcher else {
            return;
        };
        if event["publication_enrolled"].as_bool().unwrap_or(false) || kind.is_empty() || user == 0
        {
            return;
        }
        let cloud = crate::webhook::CloudEvent::new(
            "mailserver/gateway",
            kind,
            json!({ "job_id": job_id }),
        );
        match event["subject_mailbox_id"].as_i64() {
            Some(mailbox) => dispatcher.dispatch_for_mailbox(user, mailbox, &cloud).await,
            None => dispatcher.dispatch_for_user(user, &cloud).await,
        }
    }

    async fn update_progress(&self, db: &Db, id: i64, phase: &str, data: Value) {
        let _ = self
            .orchestrate(db, id, "progress", Some(json!({"progress": {phase: data}})))
            .await;
    }

    async fn load_job(&self, db: &Db, id: i64) -> Option<JobRow> {
        let rows = db
            .query(
                "SELECT user_id, target_mailbox_id, source_type, source_config_enc, status, conflict_strategy \
                 FROM migration_jobs WHERE id = $1",
                &[(&id, Type::INT8)],
            )
            .await
            .ok()?;
        let r = rows.first()?;
        Some(JobRow {
            user_id: r.get(0),
            target_mailbox_id: r.try_get::<_, Option<i64>>(1).ok().flatten(),
            source_type: r.get(2),
            config_enc: r.get(3),
            status: r.get(4),
            conflict_strategy: r.get(5),
        })
    }

    /// `loadLegacySourceResume`: `{"uids": {...}, "delta": {...}}` or a flat folder map.
    async fn load_resume(&self, db: &Db, id: i64) -> BTreeMap<String, i64> {
        let raw: String = db
            .query(
                "SELECT COALESCE(resume_cursor, '{}') FROM migration_jobs WHERE id = $1",
                &[(&id, Type::INT8)],
            )
            .await
            .ok()
            .and_then(|r| r.first().map(|r| r.get(0)))
            .unwrap_or_default();
        let v: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
        let ints = |m: &Value| -> Option<BTreeMap<String, i64>> {
            m.as_object()?
                .iter()
                .map(|(k, v)| Some((k.clone(), v.as_i64()?)))
                .collect()
        };
        if let Some(uids) = v.get("uids").and_then(ints) {
            let delta = v
                .get("delta")
                .and_then(Value::as_object)
                .map_or(0, |m| m.len());
            if !uids.is_empty() || delta > 0 {
                return uids;
            }
        } else if v
            .get("delta")
            .and_then(Value::as_object)
            .is_some_and(|m| !m.is_empty())
        {
            return BTreeMap::new();
        }
        ints(&v).unwrap_or_default()
    }

    async fn acquire_job_lease(&self, id: i64) -> Result<Option<WorkerSessionLock>, String> {
        self.db
            .try_session_lock(&format!("migration-job:{id}"))
            .await
    }

    async fn release_job_lease(lease: &mut Option<WorkerSessionLock>) {
        if let Some(lease) = lease.take() {
            let _ = lease.release().await;
        }
    }

    async fn run_job(self: Arc<Self>, id: i64, js: Arc<JobState>) {
        // #317 item 8: hold a dedicated session-level advisory lock for the entire
        // execution of this job so `migration_recover_stuck()` on a starting peer
        // process never fails an active job owned by another live process, and two
        // processes can never execute the same job concurrently.
        let mut lease = match self.acquire_job_lease(id).await {
            Ok(Some(lease)) => Some(lease),
            Ok(None) => {
                eprintln!("migration: job lease already held by another process job_id={id}");
                return;
            }
            Err(e) => {
                eprintln!("migration: failed to acquire job lease lock job_id={id} error={e}");
                return;
            }
        };
        self.run_job_leased(id, &js, &mut lease).await;
        // Release the PostgreSQL advisory lock synchronously BEFORE `start_job_locked`'s
        // wrapper removes `id` from `self.active`, so an immediate `/resume` or `/retry`
        // that spawns a new task can never collide with async connection teardown.
        Self::release_job_lease(&mut lease).await;
    }

    async fn run_job_leased(
        &self,
        id: i64,
        js: &Arc<JobState>,
        lease: &mut Option<WorkerSessionLock>,
    ) {
        let db = self.db();
        loop {
            let Some(job) = self.load_job(&db, id).await else {
                eprintln!("migration: load job failed job_id={id}");
                return;
            };
            let resume = self.load_resume(&db, id).await;
            // #229 item 2 & #317 item 9: honor start/resume transition errors (e.g. BZ048
            // on terminal jobs or domain concurrency limit) instead of continuing into the
            // connector and importing duplicate data while status remains terminal.
            let phase = if job.status == "paused" {
                "resume"
            } else {
                "start"
            };
            if let Err(e) = self.orchestrate(&db, id, phase, None).await {
                eprintln!("migration: aborting job_id={id} phase={phase} rejected: {e}");
                return;
            }
            if js.cancelled() {
                self.finalize_cancel(&db, id).await;
                return;
            }
            if js.paused() {
                if self.finalize_pause(&db, id, js, lease).await {
                    continue;
                }
                return;
            }
            let single = matches!(job.source_type.as_str(), "imap" | "ews" | "m365")
                || job
                    .source_type
                    .split('|')
                    .map(str::trim)
                    .any(|s| s == "imap");
            if single {
                let source = self
                    .create_source(
                        &db,
                        if job.source_type.contains('|') {
                            "imap"
                        } else {
                            &job.source_type
                        },
                        job.config_enc.as_deref(),
                    )
                    .await;
                let mut source = match source {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("migration: create connector failed job_id={id} error={e}");
                        let _ = self
                            .orchestrate(
                                &db,
                                id,
                                "fail",
                                Some(json!({"errors": [format!("connector: {e}")]})),
                            )
                            .await;
                        return;
                    }
                };
                match self
                    .connector_phase(&db, id, &mut source, resume.clone(), js)
                    .await
                {
                    Err(Stop::Cancelled) => {
                        self.finalize_cancel(&db, id).await;
                        return;
                    }
                    Err(Stop::Paused) => {
                        if self.finalize_pause(&db, id, js, lease).await {
                            continue;
                        }
                        return;
                    }
                    Err(Stop::Failed(e)) => {
                        if js.cancelled() {
                            self.finalize_cancel(&db, id).await;
                            return;
                        }
                        if js.paused() {
                            if self.finalize_pause(&db, id, js, lease).await {
                                continue;
                            }
                            return;
                        }
                        let _ = self
                            .orchestrate(&db, id, "fail", Some(json!({"errors": [e]})))
                            .await;
                        return;
                    }
                    Ok(()) => {}
                }
                if js.cancelled() {
                    self.finalize_cancel(&db, id).await;
                    return;
                }
                if js.paused() {
                    if self.finalize_pause(&db, id, js, lease).await {
                        continue;
                    }
                    return;
                }
            }
            let mut resumed_during_upload = false;
            for phase in ["ics", "vcf"] {
                if job
                    .source_type
                    .split('|')
                    .map(str::trim)
                    .any(|s| s == phase)
                {
                    // Keep cancellation and pause subscribed while upload I/O is pending.
                    let outcome = tokio::select! {
                        biased;
                        _ = js.wait_cancel() => Err(Stop::Cancelled),
                        _ = js.wait_pause() => Err(Stop::Paused),
                        _ = self.upload_phase(&db, id, &job, phase) => Ok(()),
                    };
                    match outcome {
                        Err(Stop::Cancelled) => {
                            self.finalize_cancel(&db, id).await;
                            return;
                        }
                        Err(Stop::Paused) => {
                            if self.finalize_pause(&db, id, js, lease).await {
                                resumed_during_upload = true;
                                break;
                            }
                            return;
                        }
                        _ => {}
                    }
                    if js.cancelled() {
                        self.finalize_cancel(&db, id).await;
                        return;
                    }
                    if js.paused() {
                        if self.finalize_pause(&db, id, js, lease).await {
                            resumed_during_upload = true;
                            break;
                        }
                        return;
                    }
                }
            }
            if resumed_during_upload {
                continue;
            }
            // #229 item 2: check final complete transition error so an unexpected
            // failure is surfaced instead of leaving the job stranded in fetching.
            if let Err(e) = self.orchestrate(&db, id, "complete", None).await {
                eprintln!("migration: complete transition failed job_id={id} error={e}");
                if !e.contains("BZ048") && !e.contains("BZ049") {
                    let _ = self
                        .orchestrate(
                            &db,
                            id,
                            "fail",
                            Some(json!({"errors": [format!("complete: {e}")]})),
                        )
                        .await;
                }
            }
            break;
        }
    }

    async fn finalize_cancel(&self, db: &Db, id: i64) {
        let _ = self.orchestrate(db, id, "cancel", None).await;
    }

    /// Hold the lease through pause retries and any fallback failure write.
    /// Release it before removing the job from `active` so a new task cannot
    /// collide with lock teardown. Only a confirmed pause can hand off to a
    /// racing resume by reacquiring the lease and returning `true` (#229, #317).
    async fn finalize_pause(
        &self,
        db: &Db,
        id: i64,
        js: &Arc<JobState>,
        lease: &mut Option<WorkerSessionLock>,
    ) -> bool {
        let mut attempt = 1;
        let paused = loop {
            if js.cancelled() {
                self.finalize_cancel(db, id).await;
                return false;
            }
            let result = self.orchestrate(db, id, "pause", None).await;
            match pause_action(attempt, result) {
                PauseAction::Paused => break true,
                PauseAction::Rejected(e) => {
                    eprintln!(
                        "migration: pause rejected for inactive or missing job_id={id} error={e}"
                    );
                    break false;
                }
                PauseAction::Retry(delay) => {
                    tokio::time::sleep(delay).await;
                    attempt += 1;
                }
                PauseAction::Fail(e) => {
                    eprintln!("migration: pause retries exhausted job_id={id} error={e}");
                    let patch = json!({"errors": [format!("pause: {e}")]});
                    if let Err(err) = self.orchestrate(db, id, "fail", Some(patch)).await {
                        eprintln!(
                            "migration: failed to record pause failure, releasing lease with \
                             unknown status job_id={id} error={err}"
                        );
                    }
                    break false;
                }
            }
        };
        Self::release_job_lease(lease).await;
        let Ok(mut active) = self.active.lock() else {
            eprintln!("migration: active jobs lock poisoned, skipping resume job_id={id}");
            return false;
        };
        if js.cancelled() {
            drop(active);
            self.finalize_cancel(db, id).await;
            return false;
        }
        if paused && js.resume_requested.swap(false, Ordering::SeqCst) {
            js.clear_pause();
            drop(active);
            match self.acquire_job_lease(id).await {
                Ok(Some(new_lease)) => {
                    *lease = Some(new_lease);
                    if js.cancelled() {
                        self.finalize_cancel(db, id).await;
                        return false;
                    }
                    return true;
                }
                Ok(None) => {
                    eprintln!("migration: job lease already held by another process job_id={id}");
                    return false;
                }
                Err(e) => {
                    eprintln!(
                        "migration: failed to re-acquire job lease lock job_id={id} error={e}"
                    );
                    return false;
                }
            }
        }
        if active.get(&id).is_some_and(|cur| Arc::ptr_eq(cur, js)) {
            active.remove(&id);
        }
        false
    }

    async fn create_source(
        &self,
        db: &Db,
        source_type: &str,
        config_enc: Option<&[u8]>,
    ) -> Result<Source, String> {
        let config = self.decrypt_job_config(config_enc)?;
        let use_global = config
            .get("use_global_auth")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        match source_type {
            "imap" => {
                let cfg = self.imap_config(db, &config, use_global).await?;
                Ok(Source::Imap(ImapConnector::new(cfg, self.dialer.clone())))
            }
            "ews" => {
                let cfg = self.ews_config(db, &config, use_global).await?;
                let connector = match &self.provider_client {
                    Some(c) => ews::EwsConnector::with_client(cfg, c.clone()),
                    None => ews::EwsConnector::new(cfg),
                }?;
                Ok(Source::Ews(connector))
            }
            "m365" => {
                let cfg = self.m365_config(db, &config, use_global).await?;
                let connector = match &self.provider_client {
                    Some(c) => m365::M365Connector::with_client(cfg, c.clone()),
                    None => m365::M365Connector::new(cfg)?,
                };
                Ok(Source::M365(connector))
            }
            _ => {
                let cfg = self.imap_config(db, &config, use_global).await?;
                Ok(Source::Imap(ImapConnector::new(cfg, self.dialer.clone())))
            }
        }
    }

    /// `DecryptConfigAny` into the job wrapper.
    fn decrypt_job_config(&self, enc: Option<&[u8]>) -> Result<Value, String> {
        let err = |e: &str| format!("decrypt job config: {e}");
        let Some(data) = enc.filter(|d| !d.is_empty()) else {
            return Err(err(
                "job configuration is unavailable (terminal or cleared)",
            ));
        };
        let key = self.key.ok_or_else(|| err("cipher: invalid key size"))?;
        if data.len() < 12 {
            return Err(err("migration: ciphertext too short"));
        }
        let plain =
            codec::open(data, &key).ok_or_else(|| err("cipher: message authentication failed"))?;
        serde_json::from_slice(&plain).map_err(|e| err(&e.to_string()))
    }

    async fn imap_config(
        &self,
        db: &Db,
        job: &Value,
        use_global: bool,
    ) -> Result<ImapConfig, String> {
        let s = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
        let list = |v: &Value, k: &str| -> Vec<String> {
            v.get(k)
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .map(|x| x.as_str().unwrap_or("").to_owned())
                        .collect()
                })
                .unwrap_or_default()
        };
        let imap = job.get("imap").filter(|v| !v.is_null());
        let cred = |v: &Value| v.get("credentials").cloned().unwrap_or(Value::Null);
        let cfg = if use_global {
            let rows = db
                .query(
                    "SELECT value::text FROM system_config WHERE key = 'imap.defaults'",
                    &[],
                )
                .await
                .map_err(|e| {
                    format!("merge global config: no global IMAP config in system_config: {e}")
                })?;
            let Some(row) = rows.first() else {
                return Err("merge global config: no global IMAP config in system_config: no rows in result set".into());
            };
            let text: String = row.get(0);
            let global: Value = serde_json::from_str(&text)
                .map_err(|e| format!("merge global config: parse global IMAP config: {e}"))?;
            let mut cfg = ImapConfig {
                host: s(&global, "host"),
                port: global.get("port").and_then(Value::as_i64).unwrap_or(0),
                tls_mode: s(&global, "tls_mode"),
                private_hosts: list(&global, "private_hosts"),
                private_cidrs: list(&global, "private_cidrs"),
                ..Default::default()
            };
            if let Some(imap) = imap {
                if !s(imap, "host").is_empty() {
                    cfg.host = s(imap, "host");
                }
                let port = imap.get("port").and_then(Value::as_i64).unwrap_or(0);
                if port != 0 {
                    cfg.port = port;
                }
                if !s(imap, "tls_mode").is_empty() {
                    cfg.tls_mode = s(imap, "tls_mode");
                }
                let c = cred(imap);
                if !s(&c, "username").is_empty() {
                    cfg.username = s(&c, "username");
                    cfg.password = s(&c, "password");
                }
            }
            if cfg.host.is_empty() {
                return Err("merge global config: IMAP host is required".into());
            }
            // Owner-approved security fix 2026-11-05 (#547): the host above may be the caller's
            // own (a self-service job overrides it), so the administrator's private-network
            // allowlist must never ride along; only an administrator-created job
            // (`self_service: false`) inherits it. A job without the marker is treated as the
            // caller's. Frozen Go inherited it for every job, letting a user reach any internal
            // host the admin had allowlisted.
            let admin_job = job.get("self_service").and_then(Value::as_bool) == Some(false);
            if !admin_job {
                cfg.private_hosts.clear();
                cfg.private_cidrs.clear();
            }
            refuse_plaintext(&cfg, admin_job)?;
            cfg
        } else {
            // A legacy bare-config blob has no wrapper fields.
            let inner = imap.unwrap_or(job);
            let c = cred(inner);
            let cfg = ImapConfig {
                host: s(inner, "host"),
                port: inner.get("port").and_then(Value::as_i64).unwrap_or(0),
                tls_mode: s(inner, "tls_mode"),
                private_hosts: list(inner, "private_hosts"),
                private_cidrs: list(inner, "private_cidrs"),
                username: s(&c, "username"),
                password: s(&c, "password"),
            };
            if !cfg.private_hosts.is_empty() || !cfg.private_cidrs.is_empty() {
                return Err("migration private-network policy is administrator-owned; per-job privateHosts/privateCIDRs are not accepted".into());
            }
            refuse_plaintext(
                &cfg,
                job.get("self_service").and_then(Value::as_bool) == Some(false),
            )?;
            cfg
        };
        Ok(cfg)
    }

    /// `runConnectorPhase` for the mail-bearing sources.
    async fn connector_phase(
        &self,
        db: &Db,
        id: i64,
        source: &mut Source,
        resume: BTreeMap<String, i64>,
        js: &JobState,
    ) -> Result<(), Stop> {
        let mailbox: i64 = db
            .query(
                "SELECT target_mailbox_id FROM migration_jobs WHERE id = $1",
                &[(&id, Type::INT8)],
            )
            .await
            .ok()
            .and_then(|r| {
                r.first()
                    .and_then(|r| r.try_get::<_, Option<i64>>(0).ok().flatten())
            })
            .unwrap_or(0);
        if mailbox == 0 {
            return Err(Stop::Failed("migration target mailbox is missing".into()));
        }
        let (source_type, mailbox_key, digest) = source
            .identity()
            .await
            .map_err(|e| Stop::Failed(format!("resolve source mailbox: {e}")))?;
        let generation = self
            .bind_source(db, id, &source_type, &mailbox_key, &digest)
            .await
            .map_err(Stop::Failed)?;
        let (_, k2, d2) = source
            .identity()
            .await
            .map_err(|e| Stop::Failed(format!("revalidate source mailbox: {e}")))?;
        if k2 != mailbox_key || d2 != digest {
            return Err(Stop::Failed(
                "source mailbox changed between preflight and enumeration".into(),
            ));
        }
        let durable = self
            .load_checkpoints(db, id, generation, mailbox)
            .await
            .map_err(Stop::Failed)?;
        match source {
            Source::Imap(c) => c.restore(&resume, &durable).map_err(Stop::Failed)?,
            Source::Ews(c) => {
                let delta = self
                    .load_delta(db, id, mailbox)
                    .await
                    .map_err(Stop::Failed)?;
                c.restore(&delta, &durable).map_err(Stop::Failed)?;
            }
            Source::M365(c) => {
                let delta = self
                    .load_delta(db, id, mailbox)
                    .await
                    .map_err(Stop::Failed)?;
                c.restore(&delta, &durable).map_err(Stop::Failed)?;
            }
        }
        let mut progress = Progress::default();
        let mut last_save = std::time::Instant::now();
        loop {
            if js.cancelled() {
                self.update_progress(db, id, "connector", progress.json())
                    .await;
                return Err(Stop::Cancelled);
            }
            if js.paused() {
                self.update_progress(db, id, "connector", progress.json())
                    .await;
                return Err(Stop::Paused);
            }
            let batch = tokio::select! {
                biased;
                _ = js.wait_cancel() => Err(Stop::Cancelled),
                _ = js.wait_pause() => Err(Stop::Paused),
                b = source.next_batch() => b.map_err(Stop::Failed),
            };
            let batch = match batch {
                Ok(Some(batch)) => batch,
                Ok(None) => break,
                Err(stop) => {
                    // Progress is saved before the failure is reported.
                    self.update_progress(db, id, "connector", progress.json())
                        .await;
                    return Err(stop);
                }
            };
            let result = self
                .handle_batch(db, id, mailbox, js, batch, &mut progress, true, generation)
                .await;
            if let Err(stop) = result {
                self.update_progress(db, id, "connector", progress.json())
                    .await;
                return Err(stop);
            }
            if last_save.elapsed() > std::time::Duration::from_secs(10) {
                self.update_progress(db, id, "connector", progress.json())
                    .await;
                last_save = std::time::Instant::now();
            }
        }
        self.update_progress(db, id, "connector", progress.json())
            .await;
        self.thread_reconcile(db, id).await.map_err(Stop::Failed)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_batch(
        &self,
        db: &Db,
        id: i64,
        mailbox: i64,
        js: &JobState,
        batch: Batch,
        progress: &mut Progress,
        use_identity: bool,
        generation: i64,
    ) -> Result<(), Stop> {
        for mut item in dedupe(batch.items) {
            if js.cancelled() {
                return Err(Stop::Cancelled);
            }
            if js.paused() {
                return Err(Stop::Paused);
            }
            if item.object_id.is_empty() {
                return Err(Stop::Failed(format!(
                    "connector returned {} object without immutable source id",
                    item.kind.as_str()
                )));
            }
            if item.change == Change::Delete && !use_identity {
                continue;
            }
            let folder_key = item.folder_path.join("/");
            if folder_key != progress.tracked_folder {
                progress.tracked_folder = folder_key.clone();
                progress.current_folder = Some(folder_key);
            }
            match item.kind {
                ItemKind::Mail => {
                    match self
                        .import_mail_item(db, id, mailbox, &mut item, use_identity)
                        .await
                    {
                        Ok(outcome) => progress.count(&outcome),
                        Err(e) => {
                            progress.items_failed += 1;
                            return Err(Stop::Failed(format!(
                                "import source object {}: {e}",
                                imap::go_quote(&item.object_id)
                            )));
                        }
                    }
                }
                ItemKind::Calendar | ItemKind::Contact => {
                    let series = item.meeting_series(&batch.checkpoint).map_err(|e| {
                        progress.items_failed += 1;
                        Stop::Failed(e.into())
                    })?;
                    match self
                        .import_aux_item(db, id, mailbox, &item, use_identity, series.as_ref())
                        .await
                    {
                        Ok(outcome) => progress.count(&outcome),
                        Err(error) => {
                            progress.items_failed += 1;
                            let kind = if item.kind == ItemKind::Calendar {
                                "event"
                            } else {
                                "contact"
                            };
                            return Err(Stop::Failed(format!(
                                "import source {kind} {}: {error}",
                                imap::go_quote(&item.object_id)
                            )));
                        }
                    }
                }
            }
            progress.items_done += 1;
        }
        self.commit_checkpoint(
            db,
            id,
            &batch.checkpoint,
            generation,
            progress.items_done,
            use_identity,
        )
        .await
        .map_err(Stop::Failed)
    }

    async fn commit_checkpoint(
        &self,
        db: &Db,
        id: i64,
        checkpoint: &Checkpoint,
        generation: i64,
        committed: i64,
        use_identity: bool,
    ) -> Result<(), String> {
        if use_identity {
            let (scope, legacy, kind, value) = checkpoint.candidate();
            if scope.is_empty() || legacy.is_empty() || kind.is_empty() {
                return Err("source session returned an incomplete checkpoint candidate".into());
            }
            let value = value.to_string();
            db.query(
                "SELECT migration_checkpoint_commit_v2($1,$2,$3,$4,$5::text::jsonb,$6,$7)::text",
                &[
                    (&id, Type::INT8),
                    (&scope, Type::TEXT),
                    (&legacy, Type::TEXT),
                    (&kind, Type::TEXT),
                    (&value, Type::TEXT),
                    (&generation, Type::INT8),
                    (&committed, Type::INT8),
                ],
            )
            .await
            .map_err(|e| format!("commit {kind} checkpoint {}: {e}", imap::go_quote(&scope)))?;
            return Ok(());
        }
        if let Some(patch) = checkpoint.legacy_patch() {
            let _ = self.orchestrate(db, id, "progress", Some(patch)).await;
        }
        Ok(())
    }

    async fn bind_source(
        &self,
        db: &Db,
        id: i64,
        source_type: &str,
        key: &str,
        digest: &str,
    ) -> Result<i64, String> {
        let rows = db
            .query(
                "SELECT migration_source_bind($1,$2,$3,$4)::text",
                &[
                    (&id, Type::INT8),
                    (&source_type, Type::TEXT),
                    (&key, Type::TEXT),
                    (&digest, Type::TEXT),
                ],
            )
            .await
            .map_err(|e| format!("bind source mailbox: {e}"))?;
        let instance: String = rows[0].get(0);
        let rows = db
            .query(
                "SELECT generation FROM migration_source_instances WHERE id=$1::text::uuid",
                &[(&instance, Type::TEXT)],
            )
            .await
            .map_err(|e| format!("read source generation: {e}"))?;
        Ok(rows[0].get(0))
    }

    async fn load_checkpoints(
        &self,
        db: &Db,
        id: i64,
        generation: i64,
        mailbox: i64,
    ) -> Result<Vec<(String, String, Value)>, String> {
        let rows = db
            .query(
                "SELECT scope_key, cursor_kind, cursor_value::text FROM migration_checkpoints c \
                 JOIN migration_jobs j ON j.id=c.job_id AND j.target_mailbox_id=$3 \
                 WHERE c.job_id=$1 AND source_generation=$2 ORDER BY scope_key, cursor_kind",
                &[
                    (&id, Type::INT8),
                    (&generation, Type::INT8),
                    (&mailbox, Type::INT8),
                ],
            )
            .await?;
        rows.iter()
            .map(|r| {
                let invalid = "invalid durable migration checkpoint";
                let value: String = r.try_get(2).map_err(|_| invalid)?;
                Ok((
                    r.try_get(0).map_err(|_| invalid)?,
                    r.try_get(1).map_err(|_| invalid)?,
                    serde_json::from_str(&value).map_err(|_| invalid)?,
                ))
            })
            .collect()
    }

    async fn thread_reconcile(&self, db: &Db, id: i64) -> Result<(), String> {
        db.query(
            "SELECT migration_thread_reconcile_start($1)::text",
            &[(&id, Type::INT8)],
        )
        .await
        .map_err(|e| format!("start thread reconciliation: {e}"))?;
        loop {
            let rows = db
                .query(
                    "SELECT migration_thread_reconcile_batch($1,1000)::text",
                    &[(&id, Type::INT8)],
                )
                .await
                .map_err(|e| format!("reconcile imported threads: {e}"))?;
            let text: String = rows[0].get(0);
            let v: Value = serde_json::from_str(&text)
                .map_err(|e| format!("decode thread reconciliation receipt: {e}"))?;
            let (processed, remaining) = (
                v["processed"].as_i64().unwrap_or(0),
                v["remaining"].as_i64().unwrap_or(0),
            );
            self.update_progress(
                db,
                id,
                "thread_reconcile",
                json!({"processed": processed, "remaining": remaining}),
            )
            .await;
            if remaining == 0 {
                return Ok(());
            }
            if processed == 0 {
                return Err(format!(
                    "thread reconciliation made no progress with {remaining} remaining"
                ));
            }
        }
    }

    /// Go's `importMailItem`.
    async fn import_mail_item(
        &self,
        db: &Db,
        id: i64,
        mailbox: i64,
        item: &mut SourceItem,
        use_identity: bool,
    ) -> Result<String, String> {
        use setjoin_mailboxes::import_export::Strings;
        use setjoin_mailboxes::mimeutil::ImportFields;
        let operation = operation_id(id, item);
        if item.change == Change::Delete {
            return self
                .apply_mail_object(db, id, mailbox, &operation, item, None, None, None)
                .await;
        }
        let fields = ImportFields::parse(&item.raw);
        let message_id = if fields.message_id.is_empty() {
            let mut b = [0u8; 16];
            ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b)
                .map_err(|_| "random".to_owned())?;
            format!("<imported-{}@migration>", imap::hex(&b)).into_bytes()
        } else {
            fields.message_id.clone()
        };
        use sha2::{Digest, Sha256};
        let reference = imap::hex(&Sha256::digest(&item.raw));
        db.query(
            "SELECT public.blob_gc_reactivate($1)",
            &[(&reference, Type::TEXT)],
        )
        .await
        .map_err(|e| format!("blob gc reactivate: {e}"))?;
        self.store
            .put(&reference, &item.raw, "message/rfc822")
            .await
            .map_err(|e| format!("minio upload: {e}"))?;
        let tag = Some(self.ensure_folder(db, mailbox, item).await?);
        let strings = Strings::of(&fields, &message_id)
            .ok_or_else(|| "invalid byte sequence for encoding \"UTF8\"".to_owned())?;
        let size = item.raw.len() as i64;
        if use_identity {
            return self
                .apply_mail_object(
                    db,
                    id,
                    mailbox,
                    &operation,
                    item,
                    Some((&strings, &fields)),
                    tag,
                    Some(&reference),
                )
                .await;
        }
        let message_date = item.flags.message_date();
        let sent_date = item.flags.sent_date();
        self.project_mail(
            db,
            mailbox,
            tag,
            item,
            "SELECT 'imported'::text, import_message($1,$2,$3,$4,$5,$6, \
             $7::text::jsonb,$8::text::jsonb,$9::text::jsonb,$10,$11,$12,$13, \
             $14,$15,$16,$17,$18::text::timestamptz, \
             p_actor_id => NULL, p_domain_scope => NULL, p_sent_at => $19::text::timestamptz)",
            &[
                (&mailbox, Type::INT8),
                (&tag, Type::INT8),
                (&strings.message_id, Type::TEXT),
                (&strings.subject, Type::TEXT),
                (&strings.from_addr, Type::TEXT),
                (&strings.from_name, Type::TEXT),
                (&fields.to_json, Type::TEXT),
                (&fields.cc_json, Type::TEXT),
                (&fields.bcc_json, Type::TEXT),
                (&strings.in_reply_to, Type::TEXT),
                (&strings.references, Type::TEXT),
                (&strings.body_text, Type::TEXT),
                (&strings.body_html, Type::TEXT),
                (&size, Type::INT8),
                (&item.flags.is_read, Type::BOOL),
                (&item.flags.is_flagged, Type::BOOL),
                (&reference, Type::TEXT),
                (&message_date, Type::TEXT),
                (&sent_date, Type::TEXT),
            ],
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn apply_mail_object(
        &self,
        db: &Db,
        id: i64,
        mailbox: i64,
        operation: &str,
        item: &SourceItem,
        parsed: Option<(
            &setjoin_mailboxes::import_export::Strings,
            &setjoin_mailboxes::mimeutil::ImportFields,
        )>,
        tag: Option<i64>,
        raw_ref: Option<&str>,
    ) -> Result<String, String> {
        let change = item.change.as_str();
        let (strings, fields) = match parsed {
            Some((s, f)) => (Some(s), Some(f)),
            None => (None, None),
        };
        let MailPayload {
            to,
            cc,
            bcc,
            size,
            flags,
        } = item.mail_payload(fields);
        let message_date = flags.message_date();
        let sent_date = flags.sent_date();
        self.project_mail(
            db,
            mailbox,
            tag,
            item,
            "SELECT receipt->>'outcome', (receipt->>'targetId')::bigint \
             FROM migration_apply_mail_object_v2($1,$2::text::uuid,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12, \
             $13::text::jsonb,$14::text::jsonb,$15::text::jsonb,$16,$17,$18,$19, \
             $20,$21,$22,$23,$24::text::timestamptz,$25::text::timestamptz) AS result(receipt)",
            &[
                (&id, Type::INT8),
                (&operation, Type::TEXT),
                (&item.object_id, Type::TEXT),
                (&item.version, Type::TEXT),
                (&item.folder_id, Type::TEXT),
                (&change, Type::TEXT),
                (&raw_ref, Type::TEXT),
                (&tag, Type::INT8),
                (&strings.map(|s| s.message_id.as_str()), Type::TEXT),
                (&strings.map(|s| s.subject.as_str()), Type::TEXT),
                (&strings.map(|s| s.from_addr.as_str()), Type::TEXT),
                (&strings.map(|s| s.from_name.as_str()), Type::TEXT),
                (&to, Type::TEXT),
                (&cc, Type::TEXT),
                (&bcc, Type::TEXT),
                (&strings.map(|s| s.in_reply_to.as_str()), Type::TEXT),
                (&strings.map(|s| s.references.as_str()), Type::TEXT),
                (&strings.map(|s| s.body_text.as_str()), Type::TEXT),
                (&strings.map(|s| s.body_html.as_str()), Type::TEXT),
                (&size, Type::INT8),
                (&flags.is_read, Type::BOOL),
                (&flags.is_flagged, Type::BOOL),
                (&raw_ref, Type::TEXT),
                (&message_date, Type::TEXT),
                (&sent_date, Type::TEXT),
            ],
        )
        .await
    }

    /// Both queries return (outcome, target id). Commit any new memberships
    /// with the message so a retry cannot replay a partially tagged import.
    async fn project_mail(
        &self,
        db: &Db,
        mailbox: i64,
        folder: Option<i64>,
        item: &SourceItem,
        sql: &'static str,
        params: &[Param<'_>],
    ) -> Result<String, String> {
        let mut tx = db.begin().await?;
        let result = async {
            let rows = tx.query(sql, params).await.map_err(format_pg_error)?;
            let [row] = rows.as_slice() else {
                return Err("migration reducer omitted result".into());
            };
            let outcome: String = row.try_get(0).map_err(|e| e.to_string())?;
            match outcome.as_str() {
                "imported" | "updated" | "moved" => {
                    let target = row.try_get(1).map_err(|e| e.to_string())?;
                    self.attach_categories(&mut tx, mailbox, folder, target, &item.tags)
                        .await?;
                }
                "replayed" | "unchanged" | "deleted" => {}
                _ => return Err("invalid migration outcome".into()),
            }
            Ok(outcome)
        }
        .await;
        Db::finish(tx, result).await
    }

    async fn attach_categories(
        &self,
        tx: &mut WorkerTx,
        mailbox: i64,
        folder: Option<i64>,
        target: i64,
        tags: &[String],
    ) -> Result<(), String> {
        let mut ids = Vec::new();
        for category in mail_categories(tags) {
            let mut tag = self
                .ensure_tag_path(tx, mailbox, std::slice::from_ref(&category), false)
                .await?;
            if !tag.accepts_category {
                let escaped = [format!("{CATEGORY_PREFIX}{category}")];
                tag = self.ensure_tag_path(tx, mailbox, &escaped, false).await?;
            }
            if Some(tag.id) != folder {
                ids.push(tag.id);
            }
        }
        if ids.is_empty() {
            return Ok(());
        }
        // Read the exact stored partition key, including PostgreSQL precision.
        let rows = tx
            .query(
                "SELECT tag_message(m.id, m.received_at, t.name, m.mailbox_id, 'import', FALSE) \
                 FROM messages m JOIN tags t ON t.mailbox_id = m.mailbox_id \
                 WHERE m.mailbox_id = $1 AND m.id = $2 AND t.id = ANY($3) \
                   AND t.id <> m.folder_id AND t.tag_type = 'user' AND t.exclusive_group IS NULL",
                &[
                    (&mailbox, Type::INT8),
                    (&target, Type::INT8),
                    (&ids, Type::INT8_ARRAY),
                ],
            )
            .await
            .map_err(format_pg_error)?;
        if rows.len() != ids.len() {
            return Err("migration category attachment incomplete".into());
        }
        Ok(())
    }

    async fn ensure_folder(&self, db: &Db, mailbox: i64, item: &SourceItem) -> Result<i64, String> {
        // Only IMAP supplies a nonzero UID. Microsoft names are already
        // qualified at every level, including nested system-folder names.
        let imap = item.uid != 0;
        let path = if imap {
            item.imap_folder_path()
        } else {
            microsoft::tag_path(&item.folder_path)
        };
        let mut tx = db.begin().await?;
        let result = self
            .ensure_tag_path(&mut tx, mailbox, &path, imap)
            .await
            .map(|tag| tag.id);
        Db::finish(tx, result).await
    }

    async fn ensure_tag_path(
        &self,
        tx: &mut WorkerTx,
        mailbox: i64,
        path: &[String],
        imap: bool,
    ) -> Result<MailTag, String> {
        let mut leaf: Option<MailTag> = None;
        'path: for (index, segment) in path.iter().enumerate() {
            if segment.is_empty() {
                continue;
            }
            let parent = leaf.as_ref().map(|tag| tag.id);
            let mut name = segment.clone();
            loop {
                let rows = tx
                    .query(
                        "SELECT id, tag_type = 'user' AND exclusive_group IS NULL, parent_id \
                         FROM tags WHERE mailbox_id = $1 AND name = $2 LIMIT 1",
                        &[(&mailbox, Type::INT8), (&name, Type::TEXT)],
                    )
                    .await
                    .map_err(format_pg_error)?;
                let Some(row) = rows.first() else {
                    break;
                };
                let existing: Option<i64> = row.try_get(2).map_err(|e| e.to_string())?;
                if !imap || existing == parent {
                    leaf = Some(MailTag::from_row(row)?);
                    continue 'path;
                }
                if name != *segment {
                    return Err("IMAP folder path conflicts with another parent".into());
                }
                name = qualified_imap_name(&path[..=index]);
            }
            let color = hash_color(&name);
            let order = (path.len() * 10) as i32;
            let rows = tx
                .query(
                    "INSERT INTO tags (mailbox_id, name, tag_type, parent_id, color, sort_order) \
                     VALUES ($1, $2, 'user', $3, $4, $5) \
                     ON CONFLICT (mailbox_id, name) DO UPDATE \
                     SET parent_id = COALESCE(tags.parent_id, EXCLUDED.parent_id) \
                     WHERE tags.mailbox_id = $1 \
                       AND (NOT $6 OR tags.parent_id IS NOT DISTINCT FROM EXCLUDED.parent_id) \
                     RETURNING id, tag_type = 'user' AND exclusive_group IS NULL",
                    &[
                        (&mailbox, Type::INT8),
                        (&name, Type::TEXT),
                        (&parent, Type::INT8),
                        (&color, Type::TEXT),
                        (&order, Type::INT4),
                        (&imap, Type::BOOL),
                    ],
                )
                .await
                .map_err(format_pg_error)?;
            let row = rows.first().ok_or("missing tag id")?;
            leaf = Some(MailTag::from_row(row)?);
        }
        leaf.ok_or_else(|| "empty tag path".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pause_action_bounds_retries_and_requires_a_confirmed_pause() {
        use std::time::Duration;

        let transient = || Err("connection lost".to_owned());
        assert_eq!(
            pause_action(1, transient()),
            PauseAction::Retry(Duration::from_millis(50))
        );
        assert_eq!(
            pause_action(2, transient()),
            PauseAction::Retry(Duration::from_millis(100))
        );
        assert_eq!(
            pause_action(3, transient()),
            PauseAction::Fail("connection lost".into())
        );
        assert_eq!(pause_action(3, Ok("paused".into())), PauseAction::Paused);
        assert!(matches!(
            pause_action(3, Ok(String::new())),
            PauseAction::Fail(_)
        ));
    }

    #[test]
    fn pause_action_preserves_inactive_and_missing_jobs() {
        for code in ["BZ048", "BZ049"] {
            let error = format_pg_error(StatementFailure {
                sqlstate: Some(code.into()),
                message: "rejected".into(),
                hint: None,
            });
            for attempt in [1, 3] {
                assert_eq!(
                    pause_action(attempt, Err(error.clone())),
                    PauseAction::Rejected(error.clone())
                );
            }
        }
        let error = "ERROR: BZ048 in message (SQLSTATE 40001)".to_owned();
        assert_eq!(
            pause_action(3, Err(error.clone())),
            PauseAction::Fail(error)
        );
    }

    fn item(uid: u32, version: &str) -> SourceItem {
        SourceItem {
            kind: ItemKind::Mail,
            change: Change::Upsert,
            object_id: format!("imap:INBOX:100:{uid}"),
            version: version.into(),
            folder_id: "INBOX".into(),
            raw: vec![],
            ics: String::new(),
            vcf: String::new(),
            folder_path: vec![],
            tags: vec![],
            flags: MailFlags::default(),
            uid,
            uid_validity: 100,
        }
    }

    #[test]
    fn message_date_prefers_received_then_sent_and_leaves_undated_mail_null() {
        let mut source = item(1, "mail");
        assert_eq!(source.flags.message_date(), None);
        assert_eq!(source.flags.sent_date(), None);
        let sent = Some("2025-04-01T13:45:00+02:00");
        let received = "2025-04-01T11:46:00.123456Z";
        for (date, expected) in [(None, "2025-04-01T11:45:00Z"), (Some(received), received)] {
            assert!(microsoft::mail_state(&mut source, false, false, date, sent, []).is_ok());
            assert_eq!(source.flags.message_date().as_deref(), Some(expected));
            assert_eq!(
                source.flags.sent_date().as_deref(),
                Some("2025-04-01T11:45:00Z")
            );
        }
        assert!(microsoft::mail_state(&mut source, false, false, Some(received), None, []).is_ok());
        assert_eq!(source.flags.message_date().as_deref(), Some(received));
        assert_eq!(source.flags.sent_date(), None);
    }

    #[test]
    fn categories_skip_folder_and_keep_distinct_trimmed_labels_in_wire_order() {
        assert!(mail_categories(&[]).is_empty());
        assert!(mail_categories(&["Inbox".into()]).is_empty());
        let tags = [
            "Inbox", " Blue ", "", " \t ", "R&D", "Blue", "R&D ", "a\0b", "Team/A",
        ];
        assert_eq!(
            mail_categories(&tags.map(str::to_owned)),
            ["Blue", "R&D", "Team/A"]
        );
    }

    #[test]
    fn categories_escape_the_reserved_tag_prefix() {
        let tags = ["Inbox", "Trash", "Category/Trash"].map(str::to_owned);
        assert_eq!(mail_categories(&tags), ["Trash", "Category/Category/Trash"]);
    }

    #[test]
    fn category_limits_apply_to_bytes_and_distinct_valid_names() {
        let limit = "é".repeat(MAX_CATEGORY_BYTES / 2);
        let mut tags = vec![
            "Inbox".into(),
            format!("{limit}x"),
            limit.clone(),
            limit.clone(),
        ];
        tags.extend((1..=MAX_MAIL_CATEGORIES).map(|i| i.to_string()));
        let categories = mail_categories(&tags);
        assert_eq!(categories.len(), MAX_MAIL_CATEGORIES);
        assert_eq!(categories[0], limit);
        assert_eq!(
            categories.last().unwrap(),
            &(MAX_MAIL_CATEGORIES - 1).to_string()
        );
    }

    #[test]
    fn tombstone_ignores_stale_mail_data_and_source_flags() {
        use setjoin_mailboxes::mimeutil::ImportFields;

        let mut source = item(8, "same-raw");
        source.raw = b"To: one@test.invalid\r\nCc: two@test.invalid\r\nBcc: three@test.invalid\r\n\r\nmessage".to_vec();
        let fields = ImportFields::parse(&source.raw);
        let original = operation_id(7, &source);
        source.flags = MailFlags {
            is_read: true,
            is_flagged: true,
            sent_at: Some("2025-04-01T11:45:00Z".parse().unwrap()),
            ..Default::default()
        };
        assert_eq!(operation_id(7, &source), original);
        for change in [Change::Upsert, Change::Move] {
            source.change = change;
            let present = source.mail_payload(Some(&fields));
            assert_eq!(present.size, source.raw.len() as i64);
            assert!(present.flags.is_read && present.flags.is_flagged);
            assert!(present.to.contains("one@test.invalid"));
            assert!(present.cc.contains("two@test.invalid"));
            assert!(present.bcc.contains("three@test.invalid"));
        }

        source.change = Change::Upsert;
        let upsert_without_fields = source.mail_payload(None);
        source.change = Change::Move;
        let move_without_fields = source.mail_payload(None);
        source.change = Change::Delete;
        for removed in [
            upsert_without_fields,
            move_without_fields,
            source.mail_payload(None),
            source.mail_payload(Some(&fields)),
        ] {
            assert_eq!(removed.size, 0);
            assert!(!removed.flags.is_read && !removed.flags.is_flagged);
            assert_eq!(removed.flags.message_date(), None);
            assert_eq!(removed.flags.sent_date(), None);
            assert_eq!([removed.to, removed.cc, removed.bcc], ["[]"; 3]);
        }
    }

    #[test]
    fn operation_id_is_go_uuid_v5_over_the_object_identity() {
        // uuid.NewSHA1(uuid.NameSpaceOID, "7\x00mail\x00imap:INBOX:100:1\x00abc\x00upsert")
        assert_eq!(
            operation_id(7, &item(1, "abc")),
            "3bea9c0a-8765-5172-b964-e99d25fd1869"
        );
    }

    #[test]
    fn versionless_mail_removals_replay_only_in_the_same_folder() {
        let mut removal = ews::empty(ItemKind::Mail);
        removal.object_id = "immutable-message".into();
        removal.change = Change::Delete;
        removal.folder_id = "old-folder".into();
        let mut current = removal.clone();
        current.folder_id = "current-folder".into();
        let page = dedupe(vec![removal.clone(), current.clone(), current.clone()]);
        assert_eq!(page.len(), 2);
        assert_ne!(operation_id(7, &page[0]), operation_id(7, &page[1]));
        current.folder_path = vec!["Renamed".into()];
        assert_eq!(operation_id(7, &page[1]), operation_id(7, &current));
        assert_eq!(
            operation_id(7, &current),
            "ec9bfc7e-d106-55f8-b408-4b3cca7f2850"
        );

        // Existing versioned receipts and auxiliary objects keep their keys.
        removal.version = "v1".into();
        current.version = "v1".into();
        assert_eq!(operation_id(7, &removal), operation_id(7, &current));
        for source in [&mut removal, &mut current] {
            source.kind = ItemKind::Contact;
            source.version.clear();
        }
        assert_eq!(operation_id(7, &removal), operation_id(7, &current));
    }

    #[test]
    fn imap_name_collisions_use_the_entire_source_path() {
        let mut source = item(1, "v1");
        for (folder, expected) in [
            ("Customers.2025", "Customers/2025"),
            ("Vendors.2025", "Vendors/2025"),
            ("Vendors.EU.2025", "Vendors/EU/2025"),
            ("Vendors/EU.2025", "Vendors%2FEU/2025"),
            ("Vendors%2FEU.2025", "Vendors%252FEU/2025"),
            ("2025", "/2025"),
        ] {
            source.folder_path = imap::folder_path(folder, ".");
            source.tags = imap::folder_tags(folder, ".", &[]);
            assert_eq!(source.tags, ["2025"]);
            assert_eq!(qualified_imap_name(&source.imap_folder_path()), expected);
        }
    }

    #[test]
    fn imap_keeps_canonical_folder_mappings() {
        let mut source = item(1, "v1");
        source.folder_path = imap::folder_path("INBOX", "/");
        source.tags = imap::folder_tags("INBOX", "/", &[]);
        assert_eq!(source.imap_folder_path(), ["Inbox"]);
        source.folder_path = imap::folder_path("Mail/Outgoing", "/");
        source.tags = imap::folder_tags("Mail/Outgoing", "/", &["\\Sent".into()]);
        assert_eq!(source.imap_folder_path(), ["Sent"]);
    }

    #[test]
    fn dedupe_drops_repeats_within_one_page() {
        let mut same_uid = item(2, "other");
        same_uid.object_id = "imap:INBOX:100:2-again".into();
        let out = dedupe(vec![item(1, "a"), item(1, "a"), item(2, "b"), same_uid]);
        assert_eq!(out.iter().map(|i| i.uid).collect::<Vec<_>>(), [1, 2]);
    }

    #[test]
    fn tag_color_is_the_first_three_hash_bytes() {
        assert_eq!(hash_color("Work"), "#104ab9");
    }
}
