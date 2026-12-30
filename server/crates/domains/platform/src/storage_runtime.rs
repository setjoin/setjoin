//! Storage DR scans, orphaned blob reconciliation, and migration backfill runtime (#459).
mod status;
use serde_json::{json, Value};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory, UserPrincipal};
use setjoin_contracts::ids::OperationId;
use setjoin_pg::CommandOutcome;
use std::{
    collections::{BTreeSet, HashSet},
    future::Future,
    path::Path,
    pin::Pin,
    sync::Arc,
    time::Duration,
};
use tokio_util::sync::CancellationToken;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

use setjoin_backup::restore::valid_hash as is_bare_sha256;
use setjoin_http_wire::response::random_operation as random_op;

pub enum StorageFailure {
    Problem(u16, String),
    Unknown(OperationId),
}

#[derive(Clone, Default)]
pub struct MigrationConfig {
    pub provider: String,
    pub endpoint: String,
    pub access: String,
    pub secret: String,
    pub bucket: String,
}

/// A streamed source returns the number of bytes and SHA-256 seen on disk.
pub trait MigrationSource: Send + Sync {
    fn download_source_to_file<'a>(
        &'a self,
        key: &'a str,
        minio_ref: &'a str,
        dest: &'a Path,
        expected: u64,
        stop: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<(u64, String), String>>;
}

pub struct ObjectMetadata {
    pub content_length: Option<i64>,
    pub content_type: Option<String>,
    pub code: u16,
}

pub struct ObjectPage {
    pub contents: Vec<(String, i64)>,
    pub next_token: Option<String>,
    pub code: u16,
}

const MAX_SCAN_PAGES: usize = 100_000;

pub struct RefcountDrift {
    pub sha: String,
    pub expected: i64,
    pub actual: i64,
}

pub trait StorageObjectStore: MigrationSource {
    fn bucket_name(&self) -> String;
    fn bucket_count(&self) -> BoxFuture<'_, Result<usize, String>>;
    fn stage_reactivation<'a>(
        &'a self,
        sha: &'a str,
        operation: [u8; 16],
    ) -> BoxFuture<'a, Result<String, String>>;
    fn delete_staging<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), String>>;
    fn head_object<'a>(&'a self, sha: &'a str) -> BoxFuture<'a, Result<ObjectMetadata, String>>;
    fn list_page(
        &self,
        continuation_token: Option<String>,
    ) -> BoxFuture<'_, Result<ObjectPage, String>>;
}

/// The host owns the catalog cursor. Each row is processed before fetching the next.
pub trait MigrationVisitor: Send {
    fn visit(
        &mut self,
        key: String,
        size: i64,
        reference: String,
    ) -> BoxFuture<'_, Result<(), String>>;
}

pub trait StorageRuntimeStore: Send + Sync {
    fn scan_keys(&self) -> BoxFuture<'_, Result<BTreeSet<String>, String>>;
    fn scan_drift(&self) -> BoxFuture<'_, Result<Vec<RefcountDrift>, String>>;
    fn scan_failed(&self, id: i64) -> BoxFuture<'_, ()>;
    fn scan_progress<'a>(
        &'a self,
        id: i64,
        counts: [i64; 4],
        details: &'a [Value],
        complete: bool,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn migration_rows<'a>(
        &'a self,
        stop: &'a CancellationToken,
        visitor: &'a mut dyn MigrationVisitor,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn migration_status_write<'a>(
        &'a self,
        id: i64,
        status: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn migration_progress<'a>(
        &'a self,
        id: i64,
        migrated: i64,
        total: i64,
        last_key: Option<&'a str>,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn migration_orphans(&self) -> BoxFuture<'_, Result<Vec<(i64, String)>, String>>;
}

#[derive(Clone)]
pub struct StorageRuntime {
    objects: Arc<dyn StorageObjectStore>,
    db: Option<Arc<dyn StorageRuntimeStore>>,
    master: String,
    http: reqwest::Client,
    migration: Arc<MigrationConfig>,
    state: Arc<std::sync::Mutex<State>>,
    changed: Arc<tokio::sync::Notify>,
    stopping: CancellationToken,
}

#[derive(Default)]
struct State {
    closing: bool,
    pending: usize,
    runs: std::collections::HashMap<(&'static str, i64), Run>,
}

#[derive(Clone)]
struct Run {
    stop: CancellationToken,
    cancel_requested: Arc<std::sync::atomic::AtomicBool>,
    done: tokio::sync::watch::Receiver<Option<&'static str>>,
}

struct Admission<'a>(&'a StorageRuntime);

impl Drop for Admission<'_> {
    fn drop(&mut self) {
        self.0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pending -= 1;
        self.0.changed.notify_waiters();
    }
}

struct Completion {
    runtime: StorageRuntime,
    key: (&'static str, i64),
    outcome: &'static str,
    done: tokio::sync::watch::Sender<Option<&'static str>>,
}

impl Drop for Completion {
    fn drop(&mut self) {
        self.runtime
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .runs
            .remove(&self.key);
        self.done.send_replace(Some(self.outcome));
        self.runtime.changed.notify_waiters();
    }
}

impl StorageRuntime {
    pub fn new(objects: Arc<dyn StorageObjectStore>, master: String) -> Result<Self, String> {
        let migration = MigrationConfig {
            bucket: objects.bucket_name(),
            ..MigrationConfig::default()
        };
        setjoin_tls::install_default_provider();
        Ok(Self {
            objects,
            db: None,
            master,
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .build()
                .map_err(|e| e.to_string())?,
            migration: Arc::new(migration),
            state: Default::default(),
            changed: Default::default(),
            stopping: CancellationToken::new(),
        })
    }

    pub fn with_database(mut self, db: Arc<dyn StorageRuntimeStore>) -> Self {
        self.db = Some(db);
        self
    }

    pub fn with_migration_config(mut self, config: MigrationConfig) -> Self {
        self.migration = Arc::new(config);
        self
    }

    pub async fn reconcile(
        &self,
        factory: &TxFactory,
        user: &UserPrincipal,
        admin: &AdminPermissionProof,
        id: i64,
        operation: [u8; 16],
    ) -> Result<String, StorageFailure> {
        let Some((status, raw)) = crate::storage::reconcile_details(factory, admin, id)
            .await
            .map_err(|_| StorageFailure::Problem(500, "database error".into()))?
        else {
            return Err(StorageFailure::Problem(404, "scan not found".into()));
        };
        if status != "completed" {
            return Err(StorageFailure::Problem(
                409,
                "scan must be completed before reconcile".into(),
            ));
        }
        let details = raw
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .filter(|v| {
                v.is_null()
                    || v.as_array()
                        .is_some_and(|xs| xs.iter().all(|x| x.is_object() || x.is_null()))
            })
            .ok_or_else(|| StorageFailure::Problem(500, "invalid scan details".into()))?;
        let mut reimported = 0;
        let bucket_name = self.objects.bucket_name();
        for detail in details.as_array().into_iter().flatten() {
            if detail["issue"].as_str() != Some("orphaned") {
                continue;
            }
            let Some(sha) = detail["sha256"].as_str().filter(|s| !s.is_empty()) else {
                continue;
            };
            let mut already_present = false;
            if is_bare_sha256(sha) {
                let Some(op) = random_op() else {
                    continue;
                };
                let Ok(staging_key) = self.objects.stage_reactivation(sha, op).await else {
                    continue;
                };
                let result = match crate::storage::reactivate_blob_v2(
                    factory,
                    user,
                    op,
                    sha,
                    staging_key.as_str(),
                )
                .await
                {
                    CommandOutcome::Committed(raw) => raw,
                    CommandOutcome::RolledBack(_) => continue,
                    // A committed verification job may still need this staging key.
                    CommandOutcome::Unknown { operation } => {
                        return Err(StorageFailure::Unknown(operation))
                    }
                };
                already_present = result.reactivated;
                if !result.was_purging {
                    let _ = self.objects.delete_staging(&staging_key).await;
                }
            }
            if already_present {
                continue;
            }
            let Ok(ObjectMetadata {
                content_length,
                content_type,
                code,
            }) = self.objects.head_object(sha).await
            else {
                continue;
            };
            if code != 200 {
                continue;
            }
            let content_type = content_type
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("application/octet-stream");
            let Some(blob_operation) = random_op() else {
                return Err(StorageFailure::Problem(503, "service unavailable".into()));
            };
            match crate::storage::reimport_blob(
                factory,
                user,
                admin,
                blob_operation,
                sha,
                &format!("{bucket_name}/{sha}"),
                content_length.unwrap_or(0),
                content_type,
            )
            .await
            {
                CommandOutcome::Committed(()) => reimported += 1,
                CommandOutcome::RolledBack(_) => {}
                CommandOutcome::Unknown { operation } => {
                    return Err(StorageFailure::Unknown(operation))
                }
            }
        }
        let outcome =
            crate::storage::reconcile_count(factory, user, admin, operation, id, reimported).await;
        Self::reconcile_result(reimported, outcome)
    }

    fn reconcile_result(
        reimported: i64,
        outcome: CommandOutcome<(), setjoin_pg::StatementFailure>,
    ) -> Result<String, StorageFailure> {
        match outcome {
            CommandOutcome::Committed(()) => Ok(format!("{{\"reimported\":{reimported}}}\n")),
            CommandOutcome::RolledBack(_) => {
                Err(StorageFailure::Problem(500, "database error".into()))
            }
            CommandOutcome::Unknown { operation } => Err(StorageFailure::Unknown(operation)),
        }
    }

    fn admit(&self) -> Result<Admission<'_>, StorageFailure> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closing {
            return Err(StorageFailure::Problem(
                503,
                "migration admission is closed — service shutdown in progress".into(),
            ));
        }
        state.pending += 1;
        Ok(Admission(self))
    }

    fn register(
        &self,
        kind: &'static str,
        id: i64,
    ) -> (
        CancellationToken,
        Arc<std::sync::atomic::AtomicBool>,
        Completion,
    ) {
        let stop = self.stopping.child_token();
        let (done, rx) = tokio::sync::watch::channel(None);
        let cancel_requested = Arc::new(std::sync::atomic::AtomicBool::new(false));
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .runs
            .insert(
                (kind, id),
                Run {
                    stop: stop.clone(),
                    cancel_requested: cancel_requested.clone(),
                    done: rx,
                },
            );
        (
            stop,
            cancel_requested,
            Completion {
                runtime: self.clone(),
                key: (kind, id),
                outcome: "failed",
                done,
            },
        )
    }

    pub async fn shutdown(&self) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .closing = true;
        self.stopping.cancel();
        if tokio::time::timeout(Duration::from_secs(20), self.drained())
            .await
            .is_err()
        {
            eprintln!(
                "storage migration drain expired; execution ownership retained; waiting for live tasks"
            );
            self.drained().await;
        }
    }

    async fn drained(&self) {
        loop {
            let changed = self.changed.notified();
            {
                let state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if state.pending == 0 && state.runs.is_empty() {
                    return;
                }
            }
            changed.await;
        }
    }

    pub async fn start_scan(
        &self,
        factory: &TxFactory,
        user: &UserPrincipal,
        admin: &AdminPermissionProof,
        operation: [u8; 16],
    ) -> Result<String, StorageFailure> {
        let _admission = self.admit()?;
        let db = self
            .db
            .clone()
            .ok_or_else(|| StorageFailure::Problem(500, "database error".into()))?;
        let id = match crate::storage::begin_scan(factory, user, admin, operation).await {
            CommandOutcome::Committed(id) => id,
            CommandOutcome::RolledBack(_) => {
                return Err(StorageFailure::Problem(500, "database error".into()))
            }
            CommandOutcome::Unknown { operation } => {
                return Err(StorageFailure::Unknown(operation))
            }
        };
        let (stop, _, mut completion) = self.register("scan", id);
        let runtime = self.clone();
        tokio::spawn(async move {
            let run = async {
                if runtime.scan(db.as_ref(), id).await.is_ok() {
                    completion.outcome = "completed";
                } else {
                    db.scan_failed(id).await;
                }
            };
            tokio::select! {
                biased;
                _ = stop.cancelled() => {},
                _ = tokio::time::timeout(Duration::from_secs(2 * 60 * 60), run) => {}
            }
            drop(completion);
        });
        Ok(format!("{{\"id\":{id}}}\n"))
    }

    async fn scan(&self, db: &dyn StorageRuntimeStore, id: i64) -> Result<(), String> {
        let mut keys = db.scan_keys().await?;
        let mut counts = [0i64; 4];
        let mut details = vec![];
        let mut token = None;
        let mut seen_tokens = HashSet::new();
        loop {
            let ObjectPage {
                contents,
                next_token,
                code,
            } = self.objects.list_page(token).await?;
            if code != 200 {
                return Err(format!("storage listing returned HTTP {code}"));
            }
            if let Some(next) = &next_token {
                if !seen_tokens.insert(next.clone()) {
                    return Err("storage listing repeated a continuation token".into());
                }
                // Each nonterminal page requires one more request.
                if seen_tokens.len() >= MAX_SCAN_PAGES {
                    return Err("storage listing exceeded the page limit".into());
                }
            }
            for (key, size) in contents {
                counts[0] += 1;
                if !keys.remove(&key) {
                    counts[1] += 1;
                    details.push(json!({"sha256": key, "issue": "orphaned", "size": size}));
                }
                if counts[0] % 1000 == 0 {
                    db.scan_progress(id, counts, &details, false).await?;
                    details.clear();
                }
            }
            token = next_token;
            if token.is_none() {
                break;
            }
        }
        for sha in keys {
            counts[2] += 1;
            details.push(json!({"sha256": sha, "issue": "missing"}));
        }
        for RefcountDrift {
            sha,
            expected,
            actual,
        } in db.scan_drift().await?
        {
            counts[3] += 1;
            details.push(json!({
                "sha256": sha,
                "issue": "refcount_drift",
                "refCountExpected": expected,
                "refCountActual": actual,
            }));
        }
        db.scan_progress(id, counts, &details, true).await
    }

    pub async fn recover(&self) {
        let Some(db) = &self.db else { return };
        match db.migration_orphans().await {
            Ok(rows) => {
                for (id, status) in rows {
                    eprintln!(
                        "storage migration {id} remains {status}; exclusive execution ownership not proven; reclaim deferred"
                    );
                }
            }
            Err(error) => eprintln!("storage migration startup recovery failed: {error}"),
        }
    }

    pub async fn start_migration(
        &self,
        factory: &TxFactory,
        user: &UserPrincipal,
        admin: &AdminPermissionProof,
        operation: [u8; 16],
        requested: &str,
    ) -> Result<String, StorageFailure> {
        let target = if requested.is_empty() {
            &self.migration.provider
        } else {
            requested
        };
        if target.is_empty() || target == "s3" {
            return Err(StorageFailure::Problem(
                400,
                "target provider required and must differ from current".into(),
            ));
        }
        if !matches!(target, "posix" | "backup_s3" | "oss") {
            return Err(StorageFailure::Problem(
                400,
                "unknown storage provider".into(),
            ));
        }
        let config = &self.migration;
        let target_store = setjoin_backup::store::Store::driver(
            target,
            &config.endpoint,
            "us-east-1",
            &config.bucket,
            &config.access,
            &config.secret,
        )
        .map_err(|e| {
            StorageFailure::Problem(500, format!("failed to create target driver: {e}"))
        })?;
        let target_store = if target == "backup_s3" {
            target_store.with_aws_operation_query()
        } else if target == "oss" {
            target_store.with_signing_region(String::new())
        } else {
            target_store
        };
        let _admission = self.admit()?;
        let db = self
            .db
            .clone()
            .ok_or_else(|| StorageFailure::Problem(500, "database error".into()))?;
        let local = target == "posix";
        let provider = if target == "backup_s3" { "s3" } else { target };
        let id = match crate::storage::begin_migration(factory, user, admin, operation, provider)
            .await
        {
            CommandOutcome::Committed(id) => id,
            CommandOutcome::RolledBack(_) => {
                return Err(StorageFailure::Problem(
                    500,
                    "failed to start migration: migration: record start: database error".into(),
                ))
            }
            CommandOutcome::Unknown { operation } => {
                return Err(StorageFailure::Unknown(operation))
            }
        };
        let (stop, cancel_requested, mut completion) = self.register("migration", id);
        let runtime = self.clone();
        tokio::spawn(async move {
            completion.outcome = runtime
                .migrate(db.as_ref(), id, target_store, stop, cancel_requested, local)
                .await;
            drop(completion);
        });
        Ok(format!("{{\"id\":{id},\"status\":\"started\"}}\n"))
    }

    async fn migrate(
        &self,
        db: &dyn StorageRuntimeStore,
        id: i64,
        target: setjoin_backup::store::Store,
        stop: CancellationToken,
        cancel_requested: Arc<std::sync::atomic::AtomicBool>,
        local: bool,
    ) -> &'static str {
        if !Self::set_migration_status(db, id, "backfill").await {
            return "persist_failed";
        }
        // Join filesystem work before reporting completion. Only network I/O is
        // interrupted by cancellation while a copy is in progress.
        let result = self.backfill(db, id, &target, &stop, local).await;
        let status = if stop.is_cancelled() {
            if cancel_requested.load(std::sync::atomic::Ordering::SeqCst) {
                "cancelled"
            } else {
                "failed"
            }
        } else if result.is_ok_and(|failed| failed == 0) {
            "cutover"
        } else {
            "failed"
        };
        if !Self::set_migration_status(db, id, status).await {
            return "persist_failed";
        }
        status
    }

    async fn set_migration_status(db: &dyn StorageRuntimeStore, id: i64, status: &str) -> bool {
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            db.migration_status_write(id, status),
        )
        .await;
        match result {
            Ok(Ok(())) => true,
            result => {
                eprintln!(
                    "storage migration {id} intended {status}; persistence failed {result:?}; reconcile row manually"
                );
                false
            }
        }
    }

    async fn backfill(
        &self,
        db: &dyn StorageRuntimeStore,
        id: i64,
        target: &setjoin_backup::store::Store,
        stop: &CancellationToken,
        local: bool,
    ) -> Result<usize, String> {
        let mut run = Backfill {
            objects: self.objects.as_ref(),
            db,
            id,
            target,
            stop,
            local,
            total: 0,
            migrated: 0,
            failed: 0,
        };
        db.migration_rows(stop, &mut run).await?;
        // Record all catalog records seen, including the ones that failed.
        db.migration_progress(id, run.migrated, run.total, None)
            .await?;
        Ok(run.failed)
    }

    async fn verified(target: &setjoin_backup::store::Store, key: &str, size: i64) -> bool {
        target.body_digest(key).await.is_ok_and(|(hash, count)| {
            count as i128 == size as i128 && hash.eq_ignore_ascii_case(key)
        })
    }

    async fn verify_cooperatively(
        target: &setjoin_backup::store::Store,
        key: &str,
        size: i64,
        stop: &CancellationToken,
        local: bool,
    ) -> Result<bool, String> {
        if local {
            return Ok(Self::verified(target, key, size).await);
        }
        tokio::select! {
            biased;
            _ = stop.cancelled() => Err("migration stopped".into()),
            verified = Self::verified(target, key, size) => Ok(verified),
        }
    }

    pub async fn copy_blob(
        objects: &dyn MigrationSource,
        target: &setjoin_backup::store::Store,
        key: &str,
        minio_ref: &str,
        size: i64,
        stop: &CancellationToken,
        local: bool,
    ) -> Result<(), String> {
        if !is_bare_sha256(key) || size < 0 {
            return Err("invalid source hash or length".into());
        }
        if stop.is_cancelled() {
            return Err("migration stopped".into());
        }
        let prefix =
            std::env::var("GOFREE_RESOURCE_PREFIX").unwrap_or_else(|_| "setjoin-storage".into());
        let temp = setjoin_backup::TempFile::new(&format!("{prefix}-migration-"), ".blob")?;
        let (count, digest_hex) = objects
            .download_source_to_file(key, minio_ref, &temp.path, size as u64, stop)
            .await?;
        if stop.is_cancelled() {
            return Err("migration stopped".into());
        }
        if count != size as u64 || digest_hex != key {
            return Err("copied object failed integrity verification".into());
        }
        if local {
            target.put_file(key, &temp.path).await?;
        } else {
            tokio::select! {
                biased;
                _ = stop.cancelled() => return Err("migration stopped".into()),
                result = target.put_file(key, &temp.path) => result?,
            }
        }
        if !Self::verify_cooperatively(target, key, size, stop, local).await? {
            let deleted = if local {
                target.delete(key).await
            } else {
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => return Err("migration stopped".into()),
                    result = target.delete(key) => result,
                }
            };
            if let Err(error) = deleted {
                eprintln!("migration partial delete failed {key}: {error}");
            }
            return Err("copied object failed integrity verification".into());
        }
        Ok(())
    }

    pub async fn cancel_migration(
        &self,
        factory: &TxFactory,
        admin: &AdminPermissionProof,
        id: i64,
    ) -> Result<String, StorageFailure> {
        let status = crate::storage::migration_row_status(factory, admin, id)
            .await
            .map_err(|_| StorageFailure::Problem(500, "database error".into()))?
            .ok_or_else(|| StorageFailure::Problem(404, "migration not found".into()))?;
        if !matches!(status.as_str(), "dual_write" | "backfill") {
            return Err(StorageFailure::Problem(
                409,
                format!("migration: not in a cancellable state: migration {id} is {status:?}"),
            ));
        }
        let run = {
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .runs
                .get(&("migration", id))
                .cloned()
        };
        let Some(mut run) = run else {
            return Err(StorageFailure::Problem(
                409,
                format!(
                    "migration: no live run for this migration in this process: migration {id} (row status {status:?})"
                ),
            ));
        };
        run.cancel_requested
            .store(true, std::sync::atomic::Ordering::SeqCst);
        run.stop.cancel();
        let outcome = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some(outcome) = *run.done.borrow() {
                    return outcome;
                }
                if run.done.changed().await.is_err() {
                    return "failed";
                }
            }
        })
        .await
        .map_err(|_| {
            StorageFailure::Problem(
                503,
                "migration: cancel drain deadline expired — worker still running".into(),
            )
        })?;
        match outcome {
            "cancelled" => Ok("{\"status\":\"cancelled\"}\n".into()),
            "persist_failed" => Err(StorageFailure::Problem(
                500,
                format!("migration: failed to persist terminal state for migration {id}"),
            )),
            "cutover" => Err(StorageFailure::Problem(
                409,
                format!(
                    "migration: not in a cancellable state: migration {id} rests at \"cutover\" — the run completed its backfill before the handshake could stop it"
                ),
            )),
            other => Err(StorageFailure::Problem(
                409,
                format!(
                    "migration: not in a cancellable state: migration {id} stopped at {other:?} — not the cancelled outcome"
                ),
            )),
        }
    }
}

struct Backfill<'a> {
    objects: &'a dyn StorageObjectStore,
    db: &'a dyn StorageRuntimeStore,
    target: &'a setjoin_backup::store::Store,
    stop: &'a CancellationToken,
    id: i64,
    local: bool,
    total: i64,
    migrated: i64,
    failed: usize,
}

impl MigrationVisitor for Backfill<'_> {
    fn visit(
        &mut self,
        sha: String,
        size: i64,
        minio_ref: String,
    ) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let (target, id, stop, local) = (self.target, self.id, self.stop, self.local);
            self.total += 1;
            if StorageRuntime::verify_cooperatively(target, &sha, size, stop, local).await? {
                self.migrated += 1;
                return Ok(());
            }
            if stop.is_cancelled() {
                return Err("migration stopped".into());
            }
            match StorageRuntime::copy_blob(
                self.objects,
                target,
                &sha,
                &minio_ref,
                size,
                stop,
                local,
            )
            .await
            {
                Ok(()) => {
                    self.migrated += 1;
                    if self.migrated % 1000 == 0 && !stop.is_cancelled() {
                        self.db
                            .migration_progress(id, self.migrated, self.total, Some(&sha))
                            .await?;
                    }
                }
                Err(error) => {
                    if stop.is_cancelled() {
                        return Err(error);
                    }
                    self.failed += 1;
                    eprintln!("storage migration {id} unreconciled object {sha}: {error}");
                }
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    type NextToken = fn(usize, Option<&str>) -> Option<String>;

    struct ScanStore {
        next_token: NextToken,
        requests: AtomicUsize,
        completed: AtomicBool,
    }

    impl MigrationSource for ScanStore {
        fn download_source_to_file<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: &'a Path,
            _: u64,
            _: &'a CancellationToken,
        ) -> BoxFuture<'a, Result<(u64, String), String>> {
            unreachable!()
        }
    }

    impl StorageObjectStore for ScanStore {
        fn bucket_name(&self) -> String {
            "scan".into()
        }

        fn list_page(&self, token: Option<String>) -> BoxFuture<'_, Result<ObjectPage, String>> {
            let page = self.requests.fetch_add(1, Ordering::Relaxed) + 1;
            assert!(page <= MAX_SCAN_PAGES);
            let next_token = (self.next_token)(page, token.as_deref());
            Box::pin(async move {
                Ok(ObjectPage {
                    contents: vec![],
                    next_token,
                    code: 200,
                })
            })
        }

        fn bucket_count(&self) -> BoxFuture<'_, Result<usize, String>> {
            unreachable!()
        }

        fn stage_reactivation<'a>(
            &'a self,
            _: &'a str,
            _: [u8; 16],
        ) -> BoxFuture<'a, Result<String, String>> {
            unreachable!()
        }

        fn delete_staging<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<(), String>> {
            unreachable!()
        }

        fn head_object<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<ObjectMetadata, String>> {
            unreachable!()
        }
    }

    impl StorageRuntimeStore for ScanStore {
        fn scan_keys(&self) -> BoxFuture<'_, Result<BTreeSet<String>, String>> {
            Box::pin(async { Ok(BTreeSet::new()) })
        }

        fn scan_drift(&self) -> BoxFuture<'_, Result<Vec<RefcountDrift>, String>> {
            Box::pin(async { Ok(vec![]) })
        }

        fn scan_progress<'a>(
            &'a self,
            _: i64,
            _: [i64; 4],
            _: &'a [Value],
            complete: bool,
        ) -> BoxFuture<'a, Result<(), String>> {
            self.completed.store(complete, Ordering::Relaxed);
            Box::pin(async { Ok(()) })
        }

        fn scan_failed(&self, _: i64) -> BoxFuture<'_, ()> {
            unreachable!()
        }

        fn migration_rows<'a>(
            &'a self,
            _: &'a CancellationToken,
            _: &'a mut dyn MigrationVisitor,
        ) -> BoxFuture<'a, Result<(), String>> {
            unreachable!()
        }

        fn migration_status_write<'a>(
            &'a self,
            _: i64,
            _: &'a str,
        ) -> BoxFuture<'a, Result<(), String>> {
            unreachable!()
        }

        fn migration_progress<'a>(
            &'a self,
            _: i64,
            _: i64,
            _: i64,
            _: Option<&'a str>,
        ) -> BoxFuture<'a, Result<(), String>> {
            unreachable!()
        }

        fn migration_orphans(&self) -> BoxFuture<'_, Result<Vec<(i64, String)>, String>> {
            unreachable!()
        }
    }

    async fn run_scan(next_token: NextToken) -> (Result<(), String>, usize) {
        let store = Arc::new(ScanStore {
            next_token,
            requests: AtomicUsize::new(0),
            completed: AtomicBool::new(false),
        });
        let runtime = StorageRuntime::new(store.clone(), String::new()).unwrap();
        let result = runtime.scan(store.as_ref(), 1).await;
        assert_eq!(store.completed.load(Ordering::Relaxed), result.is_ok());
        (result, store.requests.load(Ordering::Relaxed))
    }

    #[tokio::test]
    async fn scan_rejects_continuation_token_cycle() {
        let (result, requests) = run_scan(|page, token| match (page, token) {
            (1, None) | (3, Some("B")) => Some("A".into()),
            (2, Some("A")) => Some("B".into()),
            _ => unreachable!(),
        })
        .await;
        assert_eq!(requests, 3);
        assert_eq!(
            result,
            Err("storage listing repeated a continuation token".into())
        );
    }

    #[tokio::test]
    async fn scan_enforces_page_limit_only_if_more_pages_remain() {
        let (result, requests) = run_scan(|page, _| Some(page.to_string())).await;
        assert_eq!(requests, MAX_SCAN_PAGES);
        assert_eq!(
            result,
            Err("storage listing exceeded the page limit".into())
        );

        let (result, requests) =
            run_scan(|page, _| (page < MAX_SCAN_PAGES).then(|| page.to_string())).await;
        assert_eq!(requests, MAX_SCAN_PAGES);
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn reconciliation_requires_a_committed_count() {
        let rollback =
            CommandOutcome::RolledBack(setjoin_pg::Rejection::Statement(crate::invalid()));
        assert!(matches!(
            StorageRuntime::reconcile_result(2, rollback),
            Err(StorageFailure::Problem(500, _))
        ));
        let operation = OperationId([1; 16]);
        assert!(matches!(
            StorageRuntime::reconcile_result(2, CommandOutcome::Unknown { operation }),
            Err(StorageFailure::Unknown(id)) if id.0 == [1; 16]
        ));
        assert_eq!(
            StorageRuntime::reconcile_result(2, CommandOutcome::Committed(()))
                .as_deref()
                .ok(),
            Some("{\"reimported\":2}\n")
        );
    }
}
