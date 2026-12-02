//! Storage DR scans, orphaned blob reconciliation, and migration backfill runtime (#459).
use serde_json::{json, Value};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory, UserPrincipal};
use setjoin_contracts::ids::OperationId;
use setjoin_pg::CommandOutcome;
use std::{collections::BTreeSet, future::Future, path::Path, pin::Pin, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

const BLOB_STAGING_PREFIX: &str = "tmp/blob-upload/";
const DEFAULT_S3_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

fn is_bare_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn random_op() -> Option<[u8; 16]> {
    let mut op = [0u8; 16];
    getrandom::getrandom(&mut op).ok()?;
    Some(op)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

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

pub trait StorageObjectStore: Send + Sync {
    fn bucket_name(&self) -> String;
    fn bucket_count(&self) -> BoxFuture<'_, usize>;
    fn promote<'a>(
        &'a self,
        sha: &'a str,
        staging_key: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn delete_blob_checked<'a>(
        &'a self,
        key: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn head_object<'a>(
        &'a self,
        sha: &'a str,
    ) -> BoxFuture<'a, Result<(Option<i64>, Option<String>, u16), String>>;
    fn list_page(
        &self,
        continuation_token: Option<String>,
    ) -> BoxFuture<'_, Result<(Vec<(String, i64)>, Option<String>, u16), String>>;
    fn download_source_to_file<'a>(
        &'a self,
        key: &'a str,
        minio_ref: &'a str,
        dest: &'a Path,
        stop: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<(u64, String), String>>;
}

pub trait StorageRuntimeStore: Send + Sync {
    fn has_db(&self) -> bool;
    fn scan_keys(&self) -> BoxFuture<'_, Result<BTreeSet<String>, String>>;
    fn scan_drift(&self) -> BoxFuture<'_, Result<Vec<(String, i64, i64)>, String>>;
    fn scan_failed(&self, id: i64) -> BoxFuture<'_, ()>;
    fn scan_progress<'a>(
        &'a self,
        id: i64,
        counts: [i64; 4],
        details: &'a [Value],
        complete: bool,
    ) -> BoxFuture<'a, ()>;
    fn migration_rows(&self) -> BoxFuture<'_, Result<Vec<(String, i64, String)>, String>>;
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
    ) -> BoxFuture<'a, ()>;
    fn migration_orphans(&self) -> BoxFuture<'_, Result<Vec<(i64, String)>, String>>;
}

pub struct NoopStorageRuntimeStore;

impl StorageRuntimeStore for NoopStorageRuntimeStore {
    fn has_db(&self) -> bool {
        false
    }
    fn scan_keys(&self) -> BoxFuture<'_, Result<BTreeSet<String>, String>> {
        Box::pin(async { Err("database error".into()) })
    }
    fn scan_drift(&self) -> BoxFuture<'_, Result<Vec<(String, i64, i64)>, String>> {
        Box::pin(async { Err("database error".into()) })
    }
    fn scan_failed(&self, _id: i64) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
    fn scan_progress<'a>(
        &'a self,
        _id: i64,
        _counts: [i64; 4],
        _details: &'a [Value],
        _complete: bool,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
    fn migration_rows(&self) -> BoxFuture<'_, Result<Vec<(String, i64, String)>, String>> {
        Box::pin(async { Err("database error".into()) })
    }
    fn migration_status_write<'a>(
        &'a self,
        _id: i64,
        _status: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Err("database error".into()) })
    }
    fn migration_progress<'a>(
        &'a self,
        _id: i64,
        _migrated: i64,
        _total: i64,
        _last_key: Option<&'a str>,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
    fn migration_orphans(&self) -> BoxFuture<'_, Result<Vec<(i64, String)>, String>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

pub struct StorageRuntime {
    objects: Arc<dyn StorageObjectStore>,
    db: Arc<dyn StorageRuntimeStore>,
    master: String,
    http: reqwest::Client,
    migration: MigrationConfig,
    state: std::sync::Mutex<State>,
    changed: tokio::sync::Notify,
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

struct Admission(Arc<StorageRuntime>);

impl Drop for Admission {
    fn drop(&mut self) {
        self.0.state.lock().expect("storage registry").pending -= 1;
        self.0.changed.notify_waiters();
    }
}

struct Completion {
    runtime: Arc<StorageRuntime>,
    key: (&'static str, i64),
    outcome: &'static str,
    done: tokio::sync::watch::Sender<Option<&'static str>>,
}

impl Drop for Completion {
    fn drop(&mut self) {
        self.runtime
            .state
            .lock()
            .expect("storage registry")
            .runs
            .remove(&self.key);
        self.done.send_replace(Some(self.outcome));
        self.runtime.changed.notify_waiters();
    }
}

impl StorageRuntime {
    pub fn new(
        objects: Arc<dyn StorageObjectStore>,
        db: Arc<dyn StorageRuntimeStore>,
        master: String,
    ) -> Result<Self, String> {
        let migration = MigrationConfig {
            bucket: objects.bucket_name(),
            ..MigrationConfig::default()
        };
        Ok(Self {
            objects,
            db,
            master,
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .build()
                .map_err(|e| e.to_string())?,
            migration,
            state: std::sync::Mutex::new(State::default()),
            changed: tokio::sync::Notify::new(),
            stopping: CancellationToken::new(),
        })
    }

    pub fn with_database(mut self, db: Arc<dyn StorageRuntimeStore>) -> Self {
        self.db = db;
        self
    }

    pub fn with_migration_config(mut self, config: MigrationConfig) -> Self {
        self.migration = config;
        self
    }

    async fn seaweed(&self, path: &str) -> Result<Value, String> {
        let response = self
            .http
            .get(format!("{}{path}", self.master))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let value: Value = response.json().await.map_err(|e| e.to_string())?;
        if !value.is_object() && !value.is_null() {
            return Err("invalid storage master document".into());
        }
        Ok(value)
    }

    pub async fn status(&self) -> Result<String, String> {
        let cluster = self.seaweed("/cluster/status").await?;
        let directory = self.seaweed("/dir/status").await.unwrap_or(Value::Null);
        let mut topology = Vec::new();
        let mut volumes = Vec::new();
        fn push_datacenters(dcs: &[Value], topology: &mut Vec<Value>, volumes: &mut Vec<Value>) {
            for dc in dcs.iter().filter(|d| d.is_object()) {
                let dc_name = dc["Id"].as_str().unwrap_or("");
                let mut racks = Vec::new();
                if let Some(rack_list) = dc["Racks"].as_array() {
                    for rack in rack_list.iter().filter(|r| r.is_object()) {
                        let rack_name = rack["Id"].as_str().unwrap_or("");
                        let nodes = rack["DataNodes"].as_array();
                        racks.push(json!({"name": rack_name, "nodes": nodes.map_or(0, Vec::len)}));
                        for node in nodes.into_iter().flatten().filter(|n| n.is_object()) {
                            let vol_count = node["Volumes"]
                                .as_array()
                                .map(|a| a.len() as u64)
                                .or_else(|| node["Volumes"].as_u64())
                                .unwrap_or(0);
                            volumes.push(json!({
                                "url": node["Url"],
                                "volumes": vol_count,
                                "free": node["Free"],
                                "max": node["Max"],
                            }));
                        }
                    }
                }
                topology.push(json!({"name": dc_name, "racks": racks}));
            }
        }
        if let Some(dcs) = directory["Topology"]["DataCenters"].as_array() {
            push_datacenters(dcs, &mut topology, &mut volumes);
        } else if let Some(centers) = directory["Topology"].as_object() {
            for (name, center) in centers {
                if let Some(dcs) = center["DataCenters"].as_array() {
                    push_datacenters(dcs, &mut topology, &mut volumes);
                    continue;
                }
                let mut racks = Vec::new();
                if let Some(rack_map) = center.as_object() {
                    for (rack_name, rack) in rack_map {
                        let Some(nodes) = rack["DataNodes"].as_array() else {
                            continue;
                        };
                        racks.push(json!({"name": rack_name, "nodes": nodes.len()}));
                        for node in nodes.iter().filter(|n| n.is_object()) {
                            volumes.push(json!({
                                "url": node["Url"],
                                "volumes": node["Volumes"].as_array().map_or(0, Vec::len),
                                "free": node["Free"],
                                "max": node["Max"],
                            }));
                        }
                    }
                }
                topology.push(json!({"name": name, "racks": racks}));
            }
        }
        let buckets = self.objects.bucket_count().await;
        let response = json!({
            "mode": "distributed",
            "version": directory["Version"].as_str().unwrap_or(""),
            "isLeader": cluster["IsLeader"].as_bool().unwrap_or(false),
            "leader": cluster["Leader"].as_str().unwrap_or(""),
            "buckets": {"count": buckets},
            "topology": if topology.is_empty() { Value::Null } else { json!(topology) },
            "volumes": if volumes.is_empty() { Value::Null } else { json!(volumes) },
        });
        Ok(format!("{}\n", crate::config::go_any(&response)))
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
                let staging_key = format!("{}{}", BLOB_STAGING_PREFIX, hex_lower(&op));
                if self.objects.promote(sha, &staging_key).await.is_err() {
                    continue;
                }
                let Ok(raw) = crate::storage::reactivate_blob_v2(
                    factory,
                    user,
                    op,
                    sha,
                    Some(staging_key.as_str()),
                )
                .await
                else {
                    continue;
                };
                let parsed = serde_json::from_str::<Value>(&raw).ok();
                already_present = parsed
                    .as_ref()
                    .and_then(|v| v.get("reactivated").and_then(Value::as_bool))
                    .unwrap_or(false);
                let was_purging = parsed
                    .as_ref()
                    .and_then(|v| v.get("was_purging").and_then(Value::as_bool))
                    .unwrap_or(false);
                if !was_purging {
                    let _ = self
                        .objects
                        .delete_blob_checked(&staging_key, DEFAULT_S3_HTTP_TIMEOUT)
                        .await;
                }
            }
            if already_present {
                continue;
            }
            let Ok((content_length, content_type, code)) = self.objects.head_object(sha).await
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
        if let CommandOutcome::Unknown { operation } =
            crate::storage::reconcile_count(factory, user, admin, operation, id, reimported).await
        {
            return Err(StorageFailure::Unknown(operation));
        }
        Ok(format!("{{\"reimported\":{reimported}}}\n"))
    }

    fn admit(self: &Arc<Self>) -> Result<Admission, StorageFailure> {
        let mut state = self.state.lock().expect("storage registry");
        if state.closing {
            return Err(StorageFailure::Problem(
                503,
                "migration admission is closed — service shutdown in progress".into(),
            ));
        }
        state.pending += 1;
        Ok(Admission(self.clone()))
    }

    fn register(
        self: &Arc<Self>,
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
        self.state.lock().expect("storage registry").runs.insert(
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
        self.state.lock().expect("storage registry").closing = true;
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
                let state = self.state.lock().expect("storage registry");
                if state.pending == 0 && state.runs.is_empty() {
                    return;
                }
            }
            changed.await;
        }
    }

    pub async fn start_scan(
        self: &Arc<Self>,
        factory: &TxFactory,
        user: &UserPrincipal,
        admin: &AdminPermissionProof,
        operation: [u8; 16],
    ) -> Result<String, StorageFailure> {
        let _admission = self.admit()?;
        if !self.db.has_db() {
            return Err(StorageFailure::Problem(500, "database error".into()));
        }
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
            tokio::select! {
                biased;
                _ = stop.cancelled() => {},
                result = tokio::time::timeout(Duration::from_secs(2 * 60 * 60), runtime.scan(id)) => {
                    if matches!(result, Ok(true)) {
                        completion.outcome = "completed";
                    }
                }
            }
            drop(completion);
        });
        Ok(format!("{{\"id\":{id}}}\n"))
    }

    async fn scan(&self, id: i64) -> bool {
        let Ok(mut keys) = self.db.scan_keys().await else {
            self.db.scan_failed(id).await;
            return false;
        };
        let mut counts = [0i64; 4];
        let mut details = vec![];
        let mut token = None;
        loop {
            let Ok((contents, next_token, code)) = self.objects.list_page(token).await else {
                self.db.scan_failed(id).await;
                return false;
            };
            if code != 200 {
                self.db.scan_failed(id).await;
                return false;
            }
            for (key, size) in contents {
                counts[0] += 1;
                if !keys.remove(&key) {
                    counts[1] += 1;
                    details.push(json!({"sha256": key, "issue": "orphaned", "size": size}));
                }
                if counts[0] % 1000 == 0 {
                    self.db.scan_progress(id, counts, &details, false).await;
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
        let Ok(rows) = self.db.scan_drift().await else {
            self.db.scan_failed(id).await;
            return false;
        };
        for (sha, expected, actual) in rows {
            counts[3] += 1;
            details.push(json!({
                "sha256": sha,
                "issue": "refcount_drift",
                "refCountExpected": expected,
                "refCountActual": actual,
            }));
        }
        self.db.scan_progress(id, counts, &details, true).await;
        true
    }

    pub async fn recover(&self) {
        if !self.db.has_db() {
            return;
        }
        match self.db.migration_orphans().await {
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
        self: &Arc<Self>,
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
                500,
                format!(
                    "failed to create target driver: storage: unknown provider {}",
                    setjoin_contracts::go_quote::quote(target.as_bytes())
                ),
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
        if !self.db.has_db() {
            return Err(StorageFailure::Problem(500, "database error".into()));
        }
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
                .migrate(id, target_store, stop, cancel_requested, local)
                .await;
            drop(completion);
        });
        Ok(format!("{{\"id\":{id},\"status\":\"started\"}}\n"))
    }

    async fn migrate(
        &self,
        id: i64,
        target: setjoin_backup::store::Store,
        stop: CancellationToken,
        cancel_requested: Arc<std::sync::atomic::AtomicBool>,
        local: bool,
    ) -> &'static str {
        let _ = self.set_migration_status(id, "backfill").await;
        let result = self.backfill(id, &target, &stop, local).await;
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
        if !self.set_migration_status(id, status).await {
            return "persist_failed";
        }
        status
    }

    async fn set_migration_status(&self, id: i64, status: &str) -> bool {
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            self.db.migration_status_write(id, status),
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
        id: i64,
        target: &setjoin_backup::store::Store,
        stop: &CancellationToken,
        local: bool,
    ) -> Result<usize, String> {
        let rows = self.db.migration_rows().await?;
        let (mut total, mut migrated, mut failed) = (0i64, 0i64, 0usize);
        for (sha, size, minio_ref) in rows {
            if stop.is_cancelled() {
                return Err("migration stopped".into());
            }
            total += 1;
            if Self::verify_cooperatively(target, &sha, size, stop, local).await? {
                migrated += 1;
                continue;
            }
            if stop.is_cancelled() {
                return Err("migration stopped".into());
            }
            match Self::copy_blob(&*self.objects, target, &sha, &minio_ref, size, stop, local).await
            {
                Ok(()) => {
                    migrated += 1;
                    if migrated % 1000 == 0 && !stop.is_cancelled() {
                        self.db
                            .migration_progress(id, migrated, total, Some(&sha))
                            .await;
                    }
                }
                Err(error) => {
                    if stop.is_cancelled() {
                        return Err(error);
                    }
                    failed += 1;
                    eprintln!("storage migration {id} unreconciled object {sha}: {error}");
                }
            }
        }
        if stop.is_cancelled() {
            return Err("migration stopped".into());
        }
        self.db.migration_progress(id, migrated, total, None).await;
        Ok(failed)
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
        objects: &dyn StorageObjectStore,
        target: &setjoin_backup::store::Store,
        key: &str,
        minio_ref: &str,
        size: i64,
        stop: &CancellationToken,
        local: bool,
    ) -> Result<(), String> {
        let prefix =
            std::env::var("GOFREE_RESOURCE_PREFIX").unwrap_or_else(|_| "setjoin-storage".into());
        let temp = setjoin_backup::TempFile::new(&format!("{prefix}-migration-"), ".blob")?;
        let (count, digest_hex) = objects
            .download_source_to_file(key, minio_ref, &temp.path, stop)
            .await?;
        if stop.is_cancelled() {
            return Err("migration stopped".into());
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
        let source_valid = count as i128 == size as i128 && digest_hex.eq_ignore_ascii_case(key);
        let target_valid = if source_valid {
            Self::verify_cooperatively(target, key, size, stop, local).await?
        } else {
            false
        };
        if !source_valid || !target_valid {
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
            .ok_or_else(|| StorageFailure::Problem(404, "migration not found".into()))?;
        let quote = |s: &str| setjoin_contracts::go_quote::quote(s.as_bytes());
        if !matches!(status.as_str(), "dual_write" | "backfill") {
            return Err(StorageFailure::Problem(
                409,
                format!(
                    "migration: not in a cancellable state: migration {id} is {}",
                    quote(&status)
                ),
            ));
        }
        let run = {
            self.state
                .lock()
                .expect("storage registry")
                .runs
                .get(&("migration", id))
                .cloned()
        };
        let Some(mut run) = run else {
            return Err(StorageFailure::Problem(
                409,
                format!(
                    "migration: no live run for this migration in this process: migration {id} (row status {})",
                    quote(&status)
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
                "migration: cancel drain deadline expired — run goroutine still live".into(),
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
                    "migration: not in a cancellable state: migration {id} stopped at {} — not the cancelled outcome",
                    quote(other)
                ),
            )),
        }
    }
}
