//! Process storage adapters for F08 (#459). Database contracts live in setjoin-platform.
use crate::recovery_worker::S3Store;
use futures_util::TryStreamExt;
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};

pub struct Runtime {
    store: Arc<S3Store>,
    master: String,
    http: reqwest::Client,
    pool: Option<setjoin_pg::WorkerPool>,
    migration: MigrationConfig,
    state: std::sync::Mutex<State>,
    changed: tokio::sync::Notify,
    stopping: tokio_util::sync::CancellationToken,
}

impl Runtime {
    pub fn new(store: Arc<S3Store>, master: String) -> Result<Self, String> {
        let migration = MigrationConfig {
            bucket: store.bucket_name(),
            ..MigrationConfig::default()
        };
        setjoin_tls::install_default_provider();
        Ok(Self {
            store,
            migration,
            master,
            pool: None,
            state: std::sync::Mutex::new(State::default()),
            changed: tokio::sync::Notify::new(),
            stopping: tokio_util::sync::CancellationToken::new(),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .build()
                .map_err(|e| e.to_string())?,
        })
    }

    /// The master URL uses the shared S3 scheme and host, replacing an explicit port.
    pub fn from_env() -> Result<Self, String> {
        let store = Arc::new(S3Store::from_env()?);
        let mut master = reqwest::Url::parse(store.endpoint()).map_err(|e| e.to_string())?;
        // URL normalizes explicit :80/:443 away; Go still replaces those ports.
        if store
            .endpoint()
            .parse::<hyper::Uri>()
            .ok()
            .and_then(|uri| uri.port_u16())
            .is_some()
        {
            master
                .set_port(Some(9333))
                .map_err(|_| "invalid storage master port")?;
        }
        let bucket = store.bucket_name();
        Ok(
            Self::new(store, master.to_string().trim_end_matches('/').into())?
                .with_migration_config(MigrationConfig {
                    provider: std::env::var("STORAGE_PROVIDER").unwrap_or_default(),
                    endpoint: std::env::var("STORAGE_ENDPOINT").unwrap_or_default(),
                    access: std::env::var("STORAGE_ACCESS_KEY").unwrap_or_default(),
                    secret: std::env::var("STORAGE_SECRET_KEY").unwrap_or_default(),
                    bucket,
                }),
        )
    }

    async fn seaweed(&self, path: &str) -> Result<Value, String> {
        // Go intentionally ignores the HTTP status if the response is valid JSON.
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
                            volumes.push(json!({"url": node["Url"], "volumes": vol_count, "free": node["Free"], "max": node["Max"]}));
                        }
                    }
                }
                topology.push(json!({"name": dc_name, "racks": racks}));
            }
        }
        // #321: project modern SeaweedFS DataCenters topology arrays as well as legacy map topology.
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
                        racks.push(json!({"name":rack_name,"nodes":nodes.len()}));
                        for node in nodes.iter().filter(|n| n.is_object()) {
                            volumes.push(json!({"url":node["Url"],"volumes":node["Volumes"].as_array().map_or(0, Vec::len),"free":node["Free"],"max":node["Max"]}));
                        }
                    }
                }
                topology.push(json!({"name":name,"racks":racks}));
            }
        }
        let buckets = match self.store.bucket().await {
            Ok(bucket) => match bucket.credentials().await {
                Ok(credentials) => {
                    setjoin_tls::install_default_provider();
                    s3::Bucket::list_buckets(bucket.region(), credentials)
                        .await
                        .map(|b| b.buckets.bucket.len())
                        .unwrap_or(0)
                }
                Err(_) => 0,
            },
            Err(_) => 0,
        };
        let response = json!({
            "mode":"distributed", "version":directory["Version"].as_str().unwrap_or(""),
            "isLeader":cluster["IsLeader"].as_bool().unwrap_or(false),
            "leader":cluster["Leader"].as_str().unwrap_or(""),
            "buckets":{"count":buckets},
            "topology": if topology.is_empty() {Value::Null} else {json!(topology)},
            "volumes": if volumes.is_empty() {Value::Null} else {json!(volumes)},
        });
        Ok(format!("{}\n", setjoin_platform::config::go_any(&response)))
    }
}

pub enum Failure {
    Problem(u16, String),
    Unknown(setjoin_contracts::ids::OperationId),
}

impl Runtime {
    pub async fn reconcile(
        &self,
        factory: &setjoin_authz::principals::TxFactory,
        user: &setjoin_authz::principals::UserPrincipal,
        admin: &setjoin_authz::principals::AdminPermissionProof,
        id: i64,
        operation: [u8; 16],
    ) -> Result<String, Failure> {
        use setjoin_pg::CommandOutcome;
        use setjoin_platform::storage;
        let Some((status, raw)) = storage::reconcile_details(factory, admin, id)
            .await
            .map_err(|_| Failure::Problem(500, "database error".into()))?
        else {
            return Err(Failure::Problem(404, "scan not found".into()));
        };
        if status != "completed" {
            return Err(Failure::Problem(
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
            .ok_or_else(|| Failure::Problem(500, "invalid scan details".into()))?;
        let mut reimported = 0;
        for detail in details.as_array().into_iter().flatten() {
            if detail["issue"].as_str() != Some("orphaned") {
                continue;
            }
            let Some(sha) = detail["sha256"].as_str().filter(|s| !s.is_empty()) else {
                continue;
            };
            // Serialize with Mark-and-Sweep GC (#550/#551) BEFORE probing S3: stage a
            // copy under tmp/blob-upload/* FIRST, then call blob_gc_reactivate_v2() so
            // purging_at is cleared ONLY in the same transaction that durably enqueues
            // blob.promote_verify. Clean up staging permanently if was_purging == false.
            let mut already_present = false;
            if crate::blob_gc::is_bare_sha256(sha) {
                use crate::recovery_worker::ObjectStore as _;
                let Some(op) = crate::jmap::random() else {
                    continue;
                };
                let staging_key = format!(
                    "{}{}",
                    crate::blob_retention::BLOB_STAGING_PREFIX,
                    crate::jmap::reply::hex(&op)
                );
                if self.store.promote(sha, &staging_key).await.is_err() {
                    continue;
                }
                let Ok(raw) =
                    storage::reactivate_blob_v2(factory, user, op, sha, Some(staging_key.as_str()))
                        .await
                else {
                    // Leave staging_key intact on an ambiguous DB error so a committed
                    // blob.promote_verify keeps its bytes; 24h sweep reaps if uncommitted.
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
                        .store
                        .delete_blob_checked(&staging_key, crate::blob_gc::DEFAULT_S3_HTTP_TIMEOUT)
                        .await;
                }
            }
            // #321: if the blob already existed in `blobs` (conflict/no-op), do not count it as reimported.
            if already_present {
                continue;
            }
            let Ok(bucket) = self.store.bucket().await else {
                continue;
            };
            let Ok((head, code)) = bucket.head_object(sha).await else {
                continue;
            };
            if code != 200 {
                continue;
            }
            let content_type = head
                .content_type
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("application/octet-stream");
            let Some(blob_operation) = crate::jmap::random() else {
                return Err(Failure::Problem(503, "service unavailable".into()));
            };
            match storage::reimport_blob(
                factory,
                user,
                admin,
                blob_operation,
                sha,
                &format!("{}/{sha}", bucket.name()),
                head.content_length.unwrap_or(0),
                content_type,
            )
            .await
            {
                CommandOutcome::Committed(()) => reimported += 1,
                CommandOutcome::RolledBack(_) => {}
                CommandOutcome::Unknown { operation } => return Err(Failure::Unknown(operation)),
            }
        }
        if let CommandOutcome::Unknown { operation } =
            storage::reconcile_count(factory, user, admin, operation, id, reimported).await
        {
            return Err(Failure::Unknown(operation));
        }
        Ok(format!("{{\"reimported\":{reimported}}}\n"))
    }
}

#[derive(Default)]
struct State {
    closing: bool,
    pending: usize,
    runs: std::collections::HashMap<(&'static str, i64), Run>,
}
#[derive(Clone)]
struct Run {
    stop: tokio_util::sync::CancellationToken,
    cancel_requested: Arc<std::sync::atomic::AtomicBool>,
    done: tokio::sync::watch::Receiver<Option<&'static str>>,
}
struct Admission(Arc<Runtime>);
impl Drop for Admission {
    fn drop(&mut self) {
        self.0.state.lock().expect("storage registry").pending -= 1;
        self.0.changed.notify_waiters();
    }
}
struct Completion {
    runtime: Arc<Runtime>,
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
impl Runtime {
    pub fn with_database(mut self, pool: setjoin_pg::WorkerPool) -> Self {
        self.pool = Some(pool);
        self
    }
    fn admit(self: &Arc<Self>) -> Result<Admission, Failure> {
        let mut state = self.state.lock().expect("storage registry");
        if state.closing {
            return Err(Failure::Problem(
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
        tokio_util::sync::CancellationToken,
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
    /// Closing is visible before pending admissions are joined. Dependencies remain live
    /// after a drain timeout: only observed task exits release execution ownership.
    pub async fn shutdown(&self) {
        self.state.lock().expect("storage registry").closing = true;
        self.stopping.cancel();
        if tokio::time::timeout(Duration::from_secs(20), self.drained())
            .await
            .is_err()
        {
            eprintln!("storage migration drain expired; execution ownership retained; waiting for live tasks");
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
        factory: &setjoin_authz::principals::TxFactory,
        user: &setjoin_authz::principals::UserPrincipal,
        admin: &setjoin_authz::principals::AdminPermissionProof,
        operation: [u8; 16],
    ) -> Result<String, Failure> {
        let _admission = self.admit()?;
        let pool = self
            .pool
            .clone()
            .ok_or_else(|| Failure::Problem(500, "database error".into()))?;
        let id = match setjoin_platform::storage::begin_scan(factory, user, admin, operation).await
        {
            setjoin_pg::CommandOutcome::Committed(id) => id,
            setjoin_pg::CommandOutcome::RolledBack(_) => {
                return Err(Failure::Problem(500, "database error".into()))
            }
            setjoin_pg::CommandOutcome::Unknown { operation } => {
                return Err(Failure::Unknown(operation))
            }
        };
        let (stop, _cancel_requested, mut completion) = self.register("scan", id);
        let runtime = self.clone();
        tokio::spawn(async move {
            tokio::select! {
                biased;
                _=stop.cancelled()=>{},
                result=tokio::time::timeout(Duration::from_secs(2*60*60),runtime.scan(&pool,id))=>{
                    if matches!(result, Ok(true)) { completion.outcome="completed"; }
                }
            }
            drop(completion);
        });
        Ok(format!("{{\"id\":{id}}}\n"))
    }
    async fn scan(&self, pool: &setjoin_pg::WorkerPool, id: i64) -> bool {
        let Ok(mut keys) = scan_keys(pool).await else {
            scan_failed(pool, id).await;
            return false;
        };
        let mut counts = [0i64; 4];
        let mut details = vec![];
        // #321: bucket/listing failures must fail the scan instead of completing with false missing counts.
        let Ok(bucket) = self.store.bucket().await else {
            scan_failed(pool, id).await;
            return false;
        };
        let mut token = None;
        loop {
            let Ok((page, code)) = bucket
                .list_page(String::new(), None, token, None, Some(1000))
                .await
            else {
                scan_failed(pool, id).await;
                return false;
            };
            if code != 200 {
                scan_failed(pool, id).await;
                return false;
            }
            for object in page.contents {
                counts[0] += 1;
                if !keys.remove(&object.key) {
                    counts[1] += 1;
                    details
                        .push(json!({"sha256":object.key,"issue":"orphaned","size":object.size}));
                }
                if counts[0] % 1000 == 0 {
                    scan_progress(pool, id, counts, &details, false).await;
                    details.clear();
                }
            }
            token = page.next_continuation_token.filter(|_| page.is_truncated);
            if token.is_none() {
                break;
            }
        }
        for sha in keys {
            counts[2] += 1;
            details.push(json!({"sha256":sha,"issue":"missing"}));
        }
        let Ok(rows) = scan_drift(pool).await else {
            scan_failed(pool, id).await;
            return false;
        };
        for (sha, expected, actual) in rows {
            counts[3] += 1;
            details.push(json!({"sha256":sha,"issue":"refcount_drift","refCountExpected":expected,"refCountActual":actual}));
        }
        scan_progress(pool, id, counts, &details, true).await;
        true
    }
}

#[derive(Clone, Default)]
pub struct MigrationConfig {
    pub provider: String,
    pub endpoint: String,
    pub access: String,
    pub secret: String,
    pub bucket: String,
}
impl Runtime {
    pub fn with_migration_config(mut self, config: MigrationConfig) -> Self {
        self.migration = config;
        self
    }
    /// Go has no production exclusivity attestation. Recovery therefore observes
    /// orphan rows and cannot authorize reclaiming another process's live job.
    pub async fn recover(&self) {
        let Some(pool) = &self.pool else { return };
        let observed = migration_orphans(pool).await;
        match observed {
            Ok(rows) => {
                for (id, status) in rows {
                    eprintln!("storage migration {id} remains {status}; exclusive execution ownership not proven; reclaim deferred");
                }
            }
            Err(error) => eprintln!("storage migration startup recovery failed: {error}"),
        }
    }
    pub async fn start_migration(
        self: &Arc<Self>,
        factory: &setjoin_authz::principals::TxFactory,
        user: &setjoin_authz::principals::UserPrincipal,
        admin: &setjoin_authz::principals::AdminPermissionProof,
        operation: [u8; 16],
        requested: &str,
    ) -> Result<String, Failure> {
        let target = if requested.is_empty() {
            &self.migration.provider
        } else {
            requested
        };
        if target.is_empty() || target == "s3" {
            return Err(Failure::Problem(
                400,
                "target provider required and must differ from current".into(),
            ));
        }
        if !matches!(target, "posix" | "backup_s3" | "oss") {
            return Err(Failure::Problem(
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
        .map_err(|e| Failure::Problem(500, format!("failed to create target driver: {e}")))?;
        let target_store = if target == "backup_s3" {
            target_store.with_aws_operation_query()
        } else if target == "oss" {
            target_store.with_signing_region(String::new())
        } else {
            target_store
        };
        // #321: read source blobs with the primary store's own credentials, not the target's STORAGE_* credentials.
        let source = self.store.clone();
        let _admission = self.admit()?;
        let pool = self
            .pool
            .clone()
            .ok_or_else(|| Failure::Problem(500, "database error".into()))?;
        let local = target == "posix";
        let provider = if target == "backup_s3" { "s3" } else { target };
        let id = match setjoin_platform::storage::begin_migration(
            factory, user, admin, operation, provider,
        )
        .await
        {
            setjoin_pg::CommandOutcome::Committed(id) => id,
            setjoin_pg::CommandOutcome::RolledBack(_) => {
                return Err(Failure::Problem(
                    500,
                    "failed to start migration: migration: record start: database error".into(),
                ))
            }
            setjoin_pg::CommandOutcome::Unknown { operation } => {
                return Err(Failure::Unknown(operation))
            }
        };
        let (stop, cancel_requested, mut completion) = self.register("migration", id);
        let runtime = self.clone();
        tokio::spawn(async move {
            completion.outcome = runtime
                .migrate(
                    &pool,
                    id,
                    source,
                    target_store,
                    stop,
                    cancel_requested,
                    local,
                )
                .await;
            drop(completion);
        });
        Ok(format!("{{\"id\":{id},\"status\":\"started\"}}\n"))
    }
    #[allow(clippy::too_many_arguments)]
    async fn migrate(
        &self,
        pool: &setjoin_pg::WorkerPool,
        id: i64,
        source: Arc<S3Store>,
        target: setjoin_backup::store::Store,
        stop: tokio_util::sync::CancellationToken,
        cancel_requested: Arc<std::sync::atomic::AtomicBool>,
        local: bool,
    ) -> &'static str {
        let _ = Self::set_migration_status(pool, id, "backfill").await;
        // A dropped filesystem future can leave Tokio blocking work copying after
        // the run "exited". Join it; only cooperative network I/O may be interrupted.
        let result = self
            .backfill(pool, id, &source, &target, &stop, local)
            .await;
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
        // #321: never acknowledge a terminal outcome (e.g. cancelled) when persistence failed.
        if !Self::set_migration_status(pool, id, status).await {
            return "persist_failed";
        }
        status
    }
    async fn set_migration_status(pool: &setjoin_pg::WorkerPool, id: i64, status: &str) -> bool {
        let result = tokio::time::timeout(
            Duration::from_secs(10),
            migration_status_write(pool, id, status),
        )
        .await;
        match result {
            Ok(Ok(())) => true,
            result => {
                eprintln!("storage migration {id} intended {status}; persistence failed {result:?}; reconcile row manually");
                false
            }
        }
    }
    #[allow(clippy::too_many_arguments)]
    async fn backfill(
        &self,
        pool: &setjoin_pg::WorkerPool,
        id: i64,
        source: &S3Store,
        target: &setjoin_backup::store::Store,
        stop: &tokio_util::sync::CancellationToken,
        local: bool,
    ) -> Result<usize, String> {
        let mut tx = pool
            .begin_repeatable_read_only()
            .await
            .map_err(|e| e.message)?;
        let mut rows = tx.query_stream(
            "SELECT sha256,size_bytes,minio_ref FROM public.blob_live_catalog() ORDER BY sha256",
            &[],
        ).await.map_err(|e| e.message)?;
        let (mut total, mut migrated, mut failed) = (0i64, 0i64, 0usize);
        loop {
            let next = tokio::select! {
                biased;
                _ = stop.cancelled() => return Err("migration stopped".into()),
                row = rows.try_next() => row.map_err(|e| e.message)?,
            };
            let Some(row) = next else { break };
            let sha: String = row.try_get(0).map_err(|e| e.to_string())?;
            let size: i64 = row.try_get(1).map_err(|e| e.to_string())?;
            let minio_ref: String = row.try_get(2).map_err(|e| e.to_string())?;
            total += 1;
            // Go verifies a target by GET/read-back, never by existence alone.
            if Self::verify_cooperatively(target, &sha, size, stop, local).await? {
                migrated += 1;
                continue;
            }
            if stop.is_cancelled() {
                return Err("migration stopped".into());
            }
            match Self::copy_blob(source, target, &sha, &minio_ref, size, stop, local).await {
                Ok(()) => {
                    migrated += 1;
                    if migrated % 1000 == 0 && !stop.is_cancelled() {
                        migration_progress(pool, id, migrated, total, Some(&sha)).await;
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
        drop(rows);
        tx.commit().await.map_err(|e| e.message)?;
        // #321: record total_blobs as all catalog blobs seen, not only successful copies.
        migration_progress(pool, id, migrated, total, None).await;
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
        stop: &tokio_util::sync::CancellationToken,
        local: bool,
    ) -> Result<bool, String> {
        if local {
            return Ok(Self::verified(target, key, size).await);
        }
        tokio::select! {biased;_=stop.cancelled()=>Err("migration stopped".into()),verified=Self::verified(target,key,size)=>Ok(verified)}
    }
    async fn copy_blob(
        source: &S3Store,
        target: &setjoin_backup::store::Store,
        key: &str,
        minio_ref: &str,
        size: i64,
        stop: &tokio_util::sync::CancellationToken,
        local: bool,
    ) -> Result<(), String> {
        use s3::request::Request as _;
        use sha2::{Digest, Sha256};
        use tokio::io::AsyncWriteExt;
        let prefix =
            std::env::var("GOFREE_RESOURCE_PREFIX").unwrap_or_else(|_| "setjoin-storage".into());
        let temp = setjoin_backup::TempFile::new(&format!("{prefix}-migration-"), ".blob")?;
        let bucket = tokio::select! {biased;_=stop.cancelled()=>return Err("migration stopped".into()),bucket=source.bucket()=>bucket?};
        let preferred = setjoin_backup::worker::resolve_primary_source_key(key, minio_ref);
        let fallback = if preferred == key {
            format!("blobs/{key}")
        } else {
            key.to_owned()
        };
        let mut response = {
            let request = s3::request::tokio_backend::ReqwestRequest::new(
                &bucket,
                &preferred,
                s3::command::Command::GetObject,
            )
            .await
            .map_err(|e| e.to_string())?;
            let first = tokio::select! {biased;_=stop.cancelled()=>return Err("migration stopped".into()),response=request.response()=>response.map_err(|e|e.to_string())?};
            if first.status().as_u16() == 404 {
                let alt_req = s3::request::tokio_backend::ReqwestRequest::new(
                    &bucket,
                    &fallback,
                    s3::command::Command::GetObject,
                )
                .await
                .map_err(|e| e.to_string())?;
                tokio::select! {biased;_=stop.cancelled()=>return Err("migration stopped".into()),response=alt_req.response()=>response.map_err(|e|e.to_string())?}
            } else {
                first
            }
        };
        if response.status().as_u16() != 200 {
            return Err(format!("source HTTP {}", response.status()));
        }
        let modified = response
            .headers()
            .get("last-modified")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if ![
            "%a, %-d %b %Y %H:%M:%S GMT",
            "%a, %e %b %Y %H:%M:%S GMT",
            "%a, %e %b %y %H:%M:%S GMT",
        ]
        .iter()
        .any(|f| jiff::civil::DateTime::strptime(f, modified).is_ok())
        {
            return Err("invalid source Last-Modified".into());
        }
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&temp.path)
            .await
            .map_err(|e| e.to_string())?;
        let (mut hash, mut count) = (Sha256::new(), 0u64);
        loop {
            let next = tokio::select! {biased;_=stop.cancelled()=>return Err("migration stopped".into()),next=response.chunk()=>next.map_err(|e|e.to_string())?};
            let Some(bytes) = next else { break };
            hash.update(&bytes);
            count += bytes.len() as u64;
            file.write_all(&bytes).await.map_err(|e| e.to_string())?;
        }
        file.sync_all().await.map_err(|e| e.to_string())?;
        drop(file);
        if stop.is_cancelled() {
            return Err("migration stopped".into());
        }
        if local {
            target.put_file(key, &temp.path).await?;
        } else {
            tokio::select! {biased;_=stop.cancelled()=>return Err("migration stopped".into()),result=target.put_file(key,&temp.path)=>result?};
        }
        let source_valid = count as i128 == size as i128
            && format!("{:x}", hash.finalize()).eq_ignore_ascii_case(key);
        let target_valid = if source_valid {
            Self::verify_cooperatively(target, key, size, stop, local).await?
        } else {
            false
        };
        if !source_valid || !target_valid {
            let deleted = if local {
                target.delete(key).await
            } else {
                tokio::select! {biased;_=stop.cancelled()=>return Err("migration stopped".into()),result=target.delete(key)=>result}
            };
            if let Err(error) = deleted {
                eprintln!("migration partial delete failed {key}: {error}");
            }
            return Err("copied object failed integrity verification".into());
        }
        Ok(())
    }
}

impl Runtime {
    pub async fn cancel_migration(
        &self,
        factory: &setjoin_authz::principals::TxFactory,
        admin: &setjoin_authz::principals::AdminPermissionProof,
        id: i64,
    ) -> Result<String, Failure> {
        let status = setjoin_platform::storage::migration_row_status(factory, admin, id)
            .await
            .ok_or_else(|| Failure::Problem(404, "migration not found".into()))?;
        let quote = |s: &str| setjoin_contracts::go_quote::quote(s.as_bytes());
        if !matches!(status.as_str(), "dual_write" | "backfill") {
            return Err(Failure::Problem(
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
            return Err(Failure::Problem(409,format!("migration: no live run for this migration in this process: migration {id} (row status {})",quote(&status))));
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
            Failure::Problem(
                503,
                "migration: cancel drain deadline expired — run goroutine still live".into(),
            )
        })?;
        match outcome {
            "cancelled"=>Ok("{\"status\":\"cancelled\"}\n".into()),
            "persist_failed"=>Err(Failure::Problem(500,format!("migration: failed to persist terminal state for migration {id}"))),
            "cutover"=>Err(Failure::Problem(409,format!("migration: not in a cancellable state: migration {id} rests at \"cutover\" — the run completed its backfill before the handshake could stop it"))),
            other=>Err(Failure::Problem(409,format!("migration: not in a cancellable state: migration {id} stopped at {} — not the cancelled outcome",quote(other)))),
        }
    }
}

async fn scan_keys(
    pool: &setjoin_pg::WorkerPool,
) -> Result<std::collections::BTreeSet<String>, String> {
    let mut tx = pool
        .begin_repeatable_read_only()
        .await
        .map_err(|e| e.message)?;
    let mut rows = tx
        .query_stream("SELECT sha256 FROM blobs", &[])
        .await
        .map_err(|e| e.message)?;
    let mut keys = std::collections::BTreeSet::new();
    // #321: propagate cursor errors rather than completing a partial scan.
    while let Some(row) = rows.try_next().await.map_err(|e| e.message)? {
        if let Ok(key) = row.try_get::<_, String>(0) {
            keys.insert(key);
        }
    }
    drop(rows);
    tx.commit().await.map_err(|e| e.message)?;
    Ok(keys)
}

async fn scan_drift(pool: &setjoin_pg::WorkerPool) -> Result<Vec<(String, i64, i64)>, String> {
    let mut tx = pool
        .begin_repeatable_read_only()
        .await
        .map_err(|e| e.message)?;
    let mut rows = tx
        .query_stream(
            "SELECT b.sha256, \
                    CASE WHEN lc.sha256 IS NOT NULL THEN 1::bigint ELSE 0::bigint END, \
                    CASE WHEN COALESCE(s.gc_state, 'active') = 'active' THEN 1::bigint ELSE 0::bigint END \
               FROM public.blobs b \
               LEFT JOIN public.blob_live_catalog() lc ON lc.sha256 = b.sha256 \
               LEFT JOIN public.blob_gc_state s ON s.blob_sha256 = b.sha256 \
              WHERE (lc.sha256 IS NOT NULL AND COALESCE(s.gc_state, 'active') <> 'active') \
                 OR (lc.sha256 IS NULL AND COALESCE(s.gc_state, 'active') = 'active' \
                     AND COALESCE(s.last_touched_at, b.created_at) < now() - interval '48 hours')",
            &[],
        )
        .await.map_err(|e| e.message)?;
    let mut drift = vec![];
    // #321: propagate cursor errors rather than completing a partial drift check.
    while let Some(row) = rows.try_next().await.map_err(|e| e.message)? {
        if let (Ok(key), Ok(expected), Ok(actual)) =
            (row.try_get(0), row.try_get(1), row.try_get(2))
        {
            drift.push((key, expected, actual));
        }
    }
    drop(rows);
    tx.commit().await.map_err(|e| e.message)?;
    Ok(drift)
}

async fn scan_failed(pool: &setjoin_pg::WorkerPool, id: i64) {
    if let Ok(mut tx) = pool.begin_read_write().await {
        match tx
            .execute(
                "UPDATE storage_dr_scans SET status='failed',completed_at=now() WHERE id=$1",
                &[(&id, setjoin_pg::Type::INT8)],
            )
            .await
        {
            Ok(_) => {
                if let Err(e) = tx.commit().await {
                    eprintln!(
                        "storage scan {id}: failure status commit failed: {}",
                        e.message
                    );
                }
            }
            Err(_) => {
                let _ = tx.rollback().await;
            }
        }
    }
}

async fn scan_progress(
    pool: &setjoin_pg::WorkerPool,
    id: i64,
    counts: [i64; 4],
    details: &[serde_json::Value],
    complete: bool,
) {
    let [total, orphaned, missing, drift] = counts;
    let mut params: Vec<setjoin_pg::Param<'_>> = vec![
        (&total, setjoin_pg::Type::INT8),
        (&orphaned, setjoin_pg::Type::INT8),
        (&missing, setjoin_pg::Type::INT8),
        (&drift, setjoin_pg::Type::INT8),
        (&id, setjoin_pg::Type::INT8),
    ];
    let text = if details.is_empty() {
        "null".into()
    } else {
        serde_json::to_string(details).unwrap_or_else(|_| "[]".into())
    };
    let sql = if complete {
        params.push((&text, setjoin_pg::Type::TEXT));
        "UPDATE storage_dr_scans SET status='completed',total_scanned=$1,orphaned_count=$2,missing_count=$3,refcount_drift_count=$4,details=COALESCE(details,'[]'::jsonb)||$6::jsonb,completed_at=now() WHERE id=$5"
    } else if details.is_empty() {
        "UPDATE storage_dr_scans SET total_scanned=$1,orphaned_count=$2,missing_count=$3,refcount_drift_count=$4 WHERE id=$5"
    } else {
        params.push((&text, setjoin_pg::Type::TEXT));
        "UPDATE storage_dr_scans SET total_scanned=$1,orphaned_count=$2,missing_count=$3,refcount_drift_count=$4,details=COALESCE(details,'[]'::jsonb)||$6::jsonb WHERE id=$5"
    };
    match pool.begin_read_write().await {
        Ok(mut tx) => match tx.execute(sql, &params).await {
            Ok(_) => {
                if let Err(e) = tx.commit().await {
                    eprintln!("storage scan {id} progress commit failed: {}", e.message);
                }
            }
            Err(e) => {
                let _ = tx.rollback().await;
                eprintln!("storage scan {id} progress failed: {}", e.message);
            }
        },
        Err(e) => eprintln!("storage scan {id} progress failed: {}", e.message),
    }
}

async fn migration_status_write(
    pool: &setjoin_pg::WorkerPool,
    id: i64,
    status: &str,
) -> Result<(), String> {
    let sql = if matches!(status, "failed" | "cancelled" | "completed") {
        "UPDATE storage_migrations SET status=$1,completed_at=now() WHERE id=$2"
    } else {
        "UPDATE storage_migrations SET status=$1 WHERE id=$2"
    };
    let mut tx = pool.begin_read_write().await.map_err(|e| e.message)?;
    let res = tx
        .execute(
            sql,
            &[
                (&status, setjoin_pg::Type::TEXT),
                (&id, setjoin_pg::Type::INT8),
            ],
        )
        .await;
    match res {
        Ok(_) => tx.commit().await.map_err(|e| e.message),
        Err(e) => {
            let _ = tx.rollback().await;
            Err(e.message)
        }
    }
}

async fn migration_progress(
    pool: &setjoin_pg::WorkerPool,
    id: i64,
    migrated: i64,
    total: i64,
    last: Option<&str>,
) {
    let Ok(mut tx) = pool.begin_read_write().await else {
        eprintln!("storage migration {id} progress failed: pool unavailable");
        return;
    };
    let result = if let Some(key) = last {
        tx.execute(
            "UPDATE storage_migrations SET migrated=$1,total_blobs=$2,last_key=$3 WHERE id=$4",
            &[
                (&migrated, setjoin_pg::Type::INT8),
                (&total, setjoin_pg::Type::INT8),
                (&key, setjoin_pg::Type::TEXT),
                (&id, setjoin_pg::Type::INT8),
            ],
        )
        .await
    } else {
        tx.execute(
            "UPDATE storage_migrations SET migrated=$1,total_blobs=$2 WHERE id=$3",
            &[
                (&migrated, setjoin_pg::Type::INT8),
                (&total, setjoin_pg::Type::INT8),
                (&id, setjoin_pg::Type::INT8),
            ],
        )
        .await
    };
    match result {
        Ok(_) => {
            if let Err(error) = tx.commit().await {
                eprintln!(
                    "storage migration {id} progress commit failed: {}",
                    error.message
                );
            }
        }
        Err(error) => {
            let _ = tx.rollback().await;
            eprintln!("storage migration {id} progress failed: {}", error.message);
        }
    }
}

async fn migration_orphans(pool: &setjoin_pg::WorkerPool) -> Result<Vec<(i64, String)>, String> {
    let mut tx = pool
        .begin_repeatable_read_only()
        .await
        .map_err(|e| e.message)?;
    let rows = match tx
        .query(
            "SELECT id,status FROM storage_migrations WHERE status IN('dual_write','backfill') ORDER BY id",
            &[],
        )
        .await
    {
        Ok(rows) => rows,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(e.message);
        }
    };
    tx.commit().await.map_err(|e| e.message)?;
    Ok(rows
        .iter()
        .filter_map(|r| Some((r.try_get(0).ok()?, r.try_get(1).ok()?)))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http_body_util::Full;
    use hyper::{service::service_fn, Response};
    use hyper_util::rt::TokioIo;
    use sha2::{Digest, Sha256};

    #[tokio::test]
    async fn copy_blob_backfills_both_bare_and_prefixed_source_layouts() {
        let bare_bytes = b"platform backfill bare payload".to_vec();
        let bare_sha = format!("{:x}", Sha256::digest(&bare_bytes));
        let prefixed_bytes = b"platform backfill prefixed payload".to_vec();
        let prefixed_sha = format!("{:x}", Sha256::digest(&prefixed_bytes));

        let bare_key = bare_sha.clone();
        let prefixed_key = format!("blobs/{prefixed_sha}");
        let bare_body = bare_bytes.clone();
        let prefixed_body = prefixed_bytes.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let server = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let bk = bare_key.clone();
                let pk = prefixed_key.clone();
                let bb = bare_body.clone();
                let pb = prefixed_body.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req| {
                        let bk = bk.clone();
                        let pk = pk.clone();
                        let bb = bb.clone();
                        let pb = pb.clone();
                        async move {
                            let path = req.uri().path();
                            let query = req.uri().query().unwrap_or("");
                            let resp = if query == "location=" {
                                Response::builder()
                                    .status(200)
                                    .body(Full::new(Bytes::from(
                                        "<LocationConstraint>us-east-1</LocationConstraint>",
                                    )))
                                    .expect("resp")
                            } else if path == format!("/mailblobs/{bk}") {
                                Response::builder()
                                    .status(200)
                                    .header("last-modified", "Thu, 01 Jan 2026 00:00:00 GMT")
                                    .body(Full::new(Bytes::from(bb)))
                                    .expect("resp")
                            } else if path == format!("/mailblobs/{pk}") {
                                Response::builder()
                                    .status(200)
                                    .header("last-modified", "Thu, 01 Jan 2026 00:00:00 GMT")
                                    .body(Full::new(Bytes::from(pb)))
                                    .expect("resp")
                            } else {
                                Response::builder()
                                    .status(404)
                                    .body(Full::new(Bytes::new()))
                                    .expect("resp")
                            };
                            Ok::<_, std::convert::Infallible>(resp)
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let source =
            S3Store::new(&format!("http://{addr}"), "mailblobs", "ak", "sk").expect("source s3");
        let tmp = std::env::temp_dir().join(format!(
            "setjoin-platform-backfill-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let target = setjoin_backup::store::Store::driver(
            "posix",
            "",
            "",
            tmp.to_str().expect("utf8"),
            "",
            "",
        )
        .expect("target posix");
        let stop = tokio_util::sync::CancellationToken::new();

        // 1. Bare source key (minio_ref = "mailblobs/<sha>")
        Runtime::copy_blob(
            &source,
            &target,
            &bare_sha,
            &format!("mailblobs/{bare_sha}"),
            bare_bytes.len() as i64,
            &stop,
            true,
        )
        .await
        .expect("backfill bare blob");
        assert_eq!(
            target.get(&bare_sha, 1024).await.expect("read bare"),
            bare_bytes
        );

        // 2. Prefixed-only source key (minio_ref = "blobs/<sha>")
        Runtime::copy_blob(
            &source,
            &target,
            &prefixed_sha,
            &format!("blobs/{prefixed_sha}"),
            prefixed_bytes.len() as i64,
            &stop,
            true,
        )
        .await
        .expect("backfill prefixed blob");
        assert_eq!(
            target
                .get(&prefixed_sha, 1024)
                .await
                .expect("read prefixed"),
            prefixed_bytes
        );

        server.abort();
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
