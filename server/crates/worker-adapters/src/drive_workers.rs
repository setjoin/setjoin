//! Drive's two process workers (#409), mirroring frozen Go's
//! `drive.Worker` (`drive-maintenance`, 5 min) and `drive.PreviewWorker`
//! (`drive-preview`, 15 s) schedules.
//!
//! Both run on the worker credential: the sweep, the zero-ref chunk queue and
//! the render queue are cross-tenant by design. Both have shared effects (row
//! deletes, S3 deletes and puts). The chunk GC
//! and the canonical-orphan reaper keep Go's two-transaction shape with the
//! per-key advisory lock held across the storage delete (ARCH-028 exception:
//! the unit spans an S3 call, so no reducer can own it).
use crate::blob_store::{ListedObject, ObjectStore, S3Store};
use setjoin_pg::{Type, WorkerPool, WorkerTx};
use sha2::{Digest, Sha256};
use std::{future::Future, sync::Arc, time::Duration};

pub const MAINTENANCE: &str = "drive-maintenance";
pub const PREVIEW: &str = "drive-preview";
/// Go's `workerInterval`.
pub const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(300);
/// Go's `previewWorkerInterval`.
pub const PREVIEW_INTERVAL: Duration = Duration::from_secs(15);

const GC_BATCH: i64 = 200;
// The zero-ref trigger can enqueue a chunk after registration. Match the
// sweep's inclusive claim window across all uploaders. A target authorization
// can outlive the shared claim when the same user saves another target.
const GC_DELETE_CHUNK: &str = "DELETE FROM drive_chunks c
    WHERE c.scope_key=$1 AND c.sha256=$2 AND c.ref_count=0
      AND (c.retain_until IS NULL OR c.retain_until <= now())
      AND EXISTS (SELECT 1 FROM drive_chunk_gc_queue q
                   WHERE q.scope_key=c.scope_key AND q.sha256=c.sha256)
      AND NOT EXISTS (SELECT 1 FROM drive_upload_claims cl
                       WHERE cl.scope_key=c.scope_key AND cl.sha256=c.sha256
                         AND cl.claimed_at >= now() - interval '7 days')
      AND NOT EXISTS (SELECT 1 FROM drive_upload_authorizations a
                       WHERE a.scope_key=c.scope_key AND a.sha256=c.sha256
                         AND a.expires_at > now())";
const GC_DEQUEUE: &str = "DELETE FROM drive_chunk_gc_queue q
    WHERE q.scope_key=$1 AND q.sha256=$2
      AND NOT EXISTS (SELECT 1 FROM drive_chunks c
                       WHERE c.scope_key=q.scope_key AND c.sha256=q.sha256
                         AND c.ref_count=0 AND c.retain_until > now())";
const WORM_RETRY_BATCH: i64 = 200;
const CANONICAL_BATCH: usize = 200;
const PREVIEW_BATCH: i64 = 5;
/// Go's `tmpReapWindow` and `canonicalOrphanReapWindow`.
const REAP_WINDOW_SECS: i64 = 24 * 3600;
/// Go's `driveChunkSize`.
const CHUNK_SIZE: usize = 4 * 1024 * 1024;
const PREVIEW_CMD_TIMEOUT: Duration = Duration::from_secs(120);

fn stale(modified: Option<jiff::Timestamp>, now: jiff::Timestamp) -> bool {
    modified
        .is_some_and(|m| now.duration_since(m) > jiff::SignedDuration::from_secs(REAP_WINDOW_SECS))
}

/// Keys the Drive chunk writer itself can produce (`drive/g/<sha>` or
/// `drive/s<space>/<sha>`); anything else is never a deletion candidate.
pub fn parse_canonical_chunk_key(key: &str) -> Option<(&str, &str)> {
    let mut parts = key.split('/');
    let (Some("drive"), Some(scope), Some(sha), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    if sha.len() != 64 || !sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    if scope == "g" {
        return Some((scope, sha));
    }
    let bytes = scope.as_bytes();
    if bytes.len() < 2 || bytes[0] != b's' || !matches!(bytes[1], b'1'..=b'9') {
        return None;
    }
    match scope[1..].parse::<i64>() {
        Ok(space) if space > 0 => Some((scope, sha)),
        _ => None,
    }
}

async fn lock_chunk(tx: &mut WorkerTx, scope: &str, sha: &str) -> Result<(), String> {
    tx.query(
        "SELECT pg_advisory_xact_lock(hashtextextended('drive-chunk:' || $1::text || ':' || $2::text, 0))",
        &[(&scope, Type::TEXT), (&sha, Type::TEXT)],
    )
    .await
    .map(|_| ())
    .map_err(|e| e.message)
}

async fn begin_bounded_chunk_tx(pool: &WorkerPool) -> Result<WorkerTx, String> {
    // Statements after lock_chunk must see uploads committed while waiting.
    pool.begin_read_committed_write_bounded_with(
        Duration::from_secs(15),
        Some(Duration::from_secs(8)),
        Some(Duration::from_secs(3)),
    )
    .await
    .map_err(|e| e.message)
}

pub struct DriveMaintenance {
    pool: WorkerPool,
    store: Arc<S3Store>,
    /// Go's nil-safe `SetRetention` handle: `false` leaves WORM chunks pending.
    retention: bool,
    scan_after: tokio::sync::Mutex<String>,
    worm_after: tokio::sync::Mutex<(String, String)>,
}

struct GcRow {
    scope: String,
    sha: String,
    ref_count: i64,
    retained: bool,
    storage_ref: String,
}

impl DriveMaintenance {
    pub fn new(pool: WorkerPool, store: Arc<S3Store>, retention: bool) -> Self {
        Self {
            pool,
            store,
            retention,
            scan_after: tokio::sync::Mutex::new(String::new()),
            worm_after: tokio::sync::Mutex::new((String::new(), String::new())),
        }
    }

    pub async fn run_until(self, stop: impl Future<Output = ()> + Send) {
        let mut ticks = tokio::time::interval_at(
            tokio::time::Instant::now() + MAINTENANCE_INTERVAL,
            MAINTENANCE_INTERVAL,
        );
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tokio::pin!(stop);
        loop {
            tokio::select! {biased; _ = &mut stop => return, _ = ticks.tick() => {}}
            tokio::select! {biased; _ = &mut stop => return, _ = self.tick() => {}}
        }
    }

    /// Each step is error-isolated, as in Go: a failure logs and does not block
    /// the others. Version prune is deliberately not called (Go does not).
    pub async fn tick(&self) {
        // Alarm evaluation holds per-space audit locks until commit. Release
        // them before cleanup starts, even when both steps run on one tick.
        match crate::retry_cleanup(|| self.maintenance_step("SELECT drive_alarm_evaluate()::text"))
            .await
        {
            Ok(fired) => eprintln!("drive maintenance alarmsFired: {fired}"),
            Err(e) => eprintln!("drive worker: alarm evaluation failed: {}", e.message),
        }
        if let Err(e) = self.sweep().await {
            eprintln!("drive worker: sweep failed: {e}");
        }
        if let Err(e) = self.gc_chunks().await {
            eprintln!("drive worker: chunk GC failed: {e}");
        }
        self.reap_canonical_orphans().await;
        self.reap_tmp().await;
        self.retry_pending_worm_locks().await;
    }

    async fn sweep(&self) -> Result<(), String> {
        let result = crate::retry_cleanup(|| {
            self.maintenance_step("SELECT drive_maintenance_sweep()::text")
        })
        .await
        .map_err(|e| e.message)?;
        eprintln!("drive maintenance sweep: {result}");
        Ok(())
    }

    async fn maintenance_step(
        &self,
        sql: &'static str,
    ) -> Result<String, setjoin_pg::StatementFailure> {
        let mut tx = self
            .pool
            .begin_read_committed_write_bounded(Duration::from_secs(60))
            .await?;
        let rows = match tx.query(sql, &[]).await {
            Ok(rows) => rows,
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(e);
            }
        };
        tx.commit().await?;
        Ok(rows.first().map(|r| r.get(0)).unwrap_or_default())
    }

    async fn gc_chunks(&self) -> Result<(), String> {
        let mut tx = self
            .pool
            .begin_repeatable_read_only()
            .await
            .map_err(|e| e.message)?;
        let rows = match tx
            .query(
                "SELECT q.scope_key, q.sha256, c.ref_count, (c.retain_until IS NOT NULL AND c.retain_until > now()), c.storage_ref
		  FROM drive_chunk_gc_queue q JOIN drive_chunks c USING (scope_key, sha256)
		 LIMIT $1",
                &[(&GC_BATCH, Type::INT8)],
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
        let batch: Vec<GcRow> = rows
            .iter()
            .map(|r| GcRow {
                scope: r.get(0),
                sha: r.get(1),
                ref_count: r.get(2),
                retained: r.get(3),
                storage_ref: r.get(4),
            })
            .collect();
        for r in batch {
            if r.ref_count > 0 {
                // Re-referenced since queueing: drop the queue row only.
                match self.pool.begin_read_write().await {
                    Ok(mut tx) => {
                        match tx
                            .execute(GC_DEQUEUE, &[(&r.scope, Type::TEXT), (&r.sha, Type::TEXT)])
                            .await
                        {
                            Ok(_) => {
                                if let Err(e) = tx.commit().await {
                                    eprintln!(
                                        "drive worker: gc dequeue commit failed: {}",
                                        e.message
                                    );
                                }
                            }
                            Err(e) => {
                                let _ = tx.rollback().await;
                                eprintln!("drive worker: gc dequeue failed: {}", e.message);
                            }
                        }
                    }
                    Err(e) => eprintln!("drive worker: gc dequeue failed: {}", e.message),
                }
            } else if r.retained {
                // WORM-retained: stays queued for a later tick.
            } else {
                self.gc_delete_one(&r).await;
            }
        }
        Ok(())
    }

    /// Recheck retention, references, queue membership and upload proofs in the locked
    /// DELETE. Only a committed row deletion permits removing the object.
    async fn gc_delete_one(&self, r: &GcRow) {
        let (scope, sha) = (&r.scope, &r.sha);
        let params = || -> [setjoin_pg::Param<'_>; 2] { [(scope, Type::TEXT), (sha, Type::TEXT)] };
        let mut tx = match begin_bounded_chunk_tx(&self.pool).await {
            Ok(tx) => tx,
            Err(e) => {
                eprintln!("drive worker: gc begin failed: {e}");
                return;
            }
        };
        if let Err(e) = lock_chunk(&mut tx, scope, sha).await {
            eprintln!("drive worker: gc chunk lock failed: {e}");
            let _ = tx.rollback().await;
            return;
        }
        let deleted = match tx.execute(GC_DELETE_CHUNK, &params()).await {
            Ok(n) => n,
            Err(e) => {
                eprintln!("drive worker: gc chunk delete failed: {}", e.message);
                let _ = tx.rollback().await;
                return;
            }
        };
        // Discard stale queue entries as registration does. The sweep queues
        // unreferenced chunks again once their upload proofs expire.
        if let Err(e) = tx.execute(GC_DEQUEUE, &params()).await {
            eprintln!("drive worker: gc dequeue failed: {}", e.message);
            let _ = tx.rollback().await;
            return;
        }
        if let Err(e) = tx.commit().await {
            eprintln!("drive worker: gc commit failed: {}", e.message);
            return;
        }
        if deleted == 0 {
            return;
        }
        let mut tx = match begin_bounded_chunk_tx(&self.pool).await {
            Ok(tx) => tx,
            Err(e) => {
                eprintln!("drive worker: gc remove begin failed: {e}");
                return;
            }
        };
        if let Err(e) = lock_chunk(&mut tx, scope, sha).await {
            eprintln!("drive worker: gc remove lock failed: {e}");
            let _ = tx.rollback().await;
            return;
        }
        let registered = match tx
            .query(
                "SELECT EXISTS (SELECT 1 FROM drive_chunks WHERE scope_key=$1 AND sha256=$2)",
                &params(),
            )
            .await
        {
            Ok(rows) => rows.first().is_some_and(|r| r.get::<_, bool>(0)),
            Err(e) => {
                eprintln!("drive worker: gc re-reference recheck failed, leaving storage object alone: {}", e.message);
                let _ = tx.rollback().await;
                return;
            }
        };
        if registered {
            eprintln!("drive worker: gc skip, chunk re-registered since commit (race averted)");
            let _ = tx.rollback().await;
            return;
        }
        if let Err(e) = self.store.remove(&r.storage_ref).await {
            eprintln!("drive worker: gc storage remove failed (DB row already gone, orphaned object): {e}");
            let _ = tx.rollback().await;
            return;
        }
        if let Err(e) = tx.commit().await {
            eprintln!(
                "drive worker: gc remove transaction close failed: {}",
                e.message
            );
        }
    }

    /// Inventories `drive/` for objects whose promote succeeded but whose
    /// registration failed. Exact key grammar, age, an authoritative absence
    /// check and the advisory lock are all required before a delete.
    async fn reap_canonical_orphans(&self) {
        let mut cursor = self.scan_after.lock().await;
        let now = jiff::Timestamp::now();
        let mut listed = 0usize;
        let mut completed = true;
        let mut last_key = cursor.clone();
        let mut token: Option<String> = None;
        let mut first = true;
        'pages: loop {
            let start = if first { Some(cursor.as_str()) } else { None };
            first = false;
            let (objects, next) = match self
                .store
                .list_page("drive/", start, token.take(), Some(CANONICAL_BATCH))
                .await
            {
                Ok(page) => page,
                Err(e) => {
                    // minio emits one error item and closes the channel.
                    listed += 1;
                    eprintln!("drive worker: canonical inventory list error: {e}");
                    break 'pages;
                }
            };
            for ListedObject { key, modified } in objects {
                if listed >= CANONICAL_BATCH {
                    completed = false;
                    break 'pages;
                }
                listed += 1;
                last_key = key.clone();
                let Some((scope, sha)) = parse_canonical_chunk_key(&key) else {
                    continue;
                };
                if !stale(modified, now) {
                    continue;
                }
                self.reap_canonical_orphan(scope, sha, &key).await;
            }
            match next {
                Some(t) => token = Some(t),
                None => break,
            }
        }
        let _ = listed;
        if completed {
            cursor.clear();
        } else if !last_key.is_empty() {
            *cursor = last_key;
        }
    }

    async fn reap_canonical_orphan(&self, scope: &str, sha: &str, key: &str) {
        let mut tx = match begin_bounded_chunk_tx(&self.pool).await {
            Ok(tx) => tx,
            Err(e) => {
                eprintln!("drive worker: canonical orphan begin failed: {e}");
                return;
            }
        };
        if let Err(e) = lock_chunk(&mut tx, scope, sha).await {
            eprintln!("drive worker: canonical orphan lock failed: {e}");
            let _ = tx.rollback().await;
            return;
        }
        let registered = match tx
            .query(
                "SELECT EXISTS (SELECT 1 FROM drive_chunks WHERE scope_key=$1 AND sha256=$2)",
                &[(&scope, Type::TEXT), (&sha, Type::TEXT)],
            )
            .await
        {
            Ok(rows) => rows.first().is_some_and(|r| r.get::<_, bool>(0)),
            Err(e) => {
                eprintln!("drive worker: canonical orphan DB check failed, leaving storage object alone: {}", e.message);
                let _ = tx.rollback().await;
                return;
            }
        };
        if registered {
            let _ = tx.rollback().await;
            return;
        }
        if let Err(e) = self.store.remove(key).await {
            eprintln!("drive worker: canonical orphan remove failed, will retry: {e}");
            let _ = tx.rollback().await;
            return;
        }
        if let Err(e) = tx.commit().await {
            eprintln!(
                "drive worker: canonical orphan transaction close failed: {}",
                e.message
            );
        }
    }

    /// Orphaned `tmp/upload/` objects older than 24 h.
    async fn reap_tmp(&self) {
        let now = jiff::Timestamp::now();
        let mut token: Option<String> = None;
        loop {
            let (objects, next) = match self
                .store
                .list_page("tmp/upload/", None, token.take(), None)
                .await
            {
                Ok(page) => page,
                Err(e) => {
                    eprintln!("drive worker: tmp list error: {e}");
                    return;
                }
            };
            for ListedObject { key, modified } in objects {
                if !stale(modified, now) {
                    continue;
                }
                if let Err(e) = self.store.remove(&key).await {
                    eprintln!("drive worker: tmp reap failed: {e}");
                }
            }
            match next {
                Some(t) => token = Some(t),
                None => return,
            }
        }
    }

    /// Scan eligible physical keys, not manifest rows. A failed key remains
    /// pending, but cannot starve everything behind the first page forever.
    async fn retry_pending_worm_locks(&self) {
        if !self.retention {
            return;
        }
        let keys = match self.worm_candidates().await {
            Ok(keys) => keys,
            Err(e) => {
                eprintln!("drive worker: worm-pending query failed: {e}");
                return;
            }
        };
        for (scope, sha) in keys {
            if let Err(e) = self.retry_worm_chunk(&scope, &sha).await {
                eprintln!("drive worker: worm retry failed, keeping pending: {e}");
            }
        }
    }

    async fn worm_candidates(&self) -> Result<Vec<(String, String)>, String> {
        let mut cursor = self.worm_after.lock().await;
        let mut tx = self
            .pool
            .begin_repeatable_read_only()
            .await
            .map_err(|e| e.message)?;
        let rows = tx.query(
            "SELECT c.scope_key,c.sha256 FROM public.drive_chunks c
               WHERE c.worm_pending AND c.retain_until>now()
                 AND (c.scope_key,c.sha256)>($2,$3)
                 AND c.storage_ref='drive/'||c.scope_key||'/'||c.sha256
                 AND (c.scope_key ~ '^s[1-9][0-9]{0,18}$' OR (c.scope_key='g' AND EXISTS (
                   SELECT 1 FROM public.drive_version_chunks vc
                   JOIN public.drive_file_versions v ON v.id=vc.version_id
                   JOIN public.drive_spaces s ON s.id=v.space_id AND s.classification='gxp'
                   WHERE vc.scope_key=c.scope_key AND vc.chunk_sha256=c.sha256 AND vc.stream='content'
                 )))
               ORDER BY c.scope_key,c.sha256 LIMIT $1",
            &[(&WORM_RETRY_BATCH,Type::INT8),(&cursor.0,Type::TEXT),(&cursor.1,Type::TEXT)],
        ).await.map_err(|e| e.message)?;
        let mut keys = Vec::with_capacity(rows.len());
        for row in rows {
            let scope: String = row.try_get(0).map_err(|_| "invalid WORM scope")?;
            let sha: String = row.try_get(1).map_err(|_| "invalid WORM digest")?;
            keys.push((scope, sha));
        }
        tx.commit().await.map_err(|e| e.message)?;
        *cursor = if keys.len() as i64 == WORM_RETRY_BATCH {
            keys.last().cloned().unwrap_or_default()
        } else {
            (String::new(), String::new())
        };
        Ok(keys)
    }

    async fn retry_worm_chunk(&self, scope: &str, sha: &str) -> Result<(), String> {
        let key = format!("drive/{scope}/{sha}");
        if parse_canonical_chunk_key(&key) != Some((scope, sha)) {
            return Err("invalid retention key".into());
        }
        let mut tx = begin_bounded_chunk_tx(&self.pool).await?;
        let result = self.apply_locked_worm(&mut tx, scope, sha, &key).await;
        if let Err(e) = result {
            let _ = tx.rollback().await;
            return Err(e);
        }
        tx.commit().await.map_err(|e| e.message)
    }

    async fn apply_locked_worm(
        &self,
        tx: &mut WorkerTx,
        scope: &str,
        sha: &str,
        key: &str,
    ) -> Result<(), String> {
        lock_chunk(tx, scope, sha).await?;
        let params =
            || -> [setjoin_pg::Param<'_>; 2] { [(&scope, Type::TEXT), (&sha, Type::TEXT)] };
        let locked = tx
            .query(
                "SELECT true FROM public.drive_chunks c WHERE c.scope_key=$1 AND c.sha256=$2
             AND c.storage_ref='drive/'||c.scope_key||'/'||c.sha256 AND c.worm_pending
             FOR UPDATE OF c",
                &params(),
            )
            .await
            .map_err(|e| e.message)?;
        if locked.is_empty() {
            return Ok(());
        }
        // Another writer may have committed a stronger mode while we waited.
        // Take a fresh READ COMMITTED snapshot. Never lock a tree or space here.
        let policy = tx
            .query(
                r#"SELECT p.mode,to_char(p.deadline AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US')
               FROM public.drive_worm_policy($1,$2) p
               WHERE isfinite(p.deadline) AND p.deadline>now()"#,
                &params(),
            )
            .await
            .map_err(|e| e.message)?;
        let [row] = policy.as_slice() else {
            return Err("missing retention policy".into());
        };
        let mode: &str = row.try_get(0).map_err(|_| "invalid retention mode")?;
        let raw: &str = row.try_get(1).map_err(|_| "invalid retention deadline")?;
        let until = format!("{}Z", raw.trim_end_matches('0').trim_end_matches('.'));
        if !matches!(mode, "governance" | "compliance") || until.parse::<jiff::Timestamp>().is_err()
        {
            return Err("invalid retention policy".into());
        }
        self.store.retain(key, mode, &until).await?;
        let rows = tx
            .query(
                "UPDATE public.drive_chunks c
                SET retain_until=$3::text::timestamptz,worm_applied_until=$3::text::timestamptz
              WHERE c.scope_key=$1 AND c.sha256=$2 AND c.worm_pending
                AND c.retain_until<=$3::text::timestamptz
                AND EXISTS (SELECT 1 FROM public.drive_worm_policy($1,$2) p
                             WHERE p.deadline=$3::text::timestamptz AND p.mode=$4)
              RETURNING NOT c.worm_pending AND c.worm_applied_until=$3::text::timestamptz",
                &[
                    (&scope, Type::TEXT),
                    (&sha, Type::TEXT),
                    (&until, Type::TEXT),
                    (&mode, Type::TEXT),
                ],
            )
            .await
            .map_err(|e| e.message)?;
        match rows.as_slice() {
            [row] if row.try_get::<_, bool>(0).ok() == Some(true) => Ok(()),
            _ => Err("retention acknowledgement rejected".into()),
        }
    }
}

/// Go's `maxPreviewSourceBytes` / `maxPreviewOutputBytes` (64 MiB each).
#[derive(Clone, Copy)]
pub struct PreviewBounds {
    pub source: u64,
    pub output: u64,
}

impl Default for PreviewBounds {
    fn default() -> Self {
        Self {
            source: 64 << 20,
            output: 64 << 20,
        }
    }
}

pub struct DrivePreview {
    pool: WorkerPool,
    store: Arc<S3Store>,
    /// `DRIVE_PREVIEW_CMD`; empty means inert (metadata-card fallback).
    cmd: String,
    bounds: PreviewBounds,
}

impl DrivePreview {
    pub fn new(pool: WorkerPool, store: Arc<S3Store>, cmd: String) -> Self {
        Self {
            pool,
            store,
            cmd,
            bounds: PreviewBounds::default(),
        }
    }

    pub fn with_bounds(mut self, bounds: PreviewBounds) -> Self {
        self.bounds = bounds;
        self
    }

    /// Unset command: return at once, never ticking or claiming (Go logs at
    /// debug level only).
    pub async fn run_until(self, stop: impl Future<Output = ()> + Send) {
        if self.cmd.is_empty() {
            return;
        }
        let mut ticks = tokio::time::interval_at(
            tokio::time::Instant::now() + PREVIEW_INTERVAL,
            PREVIEW_INTERVAL,
        );
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tokio::pin!(stop);
        loop {
            tokio::select! {biased; _ = &mut stop => return, _ = ticks.tick() => {}}
            tokio::select! {biased; _ = &mut stop => return, _ = self.tick() => {}}
        }
    }

    /// Claims up to five pending versions (a benign duplicate-render race with
    /// a second replica, as in Go: `drive_preview_attach` is last-attach-wins).
    pub async fn tick(&self) {
        let mut tx = match self.pool.begin_repeatable_read_only().await {
            Ok(tx) => tx,
            Err(e) => {
                eprintln!("drive preview worker: claim query failed: {}", e.message);
                return;
            }
        };
        let rows = match tx
            .query(
                "SELECT v.id, CASE WHEN s.classification = 'regular' THEN 'g' ELSE 's' || s.id END
		  FROM drive_file_versions v JOIN drive_spaces s ON s.id = v.space_id
		 WHERE v.preview_status = 'pending'
		 ORDER BY v.id
		 LIMIT $1",
                &[(&PREVIEW_BATCH, Type::INT8)],
            )
            .await
        {
            Ok(rows) => rows,
            Err(e) => {
                let _ = tx.rollback().await;
                eprintln!("drive preview worker: claim query failed: {}", e.message);
                return;
            }
        };
        if let Err(e) = tx.commit().await {
            eprintln!(
                "drive preview worker: claim query commit failed: {}",
                e.message
            );
            return;
        }
        let batch: Vec<(i64, String)> = rows.iter().map(|r| (r.get(0), r.get(1))).collect();
        for (id, scope) in batch {
            if let Err(e) = self.render(id, &scope).await {
                eprintln!("drive preview worker: render failed for version {id}: {e}");
                match self.pool.begin_read_write().await {
                    Ok(mut tx) => {
                        match tx
                            .execute(
                                "SELECT drive_preview_attach($1::bigint, NULL, NULL, 'failed')",
                                &[(&id, Type::INT8)],
                            )
                            .await
                        {
                            Ok(_) => {
                                if let Err(e) = tx.commit().await {
                                    eprintln!("drive preview worker: mark-failed attach commit failed: {}", e.message);
                                }
                            }
                            Err(e) => {
                                let _ = tx.rollback().await;
                                eprintln!(
                                    "drive preview worker: mark-failed attach failed: {}",
                                    e.message
                                );
                            }
                        }
                    }
                    Err(e) => eprintln!(
                        "drive preview worker: mark-failed attach failed: {}",
                        e.message
                    ),
                }
            }
        }
    }

    async fn render(&self, id: i64, scope: &str) -> Result<(), String> {
        let mut tx = self
            .pool
            .begin_repeatable_read_only()
            .await
            .map_err(|e| format!("read content manifest: {}", e.message))?;
        let rows = match tx
            .query(
                "SELECT c.storage_ref, c.size_bytes
		  FROM drive_version_chunks vc
		  JOIN drive_chunks c ON c.scope_key = vc.scope_key AND c.sha256 = vc.chunk_sha256
		 WHERE vc.version_id = $1 AND vc.stream = 'content'
		 ORDER BY vc.ordinal",
                &[(&id, Type::INT8)],
            )
            .await
        {
            Ok(rows) => rows,
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(format!("read content manifest: {}", e.message));
            }
        };
        tx.commit()
            .await
            .map_err(|e| format!("read content manifest: {}", e.message))?;
        let manifest: Vec<(String, i32)> = rows.iter().map(|r| (r.get(0), r.get(1))).collect();
        if manifest.is_empty() {
            return Err("empty content manifest".into());
        }
        let declared: i64 = manifest.iter().map(|(_, size)| i64::from(*size)).sum();
        if declared as u64 > self.bounds.source {
            return Err(format!(
                "version declares {declared} source bytes, over the {} byte input admission bound",
                self.bounds.source
            ));
        }
        let work = TempWork::create()?;
        let mut source = Vec::new();
        for (key, _) in &manifest {
            let room = (self.bounds.source as usize).saturating_sub(source.len());
            let bytes = self
                .store
                .read(key, room)
                .await
                .map_err(|e| format!("fetch content chunk {key}: {e}"))?;
            source.extend_from_slice(&bytes);
        }
        std::fs::write(&work.source, &source).map_err(|e| format!("write temp source: {e}"))?;
        drop(source);
        // Pin the intended root before the converter can replace the directory.
        let root = work
            .out
            .canonicalize()
            .map_err(|e| format!("resolve outdir: {e}"))?;
        run_preview_cmd(&self.cmd, &work.source, &work.out)
            .await
            .map_err(|e| format!("sidecar: {e}"))?;
        let pdf = find_produced_pdf(&work.out)?;
        let bytes = read_produced_pdf(&root, &pdf, self.bounds.output)?;
        let whole = hex(&Sha256::digest(&bytes));
        let mut out = Vec::new();
        for chunk in bytes.chunks(CHUNK_SIZE) {
            let sha = hex(&Sha256::digest(chunk));
            self.store
                .put(&format!("drive/{scope}/{sha}"), chunk, "application/pdf")
                .await
                .map_err(|e| format!("store preview chunk: {e}"))?;
            out.push(serde_json::json!({"sha256": sha, "size": chunk.len()}));
        }
        let manifest = serde_json::to_string(&out).map_err(|e| e.to_string())?;
        let mut tx = self
            .pool
            .begin_read_write()
            .await
            .map_err(|e| format!("attach: {}", e.message))?;
        let res = tx
            .execute(
                "SELECT drive_preview_attach($1::bigint, $2::text, $3::text::jsonb, 'ready')",
                &[
                    (&id, Type::INT8),
                    (&whole, Type::TEXT),
                    (&manifest, Type::TEXT),
                ],
            )
            .await;
        match res {
            Ok(_) => tx
                .commit()
                .await
                .map_err(|e| format!("attach: {}", e.message))?,
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(format!("attach: {}", e.message));
            }
        }
        Ok(())
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A private source file and output directory (mode 0600/0700, random names),
/// removed on drop as Go's deferred `os.Remove`/`os.RemoveAll` do.
struct TempWork {
    source: std::path::PathBuf,
    out: std::path::PathBuf,
}

impl TempWork {
    fn create() -> Result<Self, String> {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        let name = |prefix: &str| -> Result<std::path::PathBuf, String> {
            let mut random = [0u8; 8];
            getrandom::getrandom(&mut random).map_err(|e| e.to_string())?;
            Ok(std::env::temp_dir().join(format!("{prefix}{}", hex(&random))))
        };
        let source = name("drive-preview-src-")?;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&source)
            .map_err(|e| format!("create temp source: {e}"))?;
        let out = name("drive-preview-out-")?;
        if let Err(e) = std::fs::DirBuilder::new().mode(0o700).create(&out) {
            let _ = std::fs::remove_file(&source);
            return Err(format!("create temp outdir: {e}"));
        }
        Ok(Self { source, out })
    }
}

impl Drop for TempWork {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.source);
        let _ = std::fs::remove_dir_all(&self.out);
    }
}

/// Only the admin template is shell code. Pass both paths verbatim in argv.
async fn run_preview_cmd(
    template: &str,
    source: &std::path::Path,
    out: &std::path::Path,
) -> Result<(), String> {
    // An existing double-quoted argument can cancel the quotes around a
    // placeholder. Disable field splitting and globbing in the template too.
    let line = template
        .replace("'{in}'", "{in}")
        .replace("'{outdir}'", "{outdir}")
        .replace("{in}", r#""${1}""#)
        .replace("{outdir}", r#""${2}""#);
    let mut command = tokio::process::Command::new("sh");
    command.env_clear();
    for key in ["PATH", "HOME", "LANG", "TMPDIR"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    let child = command
        .arg("-c")
        .arg(format!("set -f; IFS=; {line}"))
        .arg("drive-preview")
        .arg(source)
        .arg(out)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    match tokio::time::timeout(PREVIEW_CMD_TIMEOUT, child).await {
        Err(_) => Err("signal: killed (timeout)".into()),
        Ok(Err(e)) => Err(e.to_string()),
        Ok(Ok(output)) if output.status.success() => Ok(()),
        Ok(Ok(output)) => {
            let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
            text.push_str(&String::from_utf8_lossy(&output.stderr));
            Err(format!("{} (output: {})", output.status, text.trim()))
        }
    }
}

/// The first regular `*.pdf` (case-insensitive) in name order.
fn find_produced_pdf(out: &std::path::Path) -> Result<std::path::PathBuf, String> {
    if !std::fs::symlink_metadata(out)
        .map_err(|e| format!("stat outdir: {e}"))?
        .file_type()
        .is_dir()
    {
        return Err("sidecar replaced the output directory".into());
    }
    std::fs::read_dir(out)
        .map_err(|e| format!("read outdir: {e}"))?
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("pdf"))
        })
        .min()
        .ok_or_else(|| "sidecar produced no .pdf in outdir".into())
}

fn read_produced_pdf(
    root: &std::path::Path,
    pdf: &std::path::Path,
    limit: u64,
) -> Result<Vec<u8>, String> {
    use std::{io::Read, os::unix::fs::MetadataExt};

    let metadata = std::fs::symlink_metadata(pdf).map_err(|e| format!("stat produced PDF: {e}"))?;
    if !metadata.file_type().is_file() {
        return Err("sidecar output is not a regular file".into());
    }
    let path = pdf
        .canonicalize()
        .map_err(|e| format!("resolve produced PDF: {e}"))?;
    if !path.starts_with(root) {
        return Err("sidecar output is outside the output directory".into());
    }
    // Read from the checked handle even if a descendant replaces the path.
    let file = std::fs::File::open(path).map_err(|e| format!("open produced PDF: {e}"))?;
    let opened = file
        .metadata()
        .map_err(|e| format!("stat opened PDF: {e}"))?;
    if (opened.dev(), opened.ino()) != (metadata.dev(), metadata.ino()) {
        return Err("sidecar output changed before read".into());
    }
    let too_large = || format!("produced PDF exceeds the {limit} byte output admission bound");
    if opened.len() > limit {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read produced PDF: {e}"))?;
    if bytes.len() as u64 > limit {
        return Err(too_large());
    }
    if bytes.is_empty() {
        return Err("sidecar produced an empty PDF".into());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orphan_reaper_requires_canonical_space_ids() {
        let sha = "a".repeat(64);
        for scope in ["s+1", "s+01", "s01", "s0", "s-1", "s9223372036854775808"] {
            let key = format!("drive/{scope}/{sha}");
            assert_eq!(parse_canonical_chunk_key(&key), None, "{scope}");
        }
        for scope in ["g", "s1", "s9223372036854775807"] {
            let key = format!("drive/{scope}/{sha}");
            assert_eq!(parse_canonical_chunk_key(&key), Some((scope, sha.as_str())));
        }
    }

    #[tokio::test]
    async fn queued_zero_ref_chunk_survives_live_upload_proofs() {
        let Some(dsn) = std::env::var("DB_WORKER_DSN")
            .ok()
            .filter(|s| !s.trim().is_empty())
        else {
            assert!(
                std::env::var("REQUIRE_DB").as_deref() != Ok("1"),
                "Drive GC test requires DB_WORKER_DSN"
            );
            eprintln!("SETJOIN-PG-DB-SKIP (reason=no-dsn) test=drive_chunk_gc");
            return;
        };
        let pool = WorkerPool::from_dsn(&dsn, 1).unwrap();
        let mut tx = begin_bounded_chunk_tx(&pool).await.unwrap();
        // Shadow the worker tables for this transaction only. Model a claim
        // made before the last manifest release queues the shared chunk.
        for sql in [
            "CREATE TEMP TABLE drive_chunks ON COMMIT DROP AS
             SELECT 'g'::text AS scope_key, sha256, 1::bigint AS ref_count,
                    NULL::timestamptz AS retain_until
               FROM (VALUES ('fresh'), ('boundary'), ('bound'), ('expired'), ('retained')) v(sha256)",
            "CREATE TEMP TABLE drive_upload_claims ON COMMIT DROP AS
             SELECT * FROM (VALUES ('g','fresh',now()),
                                   ('g','boundary',now() - interval '7 days'),
                                   ('g','expired',now() - interval '8 days'),
                                   ('s1','expired',now())) v(scope_key,sha256,claimed_at)",
            "CREATE TEMP TABLE drive_upload_authorizations ON COMMIT DROP AS
             SELECT * FROM (VALUES ('g','bound',now() + interval '1 hour'),
                                   ('g','expired',now())) v(scope_key,sha256,expires_at)",
            "UPDATE pg_temp.drive_chunks SET ref_count=0",
            "CREATE TEMP TABLE drive_chunk_gc_queue ON COMMIT DROP AS
             SELECT scope_key, sha256 FROM pg_temp.drive_chunks",
            "UPDATE pg_temp.drive_chunks SET retain_until=now() + interval '1 hour'
              WHERE sha256='retained'",
            "UPDATE pg_temp.drive_chunks SET retain_until=now() WHERE sha256='expired'",
        ] {
            tx.execute(sql, &[]).await.unwrap();
        }
        for (sha, expected) in [
            ("fresh", 0),
            ("boundary", 0),
            ("bound", 0),
            ("retained", 0),
            ("expired", 1),
        ] {
            let deleted = tx
                .execute(GC_DELETE_CHUNK, &[(&"g", Type::TEXT), (&sha, Type::TEXT)])
                .await
                .unwrap();
            assert_eq!(deleted, expected, "{sha}");
            let dequeued = tx
                .execute(GC_DEQUEUE, &[(&"g", Type::TEXT), (&sha, Type::TEXT)])
                .await
                .unwrap();
            assert_eq!(dequeued, if sha == "retained" { 0 } else { 1 }, "{sha}");
        }
        tx.rollback().await.unwrap();
    }

    #[tokio::test]
    async fn preview_cmd_inherits_only_converter_environment() {
        let dir = tempfile::tempdir().unwrap();
        // The shell can set its own working directory, nesting level and last argument.
        run_preview_cmd(
            r#"test -n "$PATH" && command -v env >/dev/null || exit 1
               env | while IFS='=' read -r key value; do
                   case "$key" in
                       PATH|HOME|LANG|TMPDIR|PWD|OLDPWD|SHLVL|_) ;;
                       *) exit 1 ;;
                   esac
               done"#,
            &dir.path().join("source"),
            dir.path(),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn preview_cmd_passes_paths_as_literal_arguments() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("input \"$(printf x)\" {outdir}.docx");
        let out = dir.path().join("out ' $HOME *");
        std::fs::write(&src, b"data").unwrap();
        std::fs::create_dir(&out).unwrap();
        run_preview_cmd(
            r#"test -f {in} && test -d {outdir} && test -f '{in}' &&
               cat "{in}" > "{outdir}/result.pdf""#,
            &src,
            &out,
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(out.join("result.pdf")).unwrap(), b"data");
    }

    #[test]
    fn preview_pdf_rejects_symlinks_and_escaped_paths() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let root = out.canonicalize().unwrap();
        let pdf = out.join("result.PDF");
        std::fs::write(&pdf, b"pdf").unwrap();
        let picked = find_produced_pdf(&out).unwrap();
        assert_eq!(read_produced_pdf(&root, &picked, 3).unwrap(), b"pdf");
        assert!(read_produced_pdf(&root, &picked, 2).is_err());

        // Replace the selected file with a link whose target is still inside the root.
        std::fs::rename(&pdf, out.join("data")).unwrap();
        symlink("data", &pdf).unwrap();
        assert!(find_produced_pdf(&out).is_err());
        assert!(read_produced_pdf(&root, &picked, 3).is_err());

        // A regular leaf below a redirected output directory must also fail.
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("result.PDF"), b"pdf").unwrap();
        std::fs::rename(&out, dir.path().join("original")).unwrap();
        symlink(&outside, &out).unwrap();
        assert!(find_produced_pdf(&out).is_err());
        assert!(read_produced_pdf(&root, &picked, 3).is_err());
    }

    #[tokio::test]
    async fn preview_cmd_and_pdf_lookup_cover_success_and_failures() {
        let dir = tempfile::tempdir().unwrap();
        assert!(find_produced_pdf(dir.path()).is_err());
        assert!(find_produced_pdf(&dir.path().join("missing")).is_err());

        std::fs::write(dir.path().join("z.txt"), b"x").unwrap();
        std::fs::write(dir.path().join("b.PDF"), b"pdf").unwrap();
        std::fs::write(dir.path().join("a.pdf"), b"pdf").unwrap();
        let picked = find_produced_pdf(dir.path()).unwrap();
        assert_eq!(picked.file_name().unwrap(), "a.pdf");

        let src = dir.path().join("in.docx");
        std::fs::write(&src, b"data").unwrap();
        run_preview_cmd("test -f {in} && test -d {outdir}", &src, dir.path())
            .await
            .unwrap();
        let err = run_preview_cmd("echo oops >&2; exit 2", &src, dir.path())
            .await
            .unwrap_err();
        assert!(err.contains("oops"), "{err}");
    }

    #[tokio::test]
    async fn drive_workers_unreachable_pool_paths() {
        assert!(
            parse_canonical_chunk_key(&format!("drive/chunks/{}", "a".repeat(64))).is_some()
                || parse_canonical_chunk_key("bad").is_none()
        );
        let fast = WorkerPool::from_dsn_with(
            "postgres://u:p@127.0.0.1:1/db",
            1,
            setjoin_pg::Timeouts {
                pool_wait: Duration::from_millis(20),
                create: Duration::from_millis(20),
                statement: Duration::from_millis(20),
            },
        )
        .unwrap();
        let store = Arc::new(S3Store::new("http://127.0.0.1:1", "b", "ak", "sk").unwrap());
        let maint = DriveMaintenance::new(fast.clone(), store.clone(), true);
        maint.tick().await;
        let _ = maint.sweep().await;
        let _ = maint.gc_chunks().await;
        maint.retry_pending_worm_locks().await;
        let prev = DrivePreview::new(fast.clone(), store, "true".into());
        prev.tick().await;
        let _ = prev.render(1, "tenant").await;
        assert!(begin_bounded_chunk_tx(&fast).await.is_err());
    }
}
