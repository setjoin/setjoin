//! Thin gateway adapter for Mark-and-Sweep S3 Blob GC (#550/#551).
//!
//! All GC orchestration, circuit-breaker, staging sweep, and Prometheus metrics
//! live in `setjoin_blobs::gc`; this module implements [`BlobGcStore`] over
//! `WorkerPool` and `WorkerTx`.

use crate::blob_retention::{WORK_KIND_PROMOTE_RECOVER, WORK_KIND_PROMOTE_VERIFY};
use crate::blob_store::{BlobDeleteOutcome, ObjectStore, S3Store};
use setjoin_blobs::gc::{
    BlobGcConfigRow, BlobGcRunner, BlobGcStore, Deletion, MarkResult, PurgeBatch,
};
use setjoin_blobs::store::BoxFuture;
use setjoin_pg::{StatementFailure, Type, WorkerPool, WorkerTx};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

pub use setjoin_blobs::gc::{
    env_mode, is_bare_sha256, is_s3_object_lock_403, BlobGcMetrics, GcMode, PurgeOutcome,
    TickSummary, DEFAULT_MAX_CONSECUTIVE_ERRORS, DEFAULT_S3_DELETE_TIMEOUT,
    DEFAULT_S3_HTTP_TIMEOUT, DEFAULT_STAGING_TTL, DEFAULT_TICK_BUDGET, METRICS,
};

fn sf_msg(err: StatementFailure) -> String {
    match err.sqlstate.as_deref() {
        Some(code) => format!("{code}: {}", err.message),
        None => err.message,
    }
}

/// Reads effective GC mode (`BLOB_GC_MODE` env override > `public.blob_gc_config.mode` > `off`).
pub async fn effective_mode(pool: &WorkerPool) -> Result<GcMode, String> {
    let store = GatewayBlobGcStore(pool.clone(), None);
    setjoin_blobs::gc::effective_mode(&store).await
}

use crate::supervisor::schedule::ScheduledLease;

struct GatewayBlobGcStore(WorkerPool, Option<ScheduledLease>);

// Read both sides of the queue-to-DLQ handoff in one snapshot. Even a replayed
// letter can be forced through work_queue_dlq_replay until it is pruned.
pub(crate) const STAGING_INTENT_SQL: &str = "SELECT EXISTS ( \
    SELECT 1 FROM public.work_items \
     WHERE kind IN ($1, $2) \
       AND status IN ('pending', 'leased') \
       AND payload->>'staging_key' = $3 \
) OR EXISTS ( \
    SELECT 1 FROM public.work_dead_letters \
     WHERE kind IN ($1, $2) \
       AND payload->>'staging_key' = $3 \
)";

impl GatewayBlobGcStore {
    async fn check_lease(&self, tx: &mut WorkerTx) -> Result<(), String> {
        if let Some(lease) = &self.1 {
            lease.check(tx).await?;
        }
        Ok(())
    }

    async fn begin_delete(&self) -> Result<WorkerTx, String> {
        self.0
            .begin_read_committed_write_bounded_with(
                Duration::from_secs(15),
                Some(Duration::from_secs(8)),
                Some(Duration::from_secs(3)),
            )
            .await
            .map_err(sf_msg)
    }

    async fn staging_intent(tx: &mut WorkerTx, key: &str) -> Result<bool, String> {
        let rows = tx
            .query(
                STAGING_INTENT_SQL,
                &[
                    (&WORK_KIND_PROMOTE_RECOVER as &_, Type::TEXT),
                    (&WORK_KIND_PROMOTE_VERIFY as &_, Type::TEXT),
                    (&key as &_, Type::TEXT),
                ],
            )
            .await
            .map_err(sf_msg)?;
        rows.first()
            .ok_or("missing staging intent result")?
            .try_get(0)
            .map_err(|e| format!("staging intent decode failed: {e}"))
    }
}

enum PrepOutcome {
    Proceed,
    AbortedOpenTx,
    AbortedNeedsCommit,
}

impl BlobGcStore for GatewayBlobGcStore {
    fn verify_worker(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.0.verify_bypassrls().await.map_err(sf_msg)?;
            if self.1.is_some() {
                let mut tx = self.begin_delete().await?;
                self.check_lease(&mut tx).await?;
                tx.commit().await.map_err(sf_msg)?;
            }
            Ok(())
        })
    }

    fn read_config(&self) -> BoxFuture<'_, Result<Option<BlobGcConfigRow>, String>> {
        Box::pin(async move {
            let mut tx = self
                .0
                .begin_repeatable_read_only()
                .await
                .map_err(|e| format!("blob_gc_config begin failed: {}", sf_msg(e)))?;
            let rows = match tx
                .query(
                    "SELECT mode, grace_minutes, sweep_cooldown_minutes, batch_size \
                     FROM public.blob_gc_config WHERE id = 1",
                    &[],
                )
                .await
            {
                Ok(rows) => rows,
                Err(e) => {
                    let _ = tx.rollback().await;
                    return Err(format!("blob_gc_config query failed: {}", sf_msg(e)));
                }
            };
            let parsed_res: Result<Option<BlobGcConfigRow>, String> = match rows.first() {
                Some(r) => (|| {
                    let raw: String = r
                        .try_get(0)
                        .map_err(|e| format!("blob_gc_config.mode decode failed: {e}"))?;
                    let parsed = GcMode::parse(&raw)
                        .ok_or_else(|| format!("invalid blob_gc_config.mode={raw:?}"))?;
                    let grace: i32 = r
                        .try_get(1)
                        .map_err(|e| format!("blob_gc_config.grace_minutes decode failed: {e}"))?;
                    let cooldown: i32 = r.try_get(2).map_err(|e| {
                        format!("blob_gc_config.sweep_cooldown_minutes decode failed: {e}")
                    })?;
                    let batch: i32 = r
                        .try_get(3)
                        .map_err(|e| format!("blob_gc_config.batch_size decode failed: {e}"))?;
                    Ok(Some(BlobGcConfigRow {
                        mode: parsed,
                        grace_minutes: grace,
                        cooldown_minutes: cooldown,
                        batch_size: batch,
                    }))
                })(),
                None => Ok(None),
            };
            tx.commit()
                .await
                .map_err(|e| format!("blob_gc_config commit failed: {}", sf_msg(e)))?;
            parsed_res
        })
    }

    fn run_mark(
        &self,
        grace_minutes: i32,
        worm_days: i32,
        batch_size: i32,
    ) -> BoxFuture<'_, Result<MarkResult, String>> {
        Box::pin(async move {
            let mut tx = self
                .0
                .begin_read_write_bounded(Duration::from_secs(60))
                .await
                .map_err(|e| format!("blob_gc_mark begin failed: {}", sf_msg(e)))?;
            let mark_rows = match tx
                .query(
                    "SELECT public.blob_gc_mark($1, $2, $3)::text",
                    &[
                        (&grace_minutes, Type::INT4),
                        (&worm_days, Type::INT4),
                        (&batch_size, Type::INT4),
                    ],
                )
                .await
            {
                Ok(rows) => rows,
                Err(e) => {
                    let _ = tx.rollback().await;
                    return Err(format!("blob_gc_mark failed: {}", sf_msg(e)));
                }
            };
            let mark_raw = match mark_rows
                .first()
                .ok_or_else(|| "blob_gc_mark returned no row".to_string())
                .and_then(|r| {
                    r.try_get::<_, String>(0)
                        .map_err(|e| format!("blob_gc_mark decode failed: {e}"))
                }) {
                Ok(raw) => raw,
                Err(e) => {
                    let _ = tx.rollback().await;
                    return Err(e);
                }
            };
            tx.commit()
                .await
                .map_err(|e| format!("blob_gc_mark commit failed: {}", sf_msg(e)))?;
            serde_json::from_str(&mark_raw).map_err(|e| format!("invalid mark JSON: {e}"))
        })
    }

    fn scan_purging_and_candidates(
        &self,
        cooldown_minutes: i32,
        batch_size: i32,
    ) -> BoxFuture<'_, Result<PurgeBatch, String>> {
        Box::pin(async move {
            let batch_limit = i64::from(batch_size);
            let mut scan_tx = self.0.begin_repeatable_read_only().await.map_err(sf_msg)?;
            let scan_res: Result<PurgeBatch, String> = async {
                let resume_rows = scan_tx
                    .query(
                        "SELECT blob_sha256 FROM public.blob_gc_state \
                          WHERE gc_state = 'purging' \
                          ORDER BY purging_at ASC, blob_sha256 ASC \
                          LIMIT $1",
                        &[(&batch_limit, Type::INT8)],
                    )
                    .await
                    .map_err(sf_msg)?;
                let mut resume = Vec::with_capacity(resume_rows.len());
                for row in resume_rows {
                    resume
                        .push(row.try_get(0).map_err(|e| {
                            format!("purging queue blob_sha256 decode failed: {e}")
                        })?);
                }
                let remaining = (batch_size as usize).saturating_sub(resume.len());
                let mut candidates = Vec::new();
                if remaining > 0 {
                    let rem_i64 = remaining as i64;
                    let cand_rows = scan_tx
                        .query(
                            "SELECT blob_sha256 FROM public.blob_gc_state \
                              WHERE gc_state = 'reclaim_eligible' \
                                AND reclaim_eligible_at <= now() - make_interval(mins => $1) \
                              ORDER BY reclaim_eligible_at ASC, blob_sha256 ASC \
                              LIMIT $2",
                            &[
                                (&cooldown_minutes as &_, Type::INT4),
                                (&rem_i64 as &_, Type::INT8),
                            ],
                        )
                        .await
                        .map_err(sf_msg)?;
                    for row in cand_rows {
                        candidates.push(row.try_get(0).map_err(|e| {
                            format!("reclaim_eligible blob_sha256 decode failed: {e}")
                        })?);
                    }
                }
                Ok(PurgeBatch { resume, candidates })
            }
            .await;
            match scan_res {
                Ok(v) => {
                    scan_tx.commit().await.map_err(sf_msg)?;
                    Ok(v)
                }
                Err(e) => {
                    let _ = scan_tx.rollback().await;
                    Err(e)
                }
            }
        })
    }

    fn claim_purging<'a>(
        &'a self,
        sha: &'a str,
        grace_minutes: i32,
        cooldown_minutes: i32,
        worm_days: i32,
    ) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            let mut tx = self
                .0
                .begin_read_write()
                .await
                .map_err(|e| format!("blob_gc_claim_purging begin failed: {}", sf_msg(e)))?;
            let rows = match tx
                .query(
                    "SELECT public.blob_gc_claim_purging($1, $2, $3, $4)",
                    &[
                        (&sha as &_, Type::TEXT),
                        (&grace_minutes as &_, Type::INT4),
                        (&cooldown_minutes as &_, Type::INT4),
                        (&worm_days as &_, Type::INT4),
                    ],
                )
                .await
            {
                Ok(rows) => rows,
                Err(e) => {
                    let _ = tx.rollback().await;
                    return Err(sf_msg(e));
                }
            };
            let res = match rows.first() {
                Some(r) => r
                    .try_get::<_, String>(0)
                    .map_err(|e| format!("blob_gc_claim_purging decode failed: {e}")),
                None => Ok("skipped".into()),
            };
            match res {
                Ok(val) => {
                    tx.commit().await.map_err(|e| {
                        format!("blob_gc_claim_purging commit failed: {}", sf_msg(e))
                    })?;
                    Ok(val)
                }
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(e)
                }
            }
        })
    }

    fn purge_one<'a>(
        &'a self,
        object: Deletion<'a>,
        worm_days: i32,
    ) -> BoxFuture<'a, Result<PurgeOutcome, String>> {
        Box::pin(async move {
            let sha = object.key();
            let mut tx = self.begin_delete().await?;

            // The post-lock check needs a fresh READ COMMITTED snapshot even
            // when the database or worker defaults to repeatable read.
            let prep: Result<PrepOutcome, String> = async {
                tx.query(
                    "SELECT pg_catalog.pg_advisory_xact_lock(public.blob_gc_lock_key($1))",
                    &[(&sha, Type::TEXT)],
                )
                .await
                .map_err(sf_msg)?;
                let state_rows = tx
                    .query(
                        "SELECT s.gc_state \
                           FROM public.blob_gc_state s \
                           JOIN public.blobs b ON b.sha256 = s.blob_sha256 \
                          WHERE s.blob_sha256 = $1 \
                            FOR UPDATE OF s, b",
                        &[(&sha, Type::TEXT)],
                    )
                    .await
                    .map_err(sf_msg)?;
                let Some(state_row) = state_rows.first() else {
                    return Ok(PrepOutcome::AbortedOpenTx);
                };
                let state: String = state_row
                    .try_get(0)
                    .map_err(|e| format!("Tx 2B gc_state decode failed: {e}"))?;
                if state != "purging" {
                    return Ok(PrepOutcome::AbortedOpenTx);
                }
                let check_rows = tx
                    .query(
                        "SELECT public.blob_has_live_reference($1), \
                                public.blob_is_held_or_retained($1, $2)",
                        &[(&sha as &_, Type::TEXT), (&worm_days as &_, Type::INT4)],
                    )
                    .await
                    .map_err(sf_msg)?;
                let Some(check_row) = check_rows.first() else {
                    return Ok(PrepOutcome::AbortedOpenTx);
                };
                let has_live: bool = check_row
                    .try_get(0)
                    .map_err(|e| format!("Tx 2B has_live decode failed: {e}"))?;
                let is_held: bool = check_row
                    .try_get(1)
                    .map_err(|e| format!("Tx 2B is_held decode failed: {e}"))?;
                self.check_lease(&mut tx).await?;
                if has_live || is_held {
                    tx.execute(
                        "UPDATE public.blob_gc_state \
                            SET gc_state = 'active', \
                                reclaim_eligible_at = NULL, \
                                purging_at = NULL \
                          WHERE blob_sha256 = $1",
                        &[(&sha, Type::TEXT)],
                    )
                    .await
                    .map_err(sf_msg)?;
                    return Ok(PrepOutcome::AbortedNeedsCommit);
                }
                Ok(PrepOutcome::Proceed)
            }
            .await;

            match prep {
                Err(err) => {
                    let _ = tx.rollback().await;
                    return Err(err);
                }
                Ok(PrepOutcome::AbortedOpenTx) => {
                    let _ = tx.rollback().await;
                    return Ok(PurgeOutcome::AbortedReactivated);
                }
                Ok(PrepOutcome::AbortedNeedsCommit) => {
                    tx.commit().await.map_err(sf_msg)?;
                    return Ok(PurgeOutcome::AbortedReactivated);
                }
                Ok(PrepOutcome::Proceed) => {}
            }

            match object.delete().await {
                Ok(BlobDeleteOutcome::Deleted) => {
                    if let Err(err) = tx
                        .execute(
                            "DELETE FROM public.blobs WHERE sha256 = $1",
                            &[(&sha, Type::TEXT)],
                        )
                        .await
                    {
                        let _ = tx.rollback().await;
                        return Err(format!(
                            "DELETE FROM blobs failed after S3 delete: {}",
                            sf_msg(err)
                        ));
                    }
                    if let Err(err) = tx.commit().await {
                        return Err(format!("Tx 2B COMMIT failed: {}", sf_msg(err)));
                    }
                    Ok(PurgeOutcome::Purged)
                }
                Ok(BlobDeleteOutcome::WormLocked403 {
                    detail,
                    retain_until,
                }) => {
                    let lock_days = worm_days.max(1);
                    let reason = format!("s3_object_lock_403: {detail}");
                    let _ = tx.rollback().await;
                    let mut record_tx = self
                        .0
                        .begin_read_write()
                        .await
                        .map_err(|e| format!("403 WORM lock BEGIN failed: {}", sf_msg(e)))?;
                    let rec_res: Result<(), String> = async {
                        self.check_lease(&mut record_tx).await?;
                        if let Some(until) = retain_until.as_deref() {
                            record_tx
                                .query(
                                    "SELECT public.blob_gc_record_worm_lock(\
                                         $1, $2::text::timestamptz, $3)",
                                    &[
                                        (&sha, Type::TEXT),
                                        (&until, Type::TEXT),
                                        (&reason, Type::TEXT),
                                    ],
                                )
                                .await
                                .map_err(|e| {
                                    format!("blob_gc_record_worm_lock failed: {}", sf_msg(e))
                                })?;
                        } else {
                            record_tx
                                .query(
                                    "SELECT public.blob_gc_record_worm_lock(\
                                         $1, now() + make_interval(days => $2), $3)",
                                    &[
                                        (&sha as &_, Type::TEXT),
                                        (&lock_days as &_, Type::INT4),
                                        (&reason as &_, Type::TEXT),
                                    ],
                                )
                                .await
                                .map_err(|e| {
                                    format!("blob_gc_record_worm_lock failed: {}", sf_msg(e))
                                })?;
                        }
                        Ok(())
                    }
                    .await;
                    if let Err(rec_err) = rec_res {
                        let _ = record_tx.rollback().await;
                        return Err(rec_err);
                    }
                    if let Err(commit_err) = record_tx.commit().await {
                        return Err(format!(
                            "blob_gc_record_worm_lock COMMIT failed: {}",
                            sf_msg(commit_err)
                        ));
                    }
                    Ok(PurgeOutcome::WormLocked403)
                }
                Err(err) => {
                    let _ = tx.rollback().await;
                    Err(format!("S3 delete failed (left purging for retry): {err}"))
                }
            }
        })
    }

    fn sweep_orphaned_extracted_text(
        &self,
        grace_minutes: i32,
        batch_size: i32,
    ) -> BoxFuture<'_, Result<u64, String>> {
        Box::pin(async move {
            let mut tx = self
                .0
                .begin_read_write_bounded(Duration::from_secs(60))
                .await
                .map_err(sf_msg)?;
            let rows = tx
                .query(
                    "SELECT public.search_extracted_text_gc_sweep($1, $2)",
                    &[(&grace_minutes, Type::INT4), (&batch_size, Type::INT4)],
                )
                .await
                .map_err(sf_msg)?;
            let swept: i32 = rows
                .first()
                .ok_or("missing extracted text sweep result")?
                .try_get(0)
                .map_err(|e| format!("extracted text sweep decode failed: {e}"))?;
            // A successor may have taken the lease during this reducer. Fence
            // the commit without blocking heartbeats during the long query.
            self.check_lease(&mut tx).await?;
            tx.commit().await.map_err(sf_msg)?;
            Ok(swept.max(0) as u64)
        })
    }

    fn list_orphaned_message_blobs(&self) -> BoxFuture<'_, Result<Vec<String>, String>> {
        Box::pin(async move {
            let mut tx = self.0.begin_repeatable_read_only().await.map_err(sf_msg)?;
            let rows = tx
                .query("SELECT raw_ref FROM public.orphaned_message_blobs", &[])
                .await
                .map_err(sf_msg)?;
            let refs = rows
                .iter()
                .map(|r| {
                    r.try_get(0)
                        .map_err(|e| format!("orphan key decode failed: {e}"))
                })
                .collect::<Result<_, _>>()?;
            tx.commit().await.map_err(sf_msg)?;
            Ok(refs)
        })
    }

    fn delete_inline_orphan<'a>(&'a self, raw_ref: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let mut tx = self.begin_delete().await?;
            self.check_lease(&mut tx).await?;
            tx.execute(
                "DELETE FROM public.orphaned_message_blobs WHERE raw_ref = $1",
                &[(&raw_ref, Type::TEXT)],
            )
            .await
            .map_err(sf_msg)?;
            tx.commit().await.map_err(sf_msg)
        })
    }

    fn reap_orphan_with_lock<'a>(
        &'a self,
        object: Deletion<'a>,
        worm_days: i32,
    ) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            let raw_ref = object.key();
            let mut tx = self.begin_delete().await?;
            tx.query(
                "SELECT pg_catalog.pg_advisory_xact_lock(public.blob_gc_lock_key($1))",
                &[(&raw_ref, Type::TEXT)],
            )
            .await
            .map_err(sf_msg)?;
            let queued = tx
                .query(
                    "SELECT 1 FROM public.orphaned_message_blobs WHERE raw_ref = $1 FOR UPDATE",
                    &[(&raw_ref, Type::TEXT)],
                )
                .await
                .map_err(sf_msg)?;
            if queued.is_empty() {
                tx.rollback().await.map_err(sf_msg)?;
                return Ok(false);
            }
            let rows = if is_bare_sha256(raw_ref) {
                // Canonical rows belong to mark-and-sweep even if unreferenced.
                tx.query(
                    "SELECT NOT EXISTS (SELECT 1 FROM public.blobs WHERE sha256 = $1) \
                        AND NOT public.blob_has_live_reference($1) \
                        AND NOT public.blob_is_held_or_retained($1, $2)",
                    &[(&raw_ref, Type::TEXT), (&worm_days, Type::INT4)],
                ).await
            } else {
                // Captured versions retain the exact MIME key even after hold release.
                tx.query(
                    "SELECT NOT EXISTS (SELECT 1 FROM public.messages WHERE raw_ref = $1) \
                        AND NOT EXISTS (SELECT 1 FROM public.recoverable_item_versions WHERE raw_ref = $1) \
                        AND NOT EXISTS (SELECT 1 FROM public.outbound_queue WHERE raw_ref = $1) \
                        AND NOT EXISTS (SELECT 1 FROM public.outbound_queue_hot WHERE raw_ref = $1) \
                        AND NOT EXISTS (SELECT 1 FROM public.journal_queue WHERE raw_ref = $1) \
                        AND NOT EXISTS (SELECT 1 FROM public.held_inbound_messages WHERE raw_ref = $1) \
                        AND NOT EXISTS (SELECT 1 FROM public.approval_requests ar \
                            WHERE ar.consumer_type = 'mail.external_send' \
                              AND ar.status IN ('pending','approved') \
                              AND ar.payload->>'p_raw_ref' = $1)",
                    &[(&raw_ref, Type::TEXT)],
                ).await
            }.map_err(sf_msg)?;
            let removable: bool = rows
                .first()
                .ok_or("missing orphan check result")?
                .try_get(0)
                .map_err(|e| format!("orphan check decode failed: {e}"))?;
            self.check_lease(&mut tx).await?;
            if removable
                && matches!(
                    object.delete().await?,
                    BlobDeleteOutcome::WormLocked403 { .. }
                )
            {
                tx.rollback().await.map_err(sf_msg)?;
                return Ok(false);
            }
            tx.execute(
                "DELETE FROM public.orphaned_message_blobs WHERE raw_ref = $1",
                &[(&raw_ref, Type::TEXT)],
            )
            .await
            .map_err(sf_msg)?;
            tx.commit().await.map_err(sf_msg)?;
            Ok(removable)
        })
    }

    fn has_active_staging_intent<'a>(
        &'a self,
        key: &'a str,
    ) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            let mut tx = self.0.begin_repeatable_read_only().await.map_err(sf_msg)?;
            let active = Self::staging_intent(&mut tx, key).await?;
            // Treat an uncertain commit as a failed check. No side effect may
            // follow unless we know this read completed.
            tx.commit().await.map_err(sf_msg)?;
            Ok(active)
        })
    }

    fn delete_staging<'a>(
        &'a self,
        object: Deletion<'a>,
    ) -> BoxFuture<'a, Result<BlobDeleteOutcome, String>> {
        Box::pin(async move {
            let mut tx = self.begin_delete().await?;
            if Self::staging_intent(&mut tx, object.key()).await? {
                tx.rollback().await.map_err(sf_msg)?;
                return Err("staging intent appeared before cleanup".into());
            }
            self.check_lease(&mut tx).await?;
            let outcome = object.delete().await?;
            tx.commit().await.map_err(sf_msg)?;
            Ok(outcome)
        })
    }
}

/// Standalone/test driver. The supervisor always supplies a schedule lease.
pub struct BlobGcWorker<S = S3Store> {
    inner: BlobGcRunner<GatewayBlobGcStore, S>,
}

impl<S: ObjectStore> BlobGcWorker<S> {
    pub fn new(pool: WorkerPool, store: Arc<S>) -> Self {
        Self {
            inner: BlobGcRunner::new(GatewayBlobGcStore(pool, None), store),
        }
    }

    pub fn with_mode(mut self, mode: GcMode) -> Self {
        self.inner = self.inner.with_mode(mode);
        self
    }

    pub fn with_worm_config(mut self, config: crate::blob_retention::Config) -> Self {
        self.inner = self.inner.with_worm_config(config);
        self
    }

    pub fn with_grace_minutes(mut self, minutes: i32) -> Self {
        self.inner = self.inner.with_grace_minutes(minutes);
        self
    }

    pub fn with_cooldown_minutes(mut self, minutes: i32) -> Self {
        self.inner = self.inner.with_cooldown_minutes(minutes);
        self
    }

    pub fn with_batch_size(mut self, batch_size: i32) -> Self {
        self.inner = self.inner.with_batch_size(batch_size);
        self
    }

    pub fn with_s3_delete_timeout(mut self, timeout: Duration) -> Self {
        self.inner = self.inner.with_s3_delete_timeout(timeout);
        self
    }

    pub fn with_max_consecutive_errors(mut self, max: usize) -> Self {
        self.inner = self.inner.with_max_consecutive_errors(max);
        self
    }

    pub fn with_tick_budget(mut self, budget: Duration) -> Self {
        self.inner = self.inner.with_tick_budget(budget);
        self
    }

    pub fn with_staging_ttl(mut self, ttl: Duration) -> Self {
        self.inner = self.inner.with_staging_ttl(ttl);
        self
    }

    pub fn with_cancel(mut self, cancel: CancellationToken) -> Self {
        self.inner = self.inner.with_cancel(cancel);
        self
    }

    pub(crate) fn scheduled(pool: WorkerPool, store: Arc<S>, lease: ScheduledLease) -> Self {
        Self {
            inner: BlobGcRunner::new(GatewayBlobGcStore(pool, Some(lease)), store),
        }
    }

    pub async fn tick(&self) -> Result<TickSummary, String> {
        self.inner.tick().await
    }

    pub async fn tick_with_mode(&self, mode: GcMode) -> Result<TickSummary, String> {
        self.inner.tick_with_mode(mode).await
    }

    pub async fn sweep_orphaned_extracted_text(
        &self,
        grace_minutes: i32,
        batch_size: i32,
    ) -> Result<u64, String> {
        self.inner
            .sweep_orphaned_extracted_text(grace_minutes, batch_size)
            .await
    }

    pub async fn sweep_orphaned_message_blobs(
        &self,
        worm_days: i32,
        started: Instant,
    ) -> Result<setjoin_blobs::gc::OrphanSweep, String> {
        self.inner
            .sweep_orphaned_message_blobs(worm_days, started)
            .await
    }

    pub async fn sweep_abandoned_staging(&self, started: Instant) -> Result<u64, String> {
        self.inner.sweep_abandoned_staging(started).await
    }

    pub async fn claim_purging(
        &self,
        sha: &str,
        grace_minutes: i32,
        cooldown_minutes: i32,
        worm_days: i32,
    ) -> Result<String, String> {
        self.inner
            .claim_purging(sha, grace_minutes, cooldown_minutes, worm_days)
            .await
    }

    pub async fn purge_one(&self, sha: &str, worm_days: i32) -> Result<PurgeOutcome, String> {
        self.inner.purge_one(sha, worm_days).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_intent_includes_dead_letters_even_after_replay() {
        let (live, dead) = STAGING_INTENT_SQL
            .split_once(") OR EXISTS (")
            .expect("either queue must independently protect staging");
        assert!(live.contains("FROM public.work_items"));
        assert!(live.contains("status IN ('pending', 'leased')"));
        assert!(dead.contains("FROM public.work_dead_letters"));
        assert!(
            !dead.contains("replayed_at"),
            "forced replay remains possible"
        );
        for source in [live, dead] {
            assert!(source.contains("kind IN ($1, $2)"));
            assert!(source.contains("payload->>'staging_key' = $3"));
        }
    }

    static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn effective_mode_env_override_and_unreachable_pool_paths() {
        let _guard = ENV_LOCK.lock().await;
        let saved = std::env::var("BLOB_GC_MODE").ok();
        let pool =
            WorkerPool::from_dsn("postgres://u:p@127.0.0.1:1/db?connect_timeout=1", 1).unwrap();

        unsafe {
            std::env::set_var("BLOB_GC_MODE", "shadow");
        }
        assert_eq!(effective_mode(&pool).await.unwrap(), GcMode::Shadow);

        unsafe {
            std::env::set_var("BLOB_GC_MODE", "bogus_mode");
        }
        assert!(effective_mode(&pool).await.is_err());

        unsafe {
            std::env::remove_var("BLOB_GC_MODE");
        }
        let err = effective_mode(&pool).await.unwrap_err();
        assert!(err.contains("blob_gc_config begin failed"), "{err}");

        let prom = METRICS.render_prometheus();
        assert!(prom.contains("shadow_runs_total"));

        match saved {
            Some(v) => unsafe { std::env::set_var("BLOB_GC_MODE", v) },
            None => unsafe { std::env::remove_var("BLOB_GC_MODE") },
        }
    }

    #[tokio::test]
    async fn blob_gc_worker_unreachable_pool_paths() {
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
        let w = BlobGcWorker::new(fast.clone(), store)
            .with_grace_minutes(1)
            .with_cooldown_minutes(1)
            .with_batch_size(5)
            .with_s3_delete_timeout(Duration::from_millis(50))
            .with_max_consecutive_errors(2)
            .with_tick_budget(Duration::from_secs(1))
            .with_staging_ttl(Duration::from_secs(60));
        assert!(w.tick().await.is_err());
        assert!(w.tick_with_mode(GcMode::Shadow).await.is_err());
        assert!(w.tick_with_mode(GcMode::Live).await.is_err());
        assert!(w.claim_purging(&"0".repeat(64), 1, 1, 0).await.is_err());
        assert!(w.purge_one(&"0".repeat(64), 0).await.is_err());
        assert!(w.sweep_orphaned_extracted_text(1, 1).await.is_err());
        assert!(w
            .sweep_orphaned_message_blobs(0, Instant::now())
            .await
            .is_err());
        assert!(w.sweep_abandoned_staging(Instant::now()).await.is_err());
        assert!(GatewayBlobGcStore(fast, None).read_config().await.is_err());
    }
}
