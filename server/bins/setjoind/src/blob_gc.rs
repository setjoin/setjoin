//! Thin gateway adapter for Mark-and-Sweep S3 Blob GC (#550/#551).
//!
//! All GC orchestration, circuit-breaker, staging sweep, and Prometheus metrics
//! live in `setjoin_blobs::gc`; this module implements [`BlobGcStore`] over
//! `WorkerPool` and `WorkerTx`.

use crate::blob_retention::{WORK_KIND_PROMOTE_RECOVER, WORK_KIND_PROMOTE_VERIFY};
use crate::recovery_worker::{BlobDeleteOutcome, ObjectStore, S3Store};
use setjoin_blobs::gc::{BlobGcConfigRow, BlobGcRunner, BlobGcStore, MarkResult};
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
    let store = GatewayBlobGcStore(pool.clone());
    setjoin_blobs::gc::effective_mode(&store).await
}

#[derive(Clone)]
pub struct GatewayBlobGcStore(pub WorkerPool);

impl GatewayBlobGcStore {
    async fn apply_audit_hmac_local(
        tx: &mut WorkerTx,
        audit_hmac_override: Option<&str>,
    ) -> Result<(), String> {
        let existing_rows = tx
            .query(
                "SELECT COALESCE(current_setting('app.audit_hmac_key', true), '')",
                &[],
            )
            .await
            .map_err(|e| format!("audit_hmac_key check failed: {}", sf_msg(e)))?;
        let existing: String = existing_rows
            .first()
            .ok_or("audit_hmac_key check returned no row")?
            .try_get(0)
            .map_err(|e| format!("audit_hmac_key decode failed: {e}"))?;
        if !existing.is_empty() {
            return Ok(());
        }
        let key = audit_hmac_override
            .map(str::to_owned)
            .or_else(|| std::env::var("AUDIT_HMAC_KEY").ok())
            .unwrap_or_default();
        if !key.is_empty() {
            tx.query(
                "SELECT set_config('app.audit_hmac_key', $1, true)",
                &[(&key, Type::TEXT)],
            )
            .await
            .map_err(|e| format!("set_config(app.audit_hmac_key) failed: {}", sf_msg(e)))?;
        }
        Ok(())
    }
}

enum PrepOutcome {
    Proceed,
    AbortedOpenTx,
    AbortedNeedsCommit,
}

impl BlobGcStore for GatewayBlobGcStore {
    fn worker_bypasses_rls(&self) -> BoxFuture<'_, Result<bool, String>> {
        Box::pin(async move {
            match self.0.verify_bypassrls().await {
                Ok(_) => Ok(true),
                Err(err) if err.message.contains("lacks BYPASSRLS") => Ok(false),
                Err(err) => Err(sf_msg(err)),
            }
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
    ) -> BoxFuture<'_, Result<(Vec<String>, Vec<String>), String>> {
        Box::pin(async move {
            let batch_limit = i64::from(batch_size);
            let mut scan_tx = self.0.begin_repeatable_read_only().await.map_err(sf_msg)?;
            let scan_res: Result<(Vec<String>, Vec<String>), String> = async {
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
                Ok((resume, candidates))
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
        sha: &'a str,
        worm_days: i32,
        s3_delete_timeout: Duration,
        store: &'a dyn ObjectStore,
        audit_hmac_override: Option<&'a str>,
    ) -> BoxFuture<'a, Result<PurgeOutcome, String>> {
        Box::pin(async move {
            let mut tx = self
                .0
                .begin_read_write_bounded_with(
                    Duration::from_secs(15),
                    Some(Duration::from_secs(8)),
                    Some(Duration::from_secs(3)),
                )
                .await
                .map_err(sf_msg)?;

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

            let http_timeout = s3_delete_timeout.min(DEFAULT_S3_HTTP_TIMEOUT);
            let remove_res = tokio::time::timeout(
                s3_delete_timeout,
                store.delete_blob_checked(sha, http_timeout),
            )
            .await;
            match remove_res {
                Ok(Ok(BlobDeleteOutcome::Deleted)) => {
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
                Ok(Ok(BlobDeleteOutcome::WormLocked403 {
                    detail,
                    retain_until,
                })) => {
                    let lock_days = worm_days.max(1);
                    let reason = format!("s3_object_lock_403: {detail}");
                    let _ = tx.rollback().await;
                    let mut record_tx = self
                        .0
                        .begin_read_write()
                        .await
                        .map_err(|e| format!("403 WORM lock BEGIN failed: {}", sf_msg(e)))?;
                    let rec_res: Result<(), String> = async {
                        Self::apply_audit_hmac_local(&mut record_tx, audit_hmac_override).await?;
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
                Ok(Err(err)) => {
                    let _ = tx.rollback().await;
                    Err(format!("S3 delete error (left purging for retry): {err}"))
                }
                Err(_) => {
                    let _ = tx.rollback().await;
                    Err(format!(
                        "S3 delete timed out after {s3_delete_timeout:?} (left purging for retry)"
                    ))
                }
            }
        })
    }

    fn sweep_orphaned_extracted_text(
        &self,
        grace_minutes: i32,
        batch_size: i32,
    ) -> BoxFuture<'_, u64> {
        Box::pin(async move {
            let Ok(mut tx) = self
                .0
                .begin_read_write_bounded(Duration::from_secs(60))
                .await
            else {
                return 0;
            };
            let rows = match tx
                .query(
                    "SELECT public.search_extracted_text_gc_sweep($1, $2)",
                    &[(&grace_minutes, Type::INT4), (&batch_size, Type::INT4)],
                )
                .await
            {
                Ok(rows) => rows,
                Err(e) => {
                    let _ = tx.rollback().await;
                    eprintln!(
                        "blob-gc: search_extracted_text_gc_sweep failed: {}",
                        sf_msg(e)
                    );
                    return 0;
                }
            };
            let swept = rows
                .first()
                .and_then(|r| r.try_get::<_, i32>(0).ok())
                .unwrap_or(0)
                .max(0) as u64;
            if let Err(e) = tx.commit().await {
                eprintln!(
                    "blob-gc: search_extracted_text_gc_sweep commit failed: {}",
                    sf_msg(e)
                );
                return 0;
            }
            swept
        })
    }

    fn list_orphaned_message_blobs(&self) -> BoxFuture<'_, Result<Vec<String>, String>> {
        Box::pin(async move {
            let mut scan_tx = self.0.begin_repeatable_read_only().await.map_err(sf_msg)?;
            let rows = match scan_tx
                .query("SELECT raw_ref FROM public.orphaned_message_blobs", &[])
                .await
            {
                Ok(rows) => rows,
                Err(e) => {
                    let _ = scan_tx.rollback().await;
                    let msg = sf_msg(e);
                    eprintln!("blob-gc: orphaned_message_blobs scan failed: {msg}");
                    return Err(msg);
                }
            };
            let refs: Vec<String> = rows
                .iter()
                .filter_map(|r| r.try_get::<_, String>(0).ok())
                .collect();
            scan_tx.commit().await.map_err(sf_msg)?;
            Ok(refs)
        })
    }

    fn delete_inline_orphan<'a>(&'a self, raw_ref: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if let Ok(mut tx) = self.0.begin_read_write().await {
                let ok = tx
                    .execute(
                        "DELETE FROM public.orphaned_message_blobs WHERE raw_ref = $1",
                        &[(&raw_ref, Type::TEXT)],
                    )
                    .await
                    .is_ok();
                if ok {
                    if let Err(e) = tx.commit().await {
                        eprintln!("blob-gc: delete_inline_orphan commit failed: {}", e.message);
                    }
                } else {
                    let _ = tx.rollback().await;
                }
            }
        })
    }

    fn reap_orphan_with_lock<'a>(
        &'a self,
        raw_ref: &'a str,
        worm_days: i32,
        s3_delete_timeout: Duration,
        store: &'a dyn ObjectStore,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let Ok(mut tx) = self
                .0
                .begin_read_write_bounded_with(
                    Duration::from_secs(15),
                    Some(Duration::from_secs(8)),
                    Some(Duration::from_secs(3)),
                )
                .await
            else {
                return false;
            };
            if tx
                .query(
                    "SELECT pg_catalog.pg_advisory_xact_lock(public.blob_gc_lock_key($1))",
                    &[(&raw_ref, Type::TEXT)],
                )
                .await
                .is_err()
            {
                let _ = tx.rollback().await;
                return false;
            }
            let should_delete_s3 = if is_bare_sha256(raw_ref) {
                let in_blobs = tx
                    .query(
                        "SELECT EXISTS(SELECT 1 FROM public.blobs WHERE sha256 = $1)",
                        &[(&raw_ref, Type::TEXT)],
                    )
                    .await
                    .ok()
                    .and_then(|r| r.first().and_then(|row| row.try_get::<_, bool>(0).ok()));
                match in_blobs {
                    Some(true) => false,
                    Some(false) => {
                        let live_or_held = tx
                            .query(
                                "SELECT public.blob_has_live_reference($1) \
                                     OR public.blob_is_held_or_retained($1, $2)",
                                &[(&raw_ref as &_, Type::TEXT), (&worm_days as &_, Type::INT4)],
                            )
                            .await
                            .ok()
                            .and_then(|r| r.first().and_then(|row| row.try_get::<_, bool>(0).ok()));
                        match live_or_held {
                            Some(false) => true,
                            Some(true) => false,
                            None => {
                                let _ = tx.rollback().await;
                                return false;
                            }
                        }
                    }
                    None => {
                        let _ = tx.rollback().await;
                        return false;
                    }
                }
            } else {
                let check_sql =
                    "SELECT NOT EXISTS (SELECT 1 FROM public.messages WHERE raw_ref = $1) \
                    AND NOT EXISTS (SELECT 1 FROM public.outbound_queue WHERE raw_ref = $1) \
                    AND NOT EXISTS (SELECT 1 FROM public.outbound_queue_hot WHERE raw_ref = $1) \
                    AND NOT EXISTS (SELECT 1 FROM public.journal_queue WHERE raw_ref = $1) \
                    AND NOT EXISTS (SELECT 1 FROM public.held_inbound_messages WHERE raw_ref = $1)";
                match tx.query(check_sql, &[(&raw_ref, Type::TEXT)]).await {
                    Ok(r) => match r.first().and_then(|row| row.try_get::<_, bool>(0).ok()) {
                        Some(still_orphaned) => still_orphaned,
                        None => {
                            let _ = tx.rollback().await;
                            return false;
                        }
                    },
                    Err(_) => {
                        let _ = tx.rollback().await;
                        return false;
                    }
                }
            };

            let http_timeout = s3_delete_timeout.min(DEFAULT_S3_HTTP_TIMEOUT);
            let mut deleted_s3 = false;
            if should_delete_s3 {
                match tokio::time::timeout(
                    s3_delete_timeout,
                    store.delete_blob_checked(raw_ref, http_timeout),
                )
                .await
                {
                    Ok(Ok(BlobDeleteOutcome::Deleted)) => {
                        deleted_s3 = true;
                    }
                    Ok(Ok(BlobDeleteOutcome::WormLocked403 { detail, .. })) => {
                        eprintln!(
                            "blob-gc: orphaned raw_ref={raw_ref} blocked by Object Lock 403: {detail}"
                        );
                        let _ = tx.rollback().await;
                        return false;
                    }
                    Ok(Err(e)) => {
                        eprintln!("blob-gc: orphaned raw_ref={raw_ref} S3 delete failed: {e}");
                        let _ = tx.rollback().await;
                        return false;
                    }
                    Err(_) => {
                        eprintln!("blob-gc: orphaned raw_ref={raw_ref} S3 delete timed out");
                        let _ = tx.rollback().await;
                        return false;
                    }
                }
            }

            if tx
                .execute(
                    "DELETE FROM public.orphaned_message_blobs WHERE raw_ref = $1",
                    &[(&raw_ref, Type::TEXT)],
                )
                .await
                .is_ok()
            {
                if let Err(e) = tx.commit().await {
                    eprintln!(
                        "blob-gc: orphaned raw_ref={raw_ref} delete commit failed: {}",
                        e.message
                    );
                }
            } else {
                let _ = tx.rollback().await;
            }
            deleted_s3
        })
    }

    fn has_active_staging_intent<'a>(&'a self, key: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let Ok(mut tx) = self.0.begin_repeatable_read_only().await else {
                return true;
            };
            let has_active_intent = tx
                .query(
                    "SELECT EXISTS ( \
                        SELECT 1 FROM public.work_items \
                         WHERE kind IN ($1, $2) \
                           AND status IN ('pending', 'leased') \
                           AND payload->>'staging_key' = $3 \
                    )",
                    &[
                        (&WORK_KIND_PROMOTE_RECOVER as &_, Type::TEXT),
                        (&WORK_KIND_PROMOTE_VERIFY as &_, Type::TEXT),
                        (&key as &_, Type::TEXT),
                    ],
                )
                .await
                .ok()
                .and_then(|r| r.first().and_then(|row| row.try_get::<_, bool>(0).ok()))
                .unwrap_or(true);
            if let Err(e) = tx.commit().await {
                eprintln!("blob-gc: staging intent check commit failed: {}", e.message);
                return true;
            }
            has_active_intent
        })
    }
}

pub struct BlobGcWorker<S = S3Store> {
    inner: BlobGcRunner<GatewayBlobGcStore, S>,
}

impl<S: ObjectStore> BlobGcWorker<S> {
    pub fn new(pool: WorkerPool, store: Arc<S>) -> Self {
        Self {
            inner: BlobGcRunner::new(GatewayBlobGcStore(pool), store),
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

    pub fn with_audit_hmac_key(mut self, key: String) -> Self {
        self.inner = self.inner.with_audit_hmac_key(key);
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

    pub async fn worker_bypasses_rls(&self) -> Result<bool, String> {
        self.inner.worker_bypasses_rls().await
    }

    pub async fn tick(&self) -> Result<TickSummary, String> {
        self.inner.tick().await
    }

    pub async fn tick_with_mode(&self, mode: GcMode) -> Result<TickSummary, String> {
        self.inner.tick_with_mode(mode).await
    }

    pub async fn sweep_orphaned_extracted_text(&self, grace_minutes: i32, batch_size: i32) -> u64 {
        self.inner
            .sweep_orphaned_extracted_text(grace_minutes, batch_size)
            .await
    }

    pub async fn sweep_orphaned_message_blobs(&self, worm_days: i32, started: Instant) -> u64 {
        self.inner
            .sweep_orphaned_message_blobs(worm_days, started)
            .await
    }

    pub async fn sweep_abandoned_staging(&self, started: Instant) -> u64 {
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
