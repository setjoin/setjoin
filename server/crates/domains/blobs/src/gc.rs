//! Wave 2.3/2.4 (#550/#551): Mark-and-Sweep S3 Blob GC orchestration,
//! abandoned `tmp/blob-upload/*` staging sweep, and lock-safe
//! `orphaned_message_blobs` cleaner over injected [`BlobGcStore`] and
//! [`ObjectStore`] traits. The host holds transaction locks through each delete.

use crate::retention::{self, Config as WormConfig, BLOB_STAGING_PREFIX};
use crate::store::{
    is_strict_object_lock_error_msg, BlobDeleteOutcome, BoxFuture, ObjectStore, S3Store,
};
use serde::Deserialize;
use std::{
    collections::HashSet,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

/// Worker name used by `RUST_WORKERS_ON`.
pub const NAME: &str = "blob-cleanup";
/// Accepted Wave 2.4 alias in `RUST_WORKERS_ON`.
pub const ALIAS: &str = "blob-gc";
/// Default periodic interval (5 minutes; `worker_schedules` `@every 300s`).
pub const INTERVAL: Duration = Duration::from_secs(300);
/// Schedule timeout ceiling (seconds) registered in `worker_schedules` (<= 600s).
pub const SCHEDULE_TIMEOUT_SECS: i32 = 300;

/// Default timeout for a single S3 DELETE future inside Tx 2B (PLAN-550/551).
pub const DEFAULT_S3_DELETE_TIMEOUT: Duration = Duration::from_secs(5);
/// Bounded HTTP/TCP request timeout so client TCP abort fires strictly before
/// PG's 5s wait / 8s `idle_in_transaction_session_timeout`.
pub use crate::store::DEFAULT_S3_HTTP_TIMEOUT;
/// Default consecutive transient S3 error threshold that trips the sweep circuit breaker.
pub const DEFAULT_MAX_CONSECUTIVE_ERRORS: usize = 5;
/// Default wall-clock budget for a single supervised GC tick (fits inside 300s schedule timeout).
pub const DEFAULT_TICK_BUDGET: Duration = Duration::from_secs(180);
/// Default age threshold before unreferenced `tmp/blob-upload/*` objects are swept (24h).
pub const DEFAULT_STAGING_TTL: Duration = Duration::from_secs(24 * 3600);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GcMode {
    Off,
    Shadow,
    Live,
}

impl GcMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "shadow" => Some(Self::Shadow),
            "live" => Some(Self::Live),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Shadow => "shadow",
            Self::Live => "live",
        }
    }
}

/// Returns `Ok(Some(mode))` when `BLOB_GC_MODE` is explicitly set and valid,
/// `Ok(None)` when unset/empty, or `Err(bad_value)` when set to an invalid value.
pub fn env_mode() -> Result<Option<GcMode>, String> {
    parse_env_mode(std::env::var("BLOB_GC_MODE"))
}

fn parse_env_mode(value: Result<String, std::env::VarError>) -> Result<Option<GcMode>, String> {
    match value {
        Ok(val) if !val.trim().is_empty() => GcMode::parse(&val)
            .map(Some)
            .ok_or_else(|| format!("invalid BLOB_GC_MODE={val:?}; expected off|shadow|live")),
        Ok(_) | Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err("invalid BLOB_GC_MODE encoding".into()),
    }
}

/// Identify inline RFC 5322 text before looking up an object key.
pub fn is_inline_message(raw_ref: &str) -> bool {
    raw_ref.contains(['\r', '\n'])
}

/// Returns true iff `key` is a bare lowercase 64-hex SHA-256 object key (canonical `blobs` key).
pub fn is_bare_sha256(key: &str) -> bool {
    key.len() == 64
        && key
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Strict classifier for S3 Object Lock / WORM retention 403 rejections.
pub fn is_s3_object_lock_403(err: &str) -> bool {
    is_strict_object_lock_error_msg(err)
}

/// Process-wide Prometheus counters for Mark-and-Sweep S3 Blob GC.
#[derive(Default)]
pub struct BlobGcMetrics {
    pub shadow_runs_total: AtomicU64,
    pub shadow_only_in_mark_and_sweep_total: AtomicU64,
    pub shadow_only_in_refcount_zero_total: AtomicU64,
    pub mark_eligible_total: AtomicU64,
    pub mark_reactivated_total: AtomicU64,
    pub sweep_purged_total: AtomicU64,
    pub sweep_aborted_reactivated_total: AtomicU64,
    pub sweep_s3_errors_total: AtomicU64,
    pub sweep_worm_lock_403_total: AtomicU64,
    pub sweep_worm_invalid_refusals_total: AtomicU64,
    pub sweep_circuit_breaker_trips_total: AtomicU64,
    pub staging_swept_total: AtomicU64,
    pub orphaned_raw_reaped_total: AtomicU64,
    pub extracted_text_swept_total: AtomicU64,
}

impl BlobGcMetrics {
    pub fn render_prometheus(&self) -> String {
        let rows: &[(&str, &str, u64)] = &[
            (
                "setjoin_blob_gc_shadow_runs_total",
                "Total shadow-mode mark-only runs executed by Mark-and-Sweep blob GC.",
                self.shadow_runs_total.load(Ordering::Relaxed),
            ),
            (
                "setjoin_blob_gc_shadow_only_in_mark_and_sweep_total",
                "Historical pre-V293 ref_count shadow discrepancy counter (always 0 post-V293).",
                self.shadow_only_in_mark_and_sweep_total
                    .load(Ordering::Relaxed),
            ),
            (
                "setjoin_blob_gc_shadow_only_in_refcount_zero_total",
                "Historical pre-V293 ref_count shadow discrepancy counter (always 0 post-V293).",
                self.shadow_only_in_refcount_zero_total
                    .load(Ordering::Relaxed),
            ),
            (
                "setjoin_blob_gc_mark_eligible_total",
                "Blobs transitioned to reclaim_eligible by Phase 1 Mark.",
                self.mark_eligible_total.load(Ordering::Relaxed),
            ),
            (
                "setjoin_blob_gc_mark_reactivated_total",
                "Blobs reactivated from reclaim_eligible back to active.",
                self.mark_reactivated_total.load(Ordering::Relaxed),
            ),
            (
                "setjoin_blob_gc_sweep_purged_total",
                "Blobs permanently deleted from S3 and public.blobs in Tx 2B.",
                self.sweep_purged_total.load(Ordering::Relaxed),
            ),
            (
                "setjoin_blob_gc_sweep_aborted_reactivated_total",
                "Tx 2B sweeps aborted with zero S3 deletes because the blob was reactivated.",
                self.sweep_aborted_reactivated_total.load(Ordering::Relaxed),
            ),
            (
                "setjoin_blob_gc_sweep_s3_errors_total",
                "Purge, orphan or staging cleanup failures deferred for retry.",
                self.sweep_s3_errors_total.load(Ordering::Relaxed),
            ),
            (
                "setjoin_blob_gc_sweep_worm_lock_403_total",
                "S3 403 Object Lock rejections handled cleanly by reverting to active.",
                self.sweep_worm_lock_403_total.load(Ordering::Relaxed),
            ),
            (
                "setjoin_blob_gc_sweep_worm_invalid_refusals_total",
                "GC ticks refused fail-closed due to invalid WORM_MODE configuration.",
                self.sweep_worm_invalid_refusals_total
                    .load(Ordering::Relaxed),
            ),
            (
                "setjoin_blob_gc_sweep_circuit_breaker_trips_total",
                "Sweep batches halted early by consecutive S3 error circuit breaker.",
                self.sweep_circuit_breaker_trips_total
                    .load(Ordering::Relaxed),
            ),
            (
                "setjoin_blob_gc_staging_swept_total",
                "Abandoned tmp/blob-upload/* objects permanently swept after 24h.",
                self.staging_swept_total.load(Ordering::Relaxed),
            ),
            (
                "setjoin_blob_gc_orphaned_raw_reaped_total",
                "Orphaned raw message blobs permanently reaped under advisory lock.",
                self.orphaned_raw_reaped_total.load(Ordering::Relaxed),
            ),
            (
                "setjoin_blob_gc_extracted_text_swept_total",
                "Orphaned search_extracted_text cache rows swept by Mark-and-Sweep GC.",
                self.extracted_text_swept_total.load(Ordering::Relaxed),
            ),
        ];
        let mut out = String::new();
        for (name, help, value) in rows {
            out.push_str(&format!(
                "# HELP {name} {help}\n# TYPE {name} counter\n{name} {value}\n"
            ));
        }
        out
    }
}

pub static METRICS: BlobGcMetrics = BlobGcMetrics {
    shadow_runs_total: AtomicU64::new(0),
    shadow_only_in_mark_and_sweep_total: AtomicU64::new(0),
    shadow_only_in_refcount_zero_total: AtomicU64::new(0),
    mark_eligible_total: AtomicU64::new(0),
    mark_reactivated_total: AtomicU64::new(0),
    sweep_purged_total: AtomicU64::new(0),
    sweep_aborted_reactivated_total: AtomicU64::new(0),
    sweep_s3_errors_total: AtomicU64::new(0),
    sweep_worm_lock_403_total: AtomicU64::new(0),
    sweep_worm_invalid_refusals_total: AtomicU64::new(0),
    sweep_circuit_breaker_trips_total: AtomicU64::new(0),
    staging_swept_total: AtomicU64::new(0),
    orphaned_raw_reaped_total: AtomicU64::new(0),
    extracted_text_swept_total: AtomicU64::new(0),
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobGcConfigRow {
    pub mode: GcMode,
    pub grace_minutes: i32,
    pub cooldown_minutes: i32,
    pub batch_size: i32,
}

#[derive(Clone, Debug)]
struct EffectiveConfig {
    mode: GcMode,
    grace_minutes: i32,
    cooldown_minutes: i32,
    batch_size: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PurgeOutcome {
    Purged,
    AbortedReactivated,
    WormLocked403,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TickSummary {
    pub mode: Option<GcMode>,
    pub marked_eligible: u64,
    pub reactivated: u64,
    pub only_in_mark_and_sweep: u64,
    pub only_in_refcount_zero: u64,
    pub purged: u64,
    pub aborted_reactivated: u64,
    pub worm_locked_403: u64,
    pub s3_errors: u64,
    pub staging_swept: u64,
    pub orphaned_raw_reaped: u64,
    pub extracted_text_swept: u64,
    pub circuit_breaker_tripped: bool,
    pub budget_exhausted: bool,
}

#[derive(Debug, Default)]
pub struct OrphanSweep {
    pub reaped: u64,
    pub deferred: u64,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct MarkResult {
    pub marked_eligible: u64,
    pub reactivated: u64,
}

/// A single version-aware object operation. The storage adapter cannot change
/// the key or obtain the underlying S3 handle. The host must validate its lease,
/// acquire locks and re-read live roots before consuming this operation.
pub struct Deletion<'a> {
    key: &'a str,
    store: &'a dyn ObjectStore,
    timeout: Duration,
    cancel: Option<&'a CancellationToken>,
}

impl<'a> Deletion<'a> {
    pub fn key(&self) -> &'a str {
        self.key
    }

    pub async fn delete(self) -> Result<BlobDeleteOutcome, String> {
        if self.cancel.is_some_and(CancellationToken::is_cancelled) {
            return Err("blob cleanup cancelled".into());
        }
        let http_timeout = self.timeout.min(DEFAULT_S3_HTTP_TIMEOUT);
        tokio::time::timeout(
            self.timeout,
            self.store.delete_blob_checked(self.key, http_timeout),
        )
        .await
        .map_err(|_| format!("S3 delete timed out after {:?}", self.timeout))?
    }
}

/// Queue committed purges ahead of newly claimed keys for deletion.
pub struct PurgeBatch {
    pub resume: Vec<String>,
    pub candidates: Vec<String>,
}

/// The worker adapter owns transaction boundaries. In particular, purge and
/// orphan cleanup hold their locks until the object operation settles.
pub trait BlobGcStore: Send + Sync {
    fn verify_worker(&self) -> BoxFuture<'_, Result<(), String>>;
    fn read_config(&self) -> BoxFuture<'_, Result<Option<BlobGcConfigRow>, String>>;
    fn run_mark(
        &self,
        grace_minutes: i32,
        worm_days: i32,
        batch_size: i32,
    ) -> BoxFuture<'_, Result<MarkResult, String>>;
    fn scan_purging_and_candidates(
        &self,
        cooldown_minutes: i32,
        batch_size: i32,
    ) -> BoxFuture<'_, Result<PurgeBatch, String>>;
    fn claim_purging<'a>(
        &'a self,
        sha: &'a str,
        grace_minutes: i32,
        cooldown_minutes: i32,
        worm_days: i32,
    ) -> BoxFuture<'a, Result<String, String>>;
    fn purge_one<'a>(
        &'a self,
        object: Deletion<'a>,
        worm_days: i32,
    ) -> BoxFuture<'a, Result<PurgeOutcome, String>>;
    fn sweep_orphaned_extracted_text(
        &self,
        grace_minutes: i32,
        batch_size: i32,
    ) -> BoxFuture<'_, Result<u64, String>>;
    fn list_orphaned_message_blobs(&self) -> BoxFuture<'_, Result<Vec<String>, String>>;
    fn delete_inline_orphan<'a>(&'a self, raw_ref: &'a str) -> BoxFuture<'a, Result<(), String>>;
    fn reap_orphan_with_lock<'a>(
        &'a self,
        object: Deletion<'a>,
        worm_days: i32,
    ) -> BoxFuture<'a, Result<bool, String>>;
    /// Only an acknowledged read may report that a staging key is free.
    fn has_active_staging_intent<'a>(&'a self, key: &'a str)
        -> BoxFuture<'a, Result<bool, String>>;
    fn delete_staging<'a>(
        &'a self,
        object: Deletion<'a>,
    ) -> BoxFuture<'a, Result<BlobDeleteOutcome, String>>;
}

/// Reads effective GC mode (`BLOB_GC_MODE` env override > `public.blob_gc_config.mode` > `off`).
/// Fails closed to `Err` on invalid `BLOB_GC_MODE`.
pub async fn effective_mode<DB: BlobGcStore>(db: &DB) -> Result<GcMode, String> {
    if let Some(m) = env_mode()? {
        return Ok(m);
    }
    Ok(db.read_config().await?.map_or(GcMode::Off, |c| c.mode))
}

pub struct BlobGcRunner<DB, S = S3Store> {
    db: DB,
    store: Arc<S>,
    mode_override: Option<GcMode>,
    worm_override: Option<WormConfig>,
    grace_minutes_override: Option<i32>,
    cooldown_minutes_override: Option<i32>,
    batch_size_override: Option<i32>,
    s3_delete_timeout: Duration,
    max_consecutive_errors: usize,
    tick_budget: Duration,
    staging_ttl: Duration,
    cancel: Option<CancellationToken>,
}

impl<DB: BlobGcStore, S: ObjectStore> BlobGcRunner<DB, S> {
    pub fn new(db: DB, store: Arc<S>) -> Self {
        Self {
            db,
            store,
            mode_override: None,
            worm_override: None,
            grace_minutes_override: None,
            cooldown_minutes_override: None,
            batch_size_override: None,
            s3_delete_timeout: DEFAULT_S3_DELETE_TIMEOUT,
            max_consecutive_errors: DEFAULT_MAX_CONSECUTIVE_ERRORS,
            tick_budget: DEFAULT_TICK_BUDGET,
            staging_ttl: DEFAULT_STAGING_TTL,
            cancel: None,
        }
    }

    pub fn with_mode(mut self, mode: GcMode) -> Self {
        self.mode_override = Some(mode);
        self
    }

    pub fn with_worm_config(mut self, config: WormConfig) -> Self {
        self.worm_override = Some(config);
        self
    }

    pub fn with_grace_minutes(mut self, minutes: i32) -> Self {
        self.grace_minutes_override = Some(minutes);
        self
    }

    pub fn with_cooldown_minutes(mut self, minutes: i32) -> Self {
        self.cooldown_minutes_override = Some(minutes);
        self
    }

    pub fn with_batch_size(mut self, batch_size: i32) -> Self {
        self.batch_size_override = Some(batch_size);
        self
    }

    pub fn with_s3_delete_timeout(mut self, timeout: Duration) -> Self {
        self.s3_delete_timeout = timeout.min(DEFAULT_S3_DELETE_TIMEOUT);
        self
    }

    pub fn with_max_consecutive_errors(mut self, max: usize) -> Self {
        self.max_consecutive_errors = max.max(1);
        self
    }

    pub fn with_tick_budget(mut self, budget: Duration) -> Self {
        self.tick_budget = budget;
        self
    }

    pub fn with_staging_ttl(mut self, ttl: Duration) -> Self {
        self.staging_ttl = ttl;
        self
    }

    pub fn with_cancel(mut self, cancel: CancellationToken) -> Self {
        self.cancel = Some(cancel);
        self
    }

    fn should_stop(&self, started: Instant) -> bool {
        started.elapsed() >= self.tick_budget
            || self.cancel.as_ref().is_some_and(|c| c.is_cancelled())
    }

    fn deletion<'a>(&'a self, key: &'a str) -> Deletion<'a> {
        Deletion {
            key,
            store: &*self.store,
            timeout: self.s3_delete_timeout,
            cancel: self.cancel.as_ref(),
        }
    }

    fn resolve_worm_days(&self) -> Result<i32, String> {
        let cfg = self.worm_override.clone().unwrap_or_else(retention::config);
        match cfg {
            WormConfig::Off => Ok(0),
            WormConfig::On(w) if matches!(w.mode.as_str(), "governance" | "compliance") => {
                i32::try_from(w.days)
                    .ok()
                    .filter(|d| *d >= 1)
                    .ok_or_else(|| {
                        METRICS
                            .sweep_worm_invalid_refusals_total
                            .fetch_add(1, Ordering::Relaxed);
                        "WORM_RETENTION_DAYS out of range; refusing blob GC sweep (fail-closed)"
                            .into()
                    })
            }
            WormConfig::On(_) | WormConfig::Invalid => {
                METRICS
                    .sweep_worm_invalid_refusals_total
                    .fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "blob-gc: REFUSING sweep: invalid WORM_MODE/WORM_RETENTION_DAYS configuration (fail-closed)"
                );
                Err("invalid WORM_MODE configuration; refusing blob GC sweep (fail-closed)".into())
            }
        }
    }

    async fn resolve_config(&self, forced_mode: Option<GcMode>) -> Result<EffectiveConfig, String> {
        let (db_mode, db_grace, db_cooldown, db_batch) = match self.db.read_config().await? {
            Some(row) => (
                row.mode,
                row.grace_minutes,
                row.cooldown_minutes,
                row.batch_size,
            ),
            None => (GcMode::Off, 1440, 1440, 500),
        };
        let mode = match forced_mode.or(self.mode_override) {
            Some(m) => m,
            None => env_mode()?.unwrap_or(db_mode),
        };
        Ok(EffectiveConfig {
            mode,
            grace_minutes: self.grace_minutes_override.unwrap_or(db_grace).max(1440),
            cooldown_minutes: self.cooldown_minutes_override.unwrap_or(db_cooldown).max(0),
            batch_size: self
                .batch_size_override
                .unwrap_or(db_batch)
                .clamp(1, 10_000),
        })
    }

    /// Executes one Mark-and-Sweep GC tick respecting `off | shadow | live` mode
    /// and all fail-closed safety gates.
    pub async fn tick(&self) -> Result<TickSummary, String> {
        self.tick_inner(None).await
    }

    /// Executes one Mark-and-Sweep GC tick using a caller-sampled `GcMode`.
    pub async fn tick_with_mode(&self, mode: GcMode) -> Result<TickSummary, String> {
        self.tick_inner(Some(mode)).await
    }

    async fn tick_inner(&self, forced_mode: Option<GcMode>) -> Result<TickSummary, String> {
        let started = Instant::now();
        self.db.verify_worker().await?;
        let cfg = self.resolve_config(forced_mode).await?;
        if cfg.mode != GcMode::Off && self.should_stop(started) {
            return Ok(TickSummary {
                mode: Some(cfg.mode),
                budget_exhausted: true,
                ..TickSummary::default()
            });
        }
        match cfg.mode {
            GcMode::Off => Ok(TickSummary {
                mode: Some(GcMode::Off),
                ..TickSummary::default()
            }),
            GcMode::Shadow => {
                let worm_days = self.resolve_worm_days()?;
                self.run_shadow_mark_only(&cfg, worm_days).await
            }
            GcMode::Live => {
                let worm_days = self.resolve_worm_days()?;
                self.run_live(&cfg, worm_days, started).await
            }
        }
    }

    async fn run_shadow_mark_only(
        &self,
        cfg: &EffectiveConfig,
        worm_days: i32,
    ) -> Result<TickSummary, String> {
        let mark = self
            .db
            .run_mark(cfg.grace_minutes, worm_days, cfg.batch_size)
            .await?;

        METRICS.shadow_runs_total.fetch_add(1, Ordering::Relaxed);
        METRICS
            .mark_eligible_total
            .fetch_add(mark.marked_eligible, Ordering::Relaxed);
        METRICS
            .mark_reactivated_total
            .fetch_add(mark.reactivated, Ordering::Relaxed);

        Ok(TickSummary {
            mode: Some(GcMode::Shadow),
            marked_eligible: mark.marked_eligible,
            reactivated: mark.reactivated,
            ..TickSummary::default()
        })
    }

    async fn run_live(
        &self,
        cfg: &EffectiveConfig,
        worm_days: i32,
        started: Instant,
    ) -> Result<TickSummary, String> {
        let mut summary = TickSummary {
            mode: Some(GcMode::Live),
            ..TickSummary::default()
        };

        let mark = self
            .db
            .run_mark(cfg.grace_minutes, worm_days, cfg.batch_size)
            .await?;
        summary.marked_eligible = mark.marked_eligible;
        summary.reactivated = mark.reactivated;
        METRICS
            .mark_eligible_total
            .fetch_add(mark.marked_eligible, Ordering::Relaxed);
        METRICS
            .mark_reactivated_total
            .fetch_add(mark.reactivated, Ordering::Relaxed);

        if self.should_stop(started) {
            summary.budget_exhausted = true;
            return Ok(summary);
        }
        let batch = self
            .db
            .scan_purging_and_candidates(cfg.cooldown_minutes, cfg.batch_size)
            .await?;
        let mut queue: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for sha in batch.resume {
            if seen.insert(sha.clone()) {
                queue.push(sha);
            }
        }

        if !self.should_stop(started) {
            for sha in batch.candidates {
                if self.should_stop(started) {
                    summary.budget_exhausted = true;
                    break;
                }
                if seen.contains(&sha) {
                    continue;
                }
                let claimed = self
                    .claim_purging(&sha, cfg.grace_minutes, cfg.cooldown_minutes, worm_days)
                    .await?;
                if claimed == "purging" && seen.insert(sha.clone()) {
                    queue.push(sha);
                }
            }
        }

        let mut consecutive_errors: usize = 0;
        for sha in queue {
            if self.should_stop(started) {
                summary.budget_exhausted = true;
                break;
            }
            match self.purge_one(&sha, worm_days).await {
                Ok(PurgeOutcome::Purged) => {
                    consecutive_errors = 0;
                    summary.purged += 1;
                }
                Ok(PurgeOutcome::AbortedReactivated) => {
                    consecutive_errors = 0;
                    summary.aborted_reactivated += 1;
                }
                Ok(PurgeOutcome::WormLocked403) => {
                    consecutive_errors = 0;
                    summary.worm_locked_403 += 1;
                }
                Err(_) => {
                    consecutive_errors += 1;
                    summary.s3_errors += 1;
                    eprintln!("blob-gc: transient purge failure, object retained for retry");
                    if consecutive_errors >= self.max_consecutive_errors {
                        summary.circuit_breaker_tripped = true;
                        METRICS
                            .sweep_circuit_breaker_trips_total
                            .fetch_add(1, Ordering::Relaxed);
                        eprintln!(
                            "blob-gc: sweep circuit breaker tripped after {consecutive_errors} consecutive S3 errors"
                        );
                        break;
                    }
                }
            }
        }

        if !self.should_stop(started) && !summary.circuit_breaker_tripped {
            let orphans = self
                .sweep_orphaned_message_blobs(worm_days, started)
                .await?;
            summary.orphaned_raw_reaped = orphans.reaped;
            summary.s3_errors += orphans.deferred;
        }
        if !self.should_stop(started) && !summary.circuit_breaker_tripped {
            // A staging failure must reach the supervisor without starving
            // independent text cleanup.
            let staging = self.sweep_abandoned_staging(started).await;
            if staging.is_err() && !self.should_stop(started) {
                self.db.verify_worker().await?;
            }
            if !self.should_stop(started) {
                summary.extracted_text_swept = self
                    .sweep_orphaned_extracted_text(cfg.grace_minutes, cfg.batch_size)
                    .await?;
            }
            summary.staging_swept = staging?;
        }

        Ok(summary)
    }

    pub async fn sweep_orphaned_extracted_text(
        &self,
        grace_minutes: i32,
        batch_size: i32,
    ) -> Result<u64, String> {
        let swept = self
            .db
            .sweep_orphaned_extracted_text(grace_minutes, batch_size)
            .await?;
        if swept > 0 {
            METRICS
                .extracted_text_swept_total
                .fetch_add(swept, Ordering::Relaxed);
        }
        Ok(swept)
    }

    /// A refused or temporarily unavailable object stays queued. Continue
    /// through independent keys so one failure cannot starve the next tick.
    pub async fn sweep_orphaned_message_blobs(
        &self,
        worm_days: i32,
        started: Instant,
    ) -> Result<OrphanSweep, String> {
        let refs = self.db.list_orphaned_message_blobs().await?;
        let mut summary = OrphanSweep {
            reaped: 0,
            deferred: 0,
        };
        for raw_ref in refs {
            if self.should_stop(started) {
                break;
            }
            if is_inline_message(&raw_ref) {
                self.db.delete_inline_orphan(&raw_ref).await?;
                continue;
            }
            match self
                .db
                .reap_orphan_with_lock(self.deletion(&raw_ref), worm_days)
                .await
            {
                Ok(true) => {
                    summary.reaped += 1;
                    METRICS
                        .orphaned_raw_reaped_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                Ok(false) => {}
                Err(_) => {
                    summary.deferred += 1;
                    METRICS
                        .sweep_s3_errors_total
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        Ok(summary)
    }

    pub async fn sweep_abandoned_staging(&self, started: Instant) -> Result<u64, String> {
        let entries = self
            .store
            .list_prefix_with_modified(BLOB_STAGING_PREFIX)
            .await?;
        let ttl = i64::try_from(self.staging_ttl.as_secs()).unwrap_or(i64::MAX);
        let cutoff = jiff::Timestamp::now().as_second().saturating_sub(ttl);
        let mut swept = 0u64;
        let mut deferred = 0u64;

        let mut excluded: HashSet<&str> = entries
            .iter()
            .filter(|(_, modified)| *modified <= 0 || *modified > cutoff)
            .map(|(key, _)| key.as_str())
            .collect();
        for (key, _) in &entries {
            if self.should_stop(started) {
                break;
            }
            if !key.starts_with(BLOB_STAGING_PREFIX) || !excluded.insert(key.as_str()) {
                continue;
            }
            let deletion = match self.db.has_active_staging_intent(key).await {
                Ok(true) => continue,
                Ok(false) if self.should_stop(started) => break,
                Ok(false) => self.db.delete_staging(self.deletion(key)).await,
                Err(error) => Err(error),
            };
            match deletion {
                Ok(BlobDeleteOutcome::Deleted) => {
                    swept += 1;
                    METRICS.staging_swept_total.fetch_add(1, Ordering::Relaxed);
                }
                Ok(BlobDeleteOutcome::WormLocked403 { .. }) | Err(_) => {
                    deferred += 1;
                    METRICS
                        .sweep_s3_errors_total
                        .fetch_add(1, Ordering::Relaxed);
                    if self.should_stop(started) {
                        break;
                    }
                    // The host also refuses a delete on lease loss. Confirm
                    // the worker can continue before attempting another key.
                    self.db.verify_worker().await?;
                }
            }
        }
        if deferred > 0 {
            return Err(format!("blob GC deferred {deferred} staging keys"));
        }
        Ok(swept)
    }

    pub async fn claim_purging(
        &self,
        sha: &str,
        grace_minutes: i32,
        cooldown_minutes: i32,
        worm_days: i32,
    ) -> Result<String, String> {
        self.db
            .claim_purging(sha, grace_minutes, cooldown_minutes, worm_days)
            .await
    }

    pub async fn purge_one(&self, sha: &str, worm_days: i32) -> Result<PurgeOutcome, String> {
        let res = self.db.purge_one(self.deletion(sha), worm_days).await;
        match &res {
            Ok(PurgeOutcome::Purged) => {
                METRICS.sweep_purged_total.fetch_add(1, Ordering::Relaxed);
            }
            Ok(PurgeOutcome::AbortedReactivated) => {
                METRICS
                    .sweep_aborted_reactivated_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            Ok(PurgeOutcome::WormLocked403) => {
                METRICS
                    .sweep_worm_lock_403_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                METRICS
                    .sweep_s3_errors_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use super::MarkResult;

    #[test]
    fn unreadable_gc_mode_cannot_fall_back_to_database_mode() {
        use super::{parse_env_mode, GcMode};
        use std::env::VarError::{NotPresent, NotUnicode};

        assert!(parse_env_mode(Err(NotUnicode("invalid".into()))).is_err());
        assert_eq!(parse_env_mode(Err(NotPresent)), Ok(None));
        assert_eq!(parse_env_mode(Ok(String::new())), Ok(None));
        assert_eq!(parse_env_mode(Ok("off".into())), Ok(Some(GcMode::Off)));
    }

    #[test]
    fn mark_requires_both_transition_counts_without_reference_counts() -> serde_json::Result<()> {
        let result = serde_json::from_str::<MarkResult>(
            r#"{"marked_eligible":3,"reactivated":2,"effective_grace_minutes":1440}"#,
        )?;
        assert_eq!(result.marked_eligible, 3);
        assert_eq!(result.reactivated, 2);

        for invalid in [
            r#"{"ref_count":0}"#,
            r#"{"marked_eligible":3,"ref_count":0}"#,
            r#"{"reactivated":2,"ref_count":0}"#,
            r#"{"marked_eligible":-1,"reactivated":2}"#,
        ] {
            let decoded = serde_json::from_str::<MarkResult>(invalid);
            assert!(decoded.is_err(), "{invalid}");
        }
        Ok(())
    }
}
