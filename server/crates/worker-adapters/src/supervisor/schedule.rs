//! Distributed `SKIP LOCKED` periodic schedule runner (Wave 2.2, #549).
//!
//! Replaces session-level advisory locks (`CronScheduler`) with `public.worker_schedules`
//! leases, `clock_timestamp()` UTC due calculation, fenced heartbeats (`lease_secs / 3`),
//! bounded worker transactions with in-tx schedule
//! lock verification + atomic `worker_schedule_complete`, and `<1s` graceful shutdown
//! lease release.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use jiff::{SignedDuration, Timestamp};
use setjoin_contracts::command::CommitObservation;
use setjoin_pg::{commit_failure_observation, StatementFailure, Type};
use setjoin_workqueue::{
    ScheduleCredential, ScheduleOutcome, ScheduleRow, ScheduleSpec, ScheduleStore,
};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::cron_catalog::Credential;
use crate::supervisor::TaskCtx;

/// Default lease duration (seconds) for claimed schedule rows.
pub const DEFAULT_LEASE_SECS: i32 = 30;
/// Default max schedules claimed per tick per node.
pub const DEFAULT_CLAIM_LIMIT: i32 = 4;
/// Default scheduler poll interval.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Locks must be bounded below the idle timeout of a delete transaction.
/// Hold the schedule row only across an individual destructive operation.
/// Heartbeats and a successor claim can run between objects.
#[derive(Clone)]
pub(crate) struct ScheduledLease {
    task: &'static str,
    owner: String,
    token: i64,
}

impl ScheduledLease {
    pub(crate) fn new(
        task: &'static str,
        owner: &str,
        row: &setjoin_workqueue::ScheduleRow,
    ) -> Result<Self, String> {
        if row.task_name != task || !row.enabled || row.lease_owner.as_deref() != Some(owner) {
            return Err(format!("{task}: invalid worker schedule claim"));
        }
        Ok(Self {
            task,
            owner: owner.to_owned(),
            token: row.fencing_token,
        })
    }

    pub(crate) async fn check(&self, tx: &mut setjoin_pg::WorkerTx) -> Result<(), String> {
        let rows = tx
            .query(
                "SELECT 1 FROM public.worker_schedules \
             WHERE task_name = $1 AND fencing_token = $2 AND lease_owner = $3 \
               AND enabled AND lease_expires_at > clock_timestamp() FOR SHARE",
                &[
                    (&self.task, Type::TEXT),
                    (&self.token, Type::INT8),
                    (&self.owner, Type::TEXT),
                ],
            )
            .await
            .map_err(|err| err.message)?;
        if rows.is_empty() {
            return Err(format!("{}: worker schedule lease lost", self.task));
        }
        Ok(())
    }
}

/// Whether to complete the current schedule or leave it due for handover.
pub enum CallbackOutcome {
    Completed,
    Release,
}

/// Async callback for custom Rust periodic tasks supervised via `worker_schedules`.
pub type ScheduleCallback = Arc<
    dyn Fn(
            TaskCtx,
            ScheduleRow,
            CancellationToken,
        ) -> Pin<Box<dyn Future<Output = Result<CallbackOutcome, String>> + Send>>
        + Send
        + Sync,
>;

/// Execution handler for a registered periodic task.
#[derive(Clone)]
pub enum ScheduleHandler {
    /// Fixed SQL statement from `cron_catalog::CATALOG` executed inside
    /// a bounded transaction with in-tx fencing and
    /// atomic `worker_schedule_complete` (for worker-credential tasks).
    Sql {
        sql: &'static str,
        credential: ScheduleCredential,
    },
    /// Custom Rust callback. `safe_to_release` controls whether an aborted
    /// in-flight run should release its schedule lease immediately on SIGTERM.
    Callback {
        handler: ScheduleCallback,
        safe_to_release: bool,
    },
}

/// Complete task registration entry for [`ScheduleRunner`].
#[derive(Clone)]
pub struct ScheduledTask {
    pub spec: ScheduleSpec,
    pub handler: ScheduleHandler,
}

/// Configuration for [`ScheduleRunner`].
#[derive(Clone, Debug)]
pub struct ScheduleRunnerConfig {
    pub lease_secs: i32,
    pub claim_limit: i32,
    pub poll_interval: Duration,
    pub schedule_tz: String,
    pub max_concurrent: usize,
}

impl Default for ScheduleRunnerConfig {
    fn default() -> Self {
        Self {
            lease_secs: DEFAULT_LEASE_SECS,
            claim_limit: DEFAULT_CLAIM_LIMIT,
            poll_interval: DEFAULT_POLL_INTERVAL,
            schedule_tz: "UTC".to_owned(),
            max_concurrent: 8,
        }
    }
}

/// Build a supervised [`ScheduledTask`] for any `cron_catalog` task name,
/// preserving batched multi-transaction loop semantics for
/// `prune-rust-operation-receipts` (#473) and bounded `WorkerPool` SQL
/// execution for all other catalog tasks.
pub fn scheduled_task_for_cron(name: &str, schedule_tz: &str) -> Result<ScheduledTask, String> {
    let Some((spec_str, timeout_secs)) = crate::workers::cron_task_spec(name) else {
        return Err(format!("cron:{name} has no Rust implementation yet"));
    };
    let Some(&(_, sql, credential)) = crate::cron_catalog::CATALOG
        .iter()
        .find(|(task, ..)| *task == name)
    else {
        return Err(format!("cron:{name} has no Rust implementation yet"));
    };
    let cred = match credential {
        Credential::Worker => ScheduleCredential::Worker,
        Credential::Owner => ScheduleCredential::Owner,
    };
    let handler = if name == crate::cron_catalog::PRUNE_RECEIPTS_TASK {
        let callback: ScheduleCallback = Arc::new(|task_ctx, row, cancel| {
            Box::pin(async move {
                crate::cron_catalog::drain_rust_operation_receipts_pool(
                    &task_ctx.pool,
                    &row,
                    crate::cron_catalog::PRUNE_RECEIPTS_BATCH_SIZE,
                    crate::cron_catalog::PRUNE_RECEIPTS_MAX_BATCHES,
                    crate::cron_catalog::PRUNE_RECEIPTS_BUDGET,
                    &cancel,
                )
                .await
                .map(|deleted| match deleted {
                    Some(_) => CallbackOutcome::Completed,
                    None => CallbackOutcome::Release,
                })
            })
        });
        ScheduleHandler::Callback {
            handler: callback,
            safe_to_release: true,
        }
    } else {
        ScheduleHandler::Sql {
            sql,
            credential: cred,
        }
    };
    Ok(ScheduledTask {
        spec: ScheduleSpec {
            task_name: name.to_owned(),
            schedule_spec: spec_str,
            timeout_secs: timeout_secs.clamp(1, 600) as i32,
            schedule_tz: schedule_tz.to_owned(),
            credential: cred,
        },
        handler,
    })
}

/// Supervised `chat-unfurl-reap` schedule hook running over [`WorkerPool`].
pub fn chat_unfurl_reap_scheduled_task(schedule_tz: &str) -> ScheduledTask {
    ScheduledTask {
        spec: ScheduleSpec {
            task_name: "chat-unfurl-reap".to_owned(),
            schedule_spec: "@every 1h".to_owned(),
            timeout_secs: 60,
            schedule_tz: schedule_tz.to_owned(),
            credential: ScheduleCredential::Worker,
        },
        handler: ScheduleHandler::Sql {
            sql: crate::chat_workers::REAP_EXPIRED_SQL,
            credential: ScheduleCredential::Worker,
        },
    }
}

/// Build the full 31-task cron catalog for [`ScheduleRunner`] (excluding
/// `dispatch-scheduled-actions`, which runs via the Wave 2.1 `WorkQueue` promoter).
pub fn catalog_tasks(schedule_tz: &str) -> Vec<ScheduledTask> {
    crate::cron_catalog::supervised_tasks()
        .into_iter()
        .filter_map(|(name, _, _)| scheduled_task_for_cron(name, schedule_tz).ok())
        .collect()
}

/// Additional maintenance for scope revocation, chat changes and rule attribution.
pub fn wave2_maintenance_tasks(schedule_tz: &str) -> Vec<ScheduledTask> {
    vec![
        ScheduledTask {
            spec: ScheduleSpec {
                task_name: "prune-rule-applications".to_owned(),
                schedule_spec: "@every 1m".to_owned(),
                timeout_secs: 30,
                schedule_tz: schedule_tz.to_owned(),
                credential: ScheduleCredential::Worker,
            },
            handler: ScheduleHandler::Sql {
                sql: "SELECT public.prune_rule_applications(5000)",
                credential: ScheduleCredential::Worker,
            },
        },
        ScheduledTask {
            spec: ScheduleSpec {
                task_name: "prune-scope-revocations".to_owned(),
                schedule_spec: "35 4 * * *".to_owned(),
                timeout_secs: 60,
                schedule_tz: schedule_tz.to_owned(),
                credential: ScheduleCredential::Worker,
            },
            handler: ScheduleHandler::Sql {
                sql: "SELECT public.prune_scope_revocations(90)",
                credential: ScheduleCredential::Worker,
            },
        },
        ScheduledTask {
            spec: ScheduleSpec {
                task_name: "prune-chat-changes".to_owned(),
                schedule_spec: "40 4 * * *".to_owned(),
                timeout_secs: 60,
                schedule_tz: schedule_tz.to_owned(),
                credential: ScheduleCredential::Worker,
            },
            handler: ScheduleHandler::Sql {
                sql: "SELECT public.prune_chat_changes(30, COALESCE((SELECT (value #>> '{}')::int FROM public.system_config WHERE key = 'offline_journal_high_water'), 50000))",
                credential: ScheduleCredential::Worker,
            },
        },
    ]
}

/// Native Agent Access confirmation expiry and 30-day retention sweep (`#724`).
/// Expires stale `pending` rows past `expires_at` and deletes terminal/expired
/// rows older than 30 days while retaining append-only `agent_audit_log`.
pub fn agent_maintenance_tasks(schedule_tz: &str) -> Vec<ScheduledTask> {
    vec![ScheduledTask {
        spec: ScheduleSpec {
            task_name: "expire-agent-pending-actions".to_owned(),
            schedule_spec: "@every 60s".to_owned(),
            timeout_secs: 30,
            schedule_tz: schedule_tz.to_owned(),
            credential: ScheduleCredential::Worker,
        },
        handler: ScheduleHandler::Sql {
            sql: "SELECT public.expire_and_purge_agent_pending_actions()",
            credential: ScheduleCredential::Worker,
        },
    }]
}

/// Parse a schedule spec (`@every <N>s|m|h` or 5-field UTC cron `m h dom mon dow`)
/// and compute the next strictly-future UTC instant after `now_utc`.
pub fn next_due_utc(spec: &str, now_utc: Timestamp) -> Result<Timestamp, String> {
    let trimmed = spec.trim();
    if let Some(rest) = trimmed.strip_prefix("@every ") {
        let rest = rest.trim();
        let secs = if let Some(s) = rest.strip_suffix('s') {
            s.trim()
                .parse::<i64>()
                .map_err(|_| format!("invalid @every seconds in {spec:?}"))?
        } else if let Some(m) = rest.strip_suffix('m') {
            m.trim()
                .parse::<i64>()
                .map_err(|_| format!("invalid @every minutes in {spec:?}"))?
                .checked_mul(60)
                .ok_or_else(|| format!("@every overflow in {spec:?}"))?
        } else if let Some(h) = rest.strip_suffix('h') {
            h.trim()
                .parse::<i64>()
                .map_err(|_| format!("invalid @every hours in {spec:?}"))?
                .checked_mul(3600)
                .ok_or_else(|| format!("@every overflow in {spec:?}"))?
        } else {
            return Err(format!("unsupported @every unit in {spec:?}"));
        };
        if secs <= 0 {
            return Err(format!("@every duration must be positive in {spec:?}"));
        }
        return now_utc
            .checked_add(SignedDuration::from_secs(secs))
            .map_err(|_| format!("@every timestamp overflow in {spec:?}"));
    }

    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() != 5 {
        return Err(format!("invalid 5-field cron spec {spec:?}"));
    }
    let parse_field = |raw: &str, min: u32, max: u32| -> Result<Option<u32>, String> {
        if raw == "*" {
            return Ok(None);
        }
        let val = raw
            .parse::<u32>()
            .map_err(|_| format!("invalid cron field {raw:?} in {spec:?}"))?;
        if val < min || val > max {
            return Err(format!("cron field {raw:?} out of range {min}..={max}"));
        }
        Ok(Some(val))
    };
    let fields = [
        parse_field(parts[0], 0, 59)?,
        parse_field(parts[1], 0, 23)?,
        parse_field(parts[2], 1, 31)?,
        parse_field(parts[3], 1, 12)?,
        parse_field(parts[4], 0, 6)?,
    ];

    // Advance to the next whole minute strictly after `now_utc`.
    let z = now_utc.to_zoned(jiff::tz::TimeZone::UTC);
    let base_dt = z
        .datetime()
        .with()
        .second(0)
        .subsec_nanosecond(0)
        .build()
        .unwrap_or_else(|_| z.datetime());
    let base = jiff::tz::Offset::UTC
        .to_timestamp(base_dt)
        .unwrap_or(now_utc);
    let mut candidate = base;
    // Bounded search (up to 366 days of minutes = 527,040 steps).
    for _ in 0..(366 * 24 * 60) {
        candidate = candidate
            .checked_add(SignedDuration::from_secs(60))
            .map_err(|_| format!("cron timestamp overflow in {spec:?}"))?;
        let dt = candidate.to_zoned(jiff::tz::TimeZone::UTC);
        let values = [
            u32::from(dt.minute() as u8),
            u32::from(dt.hour() as u8),
            u32::from(dt.day() as u8),
            u32::from(dt.month() as u8),
            u32::from(dt.weekday().to_sunday_zero_offset() as u8),
        ];
        if fields
            .iter()
            .zip(values)
            .all(|(f, v)| f.is_none_or(|n| n == v))
        {
            return Ok(candidate);
        }
    }
    Err(format!(
        "cron spec {spec:?} has no matching slot within 366 days"
    ))
}

/// Distributed `SKIP LOCKED` periodic task runner.
pub struct ScheduleRunner {
    tasks: HashMap<String, ScheduledTask>,
    config: ScheduleRunnerConfig,
}

impl ScheduleRunner {
    pub fn new(tasks: Vec<ScheduledTask>, config: ScheduleRunnerConfig) -> Self {
        let map = tasks
            .into_iter()
            .map(|t| (t.spec.task_name.clone(), t))
            .collect();
        Self { tasks: map, config }
    }

    /// Register all configured tasks in `public.worker_schedules` (fail-closed
    /// on cross-node `schedule_tz` drift).
    pub async fn register_all(&self, store: &ScheduleStore) -> Result<(), String> {
        let mut names: Vec<&String> = self.tasks.keys().collect();
        names.sort();
        for name in names {
            if let Some(task) = self.tasks.get(name) {
                store
                    .register(&task.spec)
                    .await
                    .map_err(|e| format!("register schedule {name}: {e}"))?;
            }
        }
        Ok(())
    }

    /// Claimable task names for this node (skips `Owner`-credential tasks when
    /// `owner_pool` is absent on worker-only nodes).
    pub fn claimable_names(&self, has_owner_pool: bool) -> Vec<String> {
        let mut names: Vec<String> = self
            .tasks
            .values()
            .filter(|t| has_owner_pool || t.spec.credential != ScheduleCredential::Owner)
            .map(|t| t.spec.task_name.clone())
            .collect();
        names.sort();
        names
    }

    /// Execute one claim-and-run cycle (returns count of claimed tasks).
    pub async fn tick_once(&self, ctx: &TaskCtx) -> Result<usize, String> {
        if ctx.cancel.is_cancelled() {
            return Ok(0);
        }
        let names = self.claimable_names(ctx.owner_pool.is_some());
        if names.is_empty() {
            return Ok(0);
        }
        let claimed = ctx
            .schedule_store
            .claim(
                &names,
                &ctx.node_id,
                self.config.lease_secs,
                self.config.claim_limit,
            )
            .await
            .map_err(|e| format!("worker_schedule_claim failed: {e}"))?;
        let count = claimed.len();
        let mut set = JoinSet::new();
        for row in claimed {
            if let Some(task) = self.tasks.get(&row.task_name).cloned() {
                let ctx_clone = ctx.clone();
                let lease_secs = self.config.lease_secs;
                set.spawn(run_claimed_task(ctx_clone, task, row, lease_secs));
            }
        }
        finish_tick(set, count).await
    }

    /// Run continuously until `ctx.cancel` fires, draining in-flight tasks cleanly
    /// within the supervisor shutdown window.
    pub async fn run(self, ctx: TaskCtx) -> Result<(), String> {
        self.register_all(&ctx.schedule_store).await?;
        let names = self.claimable_names(ctx.owner_pool.is_some());
        if names.is_empty() {
            ctx.cancel.cancelled().await;
            return Ok(());
        }

        let mut in_flight = JoinSet::new();
        let mut result = Ok(());
        let mut ticker = tokio::time::interval(self.config.poll_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            while let Some(res) = in_flight.try_join_next() {
                record_schedule_exit(res, &mut result, RunMode::Continuous);
            }
            tokio::select! {
                biased;
                _ = ctx.cancel.cancelled() => break,
                Some(res) = in_flight.join_next(), if !in_flight.is_empty() => {
                    record_schedule_exit(res, &mut result, RunMode::Continuous);
                }
                _ = ticker.tick() => {
                    if ctx.cancel.is_cancelled() {
                        break;
                    }
                    let available = self.config.max_concurrent.saturating_sub(in_flight.len());
                    if available == 0 {
                        continue;
                    }
                    let limit = self.config.claim_limit.min(available as i32).max(1);
                    match ctx
                        .schedule_store
                        .claim(&names, &ctx.node_id, self.config.lease_secs, limit)
                        .await
                    {
                        Ok(rows) => {
                            for row in rows {
                                if let Some(task) = self.tasks.get(&row.task_name).cloned() {
                                    let ctx_clone = ctx.clone();
                                    let lease_secs = self.config.lease_secs;
                                    in_flight.spawn(run_claimed_task(
                                        ctx_clone, task, row, lease_secs,
                                    ));
                                }
                            }
                        }
                        Err(err) => {
                            eprintln!("worker_schedules claim error: {err}");
                        }
                    }
                }
            }
        }

        // Cooperative drain of already-claimed tasks; if supervisor triggers
        // abort_inflight at T0+25s, abort remaining tasks so supervisor's safe
        // lease release can hand them off immediately.
        tokio::select! {
            biased;
            _ = join_schedules(&mut in_flight, &mut result, RunMode::Continuous) => {}
            _ = ctx.abort_inflight.cancelled() => {
                in_flight.abort_all();
                join_schedules(&mut in_flight, &mut result, RunMode::Continuous).await;
            }
        }
        result
    }
}

#[derive(Clone, Copy)]
enum RunMode {
    Once,
    Continuous,
}

async fn finish_tick(
    mut tasks: JoinSet<Result<(), String>>,
    claimed: usize,
) -> Result<usize, String> {
    let mut result = Ok(());
    join_schedules(&mut tasks, &mut result, RunMode::Once).await;
    result.map(|()| claimed)
}

async fn join_schedules(
    tasks: &mut JoinSet<Result<(), String>>,
    result: &mut Result<(), String>,
    mode: RunMode,
) {
    while let Some(joined) = tasks.join_next().await {
        record_schedule_exit(joined, result, mode);
    }
}

fn record_schedule_exit(
    joined: Result<Result<(), String>, tokio::task::JoinError>,
    result: &mut Result<(), String>,
    mode: RunMode,
) {
    match joined {
        Ok(Err(error)) => {
            eprintln!("worker_schedules: {error}");
            if matches!(mode, RunMode::Once) && result.is_ok() {
                *result = Err(error);
            }
        }
        Err(error) if error.is_panic() => {
            eprintln!("worker_schedules task {} failed to join", error.id());
            *result = Err("scheduled task failed to join".into());
        }
        _ => {}
    }
}

#[derive(Clone, Default)]
struct LeaseCancellation {
    token: CancellationToken,
    committing: Arc<AtomicBool>,
}

impl LeaseCancellation {
    fn lease_lost(&self) {
        if !self.committing.load(Ordering::SeqCst) {
            self.token.cancel();
        }
    }

    async fn commit(
        &self,
        commit: impl Future<Output = Result<(), StatementFailure>>,
    ) -> Result<(), StatementFailure> {
        // complete_tx holds the row lock. A heartbeat can observe the cleared
        // lease before the client receives the COMMIT acknowledgement.
        self.committing.store(true, Ordering::SeqCst);
        let result = commit.await;
        if result.as_ref().is_err_and(|err| {
            commit_failure_observation(err.sqlstate.as_deref()) == CommitObservation::RolledBack
        }) {
            self.committing.store(false, Ordering::SeqCst);
        }
        result
    }
}

struct HeartbeatGuard {
    stop: CancellationToken,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl HeartbeatGuard {
    fn spawn(
        store: ScheduleStore,
        name: String,
        token: i64,
        owner: String,
        lease_secs: i32,
        cancellation: LeaseCancellation,
        abort_inflight: CancellationToken,
    ) -> Self {
        let hb_interval = Duration::from_millis(((lease_secs.max(1) as u64) * 1000 / 3).max(100));
        let stop = CancellationToken::new();
        let hb_stop = stop.clone();
        let handle = tokio::spawn(async move {
            let mut interval = tokio::time::interval(hb_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            interval.tick().await;
            loop {
                tokio::select! {
                    biased;
                    _ = hb_stop.cancelled() => return,
                    _ = abort_inflight.cancelled() => return,
                    _ = interval.tick() => {
                        match store.heartbeat(&name, token, &owner, lease_secs).await {
                            Ok(true) => {}
                            Ok(false) => {
                                cancellation.lease_lost();
                                if cancellation.token.is_cancelled() {
                                    return;
                                }
                            }
                            Err(err) => {
                                eprintln!("worker_schedules heartbeat error task={name}: {err}");
                            }
                        }
                    }
                }
            }
        });
        Self {
            stop,
            handle: Some(handle),
        }
    }

    async fn stop(mut self) {
        self.stop.cancel();
        if let Some(handle) = self.handle.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for HeartbeatGuard {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

enum AtomicSqlOutcome {
    Completed,
    LeaseLost,
    AdvisoryBusy,
}

async fn run_claimed_task(
    ctx: TaskCtx,
    task: ScheduledTask,
    row: ScheduleRow,
    lease_secs: i32,
) -> Result<(), String> {
    let started = Instant::now();
    let timeout = Duration::from_secs(row.timeout_secs.clamp(1, 600) as u64);
    let cancellation = LeaseCancellation::default();
    let local_cancel = &cancellation.token;

    // Track safe-to-release schedule lease for SQL tasks and safe callbacks.
    let safe_release = match &task.handler {
        ScheduleHandler::Sql { .. } => true,
        ScheduleHandler::Callback {
            safe_to_release, ..
        } => *safe_to_release,
    };
    let lease_guard = safe_release.then(|| {
        ctx.safe_leases
            .track_schedule(row.task_name.clone(), row.fencing_token)
    });

    // Spawn heartbeat loop every lease_secs / 3 (minimum 100ms for short test leases),
    // wrapped in a Drop guard so aborting this task never leaks an orphan heartbeat.
    let hb_guard = HeartbeatGuard::spawn(
        ctx.schedule_store.clone(),
        row.task_name.clone(),
        row.fencing_token,
        ctx.node_id.clone(),
        lease_secs,
        cancellation.clone(),
        ctx.abort_inflight.clone(),
    );

    let finish_via_complete = match &task.handler {
        ScheduleHandler::Sql {
            sql,
            credential: ScheduleCredential::Worker,
        } => {
            // Execute worker-credential SQL statement inside bounded WorkerTx
            // with non-blocking lease check, Release N advisory lock, and
            // atomic fenced completion at tx end (never holding FOR UPDATE
            // across long SQL so heartbeats renew freely!).
            let worker_sql = run_worker_sql_atomic(&ctx, &row, sql, started, &cancellation);
            let exec_res = tokio::select! {
                biased;
                _ = local_cancel.cancelled() => Ok(AtomicSqlOutcome::LeaseLost),
                _ = ctx.abort_inflight.cancelled() => {
                    hb_guard.stop().await;
                    // Keep lease_guard armed for supervisor shutdown release.
                    return Ok(());
                }
                res = tokio::time::timeout(timeout, worker_sql) => {
                    match res {
                        Ok(Ok(outcome)) => Ok(outcome),
                        Ok(Err(msg)) => Err((ScheduleOutcome::Error, msg)),
                        Err(_) => Err((ScheduleOutcome::Timeout, format!("timed out after {}s", row.timeout_secs))),
                    }
                }
            };
            match exec_res {
                Ok(AtomicSqlOutcome::Completed) | Ok(AtomicSqlOutcome::LeaseLost) => {
                    hb_guard.stop().await;
                    if let Some(guard) = lease_guard {
                        guard.disarm();
                    }
                    return Ok(());
                }
                Ok(AtomicSqlOutcome::AdvisoryBusy) => None,
                Err(pair) => Some(pair),
            }
        }
        ScheduleHandler::Sql {
            sql,
            credential: ScheduleCredential::Owner,
        } => {
            let Some(owner_pool) = &ctx.owner_pool else {
                hb_guard.stop().await;
                let released = ctx
                    .schedule_store
                    .release(&row.task_name, row.fencing_token, &ctx.node_id)
                    .await;
                if let Some(guard) = lease_guard {
                    guard.disarm();
                }
                return released
                    .map(|_| ())
                    .map_err(|_| format!("release schedule {} failed", row.task_name));
            };
            let exec_res = tokio::select! {
                biased;
                _ = local_cancel.cancelled() => Ok(AtomicSqlOutcome::LeaseLost),
                _ = ctx.abort_inflight.cancelled() => {
                    hb_guard.stop().await;
                    return Ok(());
                }
                res = tokio::time::timeout(timeout, async {
                    let mut tx = owner_pool
                        .begin_read_write_bounded(timeout)
                        .await
                        .map_err(|e| e.message)?;
                    let adv = match tx
                        .query(
                            "SELECT pg_catalog.pg_try_advisory_xact_lock(\
                                 pg_catalog.hashtextextended('cron-task:' || $1, 0)\
                             )",
                            &[(&row.task_name, Type::TEXT)],
                        )
                        .await
                    {
                        Ok(rows) => rows
                            .first()
                            .and_then(|r| r.try_get::<_, bool>(0).ok())
                            .unwrap_or(false),
                        Err(err) => {
                            let _ = tx.rollback().await;
                            return Err(err.message);
                        }
                    };
                    if !adv {
                        let _ = tx.rollback().await;
                        return Ok(AtomicSqlOutcome::AdvisoryBusy);
                    }
                    // Verify schedule lease is still fenced to this node BEFORE executing DDL.
                    match ctx
                        .schedule_store
                        .heartbeat(&row.task_name, row.fencing_token, &ctx.node_id, lease_secs)
                        .await
                    {
                        Ok(true) => {}
                        Ok(false) => {
                            let _ = tx.rollback().await;
                            return Ok(AtomicSqlOutcome::LeaseLost);
                        }
                        Err(err) => {
                            let _ = tx.rollback().await;
                            return Err(err.to_string());
                        }
                    }
                    if let Err(err) = tx.execute(sql, &[]).await {
                        let _ = tx.rollback().await;
                        return Err(err.message);
                    }
                    // Re-verify schedule lease is still fenced to this node BEFORE committing DDL.
                    match ctx
                        .schedule_store
                        .heartbeat(&row.task_name, row.fencing_token, &ctx.node_id, lease_secs)
                        .await
                    {
                        Ok(true) => {}
                        Ok(false) => {
                            let _ = tx.rollback().await;
                            return Ok(AtomicSqlOutcome::LeaseLost);
                        }
                        Err(err) => {
                            let _ = tx.rollback().await;
                            return Err(err.to_string());
                        }
                    }
                    tx.commit().await.map_err(|e| e.message)?;
                    Ok(AtomicSqlOutcome::Completed)
                }) => {
                    match res {
                        Ok(Ok(outcome)) => Ok(outcome),
                        Ok(Err(msg)) => Err((ScheduleOutcome::Error, msg)),
                        Err(_) => Err((ScheduleOutcome::Timeout, format!("timed out after {}s", row.timeout_secs))),
                    }
                }
            };
            match exec_res {
                Ok(AtomicSqlOutcome::Completed) => Some((ScheduleOutcome::Ok, String::new())),
                Ok(AtomicSqlOutcome::LeaseLost) => {
                    hb_guard.stop().await;
                    if let Some(guard) = lease_guard {
                        guard.disarm();
                    }
                    return Ok(());
                }
                Ok(AtomicSqlOutcome::AdvisoryBusy) => None,
                Err(pair) => Some(pair),
            }
        }
        ScheduleHandler::Callback { handler, .. } => {
            let fut = handler(ctx.clone(), row.clone(), local_cancel.clone());
            let exec_res = tokio::select! {
                biased;
                _ = local_cancel.cancelled() => Err((ScheduleOutcome::Cancelled, "lease lost during execution".to_owned())),
                _ = ctx.abort_inflight.cancelled() => {
                    hb_guard.stop().await;
                    return Ok(());
                }
                res = tokio::time::timeout(timeout, fut) => {
                    match res {
                        Ok(Ok(outcome)) => Ok(outcome),
                        Ok(Err(msg)) => Err((ScheduleOutcome::Error, msg)),
                        Err(_) => Err((ScheduleOutcome::Timeout, format!("timed out after {}s", row.timeout_secs))),
                    }
                }
            };
            match exec_res {
                Ok(CallbackOutcome::Completed) => Some((ScheduleOutcome::Ok, String::new())),
                Ok(CallbackOutcome::Release) => None,
                Err(pair) => Some(pair),
            }
        }
    };

    hb_guard.stop().await;

    let result = match finish_via_complete {
        _ if local_cancel.is_cancelled() => Ok(()),
        None => ctx
            .schedule_store
            .release(&row.task_name, row.fencing_token, &ctx.node_id)
            .await
            .map(|_| ())
            .map_err(|_| format!("release schedule {} failed", row.task_name)),
        // A missing commit reply or timeout after complete_tx is not evidence
        // of a handover. Leave the fenced row for reconciliation or expiry.
        _ if cancellation.committing.load(Ordering::SeqCst) => {
            Err(format!("schedule {} commit unconfirmed", row.task_name))
        }
        Some((outcome, err_msg)) => {
            let duration_ms = started.elapsed().as_millis().min(i32::MAX as u128) as i32;
            let next_due = compute_next_due_rfc3339(&ctx.schedule_store, &row.schedule_spec).await;
            let err_opt = (!err_msg.is_empty()).then_some(err_msg.as_str());
            let failed = !matches!(outcome, ScheduleOutcome::Ok);
            let completed = ctx
                .schedule_store
                .complete(
                    &row.task_name,
                    row.fencing_token,
                    &ctx.node_id,
                    outcome,
                    duration_ms,
                    err_opt,
                    &next_due,
                )
                .await;
            completion_result(&row.task_name, failed, completed)
        }
    };
    if let Some(guard) = lease_guard {
        guard.disarm();
    }
    result
}

fn completion_result<E>(
    name: &str,
    failed: bool,
    completed: Result<bool, E>,
) -> Result<(), String> {
    match completed {
        Err(_) => Err(format!("complete schedule {name} failed")),
        Ok(false) => Ok(()),
        Ok(true) if failed => Err(format!("scheduled task {name} failed")),
        Ok(true) => Ok(()),
    }
}

async fn run_worker_sql_atomic(
    ctx: &TaskCtx,
    row: &ScheduleRow,
    sql: &str,
    started: Instant,
    cancellation: &LeaseCancellation,
) -> Result<AtomicSqlOutcome, String> {
    let purge = row.task_name == "chat-purge-expired";
    // Every attempt rechecks the lease, takes the transaction advisory lock,
    // executes the reducer and fences completion under the original timeout.
    let attempt = || run_worker_sql_attempt(ctx, row, sql, started, purge, cancellation);
    let result = if purge {
        crate::retry_cleanup(attempt).await
    } else {
        attempt().await
    };
    result.map_err(|e| e.message)
}

async fn run_worker_sql_attempt(
    ctx: &TaskCtx,
    row: &ScheduleRow,
    sql: &str,
    started: Instant,
    purge: bool,
    cancellation: &LeaseCancellation,
) -> Result<AtomicSqlOutcome, setjoin_pg::StatementFailure> {
    let timeout = Duration::from_secs(row.timeout_secs.clamp(1, 600) as u64);
    let mut tx = if purge {
        ctx.pool.begin_read_committed_write_bounded(timeout).await?
    } else {
        ctx.pool.begin_read_write_bounded(timeout).await?
    };

    // Non-locking fail-fast lease check: does NOT take FOR UPDATE on
    // `worker_schedules` so concurrent heartbeats update `lease_expires_at`
    // freely during long-running SQL; fenced atomicity is enforced by
    // `ScheduleStore::complete_tx` at transaction end.
    let verified = match tx
        .query(
            "SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') \
             FROM public.worker_schedules \
             WHERE task_name = $1 AND fencing_token = $2 AND lease_owner = $3",
            &[
                (&row.task_name, Type::TEXT),
                (&row.fencing_token, Type::INT8),
                (&ctx.node_id, Type::TEXT),
            ],
        )
        .await
    {
        Ok(rows) => rows,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err);
        }
    };
    let Some(vrow) = verified.first() else {
        let _ = tx.rollback().await;
        return Ok(AtomicSqlOutcome::LeaseLost);
    };
    let db_now_str: String = vrow.try_get(0).unwrap_or_default();

    // Release N mixed-version compatibility: hold the legacy per-task advisory
    // xact lock for the duration of SQL execution so an older replica cannot
    // overlap with this worker run.
    let adv_ok = match tx
        .query(
            "SELECT pg_catalog.pg_try_advisory_xact_lock(\
                 pg_catalog.hashtextextended('cron-task:' || $1, 0)\
             )",
            &[(&row.task_name, Type::TEXT)],
        )
        .await
    {
        Ok(rows) => rows
            .first()
            .and_then(|r| r.try_get::<_, bool>(0).ok())
            .unwrap_or(false),
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err);
        }
    };
    if !adv_ok {
        let _ = tx.rollback().await;
        return Ok(AtomicSqlOutcome::AdvisoryBusy);
    }

    if let Err(err) = tx.execute(sql, &[]).await {
        let _ = tx.rollback().await;
        return Err(err);
    }

    let now_utc = db_now_str
        .parse::<Timestamp>()
        .unwrap_or_else(|_| Timestamp::now());
    let next_due = next_due_or_retry(&row.schedule_spec, now_utc).to_string();
    let duration_ms = started.elapsed().as_millis().min(i32::MAX as u128) as i32;

    let completed = match ScheduleStore::complete_tx(
        &mut tx,
        &row.task_name,
        row.fencing_token,
        &ctx.node_id,
        ScheduleOutcome::Ok,
        duration_ms,
        None,
        &next_due,
    )
    .await
    {
        Ok(ok) => ok,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err);
        }
    };

    if completed {
        cancellation.commit(tx.commit()).await?;
        Ok(AtomicSqlOutcome::Completed)
    } else {
        let _ = tx.rollback().await;
        Ok(AtomicSqlOutcome::LeaseLost)
    }
}

async fn compute_next_due_rfc3339(store: &ScheduleStore, spec: &str) -> String {
    let now_utc = store
        .db_now_utc()
        .await
        .ok()
        .and_then(|s| s.parse::<Timestamp>().ok())
        .unwrap_or_else(Timestamp::now);
    next_due_or_retry(spec, now_utc).to_string()
}

fn next_due_or_retry(spec: &str, now_utc: Timestamp) -> Timestamp {
    next_due_utc(spec, now_utc).unwrap_or_else(|_| {
        now_utc
            .checked_add(SignedDuration::from_secs(60))
            .unwrap_or(Timestamp::MAX)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn post_commit_heartbeat_cannot_cancel_worker_completion() {
        let cancellation = LeaseCancellation::default();
        let heartbeat = cancellation.clone();
        let commit = cancellation.commit(async move {
            heartbeat.lease_lost();
            tokio::task::yield_now().await;
            Ok(())
        });
        let result = tokio::select! {
            biased;
            _ = cancellation.token.cancelled() => false,
            result = commit => result.is_ok(),
        };
        assert!(result);
        cancellation.lease_lost();
        assert!(!cancellation.token.is_cancelled());
    }

    #[tokio::test]
    async fn lease_loss_cancels_before_commit_and_after_a_retryable_abort() {
        let first = LeaseCancellation::default();
        first.lease_lost();
        assert!(first.token.is_cancelled());

        let retry = LeaseCancellation::default();
        let abort = StatementFailure {
            sqlstate: Some("40001".into()),
            message: String::new(),
            hint: None,
        };
        assert!(retry.commit(std::future::ready(Err(abort))).await.is_err());
        retry.lease_lost();
        assert!(retry.token.is_cancelled());
    }

    #[tokio::test]
    async fn missing_commit_reply_is_not_a_lease_handover() {
        let cancellation = LeaseCancellation::default();
        let lost_reply = StatementFailure {
            sqlstate: None,
            message: String::new(),
            hint: None,
        };
        let result = cancellation
            .commit(std::future::ready(Err(lost_reply)))
            .await;
        cancellation.lease_lost();
        assert!(result.is_err());
        assert!(!cancellation.token.is_cancelled());
    }

    #[tokio::test]
    async fn tick_counts_lost_fences_and_only_continuous_tolerates_task_errors() {
        let mut tasks = JoinSet::new();
        tasks.spawn(async { completion_result("lost", false, Ok::<_, ()>(false)) });
        tasks.spawn(async { completion_result("done", false, Ok::<_, ()>(true)) });
        assert_eq!(finish_tick(tasks, 2).await, Ok(2));

        for failure in [
            completion_result("failed", true, Ok::<_, ()>(true)),
            completion_result("unconfirmed", false, Err(())),
        ] {
            assert!(failure.is_err());
            let mut once = Ok(());
            record_schedule_exit(Ok(failure.clone()), &mut once, RunMode::Once);
            assert_eq!(once, failure);
            let mut continuous = Ok(());
            record_schedule_exit(Ok(failure), &mut continuous, RunMode::Continuous);
            assert_eq!(continuous, Ok(()));
        }
    }

    #[tokio::test]
    async fn schedule_join_reports_panics_and_drains_siblings() {
        let mut tasks = JoinSet::<Result<(), String>>::new();
        tasks.spawn(async { panic!("failed schedule") });
        let finished = CancellationToken::new();
        let sibling = finished.clone();
        tasks.spawn(async move {
            tokio::task::yield_now().await;
            sibling.cancel();
            Ok(())
        });
        let mut result = Ok(());
        join_schedules(&mut tasks, &mut result, RunMode::Once).await;
        assert_eq!(result, Err("scheduled task failed to join".into()));
        assert!(finished.is_cancelled());

        tasks.spawn(std::future::pending());
        tasks.abort_all();
        let mut aborted = Ok(());
        join_schedules(&mut tasks, &mut aborted, RunMode::Once).await;
        assert_eq!(aborted, Ok(()));
    }

    fn utc(y: i16, m: i8, d: i8, h: i8, min: i8, s: i8) -> Timestamp {
        jiff::tz::Offset::UTC
            .to_timestamp(jiff::civil::date(y, m, d).at(h, min, s, 0))
            .unwrap()
    }

    #[test]
    fn rejects_unrepresentable_due_times() {
        let now = utc(2026, 10, 25, 2, 0, 0);
        assert!(next_due_utc("@every 9223372036854775807s", now).is_err());
        assert!(next_due_utc("@every 1s", Timestamp::MAX).is_err());
        assert!(next_due_utc("* * * * *", Timestamp::MAX).is_err());
        assert_eq!(
            next_due_or_retry("* * * * *", Timestamp::MAX),
            Timestamp::MAX
        );
        assert_eq!(next_due_or_retry("bad", now), utc(2026, 10, 25, 2, 1, 0));
        let earlier = Timestamp::MAX
            .checked_sub(SignedDuration::from_secs(120))
            .unwrap();
        assert!(next_due_utc("* * * * *", earlier).is_ok());
        assert!(next_due_utc("0 0 1 1 *", earlier).is_err());
    }

    #[test]
    fn parses_every_and_cron_specs_from_catalog() {
        let now = utc(2026, 10, 25, 2, 0, 0);
        assert_eq!(
            next_due_utc("@every 2s", now).unwrap(),
            utc(2026, 10, 25, 2, 0, 2)
        );
        assert_eq!(
            next_due_utc("@every 5m", now).unwrap(),
            utc(2026, 10, 25, 2, 5, 0)
        );
        assert_eq!(
            next_due_utc("5 2 * * *", now).unwrap(),
            utc(2026, 10, 25, 2, 5, 0)
        );
        assert_eq!(
            next_due_utc("0 0 25 * *", now).unwrap(),
            utc(2026, 11, 25, 0, 0, 0)
        );
        let tasks = catalog_tasks("UTC");
        assert_eq!(
            tasks.len(),
            31,
            "all 31 non-dispatch catalog tasks registered"
        );
        let prune_receipts = tasks
            .iter()
            .find(|t| t.spec.task_name == crate::cron_catalog::PRUNE_RECEIPTS_TASK)
            .expect("prune-rust-operation-receipts in catalog_tasks");
        assert!(
            matches!(
                prune_receipts.handler,
                ScheduleHandler::Callback {
                    safe_to_release: true,
                    ..
                }
            ),
            "prune-rust-operation-receipts must use batched Callback handler"
        );
        for task in &tasks {
            assert!(
                next_due_utc(&task.spec.schedule_spec, now).is_ok(),
                "failed to parse schedule for {}: {}",
                task.spec.task_name,
                task.spec.schedule_spec
            );
        }
        // Only create-monthly-partitions requires Credential::Owner.
        let owner_tasks: Vec<&str> = tasks
            .iter()
            .filter(|t| t.spec.credential == ScheduleCredential::Owner)
            .map(|t| t.spec.task_name.as_str())
            .collect();
        assert_eq!(owner_tasks, vec!["create-monthly-partitions"]);

        let wave2 = wave2_maintenance_tasks("UTC");
        let wave2_names: Vec<&str> = wave2.iter().map(|t| t.spec.task_name.as_str()).collect();
        assert_eq!(
            wave2_names,
            vec![
                "prune-rule-applications",
                "prune-scope-revocations",
                "prune-chat-changes"
            ]
        );
        let catalog_names: std::collections::HashSet<&str> =
            tasks.iter().map(|t| t.spec.task_name.as_str()).collect();
        for task in &wave2 {
            assert!(
                !catalog_names.contains(task.spec.task_name.as_str()),
                "wave2_maintenance_tasks must be disjoint from catalog_tasks: {}",
                task.spec.task_name
            );
            assert_eq!(task.spec.credential, ScheduleCredential::Worker);
            assert!(
                next_due_utc(&task.spec.schedule_spec, now).is_ok(),
                "failed to parse schedule for {}: {}",
                task.spec.task_name,
                task.spec.schedule_spec
            );
        }
    }
}
