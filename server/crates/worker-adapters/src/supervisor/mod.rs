//! Unified `WorkerSupervisor` (Wave 2.2, #549).
//!
//! Owns the fail-closed boot `BYPASSRLS` check (before `READY=1`), verified
//! `WorkerPool` + optional `owner_pool` context, distributed `SKIP LOCKED`
//! periodic schedule runner, durable S3 WORM arming & reap-retry consumers,
//! legacy ad-hoc job drain-then-retire consumers, and a single absolute
//! 30-second shutdown deadline with safe-effect lease release.

pub mod legacy;
pub mod rules_retro_worker;
pub mod schedule;
pub mod search_worker;
pub mod worm;

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use setjoin_pg::{ListenHub, WorkerPool};
use setjoin_workqueue::{ScheduleStore, WorkQueue};
use tokio::task::JoinSet;
use tokio::time::{timeout_at, Instant};
use tokio_util::sync::CancellationToken;

/// Default unified graceful shutdown budget for `WorkerSupervisor`.
pub const DEFAULT_SHUTDOWN_DEADLINE: Duration = Duration::from_secs(30);

fn reap_deadlines(now: Instant, hard_deadline: Instant) -> (Instant, Instant) {
    let end = hard_deadline.min(now + Duration::from_secs(2));
    let grace = end.saturating_duration_since(now) / 2;
    ((now + grace).min(end), end)
}

/// Boot configuration for [`WorkerSupervisor::boot`].
#[derive(Clone)]
pub struct SupervisorConfig {
    pub worker_dsn: String,
    pub owner_dsn: Option<String>,
    pub encryption_key: String,
    pub audit_hmac_key: String,
    pub node_id: String,
    pub listen_hub: Option<ListenHub>,
    pub drain_timeout: Duration,
    pub pool_size: usize,
    /// Optional pre-constructed long-lived `WorkerPool` injected by `setjoind`
    /// (`WorkerSupervisor::boot` still runs fail-closed `verify_bypassrls()`).
    pub worker_pool: Option<WorkerPool>,
}

impl SupervisorConfig {
    pub fn new(worker_dsn: impl Into<String>) -> Self {
        let host = std::env::var("HOSTNAME")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "node".to_owned());
        let mut rand_bytes = [0u8; 4];
        let _ = getrandom::getrandom(&mut rand_bytes);
        let suffix: String = rand_bytes.iter().map(|b| format!("{b:02x}")).collect();
        Self {
            worker_dsn: worker_dsn.into(),
            owner_dsn: None,
            encryption_key: String::new(),
            audit_hmac_key: String::new(),
            node_id: format!("{host}-{}-{suffix}", std::process::id()),
            listen_hub: None,
            drain_timeout: DEFAULT_SHUTDOWN_DEADLINE,
            pool_size: 16,
            worker_pool: None,
        }
    }

    pub fn with_worker_pool(mut self, pool: Option<WorkerPool>) -> Self {
        self.worker_pool = pool;
        self
    }

    pub fn with_owner_dsn(mut self, dsn: Option<String>) -> Self {
        self.owner_dsn = dsn.filter(|s| !s.is_empty());
        self
    }

    pub fn with_audit_keys(mut self, encryption_key: String, audit_hmac_key: String) -> Self {
        self.encryption_key = encryption_key;
        self.audit_hmac_key = audit_hmac_key;
        self
    }

    pub fn with_node_id(mut self, node_id: impl Into<String>) -> Self {
        self.node_id = node_id.into();
        self
    }

    pub fn with_listen_hub(mut self, hub: Option<ListenHub>) -> Self {
        self.listen_hub = hub;
        self
    }

    pub fn with_drain_timeout(mut self, timeout: Duration) -> Self {
        self.drain_timeout = timeout;
        self
    }
}

/// Shared registry of active leases whose local execution has known-safe
/// idempotent retry semantics and may be released cleanly if aborted on SIGTERM.
///
/// Ambiguous external-I/O effects (e.g. mid-flight S3 PUTs or remote HTTP
/// webhooks) must NOT register here so their leases expire and reconcile.
#[derive(Clone, Default)]
pub struct SafeLeaseRegistry {
    work_leases: Arc<Mutex<Vec<(i64, i32)>>>,
    schedule_leases: Arc<Mutex<Vec<(String, i64)>>>,
}

impl SafeLeaseRegistry {
    pub fn track_work(&self, id: i64, claim_generation: i32) -> SafeWorkLeaseGuard {
        let mut guard = self
            .work_leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.push((id, claim_generation));
        SafeWorkLeaseGuard {
            registry: self.work_leases.clone(),
            entry: Some((id, claim_generation)),
        }
    }

    pub fn track_schedule(&self, task_name: String, fencing_token: i64) -> SafeScheduleLeaseGuard {
        let mut guard = self
            .schedule_leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.push((task_name.clone(), fencing_token));
        SafeScheduleLeaseGuard {
            registry: self.schedule_leases.clone(),
            entry: Some((task_name, fencing_token)),
        }
    }

    fn take_work_leases(&self) -> Vec<(i64, i32)> {
        let mut guard = self
            .work_leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut *guard)
    }

    fn take_schedule_leases(&self) -> Vec<(String, i64)> {
        let mut guard = self
            .schedule_leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut *guard)
    }
}

/// RAII handle for a tracked safe-to-release `WorkQueue` lease.
///
/// Call [`Self::disarm`] after normal settlement so shutdown does not attempt to
/// release an already-completed item; if the owning task is cancelled or aborted
/// mid-flight, the entry remains registered for [`WorkerSupervisor::shutdown`].
pub struct SafeWorkLeaseGuard {
    registry: Arc<Mutex<Vec<(i64, i32)>>>,
    entry: Option<(i64, i32)>,
}

impl SafeWorkLeaseGuard {
    pub fn disarm(mut self) {
        if let Some(target) = self.entry.take() {
            let mut guard = self
                .registry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(pos) = guard.iter().position(|e| *e == target) {
                guard.swap_remove(pos);
            }
        }
    }
}

/// RAII handle for a tracked safe-to-release `worker_schedules` lease.
pub struct SafeScheduleLeaseGuard {
    registry: Arc<Mutex<Vec<(String, i64)>>>,
    entry: Option<(String, i64)>,
}

impl SafeScheduleLeaseGuard {
    pub fn disarm(mut self) {
        if let Some(target) = self.entry.take() {
            let mut guard = self
                .registry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(pos) = guard.iter().position(|e| *e == target) {
                guard.swap_remove(pos);
            }
        }
    }
}

/// Verified context handed to every supervised background worker.
#[derive(Clone)]
pub struct TaskCtx {
    /// Cancelled at `T0` (`SIGTERM`/`SIGINT`) to stop all new claims immediately.
    pub cancel: CancellationToken,
    /// Cancelled at `T0 + 25s` (proportional for shorter budgets) to abort stragglers.
    pub abort_inflight: CancellationToken,
    /// Boot-verified `BYPASSRLS` worker pool.
    pub pool: WorkerPool,
    /// Optional schema-owner pool (`DB_OWNER_DSN`) for partition DDL only.
    pub owner_pool: Option<WorkerPool>,
    /// Shared process `ListenHub` (`DB_DIRECT_DSN`).
    pub listen_hub: Option<ListenHub>,
    /// Durable `WorkQueue` handle over `pool`.
    pub work_queue: WorkQueue,
    /// Distributed `worker_schedules` handle over `pool`.
    pub schedule_store: ScheduleStore,
    /// Stable per-process worker owner identity.
    pub node_id: String,
    /// Safe-to-release lease registry for bounded shutdown handoff.
    pub safe_leases: SafeLeaseRegistry,
}

/// Unified supervisor owning boot privilege checks, task spawning, and the
/// single absolute 30-second shutdown deadline.
pub struct WorkerSupervisor {
    ctx: TaskCtx,
    verified_role: String,
    tasks: JoinSet<(&'static str, Result<(), String>)>,
    drain_timeout: Duration,
}

impl WorkerSupervisor {
    /// Verify `BYPASSRLS` / superuser privilege on `config.worker_dsn` BEFORE
    /// spawning any worker task or signalling `READY=1`.
    pub async fn boot(config: SupervisorConfig) -> Result<Self, String> {
        let mut pool = match config.worker_pool {
            Some(p) => p,
            None => WorkerPool::from_dsn(&config.worker_dsn, config.pool_size.max(2))
                .map_err(|e| format!("worker supervisor pool init failed: {}", e.0))?,
        };
        if !pool.has_audit_keys()
            && (!config.encryption_key.is_empty() || !config.audit_hmac_key.is_empty())
        {
            pool =
                pool.with_audit_keys(config.encryption_key.clone(), config.audit_hmac_key.clone());
        }

        let verified_role = pool.verify_bypassrls().await.map_err(|err| {
                format!(
                    "worker supervisor refusing startup: {} (remediation: mailctl schema provision-roles --write-dsns)",
                    err.message
                )
            })?;

        let owner_pool = match &config.owner_dsn {
            Some(dsn) => {
                let mut op = WorkerPool::from_dsn(dsn, 4)
                    .map_err(|e| format!("worker supervisor owner pool init failed: {}", e.0))?;
                if !config.encryption_key.is_empty() || !config.audit_hmac_key.is_empty() {
                    op = op.with_audit_keys(config.encryption_key, config.audit_hmac_key);
                }
                Some(op)
            }
            None => None,
        };

        let work_queue = WorkQueue::new(pool.clone());
        let schedule_store = ScheduleStore::new(pool.clone());
        let ctx = TaskCtx {
            cancel: CancellationToken::new(),
            abort_inflight: CancellationToken::new(),
            pool,
            owner_pool,
            listen_hub: config.listen_hub,
            work_queue,
            schedule_store,
            node_id: config.node_id,
            safe_leases: SafeLeaseRegistry::default(),
        };

        Ok(Self {
            ctx,
            verified_role,
            tasks: JoinSet::new(),
            drain_timeout: config.drain_timeout,
        })
    }

    pub fn ctx(&self) -> &TaskCtx {
        &self.ctx
    }

    pub fn verified_role(&self) -> &str {
        &self.verified_role
    }

    /// Spawn a supervised background task that receives a clone of [`TaskCtx`].
    pub fn spawn<F, Fut>(&mut self, name: &'static str, make: F)
    where
        F: FnOnce(TaskCtx) -> Fut,
        Fut: Future<Output = Result<(), String>> + Send + 'static,
    {
        let fut = make(self.ctx.clone());
        self.tasks.spawn(async move { (name, fut.await) });
    }

    async fn join_tasks(&mut self, first_error: &mut Option<String>) {
        while let Some(joined) = self.tasks.join_next().await {
            match joined {
                Ok((_, Ok(()))) => {}
                Ok((name, Err(err))) => {
                    first_error.get_or_insert_with(|| format!("{name}: {err}"));
                }
                Err(err) if !err.is_cancelled() => {
                    first_error.get_or_insert_with(|| format!("supervised task join error: {err}"));
                }
                Err(_) => {}
            }
        }
    }

    /// Execute the single-deadline graceful shutdown sequence:
    /// - `T0`: cancel `ctx.cancel` (stop new claims immediately).
    /// - `T0 → T0+25s` (proportional for shorter deadlines): cooperative settle.
    /// - `T0+25s → T0+28s`: cancel `ctx.abort_inflight`, abort + reap remaining
    ///   tasks, and release tracked safe-effect leases via
    ///   `worker_schedule_release` / `work_release`.
    /// - Strictly bounded by `T0 + drain_timeout` (30s default ceiling).
    pub async fn shutdown(mut self) -> Result<(), String> {
        let t0 = Instant::now();
        let hard_deadline = t0 + self.drain_timeout.min(DEFAULT_SHUTDOWN_DEADLINE);
        // Database commit latency does not shrink with the configured deadline.
        // Leave the normal five seconds for settlement, up to half a short drain.
        let settle_budget = (self.drain_timeout / 2).min(Duration::from_secs(5));
        let coop_budget = (self.drain_timeout - settle_budget).min(Duration::from_secs(25));

        // T0: Stop claiming new work/schedules immediately.
        self.ctx.cancel.cancel();

        let mut first_error: Option<String> = None;

        // T0 -> T0 + coop_budget: cooperative join.
        let coop_res = timeout_at(t0 + coop_budget, self.join_tasks(&mut first_error)).await;

        // T0 + coop_budget: cancel abort_inflight first (giving in-flight tasks a
        // bounded grace slice to exit cleanly BEFORE abort_all). Only release
        // tracked safe-effect leases when tasks exited gracefully without needing
        // `abort_all()`; forced-aborted stragglers leave leases to expire safely.
        let graceful_reaped = if coop_res.is_err() {
            self.ctx.abort_inflight.cancel();
            let (grace_end, reap_end) = reap_deadlines(Instant::now(), hard_deadline);
            let grace_done = timeout_at(grace_end, self.join_tasks(&mut first_error))
                .await
                .is_ok();
            if !grace_done {
                self.tasks.abort_all();
                if timeout_at(reap_end, self.join_tasks(&mut first_error))
                    .await
                    .is_err()
                {
                    first_error.get_or_insert_with(|| "worker task reap timed out".into());
                }
                false
            } else {
                true
            }
        } else {
            true
        };

        // T0 + 25s..28s: bounded release of tracked safe-effect leases ONLY when
        // local execution stopped cleanly (`graceful_reaped == true`).
        if graceful_reaped {
            let schedule_leases = self.ctx.safe_leases.take_schedule_leases();
            let work_leases = self.ctx.safe_leases.take_work_leases();
            if !schedule_leases.is_empty() || !work_leases.is_empty() {
                let release_end = hard_deadline.min(Instant::now() + Duration::from_secs(3));
                let release = async {
                    for (task_name, token) in schedule_leases {
                        if let Err(e) = self
                            .ctx
                            .schedule_store
                            .release(&task_name, token, &self.ctx.node_id)
                            .await
                        {
                            first_error.get_or_insert_with(|| {
                                format!("release schedule {task_name}: {e}")
                            });
                        }
                    }
                    for (id, generation) in work_leases {
                        if let Err(e) = self
                            .ctx
                            .work_queue
                            .release(id, generation, &self.ctx.node_id)
                            .await
                        {
                            first_error
                                .get_or_insert_with(|| format!("release work item {id}: {e}"));
                        }
                    }
                };
                if timeout_at(release_end, release).await.is_err() {
                    first_error.get_or_insert_with(|| "worker lease release timed out".into());
                }
            }
        }

        match first_error {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn shutdown_reports_a_worker_still_running_after_abort() {
        let pool = WorkerPool::from_dsn("postgres://localhost/mailserver_test", 1).unwrap();
        let mut supervisor = WorkerSupervisor {
            ctx: TaskCtx {
                cancel: CancellationToken::new(),
                abort_inflight: CancellationToken::new(),
                work_queue: WorkQueue::new(pool.clone()),
                schedule_store: ScheduleStore::new(pool.clone()),
                pool,
                owner_pool: None,
                listen_hub: None,
                node_id: "test".into(),
                safe_leases: SafeLeaseRegistry::default(),
            },
            verified_role: String::new(),
            tasks: JoinSet::new(),
            drain_timeout: Duration::ZERO,
        };
        let (started, running) = tokio::sync::oneshot::channel();
        let (finish, wait) = tokio::sync::oneshot::channel();
        supervisor.tasks.spawn_blocking(move || {
            let _ = started.send(());
            let _ = wait.blocking_recv();
            ("blocked", Ok(()))
        });
        running.await.unwrap();
        let result = tokio::time::timeout(Duration::from_secs(2), supervisor.shutdown()).await;
        let _ = finish.send(());
        assert_eq!(result.unwrap(), Err("worker task reap timed out".into()));
    }

    #[test]
    fn forced_reap_never_extends_a_short_or_elapsed_deadline() {
        let now = Instant::now();
        let end = now + Duration::from_millis(8);
        assert_eq!(
            reap_deadlines(now, end),
            (now + Duration::from_millis(4), end)
        );
        assert_eq!(reap_deadlines(end, end), (end, end));
        assert_eq!(reap_deadlines(end, now), (now, now));
        assert_eq!(
            reap_deadlines(now, now + DEFAULT_SHUTDOWN_DEADLINE),
            (now + Duration::from_secs(1), now + Duration::from_secs(2))
        );
    }
}
