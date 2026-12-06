//! The Rust cron catalog: frozen Go's `AllTasks()` (`mailserver/internal/cron/tasks.go`)
//! plus Rust-only maintenance tasks (`prune-rust-operation-receipts`, #473).
//!
//! Tasks run via `supervisor::schedule::ScheduleRunner` against `WorkerPool`
//! / owner pools; schedules and timeouts live in `workers::go_task_spec`.
use std::time::{Duration, Instant};

/// Rust-only retention sweep for `public.rust_operation_receipts` (#473).
pub const PRUNE_RECEIPTS_TASK: &str = "prune-rust-operation-receipts";
pub const PRUNE_RECEIPTS_BATCH_SIZE: i32 = 5_000;
pub const PRUNE_RECEIPTS_MAX_BATCHES: usize = 20;
pub const PRUNE_RECEIPTS_BUDGET: Duration = Duration::from_secs(20);
const PRUNE_RECEIPTS_MAX_BATCH_TIMEOUT: Duration = Duration::from_secs(10);

/// Which credential a task runs on. Per `scripts/provision-roles.sql`,
/// `antiphish_contact_graph` is owned by `setjoin_worker`, so only
/// `create-monthly-partitions` requires the schema-owner credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Credential {
    Worker,
    Owner,
}

/// `(task name, frozen statement, credential)` in Go's `AllTasks()` order.
pub const CATALOG: &[(&str, &str, Credential)] = &[
    ("drain-outbound-hot", "SELECT drain_outbound_hot()", Credential::Worker),
    ("dispatch-scheduled-actions", "SELECT dispatch_scheduled_actions('cron')", Credential::Worker),
    ("scan-due-reminders", "SELECT scan_due_reminders()", Credential::Worker),
    ("retry-outbound-queue", "SELECT drain_outbound_queue(true)", Credential::Worker),
    ("drain-journal-queue", "SELECT drain_journal_queue()", Credential::Worker),
    ("retry-journal-queue", "SELECT drain_journal_queue(100, true)", Credential::Worker),
    ("prune-ws-subscriptions", "SELECT prune_ws_subscriptions()", Credential::Worker),
    ("prune-used-password-reset-tokens", "SELECT prune_used_password_reset_tokens()", Credential::Worker),
    ("approval-expire-due", "SELECT approval_expire_due()", Credential::Worker),
    ("health-check", "SELECT health_check()", Credential::Worker),
    ("refresh-antiphish-contact-graph", "REFRESH MATERIALIZED VIEW antiphish_contact_graph", Credential::Worker),
    ("reset-sending-quotas", "SELECT reset_sending_quotas()", Credential::Worker),
    ("prune-auth-lockouts", "SELECT prune_old_lockouts()", Credential::Worker),
    ("enforce-retention", "SELECT enforce_retention()", Credential::Worker),
    ("purge-deleted-messages", "SELECT purge_deleted_messages()", Credential::Worker),
    ("chat-chain-anchor", "SELECT chat_chain_anchor()", Credential::Worker),
    ("chat-purge-expired", "SELECT chat_purge_run()", Credential::Worker),
    ("prune-dmarc-reports", "SELECT prune_dmarc_reports()", Credential::Worker),
    ("prune-spam", "SELECT prune_spam()", Credential::Worker),
    ("prune-log-tables", "SELECT prune_log_tables()", Credential::Worker),
    ("prune-ca-signin-log", "SELECT ca_signin_log_prune(COALESCE((SELECT (value #>> '{}')::int FROM system_config WHERE key = 'ca_signin_log_retain_days'), 30))", Credential::Worker),
    ("prune-login-events", "SELECT login_events_prune(COALESCE((SELECT (value #>> '{}')::int FROM system_config WHERE key = 'login_events_retain_days'), 180))", Credential::Worker),
    ("prune-session-runtime", "SELECT prune_session_runtime()", Credential::Worker),
    ("prune-changes-journal", "SELECT prune_changes_journal(COALESCE((SELECT MAX(max_offline_days) FROM offline_policies WHERE enabled), 30), COALESCE((SELECT (value #>> '{}')::int FROM system_config WHERE key = 'offline_journal_high_water'), 50000))", Credential::Worker),
    ("prune-bulk-role-jobs", "DELETE FROM bulk_role_jobs WHERE status IN ('done','error') AND updated_at < now() - interval '30 days'", Credential::Worker),
    ("prune-greylist", "SELECT prune_greylist_entries()", Credential::Worker),
    ("prune-health-history", "SELECT prune_health_history()", Credential::Worker),
    ("prune-vacation-replies", "SELECT prune_vacation_replies()", Credential::Worker),
    ("purge-expired-tokens", "SELECT purge_expired_tokens()", Credential::Worker),
    ("purge-saml-assertions", "SELECT purge_saml_assertions()", Credential::Worker),
    ("create-monthly-partitions", "SELECT create_monthly_partitions(1)", Credential::Owner),
    ("prune-rust-operation-receipts", "SELECT prune_rust_operation_receipts(5000)", Credential::Worker),
];

/// The credential `name` runs on, or None for an unknown task.
pub fn credential(name: &str) -> Option<Credential> {
    CATALOG.iter().find(|(n, ..)| *n == name).map(|(.., c)| *c)
}

/// Drain expired `public.rust_operation_receipts` rows in bounded per-batch
/// transactions over [`setjoin_pg::WorkerPool`] (`ScheduleRunner` callback).
/// Preserves the exact 20x5000 multi-batch loop semantics with per-batch
/// `SET LOCAL statement_timeout` bounded to remaining budget (`1..=10_000` ms).
/// Returns the deleted count, or `None` when the scheduler no longer owns the batch.
pub async fn drain_rust_operation_receipts_pool(
    pool: &setjoin_pg::WorkerPool,
    claim: &setjoin_workqueue::ScheduleRow,
    batch_size: i32,
    max_batches: usize,
    budget: Duration,
    cancel: &tokio_util::sync::CancellationToken,
) -> Result<Option<u64>, String> {
    let started = Instant::now();
    let mut total: u64 = 0;
    let mut batches: usize = 0;
    loop {
        let elapsed = started.elapsed();
        if cancel.is_cancelled() || batches >= max_batches || elapsed >= budget {
            break;
        }
        let remaining = budget.saturating_sub(elapsed);
        let batch_timeout = remaining.min(PRUNE_RECEIPTS_MAX_BATCH_TIMEOUT);
        let mut tx = pool
            .begin_read_committed_write_bounded(batch_timeout)
            .await
            .map_err(|e| match e.sqlstate {
                Some(code) => format!("{code}: {}", e.message),
                None => e.message,
            })?;
        let batch = async {
            let lock = tx
                .query(
                    "SELECT 1 WHERE pg_catalog.pg_try_advisory_xact_lock(
                        pg_catalog.hashtextextended('cron-task:' || $1, 0))",
                    &[(&claim.task_name, setjoin_pg::Type::TEXT)],
                )
                .await?;
            if lock.is_empty() {
                return Ok(Vec::new());
            }
            // A peer may have committed a newer claim before we obtained the lock.
            // READ COMMITTED gives this second statement a fresh snapshot.
            tx.query(
                "SELECT public.prune_rust_operation_receipts($1)
                   FROM public.worker_schedules
                  WHERE task_name = $2 AND fencing_token = $3 AND lease_owner = $4
                    AND lease_expires_at > clock_timestamp()",
                &[
                    (&batch_size, setjoin_pg::Type::INT4),
                    (&claim.task_name, setjoin_pg::Type::TEXT),
                    (&claim.fencing_token, setjoin_pg::Type::INT8),
                    (&claim.lease_owner, setjoin_pg::Type::TEXT),
                ],
            )
            .await
        }
        .await;
        let rows = match batch {
            Ok(rows) => rows,
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(match err.sqlstate {
                    Some(code) => format!("{code}: {}", err.message),
                    None => err.message,
                });
            }
        };
        let deleted: i64 = match rows.first() {
            Some(row) => match row.try_get(0) {
                Ok(v) => v,
                Err(err) => {
                    let _ = tx.rollback().await;
                    return Err(err.to_string());
                }
            },
            None => {
                tx.rollback().await.map_err(|e| e.message)?;
                return Ok(None);
            }
        };
        tx.commit().await.map_err(|e| e.message)?;
        total = total.saturating_add(u64::try_from(deleted).unwrap_or(0));
        batches += 1;
        if deleted < i64::from(batch_size) || batches >= max_batches || started.elapsed() >= budget
        {
            break;
        }
    }
    Ok(Some(total))
}

/// The frozen SQL statement for `name`, or None if unknown.
pub fn statement(name: &str) -> Option<&'static str> {
    CATALOG
        .iter()
        .find(|(n, ..)| *n == name)
        .map(|(_, sql, _)| *sql)
}

/// All periodic maintenance tasks supervised under `worker_schedules`
/// (`dispatch-scheduled-actions` is superseded by the durable `WorkQueue`
/// promoter from Wave 2.1 #548).
pub fn supervised_tasks() -> Vec<(&'static str, &'static str, Credential)> {
    CATALOG
        .iter()
        .copied()
        .filter(|(name, _, _)| *name != "dispatch-scheduled-actions")
        .collect()
}
