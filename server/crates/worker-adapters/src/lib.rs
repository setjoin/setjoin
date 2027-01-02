//! Worker stores, protocol-independent delivery jobs and their lease supervisor.
//! The host supplies verified worker credentials and owns the lifecycle.

pub use setjoin_blobs::{retention as blob_retention, store as blob_store};
pub use setjoin_meet::livekit as meet_livekit;
pub mod admin_job_workers;
pub mod archive_export_worker;
pub mod blob_cleanup;
pub mod blob_gc;
pub mod booking_worker;
pub mod chat_workers;
pub mod cron_catalog;
pub mod directory_sync_workers;
pub mod dmarc_report;
pub mod drive_workers;
pub mod erp_period_close_worker;
pub mod exchange_dpv_worker;
pub mod guest_mail;
pub mod guest_worker;
pub mod health_alerts;
pub mod journaling_worker;
pub mod mail_workers;
pub mod mdm_notify;
pub mod meet_worker;
pub mod notify_drain;
pub mod push_drain;
pub mod secevents;
pub mod smtp_events;
pub mod smtp_outbound;
pub mod spam_trainer;
pub mod supervisor;
pub mod switch_observer;
pub mod tls_rpt;
pub mod user_risk_worker;
pub mod webhook;
pub mod worker_idempotency;
pub mod workers;

/// Retry a complete maintenance transaction only after a definite serialization
/// abort. Never replay an unknown commit outcome or a deadlock.
pub(crate) async fn retry_cleanup<T, F, Fut>(
    mut attempt: F,
) -> Result<T, setjoin_pg::StatementFailure>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, setjoin_pg::StatementFailure>>,
{
    for delay in [10, 20] {
        match attempt().await {
            Err(err) if err.sqlstate.as_deref() == Some("40001") => {
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            }
            result => return result,
        }
    }
    attempt().await
}

#[cfg(test)]
mod settlement_fixture {
    use setjoin_pg::{Type, WorkerPool, WorkerTx};
    use std::io::Write;

    pub(super) async fn pool(test: &str) -> Option<WorkerPool> {
        let Some(dsn) = std::env::var("DB_WORKER_DSN")
            .ok()
            .filter(|s| !s.trim().is_empty())
        else {
            assert_ne!(
                std::env::var("REQUIRE_DB").as_deref(),
                Ok("1"),
                "{test} requires DB_WORKER_DSN"
            );
            writeln!(
                std::io::stderr().lock(),
                "SETJOIN-PG-DB-SKIP (reason=no-dsn) test={test}"
            )
            .unwrap();
            return None;
        };
        let pool = WorkerPool::from_dsn(&dsn, 1).unwrap();
        pool.verify_bypassrls().await.unwrap();
        Some(pool)
    }

    pub(super) async fn assert_temp_tables(tx: &mut WorkerTx, names: &[&str]) {
        for &name in names {
            let rows = tx
                .query(
                    "SELECT $1::text::regclass = ('pg_temp.' || $1)::regclass",
                    &[(&name, Type::TEXT)],
                )
                .await
                .unwrap();
            assert!(rows[0].get::<_, bool>(0), "{name} must resolve to pg_temp");
        }
    }
}

#[cfg(test)]
mod cleanup_tests {
    use super::retry_cleanup;
    use setjoin_pg::StatementFailure;
    use std::future::ready;

    #[tokio::test]
    async fn only_serialization_aborts_are_retried_and_attempts_are_bounded() {
        for (state, expected) in [(Some("40001"), 3), (Some("40P01"), 1), (None, 1)] {
            let mut attempts = 0;
            let result = retry_cleanup(|| {
                attempts += 1;
                ready(Err::<(), _>(StatementFailure {
                    sqlstate: state.map(str::to_owned),
                    message: String::new(),
                    hint: None,
                }))
            })
            .await;
            assert_eq!(result.unwrap_err().sqlstate.as_deref(), state);
            assert_eq!(attempts, expected);
        }
    }
}
