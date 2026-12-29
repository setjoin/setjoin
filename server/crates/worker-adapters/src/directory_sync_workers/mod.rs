//! Background AD/LDAP/Catalog directory-sync workers (moved out of
//! `crates/domains/directory-sync` so domain crates remain strictly free of
//! `WorkerPool` / `WorkerTx` per Wave 1.8 #546d).

pub mod ad_runtime;
pub mod catalog;
pub mod ldap_engine;
pub mod ldap_normalized;
pub mod ldap_runtime;

pub use ad_runtime::{AdRuntime, AdWorker};
pub use catalog::{Decode, Entry, IdentitySourceRuntime, ProbeFailure, Snapshot, SourceConfig};
pub use ldap_engine::{Worker, DEFAULT_ABSENCE_SWEEP_HOURS};
pub use ldap_runtime::{load_env_codec, LdapRuntime, Loaded};
pub use setjoin_directory_sync::ldap::{
    admit_filter, atoi_lenient, build_sync_filter, is_secret_key, parse_bool, PreviewRow,
    SyncResult,
};

fn sync_interval(minutes: i64) -> Result<std::time::Duration, String> {
    (minutes.max(1) as u64)
        .checked_mul(60)
        .map(std::time::Duration::from_secs)
        .ok_or_else(|| "directory sync interval overflows seconds".to_owned())
}

pub(crate) fn format_pg_error(err: setjoin_pg::StatementFailure) -> String {
    match err.sqlstate.as_deref() {
        Some(code) => format!("ERROR: {} (SQLSTATE {code})", err.message),
        None => err.message,
    }
}

pub(crate) async fn query_rw(
    pool: &setjoin_pg::WorkerPool,
    sql: &str,
    params: &[setjoin_pg::Param<'_>],
) -> Result<Vec<setjoin_pg::Row>, String> {
    let mut tx = pool
        .begin_read_write_bounded(std::time::Duration::from_secs(30))
        .await
        .map_err(format_pg_error)?;
    let rows = match tx.query(sql, params).await {
        Ok(rows) => rows,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(format_pg_error(e));
        }
    };
    tx.commit().await.map_err(format_pg_error)?;
    Ok(rows)
}

pub(crate) fn log_warn_ad(message: &str) {
    eprintln!("setjoin-gateway: ad-sync: {message}");
}

pub(crate) fn log_warn_ldap(message: &str) {
    eprintln!("setjoin-gateway: ldap-sync: {message}");
}

#[cfg(test)]
mod tests {
    use super::sync_interval;
    use std::time::Duration;

    #[tokio::test]
    async fn ready_shutdown_prevents_initial_directory_reload() {
        use futures_util::FutureExt;
        use std::sync::atomic::Ordering;

        let pool =
            setjoin_pg::WorkerPool::from_dsn("postgres://localhost/mailserver_test", 1).unwrap();
        let ad = super::AdRuntime::from_env(pool.clone());
        let ldap = super::LdapRuntime::with_codec(pool, None);
        ad.wake.notify_one();
        ldap.wake.notify_one();
        assert_eq!(ad.run_until(async {}).now_or_never(), Some(()));
        assert_eq!(ldap.run_until(async {}).now_or_never(), Some(()));
        assert_eq!(ad.cycles.load(Ordering::SeqCst), 0);
        assert_eq!(ldap.cycles.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn sync_interval_rejects_overflow_instead_of_wrapping_to_zero() {
        assert_eq!(sync_interval(0), Ok(Duration::from_secs(60)));
        assert_eq!(sync_interval(15), Ok(Duration::from_secs(900)));
        assert!(sync_interval((u64::MAX / 60) as i64 + 1).is_err());
        assert!(sync_interval(1_i64 << 62).is_err());
    }
}
