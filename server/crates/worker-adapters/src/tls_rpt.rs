//! Thin gateway adapter for `tls-rpt`; domain logic lives in
//! `setjoin_mail_security::worker::tls_rpt`.

use setjoin_mail_security::worker::tls_rpt::{
    BoxFuture, TlsRptRunner, TlsRptSessionRow, TlsRptStore, POST_TIMEOUT,
};
use setjoin_pg::{Type, WorkerPool};
use std::{future::Future, sync::Arc};

pub use setjoin_mail_security::worker::tls_rpt::{INITIAL_DELAY, INTERVAL, NAME};

pub async fn enabled(pool: &WorkerPool) -> bool {
    let Ok(mut tx) = pool.begin_repeatable_read_only().await else {
        return false;
    };
    let res = tx
        .query(
            "SELECT COALESCE((SELECT enabled FROM feature_toggles WHERE key='feature.tls_rpt'), true)",
            &[],
        )
        .await;
    let out = match res {
        Ok(rows) => rows
            .first()
            .and_then(|r| r.try_get::<_, bool>(0).ok())
            .unwrap_or(false),
        Err(_) => {
            let _ = tx.rollback().await;
            return false;
        }
    };
    if let Err(e) = tx.commit().await {
        eprintln!(
            "tls-rpt: feature toggle read failed to commit: {}",
            e.message
        );
        return false;
    }
    out
}

struct GatewayTlsRptStore(WorkerPool);

impl TlsRptStore for GatewayTlsRptStore {
    fn enabled(&self) -> BoxFuture<'_, bool> {
        Box::pin(enabled(&self.0))
    }

    fn due_domains<'a>(
        &'a self,
        date: &'a str,
    ) -> BoxFuture<'a, Result<Vec<(String, String)>, String>> {
        Box::pin(async move {
            let mut tx = self
                .0
                .begin_repeatable_read_only()
                .await
                .map_err(|e| e.message)?;
            let rows = match tx
                .query(
                    "SELECT DISTINCT policy_domain, COALESCE(report_uri, '') FROM tls_rpt_sessions \
                     WHERE report_date = $1::text::date",
                    &[(&date, Type::TEXT)],
                )
                .await
            {
                Ok(rows) => rows,
                Err(err) => {
                    let _ = tx.rollback().await;
                    return Err(err.message);
                }
            };
            tx.commit().await.map_err(|e| e.message)?;
            Ok(rows
                .iter()
                .filter_map(|r| Some((r.try_get(0).ok()?, r.try_get(1).ok()?)))
                .collect())
        })
    }

    fn domain_sessions<'a>(
        &'a self,
        domain: &'a str,
        date: &'a str,
    ) -> BoxFuture<'a, Result<Vec<TlsRptSessionRow>, String>> {
        Box::pin(async move {
            let mut tx = self
                .0
                .begin_repeatable_read_only()
                .await
                .map_err(|e| e.message)?;
            let rows = match tx
                .query(
                    "SELECT mx_host, COALESCE(mx_ip,''), result, COALESCE(failure_reason,''), session_count \
                     FROM tls_rpt_sessions WHERE policy_domain = $1 AND report_date = $2::text::date",
                    &[(&domain, Type::TEXT), (&date, Type::TEXT)],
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
                .filter_map(|r| {
                    Some(TlsRptSessionRow {
                        mx_host: r.try_get(0).ok()?,
                        mx_ip: r.try_get(1).ok()?,
                        result: r.try_get(2).ok()?,
                        failure_reason: r.try_get(3).ok()?,
                        session_count: r.try_get(4).ok()?,
                    })
                })
                .collect())
        })
    }

    fn enqueue_mailto<'a>(
        &'a self,
        message_id: &'a str,
        from: &'a str,
        rcpts: &'a [String],
        raw: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        let rcpts = rcpts.to_vec();
        Box::pin(async move {
            let mut tx = self.0.begin_read_write().await.map_err(|e| e.message)?;
            let res = tx
                .execute(
                    "INSERT INTO outbound_queue (message_id, from_addr, rcpt_addrs, raw_ref, status) \
                     VALUES ($1, $2, $3, $4, 'pending')",
                    &[
                        (&message_id, Type::TEXT),
                        (&from, Type::TEXT),
                        (&rcpts, Type::TEXT_ARRAY),
                        (&raw, Type::TEXT),
                    ],
                )
                .await;
            match res {
                Ok(_) => tx.commit().await.map_err(|e| e.message),
                Err(err) => {
                    let _ = tx.rollback().await;
                    Err(err.message)
                }
            }
        })
    }

    fn delete_domain_sessions<'a>(
        &'a self,
        domain: &'a str,
        date: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let mut tx = self.0.begin_read_write().await.map_err(|e| e.message)?;
            match tx
                .execute(
                    "DELETE FROM tls_rpt_sessions WHERE policy_domain = $1 AND report_date = $2::text::date",
                    &[(&domain, Type::TEXT), (&date, Type::TEXT)],
                )
                .await
            {
                Ok(_) => tx.commit().await.map_err(|e| e.message),
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(e.message)
                }
            }
        })
    }
}

pub struct TlsRptReport {
    runner: Arc<TlsRptRunner<GatewayTlsRptStore>>,
}

impl TlsRptReport {
    /// Production worker: SSRF-guarded client (Go's `ssrf.SafeHTTPClient(10s)`).
    pub fn new(pool: WorkerPool, hostname: String) -> Self {
        Self::with_client(
            pool,
            hostname,
            setjoin_authz::ssrf::safe_http_client(POST_TIMEOUT),
            true,
        )
    }

    /// Test seam: the client may dial loopback receivers (the oracle's fakes).
    pub fn unguarded_for_tests(pool: WorkerPool, hostname: String) -> Self {
        setjoin_tls::install_default_provider();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .danger_accept_invalid_certs(true)
            .timeout(POST_TIMEOUT)
            .build()
            .expect("tls-rpt client");
        Self::with_client(pool, hostname, client, false)
    }

    fn with_client(
        pool: WorkerPool,
        hostname: String,
        client: reqwest::Client,
        guard_literals: bool,
    ) -> Self {
        Self {
            runner: Arc::new(TlsRptRunner::with_client(
                GatewayTlsRptStore(pool),
                hostname,
                client,
                guard_literals,
            )),
        }
    }

    pub async fn run_until(self: Arc<Self>, stop: impl Future<Output = ()> + Send) {
        self.runner.clone().run_until(stop).await;
    }

    pub async fn tick(&self) {
        self.runner.tick().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn enabled_and_tick_fail_closed_on_unreachable_pool() {
        let pool =
            WorkerPool::from_dsn("postgres://u:p@127.0.0.1:1/db?connect_timeout=1", 1).unwrap();
        assert!(!enabled(&pool).await);
        let worker = Arc::new(TlsRptReport::new(pool, "mail.test".into()));
        worker.tick().await;
        worker.run_until(std::future::ready(())).await;
    }
}
