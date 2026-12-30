//! Thin gateway adapter for `tls-rpt`; domain logic lives in
//! `setjoin_mail_security::worker::tls_rpt`.

use setjoin_mail_security::worker::{
    tls_rpt::{
        BoxFuture, TlsRptEvaluation, TlsRptPolicy, TlsRptRunner, TlsRptSessionRow, TlsRptSnapshot,
        TlsRptStore, POST_TIMEOUT,
    },
    ReportMail,
};
use setjoin_pg::{Type, WorkerPool, WorkerTx};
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

async fn read_snapshot(
    tx: &mut WorkerTx,
    domain: &str,
    date: &str,
    uri: &str,
) -> Result<TlsRptSnapshot, String> {
    // The primary key identifies the aggregate. xmin and ctid identify its tuple
    // version, including updates that leave all projected fields unchanged.
    let rows = tx
        .query(
            "SELECT id::text || ':' || xmin::text || ':' || ctid::text, policy_type,
                    mx_host, COALESCE(mx_ip, ''), result, COALESCE(failure_reason, ''),
                    session_count
             FROM tls_rpt_sessions
             WHERE policy_domain = $1 AND report_date = $2::text::date AND report_uri = $3
             ORDER BY id",
            &[
                (&domain, Type::TEXT),
                (&date, Type::TEXT),
                (&uri, Type::TEXT),
            ],
        )
        .await
        .map_err(|e| e.message)?;
    if rows.is_empty() {
        return Err("empty TLS-RPT snapshot".into());
    }
    let mut versions = Vec::with_capacity(rows.len());
    let mut sessions = Vec::with_capacity(rows.len());
    for row in rows {
        let version: String = row.try_get(0).map_err(|e| e.to_string())?;
        let policy = TlsRptPolicy {
            policy_type: row.try_get(1).map_err(|e| e.to_string())?,
            policy_string: Vec::new(),
            mx_host: Vec::new(),
        };
        if !policy.valid_for_report() {
            return Err("invalid TLS-RPT policy type".into());
        }
        versions.push(version);
        sessions.push(TlsRptSessionRow {
            mx_host: row.try_get(2).map_err(|e| e.to_string())?,
            mx_ip: row.try_get(3).map_err(|e| e.to_string())?,
            result: TlsRptEvaluation {
                outcome: row.try_get(4).map_err(|e| e.to_string())?,
                policy,
            },
            failure_reason: row.try_get(5).map_err(|e| e.to_string())?,
            session_count: row.try_get(6).map_err(|e| e.to_string())?,
        });
    }
    Ok(TlsRptSnapshot {
        domain: domain.into(),
        date: date.into(),
        uri: uri.into(),
        fence: serde_json::to_vec(&versions).map_err(|e| e.to_string())?,
        sessions,
    })
}

async fn settle_snapshot(
    tx: &mut WorkerTx,
    snapshot: &TlsRptSnapshot,
    mail: Option<ReportMail<'_>>,
) -> Result<(), String> {
    let versions: Vec<String> =
        serde_json::from_slice(&snapshot.fence).map_err(|e| e.to_string())?;
    if versions.is_empty() || versions.len() != snapshot.sessions.len() {
        return Err("invalid TLS-RPT fence".into());
    }
    // A partial match must roll back the entire statement, including any queue write.
    let rows = tx
        .query(
            "WITH retired AS (
                 DELETE FROM tls_rpt_sessions
                 WHERE policy_domain = $1 AND report_date = $2::text::date AND report_uri = $3
                   AND (id::text || ':' || xmin::text || ':' || ctid::text) = ANY($4)
                 RETURNING 1
             ), queued AS (
                 INSERT INTO outbound_queue (message_id, from_addr, rcpt_addrs, raw_ref, status)
                 SELECT $5, $6, $7, $8, 'pending'
                 WHERE $5 IS NOT NULL AND (SELECT count(*) FROM retired) = cardinality($4)
                 RETURNING 1
             )
             SELECT (SELECT count(*) FROM retired) = cardinality($4)
                AND (SELECT count(*) FROM queued) = CASE WHEN $5 IS NULL THEN 0 ELSE 1 END",
            &[
                (&snapshot.domain, Type::TEXT),
                (&snapshot.date, Type::TEXT),
                (&snapshot.uri, Type::TEXT),
                (&versions, Type::TEXT_ARRAY),
                (&mail.as_ref().map(|m| m.message_id), Type::TEXT),
                (&mail.as_ref().map(|m| m.from), Type::TEXT),
                (&mail.as_ref().map(|m| m.rcpts), Type::TEXT_ARRAY),
                (&mail.as_ref().map(|m| m.raw), Type::TEXT),
            ],
        )
        .await
        .map_err(|e| e.message)?;
    match rows.as_slice() {
        [row] if row.try_get::<_, bool>(0).is_ok_and(|ok| ok) => Ok(()),
        _ => Err("TLS-RPT snapshot settlement failed".into()),
    }
}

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
            rows.iter()
                .map(|r| {
                    Ok((
                        r.try_get(0).map_err(|e| e.to_string())?,
                        r.try_get(1).map_err(|e| e.to_string())?,
                    ))
                })
                .collect()
        })
    }

    fn load_snapshot<'a>(
        &'a self,
        domain: &'a str,
        date: &'a str,
        uri: &'a str,
    ) -> BoxFuture<'a, Result<TlsRptSnapshot, String>> {
        Box::pin(async move {
            let mut tx = self
                .0
                .begin_repeatable_read_only()
                .await
                .map_err(|e| e.message)?;
            match read_snapshot(&mut tx, domain, date, uri).await {
                Ok(snapshot) => {
                    tx.commit().await.map_err(|e| e.message)?;
                    Ok(snapshot)
                }
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(e)
                }
            }
        })
    }

    fn retire_snapshot<'a>(
        &'a self,
        snapshot: &'a TlsRptSnapshot,
        mail: Option<ReportMail<'a>>,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let mut tx = self.0.begin_read_write().await.map_err(|e| e.message)?;
            match settle_snapshot(&mut tx, snapshot, mail).await {
                Ok(()) => tx.commit().await.map_err(|e| e.message),
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(e)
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
    async fn snapshot_retirement_is_versioned_and_scoped_to_the_report_uri() {
        let Some(dsn) = std::env::var("DB_WORKER_DSN")
            .ok()
            .filter(|s| !s.trim().is_empty())
        else {
            assert_ne!(std::env::var("REQUIRE_DB").as_deref(), Ok("1"));
            eprintln!("SETJOIN-PG-DB-SKIP (reason=no-dsn) test=tls_rpt_snapshot");
            return;
        };
        let pool = WorkerPool::from_dsn(&dsn, 1).unwrap();
        let mut tx = pool.begin_read_write().await.unwrap();
        tx.execute(
            "CREATE TEMP TABLE pg_temp.tls_rpt_sessions ON COMMIT DROP AS
             SELECT id, 'remote.test'::text AS policy_domain, date '2026-11-28' AS report_date,
                    'mx.remote.test'::text AS mx_host, NULL::text AS mx_ip,
                    'success'::text AS result, NULL::text AS failure_reason,
                    1 AS session_count, report_uri, policy_type
             FROM (VALUES (1, 'mailto:a@remote.test', 'no-policy-found'),
                          (2, 'https://remote.test/report', 'no-policy-found'),
                          (3, 'mailto:b@remote.test', 'sts'),
                          (5, 'mailto:bad@remote.test', 'unknown')) s(id, report_uri, policy_type)",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "CREATE TEMP TABLE pg_temp.outbound_queue (message_id text, from_addr text,
             rcpt_addrs text[], raw_ref text, status text) ON COMMIT DROP",
            &[],
        )
        .await
        .unwrap();
        // The production statements must resolve both names to our fixtures.
        let tables = tx
            .query(
                "SELECT 'tls_rpt_sessions'::regclass = 'pg_temp.tls_rpt_sessions'::regclass
                    AND 'outbound_queue'::regclass = 'pg_temp.outbound_queue'::regclass",
                &[],
            )
            .await
            .unwrap();
        assert!(tables[0].get::<_, bool>(0));
        let domain = "remote.test";
        let date = "2026-11-28";
        let uri = "mailto:a@remote.test";
        let rcpts = ["a@remote.test".to_owned()];
        let mail = || {
            Some(ReportMail {
                message_id: "<report@sender.test>",
                from: "tls-rpt@sender.test",
                rcpts: &rcpts,
                raw: "report",
            })
        };
        let sts = read_snapshot(&mut tx, domain, date, "mailto:b@remote.test")
            .await
            .unwrap();
        assert_eq!(sts.sessions[0].result.policy.policy_type, "sts");
        assert!(matches!(
            read_snapshot(&mut tx, domain, date, "mailto:bad@remote.test").await,
            Err(e) if e == "invalid TLS-RPT policy type"
        ));
        let stale = read_snapshot(&mut tx, domain, date, uri).await.unwrap();
        assert_eq!(stale.sessions.len(), 1);
        assert_eq!(
            stale.sessions[0].result.policy.policy_type,
            "no-policy-found"
        );
        tx.execute(
            "UPDATE pg_temp.tls_rpt_sessions SET session_count = 2 WHERE id = 1",
            &[],
        )
        .await
        .unwrap();
        assert!(settle_snapshot(&mut tx, &stale, mail()).await.is_err());
        let current = read_snapshot(&mut tx, domain, date, uri).await.unwrap();
        assert_eq!(current.sessions[0].session_count, 2);
        tx.execute(
            "INSERT INTO pg_temp.tls_rpt_sessions
             SELECT 4, policy_domain, report_date, 'late.remote.test',
                    mx_ip, result, failure_reason, 1, report_uri, policy_type
             FROM pg_temp.tls_rpt_sessions WHERE id = 1",
            &[],
        )
        .await
        .unwrap();
        settle_snapshot(&mut tx, &current, mail()).await.unwrap();
        assert!(settle_snapshot(&mut tx, &current, mail()).await.is_err());
        let https = read_snapshot(&mut tx, domain, date, "https://remote.test/report")
            .await
            .unwrap();
        settle_snapshot(&mut tx, &https, None).await.unwrap();
        let remaining = tx
            .query("SELECT id FROM pg_temp.tls_rpt_sessions ORDER BY id", &[])
            .await
            .unwrap();
        let ids: Vec<i32> = remaining.iter().map(|row| row.get(0)).collect();
        assert_eq!(ids, [3, 4, 5]);
        let queued = tx
            .query("SELECT rcpt_addrs, status FROM pg_temp.outbound_queue", &[])
            .await
            .unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].get::<_, Vec<String>>(0), rcpts);
        assert_eq!(queued[0].get::<_, &str>(1), "pending");
        tx.rollback().await.unwrap();
    }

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
