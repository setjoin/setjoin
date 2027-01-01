//! Thin gateway adapter for `tls-rpt`; domain logic lives in
//! `setjoin_mail_security::worker::tls_rpt`.

use setjoin_contracts::json::{parse_json, Object};
use setjoin_mail_security::tlsrpt_report_parser::MAX_REPORT_BYTES;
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
            "SELECT COALESCE((SELECT enabled FROM public.feature_toggles WHERE key='feature.tls_rpt'), true)",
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

async fn read_snapshots(
    tx: &mut WorkerTx,
    domain: &str,
    date: &str,
    uri: &str,
) -> Result<Vec<TlsRptSnapshot>, String> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Evidence {
        policy_string: Vec<String>,
        mx_host: Vec<String>,
    }

    // The primary key identifies the aggregate. xmin and ctid identify its tuple
    // version, including updates that leave all projected fields unchanged.
    let rows = tx
        .query(
            "SELECT id::text || ':' || xmin::text || ':' || ctid::text, policy_type,
                    mx_host, COALESCE(mx_ip, ''), result, COALESCE(failure_reason, ''),
                    session_count, policy_evidence::text
             FROM public.tls_rpt_sessions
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
    // Both formats may be present on the upgrade date. Keep each version
    // alongside the session it fences before either report is rendered.
    let mut batches = std::collections::BTreeMap::<bool, (Vec<String>, Vec<_>)>::new();
    for row in rows {
        let version: String = row.try_get(0).map_err(|e| e.to_string())?;
        let raw: &str = row.try_get(7).map_err(|e| e.to_string())?;
        if raw.len() > MAX_REPORT_BYTES {
            return Err("oversized TLS-RPT policy evidence".into());
        }
        // PostgreSQL's jsonb text output canonicalizes the empty object.
        let legacy = raw == "{}";
        let evidence = if legacy {
            Evidence {
                policy_string: Vec::new(),
                mx_host: Vec::new(),
            }
        } else {
            let Object(evidence): Object<Evidence> =
                parse_json(raw.as_bytes()).map_err(|_| "invalid TLS-RPT policy evidence")?;
            evidence
        };
        let result = TlsRptEvaluation {
            outcome: row.try_get(4).map_err(|e| e.to_string())?,
            legacy,
            policy: TlsRptPolicy {
                policy_type: row.try_get(1).map_err(|e| e.to_string())?,
                policy_string: evidence.policy_string,
                mx_host: evidence.mx_host,
            },
        };
        if !result.valid_for_report() {
            return Err("invalid TLS-RPT policy type".into());
        }
        let (versions, sessions) = batches.entry(legacy).or_default();
        versions.push(version);
        sessions.push(TlsRptSessionRow {
            mx_host: row.try_get(2).map_err(|e| e.to_string())?,
            mx_ip: row.try_get(3).map_err(|e| e.to_string())?,
            result,
            failure_reason: row.try_get(5).map_err(|e| e.to_string())?,
            session_count: row.try_get(6).map_err(|e| e.to_string())?,
        });
    }
    batches
        .into_values()
        .map(|(versions, sessions)| {
            Ok(TlsRptSnapshot {
                domain: domain.into(),
                date: date.into(),
                uri: uri.into(),
                fence: serde_json::to_vec(&versions).map_err(|e| e.to_string())?,
                sessions,
            })
        })
        .collect()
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
                 DELETE FROM public.tls_rpt_sessions
                 WHERE policy_domain = $1 AND report_date = $2::text::date AND report_uri = $3
                   AND (id::text || ':' || xmin::text || ':' || ctid::text) = ANY($4)
                 RETURNING 1
             ), queued AS (
                 INSERT INTO public.outbound_queue (message_id, from_addr, rcpt_addrs, raw_ref, status)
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
                    "SELECT DISTINCT policy_domain, COALESCE(report_uri, '') FROM public.tls_rpt_sessions \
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

    fn load_snapshots<'a>(
        &'a self,
        domain: &'a str,
        date: &'a str,
        uri: &'a str,
    ) -> BoxFuture<'a, Result<Vec<TlsRptSnapshot>, String>> {
        Box::pin(async move {
            let mut tx = self
                .0
                .begin_repeatable_read_only()
                .await
                .map_err(|e| e.message)?;
            match read_snapshots(&mut tx, domain, date, uri).await {
                Ok(snapshots) => {
                    tx.commit().await.map_err(|e| e.message)?;
                    Ok(snapshots)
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

    fn only_snapshot(mut snapshots: Vec<TlsRptSnapshot>) -> TlsRptSnapshot {
        assert_eq!(snapshots.len(), 1);
        snapshots.pop().unwrap()
    }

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
        let store = GatewayTlsRptStore(WorkerPool::from_dsn(&dsn, 1).unwrap());
        let domain = format!("tls-scope-{}.test", jiff::Timestamp::now().as_nanosecond());
        let message_id = format!("<report@{domain}>");
        let domain = domain.as_str();
        let date = "2026-11-28";
        let uri = "mailto:a@remote.test";

        // Keep the lookalikes on this one backend across the worker's read transactions.
        let mut tx = store.0.begin_read_write().await.unwrap();
        tx.execute(
            "CREATE TEMP TABLE pg_temp.feature_toggles AS
             SELECT 'feature.tls_rpt'::text AS key, NOT COALESCE(
               (SELECT enabled FROM public.feature_toggles WHERE key='feature.tls_rpt'), true
             ) AS enabled",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "CREATE TEMP TABLE pg_temp.tls_rpt_sessions AS
             SELECT 1::bigint AS id, $1 AS policy_domain, date '2026-11-28' AS report_date,
                    'shadow.test'::text AS mx_host, NULL::text AS mx_ip,
                    'success'::text AS result, NULL::text AS failure_reason,
                    99 AS session_count, $2 AS report_uri,
                    'sts'::text AS policy_type, '{}'::jsonb AS policy_evidence",
            &[(&domain, Type::TEXT), (&uri, Type::TEXT)],
        )
        .await
        .unwrap();
        tx.execute(
            "CREATE TEMP TABLE pg_temp.outbound_queue (message_id text, from_addr text,
             rcpt_addrs text[], raw_ref text, status text)",
            &[],
        )
        .await
        .unwrap();
        let tables = tx
            .query(
                "SELECT 'tls_rpt_sessions'::regclass = 'pg_temp.tls_rpt_sessions'::regclass
                    AND 'outbound_queue'::regclass = 'pg_temp.outbound_queue'::regclass
                    AND 'feature_toggles'::regclass = 'pg_temp.feature_toggles'::regclass,
                    NOT enabled FROM pg_temp.feature_toggles",
                &[],
            )
            .await
            .unwrap();
        assert!(tables[0].get::<_, bool>(0));
        tx.commit().await.unwrap();
        assert_eq!(store.enabled().await, tables[0].get::<_, bool>(1));
        assert!(!store
            .due_domains(date)
            .await
            .unwrap()
            .contains(&(domain.to_owned(), uri.to_owned())));

        let mut tx = store.0.begin_read_write().await.unwrap();
        assert_eq!(
            tx.execute(
                "INSERT INTO public.tls_rpt_sessions
                    (policy_domain, report_date, mx_host, mx_ip, result, report_uri, policy_type)
                 SELECT $1, date '2026-11-28', host, '192.0.2.1', 'success', uri, kind
                 FROM (VALUES ('a.test', 'mailto:a@remote.test', 'no-policy-found'),
                              ('https.test', 'https://remote.test/report', 'no-policy-found'),
                              ('b.test', 'mailto:b@remote.test', 'sts'),
                              ('bad.test', 'mailto:bad@remote.test', 'unknown')) s(host, uri, kind)",
                &[(&domain, Type::TEXT)],
            )
            .await
            .unwrap(),
            4
        );
        let rcpts = ["a@remote.test".to_owned()];
        let mail = || {
            Some(ReportMail {
                message_id: &message_id,
                from: "tls-rpt@sender.test",
                rcpts: &rcpts,
                raw: "report",
            })
        };
        let sts = only_snapshot(
            read_snapshots(&mut tx, domain, date, "mailto:b@remote.test")
                .await
                .unwrap(),
        );
        assert_eq!(sts.sessions[0].result.policy.policy_type, "sts");
        assert!(matches!(
            read_snapshots(&mut tx, domain, date, "mailto:bad@remote.test").await,
            Err(e) if e == "invalid TLS-RPT policy type"
        ));
        assert!(sts.sessions[0].result.legacy);
        assert!(sts.sessions[0].result.policy.policy_string.is_empty());
        assert!(sts.sessions[0].result.policy.mx_host.is_empty());
        for (kind, evidence) in [
            ("sts", serde_json::json!(null)),
            ("sts", serde_json::json!([["mode: enforce"], []])),
            (
                "sts",
                serde_json::json!({"policy_string":["mode: enforce"]}),
            ),
            ("sts", serde_json::json!({"mx_host":[]})),
            ("sts", serde_json::json!({"policy_string":[1],"mx_host":[]})),
            ("sts", serde_json::json!({"policy_string":[],"mx_host":[]})),
            ("tlsa", serde_json::json!({"policy_string":[],"mx_host":[]})),
            (
                "tlsa",
                serde_json::json!({"policy_string":[" "],"mx_host":[]}),
            ),
            (
                "no-policy-found",
                serde_json::json!({"policy_string":["mode: enforce"],"mx_host":[]}),
            ),
            (
                "no-policy-found",
                serde_json::json!({"policy_string":[],"mx_host":[],"unknown":0}),
            ),
            (
                "sts",
                serde_json::json!({"policy_string":["mode: testing"],"mx_host":["*..test"]}),
            ),
            (
                "tlsa",
                serde_json::json!({"policy_string":["x".repeat(2049)],"mx_host":[]}),
            ),
            (
                "tlsa",
                serde_json::json!({"policy_string":vec!["x";129],"mx_host":[]}),
            ),
        ] {
            assert_eq!(
                tx.execute(
                    "UPDATE public.tls_rpt_sessions SET policy_type=$1, policy_evidence=$2::jsonb
                     WHERE policy_domain=$3 AND mx_host='b.test'",
                    &[
                        (&kind, Type::TEXT),
                        (&evidence.to_string(), Type::TEXT),
                        (&domain, Type::TEXT),
                    ],
                )
                .await
                .unwrap(),
                1
            );
            assert!(
                read_snapshots(&mut tx, domain, date, "mailto:b@remote.test")
                    .await
                    .is_err(),
                "{kind} {evidence}"
            );
        }
        let stale = only_snapshot(read_snapshots(&mut tx, domain, date, uri).await.unwrap());
        assert_eq!(stale.sessions.len(), 1);
        assert_eq!(
            stale.sessions[0].result.policy.policy_type,
            "no-policy-found"
        );
        assert_eq!(stale.sessions[0].mx_host, "a.test");
        assert_eq!(stale.sessions[0].mx_ip, "192.0.2.1");
        assert_eq!(stale.sessions[0].session_count, 1);
        assert_eq!(
            tx.execute(
                "UPDATE public.tls_rpt_sessions SET session_count = 2
                 WHERE policy_domain=$1 AND mx_host='a.test'",
                &[(&domain, Type::TEXT)],
            )
            .await
            .unwrap(),
            1
        );
        assert!(settle_snapshot(&mut tx, &stale, mail()).await.is_err());
        let current = only_snapshot(read_snapshots(&mut tx, domain, date, uri).await.unwrap());
        assert_eq!(current.sessions[0].session_count, 2);
        assert_ne!(stale.fence, current.fence);
        assert_eq!(
            tx.execute(
                "INSERT INTO public.tls_rpt_sessions
                    (policy_domain, report_date, mx_host, mx_ip, result, report_uri, policy_type)
                 SELECT policy_domain, report_date, 'late.test', mx_ip, result, report_uri, policy_type
                 FROM public.tls_rpt_sessions WHERE policy_domain=$1 AND mx_host='a.test'",
                &[(&domain, Type::TEXT)],
            )
            .await
            .unwrap(),
            1
        );
        let survivors = tx
            .query(
                "SELECT id FROM public.tls_rpt_sessions
                 WHERE policy_domain=$1 AND mx_host IN ('b.test','bad.test','late.test')
                 ORDER BY mx_host",
                &[(&domain, Type::TEXT)],
            )
            .await
            .unwrap();
        settle_snapshot(&mut tx, &current, mail()).await.unwrap();
        assert!(settle_snapshot(&mut tx, &current, mail()).await.is_err());
        let https = only_snapshot(
            read_snapshots(&mut tx, domain, date, "https://remote.test/report")
                .await
                .unwrap(),
        );
        settle_snapshot(&mut tx, &https, None).await.unwrap();
        let remaining = tx
            .query(
                "SELECT mx_host, id FROM public.tls_rpt_sessions
                 WHERE policy_domain=$1 ORDER BY mx_host",
                &[(&domain, Type::TEXT)],
            )
            .await
            .unwrap();
        let hosts: Vec<&str> = remaining.iter().map(|row| row.get(0)).collect();
        assert_eq!(hosts, ["b.test", "bad.test", "late.test"]);
        let expected: Vec<i64> = survivors.iter().map(|row| row.get(0)).collect();
        let ids: Vec<i64> = remaining.iter().map(|row| row.get(1)).collect();
        assert_eq!(ids, expected);
        let queued = tx
            .query(
                "SELECT rcpt_addrs, status, from_addr, raw_ref FROM public.outbound_queue
                 WHERE message_id=$1",
                &[(&message_id, Type::TEXT)],
            )
            .await
            .unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].get::<_, Vec<String>>(0), rcpts);
        assert_eq!(queued[0].get::<_, &str>(1), "pending");
        assert_eq!(queued[0].get::<_, &str>(2), "tls-rpt@sender.test");
        assert_eq!(queued[0].get::<_, &str>(3), "report");
        let shadows = tx
            .query(
                "SELECT (SELECT count(*) FROM pg_temp.outbound_queue),
                        (SELECT array_agg(session_count) FROM pg_temp.tls_rpt_sessions),
                        (SELECT enabled FROM pg_temp.feature_toggles)",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(shadows[0].get::<_, i64>(0), 0);
        assert_eq!(shadows[0].get::<_, Vec<i32>>(1), [99]);
        assert_ne!(shadows[0].get::<_, bool>(2), tables[0].get::<_, bool>(1));
        tx.rollback().await.unwrap();
    }

    #[tokio::test]
    async fn snapshot_settlement_rolls_back_partial_matches_and_races() {
        let Some(dsn) = std::env::var("DB_WORKER_DSN")
            .ok()
            .filter(|s| !s.trim().is_empty())
        else {
            assert_ne!(std::env::var("REQUIRE_DB").as_deref(), Ok("1"));
            eprintln!("SETJOIN-PG-DB-SKIP (reason=no-dsn) test=tls_rpt_settlement");
            return;
        };
        let store = || GatewayTlsRptStore(WorkerPool::from_dsn(&dsn, 1).unwrap());
        let (first, second) = (store(), store());
        let domain = format!("tls-{}.test", jiff::Timestamp::now().as_nanosecond());
        let message_id = format!("<report@{domain}>");
        let date = "2001-02-03";
        let uri = "mailto:a@remote.test";
        let rcpts = ["a@remote.test".to_owned()];
        let mail = || {
            Some(ReportMail {
                message_id: &message_id,
                from: "tls-rpt@sender.test",
                rcpts: &rcpts,
                raw: "report",
            })
        };
        let mut tx = second.0.begin_read_write().await.unwrap();
        tx.execute(
            "INSERT INTO public.tls_rpt_sessions
                (policy_domain, report_date, mx_host, result, report_uri)
             SELECT $1, date '2001-02-03', host, 'success', $2
             FROM (VALUES ('one.test'), ('two.test')) s(host)",
            &[(&domain, Type::TEXT), (&uri, Type::TEXT)],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        assert!(first
            .due_domains(date)
            .await
            .unwrap()
            .contains(&(domain.clone(), uri.to_owned())));
        let mut snapshot = only_snapshot(first.load_snapshots(&domain, date, uri).await.unwrap());
        assert_eq!(snapshot.sessions.len(), 2);
        let original = snapshot.fence.clone();
        let versions: Vec<String> = serde_json::from_slice(&original).unwrap();
        let state = || async {
            let mut tx = second.0.begin_repeatable_read_only().await.unwrap();
            let rows = tx
                .query(
                    "SELECT ARRAY(SELECT mx_host FROM public.tls_rpt_sessions
                              WHERE policy_domain=$1 ORDER BY mx_host),
                        (SELECT count(*) FROM public.outbound_queue WHERE message_id=$2)",
                    &[(&domain, Type::TEXT), (&message_id, Type::TEXT)],
                )
                .await
                .unwrap();
            tx.commit().await.unwrap();
            (rows[0].get::<_, Vec<String>>(0), rows[0].get::<_, i64>(1))
        };
        let initial = (vec!["one.test".to_owned(), "two.test".to_owned()], 0);
        for bad in [
            vec![],
            b"{}".to_vec(),
            b"[]".to_vec(),
            serde_json::to_vec(&versions[..1]).unwrap(),
            serde_json::to_vec(&[&versions[0], &versions[0]]).unwrap(),
            serde_json::to_vec(&[versions[0].as_str(), ""]).unwrap(),
        ] {
            snapshot.fence = bad;
            assert!(first.retire_snapshot(&snapshot, mail()).await.is_err());
            assert_eq!(state().await, initial);
        }
        snapshot.fence = original;
        snapshot.uri = "mailto:other@remote.test".into();
        assert!(first.retire_snapshot(&snapshot, mail()).await.is_err());
        assert_eq!(state().await, initial);
        snapshot.uri = uri.into();

        // Deny the queue's INSERT lock only while this isolated worker tries to settle.
        let bounded = if dsn.starts_with("postgres://") || dsn.starts_with("postgresql://") {
            let sep = if dsn.contains('?') { '&' } else { '?' };
            format!("{dsn}{sep}options=-c%20lock_timeout%3D100ms")
        } else {
            format!("{dsn} options='-c lock_timeout=100ms'")
        };
        let blocked = GatewayTlsRptStore(WorkerPool::from_dsn(&bounded, 1).unwrap());
        let mut blocker = second.0.begin_read_write().await.unwrap();
        blocker
            .execute("LOCK TABLE public.outbound_queue IN SHARE MODE", &[])
            .await
            .unwrap();
        let result = blocked.retire_snapshot(&snapshot, mail()).await;
        blocker.rollback().await.unwrap();
        drop(blocked);
        assert_eq!(
            result.unwrap_err(),
            "canceling statement due to lock timeout"
        );
        assert_eq!(state().await, initial);
        let retained = only_snapshot(second.load_snapshots(&domain, date, uri).await.unwrap());
        assert_eq!(retained.fence, snapshot.fence);
        assert_eq!(retained.sessions, snapshot.sessions);

        // Both queues use this sequence. The INSERT can reach
        // its unique constraint only after the DELETE returned every version.
        let mut tx = first.0.begin_read_write().await.unwrap();
        tx.execute(
            "LOCK TABLE public.outbound_queue_hot, public.outbound_queue
             IN SHARE ROW EXCLUSIVE MODE",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO public.outbound_queue(id,message_id,from_addr,rcpt_addrs,raw_ref,status)
             VALUES (nextval('public.outbound_queue_id_seq')+1,$1,$2,$3,$4,'pending')",
            &[
                (&message_id, Type::TEXT),
                (&"tls-rpt@sender.test", Type::TEXT),
                (&rcpts.as_slice(), Type::TEXT_ARRAY),
                (&"occupied", Type::TEXT),
            ],
        )
        .await
        .unwrap();
        let refused = settle_snapshot(&mut tx, &snapshot, mail()).await;
        tx.rollback().await.unwrap();
        assert!(refused.unwrap_err().contains("outbound_queue_pkey"));
        assert_eq!(state().await, initial);
        let retained = only_snapshot(second.load_snapshots(&domain, date, uri).await.unwrap());
        assert_eq!(retained.fence, snapshot.fence);
        assert_eq!(retained.sessions, snapshot.sessions);

        // The report fields stay the same but the tuple version changes.
        let mut tx = second.0.begin_read_write().await.unwrap();
        assert_eq!(
            tx.execute(
                "UPDATE public.tls_rpt_sessions SET session_count=session_count
             WHERE policy_domain=$1 AND mx_host='two.test'",
                &[(&domain, Type::TEXT)],
            )
            .await
            .unwrap(),
            1
        );
        tx.commit().await.unwrap();
        assert!(first.retire_snapshot(&snapshot, mail()).await.is_err());
        assert_eq!(state().await, initial);
        assert!(first.retire_snapshot(&snapshot, None).await.is_err());
        assert_eq!(state().await, initial);

        let current = only_snapshot(first.load_snapshots(&domain, date, uri).await.unwrap());
        assert_ne!(current.fence, snapshot.fence);
        assert_eq!(current.sessions, snapshot.sessions);
        let rival = only_snapshot(second.load_snapshots(&domain, date, uri).await.unwrap());
        let mut tx = second.0.begin_read_write().await.unwrap();
        tx.execute(
            "INSERT INTO public.tls_rpt_sessions
               (policy_domain, report_date, mx_host, result, report_uri)
             VALUES ($1, date '2001-02-03', 'late.test', 'success', $2)",
            &[(&domain, Type::TEXT), (&uri, Type::TEXT)],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let (a, b) = tokio::join!(
            first.retire_snapshot(&current, mail()),
            second.retire_snapshot(&rival, mail())
        );
        assert_ne!(a.is_ok(), b.is_ok());
        let restarted = store();
        assert!(restarted.retire_snapshot(&current, mail()).await.is_err());
        assert_eq!(state().await, (vec!["late.test".to_owned()], 1));
        let mut tx = second.0.begin_read_write().await.unwrap();
        tx.execute(
            "DELETE FROM public.tls_rpt_sessions WHERE policy_domain=$1",
            &[(&domain, Type::TEXT)],
        )
        .await
        .unwrap();
        tx.execute(
            "DELETE FROM public.outbound_queue WHERE message_id=$1",
            &[(&message_id, Type::TEXT)],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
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
