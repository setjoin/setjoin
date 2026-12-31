//! Thin gateway adapter for `dmarc-report`; domain logic lives in
//! `setjoin_mail_security::worker::dmarc_report`.

use setjoin_mail_security::worker::dmarc_report::{
    extract_ip, BoxFuture, DmarcReportRunner, DmarcReportStore, DmarcRowAggregate, DmarcSnapshot,
    DomainReportData,
};
use setjoin_mail_security::worker::ReportMail;
use setjoin_pg::{Type, WorkerPool, WorkerTx};
use std::future::Future;

pub use setjoin_mail_security::worker::dmarc_report::{
    aggregate_xml, gzip_base64, parse_rua, raw_message, records_for_row, ReportRecord,
    INITIAL_DELAY, INTERVAL, NAME,
};

pub struct DmarcReport {
    runner: DmarcReportRunner<GatewayDmarcReportStore>,
}

struct GatewayDmarcReportStore(WorkerPool);

async fn read_snapshot(
    tx: &mut WorkerTx,
    domain: &str,
    uri: &str,
) -> Result<Option<DmarcSnapshot>, String> {
    // Discovery is advisory. Recheck age for this exact pair before including
    // its recent rows. The latest policy and trace lookups share this snapshot.
    let rows = tx
        .query(
            r#"SELECT r.id::text || ':' || r.xmin::text || ':' || r.ctid::text,
                    r.total_count::bigint, r.count_none::bigint, r.count_pass::bigint,
                    r.count_fail::bigint, r.count_temperror::bigint, r.count_permperror::bigint,
                    COALESCE(r.spf_pass_count, 0)::bigint, COALESCE(r.dkim_pass_count, 0)::bigint,
                    floor(EXTRACT(EPOCH FROM r.begin_time))::bigint,
                    floor(EXTRACT(EPOCH FROM r.end_time))::bigint,
                    first_value(COALESCE(NULLIF(r.policy_domain, ''), r.domain)) OVER latest,
                    first_value(COALESCE(r.policy_pct, 100)) OVER latest,
                    (SELECT COALESCE(NULLIF(t.details->>'source_ip', ''), NULLIF(t.remote_host, ''))
                     FROM public.message_trace t
                     WHERE r.total_count > 0 AND t.event = 'received'
                       AND lower(split_part(t.from_addr, '@', 2)) = lower($1)
                       AND t.occurred_at >= date_trunc('second', r.begin_time)
                       AND t.occurred_at < date_trunc('second', r.end_time)
                       AND COALESCE(NULLIF(t.details->>'source_ip', ''), NULLIF(t.remote_host, '')) IS NOT NULL
                     ORDER BY t.occurred_at DESC, t.id DESC LIMIT 1)
             FROM public.dmarc_reports r
             WHERE r.domain COLLATE "C" = $1 AND r.report_uri COLLATE "C" = $2
               AND EXISTS (SELECT 1 FROM public.dmarc_reports
                           WHERE domain COLLATE "C" = $1 AND report_uri COLLATE "C" = $2
                             AND created_at < now() - interval '1 hour')
             WINDOW latest AS (ORDER BY r.end_time DESC, r.id DESC)
             ORDER BY r.begin_time, r.id"#,
            &[(&domain, Type::TEXT), (&uri, Type::TEXT)],
        )
        .await
        .map_err(|e| e.message)?;
    let Some(first) = rows.first() else {
        return Ok(None);
    };
    let mut data = DomainReportData {
        policy_domain: first.try_get(11).map_err(|e| e.to_string())?,
        policy_pct: first.try_get(12).map_err(|e| e.to_string())?,
        policy_p: "none".into(),
        policy_sp: "none".into(),
        policy_adkim: "r".into(),
        policy_aspf: "r".into(),
        rows: Vec::with_capacity(rows.len()),
    };
    let mut versions = Vec::with_capacity(rows.len());
    for row in rows {
        versions.push(row.try_get::<_, String>(0).map_err(|e| e.to_string())?);
        let trace: Option<String> = row.try_get(13).map_err(|e| e.to_string())?;
        data.rows.push(DmarcRowAggregate {
            total: row.try_get(1).map_err(|e| e.to_string())?,
            count_none: row.try_get(2).map_err(|e| e.to_string())?,
            count_pass: row.try_get(3).map_err(|e| e.to_string())?,
            count_fail: row.try_get(4).map_err(|e| e.to_string())?,
            count_temperror: row.try_get(5).map_err(|e| e.to_string())?,
            count_permerror: row.try_get(6).map_err(|e| e.to_string())?,
            spf_pass: row.try_get(7).map_err(|e| e.to_string())?,
            dkim_pass: row.try_get(8).map_err(|e| e.to_string())?,
            begin_epoch: row.try_get(9).map_err(|e| e.to_string())?,
            end_epoch: row.try_get(10).map_err(|e| e.to_string())?,
            source_ip: trace
                .as_deref()
                .and_then(extract_ip)
                .unwrap_or_else(|| "0.0.0.0".into()),
        });
    }
    Ok(Some(DmarcSnapshot {
        data,
        fence: serde_json::to_vec(&versions).map_err(|e| e.to_string())?,
    }))
}

impl DmarcReportStore for GatewayDmarcReportStore {
    fn pending_domain_uris(&self) -> BoxFuture<'_, Result<Vec<(String, String)>, String>> {
        Box::pin(async move {
            let mut tx = self
                .0
                .begin_repeatable_read_only()
                .await
                .map_err(|e| e.message)?;
            let rows = match tx
                .query(
                    "SELECT DISTINCT ON (report_uri COLLATE \"C\", domain COLLATE \"C\") report_uri, domain FROM public.dmarc_reports \
                     WHERE created_at < now() - interval '1 hour' \
                     ORDER BY report_uri COLLATE \"C\", domain COLLATE \"C\"",
                    &[],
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
        uri: &'a str,
    ) -> BoxFuture<'a, Result<Option<DmarcSnapshot>, String>> {
        Box::pin(async move {
            let mut tx = self
                .0
                .begin_repeatable_read_only()
                .await
                .map_err(|e| e.message)?;
            match read_snapshot(&mut tx, domain, uri).await {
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

    fn enqueue_snapshot<'a>(
        &'a self,
        domain: &'a str,
        uri: &'a str,
        snapshot: &'a DmarcSnapshot,
        mail: ReportMail<'a>,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let versions: Vec<String> =
                serde_json::from_slice(&snapshot.fence).map_err(|e| e.to_string())?;
            if versions.is_empty() || versions.len() != snapshot.data.rows.len() {
                return Err("invalid DMARC snapshot fence".into());
            }
            let mut tx = self.0.begin_read_write().await.map_err(|e| e.message)?;
            let result = tx
                .query(
                    "SELECT public.dmarc_report_settle($1, $2, $3, $4, $5, $6, $7)",
                    &[
                        (&domain, Type::TEXT),
                        (&uri, Type::TEXT),
                        (&versions, Type::TEXT_ARRAY),
                        (&mail.message_id, Type::TEXT),
                        (&mail.from, Type::TEXT),
                        (&mail.rcpts, Type::TEXT_ARRAY),
                        (&mail.raw, Type::TEXT),
                    ],
                )
                .await;
            match result {
                Ok(rows) if matches!(rows.as_slice(), [row] if row.try_get::<_, i64>(0).is_ok()) => {
                    tx.commit().await.map_err(|e| e.message)
                }
                other => {
                    let _ = tx.rollback().await;
                    Err(other
                        .err()
                        .map_or_else(|| "missing DMARC queue receipt".to_owned(), |e| e.message))
                }
            }
        })
    }
}

impl DmarcReport {
    pub fn new(pool: WorkerPool, hostname: String) -> Self {
        Self {
            runner: DmarcReportRunner::new(GatewayDmarcReportStore(pool), hostname),
        }
    }

    pub async fn run_until(self, stop: impl Future<Output = ()> + Send) {
        self.runner.run_until(stop).await;
    }

    pub async fn tick(&self) {
        self.runner.tick().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[tokio::test]
    async fn dmarc_report_tick_handles_unreachable_pool() {
        let fast = WorkerPool::from_dsn_with(
            "postgres://u:p@127.0.0.1:1/db",
            1,
            setjoin_pg::Timeouts {
                pool_wait: Duration::from_millis(20),
                create: Duration::from_millis(20),
                statement: Duration::from_millis(20),
            },
        )
        .unwrap();
        let rep = DmarcReport::new(fast, "mail.test".into());
        rep.tick().await;
        assert!(rep
            .runner
            .store()
            .load_snapshot("example.test", "mailto:a@example.test")
            .await
            .is_err());
    }

    async fn observed(pool: &WorkerPool, domain: &str, sender: &str) -> (Vec<String>, i64) {
        let mut tx = pool.begin_repeatable_read_only().await.unwrap();
        let rows = tx
            .query(
                "SELECT ARRAY(SELECT to_jsonb(r)::text FROM public.dmarc_reports r
                              WHERE domain = $1 ORDER BY id),
                        (SELECT count(*) FROM public.outbound_queue WHERE from_addr = $2)",
                &[(&domain, Type::TEXT), (&sender, Type::TEXT)],
            )
            .await
            .unwrap();
        let result = (rows[0].get(0), rows[0].get(1));
        tx.commit().await.unwrap();
        result
    }

    #[tokio::test]
    async fn stale_or_replayed_snapshot_cannot_queue_mail_or_retire_late_rows() {
        let Some(dsn) = std::env::var("DB_WORKER_DSN")
            .ok()
            .filter(|s| !s.trim().is_empty())
        else {
            assert_ne!(std::env::var("REQUIRE_DB").as_deref(), Ok("1"));
            eprintln!("SETJOIN-PG-DB-SKIP (reason=no-dsn) test=dmarc_snapshot");
            return;
        };
        let store = GatewayDmarcReportStore(WorkerPool::from_dsn(&dsn, 1).unwrap());
        let peer = GatewayDmarcReportStore(WorkerPool::from_dsn(&dsn, 1).unwrap());
        let domain = format!("snapshot-{}.test", jiff::Timestamp::now().as_nanosecond());
        let uri = "mailto:reports@dmarc.test!10m";
        let sender = format!("dmarc-reports@{domain}");
        let mut tx = peer.0.begin_read_write().await.unwrap();
        tx.execute(
            "INSERT INTO public.dmarc_reports
             (domain, report_uri, begin_time, end_time, total_count, count_pass, created_at)
             VALUES ($1, $2, '2026-01-01', '2026-01-02', 1, 1, now() - interval '2 hours'),
                    ($1, $2, '2026-01-02', '2026-01-03', 2, 2, now())",
            &[(&domain, Type::TEXT), (&uri, Type::TEXT)],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();

        let mut snapshot = store.load_snapshot(&domain, uri).await.unwrap().unwrap();
        assert_eq!(snapshot.data.rows.len(), 2);
        let versions: Vec<String> = serde_json::from_slice(&snapshot.fence).unwrap();
        let rcpts = ["reports@dmarc.test".to_owned()];
        let message_id = format!("<dmarc@{domain}>");
        let xml = aggregate_xml(
            &domain,
            &domain,
            &domain,
            jiff::Timestamp::now().as_second(),
            snapshot.data.rows[0].begin_epoch,
            snapshot.data.rows[1].end_epoch,
            100,
            &records_for_row("0.0.0.0", 3, 0, 3, 0, 0, 0, 0, 0),
        );
        let raw = raw_message(
            &domain,
            &rcpts[0],
            &domain,
            &message_id,
            &xml,
            "Sat, 03 Jan 2026 00:00:00 +0000",
            "dmarc-test",
        )
        .unwrap();
        let mail = || ReportMail {
            message_id: &message_id,
            from: &sender,
            rcpts: &rcpts,
            raw: &raw,
        };
        let before = observed(&peer.0, &domain, &sender).await;
        assert_eq!((before.0.len(), before.1), (2, 0));
        for fence in [
            vec![],
            b"invalid".to_vec(),
            b"[]".to_vec(),
            serde_json::to_vec(&versions[..1]).unwrap(),
            serde_json::to_vec(&[&versions[0], &versions[0]]).unwrap(),
            serde_json::to_vec(&[versions[0].as_str(), ""]).unwrap(),
        ] {
            snapshot.fence = fence;
            assert!(store
                .enqueue_snapshot(&domain, uri, &snapshot, mail())
                .await
                .is_err());
            assert_eq!(observed(&peer.0, &domain, &sender).await, before);
        }
        snapshot.fence = serde_json::to_vec(&versions).unwrap();
        for (wrong_domain, wrong_uri) in [
            ("elsewhere.test", uri),
            (domain.as_str(), "mailto:reports@dmarc.test"),
        ] {
            assert!(store
                .enqueue_snapshot(wrong_domain, wrong_uri, &snapshot, mail())
                .await
                .is_err());
            assert_eq!(observed(&peer.0, &domain, &sender).await, before);
        }

        // #2126. Even a no-op UPDATE after rendering invalidates the whole pair.
        let mut tx = peer.0.begin_read_write().await.unwrap();
        let changed = tx
            .execute(
                "UPDATE public.dmarc_reports SET total_count = total_count
                 WHERE domain = $1 AND report_uri = $2 AND total_count = 2",
                &[(&domain, Type::TEXT), (&uri, Type::TEXT)],
            )
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(changed, 1);
        assert!(store
            .enqueue_snapshot(&domain, uri, &snapshot, mail())
            .await
            .is_err());
        assert_eq!(observed(&peer.0, &domain, &sender).await, before);
        let refreshed = store.load_snapshot(&domain, uri).await.unwrap().unwrap();
        assert_eq!(refreshed.data, snapshot.data);
        assert_ne!(refreshed.fence, snapshot.fence);

        let mut tx = peer.0.begin_read_write().await.unwrap();
        tx.execute(
            "INSERT INTO public.dmarc_reports
             (domain, report_uri, begin_time, end_time, total_count, count_pass)
             VALUES ($1, $2, '2026-01-03', '2026-01-04', 7, 7)",
            &[(&domain, Type::TEXT), (&uri, Type::TEXT)],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let late = observed(&peer.0, &domain, &sender).await;
        assert_eq!(late.0.len(), 3);
        let (first, second) = tokio::join!(
            store.enqueue_snapshot(&domain, uri, &refreshed, mail()),
            peer.enqueue_snapshot(&domain, uri, &refreshed, mail())
        );
        assert_ne!(first.is_ok(), second.is_ok(), "{first:?}, {second:?}");
        let restarted = GatewayDmarcReportStore(WorkerPool::from_dsn(&dsn, 1).unwrap());
        assert!(restarted
            .load_snapshot(&domain, uri)
            .await
            .unwrap()
            .is_none());
        assert!(restarted
            .enqueue_snapshot(&domain, uri, &refreshed, mail())
            .await
            .is_err());
        assert_eq!(
            observed(&peer.0, &domain, &sender).await,
            (vec![late.0[2].clone()], 1)
        );

        let mut tx = peer.0.begin_read_write().await.unwrap();
        tx.execute(
            "DELETE FROM public.dmarc_reports WHERE domain = $1 AND report_uri = $2",
            &[(&domain, Type::TEXT), (&uri, Type::TEXT)],
        )
        .await
        .unwrap();
        tx.execute(
            "DELETE FROM public.outbound_queue WHERE from_addr = $1 AND message_id = $2",
            &[(&sender, Type::TEXT), (&message_id, Type::TEXT)],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
}
