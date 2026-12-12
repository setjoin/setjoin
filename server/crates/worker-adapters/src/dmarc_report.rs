//! Thin gateway adapter for `dmarc-report`; domain logic lives in
//! `setjoin_mail_security::worker::dmarc_report`.

use setjoin_mail_security::worker::dmarc_report::{
    extract_ip, BoxFuture, DmarcReportRunner, DmarcReportStore, DmarcRowAggregate, DomainReportData,
};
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

impl GatewayDmarcReportStore {
    async fn resolve_source_ip(
        &self,
        tx: &mut WorkerTx,
        domain: &str,
        begin: i64,
        end: i64,
    ) -> String {
        let begin_f = begin as f64;
        let end_f = end as f64;
        let ip = tx
            .query(
                "SELECT COALESCE(NULLIF(details->>'source_ip', ''), NULLIF(remote_host, '')) \
                 FROM message_trace \
                 WHERE event = 'received' \
                   AND lower(split_part(from_addr, '@', 2)) = lower($1) \
                   AND occurred_at >= to_timestamp($2) \
                   AND occurred_at < to_timestamp($3) \
                   AND COALESCE(NULLIF(details->>'source_ip', ''), NULLIF(remote_host, '')) IS NOT NULL \
                 ORDER BY occurred_at DESC, id DESC LIMIT 1",
                &[
                    (&domain, Type::TEXT),
                    (&begin_f, Type::FLOAT8),
                    (&end_f, Type::FLOAT8),
                ],
            )
            .await
            .ok()
            .and_then(|rows| {
                rows.first()
                    .and_then(|r| r.try_get::<_, Option<String>>(0).ok().flatten())
            })
            .and_then(|raw| extract_ip(&raw));
        ip.unwrap_or_else(|| "0.0.0.0".into())
    }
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
                    "SELECT DISTINCT ON (report_uri COLLATE \"C\", domain COLLATE \"C\") report_uri, domain FROM dmarc_reports \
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
            Ok(rows
                .into_iter()
                .filter_map(|r| {
                    Some((
                        r.try_get::<_, String>(0).ok()?,
                        r.try_get::<_, String>(1).ok()?,
                    ))
                })
                .collect())
        })
    }

    fn load_domain_report(
        &self,
        domain: &str,
    ) -> BoxFuture<'_, Result<Option<DomainReportData>, String>> {
        let domain = domain.to_owned();
        Box::pin(async move {
            let mut tx = match self.0.begin_repeatable_read_only().await {
                Ok(tx) => tx,
                Err(e) => return Err(e.message),
            };
            let meta = tx
                .query(
                    "SELECT COALESCE(policy_domain, domain), COALESCE(policy_pct, 100)::int \
                     FROM dmarc_reports WHERE domain = $1 ORDER BY end_time DESC, id DESC LIMIT 1",
                    &[(&domain, Type::TEXT)],
                )
                .await
                .ok();
            let org = meta
                .as_ref()
                .and_then(|rows| rows.first().and_then(|r| r.try_get::<_, String>(0).ok()))
                .filter(|org| !org.is_empty())
                .unwrap_or_else(|| domain.clone());
            let pct = meta
                .as_ref()
                .and_then(|rows| rows.first().and_then(|r| r.try_get::<_, i32>(1).ok()))
                .unwrap_or(100);
            let rows = match tx
                .query(
                    "SELECT total_count::bigint, count_none::bigint, count_pass::bigint, count_fail::bigint, \
                     count_temperror::bigint, count_permperror::bigint, \
                     COALESCE(spf_pass_count, 0)::bigint, COALESCE(dkim_pass_count, 0)::bigint, \
                     floor(EXTRACT(EPOCH FROM begin_time))::bigint, floor(EXTRACT(EPOCH FROM end_time))::bigint \
                     FROM dmarc_reports WHERE domain = $1 ORDER BY begin_time ASC, id ASC",
                    &[(&domain, Type::TEXT)],
                )
                .await
            {
                Ok(rows) => rows,
                Err(e) => {
                    let _ = tx.rollback().await;
                    return Err(e.message);
                }
            };
            if rows.is_empty() {
                tx.commit().await.map_err(|e| e.message)?;
                return Ok(None);
            }
            let mut out_rows = Vec::with_capacity(rows.len());
            for row in &rows {
                let (
                    Ok(total),
                    Ok(count_none),
                    Ok(count_pass),
                    Ok(count_fail),
                    Ok(count_temperror),
                    Ok(count_permerror),
                    Ok(spf_pass),
                    Ok(dkim_pass),
                    Ok(begin_epoch),
                    Ok(end_epoch),
                ) = (
                    row.try_get::<_, i64>(0),
                    row.try_get::<_, i64>(1),
                    row.try_get::<_, i64>(2),
                    row.try_get::<_, i64>(3),
                    row.try_get::<_, i64>(4),
                    row.try_get::<_, i64>(5),
                    row.try_get::<_, i64>(6),
                    row.try_get::<_, i64>(7),
                    row.try_get::<_, i64>(8),
                    row.try_get::<_, i64>(9),
                )
                else {
                    let _ = tx.rollback().await;
                    return Ok(None);
                };
                let source_ip = if total > 0 {
                    self.resolve_source_ip(&mut tx, &domain, begin_epoch, end_epoch)
                        .await
                } else {
                    "0.0.0.0".into()
                };
                out_rows.push(DmarcRowAggregate {
                    total,
                    count_none,
                    count_pass,
                    count_fail,
                    count_temperror,
                    count_permerror,
                    spf_pass,
                    dkim_pass,
                    begin_epoch,
                    end_epoch,
                    source_ip,
                });
            }
            tx.commit().await.map_err(|e| e.message)?;
            Ok(Some(DomainReportData {
                policy_domain: org,
                policy_pct: pct,
                policy_p: "none".into(),
                policy_sp: "none".into(),
                policy_adkim: "r".into(),
                policy_aspf: "r".into(),
                rows: out_rows,
            }))
        })
    }

    fn enqueue_and_delete<'a>(
        &'a self,
        domain: &'a str,
        message_id: &'a str,
        from: &'a str,
        rcpts: &'a [String],
        raw: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        let rcpts = rcpts.to_vec();
        Box::pin(async move {
            let mut tx = self.0.begin_read_write().await.map_err(|e| e.message)?;
            if let Err(e) = tx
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
                .await
            {
                let _ = tx.rollback().await;
                return Err(e.message);
            }
            if let Err(e) = tx.commit().await {
                return Err(e.message);
            }
            if let Ok(mut tx) = self.0.begin_read_write().await {
                let res = tx
                    .execute(
                        "DELETE FROM dmarc_reports WHERE domain = $1",
                        &[(&domain, Type::TEXT)],
                    )
                    .await;
                match res {
                    Ok(_) => {
                        if let Err(e) = tx.commit().await {
                            eprintln!(
                                "dmarc-report: cleanup delete commit failed for {domain}: {}",
                                e.message
                            );
                        }
                    }
                    Err(_) => {
                        let _ = tx.rollback().await;
                    }
                }
            }
            Ok(())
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
            .load_domain_report("example.test")
            .await
            .is_err());
    }
}
