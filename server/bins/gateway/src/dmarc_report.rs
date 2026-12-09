//! `dmarc-report` (#324, #245): RFC 7489 aggregate DMARC report worker. Five minutes
//! after start and then every 24 hours it builds one RFC 7489 aggregate report per
//! `(report_uri, domain)` older than an hour, gzip-compresses and base64-encodes the
//! XML attachment, queues it as an inline-raw outbound email, and deletes that domain's
//! rows. Writes run on the worker credential (`setjoin_worker`).
use base64::Engine as _;
use flate2::{Compression, GzBuilder};
use setjoin_pg::{Type, WorkerPool, WorkerTx};
use std::{future::Future, io::Write, net::IpAddr, time::Duration};

pub const NAME: &str = "dmarc-report";
pub const INITIAL_DELAY: Duration = Duration::from_secs(300);
pub const INTERVAL: Duration = Duration::from_secs(24 * 3600);

pub struct DmarcReport {
    pool: WorkerPool,
    hostname: String,
}

fn warn(what: &str, error: impl std::fmt::Display) {
    eprintln!("dmarc report worker: {what}: {error}");
}

/// `parseRUA`: the first `mailto:` URI of a comma list, size limit (`!10m`) stripped.
pub fn parse_rua(rua: &str) -> String {
    for uri in rua.split(',') {
        let uri = uri.trim();
        if let Some(email) = uri.strip_prefix("mailto:") {
            return email.split('!').next().unwrap_or("").to_owned();
        }
    }
    String::new()
}

/// `encoding/xml`'s `EscapeText`.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '"' => out.push_str("&#34;"),
            '\'' => out.push_str("&#39;"),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c if matches!(c, '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}') => {
                out.push(c)
            }
            _ => out.push('\u{FFFD}'),
        }
    }
    out
}

/// One RFC 7489 `<record>` entry in a DMARC aggregate report (#245).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportRecord {
    pub source_ip: String,
    pub count: i64,
    pub disposition: &'static str,
    pub eval_dkim: &'static str,
    pub eval_spf: &'static str,
    pub auth_dkim: &'static str,
    pub auth_spf: &'static str,
}

/// Extract a bare IPv4/IPv6 address from `message_trace.remote_host` or
/// `details->>'source_ip'` (stripping optional `:port` or `[ipv6]:port`).
pub fn extract_ip(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
        return Some(sock.ip().to_string());
    }
    if let Some(bracketed) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if let Ok(ip) = bracketed.parse::<IpAddr>() {
            return Some(ip.to_string());
        }
    }
    None
}

/// Build accurate per-outcome `<record>` entries for one `dmarc_reports` row (#245)
/// instead of collapsing passing and failing messages into one `fail` record.
#[allow(clippy::too_many_arguments)]
pub fn records_for_row(
    source_ip: &str,
    total: i64,
    count_none: i64,
    count_pass: i64,
    count_fail: i64,
    count_temperror: i64,
    count_permerror: i64,
    spf_pass: i64,
    dkim_pass: i64,
) -> Vec<ReportRecord> {
    let mut out = Vec::new();
    let ip = source_ip.to_owned();
    if count_pass > 0 {
        let (dkim, spf) = if spf_pass > 0 || dkim_pass > 0 {
            (
                if dkim_pass > 0 { "pass" } else { "fail" },
                if spf_pass > 0 { "pass" } else { "fail" },
            )
        } else {
            ("pass", "pass")
        };
        out.push(ReportRecord {
            source_ip: ip.clone(),
            count: count_pass,
            disposition: "none",
            eval_dkim: dkim,
            eval_spf: spf,
            auth_dkim: dkim,
            auth_spf: spf,
        });
    }
    if count_fail > 0 {
        out.push(ReportRecord {
            source_ip: ip.clone(),
            count: count_fail,
            disposition: "none",
            eval_dkim: "fail",
            eval_spf: "fail",
            auth_dkim: "fail",
            auth_spf: "fail",
        });
    }
    if count_none > 0 {
        out.push(ReportRecord {
            source_ip: ip.clone(),
            count: count_none,
            disposition: "none",
            eval_dkim: "fail",
            eval_spf: "fail",
            auth_dkim: "none",
            auth_spf: "none",
        });
    }
    if count_temperror > 0 {
        out.push(ReportRecord {
            source_ip: ip.clone(),
            count: count_temperror,
            disposition: "none",
            eval_dkim: "fail",
            eval_spf: "fail",
            auth_dkim: "temperror",
            auth_spf: "temperror",
        });
    }
    if count_permerror > 0 {
        out.push(ReportRecord {
            source_ip: ip.clone(),
            count: count_permerror,
            disposition: "none",
            eval_dkim: "fail",
            eval_spf: "fail",
            auth_dkim: "permerror",
            auth_spf: "permerror",
        });
    }
    if out.is_empty() && total > 0 {
        out.push(ReportRecord {
            source_ip: ip,
            count: total,
            disposition: "none",
            eval_dkim: "fail",
            eval_spf: "fail",
            auth_dkim: "none",
            auth_spf: "none",
        });
    }
    out
}

/// The aggregate report as RFC 7489 XML with per-row `<record>` entries (#245).
#[allow(clippy::too_many_arguments)]
pub fn aggregate_xml(
    org: &str,
    hostname: &str,
    domain: &str,
    now_unix: i64,
    begin: i64,
    end: i64,
    pct: i32,
    records: &[ReportRecord],
) -> String {
    let org = escape(org);
    let mut lines: Vec<(usize, String)> = vec![
        (0, "<feedback>".into()),
        (1, "<version>1</version>".into()),
        (1, "<report_metadata>".into()),
        (2, format!("<org_name>{org}</org_name>")),
        (
            2,
            format!(
                "<email>{}</email>",
                escape(&format!("dmarc-reports@{hostname}"))
            ),
        ),
        (
            2,
            format!(
                "<report_id>{}</report_id>",
                escape(&format!("{domain}.{now_unix}"))
            ),
        ),
        (2, "<date_range>".into()),
        (3, format!("<begin>{begin}</begin>")),
        (3, format!("<end>{end}</end>")),
        (2, "</date_range>".into()),
        (1, "</report_metadata>".into()),
        (1, "<policy_published>".into()),
        (2, format!("<domain>{org}</domain>")),
        (2, "<adkim>r</adkim>".into()),
        (2, "<aspf>r</aspf>".into()),
        (2, "<p>none</p>".into()),
        (2, format!("<pct>{pct}</pct>")),
        (1, "</policy_published>".into()),
    ];
    for rec in records {
        lines.extend([
            (1, "<record>".into()),
            (2, "<row>".into()),
            (
                3,
                format!("<source_ip>{}</source_ip>", escape(&rec.source_ip)),
            ),
            (3, format!("<count>{}</count>", rec.count)),
            (3, "<policy_evaluated>".into()),
            (4, format!("<disposition>{}</disposition>", rec.disposition)),
            (4, format!("<dkim>{}</dkim>", rec.eval_dkim)),
            (4, format!("<spf>{}</spf>", rec.eval_spf)),
            (3, "</policy_evaluated>".into()),
            (2, "</row>".into()),
            (2, "<auth_results>".into()),
            (3, "<dkim>".into()),
            (4, format!("<domain>{org}</domain>")),
            (4, format!("<result>{}</result>", rec.auth_dkim)),
            (3, "</dkim>".into()),
            (3, "<spf>".into()),
            (4, format!("<domain>{org}</domain>")),
            (4, format!("<result>{}</result>", rec.auth_spf)),
            (3, "</spf>".into()),
            (2, "</auth_results>".into()),
            (1, "</record>".into()),
        ]);
    }
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    for (depth, line) in lines {
        out.push_str(&"  ".repeat(depth));
        out.push_str(&line);
        out.push('\n');
    }
    out.push_str("</feedback>");
    out
}

/// Gzip-compress XML with deterministic header metadata (`mtime=0`) and encode
/// as RFC 2045 76-character CRLF-folded base64 (#245).
pub fn gzip_base64(xml: &str) -> String {
    let mut encoder = GzBuilder::new()
        .filename("dmarc.xml")
        .mtime(0)
        .write(Vec::new(), Compression::default());
    encoder
        .write_all(xml.as_bytes())
        .expect("in-memory gzip write cannot fail");
    let compressed = encoder.finish().expect("in-memory gzip finish cannot fail");
    let b64 = base64::engine::general_purpose::STANDARD.encode(&compressed);
    let mut folded = String::with_capacity(b64.len() + b64.len() / 38);
    for (idx, chunk) in b64.as_bytes().chunks(76).enumerate() {
        if idx > 0 {
            folded.push_str("\r\n");
        }
        folded.push_str(std::str::from_utf8(chunk).expect("ASCII base64"));
    }
    folded
}

/// The RFC 5322 message queued inline with a real gzipped + base64-encoded
/// `dmarc.xml.gz` attachment (#245).
pub fn raw_message(
    hostname: &str,
    to: &str,
    domain: &str,
    message_id: &str,
    xml: &str,
    date: &str,
    boundary: &str,
) -> String {
    let encoded = gzip_base64(xml);
    format!(
        "From: DMARC Reporter <dmarc-reports@{hostname}>\r\n\
To: {to}\r\n\
Subject: Report Domain: {domain} Submitter: {hostname}\r\n\
Date: {date}\r\n\
Message-ID: {message_id}\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary={boundary}\r\n\
\r\n\
--{boundary}\r\n\
Content-Type: text/plain; charset=utf-8\r\n\r\n\
This is a DMARC aggregate report for {domain}.\r\n\
\r\n\
--{boundary}\r\n\
Content-Type: application/gzip\r\n\
Content-Disposition: attachment; filename=dmarc.xml.gz\r\n\
Content-Transfer-Encoding: base64\r\n\r\n\
{encoded}\r\n--{boundary}--\r\n"
    )
}

impl DmarcReport {
    pub fn new(pool: WorkerPool, hostname: String) -> Self {
        Self { pool, hostname }
    }

    /// Go's `Run`: first report after five minutes, then 24 hours after each finished pass.
    pub async fn run_until(self, stop: impl Future<Output = ()> + Send) {
        tokio::pin!(stop);
        let mut delay = INITIAL_DELAY;
        loop {
            tokio::select! {biased; _ = &mut stop => return, _ = tokio::time::sleep(delay) => {}}
            tokio::select! {biased; _ = &mut stop => return, _ = self.tick() => {}}
            delay = INTERVAL;
        }
    }

    /// One `sendReports` pass. Public: the oracle drives exactly one tick.
    pub async fn tick(&self) {
        let mut tx = match self.pool.begin_repeatable_read_only().await {
            Ok(tx) => tx,
            Err(e) => return warn("connect failed", &e.message),
        };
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
                return warn("query failed", &e.message);
            }
        };
        if let Err(e) = tx.commit().await {
            return warn("query commit failed", &e.message);
        }
        for row in rows {
            let (Ok(uri), Ok(domain)) = (row.try_get::<_, String>(0), row.try_get::<_, String>(1))
            else {
                continue;
            };
            let email = parse_rua(&uri);
            if email.is_empty() {
                eprintln!("dmarc report worker: skipping non-mailto RUA {uri}");
                continue;
            }
            let Some(xml) = self.build(&domain).await else {
                continue;
            };
            let now = jiff::Timestamp::now();
            let message_id = format!(
                "<dmarc-report-{domain}-{}@{}>",
                now.as_second(),
                self.hostname
            );
            let raw = raw_message(
                &self.hostname,
                &email,
                &domain,
                &message_id,
                &xml,
                &now.to_zoned(jiff::tz::TimeZone::UTC)
                    .strftime("%a, %d %b %Y %H:%M:%S +0000")
                    .to_string(),
                &format!("dmarc-{}", now.as_nanosecond()),
            );
            let from = format!("dmarc-reports@{}", self.hostname);
            let rcpts = vec![email.clone()];
            let mut tx = match self.pool.begin_read_write().await {
                Ok(tx) => tx,
                Err(e) => {
                    warn(&format!("enqueue failed for {domain}"), &e.message);
                    continue;
                }
            };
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
                warn(&format!("enqueue failed for {domain}"), &e.message);
                continue;
            }
            if let Err(e) = tx.commit().await {
                warn(&format!("enqueue failed for {domain}"), &e.message);
                continue;
            }
            // Go ignores the DELETE's error.
            if let Ok(mut tx) = self.pool.begin_read_write().await {
                match tx
                    .execute(
                        "DELETE FROM dmarc_reports WHERE domain = $1",
                        &[(&domain, Type::TEXT)],
                    )
                    .await
                {
                    Ok(_) => {
                        if let Err(e) = tx.commit().await {
                            eprintln!(
                                "dmarc report: cleanup for {domain} failed to commit: {}",
                                e.message
                            );
                        }
                    }
                    Err(_) => {
                        let _ = tx.rollback().await;
                    }
                }
            }
        }
    }

    /// `buildAggregateXML` (#245): deterministic org-name lookup (`ORDER BY end_time DESC, id DESC`),
    /// real `source_ip` resolution from `message_trace` when available, and per-row
    /// `dkim`/`spf` outcome records. `None` means no data to report.
    async fn build(&self, domain: &str) -> Option<String> {
        let mut tx = self.pool.begin_repeatable_read_only().await.ok()?;
        let out = self.build_in_tx(&mut tx, domain).await;
        if out.is_some() {
            if let Err(e) = tx.commit().await {
                eprintln!(
                    "dmarc report: snapshot for {domain} failed to commit: {}",
                    e.message
                );
                return None;
            }
        } else {
            let _ = tx.rollback().await;
        }
        out
    }

    async fn build_in_tx(&self, tx: &mut WorkerTx, domain: &str) -> Option<String> {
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
            .unwrap_or_else(|| domain.to_owned());
        let pct = meta
            .as_ref()
            .and_then(|rows| rows.first().and_then(|r| r.try_get::<_, i32>(1).ok()))
            .unwrap_or(100);
        let rows = tx
            .query(
                "SELECT total_count::bigint, count_none::bigint, count_pass::bigint, count_fail::bigint, \
                 count_temperror::bigint, count_permperror::bigint, \
                 COALESCE(spf_pass_count, 0)::bigint, COALESCE(dkim_pass_count, 0)::bigint, \
                 floor(EXTRACT(EPOCH FROM begin_time))::bigint, floor(EXTRACT(EPOCH FROM end_time))::bigint \
                 FROM dmarc_reports WHERE domain = $1 ORDER BY begin_time ASC, id ASC",
                &[(&domain, Type::TEXT)],
            )
            .await
            .ok()?;
        if rows.is_empty() {
            return None;
        }
        let mut total_all = 0i64;
        let mut min_begin = i64::MAX;
        let mut max_end = i64::MIN;
        let mut records = Vec::new();
        for row in &rows {
            let total = row.try_get::<_, i64>(0).ok()?;
            let count_none = row.try_get::<_, i64>(1).ok()?;
            let count_pass = row.try_get::<_, i64>(2).ok()?;
            let count_fail = row.try_get::<_, i64>(3).ok()?;
            let count_temperror = row.try_get::<_, i64>(4).ok()?;
            let count_permerror = row.try_get::<_, i64>(5).ok()?;
            let spf_pass = row.try_get::<_, i64>(6).ok()?;
            let dkim_pass = row.try_get::<_, i64>(7).ok()?;
            let begin = row.try_get::<_, i64>(8).ok()?;
            let end = row.try_get::<_, i64>(9).ok()?;
            total_all += total;
            min_begin = min_begin.min(begin);
            max_end = max_end.max(end);
            if total <= 0 {
                continue;
            }
            let source_ip = self.resolve_source_ip(tx, domain, begin, end).await;
            records.extend(records_for_row(
                &source_ip,
                total,
                count_none,
                count_pass,
                count_fail,
                count_temperror,
                count_permerror,
                spf_pass,
                dkim_pass,
            ));
        }
        if total_all == 0 || records.is_empty() {
            return None;
        }
        Some(aggregate_xml(
            &org,
            &self.hostname,
            domain,
            jiff::Timestamp::now().as_second(),
            min_begin,
            max_end,
            pct,
            &records,
        ))
    }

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

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::GzDecoder;
    use std::io::Read;

    #[test]
    fn raw_message_gzips_and_base64_encodes_xml() {
        let recs = records_for_row("203.0.113.42", 5, 0, 3, 2, 0, 0, 3, 0);
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].source_ip, "203.0.113.42");
        assert_eq!(recs[0].count, 3);
        assert_eq!(recs[0].eval_spf, "pass");
        assert_eq!(recs[0].eval_dkim, "fail");
        assert_eq!(recs[1].count, 2);
        assert_eq!(recs[1].eval_spf, "fail");
        assert_eq!(recs[1].eval_dkim, "fail");

        let xml = aggregate_xml(
            "example.test",
            "mx.example.test",
            "example.test",
            1700000000,
            1699900000,
            1699986400,
            100,
            &recs,
        );
        let msg = raw_message(
            "mx.example.test",
            "rua@example.test",
            "example.test",
            "<id@mx.example.test>",
            &xml,
            "Tue, 14 Nov 2023 00:00:00 +0000",
            "dmarc-1",
        );
        assert!(msg.contains("Content-Disposition: attachment; filename=dmarc.xml.gz\r\n"));
        assert!(
            !msg.contains("<feedback>"),
            "raw XML must not appear unencoded"
        );

        let marker = "Content-Transfer-Encoding: base64\r\n\r\n";
        let start = msg.find(marker).expect("base64 part") + marker.len();
        let end = msg[start..]
            .find("\r\n--dmarc-1--")
            .expect("closing boundary")
            + start;
        let b64: String = msg[start..end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let gz = base64::engine::general_purpose::STANDARD
            .decode(&b64)
            .expect("valid base64");
        let mut decoded = String::new();
        GzDecoder::new(&gz[..])
            .read_to_string(&mut decoded)
            .expect("valid gzip");
        assert_eq!(decoded, xml);
    }

    #[test]
    fn extract_ip_parses_v4_v6_and_socket_addrs() {
        assert_eq!(extract_ip("203.0.113.7"), Some("203.0.113.7".into()));
        assert_eq!(extract_ip("203.0.113.7:2525"), Some("203.0.113.7".into()));
        assert_eq!(extract_ip("[2001:db8::5]:25"), Some("2001:db8::5".into()));
        assert_eq!(extract_ip("2001:db8::5"), Some("2001:db8::5".into()));
        assert_eq!(extract_ip("mail.example.test"), None);
    }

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
        assert!(rep.build("example.test").await.is_none());
    }
}
