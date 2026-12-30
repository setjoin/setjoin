//! `dmarc-report` (#324, #245, #684): RFC 7489 aggregate DMARC report worker.
//! Five minutes after start and then every 24 hours it builds one RFC 7489
//! aggregate report per `(report_uri, domain)` older than an hour, gzip-compresses
//! and base64-encodes the XML attachment, queues it as an inline-raw outbound
//! email, and passes the original observations to [`DmarcReportStore`] for retirement.

use super::ReportMail;
use crate::dmarc_report_quota::{parse_destination, Destination};
use crate::dmarc_rua_parser;
use flate2::{Compression, GzBuilder};
use setjoin_http_wire::xml_escape as escape;
use std::{future::Future, io::Write, net::IpAddr, pin::Pin, time::Duration};

pub const NAME: &str = "dmarc-report";
pub const INITIAL_DELAY: Duration = Duration::from_secs(300);
pub const INTERVAL: Duration = Duration::from_secs(24 * 3600);
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DmarcRowAggregate {
    pub total: i64,
    pub count_none: i64,
    pub count_pass: i64,
    pub count_fail: i64,
    pub count_temperror: i64,
    pub count_permerror: i64,
    pub spf_pass: i64,
    pub dkim_pass: i64,
    pub begin_epoch: i64,
    pub end_epoch: i64,
    pub source_ip: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainReportData {
    pub policy_domain: String,
    pub policy_pct: i32,
    pub policy_p: String,
    pub policy_sp: String,
    pub policy_adkim: String,
    pub policy_aspf: String,
    pub rows: Vec<DmarcRowAggregate>,
}

pub struct DmarcSnapshot {
    pub data: DomainReportData,
    /// Opaque row identities and versions from the same read, when supported.
    pub fence: Option<Vec<u8>>,
}

pub trait DmarcReportStore: Send + Sync {
    fn pending_domain_uris(&self) -> BoxFuture<'_, Result<Vec<(String, String)>, String>>;
    fn load_domain_report(
        &self,
        domain: &str,
    ) -> BoxFuture<'_, Result<Option<DomainReportData>, String>>;
    fn enqueue_and_delete<'a>(
        &'a self,
        domain: &'a str,
        message_id: &'a str,
        from: &'a str,
        rcpts: &'a [String],
        raw: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;

    /// Fenced stores select only observations for this domain and report URI.
    fn load_snapshot<'a>(
        &'a self,
        domain: &'a str,
        _uri: &'a str,
    ) -> BoxFuture<'a, Result<Option<DmarcSnapshot>, String>> {
        Box::pin(async move {
            Ok(self
                .load_domain_report(domain)
                .await?
                .map(|data| DmarcSnapshot { data, fence: None }))
        })
    }

    /// Snapshot-aware stores must compare the scoped observations and enqueue
    /// and retire them in one reducer. The legacy combined operation can only
    /// detect drift up to the last read, not concurrent writes during commit.
    fn enqueue_snapshot<'a>(
        &'a self,
        domain: &'a str,
        uri: &'a str,
        snapshot: &'a DmarcSnapshot,
        mail: ReportMail<'a>,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            if snapshot.fence.is_some() {
                return Err("DMARC snapshot retirement unavailable".into());
            }
            let pending = self.pending_domain_uris().await?;
            if !pending.iter().any(|(u, d)| u == uri && d == domain)
                || self.load_domain_report(domain).await?.as_ref() != Some(&snapshot.data)
            {
                return Err("DMARC report snapshot changed".into());
            }
            self.enqueue_and_delete(domain, mail.message_id, mail.from, mail.rcpts, mail.raw)
                .await
        })
    }
}

fn warn(what: &str, error: impl std::fmt::Display) {
    eprintln!("dmarc report worker: {what}: {error}");
}

pub fn parse_rua(rua: &str) -> String {
    report_destination(rua).map_or_else(String::new, |target| target.mailbox)
}

fn report_destination(rua: &str) -> Option<Destination> {
    for uri in rua.split(',') {
        let uri = uri.trim_matches(' ');
        if uri
            .split_once(':')
            .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("mailto"))
        {
            return parse_destination(uri).ok();
        }
    }
    None
}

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
        if spf_pass < 0 || dkim_pass < 0 {
            return out;
        }
        let (spf_only, dkim_only) = if spf_pass == 0 && dkim_pass == 0 {
            (0, 0)
        } else {
            (
                count_pass - dkim_pass.min(count_pass),
                count_pass - spf_pass.min(count_pass),
            )
        };
        // Subtract the exclusive counts so overlapping passes cannot overflow i64.
        let both = count_pass - spf_only - dkim_only;
        if both < 0 {
            return out;
        }
        for (count, dkim, spf) in [
            (both, "pass", "pass"),
            (spf_only, "fail", "pass"),
            (dkim_only, "pass", "fail"),
        ] {
            if count > 0 {
                out.push(ReportRecord {
                    source_ip: ip.clone(),
                    count,
                    disposition: "none",
                    eval_dkim: dkim,
                    eval_spf: spf,
                    auth_dkim: dkim,
                    auth_spf: spf,
                });
            }
        }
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
    let policy = DomainReportData {
        policy_domain: org.to_owned(),
        policy_pct: pct,
        policy_p: "none".into(),
        policy_sp: String::new(),
        policy_adkim: "r".into(),
        policy_aspf: "r".into(),
        rows: Vec::new(),
    };
    render_aggregate_xml(hostname, domain, now_unix, begin, end, &policy, records)
}

fn render_aggregate_xml(
    hostname: &str,
    domain: &str,
    now_unix: i64,
    begin: i64,
    end: i64,
    policy: &DomainReportData,
    records: &[ReportRecord],
) -> String {
    let org = escape(if policy.policy_domain.is_empty() {
        domain
    } else {
        &policy.policy_domain
    });
    let header_from = escape(domain);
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
    ];
    for (tag, value) in [
        ("adkim", &policy.policy_adkim),
        ("aspf", &policy.policy_aspf),
        ("p", &policy.policy_p),
        ("sp", &policy.policy_sp),
    ] {
        if !value.is_empty() {
            lines.push((2, format!("<{tag}>{}</{tag}>", value.to_ascii_lowercase())));
        }
    }
    lines.push((2, format!("<pct>{}</pct>", policy.policy_pct)));
    lines.push((1, "</policy_published>".into()));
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
            (2, "<identifiers>".into()),
            (3, format!("<header_from>{header_from}</header_from>")),
            (2, "</identifiers>".into()),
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

pub fn gzip_base64(xml: &str) -> std::io::Result<String> {
    let mut encoder = GzBuilder::new()
        .filename("dmarc.xml")
        .mtime(0)
        .write(Vec::new(), Compression::default());
    encoder.write_all(xml.as_bytes())?;
    Ok(super::folded_base64(&encoder.finish()?))
}

pub fn raw_message(
    hostname: &str,
    to: &str,
    domain: &str,
    message_id: &str,
    xml: &str,
    date: &str,
    boundary: &str,
) -> std::io::Result<String> {
    if [hostname, to, domain, message_id, date, boundary]
        .iter()
        .any(|value| value.chars().any(|c| c.is_control() && c != '\t'))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid DMARC report header",
        ));
    }
    let encoded = gzip_base64(xml)?;
    Ok(format!(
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
    ))
}

pub struct DmarcReportRunner<S> {
    store: S,
    hostname: String,
    running: tokio::sync::Mutex<()>,
}

impl<S: DmarcReportStore> DmarcReportRunner<S> {
    pub fn new(store: S, hostname: String) -> Self {
        Self {
            store,
            hostname,
            running: tokio::sync::Mutex::new(()),
        }
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub async fn run_until(self, stop: impl Future<Output = ()> + Send) {
        tokio::pin!(stop);
        let mut delay = INITIAL_DELAY;
        loop {
            tokio::select! {biased; _ = &mut stop => return, _ = tokio::time::sleep(delay) => {}}
            tokio::select! {biased; _ = &mut stop => return, _ = self.tick() => {}}
            delay = INTERVAL;
        }
    }

    pub async fn tick(&self) {
        let _guard = self.running.lock().await;
        let from = format!("dmarc-reports@{}", self.hostname);
        if !dmarc_rua_parser::mailbox(&from) {
            eprintln!("dmarc report worker: invalid report sender");
            return;
        }
        let rows = match self.store.pending_domain_uris().await {
            Ok(rows) => rows,
            Err(e) => return warn("query failed", e),
        };
        for (uri, domain) in rows {
            let Some(target) = report_destination(&uri) else {
                eprintln!("dmarc report worker: skipping invalid or unsupported RUA");
                continue;
            };
            if !dmarc_rua_parser::domain(&domain) {
                continue;
            }
            let Ok(Some(snapshot)) = self.store.load_snapshot(&domain, &uri).await else {
                continue;
            };
            if snapshot.fence.as_ref().is_some_and(Vec::is_empty) {
                continue;
            }
            let Some(xml) = self.build(&domain, &snapshot.data) else {
                continue;
            };
            let now = jiff::Timestamp::now();
            let message_id = format!(
                "<dmarc-report-{domain}-{}@{}>",
                now.as_second(),
                self.hostname
            );
            let Ok(raw) = raw_message(
                &self.hostname,
                &target.mailbox,
                &domain,
                &message_id,
                &xml,
                &now.to_zoned(jiff::tz::TimeZone::UTC)
                    .strftime("%a, %d %b %Y %H:%M:%S +0000")
                    .to_string(),
                &format!("dmarc-{}", now.as_nanosecond()),
            ) else {
                eprintln!("dmarc report worker: report encoding failed");
                continue;
            };
            if raw.len() as u64 > target.max_bytes {
                eprintln!("dmarc report worker: encoded report exceeds RUA size limit");
                continue;
            }
            let rcpts = vec![target.mailbox];
            let mail = ReportMail {
                message_id: &message_id,
                from: &from,
                rcpts: &rcpts,
                raw: &raw,
            };
            if let Err(e) = self
                .store
                .enqueue_snapshot(&domain, &uri, &snapshot, mail)
                .await
            {
                warn(&format!("enqueue failed for {domain}"), e);
            }
        }
    }

    fn build(&self, domain: &str, data: &DomainReportData) -> Option<String> {
        let disposition = |v: &str| {
            matches!(
                v.to_ascii_lowercase().as_str(),
                "none" | "quarantine" | "reject"
            )
        };
        let alignment = |v: &str| matches!(v, "" | "r" | "s" | "R" | "S");
        if data.rows.is_empty()
            || (!data.policy_domain.is_empty() && !dmarc_rua_parser::domain(&data.policy_domain))
            || !(0..=100).contains(&data.policy_pct)
            || !disposition(&data.policy_p)
            || (!data.policy_sp.is_empty() && !disposition(&data.policy_sp))
            || !alignment(&data.policy_adkim)
            || !alignment(&data.policy_aspf)
        {
            return None;
        }
        let mut total_all = 0i64;
        let mut min_begin = i64::MAX;
        let mut max_end = i64::MIN;
        let mut records = Vec::new();
        for row in &data.rows {
            let outcomes = [
                row.count_none,
                row.count_pass,
                row.count_fail,
                row.count_temperror,
                row.count_permerror,
            ];
            let accounted = outcomes.into_iter().try_fold(0i64, i64::checked_add)?;
            if outcomes.iter().any(|&n| n < 0)
                || !(0..=row.total).contains(&row.spf_pass)
                || !(0..=row.total).contains(&row.dkim_pass)
                || (accounted != 0 && accounted != row.total)
            {
                return None;
            }
            if row.total == 0 {
                continue;
            }
            if row.begin_epoch < 0
                || row.begin_epoch >= row.end_epoch
                || row.end_epoch > MAX_UNIX_SECONDS
                || row.source_ip.parse::<IpAddr>().is_err()
            {
                return None;
            }
            total_all = total_all.checked_add(row.total)?;
            min_begin = min_begin.min(row.begin_epoch);
            max_end = max_end.max(row.end_epoch);
            let row_records = records_for_row(
                &row.source_ip,
                row.total,
                row.count_none,
                row.count_pass,
                row.count_fail,
                row.count_temperror,
                row.count_permerror,
                row.spf_pass,
                row.dkim_pass,
            );
            if row_records.is_empty() {
                return None;
            }
            records.extend(row_records);
        }
        if total_all == 0 || records.is_empty() {
            return None;
        }
        Some(render_aggregate_xml(
            &self.hostname,
            domain,
            jiff::Timestamp::now().as_second(),
            min_begin,
            max_end,
            data,
            &records,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use flate2::read::GzDecoder;
    use std::io::Read;

    #[test]
    fn rua_preserves_the_first_mailbox_and_its_binary_size_limit() {
        let rua = "https://example.test, MAILTO:Reports@example.test!2K,mailto:b@example.test";
        let target = report_destination(rua).unwrap();
        assert_eq!(target.mailbox, "Reports@example.test");
        assert_eq!(target.max_bytes, 2048);
        assert_eq!(parse_rua(rua), target.mailbox);
        assert_eq!(parse_rua("mailto:a@example.test"), "a@example.test");
        assert!(parse_rua("mailto:a@example.test!bad,mailto:b@example.test").is_empty());
    }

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
        )
        .unwrap();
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
        let summary = crate::dmarc_rua_parser::parse_report(decoded.as_bytes()).unwrap();
        assert_eq!(summary.record_count, 2);
        assert_eq!((summary.dmarc_pass, summary.dmarc_fail), (3, 2));
    }

    #[test]
    fn extract_ip_parses_v4_v6_and_socket_addrs() {
        assert_eq!(extract_ip("203.0.113.7"), Some("203.0.113.7".into()));
        assert_eq!(extract_ip("203.0.113.7:2525"), Some("203.0.113.7".into()));
        assert_eq!(extract_ip("[2001:db8::5]:25"), Some("2001:db8::5".into()));
        assert_eq!(extract_ip("2001:db8::5"), Some("2001:db8::5".into()));
        assert_eq!(extract_ip("mail.example.test"), None);
    }

    #[test]
    fn records_distinguish_permanent_errors_from_uncategorized_reports() {
        let source = "2001:db8::4";
        let expected = |count, auth| ReportRecord {
            source_ip: source.to_owned(),
            count,
            disposition: "none",
            eval_dkim: "fail",
            eval_spf: "fail",
            auth_dkim: auth,
            auth_spf: auth,
        };
        let mixed = records_for_row(source, 5, 0, 0, 0, 2, 3, 0, 0);
        assert_eq!(mixed, [expected(2, "temperror"), expected(3, "permerror")]);
        assert_eq!(
            records_for_row(source, 8, 0, 0, 0, 0, 0, 0, 0),
            [expected(8, "none")]
        );
        assert!(records_for_row(source, 0, 0, 0, 0, 0, 0, 0, 0).is_empty());
    }

    #[test]
    fn report_preserves_unicode_and_encodes_control_characters() {
        assert_eq!(extract_ip("   "), None);
        assert_eq!(
            extract_ip(" [2001:0db8::001] ").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(extract_ip("[mail.example.test]"), None);
        assert_eq!(
            escape("公司\tA & 'B'\n<C>\"D\"\r\u{7}"),
            "公司&#x9;A &amp; &#39;B&#39;&#xA;&lt;C&gt;&#34;D&#34;&#xD;\u{fffd}"
        );
    }
}
