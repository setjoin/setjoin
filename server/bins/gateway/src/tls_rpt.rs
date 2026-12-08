//! `tls-rpt-report` (#323, #282): the daily TLS-RPT (RFC 8460) report worker.
//!
//! Waits ten minutes, then every 24 hours reads yesterday's `tls_rpt_sessions` rows,
//! builds one report per (policy domain, report URI) pair, and tries each comma-separated
//! `rua=` URI in order:
//! - `https://`: POSTs `application/tlsrpt+json` via the SSRF-guarded client (no redirects),
//!   succeeding only on HTTP 2xx.
//! - `mailto:`: validates recipient/domain, enforces any `!size` cap, wraps gzip+base64 at
//!   76 chars, and enqueues an RFC 8460 `multipart/report; report-type="tlsrpt"` message into
//!   `outbound_queue`.
//!
//! Deletes that domain's session rows only after a URI succeeds; keeps rows if all fail.
//! Launches only when `feature.tls_rpt` is enabled (default ON).
use serde_json::{json, Value};
use setjoin_pg::{Type, WorkerPool};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

pub const NAME: &str = "tls-rpt-report";
/// Go's `initialDelay`.
pub const INITIAL_DELAY: Duration = Duration::from_secs(10 * 60);
/// The interval between reports.
pub const INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
const POST_TIMEOUT: Duration = Duration::from_secs(10);

/// Go's `featureToggles.IsEnabled(toggle.FeatureTlsRpt)`: a stored row wins, the default is ON.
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

pub struct TlsRptReport {
    pool: WorkerPool,
    hostname: String,
    client: reqwest::Client,
    guard_literals: bool,
    /// Go's `mu`: one report run at a time.
    running: tokio::sync::Mutex<()>,
}

/// One aggregated `tls_rpt_sessions` row of the report date.
struct Session {
    mx_host: String,
    mx_ip: String,
    result: String,
    failure: String,
    count: i32,
}

/// Rejects control chars, whitespace, non-ASCII, quotes, angle brackets, commas, and backslashes
/// so neither email addresses nor domain names can inject SMTP/MIME headers (B3).
fn is_safe_header_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && !matches!(b, b'"' | b'<' | b'>' | b',' | b'\\'))
}

fn is_valid_domain(domain: &str) -> bool {
    is_safe_header_token(domain)
        && !domain.contains('@')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

fn is_valid_email(email: &str) -> bool {
    if !is_safe_header_token(email) {
        return false;
    }
    let Some((local, host)) = email.split_once('@') else {
        return false;
    };
    !local.is_empty() && is_valid_domain(host)
}

/// Parse RFC 7489 / RFC 8460 `!size` suffix (`k`/`m`/`g`/`t` case-insensitive, or bare bytes).
/// Rejects empty strings, `0`, unknown units, and arithmetic overflow (B3).
fn parse_size_limit(spec: &str) -> Result<usize, String> {
    let Some(&last) = spec.as_bytes().last() else {
        return Err("empty mailto size limit".into());
    };
    let (digits, mult): (&str, u64) = if last.is_ascii_alphabetic() {
        let factor = match last.to_ascii_lowercase() {
            b'k' => 1024u64,
            b'm' => 1024u64 * 1024,
            b'g' => 1024u64 * 1024 * 1024,
            b't' => 1024u64 * 1024 * 1024 * 1024,
            _ => return Err(format!("unknown mailto size unit in '{spec}'")),
        };
        (&spec[..spec.len() - 1], factor)
    } else {
        (spec, 1u64)
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid mailto size limit '{spec}'"));
    }
    let value: u64 = digits
        .parse()
        .map_err(|_| format!("invalid mailto size limit '{spec}'"))?;
    if value == 0 {
        return Err("mailto size limit must be > 0".into());
    }
    let bytes = value
        .checked_mul(mult)
        .ok_or_else(|| format!("mailto size limit overflow '{spec}'"))?;
    usize::try_from(bytes).map_err(|_| format!("mailto size limit overflow '{spec}'"))
}

/// Parse the value following `mailto:` into a validated recipient address and optional byte cap.
fn parse_mailto_target(rest: &str) -> Result<(String, Option<usize>), String> {
    let (addr, limit) = match rest.split_once('!') {
        Some((addr, size_spec)) => (addr, Some(parse_size_limit(size_spec)?)),
        None => (rest, None),
    };
    if !is_valid_email(addr) {
        return Err(format!("invalid mailto recipient '{addr}'"));
    }
    Ok((addr.to_owned(), limit))
}

/// RFC 2045 §6.8 / RFC 5321 line wrapping: 76-character lines separated by CRLF.
fn wrap_base64(encoded: &str) -> String {
    encoded
        .as_bytes()
        .chunks(76)
        .map(|chunk| std::str::from_utf8(chunk).expect("base64 is ASCII"))
        .collect::<Vec<_>>()
        .join("\r\n")
}

/// Format an RFC 8460 `multipart/report; report-type="tlsrpt"` message with validated headers,
/// 76-char wrapped gzip+base64 payload, and optional `!size` enforcement (B3).
fn build_mailto_mime(
    hostname: &str,
    domain: &str,
    to: &str,
    data: &str,
    date: &str,
    now: jiff::Timestamp,
    max_bytes: Option<usize>,
) -> Result<(String, String, String), String> {
    use base64::Engine;
    use std::io::Write;
    if !is_valid_domain(hostname) {
        return Err(format!("invalid submitter hostname '{hostname}'"));
    }
    if !is_valid_domain(domain) {
        return Err(format!("invalid policy domain '{domain}'"));
    }
    if !is_valid_email(to) {
        return Err(format!("invalid recipient '{to}'"));
    }
    let report_id = format!("{}.{domain}", date.replace('-', ""));
    let message_id = format!("<tls-rpt-{domain}-{date}-{}@{hostname}>", now.as_second());
    let from = format!("tls-rpt@{hostname}");
    let boundary = format!("tlsrpt-{}", now.as_nanosecond());
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(data.as_bytes()).map_err(|e| e.to_string())?;
    let compressed = gz.finish().map_err(|e| e.to_string())?;
    let encoded = wrap_base64(&base64::engine::general_purpose::STANDARD.encode(&compressed));
    let filename = format!("{hostname}!{domain}!{date}.json.gz");
    let raw = format!(
        "From: TLS-RPT Reporter <{from}>\r\n\
To: {to}\r\n\
Subject: Report Domain: {domain} Submitter: {hostname} Report-ID: <{report_id}>\r\n\
Date: {}\r\n\
Message-ID: {message_id}\r\n\
TLS-Report-Domain: {domain}\r\n\
TLS-Report-Submitter: {hostname}\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/report; report-type=\"tlsrpt\"; boundary=\"{boundary}\"\r\n\
\r\n\
--{boundary}\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
This is a TLS-RPT aggregate report for {domain} ({date}).\r\n\
\r\n\
--{boundary}\r\n\
Content-Type: application/tlsrpt+gzip; name=\"{filename}\"\r\n\
Content-Disposition: attachment; filename=\"{filename}\"\r\n\
Content-Transfer-Encoding: base64\r\n\
\r\n\
{encoded}\r\n\
--{boundary}--\r\n",
        now.to_zoned(jiff::tz::TimeZone::UTC)
            .strftime("%a, %d %b %Y %H:%M:%S +0000"),
    );
    if let Some(limit) = max_bytes {
        if raw.len() > limit {
            return Err(format!(
                "encoded TLS-RPT message ({} bytes) exceeds mailto limit ({limit} bytes)",
                raw.len()
            ));
        }
    }
    Ok((message_id, from, raw))
}

impl TlsRptReport {
    /// Production worker: SSRF-guarded client (Go's `ssrf.SafeHTTPClient(10s)`).
    pub fn new(pool: WorkerPool, hostname: String) -> Self {
        Self::with_client(
            pool,
            hostname,
            crate::webhook::safe_http_client(POST_TIMEOUT),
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
            pool,
            hostname,
            client,
            guard_literals,
            running: tokio::sync::Mutex::new(()),
        }
    }

    /// Go's `Run`: first report after ten minutes, then daily; stop cancels the wait.
    pub async fn run_until(self: Arc<Self>, stop: impl Future<Output = ()> + Send) {
        if !enabled(&self.pool).await {
            // Go does not launch the worker at all when `feature.tls_rpt` is off.
            eprintln!("tls-rpt: disabled by feature toggle");
            stop.await;
            return;
        }
        eprintln!("tls-rpt: worker starting initial_delay={INITIAL_DELAY:?}");
        let worker = self.clone();
        let loop_ = async move {
            tokio::time::sleep(INITIAL_DELAY).await;
            loop {
                worker.tick().await;
                tokio::time::sleep(INTERVAL).await;
            }
        };
        tokio::pin!(loop_);
        tokio::pin!(stop);
        tokio::select! {
            _ = &mut loop_ => {}
            _ = &mut stop => {}
        }
        eprintln!("tls-rpt: worker stopped");
    }

    /// Go's `sendReports` for the current UTC day: the oracle seam.
    pub async fn tick(&self) {
        let _guard = self.running.lock().await;
        let yesterday = (jiff::Timestamp::now() - jiff::SignedDuration::from_hours(24))
            .to_zoned(jiff::tz::TimeZone::UTC)
            .strftime("%Y-%m-%d")
            .to_string();
        let mut tx = match self.pool.begin_repeatable_read_only().await {
            Ok(tx) => tx,
            Err(err) => {
                eprintln!("tls-rpt: failed to connect to database: {}", err.message);
                return;
            }
        };
        let pairs: Vec<(String, String)> = match tx
            .query(
                "SELECT DISTINCT policy_domain, COALESCE(report_uri, '') FROM tls_rpt_sessions \
                 WHERE report_date = $1::text::date",
                &[(&yesterday, Type::TEXT)],
            )
            .await
        {
            Ok(rows) => rows
                .iter()
                .filter_map(|r| Some((r.try_get(0).ok()?, r.try_get(1).ok()?)))
                .collect(),
            Err(err) => {
                let _ = tx.rollback().await;
                eprintln!("tls-rpt: failed to query tls_rpt_sessions: {}", err.message);
                return;
            }
        };
        if let Err(err) = tx.commit().await {
            eprintln!("tls-rpt: failed to commit query: {}", err.message);
            return;
        }
        for (domain, uri) in pairs {
            let Some(report) = self.build_report(&domain, &yesterday).await else {
                continue;
            };
            self.submit(&domain, &uri, report, &yesterday).await;
        }
    }

    async fn build_report(&self, domain: &str, date: &str) -> Option<String> {
        let mut tx = self.pool.begin_repeatable_read_only().await.ok()?;
        let rows = match tx
            .query(
                "SELECT mx_host, COALESCE(mx_ip,''), result, COALESCE(failure_reason,''), session_count \
                 FROM tls_rpt_sessions WHERE policy_domain = $1 AND report_date = $2::text::date",
                &[(&domain, Type::TEXT), (&date, Type::TEXT)],
            )
            .await
        {
            Ok(rows) => rows,
            Err(_) => {
                let _ = tx.rollback().await;
                return None;
            }
        };
        if let Err(e) = tx.commit().await {
            eprintln!(
                "tls-rpt: sessions for {domain} failed to commit: {}",
                e.message
            );
            return None;
        }
        let sessions: Vec<Session> = rows
            .iter()
            .filter_map(|r| {
                Some(Session {
                    mx_host: r.try_get(0).ok()?,
                    mx_ip: r.try_get(1).ok()?,
                    result: r.try_get(2).ok()?,
                    failure: r.try_get(3).ok()?,
                    count: r.try_get(4).ok()?,
                })
            })
            .collect();
        if sessions.is_empty() {
            return None;
        }
        let (mut success, mut failure) = (0i64, 0i64);
        let mut failures: Vec<Value> = vec![];
        for s in &sessions {
            if s.result == "success" {
                success += i64::from(s.count);
            } else {
                failure += i64::from(s.count);
                failures.push(json!({
                    "result-type": s.result,
                    "sending-mta-ip": "0.0.0.0",
                    "receiving-mx-hostname": s.mx_host,
                    "receiving-ip": s.mx_ip,
                    "failed-session-count": s.count,
                    "additional-information": s.failure,
                }));
            }
        }
        let day = jiff::civil::Date::strptime("%Y-%m-%d", date).ok()?;
        let start = day.at(0, 0, 0, 0);
        let next = day.tomorrow().ok()?.at(0, 0, 0, 0);
        let rfc = |t: jiff::civil::DateTime| t.strftime("%Y-%m-%dT%H:%M:%SZ").to_string();
        let report = json!({
            "organization-name": self.hostname,
            "date-range": {
                "start-datetime": rfc(start),
                "end-datetime": rfc(next),
            },
            "contact-info": format!("tls-rpt@{}", self.hostname),
            "report-id": format!("{}.{}", day.strftime("%Y%m%d"), domain),
            "policies": [{
                "policy": {
                    "policy-type": "sts",
                    "policy-string": format!(r#""version":"STSv1","mode":"testing","mx":"*.{domain}""#),
                },
                "summary": {
                    "total-successful-session-count": success,
                    "total-failure-session-count": failure,
                },
                // A nil Go slice marshals as null.
                "failure-details": if failures.is_empty() { Value::Null } else { Value::Array(failures) },
            }],
        });
        // json.MarshalIndent: sorted keys (serde's map), two-space indent, HTML escapes.
        Some(setjoin_mail_security::go_escape(
            &serde_json::to_string_pretty(&report).ok()?,
        ))
    }

    async fn submit(&self, domain: &str, uri: &str, data: String, date: &str) {
        if uri.is_empty() {
            return;
        }
        // Try each comma-separated RUA URI in order (RFC 8460 §3.1 / #282 B4).
        // Stop and delete session rows on the first URI that succeeds; keep rows if all fail.
        let mut delivered = false;
        for entry in uri.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if entry.starts_with("https://") {
                match self.post_https(entry, &data).await {
                    Ok(()) => {
                        delivered = true;
                        break;
                    }
                    Err(err) => {
                        eprintln!("tls-rpt: {err}");
                    }
                }
            } else if let Some(rest) = entry.strip_prefix("mailto:") {
                match parse_mailto_target(rest) {
                    Ok((to, max_bytes)) => {
                        match self
                            .enqueue_mailto(domain, &to, max_bytes, &data, date)
                            .await
                        {
                            Ok(()) => {
                                delivered = true;
                                break;
                            }
                            Err(err) => {
                                eprintln!(
                                    "tls-rpt: mailto enqueue failed domain={domain} to={to}: {err}"
                                );
                            }
                        }
                    }
                    Err(err) => {
                        eprintln!("tls-rpt: invalid mailto RUA domain={domain}: {err}");
                    }
                }
            }
        }
        if !delivered {
            return;
        }
        if let Ok(mut tx) = self.pool.begin_read_write().await {
            match tx
                .execute(
                    "DELETE FROM tls_rpt_sessions WHERE policy_domain = $1 AND report_date = $2::text::date",
                    &[(&domain, Type::TEXT), (&date, Type::TEXT)],
                )
                .await
            {
                Ok(_) => {
                    if let Err(e) = tx.commit().await { eprintln!("tls-rpt: report cleanup for {domain} failed to commit: {}", e.message);  }
                }
                Err(_) => {
                    let _ = tx.rollback().await;
                }
            }
        }
    }

    async fn post_https(&self, uri: &str, data: &str) -> Result<(), String> {
        let request = self
            .client
            .post(uri)
            .header("Content-Type", "application/tlsrpt+json")
            .body(data.to_owned())
            .build()
            .map_err(|_| format!("HTTPS POST build failed uri={uri}"))?;
        let refused = self.guard_literals
            && match request.url().host() {
                Some(url::Host::Ipv4(ip)) => crate::ssrf::blocked(std::net::IpAddr::V4(ip)),
                Some(url::Host::Ipv6(ip)) => crate::ssrf::blocked(std::net::IpAddr::V6(ip)),
                _ => false,
            };
        if refused {
            return Err(format!("HTTPS POST refused by SSRF guard uri={uri}"));
        }
        let response = self
            .client
            .execute(request)
            .await
            .map_err(|err| format!("HTTPS POST failed uri={uri}: {err}"))?;
        // Only treat 2xx responses as acknowledged (#282 item 8).
        if !response.status().is_success() {
            return Err(format!(
                "HTTPS POST returned non-2xx status={} uri={uri}",
                response.status().as_u16()
            ));
        }
        Ok(())
    }

    async fn enqueue_mailto(
        &self,
        domain: &str,
        to: &str,
        max_bytes: Option<usize>,
        data: &str,
        date: &str,
    ) -> Result<(), String> {
        let (message_id, from, raw) = build_mailto_mime(
            &self.hostname,
            domain,
            to,
            data,
            date,
            jiff::Timestamp::now(),
            max_bytes,
        )?;
        let rcpts = vec![to.to_owned()];
        let mut tx = self.pool.begin_read_write().await.map_err(|e| e.message)?;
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mailto_target_validates_address_and_size_limits() {
        assert_eq!(
            parse_mailto_target("a@x.test!10m").unwrap(),
            ("a@x.test".into(), Some(10 * 1024 * 1024))
        );
        assert_eq!(
            parse_mailto_target("a@x.test!512K").unwrap(),
            ("a@x.test".into(), Some(512 * 1024))
        );
        assert_eq!(
            parse_mailto_target("a@x.test!4096").unwrap(),
            ("a@x.test".into(), Some(4096))
        );
        assert_eq!(
            parse_mailto_target("a@x.test").unwrap(),
            ("a@x.test".into(), None)
        );
        // Reject zero, overflow, unknown units, and malformed/injected addresses (B3).
        assert!(parse_mailto_target("a@x.test!0").is_err());
        assert!(parse_mailto_target("a@x.test!0m").is_err());
        assert!(parse_mailto_target("a@x.test!10x").is_err());
        assert!(parse_mailto_target("a@x.test!999999999999999999t").is_err());
        assert!(parse_mailto_target("a@x.test!").is_err());
        assert!(parse_mailto_target("a@x.test\r\nBcc: evil@attacker.test").is_err());
        assert!(parse_mailto_target("a@x.test\nBcc: evil@attacker.test").is_err());
        assert!(parse_mailto_target("bad addr@x.test").is_err());
        assert!(parse_mailto_target("a@\"bad\".test").is_err());
        assert!(parse_mailto_target("a@<bad>.test").is_err());
        assert!(parse_mailto_target("missing-at.test").is_err());
        assert!(parse_mailto_target("@x.test").is_err());
    }

    #[test]
    fn mailto_mime_rejects_crlf_wraps_base64_and_enforces_size_limit() {
        let now = jiff::Timestamp::now();
        // CRLF / header injection in domain or recipient is refused.
        assert!(build_mailto_mime(
            "mx.test",
            "evil.test\r\nBcc: spy@evil.test",
            "ops@evil.test",
            "{}",
            "2026-11-28",
            now,
            None,
        )
        .is_err());
        assert!(build_mailto_mime(
            "mx.test",
            "ok.test",
            "ops@ok.test\r\nX-Injected: 1",
            "{}",
            "2026-11-28",
            now,
            None,
        )
        .is_err());

        // Large payload wraps base64 lines to <= 76 chars separated by CRLF.
        let large_json = format!(
            "{{\"data\":\"{}\"}}",
            (0..2048)
                .map(|i| (b'a' + (i % 26) as u8) as char)
                .collect::<String>()
        );
        let (_, _, raw) = build_mailto_mime(
            "mx.test",
            "ok.test",
            "ops@ok.test",
            &large_json,
            "2026-11-28",
            now,
            Some(10 * 1024 * 1024),
        )
        .unwrap();
        let b64_section = raw
            .split("Content-Transfer-Encoding: base64\r\n\r\n")
            .nth(1)
            .unwrap()
            .split("\r\n--tlsrpt-")
            .next()
            .unwrap();
        let lines: Vec<&str> = b64_section.split("\r\n").collect();
        assert!(
            lines.len() >= 2,
            "expected wrapped base64 lines: {b64_section}"
        );
        assert!(lines
            .iter()
            .all(|line| !line.is_empty() && line.len() <= 76));

        // Too-small !size cap refuses enqueue.
        assert!(build_mailto_mime(
            "mx.test",
            "ok.test",
            "ops@ok.test",
            &large_json,
            "2026-11-28",
            now,
            Some(128),
        )
        .is_err());
    }

    #[tokio::test]
    async fn enabled_and_tick_fail_closed_on_unreachable_pool() {
        let pool = WorkerPool::from_dsn("postgres://u:p@127.0.0.1:1/db?connect_timeout=1", 1).unwrap();
        assert!(!enabled(&pool).await);
        let worker = Arc::new(TlsRptReport::new(pool, "mail.test".into()));
        worker.tick().await;
        worker.run_until(std::future::ready(())).await;
    }
}
