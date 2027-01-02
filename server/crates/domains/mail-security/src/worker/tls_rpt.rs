//! `tls-rpt-report` (#323, #282): the daily TLS-RPT (RFC 8460) report worker.
//!
//! Waits ten minutes, then every 24 hours reads yesterday's `tls_rpt_sessions` rows,
//! reports legacy and current observations separately for each (policy domain, report URI)
//! pair, and tries each comma-separated `rua=` URI in order:
//! - `https://`: POSTs `application/tlsrpt+json` via the SSRF-guarded client (no redirects),
//!   succeeding only on HTTP 2xx.
//! - `mailto:`: validates recipient/domain, enforces any `!size` cap, wraps gzip+base64 at
//!   76 chars, and enqueues an RFC 8460 `multipart/report; report-type="tlsrpt"` message into
//!   `outbound_queue`.
//!
//! Retires only the loaded snapshot after HTTPS success or in the mail queue transaction.
//! Launches only when `feature.tls_rpt` is enabled (default ON).
use super::ReportMail;
use crate::tlsrpt_report_parser::{
    parse_report, valid_failure_type, valid_policy, valid_text, MAX_POLICIES, MAX_REPORT_BYTES,
    MAX_TEXT_BYTES,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, future::Future, pin::Pin, sync::Arc, time::Duration};

pub const NAME: &str = "tls-rpt-report";
pub const INITIAL_DELAY: Duration = Duration::from_secs(600);
pub const INTERVAL: Duration = Duration::from_secs(24 * 3600);
pub const POST_TIMEOUT: Duration = Duration::from_secs(10);

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The policy evaluated at delivery time. An explicit no-policy-found observation
/// is distinct from a missing observation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TlsRptPolicy {
    pub policy_type: String,
    pub policy_string: Vec<String>,
    pub mx_host: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsRptEvaluation {
    pub outcome: String,
    pub policy: TlsRptPolicy,
    /// Pre-evidence rows retain their original type-only wire format.
    pub legacy: bool,
}

impl TlsRptEvaluation {
    pub fn valid_for_report(&self) -> bool {
        let policy = &self.policy;
        if self.legacy {
            return policy.policy_string.is_empty()
                && policy.mx_host.is_empty()
                && matches!(
                    policy.policy_type.as_str(),
                    "sts" | "tlsa" | "no-policy-found"
                );
        }
        valid_policy(&policy.policy_type, &policy.policy_string, &policy.mx_host)
    }
}

/// Legacy stores return a bare outcome. Only evaluated rows can enter a report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsRptSessionRow<R = String> {
    pub mx_host: String,
    pub mx_ip: String,
    pub result: R,
    pub failure_reason: String,
    pub session_count: i32,
}

pub struct TlsRptSnapshot {
    pub domain: String,
    pub date: String,
    pub uri: String,
    /// Store-issued identity for the exact row IDs and versions in this read.
    pub fence: Vec<u8>,
    pub sessions: Vec<TlsRptSessionRow<TlsRptEvaluation>>,
}

impl TlsRptSessionRow<TlsRptEvaluation> {
    fn failure_detail(&self) -> Option<Value> {
        if !valid_failure_type(&self.result.outcome)
            || (!self.mx_ip.is_empty() && self.mx_ip.parse::<std::net::IpAddr>().is_err())
            || self.failure_reason.len() > MAX_TEXT_BYTES
            || self.failure_reason.chars().any(char::is_control)
        {
            return None;
        }
        let host = self.mx_host.as_str();
        let canonical = if host.is_ascii() {
            std::borrow::Cow::Borrowed(host)
        } else {
            if host.len() > MAX_TEXT_BYTES || host.contains('%') {
                return None;
            }
            let url::Host::Domain(name) = url::Host::parse(host).ok()? else {
                return None;
            };
            std::borrow::Cow::Owned(name)
        };
        if !is_valid_domain(&canonical) {
            return None;
        }
        let mut detail = json!({
            "result-type": self.result.outcome,
            "failed-session-count": self.session_count,
        });
        if self.result.legacy {
            detail["sending-mta-ip"] = json!("0.0.0.0");
            detail["receiving-mx-hostname"] = json!(self.mx_host);
            detail["receiving-ip"] = json!(self.mx_ip);
            detail["additional-information"] = json!(self.failure_reason);
        } else {
            detail["receiving-mx-hostname"] = json!(canonical);
            if !self.mx_ip.is_empty() {
                detail["receiving-ip"] = json!(self.mx_ip);
            }
            if valid_text(&self.failure_reason) {
                detail["failure-reason-code"] = json!(self.failure_reason);
            }
        }
        Some(detail)
    }
}

pub trait TlsRptStore: Send + Sync {
    fn enabled(&self) -> BoxFuture<'_, bool>;
    fn due_domains<'a>(
        &'a self,
        date: &'a str,
    ) -> BoxFuture<'a, Result<Vec<(String, String)>, String>>;
    /// Return one snapshot per evidence format from the same read, with
    /// disjoint fences. Refuse unfenced reads before any external POST.
    fn load_snapshots<'a>(
        &'a self,
        _domain: &'a str,
        _date: &'a str,
        _uri: &'a str,
    ) -> BoxFuture<'a, Result<Vec<TlsRptSnapshot>, String>> {
        Box::pin(async { Err("TLS-RPT snapshots unavailable".into()) })
    }

    /// Compare the fence and retire only its rows in one transaction. If
    /// mail is supplied, enqueue in that transaction. None requires HTTP 2xx.
    fn retire_snapshot<'a>(
        &'a self,
        _snapshot: &'a TlsRptSnapshot,
        _mail: Option<ReportMail<'a>>,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Err("TLS-RPT snapshot retirement unavailable".into()) })
    }

    // Compatibility for adapters predating fenced settlement. The runner
    // never falls back to independent queue and domain-wide delete calls.
    fn domain_sessions<'a>(
        &'a self,
        _domain: &'a str,
        _date: &'a str,
    ) -> BoxFuture<'a, Result<Vec<TlsRptSessionRow>, String>> {
        Box::pin(async { Err("unfenced TLS-RPT read".into()) })
    }
    fn enqueue_mailto<'a>(
        &'a self,
        _message_id: &'a str,
        _from: &'a str,
        _rcpts: &'a [String],
        _raw: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Err("unfenced TLS-RPT enqueue".into()) })
    }
    fn delete_domain_sessions<'a>(
        &'a self,
        _domain: &'a str,
        _date: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Err("unfenced TLS-RPT cleanup".into()) })
    }
}

fn is_safe_header_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
}

pub fn is_valid_domain(domain: &str) -> bool {
    crate::tlsrpt_report_parser::valid_domain(domain)
}

pub fn is_valid_email(email: &str) -> bool {
    if email.len() > 254 {
        return false;
    }
    let Some((local, host)) = email.split_once('@') else {
        return false;
    };
    local.len() <= 64 && local.split('.').all(is_safe_header_token) && is_valid_domain(host)
}

fn submitter_address(hostname: &str) -> Option<String> {
    let from = format!("tls-rpt@{hostname}");
    is_valid_email(&from).then_some(from)
}

pub fn parse_size_limit(spec: &str) -> Result<usize, String> {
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

pub fn parse_mailto_target(rest: &str) -> Result<(String, Option<usize>), String> {
    let (addr, limit) = match rest.split_once('!') {
        Some((addr, size_spec)) => (addr, Some(parse_size_limit(size_spec)?)),
        None => (rest, None),
    };
    if !is_valid_email(addr) {
        return Err(format!("invalid mailto recipient '{addr}'"));
    }
    Ok((addr.to_owned(), limit))
}

struct ReportIdentity<'a> {
    domain: &'a str,
    date: &'a str,
    tag: String,
}

impl ReportIdentity<'_> {
    fn report_id(&self) -> String {
        format!("{}{}.{}", self.date.replace('-', ""), self.tag, self.domain)
    }
}

pub fn build_mailto_mime(
    hostname: &str,
    domain: &str,
    to: &str,
    data: &str,
    date: &str,
    now: jiff::Timestamp,
    max_bytes: Option<usize>,
) -> Result<(String, String, String), String> {
    let identity = ReportIdentity {
        domain,
        date,
        tag: String::new(),
    };
    mailto_mime(hostname, &identity, to, data, now, max_bytes)
}

fn mailto_mime(
    hostname: &str,
    identity: &ReportIdentity<'_>,
    to: &str,
    data: &str,
    now: jiff::Timestamp,
    max_bytes: Option<usize>,
) -> Result<(String, String, String), String> {
    use std::io::Write;
    let domain = identity.domain;
    let date = identity.date;
    let from = submitter_address(hostname)
        .ok_or_else(|| format!("invalid submitter hostname '{hostname}'"))?;
    if !is_valid_domain(domain) {
        return Err(format!("invalid policy domain '{domain}'"));
    }
    if !is_valid_email(to) {
        return Err(format!("invalid recipient '{to}'"));
    }
    if !jiff::civil::Date::strptime("%Y-%m-%d", date).is_ok_and(|day| day.to_string() == date) {
        return Err("invalid TLS-RPT report date".into());
    }
    let report_id = identity.report_id();
    let message_id = format!(
        "<tls-rpt-{domain}-{date}{}-{}@{hostname}>",
        identity.tag,
        now.as_second()
    );
    let boundary = format!("tlsrpt-{}", now.as_nanosecond());
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(data.as_bytes()).map_err(|e| e.to_string())?;
    let compressed = gz.finish().map_err(|e| e.to_string())?;
    let encoded = super::folded_base64(&compressed);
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
Content-Type: text/plain; charset=utf-8\r\n\r\n\
This is a TLS-RPT aggregate report for {domain} ({date}).\r\n\
\r\n\
--{boundary}\r\n\
Content-Type: application/tlsrpt+gzip; name=\"{filename}\"\r\n\
Content-Disposition: attachment; filename=\"{filename}\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\n\
{encoded}\r\n--{boundary}--\r\n",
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

pub struct TlsRptRunner<S> {
    store: S,
    hostname: String,
    client: reqwest::Client,
    guard_literals: bool,
    running: tokio::sync::Mutex<()>,
}

impl<S: TlsRptStore> TlsRptRunner<S> {
    pub fn with_client(
        store: S,
        hostname: String,
        client: reqwest::Client,
        guard_literals: bool,
    ) -> Self {
        Self {
            store,
            hostname,
            client,
            guard_literals,
            running: tokio::sync::Mutex::new(()),
        }
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub async fn run_until(self: Arc<Self>, stop: impl Future<Output = ()> + Send) {
        if !self.store.enabled().await {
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

    pub async fn tick(&self) {
        let _guard = self.running.lock().await;
        if submitter_address(&self.hostname).is_none() {
            eprintln!("tls-rpt: warning: HOSTNAME must be an FQDN, skipping report delivery");
            return;
        }
        let yesterday = (jiff::Timestamp::now() - jiff::SignedDuration::from_hours(24))
            .to_zoned(jiff::tz::TimeZone::UTC)
            .strftime("%Y-%m-%d")
            .to_string();
        let pairs = match self.store.due_domains(&yesterday).await {
            Ok(pairs) => pairs,
            Err(err) => {
                eprintln!("tls-rpt: failed to query tls_rpt_sessions: {err}");
                return;
            }
        };
        for (domain, uri) in pairs {
            if !is_valid_domain(&domain) || uri.is_empty() {
                continue;
            }
            let Ok(snapshots) = self.store.load_snapshots(&domain, &yesterday, &uri).await else {
                eprintln!("tls-rpt: could not load evaluated session snapshots");
                continue;
            };
            for snapshot in snapshots {
                if snapshot.domain != domain
                    || snapshot.date != yesterday
                    || snapshot.uri != uri
                    || snapshot.fence.is_empty()
                {
                    eprintln!("tls-rpt: invalid session snapshot");
                    continue;
                }
                if let Some((identity, report)) = self.build_report(&snapshot) {
                    self.submit(&snapshot, &identity, &report).await;
                }
            }
        }
    }

    fn build_report<'a>(
        &self,
        snapshot: &'a TlsRptSnapshot,
    ) -> Option<(ReportIdentity<'a>, String)> {
        use sha2::{Digest, Sha256};

        #[derive(Default)]
        struct Totals {
            success: i64,
            failure: i64,
            details: Vec<Value>,
        }

        let legacy = snapshot.sessions.first()?.result.legacy;
        let domain = &snapshot.domain;
        let mut groups = BTreeMap::<&TlsRptPolicy, Totals>::new();
        for s in &snapshot.sessions {
            let policy = &s.result.policy;
            if s.result.legacy != legacy
                || !s.result.valid_for_report()
                || s.session_count < 0
                || (s.result.outcome != "success" && s.session_count == 0)
            {
                return None;
            }
            let totals = groups.entry(policy).or_default();
            let count = i64::from(s.session_count);
            if s.result.outcome == "success" {
                totals.success = totals.success.checked_add(count)?;
            } else {
                totals.failure = totals.failure.checked_add(count)?;
                // Invalid detail metadata does not invalidate the session count.
                if let Some(detail) = s.failure_detail() {
                    totals.details.push(detail);
                }
            }
            if groups.len() > MAX_POLICIES {
                return None;
            }
        }
        let mut policies = Vec::with_capacity(groups.len());
        for (policy, totals) in groups {
            let mut entry = json!({
                "policy": {
                    "policy-type": policy.policy_type,
                    "policy-domain": domain,
                    "policy-string": policy.policy_string,
                    "mx-host": policy.mx_host,
                },
                "summary": {
                    "total-successful-session-count": totals.success,
                    "total-failure-session-count": totals.failure,
                },
            });
            if !totals.details.is_empty() {
                entry["failure-details"] = Value::Array(totals.details);
            }
            policies.push(entry);
        }
        let day = jiff::civil::Date::strptime("%Y-%m-%d", &snapshot.date).ok()?;
        let start = day.at(0, 0, 0, 0);
        let next = day.tomorrow().ok()?.at(0, 0, 0, 0);
        let rfc = |t: jiff::civil::DateTime| t.strftime("%Y-%m-%dT%H:%M:%SZ").to_string();
        // Tag current reports even on retry, when their historical sibling
        // may already be gone. Never expose the store's tuple versions.
        let tag = if legacy {
            String::new()
        } else {
            let hash = Sha256::new()
                .chain_update(snapshot.uri.as_bytes())
                .chain_update([0])
                .chain_update(&snapshot.fence)
                .finalize();
            let mut tag = format!("-{hash:x}");
            tag.truncate(33);
            tag
        };
        let identity = ReportIdentity {
            domain,
            date: &snapshot.date,
            tag,
        };
        let report = json!({
            "organization-name": self.hostname,
            "date-range": {
                "start-datetime": rfc(start),
                "end-datetime": rfc(next),
            },
            "contact-info": format!("tls-rpt@{}", self.hostname),
            "report-id": identity.report_id(),
            "policies": policies,
        });
        let data = serde_json::to_string_pretty(&report).ok()?;
        if data.len() > MAX_REPORT_BYTES {
            return None;
        }
        // Historical type-only STS/TLSA reports cannot pass the strict
        // evidence profile. New reports must be readable by the receiver.
        if !legacy {
            parse_report(data.as_bytes()).ok()?;
        }
        Some((identity, data))
    }

    async fn submit(&self, snapshot: &TlsRptSnapshot, identity: &ReportIdentity<'_>, data: &str) {
        for entry in snapshot.uri.split(',').map(str::trim) {
            let result = if entry.starts_with("https://") {
                if let Err(err) = self.post_https(entry, data).await {
                    eprintln!("tls-rpt: {err}");
                    continue;
                }
                self.store.retire_snapshot(snapshot, None).await
            } else if let Some(rest) = entry.strip_prefix("mailto:") {
                let Ok((to, max_bytes)) = parse_mailto_target(rest) else {
                    continue;
                };
                let Ok((message_id, from, raw)) = mailto_mime(
                    &self.hostname,
                    identity,
                    &to,
                    data,
                    jiff::Timestamp::now(),
                    max_bytes,
                ) else {
                    continue;
                };
                let mail = ReportMail {
                    message_id: &message_id,
                    from: &from,
                    rcpts: &[to],
                    raw: &raw,
                };
                self.store.retire_snapshot(snapshot, Some(mail)).await
            } else {
                continue;
            };
            // A failed commit may have succeeded. Never try a second destination.
            if result.is_err() {
                eprintln!("tls-rpt: snapshot retirement failed");
            }
            return;
        }
    }

    async fn post_https(&self, uri: &str, data: &str) -> Result<(), String> {
        let request = self
            .client
            .post(uri)
            .header("Content-Type", "application/tlsrpt+json")
            .body(data.to_owned())
            .build()
            .map_err(|_| "HTTPS POST build failed".to_owned())?;
        let refused = self.guard_literals
            && match request.url().host() {
                Some(url::Host::Ipv4(ip)) => setjoin_authz::ssrf::blocked(std::net::IpAddr::V4(ip)),
                Some(url::Host::Ipv6(ip)) => setjoin_authz::ssrf::blocked(std::net::IpAddr::V6(ip)),
                _ => false,
            };
        if refused {
            return Err("HTTPS POST refused by SSRF guard".to_owned());
        }
        let response = self
            .client
            .execute(request)
            .await
            .map_err(|err| format!("HTTPS POST failed: {}", err.without_url()))?;
        if !response.status().is_success() {
            return Err(format!(
                "HTTPS POST returned non-2xx status={}",
                response.status().as_u16()
            ));
        }
        Ok(())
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
        assert!(parse_mailto_target("a@bad..test").is_err());
        assert!(parse_mailto_target("a@x.test?subject=report").is_err());
        assert!(parse_mailto_target("missing-at.test").is_err());
        assert!(parse_mailto_target("@x.test").is_err());
    }

    #[test]
    fn mailto_recipient_requires_a_bounded_dot_atom() {
        for local in [".ops", "ops.", "ops..tls", "ops:tls", "ops(tls)"] {
            assert!(parse_mailto_target(&format!("{local}@x.test!10m")).is_err());
        }
        assert!(parse_mailto_target("Ops.team+tls@x.test!10m").is_ok());
        assert!(!is_valid_email(&format!("{}@x.test", "a".repeat(65))));
        let local = "a".repeat(64);
        let label = "b".repeat(63);
        let host = format!("{label}.{label}.{}", "c".repeat(61));
        assert!(is_valid_email(&format!("{local}@{host}")));
        assert!(!is_valid_email(&format!("{local}@{host}d")));
    }

    #[test]
    fn mailto_mime_requires_a_canonical_calendar_date() {
        for date in ["2026-02-29", "2026-11-28\r\nX-Extra: value"] {
            assert!(build_mailto_mime(
                "mx.test",
                "ok.test",
                "ops@ok.test",
                "{}",
                date,
                jiff::Timestamp::now(),
                None,
            )
            .is_err());
        }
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
}
