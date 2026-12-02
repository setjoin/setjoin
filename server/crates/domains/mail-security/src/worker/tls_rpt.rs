//! `tls-rpt` (#445, #684): RFC 8460 SMTP TLS Reporting aggregate sender.
//! Waits ten minutes, then every 24 hours reads yesterday's `tls_rpt_sessions`
//! rows, builds one JSON report per domain, delivers it to the `mailto:` (MIME
//! gzip+base64 into `outbound_queue`) or `https://` (`application/tlsrpt+json`
//! POST) RUA URI, and deletes that domain's sent rows via [`TlsRptStore`].

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde_json::{json, Value};
use std::{future::Future, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};

pub const NAME: &str = "tls-rpt";
pub const INITIAL_DELAY: Duration = Duration::from_secs(600);
pub const INTERVAL: Duration = Duration::from_secs(24 * 3600);
const POST_TIMEOUT: Duration = Duration::from_secs(10);

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

struct PublicOnly;
impl Resolve for PublicOnly {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let found: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .filter(|a| !setjoin_authz::ssrf::blocked(a.ip()))
                .collect();
            if found.is_empty() {
                return Err("URL is not allowed (must be http/https to a public host)".into());
            }
            Ok(Box::new(found.into_iter()) as Addrs)
        })
    }
}

pub fn safe_http_client(timeout: Duration) -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .dns_resolver(Arc::new(PublicOnly))
        .connect_timeout(Duration::from_secs(10))
        .timeout(timeout)
        .build()
        .expect("ssrf client")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsRptSessionRow {
    pub mx_host: String,
    pub mx_ip: String,
    pub result: String,
    pub failure_reason: String,
    pub session_count: i32,
}

pub trait TlsRptStore: Send + Sync {
    fn enabled(&self) -> BoxFuture<'_, bool>;
    fn due_domains<'a>(
        &'a self,
        date: &'a str,
    ) -> BoxFuture<'a, Result<Vec<(String, String)>, String>>;
    fn domain_sessions<'a>(
        &'a self,
        domain: &'a str,
        date: &'a str,
    ) -> BoxFuture<'a, Result<Vec<TlsRptSessionRow>, String>>;
    fn enqueue_mailto<'a>(
        &'a self,
        message_id: &'a str,
        from: &'a str,
        rcpts: &'a [String],
        raw: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn delete_domain_sessions<'a>(
        &'a self,
        domain: &'a str,
        date: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
}

fn is_safe_header_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && !matches!(b, b'"' | b'<' | b'>' | b',' | b'\\'))
}

pub fn is_valid_domain(domain: &str) -> bool {
    is_safe_header_token(domain)
        && !domain.contains('@')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

pub fn is_valid_email(email: &str) -> bool {
    if !is_safe_header_token(email) {
        return false;
    }
    let Some((local, host)) = email.split_once('@') else {
        return false;
    };
    !local.is_empty() && is_valid_domain(host)
}

pub fn parse_size_limit(spec: &str) -> Result<usize, String> {
    if spec.is_empty() {
        return Err("empty mailto size limit".into());
    }
    let last = *spec.as_bytes().last().unwrap();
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

fn wrap_base64(encoded: &str) -> String {
    encoded
        .as_bytes()
        .chunks(76)
        .map(|chunk| std::str::from_utf8(chunk).expect("base64 is ASCII"))
        .collect::<Vec<_>>()
        .join("\r\n")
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
    pub fn new(store: S, hostname: String, guard_literals: bool) -> Self {
        Self::with_client(
            store,
            hostname,
            safe_http_client(POST_TIMEOUT),
            guard_literals,
        )
    }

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
            let Some(report) = self.build_report(&domain, &yesterday).await else {
                continue;
            };
            self.submit(&domain, &uri, report, &yesterday).await;
        }
    }

    async fn build_report(&self, domain: &str, date: &str) -> Option<String> {
        let sessions = self.store.domain_sessions(domain, date).await.ok()?;
        if sessions.is_empty() {
            return None;
        }
        let (mut success, mut failure) = (0i64, 0i64);
        let mut failures: Vec<Value> = vec![];
        for s in &sessions {
            if s.result == "success" {
                success += i64::from(s.session_count);
            } else {
                failure += i64::from(s.session_count);
                failures.push(json!({
                    "result-type": s.result,
                    "sending-mta-ip": "0.0.0.0",
                    "receiving-mx-hostname": s.mx_host,
                    "receiving-ip": s.mx_ip,
                    "failed-session-count": s.session_count,
                    "additional-information": s.failure_reason,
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
                "failure-details": if failures.is_empty() { Value::Null } else { Value::Array(failures) },
            }],
        });
        Some(crate::go_escape(
            &serde_json::to_string_pretty(&report).ok()?,
        ))
    }

    async fn submit(&self, domain: &str, uri: &str, data: String, date: &str) {
        if uri.is_empty() {
            return;
        }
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
        let _ = self.store.delete_domain_sessions(domain, date).await;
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
                Some(url::Host::Ipv4(ip)) => setjoin_authz::ssrf::blocked(std::net::IpAddr::V4(ip)),
                Some(url::Host::Ipv6(ip)) => setjoin_authz::ssrf::blocked(std::net::IpAddr::V6(ip)),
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
        self.store
            .enqueue_mailto(&message_id, &from, &rcpts, &raw)
            .await
    }
}
