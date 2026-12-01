//! F06 slice `dlp`: the unauthenticated link-protect click, `GET /link-protect?token=...` (#684).

use hmac::{Hmac, Mac};
use hyper::{Request, Response};
use sha2::Sha256;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;

use super::{random_operation, unknown_outcome, Body};
use crate::dlp::Click;

type Hs256 = Hmac<Sha256>;
pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;
pub type RefBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub const SAFE_BROWSING_ENDPOINT: &str = "https://safebrowsing.googleapis.com";

/// Narrow DB port implemented in `bins/setjoind` over `WorkerPool`.
pub trait LinkProtectStore: Send + Sync {
    fn strict_mode(&self) -> RefBoxFuture<'_, Result<bool, ()>>;
    #[allow(clippy::too_many_arguments)]
    fn click_audit<'a>(
        &'a self,
        mailbox: i64,
        url: &'a str,
        message_id: &'a str,
        scanner: &'a str,
        scanner_json: &'a str,
        all_errors: bool,
        strict: bool,
        client_ip: &'a str,
        operation: [u8; 16],
    ) -> RefBoxFuture<'a, Click>;
}

#[derive(Clone, Default)]
pub struct TokenKeys {
    current: Vec<u8>,
    previous: Vec<u8>,
    pub version: i64,
}

impl TokenKeys {
    pub fn new(secret: &[u8], previous: &[u8], version: i64) -> Self {
        let version = version.max(1);
        Self {
            current: Self::derive(secret, version),
            previous: if previous.is_empty() || version <= 1 {
                Vec::new()
            } else {
                Self::derive(previous, version - 1)
            },
            version,
        }
    }

    pub fn from_derived(current: &[u8], previous: &[u8], version: i64) -> Self {
        Self {
            current: current.to_vec(),
            previous: previous.to_vec(),
            version: version.max(1),
        }
    }

    pub fn current_key(&self) -> &[u8] {
        &self.current
    }

    pub fn derive(secret: &[u8], version: i64) -> Vec<u8> {
        let mut mac = Hs256::new_from_slice(secret).expect("hmac accepts any key length");
        mac.update(format!("link-protect-v{version}: link-protect token hmac key").as_bytes());
        mac.finalize().into_bytes().to_vec()
    }

    pub fn from_derived_env(get: &dyn Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let Some(current) = get("SMTP_LINK_PROTECT_KEY").filter(|v| !v.is_empty()) else {
            return Ok(None);
        };
        let hex = |name: &str, value: &str| -> Result<Vec<u8>, String> {
            let bytes = value.as_bytes();
            if bytes.len() != 64 || !bytes.iter().all(u8::is_ascii_hexdigit) {
                return Err(format!(
                    "{name} must be 64 hex digits (a derived HMAC-SHA256 key)"
                ));
            }
            Ok(bytes
                .chunks(2)
                .map(|p| {
                    u8::from_str_radix(std::str::from_utf8(p).expect("ascii"), 16).expect("hex")
                })
                .collect())
        };
        let version = match get("SMTP_LINK_PROTECT_VERSION").filter(|v| !v.is_empty()) {
            Some(v) => v
                .trim()
                .parse::<i64>()
                .map_err(|_| "SMTP_LINK_PROTECT_VERSION: not a number".to_owned())?,
            None => 1,
        };
        if version < 1 {
            return Err("SMTP_LINK_PROTECT_VERSION must be >= 1".into());
        }
        let current = hex("SMTP_LINK_PROTECT_KEY", &current)?;
        let previous = match get("SMTP_LINK_PROTECT_KEY_PREVIOUS").filter(|v| !v.is_empty()) {
            Some(_) if version <= 1 => {
                return Err("SMTP_LINK_PROTECT_KEY_PREVIOUS is set but SMTP_LINK_PROTECT_VERSION=1 has no previous generation".into());
            }
            Some(p) => hex("SMTP_LINK_PROTECT_KEY_PREVIOUS", &p)?,
            None => Vec::new(),
        };
        Ok(Some(Self::from_derived(&current, &previous, version)))
    }
}

#[derive(Default, Debug)]
pub struct Claims {
    pub url: String,
    pub message_id: String,
    pub mailbox: i64,
    pub expires: i64,
}

fn b64url(text: &str) -> Option<Vec<u8>> {
    use base64::{
        alphabet::URL_SAFE,
        engine::{general_purpose::GeneralPurpose, DecodePaddingMode, GeneralPurposeConfig},
        Engine,
    };
    let engine = GeneralPurpose::new(
        &URL_SAFE,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(DecodePaddingMode::RequireCanonical),
    );
    let cleaned: String = text.chars().filter(|c| *c != '\r' && *c != '\n').collect();
    engine.decode(cleaned).ok()
}

fn verify_with(token: &str, key: &[u8], now: i64) -> Option<Claims> {
    let (payload_b64, sig_b64) = token.split_once('.')?;
    let sig = b64url(sig_b64)?;
    let mut mac = Hs256::new_from_slice(key).ok()?;
    mac.update(payload_b64.as_bytes());
    mac.verify_slice(&sig).ok()?;
    let payload = b64url(payload_b64)?;
    let fixed = setjoin_http_wire::go_json_bytes(&payload);
    let raw: super::input::LinkClaims = serde_json::from_slice(&fixed).ok()?;
    if now > raw.expires {
        return None;
    }
    Some(Claims {
        url: raw.url,
        message_id: raw.message_id,
        mailbox: raw.mailbox,
        expires: raw.expires,
    })
}

pub fn verify_token(token: &str, keys: &TokenKeys, now: i64) -> Option<Claims> {
    if keys.current.is_empty() {
        return None;
    }
    if let Some(claims) = verify_with(token, &keys.current, now) {
        return Some(claims);
    }
    if keys.previous.is_empty() {
        return None;
    }
    verify_with(token, &keys.previous, now)
}

pub use setjoin_authz::go_url::{go_url_parse, parse_url_host, GoUrl};

pub fn extract_domain(raw: &str) -> Result<String, ()> {
    if raw.is_empty() {
        return Err(());
    }
    if raw.contains("://") {
        parse_url_host(raw)
    } else {
        parse_url_host(&format!("http://{raw}"))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    Safe,
    Malicious,
    Unknown,
}

impl Verdict {
    pub fn text(self) -> &'static str {
        match self {
            Verdict::Safe => "safe",
            Verdict::Malicious => "malicious",
            Verdict::Unknown => "unknown",
        }
    }
}

pub enum DnsFailure {
    NotFound,
    Other(String),
}

pub trait Dns: Send + Sync + 'static {
    fn lookup(&self, name: String) -> BoxFuture<Result<Vec<String>, DnsFailure>>;
}

fn classify(error: &hickory_resolver::net::NetError) -> DnsFailure {
    use hickory_resolver::net::{DnsError, NetError};
    match error {
        NetError::Dns(DnsError::NoRecordsFound(_)) => DnsFailure::NotFound,
        other => DnsFailure::Other(other.to_string()),
    }
}

async fn resolve(
    resolver: hickory_resolver::TokioResolver,
    name: String,
) -> Result<Vec<String>, DnsFailure> {
    match resolver.lookup_ip(name).await {
        Ok(found) => Ok(found.iter().map(|ip| ip.to_string()).collect()),
        Err(error) => Err(classify(&error)),
    }
}

pub struct SystemDns;
impl Dns for SystemDns {
    fn lookup(&self, name: String) -> BoxFuture<Result<Vec<String>, DnsFailure>> {
        Box::pin(async move {
            let resolver = hickory_resolver::TokioResolver::builder_tokio()
                .and_then(|b| b.build())
                .map_err(|e| DnsFailure::Other(e.to_string()))?;
            resolve(resolver, name).await
        })
    }
}

pub struct FixedDns(pub std::net::SocketAddr);
impl Dns for FixedDns {
    fn lookup(&self, name: String) -> BoxFuture<Result<Vec<String>, DnsFailure>> {
        let addr = self.0;
        Box::pin(async move {
            use hickory_resolver::config::{NameServerConfig, ResolverConfig};
            use hickory_resolver::net::runtime::TokioRuntimeProvider;
            let mut server = NameServerConfig::udp(addr.ip());
            for connection in &mut server.connections {
                connection.port = addr.port();
            }
            let mut builder = hickory_resolver::Resolver::builder_with_config(
                ResolverConfig::from_name_servers(vec![server]),
                TokioRuntimeProvider::default(),
            );
            builder.options_mut().attempts = 1;
            builder.options_mut().timeout = std::time::Duration::from_secs(2);
            let resolver = builder
                .build()
                .map_err(|e| DnsFailure::Other(e.to_string()))?;
            resolve(resolver, name).await
        })
    }
}

pub fn is_domain_name(name: &str) -> bool {
    if name == "." {
        return true;
    }
    let b = name.as_bytes();
    if b.is_empty() || b.len() > 254 || (b.len() == 254 && b[253] != b'.') {
        return false;
    }
    let (mut last, mut non_numeric, mut part) = (b'.', false, 0usize);
    for &c in b {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                non_numeric = true;
                part += 1;
            }
            b'0'..=b'9' => part += 1,
            b'-' => {
                if last == b'.' {
                    return false;
                }
                part += 1;
                non_numeric = true;
            }
            b'.' => {
                if last == b'.' || last == b'-' || part > 63 || part == 0 {
                    return false;
                }
                part = 0;
            }
            _ => return false,
        }
        last = c;
    }
    !(last == b'-' || part > 63) && non_numeric
}

async fn spamhaus(dns: &dyn Dns, url: &str) -> Result<Verdict, String> {
    let domain = extract_domain(url).map_err(|()| "cannot extract domain from URL".to_owned())?;
    let name = format!("{domain}.dbl.spamhaus.org");
    if !is_domain_name(&name) {
        return Ok(Verdict::Safe);
    }
    match dns.lookup(name).await {
        Ok(addrs) => Ok(if addrs.iter().any(|a| a.starts_with("127.0.1.")) {
            Verdict::Malicious
        } else {
            Verdict::Safe
        }),
        Err(DnsFailure::NotFound) => Ok(Verdict::Safe),
        Err(DnsFailure::Other(e)) => Err(e),
    }
}

async fn safe_browsing(endpoint: &str, key: &str, url: &str) -> Result<Verdict, String> {
    let body = format!(
        "{{\"client\":{{\"clientId\":\"mailserver\",\"clientVersion\":\"1.0.0\"}},\"threatInfo\":{{\"threatTypes\":[\"MALWARE\",\"SOCIAL_ENGINEERING\",\"UNWANTED_SOFTWARE\",\"POTENTIALLY_HARMFUL_APPLICATION\"],\"platformTypes\":[\"ANY_PLATFORM\"],\"threatEntryTypes\":[\"URL\"],\"threatEntries\":[{{\"url\":{}}}]}}}}",
        setjoin_http_wire::go_string(url)
    );
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(3))
        .build()
        .map_err(|e| e.to_string())?;
    let response = client
        .post(format!("{endpoint}/v5/threatMatches:find?key={key}"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(format!("HTTP {}", response.status().as_u16()));
    }
    let bytes = response.bytes().await.map_err(|e| e.to_string())?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    let found = match value.get("matches") {
        Some(serde_json::Value::Array(items)) => !items.is_empty(),
        Some(serde_json::Value::Null) | None => false,
        Some(_) => return Err("decode response".into()),
    };
    Ok(if found {
        Verdict::Malicious
    } else {
        Verdict::Safe
    })
}

#[derive(Clone)]
pub struct Scanners {
    pub safe_browsing_key: String,
    pub safe_browsing_endpoint: String,
    pub dns: Arc<dyn Dns>,
}

async fn scan(scanners: &Scanners, url: &str) -> (Verdict, Vec<(&'static str, Verdict)>, bool) {
    let mut results: Vec<(&'static str, Verdict)> = vec![];
    let mut has_unknown = false;
    let mut all_errors = true;
    let mut count = 0;
    for name in ["safebrowsing", "spamhaus"] {
        let verdict = match name {
            "safebrowsing" if !scanners.safe_browsing_key.is_empty() => Some(
                safe_browsing(
                    &scanners.safe_browsing_endpoint,
                    &scanners.safe_browsing_key,
                    url,
                )
                .await,
            ),
            "spamhaus" => Some(spamhaus(scanners.dns.as_ref(), url).await),
            _ => None,
        };
        let Some(verdict) = verdict else { continue };
        count += 1;
        match verdict {
            Err(_) => {
                results.push((name, Verdict::Unknown));
                has_unknown = true;
            }
            Ok(v) => {
                all_errors = false;
                results.push((name, v));
                if v == Verdict::Malicious {
                    results.sort_by_key(|r| r.0);
                    return (Verdict::Malicious, results, false);
                }
                if v == Verdict::Unknown {
                    has_unknown = true;
                }
            }
        }
    }
    results.sort_by_key(|r| r.0);
    let verdict = if count == 0 {
        Verdict::Safe
    } else if all_errors || has_unknown {
        Verdict::Unknown
    } else {
        Verdict::Safe
    };
    (verdict, results, count > 0 && all_errors)
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn text_error(status: u16, message: &str, scheme: &str, id: &str) -> Response<Body> {
    setjoin_http_wire::plain_line(status, message, scheme, id)
}

fn page(body: String, head: bool, scheme: &str, id: &str) -> Response<Body> {
    let chunked = body.len() > 2048 && !head;
    let mut r = setjoin_http_wire::json_response(body, hyper::StatusCode::OK, scheme, id);
    r.headers_mut().insert(
        "content-type",
        hyper::header::HeaderValue::from_static("text/html; charset=utf-8"),
    );
    if chunked {
        r.headers_mut().insert(
            "transfer-encoding",
            hyper::header::HeaderValue::from_static("chunked"),
        );
    }
    r
}

fn hex_escape_non_ascii(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b < 0x80 {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02x}"));
        }
    }
    out
}

fn path_clean(p: &str) -> String {
    if p.is_empty() {
        return ".".into();
    }
    let rooted = p.starts_with('/');
    let mut stack: Vec<&str> = vec![];
    for part in p.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if stack.last().is_some_and(|l| *l != "..") {
                    stack.pop();
                } else if !rooted {
                    stack.push("..");
                }
            }
            other => stack.push(other),
        }
    }
    let joined = stack.join("/");
    match (rooted, joined.is_empty()) {
        (true, true) => "/".into(),
        (true, false) => format!("/{joined}"),
        (false, true) => ".".into(),
        (false, false) => joined,
    }
}

fn redirect(url: &str, head: bool, confirmed: bool, scheme: &str, id: &str) -> Response<Body> {
    let mut target = url.to_owned();
    if let Ok(parsed) = go_url_parse(url) {
        if parsed.scheme.is_empty() && parsed.host.is_empty() {
            if target.is_empty() || !target.starts_with('/') {
                target = format!("/{target}");
            }
            let (path, query) = match target.find('?') {
                Some(i) => (target[..i].to_owned(), target[i..].to_owned()),
                None => (target.clone(), String::new()),
            };
            let trailing = path.ends_with('/');
            let mut cleaned = path_clean(&path);
            if trailing && !cleaned.ends_with('/') {
                cleaned.push('/');
            }
            target = cleaned + &query;
        }
    }
    let body = if head {
        String::new()
    } else {
        format!(
            "<a href=\"{}\">Found</a>.\n\n",
            target
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&#34;")
                .replace('\'', "&#39;")
        )
    };
    let mut r = setjoin_http_wire::json_response(body, hyper::StatusCode::FOUND, scheme, id);
    if confirmed {
        r.headers_mut().insert(
            "x-linkprotect-confirmed",
            hyper::header::HeaderValue::from_static("1"),
        );
    }
    if let Ok(location) = hyper::header::HeaderValue::from_str(&hex_escape_non_ascii(&target)) {
        r.headers_mut().insert("location", location);
    }
    r.headers_mut().insert(
        "content-type",
        hyper::header::HeaderValue::from_static("text/html; charset=utf-8"),
    );
    r
}

fn warn_page(url: &str, token: &str) -> String {
    super::link_protect_pages::WARN
        .replace("{URL}", &escape_html(url))
        .replace("{TOKEN}", token)
}

pub fn parse_click_verdict(text: &str) -> Result<String, setjoin_pg::StatementFailure> {
    let bad = || setjoin_pg::StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid link protect verdict".into(),
    };
    let v: serde_json::Value = serde_json::from_str(text).map_err(|_| bad())?;
    v.get("verdict")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .ok_or_else(bad)
}

pub async fn handle_request(
    r: Request<Body>,
    scheme: &str,
    client_ip: IpAddr,
    keys: &TokenKeys,
    scanners: &Scanners,
    store: &dyn LinkProtectStore,
) -> Response<Body> {
    let Some(operation) = random_operation() else {
        return text_error(503, "service unavailable", scheme, "");
    };
    let id = setjoin_http_wire::request_id(r.headers().get("x-request-id"), operation);
    let head = *r.method() == hyper::Method::HEAD;
    let query = |name: &str| setjoin_http_wire::query_param(r.uri().query(), name);
    let token = query("token").unwrap_or_default();
    if token.is_empty() {
        return text_error(400, "link_protect: missing token", scheme, &id);
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let Some(claims) = verify_token(&token, keys, now) else {
        return text_error(400, "link_protect: invalid or expired token", scheme, &id);
    };
    let Ok(strict) = store.strict_mode().await else {
        return page(warn_page(&claims.url, &token), head, scheme, &id);
    };
    let (base, results, all_errors) = scan(scanners, &claims.url).await;
    let scanner_json = format!(
        "{{{}}}",
        results
            .iter()
            .map(|(name, v)| format!("\"{name}\":\"{}\"", v.text()))
            .collect::<Vec<_>>()
            .join(",")
    );
    let ip = client_ip.to_string();
    let decided = store
        .click_audit(
            claims.mailbox,
            &claims.url,
            &claims.message_id,
            base.text(),
            &scanner_json,
            all_errors,
            strict,
            &ip,
            operation,
        )
        .await;
    let verdict = match decided {
        Click::Verdict(v) => v,
        Click::Unscoped | Click::Failed => {
            return page(warn_page(&claims.url, &token), head, scheme, &id);
        }
    };
    let _ = unknown_outcome;
    match verdict.as_str() {
        "safe" => redirect(&claims.url, head, false, scheme, &id),
        "malicious" => page(
            super::link_protect_pages::BLOCK.replace("{URL}", &escape_html(&claims.url)),
            head,
            scheme,
            &id,
        ),
        _ => {
            if query("confirm").as_deref() == Some("1") {
                redirect(&claims.url, head, true, scheme, &id)
            } else {
                page(warn_page(&claims.url, &token), head, scheme, &id)
            }
        }
    }
}
