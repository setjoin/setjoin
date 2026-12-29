//! SSRF-hardened Client ID Metadata Document (CIMD) fetcher & validator (#720).
//!
//! Enforces:
//! - HTTPS-only `client_id` URLs with a non-empty path component, no userinfo/fragment,
//!   and no private/loopback/link-local literal IPs;
//! - Dial-time DNS validation via [`PublicCimdDns`] rejecting every SSRF-blocked IP
//!   (`setjoin_authz::ssrf::blocked`, neutralizing DNS rebinding);
//! - `reqwest::redirect::Policy::none()`, `.no_proxy()`, `.pool_max_idle_per_host(0)`,
//!   5-second request timeout, `Content-Type: application/json`, and 64 KiB body cap;
//! - Strict `client_id` equality with the fetched URL and strict `redirect_uris`
//!   validation rejecting wildcards, fragments, `javascript:`, `data:`, and non-loopback `http://`.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reqwest::StatusCode;
use serde_json::Value;
use url::Url;

pub const MAX_CIMD_BODY: usize = 64 * 1024;
pub const CIMD_FETCH_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_REDIRECT_URIS: usize = 16;

const VALID_SCOPES: &[&str] = &[
    "mail:read",
    "mail:write_local",
    "mail:act",
    "calendar:read",
    "calendar:write_local",
    "calendar:act",
    "drive:read",
    "drive:write_local",
    "drive:act",
    "chat:read",
    "chat:act",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CimdError {
    InvalidClientId(String),
    SsrfBlocked(String),
    FetchFailed(String),
    InvalidDocument(String),
    InvalidRedirectUri(String),
}

impl std::fmt::Display for CimdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidClientId(m) => write!(f, "invalid client_id: {m}"),
            Self::SsrfBlocked(m) => write!(f, "ssrf blocked: {m}"),
            Self::FetchFailed(m) => write!(f, "cimd fetch failed: {m}"),
            Self::InvalidDocument(m) => write!(f, "invalid cimd metadata document: {m}"),
            Self::InvalidRedirectUri(m) => write!(f, "invalid redirect_uri: {m}"),
        }
    }
}

impl std::error::Error for CimdError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCimdMetadata {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub allowed_scopes: Option<Vec<String>>,
    pub raw_document: Value,
    pub cache_ttl_seconds: i32,
}

struct PublicCimdDns;

impl reqwest::dns::Resolve for PublicCimdDns {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let name = name.as_str().to_owned();
        Box::pin(async move {
            let resolved = tokio::net::lookup_host((name.as_str(), 0)).await?;
            let addresses = filter_public_addrs(resolved);
            if addresses.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "CIMD hostname resolved exclusively to non-public or blocked addresses",
                )
                .into());
            }
            Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

pub(crate) fn filter_public_addrs<I: IntoIterator<Item = SocketAddr>>(addrs: I) -> Vec<SocketAddr> {
    addrs
        .into_iter()
        .filter(|addr| !setjoin_authz::ssrf::blocked(addr.ip()))
        .collect()
}

/// Hardened HTTP client dedicated exclusively to fetching CIMD JSON documents.
#[derive(Clone)]
pub struct CimdClient {
    client: reqwest::Client,
}

impl CimdClient {
    pub fn new() -> Result<Self, String> {
        setjoin_tls::install_default_provider();
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(0)
            .dns_resolver(Arc::new(PublicCimdDns))
            .timeout(CIMD_FETCH_TIMEOUT)
            .user_agent("Setjoin-Agent-CIMD/1.0")
            .build()
            .map_err(|e| format!("failed to build CIMD HTTP client: {e}"))?;
        Ok(Self { client })
    }

    pub async fn fetch(&self, client_id: &str) -> Result<VerifiedCimdMetadata, CimdError> {
        let url = validate_cimd_client_id(client_id)?;
        fetch_from_url(&self.client, url, client_id).await
    }

    #[cfg(test)]
    pub(crate) async fn fetch_url_for_test(
        &self,
        url: &str,
        expected_client_id: &str,
    ) -> Result<VerifiedCimdMetadata, CimdError> {
        let parsed =
            Url::parse(url).map_err(|e| CimdError::InvalidClientId(format!("parse error: {e}")))?;
        setjoin_tls::install_default_provider();
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(0)
            .timeout(CIMD_FETCH_TIMEOUT)
            .build()
            .map_err(|e| CimdError::FetchFailed(e.to_string()))?;
        fetch_from_url(&client, parsed, expected_client_id).await
    }
}

async fn fetch_from_url(
    client: &reqwest::Client,
    url: Url,
    expected_client_id: &str,
) -> Result<VerifiedCimdMetadata, CimdError> {
    let mut resp = client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("non-public")
                || msg.contains("blocked")
                || msg.contains("PermissionDenied")
            {
                CimdError::SsrfBlocked(msg)
            } else {
                CimdError::FetchFailed(msg)
            }
        })?;

    if resp.status() != StatusCode::OK {
        return Err(CimdError::FetchFailed(format!(
            "unexpected HTTP status {}",
            resp.status().as_u16()
        )));
    }

    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    if let Some(len) = resp.content_length() {
        if len > MAX_CIMD_BODY as u64 {
            return Err(CimdError::InvalidDocument(format!(
                "Content-Length {len} exceeds {MAX_CIMD_BODY} bytes"
            )));
        }
    }

    let cache_ttl = resp
        .headers()
        .get(reqwest::header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_max_age);

    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| CimdError::FetchFailed(format!("body read error: {e}")))?
    {
        if body.len().saturating_add(chunk.len()) > MAX_CIMD_BODY {
            return Err(CimdError::InvalidDocument(format!(
                "response body exceeds {MAX_CIMD_BODY} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }

    validate_cimd_document(
        expected_client_id,
        content_type.as_deref(),
        &body,
        cache_ttl,
    )
}

fn parse_max_age(cache_control: &str) -> Option<i32> {
    for part in cache_control.split(',') {
        let trimmed = part.trim();
        if let Some(val) = trimmed
            .strip_prefix("max-age=")
            .or_else(|| trimmed.strip_prefix("MAX-AGE="))
        {
            if let Ok(secs) = val.trim().parse::<i32>() {
                return Some(secs);
            }
        }
    }
    None
}

pub fn validate_cimd_client_id(raw: &str) -> Result<Url, CimdError> {
    if raw.is_empty()
        || raw.len() > 512
        || raw.trim() != raw
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(CimdError::InvalidClientId(
            "client_id must be a clean <=512-byte HTTPS URL".into(),
        ));
    }
    let url =
        Url::parse(raw).map_err(|e| CimdError::InvalidClientId(format!("invalid URL: {e}")))?;
    if url.scheme() != "https" {
        return Err(CimdError::InvalidClientId(
            "CIMD client_id must use https://".into(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(CimdError::InvalidClientId(
            "CIMD client_id must not contain userinfo".into(),
        ));
    }
    if url.fragment().is_some() {
        return Err(CimdError::InvalidClientId(
            "CIMD client_id must not contain a URL fragment".into(),
        ));
    }
    if url.path().len() <= 1 {
        return Err(CimdError::InvalidClientId(
            "CIMD client_id must contain a non-root path component".into(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| CimdError::InvalidClientId("missing host".into()))?;
    let host_norm = host.trim_matches(['[', ']']).to_ascii_lowercase();
    if host_norm == "localhost"
        || host_norm.ends_with(".localhost")
        || host_norm.ends_with(".local")
        || host_norm.ends_with(".internal")
    {
        return Err(CimdError::SsrfBlocked(format!(
            "internal hostname rejected: {host}"
        )));
    }
    if let Ok(ip) = host_norm.parse::<IpAddr>() {
        if setjoin_authz::ssrf::blocked(ip) {
            return Err(CimdError::SsrfBlocked(format!(
                "blocked IP literal in client_id: {ip}"
            )));
        }
    }
    Ok(url)
}

pub fn domain_matches_allowlist(host: &str, allowed_domains: &[String]) -> bool {
    if allowed_domains.is_empty() {
        return true;
    }
    let norm = host.trim_end_matches('.').to_ascii_lowercase();
    allowed_domains.iter().any(|pattern| {
        let p = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
        if p.is_empty() {
            return false;
        }
        if let Some(base) = p.strip_prefix("*.") {
            !base.is_empty() && norm.ends_with(&format!(".{base}"))
        } else if p.starts_with('.') {
            norm.ends_with(&p)
        } else {
            norm == p
        }
    })
}

pub fn validate_redirect_uri(raw: &str) -> Result<String, CimdError> {
    if raw.is_empty()
        || raw.len() > 2048
        || raw.trim() != raw
        || raw
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(CimdError::InvalidRedirectUri(
            "redirect_uri contains whitespace or control characters".into(),
        ));
    }
    if raw.contains('*') {
        return Err(CimdError::InvalidRedirectUri(
            "wildcard redirect_uris are forbidden".into(),
        ));
    }
    let url = Url::parse(raw)
        .map_err(|e| CimdError::InvalidRedirectUri(format!("invalid redirect_uri URL: {e}")))?;
    if url.fragment().is_some() {
        return Err(CimdError::InvalidRedirectUri(
            "redirect_uri must not include a fragment".into(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(CimdError::InvalidRedirectUri(
            "redirect_uri must not contain userinfo".into(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| CimdError::InvalidRedirectUri("redirect_uri missing host".into()))?
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    match url.scheme() {
        "https" => Ok(raw.to_owned()),
        "http" => {
            if matches!(host.as_str(), "127.0.0.1" | "::1" | "localhost") {
                Ok(raw.to_owned())
            } else {
                Err(CimdError::InvalidRedirectUri(
                    "http:// redirect_uri is permitted only for loopback hosts".into(),
                ))
            }
        }
        other => Err(CimdError::InvalidRedirectUri(format!(
            "unsupported redirect_uri scheme '{other}'"
        ))),
    }
}

pub fn validate_cimd_document(
    expected_client_id: &str,
    content_type: Option<&str>,
    body: &[u8],
    cache_ttl_seconds: Option<i32>,
) -> Result<VerifiedCimdMetadata, CimdError> {
    if body.len() > MAX_CIMD_BODY {
        return Err(CimdError::InvalidDocument(format!(
            "document exceeds {MAX_CIMD_BODY} bytes"
        )));
    }
    let media_type = content_type
        .and_then(|ct| ct.split(';').next())
        .map(|mt| mt.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if media_type != "application/json" {
        return Err(CimdError::InvalidDocument(format!(
            "Content-Type must be application/json (got '{media_type}')"
        )));
    }

    let doc: Value = setjoin_contracts::json::parse_json(body)
        .map_err(|_| CimdError::InvalidDocument("malformed JSON".into()))?;
    let obj = doc
        .as_object()
        .ok_or_else(|| CimdError::InvalidDocument("CIMD metadata must be a JSON object".into()))?;

    let doc_client_id = obj.get("client_id").and_then(Value::as_str).unwrap_or("");
    if doc_client_id != expected_client_id {
        return Err(CimdError::InvalidDocument(
            "document client_id does not exactly match requested client_id".into(),
        ));
    }

    if let Some(method_val) = obj
        .get("token_endpoint_auth_method")
        .filter(|v| !v.is_null())
    {
        if method_val.as_str() != Some("none") {
            return Err(CimdError::InvalidDocument(
                "CIMD clients must be public PKCE clients (token_endpoint_auth_method = none)"
                    .into(),
            ));
        }
    }

    let redirect_arr = obj
        .get("redirect_uris")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            CimdError::InvalidDocument("redirect_uris must be a non-empty JSON array".into())
        })?;
    if redirect_arr.is_empty() || redirect_arr.len() > MAX_REDIRECT_URIS {
        return Err(CimdError::InvalidDocument(format!(
            "redirect_uris count must be between 1 and {MAX_REDIRECT_URIS}"
        )));
    }
    let mut redirect_uris = Vec::with_capacity(redirect_arr.len());
    for entry in redirect_arr {
        let uri = entry
            .as_str()
            .ok_or_else(|| CimdError::InvalidRedirectUri("redirect_uri must be a string".into()))?;
        redirect_uris.push(validate_redirect_uri(uri)?);
    }

    let fallback_name = Url::parse(expected_client_id)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| "MCP Client".to_owned());
    let raw_name = obj
        .get("client_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&fallback_name);
    let client_name: String = raw_name.chars().take(128).collect();

    let allowed_scopes = match obj.get("scope") {
        Some(Value::String(raw_scope)) => {
            let parsed: Vec<String> = raw_scope
                .split_whitespace()
                .filter(|s| VALID_SCOPES.contains(s))
                .map(str::to_owned)
                .collect();
            if parsed.is_empty() {
                return Err(CimdError::InvalidDocument(
                    "CIMD scope declared no valid agent scopes".into(),
                ));
            }
            Some(parsed)
        }
        Some(_) => return Err(CimdError::InvalidDocument("scope must be a string".into())),
        None => None,
    };

    let ttl = cache_ttl_seconds.unwrap_or(3600).clamp(60, 86_400);

    Ok(VerifiedCimdMetadata {
        client_id: expected_client_id.to_owned(),
        client_name,
        redirect_uris,
        allowed_scopes,
        raw_document: doc,
        cache_ttl_seconds: ttl,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn client_id_rejects_non_https_and_blocked_literals() {
        assert!(matches!(
            validate_cimd_client_id("http://client.example/meta.json"),
            Err(CimdError::InvalidClientId(_))
        ));
        assert!(matches!(
            validate_cimd_client_id("https://client.example/"),
            Err(CimdError::InvalidClientId(_))
        ));
        assert!(matches!(
            validate_cimd_client_id("https://127.0.0.1/client.json"),
            Err(CimdError::SsrfBlocked(_))
        ));
        assert!(matches!(
            validate_cimd_client_id("https://169.254.169.254/latest/meta-data"),
            Err(CimdError::SsrfBlocked(_))
        ));
        assert!(matches!(
            validate_cimd_client_id("https://localhost/client.json"),
            Err(CimdError::SsrfBlocked(_))
        ));
        assert!(validate_cimd_client_id("https://app.example/oauth/client.json").is_ok());
    }

    #[test]
    fn dns_rebinding_filter_drops_private_and_link_local_ips() {
        let blocked = filter_public_addrs([
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 443),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443),
        ]);
        assert_eq!(
            blocked,
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                443
            )]
        );

        let all_private = filter_public_addrs([
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 443),
        ]);
        assert!(all_private.is_empty());
    }

    #[test]
    fn redirect_uri_validation_rejects_dangerous_schemes_wildcards_and_non_loopback_http() {
        for bad in [
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "https://*.evil.test/callback",
            "https://evil.test/cb/*",
            "http://remote.example/callback",
            "https://app.example/cb#frag",
            "https://user:pass@app.example/cb",
        ] {
            assert!(
                validate_redirect_uri(bad).is_err(),
                "redirect_uri must be rejected: {bad}"
            );
        }

        for good in [
            "http://127.0.0.1:4100/callback",
            "http://[::1]:4100/callback",
            "http://localhost:8080/oauth/callback",
            "https://client.example/oauth/callback",
        ] {
            assert!(
                validate_redirect_uri(good).is_ok(),
                "valid redirect_uri rejected: {good}"
            );
        }
    }

    #[test]
    fn cimd_document_validation_checks_content_type_client_id_and_size() {
        let cid = "https://client.example/oauth/meta.json";
        let valid = serde_json::json!({
            "client_id": cid,
            "client_name": "Example Agent",
            "redirect_uris": ["http://127.0.0.1:4100/cb"],
            "token_endpoint_auth_method": "none",
            "scope": "mail:read drive:read",
        })
        .to_string();

        let parsed = validate_cimd_document(
            cid,
            Some("application/json; charset=utf-8"),
            valid.as_bytes(),
            Some(1200),
        )
        .unwrap();
        assert_eq!(parsed.client_name, "Example Agent");
        assert_eq!(parsed.cache_ttl_seconds, 1200);
        assert_eq!(
            parsed.allowed_scopes.as_deref(),
            Some(&["mail:read".to_owned(), "drive:read".to_owned()][..])
        );

        assert!(validate_cimd_document(cid, Some("text/html"), valid.as_bytes(), None).is_err());

        let wrong_cid = serde_json::json!({
            "client_id": "https://other.example/meta.json",
            "redirect_uris": ["http://127.0.0.1:4100/cb"],
        })
        .to_string();
        assert!(
            validate_cimd_document(cid, Some("application/json"), wrong_cid.as_bytes(), None)
                .is_err()
        );

        let oversized = vec![b'a'; MAX_CIMD_BODY + 1];
        assert!(validate_cimd_document(cid, Some("application/json"), &oversized, None).is_err());
    }

    #[test]
    fn cimd_only_omitted_scope_allows_defaults() -> Result<(), CimdError> {
        let cid = "https://client.example/meta.json";
        let mut doc = serde_json::json!({
            "client_id": cid,
            "redirect_uris": ["https://client.example/callback"],
        });
        let parse = |doc: &Value| {
            let body = doc.to_string();
            validate_cimd_document(cid, Some("application/json"), body.as_bytes(), None)
        };
        assert_eq!(parse(&doc)?.allowed_scopes, None);
        for scope in [
            Value::Null,
            serde_json::json!(["mail:read"]),
            Value::Bool(false),
        ] {
            doc["scope"] = scope;
            assert!(matches!(parse(&doc), Err(CimdError::InvalidDocument(_))));
        }
        Ok(())
    }

    #[test]
    fn cimd_rejects_duplicate_decoded_scope_names() {
        let body = br#"{
            "client_id": "https://client.example/meta.json",
            "redirect_uris": ["https://client.example/callback"],
            "scope": "mail:read",
            "sc\u006fpe": "drive:read"
        }"#;
        assert!(matches!(
            validate_cimd_document(
                "https://client.example/meta.json",
                Some("application/json"),
                body,
                None
            ),
            Err(CimdError::InvalidDocument(_))
        ));
    }

    async fn spawn_once_http(response: String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        format!("http://{addr}/client.json")
    }

    #[tokio::test]
    async fn cimd_fetcher_refuses_redirects_html_and_oversized_responses() {
        setjoin_tls::install_default_provider();
        let client = CimdClient::new().unwrap();

        // 1. 302 redirect is never followed and fails closed.
        let redir_url = spawn_once_http(
            "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data\r\nContent-Length: 0\r\n\r\n"
                .into(),
        )
        .await;
        assert!(matches!(
            client
                .fetch_url_for_test(&redir_url, "https://client.example/client.json")
                .await,
            Err(CimdError::FetchFailed(_))
        ));

        // 2. Non-JSON Content-Type rejected.
        let html_url = spawn_once_http(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 10\r\n\r\n<html>ok!>"
                .into(),
        )
        .await;
        assert!(matches!(
            client
                .fetch_url_for_test(&html_url, "https://client.example/client.json")
                .await,
            Err(CimdError::InvalidDocument(_))
        ));

        // 3. Oversized body (>64 KiB) rejected before parsing.
        let giant = "x".repeat(MAX_CIMD_BODY + 128);
        let giant_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            giant.len(),
            giant
        );
        let giant_url = spawn_once_http(giant_resp).await;
        assert!(matches!(
            client
                .fetch_url_for_test(&giant_url, "https://client.example/client.json")
                .await,
            Err(CimdError::InvalidDocument(_))
        ));

        // 4. Valid CIMD JSON document parses cleanly.
        let cid = "https://client.example/client.json";
        let ok_body = serde_json::json!({
            "client_id": cid,
            "client_name": "Mock MCP",
            "redirect_uris": ["http://127.0.0.1:4100/callback"],
            "token_endpoint_auth_method": "none",
            "scope": "mail:read"
        })
        .to_string();
        let ok_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: max-age=1800\r\nContent-Length: {}\r\n\r\n{}",
            ok_body.len(),
            ok_body
        );
        let ok_url = spawn_once_http(ok_resp).await;
        let meta = client.fetch_url_for_test(&ok_url, cid).await.unwrap();
        assert_eq!(meta.client_id, cid);
        assert_eq!(meta.client_name, "Mock MCP");
        assert_eq!(meta.cache_ttl_seconds, 1800);
    }
}
