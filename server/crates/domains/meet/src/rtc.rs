//! F13 `/rtc` and `/rtc/` signal-proxy primitives (#410).
//!
//! Pure URL parsing, path canonicalization, request rewriting, gzip decoding,
//! and WebSocket upgrade tunnelling live here; `crates/http-adapters/src/rtc.rs`
//! wires `Intercept`, `PolicyGate`, and the unconfigured catch-all fallback.

use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt, Full, Limited};
use hyper::header::{HeaderMap, HeaderName, HeaderValue, CONNECTION, UPGRADE};
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::TokioIo;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type Body = BoxBody<Bytes, BoxError>;

const MAX_SIGNAL_BODY: usize = 4 << 20;

/// Default SFU signal address when `LIVEKIT_URL` is unset or empty.
pub const SFU_SIGNAL: &str = "127.0.0.1:7880";

/// Keep invalid explicit settings distinct from an absent upstream.
pub fn signal_upstream_from_url(livekit_url: &str) -> Result<String, &'static str> {
    if livekit_url.is_empty() {
        return Ok(SFU_SIGNAL.to_owned());
    }
    signal_origin(livekit_url).ok_or("invalid LIVEKIT_URL: expected TLS or a loopback endpoint")
}

fn signal_origin(url: &str) -> Option<String> {
    let uri = url.parse::<Uri>().ok()?;
    let (tls, authority) = if let Some(scheme) = uri.scheme_str() {
        let tls = if scheme.eq_ignore_ascii_case("ws") || scheme.eq_ignore_ascii_case("http") {
            false
        } else if scheme.eq_ignore_ascii_case("wss") || scheme.eq_ignore_ascii_case("https") {
            true
        } else {
            return None;
        };
        let authority = uri.authority()?.as_str().rsplit('@').next()?;
        (tls, authority)
    } else {
        // Legacy direct callers supply a bare loopback host:port.
        (false, url)
    };
    let authority = authority.parse::<hyper::http::uri::Authority>().ok()?;
    if !crate::livekit::valid_sidecar_authority(&authority, tls) {
        return None;
    }
    let (scheme, default_port) = if tls { ("https", 443) } else { ("http", 80) };
    let port = match authority.port_u16() {
        Some(port) => port,
        None if uri.scheme().is_some() => default_port,
        None => return None,
    };
    Some(format!("{scheme}://{}:{port}", authority.host()))
}

pub fn signal_upstream_from_env() -> Result<String, &'static str> {
    match std::env::var("LIVEKIT_URL") {
        Ok(url) => signal_upstream_from_url(&url),
        Err(std::env::VarError::NotPresent) => signal_upstream_from_url(""),
        Err(std::env::VarError::NotUnicode(_)) => Err("LIVEKIT_URL must be valid Unicode"),
    }
}

const HOP_BY_HOP: [&str; 8] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
];

fn strip_api_prefix(path: &str) -> &str {
    path.strip_prefix("/api")
        .filter(|rest| rest.starts_with('/'))
        .unwrap_or(path)
}

pub fn is_rtc(path: &str) -> bool {
    let Some(rest) = strip_api_prefix(path).strip_prefix('/') else {
        return false;
    };
    let first = rest.split('/').next().unwrap_or("");
    setjoin_http_wire::query::unescape_percent(first) == b"rtc"
}

/// Go's `net/http` request-line `url.ParseRequestURI` bad-escape rejection
/// (400), run before outer CSRF and edge rate limiting.
pub fn bad_escape_check(req: &Request<Body>) -> Option<Response<Body>> {
    let path = req.uri().path();
    (is_rtc(path) && unescape(path).is_none())
        .then(|| empty(StatusCode::BAD_REQUEST, HeaderMap::new()))
}

pub fn canonical_check(
    req: &Request<Body>,
    scheme: &str,
    id: &str,
) -> Result<Vec<u8>, Box<Response<Body>>> {
    let raw = req.uri().path();
    let Some(decoded) = unescape(raw) else {
        // Go rejects a malformed escape while parsing the request line.
        return Err(Box::new(empty(StatusCode::BAD_REQUEST, HeaderMap::new())));
    };
    let escaped = if valid_encoded(raw) {
        raw.to_owned()
    } else {
        escape_path(&decoded)
    };
    let cleaned = clean_path(&escaped);
    if cleaned != escaped && req.method() != Method::CONNECT {
        return Err(Box::new(redirect(
            req.method(),
            &cleaned,
            req.uri().query(),
            envelope(scheme, id),
        )));
    }
    Ok(decoded)
}

/// Go's middleware envelope: `SecurityHeaders`, `Cache-Control: no-store` (the
/// policy table's default for this path) and `X-Request-ID`.
pub fn envelope(scheme: &str, id: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    setjoin_http_wire::response::security_headers(&mut h, scheme);
    h.insert("cache-control", HeaderValue::from_static("no-store"));
    if let Ok(v) = HeaderValue::from_str(id) {
        h.insert("x-request-id", v);
    }
    h
}

pub fn empty(status: StatusCode, mut headers: HeaderMap) -> Response<Body> {
    let mut resp = Response::new(Full::new(Bytes::new()).map_err(|n| match n {}).boxed());
    *resp.status_mut() = status;
    std::mem::swap(resp.headers_mut(), &mut headers);
    resp
}

fn rewrite_request_headers(h: &mut HeaderMap, client_ip: &str, scheme: &'static str) {
    let host = h.remove(hyper::header::HOST);
    h.remove(hyper::header::COOKIE);
    // Strip incoming Connection options before adding the proxy's own fields.
    strip_hop_by_hop(h);
    for name in [
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
    ] {
        h.remove(name);
    }
    if let Ok(v) = HeaderValue::from_str(client_ip) {
        h.insert("x-forwarded-for", v);
    }
    if let Some(host) = host {
        h.insert("x-forwarded-host", host);
    }
    h.insert("x-forwarded-proto", HeaderValue::from_static(scheme));
}

fn signal_path(decoded: &[u8]) -> Option<&'static str> {
    match decoded.strip_prefix(b"/rtc")? {
        b"" | b"/" => Some("/"),
        b"/rtc" => Some("/rtc"),
        b"/rtc/validate" => Some("/rtc/validate"),
        b"/rtc/v1" => Some("/rtc/v1"),
        b"/rtc/v1/validate" => Some("/rtc/v1/validate"),
        b"/settings/regions" => Some("/settings/regions"),
        _ => None,
    }
}

async fn send_signal(
    client: &Client<HttpConnector, Body>,
    request: Request<Body>,
) -> Result<Response<Body>, ()> {
    if request.uri().scheme_str() == Some("http") {
        let response = client.request(request).await.map_err(|_| ())?;
        return Ok(response.map(|body| body.map_err(|e| Box::new(e) as BoxError).boxed()));
    }

    // The gateway's HttpConnector cannot negotiate TLS. Keep HTTP/1 upgrades
    // and let the proxy below handle gzip and redirects on both transports.
    static TLS: std::sync::OnceLock<Option<reqwest::Client>> = std::sync::OnceLock::new();
    let tls = TLS.get_or_init(|| {
        setjoin_tls::install_default_provider();
        reqwest::Client::builder()
            .https_only(true)
            .http1_only()
            .no_proxy()
            .no_gzip()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .ok()
    });
    let tls = tls.as_ref().ok_or(())?;
    let request = request.map(reqwest::Body::wrap);
    let request = reqwest::Request::try_from(request).map_err(|_| ())?;
    let response: Response<reqwest::Body> = tls.execute(request).await.map_err(|_| ())?.into();
    Ok(response.map(|body| body.map_err(|e| Box::new(e) as BoxError).boxed()))
}

pub async fn serve(
    mut req: Request<Body>,
    scheme: &'static str,
    client_ip: &str,
    id: String,
    decoded: &[u8],
    upstream: &str,
    client: &Client<HttpConnector, Body>,
) -> Response<Body> {
    let headers = envelope(scheme, &id);
    let target_decoded = if req
        .uri()
        .path()
        .strip_prefix("/api")
        .is_some_and(|rest| rest.starts_with('/'))
    {
        decoded.strip_prefix(b"/api").unwrap_or(decoded)
    } else {
        decoded
    };
    let Some(path) = signal_path(target_decoded) else {
        return empty(StatusCode::NOT_FOUND, headers);
    };
    let Some(origin) = signal_origin(upstream) else {
        return empty(StatusCode::SERVICE_UNAVAILABLE, headers);
    };
    let mut target = format!("{origin}{path}");
    if let Some(q) = req.uri().query() {
        let cleaned = clean_query_params(q);
        if !cleaned.is_empty() || q.is_empty() {
            target.push('?');
            target.push_str(&cleaned);
        }
    }
    let uri: Uri = match target.parse() {
        Ok(u) => u,
        Err(_) => return empty(StatusCode::BAD_GATEWAY, headers),
    };

    let upgrade = upgrade_type(req.headers());
    let client_upgrade = upgrade.as_ref().map(|_| hyper::upgrade::on(&mut req));
    let method = req.method().clone();
    let (mut parts, body) = req.into_parts();
    let h = &mut parts.headers;
    // The front door drops `Te` before Go sees it, so `Te: trailers` is never
    // re-added upstream (the recorded oracle runs behind the same gateway).
    rewrite_request_headers(h, client_ip, scheme);
    if let Some(proto) = &upgrade {
        h.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
        h.insert(UPGRADE, proto.clone());
    }
    // net/http's Transport asks for gzip itself and decodes the answer.
    let own_gzip =
        !h.contains_key("accept-encoding") && !h.contains_key("range") && method != Method::HEAD;
    if own_gzip {
        h.insert("accept-encoding", HeaderValue::from_static("gzip"));
    }
    parts.uri = uri;
    parts.version = hyper::Version::HTTP_11;
    parts.extensions = Default::default();

    let mut resp = match send_signal(client, Request::from_parts(parts, body)).await {
        Ok(resp) => resp,
        Err(_) => return empty(StatusCode::BAD_GATEWAY, headers),
    };
    resp.headers_mut().remove(hyper::header::SET_COOKIE);

    if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
        let answered = upgrade_type(resp.headers());
        let (Some(wanted), Some(got), Some(client_upgrade)) =
            (upgrade.as_ref(), answered, client_upgrade)
        else {
            return empty(StatusCode::BAD_GATEWAY, headers);
        };
        if !wanted.as_bytes().eq_ignore_ascii_case(got.as_bytes()) {
            return empty(StatusCode::BAD_GATEWAY, headers);
        }
        let upstream_upgrade = hyper::upgrade::on(&mut resp);
        tokio::spawn(async move {
            let (Ok(client), Ok(server)) = (client_upgrade.await, upstream_upgrade.await) else {
                return;
            };
            tunnel(TokioIo::new(client), TokioIo::new(server)).await;
        });
        let (parts, _) = resp.into_parts();
        // Go hijacks the connection: its Cache-Control stamp (first write) never
        // happens. The front door re-emits the pair in lower case.
        let mut out = headers;
        out.remove("cache-control");
        for (k, v) in &parts.headers {
            if k == CONNECTION {
                continue;
            }
            out.append(k.clone(), v.clone());
        }
        out.insert(CONNECTION, HeaderValue::from_static("upgrade"));
        return empty(StatusCode::SWITCHING_PROTOCOLS, out);
    }

    let (mut parts, body) = resp.into_parts();
    let gunzip = own_gzip
        && parts
            .headers
            .get("content-encoding")
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"gzip"));
    strip_hop_by_hop(&mut parts.headers);
    let mut out = headers;
    for (k, v) in &parts.headers {
        if k == "cache-control" || (gunzip && (k == "content-encoding" || k == "content-length")) {
            continue;
        }
        out.append(k.clone(), v.clone());
    }
    let body: Body = if gunzip {
        let Some(decoded) = read_signal_gzip(body).await else {
            return empty(StatusCode::BAD_GATEWAY, out);
        };
        Full::new(decoded).map_err(|n| match n {}).boxed()
    } else {
        body
    };
    let mut resp = Response::new(body);
    *resp.status_mut() = parts.status;
    *resp.headers_mut() = out;
    resp
}

async fn read_signal_gzip(body: Body) -> Option<Bytes> {
    // Resolve Limited's error conversion before the future's Send check.
    let limited: Body = Limited::new(body, MAX_SIGNAL_BODY).boxed();
    let encoded = limited.collect().await.ok()?;
    decode_gzip(&encoded.to_bytes()).ok()
}

fn decode_gzip(encoded: &[u8]) -> std::io::Result<Bytes> {
    use std::io::Read;
    let mut decoded = Vec::new();
    flate2::read::MultiGzDecoder::new(encoded)
        .take(MAX_SIGNAL_BODY as u64 + 1)
        .read_to_end(&mut decoded)?;
    if decoded.len() > MAX_SIGNAL_BODY {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    Ok(Bytes::from(decoded))
}

/// Copies both ways; the first side to finish closes both, as Go's
/// `handleUpgradeResponse` does.
async fn tunnel<A, B>(a: A, b: B)
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{copy, split, AsyncWriteExt};
    let ((mut ar, mut aw), (mut br, mut bw)) = (split(a), split(b));
    tokio::select! {
        _ = copy(&mut ar, &mut bw) => {}
        _ = copy(&mut br, &mut aw) => {}
    }
    let _ = aw.shutdown().await;
    let _ = bw.shutdown().await;
}

fn upgrade_type(headers: &HeaderMap) -> Option<HeaderValue> {
    let wants = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case("upgrade"));
    wants.then(|| headers.get(UPGRADE).cloned()).flatten()
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|t| HeaderName::from_bytes(t.trim().as_bytes()).ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in HOP_BY_HOP {
        headers.remove(name);
    }
    headers.remove(UPGRADE);
}

/// `http.Redirect` as `ServeMux` uses it for a non-canonical path.
fn redirect(
    method: &Method,
    cleaned: &str,
    query: Option<&str>,
    mut headers: HeaderMap,
) -> Response<Body> {
    let mut location = escape_path(cleaned.as_bytes());
    if let Some(q) = query {
        location.push('?');
        location.push_str(q);
    }
    let get = method == Method::GET;
    let body = if get {
        let escaped = setjoin_http_wire::html_escape(&location);
        Bytes::from(format!("<a href=\"{escaped}\">Temporary Redirect</a>.\n\n"))
    } else {
        Bytes::new()
    };
    if let Ok(v) = HeaderValue::from_str(&location) {
        headers.insert(hyper::header::LOCATION, v);
    }
    if get || method == Method::HEAD {
        headers.insert(
            hyper::header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
    }
    let mut resp = Response::new(Full::new(body).map_err(|n| match n {}).boxed());
    *resp.status_mut() = StatusCode::TEMPORARY_REDIRECT;
    *resp.headers_mut() = headers;
    resp
}

/// `net/http.cleanPath`: `path.Clean` keeping a trailing slash.
fn clean_path(p: &str) -> String {
    if p.is_empty() {
        return "/".into();
    }
    let p = if p.starts_with('/') {
        p.to_owned()
    } else {
        format!("/{p}")
    };
    let mut stack: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            s => stack.push(s),
        }
    }
    let mut np = format!("/{}", stack.join("/"));
    if p.ends_with('/') && np != "/" {
        np.push('/');
    }
    np
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// `url.PathUnescape` over the request path: `None` on a malformed escape.
fn unescape(p: &str) -> Option<Vec<u8>> {
    let bytes = p.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = from_hex(*bytes.get(i + 1)?)?;
            let lo = from_hex(*bytes.get(i + 2)?)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Some(out)
}

fn is_unescaped_path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'_'
                | b'.'
                | b'~'
                | b'$'
                | b'&'
                | b'+'
                | b','
                | b'/'
                | b':'
                | b';'
                | b'='
                | b'@'
        )
}

/// `net/url`'s `validEncoded(p, encodePath)` (Go 1.26.6 net/url/url.go:665-685).
fn valid_encoded(p: &str) -> bool {
    p.bytes().all(|c| {
        matches!(
            c,
            b'!' | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
                | b'['
                | b']'
                | b'%'
        ) || is_unescaped_path_byte(c)
    })
}

/// `url.URL.EscapedPath` of decoded path bytes with no `RawPath`.
fn escape_path(p: &[u8]) -> String {
    if p == b"*" {
        return "*".into();
    }
    let mut out = String::with_capacity(p.len());
    for &b in p {
        if is_unescaped_path_byte(b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Go `net/http/httputil.cleanQueryParams` parity: keep valid queries verbatim;
/// strip semicolon-containing or malformed percent-escape segments via
/// `url.ParseQuery`, and discard the entire query when raw `&`-delimited
/// segments exceed `MAX_PARAMS` (10,000).
fn clean_query_params(s: &str) -> String {
    const MAX_PARAMS: usize = 10_000;
    let b = s.as_bytes();
    let num_params = b.iter().filter(|&&c| c == b'&').count() + 1;
    if num_params > MAX_PARAMS {
        return String::new();
    }
    let mut i = 0;
    let mut needs_clean = false;
    while i < b.len() {
        match b[i] {
            b';' => {
                needs_clean = true;
                break;
            }
            b'%' => {
                if i + 2 >= b.len()
                    || !b[i + 1].is_ascii_hexdigit()
                    || !b[i + 2].is_ascii_hexdigit()
                {
                    needs_clean = true;
                    break;
                }
                i += 3;
            }
            _ => i += 1,
        }
    }
    if !needs_clean {
        return s.to_owned();
    }
    reencode_query(s)
}

fn query_unescape(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let hi = from_hex(*b.get(i + 1)?)?;
                let lo = from_hex(*b.get(i + 2)?)?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    Some(out)
}

fn query_escape(bytes: &[u8], out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0xf) as usize] as char);
        }
    }
}

fn reencode_query(s: &str) -> String {
    let mut map: std::collections::BTreeMap<Vec<u8>, Vec<Vec<u8>>> =
        std::collections::BTreeMap::new();
    for part in s.split('&') {
        if part.is_empty() || part.contains(';') {
            continue;
        }
        let (raw_k, raw_v) = part.split_once('=').unwrap_or((part, ""));
        let (Some(k), Some(v)) = (query_unescape(raw_k), query_unescape(raw_v)) else {
            continue;
        };
        map.entry(k).or_default().push(v);
    }
    let mut out = String::new();
    for (k, vals) in map {
        for v in vals {
            if !out.is_empty() {
                out.push('&');
            }
            query_escape(&k, &mut out);
            out.push('=');
            query_escape(&v, &mut out);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_options_cannot_remove_proxy_forwarding_headers() {
        let mut h = HeaderMap::new();
        h.insert("host", HeaderValue::from_static("meet.example"));
        h.insert("forwarded", HeaderValue::from_static("proto=http"));
        h.insert("x-forwarded-for", HeaderValue::from_static("unknown"));
        h.insert("x-hop", HeaderValue::from_static("local"));
        h.append(
            CONNECTION,
            HeaderValue::from_static("X-Hop, X-Forwarded-For"),
        );
        h.append(
            CONNECTION,
            HeaderValue::from_static("X-Forwarded-Host, X-Forwarded-Proto"),
        );

        rewrite_request_headers(&mut h, "192.0.2.1", "https");

        assert_eq!(h.len(), 3);
        assert_eq!(h["x-forwarded-for"], "192.0.2.1");
        assert_eq!(h["x-forwarded-host"], "meet.example");
        assert_eq!(h["x-forwarded-proto"], "https");
    }

    #[test]
    fn canonical_check_keeps_bad_escapes_distinct_from_redirects() -> Result<(), BoxError> {
        let check = |path: &str| {
            Request::builder()
                .uri(path)
                .body(empty(StatusCode::OK, HeaderMap::new()).into_body())
                .map(|request| canonical_check(&request, "https", "rtc-check"))
        };
        let bad = check("/rtc/%zz")?.expect_err("invalid percent escape");
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
        assert!(bad.headers().is_empty());

        let redirect = check("/rtc//a/../b?protocol=15")?.expect_err("unclean path");
        assert_eq!(redirect.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(redirect.headers()["location"], "/rtc/b?protocol=15");
        assert_eq!(redirect.headers()["x-request-id"], "rtc-check");
        assert_eq!(redirect.headers()["cache-control"], "no-store");

        assert!(check("/rtc/a%2Fb")?.is_ok_and(|path| path.as_slice() == b"/rtc/a/b"));
        Ok(())
    }

    #[test]
    fn mount_prefix_and_escaping_follow_go() {
        assert_eq!(escape_path("/a b/é?x".as_bytes()), "/a%20b/%C3%A9%3Fx");
        assert_eq!(escape_path(b"/\xff"), "/%FF");
        assert_eq!(escape_path(b"/v1/!*'()"), "/v1/%21%2A%27%28%29");
        assert_eq!(clean_path("/rtc//x/./y/../z/"), "/rtc/x/z/");
        assert_eq!(clean_path("/rtc/.."), "/");
        assert_eq!(clean_path("/rtc/%2e%2e/x"), "/rtc/%2e%2e/x");
        assert_eq!(
            escape_path(clean_path("/rtc//a%20b").as_bytes()),
            "/rtc/a%2520b"
        );
        assert!(valid_encoded("/rtc/%2e%2e/x"));
        assert!(valid_encoded("/rtc/!a'()*[0]%2Fb"));
        assert!(!valid_encoded("/rtc/a b"));
        assert_eq!(
            unescape("/rtc/a%2Fb").as_deref(),
            Some(b"/rtc/a/b".as_slice())
        );
        assert_eq!(
            unescape("/api/%72tc/%FF").as_deref(),
            Some(b"/api/rtc/\xff".as_slice())
        );
        assert_eq!(unescape("/rtc/%zz"), None);
        assert_eq!(unescape("/rtc/%+a"), None);
        assert_eq!(unescape("/rtc/%-1"), None);
        assert!(is_rtc("/rtc"));
        assert!(is_rtc("/%72tc"));
        assert!(is_rtc("/api/%72tc/rtc/validate"));
        assert!(!is_rtc("/api/%72tcx"));
        assert!(!is_rtc("/%72tc%2Ffoo"));
        assert!(!is_rtc("/rtcx"));

        assert_eq!(
            clean_query_params("access_token=abc&auto_subscribe=1"),
            "access_token=abc&auto_subscribe=1"
        );
        assert_eq!(clean_query_params("b=2&bad;x=1&a=1"), "a=1&b=2");
        assert_eq!(clean_query_params("b=2&bad=%ZZ&a=1"), "a=1&b=2");
        assert_eq!(clean_query_params("%ZZ"), "");

        let at_limit = format!("a=1{}", "&a=1".repeat(9_999));
        assert_eq!(clean_query_params(&at_limit), at_limit);
        let over_limit = format!("a=1{}", "&a=1".repeat(10_000));
        assert_eq!(clean_query_params(&over_limit), "");
        assert_eq!(clean_query_params(&"&".repeat(10_000)), "");
    }

    #[test]
    fn signal_gzip_requires_every_member_to_decode_completely() -> std::io::Result<()> {
        use flate2::{write::GzEncoder, Compression};
        use std::io::Write;

        let mut encoded = Vec::new();
        for part in ["first", "second"] {
            let mut member = GzEncoder::new(&mut encoded, Compression::fast());
            member.write_all(part.as_bytes())?;
            member.finish()?;
        }
        assert_eq!(decode_gzip(&encoded)?.as_ref(), b"firstsecond");
        assert!(decode_gzip(&encoded[..encoded.len() - 1]).is_err());
        let crc = encoded.len() - 8;
        encoded[crc] ^= 1;
        assert!(decode_gzip(&encoded).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn signal_gzip_limits_encoded_and_combined_decoded_bytes() -> std::io::Result<()> {
        use flate2::{write::GzEncoder, Compression};
        use std::io::Write;

        fn boxed(bytes: Bytes) -> Body {
            Full::new(bytes).map_err(|n| match n {}).boxed()
        }

        let payload = vec![0; MAX_SIGNAL_BODY];
        let mut stored = GzEncoder::new(Vec::new(), Compression::none());
        stored.write_all(&payload)?;
        let stored = stored.finish()?;
        assert!(stored.len() > MAX_SIGNAL_BODY);
        let body = boxed(Bytes::from(stored));
        assert!(read_signal_gzip(body).await.is_none());

        let mut member = GzEncoder::new(Vec::new(), Compression::fast());
        member.write_all(&payload)?;
        let mut encoded = member.finish()?;
        let body = boxed(Bytes::copy_from_slice(&encoded));
        assert_eq!(read_signal_gzip(body).await, Some(Bytes::from(payload)));
        let mut extra = GzEncoder::new(&mut encoded, Compression::fast());
        extra.write_all(b"x")?;
        extra.finish()?;
        assert!(encoded.len() < MAX_SIGNAL_BODY);
        let body = boxed(Bytes::from(encoded));
        assert!(read_signal_gzip(body).await.is_none());
        Ok(())
    }

    #[test]
    fn signal_upstream_preserves_transport_and_rejects_remote_plaintext() {
        assert_eq!(signal_upstream_from_url("").as_deref(), Ok(SFU_SIGNAL));
        for (url, origin) in [
            ("ws://localhost:17880", "http://localhost:17880"),
            ("http://[::1]", "http://[::1]:80"),
            ("http://[::1]:7881/path", "http://[::1]:7881"),
            ("localhost:9999", "http://localhost:9999"),
            ("wss://sfu.example", "https://sfu.example:443"),
            ("https://[::1]", "https://[::1]:443"),
            ("WSS://sfu.example:80/rtc?x=1", "https://sfu.example:80"),
            ("https://user@sfu.example:7882", "https://sfu.example:7882"),
        ] {
            let upstream = signal_upstream_from_url(url).unwrap();
            assert_eq!(upstream, origin);
            assert_eq!(signal_origin(&upstream).as_deref(), Some(origin));
        }
        for url in [
            "   ",
            "ws://sfu.example",
            "http://sfu.example:7880",
            "wss://sfu.example/bad path",
            "http://localhost.example:7880",
            "sfu.example:7880",
            "ws://localhost:0",
            "localhost:0",
            "ws://localhost:",
            "ws://[::1]:",
            "not-a-url",
            "foo/bar",
            "mailto:user@example.com",
            "ftp://bad:1234",
            "ws://",
            "ws://bad host:7880",
            "ws://localhost:65536",
            "wss://sfu.example:bad",
        ] {
            assert!(signal_origin(url).is_none(), "{url}");
            assert!(signal_upstream_from_url(url).is_err(), "{url}");
        }
    }

    #[test]
    fn signal_paths_are_exact_after_decoding() {
        for (path, expected) in [
            ("/rtc", "/"),
            ("/rtc/", "/"),
            ("/rtc/rtc", "/rtc"),
            ("/rtc/rtc/validate", "/rtc/validate"),
            ("/rtc/rtc/v1", "/rtc/v1"),
            ("/rtc/rtc/v1/validate", "/rtc/v1/validate"),
            ("/rtc/settings/regions", "/settings/regions"),
        ] {
            assert_eq!(signal_path(path.as_bytes()), Some(expected));
        }
        for path in [
            "/rtc/metrics",
            "/rtc/twirp",
            "/rtc/twirp/livekit.RoomService/ListRooms",
            "/rtc/%74wirp/service",
            "/rtc/rtc/%2e%2e/metrics",
            "/rtc/rtc/other",
            "/rtc/rtc/validate/extra",
            "/rtc/rtc/v10",
            "/rtc/rtc/v1/metrics",
            "/rtc/rtc/v1/twirp/service",
            "/rtc/rtc/v1/validate/extra",
            "/rtc/rtc/v1/%2e%2e/metrics",
            "/rtcx",
        ] {
            assert_eq!(signal_path(&unescape(path).unwrap()), None, "{path}");
        }
    }

    #[test]
    fn signal_proxy_future_is_send() {
        use hyper_util::rt::TokioExecutor;

        fn assert_send_static<T: Send + 'static>(_: T) {}

        // Match the gateway's boxed future without opening a connection.
        assert_send_static(async {
            let client = Client::builder(TokioExecutor::new()).build_http::<Body>();
            let req = Request::new(Full::new(Bytes::new()).map_err(|n| match n {}).boxed());
            let id = String::new();
            serve(req, "https", "", id, b"/rtc", SFU_SIGNAL, &client).await
        });
    }

    #[tokio::test]
    async fn signal_wss_starts_tls_and_fails_closed() -> Result<(), BoxError> {
        use tokio::io::AsyncReadExt;

        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let upstream = signal_upstream_from_url(&format!("wss://{}", listener.local_addr()?))?;
        let peer = async move {
            let (mut socket, _) = listener.accept().await?;
            let mut prefix = [0; 2];
            socket.read_exact(&mut prefix).await?;
            assert_eq!(prefix, [0x16, 0x03]); // TLS handshake record
            Ok::<_, std::io::Error>(())
        };
        let client = Client::builder(hyper_util::rt::TokioExecutor::new()).build_http::<Body>();
        let request = Request::builder()
            .uri("/rtc/rtc")
            .body(empty(StatusCode::OK, HeaderMap::new()).into_body())?;
        let proxy = serve(
            request,
            "http",
            "",
            String::new(),
            b"/rtc/rtc",
            &upstream,
            &client,
        );
        let (result, response) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(peer, proxy)
        })
        .await?;
        result?;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        Ok(())
    }

    #[tokio::test]
    async fn signal_strips_cookies_on_http_and_upgrade() -> Result<(), BoxError> {
        use hyper_util::rt::TokioExecutor;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let client = Client::builder(TokioExecutor::new()).build_http::<Body>();
        for (path, status) in [
            ("/rtc", StatusCode::OK),
            ("/rtc", StatusCode::SWITCHING_PROTOCOLS),
            ("/rtc/v1/validate", StatusCode::OK),
            ("/rtc/v1", StatusCode::SWITCHING_PROTOCOLS),
        ] {
            let mounted = format!("/api/rtc{path}");
            let listener =
                tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
            let upstream = listener.local_addr()?.to_string();
            let peer = async {
                let (mut socket, _) = listener.accept().await?;
                let mut lines = BufReader::new(&mut socket).lines();
                assert_eq!(
                    lines.next_line().await?,
                    Some(format!("GET {path}?protocol=15 HTTP/1.1"))
                );
                while let Some(line) = lines.next_line().await? {
                    if line.is_empty() {
                        break;
                    }
                    assert!(!line.to_ascii_lowercase().starts_with("cookie:"));
                }
                let reply = if status == StatusCode::SWITCHING_PROTOCOLS {
                    "101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket"
                } else {
                    "200 OK\r\nContent-Length: 0"
                };
                let wire =
                    format!("HTTP/1.1 {reply}\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n");
                socket.write_all(wire.as_bytes()).await
            };
            let mut req = Request::builder()
                .uri(format!("{mounted}?protocol=15"))
                .header("cookie", "a=1")
                .header("cookie", "b=2");
            if status == StatusCode::SWITCHING_PROTOCOLS {
                req = req
                    .header(CONNECTION, "Upgrade")
                    .header(UPGRADE, "websocket");
            }
            let req = req.body(empty(StatusCode::OK, HeaderMap::new()).into_body())?;
            let proxy = serve(
                req,
                "https",
                "",
                String::new(),
                mounted.as_bytes(),
                &upstream,
                &client,
            );
            let (result, response) =
                tokio::time::timeout(std::time::Duration::from_secs(10), async {
                    tokio::join!(peer, proxy)
                })
                .await?;
            result?;
            assert_eq!(response.status(), status);
            assert!(!response.headers().contains_key(hyper::header::SET_COOKIE));
        }
        Ok(())
    }
}
