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

/// Default SFU signal address when `LIVEKIT_URL` is unset or does not name a valid authority.
pub const SFU_SIGNAL: &str = "127.0.0.1:7880";

/// Derive the `/rtc` upstream `host:port` authority from a configured `LIVEKIT_URL`
/// (e.g. `ws://127.0.0.1:7880`, `wss://sfu.internal`, `http://[::1]:17880/rtc`),
/// preserving scheme default ports (`ws`/`http` -> `80`, `wss`/`https` -> `443`) and
/// falling back to [`SFU_SIGNAL`] when empty, port 0, or unparseable (#215).
pub fn signal_upstream_from_url(livekit_url: &str) -> String {
    let trimmed = livekit_url.trim();
    if trimmed.is_empty() {
        return SFU_SIGNAL.to_owned();
    }
    let (default_port, rest) = if let Some(idx) = trimmed.find("://") {
        let scheme = &trimmed[..idx];
        let port = if scheme.eq_ignore_ascii_case("ws") || scheme.eq_ignore_ascii_case("http") {
            80u16
        } else if scheme.eq_ignore_ascii_case("wss") || scheme.eq_ignore_ascii_case("https") {
            443u16
        } else {
            return SFU_SIGNAL.to_owned();
        };
        (Some(port), &trimmed[idx + 3..])
    } else {
        if trimmed.contains(['/', '?', '#']) {
            return SFU_SIGNAL.to_owned();
        }
        (None, trimmed)
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = if default_port.is_some() {
        authority
            .rsplit_once('@')
            .map_or(authority, |(_, hostport)| hostport)
    } else {
        if authority.contains('@') {
            return SFU_SIGNAL.to_owned();
        }
        authority
    };
    if authority.is_empty() || authority.ends_with(':') {
        return SFU_SIGNAL.to_owned();
    }
    let Ok(parsed) = authority.parse::<hyper::http::uri::Authority>() else {
        return SFU_SIGNAL.to_owned();
    };
    let host = parsed.host();
    if host.is_empty() {
        return SFU_SIGNAL.to_owned();
    }
    let port = match parsed.port_u16() {
        Some(0) => return SFU_SIGNAL.to_owned(),
        Some(p) => p,
        None if authority != host => return SFU_SIGNAL.to_owned(),
        None => match default_port {
            Some(p) => p,
            None => return SFU_SIGNAL.to_owned(),
        },
    };
    format!("{host}:{port}")
}

/// Resolve the `/rtc` signal upstream authority from `LIVEKIT_URL`, defaulting to [`SFU_SIGNAL`] (#215).
pub fn signal_upstream_from_env() -> String {
    match std::env::var("LIVEKIT_URL") {
        Ok(url) => signal_upstream_from_url(&url),
        Err(_) => SFU_SIGNAL.to_owned(),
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
) -> Result<Vec<u8>, Response<Body>> {
    let raw = req.uri().path();
    let Some(decoded) = unescape(raw) else {
        // Go rejects a malformed escape while parsing the request line.
        return Err(empty(StatusCode::BAD_REQUEST, HeaderMap::new()));
    };
    let escaped = if valid_encoded(raw) {
        raw.to_owned()
    } else {
        escape_path(&decoded)
    };
    let cleaned = clean_path(&escaped);
    if cleaned != escaped && req.method() != Method::CONNECT {
        return Err(redirect(
            req.method(),
            &cleaned,
            req.uri().query(),
            envelope(scheme, id),
        ));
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
    let out_path: &[u8] = match target_decoded.strip_prefix(b"/rtc") {
        Some(b"") | None => b"/",
        Some(rest) => rest,
    };
    let mut target = escape_path(out_path);
    if let Some(q) = req.uri().query() {
        let cleaned = clean_query_params(q);
        if !cleaned.is_empty() || q.is_empty() {
            target.push('?');
            target.push_str(&cleaned);
        }
    }
    let uri: Uri = match format!("http://{upstream}{target}").parse() {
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

    let mut resp = match client.request(Request::from_parts(parts, body)).await {
        Ok(resp) => resp,
        Err(_) => return empty(StatusCode::BAD_GATEWAY, headers),
    };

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
        let Ok(decoded) = read_signal_gzip(body).await else {
            return empty(StatusCode::BAD_GATEWAY, out);
        };
        Full::new(decoded).map_err(|n| match n {}).boxed()
    } else {
        body.map_err(Into::into).boxed()
    };
    let mut resp = Response::new(body);
    *resp.status_mut() = parts.status;
    *resp.headers_mut() = out;
    resp
}

async fn read_signal_gzip<B>(body: B) -> Result<Bytes, BoxError>
where
    B: hyper::body::Body<Data = Bytes>,
    B::Error: Into<BoxError>,
{
    let encoded = Limited::new(body, MAX_SIGNAL_BODY).collect().await?;
    decode_gzip(&encoded.to_bytes()).map_err(Into::into)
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
    async fn signal_gzip_limits_encoded_and_combined_decoded_bytes() -> Result<(), BoxError> {
        use flate2::{write::GzEncoder, Compression};
        use std::io::Write;

        let payload = vec![0; MAX_SIGNAL_BODY];
        let mut stored = GzEncoder::new(Vec::new(), Compression::none());
        stored.write_all(&payload)?;
        let stored = stored.finish()?;
        assert!(stored.len() > MAX_SIGNAL_BODY);
        let body = Full::new(Bytes::from(stored));
        assert!(read_signal_gzip(body).await.is_err());

        let mut member = GzEncoder::new(Vec::new(), Compression::fast());
        member.write_all(&payload)?;
        let mut encoded = member.finish()?;
        let body = Full::new(Bytes::copy_from_slice(&encoded));
        assert_eq!(read_signal_gzip(body).await?.as_ref(), payload.as_slice());
        let mut extra = GzEncoder::new(&mut encoded, Compression::fast());
        extra.write_all(b"x")?;
        extra.finish()?;
        assert!(encoded.len() < MAX_SIGNAL_BODY);
        let body = Full::new(Bytes::from(encoded));
        assert!(read_signal_gzip(body).await.is_err());
        Ok(())
    }

    #[test]
    fn signal_upstream_parses_livekit_url_with_fallback() {
        assert_eq!(signal_upstream_from_url(""), SFU_SIGNAL);
        assert_eq!(signal_upstream_from_url("   "), SFU_SIGNAL);
        assert_eq!(
            signal_upstream_from_url("ws://127.0.0.1:17880"),
            "127.0.0.1:17880"
        );
        assert_eq!(
            signal_upstream_from_url("ws://sfu.internal"),
            "sfu.internal:80"
        );
        assert_eq!(
            signal_upstream_from_url("wss://sfu.internal"),
            "sfu.internal:443"
        );
        assert_eq!(
            signal_upstream_from_url("wss://sfu.internal:8888/rtc?x=1"),
            "sfu.internal:8888"
        );
        assert_eq!(signal_upstream_from_url("http://[::1]"), "[::1]:80");
        assert_eq!(signal_upstream_from_url("https://[::1]"), "[::1]:443");
        assert_eq!(
            signal_upstream_from_url("http://[::1]:7881/path"),
            "[::1]:7881"
        );
        assert_eq!(
            signal_upstream_from_url("https://user:pass@livekit.example:7882"),
            "livekit.example:7882"
        );
        assert_eq!(signal_upstream_from_url("127.0.0.1:9999"), "127.0.0.1:9999");
        assert_eq!(signal_upstream_from_url("ws://127.0.0.1:0"), SFU_SIGNAL);
        assert_eq!(signal_upstream_from_url("127.0.0.1:0"), SFU_SIGNAL);
        assert_eq!(signal_upstream_from_url("ws://127.0.0.1:"), SFU_SIGNAL);
        assert_eq!(signal_upstream_from_url("ws://[::1]:"), SFU_SIGNAL);
        assert_eq!(signal_upstream_from_url("not-a-url"), SFU_SIGNAL);
        assert_eq!(signal_upstream_from_url("foo/bar"), SFU_SIGNAL);
        assert_eq!(
            signal_upstream_from_url("mailto:user@example.com"),
            SFU_SIGNAL
        );
        assert_eq!(signal_upstream_from_url("ftp://bad:1234"), SFU_SIGNAL);
        assert_eq!(signal_upstream_from_url("ws://"), SFU_SIGNAL);
        assert_eq!(signal_upstream_from_url("ws://bad host:7880"), SFU_SIGNAL);
        assert_eq!(
            signal_upstream_from_url("ws://sfu.example:65536"),
            SFU_SIGNAL
        );
        assert_eq!(
            signal_upstream_from_url("wss://sfu.example:bad"),
            SFU_SIGNAL
        );
    }
}
