//! Shared HTTP response, security-header, Problem, and Request-ID builders (#681).

use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt, Full, StreamBody};
use hyper::header::{HeaderMap, HeaderValue};
use hyper::{Response, StatusCode};

/// Frame a string body matching Go `net/http`'s 2 KiB buffer threshold:
/// <= 2048 bytes uses `Full`, > 2048 bytes streams as chunked `StreamBody`.
fn framed_body<E>(body: String) -> BoxBody<Bytes, E>
where
    E: Send + Sync + 'static,
{
    if body.len() > 2048 {
        StreamBody::new(futures_util::stream::iter([Ok::<_, E>(
            hyper::body::Frame::data(Bytes::from(body)),
        )]))
        .boxed()
    } else {
        Full::new(Bytes::from(body))
            .map_err(|never| match never {})
            .boxed()
    }
}

/// Headers from Go's SecurityHeaders middleware (`connect-src` omits `http:` under HTTPS).
pub fn security_headers(h: &mut HeaderMap, scheme: &str) {
    let connect = if scheme == "https" {
        "'self' wss: https:"
    } else {
        "'self' wss: https: http:"
    };
    let csp = format!(
        "default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; \
         style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; font-src 'self'; \
         connect-src {connect}; media-src 'self' blob: http://127.0.0.1:*; object-src 'self' blob:; \
         base-uri 'self'; form-action 'self'; frame-src 'self'; frame-ancestors 'none';"
    );
    let fixed = [
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "strict-origin-when-cross-origin"),
        ("cross-origin-opener-policy", "same-origin"),
        (
            "permissions-policy",
            "camera=(self), microphone=(self), autoplay=(self), geolocation=(), payment=(), \
             usb=(), magnetometer=(), gyroscope=(), accelerometer=()",
        ),
    ];
    for (k, v) in fixed {
        h.insert(k, HeaderValue::from_static(v));
    }
    if let Ok(v) = HeaderValue::from_str(&csp) {
        h.insert("content-security-policy", v);
    }
}

/// Go's `RequestID`: echo a valid inbound `X-Request-ID` (<= 64 bytes, no
/// control characters or whitespace), else format `random` as UUIDv4.
pub fn request_id(inbound: Option<&HeaderValue>, random: [u8; 16]) -> String {
    if let Some(v) = inbound.map(HeaderValue::as_bytes) {
        if !v.is_empty() && v.len() <= 64 && v.iter().all(|b| *b > 32 && *b != 127) {
            if let Ok(s) = std::str::from_utf8(v) {
                return s.to_owned();
            }
        }
    }
    let mut b = random;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: Vec<String> = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        h[0..4].concat(),
        h[4..6].concat(),
        h[6..8].concat(),
        h[8..10].concat(),
        h[10..16].concat()
    )
}

fn build<E: Send + Sync + 'static>(
    body: String,
    status: StatusCode,
    media_type: Option<HeaderValue>,
    scheme: &str,
    request_id: &str,
) -> Response<BoxBody<Bytes, E>> {
    let mut response = Response::new(framed_body(body));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    security_headers(headers, scheme);
    headers.insert("cache-control", HeaderValue::from_static("no-store"));
    if let Some(value) = media_type {
        headers.insert("content-type", value);
    }
    if let Ok(value) = HeaderValue::from_str(request_id) {
        headers.insert("x-request-id", value);
    }
    response
}

pub fn json_response<E: Send + Sync + 'static>(
    body: String,
    status: StatusCode,
    scheme: &str,
    request_id: &str,
) -> Response<BoxBody<Bytes, E>> {
    build(
        body,
        status,
        Some(HeaderValue::from_static("application/json")),
        scheme,
        request_id,
    )
}

/// Preserve the transfer header for handlers whose response is inspected
/// before Hyper writes the body. HEAD never advertises chunked transfer.
pub fn chunked_json_response(
    body: String,
    status: u16,
    head: bool,
    scheme: &str,
    id: &str,
) -> Response<Body> {
    let chunked = body.len() > 2048 && !head;
    let mut response = json_response(
        body,
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        scheme,
        id,
    );
    if chunked {
        response
            .headers_mut()
            .insert("transfer-encoding", HeaderValue::from_static("chunked"));
    }
    response
}

/// Frame an already encoded Problem, including JMAP's distinct projection.
pub fn problem_response<E: Send + Sync + 'static>(
    body: String,
    status: StatusCode,
    language: Option<&str>,
    scheme: &str,
    request_id: &str,
) -> Response<BoxBody<Bytes, E>> {
    let mut response = build(
        body,
        status,
        Some(HeaderValue::from_static("application/problem+json")),
        scheme,
        request_id,
    );
    if let Some(value) = language.and_then(|s| HeaderValue::from_str(s).ok()) {
        response.headers_mut().insert("content-language", value);
    }
    response
}

/// Empty response without a media type, keeping the endpoint's own status.
pub fn empty_response<E: Send + Sync + 'static>(
    status: StatusCode,
    scheme: &str,
    request_id: &str,
) -> Response<BoxBody<Bytes, E>> {
    build(String::new(), status, None, scheme, request_id)
}

pub fn no_content<E: Send + Sync + 'static>(
    scheme: &str,
    request_id: &str,
) -> Response<BoxBody<Bytes, E>> {
    empty_response(StatusCode::NO_CONTENT, scheme, request_id)
}

pub fn plain_response<E: Send + Sync + 'static>(
    body: String,
    status: StatusCode,
    scheme: &str,
    request_id: &str,
) -> Response<BoxBody<Bytes, E>> {
    build(
        body,
        status,
        Some(HeaderValue::from_static("text/plain; charset=utf-8")),
        scheme,
        request_id,
    )
}

use crate::problem::Problem;
/// The streaming request/response body shared by the gateway and domain adapters.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type Body = BoxBody<Bytes, BoxError>;
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// Transport metadata supplied by the front door. It confers no authority.
#[derive(Clone, Copy, Debug)]
pub struct RequestContext<'a> {
    pub scheme: &'a str,
    pub client_ip: std::net::IpAddr,
}

pub fn random_operation() -> Option<[u8; 16]> {
    let mut operation = [0; 16];
    getrandom::getrandom(&mut operation).ok()?;
    Some(operation)
}

pub fn render_problem<E: Send + Sync + 'static>(
    problem: &Problem<'_>,
    language: Option<&str>,
    scheme: &str,
    request_id: &str,
) -> Response<BoxBody<Bytes, E>> {
    let status = StatusCode::from_u16(problem.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    problem_response(problem.body(), status, language, scheme, request_id)
}

/// Go's `httputil.WriteProblemStatus`: minimal problem, empty instance, no language.
pub fn bare_problem<E>(
    status: u16,
    detail: &str,
    scheme: &str,
    request_id: &str,
) -> Response<BoxBody<Bytes, E>>
where
    E: Send + Sync + 'static,
{
    render_problem(&Problem::new(status, detail), None, scheme, request_id)
}

/// Go's `httputil.WriteProblem` with an `instance` and `content-language`.
pub fn instance_problem<E>(
    status: u16,
    detail: &str,
    instance: &str,
    language: Option<&str>,
    scheme: &str,
    request_id: &str,
) -> Response<BoxBody<Bytes, E>>
where
    E: Send + Sync + 'static,
{
    render_problem(
        &Problem::new(status, detail).instance(instance),
        language,
        scheme,
        request_id,
    )
}

/// Go's `reducererr.WriteClassified` problem response.
#[allow(clippy::too_many_arguments)]
pub fn reducer_problem<E>(
    status: u16,
    code: &str,
    detail: &str,
    remediation: &str,
    instance: &str,
    language: Option<&str>,
    scheme: &str,
    request_id: &str,
) -> Response<BoxBody<Bytes, E>>
where
    E: Send + Sync + 'static,
{
    let kind = format!(
        "https://setjoin.com/problems/reducer/{}",
        code.to_ascii_lowercase()
    );
    render_problem(
        &Problem::new(status, detail)
            .kind(&kind)
            .instance(instance)
            .remediation(remediation)
            .code(code)
            .retryable(false),
        language,
        scheme,
        request_id,
    )
}

/// Go's `http.Error` style `text/plain; charset=utf-8` response (`format!("{detail}\n")`).
pub fn plain_line<E>(
    status: u16,
    detail: &str,
    scheme: &str,
    request_id: &str,
) -> Response<BoxBody<Bytes, E>>
where
    E: Send + Sync + 'static,
{
    plain_response(
        format!("{detail}\n"),
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        scheme,
        request_id,
    )
}

/// Extract a valid BCP-47 tag from `Accept-Language`, defaulting to `"en"`.
pub fn accept_language(headers: &HeaderMap) -> String {
    let tag = headers
        .get("accept-language")
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty())
        .map(|v| v.split([',', ';']).next().unwrap_or("").trim().to_owned());
    let ok = |t: &str| {
        let mut parts = t.split('-');
        let first = parts.next().unwrap_or("");
        (1..=8).contains(&first.len())
            && first.bytes().all(|b| b.is_ascii_alphabetic())
            && parts
                .all(|p| (1..=8).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphanumeric()))
    };
    match tag {
        Some(t) if ok(&t) => t,
        _ => "en".into(),
    }
}

/// 503 Problem response with `x-operation-id` for `CommandOutcome::Unknown`.
pub fn unknown_outcome<E>(
    operation_hex: &str,
    scheme: &str,
    request_id: &str,
) -> Response<BoxBody<Bytes, E>>
where
    E: Send + Sync + 'static,
{
    unknown_problem(
        "operation outcome unknown",
        operation_hex,
        scheme,
        request_id,
    )
}

/// Office and curated-app clients use the original commit-specific wording.
pub fn unknown_commit<E>(
    operation_hex: &str,
    scheme: &str,
    request_id: &str,
) -> Response<BoxBody<Bytes, E>>
where
    E: Send + Sync + 'static,
{
    unknown_problem("commit outcome unknown", operation_hex, scheme, request_id)
}

fn unknown_problem<E>(
    detail: &'static str,
    operation_hex: &str,
    scheme: &str,
    request_id: &str,
) -> Response<BoxBody<Bytes, E>>
where
    E: Send + Sync + 'static,
{
    let mut response = bare_problem(503, detail, scheme, request_id);
    if let Ok(value) = HeaderValue::from_str(operation_hex) {
        response.headers_mut().insert("x-operation-id", value);
    }
    response
}
