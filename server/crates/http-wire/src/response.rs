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

pub fn no_content<E: Send + Sync + 'static>(
    scheme: &str,
    request_id: &str,
) -> Response<BoxBody<Bytes, E>> {
    build(
        String::new(),
        StatusCode::NO_CONTENT,
        None,
        scheme,
        request_id,
    )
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
