//! Shared HTTP response, security-header, Problem, and Request-ID builders (#681).

use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt, Full, StreamBody};
use hyper::header::{HeaderMap, HeaderValue};
use hyper::{Response, StatusCode};

use crate::problem::Problem;

/// Frame a string body matching Go `net/http`'s 2 KiB buffer threshold:
/// <= 2048 bytes uses `Full`, > 2048 bytes streams as chunked `StreamBody`.
pub fn framed_body<E>(body: String) -> BoxBody<Bytes, E>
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

/// Build an `application/json` response with Go security headers, `cache-control: no-store`,
/// and `x-request-id`.
pub fn json_response<E>(
    body: String,
    status: StatusCode,
    scheme: &str,
    request_id: &str,
) -> Response<BoxBody<Bytes, E>>
where
    E: Send + Sync + 'static,
{
    let mut resp = Response::new(framed_body(body));
    *resp.status_mut() = status;
    let h = resp.headers_mut();
    security_headers(h, scheme);
    h.insert("cache-control", HeaderValue::from_static("no-store"));
    h.insert("content-type", HeaderValue::from_static("application/json"));
    if let Ok(v) = HeaderValue::from_str(request_id) {
        h.insert("x-request-id", v);
    }
    resp
}

/// Build an `application/problem+json` response from a [`Problem`].
pub fn problem_response<E>(
    problem: &Problem<'_>,
    language: Option<&str>,
    scheme: &str,
    request_id: &str,
) -> Response<BoxBody<Bytes, E>>
where
    E: Send + Sync + 'static,
{
    let status = StatusCode::from_u16(problem.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut resp = json_response(problem.body(), status, scheme, request_id);
    resp.headers_mut().insert(
        "content-type",
        HeaderValue::from_static("application/problem+json"),
    );
    if let Some(lang) = language.and_then(|l| HeaderValue::from_str(l).ok()) {
        resp.headers_mut().insert("content-language", lang);
    }
    resp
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
    problem_response(&Problem::new(status, detail), None, scheme, request_id)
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
    problem_response(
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
    problem_response(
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

/// 204 No Content response with Go security headers and no `content-type`.
pub fn no_content<E>(scheme: &str, request_id: &str) -> Response<BoxBody<Bytes, E>>
where
    E: Send + Sync + 'static,
{
    let mut resp = json_response(String::new(), StatusCode::NO_CONTENT, scheme, request_id);
    resp.headers_mut().remove("content-type");
    resp
}

/// `text/plain; charset=utf-8` response with exact body.
pub fn plain_response<E>(
    status: u16,
    body: String,
    scheme: &str,
    request_id: &str,
) -> Response<BoxBody<Bytes, E>>
where
    E: Send + Sync + 'static,
{
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut resp = json_response(body, status, scheme, request_id);
    resp.headers_mut().insert(
        "content-type",
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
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
    plain_response(status, format!("{detail}\n"), scheme, request_id)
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
    let mut response = bare_problem(503, "operation outcome unknown", scheme, request_id);
    if let Ok(value) = HeaderValue::from_str(operation_hex) {
        response.headers_mut().insert("x-operation-id", value);
    }
    response
}

/// RFC 2045 quoted-printable encoding for text/plain and text/calendar email parts.
pub fn quoted_printable(text: &str) -> String {
    let mut out = String::new();
    let mut column = 0;
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
            out.push_str("\r\n");
            column = 0;
            i += 2;
            continue;
        }
        let trailing =
            matches!(b, b' ' | b'\t') && matches!(bytes.get(i + 1), None | Some(b'\r' | b'\n'));
        let piece =
            if ((33..=126).contains(&b) && b != b'=') || (matches!(b, b' ' | b'\t') && !trailing) {
                (b as char).to_string()
            } else {
                format!("={b:02X}")
            };
        if column + piece.len() > 75 {
            out.push_str("=\r\n");
            column = 0;
        }
        out.push_str(&piece);
        column += piece.len();
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    #[tokio::test]
    async fn response_helpers_set_go_headers_and_bodies() {
        let p = bare_problem::<std::io::Error>(413, "too big", "https", "req-1");
        assert_eq!(p.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(p.headers()["content-type"], "application/problem+json");
        assert_eq!(p.headers()["x-request-id"], "req-1");
        assert!(!p.headers().contains_key("content-language"));
        let bytes = p.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            std::str::from_utf8(&bytes).unwrap(),
            "{\"type\":\"about:blank\",\"title\":\"Request Entity Too Large\",\"status\":413,\"detail\":\"too big\",\"instance\":\"\"}\n"
        );

        let nc = no_content::<std::io::Error>("http", "req-2");
        assert_eq!(nc.status(), StatusCode::NO_CONTENT);
        assert!(!nc.headers().contains_key("content-type"));

        let pl = plain_line::<std::io::Error>(404, "404 page not found", "http", "req-3");
        assert_eq!(pl.status(), StatusCode::NOT_FOUND);
        assert_eq!(pl.headers()["content-type"], "text/plain; charset=utf-8");
        let bytes = pl.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(std::str::from_utf8(&bytes).unwrap(), "404 page not found\n");
    }
}
