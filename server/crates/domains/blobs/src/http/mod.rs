//! HTTP handlers and domain orchestration for `/api/blobs/*`, `/mail-attachment/*`,
//! and `/api/recovery/*` (#683).

pub mod attachment;
pub mod blobs;
pub mod recovery;
pub mod recovery_begin;
pub mod recovery_finalize;

use hyper::header::HeaderMap;

pub(crate) fn random_bytes_16() -> Option<[u8; 16]> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).ok()?;
    Some(bytes)
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn request_id_for(headers: &HeaderMap) -> String {
    setjoin_http_wire::response::request_id(
        headers.get("x-request-id"),
        random_bytes_16().unwrap_or([0; 16]),
    )
}

pub fn problem(
    status: u16,
    detail: &str,
    scheme: &str,
    request_id: &str,
) -> hyper::Response<crate::store::Body> {
    setjoin_http_wire::response::problem_response(
        setjoin_http_wire::problem::Problem::new(status, detail).body(),
        hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR),
        None,
        scheme,
        request_id,
    )
}
