//! F17 Calendar, Booking, CalDAV, CardDAV, and Contacts HTTP handlers (#684).

pub mod caldav;
pub mod calendar;
pub mod carddav;
pub mod contacts;
pub mod contacts_csv;
pub mod contacts_vcard;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use hyper::{Request, Response};
use setjoin_http_wire::{
    accept_language, bare_problem, instance_problem, json_response, problem_response,
    reducer_problem, unknown_outcome as wire_unknown, Problem,
};
use setjoin_pg::{Rejection, StatementFailure};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type Body = BoxBody<Bytes, BoxError>;
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Transport metadata extracted by the gateway front door.
#[derive(Clone, Copy, Debug)]
pub struct RequestContext<'a> {
    pub scheme: &'a str,
    pub client_ip: IpAddr,
}

pub(crate) fn random_operation() -> Option<[u8; 16]> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).ok()?;
    Some(bytes)
}

pub(crate) fn language(r: &Request<Body>) -> String {
    accept_language(r.headers())
}

pub(crate) fn bare(status: u16, detail: &str, c: &RequestContext<'_>, id: &str) -> Response<Body> {
    bare_problem(status, detail, c.scheme, id)
}

pub(crate) fn problem_reply(
    status: u16,
    detail: &str,
    path: &str,
    language: Option<&str>,
    c: &RequestContext<'_>,
    id: &str,
) -> Response<Body> {
    instance_problem(status, detail, path, language, c.scheme, id)
}

pub(crate) fn render_problem(
    problem: Problem<'_>,
    language: Option<&str>,
    c: &RequestContext<'_>,
    id: &str,
) -> Response<Body> {
    problem_response(&problem, language, c.scheme, id)
}

pub(crate) fn unknown_outcome(
    operation: setjoin_contracts::ids::OperationId,
    c: &RequestContext<'_>,
    id: &str,
) -> Response<Body> {
    wire_unknown(&setjoin_pg::operation_hex(operation), c.scheme, id)
}

pub(crate) fn ok_json(body: String, c: &RequestContext<'_>, id: &str) -> Response<Body> {
    json_response(body, hyper::StatusCode::OK, c.scheme, id)
}

pub(crate) fn status_json(
    status: u16,
    body: String,
    c: &RequestContext<'_>,
    id: &str,
) -> Response<Body> {
    json_response(
        body,
        hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR),
        c.scheme,
        id,
    )
}

pub(crate) fn reducer(
    f: &StatementFailure,
    public: bool,
    path: &str,
    language: &str,
    c: &RequestContext<'_>,
    id: &str,
) -> Response<Body> {
    let (status, fallback, remediation) = match f.sqlstate.as_deref() {
        Some("BZ134") => {
            if public {
                return bare(404, "not found", c, id);
            }
            (
                404,
                "notFound",
                "Refresh the target identifier and retry only if the resource still exists.",
            )
        }
        Some("BZ135") => (
            400,
            "invalidArguments",
            "Correct the request fields and retry.",
        ),
        Some("BZ136" | "BZ137") => (
            409,
            "conflict",
            "Refresh current state, resolve the conflict, and retry.",
        ),
        _ => return problem_reply(500, "request failed", path, Some(language), c, id),
    };
    let code = f.sqlstate.as_deref().unwrap_or("");
    reducer_problem(
        status,
        code,
        fallback,
        remediation,
        path,
        Some(language),
        c.scheme,
        id,
    )
}

pub(crate) fn rolled_back(
    e: &Rejection<StatementFailure>,
    public: bool,
    path: &str,
    language: &str,
    c: &RequestContext<'_>,
    id: &str,
) -> Response<Body> {
    match e {
        Rejection::Statement(f) | Rejection::Body(f) => reducer(f, public, path, language, c, id),
        _ => problem_reply(500, "request failed", path, Some(language), c, id),
    }
}
