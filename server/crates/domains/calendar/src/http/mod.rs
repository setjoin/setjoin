//! F17 Calendar, Booking, CalDAV, CardDAV, and Contacts HTTP handlers (#684).

pub mod caldav;
pub mod calendar;
pub mod carddav;
pub mod contacts;
pub mod contacts_csv;
pub mod contacts_vcard;
mod dav_wire;

use hyper::Response;
use setjoin_http_wire::response::{
    accept_language as language, instance_problem, json_response, reducer_problem, render_problem,
    status_problem, unknown_outcome,
};
use setjoin_pg::{Rejection, StatementFailure};

pub use setjoin_http_wire::response::{Body, BoxError, BoxFuture, RequestContext};

pub(crate) use setjoin_http_wire::response::random_operation;

/// Derive the request ID and require fresh randomness for a Calendar or Contacts command.
pub fn request_operation(
    headers: &hyper::HeaderMap,
    operation: Option<[u8; 16]>,
    c: &RequestContext<'_>,
) -> Result<([u8; 16], String), Box<Response<Body>>> {
    let id = setjoin_http_wire::response::request_id(
        headers.get("x-request-id"),
        operation.unwrap_or_default(),
    );
    match operation {
        Some(operation) => Ok((operation, id)),
        None => Err(Box::new(status_problem(
            503,
            "service unavailable",
            c.scheme,
            &id,
        ))),
    }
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
                return status_problem(404, "not found", c.scheme, id);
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
