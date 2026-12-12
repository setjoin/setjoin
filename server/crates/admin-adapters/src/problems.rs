//! Project the verified administration context onto shared HTTP problems.

use crate::{Body, RequestContext};
use hyper::Response;
use setjoin_http_wire::{problem::Problem, response};

pub(crate) fn problem(
    status: u16,
    detail: &str,
    path: &str,
    c: &RequestContext,
    id: &str,
) -> Response<Body> {
    response::instance_problem(status, detail, path, Some("en"), c.identity.proto, id)
}

pub(crate) fn conflict(detail: &str, path: &str, c: &RequestContext, id: &str) -> Response<Body> {
    response::render_problem(
        &Problem::new(409, detail)
            .kind("https://setjoin.com/errors/conflict")
            .instance(path),
        Some("en"),
        c.identity.proto,
        id,
    )
}

pub(crate) fn reducer(
    status: u16,
    code: &str,
    detail: &str,
    remediation: &str,
    path: &str,
    c: &RequestContext,
    id: &str,
) -> Response<Body> {
    response::reducer_problem(
        status,
        code,
        detail,
        remediation,
        path,
        Some("en"),
        c.identity.proto,
        id,
    )
}
