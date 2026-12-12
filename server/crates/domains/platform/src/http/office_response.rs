//! Office and curated-app reducer responses. Both callers preserve the original
//! Office vocabulary, status, raw JSON strings and receipt lookup header.
use super::Body;
use hyper::{Response, StatusCode};
use setjoin_http_wire::{
    problem::Problem,
    query::segment_path,
    response::{problem_response, unknown_commit},
};
use setjoin_pg::{CommandOutcome, Rejection, StatementFailure};

/// Project a failed read. Database detail and hints stay private.
pub fn reducer_problem(
    failure: &StatementFailure,
    path: &str,
    admin: bool,
    scheme: &str,
    request_id: &str,
) -> Response<Body> {
    problem(failure.sqlstate.as_deref(), path, admin, scheme, request_id)
}

fn problem(
    sqlstate: Option<&str>,
    path: &str,
    admin: bool,
    scheme: &str,
    request_id: &str,
) -> Response<Body> {
    let (status, detail, slug) = match sqlstate {
        Some("BZ321") => (404, "notFound", "not-found"),
        Some("BZ322") => (400, "invalidArguments", "invalid-arguments"),
        Some("BZ323") => (403, "forbidden", "forbidden"),
        Some("BZ324") => (
            409,
            "stateMismatch",
            if admin {
                "state-mismatch"
            } else {
                "session-stale"
            },
        ),
        Some("BZ325") => (409, "conflict", "lock-conflict"),
        Some("BZ326") => (409, "stateMismatch", "replay-conflict"),
        Some("BZ327") => (409, "conflict", "provider-unavailable"),
        // Drive errors use their shared status but no Office slug or code.
        Some("BZ139") => (404, "notFound", ""),
        Some("BZ140" | "BZ253") => (403, "forbidden", ""),
        Some("BZ141" | "BZ144") => (422, "unprocessable", ""),
        Some(
            "BZ142" | "BZ143" | "BZ145" | "BZ146" | "BZ147" | "BZ149" | "BZ150" | "BZ254" | "BZ255"
            | "BZ256",
        ) => (409, "conflict", ""),
        Some("BZ148") => (507, "overQuota", ""),
        Some("BZ252") => (400, "invalidArguments", ""),
        _ => (500, "request failed", ""),
    };
    let instance = segment_path(path);
    let mut problem = Problem::new(status, detail).instance(&instance);
    let kind;
    if let Some(code) = sqlstate.filter(|_| !slug.is_empty()) {
        kind = format!("https://setjoin.com/problems/office/{slug}");
        problem = problem.kind(&kind).code(code);
    }
    problem_response(
        problem.json_body(),
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        Some("en"),
        scheme,
        request_id,
    )
}

/// Only committed values reach the success handler. An uncertain commit carries
/// its original operation ID so callers can look up the receipt before retrying.
pub fn command_result<T>(
    outcome: CommandOutcome<T, StatementFailure>,
    path: &str,
    scheme: &str,
    request_id: &str,
) -> Result<T, Box<Response<Body>>> {
    match outcome {
        CommandOutcome::Committed(value) => Ok(value),
        CommandOutcome::RolledBack(reason) => {
            let sqlstate = match &reason {
                Rejection::Body(failure) | Rejection::Statement(failure) => {
                    failure.sqlstate.as_deref()
                }
                _ => None,
            };
            Err(Box::new(problem(
                sqlstate,
                path,
                path.starts_with("/api/admin/"),
                scheme,
                request_id,
            )))
        }
        CommandOutcome::Unknown { operation } => Err(Box::new(unknown_commit(
            &setjoin_pg::operation_hex(operation),
            scheme,
            request_id,
        ))),
    }
}
