//! Minimal problems and operation lookup receipts for the mail HTTP routes.
use crate::{Body, RequestContext};
use hyper::Response;
pub(crate) fn unknown_outcome(
    operation: setjoin_contracts::ids::OperationId,
    c: &RequestContext,
    id: &str,
) -> Response<Body> {
    setjoin_http_wire::response::unknown_outcome(
        &setjoin_pg::operation_hex(operation),
        c.identity.proto,
        id,
    )
}
