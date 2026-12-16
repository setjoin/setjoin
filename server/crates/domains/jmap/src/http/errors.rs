//! Minimal problems for the mail HTTP routes.
use crate::{Body, RequestContext};
use hyper::Response;
pub(crate) fn unknown_outcome(c: &RequestContext, id: &str) -> Response<Body> {
    setjoin_http_wire::response::unknown_outcome(c.identity.proto, id)
}
