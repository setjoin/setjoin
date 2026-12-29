//! Request and response interface shared by native HTTP adapters.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use hyper::{Request, Response};
pub use setjoin_edge_contract::routes::path_score;
pub use setjoin_http_wire::query::unescape_percent as unescape;

use crate::forwarded::ClientIdentity;
use crate::Body;

pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

pub(crate) fn get_range(request: &Request<Body>) -> Option<&str> {
    if request.method() != hyper::Method::GET {
        return None;
    }
    request
        .headers()
        .get(hyper::header::RANGE)?
        .to_str()
        .ok()
        .filter(|value| !value.is_empty())
}

/// Attach the route's worker credential and retain its runtime membership listener.
pub fn with_admin_worker(
    factory: &setjoin_authz::principals::TxFactory,
    worker: &setjoin_pg::WorkerPool,
) -> setjoin_authz::principals::TxFactory {
    setjoin_authz::principals::TxFactory::with_admin_pool(
        factory.app_pool().clone(),
        worker.admin_pool(),
        Arc::clone(factory.group_resolver()),
    )
}

/// What a route receives besides the request.
#[derive(Clone)]
pub struct RequestContext {
    /// Client identity resolved through the trusted-proxy rules.
    pub identity: ClientIdentity,
}

impl RequestContext {
    /// Render the shared HTTP problem using the verified listener scheme.
    pub fn problem(&self, status: u16, detail: &str, request_id: &str) -> Response<Body> {
        setjoin_http_wire::response::status_problem(status, detail, self.identity.proto, request_id)
    }
}

/// A native HTTP adapter.
pub trait Intercept: Send + Sync + 'static {
    /// Close upgraded/streaming sessions when front-door acceptance stops.
    fn shutdown(&self) {}
    /// Whether this operation requires an authenticated session.
    fn requires_session(&self, _req: &Request<Body>) -> bool {
        false
    }
    /// Whether this path skips the guest check at the public listener (e.g. bare unconfigured `/rtc`, which falls straight through to SPA).
    fn skips_outer_guest_belt(&self, _req: &Request<Body>) -> bool {
        false
    }
    /// Whether this route owns its own [`setjoin_authz::policy_gate::PolicyGate`]
    /// admission (e.g. DAV Basic/Negotiate, Drive native token, WS/SSE upgrades).
    /// When true, the outer HTTP adapter skips calling `PolicyGate::admit` so
    /// replay caches, nonces, and threat counters are never double-spent.
    fn owns_policy_gate(&self, _req: &Request<Body>) -> bool {
        false
    }
    /// Head-only match (method, URI, headers); the body is not read here.
    fn matches(&self, req: &Request<Body>) -> bool;
    /// Without an installed PolicyGate, a token-bearing caller must prove
    /// membership before spending a route budget. Deny by default.
    fn admits_member(&self, _headers: hyper::HeaderMap, _scheme: &'static str) -> BoxFuture<bool> {
        Box::pin(async { false })
    }
    /// Serves the matched request.
    fn handle(&self, req: Request<Body>, ctx: RequestContext) -> BoxFuture<Response<Body>>;
}
