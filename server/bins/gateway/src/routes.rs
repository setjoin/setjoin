//! Ordered Rust adapters for HTTP requests owned by the gateway. The first matching
//! registration handles a concrete route; a structural subtree selects the final catchall.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use hyper::{Method, Request, Response};
pub(crate) use setjoin_edge_contract::routes::path_score;
use setjoin_edge_contract::routes::{match_route, EdgeRoute, Target};
pub(crate) use setjoin_http_wire::query::unescape_percent as unescape;

use crate::forwarded::ClientIdentity;
use crate::Body;

pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// Both executables refuse obsolete operator configuration before loading services.
pub fn override_error_from_env() -> Option<&'static str> {
    std::env::var_os("GATEWAY_ROUTE_INVENTORY")
        .is_some_and(|value| !value.is_empty())
        .then_some("GATEWAY_ROUTE_INVENTORY is retired; unset it to use native HTTP routes")
}

/// Attach the route's worker credential and retain its runtime membership listener.
pub(crate) fn with_admin_worker(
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

#[derive(Clone, Default)]
pub struct RouteTable {
    #[cfg(any(test, feature = "recorded-routes"))]
    pub(crate) recorded: Option<Arc<crate::inventory::RecordedRoutes>>,
    routes: Vec<Arc<dyn Intercept>>,
    pub(crate) policy_gate: Option<Arc<dyn crate::http_gate::HttpPolicyGate>>,
    pub(crate) catchall: bool,
}

impl RouteTable {
    /// Select the owner before consulting ordered adapter predicates.
    pub fn match_edge(&self, method: &Method, path: &str) -> Option<EdgeRoute<'_>> {
        #[cfg(any(test, feature = "recorded-routes"))]
        if let Some(recorded) = &self.recorded {
            return setjoin_edge_contract::routes::resolve(
                recorded.registrations(),
                method.as_str(),
                path,
                recorded.auth_only(),
            );
        }
        match_route(method.as_str(), path)
    }

    pub(crate) fn auth_only(&self) -> bool {
        #[cfg(any(test, feature = "recorded-routes"))]
        if let Some(recorded) = &self.recorded {
            return recorded.auth_only();
        }
        false
    }

    pub(crate) fn has_root(&self) -> bool {
        #[cfg(any(test, feature = "recorded-routes"))]
        if let Some(recorded) = &self.recorded {
            return recorded.has_root();
        }
        true
    }

    pub(crate) fn shutdown(&self) {
        for route in &self.routes {
            route.shutdown();
        }
    }
    /// Historical constructor used by the recording harness.
    #[cfg(any(test, feature = "recorded-routes"))]
    pub fn proxy_all() -> Self {
        Self::default()
    }

    pub fn with_policy_gate(mut self, gate: impl crate::http_gate::HttpPolicyGate) -> Self {
        self.policy_gate = Some(Arc::new(gate));
        self
    }

    /// Appends a route; earlier routes win.
    pub fn with(mut self, route: impl Intercept) -> Self {
        self.routes.push(Arc::new(route));
        self
    }

    /// Install the final mux/SPA fallback after the family's concrete adapters.
    pub fn with_catchall(mut self, route: impl Intercept) -> Self {
        self.catchall = true;
        self.routes.push(Arc::new(route));
        self
    }

    /// A disabled operation or unmatched auth path falls through to the root mux.
    pub(crate) fn mux_fallback(&self) -> Option<Arc<dyn Intercept>> {
        if self.catchall {
            self.routes.last().cloned()
        } else {
            None
        }
    }

    /// Consult predicates only for an eligible local registration. A generic
    /// adapter cannot claim a structural fallback or affect its admission.
    pub(crate) fn adapter(
        &self,
        req: &Request<Body>,
        owner: Option<EdgeRoute<'_>>,
    ) -> Option<Arc<dyn Intercept>> {
        let owner = owner?;
        if owner.target != Target::LocalRust {
            return None;
        }
        if owner.scope.fallback() {
            return self.mux_fallback().filter(|r| r.matches(req));
        }
        self.routes.iter().find(|r| r.matches(req)).cloned()
    }
}
