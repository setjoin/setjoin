//! The route table: the one seam where a Rust command takes over a request.
//!
//! Concrete HTTP adapters are registered on [`RouteTable`] and matched in
//! registration order; canonical [`setjoin_edge_contract::routes::EdgeRoute`]
//! metadata provides route target (`LocalRust` vs `RustAuth`), `/api` mount
//! semantics, and deterministic `405 Allow` headers (sorted methods, `HEAD`
//! auto-added for `GET`).

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use hyper::{Method, Request, Response};
use setjoin_edge_contract::routes::{
    allowed_methods_in, match_routes, AppSubrouter, EdgeRoute, EDGE_ROUTES,
};

use crate::forwarded::ClientIdentity;
use crate::Body;

pub(crate) use setjoin_edge_contract::routes::path_score;
pub(crate) use setjoin_http_wire::unescape_percent as unescape;

pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// What a route receives besides the request.
#[derive(Clone)]
pub struct RequestContext {
    /// Client identity resolved through the trusted-proxy rules.
    pub identity: ClientIdentity,
}

/// A request type handled natively by a Rust route adapter.
pub trait Intercept: Send + Sync + 'static {
    /// Close upgraded/streaming sessions when front-door acceptance stops.
    fn shutdown(&self) {}
    /// Whether this matched shape requires an authenticated session.
    fn requires_session(&self, _req: &Request<Body>) -> bool {
        false
    }
    /// Whether this matched path stays outside the outer guest belt
    /// (e.g. bare unconfigured `/rtc`, which falls straight through to SPA).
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
    /// Legacy pre-`PolicyGate` member precheck used only when `RouteTable` has no
    /// `HttpPolicyGate` installed (unit/oracle harnesses without DB policy gate).
    fn admits_member(&self, _headers: hyper::HeaderMap, _scheme: &'static str) -> BoxFuture<bool> {
        Box::pin(async { false })
    }
    /// Serves the matched request.
    fn handle(&self, req: Request<Body>, ctx: RequestContext) -> BoxFuture<Response<Body>>;
}

#[derive(Clone)]
pub struct RouteTable {
    routes: Vec<Arc<dyn Intercept>>,
    descriptors: Vec<EdgeRoute>,
    use_edge_contract: bool,
    pub(crate) policy_gate: Option<Arc<dyn crate::http_gate::HttpPolicyGate>>,
    pub(crate) catchall: bool,
}

impl Default for RouteTable {
    fn default() -> Self {
        Self::new()
    }
}

impl RouteTable {
    pub(crate) fn shutdown(&self) {
        for route in &self.routes {
            route.shutdown();
        }
    }

    /// An empty [`RouteTable`] backed by canonical `EdgeContract` route metadata.
    pub fn new() -> Self {
        Self {
            routes: Vec::new(),
            descriptors: Vec::new(),
            use_edge_contract: true,
            policy_gate: None,
            catchall: false,
        }
    }

    /// An isolated [`RouteTable`] with no `EdgeContract` fallback (for unit tests).
    pub fn empty_without_contract() -> Self {
        Self {
            routes: Vec::new(),
            descriptors: Vec::new(),
            use_edge_contract: false,
            policy_gate: None,
            catchall: false,
        }
    }

    /// Legacy alias for [`RouteTable::new`].
    pub fn proxy_all() -> Self {
        Self::new()
    }

    pub fn with_descriptor(mut self, route: EdgeRoute) -> Self {
        self.descriptors.push(route);
        self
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

    /// Install the final mux/SPA fallback after the concrete adapters.
    pub fn with_catchall(mut self, route: impl Intercept) -> Self {
        self.catchall = true;
        self.routes.push(Arc::new(route));
        self
    }

    /// Match an HTTP `(method, path)` against explicit descriptors and (when
    /// enabled) canonical `EdgeContract` route metadata.
    pub fn match_edge(
        &self,
        method: &Method,
        path: &str,
        auth_listener: bool,
    ) -> Option<EdgeRoute> {
        let m = method.as_str();
        if self.descriptors.is_empty() {
            return if self.use_edge_contract {
                match_routes(EDGE_ROUTES, m, path, auth_listener).copied()
            } else {
                None
            };
        }
        if !self.use_edge_contract {
            return match_routes(&self.descriptors, m, path, auth_listener).copied();
        }
        let mut combined = Vec::with_capacity(self.descriptors.len() + EDGE_ROUTES.len());
        combined.extend_from_slice(&self.descriptors);
        combined.extend_from_slice(EDGE_ROUTES);
        match_routes(&combined, m, path, auth_listener).copied()
    }

    /// Compute sorted `Allow` methods for `stripped_path`, auto-adding `HEAD` when
    /// `GET` is present. Returns empty if no route matches or a `*` route claims it.
    pub fn allowed_methods(
        &self,
        stripped_path: &str,
        inner: Option<AppSubrouter>,
    ) -> Vec<&'static str> {
        let mut set: BTreeSet<&'static str> = BTreeSet::new();
        if !self.descriptors.is_empty() {
            let custom = allowed_methods_in(&self.descriptors, stripped_path, inner);
            if custom.is_empty() && has_wildcard_match(&self.descriptors, stripped_path, inner) {
                return Vec::new();
            }
            set.extend(custom);
        }
        if self.use_edge_contract {
            let edge = allowed_methods_in(EDGE_ROUTES, stripped_path, inner);
            if edge.is_empty() && has_wildcard_match(EDGE_ROUTES, stripped_path, inner) {
                return Vec::new();
            }
            set.extend(edge);
        }
        set.into_iter().collect()
    }

    pub fn allow_header(&self, stripped_path: &str, inner: Option<AppSubrouter>) -> Option<String> {
        let methods = self.allowed_methods(stripped_path, inner);
        (!methods.is_empty()).then(|| methods.join(", "))
    }

    /// The final catch-all fallback when installed.
    pub(crate) fn mux_fallback(&self) -> Option<Arc<dyn Intercept>> {
        if self.catchall {
            self.routes.last().cloned()
        } else {
            None
        }
    }

    /// The final catch-all, when one is installed and claims the request.
    pub(crate) fn find_catchall(&self, req: &Request<Body>) -> Option<Arc<dyn Intercept>> {
        if !self.catchall {
            return None;
        }
        self.routes.last().filter(|r| r.matches(req)).cloned()
    }

    pub(crate) fn find(&self, req: &Request<Body>) -> Option<Arc<dyn Intercept>> {
        self.routes.iter().find(|r| r.matches(req)).cloned()
    }
}

fn has_wildcard_match(
    routes: &[EdgeRoute],
    stripped_path: &str,
    inner: Option<AppSubrouter>,
) -> bool {
    let slash = (!stripped_path.ends_with('/')).then(|| format!("{stripped_path}/"));
    routes.iter().any(|r| {
        r.method == "*"
            && match inner {
                Some(app) => r.scope == setjoin_edge_contract::routes::RouteScope::Inner(app),
                None => {
                    r.scope == setjoin_edge_contract::routes::RouteScope::Outer
                        && !matches!(
                            r.subtree,
                            setjoin_edge_contract::routes::SubtreeKind::Root
                                | setjoin_edge_contract::routes::SubtreeKind::Api
                        )
                }
            }
            && (path_score(r.mux_path(), stripped_path).is_some()
                || slash
                    .as_deref()
                    .is_some_and(|s| path_score(r.mux_path(), s).is_some()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::Method;
    use setjoin_edge_contract::routes::{
        MountMode, RouteLimit, RouteScope, RouteTarget, SubtreeKind,
    };

    fn outer_api(method: &'static str, path: &'static str) -> EdgeRoute {
        EdgeRoute {
            method,
            path,
            target: RouteTarget::LocalRust,
            mount: MountMode::ApiMounted,
            scope: RouteScope::Outer,
            subtree: SubtreeKind::None,
            auth_family: false,
            require_auth: false,
            rate_limit: RouteLimit::Unset,
        }
    }

    #[test]
    fn route_table_matches_and_computes_sorted_405_allow_with_head_for_get() {
        let table = RouteTable::empty_without_contract()
            .with_descriptor(outer_api("POST", "/api/items/{id}"))
            .with_descriptor(outer_api("GET", "/api/items/{id}"))
            .with_descriptor(outer_api("DELETE", "/api/items/{id}"))
            .with_descriptor(outer_api("*", "/api/wild/{id}"));

        let hit = table
            .match_edge(&Method::HEAD, "/api/items/42", false)
            .expect("HEAD should match GET");
        assert_eq!(hit.method, "GET");

        assert_eq!(
            table.allowed_methods("/items/42", None),
            vec!["DELETE", "GET", "HEAD", "POST"]
        );
        assert_eq!(
            table.allow_header("/items/42", None).as_deref(),
            Some("DELETE, GET, HEAD, POST")
        );
        assert_eq!(table.allow_header("/wild/42", None), None);
        assert_eq!(table.allow_header("/missing", None), None);
    }
}
