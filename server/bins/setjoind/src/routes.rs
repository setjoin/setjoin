//! Resolve Edge registrations before consulting the ordered local adapters.

use hyper::{Method, Request};
use setjoin_edge_contract::routes::{match_route, EdgeRoute, Target};
use setjoin_http_adapters::{Body, Intercept};
use std::sync::Arc;

/// Both executables refuse obsolete operator configuration before loading services.
pub fn override_error_from_env() -> Option<&'static str> {
    std::env::var_os("GATEWAY_ROUTE_INVENTORY")
        .is_some_and(|value| !value.is_empty())
        .then_some("GATEWAY_ROUTE_INVENTORY is retired; unset it to use native HTTP routes")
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

#[cfg(test)]
mod setup_status_tests {
    use hyper::Method;
    use setjoin_edge_contract::routes::Target;
    use setjoin_platform::http::terms::{action, Action};

    #[test]
    fn both_spellings_are_native_and_public() {
        let table = crate::RouteTable::default();
        for path in ["/setup/status", "/api/setup/status", "/s%65tup/status"] {
            for method in [Method::GET, Method::HEAD] {
                let route = table.match_edge(&method, path).expect("route");
                assert_eq!(
                    (route.path, route.target),
                    ("/setup/status", Target::LocalRust),
                    "{method} {path}"
                );
                assert_eq!(
                    action(&method, path),
                    Some(Action::SetupStatus),
                    "{method} {path}"
                );
            }
        }
        for path in [
            "/a%70i/setup/status",
            "/setup/status/",
            "/setup",
            "/api/api/setup/status",
        ] {
            assert_eq!(action(&Method::GET, path), None, "{path}");
        }
        assert_eq!(action(&Method::POST, "/setup/status"), None);
        assert_eq!(action(&Method::POST, "/api/setup/status"), None);
    }
}
