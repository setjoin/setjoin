//! Resolve Edge registrations before consulting the ordered local adapters.

use hyper::{Method, Request};
use setjoin_edge_contract::routes::{edge_routes, resolve, EdgeRoute, Mount, Scope, Target};
use setjoin_http_adapters::{Body, Intercept};
use std::sync::Arc;

/// The gateway owns the report because it reads the listener's live flags.
/// Use the mail console's API-only mount, including in narrowed listener tests.
pub(crate) const EXCHANGE_REPORT: EdgeRoute<'static> = EdgeRoute {
    method: "GET",
    path: crate::exchange_protocols_admin_http::ENDPOINT,
    scope: Scope::Outer,
    family: 6,
    mount: Mount::Api,
    target: Target::LocalRust,
};

fn gateway_routes() -> impl Iterator<Item = EdgeRoute<'static>> {
    edge_routes().chain([EXCHANGE_REPORT])
}

/// Reject a stale operator override before opening listeners or loading services.
pub fn override_error_from_env() -> Option<&'static str> {
    std::env::var_os("GATEWAY_ROUTE_INVENTORY")
        .is_some_and(|value| !value.is_empty())
        .then_some("GATEWAY_ROUTE_INVENTORY is retired; unset it to use native HTTP routes")
}

/// A harness can narrow the compiled catalog. It cannot change a route's
/// listener, scope, mount, method or handler.
#[cfg(any(test, feature = "route-tests"))]
struct EdgeSelection {
    items: Box<[EdgeRoute<'static>]>,
    auth: bool,
    root: bool,
}

#[derive(Clone, Default)]
pub struct RouteTable {
    #[cfg(any(test, feature = "route-tests"))]
    selection: Option<Arc<EdgeSelection>>,
    routes: Vec<Arc<dyn Intercept>>,
    report: Arc<crate::exchange_protocols_admin_http::Report>,
    pub(crate) policy_gate: Option<Arc<dyn crate::http_gate::HttpPolicyGate>>,
    pub(crate) catchall: bool,
}

impl RouteTable {
    #[cfg(any(test, feature = "route-tests"))]
    pub fn with_edge_routes(mut self, include: impl Fn(EdgeRoute<'static>) -> bool) -> Self {
        let items: Box<[_]> = gateway_routes().filter(|route| include(*route)).collect();
        let auth = !items.is_empty() && items.iter().all(|r| !r.scope.gateway());
        let root = items
            .iter()
            .any(|r| r.scope == Scope::Root && r.path == "/" && r.method == "*");
        self.selection = Some(Arc::new(EdgeSelection { items, auth, root }));
        self
    }

    /// Select the owner before consulting ordered adapter predicates.
    pub fn match_edge(&self, method: &Method, path: &str) -> Option<EdgeRoute<'_>> {
        #[cfg(any(test, feature = "route-tests"))]
        if let Some(selection) = &self.selection {
            return setjoin_edge_contract::routes::resolve(
                selection.items.iter().copied(),
                method.as_str(),
                path,
                selection.auth,
            );
        }
        resolve(gateway_routes(), method.as_str(), path, false)
    }

    pub(crate) fn auth_only(&self) -> bool {
        #[cfg(any(test, feature = "route-tests"))]
        if let Some(selection) = &self.selection {
            return selection.auth;
        }
        false
    }

    pub(crate) fn has_root(&self) -> bool {
        #[cfg(any(test, feature = "route-tests"))]
        if let Some(selection) = &self.selection {
            return selection.root;
        }
        true
    }

    pub(crate) fn shutdown(&self) {
        for route in &self.routes {
            route.shutdown();
        }
    }

    /// Keep the report on the same transaction factory as HTTP admission.
    pub fn with_policy_gate<K: setjoin_authz::token::KeySource + 'static>(
        mut self,
        gate: crate::http_gate::PolicyGateHttpAdapter<K>,
    ) -> Self {
        self.report = Arc::new(crate::exchange_protocols_admin_http::Report(
            gate.policy_gate().tx_factory().cloned(),
        ));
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
        if owner == EXCHANGE_REPORT {
            return self
                .report
                .matches(req)
                .then(|| self.report.clone() as Arc<dyn Intercept>);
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

#[cfg(test)]
mod listener_tests {
    use super::*;
    use setjoin_edge_contract::routes::Scope;

    #[test]
    fn direct_auth_exposes_only_its_own_listener() {
        let auth = RouteTable::default().with_edge_routes(|route| !route.scope.gateway());
        let reload = auth.match_edge(&Method::POST, "/admin/reload").unwrap();
        assert_eq!(reload.scope, Scope::DirectAuth);
        assert!(auth.match_edge(&Method::GET, "/api/setup/status").is_none());
        assert!(auth.auth_only());
        assert!(!auth.has_root());
        let host = RouteTable::default();
        assert_ne!(
            host.match_edge(&Method::POST, "/api/admin/reload")
                .unwrap()
                .scope,
            Scope::DirectAuth
        );
        assert!(host.has_root());
        assert!(!host.auth_only());
    }

    #[test]
    fn selecting_a_registration_keeps_both_mounts_but_no_fallback() {
        let setup = RouteTable::default().with_edge_routes(|route| route.path == "/setup/status");
        for path in ["/setup/status", "/api/setup/status", "/s%65tup/status"] {
            assert_eq!(
                setup.match_edge(&Method::HEAD, path).unwrap().path,
                "/setup/status"
            );
            assert!(setup.match_edge(&Method::DELETE, path).is_none());
        }
        assert!(setup.match_edge(&Method::GET, "/admin/reload").is_none());
        assert!(!setup.has_root());
        assert!(!setup.auth_only());
    }
}

#[cfg(test)]
mod tests;
