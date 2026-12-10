//! Native gateway route view and the compatibility loader for recorded test subsets.

use hyper::Method;
#[cfg(any(test, feature = "recorded-routes"))]
use serde_json::Value;
pub use setjoin_edge_contract::routes::Target;
use setjoin_edge_contract::routes::{match_score, method_score, Mount, ROUTE_GROUPS};
pub(crate) use setjoin_edge_contract::routes::path_score;
pub(crate) use setjoin_http_wire::query::unescape_percent as unescape;
#[cfg(any(test, feature = "recorded-routes"))]
use std::collections::HashSet;
use std::sync::{Arc, LazyLock};

/// Both executables refuse obsolete operator configuration before loading services.
pub fn override_error_from_env() -> Option<&'static str> {
    std::env::var_os("GATEWAY_ROUTE_INVENTORY")
        .is_some_and(|value| !value.is_empty())
        .then_some("GATEWAY_ROUTE_INVENTORY is retired; unset it to use native HTTP routes")
}

#[cfg(any(test, feature = "recorded-routes"))]
pub const BUNDLED: &str = include_str!("../route-inventory.json");

/// Registrations Go pins at the root that its `/api` mount also serves (`StripPrefix`): a
/// native gateway row claims both spellings, and a subtree row its bare spelling (the mux's
/// redirect), so neither reaches Go (#363, #364, #365, #410).
#[cfg(any(test, feature = "recorded-routes"))]
const PINNED_AND_MOUNTED: [&str; 7] = [
    "/setup/status",
    "/terms/pending",
    "/terms/accept",
    "/auth/admin/",
    "/auth/admin/users/{id}/impersonate",
    "/rtc",
    "/rtc/",
];

#[derive(Clone)]
pub struct Route {
    listener: String,
    method: String,
    pub(crate) path: String,
    outer: bool,
    mount: Mount,
    api_pattern: Option<String>,
    pub family: usize,
    pub target: Target,
}

pub struct Inventory(Vec<Route>);

impl Inventory {
    /// All production listeners and fallback handlers use the same immutable registrations.
    pub fn native() -> Arc<Self> {
        static NATIVE: LazyLock<Arc<Inventory>> = LazyLock::new(|| {
            let mut routes = Vec::new();
            for group in ROUTE_GROUPS {
                for &(method, path) in group.registrations {
                    routes.push(Route {
                        listener: group.listener.into(),
                        method: method.into(),
                        path: path.into(),
                        outer: group.outer,
                        mount: group.mount,
                        api_pattern: (group.mount == Mount::Api).then(|| format!("/api{path}")),
                        family: group.family,
                        target: group.target,
                    });
                }
            }
            Arc::new(Inventory(routes))
        });
        Arc::clone(&NATIVE)
    }

    /// Read a legacy subset for explicit recording and conformance harnesses.
    #[cfg(any(test, feature = "recorded-routes"))]
    pub fn parse(json: &str) -> Result<Self, String> {
        let data: Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
        if data["version"] != 1 {
            return Err("unsupported route inventory version".into());
        }
        let rows = data["routes"].as_array().ok_or("inventory needs routes")?;
        let mut routes = Vec::new();
        let mut keys = HashSet::new();
        for row in rows {
            let field = |key| {
                row[key]
                    .as_str()
                    .ok_or_else(|| format!("missing inventory {key}"))
            };
            let listener = field("listener")?;
            let method = field("method")?;
            let path = field("path")?;
            let fid = field("family")?;
            let family = fid
                .strip_prefix('F')
                .and_then(|n| n.parse::<usize>().ok())
                .filter(|n| (1..=22).contains(n))
                .ok_or("invalid inventory family")?;
            if !path.starts_with('/')
                || field("slice")?.is_empty()
                || (method != "*" && Method::from_bytes(method.as_bytes()).is_err())
            {
                return Err("invalid inventory method/path/slice".into());
            }
            if !keys.insert((listener.to_owned(), method.to_owned(), path.to_owned())) {
                return Err(format!(
                    "duplicate inventory route: {listener} {method} {path}"
                ));
            }
            let on = match field("state")? {
                "ON" => true,
                "OFF" => false,
                _ => return Err("invalid inventory state".into()),
            };
            let target = match field("upstream")? {
                "local-rust" if on => Target::LocalRust,
                "rust-auth" if on => Target::RustAuth,
                // The captions bot is a separate listener process the gateway never proxies.
                "go-asrbot" if !on && listener == "asrbot" => continue,
                "rust-asrbot" if on && listener == "asrbot" => continue,
                // #141: fedharness is Go interop test tooling, never served by the gateway.
                "go-mail" if !on && listener == "fedharness" => continue,
                _ => return Err("invalid inventory upstream/state".into()),
            };
            let mount = fixture_mount(listener, family, path, target);
            routes.push(Route {
                mount,
                api_pattern: (mount == Mount::Api).then(|| format!("/api{path}")),
                listener: listener.into(),
                method: method.into(),
                path: path.into(),
                outer: row["sources"].as_array().is_none_or(|sources| {
                    sources
                        .iter()
                        .any(|s| s.as_str().is_some_and(|s| s.contains("cmd/mailserverd/")))
                }),
                family,
                target,
            });
        }
        // Frozen recordings select an owner by its historical registration. Add
        // that owner's native operation only when the subset actually includes it.
        for (listener, owner_path, method, path) in [
            (
                "auth",
                "/auth/oidc/op/complete",
                "POST",
                "/auth/oidc/op/complete",
            ),
            (
                "gateway",
                "/chat/channels/{id}/messages/since",
                "GET",
                "/chat/channels/{id}/changes",
            ),
        ] {
            if let Some(owner) = routes
                .iter()
                .find(|r| r.listener == listener && r.method == "GET" && r.path == owner_path)
            {
                if !routes
                    .iter()
                    .any(|r| r.listener == listener && r.method == method && r.path == path)
                {
                    routes.push(Route {
                        method: method.into(),
                        path: path.into(),
                        api_pattern: (owner.mount == Mount::Api).then(|| format!("/api{path}")),
                        ..owner.clone()
                    });
                }
            }
        }
        Ok(Self(routes))
    }

    pub(crate) fn is_pinned_and_mounted(route: &Route) -> bool {
        route.mount.dual()
    }

    /// The wildcard-method SPA/mux subtree rows (`/`, `/api/`, `/chat/`, `/drive/`,
    /// `/meet`, `/meet/`): only the catch-all may serve a request they alone claim.
    /// `GET /meet` and `POST /meet` are concrete rows and are not subtree rows.
    pub(crate) fn is_subtree_row(route: &Route) -> bool {
        route.method == "*"
            && matches!(
                route.path.as_str(),
                "/" | "/api/" | "/chat/" | "/drive/" | "/meet" | "/meet/"
            )
    }

    /// Frozen Go's concrete API mux, before /api mounting. Inner routers
    /// have their own method checks after authentication and feature gates.
    pub(crate) fn go_match(
        &self,
        method: &Method,
        path: &str,
        inner: Option<usize>,
    ) -> Option<&Route> {
        self.0
            .iter()
            .filter(|r| self.in_mux(r, inner))
            .filter_map(|r| {
                let score = match_score(&r.method, &r.path, method.as_str(), path)?;
                Some((score, r))
            })
            .max_by(|a, b| a.0.cmp(&b.0))
            .map(|(_, r)| r)
    }
    fn in_mux(&self, r: &Route, inner: Option<usize>) -> bool {
        r.listener == "gateway"
            && r.path != "/"
            && r.path != "/api/"
            && match inner {
                Some(f) => !r.outer && r.family == f,
                None => r.outer,
            }
    }
    pub(crate) fn go_allowed(&self, path: &str, inner: Option<usize>) -> String {
        let mut methods = std::collections::BTreeSet::new();
        for r in self.0.iter().filter(|r| self.in_mux(r, inner)) {
            if path_score(&r.path, path).is_some()
                || (!path.ends_with('/') && path_score(&r.path, &format!("{path}/")).is_some())
            {
                if r.method == "*" {
                    return String::new();
                }
                methods.insert(r.method.clone());
                if r.method == "GET" {
                    methods.insert("HEAD".into());
                }
            }
        }
        methods.into_iter().collect::<Vec<_>>().join(", ")
    }
    pub(crate) fn root_on(&self) -> bool {
        self.0.iter().any(|r| {
            r.listener == "gateway"
                && r.method == "*"
                && r.path == "/"
                && r.target == Target::LocalRust
        })
    }

    /// Recording/replay of authserverd directly has no mailserver outer mux.
    pub(crate) fn auth_only(&self) -> bool {
        self.0.iter().any(|r| r.listener == "auth")
            && !self.0.iter().any(|r| r.listener == "gateway")
    }

    /// Match Go's method, segment wildcard, subtree and GET→HEAD semantics.
    /// Auxiliary listeners never become routes on the public front door.
    pub fn find(&self, method: &Method, path: &str) -> Option<&Route> {
        let auth_path = crate::unmatched::is_auth_path(path);
        let public_listener = self.0.iter().any(|r| r.listener == "gateway");
        self.0
            .iter()
            .filter_map(|route| {
                if auth_path && route.family != 21 {
                    return None;
                }
                if route.listener != "gateway" && route.listener != "auth" {
                    return None;
                }
                // Auth's /admin/reload belongs to its direct listener. An
                // auth-only recording/replay inventory must still select it;
                // with a gateway listener, preserve the public /api alias.
                if route.listener == "auth" && route.path == "/admin/reload" && public_listener {
                    return None;
                }
                let method_score = method_score(&route.method, method.as_str())?;
                let pattern = route.api_pattern.as_deref().unwrap_or(&route.path);
                let (mut score, mounted_api_match) = match path_score(pattern, path) {
                    Some(score) => (score, route.mount.api_primary()),
                    None if route.mount.dual() => {
                        // The literal /api mount only: an escaped `a%70i` fails StripPrefix.
                        let stripped = path
                            .strip_prefix("/api")
                            .filter(|rest| rest.starts_with('/'));
                        let rest = stripped.unwrap_or(path);
                        let mut rest_score = path_score(&route.path, rest).or_else(|| {
                            if route.path.ends_with('/') && !rest.ends_with('/') {
                                path_score(&route.path, &format!("{rest}/"))
                            } else {
                                None
                            }
                        })?;
                        if stripped.is_some() {
                            rest_score.insert(0, 2);
                        }
                        (rest_score, stripped.is_some())
                    }
                    None => return None,
                };
                score.push(method_score);
                // A literal /api registration beats a mounted API route,
                // matching buildRootDispatch's unstripped lookup.
                score.push(u8::from(!mounted_api_match));
                // Auth's real /auth route wins over a proxy stub. On shared
                // paths (health, discovery, admin reload), preserve gateway
                // ownership; exclusive auth paths still beat its SPA subtree.
                let preferred = if auth_path { "auth" } else { "gateway" };
                score.push(u8::from(route.listener == preferred));
                Some((score, route))
            })
            .max_by(|a, b| a.0.cmp(&b.0))
            .map(|(_, route)| route)
    }
}

/// Compatibility for selected legacy recording rows, including synthetic test routes.
#[cfg(any(test, feature = "recorded-routes"))]
fn fixture_mount(listener: &str, family: usize, path: &str, target: Target) -> Mount {
    if listener != "gateway" {
        return Mount::Root;
    }
    let agent_or_telemetry =
        path == "/telemetry" || path.starts_with("/v1/agent/") || path.starts_with("/admin/agent/");
    let root_only = path.starts_with("/scim/")
        || path.starts_with("/mail-attachment/")
        || path.starts_with("/approvals/email/")
        || path == "/mcp";
    let mounted_api = !root_only
        && match family {
            6 => path != "/link-protect",
            8 => target == Target::LocalRust || path.starts_with("/admin/") || agent_or_telemetry,
            13 => !path.starts_with("/rtc"),
            14 => {
                target == Target::LocalRust
                    || path.contains("/sharing")
                    || path.starts_with("/drive")
                    || agent_or_telemetry
            }
            17 => !path.starts_with("/caldav") && !path.starts_with("/carddav"),
            18 => path == "/mail/attachment-transfer-token" || path.starts_with("/messages/"),
            22 => agent_or_telemetry,
            1..=5 | 7 | 9..=12 | 15 | 16 | 19 | 20 => true,
            _ => false,
        };
    let both = PINNED_AND_MOUNTED.contains(&path);
    match (both, mounted_api) {
        (false, false) => Mount::Root,
        (false, true) => Mount::Api,
        (true, false) => Mount::DualRoot,
        (true, true) => Mount::DualApi,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_registrations_cover_each_recorded_listener_and_its_middleware() {
        use setjoin_edge_contract::routes::{registrations, RouteLimit};
        use std::collections::BTreeMap;

        let historical = Inventory::parse(BUNDLED).expect("historical registrations");
        let key = |r: &Route| (r.listener.clone(), r.method.clone(), r.path.clone());
        let historical: BTreeMap<_, _> = historical
            .0
            .iter()
            .filter(|r| matches!(r.listener.as_str(), "gateway" | "auth"))
            .map(|r| (key(r), (r.family, r.target, r.outer, r.mount)))
            .collect();
        let mut native = BTreeMap::new();
        let mut shapes = HashSet::new();
        let mut new_policies = HashSet::new();
        let mut policies = BTreeMap::new();
        let census_name = |limit| match limit {
            RouteLimit::BookingWrite => "bookingWriteLimit",
            RouteLimit::Admin => "adminLimit",
            RouteLimit::Auth => "authLimit",
            RouteLimit::BookingRead => "bookingReadLimit",
            RouteLimit::MeetGuestRead => "meetGuestReadLimit",
            RouteLimit::MeetGuestWrite => "meetGuestWriteLimit",
            RouteLimit::Setup => "setupLimit",
            RouteLimit::Recovery => "recoveryLimit",
            RouteLimit::Telemetry => "telemetryLimit",
            RouteLimit::LinkProtect => "linkProtectLimit",
        };
        for (group, method, path) in registrations() {
            let key = (
                group.listener.to_owned(),
                method.to_owned(),
                path.to_owned(),
            );
            let shape = path
                .split('/')
                .map(|part| {
                    if part.ends_with("...}") {
                        "{...}"
                    } else if part.starts_with('{') && part != "{$}" {
                        "{}"
                    } else {
                        part
                    }
                })
                .collect::<Vec<_>>();
            assert!(
                shapes.insert((group.listener, method, shape)),
                "ambiguous {} {method} {path}",
                group.listener
            );
            if !historical.contains_key(&key) {
                let api_path = format!("/api{path}");
                assert!(
                    setjoin_edge_contract::CONTRACTED_OPERATIONS
                        .iter()
                        .any(|&(verb, pattern)| {
                            verb == method
                                && (pattern == path
                                    || (group.mount.api_primary() || group.mount.dual())
                                        && pattern == api_path)
                        }),
                    "new {} {method} {path} needs an EdgeContract operation",
                    group.listener
                );
                if group.listener == "gateway" {
                    new_policies.insert(if method == "*" {
                        path.to_owned()
                    } else {
                        format!("{method} {path}")
                    });
                }
            }
            assert!(
                native
                    .insert(key, (group.family, group.target, group.outer, group.mount))
                    .is_none(),
                "duplicate registration: {} {method} {path}",
                group.listener
            );
            if let Some(policy) = group.middleware {
                assert_eq!(group.listener, "gateway");
                let key = if method == "*" {
                    path.to_owned()
                } else {
                    format!("{method} {path}")
                };
                assert!(policies
                    .insert(key, (policy.session, policy.limiter.map(census_name)))
                    .is_none());
            }
        }
        for (key, recorded) in historical {
            assert_eq!(
                native.get(&key),
                Some(&recorded),
                "recorded registration {key:?}"
            );
        }
        let recorded: BTreeMap<_, _> = include_str!("../data/route_inventory.golden")
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| {
                let (pattern, chain) = l.split_once('\t').expect("recorded middleware chain");
                let first = chain.split(" > ").next().expect("first middleware");
                (
                    pattern.to_owned(),
                    (
                        chain.split(" > ").any(|step| step == "requireAuth"),
                        first.ends_with("Limit").then_some(first),
                    ),
                )
            })
            .collect();
        policies.retain(|pattern, _| !new_policies.contains(pattern));
        assert_eq!(policies, recorded);
    }

    #[test]
    fn contracted_http_operations_have_a_concrete_native_owner() {
        let catalog = Inventory::native();
        for &(method, path) in setjoin_edge_contract::CONTRACTED_OPERATIONS {
            // These exact front-door probes run before route dispatch.
            if matches!(path, "/_gateway/healthz" | "/healthz") {
                continue;
            }
            let request = path
                .split('/')
                .map(|segment| {
                    if segment.starts_with('{') {
                        "7"
                    } else {
                        segment
                    }
                })
                .collect::<Vec<_>>()
                .join("/");
            let method = Method::from_bytes(method.as_bytes()).expect("HTTP contract method");
            let route = catalog.find(&method, &request).expect(path);
            assert!(
                !Inventory::is_subtree_row(route),
                "{method} {path} selected {}",
                route.path
            );
        }
    }

    #[test]
    fn rust_routes_have_their_own_registration_and_allowed_methods() {
        let inventory = Inventory::native();
        for (method, path, pattern, owner) in [
            (
                Method::POST,
                "/auth/oidc/op/complete",
                "/auth/oidc/op/complete",
                Target::RustAuth,
            ),
            (
                Method::GET,
                "/api/chat/channels/7/changes",
                "/chat/channels/{id}/changes",
                Target::LocalRust,
            ),
            (
                Method::HEAD,
                "/api/chat/channels/7/changes",
                "/chat/channels/{id}/changes",
                Target::LocalRust,
            ),
        ] {
            let route = inventory.find(&method, path).expect(path);
            assert_eq!(
                route.method.as_str(),
                if method == Method::HEAD {
                    "GET"
                } else {
                    method.as_str()
                }
            );
            assert_eq!((route.path.as_str(), route.target), (pattern, owner));
        }
        assert_eq!(
            inventory.go_allowed("/chat/channels/7/changes", Some(12)),
            "GET, HEAD"
        );
    }

    #[test]
    fn pinned_and_mounted_routes_claim_root_and_api_mount() {
        let bundled = Inventory::parse(BUNDLED).expect("bundled inventory");
        let native = Inventory::native();
        for (name, inventory) in [("bundled", &bundled), ("native", native.as_ref())] {
            for (method, path, want_path, want_target) in [
                (
                    Method::GET,
                    "/terms/pending",
                    "/terms/pending",
                    Target::RustAuth,
                ),
                (
                    Method::HEAD,
                    "/terms/pending",
                    "/terms/pending",
                    Target::RustAuth,
                ),
                (
                    Method::GET,
                    "/api/terms/pending",
                    "/terms/pending",
                    Target::RustAuth,
                ),
                (
                    Method::HEAD,
                    "/api/terms/pending",
                    "/terms/pending",
                    Target::RustAuth,
                ),
                (
                    Method::POST,
                    "/terms/accept",
                    "/terms/accept",
                    Target::RustAuth,
                ),
                (
                    Method::POST,
                    "/api/terms/accept",
                    "/terms/accept",
                    Target::RustAuth,
                ),
                (
                    Method::POST,
                    "/auth/admin/users/1/impersonate",
                    "/auth/admin/users/{id}/impersonate",
                    Target::RustAuth,
                ),
                (
                    Method::POST,
                    "/api/auth/admin/users/1/impersonate",
                    "/auth/admin/users/{id}/impersonate",
                    Target::RustAuth,
                ),
                (
                    Method::GET,
                    "/auth/admin/unknown",
                    "/auth/admin/",
                    Target::LocalRust,
                ),
                (
                    Method::GET,
                    "/api/auth/admin/unknown",
                    "/auth/admin/",
                    Target::LocalRust,
                ),
                (
                    Method::POST,
                    "/api/auth/admin/unknown",
                    "/auth/admin/",
                    Target::LocalRust,
                ),
                (
                    Method::GET,
                    "/auth/admin",
                    "/auth/admin/",
                    Target::LocalRust,
                ),
                (
                    Method::GET,
                    "/api/auth/admin",
                    "/auth/admin/",
                    Target::LocalRust,
                ),
                (
                    Method::GET,
                    "/auth/%61dmin/unknown",
                    "/auth/admin/",
                    Target::LocalRust,
                ),
                (
                    Method::GET,
                    "/auth/admin/users/1/impersonate",
                    "/auth/admin/",
                    Target::LocalRust,
                ),
                (
                    Method::GET,
                    "/api/auth/admin/users/1/impersonate",
                    "/auth/admin/",
                    Target::LocalRust,
                ),
                (Method::GET, "/rtc", "/rtc", Target::LocalRust),
                (
                    Method::GET,
                    "/rtc/rtc/validate",
                    "/rtc/",
                    Target::LocalRust,
                ),
                (Method::GET, "/api/rtc", "/rtc", Target::LocalRust),
                (
                    Method::GET,
                    "/api/rtc/rtc/validate",
                    "/rtc/",
                    Target::LocalRust,
                ),
                (
                    Method::GET,
                    "/api/%72tc/rtc/validate",
                    "/rtc/",
                    Target::LocalRust,
                ),
            ] {
                let route = inventory
                    .find(&method, path)
                    .unwrap_or_else(|| panic!("{name}: no route for {method} {path}"));
                assert_eq!(
                    (route.path.as_str(), route.target),
                    (want_path, want_target),
                    "{name}: {method} {path}"
                );
            }
            // Literal /api mount only: escaped `/a%70i` must not match mounted auth/terms rows;
            // F22 `/api/` claims it so CatchallRoute returns 404.
            assert_eq!(
                inventory
                    .find(&Method::GET, "/a%70i/terms/pending")
                    .map(|r| r.path.as_str()),
                Some("/api/"),
                "{name}"
            );
            assert_eq!(
                inventory
                    .find(&Method::GET, "/a%70i/auth/admin/unknown")
                    .map(|r| r.path.as_str()),
                Some("/api/"),
                "{name}"
            );
        }
        let mut rolled_back: Value = serde_json::from_str(BUNDLED).expect("bundled json");
        for r in rolled_back["routes"].as_array_mut().expect("routes") {
            if r["listener"] == "gateway" && r["path"] == "/auth/admin/" {
                r["state"] = serde_json::json!("OFF");
                r["upstream"] = serde_json::json!("go-mail");
            }
        }
        assert!(
            Inventory::parse(&rolled_back.to_string()).is_err(),
            "Go rollback rows are rejected after Go-free cutover"
        );
    }
}
