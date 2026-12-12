//! Archived listener and middleware rows for conformance tests. All request
//! matching, including isolated replay subsets, uses the native Edge resolver.

use hyper::Method;
use serde_json::Value;
use setjoin_edge_contract::routes::{edge_routes, EdgeRoute, Mount, Scope, Target};
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

pub const BUNDLED: &str = include_str!("../route-inventory.json");

/// Registrations Go pins at the root that its `/api` mount also serves (`StripPrefix`): a
/// native gateway row claims both spellings, and a subtree row its bare spelling (the mux's
/// redirect), so neither reaches Go (#363, #364, #365, #410).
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
struct Route {
    listener: String,
    method: String,
    path: String,
    #[cfg(test)]
    outer: bool,
    mount: Mount,
    scope: Scope,
    family: usize,
    target: Target,
}

pub(crate) struct RecordedRoutes(Vec<Route>);

impl RecordedRoutes {
    pub(crate) fn registrations(&self) -> impl Iterator<Item = EdgeRoute<'_>> {
        self.0.iter().map(|row| EdgeRoute {
            method: &row.method,
            path: &row.path,
            mount: row.mount,
            scope: row.scope,
            family: row.family,
            target: row.target,
        })
    }

    /// Read a legacy subset for explicit recording and conformance harnesses.
    pub fn parse(json: &str) -> Result<Self, String> {
        static SCOPES: LazyLock<HashMap<(bool, &str, &str), Scope>> = LazyLock::new(|| {
            edge_routes()
                .map(|r| ((r.scope.gateway(), r.method, r.path), r.scope))
                .collect()
        });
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
            if !matches!(listener, "gateway" | "auth") {
                continue;
            }
            let mount = fixture_mount(listener, family, path, target);
            let scope = SCOPES
                .get(&(listener == "gateway", method, path))
                .copied()
                .unwrap_or(if listener == "gateway" {
                    Scope::Outer
                } else {
                    Scope::Auth
                });
            routes.push(Route {
                mount,
                scope,
                listener: listener.into(),
                method: method.into(),
                path: path.into(),
                #[cfg(test)]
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
                        ..owner.clone()
                    });
                }
            }
        }
        Ok(Self(routes))
    }

    pub(crate) fn has_root(&self) -> bool {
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
}
/// Compatibility for selected legacy recording rows, including synthetic test routes.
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

        let historical = RecordedRoutes::parse(BUNDLED).expect("historical registrations");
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
            let listener = if group.scope.gateway() {
                "gateway"
            } else {
                "auth"
            };
            let key = (listener.to_owned(), method.to_owned(), path.to_owned());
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
                shapes.insert((listener, method, shape)),
                "ambiguous {} {method} {path}",
                listener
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
                    listener
                );
                if listener == "gateway" {
                    new_policies.insert(if method == "*" {
                        path.to_owned()
                    } else {
                        format!("{method} {path}")
                    });
                }
            }
            assert!(
                native
                    .insert(
                        key,
                        (group.family, group.target, group.scope.outer(), group.mount)
                    )
                    .is_none(),
                "duplicate registration: {} {method} {path}",
                listener
            );
            if let Some(policy) = group.middleware {
                assert_eq!(listener, "gateway");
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
        let catalog = crate::RouteTable::default();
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
            let route = catalog.match_edge(&method, &request).expect(path);
            assert!(
                !route.scope.fallback(),
                "{method} {path} selected {}",
                route.path
            );
        }
    }

    #[test]
    fn rust_routes_have_their_own_registration_and_allowed_methods() {
        let table = crate::RouteTable::default();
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
            let route = table.match_edge(&method, path).expect(path);
            assert_eq!(
                route.method,
                if method == Method::HEAD {
                    "GET"
                } else {
                    method.as_str()
                }
            );
            assert_eq!((route.path, route.target), (pattern, owner));
        }
        assert_eq!(
            setjoin_edge_contract::routes::allow_header(
                "/chat/channels/7/changes",
                Some(setjoin_edge_contract::routes::App::Chat)
            )
            .as_deref(),
            Some("GET, HEAD")
        );
    }

    #[test]
    fn pinned_and_mounted_routes_claim_root_and_api_mount() {
        let mut bundled = crate::RouteTable::default();
        bundled.recorded = Some(std::sync::Arc::new(
            RecordedRoutes::parse(BUNDLED).expect("bundled inventory"),
        ));
        let native = crate::RouteTable::default();
        for (name, inventory) in [("bundled", &bundled), ("native", &native)] {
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
                (Method::GET, "/rtc/rtc/validate", "/rtc/", Target::LocalRust),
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
                    .match_edge(&method, path)
                    .unwrap_or_else(|| panic!("{name}: no route for {method} {path}"));
                assert_eq!(
                    (route.path, route.target),
                    (want_path, want_target),
                    "{name}: {method} {path}"
                );
            }
            // Literal /api mount only: escaped `/a%70i` must not match mounted auth/terms rows;
            // F22 `/api/` claims it so CatchallRoute returns 404.
            assert_eq!(
                inventory
                    .match_edge(&Method::GET, "/a%70i/terms/pending")
                    .map(|r| r.path),
                Some("/api/"),
                "{name}"
            );
            assert_eq!(
                inventory
                    .match_edge(&Method::GET, "/a%70i/auth/admin/unknown")
                    .map(|r| r.path),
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
            RecordedRoutes::parse(&rolled_back.to_string()).is_err(),
            "Go rollback rows are rejected after Go-free cutover"
        );
    }
}
