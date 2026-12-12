//! Check real registrations through the same matcher and policy lookups as the server.
use super::*;
use http_body_util::{BodyExt, Empty};
use setjoin_edge_contract::routes::registrations;
use setjoin_http_adapters::{http_gate, jmap};
use std::collections::HashSet;

#[test]
fn registrations_have_unique_shapes_and_apply_their_middleware() {
    let mut shapes = HashSet::new();
    let mut policies = HashSet::new();
    for (group, method, path) in registrations() {
        let listener = if group.scope.gateway() {
            "gateway"
        } else {
            "auth"
        };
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
            "ambiguous {listener} {method} {path}"
        );
        let Some(policy) = group.middleware else {
            continue;
        };
        assert!(
            group.scope.gateway(),
            "{method} {path} carries public middleware on auth"
        );
        assert!(
            policies.insert((method, path)),
            "duplicate middleware on {method} {path}"
        );

        // Materialize parameters before exercising session admission and request budgets.
        let concrete = path
            .split('/')
            .map(|part| match part {
                "{$}" => "",
                s if s.starts_with('{') => "73",
                _ => part,
            })
            .collect::<Vec<_>>()
            .join("/");
        let uri = if group.mount.api_primary() {
            format!("/api{concrete}")
        } else {
            concrete
        };
        let request = Request::builder()
            .uri(&uri)
            .method(if method == "*" { "GET" } else { method })
            .body(
                Empty::<bytes::Bytes>::new()
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap();
        if policy.session {
            assert!(
                http_gate::protected(&request),
                "missing session gate for {method} {uri}"
            );
        }
        if policy.limiter.is_some() {
            assert!(
                jmap::limit::has_route_limit(request.method(), &uri),
                "missing rate limit for {method} {uri}"
            );
        }
    }
    assert!(!policies.is_empty());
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
    let native = crate::RouteTable::default();
    let selected = crate::RouteTable::default().with_edge_routes(|_| true);
    for (name, table) in [("all", &selected), ("native", &native)] {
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
            let route = table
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
            table
                .match_edge(&Method::GET, "/a%70i/terms/pending")
                .map(|r| r.path),
            Some("/api/"),
            "{name}"
        );
        assert_eq!(
            table
                .match_edge(&Method::GET, "/a%70i/auth/admin/unknown")
                .map(|r| r.path),
            Some("/api/"),
            "{name}"
        );
    }
}
