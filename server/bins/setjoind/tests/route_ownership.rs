//! Public routing tests use the same resolver and compiled registrations as the host.
use hyper::Method;
use setjoin_edge_contract::routes::{edge_routes, App, Mount, Scope, Target};
use setjoind::RouteTable;
use std::collections::BTreeSet;

#[test]
fn every_registration_has_one_listener_and_owner() {
    use App::{Chat, Drive, Meet, Notes};
    use Scope::{Auth, DirectAuth, Endpoint, Nested, Outer, Root};
    use Target::{LocalRust, RustAuth};
    let mut routes = edge_routes().collect::<Vec<_>>();
    for (family, scope, target, count) in [
        (1, Outer, LocalRust, 116),
        (2, Outer, LocalRust, 19),
        (2, Endpoint, LocalRust, 12),
        (3, Outer, LocalRust, 35),
        (4, Outer, LocalRust, 39),
        (5, Outer, LocalRust, 48),
        (6, Outer, LocalRust, 56),
        (7, Outer, LocalRust, 35),
        (7, Endpoint, LocalRust, 1),
        (8, Outer, LocalRust, 92),
        (8, Outer, RustAuth, 2),
        (8, Endpoint, LocalRust, 2),
        (9, Outer, LocalRust, 20),
        (9, Endpoint, LocalRust, 4),
        (10, Outer, LocalRust, 12),
        (11, Outer, LocalRust, 20),
        (12, Outer, LocalRust, 6),
        (12, Scope::App(Chat), LocalRust, 1),
        (12, Nested(Chat), LocalRust, 45),
        (13, Outer, LocalRust, 6),
        (13, Scope::App(Meet), LocalRust, 2),
        (13, Nested(Meet), LocalRust, 39),
        (14, Outer, LocalRust, 10),
        (14, Scope::App(Drive), LocalRust, 1),
        (14, Nested(Drive), LocalRust, 68),
        (15, Outer, LocalRust, 9),
        (16, Outer, LocalRust, 3),
        (17, Outer, LocalRust, 16),
        (18, Outer, LocalRust, 13),
        (19, Outer, LocalRust, 29),
        (20, Outer, LocalRust, 2),
        (21, DirectAuth, RustAuth, 1),
        (21, Auth, RustAuth, 75),
        (21, Outer, RustAuth, 32),
        (21, Outer, LocalRust, 29),
        (22, Root, LocalRust, 2),
        (22, Outer, LocalRust, 23),
        (22, Endpoint, LocalRust, 46),
        (23, Nested(Notes), LocalRust, 37),
    ] {
        let before = routes.len();
        routes.retain(|r| (r.family, r.scope, r.target) != (family, scope, target));
        assert_eq!(
            before - routes.len(),
            count,
            "F{family:02} {scope:?} {target:?}"
        );
    }
    assert!(routes.is_empty(), "unclaimed registrations: {routes:?}");
}

#[test]
fn provider_discovery_and_link_completion_have_concrete_auth_routes() {
    let table = RouteTable::default();
    for (path, pattern) in [
        ("/auth/oidc/providers", "/auth/oidc/providers"),
        ("/auth/oidc/link/complete", "/auth/oidc/link/complete"),
        (
            "/auth/saml/https:%2F%2Fidp.example.test%2Fmetadata/link/complete",
            "/auth/saml/{idp}/link/complete",
        ),
    ] {
        let route = table.match_edge(&Method::GET, path).unwrap();
        assert_eq!(route.path, pattern);
        assert_eq!(route.method, "GET");
        assert_eq!(route.scope, Scope::Auth);
        assert_eq!(route.target, Target::RustAuth);
        assert_eq!(route.mount, Mount::Root);
    }
}

fn assert_public(family: usize, scope: Scope, operations: &[(&str, &str)]) {
    let table = RouteTable::default();
    for &(method, path) in operations {
        let method = Method::from_bytes(method.as_bytes()).unwrap();
        let concrete = path
            .split('/')
            .map(|part| {
                if part.starts_with('{') {
                    "sample"
                } else {
                    part
                }
            })
            .collect::<Vec<_>>()
            .join("/");
        let uri = if path == "/jmap" {
            concrete
        } else {
            format!("/api{concrete}")
        };
        let route = table
            .match_edge(&method, &uri)
            .unwrap_or_else(|| panic!("missing {method} {uri}"));
        assert_eq!(
            (
                route.family,
                route.scope,
                route.target,
                route.method,
                route.path
            ),
            (family, scope, Target::LocalRust, method.as_str(), path),
            "{method} {uri}"
        );
    }
}

#[test]
fn chat_routes_resolve_to_their_owner() {
    assert_public(
        12,
        Scope::Outer,
        &[
            ("GET", "/admin/chat-channels"),
            ("GET", "/admin/chat-channels/{id}/audit"),
            ("GET", "/admin/chat-channels/{id}/audit/verify"),
            ("POST", "/admin/chat-channels/{id}/hold"),
            ("POST", "/admin/chat-channels/{id}/classification"),
            ("PUT", "/admin/chat-channels/{id}/retention"),
        ],
    );
}

#[test]
fn drive_routes_resolve_to_their_owner() {
    assert_public(
        14,
        Scope::Outer,
        &[
            ("GET", "/me/sharing"),
            ("POST", "/me/sharing/delegates"),
            ("DELETE", "/me/sharing/delegates/{userId}"),
            ("PUT", "/me/sharing/default"),
            ("DELETE", "/me/sharing/default/{id}"),
            ("GET", "/admin/sharing/defaults"),
            ("POST", "/admin/sharing/defaults"),
            ("DELETE", "/admin/sharing/defaults/{id}"),
            ("GET", "/admin/sharing/users/{id}"),
            ("GET", "/admin/sharing/audit"),
        ],
    );
}

#[test]
fn admin_identity_routes_resolve_to_their_owner() {
    assert_public(
        1,
        Scope::Outer,
        &[
            ("GET", "/admin/users"),
            ("GET", "/admin/users/{id}"),
            ("GET", "/admin/users/{id}/aliases"),
            ("POST", "/admin/users/{id}/aliases"),
            ("DELETE", "/admin/users/{id}/aliases/{aliasId}"),
            ("GET", "/admin/users/{id}/quota"),
            ("PUT", "/admin/users/{id}/quota"),
            ("GET", "/admin/users/{id}/app-passwords"),
            ("GET", "/admin/users/{id}/app-access"),
            ("PUT", "/admin/users/{id}/app-access/{app}"),
            ("GET", "/admin/users/{id}/sessions"),
            ("GET", "/admin/roles"),
            ("POST", "/admin/roles"),
            ("GET", "/admin/roles/{id}"),
            ("PUT", "/admin/roles/{id}"),
            ("DELETE", "/admin/roles/{id}"),
            ("POST", "/admin/roles/{id}/members"),
            ("DELETE", "/admin/roles/{id}/members/{userId}"),
            ("POST", "/admin/roles/{id}/members:bulk"),
            ("DELETE", "/admin/roles/{id}/members:bulk"),
            ("GET", "/admin/users/{id}/effective-permissions"),
            ("GET", "/admin/permissions"),
            ("GET", "/admin/scope-sets"),
            ("POST", "/admin/scope-sets"),
            ("GET", "/admin/scope-sets/{id}"),
            ("PUT", "/admin/scope-sets/{id}"),
            ("DELETE", "/admin/scope-sets/{id}"),
            ("POST", "/admin/scope-sets/{id}/members"),
            (
                "DELETE",
                "/admin/scope-sets/{id}/members/{memberType}/{memberId}",
            ),
            ("GET", "/admin/access-reviews"),
            ("POST", "/admin/access-reviews"),
            ("GET", "/admin/access-reviews/{id}"),
            ("PUT", "/admin/access-reviews/{id}/items/{itemId}"),
            ("PUT", "/admin/access-reviews/{id}/items"),
            ("POST", "/admin/access-reviews/{id}/close"),
            ("GET", "/admin/me/roles"),
            ("POST", "/admin/me/roles/{id}/activate"),
            ("POST", "/admin/me/roles/{id}/deactivate"),
            ("GET", "/admin/roles/{id}/activation-policy"),
            ("PUT", "/admin/roles/{id}/activation-policy"),
            ("POST", "/admin/users"),
            ("POST", "/admin/users/import"),
            ("PUT", "/admin/users/{id}"),
            ("DELETE", "/admin/users/{id}"),
            ("PUT", "/admin/users/{id}/password"),
            ("POST", "/admin/users/{id}/secure-account"),
            ("GET", "/admin/users/{id}/sign-ins"),
            ("DELETE", "/admin/users/{userId}/app-passwords/{apId}"),
        ],
    );
}

#[test]
fn directory_sync_routes_resolve_to_their_owner() {
    assert_public(
        2,
        Scope::Outer,
        &[
            ("GET", "/admin/ad/config"),
            ("GET", "/admin/ad/sync-log"),
            ("GET", "/admin/ad/conflicts"),
            ("POST", "/admin/ad/conflicts/{id}/resolve"),
            ("POST", "/admin/ad/conflicts/resolve-all"),
            ("GET", "/admin/ad/field-policy"),
            ("PUT", "/admin/ad/field-policy"),
            ("POST", "/admin/ad/principal"),
            ("GET", "/admin/ldap/config"),
            ("PUT", "/admin/ldap/config"),
            ("GET", "/admin/ldap/health"),
            ("GET", "/admin/ldap/preview"),
            ("POST", "/admin/ldap/sync"),
            ("GET", "/admin/ldap/sync-log"),
            ("POST", "/admin/ldap/test-connection"),
        ],
    );
}

#[test]
fn meet_routes_resolve_to_their_owner() {
    assert_public(
        13,
        Scope::Nested(App::Meet),
        &[
            ("GET", "/meet"),
            ("POST", "/meet"),
            ("GET", "/meet/by-slug/{slug}"),
            ("GET", "/meet/{id}"),
            ("POST", "/meet/{id}/lock"),
            ("POST", "/meet/{id}/settings"),
            ("POST", "/meet/{id}/role"),
        ],
    );
}

#[test]
fn notes_routes_resolve_to_their_owner() {
    assert_public(
        23,
        Scope::Nested(App::Notes),
        &[
            ("GET", "/notes/notebooks/{id}/members"),
            ("POST", "/notes/notebooks/{id}/members"),
            ("DELETE", "/notes/notebooks/{id}/members/{userId}"),
            ("GET", "/notes/{pageId}/attachments"),
            ("POST", "/notes/{pageId}/attachments"),
            ("DELETE", "/notes/{pageId}/attachments/{attachmentId}"),
            (
                "GET",
                "/notes/{pageId}/attachments/{attachmentId}/content/{generation}",
            ),
            ("POST", "/notes/sections/{id}/pages-with-attachments"),
            ("GET", "/notes/notebooks"),
            ("POST", "/notes/notebooks"),
            ("PATCH", "/notes/notebooks/{id}"),
            ("DELETE", "/notes/notebooks/{id}"),
            ("POST", "/notes/notebooks/{id}/sections"),
            ("GET", "/notes/notebooks/{id}/tree"),
            ("PATCH", "/notes/sections/{id}"),
            ("DELETE", "/notes/sections/{id}"),
            ("POST", "/notes/sections/{id}/pages"),
            ("GET", "/notes/search"),
            ("POST", "/notes/imports"),
            ("GET", "/notes/imports"),
            ("GET", "/notes/imports/{batchId}"),
            ("POST", "/notes/imports/{batchId}/run"),
            ("POST", "/notes/imports/{batchId}/cancel"),
            ("GET", "/notes/imports/{batchId}/items"),
            ("PATCH", "/notes/imports/{batchId}/items/{itemId}"),
            ("POST", "/notes/imports/{batchId}/items/{itemId}/resolve"),
            ("GET", "/notes/quick"),
            ("POST", "/notes/quick"),
            ("POST", "/notes/quick/from-mail"),
            ("GET", "/notes/by-mail"),
            ("POST", "/notes/{pageId}/mail-refs"),
            ("DELETE", "/notes/{pageId}/mail-refs/{refId}"),
            ("GET", "/notes/{pageId}"),
            ("PATCH", "/notes/{pageId}"),
            ("DELETE", "/notes/{pageId}"),
            ("POST", "/notes/{pageId}/move"),
            ("POST", "/notes/{pageId}/copy"),
        ],
    );
}

#[test]
fn jmap_routes_resolve_to_their_owner() {
    assert_public(
        18,
        Scope::Outer,
        &[
            ("POST", "/jmap"),
            ("GET", "/messages/{emailId}/download"),
            ("GET", "/messages/{id}/attachments.zip"),
            ("POST", "/messages/{emailId}/unsubscribe"),
            ("POST", "/messages/{id}/focus"),
        ],
    );
}

#[test]
fn platform_routes_resolve_to_their_owner() {
    assert_public(
        8,
        Scope::Endpoint,
        &[("GET", "/admin/switches"), ("PUT", "/admin/switches/{key}")],
    );
    assert_public(8, Scope::Outer, &[("POST", "/admin/reload")]);
}

#[test]
fn mailbox_console_is_mounted_under_admin() {
    let console = edge_routes()
        .filter(|r| r.path.starts_with("/admin/mailbox"))
        .collect::<Vec<_>>();
    assert_eq!(console.len(), 19);
    for r in console {
        assert_eq!(
            (r.mount, r.family, r.scope, r.target),
            (Mount::Api, 5, Scope::Outer, Target::LocalRust),
            "{r:?}"
        );
    }
}

#[test]
fn federation_routes_keep_public_and_direct_auth_ownership() {
    let mut expected = BTreeSet::new();
    // Only these subtree matches are local redirects. The other operations go to auth.
    for (gateway, local, routes) in [
        (true, true, &["* /authorize/", "* /oauth", "* /oauth/"][..]),
        (
            true,
            false,
            &[
                "* /auth/oidc/",
                "* /auth/saml/",
                "GET /.well-known/oauth-authorization-server",
                "GET /.well-known/openid-configuration",
                "* /authorize",
                "* /authorize/callback",
                "* /end_session",
                "GET /keys",
                "* /oauth/introspect",
                "* /oauth/token",
                "* /revoke",
                "* /userinfo",
                "GET /auth/identity-links",
                "DELETE /auth/identity-links/{id}",
                "GET /auth/oidc/link",
                "GET /auth/saml/{idp}/link",
            ][..],
        ),
        (
            false,
            false,
            &[
                "* /.well-known/",
                "GET /.well-known/oauth-authorization-server",
                "GET /auth/identity-links",
                "DELETE /auth/identity-links/{id}",
                "GET /auth/oidc/callback",
                "POST /auth/oidc/link",
                "GET /auth/oidc/link/complete",
                "GET /auth/oidc/login",
                "GET /auth/oidc/op/complete",
                "POST /auth/oidc/op/complete",
                "GET /auth/oidc/providers",
                "POST /auth/saml/{idp}/acs",
                "POST /auth/saml/{idp}/link",
                "GET /auth/saml/{idp}/link/complete",
                "GET /auth/saml/{idp}/login",
                "GET /auth/saml/{idp}/metadata",
                "* /authorize",
                "* /authorize/callback",
                "* /end_session",
                "* /keys",
                "* /oauth/",
                "* /revoke",
                "* /userinfo",
            ][..],
        ),
    ] {
        for route in routes {
            let (method, path) = route.split_once(' ').unwrap();
            assert!(expected.insert((gateway, local, method, path)));
        }
    }
    let federation = edge_routes().filter(|r| {
        r.family == 21
            && (r.path.contains("/saml")
                || r.path.contains("/oidc")
                || r.path.starts_with("/auth/identity-links")
                || matches!(
                    r.path,
                    "/.well-known/"
                        | "/.well-known/openid-configuration"
                        | "/.well-known/oauth-authorization-server"
                        | "/authorize"
                        | "/authorize/"
                        | "/authorize/callback"
                        | "/oauth"
                        | "/oauth/"
                        | "/oauth/token"
                        | "/oauth/introspect"
                        | "/userinfo"
                        | "/keys"
                        | "/end_session"
                        | "/revoke"
                ))
    });
    for r in federation {
        assert!(matches!(r.scope, Scope::Auth | Scope::Outer));
        assert!(
            expected.remove(&(
                r.scope.gateway(),
                r.target == Target::LocalRust,
                r.method,
                r.path
            )),
            "unexpected registration {r:?}"
        );
    }
    assert!(expected.is_empty(), "missing registrations {expected:?}");
}

#[test]
fn guest_invite_both_methods_dispatch_to_auth_from_either_listener() {
    const PATH: &str = "/auth/guest-invite/accept";
    let mut seen = Vec::new();
    for r in edge_routes().filter(|r| r.path == PATH) {
        assert_eq!((r.family, r.target), (21, Target::RustAuth));
        assert!(matches!(r.scope, Scope::Auth | Scope::Outer));
        seen.push((r.scope.gateway(), r.method));
    }
    seen.sort();
    assert_eq!(
        seen,
        [
            (false, "GET"),
            (false, "POST"),
            (true, "GET"),
            (true, "POST")
        ]
    );
    for table in [
        RouteTable::default(),
        RouteTable::default().with_edge_routes(|r| !r.scope.gateway()),
    ] {
        for method in [Method::GET, Method::POST] {
            let route = table.match_edge(&method, PATH).unwrap();
            assert_eq!((route.path, route.target), (PATH, Target::RustAuth));
        }
    }
}
