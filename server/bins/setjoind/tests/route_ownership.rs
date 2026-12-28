//! Public routing tests use the same resolver and compiled registrations as the host.
#![forbid(unsafe_code)]
use hyper::Method;
use setjoin_edge_contract::routes::{edge_routes, App, Mount, Scope, Target};
use setjoind::RouteTable;
use std::collections::BTreeSet;

#[tokio::test]
async fn exchange_protocols_live_access() -> Result<(), setjoin_conformance::harness::BoxError> {
    use crate::common;
    use futures_util::FutureExt;
    use hyper::{Request, StatusCode};
    use serde_json::{json, Value};
    use setjoin_authz::policy_gate::PolicyGate;
    use setjoin_conformance::{fixture, harness::Db};
    use setjoin_http_adapters::{
        exchange_protocol_router::ProtocolSurfaceFlags, http_gate::PolicyGateHttpAdapter, proxy,
        TrustedProxies,
    };
    use setjoind::{Config, Gateway};
    use std::sync::Arc;

    let Some(db) = Db::for_case("exchange-protocols-admin") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let app = common::patient_exec(db.app_dsn(), 3)?;
    let worker = common::patient_worker(db.worker_dsn(), 2)?;
    let gate = Arc::new(
        PolicyGate::from_tx_factory(
            common::tx_factory(&app, Some(&worker)),
            Arc::new(common::recovery_keys()),
            "mailserver",
        )
        .with_denylist(common::loaded_denylist(&db).await?),
    );
    gate.engine().initialize().await;
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: Some(common::edge(100)),
        },
        RouteTable::default().with_policy_gate(PolicyGateHttpAdapter::new(gate)),
    )?
    .with_exchange_protocols(ProtocolSurfaceFlags {
        ews: true,
        ..Default::default()
    });
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    let account = fixture::account(&owner, "exchange-report").await?;
    let mut role_id = None;
    let mut foreign_domain = None;
    let (stop, shutdown) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(gateway.serve_until(listener, async {
        let _ = shutdown.await;
    }));
    let result = std::panic::AssertUnwindSafe(async {
        let anchor = owner.query_one(
            "INSERT INTO oauth_tokens(user_id, token_hash, token_type, issued_at, expires_at, family_id)
             VALUES ($1, sha256(uuid_send(gen_random_uuid())), 'refresh', now() - interval '30 seconds',
                     now() + interval '1 hour', gen_random_uuid())
             RETURNING family_id::text, floor(extract(epoch FROM issued_at))::bigint - 1,
                       left(encode(sha256(token_hash), 'hex'), 32),
                       (SELECT email FROM users WHERE id = $1)",
            &[&account.user],
        ).await?;
        let family: String = anchor.get(0);
        // The DB clock crossed a second after the issuer sampled iat.
        let iat: i64 = anchor.get(1);
        let issued: String = anchor.get(2);
        let email: String = anchor.get(3);
        let read = |email: &str, jti: &str| {
            let token = common::recovery_token_with(account.user, json!({
                "email": email, "admin": true, "perms": ["mail.security"], "fam": family,
                "iat": iat, "jti": jti
            }));
            common::send(address, Request::get("/api/admin/exchange-protocols")
                .header("authorization", format!("Bearer {token}"))
                .body(common::full("")).unwrap())
        };
        assert_eq!(read(&email, &issued).await.status(), StatusCode::FORBIDDEN);
        let role = owner.query_one(
            "INSERT INTO admin_role_groups(name, permissions)
             VALUES ('exchange-report-' || gen_random_uuid()::text, ARRAY['mail.security'])
             RETURNING id", &[],
        ).await?.get::<_, i64>(0);
        role_id = Some(role);
        let foreign = owner.query_one(
            "INSERT INTO domains(name, is_local)
             VALUES (gen_random_uuid()::text || '.example.org', TRUE) RETURNING id, name", &[],
        ).await?;
        let domain: i64 = foreign.get(0);
        foreign_domain = Some(domain);
        let foreign_email = format!("admin@{}", foreign.get::<_, String>(1));
        owner.execute(
            "INSERT INTO admin_role_assignments(user_id, role_group_id, granted_by, domain_override)
             VALUES ($1, $2, $1, $3)",
            &[&account.user, &role, &domain],
        ).await?;
        assert_eq!(read(&email, &issued).await.status(), StatusCode::FORBIDDEN);
        owner.execute(
            "UPDATE admin_role_assignments SET domain_override = NULL
              WHERE user_id = $1 AND role_group_id = $2",
            &[&account.user, &role],
        ).await?;
        let response = read(&email, &issued).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["content-type"], "application/json");
        assert_eq!(response.headers()["cache-control"], "no-store");
        let body: Value = serde_json::from_slice(&common::body_bytes(response).await)?;
        assert_eq!(body, json!({"surfaces": [
            {"id":"autodiscover","enabled":false,"health":"disabled"},
            {"id":"ews","enabled":true,"health":"unknown"},
            {"id":"activesync","enabled":false,"health":"disabled"},
            {"id":"mapi-http","enabled":false,"health":"disabled"},
            {"id":"oab-v4","enabled":false,"health":"disabled"},
            {"id":"drive-git","enabled":false,"health":"disabled"}
        ]}));
        assert_eq!(read(&foreign_email, &issued).await.status(), StatusCode::FORBIDDEN);
        for (permission, expected) in [
            ("queue.read", StatusCode::FORBIDDEN),
            ("domains.read", StatusCode::FORBIDDEN),
            ("mail.pipeline", StatusCode::FORBIDDEN),
            ("reports.read", StatusCode::OK),
        ] {
            assert_eq!(owner.execute(
                "UPDATE admin_role_groups SET permissions = ARRAY[$2::text] WHERE id = $1",
                &[&role, &permission],
            ).await?, 1);
            assert_eq!(read(&email, &issued).await.status(), expected, "{permission}");
        }
        // Both generations have identical JWT and SQL timestamps.
        let rotated = owner.query_one(
            "WITH old AS (
                 UPDATE oauth_tokens SET rotated_at = now() WHERE user_id = $1
                   AND family_id = $2::text::uuid RETURNING user_id, family_id, token_hash, issued_at
             ) INSERT INTO oauth_tokens(user_id, token_hash, token_type, expires_at, family_id, previous_token_hash, issued_at)
               SELECT user_id, sha256(uuid_send(gen_random_uuid())), 'refresh', now() + interval '1 hour',
                      family_id, token_hash, issued_at FROM old
               RETURNING left(encode(sha256(token_hash), 'hex'), 32)",
            &[&account.user, &family],
        ).await?.get::<_, String>(0);
        assert_eq!(read(&email, &issued).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(read(&email, &rotated).await.status(), StatusCode::OK);
        assert_eq!(owner.execute(
            "UPDATE oauth_tokens SET revoked_at = now()
              WHERE user_id = $1 AND family_id = $2::text::uuid AND rotated_at IS NULL",
            &[&account.user, &family],
        ).await?, 1);
        assert_eq!(read(&email, &rotated).await.status(), StatusCode::FORBIDDEN);
        Ok::<_, setjoin_conformance::harness::BoxError>(())
    }).catch_unwind().await;
    let _ = stop.send(());
    let stopped = server.await;
    if let Some(role) = role_id {
        owner
            .execute("DELETE FROM admin_role_groups WHERE id = $1", &[&role])
            .await?;
    }
    if let Some(domain) = foreign_domain {
        owner
            .execute("DELETE FROM domains WHERE id = $1", &[&domain])
            .await?;
    }
    fixture::remove(&owner, &account).await?;
    stopped?;
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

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
        (5, Endpoint, LocalRust, 1),
        (6, Outer, LocalRust, 57),
        (7, Outer, LocalRust, 35),
        (7, Endpoint, LocalRust, 1),
        (8, Outer, LocalRust, 92),
        (8, Outer, RustAuth, 2),
        (8, Endpoint, LocalRust, 5),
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
        (14, Endpoint, LocalRust, 1),
        (14, Scope::App(Drive), LocalRust, 1),
        (14, Nested(Drive), LocalRust, 69),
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
fn optional_services_have_exact_api_owners_and_budgets() {
    use setjoin_edge_contract::routes::{registrations, EdgeRoute, Middleware, RouteLimit};
    let gateway = RouteTable::default();
    let auth = RouteTable::default().with_edge_routes(|r| !r.scope.gateway());
    let mut expected = BTreeSet::from([
        (14, "POST", "/pdfset/{space}/{node}/{version}"),
        (8, "GET", "/admin/domains/{domain}/sidecars"),
        (8, "GET", "/admin/domains/{domain}/sidecars/{app}"),
        (8, "PUT", "/admin/domains/{domain}/sidecars/{app}"),
        (5, "POST", "/admin/mailboxes/{id}/pst-import/{job}"),
    ]);
    for (group, method, path) in registrations().filter(|(_, _, path)| {
        path.contains("/pdfset") || path.contains("/sidecars") || path.contains("/pst-import")
    }) {
        assert!(
            expected.remove(&(group.family, method, path)),
            "{method} {path}"
        );
        assert_eq!(
            (group.mount, group.scope, group.target),
            (Mount::Api, Scope::Endpoint, Target::LocalRust)
        );
        assert_eq!(
            group.middleware,
            Some(Middleware {
                session: true,
                limiter: (group.family != 14).then_some(RouteLimit::Admin)
            })
        );
        let public = format!("/api{path}");
        assert!(setjoin_edge_contract::CONTRACTED_OPERATIONS.contains(&(method, public.as_str())));
        let verb = Method::from_bytes(method.as_bytes()).unwrap();
        let concrete = path
            .split('/')
            .map(|part| if part.starts_with('{') { "7" } else { part })
            .collect::<Vec<_>>()
            .join("/");
        let uri = format!("/api{concrete}");
        assert_eq!(
            gateway.match_edge(&verb, &uri),
            Some(EdgeRoute {
                family: group.family,
                method,
                path,
                scope: Scope::Endpoint,
                mount: Mount::Api,
                target: Target::LocalRust,
            })
        );
        assert!(gateway
            .match_edge(&verb, &concrete)
            .is_none_or(|r| r.scope == Scope::Root));
        assert!(auth.match_edge(&verb, &uri).is_none());
        assert!(auth.match_edge(&verb, &concrete).is_none());
    }
    assert!(expected.is_empty(), "missing registrations {expected:?}");
}

#[test]
fn mailbox_console_is_mounted_under_admin() {
    let console = edge_routes()
        .filter(|r| r.path.starts_with("/admin/mailbox"))
        .collect::<Vec<_>>();
    assert_eq!(console.len(), 20);
    for r in console {
        let scope = if (r.method, r.path) == ("POST", "/admin/mailboxes/{id}/pst-import/{job}") {
            Scope::Endpoint
        } else {
            Scope::Outer
        };
        assert_eq!(
            (r.mount, r.family, r.scope, r.target),
            (Mount::Api, 5, scope, Target::LocalRust),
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
