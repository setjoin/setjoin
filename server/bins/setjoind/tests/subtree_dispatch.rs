//! The wildcard subtree rows (`/chat/`, `/drive/`, `/meet`, `/meet/`) belong to the
//! catch-all alone, and F15/F16 registrations remain local (#472).
use crate::common;

use hyper::{Request, Response};
use setjoin_http_adapters::{Body, BoxFuture, Intercept, RequestContext, TrustedProxies};
use setjoind::{Config, Gateway, RouteTable};

/// A loosely matching concrete adapter: claims every request.
struct Loose;

impl Intercept for Loose {
    fn matches(&self, _req: &Request<Body>) -> bool {
        true
    }
    fn handle(&self, _req: Request<Body>, _ctx: RequestContext) -> BoxFuture<Response<Body>> {
        Box::pin(async { Response::new(common::full("rust")) })
    }
}

async fn boot(routes: RouteTable) -> std::net::SocketAddr {
    let upstream =
        common::fake_upstream(|_| async { panic!("unhandled routes must stay local") }).await;
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("").unwrap(),
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        routes,
    )
    .unwrap()
    .with_rust_auth_upstream(format!("http://{upstream}").parse().unwrap())
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(gateway.serve(listener));
    address
}

#[tokio::test]
async fn bare_spa_subtree_paths_never_reach_a_loosely_matching_adapter() {
    let address = boot(RouteTable::default().with(Loose)).await;
    for (method, path) in [
        ("GET", "/chat/x"),
        ("GET", "/drive/x"),
        ("GET", "/meet/x"),
        ("PUT", "/meet"),
        // Go mounts the subtree handlers under /api; the rows are still catch-all only.
        ("GET", "/api/chat/x"),
        ("GET", "/api/drive/x"),
        ("PUT", "/api/meet"),
    ] {
        let response = common::send(
            address,
            Request::builder()
                .method(method)
                .uri(path)
                .body(common::full(""))
                .unwrap(),
        )
        .await;
        assert_eq!(
            response.status().as_u16(),
            404,
            "{method} {path} reached the adapter"
        );
        assert_eq!(
            common::body_bytes(response).await,
            "404 page not found\n",
            "{method} {path} reached the adapter"
        );
    }
}

#[tokio::test]
async fn concrete_rows_beside_a_subtree_row_keep_their_adapter() {
    // `GET /api/meet` is the concrete F13 row (not the `/meet` subtree row) and stays native.
    let address = boot(RouteTable::default().with(Loose)).await;
    let response = common::send(
        address,
        Request::get("/api/meet").body(common::full("")).unwrap(),
    )
    .await;
    assert_eq!(common::body_bytes(response).await, "rust");
}

#[tokio::test]
async fn unhandled_office_and_blob_routes_preserve_family_and_fail_locally() {
    for family in [15, 16, 22] {
        let rows = setjoin_edge_contract::routes::edge_routes()
            .filter(|r| r.family == family && r.scope.gateway())
            .collect::<Vec<_>>();
        assert!(!rows.is_empty());
        assert!(rows
            .iter()
            .all(|r| r.target == setjoin_edge_contract::routes::Target::LocalRust));
    }
    let address = boot(RouteTable::default()).await;
    for path in [
        "/api/blobs/abc",
        "/api/recovery/incidents",
        "/api/office/wopi/files/1",
        "/api/admin/office",
    ] {
        let response =
            common::send(address, Request::get(path).body(common::full("")).unwrap()).await;
        assert_eq!(response.status().as_u16(), 404, "{path}");
        assert_eq!(
            common::body_bytes(response).await,
            "404 page not found\n",
            "{path}"
        );
    }
    let metrics = common::send(
        address,
        Request::get("/_gateway/metrics")
            .body(common::full(""))
            .unwrap(),
    )
    .await;
    let text = String::from_utf8(common::body_bytes(metrics).await.to_vec()).unwrap();
    assert!(setjoin_conformance::active_metrics(&text), "{text}");
}

/// Exercise the normal constructor and HTTP listener without a custom route inventory.
#[tokio::test]
async fn native_owners_keep_methods_and_special_paths_in_order() {
    let auth = common::fake_upstream(|req| async move {
        Response::new(common::full(format!("{} {}", req.method(), req.uri())))
    })
    .await;
    let routes = RouteTable::default()
        .with(Loose)
        .with_catchall(setjoin_http_adapters::catchall::CatchallRoute::new());
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("").unwrap(),
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        routes,
    )
    .unwrap()
    .with_rust_auth_upstream(format!("http://{auth}").parse().unwrap())
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(gateway.serve(listener));
    for (method, path, status, location, body) in [
        (
            "POST",
            "/auth/oidc/op/complete?id=1",
            200,
            "",
            "POST /auth/oidc/op/complete?id=1",
        ),
        (
            "GET",
            "/api/chat/channels/7/changes?since=1",
            200,
            "",
            "rust",
        ),
        ("HEAD", "/api/chat/channels/7/changes", 200, "", ""),
        (
            "GET",
            "/a%70i/chat/channels/7/changes",
            404,
            "",
            "404 page not found\n",
        ),
        ("GET", "/healthz", 200, "", "ok\n"),
        ("HEAD", "/healthz", 200, "", ""),
        ("POST", "/healthz", 405, "", "method not allowed\n"),
        ("GET", "/_gateway/healthz", 200, "", "ok\n"),
        ("HEAD", "/_gateway/healthz", 200, "", ""),
        ("POST", "/_gateway/healthz", 405, "", "method not allowed\n"),
        ("GET", "/_gateway/metrics", 200, "", ""),
        ("HEAD", "/_gateway/metrics", 200, "", ""),
        ("POST", "/_gateway/metrics", 405, "", "method not allowed\n"),
        (
            "DELETE",
            "/_gateway/metrics",
            405,
            "",
            "method not allowed\n",
        ),
        ("GET", "/metrics", 200, "", "rust"),
        ("HEAD", "/metrics", 200, "", ""),
        ("POST", "/metrics", 405, "", "method not allowed\n"),
        ("DELETE", "/metrics", 405, "", "method not allowed\n"),
        (
            "PUT",
            "/_internal/search/candidates",
            404,
            "",
            "{\"error\":\"not found\"}",
        ),
        (
            "GET",
            "/_internal/search/health",
            404,
            "",
            "{\"error\":\"not found\"}",
        ),
        ("HEAD", "/api?x=1", 307, "/api/?x=1", ""),
        ("POST", "/admin/roles?x=1", 308, "/api/admin/roles?x=1", ""),
    ] {
        let response = common::send(
            address,
            Request::builder()
                .method(method)
                .uri(path)
                .body(common::full(""))
                .unwrap(),
        )
        .await;
        assert_eq!(response.status().as_u16(), status, "{method} {path}");
        assert_eq!(
            response
                .headers()
                .get("location")
                .map(|v| v.to_str().unwrap())
                .unwrap_or(""),
            location,
            "{method} {path}"
        );
        if status == 405
            && (path == "/healthz"
                || path == "/_gateway/healthz"
                || path == "/_gateway/metrics"
                || path == "/metrics")
        {
            assert_eq!(
                response
                    .headers()
                    .get("allow")
                    .and_then(|v| v.to_str().ok()),
                Some("GET, HEAD"),
                "{method} {path} allow header"
            );
        }
        if !(path == "/_gateway/metrics" && method == "GET" && status == 200) {
            assert_eq!(common::body_bytes(response).await, body, "{method} {path}");
        }
    }
}

#[tokio::test]
async fn listener_ownership_precedes_generic_adapters_and_method_errors() {
    let auth = common::fake_upstream(|req| async move {
        Response::new(common::full(format!("auth {}", req.uri())))
    })
    .await;
    for direct in [false, true] {
        let mut routes = RouteTable::default().with(Loose);
        if !direct {
            routes = routes.with_catchall(setjoin_http_adapters::catchall::CatchallRoute::new());
        }
        let mut gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("").unwrap(),
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            routes,
        )
        .unwrap()
        .with_rust_auth_upstream(format!("http://{auth}").parse().unwrap())
        .unwrap();
        if direct {
            gateway = gateway.with_auth_routes();
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(gateway.serve(listener));
        let cases: &[_] = if direct {
            &[
                ("POST", "/admin/reload", 200, None, "auth /admin/reload"),
                ("GET", "/health", 200, None, "auth /health"),
                ("GET", "/terms/pending", 200, None, "auth /terms/pending"),
                (
                    "GET",
                    "/api/terms/pending",
                    404,
                    None,
                    "404 page not found\n",
                ),
                (
                    "OPTIONS",
                    "/api/admin/rules/42",
                    404,
                    None,
                    "404 page not found\n",
                ),
            ]
        } else {
            &[
                ("POST", "/api/admin/reload", 200, None, "rust"),
                ("GET", "/health", 200, None, "rust"),
                (
                    "GET",
                    "/api/terms/pending?k=%2F",
                    200,
                    None,
                    "auth /terms/pending?k=%2F",
                ),
                (
                    "GET",
                    "/a%70i/terms/pending",
                    404,
                    None,
                    "404 page not found\n",
                ),
                (
                    "OPTIONS",
                    "/api/admin/rules/42",
                    405,
                    Some("DELETE, GET, HEAD, PATCH, PUT"),
                    "Method Not Allowed\n",
                ),
                (
                    "GET",
                    "/api/chat%2Fchannels/7/changes",
                    404,
                    None,
                    "404 page not found\n",
                ),
                (
                    "GET",
                    "/api/chat/channels/%EF%BF%BD/changes",
                    200,
                    None,
                    "rust",
                ),
            ]
        };
        // Reject malformed UTF-8 before either listener can dispatch it
        // as the literal replacement character in the valid case above.
        let invalid = common::send(
            address,
            Request::get("/api/chat/channels/%FF/changes")
                .header("x-request-id", "bad-path")
                .body(common::full(""))
                .unwrap(),
        )
        .await;
        assert_eq!(invalid.status(), 400);
        assert!(!invalid.headers().contains_key("allow"));
        assert_eq!(
            invalid.headers()["content-type"],
            "application/problem+json"
        );
        assert_eq!(invalid.headers()["x-request-id"], "bad-path");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&common::body_bytes(invalid).await)
                .unwrap(),
            setjoin_conformance::check::problem(400, "", "invalid URL encoding")
        );
        for &(method, path, status, allow, body) in cases {
            let response = common::send(
                address,
                Request::builder()
                    .method(method)
                    .uri(path)
                    .body(common::full(""))
                    .unwrap(),
            )
            .await;
            let case = format!("{method} {path} direct={direct}");
            assert_eq!(response.status().as_u16(), status, "{case}");
            assert_eq!(
                response.headers().get("allow").map(|v| v.to_str().unwrap()),
                allow,
                "{case}"
            );
            assert_eq!(common::body_bytes(response).await, body, "{case}");
        }
        server.abort();
        let _ = server.await;
    }
}

#[tokio::test]
async fn real_surface_metrics_head_and_method_errors_enforce_auth() {
    let exec = common::patient_exec("postgres://setjoin_app@127.0.0.1:1/unused", 1).unwrap();
    let mut cfg = setjoin_http_adapters::surface::SurfaceConfig::from_env();
    cfg.metrics = setjoin_static::metrics::MetricsAuth::from_values("secret-metrics-token", "");
    let surface = setjoin_http_adapters::surface::SurfaceRoute {
        tx_factory: common::tx_factory_with(&exec, &None::<setjoin_pg::WorkerPool>),
        discovery: None,
        fallback: None,
        exec,
        worker: None,
        keys: std::sync::Arc::new(common::recovery_keys()),
        issuer: "mailserver".into(),
        config: std::sync::Arc::new(cfg),
        health: std::sync::Arc::new(setjoin_static::health::HealthGate::new(false)),
    };
    let address = boot(RouteTable::default().with(surface)).await;

    let denied_head = common::send(
        address,
        Request::builder()
            .method("HEAD")
            .uri("/metrics")
            .body(common::full(""))
            .unwrap(),
    )
    .await;
    assert_eq!(denied_head.status().as_u16(), 401);
    assert!(common::body_bytes(denied_head).await.is_empty());

    let authed_head = common::send(
        address,
        Request::builder()
            .method("HEAD")
            .uri("/metrics")
            .header("authorization", "Bearer secret-metrics-token")
            .body(common::full(""))
            .unwrap(),
    )
    .await;
    assert_eq!(authed_head.status().as_u16(), 200);
    assert!(common::body_bytes(authed_head).await.is_empty());

    let authed_get = common::send(
        address,
        Request::builder()
            .method("GET")
            .uri("/metrics")
            .header("authorization", "Bearer secret-metrics-token")
            .body(common::full(""))
            .unwrap(),
    )
    .await;
    assert_eq!(authed_get.status().as_u16(), 200);
    let get_body = String::from_utf8(common::body_bytes(authed_get).await.to_vec()).unwrap();
    assert!(get_body.contains("gateway_requests_total"), "{get_body}");

    let rejected_post = common::send(
        address,
        Request::builder()
            .method("POST")
            .uri("/metrics")
            .body(common::full(""))
            .unwrap(),
    )
    .await;
    assert_eq!(rejected_post.status().as_u16(), 405);
    assert_eq!(
        rejected_post
            .headers()
            .get("allow")
            .and_then(|v| v.to_str().ok()),
        Some("GET, HEAD")
    );
    assert_eq!(
        common::body_bytes(rejected_post).await,
        "method not allowed\n"
    );
}

#[tokio::test]
async fn metrics_methods_precede_narrowed_adapter_selection() {
    for (routes, get_status, get_body) in [
        (RouteTable::default(), 200, "rust"),
        (
            RouteTable::default().with_edge_routes(|route| route.path == "/health"),
            404,
            "404 page not found\n",
        ),
    ] {
        let address = boot(routes.with(Loose)).await;
        for method in ["GET", "HEAD", "POST", "get", "head", "REPORT"] {
            let response = common::send(
                address,
                Request::builder()
                    .method(method)
                    .uri("/metrics?format=text")
                    .body(common::full(""))
                    .unwrap(),
            )
            .await;
            let headers = response.headers();
            let body = if matches!(method, "GET" | "HEAD") {
                assert_eq!(response.status().as_u16(), get_status, "{method}");
                assert!(!headers.contains_key("allow"));
                if method == "HEAD" {
                    ""
                } else {
                    get_body
                }
            } else {
                assert_eq!(response.status().as_u16(), 405, "{method}");
                assert_eq!(headers.get_all("allow").iter().count(), 1);
                assert_eq!(headers["allow"], "GET, HEAD");
                assert_eq!(headers["content-type"], "text/plain; charset=utf-8");
                "method not allowed\n"
            };
            assert_eq!(common::body_bytes(response).await, body, "{method}");
        }
    }
}
