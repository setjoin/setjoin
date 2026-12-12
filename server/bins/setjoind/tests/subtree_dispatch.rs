//! The wildcard subtree rows (`/chat/`, `/drive/`, `/meet`, `/meet/`) belong to the
//! catch-all alone, and a rolled-back F15/F16 request is counted under its owning family (#472).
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

async fn boot(inventory: &serde_json::Value, routes: RouteTable) -> std::net::SocketAddr {
    let upstream =
        common::fake_upstream(|_| async { panic!("legacy Go upstream must never be reached") })
            .await;
    let gateway = Gateway::new(
        Config {
            upstream: Some(format!("http://{upstream}").parse().unwrap()),
            trusted_proxies: TrustedProxies::parse("").unwrap(),
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        routes,
    )
    .unwrap()
    .with_inventory(&inventory.to_string())
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(gateway.serve(listener));
    address
}

fn bundled() -> serde_json::Value {
    serde_json::from_str(include_str!("../route-inventory.json")).unwrap()
}

#[tokio::test]
async fn bare_spa_subtree_paths_never_reach_a_loosely_matching_adapter() {
    let address = boot(&bundled(), RouteTable::proxy_all().with(Loose)).await;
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
    let address = boot(&bundled(), RouteTable::proxy_all().with(Loose)).await;
    let response = common::send(
        address,
        Request::get("/api/meet").body(common::full("")).unwrap(),
    )
    .await;
    assert_eq!(common::body_bytes(response).await, "rust");
}

#[tokio::test]
async fn rolled_back_f15_f16_requests_count_under_their_owning_family() {
    let mut inventory = bundled();
    for row in inventory["routes"].as_array_mut().unwrap() {
        if row["family"] == "F16" || row["family"] == "F15" {
            row["state"] = "OFF".into();
            row["upstream"] = "go-mail".into();
        }
    }
    let rejected = Gateway::new(
        Config {
            upstream: None,
            trusted_proxies: TrustedProxies::parse("").unwrap(),
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        RouteTable::proxy_all(),
    )
    .unwrap()
    .with_inventory(&inventory.to_string());
    assert!(
        rejected.is_err(),
        "OFF/go-mail F15/F16 inventory must be rejected"
    );

    let address = boot(&bundled(), RouteTable::proxy_all()).await;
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
    assert!(
        text.contains("setjoin_gateway_proxied_to_go_total 0\n"),
        "{text}"
    );
    assert!(text.contains("family=\"F22\"} 0\n"), "{text}");
    assert!(
        text.contains("family=\"F16\"} 0\n") && text.contains("family=\"F15\"} 0\n"),
        "{text}"
    );
}

/// Exercise the normal constructor and HTTP listener without a custom route inventory.
#[tokio::test]
async fn native_owners_keep_methods_and_special_paths_in_order() {
    let auth = common::fake_upstream(|req| async move {
        Response::new(common::full(format!("{} {}", req.method(), req.uri())))
    })
    .await;
    let routes = RouteTable::proxy_all()
        .with(Loose)
        .with_catchall(setjoin_http_adapters::catchall::CatchallRoute::new());
    let gateway = Gateway::new(
        Config {
            upstream: None,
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
        ("POST", "/_gateway/healthz", 405, "", "method not allowed\n"),
        ("HEAD", "/_gateway/metrics", 200, "", ""),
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
        assert_eq!(common::body_bytes(response).await, body, "{method} {path}");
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
                upstream: None,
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
            let mut records = bundled();
            records["routes"]
                .as_array_mut()
                .unwrap()
                .retain(|r| r["listener"] == "auth");
            gateway = gateway.with_inventory(&records.to_string()).unwrap();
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
                ("GET", "/api/chat/channels/%FF/changes", 200, None, "rust"),
            ]
        };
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
