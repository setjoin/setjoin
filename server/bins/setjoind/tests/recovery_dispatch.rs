//! The root mux mounts recovery JSON routes under /api and preserves bare SPA paths.
use crate::common;

use hyper::{Request, Response};
use setjoin_http_adapters::{Body, BoxFuture, Intercept, RequestContext, TrustedProxies};
use setjoind::{Config, Gateway, RouteTable};

struct Local;

impl Intercept for Local {
    fn matches(&self, _req: &Request<Body>) -> bool {
        true
    }

    fn handle(&self, _req: Request<Body>, _ctx: RequestContext) -> BoxFuture<Response<Body>> {
        Box::pin(async { Response::new(common::full("rust")) })
    }
}

#[tokio::test]
async fn recovery_api_mount_does_not_transfer_the_bare_spa_path() {
    let upstream = common::fake_upstream(|_| async { panic!("recovery must remain local") }).await;
    common::assert_native_route(16, "GET", "/recovery/incidents");
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("").unwrap(),
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        RouteTable::default().with(Local),
    )
    .unwrap()
    .with_rust_auth_upstream(format!("http://{upstream}").parse().unwrap())
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(gateway.serve(listener));
    for (path, status, expected) in [
        ("/recovery/incidents", 404, "404 page not found\n"),
        ("/api/recovery/incidents", 200, "rust"),
    ] {
        let response =
            common::send(address, Request::get(path).body(common::full("")).unwrap()).await;
        assert_eq!(response.status().as_u16(), status, "{path}");
        assert_eq!(common::body_bytes(response).await, expected, "{path}");
    }
    task.abort();

    assert!(
        !setjoin_edge_contract::routes::edge_routes()
            .any(|r| r.scope.gateway() && r.method == "GET" && r.path == "/api/recovery/incidents"),
        "literal aliases cannot replace the API mount"
    );
}

#[tokio::test]
async fn blob_download_api_mount_preserves_the_bare_spa_path() {
    let upstream = common::fake_upstream(|_| async { panic!("recovery must remain local") }).await;
    common::assert_native_route(16, "GET", "/blobs/{sha256}");
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("").unwrap(),
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        RouteTable::default().with(Local),
    )
    .unwrap()
    .with_rust_auth_upstream(format!("http://{upstream}").parse().unwrap())
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(gateway.serve(listener));
    for (path, status, expected) in [
        ("/blobs/abc", 404, "404 page not found\n"),
        ("/api/blobs/abc", 200, "rust"),
    ] {
        let response =
            common::send(address, Request::get(path).body(common::full("")).unwrap()).await;
        assert_eq!(response.status().as_u16(), status, "{path}");
        assert_eq!(common::body_bytes(response).await, expected, "{path}");
    }
    task.abort();
}
