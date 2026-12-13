//! The public listener must decide before either split auth transport is used.
use crate::common::{body_bytes, edge, fake_upstream, full, send};
use hyper::{Request, Response, StatusCode};
use setjoin_authz::auth_authority::RemoteAuthAuthority;
use setjoin_http_adapters::{catchall::CatchallRoute, TrustedProxies};
use setjoind::{Config, Gateway, RouteTable};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

#[tokio::test]
async fn public_listener_keeps_private_auth_routes_off_both_transports() {
    for remote_authority in [true, false] {
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = calls.clone();
        let auth = fake_upstream(move |req| {
            seen.fetch_add(1, Ordering::Relaxed);
            async move { Response::new(full(req.uri().to_string())) }
        })
        .await;
        let base = format!("http://{auth}");
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("").unwrap(),
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: Some(edge(600)),
            },
            RouteTable::default().with_catchall(CatchallRoute::new()),
        )
        .unwrap();
        let gateway = if remote_authority {
            let authority = RemoteAuthAuthority::new(&base, None, "test-internal", None).unwrap();
            gateway.with_auth_authority(Arc::new(authority))
        } else {
            gateway
                .with_rust_auth_upstream(base.parse().unwrap())
                .unwrap()
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(gateway.serve(listener));
        let post = |path: &'static str| {
            send(
                addr,
                Request::post(path)
                    .header("authorization", "Bearer test-internal")
                    .header("sec-fetch-site", "same-origin")
                    .body(full("{}"))
                    .unwrap(),
            )
        };
        for path in [
            "/auth/scim/disable?x=1",
            "/auth/agent/token",
            "/api/auth/agent/token",
            "/%61uth//scim/%64isable/",
            "/auth/agent%2ftoken?x=1",
            "/AUTH/AGENT/token/",
            "/api/auth/agent/./token",
            "/auth/oidc/%2e%2e/agent/token",
            "//admin/%72eload/",
            "/admin/%72eload?x=1",
        ] {
            let response = post(path).await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
            assert!(!response.headers().contains_key("location"), "{path}");
            body_bytes(response).await;
        }
        for path in ["/auth/oidc/%", "/auth/oidc/%ff"] {
            let response = post(path).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
            assert!(!response.headers().contains_key("location"), "{path}");
            assert_eq!(
                response.headers()["content-type"],
                "application/problem+json"
            );
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body_bytes(response).await).unwrap(),
                setjoin_conformance::check::problem(400, "", "invalid URL encoding")
            );
        }
        let alias = post("/admin/reload?x=1").await;
        assert_eq!(alias.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(alias.headers()["location"], "/api/admin/reload?x=1");
        body_bytes(alias).await;
        assert_eq!(calls.load(Ordering::Relaxed), 0);

        let login = post("/auth/login?next=/auth/agent/token").await;
        assert_eq!(login.status(), StatusCode::OK);
        assert_eq!(
            body_bytes(login).await,
            "/auth/login?next=/auth/agent/token"
        );
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        task.abort();
        let _ = task.await;
    }
}
