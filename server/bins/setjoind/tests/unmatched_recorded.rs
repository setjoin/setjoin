//! Unmatched authentication paths use the root redirect, webmail or plain 404.
//! Test admission, budgets and local dispatch with counted loopback peers.
use crate::common;
use common::mux_oracle::{
    run, MuxCase,
    Outcome::{Missing, Page, Redirect},
    Website,
};
use common::BoxError;
use futures_util::FutureExt;
use hyper::{Method, Request, Response};
use setjoin_admin_adapters::auth_admin::AuthAdminRoute;
use setjoin_http_adapters::catchall::CatchallRoute;
use setjoin_http_adapters::jmap::limit::{EdgeLimit, Limiter};
use setjoin_http_adapters::{Body, BoxFuture, Intercept, RequestContext, TrustedProxies};
use setjoind::{Config, Gateway, RouteTable};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

fn table(exec: setjoin_pg::AppPool, website: Website) -> RouteTable {
    let keys = Arc::new(common::recovery_keys());
    let mut catchall =
        CatchallRoute::new().with_auth(exec.clone(), keys.clone(), "mailserver".into());
    catchall.website = website;
    // #365 claims `* /auth/admin/` (including bare `/auth/admin`) as `Target::LocalRust`.
    RouteTable::default()
        .with(AuthAdminRoute::new(exec, keys, "mailserver".into()))
        .with_catchall(catchall)
}

macro_rules! case {
    ($name:ident, $method:literal, $uri:literal, $bearer:literal, $website:literal, $outcome:expr) => {
        #[tokio::test]
        async fn $name() -> Result<(), BoxError> {
            let case = MuxCase {
                name: stringify!($name),
                method: $method,
                uri: $uri,
                bearer: $bearer,
                website: $website,
                expected: $outcome,
            };
            run(&case, &table).await
        }
    };
}

case!(
    auth_unknown_get,
    "GET",
    "/auth/unknown",
    false,
    false,
    Missing
);
case!(
    auth_unknown_head,
    "HEAD",
    "/auth/unknown",
    false,
    false,
    Missing
);
case!(
    auth_unknown_post,
    "POST",
    "/auth/unknown",
    false,
    false,
    Missing
);
case!(
    auth_unknown_delete,
    "DELETE",
    "/auth/unknown/deeper?x=1",
    false,
    false,
    Missing
);
case!(
    auth_escaped_login,
    "POST",
    "/auth/login%2Fx",
    false,
    false,
    Missing
);
case!(
    auth_escaped_prefix,
    "GET",
    "/auth%2Flogin",
    false,
    false,
    Missing
);
case!(
    auth_escaped_root_segment,
    "GET",
    "/%61uth/totp",
    false,
    false,
    Redirect("/auth/totp/")
);
case!(
    auth_wrong_method,
    "GET",
    "/auth/login",
    false,
    false,
    Missing
);
case!(
    auth_wrong_method_bearer,
    "GET",
    "/auth/login",
    true,
    false,
    Missing
);
case!(
    auth_slash_redirect,
    "GET",
    "/auth/totp?x=1",
    false,
    false,
    Redirect("/auth/totp/?x=1")
);
case!(
    auth_slash_redirect_post,
    "POST",
    "/auth/totp",
    false,
    false,
    Redirect("/auth/totp/")
);
case!(
    auth_slash_redirect_head,
    "HEAD",
    "/auth/webauthn",
    false,
    false,
    Redirect("/auth/webauthn/")
);
case!(
    auth_slash_redirect_decoded,
    "GET",
    "/auth/%74otp",
    false,
    false,
    Redirect("/auth/totp/")
);
case!(
    auth_slash_redirect_query_slashes,
    "GET",
    "/auth/totp?//evil.example",
    false,
    false,
    Redirect("/auth/totp/?//evil.example")
);
case!(
    auth_escaped_slash_suffix,
    "GET",
    "/auth/totp%2F",
    false,
    false,
    Missing
);
case!(
    auth_admin_bare,
    "GET",
    "/auth/admin",
    false,
    false,
    Redirect("/auth/admin/")
);
case!(
    auth_dot_segments,
    "GET",
    "/auth/./unknown",
    false,
    false,
    Redirect("/auth/unknown")
);
case!(
    auth_unknown_get_website,
    "GET",
    "/auth/unknown",
    false,
    true,
    Page
);
case!(
    auth_unknown_get_website_bearer,
    "GET",
    "/auth/unknown",
    true,
    true,
    Page
);
case!(
    auth_unknown_post_website,
    "POST",
    "/auth/unknown",
    false,
    true,
    Missing
);
case!(
    auth_slash_redirect_website,
    "GET",
    "/auth/totp",
    false,
    true,
    Redirect("/auth/totp/")
);

fn counting(
    hits: Arc<AtomicUsize>,
    body: &'static str,
) -> impl Fn(
    hyper::Request<hyper::body::Incoming>,
) -> std::future::Ready<hyper::Response<common::TestBody>>
       + Send
       + Sync
       + 'static {
    move |_| {
        hits.fetch_add(1, Ordering::SeqCst);
        std::future::ready(hyper::Response::new(common::full(body)))
    }
}

async fn serve(gateway: Gateway) -> Result<SocketAddr, BoxError> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(gateway.serve(listener));
    Ok(addr)
}

fn config(edge: Option<EdgeLimit>) -> Result<Config, BoxError> {
    Ok(Config {
        trusted_proxies: TrustedProxies::parse("")?,
        upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
        edge_limit: edge,
    })
}

/// Local rows without an adapter must return 404 without contacting the listener.
#[tokio::test]
async fn adapter_less_local_rows_return_native_not_found() -> Result<(), BoxError> {
    let hits = Arc::new(AtomicUsize::new(0));
    let upstream = common::fake_upstream(counting(hits.clone(), "unexpected routing")).await;
    let gw = common::gateway(
        upstream,
        "",
        RouteTable::default().with_catchall(CatchallRoute::new()),
    )
    .await;
    for uri in ["/link-protect?token=x", "/rtc", "/rtc/rtc/validate"] {
        let response = common::send(
            gw,
            Request::get(uri)
                .header("host", "mail.test")
                .body(common::full(""))?,
        )
        .await;
        assert_eq!(response.status().as_u16(), 404, "{uri}");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn unmatched_auth_paths_never_reach_either_remote_endpoint() -> Result<(), BoxError> {
    let mail_hits = Arc::new(AtomicUsize::new(0));
    let auth_hits = Arc::new(AtomicUsize::new(0));
    let mail = common::fake_upstream(counting(mail_hits.clone(), "alternate")).await;
    let auth =
        common::fake_upstream(counting(auth_hits.clone(), "unexpected identity request")).await;
    for auth in [auth, mail] {
        let gateway = Gateway::new(
            config(None)?,
            RouteTable::default().with_catchall(CatchallRoute::new()),
        )?
        .with_rust_auth_upstream(format!("http://{auth}").parse()?)?;
        let addr = serve(gateway).await?;
        for (method, uri, status) in [
            ("GET", "/auth/unknown", 404),
            ("POST", "/auth/login%2Fx", 404),
            ("POST", "/auth/totp", 307),
            ("GET", "/auth/%74otp", 307),
        ] {
            let response = common::send(
                addr,
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("host", "mail.test")
                    .body(common::full(""))?,
            )
            .await;
            assert_eq!(response.status().as_u16(), status, "{method} {uri}");
        }
    }
    assert_eq!(mail_hits.load(Ordering::SeqCst), 0);
    assert_eq!(auth_hits.load(Ordering::SeqCst), 0);
    Ok(())
}

/// A slash redirect follows admission and must stay on the same origin.
#[tokio::test]
async fn the_slash_redirect_runs_after_csrf_budget_and_admission() -> Result<(), BoxError> {
    let db = setjoin_conformance::harness::Db::for_case("unmatched-gates")
        .ok_or("missing disposable database")?;
    let owner = db.connect().await?;
    let account = setjoin_conformance::fixture::account(&owner, "unmatched-gates").await?;
    let result = std::panic::AssertUnwindSafe(gates(&db, account.user))
        .catch_unwind()
        .await;
    setjoin_conformance::fixture::remove(&owner, &account).await?;
    match result {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

async fn gated(
    db: &setjoin_conformance::harness::Db,
    upstream: SocketAddr,
    limit: u64,
) -> Result<SocketAddr, BoxError> {
    let guest = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 2).map_err(|e| e.0)?;
    let gate = Arc::new(
        setjoin_authz::policy_gate::PolicyGate::new(
            guest,
            Arc::new(common::recovery_keys()),
            "mailserver",
        )
        .with_guest_allowlist(Arc::new(
            setjoin_http_adapters::http_gate::GatewayGuestAllowlist,
        )),
    );
    let routes = RouteTable::default()
        .with_policy_gate(setjoin_http_adapters::http_gate::PolicyGateHttpAdapter::new(gate))
        .with_catchall(CatchallRoute::new());
    serve(
        Gateway::new(
            config(Some(EdgeLimit::for_front_door(Limiter::new(limit, 60))))?,
            routes,
        )?
        .with_rust_auth_upstream(format!("http://{upstream}").parse()?)?,
    )
    .await
}

async fn gates(db: &setjoin_conformance::harness::Db, user: i64) -> Result<(), BoxError> {
    let hits = Arc::new(AtomicUsize::new(0));
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let requests = observed.clone();
    let unexpected = hits.clone();
    let upstream = common::fake_upstream(move |req| {
        let requests = requests.clone();
        let unexpected = unexpected.clone();
        async move {
            let path = req.uri().to_string();
            if req.method() != "GET" || path != "/auth/totp/..%2F" {
                unexpected.fetch_add(1, Ordering::SeqCst);
            }
            requests.lock().unwrap().push(path);
            Response::new(common::full("identity response"))
        }
    })
    .await;
    let addr = gated(db, upstream, 600).await?;
    let send = |method: &'static str, uri: &'static str, headers: Vec<(&'static str, String)>| async move {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header("host", "mail.test");
        for (name, value) in headers {
            request = request.header(name, value);
        }
        common::send(addr, request.body(common::full("")).unwrap()).await
    };
    // Cross-site mutations must fail before the route can redirect.
    let response = send(
        "POST",
        "/auth/totp",
        vec![("origin", "https://evil.test".into())],
    )
    .await;
    assert_eq!(response.status().as_u16(), 403);
    assert!(String::from_utf8_lossy(&common::body_bytes(response).await).contains("csrf_failed"));
    // An invalid bearer does not stop the redirect: the 307.
    let response = send(
        "POST",
        "/auth/totp",
        vec![("authorization", "Bearer a.b.c".into())],
    )
    .await;
    assert_eq!(response.status().as_u16(), 307);
    assert_eq!(response.headers()["location"], "/auth/totp/");
    // A guest-claim token without a live guest row: admission's 401, not the 307.
    let guest = common::recovery_token_with(user, serde_json::json!({"acct": "guest"}));
    let response = send(
        "GET",
        "/auth/totp",
        vec![("authorization", format!("Bearer {guest}"))],
    )
    .await;
    assert_eq!(response.status().as_u16(), 401);
    assert!(response.headers().get("location").is_none());
    assert!(observed.lock().unwrap().is_empty());
    // Open-redirect negatives: Location is the row plus the raw query, or on-site.
    let response = send("GET", "/auth/totp?//evil.example", vec![]).await;
    assert_eq!(response.status().as_u16(), 307);
    assert_eq!(response.headers()["location"], "/auth/totp/?//evil.example");
    for uri in [
        "//evil.example/auth/totp",
        "/auth/totp%2F",
        "/auth/totp/..%2F",
    ] {
        let response = send("GET", uri, vec![]).await;
        if let Some(location) = response.headers().get("location") {
            let location = location.to_str()?;
            assert!(
                location.starts_with('/')
                    && !location.starts_with("//")
                    && !location.contains('\\'),
                "{uri} -> {location}"
            );
        }
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    // Only the concrete auth subtree can reach the identity listener.
    assert_eq!(*observed.lock().unwrap(), ["/auth/totp/..%2F"]);
    // Spent budget returns 429 before the redirect.
    let spent = gated(db, upstream, 0).await?;
    let response = common::send(
        spent,
        Request::get("/auth/totp")
            .header("host", "mail.test")
            .body(common::full(""))?,
    )
    .await;
    assert_eq!(response.status().as_u16(), 429);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert_eq!(*observed.lock().unwrap(), ["/auth/totp/..%2F"]);
    Ok(())
}

/// A route-limited local adapter that admits a member when `x-member: yes`.
struct AdminProbe;
impl Intercept for AdminProbe {
    fn matches(&self, r: &Request<Body>) -> bool {
        r.method() == Method::GET && r.uri().path() == "/api/admin/departments"
    }
    fn admits_member(&self, h: hyper::HeaderMap, _: &'static str) -> BoxFuture<bool> {
        let member = h.get("x-member").is_some_and(|v| v == "yes");
        Box::pin(async move { member })
    }
    fn handle(&self, _r: Request<Body>, _c: RequestContext) -> BoxFuture<Response<Body>> {
        Box::pin(async { Response::new(common::full("local")) })
    }
}

async fn belt(hits: Arc<AtomicUsize>, invalid_base: bool) -> Result<SocketAddr, BoxError> {
    let upstream = common::fake_upstream(counting(hits, "unexpected routing")).await;
    let gateway = Gateway::new(
        config(Some(common::edge(600)))?,
        RouteTable::default()
            .with(AdminProbe)
            .with_catchall(CatchallRoute::new()),
    )?;
    common::assert_native_route(1, "GET", "/admin/departments");
    let suffix = if invalid_base {
        "/admin/departments"
    } else {
        ""
    };
    let gateway = gateway.with_rust_auth_upstream(format!("http://{upstream}{suffix}").parse()?)?;
    serve(gateway).await
}

async fn belt_probe(addr: SocketAddr, headers: &[(&str, &str)]) -> (u16, String) {
    let mut request = Request::get("/api/admin/departments").header("host", "mail.test");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = common::send(addr, request.body(common::full("")).unwrap()).await;
    let status = response.status().as_u16();
    (
        status,
        String::from_utf8_lossy(&common::body_bytes_unchecked(response).await).into_owned(),
    )
}

/// D-357a-1: without a verifier, a token the adapter cannot prove fails closed (503).
#[tokio::test]
async fn belt_bearer_and_cookie_fail_closed_without_go() -> Result<(), BoxError> {
    let hits = Arc::new(AtomicUsize::new(0));
    let addr = belt(hits.clone(), false).await?;
    for headers in [
        [("authorization", "Bearer a.b.c")],
        [("cookie", "access_token=abc")],
    ] {
        let (status, body) = belt_probe(addr, &headers).await;
        assert_eq!(status, 503, "{headers:?}");
        assert!(
            body.contains("\"detail\":\"service unavailable\""),
            "{body}"
        );
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn belt_admitted_member_and_tokenless_requests_pass() -> Result<(), BoxError> {
    let hits = Arc::new(AtomicUsize::new(0));
    let addr = belt(hits.clone(), false).await?;
    assert_eq!(
        belt_probe(
            addr,
            &[("authorization", "Bearer a.b.c"), ("x-member", "yes")]
        )
        .await,
        (200, "local".into())
    );
    assert_eq!(belt_probe(addr, &[]).await, (200, "local".into()));
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    Ok(())
}

/// A remote auth base cannot include an operation path.
#[tokio::test]
async fn delegate_base_cannot_replace_a_local_route() -> Result<(), BoxError> {
    let hits = Arc::new(AtomicUsize::new(0));
    assert!(
        belt(hits.clone(), true).await.is_err(),
        "remote auth base must not contain a route path"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    Ok(())
}
