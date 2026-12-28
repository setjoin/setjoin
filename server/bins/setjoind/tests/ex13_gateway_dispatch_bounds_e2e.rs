//! EX13 dispatch and mail console boundaries on the public gateway.
#![forbid(unsafe_code)]

#[path = "exchange_tls.rs"]
mod exchange_tls;

use hyper::header::{ALLOW, CACHE_CONTROL, CONTENT_TYPE, WWW_AUTHENTICATE};
use hyper::{Method, Request, Response, StatusCode};
use reqwest::Client;
use setjoin_admin_adapters::exchange_protocols_admin::{
    project_status, BackendHealth, Posture, Surface,
};
use setjoin_http_adapters::exchange_protocol_router::{
    ExchangeProtocolRouter, ProtocolSurfaceFlags,
};
use setjoin_http_adapters::jmap::limit::{EdgeLimit, Limiter};
use setjoin_http_adapters::{proxy, Body, BoxFuture, Intercept, RequestContext, TrustedProxies};
use setjoin_http_wire::response::plain_response;
use setjoind::{parse_exchange_protocols, Config, Gateway, RouteTable};
use std::cell::Cell;
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

const REPORT: &str = "/api/admin/exchange-protocols";
const ADMIN_CHALLENGE: &str = "Negotiate, Bearer realm=\"mailserver\"";
const SURFACES: [(&str, Surface, &[&str]); 6] = [
    (
        "autodiscover",
        Surface::Autodiscover,
        &[
            "/Autodiscover/Autodiscover.xml",
            "/Autodiscover/Autodiscover.svc",
            "/autodiscover/autodiscover.json",
        ],
    ),
    ("ews", Surface::Ews, &["/EWS/Exchange.asmx"]),
    (
        "eas",
        Surface::ActiveSync,
        &["/Microsoft-Server-ActiveSync"],
    ),
    (
        "mapi_http",
        Surface::MapiHttp,
        &["/mapi/emsmdb/", "/MAPI/NsPi"],
    ),
    ("oab", Surface::OabV4, &["/OAB/oab.xml"]),
    (
        "drive_git",
        Surface::DriveGit,
        &[
            "/git/team.git/info/refs",
            "/git/team.git/info/lfs/objects/batch",
        ],
    ),
];

#[test]
fn selection_defaults_to_off_and_rejects_malformed_lists() {
    let off = parse_exchange_protocols(None).unwrap();
    assert_eq!(off, ProtocolSurfaceFlags::default());
    let router = ExchangeProtocolRouter::new(off);
    for (_, _, paths) in SURFACES {
        for &path in paths {
            assert!(ExchangeProtocolRouter::recognize(path).is_some(), "{path}");
            assert!(!router.matches(path), "{path}");
        }
    }
    for raw in [
        "ews, ",
        "oab, oab",
        "eas,unknown",
        "ews,all",
        "all,mapi_http",
    ] {
        assert!(parse_exchange_protocols(Some(raw)).is_err(), "{raw}");
    }
}

#[test]
fn each_flag_enables_only_its_routes_and_admin_health_probe() {
    for (name, selected, _) in SURFACES {
        let flags = parse_exchange_protocols(Some(name)).unwrap();
        let router = ExchangeProtocolRouter::new(flags);
        let probed = Cell::new(None);
        let report = project_status(flags, |surface| {
            assert_eq!(probed.replace(Some(surface)), None, "{name}");
            BackendHealth::Unavailable
        });
        assert_eq!(probed.get(), Some(selected), "{name}");
        for ((_, owner, paths), row) in SURFACES.into_iter().zip(report) {
            let enabled = owner == selected;
            let posture = if enabled {
                Posture::BackendUnavailable
            } else {
                Posture::Disabled
            };
            assert_eq!(row, (owner, posture), "{name}");
            for &path in paths {
                assert_eq!(router.matches(path), enabled, "{name} {path}");
            }
        }
    }
}

struct Website;

impl Intercept for Website {
    fn matches(&self, _: &Request<Body>) -> bool {
        true
    }

    fn handle(&self, _: Request<Body>, ctx: RequestContext) -> BoxFuture<Response<Body>> {
        Box::pin(async move {
            plain_response("site".into(), StatusCode::OK, ctx.identity.proto, "site")
        })
    }
}

async fn with_listeners(
    routes: RouteTable,
    selection: &str,
    check: impl AsyncFnOnce(&Client, &str, &str),
) {
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse(&Ipv4Addr::LOCALHOST.to_string()).unwrap(),
            upstream_header_timeout: proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: Some(EdgeLimit::new(Limiter::new(100, 60))),
        },
        routes,
    )
    .unwrap()
    .with_exchange_protocols(parse_exchange_protocols(Some(selection)).unwrap());
    let http = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let https = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let plain = format!("http://{}", http.local_addr().unwrap());
    let addr = https.local_addr().unwrap();
    let secure = format!("https://localhost:{}", addr.port());
    let (frontend, root) = exchange_tls::frontend();
    let client = Client::builder()
        .no_proxy()
        .resolve("localhost", addr)
        .add_root_certificate(root)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // Give both sockets identical flags so only the local handshake separates them.
    let stop = CancellationToken::new();
    tokio::join!(
        gateway.clone().serve_until(http, stop.cancelled()),
        gateway.serve_tls_until(https, frontend, stop.cancelled()),
        async {
            check(&client, &plain, &secure).await;
            drop(client);
            stop.cancel();
        }
    );
}

fn assert_hidden(reply: &reqwest::Response) {
    assert_eq!(reply.status(), StatusCode::NOT_FOUND, "{}", reply.url());
    assert!(!reply.headers().contains_key(ALLOW));
    assert!(!reply.headers().contains_key(WWW_AUTHENTICATE));
    assert!(!reply.headers().contains_key("x-responsecode"));
}

#[tokio::test]
async fn partial_rollout_keeps_disabled_paths_out_of_the_website() {
    let routes = RouteTable::default().with_catchall(Website);
    with_listeners(routes, "ews, oab", async |client, _, https| {
        let site = client.get(format!("{https}/other")).send().await.unwrap();
        assert_eq!(site.text().await.unwrap(), "site");
        for (_, owner, paths) in SURFACES {
            for &path in paths {
                let url = format!("{https}{path}");
                let reply = client.get(&url).send().await.unwrap();
                if matches!(owner, Surface::Ews | Surface::OabV4) {
                    assert_eq!(reply.status(), StatusCode::UNAUTHORIZED, "{path}");
                    continue;
                }
                assert_hidden(&reply);
                let reply = client.delete(&url).send().await.unwrap();
                assert_hidden(&reply);
                let cross_site = client.post(&url).header("sec-fetch-site", "cross-site");
                let reply = cross_site.send().await.unwrap();
                assert_eq!(reply.status(), StatusCode::FORBIDDEN, "{path}");
                assert!(!reply.headers().contains_key(WWW_AUTHENTICATE));
            }
        }
    })
    .await;
}

#[tokio::test]
async fn only_local_tls_enables_dispatch_even_behind_a_trusted_proxy() {
    with_listeners(RouteTable::default(), "all", async |client, http, https| {
        for (_, owner, paths) in SURFACES {
            let challenge = match owner {
                Surface::DriveGit => "Basic realm=\"setjoin-drive-git\"",
                _ => "Bearer realm=\"mailserver\"",
            };
            for &path in paths {
                let plain = client
                    .get(format!("{http}{path}"))
                    .header("x-forwarded-proto", "https")
                    .send()
                    .await
                    .unwrap();
                assert_hidden(&plain);
                let reply = client
                    .get(format!("{https}{path}"))
                    .header("x-forwarded-proto", "http")
                    .header("x-request-id", "ex13-dispatch")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(reply.status(), StatusCode::UNAUTHORIZED, "{path}");
                assert_eq!(reply.headers().get_all(WWW_AUTHENTICATE).iter().count(), 1);
                assert_eq!(reply.headers()[WWW_AUTHENTICATE], challenge, "{path}");
                assert_eq!(reply.headers()["x-request-id"], "ex13-dispatch");
                assert!(!reply.headers().contains_key(ALLOW));
                if owner == Surface::MapiHttp {
                    assert_eq!(reply.headers()["x-responsecode"], "1");
                } else {
                    assert!(!reply.headers().contains_key("x-responsecode"));
                }
                assert!(reply.bytes().await.unwrap().is_empty());
            }
        }
    })
    .await;
}

#[tokio::test]
async fn admin_report_is_get_only_and_hides_status_from_anonymous_callers() {
    with_listeners(RouteTable::default(), "ews", async |client, http, https| {
        for base in [http, https] {
            for path in [
                "/admin/exchange-protocols",
                "/api/admin/%65xchange-protocols",
                "/api/admin/exchange-protocols/",
                "/api/admin/exchange-protocols/ews",
            ] {
                let reply = client.get(format!("{base}{path}")).send().await.unwrap();
                assert_hidden(&reply);
            }
            for method in [
                Method::GET,
                Method::HEAD,
                Method::POST,
                Method::PUT,
                Method::PATCH,
                Method::DELETE,
                Method::OPTIONS,
            ] {
                let reply = client
                    .request(method.clone(), format!("{base}{REPORT}"))
                    .header("x-admin", "true")
                    .header("x-request-id", "ex13-report")
                    .send()
                    .await
                    .unwrap();
                if method == Method::GET {
                    assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
                    assert_eq!(reply.headers()[WWW_AUTHENTICATE], ADMIN_CHALLENGE);
                    assert!(!reply.headers().contains_key(ALLOW));
                } else {
                    assert_eq!(reply.status(), StatusCode::METHOD_NOT_ALLOWED, "{method}");
                    assert_eq!(reply.headers()[ALLOW], "GET");
                    assert!(!reply.headers().contains_key(WWW_AUTHENTICATE));
                }
                assert_eq!(reply.headers()[CACHE_CONTROL], "no-store");
                assert_eq!(reply.headers()[CONTENT_TYPE], "application/problem+json");
                assert_eq!(reply.headers()["x-request-id"], "ex13-report");
                let status = reply.status();
                let bytes = reply.bytes().await.unwrap();
                if method == Method::HEAD {
                    assert!(bytes.is_empty());
                } else {
                    let problem: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    assert_eq!(problem["status"], status.as_u16());
                    assert_eq!(problem["instance"], "/admin/exchange-protocols");
                    assert!(problem.get("surfaces").is_none());
                }
            }
        }
    })
    .await;
}
