//! #271: contracts of the F22 adapter that need no database and no Go process:
//! what it must hand to Go because it cannot see the configuration Go reads.
use crate::common;
use common::BoxError;
use hyper::{Request, Response};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::sync::{Arc, Mutex};

fn config(
    edit: impl FnOnce(&mut setjoin_http_adapters::surface::SurfaceConfig),
) -> setjoin_http_adapters::surface::SurfaceConfig {
    let mut config = setjoin_http_adapters::surface::SurfaceConfig {
        network_mode: "airgap".into(),
        website_dir: true,
        setjoin: setjoin_static::wellknown::SetJoinConfig {
            crypto_profile: "standard".into(),
            login_field: String::new(),
            login_domain_hint: String::new(),
        },
        imap_tls: true,
        metrics: setjoin_static::metrics::MetricsAuth::from_values("", ""),
        probes_configured: false,
    };
    edit(&mut config);
    config
}

/// Returns the status and whether Go was consulted.
async fn call(
    config: setjoin_http_adapters::surface::SurfaceConfig,
    uri: &str,
) -> Result<(u16, usize), BoxError> {
    let forwards = Arc::new(Mutex::new(0usize));
    let counted = forwards.clone();
    let go = common::fake_upstream(move |_| {
        let counted = counted.clone();
        async move {
            *counted.lock().unwrap() += 1;
            Response::builder()
                .status(418)
                .body(common::full("go"))
                .unwrap()
        }
    })
    .await;
    // The pool is lazy: a path that never reads the database never connects.
    let exec =
        setjoin_pg::AppPool::from_dsn("postgres://nobody@127.0.0.1:1/none", 1).map_err(|e| e.0)?;
    let surface = setjoin_http_adapters::surface::SurfaceRoute {
        tx_factory: crate::common::tx_factory_with(&exec, &None::<setjoin_pg::WorkerPool>),
        discovery: None,
        fallback: None,
        exec,
        worker: None,
        keys: Arc::new(common::recovery_keys()),
        issuer: "mailserver".into(),
        health: Arc::new(setjoin_static::health::HealthGate::new(
            config.probes_configured,
        )),
        config: Arc::new(config),
    };
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        RouteTable::default().with(surface),
    )?;
    let gateway = crate::common::with_auth_probe(gateway, Some(go));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let task = tokio::spawn(gateway.serve(listener));
    let response = common::send(
        address,
        Request::builder()
            .uri(uri)
            .header("host", "mail.test")
            .body(common::full(""))?,
    )
    .await;
    let status = response.status().as_u16();
    task.abort();
    let _ = task.await;
    let consulted = *forwards.lock().unwrap();
    Ok((status, consulted))
}

#[tokio::test]
async fn resolved_config_file_never_forwards_static_routes() -> Result<(), BoxError> {
    for (uri, expected) in [
        ("/.well-known/setjoin", 200),
        ("/.well-known/autoconfig/mail/config-v1.1.xml", 404),
        ("/downloads/asset/SetJoin_latest_linux-x86_64.deb", 302),
        ("/favicon.ico", 200),
    ] {
        let (status, consulted) = call(config(|_| {}), uri).await?;
        assert_eq!((status, consulted), (expected, 0), "{uri}");
    }
    Ok(())
}

#[tokio::test]
async fn resolved_empty_mode_and_absent_website_are_native() -> Result<(), BoxError> {
    let asset = "/downloads/asset/SetJoin_latest_linux-x86_64.deb";
    assert_eq!(
        call(config(|c| c.network_mode.clear()), asset).await?,
        (302, 0)
    );
    assert_eq!(
        call(config(|c| c.website_dir = false), "/favicon.ico").await?,
        (404, 0)
    );
    // The same requests are native once the configuration is visible.
    assert_eq!(call(config(|_| {}), asset).await?, (302, 0));
    assert_eq!(call(config(|_| {}), "/favicon.ico").await?, (200, 0));
    Ok(())
}

#[tokio::test]
async fn health_fails_closed_when_live_probes_unwired() -> Result<(), BoxError> {
    assert_eq!(
        call(config(|c| c.probes_configured = true), "/health").await?,
        (503, 0)
    );
    Ok(())
}

#[tokio::test]
async fn a_path_go_would_redirect_to_its_clean_form_stays_on_go() -> Result<(), BoxError> {
    // Post-#359: SurfaceRoute declines unclean paths and the gateway's native
    // fallback emits Go's exact 307 clean-path redirect (zero Go hits).
    assert_eq!(call(config(|_| {}), "/downloads/asset/.").await?, (307, 0));
    // Escaped dots are ordinary bytes to Go's mux (it cleans the escaped
    // path): the handler answers.
    assert_eq!(
        call(config(|_| {}), "/downloads/asset/%2e").await?,
        (302, 0)
    );
    Ok(())
}

#[tokio::test]
async fn a_malformed_discover_query_is_answered_without_go() -> Result<(), BoxError> {
    assert_eq!(
        call(config(|_| {}), "/api/discover?domain=%zz").await?,
        (400, 0)
    );
    assert_eq!(
        call(
            config(|_| {}),
            "/api/discover?domain=nonexistent-static1.invalid"
        )
        .await?,
        (404, 0)
    );
    Ok(())
}

#[tokio::test]
async fn metrics_fail_closed_without_a_token_and_never_reach_go() -> Result<(), BoxError> {
    assert_eq!(call(config(|_| {}), "/metrics").await?, (401, 0));
    Ok(())
}

/// Every entry this slice turned ON returns to Go through both rollback
/// switches, with the request intact, and the proxy counters see it by family.
#[tokio::test]
async fn every_static_route_stays_local_and_invalid_auth_is_refused() -> Result<(), BoxError> {
    use setjoin_edge_contract::routes::{edge_routes, Scope, Target};
    let slice = edge_routes()
        .filter(|route| {
            (route.scope == Scope::Outer && matches!(route.family, 20 | 22))
                || route.path == "/chat/messages/{id}/translate"
        })
        .collect::<Vec<_>>();
    assert_eq!(slice.len(), 26, "static and assist registrations");
    assert!(slice.iter().all(|route| route.target == Target::LocalRust));
    for mode in ["invalid-auth", "native"] {
        let seen = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let counted = seen.clone();
        let go = common::fake_upstream(move |request| {
            let counted = counted.clone();
            async move {
                counted
                    .lock()
                    .unwrap()
                    .push((request.method().to_string(), request.uri().to_string()));
                Response::builder()
                    .status(418)
                    .body(common::full("go"))
                    .unwrap()
            }
        })
        .await;
        let exec = setjoin_pg::AppPool::from_dsn("postgres://nobody@127.0.0.1:1/none", 1)
            .map_err(|e| e.0)?;
        let config = config(|_| {});
        let surface = {
            let __tx_app = exec.clone();
            setjoin_http_adapters::surface::SurfaceRoute {
                tx_factory: crate::common::tx_factory_with(
                    &__tx_app,
                    &None::<setjoin_pg::WorkerPool>,
                ),
                discovery: None,
                fallback: None,
                exec: __tx_app,
                worker: None,
                keys: Arc::new(common::recovery_keys()),
                issuer: "mailserver".into(),
                health: Arc::new(setjoin_static::health::HealthGate::new(false)),
                config: Arc::new(config),
            }
        };
        let assist = setjoin_http_adapters::assist::AssistRoute {
            tx_factory: crate::common::tx_factory_with(&exec, &None::<setjoin_pg::WorkerPool>),
            exec,
            keys: Arc::new(common::recovery_keys()),
            issuer: "mailserver".into(),
        };
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::default().with(surface).with(assist),
        )?;
        if mode == "invalid-auth" {
            assert!(gateway
                .with_rust_auth_upstream(format!("http://{go}/health").parse()?)
                .is_err());
            assert!(seen.lock().unwrap().is_empty());
            continue;
        }
        let gateway = gateway.with_rust_auth_upstream(format!("http://{go}").parse()?)?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let task = tokio::spawn(gateway.serve(listener));
        let check = async {
            for row in &slice {
                let template = row.path;
                let mounted =
                    row.family == 20 || template == "/telemetry" || template.starts_with("/chat/");
                let mut path = template
                    .replace("{platform}", "linux-x86_64")
                    .replace("{asset}", "x.deb")
                    .replace("{id}", "991");
                if mounted {
                    path = format!("/api{path}");
                }
                let method = row.method;
                let response = common::send(
                    address,
                    Request::builder()
                        .method(method)
                        .uri(&path)
                        .header("host", "mail.test")
                        .body(common::full(""))?,
                )
                .await;
                assert_ne!(response.status(), 418, "{mode}: {method} {path} reached Go");
            }
            let response = common::send(
                address,
                Request::builder()
                    .uri("/_gateway/metrics")
                    .body(common::full(""))?,
            )
            .await;
            let metrics = String::from_utf8(common::body_bytes(response).await.to_vec())?;
            assert!(setjoin_conformance::active_metrics(&metrics), "{metrics}");
            assert!(seen.lock().unwrap().is_empty(), "{mode}");
            Ok::<_, BoxError>(())
        }
        .await;
        task.abort();
        let _ = task.await;
        check?;
    }
    Ok(())
}
