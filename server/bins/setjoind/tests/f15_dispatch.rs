//! Complete family registration, metrics and rollback at the HTTP boundary.
use crate::common;
use crate::office_fixture;
use hyper::{Request, Response};
use setjoin_conformance::harness::Db;
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
#[tokio::test]
async fn every_f15_registration_dispatches_without_go() -> Result<(), common::BoxError> {
    run(false, false).await
}
#[tokio::test]
async fn office_routes_never_delegate_to_remote_auth() -> Result<(), common::BoxError> {
    run(true, false).await
}
#[tokio::test]
async fn invalid_office_auth_base_is_refused() -> Result<(), common::BoxError> {
    run(false, true).await
}
async fn run(remote_auth: bool, invalid_auth: bool) -> Result<(), common::BoxError> {
    let _serial = office_fixture::SERIAL.lock().await;
    let Some(db) = Db::for_case("f15-dispatch") else {
        return Ok(());
    };
    let (c, seed) = office_fixture::seed(&db).await?;
    let result = async {
        let hits = Arc::new(AtomicUsize::new(0));
        let observed = hits.clone();
        let go = common::fake_upstream(move |mut r| {
            let observed = observed.clone();
            async move {
                use http_body_util::BodyExt;
                let body = r.body_mut().collect().await.unwrap().to_bytes();
                assert!(body.is_empty() || body == "{");
                observed.fetch_add(1, Ordering::SeqCst);
                Response::builder()
                    .status(202)
                    .body(common::full("unexpected delegate"))
                    .unwrap()
            }
        })
        .await;
        let s3 = common::fake_upstream(|_| async { Response::new(common::full("")) }).await;
        let exec = setjoin_pg::AppPool::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 4)
            .map_err(|e| e.0)?;
        let __tx_worker = setjoin_pg::WorkerPool::from_dsn(&db.dsn, 4).map_err(|e| e.0)?;
        let config = {
            setjoin_http_adapters::f15::F15Config {
                tx_factory: crate::common::tx_factory_with(&exec, &__tx_worker),
                worker: __tx_worker,
                exec,
                keys: Arc::new(common::recovery_keys()),
                issuer: "mailserver".into(),
                store: Some(Arc::new(
                    setjoin_worker_adapters::recovery_worker::S3Store::new(
                        &format!("http://{s3}"),
                        "mailblobs",
                        "test-access",
                        "test-secret",
                    )?,
                )),
            }
        };
        let table = RouteTable::default().with(setjoin_http_adapters::f15::F15Route::new(config));
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            table,
        )?;
        if invalid_auth {
            assert!(gateway
                .with_rust_auth_upstream(format!("http://{go}/office").parse()?)
                .is_err());
            assert_eq!(hits.load(Ordering::SeqCst), 0);
            return Ok::<_, common::BoxError>(());
        }
        let gateway = if remote_auth {
            gateway.with_rust_auth_upstream(format!("http://{go}").parse()?)?
        } else {
            gateway
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let task = tokio::spawn(gateway.serve(listener));
        for (method, path, body, status) in [
            ("GET", "/api/office/wopi/files/invalid", "", 400),
            ("GET", "/api/office/wopi/files/invalid/contents", "", 400),
            ("POST", "/api/office/wopi/files/invalid", "", 400),
            ("POST", "/api/office/wopi/files/invalid/contents", "", 400),
            ("GET", "/api/admin/office", "", 200),
            ("PUT", "/api/admin/office/providers/office1", "{", 400),
            (
                "POST",
                "/api/admin/office/providers/office1/qualify",
                "{",
                400,
            ),
            (
                "POST",
                "/api/admin/office/providers/office1/activate",
                "{",
                400,
            ),
            ("DELETE", "/api/admin/office/providers/office1", "", 400),
        ] {
            let response = common::send(
                address,
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header(
                        "authorization",
                        format!("Bearer {}", office_fixture::token(seed.account.user, true)),
                    )
                    .header(
                        "x-audit-reason",
                        if method == "DELETE" {
                            ""
                        } else {
                            "Office1 parity"
                        },
                    )
                    .body(common::full(body))?,
            )
            .await;
            let actual = response.status().as_u16();
            let bytes = common::body_bytes(response).await;
            if actual != status {
                task.abort();
                return Err(
                    format!("{method} {path}: expected {status}, got {actual} {bytes:?}").into(),
                );
            }
        }
        let response = common::send(
            address,
            Request::get("/_gateway/metrics").body(common::full(""))?,
        )
        .await;
        let text = String::from_utf8(common::body_bytes(response).await.to_vec())?;
        if !setjoin_conformance::active_metrics(&text) {
            return Err(format!("invalid host metrics {text}").into());
        }
        task.abort();
        if hits.load(Ordering::SeqCst) != 0 {
            return Err("unexpected auth request".into());
        }
        Ok::<_, common::BoxError>(())
    }
    .await;
    office_fixture::cleanup(&c, &seed).await?;
    result
}
