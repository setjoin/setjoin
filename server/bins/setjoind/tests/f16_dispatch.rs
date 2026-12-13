//! The same complete family registration used by the executable, over HTTP.
use crate::common;
use hyper::{Request, Response};
use serde_json::json;
use setjoin_admin_adapters::platform_updates::PlatformUpdatesRoute;
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::{
    f16::{F16Config, F16Route},
    jmap::{JmapCommands, JmapRoute, JmapServices},
    Intercept, TrustedProxies,
};
use setjoin_worker_adapters::blob_store::S3Store;
use setjoind::{Config, Gateway, RouteTable};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
// ARCH-042 §2. Verify each retired verb, implicit HEAD and method fallbacks
// both at the adapter boundary and over the mounted HTTP listener.
const RETIRED: &[(&str, &str)] = &[
    ("GET", "/api/recovery/incidents"),
    ("POST", "/api/recovery/uploads"),
    ("DELETE", "/api/recovery/uploads/123"),
    ("POST", "/api/recovery/uploads/123/finalize"),
    ("PUT", "/api/recovery/uploads/123/items/raw"),
    ("POST", "/api/recovery/uploads/123/items/raw/commit"),
    ("POST", "/api/recovery/artifacts/123/fork-consent"),
    ("GET", "/api/admin/system/recovery/incidents"),
    ("POST", "/api/admin/system/recovery/incidents"),
    ("GET", "/api/admin/system/recovery/signals"),
    ("POST", "/api/admin/system/recovery/incidents/123/approve"),
    ("POST", "/api/admin/system/recovery/incidents/123/close"),
    ("GET", "/api/admin/system/recovery/incidents/123/artifacts"),
    ("POST", "/api/admin/system/recovery/artifacts/123/accept"),
    ("GET", "/jmap/recovery-raw/1/2"),
];

#[tokio::test]
async fn every_f16_registration_dispatches_without_go() -> Result<(), common::BoxError> {
    run(false).await
}
#[tokio::test]
async fn blob_routes_never_delegate_to_remote_auth() -> Result<(), common::BoxError> {
    run(true).await
}
async fn run(remote_auth: bool) -> Result<(), common::BoxError> {
    let _serial = common::recovery::SERIAL.lock().await;
    let Some(db) = Db::for_case("f16-dispatch") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "blobs1-dispatch").await?;
    let result = async {
        let denylist = common::loaded_denylist(&db).await?;
        let s3_hits = Arc::new(AtomicUsize::new(0));
        let s3_counter = s3_hits.clone();
        let s3 = common::fake_upstream(move |_| {
            s3_counter.fetch_add(1, Ordering::SeqCst);
            async { Response::new(common::full("")) }
        })
        .await;
        let count = Arc::new(AtomicUsize::new(0));
        let hits = count.clone();
        let go = common::fake_upstream(move |mut r| {
            let hits = hits.clone();
            async move {
                use http_body_util::BodyExt;
                let body = r.body_mut().collect().await.unwrap().to_bytes();
                assert!(body.is_empty() || body == "{}");
                hits.fetch_add(1, Ordering::SeqCst);
                Response::builder()
                    .status(202)
                    .body(common::full("Go rollback"))
                    .unwrap()
            }
        })
        .await;
        let exec = setjoin_pg::AppPool::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 4)
            .map_err(|e| e.0)?;
        let worker = setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4).map_err(|e| e.0)?;
        let store = Arc::new(S3Store::new(
            &format!("http://{s3}"),
            "mailblobs",
            "test",
            "test",
        )?);
        let keys = Arc::new(common::recovery_keys());
        let factory = common::tx_factory_with(&exec, &worker);
        let platform = PlatformUpdatesRoute::new(exec.clone(), keys.clone(), "mailserver".into())
            .with_worker(worker.clone());
        let mut services = JmapServices::new(worker.clone(), "mail.test".into(), 10 << 20);
        services.store = Some(store.clone());
        let jmap = JmapRoute::new(Arc::new(JmapCommands {
            tx_factory: factory.clone(),
            services: Some(Arc::new(services)),
            worker: Some(worker.clone()),
            exec: exec.clone(),
            keys: keys.clone(),
            issuer: "mailserver".into(),
            denylist: Some(denylist),
        }));
        let route = F16Route::new(F16Config {
            tx_factory: factory,
            exec,
            worker_exec: worker,
            keys,
            issuer: "mailserver".into(),
            store,
            attachment_secret: b"blobs1-test-jwt-secret-for-recording".to_vec(),
            attachment_previous_secret: None,
        });
        for &(method, path) in RETIRED {
            let request = Request::builder()
                .method(method)
                .uri(path)
                .body(common::full(""))?;
            assert!(
                !route.matches(&request),
                "F16 still matches {method} {path}"
            );
            assert!(
                !platform.matches(&request),
                "admin still matches {method} {path}"
            );
            assert!(
                !jmap.matches(&request),
                "JMAP still matches {method} {path}"
            );
        }
        let mut member = hyper::HeaderMap::new();
        assert!(!route.admits_member(member.clone(), "http").await);
        member.insert(
            "authorization",
            format!("Bearer {}", common::recovery_token(a.user)).parse()?,
        );
        assert!(route.admits_member(member.clone(), "http").await);
        let g = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::default().with(route).with(platform).with(jmap),
        )?;
        let g = if remote_auth {
            let invalid = Gateway::new(
                Config {
                    trusted_proxies: TrustedProxies::parse("")?,
                    upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                    edge_limit: None,
                },
                RouteTable::default(),
            )?;
            assert!(invalid
                .with_rust_auth_upstream(format!("http://{go}/blobs").parse()?)
                .is_err());
            g.with_rust_auth_upstream(format!("http://{go}").parse()?)?
        } else {
            g
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(g.serve(listener));
        for (method, path, body, status) in [
            ("GET", "/mail-attachment/invalid", "", 401),
            ("GET", "/api/blobs/invalid", "", 404),
            ("PUT", "/api/blobs/invalid", "", 400),
        ] {
            let response = common::send(
                addr,
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header(
                        "authorization",
                        format!(
                            "Bearer {}",
                            if path.starts_with("/mail-attachment/") {
                                attachment_token(a.user)
                            } else {
                                common::recovery_token(a.user)
                            }
                        ),
                    )
                    .body(common::full(body))?,
            )
            .await;
            let actual = response.status().as_u16();
            let bytes = common::body_bytes(response).await;
            if actual != status {
                server.abort();
                return Err(format!("{method} {path}: {actual} {bytes:?}").into());
            }
        }
        for &(method, path) in RETIRED {
            for verb in [method, "HEAD", "PATCH"] {
                let request = Request::builder()
                    .method(verb)
                    .uri(path)
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("authorization", &member["authorization"])
                    .body(common::full(""))?;
                let response = common::send(addr, request).await;
                assert_eq!(response.status(), 404, "{verb} {path}");
                assert!(!response.headers().contains_key("allow"), "{verb} {path}");
                let body = common::body_bytes(response).await;
                if verb == "HEAD" {
                    assert!(body.is_empty(), "{verb} {path}");
                } else {
                    assert_eq!(body, "404 page not found\n", "{verb} {path}");
                }
            }
        }
        assert_eq!(s3_hits.load(Ordering::SeqCst), 0);
        let response = common::send(
            addr,
            Request::get("/_gateway/metrics").body(common::full(""))?,
        )
        .await;
        let metrics = String::from_utf8(common::body_bytes(response).await.to_vec())?;
        if !setjoin_conformance::active_metrics(&metrics) {
            return Err(format!("invalid host metrics {metrics}").into());
        }
        server.abort();
        assert_eq!(count.load(Ordering::SeqCst), 0);
        Ok::<_, common::BoxError>(())
    }
    .await;
    common::remove_blob_account(&owner, &a).await?;
    result
}

fn attachment_token(user: i64) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let token = common::recovery_token(user);
    let payload = token.split('.').nth(1).unwrap();
    let mut claims: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
    claims["scp"] = json!("mail-attachment");
    claims["attachment"] = json!({"sha256":"a".repeat(64)});
    let h = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","kid":"mailserver-mail-attachment-1"}"#);
    let p = URL_SAFE_NO_PAD.encode(claims.to_string());
    let mut extract =
        Hmac::<Sha256>::new_from_slice(b"mailserver-mail-attachment-token-v1").unwrap();
    extract.update(b"blobs1-test-jwt-secret-for-recording");
    let mut expand = Hmac::<Sha256>::new_from_slice(&extract.finalize().into_bytes()).unwrap();
    expand.update(&[1]);
    let mut sign = Hmac::<Sha256>::new_from_slice(&expand.finalize().into_bytes()).unwrap();
    sign.update(format!("{h}.{p}").as_bytes());
    format!(
        "{h}.{p}.{}",
        URL_SAFE_NO_PAD.encode(sign.finalize().into_bytes())
    )
}
