//! The SMTP batch store's load, cache and memory gauges reach the real authenticated dashboard.
#[path = "../../../crates/protocols/smtp/tests/support/inbound_host.rs"]
mod incoming;
use crate::common;
use futures_util::FutureExt;
use http_body_util::BodyExt;
use hyper::Request;
use serde_json::{json, Value};
use setjoin_admin_adapters::mail_security::MailSecurityRoute;
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::{sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch};

#[tokio::test]
async fn inbound_model_gauges_reach_the_admin_dashboard_and_release_on_quit() {
    let db = setjoin_conformance::harness::Db::for_case("smtp6-dashboard").unwrap();
    let owner = db.connect().await.unwrap();
    let cleanup = include_str!("../../../crates/protocols/smtp/oracle/cleanup.sql");
    owner.batch_execute(cleanup).await.unwrap();
    owner
        .batch_execute(include_str!(
            "../../../crates/protocols/smtp/oracle/seed.sql"
        ))
        .await
        .unwrap();
    let role = "gofree-smtp6-dashboard";
    owner
        .execute(
            "INSERT INTO admin_role_groups(name,permissions) VALUES($1,ARRAY['mail.pipeline'])",
            &[&role],
        )
        .await
        .unwrap();
    owner.execute("INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,eligible) SELECT 9348011,id,9348011,false FROM admin_role_groups WHERE name=$1", &[&role]).await.unwrap();
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../crates/protocols/smtp/oracle/security-ftrl-requests.json"
    ))
    .unwrap();
    let case = corpus
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "ftrl-batch-reuse")
        .unwrap();
    let worker = setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap();
    let stats = setjoin_spam::process_stats();
    let store = Arc::new(
        setjoin_spam::Store::new(Arc::new(setjoin_smtp::SpamModelPool(worker.clone())))
            .with_stats(stats),
    );
    struct Flags;
    impl setjoin_smtp::submission::Flags for Flags {
        fn enabled(&self, key: &str) -> bool {
            key == "feature.ml_spam"
        }
    }
    let smtp = Arc::new(
        setjoin_smtp::Server::new()
            .with_database(worker)
            .with_spam_store(store)
            .with_flags(Arc::new(Flags)),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let smtp_task = tokio::spawn(smtp.serve(listener, rx));
    let route = MailSecurityRoute::new(
        common::patient_exec(db.app_dsn(), 2).unwrap(),
        common::patient_worker(db.worker_dsn(), 2).unwrap(),
        Arc::new(common::recovery_keys()),
        "mailserver".into(),
    );
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("").unwrap(),
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        RouteTable::default().with(route),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http = listener.local_addr().unwrap();
    let gateway_task = tokio::spawn(gateway.serve(listener));
    let token = common::recovery_token_with(9348011, json!({"admin":true}));
    let check = |loads: u64, hits: u64, models: u64| {
        let token = token.clone();
        async move {
            let response = common::send(
                http,
                Request::builder()
                    .uri("/api/admin/spam")
                    .header("host", "mail.test")
                    .header("authorization", format!("Bearer {token}"))
                    .body(common::full(""))
                    .unwrap(),
            )
            .await;
            assert_eq!(response.status(), 200);
            let body: Value =
                serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                    .unwrap();
            // An FTRL batch holds one u64 counter and three f64 arrays of 2^20 entries per model.
            let bytes_per_model = 8 + 3 * 8 * (1 << 20);
            for (field, expected) in [
                ("batch_load_loads", loads),
                ("batch_load_hits", hits),
                ("batch_load_resident_models", models),
                ("batch_load_resident_bytes", models * bytes_per_model),
            ] {
                assert_eq!(body[field], expected, "SMTP store gauge {field}");
            }
        }
    };
    let result = std::panic::AssertUnwindSafe(async {
        check(0, 0, 0).await;
        let mut client = incoming::Client::begin(address, case, "").await;
        client.deliver().await;
        client.noop().await;
        check(1, 0, 1).await;
        client.deliver().await;
        client.noop().await;
        check(1, 1, 1).await;
        client.quit().await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while owner
                .query_one(
                    "SELECT count(*) FROM smtp_sessions WHERE remote_ip='127.0.0.1'",
                    &[],
                )
                .await
                .unwrap()
                .get::<_, i64>(0)
                != 0
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("closed SMTP session still registered");
        check(1, 1, 0).await;
    })
    .catch_unwind()
    .await;
    let _ = stop.send(true);
    smtp_task.await.unwrap().unwrap();
    gateway_task.abort();
    let _ = gateway_task.await;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE user_id=9348011",
            &[],
        )
        .await
        .unwrap();
    owner
        .execute("DELETE FROM admin_role_groups WHERE name=$1", &[&role])
        .await
        .unwrap();
    owner.batch_execute(cleanup).await.unwrap();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}
