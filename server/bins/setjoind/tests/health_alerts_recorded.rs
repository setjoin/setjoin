//! Test health-history transitions through both the public HTTP route and the
//! admin evaluation, with one shared alert tracker and a signed webhook receiver.
use crate::common;
use crate::common::BoxError;
use crate::delivered::{self, Event};
use common::webhook_receiver::{self as hooks, Seen};
use serde_json::json;
use setjoin_conformance::harness::Db;
use setjoin_static::health::HealthGate;
use setjoin_worker_adapters::health_alerts::HealthAlerts;

enum Step {
    History(&'static [(&'static str, &'static str)]),
    Public,
    Admin,
}

/// Both cases rewrite the global `health_history` table: libtest's threads must take turns.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn health_alerts_on_ok_to_error_transitions() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("health-alerts") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    use Step::*;
    let seen: Seen = Seen::default();
    let hook = hooks::receiver(seen.clone()).await;
    // Expected alerts are listed on the evaluation that crosses a boundary.
    // Publishing the same persistent failure on either endpoint is a duplicate.
    let steps: [(Step, &[&str]); 13] = [
        (
            History(&[
                ("disk", "ok"),
                ("queue", "error"),
                ("cert", "warn"),
                ("zeta", "error"),
            ]),
            &[],
        ),
        (Public, &["queue", "zeta"]),
        (Public, &[]),
        (Admin, &[]),
        (History(&[("zeta", "ok"), ("disk", "error")]), &[]),
        (Admin, &["disk"]),
        (History(&[("zeta", "error")]), &[]),
        (Public, &["zeta"]),
        (History(&[("queue", "warn")]), &[]),
        (Public, &[]),
        (History(&[("queue", "error")]), &[]),
        (Admin, &["queue"]),
        (Public, &[]),
    ];
    let result = async {
        owner.batch_execute("DELETE FROM health_history").await?;
        hooks::clear(&owner).await?;
        let account = setjoin_conformance::fixture::account(&owner, "wh457-health").await?;
        for (path, scope, active, types) in [
            ("/alert", "organization", true, r#"["system.health_alert"]"#),
            ("/self", "self", true, r#"["system.health_alert"]"#),
            ("/other", "organization", true, r#"["user.updated"]"#),
            ("/inactive", "organization", false, r#"["system.health_alert"]"#),
        ] {
            hooks::subscribe(&owner, account.user, hook, path, types, scope, active).await?;
        }
        let outcome = async {
            let dispatcher = hooks::unguarded(db.worker_dsn())?;
            let alerts = HealthAlerts::new(dispatcher.clone());
            let observer = alerts.observer();
            let exec = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4)?;
            let mut expected = vec![];
            for (step, newly_failed) in steps {
                match step {
                    Public => {
                            let table = setjoind::RouteTable::default().with({ let __tx_app = exec.clone(); setjoin_http_adapters::surface::SurfaceRoute { tx_factory: crate::common::tx_factory_with(&__tx_app, &None::<setjoin_pg::WorkerPool>),
                                exec: __tx_app, worker: None, keys: std::sync::Arc::new(common::recovery_keys()),
                                issuer: "mailserver".into(), config: std::sync::Arc::new(setjoin_http_adapters::surface::SurfaceConfig::from_env()),
                                health: std::sync::Arc::new(HealthGate::new(false).with_alerts(observer.clone())),
                                fallback: None, discovery: None,
                            } });
                            let gateway = setjoind::Gateway::new(setjoind::Config { trusted_proxies: setjoin_http_adapters::TrustedProxies::parse("")?,
                                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT, edge_limit: None,
                            }, table)?;
                            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
                            let address = listener.local_addr()?;
                            let task = tokio::spawn(gateway.serve(listener));
                            let response = common::send(address, hyper::Request::builder().uri("/health").body(common::full(""))?).await;
                            assert_eq!(response.status(), hyper::StatusCode::SERVICE_UNAVAILABLE);
                            assert_eq!(serde_json::from_slice::<serde_json::Value>(&common::body_bytes(response).await)?,json!({"status":"error"}));
                            let metrics = common::send(address, hyper::Request::builder().uri("/_gateway/metrics").body(common::full(""))?).await;
                            let metrics = String::from_utf8(common::body_bytes(metrics).await.to_vec())?;
                            task.abort(); let _ = task.await;
                            assert!(setjoin_conformance::active_metrics(&metrics));
                        }
                        Admin => {
                            let role: i64 = owner
                                .query_one(
                                    "INSERT INTO admin_role_groups(name,permissions) VALUES('wh457-health-admin',ARRAY['domains.read']) \
                                     ON CONFLICT (name) DO UPDATE SET permissions=EXCLUDED.permissions RETURNING id",
                                    &[],
                                )
                                .await?
                                .get(0);
                            owner
                                .execute(
                                    "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1) ON CONFLICT DO NOTHING",
                                    &[&account.user, &role],
                                )
                                .await?;
                            let alert_worker = common::patient_worker(db.worker_dsn(), 2)?;
                            let factory = common::tx_factory(&exec, Some(&alert_worker));
                            let token = common::recovery_token_with(account.user, json!({"admin": true}));
                            let mut headers = hyper::HeaderMap::new();
                            headers.insert("authorization", format!("Bearer {token}").parse()?);
                            let auth = setjoin_authz::admit(
                                &exec,
                                &common::recovery_keys(),
                                "mailserver",
                                &headers,
                                "GET",
                                "/admin/health",
                                setjoin_authz::Scope::Member,
                            )
                            .await
                            .map_err(|e| format!("admit: {e:?}"))?;
                            let admin = factory
                                .mint_admin_from_authorized(&auth, "127.0.0.1")
                                .await
                                .map_err(|e| format!("mint admin: {e:?}"))?
                                .require_any_permission(&setjoin_platform::MAIL_CONSOLE)
                                .map_err(|e| format!("perm: {e:?}"))?;
                            setjoin_platform::health::evaluate(&factory, &admin, &[], "now", Some(&observer)).await;
                            let _ = owner
                                .execute("DELETE FROM admin_role_assignments WHERE role_group_id=$1", &[&role])
                                .await;
                            let _ = owner
                                .execute("DELETE FROM admin_role_groups WHERE id=$1", &[&role])
                                .await;
                        }
                    History(changes) => {
                        for (check,status) in changes {
                            owner.execute(
                                "INSERT INTO health_history(check_name,status,details) VALUES($1,$2,'fixture')",
                                &[&format!("wh457_{check}"),status],
                            ).await?;
                        }
                    }
                }
                dispatcher.quiesce().await;
                expected.extend_from_slice(newly_failed);
                let alerts = expected.iter().map(|check| Event {
                    id:None,source:"mailserver/gateway",kind:"system.health_alert",
                    data:json!({"check":format!("wh457_{check}"),"status":"failed"}),
                    paths:&["/alert"],
                }).collect();
                delivered::check(&owner,&seen,alerts).await?;
            }
            dispatcher.shutdown().await;
            Ok(())
        }
        .await;
        setjoin_conformance::fixture::remove(&owner, &account).await?;
        outcome
    }
    .await;
    let _ = hooks::clear(&owner).await;
    let _ = owner
        .batch_execute("DELETE FROM health_history WHERE check_name LIKE 'wh457_%'")
        .await;
    result
}

/// A failed live probe changes the public verdict. Only persisted checks
/// feed the tracker. A probe gate without a runner defers evaluation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_live_probe_is_an_error_verdict_but_not_an_alert() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    use setjoin_static::health::Outcome;
    use std::sync::{Arc, Mutex};
    let Some(db) = Db::for_case("health-probes") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    owner.batch_execute("DELETE FROM health_history").await?;
    owner.batch_execute("INSERT INTO health_history(check_name,status,details) VALUES ('wh457_probe_base','ok','fixture')").await?;
    let factory =
        setjoin_authz::principals::TxFactory::new(setjoin_pg::AppPool::from_dsn(db.app_dsn(), 2)?);
    let rows: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
    let observer: setjoin_static::health::Alerts = {
        let rows = rows.clone();
        Arc::new(move |checked| {
            rows.lock().unwrap().extend(checked);
            Box::pin(async {})
        })
    };
    let verdict = |failed: bool| {
        let probes: setjoin_static::health::Probes =
            Arc::new(move || Box::pin(async move { failed }));
        HealthGate::new(true)
            .with_alerts(observer.clone())
            .with_probes(probes)
    };
    let error = verdict(true).public(&factory).await;
    let ok = verdict(false).public(&factory).await;
    let deferred = HealthGate::new(true).public(&factory).await;
    owner
        .batch_execute("DELETE FROM health_history WHERE check_name LIKE 'wh457_%'")
        .await?;
    assert_eq!(
        error,
        Outcome::Json {
            status: 503,
            overall: "error"
        }
    );
    assert_eq!(
        ok,
        Outcome::Json {
            status: 200,
            overall: "ok"
        }
    );
    assert_eq!(deferred, Outcome::Defer);
    assert_eq!(rows.lock().unwrap().len(), 2);
    assert!(rows
        .lock()
        .unwrap()
        .iter()
        .all(|(check, status)| check == "wh457_probe_base" && status == "ok"));
    Ok(())
}
