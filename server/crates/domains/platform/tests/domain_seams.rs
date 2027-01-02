use hyper::Method;
use setjoin_platform::http::{action, gate, Action};
use setjoin_platform::webhook::{CircuitBreaker, CloudEvent};

use setjoin_platform::secevents::{
    BoxFuture, Event, SecurityEventRunner, SecurityEventStore, Sink, SinkFuture,
};

use setjoin_platform::acme::retirement_error_os;
use setjoin_platform::health_alerts::{HealthAlertSink, HealthAlertsTracker};
use setjoin_platform::telemetry::{decode_report, TelemetryRateLimiter};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[test]
fn acme_retirement_guard_refuses_legacy_env_and_allows_cache_dir() {
    let clean = [
        ("TLS_AUTOCERT_CACHE_DIR", "/var/cache"),
        ("TLS_AUTOCERT_ROLLOUT", "false"),
    ];
    assert_eq!(retirement_error_os(clean), None);

    let bad = [
        ("ACME_EMAIL", "ops@example.com"),
        ("RUST_WORKERS_ON", "acme-renewal"),
    ];
    let err = retirement_error_os(bad).expect("must fail closed");
    assert!(err.contains("ACME_EMAIL"));
    assert!(err.contains("RUST_WORKERS_ON=acme-renewal"));
}

struct MockAlertSink(Mutex<Vec<(String, String, serde_json::Value)>>);
impl HealthAlertSink for MockAlertSink {
    fn emit<'a>(
        &'a self,
        source: &'a str,
        kind: &'a str,
        data: serde_json::Value,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        self.0
            .lock()
            .unwrap()
            .push((source.into(), kind.into(), data));
        Box::pin(async {})
    }
}

#[tokio::test]
async fn health_alerts_tracker_emits_only_on_ok_to_error_transitions() {
    let sink = Arc::new(MockAlertSink(Mutex::new(Vec::new())));
    let tracker = HealthAlertsTracker::new(sink.clone());
    tracker.observe(vec![("db".into(), "ok".into())]).await;
    assert_eq!(sink.0.lock().unwrap().len(), 0);
    tracker.observe(vec![("db".into(), "error".into())]).await;
    tracker.observe(vec![("db".into(), "error".into())]).await;
    assert_eq!(sink.0.lock().unwrap().len(), 1);
    tracker.observe(vec![("db".into(), "ok".into())]).await;
    tracker.observe(vec![("db".into(), "error".into())]).await;
    assert_eq!(sink.0.lock().unwrap().len(), 2);
}

#[test]
fn telemetry_requires_canonical_fields_and_enforces_per_device_quota() {
    let raw = br#"{"device_id":42,"app_version":"1.2.3","os_version":"macOS","crash_count":1,"uptime_hours":5,"feature_usage":{"a":1,"b":2}}"#;
    let (device_id, report) = decode_report(raw).expect("valid telemetry");
    assert_eq!(device_id, 42);
    assert_eq!(report.app_version, "1.2.3");
    assert_eq!(report.os_version, "macOS");
    assert_eq!((report.crash_count, report.uptime_hours), (1, 5));
    assert_eq!(report.feature_usage.get("a"), Some(&1));
    assert_eq!(report.feature_usage.get("b"), Some(&2));
    let (_, empty) = decode_report(br#"{"device_id":42}"#).expect("optional measurements");
    assert!(empty.feature_usage.is_empty());
    for invalid in [
        br#"{"device_id":42,"feature_usage":{"a":1},"FEATURE_USAGE":{"b":2}}"#.as_slice(),
        br#"{"device_id":42,"feature_usage":{"a":1},"FEATURE_USAGE":null}"#,
        br#"{"device_id":42,"feature_usage":{"a":1,"a":2}}"#,
        br#"{"device_id":42,"feature_usage":{"a":null}}"#,
        br#"{"device_id":42,"app_version":4}"#,
        br#"{"device_id":42} true"#,
        b"{\"device_id\":42,\"app_version\":\"\xff\"}",
    ] {
        assert!(decode_report(invalid).is_err());
    }

    let limiter = TelemetryRateLimiter::new(2, Duration::from_secs(60));
    assert!(limiter.admitted(42));
    assert!(limiter.admitted(42));
    assert!(!limiter.admitted(42));
}

#[test]
fn telemetry_denies_an_unrepresentable_quota_window() {
    let limiter = TelemetryRateLimiter::new(1, Duration::MAX);
    assert!(!limiter.admitted(42));
}

#[derive(Default)]
struct MockSecEventStore {
    current_generation: Option<i32>,
    cancel_on_claim: Option<tokio::sync::watch::Sender<bool>>,
    sweeps: Mutex<Vec<&'static str>>,
    attempted: Mutex<Vec<(i64, i32)>>,
    claimed: Mutex<Vec<(Event, i32)>>,
    settled_done: Mutex<Vec<(i64, i32)>>,
    settled_retry: Mutex<Vec<(i64, i32, String)>>,
}
impl SecurityEventStore for MockSecEventStore {
    fn claim(
        &self,
        _lease_secs: f64,
        _max_attempts: i32,
    ) -> BoxFuture<'_, Result<Option<(Event, i32)>, String>> {
        let next = {
            let mut g = self.claimed.lock().unwrap();
            if g.is_empty() {
                None
            } else {
                Some(g.remove(0))
            }
        };
        Box::pin(async move {
            if let Some(cancel) = &self.cancel_on_claim {
                cancel.send_replace(true);
            }
            Ok(next)
        })
    }
    fn settle_done(&self, id: i64, gen: i32) -> BoxFuture<'_, Result<u64, String>> {
        self.attempted.lock().unwrap().push((id, gen));
        if self
            .current_generation
            .is_some_and(|current| current != gen)
        {
            return Box::pin(async { Ok(0) });
        }
        self.settled_done.lock().unwrap().push((id, gen));
        Box::pin(async { Ok(1) })
    }
    fn settle_retry<'a>(
        &'a self,
        id: i64,
        gen: i32,
        _backoff_secs: f64,
        cause: &'a str,
    ) -> BoxFuture<'a, Result<u64, String>> {
        self.settled_retry
            .lock()
            .unwrap()
            .push((id, gen, cause.to_owned()));
        Box::pin(async { Ok(1) })
    }
    fn settle_fail<'a>(
        &'a self,
        _id: i64,
        _gen: i32,
        _cause: &'a str,
    ) -> BoxFuture<'a, Result<u64, String>> {
        Box::pin(async { Ok(1) })
    }
    fn terminalize_exhausted(
        &self,
        _max_attempts: i32,
        _limit: i64,
    ) -> BoxFuture<'_, Result<(), String>> {
        self.sweeps.lock().unwrap().push("exhausted");
        Box::pin(async { Ok(()) })
    }
    fn prune_delivered(&self) -> BoxFuture<'_, Result<u64, String>> {
        self.sweeps.lock().unwrap().push("prune");
        Box::pin(async { Ok(0) })
    }
}

struct MockSecSink;
impl Sink for MockSecSink {
    fn deliver(&self, ev: Event) -> SinkFuture<'_> {
        Box::pin(async move {
            if ev.id == 1 {
                Ok(())
            } else {
                Err("downstream down".into())
            }
        })
    }
}

#[tokio::test]
async fn secevents_runner_settles_done_and_retry_over_store_seam() {
    let store = MockSecEventStore {
        claimed: Mutex::new(vec![
            (
                Event {
                    id: 1,
                    event_type: "a".into(),
                    payload: "{}".into(),
                    attempts: 1,
                },
                10,
            ),
            (
                Event {
                    id: 2,
                    event_type: "b".into(),
                    payload: "{}".into(),
                    attempts: 2,
                },
                11,
            ),
        ]),
        ..Default::default()
    };
    let runner = SecurityEventRunner::new(store, Some(Arc::new(MockSecSink)));
    let (_tx, rx) = tokio::sync::watch::channel(false);
    runner.tick(&rx).await;
    let store = runner.store();
    assert_eq!(*store.settled_done.lock().unwrap(), vec![(1, 10)]);
    assert_eq!(store.settled_retry.lock().unwrap().len(), 1);
    assert_eq!(store.settled_retry.lock().unwrap()[0].0, 2);
    assert_eq!(store.settled_retry.lock().unwrap()[0].1, 11);
}

#[tokio::test]
async fn secevents_sweeps_require_a_live_sink_and_no_cancellation() {
    for (configured, cancelled) in [(false, false), (true, true), (true, false)] {
        let sink = configured.then(|| Arc::new(MockSecSink) as Arc<dyn Sink>);
        let runner = SecurityEventRunner::new(MockSecEventStore::default(), sink);
        let (_tx, rx) = tokio::sync::watch::channel(cancelled);
        assert!(!runner.terminalize_exhausted(&rx).await);
        assert!(!runner.prune_delivered(&rx).await);
        let sweeps = runner.store().sweeps.lock().unwrap();
        if configured && !cancelled {
            assert_eq!(*sweeps, ["exhausted", "prune"]);
        } else {
            assert!(sweeps.is_empty());
        }
    }
}

#[tokio::test]
async fn secevents_cancellation_during_claim_retries_without_starting_delivery() {
    struct CountingSink(Mutex<usize>);
    impl Sink for CountingSink {
        fn deliver(&self, _: Event) -> SinkFuture<'_> {
            *self.0.lock().unwrap() += 1;
            Box::pin(async { Ok(()) })
        }
    }

    let (tx, rx) = tokio::sync::watch::channel(false);
    let event = Event {
        id: 1,
        event_type: "changed".into(),
        payload: "{}".into(),
        attempts: 1,
    };
    let store = MockSecEventStore {
        cancel_on_claim: Some(tx),
        claimed: Mutex::new(vec![(event, 10)]),
        ..Default::default()
    };
    let sink = Arc::new(CountingSink(Mutex::new(0)));
    let runner = SecurityEventRunner::new(store, Some(sink.clone()));
    runner.tick(&rx).await;
    assert_eq!(*sink.0.lock().unwrap(), 0);
    assert!(runner.store().settled_done.lock().unwrap().is_empty());
    assert_eq!(
        *runner.store().settled_retry.lock().unwrap(),
        [(1, 10, "delivery cancelled: context canceled".to_owned())]
    );
}

#[tokio::test]
async fn secevents_cancellation_settles_only_the_current_claim() {
    struct StopOnDelivery(tokio::sync::watch::Sender<bool>);
    impl Sink for StopOnDelivery {
        fn deliver(&self, _: Event) -> SinkFuture<'_> {
            Box::pin(async move {
                self.0.send_replace(true);
                Ok(())
            })
        }
    }

    let event = |id| Event {
        id,
        event_type: "changed".into(),
        payload: "{}".into(),
        attempts: 1,
    };
    let store = MockSecEventStore {
        claimed: Mutex::new(vec![(event(1), 10), (event(2), 11)]),
        ..Default::default()
    };
    let (tx, rx) = tokio::sync::watch::channel(false);
    let runner = SecurityEventRunner::new(store, Some(Arc::new(StopOnDelivery(tx))));
    runner.tick(&rx).await;
    let store = runner.store();
    assert_eq!(*store.settled_done.lock().unwrap(), [(1, 10)]);
    assert_eq!(*store.claimed.lock().unwrap(), [(event(2), 11)]);
}

#[tokio::test]
async fn a_stale_delivery_cannot_complete_or_retry_the_new_lease() {
    let event = |attempts| Event {
        id: 1,
        event_type: "changed".into(),
        payload: "{}".into(),
        attempts,
    };
    let store = MockSecEventStore {
        claimed: Mutex::new(vec![(event(1), 10), (event(2), 11)]),
        current_generation: Some(11),
        ..Default::default()
    };
    let runner = SecurityEventRunner::new(store, Some(Arc::new(MockSecSink)));
    runner.drain_once().await;
    let store = runner.store();
    assert_eq!(*store.attempted.lock().unwrap(), [(1, 10), (1, 11)]);
    assert_eq!(*store.settled_done.lock().unwrap(), [(1, 11)]);
    assert!(store.settled_retry.lock().unwrap().is_empty());
}

use setjoin_platform::setup_control::{SetupControlRunner, SetupControlStore};

struct MockSetupStore {
    users: i64,
    domains: i64,
    finish: Result<(), String>,
}
impl SetupControlStore for MockSetupStore {
    fn user_count(&self) -> setjoin_platform::setup_control::BoxFuture<'_, Result<i64, String>> {
        let u = self.users;
        Box::pin(async move { Ok(u) })
    }
    fn domain_count(&self) -> setjoin_platform::setup_control::BoxFuture<'_, i64> {
        let d = self.domains;
        Box::pin(async move { d })
    }
    fn start_job<'a>(
        &'a self,
        _kind: &'a str,
    ) -> setjoin_platform::setup_control::BoxFuture<'a, Result<i64, String>> {
        Box::pin(async { Ok(1) })
    }
    fn restore_config<'a>(
        &'a self,
        _backup: &'a setjoin_backup::store::Store,
    ) -> setjoin_platform::setup_control::BoxFuture<'a, Result<i64, String>> {
        Box::pin(async { Ok(0) })
    }
    fn resolve_blob_target_key<'a>(
        &'a self,
        hash: &'a str,
    ) -> setjoin_platform::setup_control::BoxFuture<'a, String> {
        Box::pin(async move { format!("blobs/{hash}") })
    }
    fn finish_job<'a>(
        &'a self,
        _job: i64,
        _outcome: Option<&'a str>,
    ) -> setjoin_platform::setup_control::BoxFuture<'a, Result<(), String>> {
        Box::pin(async move { self.finish.clone() })
    }
}

#[tokio::test]
async fn setup_control_rejects_bad_token_and_populated_system() {
    let store = MockSetupStore {
        users: 3,
        domains: 1,
        finish: Ok(()),
    };
    let runner = SetupControlRunner::new(&store, None, "secret-setup-token");
    let request =
        |token: &str| hyper::Request::post("/setup/preflight").header("x-setup-token", token);
    let never_read = http_body_util::StreamBody::new(futures_util::stream::poll_fn(
        |_| -> std::task::Poll<Option<Result<hyper::body::Frame<bytes::Bytes>, std::io::Error>>> {
            panic!("setup must authorize before polling the body")
        },
    ));
    let response = runner
        .handle(request("wrong").body(never_read).unwrap())
        .await;
    assert_eq!(response.status(), 403);

    let payload =
        br#"{"provider":"posix","bucket":"b","access_key":"ak","secret_key":"sk","type":"full"}"#;
    let response = runner
        .handle(
            request("secret-setup-token")
                .body(http_body_util::Full::new(bytes::Bytes::from_static(
                    payload,
                )))
                .unwrap(),
        )
        .await;
    assert_eq!(response.status(), 409);
}

#[tokio::test]
async fn setup_restore_requires_confirmed_job_completion() {
    use http_body_util::{BodyExt, Full};
    use setjoin_backup::store::Store;

    let directory = tempfile::tempdir().unwrap();
    let bucket = directory.path().to_str().unwrap();
    let primary = Store::driver("posix", "", "", bucket, "", "").unwrap();
    let payload = serde_json::json!({
        "provider": "posix", "bucket": bucket, "type": "config",
        "access_key": "unused", "secret_key": "unused"
    });
    for (finish, status, label) in [
        (Ok(()), 200, "completed"),
        (Err("write failed".into()), 500, "failed"),
    ] {
        let store = MockSetupStore {
            users: 0,
            domains: 0,
            finish,
        };
        let runner = SetupControlRunner::new(&store, Some(&primary), "test");
        let request = hyper::Request::post("/setup/restore")
            .header("x-setup-token", "test")
            .body(Full::new(bytes::Bytes::from(payload.to_string())))
            .unwrap();
        let response = runner.handle(request).await;
        assert_eq!(response.status(), status);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let result: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(result["restore_job_id"], 1);
        assert_eq!(result["status"], label);
    }
}

#[test]
fn webhook_preserves_json_text_and_limits_failure_bursts() {
    let ev = CloudEvent::with_raw_data(
        "evt_1",
        "mailserver/gateway",
        "user.created",
        "2026-01-01T00:00:00Z",
        Some(r#"{"msg":"<a>"}"#),
    );
    let marshaled = ev.marshal();
    assert_eq!(
        marshaled,
        r#"{"specversion":"1.0","id":"evt_1","source":"mailserver/gateway","type":"user.created","time":"2026-01-01T00:00:00Z","datacontenttype":"application/json","data":{"msg":"<a>"}}"#
    );
    let precise = CloudEvent::with_raw_data(
        "evt_1",
        "s",
        "k",
        "2026-01-01T00:00:00Z",
        Some(r#"{"n": 9007199254740993}"#),
    );
    assert!(precise
        .marshal()
        .contains(r#""data":{"n":9007199254740993}"#));

    let breaker = CircuitBreaker::default();
    assert!(breaker.allow(1));
    for _ in 0..10 {
        breaker.record_failure(1);
    }
    assert!(!breaker.allow(1));
    breaker.record_success(1);
    assert!(breaker.allow(1));
}

#[path = "domain_seams/webhook.rs"]
mod webhook;

struct CorruptSource;

impl setjoin_platform::storage_runtime::MigrationSource for CorruptSource {
    fn download_source_to_file<'a>(
        &'a self,
        _key: &'a str,
        _minio_ref: &'a str,
        dest: &'a std::path::Path,
        _expected: u64,
        _stop: &'a tokio_util::sync::CancellationToken,
    ) -> BoxFuture<'a, Result<(u64, String), String>> {
        Box::pin(async move {
            tokio::fs::write(dest, b"bad").await.unwrap();
            Ok((3, "0".repeat(64)))
        })
    }
}

#[tokio::test]
async fn migration_rejects_corrupt_input_before_replacing_the_target() {
    use setjoin_platform::storage_runtime::StorageRuntime;
    let directory = tempfile::tempdir().unwrap();
    let target = setjoin_backup::store::Store::driver(
        "posix",
        "",
        "",
        directory.path().to_str().unwrap(),
        "",
        "",
    )
    .unwrap();
    let key = "1".repeat(64);
    target.put(&key, b"prior".to_vec()).await.unwrap();
    let stop = tokio_util::sync::CancellationToken::new();
    let result =
        StorageRuntime::copy_blob(&CorruptSource, &target, &key, &key, 3, &stop, true).await;
    assert!(result.is_err());
    assert_eq!(target.get(&key, 16).await.unwrap(), b"prior");
}

#[test]
fn http_route_classification_and_gates_match_f08_slices() {
    assert_eq!(
        action(&Method::GET, "/api/admin/system/health"),
        Some(Action::Health)
    );
    assert_eq!(
        action(&Method::PUT, "/api/admin/features/foo.bar"),
        Some(Action::FeatureSet)
    );
    assert_eq!(gate(Action::Health), setjoin_platform::SYSTEM_CONSOLE);
    assert_eq!(gate(Action::FeatureSet), setjoin_platform::SYSTEM_CONFIG);
}

#[test]
fn http_subrouter_actions_cover_jobs_webhooks_updates_and_terms() {
    use setjoin_platform::http::{jobs, terms, updates, webhooks};
    assert_eq!(
        jobs::action(&Method::GET, "/api/admin/storage/status"),
        Some(jobs::Action::StorageStatus)
    );
    assert_eq!(
        webhooks::action(&Method::POST, "/api/admin/webhooks"),
        Some(webhooks::Action::Create)
    );
    assert!(webhooks::valid_webhook_url(
        "https://hooks.example.org/events"
    ));
    assert!(!webhooks::valid_webhook_url("http://localhost/hook"));
    assert_eq!(
        updates::action(&Method::GET, "/api/updates/appcast"),
        Some(updates::Action::Appcast)
    );
    assert_eq!(
        terms::action(&Method::GET, "/setup/status"),
        Some(terms::Action::SetupStatus)
    );
}
