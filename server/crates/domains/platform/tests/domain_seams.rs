use hyper::Method;
use setjoin_platform::acme::retirement_error_os;
use setjoin_platform::health_alerts::{HealthAlertSink, HealthAlertsTracker};
use setjoin_platform::http::{action, gate, Action};
use setjoin_platform::secevents::{
    BoxFuture, Event, SecurityEventRunner, SecurityEventStore, Sink, SinkFuture,
};
use setjoin_platform::telemetry::{decode_report, TelemetryRateLimiter};
use setjoin_platform::webhook::{CircuitBreaker, CloudEvent};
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
fn telemetry_decode_and_rate_limiter_follow_go_contract() {
    let raw = br#"{"device_id":42,"app_version":"1.2.3","os_version":"macOS","crash_count":1,"uptime_hours":5,"feature_usage":{"a":1},"FEATURE_USAGE":{"b":2}}"#;
    let (device_id, report) = decode_report(raw).expect("valid telemetry");
    assert_eq!(device_id, 42);
    assert_eq!(report.app_version, "1.2.3");
    assert_eq!(report.feature_usage.get("a"), Some(&1));
    assert_eq!(report.feature_usage.get("b"), Some(&2));
    let cleared = br#"{"device_id":42,"feature_usage":{"a":1},"FEATURE_USAGE":null}"#;
    let (_, cleared_report) = decode_report(cleared).expect("null clears map");
    assert!(cleared_report.feature_usage.is_empty());

    let limiter = TelemetryRateLimiter::new(2, Duration::from_secs(60));
    assert!(limiter.admitted(42));
    assert!(limiter.admitted(42));
    assert!(!limiter.admitted(42));
}

#[test]
fn webhook_cloud_event_and_circuit_breaker_follow_go_contract() {
    let ev = CloudEvent::with_raw_data(
        "evt_1",
        "mailserver/gateway",
        "user.created",
        "2026-01-01T00:00:00Z",
        Some(r#"{"msg":"<a>"}"#),
    );
    let marshaled = ev.marshal();
    assert!(marshaled.contains(r#""id":"evt_1""#));
    assert!(marshaled.contains(r#"\u003ca\u003e"#));

    let breaker = CircuitBreaker::default();
    assert!(breaker.allow(1));
    for _ in 0..10 {
        breaker.record_failure(1);
    }
    assert!(!breaker.allow(1));
    breaker.record_success(1);
    assert!(breaker.allow(1));
}

struct MockSecEventStore {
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
        Box::pin(async move { Ok(next) })
    }
    fn settle_done(&self, id: i64, gen: i32) -> BoxFuture<'_, Result<u64, String>> {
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
        Box::pin(async { Ok(()) })
    }
    fn prune_delivered(
        &self,
        _retention_secs: f64,
        _limit: i64,
    ) -> BoxFuture<'_, Result<u64, String>> {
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
    let store = Arc::new(MockSecEventStore {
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
        settled_done: Mutex::new(Vec::new()),
        settled_retry: Mutex::new(Vec::new()),
    });
    let runner = SecurityEventRunner::new(store.clone(), Some(Arc::new(MockSecSink)));
    let (_tx, rx) = tokio::sync::watch::channel(false);
    runner.tick(&rx).await;
    assert_eq!(*store.settled_done.lock().unwrap(), vec![(1, 10)]);
    assert_eq!(store.settled_retry.lock().unwrap().len(), 1);
    assert_eq!(store.settled_retry.lock().unwrap()[0].0, 2);
}

use setjoin_platform::setup_control::{SetupControlRunner, SetupControlStore};

struct MockSetupStore {
    users: i64,
    domains: i64,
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
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn setup_control_rejects_bad_token_and_populated_system() {
    let runner = SetupControlRunner::new(
        Arc::new(MockSetupStore {
            users: 3,
            domains: 1,
        }),
        None,
        "secret-setup-token".into(),
    );
    let r = runner
        .handle_parts(&Method::POST, "/setup/preflight", "wrong", Some(b"{}"))
        .await;
    assert_eq!(r.status(), 403);

    let payload =
        br#"{"provider":"posix","bucket":"b","access_key":"ak","secret_key":"sk","type":"full"}"#;
    let r = runner
        .handle_parts(
            &Method::POST,
            "/setup/preflight",
            "secret-setup-token",
            Some(payload),
        )
        .await;
    assert_eq!(r.status(), 409);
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
