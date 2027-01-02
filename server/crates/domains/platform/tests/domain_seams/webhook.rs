//! A durable claim cannot spend permits or read a signing secret before COMMIT.
use setjoin_platform::webhook::{
    BoxFuture, CloudEvent, DeliveryLease, DeliveryOutcome, DeliveryTarget, DispatcherRunner,
    DurableClaim, PublicationWorkerRunner, WebhookStore, WebhookTxHandle,
};
use std::sync::{Arc, Mutex};

#[derive(Clone, Copy)]
enum Scenario {
    BlankPublication,
    Malformed,
    PositionalRow,
    InvalidField(&'static str, &'static str),
    OverCapacity,
    Pending,
    CommitFailed,
    Timeout,
}

struct ClaimTx {
    scenario: Scenario,
    calls: Arc<Mutex<Vec<&'static str>>>,
}

impl WebhookTxHandle for ClaimTx {
    fn commit(self: Box<Self>) -> BoxFuture<'static, Result<(), String>> {
        Box::pin(async move {
            self.calls.lock().unwrap().push("commit");
            match self.scenario {
                Scenario::CommitFailed => Err("commit failed".into()),
                Scenario::Timeout => std::future::pending().await,
                _ => panic!("invalid delivery batch must roll back"),
            }
        })
    }
    fn rollback(self: Box<Self>) -> BoxFuture<'static, ()> {
        Box::pin(async move { self.calls.lock().unwrap().push("rollback") })
    }
}
struct ClaimStore {
    scenario: Scenario,
    calls: Arc<Mutex<Vec<&'static str>>>,
}

impl WebhookStore for ClaimStore {
    fn load_subscription_secret<'a>(
        &'a self,
        _subscription: i64,
    ) -> BoxFuture<'a, Result<String, String>> {
        panic!("uncommitted delivery must not call load_subscription_secret")
    }

    fn matching_subscriptions<'a>(
        &'a self,
        _types_json: &'a str,
        _user: Option<i64>,
        _mailbox: Option<i64>,
    ) -> BoxFuture<'a, Result<Vec<(i64, String)>, String>> {
        panic!("uncommitted delivery must not call matching_subscriptions")
    }

    fn enqueue_durable_deliveries<'a>(
        &'a self,
        _types_json: &'a str,
        _event_id: &'a str,
        _event_type: &'a str,
        _body: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        panic!("uncommitted delivery must not call enqueue_durable_deliveries")
    }

    fn claim_durable_tx<'a>(
        &'a self,
        _worker_id: &'a str,
        reserved: i32,
        _event_id: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Option<DurableClaim>, String>> {
        let claim = serde_json::json!({"id":1,"operation":"5e51ec42-9584-4241-a0d9-61c3b7b9e09c","subscription_id":2,"event_id":"event-3","event_type":"system.health_alert","request_body":{},"attempt":1,"url":"https://unused.invalid"});
        let raw = match self.scenario {
            Scenario::BlankPublication => panic!("blank publication reached delivery"),
            Scenario::Pending => {
                self.calls.lock().unwrap().push("claim");
                return Box::pin(std::future::pending());
            }
            Scenario::Malformed => "{".into(),
            Scenario::PositionalRow => serde_json::json!([
                claim,
                [
                    2,
                    "5e51ec42-9584-4241-a0d9-61c3b7b9e09d",
                    3,
                    "event-4",
                    "system.health_alert",
                    {},
                    1,
                    "https://unused.invalid"
                ]
            ])
            .to_string(),
            Scenario::InvalidField(field, raw) => {
                let mut late = claim.clone();
                late["id"] = serde_json::json!(2);
                late[field] = serde_json::from_str(raw).unwrap();
                serde_json::json!([claim, late]).to_string()
            }
            Scenario::OverCapacity => {
                let mut claims = vec![claim; reserved as usize + 1];
                for (index, row) in claims.iter_mut().enumerate() {
                    row["id"] = serde_json::json!(index + 1);
                }
                serde_json::Value::Array(claims).to_string()
            }
            Scenario::CommitFailed | Scenario::Timeout => serde_json::json!([claim]).to_string(),
        };
        let tx: Box<dyn WebhookTxHandle> = Box::new(ClaimTx {
            scenario: self.scenario,
            calls: self.calls.clone(),
        });
        Box::pin(async move { Ok(Some((raw, tx))) })
    }

    fn admit_delivery<'a>(
        &'a self,
        _target: DeliveryTarget<'a>,
        _lease: Option<&'a DeliveryLease>,
    ) -> BoxFuture<'a, Result<Option<DeliveryLease>, String>> {
        panic!("uncommitted delivery must not be admitted")
    }

    fn settle_delivery<'a>(
        &'a self,
        _lease: &'a DeliveryLease,
        _outcome: DeliveryOutcome<'a>,
    ) -> BoxFuture<'a, Result<bool, String>> {
        panic!("uncommitted delivery must not be settled")
    }

    fn claim_publications<'a>(
        &'a self,
        _worker_id: &'a str,
        _limit: i32,
    ) -> BoxFuture<'a, Result<String, String>> {
        if matches!(self.scenario, Scenario::BlankPublication) {
            self.calls.lock().unwrap().push("publication");
            return Box::pin(async {
                Ok(r#"[{"id":1,"event_id":"  ","attempt_count":1}]"#.into())
            });
        }
        panic!("uncommitted delivery must not call claim_publications")
    }

    fn fail_publication<'a>(
        &'a self,
        _pub_id: i64,
        _worker_id: &'a str,
        _error: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        panic!("uncommitted delivery must not call fail_publication")
    }

    fn fanout_and_complete_publication<'a>(
        &'a self,
        _pub_id: i64,
        _worker_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, String>> {
        panic!("uncommitted delivery must not call fanout_and_complete_publication")
    }

    fn prune_publications(&self) -> BoxFuture<'_, Result<(), String>> {
        if matches!(self.scenario, Scenario::BlankPublication) {
            self.calls.lock().unwrap().push("prune");
            return Box::pin(async { Ok(()) });
        }
        panic!("uncommitted delivery must not call prune_publications")
    }
}

#[tokio::test]
async fn blank_event_identity_never_reaches_durable_enqueue_or_publication_fanout() {
    setjoin_tls::install_default_provider();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let store = Arc::new(ClaimStore {
        scenario: Scenario::BlankPublication,
        calls: calls.clone(),
    });
    let dispatcher = DispatcherRunner::with_client(store, reqwest::Client::new(), true);
    for (id, kind) in [("  ", "user.updated"), ("event-1", "\t")] {
        let mut event = CloudEvent::new("test", kind, serde_json::Value::Null);
        event.id = id.into();
        assert!(dispatcher.enqueue_durable(&event).await.is_err());
    }
    PublicationWorkerRunner::new(dispatcher).tick().await;
    assert_eq!(*calls.lock().unwrap(), ["publication", "prune"]);
}

async fn assert_no_dispatch(scenario: Scenario, expected: &str, event_id: Option<&str>) {
    setjoin_tls::install_default_provider();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let store = Arc::new(ClaimStore {
        scenario,
        calls: calls.clone(),
    });
    let dispatcher = DispatcherRunner::with_client(store, reqwest::Client::new(), true);
    assert_eq!(dispatcher.claim_durable(event_id).await, 0);
    assert_eq!(*calls.lock().unwrap(), vec![expected]);
    dispatcher.shutdown().await;
}

#[tokio::test]
async fn shutdown_refuses_a_waiting_claim_before_it_reaches_the_store() {
    setjoin_tls::install_default_provider();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let store = Arc::new(ClaimStore {
        scenario: Scenario::Pending,
        calls: calls.clone(),
    });
    let dispatcher = DispatcherRunner::with_client(store, reqwest::Client::new(), true);
    let mut active = Box::pin(dispatcher.claim_durable(None));
    let mut waiting = Box::pin(dispatcher.claim_durable(None));
    assert!(futures_util::poll!(&mut active).is_pending());
    assert!(futures_util::poll!(&mut waiting).is_pending());
    let mut shutdown = Box::pin(dispatcher.shutdown());
    assert!(futures_util::poll!(&mut shutdown).is_pending());
    drop(active);
    assert_eq!(waiting.await, 0);
    shutdown.await;
    assert_eq!(*calls.lock().unwrap(), ["claim"]);
}

#[tokio::test]
async fn uncertain_webhook_commit_never_dispatches_or_loads_secrets() {
    assert_no_dispatch(Scenario::CommitFailed, "commit", None).await;
    assert_no_dispatch(Scenario::Timeout, "commit", None).await;
}

#[tokio::test]
async fn malformed_or_over_capacity_webhook_claims_roll_back() {
    assert_no_dispatch(Scenario::Malformed, "rollback", None).await;
    assert_no_dispatch(Scenario::PositionalRow, "rollback", None).await;
    for (field, raw) in [
        ("id", "1"),
        ("operation", r#""invalid""#),
        ("request_body", "[]"),
        ("request_body", "null"),
        ("request_body", r#"{"id":"other"}"#),
        ("request_body", r#"{"type":"other"}"#),
        ("request_body", r#"{"type":null}"#),
        ("event_id", r#""""#),
        ("event_id", r#""  ""#),
        ("event_type", r#""""#),
        ("event_type", r#""  ""#),
        ("url", r#""  ""#),
    ] {
        assert_no_dispatch(Scenario::InvalidField(field, raw), "rollback", None).await;
    }
    assert_no_dispatch(Scenario::OverCapacity, "rollback", None).await;
    assert_no_dispatch(
        Scenario::InvalidField("event_id", r#""event-4""#),
        "rollback",
        Some("event-3"),
    )
    .await;
}
