//! A durable claim cannot spend permits or read a signing secret before COMMIT.
use setjoin_platform::webhook::{
    BoxFuture, DeliveryLease, DeliveryOutcome, DeliveryTarget, DispatcherRunner, DurableClaim,
    WebhookStore, WebhookTxHandle,
};
use std::sync::{Arc, Mutex};

#[derive(Clone, Copy)]
enum Scenario {
    Malformed,
    InvalidField(&'static str, &'static str),
    OverCapacity,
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
            Scenario::Malformed => "{".into(),
            Scenario::InvalidField(field, raw) => {
                let mut late = claim.clone();
                late["id"] = serde_json::json!(2);
                late[field] = serde_json::from_str(raw).unwrap();
                serde_json::json!([claim, late]).to_string()
            }
            Scenario::OverCapacity => {
                serde_json::Value::Array(vec![claim; reserved as usize + 1]).to_string()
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
        panic!("uncommitted delivery must not call prune_publications")
    }
}

async fn assert_no_dispatch(scenario: Scenario, expected: &str) {
    setjoin_tls::install_default_provider();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let store = Arc::new(ClaimStore {
        scenario,
        calls: calls.clone(),
    });
    let dispatcher = DispatcherRunner::with_client(store, reqwest::Client::new(), true);
    assert_eq!(dispatcher.claim_durable(None).await, 0);
    assert_eq!(*calls.lock().unwrap(), vec![expected]);
    dispatcher.shutdown().await;
}

#[tokio::test]
async fn uncertain_webhook_commit_never_dispatches_or_loads_secrets() {
    assert_no_dispatch(Scenario::CommitFailed, "commit").await;
    assert_no_dispatch(Scenario::Timeout, "commit").await;
}

#[tokio::test]
async fn malformed_or_over_capacity_webhook_claims_roll_back() {
    assert_no_dispatch(Scenario::Malformed, "rollback").await;
    for (field, raw) in [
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
        assert_no_dispatch(Scenario::InvalidField(field, raw), "rollback").await;
    }
    assert_no_dispatch(Scenario::OverCapacity, "rollback").await;
}
