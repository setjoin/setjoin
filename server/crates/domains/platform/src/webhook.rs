//! Webhook delivery executor and the `webhook-publications` and `webhook-retry`
//! workers (#302), a port of frozen Go's `mailserver/internal/webhook` over
//! `shared/webhook` and `shared/ssrf`.
//!
//! One [`Dispatcher`] per process. Its fixed executor (8 delivery tasks, a queue of 8, 16
//! admission tokens) starts lazily on the first submit or claim, so Rust request
//! handlers can dispatch without owning the durable workers. Durable rows are claimed
//! through `webhook_delivery_claim`. Best-effort events reserve the subscription and
//! event just before sending. Both settle through `webhook_delivery_settle`. The signing secret is opened per delivery through the process codec
//! (never copied into a claim); a subscription whose secret cannot be opened is skipped
//! (legacy) or settled retryable (durable), and nothing is sent. Outbound HTTP refuses
//! non-public addresses at dial time (the guard that also defeats DNS rebinding) and
//! never follows redirects.
//!
//! The workers are cross-tenant and use the worker credential only.
use crate::webhook_secret::sign;
use serde::Deserialize;
use serde_json::{value::RawValue, Value};
use setjoin_http_wire::json_string;
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub const PUBLICATIONS: &str = "webhook-publications";
pub const RETRY: &str = "webhook-retry";
/// Go's `deliveryTimeout`: one attempt (HTTP and log write).
pub const DELIVERY_TIMEOUT: Duration = Duration::from_secs(30);
/// Go's `retryTickInterval`, deliberately longer than a delivery.
pub const RETRY_TICK: Duration = Duration::from_secs(60);
pub const CLAIM_TIMEOUT: Duration = Duration::from_secs(5);
const SETTLEMENT_TIMEOUT: Duration = Duration::from_secs(5);
const BATCH: usize = 100;
const WORKERS: usize = 8;
const QUEUE: usize = WORKERS;
const POLL: Duration = Duration::from_secs(1);
const PRUNE_EVERY: Duration = Duration::from_secs(24 * 3600);

fn warn(what: &str, err: impl std::fmt::Display) {
    eprintln!("webhook: {what}: {err}");
}

/// A claim may be committed only after its rows fit the reserved capacity.
/// Dropping the handle before COMMIT releases the transaction without delivery.
pub trait WebhookTxHandle: Send {
    fn commit(self: Box<Self>) -> BoxFuture<'static, Result<(), String>>;
    fn rollback(self: Box<Self>) -> BoxFuture<'static, ()>;
}

pub type DurableClaim = (String, Box<dyn WebhookTxHandle>);

/// Bind one accepted delivery to the original subscription, event and bytes.
/// The owner changes at every claim, including reclaims by the same process.
#[derive(Clone)]
pub struct DeliveryLease {
    pub id: i64,
    pub owner: String,
    pub attempt: i32,
    pub operation: String,
    pub legacy: bool,
}

pub struct DeliveryTarget<'a> {
    pub subscription: i64,
    pub url: &'a str,
    pub event_id: &'a str,
    pub event_type: &'a str,
    pub body: &'a str,
    pub user: Option<i64>,
    pub mailbox: Option<i64>,
}

pub struct DeliveryOutcome<'a> {
    pub succeeded: bool,
    pub retryable: bool,
    pub code: i32,
    pub body: &'a str,
    pub latency: i32,
    pub error: &'a str,
}

pub trait WebhookStore: Send + Sync {
    fn load_subscription_secret<'a>(
        &'a self,
        subscription: i64,
    ) -> BoxFuture<'a, Result<String, String>>;

    fn matching_subscriptions<'a>(
        &'a self,
        types_json: &'a str,
        user: Option<i64>,
        mailbox: Option<i64>,
    ) -> BoxFuture<'a, Result<Vec<(i64, String)>, String>>;

    fn enqueue_durable_deliveries<'a>(
        &'a self,
        types_json: &'a str,
        event_id: &'a str,
        event_type: &'a str,
        body: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;

    fn claim_durable_tx<'a>(
        &'a self,
        worker_id: &'a str,
        reserved: i32,
        event_id: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Option<DurableClaim>, String>>;

    /// Revalidate an existing lease or acquire a fresh legacy lease before I/O.
    fn admit_delivery<'a>(
        &'a self,
        target: DeliveryTarget<'a>,
        lease: Option<&'a DeliveryLease>,
    ) -> BoxFuture<'a, Result<Option<DeliveryLease>, String>>;

    fn settle_delivery<'a>(
        &'a self,
        lease: &'a DeliveryLease,
        outcome: DeliveryOutcome<'a>,
    ) -> BoxFuture<'a, Result<bool, String>>;

    fn claim_publications<'a>(
        &'a self,
        worker_id: &'a str,
        limit: i32,
    ) -> BoxFuture<'a, Result<String, String>>;

    fn fail_publication<'a>(
        &'a self,
        pub_id: i64,
        worker_id: &'a str,
        error: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;

    fn fanout_and_complete_publication<'a>(
        &'a self,
        pub_id: i64,
        worker_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, String>>;

    fn prune_publications(&self) -> BoxFuture<'_, Result<(), String>>;
}

/// CloudEvents 1.0 envelope with a stable field order for delivery signatures.
pub struct CloudEvent {
    pub id: String,
    pub source: String,
    pub kind: String,
    pub time: String,
    pub data: Value,
    raw_data: Option<String>,
}

impl CloudEvent {
    pub fn with_raw_data(
        id: &str,
        source: &str,
        kind: &str,
        time: &str,
        raw: Option<&str>,
    ) -> Self {
        Self {
            id: id.into(),
            source: source.into(),
            kind: kind.into(),
            time: time.into(),
            data: Value::Null,
            raw_data: raw.map(str::to_owned),
        }
    }

    /// `NewCloudEvent`: `evt_` plus 13 random base-36 characters, RFC 3339 UTC time.
    pub fn new(source: &str, kind: &str, data: Value) -> Self {
        let random: [u8; 13] = rand::random();
        const ALPHABET: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
        let id: String = random
            .iter()
            .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
            .collect();
        Self {
            id: format!("evt_{id}"),
            source: source.into(),
            kind: kind.into(),
            time: jiff::Timestamp::now()
                .to_zoned(jiff::tz::TimeZone::UTC)
                .strftime("%Y-%m-%dT%H:%M:%SZ")
                .to_string(),
            data,
            raw_data: None,
        }
    }

    /// Preserve JSON text and the precision of raw publication payloads.
    pub fn marshal(&self) -> String {
        format!(
            "{{\"specversion\":\"1.0\",\"id\":{},\"source\":{},\"type\":{},\"time\":{},\"datacontenttype\":\"application/json\",\"data\":{}}}",
            json_string(&self.id),
            json_string(&self.source),
            json_string(&self.kind),
            json_string(&self.time),
            match &self.raw_data {
                Some(raw) => setjoin_http_wire::input::compact_json(raw).unwrap_or_else(|| "null".into()),
                None => self.data.to_string(),
            },
        )
    }
}

#[derive(Default)]
struct Breaker {
    failures: u32,
    last_failure: Option<Instant>,
    open: bool,
}

impl Breaker {
    pub fn success(&mut self) {
        self.failures = 0;
        self.open = false;
    }

    pub fn failure(&mut self) {
        self.failures += 1;
        self.last_failure = Some(Instant::now());
        if self.failures >= 10 {
            self.open = true;
        }
    }

    pub fn is_open(&mut self) -> bool {
        if !self.open {
            return false;
        }
        if self
            .last_failure
            .is_some_and(|t| t.elapsed() > Duration::from_secs(120))
        {
            self.open = false;
            self.failures = 0;
            return false;
        }
        true
    }
}

#[derive(Default)]
pub struct CircuitBreaker {
    inner: Mutex<HashMap<i64, Breaker>>,
}

impl CircuitBreaker {
    pub fn allow(&self, sub: i64) -> bool {
        let mut map = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        !map.entry(sub).or_default().is_open()
    }

    pub fn record_success(&self, sub: i64) {
        let mut map = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.entry(sub).or_default().success();
    }

    pub fn record_failure(&self, sub: i64) {
        let mut map = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.entry(sub).or_default().failure();
    }
}

fn uuid_v4() -> String {
    let mut b: [u8; 16] = rand::random();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

struct Task {
    pending: PendingTask,
    _permit: OwnedSemaphorePermit,
}

struct Executor {
    tx: mpsc::Sender<Task>,
    handles: Vec<tokio::task::JoinHandle<()>>,
}

/// A worker must have a permit for every claimed delivery. Never materialize
/// more records than the limit passed to the reducer.
fn decode_claims<T: serde::de::DeserializeOwned>(
    raw: &str,
    limit: usize,
) -> Result<Vec<T>, serde_json::Error> {
    use serde::de::{Deserializer, Error, IgnoredAny, SeqAccess, Visitor};
    use setjoin_contracts::json::Object;
    struct Batch<T>(usize, std::marker::PhantomData<T>);
    impl<'de, T: serde::de::DeserializeOwned> Visitor<'de> for Batch<T> {
        type Value = Vec<T>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "at most {} claims", self.0)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut rows: A) -> Result<Vec<T>, A::Error> {
            let mut out = Vec::new();
            for _ in 0..self.0 {
                let Some(Object(row)) = rows.next_element::<Object<T>>()? else {
                    return Ok(out);
                };
                out.push(row);
            }
            if rows.next_element::<IgnoredAny>()?.is_some() {
                return Err(A::Error::custom("claim exceeds reserved capacity"));
            }
            Ok(out)
        }
    }
    let mut decoder = serde_json::Deserializer::from_str(raw);
    let rows = decoder.deserialize_seq(Batch(limit, std::marker::PhantomData))?;
    decoder.end()?;
    Ok(rows)
}

#[derive(Deserialize)]
struct Claim {
    id: i64,
    operation: String,
    subscription_id: i64,
    event_id: String,
    event_type: String,
    request_body: Box<RawValue>,
    attempt: i32,
    url: String,
}

impl Claim {
    fn decode_batch(
        raw: &str,
        limit: usize,
        event_id: Option<&str>,
    ) -> Result<Vec<Self>, serde_json::Error> {
        let claims = decode_claims::<Self>(raw, limit)?;
        let mut ids = HashSet::new();
        if !claims.iter().all(|claim| {
            ids.insert(claim.id)
                && event_id.is_none_or(|id| id == claim.event_id)
                && claim.is_valid()
        }) {
            return Err(serde::de::Error::custom("invalid durable delivery claim"));
        }
        Ok(claims)
    }

    fn is_valid(&self) -> bool {
        let Ok(Value::Object(body)) =
            setjoin_contracts::json::parse_json(self.request_body.get().as_bytes())
        else {
            return false;
        };
        self.id > 0
            && self.subscription_id > 0
            && self.attempt > 0
            && !self.url.trim().is_empty()
            && !self.event_id.trim().is_empty()
            && !self.event_type.trim().is_empty()
            && body
                .get("id")
                .is_none_or(|id| id.as_str() == Some(self.event_id.as_str()))
            && body
                .get("type")
                .is_none_or(|kind| kind.as_str() == Some(self.event_type.as_str()))
            && setjoin_contracts::ids::parse_nonzero_uuid(&self.operation).as_deref()
                == Some(self.operation.as_str())
    }
}

struct PendingTask {
    sub: i64,
    url: String,
    secret: String,
    event_id: String,
    event_type: String,
    body: String,
    lease: Option<DeliveryLease>,
    user: Option<i64>,
    mailbox: Option<i64>,
}

impl PendingTask {
    fn into_task(self, permit: OwnedSemaphorePermit) -> Task {
        Task {
            pending: self,
            _permit: permit,
        }
    }
}

struct Inner {
    store: Arc<dyn WebhookStore>,
    client: reqwest::Client,
    breakers: CircuitBreaker,
    admission: Arc<Semaphore>,
    claim_turn: tokio::sync::Mutex<()>,
    executor: Mutex<Option<Executor>>,
    stopping: AtomicBool,
    guard_literals: bool,
}

#[derive(Clone)]
pub struct DispatcherRunner {
    inner: Arc<Inner>,
}

impl DispatcherRunner {
    pub fn with_client(
        store: Arc<dyn WebhookStore>,
        client: reqwest::Client,
        guard_literals: bool,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                store,
                client,
                breakers: CircuitBreaker::default(),
                admission: Arc::new(Semaphore::new(WORKERS + QUEUE)),
                claim_turn: tokio::sync::Mutex::new(()),
                executor: Mutex::new(None),
                stopping: AtomicBool::new(false),
                guard_literals,
            }),
        }
    }

    pub fn store(&self) -> &Arc<dyn WebhookStore> {
        &self.inner.store
    }

    fn ensure_started(&self) -> Option<mpsc::Sender<Task>> {
        let mut slot = self
            .inner
            .executor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.inner.stopping.load(Ordering::SeqCst) {
            return None;
        }
        if slot.is_none() {
            let (tx, rx) = mpsc::channel::<Task>(QUEUE);
            let rx = Arc::new(tokio::sync::Mutex::new(rx));
            let handles = (0..WORKERS)
                .map(|_| {
                    let (rx, me) = (rx.clone(), self.clone());
                    tokio::spawn(async move {
                        loop {
                            let next = rx.lock().await.recv().await;
                            let Some(task) = next else { return };
                            me.deliver(&task.pending).await;
                        }
                    })
                })
                .collect();
            *slot = Some(Executor { tx, handles });
        }
        slot.as_ref().map(|e| e.tx.clone())
    }

    pub async fn shutdown(&self) {
        self.inner.stopping.store(true, Ordering::SeqCst);
        let executor = self
            .inner
            .executor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(Executor { tx, handles }) = executor {
            drop(tx);
            for handle in handles {
                let _ = handle.await;
            }
        }
    }

    pub async fn quiesce(&self) {
        loop {
            if self.inner.admission.available_permits() == WORKERS + QUEUE {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn submit(&self, tasks: Vec<PendingTask>, durable: bool) -> usize {
        if tasks.is_empty() {
            return 0;
        }
        let Some(tx) = self.ensure_started() else {
            return 0;
        };
        let mut accepted = 0;
        for pending in tasks {
            let Ok(permit) = self.inner.admission.clone().try_acquire_owned() else {
                warn(
                    "delivery executor saturated",
                    format!("durable={durable} event_id={}", pending.event_id),
                );
                continue;
            };
            if tx.try_send(pending.into_task(permit)).is_ok() {
                accepted += 1;
            } else {
                warn("delivery executor saturated", format!("durable={durable}"));
            }
        }
        accepted
    }

    pub async fn dispatch(&self, event: &CloudEvent) {
        self.dispatch_scoped(event, None, None).await
    }

    pub async fn dispatch_for_user(&self, subject_user: i64, event: &CloudEvent) {
        self.dispatch_scoped(event, Some(subject_user), None).await
    }

    pub async fn dispatch_for_mailbox(&self, subject_user: i64, mailbox: i64, event: &CloudEvent) {
        self.dispatch_scoped(event, Some(subject_user), Some(mailbox))
            .await
    }

    async fn dispatch_scoped(&self, event: &CloudEvent, user: Option<i64>, mailbox: Option<i64>) {
        let body = event.marshal();
        let types = format!("[{}]", json_string(&event.kind));
        let rows = match self
            .inner
            .store
            .matching_subscriptions(&types, user, mailbox)
            .await
        {
            Ok(rows) => rows,
            Err(e) => return warn("query failed", e),
        };
        let mut pending = Vec::new();
        for (id, url) in rows {
            match self.secret_of(id).await {
                Ok(secret) => pending.push(PendingTask {
                    sub: id,
                    url,
                    secret,
                    event_id: event.id.clone(),
                    event_type: event.kind.clone(),
                    body: body.clone(),
                    lease: None,
                    user,
                    mailbox,
                }),
                Err(e) => warn(
                    "dispatch: signing secret unavailable, skipping subscription (fail-closed)",
                    format!("subscription_id={id}: {e}"),
                ),
            }
        }
        self.submit(pending, false);
    }

    async fn secret_of(&self, subscription: i64) -> Result<String, String> {
        self.inner
            .store
            .load_subscription_secret(subscription)
            .await
    }

    pub async fn enqueue_durable(&self, event: &CloudEvent) -> Result<(), String> {
        if event.id.trim().is_empty() || event.kind.trim().is_empty() {
            return Err("invalid durable event identity".into());
        }
        let body = event.marshal();
        let types = format!("[{}]", json_string(&event.kind));
        self.inner
            .store
            .enqueue_durable_deliveries(&types, &event.id, &event.kind, &body)
            .await?;
        self.claim_durable(Some(&event.id)).await;
        Ok(())
    }

    pub async fn deliver_pending_event(&self, event_id: &str) {
        self.claim_durable(Some(event_id)).await;
    }

    pub async fn retry_pending(&self) {
        self.claim_durable(None).await;
    }

    pub async fn claim_durable(&self, event_id: Option<&str>) -> usize {
        let _turn = self.inner.claim_turn.lock().await;
        let Some(tx) = self.ensure_started() else {
            return 0;
        };
        let mut permits = Vec::new();
        while permits.len() < BATCH {
            match self.inner.admission.clone().try_acquire_owned() {
                Ok(p) => permits.push(p),
                Err(_) => break,
            }
        }
        if permits.is_empty() {
            return 0;
        }
        let reserved = permits.len() as i32;
        let worker = uuid_v4();
        let claimed = tokio::time::timeout(
            CLAIM_TIMEOUT,
            self.inner
                .store
                .claim_durable_tx(&worker, reserved, event_id),
        )
        .await
        .unwrap_or_else(|_| Err("claim timed out".to_owned()));
        let (raw, claim_tx) = match claimed {
            Ok(Some(pair)) => pair,
            Ok(None) => return 0,
            Err(e) => {
                warn("delivery claim failed", e);
                return 0;
            }
        };
        let claims = match Claim::decode_batch(&raw, permits.len(), event_id) {
            Ok(c) => c,
            Err(e) => {
                drop(_turn);
                let _ = tokio::time::timeout(CLAIM_TIMEOUT, claim_tx.rollback()).await;
                warn("delivery claim decode failed", e);
                return 0;
            }
        };
        permits.truncate(claims.len());
        drop(_turn);
        // Release the turn before COMMIT, but don't read secrets or enqueue HTTP
        // until it succeeds. If acknowledgement was lost, the lease governs
        // recovery and the event ID remains stable for any subsequent retry.
        if !matches!(
            tokio::time::timeout(CLAIM_TIMEOUT, claim_tx.commit()).await,
            Ok(Ok(()))
        ) {
            warn("delivery claim not confirmed", "no delivery dispatched");
            return 0;
        }
        let mut accepted = 0;
        for claim in claims {
            let Some(permit) = permits.pop() else { break };
            let lease = DeliveryLease {
                id: claim.id,
                owner: worker.clone(),
                attempt: claim.attempt,
                operation: claim.operation,
                legacy: false,
            };
            let secret = match self.secret_of(claim.subscription_id).await {
                Ok(secret) => secret,
                Err(e) => {
                    warn(
                        "delivery: signing secret unavailable, failing delivery retryable (fail-closed, no HTTP)",
                        format!("subscription_id={} delivery_id={}: {e}", claim.subscription_id, claim.id),
                    );
                    self.complete(
                        &lease,
                        false,
                        true,
                        0,
                        "",
                        0,
                        &format!("signing secret unavailable: {e}"),
                    )
                    .await;
                    continue;
                }
            };
            let task = PendingTask {
                sub: claim.subscription_id,
                url: claim.url,
                secret,
                event_id: claim.event_id,
                event_type: claim.event_type,
                body: claim.request_body.get().to_owned(),
                lease: Some(lease),
                user: None,
                mailbox: None,
            }
            .into_task(permit);
            if tx.send(task).await.is_err() {
                break;
            }
            accepted += 1;
        }
        accepted
    }

    #[allow(clippy::too_many_arguments)]
    async fn complete(
        &self,
        lease: &DeliveryLease,
        succeeded: bool,
        retryable: bool,
        code: i32,
        body: &str,
        latency: i32,
        error: &str,
    ) {
        let delivery = lease.id;
        if delivery <= 0 {
            return;
        }
        let settle = self.inner.store.settle_delivery(
            lease,
            DeliveryOutcome {
                succeeded,
                retryable,
                code,
                body,
                latency,
                error,
            },
        );
        match tokio::time::timeout(SETTLEMENT_TIMEOUT, settle).await {
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => warn(
                "delivery settlement failed",
                format!("delivery_id={delivery} completed=false"),
            ),
            Ok(Err(e)) => warn(
                "delivery settlement failed",
                format!("delivery_id={delivery} operation={}: {e}", lease.operation),
            ),
            Err(_) => warn(
                "delivery settlement failed",
                format!(
                    "delivery_id={delivery} operation={}: timeout",
                    lease.operation
                ),
            ),
        }
    }

    async fn deliver(&self, task: &PendingTask) {
        if !self.inner.breakers.allow(task.sub) {
            warn(
                "circuit breaker open, skipping delivery",
                format!("subscription_id={}", task.sub),
            );
            if let Some(lease) = &task.lease {
                self.complete(lease, false, true, 0, "", 0, "circuit breaker open")
                    .await;
            }
            return;
        }
        let now = jiff::Timestamp::now().as_second();
        let signature = match sign(task.body.as_bytes(), &task.secret, now) {
            Ok(h) => h,
            Err(e) => {
                warn(
                    "delivery: signing secret rejected, failing delivery (fail-closed)",
                    format!("subscription_id={}: {e}", task.sub),
                );
                if let Some(lease) = &task.lease {
                    self.complete(lease, false, false, 0, "", 0, &e).await;
                }
                return;
            }
        };
        let request = match self
            .inner
            .client
            .post(&task.url)
            .header("Content-Type", "application/json")
            .header("X-Webhook-Signature", signature)
            .body(task.body.clone())
            .build()
        {
            Ok(r) => r,
            Err(e) => {
                if let Some(lease) = &task.lease {
                    self.complete(lease, false, false, 0, "", 0, &error_text(&task.url, &e))
                        .await;
                }
                return;
            }
        };
        let target = DeliveryTarget {
            subscription: task.sub,
            url: &task.url,
            event_id: &task.event_id,
            event_type: &task.event_type,
            body: &task.body,
            user: task.user,
            mailbox: task.mailbox,
        };
        let admission = self.inner.store.admit_delivery(target, task.lease.as_ref());
        let lease = match tokio::time::timeout(CLAIM_TIMEOUT, admission).await {
            Ok(Ok(Some(lease))) => lease,
            Ok(Ok(None)) => return,
            Ok(Err(e)) => return warn("delivery admission failed", e),
            Err(_) => return warn("delivery admission timed out", "no delivery dispatched"),
        };
        let start = Instant::now();
        let refused = self.inner.guard_literals
            && match request.url().host() {
                Some(url::Host::Ipv4(ip)) => setjoin_authz::ssrf::blocked(std::net::IpAddr::V4(ip)),
                Some(url::Host::Ipv6(ip)) => setjoin_authz::ssrf::blocked(std::net::IpAddr::V6(ip)),
                _ => false,
            };
        let response = if refused {
            Err(format!(
                "Post {}: dial tcp {}: URL is not allowed (must be http/https to a public host)",
                json_string(&task.url),
                request.url().host_str().unwrap_or("")
            ))
        } else {
            self.inner
                .client
                .execute(request)
                .await
                .map_err(|e| error_text(&task.url, &e))
        };
        let latency = start.elapsed().as_millis() as i32;
        let (mut status, mut code, mut body, mut error) =
            ("success", 0i32, String::new(), String::new());
        match response {
            Err(e) => {
                status = "failed";
                error = e;
            }
            Ok(mut response) => {
                code = i32::from(response.status().as_u16());
                let mut buf = Vec::with_capacity(1024);
                while buf.len() < 1024 {
                    match response.chunk().await {
                        Ok(Some(chunk)) => {
                            let take = chunk.len().min(1024 - buf.len());
                            buf.extend_from_slice(&chunk[..take]);
                        }
                        _ => break,
                    }
                }
                body = response_preview(buf);
                if code >= 500 || code == 429 {
                    status = "failed";
                } else if code >= 400 {
                    status = "exhausted";
                }
            }
        }
        self.complete(
            &lease,
            status == "success",
            status == "failed",
            code,
            &body,
            latency,
            &error,
        )
        .await;
        if status == "success" {
            self.inner.breakers.record_success(task.sub);
        } else {
            self.inner.breakers.record_failure(task.sub);
        }
    }
}

fn error_text(url: &str, error: &reqwest::Error) -> String {
    use std::error::Error;
    let mut parts = Vec::new();
    let mut source = error.source();
    while let Some(cause) = source {
        parts.push(cause.to_string());
        source = cause.source();
    }
    if parts.is_empty() {
        parts.push(error.to_string());
    }
    let cause = parts.join(": ");
    if cause.contains("URL is not allowed") {
        return format!(
            "Post {}: dial tcp: URL is not allowed (must be http/https to a public host)",
            json_string(url)
        );
    }
    format!("Post {}: {}", json_string(url), cause)
}

pub struct RetryWorkerRunner {
    dispatcher: DispatcherRunner,
}

impl RetryWorkerRunner {
    pub fn new(dispatcher: DispatcherRunner) -> Self {
        Self { dispatcher }
    }

    pub async fn tick(&self) {
        self.dispatcher.retry_pending().await;
        self.dispatcher.quiesce().await;
    }

    pub async fn run_until(self, stop: impl Future<Output = ()> + Send) {
        tokio::pin!(stop);
        let first = self.dispatcher.retry_pending();
        tokio::select! {biased; _ = &mut stop => return, _ = first => {}}
        let mut ticks =
            tokio::time::interval_at(tokio::time::Instant::now() + RETRY_TICK, RETRY_TICK);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {biased; _ = &mut stop => return, _ = ticks.tick() => {}}
            self.dispatcher.retry_pending().await;
        }
    }
}

#[derive(Deserialize)]
struct PublicationClaim {
    id: i64,
    event_id: String,
    attempt_count: i32,
}

pub struct PublicationWorkerRunner {
    dispatcher: DispatcherRunner,
    id: String,
    last_prune: Mutex<Option<Instant>>,
}

impl PublicationWorkerRunner {
    pub fn new(dispatcher: DispatcherRunner) -> Self {
        Self {
            dispatcher,
            id: uuid_v4(),
            last_prune: Mutex::new(None),
        }
    }

    pub async fn tick(&self) {
        self.drain().await;
        self.dispatcher.quiesce().await;
    }

    pub async fn run_until(self, stop: impl Future<Output = ()> + Send) {
        tokio::pin!(stop);
        tokio::select! {biased; _ = &mut stop => return, _ = self.drain() => {}}
        let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + POLL, POLL);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {biased; _ = &mut stop => return, _ = ticks.tick() => {}}
            tokio::select! {biased; _ = &mut stop => return, _ = self.drain() => {}}
        }
    }

    async fn drain(&self) {
        let store = self.dispatcher.store();
        let raw = match store.claim_publications(&self.id, BATCH as i32).await {
            Ok(raw) => raw,
            Err(e) => return warn("publication claim failed", e),
        };
        let claims: Vec<PublicationClaim> = match decode_claims(&raw, BATCH) {
            Ok(c) => c,
            Err(e) => return warn("publication claim decode failed", e),
        };
        for claim in claims {
            if claim.id <= 0
                || claim.event_id.trim().is_empty()
                || claim.attempt_count < 1
                || claim.attempt_count > 12
            {
                warn("publication returned invalid claim", "");
                continue;
            }
            match self.publish(&claim).await {
                Ok(()) => self.dispatcher.deliver_pending_event(&claim.event_id).await,
                Err(error) => {
                    let mut bounded = error;
                    if bounded.len() > 2048 {
                        let mut end = 2048;
                        while !bounded.is_char_boundary(end) {
                            end -= 1;
                        }
                        bounded.truncate(end);
                    }
                    if let Err(e) = store.fail_publication(claim.id, &self.id, &bounded).await {
                        warn(
                            "publication failure recording failed",
                            format!("publication_id={}: {e}", claim.id),
                        );
                    }
                }
            }
        }
        let due = self
            .last_prune
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_none_or(|t| t.elapsed() >= PRUNE_EVERY);
        if due {
            match store.prune_publications().await {
                Ok(()) => {
                    *self
                        .last_prune
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now())
                }
                Err(e) => warn("publication prune failed", e),
            }
        }
    }

    async fn publish(&self, claim: &PublicationClaim) -> Result<(), String> {
        let ok = self
            .dispatcher
            .store()
            .fanout_and_complete_publication(claim.id, &self.id)
            .await?;
        if ok {
            Ok(())
        } else {
            Err("publication lease lost before completion".into())
        }
    }
}

fn response_preview(bytes: Vec<u8>) -> String {
    if bytes.contains(&0) {
        return "[non-text response]".into();
    }
    match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(e) if e.as_bytes().len() == 1024 && e.utf8_error().error_len().is_none() => {
            let end = e.utf8_error().valid_up_to();
            let mut bytes = e.into_bytes();
            bytes.truncate(end);
            String::from_utf8(bytes).unwrap_or_default()
        }
        Err(_) => "[non-text response]".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publication_claims_require_named_fields() {
        let valid = r#"[{"id":1,"event_id":"event-1","attempt_count":1}]"#;
        assert!(decode_claims::<PublicationClaim>(valid, 1).is_ok());
        assert!(decode_claims::<PublicationClaim>(r#"[[1,"event-1",1]]"#, 1).is_err());
    }

    #[test]
    fn durable_claim_rejects_ambiguous_event_identity() {
        let raw = r#"[{"id":1,"operation":"5e51ec42-9584-4241-a0d9-61c3b7b9e09c",
            "subscription_id":2,"event_id":"event-3","event_type":"changed",
            "request_body":{"id":"other","id":"event-3"},
            "attempt":1,"url":"https://example.test"}]"#;
        assert!(Claim::decode_batch(raw, 1, None).is_err());
        let valid = raw.replace(r#""id":"other","#, "");
        assert!(Claim::decode_batch(&valid, 1, Some("event-3")).is_ok());
    }

    #[test]
    fn response_preview_preserves_text_and_never_invents_replacement_characters() {
        assert_eq!(
            response_preview("Hello 朋友".as_bytes().to_vec()),
            "Hello 朋友"
        );
        assert_eq!(response_preview(vec![0xff]), "[non-text response]");
        assert_eq!(response_preview(vec![0]), "[non-text response]");
        let mut prefix = vec![b'x'; 1023];
        prefix.push(0xe2);
        assert_eq!(response_preview(prefix), "x".repeat(1023));
    }

    #[test]
    fn breaker_opens_after_ten_failures_and_a_success_closes_it() {
        let mut breaker = Breaker::default();
        for _ in 0..9 {
            breaker.failure();
            assert!(!breaker.is_open());
        }
        breaker.failure();
        assert!(breaker.is_open());
        breaker.success();
        assert!(!breaker.is_open());
    }

    #[test]
    fn breaker_closes_again_after_two_minutes() {
        let mut breaker = Breaker::default();
        for _ in 0..10 {
            breaker.failure();
        }
        breaker.last_failure = Some(Instant::now() - Duration::from_secs(121));
        assert!(!breaker.is_open());
        assert_eq!(breaker.failures, 0);
    }

    #[test]
    fn cloud_event_has_stable_field_order_and_preserves_text() {
        let mut event = CloudEvent::new(
            "mailserver/auth",
            "user.updated",
            serde_json::json!({"z": 1, "a": "<b>&", "m": [true, null]}),
        );
        event.id = "evt_x".into();
        event.time = "2026-10-01T10:00:00Z".into();
        assert_eq!(
            event.marshal(),
            r#"{"specversion":"1.0","id":"evt_x","source":"mailserver/auth","type":"user.updated","time":"2026-10-01T10:00:00Z","datacontenttype":"application/json","data":{"a":"<b>&","m":[true,null],"z":1}}"#
        );
    }

    #[test]
    fn event_and_worker_ids_meet_delivery_contract() {
        let event = CloudEvent::new("s", "t", Value::Null);
        assert_eq!(event.id.len(), 17);
        assert!(event.id[4..]
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase()));
        let id = uuid_v4();
        assert_eq!(id.len(), 36);
        assert_eq!(&id[14..15], "4");
    }
}
