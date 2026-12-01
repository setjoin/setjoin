//! Webhook delivery executor, SSRF client, CloudEvent marshalling, and workers (#302).
use crate::webhook_secret::{sign, SecretCodec};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde::Deserialize;
use serde_json::{value::RawValue, Value};
use setjoin_http_wire::go_string;
use std::{
    collections::HashMap,
    future::Future,
    net::SocketAddr,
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

pub trait WebhookTxHandle: Send {
    fn commit(self: Box<Self>) -> BoxFuture<'static, Result<(), String>>;
    fn rollback(self: Box<Self>) -> BoxFuture<'static, ()>;
}

pub trait WebhookStore: Send + Sync {
    fn load_subscription_secret<'a>(
        &'a self,
        codec: Option<&'a SecretCodec>,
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
    ) -> BoxFuture<'a, Result<Option<(String, Box<dyn WebhookTxHandle>)>, String>>;

    #[allow(clippy::too_many_arguments)]
    fn complete_durable<'a>(
        &'a self,
        delivery: i64,
        worker_id: &'a str,
        succeeded: bool,
        retryable: bool,
        code: i32,
        body: &'a str,
        latency: i32,
        error: &'a str,
    ) -> BoxFuture<'a, Result<bool, String>>;

    #[allow(clippy::too_many_arguments)]
    fn log_delivery<'a>(
        &'a self,
        sub: i64,
        event_id: &'a str,
        event_type: &'a str,
        body: &'a str,
        code: i32,
        resp_body: &'a str,
        latency: i32,
        attempt: i32,
        status: &'a str,
        error: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;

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

/// Dial-time DNS filter (`ssrf.SafeHTTPClient`): resolves through the system resolver and keeps
/// only globally routable addresses, returning an empty list (which reqwest rejects) if none pass.
struct PublicOnly;

impl Resolve for PublicOnly {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let found: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .filter(|a| !setjoin_authz::ssrf::blocked(a.ip()))
                .collect();
            if found.is_empty() {
                return Err("URL is not allowed (must be http/https to a public host)".into());
            }
            Ok(Box::new(found.into_iter()) as Addrs)
        })
    }
}

/// Go's `ssrf.SafeHTTPClient(timeout)`: public addresses only, no proxy, redirects not followed.
pub fn safe_http_client(timeout: Duration) -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .dns_resolver(Arc::new(PublicOnly))
        .connect_timeout(Duration::from_secs(10))
        .timeout(timeout)
        .build()
        .expect("ssrf client")
}

/// A CloudEvents 1.0 envelope (`shared/webhook.CloudEvent`).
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
        let mut random = [0u8; 13];
        getrandom::getrandom(&mut random).expect("system randomness");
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

    /// `json.Marshal`: struct field order, map keys sorted, HTML-escaped strings.
    pub fn marshal(&self) -> String {
        format!(
            "{{\"specversion\":\"1.0\",\"id\":{},\"source\":{},\"type\":{},\"time\":{},\"datacontenttype\":\"application/json\",\"data\":{}}}",
            go_string(&self.id),
            go_string(&self.source),
            go_string(&self.kind),
            go_string(&self.time),
            match &self.raw_data {
                Some(raw) => go_compact(raw),
                None => go_value(&self.data),
            },
        )
    }
}

fn go_compact(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let (mut in_string, mut escaped) = (false, false);
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            } else if matches!(b, b'<' | b'>' | b'&') {
                out.push_str(&format!("\\u{:04x}", b));
                i += 1;
                continue;
            } else if b == 0xE2
                && bytes.get(i + 1) == Some(&0x80)
                && matches!(bytes.get(i + 2), Some(0xA8 | 0xA9))
            {
                out.push_str(&format!("\\u202{:x}", bytes[i + 2] - 0xA0));
                i += 3;
                continue;
            }
        } else if b == b'"' {
            in_string = true;
        } else if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
            continue;
        }
        let width = match b {
            0..=0x7F => 1,
            0xC0..=0xDF => 2,
            0xE0..=0xEF => 3,
            _ => 4,
        };
        out.push_str(&raw[i..i + width]);
        i += width;
    }
    out
}

fn go_value(value: &Value) -> String {
    match value {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) if n.is_f64() => go_f64(n.as_f64().unwrap_or_default()),
        Value::Number(n) => n.to_string(),
        Value::String(s) => go_string(s),
        Value::Array(items) => format!(
            "[{}]",
            items.iter().map(go_value).collect::<Vec<_>>().join(",")
        ),
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            format!(
                "{{{}}}",
                keys.iter()
                    .map(|k| format!("{}:{}", go_string(k), go_value(&map[*k])))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
    }
}

fn go_f64(f: f64) -> String {
    let abs = f.abs();
    if abs != 0.0 && (abs < 1e-6 || abs >= 1e21) {
        let text = format!("{f:e}");
        let (mantissa, exponent) = text.split_once('e').unwrap_or((&text, "0"));
        let exponent: i32 = exponent.parse().unwrap_or(0);
        let sign = if exponent < 0 { '-' } else { '+' };
        return format!("{mantissa}e{sign}{}", exponent.abs());
    }
    format!("{f}")
}

#[derive(Default)]
pub struct Breaker {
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
        let mut map = self.inner.lock().expect("breakers");
        !map.entry(sub).or_default().is_open()
    }

    pub fn record_success(&self, sub: i64) {
        let mut map = self.inner.lock().expect("breakers");
        map.entry(sub).or_default().success();
    }

    pub fn record_failure(&self, sub: i64) {
        let mut map = self.inner.lock().expect("breakers");
        map.entry(sub).or_default().failure();
    }
}

pub fn uuid_v4() -> String {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).expect("system randomness");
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
    sub: i64,
    url: String,
    secret: String,
    event_id: String,
    event_type: String,
    body: String,
    attempt: i32,
    durable: Option<i64>,
    _permit: OwnedSemaphorePermit,
}

struct Executor {
    tx: mpsc::Sender<Task>,
    handles: Vec<tokio::task::JoinHandle<()>>,
}

#[derive(Deserialize)]
struct Claim {
    id: i64,
    subscription_id: i64,
    event_id: String,
    event_type: String,
    request_body: Box<RawValue>,
    attempt: i32,
    url: String,
}

struct PendingTask {
    sub: i64,
    url: String,
    secret: String,
    event_id: String,
    event_type: String,
    body: String,
    attempt: i32,
}

impl PendingTask {
    fn into_task(self, permit: OwnedSemaphorePermit, durable: Option<i64>) -> Task {
        Task {
            sub: self.sub,
            url: self.url,
            secret: self.secret,
            event_id: self.event_id,
            event_type: self.event_type,
            body: self.body,
            attempt: self.attempt,
            durable,
            _permit: permit,
        }
    }
}

struct Inner {
    store: Arc<dyn WebhookStore>,
    codec: Option<SecretCodec>,
    client: reqwest::Client,
    breakers: CircuitBreaker,
    worker_id: String,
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
    pub fn new(store: Arc<dyn WebhookStore>, codec: Option<SecretCodec>) -> Self {
        Self::with_client(store, codec, safe_http_client(DELIVERY_TIMEOUT), true)
    }

    pub fn unguarded_for_tests(store: Arc<dyn WebhookStore>, codec: Option<SecretCodec>) -> Self {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .timeout(DELIVERY_TIMEOUT)
            .build()
            .expect("webhook client");
        Self::with_client(store, codec, client, false)
    }

    fn with_client(
        store: Arc<dyn WebhookStore>,
        codec: Option<SecretCodec>,
        client: reqwest::Client,
        guard_literals: bool,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                store,
                codec,
                client,
                breakers: CircuitBreaker::default(),
                worker_id: uuid_v4(),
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
        if self.inner.stopping.load(Ordering::SeqCst) {
            return None;
        }
        let mut slot = self.inner.executor.lock().expect("executor");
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
                            me.deliver(&task).await;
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
        let executor = self.inner.executor.lock().expect("executor").take();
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
            if tx.try_send(pending.into_task(permit, None)).is_ok() {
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
        let types = format!("[{}]", go_string(&event.kind));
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
                    attempt: 1,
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
            .load_subscription_secret(self.inner.codec.as_ref(), subscription)
            .await
    }

    pub async fn enqueue_durable(&self, event: &CloudEvent) -> Result<(), String> {
        let body = event.marshal();
        let types = format!("[{}]", go_string(&event.kind));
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
        let Some(tx) = self.ensure_started() else {
            return 0;
        };
        let _turn = self.inner.claim_turn.lock().await;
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
        let worker = self.inner.worker_id.clone();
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
        let claims: Vec<Claim> = match serde_json::from_str(&raw) {
            Ok(c) => c,
            Err(e) => {
                claim_tx.rollback().await;
                warn("delivery claim decode failed", e);
                return 0;
            }
        };
        permits.truncate(claims.len());
        drop(_turn);
        let committed = tokio::time::timeout(CLAIM_TIMEOUT, claim_tx.commit()).await;
        match committed {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                warn("delivery claim commit outcome unknown, dispatching", &e);
            }
            Err(_) => {
                warn(
                    "delivery claim commit outcome unknown, dispatching",
                    "timeout",
                );
            }
        }
        let mut accepted = 0;
        for claim in claims {
            let Some(permit) = permits.pop() else { break };
            let event_ok = matches!(
                serde_json::from_str::<Value>(claim.request_body.get()),
                Ok(Value::Object(_) | Value::Null)
            );
            if claim.id <= 0 || claim.subscription_id <= 0 || claim.attempt < 1 || !event_ok {
                self.complete_durable(
                    claim.id,
                    false,
                    false,
                    0,
                    "",
                    0,
                    "invalid durable delivery claim",
                )
                .await;
                continue;
            }
            let secret = match self.secret_of(claim.subscription_id).await {
                Ok(secret) => secret,
                Err(e) => {
                    warn(
                        "delivery: signing secret unavailable, failing delivery retryable (fail-closed, no HTTP)",
                        format!("subscription_id={} delivery_id={}: {e}", claim.subscription_id, claim.id),
                    );
                    self.complete_durable(
                        claim.id,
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
                attempt: claim.attempt,
            }
            .into_task(permit, Some(claim.id));
            if tx.send(task).await.is_err() {
                break;
            }
            accepted += 1;
        }
        accepted
    }

    #[allow(clippy::too_many_arguments)]
    async fn complete_durable(
        &self,
        delivery: i64,
        succeeded: bool,
        retryable: bool,
        code: i32,
        body: &str,
        latency: i32,
        error: &str,
    ) {
        if delivery <= 0 {
            return;
        }
        let settle = self.inner.store.complete_durable(
            delivery,
            &self.inner.worker_id,
            succeeded,
            retryable,
            code,
            body,
            latency,
            error,
        );
        match tokio::time::timeout(SETTLEMENT_TIMEOUT, settle).await {
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => warn(
                "durable delivery settlement failed",
                format!("delivery_id={delivery} completed=false"),
            ),
            Ok(Err(e)) => warn(
                "durable delivery settlement failed",
                format!("delivery_id={delivery}: {e}"),
            ),
            Err(_) => warn(
                "durable delivery settlement failed",
                format!("delivery_id={delivery}: timeout"),
            ),
        }
    }

    async fn deliver(&self, task: &Task) {
        if !self.inner.breakers.allow(task.sub) {
            warn(
                "circuit breaker open, skipping delivery",
                format!("subscription_id={}", task.sub),
            );
            if let Some(id) = task.durable {
                self.complete_durable(id, false, true, 0, "", 0, "circuit breaker open")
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
                if let Some(id) = task.durable {
                    self.complete_durable(id, false, false, 0, "", 0, &e).await;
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
                if let Some(id) = task.durable {
                    self.complete_durable(id, false, false, 0, "", 0, &error_text(&task.url, &e))
                        .await;
                }
                return;
            }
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
                go_string(&task.url),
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
                body = String::from_utf8_lossy(&buf).into_owned();
                if code >= 500 || code == 429 {
                    status = "failed";
                } else if code >= 400 {
                    status = "exhausted";
                }
            }
        }
        if let Some(id) = task.durable {
            self.complete_durable(
                id,
                status == "success",
                status == "failed",
                code,
                &body,
                latency,
                &error,
            )
            .await;
        } else if let Err(e) = self
            .inner
            .store
            .log_delivery(
                task.sub,
                &task.event_id,
                &task.event_type,
                &task.body,
                code,
                &body,
                latency,
                task.attempt,
                status,
                &error,
            )
            .await
        {
            warn(
                "delivery log write failed",
                format!("sub_id={} event_id={}: {e}", task.sub, task.event_id),
            );
        }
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
            go_string(url)
        );
    }
    format!("Post {}: {}", go_string(url), cause)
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
        let raw = match store.claim_publications(&self.id, 100).await {
            Ok(raw) => raw,
            Err(e) => return warn("publication claim failed", e),
        };
        let claims: Vec<PublicationClaim> = match serde_json::from_str(&raw) {
            Ok(c) => c,
            Err(e) => return warn("publication claim decode failed", e),
        };
        for claim in claims {
            if claim.id <= 0
                || claim.event_id.is_empty()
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
            .expect("prune")
            .is_none_or(|t| t.elapsed() >= PRUNE_EVERY);
        if due {
            match store.prune_publications().await {
                Ok(()) => *self.last_prune.lock().expect("prune") = Some(Instant::now()),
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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn cloud_event_marshals_in_go_field_order_with_sorted_html_escaped_data() {
        let mut event = CloudEvent::new(
            "mailserver/auth",
            "user.updated",
            serde_json::json!({"z": 1, "a": "<b>&", "m": [true, null]}),
        );
        event.id = "evt_x".into();
        event.time = "2026-10-01T10:00:00Z".into();
        assert_eq!(
            event.marshal(),
            r#"{"specversion":"1.0","id":"evt_x","source":"mailserver/auth","type":"user.updated","time":"2026-10-01T10:00:00Z","datacontenttype":"application/json","data":{"a":"\u003cb\u003e\u0026","m":[true,null],"z":1}}"#
        );
    }

    #[test]
    fn event_ids_and_worker_ids_have_go_shapes() {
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
