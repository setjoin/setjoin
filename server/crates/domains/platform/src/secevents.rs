//! `security-event-delivery` (#304, #684): drains the durable
//! `security_event_outbox` via an injected [`SecurityEventStore`].

use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};

pub const NAME: &str = "security-event-delivery";
pub const INTERVAL: Duration = Duration::from_secs(3);
pub const MAX_ATTEMPTS: i32 = 5;
pub const LEASE_WINDOW: Duration = Duration::from_secs(120);
pub const SETTLE_TIMEOUT: Duration = Duration::from_secs(5);
pub const EXHAUSTED_SWEEP_LIMIT: i64 = 100;
pub const DEFAULT_DRAIN_BATCH: usize = 200;
pub const RETENTION_SWEEP_INTERVAL: Duration = Duration::from_secs(3600);
pub const DEFAULT_DELIVER_DEADLINE: Duration = Duration::from_secs(90);

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub id: i64,
    pub event_type: String,
    pub payload: String,
    pub attempts: i32,
}

pub type SinkFuture<'a> = Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

pub trait Sink: Send + Sync {
    fn deliver(&self, event: Event) -> SinkFuture<'_>;
}

/// Narrow storage port implemented by `bins/setjoind` over `WorkerPool`.
pub trait SecurityEventStore: Send + Sync {
    fn claim(
        &self,
        lease_secs: f64,
        max_attempts: i32,
    ) -> BoxFuture<'_, Result<Option<(Event, i32)>, String>>;
    fn settle_done(&self, id: i64, generation: i32) -> BoxFuture<'_, Result<u64, String>>;
    fn settle_retry<'a>(
        &'a self,
        id: i64,
        generation: i32,
        backoff_secs: f64,
        cause: &'a str,
    ) -> BoxFuture<'a, Result<u64, String>>;
    fn settle_fail<'a>(
        &'a self,
        id: i64,
        generation: i32,
        cause: &'a str,
    ) -> BoxFuture<'a, Result<u64, String>>;
    fn terminalize_exhausted(
        &self,
        max_attempts: i32,
        limit: i64,
    ) -> BoxFuture<'_, Result<(), String>>;
    fn prune_delivered(
        &self,
        retention_secs: f64,
        limit: i64,
    ) -> BoxFuture<'_, Result<u64, String>>;
}

pub struct SecurityEventRunner<S> {
    store: S,
    sink: Option<Arc<dyn Sink>>,
    deliver_deadline: Duration,
    drain_batch: usize,
    retention_interval: Duration,
    last_retention: std::sync::Mutex<Option<Instant>>,
}

impl<S: SecurityEventStore> SecurityEventRunner<S> {
    pub fn new(store: S, sink: Option<Arc<dyn Sink>>) -> Self {
        Self {
            store,
            sink,
            deliver_deadline: DEFAULT_DELIVER_DEADLINE,
            drain_batch: DEFAULT_DRAIN_BATCH,
            retention_interval: RETENTION_SWEEP_INTERVAL,
            last_retention: std::sync::Mutex::new(None),
        }
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn with_deliver_deadline(mut self, deadline: Duration) -> Self {
        assert!(
            !deadline.is_zero() && deadline + SETTLE_TIMEOUT < LEASE_WINDOW,
            "secevents: deliver deadline must be >0 and leave a settlement margin under the lease"
        );
        self.deliver_deadline = deadline;
        self
    }

    pub fn with_drain_batch(mut self, batch: usize) -> Self {
        self.drain_batch = batch;
        self
    }

    pub fn with_retention_interval(mut self, interval: Duration) -> Self {
        self.retention_interval = interval;
        self
    }

    pub async fn run_until(self, stop: impl Future<Output = ()> + Send) {
        eprintln!(
            "secevents: security-event delivery worker started sink_configured={}",
            self.sink.is_some()
        );
        if self.sink.is_none() {
            eprintln!("secevents: nil sink - drain inert, outbox rows and attempts untouched (no production sink admitted; behavior OFF)");
        }
        let (cancel, cancelled) = tokio::sync::watch::channel(false);
        let this = &self;
        let drain = async move {
            let mut ticks = tokio::time::interval_at(tokio::time::Instant::now(), INTERVAL);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut watch = cancelled.clone();
            loop {
                tokio::select! {
                    _ = ticks.tick() => {}
                    _ = watch.wait_for(|c| *c) => return,
                }
                this.tick(&cancelled).await;
                if *cancelled.borrow() {
                    return;
                }
            }
        };
        tokio::pin!(drain);
        tokio::pin!(stop);
        tokio::select! {
            _ = &mut drain => {}
            _ = &mut stop => {
                let _ = cancel.send(true);
                (&mut drain).await;
            }
        }
        eprintln!("secevents: security-event delivery worker stopped");
    }

    pub async fn drain_once(&self) {
        let (_keep, never) = tokio::sync::watch::channel(false);
        self.tick(&never).await;
    }

    pub async fn tick(&self, cancelled: &tokio::sync::watch::Receiver<bool>) {
        if self.sink.is_none() || *cancelled.borrow() {
            return;
        }
        let mut broken = false;
        for _ in 0..self.drain_batch {
            match self.process_one(cancelled).await {
                Ok(true) => {}
                Ok(false) => break,
                Err(_) => {
                    if !*cancelled.borrow() {
                        eprintln!("secevents: process failed");
                    }
                    broken = true;
                    break;
                }
            }
        }
        if !broken {
            broken = self.terminalize_exhausted(cancelled).await;
        }
        if !broken {
            let _ = self.prune_delivered(cancelled).await;
        }
    }

    async fn process_one(
        &self,
        cancelled: &tokio::sync::watch::Receiver<bool>,
    ) -> Result<bool, String> {
        let lease = LEASE_WINDOW.as_secs_f64();
        let Some((event, generation)) = self.store.claim(lease, MAX_ATTEMPTS).await? else {
            return Ok(false);
        };
        let sink = self.sink.as_ref().expect("checked in tick").clone();
        let outcome = {
            let mut cancelled = cancelled.clone();
            tokio::select! {
                result = sink.deliver(event.clone()) => Outcome::Returned(result),
                _ = tokio::time::sleep(self.deliver_deadline) => Outcome::Deadline,
                _ = cancelled.wait_for(|c| *c) => Outcome::Cancelled,
            }
        };
        self.settle(&event, generation, outcome).await;
        Ok(true)
    }

    async fn settle(&self, ev: &Event, generation: i32, outcome: Outcome) {
        let error = match outcome {
            Outcome::Returned(Ok(())) => None,
            other => Some(settle_cause(self.deliver_deadline, other)),
        };
        if let Some(cause) = &error {
            eprintln!(
                "secevents: delivery failed event_id={} event_type={} attempt={} cause={cause}",
                ev.id, ev.event_type, ev.attempts
            );
        }
        let work = async {
            match &error {
                None => self.store.settle_done(ev.id, generation).await,
                Some(cause) if ev.attempts >= MAX_ATTEMPTS => {
                    self.store.settle_fail(ev.id, generation, cause).await
                }
                Some(cause) => {
                    let backoff = backoff_for(ev.attempts).as_secs_f64();
                    self.store
                        .settle_retry(ev.id, generation, backoff, cause)
                        .await
                }
            }
        };
        match tokio::time::timeout(SETTLE_TIMEOUT, work).await {
            Ok(Ok(0)) => eprintln!(
                "secevents: stale settlement ignored (claim superseded) event_id={} claim_generation={generation}",
                ev.id
            ),
            Ok(Ok(_)) => {}
            _ => eprintln!(
                "secevents: fenced settlement failed (row stays leased until expiry) event_id={} claim_generation={generation}",
                ev.id
            ),
        }
    }

    async fn terminalize_exhausted(&self, cancelled: &tokio::sync::watch::Receiver<bool>) -> bool {
        match self
            .store
            .terminalize_exhausted(MAX_ATTEMPTS, EXHAUSTED_SWEEP_LIMIT)
            .await
        {
            Ok(()) => false,
            Err(_) => {
                if !*cancelled.borrow() {
                    eprintln!("secevents: exhausted-claim sweep failed");
                }
                true
            }
        }
    }

    async fn prune_delivered(&self, cancelled: &tokio::sync::watch::Receiver<bool>) -> bool {
        if *cancelled.borrow() {
            return false;
        }
        let due = self
            .last_retention
            .lock()
            .unwrap()
            .is_none_or(|at| at.elapsed() >= self.retention_interval);
        if !due {
            return false;
        }
        match self.store.prune_delivered(0.0, 0).await {
            Ok(pruned) => {
                *self.last_retention.lock().unwrap() = Some(Instant::now());
                if pruned > 0 {
                    eprintln!("secevents: retention pruned delivered outbox rows rows={pruned}");
                }
                false
            }
            Err(_) => {
                if !*cancelled.borrow() {
                    eprintln!("secevents: retention sweep failed");
                }
                true
            }
        }
    }
}

enum Outcome {
    Returned(Result<(), String>),
    Deadline,
    Cancelled,
}

fn settle_cause(deadline: Duration, outcome: Outcome) -> String {
    match outcome {
        Outcome::Returned(Ok(())) => String::new(),
        Outcome::Returned(Err(text)) => cap(&text),
        Outcome::Deadline => format!(
            "delivery deadline exceeded ({}): context deadline exceeded",
            go_duration(deadline)
        ),
        Outcome::Cancelled => "delivery cancelled: context canceled".into(),
    }
}

fn cap(text: &str) -> String {
    if text.len() <= 2048 {
        return text.to_owned();
    }
    let mut end = 2048;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

fn backoff_for(attempts: i32) -> Duration {
    let attempts = attempts.clamp(1, 6) as u32;
    Duration::from_secs(60 * (1u64 << attempts)).min(Duration::from_secs(3600))
}

fn go_duration(d: Duration) -> String {
    let nanos = d.as_nanos();
    if nanos == 0 {
        return "0s".into();
    }
    if nanos < 1_000_000_000 {
        let (value, unit) = if nanos < 1_000 {
            (nanos as f64, "ns")
        } else if nanos < 1_000_000 {
            (nanos as f64 / 1e3, "µs")
        } else {
            (nanos as f64 / 1e6, "ms")
        };
        return format!("{}{unit}", trim_fraction(value));
    }
    let total = nanos as f64 / 1e9;
    let hours = (total / 3600.0).floor() as u64;
    let minutes = ((total - hours as f64 * 3600.0) / 60.0).floor() as u64;
    let seconds = total - hours as f64 * 3600.0 - minutes as f64 * 60.0;
    let mut out = String::new();
    if hours > 0 {
        out.push_str(&format!("{hours}h"));
    }
    if hours > 0 || minutes > 0 {
        out.push_str(&format!("{minutes}m"));
    }
    out.push_str(&format!("{}s", trim_fraction(seconds)));
    out
}

fn trim_fraction(value: f64) -> String {
    let text = format!("{value:.9}");
    text.trim_end_matches('0').trim_end_matches('.').to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_duration_matches_go() {
        assert_eq!(go_duration(Duration::from_secs(90)), "1m30s");
        assert_eq!(go_duration(Duration::from_millis(100)), "100ms");
        assert_eq!(go_duration(Duration::from_secs(3600)), "1h0m0s");
        assert_eq!(go_duration(Duration::from_millis(1500)), "1.5s");
    }

    #[test]
    fn backoff_is_capped_exponential() {
        let minutes: Vec<u64> = (0..8).map(|a| backoff_for(a).as_secs() / 60).collect();
        assert_eq!(minutes, vec![2, 2, 4, 8, 16, 32, 60, 60]);
    }
}

impl<T: SecurityEventStore + ?Sized> SecurityEventStore for Arc<T> {
    fn claim(
        &self,
        lease_secs: f64,
        max_attempts: i32,
    ) -> BoxFuture<'_, Result<Option<(Event, i32)>, String>> {
        (**self).claim(lease_secs, max_attempts)
    }
    fn settle_done(&self, id: i64, gen: i32) -> BoxFuture<'_, Result<u64, String>> {
        (**self).settle_done(id, gen)
    }
    fn settle_retry<'a>(
        &'a self,
        id: i64,
        gen: i32,
        backoff_secs: f64,
        cause: &'a str,
    ) -> BoxFuture<'a, Result<u64, String>> {
        (**self).settle_retry(id, gen, backoff_secs, cause)
    }
    fn settle_fail<'a>(
        &'a self,
        id: i64,
        gen: i32,
        cause: &'a str,
    ) -> BoxFuture<'a, Result<u64, String>> {
        (**self).settle_fail(id, gen, cause)
    }
    fn terminalize_exhausted(
        &self,
        max_attempts: i32,
        limit: i64,
    ) -> BoxFuture<'_, Result<(), String>> {
        (**self).terminalize_exhausted(max_attempts, limit)
    }
    fn prune_delivered(
        &self,
        retention_secs: f64,
        limit: i64,
    ) -> BoxFuture<'_, Result<u64, String>> {
        (**self).prune_delivered(retention_secs, limit)
    }
}
