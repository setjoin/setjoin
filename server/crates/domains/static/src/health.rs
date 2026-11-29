//! `mailserver/internal/health`: the public `/health` verdict and `/ready`.
//!
//! Go evaluates `health_history` (latest row per check) plus live component
//! probes behind a 5 s verdict cache, a global token bucket and a one-at-a-time
//! evaluation lock, and dispatches a webhook on every ok-to-error transition.
//! The Rust verdict mirrors the cache, bucket and aggregation, and reports every
//! checked row to an [`Alerts`] observer (the gateway's webhook dispatcher) so
//! `system.health_alert` is raised in Rust. The SFU/egress/ASR probes run through an
//! optional [`Probes`] runner; a deployment with those sidecars configured and no
//! runner is left to fail closed (`Outcome::Defer` -> 503 in the gateway).
use setjoin_authz::principals::TxFactory;
use setjoin_pg::rls_preflight::BootPosture;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const EVAL_TTL: Duration = Duration::from_secs(5);
const BURST: f64 = 30.0;
const RATE_PER_SEC: f64 = 10.0;
const EVAL_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// `httputil.WriteJSON(status, {"status": overall})`.
    Json { status: u16, overall: &'static str },
    /// Go's `http.Error(w, "internal error", 500)` (query failed).
    Internal,
    /// Fail closed with 503 (live probes are configured, no probe runner).
    Defer,
}

/// Cached detailed admin verdict stored alongside [`Outcome`] so `/health` and
/// `/admin/health` share one 5 s cache, token bucket, and evaluation lock (#295).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CachedAdmin {
    Json { status: u16, body: String },
    Internal,
}

/// Cold-start flood fallback for `/admin/health`.
pub fn throttled_admin() -> CachedAdmin {
    CachedAdmin::Json {
        status: 503,
        body: "{\"checks\":[],\"status\":\"error\"}\n".into(),
    }
}

/// Runs the live component probes (Go's registered `sfu`, `egress` and `asr`) and
/// answers whether any of them failed: the public verdict names no checks.
pub type Probes = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// Receives the latest `(check_name, status)` rows of each full evaluation, in check-name
/// order, after the verdict is computed (Go dispatches inside the loop; the order and the
/// per-row transition rule are the same).
pub type Alerts =
    Arc<dyn Fn(Vec<(String, String)>) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

struct Bucket {
    tokens: f64,
    last: Option<Instant>,
}

impl Bucket {
    fn allow(&mut self, now: Instant) -> bool {
        match self.last {
            None => self.tokens = BURST,
            Some(last) => {
                self.tokens =
                    (self.tokens + now.duration_since(last).as_secs_f64() * RATE_PER_SEC).min(BURST)
            }
        }
        self.last = Some(now);
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }
}

type CacheSlot = (Instant, Outcome, Option<CachedAdmin>);

pub struct HealthGate {
    /// SFU, egress or ASR probes would be registered in this deployment.
    probes_configured: bool,
    bucket: Mutex<Bucket>,
    cache: Mutex<Option<CacheSlot>>,
    evaluating: tokio::sync::Mutex<()>,
    alerts: Option<Alerts>,
    probes: Option<Probes>,
    boot_posture: Option<Arc<BootPosture>>,
}

impl HealthGate {
    pub fn new(probes_configured: bool) -> Self {
        Self {
            probes_configured,
            bucket: Mutex::new(Bucket {
                tokens: 0.0,
                last: None,
            }),
            cache: Mutex::new(None),
            evaluating: tokio::sync::Mutex::new(()),
            alerts: None,
            probes: None,
            boot_posture: None,
        }
    }

    /// Run the live probes in each full evaluation instead of returning `Outcome::Defer` (503).
    pub fn with_probes(mut self, probes: Probes) -> Self {
        self.probes = Some(probes);
        self
    }

    /// Raise `system.health_alert` through `alerts` on ok-to-error transitions.
    pub fn with_alerts(mut self, alerts: Alerts) -> Self {
        self.alerts = Some(alerts);
        self
    }

    /// Attach startup RLS/PG-version posture (#545). Defaults to `None` so
    /// existing unit/oracle harnesses remain untouched.
    pub fn with_boot_posture(mut self, boot_posture: Arc<BootPosture>) -> Self {
        self.boot_posture = Some(boot_posture);
        self
    }

    /// `PublicCheck`: the redacted verdict, sharing the cache, bucket, and lock with
    /// [`HealthGate::admin`].
    pub async fn public(&self, factory: &TxFactory) -> Outcome {
        if self.probes_configured && self.probes.is_none() {
            return Outcome::Defer;
        }
        let admitted = self.bucket.lock().expect("bucket").allow(Instant::now());
        let _one = self.evaluating.lock().await;
        let cached = self.cache.lock().expect("cache").clone();
        if let Some((at, outcome, _)) = cached {
            if !admitted || at.elapsed() < EVAL_TTL {
                return outcome;
            }
        }
        if !admitted {
            return Outcome::Json {
                status: 503,
                overall: "error",
            };
        }
        let outcome = tokio::time::timeout(
            EVAL_TIMEOUT,
            evaluate(
                factory,
                self.alerts.as_ref(),
                self.probes.as_ref(),
                self.boot_posture.as_deref(),
            ),
        )
        .await
        .unwrap_or(Outcome::Internal);
        *self.cache.lock().expect("cache") = Some((Instant::now(), outcome.clone(), None));
        outcome
    }

    /// Detailed admin verdict (`GET /admin/health`), sharing the same 5 s cache, token
    /// bucket, and evaluation lock as [`HealthGate::public`] (#295). A fresh admin
    /// evaluation also seeds the public outcome so `/health` replays it without re-probing.
    pub async fn admin<F, Fut>(&self, eval: F) -> CachedAdmin
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = (Outcome, CachedAdmin)>,
    {
        let admitted = self.bucket.lock().expect("bucket").allow(Instant::now());
        let _one = self.evaluating.lock().await;
        let cached = self.cache.lock().expect("cache").clone();
        if let Some((at, _, Some(admin))) = cached {
            if !admitted || at.elapsed() < EVAL_TTL {
                return admin;
            }
        }
        if !admitted {
            return throttled_admin();
        }
        let (outcome, admin) = tokio::time::timeout(EVAL_TIMEOUT, eval())
            .await
            .unwrap_or((Outcome::Internal, CachedAdmin::Internal));
        *self.cache.lock().expect("cache") = Some((Instant::now(), outcome, Some(admin.clone())));
        admin
    }
}

fn fold_boot_posture(overall: &'static str, boot_posture: Option<&BootPosture>) -> &'static str {
    let Some(posture) = boot_posture else {
        return overall;
    };
    match posture.public_status() {
        "error" => "error",
        "warn" if overall != "error" => "warn",
        _ => overall,
    }
}

async fn evaluate(
    factory: &TxFactory,
    alerts: Option<&Alerts>,
    probes: Option<&Probes>,
    boot_posture: Option<&BootPosture>,
) -> Outcome {
    let rows = factory
        .run_public_read_contract(&crate::sql::HEALTH_HISTORY, &[])
        .await;
    let Ok(rows) = rows else {
        return Outcome::Internal;
    };
    let mut overall = "ok";
    let mut checked = Vec::with_capacity(rows.len());
    for row in rows {
        let (name, status) = (row.get::<_, String>(0), row.get::<_, String>(1));
        match status.as_str() {
            "error" => overall = "error",
            "warn" if overall != "error" => overall = "warn",
            _ => {}
        }
        checked.push((name, status));
    }
    if let Some(alerts) = alerts {
        alerts(checked).await;
    }
    // Live probes are synchronous and bounded, never DB-backed; a failed one is `error`.
    if let Some(probes) = probes {
        if probes().await {
            overall = "error";
        }
    }
    overall = fold_boot_posture(overall, boot_posture);
    Outcome::Json {
        status: if overall == "error" { 503 } else { 200 },
        overall,
    }
}

/// `Ready`: the pool answers a ping.
pub async fn ready(factory: &TxFactory) -> bool {
    factory
        .run_public_read_contract(&crate::sql::READY_PING, &[])
        .await
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_pg::rls_preflight::EnforcementMode;

    #[test]
    fn fold_boot_posture_respects_none_warn_and_error() {
        assert_eq!(fold_boot_posture("ok", None), "ok");
        assert_eq!(fold_boot_posture("warn", None), "warn");
        assert_eq!(fold_boot_posture("error", None), "error");

        let warn = BootPosture {
            mode: EnforcementMode::WarnReleaseN,
            overall_status: "warn",
            report: None,
            checks: Vec::new(),
        };
        assert_eq!(fold_boot_posture("ok", Some(&warn)), "warn");
        assert_eq!(fold_boot_posture("error", Some(&warn)), "error");

        let err = BootPosture {
            mode: EnforcementMode::FailClosedReleaseNPlus1,
            overall_status: "error",
            report: None,
            checks: Vec::new(),
        };
        assert_eq!(fold_boot_posture("ok", Some(&err)), "error");
        assert_eq!(fold_boot_posture("warn", Some(&err)), "error");
    }

    #[tokio::test]
    async fn shared_health_gate_caches_admin_and_public_together_295() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let gate = HealthGate::new(false);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = calls.clone();
        let first = gate
            .admin(|| async move {
                calls_ref.fetch_add(1, Ordering::SeqCst);
                (
                    Outcome::Json {
                        status: 200,
                        overall: "warn",
                    },
                    CachedAdmin::Json {
                        status: 200,
                        body: "{\"checks\":[],\"status\":\"warn\"}\n".into(),
                    },
                )
            })
            .await;
        assert_eq!(
            first,
            CachedAdmin::Json {
                status: 200,
                body: "{\"checks\":[],\"status\":\"warn\"}\n".into(),
            }
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Second admin call hits the shared 5 s cache without re-evaluating.
        let calls_ref2 = calls.clone();
        let second = gate
            .admin(|| async move {
                calls_ref2.fetch_add(1, Ordering::SeqCst);
                (Outcome::Internal, CachedAdmin::Internal)
            })
            .await;
        assert_eq!(second, first);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // The cached public outcome is populated by the admin evaluation as well.
        let cached = gate.cache.lock().expect("cache").clone();
        assert_eq!(
            cached.map(|(_, outcome, _)| outcome),
            Some(Outcome::Json {
                status: 200,
                overall: "warn",
            })
        );
    }
}
