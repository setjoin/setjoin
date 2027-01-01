//! Thin gateway adapter for F08 `system-features` (#443/#684) over `setjoin_platform::http`.
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Request, Response};
use setjoin_authz::{
    principals::{AdminPermissionProof, TxFactory},
    token::KeySource,
};
use setjoin_pg::{AppPool, CommandOutcome, StatementFailure, WorkerPool};
use setjoin_platform::http::admission::{admit_admin, AdminScope, AdmittedAdmin};
use setjoin_platform::http::{
    action, gate, handle_authorized, Action, BoxFuture as DomainFuture, PlatformInfraPort,
    RequestContext as DomainCtx,
};
use setjoin_platform::{features, health};
use std::sync::Arc;
use std::time::Instant;

pub(crate) async fn admit_platform_admin<K: KeySource + 'static>(
    exec: &AppPool,
    (keys, issuer): (&Arc<K>, &str),
    factory: &TxFactory,
    r: Request<Body>,
    c: &RequestContext,
    required: &[&str],
    mint_fail_status: u16,
) -> Result<(Request<Body>, AdmittedAdmin), Box<Response<Body>>> {
    admit_with_scope(
        exec,
        (keys, issuer),
        factory,
        r,
        c,
        (AdminScope::Any, required),
        mint_fail_status,
    )
    .await
}

pub(crate) async fn admit_with_scope<K: KeySource + 'static>(
    exec: &AppPool,
    (keys, issuer): (&Arc<K>, &str),
    factory: &TxFactory,
    r: Request<Body>,
    c: &RequestContext,
    (scope, required): (AdminScope, &[&str]),
    mint_fail_status: u16,
) -> Result<(Request<Body>, AdmittedAdmin), Box<Response<Body>>> {
    let verdict = crate::deny::admit(exec, keys, issuer, &r, crate::deny::Scope::Member).await;
    let auth = match verdict {
        Ok(auth) => auth,
        Err(refusal) => return Err(Box::new(crate::deny::answer(refusal, r, c).await)),
    };
    let context = DomainCtx {
        scheme: c.identity.proto,
        client_ip: c.identity.client_ip,
    };
    let adm = admit_admin(
        factory,
        auth,
        &r,
        &context,
        required,
        scope,
        mint_fail_status,
    )
    .await?;
    Ok((r, adm))
}

pub struct PlatformRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub worker: Option<WorkerPool>,
    pub keys: Arc<K>,
    pub issuer: String,
    started: Instant,
    started_at: String,
    overrides: features::Overrides,
    livekit: Option<crate::meet_livekit::LiveKit>,
    health: Arc<HealthState>,
    configuration: Option<Arc<crate::configuration::Runtime>>,
    tx_factory: setjoin_authz::principals::TxFactory,
}

/// Shared health verdict cache and admission bucket (process local), backed by the
/// same [`setjoin_static::health::HealthGate`] used by public `/health` (#295).
struct HealthState {
    gate: Arc<setjoin_static::health::HealthGate>,
    alerts: Option<health::Alerts>,
    boot_posture: Option<Arc<setjoin_pg::rls_preflight::BootPosture>>,
}

impl Default for HealthState {
    fn default() -> Self {
        Self {
            gate: Arc::new(setjoin_static::health::HealthGate::new(false)),
            alerts: None,
            boot_posture: None,
        }
    }
}

impl<K: KeySource + 'static> PlatformRoute<K> {
    pub fn new(exec: AppPool, keys: Arc<K>, issuer: String) -> Self {
        let tx_factory = setjoin_authz::principals::TxFactory::new(exec.clone());
        Self {
            exec,
            worker: None,
            keys,
            issuer,
            started: Instant::now(),
            started_at: {
                let now = jiff::Timestamp::now().to_zoned(jiff::tz::TimeZone::system());
                if now.offset().seconds() == 0 {
                    format!("{}Z", now.strftime("%Y-%m-%dT%H:%M:%S"))
                } else {
                    now.strftime("%Y-%m-%dT%H:%M:%S%:z").to_string()
                }
            },
            overrides: features::Overrides::default(),
            livekit: None,
            health: Arc::new(HealthState::default()),
            configuration: None,
            tx_factory,
        }
    }
    pub fn with_tx_factory(mut self, tx_factory: setjoin_authz::principals::TxFactory) -> Self {
        self.tx_factory = tx_factory;
        self
    }
    pub fn with_worker(mut self, worker: WorkerPool) -> Self {
        self.tx_factory = crate::routes::with_admin_worker(&self.tx_factory, &worker);
        self.worker = Some(worker);
        self
    }
    pub fn with_configuration(mut self, configuration: Arc<crate::configuration::Runtime>) -> Self {
        self.configuration = Some(configuration);
        self
    }
    /// The four toggles Go's gateway pins from its configuration (`toggleOverrides`).
    pub fn with_overrides(mut self, overrides: features::Overrides) -> Self {
        self.overrides = overrides;
        self
    }
    /// Share one [`setjoin_static::health::HealthGate`] with public `/health` (#295).
    pub fn with_health_gate(mut self, gate: Arc<setjoin_static::health::HealthGate>) -> Self {
        let alerts = self.health.alerts.clone();
        let boot_posture = self.health.boot_posture.clone();
        self.health = Arc::new(HealthState {
            gate,
            alerts,
            boot_posture,
        });
        self
    }
    /// Where an ok-to-error transition seen by `/admin/health` raises `system.health_alert`.
    pub fn with_health_alerts(mut self, alerts: health::Alerts) -> Self {
        let gate = self.health.gate.clone();
        let boot_posture = self.health.boot_posture.clone();
        self.health = Arc::new(HealthState {
            gate,
            alerts: Some(alerts),
            boot_posture,
        });
        self
    }
    /// Attach startup RLS/PG-version posture (#545) to `/admin/health`.
    /// Defaults to `None` in `PlatformRoute::new(...)` so existing test suites remain untouched.
    pub fn with_boot_posture(
        mut self,
        boot_posture: Arc<setjoin_pg::rls_preflight::BootPosture>,
    ) -> Self {
        let gate = self.health.gate.clone();
        let alerts = self.health.alerts.clone();
        self.health = Arc::new(HealthState {
            gate,
            alerts,
            boot_posture: Some(boot_posture),
        });
        self
    }
    /// The live components `/admin/health` probes, as Go registers them at start-up.
    pub fn with_livekit(mut self, livekit: crate::meet_livekit::LiveKit) -> Self {
        self.livekit = Some(livekit);
        self
    }
}

/// The live-component probes Go registers at start-up (`sfu`, `egress`, `asr`), each bounded
/// to 2 s.
async fn probes(livekit: Option<&crate::meet_livekit::LiveKit>) -> Vec<health::Probe> {
    let Some(livekit) = livekit else {
        return vec![];
    };
    let bounded = |what: &'static str| (what, std::time::Duration::from_secs(2));
    let mut out = Vec::new();
    if livekit.configured() {
        let (name, limit) = bounded("sfu");
        let result = tokio::time::timeout(limit, livekit.list_rooms()).await;
        out.push(probe(name, result.map(|r| r.map(|_| ()))));
    }
    if livekit.egress() {
        let (name, limit) = bounded("egress");
        let result = tokio::time::timeout(limit, livekit.list_egress()).await;
        out.push(probe(name, result.map(|r| r.map(|_| ()))));
    }
    if livekit.captions_configured() {
        let (name, limit) = bounded("asr");
        let result = tokio::time::timeout(limit, livekit.captions_status()).await;
        out.push(probe(name, result.map(|r| r.map(|_| ()))));
    }
    out
}
/// Whether any live probe of the configured peripherals failed (the public verdict).
pub async fn any_probe_failed(livekit: &crate::meet_livekit::LiveKit) -> bool {
    probes(Some(livekit))
        .await
        .iter()
        .any(|p| p.error.is_some())
}

fn probe(
    name: &'static str,
    result: Result<Result<(), crate::meet_livekit::LiveKitError>, tokio::time::error::Elapsed>,
) -> health::Probe {
    health::Probe {
        name,
        error: match result {
            Ok(Ok(())) => None,
            Ok(Err(_)) => Some("peripheral unreachable".into()),
            Err(_) => Some("context deadline exceeded".into()),
        },
    }
}

fn verdict_to_public(v: &health::Verdict) -> setjoin_static::health::Outcome {
    match v {
        health::Verdict::Internal => setjoin_static::health::Outcome::Internal,
        health::Verdict::Json { status, body } => {
            // `evaluate_with_boot_posture` emits `{"checks":[...],"status":"<overall>"}\n`.
            // Anchor on the trailing top-level status field so check details cannot spoof it.
            let overall = if body.ends_with("\"status\":\"error\"}\n") {
                "error"
            } else if body.ends_with("\"status\":\"warn\"}\n") {
                "warn"
            } else {
                "ok"
            };
            setjoin_static::health::Outcome::Json {
                status: *status,
                overall,
            }
        }
    }
}

struct GatewayPlatformInfra {
    exec: AppPool,
    worker: Option<WorkerPool>,
    configuration: Option<Arc<crate::configuration::Runtime>>,
    livekit: Option<crate::meet_livekit::LiveKit>,
    health: Arc<HealthState>,
}

impl PlatformInfraPort for GatewayPlatformInfra {
    fn reload_config(&self) -> DomainFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let cfg = self
                .configuration
                .as_ref()
                .ok_or_else(|| "configuration unavailable".to_owned())?;
            cfg.reload(Some(&self.exec)).await
        })
    }

    fn has_configuration(&self) -> bool {
        self.configuration.is_some()
    }

    fn health_verdict<'a>(
        &'a self,
        factory: &'a TxFactory,
        admin: &'a AdminPermissionProof,
    ) -> DomainFuture<'a, health::Verdict> {
        Box::pin(async move {
            match self
                .health
                .gate
                .admin(|| async {
                    let probes = probes(self.livekit.as_ref()).await;
                    let now = jiff::Timestamp::now().to_string();
                    let fresh = health::evaluate_with_boot_posture(
                        factory,
                        admin,
                        &probes,
                        self.health.boot_posture.as_deref(),
                        &now,
                        self.health.alerts.as_ref(),
                    )
                    .await;
                    let public = verdict_to_public(&fresh);
                    let cached = match fresh {
                        health::Verdict::Json { status, body } => {
                            setjoin_static::health::CachedAdmin::Json { status, body }
                        }
                        health::Verdict::Internal => setjoin_static::health::CachedAdmin::Internal,
                    };
                    (public, cached)
                })
                .await
            {
                setjoin_static::health::CachedAdmin::Json { status, body } => {
                    health::Verdict::Json { status, body }
                }
                setjoin_static::health::CachedAdmin::Internal => health::Verdict::Internal,
            }
        })
    }

    fn welcome_test_send<'a>(
        &'a self,
        admin: &'a AdminPermissionProof,
        actor_id: i64,
        subject: &'a str,
        body_text: &'a str,
        body_html: &'a str,
        operation: [u8; 16],
    ) -> DomainFuture<'a, Result<CommandOutcome<(), StatementFailure>, ()>> {
        Box::pin(async move {
            let Some(worker) = self.worker.as_ref() else {
                return Err(());
            };
            Ok(crate::mailboxes::worker_write_contract(
                worker,
                admin,
                &setjoin_platform::sql::WELCOME_TEST_SEND,
                &[&actor_id, &subject, &body_text, &body_html],
                operation,
                setjoin_platform::welcome::parse_test_send,
            )
            .await)
        })
    }
}

impl<K: KeySource + 'static> Intercept for PlatformRoute<K> {
    fn requires_session(&self, _req: &Request<Body>) -> bool {
        true
    }
    fn matches(&self, r: &Request<Body>) -> bool {
        action(r.method(), r.uri().path())
            .is_some_and(|a| a != Action::Reload || self.configuration.is_some())
    }
    fn admits_member(&self, headers: hyper::HeaderMap, scheme: &'static str) -> BoxFuture<bool> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        Box::pin(async move {
            setjoin_authz::authorize_request(&exec, &keys, &issuer, &headers, scheme)
                .await
                .is_some()
        })
    }
    fn handle(&self, r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let (exec, worker, keys, issuer) = (
            self.exec.clone(),
            self.worker.clone(),
            self.keys.clone(),
            self.issuer.clone(),
        );
        let configuration = self.configuration.clone();
        let (started, started_at) = (self.started, self.started_at.clone());
        let (overrides, livekit, health_state) =
            (self.overrides, self.livekit.clone(), self.health.clone());
        let factory = self.tx_factory.clone();
        Box::pin(async move {
            let Some(what) = action(r.method(), r.uri().path()) else {
                return crate::catchall::not_found(&r, &c);
            };
            let required = (AdminScope::Global, gate(what));
            let (r, adm) =
                match admit_with_scope(&exec, (&keys, &issuer), &factory, r, &c, required, 503)
                    .await
                {
                    Ok(pair) => pair,
                    Err(resp) => return *resp,
                };
            let infra = GatewayPlatformInfra {
                exec,
                worker,
                configuration,
                livekit,
                health: health_state,
            };
            let ctx = DomainCtx {
                scheme: c.identity.proto,
                client_ip: c.identity.client_ip,
            };
            handle_authorized(
                what,
                r,
                ctx,
                &factory,
                &infra,
                &overrides,
                started,
                &started_at,
                &adm.user,
                &adm.admin,
                adm.operation,
                &adm.id,
                &adm.go_path,
            )
            .await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_to_public_anchors_on_top_level_trailing_status_295() {
        // A check's details containing `"status":"error"` must not flip a top-level `"ok"` verdict.
        let spoofed_ok = health::Verdict::Json {
            status: 200,
            body: "{\"checks\":[{\"check_name\":\"x\",\"status\":\"ok\",\"details\":\"seen \\\"status\\\":\\\"error\\\" earlier\"}],\"status\":\"ok\"}\n".into(),
        };
        assert_eq!(
            verdict_to_public(&spoofed_ok),
            setjoin_static::health::Outcome::Json {
                status: 200,
                overall: "ok",
            }
        );
        let warn = health::Verdict::Json {
            status: 200,
            body: "{\"checks\":[],\"status\":\"warn\"}\n".into(),
        };
        assert_eq!(
            verdict_to_public(&warn),
            setjoin_static::health::Outcome::Json {
                status: 200,
                overall: "warn",
            }
        );
        let err = health::Verdict::Json {
            status: 503,
            body: "{\"checks\":[],\"status\":\"error\"}\n".into(),
        };
        assert_eq!(
            verdict_to_public(&err),
            setjoin_static::health::Outcome::Json {
                status: 503,
                overall: "error",
            }
        );
        assert_eq!(
            verdict_to_public(&health::Verdict::Internal),
            setjoin_static::health::Outcome::Internal
        );
    }
}
