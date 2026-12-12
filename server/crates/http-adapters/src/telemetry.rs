//! Device verifier, sealed principal and worker-backed telemetry writes.
use crate::{Body, RequestContext};
use hyper::{Request, Response};
use setjoin_authz::device::{DeviceRequest, DeviceResolver, VerifiedDevice};
use setjoin_http_wire::response::BoxFuture;
use setjoin_pg::{AppPool, Type, WorkerPool};
use setjoin_platform::telemetry::{
    TelemetryRateLimiter, TelemetryReport as Report, TelemetryStore,
};
use std::{
    sync::{Mutex, OnceLock},
    time::Duration,
};

/// Scoped device-HMAC envelope key (`DEVICE_HMAC_KEY`), falling back to
/// `JWT_SECRET` in co-located / legacy deployments.
pub fn device_hmac_key_from_env() -> Vec<u8> {
    std::env::var("DEVICE_HMAC_KEY")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("JWT_SECRET").ok().filter(|s| !s.is_empty()))
        .unwrap_or_default()
        .into_bytes()
}

fn worker_pool() -> Option<WorkerPool> {
    static POOL: OnceLock<Mutex<Option<(String, WorkerPool)>>> = OnceLock::new();
    let dsn = std::env::var("DB_WORKER_DSN").ok()?;
    let mut guard = POOL.get_or_init(Default::default).lock().ok()?;
    if let Some((cached_dsn, pool)) = guard.as_ref() {
        if cached_dsn == &dsn {
            return Some(pool.clone());
        }
    }
    let pool = WorkerPool::from_dsn(&dsn, 4).ok()?;
    *guard = Some((dsn, pool.clone()));
    Some(pool)
}

async fn insert_report(
    pool: &WorkerPool,
    device: &VerifiedDevice,
    report: &Report,
) -> Result<(), String> {
    let usage = serde_json::to_string(&report.feature_usage).map_err(|e| e.to_string())?;
    let mut tx = pool.begin_read_write().await.map_err(|e| e.message)?;
    let res = tx
        .query(
            "INSERT INTO device_telemetry(device_id,app_version,os_version,crash_count,uptime_hours,feature_usage) \
             VALUES($1,$2,$3,$4,$5,$6::text::jsonb)",
            &[
                (&device.id(), Type::INT8),
                (&report.app_version, Type::TEXT),
                (&report.os_version, Type::TEXT),
                (&report.crash_count, Type::INT8),
                (&report.uptime_hours, Type::INT8),
                (&usage, Type::TEXT),
            ],
        )
        .await;
    match res {
        Ok(_) => tx.commit().await.map_err(|e| e.message),
        Err(e) => {
            let _ = tx.rollback().await;
            Err(e.message)
        }
    }
}

struct GatewayTelemetry<'a> {
    app_pool: &'a AppPool,
    worker: Option<&'a WorkerPool>,
}

impl TelemetryStore for GatewayTelemetry<'_> {
    fn feature_enabled(&self) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            crate::assist::feature_on(self.app_pool, "feature.device_telemetry").await == Some(true)
        })
    }
    fn verify<'a>(
        &'a self,
        claimed: i64,
        request: DeviceRequest<'a>,
    ) -> BoxFuture<'a, Option<VerifiedDevice>> {
        Box::pin(async move {
            let mut resolver = DeviceResolver::new(
                self.app_pool.clone(),
                device_hmac_key_from_env(),
                setjoin_config_secret::CryptoProfile::parse(
                    &std::env::var("CRYPTO_ALGORITHM_PROFILE").unwrap_or_default(),
                ),
            );
            if let Some(admin) = self.worker.map(|wp| wp.admin_pool()) {
                resolver = resolver.with_worker(admin);
            } else if let Ok(dsn) = std::env::var("DB_WORKER_DSN") {
                if !dsn.trim().is_empty() {
                    if let Ok(admin) = setjoin_pg::AdminWorkerPool::from_dsn(&dsn, 2) {
                        resolver = resolver.with_worker(admin);
                    }
                }
            }
            resolver.verify_request(claimed, request).await
        })
    }
    fn record<'a>(
        &'a self,
        device: &'a VerifiedDevice,
        report: &'a Report,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let pool = worker_pool().ok_or_else(|| "worker unavailable".to_owned())?;
            insert_report(&pool, device, report).await
        })
    }
}

pub async fn serve(
    app_pool: &AppPool,
    worker: Option<&WorkerPool>,
    r: Request<Body>,
    c: &RequestContext,
    id: String,
) -> Response<Body> {
    static LIMITER: OnceLock<TelemetryRateLimiter> = OnceLock::new();
    let limiter = LIMITER.get_or_init(|| TelemetryRateLimiter::new(10, Duration::from_secs(3600)));
    setjoin_platform::telemetry::serve(
        &GatewayTelemetry { app_pool, worker },
        limiter,
        r,
        c.identity.proto,
        &id,
    )
    .await
}
