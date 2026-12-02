//! Thin gateway adapter for telemetry ingest (`setjoin_platform::telemetry`).
use crate::{Body, RequestContext};
use hyper::{Request, Response};
use setjoin_authz::device::{DeviceRequest, DeviceResolver, VerifiedDevice};
use setjoin_pg::{AppPool, Type, WorkerPool};
use setjoin_platform::telemetry::{
    self, BoxFuture, TelemetryRateLimiter, TelemetryRejection, TelemetryReport, TelemetryStore,
};
use std::sync::{Mutex, OnceLock};

fn device_hmac_key_from_env() -> Vec<u8> {
    if let Ok(hex) = std::env::var("DEVICE_HMAC_KEY") {
        let t = hex.trim().as_bytes();
        if t.len() % 2 == 0 {
            let mut out = Vec::with_capacity(t.len() / 2);
            if t.chunks_exact(2).all(|pair| {
                let Ok(s) = std::str::from_utf8(pair) else {
                    return false;
                };
                let Ok(b) = u8::from_str_radix(s, 16) else {
                    return false;
                };
                out.push(b);
                true
            }) {
                return out;
            }
        }
    }
    std::env::var("DEVICE_AUTH_KEY")
        .unwrap_or_default()
        .into_bytes()
}

fn worker_pool() -> Option<WorkerPool> {
    static POOL: OnceLock<Mutex<Option<(String, Option<String>, WorkerPool)>>> = OnceLock::new();
    let request = std::env::var("DB_DSN").unwrap_or_default();
    let worker = std::env::var("DB_WORKER_DSN").ok();
    let mut guard = POOL.get_or_init(Default::default).lock().ok()?;
    if let Some((req, wrk, pool)) = guard.as_ref() {
        if req == &request && wrk == &worker {
            return Some(pool.clone());
        }
    }
    let pool = WorkerPool::from_dsns(&request, worker.as_deref(), 4).ok()?;
    *guard = Some((request, worker, pool.clone()));
    Some(pool)
}

async fn insert_report(
    pool: &WorkerPool,
    device: &VerifiedDevice,
    report: &TelemetryReport,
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

struct GatewayTelemetryStore<'a> {
    app_pool: &'a AppPool,
    worker: Option<&'a WorkerPool>,
}

impl TelemetryStore for GatewayTelemetryStore<'_> {
    fn feature_enabled(&self) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            crate::assist::feature_on(self.app_pool, "device_telemetry").await == Some(true)
        })
    }

    fn verify_and_record<'a>(
        &'a self,
        claimed_device: i64,
        headers: &'a hyper::HeaderMap,
        method: &'a str,
        uri: &'a str,
        body: &'a [u8],
        report: &'a TelemetryReport,
        limiter: &'a TelemetryRateLimiter,
    ) -> BoxFuture<'a, Result<(), TelemetryRejection>> {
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
            let Some(device) = resolver
                .verify_request(
                    claimed_device,
                    DeviceRequest {
                        headers,
                        method,
                        uri,
                        body,
                    },
                )
                .await
            else {
                return Err(TelemetryRejection::Unauthorized);
            };
            if !limiter.admitted(device.id()) {
                return Err(TelemetryRejection::RateLimited);
            }
            let Some(pool) = worker_pool() else {
                return Err(TelemetryRejection::Unavailable);
            };
            insert_report(&pool, &device, report)
                .await
                .map_err(|_| TelemetryRejection::Unavailable)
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
    let store = GatewayTelemetryStore { app_pool, worker };
    static LIMITER: OnceLock<TelemetryRateLimiter> = OnceLock::new();
    let limiter =
        LIMITER.get_or_init(|| TelemetryRateLimiter::new(60, std::time::Duration::from_secs(60)));
    telemetry::serve(&store, limiter, r, c.identity.proto, &id).await
}
