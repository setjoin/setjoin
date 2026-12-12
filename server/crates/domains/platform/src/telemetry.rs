//! Device telemetry keeps feature gating, decoding, authentication, quota and
//! recording in that order. The host supplies the verifier and worker store.
use hyper::{Request, Response};
use setjoin_authz::device::{DeviceRequest, VerifiedDevice};
use setjoin_http_wire::{
    input::read_body,
    response::{no_content, status_problem, Body, BoxFuture},
};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Mutex,
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TelemetryReport {
    pub app_version: String,
    pub os_version: String,
    pub crash_count: i64,
    pub uptime_hours: i64,
    pub feature_usage: BTreeMap<String, i64>,
}

pub trait TelemetryStore: Send + Sync {
    fn feature_enabled(&self) -> BoxFuture<'_, bool>;
    fn verify<'a>(
        &'a self,
        claimed: i64,
        request: DeviceRequest<'a>,
    ) -> BoxFuture<'a, Option<VerifiedDevice>>;
    fn record<'a>(
        &'a self,
        device: &'a VerifiedDevice,
        report: &'a TelemetryReport,
    ) -> BoxFuture<'a, Result<(), String>>;
}

#[expect(
    clippy::result_unit_err,
    reason = "The public telemetry endpoint has one rejection for any malformed report."
)]
pub fn decode_report(bytes: &[u8]) -> Result<(i64, TelemetryReport), ()> {
    let fields: setjoin_http_wire::input::Fields =
        setjoin_http_wire::input::parse_json(bytes).map_err(|_| ())?;
    let mut usage = BTreeMap::new();
    for (key, raw) in &fields.0 {
        if key != "feature_usage" {
            continue;
        }
        if raw.get() == "null" {
            usage.clear();
            continue;
        }
        let values: BTreeMap<String, Option<i64>> =
            serde_json::from_str(raw.get()).map_err(|_| ())?;
        usage.extend(values.into_iter().map(|(k, v)| (k, v.unwrap_or(0))));
    }
    Ok((
        setjoin_http_wire::input::number_field(&fields, "device_id")?,
        TelemetryReport {
            app_version: setjoin_http_wire::input::text_field(&fields, "app_version")?,
            os_version: setjoin_http_wire::input::text_field(&fields, "os_version")?,
            crash_count: setjoin_http_wire::input::number_field(&fields, "crash_count")?,
            uptime_hours: setjoin_http_wire::input::number_field(&fields, "uptime_hours")?,
            feature_usage: usage,
        },
    ))
}

pub struct TelemetryRateLimiter {
    limit: u8,
    window: Duration,
    caps: Mutex<HashMap<i64, (Instant, u8)>>,
}

impl TelemetryRateLimiter {
    pub fn new(limit: u8, window: Duration) -> Self {
        Self {
            limit,
            window,
            caps: Mutex::new(HashMap::new()),
        }
    }

    pub fn admitted(&self, device: i64) -> bool {
        let Ok(mut caps) = self.caps.lock() else {
            return false;
        };
        let now = Instant::now();
        caps.retain(|_, (until, _)| *until >= now);
        let (_, count) = caps.entry(device).or_insert((now + self.window, 0));
        if *count >= self.limit {
            return false;
        }
        *count += 1;
        true
    }
}

pub async fn serve(
    store: &dyn TelemetryStore,
    limiter: &TelemetryRateLimiter,
    mut request: Request<Body>,
    scheme: &str,
    id: &str,
) -> Response<Body> {
    if !store.feature_enabled().await {
        return no_content(scheme, id);
    }
    let Ok(bytes) = read_body(&mut request, 64 * 1024).await else {
        return status_problem(400, "invalid JSON", scheme, id);
    };
    let Ok((claimed, report)) = decode_report(&bytes) else {
        return status_problem(400, "invalid JSON", scheme, id);
    };
    if claimed <= 0 {
        return status_problem(400, "device_id is required", scheme, id);
    }
    let target = request.uri().path_and_query().map_or("/", |p| p.as_str());
    let signed = DeviceRequest {
        headers: request.headers(),
        method: request.method().as_str(),
        uri: target.strip_prefix("/api").unwrap_or(target),
        body: &bytes,
    };
    let Some(device) = store.verify(claimed, signed).await else {
        return status_problem(401, "device authentication failed", scheme, id);
    };
    if !limiter.admitted(device.id()) {
        return status_problem(429, "rate limit exceeded", scheme, id);
    }
    if store.record(&device, &report).await.is_err() {
        return status_problem(500, "internal server error", scheme, id);
    }
    no_content(scheme, id)
}
