//! Public telemetry ingest (#684): frozen handler order, Go JSON decoding, and
//! per-device rate admission.

use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt};
use hyper::{Request, Response, StatusCode};
use serde::de::{MapAccess, Visitor};
use serde::Deserialize;
use setjoin_http_wire::{fold, go_json_bytes, Problem};
use std::{
    collections::{BTreeMap, HashMap},
    future::Future,
    pin::Pin,
    sync::Mutex,
    time::{Duration, Instant},
};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type Body = BoxBody<Bytes, BoxError>;
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TelemetryReport {
    pub app_version: String,
    pub os_version: String,
    pub crash_count: i64,
    pub uptime_hours: i64,
    pub feature_usage: BTreeMap<String, i64>,
}

/// Narrow infrastructure port implemented by `bins/setjoind` over `AppPool`,
/// `DeviceResolver`, and `WorkerPool`.
pub trait TelemetryStore: Send + Sync {
    fn feature_enabled(&self) -> BoxFuture<'_, bool>;
    fn verify_and_record<'a>(
        &'a self,
        claimed_device: i64,
        headers: &'a hyper::HeaderMap,
        method: &'a str,
        uri: &'a str,
        body: &'a [u8],
        report: &'a TelemetryReport,
        limiter: &'a TelemetryRateLimiter,
    ) -> BoxFuture<'a, Result<(), TelemetryRejection>>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TelemetryRejection {
    Unauthorized,
    RateLimited,
    Unavailable,
}

#[derive(Default)]
struct RawFields(Vec<(String, Box<serde_json::value::RawValue>)>);

impl<'de> Deserialize<'de> for RawFields {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visit;
        impl<'de> Visitor<'de> for Visit {
            type Value = RawFields;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut out = Vec::new();
                while let Some((key, value)) =
                    map.next_entry::<String, Box<serde_json::value::RawValue>>()?
                {
                    out.push((key, value));
                }
                Ok(RawFields(out))
            }
        }
        deserializer.deserialize_map(Visit)
    }
}

fn text_field(fields: &RawFields, key: &str) -> Result<String, ()> {
    let mut value = String::new();
    for (k, v) in &fields.0 {
        if fold(k) == key && v.get() != "null" {
            value = serde_json::from_str(v.get()).map_err(|_| ())?;
        }
    }
    Ok(value)
}

fn number_field(fields: &RawFields, key: &str) -> Result<i64, ()> {
    let mut value = 0;
    for (k, v) in &fields.0 {
        if fold(k) == key && v.get() != "null" {
            value = serde_json::from_str(v.get()).map_err(|_| ())?;
        }
    }
    Ok(value)
}

pub fn decode_report(bytes: &[u8]) -> Result<(i64, TelemetryReport), ()> {
    let fixed = go_json_bytes(bytes);
    let text = String::from_utf8(fixed).map_err(|_| ())?;
    let fields =
        RawFields::deserialize(&mut serde_json::Deserializer::from_str(&text)).map_err(|_| ())?;
    let mut usage = BTreeMap::new();
    for (key, raw) in &fields.0 {
        if fold(key) != "feature_usage" {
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
        number_field(&fields, "device_id")?,
        TelemetryReport {
            app_version: text_field(&fields, "app_version")?,
            os_version: text_field(&fields, "os_version")?,
            crash_count: number_field(&fields, "crash_count")?,
            uptime_hours: number_field(&fields, "uptime_hours")?,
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
        let mut caps = self.caps.lock().expect("device caps");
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

pub fn device_hmac_key_from_env() -> Vec<u8> {
    std::env::var("DEVICE_HMAC_KEY")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("JWT_SECRET").ok().filter(|s| !s.is_empty()))
        .unwrap_or_default()
        .into_bytes()
}

fn reply(status: u16, detail: Option<&str>, scheme: &str, id: &str) -> Response<Body> {
    if let Some(detail) = detail {
        setjoin_http_wire::problem_response(&Problem::new(status, detail), None, scheme, id)
    } else {
        let mut resp = setjoin_http_wire::json_response(
            String::new(),
            StatusCode::from_u16(status).expect("telemetry status"),
            scheme,
            id,
        );
        resp.headers_mut().remove("content-type");
        resp
    }
}

async fn read_body(r: &mut Request<Body>) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    while let Some(frame) = r.body_mut().frame().await {
        let frame = frame.ok()?;
        if let Some(data) = frame.data_ref() {
            if bytes.len() + data.len() > 64 * 1024 {
                return None;
            }
            bytes.extend_from_slice(data);
        }
    }
    Some(bytes)
}

pub async fn serve(
    store: &dyn TelemetryStore,
    limiter: &TelemetryRateLimiter,
    mut r: Request<Body>,
    scheme: &str,
    id: &str,
) -> Response<Body> {
    if !store.feature_enabled().await {
        return reply(204, None, scheme, id);
    }
    let Some(bytes) = read_body(&mut r).await else {
        return reply(400, Some("invalid JSON"), scheme, id);
    };
    let Ok((claimed, report)) = decode_report(&bytes) else {
        return reply(400, Some("invalid JSON"), scheme, id);
    };
    if claimed <= 0 {
        return reply(400, Some("device_id is required"), scheme, id);
    }
    let target = r.uri().path_and_query().map_or("/", |p| p.as_str());
    let inner = target.strip_prefix("/api").unwrap_or(target);
    match store
        .verify_and_record(
            claimed,
            r.headers(),
            r.method().as_str(),
            inner,
            &bytes,
            &report,
            limiter,
        )
        .await
    {
        Ok(()) => reply(204, None, scheme, id),
        Err(TelemetryRejection::Unauthorized) => {
            reply(401, Some("device authentication failed"), scheme, id)
        }
        Err(TelemetryRejection::RateLimited) => reply(429, Some("rate limit exceeded"), scheme, id),
        Err(TelemetryRejection::Unavailable) => {
            reply(500, Some("internal server error"), scheme, id)
        }
    }
}
