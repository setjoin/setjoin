//! Setup control requests share the unix listener's original validation order.
//! The caller must supply storage and the worker-backed restore operations.
mod operator;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{header, Method, Request, Response, StatusCode};
pub use operator::operator_backup;
use serde::Deserialize;
use serde_json::{json, Value};
use setjoin_backup::{restore, store::Store};
use setjoin_http_wire::input::{parse_json, Object};
pub use setjoin_http_wire::response::BoxFuture;
use std::time::Duration;

pub const NAME: &str = "setup-control";
pub const DEFAULT_SOCKET: &str = "/run/setjoin/control.sock";

const BODY_LIMIT: usize = 1 << 20;
const FINALIZE_TIMEOUT: Duration = Duration::from_secs(15);

pub trait SetupControlStore: Send + Sync {
    fn user_count(&self) -> BoxFuture<'_, Result<i64, String>>;
    fn domain_count(&self) -> BoxFuture<'_, i64>;
    fn start_job<'a>(&'a self, kind: &'a str) -> BoxFuture<'a, Result<i64, String>>;
    fn restore_config<'a>(&'a self, backup: &'a Store) -> BoxFuture<'a, Result<i64, String>>;
    fn resolve_blob_target_key<'a>(&'a self, hash: &'a str) -> BoxFuture<'a, String>;
    fn finish_job<'a>(
        &'a self,
        job: i64,
        outcome: Option<&'a str>,
    ) -> BoxFuture<'a, Result<(), String>>;
}

pub struct SetupControlRunner<'a> {
    store: &'a dyn SetupControlStore,
    primary: Option<&'a Store>,
    token: &'a str,
}

type Resp = Response<Full<Bytes>>;

fn finish_resp(builder: hyper::http::response::Builder, body: Full<Bytes>) -> Resp {
    builder.body(body).unwrap_or_else(|_| {
        let mut fallback = Response::new(Full::new(Bytes::from_static(b"internal server error\n")));
        *fallback.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
        fallback
    })
}

fn text(status: StatusCode, body: &'static str, allow: Option<&'static str>) -> Resp {
    let mut b = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8");
    if let Some(allow) = allow {
        b = b.header(header::ALLOW, allow);
    }
    finish_resp(
        b.header("x-content-type-options", "nosniff"),
        Full::new(Bytes::from(body)),
    )
}

fn problem(status: u16, detail: &str) -> Resp {
    problem_with_header(status, detail, None)
}

fn problem_with_header(
    status: u16,
    detail: &str,
    extra: Option<(header::HeaderName, &str)>,
) -> Resp {
    let mut b = Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_TYPE, "application/problem+json");
    if let Some((name, value)) = extra {
        b = b.header(name, value);
    }
    finish_resp(
        b,
        Full::new(Bytes::from(
            setjoin_http_wire::problem::Problem::new(status, detail).body(),
        )),
    )
}

pub fn operator_unavailable(peer_allowed: bool) -> Resp {
    if peer_allowed {
        problem(503, "operator authentication unavailable")
    } else {
        problem(403, "operator peer required")
    }
}

fn json_response(status: u16, value: &Value) -> Resp {
    let body = setjoin_http_wire::json_line(value);
    finish_resp(
        Response::builder()
            .status(status)
            .header(header::CACHE_CONTROL, "no-store")
            .header(header::CONTENT_TYPE, "application/json"),
        Full::new(Bytes::from(body)),
    )
}

// Omitted optional fields keep their defaults. Missing required strings
// still use the configuration validation error below.
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RestoreRequest {
    provider: String,
    endpoint: String,
    region: String,
    bucket: String,
    access_key: String,
    secret_key: String,
    #[serde(rename = "type")]
    kind: String,
    hashes: Vec<String>,
}

impl RestoreRequest {
    fn valid(&self) -> bool {
        !self.bucket.is_empty()
            && !self.access_key.is_empty()
            && !self.secret_key.is_empty()
            && matches!(self.kind.as_str(), "full" | "config" | "blobs")
    }
}

impl<'a> SetupControlRunner<'a> {
    pub fn new(
        store: &'a dyn SetupControlStore,
        primary: Option<&'a Store>,
        token: &'a str,
    ) -> Self {
        Self {
            store,
            primary,
            token,
        }
    }
    pub async fn handle<B>(&self, req: Request<B>) -> Resp
    where
        B: hyper::body::Body<Data = Bytes>,
        B::Error: Into<setjoin_http_wire::response::BoxError>,
    {
        let path = req.uri().path().to_owned();
        let preflight = match path.as_str() {
            "/setup/preflight" => true,
            "/setup/restore" => false,
            _ => return text(StatusCode::NOT_FOUND, "404 page not found\n", None),
        };
        if req.method() != Method::POST {
            return text(
                StatusCode::METHOD_NOT_ALLOWED,
                "Method Not Allowed\n",
                Some("POST"),
            );
        }
        if self.token.is_empty() {
            eprintln!("setjoin-gateway: setup call refused: SETJOIN_SETUP_TOKEN is not configured");
            return problem(503, "setup token not configured");
        }
        let provided = req
            .headers()
            .get("x-setup-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !token_matches(provided, self.token) {
            eprintln!("setjoin-gateway: setup call refused: invalid setup token");
            return problem(403, "invalid setup token");
        }
        let body = match Limited::new(req.into_body(), BODY_LIMIT).collect().await {
            Ok(collected) => collected.to_bytes(),
            Err(_) => return problem(400, "invalid JSON body"),
        };
        let Ok(Object(request)) = parse_json::<Object<RestoreRequest>>(&body) else {
            return problem(400, "invalid JSON body");
        };
        if !request.valid() {
            return problem(
                400,
                "Invalid restore configuration. Check the required fields.",
            );
        }
        // A restore or preflight must never run against a populated system.
        match self.store.user_count().await {
            Err(e) => {
                eprintln!("setjoin-gateway: restore: user count check failed: {e}");
                return problem(500, "internal error");
            }
            Ok(n) if n > 0 => return problem(409, "Setup already completed"),
            Ok(_) => {}
        }
        let Some(primary) = self.primary else {
            return problem(503, "restore unavailable: primary storage not configured");
        };
        let backup = match Store::driver(
            &request.provider,
            &request.endpoint,
            &request.region,
            &request.bucket,
            &request.access_key,
            &request.secret_key,
        ) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("setjoin-gateway: restore: backup driver init failed: {e}");
                return problem(400, "failed to connect to backup provider");
            }
        };
        if preflight {
            self.preflight(&backup).await
        } else {
            self.restore(primary, &backup, &request).await
        }
    }

    async fn preflight(&self, backup: &Store) -> Resp {
        let manifest = match restore::download_manifest(backup).await {
            Ok(m) => m,
            Err(e) => {
                eprintln!("setjoin-gateway: preflight: manifest download failed: {e}");
                return problem(400, "backup manifest missing or unreadable");
            }
        };
        let domains = self.store.domain_count().await;
        json_response(
            200,
            &json!({
                "timestamp": manifest.timestamp,
                "blob_count": manifest.blob_count,
                "blob_total_size_bytes": manifest.blob_total_size_bytes,
                "config_size_bytes": manifest.config_size_bytes,
                "user_count": 0,
                "domain_count": domains,
                "warnings": [],
            }),
        )
    }

    async fn restore(&self, primary: &Store, backup: &Store, request: &RestoreRequest) -> Resp {
        let job = match self.store.start_job(&request.kind).await {
            Ok(id) => id,
            Err(e) => {
                eprintln!("setjoin-gateway: restore: could not claim restore slot: {e}");
                return problem(409, "a restore is already in progress");
            }
        };
        let mut errors: Vec<String> = Vec::new();
        let mut keys = 0;
        let mut blobs = 0;
        let mut hard: Option<String> = None;
        if matches!(request.kind.as_str(), "config" | "full") {
            match self.store.restore_config(backup).await {
                Ok(n) => keys = n,
                Err(e) => hard = Some(format!("restore config: {e}")),
            }
        }
        if hard.is_none() && matches!(request.kind.as_str(), "blobs" | "full") {
            if request.hashes.is_empty() {
                match restore::download_manifest(backup).await {
                    Ok(manifest) => {
                        let (n, errs) =
                            restore::restore_from_manifest(primary, backup, &manifest).await;
                        blobs = n;
                        errors = errs;
                    }
                    Err(e) => hard = Some(format!("download manifest: {e}")),
                }
            } else {
                let mut items = Vec::with_capacity(request.hashes.len());
                for hash in &request.hashes {
                    let target_key = self.store.resolve_blob_target_key(hash).await;
                    items.push((hash.clone(), target_key));
                }
                let (n, errs) =
                    restore::restore_missing_blobs_with_keys(primary, backup, &items).await;
                blobs = n;
                errors = errs;
            }
        }
        let outcome = match (&hard, errors.first()) {
            (Some(e), _) => Some(e.clone()),
            (None, Some(first)) => {
                Some(format!("{} restore error(s); first: {first}", errors.len()))
            }
            _ => None,
        };
        // Always release the slot and record the outcome, on a context that survives the caller.
        if let Ok(Err(e)) | Err(e) = tokio::time::timeout(
            FINALIZE_TIMEOUT,
            self.store.finish_job(job, outcome.as_deref()),
        )
        .await
        .map_err(|_| "finish timed out".to_string())
        {
            eprintln!("setjoin-gateway: restore: finish job failed: {e} job_id={job}");
            hard = Some(e);
        }
        let (status, label) = if hard.is_some() {
            (500, "failed")
        } else {
            (200, "completed")
        };
        json_response(
            status,
            &json!({
                "status": label,
                "restore_job_id": job,
                "restored_config_keys": keys,
                "restored_blobs": blobs,
                "errors": errors,
            }),
        )
    }
}

/// Constant-time comparison through ring's HMAC verification under a throwaway key (ring exposes no
/// public constant-time equality; `hmac::verify` is the audited primitive).
fn token_matches(provided: &str, expected: &str) -> bool {
    use ring::{hmac, rand};
    let Ok(key) = hmac::Key::generate(hmac::HMAC_SHA256, &rand::SystemRandom::new()) else {
        return false;
    };
    hmac::verify(
        &key,
        provided.as_bytes(),
        hmac::sign(&key, expected.as_bytes()).as_ref(),
    )
    .is_ok()
}
