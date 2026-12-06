//! Thin HTTP wire adapter around [`setjoin_authz::policy_gate::PolicyGate`] (#679).
//!
//! Preserves streaming-body safety (`<= 1 MiB` proof buffering via `ChainedBody`
//! only when all five `DEVICE_PROOF_HEADERS` are present) and exact
//! `401`/`403`/`429`/`503` wire Problem Details & remediation headers.

use crate::{routes::RequestContext, Body, ClientIdentity};
use http_body_util::BodyExt;
use hyper::{header, HeaderMap, Method, Request, Response};
use setjoin_authz::{
    policy_gate::{
        BoxFuture, GateAdmission, GateCredential, GateDenial, GateRequest, GuestAllowlist,
        PolicyGate, ProtocolSurface,
    },
    policy_runtime::PolicyRuntime,
    token::{self, KeySource},
};
use std::{pin::Pin, sync::Arc};
use tokio::sync::{watch, Mutex};

/// Request extension set when Conditional Access grants `limited_web` (#281 item 8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LimitedWeb(pub bool);

/// Whether Conditional Access projected `limited_web` onto this request.
pub fn is_limited_web<B>(r: &Request<B>) -> bool {
    r.extensions().get::<LimitedWeb>().is_some_and(|v| v.0)
}

pub type LimitedWebHook = Arc<dyn Fn(&mut Request<Body>, bool) + Send + Sync>;

const DEVICE_PROOF_MAX_BODY: usize = 1 << 20;
const DEVICE_PROOF_HEADERS: [&str; 5] = [
    "x-device-id",
    "x-device-hmac",
    "x-device-nonce",
    "x-device-timestamp",
    "x-device-body-sha256",
];

pub(crate) fn has_all_device_proof_headers(headers: &HeaderMap) -> bool {
    DEVICE_PROOF_HEADERS
        .iter()
        .all(|h| headers.contains_key(*h))
}

/// Restores already-buffered frames ahead of an unconsumed remainder stream so
/// an over-limit `proof_body` probe never silently truncates a downstream body (B6).
struct ChainedBody {
    prefix: std::collections::VecDeque<hyper::body::Frame<bytes::Bytes>>,
    rest: Body,
}

impl hyper::body::Body for ChainedBody {
    type Data = bytes::Bytes;
    type Error = crate::BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        if let Some(frame) = self.prefix.pop_front() {
            return std::task::Poll::Ready(Some(Ok(frame)));
        }
        Pin::new(&mut self.rest).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.prefix.is_empty() && self.rest.is_end_stream()
    }
}

pub(crate) async fn proof_body(r: &mut Request<Body>) -> Option<Vec<u8>> {
    if let Some(len) = r
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        if len > DEVICE_PROOF_MAX_BODY {
            return None;
        }
    }
    let mut bytes = Vec::new();
    let mut frames = std::collections::VecDeque::new();
    while let Some(frame) = r.body_mut().frame().await {
        let frame = frame.ok()?;
        let over_limit = frame
            .data_ref()
            .is_some_and(|data| bytes.len() + data.len() > DEVICE_PROOF_MAX_BODY);
        if over_limit {
            frames.push_back(frame);
            let rest = std::mem::replace(
                r.body_mut(),
                http_body_util::Empty::<bytes::Bytes>::new()
                    .map_err(|never| match never {})
                    .boxed(),
            );
            *r.body_mut() = ChainedBody {
                prefix: frames,
                rest,
            }
            .boxed();
            return None;
        }
        if let Some(data) = frame.data_ref() {
            bytes.extend_from_slice(data);
        }
        frames.push_back(frame);
    }
    *r.body_mut() = http_body_util::Full::new(bytes::Bytes::from(bytes.clone()))
        .map_err(|never| match never {})
        .boxed();
    Some(bytes)
}

pub(crate) fn protected(r: &Request<Body>) -> bool {
    let path = r
        .uri()
        .path()
        .strip_prefix("/api/")
        .map(|s| format!("/{s}"))
        .unwrap_or_else(|| r.uri().path().to_owned());
    include_str!("../data/route_inventory.golden")
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .any(|(pattern, chain)| {
            if !chain.split(" > ").any(|m| m == "requireAuth") {
                return false;
            }
            let (method, pattern) = pattern.split_once(' ').unwrap_or(("*", pattern));
            (method == "*"
                || method == r.method().as_str()
                || (method == "GET" && r.method() == Method::HEAD))
                && crate::inventory::path_score(pattern, &path).is_some()
        })
}

pub(crate) fn problem(
    headers: &HeaderMap,
    identity: &ClientIdentity,
    status: u16,
    detail: &str,
) -> Response<Body> {
    let id = crate::jmap::reply::request_id(
        headers.get("x-request-id"),
        crate::jmap::random().unwrap_or([0; 16]),
    );
    let mut response = crate::jmap::reply::response(
        crate::problem::Problem::new(status, detail).body(),
        identity.proto,
        id,
    );
    *response.status_mut() =
        hyper::StatusCode::from_u16(status).unwrap_or(hyper::StatusCode::INTERNAL_SERVER_ERROR);
    response.headers_mut().insert(
        "content-type",
        hyper::header::HeaderValue::from_static("application/problem+json"),
    );
    response
}

pub(crate) fn not_found(headers: &HeaderMap, identity: &ClientIdentity) -> Response<Body> {
    let mut response = problem(headers, identity, 404, "not found");
    crate::problem::set_body(&mut response, "404 page not found\n".into());
    response.headers_mut().insert(
        "content-type",
        hyper::header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

pub(crate) fn revoked_problem(
    headers: &HeaderMap,
    identity: &ClientIdentity,
    detail: &str,
) -> Response<Body> {
    let mut response = problem(headers, identity, 401, detail);
    crate::problem::set_body(
        &mut response,
        crate::problem::middleware(401, "session_revoked", detail),
    );
    response
}

/// [`GuestAllowlist`] implementation backed by the frozen Go guestgate rule table.
pub struct GatewayGuestAllowlist;

impl GuestAllowlist for GatewayGuestAllowlist {
    fn allows(&self, method: &str, path: &str) -> bool {
        let Ok(parsed) = Method::from_bytes(method.as_bytes()) else {
            return false;
        };
        crate::guest_allowlist::allowed(&parsed, path)
    }
}

/// Object-safe outer HTTP admission gate stored on [`crate::RouteTable`].
pub trait HttpPolicyGate: Send + Sync + 'static {
    fn initialize(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    fn shutdown(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    /// Lightweight Step 5 guest belt before route rate budgets.
    fn check_optional_guest_belt<'a>(
        &'a self,
        headers: &'a HeaderMap,
        method: &'a str,
        path: &'a str,
        surface: ProtocolSurface,
        identity: &'a ClientIdentity,
    ) -> BoxFuture<'a, Option<Response<Body>>>;

    /// Full 9-stage HTTP admission at Step 6/7 for protected or session-requiring routes.
    fn admit_http<'a>(
        &'a self,
        req: &'a mut Request<Body>,
        ctx: &'a RequestContext,
        surface: ProtocolSurface,
        requires_session: bool,
    ) -> BoxFuture<'a, Result<Option<GateAdmission>, Response<Body>>>;
}

/// Concrete [`HttpPolicyGate`] backed by `PolicyGate<K>`.
pub struct PolicyGateHttpAdapter<K: KeySource + 'static> {
    gate: Arc<PolicyGate<K>>,
    limited_web_hook: Option<LimitedWebHook>,
    lifecycle: Mutex<Option<(watch::Sender<bool>, PolicyRuntime<K>)>>,
}

impl<K: KeySource + 'static> PolicyGateHttpAdapter<K> {
    pub fn new(gate: Arc<PolicyGate<K>>) -> Self {
        Self {
            gate,
            limited_web_hook: None,
            lifecycle: Mutex::new(None),
        }
    }

    pub fn from_runtime(runtime: PolicyRuntime<K>, stop_tx: watch::Sender<bool>) -> Self {
        Self {
            gate: runtime.policy_gate().clone(),
            limited_web_hook: None,
            lifecycle: Mutex::new(Some((stop_tx, runtime))),
        }
    }

    pub fn with_limited_web_hook(mut self, hook: LimitedWebHook) -> Self {
        self.limited_web_hook = Some(hook);
        self
    }

    pub fn policy_gate(&self) -> &Arc<PolicyGate<K>> {
        &self.gate
    }
}

impl<K: KeySource + 'static> HttpPolicyGate for PolicyGateHttpAdapter<K> {
    fn shutdown(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let owned = self.lifecycle.lock().await.take();
            if let Some((stop_tx, runtime)) = owned {
                let _ = stop_tx.send(true);
                runtime.shutdown().await;
            }
        })
    }

    fn check_optional_guest_belt<'a>(
        &'a self,
        headers: &'a HeaderMap,
        method: &'a str,
        path: &'a str,
        surface: ProtocolSurface,
        identity: &'a ClientIdentity,
    ) -> BoxFuture<'a, Option<Response<Body>>> {
        Box::pin(async move {
            match self
                .gate
                .check_optional_guest_belt(headers, method, path, surface)
                .await
            {
                Ok(()) => None,
                Err(GateDenial::GuestNotFound | GateDenial::GuestRefused) => {
                    Some(not_found(headers, identity))
                }
                Err(GateDenial::GuestInactive) => {
                    Some(problem(headers, identity, 401, "Unauthorized"))
                }
                Err(GateDenial::Unavailable(_)) => {
                    Some(problem(headers, identity, 503, "service unavailable"))
                }
                Err(_) => Some(not_found(headers, identity)),
            }
        })
    }

    fn admit_http<'a>(
        &'a self,
        req: &'a mut Request<Body>,
        ctx: &'a RequestContext,
        surface: ProtocolSurface,
        requires_session: bool,
    ) -> BoxFuture<'a, Result<Option<GateAdmission>, Response<Body>>> {
        Box::pin(async move {
            let token = token::presented(req.headers());
            if token.is_none() && !req.headers().contains_key(header::AUTHORIZATION) {
                if requires_session {
                    return Err(unauthorized_challenge(req.headers(), &ctx.identity));
                }
                return Ok(None);
            }
            let Some(raw_token) = token else {
                // Non-JWT Authorization header (e.g. Basic/empty Bearer) on a non-DAV route:
                // refuse with 401 "Authentication required." if any runtime gate toggle is ON.
                return match self.gate.any_runtime_gate_flag_on().await {
                    Ok(true) => Err(policy_response(
                        req,
                        ctx,
                        hyper::StatusCode::UNAUTHORIZED,
                        crate::problem::Problem::new(401, "Authentication required.").body(),
                        false,
                        false,
                    )),
                    Ok(false) if requires_session => {
                        Err(unauthorized_challenge(req.headers(), &ctx.identity))
                    }
                    Ok(false) => Ok(None),
                    Err(_) => Err(unavailable_gate(req, ctx)),
                };
            };

            let has_bearer_hdr = req
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|h| h.strip_prefix("Bearer ").is_some_and(|s| !s.is_empty()));
            let from_cookie = !has_bearer_hdr;

            // Preserve streaming body safety (B6): only buffer <= 1 MiB when all 5 device
            // proof headers are present; over-limit streams are restored via ChainedBody.
            let body_bytes = if has_all_device_proof_headers(req.headers()) {
                proof_body(req).await.unwrap_or_default()
            } else {
                Vec::new()
            };

            let path_only = req.uri().path().to_owned();
            let full_path_query = req
                .uri()
                .path_and_query()
                .map_or("/", |pq| pq.as_str())
                .to_owned();
            let drive_path = matches!(path_only.as_str(), "/drive" | "/api/drive")
                || path_only.starts_with("/drive/")
                || path_only.starts_with("/api/drive/");
            let method = req.method().as_str().to_owned();
            let ua = req
                .headers()
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let headers = req.headers().clone();

            let gate_req = GateRequest {
                surface,
                credential: GateCredential::Jwt {
                    token: &raw_token,
                    from_cookie,
                },
                client_ip: ctx.identity.client_ip,
                user_agent: &ua,
                method: &method,
                path: &full_path_query,
                scheme: ctx.identity.proto,
                allowed_origin_host: "",
                production: false,
                headers: Some(&headers),
                body: &body_bytes,
                tls_active: ctx.identity.proto == "https",
                require_tls: false,
                drive_path,
                required_app: None,
                now_secs: None,
            };

            match self.gate.admit(&gate_req).await {
                Ok(admission) => {
                    if admission.limited_web() {
                        req.extensions_mut().insert(LimitedWeb(true));
                        if let Some(hook) = &self.limited_web_hook {
                            hook(req, true);
                        }
                    }
                    Ok(Some(admission))
                }
                Err(denial) => {
                    map_http_gate_denial(&self.gate, req, ctx, denial, requires_session).await
                }
            }
        })
    }
}

async fn map_http_gate_denial<K: KeySource + 'static>(
    gate: &PolicyGate<K>,
    req: &Request<Body>,
    ctx: &RequestContext,
    denial: GateDenial,
    requires_session: bool,
) -> Result<Option<GateAdmission>, Response<Body>> {
    match denial {
        GateDenial::InvalidCredential
        | GateDenial::DeviceBoundRefused
        | GateDenial::SpnegoFailed
        | GateDenial::MalformedSyntax(_) => match gate.any_runtime_gate_flag_on().await {
            Ok(true) => Err(policy_response(
                req,
                ctx,
                hyper::StatusCode::UNAUTHORIZED,
                crate::problem::Problem::new(401, "Authentication required.").body(),
                false,
                false,
            )),
            Ok(false) if requires_session => {
                Err(unauthorized_challenge(req.headers(), &ctx.identity))
            }
            Ok(false) => Ok(None),
            Err(_) => Err(unavailable_gate(req, ctx)),
        },
        GateDenial::CsrfOrOriginRejected => Err(deny_gate(
            req,
            ctx,
            hyper::StatusCode::FORBIDDEN,
            "csrf_failed",
            "CSRF validation failed",
            false,
        )),
        GateDenial::EdgeRateLimited | GateDenial::ThreatRateLimited => Err(
            crate::jmap::limit::rate_limited(req.headers().get("x-request-id")),
        ),
        GateDenial::ThreatRejected { delay } => {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            Err(policy_response(
                req,
                ctx,
                hyper::StatusCode::FORBIDDEN,
                crate::problem::Problem::new(403, "Authentication blocked.").body(),
                false,
                false,
            ))
        }
        GateDenial::TlsRequired => Err(policy_response(
            req,
            ctx,
            hyper::StatusCode::FORBIDDEN,
            crate::problem::Problem::new(403, "TLS required.").body(),
            false,
            false,
        )),
        GateDenial::AuthMethodDisabled(_) => Err(policy_response(
            req,
            ctx,
            hyper::StatusCode::FORBIDDEN,
            crate::problem::Problem::new(403, "Authentication method disabled.").body(),
            false,
            false,
        )),
        GateDenial::GuestNotFound | GateDenial::AgentAccessDisabled | GateDenial::GuestRefused => {
            Err(not_found(req.headers(), &ctx.identity))
        }
        GateDenial::GuestInactive => {
            Err(problem(req.headers(), &ctx.identity, 401, "Unauthorized"))
        }
        GateDenial::SessionRevoked => Err(deny_gate(
            req,
            ctx,
            hyper::StatusCode::UNAUTHORIZED,
            "session_revoked",
            "Session has been revoked. Sign in again.",
            false,
        )),
        GateDenial::DenylistUnavailable => Err(deny_gate(
            req,
            ctx,
            hyper::StatusCode::UNAUTHORIZED,
            "session_revoked",
            "Session verification unavailable — re-authenticate.",
            false,
        )),
        GateDenial::TokenBindingFailed => Err(policy_response(
            req,
            ctx,
            hyper::StatusCode::UNAUTHORIZED,
            crate::problem::runtime_binding(),
            false,
            false,
        )),
        GateDenial::SignInFrequencyExpired => Err(deny_gate(
            req,
            ctx,
            hyper::StatusCode::UNAUTHORIZED,
            "sign_in_frequency",
            "Session expired — re-authenticate.",
            true,
        )),
        GateDenial::DeviceComplianceFailed { title, detail } => Err(deny_gate(
            req,
            ctx,
            hyper::StatusCode::FORBIDDEN,
            &title,
            &detail,
            false,
        )),
        GateDenial::DeviceRevoked => {
            let body = format!(
                "{{\"detail\":{},\"status\":403,\"title\":\"Forbidden\"}}\n",
                crate::problem::go_string(
                    "This device's access has been revoked. Contact your administrator."
                )
            );
            Err(policy_response(
                req,
                ctx,
                hyper::StatusCode::FORBIDDEN,
                body,
                false,
                true,
            ))
        }
        GateDenial::DeviceLockdown => {
            let body = format!(
                "{{\"code\":\"BZ095\",\"detail\":{},\"status\":403,\"title\":\"Forbidden\"}}\n",
                crate::problem::go_string("device not enrolled — contact your administrator")
            );
            Err(policy_response(
                req,
                ctx,
                hyper::StatusCode::FORBIDDEN,
                body,
                false,
                true,
            ))
        }
        GateDenial::PolicyBlocked {
            reason,
            remediation,
            terms_id,
            ..
        } => Err(policy_response(
            req,
            ctx,
            hyper::StatusCode::FORBIDDEN,
            crate::problem::runtime_block(&reason, &remediation, terms_id),
            false,
            false,
        )),
        GateDenial::StepUpRequired { reason, .. } => Err(deny_gate(
            req,
            ctx,
            hyper::StatusCode::UNAUTHORIZED,
            "step_up_required",
            &reason,
            true,
        )),
        GateDenial::EntitlementDenied(_) => Err(policy_response(
            req,
            ctx,
            hyper::StatusCode::FORBIDDEN,
            crate::problem::Problem::new(
                403,
                "Access to this application is not permitted for your account.",
            )
            .kind("https://setjoin.com/errors/forbidden")
            .body(),
            false,
            false,
        )),
        GateDenial::MailboxBlocked => Err(problem(
            req.headers(),
            &ctx.identity,
            403,
            "mailbox access is suspended",
        )),
        GateDenial::NoPrimaryMailbox => Err(problem(
            req.headers(),
            &ctx.identity,
            403,
            "no primary mailbox",
        )),
        GateDenial::TotpRefused => Err(problem(req.headers(), &ctx.identity, 401, "Unauthorized")),
        GateDenial::ProtocolDisabled(_) => Err(protocol_disabled(req, ctx)),
        GateDenial::Unavailable(_) => Err(unavailable_gate(req, ctx)),
    }
}

pub(crate) fn protocol_disabled(req: &Request<Body>, ctx: &RequestContext) -> Response<Body> {
    if crate::dav_auth::has_scheme(req.headers(), b"Basic ") {
        return problem(
            req.headers(),
            &ctx.identity,
            404,
            "protocol disabled by administrator",
        );
    }
    let id = crate::jmap::reply::request_id(
        req.headers().get("x-request-id"),
        crate::jmap::random().unwrap_or([0; 16]),
    );
    crate::caldav::reply(
        404,
        "404 page not found\n".into(),
        Some("text/plain; charset=utf-8"),
        ctx.identity.proto,
        id,
    )
}

pub(crate) fn unauthorized_challenge(
    headers: &HeaderMap,
    identity: &ClientIdentity,
) -> Response<Body> {
    let mut response = problem(headers, identity, 401, "Unauthorized");
    response.headers_mut().insert(
        "www-authenticate",
        header::HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
    );
    response
}

pub(crate) fn policy_response(
    r: &Request<Body>,
    c: &RequestContext,
    status: hyper::StatusCode,
    body: String,
    reauth: bool,
    json: bool,
) -> Response<Body> {
    let id = crate::jmap::reply::request_id(
        r.headers().get("x-request-id"),
        crate::jmap::random().unwrap_or([0; 16]),
    );
    let mut response = crate::jmap::reply::response(body, c.identity.proto, id);
    *response.status_mut() = status;
    response.headers_mut().insert(
        "content-type",
        header::HeaderValue::from_static(if json {
            "application/json"
        } else {
            "application/problem+json"
        }),
    );
    if reauth {
        response.headers_mut().insert(
            "www-authenticate",
            header::HeaderValue::from_static("reauth"),
        );
    }
    response
}

fn deny_gate(
    r: &Request<Body>,
    c: &RequestContext,
    status: hyper::StatusCode,
    title: &str,
    detail: &str,
    reauth: bool,
) -> Response<Body> {
    policy_response(
        r,
        c,
        status,
        crate::problem::middleware(status.as_u16(), title, detail),
        reauth,
        false,
    )
}

fn unavailable_gate(r: &Request<Body>, c: &RequestContext) -> Response<Body> {
    policy_response(
        r,
        c,
        hyper::StatusCode::SERVICE_UNAVAILABLE,
        crate::problem::Problem::new(503, "Runtime access verification unavailable.").body(),
        false,
        false,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use hyper::body::Frame;

    struct ChunkStream(std::collections::VecDeque<Bytes>);
    impl hyper::body::Body for ChunkStream {
        type Data = Bytes;
        type Error = crate::BoxError;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            std::task::Poll::Ready(self.0.pop_front().map(|b| Ok(Frame::data(b))))
        }
    }

    #[tokio::test]
    async fn proof_body_restores_over_limit_stream_without_truncation() {
        let chunk_a = vec![b'A'; 600_000];
        let chunk_b = vec![b'B'; 600_000];
        let chunk_c = vec![b'C'; 100_000];
        let mut expected = Vec::with_capacity(1_300_000);
        expected.extend_from_slice(&chunk_a);
        expected.extend_from_slice(&chunk_b);
        expected.extend_from_slice(&chunk_c);

        let stream = ChunkStream(std::collections::VecDeque::from([
            Bytes::from(chunk_a),
            Bytes::from(chunk_b),
            Bytes::from(chunk_c),
        ]));
        let mut req = Request::post("/api/upload").body(stream.boxed()).unwrap();
        assert!(
            proof_body(&mut req).await.is_none(),
            ">1 MiB streamed body must return None"
        );
        let collected = req.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            collected.as_ref(),
            expected.as_slice(),
            "downstream body must remain 100% intact after >1 MiB proof_body probe (B6)"
        );
    }

    #[tokio::test]
    async fn proof_body_short_circuits_on_large_content_length_and_requires_all_headers() {
        let payload = vec![b'Z'; DEVICE_PROOF_MAX_BODY + 16];
        let mut req = Request::post("/api/upload")
            .header(header::CONTENT_LENGTH, payload.len().to_string())
            .body(
                http_body_util::Full::new(Bytes::from(payload.clone()))
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap();
        assert!(proof_body(&mut req).await.is_none());
        let collected = req.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(collected.as_ref(), payload.as_slice());

        let mut partial = HeaderMap::new();
        partial.insert("x-device-id", "1".parse().unwrap());
        assert!(!has_all_device_proof_headers(&partial));
        for h in DEVICE_PROOF_HEADERS {
            partial.insert(h, "v".parse().unwrap());
        }
        assert!(has_all_device_proof_headers(&partial));
    }
}
