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

/// Set by the gateway only for a bound PdfSet endpoint, including method errors.
#[derive(Clone, Copy)]
pub struct PdfSetRequest;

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

/// Restores already-observed frames and errors ahead of an unconsumed remainder
/// stream so a `proof_body` probe never truncates or drops trailers/errors (B6).
struct ChainedBody {
    prefix: std::collections::VecDeque<Result<hyper::body::Frame<bytes::Bytes>, crate::BoxError>>,
    rest: Body,
}

impl hyper::body::Body for ChainedBody {
    type Data = bytes::Bytes;
    type Error = crate::BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        if let Some(item) = self.prefix.pop_front() {
            return std::task::Poll::Ready(Some(item));
        }
        Pin::new(&mut self.rest).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.prefix.is_empty() && self.rest.is_end_stream()
    }
}

fn restore_body(
    r: &mut Request<Body>,
    prefix: std::collections::VecDeque<Result<hyper::body::Frame<bytes::Bytes>, crate::BoxError>>,
) {
    let rest = std::mem::replace(
        r.body_mut(),
        http_body_util::Empty::<bytes::Bytes>::new()
            .map_err(|never| match never {})
            .boxed(),
    );
    *r.body_mut() = ChainedBody { prefix, rest }.boxed();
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
        match frame {
            Ok(frame) => {
                if let Some(data) = frame.data_ref() {
                    if data.len() > DEVICE_PROOF_MAX_BODY - bytes.len() {
                        frames.push_back(Ok(frame));
                        restore_body(r, frames);
                        return None;
                    }
                    bytes.extend_from_slice(data);
                }
                frames.push_back(Ok(frame));
            }
            Err(err) => {
                frames.push_back(Err(err));
                restore_body(r, frames);
                return None;
            }
        }
    }
    restore_body(r, frames);
    Some(bytes)
}

/// Captures the request body (up to `DEVICE_PROOF_MAX_BODY`) when all device
/// proof headers are present. Returns `None` when proof headers are absent or
/// the body is unavailable (e.g., exceeds `DEVICE_PROOF_MAX_BODY` or errors).
pub async fn capture_device_proof_body(r: &mut Request<Body>) -> Option<Vec<u8>> {
    if has_all_device_proof_headers(r.headers()) {
        proof_body(r).await
    } else {
        None
    }
}

pub fn protected(r: &Request<Body>) -> bool {
    use setjoin_edge_contract::routes::{registrations, RequestPath};
    let request = RequestPath::new(r.uri().path());
    registrations().any(|(group, method, pattern)| {
        let Some((candidate, _)) = request.candidate(group.mount, group.scope, pattern) else {
            return false;
        };
        group.middleware.is_some_and(|policy| policy.session)
            && setjoin_edge_contract::routes::method_score(method, r.method().as_str()).is_some()
            && crate::routes::path_score(pattern, candidate).is_some()
    })
}

pub fn problem(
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

pub fn not_found(headers: &HeaderMap, identity: &ClientIdentity) -> Response<Body> {
    let mut response = problem(headers, identity, 404, "not found");
    crate::problem::set_body(&mut response, "404 page not found\n".into());
    response.headers_mut().insert(
        "content-type",
        hyper::header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

pub fn revoked_problem(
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

/// Object-safe outer HTTP admission gate installed by the host router.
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
            let body_bytes = capture_device_proof_body(req).await;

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
                body: body_bytes.as_deref(),
                tls_active: ctx.identity.proto == "https",
                require_tls: false,
                drive_path,
                required_app: req.extensions().get::<PdfSetRequest>().map(|_| "pdf"),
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
                    match map_http_gate_denial(&self.gate, req, ctx, denial, requires_session).await
                    {
                        Some(response) => Err(response),
                        None => Ok(None),
                    }
                }
            }
        })
    }
}

/// Machine-readable marker attached to `DenylistUnavailable` HTTP denials so
/// internal protocol adapters preserve infrastructure unavailability (`503`)
/// without matching English response text.
#[derive(Clone, Copy, Debug)]
pub struct DenylistUnavailableMarker;

async fn map_http_gate_denial<K: KeySource + 'static>(
    gate: &PolicyGate<K>,
    req: &Request<Body>,
    ctx: &RequestContext,
    denial: GateDenial,
    requires_session: bool,
) -> Option<Response<Body>> {
    match denial {
        GateDenial::InvalidCredential
        | GateDenial::DeviceBoundRefused
        | GateDenial::SpnegoFailed
        | GateDenial::MalformedSyntax(_) => match gate.any_runtime_gate_flag_on().await {
            Ok(true) => Some(policy_response(
                req,
                ctx,
                hyper::StatusCode::UNAUTHORIZED,
                crate::problem::Problem::new(401, "Authentication required.").body(),
                false,
            )),
            Ok(false) if requires_session => {
                Some(unauthorized_challenge(req.headers(), &ctx.identity))
            }
            Ok(false) => None,
            Err(_) => Some(unavailable_gate(req, ctx)),
        },
        GateDenial::CsrfOrOriginRejected => Some(deny_gate(
            req,
            ctx,
            hyper::StatusCode::FORBIDDEN,
            "csrf_failed",
            "CSRF validation failed",
            false,
        )),
        GateDenial::EdgeRateLimited | GateDenial::ThreatRateLimited => Some(
            crate::jmap::limit::rate_limited(req.headers().get("x-request-id")),
        ),
        GateDenial::ThreatRejected { delay } => {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            Some(policy_response(
                req,
                ctx,
                hyper::StatusCode::FORBIDDEN,
                crate::problem::Problem::new(403, "Authentication blocked.").body(),
                false,
            ))
        }
        GateDenial::TlsRequired => Some(policy_response(
            req,
            ctx,
            hyper::StatusCode::FORBIDDEN,
            crate::problem::Problem::new(403, "TLS required.").body(),
            false,
        )),
        GateDenial::AuthMethodDisabled(_) => Some(policy_response(
            req,
            ctx,
            hyper::StatusCode::FORBIDDEN,
            crate::problem::Problem::new(403, "Authentication method disabled.").body(),
            false,
        )),
        GateDenial::GuestNotFound | GateDenial::AgentAccessDisabled | GateDenial::GuestRefused => {
            Some(not_found(req.headers(), &ctx.identity))
        }
        GateDenial::GuestInactive => {
            Some(problem(req.headers(), &ctx.identity, 401, "Unauthorized"))
        }
        GateDenial::SessionRevoked => Some(deny_gate(
            req,
            ctx,
            hyper::StatusCode::UNAUTHORIZED,
            "session_revoked",
            "Session has been revoked. Sign in again.",
            false,
        )),
        GateDenial::DenylistUnavailable => Some({
            let mut resp = deny_gate(
                req,
                ctx,
                hyper::StatusCode::UNAUTHORIZED,
                "session_revoked",
                "Session verification unavailable — re-authenticate.",
                false,
            );
            resp.extensions_mut().insert(DenylistUnavailableMarker);
            resp
        }),
        GateDenial::TokenBindingFailed => Some(policy_response(
            req,
            ctx,
            hyper::StatusCode::UNAUTHORIZED,
            crate::problem::runtime_binding(),
            false,
        )),
        GateDenial::SignInFrequencyExpired => Some(deny_gate(
            req,
            ctx,
            hyper::StatusCode::UNAUTHORIZED,
            "sign_in_frequency",
            "Session expired — re-authenticate.",
            true,
        )),
        GateDenial::DeviceComplianceFailed { title, detail } => Some(deny_gate(
            req,
            ctx,
            hyper::StatusCode::FORBIDDEN,
            title,
            detail,
            false,
        )),
        GateDenial::DeviceRevoked => {
            let body = crate::problem::Problem::new(
                403,
                "This device's access has been revoked. Contact your administrator.",
            )
            .body();
            Some(policy_response(
                req,
                ctx,
                hyper::StatusCode::FORBIDDEN,
                body,
                false,
            ))
        }
        GateDenial::DeviceLockdown => {
            let body = crate::problem::Problem::new(
                403,
                "device not enrolled — contact your administrator",
            )
            .code("BZ095")
            .body();
            Some(policy_response(
                req,
                ctx,
                hyper::StatusCode::FORBIDDEN,
                body,
                false,
            ))
        }
        GateDenial::PolicyBlocked {
            reason,
            remediation,
            terms_id,
            ..
        } => Some(policy_response(
            req,
            ctx,
            hyper::StatusCode::FORBIDDEN,
            crate::problem::runtime_block(&reason, &remediation, terms_id),
            false,
        )),
        GateDenial::StepUpRequired { reason, .. } => Some(deny_gate(
            req,
            ctx,
            hyper::StatusCode::UNAUTHORIZED,
            "step_up_required",
            &reason,
            true,
        )),
        GateDenial::EntitlementDenied(_) => Some(policy_response(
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
        )),
        GateDenial::MailboxBlocked => Some(problem(
            req.headers(),
            &ctx.identity,
            403,
            "mailbox access is suspended",
        )),
        GateDenial::NoPrimaryMailbox => Some(problem(
            req.headers(),
            &ctx.identity,
            403,
            "no primary mailbox",
        )),
        GateDenial::TotpRefused => Some(problem(req.headers(), &ctx.identity, 401, "Unauthorized")),
        GateDenial::ProtocolDisabled(_) => Some(protocol_disabled(req, ctx)),
        GateDenial::Unavailable(_) => Some(unavailable_gate(req, ctx)),
    }
}

pub fn protocol_disabled(req: &Request<Body>, ctx: &RequestContext) -> Response<Body> {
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
) -> Response<Body> {
    let id = crate::jmap::reply::request_id(
        r.headers().get("x-request-id"),
        crate::jmap::random().unwrap_or([0; 16]),
    );
    let mut response =
        setjoin_http_wire::response::problem_response(body, status, None, c.identity.proto, &id);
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
    )
}

fn unavailable_gate(r: &Request<Body>, c: &RequestContext) -> Response<Body> {
    policy_response(
        r,
        c,
        hyper::StatusCode::SERVICE_UNAVAILABLE,
        crate::problem::Problem::new(503, "Runtime access verification unavailable.").body(),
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

    struct FrameStream(std::collections::VecDeque<Result<Frame<Bytes>, crate::BoxError>>);
    impl hyper::body::Body for FrameStream {
        type Data = Bytes;
        type Error = crate::BoxError;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            std::task::Poll::Ready(self.0.pop_front())
        }
    }

    #[tokio::test]
    async fn proof_body_preserves_prefix_error_and_remainder_on_read_error() {
        let stream = FrameStream(std::collections::VecDeque::from([
            Ok(Frame::data(Bytes::from_static(b"hello "))),
            Err(std::io::Error::other("injected read error").into()),
            Ok(Frame::data(Bytes::from_static(b"world"))),
        ]));
        let mut req = Request::post("/api/upload").body(stream.boxed()).unwrap();
        assert!(proof_body(&mut req).await.is_none());

        let mut body = req.into_body();
        let first = body.frame().await.unwrap().unwrap();
        assert_eq!(first.into_data().unwrap().as_ref(), b"hello ");
        assert!(body.frame().await.unwrap().is_err());
        let third = body.frame().await.unwrap().unwrap();
        assert_eq!(third.into_data().unwrap().as_ref(), b"world");
        assert!(body.frame().await.is_none());
    }

    #[tokio::test]
    async fn proof_body_preserves_data_and_trailers_on_success() {
        let mut trailers = HeaderMap::new();
        trailers.insert("x-checksum", "abc123".parse().unwrap());
        let stream = FrameStream(std::collections::VecDeque::from([
            Ok(Frame::data(Bytes::from_static(b"part1-"))),
            Ok(Frame::data(Bytes::from_static(b"part2"))),
            Ok(Frame::trailers(trailers)),
        ]));
        let mut req = Request::post("/api/upload").body(stream.boxed()).unwrap();
        let captured = proof_body(&mut req).await.expect("body should be captured");
        assert_eq!(captured, b"part1-part2");

        let collected = req.into_body().collect().await.unwrap();
        assert_eq!(
            collected
                .trailers()
                .and_then(|t| t.get("x-checksum"))
                .and_then(|v| v.to_str().ok()),
            Some("abc123")
        );
        assert_eq!(collected.to_bytes().as_ref(), b"part1-part2");
    }

    #[tokio::test]
    async fn capture_device_proof_body_distinguishes_empty_from_unavailable() {
        let mut empty_req = Request::post("/api/drive/item")
            .body(
                http_body_util::Empty::<Bytes>::new()
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap();
        for h in DEVICE_PROOF_HEADERS {
            empty_req.headers_mut().insert(h, "v".parse().unwrap());
        }
        assert_eq!(
            capture_device_proof_body(&mut empty_req).await,
            Some(Vec::new()),
            "legitimate empty body with device proof headers must capture as Some(empty)"
        );

        let payload = vec![b'Z'; DEVICE_PROOF_MAX_BODY + 16];
        let mut over_limit_req = Request::post("/api/upload")
            .header(header::CONTENT_LENGTH, payload.len().to_string())
            .body(
                http_body_util::Full::new(Bytes::from(payload.clone()))
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap();
        for h in DEVICE_PROOF_HEADERS {
            over_limit_req.headers_mut().insert(h, "v".parse().unwrap());
        }
        assert_eq!(
            capture_device_proof_body(&mut over_limit_req).await,
            None,
            "unavailable/over-limit body must capture as None rather than empty"
        );
        let collected = over_limit_req
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(collected.as_ref(), payload.as_slice());

        let mut no_headers_req = Request::post("/api/drive/item")
            .body(
                http_body_util::Empty::<Bytes>::new()
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap();
        assert_eq!(
            capture_device_proof_body(&mut no_headers_req).await,
            None,
            "missing device proof headers must not capture body"
        );
    }

    #[tokio::test]
    async fn map_http_gate_denial_and_adapter_helpers_cover_variants() {
        struct NoKeys;
        impl KeySource for NoKeys {
            async fn key(&self, _kid: &str) -> Option<setjoin_authz::token::VerifyingKey> {
                None
            }
        }
        let pool =
            setjoin_pg::AppPool::from_dsn("postgres://u:p@127.0.0.1:1/db?connect_timeout=1", 1)
                .unwrap();
        let gate = Arc::new(PolicyGate::new(pool, Arc::new(NoKeys), "https://iss.test"));
        let adapter = PolicyGateHttpAdapter::new(gate.clone());
        assert!(Arc::ptr_eq(adapter.policy_gate(), &gate));
        adapter.shutdown().await;

        let allow = GatewayGuestAllowlist;
        assert!(!allow.allows("INVALID METHOD!", "/api/x"));

        let ctx = RequestContext {
            identity: crate::ClientIdentity {
                client_ip: "127.0.0.1".parse().unwrap(),
                proto: "https",
            },
        };
        let req = Request::get("/api/v1/mail")
            .header(header::AUTHORIZATION, "Basic dXNlcjpzZWNyZXQ=")
            .body(
                http_body_util::Empty::<Bytes>::new()
                    .map_err(|n| match n {})
                    .boxed(),
            )
            .unwrap();
        assert_eq!(
            protocol_disabled(&req, &ctx).status(),
            hyper::StatusCode::NOT_FOUND
        );

        for d in [
            GateDenial::InvalidCredential,
            GateDenial::CsrfOrOriginRejected,
            GateDenial::EdgeRateLimited,
            GateDenial::ThreatRejected {
                delay: std::time::Duration::ZERO,
            },
            GateDenial::TlsRequired,
            GateDenial::GuestNotFound,
            GateDenial::GuestRefused,
            GateDenial::GuestInactive,
            GateDenial::SessionRevoked,
            GateDenial::DenylistUnavailable,
            GateDenial::TokenBindingFailed,
            GateDenial::SignInFrequencyExpired,
            GateDenial::DeviceComplianceFailed {
                title: "t",
                detail: "d",
            },
            GateDenial::DeviceRevoked,
            GateDenial::DeviceLockdown,
            GateDenial::PolicyBlocked {
                reason: "r".into(),
                remediation: "rem".into(),
                terms_id: 0,
                correlation_id: None,
            },
            GateDenial::StepUpRequired {
                reason: "s".into(),
                correlation_id: None,
            },
            GateDenial::EntitlementDenied("mail".into()),
            GateDenial::MailboxBlocked,
            GateDenial::NoPrimaryMailbox,
            GateDenial::TotpRefused,
            GateDenial::ProtocolDisabled("feature.imap"),
            GateDenial::AuthMethodDisabled("oidc"),
            GateDenial::DeviceBoundRefused,
            GateDenial::Unavailable("down".into()),
        ] {
            let res = map_http_gate_denial(&gate, &req, &ctx, d, true).await;
            assert!(res.is_some());
        }
        let _ = map_http_gate_denial(&gate, &req, &ctx, GateDenial::InvalidCredential, false).await;

        let reauth = Request::get("/api/v1/mail")
            .header("x-request-id", crate::response_projection::REQUEST_ID)
            .body(Body::default())
            .unwrap();
        let response = map_http_gate_denial(
            &gate,
            &reauth,
            &ctx,
            GateDenial::SignInFrequencyExpired,
            true,
        )
        .await
        .expect("expired sessions require reauthentication");
        assert_eq!(response.headers()["www-authenticate"], "reauth");
        crate::response_projection::assert_problem(
            response,
            401,
            "Session expired — re-authenticate.",
            "",
            None,
            serde_json::json!({"title": "sign_in_frequency"}),
        )
        .await;

        use hyper::body::Body as _;
        let mut chained = ChainedBody {
            prefix: std::collections::VecDeque::from([Ok(hyper::body::Frame::data(
                Bytes::from_static(b"hi"),
            ))]),
            rest: http_body_util::Empty::<Bytes>::new()
                .map_err(|n| match n {})
                .boxed(),
        };
        assert!(!chained.is_end_stream());
        assert!(http_body_util::BodyExt::frame(&mut chained).await.is_some());
        assert!(chained.is_end_stream());
        assert!(adapter
            .check_optional_guest_belt(
                req.headers(),
                "GET",
                "/api/x",
                ProtocolSurface::Http,
                &ctx.identity
            )
            .await
            .is_none());
    }
}
