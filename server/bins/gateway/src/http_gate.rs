//! Thin HTTP wire adapter around [`setjoin_authz::policy_gate::PolicyGate`] (#679).
//!
//! Replaces legacy `RuntimeAccess` and `SessionAdmission` execution on live HTTP
//! routes while preserving streaming-body safety (`<= 1 MiB` proof buffering via
//! `ChainedBody` only when all five `DEVICE_PROOF_HEADERS` are present) and
//! exact `401`/`403`/`429`/`503` wire Problem Details & remediation headers.

use crate::{
    routes::RequestContext,
    runtime_access::{has_all_device_proof_headers, proof_body, LimitedWeb, LimitedWebHook},
    Body, ClientIdentity,
};
use hyper::{header, HeaderMap, Method, Request, Response};
use setjoin_authz::{
    policy_gate::{
        BoxFuture, GateAdmission, GateCredential, GateDenial, GateRequest, GuestAllowlist,
        PolicyGate, ProtocolSurface,
    },
    policy_runtime::PolicyRuntime,
    token::{self, KeySource},
};
use std::sync::Arc;
use tokio::sync::{watch, Mutex};

/// [`GuestAllowlist`] implementation backed by the frozen Go guestgate rule table.
pub struct GatewayGuestAllowlist;

impl GuestAllowlist for GatewayGuestAllowlist {
    fn allows(&self, method: &str, path: &str) -> bool {
        let Ok(parsed) = Method::from_bytes(method.as_bytes()) else {
            return false;
        };
        crate::admission::guest_allowed(&parsed, path)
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
                    Some(crate::admission::not_found(headers, identity))
                }
                Err(GateDenial::GuestInactive) => Some(crate::admission::problem(
                    headers,
                    identity,
                    401,
                    "Unauthorized",
                )),
                Err(GateDenial::Unavailable(_)) => Some(crate::admission::problem(
                    headers,
                    identity,
                    503,
                    "service unavailable",
                )),
                Err(_) => Some(crate::admission::not_found(headers, identity)),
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
            Err(crate::admission::not_found(req.headers(), &ctx.identity))
        }
        GateDenial::GuestInactive => Err(crate::admission::problem(
            req.headers(),
            &ctx.identity,
            401,
            "Unauthorized",
        )),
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
        GateDenial::MailboxBlocked => Err(crate::admission::problem(
            req.headers(),
            &ctx.identity,
            403,
            "mailbox access is suspended",
        )),
        GateDenial::NoPrimaryMailbox => Err(crate::admission::problem(
            req.headers(),
            &ctx.identity,
            403,
            "no primary mailbox",
        )),
        GateDenial::TotpRefused => Err(crate::admission::problem(
            req.headers(),
            &ctx.identity,
            401,
            "Unauthorized",
        )),
        GateDenial::Unavailable(_) => Err(unavailable_gate(req, ctx)),
    }
}

pub(crate) fn unauthorized_challenge(
    headers: &HeaderMap,
    identity: &ClientIdentity,
) -> Response<Body> {
    let mut response = crate::admission::problem(headers, identity, 401, "Unauthorized");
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
