//! Agent Access Door gateway transport adapter (`#719`, ARCH-039).
//!
//! - `/mcp` and `/api/v1/agent/me` authenticate exclusively through
//!   [`PolicyGate`] on [`ProtocolSurface::Agent`] (`sja_...` tokens only; strict
//!   `Origin` / `Sec-Fetch-Site: cross-site` validation -> `403`; zero
//!   permissive CORS headers; `AdminPrincipal` unreachable).
//! - `/api/v1/agent/grants*` and `/api/v1/agent/audit` authenticate exclusively
//!   through interactive [`ProtocolSurface::Http`] member sessions (`sja_...`
//!   rejected; step-up proof required for grant creation and widening).

use crate::{Body, BoxFuture, Intercept, RequestContext};
use http_body_util::{BodyExt, Full};
use hyper::header::{HeaderValue, ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE};
use hyper::{Method, Request, Response, StatusCode};
use serde_json::json;
use setjoin_agent::{
    calendar::CalendarListQuery, AgentCalendarFreeBusyRequest, AgentMailSearchRequest,
    CreateAgentGrantRequest, UpdateAgentGrantRequest,
};
use setjoin_authz::{
    policy_gate::{
        DenylistView, GateCredential, GateDenial, GateRequest, PolicyGate, ProtocolSurface,
    },
    token::KeySource,
};
use setjoin_pg::ScopedExecutor;
use std::sync::Arc;

const MAX_BODY_BYTES: usize = 1 << 20;

pub struct AgentRoute<K: KeySource + 'static> {
    pub exec: ScopedExecutor,
    pub worker: ScopedExecutor,
    pub keys: Arc<K>,
    pub issuer: String,
    pub production: bool,
    pub denylist: Option<Arc<crate::workers::SessionDenylist>>,
}

struct AgentDenylistBridge(Arc<crate::workers::SessionDenylist>);

impl DenylistView for AgentDenylistBridge {
    fn loaded(&self) -> bool {
        self.0.loaded()
    }
    fn is_revoked(&self, user_id: i64, jti: &str, family: &str, issued_at: i64) -> bool {
        self.0.is_revoked(
            user_id,
            jti,
            family,
            jiff::Timestamp::from_second(issued_at).unwrap_or(jiff::Timestamp::UNIX_EPOCH),
        )
    }
}

fn is_agent_surface_path(path: &str) -> bool {
    path == "/mcp"
        || path == "/api/v1/agent/me"
        || path.starts_with("/api/v1/agent/mail/")
        || path.starts_with("/api/v1/agent/calendar/")
}

impl<K: KeySource + 'static> Intercept for AgentRoute<K> {
    fn skips_outer_guest_belt(&self, req: &Request<Body>) -> bool {
        is_agent_surface_path(req.uri().path())
    }

    fn requires_session(&self, req: &Request<Body>) -> bool {
        !is_agent_surface_path(req.uri().path())
    }

    fn matches(&self, req: &Request<Body>) -> bool {
        let method = if *req.method() == Method::HEAD {
            "GET"
        } else {
            req.method().as_str()
        };
        let path = req.uri().path();
        [
            ("GET", "/mcp"),
            ("POST", "/mcp"),
            ("GET", "/api/v1/agent/me"),
            ("POST", "/api/v1/agent/mail/search"),
            ("GET", "/api/v1/agent/mail/threads/{threadId}"),
            ("GET", "/api/v1/agent/calendar/list"),
            ("GET", "/api/v1/agent/calendar/events/{eventId}"),
            ("POST", "/api/v1/agent/calendar/freebusy"),
            ("GET", "/api/v1/agent/grants"),
            ("POST", "/api/v1/agent/grants"),
            ("PATCH", "/api/v1/agent/grants/{grantId}"),
            ("DELETE", "/api/v1/agent/grants/{grantId}"),
            ("GET", "/api/v1/agent/audit"),
        ]
        .iter()
        .any(|(m, p)| method == *m && crate::inventory::path_score(p, path).is_some())
    }

    fn admits_member(&self, headers: hyper::HeaderMap, scheme: &'static str) -> BoxFuture<bool> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        Box::pin(async move {
            setjoin_authz::authorize_request(&exec, &keys, &issuer, &headers, scheme)
                .await
                .is_some()
        })
    }

    fn handle(&self, mut req: Request<Body>, ctx: RequestContext) -> BoxFuture<Response<Body>> {
        let exec = self.exec.clone();
        let worker = self.worker.clone();
        let keys = self.keys.clone();
        let issuer = self.issuer.clone();
        let production = self.production;
        let denylist = self.denylist.clone();

        Box::pin(async move {
            let path = req.uri().path().to_owned();
            let method = req.method().clone();
            let client_ip = ctx.identity.client_ip.to_string();

            if is_agent_surface_path(&path) {
                return handle_agent_surface(
                    exec, worker, keys, issuer, production, denylist, req, ctx, &path, &method,
                    &client_ip,
                )
                .await;
            }

            // Human management endpoints (/api/v1/agent/grants*, /api/v1/agent/audit)
            // MUST authenticate exclusively via ProtocolSurface::Http member sessions.
            let auth =
                match crate::deny::admit(&exec, &keys, &issuer, &req, crate::deny::Scope::Member)
                    .await
                {
                    Ok(auth) => auth,
                    Err(refusal) => return crate::deny::answer(refusal, req, &ctx).await,
                };
            if auth.context().is_guest() {
                return json_error(
                    403,
                    "guest_refused",
                    "Guests cannot manage agent grants",
                    ctx.identity.proto,
                );
            }
            let Some(tx) =
                crate::policy_composition::tx_factory_from_executors(&exec, Some(&worker))
            else {
                return json_error(
                    503,
                    "unavailable",
                    "Database unavailable",
                    ctx.identity.proto,
                );
            };
            let Ok(user) = tx.mint_user_from_authorized(&auth, &client_ip).await else {
                return json_error(
                    500,
                    "database_error",
                    "Failed to bind user scope",
                    ctx.identity.proto,
                );
            };
            let session_claims = json!({
                "jti": auth.token_id(),
                "fam": auth.token_family(),
            })
            .to_string();
            let reauth_header = req
                .headers()
                .get("x-reauth-token")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);

            if path == "/api/v1/agent/grants" && matches!(method, Method::GET | Method::HEAD) {
                return match setjoin_agent::grants::list_grants(&tx, &user).await {
                    Ok(resp) => json_ok(200, &resp, ctx.identity.proto),
                    Err(e) => map_agent_error(e, ctx.identity.proto),
                };
            }
            if path == "/api/v1/agent/grants" && method == Method::POST {
                let Some(body_bytes) = read_body_bounded(&mut req).await else {
                    return json_error(
                        400,
                        "invalid_request",
                        "Request body too large or unreadable",
                        ctx.identity.proto,
                    );
                };
                let Ok(payload) = serde_json::from_slice::<CreateAgentGrantRequest>(&body_bytes)
                else {
                    return json_error(
                        400,
                        "invalid_json",
                        "Invalid JSON payload",
                        ctx.identity.proto,
                    );
                };
                let reauth = reauth_header.or_else(|| payload.reauth_token.clone());
                return match setjoin_agent::grants::create_grant(
                    &tx,
                    &user,
                    &session_claims,
                    reauth.as_deref(),
                    &client_ip,
                    payload,
                )
                .await
                {
                    Ok(resp) => json_ok(201, &resp, ctx.identity.proto),
                    Err(e) => map_agent_error(e, ctx.identity.proto),
                };
            }
            if let Some(grant_id) = path.strip_prefix("/api/v1/agent/grants/") {
                if !grant_id.is_empty() && !grant_id.contains('/') {
                    let grant_id = grant_id.to_owned();
                    if method == Method::PATCH {
                        let Some(body_bytes) = read_body_bounded(&mut req).await else {
                            return json_error(
                                400,
                                "invalid_request",
                                "Request body too large or unreadable",
                                ctx.identity.proto,
                            );
                        };
                        let Ok(payload) =
                            serde_json::from_slice::<UpdateAgentGrantRequest>(&body_bytes)
                        else {
                            return json_error(
                                400,
                                "invalid_json",
                                "Invalid JSON payload",
                                ctx.identity.proto,
                            );
                        };
                        let reauth = reauth_header.or_else(|| payload.reauth_token.clone());
                        return match setjoin_agent::grants::update_grant(
                            &tx,
                            &user,
                            &session_claims,
                            reauth.as_deref(),
                            &client_ip,
                            &grant_id,
                            payload,
                        )
                        .await
                        {
                            Ok(resp) => json_ok(200, &resp, ctx.identity.proto),
                            Err(e) => map_agent_error(e, ctx.identity.proto),
                        };
                    }
                    if method == Method::DELETE {
                        return match setjoin_agent::grants::revoke_grant(
                            &tx, &user, &client_ip, &grant_id,
                        )
                        .await
                        {
                            Ok(resp) => json_ok(200, &resp, ctx.identity.proto),
                            Err(e) => map_agent_error(e, ctx.identity.proto),
                        };
                    }
                }
            }
            if path == "/api/v1/agent/audit" && matches!(method, Method::GET | Method::HEAD) {
                let limit = req.uri().query().and_then(|q| {
                    q.split('&')
                        .find_map(|kv| kv.strip_prefix("limit="))
                        .and_then(|v| v.parse::<i64>().ok())
                });
                return match setjoin_agent::grants::list_audit(&tx, &user, limit).await {
                    Ok(resp) => json_ok(200, &resp, ctx.identity.proto),
                    Err(e) => map_agent_error(e, ctx.identity.proto),
                };
            }

            json_error(404, "not_found", "Not found", ctx.identity.proto)
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_agent_surface<K: KeySource + 'static>(
    exec: ScopedExecutor,
    worker: ScopedExecutor,
    keys: Arc<K>,
    issuer: String,
    production: bool,
    denylist: Option<Arc<crate::workers::SessionDenylist>>,
    mut req: Request<Body>,
    ctx: RequestContext,
    path: &str,
    method: &Method,
    client_ip: &str,
) -> Response<Body> {
    let Some(tx) = crate::policy_composition::tx_factory_from_executors(&exec, Some(&worker))
    else {
        return json_error(
            503,
            "unavailable",
            "Database unavailable",
            ctx.identity.proto,
        );
    };
    let mut gate = PolicyGate::new(exec, keys, issuer).with_tx_factory(tx.clone());
    if let Some(dl) = denylist {
        gate = gate.with_denylist(Arc::new(AgentDenylistBridge(dl)));
    }

    let raw_token = extract_bearer_token(req.headers()).unwrap_or("");
    let ua = req
        .headers()
        .get(hyper::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let gate_req = GateRequest {
        surface: ProtocolSurface::Agent,
        credential: GateCredential::AgentToken(raw_token),
        client_ip: ctx.identity.client_ip,
        user_agent: ua,
        scheme: ctx.identity.proto,
        method: method.as_str(),
        path,
        headers: Some(req.headers()),
        body: b"",
        tls_active: ctx.identity.proto == "https" || !production,
        require_tls: production,
        production,
        allowed_origin_host: "",
        required_app: None,
        drive_path: false,
        now_secs: None,
    };

    let admission = match gate.admit(&gate_req).await {
        Ok(adm) => adm,
        Err(denial) => return map_gate_denial(denial, ctx.identity.proto),
    };
    let agent = match admission.mint_agent(&tx).await {
        Ok(agent) => agent,
        Err(_) => {
            return json_error(
                403,
                "forbidden",
                "Agent principal denied",
                ctx.identity.proto,
            )
        }
    };

    let wants_sse = req
        .headers()
        .get(ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.contains("text/event-stream"));

    if path == "/api/v1/agent/me" {
        let me = setjoin_agent::mcp::agent_me(&agent);
        return json_ok(200, &me, ctx.identity.proto);
    }

    if path == "/api/v1/agent/mail/search" && *method == Method::POST {
        let Some(body_bytes) = read_body_bounded(&mut req).await else {
            return json_error(
                400,
                "invalid_request",
                "Request body too large or unreadable",
                ctx.identity.proto,
            );
        };
        let Ok(payload) = serde_json::from_slice::<AgentMailSearchRequest>(&body_bytes) else {
            return json_error(
                400,
                "invalid_json",
                "Invalid JSON payload",
                ctx.identity.proto,
            );
        };
        return match setjoin_agent::mail::mail_search(
            &tx, &admission, &agent, client_ip, "rest", payload,
        )
        .await
        {
            Ok(resp) => json_ok(200, &resp, ctx.identity.proto),
            Err(e) => map_agent_error(e, ctx.identity.proto),
        };
    }

    if let Some(thread_id) = path.strip_prefix("/api/v1/agent/mail/threads/") {
        if !thread_id.is_empty()
            && !thread_id.contains('/')
            && matches!(*method, Method::GET | Method::HEAD)
        {
            let mailbox_id = query_param_i64(req.uri().query(), "mailboxId");
            let decoded = percent_decode(thread_id);
            return match setjoin_agent::mail::mail_get_thread(
                &tx, &admission, &agent, client_ip, "rest", &decoded, mailbox_id,
            )
            .await
            {
                Ok(resp) => json_ok(200, &resp, ctx.identity.proto),
                Err(e) => map_agent_error(e, ctx.identity.proto),
            };
        }
    }

    if path == "/api/v1/agent/calendar/list" && matches!(*method, Method::GET | Method::HEAD) {
        let q = req.uri().query();
        let params = CalendarListQuery {
            calendar_id: query_param_i64(q, "calendarId"),
            owner_email: query_param_str(q, "ownerEmail"),
            mailbox_id: query_param_i64(q, "mailboxId"),
            after: query_param_str(q, "after"),
            before: query_param_str(q, "before"),
            query: query_param_str(q, "query"),
            limit: query_param_i64(q, "limit").and_then(|v| i32::try_from(v).ok()),
            offset: query_param_i64(q, "offset").and_then(|v| i32::try_from(v).ok()),
        };
        return match setjoin_agent::calendar::calendar_list(
            &tx, &admission, &agent, client_ip, "rest", params,
        )
        .await
        {
            Ok(resp) => json_ok(200, &resp, ctx.identity.proto),
            Err(e) => map_agent_error(e, ctx.identity.proto),
        };
    }

    if let Some(event_id) = path.strip_prefix("/api/v1/agent/calendar/events/") {
        if !event_id.is_empty()
            && !event_id.contains('/')
            && matches!(*method, Method::GET | Method::HEAD)
        {
            let q = req.uri().query();
            let owner_email = query_param_str(q, "ownerEmail");
            let mailbox_id = query_param_i64(q, "mailboxId");
            return match setjoin_agent::calendar::calendar_get(
                &tx,
                &admission,
                &agent,
                client_ip,
                "rest",
                event_id,
                owner_email.as_deref(),
                mailbox_id,
            )
            .await
            {
                Ok(resp) => json_ok(200, &resp, ctx.identity.proto),
                Err(e) => map_agent_error(e, ctx.identity.proto),
            };
        }
    }

    if path == "/api/v1/agent/calendar/freebusy" && *method == Method::POST {
        let Some(body_bytes) = read_body_bounded(&mut req).await else {
            return json_error(
                400,
                "invalid_request",
                "Request body too large or unreadable",
                ctx.identity.proto,
            );
        };
        let Ok(payload) = serde_json::from_slice::<AgentCalendarFreeBusyRequest>(&body_bytes)
        else {
            return json_error(
                400,
                "invalid_json",
                "Invalid JSON payload",
                ctx.identity.proto,
            );
        };
        return match setjoin_agent::calendar::calendar_freebusy(
            &tx, &admission, &agent, client_ip, "rest", payload,
        )
        .await
        {
            Ok(resp) => json_ok(200, &resp, ctx.identity.proto),
            Err(e) => map_agent_error(e, ctx.identity.proto),
        };
    }

    if path == "/mcp" && matches!(*method, Method::GET | Method::HEAD) {
        if wants_sse {
            return sse_response(": connected\n\n".into(), ctx.identity.proto);
        }
        return json_ok(
            200,
            &json!({
                "transport": "streamable-http",
                "protocolVersion": setjoin_agent::mcp::MCP_PROTOCOL_VERSION,
                "stateless": true,
            }),
            ctx.identity.proto,
        );
    }

    if path == "/mcp" && *method == Method::POST {
        let Some(body_bytes) = read_body_bounded(&mut req).await else {
            return json_error(
                400,
                "invalid_request",
                "Request body too large or unreadable",
                ctx.identity.proto,
            );
        };
        match setjoin_agent::mcp::handle_jsonrpc(&tx, &admission, &agent, client_ip, &body_bytes)
            .await
        {
            setjoin_agent::mcp::McpDispatch::Accepted => {
                let mut res = Response::new(full_body(Vec::new()));
                *res.status_mut() = StatusCode::ACCEPTED;
                crate::jmap::reply::security_headers(res.headers_mut(), ctx.identity.proto);
                res.headers_mut()
                    .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                return res;
            }
            setjoin_agent::mcp::McpDispatch::JsonResponse(val) => {
                if wants_sse {
                    return sse_response(
                        setjoin_agent::mcp::format_sse_message(&val),
                        ctx.identity.proto,
                    );
                }
                return json_ok(200, &val, ctx.identity.proto);
            }
        }
    }

    json_error(
        405,
        "method_not_allowed",
        "Method not allowed",
        ctx.identity.proto,
    )
}

fn query_param_str(query: Option<&str>, key: &str) -> Option<String> {
    let q = query?;
    for kv in q.split('&') {
        if let Some((k, v)) = kv.split_once('=') {
            if k == key {
                return Some(percent_decode(v));
            }
        }
    }
    None
}

fn query_param_i64(query: Option<&str>, key: &str) -> Option<i64> {
    query_param_str(query, key).and_then(|v| v.trim().parse::<i64>().ok())
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn extract_bearer_token(headers: &hyper::HeaderMap) -> Option<&str> {
    let raw = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = raw.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("Bearer")
        .then_some(token.trim())
}

async fn read_body_bounded(req: &mut Request<Body>) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    while out.len() <= MAX_BODY_BYTES {
        match req.body_mut().frame().await {
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    if out.len().saturating_add(data.len()) > MAX_BODY_BYTES {
                        return None;
                    }
                    out.extend_from_slice(&data);
                }
            }
            Some(Err(_)) => return None,
            None => break,
        }
    }
    Some(out)
}

fn full_body(bytes: Vec<u8>) -> Body {
    Full::new(bytes::Bytes::from(bytes))
        .map_err(|never| match never {})
        .boxed()
}

fn sse_response(payload: String, proto: &'static str) -> Response<Body> {
    let mut res = Response::new(full_body(payload.into_bytes()));
    *res.status_mut() = StatusCode::OK;
    res.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    res.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    crate::jmap::reply::security_headers(res.headers_mut(), proto);
    res
}

fn json_ok<T: serde::Serialize>(status: u16, body: &T, proto: &'static str) -> Response<Body> {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let mut res = Response::new(full_body(bytes));
    *res.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    res.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    res.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    crate::jmap::reply::security_headers(res.headers_mut(), proto);
    res
}

fn json_error(status: u16, code: &str, detail: &str, proto: &'static str) -> Response<Body> {
    json_ok(
        status,
        &json!({
            "type": code,
            "status": status,
            "detail": detail,
        }),
        proto,
    )
}

fn map_agent_error(err: setjoin_agent::AgentError, proto: &'static str) -> Response<Body> {
    use setjoin_agent::AgentError;
    match err {
        AgentError::FeatureDisabled => json_error(
            403,
            "agent_access_disabled",
            "Agent access is disabled",
            proto,
        ),
        AgentError::StepUpRequired {
            reason,
            required_factors,
        } => {
            let body = setjoin_agent::step_up_problem_json(&reason, &required_factors).into_bytes();
            let mut res = Response::new(full_body(body));
            *res.status_mut() = StatusCode::FORBIDDEN;
            res.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            res.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            crate::jmap::reply::security_headers(res.headers_mut(), proto);
            res
        }
        AgentError::InvalidArgument(msg) => json_error(400, "invalid_arguments", &msg, proto),
        AgentError::Forbidden(msg) => json_error(403, "forbidden", &msg, proto),
        AgentError::NotFound(msg) => json_error(404, "not_found", &msg, proto),
        AgentError::Unavailable(msg) => json_error(503, "unavailable", &msg, proto),
    }
}

fn map_gate_denial(denial: GateDenial, proto: &'static str) -> Response<Body> {
    match denial {
        GateDenial::CsrfOrOriginRejected => json_error(
            403,
            "origin_rejected",
            "Origin or Sec-Fetch-Site validation failed",
            proto,
        ),
        GateDenial::AgentAccessDisabled => json_error(
            403,
            "agent_access_disabled",
            "Agent access is disabled",
            proto,
        ),
        GateDenial::EdgeRateLimited | GateDenial::ThreatRateLimited => {
            json_error(429, "rate_limited", "Rate limit exceeded", proto)
        }
        GateDenial::GuestRefused | GateDenial::GuestInactive | GateDenial::GuestNotFound => {
            json_error(
                403,
                "guest_refused",
                "Guest accounts cannot access agent endpoints",
                proto,
            )
        }
        GateDenial::EntitlementDenied(app) => json_error(
            403,
            "entitlement_denied",
            &format!("Missing entitlement or scope: {app}"),
            proto,
        ),
        GateDenial::PolicyBlocked { reason, .. } => {
            json_error(403, "policy_blocked", &reason, proto)
        }
        GateDenial::InvalidCredential | GateDenial::SessionRevoked => {
            json_error(401, "unauthorized", "Invalid or revoked agent token", proto)
        }
        GateDenial::Unavailable(msg) => json_error(503, "unavailable", &msg, proto),
        other => json_error(403, "forbidden", &format!("{other}"), proto),
    }
}
