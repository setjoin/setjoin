//! HTTP Admin Gateway adapter for Admin Portal -> Agent Access Governance (#727, ARCH-039).
//!
//! Strictly reachable ONLY through `ProtocolSurface::Http` (`requires_session = true`,
//! `skips_outer_guest_belt = false`, signed `AdminPrincipal` + RBAC permission proof +
//! `AdminWorkerPool`). Never mounted on `ProtocolSurface::Agent`; agent PATs (`sja_...`)
//! and OAuth `agent_access` JWTs fail closed at `deny::admit`.

use std::sync::Arc;

use bytes::Bytes;
use http_body_util::Full;
use hyper::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE};
use hyper::{Method, Request, Response, StatusCode};
use setjoin_agent::admin::{
    self, AdminAgentFeatureSetRequest, AdminAgentGrantRevokeRequest,
    AdminAgentOAuthClientRevokeRequest, AdminAgentOAuthClientUpsertRequest,
    AdminAgentPolicySetRequest, AuditQueryFilter,
};
use setjoin_agent::AgentError;
use setjoin_authz::token::KeySource;
use setjoin_pg::ScopedExecutor;

use crate::{Body, BoxFuture, Intercept, RequestContext};

const MAX_ADMIN_BODY_BYTES: usize = 256 * 1024;

#[derive(Clone)]
pub struct AdminAgentRoute<K: KeySource + 'static> {
    pub exec: ScopedExecutor,
    pub worker: ScopedExecutor,
    pub keys: Arc<K>,
    pub issuer: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Action {
    Overview,
    SetFeature,
    SetPolicy,
    UpsertClient,
    RevokeClient,
    ListGrants,
    RevokeGrant(String),
    QueryAudit,
    ExportAudit,
}

fn strip_api(path: &str) -> &str {
    path.strip_prefix("/api").unwrap_or(path)
}

fn action(method: &Method, raw_path: &str) -> Option<Action> {
    let path = strip_api(raw_path);
    match (method, path) {
        (&Method::GET, "/admin/agent/overview") => Some(Action::Overview),
        (&Method::PUT, "/admin/agent/feature") => Some(Action::SetFeature),
        (&Method::PUT, "/admin/agent/policy") => Some(Action::SetPolicy),
        (&Method::POST, "/admin/agent/clients") => Some(Action::UpsertClient),
        (&Method::POST, "/admin/agent/clients/revoke") => Some(Action::RevokeClient),
        (&Method::GET, "/admin/agent/grants") => Some(Action::ListGrants),
        (&Method::GET, "/admin/agent/audit") => Some(Action::QueryAudit),
        (&Method::GET, "/admin/agent/audit/export") => Some(Action::ExportAudit),
        (&Method::POST, p) => {
            let rest = p.strip_prefix("/admin/agent/grants/")?;
            let grant_id = rest.strip_suffix("/revoke")?;
            if grant_id.is_empty() || grant_id.contains('/') {
                return None;
            }
            Some(Action::RevokeGrant(grant_id.to_owned()))
        }
        _ => None,
    }
}

fn required_perms(what: &Action) -> &'static [&'static str] {
    match what {
        Action::Overview => admin::OVERVIEW_PERMS,
        Action::SetFeature => admin::FEATURE_PERMS,
        Action::SetPolicy | Action::UpsertClient | Action::RevokeClient => {
            admin::POLICY_WRITE_PERMS
        }
        Action::ListGrants => admin::GRANTS_READ_PERMS,
        Action::RevokeGrant(_) => admin::GRANT_REVOKE_PERMS,
        Action::QueryAudit => admin::AUDIT_READ_PERMS,
        Action::ExportAudit => admin::AUDIT_EXPORT_PERMS,
    }
}

fn is_global_only_action(what: &Action) -> bool {
    matches!(
        what,
        Action::SetFeature | Action::SetPolicy | Action::UpsertClient | Action::RevokeClient
    )
}

fn header_reason(req: &Request<Body>) -> Option<String> {
    req.headers()
        .get("x-audit-reason")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

fn query_param(query: Option<&str>, key: &str) -> Option<String> {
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
    query_param(query, key).and_then(|v| v.trim().parse::<i64>().ok())
}

fn query_param_i32(query: Option<&str>, key: &str) -> Option<i32> {
    query_param(query, key).and_then(|v| v.trim().parse::<i32>().ok())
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

fn build_audit_filter(query: Option<&str>) -> AuditQueryFilter {
    AuditQueryFilter {
        user_id: query_param_i64(query, "userId"),
        grant_id: query_param(query, "grantId"),
        client_id: query_param(query, "clientId"),
        tool: query_param(query, "tool"),
        outcome: query_param(query, "outcome"),
        from: query_param(query, "from"),
        to: query_param(query, "to"),
        query: query_param(query, "q"),
        limit: query_param_i32(query, "limit"),
        offset: query_param_i32(query, "offset"),
    }
}

fn json_ok<T: serde::Serialize>(value: &T, c: &RequestContext, id: &str) -> Response<Body> {
    let Ok(body) = serde_json::to_string(value) else {
        return crate::compliance::problem(500, "serialization failed", c, id);
    };
    let mut res = crate::jmap::reply::response(body, c.identity.proto, id.to_owned());
    *res.status_mut() = StatusCode::OK;
    res.headers_mut().insert(
        CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/json"),
    );
    res.headers_mut().insert(
        CACHE_CONTROL,
        hyper::header::HeaderValue::from_static("no-store"),
    );
    res
}

fn download_response(
    body: String,
    content_type: &'static str,
    filename: &'static str,
    c: &RequestContext,
    id: &str,
) -> Response<Body> {
    use http_body_util::BodyExt;
    let body_stream = Full::new(Bytes::from(body.into_bytes()))
        .map_err(|never| match never {})
        .boxed();
    let mut res = Response::new(body_stream);
    *res.status_mut() = StatusCode::OK;
    res.headers_mut().insert(
        CONTENT_TYPE,
        hyper::header::HeaderValue::from_static(content_type),
    );
    let disp = format!("attachment; filename=\"{filename}\"");
    if let Ok(hv) = hyper::header::HeaderValue::from_str(&disp) {
        res.headers_mut().insert(CONTENT_DISPOSITION, hv);
    }
    res.headers_mut().insert(
        CACHE_CONTROL,
        hyper::header::HeaderValue::from_static("no-store"),
    );
    if !id.is_empty() {
        if let Ok(hv) = hyper::header::HeaderValue::from_str(id) {
            res.headers_mut().insert("x-request-id", hv);
        }
    }
    crate::jmap::reply::security_headers(res.headers_mut(), c.identity.proto);
    res
}

fn map_agent_error(err: AgentError, c: &RequestContext, id: &str) -> Response<Body> {
    match err {
        AgentError::InvalidArgument(msg) if msg == "reason_required" => {
            crate::compliance::problem(400, "reason_required", c, id)
        }
        AgentError::InvalidArgument(msg) => crate::compliance::problem(400, &msg, c, id),
        AgentError::FeatureDisabled => {
            crate::compliance::problem(403, "agent_access_disabled", c, id)
        }
        AgentError::StepUpRequired { reason, .. } => {
            crate::compliance::problem(403, &reason, c, id)
        }
        AgentError::Forbidden(msg) => crate::compliance::problem(403, &msg, c, id),
        AgentError::NotFound(msg) => crate::compliance::problem(404, &msg, c, id),
        AgentError::Conflict(msg) => crate::compliance::problem(409, &msg, c, id),
        AgentError::Unavailable(msg) => crate::compliance::problem(503, &msg, c, id),
    }
}

async fn read_optional_grant_revoke_reason(r: &mut Request<Body>) -> Result<Option<String>, ()> {
    use http_body_util::BodyExt;
    let mut bytes = Vec::new();
    while let Some(frame) = r.body_mut().frame().await {
        let frame = frame.map_err(|_| ())?;
        if let Ok(data) = frame.into_data() {
            if data.len() > MAX_ADMIN_BODY_BYTES.saturating_sub(bytes.len()) {
                return Err(());
            }
            bytes.extend_from_slice(&data);
        }
    }
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(None);
    }
    let fixed = crate::guests_input::go_json_bytes(&bytes);
    let parsed: AdminAgentGrantRevokeRequest = serde_json::from_slice(&fixed).map_err(|_| ())?;
    Ok(parsed.reason)
}

impl<K: KeySource + 'static> Intercept for AdminAgentRoute<K> {
    fn requires_session(&self, _req: &Request<Body>) -> bool {
        true
    }

    fn matches(&self, req: &Request<Body>) -> bool {
        action(req.method(), req.uri().path()).is_some()
    }

    fn admits_member(&self, headers: hyper::HeaderMap, scheme: &'static str) -> BoxFuture<bool> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        Box::pin(async move {
            setjoin_authz::authorize_request(&exec, &keys, &issuer, &headers, scheme)
                .await
                .is_some()
        })
    }

    fn handle(&self, mut r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let (exec, worker, keys, issuer) = (
            self.exec.clone(),
            self.worker.clone(),
            self.keys.clone(),
            self.issuer.clone(),
        );
        Box::pin(async move {
            let Some(what) = action(r.method(), r.uri().path()) else {
                return crate::compliance::problem(404, "not found", &c, "");
            };

            let verdict =
                crate::deny::admit(&exec, &keys, &issuer, &r, crate::deny::Scope::Member).await;
            let auth = match verdict {
                Ok(auth) => auth,
                Err(refusal) => return crate::deny::answer(refusal, r, &c).await,
            };

            let Some(operation) = crate::jmap::random() else {
                return crate::compliance::problem(503, "service unavailable", &c, "");
            };
            let id = crate::jmap::reply::request_id(r.headers().get("x-request-id"), operation);
            let actor = auth.context();

            let Some(factory) =
                crate::policy_composition::tx_factory_from_executors(&exec, Some(&worker))
            else {
                return crate::compliance::problem(503, "service unavailable", &c, &id);
            };

            let ip = c.identity.client_ip.to_string();
            let Ok(user_principal) = factory.mint_user_from_authorized(&auth, &ip).await else {
                return crate::compliance::problem(503, "service unavailable", &c, &id);
            };
            let admin_principal = if actor.signed_admin() {
                factory.mint_admin_from_authorized(&auth, &ip).await.ok()
            } else {
                None
            };

            let go_path = strip_api(r.uri().path()).to_owned();
            let wanted = required_perms(&what);
            let Some(admin_principal) = admin_principal else {
                let _ = setjoin_admin_identity::console_denied(
                    &factory,
                    &user_principal,
                    &go_path,
                    &wanted.join("|"),
                    operation,
                )
                .await;
                return crate::compliance::problem(403, "Forbidden", &c, &id);
            };

            let proof_res = match what {
                Action::Overview => {
                    // Mint using a concrete permission the admin holds so domain-scoped
                    // admins with `roles.manage`/`access.policy_read` are not blocked
                    // merely because `audit.read` is also in OVERVIEW_PERMS.
                    let chosen = admin::OVERVIEW_PERMS
                        .iter()
                        .copied()
                        .find(|p| admin_principal.has_permission(p));
                    match chosen {
                        Some(p) => admin_principal.require_permission(p),
                        None => admin_principal.require_any_permission(admin::OVERVIEW_PERMS),
                    }
                }
                _ if is_global_only_action(&what) => {
                    admin_principal.require_global_permission(wanted)
                }
                _ => admin_principal.require_any_permission(wanted),
            };
            let Ok(admin_proof) = proof_res else {
                let _ = setjoin_admin_identity::console_denied(
                    &factory,
                    &user_principal,
                    &go_path,
                    &wanted.join("|"),
                    operation,
                )
                .await;
                return crate::compliance::problem(403, "Forbidden", &c, &id);
            };

            let granted_perms: Vec<String> =
                admin_principal.permissions().iter().cloned().collect();
            let hdr_reason = header_reason(&r);
            let query = r.uri().query().map(str::to_owned);

            match what {
                Action::Overview => match admin::overview(&factory, &admin_proof).await {
                    Ok(ov) => json_ok(&ov, &c, &id),
                    Err(e) => map_agent_error(e, &c, &id),
                },
                Action::SetFeature => {
                    let Ok(req) =
                        crate::admin_identity_input::first::<AdminAgentFeatureSetRequest>(
                            &mut r,
                            MAX_ADMIN_BODY_BYTES,
                        )
                        .await
                    else {
                        return crate::compliance::problem(400, "invalid JSON", &c, &id);
                    };
                    match admin::set_feature(
                        &factory,
                        &admin_proof,
                        &req,
                        hdr_reason.as_deref(),
                        Some(&ip),
                        operation,
                    )
                    .await
                    {
                        Ok(res) => json_ok(&res, &c, &id),
                        Err(e) => map_agent_error(e, &c, &id),
                    }
                }
                Action::SetPolicy => {
                    let Ok(req) = crate::admin_identity_input::first::<AdminAgentPolicySetRequest>(
                        &mut r,
                        MAX_ADMIN_BODY_BYTES,
                    )
                    .await
                    else {
                        return crate::compliance::problem(400, "invalid JSON", &c, &id);
                    };
                    match admin::set_policy(
                        &factory,
                        &admin_proof,
                        &req,
                        hdr_reason.as_deref(),
                        Some(&ip),
                        operation,
                    )
                    .await
                    {
                        Ok(res) => json_ok(&res, &c, &id),
                        Err(e) => map_agent_error(e, &c, &id),
                    }
                }
                Action::UpsertClient => {
                    let Ok(req) = crate::admin_identity_input::first::<
                        AdminAgentOAuthClientUpsertRequest,
                    >(&mut r, MAX_ADMIN_BODY_BYTES)
                    .await
                    else {
                        return crate::compliance::problem(400, "invalid JSON", &c, &id);
                    };
                    match admin::upsert_client(
                        &factory,
                        &admin_proof,
                        &req,
                        hdr_reason.as_deref(),
                        Some(&ip),
                        operation,
                    )
                    .await
                    {
                        Ok(res) => json_ok(&res, &c, &id),
                        Err(e) => map_agent_error(e, &c, &id),
                    }
                }
                Action::RevokeClient => {
                    let Ok(req) = crate::admin_identity_input::first::<
                        AdminAgentOAuthClientRevokeRequest,
                    >(&mut r, MAX_ADMIN_BODY_BYTES)
                    .await
                    else {
                        return crate::compliance::problem(400, "invalid JSON", &c, &id);
                    };
                    match admin::revoke_client(
                        &factory,
                        &admin_proof,
                        &req,
                        hdr_reason.as_deref(),
                        Some(&ip),
                        operation,
                    )
                    .await
                    {
                        Ok(res) => json_ok(&res, &c, &id),
                        Err(e) => map_agent_error(e, &c, &id),
                    }
                }
                Action::ListGrants => {
                    let q = query_param(query.as_deref(), "q");
                    let status = query_param(query.as_deref(), "status");
                    let user_id = query_param_i64(query.as_deref(), "userId");
                    let limit = query_param_i32(query.as_deref(), "limit");
                    let offset = query_param_i32(query.as_deref(), "offset");
                    match admin::list_grants(
                        &factory,
                        &admin_proof,
                        &granted_perms,
                        q.as_deref(),
                        status.as_deref(),
                        user_id,
                        limit,
                        offset,
                        Some(&ip),
                    )
                    .await
                    {
                        Ok(res) => json_ok(&res, &c, &id),
                        Err(e) => map_agent_error(e, &c, &id),
                    }
                }
                Action::RevokeGrant(grant_id) => {
                    let Ok(body_reason) = read_optional_grant_revoke_reason(&mut r).await else {
                        return crate::compliance::problem(400, "invalid JSON", &c, &id);
                    };
                    let reason = body_reason.or(hdr_reason);
                    match admin::revoke_grant(
                        &factory,
                        &admin_proof,
                        &granted_perms,
                        &grant_id,
                        reason.as_deref(),
                        Some(&ip),
                        operation,
                    )
                    .await
                    {
                        Ok(res) => json_ok(&res, &c, &id),
                        Err(e) => map_agent_error(e, &c, &id),
                    }
                }
                Action::QueryAudit => {
                    let filter = build_audit_filter(query.as_deref());
                    match admin::query_audit(
                        &factory,
                        &admin_proof,
                        &granted_perms,
                        &filter,
                        Some(&ip),
                        false,
                        hdr_reason.as_deref(),
                    )
                    .await
                    {
                        Ok(res) => json_ok(&res, &c, &id),
                        Err(e) => map_agent_error(e, &c, &id),
                    }
                }
                Action::ExportAudit => {
                    let filter = build_audit_filter(query.as_deref());
                    let format = query_param(query.as_deref(), "format")
                        .unwrap_or_else(|| "json".into())
                        .to_ascii_lowercase();
                    if format != "json" && format != "csv" {
                        return crate::compliance::problem(
                            400,
                            "format must be json or csv",
                            &c,
                            &id,
                        );
                    }
                    let q_reason = query_param(query.as_deref(), "reason");
                    let reason = q_reason.or(hdr_reason);
                    match admin::query_audit(
                        &factory,
                        &admin_proof,
                        &granted_perms,
                        &filter,
                        Some(&ip),
                        true,
                        reason.as_deref(),
                    )
                    .await
                    {
                        Ok(res) => {
                            if format == "csv" {
                                let csv = admin::audit_entries_to_csv(&res.entries);
                                download_response(
                                    csv,
                                    "text/csv; charset=utf-8",
                                    "agent-audit-export.csv",
                                    &c,
                                    &id,
                                )
                            } else {
                                match serde_json::to_string_pretty(&res) {
                                    Ok(json) => download_response(
                                        json,
                                        "application/json; charset=utf-8",
                                        "agent-audit-export.json",
                                        &c,
                                        &id,
                                    ),
                                    Err(_) => crate::compliance::problem(
                                        500,
                                        "serialization failed",
                                        &c,
                                        &id,
                                    ),
                                }
                            }
                        }
                        Err(e) => map_agent_error(e, &c, &id),
                    }
                }
            }
        })
    }
}
