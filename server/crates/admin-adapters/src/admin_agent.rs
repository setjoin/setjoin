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
use setjoin_pg::AppPool;

use crate::{Body, BoxFuture, Intercept, RequestContext};

const MAX_ADMIN_BODY_BYTES: usize = 256 * 1024;

#[derive(Clone)]
pub struct AdminAgentRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub tx_factory: setjoin_authz::principals::TxFactory,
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
        .and_then(|v| std::str::from_utf8(v.as_bytes()).ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

#[derive(Default)]
struct AdminQuery {
    filter: AuditQueryFilter,
    status: Option<String>,
    format: Option<String>,
    reason: Option<String>,
}

impl AdminQuery {
    fn read(action: &Action, query: Option<&str>) -> Result<Self, ()> {
        let Some(raw) = query else {
            return Ok(Self::default());
        };
        let mut fields = setjoin_identity::issuance::form(raw.as_bytes()).map_err(|_| ())?;
        let mut parsed = Self::default();
        let filter = &mut parsed.filter;
        if matches!(
            action,
            Action::ListGrants | Action::QueryAudit | Action::ExportAudit
        ) {
            filter.query = fields.remove("q");
            filter.user_id = fields
                .remove("userId")
                .map(|s| s.parse())
                .transpose()
                .map_err(|_| ())?;
            filter.limit = fields
                .remove("limit")
                .map(|s| s.parse())
                .transpose()
                .map_err(|_| ())?;
            filter.offset = fields
                .remove("offset")
                .map(|s| s.parse())
                .transpose()
                .map_err(|_| ())?;
        }
        if matches!(action, Action::ListGrants) {
            parsed.status = fields.remove("status");
        }
        if matches!(action, Action::QueryAudit | Action::ExportAudit) {
            filter.grant_id = fields.remove("grantId");
            filter.client_id = fields.remove("clientId");
            filter.tool = fields.remove("tool");
            filter.outcome = fields.remove("outcome");
            filter.from = fields.remove("from");
            filter.to = fields.remove("to");
        }
        if matches!(action, Action::ExportAudit) {
            parsed.format = fields.remove("format");
            parsed.reason = fields.remove("reason");
        }
        if fields.is_empty() {
            Ok(parsed)
        } else {
            Err(())
        }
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
    setjoin_http_wire::response::security_headers(res.headers_mut(), c.identity.proto);
    res
}

fn map_agent_error(err: AgentError, path: &str, c: &RequestContext, id: &str) -> Response<Body> {
    match err {
        AgentError::InvalidArgument(msg) if msg == "reason_required" => {
            crate::compliance::problem(400, "reason_required", c, id)
        }
        AgentError::InvalidArgument(msg) => crate::compliance::problem(400, &msg, c, id),
        AgentError::FeatureDisabled => {
            crate::compliance::problem(403, "agent_access_disabled", c, id)
        }
        AgentError::StepUpRequired { .. } => crate::agent::rest_error(err, path, c, id),
        AgentError::Forbidden(msg) => crate::compliance::problem(403, &msg, c, id),
        AgentError::NotFound(msg) => crate::compliance::problem(404, &msg, c, id),
        AgentError::Conflict(msg) => crate::compliance::problem(409, &msg, c, id),
        AgentError::UnknownOutcome(_) | AgentError::UnknownExecution(_) => {
            setjoin_http_wire::response::unknown_outcome(c.identity.proto, id)
        }
        AgentError::Unavailable(_) => {
            crate::compliance::problem(503, setjoin_agent::SERVICE_UNAVAILABLE_DETAIL, c, id)
        }
    }
}

async fn read_optional_grant_revoke_reason(r: &mut Request<Body>) -> Result<Option<String>, ()> {
    use setjoin_http_wire::input::{parse_json, read_body, Object};
    let bytes = read_body(r, MAX_ADMIN_BODY_BYTES).await.map_err(|_| ())?;
    if bytes.is_empty() {
        return Ok(None);
    }
    let Object(parsed): Object<AdminAgentGrantRevokeRequest> =
        parse_json(&bytes).map_err(|_| ())?;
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
        let (exec, factory, keys, issuer) = (
            self.exec.clone(),
            self.tx_factory.clone(),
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
            let failure = |err| map_agent_error(err, &go_path, &c, &id);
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

            let granted_perms: Vec<String> = wanted
                .iter()
                .copied()
                .filter(|p| admin_principal.has_permission(p))
                .map(str::to_owned)
                .collect();
            let hdr_reason = header_reason(&r);
            let Ok(query) = AdminQuery::read(&what, r.uri().query()) else {
                return crate::compliance::problem(400, "invalid query", &c, &id);
            };

            match what {
                Action::Overview => match admin::overview(&factory, &admin_proof).await {
                    Ok(ov) => json_ok(&ov, &c, &id),
                    Err(e) => failure(e),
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
                        Err(e) => failure(e),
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
                        Err(e) => failure(e),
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
                        Err(e) => failure(e),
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
                        Err(e) => failure(e),
                    }
                }
                Action::ListGrants => {
                    match admin::list_grants(
                        &factory,
                        &admin_proof,
                        &granted_perms,
                        query.filter.query.as_deref(),
                        query.status.as_deref(),
                        query.filter.user_id,
                        query.filter.limit,
                        query.filter.offset,
                        Some(&ip),
                    )
                    .await
                    {
                        Ok(res) => json_ok(&res, &c, &id),
                        Err(e) => failure(e),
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
                        Err(e) => failure(e),
                    }
                }
                Action::QueryAudit => {
                    match admin::query_audit(
                        &factory,
                        &admin_proof,
                        &granted_perms,
                        &query.filter,
                        Some(&ip),
                        false,
                        hdr_reason.as_deref(),
                    )
                    .await
                    {
                        Ok(res) => json_ok(&res, &c, &id),
                        Err(e) => failure(e),
                    }
                }
                Action::ExportAudit => {
                    let format = query
                        .format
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
                    let reason = query.reason.or(hdr_reason);
                    match admin::query_audit(
                        &factory,
                        &admin_proof,
                        &granted_perms,
                        &query.filter,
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
                        Err(e) => failure(e),
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_reason_preserves_utf8_and_rejects_invalid_input() -> Result<(), crate::BoxError> {
        for (bytes, expected) in [
            (" révision ".as_bytes(), Some("révision")),
            ("\u{2003}".as_bytes(), None),
            (b"\xff".as_slice(), None),
        ] {
            let request = Request::builder()
                .header(
                    "x-audit-reason",
                    hyper::header::HeaderValue::from_bytes(bytes)?,
                )
                .body(Default::default())?;
            assert_eq!(header_reason(&request).as_deref(), expected);
            assert_eq!(
                crate::admin_identity::missing_audit_reason(request.headers()),
                expected.is_none()
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn admin_step_up_preserves_required_factors() -> Result<(), crate::BoxError> {
        use crate::problems::response_projection::{context, REQUEST_ID};
        use http_body_util::BodyExt;
        use serde_json::{json, Value};

        let path = "/admin/agent/policy";
        let response = map_agent_error(
            AgentError::StepUpRequired {
                reason: "step_up_required".into(),
                required_factors: json!(["password", "totp"]),
            },
            path,
            &context(),
            REQUEST_ID,
        );
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(response.headers()[CONTENT_TYPE], "application/problem+json");
        assert_eq!(response.headers()["x-request-id"], REQUEST_ID);
        let bytes = response.into_body().collect().await?.to_bytes();
        let problem: Value = serde_json::from_slice(&bytes)?;
        assert_eq!(problem["type"], "reauth_required");
        assert_eq!(problem["detail"], "step_up_required");
        assert_eq!(problem["instance"], path);
        assert_eq!(problem["required_factors"], json!(["password", "totp"]));
        Ok(())
    }

    #[test]
    fn unknown_admin_commit_omits_the_lookup_header() {
        let ctx = RequestContext {
            identity: setjoin_http_adapters::ClientIdentity {
                client_ip: "127.0.0.1".parse().unwrap(),
                proto: "https",
            },
        };
        let operation = setjoin_contracts::ids::OperationId([0x9d; 16]);
        let response = map_agent_error(
            AgentError::UnknownOutcome(operation),
            "/admin/agent/policy",
            &ctx,
            "admin-policy",
        );
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(!response.headers().contains_key("x-operation-id"));
        assert_eq!(response.headers()["x-request-id"], "admin-policy");
        assert_eq!(response.headers()[CONTENT_TYPE], "application/problem+json");
    }
}
