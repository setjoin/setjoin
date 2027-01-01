//! Agent Access Door gateway transport adapter (`#719`, `#720`, ARCH-039).
//!
//! - `/mcp` and `/api/v1/agent/me` authenticate exclusively through
//!   [`PolicyGate`] on [`ProtocolSurface::Agent`] (`sja_...` personal tokens or
//!   15-minute ES256 or ES384 `agent_access` JWTs; strict `Origin` / `Sec-Fetch-Site: cross-site`
//!   validation -> `403`; zero permissive CORS headers; `AdminPrincipal` unreachable).
//!   Unauthorized `/mcp` responses emit RFC 9728 `WWW-Authenticate` challenges when
//!   `feature.agent_access` is enabled.
//! - `/.well-known/oauth-protected-resource*` and
//!   `/.well-known/oauth-authorization-server/api/v1/agent/oauth` advertise RFC 9728 /
//!   RFC 8414 + CIMD metadata when `feature.agent_access = TRUE` (fail closed `403`
//!   when disabled).
//! - `/api/v1/agent/oauth/authorize` (`GET`/`POST`) authenticates exclusively via
//!   interactive [`ProtocolSurface::Http`] non-guest member sessions; `/oauth/token`
//!   handles PKCE `S256` code exchange & rotating refresh tokens; `/oauth/register`
//!   rejects open Dynamic Client Registration (`403`).
//! - `/api/v1/agent/grants*` and `/api/v1/agent/audit` authenticate exclusively
//!   through interactive [`ProtocolSurface::Http`] member sessions (`sja_...` and
//!   agent OAuth JWTs rejected; step-up proof required for grant creation/widening).

use crate::{Body, BoxFuture, Intercept, RequestContext};
use http_body_util::{BodyExt, Full};
use hyper::header::{
    HeaderValue, ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, LOCATION, WWW_AUTHENTICATE,
};
use hyper::{Method, Request, Response, StatusCode};
use serde_json::{json, Value};
use setjoin_agent::cimd::CimdClient;
use setjoin_agent::oauth::{
    canonical_mcp_resource, check_no_token_passthrough, exchange_code, redirect_uri_matches,
    rotate_refresh_token, validate_resource_indicator, AuthorizeError, AuthorizeParams,
    CodeExchangeParams, OAuthError, RefreshTokenParams, ALL_SUPPORTED_SCOPES,
};
use setjoin_agent::{
    calendar::{AgentCalendarMutateOutcome, CalendarGetQuery, CalendarListQuery},
    chat::{ChatChannelListQuery, ChatReadMessagesQuery},
    drive::{DriveBlobReader, DriveBlobWriter, OpenChunkStream},
    AgentCalendarFreeBusyRequest, AgentCalendarMutateRequest, AgentChatPostMessageRequest,
    AgentConfirmDecisionRequest, AgentDriveDeleteRequest, AgentDriveSearchRequest,
    AgentDriveShareRequest, AgentDriveWriteDraftRequest, AgentError, AgentMailOrganizeRequest,
    AgentMailSearchRequest, AgentMailSendRequest, AgentMailTrashRequest,
    AgentMailUpsertDraftRequest, CreateAgentGrantRequest, UpdateAgentGrantRequest,
};
use setjoin_authz::{
    auth_authority::AuthAuthority,
    policy_gate::{
        AuthKind, GateAdmission, GateCredential, GateDenial, GateRequest, PolicyGate,
        ProtocolSurface,
    },
    token::KeySource,
};
use setjoin_contracts::ids::{ActorId, OperationId};
use setjoin_http_wire::{input, problem::Problem, response};
use setjoin_pg::{AppPool, CommandOutcome, Rejection, WorkerPool};
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

const MAX_BODY_BYTES: usize = 1 << 20;

static CIMD_CLIENT: OnceLock<Arc<CimdClient>> = OnceLock::new();

fn shared_cimd_client() -> Result<Arc<CimdClient>, String> {
    if let Some(c) = CIMD_CLIENT.get() {
        return Ok(c.clone());
    }
    let client = Arc::new(CimdClient::new()?);
    Ok(CIMD_CLIENT.get_or_init(|| client).clone())
}

pub struct AgentRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub worker: WorkerPool,
    pub tx_factory: setjoin_authz::principals::TxFactory,
    pub keys: Arc<K>,
    pub issuer: String,
    pub production: bool,
    pub policy_gate: Arc<PolicyGate<K>>,
    pub auth_authority: Option<Arc<dyn AuthAuthority>>,
    pub drive_store: Option<Arc<crate::blob_store::S3Store>>,
}

struct GatewayDriveBlobReader(Arc<crate::blob_store::S3Store>);

impl DriveBlobReader for GatewayDriveBlobReader {
    fn open_chunk_stream<'a>(
        &'a self,
        storage_ref: &'a str,
        size_bytes: u64,
    ) -> OpenChunkStream<'a> {
        Box::pin(async move {
            let mut body = self
                .0
                .stream_blob(storage_ref, size_bytes, None)
                .await
                .map_err(|_| AgentError::Unavailable("drive blob storage read failed".into()))?;
            let (tx, rx) = tokio::sync::mpsc::channel(4);
            tokio::spawn(async move {
                while let Some(frame) = body.frame().await {
                    match frame {
                        Ok(f) => {
                            if let Some(data) = f.data_ref() {
                                if !data.is_empty() && tx.send(Ok(data.to_vec())).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Err(e) => {
                            let _ = tx.send(Err(e.to_string())).await;
                            break;
                        }
                    }
                }
            });
            Ok(rx)
        })
    }
}

impl DriveBlobWriter for GatewayDriveBlobReader {
    fn put_chunk<'a>(
        &'a self,
        storage_ref: &'a str,
        bytes: &'a [u8],
        content_type: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), AgentError>> + Send + 'a>>
    {
        use crate::blob_store::ObjectStore as _;
        Box::pin(async move {
            self.0
                .put(storage_ref, bytes, content_type)
                .await
                .map_err(|_| AgentError::Unavailable("drive blob storage write failed".into()))
        })
    }
}

fn is_agent_surface_path(path: &str) -> bool {
    path == "/mcp"
        || path == "/api/v1/agent/me"
        || path.starts_with("/api/v1/agent/actions/")
        || path.starts_with("/api/v1/agent/mail/")
        || path.starts_with("/api/v1/agent/calendar/")
        || path.starts_with("/api/v1/agent/drive/")
        || path.starts_with("/api/v1/agent/chat/")
}

fn is_public_oauth_or_discovery_path(path: &str) -> bool {
    matches!(
        path,
        "/.well-known/oauth-protected-resource"
            | "/.well-known/oauth-protected-resource/mcp"
            | "/.well-known/oauth-authorization-server/api/v1/agent/oauth"
            | "/api/v1/agent/oauth/token"
            | "/api/v1/agent/oauth/register"
    )
}

impl<K: KeySource + 'static> Intercept for AgentRoute<K> {
    fn owns_policy_gate(&self, req: &Request<Body>) -> bool {
        is_agent_surface_path(req.uri().path())
    }

    fn skips_outer_guest_belt(&self, req: &Request<Body>) -> bool {
        let p = req.uri().path();
        is_agent_surface_path(p) || is_public_oauth_or_discovery_path(p)
    }

    fn requires_session(&self, req: &Request<Body>) -> bool {
        let p = req.uri().path();
        !is_agent_surface_path(p) && !is_public_oauth_or_discovery_path(p)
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
            ("POST", "/api/v1/agent/mail/drafts"),
            ("POST", "/api/v1/agent/mail/organize"),
            ("POST", "/api/v1/agent/mail/send"),
            ("POST", "/api/v1/agent/mail/trash"),
            ("GET", "/api/v1/agent/mail/threads/{threadId}"),
            ("GET", "/api/v1/agent/actions"),
            ("GET", "/api/v1/agent/actions/{actionId}"),
            ("GET", "/api/v1/agent/confirm/{actionId}"),
            ("POST", "/api/v1/agent/confirm/{actionId}"),
            ("GET", "/api/v1/agent/calendar/list"),
            ("POST", "/api/v1/agent/calendar/events"),
            ("GET", "/api/v1/agent/calendar/events/{eventId}"),
            ("POST", "/api/v1/agent/calendar/freebusy"),
            ("POST", "/api/v1/agent/drive/search"),
            ("POST", "/api/v1/agent/drive/drafts"),
            ("POST", "/api/v1/agent/drive/share"),
            ("POST", "/api/v1/agent/drive/delete"),
            ("GET", "/api/v1/agent/drive/files/{nodeId}/text"),
            ("GET", "/api/v1/agent/chat/channels"),
            ("POST", "/api/v1/agent/chat/messages"),
            ("GET", "/api/v1/agent/chat/channels/{channelId}/messages"),
            ("GET", "/api/v1/agent/grants"),
            ("POST", "/api/v1/agent/grants"),
            ("PATCH", "/api/v1/agent/grants/{grantId}"),
            ("DELETE", "/api/v1/agent/grants/{grantId}"),
            ("GET", "/api/v1/agent/audit"),
            ("GET", "/.well-known/oauth-protected-resource"),
            ("GET", "/.well-known/oauth-protected-resource/mcp"),
            (
                "GET",
                "/.well-known/oauth-authorization-server/api/v1/agent/oauth",
            ),
            ("GET", "/api/v1/agent/oauth/authorize"),
            ("POST", "/api/v1/agent/oauth/authorize"),
            ("POST", "/api/v1/agent/oauth/token"),
            ("POST", "/api/v1/agent/oauth/register"),
        ]
        .iter()
        .any(|(m, p)| method == *m && crate::routes::path_score(p, path).is_some())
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
        let tx = self.tx_factory.clone();
        let keys = self.keys.clone();
        let issuer = self.issuer.clone();
        let production = self.production;
        let gate = self.policy_gate.clone();
        let auth_authority = self.auth_authority.clone();
        let drive_store = self.drive_store.clone();

        Box::pin(async move {
            let path = req.uri().path().to_owned();
            let method = req.method().clone();
            let id = response::request_id(
                req.headers().get("x-request-id"),
                response::random_operation().unwrap_or([0; 16]),
            );
            let problems = AgentProblems {
                instance: &path,
                scheme: ctx.identity.proto,
                request_id: &id,
            };
            let client_ip = ctx.identity.client_ip.to_string();
            let origin = request_origin(req.headers(), ctx.identity.proto);

            if is_agent_surface_path(&path) {
                return handle_agent_surface(
                    tx,
                    gate,
                    production,
                    drive_store,
                    req,
                    ctx,
                    problems,
                    &method,
                    &client_ip,
                    &origin,
                )
                .await;
            }

            if matches!(
                path.as_str(),
                "/.well-known/oauth-protected-resource"
                    | "/.well-known/oauth-protected-resource/mcp"
                    | "/.well-known/oauth-authorization-server/api/v1/agent/oauth"
            ) && matches!(method, Method::GET | Method::HEAD)
            {
                return handle_oauth_discovery(tx, problems, &method, &origin).await;
            }

            if path == "/api/v1/agent/oauth/register" && method == Method::POST {
                return oauth_error_response(
                    OAuthError::access_denied(
                        403,
                        "Dynamic client registration is disabled; use an admin-allowlisted client_id or verified HTTPS CIMD metadata URL",
                    ),
                    ctx.identity.proto,
                );
            }

            if path == "/api/v1/agent/oauth/token" && method == Method::POST {
                return handle_oauth_token(tx, auth_authority, req, ctx, &client_ip, &origin).await;
            }

            if let Some(action_id) = path.strip_prefix("/api/v1/agent/confirm/") {
                if !action_id.is_empty() && !action_id.contains('/') {
                    let Some(admission) =
                        req.extensions_mut().remove::<GateAdmission>().filter(|a| {
                            a.surface() == ProtocolSurface::Http
                                && a.auth_kind() == AuthKind::JwtBearer
                        })
                    else {
                        return problems.error(401, "unauthorized", "Human session required");
                    };
                    if admission.is_guest() {
                        return problems.error(
                            403,
                            "guest_refused",
                            "Guests cannot manage agent grants",
                        );
                    }
                    if matches!(method, Method::GET | Method::HEAD) {
                        return match setjoin_agent::actions::confirm_preview(
                            &tx, &gate, &admission, action_id,
                        )
                        .await
                        {
                            Ok(resp) => json_ok(200, &resp, ctx.identity.proto),
                            Err(e) => problems.agent_error(e),
                        };
                    }
                    if method == Method::POST {
                        let payload: AgentConfirmDecisionRequest =
                            match read_agent_json(&mut req).await {
                                Ok(p) => p,
                                Err(err) => return problems.body_error(err),
                            };
                        let outcome = match setjoin_agent::actions::confirm_decide(
                            &tx,
                            &gate,
                            &admission,
                            action_id,
                            &payload.decision,
                            payload.reason.as_deref(),
                            &client_ip,
                        )
                        .await
                        {
                            Ok(setjoin_agent::actions::ConfirmExecution::Done(outcome)) => {
                                Ok(outcome)
                            }
                            Ok(
                                setjoin_agent::actions::ConfirmExecution::ExecuteMailSendWorker {
                                    action_id: clean_id,
                                    grant_id,
                                    submit_cap,
                                    operation,
                                },
                            ) => {
                                worker_claim_and_execute_mail_send(
                                    &worker,
                                    &submit_cap,
                                    &admission,
                                    &clean_id,
                                    &grant_id,
                                    operation,
                                    &client_ip,
                                )
                                .await
                            }
                            Err(e) => Err(e),
                        };
                        return match outcome {
                            Ok(outcome) => {
                                if let (Some(imip_val), Some(store)) =
                                    (outcome.imip_payload.as_ref(), drive_store.clone())
                                {
                                    if let Ok(imip_str) = serde_json::to_string(imip_val) {
                                        if let Some(imip) =
                                            setjoin_calendar::imip::Imip::invite(&imip_str)
                                        {
                                            crate::jmap::spawn_invitation(
                                                tx.clone(),
                                                store,
                                                admission.actor(),
                                                "CalendarEvent/set",
                                                imip,
                                            );
                                        }
                                    }
                                }
                                json_ok(200, &outcome.response, ctx.identity.proto)
                            }
                            Err(e) => problems.agent_error(e),
                        };
                    }
                    return problems.error(405, "method_not_allowed", "Method not allowed");
                }
            }

            // Human management & OAuth authorize endpoints MUST authenticate
            // exclusively via ProtocolSurface::Http member sessions.
            let auth =
                match crate::deny::admit(&exec, &keys, &issuer, &req, crate::deny::Scope::Member)
                    .await
                {
                    Ok(auth) => auth,
                    Err(refusal) => return crate::deny::answer(refusal, req, &ctx).await,
                };
            if auth.context().is_guest() {
                return problems.error(403, "guest_refused", "Guests cannot manage agent grants");
            }
            let Ok(user) = tx.mint_user_from_authorized(&auth, &client_ip).await else {
                return problems.error(500, "database_error", "Failed to bind user scope");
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

            if path == "/api/v1/agent/oauth/authorize" {
                return handle_oauth_authorize(
                    &tx,
                    AuthorizeSession {
                        user: &user,
                        session_claims: &session_claims,
                        client_ip: &client_ip,
                    },
                    reauth_header,
                    req,
                    &method,
                    &origin,
                    problems,
                )
                .await;
            }

            if path == "/api/v1/agent/grants" && matches!(method, Method::GET | Method::HEAD) {
                return match setjoin_agent::grants::list_grants(&tx, &user).await {
                    Ok(resp) => json_ok(200, &resp, ctx.identity.proto),
                    Err(e) => problems.agent_error(e),
                };
            }
            if path == "/api/v1/agent/grants" && method == Method::POST {
                let payload: CreateAgentGrantRequest = match read_agent_json(&mut req).await {
                    Ok(p) => p,
                    Err(err) => return problems.body_error(err),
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
                    Err(e) => problems.agent_error(e),
                };
            }
            if let Some(grant_id) = path.strip_prefix("/api/v1/agent/grants/") {
                if !grant_id.is_empty() && !grant_id.contains('/') {
                    let grant_id = grant_id.to_owned();
                    if method == Method::PATCH {
                        let payload: UpdateAgentGrantRequest = match read_agent_json(&mut req).await
                        {
                            Ok(p) => p,
                            Err(err) => return problems.body_error(err),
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
                            Err(e) => problems.agent_error(e),
                        };
                    }
                    if method == Method::DELETE {
                        return match setjoin_agent::grants::revoke_grant(
                            &tx, &user, &client_ip, &grant_id,
                        )
                        .await
                        {
                            Ok(resp) => json_ok(200, &resp, ctx.identity.proto),
                            Err(e) => problems.agent_error(e),
                        };
                    }
                }
            }
            if matches!(
                path.as_str(),
                "/api/v1/agent/audit" | "/api/v1/agent/actions"
            ) && matches!(method, Method::GET | Method::HEAD)
            {
                let Ok(query) = AgentQuery::read(&req) else {
                    return problems.invalid_query();
                };
                let limit = query.limit.map(i64::from);
                if path == "/api/v1/agent/audit" {
                    return match setjoin_agent::grants::list_audit(&tx, &user, limit).await {
                        Ok(resp) => json_ok(200, &resp, ctx.identity.proto),
                        Err(e) => problems.agent_error(e),
                    };
                }
                return match setjoin_agent::actions::list_user_pending_actions(
                    &tx,
                    &user,
                    query.text.get("status").map(String::as_str),
                    limit,
                )
                .await
                {
                    Ok(resp) => json_ok(200, &resp, ctx.identity.proto),
                    Err(e) => problems.agent_error(e),
                };
            }

            problems.error(404, "not_found", "Not found")
        })
    }
}

async fn worker_claim_and_execute_mail_send(
    worker: &WorkerPool,
    submit_cap: &setjoin_authz::principals::SubmitCapability,
    admission: &GateAdmission,
    action_id: &str,
    grant_id: &str,
    operation: OperationId,
    client_ip: &str,
) -> Result<setjoin_agent::actions::ConfirmDecisionOutcome, AgentError> {
    if submit_cap.actor() != admission.actor() {
        return Err(AgentError::Forbidden("approval actor mismatch".into()));
    }
    let mut wtx = worker
        .begin_read_write()
        .await
        .map_err(AgentError::from_failure)?;
    let mut execution = setjoin_agent::actions::ExecutionResult::default();
    let uid = submit_cap.actor().get();
    let context = admission.agent_execution_context(grant_id);
    let result = async {
        let policy = wtx
            .query_contract(
                &setjoin_agent::sql::PENDING_ACTION_EXECUTION_POLICY_WORKER,
                &[&uid, &action_id, &context],
            )
            .await?;
        let snapshot = setjoin_agent::actions::verified_approval_snapshot(
            admission, action_id, grant_id, policy,
        )?;
        let rows = wtx
            .query_contract(
                &setjoin_agent::sql::PENDING_ACTION_CLAIM_AND_EXECUTE_WORKER,
                &[&uid, &action_id, &client_ip, &context, &snapshot],
            )
            .await?;
        execution.decode(rows, action_id)
    }
    .await;
    let outcome = match result {
        Ok(decision) => wtx.commit_outcome(operation, decision).await,
        Err(failure) => {
            let _ = wtx.rollback().await;
            CommandOutcome::RolledBack(Rejection::Body(failure))
        }
    };
    execution.finish(outcome)
}

async fn handle_oauth_discovery(
    tx: setjoin_authz::principals::TxFactory,
    problems: AgentProblems<'_>,
    method: &Method,
    origin: &str,
) -> Response<Body> {
    let path = problems.instance;
    let proto = problems.scheme;
    match setjoin_agent::is_feature_enabled(&tx).await {
        Ok(true) => {}
        Ok(false) => {
            return problems.error(403, "agent_access_disabled", "Agent access is disabled");
        }
        Err(e) => return problems.agent_error(e),
    }

    let doc = if path == "/.well-known/oauth-authorization-server/api/v1/agent/oauth" {
        json!({
            "issuer": format!("{origin}/api/v1/agent/oauth"),
            "authorization_endpoint": format!("{origin}/agent/oauth/authorize"),
            "token_endpoint": format!("{origin}/api/v1/agent/oauth/token"),
            "jwks_uri": format!("{origin}/.well-known/jwks.json"),
            "scopes_supported": ALL_SUPPORTED_SCOPES,
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": ["none"],
            "code_challenge_methods_supported": ["S256"],
            "client_id_metadata_document_supported": true,
        })
    } else {
        json!({
            "resource": canonical_mcp_resource(origin),
            "authorization_servers": [format!("{origin}/api/v1/agent/oauth")],
            "scopes_supported": ALL_SUPPORTED_SCOPES,
            "bearer_methods_supported": ["header"],
            "resource_name": "Setjoin MCP Server",
        })
    };

    let mut res = json_ok(200, &doc, proto);
    if *method == Method::HEAD {
        *res.body_mut() = full_body(Vec::new());
    }
    res
}

struct AuthorizeSession<'a> {
    user: &'a setjoin_authz::principals::UserPrincipal,
    session_claims: &'a str,
    client_ip: &'a str,
}

async fn handle_oauth_authorize(
    tx: &setjoin_authz::principals::TxFactory,
    session: AuthorizeSession<'_>,
    reauth_header: Option<String>,
    mut req: Request<Body>,
    method: &Method,
    origin: &str,
    problems: AgentProblems<'_>,
) -> Response<Body> {
    let AuthorizeSession {
        user,
        session_claims,
        client_ip,
    } = session;
    let proto = problems.scheme;
    let Ok(cimd) = shared_cimd_client() else {
        return oauth_error_response(
            OAuthError::server_error("CIMD client initialization failed"),
            proto,
        );
    };
    let expected_resource = canonical_mcp_resource(origin);

    if matches!(*method, Method::GET | Method::HEAD) {
        let query = req.uri().query().unwrap_or("");
        let AuthorizeParams {
            response_type,
            code_challenge_method,
            code_challenge,
            resource,
            client_id,
            redirect_uri,
            scope,
            state,
            ..
        } = match parse_authorize_params(true, query.as_bytes()) {
            Ok(params) => params,
            Err(err) => return oauth_error_response(err, proto),
        };
        if response_type != "code" {
            return oauth_error_response(
                OAuthError::invalid_request("response_type must be 'code'"),
                proto,
            );
        }
        if code_challenge_method != "S256"
            || !setjoin_agent::oauth::is_valid_pkce_challenge_s256(&code_challenge)
        {
            return oauth_error_response(
                OAuthError::invalid_request("PKCE S256 code_challenge is required"),
                proto,
            );
        }
        if let Err(err) = validate_resource_indicator(&resource, &expected_resource) {
            return oauth_error_response(err, proto);
        }
        let client =
            match setjoin_agent::oauth::resolve_oauth_client(tx, &cimd, Some(user), &client_id)
                .await
            {
                Ok(c) => c,
                Err(err) => return oauth_error_response(err, proto),
            };
        if !client
            .redirect_uris
            .iter()
            .any(|u| redirect_uri_matches(u, &redirect_uri))
        {
            return oauth_error_response(
                OAuthError::invalid_request("redirect_uri is not allowed for this client"),
                proto,
            );
        }
        let preview_scopes: Vec<String> = match scope {
            Some(s) => s.split_whitespace().map(str::to_owned).collect(),
            None => client.allowed_scopes.clone(),
        };
        let mut res = json_ok(
            200,
            &json!({
                "clientId": client.client_id,
                "clientName": client.client_name,
                "redirectUri": redirect_uri,
                "resource": resource,
                "scopes": preview_scopes,
                "state": state,
                "codeChallengeMethod": "S256",
            }),
            proto,
        );
        if *method == Method::HEAD {
            *res.body_mut() = full_body(Vec::new());
        }
        return res;
    }

    if *method != Method::POST {
        return problems.error(405, "method_not_allowed", "Method not allowed");
    }

    let content_type = req
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let wants_json = req
        .headers()
        .get(ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("application/json"))
        || content_type.starts_with("application/json");

    let Ok(body_bytes) = input::read_body(&mut req, MAX_BODY_BYTES).await else {
        return oauth_error_response(
            OAuthError::invalid_request("request body too large or unreadable"),
            proto,
        );
    };

    let mut params = match parse_authorize_params(
        content_type.starts_with("application/x-www-form-urlencoded"),
        &body_bytes,
    ) {
        Ok(p) => p,
        Err(err) => return oauth_error_response(err, proto),
    };
    params.reauth_token = reauth_header.or(params.reauth_token);

    let issued = match setjoin_agent::oauth::authorize_issue(
        tx,
        &cimd,
        user,
        session_claims,
        client_ip,
        &expected_resource,
        params,
    )
    .await
    {
        Ok(i) => i,
        Err(AuthorizeError::StepUpRequired {
            reason,
            required_factors,
        }) => {
            return problems.agent_error(AgentError::StepUpRequired {
                reason,
                required_factors,
            });
        }
        Err(AuthorizeError::OAuth(err)) => return oauth_error_response(err, proto),
    };

    let mut parsed_redir = match url::Url::parse(&issued.redirect_uri) {
        Ok(u) => u,
        Err(_) => {
            return oauth_error_response(
                OAuthError::invalid_request("invalid redirect_uri"),
                proto,
            );
        }
    };
    {
        let mut qp = parsed_redir.query_pairs_mut();
        qp.append_pair("code", &issued.code);
        if let Some(st) = &issued.state {
            qp.append_pair("state", st);
        }
    }
    let redirect_to = parsed_redir.to_string();

    if wants_json {
        return json_ok(
            200,
            &json!({
                "code": issued.code,
                "redirectUri": issued.redirect_uri,
                "redirectTo": redirect_to,
                "state": issued.state,
                "scopes": issued.scopes,
            }),
            proto,
        );
    }

    let mut res = Response::new(full_body(Vec::new()));
    *res.status_mut() = StatusCode::FOUND;
    if let Ok(val) = HeaderValue::from_str(&redirect_to) {
        res.headers_mut().insert(LOCATION, val);
    }
    res.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    setjoin_http_wire::response::security_headers(res.headers_mut(), proto);
    res
}

fn parse_authorize_params(form: bool, bytes: &[u8]) -> Result<AuthorizeParams, OAuthError> {
    let invalid = || OAuthError::invalid_request("invalid authorization request");
    let mut params = if form {
        let fields = setjoin_identity::issuance::form(bytes).map_err(|_| invalid())?;
        let mut object = serde_json::Map::new();
        for (key, value) in fields {
            let value = match key.as_str() {
                "allow_delegated_mailboxes" | "allowDelegatedMailboxes" => match value.as_str() {
                    "true" | "1" | "on" => Value::Bool(true),
                    "false" | "0" | "off" => Value::Bool(false),
                    _ => return Err(invalid()),
                },
                _ => Value::String(value),
            };
            object.insert(key, value);
        }
        serde_json::from_value(Value::Object(object)).map_err(|_| invalid())?
    } else {
        input::parse_json::<input::Object<AuthorizeParams>>(bytes)
            .map_err(|_| invalid())?
            .0
    };
    for field in [
        &mut params.scope,
        &mut params.state,
        &mut params.reauth_token,
    ] {
        if field.as_ref().is_some_and(|s| s.trim().is_empty()) {
            *field = None;
        }
    }
    Ok(params)
}

async fn handle_oauth_token(
    tx: setjoin_authz::principals::TxFactory,
    auth_authority: Option<Arc<dyn AuthAuthority>>,
    mut req: Request<Body>,
    ctx: RequestContext,
    client_ip: &str,
    origin: &str,
) -> Response<Body> {
    let proto = ctx.identity.proto;
    let Some(authority) = auth_authority else {
        return oauth_error_response(
            OAuthError::server_error("auth authority unavailable for agent token issuance"),
            proto,
        );
    };

    match setjoin_agent::is_feature_enabled(&tx).await {
        Ok(true) => {}
        Ok(false) => {
            return oauth_error_response(
                OAuthError::access_denied(403, "agent access is disabled"),
                proto,
            );
        }
        Err(_) => {
            return oauth_error_response(
                OAuthError::server_error("feature toggle check failed"),
                proto,
            );
        }
    }

    let content_type = req
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let Ok(body_bytes) = input::read_body(&mut req, MAX_BODY_BYTES).await else {
        return oauth_error_response(
            OAuthError::invalid_request("request body too large or unreadable"),
            proto,
        );
    };

    let pairs = match parse_token_pairs(&content_type, &body_bytes) {
        Ok(p) => p,
        Err(err) => return oauth_error_response(err, proto),
    };
    if let Err(err) = check_no_token_passthrough(&pairs) {
        return oauth_error_response(err, proto);
    }

    let get = |key: &str| -> String {
        pairs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let get_opt = |key: &str| -> Option<String> {
        pairs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
            .filter(|s| !s.trim().is_empty())
    };

    let expected_resource = canonical_mcp_resource(origin);
    let grant_type = get("grant_type");

    match grant_type.as_str() {
        "" => oauth_error_response(OAuthError::invalid_request("grant_type is required"), proto),
        "authorization_code" => {
            let code = get("code");
            let redirect_uri = get("redirect_uri");
            let client_id = get("client_id");
            let resource = get("resource");
            let code_verifier = get("code_verifier");
            if code.is_empty()
                || redirect_uri.is_empty()
                || client_id.is_empty()
                || code_verifier.is_empty()
            {
                return oauth_error_response(
                    OAuthError::invalid_request(
                        "code, redirect_uri, client_id, resource, and code_verifier are required",
                    ),
                    proto,
                );
            }
            if let Err(err) = validate_resource_indicator(&resource, &expected_resource) {
                return oauth_error_response(err, proto);
            }
            let code_hash = setjoin_agent::sha256_hex(code.as_bytes());
            let (uid, email) = match tx.resolve_agent_oauth_code_user(&code_hash).await {
                Ok(Some(pair)) => pair,
                Ok(None) => {
                    return oauth_error_response(
                        OAuthError::invalid_grant("invalid authorization code"),
                        proto,
                    );
                }
                Err(_) => {
                    return oauth_error_response(
                        OAuthError::server_error("code lookup failed"),
                        proto,
                    );
                }
            };
            let Ok(actor) = ActorId::new(uid) else {
                return oauth_error_response(
                    OAuthError::invalid_grant("invalid authorization code user"),
                    proto,
                );
            };
            let Ok(user) = tx.mint_capability_user(actor, &email, client_ip).await else {
                return oauth_error_response(
                    OAuthError::server_error("failed to bind user capability scope"),
                    proto,
                );
            };

            match exchange_code(
                &tx,
                authority.as_ref(),
                &user,
                &email,
                client_ip,
                &expected_resource,
                CodeExchangeParams {
                    code: &code,
                    client_id: &client_id,
                    redirect_uri: &redirect_uri,
                    resource: &resource,
                    code_verifier: &code_verifier,
                },
            )
            .await
            {
                Ok(tok) => raw_json_response(200, tok.to_json_string(), proto),
                Err(err) => oauth_error_response(err, proto),
            }
        }
        "refresh_token" => {
            let refresh_token = get("refresh_token");
            let client_id = get("client_id");
            let resource = get_opt("resource");
            let scope = get_opt("scope");
            if refresh_token.is_empty() || client_id.is_empty() {
                return oauth_error_response(
                    OAuthError::invalid_request("refresh_token and client_id are required"),
                    proto,
                );
            }
            let tok_hash = setjoin_agent::sha256_hex(refresh_token.as_bytes());
            let (uid, email) = match tx.resolve_agent_oauth_refresh_user(&tok_hash).await {
                Ok(Some(pair)) => pair,
                Ok(None) => {
                    return oauth_error_response(
                        OAuthError::invalid_grant("invalid refresh_token"),
                        proto,
                    );
                }
                Err(_) => {
                    return oauth_error_response(
                        OAuthError::server_error("refresh token lookup failed"),
                        proto,
                    );
                }
            };
            let Ok(actor) = ActorId::new(uid) else {
                return oauth_error_response(
                    OAuthError::invalid_grant("invalid refresh token user"),
                    proto,
                );
            };
            let Ok(user) = tx.mint_capability_user(actor, &email, client_ip).await else {
                return oauth_error_response(
                    OAuthError::server_error("failed to bind user capability scope"),
                    proto,
                );
            };

            match rotate_refresh_token(
                &tx,
                authority.as_ref(),
                &user,
                &email,
                client_ip,
                &expected_resource,
                RefreshTokenParams {
                    refresh_token: &refresh_token,
                    client_id: &client_id,
                    resource: resource.as_deref(),
                    scope: scope.as_deref(),
                },
            )
            .await
            {
                Ok(tok) => raw_json_response(200, tok.to_json_string(), proto),
                Err(err) => oauth_error_response(err, proto),
            }
        }
        _ => oauth_error_response(
            OAuthError::unsupported_grant_type(
                "supported grant_type values are authorization_code and refresh_token",
            ),
            proto,
        ),
    }
}

fn parse_token_pairs(
    content_type: &str,
    body_bytes: &[u8],
) -> Result<Vec<(String, String)>, OAuthError> {
    let invalid = || OAuthError::invalid_request("invalid token request");
    if content_type.starts_with("application/json") {
        let fields: BTreeMap<String, Option<String>> =
            input::parse_json(body_bytes).map_err(|_| invalid())?;
        // Null optional parameters behave like empty form fields. Keep the
        // names so the token-passthrough check also sees null values.
        return Ok(fields
            .into_iter()
            .map(|(key, value)| (key, value.unwrap_or_default()))
            .collect());
    }

    let fields = setjoin_identity::issuance::form(body_bytes).map_err(|_| invalid())?;
    Ok(fields.into_iter().collect())
}

#[allow(clippy::too_many_arguments)]
async fn handle_agent_surface<K: KeySource + 'static>(
    tx: setjoin_authz::principals::TxFactory,
    gate: Arc<PolicyGate<K>>,
    production: bool,
    drive_store: Option<Arc<crate::blob_store::S3Store>>,
    mut req: Request<Body>,
    ctx: RequestContext,
    problems: AgentProblems<'_>,
    method: &Method,
    client_ip: &str,
    origin: &str,
) -> Response<Body> {
    let path = problems.instance;
    let raw_token = extract_bearer_token(req.headers()).unwrap_or("");
    let expected_resource = canonical_mcp_resource(origin);
    let credential = if raw_token.is_empty() || raw_token.starts_with("sja_") {
        GateCredential::AgentToken(raw_token)
    } else {
        GateCredential::AgentOAuthJwt {
            token: raw_token,
            expected_resource: &expected_resource,
        }
    };

    let ua = req
        .headers()
        .get(hyper::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let gate_req = GateRequest {
        surface: ProtocolSurface::Agent,
        credential,
        client_ip: ctx.identity.client_ip,
        user_agent: ua,
        scheme: ctx.identity.proto,
        method: method.as_str(),
        path,
        headers: Some(req.headers()),
        body: None,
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
        Err(denial) => return problems.gate_denial(denial, origin, raw_token.is_empty()),
    };
    let agent = match admission.mint_agent(&tx).await {
        Ok(agent) => agent,
        Err(_) => return problems.error(403, "forbidden", "Agent principal denied"),
    };

    let Ok(query) = AgentQuery::read(&req) else {
        return problems.invalid_query();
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
        let payload: AgentMailSearchRequest = match read_agent_json(&mut req).await {
            Ok(p) => p,
            Err(err) => return problems.body_error(err),
        };
        return match setjoin_agent::mail::mail_search(
            &tx, &admission, &agent, client_ip, "rest", payload,
        )
        .await
        {
            Ok(resp) => json_ok(200, &resp, ctx.identity.proto),
            Err(e) => problems.agent_error(e),
        };
    }

    if let Some(thread_id) = path.strip_prefix("/api/v1/agent/mail/threads/") {
        if !thread_id.is_empty()
            && !thread_id.contains('/')
            && matches!(*method, Method::GET | Method::HEAD)
        {
            let mailbox_id = query.mailbox_id;
            let decoded = setjoin_http_wire::query::path_text(thread_id);
            return match setjoin_agent::mail::mail_get_thread(
                &tx, &admission, &agent, client_ip, "rest", &decoded, mailbox_id,
            )
            .await
            {
                Ok(resp) => json_ok(200, &resp, ctx.identity.proto),
                Err(e) => problems.agent_error(e),
            };
        }
    }

    if path == "/api/v1/agent/mail/drafts" && *method == Method::POST {
        let payload: AgentMailUpsertDraftRequest = match read_agent_json(&mut req).await {
            Ok(p) => p,
            Err(err) => return problems.body_error(err),
        };
        return match setjoin_agent::mail::mail_upsert_draft(
            &tx, &admission, &agent, client_ip, "rest", payload,
        )
        .await
        {
            Ok(resp) => json_ok(200, &resp, ctx.identity.proto),
            Err(e) => problems.agent_error(e),
        };
    }

    if path == "/api/v1/agent/mail/organize" && *method == Method::POST {
        let payload: AgentMailOrganizeRequest = match read_agent_json(&mut req).await {
            Ok(p) => p,
            Err(err) => return problems.body_error(err),
        };
        return match setjoin_agent::mail::mail_organize(
            &tx, &admission, &agent, client_ip, "rest", payload,
        )
        .await
        {
            Ok(resp) => json_ok(200, &resp, ctx.identity.proto),
            Err(e) => problems.agent_error(e),
        };
    }

    if path == "/api/v1/agent/mail/send" && *method == Method::POST {
        let payload: AgentMailSendRequest = match read_agent_json(&mut req).await {
            Ok(p) => p,
            Err(err) => return problems.body_error(err),
        };
        return match setjoin_agent::mail::mail_send(
            &tx, &admission, &agent, client_ip, "rest", origin, payload,
        )
        .await
        {
            Ok(ticket) => json_ok(202, &ticket, ctx.identity.proto),
            Err(e) => problems.agent_error(e),
        };
    }

    if path == "/api/v1/agent/mail/trash" && *method == Method::POST {
        let payload: AgentMailTrashRequest = match read_agent_json(&mut req).await {
            Ok(p) => p,
            Err(err) => return problems.body_error(err),
        };
        return match setjoin_agent::mail::mail_trash(
            &tx, &admission, &agent, client_ip, "rest", origin, payload,
        )
        .await
        {
            Ok(ticket) => json_ok(202, &ticket, ctx.identity.proto),
            Err(e) => problems.agent_error(e),
        };
    }

    if let Some(action_id) = path.strip_prefix("/api/v1/agent/actions/") {
        if !action_id.is_empty()
            && !action_id.contains('/')
            && matches!(*method, Method::GET | Method::HEAD)
        {
            return match setjoin_agent::actions::get_agent_action_status(&tx, &agent, action_id)
                .await
            {
                Ok(resp) => json_ok(200, &resp, ctx.identity.proto),
                Err(e) => problems.agent_error(e),
            };
        }
    }

    if path == "/api/v1/agent/calendar/list" && matches!(*method, Method::GET | Method::HEAD) {
        let params = CalendarListQuery {
            calendar_id: query.calendar_id,
            owner_email: query.text.get("ownerEmail").cloned(),
            mailbox_id: query.mailbox_id,
            after: query.text.get("after").cloned(),
            before: query.text.get("before").cloned(),
            query: query.text.get("query").cloned(),
            limit: query.limit,
            offset: query.offset,
        };
        return match setjoin_agent::calendar::calendar_list(
            &tx, &admission, &agent, client_ip, "rest", params,
        )
        .await
        {
            Ok(resp) => json_ok(200, &resp, ctx.identity.proto),
            Err(e) => problems.agent_error(e),
        };
    }

    if path == "/api/v1/agent/calendar/events" && *method == Method::POST {
        let payload: AgentCalendarMutateRequest = match read_agent_json(&mut req).await {
            Ok(p) => p,
            Err(err) => return problems.body_error(err),
        };
        return match setjoin_agent::calendar::calendar_propose_mutate(
            &tx, &admission, &agent, client_ip, "rest", origin, payload,
        )
        .await
        {
            Ok(AgentCalendarMutateOutcome::Executed(resp)) => {
                json_ok(200, &resp, ctx.identity.proto)
            }
            Ok(AgentCalendarMutateOutcome::ConfirmationRequired(ticket)) => {
                json_ok(202, &ticket, ctx.identity.proto)
            }
            Err(e) => problems.agent_error(e),
        };
    }

    if let Some(event_id) = path.strip_prefix("/api/v1/agent/calendar/events/") {
        if !event_id.is_empty()
            && !event_id.contains('/')
            && matches!(*method, Method::GET | Method::HEAD)
        {
            let owner_email = query.text.get("ownerEmail").cloned();
            let mailbox_id = query.mailbox_id;
            return match setjoin_agent::calendar::calendar_get(
                &tx,
                &admission,
                &agent,
                client_ip,
                "rest",
                CalendarGetQuery {
                    event_id,
                    owner_email: owner_email.as_deref(),
                    mailbox_id,
                },
            )
            .await
            {
                Ok(resp) => json_ok(200, &resp, ctx.identity.proto),
                Err(e) => problems.agent_error(e),
            };
        }
    }

    if path == "/api/v1/agent/calendar/freebusy" && *method == Method::POST {
        let payload: AgentCalendarFreeBusyRequest = match read_agent_json(&mut req).await {
            Ok(p) => p,
            Err(err) => return problems.body_error(err),
        };
        return match setjoin_agent::calendar::calendar_freebusy(
            &tx, &admission, &agent, client_ip, "rest", payload,
        )
        .await
        {
            Ok(resp) => json_ok(200, &resp, ctx.identity.proto),
            Err(e) => problems.agent_error(e),
        };
    }

    let drive_reader: Option<GatewayDriveBlobReader> = drive_store.map(GatewayDriveBlobReader);
    let drive_blobs: Option<&dyn DriveBlobReader> =
        drive_reader.as_ref().map(|r| r as &dyn DriveBlobReader);
    let drive_writer: Option<&dyn DriveBlobWriter> =
        drive_reader.as_ref().map(|r| r as &dyn DriveBlobWriter);

    if path == "/api/v1/agent/drive/drafts" && *method == Method::POST {
        let payload: AgentDriveWriteDraftRequest = match read_agent_json(&mut req).await {
            Ok(p) => p,
            Err(err) => return problems.body_error(err),
        };
        return match setjoin_agent::drive::drive_write_draft(
            &tx,
            drive_writer,
            &agent,
            client_ip,
            "rest",
            payload,
        )
        .await
        {
            Ok(resp) => json_ok(200, &resp, ctx.identity.proto),
            Err(e) => problems.agent_error(e),
        };
    }

    if path == "/api/v1/agent/drive/share" && *method == Method::POST {
        let payload: AgentDriveShareRequest = match read_agent_json(&mut req).await {
            Ok(p) => p,
            Err(err) => return problems.body_error(err),
        };
        return match setjoin_agent::drive::drive_share(
            &tx, &agent, client_ip, "rest", origin, payload,
        )
        .await
        {
            Ok(ticket) => json_ok(202, &ticket, ctx.identity.proto),
            Err(e) => problems.agent_error(e),
        };
    }

    if path == "/api/v1/agent/drive/delete" && *method == Method::POST {
        let payload: AgentDriveDeleteRequest = match read_agent_json(&mut req).await {
            Ok(p) => p,
            Err(err) => return problems.body_error(err),
        };
        return match setjoin_agent::drive::drive_delete(
            &tx, &agent, client_ip, "rest", origin, payload,
        )
        .await
        {
            Ok(ticket) => json_ok(202, &ticket, ctx.identity.proto),
            Err(e) => problems.agent_error(e),
        };
    }

    if path == "/api/v1/agent/drive/search" && *method == Method::POST {
        let payload: AgentDriveSearchRequest = match read_agent_json(&mut req).await {
            Ok(p) => p,
            Err(err) => return problems.body_error(err),
        };
        return match setjoin_agent::drive::drive_search(&tx, &agent, client_ip, "rest", payload)
            .await
        {
            Ok(resp) => json_ok(200, &resp, ctx.identity.proto),
            Err(e) => problems.agent_error(e),
        };
    }

    if let Some(rest_path) = path.strip_prefix("/api/v1/agent/drive/files/") {
        if let Some(raw_node_id) = rest_path.strip_suffix("/text") {
            if !raw_node_id.is_empty()
                && !raw_node_id.contains('/')
                && matches!(*method, Method::GET | Method::HEAD)
            {
                let Ok(node_id) = raw_node_id.parse::<i64>() else {
                    return problems.error(
                        400,
                        "invalid_arguments",
                        "nodeId must be a valid integer",
                    );
                };
                let version_id = query.version_id;
                return match setjoin_agent::drive::drive_read_text(
                    &tx,
                    &agent,
                    drive_blobs,
                    client_ip,
                    "rest",
                    node_id,
                    version_id,
                )
                .await
                {
                    Ok(resp) => json_ok(200, &resp, ctx.identity.proto),
                    Err(e) => problems.agent_error(e),
                };
            }
        }
    }

    if path == "/api/v1/agent/chat/channels" && matches!(*method, Method::GET | Method::HEAD) {
        let params = ChatChannelListQuery {
            query: query.text.get("query").cloned(),
            limit: query.limit,
            offset: query.offset,
        };
        return match setjoin_agent::chat::chat_list_channels(&tx, &agent, client_ip, "rest", params)
            .await
        {
            Ok(resp) => json_ok(200, &resp, ctx.identity.proto),
            Err(e) => problems.agent_error(e),
        };
    }

    if path == "/api/v1/agent/chat/messages" && *method == Method::POST {
        let payload: AgentChatPostMessageRequest = match read_agent_json(&mut req).await {
            Ok(p) => p,
            Err(err) => return problems.body_error(err),
        };
        return match setjoin_agent::chat::chat_post_message(
            &tx, &agent, client_ip, "rest", origin, payload,
        )
        .await
        {
            Ok(ticket) => json_ok(202, &ticket, ctx.identity.proto),
            Err(e) => problems.agent_error(e),
        };
    }

    if let Some(rest_path) = path.strip_prefix("/api/v1/agent/chat/channels/") {
        if let Some(raw_channel_id) = rest_path.strip_suffix("/messages") {
            if !raw_channel_id.is_empty()
                && !raw_channel_id.contains('/')
                && matches!(*method, Method::GET | Method::HEAD)
            {
                let Ok(channel_id) = raw_channel_id.parse::<i64>() else {
                    return problems.error(
                        400,
                        "invalid_arguments",
                        "channelId must be a valid integer",
                    );
                };
                let params = ChatReadMessagesQuery {
                    channel_id,
                    before_seq: query.before_seq,
                    around_seq: query.around_seq,
                    limit: query.limit,
                };
                return match setjoin_agent::chat::chat_read_messages(
                    &tx, &agent, client_ip, "rest", params,
                )
                .await
                {
                    Ok(resp) => json_ok(200, &resp, ctx.identity.proto),
                    Err(e) => problems.agent_error(e),
                };
            }
        }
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
        let Ok(body_bytes) = input::read_body(&mut req, MAX_BODY_BYTES).await else {
            return problems.error(
                400,
                "invalid_request",
                "Request body too large or unreadable",
            );
        };
        match setjoin_agent::mcp::handle_jsonrpc(
            &tx,
            &admission,
            &agent,
            drive_blobs,
            drive_writer,
            client_ip,
            origin,
            &body_bytes,
        )
        .await
        {
            setjoin_agent::mcp::McpDispatch::Accepted => {
                let mut res = Response::new(full_body(Vec::new()));
                *res.status_mut() = StatusCode::ACCEPTED;
                res.headers_mut()
                    .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                setjoin_http_wire::response::security_headers(
                    res.headers_mut(),
                    ctx.identity.proto,
                );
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

    problems.error(405, "method_not_allowed", "Method not allowed")
}

fn request_origin(headers: &hyper::HeaderMap, proto: &'static str) -> String {
    let raw_host = headers
        .get(hyper::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|h| {
            !h.is_empty()
                && !h
                    .bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        })
        .unwrap_or("localhost");
    format!("{proto}://{raw_host}")
}

/// Decode REST query parameters once. Numeric filters must fit their Edge
/// types before the domain may apply defaults to absent parameters.
#[derive(Default)]
struct AgentQuery {
    text: BTreeMap<String, String>,
    limit: Option<i32>,
    offset: Option<i32>,
    calendar_id: Option<i64>,
    mailbox_id: Option<i64>,
    version_id: Option<i64>,
    before_seq: Option<i64>,
    around_seq: Option<i64>,
}

impl AgentQuery {
    fn read(req: &Request<Body>) -> Result<Self, &'static str> {
        let Some(raw) = req.uri().query() else {
            return Ok(Self::default());
        };
        if req.uri().path() == "/mcp" || !matches!(*req.method(), Method::GET | Method::HEAD) {
            return Ok(Self::default());
        }
        let mut text = setjoin_identity::issuance::form(raw.as_bytes())?;
        fn number<T: std::str::FromStr>(
            text: &mut BTreeMap<String, String>,
            name: &str,
        ) -> Result<Option<T>, &'static str> {
            text.remove(name)
                .map(|v| v.parse().map_err(|_| "invalid integer"))
                .transpose()
        }
        Ok(Self {
            limit: number(&mut text, "limit")?,
            offset: number(&mut text, "offset")?,
            calendar_id: number(&mut text, "calendarId")?,
            mailbox_id: number(&mut text, "mailboxId")?,
            version_id: number(&mut text, "versionId")?,
            before_seq: number(&mut text, "beforeSeq")?,
            around_seq: number(&mut text, "aroundSeq")?,
            text,
        })
    }
}

fn extract_bearer_token(headers: &hyper::HeaderMap) -> Option<&str> {
    let mut auth = headers.get_all(AUTHORIZATION).iter();
    match (auth.next(), auth.next()) {
        (Some(v), None) => v.to_str().ok()?.strip_prefix("Bearer ").map(str::trim),
        _ => None,
    }
}

enum AgentBodyError {
    Unreadable,
    InvalidJson,
}

async fn read_agent_json<T: serde::de::DeserializeOwned>(
    req: &mut Request<Body>,
) -> Result<T, AgentBodyError> {
    let body_bytes = input::read_body(req, MAX_BODY_BYTES)
        .await
        .map_err(|_| AgentBodyError::Unreadable)?;
    let value: Value = input::parse_json(&body_bytes).map_err(|_| AgentBodyError::InvalidJson)?;
    // Generated address and attendee structs also accept positional arrays.
    // Require named rows while keeping optional lists nullable.
    for key in ["to", "cc", "bcc", "attendees"] {
        if value
            .get(key)
            .and_then(Value::as_array)
            .is_some_and(|rows| rows.iter().any(|row| !row.is_object()))
        {
            return Err(AgentBodyError::InvalidJson);
        }
    }
    serde_json::from_value::<input::Object<T>>(value)
        .map(|object| object.0)
        .map_err(|_| AgentBodyError::InvalidJson)
}

fn full_body(bytes: Vec<u8>) -> Body {
    Full::new(bytes::Bytes::from(bytes))
        .map_err(|never| match never {})
        .boxed()
}

fn raw_json_response(status: u16, json_body: String, proto: &'static str) -> Response<Body> {
    let mut res = Response::new(full_body(json_body.into_bytes()));
    *res.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    res.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    res.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    setjoin_http_wire::response::security_headers(res.headers_mut(), proto);
    res
}

fn oauth_error_response(err: OAuthError, proto: &'static str) -> Response<Body> {
    let err = if err.status >= 500 && err != OAuthError::unknown_outcome() {
        OAuthError::server_error(setjoin_agent::SERVICE_UNAVAILABLE_DETAIL)
    } else {
        err
    };
    let (status, body) = err.into_json();
    raw_json_response(status, body, proto)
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
    setjoin_http_wire::response::security_headers(res.headers_mut(), proto);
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
    setjoin_http_wire::response::security_headers(res.headers_mut(), proto);
    res
}

#[derive(Clone, Copy)]
struct AgentProblems<'a> {
    instance: &'a str,
    scheme: &'static str,
    request_id: &'a str,
}

#[derive(serde::Serialize)]
struct StepUpProblem {
    #[serde(flatten)]
    problem: Problem,
    required_factors: Value,
}

pub(crate) fn rest_error(
    err: AgentError,
    instance: &str,
    c: &RequestContext,
    id: &str,
) -> Response<Body> {
    AgentProblems {
        instance,
        scheme: c.identity.proto,
        request_id: id,
    }
    .agent_error(err)
}

impl AgentProblems<'_> {
    fn body_error(self, err: AgentBodyError) -> Response<Body> {
        match err {
            AgentBodyError::Unreadable => self.error(
                400,
                "invalid_request",
                "Request body too large or unreadable",
            ),
            AgentBodyError::InvalidJson => self.error(400, "invalid_json", "Invalid JSON payload"),
        }
    }

    fn invalid_query(self) -> Response<Body> {
        self.error(400, "invalid_arguments", "Invalid query parameters")
    }

    fn error(self, status: u16, code: &str, detail: &str) -> Response<Body> {
        let problem = Problem::new(status, detail)
            .kind(code)
            .code(code)
            .instance(self.instance);
        response::render_problem(&problem, None, self.scheme, self.request_id)
    }

    fn agent_error(self, err: AgentError) -> Response<Body> {
        match err {
            AgentError::FeatureDisabled => {
                self.error(403, "agent_access_disabled", "Agent access is disabled")
            }
            AgentError::StepUpRequired {
                reason,
                required_factors,
            } => {
                let step_up = StepUpProblem {
                    problem: Problem::new(403, &reason)
                        .kind("reauth_required")
                        .title("Fresh interactive step-up verification required")
                        .instance(self.instance),
                    required_factors,
                };
                let Ok(body) = serde_json::to_string(&step_up) else {
                    return self.error(500, "internal_error", "Cannot encode step-up challenge");
                };
                response::problem_response(
                    body,
                    step_up.problem.status(),
                    None,
                    self.scheme,
                    self.request_id,
                )
            }
            AgentError::InvalidArgument(msg) => self.error(400, "invalid_arguments", &msg),
            AgentError::Forbidden(msg) => self.error(403, "forbidden", &msg),
            AgentError::NotFound(msg) => self.error(404, "not_found", &msg),
            AgentError::Conflict(msg) => self.error(409, "conflict", &msg),
            AgentError::UnknownExecution(operation) => response::unknown_effect(
                &setjoin_pg::operation_hex(operation),
                self.scheme,
                self.request_id,
            ),
            AgentError::UnknownOutcome(_) => {
                response::unknown_outcome(self.scheme, self.request_id)
            }
            AgentError::Unavailable(_) => self.error(
                503,
                "unavailable",
                setjoin_agent::SERVICE_UNAVAILABLE_DETAIL,
            ),
        }
    }

    fn gate_denial(self, denial: GateDenial, origin: &str, missing_token: bool) -> Response<Body> {
        let resource_meta = format!("{origin}/.well-known/oauth-protected-resource/mcp");
        match denial {
            GateDenial::CsrfOrOriginRejected => self.error(
                403,
                "origin_rejected",
                "Origin or Sec-Fetch-Site validation failed",
            ),
            GateDenial::AgentAccessDisabled => {
                self.error(403, "agent_access_disabled", "Agent access is disabled")
            }
            GateDenial::EdgeRateLimited | GateDenial::ThreatRateLimited => {
                self.error(429, "rate_limited", "Rate limit exceeded")
            }
            GateDenial::GuestRefused | GateDenial::GuestInactive | GateDenial::GuestNotFound => {
                self.error(
                    403,
                    "guest_refused",
                    "Guest accounts cannot access agent endpoints",
                )
            }
            GateDenial::EntitlementDenied(app) => {
                let mut res = self.error(
                    403,
                    "entitlement_denied",
                    &format!("Missing entitlement or scope: {app}"),
                );
                let hdr = format!(
                    "Bearer error=\"insufficient_scope\", resource_metadata=\"{resource_meta}\""
                );
                if let Ok(v) = HeaderValue::from_str(&hdr) {
                    res.headers_mut().insert(WWW_AUTHENTICATE, v);
                }
                res
            }
            GateDenial::PolicyBlocked { reason, .. } => self.error(403, "policy_blocked", &reason),
            GateDenial::InvalidCredential | GateDenial::SessionRevoked => {
                let mut res = self.error(401, "unauthorized", "Invalid or revoked agent token");
                let hdr = if missing_token {
                    format!("Bearer resource_metadata=\"{resource_meta}\"")
                } else {
                    format!("Bearer error=\"invalid_token\", resource_metadata=\"{resource_meta}\"")
                };
                if let Ok(v) = HeaderValue::from_str(&hdr) {
                    res.headers_mut().insert(WWW_AUTHENTICATE, v);
                }
                res
            }
            GateDenial::Unavailable(_) => self.error(
                503,
                "unavailable",
                setjoin_agent::SERVICE_UNAVAILABLE_DETAIL,
            ),
            other => self.error(403, "forbidden", &format!("{other}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn uncertain_ordinary_agent_commit_only_exposes_request_id() {
        let operation = setjoin_contracts::ids::OperationId([0xab; 16]);
        let response = AgentProblems {
            instance: "/api/v1/agent/grants",
            scheme: "https",
            request_id: "create-grant",
        }
        .agent_error(AgentError::UnknownOutcome(operation));
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()["x-request-id"], "create-grant");
        assert!(!response.headers().contains_key("x-operation-id"));
        assert_eq!(response.headers()[CONTENT_TYPE], "application/problem+json");
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let problem: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(problem["status"], 503);
        assert_eq!(problem["detail"], "operation outcome unknown");
    }

    #[tokio::test]
    async fn unknown_token_exchange_preserves_oauth_error_without_operation_header() {
        let response = oauth_error_response(OAuthError::unknown_outcome(), "https");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(!response.headers().contains_key("x-operation-id"));
        assert_eq!(response.headers()[CONTENT_TYPE], "application/json");
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let error: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            error,
            json!({"error":"server_error","error_description":"operation outcome unknown"})
        );
    }

    #[tokio::test]
    async fn agent_body_limit_distinguishes_malformed_and_oversized_requests() {
        let problems = AgentProblems {
            instance: "/api/v1/agent/grants",
            scheme: "https",
            request_id: "body-limit",
        };
        for (size, code, detail) in [
            (1 << 20, "invalid_json", "Invalid JSON payload"),
            (
                (1 << 20) + 1,
                "invalid_request",
                "Request body too large or unreadable",
            ),
        ] {
            let mut req = Request::post(problems.instance)
                .body(full_body(vec![b' '; size]))
                .unwrap();
            let error = read_agent_json::<Value>(&mut req).await.unwrap_err();
            let response = problems.body_error(error);
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert_eq!(response.headers()[CONTENT_TYPE], "application/problem+json");
            assert_eq!(response.headers()["x-request-id"], "body-limit");
            assert!(!response.headers().contains_key("x-operation-id"));
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let problem: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(problem["code"], code);
            assert_eq!(problem["detail"], detail);
            assert_eq!(problem["instance"], problems.instance);
        }
    }

    #[tokio::test]
    async fn non_oauth_errors_emit_rfc7807_problem_json() {
        let problems = AgentProblems {
            instance: "/api/v1/agent/confirm/abc",
            scheme: "https",
            request_id: "conflict",
        };
        let resp = problems.error(409, "conflict", "already decided");
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        assert_eq!(
            resp.headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/problem+json")
        );
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["type"], "conflict");
        assert_eq!(v["title"], "Conflict");
        assert_eq!(v["status"], 409);
        assert_eq!(v["detail"], "already decided");
        assert_eq!(v["instance"], "/api/v1/agent/confirm/abc");

        let step_up = AgentProblems {
            instance: "/api/v1/agent/grants",
            ..problems
        }
        .agent_error(AgentError::StepUpRequired {
            reason: "step_up_required".into(),
            required_factors: json!(["password"]),
        });
        assert_eq!(step_up.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            step_up
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/problem+json")
        );
        let bytes = step_up.into_body().collect().await.unwrap().to_bytes();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["type"], "reauth_required");
        assert_eq!(
            v["title"],
            "Fresh interactive step-up verification required"
        );
        assert_eq!(v["status"], 403);
        assert_eq!(v["detail"], "step_up_required");
        assert_eq!(v["instance"], "/api/v1/agent/grants");
        assert_eq!(v["required_factors"], json!(["password"]));
    }

    #[tokio::test]
    async fn agent_route_traits_and_confirm_denials_cover_handlers() {
        use crate::Intercept;
        struct NoKeys;
        impl KeySource for NoKeys {
            async fn key(&self, _kid: &str) -> Option<setjoin_authz::token::VerifyingKey> {
                None
            }
        }
        let exec = AppPool::from_dsn("postgres://u:p@127.0.0.1:1/db?connect_timeout=1", 1).unwrap();
        let worker =
            WorkerPool::from_dsn("postgres://u:p@127.0.0.1:1/db?connect_timeout=1", 1).unwrap();
        let tx_factory = setjoin_authz::principals::TxFactory::without_listener(exec.clone(), None);
        let keys = Arc::new(NoKeys);
        let policy_gate = Arc::new(PolicyGate::from_tx_factory(
            tx_factory.clone(),
            keys.clone(),
            "https://iss.test",
        ));
        let route = AgentRoute {
            exec,
            worker,
            tx_factory,
            keys,
            issuer: "https://iss.test".into(),
            production: false,
            policy_gate,
            auth_authority: None,
            drive_store: None,
        };

        let empty_body = || {
            http_body_util::Empty::<bytes::Bytes>::new()
                .map_err(|n| match n {})
                .boxed()
        };
        let req_mcp = Request::post("/mcp").body(empty_body()).unwrap();
        assert!(route.owns_policy_gate(&req_mcp));
        assert!(route.skips_outer_guest_belt(&req_mcp));
        assert!(!route.requires_session(&req_mcp));
        assert!(route.matches(&req_mcp));

        let ctx = RequestContext {
            identity: setjoin_http_adapters::ClientIdentity {
                client_ip: "127.0.0.1".parse().unwrap(),
                proto: "https",
            },
        };
        // /api/v1/agent/confirm/act-1 without GateAdmission fails closed with 401
        let req_confirm = Request::post("/api/v1/agent/confirm/act-1")
            .header("x-request-id", "agent-confirm-denied")
            .body(empty_body())
            .unwrap();
        let resp = route.handle(req_confirm, ctx.clone()).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(resp.headers()["x-request-id"], "agent-confirm-denied");
        assert_eq!(resp.headers()[CONTENT_TYPE], "application/problem+json");
        assert_eq!(resp.headers()[CACHE_CONTROL], "no-store");
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let problem: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(problem["code"], "unauthorized");
        assert_eq!(problem["status"], 401);
        assert_eq!(problem["instance"], "/api/v1/agent/confirm/act-1");

        // /mcp without live DB fails closed via handle_agent_surface (503/403)
        let resp_mcp = route.handle(req_mcp, ctx).await;
        assert!(resp_mcp.status().as_u16() >= 400);
        assert!(!resp_mcp.headers()["x-request-id"].is_empty());
    }

    #[tokio::test]
    async fn oauth_discovery_register_token_and_surface_routes_fail_closed_or_reply() {
        use crate::Intercept;
        struct NoKeys;
        impl KeySource for NoKeys {
            async fn key(&self, _kid: &str) -> Option<setjoin_authz::token::VerifyingKey> {
                None
            }
        }
        let exec = AppPool::from_dsn("postgres://u:p@127.0.0.1:1/db?connect_timeout=1", 1).unwrap();
        let worker =
            WorkerPool::from_dsn("postgres://u:p@127.0.0.1:1/db?connect_timeout=1", 1).unwrap();
        let tx_factory = setjoin_authz::principals::TxFactory::without_listener(exec.clone(), None);
        let keys = Arc::new(NoKeys);
        let policy_gate = Arc::new(PolicyGate::from_tx_factory(
            tx_factory.clone(),
            keys.clone(),
            "https://iss.test",
        ));
        let route = AgentRoute {
            exec,
            worker,
            tx_factory,
            keys,
            issuer: "https://iss.test".into(),
            production: false,
            policy_gate,
            auth_authority: None,
            drive_store: None,
        };
        let empty_body = || {
            http_body_util::Empty::<bytes::Bytes>::new()
                .map_err(|n| match n {})
                .boxed()
        };
        let ctx = RequestContext {
            identity: setjoin_http_adapters::ClientIdentity {
                client_ip: "127.0.0.1".parse().unwrap(),
                proto: "https",
            },
        };
        let req_conf = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/agent/confirm/act-1")
            .header(hyper::header::HOST, "mail.test")
            .body(empty_body())
            .unwrap();
        let conf_resp = route.handle(req_conf, ctx.clone()).await;
        assert_eq!(conf_resp.status(), StatusCode::UNAUTHORIZED);
        for (method, path, expected_status) in [
            (
                Method::GET,
                "/.well-known/oauth-protected-resource",
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                Method::GET,
                "/.well-known/oauth-protected-resource/mcp",
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                Method::GET,
                "/.well-known/oauth-authorization-server/api/v1/agent/oauth",
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                Method::POST,
                "/api/v1/agent/oauth/register",
                StatusCode::FORBIDDEN,
            ),
            (
                Method::POST,
                "/api/v1/agent/oauth/token",
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
            (
                Method::GET,
                "/api/v1/agent/oauth/authorize?response_type=token",
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::GET,
                "/api/v1/agent/oauth/authorize?response_type=code&code_challenge_method=plain",
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::POST,
                "/api/v1/agent/mail/search",
                StatusCode::SERVICE_UNAVAILABLE,
            ),
        ] {
            let req = Request::builder()
                .method(method.clone())
                .uri(path)
                .header(hyper::header::HOST, "mail.test")
                .body(empty_body())
                .unwrap();
            let resp = route.handle(req, ctx.clone()).await;
            assert_eq!(resp.status(), expected_status, "{method} {path}");
            if expected_status.is_server_error() {
                let body = resp.into_body().collect().await.unwrap().to_bytes();
                let error: Value = serde_json::from_slice(&body).unwrap();
                if path == "/api/v1/agent/oauth/token" {
                    assert_eq!(error["error"], "server_error");
                    assert_eq!(error["error_description"], "Agent service unavailable");
                } else {
                    assert_eq!(error["code"], "unavailable");
                    assert_eq!(error["detail"], "Agent service unavailable");
                }
            }
        }
    }
}
