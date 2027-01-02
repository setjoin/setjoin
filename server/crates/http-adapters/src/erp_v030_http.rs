//! Unmounted V030 JSON handler. The host selects a contract and supplies fresh
//! session evidence, a verified PG principal and the effective rollout gate.
//! Bootstrap confirms only the tenant. All other calls require an active
//! company and both context headers.
#![forbid(unsafe_code)]

use crate::{
    erp_company_context_adapter::{
        AuthenticatedSession, Denial, ErpCompanyContextAdapter, LiveSession,
    },
    problem::Problem,
    Body, RequestContext,
};
use hyper::{header, HeaderMap, Method, Request, Response, StatusCode};
use setjoin_contracts::{
    authority::AuthorityKey,
    command::CommandEnvelope,
    erp_contracts::CompanyTxScope,
    ids::{ActorId, Digest, Generation, OperationId, TenantId},
};
use setjoin_edge_contract::erp_api_contract::{
    CompanyCreateRequest, CompanyGrantMembershipRequest, CompanyRevokeMembershipRequest,
    CompanyTxEnterRequest, CurrentCompanyRolesRequest, GroupConsolidationAssertReadonlyRequest, Id,
    ReducerContract, ReducerRequest,
};
use setjoin_http_wire::{
    input::{read_bounded_json, JsonBodyError, Object},
    response::{json_response, random_operation, render_problem},
};
use setjoin_pg::{
    accepted_contract, erp_v030_company_tx as pg, AppPool, CommandOutcome, Rejection,
    StatementFailure, VerifiedAdmin, VerifiedUser,
};
use sha2::{Digest as _, Sha256};
use std::time::Instant;

const MAX_BODY: usize = 64 * 1024;

#[derive(Clone, Copy)]
pub struct TenantSession {
    pub tenant_id: TenantId,
    pub actor: ActorId,
    pub generation: Generation,
    pub guest: bool,
    pub issued_at_utc_ms: i64,
    pub expires_at_utc_ms: i64,
}

/// Fresh tenant evidence resolved by the host independently of request headers.
#[derive(Clone, Copy)]
pub struct LiveTenantSession {
    pub tenant_id: TenantId,
    pub actor: ActorId,
    pub generation: Generation,
    pub revoked: bool,
}

#[derive(Clone, Copy)]
pub enum Session {
    Bootstrap {
        authenticated: Option<TenantSession>,
        live: Option<LiveTenantSession>,
        now_utc_ms: i64,
    },
    Company {
        authenticated: Option<AuthenticatedSession>,
        live: Option<LiveSession>,
        now_utc_ms: i64,
    },
}

#[derive(Debug, PartialEq, Eq)]
enum Scope {
    Tenant(TenantId),
    Company(CompanyTxScope),
}

/// The selected role comes from the host. A membership DTO's roleKey is
/// always the target's role, never the actor's.
pub enum Principal<'a> {
    Bootstrap(&'a VerifiedAdmin),
    Company {
        user: &'a VerifiedUser,
        selected_role: &'a str,
    },
}

pub struct Execution<'a> {
    pub pool: &'a AppPool,
    pub principal: Principal<'a>,
    pub deadline: Instant,
}

#[derive(Debug, PartialEq, Eq)]
enum Call {
    CurrentRoles,
    Enter,
    Create(CompanyCreateRequest),
    Grant(CompanyGrantMembershipRequest),
    Revoke(CompanyRevokeMembershipRequest),
    AssertReadonly,
}

#[derive(Debug, PartialEq, Eq)]
enum Failure {
    Admission(Denial),
    Method,
    Invalid,
    MediaType,
    TooLarge,
    Unavailable,
    Unknown,
    Internal,
}

impl Failure {
    fn problem(&self) -> Problem {
        match self {
            Self::Admission(denial) => denial.problem(),
            Self::Method => Problem::new(405, "method not allowed"),
            Self::Invalid => Problem::new(400, "invalid request"),
            Self::MediaType => Problem::new(415, "expected JSON"),
            Self::TooLarge => Problem::new(413, "request too large"),
            Self::Unavailable => Problem::new(503, "service unavailable"),
            Self::Unknown => Problem::new(503, "commit outcome unknown").retryable(false),
            Self::Internal => Problem::new(500, "request failed"),
        }
    }
}

impl From<StatementFailure> for Failure {
    fn from(error: StatementFailure) -> Self {
        match error.sqlstate.as_deref() {
            Some("42501") => Self::Admission(Denial::Forbidden),
            Some("22021" | "23514") => Self::Invalid,
            _ => Self::Internal,
        }
    }
}

fn committed<T>(outcome: CommandOutcome<T, StatementFailure>) -> Result<T, Failure> {
    match outcome {
        CommandOutcome::Committed(value) => Ok(value),
        CommandOutcome::RolledBack(Rejection::Statement(e) | Rejection::Body(e)) => Err(e.into()),
        CommandOutcome::RolledBack(Rejection::Unavailable) => Err(Failure::Unavailable),
        CommandOutcome::RolledBack(Rejection::Authority(_) | Rejection::CommitRefused(_)) => {
            Err(Failure::Internal)
        }
        CommandOutcome::Unknown { .. } => Err(Failure::Unknown),
    }
}

fn admit_tenant(
    headers: &HeaderMap,
    authenticated: Option<TenantSession>,
    live: Option<LiveTenantSession>,
    now_utc_ms: i64,
    authority: AuthorityKey,
) -> Result<TenantId, Denial> {
    let session = authenticated.ok_or(Denial::InvalidSession)?;
    let live = live.ok_or(Denial::InvalidSession)?;
    if live.revoked
        || session.guest
        || session.issued_at_utc_ms < 0
        || !(session.issued_at_utc_ms..session.expires_at_utc_ms).contains(&now_utc_ms)
        || session.generation == Generation(0)
        || session.generation != live.generation
        || authority.generation != live.generation
        || session.actor != live.actor
        || authority.actor != live.actor
    {
        return Err(Denial::InvalidSession);
    }
    if session.tenant_id != live.tenant_id {
        return Err(Denial::Forbidden);
    }

    let mut tenants = headers.get_all("x-tenant-id").iter();
    let value = tenants.next().ok_or(Denial::InvalidHeaders)?;
    if tenants.next().is_some()
        || value.len() > 19
        || !matches!(value.as_bytes(), [b'1'..=b'9', ..])
    {
        return Err(Denial::InvalidHeaders);
    }
    let tenant = value
        .to_str()
        .ok()
        .and_then(|value| value.parse::<i64>().ok())
        .ok_or(Denial::InvalidHeaders)?;
    if tenant != live.tenant_id.get() {
        return Err(Denial::Forbidden);
    }
    Ok(live.tenant_id)
}

fn validate_request(request: &Request<Body>) -> Result<(), Failure> {
    if request.method() != Method::POST {
        return Err(Failure::Method);
    }
    if request.uri().query().is_some() {
        return Err(Failure::Invalid);
    }
    let headers = request.headers();
    let mut types = headers.get_all(header::CONTENT_TYPE).iter();
    let mut parts = types
        .next()
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .split(';')
        .map(str::trim_ascii);
    if headers.contains_key(header::CONTENT_ENCODING)
        || types.next().is_some()
        || !parts
            .next()
            .is_some_and(|v| v.eq_ignore_ascii_case("application/json"))
        || parts.next().is_some_and(|v| {
            !v.eq_ignore_ascii_case("charset=utf-8") && !v.eq_ignore_ascii_case("charset=\"utf-8\"")
        })
        || parts.next().is_some()
    {
        return Err(Failure::MediaType);
    }
    if headers.contains_key(header::CONTENT_LENGTH)
        && headers.contains_key(header::TRANSFER_ENCODING)
    {
        return Err(Failure::Invalid);
    }
    Ok(())
}

async fn decode<R: ReducerRequest>(request: &mut Request<Body>) -> Result<R, Failure> {
    validate_request(request)?;
    read_bounded_json::<Object<R>>(request, MAX_BODY)
        .await
        .map(|object| object.0)
        .map_err(|error| match error {
            JsonBodyError::TooLarge => Failure::TooLarge,
            JsonBodyError::Invalid | JsonBodyError::Trailing => Failure::Invalid,
        })
}

async fn prepare(
    gate: &ErpCompanyContextAdapter,
    request: &mut Request<Body>,
    contract: ReducerContract,
    session: Session,
    authority: AuthorityKey,
) -> Result<(Scope, Call), Failure> {
    if !gate.erp_enabled {
        return Err(Failure::Admission(Denial::Disabled));
    }
    if contract == CompanyCreateRequest::CONTRACT {
        let Session::Bootstrap {
            authenticated,
            live,
            now_utc_ms,
        } = session
        else {
            return Err(Failure::Admission(Denial::Forbidden));
        };
        let tenant = admit_tenant(
            request.headers(),
            authenticated,
            live,
            now_utc_ms,
            authority,
        )
        .map_err(Failure::Admission)?;
        let dto = decode::<CompanyCreateRequest>(request).await?;
        if dto.tenant_id != tenant.get() || dto.admin_user_id == authority.actor.get() {
            return Err(Failure::Admission(Denial::Forbidden));
        }
        return Ok((Scope::Tenant(tenant), Call::Create(dto)));
    }

    let Session::Company {
        authenticated,
        live,
        now_utc_ms,
    } = session
    else {
        return Err(Failure::Admission(Denial::Forbidden));
    };
    let scope = gate
        .admit(request.headers(), authenticated, live, now_utc_ms)
        .map_err(Failure::Admission)?;
    if authority.actor != scope.actor
        || live.map(|live| live.generation) != Some(authority.generation)
    {
        return Err(Failure::Admission(Denial::InvalidSession));
    }
    let check = |tenant: i64, company: Option<i64>| {
        if tenant != scope.tenant_id.get() || company.is_some_and(|id| id != scope.company_id.get())
        {
            return Err(Failure::Admission(Denial::Forbidden));
        }
        Ok(())
    };
    let other_user = |target: i64| {
        if target == scope.actor.get() {
            return Err(Failure::Admission(Denial::Forbidden));
        }
        Ok(())
    };
    let call = match contract {
        CurrentCompanyRolesRequest::CONTRACT => {
            decode::<CurrentCompanyRolesRequest>(request).await?;
            Call::CurrentRoles
        }
        CompanyTxEnterRequest::CONTRACT => {
            let dto = decode::<CompanyTxEnterRequest>(request).await?;
            check(dto.tenant_id, Some(dto.company_id))?;
            Call::Enter
        }
        CompanyGrantMembershipRequest::CONTRACT => {
            let dto = decode::<CompanyGrantMembershipRequest>(request).await?;
            check(dto.tenant_id, Some(dto.company_id))?;
            other_user(dto.user_id)?;
            Call::Grant(dto)
        }
        CompanyRevokeMembershipRequest::CONTRACT => {
            let dto = decode::<CompanyRevokeMembershipRequest>(request).await?;
            check(dto.tenant_id, Some(dto.company_id))?;
            other_user(dto.user_id)?;
            Call::Revoke(dto)
        }
        GroupConsolidationAssertReadonlyRequest::CONTRACT => {
            let dto = decode::<GroupConsolidationAssertReadonlyRequest>(request).await?;
            check(dto.tenant_id, None)?;
            Call::AssertReadonly
        }
        _ => return Err(Failure::Admission(Denial::Disabled)),
    };
    Ok((Scope::Company(scope), call))
}

fn envelope<R: ReducerRequest, C>(
    authority: AuthorityKey,
    dto: &R,
    command: C,
) -> Result<CommandEnvelope<C>, Failure> {
    // Grant and revoke have identical JSON shapes but different effects.
    let mut hash = Sha256::new();
    hash.update(R::CONTRACT.reducer.as_bytes());
    hash.update([0]);
    hash.update(serde_json::to_vec(dto).map_err(|_| Failure::Internal)?);
    Ok(CommandEnvelope {
        operation: OperationId(random_operation().ok_or(Failure::Internal)?),
        authority,
        binding: accepted_contract(),
        payload_digest: Digest(hash.finalize().into()),
        command,
    })
}

fn encode<R: ReducerRequest>(value: R::Response) -> Result<String, Failure> {
    serde_json::to_string(&value).map_err(|_| Failure::Internal)
}

fn read_result<R: ReducerRequest>(
    value: R::Response,
    completion: Result<(), StatementFailure>,
) -> Result<String, Failure> {
    completion?;
    encode::<R>(value)
}

fn bootstrap(tenant_id: i64, dto: &CompanyCreateRequest) -> pg::CreateCompany<'_> {
    pg::CreateCompany {
        tenant_id,
        code: &dto.code,
        name: &dto.name,
        currency_code: &dto.currency_code,
        admin_user_id: dto.admin_user_id,
        jurisdiction_code: &dto.jurisdiction_code,
    }
}

impl Execution<'_> {
    async fn execute(self, scope: Scope, call: Call) -> Result<String, Failure> {
        let pool = self.pool;
        let deadline = self.deadline;
        let scope = match scope {
            Scope::Tenant(tenant) => {
                let (Principal::Bootstrap(admin), Call::Create(dto)) = (self.principal, call)
                else {
                    return Err(Failure::Admission(Denial::Forbidden));
                };
                let env = envelope(admin.authority(), &dto, bootstrap(tenant.get(), &dto))?;
                let id = committed(pg::erp_company_create(pool, admin, &env, deadline).await)?;
                return encode::<CompanyCreateRequest>(Id(id));
            }
            Scope::Company(scope) => scope,
        };
        let tenant = scope.tenant_id.get();
        let company = scope.company_id.get();
        match (self.principal, call) {
            (
                Principal::Company {
                    user,
                    selected_role,
                },
                op @ (Call::CurrentRoles | Call::Enter),
            ) => {
                let mut tx = pool.begin_user_read(user).await?;
                // Entry compares its result with erp_current_company_roles()
                // in this same transaction. A failed observation is a denial.
                let roles =
                    pg::erp_company_tx_enter(&mut tx, tenant, company, selected_role).await?;
                let completion = tx.finish().await;
                if op == Call::CurrentRoles {
                    read_result::<CurrentCompanyRolesRequest>(Some(roles), completion)
                } else {
                    read_result::<CompanyTxEnterRequest>(roles, completion)
                }
            }
            (
                Principal::Company {
                    user,
                    selected_role: "group_consolidation_readonly",
                },
                Call::AssertReadonly,
            ) => {
                let mut tx = pool.begin_user_read(user).await?;
                pg::erp_group_consolidation_assert_readonly(&mut tx, tenant, company).await?;
                read_result::<GroupConsolidationAssertReadonlyRequest>((), tx.finish().await)
            }
            (
                Principal::Company {
                    user,
                    selected_role: "company_admin",
                },
                Call::Grant(dto),
            ) => {
                let env = envelope(user.authority(), &dto, ())?;
                let outcome = pool
                    .run_user_write(&env, user, deadline, async |tx| {
                        pg::erp_company_grant_membership(
                            tx,
                            tenant,
                            company,
                            dto.user_id,
                            &dto.role_key,
                        )
                        .await
                    })
                    .await;
                committed(outcome)?;
                encode::<CompanyGrantMembershipRequest>(())
            }
            (
                Principal::Company {
                    user,
                    selected_role: "company_admin",
                },
                Call::Revoke(dto),
            ) => {
                let env = envelope(user.authority(), &dto, ())?;
                let outcome = pool
                    .run_user_write(&env, user, deadline, async |tx| {
                        pg::erp_company_revoke_membership(
                            tx,
                            tenant,
                            company,
                            dto.user_id,
                            &dto.role_key,
                        )
                        .await
                    })
                    .await;
                committed(outcome)?;
                encode::<CompanyRevokeMembershipRequest>(())
            }
            _ => Err(Failure::Admission(Denial::Forbidden)),
        }
    }
}

fn respond(
    result: Result<String, Failure>,
    ctx: &RequestContext,
    request_id: &str,
) -> Response<Body> {
    let scheme = ctx.identity.proto;
    match result {
        Ok(body) => json_response(body, StatusCode::OK, scheme, request_id),
        Err(error) => {
            let mut response = render_problem(&error.problem(), None, scheme, request_id);
            crate::erp_company_context_adapter::problem_headers(&mut response);
            response
        }
    }
}

/// Handle one host-selected reducer as a POST with a single JSON object up to
/// 64 KiB. No request field can select a principal, supply a generation or
/// enable the adapter.
pub async fn handle(
    gate: &ErpCompanyContextAdapter,
    mut request: Request<Body>,
    contract: ReducerContract,
    session: Session,
    execution: Execution<'_>,
    ctx: &RequestContext,
    request_id: &str,
) -> Response<Body> {
    let authority = match &execution.principal {
        Principal::Bootstrap(admin) => admin.authority(),
        Principal::Company { user, .. } => user.authority(),
    };
    let result = match prepare(gate, &mut request, contract, session, authority).await {
        Ok((scope, call)) => execution.execute(scope, call).await,
        Err(error) => Err(error),
    };
    respond(result, ctx, request_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::response_projection::{assert_problem, context, failure, REQUEST_ID};
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::{body::Body as _, header::HeaderValue};
    use serde_json::json;
    use setjoin_contracts::authority::ResourceScope;
    use setjoin_edge_contract::{
        erp_api_contract::ERP_API_CONTRACTS,
        erp_sidecar_gate::{CompanyScope, ErpSession},
    };

    const ON: ErpCompanyContextAdapter = ErpCompanyContextAdapter { erp_enabled: true };
    const ENTER: &str = r#"{"tenantId":"11","companyId":"22"}"#;
    const CREATE: &str =
        r#"{"tenantId":"11","code":"A","name":"Alpha","currencyCode":"CNY","adminUserId":"44"}"#;
    const MEMBER: &str = r#"{"tenantId":"11","companyId":"22","userId":"44","roleKey":"viewer"}"#;
    const GROUP: &str = r#"{"tenantId":"11"}"#;

    fn scope() -> CompanyTxScope {
        CompanyTxScope::new(11, 22, 33).unwrap()
    }

    fn authority() -> AuthorityKey {
        let actor = ActorId::new(33).unwrap();
        AuthorityKey {
            actor,
            scope: ResourceScope::User(actor),
            generation: Generation(7),
        }
    }

    fn session() -> Session {
        Session::Company {
            authenticated: Some(AuthenticatedSession {
                session: ErpSession {
                    scope: CompanyScope {
                        tenant_id: 11,
                        company_id: 22,
                        subject_id: 33,
                    },
                    guest: false,
                    issued_at_utc_ms: 100,
                    expires_at_utc_ms: 200,
                },
                generation: Generation(7),
            }),
            live: Some(LiveSession {
                scope: scope(),
                generation: Generation(7),
                revoked: false,
            }),
            now_utc_ms: 100,
        }
    }

    fn tenant_session() -> Session {
        let tenant_id = TenantId::new(11).unwrap();
        let AuthorityKey {
            actor, generation, ..
        } = authority();
        Session::Bootstrap {
            authenticated: Some(TenantSession {
                tenant_id,
                actor,
                generation,
                guest: false,
                issued_at_utc_ms: 100,
                expires_at_utc_ms: 200,
            }),
            live: Some(LiveTenantSession {
                tenant_id,
                actor,
                generation,
                revoked: false,
            }),
            now_utc_ms: 100,
        }
    }

    fn request(body: impl Into<Bytes>) -> Request<Body> {
        let body = Full::new(body.into())
            .map_err(|never| match never {})
            .boxed();
        Request::post("/")
            .header("X-Tenant-Id", "11")
            .header("X-Company-Id", "22")
            .header(header::CONTENT_TYPE, "application/json")
            .body(body)
            .unwrap()
    }

    async fn parse(contract: ReducerContract, body: impl Into<Bytes>) -> Result<Call, Failure> {
        let mut req = request(body);
        let (evidence, expected) = if contract == CompanyCreateRequest::CONTRACT {
            req.headers_mut().remove("x-company-id");
            (tenant_session(), Scope::Tenant(TenantId::new(11).unwrap()))
        } else {
            (session(), Scope::Company(scope()))
        };
        let (bound, call) = prepare(&ON, &mut req, contract, evidence, authority()).await?;
        assert_eq!(bound, expected);
        Ok(call)
    }

    #[tokio::test]
    async fn disabled_precedes_session_headers_method_and_body_for_every_contract() {
        let off = ErpCompanyContextAdapter::default();
        let mut req = request("malformed");
        *req.method_mut() = Method::GET;
        req.headers_mut().clear();
        let missing = Session::Company {
            authenticated: None,
            live: None,
            now_utc_ms: 0,
        };
        for &contract in ERP_API_CONTRACTS {
            assert_eq!(
                prepare(&off, &mut req, contract, missing, authority()).await,
                Err(Failure::Admission(Denial::Disabled))
            );
        }
        assert!(!req.body().is_end_stream());
    }

    #[tokio::test]
    async fn invalid_session_challenges_before_decoding() {
        let mut req = request("malformed");
        let contract = CompanyTxEnterRequest::CONTRACT;
        let missing = Session::Company {
            authenticated: None,
            live: None,
            now_utc_ms: 100,
        };
        let error = prepare(&ON, &mut req, contract, missing, authority())
            .await
            .unwrap_err();
        let response = respond(Err(error), &context(), REQUEST_ID);
        assert_eq!(
            response.headers()[header::WWW_AUTHENTICATE],
            "Negotiate, Bearer realm=\"mailserver\""
        );
        assert_problem(response, 401, "unauthorized", "", None, json!({})).await;
        assert!(!req.body().is_end_stream());
    }

    #[tokio::test]
    async fn method_and_entity_errors_precede_decoding_after_admission() {
        let mut req = request("malformed");
        let contract = CompanyTxEnterRequest::CONTRACT;
        *req.method_mut() = Method::GET;
        let error = prepare(&ON, &mut req, contract, session(), authority())
            .await
            .unwrap_err();
        let response = respond(Err(error), &context(), REQUEST_ID);
        assert_eq!(response.headers()[header::ALLOW], "POST");
        assert_problem(response, 405, "method not allowed", "", None, json!({})).await;
        *req.method_mut() = Method::POST;
        req.headers_mut()
            .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        assert_eq!(
            prepare(&ON, &mut req, contract, session(), authority()).await,
            Err(Failure::MediaType)
        );
        req.headers_mut().remove(header::CONTENT_ENCODING);
        *req.uri_mut() = hyper::Uri::from_static("/?companyId=22");
        assert_eq!(
            prepare(&ON, &mut req, contract, session(), authority()).await,
            Err(Failure::Invalid)
        );
        assert!(!req.body().is_end_stream());
    }

    #[test]
    fn accepts_quoted_utf8_charset() {
        let mut req = request(ENTER);
        req.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=\"UTF-8\""),
        );
        assert_eq!(validate_request(&req), Ok(()));
    }

    #[tokio::test]
    async fn json_media_type_and_framing_are_checked_before_reading() {
        let contract = CompanyTxEnterRequest::CONTRACT;
        let mut req = request(ENTER);
        for types in [
            &[][..],
            &["text/plain"],
            &["application/json", "application/json"],
            &["application/json, application/json"],
            &["application/json; charset=utf-16"],
            &["application/json; charset=\"UTF-16\""],
            &["application/json; charset=\"UTF-8"],
            &["application/json; charset=utf-8; charset=utf-8"],
        ] {
            req.headers_mut().remove(header::CONTENT_TYPE);
            for &value in types {
                req.headers_mut()
                    .append(header::CONTENT_TYPE, HeaderValue::from_static(value));
            }
            let error = prepare(&ON, &mut req, contract, session(), authority())
                .await
                .unwrap_err();
            assert_problem(
                respond(Err(error), &context(), REQUEST_ID),
                415,
                "expected JSON",
                "",
                None,
                json!({}),
            )
            .await;
            assert!(!req.body().is_end_stream());
        }
        req.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("Application/JSON; Charset=UTF-8"),
        );
        req.headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from(ENTER.len()));
        req.headers_mut().insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        assert_eq!(
            prepare(&ON, &mut req, contract, session(), authority()).await,
            Err(Failure::Invalid)
        );
        assert!(!req.body().is_end_stream());
        req.headers_mut().remove(header::TRANSFER_ENCODING);
        assert_eq!(
            prepare(&ON, &mut req, contract, session(), authority()).await,
            Ok((Scope::Company(scope()), Call::Enter))
        );
    }

    #[tokio::test]
    async fn only_the_six_exact_v030_contracts_dispatch() {
        use Call::*;
        let mut count = 0;
        for &contract in ERP_API_CONTRACTS {
            if contract.migration != 30 {
                assert_eq!(
                    parse(contract, "{}").await,
                    Err(Failure::Admission(Denial::Disabled))
                );
                continue;
            }
            assert!(!contract.default_enabled);
            let (body, expected) = match contract.reducer {
                "erp_current_company_roles" => ("{}", CurrentRoles),
                "erp_company_tx_enter" => (ENTER, Enter),
                "erp_company_create" => (
                    CREATE,
                    Create(CompanyCreateRequest {
                        tenant_id: 11,
                        code: "A".into(),
                        name: "Alpha".into(),
                        currency_code: "CNY".into(),
                        admin_user_id: 44,
                        jurisdiction_code: "CN".into(),
                    }),
                ),
                "erp_company_grant_membership" => (
                    MEMBER,
                    Grant(CompanyGrantMembershipRequest {
                        tenant_id: 11,
                        company_id: 22,
                        user_id: 44,
                        role_key: "viewer".into(),
                    }),
                ),
                "erp_company_revoke_membership" => (
                    MEMBER,
                    Revoke(CompanyRevokeMembershipRequest {
                        tenant_id: 11,
                        company_id: 22,
                        user_id: 44,
                        role_key: "viewer".into(),
                    }),
                ),
                "erp_group_consolidation_assert_readonly" => (GROUP, AssertReadonly),
                name => panic!("unmapped V030 contract {name}"),
            };
            assert_eq!(parse(contract, body).await, Ok(expected));
            assert_eq!(
                parse(
                    ReducerContract {
                        default_enabled: true,
                        ..contract
                    },
                    body
                )
                .await,
                Err(Failure::Admission(Denial::Disabled))
            );
            count += 1;
        }
        assert_eq!(count, 6);
    }

    #[tokio::test]
    async fn stale_revoked_or_different_principals_cannot_reach_the_decoder() {
        let mut req = request("malformed");
        req.headers_mut()
            .insert("x-generation", HeaderValue::from_static("7"));
        req.headers_mut()
            .insert("x-actor-id", HeaderValue::from_static("33"));
        let Session::Bootstrap {
            authenticated: Some(auth),
            live: Some(live),
            now_utc_ms: now,
        } = tenant_session()
        else {
            panic!("expected tenant session");
        };
        let other = ActorId::new(34).unwrap();
        let invalid = Err(Failure::Admission(Denial::InvalidSession));
        let evidence = |authenticated, live, now_utc_ms| Session::Bootstrap {
            authenticated,
            live,
            now_utc_ms,
        };
        let current = |live| evidence(Some(auth), Some(live), now);
        let zero = Generation(0);
        let create = CompanyCreateRequest::CONTRACT;
        for session in [
            evidence(None, Some(live), now),
            evidence(Some(auth), None, now),
            evidence(Some(auth), Some(live), 99),
            evidence(Some(auth), Some(live), 200),
            current(LiveTenantSession {
                revoked: true,
                ..live
            }),
            current(LiveTenantSession {
                generation: Generation(8),
                ..live
            }),
            current(LiveTenantSession {
                actor: other,
                ..live
            }),
            evidence(
                Some(TenantSession {
                    guest: true,
                    ..auth
                }),
                Some(live),
                now,
            ),
            evidence(
                Some(TenantSession {
                    generation: zero,
                    ..auth
                }),
                Some(LiveTenantSession {
                    generation: zero,
                    ..live
                }),
                now,
            ),
        ] {
            assert_eq!(
                prepare(&ON, &mut req, create, session, authority()).await,
                invalid
            );
        }
        let wrong_tenant = current(LiveTenantSession {
            tenant_id: TenantId::new(12).unwrap(),
            ..live
        });
        assert_eq!(
            prepare(&ON, &mut req, create, wrong_tenant, authority()).await,
            Err(Failure::Admission(Denial::Forbidden))
        );
        for key in [
            AuthorityKey {
                actor: other,
                scope: ResourceScope::User(other),
                ..authority()
            },
            AuthorityKey {
                generation: Generation(6),
                ..authority()
            },
        ] {
            for (contract, evidence) in [
                (CompanyCreateRequest::CONTRACT, tenant_session()),
                (CompanyGrantMembershipRequest::CONTRACT, session()),
            ] {
                assert_eq!(
                    prepare(&ON, &mut req, contract, evidence, key).await,
                    invalid
                );
            }
        }
        assert!(!req.body().is_end_stream());
    }

    #[tokio::test]
    async fn first_company_needs_only_tenant_scope_and_cannot_authorize_company_calls() {
        let mut req = request(CREATE);
        req.headers_mut().remove("x-company-id");
        let enter = CompanyTxEnterRequest::CONTRACT;
        assert_eq!(
            prepare(&ON, &mut req, enter, tenant_session(), authority()).await,
            Err(Failure::Admission(Denial::Forbidden))
        );
        assert_eq!(
            prepare(&ON, &mut req, enter, session(), authority()).await,
            Err(Failure::Admission(Denial::InvalidHeaders))
        );
        assert!(!req.body().is_end_stream());
        assert!(matches!(
            prepare(
                &ON,
                &mut req,
                CompanyCreateRequest::CONTRACT,
                tenant_session(),
                authority()
            )
            .await,
            Ok((Scope::Tenant(_), Call::Create(_)))
        ));
    }

    #[tokio::test]
    async fn required_context_headers_are_unique_and_match_live_scope() {
        for (name, contract, evidence) in [
            (
                "x-tenant-id",
                CompanyCreateRequest::CONTRACT,
                tenant_session(),
            ),
            ("x-tenant-id", CompanyTxEnterRequest::CONTRACT, session()),
            ("x-company-id", CompanyTxEnterRequest::CONTRACT, session()),
        ] {
            for value in [
                None,
                Some("0"),
                Some("+11"),
                Some("022"),
                Some("11,22"),
                Some("9223372036854775808"),
            ] {
                let mut req = request(CREATE);
                req.headers_mut().remove(name);
                if let Some(value) = value {
                    req.headers_mut()
                        .insert(name, HeaderValue::from_static(value));
                }
                assert_eq!(
                    prepare(&ON, &mut req, contract, evidence, authority()).await,
                    Err(Failure::Admission(Denial::InvalidHeaders))
                );
                assert!(!req.body().is_end_stream());
            }
            let mut req = request(CREATE);
            let original = req.headers()[name].clone();
            req.headers_mut().append(name, original);
            assert_eq!(
                prepare(&ON, &mut req, contract, evidence, authority()).await,
                Err(Failure::Admission(Denial::InvalidHeaders))
            );
            req.headers_mut()
                .insert(name, HeaderValue::from_static("99"));
            assert_eq!(
                prepare(&ON, &mut req, contract, evidence, authority()).await,
                Err(Failure::Admission(Denial::Forbidden))
            );
            assert!(!req.body().is_end_stream());
        }
    }

    #[tokio::test]
    async fn bootstrap_binds_tenant_and_distinct_admin_without_company_entry() {
        let explicit = r#"{"tenantId":"11","code":"A","name":"Alpha","currencyCode":"USD",
            "adminUserId":"9223372036854775807","jurisdictionCode":"US"}"#;
        for (body, admin, currency, jurisdiction) in
            [(CREATE, 44, "CNY", "CN"), (explicit, i64::MAX, "USD", "US")]
        {
            let Call::Create(dto) = parse(CompanyCreateRequest::CONTRACT, body).await.unwrap()
            else {
                panic!("expected bootstrap");
            };
            let command = bootstrap(11, &dto);
            assert_eq!(command.tenant_id, 11);
            assert_eq!(command.code, "A");
            assert_eq!(command.name, "Alpha");
            assert_eq!(command.currency_code, currency);
            assert_eq!(command.admin_user_id, admin);
            assert_eq!(command.jurisdiction_code, jurisdiction);
        }
    }

    #[tokio::test]
    async fn dto_scope_is_only_confirmation_and_targets_must_differ_from_actor() {
        let forbidden = Err(Failure::Admission(Denial::Forbidden));
        for (contract, body) in [
            (CompanyTxEnterRequest::CONTRACT, ENTER),
            (CompanyCreateRequest::CONTRACT, CREATE),
            (CompanyGrantMembershipRequest::CONTRACT, MEMBER),
            (CompanyRevokeMembershipRequest::CONTRACT, MEMBER),
            (GroupConsolidationAssertReadonlyRequest::CONTRACT, GROUP),
        ] {
            assert_eq!(parse(contract, body.replace("11", "12")).await, forbidden);
            if body.contains("companyId") {
                assert_eq!(parse(contract, body.replace("22", "23")).await, forbidden);
            }
            if body.contains("44") {
                assert_eq!(parse(contract, body.replace("44", "33")).await, forbidden);
            }
        }
        for contract in [
            CurrentCompanyRolesRequest::CONTRACT,
            GroupConsolidationAssertReadonlyRequest::CONTRACT,
        ] {
            assert_eq!(parse(contract, ENTER).await, Err(Failure::Invalid));
        }
        assert_eq!(
            parse(
                CompanyCreateRequest::CONTRACT,
                CREATE.replace('{', r#"{"companyId":"22","#)
            )
            .await,
            Err(Failure::Invalid)
        );
    }

    #[tokio::test]
    async fn rejects_positional_duplicate_trailing_or_noncanonical_documents() {
        for input in [
            r#"["11","22"]"#,
            r#"{"tenantId":"11","companyId":"22","company\u0049d":"22"}"#,
            r#"{"tenantId":"11","companyId":"22","actorId":"33"}"#,
            r#"{"tenantId":"11","companyId":"22","roleKey":"company_admin"}"#,
            r#"{"tenantId":"11","companyId":22}"#,
            r#"{"tenantId":"11","companyId":"022"}"#,
            r#"{"tenantId":"11","companyId":"9223372036854775808"}"#,
            r#"{"tenantId":"11","companyId":"22"}{}"#,
        ] {
            assert_eq!(
                parse(CompanyTxEnterRequest::CONTRACT, input).await,
                Err(Failure::Invalid)
            );
        }
        let roles = CurrentCompanyRolesRequest::CONTRACT;
        assert_eq!(parse(roles, "[]").await, Err(Failure::Invalid));
        assert_eq!(parse(roles, vec![0xff]).await, Err(Failure::Invalid));
        let mut body = b"{}".to_vec();
        body.resize(MAX_BODY, b' ');
        assert_eq!(parse(roles, body.clone()).await, Ok(Call::CurrentRoles));
        body.push(b' ');
        assert_eq!(parse(roles, body).await, Err(Failure::TooLarge));
    }

    #[tokio::test]
    async fn command_envelopes_distinguish_grant_from_revoke_and_bind_verified_authority() {
        let Call::Grant(grant) = parse(CompanyGrantMembershipRequest::CONTRACT, MEMBER)
            .await
            .unwrap()
        else {
            panic!("expected grant");
        };
        let Call::Revoke(revoke) = parse(CompanyRevokeMembershipRequest::CONTRACT, MEMBER)
            .await
            .unwrap()
        else {
            panic!("expected revoke");
        };
        let grant = envelope(authority(), &grant, ()).unwrap();
        let revoke = envelope(authority(), &revoke, ()).unwrap();
        assert_ne!(grant.payload_digest, revoke.payload_digest);
        for env in [grant, revoke] {
            assert!(env.validate(authority(), accepted_contract()).is_ok());
            assert!(env
                .validate(
                    AuthorityKey {
                        generation: Generation(8),
                        ..authority()
                    },
                    accepted_contract()
                )
                .is_err());
        }
    }

    #[tokio::test]
    async fn responses_preserve_bigints_nullable_roles_and_void_results() {
        let roles = vec!["viewer".to_owned()];
        for (result, expected) in [
            (
                encode::<CompanyCreateRequest>(Id(i64::MAX)),
                r#""9223372036854775807""#,
            ),
            (
                read_result::<CurrentCompanyRolesRequest>(Some(roles.clone()), Ok(())),
                r#"["viewer"]"#,
            ),
            (
                read_result::<CurrentCompanyRolesRequest>(None, Ok(())),
                "null",
            ),
            (
                read_result::<CompanyTxEnterRequest>(roles, Ok(())),
                r#"["viewer"]"#,
            ),
            (encode::<CompanyGrantMembershipRequest>(()), "null"),
            (encode::<CompanyRevokeMembershipRequest>(()), "null"),
            (
                read_result::<GroupConsolidationAssertReadonlyRequest>((), Ok(())),
                "null",
            ),
        ] {
            let response = respond(result, &context(), REQUEST_ID);
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()["content-type"], "application/json");
            assert_eq!(response.headers()["cache-control"], "no-store");
            assert_eq!(response.headers()["x-request-id"], REQUEST_ID);
            assert_eq!(
                response.into_body().collect().await.unwrap().to_bytes(),
                expected
            );
        }
        assert_eq!(
            encode::<CompanyCreateRequest>(Id(0)),
            Err(Failure::Internal)
        );
    }

    #[tokio::test]
    async fn failed_read_or_write_never_exposes_results_diagnostics_or_operation_ids() {
        assert_eq!(committed(CommandOutcome::Committed(44)), Ok(44));
        let failed =
            read_result::<CompanyTxEnterRequest>(vec!["viewer".into()], Err(failure("08006")));
        assert_problem(
            respond(failed, &context(), REQUEST_ID),
            500,
            "request failed",
            "",
            None,
            json!({}),
        )
        .await;
        for (outcome, status, detail, fields) in [
            (
                CommandOutcome::RolledBack(Rejection::Statement(failure("42501"))),
                403,
                "forbidden",
                json!({}),
            ),
            (
                CommandOutcome::RolledBack(Rejection::Body(failure("42501"))),
                403,
                "forbidden",
                json!({}),
            ),
            (
                CommandOutcome::RolledBack(Rejection::Body(failure("23514"))),
                400,
                "invalid request",
                json!({}),
            ),
            (
                CommandOutcome::RolledBack(Rejection::Unavailable),
                503,
                "service unavailable",
                json!({}),
            ),
            (
                CommandOutcome::RolledBack(Rejection::CommitRefused("40001".into())),
                500,
                "request failed",
                json!({}),
            ),
            (
                CommandOutcome::Unknown {
                    operation: OperationId([7; 16]),
                },
                503,
                "commit outcome unknown",
                json!({"retryable":false}),
            ),
        ] {
            let response = respond(committed(outcome), &context(), REQUEST_ID);
            assert_problem(response, status, detail, "", None, fields).await;
        }
    }
}
