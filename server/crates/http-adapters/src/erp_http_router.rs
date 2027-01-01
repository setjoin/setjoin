//! Unmounted POST /erp/{reducer} dispatch. Only the catalog selects a handler.
#![forbid(unsafe_code)]

use crate::{
    erp_company_context_adapter::{
        AuthenticatedSession, Denial, ErpCompanyContextAdapter, LiveSession,
    },
    erp_v030_http::{self, Execution, Principal, Session},
    erp_v031_http, erp_v032_http, erp_v033_http, erp_v034_http,
    problem::Problem,
    Body, RequestContext,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{header, Method, Request, Response};
use setjoin_contracts::{authority::AuthorityKey, erp_contracts::CompanyTxScope, ids::OperationId};
use setjoin_edge_contract::erp_api_contract::{
    GroupConsolidationTotalsRequest, ReducerContract, ReducerRequest, ERP_API_CONTRACTS,
};
use setjoin_http_wire::{input::read_body, response};
use setjoin_pg::{erp_v032_trade::TradeCommand, VerifiedUser};
use std::future::Future;

#[derive(Default)]
pub struct ErpHttpRouter {
    pub erp_enabled: bool,
}

pub type TradeFactory<'a> =
    Box<dyn FnOnce(CompanyTxScope, &[u8]) -> Option<TradeCommand<'a, ()>> + Send + 'a>;

/// Pre-body evidence from the host's verified user. AuthorityKey alone loses
/// the agent grant, and V032 cannot build its command until it has the body.
#[derive(Clone, Copy)]
pub struct CompanyUser {
    authority: AuthorityKey,
    agent: bool,
}

impl From<&VerifiedUser> for CompanyUser {
    fn from(user: &VerifiedUser) -> Self {
        Self::project(user.authority(), user.agent_grant_id())
    }
}

impl CompanyUser {
    fn project(authority: AuthorityKey, agent_grant_id: Option<&str>) -> Self {
        Self {
            authority,
            agent: agent_grant_id.is_some(),
        }
    }
}

/// Fresh host evidence for one selected contract. V030 supports bootstrap
/// and company sessions. V031, V033 and V034 use the same company inputs.
pub enum Binding<'a> {
    Database {
        session: Session,
        execution: Execution<'a>,
    },
    /// V032 calls this factory only after admission and decoding. Bind the
    /// envelope to the selected contract and the original body bytes.
    Trade {
        /// Supply `verified_user.map(CompanyUser::from)` from the same session.
        user: Option<CompanyUser>,
        authenticated: Option<AuthenticatedSession>,
        live: Option<LiveSession>,
        now_utc_ms: i64,
        command: TradeFactory<'a>,
    },
}

#[derive(Clone, Copy)]
enum Handler {
    V030,
    V032,
    Company(CompanyHandler),
}

// These handlers share the verified user and company session binding.
#[derive(Clone, Copy)]
enum CompanyHandler {
    V031,
    V033,
    V034,
}

fn routes() -> impl Iterator<Item = (ReducerContract, Handler)> {
    ERP_API_CONTRACTS.iter().filter_map(|&contract| {
        let handler = match contract.migration {
            30 => Handler::V030,
            31 => Handler::Company(CompanyHandler::V031),
            32 => Handler::V032,
            33 => Handler::Company(CompanyHandler::V033),
            34 => Handler::Company(CompanyHandler::V034),
            _ => return None,
        };
        Some((contract, handler))
    })
}

fn lookup(path: &str) -> Option<(ReducerContract, Handler)> {
    let name = path.strip_prefix("/erp/")?;
    routes().find(|(contract, _)| contract.reducer == name)
}

impl ErpHttpRouter {
    /// Resolve host state only for an enabled, exact POST. Return None when
    /// the host cannot supply the binding. The request never supplies a gate.
    pub async fn handle<'a, F>(
        &self,
        request: Request<Body>,
        ctx: &RequestContext,
        request_id: &str,
        resolve: impl FnOnce(ReducerContract) -> F,
    ) -> Response<Body>
    where
        F: Future<Output = Option<Binding<'a>>>,
    {
        let head = request.method() == Method::HEAD;
        let reject = |problem: Problem| {
            let mut reply =
                response::render_problem(&problem, None, ctx.identity.proto, request_id);
            if head {
                *reply.body_mut() = Body::default();
            }
            crate::erp_company_context_adapter::problem_headers(&mut reply);
            reply
        };
        if !self.erp_enabled {
            return reject(Denial::Disabled.problem());
        }
        let Some((contract, handler)) = lookup(request.uri().path()) else {
            return reject(Denial::Disabled.problem());
        };
        if request.method() != Method::POST {
            return reject(Problem::new(405, "method not allowed"));
        }
        let Some(binding) = resolve(contract).await else {
            return reject(unavailable());
        };
        let gate = ErpCompanyContextAdapter {
            erp_enabled: self.erp_enabled,
        };
        dispatch(handler, contract, gate, binding, request, ctx, request_id)
            .await
            .unwrap_or_else(|problem| reject(*problem))
    }
}

fn unavailable() -> Problem {
    Problem::new(503, "service unavailable")
}

// V030 reads its own stream. Keep every request part intact for the handlers
// that require a complete, bounded entity.
async fn buffered(
    mut request: Request<Body>,
    limit: usize,
) -> Result<Request<Bytes>, Box<Problem>> {
    let body = read_body(&mut request, limit)
        .await
        .map_err(|status| match status {
            413 => Problem::new(413, "request too large"),
            _ => Problem::new(400, "invalid request"),
        })?;
    Ok(request.map(|_| Bytes::from(body)))
}

fn admit(
    gate: &ErpCompanyContextAdapter,
    request: &Request<Body>,
    user: CompanyUser,
    authenticated: Option<AuthenticatedSession>,
    live: Option<LiveSession>,
    now_utc_ms: i64,
) -> Result<(), Denial> {
    if user.agent {
        return Err(Denial::InvalidSession);
    }
    let scope = gate.admit(request.headers(), authenticated, live, now_utc_ms)?;
    if user.authority.actor != scope.actor
        || live.map(|s| s.generation) != Some(user.authority.generation)
    {
        return Err(Denial::InvalidSession);
    }
    Ok(())
}

// The V032 factory can supply a different principal after decoding. Preserve
// None for an unavailable command, but distinguish a rejected principal.
fn direct_command<T>(
    command: Option<T>,
    grant_id: impl FnOnce(&T) -> Option<&str>,
) -> Result<Option<T>, Denial> {
    if command.as_ref().and_then(grant_id).is_none() {
        Ok(command)
    } else {
        Err(Denial::InvalidSession)
    }
}

enum DatabaseRequest {
    V030(Request<Body>, Session),
    Company {
        handler: CompanyHandler,
        request: Request<Bytes>,
        authenticated: Option<AuthenticatedSession>,
        live: Option<LiveSession>,
        now_utc_ms: i64,
    },
}

// None denotes a bootstrap principal. Keep this decision independent of PG
// execution so rejected requests never need to touch the pool or the stream.
async fn prepare_database(
    gate: &ErpCompanyContextAdapter,
    handler: Handler,
    session: Session,
    user: Option<CompanyUser>,
    request: Request<Body>,
) -> Result<DatabaseRequest, Box<Problem>> {
    let handler = match handler {
        Handler::V030 => {
            if user.is_some_and(|u| u.agent) {
                return Err(Denial::InvalidSession.problem().into());
            }
            return Ok(DatabaseRequest::V030(request, session));
        }
        Handler::V032 => return Err(Denial::Forbidden.problem().into()),
        Handler::Company(handler) => handler,
    };
    let (
        Session::Company {
            authenticated,
            live,
            now_utc_ms,
        },
        Some(user),
    ) = (session, user)
    else {
        return Err(Denial::Forbidden.problem().into());
    };
    let admission = admit(gate, &request, user, authenticated, live, now_utc_ms);
    let request = match (handler, admission) {
        (_, Ok(())) => {
            let limit = match handler {
                CompanyHandler::V031 => erp_v031_http::MAX_COMMAND_BYTES,
                CompanyHandler::V033 => erp_v033_http::MAX_BODY_BYTES,
                CompanyHandler::V034 => erp_v034_http::MAX_BODY_BYTES,
            };
            buffered(request, limit).await?
        }
        // V033 and V034 render their own authentication challenges.
        (CompanyHandler::V034, Err(_)) | (CompanyHandler::V033, Err(Denial::InvalidSession)) => {
            request.map(|_| Bytes::new())
        }
        (_, Err(denial)) => return Err(denial.problem().into()),
    };
    Ok(DatabaseRequest::Company {
        handler,
        request,
        authenticated: authenticated.filter(|_| admission != Err(Denial::InvalidSession)),
        live,
        now_utc_ms,
    })
}

async fn dispatch(
    handler: Handler,
    contract: ReducerContract,
    gate: ErpCompanyContextAdapter,
    binding: Binding<'_>,
    request: Request<Body>,
    ctx: &RequestContext,
    request_id: &str,
) -> Result<Response<Body>, Box<Problem>> {
    let scheme = ctx.identity.proto;
    let (prepared, execution) = match (handler, binding) {
        (
            Handler::V032,
            Binding::Trade {
                user,
                authenticated,
                live,
                now_utc_ms,
                command,
            },
        ) => {
            let user = user.ok_or_else(|| Denial::InvalidSession.problem())?;
            admit(&gate, &request, user, authenticated, live, now_utc_ms)
                .map_err(Denial::problem)?;
            let request = buffered(request, erp_v032_http::MAX_BODY_BYTES).await?;
            let mut rejection = None;
            let mut reply = gate
                .handle_v032(
                    &request,
                    contract.reducer,
                    authenticated,
                    live,
                    now_utc_ms,
                    |scope| {
                        direct_command(command(scope, request.body()), |cmd| {
                            cmd.principal.agent_grant_id()
                        })
                        .unwrap_or_else(|denial| {
                            rejection = Some(denial);
                            None
                        })
                    },
                )
                .await;
            if let Some(denial) = rejection {
                return Err(denial.problem().into());
            }
            response::security_headers(reply.headers_mut(), scheme);
            if let Ok(id) = header::HeaderValue::from_str(request_id) {
                reply.headers_mut().insert("x-request-id", id);
            }
            return Ok(reply.map(|bytes| Full::new(bytes).map_err(|never| match never {}).boxed()));
        }
        (handler, Binding::Database { session, execution }) => {
            let user = match &execution.principal {
                Principal::Bootstrap(_) => None,
                Principal::Company { user, .. } => Some(CompanyUser::from(*user)),
            };
            let prepared = prepare_database(&gate, handler, session, user, request).await?;
            (prepared, execution)
        }
        _ => return Err(Denial::Forbidden.problem().into()),
    };

    let (company, request, authenticated, live, now_utc_ms) = match prepared {
        DatabaseRequest::V030(request, session) => {
            return Ok(erp_v030_http::handle(
                &gate, request, contract, session, execution, ctx, request_id,
            )
            .await);
        }
        DatabaseRequest::Company {
            handler,
            request,
            authenticated,
            live,
            now_utc_ms,
        } => (handler, request, authenticated, live, now_utc_ms),
    };
    let Execution {
        pool,
        principal: Principal::Company { user, .. },
        deadline,
    } = execution
    else {
        return Err(Denial::Forbidden.problem().into());
    };
    let operation = || response::random_operation().map(OperationId);
    Ok(match company {
        CompanyHandler::V031 => {
            let context = erp_v031_http::V031Context {
                contract,
                authenticated,
                live,
                now_utc_ms,
                operation: operation().ok_or_else(unavailable)?,
                deadline,
            };
            gate.handle_v031(&request, context, user, pool, ctx, request_id)
                .await
        }
        CompanyHandler::V033 => {
            let write = erp_v033_http::Write {
                pool,
                principal: user,
                deadline,
            };
            erp_v033_http::ErpV033Http {
                context: gate,
                authenticated,
                live,
            }
            .handle(&request, contract, now_utc_ms, write, scheme, request_id)
            .await
        }
        CompanyHandler::V034 => {
            let call = erp_v034_http::Call {
                reducer: contract.reducer,
                authenticated,
                live,
                now_utc_ms,
                operation: if request.body().is_empty()
                    || contract == GroupConsolidationTotalsRequest::CONTRACT
                {
                    None
                } else {
                    Some(operation().ok_or_else(unavailable)?)
                },
                deadline,
            };
            erp_v034_http::ErpV034Http { context: gate }
                .handle(&request, &call, pool, Some(user), ctx, request_id)
                .await
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::response_projection::{assert_problem, context, REQUEST_ID};
    use http_body_util::StreamBody;
    use hyper::{body::Frame, StatusCode};
    use serde_json::json;
    use setjoin_contracts::{authority::ResourceScope, ids::Generation};
    use setjoin_edge_contract::erp_sidecar_gate::{CompanyScope, ErpSession};
    use std::{collections::BTreeSet, future::ready};

    const ON: ErpHttpRouter = ErpHttpRouter { erp_enabled: true };
    const GATE: ErpCompanyContextAdapter = ErpCompanyContextAdapter { erp_enabled: true };
    const AUTH: AuthenticatedSession = AuthenticatedSession {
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
    };

    fn live() -> LiveSession {
        LiveSession {
            scope: CompanyTxScope::new(11, 22, 33).unwrap(),
            generation: AUTH.generation,
            revoked: false,
        }
    }

    // PG principals are sealed. Exercise the same projection used before
    // dispatch, keeping actor and generation identical for agents and users.
    fn user(agent: bool) -> CompanyUser {
        let actor = live().scope.actor;
        CompanyUser::project(
            AuthorityKey {
                actor,
                scope: ResourceScope::User(actor),
                generation: AUTH.generation,
            },
            agent.then_some("grant-1"),
        )
    }

    fn unread(method: Method, path: &str) -> Request<Body> {
        type Item = Result<Frame<Bytes>, crate::BoxError>;
        let stream = futures_util::stream::poll_fn::<Item, _>(|_| panic!("body polled"));
        Request::builder()
            .method(method)
            .uri(path)
            .body(StreamBody::new(stream).boxed())
            .unwrap()
    }

    fn unexpected(_: ReducerContract) -> std::future::Ready<Option<Binding<'static>>> {
        panic!("rejected request reached host lookup")
    }

    #[tokio::test]
    async fn exact_post_routes_are_bijective_with_all_44_contracts() {
        let mut actual = BTreeSet::new();
        for (contract, handler) in routes() {
            let migration: u16 = match handler {
                Handler::V030 => 30,
                Handler::Company(CompanyHandler::V031) => 31,
                Handler::V032 => 32,
                Handler::Company(CompanyHandler::V033) => 33,
                Handler::Company(CompanyHandler::V034) => 34,
            };
            assert!(actual.insert((contract.reducer, migration)));
        }
        let expected: BTreeSet<_> = ERP_API_CONTRACTS
            .iter()
            .map(|c| (c.reducer, c.migration))
            .collect();
        assert_eq!(actual, expected);
        assert_eq!(actual.len(), 44);
        assert_eq!(ERP_API_CONTRACTS.len(), 44);

        let mut seen = BTreeSet::new();
        for &contract in ERP_API_CONTRACTS {
            let req = unread(Method::POST, &format!("/erp/{}", contract.reducer));
            let reply = ON
                .handle(req, &context(), REQUEST_ID, |selected| {
                    assert_eq!(selected, contract);
                    assert!(seen.insert(selected.reducer));
                    ready(None)
                })
                .await;
            assert_problem(reply, 503, "service unavailable", "", None, json!({})).await;
        }
        assert_eq!(seen.len(), 44);
    }

    #[tokio::test]
    async fn default_off_hides_every_route_before_lookup_method_disclosure_or_body() {
        let off = ErpHttpRouter::default();
        assert!(!off.erp_enabled);
        for contract in ERP_API_CONTRACTS {
            let path = format!("/erp/{}", contract.reducer);
            for method in [Method::POST, Method::GET] {
                let reply = off
                    .handle(unread(method, &path), &context(), REQUEST_ID, unexpected)
                    .await;
                assert!(!reply.headers().contains_key(header::ALLOW));
                assert_problem(reply, 404, "not found", "", None, json!({})).await;
            }
        }
    }

    #[tokio::test]
    async fn unknown_paths_and_wrong_methods_never_dispatch() {
        for path in [
            "/erp/",
            "/erp/shell",
            "/erp/erp_unknown",
            "/erp/ERP_ACCOUNT_CREATE",
            "/erp/erp_account_create/",
            "/erp/%65rp_account_create",
            "/erp//erp_account_create",
            "/api/erp/erp_account_create",
            "/other/erp_account_create",
        ] {
            for method in [Method::POST, Method::GET] {
                let reply = ON
                    .handle(unread(method, path), &context(), REQUEST_ID, unexpected)
                    .await;
                assert!(!reply.headers().contains_key(header::ALLOW));
                assert_problem(reply, 404, "not found", "", None, json!({})).await;
            }
        }
        for contract in ERP_API_CONTRACTS {
            let path = format!("/erp/{}", contract.reducer);
            for method in [
                Method::GET,
                Method::DELETE,
                Method::from_bytes(b"post").unwrap(),
            ] {
                let reply = ON
                    .handle(unread(method, &path), &context(), REQUEST_ID, unexpected)
                    .await;
                assert_eq!(reply.headers()[header::ALLOW], "POST");
                assert_problem(reply, 405, "method not allowed", "", None, json!({})).await;
            }
        }
        let head = unread(Method::HEAD, "/erp/erp_account_create");
        let reply = ON.handle(head, &context(), REQUEST_ID, unexpected).await;
        assert_eq!(reply.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(reply.headers()[header::ALLOW], "POST");
        let body = reply.into_body().collect().await.unwrap().to_bytes();
        assert!(body.is_empty());
    }

    async fn rejected_trade(
        request: Request<Body>,
        user: Option<CompanyUser>,
        authenticated: Option<AuthenticatedSession>,
        live: LiveSession,
    ) -> Response<Body> {
        let binding = Binding::Trade {
            user,
            authenticated,
            live: Some(live),
            now_utc_ms: 100,
            command: Box::new(|_, _| panic!("rejected request reached trade factory")),
        };
        ON.handle(request, &context(), REQUEST_ID, |_| ready(Some(binding)))
            .await
    }

    #[tokio::test]
    async fn mismatched_bindings_and_bootstrap_on_company_handlers_are_forbidden() {
        let company = Session::Company {
            authenticated: Some(AUTH),
            live: Some(live()),
            now_utc_ms: 100,
        };
        let bootstrap = Session::Bootstrap {
            authenticated: None,
            live: None,
            now_utc_ms: 100,
        };
        for (contract, handler) in routes() {
            let path = format!("/erp/{}", contract.reducer);
            let request = || unread(Method::POST, &path);
            if !matches!(handler, Handler::V032) {
                let reply = rejected_trade(request(), Some(user(false)), Some(AUTH), live()).await;
                assert!(!reply.headers().contains_key(header::WWW_AUTHENTICATE));
                assert_problem(reply, 403, "forbidden", "", None, json!({})).await;
            }
            let cases = match handler {
                Handler::V030 => continue,
                Handler::V032 => {
                    let reply = rejected_trade(request(), None, Some(AUTH), live()).await;
                    assert_eq!(
                        reply.headers()[header::WWW_AUTHENTICATE],
                        "Negotiate, Bearer realm=\"mailserver\""
                    );
                    assert_problem(reply, 401, "unauthorized", "", None, json!({})).await;
                    vec![(company, Some(user(false)))]
                }
                Handler::Company(_) => vec![
                    (bootstrap, Some(user(false))),
                    (company, None),
                    (bootstrap, None),
                ],
            };
            for (session, principal) in cases {
                let error = prepare_database(&GATE, handler, session, principal, request())
                    .await
                    .err()
                    .expect("mismatched database binding accepted");
                assert_eq!(error.status(), StatusCode::FORBIDDEN, "{path}");
            }
        }
    }

    #[tokio::test]
    async fn agent_and_failed_admission_never_poll_the_body() {
        let pool = setjoin_pg::AppPool::from_dsn("postgres://u:p@127.0.0.1:1/db", 1).unwrap();
        let revoked = LiveSession {
            revoked: true,
            ..live()
        };
        for (contract, handler) in routes() {
            let path = format!("/erp/{}", contract.reducer);
            for (principal, authenticated, current, company, expected) in [
                (user(true), Some(AUTH), live(), "22", Denial::InvalidSession),
                (user(false), None, live(), "22", Denial::InvalidSession),
                (
                    user(false),
                    Some(AUTH),
                    revoked,
                    "22",
                    Denial::InvalidSession,
                ),
                (
                    user(false),
                    Some(AUTH),
                    live(),
                    "02",
                    Denial::InvalidHeaders,
                ),
                (user(false), Some(AUTH), live(), "23", Denial::Forbidden),
            ] {
                if contract.migration == 30 && !principal.agent {
                    continue; // V030 performs its own session and header checks.
                }
                let mut request = unread(Method::POST, &path);
                request
                    .headers_mut()
                    .insert("x-tenant-id", "11".parse().unwrap());
                request
                    .headers_mut()
                    .insert("x-company-id", company.parse().unwrap());
                if matches!(handler, Handler::V032) {
                    let reply =
                        rejected_trade(request, Some(principal), authenticated, current).await;
                    assert_eq!(reply.status(), expected.status(), "{path}");
                    continue;
                }
                let session = Session::Company {
                    authenticated,
                    live: Some(current),
                    now_utc_ms: 100,
                };
                let result =
                    prepare_database(&GATE, handler, session, Some(principal), request).await;
                if contract.migration == 34
                    || (contract.migration == 33 && expected == Denial::InvalidSession)
                {
                    let Ok(DatabaseRequest::Company {
                        request,
                        authenticated,
                        live,
                        now_utc_ms,
                        ..
                    }) = result
                    else {
                        panic!("missing challenge dispatch for {path}");
                    };
                    assert!(request.body().is_empty());
                    assert_eq!(
                        GATE.admit(request.headers(), authenticated, live, now_utc_ms),
                        Err(expected)
                    );
                    if contract.migration == 34 {
                        let call = erp_v034_http::Call {
                            reducer: contract.reducer,
                            authenticated,
                            live,
                            now_utc_ms,
                            operation: None,
                            deadline: std::time::Instant::now(),
                        };
                        let reply = erp_v034_http::ErpV034Http { context: GATE }
                            .handle(&request, &call, &pool, None, &context(), REQUEST_ID)
                            .await;
                        assert_eq!(reply.status(), expected.status());
                        if expected == Denial::InvalidSession {
                            assert_eq!(
                                reply.headers()[header::WWW_AUTHENTICATE],
                                "Negotiate, Bearer realm=\"mailserver\""
                            );
                        }
                    }
                } else {
                    let error = result.err().expect("denied request admitted");
                    assert_eq!(error.status(), expected.status(), "{path}");
                }
            }
        }
    }

    #[test]
    fn trade_factory_cannot_substitute_an_agent_after_admission() {
        let check = |command: Option<Option<String>>| direct_command(command, Option::as_deref);
        assert_eq!(check(None), Ok(None));
        assert_eq!(check(Some(None)), Ok(Some(None)));
        for grant in ["grant-1", ""] {
            assert_eq!(check(Some(Some(grant.into()))), Err(Denial::InvalidSession));
        }
    }

    #[tokio::test]
    async fn trade_handler_invokes_factory_only_for_admitted_bounded_input() {
        const ORDER: &str = r#"{"tenantId":"11","companyId":"22","orderId":"44"}"#;
        let scope = live().scope;
        for (body, status, detail) in [
            (
                Bytes::from_static(ORDER.as_bytes()),
                503,
                "service unavailable",
            ),
            (Bytes::from_static(b"malformed"), 400, "invalid request"),
            (
                Bytes::from(vec![0; erp_v032_http::MAX_BODY_BYTES + 1]),
                413,
                "request too large",
            ),
        ] {
            let request = Request::post("/erp/erp_sales_order_confirm")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-tenant-id", "11")
                .header("x-company-id", "22")
                .body(Full::new(body).map_err(|never| match never {}).boxed())
                .unwrap();
            let mut called = false;
            let binding = Binding::Trade {
                user: Some(user(false)),
                authenticated: Some(AUTH),
                live: Some(live()),
                now_utc_ms: 100,
                command: Box::new(|admitted, bytes| {
                    assert_eq!(admitted, scope);
                    assert_eq!(bytes, ORDER.as_bytes());
                    called = true;
                    None
                }),
            };
            let reply = ON
                .handle(request, &context(), REQUEST_ID, |_| ready(Some(binding)))
                .await;
            assert_eq!(called, status == 503);
            assert_problem(reply, status, detail, "", None, json!({})).await;
        }
    }
}
