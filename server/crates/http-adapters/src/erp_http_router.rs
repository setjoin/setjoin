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
use hyper::{header, Method, Request, Response, StatusCode};
use setjoin_contracts::{erp_contracts::CompanyTxScope, ids::OperationId};
use setjoin_edge_contract::erp_api_contract::{
    GroupConsolidationTotalsRequest, ReducerContract, ReducerRequest, ERP_API_CONTRACTS,
};
use setjoin_http_wire::{input::read_body, response};
use setjoin_pg::erp_v032_trade::TradeCommand;
use std::future::Future;

#[derive(Default)]
pub struct ErpHttpRouter {
    pub erp_enabled: bool,
}

pub type TradeFactory<'a> =
    Box<dyn FnOnce(CompanyTxScope, &[u8]) -> Option<TradeCommand<'a, ()>> + Send + 'a>;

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
        authenticated: Option<AuthenticatedSession>,
        live: Option<LiveSession>,
        now_utc_ms: i64,
        command: TradeFactory<'a>,
    },
}

enum Handler {
    V030,
    V032,
    Company(CompanyHandler),
}

// These handlers share the verified user and company session binding.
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
            if problem.status() == StatusCode::METHOD_NOT_ALLOWED {
                reply
                    .headers_mut()
                    .insert(header::ALLOW, header::HeaderValue::from_static("POST"));
            }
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
            .unwrap_or_else(reject)
    }
}

fn unavailable() -> Problem {
    Problem::new(503, "service unavailable")
}

// V030 reads its own stream. Keep every request part intact for the handlers
// that require a complete, bounded entity.
async fn buffered(mut request: Request<Body>, limit: usize) -> Result<Request<Bytes>, Problem> {
    let body = read_body(&mut request, limit)
        .await
        .map_err(|status| match status {
            413 => Problem::new(413, "request too large"),
            _ => Problem::new(400, "invalid request"),
        })?;
    Ok(request.map(|_| Bytes::from(body)))
}

async fn dispatch(
    handler: Handler,
    contract: ReducerContract,
    gate: ErpCompanyContextAdapter,
    binding: Binding<'_>,
    request: Request<Body>,
    ctx: &RequestContext,
    request_id: &str,
) -> Result<Response<Body>, Problem> {
    let scheme = ctx.identity.proto;
    let (company, session, execution) = match (handler, binding) {
        (Handler::V030, Binding::Database { session, execution }) => {
            return Ok(erp_v030_http::handle(
                &gate, request, contract, session, execution, ctx, request_id,
            )
            .await);
        }
        (
            Handler::V032,
            Binding::Trade {
                authenticated,
                live,
                now_utc_ms,
                command,
            },
        ) => {
            let request = buffered(request, erp_v032_http::MAX_BODY_BYTES).await?;
            let mut reply = gate
                .handle_v032(
                    &request,
                    contract.reducer,
                    authenticated,
                    live,
                    now_utc_ms,
                    |scope| command(scope, request.body()),
                )
                .await;
            response::security_headers(reply.headers_mut(), scheme);
            if let Ok(id) = header::HeaderValue::from_str(request_id) {
                reply.headers_mut().insert("x-request-id", id);
            }
            return Ok(reply.map(|bytes| Full::new(bytes).map_err(|never| match never {}).boxed()));
        }
        (Handler::Company(company), Binding::Database { session, execution }) => {
            (company, session, execution)
        }
        _ => return Err(Denial::Forbidden.problem()),
    };

    let Execution {
        pool,
        principal,
        deadline,
    } = execution;
    let (
        Session::Company {
            authenticated,
            live,
            now_utc_ms,
        },
        Principal::Company { user, .. },
    ) = (session, principal)
    else {
        return Err(Denial::Forbidden.problem());
    };
    let operation = || response::random_operation().map(OperationId);
    Ok(match company {
        CompanyHandler::V031 => {
            let request = buffered(request, erp_v031_http::MAX_COMMAND_BYTES).await?;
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
            let request = buffered(request, erp_v033_http::MAX_BODY_BYTES).await?;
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
            let request = buffered(request, erp_v034_http::MAX_BODY_BYTES).await?;
            let call = erp_v034_http::Call {
                reducer: contract.reducer,
                authenticated,
                live,
                now_utc_ms,
                operation: if contract == GroupConsolidationTotalsRequest::CONTRACT {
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
    use hyper::body::Frame;
    use serde_json::json;
    use setjoin_contracts::ids::Generation;
    use setjoin_edge_contract::erp_sidecar_gate::{CompanyScope, ErpSession};
    use std::{collections::BTreeSet, future::ready};

    const ON: ErpHttpRouter = ErpHttpRouter { erp_enabled: true };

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

    #[tokio::test]
    async fn trade_handler_invokes_factory_only_for_admitted_bounded_input() {
        const ORDER: &str = r#"{"tenantId":"11","companyId":"22","orderId":"44"}"#;
        let scope = CompanyTxScope::new(11, 22, 33).unwrap();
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
                    scope,
                    generation: Generation(7),
                    revoked: false,
                }),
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
