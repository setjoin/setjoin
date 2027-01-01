//! Bind the selected Exchange backend to the gateway.
#![forbid(unsafe_code)]

use std::sync::Arc;

use hyper::{Request, Response, StatusCode};
use setjoin_http_adapters::exchange_protocol_router::ExchangeProtocolRouter;
use setjoin_http_adapters::{http_gate::HttpPolicyGate, Body, RequestContext};
use setjoin_http_wire::response::empty_response;

#[path = "exchange_gateway.rs"]
mod gateway;
pub(crate) use gateway::with_request_id;
pub use gateway::{
    parse_exchange_protocols, AuthAuthorityProtocolHost, ExchangeDenial, ExchangeHostProvider,
    ExchangeSession,
};

#[derive(Clone)]
pub(crate) enum BoundProvider {
    Mailbox(Arc<crate::exchange_backend::ProductionExchangeBackend>),
    Service(Arc<dyn crate::exchange_service_host::ExchangeService>),
    Explicit(Arc<dyn ExchangeHostProvider>),
}

pub(super) async fn dispatch(
    router: &ExchangeProtocolRouter,
    provider: &BoundProvider,
    gate: Option<&dyn HttpPolicyGate>,
    req: Request<Body>,
    ctx: &RequestContext,
) -> Response<Body> {
    match provider {
        BoundProvider::Explicit(provider) => {
            gateway::dispatch(router, provider.as_ref(), req, ctx).await
        }
        BoundProvider::Mailbox(backend) => {
            let uri = req.uri().clone();
            gateway::dispatch_with(
                router,
                uri.path(),
                req,
                ctx,
                true,
                |endpoint, req, id| async move {
                    let Some(gate) = gate else {
                        return Ok(empty_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            ctx.identity.proto,
                            &id,
                        ));
                    };
                    backend.dispatch(gate, endpoint, req, ctx, id).await
                },
            )
            .await
        }
        BoundProvider::Service(service) => {
            let uri = req.uri().clone();
            gateway::dispatch_with(router, uri.path(), req, ctx, false, |endpoint, req, id| {
                service.dispatch_request(endpoint, req, ctx, id)
            })
            .await
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::gateway::dispatch_id;
    use super::*;
    use crate::exchange_service_host::ExchangeService;
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::header::{HeaderValue, ALLOW, COOKIE, RETRY_AFTER, WWW_AUTHENTICATE};
    use setjoin_authz::auth_authority::AuthFuture;
    use setjoin_authz::clientip::ClientIdentity;
    use setjoin_http_adapters::exchange_protocol_router::{Endpoint, ProtocolSurfaceFlags};
    use setjoin_http_wire::response::request_id;

    const URI: &str = "/mapi/emsmdb/?MailboxId=user%40example.org";
    const MAPI_ID: &str = "{12345678-9ABC-DEF0-1234-56789ABCDEF0}:23";

    fn context() -> RequestContext {
        RequestContext {
            identity: ClientIdentity {
                client_ip: std::net::Ipv4Addr::LOCALHOST.into(),
                proto: "https",
            },
        }
    }

    fn request() -> Request<Body> {
        Request::post(URI)
            .header(COOKIE, "ignored")
            .header("x-request-id", "http-id")
            .header("x-requestid", MAPI_ID)
            .header("x-correlation-id", "client-trace")
            .header("x-test", "first")
            .header("x-test", "second")
            .extension(42_u32)
            .body(
                Full::new(Bytes::from_static(b"\x00\xff"))
                    .map_err(|e| match e {})
                    .boxed(),
            )
            .unwrap()
    }

    pub(crate) enum Service {
        Reply(StatusCode),
        Unauthorized,
        Forbidden,
    }

    impl ExchangeService for Service {
        fn dispatch_request<'a>(
            &'a self,
            endpoint: Endpoint<'a>,
            request: Request<Body>,
            ctx: &'a RequestContext,
            id: String,
        ) -> AuthFuture<'a, Result<Response<Body>, ExchangeDenial>> {
            Box::pin(async move {
                assert_eq!(endpoint, Endpoint::Mapi);
                assert_eq!(ctx.identity.proto, "https");
                assert_eq!(request.method(), hyper::Method::POST);
                assert_eq!(request.uri().path_and_query().unwrap().as_str(), URI);
                assert_eq!(request.extensions().get::<u32>(), Some(&42));
                let headers = request.headers();
                assert!(!headers.contains_key(COOKIE));
                assert_eq!(headers.get_all("x-request-id").iter().count(), 1);
                assert_eq!(headers["x-request-id"], id);
                assert_eq!(headers["x-requestid"], MAPI_ID);
                assert_eq!(headers["x-correlation-id"], "client-trace");
                assert_eq!(headers.get_all("x-test").iter().count(), 2);
                let status = match self {
                    Self::Unauthorized => return Err(ExchangeDenial::Unauthorized),
                    Self::Forbidden => return Err(ExchangeDenial::Forbidden),
                    Self::Reply(status) => *status,
                };
                let mut reply = Response::builder()
                    .status(status)
                    .header("x-requestid", MAPI_ID)
                    .header("x-correlation-id", "service-trace")
                    .header("x-responsecode", "5")
                    .header("x-service-id", id);
                if status == StatusCode::UNAUTHORIZED {
                    reply = reply
                        .header(WWW_AUTHENTICATE, "Negotiate")
                        .header(WWW_AUTHENTICATE, "Bearer");
                }
                if status == StatusCode::METHOD_NOT_ALLOWED {
                    reply = reply.header(ALLOW, "POST");
                }
                if status == StatusCode::TOO_MANY_REQUESTS {
                    reply = reply.header(RETRY_AFTER, "7");
                }
                Ok(reply.body(request.into_body()).unwrap())
            })
        }
    }

    async fn send(service: Service, req: Request<Body>) -> Response<Body> {
        dispatch(
            &ExchangeProtocolRouter::new(ProtocolSurfaceFlags::ALL),
            &BoundProvider::Service(Arc::new(service)),
            None,
            req,
            &context(),
        )
        .await
    }

    #[tokio::test]
    async fn full_request_preserves_protocol_responses_and_distinct_ids() {
        for status in [
            StatusCode::OK,
            StatusCode::PARTIAL_CONTENT,
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN,
            StatusCode::METHOD_NOT_ALLOWED,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::NOT_IMPLEMENTED,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            let reply = send(Service::Reply(status), request()).await;
            assert_eq!(reply.status(), status);
            let headers = reply.headers();
            assert_eq!(headers["x-request-id"], "http-id");
            assert_eq!(headers["x-service-id"], "http-id");
            assert_eq!(headers["x-requestid"], MAPI_ID);
            assert_eq!(headers["x-correlation-id"], "service-trace");
            assert_eq!(headers["x-responsecode"], "5");
            if status == StatusCode::UNAUTHORIZED {
                let mut challenges = headers.get_all(WWW_AUTHENTICATE).iter();
                assert_eq!(challenges.next().unwrap(), "Negotiate");
                assert_eq!(challenges.next().unwrap(), "Bearer");
                assert!(challenges.next().is_none());
            } else {
                assert!(!headers.contains_key(WWW_AUTHENTICATE));
            }
            if status == StatusCode::METHOD_NOT_ALLOWED {
                assert_eq!(headers[ALLOW], "POST");
            }
            if status == StatusCode::TOO_MANY_REQUESTS {
                assert_eq!(headers[RETRY_AFTER], "7");
            }
            let bytes = reply.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(&bytes[..], b"\x00\xff");
        }
    }

    #[tokio::test]
    async fn admission_denials_and_disabled_paths_remain_distinct() {
        for (service, status) in [
            (Service::Unauthorized, StatusCode::UNAUTHORIZED),
            (Service::Forbidden, StatusCode::FORBIDDEN),
        ] {
            let reply = send(service, request()).await;
            assert_eq!(reply.status(), status);
            assert_eq!(reply.headers()["x-request-id"], "http-id");
            assert_eq!(reply.headers()["x-responsecode"], "1");
            assert_eq!(
                reply.headers().contains_key(WWW_AUTHENTICATE),
                status == StatusCode::UNAUTHORIZED
            );
        }
        let reply = dispatch(
            &ExchangeProtocolRouter::default(),
            &BoundProvider::Service(Arc::new(Service::Unauthorized)),
            None,
            request(),
            &context(),
        )
        .await;
        assert_eq!(reply.status(), StatusCode::NOT_FOUND);
        assert_eq!(reply.headers()["x-request-id"], "http-id");
        assert!(!reply.headers().contains_key(WWW_AUTHENTICATE));
        assert!(!reply.headers().contains_key("x-responsecode"));
    }

    pub(crate) fn mailbox(discovery: Option<ProtocolSurfaceFlags>) -> BoundProvider {
        let pool = setjoin_pg::AppPool::from_dsn("application_name=setjoin_exchange", 1).unwrap();
        let factory = setjoin_authz::principals::TxFactory::new(pool);
        let settings = discovery.map(|flags| ("mail.example.org".into(), flags));
        let backend =
            crate::exchange_backend::ProductionExchangeBackend::new(&factory, settings).unwrap();
        BoundProvider::Mailbox(Arc::new(backend))
    }

    #[tokio::test]
    async fn missing_mailbox_gate_returns_correlated_service_unavailable() {
        let reply = dispatch(
            &ExchangeProtocolRouter::new(ProtocolSurfaceFlags::ALL),
            &mailbox(None),
            None,
            request(),
            &context(),
        )
        .await;
        assert_eq!(reply.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(reply.headers()["x-request-id"], "http-id");
        assert!(!reply.headers().contains_key(WWW_AUTHENTICATE));
    }

    #[tokio::test]
    async fn missing_invalid_and_ambiguous_ids_get_one_shared_replacement() {
        let random = [7; 16];
        let fallback = request_id(None, random);
        assert_eq!(
            dispatch_id(request().headers(), None).as_deref(),
            Some("http-id")
        );
        for values in [vec![], vec!["a b"], vec!["first", "second"]] {
            let mut req = request();
            req.headers_mut().remove("x-request-id");
            for value in values {
                req.headers_mut()
                    .append("x-request-id", HeaderValue::from_static(value));
            }
            assert_eq!(dispatch_id(req.headers(), None), None);
            assert_eq!(dispatch_id(req.headers(), Some(random)).unwrap(), fallback);
            let reply = send(Service::Reply(StatusCode::OK), req).await;
            let headers = reply.headers();
            assert_eq!(headers["x-request-id"].len(), 36);
            assert_eq!(headers["x-service-id"], headers["x-request-id"]);
            assert_eq!(headers["x-requestid"], MAPI_ID);
        }
    }

    #[tokio::test]
    async fn non_ascii_request_id_is_replaced_with_one_shared_uuid() {
        let mut req = request();
        let value = HeaderValue::from_bytes(b"caf\xc3\xa9").unwrap();
        req.headers_mut().insert("x-request-id", value);
        assert_eq!(dispatch_id(req.headers(), None), None);

        let reply = send(Service::Reply(StatusCode::OK), req).await;
        assert_eq!(reply.status(), StatusCode::OK);
        let headers = reply.headers();
        let id = headers["x-request-id"].to_str().unwrap();
        assert_eq!(setjoin_contracts::ids::parse_uuid(id).as_deref(), Some(id));
        assert_eq!(headers["x-service-id"], id);
        assert_eq!(headers["x-requestid"], MAPI_ID);
    }
}
