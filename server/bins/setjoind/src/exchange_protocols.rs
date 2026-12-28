//! Bind the selected Exchange backend to the gateway.
#![forbid(unsafe_code)]

use std::sync::Arc;

use hyper::{Request, Response};
use setjoin_http_adapters::exchange_protocol_router::ExchangeProtocolRouter;
use setjoin_http_adapters::{http_gate::HttpPolicyGate, Body, RequestContext};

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
                    let gate = gate.ok_or(ExchangeDenial::Unauthorized)?;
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
