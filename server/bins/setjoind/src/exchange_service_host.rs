//! Request-scoped Exchange and Drive Git services. The gateway's ProtocolHost
//! interface supplies decoded EWS and MAPI requests and data callbacks for the
//! other protocols. The full HTTP entry point preserves the original stream.
#![forbid(unsafe_code)]

use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{AUTHORIZATION, COOKIE};
use hyper::{HeaderMap, Request, Response, StatusCode};
use serde_json::Value;
use setjoin_authz::auth_authority::{AuthAuthority, AuthFuture};
use setjoin_authz::principals::MailboxPrincipal;
use setjoin_contracts::authority::{AuthorityKey, ResourceScope};
use setjoin_contracts::ids::{ActorId, Generation};
use setjoin_drive::git_smart_http::ObjectFormat;
use setjoin_http_adapters::{
    autodiscover_oab_dispatch::{AutodiscoverOabService, MailboxSettings},
    drive_git_repo_adapter::Repository,
    drive_git_service::DriveGitService,
    eas_dispatch::{self, EasDispatchService},
    ews_dispatch::{EwsDispatchService, EwsHost},
    exchange_protocol_router::{
        EasSession, Endpoint, ExchangeProtocolRouter, GitRepository, ProtocolHost,
    },
    mapi_dispatch::{self as mapi, MapiDispatchService},
    mapi_http_handler::ValidatedRequest,
    oab_handler::OabHandler,
    Body, RequestContext,
};
use setjoin_http_wire::{
    autodiscover::Settings, eas_provision::State, ews_soap, mapi_http, response,
};
use tokio::sync::Mutex;

use crate::{ExchangeDenial, ExchangeHostProvider, ExchangeSession};
use ExchangeDenial::{Forbidden, Unauthorized};

/// Both keys come from the backend. The credential's original grant and
/// the current permission must be looked up independently on every call.
pub struct ServiceGrant<H> {
    pub authenticated: AuthorityKey,
    pub current: AuthorityKey,
    pub host: H,
}

/// Resolve the token's protocol entitlement, including scope and any device,
/// transport or exact repository binding. Return None for missing services,
/// denied targets or lookup failures. Never grant access from `sub` alone.
pub trait ExchangeBackend: Send + Sync {
    type Host: ServiceHost;

    fn resolve<'a>(
        &'a self,
        endpoint: Endpoint<'a>,
        actor: ActorId,
        claims: &'a Value,
        ctx: &'a RequestContext,
    ) -> AuthFuture<'a, Option<ServiceGrant<Self::Host>>>;
}

/// The backend retains the session for this authenticated transport only.
/// Invalidate it on revocation and disconnect. Client correlation IDs are
/// never session identifiers.
pub struct MapiBinding<'a> {
    pub mailbox_dn: &'a str,
    pub scope: mapi::Scope<'a>,
    pub session: &'a Mutex<mapi::Session<'static>>,
}

pub type DeviceBinding<'a> = (
    eas_dispatch::Binding<'a>,
    eas_dispatch::Session<'a, 'static>,
);

/// Supply only the admitted endpoint's operations. Recheck operation targets
/// in their owning transactions. Keep the device locked through publication.
/// ProtocolHost views must use the same device, publication and repository
/// snapshots as the services and allow repeated lookups before execution.
pub trait ServiceHost: ProtocolHost + Send + Sync + 'static {
    type Ews: EwsHost;
    type Git: Repository + Sync;

    fn directory(&self) -> Option<MailboxSettings<'_>> {
        None
    }
    fn ews_backend(&self) -> Option<&Self::Ews> {
        None
    }
    fn repository_backend(&self) -> Option<&Self::Git> {
        None
    }
    fn device(&mut self) -> Option<DeviceBinding<'_>> {
        None
    }
    fn transport(&self) -> Option<MapiBinding<'_>> {
        None
    }
    fn execute<'a>(
        &'a self,
        _principal: &'a MailboxPrincipal,
        _scope: mapi::Scope<'a>,
        _operation: mapi::Operation<'a>,
    ) -> AuthFuture<'a, Result<mapi::Reply<'static>, mapi::DispatchError>> {
        Box::pin(async { Err(mapi::DispatchError::Forbidden) })
    }
}

/// Install with `Gateway::with_exchange_host_provider`. Enabling a surface
/// never installs a grant. `AuthAuthority` supports Bearer introspection only.
pub struct ServiceExchangeHostProvider<B> {
    authority: Option<Arc<dyn AuthAuthority>>,
    backend: Option<Arc<B>>,
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let (scheme, token) = values.next()?.to_str().ok()?.split_once(' ')?;
    let data = token.trim_end_matches('=');
    let valid = values.next().is_none()
        && scheme.eq_ignore_ascii_case("Bearer")
        && !data.is_empty()
        && data
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b));
    valid.then_some(token)
}

impl<B: ExchangeBackend> ServiceExchangeHostProvider<B> {
    pub fn new(authority: Option<Arc<dyn AuthAuthority>>, backend: Option<Arc<B>>) -> Self {
        Self { authority, backend }
    }

    async fn admit(
        &self,
        endpoint: Endpoint<'_>,
        headers: &HeaderMap,
        ctx: &RequestContext,
    ) -> Result<ServiceGrant<B::Host>, ExchangeDenial> {
        let token = bearer(headers).ok_or(Unauthorized)?;
        let claims = self
            .authority
            .as_ref()
            .ok_or(Unauthorized)?
            .introspect_token(token)
            .await
            .map_err(|_| Unauthorized)?;
        if claims["active"] != true
            || claims["aud"] != "mailserver-gateway"
            || claims["token_type"] != "Bearer"
        {
            return Err(Unauthorized);
        }
        let actor = claims["sub"]
            .as_str()
            .and_then(|id| id.parse().ok())
            .and_then(|id| ActorId::new(id).ok())
            .ok_or(Unauthorized)?;
        let grant = self
            .backend
            .as_ref()
            .ok_or(Forbidden)?
            .resolve(endpoint, actor, &claims, ctx)
            .await
            .ok_or(Forbidden)?;
        let key = grant.authenticated;
        if key.actor != actor
            || key.generation == Generation(0)
            || key.check_current(grant.current).is_err()
        {
            return Err(Forbidden);
        }
        let host = &grant.host;
        match endpoint {
            Endpoint::InfoRefs(mount) | Endpoint::LfsBatch(mount) => {
                let repo = host.repository_backend().ok_or(Forbidden)?;
                if !matches!(key.scope, ResourceScope::Drive(_))
                    || repo.mount() != mount
                    || repo.format() != ObjectFormat::Sha256
                    || key
                        .check_current(repo.live_grant().ok_or(Forbidden)?.access.current)
                        .is_err()
                {
                    return Err(Forbidden);
                }
            }
            _ => {
                let p = host.mailbox().ok_or(Forbidden)?;
                if p.actor() != actor
                    || ResourceScope::Mailbox(p.mailbox()) != key.scope
                    || p.generation() != key.generation
                {
                    return Err(Forbidden);
                }
                match endpoint {
                    Endpoint::Autodiscover | Endpoint::Oab(_) => {
                        let settings = host.directory().ok_or(Forbidden)?;
                        if p.require_read().is_err()
                            || settings.scope.mailbox != p.mailbox()
                            || settings.scope.tenant_id <= 0
                            || settings.scope.email != settings.discovery.email
                            || (matches!(endpoint, Endpoint::Oab(_))
                                && (settings.book.is_none()
                                    || !settings.abp_id.is_some_and(|id| id > 0)))
                        {
                            return Err(Forbidden);
                        }
                    }
                    Endpoint::Ews => {
                        let live = host
                            .ews_backend()
                            .ok_or(Forbidden)?
                            .current_authority(p)
                            .await
                            .ok_or(Forbidden)?;
                        key.check_current(live).map_err(|_| Forbidden)?;
                    }
                    Endpoint::Mapi
                        if host.transport().ok_or(Forbidden)?.mailbox_dn.is_empty()
                            || p.require_read().is_err() =>
                    {
                        return Err(Forbidden);
                    }
                    _ => {}
                }
            }
        }
        Ok(grant)
    }

    /// Full-request dispatch for hosts that own the HTTP stream. The current
    /// ExchangeHostProvider callback itself receives headers only.
    pub async fn dispatch(
        &self,
        router: &ExchangeProtocolRouter,
        mut request: Request<Body>,
        ctx: &RequestContext,
        id: &str,
    ) -> Result<Response<Body>, ExchangeDenial> {
        let uri = request.uri().clone();
        let path = uri.path();
        let Some(endpoint) =
            ExchangeProtocolRouter::recognize(path).filter(|_| router.matches(path))
        else {
            return Ok(response::empty_response(
                StatusCode::NOT_FOUND,
                ctx.identity.proto,
                id,
            ));
        };
        request.headers_mut().remove(COOKIE);
        let mut grant = self.admit(endpoint, request.headers(), ctx).await?;
        let host = &mut grant.host;
        Ok(match endpoint {
            Endpoint::Autodiscover | Endpoint::Oab(_) => {
                let settings = host.directory().ok_or(Forbidden)?;
                AutodiscoverOabService { enabled: true }
                    .handle(request, host.mailbox(), ctx, id, |_| Some(settings))
                    .await
            }
            Endpoint::Ews => dispatch_ews(host, request, ctx, id).await?,
            Endpoint::Mapi => dispatch_mapi(host, grant.current, request).await?,
            Endpoint::Eas => {
                let (binding, session) = checked_device(host, grant.current)?;
                // This is the same singleton header introspected by admit.
                EasDispatchService { enabled: true }
                    .handle(
                        request,
                        |credential| match credential {
                            eas_dispatch::Credentials::Bearer(_) => Some(binding),
                            _ => None,
                        },
                        Some(session),
                    )
                    .await
            }
            Endpoint::InfoRefs(_) | Endpoint::LfsBatch(_) => DriveGitService {
                enabled: true,
                authenticated: Some(grant.authenticated),
            }
            .handle(request, host.repository_backend().ok_or(Forbidden)?)
            .await
            .map(full),
        })
    }
}

fn checked_device(
    host: &mut impl ServiceHost,
    key: AuthorityKey,
) -> Result<DeviceBinding<'_>, ExchangeDenial> {
    let (binding, session) = host.device().ok_or(Forbidden)?;
    if !matches!(key.scope, ResourceScope::Mailbox(m) if m.get() == binding.owner.mailbox_id)
        || key.actor.get() != binding.owner.user_id
        || binding.owner.tenant_id <= 0
        || binding.enrollment_generation == Generation(0)
        || binding.revocation_generation == Generation(0)
        || session.live_binding != Some(binding)
        || matches!(
            session.device.provisioner.state(),
            State::Denied | State::WipeAcked
        )
    {
        return Err(Forbidden);
    }
    Ok((binding, session))
}

async fn dispatch_ews(
    host: &impl ServiceHost,
    request: Request<Body>,
    ctx: &RequestContext,
    id: &str,
) -> Result<Response<Body>, ExchangeDenial> {
    Ok(EwsDispatchService { enabled: true }
        .handle(
            request,
            host.mailbox(),
            ctx,
            id,
            host.ews_backend().ok_or(Forbidden)?,
        )
        .await)
}

async fn dispatch_mapi(
    host: &impl ServiceHost,
    current: AuthorityKey,
    request: Request<Body>,
) -> Result<Response<Body>, ExchangeDenial> {
    let principal = host.mailbox().ok_or(Forbidden)?;
    let binding = host.transport().ok_or(Forbidden)?;
    let mut session = binding.session.lock().await;
    let admission = mapi::Admission {
        principal,
        current,
        mailbox_dn: binding.mailbox_dn,
        scope: binding.scope,
        session: &mut session,
    };
    Ok(MapiDispatchService { enabled: true }
        .dispatch(
            request,
            async move |_| Some(admission),
            async |p, scope, op| host.execute(p, scope, op).await,
        )
        .await)
}

fn full(bytes: Vec<u8>) -> Body {
    Full::new(Bytes::from(bytes))
        .map_err(|never| match never {})
        .boxed()
}

struct GatewayHost<H> {
    grant: ServiceGrant<H>,
    headers: HeaderMap,
    ctx: RequestContext,
}

impl<B: ExchangeBackend> ExchangeHostProvider for ServiceExchangeHostProvider<B> {
    fn authenticate<'a>(
        &'a self,
        endpoint: Endpoint<'a>,
        headers: &'a HeaderMap,
        ctx: &'a RequestContext,
    ) -> AuthFuture<'a, Result<ExchangeSession, ExchangeDenial>> {
        Box::pin(async move {
            let mut grant = self.admit(endpoint, headers, ctx).await?;
            match endpoint {
                Endpoint::Eas => {
                    checked_device(&mut grant.host, grant.current)?;
                    grant.host.eas().ok_or(Forbidden)?;
                }
                Endpoint::Oab(_) => {
                    let (_, policy) = grant.host.oab().ok_or(Forbidden)?;
                    if Some(policy) != grant.host.directory().ok_or(Forbidden)?.abp_id {
                        return Err(Forbidden);
                    }
                }
                Endpoint::InfoRefs(mount) | Endpoint::LfsBatch(mount) => {
                    grant.gateway_repository(mount).ok_or(Forbidden)?;
                }
                _ => {}
            }
            let mut headers = match endpoint {
                Endpoint::Ews | Endpoint::Mapi => headers.clone(),
                _ => HeaderMap::new(),
            };
            headers.remove(COOKIE);
            Ok(ExchangeSession {
                authenticated: grant.authenticated,
                current: grant.current,
                host: Box::new(GatewayHost {
                    grant,
                    headers,
                    ctx: ctx.clone(),
                }),
            })
        })
    }
}

impl<H: ServiceHost> ServiceGrant<H> {
    fn gateway_repository(&self, mount: &str) -> Option<GitRepository<'_>> {
        let repo = self.host.repository_backend()?;
        let live = repo.live_grant()?.access;
        let view = self.host.repository(mount)?;
        (repo.mount() == mount
            && view.authenticated == Some(self.authenticated)
            && view.access.current == self.current
            && live.current == self.current
            && (!view.access.can_write || live.can_write))
            .then_some(view)
    }
}

impl<H: ServiceHost> GatewayHost<H> {
    // These callbacks run only after the router has validated the POST and
    // bounded the entity. Keep all original framing and correlation headers.
    fn post(&self, path: &'static str, body: Vec<u8>) -> Request<Body> {
        let mut request = Request::new(full(body));
        *request.method_mut() = hyper::Method::POST;
        *request.uri_mut() = hyper::Uri::from_static(path);
        *request.headers_mut() = self.headers.clone();
        request
    }
}

impl<H: ServiceHost> ProtocolHost for GatewayHost<H> {
    fn mailbox(&self) -> Option<&MailboxPrincipal> {
        self.grant.host.mailbox()
    }
    fn autodiscover(&self) -> Option<Settings<'_>> {
        Some(self.grant.host.directory()?.discovery)
    }
    fn oab(&self) -> Option<(&OabHandler<'_>, i64)> {
        self.grant.host.oab()
    }
    fn eas(&mut self) -> Option<EasSession<'_>> {
        self.grant.host.eas()
    }
    fn repository(&self, mount: &str) -> Option<GitRepository<'_>> {
        self.grant.gateway_repository(mount)
    }
    fn ews<'a>(
        &'a self,
        _: &'a MailboxPrincipal,
        _: ews_soap::Operation,
        body: Vec<u8>,
    ) -> AuthFuture<'a, Option<Response<Body>>> {
        Box::pin(async move {
            let request = self.post("/EWS/Exchange.asmx", body);
            let id = response::request_id(
                self.headers.get("x-request-id"),
                setjoin_http_adapters::jmap::random().unwrap_or_default(),
            );
            Some(
                dispatch_ews(&self.grant.host, request, &self.ctx, &id)
                    .await
                    .unwrap_or_else(|_| {
                        response::empty_response(
                            StatusCode::FORBIDDEN,
                            self.ctx.identity.proto,
                            &id,
                        )
                    }),
            )
        })
    }
    fn mapi<'a>(
        &'a self,
        _: &'a MailboxPrincipal,
        request: ValidatedRequest<'a>,
    ) -> AuthFuture<'a, Result<Vec<u8>, mapi_http::Error>> {
        Box::pin(async move {
            let post = self.post("/mapi/emsmdb/", mapi_http::encode_request(&request.frame)?);
            let reply = dispatch_mapi(&self.grant.host, self.grant.current, post)
                .await
                .map_err(|_| mapi_http::Error::UnsupportedRequestType)?;
            if !reply.status().is_success() {
                return Err(mapi_http::Error::UnsupportedRequestType);
            }
            let bytes = reply
                .into_body()
                .collect()
                .await
                .map_err(|_| mapi_http::Error::Truncated)?
                .to_bytes();
            Ok(bytes
                .strip_prefix(b"DONE\r\n\r\n")
                .ok_or(mapi_http::Error::Truncated)?
                .to_vec())
        })
    }
}

#[cfg(test)]
#[path = "../tests/exchange_service_host.rs"]
mod tests;
