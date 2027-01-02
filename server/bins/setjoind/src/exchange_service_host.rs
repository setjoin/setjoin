//! Request-scoped Exchange and Drive Git services. Production and explicit
//! service hosts share full HTTP dispatch after independent admission.
#![forbid(unsafe_code)]

use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{AUTHORIZATION, CONTENT_LENGTH, COOKIE, TRANSFER_ENCODING};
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
    exchange_protocol_router::{Endpoint, ExchangeAuth, ExchangeProtocolRouter, ProtocolHost},
    mapi_dispatch as mapi,
    mapi_http_handler::ValidatedRequest,
    Body, RequestContext,
};
use setjoin_http_wire::{
    autodiscover::Settings, eas_provision::State, ews_soap, mapi_http, mapi_nspi, response,
};
use setjoin_identity::exchange_auth_profile::{AuthMechanism, ExchangeProtocol, Transport};

use crate::{ExchangeDenial, ExchangeHostProvider, ExchangeSession};
pub use mapi::MapiBinding;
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
/// The production implementation requires a sealed PolicyGate admission.
/// Explicit introspection providers retain their JSON claims contract.
pub trait ExchangeBackend<Claims = Value>: Send + Sync {
    type Host: ServiceHost;

    fn resolve<'a>(
        &'a self,
        endpoint: Endpoint<'a>,
        actor: ActorId,
        claims: &'a Claims,
        ctx: &'a RequestContext,
    ) -> AuthFuture<'a, Option<ServiceGrant<Self::Host>>>;
}

pub type DeviceBinding<'a> = (
    eas_dispatch::Binding<'a>,
    eas_dispatch::Session<'a, 'static>,
);

/// Supply only the admitted endpoint's operations. Recheck operation targets
/// in their owning transactions. Keep the device locked through publication.
/// Keep the admitted principal and service bindings stable across lookups.
/// Explicit gateway hosts must implement `ProtocolHost::exchange_auth` using
/// the verified Bearer metadata from `resolve`, trusted route and TLS policy,
/// and an independent live read for the exact session and protocol.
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

/// Preserve the request stream when erasing an explicitly supplied backend.
pub(crate) trait ExchangeService: Send + Sync {
    fn dispatch_request<'a>(
        &'a self,
        endpoint: Endpoint<'a>,
        request: Request<Body>,
        ctx: &'a RequestContext,
        id: String,
    ) -> AuthFuture<'a, Result<Response<Body>, ExchangeDenial>>;
}

pub(crate) fn bearer(headers: &HeaderMap) -> Option<&str> {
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
        if key.actor != actor || !grant.is_current() {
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
                let p = grant.checked_mailbox().ok_or(Forbidden)?;
                match endpoint {
                    Endpoint::Autodiscover | Endpoint::Oab(_) => {
                        grant.checked_directory(p, endpoint).ok_or(Forbidden)?;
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
                    Endpoint::Eas => {
                        if p.require_owner().is_err()
                            || p.impersonator().is_some()
                            || p.agent_grant_id().is_some()
                        {
                            return Err(Forbidden);
                        }
                    }
                    Endpoint::Mapi => {
                        if host.transport().ok_or(Forbidden)?.mailbox_dn.is_empty() {
                            return Err(Forbidden);
                        }
                    }
                    Endpoint::InfoRefs(_) | Endpoint::LfsBatch(_) => return Err(Forbidden),
                }
            }
        }
        Ok(grant)
    }

    /// Full-request dispatch for hosts that own the HTTP stream. Pass the
    /// listener's validated HTTP request ID.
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
        if endpoint == Endpoint::Autodiscover {
            router.restrict_discovery(&mut request);
        }
        let reply = self
            .dispatch_request(endpoint, request, ctx, id.to_owned())
            .await?;
        Ok(crate::exchange_protocols::with_request_id(reply, id))
    }
}

impl<B: ExchangeBackend> ExchangeService for ServiceExchangeHostProvider<B> {
    fn dispatch_request<'a>(
        &'a self,
        endpoint: Endpoint<'a>,
        request: Request<Body>,
        ctx: &'a RequestContext,
        id: String,
    ) -> AuthFuture<'a, Result<Response<Body>, ExchangeDenial>> {
        Box::pin(async move {
            let mut grant = self.admit(endpoint, request.headers(), ctx).await?;
            grant.dispatch(endpoint, request, ctx, id).await
        })
    }
}

impl<H: ServiceHost> ServiceGrant<H> {
    fn is_current(&self) -> bool {
        self.authenticated.generation != Generation(0)
            && self.authenticated.check_current(self.current).is_ok()
    }

    // Check the exact principal handed to the adapter. A service can expose
    // a different binding between admission and a later callback.
    fn checked_mailbox(&self) -> Option<&MailboxPrincipal> {
        let p = self.host.mailbox()?;
        let key = self.authenticated;
        (self.is_current()
            && p.actor() == key.actor
            && ResourceScope::Mailbox(p.mailbox()) == key.scope
            && p.generation() == key.generation
            && p.require_read().is_ok())
        .then_some(p)
    }

    fn checked_directory(
        &self,
        p: &MailboxPrincipal,
        endpoint: Endpoint<'_>,
    ) -> Option<MailboxSettings<'_>> {
        let settings = self.host.directory()?;
        if settings.scope.mailbox != p.mailbox()
            || settings.scope.tenant_id <= 0
            || settings.scope.email != settings.discovery.email
            || (matches!(endpoint, Endpoint::Oab(_))
                && (settings.book.is_none() || !settings.abp_id.is_some_and(|id| id > 0)))
        {
            return None;
        }
        Some(settings)
    }

    pub(crate) async fn dispatch(
        &mut self,
        endpoint: Endpoint<'_>,
        mut request: Request<Body>,
        ctx: &RequestContext,
        id: String,
    ) -> Result<Response<Body>, ExchangeDenial> {
        if !self.is_current()
            || ExchangeProtocolRouter::recognize(request.uri().path()) != Some(endpoint)
        {
            return Err(Forbidden);
        }
        request.extensions_mut().insert(self.authenticated);
        Ok(match endpoint {
            Endpoint::Autodiscover | Endpoint::Oab(_) => {
                let p = self.checked_mailbox().ok_or(Forbidden)?;
                let settings = self.checked_directory(p, endpoint).ok_or(Forbidden)?;
                AutodiscoverOabService { enabled: true }
                    .handle(request, Some(p), ctx, &id, |_| Some(settings))
                    .await
            }
            Endpoint::Ews => {
                let p = self.checked_mailbox().ok_or(Forbidden)?;
                dispatch_ews(&self.host, p, request, ctx, &id).await?
            }
            Endpoint::Mapi => {
                let p = self.checked_mailbox().ok_or(Forbidden)?;
                dispatch_mapi(&self.host, p, self.current, request).await?
            }
            Endpoint::Eas => {
                self.checked_mailbox().ok_or(Forbidden)?;
                let (binding, session) = checked_device(&mut self.host, self.current)?;
                // This is the same singleton header verified during admission.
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
                authenticated: Some(self.authenticated),
            }
            .handle(request, self.host.repository_backend().ok_or(Forbidden)?)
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
    // Device::binding is private. EasDispatchService::handle compares it to
    // this exact binding before parsing the query or dispatching any command.
    if !matches!(key.scope, ResourceScope::Mailbox(m) if m.get() == binding.owner.mailbox_id)
        || key.actor.get() != binding.owner.user_id
        || binding.owner.tenant_id <= 0
        || !(1..=32).contains(&binding.device_id.len())
        || !binding.device_id.bytes().all(|b| b.is_ascii_alphanumeric())
        || binding.enrollment_generation == Generation(0)
        || binding.revocation_generation == Generation(0)
        || session.live_binding != Some(binding)
        || session
            .gal_scope
            .is_some_and(|scope| scope.tenant_id != binding.owner.tenant_id)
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
    principal: &MailboxPrincipal,
    request: Request<Body>,
    ctx: &RequestContext,
    id: &str,
) -> Result<Response<Body>, ExchangeDenial> {
    // Check Send at the EWS boundary so the gateway connection task does not
    // have to resolve the entire nested database future through every route.
    let service = EwsDispatchService { enabled: true };
    let response: AuthFuture<'_, Response<Body>> = Box::pin(service.handle(
        request,
        Some(principal),
        ctx,
        id,
        host.ews_backend().ok_or(Forbidden)?,
    ));
    Ok(response.await)
}

async fn dispatch_mapi(
    host: &impl ServiceHost,
    principal: &MailboxPrincipal,
    current: AuthorityKey,
    request: Request<Body>,
) -> Result<Response<Body>, ExchangeDenial> {
    let binding = host.transport().ok_or(Forbidden)?;
    Ok(binding
        .dispatch(request, principal, current, async |p, scope, op| {
            host.execute(p, scope, op).await
        })
        .await)
}

fn full(bytes: Vec<u8>) -> Body {
    Full::new(Bytes::from(bytes))
        .map_err(|never| match never {})
        .boxed()
}

struct GatewayHost<H> {
    grant: ServiceGrant<H>,
    endpoint: Endpoint<'static>,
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
            let endpoint = match endpoint {
                Endpoint::Ews => Endpoint::Ews,
                Endpoint::Mapi => Endpoint::Mapi,
                Endpoint::Autodiscover => Endpoint::Autodiscover,
                // These protocols must use ServiceExchangeHostProvider::dispatch.
                // Only EasDispatchService sees DeviceId and enforces device
                // policy, evidence, wipe state and the version floor together.
                Endpoint::Eas => return Err(Forbidden),
                // AutodiscoverOabService calls PublishedBook::download to
                // enforce both tenant_id and abp_id.
                Endpoint::Oab(_) => return Err(Forbidden),
                // DriveGitService and DriveGitRepoAdapter recheck revocation
                // after buffering and before publication, validate SHA-256
                // ref OIDs and enforce the LFS batch checks.
                Endpoint::InfoRefs(_) | Endpoint::LfsBatch(_) => return Err(Forbidden),
            };
            let grant = self.admit(endpoint, headers, ctx).await?;
            Ok(grant.gateway_session(endpoint, headers, ctx))
        })
    }
}

impl<H: ServiceHost> ServiceGrant<H> {
    fn gateway_session(
        self,
        endpoint: Endpoint<'static>,
        headers: &HeaderMap,
        ctx: &RequestContext,
    ) -> ExchangeSession {
        let mut headers = if endpoint == Endpoint::Autodiscover {
            HeaderMap::new()
        } else {
            headers.clone()
        };
        headers.remove(COOKIE);
        ExchangeSession {
            authenticated: self.authenticated,
            current: self.current,
            host: Box::new(GatewayHost {
                grant: self,
                endpoint,
                headers,
                ctx: ctx.clone(),
            }),
        }
    }
}

impl<H: ServiceHost> GatewayHost<H> {
    // The router has dechunked the entity and MAPI can re-encode it. The
    // buffered body supplies its own length. Preserve correlation headers.
    fn post(&self, path: &'static str, body: Vec<u8>) -> Request<Body> {
        let mut headers = self.headers.clone();
        headers.remove(TRANSFER_ENCODING);
        headers.remove(CONTENT_LENGTH);
        let mut request = Request::new(full(body));
        *request.method_mut() = hyper::Method::POST;
        *request.uri_mut() = hyper::Uri::from_static(path);
        *request.headers_mut() = headers;
        request
    }
}

// The wire error has no authorization variant. Denials and unexpected
// statuses fail as InvalidStatus. MapiHttpHandler returns HTTP 500 for any
// callback error and never publishes the rejected payload.
fn mapi_error(status: StatusCode) -> mapi_http::Error {
    match status {
        StatusCode::PAYLOAD_TOO_LARGE | StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE => {
            mapi_http::Error::LimitExceeded
        }
        StatusCode::BAD_REQUEST | StatusCode::UNSUPPORTED_MEDIA_TYPE => {
            mapi_http::Error::InvalidHeader
        }
        StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED => {
            mapi_http::Error::UnsupportedRequestType
        }
        _ => mapi_http::Error::InvalidStatus,
    }
}

impl<H: ServiceHost> ProtocolHost for GatewayHost<H> {
    fn exchange_auth(&mut self, protocol: ExchangeProtocol) -> Option<ExchangeAuth<'_>> {
        let host = &mut self.grant.host;
        let tenant = match (self.endpoint, protocol) {
            (Endpoint::Autodiscover, ExchangeProtocol::Autodiscover) => {
                host.directory()?.scope.tenant_id
            }
            (Endpoint::Ews, ExchangeProtocol::Ews) => {
                let principal = host.mailbox()?;
                let scope = host.ews_backend()?.mailbox_scope(principal)?;
                if scope.mailbox != principal.mailbox() {
                    return None;
                }
                scope.tenant_id
            }
            (Endpoint::Mapi, ExchangeProtocol::MapiHttp | ExchangeProtocol::Nspi) => {
                host.transport()?.scope.context.tenant_id()
            }
            _ => return None,
        };
        let mut auth = host.exchange_auth(protocol)?;
        if self.ctx.identity.proto != "https" {
            auth.transport = Transport::PlaintextOrUnverified;
        }
        // Never replace a newer revocation with the grant captured at admission.
        // A missing live pair lets the router apply policy and evict the session.
        let current = self.grant.current;
        auth.live = auth.live.and_then(|(principal, live)| {
            (auth.profile.tenant_id == tenant
                && auth.session?.mechanism == AuthMechanism::OAuth2Bearer
                && current.check_current(live).is_ok())
            .then_some((principal, current))
        });
        Some(auth)
    }

    fn mailbox(&self) -> Option<&MailboxPrincipal> {
        self.grant.checked_mailbox()
    }
    fn autodiscover(&self) -> Option<Settings<'_>> {
        Some(
            self.grant
                .checked_directory(self.mailbox()?, Endpoint::Autodiscover)?
                .discovery,
        )
    }
    fn ews<'a>(
        &'a self,
        principal: &'a MailboxPrincipal,
        _: ews_soap::Operation,
        body: Vec<u8>,
    ) -> AuthFuture<'a, Option<Response<Body>>> {
        Box::pin(async move {
            if self.mailbox()? != principal {
                return None;
            }
            let request = self.post("/EWS/Exchange.asmx", body);
            let random = setjoin_http_adapters::jmap::random()?;
            let id = response::request_id(self.headers.get("x-request-id"), random);
            Some(
                dispatch_ews(&self.grant.host, principal, request, &self.ctx, &id)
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
    fn nspi(&self) -> Option<(AuthorityKey, MapiBinding<'_>)> {
        self.mailbox()?;
        Some((self.grant.current, self.grant.host.transport()?))
    }
    fn execute_nspi<'a>(
        &'a self,
        principal: &'a MailboxPrincipal,
        scope: mapi::Scope<'a>,
        request: mapi_nspi::Request,
    ) -> AuthFuture<'a, Result<mapi::Reply<'static>, mapi::DispatchError>> {
        if self.mailbox() != Some(principal)
            || self.grant.host.transport().is_none_or(|b| b.scope != scope)
        {
            return Box::pin(async { Err(mapi::DispatchError::Forbidden) });
        }
        self.grant
            .host
            .execute(principal, scope, mapi::Operation::Directory(request))
    }
    fn mapi_execute_binding(&self) -> Option<(AuthorityKey, MapiBinding<'_>)> {
        self.mailbox()?;
        Some((self.grant.current, self.grant.host.transport()?))
    }
    fn execute_mapi<'a>(
        &'a self,
        principal: &'a MailboxPrincipal,
        scope: mapi::Scope<'a>,
        operation: mapi::Operation<'a>,
    ) -> AuthFuture<'a, Result<mapi::Reply<'static>, mapi::DispatchError>> {
        if self.mailbox() != Some(principal)
            || !matches!(
                operation,
                mapi::Operation::Execute { .. } | mapi::Operation::FreeBusy { .. }
            )
        {
            return Box::pin(async { Err(mapi::DispatchError::Forbidden) });
        }
        self.grant.host.execute(principal, scope, operation)
    }
    fn mapi<'a>(
        &'a self,
        principal: &'a MailboxPrincipal,
        request: ValidatedRequest<'a>,
    ) -> AuthFuture<'a, Result<Vec<u8>, mapi_http::Error>> {
        Box::pin(async move {
            if self.mailbox() != Some(principal)
                || matches!(request.frame.body, mapi_http::Request::Execute { .. })
            {
                return Err(mapi_http::Error::InvalidStatus);
            }
            let post = self.post("/mapi/emsmdb/", mapi_http::encode_request(&request.frame)?);
            let reply = dispatch_mapi(&self.grant.host, principal, self.grant.current, post)
                .await
                .map_err(|_| mapi_http::Error::InvalidStatus)?;
            if !reply.status().is_success() {
                return Err(mapi_error(reply.status()));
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
