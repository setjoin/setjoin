//! Opt-in Exchange and Drive Git dispatch. The host supplies request-scoped
//! grants and operations. A route match never establishes identity or access.
#![forbid(unsafe_code)]

use std::future::ready;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Body as _;
use hyper::header::{HeaderValue, ALLOW, AUTHORIZATION, WWW_AUTHENTICATE};
use hyper::{Method, Request, Response, StatusCode};
use serde_json::Value;
use setjoin_authz::{auth_authority::AuthFuture, principals::MailboxPrincipal};
use setjoin_contracts::authority::{AuthorityKey, ResourceScope};
use setjoin_contracts::ids::{parse_nonzero_uuid, Generation};
use setjoin_http_wire::{
    autodiscover::{PublishedProtocols, Settings},
    autodiscover_conformance::is_v2_path,
    eas_sync::DeviceState,
    ews_soap::Operation,
    input::read_body,
    mapi_http, mapi_nspi,
    response::empty_response,
    wbxml::Node,
};
use setjoin_identity::exchange_auth_profile::{
    AuthMechanism, AuthProfile, ExchangeProtocol, LivePrincipal, Request as AuthRequest, Transport,
    VerifiedSession,
};

use crate::autodiscover_handler::{restrict_discovery, AutodiscoverHandler};
use crate::drive_git_handler::{
    lfs_content_type, DriveGitHandler, GitRef, LfsBatch, RepositoryAccess, MAX_BODY_BYTES,
};
use crate::eas_handler::{EasHandler, MailboxCommand};
use crate::ews_handler::EwsHandler;
use crate::mapi_dispatch as mapi;
use crate::mapi_http_handler::{refusal, MapiHttpHandler, ValidatedRequest};
use crate::oab_handler::{basename, OabHandler};
use crate::{Body, RequestContext};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProtocolSurfaceFlags {
    pub autodiscover: bool,
    pub ews: bool,
    pub eas: bool,
    pub mapi_http: bool,
    pub oab: bool,
    pub drive_git: bool,
}

impl ProtocolSurfaceFlags {
    pub const ALL: Self = Self {
        autodiscover: true,
        ews: true,
        eas: true,
        mapi_http: true,
        oab: true,
        drive_git: true,
    };
}

#[derive(Clone, Default)]
pub struct ExchangeProtocolRouter {
    pub flags: ProtocolSurfaceFlags,
}

pub type EasExecute<'a> = Box<dyn FnOnce(MailboxCommand<'_>) -> Option<Vec<Node<'a>>> + Send + 'a>;
pub type LfsResolve<'a> = Box<dyn FnOnce(&LfsBatch) -> Result<Vec<Value>, StatusCode> + Send + 'a>;

/// The host serializes and commits this device snapshot with its mailbox effects.
pub struct EasSession<'a> {
    pub device: &'a mut DeviceState,
    pub collections: &'a [&'a str],
    pub execute: EasExecute<'a>,
}

/// Live access and refs for one exact, case-sensitive Git mount.
pub struct GitRepository<'a> {
    pub authenticated: Option<AuthorityKey>,
    pub access: RepositoryAccess,
    pub refs: &'a [GitRef<'a>],
    pub resolve: LfsResolve<'a>,
}

/// Trusted inputs for one request. The profile selects the route tenant.
/// The live principal and grant must come from a fresh, independent read for
/// the verified session. Return no live pair if either lookup fails.
pub struct ExchangeAuth<'a> {
    pub profile: AuthProfile<'a>,
    pub transport: Transport,
    pub session: Option<VerifiedSession<'a>>,
    pub live: Option<(LivePrincipal<'a>, AuthorityKey)>,
    /// Invalidate only this verified session's retained transport/device state.
    pub evict: Box<dyn FnOnce() + Send + 'a>,
}

impl ExchangeAuth<'_> {
    fn authorize(
        self,
        protocol: ExchangeProtocol,
        request: &Request<Body>,
        ctx: &RequestContext,
    ) -> Result<(i64, AuthorityKey), StatusCode> {
        let transport = if ctx.identity.proto == "https" {
            self.transport
        } else {
            Transport::PlaintextOrUnverified
        };
        // A challenge would invite credentials on a disallowed route or transport.
        if self.profile.tenant_id <= 0
            || !self.profile.tenant_enabled
            || !self.profile.protocol_enabled
            || self.profile.protocol != protocol
            || transport != Transport::VerifiedTls12OrLater
        {
            return Err(StatusCode::FORBIDDEN);
        }
        let input = AuthRequest {
            protocol,
            mechanism: mechanism(request).ok_or(StatusCode::UNAUTHORIZED)?,
            transport,
        };
        let now = u64::try_from(jiff::Timestamp::now().as_second())
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
        let result = self.profile.authorize(
            input,
            self.session.as_ref(),
            self.live.as_ref().map(|(principal, _)| principal),
            now,
        );
        if let Err(status) = result {
            if status == StatusCode::UNAUTHORIZED && self.session.is_some() {
                (self.evict)();
            }
            return Err(status);
        }
        let (live, current) = self.live.ok_or(StatusCode::UNAUTHORIZED)?;
        let key = *request
            .extensions()
            .get::<AuthorityKey>()
            .ok_or(StatusCode::UNAUTHORIZED)?;
        if key.actor != live.user_id
            || !matches!(key.scope, ResourceScope::Mailbox(_))
            || key.generation == Generation(0)
            || key.check_current(current).is_err()
        {
            (self.evict)();
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok((live.tenant_id, key))
    }
}

// Only classify the singleton credential. The host verifies the actual token
// or handshake, and AuthProfile binds its mechanism to this request.
fn mechanism(request: &Request<Body>) -> Option<AuthMechanism> {
    let mut values = request.headers().get_all(AUTHORIZATION).iter();
    let (scheme, token) = values.next()?.to_str().ok()?.split_once(' ')?;
    if values.next().is_some()
        || token.is_empty()
        || token.bytes().any(|b| b.is_ascii_whitespace() || b == b',')
    {
        return None;
    }
    if scheme.eq_ignore_ascii_case("Bearer") {
        Some(AuthMechanism::OAuth2Bearer)
    } else if scheme.eq_ignore_ascii_case("Basic") {
        Some(AuthMechanism::BasicOverTls)
    } else if scheme.eq_ignore_ascii_case("Negotiate") || scheme.eq_ignore_ascii_case("NTLM") {
        Some(AuthMechanism::NegotiateNtlm)
    } else {
        None
    }
}

/// Implement only the admitted protocols. Supply verified settings, grants and
/// principals independently of request fields. Authorize each operation again
/// against its actual target, including MAPI session handles and LFS objects.
pub trait ProtocolHost {
    /// Bind the exact Authorization credential, negotiated TLS and route policy
    /// to this request. Never reuse a prior operation's live snapshot.
    fn exchange_auth(&mut self, _protocol: ExchangeProtocol) -> Option<ExchangeAuth<'_>> {
        None
    }

    fn autodiscover(&self) -> Option<Settings<'_>> {
        None
    }

    fn mailbox(&self) -> Option<&MailboxPrincipal> {
        None
    }

    fn ews<'a>(
        &'a self,
        _principal: &'a MailboxPrincipal,
        _operation: Operation,
        _body: Vec<u8>,
    ) -> AuthFuture<'a, Option<Response<Body>>> {
        Box::pin(ready(None))
    }

    fn mapi<'a>(
        &'a self,
        _principal: &'a MailboxPrincipal,
        _request: ValidatedRequest<'a>,
    ) -> AuthFuture<'a, Result<Vec<u8>, mapi_http::Error>> {
        Box::pin(ready(Err(mapi_http::Error::UnsupportedRequestType)))
    }

    /// Retained Execute hosts supply a transport and typed backend operations.
    /// Byte-only hosts have no authority to retire other incoming handles.
    fn mapi_execute_binding(&self) -> Option<(AuthorityKey, mapi::MapiBinding<'_>)> {
        None
    }

    fn execute_mapi<'a>(
        &'a self,
        _principal: &'a MailboxPrincipal,
        _scope: mapi::Scope<'a>,
        _operation: mapi::Operation<'a>,
    ) -> AuthFuture<'a, Result<mapi::Reply<'static>, mapi::DispatchError>> {
        Box::pin(ready(Err(mapi::DispatchError::Forbidden)))
    }

    /// NSPI uses the transport's directory binding and live address book policy.
    fn nspi(&self) -> Option<(AuthorityKey, mapi::MapiBinding<'_>)> {
        None
    }

    fn execute_nspi<'a>(
        &'a self,
        _principal: &'a MailboxPrincipal,
        _scope: mapi::Scope<'a>,
        _request: mapi_nspi::Request,
    ) -> AuthFuture<'a, Result<mapi::Reply<'static>, mapi::DispatchError>> {
        Box::pin(ready(Err(mapi::DispatchError::Forbidden)))
    }

    fn eas(&mut self) -> Option<EasSession<'_>> {
        None
    }

    /// Pair a trusted publication with the caller's live address book policy.
    fn oab(&self) -> Option<(&OabHandler<'_>, i64)> {
        None
    }

    /// Look up the exact raw mount (e.g. "/git/team/project.git"). Never
    /// substitute a default repository when the requested mount is unknown.
    fn repository(&self, _mount: &str) -> Option<GitRepository<'_>> {
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Endpoint<'a> {
    Autodiscover,
    Ews,
    Eas,
    Mapi,
    /// Complete raw tail, including any book GUID or tenant/policy prefix.
    Oab(&'a str),
    InfoRefs(&'a str),
    LfsBatch(&'a str),
}

fn is_discovery_helper(path: &str) -> bool {
    matches!(path.rsplit_once('/'), Some((mount, "scp" | "srv"))
        if mount.eq_ignore_ascii_case("/autodiscover"))
}

// Validate syntax only. The service must compare the original scope with
// the independently selected publication before serving any artifact.
fn is_oab_artifact(tail: &str) -> bool {
    fn valid_id(value: &str) -> bool {
        value.len() <= 19
            && !value.starts_with('0')
            && value.bytes().all(|b| b.is_ascii_digit())
            && value.parse::<i64>().is_ok()
    }

    let Some((scope, name)) = tail.rsplit_once('/') else {
        return basename(tail);
    };
    basename(name)
        && match scope.split_once('/') {
            Some((tenant, policy)) => valid_id(tenant) && valid_id(policy),
            None => scope.len() == 36 && parse_nonzero_uuid(scope).is_some(),
        }
}

impl ExchangeProtocolRouter {
    pub fn new(flags: ProtocolSurfaceFlags) -> Self {
        Self { flags }
    }

    pub fn matches(&self, path: &str) -> bool {
        self.endpoint(path).is_some()
    }

    /// Bound the URLs a full-request backend may publish after this router
    /// admits Autodiscover. A mailbox policy may narrow this selection further.
    pub fn restrict_discovery<B>(&self, request: &mut Request<B>) {
        restrict_discovery(
            request,
            PublishedProtocols {
                ews: self.flags.ews,
                oab: self.flags.oab,
                mapi_http: self.flags.mapi_http,
            },
        );
    }

    fn endpoint<'a>(&self, path: &'a str) -> Option<Endpoint<'a>> {
        Self::recognize(path).filter(|endpoint| match endpoint {
            Endpoint::Autodiscover => self.flags.autodiscover,
            Endpoint::Ews => self.flags.ews,
            Endpoint::Eas => self.flags.eas,
            Endpoint::Mapi => self.flags.mapi_http,
            Endpoint::Oab(_) => self.flags.oab,
            Endpoint::InfoRefs(_) | Endpoint::LfsBatch(_) => self.flags.drive_git,
        })
    }

    /// Reserve exact paths even when disabled, so an SPA cannot claim them.
    /// Never decode or collapse ambiguous segments.
    /// The query is left intact for the protocol's own parser.
    pub fn recognize(path: &str) -> Option<Endpoint<'_>> {
        if is_v2_path(path) {
            return Some(Endpoint::Autodiscover);
        }
        let raw = path.strip_prefix('/')?;
        if raw.contains(['%', '\\'])
            || raw.split('/').any(|s| matches!(s, "." | ".."))
            || path.contains("//")
        {
            return None;
        }
        if raw.eq_ignore_ascii_case("Microsoft-Server-ActiveSync") {
            return Some(Endpoint::Eas);
        }
        let (surface, tail) = raw.split_once('/')?;
        if surface.eq_ignore_ascii_case("autodiscover")
            && (tail.eq_ignore_ascii_case("autodiscover.xml")
                || tail.eq_ignore_ascii_case("autodiscover.svc")
                || is_discovery_helper(path))
        {
            return Some(Endpoint::Autodiscover);
        }
        if surface.eq_ignore_ascii_case("ews") && tail.eq_ignore_ascii_case("exchange.asmx") {
            return Some(Endpoint::Ews);
        }
        if mapi::Endpoint::from_path(path).is_some() {
            return Some(Endpoint::Mapi);
        }
        if surface.eq_ignore_ascii_case("oab") && is_oab_artifact(tail) {
            return Some(Endpoint::Oab(tail));
        }
        if surface == "git"
            && tail
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._~-".contains(&b))
        {
            if let Some(mount) = path.strip_suffix("/info/refs") {
                return (mount.len() > "/git".len()).then_some(Endpoint::InfoRefs(mount));
            }
            return path
                .strip_suffix("/info/lfs/objects/batch")
                .or_else(|| path.strip_suffix("/objects/batch"))
                .filter(|mount| mount.len() > "/git".len())
                .map(Endpoint::LfsBatch);
        }
        None
    }

    /// Disabled and unknown paths return the same empty 404 before method
    /// disclosure, host lookup or any body read.
    pub async fn dispatch(
        &self,
        mut request: Request<Body>,
        ctx: &RequestContext,
        request_id: &str,
        host: &mut (impl ProtocolHost + ?Sized),
    ) -> Response<Body> {
        let reject = |status| empty_response(status, ctx.identity.proto, request_id);
        let Some(endpoint) = self.endpoint(request.uri().path()) else {
            return reject(StatusCode::NOT_FOUND);
        };
        let protocol = match endpoint {
            Endpoint::Autodiscover => Some(ExchangeProtocol::Autodiscover),
            Endpoint::Ews => Some(ExchangeProtocol::Ews),
            Endpoint::Eas => Some(ExchangeProtocol::Eas),
            Endpoint::Mapi => match mapi::Endpoint::from_path(request.uri().path()) {
                Some(mapi::Endpoint::Directory) => Some(ExchangeProtocol::Nspi),
                Some(mapi::Endpoint::Mailbox) => Some(ExchangeProtocol::MapiHttp),
                None => return reject(StatusCode::NOT_FOUND),
            },
            Endpoint::Oab(_) => Some(ExchangeProtocol::Oab),
            Endpoint::InfoRefs(_) | Endpoint::LfsBatch(_) => None,
        };
        let mut mailbox = None;
        if let Some(protocol) = protocol {
            let deny = |status| {
                if endpoint == Endpoint::Mapi {
                    return refusal(status);
                }
                let mut reply = reject(status);
                if status == StatusCode::UNAUTHORIZED {
                    reply.headers_mut().insert(
                        WWW_AUTHENTICATE,
                        HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
                    );
                }
                reply
            };
            let admission = host
                .exchange_auth(protocol)
                .ok_or(StatusCode::UNAUTHORIZED)
                .and_then(|auth| auth.authorize(protocol, &request, ctx));
            let (tenant, key) = match admission {
                Ok(binding) => binding,
                Err(status) => return deny(status),
            };
            // Only full-request service dispatch has directory snapshots and
            // scoped publications. Never fall back to XML or a bare filename.
            if (endpoint == Endpoint::Autodiscover && is_discovery_helper(request.uri().path()))
                || matches!(endpoint, Endpoint::Oab(tail) if tail.contains('/'))
            {
                return reject(StatusCode::NOT_FOUND);
            }
            if !matches!(endpoint, Endpoint::Eas | Endpoint::Oab(_)) {
                let Some(principal) = host.mailbox() else {
                    return deny(StatusCode::UNAUTHORIZED);
                };
                if principal.actor() != key.actor
                    || ResourceScope::Mailbox(principal.mailbox()) != key.scope
                    || principal.generation() != key.generation
                {
                    return deny(StatusCode::UNAUTHORIZED);
                }
                if protocol == ExchangeProtocol::Nspi {
                    let Some((current, binding)) = host.nspi() else {
                        return deny(StatusCode::FORBIDDEN);
                    };
                    if key.check_current(current).is_err()
                        || binding.scope.context.tenant_id() != tenant
                    {
                        return deny(StatusCode::UNAUTHORIZED);
                    }
                    return binding
                        .dispatch(request, principal, current, async |p, scope, op| {
                            let mapi::Operation::Directory(input) = op else {
                                return Err(mapi::DispatchError::Forbidden);
                            };
                            host.execute_nspi(p, scope, input).await
                        })
                        .await;
                }
                if protocol == ExchangeProtocol::MapiHttp
                    && request
                        .headers()
                        .get("x-requesttype")
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|kind| kind.trim_ascii() == "Execute")
                {
                    if let Some((current, binding)) = host.mapi_execute_binding() {
                        if key.check_current(current).is_err()
                            || binding.scope.context.tenant_id() != tenant
                        {
                            return deny(StatusCode::UNAUTHORIZED);
                        }
                        return MapiHttpHandler { enabled: true }
                            .handle_execute(
                                request,
                                principal,
                                current,
                                binding,
                                async |p, scope, op| host.execute_mapi(p, scope, op).await,
                            )
                            .await;
                    }
                }
                mailbox = Some(principal);
            }
        }
        match endpoint {
            Endpoint::Autodiscover => {
                let Some(settings) = host.autodiscover() else {
                    return reject(StatusCode::NOT_FOUND);
                };
                self.restrict_discovery(&mut request);
                AutodiscoverHandler { enabled: true }
                    .handle(request, mailbox, &settings)
                    .await
            }
            Endpoint::Ews => {
                EwsHandler { enabled: true }
                    .handle(
                        request,
                        mailbox,
                        ctx,
                        request_id,
                        async |principal, op, body| {
                            host.ews(principal, op, body)
                                .await
                                .unwrap_or_else(|| reject(StatusCode::NOT_FOUND))
                        },
                    )
                    .await
            }
            Endpoint::Eas => {
                let Some(session) = host.eas() else {
                    return reject(StatusCode::NOT_FOUND);
                };
                EasHandler {
                    enabled: true,
                    collections: session.collections,
                }
                .handle(request, session.device, session.execute)
                .await
            }
            Endpoint::Mapi => {
                MapiHttpHandler { enabled: true }
                    .handle(request, mailbox, async |principal, op| {
                        host.mapi(principal, op).await
                    })
                    .await
            }
            Endpoint::Oab(filename) => {
                let Some((handler, policy)) = host.oab() else {
                    return reject(StatusCode::NOT_FOUND);
                };
                if !handler.admits(policy) {
                    return reject(StatusCode::NOT_FOUND);
                }
                if request.method() != Method::GET {
                    let mut reply = reject(StatusCode::METHOD_NOT_ALLOWED);
                    reply
                        .headers_mut()
                        .insert(ALLOW, HeaderValue::from_static("GET"));
                    return reply;
                }
                handler.get(Some(policy), filename)
            }
            Endpoint::InfoRefs(mount) | Endpoint::LfsBatch(mount) => {
                let Some(repo) = host.repository(mount) else {
                    return reject(StatusCode::NOT_FOUND);
                };
                // A repository may have its own current grant, but cannot
                // substitute another caller or space for the gateway session.
                if let (Some(session), Some(key)) = (
                    request.extensions().get::<AuthorityKey>(),
                    repo.authenticated,
                ) {
                    if key.check_current(*session).is_err() {
                        return reject(StatusCode::FORBIDDEN);
                    }
                }
                let handler = DriveGitHandler {
                    enabled: true,
                    authenticated: repo.authenticated,
                };
                // Only decide whether to poll the stream here. The endpoint
                // handler owns admission, challenges and method refusals.
                let admitted = repo.authenticated.is_some_and(|key| {
                    matches!(key.scope, ResourceScope::Drive(_))
                        && key.check_current(repo.access.current).is_ok()
                });
                let discovery = matches!(endpoint, Endpoint::InfoRefs(_));
                // Discovery requires an empty body. Never wait for more frames.
                if discovery
                    && admitted
                    && request.method() == Method::GET
                    && !request.body().is_end_stream()
                {
                    return reject(StatusCode::BAD_REQUEST);
                }
                let bytes = if !discovery
                    && admitted
                    && request.method() == Method::POST
                    && lfs_content_type(request.headers())
                {
                    match read_body(&mut request, MAX_BODY_BYTES).await {
                        Ok(bytes) => bytes,
                        Err(413) => return reject(StatusCode::PAYLOAD_TOO_LARGE),
                        Err(_) => return reject(StatusCode::BAD_REQUEST),
                    }
                } else {
                    Vec::new()
                };
                let request = request.map(|_| bytes.as_slice());
                let reply = if discovery {
                    handler.info_refs(&request, repo.access, repo.refs)
                } else {
                    handler.lfs_batch(&request, repo.access, repo.resolve)
                };
                reply.map(|bytes| {
                    Full::new(Bytes::from(bytes))
                        .map_err(|never| match never {})
                        .boxed()
                })
            }
        }
    }
}

#[cfg(test)]
#[path = "../tests/support/exchange_auth.rs"]
mod exchange_auth;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drive_git_handler::LFS_MEDIA_TYPE;
    use crate::response_projection::{context, REQUEST_ID};
    use hyper::header::{CONTENT_TYPE, ETAG};
    use serde_json::json;
    use setjoin_contracts::ids::{ActorId, MailboxId, SpaceId};
    use setjoin_http_wire::autodiscover::{build_get_user_settings_request, Endpoints};
    use setjoin_mailboxes::oab_v4::{AddressList, Download};

    const DISCOVERY: &str = "/Autodiscover/Autodiscover.svc";
    const EWS: &str = "/EWS/Exchange.asmx";
    const EAS: &str = "/Microsoft-Server-ActiveSync?Cmd=Provision&User=a%40example.org";
    const MAPI: &str = "/mapi/emsmdb/?MailboxId=a%40example.org";
    const NSPI: &str = "/mapi/nspi/";
    const OAB: &str = "/OAB/oab.xml";
    const BOOK: &str = "/OAB/12345678-9aBc-4def-8123-456789abcdef/oab.xml";
    const PATCH: &str = "/OAB/12/7/3.binpatch";
    const REFS: &str = "/git/team/App.git/info/refs?service=git-upload-pack";
    const BATCH: &str = "/git/team/App.git/info/lfs/objects/batch";

    fn key() -> AuthorityKey {
        AuthorityKey {
            actor: ActorId::new(1).unwrap(),
            scope: ResourceScope::Mailbox(MailboxId::new(2).unwrap()),
            generation: Generation(3),
        }
    }

    fn authenticated(mut request: Request<Body>) -> Request<Body> {
        request
            .headers_mut()
            .insert(AUTHORIZATION, HeaderValue::from_static("Bearer fixture"));
        request.extensions_mut().insert(key());
        request
    }

    #[derive(Default)]
    struct Host<'a> {
        device: Option<DeviceState>,
        revoked: bool,
        book: OabHandler<'a>,
    }

    impl ProtocolHost for Host<'_> {
        fn exchange_auth(&mut self, protocol: ExchangeProtocol) -> Option<ExchangeAuth<'_>> {
            let mut auth = exchange_auth::bearer(protocol, 1, key(), "session");
            if protocol == ExchangeProtocol::Eas {
                self.device.as_ref()?;
                auth.live.as_mut()?.0.session_revoked_at = self.revoked.then_some(101);
                auth.evict = Box::new(move || self.device = None);
            }
            Some(auth)
        }

        fn autodiscover(&self) -> Option<Settings<'_>> {
            let endpoints = Endpoints {
                server: "mail.example.org",
                ews_url: "https://mail.example.org/EWS/Exchange.asmx",
                oab_url: "https://mail.example.org/OAB/",
                mapi_mail_store_url: "https://mail.example.org/mapi/emsmdb/",
                mapi_address_book_url: "https://mail.example.org/mapi/nspi/",
            };
            Some(Settings {
                email: "a@example.org",
                display_name: "A",
                internal: endpoints,
                external: endpoints,
            })
        }

        fn eas(&mut self) -> Option<EasSession<'_>> {
            Some(EasSession {
                device: self.device.as_mut()?,
                collections: &[],
                execute: Box::new(|op| matches!(op, MailboxCommand::Policy).then(Vec::new)),
            })
        }

        fn oab(&self) -> Option<(&OabHandler<'_>, i64)> {
            Some((&self.book, 7))
        }

        fn repository(&self, mount: &str) -> Option<GitRepository<'_>> {
            if mount != "/git/team/App.git" {
                return None;
            }
            let current = AuthorityKey {
                actor: ActorId::new(1).unwrap(),
                scope: ResourceScope::Drive(SpaceId::new(2).unwrap()),
                generation: Generation(3),
            };
            Some(GitRepository {
                authenticated: Some(current),
                access: RepositoryAccess {
                    current,
                    can_write: false,
                },
                refs: &[],
                resolve: Box::new(|batch| {
                    Ok(batch
                        .objects
                        .iter()
                        .map(|obj| json!({"oid": obj.0.oid, "size": obj.0.size}))
                        .collect())
                }),
            })
        }
    }

    fn request(method: Method, uri: &str, body: impl Into<Bytes>) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .body(
                Full::new(body.into())
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap()
    }

    async fn send(flags: ProtocolSurfaceFlags, req: Request<Body>) -> Response<Body> {
        ExchangeProtocolRouter::new(flags)
            .dispatch(req, &context(), REQUEST_ID, &mut Host::default())
            .await
    }

    fn unread(method: Method, uri: &str) -> Request<Body> {
        type FrameResult = Result<hyper::body::Frame<Bytes>, crate::BoxError>;
        let frames = futures_util::stream::poll_fn::<FrameResult, _>(|_| {
            panic!("unexpected request body read")
        });
        request(method, uri, "").map(|_| http_body_util::StreamBody::new(frames).boxed())
    }

    const EXCHANGE: [(&str, ExchangeProtocol); 10] = [
        (DISCOVERY, ExchangeProtocol::Autodiscover),
        ("/Autodiscover/scp", ExchangeProtocol::Autodiscover),
        ("/Autodiscover/srv", ExchangeProtocol::Autodiscover),
        (EWS, ExchangeProtocol::Ews),
        (EAS, ExchangeProtocol::Eas),
        (MAPI, ExchangeProtocol::MapiHttp),
        (NSPI, ExchangeProtocol::Nspi),
        (OAB, ExchangeProtocol::Oab),
        (BOOK, ExchangeProtocol::Oab),
        (PATCH, ExchangeProtocol::Oab),
    ];

    struct Probe {
        protocol: ExchangeProtocol,
        auth: Option<ExchangeAuth<'static>>,
        retained: bool,
    }

    impl ProtocolHost for Probe {
        fn exchange_auth(&mut self, protocol: ExchangeProtocol) -> Option<ExchangeAuth<'_>> {
            assert_eq!(protocol, self.protocol);
            let auth = self.auth.take()?;
            Some(ExchangeAuth {
                evict: Box::new(move || self.retained = false),
                ..auth
            })
        }

        fn mailbox(&self) -> Option<&MailboxPrincipal> {
            panic!("mailbox lookup before admission")
        }

        fn eas(&mut self) -> Option<EasSession<'_>> {
            panic!("device lookup before admission")
        }

        fn oab(&self) -> Option<(&OabHandler<'_>, i64)> {
            panic!("publication lookup before admission")
        }
    }

    async fn denied(
        protocol: ExchangeProtocol,
        request: Request<Body>,
        auth: ExchangeAuth<'static>,
        status: StatusCode,
        evicted: bool,
    ) {
        denied_in(&context(), protocol, request, auth, status, evicted).await;
    }

    async fn denied_in(
        ctx: &RequestContext,
        protocol: ExchangeProtocol,
        request: Request<Body>,
        auth: ExchangeAuth<'static>,
        status: StatusCode,
        evicted: bool,
    ) {
        let mut host = Probe {
            protocol,
            auth: Some(auth),
            retained: true,
        };
        let reply = ExchangeProtocolRouter::new(ProtocolSurfaceFlags::ALL)
            .dispatch(request, ctx, REQUEST_ID, &mut host)
            .await;
        assert_eq!(reply.status(), status, "{protocol:?}");
        assert!(host.auth.is_none());
        assert_eq!(host.retained, !evicted, "{protocol:?}");
        assert!(!reply.headers().contains_key(ALLOW));
        assert_eq!(
            reply.headers().contains_key(WWW_AUTHENTICATE),
            status == StatusCode::UNAUTHORIZED
        );
        if matches!(
            protocol,
            ExchangeProtocol::MapiHttp | ExchangeProtocol::Nspi
        ) {
            assert_eq!(reply.headers()["x-responsecode"], "1");
        }
        assert!(reply
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty());
    }

    #[tokio::test]
    async fn forbidden_routes_and_transports_never_challenge_anonymous_requests() {
        let mut http = context();
        http.identity.proto = "http";
        for (uri, protocol) in EXCHANGE {
            let method = if protocol == ExchangeProtocol::Oab {
                Method::GET
            } else {
                Method::POST
            };
            let req = || unread(method.clone(), uri);
            let anonymous = || ExchangeAuth {
                session: None,
                live: None,
                ..exchange_auth::bearer(protocol, 1, key(), "session")
            };
            denied(
                protocol,
                req(),
                anonymous(),
                StatusCode::UNAUTHORIZED,
                false,
            )
            .await;
            denied_in(
                &http,
                protocol,
                req(),
                anonymous(),
                StatusCode::FORBIDDEN,
                false,
            )
            .await;
            let changes: &[fn(&mut ExchangeAuth<'_>)] = &[
                |a| a.transport = Transport::VerifiedBelowTls12,
                |a| a.transport = Transport::PlaintextOrUnverified,
                |a| a.profile.tenant_id = 0,
                |a| a.profile.tenant_enabled = false,
                |a| a.profile.protocol_enabled = false,
                |a| a.profile.protocol = ExchangeProtocol::SmtpSubmission,
            ];
            for change in changes {
                let mut auth = anonymous();
                change(&mut auth);
                denied(protocol, req(), auth, StatusCode::FORBIDDEN, false).await;
            }
        }
    }

    #[tokio::test]
    async fn each_surface_requires_its_own_mechanism_and_verified_tls() {
        use AuthMechanism::{BasicOverTls, NegotiateNtlm, OAuth2Bearer};
        let mut http = context();
        http.identity.proto = "http";
        for (uri, protocol) in EXCHANGE {
            for (header, mechanism) in [
                ("Bearer opaque", OAuth2Bearer),
                ("Basic YTpi", BasicOverTls),
                ("Negotiate opaque", NegotiateNtlm),
                ("NTLM opaque", NegotiateNtlm),
            ] {
                let req = || {
                    let mut req = authenticated(unread(Method::POST, uri));
                    req.headers_mut()
                        .insert(AUTHORIZATION, HeaderValue::from_static(header));
                    req
                };
                let enabled = || {
                    let mut auth = exchange_auth::bearer(protocol, 1, key(), "session");
                    auth.session.as_mut().unwrap().mechanism = mechanism;
                    auth.profile.allow_legacy_basic = true;
                    auth.profile.basic_over_tls = Some(Default::default());
                    auth.profile.negotiate_ntlm = Some(Default::default());
                    auth
                };
                assert_eq!(
                    enabled().authorize(protocol, &req(), &context()),
                    Ok((1, key()))
                );
                let mut auth = enabled();
                match mechanism {
                    OAuth2Bearer => auth.profile.oauth2_bearer = None,
                    BasicOverTls => auth.profile.allow_legacy_basic = false,
                    NegotiateNtlm => auth.profile.negotiate_ntlm = None,
                }
                denied(protocol, req(), auth, StatusCode::FORBIDDEN, false).await;
                for transport in [
                    Transport::PlaintextOrUnverified,
                    Transport::VerifiedBelowTls12,
                ] {
                    let mut auth = enabled();
                    auth.transport = transport;
                    denied(protocol, req(), auth, StatusCode::FORBIDDEN, false).await;
                }
                denied_in(
                    &http,
                    protocol,
                    req(),
                    enabled(),
                    StatusCode::FORBIDDEN,
                    false,
                )
                .await;
            }
        }
    }

    #[tokio::test]
    async fn every_surface_evicts_revoked_or_mismatched_sessions_before_dispatch() {
        for (uri, protocol) in EXCHANGE {
            let req = || authenticated(unread(Method::POST, uri));
            let auth = || exchange_auth::bearer(protocol, 1, key(), "session");
            let changes: &[fn(&mut LivePrincipal<'_>)] = &[
                |p| p.session_revoked_at = Some(101),
                |p| p.revocation_watermark = 100,
                |p| p.password_changed_at = Some(100),
                |p| p.conditional_access_blocked = true,
                |p| p.account_enabled = false,
                |p| p.protocol_enabled = false,
                |p| p.tenant_id = 2,
                |p| p.user_id = ActorId::new(2).unwrap(),
                |p| p.session_id = "other",
            ];
            for change in changes {
                let mut input = auth();
                change(&mut input.live.as_mut().unwrap().0);
                denied(protocol, req(), input, StatusCode::UNAUTHORIZED, true).await;
            }
            let unavailable = ExchangeAuth {
                live: None,
                ..auth()
            };
            denied(protocol, req(), unavailable, StatusCode::UNAUTHORIZED, true).await;
            let mut stale = auth();
            stale.live.as_mut().unwrap().1.generation = Generation(4);
            denied(protocol, req(), stale, StatusCode::UNAUTHORIZED, true).await;
            let mut expired = auth();
            expired.session.as_mut().unwrap().expires_at = 101;
            denied(protocol, req(), expired, StatusCode::UNAUTHORIZED, true).await;
        }
    }

    #[tokio::test]
    async fn credentials_and_gateway_binding_cannot_be_substituted() {
        let protocol = ExchangeProtocol::Eas;
        let req = || authenticated(unread(Method::POST, EAS));
        let auth = || exchange_auth::bearer(protocol, 1, key(), "session");
        let mut duplicate = req();
        duplicate
            .headers_mut()
            .append(AUTHORIZATION, HeaderValue::from_static("Bearer other"));
        let mut missing = req();
        missing.extensions_mut().remove::<AuthorityKey>();
        for request in [duplicate, missing] {
            denied(protocol, request, auth(), StatusCode::UNAUTHORIZED, false).await;
        }
        let mut other_tenant = auth();
        other_tenant.profile.tenant_id = 2;
        denied(
            protocol,
            req(),
            other_tenant,
            StatusCode::UNAUTHORIZED,
            true,
        )
        .await;
        let mut mismatch = auth();
        mismatch.session.as_mut().unwrap().mechanism = AuthMechanism::BasicOverTls;
        denied(protocol, req(), mismatch, StatusCode::UNAUTHORIZED, true).await;
        for gateway in [
            AuthorityKey {
                actor: ActorId::new(9).unwrap(),
                ..key()
            },
            AuthorityKey {
                scope: ResourceScope::Mailbox(MailboxId::new(9).unwrap()),
                ..key()
            },
            AuthorityKey {
                generation: Generation(0),
                ..key()
            },
        ] {
            let mut request = req();
            request.extensions_mut().insert(gateway);
            denied(protocol, request, auth(), StatusCode::UNAUTHORIZED, true).await;
        }
    }

    #[tokio::test]
    async fn nspi_cannot_reuse_the_mail_store_profile() {
        let mut auth = exchange_auth::bearer(ExchangeProtocol::Nspi, 1, key(), "session");
        auth.profile.protocol = ExchangeProtocol::MapiHttp;
        denied(
            ExchangeProtocol::Nspi,
            authenticated(unread(Method::POST, "/MAPI/NsPi")),
            auth,
            StatusCode::FORBIDDEN,
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn gates_hide_methods_and_only_enable_their_own_endpoints() {
        let off = ProtocolSurfaceFlags::default();
        assert_eq!(
            off,
            ProtocolSurfaceFlags {
                autodiscover: false,
                ews: false,
                eas: false,
                mapi_http: false,
                oab: false,
                drive_git: false,
            }
        );
        let git = ProtocolSurfaceFlags {
            drive_git: true,
            ..off
        };
        let mapi = ProtocolSurfaceFlags {
            mapi_http: true,
            ..off
        };
        let cases = [
            (
                ProtocolSurfaceFlags {
                    autodiscover: true,
                    ..off
                },
                DISCOVERY,
                Method::POST,
            ),
            (ProtocolSurfaceFlags { ews: true, ..off }, EWS, Method::POST),
            (ProtocolSurfaceFlags { eas: true, ..off }, EAS, Method::POST),
            (mapi, MAPI, Method::POST),
            (mapi, NSPI, Method::POST),
            (ProtocolSurfaceFlags { oab: true, ..off }, OAB, Method::GET),
            (git, REFS, Method::GET),
            (git, BATCH, Method::POST),
        ];
        for (owner, uri, method) in &cases {
            let reply = ExchangeProtocolRouter::default()
                .dispatch(
                    request(method.clone(), uri, ""),
                    &context(),
                    REQUEST_ID,
                    &mut Host::default(),
                )
                .await;
            assert_eq!(reply.status(), 404, "{uri}");
            for flags in std::iter::once(off).chain(cases.iter().map(|c| c.0)) {
                let reply = send(flags, unread(Method::DELETE, uri)).await;
                if flags != *owner {
                    assert_eq!(reply.status(), 404, "{uri}");
                    assert!(!reply.headers().contains_key(ALLOW));
                } else if matches!(*uri, DISCOVERY | EWS | EAS | MAPI | NSPI | OAB) {
                    assert_eq!(reply.status(), 401, "{uri}");
                    assert!(reply.headers().contains_key(WWW_AUTHENTICATE));
                    assert!(!reply.headers().contains_key(ALLOW));
                    if matches!(*uri, MAPI | NSPI) {
                        assert_eq!(reply.headers()["x-responsecode"], "1");
                    }
                } else {
                    assert_eq!(reply.status(), 405, "{uri}");
                    assert_eq!(reply.headers()[ALLOW], method.as_str());
                }
            }
        }
    }

    #[test]
    fn discovery_helpers_and_scoped_downloads_keep_their_surface_and_raw_path() {
        let discovery = ExchangeProtocolRouter::new(ProtocolSurfaceFlags {
            autodiscover: true,
            ..Default::default()
        });
        let oab = ExchangeProtocolRouter::new(ProtocolSurfaceFlags {
            oab: true,
            ..Default::default()
        });
        for path in ["/Autodiscover/scp", "/AUTODISCOVER/srv"] {
            assert_eq!(discovery.endpoint(path), Some(Endpoint::Autodiscover));
            assert!(!oab.matches(path));
        }
        for path in [
            BOOK,
            PATCH,
            "/oab/12345678-9aBc-4def-8123-456789abcdef/Full.lzx",
            "/OAB/12/7/oab.xml",
            "/OAB/9223372036854775807/7/Full.lzx",
        ] {
            let tail = &path["/OAB/".len()..];
            assert_eq!(oab.endpoint(path), Some(Endpoint::Oab(tail)));
            assert!(!discovery.matches(path));
        }
    }

    #[test]
    fn rejects_ambiguous_paths_and_unsupported_neighbors() {
        let router = ExchangeProtocolRouter::new(ProtocolSurfaceFlags {
            autodiscover: true,
            ews: true,
            eas: true,
            mapi_http: true,
            oab: true,
            drive_git: true,
        });
        for path in [
            "/autodiscover/../ews/exchange.asmx",
            "/autodiscover/autodiscover.json/v1.0/a%2fb%40example.org",
            "/autodiscover/autodiscover.json/v1.0/a%2540example.org",
            "/autodiscover/autodiscover.json/v1.0/a@example.org/extra",
            "/Autodiscover/SCP",
            "/Autodiscover/scp/",
            "/Autodiscover/srv/extra",
            "/Autodiscover/%73rv",
            "/ews/other",
            "/ewsx/exchange.asmx",
            "/microsoft-server-activesync/",
            "/mapi/nspi//",
            "/mapi/nspi/extra",
            "/mapi/%6espi/",
            "/oab/dir/oab.xml",
            "/OAB/123456789abc4def8123456789abcdef/oab.xml",
            "/OAB/12345678-9abc-4def-8123-456789abcdeg/oab.xml",
            "/OAB/00000000-0000-0000-0000-000000000000/oab.xml",
            "/OAB/12345678-9abc-4def-8123-456789abcdef/",
            "/OAB/12/oab.xml",
            "/OAB/0/7/oab.xml",
            "/OAB/+12/7/oab.xml",
            "/OAB/12/07/oab.xml",
            "/OAB/12/9223372036854775808/oab.xml",
            "/OAB/12/7/",
            "/OAB/12/7/sub/oab.xml",
            "/OAB/12/7/../oab.xml",
            "/OAB/12//7/oab.xml",
            "/OAB/12/7/a..b",
            "/OAB/12/7/a%2fb",
            r"/OAB/12/7/a\b",
            "/oab/..",
            "/oab/%6fab.xml",
            "//git/app/info/refs",
            "/git/a//b/info/refs",
            "/git/../app/info/refs",
            "/git/./app/info/refs",
            "/git/a\\b/info/refs",
            "/git/a%2fb/info/refs",
            "/git/%252E%252e/info/refs",
            "/git/%/objects/batch",
            "/git/info/refs",
            "/git/objects/batch",
            "/git/info/lfs/objects/batch",
            "/git/app/git-upload-pack",
            "/git/app/info/refs/",
        ] {
            assert_eq!(router.endpoint(path), None, "{path}");
        }
        assert_eq!(
            router.endpoint("/autodiscover/autodiscover.xml"),
            Some(Endpoint::Autodiscover)
        );
        for path in ["/mapi/emsmdb", NSPI, "/MAPI/NsPi", "/mApi/NSPI/"] {
            assert_eq!(router.endpoint(path), Some(Endpoint::Mapi), "{path}");
        }
        assert_eq!(
            router.endpoint("/git/app/objects/batch"),
            Some(Endpoint::LfsBatch("/git/app"))
        );
    }

    #[tokio::test]
    async fn enabling_a_surface_does_not_supply_missing_grants() {
        struct NoGrants;
        impl ProtocolHost for NoGrants {}

        let router = ExchangeProtocolRouter::new(ProtocolSurfaceFlags {
            autodiscover: true,
            eas: true,
            oab: true,
            drive_git: true,
            ..Default::default()
        });
        for (method, uri) in [
            (Method::POST, DISCOVERY),
            (Method::POST, EAS),
            (Method::GET, OAB),
            (Method::GET, REFS),
            (Method::POST, BATCH),
        ] {
            for method in [method, Method::DELETE] {
                let reply = router
                    .dispatch(unread(method, uri), &context(), REQUEST_ID, &mut NoGrants)
                    .await;
                assert_eq!(
                    reply.status(),
                    if matches!(uri, REFS | BATCH) {
                        404
                    } else {
                        401
                    },
                    "{uri}"
                );
                assert!(!reply.headers().contains_key(ALLOW));
            }
        }
    }

    #[tokio::test]
    async fn ews_and_mapi_keep_distinct_unauthenticated_responses() {
        let flags = ProtocolSurfaceFlags {
            ews: true,
            mapi_http: true,
            ..Default::default()
        };
        let ews = send(flags, request(Method::POST, EWS, "")).await;
        assert_eq!(ews.status(), 401);
        assert!(ews.headers().contains_key(WWW_AUTHENTICATE));
        let mapi = send(flags, request(Method::POST, MAPI, "")).await;
        assert_eq!(mapi.status(), 401);
        assert_eq!(mapi.headers()["x-responsecode"], "1");
    }

    #[tokio::test]
    async fn legacy_settings_cannot_answer_directory_helpers() {
        let flags = ProtocolSurfaceFlags {
            autodiscover: true,
            ..Default::default()
        };
        for uri in ["/Autodiscover/scp", "/Autodiscover/srv"] {
            let reply = send(flags, authenticated(unread(Method::POST, uri))).await;
            assert_eq!(reply.status(), StatusCode::NOT_FOUND);
            assert!(!reply.headers().contains_key(ALLOW));
        }
    }

    #[tokio::test]
    async fn autodiscover_requires_a_mailbox_even_with_valid_settings_and_soap() {
        let flags = ProtocolSurfaceFlags {
            autodiscover: true,
            ..Default::default()
        };
        let xml = build_get_user_settings_request(
            "a@example.org",
            "https://mail.example.org/autodiscover/autodiscover.svc",
        )
        .unwrap();
        let mut req = authenticated(request(Method::POST, DISCOVERY, xml));
        req.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("text/xml"));
        let reply = send(flags, req).await;
        assert_eq!(reply.status(), 401);
        assert_eq!(
            reply.headers()[WWW_AUTHENTICATE],
            "Negotiate, Bearer realm=\"mailserver\""
        );
        assert!(reply
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty());
    }

    #[tokio::test]
    async fn preserves_activesync_query_then_evicts_the_device_on_revocation() {
        let flags = ProtocolSurfaceFlags {
            eas: true,
            ..Default::default()
        };
        // WBXML Provision / Policies / Policy / PolicyType, page 14.
        let body = b"\x03\x01\x6a\x00\x00\x0e\x45\x46\x47\x48\x03MS-EAS-Provisioning-WBXML\x00\x01\x01\x01\x01";
        let mut req = authenticated(request(Method::POST, EAS, Bytes::from_static(body)));
        let media = HeaderValue::from_static("application/vnd.ms-sync.wbxml");
        req.headers_mut().insert(CONTENT_TYPE, media.clone());
        req.headers_mut()
            .insert("ms-asprotocolversion", HeaderValue::from_static("16.1"));
        let router = ExchangeProtocolRouter::new(flags);
        let mut host = Host {
            device: Some(DeviceState::default()),
            ..Default::default()
        };
        let reply = router
            .dispatch(req, &context(), REQUEST_ID, &mut host)
            .await;
        assert_eq!(reply.status(), 200);
        assert_eq!(reply.headers()[CONTENT_TYPE], media);
        assert!(host.device.is_some());
        for revoked in [true, false] {
            host.revoked = revoked;
            let request = authenticated(unread(Method::POST, EAS));
            let reply = router
                .dispatch(request, &context(), REQUEST_ID, &mut host)
                .await;
            assert_eq!(reply.status(), 401);
            assert!(host.device.is_none());
        }
    }

    #[tokio::test]
    async fn oab_passes_one_exact_filename_and_the_live_policy() {
        let bytes: Vec<_> = [3_u32, 1, 32, 16, 0, 16, 16, 0x332b_b191, 32, 7, 1, 4]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        let list = AddressList {
            abp_id: 7,
            id: "team",
            dn: "/o=Team",
            name: "Team",
            full: Download {
                abp_id: 7,
                seq: 3,
                filename: "Full.lzx",
                bytes: &bytes,
            },
            diffs: &[],
        };
        let mut host = Host {
            book: OabHandler::new(true, &list),
            ..Default::default()
        };
        let router = ExchangeProtocolRouter::new(ProtocolSurfaceFlags {
            oab: true,
            ..Default::default()
        });
        let reply = router
            .dispatch(
                authenticated(unread(Method::POST, OAB)),
                &context(),
                REQUEST_ID,
                &mut host,
            )
            .await;
        assert_eq!(reply.status(), 405);
        assert_eq!(reply.headers()[ALLOW], "GET");
        struct WrongPolicy<'a>(&'a OabHandler<'a>, i64);
        impl ProtocolHost for WrongPolicy<'_> {
            fn exchange_auth(&mut self, protocol: ExchangeProtocol) -> Option<ExchangeAuth<'_>> {
                Some(exchange_auth::bearer(protocol, 1, key(), "session"))
            }

            fn oab(&self) -> Option<(&OabHandler<'_>, i64)> {
                Some((self.0, self.1))
            }
        }
        for policy in [0, -1, 8] {
            let reply = router
                .dispatch(
                    authenticated(unread(Method::POST, OAB)),
                    &context(),
                    REQUEST_ID,
                    &mut WrongPolicy(&host.book, policy),
                )
                .await;
            assert_eq!(reply.status(), 404);
            assert!(!reply.headers().contains_key(ALLOW));
        }
        for (uri, status) in [
            (OAB, 200),
            ("/oab/Full.lzx", 200),
            ("/oab/full.lzx", 404),
            (BOOK, 404),
            ("/OAB/12/7/Full.lzx", 404),
        ] {
            let reply = router
                .dispatch(
                    authenticated(request(Method::GET, uri, "")),
                    &context(),
                    REQUEST_ID,
                    &mut host,
                )
                .await;
            assert_eq!(reply.status(), status);
            assert_eq!(reply.headers().contains_key(ETAG), status == 200);
        }
    }

    #[tokio::test]
    async fn git_checks_credentials_and_live_drive_grant_before_method_or_body() {
        struct GitHost {
            authenticated: Option<AuthorityKey>,
            current: AuthorityKey,
        }
        impl ProtocolHost for GitHost {
            fn repository(&self, _: &str) -> Option<GitRepository<'_>> {
                Some(GitRepository {
                    authenticated: self.authenticated,
                    access: RepositoryAccess {
                        current: self.current,
                        can_write: false,
                    },
                    refs: &[],
                    resolve: Box::new(|_| panic!("unexpected LFS resolution")),
                })
            }
        }
        let router = ExchangeProtocolRouter::new(ProtocolSurfaceFlags {
            drive_git: true,
            ..Default::default()
        });
        let drive = AuthorityKey {
            actor: ActorId::new(1).unwrap(),
            scope: ResourceScope::Drive(SpaceId::new(2).unwrap()),
            generation: Generation(3),
        };
        let user = AuthorityKey {
            scope: ResourceScope::User(drive.actor),
            ..drive
        };
        let stale = AuthorityKey {
            generation: Generation(2),
            ..drive
        };
        for (authenticated, current, session, status) in [
            (None, drive, drive, 401),
            (Some(user), user, user, 403),
            (Some(stale), drive, stale, 403),
            (Some(drive), drive, stale, 403),
            (
                Some(drive),
                drive,
                AuthorityKey {
                    actor: ActorId::new(9).unwrap(),
                    ..drive
                },
                403,
            ),
        ] {
            let mut host = GitHost {
                authenticated,
                current,
            };
            for (method, uri) in [
                (Method::POST, BATCH),
                (Method::GET, BATCH),
                (Method::POST, REFS),
            ] {
                let mut req = unread(method, uri);
                req.extensions_mut().insert(session);
                req.headers_mut()
                    .insert(CONTENT_TYPE, HeaderValue::from_static(LFS_MEDIA_TYPE));
                let reply = router
                    .dispatch(req, &context(), REQUEST_ID, &mut host)
                    .await;
                assert_eq!(reply.status(), status);
                assert!(!reply.headers().contains_key(ALLOW));
                if status == 401 {
                    assert_eq!(reply.headers()[WWW_AUTHENTICATE], "Bearer");
                }
            }
        }
    }

    #[tokio::test]
    async fn git_does_not_read_discovery_or_invalid_batch_requests() {
        let flags = ProtocolSurfaceFlags {
            drive_git: true,
            ..Default::default()
        };
        assert_eq!(send(flags, unread(Method::GET, REFS)).await.status(), 400);
        for (method, uri, allow) in [(Method::POST, REFS, "GET"), (Method::GET, BATCH, "POST")] {
            let reply = send(flags, unread(method, uri)).await;
            assert_eq!(reply.status(), 405);
            assert_eq!(reply.headers()[ALLOW], allow);
        }
        for types in [
            vec![],
            vec!["text/plain"],
            vec!["application/vnd.git-lfs+json; charset=utf-16"],
            vec!["application/vnd.git-lfs+json; charset=utf-8; extra=1"],
            vec![LFS_MEDIA_TYPE, LFS_MEDIA_TYPE],
        ] {
            let mut req = unread(Method::POST, BATCH);
            for media in types {
                req.headers_mut()
                    .append(CONTENT_TYPE, HeaderValue::from_static(media));
            }
            assert_eq!(send(flags, req).await.status(), 415);
        }
    }

    #[tokio::test]
    async fn git_binds_exact_mount_and_bounds_batch_input() {
        let flags = ProtocolSurfaceFlags {
            drive_git: true,
            ..Default::default()
        };
        let reply = send(flags, request(Method::GET, REFS, "")).await;
        assert_eq!(reply.status(), 200);
        assert_eq!(
            reply.headers()[CONTENT_TYPE],
            "application/x-git-upload-pack-advertisement"
        );
        let other = REFS.replace("App", "app");
        for method in [Method::GET, Method::POST] {
            let reply = send(flags, unread(method, &other)).await;
            assert_eq!(reply.status(), 404);
            assert!(!reply.headers().contains_key(ALLOW));
        }

        let batch = json!({"operation":"download","objects":[{"oid":"a".repeat(64),"size":7}]});
        let mut req = request(Method::POST, BATCH, batch.to_string());
        req.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static(LFS_MEDIA_TYPE));
        let reply = send(flags, req).await;
        assert_eq!(reply.status(), 200);
        assert_eq!(reply.headers()[CONTENT_TYPE], LFS_MEDIA_TYPE);
        let bytes = reply.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["objects"],
            batch["objects"]
        );
        let oversized = vec![0; MAX_BODY_BYTES.checked_add(1).unwrap()];
        let mut req = request(Method::POST, BATCH, oversized);
        req.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("Application/Vnd.Git-Lfs+Json; charset=\"UTF-8\""),
        );
        assert_eq!(send(flags, req).await.status(), 413);
    }
}
