//! HTTPS Exchange admission and primary mailbox binding. Only PolicyGate can
//! issue the evidence accepted here. Never turn OAuth introspection JSON into
//! a mailbox capability.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use hyper::{header, Request, Response, StatusCode};
use setjoin_authz::{
    auth_authority::AuthFuture,
    policy_gate::{AuthKind, GateAdmission, ProtocolSurface},
    principals::{MailboxPrincipal, MutateCapability, TxFactory, UserPrincipal},
};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::{parse_nonzero_uuid, ActorId, Generation, MailboxId},
};
use setjoin_drive::{git_pack_index::ObjectId, git_smart_http::ObjectFormat};
use setjoin_http_adapters::{
    autodiscover_oab_dispatch::MailboxSettings,
    autodiscover_scp_adapter,
    drive_git_repo_adapter::{Grant, Repository},
    ews_batch_item_ops_adapter as batch, ews_delegate_ops_adapter as delegate,
    ews_dispatch::{EwsHost, MailboxScope},
    ews_folder_perms_adapter as folder,
    ews_oof_adapter::{DispatchError, EwsRequest},
    ews_streaming_notify_adapter as streaming,
    exchange_protocol_router::{Endpoint, ProtocolHost},
    http_gate::HttpPolicyGate,
    mapi_dispatch as mapi, Body, RequestContext,
};
use setjoin_http_wire::{
    autodiscover::{Endpoints, Settings},
    ews_batch_item_ops as items,
    ews_conversation::FolderId,
    ews_delegate_ops as delegates, ews_soap, input, mapi_http, mapi_nspi, query, response,
};
use setjoin_pg::Type;
use tokio::sync::Mutex;

use crate::exchange_service_host::{bearer, ExchangeBackend, ServiceGrant, ServiceHost};
use crate::ExchangeDenial;

pub(crate) struct ProductionExchangeBackend {
    factory: TxFactory,
    discovery: Option<Arc<Discovery>>,
}

struct Discovery {
    server: String,
    ews: String,
    oab: String,
    store: String,
    book: String,
}

impl Discovery {
    fn configured(server: String) -> Result<Self, String> {
        input::domain(&server).map_err(|_| "invalid Autodiscover HOSTNAME")?;
        let discovery = Self {
            ews: format!("https://{server}/EWS/Exchange.asmx"),
            oab: format!("https://{server}/OAB/"),
            store: format!("https://{server}/mapi/emsmdb/"),
            book: format!("https://{server}/mapi/nspi/"),
            server,
        };
        // Apply the wire validator's stricter DNS and URL rules before binding.
        // A fixed valid mailbox isolates endpoint validation from account data.
        discovery
            .settings("postmaster@example.org", "Postmaster")
            .validate()
            .map_err(|_| "invalid Autodiscover HOSTNAME")?;
        Ok(discovery)
    }

    fn settings<'a>(&'a self, email: &'a str, display_name: &'a str) -> Settings<'a> {
        let endpoints = Endpoints {
            server: &self.server,
            ews_url: &self.ews,
            oab_url: &self.oab,
            mapi_mail_store_url: &self.store,
            mapi_address_book_url: &self.book,
        };
        Settings {
            email,
            display_name,
            internal: endpoints,
            external: endpoints,
        }
    }
}

impl ProductionExchangeBackend {
    // Boot preflights DB_DSN before creating this concrete factory. The
    // constructor is synchronous and cannot inspect a pooled connection.
    // Session::current checks the role again in the account read itself.
    pub(crate) fn new(factory: &TxFactory, hostname: Option<String>) -> Result<Self, String> {
        // Strip the optional admin worker capability while sharing the request
        // pool and its runtime membership listener.
        Ok(Self {
            factory: TxFactory::with_group_resolver(
                factory.app_pool().clone(),
                factory.group_resolver().clone(),
            ),
            discovery: hostname
                .map(Discovery::configured)
                .transpose()?
                .map(Arc::new),
        })
    }

    pub(crate) async fn dispatch(
        &self,
        gate: &dyn HttpPolicyGate,
        endpoint: Endpoint<'_>,
        mut request: Request<Body>,
        ctx: &RequestContext,
        id: String,
    ) -> Result<Response<Body>, ExchangeDenial> {
        use ExchangeDenial::{Forbidden, Unauthorized};
        if ctx.identity.proto != "https" || bearer(request.headers()).is_none() {
            return Err(Unauthorized);
        }
        // The shared HTTP gate verifies the actual method, URI and device
        // evidence. Do not retry a failed JWT as an opaque OAuth credential.
        let admission = gate
            .admit_http(&mut request, ctx, ProtocolSurface::Http, true)
            .await
            .map_err(|_| Unauthorized)?
            .ok_or(Unauthorized)?;
        let mut grant = tokio::time::timeout(
            setjoin_authz::precheck_timeout(),
            self.resolve(endpoint, admission.actor(), &admission, ctx),
        )
        .await
        .map_err(|_| Unauthorized)?
        .ok_or(Unauthorized)?;
        if !matches_account(&request, endpoint, &grant.host.account.email) {
            return Err(Forbidden);
        }
        // Qualification grants no device enrollment or address book publication.
        if matches!(grant.host.service, Service::Qualification) {
            return Ok(response::empty_response(
                StatusCode::NOT_IMPLEMENTED,
                ctx.identity.proto,
                &id,
            ));
        }
        let reply = grant.dispatch(endpoint, request, ctx, id).await?;
        // Discovery can buffer an upload after taking its directory snapshot.
        // EWS and MAPI check live authority inside their operation callbacks.
        // MAPI maps a failed callback and a foreign DN to the same status.
        let recheck = endpoint == Endpoint::Autodiscover
            || (endpoint == Endpoint::Mapi && reply.status() == StatusCode::FORBIDDEN);
        if reply.status() == StatusCode::UNAUTHORIZED
            || (recheck && grant.host.live_key(&grant.host.principal).await.is_none())
        {
            return Err(Unauthorized);
        }
        Ok(reply)
    }
}

// Hints can only narrow the independently resolved account. Only the DNS
// portion is case-insensitive, including when both selectors are supplied.
fn matches_account<B>(request: &Request<B>, endpoint: Endpoint<'_>, email: &str) -> bool {
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return false;
    }
    let matches = |hint: &str| {
        hint.split_once('@')
            .is_some_and(|(user, host)| user == local && host.eq_ignore_ascii_case(domain))
    };
    let mut anchors = request.headers().get_all("x-anchormailbox").iter();
    if let Some(value) = anchors.next() {
        if anchors.next().is_some() || !value.to_str().is_ok_and(matches) {
            return false;
        }
    }
    let selector = match endpoint {
        Endpoint::Mapi => "MailboxId",
        Endpoint::Eas => "User",
        _ => return true,
    };
    let (pairs, malformed) = query::parse_query(request.uri().query());
    let mut ids = pairs
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(selector));
    !malformed && ids.next().is_none_or(|(_, id)| matches(id)) && ids.next().is_none()
}

struct Session {
    factory: TxFactory,
    user: UserPrincipal,
    evidence: GateAdmission,
}

#[derive(PartialEq, Eq)]
struct Account {
    key: AuthorityKey,
    tenant: i64,
    email: String,
    display_name: String,
}

impl Account {
    fn matches(&self, key: AuthorityKey, tenant: Option<i64>, email: &str) -> bool {
        self.tenant > 0
            && Some(self.tenant) == tenant
            && matches!(key.scope, ResourceScope::Mailbox(_))
            && key.generation != Generation(0)
            && key.check_current(self.key).is_ok()
            && !email.is_empty()
            && self.email == email
    }
}

fn valid_session(family: &str, jti: &str, issued: i64, expires: Option<i64>) -> bool {
    issued > 0
        && expires.is_some_and(|expiry| expiry > issued)
        && parse_nonzero_uuid(family).as_deref() == Some(family)
        // AuthServer derives the access JTI from the refresh hash.
        && jti.len() == 32
        && jti.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl Session {
    fn binding(&self, principal: &MailboxPrincipal) -> Option<AuthorityKey> {
        let actor = self.evidence.actor();
        let mailbox = self.evidence.primary_mailbox()?;
        if self.user.user() != actor
            || self.user.is_guest()
            || self.user.impersonator().is_some()
            || self.user.agent_grant_id().is_some()
            || principal.actor() != actor
            || principal.mailbox() != mailbox
            || principal.generation() != self.user.generation()
            || principal.impersonator().is_some()
            || principal.agent_grant_id().is_some()
        {
            return None;
        }
        principal.require_owner().ok()?;
        principal.require_read().ok()?;
        Some(AuthorityKey {
            actor,
            scope: ResourceScope::Mailbox(mailbox),
            generation: principal.generation(),
        })
    }

    async fn current(&self) -> Option<Account> {
        let auth = &self.evidence;
        let tenant = self.user.domain_id()?;
        let mailbox = auth.primary_mailbox()?.get();
        // Check the actual transaction's login and effective role, even after
        // pool recycling. Never infer privilege from the configured DSN.
        let rows = tokio::time::timeout(
            setjoin_authz::precheck_timeout(),
            self.factory.run_user_read_pipelined(
                &self.user,
                "SELECT m.user_id, m.id, m.domain_id, m.email, m.display_name,
                        left(encode(sha256(t.token_hash), 'hex'), 32)
                   FROM users u
                   JOIN domains d ON d.id = u.domain_id
                   JOIN mailboxes m ON m.user_id = u.id AND m.domain_id = d.id
                   JOIN oauth_tokens t ON t.user_id = u.id
                  WHERE u.id = $1 AND u.enabled AND u.email = $2
                    AND u.domain_id = $7 AND m.id = $8
                    AND current_user = 'setjoin_app' AND session_user = current_user
                    AND EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                                 WHERE rolname = current_user AND NOT rolsuper AND NOT rolbypassrls)
                    AND lower(d.name) = lower(split_part(u.email, '@', 2))
                    AND m.email = u.email AND m.is_primary AND m.enabled
                    AND mailbox_lifecycle_access_allowed(m.id)
                    AND check_user_app_entitlement(u.id, 'mail')
                    AND NOT is_guest_account(u.id)
                    AND t.family_id = $3::text::uuid AND t.token_type = 'refresh'
                    AND t.rotated_at IS NULL AND t.revoked_at IS NULL AND t.expires_at > now()
                    AND to_timestamp($4::bigint) <= now() AND to_timestamp($6::bigint) > now()
                    AND NOT EXISTS (
                        SELECT 1 FROM session_revocations r
                         WHERE r.user_id = u.id AND r.expires_at > now()
                           AND ((r.scope = 'all' AND r.not_before >= to_timestamp($4::bigint))
                             OR (r.scope = 'jti' AND r.jti = $5)
                             OR (r.scope = 'family' AND r.family_id = $3)))
                  LIMIT 2",
                &[
                    (&self.user.user().get(), Type::INT8),
                    (&auth.email(), Type::TEXT),
                    (&auth.token_family(), Type::TEXT),
                    (&auth.issued_at(), Type::INT8),
                    (&auth.token_id(), Type::TEXT),
                    (&auth.expires_at()?, Type::INT8),
                    (&tenant, Type::INT8),
                    (&mailbox, Type::INT8),
                ],
            ),
        )
        .await
        .ok()?
        .ok()?;
        let [row] = rows.as_slice() else { return None };
        if row.try_get::<_, &str>(5).ok()? != auth.token_id() {
            return None;
        }
        Some(Account {
            key: AuthorityKey {
                actor: ActorId::new(row.try_get(0).ok()?).ok()?,
                scope: ResourceScope::Mailbox(MailboxId::new(row.try_get(1).ok()?).ok()?),
                generation: self.user.generation(),
            },
            tenant: row.try_get(2).ok()?,
            email: row.try_get(3).ok()?,
            display_name: row.try_get(4).ok()?,
        })
    }
}

impl ExchangeBackend<GateAdmission> for ProductionExchangeBackend {
    type Host = AccountHost;

    fn resolve<'a>(
        &'a self,
        endpoint: Endpoint<'a>,
        actor: ActorId,
        claims: &'a GateAdmission,
        ctx: &'a RequestContext,
    ) -> AuthFuture<'a, Option<ServiceGrant<AccountHost>>> {
        Box::pin(async move {
            if !matches!(
                endpoint,
                Endpoint::Autodiscover
                    | Endpoint::Ews
                    | Endpoint::Mapi
                    | Endpoint::Eas
                    | Endpoint::Oab(_)
            ) || ctx.identity.proto != "https"
                || claims.surface() != ProtocolSurface::Http
                || claims.auth_kind() != AuthKind::JwtBearer
                || claims.actor() != actor
                || claims.is_guest()
                || claims.limited_web()
                || claims.mailbox_blocked()
                || claims.impersonator().is_some()
                || claims.agent_grant_id().is_some()
                || !valid_session(
                    claims.token_family(),
                    claims.token_id(),
                    claims.issued_at(),
                    claims.expires_at(),
                )
            {
                return None;
            }
            let principal = claims.mint_primary_mailbox(&self.factory).await.ok()?;
            let session = Session {
                factory: self.factory.clone(),
                user: claims.mint_user(&self.factory).await.ok()?,
                evidence: claims.clone(),
            };
            let authenticated = session.binding(&principal)?;
            let account = session.current().await?;
            if !account.matches(authenticated, session.user.domain_id(), claims.email()) {
                return None;
            }
            let service = match endpoint {
                Endpoint::Autodiscover => {
                    let discovery = self.discovery.clone()?;
                    discovery
                        .settings(&account.email, &account.display_name)
                        .validate()
                        .ok()?;
                    Service::Discovery(discovery)
                }
                Endpoint::Ews => Service::Ews,
                Endpoint::Eas | Endpoint::Oab(_) => Service::Qualification,
                Endpoint::Mapi => {
                    Service::Mapi(Box::new(Transport::new(&principal, account.tenant)?))
                }
                _ => return None,
            };
            Some(ServiceGrant {
                authenticated,
                current: account.key,
                host: AccountHost {
                    principal,
                    session,
                    account,
                    service,
                },
            })
        })
    }
}

enum Service {
    Discovery(Arc<Discovery>),
    Ews,
    Qualification,
    Mapi(Box<Transport>),
}

pub(crate) struct AccountHost {
    principal: MailboxPrincipal,
    session: Session,
    account: Account,
    service: Service,
}

impl AccountHost {
    async fn live_key(&self, principal: &MailboxPrincipal) -> Option<AuthorityKey> {
        if self.mailbox()? != principal {
            return None;
        }
        let current = self.session.current().await?;
        (current == self.account).then_some(current.key)
    }

    // Unsupported operations must never accept a capability for another
    // account, even when the caller bypasses the HTTP adapter.
    fn batch_denial(&self, capability: &MutateCapability) -> DispatchError {
        if self
            .ews_backend()
            .and_then(|host| host.principal.require_mutate().ok())
            .as_ref()
            == Some(capability)
        {
            DispatchError::Unavailable
        } else {
            DispatchError::Forbidden
        }
    }

    fn ews_denial(&self, principal: &MailboxPrincipal) -> DispatchError {
        if self.mailbox_scope(principal).is_some() {
            DispatchError::Unavailable
        } else {
            DispatchError::Forbidden
        }
    }
}

struct Transport {
    dn: String,
    scope: mapi::Scope<'static>,
    session: Mutex<mapi::Session<'static>>,
}

impl Transport {
    fn new(principal: &MailboxPrincipal, tenant: i64) -> Option<Self> {
        let mailbox = principal.mailbox().get();
        // A private, single-mailbox partition only. No GAL or OAB membership
        // is implied. Never share handles across requests or use client IDs.
        let scope = mapi::Scope {
            context: mapi_nspi::SessionContext::new(tenant, "owner", response::random_operation()?)
                .ok()?,
            abp_id: mailbox,
        };
        Some(Self {
            dn: format!("/o=Setjoin/ou={tenant}/cn=Recipients/cn={mailbox}"),
            scope,
            session: Mutex::new(mapi::Session::new(principal, scope).ok()?),
        })
    }
}

impl ProtocolHost for AccountHost {
    fn mailbox(&self) -> Option<&MailboxPrincipal> {
        let session = &self.session;
        let key = session.binding(&self.principal)?;
        self.account
            .matches(key, session.user.domain_id(), session.evidence.email())
            .then_some(&self.principal)
    }
}

impl ServiceHost for AccountHost {
    type Ews = Self;
    type Git = NoRepository;

    fn directory(&self) -> Option<MailboxSettings<'_>> {
        let Service::Discovery(discovery) = &self.service else {
            return None;
        };
        Some(MailboxSettings {
            scope: autodiscover_scp_adapter::Scope {
                tenant_id: self.account.tenant,
                mailbox: self.mailbox()?.mailbox(),
                email: &self.account.email,
                site: None,
            },
            discovery: discovery.settings(&self.account.email, &self.account.display_name),
            scp: None,
            srv: None,
            mobile: None,
            abp_id: None,
            book: None,
            manifest: None,
        })
    }

    fn ews_backend(&self) -> Option<&Self> {
        self.mailbox()?;
        matches!(self.service, Service::Ews).then_some(self)
    }

    fn transport(&self) -> Option<mapi::MapiBinding<'_>> {
        let Service::Mapi(transport) = &self.service else {
            return None;
        };
        if transport.scope.context.tenant_id() != self.account.tenant
            || transport.scope.abp_id != self.mailbox()?.mailbox().get()
        {
            return None;
        }
        Some(mapi::MapiBinding {
            mailbox_dn: &transport.dn,
            scope: transport.scope,
            session: &transport.session,
        })
    }

    fn execute<'a>(
        &'a self,
        principal: &'a MailboxPrincipal,
        scope: mapi::Scope<'a>,
        operation: mapi::Operation<'a>,
    ) -> AuthFuture<'a, Result<mapi::Reply<'static>, mapi::DispatchError>> {
        Box::pin(async move {
            if self
                .transport()
                .is_none_or(|binding| binding.scope != scope)
                || self.live_key(principal).await.is_none()
            {
                return Err(mapi::DispatchError::Forbidden);
            }
            // MAPI_E_NO_SUPPORT. Never open a successful transport or directory handle.
            const NO_SUPPORT: u32 = 0x8004_0102;
            match operation {
                mapi::Operation::Directory(_) => {
                    Ok(mapi::Reply::Directory(mapi_nspi::Response::Failure {
                        status_code: NO_SUPPORT,
                    }))
                }
                mapi::Operation::Connect(_) => {
                    Ok(mapi::Reply::Mailbox(mapi_http::Response::Failure {
                        status_code: NO_SUPPORT,
                    }))
                }
                _ => Err(mapi::DispatchError::Unavailable),
            }
        })
    }
}

// ServiceHost requires a Git associated type. This uninhabited type cannot be
// constructed, mounted or dispatched by a mailbox service.
pub(crate) enum NoRepository {}

impl Repository for NoRepository {
    fn mount(&self) -> &str {
        match *self {}
    }
    fn format(&self) -> ObjectFormat {
        match *self {}
    }
    fn live_grant(&self) -> Option<Grant> {
        match *self {}
    }
    fn heads(&self) -> &BTreeMap<String, ObjectId> {
        match *self {}
    }
}

impl EwsHost for AccountHost {
    fn mailbox_scope(&self, principal: &MailboxPrincipal) -> Option<MailboxScope> {
        if !matches!(self.service, Service::Ews) || self.mailbox()? != principal {
            return None;
        }
        Some(MailboxScope {
            tenant_id: self.account.tenant,
            mailbox: self.principal.mailbox(),
        })
    }

    async fn current_authority(&self, principal: &MailboxPrincipal) -> Option<AuthorityKey> {
        self.ews_backend()?;
        self.live_key(principal).await
    }

    async fn read(
        &self,
        principal: &MailboxPrincipal,
        operation: ews_soap::Operation,
        _: Vec<u8>,
    ) -> Response<Body> {
        if self.mailbox_scope(principal).is_none() {
            return response::empty_response(StatusCode::UNAUTHORIZED, "https", "");
        }
        let Ok(xml) =
            ews_soap::response_envelope(operation, "ErrorInvalidRequest", Some("NotImplemented"))
        else {
            return response::empty_response(StatusCode::INTERNAL_SERVER_ERROR, "https", "");
        };
        let mut reply = response::plain_response(xml, StatusCode::NOT_IMPLEMENTED, "https", "");
        reply.headers_mut().insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("text/xml; charset=utf-8"),
        );
        reply
    }

    async fn lookup_batch(
        &self,
        capability: &MutateCapability,
        _: &items::Request,
    ) -> Result<batch::Snapshot, DispatchError> {
        Err(self.batch_denial(capability))
    }
    async fn execute_batch(
        &self,
        capability: &MutateCapability,
        _: &[items::Mutation<'_>],
    ) -> Result<batch::Outcomes, DispatchError> {
        Err(self.batch_denial(capability))
    }
    fn delegate_scope(
        &self,
        _: &MailboxPrincipal,
    ) -> Option<(delegates::Principal, delegates::Mailbox<'_>)> {
        None
    }
    async fn delegate(
        &self,
        principal: &MailboxPrincipal,
        _: &delegates::AuthorizedRequest<'_>,
    ) -> Result<delegate::Outcome, DispatchError> {
        Err(self.ews_denial(principal))
    }
    async fn resolve_folder<'a>(
        &'a self,
        principal: &MailboxPrincipal,
        _: &FolderId,
    ) -> Result<folder::Snapshot<'a>, DispatchError> {
        Err(self.ews_denial(principal))
    }
    async fn folder(
        &self,
        principal: &MailboxPrincipal,
        _: &FolderId,
        _: folder::Operation<'_>,
    ) -> Result<String, DispatchError> {
        Err(self.ews_denial(principal))
    }
    async fn oof(
        &self,
        principal: &MailboxPrincipal,
        _: EwsRequest<'_>,
    ) -> Result<String, DispatchError> {
        Err(self.ews_denial(principal))
    }
    async fn subscription(
        &self,
        principal: &MailboxPrincipal,
        _: &str,
    ) -> Result<Arc<streaming::Subscription>, streaming::LookupError> {
        if self.mailbox_scope(principal).is_none() {
            return Err(streaming::LookupError::NotFound);
        }
        Err(streaming::LookupError::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_protocols::{dispatch, BoundProvider};
    use http_body_util::{BodyExt, Empty};
    use setjoin_http_adapters::{
        exchange_protocol_router::{ExchangeProtocolRouter, ProtocolSurfaceFlags},
        ClientIdentity,
    };

    fn factory() -> TxFactory {
        let app = setjoin_pg::AppPool::from_dsn("user=setjoin_app", 1).unwrap();
        let worker = setjoin_pg::WorkerPool::from_dsn("user=setjoin_worker", 1).unwrap();
        TxFactory::without_listener(app, Some(worker.admin_pool()))
    }

    #[test]
    fn production_constructor_keeps_only_the_request_factory_and_validated_discovery() {
        let runtime = factory();
        assert!(runtime.has_admin_worker_pool());
        let backend = ProductionExchangeBackend::new(&runtime, None).unwrap();
        assert!(!backend.factory.has_admin_worker_pool());
        assert!(Arc::ptr_eq(
            backend.factory.group_resolver(),
            runtime.group_resolver()
        ));
        assert!(backend.discovery.is_none());
        for invalid in ["", "mail..test", "https://mail.example.org"] {
            assert!(ProductionExchangeBackend::new(&runtime, Some(invalid.into())).is_err());
        }
        let backend =
            ProductionExchangeBackend::new(&runtime, Some("mail.example.org".into())).unwrap();
        assert_eq!(backend.discovery.unwrap().server, "mail.example.org");
    }

    #[test]
    fn account_requires_the_entire_live_binding() {
        let key = AuthorityKey {
            actor: ActorId::new(17).unwrap(),
            scope: ResourceScope::Mailbox(MailboxId::new(29).unwrap()),
            generation: Generation(3),
        };
        let mut account = Account {
            key,
            tenant: 5,
            email: "alice@example.org".into(),
            display_name: "Alice".into(),
        };
        let email = "alice@example.org";
        assert!(account.matches(key, Some(5), email));
        for tenant in [None, Some(0), Some(-1), Some(6)] {
            assert!(!account.matches(key, tenant, email));
        }
        for wrong in [
            AuthorityKey {
                actor: ActorId::new(29).unwrap(),
                ..key
            },
            AuthorityKey {
                scope: ResourceScope::Mailbox(MailboxId::new(17).unwrap()),
                ..key
            },
            AuthorityKey {
                scope: ResourceScope::User(key.actor),
                ..key
            },
            AuthorityKey {
                generation: Generation(4),
                ..key
            },
        ] {
            assert!(!account.matches(wrong, Some(5), email));
        }
        assert!(!account.matches(key, Some(5), "alice@other.test"));
        account.key.generation = Generation(0);
        assert!(!account.matches(account.key, Some(5), email));
        account.key = key;
        account.tenant = 0;
        assert!(!account.matches(key, Some(0), email));
    }

    #[test]
    fn session_requires_canonical_refresh_evidence_and_positive_lifetime() {
        let family = "00000000-0000-4000-8000-0000000000ab";
        let jti = "ab".repeat(16);
        assert!(valid_session(family, &jti, 1, Some(2)));
        for invalid in [
            "",
            "00000000-0000-0000-0000-000000000000",
            "00000000-0000-4000-8000-0000000000AB",
            "000000000000400080000000000000ab",
        ] {
            assert!(!valid_session(invalid, &jti, 1, Some(2)));
        }
        for invalid in [
            String::new(),
            "a".repeat(31),
            "A".repeat(32),
            "g".repeat(32),
        ] {
            assert!(!valid_session(family, &invalid, 1, Some(2)));
        }
        for (issued, expires) in [(0, Some(2)), (2, None), (2, Some(2)), (2, Some(1))] {
            assert!(!valid_session(family, &jti, issued, expires));
        }
    }

    struct RefusingGate(Option<StatusCode>);

    impl HttpPolicyGate for RefusingGate {
        fn check_optional_guest_belt<'a>(
            &'a self,
            _: &'a hyper::HeaderMap,
            _: &'a str,
            _: &'a str,
            _: ProtocolSurface,
            _: &'a ClientIdentity,
        ) -> AuthFuture<'a, Option<Response<Body>>> {
            unreachable!()
        }

        fn admit_http<'a>(
            &'a self,
            request: &'a mut Request<Body>,
            _: &'a RequestContext,
            surface: ProtocolSurface,
            required: bool,
        ) -> AuthFuture<'a, Result<Option<GateAdmission>, Response<Body>>> {
            assert!(required);
            assert_eq!(surface, ProtocolSurface::Http);
            assert!(!request.headers().contains_key(header::COOKIE));
            Box::pin(async move {
                match self.0 {
                    None => Ok(None),
                    Some(status) => Err(response::plain_response(
                        "private policy detail".into(),
                        status,
                        "https",
                        "",
                    )),
                }
            })
        }
    }

    #[tokio::test]
    async fn absent_gate_missing_admission_and_policy_errors_share_one_empty_challenge() {
        let provider = BoundProvider::Mailbox(Arc::new(
            ProductionExchangeBackend::new(&factory(), None).unwrap(),
        ));
        let router = ExchangeProtocolRouter::new(ProtocolSurfaceFlags {
            ews: true,
            ..Default::default()
        });
        let ctx = RequestContext {
            identity: ClientIdentity {
                proto: "https",
                client_ip: std::net::Ipv4Addr::LOCALHOST.into(),
            },
        };
        for gate in [
            None,
            Some(RefusingGate(None)),
            Some(RefusingGate(Some(StatusCode::FORBIDDEN))),
            Some(RefusingGate(Some(StatusCode::SERVICE_UNAVAILABLE))),
        ] {
            let request = Request::post("/EWS/Exchange.asmx")
                .header(header::AUTHORIZATION, "Bearer invalid")
                .header(header::COOKIE, "ignored")
                .body(Empty::new().map_err(|never| match never {}).boxed())
                .unwrap();
            let gate = gate.as_ref().map(|g| g as &dyn HttpPolicyGate);
            let reply = dispatch(&router, &provider, gate, request, &ctx).await;
            assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(
                reply.headers()[header::WWW_AUTHENTICATE],
                "Negotiate, Bearer realm=\"mailserver\""
            );
            let body = reply.into_body().collect().await.unwrap().to_bytes();
            assert!(body.is_empty());
        }
    }

    #[test]
    fn activesync_user_must_be_unique_and_match_the_bound_address() {
        let allowed = |query: &str| {
            let request = Request::post(format!("/Microsoft-Server-ActiveSync?{query}"))
                .body(())
                .unwrap();
            matches_account(&request, Endpoint::Eas, "Alice@example.org")
        };
        assert!(allowed("Cmd=Provision&DeviceId=Phone7"));
        assert!(allowed("User=Alice%40EXAMPLE.ORG"));
        assert!(!allowed("User="));
        assert!(!allowed("User=Alice%40other.org"));
        assert!(!allowed(
            "User=Alice%40example.org&%75ser=Bob%40example.org"
        ));
    }

    #[test]
    fn mailbox_hints_fold_only_the_domain_and_must_agree() {
        let allowed = |anchors: &[&str], query: &str| {
            let mut request = Request::post(format!("/mapi/nspi/?{query}"));
            for anchor in anchors {
                request = request.header("X-AnchorMailbox", *anchor);
            }
            matches_account(
                &request.body(()).unwrap(),
                Endpoint::Mapi,
                "Alice@example.org",
            )
        };
        let own = "Alice@EXAMPLE.org";
        let id = "MailboxId=Alice%40example.ORG";
        assert!(allowed(&[own], id));
        assert!(allowed(&[], id));
        assert!(!allowed(&[own, own], id));
        assert!(!allowed(
            &[own],
            &format!("{id}&mailboxid=Alice%40example.org")
        ));
        assert!(!allowed(&[own], "MailboxId=%FF"));
        for other in [
            "alice@EXAMPLE.org",
            "Bob@example.org",
            "Alice@other.org",
            "Alice@example.org@other.org",
        ] {
            assert!(!allowed(&[other], id));
            assert!(!allowed(&[own], &format!("MailboxId={other}")));
        }
    }
}
