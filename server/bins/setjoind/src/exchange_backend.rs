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
    ids::{parse_uuid, ActorId, MailboxId},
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
        let grant = self
            .resolve(endpoint, admission.actor(), &admission, ctx)
            .await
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
        grant.dispatch(endpoint, request, ctx, id).await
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
    if endpoint != Endpoint::Mapi {
        return true;
    }
    let (pairs, malformed) = query::parse_query(request.uri().query());
    let mut ids = pairs
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("MailboxId"));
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

impl Session {
    async fn current(&self) -> Option<Account> {
        let auth = &self.evidence;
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
                    AND lower(d.name) = lower(split_part(u.email, '@', 2))
                    AND m.email = u.email AND m.is_primary AND m.enabled
                    AND mailbox_lifecycle_access_allowed(m.id)
                    AND check_user_app_entitlement(u.id, 'mail')
                    AND NOT is_guest_account(u.id)
                    AND t.family_id = $3::text::uuid AND t.token_type = 'refresh'
                    AND t.rotated_at IS NULL AND t.revoked_at IS NULL AND t.expires_at > now()
                    AND to_timestamp($6::bigint) > now()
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
                ],
            ),
        )
        .await
        .ok()?
        .ok()?;
        let [row] = rows.as_slice() else { return None };
        let tenant = row.try_get::<_, i64>(2).ok()?;
        if tenant <= 0
            || tenant != self.user.domain_id()?
            || row.try_get::<_, &str>(5).ok()? != auth.token_id()
        {
            return None;
        }
        Some(Account {
            key: AuthorityKey {
                actor: ActorId::new(row.try_get(0).ok()?).ok()?,
                scope: ResourceScope::Mailbox(MailboxId::new(row.try_get(1).ok()?).ok()?),
                generation: self.user.generation(),
            },
            tenant,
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
                || claims.issued_at() <= 0
                || claims.token_id().is_empty()
                || parse_uuid(claims.token_family()).as_deref() != Some(claims.token_family())
            {
                return None;
            }
            let principal = claims.mint_primary_mailbox(&self.factory).await.ok()?;
            principal.require_owner().ok()?;
            principal.require_read().ok()?;
            let authenticated = AuthorityKey {
                actor,
                scope: ResourceScope::Mailbox(claims.primary_mailbox()?),
                generation: principal.generation(),
            };
            if principal.actor() != actor
                || ResourceScope::Mailbox(principal.mailbox()) != authenticated.scope
            {
                return None;
            }
            let session = Session {
                factory: self.factory.clone(),
                user: claims.mint_user(&self.factory).await.ok()?,
                evidence: claims.clone(),
            };
            let account = session.current().await?;
            authenticated.check_current(account.key).ok()?;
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
        Some(&self.principal)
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
                mailbox: self.principal.mailbox(),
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
        matches!(self.service, Service::Ews).then_some(self)
    }

    fn transport(&self) -> Option<mapi::MapiBinding<'_>> {
        let Service::Mapi(transport) = &self.service else {
            return None;
        };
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
                || self.current_authority(principal).await.is_none()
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
        let key = self.account.key;
        if principal != &self.principal
            || key.actor != principal.actor()
            || key.scope != ResourceScope::Mailbox(principal.mailbox())
            || key.generation != principal.generation()
            || self.account.tenant <= 0
            || self.session.user.domain_id()? != self.account.tenant
        {
            return None;
        }
        Some(MailboxScope {
            tenant_id: self.account.tenant,
            mailbox: self.principal.mailbox(),
        })
    }

    async fn current_authority(&self, principal: &MailboxPrincipal) -> Option<AuthorityKey> {
        if principal != &self.principal {
            return None;
        }
        let current = self.session.current().await?;
        (current == self.account).then_some(current.key)
    }

    async fn read(
        &self,
        _: &MailboxPrincipal,
        operation: ews_soap::Operation,
        _: Vec<u8>,
    ) -> Response<Body> {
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
        _: &MutateCapability,
        _: &items::Request,
    ) -> Result<batch::Snapshot, DispatchError> {
        Err(DispatchError::Unavailable)
    }
    async fn execute_batch(
        &self,
        _: &MutateCapability,
        _: &[items::Mutation<'_>],
    ) -> Result<batch::Outcomes, DispatchError> {
        Err(DispatchError::Unavailable)
    }
    fn delegate_scope(
        &self,
        _: &MailboxPrincipal,
    ) -> Option<(delegates::Principal, delegates::Mailbox<'_>)> {
        None
    }
    async fn delegate(
        &self,
        _: &MailboxPrincipal,
        _: &delegates::AuthorizedRequest<'_>,
    ) -> Result<delegate::Outcome, DispatchError> {
        Err(DispatchError::Unavailable)
    }
    async fn resolve_folder<'a>(
        &'a self,
        _: &MailboxPrincipal,
        _: &FolderId,
    ) -> Result<folder::Snapshot<'a>, DispatchError> {
        Err(DispatchError::Unavailable)
    }
    async fn folder(
        &self,
        _: &MailboxPrincipal,
        _: &FolderId,
        _: folder::Operation<'_>,
    ) -> Result<String, DispatchError> {
        Err(DispatchError::Unavailable)
    }
    async fn oof(&self, _: &MailboxPrincipal, _: EwsRequest<'_>) -> Result<String, DispatchError> {
        Err(DispatchError::Unavailable)
    }
    async fn subscription(
        &self,
        _: &MailboxPrincipal,
        _: &str,
    ) -> Result<Arc<streaming::Subscription>, streaming::LookupError> {
        Err(streaming::LookupError::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
