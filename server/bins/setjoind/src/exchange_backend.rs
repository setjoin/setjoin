//! HTTPS Exchange admission and primary mailbox binding. Only PolicyGate can
//! issue the evidence accepted here. Never turn OAuth introspection JSON into
//! a mailbox capability.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use http_body_util::BodyExt as _;
use hyper::{header, Request, Response, StatusCode};
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use serde_json::{json, Value};
use setjoin_authz::{
    auth_authority::AuthFuture,
    policy_gate::{AuthKind, GateAdmission, ProtocolSurface},
    principals::{MailboxPrincipal, MutateCapability, ReadCapability, TxFactory, UserPrincipal},
};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::CommandEnvelope,
    ids::{parse_nonzero_uuid, ActorId, Digest, Generation, MailboxId, OperationId},
};
use setjoin_drive::{git_pack_index::ObjectId, git_smart_http::ObjectFormat};
use setjoin_http_adapters::{
    autodiscover_handler::{AliasDirectory, DiscoveryPolicy},
    autodiscover_oab_dispatch::MailboxSettings,
    autodiscover_scp_adapter,
    drive_git_repo_adapter::{Grant, Repository},
    ews_batch_item_ops_adapter as batch, ews_delegate_ops_adapter as delegate,
    ews_dispatch::{EwsHost, MailboxScope},
    ews_folder_perms_adapter as folder,
    ews_oof_adapter::{Delivery, DispatchError, EwsRequest, Folders, SubscriptionRequest},
    ews_streaming_notify_adapter as streaming,
    exchange_protocol_router::{Endpoint, ProtocolHost, ProtocolSurfaceFlags},
    http_gate::HttpPolicyGate,
    mapi_dispatch as mapi, Body, RequestContext,
};
use setjoin_http_wire::{
    autodiscover::{same_mailbox as same_smtp, Endpoints, PublishedProtocols, Settings},
    ews_availability as availability, ews_batch_item_ops as items,
    ews_conversation::FolderId,
    ews_create_item as create, ews_delegate_ops as delegates, ews_oof_settings as oof, ews_soap,
    ews_streaming_notify as notify,
    ews_subscription::Event,
    ews_sync_hierarchy as hierarchy, input, mapi_http, mapi_nspi, query, response, xml_escape,
};
use setjoin_identity::saml_acs::xml as bounded_xml;
use setjoin_pg::{CommandOutcome, Param, Row, StatementFailure, Type};
use tokio::sync::Mutex;

use crate::exchange_service_host::{bearer, ExchangeBackend, ServiceGrant, ServiceHost};
use crate::ExchangeDenial;

pub struct TrialResourceBinding {
    pub(crate) factory: TxFactory,
    pub(crate) gate: Arc<dyn HttpPolicyGate>,
    pub(crate) probe_allowed: crate::exchange_mapi_session::AllowedIdentity,
    pub(crate) active_allowed: crate::exchange_mapi_session::AllowedIdentity,
    pub(crate) fixture: crate::exchange_mapi_session::FixtureSpec,
    #[allow(dead_code)]
    pub(crate) config_id: String,
}

impl TrialResourceBinding {
    /// Builds an isolated trial resource binding backed strictly by an
    /// audit-keyed `setjoin_app` pool (stripping any worker pool capability).
    #[allow(dead_code)]
    pub fn new(
        factory: &TxFactory,
        gate: Arc<dyn HttpPolicyGate>,
        probe_allowed: crate::exchange_mapi_session::AllowedIdentity,
        active_allowed: crate::exchange_mapi_session::AllowedIdentity,
        fixture: crate::exchange_mapi_session::FixtureSpec,
        config_id: String,
    ) -> Result<Self, String> {
        if !factory.app_pool().has_audit_keys() {
            return Err("isolated trial requires audit-keyed AppPool".into());
        }
        if config_id.is_empty() {
            return Err("isolated trial requires non-empty config_id".into());
        }
        fixture.validate().map_err(str::to_owned)?;
        let app_only = TxFactory::with_group_resolver(
            factory.app_pool().clone(),
            factory.group_resolver().clone(),
        );
        Ok(Self {
            factory: app_only,
            gate,
            probe_allowed,
            active_allowed,
            fixture,
            config_id,
        })
    }
}

pub struct IsolatedTrialRuntime {
    pub resources: TrialResourceBinding,
    pub store: Arc<crate::exchange_mapi_session::MapiSessionStore>,
    pub executor: Arc<dyn crate::exchange_mapi_session::IsolatedMapiExecutor>,
    #[cfg(feature = "route-tests")]
    pub pg17_backed: bool,
    expiry_cancel: Option<tokio_util::sync::CancellationToken>,
    _expiry_handle: Option<tokio::task::JoinHandle<()>>,
}

impl IsolatedTrialRuntime {
    /// Builds an isolated trial runtime and starts the supervised expiry timer
    /// when called inside a Tokio runtime. Dropping the runtime cancels it.
    #[allow(dead_code)] // Wired by P07 isolated trial host.
    pub fn new(
        resources: TrialResourceBinding,
        store: Arc<crate::exchange_mapi_session::MapiSessionStore>,
        executor: Arc<dyn crate::exchange_mapi_session::IsolatedMapiExecutor>,
        #[cfg(feature = "route-tests")] pg17_backed: bool,
    ) -> Result<Self, String> {
        if tokio::runtime::Handle::try_current().is_err() {
            return Err("isolated trial runtime requires an active Tokio runtime".into());
        }
        let cancel = tokio_util::sync::CancellationToken::new();
        let handle = store.spawn_expiry_task(cancel.clone());
        Ok(Self {
            resources,
            store,
            executor,
            #[cfg(feature = "route-tests")]
            pg17_backed,
            expiry_cancel: Some(cancel),
            _expiry_handle: Some(handle),
        })
    }
}

impl Drop for IsolatedTrialRuntime {
    fn drop(&mut self) {
        if let Some(cancel) = self.expiry_cancel.take() {
            cancel.cancel();
        }
    }
}

fn parse_nspi_bind(tenant_id: i64, bytes: &[u8]) -> Result<(), StatusCode> {
    let ctx = mapi_nspi::SessionContext::new(tenant_id, "isolated-trial", [1u8; 16])
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut handle = mapi_nspi::OwnedSessionHandle::new(ctx);
    match handle.parse_request(ctx, mapi_nspi::RequestType::Bind, bytes) {
        Ok(frame)
            if matches!(
                frame.body,
                mapi_nspi::Request::Bind {
                    flags: 0,
                    state: None
                }
            ) =>
        {
            Ok(())
        }
        Ok(_) => Err(StatusCode::FORBIDDEN),
        Err(_) => Err(StatusCode::BAD_REQUEST),
    }
}

fn parse_nspi_bound(
    tenant_id: i64,
    kind: mapi_nspi::RequestType,
    bytes: &[u8],
) -> Result<mapi_nspi::Request, StatusCode> {
    let ctx = mapi_nspi::SessionContext::new(tenant_id, "isolated-trial", [1u8; 16])
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut handle = mapi_nspi::OwnedSessionHandle::new(ctx);
    handle
        .parse_request(ctx, mapi_nspi::RequestType::Bind, &[0u8; 9])
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let _ = handle
        .encode_response(
            ctx,
            &mapi_http::Frame {
                body: mapi_nspi::Response::Bind {
                    error_code: 0,
                    server_guid: [0u8; 16],
                },
                auxiliary: Vec::new(),
            },
        )
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    handle
        .parse_request(ctx, kind, bytes)
        .map(|f| f.body)
        .map_err(|_| StatusCode::BAD_REQUEST)
}

pub struct ProductionExchangeBackend {
    factory: TxFactory,
    discovery: Option<Arc<Discovery>>,
    hierarchy_key: [u8; 32],
    subscriptions: Subscriptions,
    isolated_trial: Option<Arc<IsolatedTrialRuntime>>,
}

struct Discovery {
    server: String,
    published: PublishedProtocols,
    ews: String,
    oab: String,
    store: String,
    book: String,
}

impl Discovery {
    fn configured(server: String, flags: ProtocolSurfaceFlags) -> Result<Self, String> {
        input::domain(&server).map_err(|_| "invalid Autodiscover HOSTNAME")?;
        let discovery = Self {
            // Qualification grants neither a published OAB nor a usable
            // MAPI context. Only EWS is available for discovery here.
            published: PublishedProtocols {
                ews: flags.ews,
                ..PublishedProtocols::default()
            },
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
    pub fn new(
        factory: &TxFactory,
        discovery: Option<(String, ProtocolSurfaceFlags)>,
    ) -> Result<Self, String> {
        // Cursors survive individual HTTP requests. A restart requires a fresh sync.
        let mut hierarchy_key = [0; 32];
        SystemRandom::new()
            .fill(&mut hierarchy_key)
            .map_err(|_| "EWS cursor key unavailable")?;
        // Strip the optional admin worker capability while sharing the request
        // pool and its runtime membership listener.
        Ok(Self {
            hierarchy_key,
            subscriptions: Subscriptions::default(),
            isolated_trial: None,
            factory: TxFactory::with_group_resolver(
                factory.app_pool().clone(),
                factory.group_resolver().clone(),
            ),
            discovery: discovery
                .map(|(hostname, flags)| Discovery::configured(hostname, flags))
                .transpose()?
                .map(Arc::new),
        })
    }

    /// Attaches an isolated trial runtime after verifying its application pool
    /// and group resolver are physically distinct from Core's and audit-keyed.
    #[allow(dead_code)] // Wired by P07 isolated trial host.
    pub fn with_isolated_trial(mut self, trial: Arc<IsolatedTrialRuntime>) -> Result<Self, String> {
        if !trial.resources.factory.app_pool().has_audit_keys() {
            return Err("isolated trial requires audit-keyed AppPool".into());
        }
        if trial
            .resources
            .factory
            .app_pool()
            .shares_pool(self.factory.app_pool())
        {
            return Err("isolated trial AppPool must be distinct from Core AppPool".into());
        }
        if Arc::ptr_eq(
            trial.resources.factory.group_resolver(),
            self.factory.group_resolver(),
        ) {
            return Err("isolated trial GroupResolver must be distinct from Core resolver".into());
        }
        self.isolated_trial = Some(trial);
        Ok(self)
    }

    /// Clones this Mailbox backend with an isolated trial runtime attached
    /// after verifying pool, resolver, and audit-key separation.
    pub(crate) fn clone_with_isolated_trial(
        &self,
        trial: Arc<IsolatedTrialRuntime>,
    ) -> Result<Self, String> {
        let copy = Self {
            factory: self.factory.clone(),
            discovery: self.discovery.clone(),
            hierarchy_key: self.hierarchy_key,
            subscriptions: self.subscriptions.clone(),
            isolated_trial: None,
        };
        copy.with_isolated_trial(trial)
    }

    pub(crate) fn isolated_trial(&self) -> Option<&Arc<IsolatedTrialRuntime>> {
        self.isolated_trial.as_ref()
    }

    pub(crate) fn published_protocols(&self) -> Option<PublishedProtocols> {
        self.discovery.as_ref().map(|discovery| discovery.published)
    }

    pub(crate) async fn dispatch(
        &self,
        gate: &dyn HttpPolicyGate,
        endpoint: Endpoint<'_>,
        request: Request<Body>,
        ctx: &RequestContext,
        id: String,
    ) -> Result<Response<Body>, ExchangeDenial> {
        match self
            .dispatch_authenticated(gate, endpoint, request, ctx, id.clone())
            .await
        {
            Err(ExchangeDenial::Unauthorized) => {
                // A generic gateway challenge may include mechanisms this
                // JWT-only provider cannot verify.
                let mut reply =
                    response::empty_response(StatusCode::UNAUTHORIZED, ctx.identity.proto, &id);
                reply.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    header::HeaderValue::from_static("Bearer realm=\"mailserver\""),
                );
                Ok(reply)
            }
            result => result,
        }
    }

    async fn dispatch_authenticated(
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
        let guid = (endpoint == Endpoint::Mapi)
            .then(|| mailbox_guid(grant.host.account.tenant, grant.host.principal.mailbox()));
        if !matches_account(
            &request,
            endpoint,
            &grant.host.account.email,
            guid.as_deref(),
        ) {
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
        if endpoint == Endpoint::Autodiscover {
            request
                .extensions_mut()
                .insert(grant.host.discovery_policy().ok_or(Forbidden)?);
        }
        let mut reply = grant.dispatch(endpoint, request, ctx, id.clone()).await?;
        // Discovery can buffer an upload after taking its directory snapshot.
        // EWS and MAPI check live authority inside their operation callbacks.
        // MAPI maps a failed callback and a foreign DN to the same status.
        let recheck = matches!(endpoint, Endpoint::Autodiscover | Endpoint::Ews)
            || (endpoint == Endpoint::Mapi && reply.status() == StatusCode::FORBIDDEN);
        if reply.status() == StatusCode::UNAUTHORIZED
            || (recheck && grant.host.live_key(&grant.host.principal).await.is_none())
        {
            return Err(Unauthorized);
        }
        if endpoint == Endpoint::Autodiscover && !grant.host.trial_discovery_still_valid() {
            return Ok(response::empty_response(
                StatusCode::SERVICE_UNAVAILABLE,
                ctx.identity.proto,
                &id,
            ));
        }
        if reply.status() == StatusCode::OK {
            if let Service::Ews(ews) = &mut grant.host.service {
                let leases = ews.take_opened();
                if !leases.is_empty() {
                    let check = reply
                        .extensions_mut()
                        .remove::<streaming::DeliveryCheck>()
                        .ok_or(Forbidden)?;
                    return Ok(
                        reply.map(|body| AccountHost::watch(grant.host, body, leases, check))
                    );
                }
            }
        }
        Ok(reply)
    }
}

// Native mailboxes use a namespaced UUIDv8 over the same stable identifiers
// as the private legacy DN. An AD user object GUID is a different identity.
fn mailbox_guid_bytes(tenant: i64, mailbox: MailboxId) -> [u8; 16] {
    let mut hash = digest::Context::new(&digest::SHA256);
    hash.update(b"Setjoin.Exchange.Mailbox.v1\0");
    hash.update(&tenant.to_be_bytes());
    hash.update(&mailbox.get().to_be_bytes());
    let hash = hash.finish();
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&hash.as_ref()[..16]);
    bytes[6] = bytes[6] & 0x0f | 0x80;
    bytes[8] = bytes[8] & 0x3f | 0x80;
    bytes
}

fn mailbox_guid(tenant: i64, mailbox: MailboxId) -> String {
    let bytes = mailbox_guid_bytes(tenant, mailbox);
    let hex = format!("{:032x}", u128::from_be_bytes(bytes));
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

// Hints can only narrow the independently resolved account. The GUID form
// is specific to the MAPI query selector. Anchors remain SMTP addresses.
fn matches_account<B>(
    request: &Request<B>,
    endpoint: Endpoint<'_>,
    email: &str,
    guid: Option<&str>,
) -> bool {
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return false;
    }
    let matches = |hint: &str| same_smtp(email, hint);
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
    !malformed
        && ids.next().is_none_or(|(_, id)| {
            matches(id)
                || (endpoint == Endpoint::Mapi
                    && id.split_once('@').is_some_and(|(user, host)| {
                        host.eq_ignore_ascii_case(domain)
                            && guid.is_some_and(|g| user.eq_ignore_ascii_case(g))
                    }))
        })
        && ids.next().is_none()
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

// Use identical live-session evidence for the initial read and the
// mutating statement. Check uniqueness before comparing the access JTI.
macro_rules! live_account_sql {
    () => {
        "SELECT m.user_id, m.id, m.domain_id, m.email, m.display_name,
                left(encode(sha256(t.token_hash), 'hex'), 32) AS access_jti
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
          LIMIT 2"
    };
}

// The retained transport is a library fixture only. Stock HTTPS continues
// to create an unbound, request-local transport in resolve().
#[cfg(feature = "route-tests")]
pub(crate) mod mapi_store;

macro_rules! owner_write {
    ($tail:literal) => {
        concat!("WITH candidates AS MATERIALIZED (", live_account_sql!(),
            "), owner AS MATERIALIZED (
                SELECT m.id, m.user_id, m.jmap_email_state, m.litigation_hold
                  FROM public.mailboxes m JOIN candidates c ON c.id = m.id AND c.user_id = m.user_id
                 WHERE m.id = $8 AND m.user_id = $1 AND m.domain_id = $7 AND m.email = $2
                   AND m.enabled AND m.is_primary AND c.access_jti = $5
                   AND (SELECT count(*) FROM candidates) = 1
                 FOR UPDATE OF m
             ) ", $tail)
    };
}

#[cfg(feature = "route-tests")]
pub mod eas_provision;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResolveError {
    Unauthorized,
    Forbidden,
    Unavailable,
}

#[derive(Debug)]
#[cfg(feature = "route-tests")]
pub(crate) enum MailboxQueryError {
    Forbidden,
    Timeout,
    Sql(StatementFailure),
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

    async fn current_checked(&self) -> Result<Account, ResolveError> {
        let auth = &self.evidence;
        let tenant = self.user.domain_id().ok_or(ResolveError::Unauthorized)?;
        let mailbox = auth
            .primary_mailbox()
            .ok_or(ResolveError::Unauthorized)?
            .get();
        let expires_at = auth.expires_at().ok_or(ResolveError::Unauthorized)?;
        // Check the actual transaction's login and effective role, even after
        // pool recycling. Never infer privilege from the configured DSN.
        let rows = tokio::time::timeout(
            setjoin_authz::precheck_timeout(),
            self.factory.run_user_read_pipelined(
                &self.user,
                live_account_sql!(),
                &[
                    (&self.user.user().get(), Type::INT8),
                    (&auth.email(), Type::TEXT),
                    (&auth.token_family(), Type::TEXT),
                    (&auth.issued_at(), Type::INT8),
                    (&auth.token_id(), Type::TEXT),
                    (&expires_at, Type::INT8),
                    (&tenant, Type::INT8),
                    (&mailbox, Type::INT8),
                ],
            ),
        )
        .await
        .map_err(|_| ResolveError::Unavailable)?
        .map_err(|_| ResolveError::Unavailable)?;
        let [row] = rows.as_slice() else {
            return Err(ResolveError::Unauthorized);
        };
        if row
            .try_get::<_, &str>(5)
            .map_err(|_| ResolveError::Unavailable)?
            != auth.token_id()
        {
            return Err(ResolveError::Unauthorized);
        }
        Ok(Account {
            key: AuthorityKey {
                actor: ActorId::new(row.try_get(0).map_err(|_| ResolveError::Unavailable)?)
                    .map_err(|_| ResolveError::Unauthorized)?,
                scope: ResourceScope::Mailbox(
                    MailboxId::new(row.try_get(1).map_err(|_| ResolveError::Unavailable)?)
                        .map_err(|_| ResolveError::Unauthorized)?,
                ),
                generation: self.user.generation(),
            },
            tenant: row.try_get(2).map_err(|_| ResolveError::Unavailable)?,
            email: row.try_get(3).map_err(|_| ResolveError::Unavailable)?,
            display_name: row.try_get(4).map_err(|_| ResolveError::Unavailable)?,
        })
    }

    #[allow(dead_code)]
    async fn current(&self) -> Option<Account> {
        self.current_checked().await.ok()
    }
}

impl ProductionExchangeBackend {
    pub(crate) async fn resolve_retained(
        &self,
        endpoint: Endpoint<'_>,
        actor: ActorId,
        claims: &GateAdmission,
        ctx: &RequestContext,
    ) -> Result<ServiceGrant<AccountHost>, ResolveError> {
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
            return Err(ResolveError::Unauthorized);
        }
        let map_principal = |err| match err {
            setjoin_authz::principals::PrincipalError::Unavailable(_) => ResolveError::Unavailable,
            _ => ResolveError::Forbidden,
        };
        let principal = claims
            .mint_primary_mailbox(&self.factory)
            .await
            .map_err(map_principal)?;
        let session = Session {
            factory: self.factory.clone(),
            user: claims
                .mint_user(&self.factory)
                .await
                .map_err(map_principal)?,
            evidence: claims.clone(),
        };
        let authenticated = session.binding(&principal).ok_or(ResolveError::Forbidden)?;
        let account = session.current_checked().await?;
        if !account.matches(authenticated, session.user.domain_id(), claims.email()) {
            return Err(ResolveError::Forbidden);
        }
        let service = match endpoint {
            Endpoint::Autodiscover => {
                let discovery = self.discovery.clone().ok_or(ResolveError::Forbidden)?;
                discovery
                    .settings(&account.email, &account.display_name)
                    .validate()
                    .map_err(|_| ResolveError::Forbidden)?;
                Service::Discovery(discovery)
            }
            Endpoint::Ews => Service::Ews(Ews {
                hierarchy_key: self.hierarchy_key,
                subscriptions: self.subscriptions.clone(),
                opened: Mutex::default(),
            }),
            Endpoint::Eas | Endpoint::Oab(_) => Service::Qualification,
            Endpoint::Mapi => Service::Mapi(Box::new(Transport::new(&principal, account.tenant)?)),
            _ => return Err(ResolveError::Forbidden),
        };
        let trial_discovery = if matches!(endpoint, Endpoint::Autodiscover) {
            self.isolated_trial.as_ref().and_then(|trial| {
                let g = trial.store.gate().lock().ok()?;
                let crate::exchange_mapi_session::TrialLifecycleState::Active {
                    generation: lifecycle_gen,
                } = g.lifecycle()
                else {
                    return None;
                };
                let allowed = &trial.resources.active_allowed;
                let admitted = allowed.actor_id == principal.actor().get()
                    && allowed.tenant_id == account.tenant
                    && allowed.mailbox_id == principal.mailbox().get()
                    && allowed.device_id.as_deref().unwrap_or("") == claims.device_id();
                admitted.then(|| TrialDiscoveryLease {
                    trial: trial.clone(),
                    lifecycle_gen,
                    authority_gen: g.authority_generation(),
                })
            })
        } else {
            None
        };
        Ok(ServiceGrant {
            authenticated,
            current: account.key,
            host: AccountHost {
                principal,
                session,
                account,
                service,
                trial_discovery,
            },
        })
    }

    async fn resolve_with_factory(
        factory: &TxFactory,
        endpoint: Endpoint<'_>,
        actor: ActorId,
        claims: &GateAdmission,
        ctx: &RequestContext,
    ) -> Result<ServiceGrant<AccountHost>, ResolveError> {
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
            return Err(ResolveError::Unauthorized);
        }
        let map_principal = |err| match err {
            setjoin_authz::principals::PrincipalError::Unavailable(_) => ResolveError::Unavailable,
            _ => ResolveError::Forbidden,
        };
        let principal = claims
            .mint_primary_mailbox(factory)
            .await
            .map_err(map_principal)?;
        let session = Session {
            factory: factory.clone(),
            user: claims.mint_user(factory).await.map_err(map_principal)?,
            evidence: claims.clone(),
        };
        let authenticated = session.binding(&principal).ok_or(ResolveError::Forbidden)?;
        let account = session.current_checked().await?;
        if !account.matches(authenticated, session.user.domain_id(), claims.email()) {
            return Err(ResolveError::Forbidden);
        }
        let service = match endpoint {
            Endpoint::Mapi => Service::Mapi(Box::new(Transport::new(&principal, account.tenant)?)),
            _ => return Err(ResolveError::Forbidden),
        };
        Ok(ServiceGrant {
            authenticated,
            current: account.key,
            host: AccountHost {
                principal,
                session,
                account,
                service,
                trial_discovery: None,
            },
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn dispatch_isolated(
        &self,
        endpoint: Endpoint<'_>,
        mut request: Request<Body>,
        ctx: &RequestContext,
        id: String,
        trial: &Arc<IsolatedTrialRuntime>,
        cookie_ep: crate::exchange_mapi_cookies::MapiCookieEndpoint,
        cookies: crate::exchange_mapi_cookies::PrivateMapiCookies,
        admission_epoch: u64,
        arrival_ticket: u64,
    ) -> Result<Response<Body>, ExchangeDenial> {
        Box::pin(async move {
            use crate::exchange_mapi_session::{
                self as sess, AccountBinding, IdentityBinding, TrialAdmissionStamp,
                TrialLifecycleState, TrialMode,
            };
            let proto_reply = |status: StatusCode, code: &str, challenge: bool| {
                let mut reply = response::empty_response(status, ctx.identity.proto, &id);
                let h = reply.headers_mut();
                h.insert(
                    "x-responsecode",
                    header::HeaderValue::from_str(code)
                        .unwrap_or_else(|_| header::HeaderValue::from_static("1")),
                );
                h.insert(
                    header::CACHE_CONTROL,
                    header::HeaderValue::from_static("private, no-store"),
                );
                if challenge {
                    h.insert(
                        header::WWW_AUTHENTICATE,
                        header::HeaderValue::from_static("Bearer realm=\"mailserver\""),
                    );
                }
                reply
            };
            if ctx.identity.proto != "https" || bearer(request.headers()).is_none() {
                return Ok(proto_reply(StatusCode::UNAUTHORIZED, "1", true));
            }
            let _proof_permit = if sess::has_all_device_proof_headers(request.headers()) {
                match trial.store.acquire_auth_proof_permit() {
                    Ok(p) => Some(p),
                    Err(_) => return Ok(proto_reply(StatusCode::SERVICE_UNAVAILABLE, "1", false)),
                }
            } else {
                None
            };
            // Wrap request body to normalize frame backing via copy_from_slice,
            // drop empty frames, enforce 128 KiB / 64 frames / deadline.
            let body_err = Arc::new(std::sync::atomic::AtomicU8::new(0));
            let deadline = tokio::time::Instant::now() + setjoin_authz::precheck_timeout();
            let bounded = BoundedBody {
                inner: std::mem::replace(
                    request.body_mut(),
                    http_body_util::BodyExt::boxed(
                        http_body_util::Full::new(bytes::Bytes::new()).map_err(|n| match n {}),
                    ),
                ),
                bytes_seen: 0,
                frames_seen: 0,
                sleep: Box::pin(tokio::time::sleep_until(deadline)),
                err_kind: body_err.clone(),
            };
            *request.body_mut() = http_body_util::BodyExt::boxed(bounded);
            // Authenticate strictly through trial.resources.gate (never Core's gate).
            let claims = match trial
                .resources
                .gate
                .admit_http(&mut request, ctx, ProtocolSurface::Http, true)
                .await
            {
                Ok(Some(c)) => match body_err.load(std::sync::atomic::Ordering::SeqCst) {
                    0 => c,
                    1 => return Ok(proto_reply(StatusCode::PAYLOAD_TOO_LARGE, "1", false)),
                    4 => return Ok(proto_reply(StatusCode::SERVICE_UNAVAILABLE, "1", false)),
                    _ => return Ok(proto_reply(StatusCode::BAD_REQUEST, "1", false)),
                },
                Ok(None) => {
                    return Ok(match body_err.load(std::sync::atomic::Ordering::SeqCst) {
                        1 => proto_reply(StatusCode::PAYLOAD_TOO_LARGE, "1", false),
                        2 | 3 | 5 => proto_reply(StatusCode::BAD_REQUEST, "1", false),
                        4 => proto_reply(StatusCode::SERVICE_UNAVAILABLE, "1", false),
                        _ => proto_reply(StatusCode::UNAUTHORIZED, "1", true),
                    });
                }
                Err(resp) => {
                    if resp.status().is_server_error()
                        || resp
                            .extensions()
                            .get::<setjoin_http_adapters::http_gate::DenylistUnavailableMarker>()
                            .is_some()
                    {
                        return Ok(proto_reply(StatusCode::SERVICE_UNAVAILABLE, "1", false));
                    }
                    if resp.status() == StatusCode::FORBIDDEN {
                        return Ok(proto_reply(StatusCode::FORBIDDEN, "1", false));
                    }
                    return Ok(proto_reply(StatusCode::UNAUTHORIZED, "1", true));
                }
            };
            let grant = match tokio::time::timeout(
                setjoin_authz::precheck_timeout(),
                Self::resolve_with_factory(
                    &trial.resources.factory,
                    endpoint,
                    claims.actor(),
                    &claims,
                    ctx,
                ),
            )
            .await
            {
                Ok(Ok(g)) => g,
                Ok(Err(ResolveError::Forbidden)) => {
                    return Ok(proto_reply(StatusCode::FORBIDDEN, "1", false));
                }
                Ok(Err(ResolveError::Unavailable)) | Err(_) => {
                    return Ok(proto_reply(StatusCode::SERVICE_UNAVAILABLE, "1", false));
                }
                Ok(Err(ResolveError::Unauthorized)) => {
                    return Ok(proto_reply(StatusCode::UNAUTHORIZED, "1", true));
                }
            };
            let guid = mailbox_guid(grant.host.account.tenant, grant.host.principal.mailbox());
            if !matches_account(
                &request,
                Endpoint::Mapi,
                &grant.host.account.email,
                Some(&guid),
            ) || matches!(grant.host.service, Service::Qualification)
            {
                return Ok(proto_reply(StatusCode::FORBIDDEN, "1", false));
            }
            let expires_at = match claims.expires_at() {
                Some(e) => e,
                None => return Ok(proto_reply(StatusCode::UNAUTHORIZED, "1", true)),
            };
            let (lifecycle, auth_gen) = {
                let Ok(g) = trial.store.gate().lock() else {
                    return Ok(proto_reply(StatusCode::SERVICE_UNAVAILABLE, "1", false));
                };
                (g.lifecycle(), g.authority_generation())
            };
            let (trial_gen, mode) = match lifecycle {
                TrialLifecycleState::Off { .. } => {
                    return Ok(proto_reply(StatusCode::OK, "16", false));
                }
                TrialLifecycleState::Draining { .. } => {
                    return Ok(proto_reply(StatusCode::OK, "18", false));
                }
                TrialLifecycleState::Probing { generation } => {
                    let allowed = &trial.resources.probe_allowed;
                    if allowed.actor_id != grant.host.principal.actor().get()
                        || allowed.tenant_id != grant.host.account.tenant
                        || allowed.mailbox_id != grant.host.principal.mailbox().get()
                        || allowed.device_id.as_deref().unwrap_or("") != claims.device_id()
                    {
                        return Ok(proto_reply(StatusCode::FORBIDDEN, "1", false));
                    }
                    (generation, TrialMode::Probing)
                }
                TrialLifecycleState::Active { generation } => {
                    let allowed = &trial.resources.active_allowed;
                    if allowed.actor_id != grant.host.principal.actor().get()
                        || allowed.tenant_id != grant.host.account.tenant
                        || allowed.mailbox_id != grant.host.principal.mailbox().get()
                        || allowed.device_id.as_deref().unwrap_or("") != claims.device_id()
                    {
                        return Ok(proto_reply(StatusCode::FORBIDDEN, "1", false));
                    }
                    (generation, TrialMode::Active)
                }
            };
            // Acquire execution reservation AFTER outer 401/403 denials so auth
            // denials always precede execution saturation (503).
            let reservation = match trial.store.reserve_op(sess::MAX_CTX_RETRY_RESULT) {
                Ok(r) => r,
                Err(_) => return Ok(proto_reply(StatusCode::SERVICE_UNAVAILABLE, "1", false)),
            };
            let stamp = TrialAdmissionStamp {
                trial_generation: trial_gen,
                authority_generation: auth_gen,
                mode,
                auth_expires_at: expires_at,
            };
            let identity = IdentityBinding {
                account: AccountBinding {
                    actor_id: grant.host.principal.actor().get(),
                    tenant_id: grant.host.account.tenant,
                    mailbox_id: grant.host.principal.mailbox().get(),
                    token_family: claims.token_family().to_owned(),
                    token_jti: claims.token_id().to_owned(),
                    issued_at: claims.issued_at(),
                    expires_at,
                    device_id: (!claims.device_id().is_empty())
                        .then(|| claims.device_id().to_owned()),
                },
                trial_generation: trial_gen,
                authority_generation: auth_gen,
            };
            if request.method() != hyper::Method::POST {
                let mut reply = proto_reply(StatusCode::METHOD_NOT_ALLOWED, "1", false);
                reply
                    .headers_mut()
                    .insert(header::ALLOW, header::HeaderValue::from_static("POST"));
                return Ok(reply);
            }
            // Strict MAPI/HTTP envelope validation using existing wire validators.
            let mut header_pairs = Vec::new();
            for (name, val) in request.headers().iter() {
                let Ok(s) = val.to_str() else {
                    return Ok(proto_reply(StatusCode::BAD_REQUEST, "1", false));
                };
                header_pairs.push((name.as_str(), s));
            }
            let Some(raw_req_type) = request
                .headers()
                .get("x-requesttype")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
            else {
                return Ok(proto_reply(StatusCode::BAD_REQUEST, "1", false));
            };
            let is_ping_raw = raw_req_type == "PING";
            let (req_type, mapi_req_id, client_app, validated_content_type, op_kind) =
                if is_ping_raw {
                    let hdrs = match mapi_http::validate_ping_headers(&header_pairs) {
                        Ok(h) => h,
                        Err(_) => return Ok(proto_reply(StatusCode::BAD_REQUEST, "1", false)),
                    };
                    (
                        "PING".to_owned(),
                        Some(hdrs.request_id.to_owned()),
                        hdrs.client_application.to_owned(),
                        mapi_http::CONTENT_TYPE.to_owned(),
                        sess::RetryOpKind::Execute,
                    )
                } else {
                    match cookie_ep {
                        crate::exchange_mapi_cookies::MapiCookieEndpoint::Emsmdb => {
                            let hdrs = match mapi_http::validate_headers(&header_pairs) {
                                Ok(h) => h,
                                Err(mapi_http::Error::UnsupportedRequestType) => {
                                    return Ok(proto_reply(StatusCode::FORBIDDEN, "1", false));
                                }
                                Err(_) => {
                                    return Ok(proto_reply(StatusCode::BAD_REQUEST, "1", false))
                                }
                            };
                            let (name, kind) = match hdrs.request_type {
                                mapi_http::RequestType::Connect => {
                                    ("Connect", sess::RetryOpKind::Connect)
                                }
                                mapi_http::RequestType::Execute => {
                                    ("Execute", sess::RetryOpKind::Execute)
                                }
                                mapi_http::RequestType::Disconnect => {
                                    ("Disconnect", sess::RetryOpKind::Disconnect)
                                }
                            };
                            (
                                name.to_owned(),
                                Some(hdrs.request_id.to_owned()),
                                hdrs.client_application.to_owned(),
                                mapi_http::CONTENT_TYPE.to_owned(),
                                kind,
                            )
                        }
                        crate::exchange_mapi_cookies::MapiCookieEndpoint::Nspi => {
                            let hdrs = match mapi_http::validate_nspi_headers(&header_pairs) {
                                Ok(h) => h,
                                Err(_) => {
                                    return Ok(proto_reply(StatusCode::BAD_REQUEST, "1", false))
                                }
                            };
                            let kind = match sess::validate_nspi_request_type(hdrs.request_type) {
                                Ok(Some(mapi_nspi::RequestType::Bind)) => sess::RetryOpKind::Bind,
                                Ok(Some(mapi_nspi::RequestType::ResolveNames)) => {
                                    sess::RetryOpKind::ResolveNames
                                }
                                Ok(Some(mapi_nspi::RequestType::Unbind)) => {
                                    sess::RetryOpKind::Unbind
                                }
                                Ok(Some(_)) => {
                                    return Ok(proto_reply(StatusCode::FORBIDDEN, "1", false))
                                }
                                Ok(None) => {
                                    return Ok(proto_reply(StatusCode::BAD_REQUEST, "1", false))
                                }
                                Err(st) => return Ok(proto_reply(st, "1", false)),
                            };
                            (
                                hdrs.request_type.to_owned(),
                                Some(hdrs.request_id.to_owned()),
                                hdrs.client_application.to_owned(),
                                mapi_http::CONTENT_TYPE.to_owned(),
                                kind,
                            )
                        }
                    }
                };
            let anchor = request
                .headers()
                .get("x-anchormailbox")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let is_ping = is_ping_raw;
            let body_bytes = if is_ping {
                if read_strict_empty_ping_body(&mut request).await.is_err() {
                    return Ok(match body_err.load(std::sync::atomic::Ordering::SeqCst) {
                        1 => proto_reply(StatusCode::PAYLOAD_TOO_LARGE, "1", false),
                        4 => proto_reply(StatusCode::SERVICE_UNAVAILABLE, "1", false),
                        _ => proto_reply(StatusCode::BAD_REQUEST, "1", false),
                    });
                }
                Vec::new()
            } else {
                match read_strict_nspi_body(&mut request, sess::MAX_ISOLATED_WIRE_BYTES).await {
                    Ok(b) => b,
                    Err(err) => {
                        let kind = body_err.load(std::sync::atomic::Ordering::SeqCst);
                        if kind == 1 || err == StatusCode::PAYLOAD_TOO_LARGE {
                            return Ok(proto_reply(StatusCode::PAYLOAD_TOO_LARGE, "1", false));
                        }
                        if kind == 4 {
                            return Ok(proto_reply(StatusCode::SERVICE_UNAVAILABLE, "1", false));
                        }
                        return Ok(proto_reply(StatusCode::BAD_REQUEST, "1", false));
                    }
                }
            };
            if let Err(st) = reservation.charge_dynamic(body_bytes.len()) {
                return Ok(proto_reply(st, "1", false));
            }
            let is_open = matches!(
                (cookie_ep, req_type.as_str()),
                (
                    crate::exchange_mapi_cookies::MapiCookieEndpoint::Emsmdb,
                    "Connect"
                ) | (
                    crate::exchange_mapi_cookies::MapiCookieEndpoint::Nspi,
                    "Bind"
                )
            );
            let is_teardown = matches!(
                (cookie_ep, req_type.as_str()),
                (
                    crate::exchange_mapi_cookies::MapiCookieEndpoint::Emsmdb,
                    "Disconnect"
                ) | (
                    crate::exchange_mapi_cookies::MapiCookieEndpoint::Nspi,
                    "Unbind"
                )
            );
            let build_reply =
                |code: &str,
                 body: Box<[u8]>,
                 cookies_out: Vec<header::HeaderValue>,
                 ctx_slot: Option<(usize, u64, u64)>,
                 pinned_auth_deadline: Option<std::time::Instant>,
                 extra_exp: Option<std::time::Duration>| {
                    let guarded = sess::GuardedBody::new(
                        body,
                        trial.store.gate().clone(),
                        trial.store.clock().clone(),
                        stamp,
                        admission_epoch,
                        ctx_slot,
                        pinned_auth_deadline,
                        reservation.inner(),
                    );
                    let mut reply = Response::new(http_body_util::BodyExt::boxed(guarded));
                    *reply.status_mut() = StatusCode::OK;
                    let h = reply.headers_mut();
                    h.insert(
                        "x-responsecode",
                        header::HeaderValue::from_str(code)
                            .unwrap_or_else(|_| header::HeaderValue::from_static("1")),
                    );
                    h.insert(
                        header::CONTENT_TYPE,
                        header::HeaderValue::from_static(mapi_http::CONTENT_TYPE),
                    );
                    h.insert(
                        header::CACHE_CONTROL,
                        header::HeaderValue::from_static("private, no-store"),
                    );
                    if let Some(mrid) = &mapi_req_id {
                        if let Ok(hv) = header::HeaderValue::from_str(mrid) {
                            h.insert("x-requestid", hv);
                        }
                    }
                    if let Some(rem) = extra_exp {
                        if let Ok(hv) =
                            header::HeaderValue::from_str(&mapi_http::format_expiration_info(rem))
                        {
                            h.insert("x-expirationinfo", hv);
                        }
                    }
                    reply.extensions_mut().insert(sess::PendingHeaderFence::new(
                        trial.store.gate().clone(),
                        trial.store.clock().clone(),
                        stamp,
                        admission_epoch,
                        ctx_slot,
                        pinned_auth_deadline,
                        cookies_out,
                    ));
                    reply
                };
            #[cfg(feature = "route-tests")]
            let host_arc = Arc::new(grant.host);
            #[cfg(feature = "route-tests")]
            let active_executor: Arc<dyn sess::IsolatedMapiExecutor> = if trial.pg17_backed {
                Arc::new(mapi_store::session_adapter::Pg17SessionExecutor::new(
                    host_arc.clone(),
                ))
            } else {
                trial.executor.clone()
            };
            #[cfg(not(feature = "route-tests"))]
            let active_executor = trial.executor.clone();
            #[cfg(feature = "route-tests")]
            let live_host = &host_arc;
            #[cfg(not(feature = "route-tests"))]
            let live_host = &grant.host;
            if is_open {
                // 1. Validate wire frame FIRST before touching session state.
                let op = match cookie_ep {
                    crate::exchange_mapi_cookies::MapiCookieEndpoint::Emsmdb => {
                        let parsed = match mapi_http::parse_request(
                            mapi_http::RequestType::Connect,
                            &body_bytes,
                        ) {
                            Ok(f) => f,
                            Err(_) => return Ok(proto_reply(StatusCode::BAD_REQUEST, "1", false)),
                        };
                        let mapi_http::Request::Connect {
                            user_dn, flags: 0, ..
                        } = parsed.body
                        else {
                            return Ok(proto_reply(StatusCode::FORBIDDEN, "1", false));
                        };
                        sess::ValidatedIsolatedOp::Connect {
                            user_dn: user_dn.to_owned(),
                        }
                    }
                    crate::exchange_mapi_cookies::MapiCookieEndpoint::Nspi => {
                        if let Err(st) = parse_nspi_bind(identity.account.tenant_id, &body_bytes) {
                            return Ok(proto_reply(st, "1", false));
                        }
                        sess::ValidatedIsolatedOp::Bind
                    }
                };
                // 2. Pre-validate cookies, stamp, clock, replacement, and quotas
                //    WITHOUT creating or destroying any context.
                if let Err(code) = trial.store.validate_open_or_replace(
                    cookie_ep,
                    &identity,
                    &stamp,
                    admission_epoch,
                    cookies,
                ) {
                    return Ok(proto_reply(StatusCode::OK, &code.to_string(), false));
                }
                // 3. Execute & recheck live authority BEFORE committing the slot.
                let view = sess::SessionView {
                    endpoint: cookie_ep,
                    context_id: 0,
                    handles: sess::HandleTable::new(),
                    tables: [None; sess::MAX_TABLES_PER_CONTEXT],
                    directory_policy: None,
                };
                let outcome = match active_executor
                    .execute(&identity, &trial.resources.fixture, &view, &op)
                    .await
                {
                    Ok(o) => o,
                    Err(sess::ExecutorError::Forbidden) => {
                        return Ok(proto_reply(StatusCode::FORBIDDEN, "1", false));
                    }
                    Err(sess::ExecutorError::BadRequest) => {
                        return Ok(proto_reply(StatusCode::BAD_REQUEST, "1", false));
                    }
                    Err(sess::ExecutorError::PayloadTooLarge) => {
                        return Ok(proto_reply(StatusCode::PAYLOAD_TOO_LARGE, "1", false));
                    }
                    Err(sess::ExecutorError::Unavailable) => {
                        return Ok(proto_reply(StatusCode::SERVICE_UNAVAILABLE, "1", false));
                    }
                };
                match active_executor
                    .verify_freshness(&identity, &trial.resources.fixture, &outcome.freshness)
                    .await
                {
                    Ok(()) => {}
                    Err(sess::FreshnessError::Unavailable) => {
                        return Ok(proto_reply(StatusCode::SERVICE_UNAVAILABLE, "1", false));
                    }
                    Err(sess::FreshnessError::Unauthorized) => {
                        return Ok(proto_reply(StatusCode::UNAUTHORIZED, "1", true));
                    }
                    Err(sess::FreshnessError::Stale) => {
                        return Ok(proto_reply(StatusCode::OK, "10", false));
                    }
                }
                match live_host.live_key_checked(&live_host.principal).await {
                    Ok(_) => {}
                    Err(ResolveError::Unavailable) => {
                        return Ok(proto_reply(StatusCode::SERVICE_UNAVAILABLE, "1", false));
                    }
                    Err(ResolveError::Forbidden) => {
                        return Ok(proto_reply(StatusCode::FORBIDDEN, "1", false));
                    }
                    Err(ResolveError::Unauthorized) => {
                        return Ok(proto_reply(StatusCode::UNAUTHORIZED, "1", true));
                    }
                }
                // 4. Commit slot atomically, persisting Bind's DirectoryPolicyMeta.
                let (hdrs, idx, ctx_id, commit_ticket, _retired) =
                    match trial.store.open_or_replace_context(
                        cookie_ep,
                        &identity,
                        &stamp,
                        admission_epoch,
                        cookies,
                        outcome.next_state.directory_policy,
                        &reservation,
                    ) {
                        Ok(v) => v,
                        Err(code) => {
                            return Ok(proto_reply(StatusCode::OK, &code.to_string(), false));
                        }
                    };
                reservation.bind_slot(idx, ctx_id, 0, std::time::Instant::now());
                return Ok(build_reply(
                    "0",
                    outcome.wire_response,
                    hdrs.to_vec(),
                    Some((idx, ctx_id, commit_ticket)),
                    None,
                    None,
                ));
            }
            // Validate teardown wire frame BEFORE staging teardown.
            if is_teardown {
                match cookie_ep {
                    crate::exchange_mapi_cookies::MapiCookieEndpoint::Emsmdb => {
                        match mapi_http::parse_request(
                            mapi_http::RequestType::Disconnect,
                            &body_bytes,
                        ) {
                            Ok(f) if matches!(f.body, mapi_http::Request::Disconnect) => {}
                            _ => return Ok(proto_reply(StatusCode::BAD_REQUEST, "1", false)),
                        }
                    }
                    crate::exchange_mapi_cookies::MapiCookieEndpoint::Nspi => {
                        match parse_nspi_bound(
                            identity.account.tenant_id,
                            mapi_nspi::RequestType::Unbind,
                            &body_bytes,
                        ) {
                            Ok(mapi_nspi::Request::Unbind { reserved: 0 }) => {}
                            Ok(_) => return Ok(proto_reply(StatusCode::FORBIDDEN, "1", false)),
                            Err(st) => return Ok(proto_reply(st, "1", false)),
                        }
                    }
                }
            }
            let seq_val = match cookies {
                crate::exchange_mapi_cookies::PrivateMapiCookies::Parsed {
                    seq: crate::exchange_mapi_cookies::SeqCookie::Value(s),
                    ..
                } => s,
                _ => 0,
            };
            let boot_id = trial.store.boot_id();
            let outcome = match trial.store.classify_request(
                cookie_ep,
                &identity,
                &stamp,
                admission_epoch,
                arrival_ticket,
                cookies,
                is_ping,
                is_teardown,
                |real_ctx_id| {
                    sess::CanonicalRequest {
                        protocol_version: sess::PROTOCOL_VERSION_V1,
                        boot_id,
                        endpoint: cookie_ep,
                        context_id: real_ctx_id,
                        identity: &identity,
                        op_kind,
                        seq: seq_val,
                        content_type: &validated_content_type,
                        client_application: &client_app,
                        anchor_mailbox: anchor.as_deref(),
                        body: &body_bytes,
                    }
                    .encode()
                },
            ) {
                Ok(o) => o,
                Err(sess::ClassifyError::Protocol(code)) => {
                    return Ok(proto_reply(StatusCode::OK, &code.to_string(), false));
                }
                Err(sess::ClassifyError::Http(st)) => {
                    return Ok(proto_reply(st, "1", false));
                }
            };
            match outcome {
                sess::ClassifyOutcome::Ping {
                    slot_idx,
                    context_id,
                    commit_ticket,
                    remaining,
                } => Ok(build_reply(
                    "0",
                    b"DONE\r\n\r\n".to_vec().into_boxed_slice(),
                    Vec::new(),
                    Some((slot_idx, context_id, commit_ticket)),
                    None,
                    Some(remaining),
                )),
                sess::ClassifyOutcome::Teardown {
                    slot_idx,
                    context_id,
                    owner_ticket,
                    previous_idle,
                    view,
                } => {
                    reservation.bind_slot(slot_idx, context_id, owner_ticket, previous_idle);
                    let td_op = match cookie_ep {
                        crate::exchange_mapi_cookies::MapiCookieEndpoint::Emsmdb => {
                            sess::ValidatedIsolatedOp::Disconnect
                        }
                        crate::exchange_mapi_cookies::MapiCookieEndpoint::Nspi => {
                            sess::ValidatedIsolatedOp::Unbind
                        }
                    };
                    let staged = match active_executor
                        .execute(&identity, &trial.resources.fixture, &view, &td_op)
                        .await
                    {
                        Ok(o) => o,
                        Err(sess::ExecutorError::Forbidden) => {
                            return Ok(proto_reply(StatusCode::FORBIDDEN, "1", false));
                        }
                        Err(sess::ExecutorError::BadRequest) => {
                            return Ok(proto_reply(StatusCode::BAD_REQUEST, "1", false));
                        }
                        Err(sess::ExecutorError::PayloadTooLarge) => {
                            return Ok(proto_reply(StatusCode::PAYLOAD_TOO_LARGE, "1", false));
                        }
                        Err(sess::ExecutorError::Unavailable) => {
                            return Ok(proto_reply(StatusCode::SERVICE_UNAVAILABLE, "1", false));
                        }
                    };
                    match active_executor
                        .verify_freshness(&identity, &trial.resources.fixture, &staged.freshness)
                        .await
                    {
                        Ok(()) => {}
                        Err(sess::FreshnessError::Unavailable) => {
                            return Ok(proto_reply(StatusCode::SERVICE_UNAVAILABLE, "1", false));
                        }
                        Err(sess::FreshnessError::Unauthorized) => {
                            return Ok(proto_reply(StatusCode::UNAUTHORIZED, "1", true));
                        }
                        Err(sess::FreshnessError::Stale) => {
                            return Ok(proto_reply(StatusCode::OK, "10", false));
                        }
                    }
                    match live_host.live_key_checked(&live_host.principal).await {
                        Ok(_) => {}
                        Err(ResolveError::Unavailable) => {
                            return Ok(proto_reply(StatusCode::SERVICE_UNAVAILABLE, "1", false));
                        }
                        Err(ResolveError::Forbidden) => {
                            return Ok(proto_reply(StatusCode::FORBIDDEN, "1", false));
                        }
                        Err(ResolveError::Unauthorized) => {
                            return Ok(proto_reply(StatusCode::UNAUTHORIZED, "1", true));
                        }
                    }
                    let (clear_headers, pinned_auth_deadline) = match trial.store.commit_teardown(
                        slot_idx,
                        context_id,
                        owner_ticket,
                        &stamp,
                        admission_epoch,
                    ) {
                        Ok(h) => h,
                        Err(code) => {
                            return Ok(proto_reply(StatusCode::OK, &code.to_string(), false));
                        }
                    };
                    reservation.mark_committed();
                    Ok(build_reply(
                        "0",
                        staged.wire_response,
                        clear_headers.to_vec(),
                        None,
                        Some(pinned_auth_deadline),
                        None,
                    ))
                }
                sess::ClassifyOutcome::Replay {
                    slot_idx,
                    context_id,
                    owner_ticket,
                    previous_idle,
                    commit_ticket,
                    cached_bytes,
                    freshness,
                } => {
                    reservation.bind_slot(slot_idx, context_id, owner_ticket, previous_idle);
                    match active_executor
                        .verify_freshness(&identity, &trial.resources.fixture, &freshness)
                        .await
                    {
                        Ok(()) => {}
                        Err(sess::FreshnessError::Unavailable) => {
                            return Ok(proto_reply(StatusCode::SERVICE_UNAVAILABLE, "1", false));
                        }
                        Err(sess::FreshnessError::Unauthorized) => {
                            return Ok(proto_reply(StatusCode::UNAUTHORIZED, "1", true));
                        }
                        Err(sess::FreshnessError::Stale) => {
                            return Ok(proto_reply(StatusCode::OK, "10", false));
                        }
                    }
                    match live_host.live_key_checked(&live_host.principal).await {
                        Ok(_) => {}
                        Err(ResolveError::Unavailable) => {
                            return Ok(proto_reply(StatusCode::SERVICE_UNAVAILABLE, "1", false));
                        }
                        Err(ResolveError::Forbidden) => {
                            return Ok(proto_reply(StatusCode::FORBIDDEN, "1", false));
                        }
                        Err(ResolveError::Unauthorized) => {
                            return Ok(proto_reply(StatusCode::UNAUTHORIZED, "1", true));
                        }
                    }
                    let set_cookies = match trial.store.finish_replay(
                        slot_idx,
                        context_id,
                        owner_ticket,
                        commit_ticket,
                        &stamp,
                        admission_epoch,
                    ) {
                        Ok(h) => h,
                        Err(code) => {
                            return Ok(proto_reply(StatusCode::OK, &code.to_string(), false));
                        }
                    };
                    reservation.mark_committed();
                    Ok(build_reply(
                        "0",
                        cached_bytes,
                        set_cookies.to_vec(),
                        Some((slot_idx, context_id, commit_ticket)),
                        None,
                        None,
                    ))
                }
                sess::ClassifyOutcome::Execute {
                    slot_idx,
                    context_id,
                    owner_ticket,
                    seq,
                    previous_idle,
                    canonical_bytes,
                    view,
                } => {
                    reservation.bind_slot(slot_idx, context_id, owner_ticket, previous_idle);
                    if let Err(st) = reservation.charge_dynamic(canonical_bytes.len()) {
                        return Ok(proto_reply(st, "1", false));
                    }
                    let op = match cookie_ep {
                        crate::exchange_mapi_cookies::MapiCookieEndpoint::Emsmdb => {
                            let parsed = match mapi_http::parse_request(
                                mapi_http::RequestType::Execute,
                                &body_bytes,
                            ) {
                                Ok(f) => f,
                                Err(_) => {
                                    return Ok(proto_reply(StatusCode::BAD_REQUEST, "1", false))
                                }
                            };
                            let mapi_http::Request::Execute {
                                flags: 0,
                                rop_buffer,
                                max_rop_out,
                            } = parsed.body
                            else {
                                return Ok(proto_reply(StatusCode::FORBIDDEN, "1", false));
                            };
                            let opcode = match sess::validate_single_readonly_execute(
                                rop_buffer,
                                parsed.auxiliary.len(),
                            ) {
                                Ok(op) => op,
                                Err(st) => return Ok(proto_reply(st, "1", false)),
                            };
                            sess::ValidatedIsolatedOp::ExecuteRop {
                                opcode,
                                rop_buffer: rop_buffer.to_vec(),
                                max_rop_out,
                            }
                        }
                        crate::exchange_mapi_cookies::MapiCookieEndpoint::Nspi => {
                            let parsed = match parse_nspi_bound(
                                identity.account.tenant_id,
                                mapi_nspi::RequestType::ResolveNames,
                                &body_bytes,
                            ) {
                                Ok(req) => req,
                                Err(st) => return Ok(proto_reply(st, "1", false)),
                            };
                            let mapi_nspi::Request::ResolveNames {
                                reserved: 0,
                                columns,
                                names,
                                ..
                            } = parsed
                            else {
                                return Ok(proto_reply(StatusCode::FORBIDDEN, "1", false));
                            };
                            sess::ValidatedIsolatedOp::ResolveNames { columns, names }
                        }
                    };
                    // Pre-charge conservative executor working memory BEFORE execution
                    // so allocation-heavy codecs cannot exceed the per-op scratch budget.
                    if let Err(st) = reservation.charge_dynamic(sess::MAX_CTX_NORMALIZED_INPUT) {
                        return Ok(proto_reply(st, "1", false));
                    }
                    let staged = match active_executor
                        .execute(&identity, &trial.resources.fixture, &view, &op)
                        .await
                    {
                        Ok(o) => o,
                        Err(sess::ExecutorError::Forbidden) => {
                            return Ok(proto_reply(StatusCode::FORBIDDEN, "1", false));
                        }
                        Err(sess::ExecutorError::BadRequest) => {
                            return Ok(proto_reply(StatusCode::BAD_REQUEST, "1", false));
                        }
                        Err(sess::ExecutorError::PayloadTooLarge) => {
                            return Ok(proto_reply(StatusCode::PAYLOAD_TOO_LARGE, "1", false));
                        }
                        Err(sess::ExecutorError::Unavailable) => {
                            return Ok(proto_reply(StatusCode::SERVICE_UNAVAILABLE, "1", false));
                        }
                    };
                    if let Err(st) = reservation.charge_dynamic(staged.wire_response.len()) {
                        return Ok(proto_reply(st, "1", false));
                    }
                    match active_executor
                        .verify_freshness(&identity, &trial.resources.fixture, &staged.freshness)
                        .await
                    {
                        Ok(()) => {}
                        Err(sess::FreshnessError::Unavailable) => {
                            return Ok(proto_reply(StatusCode::SERVICE_UNAVAILABLE, "1", false));
                        }
                        Err(sess::FreshnessError::Unauthorized) => {
                            return Ok(proto_reply(StatusCode::UNAUTHORIZED, "1", true));
                        }
                        Err(sess::FreshnessError::Stale) => {
                            return Ok(proto_reply(StatusCode::OK, "10", false));
                        }
                    }
                    match live_host.live_key_checked(&live_host.principal).await {
                        Ok(_) => {}
                        Err(ResolveError::Unavailable) => {
                            return Ok(proto_reply(StatusCode::SERVICE_UNAVAILABLE, "1", false));
                        }
                        Err(ResolveError::Forbidden) => {
                            return Ok(proto_reply(StatusCode::FORBIDDEN, "1", false));
                        }
                        Err(ResolveError::Unauthorized) => {
                            return Ok(proto_reply(StatusCode::UNAUTHORIZED, "1", true));
                        }
                    }
                    let scratch_used = reservation.dynamic_used();
                    let (set_cookies, commit_ticket) = match trial.store.commit_execution(
                        slot_idx,
                        context_id,
                        owner_ticket,
                        seq,
                        &stamp,
                        admission_epoch,
                        &canonical_bytes,
                        &staged.wire_response,
                        staged.next_state,
                        staged.effect,
                        staged.freshness,
                        scratch_used,
                    ) {
                        Ok(h) => h,
                        Err(code) => {
                            return Ok(proto_reply(StatusCode::OK, &code.to_string(), false));
                        }
                    };
                    reservation.mark_committed();
                    Ok(build_reply(
                        "0",
                        staged.wire_response,
                        set_cookies.to_vec(),
                        Some((slot_idx, context_id, commit_ticket)),
                        None,
                        None,
                    ))
                }
            }
        })
        .await
    }
}

/// Unconditionally compiled strict NSPI request body reader shared by
/// `dispatch_isolated` (default and `route-tests` builds) and `mapi_store::directory`.
pub(crate) async fn read_strict_nspi_body(
    req: &mut Request<Body>,
    max_bytes: usize,
) -> Result<Vec<u8>, StatusCode> {
    let headers = req.headers();
    if headers.contains_key(header::CONTENT_ENCODING) || headers.contains_key(header::TRAILER) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut te = headers.get_all(header::TRANSFER_ENCODING).iter();
    let has_te = if let Some(first) = te.next() {
        if te.next().is_some()
            || req.version() != hyper::Version::HTTP_11
            || !first
                .to_str()
                .ok()
                .is_some_and(|v| v.trim_ascii().eq_ignore_ascii_case("chunked"))
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        true
    } else {
        false
    };
    let mut cl = headers.get_all(header::CONTENT_LENGTH).iter();
    let declared_len = if let Some(first) = cl.next() {
        if cl.next().is_some() || has_te {
            return Err(StatusCode::BAD_REQUEST);
        }
        let text = first
            .to_str()
            .map_err(|_| StatusCode::BAD_REQUEST)?
            .trim_ascii();
        if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let len = text.parse::<u64>().map_err(|_| StatusCode::BAD_REQUEST)?;
        if len > max_bytes as u64 {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        Some(len)
    } else {
        None
    };
    let mut out = Vec::new();
    while let Some(frame) = req.body_mut().frame().await {
        let frame = frame.map_err(|_| StatusCode::BAD_REQUEST)?;
        let Ok(data) = frame.into_data() else {
            return Err(StatusCode::BAD_REQUEST);
        };
        if out
            .len()
            .checked_add(data.len())
            .is_none_or(|n| n > max_bytes)
        {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        out.extend_from_slice(&data);
    }
    if let Some(expected) = declared_len {
        if out.len() as u64 != expected {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    Ok(out)
}

/// Unconditionally compiled strict empty-body reader for `PING` requests.
pub(crate) async fn read_strict_empty_ping_body(req: &mut Request<Body>) -> Result<(), StatusCode> {
    let headers = req.headers();
    if headers.contains_key(header::CONTENT_ENCODING)
        || headers.contains_key(header::TRAILER)
        || headers.contains_key(header::TRANSFER_ENCODING)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    if let Some(first) = lengths.next() {
        if lengths.next().is_some() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let text = first
            .to_str()
            .map_err(|_| StatusCode::BAD_REQUEST)?
            .trim_ascii();
        if text.is_empty()
            || !text.bytes().all(|b| b.is_ascii_digit())
            || text.parse::<u64>() != Ok(0)
        {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    while let Some(frame) = req.body_mut().frame().await {
        let frame = frame.map_err(|_| StatusCode::BAD_REQUEST)?;
        let Ok(data) = frame.into_data() else {
            return Err(StatusCode::BAD_REQUEST);
        };
        if !data.is_empty() {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    Ok(())
}

/// Normalizing body adapter for isolated device-proof buffering: copies each
/// nonempty frame into owned `Bytes` (dropping foreign backing), drops empty
/// data frames, rejects trailers, caps total bytes (128 KiB), frame count (64),
/// and elapsed deadline.
struct BoundedBody {
    inner: Body,
    bytes_seen: usize,
    frames_seen: usize,
    sleep: std::pin::Pin<Box<tokio::time::Sleep>>,
    err_kind: Arc<std::sync::atomic::AtomicU8>,
}

impl hyper::body::Body for BoundedBody {
    type Data = bytes::Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        use std::sync::atomic::Ordering;
        use std::task::Poll;
        loop {
            if std::future::Future::poll(self.sleep.as_mut(), cx).is_ready() {
                self.err_kind.store(4, Ordering::SeqCst);
                return Poll::Ready(Some(Err("isolated body deadline exceeded".into())));
            }
            match std::pin::Pin::new(&mut self.inner).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Err(e))) => {
                    self.err_kind.store(5, Ordering::SeqCst);
                    return Poll::Ready(Some(Err(e)));
                }
                Poll::Ready(Some(Ok(frame))) => {
                    self.frames_seen += 1;
                    if self.frames_seen > crate::exchange_mapi_session::MAX_ISOLATED_FRAMES {
                        self.err_kind.store(2, Ordering::SeqCst);
                        return Poll::Ready(Some(Err("isolated body frame flood".into())));
                    }
                    if frame.is_trailers() {
                        self.err_kind.store(3, Ordering::SeqCst);
                        return Poll::Ready(Some(Err("isolated body trailer rejected".into())));
                    }
                    let Ok(data) = frame.into_data() else {
                        self.err_kind.store(3, Ordering::SeqCst);
                        return Poll::Ready(Some(Err("invalid frame".into())));
                    };
                    if data.is_empty() {
                        // Drop empty data frames so http_gate VecDeque never stores them.
                        continue;
                    }
                    let Some(next) = self.bytes_seen.checked_add(data.len()) else {
                        self.err_kind.store(1, Ordering::SeqCst);
                        return Poll::Ready(Some(Err("isolated body overflow".into())));
                    };
                    if next > crate::exchange_mapi_session::MAX_ISOLATED_WIRE_BYTES {
                        self.err_kind.store(1, Ordering::SeqCst);
                        return Poll::Ready(Some(Err("isolated body oversize".into())));
                    }
                    self.bytes_seen = next;
                    // Copy to owned Bytes and drop foreign backing immediately.
                    let owned = bytes::Bytes::copy_from_slice(&data);
                    drop(data);
                    return Poll::Ready(Some(Ok(hyper::body::Frame::data(owned))));
                }
            }
        }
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
            self.resolve_retained(endpoint, actor, claims, ctx)
                .await
                .ok()
        })
    }
}

enum Service {
    Discovery(Arc<Discovery>),
    Ews(Ews),
    Qualification,
    Mapi(Box<Transport>),
}

#[derive(Clone)]
struct TrialDiscoveryLease {
    trial: Arc<IsolatedTrialRuntime>,
    lifecycle_gen: u64,
    authority_gen: u64,
}

impl TrialDiscoveryLease {
    fn is_valid(&self) -> bool {
        let Ok(g) = self.trial.store.gate().lock() else {
            return false;
        };
        g.lifecycle()
            == crate::exchange_mapi_session::TrialLifecycleState::Active {
                generation: self.lifecycle_gen,
            }
            && g.authority_generation() == self.authority_gen
    }
}

pub struct AccountHost {
    principal: MailboxPrincipal,
    session: Session,
    account: Account,
    service: Service,
    trial_discovery: Option<TrialDiscoveryLease>,
}

impl AccountHost {
    fn trial_discovery_still_valid(&self) -> bool {
        self.trial_discovery
            .as_ref()
            .is_none_or(TrialDiscoveryLease::is_valid)
    }
    async fn live_key_checked(
        &self,
        principal: &MailboxPrincipal,
    ) -> Result<AuthorityKey, ResolveError> {
        if self.mailbox() != Some(principal) {
            return Err(ResolveError::Forbidden);
        }
        let current = self.session.current_checked().await?;
        if current == self.account {
            Ok(current.key)
        } else {
            Err(ResolveError::Forbidden)
        }
    }

    async fn live_key(&self, principal: &MailboxPrincipal) -> Option<AuthorityKey> {
        self.live_key_checked(principal).await.ok()
    }

    fn check_batch(&self, capability: &MutateCapability) -> Result<(), DispatchError> {
        if self
            .ews_backend()
            .and_then(|host| host.principal.require_mutate().ok())
            .as_ref()
            == Some(capability)
        {
            Ok(())
        } else {
            Err(DispatchError::Forbidden)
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

// Carry only the authenticated read capability and tenant into discovery.
// Both initial resolution and the pre-delivery recheck share this exact scope.
struct MailboxAliases {
    factory: TxFactory,
    read: ReadCapability,
    tenant: i64,
}

impl AliasDirectory for MailboxAliases {
    fn lookup<'a>(&'a self, targets: &'a [String]) -> AuthFuture<'a, Option<Vec<String>>> {
        Box::pin(async move {
            // Match exact local parts here and in the adapter. Use C case
            // folding for the validated ASCII DNS domains in every locale.
            let rows = tokio::time::timeout(
                setjoin_authz::precheck_timeout(),
                self.factory.run_mailbox_read_pipelined(
                    &self.read,
                    r#"SELECT a.email FROM public.aliases a
                         JOIN pg_catalog.unnest($3::text[]) AS requested(email)
                           ON split_part(a.email, '@', 1) = split_part(requested.email, '@', 1)
                          AND lower(split_part(a.email, '@', 2) COLLATE "C") =
                              lower(split_part(requested.email, '@', 2) COLLATE "C")
                        WHERE a.mailbox_id = $1 AND a.domain_id = $2"#,
                    &[
                        (&self.read.mailbox().get(), Type::INT8),
                        (&self.tenant, Type::INT8),
                        (&targets, Type::TEXT_ARRAY),
                    ],
                ),
            )
            .await
            .ok()?
            .ok()?;
            rows.iter().map(|row| row.try_get(0).ok()).collect()
        })
    }
}

impl AccountHost {
    #[cfg(feature = "route-tests")]
    pub(crate) async fn reset_mailbox_session(&self) -> Result<(), ResolveError> {
        let Service::Mapi(transport) = &self.service else {
            return Err(ResolveError::Forbidden);
        };
        let fresh = mapi::Session::new(&self.principal, transport.scope)
            .map_err(|_| ResolveError::Forbidden)?;
        *transport.session.lock().await = fresh;
        Ok(())
    }

    #[cfg(feature = "route-tests")]
    async fn mailbox_rows_raw(
        &self,
        sql: &'static str,
        params: &[Param<'_>],
    ) -> Result<Vec<Row>, MailboxQueryError> {
        let read = self
            .mailbox()
            .ok_or(MailboxQueryError::Forbidden)?
            .require_read()
            .map_err(|_| MailboxQueryError::Forbidden)?;
        tokio::time::timeout(
            setjoin_authz::precheck_timeout(),
            self.session
                .factory
                .run_mailbox_read_pipelined(&read, sql, params),
        )
        .await
        .map_err(|_| MailboxQueryError::Timeout)?
        .map_err(MailboxQueryError::Sql)
    }

    async fn mailbox_rows(
        &self,
        sql: &'static str,
        params: &[Param<'_>],
    ) -> Result<Vec<Row>, DispatchError> {
        let read = self
            .mailbox()
            .ok_or(DispatchError::Forbidden)?
            .require_read()
            .map_err(|_| DispatchError::Forbidden)?;
        tokio::time::timeout(
            setjoin_authz::precheck_timeout(),
            self.session
                .factory
                .run_mailbox_read_pipelined(&read, sql, params),
        )
        .await
        .map_err(|_| DispatchError::Unavailable)?
        .map_err(|_| DispatchError::Unavailable)
    }

    fn discovery_policy(&self) -> Option<DiscoveryPolicy> {
        let Service::Discovery(discovery) = &self.service else {
            return None;
        };
        let mut published = discovery.published;
        // Dynamically narrow discovery: advertise MAPI/HTTP only for the
        // admitted trial identity while its exact (lifecycle, authority) lease
        // remains Active. ProductionExchangeBackend::published_protocols() stays EWS-only.
        if self
            .trial_discovery
            .as_ref()
            .is_some_and(TrialDiscoveryLease::is_valid)
        {
            published.mapi_http = true;
        }
        Some(DiscoveryPolicy {
            authority: self.account.key,
            published,
            aliases: Arc::new(MailboxAliases {
                factory: self.session.factory.clone(),
                read: self.mailbox()?.require_read().ok()?,
                tenant: self.account.tenant,
            }),
        })
    }
}

struct Transport {
    dn: String,
    scope: mapi::Scope<'static>,
    session: Mutex<mapi::Session<'static>>,
}

impl Transport {
    fn new(principal: &MailboxPrincipal, tenant: i64) -> Result<Self, ResolveError> {
        let mailbox = principal.mailbox().get();
        // A private, single-mailbox partition only. No GAL or OAB membership
        // is implied. Never share handles across requests or use client IDs.
        let operation = response::random_operation()
            .filter(|id| *id != [0; 16])
            .ok_or(ResolveError::Unavailable)?;
        let scope = mapi::Scope {
            context: mapi_nspi::SessionContext::new(tenant, "owner", operation)
                .map_err(|_| ResolveError::Forbidden)?,
            abp_id: mailbox,
        };
        Ok(Self {
            dn: format!("/o=Setjoin/ou={tenant}/cn=Recipients/cn={mailbox}"),
            scope,
            session: Mutex::new(
                mapi::Session::new(principal, scope).map_err(|_| ResolveError::Forbidden)?,
            ),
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
        matches!(self.service, Service::Ews(_)).then_some(self)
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
pub enum NoRepository {}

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

// The mailbox counter has no folder deletion journal. Page one stable
// hierarchy in ID order and require a resync when its revision changes.
fn hierarchy_cursor(revision: i64, offset: u32) -> Option<u64> {
    u64::try_from(revision)
        .ok()?
        .checked_mul(1 << 16)?
        .checked_add(u64::from(u16::try_from(offset).ok()?))
}

fn root_folder(id: hierarchy::FolderId<'_>) -> bool {
    matches!(
        id,
        hierarchy::FolderId::Distinguished("msgfolderroot" | "root")
    )
}

impl AccountHost {
    async fn hierarchy(
        &self,
        operation: ews_soap::Operation,
        body: &[u8],
    ) -> Result<String, StatusCode> {
        use hierarchy::{Request as Op, Traversal};
        use StatusCode as Status;
        let Service::Ews(ews) = &self.service else {
            return Err(Status::FORBIDDEN);
        };
        let mailbox = self.principal.mailbox().get();
        let codec = hierarchy::HierarchyCodec::new(mailbox, &ews.hierarchy_key)
            .map_err(|_| Status::INTERNAL_SERVER_ERROR)?;
        let invalid_state = || {
            ews_soap::response_envelope(operation, "ErrorInvalidSyncStateData", None)
                .map_err(|_| Status::INTERNAL_SERVER_ERROR)
        };
        let request = match codec.parse_request(body) {
            Ok(request) => request,
            Err(hierarchy::Error::InvalidSyncState) => return invalid_state(),
            Err(_) => return Err(Status::NOT_IMPLEMENTED),
        };
        let (shallow, offset, limit) = match request {
            Op::FindFolder(find)
                if operation == ews_soap::Operation::FindFolder
                    && root_folder(find.parent)
                    && find.traversal != Traversal::SoftDeleted =>
            {
                (
                    find.traversal == Traversal::Shallow,
                    find.offset,
                    find.max_entries,
                )
            }
            Op::SyncFolderHierarchy {
                sync_folder_id,
                sync_state,
                ..
            } if operation == ews_soap::Operation::SyncFolderHierarchy
                && sync_folder_id.is_none_or(root_folder) =>
            {
                (
                    false,
                    u32::from(sync_state.unwrap_or_default() as u16),
                    hierarchy::MAX_PAGE_SIZE,
                )
            }
            _ => return Err(Status::NOT_IMPLEMENTED),
        };
        let unavailable = Status::SERVICE_UNAVAILABLE;
        let rows = self.mailbox_rows(
            "SELECT m.jmap_mailbox_state,
                    (SELECT count(*) FROM public.tags t WHERE t.mailbox_id = m.id
                       AND (NOT $3 OR t.parent_id IS NULL)),
                    f.id::text, f.parent_id::text, f.name, f.total_count, f.unread_count,
                    (SELECT count(*) FROM public.tags c WHERE c.mailbox_id = m.id AND c.parent_id = f.id)
               FROM public.mailboxes m
               LEFT JOIN LATERAL (
                 SELECT t.id, t.parent_id, t.name, t.total_count, t.unread_count
                   FROM public.tags t WHERE t.mailbox_id = m.id AND (NOT $3 OR t.parent_id IS NULL)
                  ORDER BY t.id LIMIT $4 OFFSET $5
               ) f ON true
              WHERE m.id = $1 AND m.user_id = $2 AND m.enabled AND m.is_primary
                AND public.mailbox_lifecycle_access_allowed(m.id)
              ORDER BY f.id",
            &[(&mailbox, Type::INT8), (&self.principal.actor().get(), Type::INT8),
              (&shallow, Type::BOOL), (&i64::from(limit), Type::INT8), (&i64::from(offset), Type::INT8)],
        ).await.map_err(|_| unavailable)?;
        let first = rows.first().ok_or(unavailable)?;
        let revision: i64 = first.try_get(0).map_err(|_| unavailable)?;
        let total = u32::try_from(first.try_get::<_, i64>(1).map_err(|_| unavailable)?)
            .map_err(|_| unavailable)?;
        if let Op::SyncFolderHierarchy {
            sync_state: Some(cursor),
            ..
        } = request
        {
            if hierarchy_cursor(revision, offset) != Some(cursor) || offset > total {
                return invalid_state();
            }
        }
        let mut folders = Vec::new();
        for row in &rows {
            let Some(id) = row.try_get::<_, Option<&str>>(2).map_err(|_| unavailable)? else {
                if rows.len() != 1 || offset < total {
                    return Err(unavailable);
                }
                continue;
            };
            let count = |index: usize| {
                row.try_get::<_, i32>(index)
                    .ok()
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or(unavailable)
            };
            folders.push(hierarchy::Folder {
                id,
                change_key: None,
                parent_id: row
                    .try_get::<_, Option<&str>>(3)
                    .map_err(|_| unavailable)?
                    .or(Some("msgfolderroot")),
                folder_class: "IPF.Note",
                display_name: row.try_get(4).map_err(|_| unavailable)?,
                total_count: count(5)?,
                unread_count: count(6)?,
                child_folder_count: u32::try_from(
                    row.try_get::<_, i64>(7).map_err(|_| unavailable)?,
                )
                .map_err(|_| unavailable)?,
            });
        }
        match request {
            Op::FindFolder(find) => find
                .response(&folders, total)
                .map_err(|_| Status::BAD_REQUEST),
            Op::SyncFolderHierarchy { shape, .. } => {
                let next = offset
                    .checked_add(folders.len() as u32)
                    .ok_or(unavailable)?;
                if next > total
                    || (folders.is_empty() && next != total)
                    || total > u32::from(u16::MAX)
                {
                    return Err(unavailable);
                }
                let changes: Vec<_> = folders.into_iter().map(hierarchy::Change::Create).collect();
                codec
                    .sync_folder_hierarchy_response(
                        shape,
                        &changes,
                        hierarchy_cursor(revision, next).ok_or(unavailable)?,
                        next == total,
                    )
                    .map_err(|_| unavailable)
            }
        }
    }
}

fn committed_ews_result(
    outcome: CommandOutcome<Value, StatementFailure>,
) -> Result<Value, DispatchError> {
    match outcome {
        CommandOutcome::Committed(result) => Ok(result),
        _ => Err(DispatchError::Unavailable),
    }
}

impl AccountHost {
    // Each write uses one audited reducer statement under the mailbox
    // capability. No result, a failed projection or an unknown COMMIT is
    // unavailable. Never retry a draft creation on an ambiguous outcome.
    async fn write(&self, sql: &'static str, payload: Value) -> Result<Value, DispatchError> {
        let unavailable = DispatchError::Unavailable;
        let cap = self
            .ews_backend()
            .ok_or(DispatchError::Forbidden)?
            .principal
            .require_mutate()
            .map_err(|_| DispatchError::Forbidden)?;
        let auth = &self.session.evidence;
        let payload = payload.to_string();
        let mut hash = digest::Context::new(&digest::SHA256);
        hash.update(sql.as_bytes());
        hash.update(payload.as_bytes());
        let operation = OperationId(response::random_operation().ok_or(unavailable)?);
        let envelope = CommandEnvelope {
            operation,
            authority: self.account.key,
            binding: setjoin_pg::accepted_contract(),
            payload_digest: Digest(hash.finish().as_ref().try_into().map_err(|_| unavailable)?),
            command: (),
        };
        let deadline = std::time::Instant::now()
            .checked_add(std::time::Duration::from_secs(30))
            .ok_or(unavailable)?;
        let outcome = self
            .session
            .factory
            .run_mailbox_write_pipelined(
                &cap,
                &envelope,
                deadline,
                sql,
                &[
                    (&cap.actor().get(), Type::INT8),
                    (&auth.email(), Type::TEXT),
                    (&auth.token_family(), Type::TEXT),
                    (&auth.issued_at(), Type::INT8),
                    (&auth.token_id(), Type::TEXT),
                    (&auth.expires_at().ok_or(unavailable)?, Type::INT8),
                    (&self.account.tenant, Type::INT8),
                    (&cap.mailbox().get(), Type::INT8),
                    (&payload, Type::TEXT),
                    (&setjoin_pg::operation_hex(operation), Type::TEXT),
                ],
                |rows| {
                    let invalid = || StatementFailure {
                        sqlstate: None,
                        hint: None,
                        message: "invalid EWS reducer result".into(),
                    };
                    let [row] = rows.as_slice() else {
                        return Err(invalid());
                    };
                    let text: &str = row.try_get(0).map_err(|_| invalid())?;
                    serde_json::from_str::<Value>(text).map_err(|_| invalid())
                },
            )
            .await;
        committed_ews_result(outcome)
    }

    async fn automatic_replies(&self, request: oof::Request<'_>) -> Result<String, DispatchError> {
        use oof::{ExternalAudience, OofState, Request::*};
        let mailbox = match request {
            GetUserOofSettings { mailbox } | SetUserOofSettings { mailbox, .. } => mailbox,
        };
        if !same_smtp(&self.account.email, mailbox) {
            return Err(DispatchError::Forbidden);
        }
        let unavailable = DispatchError::Unavailable;
        if let SetUserOofSettings { settings, .. } = request {
            let payload = vacation_payload(settings)?;
            let result = self.write(owner_write!(
                ", audit AS (
                   INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, details)
                   SELECT id, user_id, 'ews_oof_set', jsonb_build_object('operation', $10::text)
                     FROM owner RETURNING mailbox_id
                 )
                 SELECT to_jsonb(true)::text FROM (
                    SELECT public.set_vacation(a.mailbox_id, (p->>'enabled')::boolean,
                           coalesce(v.subject, 'Out of office'), coalesce(p->>'internal', v.body_text),
                           CASE WHEN p->>'internal' IS NULL THEN v.body_html END,
                           coalesce(p->>'external', v.body_external),
                           CASE WHEN p->>'external' IS NULL THEN v.body_external_html END,
                           (p->>'start')::date, (p->>'end')::date, p->>'audience')
                      FROM audit a CROSS JOIN (SELECT $9::text::jsonb AS p) input
                      LEFT JOIN public.vacation_settings v ON v.mailbox_id = a.mailbox_id
                 ) saved"
            ), payload).await?;
            return if result == true {
                Ok(oof::encode_set_response())
            } else {
                Err(unavailable)
            };
        }
        let rows = self
            .mailbox_rows(
                "SELECT coalesce(v.enabled, false), coalesce(v.external_audience, 'all'),
                    to_char(v.start_date, 'YYYY-MM-DD'), to_char(v.end_date + 1, 'YYYY-MM-DD'),
                    v.body_text, v.body_external
               FROM public.mailboxes m LEFT JOIN public.vacation_settings v ON v.mailbox_id = m.id
              WHERE m.id = $1 AND m.user_id = $2 AND m.enabled AND m.is_primary
                AND public.mailbox_lifecycle_access_allowed(m.id)",
                &[
                    (&self.principal.mailbox().get(), Type::INT8),
                    (&self.principal.actor().get(), Type::INT8),
                ],
            )
            .await?;
        let [row] = rows.as_slice() else {
            return Err(unavailable);
        };
        let enabled: bool = row.try_get(0).map_err(|_| unavailable)?;
        let external_audience = match row.try_get::<_, &str>(1).map_err(|_| unavailable)? {
            "none" => ExternalAudience::None,
            "contacts" => ExternalAudience::Known,
            "all" => ExternalAudience::All,
            _ => return Err(unavailable),
        };
        let text = |i: usize| row.try_get::<_, Option<&str>>(i).map_err(|_| unavailable);
        let start = text(2)?.map(|d| format!("{d}T00:00:00Z"));
        let end = text(3)?.map(|d| format!("{d}T00:00:00Z"));
        let duration = match (start.as_deref(), end.as_deref()) {
            (Some(start), Some(end)) => Some(oof::Duration { start, end }),
            (None, None) => None,
            _ => return Err(unavailable),
        };
        let state = if !enabled {
            OofState::Disabled
        } else if duration.is_some() {
            OofState::Scheduled
        } else {
            OofState::Enabled
        };
        let reply = |message| oof::Reply {
            language: None,
            message,
        };
        oof::encode_get_response(
            &oof::OofSettings {
                state,
                duration,
                external_audience,
                internal_reply: text(4)?.map(reply),
                external_reply: text(5)?.map(reply),
            },
            ExternalAudience::All,
        )
        .map_err(|_| unavailable)
    }
}

// Vacation dates are inclusive. Never round a partial day outwards and
// inadvertently enable replies beyond the interval the owner authorized.
fn vacation_payload(settings: oof::OofSettings<'_>) -> Result<Value, DispatchError> {
    use oof::{ExternalAudience, OofState};
    let unavailable = DispatchError::Unavailable;
    let (start, end) = match (settings.state, settings.duration) {
        (OofState::Scheduled, Some(duration)) => {
            let (first, end) = duration.utc_midnight_dates().map_err(|_| unavailable)?;
            let last = end
                .parse::<jiff::civil::Date>()
                .map_err(|_| unavailable)?
                .yesterday()
                .map_err(|_| unavailable)?;
            (Some(first), Some(last.to_string()))
        }
        (OofState::Enabled | OofState::Disabled, None) => (None, None),
        _ => return Err(unavailable),
    };
    let audience = match settings.external_audience {
        ExternalAudience::None => "none",
        ExternalAudience::Known => "contacts",
        ExternalAudience::All => "all",
    };
    let internal = settings.internal_reply.map(|r| r.message);
    let external = settings.external_reply.map(|r| r.message);
    if settings.state != OofState::Disabled
        && (internal.is_none_or(|text| text.trim().is_empty())
            || (settings.external_audience != ExternalAudience::None
                && external.is_none_or(|text| text.trim().is_empty())))
    {
        return Err(unavailable);
    }
    Ok(
        json!({"enabled": settings.state != OofState::Disabled, "audience": audience,
        "start": start, "end": end, "internal": internal, "external": external}),
    )
}

fn draft_payload(message: &create::Message, owner: &str) -> Result<Value, DispatchError> {
    if message
        .from
        .as_ref()
        .is_some_and(|from| !same_smtp(owner, &from.email_address))
    {
        return Err(DispatchError::Forbidden);
    }
    if !message.attachments.is_empty() || !message.headers.is_empty() {
        return Err(DispatchError::Unavailable);
    }
    let addresses = |list: &[create::Mailbox]| {
        list.iter()
            .map(|entry| json!({"email": entry.email_address, "name": entry.name}))
            .collect::<Vec<_>>()
    };
    let body = match &message.body {
        None => json!({}),
        Some(create::Body::Text(text)) => json!({"text": {"value": text}}),
        Some(create::Body::Html(html)) => json!({"html": {"value": html}}),
    };
    Ok(json!({
        "from": [{"email": owner, "name": message.from.as_ref().and_then(|from| from.name.as_deref())}],
        "to": addresses(&message.to), "cc": addresses(&message.cc), "bcc": addresses(&message.bcc),
        "subject": message.subject.as_deref().unwrap_or(""), "bodyValues": body
    }))
}

impl AccountHost {
    async fn save_draft(&self, request: &create::Request) -> Result<String, DispatchError> {
        let unavailable = DispatchError::Unavailable;
        let create::Request::CreateItem {
            disposition: create::MessageDisposition::SaveOnly,
            saved_item_folder_id,
            messages,
        } = request
        else {
            return Err(unavailable);
        };
        if saved_item_folder_id.is_some()
            && !matches!(saved_item_folder_id, Some(create::FolderId::Distinguished(name)) if name == "drafts")
        {
            return Err(DispatchError::Forbidden);
        }
        let [message] = messages.as_slice() else {
            return Err(unavailable);
        };
        let payload = draft_payload(message, &self.account.email)?;
        let result = self.write(owner_write!(
            ", draft AS MATERIALIZED (
                SELECT t.id, o.id AS mailbox_id, o.user_id FROM owner o
                  JOIN public.tags t ON t.mailbox_id = o.id
                 WHERE t.tag_type = 'system' AND t.name = 'Drafts' AND t.exclusive_group = 'location'
                 FOR SHARE OF t
             ), audit AS (
                INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, details)
                SELECT mailbox_id, user_id, 'email_set', jsonb_build_object('operation', $10::text)
                  FROM draft WHERE (SELECT count(*) FROM draft) = 1 RETURNING mailbox_id
             )
             SELECT public.jmap_email_set_create(a.mailbox_id,
                jsonb_build_object('ews', $9::text::jsonb ||
                    jsonb_build_object('mailboxIds', jsonb_build_object(d.id::text, true))))::text
               FROM audit a JOIN draft d USING (mailbox_id)"
        ), payload).await?;
        let item = committed_draft(self.principal.mailbox().get(), &result)?;
        create::encode_response(request, &[create::ItemResult::Saved(&item)])
            .map_err(|_| unavailable)
    }

    // Use the mailbox email revision as a conservative version fence. Even
    // an unrelated intervening mail change requires a fresh ChangeKey.
    async fn update_items(
        &self,
        actions: &[items::Mutation<'_>],
    ) -> Result<batch::BatchResults, DispatchError> {
        let operation = actions.first().ok_or(DispatchError::Forbidden)?.operation;
        let mailbox_id = self.principal.mailbox().get();
        let mut changes = serde_json::Map::new();
        for action in actions {
            if action.mailbox_id != mailbox_id || action.operation != operation {
                return Err(DispatchError::Forbidden);
            }
            let patch = match (action.operation, action.updates) {
                (
                    items::Operation::UpdateItem,
                    Some(items::Updates {
                        subject: None,
                        is_read: Some(seen),
                    }),
                ) => json!({"key": action.expected_change_key, "keywords": {"$seen": seen}}),
                (items::Operation::MoveItem(folder), None) => {
                    let (id, name) = move_target(folder).ok_or(DispatchError::Forbidden)?;
                    json!({"key": action.expected_change_key, "destination": id, "name": name})
                }
                (items::Operation::DeleteItem(items::DeleteType::MoveToDeletedItems), None) => {
                    json!({"key": action.expected_change_key, "name": "Trash"})
                }
                _ => continue,
            };
            if positive_id(action.id).is_none()
                || changes.insert(action.id.to_owned(), patch).is_some()
            {
                return Err(DispatchError::Forbidden);
            }
        }
        if changes.is_empty() {
            return Ok(match operation {
                items::Operation::UpdateItem => batch::BatchResults::Updated(
                    actions
                        .iter()
                        .map(|_| Err(items::ItemError::InvalidUpdate))
                        .collect(),
                ),
                _ => batch::BatchResults::Status(vec![
                    Err(items::ItemError::InvalidUpdate);
                    actions.len()
                ]),
            });
        }
        let result = self
            .write(
                owner_write!(
                    ", locked AS MATERIALIZED (
                SELECT m.id, CASE WHEN change.value ? 'keywords' THEN change.value - 'key'
                       ELSE jsonb_build_object('mailboxIds/' || dest.id::text, true) END AS patch
                  FROM owner o JOIN public.messages m ON m.mailbox_id = o.id
                  JOIN jsonb_each($9::text::jsonb) change ON m.id = change.key::bigint
                  LEFT JOIN LATERAL (
                    SELECT t.id FROM public.tags t WHERE t.mailbox_id = o.id
                      AND t.tag_type = 'system' AND t.exclusive_group = 'location'
                      AND t.name IN ('Inbox','Sent','Trash','Spam')
                      AND (t.id = (change.value->>'destination')::bigint OR t.name = change.value->>'name')
                      FOR SHARE OF t
                  ) dest ON true
                 WHERE m.mailbox_id = $8 AND NOT m.is_deleted
                   AND NOT EXISTS (SELECT 1 FROM public.messages other
                        WHERE other.mailbox_id = $8 AND other.id = m.id AND other.received_at <> m.received_at)
                   AND (change.value ? 'keywords' OR (dest.id IS NOT NULL AND NOT m.is_draft
                     AND NOT o.litigation_hold AND NOT m.held AND EXISTS (
                      SELECT 1 FROM public.message_tags mt JOIN public.tags src ON src.id = mt.tag_id
                       WHERE src.mailbox_id = o.id AND mt.message_id = m.id AND mt.received_at = m.received_at
                         AND mt.is_primary AND src.exclusive_group = 'location'
                         AND src.name IN ('Inbox','Sent','Trash','Spam'))))
                   AND change.value->>'key' = m.id::text || '-' || o.jmap_email_state::text
                 ORDER BY m.id FOR UPDATE OF m
             ), patches AS (
                SELECT jsonb_object_agg(id::text, patch) AS body FROM locked
                 HAVING count(*) = count(DISTINCT id)
             ), audit AS (
                INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, details)
                SELECT id, user_id, 'email_set', jsonb_build_object('operation', $10::text)
                  FROM owner WHERE EXISTS (SELECT 1 FROM patches WHERE body IS NOT NULL)
                RETURNING mailbox_id
             )
             SELECT CASE WHEN p.body IS NULL THEN '{}'::jsonb
                         ELSE public.jmap_email_set_update(a.mailbox_id, p.body) END::text
               FROM patches p CROSS JOIN owner o LEFT JOIN audit a ON a.mailbox_id = o.id"
                ),
                Value::Object(changes.clone()),
            )
            .await?;
        committed_updates(mailbox_id, actions, &changes, &result)
    }
}

fn committed_revisions(mailbox_id: i64, result: &Value) -> Result<(i64, i64), DispatchError> {
    let invalid = DispatchError::Unavailable;
    let revision = |field: &str| {
        let text = result[field].as_str().ok_or(invalid)?;
        text.parse::<i64>()
            .ok()
            .filter(|&value| value >= 0 && value.to_string() == text)
            .ok_or(invalid)
    };
    let old = revision("oldState")?;
    let new = revision("newState")?;
    if result["accountId"].as_str().and_then(positive_id) != Some(mailbox_id) || new < old {
        return Err(invalid);
    }
    Ok((old, new))
}

fn committed_draft(mailbox_id: i64, result: &Value) -> Result<create::ItemId, DispatchError> {
    let invalid = DispatchError::Unavailable;
    let (old, new) = committed_revisions(mailbox_id, result)?;
    let created = result["created"].as_object().ok_or(invalid)?;
    let failed = result["notCreated"].as_object().ok_or(invalid)?;
    if new == old || created.len() != 1 || !failed.is_empty() {
        return Err(invalid);
    }
    let id = created
        .get("ews")
        .and_then(|item| item["id"].as_str())
        .and_then(positive_id)
        .ok_or(invalid)?;
    Ok(create::ItemId {
        id: id.to_string(),
        change_key: Some(format!("{id}-{new}")),
    })
}

fn committed_updates(
    mailbox_id: i64,
    actions: &[items::Mutation<'_>],
    changes: &serde_json::Map<String, Value>,
    result: &Value,
) -> Result<batch::BatchResults, DispatchError> {
    let operation = actions.first().ok_or(DispatchError::Forbidden)?.operation;
    let project = |outcomes: batch::Outcomes<batch::UpdatedItem>| match operation {
        items::Operation::UpdateItem => batch::BatchResults::Updated(outcomes),
        _ => {
            let statuses = outcomes.into_iter().map(|item| item.map(|_| ())).collect();
            batch::BatchResults::Status(statuses)
        }
    };
    // A stale fence at lock time omits that ID from the reducer input.
    // If none matched, the statement returned {} without an audit or write.
    let mut outcomes: batch::Outcomes<batch::UpdatedItem> = actions
        .iter()
        .map(|action| {
            Err(if changes.contains_key(action.id) {
                items::ItemError::InvalidChangeKey
            } else {
                items::ItemError::InvalidUpdate
            })
        })
        .collect();
    if result.as_object().is_some_and(|object| object.is_empty()) {
        return Ok(project(outcomes));
    }

    // Email/set includes a null value for each successful ID, even a no-op.
    // Only its mailbox-wide newState belongs to this committed batch.
    let invalid = DispatchError::Unavailable;
    let (old, new) = committed_revisions(mailbox_id, result)?;
    let updated = result["updated"].as_object().ok_or(invalid)?;
    let failed = result["notUpdated"].as_object().ok_or(invalid)?;
    if updated.values().any(|value| !value.is_null())
        || failed.iter().any(|(id, error)| {
            updated.contains_key(id) || error["type"].as_str().is_none_or(str::is_empty)
        })
        || updated.keys().chain(failed.keys()).any(|id| {
            changes
                .get(id)
                .is_none_or(|patch| patch["key"] != format!("{id}-{old}"))
        })
    {
        return Err(invalid);
    }
    for (action, outcome) in actions.iter().zip(&mut outcomes) {
        if updated.contains_key(action.id) {
            *outcome = Ok(batch::UpdatedItem {
                mailbox_id,
                id: action.id.to_owned(),
                change_key: format!("{}-{new}", action.id),
            });
        } else if failed.contains_key(action.id) {
            *outcome = Err(items::ItemError::Internal);
        }
    }
    Ok(project(outcomes))
}

fn instant(text: &str, offset_minutes: i16) -> Result<jiff::Timestamp, DispatchError> {
    let offset = offset_minutes.unsigned_abs();
    let sign = if offset_minutes < 0 { '-' } else { '+' };
    let local;
    let timestamp = if setjoin_contracts::rfc3339::parse_strict(text).is_some() {
        text
    } else {
        local = format!("{text}{sign}{:02}:{:02}", offset / 60, offset % 60);
        setjoin_contracts::rfc3339::parse_strict(&local).ok_or(DispatchError::Unavailable)?;
        &local
    };
    timestamp.parse().map_err(|_| DispatchError::Unavailable)
}

// Unknown availability is never free. In particular the mail grant alone
// cannot authorize directory expansion, private details or a peer's calendar.
fn busy_view(
    request: &availability::AvailabilityRequest,
    start: jiff::Timestamp,
    end: jiff::Timestamp,
    intervals: Option<&[Value]>,
) -> Result<availability::FreeBusyView, DispatchError> {
    use availability::{BusyStatus, CalendarEvent, FreeBusyView, TimeWindow, ViewType};
    let unavailable = DispatchError::Unavailable;
    let step = i128::from(request.interval_minutes) * 60_000_000_000;
    let span = end.as_nanosecond() - start.as_nanosecond();
    if span <= 0
        || span > i128::from(availability::MAX_WINDOW_DAYS) * 86_400_000_000_000
        || step == 0
    {
        return Err(unavailable);
    }
    let mut view = FreeBusyView::default();
    if matches!(
        request.view,
        ViewType::MergedOnly | ViewType::FreeBusyMerged | ViewType::DetailedMerged
    ) {
        let count = usize::try_from((span + step - 1) / step).map_err(|_| unavailable)?;
        view.merged.resize(
            count,
            if intervals.is_some() {
                BusyStatus::Free
            } else {
                BusyStatus::NoData
            },
        );
    }
    let Some(intervals) = intervals else {
        if request.view != ViewType::MergedOnly {
            view.events.push(CalendarEvent {
                window: request.window.clone(),
                status: BusyStatus::NoData,
                subject: None,
                location: None,
            });
        }
        return Ok(view);
    };
    if intervals.len() > availability::MAX_EVENTS_PER_ATTENDEE {
        return Err(unavailable);
    }
    for interval in intervals {
        let from = instant(interval["start"].as_str().ok_or(unavailable)?, 0)?.max(start);
        let until = instant(interval["end"].as_str().ok_or(unavailable)?, 0)?.min(end);
        if from >= until {
            return Err(unavailable);
        }
        let status = match interval["status"].as_str() {
            Some("tentative") => BusyStatus::Tentative,
            Some("busy") => BusyStatus::Busy,
            _ => return Err(unavailable),
        };
        if !view.merged.is_empty() {
            let first = (from.as_nanosecond() - start.as_nanosecond()) / step;
            let last = (until.as_nanosecond() - start.as_nanosecond() + step - 1) / step;
            for slot in &mut view.merged[first as usize..last as usize] {
                if *slot != BusyStatus::Busy {
                    *slot = status;
                }
            }
        }
        if request.view != ViewType::MergedOnly {
            view.events.push(CalendarEvent {
                window: TimeWindow {
                    start: from.to_string(),
                    end: until.to_string(),
                },
                status,
                subject: None,
                location: None,
            });
        }
    }
    Ok(view)
}

impl AccountHost {
    async fn availability(
        &self,
        request: &availability::AvailabilityRequest,
    ) -> Result<String, DispatchError> {
        let unavailable = DispatchError::Unavailable;
        let start = instant(&request.window.start, request.offset_minutes)?;
        let end = instant(&request.window.end, request.offset_minutes)?;
        let mailbox = self.principal.mailbox().get();
        let rows = self
            .mailbox_rows(
                "SELECT CASE WHEN octet_length(result::text) <= 1048576 THEN result::text END
               FROM public.calendar_free_busy($1, ARRAY[$1]::bigint[],
                    $2::text::timestamptz, $3::text::timestamptz) AS result",
                &[
                    (&mailbox, Type::INT8),
                    (&start.to_string(), Type::TEXT),
                    (&end.to_string(), Type::TEXT),
                ],
            )
            .await?;
        let [row] = rows.as_slice() else {
            return Err(unavailable);
        };
        let data: Value = serde_json::from_str(row.try_get::<_, &str>(0).map_err(|_| unavailable)?)
            .map_err(|_| unavailable)?;
        let [owner] = data.as_array().ok_or(unavailable)?.as_slice() else {
            return Err(unavailable);
        };
        let intervals = match owner["state"].as_str() {
            Some("known") if matches_mailbox_id(&owner["userId"], mailbox) => {
                Some(owner["intervals"].as_array().ok_or(unavailable)?.as_slice())
            }
            Some("unknown") => None,
            _ => return Err(unavailable),
        };
        let mut views = Vec::with_capacity(request.attendees.len());
        let mut event_count = 0;
        for attendee in &request.attendees {
            let visible = if same_smtp(&self.account.email, &attendee.address) {
                intervals
            } else {
                None
            };
            let view = busy_view(request, start, end, visible)?;
            event_count += view.events.len();
            if event_count > ews_soap::MAX_BODY_BYTES / 100 {
                return Err(unavailable);
            }
            views.push(view);
        }
        availability::encode_response(request, &views).map_err(|_| unavailable)
    }
}

type Subscriptions = Arc<Mutex<BTreeMap<String, Arc<InboxLease>>>>;

struct Ews {
    hierarchy_key: [u8; 32],
    subscriptions: Subscriptions,
    // Successful GetStreamingEvents lookups for this request only.
    opened: Mutex<Vec<Arc<InboxLease>>>,
}

impl Ews {
    async fn open_subscription(
        &self,
        id: &str,
        account: &Account,
        family: &str,
    ) -> Result<Arc<streaming::Subscription>, streaming::LookupError> {
        let lease = self
            .subscriptions
            .lock()
            .await
            .get(id)
            .filter(|lease| lease.matches(account, family))
            .cloned()
            .ok_or(streaming::LookupError::NotFound)?;
        let handle = lease.handle.clone();
        self.opened.lock().await.push(lease);
        Ok(handle)
    }

    fn take_opened(&mut self) -> Vec<Arc<InboxLease>> {
        std::mem::take(self.opened.get_mut())
    }
}

struct InboxLease {
    owner: AuthorityKey,
    tenant: i64,
    family: String,
    inbox: i64,
    expires: tokio::time::Instant,
    handle: Arc<streaming::Subscription>,
    cursor: Mutex<InboxCursor>,
    revoked: std::sync::atomic::AtomicBool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct InboxCursor {
    revision: i64,
    watermark: u64,
}

impl InboxLease {
    fn active(&self) -> bool {
        !self.revoked.load(std::sync::atomic::Ordering::Acquire)
            && tokio::time::Instant::now() < self.expires
    }

    fn matches(&self, account: &Account, family: &str) -> bool {
        self.active()
            && self.tenant == account.tenant
            && self.owner == account.key
            && self.family == family
    }

    async fn revoke(&self) {
        self.revoked
            .store(true, std::sync::atomic::Ordering::Release);
        let _ = self.handle.revoke().await;
    }

    // A previous connection's last read can finish after a reconnect.
    // Compare the original cursor and publish the complete page and new
    // cursor in one non-suspending step. A busy queue retries next tick.
    async fn publish(
        &self,
        principal: &MailboxPrincipal,
        previous: InboxCursor,
        revision: i64,
        events: &[Event<notify::Change<'_>>],
    ) -> Option<()> {
        let mut cursor = self.cursor.lock().await;
        if !self.active() {
            return None;
        }
        if *cursor == previous && self.handle.try_enqueue_batch(principal, events).ok()? {
            *cursor = InboxCursor {
                revision,
                watermark: events.last().map_or(previous.watermark, |e| e.watermark),
            };
        }
        Some(())
    }
}

async fn recheck_leases(leases: &[Arc<InboxLease>], live: Option<(&Account, &str)>) -> bool {
    // Losing the session revokes every lease. An individual unsubscribe
    // ends the shared response but leaves the other subscriptions reusable.
    // Mark all affected leases before the first cancellable queue cleanup.
    let mut invalid = Vec::new();
    for lease in leases {
        if !live.is_some_and(|(account, family)| lease.matches(account, family)) {
            lease
                .revoked
                .store(true, std::sync::atomic::Ordering::Release);
            invalid.push(lease);
        }
    }
    if invalid.is_empty() {
        return !leases.is_empty();
    }
    for lease in invalid {
        let _ = lease.handle.revoke().await;
    }
    false
}

fn subscription_lifetime(now: jiff::Timestamp, expires_at: i64) -> Option<std::time::Duration> {
    const SECOND: i128 = 1_000_000_000;
    let remaining = i128::from(expires_at) * SECOND - now.as_nanosecond();
    (remaining > 0).then(|| std::time::Duration::from_nanos(remaining.min(1800 * SECOND) as u64))
}

fn subscription_response(id: Option<&str>) -> String {
    let (name, field) = match id {
        Some(id) => (
            "Subscribe",
            format!("<m:SubscriptionId>{}</m:SubscriptionId>", xml_escape(id)),
        ),
        None => ("Unsubscribe", String::new()),
    };
    format!(
        r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages"><s:Body><m:{name}Response><m:ResponseMessages><m:{name}ResponseMessage ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode>{field}</m:{name}ResponseMessage></m:ResponseMessages></m:{name}Response></s:Body></s:Envelope>"#
    )
}

impl AccountHost {
    async fn manage_subscription(
        &self,
        request: SubscriptionRequest,
    ) -> Result<String, DispatchError> {
        let Service::Ews(ews) = &self.service else {
            return Err(DispatchError::Forbidden);
        };
        let auth = &self.session.evidence;
        let unavailable = DispatchError::Unavailable;
        match request {
            SubscriptionRequest::Unsubscribe { subscription_id } => {
                let mut registry = ews.subscriptions.lock().await;
                if !registry
                    .get(&subscription_id)
                    .is_some_and(|lease| lease.matches(&self.account, auth.token_family()))
                {
                    return Err(DispatchError::Forbidden);
                }
                let lease = registry.remove(&subscription_id).ok_or(unavailable)?;
                drop(registry);
                lease.revoke().await;
                return Ok(subscription_response(None));
            }
            SubscriptionRequest::Subscribe {
                delivery: Delivery::Streaming,
                folders: Folders::Selected(folders),
                events,
                watermark: None,
            } if matches!(folders.as_slice(), [FolderId::Distinguished(name)] if name == "inbox")
                && matches!(events.as_slice(), [event] if event == "NewMailEvent") => {}
            _ => return Err(unavailable),
        }
        let rows = self
            .mailbox_rows(
                "SELECT t.id, m.jmap_email_state FROM public.mailboxes m
               JOIN public.tags t ON t.mailbox_id = m.id
              WHERE m.id = $1 AND m.user_id = $2 AND m.enabled AND m.is_primary
                AND public.mailbox_lifecycle_access_allowed(m.id)
                AND t.tag_type = 'system' AND t.name = 'Inbox' LIMIT 2",
                &[
                    (&self.principal.mailbox().get(), Type::INT8),
                    (&self.principal.actor().get(), Type::INT8),
                ],
            )
            .await?;
        let [row] = rows.as_slice() else {
            return Err(unavailable);
        };
        let inbox = row.try_get(0).map_err(|_| unavailable)?;
        let revision = row.try_get(1).map_err(|_| unavailable)?;
        let id = setjoin_pg::operation_hex(OperationId(
            response::random_operation().ok_or(unavailable)?,
        ));
        let expires_at = auth.expires_at().ok_or(unavailable)?;
        let started = tokio::time::Instant::now();
        let lifetime =
            subscription_lifetime(jiff::Timestamp::now(), expires_at).ok_or(unavailable)?;
        let expires = started.checked_add(lifetime).ok_or(unavailable)?;
        // Only the adapter takes whole seconds. The lease gates delivery at the exact deadline.
        let seconds = lifetime.as_secs() + u64::from(lifetime.subsec_nanos() != 0);
        let handle = streaming::Subscription::new(&self.principal, &id, 0, seconds, 128)
            .map_err(|_| unavailable)?;
        let mut registry = ews.subscriptions.lock().await;
        registry.retain(|_, lease| lease.active());
        if tokio::time::Instant::now() >= expires
            || registry.len() >= 512
            || registry.contains_key(&id)
            || registry
                .values()
                .filter(|lease| lease.owner.actor == self.account.key.actor)
                .count()
                >= 4
        {
            return Err(unavailable);
        }
        registry.insert(
            id.clone(),
            Arc::new(InboxLease {
                owner: self.account.key,
                tenant: self.account.tenant,
                family: auth.token_family().to_owned(),
                inbox,
                expires,
                handle: Arc::new(handle),
                revoked: false.into(),
                cursor: Mutex::new(InboxCursor {
                    revision,
                    watermark: 0,
                }),
            }),
        );
        Ok(subscription_response(Some(&id)))
    }
}

// Keep the delivery loop independent of the backing store. The production
// host always reads the live session and the mailbox-scoped journal.
trait InboxWatch: Send + Sync + 'static {
    fn live(&self) -> impl std::future::Future<Output = Option<(&Account, &str)>> + Send;
    fn refresh_inbox(
        &self,
        lease: &InboxLease,
    ) -> impl std::future::Future<Output = Option<()>> + Send;
}

impl InboxWatch for AccountHost {
    async fn live(&self) -> Option<(&Account, &str)> {
        self.live_key(&self.principal).await?;
        Some((&self.account, self.session.evidence.token_family()))
    }

    // Read a complete bounded journal interval. Revoke on retention gaps,
    // resync markers or overflow instead of silently advancing the cursor.
    async fn refresh_inbox(&self, lease: &InboxLease) -> Option<()> {
        let previous = *lease.cursor.lock().await;
        let rows = self.mailbox_rows(
            "SELECT m.jmap_email_state, j.state_seq, j.op, j.entity_id::text, j.collection_id,
                    to_char(j.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')
               FROM public.mailboxes m JOIN public.tags t ON t.mailbox_id = m.id AND t.id = $3
               LEFT JOIN public.jmap_changes_journal j ON j.mailbox_id = m.id AND j.datatype = 'email'
                 AND j.state_seq > $4 AND j.state_seq <= m.jmap_email_state
              WHERE m.id = $1 AND m.user_id = $2 AND m.enabled AND m.is_primary
                AND public.mailbox_lifecycle_access_allowed(m.id)
                AND t.name = 'Inbox' AND t.tag_type = 'system'
              ORDER BY j.state_seq, j.entity_id LIMIT 129",
            &[(&self.principal.mailbox().get(), Type::INT8), (&self.principal.actor().get(), Type::INT8),
                (&lease.inbox, Type::INT8), (&previous.revision, Type::INT8)],
        ).await.ok()?;
        let revision: i64 = rows.first()?.try_get(0).ok()?;
        if rows.len() > 128 || revision < previous.revision {
            return None;
        }
        let mut seen = previous.revision;
        let mut watermark = previous.watermark;
        let folder = lease.inbox.to_string();
        let mut events = Vec::new();
        for row in &rows {
            let Some(seq) = row.try_get::<_, Option<i64>>(1).ok()? else {
                continue;
            };
            if seq != seen && seq != seen.checked_add(1)? {
                return None;
            }
            seen = seq;
            match row.try_get::<_, &str>(2).ok()? {
                "created" => {
                    if row.try_get::<_, Option<i64>>(4).ok()? == Some(lease.inbox) {
                        watermark = watermark.checked_add(1)?;
                        events.push(Event {
                            watermark,
                            payload: notify::Change {
                                item: notify::Item {
                                    id: row.try_get(3).ok()?,
                                    parent_folder_id: &folder,
                                },
                                kind: notify::ChangeKind::NewMail,
                                timestamp: row.try_get(5).ok()?,
                            },
                        });
                    }
                }
                "updated" | "destroyed" => {}
                _ => return None,
            }
        }
        if seen != revision {
            return None;
        }
        lease
            .publish(&self.principal, previous, revision, &events)
            .await
    }
}

impl AccountHost {
    // Drive journal reads only while the client is polling the response.
    // Dropping the body releases all of the adapter's exclusive connections.
    fn watch(
        host: impl InboxWatch,
        body: Body,
        leases: Vec<Arc<InboxLease>>,
        check: streaming::DeliveryCheck,
    ) -> Body {
        use futures_util::{stream, Stream};
        let frames = stream::unfold(
            (host, body, leases, check),
            |(host, mut body, leases, check)| async move {
                loop {
                    let next =
                        tokio::time::timeout(std::time::Duration::from_secs(5), body.frame()).await;
                    if !recheck_leases(&leases, host.live().await).await {
                        return None;
                    }
                    if let Ok(frame) = next {
                        let frame = frame?;
                        // The session can outlive the connection that produced
                        // this frame. Drop stale bodies before the next poll
                        // can acknowledge the page. A sibling can also be
                        // unsubscribed while waiting for the queue lock.
                        if frame.is_ok()
                            && (!check.can_deliver().await || !leases.iter().all(|l| l.active()))
                        {
                            return None;
                        }
                        return Some((frame, (host, body, leases, check)));
                    }
                    for lease in &leases {
                        if host.refresh_inbox(lease).await.is_none() {
                            lease.revoke().await;
                            return None;
                        }
                    }
                }
            },
        );
        // Body requires Sync. The DB future is Send and is polled exclusively
        // through the stream's mutable reference, without a lock across await.
        let mut frames = Mutex::new(Box::pin(frames));
        http_body_util::StreamBody::new(stream::poll_fn(move |cx| {
            frames.get_mut().as_mut().poll_next(cx)
        }))
        .boxed()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GetItemShape {
    IdOnly,
    WithSubject,
    WithTextBody,
}

enum ItemRead {
    Get {
        items: Vec<(i64, Option<String>)>,
        shape: GetItemShape,
    },
    Page {
        folder: FolderId,
        offset: i32,
        limit: i32,
        state: Option<String>,
    },
}

fn matches_mailbox_id(value: &Value, mailbox: i64) -> bool {
    value.as_str() == Some(mailbox.to_string().as_str())
}

fn positive_id(text: &str) -> Option<i64> {
    text.parse::<i64>()
        .ok()
        .filter(|&id| id > 0 && id.to_string() == text)
}

fn move_target(folder: &items::FolderId) -> Option<(Option<i64>, Option<&'static str>)> {
    match folder {
        items::FolderId::Distinguished(name) => Some((None, Some(location(name)?))),
        items::FolderId::Folder(item) if item.change_key.is_none() => {
            Some((Some(positive_id(&item.id)?), None))
        }
        _ => None,
    }
}

fn location(id: &str) -> Option<&'static str> {
    Some(match id {
        "inbox" => "Inbox",
        "drafts" => "Drafts",
        "sentitems" => "Sent",
        "deleteditems" => "Trash",
        "junkemail" => "Spam",
        _ => return None,
    })
}

// Only singleton GetItem may add a field. Never silently downgrade a
// request for more fields or carry a projection into paging.
fn item_read(op: ews_soap::Operation, bytes: &[u8]) -> Option<ItemRead> {
    use ews_soap::Operation::*;
    const SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
    const M: &str = "http://schemas.microsoft.com/exchange/services/2006/messages";
    const T: &str = "http://schemas.microsoft.com/exchange/services/2006/types";
    if setjoin_http_wire::ews_dispatch::classify(bytes).ok()? != op {
        return None;
    }
    let doc = bounded_xml::parse(std::str::from_utf8(bytes).ok()?).ok()?;
    let body = doc
        .root_element()
        .children()
        .find(|n| n.has_tag_name((SOAP, "Body")))?;
    let operation = body.first_element_child()?;
    if !operation.has_tag_name((M, op.name()))
        || (op == FindItem && operation.attribute("Traversal") != Some("Shallow"))
        || operation
            .attributes()
            .any(|a| op != FindItem || a.namespace().is_some() || a.name() != "Traversal")
        || operation
            .descendants()
            .filter(|n| n.is_text() && !n.text().unwrap_or("").trim().is_empty())
            .any(|n| {
                !n.parent().is_some_and(|p| {
                    p.has_tag_name((T, "BaseShape"))
                        || (op == GetItem && p.has_tag_name((T, "BodyType")))
                        || p.has_tag_name((M, "SyncState"))
                        || p.has_tag_name((M, "MaxChangesReturned"))
                })
            })
    {
        return None;
    }
    let mut fields = operation.children().filter(|n| n.is_element());
    let shape = fields.next()?;
    let base = shape.first_element_child()?;
    if !shape.has_tag_name((M, "ItemShape"))
        || shape.attributes().next().is_some()
        || !base.has_tag_name((T, "BaseShape"))
        || base.attributes().next().is_some()
        || base.first_element_child().is_some()
        || base.text()? != "IdOnly"
    {
        return None;
    }
    let mut target = fields.next()?;
    if op == GetItem {
        let shape = match base.next_sibling_element() {
            None => GetItemShape::IdOnly,
            Some(next) => {
                // [MS-OXWSCDATA] §2.2.4.42 places BodyType before AdditionalProperties.
                // Never infer Text from item:Body or request an HTML conversion.
                let (extra, projection, uri) = if next.has_tag_name((T, "BodyType")) {
                    if next.attributes().next().is_some()
                        || next.first_element_child().is_some()
                        || next.text()? != "Text"
                    {
                        return None;
                    }
                    (
                        next.next_sibling_element()?,
                        GetItemShape::WithTextBody,
                        "item:Body",
                    )
                } else {
                    (next, GetItemShape::WithSubject, "item:Subject")
                };
                let field = extra.first_element_child()?;
                if !extra.has_tag_name((T, "AdditionalProperties"))
                    || extra.attributes().next().is_some()
                    || extra.next_sibling_element().is_some()
                    || !field.has_tag_name((T, "FieldURI"))
                    || field.attributes().len() != 1
                    || field.attributes().any(|a| {
                        a.namespace().is_some() || a.name() != "FieldURI" || a.value() != uri
                    })
                    || field.first_child().is_some()
                    || field.next_sibling_element().is_some()
                {
                    return None;
                }
                projection
            }
        };
        if !target.has_tag_name((M, "ItemIds"))
            || fields.next().is_some()
            || target.attributes().next().is_some()
        {
            return None;
        }
        let mut ids = Vec::new();
        for item in target.children().filter(|n| n.is_element()) {
            let key = item.attribute("ChangeKey");
            if !item.has_tag_name((T, "ItemId"))
                || item.first_child().is_some()
                || key.is_some_and(|value| {
                    !(1..=1024).contains(&value.len())
                        || value.chars().any(|c| c.is_control() || c.is_whitespace())
                })
                || item
                    .attributes()
                    .any(|a| a.namespace().is_some() || !matches!(a.name(), "Id" | "ChangeKey"))
            {
                return None;
            }
            ids.push((positive_id(item.attribute("Id")?)?, key.map(str::to_owned)));
        }
        if !(1..=items::MAX_BATCH_ITEMS).contains(&ids.len())
            || (shape != GetItemShape::IdOnly && ids.len() != 1)
        {
            return None;
        }
        return Some(ItemRead::Get { items: ids, shape });
    }
    if base.next_sibling_element().is_some() {
        return None;
    }
    let (mut offset, mut limit, mut state) = (0, 100, None);
    if op == FindItem && target.has_tag_name((M, "IndexedPageItemView")) {
        if target.attribute("BasePoint")? != "Beginning"
            || target.attributes().len() != 3
            || target.first_element_child().is_some()
        {
            return None;
        }
        offset = target.attribute("Offset")?.parse().ok()?;
        limit = target.attribute("MaxEntriesReturned")?.parse().ok()?;
        target = fields.next()?;
    }
    let parent = if op == SyncFolderItems {
        "SyncFolderId"
    } else {
        "ParentFolderIds"
    };
    if !target.has_tag_name((M, parent)) || target.attributes().next().is_some() {
        return None;
    }
    let id = target.first_element_child()?;
    if id.next_sibling_element().is_some()
        || id.first_element_child().is_some()
        || id.attributes().len() != 1
    {
        return None;
    }
    let value = id.attribute("Id")?;
    let folder = if id.has_tag_name((T, "DistinguishedFolderId")) {
        location(value)?;
        FolderId::Distinguished(value.to_owned())
    } else if id.has_tag_name((T, "FolderId")) {
        positive_id(value)?;
        FolderId::Folder(value.to_owned())
    } else {
        return None;
    };
    if op == SyncFolderItems {
        let mut count = fields.next()?;
        if count.has_tag_name((M, "SyncState")) {
            if count.attributes().next().is_some() || count.first_element_child().is_some() {
                return None;
            }
            state = Some(count.text()?.to_owned());
            count = fields.next()?;
        }
        if !count.has_tag_name((M, "MaxChangesReturned"))
            || count.attributes().next().is_some()
            || count.first_element_child().is_some()
        {
            return None;
        }
        let requested = count.text()?.parse::<i32>().ok()?;
        if !(1..=512).contains(&requested) {
            return None;
        }
        limit = requested.min(100);
    }
    (fields.next().is_none() && offset >= 0 && (1..=100).contains(&limit)).then_some(
        ItemRead::Page {
            folder,
            offset,
            limit,
            state,
        },
    )
}

fn email_revision(data: &Value) -> Option<i64> {
    let text = data["state"].as_str()?;
    text.parse::<i64>()
        .ok()
        .filter(|&n| n >= 0 && n.to_string() == text)
}

enum MessageField<'a> {
    Subject(&'a str),
    TextBody(&'a str),
}

fn message_xml(id: i64, revision: i64, field: Option<MessageField<'_>>) -> String {
    let mut xml = format!(r#"<t:Message><t:ItemId Id="{id}" ChangeKey="{id}-{revision}"/>"#);
    if let Some(field) = field {
        let (open, value, close) = match field {
            MessageField::Subject(s) => ("<t:Subject>", s, "</t:Subject>"),
            MessageField::TextBody(s) => (r#"<t:Body BodyType="Text">"#, s, "</t:Body>"),
        };
        xml.push_str(open);
        xml.push_str(&xml_escape(value));
        xml.push_str(close);
    }
    xml.push_str("</t:Message>");
    xml
}

impl GetItemShape {
    fn properties(self) -> Vec<String> {
        match self {
            Self::IdOnly => vec!["id".to_owned()],
            Self::WithSubject => vec!["id".to_owned(), "subject".to_owned()],
            Self::WithTextBody => vec![
                "id".to_owned(),
                "bodyText".to_owned(),
                "cryptoType".to_owned(),
            ],
        }
    }

    fn field(self, row: &Value) -> Result<Option<MessageField<'_>>, StatusCode> {
        let unavailable = StatusCode::SERVICE_UNAVAILABLE;
        match self {
            Self::IdOnly => Ok(None),
            Self::WithSubject => Self::subject(row).map(|s| s.map(MessageField::Subject)),
            Self::WithTextBody => {
                // Stay below the reducer's 1 MiB truncation point even with
                // multibyte text. Worst-case XML escaping takes five bytes per byte.
                const MAX_TEXT_BYTES: usize = 128 * 1024;
                // SMTP stores "none" for ordinary mail. Local copies can store
                // null. A missing marker cannot establish either case.
                let plain = matches!(row.get("cryptoType"), Some(Value::Null))
                    || row.get("cryptoType").and_then(Value::as_str) == Some("none");
                let text = row
                    .get("bodyText")
                    .and_then(Value::as_str)
                    .ok_or(unavailable)?;
                if row.as_object().ok_or(unavailable)?.len() != 3
                    || !plain
                    || text.is_empty()
                    || text.len() > MAX_TEXT_BYTES
                    || text.chars().any(|c| {
                        (c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
                            || matches!(c, '\u{fffe}' | '\u{ffff}')
                    })
                {
                    return Err(unavailable);
                }
                Ok(Some(MessageField::TextBody(text)))
            }
        }
    }

    fn subject(row: &Value) -> Result<Option<&str>, StatusCode> {
        // Match the EWS Subject line limit. Null denotes an absent header.
        // Missing, malformed or unexpectedly broad projections fail closed.
        const MAX_SUBJECT_BYTES: usize = 998;
        let unavailable = StatusCode::SERVICE_UNAVAILABLE;
        if row.as_object().ok_or(unavailable)?.len() != 2 {
            return Err(unavailable);
        }
        match row.get("subject") {
            Some(Value::Null) => Ok(None),
            Some(Value::String(s))
                if s.len() <= MAX_SUBJECT_BYTES
                    && !s.chars().any(|c| {
                        c.is_control()
                            || matches!(c, '\u{2028}' | '\u{2029}' | '\u{fffe}' | '\u{ffff}')
                    }) =>
            {
                Ok(Some(s))
            }
            _ => Err(unavailable),
        }
    }

    fn response(
        self,
        mailbox: i64,
        items: &[(i64, Option<String>)],
        text: &str,
    ) -> Result<String, StatusCode> {
        use ews_soap::Operation::GetItem;
        let unavailable = StatusCode::SERVICE_UNAVAILABLE;
        let fault =
            |code| ews_soap::response_envelope(GetItem, code, None).map_err(|_| unavailable);
        // Bound host decoding after the audited read. The smaller limit still
        // covers 100 decimal IDs or one JSON-escaped subject plus framing.
        let limit = match self {
            Self::WithTextBody => ews_soap::MAX_BODY_BYTES,
            Self::IdOnly | Self::WithSubject => 8192,
        };
        if text.len() > limit
            || !(1..=items::MAX_BATCH_ITEMS).contains(&items.len())
            || (self != Self::IdOnly && items.len() != 1)
        {
            return Err(unavailable);
        }
        let data: Value = input::parse_json(text.as_bytes()).map_err(|_| unavailable)?;
        let revision = email_revision(&data).ok_or(unavailable)?;
        if data.as_object().ok_or(unavailable)?.len() != 4
            || !matches_mailbox_id(&data["accountId"], mailbox)
        {
            return Err(unavailable);
        }
        let mut found = BTreeMap::new();
        for row in data["list"].as_array().ok_or(unavailable)? {
            let id = row["id"]
                .as_str()
                .and_then(positive_id)
                .ok_or(unavailable)?;
            if !items.iter().any(|(requested, _)| *requested == id)
                || (self == Self::IdOnly && row.as_object().ok_or(unavailable)?.len() != 1)
                || found.insert(id, row).is_some()
            {
                return Err(unavailable);
            }
        }
        let missing: Vec<_> = items
            .iter()
            .filter(|(id, _)| !found.contains_key(id))
            .map(|(id, _)| Value::String(id.to_string()))
            .collect();
        match data.get("notFound") {
            Some(Value::Null) if missing.is_empty() => {}
            Some(Value::Array(ids)) if *ids == missing => {}
            _ => return Err(unavailable),
        }
        let mut messages = String::new();
        for (id, key) in items {
            // The reducer returns one row per found ID, in storage order.
            // Resolve each input separately against that single revision.
            let error = match found.get(id).map(|row| self.field(row)).transpose()? {
                None => "ErrorItemNotFound",
                Some(_)
                    if key
                        .as_ref()
                        .is_some_and(|key| key != &format!("{id}-{revision}")) =>
                {
                    "ErrorInvalidChangeKey"
                }
                Some(field) => {
                    let message = message_xml(*id, revision, field);
                    messages.push_str(&format!(
                        r#"<m:GetItemResponseMessage ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode><m:Items>{message}</m:Items></m:GetItemResponseMessage>"#
                    ));
                    continue;
                }
            };
            if items.len() == 1 {
                return fault(error);
            }
            messages.push_str(&format!(
                r#"<m:GetItemResponseMessage ResponseClass="Error"><m:ResponseCode>{error}</m:ResponseCode></m:GetItemResponseMessage>"#
            ));
        }
        Ok(item_response_messages(GetItem, &messages))
    }
}

// Bind the full mailbox revision and folder to the key so the signed cursor
// only needs to hold the page offset.
fn item_sync_key(root: &[u8; 32], tag: i64, revision: i64) -> Option<[u8; 32]> {
    let mut key = digest::Context::new(&digest::SHA256);
    key.update(b"EWS.SyncFolderItems.v2");
    key.update(root);
    key.update(&tag.to_be_bytes());
    key.update(&revision.to_be_bytes());
    key.finish().as_ref().try_into().ok()
}

fn item_response(op: ews_soap::Operation, fields: &str) -> String {
    let name = op.name();
    item_response_messages(
        op,
        &format!(
            r#"<m:{name}ResponseMessage ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode>{fields}</m:{name}ResponseMessage>"#
        ),
    )
}

fn item_response_messages(op: ews_soap::Operation, messages: &str) -> String {
    let name = op.name();
    format!(
        r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages" xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types"><s:Body><m:{name}Response><m:ResponseMessages>{messages}</m:ResponseMessages></m:{name}Response></s:Body></s:Envelope>"#
    )
}

impl AccountHost {
    async fn read_items(&self, op: ews_soap::Operation, body: &[u8]) -> Result<String, StatusCode> {
        use ews_soap::Operation::*;
        let unavailable = StatusCode::SERVICE_UNAVAILABLE;
        let Service::Ews(ews) = &self.service else {
            return Err(StatusCode::FORBIDDEN);
        };
        let cap = self
            .principal
            .require_read()
            .map_err(|_| StatusCode::FORBIDDEN)?;
        let mailbox = cap.mailbox().get();
        let fault = |code| ews_soap::response_envelope(op, code, None).map_err(|_| unavailable);
        let request = item_read(op, body).ok_or(StatusCode::NOT_IMPLEMENTED)?;
        let ItemRead::Page {
            folder,
            mut offset,
            limit,
            state,
        } = request
        else {
            let ItemRead::Get { items, shape } = request else {
                return Err(unavailable);
            };
            if shape != GetItemShape::IdOnly {
                self.principal
                    .require_owner()
                    .map_err(|_| StatusCode::FORBIDDEN)?;
            }
            let ids: Vec<_> = items.iter().map(|(id, _)| *id).collect();
            let envelope = CommandEnvelope {
                operation: OperationId(response::random_operation().ok_or(unavailable)?),
                authority: self.account.key,
                binding: setjoin_pg::accepted_contract(),
                payload_digest: Digest(
                    digest::digest(&digest::SHA256, body)
                        .as_ref()
                        .try_into()
                        .map_err(|_| unavailable)?,
                ),
                command: setjoin_jmap::EmailGet,
            };
            let deadline = std::time::Instant::now()
                .checked_add(std::time::Duration::from_secs(30))
                .ok_or(unavailable)?;
            let setjoin_jmap::GetOutcome::Served(text) = setjoin_jmap::email_get(
                &self.session.factory,
                &envelope,
                &cap,
                deadline,
                Some(&ids),
                Some(&shape.properties()),
            )
            .await
            else {
                return Err(unavailable);
            };
            return shape.response(mailbox, &items, &text);
        };
        let (id, name) = match &folder {
            FolderId::Distinguished(name) => (None, location(name)),
            FolderId::Folder(id) => (positive_id(id), None),
        };
        let rows = self
            .mailbox_rows(
                "SELECT t.id, m.jmap_email_state FROM public.tags t
               JOIN public.mailboxes m ON m.id = t.mailbox_id
              WHERE t.mailbox_id = $1 AND m.user_id = $4 AND m.enabled AND m.is_primary
                AND public.mailbox_lifecycle_access_allowed(m.id)
                AND (t.id = $2 OR (t.tag_type = 'system' AND t.exclusive_group = 'location'
                     AND t.name = $3)) LIMIT 2",
                &[
                    (&mailbox, Type::INT8),
                    (&id, Type::INT8),
                    (&name, Type::TEXT),
                    (&self.principal.actor().get(), Type::INT8),
                ],
            )
            .await
            .map_err(|_| unavailable)?;
        let [row] = rows.as_slice() else {
            return fault("ErrorFolderNotFound");
        };
        let tag: i64 = row.try_get(0).map_err(|_| unavailable)?;
        let previous = if let Some(state) = state {
            let revision: i64 = row.try_get(1).map_err(|_| unavailable)?;
            let key = item_sync_key(&ews.hierarchy_key, tag, revision).ok_or(unavailable)?;
            let codec = hierarchy::HierarchyCodec::new(mailbox, &key).map_err(|_| unavailable)?;
            let Ok(cursor) = codec.verify_sync_state(&state) else {
                return fault("ErrorInvalidSyncStateData");
            };
            offset = i32::try_from(cursor).map_err(|_| unavailable)?;
            Some(revision)
        } else {
            None
        };
        let filter = json!({"inMailbox":tag.to_string()}).to_string();
        let page = setjoin_jmap::query_email(
            &self.session.factory,
            &cap,
            Some(&filter),
            None,
            offset,
            limit,
        )
        .await
        .map_err(|_| unavailable)?;
        let page: Value = serde_json::from_str(&page).map_err(|_| unavailable)?;
        if !matches_mailbox_id(&page["accountId"], mailbox) || page["position"] != offset {
            return Err(unavailable);
        }
        let revision = email_revision(&page).ok_or(unavailable)?;
        // The mailbox may have changed since the folder lookup.
        if previous.is_some_and(|v| v != revision) {
            return fault("ErrorInvalidSyncStateData");
        }
        let total = page["total"].as_i64().ok_or(unavailable)?;
        let ids = page["ids"].as_array().ok_or(unavailable)?;
        let next = i64::from(offset) + ids.len() as i64;
        if ids.len() > limit as usize || next > total || (ids.is_empty() && next != total) {
            return Err(unavailable);
        }
        let mut messages = String::new();
        for value in ids {
            let id = value.as_str().and_then(positive_id).ok_or(unavailable)?;
            let message = message_xml(id, revision, None);
            if op == SyncFolderItems {
                messages.push_str(&format!("<t:Create>{message}</t:Create>"));
            } else {
                messages.push_str(&message);
            }
        }
        let last = next == total;
        let fields = if op == SyncFolderItems {
            let key = item_sync_key(&ews.hierarchy_key, tag, revision).ok_or(unavailable)?;
            let codec = hierarchy::HierarchyCodec::new(mailbox, &key).map_err(|_| unavailable)?;
            let cursor = u64::try_from(i32::try_from(next).map_err(|_| unavailable)?)
                .map_err(|_| unavailable)?;
            let token = codec.encode_sync_state(cursor).map_err(|_| unavailable)?;
            format!("<m:SyncState>{token}</m:SyncState><m:IncludesLastItemInRange>{last}</m:IncludesLastItemInRange><m:Changes>{messages}</m:Changes>")
        } else {
            format!(
                r#"<m:RootFolder TotalItemsInView="{total}" IndexedPagingOffset="{next}" IncludesLastItemInRange="{last}"><t:Items>{messages}</t:Items></m:RootFolder>"#
            )
        };
        Ok(item_response(op, &fields))
    }
}

impl EwsHost for AccountHost {
    fn mailbox_scope(&self, principal: &MailboxPrincipal) -> Option<MailboxScope> {
        if !matches!(self.service, Service::Ews(_)) || self.mailbox()? != principal {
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

    fn supports_get_item_batch(&self) -> bool {
        true
    }

    async fn read(
        &self,
        principal: &MailboxPrincipal,
        operation: ews_soap::Operation,
        body: Vec<u8>,
    ) -> Response<Body> {
        if self.mailbox_scope(principal).is_none() {
            return response::empty_response(StatusCode::UNAUTHORIZED, "https", "");
        }
        use ews_soap::Operation::*;
        let result = match operation {
            FindFolder | SyncFolderHierarchy => self.hierarchy(operation, &body).await,
            FindItem | SyncFolderItems | GetItem => self.read_items(operation, &body).await,
            _ => Err(StatusCode::NOT_IMPLEMENTED),
        };
        let xml = match result {
            Ok(xml) => xml,
            Err(status) => return response::empty_response(status, "https", ""),
        };
        let mut reply = response::plain_response(xml, StatusCode::OK, "https", "");
        reply.headers_mut().insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("text/xml; charset=utf-8"),
        );
        reply
    }

    async fn lookup_batch(
        &self,
        capability: &MutateCapability,
        request: &items::Request,
    ) -> Result<batch::Snapshot, DispatchError> {
        self.check_batch(capability)?;
        let mailbox_id = capability.mailbox().get();
        if request.mailbox_id() != mailbox_id {
            return Err(DispatchError::Forbidden);
        }
        let destination =
            match request.operation() {
                items::Operation::UpdateItem
                | items::Operation::DeleteItem(items::DeleteType::MoveToDeletedItems) => None,
                items::Operation::MoveItem(folder) => {
                    let (id, name) = move_target(folder).ok_or(DispatchError::Forbidden)?;
                    let rows = self.mailbox_rows(
                    "SELECT id FROM public.tags WHERE mailbox_id = $1 AND tag_type = 'system'
                       AND exclusive_group = 'location' AND name IN ('Inbox','Sent','Trash','Spam')
                       AND (id = $2 OR name = $3) LIMIT 2",
                    &[(&mailbox_id, Type::INT8), (&id, Type::INT8), (&name, Type::TEXT)]
                ).await?;
                    match rows.as_slice() {
                        [row] if row.try_get::<_, i64>(0).is_ok() => Some(batch::Destination {
                            mailbox_id,
                            folder: folder.clone(),
                        }),
                        [] => None,
                        _ => return Err(DispatchError::Unavailable),
                    }
                }
                _ => return Err(DispatchError::Unavailable),
            };
        let ids: Vec<i64> = request.item_ids().filter_map(positive_id).collect();
        let rows = self
            .mailbox_rows(
                "SELECT m.jmap_email_state, m.litigation_hold, msg.id, msg.held, msg.is_deleted
               FROM public.mailboxes m LEFT JOIN public.messages msg
                 ON msg.mailbox_id = m.id AND msg.id = ANY($3)
              WHERE m.id = $1 AND m.user_id = $2 AND m.enabled AND m.is_primary
                AND public.mailbox_lifecycle_access_allowed(m.id) LIMIT 101",
                &[
                    (&mailbox_id, Type::INT8),
                    (&capability.actor().get(), Type::INT8),
                    (&ids, Type::INT8_ARRAY),
                ],
            )
            .await?;
        let unavailable = DispatchError::Unavailable;
        let first = rows.first().ok_or(unavailable)?;
        let revision: i64 = first.try_get(0).map_err(|_| unavailable)?;
        let legal_hold = first.try_get(1).map_err(|_| unavailable)?;
        let mut items = BTreeMap::new();
        for row in rows {
            let Some(id) = row.try_get::<_, Option<i64>>(2).map_err(|_| unavailable)? else {
                continue;
            };
            let deleted: bool = row.try_get(4).map_err(|_| unavailable)?;
            let held = row.try_get(3).map_err(|_| unavailable)?;
            if items
                .insert(
                    id,
                    (!deleted).then(|| batch::Item {
                        mailbox_id,
                        id: id.to_string(),
                        change_key: format!("{id}-{revision}"),
                        legal_hold: held,
                    }),
                )
                .is_some()
            {
                return Err(unavailable);
            }
        }
        Ok(batch::Snapshot {
            mailbox_id,
            legal_hold,
            items: items.into_values().flatten().collect(),
            destination,
        })
    }
    async fn execute_batch(
        &self,
        capability: &MutateCapability,
        actions: &[items::Mutation<'_>],
    ) -> Result<batch::BatchResults, DispatchError> {
        self.check_batch(capability)?;
        self.update_items(actions).await
    }
    fn delegate_scope(
        &self,
        principal: &MailboxPrincipal,
    ) -> Option<(delegates::Principal, delegates::Mailbox<'_>)> {
        let scope = self.mailbox_scope(principal)?;
        principal.require_owner().ok()?;
        let owner = delegates::Principal {
            tenant_id: scope.tenant_id,
            user_id: principal.actor().get(),
        };
        Some((
            owner,
            delegates::Mailbox {
                owner,
                mailbox_id: scope.mailbox.get(),
                primary_smtp: &self.account.email,
                admin_only: false,
                sid: "",
            },
        ))
    }
    async fn delegate(
        &self,
        principal: &MailboxPrincipal,
        request: &delegates::AuthorizedRequest<'_>,
    ) -> Result<delegate::Outcome, DispatchError> {
        let (_, mailbox) = self
            .delegate_scope(principal)
            .ok_or(DispatchError::Forbidden)?;
        if request.mailbox_id() != mailbox.mailbox_id {
            return Err(DispatchError::Forbidden);
        }
        let delegates::Request::GetDelegate { user_ids, .. } = request.request() else {
            return Err(DispatchError::Unavailable);
        };
        // The current grants are mailbox-wide. Do not invent per-folder
        // permission levels or meeting delivery preferences for those rows.
        let rows = self.mailbox_rows(
            "SELECT NOT EXISTS (SELECT 1 FROM public.mailbox_delegates d WHERE d.mailbox_id = m.id)
               FROM public.mailboxes m WHERE m.id = $1 AND m.user_id = $2 AND m.is_primary AND m.enabled
                AND public.mailbox_lifecycle_access_allowed(m.id)",
            &[(&mailbox.mailbox_id, Type::INT8), (&mailbox.owner.user_id, Type::INT8)],
        ).await?;
        if !user_ids.is_empty()
            || !matches!(rows.as_slice(), [row] if row.try_get::<_, bool>(0).ok() == Some(true))
        {
            return Err(DispatchError::Unavailable);
        }
        Ok(delegate::Outcome::Get {
            delegates: Vec::new(),
            delivery: delegates::DeliverMeetingRequests::NoForward,
        })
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
        request: EwsRequest<'_>,
    ) -> Result<String, DispatchError> {
        if self.mailbox_scope(principal).is_none() {
            return Err(DispatchError::Forbidden);
        }
        match request {
            EwsRequest::Oof(op) => self.automatic_replies(op).await,
            EwsRequest::CreateItem(op) => self.save_draft(&op).await,
            EwsRequest::Availability(op) => self.availability(&op).await,
            EwsRequest::Subscription(op) => self.manage_subscription(op).await,
            _ => Err(DispatchError::Unavailable),
        }
    }
    async fn subscription(
        &self,
        principal: &MailboxPrincipal,
        id: &str,
    ) -> Result<Arc<streaming::Subscription>, streaming::LookupError> {
        let Service::Ews(ews) = &self.service else {
            return Err(streaming::LookupError::NotFound);
        };
        if self.mailbox_scope(principal).is_none() || self.live_key(principal).await.is_none() {
            return Err(streaming::LookupError::NotFound);
        }
        ews.open_subscription(id, &self.account, self.session.evidence.token_family())
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_protocols::{dispatch, BoundProvider};
    use http_body_util::{BodyExt, Empty, Full};
    use setjoin_http_adapters::{exchange_protocol_router::ExchangeProtocolRouter, ClientIdentity};

    #[test]
    fn ews_save_only_requires_one_confirmed_draft_in_the_bound_mailbox() {
        let receipt = json!({
            "accountId":"42", "oldState":"0", "newState":"1",
            "created":{"ews":{"id":"13"}}, "notCreated":{}
        });
        let item = committed_draft(42, &receipt).unwrap();
        assert_eq!(item.id, "13");
        assert_eq!(item.change_key.as_deref(), Some("13-1"));

        for (field, value) in [
            ("accountId", json!("43")),
            ("oldState", Value::Null),
            ("oldState", json!("2")),
            ("newState", json!("0")),
            ("newState", json!("01")),
            ("newState", json!("9223372036854775808")),
            ("created", json!({"ews":{"id":"0"}})),
            ("created", json!({"ews":{"id":"013"}})),
            ("created", json!({"other":{"id":"13"}})),
            ("created", json!({"ews":{"id":"13"},"other":{"id":"14"}})),
            ("notCreated", Value::Null),
            ("notCreated", json!({"ews":{"type":"forbidden"}})),
        ] {
            let mut invalid = receipt.clone();
            invalid[field] = value;
            assert!(matches!(
                committed_draft(42, &invalid),
                Err(DispatchError::Unavailable)
            ));
        }
    }

    #[test]
    fn ews_update_item_only_returns_confirmed_reducer_versions() {
        let patch = items::Updates {
            subject: None,
            is_read: Some(true),
        };
        let actions =
            [("13", "13-7"), ("14", "14-7"), ("15", "15-7")].map(|(id, key)| items::Mutation {
                mailbox_id: 42,
                operation: &items::Operation::UpdateItem,
                id,
                expected_change_key: key,
                updates: Some(&patch),
            });
        let changes = actions
            .iter()
            .map(|a| {
                (
                    a.id.to_owned(),
                    json!({"key": a.expected_change_key, "keywords": {"$seen": true}}),
                )
            })
            .collect();
        let project =
            |outcome| committed_updates(42, &actions, &changes, &committed_ews_result(outcome)?);
        for outcome in [
            CommandOutcome::Unknown {
                operation: OperationId([7; 16]),
            },
            CommandOutcome::RolledBack(setjoin_pg::Rejection::Unavailable),
        ] {
            assert!(matches!(project(outcome), Err(DispatchError::Unavailable)));
        }

        let result = json!({
            "accountId": "42", "oldState": "7", "newState": "9223372036854775807",
            "updated": {"13": null}, "notUpdated": {"15": {"type": "invalidArguments"}}
        });
        let batch::BatchResults::Updated(outcomes) =
            project(CommandOutcome::Committed(result.clone())).unwrap()
        else {
            panic!("missing UpdateItem receipts");
        };
        let item = outcomes[0].as_ref().unwrap();
        assert_eq!(item.mailbox_id, 42);
        assert_eq!(item.id, "13");
        assert_eq!(item.change_key, "13-9223372036854775807");
        assert!(matches!(
            outcomes[1],
            Err(items::ItemError::InvalidChangeKey)
        ));
        assert!(matches!(outcomes[2], Err(items::ItemError::Internal)));
        let batch::BatchResults::Updated(stale) =
            project(CommandOutcome::Committed(json!({}))).unwrap()
        else {
            panic!("missing stale UpdateItem receipts");
        };
        assert_eq!(stale.len(), actions.len());
        assert!(stale
            .iter()
            .all(|item| matches!(item, Err(items::ItemError::InvalidChangeKey))));

        for (field, value) in [
            ("accountId", json!("43")),
            ("oldState", json!("6")),
            ("newState", Value::Null),
            ("newState", json!(8)),
            ("newState", json!("6")),
            ("newState", json!("08")),
            ("newState", json!("-1")),
            ("newState", json!("9223372036854775808")),
            ("updated", json!(["13"])),
            ("updated", json!({"13": {}})),
            ("updated", json!({"13": null, "99": null})),
            ("notUpdated", json!({"99": {"type": "notFound"}})),
            ("notUpdated", json!({"13": {"type": "notFound"}})),
            ("notUpdated", json!({"15": null})),
        ] {
            let mut invalid = result.clone();
            invalid[field] = value;
            assert!(
                matches!(
                    project(CommandOutcome::Committed(invalid)),
                    Err(DispatchError::Unavailable)
                ),
                "{field}"
            );
        }
    }

    #[test]
    fn ews_move_and_trash_require_confirmed_status_receipts() {
        let trash = items::FolderId::Distinguished("deleteditems".into());
        for operation in [
            items::Operation::MoveItem(trash),
            items::Operation::DeleteItem(items::DeleteType::MoveToDeletedItems),
        ] {
            let actions = [items::Mutation {
                mailbox_id: 42,
                operation: &operation,
                id: "13",
                expected_change_key: "13-7",
                updates: None,
            }];
            let changes = [("13".to_owned(), json!({"key":"13-7","name":"Trash"}))]
                .into_iter()
                .collect();
            let project = |result: &Value| committed_updates(42, &actions, &changes, result);
            let receipt = json!({
                "accountId":"42", "oldState":"7", "newState":"8",
                "updated":{"13":null}, "notUpdated":{}
            });
            assert!(matches!(
                project(&receipt),
                Ok(batch::BatchResults::Status(items)) if matches!(items.as_slice(), [Ok(())])
            ));
            assert!(matches!(
                project(&json!({})),
                Ok(batch::BatchResults::Status(items))
                    if matches!(items.as_slice(), [Err(items::ItemError::InvalidChangeKey)])
            ));
            for (field, value) in [
                ("accountId", json!("43")),
                ("oldState", json!("6")),
                ("newState", json!("6")),
                ("updated", json!({"13":false})),
                ("notUpdated", json!({"13":{"type":"notFound"}})),
            ] {
                let mut invalid = receipt.clone();
                invalid[field] = value;
                assert!(matches!(project(&invalid), Err(DispatchError::Unavailable)));
            }
        }
    }

    #[cfg(feature = "route-tests")]
    #[test]
    fn retained_mapi_replica_must_differ_from_the_native_mailbox_guid() {
        let factory = factory();
        let actor = ActorId::new(17).unwrap();
        let mailbox = MailboxId::new(29).unwrap();
        let store = |replica| {
            mapi_store::RetainedMapiStore::new(
                &factory,
                Arc::new(RefusingGate(None)),
                5,
                actor,
                mailbox,
                replica,
            )
        };
        let guid = mailbox_guid(5, mailbox).replace('-', "");
        let mut replica = u128::from_str_radix(&guid, 16).unwrap().to_be_bytes();
        assert!(store(replica).is_err());
        replica[15] ^= 1;
        assert!(store(replica).is_ok());
    }

    #[test]
    fn guid_selector_is_native_to_one_mailbox_and_never_replaces_an_anchor() {
        let guid = mailbox_guid(5, MailboxId::new(29).unwrap());
        assert_eq!(parse_nonzero_uuid(&guid).as_deref(), Some(guid.as_str()));
        assert_ne!(guid, mailbox_guid(6, MailboxId::new(29).unwrap()));
        assert_ne!(guid, mailbox_guid(5, MailboxId::new(30).unwrap()));
        let primary = "Alice@example.org";
        for path in ["/mapi/emsmdb/", "/mapi/nspi/"] {
            let allowed = |anchor: &str, query: &str| {
                let request = Request::post(format!("{path}?MailboxId={query}"))
                    .header("X-AnchorMailbox", anchor)
                    .body(())
                    .unwrap();
                matches_account(&request, Endpoint::Mapi, primary, Some(&guid))
            };
            let own = format!("{}%40EXAMPLE.ORG", guid.to_ascii_uppercase());
            assert!(allowed(primary, &own));
            assert!(!allowed("Bob@example.org", &own));
            assert!(!allowed(primary, &format!("{guid}@other.org")));
            assert!(!allowed(primary, &format!("{own}&%6dailboxid={own}")));
            assert!(!allowed(
                primary,
                "00000000-0000-0000-0000-000000000000@example.org"
            ));
            assert!(!allowed(
                primary,
                &format!("{}@example.org", guid.replace('-', ""))
            ));
        }
    }

    #[test]
    fn discovery_publishes_only_effective_ews_and_preserves_display_text() {
        for ews in [false, true] {
            let flags = ProtocolSurfaceFlags {
                ews,
                ..ProtocolSurfaceFlags::ALL
            };
            let discovery = Discovery::configured("mail.example.org".into(), flags).unwrap();
            assert_eq!(
                discovery.published,
                PublishedProtocols {
                    ews,
                    oab: false,
                    mapi_http: false,
                }
            );
            let settings = discovery.settings("alice@example.org", "Alice <OABUrl>");
            let xml = setjoin_http_wire::autodiscover::build_pox_response_for(
                &settings,
                discovery.published,
            )
            .unwrap();
            assert!(bounded_xml::parse(&xml).is_ok());
            assert!(xml.contains("Alice &lt;OABUrl&gt;"));
            assert!(!xml.contains("/OAB/") && !xml.contains("/mapi/"));
            assert_eq!(xml.contains("/EWS/Exchange.asmx"), ews);
            assert_eq!(xml.matches("<ASUrl>").count(), if ews { 2 } else { 0 });
            assert_eq!(xml.matches("<EwsUrl>").count(), if ews { 2 } else { 0 });
            assert_eq!(xml.contains("<Protocol"), ews);
        }
    }

    #[test]
    fn hierarchy_tokens_bind_revision_offset_key_and_mailbox() {
        let cursor = hierarchy_cursor(9, 100).unwrap();
        assert_ne!(Some(cursor), hierarchy_cursor(10, 100));
        assert_eq!(cursor & 0xffff, 100);
        assert!(hierarchy_cursor(-1, 0).is_none());
        assert!(hierarchy_cursor(1, 65536).is_none());
        let codec = hierarchy::HierarchyCodec::new(17, &[1; 32]).unwrap();
        let token = codec.encode_sync_state(cursor).unwrap();
        assert_eq!(codec.verify_sync_state(&token).unwrap(), cursor);
        assert!(hierarchy::HierarchyCodec::new(18, &[1; 32])
            .unwrap()
            .verify_sync_state(&token)
            .is_err());
        assert!(hierarchy::HierarchyCodec::new(17, &[2; 32])
            .unwrap()
            .verify_sync_state(&token)
            .is_err());
    }

    #[test]
    fn item_sync_binds_the_full_email_revision_and_folder() {
        let revision = i64::from(u32::MAX) + 1;
        assert_eq!(
            email_revision(&json!({"state": "4294967296"})),
            Some(revision)
        );
        assert_eq!(email_revision(&json!({"state": "0"})), Some(0));
        for invalid in ["-1", "-0", "+7", "007", "9223372036854775808"] {
            assert_eq!(email_revision(&json!({"state": invalid})), None);
        }
        let key = item_sync_key(&[1; 32], 7, revision).unwrap();
        let codec = hierarchy::HierarchyCodec::new(17, &key).unwrap();
        let token = codec.encode_sync_state(100).unwrap();
        assert_eq!(codec.verify_sync_state(&token).unwrap(), 100);
        for (tag, state) in [(7, 0), (7, revision + 1), (8, revision)] {
            let other = item_sync_key(&[1; 32], tag, state).unwrap();
            assert!(hierarchy::HierarchyCodec::new(17, &other)
                .unwrap()
                .verify_sync_state(&token)
                .is_err());
        }
    }

    fn soap(op: &str) -> String {
        format!(
            r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages" xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types"><s:Body>{op}</s:Body></s:Envelope>"#
        )
    }

    #[test]
    fn item_reads_validate_projection_targets_and_paging() {
        use ews_soap::Operation::*;
        let shape = "<m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>";
        let get = soap(&format!(
            "<m:GetItem>{shape}<m:ItemIds><t:ItemId Id='13'/></m:ItemIds></m:GetItem>"
        ));
        assert!(
            matches!(item_read(GetItem, get.as_bytes()), Some(ItemRead::Get { items, shape: GetItemShape::IdOnly }) if items == [(13, None)])
        );
        assert!(item_read(GetItem, get.replace("IdOnly", "AllProperties").as_bytes()).is_none());
        assert!(item_read(GetItem, get.replace("13", "-1").as_bytes()).is_none());
        let inbox = "<t:DistinguishedFolderId Id='inbox'/>";
        let find = soap(&format!("<m:FindItem Traversal='Shallow'>{shape}<m:ParentFolderIds>{inbox}</m:ParentFolderIds></m:FindItem>"));
        assert!(matches!(
            item_read(FindItem, find.as_bytes()),
            Some(ItemRead::Page { offset: 0, .. })
        ));
        let missing = find.replace(" Traversal='Shallow'", "");
        assert!(item_read(FindItem, missing.as_bytes()).is_none());
        let delegated = find.replace("/>", "><t:Mailbox/></t:DistinguishedFolderId>");
        assert!(item_read(FindItem, delegated.as_bytes()).is_none());
        let sync = soap(&format!("<m:SyncFolderItems>{shape}<m:SyncFolderId>{inbox}</m:SyncFolderId><m:MaxChangesReturned>30</m:MaxChangesReturned></m:SyncFolderItems>"));
        assert!(matches!(
            item_read(SyncFolderItems, sync.as_bytes()),
            Some(ItemRead::Page { limit: 30, .. })
        ));
        let maximum = sync.replace(">30<", ">512<");
        assert!(matches!(
            item_read(SyncFolderItems, maximum.as_bytes()),
            Some(ItemRead::Page { limit: 100, .. })
        ));
        for value in [0, 513, i32::MAX] {
            let invalid = sync.replace(">30<", &format!(">{value}<"));
            assert!(item_read(SyncFolderItems, invalid.as_bytes()).is_none());
        }
        for op in [GetItem, FindItem, SyncFolderItems] {
            let response = item_response(op, &message_xml(13, 7, None));
            assert!(ews_soap::validate_response(response.as_bytes(), op).is_ok());
            assert!(response.contains("ChangeKey=\"13-7\""));
        }
    }

    #[test]
    fn get_item_subject_is_the_only_singleton_expansion_without_body_type() {
        use ews_soap::Operation::*;
        let field = "<t:FieldURI FieldURI='item:Subject'/>";
        let extra = format!("<t:AdditionalProperties>{field}</t:AdditionalProperties>");
        let shape = format!("<m:ItemShape><t:BaseShape>IdOnly</t:BaseShape>{extra}</m:ItemShape>");
        let item = "<t:ItemId Id='13' ChangeKey='13-7'/>";
        let get = soap(&format!(
            "<m:GetItem>{shape}<m:ItemIds>{item}</m:ItemIds></m:GetItem>"
        ));
        assert!(matches!(
            item_read(GetItem, get.as_bytes()),
            Some(ItemRead::Get { items, shape: GetItemShape::WithSubject })
                if items == [(13, Some("13-7".to_owned()))]
        ));
        assert_eq!(GetItemShape::WithSubject.properties(), ["id", "subject"]);
        assert_eq!(GetItemShape::IdOnly.properties(), ["id"]);
        for invalid in [
            get.replace("IdOnly", "Default"),
            get.replace("item:Subject", "item:Body"),
            get.replace("item:Subject", "item:subject"),
            get.replace("t:AdditionalProperties", "m:AdditionalProperties"),
            get.replace("t:FieldURI", "m:FieldURI"),
            get.replace(" FieldURI=", " t:FieldURI="),
            get.replace(" FieldURI=", " Other='1' FieldURI="),
            get.replace(&extra, &extra.repeat(2)),
            get.replace(field, ""),
            get.replace(field, &field.repeat(2)),
            get.replace(field, &format!("{field}<t:FieldURI FieldURI='item:Body'/>")),
            get.replace(
                field,
                "<t:FieldURI FieldURI='item:Subject'>text</t:FieldURI>",
            ),
            get.replace(
                field,
                "<t:FieldURI FieldURI='item:Subject'><t:X/></t:FieldURI>",
            ),
            get.replace(item, ""),
            get.replace(item, &item.repeat(2)),
            get.replace(item, "<t:ItemId Id='013'/>"),
        ] {
            assert!(
                item_read(GetItem, invalid.as_bytes()).is_none(),
                "{invalid}"
            );
        }
        let batch = get.replace(&extra, "").replace(item, &item.repeat(2));
        assert!(matches!(item_read(GetItem, batch.as_bytes()),
            Some(ItemRead::Get { items, shape: GetItemShape::IdOnly }) if items.len() == 2));
        let find = soap(&format!("<m:FindItem Traversal='Shallow'>{shape}<m:ParentFolderIds><t:FolderId Id='1'/></m:ParentFolderIds></m:FindItem>"));
        let sync = soap(&format!("<m:SyncFolderItems>{shape}<m:SyncFolderId><t:FolderId Id='1'/></m:SyncFolderId><m:MaxChangesReturned>5</m:MaxChangesReturned></m:SyncFolderItems>"));
        assert!(item_read(FindItem, find.as_bytes()).is_none());
        assert!(item_read(SyncFolderItems, sync.as_bytes()).is_none());
    }

    // [MS-OXWSCDATA] §2.2.4.42 and the EWS FieldURI and Body references.
    // This host implements only the explicit text subset documented in DOX.md.
    #[test]
    fn get_item_text_body_requires_explicit_ordered_singleton_shape() {
        use ews_soap::Operation::*;
        let kind = "<t:BodyType>Text</t:BodyType>";
        let field = "<t:FieldURI FieldURI='item:Body'/>";
        let extra = format!("<t:AdditionalProperties>{field}</t:AdditionalProperties>");
        let shape =
            format!("<m:ItemShape><t:BaseShape>IdOnly</t:BaseShape>{kind}{extra}</m:ItemShape>");
        let item = "<t:ItemId Id='13' ChangeKey='13-7'/>";
        let get = soap(&format!(
            "<m:GetItem>{shape}<m:ItemIds>{item}</m:ItemIds></m:GetItem>"
        ));
        assert!(matches!(
            item_read(GetItem, get.as_bytes()),
            Some(ItemRead::Get { items, shape: GetItemShape::WithTextBody })
                if items == [(13, Some("13-7".to_owned()))]
        ));
        assert_eq!(
            GetItemShape::WithTextBody.properties(),
            ["id", "bodyText", "cryptoType"]
        );
        for invalid in [
            get.replace("IdOnly", "AllProperties"),
            get.replace(kind, ""),
            get.replace(kind, &kind.repeat(2)),
            get.replace("Text", "HTML"),
            get.replace("Text", "Best"),
            get.replace("Text", "text"),
            get.replace("Text", "Text "),
            get.replace("Text", "Text<t:X/>"),
            get.replace("t:BodyType", "m:BodyType"),
            get.replace("<t:BodyType>", "<t:BodyType Other='x'>"),
            get.replace("<t:BodyType>", "<t:BodyType t:Other='x'>"),
            get.replace(
                kind,
                &format!("<t:IncludeMimeContent>true</t:IncludeMimeContent>{kind}"),
            ),
            get.replace(&format!("{kind}{extra}"), &format!("{extra}{kind}")),
            get.replace(&extra, ""),
            get.replace(&extra, &extra.repeat(2)),
            get.replace("item:Body", "item:TextBody"),
            get.replace("item:Body", "item:Subject"),
            get.replace("t:AdditionalProperties", "m:AdditionalProperties"),
            get.replace("t:FieldURI", "m:FieldURI"),
            get.replace(" FieldURI=", " t:FieldURI="),
            get.replace(" FieldURI=", " Other='x' FieldURI="),
            get.replace(field, &field.repeat(2)),
            get.replace(
                field,
                &format!("{field}<t:FieldURI FieldURI='item:Subject'/>"),
            ),
            get.replace(
                field,
                "<t:FieldURI FieldURI='item:Body'><t:X/></t:FieldURI>",
            ),
            get.replace("13-7", "a b"),
            get.replace("Id='13'", "Id='013'"),
            get.replace(item, &item.repeat(2)),
            get.replace("</m:ItemIds>", "</m:ItemIds><m:X/>"),
            format!("{get}trailing"),
        ] {
            assert!(
                item_read(GetItem, invalid.as_bytes()).is_none(),
                "{invalid}"
            );
        }
        let folder = "<t:FolderId Id='1'/>";
        let find = soap(&format!(
            "<m:FindItem Traversal='Shallow'>{shape}<m:ParentFolderIds>{folder}</m:ParentFolderIds></m:FindItem>"
        ));
        let sync = soap(&format!(
            "<m:SyncFolderItems>{shape}<m:SyncFolderId>{folder}</m:SyncFolderId>\
             <m:MaxChangesReturned>5</m:MaxChangesReturned></m:SyncFolderItems>"
        ));
        assert!(item_read(FindItem, find.as_bytes()).is_none());
        assert!(item_read(SyncFolderItems, sync.as_bytes()).is_none());
    }

    #[test]
    fn get_item_stale_key_does_not_mask_invalid_stored_fields() {
        let items = [(13, Some("13-6".to_owned()))];
        for (shape, valid, invalid) in [
            (
                GetItemShape::WithSubject,
                json!({"id":"13","subject":"ok"}),
                json!({"id":"13","subject":false}),
            ),
            (
                GetItemShape::WithTextBody,
                json!({"id":"13","bodyText":"ok","cryptoType":null}),
                json!({"id":"13","bodyText":"ok"}),
            ),
        ] {
            let render = |row: Value| {
                let data = json!({"accountId":"3","state":"7","list":[row],"notFound":null});
                shape.response(3, &items, &data.to_string())
            };
            let fault = render(valid).unwrap();
            assert!(fault.contains("ErrorInvalidChangeKey"));
            assert!(!fault.contains("<m:Items>"));
            assert_eq!(render(invalid), Err(StatusCode::SERVICE_UNAVAILABLE));
        }
    }

    #[test]
    fn get_item_text_body_requires_exact_stored_projection() {
        let shape = GetItemShape::WithTextBody;
        let items = [(13, None)];
        let render = |data: &Value| shape.response(3, &items, &data.to_string());
        let row = json!({"id":"13", "bodyText":"正文\r\n\t<&>\"'", "cryptoType":null});
        let valid = json!({"accountId":"3", "state":"7", "list":[row], "notFound":null});
        let xml = render(&valid).unwrap();
        ews_soap::validate_response(xml.as_bytes(), ews_soap::Operation::GetItem).unwrap();
        assert!(xml.contains(concat!(
            r#"<t:Message><t:ItemId Id="13" ChangeKey="13-7"/>"#,
            r#"<t:Body BodyType="Text">正文&#xD;&#xA;&#x9;&lt;&amp;&gt;&#34;&#39;</t:Body></t:Message>"#
        )));
        let mut smtp = valid.clone();
        smtp["list"][0]["cryptoType"] = json!("none");
        assert_eq!(render(&smtp).unwrap(), xml);

        let refused = Err(StatusCode::SERVICE_UNAVAILABLE);
        for (key, value) in [
            ("accountId", json!("4")),
            ("state", json!("007")),
            ("state", json!(-1)),
            ("extra", json!("hidden")),
            ("list", json!([])),
            ("list", json!([row, row])),
            (
                "list",
                json!([{"id":"12","bodyText":"x","cryptoType":null}]),
            ),
            ("list", json!([{"id":"13","bodyText":"x"}])),
            ("list", json!([{"id":"13","bodyText":"x","other":null}])),
            (
                "list",
                json!([{"id":"13","bodyHTML":"hidden","cryptoType":null}]),
            ),
            ("notFound", json!(["13"])),
        ] {
            let mut bad = valid.clone();
            bad[key] = value;
            assert_eq!(render(&bad), refused);
        }
        for marker in [
            json!(true),
            json!(0),
            json!(""),
            json!("None"),
            json!("none "),
            json!("smime-signed"),
            json!("smime-encrypted"),
            json!("pgp-signed"),
            json!("pgp-encrypted"),
            json!("unknown"),
        ] {
            let mut bad = valid.clone();
            bad["list"][0]["cryptoType"] = marker;
            assert_eq!(render(&bad), refused);
        }
        let mut bad = valid.clone();
        bad["list"][0]["subject"] = json!("hidden");
        assert_eq!(render(&bad), refused);
        for text in [
            json!(null),
            json!(false),
            json!(""),
            json!("x\0"),
            json!("\u{1f}"),
            json!("\u{7f}"),
            json!("\u{85}"),
            json!("\u{fffe}"),
            json!("\u{ffff}"),
        ] {
            let mut bad = valid.clone();
            bad["list"][0]["bodyText"] = text;
            assert_eq!(render(&bad), refused);
        }
        let duplicate = valid.to_string().replace(
            r#""cryptoType":null"#,
            r#""cryptoType":"smime-encrypted","cryptoType":null"#,
        );
        assert_eq!(shape.response(3, &items, &duplicate), refused);
        assert_eq!(
            shape.response(3, &[(13, None), (13, None)], &valid.to_string()),
            refused
        );
    }

    #[test]
    fn get_item_text_body_has_separate_utf8_and_json_limits() {
        let items = [(13, None)];
        let shape = GetItemShape::WithTextBody;
        let payload = |row: Value| {
            json!({"accountId":"3","state":"7","list":[row],"notFound":null}).to_string()
        };
        let body = |s: &str| payload(json!({"id":"13","bodyText":s,"cryptoType":null}));
        let refused = Err(StatusCode::SERVICE_UNAVAILABLE);
        // Host limits in DOX.md. Exercise the decoded UTF-8 boundary and
        // the largest possible expansion independently of the JSON budget.
        for exact in ["é".repeat(65_536), "&".repeat(131_072)] {
            let xml = shape.response(3, &items, &body(&exact)).unwrap();
            ews_soap::validate_response(xml.as_bytes(), ews_soap::Operation::GetItem).unwrap();
            let stored = xml.split_once(r#"<t:Body BodyType="Text">"#).unwrap().1;
            let stored = stored.strip_suffix(concat!(
                "</t:Body></t:Message></m:Items></m:GetItemResponseMessage>",
                "</m:ResponseMessages></m:GetItemResponse></s:Body></s:Envelope>"
            ));
            assert_eq!(stored, Some(exact.replace('&', "&amp;").as_str()));
            assert_eq!(
                shape.response(3, &items, &body(&format!("{exact}x"))),
                refused
            );
        }
        for (shape, mut text, limit) in [
            (shape, body("ok"), 1024 * 1024),
            (GetItemShape::IdOnly, payload(json!({"id":"13"})), 8192),
            (
                GetItemShape::WithSubject,
                payload(json!({"id":"13","subject":"ok"})),
                8192,
            ),
        ] {
            text.push_str(&" ".repeat(limit - text.len()));
            assert!(shape.response(3, &items, &text).is_ok());
            text.push(' ');
            assert_eq!(shape.response(3, &items, &text), refused);
        }
    }

    #[test]
    fn get_item_batch_requires_exact_projection_and_missing_multiplicity() {
        let items = [
            (13, Some("13-7".into())),
            (5, None),
            (13, Some("13-6".into())),
            (14, None),
            (6, None),
            (5, None),
        ];
        let render = |data: &Value| GetItemShape::IdOnly.response(3, &items, &data.to_string());
        let valid = json!({
            "accountId":"3", "state":"7", "list":[{"id":"14"}, {"id":"13"}],
            "notFound":["5","6","5"]
        });
        let xml = render(&valid).unwrap();
        ews_soap::validate_response(xml.as_bytes(), ews_soap::Operation::GetItem).unwrap();
        let entries: Vec<_> = xml.split("<m:GetItemResponseMessage ").skip(1).collect();
        assert_eq!(entries.len(), items.len());
        for (entry, expected) in entries.iter().zip([
            r#"<t:Message><t:ItemId Id="13" ChangeKey="13-7"/></t:Message>"#,
            "ErrorItemNotFound",
            "ErrorInvalidChangeKey",
            r#"<t:Message><t:ItemId Id="14" ChangeKey="14-7"/></t:Message>"#,
            "ErrorItemNotFound",
            "ErrorItemNotFound",
        ]) {
            assert!(entry.contains(expected));
        }
        for (field, value) in [
            ("accountId", json!("4")),
            ("accountId", json!(3)),
            ("accountId", json!("03")),
            ("state", json!(7)),
            ("state", json!("07")),
            ("state", json!(null)),
            ("list", json!([{"id":"13"},{"id":"14"},{"id":"14"}])),
            ("list", json!([{"id":"13"},{"id":"14","subject":"hidden"}])),
            ("list", json!([{"id":"13"},{"id":"14"},{"id":"15"}])),
            ("notFound", json!(null)),
            ("notFound", json!(["5", "6"])),
            ("notFound", json!(["5", "5", "6"])),
            ("notFound", json!(["5", "6", "5", "13"])),
        ] {
            let mut bad = valid.clone();
            bad[field] = value;
            assert_eq!(render(&bad), Err(StatusCode::SERVICE_UNAVAILABLE));
        }
        let missing_account = json!({
            "other":"3", "state":"7", "list":[{"id":"14"}, {"id":"13"}],
            "notFound":["5","6","5"]
        });
        assert_eq!(
            render(&missing_account),
            Err(StatusCode::SERVICE_UNAVAILABLE)
        );
    }

    #[test]
    fn get_item_subject_rejects_inconsistent_or_unsafe_results() {
        let shape = GetItemShape::WithSubject;
        let render = |data: Value| shape.response(3, &[(13, None)], &data.to_string());
        let data =
            |list: Value| json!({"accountId":"3", "state":"7", "list":list, "notFound":null});
        let row = json!({"id":"13", "subject":"a & <b>"});
        let valid = data(json!([row]));
        let xml = render(valid.clone()).unwrap();
        assert!(xml.contains("<t:Subject>a &amp; &lt;b&gt;</t:Subject>"));
        let without = render(data(json!([{"id":"13", "subject":null}]))).unwrap();
        assert!(!without.contains("Subject"));
        for (field, value) in [
            ("accountId", json!("4")),
            ("state", json!("-1")),
            ("list", json!([])),
            ("list", json!([row, row])),
            ("list", json!([{"id":"12","subject":"other"}])),
            ("list", json!([{"id":"13"}])),
            ("list", json!([{"id":"13","subject":false}])),
            (
                "list",
                json!([{"id":"13","subject":"ok","bodyText":"hidden"}]),
            ),
            ("notFound", json!(["13"])),
        ] {
            let mut bad = valid.clone();
            bad[field] = value;
            assert_eq!(render(bad), Err(StatusCode::SERVICE_UNAVAILABLE));
        }
        for bad in [
            "a\r\nb", "\u{7f}", "\u{2028}", "\u{2029}", "\u{fffe}", "\u{ffff}",
        ] {
            let result = render(data(json!([{"id":"13","subject":bad}])));
            assert_eq!(result, Err(StatusCode::SERVICE_UNAVAILABLE));
        }
        let exact = "\u{00e9}".repeat(499);
        assert!(render(data(json!([{"id":"13","subject":exact}]))).is_ok());
        assert_eq!(
            render(data(json!([{"id":"13","subject":format!("{exact}x") }]))),
            Err(StatusCode::SERVICE_UNAVAILABLE)
        );
    }

    #[test]
    fn vacation_only_accepts_exactly_representable_windows_and_external_text() {
        let mut settings = oof::OofSettings {
            state: oof::OofState::Scheduled,
            external_audience: oof::ExternalAudience::Known,
            duration: Some(oof::Duration {
                start: "2024-02-28T00:00:00Z",
                end: "2024-03-01T00:00:00Z",
            }),
            internal_reply: Some(oof::Reply {
                language: None,
                message: "Back on Friday",
            }),
            external_reply: None,
        };
        assert!(vacation_payload(settings).is_err());
        settings.external_reply = Some(oof::Reply {
            language: None,
            message: "Away",
        });
        let payload = vacation_payload(settings).unwrap();
        assert_eq!(payload["start"], "2024-02-28");
        assert_eq!(payload["end"], "2024-02-29");
        assert_eq!(payload["audience"], "contacts");
        settings.duration.as_mut().unwrap().start = "2024-02-28T12:00:00Z";
        assert!(vacation_payload(settings).is_err());
        settings.duration = Some(oof::Duration {
            start: "2024-02-28T00:00:00.000Z",
            end: "2024-03-01T00:00:00.0000000Z",
        });
        assert_eq!(vacation_payload(settings).unwrap(), payload);
        settings.duration.as_mut().unwrap().end = "2024-03-01T00:00:00.000000001Z";
        assert_eq!(vacation_payload(settings), Err(DispatchError::Unavailable));
    }

    #[test]
    fn free_busy_clips_intervals_and_never_treats_unknown_as_free() {
        use availability::{AvailabilityRequest, BusyStatus, TimeWindow, ViewType};
        let request = AvailabilityRequest {
            attendees: vec![availability::Attendee {
                address: "alice@example.org".into(),
                attendee_type: "Required".into(),
                exclude_conflicts: false,
            }],
            window: TimeWindow {
                start: "2026-01-01T09:00:00".into(),
                end: "2026-01-01T10:01:00".into(),
            },
            offset_minutes: 60,
            interval_minutes: 30,
            view: ViewType::FreeBusyMerged,
        };
        let start = instant(&request.window.start, 60).unwrap();
        let end = instant(&request.window.end, 60).unwrap();
        let unknown = busy_view(&request, start, end, None).unwrap();
        assert_eq!(unknown.merged, vec![BusyStatus::NoData; 3]);
        let intervals = [
            json!({"start":"2026-01-01T07:15:00Z","end":"2026-01-01T08:30:00Z","status":"busy"}),
            json!({"start":"2026-01-01T08:15:00Z","end":"2026-01-01T09:00:00Z","status":"tentative"}),
        ];
        let view = busy_view(&request, start, end, Some(&intervals)).unwrap();
        let xml = availability::encode_response(&request, &[view]).unwrap();
        assert!(xml.contains("<t:MergedFreeBusy>210</t:MergedFreeBusy>"));
        assert!(!xml.contains("07:15:00"));
    }

    #[test]
    fn subscription_lifetime_never_rounds_past_token_expiry() {
        use std::time::Duration;

        let now = "2026-01-01T00:00:00.750Z"
            .parse::<jiff::Timestamp>()
            .unwrap();
        let second = now.as_second();
        assert_eq!(subscription_lifetime(now, second), None);
        assert_eq!(
            subscription_lifetime(now, second + 1),
            Some(Duration::from_millis(250))
        );
        assert_eq!(
            subscription_lifetime(now, second + 1800),
            Some(Duration::from_millis(1_799_250))
        );
        assert_eq!(
            subscription_lifetime(now, second + 1801),
            Some(Duration::from_secs(1800))
        );
    }

    #[test]
    fn subscription_acknowledgements_are_operation_specific() {
        for (id, op) in [
            (Some("inbox-id"), ews_soap::Operation::Subscribe),
            (None, ews_soap::Operation::Unsubscribe),
        ] {
            let xml = subscription_response(id);
            assert!(ews_soap::validate_response(xml.as_bytes(), op).is_ok());
            assert_eq!(
                xml.contains("<m:SubscriptionId>inbox-id</m:SubscriptionId>"),
                id.is_some()
            );
        }
    }

    #[derive(Default)]
    struct PausedCheck {
        started: std::sync::atomic::AtomicBool,
        resume: tokio::sync::Notify,
    }

    enum LiveCheck {
        Accept,
        Pause(Arc<PausedCheck>),
        Unsubscribe(Arc<InboxLease>),
        SessionLost,
    }

    struct WatchProbe {
        account: Arc<Account>,
        check: LiveCheck,
    }

    impl InboxWatch for WatchProbe {
        async fn live(&self) -> Option<(&Account, &str)> {
            match &self.check {
                LiveCheck::Accept => {}
                LiveCheck::Pause(check) => {
                    if !check
                        .started
                        .swap(true, std::sync::atomic::Ordering::AcqRel)
                    {
                        check.resume.notified().await;
                    }
                }
                LiveCheck::Unsubscribe(lease) => lease.revoke().await,
                LiveCheck::SessionLost => return None,
            }
            Some((&self.account, "streaming"))
        }

        async fn refresh_inbox(&self, _: &InboxLease) -> Option<()> {
            panic!("a ready frame must be checked before any refresh")
        }
    }

    async fn watched_stream(
        ews: &mut Ews,
        principal: &MailboxPrincipal,
        account: &Arc<Account>,
        ids: &[&str],
        check: LiveCheck,
    ) -> Body {
        fn assert_send<T: Send>(value: T) -> T {
            value
        }
        let fields = ids
            .iter()
            .map(|id| format!("<t:SubscriptionId>{id}</t:SubscriptionId>"))
            .collect::<String>();
        let xml = soap(&format!(
            "<m:GetStreamingEvents><m:SubscriptionIds>{fields}</m:SubscriptionIds>\
             <m:ConnectionTimeout>1</m:ConnectionTimeout></m:GetStreamingEvents>",
        ));
        let request = Request::post("/EWS/Exchange.asmx")
            .header(header::CONTENT_TYPE, "text/xml")
            .body(
                Full::new(bytes::Bytes::from(xml))
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap();
        let ctx = RequestContext {
            identity: ClientIdentity {
                proto: "https",
                client_ip: std::net::Ipv4Addr::LOCALHOST.into(),
            },
        };
        let adapter = streaming::EwsStreamingNotifyAdapter { enabled: true };
        let mut reply = assert_send(adapter.handle(
            request,
            Some(principal),
            &ctx,
            "streaming",
            async |p, requested| {
                assert_eq!(p, principal);
                assert_eq!(requested, ids);
                let mut handles = Vec::new();
                for &id in requested {
                    handles.push(ews.open_subscription(id, account, "streaming").await?);
                }
                Ok(handles)
            },
        ))
        .await;
        assert_eq!(reply.status(), StatusCode::OK);
        let leases = ews.take_opened();
        assert_eq!(leases.len(), ids.len());
        assert!(ews.take_opened().is_empty());
        let delivery = reply
            .extensions_mut()
            .remove::<streaming::DeliveryCheck>()
            .unwrap();
        AccountHost::watch(
            WatchProbe {
                account: account.clone(),
                check,
            },
            reply.into_body(),
            leases,
            delivery,
        )
    }

    fn incoming(watermark: u64) -> Event<notify::Change<'static>> {
        Event {
            watermark,
            payload: notify::Change {
                item: notify::Item {
                    id: "private-item",
                    parent_folder_id: "inbox",
                },
                kind: notify::ChangeKind::NewMail,
                timestamp: "2026-01-02T03:04:05Z",
            },
        }
    }

    async fn next_xml(body: &mut Body) -> String {
        let frame = body.frame().await.unwrap().unwrap();
        std::str::from_utf8(frame.data_ref().unwrap())
            .unwrap()
            .to_owned()
    }

    async fn streaming_owner(case: &str) -> Option<(MailboxPrincipal, Arc<Account>, i64)> {
        use setjoin_conformance::{fixture, harness};

        // Mint a sealed owner through the normal request pool. The streaming
        // registry and the clock are local once the principal is available.
        let db = harness::Db::for_case(case)?;
        let tx = harness::request_tx(db.app_dsn(), 2).unwrap();
        let client = db.connect().await.unwrap();
        let mailbox = fixture::account(&client, "streaming").await.unwrap();
        let principal = tx
            .mint_capability_mailbox(
                ActorId::new(mailbox.user).unwrap(),
                MailboxId::new(mailbox.mailbox).unwrap(),
                "",
                "",
            )
            .await;
        fixture::remove(&client, &mailbox).await.unwrap();
        let principal = principal.unwrap();
        let account = Arc::new(Account {
            key: AuthorityKey {
                actor: principal.actor(),
                scope: ResourceScope::Mailbox(principal.mailbox()),
                generation: principal.generation(),
            },
            tenant: mailbox.domain,
            email: "streaming@example.org".into(),
            display_name: "Streaming".into(),
        });
        Some((principal, account, mailbox.inbox))
    }

    fn streaming_registry(principal: &MailboxPrincipal, account: &Account, inbox: i64) -> Ews {
        use tokio::time::{Duration, Instant};

        let mut registry = BTreeMap::new();
        for id in ["first", "second", "third"] {
            let lease = InboxLease {
                owner: account.key,
                tenant: account.tenant,
                family: "streaming".into(),
                inbox,
                expires: Instant::now() + Duration::from_secs(120),
                handle: Arc::new(streaming::Subscription::new(principal, id, 0, 120, 1).unwrap()),
                cursor: Mutex::new(InboxCursor {
                    revision: 0,
                    watermark: 0,
                }),
                revoked: false.into(),
            };
            registry.insert(id.into(), Arc::new(lease));
        }
        Ews {
            hierarchy_key: [0; 32],
            subscriptions: Arc::new(Mutex::new(registry)),
            opened: Mutex::default(),
        }
    }

    #[tokio::test]
    async fn streaming_live_check_fences_expired_and_replaced_connections_before_delivery() {
        use tokio::time::{advance, Duration};

        let Some((principal, account, inbox)) = streaming_owner("ews_streaming_deadline").await
        else {
            return;
        };
        tokio::time::pause();
        let ids = ["first"];
        for (release_at, replace_first) in [(59, false), (60, false), (60, true)] {
            let mut ews = streaming_registry(&principal, &account, inbox);
            let lease = ews.subscriptions.lock().await["first"].clone();
            let check = Arc::new(PausedCheck::default());
            let mut old = watched_stream(
                &mut ews,
                &principal,
                &account,
                &ids,
                LiveCheck::Pause(check.clone()),
            )
            .await;
            advance(Duration::from_secs(59)).await;
            lease.handle.enqueue(&principal, incoming(1)).await.unwrap();
            assert!(futures_util::poll!(old.frame()).is_pending());
            assert!(check.started.load(std::sync::atomic::Ordering::Acquire));
            // Queue the next event only after the first page has been drained.
            lease.handle.enqueue(&principal, incoming(2)).await.unwrap();
            if release_at == 59 {
                check.resume.notify_one();
                let page = next_xml(&mut old).await;
                assert!(page.contains("<t:PreviousWatermark>0</t:PreviousWatermark>"));
                assert!(page.contains("<t:Watermark>1</t:Watermark>"));
                let next = next_xml(&mut old).await;
                assert!(next.contains("<t:PreviousWatermark>1</t:PreviousWatermark>"));
                assert!(next.contains("<t:Watermark>2</t:Watermark>"));
                advance(Duration::from_secs(1)).await;
                let closed = next_xml(&mut old).await;
                assert!(closed.contains("<m:ConnectionStatus>Closed</m:ConnectionStatus>"));
                assert!(!closed.contains("<m:Notifications>"));
                assert!(old.frame().await.is_none());
                continue;
            }

            advance(Duration::from_secs(1)).await;
            assert!(lease.active());
            if !replace_first {
                check.resume.notify_one();
                assert!(old.frame().await.is_none());
            }
            let mut replacement =
                watched_stream(&mut ews, &principal, &account, &ids, LiveCheck::Accept).await;
            let replay = next_xml(&mut replacement).await;
            assert!(replay.contains("<t:PreviousWatermark>0</t:PreviousWatermark>"));
            assert!(replay.contains("<t:Watermark>1</t:Watermark>"));
            if replace_first {
                check.resume.notify_one();
                assert!(old.frame().await.is_none());
            }
            // Cancel the replacement before ACK. Neither the old callback nor
            // the cancelled replay may consume the first page.
            drop(replacement);
            let mut third =
                watched_stream(&mut ews, &principal, &account, &ids, LiveCheck::Accept).await;
            assert_eq!(next_xml(&mut third).await, replay);
            let next = next_xml(&mut third).await;
            assert!(next.contains("<t:PreviousWatermark>1</t:PreviousWatermark>"));
            assert!(next.contains("<t:Watermark>2</t:Watermark>"));
        }
    }

    #[tokio::test]
    async fn streaming_live_check_preserves_detached_missed_frames_and_replay() {
        let Some((principal, account, inbox)) = streaming_owner("ews_streaming_missed").await
        else {
            return;
        };
        tokio::time::pause();
        let mut ews = streaming_registry(&principal, &account, inbox);
        let ids = ["first", "second"];
        let lease = ews.subscriptions.lock().await["second"].clone();
        for watermark in [1, 2] {
            lease
                .handle
                .enqueue(&principal, incoming(watermark))
                .await
                .unwrap();
        }
        let check = Arc::new(PausedCheck::default());
        let mut old = watched_stream(
            &mut ews,
            &principal,
            &account,
            &ids,
            LiveCheck::Pause(check.clone()),
        )
        .await;
        assert!(futures_util::poll!(old.frame()).is_pending());
        assert!(check.started.load(std::sync::atomic::Ordering::Acquire));
        // Missed has already detached both connections. A reconnect can
        // replay it before the original host finishes its live check.
        let mut replacement =
            watched_stream(&mut ews, &principal, &account, &ids, LiveCheck::Accept).await;
        let missed = next_xml(&mut replacement).await;
        assert!(missed.contains("ErrorMissedNotificationEvents"));
        assert!(missed.contains("<m:ConnectionStatus>Closed</m:ConnectionStatus>"));
        assert!(!missed.contains("private-item"));
        check.resume.notify_one();
        assert_eq!(next_xml(&mut old).await, missed);
        assert!(old.frame().await.is_none());
        drop(replacement);
        let mut third =
            watched_stream(&mut ews, &principal, &account, &ids, LiveCheck::Accept).await;
        assert_eq!(next_xml(&mut third).await, missed);
        assert!(third.frame().await.is_none());
        lease.handle.enqueue(&principal, incoming(3)).await.unwrap();
        let mut fresh =
            watched_stream(&mut ews, &principal, &account, &ids, LiveCheck::Accept).await;
        let next = next_xml(&mut fresh).await;
        assert!(next.contains("<t:PreviousWatermark>2</t:PreviousWatermark>"));
        assert!(next.contains("<t:Watermark>3</t:Watermark>"));
    }

    #[tokio::test]
    async fn streaming_request_opens_and_rechecks_both_inbox_leases() {
        use tokio::time::Duration;

        let Some((principal, account, inbox)) =
            streaming_owner("ews_streaming_multiple_leases").await
        else {
            return;
        };
        tokio::time::pause();
        let mut ews = streaming_registry(&principal, &account, inbox);
        let (first, second, third) = {
            let registry = ews.subscriptions.lock().await;
            (
                registry["first"].clone(),
                registry["second"].clone(),
                registry["third"].clone(),
            )
        };
        let pair = ["first", "second"];
        assert!(matches!(
            ews.open_subscription("first", &account, "foreign").await,
            Err(streaming::LookupError::NotFound)
        ));
        let mut body =
            watched_stream(&mut ews, &principal, &account, &pair, LiveCheck::Accept).await;
        tokio::time::advance(Duration::from_secs(notify::HEARTBEAT_SECS)).await;
        let frames = next_xml(&mut body).await + &next_xml(&mut body).await;
        for id in pair {
            assert!(frames.contains(&format!("<t:SubscriptionId>{id}</t:SubscriptionId>")));
        }
        drop(body);

        // An invalid tail or a late reader must not move the journal cursor.
        let original = *first.cursor.lock().await;
        let mut invalid = incoming(2);
        invalid.payload.timestamp = "invalid";
        assert!(first
            .publish(&principal, original, 2, &[incoming(1), invalid])
            .await
            .is_none());
        assert_eq!(*first.cursor.lock().await, original);
        first
            .publish(&principal, original, 1, &[incoming(1)])
            .await
            .unwrap();
        first
            .publish(&principal, original, 3, &[incoming(3)])
            .await
            .unwrap();
        let committed = *first.cursor.lock().await;
        assert_eq!(
            committed,
            InboxCursor {
                revision: 1,
                watermark: 1
            }
        );

        // Cancel after the adapter drained a page but before the live
        // account check completes. Both connections must be reusable.
        let check = Arc::new(PausedCheck::default());
        let mut body = watched_stream(
            &mut ews,
            &principal,
            &account,
            &pair,
            LiveCheck::Pause(check.clone()),
        )
        .await;
        assert!(futures_util::poll!(body.frame()).is_pending());
        assert!(check.started.load(std::sync::atomic::Ordering::Acquire));
        drop(body);
        first
            .publish(&principal, committed, 2, &[incoming(2)])
            .await
            .unwrap();

        // Lose a sibling during revalidation of that already-ready replay.
        let mut body = watched_stream(
            &mut ews,
            &principal,
            &account,
            &pair,
            LiveCheck::Unsubscribe(second.clone()),
        )
        .await;
        assert!(body.frame().await.is_none());
        assert!(first.active() && !second.active());
        assert!(matches!(
            ews.open_subscription("second", &account, "streaming").await,
            Err(streaming::LookupError::NotFound)
        ));
        let mut body = watched_stream(
            &mut ews,
            &principal,
            &account,
            &["first"],
            LiveCheck::Accept,
        )
        .await;
        let replay = next_xml(&mut body).await;
        assert!(replay.contains("<t:PreviousWatermark>0</t:PreviousWatermark>"));
        assert!(replay.contains("<t:Watermark>1</t:Watermark>"));
        let next = next_xml(&mut body).await;
        assert!(next.contains("<t:PreviousWatermark>1</t:PreviousWatermark>"));
        assert!(next.contains("<t:Watermark>2</t:Watermark>"));
        drop(body);

        let mut body = watched_stream(
            &mut ews,
            &principal,
            &account,
            &["first", "third"],
            LiveCheck::SessionLost,
        )
        .await;
        assert!(body.frame().await.is_none());
        assert!(!first.active() && !third.active());
        for id in ["first", "third"] {
            assert!(matches!(
                ews.open_subscription(id, &account, "streaming").await,
                Err(streaming::LookupError::NotFound)
            ));
        }
    }

    #[test]
    fn draft_payload_keeps_recipients_separate_and_refuses_foreign_sender() {
        let owner = "alice@example.org";
        let mut message = create::Message {
            subject: Some("Draft".into()),
            body: Some(create::Body::Text("Hello".into())),
            from: None,
            to: vec![],
            cc: vec![],
            bcc: vec![create::Mailbox {
                name: None,
                email_address: "bob@example.org".into(),
            }],
            headers: vec![],
            attachments: vec![],
        };
        let payload = draft_payload(&message, owner).unwrap();
        assert_eq!(payload["from"][0]["email"], owner);
        assert_eq!(payload["bodyValues"]["text"]["value"], "Hello");
        assert_eq!(payload["bcc"][0]["email"], "bob@example.org");
        assert_eq!(payload["to"], json!([]));
        assert!(payload.get("mailboxIds").is_none());
        message.from = message.bcc.pop();
        assert_eq!(
            draft_payload(&message, owner),
            Err(DispatchError::Forbidden)
        );
        message.from = None;
        message.headers.push(("X-Example".into(), "value".into()));
        assert_eq!(
            draft_payload(&message, owner),
            Err(DispatchError::Unavailable)
        );
    }

    #[test]
    fn move_targets_are_explicit_and_versioned_folder_hints_are_not_ignored() {
        let target = items::FolderId::Distinguished("deleteditems".into());
        assert_eq!(move_target(&target), Some((None, Some("Trash"))));
        let target = items::FolderId::Folder(items::ItemId {
            id: "17".into(),
            change_key: Some("stale".into()),
        });
        assert!(move_target(&target).is_none());
        assert!(move_target(&items::FolderId::Distinguished("unknown".into())).is_none());
        for invalid in ["0", "-1", " 12", "0012", "1.0", "1/2"] {
            assert!(positive_id(invalid).is_none());
        }
    }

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
        let flags = ProtocolSurfaceFlags {
            autodiscover: true,
            ..ProtocolSurfaceFlags::default()
        };
        for invalid in ["", "mail..test", "https://mail.example.org"] {
            assert!(
                ProductionExchangeBackend::new(&runtime, Some((invalid.into(), flags))).is_err()
            );
        }
        let backend =
            ProductionExchangeBackend::new(&runtime, Some(("mail.example.org".into(), flags)))
                .unwrap();
        let discovery = backend.discovery.unwrap();
        assert_eq!(discovery.server, "mail.example.org");
        assert!(!discovery.published.ews);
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
    async fn missing_gate_is_unavailable_and_admission_failures_challenge_only_bearer() {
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
            if gate.is_none() {
                assert_eq!(reply.status(), StatusCode::SERVICE_UNAVAILABLE);
                assert!(!reply.headers().contains_key(header::WWW_AUTHENTICATE));
            } else {
                assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
                assert_eq!(
                    reply.headers()[header::WWW_AUTHENTICATE],
                    "Bearer realm=\"mailserver\""
                );
            }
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
            matches_account(&request, Endpoint::Eas, "Alice@example.org", None)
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
                None,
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

    #[tokio::test]
    async fn bounded_body_enforces_empty_drop_flood_trailer_oversize_err_and_deadline() {
        use std::sync::atomic::{AtomicU8, Ordering};
        use std::time::Duration;

        let make = |body: Body, deadline: Duration| {
            let err = Arc::new(AtomicU8::new(0));
            let wrapped = BoundedBody {
                inner: body,
                bytes_seen: 0,
                frames_seen: 0,
                sleep: Box::pin(tokio::time::sleep(deadline)),
                err_kind: err.clone(),
            };
            (wrapped, err)
        };

        // Empty data frame dropped, real frame passes.
        let empty_then_data = futures_util::stream::iter([
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(hyper::body::Frame::data(
                bytes::Bytes::new(),
            )),
            Ok(hyper::body::Frame::data(bytes::Bytes::from_static(b"ok"))),
        ]);
        let (b, err) = make(
            http_body_util::BodyExt::boxed(http_body_util::StreamBody::new(empty_then_data)),
            Duration::from_secs(5),
        );
        assert_eq!(b.collect().await.unwrap().to_bytes().as_ref(), b"ok");
        assert_eq!(err.load(Ordering::SeqCst), 0);

        // Oversize body -> err_kind 1.
        let big = bytes::Bytes::from(vec![
            b'a';
            crate::exchange_mapi_session::MAX_ISOLATED_WIRE_BYTES
                + 1
        ]);
        let (b, err) = make(
            http_body_util::BodyExt::boxed(http_body_util::Full::new(big).map_err(|n| match n {})),
            Duration::from_secs(5),
        );
        assert!(b.collect().await.is_err());
        assert_eq!(err.load(Ordering::SeqCst), 1);

        // Frame flood -> err_kind 2.
        let flood = futures_util::stream::iter(
            (0..=crate::exchange_mapi_session::MAX_ISOLATED_FRAMES).map(|_| {
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(hyper::body::Frame::data(
                    bytes::Bytes::from_static(b"x"),
                ))
            }),
        );
        let (b, err) = make(
            http_body_util::BodyExt::boxed(http_body_util::StreamBody::new(flood)),
            Duration::from_secs(5),
        );
        assert!(b.collect().await.is_err());
        assert_eq!(err.load(Ordering::SeqCst), 2);

        // Trailer frame -> err_kind 3.
        let trailer =
            futures_util::stream::iter([Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                hyper::body::Frame::trailers(header::HeaderMap::new()),
            )]);
        let (b, err) = make(
            http_body_util::BodyExt::boxed(http_body_util::StreamBody::new(trailer)),
            Duration::from_secs(5),
        );
        assert!(b.collect().await.is_err());
        assert_eq!(err.load(Ordering::SeqCst), 3);

        // Inner stream error -> err_kind 5.
        let fail_stream = futures_util::stream::iter([Err::<
            hyper::body::Frame<bytes::Bytes>,
            Box<dyn std::error::Error + Send + Sync>,
        >("boom".into())]);
        let (b, err) = make(
            http_body_util::BodyExt::boxed(http_body_util::StreamBody::new(fail_stream)),
            Duration::from_secs(5),
        );
        assert!(b.collect().await.is_err());
        assert_eq!(err.load(Ordering::SeqCst), 5);

        // Deadline exceeded -> err_kind 4.
        let (b, err) = make(
            http_body_util::BodyExt::boxed(http_body_util::StreamBody::new(
                futures_util::stream::pending::<
                    Result<
                        hyper::body::Frame<bytes::Bytes>,
                        Box<dyn std::error::Error + Send + Sync>,
                    >,
                >(),
            )),
            Duration::from_millis(10),
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(b.collect().await.is_err());
        assert_eq!(err.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn nspi_parsers_and_runtime_require_valid_input_and_tokio() {
        assert_eq!(parse_nspi_bind(0, &[0; 9]), Err(StatusCode::BAD_REQUEST));
        assert_eq!(parse_nspi_bind(1, &[0xff]), Err(StatusCode::BAD_REQUEST));
        assert_eq!(
            parse_nspi_bind(1, &[1, 0, 0, 0, 0, 0, 0, 0, 0]),
            Err(StatusCode::FORBIDDEN)
        );
        assert_eq!(parse_nspi_bind(1, &[0; 9]), Ok(()));
        assert_eq!(
            parse_nspi_bound(0, mapi_nspi::RequestType::Unbind, &[0; 8]).err(),
            Some(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            parse_nspi_bound(1, mapi_nspi::RequestType::Unbind, &[0xff]).err(),
            Some(StatusCode::BAD_REQUEST)
        );
        assert!(matches!(
            parse_nspi_bound(1, mapi_nspi::RequestType::Unbind, &[0; 8]),
            Ok(mapi_nspi::Request::Unbind { reserved: 0 })
        ));
    }

    #[tokio::test]
    async fn strict_body_readers_reject_bad_framing_and_oversize() {
        let mk = |bytes: &'static [u8]| {
            http_body_util::BodyExt::boxed(
                http_body_util::Full::new(bytes::Bytes::from_static(bytes)).map_err(|n| match n {}),
            )
        };
        let mut ok_nspi = Request::post("/mapi/nspi/")
            .header(header::CONTENT_LENGTH, "3")
            .body(mk(b"abc"))
            .unwrap();
        assert_eq!(
            read_strict_nspi_body(&mut ok_nspi, 16).await,
            Ok(b"abc".to_vec())
        );
        let mut te_chunked = Request::post("/mapi/nspi/")
            .version(hyper::Version::HTTP_11)
            .header(header::TRANSFER_ENCODING, "chunked")
            .body(mk(b"ab"))
            .unwrap();
        assert_eq!(
            read_strict_nspi_body(&mut te_chunked, 16).await,
            Ok(b"ab".to_vec())
        );
        let mut ce = Request::post("/mapi/nspi/")
            .header(header::CONTENT_ENCODING, "gzip")
            .body(mk(b""))
            .unwrap();
        assert_eq!(
            read_strict_nspi_body(&mut ce, 16).await,
            Err(StatusCode::BAD_REQUEST)
        );
        let mut bad_te = Request::post("/mapi/nspi/")
            .header(header::TRANSFER_ENCODING, "gzip")
            .body(mk(b""))
            .unwrap();
        assert_eq!(
            read_strict_nspi_body(&mut bad_te, 16).await,
            Err(StatusCode::BAD_REQUEST)
        );
        let mut conflict = Request::post("/mapi/nspi/")
            .version(hyper::Version::HTTP_11)
            .header(header::TRANSFER_ENCODING, "chunked")
            .header(header::CONTENT_LENGTH, "0")
            .body(mk(b""))
            .unwrap();
        assert_eq!(
            read_strict_nspi_body(&mut conflict, 16).await,
            Err(StatusCode::BAD_REQUEST)
        );
        let mut big_cl = Request::post("/mapi/nspi/")
            .header(header::CONTENT_LENGTH, "99")
            .body(mk(b""))
            .unwrap();
        assert_eq!(
            read_strict_nspi_body(&mut big_cl, 16).await,
            Err(StatusCode::PAYLOAD_TOO_LARGE)
        );
        let mut bad_cl = Request::post("/mapi/nspi/")
            .header(header::CONTENT_LENGTH, "xyz")
            .body(mk(b""))
            .unwrap();
        assert_eq!(
            read_strict_nspi_body(&mut bad_cl, 16).await,
            Err(StatusCode::BAD_REQUEST)
        );
        let mut mismatch = Request::post("/mapi/nspi/")
            .header(header::CONTENT_LENGTH, "5")
            .body(mk(b"ab"))
            .unwrap();
        assert_eq!(
            read_strict_nspi_body(&mut mismatch, 16).await,
            Err(StatusCode::BAD_REQUEST)
        );
        let mut over = Request::post("/mapi/nspi/").body(mk(b"abcdef")).unwrap();
        assert_eq!(
            read_strict_nspi_body(&mut over, 3).await,
            Err(StatusCode::PAYLOAD_TOO_LARGE)
        );
        let mut ok_ping = Request::post("/mapi/nspi/")
            .header(header::CONTENT_LENGTH, "0")
            .body(mk(b""))
            .unwrap();
        assert_eq!(read_strict_empty_ping_body(&mut ok_ping).await, Ok(()));
        let mut ping_te = Request::post("/mapi/nspi/")
            .header(header::TRANSFER_ENCODING, "chunked")
            .body(mk(b""))
            .unwrap();
        assert_eq!(
            read_strict_empty_ping_body(&mut ping_te).await,
            Err(StatusCode::BAD_REQUEST)
        );
        let mut ping_nz = Request::post("/mapi/nspi/")
            .header(header::CONTENT_LENGTH, "1")
            .body(mk(b""))
            .unwrap();
        assert_eq!(
            read_strict_empty_ping_body(&mut ping_nz).await,
            Err(StatusCode::BAD_REQUEST)
        );
        let mut ping_body = Request::post("/mapi/nspi/").body(mk(b"x")).unwrap();
        assert_eq!(
            read_strict_empty_ping_body(&mut ping_body).await,
            Err(StatusCode::BAD_REQUEST)
        );
        let mut dup_cl = Request::post("/mapi/nspi/")
            .header(header::CONTENT_LENGTH, "1")
            .body(mk(b"a"))
            .unwrap();
        dup_cl.headers_mut().append(
            header::CONTENT_LENGTH,
            header::HeaderValue::from_static("1"),
        );
        assert_eq!(
            read_strict_nspi_body(&mut dup_cl, 16).await,
            Err(StatusCode::BAD_REQUEST)
        );
        let mut h2_chunked = Request::post("/mapi/nspi/")
            .version(hyper::Version::HTTP_2)
            .header(header::TRANSFER_ENCODING, "chunked")
            .body(mk(b"a"))
            .unwrap();
        assert_eq!(
            read_strict_nspi_body(&mut h2_chunked, 16).await,
            Err(StatusCode::BAD_REQUEST)
        );
        let mut tr_nspi = Request::post("/mapi/nspi/")
            .body(http_body_util::BodyExt::boxed(
                http_body_util::StreamBody::new(futures_util::stream::iter([Ok::<
                    _,
                    Box<dyn std::error::Error + Send + Sync>,
                >(
                    hyper::body::Frame::trailers(header::HeaderMap::new()),
                )])),
            ))
            .unwrap();
        assert_eq!(
            read_strict_nspi_body(&mut tr_nspi, 16).await,
            Err(StatusCode::BAD_REQUEST)
        );
        let mut ping_dup_cl = Request::post("/mapi/nspi/")
            .header(header::CONTENT_LENGTH, "0")
            .body(mk(b""))
            .unwrap();
        ping_dup_cl.headers_mut().append(
            header::CONTENT_LENGTH,
            header::HeaderValue::from_static("0"),
        );
        assert_eq!(
            read_strict_empty_ping_body(&mut ping_dup_cl).await,
            Err(StatusCode::BAD_REQUEST)
        );
        let mut ping_bad_cl = Request::post("/mapi/nspi/")
            .header(header::CONTENT_LENGTH, "abc")
            .body(mk(b""))
            .unwrap();
        assert_eq!(
            read_strict_empty_ping_body(&mut ping_bad_cl).await,
            Err(StatusCode::BAD_REQUEST)
        );
        let mut ping_tr = Request::post("/mapi/nspi/")
            .body(http_body_util::BodyExt::boxed(
                http_body_util::StreamBody::new(futures_util::stream::iter([Ok::<
                    _,
                    Box<dyn std::error::Error + Send + Sync>,
                >(
                    hyper::body::Frame::trailers(header::HeaderMap::new()),
                )])),
            ))
            .unwrap();
        assert_eq!(
            read_strict_empty_ping_body(&mut ping_tr).await,
            Err(StatusCode::BAD_REQUEST)
        );
        let mut err_nspi = Request::post("/mapi/nspi/")
            .body(http_body_util::BodyExt::boxed(
                http_body_util::StreamBody::new(futures_util::stream::iter([Err::<
                    hyper::body::Frame<bytes::Bytes>,
                    Box<dyn std::error::Error + Send + Sync>,
                >(
                    "io".into()
                )])),
            ))
            .unwrap();
        assert_eq!(
            read_strict_nspi_body(&mut err_nspi, 16).await,
            Err(StatusCode::BAD_REQUEST)
        );
        let mut err_ping = Request::post("/mapi/nspi/")
            .body(http_body_util::BodyExt::boxed(
                http_body_util::StreamBody::new(futures_util::stream::iter([Err::<
                    hyper::body::Frame<bytes::Bytes>,
                    Box<dyn std::error::Error + Send + Sync>,
                >(
                    "io".into()
                )])),
            ))
            .unwrap();
        assert_eq!(
            read_strict_empty_ping_body(&mut err_ping).await,
            Err(StatusCode::BAD_REQUEST)
        );
    }
}
