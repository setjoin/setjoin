//! Thin JMAP bindings. The host supplies credentials, storage and front-door admission.
mod admission;
#[cfg(test)]
mod gate_tests;
mod imip;
pub use imip::spawn as spawn_invitation;
pub mod push;
mod storage;
mod sync_store;
mod worker;

pub use setjoin_jmap::http::{
    batch, blob, changes, csrf, envelope, family, get, hub, jwks, limit, list, mailbox_set,
    messages_zip, other, query, random, reply, seen, set, submission, token, transfer, ws_request,
    PRECHECK_TIMEOUT,
};
pub use setjoin_jmap::sync_hub;
pub use sync_store::sync_store;

use self::token::KeySource;
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Request, Response};
use setjoin_jmap::http as domain;
use setjoin_jmap::ports::{JmapScope, JmapSearchPort};
use setjoin_pg::{AppPool, WorkerPool};
use std::sync::Arc;
use storage::GatewayJmapObjectStore;
use worker::worker;

pub struct JmapServices {
    pub worker: WorkerPool,
    pub store: Option<Arc<crate::recovery_worker::S3Store>>,
    pub continuity_boot: Option<String>,
    /// Continuity/get|present signer, loaded together with `continuity_boot` (#377).
    pub continuity_signer: Option<Arc<family::ContinuitySigner>>,
    pub attachment_signer: Option<Arc<transfer::Signer>>,
    pub grace: i32,
    pub quota: i64,
    pub hostname: String,
    pub max_upload: i64,
    pub decrypt_limiter: Option<Arc<limit::Limiter>>,
    pub encrypt_algorithm: setjoin_smtp::smime::EncryptAlgorithm,
    pub search_facade: Option<Arc<crate::search_facade::GatewaySearchFacade>>,
}
impl JmapServices {
    pub fn new(worker: WorkerPool, hostname: String, max_upload: i64) -> Self {
        Self {
            worker,
            hostname,
            max_upload,
            store: None,
            continuity_boot: None,
            continuity_signer: None,
            attachment_signer: None,
            grace: 1440,
            quota: 0,
            decrypt_limiter: Some(Arc::new(limit::Limiter::new(120, 60))),
            encrypt_algorithm: setjoin_smtp::smime::EncryptAlgorithm::from_env(),
            search_facade: None,
        }
    }
    pub fn with_search_facade(
        mut self,
        facade: Arc<crate::search_facade::GatewaySearchFacade>,
    ) -> Self {
        self.search_facade = Some(facade);
        self
    }
    pub fn from_env(worker: WorkerPool) -> Self {
        let mut services = Self::new(
            worker,
            std::env::var("HOSTNAME").unwrap_or_else(|_| "localhost".into()),
            std::env::var("MAX_UPLOAD_SIZE")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(52428800),
        );
        services.attachment_signer = {
            let (secret, _) = crate::f16::attachment_secrets_from_env();
            let master = zeroize::Zeroizing::new(secret);
            if master.is_empty() {
                None
            } else {
                transfer::Signer::from_master(&master).ok().map(Arc::new)
            }
        };
        match domain::recovery::continuity_from_env() {
            Some((boot, signer)) => {
                services.continuity_boot = Some(boot);
                services.continuity_signer = Some(Arc::new(signer));
            }
            None => {
                eprintln!(
                    "setjoin-gateway: continuity signing key unavailable; Continuity/* disabled"
                );
                crate::metrics::CONTINUITY_SIGNER_MISSING
                    .store(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        services.store = crate::recovery_worker::S3Store::from_env()
            .ok()
            .map(Arc::new);
        services.grace = std::env::var("BLOB_RECLAIM_GRACE_MINUTES")
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|v| *v > 0)
            .unwrap_or(1440);
        services.quota = std::env::var("BLOB_USER_QUOTA_BYTES")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        services
    }
}

pub struct JmapCommands<K: KeySource = jwks::Jwks> {
    pub services: Option<Arc<JmapServices>>,
    pub exec: AppPool,
    /// Cross-mailbox submission fan-out uses DB_WORKER_DSN (fallback DB_DSN).
    pub worker: Option<WorkerPool>,
    pub keys: K,
    /// Go's `JWT_ISSUER` (default `mailserver`).
    pub issuer: String,
    /// Optional process-local worker mirror; absence retains per-request DB admission.
    pub denylist: Option<Arc<setjoin_authz::session_denylist::SessionDenylist>>,
    pub tx_factory: setjoin_authz::principals::TxFactory,
}

struct Search(Arc<crate::search_facade::GatewaySearchFacade>);
impl JmapSearchPort for Search {
    fn try_mail_query<'a>(
        &'a self,
        scope: &'a JmapScope,
        filter: Option<&'a str>,
        sort: Option<&'a str>,
        position: i32,
        limit: i32,
    ) -> setjoin_jmap::ports::BoxFuture<'a, Option<String>> {
        Box::pin(async move {
            let auth = setjoin_pg::MailboxAuthContext::from_authenticated_session(
                scope.actor(),
                scope.mailbox_optional()?,
                scope.authority().generation,
            );
            self.0
                .try_mail_query(&auth, filter, sort, position, limit)
                .await
        })
    }
}

fn domain_commands<K: KeySource + 'static>(
    commands: Arc<JmapCommands<K>>,
) -> Arc<domain::JmapCommands> {
    let services = commands.services.as_ref().map(|s| {
        Arc::new(domain::JmapServices {
            worker: worker(s.worker.clone()),
            store: s
                .store
                .clone()
                .map(|store| Arc::new(GatewayJmapObjectStore(store)) as _),
            continuity_boot: s.continuity_boot.clone(),
            continuity_signer: s.continuity_signer.clone(),
            attachment_signer: s.attachment_signer.clone(),
            grace: s.grace,
            quota: s.quota,
            hostname: s.hostname.clone(),
            max_upload: s.max_upload,
            decrypt_limiter: s.decrypt_limiter.clone(),
            encrypt_algorithm: s.encrypt_algorithm,
            search_facade: s.search_facade.clone().map(|v| Arc::new(Search(v)) as _),
        })
    });
    Arc::new(domain::JmapCommands {
        calendar: Arc::new(imip::Calendar(
            commands.services.as_ref().and_then(|s| s.store.clone()),
        )),
        services,
        worker: commands.worker.clone().map(worker),
        sync_store: sync_store(commands.worker.clone()),
        issuer: commands.issuer.clone(),
        denylist: commands.denylist.clone(),
        tx_factory: commands.tx_factory.clone(),
        admission: commands,
    })
}

fn context(ctx: RequestContext) -> setjoin_jmap::RequestContext {
    setjoin_jmap::RequestContext {
        identity: ctx.identity,
    }
}

pub struct JmapRoute(domain::JmapRoute);

impl JmapRoute {
    pub fn new<K: KeySource + 'static>(commands: Arc<JmapCommands<K>>) -> Self {
        Self(domain::JmapRoute(domain_commands(commands)))
    }
}

impl Intercept for JmapRoute {
    fn requires_session(&self, _: &Request<Body>) -> bool {
        true
    }
    fn matches(&self, req: &Request<Body>) -> bool {
        self.0.matches(req)
    }
    fn handle(&self, req: Request<Body>, ctx: RequestContext) -> BoxFuture<Response<Body>> {
        self.0.handle(req, context(ctx))
    }
}

pub mod presence {
    use super::*;

    pub struct PresenceRoute(domain::presence::PresenceRoute);
    impl PresenceRoute {
        pub fn new<K: KeySource + 'static>(
            commands: Arc<JmapCommands<K>>,
            registry: setjoin_jmap::connections::ConnectionRegistry,
        ) -> Self {
            Self(domain::presence::PresenceRoute {
                commands: domain_commands(commands),
                registry,
            })
        }
    }
    impl Intercept for PresenceRoute {
        fn matches(&self, req: &Request<Body>) -> bool {
            self.0.matches(req)
        }
        fn handle(&self, req: Request<Body>, ctx: RequestContext) -> BoxFuture<Response<Body>> {
            self.0.handle(req, context(ctx))
        }
    }
}

pub mod sse {
    use super::*;
    pub use domain::sse::*;
    impl Intercept for EventSourceRoute {
        fn owns_policy_gate(&self, _: &Request<Body>) -> bool {
            true
        }
        fn matches(&self, req: &Request<Body>) -> bool {
            self.matches(req)
        }
        fn shutdown(&self) {
            self.shutdown()
        }
        fn handle(&self, req: Request<Body>, ctx: RequestContext) -> BoxFuture<Response<Body>> {
            self.serve(req, context(ctx))
        }
    }
}
