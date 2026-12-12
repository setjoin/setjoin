//! Thin gateway adapter for F08 `terms-domains` (#684) over `setjoin_platform::http::terms`.
use crate::platform::admit_platform_admin;
use crate::recovery_worker::ObjectStore as _;
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Request, Response};
use setjoin_authz::token::KeySource;
use setjoin_pg::{AppPool, WorkerPool};
use setjoin_platform::http::terms::{
    action, gate, handle_authorized, setup_status_response, Action, PlatformTermsLogoStore,
};
use setjoin_platform::http::{BoxFuture as DomainFuture, RequestContext as DomainCtx};
use std::sync::Arc;

struct GatewayLogoStore(Arc<crate::recovery_worker::S3Store>);

impl PlatformTermsLogoStore for GatewayLogoStore {
    fn put_logo<'a>(
        &'a self,
        bytes: &'a [u8],
        content_type: &'a str,
    ) -> DomainFuture<'a, Result<(), String>> {
        Box::pin(async move { self.0.put("branding/logo", bytes, content_type).await })
    }
}

async fn user_count(worker: Option<&WorkerPool>, exec: &AppPool) -> Option<i64> {
    let rows = match worker {
        Some(wp) => {
            wp.run_read_only_pipelined(None, None, "SELECT COUNT(*) FROM users", &[])
                .await
        }
        None => {
            exec.run_public_read_pipelined("SELECT COUNT(*) FROM users", &[])
                .await
        }
    };
    rows.ok()
        .and_then(|rows| rows.first().and_then(|row| row.try_get::<_, i64>(0).ok()))
}

pub struct PlatformTermsRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    /// The cross-tenant credential for the organization-wide counters (`DB_WORKER_DSN`);
    /// the request pool serves when none is installed.
    pub worker: Option<WorkerPool>,
    pub local_domain: String,
    pub resolver: setjoin_platform::dns::Resolver,
    /// Object storage for the brand logo.
    pub store: Option<Arc<crate::recovery_worker::S3Store>>,
    pub keys: Arc<K>,
    pub issuer: String,
    tx_factory: setjoin_authz::principals::TxFactory,
}

impl<K: KeySource + 'static> PlatformTermsRoute<K> {
    pub fn new(exec: AppPool, keys: Arc<K>, issuer: String) -> Self {
        let tx_factory = setjoin_authz::principals::TxFactory::new(exec.clone());
        Self {
            exec,
            worker: None,
            resolver: setjoin_platform::dns::Resolver::System,
            store: None,
            local_domain: std::env::var("FEDERATION_LOCAL_DOMAIN")
                .unwrap_or_default()
                .trim()
                .to_lowercase(),
            keys,
            issuer,
            tx_factory,
        }
    }
    pub fn with_tx_factory(mut self, tx_factory: setjoin_authz::principals::TxFactory) -> Self {
        self.tx_factory = tx_factory;
        self
    }
    /// A fixed name server for DNS verification (tests); production reads `resolv.conf`.
    pub fn with_resolver(mut self, resolver: setjoin_platform::dns::Resolver) -> Self {
        self.resolver = resolver;
        self
    }
    pub fn with_store(mut self, store: Arc<crate::recovery_worker::S3Store>) -> Self {
        self.store = Some(store);
        self
    }
    pub fn with_worker(mut self, worker: WorkerPool) -> Self {
        self.tx_factory = crate::routes::with_admin_worker(&self.tx_factory, &worker);
        self.worker = Some(worker);
        self
    }
}

impl<K: KeySource + 'static> Intercept for PlatformTermsRoute<K> {
    fn requires_session(&self, r: &Request<Body>) -> bool {
        action(r.method(), r.uri().path()) != Some(Action::SetupStatus)
    }
    fn matches(&self, r: &Request<Body>) -> bool {
        action(r.method(), r.uri().path()).is_some()
    }
    fn admits_member(&self, headers: hyper::HeaderMap, scheme: &'static str) -> BoxFuture<bool> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        Box::pin(async move {
            setjoin_authz::authorize_request(&exec, &keys, &issuer, &headers, scheme)
                .await
                .is_some()
        })
    }
    fn handle(&self, r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let (exec, keys, issuer) = (self.exec.clone(), self.keys.clone(), self.issuer.clone());
        let worker = self.worker.clone();
        let local_domain = self.local_domain.clone();
        let resolver = self.resolver.clone();
        let store = self.store.clone();
        let factory = self.tx_factory.clone();
        Box::pin(async move {
            let Some(what) = action(r.method(), r.uri().path()) else {
                return crate::catchall::not_found(&r, &c);
            };
            let ctx = DomainCtx {
                scheme: c.identity.proto,
                client_ip: c.identity.client_ip,
            };
            if what == Action::SetupStatus {
                let first = user_count(worker.as_ref(), &exec).await;
                if first != Some(0) {
                    return crate::catchall::not_found(&r, &c);
                }
                let second = user_count(worker.as_ref(), &exec).await;
                return setup_status_response(first, second, r.headers(), &ctx)
                    .unwrap_or_else(|| crate::catchall::not_found(&r, &c));
            }
            let required = gate(what);
            let (r, adm) =
                match admit_platform_admin(&exec, (&keys, &issuer), &factory, r, &c, required, 500)
                    .await
                {
                    Ok(pair) => pair,
                    Err(resp) => return *resp,
                };
            let logo = store.map(GatewayLogoStore);
            handle_authorized(
                what,
                r,
                ctx,
                &factory,
                &adm.user,
                &adm.admin,
                adm.domain_scope,
                &local_domain,
                &resolver,
                logo.as_ref().map(|s| s as &dyn PlatformTermsLogoStore),
                adm.operation,
                &adm.id,
            )
            .await
        })
    }
}

#[cfg(test)]
mod setup_status_tests {
    use super::*;
    use hyper::Method;
    use setjoin_edge_contract::routes::Target;

    #[test]
    fn both_spellings_are_native_and_public() {
        let table = crate::RouteTable::default();
        for path in ["/setup/status", "/api/setup/status", "/s%65tup/status"] {
            for method in [Method::GET, Method::HEAD] {
                let route = table.match_edge(&method, path).expect("route");
                assert_eq!(
                    (route.path, route.target),
                    ("/setup/status", Target::LocalRust),
                    "{method} {path}"
                );
                assert_eq!(
                    action(&method, path),
                    Some(Action::SetupStatus),
                    "{method} {path}"
                );
            }
        }
        for path in [
            "/a%70i/setup/status",
            "/setup/status/",
            "/setup",
            "/api/api/setup/status",
        ] {
            assert_eq!(action(&Method::GET, path), None, "{path}");
        }
        assert_eq!(action(&Method::POST, "/setup/status"), None);
        assert_eq!(action(&Method::POST, "/api/setup/status"), None);
    }
}
