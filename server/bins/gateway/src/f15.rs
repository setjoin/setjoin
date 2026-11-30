//! One Office family registration shared by the executable and HTTP oracle.
use crate::{
    office::{OfficeAdminRoute, OfficeRoute},
    recovery_worker::S3Store,
    Body, BoxFuture, Intercept, RequestContext,
};
use hyper::{Request, Response};
use setjoin_authz::token::KeySource;
use setjoin_pg::ScopedExecutor;
use std::sync::Arc;
pub struct F15Config<K: KeySource> {
    pub exec: ScopedExecutor,
    pub worker: ScopedExecutor,
    pub keys: Arc<K>,
    pub issuer: String,
    pub store: Option<Arc<S3Store>>,
    pub tx_factory: setjoin_authz::principals::TxFactory,
}
impl<K: KeySource> F15Config<K> {
    pub fn from_env(
        exec: ScopedExecutor,
        worker: ScopedExecutor,
        keys: Arc<K>,
        issuer: String,
    ) -> Result<Self, String> {
        let configured = ["S3_ENDPOINT", "MINIO_ENDPOINT"]
            .iter()
            .any(|key| std::env::var(key).ok().is_some_and(|v| !v.is_empty()));
        let store = if configured {
            Some(Arc::new(S3Store::from_env()?))
        } else {
            None
        };
        let app_pool = exec
            .try_app_pool()
            .ok_or_else(|| "F15Config requires AppPool".to_owned())?;
        let groups = Arc::new(setjoin_authz::groups::GroupResolver::new(app_pool.clone()));
        let tx_factory = match worker.try_worker_pool().or_else(|| exec.try_worker_pool()) {
            Some(wp) => setjoin_authz::principals::TxFactory::with_admin_pool(
                app_pool,
                wp.admin_pool(),
                groups,
            ),
            None => setjoin_authz::principals::TxFactory::with_group_resolver(app_pool, groups),
        };
        Ok(Self {
            exec,
            worker,
            keys,
            issuer,
            store,
            tx_factory,
        })
    }
    pub fn with_tx_factory(
        mut self,
        tx_factory: setjoin_authz::principals::TxFactory,
    ) -> Self {
        self.tx_factory = tx_factory;
        self
    }
}
pub struct F15Route<K: KeySource + 'static> {
    wopi: OfficeRoute,
    admin: OfficeAdminRoute<K>,
}
impl<K: KeySource + 'static> F15Route<K> {
    pub fn new(c: F15Config<K>) -> Self {
        Self {
            wopi: OfficeRoute::new(c.exec.clone(), c.store).with_tx_factory(c.tx_factory.clone()),
            admin: OfficeAdminRoute {
                exec: c.exec,
                worker: c.worker,
                keys: c.keys,
                issuer: c.issuer,
                provider_client: None,
                tx_factory: c.tx_factory,
            },
        }
    }
}
impl<K: KeySource + 'static> Intercept for F15Route<K> {
    fn requires_session(&self, r: &Request<Body>) -> bool {
        self.admin.matches(r)
    }
    fn matches(&self, r: &Request<Body>) -> bool {
        self.wopi.matches(r) || self.admin.matches(r)
    }
    fn admits_member(&self, h: hyper::HeaderMap, scheme: &'static str) -> BoxFuture<bool> {
        self.admin.admits_member(h, scheme)
    }
    fn handle(&self, r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        if self.wopi.matches(&r) {
            self.wopi.handle(r, c)
        } else {
            self.admin.handle(r, c)
        }
    }
}
