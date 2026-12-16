//! Thin gateway adapter for F08 `jobs-storage` (#301/#684) over `setjoin_platform::http::jobs`.
use crate::platform::admit_platform_admin;
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Request, Response};
use setjoin_authz::{principals::TxFactory, token::KeySource};
use setjoin_pg::AppPool;
use setjoin_platform::http::jobs::{action, gate, handle_authorized};
use setjoin_platform::http::RequestContext as DomainCtx;
use std::sync::Arc;

pub struct PlatformJobsRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub keys: Arc<K>,
    pub issuer: String,
    pub storage: Option<Arc<crate::platform_storage::Runtime>>,
    pub tx_factory: TxFactory,
}

impl<K: KeySource + 'static> Intercept for PlatformJobsRoute<K> {
    fn requires_session(&self, _req: &Request<Body>) -> bool {
        true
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
        let storage = self.storage.clone();
        let factory = self.tx_factory.clone();
        Box::pin(async move {
            let Some(what) = action(r.method(), r.uri().path()) else {
                return crate::catchall::not_found(&r, &c);
            };
            let required = gate(what);
            let (r, adm) =
                match admit_platform_admin(&exec, (&keys, &issuer), &factory, r, &c, required, 500)
                    .await
                {
                    Ok(pair) => pair,
                    Err(resp) => return *resp,
                };
            let ctx = DomainCtx {
                scheme: c.identity.proto,
                client_ip: c.identity.client_ip,
            };
            handle_authorized(
                what,
                r,
                ctx,
                &factory,
                &adm.user,
                &adm.admin,
                storage.as_ref().map(|s| s.as_domain()),
                adm.operation,
                &adm.id,
                &adm.go_path,
            )
            .await
        })
    }
}
