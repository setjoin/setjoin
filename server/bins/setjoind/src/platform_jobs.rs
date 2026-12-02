//! Thin gateway adapter for F08 `jobs-storage` (#301/#684) over `setjoin_platform::http::jobs`.
use crate::mailboxes::bare;
use crate::platform::admit_platform_admin;
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Request, Response};
use setjoin_authz::{principals::TxFactory, token::KeySource};
use setjoin_pg::{AppPool, WorkerPool};
use setjoin_platform::http::jobs::{action, gate, handle_authorized, Action};
use setjoin_platform::http::RequestContext as DomainCtx;
use std::sync::Arc;

pub struct PlatformJobsRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub worker: WorkerPool,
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
            let what = action(r.method(), r.uri().path()).expect("matched route");
            let required = gate(what);
            let (r, adm) = match admit_platform_admin(
                &exec, &keys, &issuer, &factory, r, &c, required, 500, None,
            )
            .await
            {
                Ok(pair) => pair,
                Err(resp) => return resp,
            };
            let server_wide = match what {
                Action::DrScanStart => Some("scan"),
                Action::DrReconcile => Some("reconcile"),
                Action::MigrateStart => Some("migrate"),
                Action::MigrateCancel => Some("cancel"),
                _ => None,
            };
            let server_read = match what {
                Action::StorageStatus => Some("status"),
                Action::DrScanList => Some("scan-list"),
                Action::DrScanGet => Some("scan-get"),
                Action::MigrateList => Some("migrate-list"),
                Action::MigrateStatus => Some("migrate-get"),
                _ => None,
            };
            if server_wide.is_some() || server_read.is_some() {
                let allowed = match (server_wide, server_read) {
                    (Some(route), _) => {
                        setjoin_platform::storage_org_wide(&factory, &adm.admin, route).await
                    }
                    (_, Some(route)) => {
                        setjoin_platform::storage_read_org_wide(&factory, &adm.admin, route).await
                    }
                    _ => Ok(false),
                };
                if !matches!(allowed, Ok(true)) {
                    let detail =
                        format!("{} (organization-wide grant required)", required.join("|"));
                    let _ = setjoin_platform::console_denied(
                        &factory,
                        &adm.user,
                        &adm.go_path,
                        &detail,
                        adm.operation,
                    )
                    .await;
                    return bare(403, "Forbidden", &c, &adm.id);
                }
            }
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
