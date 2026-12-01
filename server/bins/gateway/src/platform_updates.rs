//! Thin gateway adapter for F08 `updates-deploy` (#300/#684) over `setjoin_platform::http::updates`.
use crate::mailboxes::bare;
use crate::platform::admit_platform_admin;
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Request, Response};
use setjoin_authz::{
    principals::{AdminPermissionProof, TxFactory},
    token::KeySource,
};
use setjoin_pg::{AppPool, CommandOutcome, StatementFailure, WorkerPool};
use setjoin_platform::http::updates::{
    action, gate, handle_authorized, serve_public, Action, PlatformUpdatesWorkerPort,
};
use setjoin_platform::http::{BoxFuture as DomainFuture, RequestContext as DomainCtx};
use std::sync::Arc;

struct GatewayUpdatesWorker(Option<WorkerPool>);

impl PlatformUpdatesWorkerPort for GatewayUpdatesWorker {
    fn updates_push_notify<'a>(
        &'a self,
        admin: &'a AdminPermissionProof,
        actor_id: i64,
        device_ids: &'a [i64],
        version: &'a str,
        message: &'a str,
        count_str: &'a str,
        operation: [u8; 16],
    ) -> DomainFuture<'a, Result<CommandOutcome<(), StatementFailure>, ()>> {
        Box::pin(async move {
            let Some(worker_exec) = self.0.as_ref() else {
                return Err(());
            };
            let device_ids = device_ids.to_vec();
            Ok(crate::mailboxes::worker_write_contract_family(
                worker_exec,
                admin,
                setjoin_platform::FAMILY,
                "update_push",
                &setjoin_platform::sql::UPDATES_PUSH_NOTIFY,
                &[&actor_id, &device_ids, &version, &message, &count_str],
                operation,
                |rows| setjoin_platform::updates::parse_push(rows).map(|_| ()),
            )
            .await)
        })
    }
}

pub struct PlatformUpdatesRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub worker: Option<WorkerPool>,
    pub keys: Arc<K>,
    pub issuer: String,
    recovery: Option<crate::platform_recovery_admin::RecoveryAdmin>,
    airgap: Option<Arc<setjoin_platform::airgap::Store>>,
    deploy: Option<Arc<setjoin_platform::deploy::Wizard>>,
    tx_factory: TxFactory,
}

impl<K: KeySource + 'static> PlatformUpdatesRoute<K> {
    pub fn new(exec: AppPool, keys: Arc<K>, issuer: String) -> Self {
        let groups = Arc::new(setjoin_authz::groups::GroupResolver::new(exec.clone()));
        let tx_factory = TxFactory::with_group_resolver(exec.clone(), groups);
        Self {
            exec,
            worker: None,
            keys,
            issuer,
            recovery: None,
            airgap: None,
            deploy: None,
            tx_factory,
        }
    }
    pub fn with_tx_factory(mut self, tx_factory: TxFactory) -> Self {
        self.tx_factory = tx_factory;
        self
    }
    pub fn with_worker(mut self, worker: WorkerPool) -> Self {
        let app_pool = self.tx_factory.app_pool().clone();
        let groups = Arc::new(setjoin_authz::groups::GroupResolver::new(app_pool.clone()));
        self.tx_factory = TxFactory::with_admin_pool(app_pool, worker.admin_pool(), groups);
        self.worker = Some(worker);
        self
    }
    pub async fn with_deploy(
        mut self,
        worker: WorkerPool,
        config: setjoin_platform::deploy::Config,
    ) -> Self {
        let deploy_tx = TxFactory::with_admin_pool(
            self.tx_factory.app_pool().clone(),
            worker.admin_pool(),
            Arc::clone(self.tx_factory.group_resolver()),
        );
        if !self.tx_factory.has_admin_worker_pool() {
            self.tx_factory = deploy_tx.clone();
        }
        self.deploy = Some(Arc::new(
            setjoin_platform::deploy::Wizard::load(deploy_tx, config).await,
        ));
        self
    }
    pub fn with_airgap(mut self, store: Option<Arc<setjoin_platform::airgap::Store>>) -> Self {
        self.airgap = store;
        self
    }
    pub async fn with_recovery(
        mut self,
        worker: WorkerPool,
        ready: bool,
        direct: Option<String>,
    ) -> Self {
        self.recovery =
            Some(crate::platform_recovery_admin::RecoveryAdmin::new(worker, ready, direct).await);
        self
    }
    pub async fn with_recovery_hub(
        mut self,
        worker: WorkerPool,
        ready: bool,
        hub: setjoin_pg::ListenHub,
    ) -> Self {
        self.recovery = Some(
            crate::platform_recovery_admin::RecoveryAdmin::new_with_hub(worker, ready, hub).await,
        );
        self
    }
}

impl<K: KeySource + 'static> Intercept for PlatformUpdatesRoute<K> {
    fn shutdown(&self) {
        if let Some(service) = &self.recovery {
            service.shutdown();
        }
        if let Some(wizard) = &self.deploy {
            wizard.shutdown();
        }
    }
    fn requires_session(&self, req: &Request<Body>) -> bool {
        !matches!(
            action(req.method(), req.uri().path()),
            Some(Action::Appcast | Action::AirgapFile)
        )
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
        let recovery = self.recovery.clone();
        let airgap = self.airgap.clone();
        let deploy = self.deploy.clone();
        let factory = self.tx_factory.clone();
        Box::pin(async move {
            let what = action(r.method(), r.uri().path()).expect("matched route");
            let ctx = DomainCtx {
                scheme: c.identity.proto,
                client_ip: c.identity.client_ip,
            };
            if matches!(what, Action::Appcast | Action::AirgapFile) {
                let Some(operation) = crate::jmap::random() else {
                    return bare(503, "service unavailable", &c, "");
                };
                let id = crate::jmap::reply::request_id(r.headers().get("x-request-id"), operation);
                return serve_public(what, &r, &ctx, &id, airgap.as_ref()).await;
            }
            let required = gate(what);
            let (r, adm) = match admit_platform_admin(
                &exec, &keys, &issuer, &factory, r, &c, required, 500, None,
            )
            .await
            {
                Ok(pair) => pair,
                Err(resp) => return resp,
            };
            let port = GatewayUpdatesWorker(worker);
            handle_authorized(
                what,
                r,
                ctx,
                &factory,
                &port,
                recovery
                    .as_ref()
                    .map(|x| x as &dyn crate::platform_recovery_admin::RecoveryAdminStore),
                airgap,
                deploy,
                &adm.user,
                &adm.admin,
                &adm.auth,
                adm.domain_scope,
                adm.operation,
                &adm.id,
                &adm.go_path,
            )
            .await
        })
    }
}
