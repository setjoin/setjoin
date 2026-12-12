//! Thin gateway adapter for F08 `webhooks` (#302/#684) over `setjoin_platform::http::webhooks`.
use crate::platform::admit_platform_admin;
use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Request, Response};
use setjoin_authz::{
    principals::{AdminPermissionProof, TxFactory},
    token::KeySource,
};
use setjoin_pg::{AppPool, CommandOutcome, StatementFailure, WorkerPool};
use setjoin_platform::http::webhooks::{
    action, gate, handle_authorized, CreateWebhook, PlatformWebhooksWorkerPort, RotateWebhook,
};
use setjoin_platform::http::{BoxFuture as DomainFuture, RequestContext as DomainCtx};
use setjoin_platform::{sql as platform_sql, webhook_secret::SecretCodec, webhooks as db};
use std::sync::Arc;

struct GatewayWebhooksWorker(Option<WorkerPool>);

impl PlatformWebhooksWorkerPort for GatewayWebhooksWorker {
    fn webhook_create<'a>(
        &'a self,
        admin: &'a AdminPermissionProof,
        CreateWebhook {
            owner,
            url,
            sealed,
            key_id,
            types_json,
            scope,
        }: CreateWebhook<'a>,
        operation: [u8; 16],
    ) -> DomainFuture<'a, Result<CommandOutcome<i64, StatementFailure>, ()>> {
        Box::pin(async move {
            let Some(worker_exec) = self.0.as_ref() else {
                return Err(());
            };
            let sealed = sealed.to_vec();
            Ok(crate::mailboxes::worker_write_contract_family(
                worker_exec,
                admin,
                setjoin_platform::FAMILY,
                "webhook_create",
                &platform_sql::WEBHOOKS_CREATE,
                &[&owner, &url, &sealed, &key_id, &types_json, &scope],
                operation,
                db::parse_created_id,
            )
            .await)
        })
    }

    fn webhook_delete<'a>(
        &'a self,
        admin: &'a AdminPermissionProof,
        sub_id: i64,
        owner: i64,
        operation: [u8; 16],
    ) -> DomainFuture<'a, Result<CommandOutcome<bool, StatementFailure>, ()>> {
        Box::pin(async move {
            let Some(worker_exec) = self.0.as_ref() else {
                return Err(());
            };
            Ok(crate::mailboxes::worker_write_contract_family(
                worker_exec,
                admin,
                setjoin_platform::FAMILY,
                "webhook_delete",
                &platform_sql::WEBHOOKS_DELETE,
                &[&sub_id, &owner],
                operation,
                |rows| Ok(!rows.is_empty()),
            )
            .await)
        })
    }

    fn webhook_rotate_update<'a>(
        &'a self,
        admin: &'a AdminPermissionProof,
        RotateWebhook {
            sub_id,
            owner,
            sealed_prev,
            key_id,
            sealed_new,
            stored,
            current_key,
        }: RotateWebhook<'a>,
        operation: [u8; 16],
    ) -> DomainFuture<'a, Result<CommandOutcome<bool, StatementFailure>, ()>> {
        Box::pin(async move {
            let Some(worker_exec) = self.0.as_ref() else {
                return Err(());
            };
            let sealed_new = sealed_new.to_vec();
            Ok(crate::mailboxes::worker_write_contract_family(
                worker_exec,
                admin,
                setjoin_platform::FAMILY,
                "webhook_rotate_secret",
                &platform_sql::WEBHOOKS_ROTATE_UPDATE,
                &[
                    &sub_id,
                    &owner,
                    sealed_prev,
                    &key_id,
                    &sealed_new,
                    stored,
                    current_key,
                ],
                operation,
                |rows| Ok(!rows.is_empty()),
            )
            .await)
        })
    }
}

pub struct PlatformWebhooksRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub worker: Option<WorkerPool>,
    pub keys: Arc<K>,
    pub issuer: String,
    pub codec: SecretCodec,
    pub tx_factory: TxFactory,
}

impl<K: KeySource + 'static> Intercept for PlatformWebhooksRoute<K> {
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
        let worker = self.worker.clone();
        let codec = self.codec.clone();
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
            let port = GatewayWebhooksWorker(worker);
            let ctx = DomainCtx {
                scheme: c.identity.proto,
                client_ip: c.identity.client_ip,
            };
            handle_authorized(
                what,
                r,
                ctx,
                &factory,
                &port,
                &codec,
                &adm.user,
                &adm.admin,
                adm.operation,
                &adm.id,
            )
            .await
        })
    }
}
