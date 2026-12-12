//! Thin gateway adapter for `/mail-attachment/{sha256}`; domain logic lives in
//! `setjoin_blobs::http::attachment`.

use std::sync::Arc;

use hyper::{Request, Response};
use setjoin_blobs::http::attachment::{
    matches_attachment_route, serve_attachment, AttachmentAuthCheck, AttachmentAuthStore,
    AttachmentContext,
};
use setjoin_pg::{AppPool, MailboxAuthContext, Type, WorkerPool};

use crate::{recovery_worker::S3Store, Body, BoxFuture, Intercept, RequestContext};

pub(crate) use setjoin_blobs::http::attachment::allows_native_prefetch;

pub struct AttachmentCommands {
    pub exec: AppPool,
    pub worker_exec: WorkerPool,
    pub issuer: String,
    pub secret: Vec<u8>,
    pub previous_secret: Option<Vec<u8>>,
    pub store: Arc<S3Store>,
}

pub struct AttachmentRoute(pub Arc<AttachmentCommands>);

impl Intercept for AttachmentRoute {
    fn requires_session(&self, _req: &Request<Body>) -> bool {
        // Must stay false: PolicyGateHttpAdapter admits HS256+HKDF mail-attachment
        // tokens on ProtocolSurface::AttachmentTransfer with AttachmentRoute owning
        // the target-blob authorization checks.
        false
    }
    fn matches(&self, r: &Request<Body>) -> bool {
        matches_attachment_route(r.method(), r.uri().path())
    }

    fn handle(&self, r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let commands = self.0.clone();
        Box::pin(async move { commands.serve(r, &c).await })
    }
}

impl AttachmentCommands {
    async fn serve(&self, r: Request<Body>, c: &RequestContext) -> Response<Body> {
        let a = match setjoin_authz::admit_attachment(
            &self.exec,
            r.headers(),
            &self.issuer,
            &[
                &self.secret,
                self.previous_secret.as_deref().unwrap_or_default(),
            ],
        )
        .await
        {
            Ok(a) => a,
            Err(refusal) => return crate::deny::answer(refusal, r, c).await,
        };
        let ctx = AttachmentContext {
            mailbox_scope_id: a
                .identity
                .database_scope()
                .mailbox_optional()
                .map_or(0, |m| m.get()),
            claims: a.claims,
        };
        let db = GatewayAttachmentStore {
            exec: &self.exec,
            worker_exec: &self.worker_exec,
            scope: a.identity.database_scope(),
        };
        serve_attachment(&r, c.identity.proto, &ctx, &db, self.store.clone()).await
    }
}

struct GatewayAttachmentStore<'a> {
    exec: &'a AppPool,
    worker_exec: &'a WorkerPool,
    scope: MailboxAuthContext,
}

impl<'a> AttachmentAuthStore for GatewayAttachmentStore<'a> {
    fn check_device_and_revocation<'b>(
        &'b self,
        origin_iat: i64,
        origin_jti: &'b str,
        family: &'b str,
        fingerprint: &'b [u8],
        platform: &'b str,
    ) -> setjoin_blobs::store::BoxFuture<'b, Result<Option<AttachmentAuthCheck>, ()>> {
        Box::pin(async move {
            let user_id = self.scope.actor().get();
            let rows = self
                .worker_exec
                .run_read_only_pipelined(
                    None,
                    None,
                    "SELECT EXISTS(SELECT 1 FROM session_revocations WHERE user_id=$1 AND expires_at>now() AND ((scope='all' AND not_before>=to_timestamp($2::float8)) OR (scope='jti' AND jti=$3) OR (scope='family' AND family_id=$4 AND $4<>''))), (SELECT id FROM user_devices WHERE user_id=$1 AND fingerprint_hash=sha256($5::bytea) AND platform=$6 AND NOT wipe_requested ORDER BY id LIMIT 1)",
                    &[
                        (&user_id, Type::INT8),
                        (&(origin_iat as f64), Type::FLOAT8),
                        (&origin_jti, Type::TEXT),
                        (&family, Type::TEXT),
                        (&fingerprint, Type::BYTEA),
                        (&platform, Type::TEXT),
                    ],
                )
                .await
                .map_err(|_| ())?;
            let Some(row) = rows.first() else {
                return Ok(None);
            };
            Ok(Some(AttachmentAuthCheck {
                revoked: row.try_get(0).map_err(|_| ())?,
                device_id: row.try_get(1).map_err(|_| ())?,
            }))
        })
    }

    fn effective_policy_snapshot(
        &self,
        mailbox_id: i64,
        device_id: i64,
    ) -> setjoin_blobs::store::BoxFuture<'_, Option<String>> {
        Box::pin(async move {
            self.worker_exec
                .run_read_only_pipelined(
                    None,
                    None,
                    "SELECT offline_effective_policy_snapshot($1,$2)::text",
                    &[(&mailbox_id, Type::INT8), (&device_id, Type::INT8)],
                )
                .await
                .ok()
                .and_then(|rows| rows.first()?.try_get(0).ok())
        })
    }

    fn can_read_mailbox(&self, account_id: i64) -> setjoin_blobs::store::BoxFuture<'_, bool> {
        Box::pin(async move {
            setjoin_authz::mailbox::can_read(self.exec, &self.scope, account_id)
                .await
                .unwrap_or(false)
        })
    }

    fn attachment_metadata<'b>(
        &'b self,
        hash: &'b str,
        delegated_account: i64,
    ) -> setjoin_blobs::store::BoxFuture<'b, Option<(i64, String)>> {
        Box::pin(async move {
            let user_id = self.scope.actor().get();
            let meta = match self.worker_exec.begin_repeatable_read_only().await {
                Ok(mut tx) => {
                    let params: &[&(dyn setjoin_pg::ToSql + Sync)] =
                        &[&hash, &user_id, &delegated_account];
                    let res = tx
                        .query_contract(&setjoin_blobs::sql::ATTACHMENT_METADATA, params)
                        .await
                        .map(|rows| setjoin_blobs::decode_attachment_metadata(&rows));
                    let _ = tx.rollback().await;
                    res
                }
                Err(e) => Err(e),
            };
            meta.ok().flatten()
        })
    }
}
