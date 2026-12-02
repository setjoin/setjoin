//! Thin gateway adapter for `/api/blobs/{sha256}`; domain logic lives in `setjoin_blobs::http::blobs`.

use std::sync::Arc;

use hyper::{Method, Request, Response};
use setjoin_authz::{
    principals::{TxFactory, UserPrincipal},
    token::KeySource,
    Authorized,
};
use setjoin_blobs::http::blobs::{matches_blob_route, serve_blob, upload_blob, BlobHttpStore};
use setjoin_pg::{AppPool, CommandOutcome, Rejection, StatementFailure, Type, WorkerPool};
use tokio::sync::Mutex;

use crate::{recovery_worker::S3Store, Body, BoxFuture, Intercept, RequestContext};

pub struct BlobCommands<K: KeySource> {
    pub exec: AppPool,
    pub worker_exec: WorkerPool,
    pub keys: K,
    pub issuer: String,
    pub store: Arc<S3Store>,
    pub tx_factory: TxFactory,
}

pub struct BlobRoute<K: KeySource + 'static>(pub Arc<BlobCommands<K>>);

impl<K: KeySource + 'static> Intercept for BlobRoute<K> {
    fn requires_session(&self, _req: &Request<Body>) -> bool {
        true
    }

    fn matches(&self, req: &Request<Body>) -> bool {
        matches_blob_route(req.method(), req.uri().path())
    }

    fn handle(&self, req: Request<Body>, ctx: RequestContext) -> BoxFuture<Response<Body>> {
        let commands = self.0.clone();
        Box::pin(async move {
            if req.method() == Method::PUT {
                commands.try_upload(req, ctx).await
            } else {
                commands.try_serve(req, ctx).await
            }
        })
    }
}

impl<K: KeySource> BlobCommands<K> {
    async fn try_serve(&self, req: Request<Body>, ctx: RequestContext) -> Response<Body> {
        let authorized = match crate::deny::admit(
            &self.exec,
            &self.keys,
            &self.issuer,
            &req,
            crate::deny::Scope::Member,
        )
        .await
        {
            Ok(authorized) => authorized,
            Err(refusal) => return crate::deny::answer(refusal, req, &ctx).await,
        };
        let db = GatewayBlobStore {
            worker_exec: &self.worker_exec,
            mint: None,
            minted_user: Mutex::new(None),
        };
        serve_blob(
            &req,
            ctx.identity.proto,
            authorized.context().user_id(),
            &db,
            self.store.clone(),
        )
        .await
    }

    async fn try_upload(&self, req: Request<Body>, ctx: RequestContext) -> Response<Body> {
        let actor = match crate::deny::admit(
            &self.exec,
            &self.keys,
            &self.issuer,
            &req,
            crate::deny::Scope::Member,
        )
        .await
        {
            Ok(actor) => actor,
            Err(refusal) => return crate::deny::answer(refusal, req, &ctx).await,
        };
        let db = GatewayBlobStore {
            worker_exec: &self.worker_exec,
            mint: Some((&self.tx_factory, &actor, ctx.identity.client_ip.to_string())),
            minted_user: Mutex::new(None),
        };
        upload_blob(req, ctx.identity.proto, &db, &*self.store).await
    }
}

struct GatewayBlobStore<'a> {
    worker_exec: &'a WorkerPool,
    mint: Option<(&'a TxFactory, &'a Authorized, String)>,
    minted_user: Mutex<Option<UserPrincipal>>,
}

impl<'a> BlobHttpStore for GatewayBlobStore<'a> {
    fn blob_owned<'b>(
        &'b self,
        hash: &'b str,
        user_id: i64,
    ) -> setjoin_blobs::store::BoxFuture<'b, Result<bool, ()>> {
        Box::pin(async move {
            let owned = match self.worker_exec.begin_repeatable_read_only().await {
                Ok(mut tx) => {
                    let params: &[&(dyn setjoin_pg::ToSql + Sync)] = &[&hash, &user_id];
                    let res = tx
                        .query_contract(&setjoin_blobs::sql::BLOB_OWNED, params)
                        .await
                        .and_then(|rows| setjoin_blobs::decode_blob_owned(&rows));
                    let _ = tx.rollback().await;
                    res
                }
                Err(e) => Err(e),
            };
            owned.map_err(|_| ())
        })
    }

    fn enqueue_worm_arm<'b>(
        &'b self,
        kind: &'b str,
        payload_text: &'b str,
        idempotency_key: &'b str,
        delay_secs: f64,
        priority: i16,
        max_attempts: i32,
    ) -> setjoin_blobs::store::BoxFuture<'b, Result<i64, ()>> {
        Box::pin(async move {
            let rows = self
                .worker_exec
                .run_autocommit_query(
                    "SELECT work_item_id, coalesced \
                     FROM public.work_enqueue($1, $2::text::jsonb, $3, now() + make_interval(secs => $4), $5, $6)",
                    &[
                        (&kind, Type::TEXT),
                        (&payload_text, Type::TEXT),
                        (&idempotency_key, Type::TEXT),
                        (&delay_secs, Type::FLOAT8),
                        (&priority, Type::INT2),
                        (&max_attempts, Type::INT4),
                    ],
                )
                .await
                .map_err(|_| ())?;
            rows.first()
                .and_then(|r| r.try_get::<_, i64>(0).ok())
                .ok_or(())
        })
    }

    fn cancel_work_item(&self, work_item_id: i64) -> setjoin_blobs::store::BoxFuture<'_, ()> {
        Box::pin(async move {
            let _ = self
                .worker_exec
                .run_autocommit_statement(
                    "SELECT public.work_cancel_pending($1)",
                    &[(&work_item_id, Type::INT8)],
                )
                .await;
        })
    }

    fn expedite_work_item(&self, work_item_id: i64) -> setjoin_blobs::store::BoxFuture<'_, ()> {
        Box::pin(async move {
            let _ = self
                .worker_exec
                .run_autocommit_statement(
                    "SELECT public.work_expedite($1)",
                    &[(&work_item_id, Type::INT8)],
                )
                .await;
        })
    }

    fn record_worm_lock<'b>(
        &'b self,
        hash: &'b str,
        retain_until: &'b str,
    ) -> setjoin_blobs::store::BoxFuture<'b, Result<(), ()>> {
        Box::pin(async move {
            self.worker_exec
                .run_autocommit_statement(
                    "SELECT public.blob_gc_record_worm_lock($1, $2::text::timestamptz, 'worm_put_apply')",
                    &[(&hash, Type::TEXT), (&retain_until, Type::TEXT)],
                )
                .await
                .map(|_| ())
                .map_err(|_| ())
        })
    }

    fn account_upload<'b>(
        &'b self,
        hash: &'b str,
        blob_ref: &'b str,
        size: i64,
        content_type: &'b str,
        temp_key: Option<&'b str>,
        operation: [u8; 16],
    ) -> setjoin_blobs::store::BoxFuture<'b, CommandOutcome<String, StatementFailure>> {
        Box::pin(async move {
            let Some((factory, actor, ref client_ip)) = self.mint else {
                return CommandOutcome::RolledBack(Rejection::Unavailable);
            };
            let Ok(user) = factory.mint_user_from_authorized(actor, client_ip).await else {
                return CommandOutcome::RolledBack(Rejection::Unavailable);
            };
            let outcome = setjoin_blobs::account_upload(
                factory,
                &user,
                hash,
                blob_ref,
                size,
                content_type,
                temp_key,
                operation,
            )
            .await;
            *self.minted_user.lock().await = Some(user);
            outcome
        })
    }

    fn complete_promote_recover<'b>(
        &'b self,
        work_item_id: i64,
        hash: &'b str,
        temp_key: &'b str,
        operation: [u8; 16],
    ) -> setjoin_blobs::store::BoxFuture<'b, bool> {
        Box::pin(async move {
            let Some((factory, _, _)) = self.mint else {
                return false;
            };
            let guard = self.minted_user.lock().await;
            let Some(ref user) = *guard else {
                return false;
            };
            setjoin_blobs::complete_promote_recover(
                factory,
                user,
                work_item_id,
                hash,
                temp_key,
                operation,
            )
            .await
            .unwrap_or(false)
        })
    }
}
