//! Thin gateway adapter for recovery endpoints; domain logic lives in `setjoin_blobs::http::recovery`.

use std::sync::Arc;

use hyper::{Request, Response};
use setjoin_authz::{
    principals::{TxFactory, UserPrincipal},
    session_denylist::SessionDenylist,
    token::KeySource,
    Authorized,
};
use setjoin_blobs::http::recovery::{handle_recovery, matches_recovery_route, RecoveryDbStore};
use setjoin_blobs::{
    decode_existing_chunk, decode_finalize_item, decode_item_chunks, decode_item_for_commit,
    decode_replay_finalize, decode_upload_item, store::ObjectStore, BeginUpload, ChunkRecord,
    ExistingChunk, FinalizeItem, ItemCommit, Quarantine, QuarantineChunk, UploadItem,
};
use setjoin_pg::{
    AppPool, CommandOutcome, Row, SqlContract, StatementFailure, ToSql, Type, WorkerPool,
};

pub(crate) use setjoin_http_wire::go_json;

use crate::{
    routes::{BoxFuture, Intercept, RequestContext},
    Body,
};

const FEATURE: &str = "feature.client_recovery_ingest";

pub struct RecoveryCommands<K: KeySource> {
    pub exec: AppPool,
    pub worker_exec: WorkerPool,
    pub keys: K,
    pub issuer: String,
    pub denylist: Option<Arc<SessionDenylist>>,
    pub control_plane_ready: bool,
    pub store: Option<Arc<dyn ObjectStore>>,
    pub tx_factory: TxFactory,
}

pub struct RecoveryRoute<K: KeySource + 'static>(pub Arc<RecoveryCommands<K>>);

impl<K: KeySource + 'static> Intercept for RecoveryRoute<K> {
    fn requires_session(&self, _req: &Request<Body>) -> bool {
        true
    }

    fn matches(&self, req: &Request<Body>) -> bool {
        matches_recovery_route(req.method(), req.uri().path())
    }

    fn admits_member(&self, headers: hyper::HeaderMap, _scheme: &'static str) -> BoxFuture<bool> {
        let commands = self.0.clone();
        Box::pin(async move {
            commands
                .admits_member(&headers, "GET", "/api/recovery")
                .await
        })
    }

    fn handle(&self, req: Request<Body>, ctx: RequestContext) -> BoxFuture<Response<Body>> {
        let commands = self.0.clone();
        Box::pin(async move { commands.try_serve(req, &ctx).await })
    }
}

impl<K: KeySource> RecoveryCommands<K> {
    pub(crate) async fn admits_member(
        &self,
        headers: &hyper::HeaderMap,
        method: &str,
        path: &str,
    ) -> bool {
        setjoin_authz::admit(
            &self.exec,
            &self.keys,
            &self.issuer,
            headers,
            method,
            path,
            setjoin_authz::Scope::Member,
        )
        .await
        .is_ok()
    }

    pub(crate) async fn admit_route(
        &self,
        req: Request<Body>,
        ctx: &RequestContext,
        extra_ready: bool,
    ) -> Result<(Request<Body>, Authorized), Response<Body>> {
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
            Err(refusal) => return Err(crate::deny::answer(refusal, req, ctx).await),
        };
        if let Some(denylist) = &self.denylist {
            let identity = authorized.context();
            let issued = jiff::Timestamp::from_second(authorized.issued_at())
                .unwrap_or(jiff::Timestamp::MIN);
            if denylist.is_revoked(
                identity.user_id(),
                authorized.token_id(),
                authorized.token_family(),
                issued,
            ) {
                return Err(crate::http_gate::revoked_problem(
                    req.headers(),
                    &ctx.identity,
                    "Session has been revoked. Sign in again.",
                ));
            }
            if !denylist.loaded() {
                let cae = tokio::time::timeout(
                    setjoin_authz::precheck_timeout(),
                    self.exec.run_public_read_pipelined(
                        "SELECT coalesce((SELECT enabled FROM feature_toggles WHERE key='feature.cae_runtime'),false)",
                        &[],
                    ),
                )
                .await;
                match cae {
                    Ok(Ok(rows)) if rows.first().is_some_and(|r| r.get::<_, bool>(0)) => {
                        return Err(crate::http_gate::revoked_problem(
                            req.headers(),
                            &ctx.identity,
                            "Session verification unavailable — re-authenticate.",
                        ));
                    }
                    Ok(Ok(_)) => {}
                    _ => {
                        return Err(crate::http_gate::problem(
                            req.headers(),
                            &ctx.identity,
                            503,
                            "service unavailable",
                        ));
                    }
                }
            }
        }
        let feature_on = tokio::time::timeout(
            setjoin_authz::precheck_timeout(),
            setjoin_authz::gates::route_enabled(&self.exec, FEATURE),
        )
        .await
        .unwrap_or(false);
        if !self.control_plane_ready || !extra_ready || !feature_on {
            let request_id = crate::jmap::reply::request_id(
                req.headers().get("x-request-id"),
                crate::jmap::random().unwrap_or([0; 16]),
            );
            return Err(setjoin_http_wire::bare_problem(
                404,
                "client-assisted recovery is disabled",
                ctx.identity.proto,
                &request_id,
            ));
        }
        Ok((req, authorized))
    }

    pub(crate) async fn mint_db(
        &self,
        authorized: &Authorized,
        ctx: &RequestContext,
    ) -> Result<GatewayRecoveryDb<'_>, ()> {
        let user = self
            .tx_factory
            .mint_user_from_authorized(authorized, &ctx.identity.client_ip.to_string())
            .await
            .map_err(|_| ())?;
        Ok(GatewayRecoveryDb {
            worker_exec: &self.worker_exec,
            factory: &self.tx_factory,
            user,
        })
    }

    async fn try_serve(&self, req: Request<Body>, ctx: &RequestContext) -> Response<Body> {
        let is_incidents = matches!(*req.method(), hyper::Method::GET | hyper::Method::HEAD)
            && req.uri().path() == "/api/recovery/incidents";
        let (req, authorized) = match self
            .admit_route(req, ctx, is_incidents || self.store.is_some())
            .await
        {
            Ok(ok) => ok,
            Err(response) => return response,
        };
        let Ok(db) = self.mint_db(&authorized, ctx).await else {
            let id = crate::jmap::reply::request_id(
                req.headers().get("x-request-id"),
                crate::jmap::random().unwrap_or([0; 16]),
            );
            return setjoin_http_wire::bare_problem(
                500,
                "recovery control operation failed",
                ctx.identity.proto,
                &id,
            );
        };
        handle_recovery(req, ctx.identity.proto, &db, self.store.as_deref()).await
    }
}

pub(crate) struct GatewayRecoveryDb<'a> {
    worker_exec: &'a WorkerPool,
    factory: &'a TxFactory,
    user: UserPrincipal,
}

impl<'a> GatewayRecoveryDb<'a> {
    async fn worker_read_contract(
        &self,
        contract: &'static SqlContract,
        values: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Row>, StatementFailure> {
        let mut tx = self.worker_exec.begin_repeatable_read_only().await?;
        let rows = tx.query_contract(contract, values).await;
        let _ = tx.rollback().await;
        rows
    }
}

impl<'a> RecoveryDbStore for GatewayRecoveryDb<'a> {
    fn read_item_for_commit<'b>(
        &'b self,
        session: &'b str,
        item: &'b str,
    ) -> setjoin_blobs::store::BoxFuture<'b, Result<Option<ItemCommit>, StatementFailure>> {
        Box::pin(async move {
            let uid = self.user.user().get();
            self.worker_read_contract(
                &setjoin_blobs::sql::ITEM_FOR_COMMIT,
                &[&session, &uid, &item],
            )
            .await
            .map(|rows| decode_item_for_commit(&rows))
        })
    }

    fn read_item_chunks<'b>(
        &'b self,
        session: &'b str,
        item: &'b str,
    ) -> setjoin_blobs::store::BoxFuture<'b, Result<Vec<QuarantineChunk>, StatementFailure>> {
        Box::pin(async move {
            let uid = self.user.user().get();
            self.worker_read_contract(&setjoin_blobs::sql::ITEM_CHUNKS, &[&session, &uid, &item])
                .await
                .map(|rows| decode_item_chunks(&rows))
        })
    }

    fn reactivate_blob_v2<'b>(
        &'b self,
        digest: &'b str,
        staging_key: Option<&'b str>,
    ) -> setjoin_blobs::store::BoxFuture<'b, Result<bool, ()>> {
        Box::pin(async move {
            let rows = self
                .worker_exec
                .run_autocommit_query(
                    "SELECT public.blob_gc_reactivate_v2($1, $2)::text",
                    &[(&digest, Type::TEXT), (&staging_key, Type::TEXT)],
                )
                .await
                .map_err(|_| ())?;
            Ok(rows
                .first()
                .and_then(|r| r.try_get::<_, String>(0).ok())
                .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
                .and_then(|v| v.get("was_purging").and_then(serde_json::Value::as_bool))
                .unwrap_or(false))
        })
    }

    fn has_pending_promote_verify<'b>(
        &'b self,
        staging_key: &'b str,
    ) -> setjoin_blobs::store::BoxFuture<'b, bool> {
        Box::pin(async move {
            self.worker_exec
                .run_autocommit_query(
                    "SELECT EXISTS ( \
                        SELECT 1 FROM public.work_items \
                         WHERE kind = $1 \
                           AND status IN ('pending', 'leased') \
                           AND payload->>'staging_key' = $2 \
                    )",
                    &[
                        (&crate::blob_retention::WORK_KIND_PROMOTE_VERIFY, Type::TEXT),
                        (&staging_key, Type::TEXT),
                    ],
                )
                .await
                .ok()
                .and_then(|rows| rows.first().and_then(|r| r.try_get::<_, bool>(0).ok()))
                .unwrap_or(true)
        })
    }

    fn verify_item<'b>(
        &'b self,
        session: &'b str,
        item: &'b str,
        digest: &'b str,
        staging_key: Option<&'b str>,
        operation: [u8; 16],
    ) -> setjoin_blobs::store::BoxFuture<'b, CommandOutcome<String, StatementFailure>> {
        Box::pin(async move {
            setjoin_blobs::verify_item(
                self.factory,
                &self.user,
                session,
                item,
                digest,
                staging_key,
                operation,
            )
            .await
        })
    }

    fn read_upload_item<'b>(
        &'b self,
        session: &'b str,
        item: &'b str,
    ) -> setjoin_blobs::store::BoxFuture<'b, Result<Option<UploadItem>, StatementFailure>> {
        Box::pin(async move {
            let uid = self.user.user().get();
            self.worker_read_contract(&setjoin_blobs::sql::UPLOAD_ITEM, &[&session, &uid, &item])
                .await
                .map(|rows| decode_upload_item(&rows))
        })
    }

    fn read_chunk_at<'b>(
        &'b self,
        session: &'b str,
        item: &'b str,
        start: i64,
    ) -> setjoin_blobs::store::BoxFuture<'b, Result<Option<ExistingChunk>, StatementFailure>> {
        Box::pin(async move {
            let uid = self.user.user().get();
            self.worker_read_contract(
                &setjoin_blobs::sql::CHUNK_AT,
                &[&session, &uid, &item, &start],
            )
            .await
            .map(|rows| decode_existing_chunk(&rows))
        })
    }

    fn record_chunk<'b>(
        &'b self,
        record: ChunkRecord<'b>,
        operation: [u8; 16],
    ) -> setjoin_blobs::store::BoxFuture<'b, CommandOutcome<String, StatementFailure>> {
        Box::pin(async move {
            setjoin_blobs::record_chunk(self.factory, &self.user, record, operation).await
        })
    }

    fn fork_consent<'b>(
        &'b self,
        artifact: &'b str,
        device: &'b str,
        operation: [u8; 16],
    ) -> setjoin_blobs::store::BoxFuture<'b, CommandOutcome<String, StatementFailure>> {
        Box::pin(async move {
            setjoin_blobs::fork_consent(self.factory, &self.user, artifact, device, operation).await
        })
    }

    fn abort_upload<'b>(
        &'b self,
        session: &'b str,
        operation: [u8; 16],
    ) -> setjoin_blobs::store::BoxFuture<'b, CommandOutcome<Vec<String>, StatementFailure>> {
        Box::pin(async move {
            setjoin_blobs::abort_upload(self.factory, &self.user, session, operation).await
        })
    }

    fn user_incidents(
        &self,
    ) -> setjoin_blobs::store::BoxFuture<'_, Result<String, StatementFailure>> {
        Box::pin(async move { setjoin_blobs::user_incidents(self.factory, &self.user).await })
    }

    fn begin_upload<'b>(
        &'b self,
        cmd: BeginUpload<'b>,
        operation: [u8; 16],
    ) -> setjoin_blobs::store::BoxFuture<'b, CommandOutcome<String, StatementFailure>> {
        Box::pin(async move {
            setjoin_blobs::begin_upload(self.factory, &self.user, cmd, operation).await
        })
    }

    fn read_finalize_item<'b>(
        &'b self,
        session: &'b str,
    ) -> setjoin_blobs::store::BoxFuture<'b, Result<Option<FinalizeItem>, StatementFailure>> {
        Box::pin(async move {
            let uid = self.user.user().get();
            self.worker_read_contract(&setjoin_blobs::sql::FINALIZE_ITEM, &[&session, &uid])
                .await
                .map(|rows| decode_finalize_item(&rows))
        })
    }

    fn read_replay_finalize<'b>(
        &'b self,
        session: &'b str,
    ) -> setjoin_blobs::store::BoxFuture<'b, Result<Option<String>, StatementFailure>> {
        Box::pin(async move {
            let uid = self.user.user().get();
            self.worker_read_contract(&setjoin_blobs::sql::REPLAY_FINALIZE, &[&session, &uid])
                .await
                .map(|rows| decode_replay_finalize(&rows))
        })
    }

    fn quarantine<'b>(
        &'b self,
        cmd: Quarantine<'b>,
        operation: [u8; 16],
    ) -> setjoin_blobs::store::BoxFuture<'b, CommandOutcome<String, StatementFailure>> {
        Box::pin(async move {
            setjoin_blobs::quarantine(self.factory, &self.user, cmd, operation).await
        })
    }
}
