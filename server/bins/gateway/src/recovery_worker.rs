//! Thin gateway adapter for `mail-recovery-cleanup` and re-export of `setjoin_blobs::store`.
use std::sync::Arc;

pub(crate) use setjoin_blobs::store::ListedObject;
pub use setjoin_blobs::store::{
    is_strict_object_lock_error_msg, valid_s3_object_date, BlobDeleteOutcome, DeleteVersionOutcome,
    ExpiredChunk, ObjectRetentionInfo, ObjectStore, ObjectVersionEntry, RecoveryCleanupStore,
    RetentionError, S3Store, VersionListing, NAME, SCHEDULE_TIMEOUT_SECS,
};

struct WorkerPoolRecoveryCleanupStore<'a>(&'a setjoin_pg::WorkerPool);

impl RecoveryCleanupStore for WorkerPoolRecoveryCleanupStore<'_> {
    fn expire_uploads(&self) -> setjoin_blobs::store::BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let mut expire_tx = self.0.begin_read_write().await.map_err(|e| e.message)?;
            if let Err(err) = expire_tx
                .query("SELECT mail_recovery_uploads_expire()", &[])
                .await
            {
                let _ = expire_tx.rollback().await;
                return Err(err.message);
            }
            expire_tx.commit().await.map_err(|e| e.message)
        })
    }

    fn select_expired_chunks(
        &self,
    ) -> setjoin_blobs::store::BoxFuture<'_, Result<Vec<ExpiredChunk>, String>> {
        Box::pin(async move {
            let mut select_tx = self
                .0
                .begin_repeatable_read_only()
                .await
                .map_err(|e| e.message)?;
            let rows = match select_tx
                .query(
                    "SELECT chunk.session_id::text, chunk.item_id, chunk.start_offset, chunk.object_key \
                     FROM mail_recovery_upload_chunks chunk \
                     JOIN mail_recovery_upload_sessions session ON session.id=chunk.session_id \
                     WHERE session.status IN ('quarantined','deduplicated','rejected','aborted','expired') \
                     ORDER BY chunk.created_at LIMIT 256",
                    &[],
                )
                .await
            {
                Ok(rows) => rows,
                Err(err) => {
                    let _ = select_tx.rollback().await;
                    return Err(err.message);
                }
            };
            select_tx.commit().await.map_err(|e| e.message)?;
            Ok(rows
                .into_iter()
                .map(|row| ExpiredChunk {
                    session_id: row.get(0),
                    item_id: row.get(1),
                    start_offset: row.get(2),
                    object_key: row.get(3),
                })
                .collect())
        })
    }

    fn complete_chunk_cleanup<'a>(
        &'a self,
        chunk: &'a ExpiredChunk,
    ) -> setjoin_blobs::store::BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let mut ack_tx = self.0.begin_read_write().await.map_err(|e| e.message)?;
            if let Err(error) = ack_tx
                .query(
                    "SELECT mail_recovery_chunk_cleanup_complete($1::text::uuid,$2,$3,$4)",
                    &[
                        (&chunk.session_id, setjoin_pg::Type::TEXT),
                        (&chunk.item_id, setjoin_pg::Type::TEXT),
                        (&chunk.start_offset, setjoin_pg::Type::INT8),
                        (&chunk.object_key, setjoin_pg::Type::TEXT),
                    ],
                )
                .await
            {
                let _ = ack_tx.rollback().await;
                return Err(error.message);
            }
            ack_tx.commit().await.map_err(|e| e.message)
        })
    }
}

pub struct RecoveryCleanup<S> {
    pool: setjoin_pg::WorkerPool,
    store: Arc<S>,
}

/// Execute one bounded recovery upload cleanup tick using [`setjoin_pg::WorkerPool`].
pub async fn run_supervised_tick_with_pool<S: ObjectStore>(
    pool: &setjoin_pg::WorkerPool,
    store: Arc<S>,
    cancel: tokio_util::sync::CancellationToken,
) -> Result<(), String> {
    let db = WorkerPoolRecoveryCleanupStore(pool);
    setjoin_blobs::store::run_supervised_tick(&db, store, cancel).await
}

impl<S: ObjectStore> RecoveryCleanup<S> {
    pub fn new(pool: setjoin_pg::WorkerPool, store: Arc<S>) -> Self {
        Self { pool, store }
    }

    /// One bounded pass; failed deletes remain in PostgreSQL for the next pass.
    pub async fn tick(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        run_supervised_tick_with_pool(
            &self.pool,
            self.store.clone(),
            tokio_util::sync::CancellationToken::new(),
        )
        .await
        .map_err(|e| std::io::Error::other(e).into())
    }
}
