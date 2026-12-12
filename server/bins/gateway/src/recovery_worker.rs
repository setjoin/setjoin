//! Thin gateway adapter for `mail-recovery-cleanup` and re-export of `setjoin_blobs::store`.
use crate::supervisor::schedule::ScheduledLease;
use setjoin_blobs::store::{BoxFuture, ChunkCleanup};
use std::{sync::Arc, time::Duration};

pub(crate) use setjoin_blobs::store::ListedObject;
pub use setjoin_blobs::store::{
    is_strict_object_lock_error_msg, valid_s3_object_date, BlobDeleteOutcome, BlobDownload,
    BlobReadError, DeleteVersionOutcome, ExpiredChunk, ObjectRetentionInfo, ObjectStore,
    ObjectVersionEntry, RecoveryCleanupStore, RetentionError, S3Store, VersionListing, NAME,
    SCHEDULE_TIMEOUT_SECS,
};

struct RecoveryQueries<'a> {
    pool: &'a setjoin_pg::WorkerPool,
    lease: Option<ScheduledLease>,
}

impl RecoveryQueries<'_> {
    async fn check_lease(&self, tx: &mut setjoin_pg::WorkerTx) -> Result<(), String> {
        if let Some(lease) = &self.lease {
            lease.check(tx).await?;
        }
        Ok(())
    }
}

impl RecoveryCleanupStore for RecoveryQueries<'_> {
    fn expire_uploads(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let mut tx = self.pool.begin_read_write().await.map_err(|e| e.message)?;
            self.check_lease(&mut tx).await?;
            tx.execute("SELECT mail_recovery_uploads_expire()", &[])
                .await
                .map_err(|e| e.message)?;
            tx.commit().await.map_err(|e| e.message)
        })
    }

    fn select_expired_chunks(&self) -> BoxFuture<'_, Result<Vec<ExpiredChunk>, String>> {
        Box::pin(async move {
            let rows = self.pool
        .run_read_only_pipelined(
            None,
            None,
            "SELECT chunk.session_id::text, chunk.item_id, chunk.start_offset, chunk.object_key \
             FROM mail_recovery_upload_chunks chunk \
             JOIN mail_recovery_upload_sessions session ON session.id=chunk.session_id \
             WHERE session.status IN ('quarantined','deduplicated','rejected','aborted','expired') \
             ORDER BY chunk.created_at LIMIT 256",
            &[],
        )
        .await
        .map_err(|e| e.message)?;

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

    fn finish_chunk<'a>(&'a self, cleanup: ChunkCleanup<'a>) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            use setjoin_pg::Type;
            let chunk = cleanup.chunk();
            let args: &[setjoin_pg::Param<'_>] = &[
                (&chunk.session_id, Type::TEXT),
                (&chunk.item_id, Type::TEXT),
                (&chunk.start_offset, Type::INT8),
                (&chunk.object_key, Type::TEXT),
            ];
            let mut tx = self
                .pool
                .begin_read_committed_write_bounded_with(
                    Duration::from_secs(15),
                    Some(Duration::from_secs(8)),
                    Some(Duration::from_secs(3)),
                )
                .await
                .map_err(|e| e.message)?;
            let rows = tx.query(
                "SELECT 1 FROM public.mail_recovery_upload_chunks chunk \
                 JOIN public.mail_recovery_upload_sessions session ON session.id=chunk.session_id \
                 WHERE chunk.session_id=$1::text::uuid AND chunk.item_id=$2 \
                   AND chunk.start_offset=$3 AND chunk.object_key=$4 \
                   AND session.status IN ('quarantined','deduplicated','rejected','aborted','expired') \
                 FOR UPDATE OF chunk, session",
                args,
            ).await.map_err(|e|e.message)?;
            if rows.is_empty() {
                return tx.rollback().await.map_err(|e| e.message);
            }
            self.check_lease(&mut tx).await?;
            cleanup.remove().await?;
            let result = tx
                .query(
                    "SELECT mail_recovery_chunk_cleanup_complete($1::text::uuid,$2,$3,$4)",
                    args,
                )
                .await
                .map_err(|e| e.message)?;
            if result
                .first()
                .and_then(|row| row.try_get::<_, bool>(0).ok())
                != Some(true)
            {
                return Err("recovery chunk acknowledgement was not confirmed".into());
            }
            tx.commit().await.map_err(|e| e.message)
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
    let db = RecoveryQueries { pool, lease: None };
    setjoin_blobs::store::run_supervised_tick(&db, store, cancel).await
}

/// The schedule claim is revalidated and held through each bounded deletion.
pub(crate) async fn run_claimed_tick<S: ObjectStore>(
    pool: &setjoin_pg::WorkerPool,
    store: Arc<S>,
    cancel: tokio_util::sync::CancellationToken,
    lease: ScheduledLease,
) -> Result<(), String> {
    let db = RecoveryQueries {
        pool,
        lease: Some(lease),
    };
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn recovery_cleanup_tick_fails_on_unreachable_pool() {
        let store = S3Store::new("http://127.0.0.1:1", "mailblobs", "ak", "sk").unwrap();
        let closed_pool =
            setjoin_pg::WorkerPool::from_dsn("postgres://u:p@127.0.0.1:1/db?connect_timeout=1", 1)
                .unwrap();
        let rc = crate::recovery_worker::RecoveryCleanup::new(closed_pool, Arc::new(store));
        assert!(rc.tick().await.is_err());
    }
}
