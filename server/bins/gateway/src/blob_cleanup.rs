//! Thin gateway adapter for the `blob-cleanup` (alias `blob-gc`) supervised worker.

use crate::blob_gc::BlobGcWorker;
use crate::recovery_worker::{ObjectStore, S3Store};
use setjoin_pg::WorkerPool;
use std::{future::Future, sync::Arc};
use tokio_util::sync::CancellationToken;

pub use setjoin_blobs::gc::{
    is_inline_message, ALIAS, DEFAULT_TICK_BUDGET, INTERVAL, NAME, SCHEDULE_TIMEOUT_SECS,
};

/// Executes one supervised Mark-and-Sweep GC + orphan + staging tick using the
/// supervisor's boot-verified `WorkerPool`.
pub async fn run_supervised_tick<S: ObjectStore>(
    pool: &WorkerPool,
    store: Arc<S>,
    cancel: CancellationToken,
) -> Result<(), String> {
    let gc = BlobGcWorker::new(pool.clone(), store)
        .with_tick_budget(DEFAULT_TICK_BUDGET)
        .with_cancel(cancel);
    gc.tick().await.map(|_| ())
}

/// Standalone/test driver wrapping [`BlobGcWorker`] for unit and integration tests.
pub struct BlobCleanup<S = S3Store> {
    pool: WorkerPool,
    store: Arc<S>,
}

impl<S: ObjectStore> BlobCleanup<S> {
    pub fn new(pool: WorkerPool, store: Arc<S>) -> Self {
        Self { pool, store }
    }

    pub async fn run_until(self, stop: impl Future<Output = ()> + Send) {
        let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + INTERVAL, INTERVAL);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tokio::pin!(stop);
        loop {
            tokio::select! {biased; _ = &mut stop => return, _ = ticks.tick() => {}}
            tokio::select! {biased; _ = &mut stop => return, _ = self.tick() => {}}
        }
    }

    pub async fn tick(&self) {
        let gc = BlobGcWorker::new(self.pool.clone(), self.store.clone());
        if let Err(e) = gc.tick().await {
            eprintln!("blob-cleanup: mark-and-sweep tick failed: {e}");
        }
    }
}
