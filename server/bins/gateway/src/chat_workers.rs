//! Chat maintenance lifetimes. Shared-effect jobs transfer explicitly by name.
use setjoin_pg::{workers::WorkerDatabase, WorkerPool};
use std::{future::Future, time::Duration};

type Error = Box<dyn std::error::Error + Send + Sync>;

/// Frozen Go's complete one-statement transaction. Existing SQL triggers own
/// image reference decrements and deferred object cleanup; no Rust GC loop.
pub async fn reap(pool: &WorkerPool) -> Result<(), Error> {
    reap_pool(pool)
        .await
        .map_err(|e| std::io::Error::other(e).into())
}

/// Supervised [`setjoin_pg::WorkerPool`] form of [`reap`] for `ScheduleRunner`.
pub async fn reap_pool(pool: &WorkerPool) -> Result<(), String> {
    let mut tx = pool
        .begin_read_write_bounded(Duration::from_secs(60))
        .await
        .map_err(|e| e.message)?;
    if let Err(err) = tx
        .query(
            "DELETE FROM chat_link_previews WHERE fetched_at < now() - interval '14 days' RETURNING url_hash",
            &[],
        )
        .await
    {
        let _ = tx.rollback().await;
        return Err(err.message);
    }
    tx.commit().await.map_err(|e| e.message)
}

async fn run_chat_reducer(pool: &WorkerPool, sql: &str) -> Result<(), Error> {
    let mut tx = pool
        .begin_read_write_bounded(Duration::from_secs(60))
        .await
        .map_err(|e| std::io::Error::other(e.message))?;
    if let Err(err) = tx.query(sql, &[]).await {
        let _ = tx.rollback().await;
        return Err(std::io::Error::other(err.message).into());
    }
    tx.commit()
        .await
        .map_err(|e| std::io::Error::other(e.message).into())
}

/// Frozen Go's `chat-chain-anchor` cron callback (02:40): exactly its one
/// reducer statement, on the worker credential. Inert until
/// `feature.chat_compliance` is ON, as the reducer itself decides.
pub async fn chain_anchor(pool: &WorkerPool) -> Result<(), Error> {
    run_chat_reducer(pool, "SELECT chat_chain_anchor()").await
}

/// Frozen Go's `chat-purge-expired` cron callback (02:50): the draining
/// `chat_purge_run()` reducer, same guard and credential as the anchor.
pub async fn purge_expired(pool: &WorkerPool) -> Result<(), Error> {
    run_chat_reducer(pool, "SELECT chat_purge_run()").await
}

pub struct UnfurlReaper {
    pool: WorkerPool,
}
impl UnfurlReaper {
    pub fn new(pool: WorkerPool) -> Self {
        Self { pool }
    }
    /// Frozen Go waits a full hour before its first sweep, then drops missed ticks.
    pub async fn run_until(self, stop: impl Future<Output = ()> + Send) {
        let hour = Duration::from_secs(3600);
        let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + hour, hour);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tokio::pin!(stop);
        loop {
            tokio::select! {biased; _=&mut stop=>return,_=ticks.tick()=>{}}
            tokio::select! {biased; _=&mut stop=>return,result=reap(&self.pool)=>{
                if result.is_err(){eprintln!("chat unfurl worker: TTL eviction failed");}
            }}
        }
    }
}

/// Legacy `CronScheduler` parity shim for `cron_catalog::cron_action` (retired in #677).
pub fn cron_action(name: &str, db: &WorkerDatabase) -> Option<crate::workers::Action> {
    let db = db.clone();
    match name {
        "chat-chain-anchor" => Some(std::sync::Arc::new(move || {
            let db = db.clone();
            Box::pin(async move { db.run_cron_statement("SELECT chat_chain_anchor()").await })
        })),
        "chat-purge-expired" => Some(std::sync::Arc::new(move || {
            let db = db.clone();
            Box::pin(async move { db.run_cron_statement("SELECT chat_purge_run()").await })
        })),
        _ => None,
    }
}
