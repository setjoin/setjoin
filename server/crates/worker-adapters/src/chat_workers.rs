//! Chat maintenance lifetimes. Shared-effect jobs transfer explicitly by name.
use setjoin_pg::WorkerPool;
use std::{future::Future, time::Duration};

type Error = Box<dyn std::error::Error + Send + Sync>;

pub(crate) const REAP_EXPIRED_SQL: &str =
    "DELETE FROM chat_link_previews WHERE fetched_at < now() - interval '14 days'";

/// Evict expired previews. The blob reference manifest determines liveness,
/// and the garbage collector owns object removal.
pub async fn reap(pool: &WorkerPool) -> Result<(), Error> {
    run_chat_reducer(pool, REAP_EXPIRED_SQL).await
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

/// The 02:40 anchor reducer requires `feature.chat_compliance`.
pub async fn chain_anchor(pool: &WorkerPool) -> Result<(), Error> {
    run_chat_reducer(pool, "SELECT chat_chain_anchor()").await
}

/// The 02:50 purge uses the same compliance gate and worker credential.
pub async fn purge_expired(pool: &WorkerPool) -> Result<(), Error> {
    crate::retry_cleanup(|| async {
        let mut tx = pool
            .begin_read_committed_write_bounded(Duration::from_secs(120))
            .await?;
        if let Err(error) = tx.query("SELECT chat_purge_run()", &[]).await {
            let _ = tx.rollback().await;
            return Err(error);
        }
        tx.commit().await
    })
    .await
    .map_err(|e| std::io::Error::other(e.message).into())
}

pub struct UnfurlReaper {
    pool: WorkerPool,
}
impl UnfurlReaper {
    pub fn new(pool: WorkerPool) -> Self {
        Self { pool }
    }
    /// Wait one hour before the first sweep, then skip missed ticks.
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
