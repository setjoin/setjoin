//! `notify-intent-drain` (#408, Wave 2.1 #548): drains `notify_intents` into
//! `pg_notify` in deterministic `ORDER BY id` order with transaction-level
//! deduplication, adaptive immediate re-drain when a full batch is drained,
//! 50 ms idle poll cadence, and gateway-only periodic stale-row pruning.
//!
//! V290 applies deny-all `FORCE RLS` to `notify_intents` for app roles and
//! grants table privileges to `setjoin_worker`. The cross-tenant drain runs
//! on the worker credential.
//! `SKIP LOCKED` keeps a second replica from double-notifying.
use setjoin_pg::{StatementFailure, Type, WorkerPool, WorkerTx};
use std::{future::Future, time::Duration};

pub const NAME: &str = "notify-intent-drain";
/// Idle poll cadence (Wave 2.1 #548: tightened from 1s to 50ms for wakeup bells).
pub const INTERVAL: Duration = Duration::from_millis(50);
/// Stale retention prune cadence (24h retention ceiling against unbounded bloat).
const PRUNE_INTERVAL: Duration = Duration::from_secs(300);
/// Batch size per drain transaction.
pub const BATCH: i64 = 500;
/// Maximum stale rows pruned per maintenance sweep.
const PRUNE_BATCH: i64 = 1000;

/// DELETE and NOTIFY commit together, so delivery is at-most-once per row.
/// Grouping by `(channel, payload)` ordered by `MIN(id)` preserves first-seen
/// `ORDER BY id` order and deduplicates identical pairs in the batch while
/// returning the **total deleted row count** (`(SELECT count(*) FROM batch)`)
/// so a full 500-row batch with duplicates still loops immediately.
const DRAIN: &str = "
		WITH batch AS (
			DELETE FROM notify_intents
			 WHERE id IN (SELECT id FROM notify_intents
			               ORDER BY id LIMIT $1 FOR UPDATE SKIP LOCKED)
			 RETURNING id, channel, payload
		),
		emitted AS (
			SELECT pg_notify(channel, payload)
			  FROM (
			    SELECT channel, payload
			      FROM batch
			     GROUP BY channel, payload
			     ORDER BY MIN(id)
			  ) deduped
		)
		SELECT (SELECT count(*) FROM batch)::bigint AS deleted_count,
		       (SELECT count(*) FROM emitted)::bigint AS emitted_count";

/// Prune stale undrained rows older than 24h in bounded batches so an offline
/// consumer or runaway producer cannot grow `notify_intents` without bound.
const PRUNE_STALE: &str = "
		DELETE FROM notify_intents
		 WHERE id IN (
		   SELECT id FROM notify_intents
		    WHERE created_at < now() - interval '24 hours'
		    ORDER BY id
		    LIMIT $1
		    FOR UPDATE SKIP LOCKED
		 )";

pub struct NotifyIntentDrain {
    pool: WorkerPool,
}

impl NotifyIntentDrain {
    pub fn new(pool: WorkerPool) -> Self {
        Self { pool }
    }

    /// The aggregate always returns one row and count(*) is a nonnegative bigint.
    async fn delete_and_notify(tx: &mut WorkerTx) -> Result<u64, StatementFailure> {
        let rows = tx.query(DRAIN, &[(&BATCH, Type::INT8)]).await?;
        Ok(rows[0].get::<_, i64>(0) as u64)
    }

    async fn settle_batch(
        tx: WorkerTx,
        deleted: Result<u64, StatementFailure>,
    ) -> Result<u64, StatementFailure> {
        match deleted {
            Ok(deleted) => {
                tx.commit().await?;
                Ok(deleted)
            }
            Err(error) => {
                let _ = tx.rollback().await;
                Err(error)
            }
        }
    }

    /// One batch: returns the total number of rows deleted from `notify_intents`.
    pub async fn drain_once(&self) -> Result<u64, String> {
        let mut tx = self.pool.begin_read_write().await.map_err(|e| e.message)?;
        let deleted = Self::delete_and_notify(&mut tx).await;
        Self::settle_batch(tx, deleted).await.map_err(|e| e.message)
    }

    /// Prune one bounded batch of undrained `notify_intents` older than 24 hours.
    pub async fn prune_stale_once(&self) -> Result<u64, String> {
        let mut tx = self.pool.begin_read_write().await.map_err(|e| e.message)?;
        let count = match tx.execute(PRUNE_STALE, &[(&PRUNE_BATCH, Type::INT8)]).await {
            Ok(n) => n,
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(err.message);
            }
        };
        tx.commit().await.map_err(|e| e.message)?;
        Ok(count)
    }

    /// One tick: full batches are drained immediately before waiting for the next tick.
    pub async fn tick(&self) {
        loop {
            match self.drain_once().await {
                Ok(n) if n >= BATCH as u64 => {}
                Ok(_) => return,
                Err(_) => {
                    // Go logs `notifyjobs: drain failed`; the error text can
                    // carry SQL, so only the fact is logged.
                    eprintln!("notifyjobs: drain failed");
                    return;
                }
            }
        }
    }

    /// Standalone auth starts draining immediately and never prunes. Shutdown
    /// stops awaiting pool acquisition or the active batch query. For an active
    /// query it sends `ROLLBACK` on that connection, which PostgreSQL processes
    /// once the blocked statement completes or hits its statement timeout. An
    /// already-started commit finishes.
    pub async fn run_standalone_auth(self, stop: impl Future + Send) {
        tokio::pin!(stop);
        let mut ticks = tokio::time::interval(INTERVAL);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = &mut stop => return,
                _ = ticks.tick() => {}
            }
            loop {
                let mut tx = tokio::select! {
                    biased;
                    _ = &mut stop => return,
                    res = self.pool.begin_read_write() => match res {
                        Ok(tx) => tx,
                        Err(_) => break,
                    },
                };
                let queried = tokio::select! {
                    biased;
                    _ = &mut stop => {
                        let _ = tx.rollback().await;
                        return;
                    }
                    res = Self::delete_and_notify(&mut tx) => res,
                };
                match Self::settle_batch(tx, queried).await {
                    Ok(deleted) if deleted >= BATCH as u64 => {}
                    _ => break,
                }
            }
        }
    }

    /// Gateway and unified hosts delay the first tick and run retention maintenance.
    pub async fn run_until(self, stop: impl Future<Output = ()> + Send) {
        let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + INTERVAL, INTERVAL);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut prune_ticks =
            tokio::time::interval_at(tokio::time::Instant::now() + PRUNE_INTERVAL, PRUNE_INTERVAL);
        prune_ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tokio::pin!(stop);
        loop {
            tokio::select! {
                biased;
                _ = &mut stop => return,
                _ = prune_ticks.tick() => {
                    let _ = self.prune_stale_once().await;
                }
                _ = ticks.tick() => {
                    tokio::select! {
                        biased;
                        _ = &mut stop => return,
                        _ = self.tick() => {}
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn notify_drain_fails_closed_on_unreachable_pool() {
        let fast = WorkerPool::from_dsn_with(
            "postgres://u:p@127.0.0.1:1/db",
            1,
            setjoin_pg::Timeouts {
                pool_wait: Duration::from_millis(20),
                create: Duration::from_millis(20),
                statement: Duration::from_millis(20),
            },
        )
        .unwrap();
        let d = NotifyIntentDrain::new(fast);
        assert!(d.drain_once().await.is_err());
        assert!(d.prune_stale_once().await.is_err());
        d.tick().await;
    }
}
