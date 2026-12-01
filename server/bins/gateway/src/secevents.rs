//! Thin gateway adapter for `security-event-delivery` (#304) over `setjoin_platform::secevents`.
use setjoin_pg::{Type, WorkerPool};
use setjoin_platform::secevents::BoxFuture;
pub use setjoin_platform::secevents::{
    Event, SecurityEventRunner, SecurityEventStore, Sink, SinkFuture, DEFAULT_DELIVER_DEADLINE,
    INTERVAL, NAME,
};
use std::{future::Future, sync::Arc, time::Duration};

const CLAIM: &str = "
UPDATE security_event_outbox
   SET attempts = attempts + 1,
       claim_generation = claim_generation + 1,
       next_attempt_at = now() + make_interval(secs => $1)
 WHERE id = (
   SELECT id FROM security_event_outbox
    WHERE status = 'pending'
      AND next_attempt_at <= now()
      AND attempts < $2
    ORDER BY next_attempt_at, id
    FOR UPDATE SKIP LOCKED
    LIMIT 1
 )
 RETURNING id, event_type, payload::text, attempts, claim_generation";

const DONE: &str = "
UPDATE security_event_outbox
   SET status = 'done', delivered_at = now(), next_attempt_at = now(),
       last_error = NULL, claim_generation = 0
 WHERE id = $1 AND status = 'pending' AND claim_generation = $2";

const RETRY: &str = "
UPDATE security_event_outbox
   SET status = 'pending', next_attempt_at = now() + make_interval(secs => $3),
       last_error = $4
 WHERE id = $1 AND status = 'pending' AND claim_generation = $2";

const FAIL: &str = "
UPDATE security_event_outbox
   SET status = 'failed', next_attempt_at = now(), last_error = $3,
       claim_generation = 0
 WHERE id = $1 AND status = 'pending' AND claim_generation = $2";

const EXHAUSTED: &str = "
UPDATE security_event_outbox
   SET status = 'failed',
       next_attempt_at = now(),
       claim_generation = 0,
       last_error = 'delivery attempts exhausted without settlement (' || attempts || ' attempts)'
 WHERE id IN (
   SELECT id FROM security_event_outbox
    WHERE status = 'pending'
      AND attempts >= $1
      AND next_attempt_at <= now()
    ORDER BY next_attempt_at, id
    LIMIT $2
 )
 AND status = 'pending'";

const PRUNE: &str = "SELECT security_event_outbox_prune()";

pub struct GatewaySecurityEventStore(pub WorkerPool);

impl SecurityEventStore for GatewaySecurityEventStore {
    fn claim(
        &self,
        lease_secs: f64,
        max_attempts: i32,
    ) -> BoxFuture<'_, Result<Option<(Event, i32)>, String>> {
        Box::pin(async move {
            let mut tx = self.0.begin_read_write().await.map_err(|e| e.message)?;
            let rows = match tx
                .query(
                    CLAIM,
                    &[(&lease_secs, Type::FLOAT8), (&max_attempts, Type::INT4)],
                )
                .await
            {
                Ok(rows) => rows,
                Err(err) => {
                    let _ = tx.rollback().await;
                    return Err(err.message);
                }
            };
            let Some(row) = rows.first() else {
                tx.commit().await.map_err(|e| e.message)?;
                return Ok(None);
            };
            let ev = Event {
                id: row.get(0),
                event_type: row.get(1),
                payload: row.get(2),
                attempts: row.get(3),
            };
            let gen: i32 = row.get(4);
            tx.commit().await.map_err(|e| e.message)?;
            Ok(Some((ev, gen)))
        })
    }

    fn settle_done(&self, id: i64, gen: i32) -> BoxFuture<'_, Result<u64, String>> {
        Box::pin(async move {
            let mut tx = self.0.begin_read_write().await.map_err(|e| e.message)?;
            match tx
                .execute(DONE, &[(&id, Type::INT8), (&gen, Type::INT4)])
                .await
            {
                Ok(n) => {
                    tx.commit().await.map_err(|e| e.message)?;
                    Ok(n)
                }
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(e.message)
                }
            }
        })
    }

    fn settle_retry<'a>(
        &'a self,
        id: i64,
        gen: i32,
        backoff_secs: f64,
        cause: &'a str,
    ) -> BoxFuture<'a, Result<u64, String>> {
        Box::pin(async move {
            let mut tx = self.0.begin_read_write().await.map_err(|e| e.message)?;
            match tx
                .execute(
                    RETRY,
                    &[
                        (&id, Type::INT8),
                        (&gen, Type::INT4),
                        (&backoff_secs, Type::FLOAT8),
                        (&cause, Type::TEXT),
                    ],
                )
                .await
            {
                Ok(n) => {
                    tx.commit().await.map_err(|e| e.message)?;
                    Ok(n)
                }
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(e.message)
                }
            }
        })
    }

    fn settle_fail<'a>(
        &'a self,
        id: i64,
        gen: i32,
        cause: &'a str,
    ) -> BoxFuture<'a, Result<u64, String>> {
        Box::pin(async move {
            let mut tx = self.0.begin_read_write().await.map_err(|e| e.message)?;
            match tx
                .execute(
                    FAIL,
                    &[(&id, Type::INT8), (&gen, Type::INT4), (&cause, Type::TEXT)],
                )
                .await
            {
                Ok(n) => {
                    tx.commit().await.map_err(|e| e.message)?;
                    Ok(n)
                }
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(e.message)
                }
            }
        })
    }

    fn terminalize_exhausted(
        &self,
        max_attempts: i32,
        limit: i64,
    ) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let mut tx = self.0.begin_read_write().await.map_err(|e| e.message)?;
            match tx
                .execute(
                    EXHAUSTED,
                    &[(&max_attempts, Type::INT4), (&limit, Type::INT8)],
                )
                .await
            {
                Ok(rows) => {
                    tx.commit().await.map_err(|e| e.message)?;
                    if rows > 0 {
                        eprintln!("secevents: terminalized claims exhausted without settlement (crash cycles) rows={rows}");
                    }
                    Ok(())
                }
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(e.message)
                }
            }
        })
    }

    fn prune_delivered(
        &self,
        _retention_secs: f64,
        _limit: i64,
    ) -> BoxFuture<'_, Result<u64, String>> {
        Box::pin(async move {
            let mut tx = self.0.begin_read_write().await.map_err(|e| e.message)?;
            match tx.query(PRUNE, &[]).await {
                Ok(rows) => {
                    tx.commit().await.map_err(|e| e.message)?;
                    let pruned: i64 = rows.first().map_or(0, |r| r.get(0));
                    Ok(u64::try_from(pruned).unwrap_or(0))
                }
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(e.message)
                }
            }
        })
    }
}

pub struct SecurityEventDelivery(SecurityEventRunner<GatewaySecurityEventStore>);

impl SecurityEventDelivery {
    pub fn new(pool: WorkerPool, sink: Option<Arc<dyn Sink>>) -> Self {
        Self(SecurityEventRunner::new(
            GatewaySecurityEventStore(pool),
            sink,
        ))
    }

    pub fn with_deliver_deadline(self, deadline: Duration) -> Self {
        Self(self.0.with_deliver_deadline(deadline))
    }

    pub fn with_drain_batch(self, batch: usize) -> Self {
        Self(self.0.with_drain_batch(batch))
    }

    pub fn with_retention_interval(self, interval: Duration) -> Self {
        Self(self.0.with_retention_interval(interval))
    }

    pub async fn run_until(self, stop: impl Future<Output = ()> + Send) {
        self.0.run_until(stop).await;
    }

    pub async fn drain_once(&self) {
        self.0.drain_once().await;
    }

    pub async fn tick(&self, cancelled: &tokio::sync::watch::Receiver<bool>) {
        self.0.tick(cancelled).await;
    }
}
