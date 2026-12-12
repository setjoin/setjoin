//! Gateway `WorkerPool` adapter over `setjoin_calendar::worker::subscription_sync`.
use crate::calendar::SubscriptionKick;
pub use setjoin_calendar::worker::subscription_sync::{
    normalize_webcal, valid_validator, BoxFuture, DueSubscription, SubscriptionSyncRunner,
    SubscriptionSyncStore, BATCH, JITTER_MAX, TICK,
};
use setjoin_pg::{Type, WorkerPool, WorkerTx};
use std::{future::Future, sync::Arc};

struct GatewaySubscriptionSyncStore(WorkerPool);

impl GatewaySubscriptionSyncStore {
    #[allow(clippy::too_many_arguments)]
    async fn apply_in_tx(
        tx: &mut WorkerTx,
        id: i64,
        calendar: i64,
        json: &str,
        status: &str,
        message: &str,
        etag: &str,
        last_modified: &str,
    ) -> Result<(), String> {
        tx.query(
            "SELECT calendar_subscription_refresh($1, $2, $3::jsonb)",
            &[
                (&id, Type::INT8),
                (&calendar, Type::INT8),
                (&json, Type::TEXT),
            ],
        )
        .await
        .map_err(|e| e.message)?;
        tx.query(
            "UPDATE calendar_subscriptions
                SET last_status = $2, last_error = NULLIF($3, ''),
                    etag = NULLIF($4, ''), last_modified = NULLIF($5, '')
              WHERE id = $1",
            &[
                (&id, Type::INT8),
                (&status, Type::TEXT),
                (&message, Type::TEXT),
                (&etag, Type::TEXT),
                (&last_modified, Type::TEXT),
            ],
        )
        .await
        .map_err(|e| e.message)?;
        Ok(())
    }
}

impl SubscriptionSyncStore for GatewaySubscriptionSyncStore {
    fn claim_due(&self, batch: i32) -> BoxFuture<'_, Result<Vec<DueSubscription>, String>> {
        Box::pin(async move {
            let batch = i64::from(batch);
            let mut tx = self.0.begin_read_write().await.map_err(|e| e.message)?;
            let rows = match tx
                .query(
                    "WITH due AS (
                        SELECT id FROM calendar_subscriptions
                         WHERE last_fetch_at IS NULL
                            OR last_fetch_at < now() - make_interval(mins => refresh_interval_minutes)
                         ORDER BY last_fetch_at NULLS FIRST
                         FOR UPDATE SKIP LOCKED
                         LIMIT $1
                     )
                     UPDATE calendar_subscriptions s
                        SET last_fetch_at = now()
                       FROM due
                      WHERE s.id = due.id
                     RETURNING s.id, s.calendar_id, s.url, COALESCE(s.etag, ''), COALESCE(s.last_modified, '')",
                    &[(&batch, Type::INT8)],
                )
                .await
            {
                Ok(rows) => rows,
                Err(e) => {
                    let _ = tx.rollback().await;
                    return Err(e.message);
                }
            };
            tx.commit().await.map_err(|e| e.message)?;
            Ok(rows
                .iter()
                .map(|r| DueSubscription {
                    id: r.get(0),
                    calendar: r.get(1),
                    url: r.get(2),
                    etag: r.get(3),
                    last_modified: r.get(4),
                })
                .collect())
        })
    }

    fn apply_refresh<'a>(
        &'a self,
        id: i64,
        calendar: i64,
        events_json: &'a str,
        status: &'a str,
        message: &'a str,
        etag: &'a [u8],
        last_modified: &'a [u8],
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let text = |bytes: &[u8]| -> Result<String, String> {
                if bytes.is_empty() {
                    Ok(String::new())
                } else {
                    String::from_utf8(bytes.to_vec())
                        .map_err(|_| "invalid byte sequence for encoding \"UTF8\"".to_owned())
                }
            };
            let (etag, last_modified) = (text(etag)?, text(last_modified)?);
            let mut tx = self.0.begin_read_write().await.map_err(|e| e.message)?;
            let result = Self::apply_in_tx(
                &mut tx,
                id,
                calendar,
                events_json,
                status,
                message,
                &etag,
                &last_modified,
            )
            .await;
            match result {
                Ok(()) => tx.commit().await.map_err(|e| e.message),
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(e)
                }
            }
        })
    }

    fn record_status<'a>(
        &'a self,
        id: i64,
        status: &'a str,
        message: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let mut tx = self.0.begin_read_write().await.map_err(|e| e.message)?;
            let res = tx
                .query(
                    "UPDATE calendar_subscriptions
                        SET last_status = $2, last_error = NULLIF($3, '')
                      WHERE id = $1",
                    &[
                        (&id, Type::INT8),
                        (&status, Type::TEXT),
                        (&message, Type::TEXT),
                    ],
                )
                .await;
            match res {
                Ok(_) => tx.commit().await.map_err(|e| e.message),
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(e.message)
                }
            }
        })
    }
}

pub struct SubscriptionSync {
    runner: Arc<SubscriptionSyncRunner>,
}

impl SubscriptionSync {
    pub fn new(pool: WorkerPool) -> Self {
        Self {
            runner: Arc::new(
                SubscriptionSyncRunner::new(Arc::new(GatewaySubscriptionSyncStore(pool)))
                    .expect("subscription fetch client"),
            ),
        }
    }

    pub fn unguarded_for_tests(pool: WorkerPool) -> Self {
        Self {
            runner: Arc::new(
                SubscriptionSyncRunner::unguarded_for_tests(Arc::new(
                    GatewaySubscriptionSyncStore(pool),
                ))
                .expect("subscription fetch client"),
            ),
        }
    }

    pub async fn tick(&self) {
        self.runner.tick().await
    }

    pub async fn refresh_now(&self, subscription: i64, calendar: i64, url: String) {
        self.runner.refresh_now(subscription, calendar, url).await
    }

    pub async fn run_until(self: Arc<Self>, stop: impl Future<Output = ()> + Send) {
        self.runner.clone().run_until(stop).await
    }
}

pub struct SyncKick {
    sync: Arc<SubscriptionSync>,
}

impl SyncKick {
    pub fn new(sync: Arc<SubscriptionSync>) -> Self {
        Self { sync }
    }
}

impl SubscriptionKick for SyncKick {
    fn kick(&self, subscription: i64, calendar: i64, url: String) {
        let sync = self.sync.clone();
        tokio::spawn(async move { sync.refresh_now(subscription, calendar, url).await });
    }
}
