//! Gateway `WorkerPool` adapter over `setjoin_calendar::worker::subscription_sync`.
use crate::calendar::SubscriptionKick;
pub use setjoin_calendar::worker::subscription_sync::{
    normalize_webcal, valid_validator, BoxFuture, DueSubscription, SubscriptionSyncRunner,
    SubscriptionSyncStore, BATCH, JITTER_MAX, TICK,
};
use setjoin_pg::{Param, Type, WorkerPool, WorkerTx};
use std::{future::Future, sync::Arc};

struct GatewaySubscriptionSyncStore(WorkerPool);

struct Snapshot<'a> {
    json: &'a str,
    etag: &'a str,
    last_modified: &'a str,
}

impl GatewaySubscriptionSyncStore {
    async fn claim(
        &self,
        sql: &'static str,
        params: &[Param<'_>],
    ) -> Result<Vec<DueSubscription>, String> {
        let mut tx = self.0.begin_read_write().await.map_err(|e| e.message)?;
        let result = tx
            .query(sql, params)
            .await
            .map_err(|e| e.message)
            .and_then(|rows| {
                rows.iter()
                    .map(|row| {
                        Some(DueSubscription {
                            id: row.try_get(0).ok()?,
                            calendar: row.try_get(1).ok()?,
                            owner: row.try_get(2).ok()?,
                            mailbox: row.try_get(3).ok()?,
                            claimed_at: row.try_get(4).ok()?,
                            url: row.try_get(5).ok()?,
                            etag: row.try_get(6).ok()?,
                            last_modified: row.try_get(7).ok()?,
                        })
                    })
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(|| "invalid subscription claim row".to_owned())
            });
        match result {
            Ok(subs) => {
                tx.commit().await.map_err(|e| e.message)?;
                Ok(subs)
            }
            Err(error) => {
                let _ = tx.rollback().await;
                Err(error)
            }
        }
    }

    async fn settle_in_tx(
        tx: &mut WorkerTx,
        sub: &DueSubscription,
        snapshot: Option<Snapshot<'_>>,
        status: &str,
        message: &str,
    ) -> Result<(), String> {
        // No subscription lock across HTTP. The reducer takes mailbox,
        // calendar and subscription locks in that order. A claim lost while
        // waiting also fails the final UPDATE, rolling the entire diff back.
        let mut args: Vec<Param<'_>> = vec![
            (&sub.id, Type::INT8),
            (&sub.calendar, Type::INT8),
            (&sub.owner, Type::INT8),
            (&sub.mailbox, Type::INT8),
            (&sub.url, Type::TEXT),
            (&sub.claimed_at, Type::TEXT),
        ];
        let publish = snapshot.is_some();
        let (etag, modified) = if let Some(ref feed) = snapshot {
            args.push((&feed.json, Type::TEXT));
            let rows = tx.query(
                "SELECT (public.calendar_subscription_refresh(s.id,s.calendar_id,$7::text::jsonb)
                         ->>'calendarId')::bigint
                   FROM calendar_subscriptions s
                   JOIN calendars c ON c.id=s.calendar_id
                   JOIN mailboxes m ON m.id=c.mailbox_id AND m.user_id=s.user_id
                  WHERE s.id=$1 AND s.calendar_id=$2 AND s.user_id=$3 AND c.mailbox_id=$4
                    AND s.url=$5 AND s.updated_at=$6::text::timestamptz",
                &args,
            ).await.map_err(|e| e.message)?;
            if !matches!(rows.as_slice(), [row] if row.try_get::<_,i64>(0).ok()==Some(sub.calendar))
            {
                return Err("subscription refresh claim changed".into());
            }
            args.pop();
            (feed.etag, feed.last_modified)
        } else {
            ("", "")
        };
        args.push((&status, Type::TEXT));
        args.push((&message, Type::TEXT));
        args.push((&publish, Type::BOOL));
        args.push((&etag, Type::TEXT));
        args.push((&modified, Type::TEXT));
        let rows = tx
            .query(
                "UPDATE calendar_subscriptions s
                SET last_status=$7, last_error=NULLIF($8,''),
                    etag=CASE WHEN $9 THEN NULLIF($10,'') ELSE s.etag END,
                    last_modified=CASE WHEN $9 THEN NULLIF($11,'') ELSE s.last_modified END,
                    updated_at=greatest(clock_timestamp(),s.updated_at+interval '1 microsecond')
               FROM calendars c JOIN mailboxes m ON m.id=c.mailbox_id
              WHERE s.id=$1 AND s.calendar_id=$2 AND s.user_id=$3 AND c.mailbox_id=$4
                AND s.url=$5 AND s.updated_at=$6::text::timestamptz
                AND c.id=s.calendar_id AND m.user_id=s.user_id
              RETURNING s.id",
                &args,
            )
            .await
            .map_err(|e| e.message)?;
        if !matches!(rows.as_slice(), [row] if row.try_get::<_,i64>(0).ok()==Some(sub.id)) {
            return Err("subscription status claim changed".into());
        }
        Ok(())
    }

    async fn settle(
        &self,
        sub: &DueSubscription,
        snapshot: Option<Snapshot<'_>>,
        status: &str,
        message: &str,
    ) -> Result<(), String> {
        let mut tx = self.0.begin_read_write().await.map_err(|e| e.message)?;
        match Self::settle_in_tx(&mut tx, sub, snapshot, status, message).await {
            Ok(()) => tx.commit().await.map_err(|e| e.message),
            Err(error) => {
                let _ = tx.rollback().await;
                Err(error)
            }
        }
    }
}

impl SubscriptionSyncStore for GatewaySubscriptionSyncStore {
    fn claim_due(&self, batch: i32) -> BoxFuture<'_, Result<Vec<DueSubscription>, String>> {
        Box::pin(async move {
            self.claim(
                "WITH due AS (
                    SELECT s.id, s.calendar_id, s.user_id, c.mailbox_id
                      FROM calendar_subscriptions s
                      JOIN calendars c ON c.id=s.calendar_id
                      JOIN mailboxes m ON m.id=c.mailbox_id AND m.user_id=s.user_id
                     WHERE s.last_fetch_at IS NULL
                        OR s.last_fetch_at < now() - make_interval(mins => s.refresh_interval_minutes)
                     ORDER BY s.last_fetch_at NULLS FIRST, s.id
                     FOR UPDATE OF s SKIP LOCKED
                     LIMIT $1
                 )
                 UPDATE calendar_subscriptions s
                    SET last_fetch_at=now(),
                        updated_at=greatest(clock_timestamp(),s.updated_at+interval '1 microsecond')
                   FROM due
                  WHERE s.id=due.id AND s.calendar_id=due.calendar_id AND s.user_id=due.user_id
                 RETURNING s.id,s.calendar_id,s.user_id,due.mailbox_id,s.updated_at::text,s.url,
                           COALESCE(s.etag,''),COALESCE(s.last_modified,'')",
                &[(&i64::from(batch), Type::INT8)],
            )
            .await
        })
    }

    fn claim_now<'a>(
        &'a self,
        id: i64,
        calendar: i64,
        url: &'a str,
    ) -> BoxFuture<'a, Result<Option<DueSubscription>, String>> {
        Box::pin(async move {
            // A kick re-resolves the committed row and ignores validators.
            // The route already stamped last_fetch_at during creation.
            let mut rows = self
                .claim(
                    "UPDATE calendar_subscriptions s
                    SET updated_at=greatest(clock_timestamp(),s.updated_at+interval '1 microsecond')
                   FROM calendars c JOIN mailboxes m ON m.id=c.mailbox_id
                  WHERE s.id=$1 AND s.calendar_id=$2 AND s.url=$3
                    AND c.id=s.calendar_id AND m.user_id=s.user_id
                 RETURNING s.id,s.calendar_id,s.user_id,c.mailbox_id,s.updated_at::text,s.url,
                           ''::text,''::text",
                    &[
                        (&id, Type::INT8),
                        (&calendar, Type::INT8),
                        (&url, Type::TEXT),
                    ],
                )
                .await?;
            Ok(rows.pop())
        })
    }

    fn apply_refresh<'a>(
        &'a self,
        sub: &'a DueSubscription,
        events_json: &'a str,
        etag: &'a [u8],
        last_modified: &'a [u8],
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let snapshot = Snapshot {
                json: events_json,
                etag: std::str::from_utf8(etag).map_err(|e| e.to_string())?,
                last_modified: std::str::from_utf8(last_modified).map_err(|e| e.to_string())?,
            };
            self.settle(sub, Some(snapshot), "ok", "").await
        })
    }

    fn record_status<'a>(
        &'a self,
        sub: &'a DueSubscription,
        status: &'a str,
        message: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(self.settle(sub, None, status, message))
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
