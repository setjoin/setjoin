//! Thin gateway adapter for webhook delivery executor and workers (#302) over `setjoin_platform::webhook`.
use setjoin_contracts::command::CommitObservation;
use setjoin_pg::{commit_failure_observation, Type, WorkerPool, WorkerTx};
use setjoin_platform::webhook::{
    BoxFuture, DeliveryLease, DeliveryOutcome, DeliveryTarget, DispatcherRunner, DurableClaim,
    PublicationWorkerRunner, RetryWorkerRunner, WebhookStore, WebhookTxHandle,
};
pub use setjoin_platform::webhook::{
    CloudEvent, DELIVERY_TIMEOUT, PUBLICATIONS, RETRY, RETRY_TICK,
};
use setjoin_platform::webhook_secret::{SecretCodec, NOT_CONFIGURED};
use std::{future::Future, sync::Arc, time::Duration};

/// Sealed subscription signing secret loader (no plaintext fallback or lazy re-seal).
async fn load_subscription_secret(
    pool: &WorkerPool,
    codec: Option<&SecretCodec>,
    subscription: i64,
) -> Result<String, String> {
    let codec = codec.ok_or_else(|| NOT_CONFIGURED.to_string())?;
    let mut tx = pool
        .begin_repeatable_read_only()
        .await
        .map_err(|e| format!("webhook: load signing secret: {}", e.message))?;
    let rows = match tx
        .query(
            "SELECT secret_enc, secret_key_id \
             FROM webhook_subscriptions WHERE id = $1",
            &[(&subscription, Type::INT8)],
        )
        .await
    {
        Ok(rows) => rows,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(format!("webhook: load signing secret: {}", e.message));
        }
    };
    tx.commit()
        .await
        .map_err(|e| format!("webhook: load signing secret: {}", e.message))?;
    let Some(row) = rows.first() else {
        return Err(format!("webhook: subscription {subscription} not found"));
    };
    let envelope: Option<Vec<u8>> = row
        .try_get(0)
        .map_err(|e| format!("webhook: load signing secret: {e}"))?;
    let key_id: Option<String> = row
        .try_get(1)
        .map_err(|e| format!("webhook: load signing secret: {e}"))?;
    let Some(envelope) = envelope else {
        return Err(format!(
            "webhook: subscription {subscription} holds no usable signing secret"
        ));
    };
    let Some(key_id) = key_id else {
        return Err("webhook: signing secret envelope missing key id".into());
    };
    codec.open(&envelope, &key_id)
}

pub fn pool_timeouts() -> setjoin_pg::Timeouts {
    setjoin_pg::Timeouts {
        pool_wait: Duration::from_secs(6),
        create: Duration::from_secs(6),
        statement: Duration::from_secs(10),
    }
}

enum Arg {
    I8(i64),
    I4(i32),
    OptI8(Option<i64>),
    Text(String),
    OptText(Option<String>),
}

impl Arg {
    fn param(&self) -> setjoin_pg::Param<'_> {
        match self {
            Arg::I8(v) => (v, Type::INT8),
            Arg::I4(v) => (v, Type::INT4),
            Arg::OptI8(v) => (v, Type::INT8),
            Arg::Text(v) => (v, Type::TEXT),
            Arg::OptText(v) => (v, Type::TEXT),
        }
    }
}

struct GatewayWebhookTx(WorkerTx);

impl WebhookTxHandle for GatewayWebhookTx {
    fn commit(self: Box<Self>) -> BoxFuture<'static, Result<(), String>> {
        Box::pin(async move { self.0.commit().await.map_err(|e| e.message) })
    }
    fn rollback(self: Box<Self>) -> BoxFuture<'static, ()> {
        Box::pin(async move {
            let _ = self.0.rollback().await;
        })
    }
}

struct GatewayWebhookStore(WorkerPool, Option<SecretCodec>);

/// Bind the worker credential to the same storage interface used by dispatch.
pub fn webhook_store(pool: WorkerPool, codec: Option<SecretCodec>) -> impl WebhookStore {
    GatewayWebhookStore(pool, codec)
}

impl GatewayWebhookStore {
    async fn query_ro(&self, sql: &str, params: Vec<Arg>) -> Result<Vec<setjoin_pg::Row>, String> {
        let mut tx = self
            .0
            .begin_repeatable_read_only()
            .await
            .map_err(|e| e.message)?;
        let refs: Vec<setjoin_pg::Param<'_>> = params.iter().map(Arg::param).collect();
        let rows = match tx.query(sql, &refs).await {
            Ok(rows) => rows,
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(e.message);
            }
        };
        tx.commit().await.map_err(|e| e.message)?;
        Ok(rows)
    }

    async fn query(&self, sql: &str, params: Vec<Arg>) -> Result<Vec<setjoin_pg::Row>, String> {
        let mut tx = self.0.begin_read_write().await.map_err(|e| e.message)?;
        let refs: Vec<setjoin_pg::Param<'_>> = params.iter().map(Arg::param).collect();
        let rows = match tx.query(sql, &refs).await {
            Ok(rows) => rows,
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(e.message);
            }
        };
        tx.commit().await.map_err(|e| e.message)?;
        Ok(rows)
    }
}

async fn settle(
    tx: &mut WorkerTx,
    lease: &DeliveryLease,
    outcome: &DeliveryOutcome<'_>,
) -> Result<bool, String> {
    let rows = tx.query(
        "SELECT public.webhook_delivery_settle($1,$2::text::uuid,$3,$4,$5,$6,$7,$8,$9::text::uuid,$10)",
        &[
            (&lease.id, Type::INT8),
            (&lease.owner, Type::TEXT),
            (&outcome.succeeded, Type::BOOL),
            (&outcome.retryable, Type::BOOL),
            (&outcome.code, Type::INT4),
            (&outcome.body, Type::TEXT),
            (&outcome.latency, Type::INT4),
            (&outcome.error, Type::TEXT),
            (&lease.operation, Type::TEXT),
            (&lease.legacy, Type::BOOL),
        ],
    ).await.map_err(|e| e.message)?;
    let [row] = rows.as_slice() else {
        return Err("unexpected webhook settlement count".into());
    };
    row.try_get(0).map_err(|e| e.to_string())
}

/// An interrupted COMMIT may still hold the delivery lock. A new READ
/// COMMITTED snapshot after the wait sees its marker and terminal state.
/// Only our original, live claim with no marker can repeat local settlement.
async fn resolve_settlement(
    tx: &mut WorkerTx,
    lease: &DeliveryLease,
    outcome: &DeliveryOutcome<'_>,
) -> Result<bool, String> {
    let rows = tx
        .query(
            "SELECT status='success' AND response_code=$5 AND lease_owner IS NULL,
                COALESCE(lease_owner=$2::text::uuid AND lease_expires_at>clock_timestamp(),false),
                public.webhook_delivery_payload(d)::text
           FROM webhook_deliveries d
          WHERE d.id=$1 AND public.webhook_delivery_operation(d)=$3::text::uuid
            AND d.attempt=$4
          FOR UPDATE",
            &[
                (&lease.id, Type::INT8),
                (&lease.owner, Type::TEXT),
                (&lease.operation, Type::TEXT),
                (&lease.attempt, Type::INT4),
                (&outcome.code, Type::INT4),
            ],
        )
        .await
        .map_err(|e| e.message)?;
    let [row] = rows.as_slice() else {
        return Err("webhook claim changed during settlement".into());
    };
    let complete: bool = row.try_get(0).map_err(|e| e.to_string())?;
    let live: bool = row.try_get(1).map_err(|e| e.to_string())?;
    let payload: String = row.try_get(2).map_err(|e| e.to_string())?;
    let (family, dispatch) = setjoin_pg::WEBHOOK_DISPATCH;
    let receipts = tx
        .query(
            "SELECT 1 FROM public.rust_operation_receipts
              WHERE operation_id=$1::text::uuid AND payload_digest=$2::text::uuid
                AND family=$3 AND command=$4",
            &[
                (&lease.operation, Type::TEXT),
                (&payload, Type::TEXT),
                (&family, Type::TEXT),
                (&dispatch, Type::TEXT),
            ],
        )
        .await
        .map_err(|e| e.message)?;
    match (complete, live, receipts.len()) {
        (true, false, 1) => Ok(true),
        (false, true, 0) => settle(tx, lease, outcome).await,
        _ => Err("webhook settlement is inconclusive".into()),
    }
}

fn admit_attempt(lease: &DeliveryLease, current_attempt: i32) -> Option<DeliveryLease> {
    (lease.attempt == current_attempt).then(|| lease.clone())
}

fn confirm_publication_failure(acknowledged: Option<bool>) -> Result<(), String> {
    match acknowledged {
        Some(true) => Ok(()),
        Some(false) => Err("webhook publication lease lost".into()),
        None => Err("invalid webhook publication completion result".into()),
    }
}

impl WebhookStore for GatewayWebhookStore {
    fn load_subscription_secret<'a>(
        &'a self,
        subscription: i64,
    ) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(load_subscription_secret(
            &self.0,
            self.1.as_ref(),
            subscription,
        ))
    }

    fn matching_subscriptions<'a>(
        &'a self,
        types_json: &'a str,
        user: Option<i64>,
        mailbox: Option<i64>,
    ) -> BoxFuture<'a, Result<Vec<(i64, String)>, String>> {
        Box::pin(async move {
            let mut sql = String::from(
                "SELECT id,url FROM webhook_subscriptions WHERE is_active=TRUE AND event_types @> $1::jsonb",
            );
            let mut params: Vec<Arg> = vec![Arg::Text(types_json.to_owned())];
            match (user, mailbox) {
                (Some(user), Some(mailbox)) => {
                    sql.push_str(
                        " AND EXISTS (SELECT 1 FROM mailboxes WHERE id=$3 AND user_id=$2) \
                         AND (scope='organization' OR (scope='self' AND user_id=$2))",
                    );
                    params.push(Arg::I8(user));
                    params.push(Arg::I8(mailbox));
                }
                (Some(user), None) => {
                    sql.push_str(" AND (scope='organization' OR (scope='self' AND user_id=$2))");
                    params.push(Arg::I8(user));
                }
                _ => sql.push_str(" AND scope='organization'"),
            }
            sql.push_str(" ORDER BY id");
            let rows = self.query_ro(&sql, params).await?;
            rows.iter()
                .map(|row| {
                    let id = row.try_get(0).map_err(|e| e.to_string())?;
                    let url = row.try_get(1).map_err(|e| e.to_string())?;
                    Ok((id, url))
                })
                .collect()
        })
    }

    fn enqueue_durable_deliveries<'a>(
        &'a self,
        types_json: &'a str,
        event_id: &'a str,
        event_type: &'a str,
        body: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            // The shared insert guard suppresses accepted retries. Also check
            // the winner of a concurrent insert under the unique key lock.
            self.query(
                "INSERT INTO webhook_deliveries AS d
                    (subscription_id,event_id,event_type,request_body,attempt,status)
                 SELECT s.id,$2,$3,$4::text::jsonb,0,'pending'
                   FROM webhook_subscriptions s WHERE is_active AND scope='organization'
                    AND event_types @> $1::text::jsonb ORDER BY s.id
                 ON CONFLICT (subscription_id,event_id) DO UPDATE
                   SET request_body = CASE WHEN public.webhook_delivery_payload(d) = public.webhook_delivery_payload(EXCLUDED)
                                           THEN d.request_body ELSE EXCLUDED.request_body END,
                       event_type = CASE WHEN public.webhook_delivery_payload(d) = public.webhook_delivery_payload(EXCLUDED)
                                         THEN d.event_type ELSE EXCLUDED.event_type END",
                vec![Arg::Text(types_json.to_owned()),Arg::Text(event_id.to_owned()),
                     Arg::Text(event_type.to_owned()),Arg::Text(body.to_owned())],
            ).await?;
            Ok(())
        })
    }

    fn claim_durable_tx<'a>(
        &'a self,
        worker_id: &'a str,
        reserved: i32,
        event_id: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Option<DurableClaim>, String>> {
        Box::pin(async move {
            let mut tx = self.0.begin_read_write().await.map_err(|e| e.message)?;
            let filter: Option<String> = event_id.map(str::to_owned);
            let args = [
                Arg::Text(worker_id.to_owned()),
                Arg::I4(reserved),
                Arg::OptText(filter),
            ];
            let refs: Vec<setjoin_pg::Param<'_>> = args.iter().map(Arg::param).collect();
            let rows = match tx
                .query(
                    "SELECT webhook_delivery_claim($1::text::uuid,$2::int,$3::text)::text",
                    &refs,
                )
                .await
            {
                Ok(rows) => rows,
                Err(e) => {
                    let _ = tx.rollback().await;
                    return Err(e.message);
                }
            };
            match rows.first().map(|r| r.try_get::<_, String>(0)) {
                Some(Ok(raw)) => Ok(Some((
                    raw,
                    Box::new(GatewayWebhookTx(tx)) as Box<dyn WebhookTxHandle>,
                ))),
                Some(Err(e)) => {
                    let _ = tx.rollback().await;
                    Err(e.to_string())
                }
                None => {
                    let _ = tx.rollback().await;
                    Ok(None)
                }
            }
        })
    }

    fn admit_delivery<'a>(
        &'a self,
        target: DeliveryTarget<'a>,
        lease: Option<&'a DeliveryLease>,
    ) -> BoxFuture<'a, Result<Option<DeliveryLease>, String>> {
        Box::pin(async move {
            let mut params = vec![
                Arg::I8(target.subscription),
                Arg::Text(target.url.to_owned()),
                Arg::Text(target.event_id.to_owned()),
                Arg::Text(target.event_type.to_owned()),
                Arg::Text(target.body.to_owned()),
            ];
            if let Some(lease) = lease {
                // A task can wait in the executor longer than a lease. Check it
                // again before network I/O without holding any database locks.
                params.extend([
                    Arg::I8(lease.id),
                    Arg::Text(lease.owner.clone()),
                    Arg::Text(lease.operation.clone()),
                ]);
                let rows = self
                    .query_ro(
                        "SELECT d.attempt::int FROM webhook_deliveries d
                       JOIN webhook_subscriptions s ON s.id=d.subscription_id
                      WHERE s.id=$1 AND s.is_active AND s.url=$2 AND d.event_id=$3
                        AND d.event_type=$4 AND d.request_body=$5::text::jsonb
                        AND d.id=$6 AND d.lease_owner=$7::text::uuid
                        AND d.lease_expires_at>clock_timestamp()
                        AND public.webhook_delivery_operation(d)=$8::text::uuid
                        AND NOT EXISTS (
                          SELECT 1 FROM public.rust_operation_receipts r
                           WHERE r.operation_id=$8::text::uuid
                             AND r.family='webhook' AND r.command='dispatch')",
                        params,
                    )
                    .await?;
                let [row] = rows.as_slice() else {
                    return Ok(None);
                };
                let attempt = row.try_get(0).map_err(|e| e.to_string())?;
                return Ok(admit_attempt(lease, attempt));
            }
            // A unique (subscription,event) reservation prevents two dispatchers
            // from POSTing the same legacy event or overwriting a durable claim.
            params.extend([Arg::OptI8(target.user), Arg::OptI8(target.mailbox)]);
            let rows = self.query(
                "INSERT INTO webhook_deliveries AS d
                    (subscription_id,event_id,event_type,request_body,attempt,status,lease_owner,lease_expires_at)
                 SELECT s.id,$3,$4,$5::text::jsonb,1,'pending',gen_random_uuid(),clock_timestamp()+interval '45 seconds'
                   FROM webhook_subscriptions s
                  WHERE s.id=$1 AND s.is_active AND s.url=$2 AND s.event_types @> jsonb_build_array($4::text)
                    AND (s.scope='organization' OR (s.scope='self' AND s.user_id=$6))
                    AND ($7::bigint IS NULL OR EXISTS (SELECT 1 FROM mailboxes WHERE id=$7 AND user_id=$6))
                 ON CONFLICT (subscription_id,event_id) DO UPDATE
                   SET request_body = CASE WHEN public.webhook_delivery_payload(d) = public.webhook_delivery_payload(EXCLUDED)
                                           THEN d.request_body ELSE EXCLUDED.request_body END,
                       event_type = CASE WHEN public.webhook_delivery_payload(d) = public.webhook_delivery_payload(EXCLUDED)
                                         THEN d.event_type ELSE EXCLUDED.event_type END
                 RETURNING d.id,d.lease_owner::text,public.webhook_delivery_operation(d)::text,
                           (d.xmax = 0) AS inserted",
                params,
            ).await?;
            match rows.as_slice() {
                [] => Ok(None),
                // A matching winner keeps its own lease, which may be NULL.
                [row] if !row.try_get::<_, bool>(3).map_err(|e| e.to_string())? => Ok(None),
                [row] => Ok(Some(DeliveryLease {
                    id: row.try_get(0).map_err(|e| e.to_string())?,
                    owner: row.try_get(1).map_err(|e| e.to_string())?,
                    operation: row.try_get(2).map_err(|e| e.to_string())?,
                    legacy: true,
                    attempt: 1,
                })),
                _ => Err("unexpected webhook admission count".into()),
            }
        })
    }

    fn settle_delivery<'a>(
        &'a self,
        lease: &'a DeliveryLease,
        outcome: DeliveryOutcome<'a>,
    ) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            let mut tx = self.0.begin_read_write().await.map_err(|e| e.message)?;
            match settle(&mut tx, lease, &outcome).await {
                Ok(true) => {}
                refused => {
                    let _ = tx.rollback().await;
                    return refused;
                }
            }
            match tx.commit().await {
                Ok(()) => return Ok(true),
                Err(e)
                    if !outcome.succeeded
                        || !(200..=299).contains(&outcome.code)
                        || commit_failure_observation(e.sqlstate.as_deref())
                            == CommitObservation::RolledBack =>
                {
                    return Err(e.message)
                }
                Err(_) => {}
            }

            let mut fresh = self
                .0
                .begin_read_committed_write_bounded(Duration::from_secs(2))
                .await
                .map_err(|e| e.message)?;
            match resolve_settlement(&mut fresh, lease, &outcome).await {
                Ok(true) => fresh.commit().await.map(|_| true).map_err(|e| e.message),
                unresolved => {
                    let _ = fresh.rollback().await;
                    unresolved
                }
            }
        })
    }

    fn claim_publications<'a>(
        &'a self,
        worker_id: &'a str,
        limit: i32,
    ) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            let rows = self
                .query(
                    "SELECT webhook_publication_claim($1::text::uuid,$2::int)::text",
                    vec![Arg::Text(worker_id.to_owned()), Arg::I4(limit)],
                )
                .await?;
            Ok(rows
                .first()
                .and_then(|r| r.try_get::<_, String>(0).ok())
                .unwrap_or_default())
        })
    }

    fn fail_publication<'a>(
        &'a self,
        pub_id: i64,
        worker_id: &'a str,
        error: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let rows = self
                .query(
                    "SELECT webhook_publication_complete($1,$2::text::uuid,false,$3)",
                    vec![
                        Arg::I8(pub_id),
                        Arg::Text(worker_id.to_owned()),
                        Arg::Text(error.to_owned()),
                    ],
                )
                .await?;
            confirm_publication_failure(match rows.as_slice() {
                [row] => row.try_get(0).ok(),
                _ => None,
            })
        })
    }

    fn fanout_and_complete_publication<'a>(
        &'a self,
        pub_id: i64,
        worker_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            self.query(
                "SELECT webhook_publication_fanout($1,$2::text::uuid)::bigint",
                vec![Arg::I8(pub_id), Arg::Text(worker_id.to_owned())],
            )
            .await?;
            let rows = self
                .query(
                    "SELECT webhook_publication_complete($1,$2::text::uuid,true,NULL)",
                    vec![Arg::I8(pub_id), Arg::Text(worker_id.to_owned())],
                )
                .await?;
            match rows.first().map(|r| r.try_get::<_, bool>(0)) {
                Some(Ok(true)) => Ok(true),
                Some(Ok(false)) | None => Ok(false),
                Some(Err(e)) => Err(e.to_string()),
            }
        })
    }

    fn prune_publications(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.query("SELECT webhook_publication_prune(30,500)", vec![])
                .await?;
            Ok(())
        })
    }
}

#[derive(Clone)]
pub struct Dispatcher(DispatcherRunner);

impl Dispatcher {
    pub fn new(pool: WorkerPool, codec: Option<SecretCodec>) -> Self {
        Self(DispatcherRunner::with_client(
            Arc::new(webhook_store(pool, codec)),
            setjoin_authz::ssrf::safe_http_client(DELIVERY_TIMEOUT),
            true,
        ))
    }

    /// Test seam: the client may dial loopback receivers (the oracle's fakes).
    pub fn unguarded_for_tests(pool: WorkerPool, codec: Option<SecretCodec>) -> Self {
        setjoin_tls::install_default_provider();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .timeout(DELIVERY_TIMEOUT)
            .build()
            .expect("webhook client");
        Self(DispatcherRunner::with_client(
            Arc::new(webhook_store(pool, codec)),
            client,
            false,
        ))
    }

    pub async fn shutdown(&self) {
        self.0.shutdown().await;
    }

    pub async fn quiesce(&self) {
        self.0.quiesce().await;
    }

    pub async fn dispatch(&self, event: &CloudEvent) {
        self.0.dispatch(event).await;
    }

    pub async fn dispatch_for_user(&self, subject_user: i64, event: &CloudEvent) {
        self.0.dispatch_for_user(subject_user, event).await;
    }

    pub async fn dispatch_for_mailbox(&self, subject_user: i64, mailbox: i64, event: &CloudEvent) {
        self.0
            .dispatch_for_mailbox(subject_user, mailbox, event)
            .await;
    }

    pub async fn enqueue_durable(&self, event: &CloudEvent) -> Result<(), String> {
        self.0.enqueue_durable(event).await
    }

    pub async fn deliver_pending_event(&self, event_id: &str) {
        self.0.deliver_pending_event(event_id).await;
    }

    pub async fn retry_pending(&self) {
        self.0.retry_pending().await;
    }
}

pub struct RetryWorker(RetryWorkerRunner);

impl RetryWorker {
    pub fn new(dispatcher: Dispatcher) -> Self {
        Self(RetryWorkerRunner::new(dispatcher.0))
    }
    pub async fn tick(&self) {
        self.0.tick().await;
    }
    pub async fn run_until(self, stop: impl Future<Output = ()> + Send) {
        self.0.run_until(stop).await;
    }
}

pub struct PublicationWorker(PublicationWorkerRunner);

impl PublicationWorker {
    pub fn new(dispatcher: Dispatcher) -> Self {
        Self(PublicationWorkerRunner::new(dispatcher.0))
    }
    pub async fn tick(&self) {
        self.0.tick().await;
    }
    pub async fn run_until(self, stop: impl Future<Output = ()> + Send) {
        self.0.run_until(stop).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reclaimed_delivery_rejects_the_previous_attempt_even_for_the_same_owner() {
        let lease = DeliveryLease {
            id: 1,
            owner: "worker".into(),
            operation: "event".into(),
            legacy: false,
            attempt: 2,
        };
        assert!(admit_attempt(&lease, 2).is_some());
        assert!(admit_attempt(&lease, 3).is_none());
    }

    #[test]
    fn failed_publication_requires_confirmed_settlement() {
        assert_eq!(confirm_publication_failure(Some(true)), Ok(()));
        assert!(confirm_publication_failure(Some(false)).is_err());
        assert!(confirm_publication_failure(None).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_claim_gives_up_its_turn() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = silent.local_addr().unwrap().port();
        let hold = tokio::spawn(async move {
            let mut open = Vec::new();
            while let Ok((conn, _)) = silent.accept().await {
                open.push(conn);
            }
        });
        let pool = WorkerPool::from_dsn_with(
            &format!("postgres://u:p@127.0.0.1:{port}/d"),
            2,
            setjoin_pg::Timeouts {
                pool_wait: Duration::from_secs(10),
                create: Duration::from_secs(10),
                statement: Duration::from_secs(10),
            },
        )
        .unwrap();
        let dispatcher = Dispatcher::unguarded_for_tests(pool, None);
        let started = tokio::time::Instant::now();
        let (first, second) = tokio::join!(
            dispatcher.0.claim_durable(None),
            dispatcher.0.claim_durable(None)
        );
        assert_eq!((first, second), (0, 0));
        let elapsed = started.elapsed();
        let claim_timeout = setjoin_platform::webhook::CLAIM_TIMEOUT;
        assert!(
            elapsed >= claim_timeout * 2 && elapsed < claim_timeout * 2 + Duration::from_secs(1),
            "the claims take turns and each stalled claim is bounded by one timeout: {elapsed:?}"
        );
        hold.abort();
    }

    #[tokio::test]
    async fn load_subscription_secret_fails_closed_without_codec_or_db() {
        let pool =
            WorkerPool::from_dsn("postgres://u:p@127.0.0.1:1/db?connect_timeout=1", 1).unwrap();
        assert!(load_subscription_secret(&pool, None, 1).await.is_err());
        let codec = setjoin_platform::webhook_secret::SecretCodec::new(
            b"secret-key",
            setjoin_config_secret::CryptoProfile::Standard,
        );
        assert!(load_subscription_secret(&pool, Some(&codec), 1)
            .await
            .is_err());

        let raw_ev = CloudEvent::with_raw_data(
            "evt_r",
            "s",
            "k",
            "2026-10-01T00:00:00Z",
            Some(r#"{"b":2}"#),
        );
        assert!(raw_ev.marshal().contains(r#""data":{"b":2}"#));
        let null_ev = CloudEvent::with_raw_data("evt_n", "s", "k", "2026-10-01T00:00:00Z", None);
        assert!(null_ev.marshal().contains(r#""data":null"#));

        let disp = Dispatcher::new(pool.clone(), Some(codec));
        disp.retry_pending().await;
        PublicationWorker::new(disp.clone()).tick().await;
        RetryWorker::new(disp).tick().await;
    }
}
