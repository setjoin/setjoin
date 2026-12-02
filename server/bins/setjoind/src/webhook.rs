//! Thin gateway adapter for webhook delivery executor and workers (#302) over `setjoin_platform::webhook`.
use setjoin_pg::{Type, WorkerPool, WorkerTx};
pub use setjoin_platform::webhook::{
    safe_http_client, CloudEvent, DELIVERY_TIMEOUT, PUBLICATIONS, RETRY, RETRY_TICK,
};
use setjoin_platform::webhook::{
    BoxFuture, DispatcherRunner, PublicationWorkerRunner, RetryWorkerRunner, WebhookStore,
    WebhookTxHandle,
};
use setjoin_platform::webhook_secret::{SecretCodec, NOT_CONFIGURED};
use std::{future::Future, sync::Arc, time::Duration};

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
    Bool(bool),
    Text(String),
    OptText(Option<String>),
}

impl Arg {
    fn param(&self) -> setjoin_pg::Param<'_> {
        match self {
            Arg::I8(v) => (v, Type::INT8),
            Arg::I4(v) => (v, Type::INT4),
            Arg::Bool(v) => (v, Type::BOOL),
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

struct GatewayWebhookStore(WorkerPool);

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

impl WebhookStore for GatewayWebhookStore {
    fn load_subscription_secret<'a>(
        &'a self,
        codec: Option<&'a SecretCodec>,
        subscription: i64,
    ) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            let codec = codec.ok_or_else(|| NOT_CONFIGURED.to_string())?;
            let mut tx = self
                .0
                .begin_repeatable_read_only()
                .await
                .map_err(|e| format!("webhook: load signing secret: {}", e.message))?;
            let rows = match tx
                .query(
                    "SELECT secret, prev_secret, secret_enc, secret_key_id, prev_secret_enc, prev_secret_key_id \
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
            let legacy: Option<String> = row
                .try_get(0)
                .map_err(|e| format!("webhook: load signing secret: {e}"))?;
            let prev_legacy: Option<String> = row
                .try_get(1)
                .map_err(|e| format!("webhook: load signing secret: {e}"))?;
            let envelope: Option<Vec<u8>> = row
                .try_get(2)
                .map_err(|e| format!("webhook: load signing secret: {e}"))?;
            let key_id: Option<String> = row
                .try_get(3)
                .map_err(|e| format!("webhook: load signing secret: {e}"))?;
            let prev_envelope: Option<Vec<u8>> = row
                .try_get(4)
                .map_err(|e| format!("webhook: load signing secret: {e}"))?;
            if let Some(envelope) = envelope {
                let Some(key_id) = key_id else {
                    return Err("webhook: signing secret envelope missing key id".into());
                };
                return codec.open(&envelope, &key_id);
            }
            let Some(secret) = legacy else {
                return Err(format!(
                    "webhook: subscription {subscription} holds no usable signing secret"
                ));
            };
            let sealed = codec.seal(&secret);
            let mut sealed_prev: Option<Vec<u8>> = None;
            let mut seal_ok = sealed.is_ok();
            if seal_ok && prev_envelope.is_none() {
                if let Some(prev) = &prev_legacy {
                    match codec.seal(prev) {
                        Ok(bytes) => sealed_prev = Some(bytes),
                        Err(_) => seal_ok = false,
                    }
                }
            }
            if let (true, Ok(sealed)) = (seal_ok, sealed) {
                let prev_key: Option<&str> = sealed_prev.as_ref().map(|_| codec.active_key_id());
                if let Ok(mut tx) = self.0.begin_read_write().await {
                    let res = tx
                        .execute(
                            "UPDATE webhook_subscriptions \
                                SET secret_enc = $2, secret_key_id = $3, secret = NULL, \
                                    prev_secret_enc = COALESCE(prev_secret_enc, $5), \
                                    prev_secret_key_id = COALESCE(prev_secret_key_id, $7), \
                                    prev_secret = NULL \
                              WHERE id = $1 AND secret = $4 AND secret_enc IS NULL \
                                AND prev_secret IS NOT DISTINCT FROM $6",
                            &[
                                (&subscription, Type::INT8),
                                (&sealed, Type::BYTEA),
                                (&codec.active_key_id(), Type::TEXT),
                                (&secret, Type::TEXT),
                                (&sealed_prev, Type::BYTEA),
                                (&prev_legacy, Type::TEXT),
                                (&prev_key, Type::TEXT),
                            ],
                        )
                        .await;
                    match res {
                        Ok(_) => {
                            if let Err(e) = tx.commit().await {
                                eprintln!("webhook: secret seal commit failed for subscription {subscription}: {}", e.message);
                            }
                        }
                        Err(_) => {
                            let _ = tx.rollback().await;
                        }
                    }
                }
            }
            Ok(secret)
        })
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
            let mut out = Vec::new();
            for row in &rows {
                if let (Ok(id), Ok(url)) = (row.try_get::<_, i64>(0), row.try_get::<_, String>(1)) {
                    out.push((id, url));
                }
            }
            Ok(out)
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
            let rows = self
                .query(
                    "SELECT id FROM webhook_subscriptions WHERE is_active=TRUE AND scope='organization' \
                     AND event_types @> $1::jsonb ORDER BY id",
                    vec![Arg::Text(types_json.to_owned())],
                )
                .await?;
            for row in &rows {
                let id: i64 = row.try_get(0).map_err(|e| e.to_string())?;
                self.query(
                    "INSERT INTO webhook_deliveries(subscription_id,event_id,event_type,request_body,attempt,status) \
                     VALUES($1,$2,$3,$4::text::jsonb,0,'pending') \
                     ON CONFLICT(subscription_id,event_id) DO UPDATE SET event_type=webhook_deliveries.event_type \
                     RETURNING status,attempt",
                    vec![
                        Arg::I8(id),
                        Arg::Text(event_id.to_owned()),
                        Arg::Text(event_type.to_owned()),
                        Arg::Text(body.to_owned()),
                    ],
                )
                .await?;
            }
            Ok(())
        })
    }

    fn claim_durable_tx<'a>(
        &'a self,
        worker_id: &'a str,
        reserved: i32,
        event_id: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Option<(String, Box<dyn WebhookTxHandle>)>, String>> {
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

    fn complete_durable<'a>(
        &'a self,
        delivery: i64,
        worker_id: &'a str,
        succeeded: bool,
        retryable: bool,
        code: i32,
        body: &'a str,
        latency: i32,
        error: &'a str,
    ) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            let rows = self
                .query(
                    "SELECT webhook_delivery_complete($1,$2::text::uuid,$3,$4,$5,$6,$7,$8)",
                    vec![
                        Arg::I8(delivery),
                        Arg::Text(worker_id.to_owned()),
                        Arg::Bool(succeeded),
                        Arg::Bool(retryable),
                        Arg::I4(code),
                        Arg::Text(body.to_owned()),
                        Arg::I4(latency),
                        Arg::Text(error.to_owned()),
                    ],
                )
                .await?;
            Ok(rows
                .first()
                .is_some_and(|r| r.try_get::<_, bool>(0).unwrap_or(false)))
        })
    }

    fn log_delivery<'a>(
        &'a self,
        sub: i64,
        event_id: &'a str,
        event_type: &'a str,
        body: &'a str,
        code: i32,
        resp_body: &'a str,
        latency: i32,
        attempt: i32,
        status: &'a str,
        error: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.query(
                "INSERT INTO webhook_deliveries (subscription_id, event_id, event_type, request_body, response_code, response_body, latency_ms, attempt, status, error_message, completed_at) \
                 VALUES ($1,$2,$3,$4::text::jsonb,$5,$6,$7,$8,$9,$10,now()) \
                 ON CONFLICT (subscription_id,event_id) DO UPDATE SET \
                   attempt=EXCLUDED.attempt,status=EXCLUDED.status,response_code=EXCLUDED.response_code, \
                   response_body=EXCLUDED.response_body,latency_ms=EXCLUDED.latency_ms, \
                   error_message=EXCLUDED.error_message,completed_at=EXCLUDED.completed_at \
                 WHERE webhook_deliveries.status IN ('pending','failed') \
                   AND webhook_deliveries.attempt<EXCLUDED.attempt \
                 RETURNING id",
                vec![
                    Arg::I8(sub),
                    Arg::Text(event_id.to_owned()),
                    Arg::Text(event_type.to_owned()),
                    Arg::Text(body.to_owned()),
                    Arg::I4(code),
                    Arg::Text(resp_body.to_owned()),
                    Arg::I4(latency),
                    Arg::I4(attempt),
                    Arg::Text(status.to_owned()),
                    Arg::Text(error.to_owned()),
                ],
            )
            .await?;
            Ok(())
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
            self.query(
                "SELECT webhook_publication_complete($1,$2::text::uuid,false,$3)",
                vec![
                    Arg::I8(pub_id),
                    Arg::Text(worker_id.to_owned()),
                    Arg::Text(error.to_owned()),
                ],
            )
            .await?;
            Ok(())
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
        Self(DispatcherRunner::new(
            Arc::new(GatewayWebhookStore(pool)),
            codec,
        ))
    }

    pub fn unguarded_for_tests(pool: WorkerPool, codec: Option<SecretCodec>) -> Self {
        Self(DispatcherRunner::unguarded_for_tests(
            Arc::new(GatewayWebhookStore(pool)),
            codec,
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
}
