//! Thin gateway adapter for `spam-trainer`; domain logic lives in
//! `setjoin_mail_security::worker::spam_trainer`.

use crate::blob_store::S3Store;
use setjoin_contracts::json::Object;
use setjoin_mail_security::http::input::SpamTrain;
use setjoin_mail_security::worker::spam_trainer::{
    BoxFuture, SpamModelRecord, SpamTrainerObjectStore, SpamTrainerRunner, SpamTrainerStore,
};
use setjoin_pg::{Type, WorkerPool};
use std::{future::Future, time::Duration};

pub use setjoin_mail_security::worker::spam_trainer::{
    CHANNEL, INTERVAL, MAX_BATCH, MAX_MESSAGE_BYTES, MAX_QUEUE, NAME,
};

struct GatewaySpamTrainerStore(WorkerPool);

impl SpamTrainerStore for GatewaySpamTrainerStore {
    fn load_model(&self, user: i64) -> BoxFuture<'_, Result<Option<SpamModelRecord>, String>> {
        Box::pin(async move {
            let mut tx = self
                .0
                .begin_repeatable_read_only()
                .await
                .map_err(|e| e.message)?;
            let rows = match tx
                .query(
                    "SELECT model_bytes, disabled FROM user_spam_model WHERE user_id = $1",
                    &[(&user, Type::INT8)],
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
            let Some(row) = rows.first() else {
                return Ok(Some(SpamModelRecord {
                    bytes: Vec::new(),
                    disabled: false,
                }));
            };
            Ok(Some(SpamModelRecord {
                bytes: row.try_get(0).map_err(|e| e.to_string())?,
                disabled: row.try_get(1).map_err(|e| e.to_string())?,
            }))
        })
    }

    fn save_model<'a>(
        &'a self,
        user: i64,
        bytes: &'a [u8],
        expect: &'a [u8],
        trained: i32,
    ) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            let mut tx = self.0.begin_read_write().await.map_err(|e| e.message)?;
            let saved =
                if expect.is_empty() {
                    tx.execute(
                    "INSERT INTO user_spam_model (user_id, model_bytes, sample_count, trained_at) \
                     VALUES ($1, $2, $3, now()) \
                     ON CONFLICT (user_id) DO UPDATE SET \
                       model_bytes = EXCLUDED.model_bytes, \
                       sample_count = EXCLUDED.sample_count, trained_at = now() \
                     WHERE user_spam_model.disabled = FALSE \
                       AND octet_length(user_spam_model.model_bytes) = 0",
                    &[(&user, Type::INT8), (&bytes, Type::BYTEA), (&trained, Type::INT4)],
                )
                .await
                } else {
                    tx.execute(
                        "UPDATE user_spam_model \
                     SET model_bytes = $2, sample_count = sample_count + $4, trained_at = now() \
                     WHERE user_id = $1 AND disabled = FALSE AND model_bytes = $3",
                        &[
                            (&user, Type::INT8),
                            (&bytes, Type::BYTEA),
                            (&expect, Type::BYTEA),
                            (&trained, Type::INT4),
                        ],
                    )
                    .await
                };
            match saved {
                Ok(0) => {
                    tx.commit().await.map_err(|e| e.message)?;
                    Ok(false)
                }
                Ok(_) => {
                    tx.commit().await.map_err(|e| e.message)?;
                    Ok(true)
                }
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(e.message)
                }
            }
        })
    }

    fn message_raw_ref(&self, user: i64, message: i64) -> BoxFuture<'_, Result<String, String>> {
        Box::pin(async move {
            let mut tx = self
                .0
                .begin_repeatable_read_only()
                .await
                .map_err(|e| e.message)?;
            let rows = match tx
                .query(
                    "SELECT m.raw_ref FROM messages m \
                     JOIN mailboxes mb ON mb.id = m.mailbox_id \
                     WHERE m.id = $1 AND mb.user_id = $2",
                    &[(&message, Type::INT8), (&user, Type::INT8)],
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
            let row = rows.first().ok_or("message not owned by training user")?;
            row.try_get(0).map_err(|e| e.to_string())
        })
    }
}

struct GatewaySpamObjectStore(S3Store);

impl SpamTrainerObjectStore for GatewaySpamObjectStore {
    fn fetch_blob<'a>(&'a self, raw_ref: &'a str) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move {
            let mut response = self.0.blob_object(raw_ref).await?;
            if !matches!(response.status().as_u16(), 200 | 206) {
                return Err("unexpected GetObject status".into());
            }
            let modified = response
                .headers()
                .get("last-modified")
                .and_then(|h| h.to_str().ok())
                .ok_or("missing Last-Modified")?;
            if !crate::blob_store::valid_s3_object_date(modified) {
                return Err("invalid Last-Modified".into());
            }
            let mut bytes = Vec::with_capacity(4 << 20);
            while bytes.len() < MAX_MESSAGE_BYTES {
                let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? else {
                    break;
                };
                bytes.extend_from_slice(&chunk[..chunk.len().min(MAX_MESSAGE_BYTES - bytes.len())]);
            }
            Ok(bytes)
        })
    }
}

pub struct SpamTrainer {
    runner: SpamTrainerRunner<GatewaySpamTrainerStore, GatewaySpamObjectStore>,
}

fn decode_notification(payload: &str) -> Result<SpamTrain, serde_json::Error> {
    serde_json::from_str::<Object<SpamTrain>>(payload).map(|event| event.0)
}

impl SpamTrainer {
    pub fn new(pool: WorkerPool, store: Option<S3Store>) -> Self {
        Self {
            runner: SpamTrainerRunner::new(
                GatewaySpamTrainerStore(pool),
                store.map(GatewaySpamObjectStore),
            ),
        }
    }

    pub fn on_notification(&mut self, payload: &str) {
        match decode_notification(payload) {
            Ok(event) => {
                self.runner.collect(event);
            }
            Err(e) => eprintln!("spam trainer: invalid notification: {e}"),
        }
    }

    pub async fn tick(&mut self) {
        self.runner.tick().await;
    }

    pub async fn run_until(self, direct_dsn: String, stop: impl Future<Output = ()> + Send) {
        let (send, receive) = tokio::sync::mpsc::channel::<SpamTrain>(MAX_QUEUE);
        let listen = async move {
            let mut backoff = Duration::from_secs(1);
            loop {
                let connection = tokio::time::timeout(
                    Duration::from_secs(2),
                    setjoin_pg::workers::DirectListener::connect(&direct_dsn, CHANNEL),
                )
                .await;
                let mut listener = match connection {
                    Ok(Ok(listener)) => listener,
                    _ => {
                        eprintln!("spam trainer: direct LISTEN unavailable; retrying: {NAME}");
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(INTERVAL);
                        continue;
                    }
                };
                backoff = Duration::from_secs(1);
                while let Some(notification) = listener.recv().await {
                    match decode_notification(notification.payload()) {
                        Ok(event) => {
                            if send.try_send(event).is_err() {
                                eprintln!("spam trainer: event queue full; dropping event: {NAME}");
                            }
                        }
                        Err(e) => eprintln!("spam trainer: invalid notification: {e}"),
                    }
                }
                let _ = listener.close().await;
                tokio::time::sleep(backoff).await;
            }
        };
        tokio::pin!(stop);
        tokio::select! {
            biased;
            _ = &mut stop => {},
            _ = async { tokio::join!(listen, self.runner.run_with_receiver(receive, std::future::pending::<()>())); } => {},
        }
    }

    pub async fn run_with_hub(
        self,
        hub: setjoin_pg::ListenHub,
        stop: impl Future<Output = ()> + Send,
    ) {
        let (send, receive) = tokio::sync::mpsc::channel::<SpamTrain>(MAX_QUEUE);
        let listen = async move {
            let Ok(mut sub) = hub.subscribe(CHANNEL).await else {
                eprintln!("spam trainer: listen hub unavailable: {NAME}");
                return;
            };
            while let Some(event) = sub.recv().await {
                if let setjoin_pg::ListenEvent::Notification(notification) = event {
                    match decode_notification(&notification.payload) {
                        Ok(event) => {
                            if send.try_send(event).is_err() {
                                eprintln!("spam trainer: event queue full; dropping event: {NAME}");
                            }
                        }
                        Err(e) => eprintln!("spam trainer: invalid notification: {e}"),
                    }
                }
            }
        };
        tokio::pin!(stop);
        tokio::select! {
            biased;
            _ = &mut stop => {},
            _ = async { tokio::join!(listen, self.runner.run_with_receiver(receive, std::future::pending::<()>())); } => {},
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spam_training_requires_a_named_object() {
        let event = decode_notification(r#"{"user_id":1,"message_id":10,"is_spam":true}"#).unwrap();
        assert_eq!(
            (event.user_id, event.message_id, event.is_spam),
            (1, 10, true)
        );
        assert!(decode_notification("[1,10,true]").is_err());
        assert!(
            decode_notification(r#"{"user_id":1,"user_id":2,"message_id":10,"is_spam":true}"#)
                .is_err()
        );
    }

    #[tokio::test]
    async fn spam_trainer_tick_and_load_fail_closed_on_unreachable_pool() {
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
        let mut st = SpamTrainer::new(fast, None);
        assert!(st.runner.store().load_model(1).await.is_err());
        st.runner.collect(SpamTrain {
            user_id: 1,
            message_id: 10,
            is_spam: true,
        });
        st.tick().await;
    }
}
