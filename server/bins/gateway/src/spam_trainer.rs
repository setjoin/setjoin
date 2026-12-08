//! Frozen Go spam collector/flush loop. Models stay in F06; storage and DB
//! credentials come from the gateway's existing infrastructure adapters.
use crate::{mail_security_input::SpamTrain, recovery_worker::S3Store};
use setjoin_mail_security::spam_model::Model;
use setjoin_pg::{Type, WorkerPool};
use std::{collections::HashMap, future::Future, time::Duration};

pub const NAME: &str = "spam-trainer";
pub const CHANNEL: &str = "spam_train";
pub const MAX_BATCH: usize = 100;
pub const MAX_MESSAGE_BYTES: usize = 150 << 20;
pub const INTERVAL: Duration = Duration::from_secs(30);
pub const MAX_QUEUE: usize = 1000;

pub struct SpamTrainer {
    pool: WorkerPool,
    store: Option<S3Store>,
    pending: HashMap<i64, SpamTrain>,
}

fn warn(what: &str, error: impl std::fmt::Display) {
    eprintln!("spam trainer: {what}: {error}");
}

impl SpamTrainer {
    pub fn new(pool: WorkerPool, store: Option<S3Store>) -> Self {
        Self {
            pool,
            store,
            pending: HashMap::new(),
        }
    }

    /// Go's bounded notification queue and 30-second flush loop. The listener
    /// stays live during DB/S3 waits; cancellation owns and drops both futures.
    pub async fn run_until(mut self, direct_dsn: String, stop: impl Future<Output = ()> + Send) {
        let (send, mut receive) = tokio::sync::mpsc::channel::<SpamTrain>(MAX_QUEUE);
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
                        warn("direct LISTEN unavailable; retrying", NAME);
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(INTERVAL);
                        continue;
                    }
                };
                backoff = Duration::from_secs(1);
                while let Some(notification) = listener.recv().await {
                    match serde_json::from_str::<SpamTrain>(notification.payload()) {
                        Ok(event) => {
                            if send.try_send(event).is_err() {
                                warn("event queue full; dropping event", NAME);
                            }
                        }
                        Err(e) => warn("invalid notification", e),
                    }
                }
                let _ = listener.close().await;
                tokio::time::sleep(backoff).await;
            }
        };
        let train = async move {
            let mut ticker =
                tokio::time::interval_at(tokio::time::Instant::now() + INTERVAL, INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    event = receive.recv() => match event {
                        Some(event) => self.collect(event),
                        None => return,
                    },
                    _ = ticker.tick() => self.tick().await,
                }
            }
        };
        tokio::pin!(stop);
        tokio::select! {
            biased;
            _ = &mut stop => {},
            _ = async { tokio::join!(listen, train); } => {},
        }
    }

    /// Multiplex `spam_train` onto a shared [`setjoin_pg::ListenHub`] (#543).
    pub async fn run_with_hub(
        mut self,
        hub: setjoin_pg::ListenHub,
        stop: impl Future<Output = ()> + Send,
    ) {
        let (send, mut receive) = tokio::sync::mpsc::channel::<SpamTrain>(MAX_QUEUE);
        let listen = async move {
            let Ok(mut sub) = hub.subscribe(CHANNEL).await else {
                warn("listen hub unavailable", NAME);
                return;
            };
            while let Some(event) = sub.recv().await {
                if let setjoin_pg::ListenEvent::Notification(notification) = event {
                    match serde_json::from_str::<SpamTrain>(&notification.payload) {
                        Ok(event) => {
                            if send.try_send(event).is_err() {
                                warn("event queue full; dropping event", NAME);
                            }
                        }
                        Err(e) => warn("invalid notification", e),
                    }
                }
            }
        };
        let train = async move {
            let mut ticker =
                tokio::time::interval_at(tokio::time::Instant::now() + INTERVAL, INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    event = receive.recv() => match event {
                        Some(event) => self.collect(event),
                        None => return,
                    },
                    _ = ticker.tick() => self.tick().await,
                }
            }
        };
        tokio::pin!(stop);
        tokio::select! {
            biased;
            _ = &mut stop => {},
            _ = async { tokio::join!(listen, train); } => {},
        }
    }

    /// The production NOTIFY callback, also driven directly by the tick oracle.
    pub fn on_notification(&mut self, payload: &str) {
        match serde_json::from_str::<SpamTrain>(payload) {
            Ok(event) => self.collect(event),
            Err(error) => warn("invalid notification", error),
        }
    }

    fn collect(&mut self, event: SpamTrain) {
        if self
            .pending
            .get(&event.message_id)
            .is_some_and(|old| old.is_spam != event.is_spam)
        {
            self.pending.remove(&event.message_id);
        } else {
            self.pending.insert(event.message_id, event);
        }
    }

    /// One real collector flush. Overflow stays pending; every flushed event is
    /// dropped after a disabled/corrupt load, failed fetch or refused save, as Go.
    pub async fn tick(&mut self) {
        let ids: Vec<_> = self.pending.keys().take(MAX_BATCH).copied().collect();
        if ids.is_empty() {
            return;
        }
        let mut users: HashMap<i64, Vec<SpamTrain>> = HashMap::new();
        for id in ids {
            let event = self.pending.remove(&id).expect("pending key");
            users.entry(event.user_id).or_default().push(event);
        }
        for (user, events) in users {
            let (mut model, expect) = match load(&self.pool, user).await {
                Ok(Some(model)) => model,
                Ok(None) => continue,
                Err(e) => {
                    warn("load failed", e);
                    continue;
                }
            };
            let mut trained: i32 = 0;
            for event in events {
                match self.fetch(user, event.message_id).await {
                    Ok(raw) => {
                        model.train(&raw, event.is_spam);
                        trained = trained.saturating_add(1);
                    }
                    Err(e) => warn("fetch failed", e),
                }
            }
            if trained == 0 {
                continue;
            }
            let bytes = model.save();
            // Each SaveModel transaction is one statement. Snapshot CAS and
            // disabled checks are in that write, never a check-then-write.
            // Count actual trained messages per batch (#320).
            let mut tx = match self.pool.begin_read_write().await {
                Ok(tx) => tx,
                Err(e) => {
                    warn("persist failed", &e.message);
                    continue;
                }
            };
            let saved = if expect.is_empty() {
                tx.execute(
                    "INSERT INTO user_spam_model (user_id, model_bytes, sample_count, trained_at) \
                     VALUES ($1, $2, $3, now()) \
                     ON CONFLICT (user_id) DO UPDATE SET \
                       model_bytes = EXCLUDED.model_bytes, \
                       sample_count = EXCLUDED.sample_count, trained_at = now() \
                     WHERE user_spam_model.disabled = FALSE \
                       AND octet_length(user_spam_model.model_bytes) = 0",
                    &[
                        (&user, Type::INT8),
                        (&bytes, Type::BYTEA),
                        (&trained, Type::INT4),
                    ],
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
                    if let Err(e) = tx.commit().await {
                        eprintln!(
                            "spam trainer: fenced save for user {user} failed to commit: {}",
                            e.message
                        );
                    }
                    warn("save fenced; batch dropped", user);
                }
                Ok(_) => match tx.commit().await {
                    Ok(()) => {
                        eprintln!("spam trainer: model updated user_id={user} trained={trained}")
                    }
                    Err(e) => warn("persist failed", &e.message),
                },
                Err(e) => {
                    let _ = tx.rollback().await;
                    warn("persist failed", &e.message);
                }
            }
        }
    }

    async fn fetch(&self, user: i64, message: i64) -> Result<Vec<u8>, String> {
        let mut tx = self
            .pool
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
        let raw: String = row.try_get(0).map_err(|e| e.to_string())?;
        if raw.contains(['\r', '\n']) {
            return Ok(raw.into_bytes());
        }
        let mut response = self
            .store
            .as_ref()
            .ok_or("no object store configured")?
            .blob_object(&raw)
            .await?;
        if !matches!(response.status().as_u16(), 200 | 206) {
            return Err("unexpected GetObject status".into());
        }
        let modified = response
            .headers()
            .get("last-modified")
            .and_then(|h| h.to_str().ok())
            .ok_or("missing Last-Modified")?;
        if !crate::recovery_worker::valid_s3_object_date(modified) {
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
    }
}

async fn load(pool: &WorkerPool, user: i64) -> Result<Option<(Model, Vec<u8>)>, String> {
    let mut tx = pool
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
        return Ok(Some((Model::new(user), Vec::new())));
    };
    let disabled: bool = row.try_get(1).map_err(|e| e.to_string())?;
    if disabled {
        return Ok(None);
    }
    let bytes: Vec<u8> = row.try_get(0).map_err(|e| e.to_string())?;
    if bytes.is_empty() {
        return Ok(Some((Model::new(user), bytes)));
    }
    Ok(Some((Model::load(user, &bytes)?, bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(load(&fast, 1).await.is_err());
        let mut st = SpamTrainer::new(fast, None);
        st.collect(SpamTrain {
            user_id: 1,
            message_id: 10,
            is_spam: true,
        });
        st.tick().await;
    }
}
