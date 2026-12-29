//! Frozen Go spam collector/flush loop (#684). Models stay in F06; storage and
//! DB credentials come from injected [`SpamTrainerStore`] and [`SpamTrainerObjectStore`].

use crate::http::input::SpamTrain;
use crate::spam_model::Model;
use setjoin_contracts::json::Object;
use std::{collections::HashMap, future::Future, pin::Pin, time::Duration};

pub const NAME: &str = "spam-trainer";
pub const CHANNEL: &str = "spam_train";
pub const MAX_BATCH: usize = 100;
pub const MAX_MESSAGE_BYTES: usize = 150 << 20;
pub const INTERVAL: Duration = Duration::from_secs(30);
pub const MAX_QUEUE: usize = 1000;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub type SpamTrainItem = SpamTrain;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpamModelRecord {
    pub bytes: Vec<u8>,
    pub disabled: bool,
}

pub trait SpamTrainerStore: Send + Sync {
    fn load_model(&self, user: i64) -> BoxFuture<'_, Result<Option<SpamModelRecord>, String>>;
    /// Persist only if the original model still matches and is enabled.
    fn save_model<'a>(
        &'a self,
        user: i64,
        bytes: &'a [u8],
        expect: &'a [u8],
        trained: i32,
    ) -> BoxFuture<'a, Result<bool, String>>;
    /// The message and mailbox owner must match in the same committed read.
    fn message_raw_ref(&self, user: i64, message: i64) -> BoxFuture<'_, Result<String, String>>;
}

pub trait SpamTrainerObjectStore: Send + Sync {
    /// Stream at most MAX_MESSAGE_BYTES, rejecting non-success and invalid object metadata.
    fn fetch_blob<'a>(&'a self, raw_ref: &'a str) -> BoxFuture<'a, Result<Vec<u8>, String>>;
}

fn warn(what: &str, error: impl std::fmt::Display) {
    eprintln!("spam trainer: {what}: {error}");
}

pub struct SpamTrainerRunner<S, O> {
    store: S,
    objects: Option<O>,
    pending: HashMap<(i64, i64), SpamTrain>,
}

impl<S: SpamTrainerStore, O: SpamTrainerObjectStore> SpamTrainerRunner<S, O> {
    pub fn new(store: S, objects: Option<O>) -> Self {
        Self {
            store,
            objects,
            pending: HashMap::new(),
        }
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn on_notification(&mut self, payload: &str) {
        match serde_json::from_str::<Object<SpamTrain>>(payload) {
            Ok(Object(event)) => self.collect(event),
            Err(error) => warn("invalid notification", error),
        }
    }

    pub fn collect(&mut self, event: SpamTrain) {
        let key = (event.user_id, event.message_id);
        if self
            .pending
            .get(&key)
            .is_some_and(|old| old.is_spam != event.is_spam)
        {
            self.pending.remove(&key);
        } else {
            self.pending.insert(key, event);
        }
    }

    pub async fn train(&mut self, events: Vec<SpamTrain>) {
        for event in events {
            self.collect(event);
        }
        self.tick().await;
    }

    pub async fn run_with_receiver(
        mut self,
        mut receive: tokio::sync::mpsc::Receiver<SpamTrain>,
        stop: impl Future<Output = ()> + Send,
    ) {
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
            _ = train => {},
        }
    }

    /// Overflow stays pending. Flushed events are dropped after a disabled or
    /// corrupt load, failed fetch or fenced save, as in the original collector.
    pub async fn tick(&mut self) {
        let ids: Vec<_> = self.pending.keys().take(MAX_BATCH).copied().collect();
        if ids.is_empty() {
            return;
        }
        let mut users: HashMap<i64, Vec<SpamTrain>> = HashMap::new();
        for id in ids {
            if let Some(event) = self.pending.remove(&id) {
                users.entry(event.user_id).or_default().push(event);
            }
        }
        for (user, events) in users {
            let (mut model, expect) = match self.load(user).await {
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
            match self.store.save_model(user, &bytes, &expect, trained).await {
                Ok(false) => warn("save fenced; batch dropped", user),
                Ok(true) => {
                    eprintln!("spam trainer: model updated user_id={user} trained={trained}")
                }
                Err(e) => warn("persist failed", e),
            }
        }
    }

    async fn load(&self, user: i64) -> Result<Option<(Model, Vec<u8>)>, String> {
        let Some(record) = self.store.load_model(user).await? else {
            return Ok(None);
        };
        if record.disabled {
            return Ok(None);
        }
        if record.bytes.is_empty() {
            return Ok(Some((Model::new(user), record.bytes)));
        }
        Ok(Some((Model::load(user, &record.bytes)?, record.bytes)))
    }

    async fn fetch(&self, user: i64, message: i64) -> Result<Vec<u8>, String> {
        let raw = self.store.message_raw_ref(user, message).await?;
        if raw.contains(['\r', '\n']) {
            return Ok(raw.into_bytes());
        }
        let store = self
            .objects
            .as_ref()
            .ok_or_else(|| "no object store configured".to_owned())?;
        store.fetch_blob(&raw).await
    }
}
