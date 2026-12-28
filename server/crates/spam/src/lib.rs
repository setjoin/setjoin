//! Shared keyed FTRL models and the inbound connection's bounded scoring batch.
#![forbid(unsafe_code)]
pub mod allowlist_blocklist_guard;
pub mod arc_dmarc_override_guard;
pub mod auth_results_spoof_guard;
pub mod bayes_poison_rate_guard;
pub mod bayes_token_budget_guard;
pub mod coexistence_trust;
pub mod dkim_align_score_guard;
pub mod dnsbl_query_budget_guard;
pub mod header_forge_detect_guard;
pub mod header_score_cap_guard;
pub mod inbound_quarantine_guard;
pub mod model;
pub mod rbl_dnsbl_timeout_guard;
pub mod received_hop_trust_guard;
pub mod reputation_decay_cap_guard;
pub mod spam_arc_cv_fail_reject_guard;
pub mod spam_arc_seal_override_guard;
pub mod spam_attachment_entropy_guard;
pub mod spam_bayes_token_poison_guard;
pub mod spam_bimi_selector_pin_guard;
pub mod spam_dkim_canonical_cap_guard;
pub mod spam_dkim_replay_window_guard;
pub mod spam_greylist_subnet_cap_guard;
pub mod spam_list_unsub_spoof_guard;
pub mod spam_reply_to_mismatch_guard;
pub mod spam_sender_id_pra_guard;
pub mod spam_sender_reputation_floor_guard;
pub mod spam_spf_helo_align_guard;
pub mod spam_spf_void_lookup_cap_guard;
pub mod spam_uribl_redirect_guard;
pub mod spam_url_redirect_depth_guard;
pub mod spf_dmarc_weight_guard;
pub mod surbl_uri_extract_cap_guard;
pub mod url_shortener_risk_guard;
use model::{Model, SIZE};
use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{
        atomic::{AtomicI64, Ordering},
        Arc, LazyLock,
    },
};

pub trait SpamModelDb: Send + Sync {
    fn load_model<'a>(
        &'a self,
        user: i64,
    ) -> Pin<Box<dyn Future<Output = Result<Option<(Vec<u8>, bool)>, String>> + Send + 'a>>;
}

const RESIDENT_BYTES: i64 = 8 + SIZE as i64 * 24;
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BatchStats {
    pub loads: i64,
    pub hits: i64,
    pub resident_models: i64,
    pub resident_bytes: i64,
}
#[derive(Default)]
pub struct Stats {
    loads: AtomicI64,
    hits: AtomicI64,
    resident_models: AtomicI64,
    resident_bytes: AtomicI64,
}
impl Stats {
    pub fn snapshot(&self) -> BatchStats {
        BatchStats {
            loads: self.loads.load(Ordering::Relaxed),
            hits: self.hits.load(Ordering::Relaxed),
            resident_models: self.resident_models.load(Ordering::Relaxed),
            resident_bytes: self.resident_bytes.load(Ordering::Relaxed),
        }
    }
}
/// The composition root shares these counters between inbound listeners and the
/// admin spam dashboard. Tests can inject a fresh Stats through Store::with_stats.
pub fn process_stats() -> Arc<Stats> {
    static STATS: LazyLock<Arc<Stats>> = LazyLock::new(|| Arc::new(Stats::default()));
    STATS.clone()
}
pub struct Store {
    db: Arc<dyn SpamModelDb>,
    stats: Arc<Stats>,
}
impl Store {
    pub fn new(db: Arc<dyn SpamModelDb>) -> Self {
        Self {
            db,
            stats: Arc::new(Stats::default()),
        }
    }
    pub fn with_stats(mut self, stats: Arc<Stats>) -> Self {
        self.stats = stats;
        self
    }
    pub fn stats(&self) -> BatchStats {
        self.stats.snapshot()
    }
    pub fn batch(self: &Arc<Self>) -> Batch {
        Batch {
            store: self.clone(),
            models: HashMap::new(),
            calls: 0,
        }
    }
    async fn load(&self, user: i64) -> Result<Model, String> {
        let Some((bytes, disabled)) = self.db.load_model(user).await? else {
            return Ok(Model::new(user));
        };
        if disabled {
            return Err("spam scoring disabled".into());
        }
        if bytes.is_empty() {
            return Ok(Model::new(user));
        }
        Model::load(user, &bytes).map_err(str::to_owned)
    }
}
/// One SMTP connection holds at most 50 scored deliveries' models. Its drop
/// releases all models on QUIT, disconnect, timeout or listener cancellation.
pub struct Batch {
    store: Arc<Store>,
    models: HashMap<i64, Model>,
    calls: usize,
}
impl Batch {
    pub async fn score(&mut self, user: i64, raw: &[u8], batch: bool) -> Result<f64, String> {
        if !batch {
            return Ok(self.store.load(user).await?.score(raw));
        }
        if self.calls >= 50 {
            self.reset();
        }
        if self.models.contains_key(&user) {
            self.store.stats.hits.fetch_add(1, Ordering::Relaxed);
        } else {
            let model = self.store.load(user).await?;
            self.models.insert(user, model);
            self.store.stats.loads.fetch_add(1, Ordering::Relaxed);
            self.store
                .stats
                .resident_models
                .fetch_add(1, Ordering::Relaxed);
            self.store
                .stats
                .resident_bytes
                .fetch_add(RESIDENT_BYTES, Ordering::Relaxed);
        }
        self.calls += 1;
        Ok(self.models[&user].score(raw))
    }
    fn reset(&mut self) {
        if !self.models.is_empty() {
            let count = self.models.len() as i64;
            self.store
                .stats
                .resident_models
                .fetch_sub(count, Ordering::Relaxed);
            self.store
                .stats
                .resident_bytes
                .fetch_sub(count * RESIDENT_BYTES, Ordering::Relaxed);
        }
        self.models.clear();
        self.calls = 0;
    }
}
impl Drop for Batch {
    fn drop(&mut self) {
        self.reset();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;

    struct DummyDb;
    impl SpamModelDb for DummyDb {
        fn load_model<'a>(
            &'a self,
            _user: i64,
        ) -> Pin<Box<dyn Future<Output = Result<Option<(Vec<u8>, bool)>, String>> + Send + 'a>>
        {
            Box::pin(async { Ok(None) })
        }
    }

    #[test]
    fn batch_stats_tracks_hits_and_multi_model_release() {
        let stats = Arc::new(Stats::default());
        let store = Arc::new(Store::new(Arc::new(DummyDb)).with_stats(stats.clone()));
        let mut batch = store.batch();

        // Simulate loading 3 distinct models into the batch.
        for uid in [101_i64, 102, 103] {
            batch.models.insert(uid, Model::new(uid));
            batch.store.stats.loads.fetch_add(1, Ordering::Relaxed);
            batch
                .store
                .stats
                .resident_models
                .fetch_add(1, Ordering::Relaxed);
            batch
                .store
                .stats
                .resident_bytes
                .fetch_add(RESIDENT_BYTES, Ordering::Relaxed);
        }
        // Cache hits on already-loaded models increment `hits` without extra loads.
        // Because models 101 and 102 are resident, `score()` completes immediately without I/O.
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        for uid in [101_i64, 102] {
            let fut = batch.score(uid, b"From: a@b\r\n\r\nhi", true);
            let mut fut = std::pin::pin!(fut);
            match fut.as_mut().poll(&mut cx) {
                std::task::Poll::Ready(Ok(_)) => {}
                other => panic!("expected immediate cache-hit score, got {other:?}"),
            }
        }
        let mid = stats.snapshot();
        assert_eq!(mid.loads, 3);
        assert_eq!(
            mid.hits, 2,
            "#322/#325: batch hits gauge must increment on reuse"
        );
        assert_eq!(mid.resident_models, 3);
        assert_eq!(mid.resident_bytes, 3 * RESIDENT_BYTES);

        // Releasing a batch with 3 models must decrement resident_models by 3, not 1.
        drop(batch);
        let after = stats.snapshot();
        assert_eq!(after.loads, 3);
        assert_eq!(after.hits, 2);
        assert_eq!(
            after.resident_models, 0,
            "#322/#325: dropping 3 models must decrement resident_models by 3"
        );
        assert_eq!(after.resident_bytes, 0);
    }
}
