//! GC behavior over injected storage. PostgreSQL lock races are in the host suite.
use setjoin_blobs::{
    gc::{
        BlobGcConfigRow, BlobGcRunner, BlobGcStore, Deletion, GcMode, MarkResult, PurgeBatch,
        PurgeOutcome, TickSummary,
    },
    retention::Config,
    store::{BlobDeleteOutcome, BoxFuture, ObjectStore},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
struct Storage {
    staged: Mutex<BTreeSet<String>>,
    timeout: bool,
}
impl ObjectStore for Storage {
    fn remove<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            if self.timeout {
                return std::future::pending().await;
            }
            if key.ends_with("/refused") {
                return Err("storage refused deletion".into());
            }
            if key.ends_with("/locked") {
                return Err("Object Lock".into());
            }
            self.staged.lock().unwrap().remove(key);
            Ok(())
        })
    }
    fn list_prefix_with_modified<'a>(
        &'a self,
        _: &'a str,
    ) -> BoxFuture<'a, Result<Vec<(String, i64)>, String>> {
        Box::pin(async {
            let mut entries: Vec<_> = self
                .staged
                .lock()
                .unwrap()
                .iter()
                .map(|k| (k.clone(), 1))
                .collect();
            entries.extend([
                (
                    "tmp/blob-upload/fresh".to_owned(),
                    jiff::Timestamp::now().as_second(),
                ),
                ("tmp/blob-upload/missing-date".to_owned(), 0),
            ]);
            Ok(entries)
        })
    }
}

#[derive(Default)]
struct State {
    intent_uncertain: bool,
    stale: bool,
    lease_lost: AtomicBool,
    cancel_on_mark: Option<CancellationToken>,
    cancel_on_delete: Option<CancellationToken>,
    scanned: Arc<AtomicBool>,
    resume: Vec<String>,
    claims: BTreeMap<String, &'static str>,
    orphans: Vec<String>,
    extracted_text: Arc<Mutex<u64>>,
}
impl BlobGcStore for State {
    fn verify_worker(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async {
            if self.lease_lost.load(Ordering::Relaxed) {
                return Err("schedule lease lost".into());
            }
            Ok(())
        })
    }
    fn read_config(&self) -> BoxFuture<'_, Result<Option<BlobGcConfigRow>, String>> {
        Box::pin(async { Ok(None) })
    }
    fn run_mark(&self, _: i32, _: i32, _: i32) -> BoxFuture<'_, Result<MarkResult, String>> {
        Box::pin(async {
            if let Some(cancel) = &self.cancel_on_mark {
                cancel.cancel();
            }
            Ok(MarkResult {
                marked_eligible: 1,
                reactivated: 0,
            })
        })
    }
    fn scan_purging_and_candidates(
        &self,
        _: i32,
        _: i32,
    ) -> BoxFuture<'_, Result<PurgeBatch, String>> {
        Box::pin(async {
            self.scanned.store(true, Ordering::Relaxed);
            Ok(PurgeBatch {
                resume: self.resume.clone(),
                candidates: self.claims.keys().cloned().collect(),
            })
        })
    }
    fn claim_purging<'a>(
        &'a self,
        sha: &'a str,
        _: i32,
        _: i32,
        _: i32,
    ) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            self.claims
                .get(sha)
                .map(|status| (*status).to_owned())
                .ok_or_else(|| format!("unexpected claim for {sha}"))
        })
    }
    fn purge_one<'a>(
        &'a self,
        object: Deletion<'a>,
        _: i32,
    ) -> BoxFuture<'a, Result<PurgeOutcome, String>> {
        Box::pin(async move {
            if self.stale {
                return Err("schedule lease lost".into());
            }
            match object.delete().await? {
                BlobDeleteOutcome::Deleted => Ok(PurgeOutcome::Purged),
                BlobDeleteOutcome::WormLocked403 { .. } => Ok(PurgeOutcome::WormLocked403),
            }
        })
    }
    fn sweep_orphaned_extracted_text(&self, _: i32, _: i32) -> BoxFuture<'_, Result<u64, String>> {
        Box::pin(async { Ok(std::mem::take(&mut *self.extracted_text.lock().unwrap())) })
    }
    fn list_orphaned_message_blobs(&self) -> BoxFuture<'_, Result<Vec<String>, String>> {
        Box::pin(async { Ok(self.orphans.clone()) })
    }
    fn delete_inline_orphan<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
    fn reap_orphan_with_lock<'a>(
        &'a self,
        object: Deletion<'a>,
        _: i32,
    ) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            if object.key() == "refused" {
                return Err("storage unavailable".into());
            }
            object.delete().await?;
            Ok(true)
        })
    }
    fn has_active_staging_intent<'a>(
        &'a self,
        key: &'a str,
    ) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            if self.intent_uncertain || key.ends_with("/unknown") {
                return Err("intent commit unknown".into());
            }
            Ok(key.ends_with("/active"))
        })
    }
    fn delete_staging<'a>(
        &'a self,
        object: Deletion<'a>,
    ) -> BoxFuture<'a, Result<BlobDeleteOutcome, String>> {
        Box::pin(async move {
            if self.stale {
                self.lease_lost.store(true, Ordering::Relaxed);
                return Err("schedule lease lost".into());
            }
            if let Some(cancel) = &self.cancel_on_delete {
                cancel.cancel();
            }
            object.delete().await
        })
    }
}

#[tokio::test]
async fn failed_staging_keys_are_reported_after_independent_cleanup() {
    let locked = "tmp/blob-upload/locked".to_owned();
    let refused = "tmp/blob-upload/refused".to_owned();
    let unknown = "tmp/blob-upload/unknown".to_owned();
    let store = Arc::new(Storage {
        staged: Mutex::new(BTreeSet::from([
            locked.clone(),
            refused.clone(),
            unknown.clone(),
            "tmp/blob-upload/unused".to_owned(),
        ])),
        timeout: false,
    });
    let extracted_text = Arc::new(Mutex::new(1));
    let state = State {
        extracted_text: extracted_text.clone(),
        ..State::default()
    };
    let runner = BlobGcRunner::new(state, store.clone()).with_worm_config(Config::Off);
    let error = runner.tick_with_mode(GcMode::Live).await.unwrap_err();
    assert_eq!(
        *store.staged.lock().unwrap(),
        BTreeSet::from([locked, refused, unknown])
    );
    assert_eq!(*extracted_text.lock().unwrap(), 0);
    assert_eq!(error, "blob GC deferred 3 staging keys");
}

#[tokio::test]
async fn losing_the_lease_or_cancelling_during_staging_stops_remaining_cleanup() {
    for stale in [true, false] {
        let cancel = CancellationToken::new();
        let extracted_text = Arc::new(Mutex::new(1));
        let state = State {
            stale,
            cancel_on_delete: (!stale).then(|| cancel.clone()),
            extracted_text: extracted_text.clone(),
            ..State::default()
        };
        let queue = BTreeSet::from([
            "tmp/blob-upload/first".to_owned(),
            "tmp/blob-upload/second".to_owned(),
        ]);
        let store = Arc::new(Storage {
            staged: Mutex::new(queue.clone()),
            timeout: false,
        });
        let runner = BlobGcRunner::new(state, store.clone())
            .with_worm_config(Config::Off)
            .with_cancel(cancel.clone());
        let error = runner.tick_with_mode(GcMode::Live).await.unwrap_err();
        assert_eq!(*store.staged.lock().unwrap(), queue);
        assert_eq!(*extracted_text.lock().unwrap(), 1);
        if stale {
            assert_eq!(error, "schedule lease lost");
        } else {
            assert!(cancel.is_cancelled());
        }
    }
}

#[tokio::test]
async fn a_stale_listing_entry_cannot_override_a_fresh_or_unknown_staging_age() {
    let protected = BTreeSet::from([
        "tmp/blob-upload/fresh".to_owned(),
        "tmp/blob-upload/missing-date".to_owned(),
    ]);
    let mut staged = protected.clone();
    staged.insert("tmp/blob-upload/unused".to_owned());
    let store = Arc::new(Storage {
        staged: Mutex::new(staged),
        timeout: false,
    });
    let runner = BlobGcRunner::new(State::default(), store.clone()).with_worm_config(Config::Off);
    let summary = runner.tick_with_mode(GcMode::Live).await.unwrap();
    assert_eq!(summary.staging_swept, 1);
    assert_eq!(*store.staged.lock().unwrap(), protected);
}

#[tokio::test]
async fn staging_must_outlive_an_uncertain_intent_check_and_a_stale_worker() {
    let queue = BTreeSet::from([
        "tmp/blob-upload/stale".to_owned(),
        "tmp/blob-upload/active".to_owned(),
        "tmp/upload/other".to_owned(),
    ]);
    let store = Arc::new(Storage {
        staged: Mutex::new(queue.clone()),
        timeout: false,
    });
    for state in [
        State {
            intent_uncertain: true,
            ..State::default()
        },
        State {
            stale: true,
            ..State::default()
        },
    ] {
        let runner = BlobGcRunner::new(state, store.clone()).with_worm_config(Config::Off);
        assert!(runner.tick_with_mode(GcMode::Live).await.is_err());
        assert_eq!(*store.staged.lock().unwrap(), queue);
    }
    let runner = BlobGcRunner::new(State::default(), store.clone()).with_worm_config(Config::Off);
    let summary = runner.tick_with_mode(GcMode::Live).await.unwrap();
    assert_eq!(summary.staging_swept, 1);
    assert_eq!(
        *store.staged.lock().unwrap(),
        BTreeSet::from([
            "tmp/blob-upload/active".to_owned(),
            "tmp/upload/other".to_owned()
        ])
    );
}

#[tokio::test]
async fn cancellation_before_or_during_mark_stops_the_next_gc_phase() {
    for (mode, before_mark) in [
        (GcMode::Shadow, true),
        (GcMode::Live, true),
        (GcMode::Live, false),
    ] {
        let cancel = CancellationToken::new();
        if before_mark {
            cancel.cancel();
        }
        let state = State {
            cancel_on_mark: Some(cancel.clone()),
            ..State::default()
        };
        let scanned = state.scanned.clone();
        let runner = BlobGcRunner::new(state, Arc::new(Storage::default()))
            .with_worm_config(Config::Off)
            .with_cancel(cancel);
        let summary = runner.tick_with_mode(mode).await.unwrap();
        assert_eq!(summary.marked_eligible, u64::from(!before_mark));
        assert!(summary.budget_exhausted);
        assert!(!scanned.load(Ordering::Relaxed));
    }
}

#[tokio::test]
async fn shadow_only_marks_and_live_requires_a_purging_claim_for_new_deletes() {
    let resumed = "a".repeat(64);
    let claimed = "b".repeat(64);
    let mut claims = BTreeMap::from([
        ("c".repeat(64), "reactivated"),
        ("d".repeat(64), "cooldown"),
        ("e".repeat(64), "skipped"),
        ("f".repeat(64), "missing"),
        ("0".repeat(64), "unknown"),
    ]);
    let protected: BTreeSet<_> = claims.keys().cloned().collect();
    claims.insert(claimed.clone(), "purging");
    let scanned = Arc::new(AtomicBool::new(false));
    let state = State {
        scanned: scanned.clone(),
        resume: vec![resumed.clone(), resumed.clone()],
        claims,
        ..State::default()
    };
    let mut keys = protected.clone();
    keys.extend([resumed, claimed]);
    let store = Arc::new(Storage {
        staged: Mutex::new(keys.clone()),
        timeout: false,
    });
    let runner = BlobGcRunner::new(state, store.clone()).with_worm_config(Config::Off);

    let shadow = runner.tick_with_mode(GcMode::Shadow).await.unwrap();
    assert!(!scanned.load(Ordering::Relaxed));
    assert_eq!(
        shadow,
        TickSummary {
            mode: Some(GcMode::Shadow),
            marked_eligible: 1,
            ..TickSummary::default()
        }
    );
    assert_eq!(*store.staged.lock().unwrap(), keys);

    let live = runner.tick_with_mode(GcMode::Live).await.unwrap();
    assert!(scanned.load(Ordering::Relaxed));
    assert_eq!(
        live,
        TickSummary {
            mode: Some(GcMode::Live),
            marked_eligible: 1,
            purged: 2,
            ..TickSummary::default()
        }
    );
    assert_eq!(*store.staged.lock().unwrap(), protected);
}

#[tokio::test]
async fn a_timed_out_purge_stays_retryable_and_the_breaker_defers_other_objects() {
    let keys = ["a".repeat(64), "b".repeat(64)];
    let queue: BTreeSet<_> = keys.iter().cloned().collect();
    let state = || State {
        resume: keys.to_vec(),
        ..State::default()
    };
    let mut store = Arc::new(Storage {
        staged: Mutex::new(queue.clone()),
        timeout: true,
    });
    let runner = BlobGcRunner::new(state(), store.clone())
        .with_worm_config(Config::Off)
        .with_s3_delete_timeout(Duration::from_millis(20))
        .with_max_consecutive_errors(1);
    let summary = tokio::time::timeout(Duration::from_secs(2), runner.tick_with_mode(GcMode::Live))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(summary.s3_errors, 1);
    assert_eq!(summary.purged, 0);
    assert!(summary.circuit_breaker_tripped);
    assert_eq!(*store.staged.lock().unwrap(), queue);
    drop(runner);

    Arc::get_mut(&mut store).unwrap().timeout = false;
    let runner = BlobGcRunner::new(state(), store.clone()).with_worm_config(Config::Off);
    for mode in [GcMode::Off, GcMode::Shadow] {
        let summary = runner.tick_with_mode(mode).await.unwrap();
        assert_eq!(summary.purged, 0);
        assert_eq!(*store.staged.lock().unwrap(), queue);
    }
    let summary = runner.tick_with_mode(GcMode::Live).await.unwrap();
    assert_eq!(summary.purged, 2);
    assert!(store.staged.lock().unwrap().is_empty());
}

#[tokio::test]
async fn final_purge_at_error_limit_stops_later_sweeps() {
    let key = "a".repeat(64);
    let extracted_text = Arc::new(Mutex::new(1));
    let state = State {
        resume: vec![key.clone()],
        orphans: vec!["refused".into()],
        extracted_text: extracted_text.clone(),
        ..State::default()
    };
    let store = Arc::new(Storage {
        staged: Mutex::new(BTreeSet::from([key.clone()])),
        timeout: true,
    });
    let runner = BlobGcRunner::new(state, store.clone())
        .with_worm_config(Config::Off)
        .with_s3_delete_timeout(Duration::from_millis(20))
        .with_max_consecutive_errors(1);

    let summary = runner.tick_with_mode(GcMode::Live).await.unwrap();
    assert!(summary.circuit_breaker_tripped);
    assert_eq!(summary.s3_errors, 1);
    assert_eq!(summary.purged, 0);
    assert!(store.staged.lock().unwrap().contains(&key));
    assert_eq!(*extracted_text.lock().unwrap(), 1);
}

#[tokio::test]
async fn invalid_retention_rejects_live_cleanup_before_any_storage_effect() {
    let key = "a".repeat(64);
    let store = Arc::new(Storage {
        staged: Mutex::new(BTreeSet::from([key.clone()])),
        timeout: false,
    });
    for invalid in [
        Config::Invalid,
        Config::On(setjoin_blobs::retention::Worm {
            mode: "legal".into(),
            days: 7,
        }),
        Config::On(setjoin_blobs::retention::Worm {
            mode: "governance".into(),
            days: 0,
        }),
    ] {
        let runner = BlobGcRunner::new(
            State {
                resume: vec![key.clone()],
                ..State::default()
            },
            store.clone(),
        )
        .with_worm_config(invalid);
        assert!(runner.tick_with_mode(GcMode::Live).await.is_err());
        assert!(store.staged.lock().unwrap().contains(&key));
    }
}

#[tokio::test]
async fn an_orphan_failure_is_reported_without_blocking_other_deletes() {
    let orphans = vec!["refused".to_string(), "available".to_string()];
    let store = Arc::new(Storage {
        staged: Mutex::new(orphans.iter().cloned().collect()),
        timeout: false,
    });
    let runner = BlobGcRunner::new(
        State {
            orphans,
            ..State::default()
        },
        store.clone(),
    )
    .with_worm_config(Config::Off);
    let summary = runner.tick_with_mode(GcMode::Live).await.unwrap();
    assert_eq!(summary.s3_errors, 1);
    assert_eq!(summary.orphaned_raw_reaped, 1);
    assert_eq!(
        *store.staged.lock().unwrap(),
        BTreeSet::from(["refused".to_string()])
    );
}
