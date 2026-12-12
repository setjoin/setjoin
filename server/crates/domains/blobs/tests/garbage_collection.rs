//! GC behavior over injected storage. PostgreSQL lock races are in the host suite.
use setjoin_blobs::{
    gc::{
        BlobGcConfigRow, BlobGcRunner, BlobGcStore, Deletion, GcMode, MarkResult, PurgeBatch,
        PurgeOutcome,
    },
    retention::Config,
    store::{BlobDeleteOutcome, BoxFuture, ObjectStore},
};
use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
    time::Duration,
};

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
    candidates: Vec<String>,
    orphans: Vec<String>,
}
impl BlobGcStore for State {
    fn verify_worker(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
    fn read_config(&self) -> BoxFuture<'_, Result<Option<BlobGcConfigRow>, String>> {
        Box::pin(async { Ok(None) })
    }
    fn run_mark(&self, _: i32, _: i32, _: i32) -> BoxFuture<'_, Result<MarkResult, String>> {
        Box::pin(async {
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
            Ok(PurgeBatch {
                resume: self.candidates.clone(),
                candidates: Vec::new(),
            })
        })
    }
    fn claim_purging<'a>(
        &'a self,
        _: &'a str,
        _: i32,
        _: i32,
        _: i32,
    ) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async { Ok("skipped".into()) })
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
        Box::pin(async { Ok(0) })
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
            if self.intent_uncertain {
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
                return Err("schedule lease lost".into());
            }
            object.delete().await
        })
    }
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
async fn a_timed_out_purge_stays_retryable_and_the_breaker_defers_other_objects() {
    let keys = ["a".repeat(64), "b".repeat(64)];
    let queue: BTreeSet<_> = keys.iter().cloned().collect();
    let state = || State {
        candidates: keys.to_vec(),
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
async fn invalid_retention_rejects_live_cleanup_before_any_storage_effect() {
    let key = "a".repeat(64);
    let store = Arc::new(Storage {
        staged: Mutex::new(BTreeSet::from([key.clone()])),
        timeout: false,
    });
    for invalid in [
        Config::Invalid,
        Config::On(setjoin_blobs::retention::Worm {
            mode: "GOVERNANCE".into(),
            days: 0,
        }),
    ] {
        let runner = BlobGcRunner::new(
            State {
                candidates: vec![key.clone()],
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
