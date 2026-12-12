//! Recovery cleanup must leave every deferred chunk retryable by another process.
use setjoin_blobs::store::{
    run_supervised_tick, BoxFuture, ChunkCleanup, ExpiredChunk, ObjectStore, RecoveryCleanupStore,
};
use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
};
use tokio_util::sync::CancellationToken;

struct CleanupRows {
    queued: Mutex<BTreeSet<String>>,
    fail_ack: bool,
}

impl RecoveryCleanupStore for CleanupRows {
    fn expire_uploads(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
    fn select_expired_chunks(&self) -> BoxFuture<'_, Result<Vec<ExpiredChunk>, String>> {
        Box::pin(async {
            Ok(self
                .queued
                .lock()
                .unwrap()
                .iter()
                .map(|key| ExpiredChunk {
                    session_id: "session".into(),
                    item_id: key.clone(),
                    start_offset: 0,
                    object_key: key.clone(),
                })
                .collect())
        })
    }
    fn finish_chunk<'a>(&'a self, cleanup: ChunkCleanup<'a>) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let chunk = cleanup.chunk();
            cleanup.remove().await?;
            if self.fail_ack && chunk.item_id == "unacknowledged" {
                return Err("acknowledgement unavailable".into());
            }
            self.queued.lock().unwrap().remove(&chunk.item_id);
            Ok(())
        })
    }
}

struct Quarantine {
    objects: Mutex<BTreeSet<String>>,
    timeout: bool,
}

impl ObjectStore for Quarantine {
    fn remove<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            if self.timeout && key == "slow" {
                return Err("storage timed out".into());
            }
            self.objects.lock().unwrap().remove(key);
            Ok(())
        })
    }
}

#[tokio::test]
async fn failed_delete_and_unacknowledged_cleanup_survive_a_restart() {
    let keys = BTreeSet::from([
        "slow".to_string(),
        "unacknowledged".to_string(),
        "removed".to_string(),
    ]);
    let mut rows = CleanupRows {
        queued: Mutex::new(keys.clone()),
        fail_ack: true,
    };
    let mut store = Arc::new(Quarantine {
        objects: Mutex::new(keys),
        timeout: true,
    });
    let failure = run_supervised_tick(&rows, store.clone(), CancellationToken::new())
        .await
        .unwrap_err();
    assert_eq!(failure, "recovery chunk cleanup deferred 2 chunks");
    assert_eq!(
        *rows.queued.lock().unwrap(),
        BTreeSet::from(["slow".to_string(), "unacknowledged".to_string()])
    );
    assert_eq!(
        *store.objects.lock().unwrap(),
        BTreeSet::from(["slow".to_string()])
    );
    rows.fail_ack = false;
    Arc::get_mut(&mut store).unwrap().timeout = false;
    run_supervised_tick(&rows, store.clone(), CancellationToken::new())
        .await
        .unwrap();
    assert!(rows.queued.lock().unwrap().is_empty());
    assert!(store.objects.lock().unwrap().is_empty());
}
