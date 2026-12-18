//! A replacement worker owns the item even if the previous storage request finishes late.
use super::*;
use tokio::sync::Notify;
use tokio::time::timeout;

#[derive(Default)]
struct HeldRetention {
    read_back: bool,
    started: Notify,
    release: Notify,
}

impl ObjectStore for HeldRetention {
    fn remove<'a>(
        &'a self,
        _: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        panic!("arming must never remove the object")
    }

    fn retain_object<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), RetentionError>> + Send + 'a>> {
        Box::pin(async move {
            if self.read_back {
                return Err(RetentionError::Forbidden("inspect existing lock".into()));
            }
            self.started.notify_one();
            self.release.notified().await;
            Ok(())
        })
    }

    fn object_retention<'a>(
        &'a self,
        _: &'a str,
    ) -> Pin<
        Box<dyn Future<Output = Result<Option<ObjectRetentionInfo>, RetentionError>> + Send + 'a>,
    > {
        Box::pin(async move {
            assert!(self.read_back);
            self.started.notify_one();
            self.release.notified().await;
            panic!("a superseded read-back should have been cancelled")
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn worm_arm_loss_cancels_storage_and_fences_late_success() -> Result<(), common::BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("worm-lease-loss") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let queue = WorkQueue::new(WorkerPool::from_dsn(db.worker_dsn(), 4)?);
    let _env = EnvGuard::set(&[
        ("WORM_MODE", Some("governance")),
        ("WORM_RETENTION_DAYS", Some("30")),
    ]);
    for (tag, read_back, early_response) in [
        ("ec", false, true),
        ("ed", false, false),
        ("ef", true, false),
    ] {
        let sha = tag.repeat(32);
        owner
            .execute(
                "INSERT INTO public.blobs (sha256, minio_ref, size_bytes) VALUES ($1,$1,12)",
                &[&sha],
            )
            .await?;
        let payload = WormArmPayload {
            sha256: sha.clone(),
            object_key: sha.clone(),
            mode: "governance".into(),
            retain_days: 30,
            retain_until: blob_retention::retain_until(Timestamp::now(), 30),
            version_id: None,
        };
        let row = queue
            .enqueue(
                &WorkRequest::new(WORK_KIND_WORM_ARM, serde_json::to_value(&payload)?)
                    .with_max_attempts(5),
            )
            .await?;
        let store = Arc::new(HeldRetention {
            read_back,
            ..Default::default()
        });
        let consumer = WormArmConsumer::new(store.clone());
        let drain = consumer.drain_once(&queue, "old-worm", None);
        tokio::pin!(drain);
        tokio::select! {
            done = &mut drain => panic!("expected a pending storage call, got {done:?}"),
            ready = timeout(Duration::from_secs(10),store.started.notified()) => ready?,
        }
        // Reclaim with a real second generation while the old request is pending.
        assert_eq!(
            owner
                .execute(
                    "UPDATE public.work_items SET lease_expires_at = clock_timestamp()
             WHERE id=$1 AND locked_by='old-worm' AND status='leased'",
                    &[&row.id],
                )
                .await?,
            1
        );
        assert_eq!(queue.reclaim_expired(1).await?.reclaimed, 1);
        let claimed = queue
            .claim(
                &ClaimSpec::new("current-worm", vec![WORK_KIND_WORM_ARM.to_owned()])
                    .with_lease_secs(120)
                    .with_batch(1),
            )
            .await?;
        assert_eq!(claimed.len(), 1);
        let current = &claimed[0];
        assert_eq!(current.id, row.id);
        if early_response {
            // A success before the first heartbeat still needs the transaction's generation fence.
            store.release.notify_one();
        }
        // The production heartbeat period is 30s. Do not wait for a 90s lease expiry.
        assert_eq!(timeout(Duration::from_secs(45), &mut drain).await??, 1);
        let state=owner.query_one(
            "SELECT EXISTS (SELECT FROM blob_gc_state WHERE blob_sha256=$1 AND worm_locked_until IS NOT NULL),
                    EXISTS (SELECT FROM work_items WHERE id=$2 AND locked_by='current-worm'
                            AND claim_generation=$3 AND status='leased')",
            &[&sha,&row.id,&current.claim_generation],
        ).await?;
        assert!(
            !state.get::<_, bool>(0),
            "stale writer must not record a WORM lock"
        );
        assert!(
            state.get::<_, bool>(1),
            "the current owner's lease must survive"
        );
        assert!(
            queue
                .release(row.id, current.claim_generation, "current-worm")
                .await?
        );
        let replacement = WormArmConsumer::new(Arc::new(MockWormStore::default()));
        assert_eq!(replacement.drain_once(&queue, "next-worm", None).await?, 1);
        let done=owner.query_one(
            "SELECT EXISTS (SELECT FROM blob_gc_state WHERE blob_sha256=$1 AND worm_locked_until > now()),
                    NOT EXISTS (SELECT FROM work_items WHERE id=$2)",
            &[&sha,&row.id],
        ).await?;
        assert!(done.get::<_, bool>(0) && done.get::<_, bool>(1));
        owner
            .execute("DELETE FROM public.blobs WHERE sha256=$1", &[&sha])
            .await?;
    }
    Ok(())
}
