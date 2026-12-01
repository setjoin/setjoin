//! Live-DB tests for `setjoin_boot::NotifyIntentDrain` (#681).

use setjoin_boot::NotifyIntentDrain;
use setjoin_conformance::harness::Db;
use setjoin_pg::WorkerPool;

#[tokio::test]
async fn notify_intent_drain_drains_and_prunes_stale_rows() {
    let Some(db) = Db::for_case("boot-notify-intent-drain") else {
        return;
    };
    let owner = db.connect().await.expect("owner connect");
    owner
        .batch_execute(
            "DELETE FROM notify_intents; \
             INSERT INTO notify_intents (channel, payload, created_at) \
             VALUES ('boot_drain_test', 'fresh', now()), \
                    ('boot_drain_test', 'stale', now() - interval '25 hours');",
        )
        .await
        .expect("seed notify_intents");

    let pool = WorkerPool::from_dsn(&db.worker_dsn(), 2).expect("worker pool");
    let drain = NotifyIntentDrain::new(pool);

    let pruned = drain.prune_stale_once().await.expect("prune stale");
    assert_eq!(pruned, 1);

    let drained = drain.drain_once().await.expect("drain fresh");
    assert_eq!(drained, 1);

    let remaining: i64 = owner
        .query_one("SELECT count(*) FROM notify_intents", &[])
        .await
        .expect("count")
        .get(0);
    assert_eq!(remaining, 0);
}
