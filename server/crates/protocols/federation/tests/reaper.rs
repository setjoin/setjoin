//! Seven-day retention removes applied inbox rows and acknowledged outbox rows only.
use setjoin_conformance::harness::Db;
use setjoin_federation::{db::WorkerPool, reap::Reaper};
use setjoin_pg::WorkerPool as PgWorkerPool;
use std::sync::Arc;

#[tokio::test]
async fn residue_reap_seed_plus_one_tick() {
    let Some(db) = Db::for_case("federation-residue-reap") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/reap-seed.sql"))
        .await
        .unwrap();
    let reaper = Reaper::new(Arc::new(WorkerPool::new(
        PgWorkerPool::from_dsn(db.worker_dsn(), 8).unwrap(),
    )));
    let sql = format!(
        "{}::text",
        include_str!("../oracle/reap-observe.sql")
            .trim()
            .trim_end_matches(';')
    );
    let before: String = owner.query_one(&sql, &[]).await.unwrap().get(0);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&before).unwrap(),
        serde_json::json!({"inbox":[1,2], "outbox":[1,2,3]})
    );
    for _ in 0..2 {
        reaper.tick().await.unwrap();
        let after: String = owner.query_one(&sql, &[]).await.unwrap().get(0);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&after).unwrap(),
            serde_json::json!({"inbox":[2], "outbox":[2,3]})
        );
    }
    owner
        .batch_execute(include_str!("../oracle/reap-cleanup.sql"))
        .await
        .unwrap();
}
