use std::time::Duration;

use crate::common::BoxError;
use futures_util::FutureExt;
use setjoin_conformance::{fixture, harness::Db};
use setjoin_worker_adapters::supervisor::{
    rules_retro_worker::RulesRetroWorker, SupervisorConfig, WorkerSupervisor,
};
use setjoin_workqueue::{ClaimSpec, FailOutcome, WorkItem, WorkRequest};
use tokio_postgres::Client;

const KIND: &str = "rules.retro_chunk";
const EXECUTE: &str = "SELECT public.rules_retro_execute_chunk($1,$2,$3,200)->>'status'";

async fn enqueue(db: &Client, mailbox: i64, rule: Option<i64>) -> Result<String, BoxError> {
    Ok(db
        .query_one(
            "SELECT public.rules_apply_retroactive($1, $2, 'all')::text",
            &[&mailbox, &rule],
        )
        .await?
        .get(0))
}

async fn progress(db: &Client, sweep: &str) -> Result<(String, i64, i64), BoxError> {
    let row = db
        .query_one(
            "SELECT status, processed, total_estimate FROM public.rules_retro_sweeps WHERE id=$1::text::uuid",
            &[&sweep],
        )
        .await?;
    Ok((row.get(0), row.get(1), row.get(2)))
}

async fn claim(worker: &WorkerSupervisor) -> Result<WorkItem, BoxError> {
    worker
        .ctx()
        .work_queue
        .claim(&ClaimSpec::new(&worker.ctx().node_id[..], vec![KIND.into()]).with_batch(1))
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| "expected a claimable retro chunk".into())
}

async fn expire_last_attempt(db: &Client, item: &WorkItem) -> Result<(), BoxError> {
    db.execute(
        "UPDATE public.work_items SET max_attempts=attempts, lease_expires_at=now() WHERE id=$1",
        &[&item.id],
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn two_workers_fence_chunks_reclaim_and_replay() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("rules-retro-workqueue") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let mut executor = db.connect().await?;
    let admin = db.connect().await?;
    let a = fixture::account(&owner, "retro-workqueue").await?;
    let one = WorkerSupervisor::boot(
        SupervisorConfig::new(db.worker_dsn()).with_node_id("rules-retro-test-one"),
    )
    .await?;
    let mut two = WorkerSupervisor::boot(
        SupervisorConfig::new(db.worker_dsn()).with_node_id("rules-retro-test-two"),
    )
    .await?;
    let mut sweeps = Vec::new();
    let result = std::panic::AssertUnwindSafe(async {
        owner
            .execute(
                "INSERT INTO public.messages (mailbox_id, folder_id, message_id, subject, from_addr, thread_id, raw_ref)
                 SELECT $1, $2, '<retro-wq-' || g || '@test>', 'retro', 'retro@example.test',
                        'retro-wq-' || g, 'raw-retro-wq-' || g FROM generate_series(1, 405) AS g",
                &[&a.mailbox, &a.inbox],
            )
            .await?;
        let sweep = enqueue(&owner, a.mailbox, None).await?;
        sweeps.push(sweep.clone());
        assert_eq!(progress(&owner, &sweep).await?, ("pending".into(), 0, 407));
        assert!(RulesRetroWorker.drain_once(one.ctx()).await?);
        assert_eq!(progress(&owner, &sweep).await?, ("processing".into(), 200, 407));

        two.ctx().work_queue.enqueue(
            &WorkRequest::new(KIND, serde_json::json!({"sweep_id":sweep, "chunk_seq":0}))
                .with_priority(1),
        ).await?;
        assert!(RulesRetroWorker.drain_once(two.ctx()).await?);
        assert_eq!(progress(&owner, &sweep).await?, ("processing".into(), 200, 407));
        assert!(RulesRetroWorker.drain_once(two.ctx()).await?);
        assert_eq!(progress(&owner, &sweep).await?, ("processing".into(), 400, 407));

        let final_chunk = claim(&one).await?;
        expire_last_attempt(&owner, &final_chunk).await?;
        let expired_status: String = owner
            .query_one(
                EXECUTE,
                &[&final_chunk.id, &i64::from(final_chunk.claim_generation), &one.ctx().node_id],
            )
            .await?
            .get(0);
        assert_eq!(expired_status, "lease_lost");
        assert_eq!(progress(&owner, &sweep).await?, ("processing".into(), 400, 407));

        // Model two snapshots without a wall-clock race. The reclaimer sees
        // the expired attempt while the executor holds a live, locked lease.
        let running = executor.transaction().await?;
        let prepared = running
            .execute(
                "UPDATE public.work_items SET lease_expires_at = clock_timestamp() + interval '60 seconds'
                   WHERE id=$1 AND claim_generation=$2 AND locked_by=$3 AND status='leased'",
                &[&final_chunk.id, &final_chunk.claim_generation, &one.ctx().node_id],
            )
            .await?;
        assert_eq!(prepared, 1);
        running.batch_execute("SET LOCAL ROLE setjoin_worker").await?;
        let status: String = running
            .query_one(
                EXECUTE,
                &[&final_chunk.id, &i64::from(final_chunk.claim_generation), &one.ctx().node_id],
            )
            .await?
            .get(0);
        assert_eq!(status, "done");
        let reclaimed = two.ctx().work_queue.reclaim_expired(100).await?;
        assert_eq!((reclaimed.reclaimed, reclaimed.dead_lettered), (0, 0));
        assert_eq!(progress(&owner, &sweep).await?, ("processing".into(), 400, 407));
        running.commit().await?;
        assert_eq!(progress(&owner, &sweep).await?, ("done".into(), 407, 407));
        assert_eq!(
            owner.query_one("SELECT count(*) FROM public.work_dead_letters WHERE work_item_id=$1", &[&final_chunk.id])
                .await?.get::<_, i64>(0), 0
        );

        let replayed = enqueue(&owner, a.mailbox, None).await?;
        sweeps.push(replayed.clone());
        let expired = claim(&one).await?;
        expire_last_attempt(&owner, &expired).await?;
        two.ctx().work_queue.reclaim_expired(100).await?;
        let status: String = owner
            .query_one(
                EXECUTE,
                &[&expired.id, &i64::from(expired.claim_generation), &one.ctx().node_id],
            )
            .await?
            .get(0);
        assert_eq!(status, "lease_lost");
        assert_eq!(progress(&owner, &replayed).await?, ("failed".into(), 0, 407));
        owner
            .query_one(
                "SELECT work_item_id FROM public.work_queue_dlq_replay(
                     (SELECT id FROM public.work_dead_letters WHERE work_item_id=$1))",
                &[&expired.id],
            )
            .await?;
        assert_eq!(progress(&owner, &replayed).await?, ("processing".into(), 0, 407));
        assert!(RulesRetroWorker.drain_once(two.ctx()).await?);
        assert!(RulesRetroWorker.drain_once(one.ctx()).await?);
        assert!(RulesRetroWorker.drain_once(two.ctx()).await?);
        assert_eq!(progress(&owner, &replayed).await?, ("done".into(), 407, 407));

        let deleted_rule: i64 = owner.query_one(
            "INSERT INTO public.rules (mailbox_id,name,enabled,conditions,actions)
             VALUES ($1,'deleted during sweep',true,'[]','[{\"type\":\"mark_read\"}]') RETURNING id",
            &[&a.mailbox],
        ).await?.get(0);
        let targeted = enqueue(&owner, a.mailbox, Some(deleted_rule)).await?;
        sweeps.push(targeted.clone());
        assert!(RulesRetroWorker.drain_once(one.ctx()).await?);
        let (chunk, delivery, removed) = tokio::join!(
            RulesRetroWorker.drain_once(two.ctx()),
            async { owner.query_one(
                "SELECT deliver('raw/retro-race', '<retro-wq-delivery@test>', 'sender@test', 'Sender',
                     (SELECT email FROM public.mailboxes WHERE id=$1), '[]','[]','[]','Race', NULL,NULL,
                     'Body', NULL, 4, FALSE, now(), 'pass','pass','pass',0.0,NULL)",
                &[&a.mailbox],
            ).await },
            async { admin.query_one(
                "SELECT public.rule_personal_delete($1,$2,$3)",
                &[&a.mailbox, &a.user, &deleted_rule],
            ).await },
        );
        assert!(chunk?);
        assert!(delivery?.get::<_, Option<i64>>(0).is_some());
        assert!(removed?.get::<_, bool>(0));
        let _ = RulesRetroWorker.drain_once(one.ctx()).await?;
        let (status, processed, estimate) = progress(&owner, &targeted).await?;
        assert_eq!(status, "failed");
        assert!((200..=400).contains(&processed));
        assert_eq!(estimate, 407);

        let failed = enqueue(&owner, a.mailbox, None).await?;
        sweeps.push(failed.clone());
        let work = claim(&one).await?;
        assert!(matches!(
            one.ctx().work_queue.dead_letter(work.id, work.claim_generation, &one.ctx().node_id, "test failure").await?,
            FailOutcome::DeadLettered { .. }
        ));
        assert_eq!(progress(&owner, &failed).await?.0, "failed");
        let replacement = enqueue(&owner, a.mailbox, None).await?;
        assert_ne!(replacement, failed);
        sweeps.push(replacement);

        // The sweep and the queue item must both settle when a mailbox is
        // removed during dispatch, regardless of which transaction locks first.
        let (chunk, removal) = tokio::join!(
            RulesRetroWorker.drain_once(two.ctx()),
            fixture::remove(&admin, &a),
        );
        assert!(chunk?);
        removal?;
        while RulesRetroWorker.drain_once(two.ctx()).await? {}
        assert_eq!(owner.query_one(
            "SELECT count(*) FROM public.rules_retro_sweeps WHERE mailbox_id=$1", &[&a.mailbox]
        ).await?.get::<_, i64>(0), 0);
        assert_eq!(owner.query_one(
            "SELECT count(*) FROM public.work_items WHERE kind=$1 AND payload->>'sweep_id'=ANY($2)",
            &[&KIND, &sweeps],
        ).await?.get::<_, i64>(0), 0);
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;

    for table in ["work_items", "work_dead_letters"] {
        owner
            .execute(
                &format!(
                    "DELETE FROM public.{table} WHERE kind=$1 AND payload->>'sweep_id'=ANY($2)"
                ),
                &[&KIND, &sweeps],
            )
            .await?;
    }
    owner.execute(
        "DELETE FROM public.message_trace WHERE message_id IN ('<retro-wq-delivery@test>') OR message_id LIKE '<retro-wq-%@test>'",
        &[],
    ).await?;
    fixture::remove(&owner, &a).await?;
    one.shutdown().await?;
    two.spawn("rules-retro-worker", |ctx| RulesRetroWorker.run(ctx));
    tokio::task::yield_now().await;
    tokio::time::timeout(Duration::from_secs(3), two.shutdown()).await??;
    match result {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}
