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

#[tokio::test]
async fn cross_entrypoint_99_rule_cap_concurrency_and_notify_failure_rollback(
) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("rules-cap-concurrency") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "cap-conc").await?;
    let b = fixture::account(&owner, "cap-notify-fail").await?;
    let c_fw = fixture::account(&owner, "cap-fw-race").await?;
    let trigger_name = format!("trg_fail_rule_bell_{}", b.mailbox);
    let fn_name = format!("public.fail_rule_bell_{}", b.mailbox);

    let result = std::panic::AssertUnwindSafe(async {
        owner
            .execute(
                "INSERT INTO public.rules (mailbox_id, name)
                 SELECT $1, 'pad-' || g FROM generate_series(1, 99) AS g",
                &[&a.mailbox],
            )
            .await?;

        let mb_audit_before: i64 = owner
            .query_one(
                "SELECT count(*) FROM public.mailbox_audit_log WHERE mailbox_id = $1 AND action = 'rule.create'",
                &[&a.mailbox],
            )
            .await?
            .get(0);
        let rule_seq_before: i64 = owner
            .query_one(
                "SELECT COALESCE((SELECT seq FROM public.jmap_entity_state WHERE mailbox_id = $1 AND datatype = 'Rule'), 0)",
                &[&a.mailbox],
            )
            .await?
            .get(0);
        let bell_payload = format!("mailbox:{}:0:Rule", a.mailbox);
        let bells_before: i64 = owner
            .query_one(
                "SELECT count(*) FROM public.notify_intents WHERE channel = 'sync' AND payload = $1",
                &[&bell_payload],
            )
            .await?
            .get(0);

        let c1 = db.connect().await?;
        let c2 = db.connect().await?;
        let c3 = db.connect().await?;
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(3));

        let b1 = barrier.clone();
        let (mb1, u1) = (a.mailbox, a.user);
        let f1 = async move {
            b1.wait().await;
            c1.query_one(
                "SELECT public.rule_personal_create($1, $2, 'race-personal', true, 0, 'server', '[]'::jsonb, '[{\"type\":\"flag\"}]'::jsonb, false)::text",
                &[&mb1, &u1],
            )
            .await
            .map(|r| r.get::<_, String>(0))
        };

        let b2 = barrier.clone();
        let (mb2, u2) = (a.mailbox, a.user);
        let f2 = async move {
            b2.wait().await;
            c2.query_one(
                "SELECT public.rule_config_create($1, $2, 'race-admin', true, 0, 'server', false, '[]'::jsonb, '[{\"type\":\"flag\"}]'::jsonb, false)::text",
                &[&u2, &mb2],
            )
            .await
            .map(|r| r.get::<_, String>(0))
        };

        let b3 = barrier;
        let (mb3, u3) = (a.mailbox, a.user);
        let f3 = async move {
            b3.wait().await;
            c3.query_one(
                "SELECT public.rule_config_forwarding_save($1, $2, NULL, NULL, 'race100@example.test', true)",
                &[&u3, &mb3],
            )
            .await
            .map(|r| r.get::<_, String>(0))
        };

        let (r1, r2, r3) = tokio::join!(f1, f2, f3);
        let mut successes = Vec::new();
        let mut cap_errors = Vec::new();
        for (idx, res) in [(1, r1), (2, r2), (3, r3)] {
            match res {
                Ok(id) => {
                    let parsed: i64 = id.parse()?;
                    successes.push((idx, parsed));
                }
                Err(err) => {
                    let db_err = err.as_db_error().ok_or("expected db error on cap race")?;
                    assert_eq!(db_err.code().code(), "23514", "unexpected sqlstate: {db_err:?}");
                    assert!(
                        db_err.message().contains("rule limit reached for this mailbox"),
                        "unexpected cap message: {}",
                        db_err.message()
                    );
                    cap_errors.push(idx);
                }
            }
        }
        assert_eq!(successes.len(), 1, "expected exactly 1 winner, got {successes:?}");
        assert_eq!(cap_errors.len(), 2, "expected 2 cap rejections, got {cap_errors:?}");

        let rules_after: i64 = owner
            .query_one(
                "SELECT count(*) FROM public.rules WHERE mailbox_id = $1 AND NOT is_transport_rule",
                &[&a.mailbox],
            )
            .await?
            .get(0);
        assert_eq!(rules_after, 100);
        let mb_audit_after: i64 = owner
            .query_one(
                "SELECT count(*) FROM public.mailbox_audit_log WHERE mailbox_id = $1 AND action = 'rule.create'",
                &[&a.mailbox],
            )
            .await?
            .get(0);
        assert_eq!(mb_audit_after, mb_audit_before + 1);
        let rule_seq_after: i64 = owner
            .query_one(
                "SELECT seq FROM public.jmap_entity_state WHERE mailbox_id = $1 AND datatype = 'Rule'",
                &[&a.mailbox],
            )
            .await?
            .get(0);
        assert_eq!(rule_seq_after, rule_seq_before + 1);
        let bells_after: i64 = owner
            .query_one(
                "SELECT count(*) FROM public.notify_intents WHERE channel = 'sync' AND payload = $1",
                &[&bell_payload],
            )
            .await?
            .get(0);
        assert_eq!(bells_after, bells_before + 1);

        // P1-01: forwarding-vs-forwarding race at 99 rules must serialize without deadlock (40P01).
        owner
            .execute(
                "INSERT INTO public.rules (mailbox_id, name)
                 SELECT $1, 'pad-fw-' || g FROM generate_series(1, 99) AS g",
                &[&c_fw.mailbox],
            )
            .await?;
        let cf1 = db.connect().await?;
        let cf2 = db.connect().await?;
        let fw_barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
        let (b_f1, mb_f1, u_f1) = (fw_barrier.clone(), c_fw.mailbox, c_fw.user);
        let fw1 = async move {
            b_f1.wait().await;
            cf1.query_one(
                "SELECT public.rule_config_forwarding_save($1, $2, NULL, NULL, 'fw1@example.test', true)",
                &[&u_f1, &mb_f1],
            )
            .await
            .map(|r| r.get::<_, String>(0))
        };
        let (b_f2, mb_f2, u_f2) = (fw_barrier, c_fw.mailbox, c_fw.user);
        let fw2 = async move {
            b_f2.wait().await;
            cf2.query_one(
                "SELECT public.rule_config_forwarding_save($1, $2, NULL, NULL, 'fw2@example.test', true)",
                &[&u_f2, &mb_f2],
            )
            .await
            .map(|r| r.get::<_, String>(0))
        };
        let (fr1, fr2) = tokio::join!(fw1, fw2);
        let mut fw_wins = 0usize;
        let mut fw_caps = 0usize;
        for res in [fr1, fr2] {
            match res {
                Ok(_id) => {
                    fw_wins += 1;
                }
                Err(err) => {
                    let db_err = err.as_db_error().ok_or("expected db error on forwarding cap race")?;
                    assert_ne!(db_err.code().code(), "40P01", "forwarding race must not deadlock: {db_err:?}");
                    assert_eq!(db_err.code().code(), "23514", "unexpected sqlstate: {db_err:?}");
                    assert!(
                        db_err.message().contains("rule limit reached for this mailbox"),
                        "unexpected cap message: {}",
                        db_err.message()
                    );
                    fw_caps += 1;
                }
            }
        }
        assert_eq!(fw_wins, 1, "expected exactly 1 forwarding race winner");
        assert_eq!(fw_caps, 1, "expected exactly 1 forwarding cap rejection");
        assert_eq!(
            owner
                .query_one(
                    "SELECT count(*) FROM public.rules WHERE mailbox_id = $1 AND NOT is_transport_rule",
                    &[&c_fw.mailbox],
                )
                .await?
                .get::<_, i64>(0),
            100
        );

        // Notification write failure rolls back all three entrypoints atomically.
        let b_rules_before: i64 = owner
            .query_one("SELECT count(*) FROM public.rules WHERE mailbox_id = $1", &[&b.mailbox])
            .await?
            .get(0);
        let b_mb_audit_before: i64 = owner
            .query_one("SELECT count(*) FROM public.mailbox_audit_log WHERE mailbox_id = $1", &[&b.mailbox])
            .await?
            .get(0);
        let b_admin_audit_before: i64 = owner
            .query_one(
                "SELECT count(*) FROM public.admin_audit_log WHERE user_id = $1 AND action = 'rule_config_create'",
                &[&b.user],
            )
            .await?
            .get(0);
        let b_seq_before: i64 = owner
            .query_one(
                "SELECT COALESCE((SELECT seq FROM public.jmap_entity_state WHERE mailbox_id = $1 AND datatype = 'Rule'), 0)",
                &[&b.mailbox],
            )
            .await?
            .get(0);
        let b_bell_payload = format!("mailbox:{}:0:Rule", b.mailbox);

        owner
            .batch_execute(&format!(
                "CREATE FUNCTION {fn_name}() RETURNS trigger LANGUAGE plpgsql AS $$
                 BEGIN RAISE EXCEPTION 'injected notify_intents failure'; END $$;
                 CREATE TRIGGER {trigger_name} BEFORE INSERT ON public.notify_intents
                 FOR EACH ROW WHEN (NEW.channel = 'sync' AND NEW.payload = '{b_bell_payload}')
                 EXECUTE FUNCTION {fn_name}();"
            ))
            .await?;

        let err_p = owner
            .query_one(
                "SELECT public.rule_personal_create($1, $2, 'nf-personal', true, 0, 'server', '[]'::jsonb, '[{\"type\":\"flag\"}]'::jsonb, false)",
                &[&b.mailbox, &b.user],
            )
            .await
            .unwrap_err();
        let msg_p = err_p.as_db_error().ok_or("expected db error")?.message().to_owned();
        assert!(msg_p.contains("injected notify_intents failure"), "got: {msg_p}");

        let err_a = owner
            .query_one(
                "SELECT public.rule_config_create($1, $2, 'nf-admin', true, 0, 'server', false, '[]'::jsonb, '[{\"type\":\"flag\"}]'::jsonb, false)",
                &[&b.user, &b.mailbox],
            )
            .await
            .unwrap_err();
        let msg_a = err_a.as_db_error().ok_or("expected db error")?.message().to_owned();
        assert!(msg_a.contains("injected notify_intents failure"), "got: {msg_a}");

        let err_f = owner
            .query_one(
                "SELECT public.rule_config_forwarding_save($1, $2, NULL, NULL, 'nf@example.test', true)",
                &[&b.user, &b.mailbox],
            )
            .await
            .unwrap_err();
        let msg_f = err_f.as_db_error().ok_or("expected db error")?.message().to_owned();
        assert!(msg_f.contains("injected notify_intents failure"), "got: {msg_f}");

        assert_eq!(
            owner
                .query_one("SELECT count(*) FROM public.rules WHERE mailbox_id = $1", &[&b.mailbox])
                .await?
                .get::<_, i64>(0),
            b_rules_before
        );
        assert_eq!(
            owner
                .query_one("SELECT count(*) FROM public.mailbox_audit_log WHERE mailbox_id = $1", &[&b.mailbox])
                .await?
                .get::<_, i64>(0),
            b_mb_audit_before
        );
        assert_eq!(
            owner
                .query_one(
                    "SELECT count(*) FROM public.admin_audit_log WHERE user_id = $1 AND action = 'rule_config_create'",
                    &[&b.user],
                )
                .await?
                .get::<_, i64>(0),
            b_admin_audit_before
        );
        assert_eq!(
            owner
                .query_one(
                    "SELECT COALESCE((SELECT seq FROM public.jmap_entity_state WHERE mailbox_id = $1 AND datatype = 'Rule'), 0)",
                    &[&b.mailbox],
                )
                .await?
                .get::<_, i64>(0),
            b_seq_before
        );
        assert_eq!(
            owner
                .query_one(
                    "SELECT count(*) FROM public.notify_intents WHERE channel = 'sync' AND payload = $1",
                    &[&b_bell_payload],
                )
                .await?
                .get::<_, i64>(0),
            0
        );
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;

    let drop_res = owner
        .batch_execute(&format!(
            "DROP TRIGGER IF EXISTS {trigger_name} ON public.notify_intents;
             DROP FUNCTION IF EXISTS {fn_name}();"
        ))
        .await;
    let notify_res = owner
        .execute(
            "DELETE FROM public.notify_intents WHERE channel = 'sync' AND payload IN ($1, $2, $3)",
            &[
                &format!("mailbox:{}:0:Rule", a.mailbox),
                &format!("mailbox:{}:0:Rule", b.mailbox),
                &format!("mailbox:{}:0:Rule", c_fw.mailbox),
            ],
        )
        .await;
    let rm_a = fixture::remove(&owner, &a).await;
    let rm_b = fixture::remove(&owner, &b).await;
    let rm_c = fixture::remove(&owner, &c_fw).await;
    match result {
        Ok(res) => {
            res?;
            drop_res?;
            notify_res?;
            rm_a?;
            rm_b?;
            rm_c?;
            Ok(())
        }
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

#[tokio::test]
async fn admin_rule_delete_and_update_serialize_with_personal_edit_without_deadlock(
) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("rules-lock-order") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "lock-order-a").await?;
    let b_mb: i64 = owner
        .query_one(
            "INSERT INTO public.mailboxes (user_id, domain_id, email, display_name, is_primary)
             SELECT $1, domain_id, $2, 'Lock Order Sec', false FROM public.mailboxes WHERE id = $3 RETURNING id",
            &[
                &a.user,
                &format!("lock-order-sec-{}@test.local", a.user),
                &a.mailbox,
            ],
        )
        .await?
        .get(0);

    let result = std::panic::AssertUnwindSafe(async {
        let c1 = db.connect().await?;
        let c2 = db.connect().await?;
        for round in 0..8 {
            let rid: i64 = owner
                .query_one(
                    "INSERT INTO public.rules (mailbox_id, name, enabled, priority, run_on, conditions, actions, stop_processing)
                     VALUES ($1, $2, true, 1, 'server', '[]'::jsonb, '[{\"type\":\"flag\"}]'::jsonb, false)
                     RETURNING id",
                    &[&a.mailbox, &format!("lock-race-{round}")],
                )
                .await?
                .get(0);

            let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
            let b_upd = barrier.clone();
            let b_del = barrier;
            let (mb_u, uid_u) = (a.mailbox, a.user);
            let f_upd = async {
                b_upd.wait().await;
                c1.query_one(
                    "SELECT public.rule_personal_update($1, $2, $3, 'edited', true, 2, 'server', '[]'::jsonb, '[{\"type\":\"flag\"}]'::jsonb, false)",
                    &[&mb_u, &uid_u, &rid],
                )
                .await
                .map(|r| r.get::<_, bool>(0))
            };
            let f_del = async {
                b_del.wait().await;
                c2.query_one(
                    "SELECT public.rule_config_delete($1, $2)",
                    &[&uid_u, &rid],
                )
                .await
                .map(|r| r.get::<_, bool>(0))
            };
            let (r_upd, r_del) = tokio::join!(f_upd, f_del);
            let updated = r_upd.map_err(|e| format!("personal_update failed (round {round}): {e}"))?;
            let deleted = r_del.map_err(|e| format!("config_delete failed (round {round}): {e}"))?;
            assert!(deleted, "admin delete must eventually remove rule in round {round}");
            let remaining: i64 = owner
                .query_one("SELECT count(*) FROM public.rules WHERE id = $1", &[&rid])
                .await?
                .get(0);
            assert_eq!(remaining, 0, "rule {rid} must be deleted (updated={updated})");
        }

        // Opposing mailbox-transfer lock order on rule_config_update must also never deadlock (40P01).
        for round in 0..6 {
            let r_ab: i64 = owner
                .query_one(
                    "INSERT INTO public.rules (mailbox_id, name, enabled, priority, run_on, conditions, actions, stop_processing)
                     VALUES ($1, $2, true, 1, 'server', '[]'::jsonb, '[{\"type\":\"flag\"}]'::jsonb, false)
                     RETURNING id",
                    &[&a.mailbox, &format!("xfer-ab-{round}")],
                )
                .await?
                .get(0);
            let r_ba: i64 = owner
                .query_one(
                    "INSERT INTO public.rules (mailbox_id, name, enabled, priority, run_on, conditions, actions, stop_processing)
                     VALUES ($1, $2, true, 1, 'server', '[]'::jsonb, '[{\"type\":\"flag\"}]'::jsonb, false)
                     RETURNING id",
                    &[&b_mb, &format!("xfer-ba-{round}")],
                )
                .await?
                .get(0);
            let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
            let b1 = barrier.clone();
            let b2 = barrier;
            let uid = a.user;
            let f1 = async {
                b1.wait().await;
                c1.query_one(
                    "SELECT public.rule_config_update($1, $2, $3, NULL, NULL, NULL, NULL, false, NULL, NULL, NULL)",
                    &[&uid, &r_ab, &b_mb],
                )
                .await
                .map(|r| r.get::<_, bool>(0))
            };
            let f2 = async {
                b2.wait().await;
                c2.query_one(
                    "SELECT public.rule_config_update($1, $2, $3, NULL, NULL, NULL, NULL, false, NULL, NULL, NULL)",
                    &[&uid, &r_ba, &a.mailbox],
                )
                .await
                .map(|r| r.get::<_, bool>(0))
            };
            let (u1, u2) = tokio::join!(f1, f2);
            assert!(u1.map_err(|e| format!("xfer A->B round {round}: {e}"))?);
            assert!(u2.map_err(|e| format!("xfer B->A round {round}: {e}"))?);
        }
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;

    let notify_res = owner
        .execute(
            "DELETE FROM public.notify_intents WHERE channel = 'sync' AND payload IN ($1, $2)",
            &[
                &format!("mailbox:{}:0:Rule", a.mailbox),
                &format!("mailbox:{}:0:Rule", b_mb),
            ],
        )
        .await;
    let audit_res = owner
        .batch_execute(&format!(
            "BEGIN; SET LOCAL session_replication_role=replica; \
             DELETE FROM public.mailbox_audit_log WHERE mailbox_id = {b_mb}; COMMIT;"
        ))
        .await;
    let mb_res = owner
        .execute("DELETE FROM public.mailboxes WHERE id = $1", &[&b_mb])
        .await;
    let rm_a = fixture::remove(&owner, &a).await;
    match result {
        Ok(res) => {
            res?;
            notify_res?;
            audit_res?;
            mb_res?;
            rm_a?;
            Ok(())
        }
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

#[tokio::test]
async fn real_chunked_sweep_mid_chunk_failure_retry_preserves_cursor_dedup_and_timeout(
) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("rules-retro-midchunk") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "retro-midchunk").await?;
    let worker = WorkerSupervisor::boot(
        SupervisorConfig::new(db.worker_dsn()).with_node_id("rules-retro-midchunk"),
    )
    .await?;
    let seq_name = format!("public.retro_midchunk_seq_{}", a.mailbox);
    let fn_name = format!("public.fail_retro_midchunk_{}", a.mailbox);
    let trg_name = format!("trg_fail_retro_midchunk_{}", a.mailbox);
    let mut sweeps = Vec::new();

    let result = std::panic::AssertUnwindSafe(async {
        owner
            .execute(
                "WITH ins AS (
                     INSERT INTO public.messages (mailbox_id, folder_id, message_id, subject, from_addr, thread_id, raw_ref, received_at)
                     SELECT $1, $2, '<midchunk-' || g || '@test>', 'midchunk-target', 'sender@midchunk.test',
                            'midchunk-' || g, 'raw-midchunk-' || g, now() - (g || ' seconds')::interval
                       FROM generate_series(1, 250) AS g
                     RETURNING id, received_at
                 )
                 INSERT INTO public.message_tags (message_id, received_at, tag_id, added_by, is_primary)
                 SELECT id, received_at, $2, 'delivery', true FROM ins",
                &[&a.mailbox, &a.inbox],
            )
            .await?;
        let rule_id: i64 = owner
            .query_one(
                "INSERT INTO public.rules (mailbox_id, name, enabled, conditions, actions)
                 VALUES ($1, 'midchunk-flag-archive', true,
                         '[{\"field\":\"subject\",\"op\":\"equals\",\"value\":\"midchunk-target\"}]'::jsonb,
                         '[{\"type\":\"flag\"},{\"type\":\"archive\"}]'::jsonb)
                 RETURNING id",
                &[&a.mailbox],
            )
            .await?
            .get(0);

        let sweep = enqueue(&owner, a.mailbox, Some(rule_id)).await?;
        sweeps.push(sweep.clone());
        assert_eq!(progress(&owner, &sweep).await?, ("pending".into(), 0, 252));

        owner
            .batch_execute(&format!(
                "CREATE SEQUENCE {seq_name};
                 CREATE FUNCTION {fn_name}() RETURNS trigger LANGUAGE plpgsql AS $$
                 BEGIN
                     IF nextval('{seq_name}') >= 5 THEN
                         RAISE EXCEPTION 'injected mid-chunk transient error' USING ERRCODE = 'P0009';
                     END IF;
                     RETURN NEW;
                 END $$;
                 CREATE TRIGGER {trg_name} BEFORE INSERT ON public.mailbox_audit_log
                 FOR EACH ROW WHEN (NEW.mailbox_id = {} AND NEW.action = 'rule.match')
                 EXECUTE FUNCTION {fn_name}();",
                a.mailbox
            ))
            .await?;

        assert!(RulesRetroWorker.drain_once(worker.ctx()).await?);
        let seq_val: i64 = owner
            .query_one(&format!("SELECT last_value FROM {seq_name}"), &[])
            .await?
            .get(0);
        assert_eq!(seq_val, 5, "mid-chunk failure trigger must fire on the 5th match");
        let item_row = owner
            .query_one(
                "SELECT id, status, attempts, last_error FROM public.work_items WHERE kind = $1 AND payload->>'sweep_id' = $2",
                &[&KIND, &sweep],
            )
            .await?;
        let item_id: i64 = item_row.get(0);
        assert_eq!(item_row.get::<_, String>(1), "pending");
        assert_eq!(item_row.get::<_, i32>(2), 1);
        let last_error = item_row.get::<_, Option<String>>(3).unwrap_or_default();
        assert!(
            last_error.contains("(P0009)"),
            "unexpected work_items.last_error: {last_error}"
        );

        let sweep_after_fail = owner
            .query_one(
                "SELECT status, processed, next_chunk_seq, cursor_received_at IS NULL, cursor_message_id IS NULL
                   FROM public.rules_retro_sweeps WHERE id = $1::text::uuid",
                &[&sweep],
            )
            .await?;
        assert_eq!(sweep_after_fail.get::<_, String>(0), "pending");
        assert_eq!(sweep_after_fail.get::<_, i64>(1), 0);
        assert_eq!(sweep_after_fail.get::<_, i32>(2), 0);
        assert!(sweep_after_fail.get::<_, bool>(3));
        assert!(sweep_after_fail.get::<_, bool>(4));
        assert_eq!(
            owner
                .query_one(
                    "SELECT count(*) FROM public.rule_applications WHERE mailbox_id = $1 AND rule_id = $2",
                    &[&a.mailbox, &rule_id],
                )
                .await?
                .get::<_, i64>(0),
            0
        );
        assert_eq!(
            owner
                .query_one(
                    "SELECT count(*) FROM public.messages WHERE mailbox_id = $1 AND is_flagged",
                    &[&a.mailbox],
                )
                .await?
                .get::<_, i64>(0),
            0
        );

        owner
            .batch_execute(&format!(
                "DROP TRIGGER {trg_name} ON public.mailbox_audit_log;
                 DROP FUNCTION {fn_name}();
                 DROP SEQUENCE {seq_name};"
            ))
            .await?;
        owner
            .execute(
                "UPDATE public.work_items SET run_at = now() WHERE id = $1",
                &[&item_id],
            )
            .await?;

        assert!(RulesRetroWorker.drain_once(worker.ctx()).await?);
        assert_eq!(progress(&owner, &sweep).await?, ("processing".into(), 200, 252));

        // Execute chunk 2 inside a session carrying an explicit caller timeout and verify
        // rules_retro_execute_chunk does not clobber caller statement_timeout.
        let chunk2 = claim(&worker).await?;
        let mut sess = db.connect().await?;
        sess.batch_execute("SET statement_timeout = '4321ms'").await?;
        {
            let tx = sess.transaction().await?;
            tx.batch_execute("SET LOCAL ROLE setjoin_worker").await?;
            tx.batch_execute("SET LOCAL statement_timeout = '20000ms'").await?;
            let status: String = tx
                .query_one(
                    EXECUTE,
                    &[
                        &chunk2.id,
                        &i64::from(chunk2.claim_generation),
                        &worker.ctx().node_id,
                    ],
                )
                .await?
                .get(0);
            assert_eq!(status, "done");
            let tx_timeout: String = tx.query_one("SHOW statement_timeout", &[]).await?.get(0);
            assert_eq!(tx_timeout, "20s", "reducer must not overwrite transaction-local timeout");
            tx.commit().await?;
        }
        let preserved: String = sess.query_one("SHOW statement_timeout", &[]).await?.get(0);
        assert_eq!(preserved, "4321ms");
        sess.batch_execute("RESET statement_timeout").await?;
        assert_eq!(progress(&owner, &sweep).await?, ("done".into(), 252, 252));

        let dedup = owner
            .query_one(
                "SELECT count(*), count(DISTINCT message_id) FROM public.rule_applications WHERE mailbox_id = $1 AND rule_id = $2",
                &[&a.mailbox, &rule_id],
            )
            .await?;
        assert_eq!(dedup.get::<_, i64>(0), 250);
        assert_eq!(dedup.get::<_, i64>(1), 250);
        let audit_dedup = owner
            .query_one(
                "SELECT count(*), count(*) FILTER (WHERE (details->>'rule_id')::bigint = $2)
                   FROM public.mailbox_audit_log WHERE mailbox_id = $1 AND action = 'rule.match'",
                &[&a.mailbox, &rule_id],
            )
            .await?;
        assert_eq!(audit_dedup.get::<_, i64>(0), 250);
        assert_eq!(audit_dedup.get::<_, i64>(1), 250);
        assert_eq!(
            owner
                .query_one(
                    "SELECT count(*) FROM public.messages WHERE mailbox_id = $1 AND is_flagged",
                    &[&a.mailbox],
                )
                .await?
                .get::<_, i64>(0),
            250
        );
        assert_eq!(
            owner
                .query_one(
                    "SELECT count(*) FROM public.message_tags mt
                      JOIN public.messages m ON m.id = mt.message_id AND m.received_at = mt.received_at
                     WHERE m.mailbox_id = $1 AND m.subject = 'midchunk-target' AND mt.tag_id = $2",
                    &[&a.mailbox, &a.inbox],
                )
                .await?
                .get::<_, i64>(0),
            0
        );
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;

    let _ = owner
        .batch_execute(&format!(
            "DROP TRIGGER IF EXISTS {trg_name} ON public.mailbox_audit_log;
             DROP FUNCTION IF EXISTS {fn_name}();
             DROP SEQUENCE IF EXISTS {seq_name};"
        ))
        .await;
    for table in ["work_items", "work_dead_letters"] {
        let _ = owner
            .execute(
                &format!(
                    "DELETE FROM public.{table} WHERE kind = $1 AND payload->>'sweep_id' = ANY($2)"
                ),
                &[&KIND, &sweeps],
            )
            .await;
    }
    let _ = owner
        .execute(
            "DELETE FROM public.message_trace WHERE message_id LIKE '<midchunk-%@test>'",
            &[],
        )
        .await;
    let _ = fixture::remove(&owner, &a).await;
    worker.shutdown().await?;
    match result {
        Ok(res) => res,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

#[tokio::test]
async fn cross_owner_transfer_vs_personal_create_respects_99_rule_cap_and_no_deadlock(
) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("rules-xfer-cap-race") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "xfer-cap-admin").await?;
    let b = fixture::account(&owner, "xfer-cap-target").await?;
    let role_name = format!("rules-xfer-cap-{}", a.user);

    let result = std::panic::AssertUnwindSafe(async {
        let rg_id: i64 = owner
            .query_one(
                "INSERT INTO public.admin_role_groups(name, permissions, domain_scope)
                 VALUES ($1, ARRAY['mail.pipeline'], NULL) RETURNING id",
                &[&role_name],
            )
            .await?
            .get(0);
        owner
            .execute(
                "INSERT INTO public.admin_role_assignments(user_id, role_group_id, granted_by, eligible)
                 VALUES ($1, $2, $1, false)",
                &[&a.user, &rg_id],
            )
            .await?;

        let c1 = db.connect().await?;
        let c2 = db.connect().await?;

        for round in 0..6 {
            owner
                .execute(
                    "DELETE FROM public.rules WHERE mailbox_id = $1 AND NOT is_transport_rule",
                    &[&b.mailbox],
                )
                .await?;
            owner
                .execute(
                    "INSERT INTO public.rules (mailbox_id, name)
                     SELECT $1, 'b-pad-' || g FROM generate_series(1, 99) AS g",
                    &[&b.mailbox],
                )
                .await?;
            let src_rule: i64 = owner
                .query_one(
                    "INSERT INTO public.rules (mailbox_id, name, enabled, priority, run_on, conditions, actions, stop_processing)
                     VALUES ($1, $2, true, 1, 'server', '[]'::jsonb, '[{\"type\":\"flag\"}]'::jsonb, false)
                     RETURNING id",
                    &[&a.mailbox, &format!("xfer-src-{round}")],
                )
                .await?
                .get(0);

            let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
            let b_xfer = barrier.clone();
            let b_cre = barrier;
            let (u_a, dst_mb, u_b) = (a.user, b.mailbox, b.user);

            let f_xfer = async {
                b_xfer.wait().await;
                c1.query_one(
                    "SELECT public.rule_config_update($1, $2, $3, NULL, NULL, NULL, NULL, false, NULL, NULL, NULL)",
                    &[&u_a, &src_rule, &dst_mb],
                )
                .await
                .map(|r| r.get::<_, bool>(0))
            };
            let f_cre = async {
                b_cre.wait().await;
                c2.query_one(
                    "SELECT public.rule_personal_create($1, $2, 'b-personal-100', true, 0, 'server', '[]'::jsonb, '[{\"type\":\"flag\"}]'::jsonb, false)",
                    &[&dst_mb, &u_b],
                )
                .await
                .map(|r| r.get::<_, i64>(0))
            };

            let (r_xfer, r_cre) = tokio::join!(f_xfer, f_cre);
            let mut winners = 0usize;
            let mut cap_rejects = 0usize;

            match r_xfer {
                Ok(ok) => {
                    assert!(ok, "cross-owner transfer in round {round} returned false");
                    winners += 1;
                }
                Err(err) => {
                    let db_err = err.as_db_error().ok_or("expected db error on xfer")?;
                    assert_ne!(db_err.code().code(), "40P01", "deadlock in xfer round {round}: {db_err:?}");
                    assert_eq!(db_err.code().code(), "23514", "unexpected sqlstate on xfer: {db_err:?}");
                    assert!(
                        db_err.message().contains("rule limit reached for this mailbox"),
                        "unexpected xfer cap message: {}",
                        db_err.message()
                    );
                    cap_rejects += 1;
                }
            }
            match r_cre {
                Ok(_id) => {
                    winners += 1;
                }
                Err(err) => {
                    let db_err = err.as_db_error().ok_or("expected db error on personal create")?;
                    assert_ne!(db_err.code().code(), "40P01", "deadlock in create round {round}: {db_err:?}");
                    assert_eq!(db_err.code().code(), "23514", "unexpected sqlstate on create: {db_err:?}");
                    assert!(
                        db_err.message().contains("rule limit reached for this mailbox"),
                        "unexpected create cap message: {}",
                        db_err.message()
                    );
                    cap_rejects += 1;
                }
            }

            assert_eq!(winners, 1, "expected 1 winner in round {round}");
            assert_eq!(cap_rejects, 1, "expected 1 cap rejection in round {round}");
            let count_after: i64 = owner
                .query_one(
                    "SELECT count(*) FROM public.rules WHERE mailbox_id = $1 AND NOT is_transport_rule",
                    &[&b.mailbox],
                )
                .await?
                .get(0);
            assert_eq!(count_after, 100, "mailbox B count exceeded 100 in round {round}");
        }
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;

    let role_assign_res = owner
        .execute(
            "DELETE FROM public.admin_role_assignments WHERE user_id = $1",
            &[&a.user],
        )
        .await;
    let role_group_res = owner
        .execute(
            "DELETE FROM public.admin_role_groups WHERE name = $1",
            &[&role_name],
        )
        .await;
    let notify_res = owner
        .execute(
            "DELETE FROM public.notify_intents WHERE channel = 'sync' AND payload IN ($1, $2)",
            &[
                &format!("mailbox:{}:0:Rule", a.mailbox),
                &format!("mailbox:{}:0:Rule", b.mailbox),
            ],
        )
        .await;
    let rm_b = fixture::remove(&owner, &b).await;
    let rm_a = fixture::remove(&owner, &a).await;
    match result {
        Ok(res) => {
            res?;
            role_assign_res?;
            role_group_res?;
            notify_res?;
            rm_b?;
            rm_a?;
            Ok(())
        }
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

struct RetryCase<'a> {
    mb_high: i64,
    mb_low: i64,
    rule_id: i64,
    sql: &'a str,
    uid: i64,
}

async fn assert_retry_releases_high_lock_and_holds_low_lock(
    owner: &Client,
    locker: &mut Client,
    contender: &mut Client,
    probe: &Client,
    contender_pid: i32,
    case: RetryCase<'_>,
) -> Result<(), BoxError> {
    let RetryCase {
        mb_high,
        mb_low,
        rule_id,
        sql,
        uid,
    } = case;
    let lock_tx = locker.transaction().await?;
    lock_tx
        .query_one(
            "SELECT id FROM public.mailboxes WHERE id = $1 FOR UPDATE",
            &[&mb_high],
        )
        .await?;

    let contender_tx = contender.transaction().await?;
    {
        let params: [&(dyn tokio_postgres::types::ToSql + Sync); 2] = [&uid, &rule_id];
        let fut = contender_tx.query_one(sql, &params);
        tokio::pin!(fut);
        let mut blocked = false;
        let mut early_res = None;
        for _ in 0..40 {
            tokio::select! {
                res = &mut fut => {
                    early_res = Some(res);
                    break;
                }
                _ = tokio::time::sleep(Duration::from_millis(25)) => {
                    let wait_type: Option<String> = owner
                        .query_one("SELECT wait_event_type FROM pg_stat_activity WHERE pid = $1", &[&contender_pid])
                        .await?
                        .get(0);
                    if wait_type.as_deref() == Some("Lock") {
                        blocked = true;
                        break;
                    }
                }
            }
        }
        assert!(
            early_res.is_none() && blocked,
            "expected contender ({sql}) to block on mb_high"
        );
        lock_tx
            .execute(
                "UPDATE public.rules SET mailbox_id = $1 WHERE id = $2",
                &[&mb_low, &rule_id],
            )
            .await?;
        lock_tx.commit().await?;
        let converged = fut.await?.get::<_, bool>(0);
        assert!(
            converged,
            "expected subtransaction retry convergence for {sql}"
        );
    }

    // While contender_tx stays OPEN after retry, mb_high must ALREADY be lockable
    // (stale lock rolled back by savepoint) and mb_low must STILL be locked (55P03).
    let high_unlocked: i64 = probe
        .query_one(
            "SELECT id FROM public.mailboxes WHERE id = $1 FOR UPDATE NOWAIT",
            &[&mb_high],
        )
        .await
        .map_err(|e| format!("mb_high stale lock was retained across retry: {e}"))?
        .get(0);
    assert_eq!(high_unlocked, mb_high);

    let low_err = probe
        .query_one(
            "SELECT id FROM public.mailboxes WHERE id = $1 FOR UPDATE NOWAIT",
            &[&mb_low],
        )
        .await
        .unwrap_err();
    let low_db_err = low_err
        .as_db_error()
        .ok_or("expected db lock_not_available error on mb_low")?;
    assert_eq!(
        low_db_err.code().code(),
        "55P03",
        "expected mb_low to remain locked while contender_tx is open: {low_db_err:?}"
    );

    contender_tx.commit().await?;
    Ok(())
}

#[tokio::test]
async fn scope_change_retry_releases_stale_locks_and_converges_without_deadlock(
) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("rules-scope-retry") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "scope-retry-a").await?;
    let mb_high: i64 = owner
        .query_one(
            "INSERT INTO public.mailboxes (user_id, domain_id, email, display_name, is_primary)
             SELECT $1, domain_id, $2, 'Scope Retry High', false FROM public.mailboxes WHERE id = $3 RETURNING id",
            &[
                &a.user,
                &format!("scope-retry-hi-{}@test.local", a.user),
                &a.mailbox,
            ],
        )
        .await?
        .get(0);
    let mb_low = a.mailbox;
    assert!(mb_low < mb_high);

    let result = std::panic::AssertUnwindSafe(async {
        let mut locker = db.connect().await?;
        let mut contender = db.connect().await?;
        let probe = db.connect().await?;
        let contender_pid: i32 = contender.query_one("SELECT pg_backend_pid()", &[]).await?.get(0);

        let upd_rule: i64 = owner
            .query_one(
                "INSERT INTO public.rules (mailbox_id, name, enabled, priority, run_on, conditions, actions, stop_processing)
                 VALUES ($1, 'scope-retry-upd', true, 1, 'server', '[]'::jsonb, '[{\"type\":\"flag\"}]'::jsonb, false)
                 RETURNING id",
                &[&mb_high],
            )
            .await?
            .get(0);
        assert_retry_releases_high_lock_and_holds_low_lock(
            &owner,
            &mut locker,
            &mut contender,
            &probe,
            contender_pid,
            RetryCase {
                mb_high,
                mb_low,
                rule_id: upd_rule,
                sql: "SELECT public.rule_config_update($1, $2, NULL, 'Retried Rename', NULL, NULL, NULL, NULL, NULL, NULL, NULL)",
                uid: a.user,
            },
        )
        .await?;
        let updated_row = owner
            .query_one("SELECT mailbox_id, name FROM public.rules WHERE id = $1", &[&upd_rule])
            .await?;
        assert_eq!(updated_row.get::<_, i64>(0), mb_low);
        assert_eq!(updated_row.get::<_, String>(1), "Retried Rename");

        let del_rule: i64 = owner
            .query_one(
                "INSERT INTO public.rules (mailbox_id, name, enabled, priority, run_on, conditions, actions, stop_processing)
                 VALUES ($1, 'scope-retry-del', true, 1, 'server', '[]'::jsonb, '[{\"type\":\"flag\"}]'::jsonb, false)
                 RETURNING id",
                &[&mb_high],
            )
            .await?
            .get(0);
        assert_retry_releases_high_lock_and_holds_low_lock(
            &owner,
            &mut locker,
            &mut contender,
            &probe,
            contender_pid,
            RetryCase {
                mb_high,
                mb_low,
                rule_id: del_rule,
                sql: "SELECT public.rule_config_delete($1, $2)",
                uid: a.user,
            },
        )
        .await?;
        let remaining: i64 = owner
            .query_one("SELECT count(*) FROM public.rules WHERE id = $1", &[&del_rule])
            .await?
            .get(0);
        assert_eq!(remaining, 0);

        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;

    let notify_res = owner
        .execute(
            "DELETE FROM public.notify_intents WHERE channel = 'sync' AND payload IN ($1, $2)",
            &[
                &format!("mailbox:{}:0:Rule", mb_low),
                &format!("mailbox:{}:0:Rule", mb_high),
            ],
        )
        .await;
    let audit_res = owner
        .batch_execute(&format!(
            "BEGIN; SET LOCAL session_replication_role=replica; \
             DELETE FROM public.mailbox_audit_log WHERE mailbox_id = {mb_high}; COMMIT;"
        ))
        .await;
    let mb_res = owner
        .execute("DELETE FROM public.mailboxes WHERE id = $1", &[&mb_high])
        .await;
    let rm_a = fixture::remove(&owner, &a).await;
    match result {
        Ok(res) => {
            res?;
            notify_res?;
            audit_res?;
            mb_res?;
            rm_a?;
            Ok(())
        }
        Err(panic) => std::panic::resume_unwind(panic),
    }
}
