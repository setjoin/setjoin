//! Live-DB integration tests for `setjoin-workqueue` (Wave 2.1, #548):
//! - 8-worker concurrent `SKIP LOCKED` claim over 200 items (zero overlaps)
//! - per-kind `max_concurrency = 3` cap + lowered cap (`active > cap`, zero PG `2201W`)
//! - late `heartbeat()` after lease expiry returns `false` without breaching `max_concurrency`
//! - `claim_generation` fencing across `complete` / `fail_transient` / `heartbeat`
//! - jittered backoff + poison-pill DLQ via `reclaim_expired` + UTF-8 multibyte truncation
//! - `execute_scheduled_action_work` + `complete_tx` same-tx atomicity
//! - content-free `work` / `sync` wakeup bells via `ListenHub` + `pg_terminate_backend`
//!   reconnect recovery + fallback poll

use std::collections::HashSet;
use std::time::Duration;

use serde_json::json;
use setjoin_conformance::harness::Db;
use setjoin_pg::{operator::OperatorConnection, ListenEvent, ListenHub, Type, WorkerPool};
use setjoin_workqueue::{
    operator, BackoffPolicy, ClaimSpec, FailOutcome, KindCap, ScheduledActionOutcome,
    WorkConsumerConfig, WorkQueue, WorkQueueError, WorkRequest, WorkScheduledActionConsumer,
    MAX_ERROR_BYTES, SYNC_WAKEUP_CHANNEL, WORK_WAKEUP_CHANNEL,
};
use tokio_util::sync::CancellationToken;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn clean_tables(owner: &tokio_postgres::Client) {
    owner
        .batch_execute(
            "DELETE FROM public.work_items; \
             DELETE FROM public.work_dead_letters; \
             DELETE FROM public.notify_intents WHERE channel IN ('work', 'sync');",
        )
        .await
        .expect("clean workqueue tables");
}

#[tokio::test]
async fn eight_worker_skip_locked_200_items_zero_overlaps() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("workqueue-skip-locked") else {
        return;
    };
    let owner = db.connect().await.expect("owner connect");
    clean_tables(&owner).await;

    let pool = WorkerPool::from_dsn(&db.dsn, 16).expect("worker pool");
    let queue = WorkQueue::new(pool);

    for i in 0..200 {
        let receipt = queue
            .enqueue(&WorkRequest::new("bench.parallel", json!({"seq": i})))
            .await
            .expect("enqueue");
        assert!(!receipt.coalesced);
    }

    let mut handles = Vec::new();
    for w in 0..8 {
        let q = queue.clone();
        handles.push(tokio::spawn(async move {
            let worker_id = format!("worker-{w}");
            let mut claimed = Vec::new();
            loop {
                let batch = q
                    .claim(
                        &ClaimSpec::new(&worker_id, vec!["bench.parallel".into()])
                            .with_batch(7)
                            .with_lease_secs(60),
                    )
                    .await
                    .expect("claim");
                if batch.is_empty() {
                    break;
                }
                for item in batch {
                    claimed.push(item.id);
                    let ok = q
                        .complete(item.id, item.claim_generation, &worker_id)
                        .await
                        .expect("complete");
                    assert!(ok, "fenced completion must succeed for active owner");
                }
            }
            claimed
        }));
    }

    let mut all = Vec::new();
    for h in handles {
        all.extend(h.await.expect("join"));
    }
    let unique: HashSet<i64> = all.iter().copied().collect();
    assert_eq!(all.len(), 200, "all 200 items must be claimed exactly once");
    assert_eq!(
        unique.len(),
        200,
        "zero overlapping claims across 8 workers"
    );

    let stats = queue.stats().await.expect("stats");
    assert_eq!(stats.pending, 0);
    assert_eq!(stats.leased, 0);
    clean_tables(&owner).await;
}

#[tokio::test]
async fn per_kind_max_concurrency_and_lowered_cap_zero_2201w() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("workqueue-concurrency-cap") else {
        return;
    };
    let owner = db.connect().await.expect("owner connect");
    clean_tables(&owner).await;

    let pool = WorkerPool::from_dsn(&db.dsn, 8).expect("worker pool");
    let queue = WorkQueue::new(pool);

    for i in 0..8 {
        queue
            .enqueue(&WorkRequest::new("capped.kind", json!({"i": i})))
            .await
            .expect("enqueue");
    }

    // A duplicate kind cannot silently replace a cap with an unlimited claim.
    for limits in [[None, Some(1)], [Some(1), None], [Some(3), Some(1)]] {
        let caps = limits.map(|max_concurrency| KindCap {
            kind: "capped.kind".into(),
            max_concurrency,
        });
        assert!(matches!(
            queue.claim_with_caps("conflict", &caps, 10, 60).await,
            Err(WorkQueueError::InvalidArgument(_))
        ));
    }
    assert_eq!(queue.stats().await.expect("stats").leased, 0);

    // Claim with max_concurrency = 3 (requesting batch=10 -> must cap at 3).
    let first = queue
        .claim(
            &ClaimSpec::new("w-cap-1", vec!["capped.kind".into()])
                .with_batch(10)
                .with_lease_secs(60)
                .with_max_concurrency(3),
        )
        .await
        .expect("capped claim");
    assert_eq!(
        first.len(),
        3,
        "max_concurrency=3 must cap active leases at 3"
    );

    // Second worker cannot claim while 3 leases are active.
    let second = queue
        .claim(
            &ClaimSpec::new("w-cap-2", vec!["capped.kind".into()])
                .with_batch(10)
                .with_lease_secs(60)
                .with_max_concurrency(3),
        )
        .await
        .expect("second capped claim");
    assert!(second.is_empty());

    // Lower runtime cap below current active count (active=3 > cap=1):
    // must return 0 rows cleanly with ZERO PG 2201W (LIMIT must not be negative)!
    let lowered = queue
        .claim_with_caps(
            "w-cap-3",
            &[KindCap {
                kind: "capped.kind".into(),
                max_concurrency: Some(1),
            }],
            10,
            60,
        )
        .await
        .expect("lowered cap must not fail with 2201W");
    assert!(lowered.is_empty());

    // Expire one lease and verify late heartbeat returns false (prevents max_concurrency breach).
    let lapsed = &first[0];
    owner
        .execute(
            "UPDATE public.work_items SET lease_expires_at = now() - interval '5 seconds' WHERE id = $1",
            &[&lapsed.id],
        )
        .await
        .expect("expire lease");
    let hb = queue
        .heartbeat(lapsed.id, lapsed.claim_generation, "w-cap-1", 60)
        .await
        .expect("late heartbeat");
    assert!(!hb, "late heartbeat after lease expiry must return false");

    // Complete one active item -> headroom opens for exactly 1 replacement under cap=3.
    assert!(queue
        .complete(first[1].id, first[1].claim_generation, "w-cap-1")
        .await
        .expect("complete"));
    let replacement = queue
        .claim(
            &ClaimSpec::new("w-cap-2", vec!["capped.kind".into()])
                .with_batch(10)
                .with_lease_secs(60)
                .with_max_concurrency(3),
        )
        .await
        .expect("replacement claim");
    // Only 1 active unexpired lease remains (first[2]), so headroom is 2.
    assert_eq!(replacement.len(), 2);

    clean_tables(&owner).await;
}

#[tokio::test]
async fn undecodable_payload_is_dead_lettered_without_losing_healthy_claims() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("workqueue-payload-isolation") else {
        return;
    };
    let owner = db.connect().await.expect("owner connect");
    let conn = OperatorConnection::connect(&db.dsn)
        .await
        .expect("operator");
    let queue = WorkQueue::new(WorkerPool::from_dsn(db.worker_dsn(), 2).expect("worker pool"));
    let kind = "job.payload_isolation";
    let worker = "payload-worker";
    clean_tables(&owner).await;
    for capped in [false, true] {
        // PostgreSQL accepts this JSONB object beyond serde_json's depth limit.
        let nested = (0..130).fold(json!(0), |v, _| serde_json::Value::Array(vec![v]));
        let poison = queue
            .enqueue(&WorkRequest::new(kind, json!({"nested": nested})))
            .await
            .expect("enqueue poison");
        let good = queue
            .enqueue(&WorkRequest::new(kind, json!({"ok": true})))
            .await
            .expect("enqueue healthy item");
        let items = if capped {
            let cap = KindCap {
                kind: kind.into(),
                max_concurrency: Some(2),
            };
            queue.claim_with_caps(worker, &[cap], 2, 60).await
        } else {
            queue
                .claim(&ClaimSpec::new(worker, vec![kind.into()]).with_batch(2))
                .await
        }
        .expect("claim mixed batch");
        assert_eq!(items.len(), 1);
        let item = &items[0];
        assert_eq!((item.id, item.attempts), (good.id, 1));
        assert_eq!(item.payload, json!({"ok": true}));
        assert!(queue
            .complete(item.id, item.claim_generation, worker)
            .await
            .expect("healthy claim remains live"));
        let raw: String = owner
            .query_one(
                "SELECT payload::text FROM public.work_dead_letters \
                 WHERE work_item_id = $1 AND kind = $2 AND attempts = 1 \
                   AND failed_by = $3 AND last_error = 'undecodable work payload'",
                &[&poison.id, &kind, &worker],
            )
            .await
            .expect("only the undecodable item was isolated on its first attempt")
            .get(0);
        let letters = operator::dlq_list(&conn, Some(kind), false, 2, 0)
            .await
            .expect("list quarantined payload");
        assert_eq!(letters.len(), 1);
        assert_eq!(letters[0].work_item_id, poison.id);
        assert_eq!(letters[0].payload.as_str(), Some(raw.as_str()));
        let inspected = operator::dlq_inspect(&conn, letters[0].id)
            .await
            .expect("inspect quarantined payload")
            .expect("dead letter");
        assert_eq!(inspected, letters[0]);
        let stats = queue.stats().await.expect("queue stats");
        assert_eq!((stats.pending, stats.leased, stats.dead_letters), (0, 0, 1));
        clean_tables(&owner).await;
    }
}

#[tokio::test]
async fn reclaimed_dead_letter_preserves_undecodable_jsonb_for_inspection() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("workqueue-reclaimed-payload") else {
        return;
    };
    let owner = db.connect().await.expect("owner connect");
    clean_tables(&owner).await;
    let queue = WorkQueue::new(WorkerPool::from_dsn(db.worker_dsn(), 2).expect("worker pool"));
    let kind = "job.reclaimed_payload";
    let nested = (0..130).fold(json!(0), |v, _| serde_json::Value::Array(vec![v]));
    let request = WorkRequest::new(kind, json!({"nested": nested})).with_max_attempts(1);
    let receipt = queue.enqueue(&request).await.expect("enqueue");

    // A worker can crash after a reducer claim without decoding the JSONB.
    let row = owner
        .query_one(
            "SELECT id, payload::text FROM public.work_queue_claim(\
             'crashed', ARRAY[$1]::text[], 1, 60, NULL::integer)",
            &[&kind],
        )
        .await
        .expect("claim without decoding");
    assert_eq!(row.get::<_, i64>(0), receipt.id);
    let raw: String = row.get(1);
    owner
        .execute(
            "UPDATE public.work_items SET lease_expires_at = clock_timestamp() \
             WHERE id = $1 AND locked_by = 'crashed'",
            &[&receipt.id],
        )
        .await
        .expect("expire final lease");
    let counts = queue.reclaim_expired(1).await.expect("reclaim");
    assert_eq!((counts.reclaimed, counts.dead_lettered), (0, 1));
    let conn = OperatorConnection::connect(&db.dsn)
        .await
        .expect("operator");
    let letters = operator::dlq_list(&conn, Some(kind), false, 1, 0)
        .await
        .expect("list reclaimed item");
    assert_eq!(letters.len(), 1);
    assert_eq!(letters[0].work_item_id, receipt.id);
    assert_ne!(letters[0].last_error, "undecodable work payload");
    assert_eq!(letters[0].payload.as_str(), Some(raw.as_str()));
    let inspected = operator::dlq_inspect(&conn, letters[0].id)
        .await
        .expect("inspect");
    assert_eq!(inspected.as_ref(), Some(&letters[0]));
    clean_tables(&owner).await;
}

#[tokio::test]
async fn fencing_backoff_utf8_truncation_and_poison_pill_dlq() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("workqueue-fencing-dlq") else {
        return;
    };
    let owner = db.connect().await.expect("owner connect");
    clean_tables(&owner).await;

    let pool = WorkerPool::from_dsn(&db.dsn, 8).expect("worker pool");
    let queue = WorkQueue::new(pool);

    let receipt = queue
        .enqueue(&WorkRequest::new("job.retry", json!({"x": 1})).with_max_attempts(2))
        .await
        .expect("enqueue");

    let claimed1 = queue
        .claim(&ClaimSpec::new("w1", vec!["job.retry".into()]).with_lease_secs(60))
        .await
        .expect("claim 1");
    assert_eq!(claimed1.len(), 1);
    let item1 = &claimed1[0];
    assert_eq!(item1.id, receipt.id);
    assert_eq!(item1.claim_generation, 1);

    // Valid heartbeat succeeds while lease is live.
    assert!(queue
        .heartbeat(item1.id, item1.claim_generation, "w1", 60)
        .await
        .expect("live heartbeat"));

    // Simulate multibyte UTF-8 error > 4096 bytes.
    let big_utf8_err = format!("bad\0{}", "🔥错误".repeat(1000));
    assert!(big_utf8_err.len() > MAX_ERROR_BYTES);
    let policy = BackoffPolicy::new(Duration::from_millis(10), Duration::from_millis(20));
    let delay = policy.jittered_delay(item1.attempts);
    assert!(delay >= Duration::from_millis(5) && delay <= Duration::from_millis(10));

    let fail1 = queue
        .fail_transient(
            item1.id,
            item1.claim_generation,
            "w1",
            &big_utf8_err,
            Duration::ZERO,
        )
        .await
        .expect("fail 1");
    assert_eq!(fail1, FailOutcome::Retried);

    // Claim attempt 2/2 by w2.
    let claimed2 = queue
        .claim(&ClaimSpec::new("w2", vec!["job.retry".into()]).with_lease_secs(60))
        .await
        .expect("claim 2");
    assert_eq!(claimed2.len(), 1);
    let item2 = &claimed2[0];
    assert_eq!(item2.claim_generation, 2);
    assert_eq!(item2.attempts, 2);
    let stored = item2.last_error.as_deref().expect("retry diagnostic");
    assert_eq!(stored, format!("bad?{}", "🔥错误".repeat(409)));

    // Stale w1 (claim_generation=1) is fenced out of complete, fail, and heartbeat.
    assert!(!queue
        .complete(item1.id, item1.claim_generation, "w1")
        .await
        .expect("stale complete"));
    assert_eq!(
        queue
            .fail_transient(
                item1.id,
                item1.claim_generation,
                "w1",
                "stale",
                Duration::ZERO
            )
            .await
            .expect("stale fail"),
        FailOutcome::LeaseLost
    );

    // Simulate mid-run crash on attempt 2/2 -> reclaim_expired dead-letters poison pill!
    owner
        .execute(
            "UPDATE public.work_items SET lease_expires_at = now() - interval '5 seconds' WHERE id = $1",
            &[&item2.id],
        )
        .await
        .expect("expire lease");
    let rec = queue.reclaim_expired(10).await.expect("reclaim");
    assert_eq!(rec.reclaimed, 0);
    assert_eq!(rec.dead_lettered, 1);

    let stats = queue.stats().await.expect("stats");
    assert_eq!(stats.pending, 0);
    assert_eq!(stats.leased, 0);
    assert_eq!(stats.dead_letters, 1);

    let conn = OperatorConnection::connect(&db.dsn)
        .await
        .expect("operator");
    let letters = operator::dlq_list(&conn, Some("job.retry"), false, 2, 0)
        .await
        .expect("list exhausted item");
    assert_eq!(letters.len(), 1);
    assert_eq!(letters[0].work_item_id, receipt.id);
    for kind in [Some(""), Some(" ")] {
        let error = "dead-letter kind must not be blank";
        assert_eq!(
            operator::dlq_list(&conn, kind, false, 1, 0).await,
            Err(error.into())
        );
        assert_eq!(
            operator::dlq_replay_batch(&conn, kind, 1, false, false).await,
            Err(error.into())
        );
        assert_eq!(
            operator::dlq_purge(&conn, Some(letters[0].id), kind, None, false).await,
            Err(error.into())
        );
    }
    assert_eq!(
        operator::dlq_list(&conn, None, false, 2, 0)
            .await
            .expect("unfiltered list"),
        letters
    );

    clean_tables(&owner).await;
}

#[tokio::test]
async fn malformed_scheduled_action_is_dead_lettered_once_without_a_cast_error() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("workqueue-malformed-action") else {
        return;
    };
    let owner = db.connect().await.expect("owner connect");
    let queue = WorkQueue::new(WorkerPool::from_dsn(db.worker_dsn(), 2).expect("worker pool"));
    let kind = "scheduled_action.snooze";
    let spec = ClaimSpec::new("action-worker", vec![kind.into()]);
    clean_tables(&owner).await;
    for payload in [json!({}), json!({"scheduled_action_id": "invalid"})] {
        let receipt = queue
            .enqueue(&WorkRequest::new(kind, payload))
            .await
            .expect("enqueue malformed action");
        let items = queue.claim(&spec).await.expect("claim");
        assert_eq!(items.len(), 1);
        let item = &items[0];
        assert_eq!(item.id, receipt.id);
        let backoff = BackoffPolicy::default();
        let settle = || queue.execute_scheduled_action_and_settle(item, &spec.worker_id, &backoff);
        assert!(matches!(
            settle().await.expect("settle malformed action"),
            ScheduledActionOutcome::DeadLettered { .. }
        ));
        assert_eq!(
            settle().await.expect("repeat settlement"),
            ScheduledActionOutcome::LeaseLost
        );
    }
    let stats = queue.stats().await.expect("queue stats");
    assert_eq!((stats.pending, stats.leased, stats.dead_letters), (0, 0, 2));
    clean_tables(&owner).await;
}

#[tokio::test]
async fn drain_counts_quarantined_claims_without_stopping_or_exceeding_the_batch() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("workqueue-drain-quarantine") else {
        return;
    };
    let owner = db.connect().await.expect("owner connect");
    clean_tables(&owner).await;
    let queue = WorkQueue::new(WorkerPool::from_dsn(db.worker_dsn(), 2).expect("worker pool"));
    let nested = (0..130).fold(json!(0), |v, _| serde_json::Value::Array(vec![v]));
    let poison = WorkRequest::new("scheduled_action.snooze", json!({"nested": nested}));
    for _ in 0..2 {
        queue.enqueue(&poison).await.expect("enqueue poison");
    }
    queue
        .enqueue(&WorkRequest::new("scheduled_action.snooze", json!({})))
        .await
        .expect("enqueue decodable action with missing ID");
    let consumer = WorkScheduledActionConsumer::new(
        queue.clone(),
        WorkConsumerConfig {
            worker_id: "drain-quarantine".into(),
            batch: 2,
            ..WorkConsumerConfig::default()
        },
        None,
    );
    assert_eq!(consumer.drain_once().await.expect("first pass"), 2);
    let stats = queue.stats().await.expect("stats");
    assert_eq!((stats.pending, stats.leased), (1, 0));
    assert_eq!(consumer.drain_once().await.expect("second pass"), 1);
    assert_eq!(consumer.drain_once().await.expect("empty pass"), 0);
    let stats = queue.stats().await.expect("stats");
    assert_eq!((stats.pending, stats.leased, stats.dead_letters), (0, 0, 3));
    clean_tables(&owner).await;
}

#[tokio::test]
async fn drain_does_not_count_a_rolled_back_settlement() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("workqueue-drain-rollback") else {
        return;
    };
    let mut owner = db.connect().await.expect("owner connect");
    clean_tables(&owner).await;
    let dsn = db.worker_dsn();
    let timed = if dsn.starts_with("postgres://") || dsn.starts_with("postgresql://") {
        let sep = if dsn.contains('?') { '&' } else { '?' };
        format!("{dsn}{sep}options=-c%20lock_timeout%3D500ms")
    } else {
        format!("{dsn} options='-c lock_timeout=500ms'")
    };
    let queue = WorkQueue::new(WorkerPool::from_dsn(&timed, 1).expect("worker pool"));
    let receipt = queue
        .enqueue(&WorkRequest::new("scheduled_action.snooze", json!({})))
        .await
        .expect("enqueue malformed action");
    let consumer = WorkScheduledActionConsumer::new(
        queue.clone(),
        WorkConsumerConfig {
            worker_id: "drain-rollback".into(),
            batch: 1,
            ..WorkConsumerConfig::default()
        },
        None,
    );

    let tx = owner.transaction().await.expect("begin lock");
    tx.batch_execute("LOCK TABLE public.work_dead_letters IN SHARE MODE")
        .await
        .expect("block dead-letter insertion");
    let result = tokio::time::timeout(Duration::from_secs(10), consumer.drain_once())
        .await
        .expect("settlement must hit the worker's lock timeout");
    tx.rollback().await.expect("release lock");
    assert!(matches!(result, Err(WorkQueueError::Statement(_))));
    owner
        .query_one(
            "SELECT 1 FROM public.work_items WHERE id = $1 AND status = 'leased' \
             AND locked_by = 'drain-rollback' AND attempts = 1",
            &[&receipt.id],
        )
        .await
        .expect("claim survived rollback");
    assert_eq!(queue.stats().await.expect("stats").dead_letters, 0);
    clean_tables(&owner).await;
}

#[tokio::test]
async fn execute_scheduled_action_and_complete_tx_same_tx_atomicity() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("workqueue-sa-atomicity") else {
        return;
    };
    let mut owner = db.connect().await.expect("owner connect");
    clean_tables(&owner).await;

    let acct = setjoin_conformance::fixture::account(&owner, "wq-sa-atomic")
        .await
        .expect("fixture");

    let sa_id: String = owner
        .query_one(
            "SELECT enqueue_scheduled_action('snooze', now() - interval '1 minute', \
             '{\"_test_outcome\":\"ok\"}'::jsonb, $1)::text",
            &[&acct.mailbox],
        )
        .await
        .expect("enqueue sa")
        .get(0);

    let pool = WorkerPool::from_dsn(&db.dsn, 8).expect("worker pool");
    let queue = WorkQueue::new(pool.clone());

    let promoted = queue
        .promote_due_scheduled_actions(50)
        .await
        .expect("promote");
    assert!(promoted >= 1);

    let items = queue
        .claim(&ClaimSpec::new(
            "w-atomic",
            vec!["scheduled_action.snooze".into()],
        ))
        .await
        .expect("claim");
    let item = items
        .iter()
        .find(|i| i.payload["scheduled_action_id"].as_str() == Some(sa_id.as_str()))
        .expect("claimed promoted item");

    // A valid lease tuple cannot authorize a different action or retry budget.
    for changed in 0..5 {
        let mut other = item.clone();
        match changed {
            0 => other.payload = json!({}),
            1 => {
                other.payload["scheduled_action_id"] = json!("00000000-0000-0000-0000-000000000001")
            }
            2 => other.attempts += 1,
            3 => other.max_attempts += 1,
            _ => other.kind = "scheduled_action.send".into(),
        }
        let outcome = queue
            .execute_scheduled_action_and_settle(&other, "w-atomic", &BackoffPolicy::default())
            .await
            .expect("mismatched claim");
        assert_eq!(outcome, ScheduledActionOutcome::LeaseLost);
    }

    // 1. Rollback proof: running execute_scheduled_action_work + complete_tx inside
    //    one WorkerTx and rolling back leaves BOTH scheduled_actions and work_items intact.
    {
        let mut tx = pool.begin_read_write().await.expect("begin tx");
        let allow_replay = false;
        let rows = tx
            .query(
                "SELECT outcome, note FROM public.execute_scheduled_action_work($1::text::uuid, $2, $3, $4, $5)",
                &[
                    (&sa_id, Type::TEXT),
                    (&"w-atomic", Type::TEXT),
                    (&item.attempts, Type::INT4),
                    (&item.max_attempts, Type::INT4),
                    (&allow_replay, Type::BOOL),
                ],
            )
            .await
            .expect("exec");
        assert_eq!(rows[0].get::<_, String>(0), "complete");
        assert!(
            WorkQueue::complete_tx(&mut tx, item.id, item.claim_generation, "w-atomic")
                .await
                .expect("complete_tx")
        );
        tx.rollback().await.expect("rollback");
    }
    let sa_status: String = owner
        .query_one(
            "SELECT status FROM public.scheduled_actions WHERE id = $1::text::uuid",
            &[&sa_id],
        )
        .await
        .expect("sa status after rollback")
        .get(0);
    assert_eq!(
        sa_status, "enqueued",
        "rolled-back tx leaves scheduled_action enqueued"
    );
    let wi_exists: i64 = owner
        .query_one(
            "SELECT count(*) FROM public.work_items WHERE id = $1",
            &[&item.id],
        )
        .await
        .expect("wi exists after rollback")
        .get(0);
    assert_eq!(wi_exists, 1, "rolled-back tx leaves work_item intact");

    // 2. Expired-lease pre-handler fence: an expired lease returns LeaseLost
    //    WITHOUT invoking execute_scheduled_action_work (scheduled_actions stays 'enqueued').
    owner
        .execute(
            "UPDATE public.work_items SET lease_expires_at = clock_timestamp() - interval '5 seconds' WHERE id = $1",
            &[&item.id],
        )
        .await
        .expect("expire lease before execute");
    let lost = queue
        .execute_scheduled_action_and_settle(item, "w-atomic", &BackoffPolicy::default())
        .await
        .expect("expired pre-check");
    assert_eq!(lost, ScheduledActionOutcome::LeaseLost);
    let sa_status_expired: String = owner
        .query_one(
            "SELECT status FROM public.scheduled_actions WHERE id = $1::text::uuid",
            &[&sa_id],
        )
        .await
        .expect("sa status after expired pre-check")
        .get(0);
    assert_eq!(
        sa_status_expired, "enqueued",
        "expired lease must not invoke handler"
    );

    // Keep the action locked so even a handler that would later roll back
    // cannot finish. Release only the work row once its live lease lapses.
    {
        owner
            .execute(
                "UPDATE public.work_items SET lease_expires_at = clock_timestamp() + interval '3 seconds' \
                 WHERE id = $1 AND locked_by = 'w-atomic' AND claim_generation = $2",
                &[&item.id, &item.claim_generation],
            )
            .await
            .expect("set short lease");
        let mut action = owner.transaction().await.expect("action transaction");
        action
            .query_one(
                "SELECT 1 FROM public.scheduled_actions WHERE id = $1::text::uuid FOR UPDATE",
                &[&sa_id],
            )
            .await
            .expect("lock fixture action");
        let lock = action.transaction().await.expect("work row savepoint");
        lock.query_one(
            "SELECT 1 FROM public.work_items WHERE id = $1 FOR UPDATE",
            &[&item.id],
        )
        .await
        .expect("lock work row without updating it");
        let release = async {
            loop {
                let waiting: bool = lock
                    .query_one(
                        "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted \
                         AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))",
                        &[],
                    )
                    .await
                    .expect("observe worker lock wait")
                    .get(0);
                if waiting {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            lock.query_one(
                "SELECT pg_sleep_until(lease_expires_at) FROM public.work_items WHERE id = $1",
                &[&item.id],
            )
            .await
            .expect("wait for database expiry");
            lock.rollback().await.expect("release only the work row");
        };
        let backoff = BackoffPolicy::default();
        let execute = queue.execute_scheduled_action_and_settle(item, "w-atomic", &backoff);
        let (result, ()) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(execute, release)
        })
        .await
        .expect("worker must reject the expired lease before touching the locked action");
        assert_eq!(
            result.expect("post-lock fence"),
            ScheduledActionOutcome::LeaseLost
        );
        action.rollback().await.expect("release fixture action");
    }
    owner
        .execute(
            "UPDATE public.work_items SET lease_expires_at = clock_timestamp() + interval '60 seconds' WHERE id = $1",
            &[&item.id],
        )
        .await
        .expect("restore lease");

    // 3. Commit proof: execute_scheduled_action_and_settle commits both atomically.
    let outcome = queue
        .execute_scheduled_action_and_settle(item, "w-atomic", &BackoffPolicy::default())
        .await
        .expect("atomic settle");
    assert!(matches!(outcome, ScheduledActionOutcome::Completed { .. }));

    let sa_status_after: String = owner
        .query_one(
            "SELECT status FROM public.scheduled_actions WHERE id = $1::text::uuid",
            &[&sa_id],
        )
        .await
        .expect("sa status after commit")
        .get(0);
    assert_eq!(sa_status_after, "done");
    let wi_after: i64 = owner
        .query_one(
            "SELECT count(*) FROM public.work_items WHERE id = $1",
            &[&item.id],
        )
        .await
        .expect("wi count after commit")
        .get(0);
    assert_eq!(wi_after, 0);

    owner
        .execute(
            "DELETE FROM public.scheduled_action_log WHERE action_id = $1::text::uuid",
            &[&sa_id],
        )
        .await
        .ok();
    owner
        .execute(
            "DELETE FROM public.scheduled_actions WHERE id = $1::text::uuid",
            &[&sa_id],
        )
        .await
        .ok();
    setjoin_conformance::fixture::remove(&owner, &acct)
        .await
        .expect("cleanup fixture");
    clean_tables(&owner).await;
}

#[tokio::test]
async fn consumer_rejects_zero_intervals_before_starting() {
    let Some(db) = Db::for_case("workqueue-zero-interval") else {
        return;
    };
    let queue = WorkQueue::new(WorkerPool::from_dsn(db.worker_dsn(), 1).expect("worker pool"));
    let second = Duration::from_secs(1);
    for (poll_interval, reclaim_interval) in [(Duration::ZERO, second), (second, Duration::ZERO)] {
        let config = WorkConsumerConfig {
            poll_interval,
            reclaim_interval,
            ..WorkConsumerConfig::default()
        };
        let consumer = WorkScheduledActionConsumer::new(queue.clone(), config, None);
        tokio::time::timeout(second, consumer.run_until(CancellationToken::new()))
            .await
            .expect("invalid intervals must stop the consumer before polling");
    }
}

#[tokio::test]
async fn listen_hub_wakeup_bells_reconnect_recovery_and_fallback_poll() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("workqueue-listen-hub") else {
        return;
    };
    let owner = db.connect().await.expect("owner connect");
    clean_tables(&owner).await;

    let app_name = format!("wq_hub_548_{}", std::process::id());
    let sep = if db.direct.contains('?') { '&' } else { '?' };
    let direct_named = format!("{}{sep}application_name={app_name}", db.direct);

    let shutdown = CancellationToken::new();
    let hub = ListenHub::spawn_connected(direct_named, shutdown.clone())
        .await
        .expect("spawn ListenHub");
    let mut work_sub = hub.subscribe(WORK_WAKEUP_CHANNEL).await.expect("sub work");
    let mut sync_sub = hub.subscribe(SYNC_WAKEUP_CHANNEL).await.expect("sub sync");

    // Emit content-free bells into notify_intents, then drain into pg_notify.
    owner
        .query("SELECT public.emit_wakeup_bell('work', 'job.bell')", &[])
        .await
        .expect("emit work bell");
    owner
        .query("SELECT public.emit_wakeup_bell('sync', 'mb:1')", &[])
        .await
        .expect("emit sync bell");
    owner
        .batch_execute(
            "WITH batch AS ( \
               DELETE FROM public.notify_intents \
                WHERE channel IN ('work', 'sync') \
                RETURNING id, channel, payload \
             ) \
             SELECT pg_notify(channel, payload) \
               FROM (SELECT channel, payload FROM batch GROUP BY channel, payload ORDER BY MIN(id)) d",
        )
        .await
        .expect("drain bells");

    let w_ev = tokio::time::timeout(Duration::from_secs(5), work_sub.recv())
        .await
        .expect("work bell timeout")
        .expect("work bell event");
    assert_eq!(
        w_ev,
        ListenEvent::Notification(setjoin_pg::ListenNotification {
            channel: "work".into(),
            payload: "job.bell".into(),
        })
    );
    let s_ev = tokio::time::timeout(Duration::from_secs(5), sync_sub.recv())
        .await
        .expect("sync bell timeout")
        .expect("sync bell event");
    assert_eq!(
        s_ev,
        ListenEvent::Notification(setjoin_pg::ListenNotification {
            channel: "sync".into(),
            payload: "mb:1".into(),
        })
    );

    // Terminate the ListenHub backend -> must reconnect and emit ResyncRequired!
    let pid: i32 = owner
        .query_one(
            "SELECT pid FROM pg_stat_activity WHERE datname = current_database() AND application_name = $1",
            &[&app_name],
        )
        .await
        .expect("find hub pid")
        .get(0);
    let terminated: bool = owner
        .query_one("SELECT pg_terminate_backend($1)", &[&pid])
        .await
        .expect("terminate backend")
        .get(0);
    assert!(terminated);

    let resync = tokio::time::timeout(Duration::from_secs(5), work_sub.recv())
        .await
        .expect("resync timeout")
        .expect("resync event");
    assert!(
        matches!(resync, ListenEvent::ResyncRequired { .. }),
        "expected ResyncRequired after pg_terminate_backend, got {resync:?}"
    );

    // Consumer fallback poll executes a due scheduled_action even with no wakeup bell emitted.
    let acct = setjoin_conformance::fixture::account(&owner, "wq-hub-fallback")
        .await
        .expect("fixture");
    let sa_id: String = owner
        .query_one(
            "SELECT enqueue_scheduled_action('snooze', now() - interval '1 minute', \
             '{\"_test_outcome\":\"ok\"}'::jsonb, $1)::text",
            &[&acct.mailbox],
        )
        .await
        .expect("enqueue sa")
        .get(0);

    let pool = WorkerPool::from_dsn(&db.dsn, 4).expect("pool");
    let consumer_stop = CancellationToken::new();
    let consumer = WorkScheduledActionConsumer::new(
        WorkQueue::new(pool),
        WorkConsumerConfig {
            worker_id: "wq-consumer-test".into(),
            batch: 10,
            lease_secs: 30,
            poll_interval: Duration::from_millis(100),
            reclaim_interval: Duration::from_secs(5),
            backoff: BackoffPolicy::default(),
        },
        Some(hub.clone()),
    );
    let consumer_task = tokio::spawn(consumer.run_until(consumer_stop.clone()));

    let done = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let status: String = owner
                .query_one(
                    "SELECT status FROM public.scheduled_actions WHERE id = $1::text::uuid",
                    &[&sa_id],
                )
                .await
                .unwrap()
                .get(0);
            if status == "done" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    consumer_stop.cancel();
    let _ = consumer_task.await;
    hub.shutdown().await;
    assert!(
        done.is_ok(),
        "consumer fallback poll must execute due scheduled_action"
    );

    owner
        .execute(
            "DELETE FROM public.scheduled_action_log WHERE action_id = $1::text::uuid",
            &[&sa_id],
        )
        .await
        .ok();
    owner
        .execute(
            "DELETE FROM public.scheduled_actions WHERE id = $1::text::uuid",
            &[&sa_id],
        )
        .await
        .ok();
    setjoin_conformance::fixture::remove(&owner, &acct)
        .await
        .expect("cleanup fixture");
    clean_tables(&owner).await;
}

mod heartbeat {
    use std::future::Future;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, SystemTime};

    use serde_json::json;
    use setjoin_conformance::harness::Db;
    use setjoin_pg::WorkerPool;
    use setjoin_workqueue::{ClaimSpec, WorkHeartbeatGuard, WorkItem, WorkQueue, WorkRequest};
    use tokio_postgres::{Client, Transaction};

    use super::SERIAL;

    const WORKER: &str = "heartbeat-worker";
    const PEER: &str = "heartbeat-peer";

    async fn observe<T, F: Future<Output = Option<T>>>(
        description: &str,
        mut poll: impl FnMut() -> F,
    ) -> T {
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                if let Some(result) = poll().await {
                    return result;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect(description)
    }

    struct Fixture {
        owner: Client,
        queue: WorkQueue,
        item: WorkItem,
        lease_secs: i32,
    }

    impl Fixture {
        async fn claim(db: &Db, case: &str, lease_secs: i32) -> Self {
            let owner = db.connect().await.expect("fixture owner");
            let queue =
                WorkQueue::new(WorkerPool::from_dsn(db.worker_dsn(), 2).expect("worker pool"));
            let kind = format!("test.heartbeat.{case}.{}", std::process::id());
            let receipt = queue
                .enqueue(&WorkRequest::new(&kind, json!({})))
                .await
                .expect("enqueue");
            let spec = ClaimSpec::new(WORKER, vec![kind]).with_lease_secs(lease_secs);
            let [item]: [WorkItem; 1] = queue
                .claim(&spec)
                .await
                .expect("claim")
                .try_into()
                .expect("one fixture");
            assert_eq!(item.id, receipt.id);
            Self {
                owner,
                queue,
                item,
                lease_secs,
            }
        }

        fn guard(&self) -> WorkHeartbeatGuard {
            WorkHeartbeatGuard::spawn(
                self.queue.clone(),
                self.item.id,
                self.item.claim_generation,
                WORKER.to_owned(),
                self.lease_secs,
            )
        }

        async fn deadline(&self) -> SystemTime {
            self.owner
                .query_one(
                    "SELECT lease_expires_at FROM public.work_items WHERE id = $1",
                    &[&self.item.id],
                )
                .await
                .expect("read fixture deadline")
                .get(0)
        }

        async fn await_renewal(&self, initial: SystemTime) {
            observe("guard must advance the lease deadline", || async {
                (self.deadline().await > initial).then_some(())
            })
            .await;
        }

        async fn lock_kind(&self, tx: &Transaction<'_>) -> i32 {
            tx.query_one(
                "SELECT pg_backend_pid(), pg_advisory_xact_lock(hashtextextended('workqueue:cap:' || $1, 0))",
                &[&self.item.kind],
            ).await.expect("lock fixture kind").get(0)
        }

        async fn reclaim_for_peer(&self) -> WorkItem {
            let count = self
                .queue
                .reclaim_expired(1)
                .await
                .expect("reclaim expired fixture");
            assert_eq!(count.reclaimed, 1);
            let spec = ClaimSpec::new(PEER, vec![self.item.kind.clone()]).with_lease_secs(60);
            let [item]: [WorkItem; 1] = self
                .queue
                .claim(&spec)
                .await
                .expect("peer claim")
                .try_into()
                .expect("one peer claim");
            assert_eq!(item.id, self.item.id);
            assert!(item.claim_generation > self.item.claim_generation);
            item
        }

        async fn complete(&self, item: &WorkItem, worker: &str) {
            assert!(self
                .queue
                .complete(item.id, item.claim_generation, worker)
                .await
                .expect("complete current claim"));
        }
    }

    #[tokio::test]
    async fn one_second_lease_renews_before_expiry() {
        let _serial = SERIAL.lock().await;
        let Some(db) = Db::for_case("workqueue-heartbeat-short") else {
            return;
        };
        let fixture = Fixture::claim(&db, "short", 1).await;
        let initial = fixture.deadline().await;
        let guard = fixture.guard();
        fixture.await_renewal(initial).await;
        assert!(!guard.is_lease_lost());
        fixture.complete(&fixture.item, WORKER).await;
    }

    #[tokio::test]
    async fn confirmed_lease_loss_wakes_search_and_fences_the_old_generation() {
        let _serial = SERIAL.lock().await;
        let Some(db) = Db::for_case("workqueue-heartbeat-loss") else {
            return;
        };
        let fixture = Fixture::claim(&db, "loss", 3).await;
        let initial = fixture.deadline().await;
        let guard = fixture.guard();
        fixture.await_renewal(initial).await;
        assert!(!guard.is_lease_lost());
        assert!(!guard.cancel_token().is_cancelled());

        // Hold off the old heartbeat until the replacement generation is already live.
        let mut locker = db.connect().await.expect("lock connection");
        let tx = locker.transaction().await.expect("begin kind lock");
        fixture.lock_kind(&tx).await;
        fixture
            .owner
            .execute(
                "UPDATE public.work_items SET lease_expires_at = clock_timestamp() WHERE id = $1",
                &[&fixture.item.id],
            )
            .await
            .expect("expire fixture");
        let peer = fixture.reclaim_for_peer().await;
        let peer_deadline = fixture.deadline().await;
        tx.commit().await.expect("release kind lock");

        tokio::time::timeout(Duration::from_secs(10), guard.cancel_token().cancelled())
            .await
            .expect("guard must signal stolen lease");
        assert!(guard.is_lease_lost());
        assert!(guard.lease_lost_flag().load(Ordering::Acquire));
        assert_eq!(fixture.deadline().await, peer_deadline);
        fixture.complete(&peer, PEER).await;
    }

    #[tokio::test]
    async fn drop_stops_renewals_without_reporting_lease_loss() {
        let _serial = SERIAL.lock().await;
        let Some(db) = Db::for_case("workqueue-heartbeat-drop") else {
            return;
        };
        let fixture = Fixture::claim(&db, "drop", 3).await;
        let initial = fixture.deadline().await;
        let guard = fixture.guard();
        fixture.await_renewal(initial).await;
        let token = guard.cancel_token().clone();
        let flag = std::sync::Arc::clone(guard.lease_lost_flag());
        drop(guard);

        observe("dropped guard must let the lease expire", || async {
            let expired: bool = fixture.owner.query_one(
                "SELECT lease_expires_at <= clock_timestamp() FROM public.work_items WHERE id = $1",
                &[&fixture.item.id],
            ).await.expect("read fixture expiry").get(0);
            expired.then_some(())
        })
        .await;
        let peer = fixture.reclaim_for_peer().await;
        assert!(!token.is_cancelled());
        assert!(!flag.load(Ordering::Acquire));
        fixture.complete(&peer, PEER).await;
    }

    #[tokio::test]
    async fn interrupted_heartbeat_retries_without_reporting_lease_loss() {
        let _serial = SERIAL.lock().await;
        let Some(db) = Db::for_case("workqueue-heartbeat-retry") else {
            return;
        };
        let fixture = Fixture::claim(&db, "retry", 12).await;
        let initial = fixture.deadline().await;
        let mut locker = db.connect().await.expect("lock connection");
        let tx = locker.transaction().await.expect("begin kind lock");
        let holder = fixture.lock_kind(&tx).await;
        let guard = fixture.guard();

        // The holder owns only this fixture kind's lock. Identify the particular
        // statement as well as the backend, which can later be reused by the pool.
        const WAITING: &str = "FROM pg_stat_activity WHERE datname = current_database() \
            AND state = 'active' AND wait_event_type = 'Lock' AND wait_event = 'advisory' \
            AND starts_with(query, 'SELECT public.work_queue_heartbeat(') AND $1 = ANY(pg_blocking_pids(pid))";
        let waiting = format!("SELECT pid, query_start {WAITING}");
        let (pid, started): (i32, SystemTime) =
            observe("fixture heartbeat must wait on its kind lock", || async {
                fixture
                    .owner
                    .query_opt(&waiting, &[&holder])
                    .await
                    .expect("at most one fixture heartbeat")
                    .map(|row| (row.get(0), row.get(1)))
            })
            .await;
        let exact = format!("{WAITING} AND pid = $2 AND query_start = $3");
        let cancel = format!("SELECT pg_cancel_backend(pid) {exact}");
        let signalled: bool = fixture
            .owner
            .query_one(&cancel, &[&holder, &pid, &started])
            .await
            .expect("cancel only the identified wait")
            .get(0);
        assert!(signalled);

        let still_waiting = format!("SELECT EXISTS(SELECT 1 {exact})");
        observe(
            "the canceled statement must leave the lock wait",
            || async {
                let blocked: bool = fixture
                    .owner
                    .query_one(&still_waiting, &[&holder, &pid, &started])
                    .await
                    .expect("check exact wait")
                    .get(0);
                (!blocked).then_some(())
            },
        )
        .await;
        let row = fixture.owner.query_one(
            "SELECT lease_expires_at, lease_expires_at > clock_timestamp() FROM public.work_items WHERE id = $1",
            &[&fixture.item.id],
        ).await.expect("check interrupted claim");
        assert_eq!(row.get::<_, SystemTime>(0), initial);
        assert!(row.get::<_, bool>(1));
        tx.commit()
            .await
            .expect("allow the next heartbeat to proceed");

        fixture.await_renewal(initial).await;
        assert!(!guard.is_lease_lost());
        assert!(!guard.cancel_token().is_cancelled());
        drop(guard);
        fixture.complete(&fixture.item, WORKER).await;
    }
}
