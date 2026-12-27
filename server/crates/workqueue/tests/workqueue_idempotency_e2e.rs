#![forbid(unsafe_code)]

use std::time::Duration;

use serde_json::json;
use setjoin_conformance::harness::Db;
use setjoin_pg::{operator::OperatorConnection, WorkerPool};
use setjoin_workqueue::{
    operator, BackoffPolicy, ClaimSpec, FailOutcome, WorkItem, WorkQueue, WorkRequest,
};
use tokio_postgres::{types::Type, Client};

async fn setup(db: &Db) -> (WorkQueue, Client, String) {
    let owner = db.connect().await.unwrap();
    let suffix: String = owner
        .query_one("SELECT gen_random_uuid()::text", &[])
        .await
        .unwrap()
        .get(0);
    let pool = WorkerPool::from_dsn(db.worker_dsn(), 4).unwrap();
    (WorkQueue::new(pool), owner, format!("test.queue.{suffix}"))
}

async fn clear_bells(owner: &Client, kind: &str) {
    owner
        .execute(
            "DELETE FROM public.notify_intents WHERE channel = 'work' AND payload = $1",
            &[&kind],
        )
        .await
        .unwrap();
}

async fn claim_one(queue: &WorkQueue, spec: &ClaimSpec, id: i64) -> WorkItem {
    let mut items = queue.claim(spec).await.unwrap();
    assert_eq!(items.len(), 1);
    let item = items.pop().unwrap();
    assert_eq!(item.id, id);
    assert_eq!(item.locked_by.as_deref(), Some(spec.worker_id.as_str()));
    item
}

#[tokio::test]
async fn competing_enqueues_coalesce_only_within_one_kind_until_completion() {
    let Some(db) = Db::for_case("workqueue-kind-dedup") else {
        return;
    };
    let (queue, owner, kind) = setup(&db).await;
    let other = format!("{kind}.other");
    let request = WorkRequest::new(&kind, json!({"revision": 1})).with_idempotency_key("same");
    let (a, b) = tokio::try_join!(queue.enqueue(&request), queue.enqueue(&request)).unwrap();
    assert_eq!(a.id, b.id);
    assert_ne!(a.coalesced, b.coalesced);

    let second = queue
        .enqueue(&WorkRequest::new(&other, json!({})).with_idempotency_key("same"))
        .await
        .unwrap();
    assert!(!second.coalesced);
    assert_ne!(second.id, a.id);
    let spec = ClaimSpec::new("consumer", vec![kind.clone()]);
    let item = claim_one(&queue, &spec, a.id).await;
    assert_eq!(item.payload, request.payload);
    let duplicate = queue.enqueue(&request).await.unwrap();
    assert!(duplicate.coalesced);
    assert_eq!(duplicate.id, item.id);
    assert!(queue.claim(&spec).await.unwrap().is_empty());
    assert!(queue
        .complete(item.id, item.claim_generation, &spec.worker_id)
        .await
        .unwrap());

    let fresh = queue.enqueue(&request).await.unwrap();
    assert!(!fresh.coalesced);
    assert_ne!(fresh.id, item.id);
    assert!(queue.cancel_pending(fresh.id).await.unwrap());
    assert!(queue.cancel_pending(second.id).await.unwrap());
    clear_bells(&owner, &kind).await;
    clear_bells(&owner, &other).await;
}

#[tokio::test]
async fn same_worker_reclaim_fences_old_generation_and_wrong_worker() {
    let Some(db) = Db::for_case("workqueue-generation") else {
        return;
    };
    let (queue, owner, kind) = setup(&db).await;
    let id = queue
        .enqueue(&WorkRequest::new(&kind, json!({})))
        .await
        .unwrap()
        .id;
    let spec = ClaimSpec::new("consumer", vec![kind.clone()]);
    let old = claim_one(&queue, &spec, id).await;
    assert!(queue
        .release(id, old.claim_generation, &spec.worker_id)
        .await
        .unwrap());
    let current = claim_one(&queue, &spec, id).await;
    assert_eq!(current.attempts, old.attempts);
    assert!(current.claim_generation > old.claim_generation);

    for (generation, worker) in [
        (old.claim_generation, spec.worker_id.as_str()),
        (current.claim_generation, "stranger"),
    ] {
        assert!(!queue.heartbeat(id, generation, worker, 60).await.unwrap());
        assert!(!queue.release(id, generation, worker).await.unwrap());
        assert_eq!(
            queue
                .fail_transient(id, generation, worker, "stale", Duration::ZERO)
                .await
                .unwrap(),
            FailOutcome::LeaseLost
        );
        assert_eq!(
            queue
                .dead_letter(id, generation, worker, "stale")
                .await
                .unwrap(),
            FailOutcome::LeaseLost
        );
        assert!(!queue.complete(id, generation, worker).await.unwrap());
    }
    assert!(queue
        .heartbeat(id, current.claim_generation, &spec.worker_id, 60)
        .await
        .unwrap());
    assert!(queue
        .complete(id, current.claim_generation, &spec.worker_id)
        .await
        .unwrap());
    assert!(!queue
        .complete(id, current.claim_generation, &spec.worker_id)
        .await
        .unwrap());
    clear_bells(&owner, &kind).await;
}

#[test]
fn retry_delay_saturates_at_non_power_of_two_cap() {
    let policy = BackoffPolicy::new(Duration::from_secs(60), Duration::from_secs(150));
    for (attempt, seconds) in [(1, 60), (2, 120), (3, 150), (i32::MAX, 150)] {
        let ceiling = Duration::from_secs(seconds);
        assert_eq!(policy.uncapped_base_delay(attempt), ceiling);
        assert!((ceiling / 2..=ceiling).contains(&policy.jittered_delay(attempt)));
    }
}

#[tokio::test]
async fn delayed_retry_becomes_a_single_dead_letter_at_the_attempt_limit() {
    let Some(db) = Db::for_case("workqueue-retry-limit") else {
        return;
    };
    let (queue, owner, kind) = setup(&db).await;
    let request = WorkRequest::new(&kind, json!({"job": 7}))
        .with_idempotency_key("retry")
        .with_max_attempts(2);
    let id = queue.enqueue(&request).await.unwrap().id;
    let spec = ClaimSpec::new("consumer", vec![kind.clone()]);
    let first = claim_one(&queue, &spec, id).await;
    assert_eq!(first.attempts, 1);
    let delay = BackoffPolicy::new(Duration::from_secs(600), Duration::from_secs(1800))
        .jittered_delay(first.attempts);
    assert_eq!(
        queue
            .fail_transient(id, first.claim_generation, &spec.worker_id, "busy", delay)
            .await
            .unwrap(),
        FailOutcome::Retried
    );
    // Both timestamps use the reducer's transaction clock, independent of test latency.
    let scheduled: f64 = owner
        .query_one(
            "SELECT extract(epoch FROM run_at - updated_at)::float8
               FROM public.work_items WHERE id = $1 AND kind = $2 AND status = 'pending'",
            &[&id, &kind],
        )
        .await
        .unwrap()
        .get(0);
    assert!((scheduled - delay.as_secs_f64()).abs() <= 0.000001);
    assert!(queue.claim(&spec).await.unwrap().is_empty());
    assert!(queue.expedite(id).await.unwrap());
    let last = claim_one(&queue, &spec, id).await;
    assert_eq!(last.attempts, 2);
    assert_eq!(last.last_error.as_deref(), Some("busy"));
    assert!(last.claim_generation > first.claim_generation);
    let fail = || {
        queue.fail_transient(
            id,
            last.claim_generation,
            &spec.worker_id,
            "exhausted",
            delay,
        )
    };
    let FailOutcome::DeadLettered { dead_letter_id } = fail().await.unwrap() else {
        panic!("final attempt must dead-letter")
    };
    assert_eq!(fail().await.unwrap(), FailOutcome::LeaseLost);
    assert!(!queue.expedite(id).await.unwrap());
    assert!(queue.claim(&spec).await.unwrap().is_empty());

    let conn = OperatorConnection::connect(&db.dsn).await.unwrap();
    let letters = operator::dlq_list(&conn, Some(&kind), true, 2, 0)
        .await
        .unwrap();
    assert_eq!(letters.len(), 1);
    let letter = &letters[0];
    assert_eq!(letter.id, dead_letter_id);
    assert_eq!(letter.work_item_id, id);
    assert_eq!(letter.payload, request.payload);
    assert_eq!(letter.idempotency_key, request.idempotency_key);
    assert_eq!((letter.attempts, letter.max_attempts), (2, 2));
    assert_eq!(letter.last_error, "exhausted");
    assert_eq!(letter.failed_by.as_ref(), Some(&spec.worker_id));
    assert_eq!(
        operator::dlq_purge(&conn, Some(dead_letter_id), Some(&kind), None, false)
            .await
            .unwrap(),
        1
    );
    clear_bells(&owner, &kind).await;
}

#[tokio::test]
async fn app_keys_and_payload_identity_follow_session_user_and_mailbox() {
    let Some(db) = Db::for_case("workqueue-actor-scope") else {
        return;
    };
    let (queue, owner, key) = setup(&db).await;
    let mut app = db.connect_command().await.unwrap();
    // Defer these items so they stay out of the shared domain event queue's due set.
    let mut ids = Vec::new();
    let sql = r#"SELECT work_item_id, coalesced FROM public.work_enqueue_app(
        'app.domain_event', '{"actor_user_id":"spoof","actor_mailbox_id":"spoof"}'::jsonb,
        $1, now() + interval '1 hour')"#;
    let scope_sql = "SELECT set_config('app.current_user_id', $1, true),
                            set_config('app.current_mailbox_id', $2, true)";
    let tx = app.transaction().await.unwrap();
    tx.query_typed_one(scope_sql, &[(&"", Type::TEXT), (&"", Type::TEXT)])
        .await
        .unwrap();
    let denied = tx
        .query_typed_one(sql, &[(&key, Type::TEXT)])
        .await
        .unwrap_err();
    assert_eq!(denied.code().unwrap().code(), "BZ003");
    tx.rollback().await.unwrap();

    for (user, mailbox) in [("101", "301"), ("101", "302"), ("102", "301")] {
        let tx = app.transaction().await.unwrap();
        tx.query_typed_one(scope_sql, &[(&user, Type::TEXT), (&mailbox, Type::TEXT)])
            .await
            .unwrap();
        let first = tx
            .query_typed_one(sql, &[(&key, Type::TEXT)])
            .await
            .unwrap();
        let duplicate = tx
            .query_typed_one(sql, &[(&key, Type::TEXT)])
            .await
            .unwrap();
        let id: i64 = first.get(0);
        assert!(!first.get::<_, bool>(1));
        assert!(duplicate.get::<_, bool>(1));
        assert_eq!(duplicate.get::<_, i64>(0), id);
        assert!(!ids.contains(&id));
        ids.push(id);
        tx.commit().await.unwrap();
        let scoped = format!("app:usr:{user}:mbx:{mailbox}:{key}");
        owner
            .query_one(
                "SELECT id FROM public.work_items WHERE id = $1 AND idempotency_key = $2
                    AND payload->>'actor_user_id' = $3 AND payload->>'actor_mailbox_id' = $4",
                &[&id, &scoped, &user, &mailbox],
            )
            .await
            .unwrap();
    }
    for id in ids {
        assert!(queue.cancel_pending(id).await.unwrap());
    }
}
