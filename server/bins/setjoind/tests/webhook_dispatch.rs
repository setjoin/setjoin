//! #302: dispatcher behaviour the one-tick oracle cannot show. The oracle's receivers sit on
//! loopback, so here the production (guarded) client is exercised against them: it must
//! refuse loopback, private and metadata addresses at dial time without sending a byte,
//! and log the failure like Go's legacy path. Also `enqueue_durable`, the circuit breaker
//! through the executor, mailbox-scoped fail-closed matching and graceful shutdown.
use crate::common;
use common::BoxError;
use hyper::Response;
use setjoin_config_secret::CryptoProfile;
use setjoin_conformance::{fixture, harness::Db};
use setjoin_pg::WorkerPool;
use setjoin_platform::webhook_secret::SecretCodec;
use setjoin_worker_adapters::webhook::{pool_timeouts, CloudEvent, Dispatcher};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

const SECRET: &str = "4444444444444444444444444444444444444444444444444444444444444444";
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn codec() -> Option<SecretCodec> {
    Some(SecretCodec::new(
        b"gofree-dispatch-master",
        CryptoProfile::Standard,
    ))
}

async fn subscribe(
    owner: &tokio_postgres::Client,
    url: &str,
    scope: &str,
    user: Option<i64>,
) -> Result<i64, BoxError> {
    let sealed = setjoin_config_secret::seal_column(
        SECRET.as_bytes(),
        b"gofree-dispatch-master",
        CryptoProfile::Standard,
    )?;
    Ok(owner
        .query_one(
            "INSERT INTO webhook_subscriptions(url,secret,secret_enc,secret_key_id,event_types,scope,user_id) VALUES($1,NULL,$2,'v1','[\"user.updated\",\"mail.received\"]'::jsonb,$3,$4) RETURNING id",
            &[&url, &sealed, &scope, &user],
        )
        .await?
        .get(0))
}

async fn rows(
    owner: &tokio_postgres::Client,
    sub: i64,
) -> Result<Vec<(String, i32, i32, String)>, BoxError> {
    Ok(owner
        .query("SELECT status,attempt,COALESCE(response_code,-1),COALESCE(error_message,'') FROM webhook_deliveries WHERE subscription_id=$1 ORDER BY id", &[&sub])
        .await?
        .iter()
        .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3)))
        .collect())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn guarded_client_refuses_internal_addresses_without_sending() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("webhook-dispatch-guard") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    owner
        .batch_execute("DELETE FROM webhook_deliveries; DELETE FROM webhook_subscriptions")
        .await?;
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let hook = common::fake_upstream(move |_| {
        let counter = counter.clone();
        async move {
            counter.fetch_add(1, Ordering::SeqCst);
            Response::builder()
                .status(200)
                .body(common::full("ok"))
                .unwrap()
        }
    })
    .await;
    let mut subs = Vec::new();
    for url in [
        format!("http://{hook}/x"),
        "http://10.0.0.1/x".into(),
        "http://169.254.169.254/latest".into(),
        "http://[::1]:9/x".into(),
        "http://localhost:9/x".into(),
    ] {
        subs.push(subscribe(&owner, &url, "organization", None).await?);
    }
    let dispatcher = Dispatcher::new(
        WorkerPool::from_dsn_with(&db.dsn, 8, pool_timeouts())?,
        codec(),
    );
    dispatcher
        .dispatch(&CloudEvent::new(
            "mailserver/test",
            "user.updated",
            serde_json::json!({"user_id": 1}),
        ))
        .await;
    dispatcher.quiesce().await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "nothing reached the loopback receiver"
    );
    for sub in &subs {
        let log = rows(&owner, *sub).await?;
        assert_eq!(log.len(), 1, "{sub}: {log:?}");
        assert_eq!(
            (log[0].0.as_str(), log[0].1, log[0].2),
            ("failed", 1, 0),
            "{log:?}"
        );
        assert!(
            log[0]
                .3
                .contains("URL is not allowed (must be http/https to a public host)"),
            "{log:?}"
        );
        assert!(log[0].3.starts_with("Post \""), "{log:?}");
    }
    dispatcher.shutdown().await;
    owner
        .batch_execute("DELETE FROM webhook_deliveries; DELETE FROM webhook_subscriptions")
        .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scoped_dispatch_and_durable_enqueue_follow_the_matching_rules() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("webhook-dispatch-scope") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    owner
        .batch_execute("DELETE FROM webhook_deliveries; DELETE FROM webhook_subscriptions")
        .await?;
    let a = fixture::account(&owner, "plat4d-a").await?;
    let b = fixture::account(&owner, "plat4d-b").await?;
    let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let log = seen.clone();
    let hook = common::fake_upstream(move |request| {
        let log = log.clone();
        async move {
            log.lock().unwrap().push(request.uri().path().to_owned());
            Response::builder()
                .status(200)
                .body(common::full("ok"))
                .unwrap()
        }
    })
    .await;
    let org = subscribe(&owner, &format!("http://{hook}/org"), "organization", None).await?;
    let self_a = subscribe(
        &owner,
        &format!("http://{hook}/self-a"),
        "self",
        Some(a.user),
    )
    .await?;
    let self_b = subscribe(
        &owner,
        &format!("http://{hook}/self-b"),
        "self",
        Some(b.user),
    )
    .await?;
    let dispatcher = Dispatcher::unguarded_for_tests(
        WorkerPool::from_dsn_with(&db.dsn, 8, pool_timeouts())?,
        codec(),
    );
    let taken = |seen: &Arc<std::sync::Mutex<Vec<String>>>| {
        let mut paths = std::mem::take(&mut *seen.lock().unwrap());
        paths.sort();
        paths
    };
    // A generic event: organization subscriptions only (default-self rows fail closed).
    dispatcher
        .dispatch(&CloudEvent::new("t", "user.updated", serde_json::json!({})))
        .await;
    dispatcher.quiesce().await;
    assert_eq!(taken(&seen), ["/org"]);
    // A user event: organization plus the subject's own.
    dispatcher
        .dispatch_for_user(
            a.user,
            &CloudEvent::new("t", "user.updated", serde_json::json!({})),
        )
        .await;
    dispatcher.quiesce().await;
    assert_eq!(taken(&seen), ["/org", "/self-a"]);
    // A mailbox event proves the pair in SQL: the right pair reaches the owner, a mismatched
    // pair reaches nobody.
    dispatcher
        .dispatch_for_mailbox(
            a.user,
            a.mailbox,
            &CloudEvent::new("t", "mail.received", serde_json::json!({})),
        )
        .await;
    dispatcher.quiesce().await;
    assert_eq!(taken(&seen), ["/org", "/self-a"]);
    dispatcher
        .dispatch_for_mailbox(
            a.user,
            b.mailbox,
            &CloudEvent::new("t", "mail.received", serde_json::json!({})),
        )
        .await;
    dispatcher.quiesce().await;
    assert!(
        taken(&seen).is_empty(),
        "a mailbox that is not the subject's fails closed"
    );
    // Durable enqueue: organization subscriptions only, one pending row each, delivered
    // at once; the same event id again changes nothing at the subscriber.
    let mut event = CloudEvent::new("t", "user.updated", serde_json::json!({"n": 1}));
    let before = rows(&owner, org).await?.len();
    dispatcher.enqueue_durable(&event).await?;
    dispatcher.quiesce().await;
    assert_eq!(taken(&seen), ["/org"]);
    let durable = rows(&owner, org).await?;
    assert_eq!(
        durable.len(),
        before + 1,
        "one pending row, delivered at once"
    );
    assert_eq!(
        durable.last().map(|r| (r.0.as_str(), r.1)),
        Some(("success", 1))
    );
    dispatcher.enqueue_durable(&event).await?;
    dispatcher.quiesce().await;
    assert!(taken(&seen).is_empty(), "a replayed event id is a no-op");
    assert_eq!(rows(&owner, org).await?.len(), before + 1);
    let late = subscribe(&owner, &format!("http://{hook}/late"), "organization", None).await?;
    event.data = serde_json::json!({"n": 2});
    assert!(
        dispatcher.enqueue_durable(&event).await.is_err(),
        "a changed payload cannot reuse a subscription's event key"
    );
    dispatcher.quiesce().await;
    assert!(
        taken(&seen).is_empty(),
        "no partial fanout of a rejected payload"
    );
    assert!(rows(&owner, late).await?.is_empty());
    assert_eq!(rows(&owner, org).await?.len(), before + 1);
    assert!(rows(&owner, self_a).await?.iter().all(|r| r.0 == "success"));
    assert_eq!(rows(&owner, self_b).await?.len(), 0);
    dispatcher.shutdown().await;
    // After shutdown nothing is accepted.
    dispatcher
        .dispatch(&CloudEvent::new("t", "user.updated", serde_json::json!({})))
        .await;
    assert!(taken(&seen).is_empty());
    owner
        .batch_execute("DELETE FROM webhook_deliveries; DELETE FROM webhook_subscriptions")
        .await?;
    for account in [&a, &b] {
        common::remove_blob_account(&owner, account).await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_subscription_whose_secret_cannot_be_opened_is_skipped() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("webhook-dispatch-secret") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    owner
        .batch_execute("DELETE FROM webhook_deliveries; DELETE FROM webhook_subscriptions")
        .await?;
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let hook = common::fake_upstream(move |_| {
        let counter = counter.clone();
        async move {
            counter.fetch_add(1, Ordering::SeqCst);
            Response::builder()
                .status(200)
                .body(common::full("ok"))
                .unwrap()
        }
    })
    .await;
    let sub = subscribe(&owner, &format!("http://{hook}/x"), "organization", None).await?;
    owner.execute("UPDATE webhook_subscriptions SET secret=NULL,secret_enc='\\x00'::bytea,secret_key_id='v2' WHERE id=$1", &[&sub]).await?;
    for with_codec in [codec(), None] {
        let dispatcher = Dispatcher::unguarded_for_tests(
            WorkerPool::from_dsn_with(&db.dsn, 8, pool_timeouts())?,
            with_codec,
        );
        dispatcher
            .dispatch(&CloudEvent::new("t", "user.updated", serde_json::json!({})))
            .await;
        dispatcher.quiesce().await;
        dispatcher.shutdown().await;
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "fail closed: nothing was sent"
    );
    assert!(
        rows(&owner, sub).await?.is_empty(),
        "the legacy path logs nothing for a skipped subscription"
    );
    owner
        .batch_execute("DELETE FROM webhook_deliveries; DELETE FROM webhook_subscriptions")
        .await?;
    Ok(())
}

/// A claim the client gave up on must not commit (#472 review). The claim reducer is held on a
/// table lock past the 5 s claim timeout; once the lock is released the abandoned statement
/// finishes server-side. Its lease and attempt must roll back: with retry disabled, a committed
/// lease would expire into `exhausted` ("delivery lease expired") and the event would never be
/// sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_timed_out_claim_rolls_back_instead_of_leasing_the_row() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("webhook-dispatch-claim-timeout") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    owner
        .batch_execute("DELETE FROM webhook_deliveries; DELETE FROM webhook_subscriptions")
        .await?;
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let hook = common::fake_upstream(move |_| {
        let counter = counter.clone();
        async move {
            counter.fetch_add(1, Ordering::SeqCst);
            Response::builder()
                .status(200)
                .body(common::full("ok"))
                .unwrap()
        }
    })
    .await;
    let sub = subscribe(&owner, &format!("http://{hook}/x"), "organization", None).await?;
    owner
        .execute(
            "UPDATE webhook_subscriptions SET retry_enabled=false WHERE id=$1",
            &[&sub],
        )
        .await?;
    let delivery: i64 = owner
        .query_one(
            "INSERT INTO webhook_deliveries(subscription_id,event_id,event_type,request_body,attempt,status) \
             VALUES($1,'claim-timeout-event','user.updated','{}'::jsonb,0,'pending') RETURNING id",
            &[&sub],
        )
        .await?
        .get(0);
    // Hold the table so the claim reducer's first UPDATE waits past the claim timeout.
    let locker = db.connect().await?;
    locker
        .batch_execute("BEGIN; LOCK TABLE webhook_deliveries IN SHARE MODE")
        .await?;
    let dispatcher = Dispatcher::unguarded_for_tests(
        WorkerPool::from_dsn_with(&db.dsn, 8, pool_timeouts())?,
        codec(),
    );
    let started = std::time::Instant::now();
    tokio::time::timeout(std::time::Duration::from_secs(15), dispatcher.retry_pending())
        .await
        .map_err(|_| "retry_pending did not return within 15 s: the 5 s claim timeout is missing (stale setjoin-gateway build?)")?;
    assert!(
        started.elapsed() >= std::time::Duration::from_secs(4),
        "the claim waited on the lock until its timeout: {:?}",
        started.elapsed()
    );
    locker.batch_execute("COMMIT").await?;
    // Let the abandoned backend run the claim to its end (commit or rollback) and exit.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        let left: i64 = owner
            .query_one(
                "SELECT count(*) FROM pg_stat_activity WHERE pid<>pg_backend_pid() AND state<>'idle' \
                 AND datname=current_database() AND position('webhook_delivery_claim(' in query)>0",
                &[],
            )
            .await?
            .get(0);
        if left == 0 {
            break;
        }
        if std::time::Instant::now() > deadline {
            return Err("the abandoned claim backend did not finish".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let row = owner
        .query_one(
            "SELECT status,attempt,lease_owner IS NULL FROM webhook_deliveries WHERE id=$1",
            &[&delivery],
        )
        .await?;
    let state: (String, i32, bool) = (row.get(0), row.get(1), row.get(2));
    assert_eq!(
        state,
        ("pending".to_owned(), 0, true),
        "a claim the client gave up on rolled back: no lease, no attempt spent"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "nothing was sent while the claim was abandoned"
    );
    // The next claim takes the row and delivers it once.
    dispatcher.retry_pending().await;
    dispatcher.quiesce().await;
    assert_eq!(hits.load(Ordering::SeqCst), 1, "the delivery was sent");
    let row = owner
        .query_one(
            "SELECT status,attempt FROM webhook_deliveries WHERE id=$1",
            &[&delivery],
        )
        .await?;
    assert_eq!(
        (row.get::<_, String>(0), row.get::<_, i32>(1)),
        ("success".to_owned(), 1)
    );
    dispatcher.shutdown().await;
    owner
        .batch_execute("DELETE FROM webhook_deliveries; DELETE FROM webhook_subscriptions")
        .await?;
    Ok(())
}

/// #240: error response body reading must accumulate across chunks up to 1024 bytes rather than
/// stopping at the first chunk.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_chunk_error_body_is_accumulated_up_to_limit() -> Result<(), BoxError> {
    use bytes::Bytes;
    use http_body_util::BodyExt;
    use hyper::body::{Body as HttpBody, Frame};
    use std::collections::VecDeque;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct ChunkedBody(VecDeque<Bytes>);
    impl HttpBody for ChunkedBody {
        type Data = Bytes;
        type Error = BoxError;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            Poll::Ready(self.0.pop_front().map(|b| Ok(Frame::data(b))))
        }
    }

    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("webhook-dispatch-multichunk") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    owner
        .batch_execute("DELETE FROM webhook_deliveries; DELETE FROM webhook_subscriptions")
        .await?;
    let hook = common::fake_upstream(|_| async {
        let chunks = VecDeque::from([
            Bytes::from_static(b"chunk-one-"),
            Bytes::from_static(b"chunk-two-"),
            Bytes::from(vec![b'x'; 1200]),
        ]);
        Response::builder()
            .status(502)
            .body(ChunkedBody(chunks).boxed())
            .unwrap()
    })
    .await;
    let sub = subscribe(&owner, &format!("http://{hook}/err"), "organization", None).await?;
    let dispatcher = Dispatcher::unguarded_for_tests(
        WorkerPool::from_dsn_with(&db.dsn, 8, pool_timeouts())?,
        codec(),
    );
    dispatcher
        .dispatch(&CloudEvent::new("t", "user.updated", serde_json::json!({})))
        .await;
    dispatcher.quiesce().await;
    let row = owner
        .query_one(
            "SELECT status, COALESCE(response_code,-1), COALESCE(response_body,'') FROM webhook_deliveries WHERE subscription_id=$1 ORDER BY id DESC LIMIT 1",
            &[&sub],
        )
        .await?;
    let status: String = row.get(0);
    let code: i32 = row.get(1);
    let body: String = row.get(2);
    assert_eq!((status.as_str(), code), ("failed", 502));
    assert!(
        body.starts_with("chunk-one-chunk-two-"),
        "must accumulate across chunks: {body:?}"
    );
    assert_eq!(
        body.len(),
        1024,
        "must cap accumulated response_body at 1024 bytes"
    );
    dispatcher.shutdown().await;
    owner
        .batch_execute("DELETE FROM webhook_deliveries; DELETE FROM webhook_subscriptions")
        .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_legacy_egress_is_sent_and_receipted_once_per_subscription(
) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("webhook-legacy-receipt") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    owner
        .batch_execute("DELETE FROM webhook_deliveries; DELETE FROM webhook_subscriptions")
        .await?;
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let hook = common::fake_upstream(move |_| {
        let counter = counter.clone();
        async move {
            counter.fetch_add(1, Ordering::SeqCst);
            Response::builder()
                .status(201)
                .body(common::full("accepted"))
                .unwrap()
        }
    })
    .await;
    let sub = subscribe(
        &owner,
        &format!("http://{hook}/event"),
        "organization",
        None,
    )
    .await?;
    let one = Dispatcher::unguarded_for_tests(
        WorkerPool::from_dsn_with(db.worker_dsn(), 4, pool_timeouts())?,
        codec(),
    );
    let two = Dispatcher::unguarded_for_tests(
        WorkerPool::from_dsn_with(db.worker_dsn(), 4, pool_timeouts())?,
        codec(),
    );
    let mut event = CloudEvent::new(
        "urn:setjoin:mailwork",
        "user.updated",
        serde_json::json!({"n": 1}),
    );
    tokio::join!(one.dispatch(&event), two.dispatch(&event));
    tokio::join!(one.quiesce(), two.quiesce());
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "one outbound POST across two workers"
    );
    one.dispatch(&event).await;
    event.data = serde_json::json!({"n": 2});
    two.dispatch(&event).await;
    tokio::join!(one.quiesce(), two.quiesce());
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "no replay or replacement for an existing key"
    );
    let receipt = owner
        .query_one(
            "SELECT d.status, d.request_body->'data'->>'n', r.family, r.command
         FROM webhook_deliveries d JOIN rust_operation_receipts r
           ON r.operation_id=webhook_delivery_operation(d)
         WHERE d.subscription_id=$1 AND d.event_id=$2",
            &[&sub, &event.id],
        )
        .await?;
    assert_eq!(receipt.get::<_, &str>(0), "success");
    assert_eq!(receipt.get::<_, &str>(1), "1");
    assert_eq!(receipt.get::<_, &str>(2), "webhook");
    assert_eq!(receipt.get::<_, &str>(3), "dispatch");

    // The receipt can outlive the delivery log. Neither path may send again.
    event.data = serde_json::json!({"n": 1});
    assert_eq!(
        owner
            .execute(
                "DELETE FROM webhook_deliveries WHERE subscription_id=$1 AND event_id=$2",
                &[&sub, &event.id],
            )
            .await?,
        1
    );
    event.time = "2099-12-31T23:59:59Z".into();
    one.dispatch(&event).await;
    one.quiesce().await;
    assert!(rows(&owner, sub).await?.is_empty());
    two.enqueue_durable(&event).await?;
    two.quiesce().await;
    assert!(rows(&owner, sub).await?.is_empty());

    for (kind, n) in [("user.updated", 2), ("mail.received", 1)] {
        event.kind = kind.into();
        event.data = serde_json::json!({"n":n});
        let error = two.enqueue_durable(&event).await.unwrap_err();
        assert_eq!(error, "webhook event key already has a different payload");
        assert!(rows(&owner, sub).await?.is_empty());
    }
    event.kind = "user.updated".into();
    event.data = serde_json::json!({"n":1});
    // The same guard protects publication fanout and direct enqueue.
    owner
        .execute(
            "INSERT INTO webhook_deliveries(subscription_id,event_id,event_type,request_body,attempt,status)
             VALUES($1,$2,'user.updated',$3::text::jsonb,0,'pending')",
            &[&sub, &event.id, &event.marshal()],
        )
        .await?;
    assert!(rows(&owner, sub).await?.is_empty());
    two.deliver_pending_event(&event.id).await;
    two.quiesce().await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "retained receipt blocks replay"
    );
    tokio::join!(one.shutdown(), two.shutdown());
    owner
        .execute("DELETE FROM webhook_subscriptions WHERE id=$1", &[&sub])
        .await?;
    Ok(())
}

#[path = "common/egress_commit.rs"]
mod egress_commit;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn webhook_settlement_recovers_both_commit_cuts_without_reposting() -> Result<(), BoxError> {
    use egress_commit::{Cut, Proxy};
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("webhook-receipt-commit-cuts") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    owner
        .batch_execute("DELETE FROM webhook_deliveries; DELETE FROM webhook_subscriptions")
        .await?;
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let hook = common::fake_upstream(move |_| {
        let counter = counter.clone();
        async move {
            counter.fetch_add(1, Ordering::SeqCst);
            Response::builder()
                .status(204)
                .body(common::full(""))
                .unwrap()
        }
    })
    .await;
    let sub = subscribe(
        &owner,
        &format!("http://{hook}/event"),
        "organization",
        None,
    )
    .await?;
    for legacy in [false, true] {
        for cut in [Cut::BeforeCommit, Cut::AfterCommit] {
            let mut proxy = Proxy::start(db.worker_dsn(), "webhook_delivery_settle(", cut).await;
            let dispatcher = Dispatcher::unguarded_for_tests(
                WorkerPool::from_dsn_with(&proxy.dsn, 1, pool_timeouts())?,
                codec(),
            );
            let event = CloudEvent::new("test", "user.updated", serde_json::json!({}));
            if legacy {
                dispatcher.dispatch(&event).await;
            } else {
                dispatcher.enqueue_durable(&event).await?;
            }
            dispatcher.quiesce().await;
            proxy.assert_cut(cut).await;
            let row = owner
                .query_one(
                    "SELECT d.status, d.attempt, d.response_code, d.lease_owner IS NULL,
                        r.family, r.command
                   FROM webhook_deliveries d LEFT JOIN rust_operation_receipts r
                     ON r.operation_id=webhook_delivery_operation(d)
                  WHERE d.subscription_id=$1 AND d.event_id=$2",
                    &[&sub, &event.id],
                )
                .await?;
            assert_eq!(row.get::<_, &str>(0), "success", "{cut:?} legacy={legacy}");
            assert_eq!(row.get::<_, i32>(1), 1);
            assert_eq!(row.get::<_, i32>(2), 204);
            assert!(row.get::<_, bool>(3));
            assert_eq!(row.get::<_, &str>(4), "webhook");
            assert_eq!(row.get::<_, &str>(5), "dispatch");
            proxy.assert_reconnected().await;
            dispatcher.retry_pending().await;
            dispatcher.quiesce().await;
            assert_eq!(hits.swap(0, Ordering::SeqCst), 1, "{cut:?} legacy={legacy}");
            dispatcher.shutdown().await;
        }
    }
    owner
        .execute("DELETE FROM webhook_subscriptions WHERE id=$1", &[&sub])
        .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_late_subscription_blocks_partial_dispatch() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("webhook-invalid-member") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    owner
        .batch_execute("DELETE FROM webhook_deliveries; DELETE FROM webhook_subscriptions")
        .await?;
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let hook = common::fake_upstream(move |_| {
        let counter = counter.clone();
        async move {
            counter.fetch_add(1, Ordering::SeqCst);
            Response::builder()
                .status(200)
                .body(common::full("ok"))
                .unwrap()
        }
    })
    .await;
    let first = subscribe(
        &owner,
        &format!("http://{hook}/valid"),
        "organization",
        None,
    )
    .await?;
    let second = subscribe(&owner, &format!("http://{hook}/late"), "organization", None).await?;
    owner
        .batch_execute(
            "ALTER TABLE webhook_subscriptions RENAME TO webhook_subscriptions_fixture;
         CREATE VIEW webhook_subscriptions AS
          SELECT id, CASE WHEN url LIKE '%/late' THEN NULL ELSE url END AS url,
                 event_types,scope,user_id,secret_enc,secret_key_id,is_active
            FROM webhook_subscriptions_fixture;
         GRANT SELECT ON webhook_subscriptions TO setjoin_worker",
        )
        .await?;
    let dispatcher = Dispatcher::unguarded_for_tests(
        WorkerPool::from_dsn_with(db.worker_dsn(), 2, pool_timeouts())?,
        codec(),
    );
    dispatcher
        .dispatch(&CloudEvent::new(
            "test",
            "user.updated",
            serde_json::json!({}),
        ))
        .await;
    dispatcher.shutdown().await;
    owner
        .batch_execute(
            "DROP VIEW webhook_subscriptions;
         ALTER TABLE webhook_subscriptions_fixture RENAME TO webhook_subscriptions",
        )
        .await?;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "a partial subscription list must never send"
    );
    assert!(rows(&owner, first).await?.is_empty());
    assert!(rows(&owner, second).await?.is_empty());
    owner
        .execute(
            "DELETE FROM webhook_subscriptions WHERE id IN ($1,$2)",
            &[&first, &second],
        )
        .await?;
    Ok(())
}
