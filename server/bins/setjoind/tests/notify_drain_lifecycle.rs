//! Lifecycle checks use a disposable Setjoin database and its worker credential.
use super::{BoxError, Db, Listener, NotifyIntentDrain, SERIAL};
use futures_util::FutureExt;
use setjoin_pg::WorkerPool;
use std::panic::{resume_unwind, AssertUnwindSafe};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
use tokio_postgres::Client;

const CHANNEL: &str = "setjoin-test-notify-lifecycle";

fn pool(db: &Db, size: usize) -> Result<WorkerPool, BoxError> {
    Ok(WorkerPool::from_dsn(
        db.worker.as_deref().ok_or("DB_WORKER_DSN required")?,
        size,
    )?)
}

async fn remaining(owner: &Client) -> Result<i64, BoxError> {
    Ok(owner
        .query_one(
            "SELECT count(*) FROM notify_intents WHERE channel=$1",
            &[&CHANNEL],
        )
        .await?
        .get(0))
}

async fn wait_empty(owner: &Client) -> Result<(), BoxError> {
    let end = Instant::now() + Duration::from_secs(10);
    while remaining(owner).await? != 0 {
        if Instant::now() >= end {
            return Err("notification worker did not drain the backlog".into());
        }
        tokio::task::yield_now().await;
    }
    Ok(())
}

async fn yield_until(deadline: Instant) {
    while Instant::now() < deadline {
        tokio::task::yield_now().await;
    }
}

async fn drain_raw_with_wall_deadline(
    listener: &mut Listener,
    owner: &Client,
) -> Result<Vec<String>, BoxError> {
    tokio::select! {
        result = listener.drain_raw(owner) => result,
        _ = yield_until(Instant::now() + Duration::from_secs(10)) => {
            Err("timed out waiting for the NOTIFY sentinel with Tokio time paused".into())
        }
    }
}

#[tokio::test(start_paused = true)]
async fn auth_and_gateway_keep_distinct_first_ticks_and_pruning() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("notify-drain-schedules") else {
        return Ok(());
    };
    // Keep the paused clock from auto-advancing while waiting for PostgreSQL I/O.
    let clock_guard = tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    });
    let owner = db.connect().await?;
    let mut listener = db.listen(CHANNEL).await?;
    // Auth warms the connection before advancing Tokio by 300 s. A cold gateway
    // checkout would then have a wall-clock deadline already past in Tokio time.
    let worker_pool = pool(&db, 1)?;
    for standalone in [true, false] {
        owner.batch_execute("DELETE FROM notify_intents").await?;
        owner
            .execute(
                "INSERT INTO notify_intents(channel,payload,created_at)
             SELECT $1,'backlog',now() - interval '25 hours' FROM generate_series(1,501)",
                &[&CHANNEL],
            )
            .await?;
        let worker = NotifyIntentDrain::new(worker_pool.clone());
        let (stop, stopped) = oneshot::channel();
        let mut run = Box::pin(async move {
            if standalone {
                worker.run_standalone_auth(stopped).await;
            } else {
                worker
                    .run_until(async {
                        let _ = stopped.await;
                    })
                    .await;
            }
        });
        assert!(futures_util::poll!(run.as_mut()).is_pending());
        let task = tokio::spawn(run);
        let start = tokio::time::Instant::now();
        if !standalone {
            tokio::time::advance(Duration::from_millis(49)).await;
            // Allow an early tick to reach PostgreSQL while Tokio stays at 49 ms.
            yield_until(Instant::now() + Duration::from_millis(75)).await;
            let active_delete: bool = owner
                .query_one(
                    "SELECT EXISTS (SELECT FROM pg_stat_activity
                     WHERE datname = current_database() AND pid <> pg_backend_pid() AND state = 'active' AND query LIKE $1)",
                    &[&"%DELETE FROM notify_intents%"],
                )
                .await?
                .get(0);
            assert!(!active_delete, "gateway started a DELETE before 50 ms");
            assert_eq!(remaining(&owner).await?, 501);
            tokio::time::advance(Duration::from_millis(1)).await;
        }
        wait_empty(&owner).await?;
        assert_eq!(
            drain_raw_with_wall_deadline(&mut listener, &owner).await?,
            ["backlog", "backlog"]
        );
        assert_eq!(
            start.elapsed(),
            if standalone {
                Duration::ZERO
            } else {
                Duration::from_millis(50)
            }
        );

        if !standalone {
            // An overdue drain tick must deliver this stale row before the first prune.
            owner
                .execute(
                    "INSERT INTO notify_intents(channel,payload,created_at)
                     VALUES ($1,'before-prune-tick',now() - interval '25 hours')",
                    &[&CHANNEL],
                )
                .await?;
            tokio::time::advance(Duration::from_millis(299_950) - start.elapsed()).await;
            wait_empty(&owner).await?;
            assert_eq!(
                drain_raw_with_wall_deadline(&mut listener, &owner).await?,
                ["before-prune-tick"]
            );
        }

        owner
            .execute(
                "INSERT INTO notify_intents(channel,payload,created_at)
             SELECT $1,'stale', now() - interval '25 hours' FROM generate_series(1,1000)",
                &[&CHANNEL],
            )
            .await?;
        owner
            .execute(
                "INSERT INTO notify_intents(channel,payload,created_at)
             VALUES ($1,'one-over-prune',now() - interval '25 hours'), ($1,'fresh',now())",
                &[&CHANNEL],
            )
            .await?;
        tokio::time::advance(Duration::from_secs(300) - start.elapsed()).await;
        wait_empty(&owner).await?;
        let delivered = drain_raw_with_wall_deadline(&mut listener, &owner).await?;
        if standalone {
            assert_eq!(delivered, ["stale", "stale", "one-over-prune", "fresh"]);
        } else {
            assert_eq!(delivered, ["one-over-prune", "fresh"]);
        }
        stop.send(()).expect("running worker");
        task.await?;
    }
    clock_guard.abort();
    Ok(())
}

#[tokio::test]
async fn concurrent_batches_count_deleted_rows_before_deduplication() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("notify-drain-concurrent") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let mut listener = db.listen(CHANNEL).await?;
    owner.batch_execute("DELETE FROM notify_intents").await?;
    owner
        .execute(
            "INSERT INTO notify_intents(channel,payload)
             SELECT $1,'repeat' FROM generate_series(1,1000)",
            &[&CHANNEL],
        )
        .await?;
    let pool = pool(&db, 2)?;
    let left = NotifyIntentDrain::new(pool.clone());
    let right = NotifyIntentDrain::new(pool);
    let (a, b) = tokio::try_join!(left.drain_once(), right.drain_once())?;
    assert_eq!((a, b), (500, 500));
    assert_eq!(remaining(&owner).await?, 0);
    assert_eq!(listener.drain_raw(&owner).await?, ["repeat", "repeat"]);
    Ok(())
}

async fn wait_blocked(observer: &Client, blocker_pid: i32, sql: &str) -> Result<(), BoxError> {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        // Each observation takes a fresh activity snapshot outside the blocking transaction.
        let waiting: bool = observer.query_one(
            "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)) AND query LIKE $2)",
            &[&blocker_pid, &sql],
        ).await?.get(0);
        if waiting {
            return Ok(());
        }
        if Instant::now() >= end {
            return Err(format!("worker did not reach {sql}").into());
        }
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn standalone_shutdown_during_acquisition_or_query_preserves_backlog() -> Result<(), BoxError>
{
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("notify-drain-shutdown") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let observer = db.connect().await?;
    let mut listener = db.listen(CHANNEL).await?;
    let pool = pool(&db, 1)?;
    owner.batch_execute("DELETE FROM notify_intents").await?;
    owner
        .execute(
            "INSERT INTO notify_intents(channel,payload) VALUES ($1,'retry')",
            &[&CHANNEL],
        )
        .await?;
    let held = pool.begin_read_write().await.map_err(|e| e.message)?;
    let (tx, rx) = oneshot::channel();
    let mut run = Box::pin(NotifyIntentDrain::new(pool.clone()).run_standalone_auth(rx));
    tokio::select! {
        _ = &mut run => panic!("worker stopped before shutdown"),
        _ = tokio::time::sleep(Duration::from_millis(75)) => {},
    }
    tx.send(()).expect("running worker");
    tokio::time::timeout(Duration::from_secs(2), run).await?;
    held.rollback().await.map_err(|e| e.message)?;

    owner
        .batch_execute("BEGIN; LOCK TABLE notify_intents IN ACCESS EXCLUSIVE MODE")
        .await?;
    let blocker_pid: i32 = owner
        .query_one("SELECT pg_backend_pid()", &[])
        .await?
        .get(0);
    let (tx, rx) = oneshot::channel();
    let mut run = Box::pin(NotifyIntentDrain::new(pool.clone()).run_standalone_auth(rx));
    tokio::select! {
        _ = &mut run => panic!("worker stopped before shutdown"),
        r = wait_blocked(&observer, blocker_pid, "%DELETE FROM notify_intents%") => r?,
    }
    tx.send(()).expect("running worker");
    let finished = futures_util::poll!(run.as_mut()).is_ready();
    owner.batch_execute("ROLLBACK").await?;
    if !finished {
        tokio::time::timeout(Duration::from_secs(5), run).await?;
    }
    assert_eq!(remaining(&owner).await?, 1);
    assert!(listener.drain_raw(&owner).await?.is_empty());
    let next = NotifyIntentDrain::new(pool);
    assert_eq!(next.drain_once().await?, 1);
    assert_eq!(listener.drain_raw(&owner).await?, ["retry"]);
    Ok(())
}

#[tokio::test]
async fn standalone_shutdown_finishes_an_already_started_commit() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("notify-drain-commit") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let observer = db.connect().await?;
    let mut listener = db.listen(CHANNEL).await?;
    owner.batch_execute("DELETE FROM notify_intents").await?;
    let pid: i32 = owner
        .query_one("SELECT pg_backend_pid()", &[])
        .await?
        .get(0);
    let fixture = format!("setjoin_notify_commit_{pid}");
    // This test-owned deferred trigger only holds the commit of this channel.
    owner
        .batch_execute(&format!(
            "BEGIN;
         CREATE FUNCTION public.{fixture}() RETURNS trigger LANGUAGE plpgsql AS $body$
         BEGIN PERFORM pg_advisory_xact_lock(681, {pid}); RETURN NULL; END; $body$;
         CREATE CONSTRAINT TRIGGER {fixture} AFTER DELETE ON public.notify_intents
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (OLD.channel='{CHANNEL}')
         EXECUTE FUNCTION public.{fixture}(); COMMIT;"
        ))
        .await?;
    // Preserve manual polling while ensuring a worker panic reaches fixture cleanup.
    let result = AssertUnwindSafe(async {
        owner
            .execute(
                "INSERT INTO notify_intents(channel,payload) VALUES ($1,'commit')",
                &[&CHANNEL],
            )
            .await?;
        owner.batch_execute("BEGIN").await?;
        let blocker_pid: i32 = owner
            .query_one(
                "SELECT pg_advisory_xact_lock(681, $1), pg_backend_pid()",
                &[&pid],
            )
            .await?
            .get(1);
        let (stop, stopped) = oneshot::channel();
        let mut run = Box::pin(NotifyIntentDrain::new(pool(&db, 1)?).run_standalone_auth(stopped));
        tokio::select! {
            _ = &mut run => return Err("worker stopped before shutdown".into()),
            wait = wait_blocked(&observer, blocker_pid, "COMMIT%") => wait?,
        }
        stop.send(()).map_err(|_| "worker stopped before commit")?;
        let still_committing = futures_util::poll!(run.as_mut()).is_pending();
        owner.batch_execute("COMMIT").await?;
        if still_committing {
            tokio::time::timeout(Duration::from_secs(5), run).await?;
        }
        Ok::<_, BoxError>((
            still_committing,
            remaining(&owner).await?,
            listener.drain_raw(&owner).await?,
        ))
    })
    .catch_unwind()
    .await;
    owner
        .batch_execute(&format!(
            "ROLLBACK; DROP TRIGGER {fixture} ON public.notify_intents;
             DROP FUNCTION public.{fixture}();"
        ))
        .await?;
    let (still_committing, remaining, delivered) =
        result.unwrap_or_else(|panic| resume_unwind(panic))?;
    assert!(
        still_committing,
        "shutdown returned before commit completed"
    );
    assert_eq!(remaining, 0);
    assert_eq!(delivered, ["commit"]);
    Ok(())
}

#[tokio::test]
async fn one_batch_delivers_channel_payload_pairs_in_first_seen_order() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("notify-drain-pair-order") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let worker = NotifyIntentDrain::new(pool(&db, 1)?);
    let (subscriber, mut connection) =
        tokio_postgres::connect(&db.direct, tokio_postgres::NoTls).await?;

    // One PostgreSQL session observes the relative ordering across both channels.
    let observe = async {
        let mut pairs = Vec::new();
        while let Some(message) = std::future::poll_fn(|cx| connection.poll_message(cx)).await {
            if let tokio_postgres::AsyncMessage::Notification(n) = message? {
                if n.payload() == "sentinel" {
                    return Ok::<_, BoxError>(pairs);
                }
                pairs.push((n.channel().to_owned(), n.payload().to_owned()));
            }
        }
        Err("notification connection closed before sentinel".into())
    };
    let emit = async {
        subscriber
            .batch_execute("LISTEN setjoin_test_notify_first; LISTEN setjoin_test_notify_second")
            .await?;
        owner
            .batch_execute(
                "DELETE FROM notify_intents;
             INSERT INTO notify_intents(channel,payload) VALUES
             ('setjoin_test_notify_first','one'), ('setjoin_test_notify_second','one'),
             ('setjoin_test_notify_first','one'), ('setjoin_test_notify_first','last')",
            )
            .await?;
        assert_eq!(worker.drain_once().await?, 4);
        owner
            .execute(
                "SELECT pg_notify('setjoin_test_notify_first', 'sentinel')",
                &[],
            )
            .await?;
        Ok::<_, BoxError>(())
    };
    let ((), pairs) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::try_join!(emit, observe)
    })
    .await??;
    assert_eq!(
        pairs,
        [
            ("setjoin_test_notify_first".to_owned(), "one".to_owned()),
            ("setjoin_test_notify_second".to_owned(), "one".to_owned()),
            ("setjoin_test_notify_first".to_owned(), "last".to_owned()),
        ]
    );
    Ok(())
}
