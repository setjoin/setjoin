//! Integration proofs for process-lifetime exclusive DB ownership (#431).
use std::time::Duration;

use setjoin_conformance::harness::{ensure_exclusive_db_ownership, Db, EXCLUSIVE_DB_LOCK_KEY};
use tokio_postgres::{types::Type, NoTls};

async fn open_direct(dsn: &str) -> tokio_postgres::Client {
    let (client, conn) = tokio_postgres::connect(dsn, NoTls)
        .await
        .expect("connect direct postgres");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    client
}

#[test]
fn db_for_case_holds_exclusive_lock_across_caller_runtime_drop() {
    let rt1 = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt1");
    let maybe_db = rt1.block_on(async { Db::for_case("exclusive-db-lock-runtime-drop") });
    let Some(db) = maybe_db else {
        return;
    };
    // Drop the caller's Tokio runtime completely; the lock session must live
    // on its own OS thread and remain active.
    drop(rt1);

    let rt2 = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt2");
    rt2.block_on(async {
        let probe = open_direct(&db.direct).await;
        let acquired: bool = probe
            .query_typed(
                "SELECT pg_try_advisory_lock($1)",
                &[(&EXCLUSIVE_DB_LOCK_KEY, Type::INT8)],
            )
            .await
            .expect("pg_try_advisory_lock")
            .into_iter()
            .next()
            .expect("row")
            .get(0);
        assert!(
            !acquired,
            "independent connection must see EXCLUSIVE_DB_LOCK_KEY held after caller runtime drop"
        );

        let lock_count: i64 = probe
            .query_typed(
                "SELECT count(*)::bigint \
                   FROM pg_locks l \
                   JOIN pg_stat_activity a ON a.pid = l.pid \
                  WHERE l.database = (SELECT oid FROM pg_database WHERE datname = current_database()) \
                    AND l.locktype = 'advisory' \
                    AND l.objsubid = 1 \
                    AND l.granted \
                    AND ((l.classid::bigint << 32) | l.objid::bigint) = $1 \
                    AND a.application_name = 'setjoin-test-db-lock'",
                &[(&EXCLUSIVE_DB_LOCK_KEY, Type::INT8)],
            )
            .await
            .expect("count pg_locks")
            .into_iter()
            .next()
            .expect("row")
            .get(0);
        assert_eq!(
            lock_count, 1,
            "expected exactly one setjoin-test-db-lock session holding EXCLUSIVE_DB_LOCK_KEY"
        );
    });
}

#[tokio::test]
async fn db_for_case_is_idempotent_across_repeated_concurrent_and_variant_dsn_calls() {
    let Some(db) = Db::for_case("exclusive-db-lock-idempotent") else {
        return;
    };

    // Repeated calls on the same DSN from inside a current_thread tokio runtime
    // must not deadlock or open extra lock sessions.
    for i in 0..5 {
        let again = Db::for_case(&format!("exclusive-db-lock-repeat-{i}"))
            .expect("same env must return Some(Db)");
        assert_eq!(again.direct, db.direct);
        ensure_exclusive_db_ownership(&again.direct).expect("idempotent lock call");
    }

    // Concurrent calls across threads must serialize cleanly without deadlocking.
    let mut handles = Vec::new();
    for i in 0..8 {
        let direct = db.direct.clone();
        handles.push(std::thread::spawn(move || {
            let _ = Db::for_case(&format!("exclusive-db-lock-concurrent-{i}"));
            ensure_exclusive_db_ownership(&direct).expect("concurrent idempotent lock call");
        }));
    }
    for h in handles {
        h.join().expect("thread join");
    }

    // A DSN variant pointing at the exact same PostgreSQL database must
    // recognize the already-held session instead of self-deadlocking.
    let sep = if db.direct.contains('?') { '&' } else { '?' };
    let variant_dsn = format!(
        "{}{sep}application_name=exclusive_lock_variant_probe",
        db.direct
    );
    ensure_exclusive_db_ownership(&variant_dsn)
        .expect("variant DSN for same DB must not self-deadlock");

    // Verify a competing session attempting a blocking pg_advisory_lock times
    // out with 55P03 (lock_not_available), confirming cross-binary exclusion,
    // and that only one lock session was opened.
    let probe = open_direct(&db.direct).await;
    let lock_count: i64 = probe
        .query_typed(
            "SELECT count(*)::bigint \
               FROM pg_locks \
              WHERE database = (SELECT oid FROM pg_database WHERE datname = current_database()) \
                AND locktype = 'advisory' \
                AND objsubid = 1 \
                AND granted \
                AND ((classid::bigint << 32) | objid::bigint) = $1",
            &[(&EXCLUSIVE_DB_LOCK_KEY, Type::INT8)],
        )
        .await
        .expect("count pg_locks")
        .into_iter()
        .next()
        .expect("row")
        .get(0);
    assert_eq!(
        lock_count, 1,
        "idempotent calls must not open extra advisory lock sessions"
    );

    probe
        .batch_execute("SET lock_timeout = '50ms'")
        .await
        .expect("set lock_timeout");
    let err = tokio::time::timeout(
        Duration::from_secs(5),
        probe.query_typed(
            "SELECT pg_advisory_lock($1)",
            &[(&EXCLUSIVE_DB_LOCK_KEY, Type::INT8)],
        ),
    )
    .await
    .expect("lock_timeout should fire well within 5s")
    .expect_err("competing pg_advisory_lock must block until lock_timeout");
    assert_eq!(
        err.code().map(|c| c.code()),
        Some("55P03"),
        "expected SQLSTATE 55P03 (lock_not_available), got {err}"
    );
}
