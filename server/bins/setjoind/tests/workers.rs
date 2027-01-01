use jiff::{SignedDuration, Timestamp};
use setjoin_authz::session_denylist::SessionDenylist;
use std::sync::Arc;
use std::time::Duration;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn test_db_dsn() -> String {
    let dsn = std::env::var("TEST_DB_DSN").expect("disposable test database");
    let direct = std::env::var("DB_DIRECT_DSN")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| dsn.clone());
    setjoin_conformance::harness::ensure_exclusive_db_ownership(&direct)
        .expect("acquire exclusive test DB lock");
    dsn
}

fn worker_dsn() -> String {
    std::env::var("DB_WORKER_DSN").expect("dedicated worker login")
}

async fn revocation_snapshot(owner: &tokio_postgres::Client, users: &[i64]) -> String {
    owner.query_one("SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY id),'[]')::text FROM session_revocations r WHERE user_id=ANY($1::bigint[])", &[&users]).await.unwrap().get(0)
}

#[tokio::test]
async fn session_refresh_closes_only_active_revocations() {
    let _serial = SERIAL.lock().await;
    let dsn = test_db_dsn();
    let (owner, connection) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
        .await
        .unwrap();
    let connection = tokio::spawn(connection);
    let mailbox_a: i64 = owner
        .query_one("SELECT mk_account('t9-rust-worker-a')", &[])
        .await
        .unwrap()
        .get(0);
    let mailbox_b: i64 = owner
        .query_one("SELECT mk_account('t9-rust-worker-b')", &[])
        .await
        .unwrap()
        .get(0);
    let user_a: i64 = owner
        .query_one("SELECT user_id FROM mailboxes WHERE id=$1", &[&mailbox_a])
        .await
        .unwrap()
        .get(0);
    let user_b: i64 = owner
        .query_one("SELECT user_id FROM mailboxes WHERE id=$1", &[&mailbox_b])
        .await
        .unwrap()
        .get(0);
    owner.execute("INSERT INTO session_revocations(user_id,scope,jti,family_id,reason,not_before,expires_at) VALUES \
        ($1,'jti','revoked-jti',NULL,'worker test',now()-interval '1 hour',now()+interval '1 hour'), \
        ($1,'family',NULL,'revoked-family','worker test',now()-interval '1 hour',now()+interval '1 hour'), \
        ($2,'all',NULL,NULL,'worker test',now()-interval '30 minutes',now()+interval '1 hour'), \
        ($1,'jti','expired-jti',NULL,'worker test',now()-interval '2 hours',now()-interval '1 hour')", &[&user_a, &user_b]).await.unwrap();
    let users = [user_a, user_b];
    let before = revocation_snapshot(&owner, &users).await;
    let denylist = SessionDenylist::new(
        setjoin_pg::WorkerPool::from_dsn(&worker_dsn(), 2)
            .unwrap()
            .admin_pool(),
    );
    let closed = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let now = Timestamp::now();
    let mut handles = Vec::new();
    for (name, user, issued, jti, family) in [
        ("jti", user_a, now, "revoked-jti", ""),
        ("family", user_a, now, "", "revoked-family"),
        ("expired", user_a, now, "expired-jti", ""),
        ("old", user_b, now - SignedDuration::from_hours(1), "", ""),
        ("new", user_b, now, "", ""),
    ] {
        let closed = closed.clone();
        handles.push(denylist.register_session(
            user,
            issued,
            jti,
            family,
            Arc::new(move || closed.lock().unwrap().push(name.to_owned())),
        ));
    }
    assert!(!denylist.loaded());
    assert!(closed.lock().unwrap().is_empty());
    for _ in 0..2 {
        denylist.refresh_once().await.unwrap();
        assert!(denylist.loaded());
        assert_eq!(before, revocation_snapshot(&owner, &users).await);
        let mut closes = closed.lock().unwrap().clone();
        closes.sort();
        assert_eq!(
            closes,
            ["family", "jti", "old"],
            "each eligible session closes once"
        );
        assert!(denylist.is_revoked(user_a, "revoked-jti", "", now));
        assert!(denylist.is_revoked(user_a, "", "revoked-family", now));
        assert!(!denylist.is_revoked(user_a, "expired-jti", "", now));
        assert!(denylist.is_revoked(user_b, "", "", now - SignedDuration::from_hours(1)));
        assert!(!denylist.is_revoked(user_b, "", "", now));
        assert!(!denylist.is_revoked(user_b, "revoked-jti", "revoked-family", now));
    }
    drop(handles);
    owner.batch_execute(&format!("BEGIN; DELETE FROM session_revocations WHERE user_id IN ({user_a},{user_b}); DELETE FROM mailboxes WHERE id IN ({mailbox_a},{mailbox_b}); DELETE FROM users WHERE id IN ({user_a},{user_b}); COMMIT;")).await.unwrap();
    drop(owner);
    connection.await.unwrap().unwrap();
}

#[tokio::test]
async fn protocol_registry_remembers_revocations_after_snapshot_removal() {
    let _serial = SERIAL.lock().await;
    let dsn = test_db_dsn();
    let (owner, connection) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
        .await
        .unwrap();
    let connection = tokio::spawn(connection);
    let mailbox: i64 = owner
        .query_one("SELECT mk_account('t9-protocol-memory')", &[])
        .await
        .unwrap()
        .get(0);
    let user: i64 = owner
        .query_one("SELECT user_id FROM mailboxes WHERE id=$1", &[&mailbox])
        .await
        .unwrap()
        .get(0);
    owner.execute("INSERT INTO session_revocations(user_id,scope,jti,reason,not_before,expires_at) VALUES ($1,'jti','previously-revoked','worker test',now(),now()+interval '1 hour')", &[&user]).await.unwrap();
    let denylist = SessionDenylist::new(
        setjoin_pg::WorkerPool::from_dsn(&worker_dsn(), 2)
            .unwrap()
            .admin_pool(),
    );
    denylist.refresh_once().await.unwrap();
    owner
        .execute(
            "DELETE FROM session_revocations WHERE user_id=$1 AND jti='previously-revoked'",
            &[&user],
        )
        .await
        .unwrap();
    denylist.refresh_once().await.unwrap();
    let still_revoked = denylist.is_revoked(user, "previously-revoked", "", Timestamp::now());
    let unrelated = denylist.is_revoked(user, "unrelated", "", Timestamp::now());
    let (closed, mut events) = tokio::sync::mpsc::unbounded_channel();
    let _session = denylist.register_session(
        user,
        Timestamp::now(),
        "previously-revoked",
        "",
        Arc::new(move || {
            let _ = closed.send(());
        }),
    );
    let closed_by_registry = events.try_recv().is_ok();
    owner.batch_execute(&format!("BEGIN; DELETE FROM mailboxes WHERE id={mailbox}; DELETE FROM users WHERE id={user}; COMMIT;")).await.unwrap();
    drop(owner);
    connection.await.unwrap().unwrap();
    assert!(
        still_revoked,
        "refresh retains a previously observed revocation until its expiry"
    );
    assert!(!unrelated, "a single JTI revocation must stay scoped");
    assert!(
        closed_by_registry,
        "the protocol registry retains the revocation until expiry"
    );
}

#[tokio::test]
async fn session_worker_applies_direct_notifications_to_open_sessions() {
    let _serial = SERIAL.lock().await;
    let dsn = test_db_dsn();
    let direct = std::env::var("DB_DIRECT_DSN").expect("direct LISTEN connection");
    let denylist = Arc::new(SessionDenylist::new(
        setjoin_pg::WorkerPool::from_dsn(&worker_dsn(), 2)
            .unwrap()
            .admin_pool(),
    ));
    let (shutdown, stopped) = tokio::sync::oneshot::channel::<()>();
    let worker = tokio::spawn(denylist.clone().run(direct, async move {
        let _ = stopped.await;
    }));
    tokio::time::timeout(Duration::from_secs(5), async {
        while !denylist.loaded() || !denylist.listening() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("worker did not load");
    let (closed, mut events) = tokio::sync::mpsc::unbounded_channel();
    let issued = Timestamp::now() - SignedDuration::from_hours(1);
    let _session = denylist.register_session(
        9_000_000_001,
        issued,
        "live-jti",
        "",
        Arc::new(move || {
            closed.send("closed").unwrap();
        }),
    );
    let now = Timestamp::now();
    let payload = serde_json::json!({"user_id": 9_000_000_001_i64, "scope":"jti", "jti":"live-jti", "not_before":now.to_string(), "expires_at":(now + SignedDuration::from_hours(1)).to_string()}).to_string();
    let (sender, connection) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
        .await
        .unwrap();
    let connection = tokio::spawn(connection);
    sender
        .query_one("SELECT pg_notify('session_revoke',$1)", &[&payload])
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .unwrap(),
        Some("closed")
    );
    assert!(denylist.is_revoked(9_000_000_001, "live-jti", "", issued));
    shutdown.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), worker)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    drop(sender);
    connection.await.unwrap().unwrap();
}

#[tokio::test]
async fn unavailable_direct_listener_never_falls_back_to_worker_connection() {
    let _serial = SERIAL.lock().await;
    let dsn = test_db_dsn();
    let bad_direct = "postgres://postgres:gofree@127.0.0.1:1/gofree_t9?connect_timeout=1";
    let denylist = Arc::new(SessionDenylist::new(
        setjoin_pg::WorkerPool::from_dsn(&worker_dsn(), 2)
            .unwrap()
            .admin_pool(),
    ));
    let (shutdown, stopped) = tokio::sync::oneshot::channel::<()>();
    let worker = tokio::spawn(denylist.clone().run(bad_direct.to_owned(), async move {
        let _ = stopped.await;
    }));
    tokio::time::timeout(Duration::from_secs(5), async {
        while !denylist.loaded() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("worker refresh must continue even while direct LISTEN is down");
    let (closed, mut events) = tokio::sync::mpsc::unbounded_channel();
    let issued = Timestamp::now() - SignedDuration::from_hours(1);
    let _session = denylist.register_session(
        9_000_000_002,
        issued,
        "direct-only",
        "",
        Arc::new(move || {
            let _ = closed.send(());
        }),
    );
    let now = Timestamp::now();
    let payload = serde_json::json!({"user_id": 9_000_000_002_i64, "scope":"jti", "jti":"direct-only", "not_before":now.to_string(), "expires_at":(now + SignedDuration::from_hours(1)).to_string()}).to_string();
    let (sender, connection) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
        .await
        .unwrap();
    let connection = tokio::spawn(connection);
    sender
        .query_one("SELECT pg_notify('session_revoke',$1)", &[&payload])
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(400), events.recv())
            .await
            .is_err()
    );
    shutdown.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), worker)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    drop(sender);
    connection.await.unwrap().unwrap();
}

#[tokio::test]
async fn listener_reconnect_repairs_revocations_missed_during_disconnect() {
    let _serial = SERIAL.lock().await;
    let dsn = test_db_dsn();
    let direct = std::env::var("DB_DIRECT_DSN").expect("direct connection");
    let separator = if direct.contains('?') { '&' } else { '?' };
    let direct = format!("{direct}{separator}application_name=gofree-t9-reconnect-test");
    let (owner, connection) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
        .await
        .unwrap();
    let connection = tokio::spawn(connection);
    let mailbox: i64 = owner
        .query_one("SELECT mk_account('t9-reconnect')", &[])
        .await
        .unwrap()
        .get(0);
    let user: i64 = owner
        .query_one("SELECT user_id FROM mailboxes WHERE id=$1", &[&mailbox])
        .await
        .unwrap()
        .get(0);
    let denylist = Arc::new(SessionDenylist::new(
        setjoin_pg::WorkerPool::from_dsn(&worker_dsn(), 2)
            .unwrap()
            .admin_pool(),
    ));
    let (shutdown, stopped) = tokio::sync::oneshot::channel::<()>();
    let worker = tokio::spawn(denylist.clone().run(direct, async move {
        let _ = stopped.await;
    }));
    tokio::time::timeout(Duration::from_secs(5), async {
        while !denylist.loaded() || !denylist.listening() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("listener did not start");
    let (closed, mut events) = tokio::sync::mpsc::unbounded_channel();
    let _session = denylist.register_session(
        user,
        Timestamp::now(),
        "missed",
        "",
        Arc::new(move || {
            let _ = closed.send(());
        }),
    );
    let rows = owner.query("SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND application_name=$1", &[&"gofree-t9-reconnect-test"]).await.unwrap();
    assert_eq!(rows.len(), 1);
    let pid: i32 = rows[0].get(0);
    let terminated: bool = owner
        .query_one("SELECT pg_terminate_backend($1)", &[&pid])
        .await
        .unwrap()
        .get(0);
    assert!(terminated);
    tokio::time::timeout(Duration::from_secs(3), async {
        while denylist.listening() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("listener did not notice disconnect");
    owner.execute("INSERT INTO session_revocations(user_id,scope,jti,reason,not_before,expires_at) VALUES ($1,'jti','missed','reconnect test',now(),now()+interval '1 hour')", &[&user]).await.unwrap();
    let early = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .ok()
        .flatten();
    let _ = shutdown.send(());
    worker.await.unwrap().unwrap();
    owner.batch_execute(&format!("BEGIN; DELETE FROM session_revocations WHERE user_id={user}; DELETE FROM mailboxes WHERE id={mailbox}; DELETE FROM users WHERE id={user}; COMMIT;")).await.unwrap();
    drop(owner);
    connection.await.unwrap().unwrap();
    assert_eq!(
        early,
        Some(()),
        "reconnect must immediately repair missed revocations"
    );
}

#[tokio::test]
async fn notification_watermarks_keep_nanosecond_precision() {
    let _serial = SERIAL.lock().await;
    let dsn = test_db_dsn();
    let direct = std::env::var("DB_DIRECT_DSN").expect("direct connection");
    let denylist = Arc::new(SessionDenylist::new(
        setjoin_pg::WorkerPool::from_dsn(&worker_dsn(), 2)
            .unwrap()
            .admin_pool(),
    ));
    let (shutdown, stopped) = tokio::sync::oneshot::channel::<()>();
    let worker = tokio::spawn(denylist.clone().run(direct, async move {
        let _ = stopped.await;
    }));
    tokio::time::timeout(Duration::from_secs(5), async {
        while !denylist.loaded() || !denylist.listening() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let (closed, mut events) = tokio::sync::mpsc::unbounded_channel();
    let base = Timestamp::from_second(Timestamp::now().as_second()).unwrap();
    let issued = base + SignedDuration::from_nanos(123_456_900);
    let watermark = base + SignedDuration::from_nanos(123_456_700);
    let user = 9_000_000_003_i64;
    let _session = denylist.register_session(
        user,
        issued,
        "",
        "",
        Arc::new(move || {
            let _ = closed.send(());
        }),
    );
    let payload = |scope: &str, jti: &str, before: Timestamp| {
        serde_json::json!({"user_id":user,"scope":scope,"jti":jti,"not_before":before.to_string(),"expires_at":(base + SignedDuration::from_hours(1)).to_string()}).to_string()
    };
    let (sender, connection) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
        .await
        .unwrap();
    let connection = tokio::spawn(connection);
    sender
        .query_one(
            "SELECT pg_notify('session_revoke',$1)",
            &[&payload("all", "", watermark)],
        )
        .await
        .unwrap();
    sender
        .query_one(
            "SELECT pg_notify('session_revoke',$1)",
            &[&payload("jti", "marker", watermark)],
        )
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !denylist.is_revoked(user, "marker", "", issued) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("notification marker");
    assert!(events.try_recv().is_err(), "newer session must stay open");
    assert!(!denylist.is_revoked(user, "", "", issued));
    sender
        .query_one(
            "SELECT pg_notify('session_revoke',$1)",
            &[&payload(
                "all",
                "",
                base + SignedDuration::from_nanos(123_457_000),
            )],
        )
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), events.recv())
            .await
            .unwrap(),
        Some(())
    );
    shutdown.send(()).unwrap();
    worker.await.unwrap().unwrap();
    drop(sender);
    connection.await.unwrap().unwrap();
}

#[tokio::test]
async fn failed_refresh_keeps_the_last_successful_revocation_snapshot() {
    let _serial = SERIAL.lock().await;
    let dsn = test_db_dsn();
    let worker = worker_dsn();
    let separator = if worker.contains('?') { '&' } else { '?' };
    let worker_dsn = format!("{worker}{separator}application_name=gofree-t9-refresh-failure");
    let (owner, connection) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
        .await
        .unwrap();
    let connection = tokio::spawn(connection);
    let mailbox: i64 = owner
        .query_one("SELECT mk_account('t9-refresh-failure')", &[])
        .await
        .unwrap()
        .get(0);
    let user: i64 = owner
        .query_one("SELECT user_id FROM mailboxes WHERE id=$1", &[&mailbox])
        .await
        .unwrap()
        .get(0);
    owner.execute("INSERT INTO session_revocations(user_id,scope,jti,reason,not_before,expires_at) VALUES ($1,'jti','retained','worker test',now(),now()+interval '1 hour')", &[&user]).await.unwrap();
    let denylist = Arc::new(SessionDenylist::new(
        setjoin_pg::WorkerPool::from_dsn_with(
            &worker_dsn,
            2,
            setjoin_pg::Timeouts {
                statement: Duration::from_secs(10),
                ..setjoin_pg::Timeouts::resolved()
            },
        )
        .unwrap()
        .admin_pool(),
    ));
    denylist.refresh_once().await.unwrap();
    assert!(denylist.is_revoked(user, "retained", "", Timestamp::now()));

    owner
        .batch_execute("BEGIN; LOCK TABLE session_revocations IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let refresh = tokio::spawn({
        let denylist = denylist.clone();
        async move { denylist.refresh_once().await }
    });
    let pid = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            owner.query_one("SELECT pg_stat_clear_snapshot()", &[]).await.unwrap();
            let rows = owner.query("SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND application_name=$1 AND wait_event_type='Lock'", &[&"gofree-t9-refresh-failure"]).await.unwrap();
            if let Some(row) = rows.first() { break row.get::<_, i32>(0); }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("refresh did not block on the test lock");
    let terminated: bool = owner
        .query_one("SELECT pg_terminate_backend($1)", &[&pid])
        .await
        .unwrap()
        .get(0);
    assert!(terminated);
    owner.batch_execute("ROLLBACK").await.unwrap();
    assert!(refresh.await.unwrap().is_err());
    let retained = denylist.loaded() && denylist.is_revoked(user, "retained", "", Timestamp::now());
    owner.batch_execute(&format!("BEGIN; DELETE FROM session_revocations WHERE user_id={user}; DELETE FROM mailboxes WHERE id={mailbox}; DELETE FROM users WHERE id={user}; COMMIT;")).await.unwrap();
    drop(owner);
    connection.await.unwrap().unwrap();
    assert!(
        retained,
        "a failed refresh must not resurrect a revoked token"
    );
}
