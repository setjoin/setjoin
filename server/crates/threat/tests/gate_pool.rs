//! #367: pooled, bounded, fail-closed Gate worker statements.
use setjoin_pg::{AppPool, Timeouts, WorkerPool};
use setjoin_threat::{
    bounded_name, refusal_budget, CaptchaStep, Config, ConnectionMeta, Gate, ThreatAction,
    WorkerPools,
};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn dsn() -> String {
    std::env::var("TEST_DB_DSN").expect("TEST_DB_DSN (REQUIRE_DB lane)")
}

async fn connect(dsn: &str) -> tokio_postgres::Client {
    let (client, conn) = tokio_postgres::connect(dsn, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(conn);
    client
}

/// A DSN whose sessions are recognisable in `pg_stat_activity`.
fn tagged(dsn: &str, app: &str) -> String {
    if dsn.starts_with("postgres://") || dsn.starts_with("postgresql://") {
        let sep = if dsn.contains('?') { '&' } else { '?' };
        format!("{dsn}{sep}application_name={app}")
    } else {
        format!("{dsn} application_name={app}")
    }
}

fn app_pool(dsn: &str, size: usize, wait_ms: u64, statement_ms: u64) -> AppPool {
    AppPool::from_dsn_with(
        dsn,
        size,
        Timeouts {
            pool_wait: Duration::from_millis(wait_ms),
            create: Duration::from_secs(2),
            statement: Duration::from_millis(statement_ms),
        },
    )
    .unwrap()
}

fn worker_pool(dsn: &str, size: usize, wait_ms: u64, statement_ms: u64) -> WorkerPool {
    WorkerPool::from_dsn_with(
        dsn,
        size,
        Timeouts {
            pool_wait: Duration::from_millis(wait_ms),
            create: Duration::from_secs(2),
            statement: Duration::from_millis(statement_ms),
        },
    )
    .unwrap()
}

fn unreachable() -> WorkerPool {
    worker_pool("host=127.0.0.1 port=1 user=gate dbname=gate", 1, 100, 500)
}

fn quiet() -> Config {
    let mut config = Config::default();
    for key in [
        "threat_feed",
        "geo_block",
        "spray_detect",
        "captcha",
        "tarpit",
        "rate_limit",
        "conditional_access",
    ] {
        config.overrides.insert(format!("feature.{key}"), false);
    }
    config
}

fn with(mut config: Config, key: &str) -> Config {
    config.overrides.insert(format!("feature.{key}"), true);
    config
}

fn meta(ip: &str, user: &str) -> ConnectionMeta {
    ConnectionMeta {
        source_ip: ip.into(),
        username: user.into(),
        protocol: "ldap".into(),
        ..Default::default()
    }
}

fn keys(ip: &str, user: &str) -> Vec<String> {
    let user = bounded_name(user);
    vec![
        format!("ip:{ip}"),
        format!("user:{user}"),
        format!("ip_user:{ip}:{user}"),
    ]
}

async fn forget(db: &tokio_postgres::Client, ip: &str, user: &str) {
    db.execute(
        "DELETE FROM auth_lockouts WHERE lockout_key = ANY($1)",
        &[&keys(ip, user)],
    )
    .await
    .unwrap();
    db.execute(
        "DELETE FROM auth_attempts WHERE source_ip = $1::text::inet",
        &[&ip],
    )
    .await
    .unwrap();
    db.execute(
        "DELETE FROM rate_limit_counters WHERE key = $1",
        &[&format!("auth:ldap:{ip}")],
    )
    .await
    .unwrap();
}

async fn escalated(db: &tokio_postgres::Client, ip: &str, user: &str) -> Vec<String> {
    db.query(
        "SELECT lockout_key FROM auth_lockouts WHERE lockout_key = ANY($1) ORDER BY lockout_key",
        &[&keys(ip, user)],
    )
    .await
    .unwrap()
    .iter()
    .map(|r| r.get(0))
    .collect()
}

async fn lock_waiters(db: &tokio_postgres::Client, app: &str) -> i64 {
    db.query_one(
        "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND application_name=$1 AND wait_event_type='Lock'",
        &[&app],
    )
    .await
    .unwrap()
    .get(0)
}

async fn wait_for_waiters(db: &tokio_postgres::Client, app: &str, n: i64) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while lock_waiters(db, app).await != n {
        assert!(
            Instant::now() < deadline,
            "{app}: expected {n} lock waiters"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Application name unique per process and run, so concurrent runs against a
/// shared cluster never observe each other's sessions.
fn uniq(base: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    format!("{base}-{}-{nanos:08x}", std::process::id())
}

/// Wait (bounded) until a session of `app` in this database is actively running
/// a statement whose text contains `needle` (the specific workload, not an
/// incidental preliminary query such as the ip_rules check).
async fn wait_for_active(db: &tokio_postgres::Client, app: &str, needle: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let n: i64 = db
            .query_one(
                "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND application_name=$1 AND state='active' AND pid<>pg_backend_pid() AND position($2 in query)>0",
                &[&app, &needle],
            )
            .await
            .unwrap()
            .get(0);
        if n > 0 {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{app}: no active `{needle}` statement"
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// Sets the shared stop flag on drop, so attackers end on every path
/// (including a failed assertion); each also self-limits by a deadline.
struct Stop(Arc<AtomicBool>);

impl Drop for Stop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// `n` attackers looping on `decide` from `ip` until the stop flag is set or
/// the deadline passes, so load stays outstanding for the whole victim probe.
/// Each task returns (decisions made, decisions allowed).
fn attackers(
    gate: &Arc<Gate>,
    n: usize,
    ip: &'static str,
    stop: &Arc<AtomicBool>,
) -> Vec<tokio::task::JoinHandle<(usize, usize)>> {
    let deadline = Instant::now() + Duration::from_secs(30);
    (0..n)
        .map(|t| {
            let (gate, stop) = (gate.clone(), stop.clone());
            tokio::spawn(async move {
                let (mut total, mut allowed) = (0, 0);
                while !stop.load(Ordering::SeqCst) && Instant::now() < deadline {
                    let user = format!("flood{t}-{total}@example.test");
                    if gate.decide(&meta(ip, &user), true).await.action == ThreatAction::Allow {
                        allowed += 1;
                    }
                    total += 1;
                }
                (total, allowed)
            })
        })
        .collect()
}

/// Stop the attackers and join them (bounded); returns summed (total, allowed).
async fn stop_attackers(
    stop: &Stop,
    tasks: Vec<tokio::task::JoinHandle<(usize, usize)>>,
) -> (usize, usize) {
    stop.0.store(true, Ordering::SeqCst);
    let (mut total, mut allowed) = (0, 0);
    for task in tasks {
        let (t, a) = tokio::time::timeout(Duration::from_secs(20), task)
            .await
            .expect("attacker did not stop")
            .unwrap();
        total += t;
        allowed += a;
    }
    (total, allowed)
}

async fn load(pool: AppPool, worker: WorkerPools, config: Config) -> std::sync::Arc<Gate> {
    Gate::load(pool, worker, config, None).await.unwrap()
}

#[tokio::test]
async fn gate_reuses_pooled_worker_connections() {
    let _s = SERIAL.lock().await;
    let dsn = dsn();
    let app = uniq("gate367-reuse");
    let app = app.as_str();
    let db = connect(&dsn).await;
    let (ip, user) = ("198.18.36.7", "gate367-reuse@example.test");
    forget(&db, ip, user).await;
    let worker = WorkerPools {
        check: worker_pool(&tagged(&dsn, app), 1, 1000, 2000),
        record: worker_pool(&tagged(&dsn, app), 1, 1000, 2000),
    };
    let gate = load(AppPool::from_dsn(&dsn, 2).unwrap(), worker, quiet()).await;
    let pids = || async {
        db.query(
            "SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND application_name=$1 ORDER BY pid",
            &[&app],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get::<_, i32>(0))
        .collect::<Vec<_>>()
    };
    gate.decide(&meta(ip, user), true).await;
    gate.record(&meta(ip, user), false, 0).await;
    let first = pids().await;
    for _ in 0..10 {
        gate.decide(&meta(ip, user), true).await;
        gate.record(&meta(ip, user), false, 0).await;
    }
    gate.record(&meta(ip, user), true, 0).await;
    let after = pids().await;
    forget(&db, ip, user).await;
    assert_eq!(
        first.len(),
        2,
        "one pooled check and one pooled record connection"
    );
    assert_eq!(
        after, first,
        "every Gate DB call reused the pooled connections"
    );
}

#[tokio::test]
async fn exhausted_check_pool_rejects_lockout_and_recovers() {
    let _s = SERIAL.lock().await;
    let dsn = dsn();
    let app = uniq("gate367-exhaust");
    let app = app.as_str();
    let (db, probe) = (connect(&dsn).await, connect(&dsn).await);
    let (ip, user) = ("198.18.36.8", "gate367-exhaust@example.test");
    forget(&db, ip, user).await;
    let worker = WorkerPools {
        check: worker_pool(&tagged(&dsn, app), 1, 300, 10_000),
        record: worker_pool(&tagged(&dsn, &format!("{app}-rec")), 1, 300, 500),
    };
    let gate = load(AppPool::from_dsn(&dsn, 2).unwrap(), worker, quiet()).await;
    assert_eq!(
        gate.decide(&meta(ip, user), true).await.action,
        ThreatAction::Allow
    );
    db.batch_execute("BEGIN; LOCK TABLE auth_lockouts IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let holder = {
        let gate = gate.clone();
        tokio::spawn(async move { gate.decide(&meta(ip, user), true).await.action })
    };
    wait_for_waiters(&probe, app, 1).await;
    let started = Instant::now();
    let exhausted =
        tokio::time::timeout(Duration::from_secs(3), gate.decide(&meta(ip, user), true)).await;
    let waited = started.elapsed();
    let recorded = tokio::time::timeout(
        Duration::from_secs(3),
        gate.record(&meta(ip, user), false, 0),
    )
    .await;
    db.batch_execute("ROLLBACK").await.unwrap();
    let held = holder.await.unwrap();
    let recovered = gate.decide(&meta(ip, user), true).await.action;
    forget(&db, ip, user).await;
    let exhausted = exhausted.expect("pool exhaustion must not hang admission");
    assert_eq!(exhausted.action, ThreatAction::Reject);
    assert_eq!(
        exhausted.reason, "lockout_unavailable",
        "exhaustion must not skip lockout"
    );
    assert!(
        waited >= Duration::from_millis(300),
        "test did not exercise the pool wait"
    );
    assert!(recorded.is_ok(), "record must stay bounded");
    assert_eq!(held, ThreatAction::Allow);
    assert_eq!(
        recovered,
        ThreatAction::Allow,
        "the pool recovers after exhaustion"
    );
}

#[tokio::test]
async fn timed_out_lockout_check_is_cancelled_server_side() {
    let _s = SERIAL.lock().await;
    let dsn = dsn();
    let app = uniq("gate367-cancel");
    let app = app.as_str();
    let (db, probe) = (connect(&dsn).await, connect(&dsn).await);
    let (ip, user) = ("198.18.36.9", "gate367-cancel@example.test");
    forget(&db, ip, user).await;
    let worker = WorkerPools {
        check: worker_pool(&tagged(&dsn, app), 1, 200, 300),
        record: worker_pool(&dsn, 1, 200, 300),
    };
    let gate = load(AppPool::from_dsn(&dsn, 2).unwrap(), worker, quiet()).await;
    db.batch_execute("BEGIN; LOCK TABLE auth_lockouts IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let decision = gate.decide(&meta(ip, user), true).await;
    // The lock is still held: a surviving waiter would mean no CancelRequest.
    wait_for_waiters(&probe, app, 0).await;
    db.batch_execute("ROLLBACK").await.unwrap();
    assert_eq!(decision.reason, "lockout_unavailable");
}

#[tokio::test]
async fn unreachable_worker_boots_and_fails_closed() {
    let _s = SERIAL.lock().await;
    let dsn = dsn();
    let worker = WorkerPools {
        check: unreachable(),
        record: unreachable(),
    };
    let gate = load(
        AppPool::from_dsn(&dsn, 2).unwrap(),
        worker,
        with(quiet(), "spray_detect"),
    )
    .await;
    let locked = gate
        .decide(&meta("198.18.36.10", "gate367-down@example.test"), true)
        .await;
    assert_eq!(
        (locked.action, locked.reason.as_str()),
        (ThreatAction::Reject, "lockout_unavailable")
    );
    let spray = gate.decide(&meta("198.18.36.10", ""), true).await;
    assert_eq!(
        (spray.action, spray.reason.as_str()),
        (ThreatAction::Reject, "spray_unavailable")
    );
}

#[tokio::test]
async fn boot_probe_refuses_credential_without_lockout_execute() {
    let _s = SERIAL.lock().await;
    let app = std::env::var("DB_APP_DSN").expect("DB_APP_DSN (REQUIRE_DB lane)");
    let refused = Gate::load(
        AppPool::from_dsn(&dsn(), 2).unwrap(),
        WorkerPools::from_dsn(&app).unwrap(),
        quiet(),
        None,
    )
    .await
    .err()
    .expect("setjoin_app must not pass the worker probe")
    .to_string();
    assert!(refused.contains("lockout"), "{refused}");
}

fn with_role_dsn(base: &str, role: &str, password: &str) -> String {
    if base.starts_with("postgres://") || base.starts_with("postgresql://") {
        let rest = base.split_once("://").map(|(_, r)| r).unwrap_or(base);
        let host_part = rest.split_once('@').map(|(_, h)| h).unwrap_or(rest);
        format!("postgres://{role}:{password}@{host_part}")
    } else {
        let parts: Vec<&str> = base
            .split_whitespace()
            .filter(|kv| !kv.starts_with("user=") && !kv.starts_with("password="))
            .collect();
        format!("{} user={role} password={password}", parts.join(" "))
    }
}

/// #388 item 3a: cover both the `has_function_privilege = false` branch (when
/// `lockout_check`/`lockout_clear` execute but `lockout_escalate`/`lockout_arm`
/// are denied) and the `detect_spray` boot probe branch when `spray_detect` is ON.
#[tokio::test]
async fn boot_probe_refuses_denied_privilege_and_spray_probe() {
    use futures_util::FutureExt;
    let _s = SERIAL.lock().await;
    let dsn = dsn();
    let db = connect(&dsn).await;
    let role = format!("gate388_probe_{}", std::process::id());
    let pass = "gate388_probe_pw";
    db.batch_execute(&format!(
        "DROP ROLE IF EXISTS {role}; CREATE ROLE {role} LOGIN PASSWORD '{pass}';"
    ))
    .await
    .unwrap();

    let result = std::panic::AssertUnwindSafe(async {
        let role_dsn = with_role_dsn(&dsn, &role, pass);
        // Grant USAGE + EXECUTE on lockout_check and lockout_clear ONLY, leaving
        // lockout_escalate / lockout_arm denied so probe_worker hits `has_function_privilege=false`.
        db.batch_execute(&format!(
            "GRANT USAGE ON SCHEMA public TO {role};
             GRANT EXECUTE ON FUNCTION public.lockout_check(text[]) TO {role};
             GRANT EXECUTE ON FUNCTION public.lockout_clear(text[]) TO {role};"
        ))
        .await
        .unwrap();
        let err = Gate::load(
            AppPool::from_dsn(&dsn, 2).unwrap(),
            WorkerPools::from_dsn(&role_dsn).unwrap(),
            quiet(),
            None,
        )
        .await
        .err()
        .expect("missing lockout_escalate/arm EXECUTE must fail has_function_privilege probe")
        .to_string();
        assert!(
            err.contains("has_function_privilege"),
            "expected has_function_privilege refusal, got: {err}"
        );

        // Now grant lockout_escalate and lockout_arm too, leaving detect_spray denied.
        db.batch_execute(&format!(
            "GRANT EXECUTE ON FUNCTION public.lockout_escalate(text, integer) TO {role};
             GRANT EXECUTE ON FUNCTION public.lockout_arm(text, integer) TO {role};"
        ))
        .await
        .unwrap();
        // With spray_detect OFF, boot succeeds.
        assert!(
            Gate::load(
                AppPool::from_dsn(&dsn, 2).unwrap(),
                WorkerPools::from_dsn(&role_dsn).unwrap(),
                quiet(),
                None,
            )
            .await
            .is_ok(),
            "all lockout privileges granted should pass boot probe when spray_detect is OFF"
        );
        // With spray_detect ON, the detect_spray boot probe must refuse boot.
        let spray_err = Gate::load(
            AppPool::from_dsn(&dsn, 2).unwrap(),
            WorkerPools::from_dsn(&role_dsn).unwrap(),
            with(quiet(), "spray_detect"),
            None,
        )
        .await
        .err()
        .expect("missing detect_spray EXECUTE must fail boot probe when spray_detect is ON")
        .to_string();
        assert!(
            spray_err.contains("detect_spray"),
            "expected detect_spray refusal, got: {spray_err}"
        );
    })
    .catch_unwind()
    .await;

    let _ = db
        .batch_execute(&format!(
            "REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA public FROM {role};
             REVOKE USAGE ON SCHEMA public FROM {role};
             DROP ROLE IF EXISTS {role};"
        ))
        .await;
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

/// #388 item 3c: killing a pooled backend connection must not poison the pool;
/// subsequent checks recover on a newly established backend PID.
#[tokio::test]
async fn killed_pooled_backend_recovers() {
    let _s = SERIAL.lock().await;
    let dsn = dsn();
    let app = uniq("gate388-kill");
    let app = app.as_str();
    let db = connect(&dsn).await;
    let (ip, user) = ("198.18.36.77", "gate388-kill@example.test");
    forget(&db, ip, user).await;
    let worker = WorkerPools {
        check: worker_pool(&tagged(&dsn, app), 1, 1000, 2000),
        record: worker_pool(&tagged(&dsn, &format!("{app}-rec")), 1, 1000, 2000),
    };
    let gate = load(AppPool::from_dsn(&dsn, 2).unwrap(), worker, quiet()).await;
    assert_eq!(
        gate.decide(&meta(ip, user), true).await.action,
        ThreatAction::Allow
    );
    let killed_pid: i32 = db
        .query_one(
            "SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND application_name=$1 LIMIT 1",
            &[&app],
        )
        .await
        .unwrap()
        .get(0);
    let terminated: bool = db
        .query_one("SELECT pg_terminate_backend($1)", &[&killed_pid])
        .await
        .unwrap()
        .get(0);
    assert!(terminated, "expected backend {killed_pid} to be terminated");

    // Wait briefly for the backend to disappear from pg_stat_activity.
    let deadline = Instant::now() + Duration::from_secs(5);
    while db
        .query_one(
            "SELECT count(*) FROM pg_stat_activity WHERE pid=$1",
            &[&killed_pid],
        )
        .await
        .unwrap()
        .get::<_, i64>(0)
        != 0
    {
        assert!(Instant::now() < deadline, "killed backend did not exit");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Pool may surface at most one error on the already-dead socket before recycling,
    // then must recover cleanly on a new backend PID.
    let mut recovered = false;
    for _ in 0..3 {
        if gate.decide(&meta(ip, user), true).await.action == ThreatAction::Allow {
            recovered = true;
            break;
        }
    }
    assert!(recovered, "check pool failed to recover after backend kill");
    let new_pid: i32 = db
        .query_one(
            "SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND application_name=$1 LIMIT 1",
            &[&app],
        )
        .await
        .unwrap()
        .get(0);
    forget(&db, ip, user).await;
    assert_ne!(
        new_pid, killed_pid,
        "pool must establish a fresh backend after termination"
    );
}

#[tokio::test]
async fn reserved_record_pool_escalates_while_check_pool_is_saturated() {
    let _s = SERIAL.lock().await;
    let dsn = dsn();
    let app = uniq("gate367-reserve");
    let app = app.as_str();
    let (db, probe) = (connect(&dsn).await, connect(&dsn).await);
    let (ip, user) = ("198.18.36.11", "gate367-reserve@example.test");
    forget(&db, ip, user).await;
    let worker = WorkerPools {
        check: worker_pool(&tagged(&dsn, app), 1, 200, 10_000),
        record: worker_pool(&dsn, 1, 1000, 2000),
    };
    let gate = load(
        app_pool(&dsn, 2, 1000, 300),
        worker,
        with(quiet(), "spray_detect"),
    )
    .await;
    db.batch_execute("BEGIN; LOCK TABLE auth_attempts IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let holder = {
        let gate = gate.clone();
        tokio::spawn(async move { gate.decide(&meta("198.18.36.12", ""), true).await.action })
    };
    wait_for_waiters(&probe, app, 1).await;
    let saturated = gate.decide(&meta(ip, user), true).await;
    gate.record(&meta(ip, user), false, 0).await;
    let counted = escalated(&probe, ip, user).await;
    db.batch_execute("ROLLBACK").await.unwrap();
    holder.await.unwrap();
    forget(&db, ip, user).await;
    assert_eq!(saturated.reason, "lockout_unavailable");
    assert_eq!(
        counted.len(),
        3,
        "all three keys escalated on the reserved pool: {counted:?}"
    );
}

#[tokio::test]
async fn rate_limited_flood_does_not_starve_another_source() {
    let _s = SERIAL.lock().await;
    let dsn = dsn();
    let app = uniq("gate367-flood");
    let app = app.as_str();
    let db = connect(&dsn).await;
    let (attacker, victim, user) = (
        "198.18.36.20",
        "198.18.36.21",
        "gate367-victim@example.test",
    );
    forget(&db, attacker, "").await;
    forget(&db, victim, user).await;
    let mut config = with(quiet(), "rate_limit");
    config.rate_limit_per_min = 3;
    let gate = load(
        AppPool::from_dsn(&tagged(&dsn, app), 8).unwrap(),
        WorkerPools::from_dsn(&tagged(&dsn, app)).unwrap(),
        config,
    )
    .await;
    let stop = Stop(Arc::new(AtomicBool::new(false)));
    let flood = attackers(&gate, 64, attacker, &stop.0);
    // The attacker's own rate-limit statement must be in flight, and the
    // attackers keep looping until the victim's decision has been measured.
    wait_for_active(&db, app, "rate_limit_counters").await;
    let started = Instant::now();
    let decision = gate.decide(&meta(victim, user), true).await;
    gate.record(&meta(victim, user), false, 0).await;
    let elapsed = started.elapsed();
    let (total, allowed) = stop_attackers(&stop, flood).await;
    let counted = escalated(&db, victim, user).await;
    forget(&db, attacker, "").await;
    forget(&db, victim, user).await;
    assert_eq!(decision.action, ThreatAction::Allow, "{decision:?}");
    assert!(
        elapsed < Duration::from_secs(3),
        "victim waited {elapsed:?}"
    );
    assert!(total > 64, "attackers did not keep load up: {total}");
    assert!(allowed <= 3, "flood passed the rate limit {allowed} times");
    assert_eq!(counted.len(), 3, "victim failure counted on all keys");
}

#[tokio::test]
async fn large_attacker_history_does_not_block_other_sources() {
    let _s = SERIAL.lock().await;
    let dsn = dsn();
    let app = uniq("gate367-flood");
    let app = app.as_str();
    let db = connect(&dsn).await;
    let (attacker, victim) = ("198.18.36.30", "198.18.36.31");
    db.batch_execute("SELECT create_monthly_partitions()")
        .await
        .unwrap();
    forget(&db, attacker, "").await;
    db.batch_execute(
        "INSERT INTO auth_attempts(source_ip,target_username,protocol,outcome) SELECT '198.18.36.30'::inet,'spray'||g||'@example.test','ldap','failure' FROM generate_series(1,200000) g; ANALYZE auth_attempts",
    )
    .await
    .unwrap();
    let mut config = with(quiet(), "spray_detect");
    config.spray_max_users = 1_000_000;
    let gate = load(
        AppPool::from_dsn(&tagged(&dsn, app), 8).unwrap(),
        WorkerPools::from_dsn(&tagged(&dsn, app)).unwrap(),
        config,
    )
    .await;
    let stop = Stop(Arc::new(AtomicBool::new(false)));
    let load_tasks = attackers(&gate, 16, attacker, &stop.0);
    // The slow spray statement itself must be running under the victim probe.
    wait_for_active(&db, app, "detect_spray").await;
    let started = Instant::now();
    let decision = gate
        .decide(&meta(victim, "gate367-big@example.test"), true)
        .await;
    let elapsed = started.elapsed();
    let (total, _) = stop_attackers(&stop, load_tasks).await;
    forget(&db, attacker, "").await;
    forget(&db, victim, "gate367-big@example.test").await;
    assert!(total >= 16, "attackers did not keep load up: {total}");
    assert_eq!(decision.action, ThreatAction::Allow, "{decision:?}");
    assert!(
        elapsed < Duration::from_secs(3),
        "victim waited {elapsed:?}"
    );
}

#[tokio::test]
async fn oversized_username_still_escalates_ip_key() {
    let _s = SERIAL.lock().await;
    let dsn = dsn();
    let db = connect(&dsn).await;
    let ip = "198.18.36.40";
    let user: String = (0..4096u32)
        .map(|i| char::from(b'a' + ((i.wrapping_mul(7919) ^ (i >> 3)) % 26) as u8))
        .collect::<String>()
        + "@example.test";
    forget(&db, ip, &user).await;
    let gate = load(
        AppPool::from_dsn(&dsn, 2).unwrap(),
        WorkerPools::from_dsn(&dsn).unwrap(),
        quiet(),
    )
    .await;
    tokio::time::timeout(
        Duration::from_secs(5),
        gate.record(&meta(ip, &user), false, 0),
    )
    .await
    .expect("bounded");
    let counted = escalated(&db, ip, &user).await;
    forget(&db, ip, &user).await;
    assert!(
        counted.contains(&format!("ip:{ip}")),
        "ip key not escalated: {counted:?}"
    );
    // bounded_name hashes >255-byte usernames so the bounded user: key also succeeds.
    assert!(
        counted.iter().any(|k| k.starts_with("user:")),
        "bounded user key should also escalate: {counted:?}"
    );
}

/// #388 item 3b: explicitly assert that when the `user:` key actually FAILS in
/// PostgreSQL (NUL byte rejected by TEXT parameter), `ip:` STILL escalates and
/// no `user:` / `ip_user:` row was persisted.
#[tokio::test]
async fn failing_user_key_does_not_roll_back_ip_escalation() {
    let _s = SERIAL.lock().await;
    let dsn = dsn();
    let db = connect(&dsn).await;
    let ip = "198.18.36.42";
    let bad_user = "nul\0fail@example.test";
    db.execute(
        "DELETE FROM auth_lockouts WHERE lockout_key = $1",
        &[&format!("ip:{ip}")],
    )
    .await
    .unwrap();
    let gate = load(
        AppPool::from_dsn(&dsn, 2).unwrap(),
        WorkerPools::from_dsn(&dsn).unwrap(),
        quiet(),
    )
    .await;
    tokio::time::timeout(
        Duration::from_secs(5),
        gate.record(&meta(ip, bad_user), false, 0),
    )
    .await
    .expect("bounded");
    let rows: Vec<String> = db
        .query(
            "SELECT lockout_key FROM auth_lockouts WHERE lockout_key = $1 OR lockout_key LIKE 'user:nul%' OR lockout_key LIKE $2 ORDER BY lockout_key",
            &[&format!("ip:{ip}"), &format!("ip_user:{ip}:%")],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    db.execute(
        "DELETE FROM auth_lockouts WHERE lockout_key = $1",
        &[&format!("ip:{ip}")],
    )
    .await
    .unwrap();
    assert_eq!(
        rows,
        vec![format!("ip:{ip}")],
        "user: and ip_user: keys must have failed while ip: escalated: {rows:?}"
    );
}

#[tokio::test]
async fn nul_username_rejects_instead_of_skipping_lockout() {
    let _s = SERIAL.lock().await;
    let dsn = dsn();
    let gate = load(
        AppPool::from_dsn(&dsn, 2).unwrap(),
        WorkerPools::from_dsn(&dsn).unwrap(),
        quiet(),
    )
    .await;
    let decision = gate
        .decide(&meta("198.18.36.41", "nul\0user@example.test"), true)
        .await;
    assert_eq!(decision.action, ThreatAction::Reject);
    assert_eq!(decision.reason, "lockout_unavailable");
}

#[tokio::test]
async fn unknown_source_ip_is_rejected() {
    let _s = SERIAL.lock().await;
    let dsn = dsn();
    let gate = load(
        AppPool::from_dsn(&dsn, 2).unwrap(),
        WorkerPools::from_dsn(&dsn).unwrap(),
        with(quiet(), "spray_detect"),
    )
    .await;
    // IMAP sends "unknown" without a peer (imap/src/auth.rs:125-128). The
    // first ::inet cast is ip_rules, which now fails closed before spray.
    let decision = gate
        .decide(&meta("unknown", "gate367-unknown@example.test"), true)
        .await;
    assert_eq!(decision.action, ThreatAction::Reject);
    assert_eq!(decision.reason, "ip_rules_unavailable");
}

#[tokio::test]
async fn spray_detected_arms_audits_and_notifies() {
    let _s = SERIAL.lock().await;
    let dsn = dsn();
    let db = connect(&dsn).await;
    let ip = "198.18.36.50";
    db.batch_execute("SELECT create_monthly_partitions()")
        .await
        .unwrap();
    forget(&db, ip, "").await;
    db.batch_execute(
        "INSERT INTO auth_attempts(source_ip,target_username,protocol,outcome) SELECT '198.18.36.50'::inet,'s'||g||'@example.test','ldap','failure' FROM generate_series(1,5) g",
    )
    .await
    .unwrap();
    let audits = || async {
        db.query_one(
            "SELECT count(*) FROM audit_log WHERE event_type='spray_detected' AND source_ip='198.18.36.50'::inet",
            &[],
        )
        .await
        .unwrap()
        .get::<_, i64>(0)
    };
    let before = audits().await;
    let mut listener = setjoin_pg::workers::DirectListener::connect(&dsn, "alert:spray")
        .await
        .unwrap();
    let mut config = with(quiet(), "spray_detect");
    config.spray_max_users = 5;
    let gate = load(
        AppPool::from_dsn(&dsn, 2).unwrap(),
        WorkerPools::from_dsn(&dsn).unwrap(),
        config,
    )
    .await;
    let decision = gate.decide(&meta(ip, ""), true).await;
    let note = tokio::time::timeout(Duration::from_secs(5), listener.recv()).await;
    let armed: i64 = db
        .query_one(
            "SELECT count(*) FROM auth_lockouts WHERE lockout_key='ip:198.18.36.50'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let after = audits().await;
    listener.close().await.unwrap();
    forget(&db, ip, "").await;
    assert_eq!(decision.reason, "spray_detected");
    assert_eq!(note.expect("alert:spray").expect("open").payload(), ip);
    assert_eq!(armed, 1);
    assert_eq!(after, before + 1);
}

#[tokio::test]
async fn unanswered_rate_limit_and_captcha_counts_fail_closed() {
    let _s = SERIAL.lock().await;
    let dsn = dsn();
    let db = connect(&dsn).await;
    let (ip, user) = ("198.18.36.60", "gate367-rate@example.test");
    forget(&db, ip, user).await;
    let gate = load(
        app_pool(&dsn, 2, 1000, 300),
        WorkerPools::from_dsn(&dsn).unwrap(),
        with(with(quiet(), "rate_limit"), "captcha"),
    )
    .await;
    db.batch_execute("BEGIN; LOCK TABLE rate_limit_counters IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let rate = gate.decide(&meta(ip, user), true).await;
    db.batch_execute("ROLLBACK; BEGIN; LOCK TABLE auth_attempts IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let captcha = gate.decide(&meta(ip, user), false).await;
    db.batch_execute("ROLLBACK").await.unwrap();
    forget(&db, ip, user).await;
    assert_eq!(rate.reason, "rate_limit_unavailable");
    assert_eq!(captcha.reason, "captcha_unavailable");
}

/// High-entropy distinct names: `len` hex digits after `prefix`, from SHA-256 chained over
/// `seed:counter`, so no 8 KiB name repeats a short pattern that compression could fold.
fn high_entropy_name(prefix: &str, seed: u32, len: usize) -> String {
    let mut name = String::from(prefix);
    let mut counter = 0u64;
    while name.len() < prefix.len() + len {
        let digest = Sha256::digest(format!("{seed}:{counter}").as_bytes());
        for byte in digest {
            name.push_str(&format!("{byte:02x}"));
        }
        counter += 1;
    }
    name.truncate(prefix.len() + len);
    name
}

/// Deletes audit rows in one transaction with replica triggers off, as the other suites do
/// (the append-only guard on audit_log is an origin-mode trigger). The SQL takes only
/// test-generated parameters.
async fn delete_audit_rows(
    db: &tokio_postgres::Client,
    sql: &str,
    params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
) {
    db.batch_execute("BEGIN; SET LOCAL session_replication_role=replica")
        .await
        .unwrap();
    if let Err(error) = db.execute(sql, params).await {
        db.batch_execute("ROLLBACK").await.unwrap();
        panic!("audit cleanup failed: {error}");
    }
    db.batch_execute("COMMIT").await.unwrap();
}

/// Audit rows these tests own: spray_detected by their source IPs, and lockout_escalate rows
/// whose metadata lockout_key is one of the lockout keys the test owns (the writer sets
/// user_id NULL and no source_ip on those rows).
async fn delete_audits(db: &tokio_postgres::Client, since: &str, ips: &[String], keys: &[String]) {
    let ips = ips.to_vec();
    let keys = keys.to_vec();
    delete_audit_rows(
        db,
        "DELETE FROM audit_log WHERE occurred_at >= $1::text::timestamptz AND ((event_type = 'spray_detected' AND source_ip = ANY($2::text[]::inet[])) OR (event_type = 'lockout_escalate' AND metadata->>'lockout_key' = ANY($3::text[])))",
        &[&since, &ips, &keys],
    )
    .await;
}

/// Divergence `attempt-username-bounded`: a long IMAP, SMTP or LDAP failure writes exactly
/// one row whose name is the bounded form, not the whole name.
#[tokio::test]
async fn protocol_long_name_failure_writes_a_bounded_row() {
    let _s = SERIAL.lock().await;
    let dsn = dsn();
    let db = connect(&dsn).await;
    db.batch_execute("SELECT create_monthly_partitions()")
        .await
        .unwrap();
    let since: String = db
        .query_one("SELECT now()::text", &[])
        .await
        .unwrap()
        .get(0);
    let mut ips = Vec::new();
    let mut owned = Vec::new();
    let mut observed = Vec::new();
    for (i, protocol) in ["imap", "smtp", "ldap"].into_iter().enumerate() {
        let ip = format!("198.18.37.{}", 40 + i);
        let user = high_entropy_name("", i as u32, 8 * 1024) + "@example.test";
        let bounded = bounded_name(&user).into_owned();
        forget(&db, &ip, &bounded).await;
        let gate = load(
            AppPool::from_dsn(&dsn, 2).unwrap(),
            WorkerPools::from_dsn(&dsn).unwrap(),
            quiet(),
        )
        .await;
        let m = ConnectionMeta {
            source_ip: ip.clone(),
            username: user.clone(),
            protocol: protocol.into(),
            ..Default::default()
        };
        tokio::time::timeout(Duration::from_secs(5), gate.record(&m, false, 0))
            .await
            .expect("bounded");
        let stored: Vec<String> = db
            .query(
                "SELECT target_username FROM auth_attempts WHERE source_ip=$1::text::inet AND outcome='failure' AND protocol=$2",
                &[&ip, &protocol],
            )
            .await
            .unwrap()
            .iter()
            .map(|r| r.get(0))
            .collect();
        forget(&db, &ip, &bounded).await;
        owned.extend(keys(&ip, &bounded));
        observed.push((protocol, bounded, stored));
        ips.push(ip);
    }
    delete_audits(&db, &since, &ips, &owned).await;
    for (protocol, bounded, stored) in observed {
        assert_eq!(stored, vec![bounded], "{protocol}");
    }
}

/// Divergence `attempt-username-bounded`: distinct long IMAP names that share a 300-byte
/// prefix stay distinct for spray, so three of them from one source trip spray_detected.
#[tokio::test]
async fn protocol_long_names_stay_distinct_for_spray() {
    let _s = SERIAL.lock().await;
    let dsn = dsn();
    let db = connect(&dsn).await;
    db.batch_execute("SELECT create_monthly_partitions()")
        .await
        .unwrap();
    let since: String = db
        .query_one("SELECT now()::text", &[])
        .await
        .unwrap()
        .get(0);
    let ip = "198.18.37.50";
    forget(&db, ip, "").await;
    let prefix = "p".repeat(300);
    let users: Vec<String> = (0..3u32)
        .map(|seed| high_entropy_name(&prefix, seed, 8 * 1024) + "@example.test")
        .collect();
    let mut config = with(quiet(), "spray_detect");
    config.spray_max_users = 3;
    let gate = load(
        AppPool::from_dsn(&dsn, 2).unwrap(),
        WorkerPools::from_dsn(&dsn).unwrap(),
        config,
    )
    .await;
    for user in &users {
        let m = ConnectionMeta {
            source_ip: ip.into(),
            username: user.clone(),
            protocol: "imap".into(),
            ..Default::default()
        };
        tokio::time::timeout(Duration::from_secs(5), gate.record(&m, false, 0))
            .await
            .expect("bounded");
    }
    let decision = gate.decide(&meta(ip, ""), true).await;
    let mut cleanup: Vec<String> = vec![format!("ip:{ip}")];
    for user in &users {
        let bounded = bounded_name(user).into_owned();
        cleanup.extend(keys(ip, &bounded));
    }
    db.execute(
        "DELETE FROM auth_lockouts WHERE lockout_key = ANY($1)",
        &[&cleanup],
    )
    .await
    .unwrap();
    delete_audits(&db, &since, &[ip.to_owned()], &cleanup).await;
    forget(&db, ip, "").await;
    assert_eq!(decision.action, ThreatAction::Reject);
    assert_eq!(decision.reason, "spray_detected");
}

/// Deletes every row this test's sources own, whatever its time: their attempt rows, their `ip:`
/// and `ip_user:<ip>:` lockout keys, and the audit rows of those keys and IPs. Runs at the start
/// and at the end of each refusal test, so rows left by an earlier run cannot leak into exact
/// counts. The shared `user:` key is never touched: `Gate::record` writes no lockout for an empty
/// name, and these tests use empty names.
async fn purge_refusal_sources(db: &tokio_postgres::Client, ips: &[String]) {
    let mut keys: Vec<String> = Vec::new();
    for ip in ips {
        keys.push(format!("ip:{ip}"));
        keys.push(format!("ip_user:{ip}:"));
    }
    let ips = ips.to_vec();
    db.execute(
        "DELETE FROM auth_attempts WHERE source_ip = ANY($1::text[]::inet[])",
        &[&ips],
    )
    .await
    .unwrap();
    db.execute(
        "DELETE FROM auth_lockouts WHERE lockout_key = ANY($1::text[])",
        &[&keys],
    )
    .await
    .unwrap();
    delete_audit_rows(
        db,
        "DELETE FROM audit_log WHERE (event_type = 'spray_detected' AND source_ip = ANY($1::text[]::inet[])) OR (event_type = 'lockout_escalate' AND metadata->>'lockout_key' = ANY($2::text[]))",
        &[&ips, &keys],
    )
    .await;
}

/// A refusal test's start: an hour back, so backdated seeds are inside it. Every delete is also
/// scoped by the test's own source IPs.
async fn refusal_since(db: &tokio_postgres::Client) -> String {
    db.query_one("SELECT (now() - interval '1 hour')::text", &[])
        .await
        .unwrap()
        .get(0)
}

/// Rows of one outcome one source wrote after `since`.
async fn refusal_rows(db: &tokio_postgres::Client, since: &str, ip: &str, outcome: &str) -> i64 {
    db.query_one(
        "SELECT count(*) FROM auth_attempts WHERE source_ip=$1::text::inet AND outcome=$2 AND occurred_at>=$3::text::timestamptz",
        &[&ip, &outcome, &since],
    )
    .await
    .unwrap()
    .get(0)
}

/// Divergence `http-refusal-rows-bounded`: one source's refusals write one row per telemetry
/// outcome and at most 30 captcha_needed rows, and the tarpit still answers at its 15 s cap.
#[tokio::test]
async fn refusal_rows_are_bounded_per_source_and_window() {
    let _s = SERIAL.lock().await;
    let dsn = dsn();
    let db = connect(&dsn).await;
    db.batch_execute("SELECT create_monthly_partitions()")
        .await
        .unwrap();
    let since = refusal_since(&db).await;
    let ip = "198.18.37.60";
    purge_refusal_sources(&db, &[ip.to_owned()]).await;
    // Window 1440 min: the replenishment gap is window/(2*30) = 24 min, so no pause here adds a row.
    let mut config = with(quiet(), "tarpit");
    config.tarpit_window_mins = 1440;
    let gate = load(
        AppPool::from_dsn(&dsn, 2).unwrap(),
        WorkerPools::from_dsn(&dsn).unwrap(),
        config,
    )
    .await;
    let m = meta(ip, "");
    for _ in 0..40 {
        gate.refusal(&m, "captcha_needed").await;
    }
    for outcome in [
        "rate_limited",
        "lockout",
        "spray_detected",
        "geo_blocked",
        "threat_blocked",
    ] {
        for _ in 0..5 {
            gate.refusal(&m, outcome).await;
        }
    }
    for _ in 0..3 {
        gate.refusal(&m, "tarpit_applied").await;
        gate.record(&m, false, 0).await;
    }
    let mut counts = Vec::new();
    for outcome in [
        "captcha_needed",
        "rate_limited",
        "lockout",
        "spray_detected",
        "geo_blocked",
        "threat_blocked",
        "failure",
    ] {
        counts.push((outcome, refusal_rows(&db, &since, ip, outcome).await));
    }
    let decision = gate.decide_with(&m, CaptchaStep::TarpitOnly).await;
    purge_refusal_sources(&db, &[ip.to_owned()]).await;
    assert_eq!(
        counts,
        vec![
            ("captcha_needed", 30),
            ("rate_limited", 1),
            ("lockout", 1),
            ("spray_detected", 1),
            ("geo_blocked", 1),
            ("threat_blocked", 1),
            ("failure", 3),
        ]
    );
    assert_eq!(decision.action, ThreatAction::Tarpitted);
    assert_eq!(decision.reason, "tarpit_applied");
    assert_eq!(decision.delay, Duration::from_secs(15));
}

/// Divergence `http-refusal-rows-bounded`: at a high tarpit threshold the budget is threshold+1
/// rows, so a flood still answers the tarpit at its 15 s cap.
#[tokio::test]
async fn refusal_budget_holds_the_tarpit_at_a_high_threshold() {
    let _s = SERIAL.lock().await;
    let dsn = dsn();
    let db = connect(&dsn).await;
    db.batch_execute("SELECT create_monthly_partitions()")
        .await
        .unwrap();
    let since = refusal_since(&db).await;
    let ip = "198.18.37.61";
    purge_refusal_sources(&db, &[ip.to_owned()]).await;
    // Window 1440 min: the replenishment gap is 86400/(2*101) s, far longer than this test.
    let mut config = with(quiet(), "tarpit");
    config.tarpit_threshold = 100;
    config.tarpit_window_mins = 1440;
    let gate = load(
        AppPool::from_dsn(&dsn, 2).unwrap(),
        WorkerPools::from_dsn(&dsn).unwrap(),
        config,
    )
    .await;
    let m = meta(ip, "");
    for _ in 0..150 {
        gate.refusal(&m, "captcha_needed").await;
    }
    let rows = refusal_rows(&db, &since, ip, "captcha_needed").await;
    let decision = gate.decide_with(&m, CaptchaStep::TarpitOnly).await;
    purge_refusal_sources(&db, &[ip.to_owned()]).await;
    assert_eq!(rows, 101);
    assert_eq!(decision.action, ThreatAction::Tarpitted);
    assert_eq!(decision.delay, Duration::from_secs(15));
}

/// Divergence `http-refusal-rows-bounded`: the budget counts only rows inside its window, so
/// backdated rows neither fill it nor count for the tarpit, and the window slides.
#[tokio::test]
async fn refusal_budget_slides_with_the_window() {
    let _s = SERIAL.lock().await;
    let dsn = dsn();
    let db = connect(&dsn).await;
    db.batch_execute("SELECT create_monthly_partitions()")
        .await
        .unwrap();
    let since = refusal_since(&db).await;
    let ip = "198.18.37.62";
    purge_refusal_sources(&db, &[ip.to_owned()]).await;
    let mut config = with(quiet(), "tarpit");
    config.tarpit_window_mins = 1;
    let gate = load(
        AppPool::from_dsn(&dsn, 2).unwrap(),
        WorkerPools::from_dsn(&dsn).unwrap(),
        config,
    )
    .await;
    let m = meta(ip, "");
    // Seeds outside the 60 s window. A month partition that does not hold them fails this
    // insert, which panics: the test never passes by skipping.
    db.execute(
        "INSERT INTO auth_attempts(source_ip,target_username,protocol,outcome,geo_country,device_fingerprint,occurred_at) SELECT $1::text::inet,'','ldap','captcha_needed','','',now() - interval '2 minutes' FROM generate_series(1, 30)",
        &[&ip],
    )
    .await
    .unwrap();
    db.execute(
        "INSERT INTO auth_attempts(source_ip,target_username,protocol,outcome,geo_country,device_fingerprint,occurred_at) VALUES($1::text::inet,'','ldap','rate_limited','','',now() - interval '61 seconds')",
        &[&ip],
    )
    .await
    .unwrap();
    gate.refusal(&m, "captcha_needed").await;
    gate.refusal(&m, "rate_limited").await;
    // 1 + 28 in-window rows, then the 30th in-window row.
    for _ in 0..28 {
        gate.refusal(&m, "captcha_needed").await;
    }
    gate.refusal(&m, "captcha_needed").await;
    let captcha = refusal_rows(&db, &since, ip, "captcha_needed").await;
    let rate = refusal_rows(&db, &since, ip, "rate_limited").await;
    let decision = gate.decide_with(&m, CaptchaStep::TarpitOnly).await;
    purge_refusal_sources(&db, &[ip.to_owned()]).await;
    assert_eq!(captcha, 60);
    assert_eq!(rate, 2);
    assert_eq!(decision.action, ThreatAction::Tarpitted);
    assert_eq!(decision.delay, Duration::from_secs(15));
}

/// Divergence `http-refusal-rows-bounded`: the budget is per source and outcome. One source's
/// exhausted captcha budget does not stop another source, or its own other outcomes.
#[tokio::test]
async fn refusal_budget_is_per_source_and_outcome() {
    let _s = SERIAL.lock().await;
    let dsn = dsn();
    let db = connect(&dsn).await;
    db.batch_execute("SELECT create_monthly_partitions()")
        .await
        .unwrap();
    let since = refusal_since(&db).await;
    let (a, b) = ("198.18.37.63", "198.18.37.64");
    purge_refusal_sources(&db, &[a.to_owned(), b.to_owned()]).await;
    // Window 1440 min: the replenishment gap is 24 min, so the 31st call below adds no row.
    let mut config = quiet();
    config.tarpit_window_mins = 1440;
    let gate = load(
        AppPool::from_dsn(&dsn, 2).unwrap(),
        WorkerPools::from_dsn(&dsn).unwrap(),
        config,
    )
    .await;
    let (ma, mb) = (meta(a, ""), meta(b, ""));
    for _ in 0..30 {
        gate.refusal(&ma, "captcha_needed").await;
    }
    gate.refusal(&ma, "captcha_needed").await;
    gate.refusal(&ma, "lockout").await;
    gate.refusal(&ma, "rate_limited").await;
    gate.refusal(&mb, "captcha_needed").await;
    gate.refusal(&mb, "lockout").await;
    let counts = [
        refusal_rows(&db, &since, a, "captcha_needed").await,
        refusal_rows(&db, &since, a, "lockout").await,
        refusal_rows(&db, &since, a, "rate_limited").await,
        refusal_rows(&db, &since, b, "captcha_needed").await,
        refusal_rows(&db, &since, b, "lockout").await,
    ];
    purge_refusal_sources(&db, &[a.to_owned(), b.to_owned()]).await;
    assert_eq!(counts, [30, 1, 1, 1, 1]);
}

/// Divergence `http-refusal-rows-bounded`: racing first refusals write at least one row and at
/// most one per request-pool connection (the accepted race, pool size 4 here).
#[tokio::test]
async fn concurrent_first_refusals_write_at_most_the_pool_size() {
    let _s = SERIAL.lock().await;
    let dsn = dsn();
    let db = connect(&dsn).await;
    db.batch_execute("SELECT create_monthly_partitions()")
        .await
        .unwrap();
    let since = refusal_since(&db).await;
    let ip = "198.18.37.65";
    purge_refusal_sources(&db, &[ip.to_owned()]).await;
    let gate = load(
        app_pool(&dsn, 4, 5000, 5000),
        WorkerPools::from_dsn(&dsn).unwrap(),
        quiet(),
    )
    .await;
    let m = meta(ip, "");
    let tasks: Vec<_> = (0..64)
        .map(|_| {
            let (gate, m) = (gate.clone(), m.clone());
            tokio::spawn(async move { gate.refusal(&m, "rate_limited").await })
        })
        .collect();
    for task in tasks {
        task.await.unwrap();
    }
    let rows = refusal_rows(&db, &since, ip, "rate_limited").await;
    purge_refusal_sources(&db, &[ip.to_owned()]).await;
    assert!(
        (1..=4).contains(&rows),
        "{rows} rows from 64 racing refusals"
    );
}

/// Divergence `http-refusal-rows-bounded`: a full captcha budget is replenished, not left empty.
/// The burst sits inside the 3600 s window but older than the 60 s gap (window/(2*30)): seeded
/// 1800 s ago. The first refusal writes one replenishment row; an immediate second refusal, with a
/// row newer than the gap, writes nothing. No timing margin under about 30 minutes.
/// Red before the fix: the full budget (30 rows) refuses the first refusal, so the count stays 30.
#[tokio::test]
async fn captcha_refusals_replenish_when_the_burst_is_at_the_window_edge() {
    let _s = SERIAL.lock().await;
    let dsn = dsn();
    let db = connect(&dsn).await;
    db.batch_execute("SELECT create_monthly_partitions()")
        .await
        .unwrap();
    let since = refusal_since(&db).await;
    let ip = "198.18.37.66";
    purge_refusal_sources(&db, &[ip.to_owned()]).await;
    let mut config = with(quiet(), "tarpit");
    config.tarpit_window_mins = 60;
    let gate = load(
        AppPool::from_dsn(&dsn, 2).unwrap(),
        WorkerPools::from_dsn(&dsn).unwrap(),
        config,
    )
    .await;
    let m = meta(ip, "");
    // A failed insert here (no partition for that instant) panics: the test never skips.
    db.execute(
        "INSERT INTO auth_attempts(source_ip,target_username,protocol,outcome,geo_country,device_fingerprint,occurred_at) SELECT $1::text::inet,'','ldap','captcha_needed','','',now() - interval '1800 seconds' FROM generate_series(1, 30)",
        &[&ip],
    )
    .await
    .unwrap();
    gate.refusal(&m, "captcha_needed").await;
    let after_first = refusal_rows(&db, &since, ip, "captcha_needed").await;
    gate.refusal(&m, "captcha_needed").await;
    let after_second = refusal_rows(&db, &since, ip, "captcha_needed").await;
    purge_refusal_sources(&db, &[ip.to_owned()]).await;
    assert_eq!(after_first, 31, "replenishment row after the burst");
    assert_eq!(after_second, 31, "no second row inside the gap");
}

/// Divergence `http-refusal-rows-bounded`: the budget is per source and shared by the routes of
/// one source. Guest-invite refusals (empty username, protocol http) fill the captcha budget that
/// a login-shaped refusal (named user, protocol http) consults at the gate: with a full budget the
/// login-shaped refusal writes nothing; with one row fewer it writes exactly one. Seeds sit 60 s
/// old, inside the replenishment gap of a 1440 min window (24 min), so no replenishment row.
#[tokio::test]
async fn refusal_budget_is_shared_across_routes_of_one_source() {
    let _s = SERIAL.lock().await;
    let dsn = dsn();
    let db = connect(&dsn).await;
    db.batch_execute("SELECT create_monthly_partitions()")
        .await
        .unwrap();
    let since = refusal_since(&db).await;
    let full = "198.18.37.67";
    let short = "198.18.37.68";
    let both = [full.to_owned(), short.to_owned()];
    purge_refusal_sources(&db, &both).await;
    let mut config = with(quiet(), "tarpit");
    config.tarpit_window_mins = 1440;
    let gate = load(
        AppPool::from_dsn(&dsn, 2).unwrap(),
        WorkerPools::from_dsn(&dsn).unwrap(),
        config,
    )
    .await;
    for (ip, rows) in [(full, 30), (short, 29)] {
        db.execute(
            "INSERT INTO auth_attempts(source_ip,target_username,protocol,outcome,geo_country,device_fingerprint,occurred_at) SELECT $1::text::inet,'','http','captcha_needed','','',now() - interval '60 seconds' FROM generate_series(1, $2::int4)",
            &[&ip, &rows],
        )
        .await
        .unwrap();
    }
    let login = |ip: &str| ConnectionMeta {
        source_ip: ip.into(),
        username: "alice@example.test".into(),
        protocol: "http".into(),
        ..Default::default()
    };
    gate.refusal(&login(full), "captcha_needed").await;
    gate.refusal(&login(short), "captcha_needed").await;
    let full_rows = refusal_rows(&db, &since, full, "captcha_needed").await;
    let short_rows = refusal_rows(&db, &since, short, "captcha_needed").await;
    purge_refusal_sources(&db, &both).await;
    assert_eq!(
        full_rows, 30,
        "a full shared budget writes nothing for a login"
    );
    assert_eq!(
        short_rows, 30,
        "one row below the budget: the login writes exactly one"
    );
}

/// Divergence `http-refusal-rows-bounded`: `refusal_budget` names exactly the refusal outcomes
/// of `auth_attempts_outcome_check`; outcomes outside the CHECK get no statement.
#[tokio::test]
async fn refusal_budget_matches_the_outcome_check() {
    let _s = SERIAL.lock().await;
    let dsn = dsn();
    let db = connect(&dsn).await;
    let definition: String = db
        .query_one(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname='auth_attempts_outcome_check' AND conrelid = 'public.auth_attempts'::regclass",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    // Quoted literals sit at the odd positions of a split on the quote character.
    let listed: Vec<&str> = definition.split('\'').skip(1).step_by(2).collect();
    let defaults = Config::default();
    for outcome in [
        "captcha_needed",
        "rate_limited",
        "lockout",
        "spray_detected",
        "geo_blocked",
        "threat_blocked",
    ] {
        assert!(listed.contains(&outcome), "{outcome} is not in the CHECK");
    }
    for outcome in &listed {
        let refusal = !matches!(*outcome, "success" | "failure");
        assert_eq!(
            refusal_budget(outcome, &defaults).is_some(),
            refusal,
            "{outcome}"
        );
    }
    for outcome in ["tarpit_applied", "ip_blocked", "conditional_access_blocked"] {
        assert!(!listed.contains(&outcome), "{outcome} is in the CHECK");
        assert_eq!(refusal_budget(outcome, &defaults), None, "{outcome}");
    }
}
