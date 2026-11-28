//! Connections for a conformance run. Every parameterised statement goes
//! through `query_typed` (an unnamed statement) or `simple_query`, so the
//! harness works behind the PgBouncer transaction pool that `DB_DSN` names.
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use futures_util::stream::{poll_fn, StreamExt};
use tokio::sync::{mpsc, oneshot};
use tokio_postgres::{AsyncMessage, Client, NoTls};

use crate::db_gate::{self, DbGate, SKIP_MARKER};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Process-wide PostgreSQL session advisory lock key (`"SETJOINT"` in ASCII)
/// ensuring only one DB-backed test binary mutates a given database at a time
/// (#431). Held on a dedicated direct session for the lifetime of the test
/// process so PostgreSQL releases it automatically on normal exit, panic, or
/// `SIGKILL`.
pub const EXCLUSIVE_DB_LOCK_KEY: i64 = 0x5345_544A_4F49_4E54_u64 as i64;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct DbIdentity {
    database: String,
    postmaster_start: String,
    port: String,
}

struct LockKeeper {
    identity: DbIdentity,
    alive: Arc<AtomicBool>,
    // Retained until released (for process-lifetime locks, retained in the
    // static registry until process exit so the PostgreSQL session stays open).
    #[allow(dead_code)]
    release_tx: Option<oneshot::Sender<()>>,
    #[allow(dead_code)]
    join: Option<std::thread::JoinHandle<()>>,
}

#[cfg(test)]
impl LockKeeper {
    fn release(mut self) {
        if let Some(tx) = self.release_tx.take() {
            let _ = tx.send(());
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

#[derive(Default)]
struct LockRegistry {
    dsn_to_identity: HashMap<String, DbIdentity>,
    sessions: HashMap<DbIdentity, LockKeeper>,
}

fn lock_registry() -> &'static Mutex<LockRegistry> {
    static REGISTRY: OnceLock<Mutex<LockRegistry>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(LockRegistry::default()))
}

enum KeeperReady {
    AlreadyHeld(DbIdentity),
    Acquired {
        identity: DbIdentity,
        alive: Arc<AtomicBool>,
    },
}

fn spawn_lock_keeper(
    direct_dsn: &str,
    lock_key: i64,
    already_held: HashSet<DbIdentity>,
) -> Result<Result<LockKeeper, DbIdentity>, BoxError> {
    let dsn = direct_dsn.to_owned();
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<KeeperReady, String>>(1);
    let (release_tx, release_rx) = oneshot::channel::<()>();

    let join = std::thread::Builder::new()
        .name("setjoin-db-exclusive-lock".into())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    let _ = ready_tx.send(Err(format!(
                        "build exclusive DB lock tokio runtime: {err}"
                    )));
                    return;
                }
            };

            rt.block_on(async move {
                let (client, connection) = match tokio_postgres::connect(&dsn, NoTls).await {
                    Ok(pair) => pair,
                    Err(err) => {
                        let _ = ready_tx.send(Err(format!(
                            "connect direct PostgreSQL session for exclusive DB lock: {err}"
                        )));
                        return;
                    }
                };
                let mut conn_task = tokio::spawn(connection);

                let meta_rows = match client
                    .query_typed(
                        "SELECT set_config('application_name', 'setjoin-test-db-lock', false), \
                                set_config('statement_timeout', '0', false), \
                                set_config('lock_timeout', '0', false), \
                                set_config('idle_session_timeout', '0', false), \
                                current_database()::text, \
                                pg_postmaster_start_time()::text, \
                                current_setting('port')::text",
                        &[],
                    )
                    .await
                {
                    Ok(rows) => rows,
                    Err(err) => {
                        let _ = ready_tx.send(Err(format!(
                            "identify database for exclusive DB lock: {err}"
                        )));
                        drop(client);
                        let _ = conn_task.await;
                        return;
                    }
                };
                let Some(meta) = meta_rows.into_iter().next() else {
                    let _ = ready_tx.send(Err(
                        "identify database for exclusive DB lock returned no row".into(),
                    ));
                    drop(client);
                    let _ = conn_task.await;
                    return;
                };
                let identity = DbIdentity {
                    database: meta.get(4),
                    postmaster_start: meta.get(5),
                    port: meta.get(6),
                };

                if already_held.contains(&identity) {
                    let _ = ready_tx.send(Ok(KeeperReady::AlreadyHeld(identity)));
                    drop(client);
                    let _ = conn_task.await;
                    return;
                }

                if let Err(err) = client
                    .query_typed(
                        "SELECT pg_advisory_lock($1)",
                        &[(&lock_key, tokio_postgres::types::Type::INT8)],
                    )
                    .await
                {
                    let _ = ready_tx.send(Err(format!(
                        "acquire pg_advisory_lock({lock_key}) on database {}: {err}",
                        identity.database
                    )));
                    drop(client);
                    let _ = conn_task.await;
                    return;
                }

                let alive = Arc::new(AtomicBool::new(true));
                let _ = ready_tx.send(Ok(KeeperReady::Acquired {
                    identity: identity.clone(),
                    alive: Arc::clone(&alive),
                }));

                let mut closed_unexpectedly = None;
                tokio::select! {
                    res = &mut conn_task => {
                        closed_unexpectedly = Some(res);
                    }
                    _ = release_rx => {}
                }
                alive.store(false, Ordering::Release);
                drop(client);
                if let Some(res) = closed_unexpectedly {
                    match res {
                        Ok(Err(err)) => eprintln!(
                            "WARN: setjoin exclusive test DB lock session on '{}' closed unexpectedly: {err}",
                            identity.database
                        ),
                        Ok(Ok(())) => eprintln!(
                            "WARN: setjoin exclusive test DB lock session on '{}' closed unexpectedly (clean EOF)",
                            identity.database
                        ),
                        Err(err) => eprintln!(
                            "WARN: setjoin exclusive test DB lock session on '{}' task failed: {err}",
                            identity.database
                        ),
                    }
                } else {
                    let _ = conn_task.await;
                }
            });
        })
        .map_err(|err| format!("spawn exclusive DB lock thread: {err}"))?;

    match ready_rx.recv() {
        Ok(Ok(KeeperReady::AlreadyHeld(identity))) => {
            let _ = join.join();
            Ok(Err(identity))
        }
        Ok(Ok(KeeperReady::Acquired { identity, alive })) => Ok(Ok(LockKeeper {
            identity,
            alive,
            release_tx: Some(release_tx),
            join: Some(join),
        })),
        Ok(Err(msg)) => {
            let _ = join.join();
            Err(msg.into())
        }
        Err(_) => {
            let _ = join.join();
            Err("exclusive DB lock thread exited before signaling readiness".into())
        }
    }
}

/// Ensure this test binary holds process-lifetime exclusive ownership of the
/// PostgreSQL database addressed by `direct_dsn` via a session advisory lock
/// (`EXCLUSIVE_DB_LOCK_KEY`, #431).
///
/// The PostgreSQL session lives on a dedicated background OS thread with its
/// own `current_thread` Tokio runtime so it survives individual `#[tokio::test]`
/// runtime teardowns, never deadlocks sync or `current_thread` async callers,
/// and is released automatically by PostgreSQL when the test process exits or
/// is killed.
///
/// Repeated calls in the same process for the same `direct_dsn` (or another
/// DSN pointing to the same physical PostgreSQL database) are idempotent and
/// never open extra lock sessions or self-deadlock.
pub fn ensure_exclusive_db_ownership(direct_dsn: &str) -> Result<(), BoxError> {
    let mut registry = lock_registry()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    if let Some(identity) = registry.dsn_to_identity.get(direct_dsn) {
        if registry
            .sessions
            .get(identity)
            .is_some_and(|keeper| keeper.alive.load(Ordering::Acquire))
        {
            return Ok(());
        }
    }

    for _ in 0..2 {
        let live_identities: HashSet<DbIdentity> = registry
            .sessions
            .iter()
            .filter(|(_, keeper)| keeper.alive.load(Ordering::Acquire))
            .map(|(id, _)| id.clone())
            .collect();

        match spawn_lock_keeper(direct_dsn, EXCLUSIVE_DB_LOCK_KEY, live_identities)? {
            Ok(keeper) => {
                let identity = keeper.identity.clone();
                registry.sessions.insert(identity.clone(), keeper);
                registry
                    .dsn_to_identity
                    .insert(direct_dsn.to_owned(), identity);
                return Ok(());
            }
            Err(existing_identity) => {
                if registry
                    .sessions
                    .get(&existing_identity)
                    .is_some_and(|keeper| keeper.alive.load(Ordering::Acquire))
                {
                    registry
                        .dsn_to_identity
                        .insert(direct_dsn.to_owned(), existing_identity);
                    return Ok(());
                }
                // Existing keeper died in the narrow window while we probed;
                // evict it and retry lock acquisition once.
                registry.sessions.remove(&existing_identity);
            }
        }
    }

    Err(format!(
        "existing exclusive DB lock keeper died during variant DSN acquisition for {direct_dsn}"
    )
    .into())
}

/// The database a case runs against: the owner DSN (fixtures, observation),
/// the direct DSN used only to LISTEN, the `setjoin_app` DSN (`DB_APP_DSN`)
/// the tenant runtime runs on (so `FORCE RLS` binds it as in production), and
/// the `setjoin_worker` DSN (`DB_WORKER_DSN`) for cross-tenant workers.
pub struct Db {
    pub dsn: String,
    pub direct: String,
    pub app: Option<String>,
    pub worker: Option<String>,
}

/// DB-backed oracles run on a shared, CPU-starved host: the authz precondition reads
/// (default 1 s, a timeout forwards the request to Go) would turn scheduling stalls into
/// bogus parity failures (#421). Widen the bound once, before any authz read; an explicit
/// `SETJOIN_AUTHZ_PRECHECK_TIMEOUT_MS` always wins.
fn widen_authz_precheck() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        if std::env::var_os("SETJOIN_AUTHZ_PRECHECK_TIMEOUT_MS").is_none() {
            std::env::set_var("SETJOIN_AUTHZ_PRECHECK_TIMEOUT_MS", "15000");
        }
        // The same stall would expire the executors' 1 s pool wait and 2 s statement bounds.
        if std::env::var_os("SETJOIN_PG_DEADLINE_MS").is_none() {
            std::env::set_var("SETJOIN_PG_DEADLINE_MS", "30000");
        }
    });
}

impl Db {
    /// Resolve the gate for `case`. `None` means the case is skipped (a
    /// greppable `CONFORMANCE-SKIP` line is written straight to stderr, past
    /// libtest's output capture). With `REQUIRE_DB` set and no database, panics.
    pub fn for_case(case: &str) -> Option<Db> {
        match db_gate::resolve(|k| std::env::var(k).ok()) {
            DbGate::Run {
                dsn,
                direct,
                app,
                worker,
            } => {
                widen_authz_precheck();
                if let Err(err) = ensure_exclusive_db_ownership(&direct) {
                    panic!(
                        "failed to acquire exclusive test DB lock for case {case}: {err}"
                    );
                }
                Some(Db {
                    dsn,
                    direct,
                    app,
                    worker,
                })
            }
            DbGate::Skip => {
                use std::io::Write;
                // One write of the whole line, so parallel cases never interleave.
                let line = format!(
                    "{SKIP_MARKER} (reason=no-db case={case}) — set TEST_DB_DSN or DB_DSN; REQUIRE_DB=1 makes this a failure\n"
                );
                let _ = std::io::stderr().lock().write_all(line.as_bytes());
                None
            }
            DbGate::Missing => panic!(
                "REQUIRE_DB is set but neither TEST_DB_DSN nor DB_DSN is — fail-closed: case {case} must not pass as a silent skip"
            ),
        }
    }

    /// An owner client; its connection task runs on the current runtime.
    pub async fn connect(&self) -> Result<Client, BoxError> {
        open(&self.dsn).await
    }

    /// The constrained `setjoin_app` DSN (`DB_APP_DSN`), required under
    /// Wave 1.9 (`#547`) fail-closed `FORCE RLS` startup enforcement.
    pub fn app_dsn(&self) -> &str {
        self.app
            .as_deref()
            .expect("DB_APP_DSN is required for Release N+1 (#547) fail-closed runtime boot")
    }

    /// The cross-tenant `BYPASSRLS` worker DSN (`DB_WORKER_DSN`), falling back
    /// to the owner DSN only when `DB_WORKER_DSN` is unset (never to `DB_APP_DSN`).
    pub fn worker_dsn(&self) -> &str {
        self.worker.as_deref().unwrap_or(&self.dsn)
    }

    /// The client the command under test runs on: `setjoin_app` when
    /// `DB_APP_DSN` is set, else the owner.
    pub async fn connect_command(&self) -> Result<Client, BoxError> {
        open(self.app.as_deref().unwrap_or(&self.dsn)).await
    }

    /// LISTEN on `channel` over the direct connection.
    pub async fn listen(&self, channel: &str) -> Result<Listener, BoxError> {
        let (client, mut conn) = tokio_postgres::connect(&self.direct, NoTls).await?;
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut messages = poll_fn(move |cx| conn.poll_message(cx));
            while let Some(Ok(msg)) = messages.next().await {
                if let AsyncMessage::Notification(n) = msg {
                    if tx
                        .send((n.channel().to_string(), n.payload().to_string()))
                        .is_err()
                    {
                        break;
                    }
                }
            }
        });
        client
            .batch_execute(&format!("LISTEN {}", quote_ident(channel)))
            .await?;
        let since_id: i64 = client
            .query_opt(
                "SELECT COALESCE(MAX(id), 0)::bigint FROM public.notify_intents WHERE channel = $1",
                &[&channel],
            )
            .await
            .ok()
            .flatten()
            .map(|r| r.get(0))
            .unwrap_or(0);
        Ok(Listener {
            _client: client,
            channel: channel.to_string(),
            since_id,
            rx,
        })
    }
}

/// A LISTEN session on one channel.
pub struct Listener {
    _client: Client,
    channel: String,
    since_id: i64,
    rx: mpsc::UnboundedReceiver<(String, String)>,
}

const SENTINEL: &str = "conformance-oracle-sentinel";

impl Listener {
    /// Flush any pending `notify_intents` rows emitted for this channel AFTER
    /// `Db::listen()` into `pg_notify` (preserving `ORDER BY id` without
    /// collapsing identical payloads emitted across separate transactions),
    /// then collect every payload delivered before the sentinel.
    ///
    /// With Wave 2.1 (#548) retiring `feature.notify_decouple` so `app_notify`
    /// unconditionally writes `notify_intents`, this keeps all ~95 in-process
    /// conformance `Db::listen` + `Listener::drain` suites working without
    /// spawning a background drainer or adding any production test GUC.
    pub async fn drain(&mut self, writer: &Client) -> Result<Vec<String>, BoxError> {
        let rows = writer
            .query_typed(
                "WITH batch AS ( \
                   DELETE FROM notify_intents \
                    WHERE id IN ( \
                        SELECT id FROM notify_intents \
                         WHERE channel = $1 AND id > $2 \
                         ORDER BY id \
                         FOR UPDATE SKIP LOCKED \
                    ) \
                    RETURNING id, payload \
                 ) \
                 SELECT payload FROM batch ORDER BY id",
                &[
                    (&self.channel, tokio_postgres::types::Type::TEXT),
                    (&self.since_id, tokio_postgres::types::Type::INT8),
                ],
            )
            .await?;
        // Emit each row in its own autocommit statement so PostgreSQL does not
        // collapse identical (channel, payload) notifications produced by
        // separate transactions (e.g. `*_repeat` conformance cases).
        for row in rows {
            let payload: String = row.get(0);
            writer
                .query_typed(
                    "SELECT pg_notify($1, $2)",
                    &[
                        (&self.channel, tokio_postgres::types::Type::TEXT),
                        (&payload, tokio_postgres::types::Type::TEXT),
                    ],
                )
                .await?;
        }
        self.drain_raw(writer).await
    }

    /// Collect every payload already delivered on the channel since the last
    /// drain WITHOUT touching `notify_intents`. Used by tests (such as
    /// `notify_drain_startup.rs`) that assert an external `NotifyIntentDrain`
    /// worker performed the drain.
    pub async fn drain_raw(&mut self, writer: &Client) -> Result<Vec<String>, BoxError> {
        writer
            .query_typed(
                "SELECT pg_notify($1, $2)",
                &[
                    (&self.channel, tokio_postgres::types::Type::TEXT),
                    (&SENTINEL, tokio_postgres::types::Type::TEXT),
                ],
            )
            .await?;
        let mut seen = Vec::new();
        loop {
            let next = tokio::time::timeout(Duration::from_secs(10), self.rx.recv())
                .await
                .map_err(|_| "timed out waiting for the NOTIFY sentinel")?
                .ok_or("listener connection closed")?;
            if next.0 != self.channel {
                continue;
            }
            if next.1 == SENTINEL {
                return Ok(seen);
            }
            seen.push(next.1);
        }
    }
}

async fn open(dsn: &str) -> Result<Client, BoxError> {
    let (client, conn) = tokio_postgres::connect(dsn, NoTls).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(client)
}

fn quote_ident(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusive_lock_key_is_deterministic_ascii_setjoint() {
        assert_eq!(EXCLUSIVE_DB_LOCK_KEY, i64::from_be_bytes(*b"SETJOINT"));
    }

    #[test]
    fn ensure_exclusive_db_ownership_fails_closed_on_unreachable_dsn() {
        let bogus = "postgres://nobody@127.0.0.1:1/nonexistent";
        assert!(
            ensure_exclusive_db_ownership(bogus).is_err(),
            "unreachable DSN must fail closed"
        );
        // Failed acquisition must not be cached as locked.
        assert!(
            ensure_exclusive_db_ownership(bogus).is_err(),
            "failed DSN must not be cached in lock registry"
        );
    }

    #[test]
    fn keeper_blocks_second_holder_until_first_releases() {
        let direct = match db_gate::resolve(|k| std::env::var(k).ok()) {
            DbGate::Run { direct, .. } => direct,
            DbGate::Skip => return,
            DbGate::Missing => panic!("REQUIRE_DB is set without TEST_DB_DSN/DB_DSN"),
        };

        // Use a dedicated test key distinct from EXCLUSIVE_DB_LOCK_KEY so this
        // test can release and hand off ownership cleanly without colliding
        // with the process-lifetime lock held for the test binary.
        let test_key = EXCLUSIVE_DB_LOCK_KEY ^ 1;

        let holder1 = spawn_lock_keeper(&direct, test_key, HashSet::new())
            .expect("holder1 spawn")
            .expect("holder1 acquired");

        // Probe from an independent connection: try-lock must return false.
        let probe_rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("probe runtime");
        let try_while_held: bool = probe_rt.block_on(async {
            let client = open(&direct).await.expect("probe connect");
            let row = client
                .query_typed(
                    "SELECT pg_try_advisory_lock($1)",
                    &[(&test_key, tokio_postgres::types::Type::INT8)],
                )
                .await
                .expect("pg_try_advisory_lock");
            row[0].get(0)
        });
        assert!(
            !try_while_held,
            "independent connection must not acquire lock while holder1 is active"
        );

        // Start holder2 on another thread; it must block waiting on holder1.
        let (tx, rx) = std::sync::mpsc::sync_channel::<LockKeeper>(1);
        let direct_for_h2 = direct.clone();
        let h2_thread = std::thread::spawn(move || {
            let holder2 = spawn_lock_keeper(&direct_for_h2, test_key, HashSet::new())
                .expect("holder2 spawn")
                .expect("holder2 acquired");
            let _ = tx.send(holder2);
        });

        // Wait until PostgreSQL visibly records holder2 waiting on test_key.
        let waited_in_pg = probe_rt.block_on(async {
            let client = open(&direct).await.expect("observer connect");
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                let rows = client
                    .query_typed(
                        "SELECT EXISTS( \
                           SELECT 1 FROM pg_locks \
                            WHERE database = (SELECT oid FROM pg_database WHERE datname = current_database()) \
                              AND locktype = 'advisory' \
                              AND objsubid = 1 \
                              AND ((classid::bigint << 32) | objid::bigint) = $1 \
                              AND NOT granted \
                         )",
                        &[(&test_key, tokio_postgres::types::Type::INT8)],
                    )
                    .await
                    .expect("query pg_locks");
                if rows[0].get::<_, bool>(0) {
                    return true;
                }
                if tokio::time::Instant::now() >= deadline {
                    return false;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        assert!(
            waited_in_pg,
            "expected holder2 to appear as a waiting advisory lock session in pg_locks"
        );
        assert!(
            matches!(rx.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty)),
            "holder2 must remain blocked while holder1 still holds the lock"
        );

        // Release holder1 (closes its PG session); holder2 must acquire promptly.
        holder1.release();

        let holder2 = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("holder2 must unblock and acquire lock after holder1 closes");
        h2_thread.join().expect("h2_thread join");

        let try_while_h2_held: bool = probe_rt.block_on(async {
            let client = open(&direct).await.expect("probe2 connect");
            let rows = client
                .query_typed(
                    "SELECT pg_try_advisory_lock($1)",
                    &[(&test_key, tokio_postgres::types::Type::INT8)],
                )
                .await
                .expect("pg_try_advisory_lock");
            rows[0].get(0)
        });
        assert!(
            !try_while_h2_held,
            "independent connection must not acquire lock while holder2 is active"
        );

        // Release holder2 and verify the lock is now free.
        holder2.release();

        let try_after_release: bool = probe_rt.block_on(async {
            let client = open(&direct).await.expect("probe3 connect");
            let rows = client
                .query_typed(
                    "SELECT pg_try_advisory_lock($1)",
                    &[(&test_key, tokio_postgres::types::Type::INT8)],
                )
                .await
                .expect("pg_try_advisory_lock");
            let acquired: bool = rows[0].get(0);
            if acquired {
                let _ = client
                    .query_typed(
                        "SELECT pg_advisory_unlock($1)",
                        &[(&test_key, tokio_postgres::types::Type::INT8)],
                    )
                    .await;
            }
            acquired
        });
        assert!(
            try_after_release,
            "lock must be free once both holders have closed their sessions"
        );
    }
}
