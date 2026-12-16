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

/// Test-only handle for verifying cross-connection advisory-lock serialization
/// from integration tests (which run under nextest's `lane-db` wrapper).
#[doc(hidden)]
pub struct TestLockKeeper(LockKeeper);

impl TestLockKeeper {
    #[doc(hidden)]
    pub fn release(self) {
        self.0.release();
    }
}

/// Test-only helper that acquires a dedicated keeper session on `lock_key`
/// without touching the process-global `EXCLUSIVE_DB_LOCK_KEY` registry.
#[doc(hidden)]
pub fn acquire_test_lock_keeper(
    direct_dsn: &str,
    lock_key: i64,
) -> Result<TestLockKeeper, BoxError> {
    match spawn_lock_keeper(direct_dsn, lock_key, HashSet::new())? {
        Ok(keeper) => Ok(TestLockKeeper(keeper)),
        Err(_) => unreachable!("already_held set is empty"),
    }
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

    /// Subscribe on the direct connection and checkpoint committed fixture work.
    pub async fn listen(&self, channel: &str) -> Result<Listener, BoxError> {
        tokio::time::timeout(Duration::from_secs(10), self.subscribe(channel))
            .await
            .map_err(|_| "timed out setting up the notification listener")?
    }

    async fn subscribe(&self, channel: &str) -> Result<Listener, BoxError> {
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
        let since_id = notification_checkpoint(self.worker_dsn(), channel).await?;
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
    ///
    /// Wait on `FOR UPDATE` (without `SKIP LOCKED`) when a live background
    /// `NotifyIntentDrain` (e.g. inside spawned `setjoind` executables)
    /// already holds row locks on `notify_intents`, so `SENTINEL` cannot overtake
    /// an uncommitted drain batch and miss notifications (the worker skips intent rows locked by
    /// this listener, so no deadlock cycle can form).
    pub async fn drain(&mut self, writer: &Client) -> Result<Vec<String>, BoxError> {
        let rows = writer
            .query_typed(
                "WITH batch AS ( \
                   DELETE FROM notify_intents \
                    WHERE id IN ( \
                        SELECT id FROM notify_intents \
                         WHERE channel = $1 AND id > $2 \
                         ORDER BY id \
                         FOR UPDATE \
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

// The LISTEN role cannot read the queue. Drive the observer here so cancellation
// drops its socket and both success and error wait for connection shutdown.
async fn notification_checkpoint(dsn: &str, channel: &str) -> Result<i64, BoxError> {
    let (observer, connection) = tokio_postgres::connect(dsn, NoTls).await?;
    let read = async move {
        let result = observer
            .query_typed_one(
                "SELECT pg_catalog.row_security_active('public.notify_intents'::regclass), \
                        COALESCE(MAX(id), 0)::bigint \
                   FROM public.notify_intents WHERE channel = $1",
                &[(&channel, tokio_postgres::types::Type::TEXT)],
            )
            .await;
        drop(observer);
        result
    };
    let (result, closed) = tokio::join!(read, connection);
    let row = result?;
    closed?;
    if row.try_get::<_, bool>(0)? {
        return Err("notification checkpoint requires an unfiltered queue read".into());
    }
    Ok(row.try_get(1)?)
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

/// Fixture-only request transactions for domain tests. Keep credential
/// construction here so domain tests exercise the same capability interface.
pub fn request_tx(dsn: &str, size: usize) -> Result<setjoin_authz::principals::TxFactory, String> {
    let request = setjoin_pg::AppPool::from_dsn(dsn, size).map_err(|e| e.0)?;
    Ok(setjoin_authz::principals::TxFactory::new(request))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_postgres::types::{ToSql, Type};

    fn tagged_observer(dsn: &str, name: &str) -> String {
        let separator = if dsn.starts_with("postgres://") || dsn.starts_with("postgresql://") {
            if dsn.contains('?') {
                '&'
            } else {
                '?'
            }
        } else {
            ' '
        };
        format!("{dsn}{separator}application_name={name}")
    }

    async fn observer_closed(writer: &Client, name: &str) -> Result<(), BoxError> {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let active = writer
                    .query_typed_one(
                        "SELECT EXISTS (SELECT FROM pg_stat_activity \
                      WHERE datname=current_database() AND application_name=$1)",
                        &[(&name, Type::TEXT)],
                    )
                    .await?
                    .try_get::<_, bool>(0)?;
                if !active {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .map_err(|_| "notification observer session did not close")?
    }

    async fn enqueue(writer: &Client, channel: &str, payload: &str) -> Result<(), BoxError> {
        writer
            .query_typed(
                "SELECT public.app_notify($1, $2)",
                &[(&channel, Type::TEXT), (&payload, Type::TEXT)],
            )
            .await?;
        Ok(())
    }

    #[tokio::test]
    async fn notify_listener_observes_only_new_commits() -> Result<(), BoxError> {
        let Some(mut db) = Db::for_case("notify-listener-commits") else {
            return Ok(());
        };
        let mut writer = db.connect().await?;
        let id: i64 = writer
            .query_typed_one("SELECT txid_current()", &[])
            .await?
            .try_get(0)?;
        let channel = format!("notify_commits_{id}");
        let other = format!("notify_other_{id}");
        db.direct = db.app_dsn().to_owned();
        db.worker = Some(tagged_observer(db.worker_dsn(), &channel));
        let channels: &[(&(dyn ToSql + Sync), Type)] =
            &[(&channel, Type::TEXT), (&other, Type::TEXT)];
        let observed = async {
            enqueue(&writer, &channel, "prior").await?;
            let mut listener = db.listen(&channel).await?;
            observer_closed(&writer, &channel).await?;
            let tx = writer.transaction().await?;
            enqueue(tx.client(), &channel, "rolled back").await?;
            tx.rollback().await?;
            enqueue(&writer, &other, "unrelated").await?;
            let rolled_back = listener.drain(&writer).await?;
            for payload in ["repeat", "repeat", "last"] {
                enqueue(&writer, &channel, payload).await?;
            }
            let committed = listener.drain(&writer).await?;
            let extra = listener.drain(&writer).await?;
            let remaining: Vec<String> = writer
                .query_typed_one(
                    "SELECT array_agg(payload ORDER BY id) FROM public.notify_intents \
                 WHERE channel IN ($1,$2)",
                    channels,
                )
                .await?
                .try_get(0)?;
            Ok::<_, BoxError>((rolled_back, committed, extra, remaining))
        }
        .await;
        writer
            .query_typed(
                "DELETE FROM public.notify_intents WHERE channel IN ($1,$2)",
                channels,
            )
            .await?;
        let (rolled_back, committed, extra, remaining) = observed?;
        assert!(
            rolled_back.is_empty(),
            "prior or rolled-back event replayed"
        );
        assert_eq!(committed, ["repeat", "repeat", "last"]);
        assert!(extra.is_empty());
        assert_eq!(remaining, ["prior", "unrelated"]);
        Ok(())
    }

    #[tokio::test]
    async fn notify_listener_rejects_denied_observer() -> Result<(), BoxError> {
        let Some(mut db) = Db::for_case("notify-listener-denied") else {
            return Ok(());
        };
        let writer = db.connect().await?;
        let id: i64 = writer
            .query_typed_one("SELECT txid_current()", &[])
            .await?
            .try_get(0)?;
        let channel = format!("notify_denied_{id}");
        db.worker = Some(tagged_observer(db.app_dsn(), &channel));
        let result = db.listen(&channel).await;
        observer_closed(&writer, &channel).await?;
        let Err(error) = result else {
            return Err("unexpected observer success with denied SELECT".into());
        };
        let sql = error
            .downcast_ref::<tokio_postgres::Error>()
            .ok_or("expected a database error")?;
        assert_eq!(
            sql.code(),
            Some(&tokio_postgres::error::SqlState::INSUFFICIENT_PRIVILEGE)
        );
        Ok(())
    }

    #[tokio::test]
    async fn notify_listener_accepts_unfiltered_fixture_when_worker_absent() -> Result<(), BoxError>
    {
        let Some(mut db) = Db::for_case("notify-listener-owner") else {
            return Ok(());
        };
        let writer = db.connect().await?;
        let id: i64 = writer
            .query_typed_one("SELECT txid_current()", &[])
            .await?
            .try_get(0)?;
        let channel = format!("notify_empty_{id}");
        db.worker = None;
        db.dsn = tagged_observer(&db.dsn, &channel);
        let mut listener = db.listen(&channel).await?;
        observer_closed(&writer, &channel).await?;
        assert!(listener.drain(&writer).await?.is_empty());
        Ok(())
    }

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
}
