#![forbid(unsafe_code)]

pub mod a01;
pub mod a02;
pub mod blob;
pub mod cipher;
pub mod conflict;
pub mod diagnostics;
pub mod drive;
pub mod exchange_sync_watermark;
pub mod migrations;
pub mod multi_space;
pub mod offline_edit;
pub mod on_demand;
pub mod restore;
pub mod schema;
pub mod store;
pub mod transfer_policy;

pub use store::OfflineError;

use guard_core::GuardCore;
use rusqlite::Connection;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

/// Per-appKey SQLCipher store engine.
///
/// Holds one open, keyed Connection per appKey ('mail', 'drive', …). The key
/// is applied as PRAGMA key IN-PROCESS from guard-core and never returned to
/// JS or over the bridge (§11 / ARCH-013 decision 4).
///
/// A managed shell installs the bundled mail schema before publishing the
/// connection. Other stores may initialize through an authorized one-shot
/// batch. Ordinary `exec()` runs single allowlisted statements. `wipe()`
/// closes and deletes only the named appKey's file; other stores are unaffected.
pub struct OfflineCore {
    guard: Arc<GuardCore>,
    registered: bool,
    // appKey -> (open connection, db_path). pub(crate): drive.rs (ARCH-017)
    // reaches open connections directly for the byte-plane import/fetch/push/
    // serve paths — it never re-keys or re-opens, only reads/writes rows.
    pub(crate) stores: Mutex<HashMap<String, (store::StoreConnection, String)>>,
    pending_wipes: Mutex<HashMap<String, String>>,
    a01_workspace: a01::A01Workspace,
    a02_owner: Mutex<Option<Arc<str>>>,
    /// Loopback render servers, one per app_key (drive.rs, ARCH-017). pub(crate).
    pub(crate) serves: Mutex<HashMap<String, drive::ServeHandle>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SqlCaller {
    Renderer,
    Mirror,
}

impl OfflineCore {
    /// Create the engine with a pre-opened GuardCore for key provisioning.
    pub fn new(guard: Arc<GuardCore>) -> Arc<Self> {
        Self::create(guard, false)
    }

    /// Shell SQL is restricted for managed mail and main-owned Drive tables.
    /// Native fixture/bootstrap callers use `new`.
    pub fn for_shell(guard: Arc<GuardCore>) -> Arc<Self> {
        Self::create(guard, true)
    }

    fn create(guard: Arc<GuardCore>, registered: bool) -> Arc<Self> {
        Arc::new(Self {
            guard,
            registered,
            stores: Mutex::new(HashMap::new()),
            pending_wipes: Mutex::new(HashMap::new()),
            a01_workspace: a01::A01Workspace::default(),
            a02_owner: Mutex::new(None),
            serves: Mutex::new(HashMap::new()),
        })
    }

    /// Open (or create) the SQLCipher store for `app_key` at `db_path`.
    ///
    /// `profile` selects the cipher: `"standard"` (AES-256, default) or
    /// `"smx"` (SM4 page cipher — requires `sm4-page-cipher` feature and a
    /// custom SQLCipher build; see cipher.rs).
    ///
    /// Key comes from guard-core's `provision_store_key` (HKDF subkey of the
    /// vault root) and is applied as PRAGMA key IN-PROCESS. The key never
    /// crosses the bridge. A wrong passphrase/key fails here with Crypto error.
    ///
    /// Reopening with the same profile is a no-op. Managed mail refuses
    /// profile changes to protect pending user data. The generic lifecycle
    /// retains its documented profile-flip reset for other stores.
    ///
    /// On first open, `schema::apply_generic` creates the common tables.
    /// The native mail migration is atomic with initial setup.
    pub fn open_store(
        &self,
        app_key: String,
        db_path: String,
        profile: String,
    ) -> Result<(), OfflineError> {
        let mut stores = self
            .stores
            .lock()
            .map_err(|_| OfflineError::Database("lock poisoned".into()))?;

        self.check_pending_wipe(&app_key)?;
        let managed = self.registered && app_key == "mail";
        // Idempotent if the same app_key is already open with the same profile.
        // A profile flip may reset only an unmanaged store.
        if let Some((conn, _)) = stores.get(&app_key) {
            let stored: String = conn.query_row(
                "SELECT value FROM oc_meta WHERE key = 'cryptoProfile'",
                [],
                |r| r.get(0),
            )?;
            if managed && stored != profile {
                return Err(OfflineError::Integrity("mail profile mismatch".into()));
            }
            cipher::validate_profile(&profile)?;
            if stored == profile {
                return Ok(());
            }
            // Profile changed: close the open connection and wipe the file.
            if let Some((conn, path)) = stores.remove(&app_key) {
                drop(conn);
                self.wipe_store_files(&app_key, &path)?;
            }
        }

        let key = Zeroizing::new(
            self.guard
                .provision_store_key(&app_key)
                .map_err(|e| OfflineError::Guard(format!("{e:?}")))?,
        );
        // Zeroizing: the derived subkey's owning buffer is scrubbed on drop —
        // including the `?` early-return path below (OFFSTORE-KEY-ZEROIZE-GAP).
        let conn = if managed {
            let conn = Connection::open(&db_path)?;
            cipher::apply_cipher(&conn, &profile, &key)?;
            conn.execute_batch("PRAGMA foreign_keys=ON")?;
            migrations::open_registered(&conn, &profile)?;
            conn.execute_batch("PRAGMA journal_mode=WAL")?;
            conn
        } else {
            open_cipher_init(&db_path, &profile, &key, || {
                self.wipe_store_files(&app_key, &db_path)
            })?
        };
        stores.insert(app_key, (store::StoreConnection::new(conn), db_path));
        Ok(())
    }

    pub fn is_open(&self, app_key: String) -> bool {
        self.stores
            .lock()
            .map(|s| s.contains_key(&app_key))
            .unwrap_or(false)
    }

    /// Keep the SQLite authorizer scoped to one shell operation while
    /// holding the connection lock. This includes nested reads and job batches.
    /// Native migrations and verified cache writes use their own fixed SQL.
    fn shell_sql<T>(
        &self,
        caller: SqlCaller,
        app_key: &str,
        conn: &Connection,
        execute: impl FnOnce() -> Result<T, OfflineError>,
    ) -> Result<T, OfflineError> {
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
        if !self.registered || !matches!(app_key, "mail" | "drive") {
            return execute();
        }
        let drive = app_key == "drive";
        conn.authorizer(Some(move |ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Read { .. } if drive => Authorization::Allow,
            AuthAction::Insert { table_name }
            | AuthAction::Update { table_name, .. }
            | AuthAction::Delete { table_name }
            | AuthAction::CreateTable { table_name }
            | AuthAction::DropTable { table_name }
            | AuthAction::CreateIndex { table_name, .. }
            | AuthAction::DropIndex { table_name, .. }
                if drive =>
            {
                match table_name.to_ascii_lowercase().as_str() {
                    "dc_chunks" => Authorization::Deny,
                    "dc_mirror" | "dc_branch_mirror" | "dc_outbound"
                        if caller != SqlCaller::Mirror =>
                    {
                        Authorization::Deny
                    }
                    _ => Authorization::Allow,
                }
            }
            // ALTER exposes only the old name. Deny it, triggers, views and
            // temporary objects by default so they cannot shadow native tables.
            AuthAction::Reindex { .. } if drive => Authorization::Allow,
            AuthAction::Read { table_name, .. }
            | AuthAction::Insert { table_name }
            | AuthAction::Update { table_name, .. }
            | AuthAction::Delete { table_name } => {
                let name = table_name.to_ascii_lowercase();
                // Owner-scoped caches, queues, checkpoints and admission state
                // are reachable only through the native fixed-SQL APIs.
                // Renderer SQL must not bypass those gates directly.
                if name.starts_with("oc_attachment")
                    || name.starts_with("a01_")
                    || name.starts_with("a02_")
                    || name == "exchange_sync"
                    || name == "mail_owners"
                {
                    Authorization::Deny
                } else {
                    Authorization::Allow
                }
            }
            AuthAction::Select
            | AuthAction::Function { .. }
            | AuthAction::Recursive
            | AuthAction::Transaction { .. }
            | AuthAction::Savepoint { .. }
            | AuthAction::Pragma {
                pragma_name: "data_version",
                ..
            } => Authorization::Allow,
            _ => Authorization::Deny,
        }))?;
        let result = execute();
        conn.authorizer(None::<fn(AuthContext<'_>) -> Authorization>)?;
        result
    }

    pub fn exec(
        &self,
        app_key: String,
        sql: String,
        params_json: String,
    ) -> Result<u64, OfflineError> {
        // main.ts reserves the object form for the main-process mirror.
        // Renderer dbExec accepts only arrays. Never infer authority from SQL.
        let mirror = self.registered && app_key == "drive" && params_json.starts_with('{');
        let (caller, params) = if mirror {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct MirrorParams {
                mirror: Vec<serde_json::Value>,
            }
            let args: MirrorParams = serde_json::from_str(&params_json)
                .map_err(|_| OfflineError::Database("invalid mirror parameters".into()))?;
            let params = serde_json::Value::Array(args.mirror).to_string();
            (SqlCaller::Mirror, params)
        } else {
            (SqlCaller::Renderer, params_json)
        };
        let guard = self
            .stores
            .lock()
            .map_err(|_| OfflineError::Database("lock poisoned".into()))?;
        let (conn, _) = guard
            .get(&app_key)
            .ok_or_else(|| OfflineError::Database(format!("store '{app_key}' not open")))?;
        self.shell_sql(caller, &app_key, conn, || store::exec(conn, &sql, &params))
    }

    /// One-shot schema initialization for unmanaged stores. Ordinary
    /// `exec` refuses multi-statement payloads unconditionally; a batch sent
    /// here is validated statement-by-statement FIRST (per-statement allowlist;
    /// PRAGMA/ATTACH/DETACH/VACUUM, reads and transaction control are never
    /// batch-valid) and nothing executes unless the whole batch validates.
    ///
    /// One-shot per store connection: the first SUCCESSFUL batch consumes the
    /// connection's gate in native process memory; every later batch is
    /// refused. `open_store` creates a fresh connection per session, so the TS
    /// layer's idempotent re-init on reopen lands on a fresh gate. A REJECTED
    /// batch consumes nothing (the store stays initializable).
    pub fn exec_schema_init(&self, app_key: String, sql: String) -> Result<u64, OfflineError> {
        let guard = self
            .stores
            .lock()
            .map_err(|_| OfflineError::Database("lock poisoned".into()))?;
        let (conn, _) = guard
            .get(&app_key)
            .ok_or_else(|| OfflineError::Database(format!("store '{app_key}' not open")))?;
        if self.registered && app_key == "mail" {
            return Err(OfflineError::Database(
                "mail requires bundled migrations".into(),
            ));
        }
        self.shell_sql(SqlCaller::Renderer, &app_key, conn, || {
            store::exec_schema_init(conn, &sql)
        })
    }

    pub fn query(
        &self,
        app_key: String,
        sql: String,
        params_json: String,
    ) -> Result<String, OfflineError> {
        let guard = self
            .stores
            .lock()
            .map_err(|_| OfflineError::Database("lock poisoned".into()))?;
        let (conn, _) = guard
            .get(&app_key)
            .ok_or_else(|| OfflineError::Database(format!("store '{app_key}' not open")))?;
        self.shell_sql(SqlCaller::Renderer, &app_key, conn, || {
            store::query(conn, &sql, &params_json)
        })
    }

    /// E4-I authorized atomic job batch (connectivity-native-transaction-
    /// freeze): the ONLY entry besides `exec_schema_init` that may run a
    /// multi-statement payload, and the ONLY one owning transaction control.
    /// `statements_json` is a JSON array of `{sql, params?}`; `budget_json` is
    /// `{maxStatements, maxParamBytes}`. Every statement (parameterized
    /// reads/DML only — transaction control, DDL and side-effecting classes
    /// are refused) and the aggregate budget validate BEFORE the transaction
    /// opens; the batch then executes in ONE transaction on the store's single
    /// connection — no second caller interleaves it — and either commits
    /// entirely or applies nothing. Returns the total changed-row count.
    pub fn transaction_batch(
        &self,
        app_key: String,
        statements_json: String,
        budget_json: String,
    ) -> Result<u64, OfflineError> {
        let statements: Vec<store::BatchStatementDto> = serde_json::from_str(&statements_json)
            .map_err(|e| {
                OfflineError::Database(format!("batch rejected: bad statements JSON: {e}"))
            })?;
        let budget: store::BatchBudgetDto = serde_json::from_str(&budget_json)
            .map_err(|e| OfflineError::Database(format!("batch rejected: bad budget JSON: {e}")))?;
        let guard = self
            .stores
            .lock()
            .map_err(|_| OfflineError::Database("lock poisoned".into()))?;
        let (conn, _) = guard
            .get(&app_key)
            .ok_or_else(|| OfflineError::Database(format!("store '{app_key}' not open")))?;
        self.shell_sql(SqlCaller::Renderer, &app_key, conn, || {
            store::exec_transaction_batch(conn, &statements, &budget)
        })
    }

    /// Validate and apply the bundled native schema under the store lock.
    /// Unknown, ahead, downgrade and foreign targets refuse. The migration
    /// and version marker commit together.
    pub fn migrate_store(&self, app_key: String, target_version: i64) -> Result<i64, OfflineError> {
        let guard = self
            .stores
            .lock()
            .map_err(|_| OfflineError::Database("lock poisoned".into()))?;
        let (conn, _) = guard
            .get(&app_key)
            .ok_or_else(|| OfflineError::Database(format!("store '{app_key}' not open")))?;
        migrations::apply_migrations(conn, &app_key, target_version)
    }

    fn wipe_store_files(&self, app_key: &str, path: &str) -> Result<(), OfflineError> {
        if let Err(err) = wipe_db_files(path) {
            self.pending_wipes
                .lock()
                .map_err(|_| OfflineError::Database("lock poisoned".into()))?
                .insert(app_key.into(), path.into());
            return Err(err);
        }
        Ok(())
    }

    // Called under the stores lock. A retry cannot assume that a file now
    // occupying a failed path still belongs to the closed store.
    fn check_pending_wipe(&self, app_key: &str) -> Result<(), OfflineError> {
        let mut pending = self
            .pending_wipes
            .lock()
            .map_err(|_| OfflineError::Database("lock poisoned".into()))?;
        if let Some(path) = pending.get(app_key) {
            for suffix in STORE_SUFFIXES {
                match std::fs::symlink_metadata(format!("{path}{suffix}")) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    _ => return Err(OfflineError::Database("store wipe incomplete".into())),
                }
            }
            pending.remove(app_key);
        }
        Ok(())
    }

    /// Close + delete this appKey's store file (+ -wal/-shm/-journal).
    ///
    /// Only the named appKey's file is touched; other stores are unaffected.
    /// An interrupted wipe still leaves only SQLCipher ciphertext on disk.
    /// Deletion failures are surfaced (OFFSTORE-WIPE-INCOMPLETE): a wipe that
    /// could not remove a file reports an error rather than success.
    pub fn wipe(&self, app_key: String) -> Result<(), OfflineError> {
        // Stop any loopback render server BEFORE taking the stores lock (a wiped
        // vault must not keep serving, drive.rs/ARCH-017). Ordering is load-bearing:
        // drive_serve_stop() joins the serve thread, and an in-flight request on
        // that thread calls read_chunk(), which itself takes self.stores.lock() —
        // taking that lock here first would deadlock waiting for a join that can
        // never finish (batch-1 correction #6).
        self.drive_serve_stop(app_key.clone()).ok();
        let mut guard = self
            .stores
            .lock()
            .map_err(|_| OfflineError::Database("lock poisoned".into()))?;
        self.check_pending_wipe(&app_key)?;
        if let Some((conn, path)) = guard.remove(&app_key) {
            if app_key == a01::MAIL_APP_KEY {
                self.a01_workspace.invalidate(None);
                self.invalidate_a02(None);
            }
            drop(conn); // close before deleting
            self.wipe_store_files(&app_key, &path)?;
        }
        Ok(())
    }
}

// ── Private helpers ───────────────────────────────────────────────────────────

const STORE_SUFFIXES: [&str; 4] = ["", "-wal", "-shm", "-journal"];

/// Delete the store file and its sidecars. The crash-window hot journal
/// ("-journal") is included with WAL's "-wal"/"-shm" (OFFSTORE-WIPE-INCOMPLETE:
/// it can exist between a failed open and the journal-mode switch). Missing
/// files are success (ENOENT); any other deletion failure is returned — never
/// swallowed — so `wipe()`/`open_store` cannot report success on a partial wipe.
fn wipe_db_files(path: &str) -> Result<(), OfflineError> {
    let mut first_err: Option<std::io::Error> = None;
    for suffix in STORE_SUFFIXES {
        if let Err(e) = std::fs::remove_file(format!("{path}{suffix}")) {
            if e.kind() != std::io::ErrorKind::NotFound && first_err.is_none() {
                first_err = Some(e);
            }
        }
    }
    match first_err {
        None => Ok(()),
        Some(e) => Err(OfflineError::Database(format!(
            "wipe: could not delete store file '{path}': {e}"
        ))),
    }
}

// ── Test-only helper (not exposed via bridge; production code never calls it) ──
impl OfflineCore {
    /// TEST-ONLY (doc-hidden): drop the one-shot schema-init marker for the
    /// named appKey's live connection. Mirrors
    /// `store::__reset_schema_init_gate_for_tests` at the OfflineCore layer so
    /// integration tests can drive the real application path
    /// (`open_store` → `exec_schema_init`) deterministically: a dropped prior
    /// connection's consumed gate could otherwise be inherited by a fresh
    /// connection via allocator address reuse (fail-closed flakiness). Its
    /// only effect is permitting the FIRST authorized init of THIS store's
    /// connection — it cannot widen the batch validator or any other gate.
    #[doc(hidden)]
    pub fn __reset_schema_init_gate_for_tests(&self, app_key: &str) {
        if let Ok(stores) = self.stores.lock() {
            if let Some((conn, _)) = stores.get(app_key) {
                store::__reset_schema_init_gate_for_tests(conn);
            }
        }
    }
}

/// Open a SQLCipher connection, apply the cipher, create the generic schema,
/// and write (or verify) `cryptoProfile` in `oc_meta`.
///
/// On a profile-label mismatch in oc_meta (same cipher, different stored name),
/// wipes the file and recreates. On a cipher-level failure (`apply_cipher` Err),
/// the error propagates immediately — no wipe.
fn open_cipher_init(
    db_path: &str,
    profile: &str,
    key: &[u8; 32],
    wipe: impl FnOnce() -> Result<(), OfflineError>,
) -> Result<Connection, OfflineError> {
    let conn = Connection::open(db_path)?;
    cipher::apply_cipher(&conn, profile, key)?;
    schema::apply_generic(&conn)?;

    // Check stored profile; wipe + recreate on label mismatch.
    let stored: Result<String, rusqlite::Error> = conn.query_row(
        "SELECT value FROM oc_meta WHERE key = 'cryptoProfile'",
        [],
        |r| r.get(0),
    );

    let conn = match stored {
        Ok(p) if p != profile => {
            // Stored profile label differs (e.g. "smx-v1" → "smx-v2" on same cipher):
            // wipe and recreate under the requested profile.
            // ponytail: this path is speculative for A1 (only "standard" works today);
            // it's the correct behaviour when SM4 profile names evolve.
            drop(conn);
            wipe()?;
            let fresh = Connection::open(db_path)?;
            cipher::apply_cipher(&fresh, profile, key)?;
            schema::apply_generic(&fresh)?;
            fresh.execute(
                "INSERT OR REPLACE INTO oc_meta(key,value) VALUES('cryptoProfile',?1)",
                [profile],
            )?;
            fresh
        }
        Err(rusqlite::Error::QueryReturnedNoRows) => {
            // New DB: write the profile for future mismatch detection.
            conn.execute(
                "INSERT OR REPLACE INTO oc_meta(key,value) VALUES('cryptoProfile',?1)",
                [profile],
            )?;
            conn
        }
        Ok(_) => conn, // profile matches; nothing to do
        Err(e) => return Err(e.into()),
    };

    conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")?;
    Ok(conn)
}
