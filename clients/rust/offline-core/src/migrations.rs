//! Bundled, native-only mail migrations. The Webmail schema describes the
//! retained v1 base, v2 work queues and v3 attachment cache. Only the native
//! copy can upgrade an encrypted store. A renderer never chooses the SQL.
//! ARCH-042 #777 additionally requires positive identification of the legacy
//! schema before dropping anything, in the same transaction as migration.

use crate::store::OfflineError;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// Current mail schema version produced by this bundled manifest.
pub const MAIL_SCHEMA_VERSION: i64 = 3;

const SCHEMA_VERSION_KEY: &str = "schema_version";

/// One declared migration step: schema version AFTER this step commits.
#[derive(Debug, PartialEq, Eq)]
pub struct MailMigrationStep {
    pub id: &'static str,
    pub target_version: i64,
    pub statements: &'static [&'static str],
}

pub const MAIL_MANIFEST_STEPS: &[MailMigrationStep] = &[
    MailMigrationStep {
        id: "mail-v1-base",
        target_version: 1,
        statements: &[
            "CREATE TABLE IF NOT EXISTS messages (
  id TEXT PRIMARY KEY,
  thread_id TEXT NOT NULL DEFAULT '',
  received_at INTEGER NOT NULL DEFAULT 0,
  flags TEXT NOT NULL DEFAULT '[]',
  has_attachment INTEGER NOT NULL DEFAULT 0,
  cache_state TEXT NOT NULL DEFAULT 'meta',
  synced_at INTEGER NOT NULL DEFAULT 0,
  from_ TEXT NOT NULL DEFAULT '',
  to_ TEXT NOT NULL DEFAULT '',
  cc TEXT NOT NULL DEFAULT '',
  bcc TEXT NOT NULL DEFAULT '',
  subject TEXT NOT NULL DEFAULT '',
  preview TEXT NOT NULL DEFAULT '',
  version INTEGER NOT NULL DEFAULT 0,
  dirty_fields TEXT NOT NULL DEFAULT '[]'
)",
            "CREATE INDEX IF NOT EXISTS idx_messages_received ON messages(received_at DESC)",
            "CREATE INDEX IF NOT EXISTS idx_messages_thread ON messages(thread_id)",
            "CREATE TABLE IF NOT EXISTS message_tags (
  message_id TEXT NOT NULL,
  tag_id TEXT NOT NULL,
  received_at INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (message_id, tag_id)
)",
            "CREATE INDEX IF NOT EXISTS idx_message_tags_tag ON message_tags(tag_id, received_at DESC)",
            "CREATE TABLE IF NOT EXISTS bodies (
  id TEXT PRIMARY KEY,
  html_body TEXT NOT NULL DEFAULT '',
  text_body TEXT NOT NULL DEFAULT '',
  inline_refs TEXT NOT NULL DEFAULT '[]'
)",
            "CREATE TABLE IF NOT EXISTS mailboxes (
  id TEXT PRIMARY KEY,
  role TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT '',
  counts TEXT NOT NULL DEFAULT '{}'
)",
            "CREATE TABLE IF NOT EXISTS sync_issues (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  action_type TEXT NOT NULL,
  payload TEXT NOT NULL DEFAULT '{}',
  error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL DEFAULT 0
)",
            "CREATE TABLE IF NOT EXISTS meta_mail (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL DEFAULT ''
)",
            "CREATE TABLE IF NOT EXISTS action_queue (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  type TEXT NOT NULL,
  payload TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'pending',
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL DEFAULT 0
)",
            "CREATE INDEX IF NOT EXISTS idx_action_queue_status ON action_queue(status, created_at)",
            "CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
  id UNINDEXED, subject, body, addrs, tokenize = 'unicode61'
)",
        ],
    },
    MailMigrationStep {
        id: "mail-v2-optional-work",
        target_version: 2,
        statements: &[
            "CREATE TABLE IF NOT EXISTS optional_jobs (
  job_id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
  work_class TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'queued',
  trigger_generation INTEGER NOT NULL DEFAULT 0,
  coalescing_key TEXT NOT NULL UNIQUE,
  attempts INTEGER NOT NULL DEFAULT 0,
  deadline_utc TEXT NOT NULL,
  queued_at_utc_ms INTEGER NOT NULL DEFAULT 0,
  retry_at_utc_ms INTEGER,
  step_kind TEXT NOT NULL DEFAULT 'delta',
  checkpoint_version INTEGER,
  checkpoint_cursor TEXT,
  lease_owner TEXT,
  lease_expires_at_ms INTEGER,
  result_state TEXT,
  result_json TEXT
)",
            "CREATE INDEX IF NOT EXISTS idx_optional_jobs_due ON optional_jobs(state, retry_at_utc_ms)",
            "CREATE INDEX IF NOT EXISTS idx_optional_jobs_account ON optional_jobs(account_id, state)",
            "CREATE TABLE IF NOT EXISTS attachment_transfers (
  job_id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
  blob_sha256 TEXT NOT NULL,
  etag TEXT NOT NULL,
  expected_size INTEGER NOT NULL,
  expected_sha256 TEXT NOT NULL,
  committed_bytes INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL DEFAULT 'queued',
  deadline_utc TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  checkpoint_version INTEGER NOT NULL DEFAULT 1
)",
            "CREATE INDEX IF NOT EXISTS idx_attachment_transfers_account ON attachment_transfers(account_id, state)",
        ],
    },
    MailMigrationStep {
        id: "mail-v3-attachments",
        target_version: 3,
        statements: &[
            "CREATE TABLE IF NOT EXISTS oc_attachments (
  sha256 TEXT PRIMARY KEY, size INTEGER NOT NULL, created_at INTEGER NOT NULL
)",
            "CREATE TABLE IF NOT EXISTS oc_attachment_chunks (
  sha256 TEXT NOT NULL, offset INTEGER NOT NULL, bytes BLOB NOT NULL,
  PRIMARY KEY(sha256,offset)
)",
            "CREATE TABLE IF NOT EXISTS oc_attachment_writes (
  sha256 TEXT PRIMARY KEY, size INTEGER NOT NULL,
  next_offset INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL
)",
            "CREATE TABLE IF NOT EXISTS oc_attachment_parts (
  sha256 TEXT NOT NULL, offset INTEGER NOT NULL, bytes BLOB NOT NULL,
  PRIMARY KEY(sha256,offset)
)",
        ],
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectedSchema {
    pub version: i64,
}

type Catalog = BTreeMap<String, String>;

fn catalog(conn: &Connection) -> Result<Catalog, OfflineError> {
    let mut stmt = conn.prepare(
        "SELECT name,sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT GLOB 'sqlite_*'",
    )?;
    let entries = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    let mut catalog = Catalog::new();
    for entry in entries {
        let (name, sql) = entry?;
        if catalog.insert(name, sql).is_some() {
            return Err(unexpected());
        }
    }
    Ok(catalog)
}

fn unexpected() -> OfflineError {
    OfflineError::Database("migration refused: unknown or incomplete mail schema".into())
}

// SQLite stores a canonical spelling of each CREATE statement, including FTS
// shadow tables. Build the expected shapes from the same bundled statements
// with the same SQLite engine. No SQL from the on-disk catalog is executed.
fn match_group(
    disk: &mut Catalog,
    expected: &Catalog,
    partial: bool,
) -> Result<usize, OfflineError> {
    let mut found = 0;
    for (name, ddl) in expected {
        if let Some(sql) = disk.remove(name) {
            if &sql != ddl {
                return Err(unexpected());
            }
            found += 1;
        }
    }
    if !partial && found != 0 && found != expected.len() {
        return Err(unexpected());
    }
    Ok(found)
}

// Exact predecessor catalog fingerprints, in object-name order with LF
// separators (tests/fixtures/legacy_{capture,blobs}.sql). No active schema
// carries these declarations. A missing or extended table is not disposable.
fn legacy_group(disk: &mut Catalog, names: &[&str], digest: &str) -> Result<bool, OfflineError> {
    if !names.iter().any(|k| disk.contains_key(*k)) {
        return Ok(false);
    }
    let mut hash = Sha256::new();
    for name in names {
        hash.update(disk.remove(*name).ok_or_else(unexpected)?.as_bytes());
        hash.update(b"\n");
    }
    if hex::encode(hash.finalize()) != digest {
        return Err(unexpected());
    }
    Ok(true)
}

fn expected_group(step: &MailMigrationStep) -> Result<Catalog, OfflineError> {
    let db = Connection::open_in_memory()?;
    for sql in step.statements {
        db.execute_batch(sql)?;
    }
    catalog(&db)
}

struct BundledCatalogs {
    generic: Catalog,
    base: Catalog,
    queues: Catalog,
    attachments: Catalog,
    a01: Catalog,
    a02: Catalog,
    exchange: Catalog,
}

// Every sync page can request a version acknowledgement. Build these fixed
// catalogs only once per SQLite engine, but always inspect the on-disk shape.
// A failed initialization leaves the cell unset for a later retry.
fn bundled_catalogs() -> Result<&'static BundledCatalogs, OfflineError> {
    static CATALOGS: OnceLock<BundledCatalogs> = OnceLock::new();
    if let Some(catalogs) = CATALOGS.get() {
        return Ok(catalogs);
    }
    let generic = Connection::open_in_memory()?;
    crate::schema::apply_generic(&generic)?;
    let a01 = Connection::open_in_memory()?;
    crate::a01::apply_schema(&a01)?;
    let a02 = Connection::open_in_memory()?;
    crate::a02::apply_schema(&a02)?;
    let exchange = Connection::open_in_memory()?;
    crate::exchange_sync_watermark::apply_schema(&exchange)?;
    let catalogs = BundledCatalogs {
        generic: catalog(&generic)?,
        base: expected_group(&MAIL_MANIFEST_STEPS[0])?,
        queues: expected_group(&MAIL_MANIFEST_STEPS[1])?,
        attachments: expected_group(&MAIL_MANIFEST_STEPS[2])?,
        a01: catalog(&a01)?,
        a02: catalog(&a02)?,
        exchange: catalog(&exchange)?,
    };
    Ok(CATALOGS.get_or_init(|| catalogs))
}

pub fn detect_schema_version(conn: &Connection) -> Result<DetectedSchema, OfflineError> {
    if conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? != 0 {
        return Err(unexpected());
    }
    let mut disk = catalog(conn)?;
    let bundled = bundled_catalogs()?;
    match_group(&mut disk, &bundled.generic, false)?;
    if disk.is_empty() {
        return Ok(DetectedSchema { version: 0 });
    }
    if match_group(&mut disk, &bundled.base, false)? == 0 {
        return Err(unexpected());
    }
    let optional_count = match_group(&mut disk, &bundled.queues, true)?;
    let current = match_group(&mut disk, &bundled.attachments, false)? > 0;
    let capture = legacy_group(
        &mut disk,
        &[
            "idx_recovery_artifacts_message",
            "idx_recovery_artifacts_received",
            "recovery_artifact_items",
            "recovery_artifacts",
            "recovery_uploads",
        ],
        "383433e6037997573c56b58c47b43dd1614e0f849d0ee7aeaba20b9a44cdb549",
    )?;
    let blobs = legacy_group(
        &mut disk,
        &[
            "oc_blob_read_handles",
            "oc_blob_write_chunks",
            "oc_blob_write_handles",
            "oc_recovery_blob_chunks",
            "oc_recovery_blobs",
        ],
        "58812430798da16514f4f49f1db5f8f316e140b9a570d308877d39dc02346183",
    )?;
    // A01 (#972) and A02 (#973) additive owner-scoped tables. Pre-A01 and
    // pre-A02 v3 stores are upgraded in-place by `apply_schema` inside the same
    // native transaction; partial/unknown shapes and (a01=false, a02=true) are refused.
    let a01_present = match_group(&mut disk, &bundled.a01, false)? > 0;
    let a02_present = match_group(&mut disk, &bundled.a02, false)? > 0;
    if match_group(&mut disk, &bundled.exchange, false)? > 0 && !a02_present {
        return Err(unexpected());
    }
    if !disk.is_empty() || current == capture || (current && blobs) {
        return Err(unexpected());
    }
    // SQLite permits a BLOB alongside a TEXT primary key with identical bytes.
    // Neither a hidden marker nor two competing markers are safe to replay.
    let blob_marker: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM meta_mail WHERE key=CAST(?1 AS BLOB))",
        [SCHEMA_VERSION_KEY],
        |r| r.get(0),
    )?;
    if blob_marker {
        return Err(unexpected());
    }
    let marker: Option<String> = conn
        .query_row(
            "SELECT value FROM meta_mail WHERE key=?1",
            [SCHEMA_VERSION_KEY],
            |r| r.get(0),
        )
        .optional()?;
    // Unversioned one-shot stores may have completed just part of v2. Only a
    // subset of the exact bundled v2 statements can be safely replayed.
    let full_v2 = optional_count == bundled.queues.len();
    let version = match (
        current,
        full_v2,
        a01_present,
        a02_present,
        marker.as_deref(),
    ) {
        (true, true, false, false, Some("3")) => 3,
        (true, true, true, false, Some("3")) => 3,
        (true, true, true, true, Some("3")) => 3,
        (false, true, false, false, Some("2") | None) => 2,
        (false, false, false, false, Some("1") | None) => 1,
        _ => return Err(unexpected()),
    };
    Ok(DetectedSchema { version })
}

/// Admission refusal causes (mirror of the TS `MigrationRefusalReason`; the
/// digest-mismatch cause cannot occur here — the manifest is a bundled
/// constant, not a caller-supplied value).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationRefusal {
    UnknownVersion,
    AheadVersion,
    Downgrade,
    ForeignApp,
}

impl std::fmt::Display for MigrationRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let reason = match self {
            MigrationRefusal::UnknownVersion => "unknown-version",
            MigrationRefusal::AheadVersion => "ahead-version",
            MigrationRefusal::Downgrade => "downgrade",
            MigrationRefusal::ForeignApp => "foreign-app",
        };
        f.write_str(reason)
    }
}

/// The admitted migration plan: ordered steps with the version the store ends at.
#[derive(Debug, PartialEq, Eq)]
pub struct MigrationPlan {
    pub steps: Vec<&'static MailMigrationStep>,
    pub resulting_version: i64,
}

/// Pure admission planner over the BUNDLED manifest only. Refuses unknown,
/// ahead and downgrade targets, and any app whose namespace the manifest does
/// not cover, before any statement is produced.
pub fn plan_migration(
    app_key: &str,
    detected: &DetectedSchema,
    target_version: i64,
) -> Result<MigrationPlan, MigrationRefusal> {
    // The bundled manifest covers exactly the 'mail' namespace; other apps'
    // schemas stay owned by their own lanes (fail closed).
    if app_key != "mail" {
        return Err(MigrationRefusal::ForeignApp);
    }
    // Refusal order mirrors TS planMigration: ahead beats unknown, and a
    // target below the manifest floor is not a version at all.
    if target_version > MAIL_SCHEMA_VERSION {
        return Err(MigrationRefusal::AheadVersion);
    }
    if target_version < 1 {
        return Err(MigrationRefusal::UnknownVersion);
    }
    if target_version < MAIL_SCHEMA_VERSION || target_version < detected.version {
        return Err(MigrationRefusal::Downgrade);
    }
    let steps = MAIL_MANIFEST_STEPS
        .iter()
        .filter(|s| s.target_version > detected.version && s.target_version <= target_version)
        .collect::<Vec<_>>();
    let resulting_version = steps
        .last()
        .map(|s| s.target_version)
        .unwrap_or(detected.version.max(target_version));
    Ok(MigrationPlan {
        steps,
        resulting_version,
    })
}

fn preservation_required() -> OfflineError {
    OfflineError::Integrity(
        "legacy cache requires protected preservation and review before retry".into(),
    )
}

/// The old vault stored both attachments and MIME. A ref count of zero
/// proves neither purpose nor disposability. A positive attachment binding
/// and every byte of the verified payload must survive the transaction.
fn migrate_cached_attachments(tx: &Transaction<'_>) -> Result<(), OfflineError> {
    let unresolved: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM oc_blob_write_chunks)
             OR EXISTS(SELECT 1 FROM oc_blob_write_handles WHERE next_offset<>0)
             OR EXISTS(SELECT 1 FROM oc_recovery_blob_chunks c
                       WHERE NOT EXISTS (SELECT 1 FROM oc_recovery_blobs b WHERE b.sha256=c.sha256))
             OR EXISTS(SELECT 1 FROM oc_recovery_blobs b WHERE
                 NOT EXISTS(SELECT 1 FROM attachment_transfers t
                    WHERE typeof(t.account_id)='text' AND t.account_id<>''
                      AND t.blob_sha256=b.sha256
                      AND t.expected_sha256=b.sha256 AND t.expected_size=b.size
                      AND t.state='complete' AND t.committed_bytes=b.size)
                 AND NOT EXISTS(SELECT 1 FROM recovery_artifact_items i
                    JOIN recovery_artifacts a USING(artifact_identity)
                    WHERE typeof(a.account_id)='text' AND a.account_id<>''
                      AND i.role IN ('attachment','inline')
                      AND typeof(i.item_id)='text' AND i.item_id NOT IN ('','raw')
                      AND i.sha256=b.sha256 AND i.size=b.size))",
        [],
        |r| r.get(0),
    )?;
    if unresolved {
        return Err(preservation_required());
    }
    {
        let mut inventory = tx.prepare("SELECT sha256,size FROM oc_recovery_blobs")?;
        let mut chunks = tx.prepare(
            "SELECT offset,bytes FROM oc_recovery_blob_chunks WHERE sha256=?1 ORDER BY offset",
        )?;
        let mut rows = inventory.query([])?;
        while let Some(row) = rows.next()? {
            let sha: String = row.get(0).map_err(|_| preservation_required())?;
            let size: i64 = row.get(1).map_err(|_| preservation_required())?;
            crate::blob::verify_chunks(chunks.query([&sha])?, &sha, size as u64)
                .map_err(|_| preservation_required())?;
        }
    }
    tx.execute_batch(
        "INSERT INTO oc_attachments SELECT sha256,size,created_at FROM oc_recovery_blobs;
         INSERT INTO oc_attachment_chunks SELECT sha256,offset,bytes FROM oc_recovery_blob_chunks;
         DROP TABLE oc_blob_read_handles;
         DROP TABLE oc_blob_write_chunks;
         DROP TABLE oc_blob_write_handles;
         DROP TABLE oc_recovery_blob_chunks;
         DROP TABLE oc_recovery_blobs;",
    )?;
    Ok(())
}

/// The entire cutover, including validation and the version marker, commits once.
/// Transaction::drop rolls back on every error, including a failed COMMIT.
pub fn apply_migrations(
    conn: &Connection,
    app_key: &str,
    target_version: i64,
) -> Result<i64, OfflineError> {
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let version = migrate(&tx, app_key, target_version)?;
    tx.commit()?;
    Ok(version)
}

/// Check the existing profile before touching generic metadata. Never invoke
/// profile-flip recreation on a store awaiting review. Publish no connection
/// to the shell until the full transaction succeeds.
pub(crate) fn open_registered(conn: &Connection, profile: &str) -> Result<(), OfflineError> {
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let fresh = catalog(&tx)?.is_empty();
    if !fresh {
        let stored: String = tx.query_row(
            "SELECT value FROM oc_meta WHERE key='cryptoProfile'",
            [],
            |r| r.get(0),
        )?;
        if stored != profile {
            return Err(OfflineError::Integrity("mail profile mismatch".into()));
        }
    }
    migrate(&tx, "mail", MAIL_SCHEMA_VERSION)?;
    // Other connections may be live. Probe operation locks while this
    // immediate transaction excludes new claims and concurrent recovery.
    crate::a02::recover_interrupted_submissions(&tx)?;
    if fresh {
        crate::schema::apply_generic(&tx)?;
        tx.execute(
            "INSERT INTO oc_meta(key,value) VALUES('cryptoProfile',?1)",
            [profile],
        )?;
    }
    tx.commit()?;
    Ok(())
}

fn migrate(tx: &Transaction<'_>, app_key: &str, target_version: i64) -> Result<i64, OfflineError> {
    let detected = detect_schema_version(tx)?;
    let plan = plan_migration(app_key, &detected, target_version)
        .map_err(|r| OfflineError::Database(format!("migration refused: {r}")))?;
    for step in &plan.steps {
        for statement in step.statements {
            tx.execute_batch(statement)?;
        }
    }
    if matches!(detected.version, 1 | 2) {
        if catalog(tx)?.contains_key("oc_recovery_blobs") {
            migrate_cached_attachments(tx)?;
        }
        tx.execute_batch(
            "DELETE FROM meta_mail WHERE key='recovery.optedIn.v1' OR key GLOB 'recovery.raw.etag:?*';
             DELETE FROM optional_jobs WHERE job_id='recovery-capture:' || account_id;
             DROP TABLE recovery_uploads;
             DROP TABLE recovery_artifact_items;
             DROP TABLE recovery_artifacts;",
        )?;
    }
    if app_key == "mail" && plan.resulting_version >= 3 {
        crate::a01::apply_schema(tx)?;
        crate::a02::apply_schema(tx)?;
        crate::exchange_sync_watermark::apply_schema(tx)?;
    }
    if !plan.steps.is_empty() {
        tx.execute(
            "INSERT INTO meta_mail (key,value) VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            [SCHEMA_VERSION_KEY, &plan.resulting_version.to_string()],
        )?;
    }
    Ok(plan.resulting_version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_manifest_is_finite_ordered_and_content_minimal() {
        let versions: Vec<i64> = MAIL_MANIFEST_STEPS
            .iter()
            .map(|s| s.target_version)
            .collect();
        assert_eq!(versions, vec![1, 2, 3]);
        assert_eq!(MAIL_MANIFEST_STEPS[0].id, "mail-v1-base");
        assert_eq!(MAIL_MANIFEST_STEPS[1].id, "mail-v2-optional-work");
        // The optional-work tables stay content-minimal (no bearer/subject/URL
        // columns) — the same leak guard the TS manifest test enforces.
        let v2: String = MAIL_MANIFEST_STEPS[1]
            .statements
            .join("\n")
            .to_ascii_lowercase();
        for forbidden in [
            "bearer", "token", "subject", "sender", "filename", "body", "url",
        ] {
            assert!(!v2.contains(forbidden), "column leak: {forbidden}");
        }
    }

    #[test]
    fn planner_refuses_unknown_ahead_downgrade_and_foreign_apps() {
        let fresh = DetectedSchema { version: 0 };
        assert_eq!(
            plan_migration("drive", &fresh, 3),
            Err(MigrationRefusal::ForeignApp)
        );
        assert_eq!(
            plan_migration("mail", &fresh, 0),
            Err(MigrationRefusal::UnknownVersion)
        );
        assert_eq!(
            plan_migration("mail", &fresh, 4),
            Err(MigrationRefusal::AheadVersion)
        );
        let current = DetectedSchema { version: 3 };
        assert_eq!(
            plan_migration("mail", &current, 1),
            Err(MigrationRefusal::Downgrade)
        );
    }

    #[test]
    fn planner_plans_fresh_v1_and_current_stores() {
        let fresh = DetectedSchema { version: 0 };
        let plan = plan_migration("mail", &fresh, 3).expect("fresh plan");
        assert_eq!(
            plan.steps
                .iter()
                .map(|s| s.target_version)
                .collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert_eq!(plan.resulting_version, 3);

        let v1 = DetectedSchema { version: 1 };
        let plan = plan_migration("mail", &v1, 3).expect("v1 plan");
        assert_eq!(
            plan.steps
                .iter()
                .map(|s| s.target_version)
                .collect::<Vec<_>>(),
            vec![2, 3]
        );

        let current = DetectedSchema { version: 3 };
        let plan = plan_migration("mail", &current, 3).expect("current plan");
        assert!(plan.steps.is_empty());
        assert_eq!(plan.resulting_version, 3);
    }

    #[test]
    fn apply_migrations_creates_the_full_schema_and_version_row_atomically() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let c = Connection::open(dir.path().join("m.db")).expect("open");
        let v = apply_migrations(&c, "mail", 3).expect("apply to 3");
        assert_eq!(v, 3);
        for table in [
            "messages",
            "message_tags",
            "bodies",
            "mailboxes",
            "sync_issues",
            "meta_mail",
            "action_queue",
            "oc_attachments",
            "oc_attachment_chunks",
            "oc_attachment_writes",
            "oc_attachment_parts",
            "optional_jobs",
            "attachment_transfers",
        ] {
            let n: i64 = c
                .query_row(
                    "SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?1",
                    [table],
                    |r| r.get(0),
                )
                .expect("count");
            assert_eq!(n, 1, "table {table} exists");
        }
        // Version row + FTS virtual table present.
        let row: String = c
            .query_row(
                "SELECT value FROM meta_mail WHERE key = 'schema_version'",
                [],
                |r| r.get(0),
            )
            .expect("version row");
        assert_eq!(row, "3");
        let fts: i64 = c
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='messages_fts'",
                [],
                |r| r.get(0),
            )
            .expect("fts");
        assert_eq!(fts, 1);
        // Re-applying on a current store is a clean no-op at the same version.
        let again = apply_migrations(&c, "mail", 3).expect("idempotent reopen");
        assert_eq!(again, 3);
    }

    #[test]
    fn ambiguous_version_refuses_upgrade_without_touching_claimed_work() {
        let c = Connection::open_in_memory().unwrap();
        for statement in MAIL_MANIFEST_STEPS[0].statements {
            c.execute_batch(statement).unwrap();
        }
        c.execute_batch(include_str!("../tests/fixtures/legacy_capture.sql"))
            .unwrap();
        c.execute_batch(
            "INSERT INTO action_queue(type,payload,status,attempts,last_error,created_at)
             VALUES('draft','unsent','awaiting_receipt',2,'transport',100);
             INSERT INTO meta_mail VALUES(CAST('schema_version' AS BLOB),'4');",
        )
        .unwrap();

        for text_marker in [false, true] {
            if text_marker {
                c.execute("INSERT INTO meta_mail VALUES('schema_version','1')", [])
                    .unwrap();
            }
            let before = catalog(&c).unwrap();
            let changes = c.total_changes();
            let err = apply_migrations(&c, "mail", 3).unwrap_err();
            assert!(err
                .to_string()
                .contains("unknown or incomplete mail schema"));
            assert!(c.is_autocommit());
            assert_eq!(catalog(&c).unwrap(), before);
            assert_eq!(c.total_changes(), changes);
        }
    }

    #[test]
    fn interrupted_step_rolls_back_and_retries() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let c = Connection::open(dir.path().join("m.db")).expect("open");
        for statement in MAIL_MANIFEST_STEPS[0].statements {
            c.execute_batch(statement).unwrap();
        }
        c.execute_batch(include_str!("../tests/fixtures/legacy_capture.sql"))
            .unwrap();
        let detected = detect_schema_version(&c).expect("detect");
        assert_eq!(detected.version, 1, "v1-only store is detected at v1");
        // Simulate an interrupted v2: optional_jobs exists, attachment_transfers
        // does not. Detection must report v1 (replayable), never a phantom v2.
        c.execute_batch(MAIL_MANIFEST_STEPS[1].statements[0])
            .expect("partial v2");
        let detected = detect_schema_version(&c).expect("detect");
        assert_eq!(detected.version, 1, "partial v2 must stay recoverable");
        let v = apply_migrations(&c, "mail", 3).expect("recovery apply");
        assert_eq!(v, 3);
        let detected = detect_schema_version(&c).expect("detect");
        assert_eq!(detected.version, 3);
    }

    #[test]
    fn downgrade_and_ahead_targets_are_refused_without_effects() {
        let dir = tempfile::tempdir().expect("tmpdir");
        let c = Connection::open(dir.path().join("m.db")).expect("open");
        apply_migrations(&c, "mail", 3).expect("apply");
        let err = apply_migrations(&c, "mail", 1).expect_err("downgrade refused");
        assert!(err.to_string().contains("downgrade"), "{err}");
        let err = apply_migrations(&c, "mail", 9).expect_err("ahead refused");
        assert!(err.to_string().contains("ahead-version"), "{err}");
        let err = apply_migrations(&c, "drive", 2).expect_err("foreign app refused");
        assert!(err.to_string().contains("foreign-app"), "{err}");
        // The store is untouched and still current.
        let detected = detect_schema_version(&c).expect("detect");
        assert_eq!(detected.version, 3);
    }
}
