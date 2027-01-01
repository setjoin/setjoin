use guard_core::GuardCore;
use offline_core::OfflineCore;
use std::sync::Arc;

fn vault(dir: &tempfile::TempDir, pass: &str) -> Arc<GuardCore> {
    use sha2::{Digest, Sha256};
    let vault = dir.path().join("guard.db").to_string_lossy().to_string();
    let key: [u8; 32] = Sha256::digest(pass.as_bytes()).into();
    GuardCore::new_with_key(vault, key).expect("vault open")
}

fn core(dir: &tempfile::TempDir, pass: &str) -> Arc<OfflineCore> {
    OfflineCore::new(vault(dir, pass))
}

// The miniature fixture DDL, split into its statements. Under the r2 contract
// (med-offcore-sqlguard-001) ordinary `exec` runs SINGLE allowlisted
// statements only, so a caller that is not the authorized schema-init path
// applies DDL statement-by-statement — exactly what these tests mirror. The
// REAL application schema is covered further down (real-schema compatibility).
const MAIL_SCHEMA_STATEMENTS: [&str; 2] = [
    "CREATE TABLE IF NOT EXISTS messages (id TEXT PRIMARY KEY, received_at INTEGER, subject TEXT)",
    "CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(id UNINDEXED, subject, body, addrs)",
];

/// Apply the fixture DDL through ordinary exec, one statement at a time —
/// the ordinary-caller contract (single allowlisted statements only).
fn apply_mail_schema_statements(c: &OfflineCore) {
    for stmt in MAIL_SCHEMA_STATEMENTS {
        c.exec("mail".into(), stmt.to_string(), "[]".into())
            .unwrap_or_else(|e| panic!("single-statement DDL must exec ({e}): {stmt}"));
    }
}

// mc_messages schema used by the SM4 profile tests.
// The TS layer would apply this; replicated here for the feature-gated tests.
#[cfg(feature = "sm4-page-cipher")]
const MC_MAIL_SCHEMA: &str =
    "CREATE TABLE IF NOT EXISTS mc_messages (id TEXT PRIMARY KEY, mailbox_id INTEGER, json TEXT NOT NULL DEFAULT '{}');";

#[test]
fn test_store_crud_and_fts() {
    let dir = tempfile::tempdir().unwrap();
    let c = core(&dir, "correct horse");
    let path = dir.path().join("mail.db").to_string_lossy().to_string();
    c.open_store("mail".into(), path, "standard".into())
        .expect("open mail store");
    assert!(c.is_open("mail".into()));
    apply_mail_schema_statements(&c);

    c.exec(
        "mail".into(),
        "INSERT INTO messages (id, received_at, subject) VALUES (?1, ?2, ?3)".into(),
        r#"["m1", 100, "Quarterly Report"]"#.into(),
    )
    .unwrap();
    c.exec(
        "mail".into(),
        "INSERT INTO messages_fts (id, subject, body, addrs) VALUES (?1, ?2, ?3, ?4)".into(),
        r#"["m1", "Quarterly Report", "revenue grew", "alice@corp"]"#.into(),
    )
    .unwrap();

    let rows = c
        .query(
            "mail".into(),
            "SELECT id, subject FROM messages WHERE id = ?1".into(),
            r#"["m1"]"#.into(),
        )
        .unwrap();
    assert!(rows.contains("Quarterly Report"));

    // FTS5 body search
    let hits = c
        .query(
            "mail".into(),
            "SELECT id FROM messages_fts WHERE messages_fts MATCH ?1".into(),
            r#"["revenue"]"#.into(),
        )
        .unwrap();
    assert!(
        hits.contains("m1"),
        "FTS body search should match 'revenue'"
    );
}

#[test]
fn failed_profile_reopen_preserves_the_live_outbound_queue() {
    use offline_core::OfflineError;

    let dir = tempfile::tempdir().unwrap();
    let c = core(&dir, "reopen");
    let path = dir.path().join("drive.db").to_string_lossy().into_owned();
    let open = |profile: &str| c.open_store("drive".into(), path.clone(), profile.into());
    open("standard").unwrap();
    c.exec(
        "drive".into(),
        "INSERT INTO oc_outbound(payload) VALUES ('pending')".into(),
        "[]".into(),
    )
    .unwrap();

    assert!(matches!(open("unknown"), Err(OfflineError::Crypto(_))));
    assert!(c.is_open("drive".into()));
    open("standard").unwrap();
    c.exec(
        "drive".into(),
        "UPDATE oc_meta SET value = 'unknown' WHERE key = 'cryptoProfile'".into(),
        "[]".into(),
    )
    .unwrap();
    assert!(matches!(open("unknown"), Err(OfflineError::Crypto(_))));
    c.exec(
        "drive".into(),
        "DELETE FROM oc_meta WHERE key = 'cryptoProfile'".into(),
        "[]".into(),
    )
    .unwrap();
    assert!(matches!(open("standard"), Err(OfflineError::Database(_))));
    let rows = c
        .query(
            "drive".into(),
            "SELECT payload FROM oc_outbound".into(),
            "[]".into(),
        )
        .unwrap();
    assert_eq!(rows, r#"[{"payload":"pending"}]"#);
}

#[test]
fn test_store_opens_only_with_correct_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mail.db").to_string_lossy().to_string();
    {
        let c = core(&dir, "right-pass");
        c.open_store("mail".into(), path.clone(), "standard".into())
            .unwrap();
        apply_mail_schema_statements(&c);
        c.exec(
            "mail".into(),
            "INSERT INTO messages (id, subject) VALUES ('s', 'SECRET')".into(),
            "[]".into(),
        )
        .unwrap();
    }
    // A wrong vault passphrase derives a different per-store key -> open fails.
    std::fs::remove_file(dir.path().join("guard.db")).ok();
    let c2 = core(&dir, "WRONG-pass");
    let res = c2.open_store("mail".into(), path.clone(), "standard".into());
    assert!(res.is_err(), "wrong key must NOT open the SQLCipher store");

    // The file on disk is ciphertext — the plaintext 'SECRET' is absent.
    let raw = std::fs::read(&path).unwrap();
    assert!(
        !raw.windows(6).any(|w| w == b"SECRET"),
        "subject must be encrypted at rest"
    );
}

#[test]
fn test_exec_batch_rejects_pragma() {
    // Security regression: multi-statement execute_batch must not run PRAGMA
    // (e.g. PRAGMA rekey) even when the leading keyword passes check_stmt_allowed
    // at the bridge layer. exec() must reject the entire batch if PRAGMA appears
    // anywhere in the SQL string (case-insensitive).
    let dir = tempfile::tempdir().unwrap();
    let c = core(&dir, "p");
    let path = dir.path().join("mail.db").to_string_lossy().to_string();
    c.open_store("mail".into(), path, "standard".into())
        .unwrap();
    apply_mail_schema_statements(&c);

    // Attempt the bypass: leading keyword passes the bridge allowlist, trailing
    // PRAGMA rekey would re-encrypt under attacker-controlled key if allowed.
    // med-offcore-sqlguard-001 r2: ordinary exec refuses multi-statement
    // input outright — the payload never reaches the batch validator, so the
    // PRAGMA inside it can never execute. (Per-statement PRAGMA/ATTACH/DETACH/
    // VACUUM rejection inside a validated batch is pinned at the validator
    // level by store.rs's sql_guard_tests.)
    let attack_sql = "CREATE TABLE pwn(x); PRAGMA rekey=\"attacker\";".to_string();
    let result = c.exec("mail".into(), attack_sql, "[]".into());
    assert!(
        result.is_err(),
        "multi-statement exec with PRAGMA must be rejected"
    );
    let msg = format!("{:?}", result.unwrap_err());
    assert!(
        msg.contains("multi-statement"),
        "rejection must name the r2 single-statement contract: {msg}"
    );
    // Nothing from the refused payload ran.
    let rows = c
        .query(
            "mail".into(),
            "SELECT count(*) AS n FROM sqlite_master WHERE name = 'pwn'".into(),
            "[]".into(),
        )
        .unwrap();
    assert!(
        rows.contains("\"n\":0"),
        "refused batch must not run: {rows}"
    );
}

#[test]
fn test_exec_batch_rejects_attach() {
    // Security regression: a compromised renderer sending DDL + ATTACH in one
    // batch would bypass the bridge allowlist (which only inspects the first
    // statement keyword). med-offcore-sqlguard-001 r2: exec refuses the whole
    // multi-statement payload unconditionally, preventing plaintext-DB writes
    // to arbitrary on-disk paths.
    let dir = tempfile::tempdir().unwrap();
    let c = core(&dir, "p");
    let path = dir.path().join("mail.db").to_string_lossy().to_string();
    c.open_store("mail".into(), path, "standard".into())
        .unwrap();
    apply_mail_schema_statements(&c);

    // ATTACH variant.
    let attach_sql = "CREATE TABLE t(x); ATTACH DATABASE '/tmp/evil.db' AS e;".to_string();
    let result = c.exec("mail".into(), attach_sql, "[]".into());
    assert!(
        result.is_err(),
        "multi-statement exec with ATTACH must be rejected"
    );
    let msg = format!("{:?}", result.unwrap_err());
    assert!(
        msg.contains("multi-statement"),
        "rejection must name the r2 single-statement contract: {msg}"
    );

    // DETACH variant.
    let detach_sql = "CREATE TABLE t2(x); DETACH DATABASE e;".to_string();
    let result = c.exec("mail".into(), detach_sql, "[]".into());
    assert!(
        result.is_err(),
        "multi-statement exec with DETACH must be rejected"
    );
    // Neither refused payload produced its table.
    let rows = c
        .query(
            "mail".into(),
            "SELECT count(*) AS n FROM sqlite_master WHERE name IN ('t', 't2')".into(),
            "[]".into(),
        )
        .unwrap();
    assert!(
        rows.contains("\"n\":0"),
        "refused batches must not run: {rows}"
    );
}

#[test]
fn test_exec_batch_rejects_vacuum_into() {
    // Security regression (med-offcore-sqlguard-001): the batch path used to
    // name-blocklist only PRAGMA/ATTACH/DETACH, so
    // "CREATE TABLE pwn(x); VACUUM INTO '<path>';" passed validation and
    // execute_batch — copying the entire store-keyed database to any
    // process-writable path, in a file that also survived wipe(). r2: ordinary
    // exec refuses the multi-statement payload outright (single-statement
    // contract); the per-statement validator that rejects VACUUM INTO in ANY
    // position remains pinned behind the authorized one-shot init path
    // (store.rs sql_guard_tests + the real-schema tests below).
    let dir = tempfile::tempdir().unwrap();
    let c = core(&dir, "p");
    let path = dir.path().join("mail.db").to_string_lossy().to_string();
    c.open_store("mail".into(), path, "standard".into())
        .unwrap();
    apply_mail_schema_statements(&c);

    let exfil = dir.path().join("exfil.db").to_string_lossy().to_string();
    let attack_sql = format!("CREATE TABLE pwn(x); VACUUM INTO '{exfil}';");
    let result = c.exec("mail".into(), attack_sql, "[]".into());
    assert!(result.is_err(), "VACUUM INTO batch must be rejected");
    let msg = format!("{:?}", result.unwrap_err());
    assert!(
        msg.contains("multi-statement"),
        "rejection must name the r2 single-statement contract: {msg}"
    );
    // The rejected batch ran NOTHING: no partial DDL, no store copy on disk.
    let rows = c
        .query(
            "mail".into(),
            "SELECT count(*) AS n FROM sqlite_master WHERE name = 'pwn'".into(),
            "[]".into(),
        )
        .unwrap();
    assert!(
        rows.contains("\"n\":0"),
        "rejected batch must not apply any statement: {rows}"
    );
    assert!(
        !std::path::Path::new(&exfil).exists(),
        "VACUUM INTO must not produce a copy of the store"
    );

    // A lone VACUUM INTO is equally blocked (first-keyword gate).
    assert!(
        c.exec("mail".into(), format!("VACUUM INTO '{exfil}'"), "[]".into())
            .is_err(),
        "lone VACUUM INTO must be rejected"
    );
}

#[test]
fn failed_wipe_stays_incomplete_until_store_and_sidecars_are_absent() {
    let dir = tempfile::tempdir().unwrap();
    let c = core(&dir, "wipe-retry");
    let path = dir.path().join("mail.db");
    let journal = dir.path().join("mail.db-journal");
    let open = |profile: &str| {
        c.open_store(
            "mail".into(),
            path.to_string_lossy().into_owned(),
            profile.into(),
        )
    };
    open("standard").unwrap();
    for profile_flip in [false, true] {
        if profile_flip {
            c.exec("mail".into(), "BEGIN IMMEDIATE".into(), "[]".into())
                .expect("start the profile read before blocking journal access");
        }
        std::fs::create_dir(&journal).unwrap();
        if profile_flip {
            assert!(open("").is_err());
        } else {
            assert!(c.wipe("mail".into()).is_err());
        }
        assert!(!c.is_open("mail".into()));
        assert!(c.wipe("mail".into()).is_err());
        assert!(open("standard").is_err());
        assert!(!path.exists());
        std::fs::remove_dir(&journal).unwrap();
        std::fs::write(&path, b"replacement").unwrap();
        assert!(c.wipe("mail".into()).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"replacement");
        std::fs::remove_file(&path).unwrap();
        c.wipe("mail".into()).unwrap();
        open("standard").unwrap();
    }
}

#[test]
fn test_wipe_removes_only_that_appkeys_file() {
    let dir = tempfile::tempdir().unwrap();
    let c = core(&dir, "p");
    let path = dir.path().join("mail.db").to_string_lossy().to_string();
    c.open_store("mail".into(), path.clone(), "standard".into())
        .unwrap();
    apply_mail_schema_statements(&c);
    c.exec(
        "mail".into(),
        "INSERT INTO messages (id) VALUES ('x')".into(),
        "[]".into(),
    )
    .unwrap();
    c.wipe("mail".into()).unwrap();
    assert!(
        !std::path::Path::new(&path).exists(),
        "wipe deletes the appKey's DB file"
    );
    assert!(!c.is_open("mail".into()));
}

// ── SM4 profile arms (gated — require sm4-page-cipher feature) ───────────────
//
// These tests verify the "smx" cipher-profile path once the SQLCipher
// SQLCIPHER_CRYPTO_CUSTOM hook is wired (a custom SQLCipher build; see A1
// concern). They compile only when `sm4-page-cipher` is enabled; normal builds
// skip them, keeping the AES default path green.

// ponytail: gate with the feature so the test compiles even when the
// SQLCipher custom-crypto hook can't be wired in the bundled build.
#[cfg(feature = "sm4-page-cipher")]
#[test]
fn store_smx_profile_round_trips() {
    let dir = tempfile::tempdir().unwrap();
    let c = core(&dir, "smx-pass");
    let path = dir.path().join("smx.db").to_string_lossy().to_string();
    c.open_store("mail".into(), path, "smx".into()).unwrap();
    c.exec("mail".into(), MC_MAIL_SCHEMA.into(), "[]".into())
        .unwrap();
    c.exec(
        "mail".into(),
        "INSERT INTO mc_messages(id, mailbox_id, json) VALUES (?1,?2,?3)".into(),
        r#"["m2", 1, "{}"]"#.into(),
    )
    .unwrap();
    let rows = c
        .query(
            "mail".into(),
            "SELECT id FROM mc_messages".into(),
            "[]".into(),
        )
        .unwrap();
    assert!(rows.contains("\"m2\""));
}

#[cfg(feature = "sm4-page-cipher")]
#[test]
fn store_profile_flip_recreates() {
    let dir = tempfile::tempdir().unwrap();
    let c = core(&dir, "flip-pass");
    let path = dir.path().join("flip.db").to_string_lossy().to_string();
    c.open_store("mail".into(), path.clone(), "smx".into())
        .unwrap();
    c.exec("mail".into(), MC_MAIL_SCHEMA.into(), "[]".into())
        .unwrap();
    c.exec(
        "mail".into(),
        "INSERT INTO mc_messages(id,mailbox_id,json) VALUES ('m5',1,'{}')".into(),
        "[]".into(),
    )
    .unwrap();
    // flip to standard → wipe+recreate under the new cipher, old (smx) data gone
    c.open_store("mail".into(), path, "standard".into())
        .unwrap();
    let rows = c
        .query(
            "mail".into(),
            "SELECT count(*) AS n FROM mc_messages".into(),
            "[]".into(),
        )
        .unwrap();
    assert!(
        rows.contains("\"n\":0") || rows.contains("\"n\": 0"),
        "profile flip recreates empty: {rows}"
    );
}

/// Regression (was a C-ABI-only test against the now-deleted c_api.rs; the
/// same first-keyword allowlist now lives in store.rs and is enforced for
/// every caller of the safe Rust API, not just the C ABI). PRAGMA / ATTACH
/// must be rejected via `OfflineCore::exec`/`query`.
#[test]
fn test_stmt_allowlist_rejects_pragma_and_attach() {
    let dir = tempfile::tempdir().unwrap();
    let c = core(&dir, "p");
    let path = dir.path().join("allw.db").to_string_lossy().to_string();
    c.open_store("mail".into(), path, "standard".into())
        .unwrap();

    // PRAGMA must be blocked at exec.
    assert!(
        c.exec("mail".into(), "PRAGMA integrity_check".into(), "[]".into())
            .is_err(),
        "PRAGMA must be rejected by OfflineCore::exec"
    );
    // PRAGMA must be blocked at query.
    assert!(
        c.query("mail".into(), "PRAGMA journal_mode".into(), "[]".into())
            .is_err(),
        "PRAGMA must be rejected by OfflineCore::query"
    );
    // The old PRAGMA table probe remains forbidden on the query path.
    assert!(
        c.query(
            "mail".into(),
            "PRAGMA table_info(messages)".into(),
            "[]".into()
        )
        .is_err(),
        "PRAGMA table_info must stay rejected by OfflineCore::query (r4)"
    );
    // ATTACH must be blocked at exec.
    assert!(
        c.exec(
            "mail".into(),
            "ATTACH DATABASE '/tmp/x' AS e".into(),
            "[]".into()
        )
        .is_err(),
        "ATTACH must be rejected by OfflineCore::exec"
    );
}

// ── Real-schema compatibility (med-offcore-sqlguard-001 r2 finding b, r3) ────
//
// Check that the complete Webmail mirror matches the native catalog, then
// exercise the generic one-shot and single-statement SQL gates with that
// nontrivial DDL as a fixture. Only a trusted generic caller can initialize
// this way. The managed mail shell uses the bundled migration path below.

const MIGRATIONS_TS: &str = include_str!("../../../../webmail/src/lib/offline/migrations.ts");

/// Between the manifest and its serializer, each template literal is one
/// verbatim statement in the v1 base, v2 queues or v3 cache.
fn real_schema_statements() -> Vec<String> {
    const START: &str = "export const MAIL_MIGRATION_MANIFEST";
    const END: &str = "/** Stable, deterministic JSON";
    let start = MIGRATIONS_TS
        .find(START)
        .expect("migrations.ts must declare `export const MAIL_MIGRATION_MANIFEST`")
        + START.len();
    let end = MIGRATIONS_TS[start..]
        .find(END)
        .expect("migrations.ts must declare `stableManifestJson` after the manifest")
        + start;
    let block = &MIGRATIONS_TS[start..end];
    let mut out = Vec::new();
    let mut rest = block;
    while let Some(open) = rest.find('`') {
        rest = &rest[open + 1..];
        let close = rest
            .find('`')
            .expect("manifest statement template literal must close with a backtick");
        out.push(rest[..close].to_string());
        rest = &rest[close + 1..];
    }
    assert!(
        !out.is_empty(),
        "MAIL_MIGRATION_MANIFEST must carry schema statements"
    );
    out
}

/// Compose a test batch from the TS schema mirror.
fn real_mail_schema() -> String {
    let mut batch = String::new();
    for statement in real_schema_statements() {
        batch.push_str(&statement);
        batch.push_str(";\n");
    }
    batch
}

/// The diagnostic probe is a single SELECT over schema metadata.
fn real_init_probe_sql() -> String {
    const MARKER: &str = "SELECT name, sql FROM sqlite_master";
    let mid = MIGRATIONS_TS
        .find(MARKER)
        .expect("migrations.ts detectMailSchemaVersion must probe sqlite_master");
    let open = MIGRATIONS_TS[..mid]
        .rfind('"')
        .expect("probe must be a double-quoted TS string literal");
    let rest = &MIGRATIONS_TS[open + 1..];
    let end = rest
        .find('"')
        .expect("probe string must close with a double quote");
    rest[..end].to_string()
}

#[test]
fn generic_store_executes_the_exact_schema_mirror_once() {
    let schema = real_mail_schema();
    let native = offline_core::migrations::MAIL_MANIFEST_STEPS
        .iter()
        .flat_map(|step| step.statements.iter().copied())
        .collect::<Vec<_>>();
    assert_eq!(real_schema_statements(), native);
    assert!(
        schema.contains("CREATE TABLE IF NOT EXISTS messages")
            && schema.contains("CREATE TABLE IF NOT EXISTS oc_attachment_chunks")
            && schema.contains("CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5"),
        "extraction must yield the real application DDL, not the miniature fixture"
    );

    // Use a real keyed file for the generic one-shot gate.
    let dir = tempfile::tempdir().unwrap();
    let c = core(&dir, "real-schema");
    let path = dir
        .path()
        .join("real-schema.db")
        .to_string_lossy()
        .to_string();
    c.open_store("mail".into(), path, "standard".into())
        .expect("open mail store");
    // Deterministic gate state: the one-shot gate is keyed by the connection's
    // address, and a prior (dropped) test connection could have consumed it
    // via allocator address reuse (fail-closed flakiness — see the helper's
    // docs). Test-only; production never resets the gate.
    c.__reset_schema_init_gate_for_tests("mail");
    c.exec_schema_init("mail".into(), schema.clone())
        .expect("REAL mail schema must apply verbatim through the authorized init path");

    // Every real table (incl. the fts5 virtual table and the E4-I v2
    // optional-work tables) and every named index — read back through the
    // ordinary query path the TS layer itself uses.
    let tables = c
        .query(
            "mail".into(),
            "SELECT count(*) AS n FROM sqlite_master WHERE type = 'table' AND name IN \
             ('messages','message_tags','bodies','mailboxes','sync_issues','meta_mail',\
             'action_queue','oc_attachments','oc_attachment_chunks','oc_attachment_writes',\
             'oc_attachment_parts','messages_fts','optional_jobs','attachment_transfers')"
                .into(),
            "[]".into(),
        )
        .unwrap();
    assert!(
        tables.contains("\"n\":14"),
        "all real tables (+ fts virtual table, + v2 optional-work tables) created: {tables}"
    );
    let indexes = c
        .query(
            "mail".into(),
            "SELECT count(*) AS n FROM sqlite_master WHERE type = 'index' AND name LIKE 'idx_%'"
                .into(),
            "[]".into(),
        )
        .unwrap();
    assert!(
        indexes.contains("\"n\":7"),
        "all named real indexes created (received/thread, tag, queue status, optional-work x3): {indexes}"
    );

    // The created schema is actually usable: CRUD + FTS via ordinary
    // single-statement exec/query (the post-init application contract).
    c.exec(
        "mail".into(),
        "INSERT INTO messages (id, subject) VALUES ('m1', 'Quarterly Report')".into(),
        "[]".into(),
    )
    .unwrap();
    c.exec(
        "mail".into(),
        "INSERT INTO messages_fts (id, subject, body, addrs) VALUES \
         ('m1', 'Quarterly Report', 'revenue grew', 'alice@corp')"
            .into(),
        "[]".into(),
    )
    .unwrap();
    let hits = c
        .query(
            "mail".into(),
            "SELECT id FROM messages_fts WHERE messages_fts MATCH 'revenue'".into(),
            "[]".into(),
        )
        .unwrap();
    assert!(
        hits.contains("\"m1\""),
        "real fts5 table is functional: {hits}"
    );

    // One-shot gate: replaying the (idempotent) real schema on the SAME
    // store connection is refused — later batches never run through this seam.
    let err = c
        .exec_schema_init("mail".into(), schema)
        .expect_err("a second init batch must hit the one-shot gate");
    assert!(
        err.to_string().contains("one-shot"),
        "replay rejection must name the one-shot gate: {err}"
    );
}

/// Exercise the generic DDL gate across independent keyed connections.
#[test]
fn generic_schema_probe_and_one_shot_gate_survive_reopen() {
    let schema = real_mail_schema();
    let probe = real_init_probe_sql();

    let dir = tempfile::tempdir().unwrap();
    let path = dir
        .path()
        .join("real-init.db")
        .to_string_lossy()
        .to_string();

    // The initial diagnostic query must see an empty application catalog.
    {
        let c = core(&dir, "real-init");
        c.open_store("mail".into(), path.clone(), "standard".into())
            .expect("open mail store");
        c.__reset_schema_init_gate_for_tests("mail");

        let probe_rows = c
            .query("mail".into(), probe.clone(), "[]".into())
            .expect("sqlite_master probe runs through the ordinary query path");
        assert_eq!(
            probe_rows.trim(),
            "[]",
            "fresh store: no mail schema yet: {probe_rows}"
        );

        c.exec_schema_init("mail".into(), schema.clone())
            .expect("REAL mail schema applies through the authorized init path");

        // After init the probe reads the stored DDL — current shape.
        let probe_rows = c
            .query("mail".into(), probe.clone(), "[]".into())
            .expect("post-init probe");
        assert!(
            probe_rows.contains("oc_attachment_chunks"),
            "stored DDL names oc_attachment_chunks: {probe_rows}"
        );

        // Seed one row so the reopen arm can prove persistence.
        c.exec(
            "mail".into(),
            "INSERT INTO messages (id, subject) VALUES ('m1', 'keep me')".into(),
            "[]".into(),
        )
        .unwrap();
    } // drop: the app "restarts" — native connection gone.

    // Reopen: a NEW OfflineCore re-derives the same store key from the same
    // vault/passphrase, opens the SAME file on a fresh native connection, so
    // the one-shot gate is fresh.
    let c = core(&dir, "real-init");
    c.open_store("mail".into(), path.clone(), "standard".into())
        .expect("reopen the same keyed store after restart");
    c.__reset_schema_init_gate_for_tests("mail");

    let probe_rows = c
        .query("mail".into(), probe, "[]".into())
        .expect("probe on reopen");
    assert!(
        probe_rows.contains("oc_attachment_chunks"),
        "stored DDL keeps oc_attachment_chunks: {probe_rows}"
    );
    c.exec_schema_init("mail".into(), schema)
        .expect("idempotent re-init through the authorized path on the fresh connection");
    let rows = c
        .query(
            "mail".into(),
            "SELECT count(*) AS n FROM messages".into(),
            "[]".into(),
        )
        .unwrap();
    assert!(
        rows.contains("\"n\":1"),
        "reopened store keeps its data across the real init sequence: {rows}"
    );
}

#[test]
fn real_mail_schema_is_rejected_by_ordinary_exec() {
    let schema = real_mail_schema();
    let dir = tempfile::tempdir().unwrap();
    let c = core(&dir, "real-schema-exec");
    let path = dir
        .path()
        .join("real-schema-exec.db")
        .to_string_lossy()
        .to_string();
    c.open_store("mail".into(), path, "standard".into())
        .expect("open mail store");
    let err = c
        .exec("mail".into(), schema, "[]".into())
        .expect_err("ordinary exec must refuse the real multi-statement schema");
    assert!(
        err.to_string().contains("multi-statement"),
        "exec rejection must name the r2 contract: {err}"
    );
    // None of the real application DDL was created by the refused payload
    // (open_store's generic oc_* tables + sqlite_sequence exist regardless).
    let tables = c
        .query(
            "mail".into(),
            "SELECT count(*) AS n FROM sqlite_master WHERE type = 'table' AND name IN \
             ('messages','message_tags','bodies','mailboxes','sync_issues','meta_mail',\
             'action_queue','oc_attachments','oc_attachment_chunks','oc_attachment_writes',\
             'oc_attachment_parts','messages_fts')"
                .into(),
            "[]".into(),
        )
        .unwrap();
    assert!(
        tables.contains("\"n\":0"),
        "ordinary exec must not apply any real DDL: {tables}"
    );
}

// ARCH-042 #777 removes raw MIME re-ingestion while retaining cached mail.
#[test]
fn fresh_mail_store_and_restart_have_no_mime_capture_tables() {
    let dir = tempfile::tempdir().expect("temporary store");
    let path = dir.path().join("mail.db").to_string_lossy().to_string();
    for launch in 0..2 {
        let c = OfflineCore::for_shell(vault(&dir, "mail-test"));
        c.open_store("mail".into(), path.clone(), "standard".into())
            .expect("open");
        assert_eq!(c.migrate_store("mail".into(), 3).expect("v3"), 3);
        if launch == 0 {
            c.exec(
                "mail".into(),
                "INSERT INTO messages(id) VALUES ('saved')".into(),
                "[]".into(),
            )
            .expect("save");
        }
        let retained = c
            .query("mail".into(), "SELECT id FROM messages".into(), "[]".into())
            .expect("cached mail");
        assert_eq!(retained, r#"[{"id":"saved"}]"#);
        let retired = c.query("mail".into(), "SELECT name FROM sqlite_master WHERE name GLOB '*recovery*' OR name GLOB 'oc_blob_*'".into(), "[]".into()).expect("inventory");
        assert_eq!(retired, "[]");
    }
}
