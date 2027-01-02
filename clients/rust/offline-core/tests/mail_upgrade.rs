//! ARCH-042 #777. Real predecessor shapes and production migration entry.
use guard_core::GuardCore;
use offline_core::migrations::{apply_migrations, MAIL_MANIFEST_STEPS};
use offline_core::{cipher, schema, OfflineCore};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

fn legacy(db: &Connection, version: i64) {
    for step in MAIL_MANIFEST_STEPS.iter().take(version as usize) {
        for ddl in step.statements {
            db.execute_batch(ddl).unwrap();
        }
    }
    db.execute_batch(include_str!("fixtures/legacy_capture.sql"))
        .unwrap();
    db.execute_batch(
        "INSERT INTO messages(id,subject) VALUES ('m','remember');
         INSERT INTO bodies(id,text_body) VALUES ('m','original');
         INSERT INTO messages_fts(id,subject) VALUES ('m','remember');
         INSERT INTO action_queue(type,payload) VALUES('draft','unsent');
         INSERT INTO meta_mail(key,value) VALUES
           ('recovery.optedIn.v1','true'), ('recovery.raw.etag:a','obsolete'),
           ('other','keep'), ('recovery.raw.etag:','not an identity'),
           ('recovery.raw.etagX','unrelated'), ('recovery.optedIn.v10','different');",
    )
    .unwrap();
    db.execute(
        "INSERT INTO meta_mail VALUES('schema_version',?1)",
        [version.to_string()],
    )
    .unwrap();
}

fn count(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |row| row.get(0)).unwrap()
}

#[test]
fn real_predecessors_retain_drafts_messages_search_jobs_and_unrelated_device_state() {
    for version in [1, 2] {
        for interrupted in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("upgrade.db");
            let db = Connection::open(&path).unwrap();
            legacy(&db, version);
            if interrupted {
                db.execute_batch("DELETE FROM meta_mail WHERE key='schema_version'")
                    .unwrap();
                if version == 1 {
                    db.execute_batch(MAIL_MANIFEST_STEPS[1].statements[0])
                        .unwrap();
                }
            }
            if version == 2 {
                db.execute_batch(
                    "INSERT INTO optional_jobs(job_id,account_id,work_class,coalescing_key,deadline_utc)
                     VALUES ('sync','7','mail','sync','soon'), ('recovery-capture:7','7','mail','capture','soon'),
                            ('recovery-capture:8','7','mail','other','soon');",
                ).unwrap();
            }
            assert_eq!(apply_migrations(&db, "mail", 3).unwrap(), 3);
            drop(db);
            let db = Connection::open(path).unwrap();
            assert_eq!(apply_migrations(&db, "mail", 3).unwrap(), 3);
            assert_eq!(
                count(
                    &db,
                    "SELECT COUNT(*) FROM sqlite_master WHERE name GLOB '*recovery*'"
                ),
                0
            );
            assert_eq!(
                count(
                    &db,
                    "SELECT COUNT(*) FROM meta_mail WHERE key='schema_version' AND value='3'"
                ),
                1
            );
            assert_eq!(count(&db, "SELECT COUNT(*) FROM meta_mail"), 5);
            assert_eq!(
                count(
                    &db,
                    "SELECT COUNT(*) FROM meta_mail WHERE value IN ('true','obsolete')"
                ),
                0
            );
            assert_eq!(
                count(
                    &db,
                    "SELECT COUNT(*) FROM action_queue WHERE payload='unsent'"
                ),
                1
            );
            assert_eq!(count(&db, "SELECT COUNT(*) FROM messages JOIN bodies USING(id) WHERE subject='remember' AND text_body='original'"), 1);
            assert_eq!(
                count(
                    &db,
                    "SELECT COUNT(*) FROM messages_fts WHERE messages_fts MATCH 'remember'"
                ),
                1
            );
            assert_eq!(
                count(&db, "SELECT COUNT(*) FROM optional_jobs"),
                if version == 2 { 2 } else { 0 }
            );
            assert_eq!(
                count(
                    &db,
                    "SELECT COUNT(*) FROM optional_jobs WHERE job_id='recovery-capture:7'"
                ),
                0
            );
        }
    }
}

#[test]
fn refuse_foreign_partial_and_newer_stores_without_changing_them() {
    for ddl in [
        "UPDATE meta_mail SET value='4' WHERE key='schema_version'",
        "UPDATE meta_mail SET value='03' WHERE key='schema_version'",
        "UPDATE meta_mail SET value='later' WHERE key='schema_version'",
        "PRAGMA user_version=22",
        "CREATE TABLE future(id TEXT)",
        "CREATE TABLE oc_attachments(sha256 TEXT)",
        "CREATE TABLE oc_recovery_blobs(sha256 TEXT)",
        "DROP TABLE messages",
        "DROP TABLE recovery_artifact_items",
        "DROP TABLE attachment_transfers",
        "ALTER TABLE recovery_uploads ADD COLUMN body BLOB",
        "ALTER TABLE messages ADD COLUMN unknown TEXT",
        "CREATE TRIGGER extra AFTER DELETE ON meta_mail BEGIN DELETE FROM action_queue; END",
        "DROP INDEX idx_optional_jobs_due;
         CREATE TRIGGER idx_optional_jobs_due AFTER DELETE ON meta_mail BEGIN SELECT 1; END;
         CREATE INDEX idx_optional_jobs_due ON optional_jobs(state, retry_at_utc_ms)",
    ] {
        let db = Connection::open_in_memory().unwrap();
        legacy(&db, 2);
        db.execute_batch(ddl).unwrap();
        let before = count(&db, "SELECT COUNT(*) FROM sqlite_master");
        let marker = count(&db, "SELECT total_changes()");
        assert!(apply_migrations(&db, "mail", 3).is_err(), "{ddl}");
        assert_eq!(count(&db, "SELECT COUNT(*) FROM sqlite_master"), before);
        assert_eq!(count(&db, "SELECT total_changes()"), marker);
    }
    let foreign = Connection::open_in_memory().unwrap();
    foreign
        .execute_batch("CREATE TABLE chat(body TEXT)")
        .unwrap();
    assert!(apply_migrations(&foreign, "mail", 3).is_err());
    assert_eq!(count(&foreign, "SELECT COUNT(*) FROM sqlite_master"), 1);
}

#[test]
fn commit_failure_rolls_back_the_whole_upgrade_and_allows_retry() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("busy.db");
    let db = Connection::open(&path).unwrap();
    legacy(&db, 1);
    db.busy_timeout(std::time::Duration::ZERO).unwrap();
    let reader = Connection::open(path).unwrap();
    reader
        .execute_batch("BEGIN; SELECT * FROM meta_mail")
        .unwrap();
    let err = apply_migrations(&db, "mail", 3).unwrap_err();
    assert!(err.to_string().contains("locked"), "{err}");
    assert!(db.is_autocommit());
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM sqlite_master WHERE name IN ('optional_jobs','oc_attachments')"
        ),
        0
    );
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM meta_mail WHERE key='recovery.optedIn.v1'"
        ),
        1
    );
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM sqlite_master WHERE name='recovery_artifacts'"
        ),
        1
    );
    reader.execute_batch("COMMIT").unwrap();
    assert_eq!(apply_migrations(&db, "mail", 3).unwrap(), 3);
}

const HELLO: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

fn legacy_cache(db: &Connection) {
    legacy(db, 2);
    db.execute_batch(include_str!("fixtures/legacy_blobs.sql"))
        .unwrap();
    db.execute("INSERT INTO oc_recovery_blobs VALUES (?1,5,0,0,0)", [HELLO])
        .unwrap();
    db.execute(
        "INSERT INTO oc_recovery_blob_chunks VALUES (?1,0,x'6865'),(?1,2,x'6c6c6f')",
        [HELLO],
    )
    .unwrap();
}

fn identify_attachment(db: &Connection) {
    db.execute(
        "INSERT INTO attachment_transfers(job_id,account_id,blob_sha256,etag,
            expected_size,expected_sha256,committed_bytes,state,deadline_utc)
         VALUES('a','7',?1,'tag',5,?1,5,'complete','soon')",
        [HELLO],
    )
    .unwrap();
}

fn identify_raw_mail(db: &Connection) {
    db.execute(
        "INSERT INTO recovery_artifacts(artifact_identity,message_id,account_id,mailbox_id,
            installation_id,raw_sha256,raw_size,received_at,timeline_generation,
            boot_epoch,state_watermark,receipt,verified_at)
         VALUES ('a','m','7','7','i',?1,5,0,'1','e','1','r',0)",
        [HELLO],
    )
    .unwrap();
    db.execute(
        "INSERT INTO recovery_artifact_items VALUES ('a','raw',?1,5,'raw')",
        [HELLO],
    )
    .unwrap();
}

#[test]
fn preserve_zero_ref_and_shared_attachments_only_after_size_and_digest_verification() {
    for transfer in [false, true] {
        let db = Connection::open_in_memory().unwrap();
        legacy_cache(&db);
        if transfer {
            identify_attachment(&db);
        } else {
            identify_raw_mail(&db);
            db.execute(
                "INSERT INTO recovery_artifact_items VALUES
                 ('a','1',?1,5,'attachment'), ('a','2',?1,5,'inline')",
                [HELLO],
            )
            .unwrap();
            db.execute(
                "UPDATE oc_recovery_blobs SET ref_count=3 WHERE sha256=?1",
                [HELLO],
            )
            .unwrap();
        }
        assert_eq!(apply_migrations(&db, "mail", 3).unwrap(), 3);
        assert_eq!(
            count(&db, "SELECT COUNT(*) FROM oc_attachments WHERE size=5"),
            1
        );
        assert_eq!(count(&db, "SELECT COUNT(*) FROM oc_attachment_chunks"), 2);
        let payload: String = db
            .query_row(
                "SELECT group_concat(hex(bytes),'' ORDER BY offset)
             FROM oc_attachment_chunks WHERE sha256=?1",
                [HELLO],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(payload, "68656C6C6F");
        assert_eq!(count(&db, "SELECT COUNT(*) FROM sqlite_master WHERE name GLOB '*recovery*' OR name GLOB 'oc_blob_*'"), 0);
        assert_eq!(
            count(&db, "SELECT COUNT(*) FROM attachment_transfers"),
            i64::from(transfer)
        );
        assert_eq!(apply_migrations(&db, "mail", 3).unwrap(), 3);
    }
}

#[test]
fn ambiguous_raw_incomplete_corrupt_and_orphaned_bytes_remain_protected_for_disposition() {
    for ddl in [
        "DELETE FROM attachment_transfers",
        "UPDATE attachment_transfers SET account_id=x''",
        "UPDATE attachment_transfers SET expected_size=6",
        "UPDATE oc_recovery_blob_chunks SET offset=3 WHERE offset=2",
        "UPDATE oc_recovery_blob_chunks SET bytes=x'0000' WHERE offset=0",
        "INSERT INTO oc_blob_write_handles VALUES('h','unknown',3,1,0); INSERT INTO oc_blob_write_chunks VALUES('h',0,x'01')",
        "INSERT INTO oc_blob_write_chunks VALUES('orphan',0,x'01')",
        "INSERT INTO oc_recovery_blob_chunks VALUES('orphan',0,x'01')",
        "INSERT INTO oc_recovery_blobs VALUES('unknown',7,1,0,0)",
    ] {
        let db = Connection::open_in_memory().unwrap();
        legacy_cache(&db);
        identify_attachment(&db);
        db.execute_batch(ddl).unwrap();
        for _ in 0..2 {
            let err = apply_migrations(&db, "mail", 3).unwrap_err();
            assert!(err.to_string().contains("protected preservation"), "{ddl}: {err}");
            assert_eq!(count(&db, "SELECT COUNT(*) FROM oc_recovery_blob_chunks WHERE length(bytes)>=2"), 2);
            assert_eq!(count(&db, "SELECT COUNT(*) FROM sqlite_master WHERE name='oc_attachments'"), 0);
            assert_eq!(count(&db, "SELECT COUNT(*) FROM meta_mail WHERE key='schema_version' AND value='2'"), 1);
        }
    }
}

#[test]
fn malformed_artifact_bindings_cannot_promote_raw_mail_on_retry() {
    for ddl in [
        "UPDATE recovery_artifacts SET account_id=x''",
        "UPDATE recovery_artifact_items SET item_id=CAST('raw' AS BLOB) WHERE role='inline'",
        "UPDATE recovery_artifact_items SET item_id='' WHERE role='inline'",
    ] {
        let db = Connection::open_in_memory().unwrap();
        legacy_cache(&db);
        identify_raw_mail(&db);
        db.execute(
            "INSERT INTO recovery_artifact_items VALUES ('a','1',?1,5,'inline')",
            [HELLO],
        )
        .unwrap();
        db.execute_batch(ddl).unwrap();
        for _ in 0..2 {
            let err = apply_migrations(&db, "mail", 3).unwrap_err();
            assert!(
                err.to_string().contains("protected preservation"),
                "{ddl}: {err}"
            );
            assert_eq!(
                count(&db, "SELECT COUNT(*) FROM recovery_artifact_items"),
                2
            );
            assert_eq!(
                count(&db, "SELECT COUNT(*) FROM oc_recovery_blob_chunks"),
                2
            );
            assert_eq!(
                count(
                    &db,
                    "SELECT COUNT(*) FROM sqlite_master WHERE name='oc_attachments'"
                ),
                0
            );
        }
    }
}

#[test]
fn encrypted_reopen_blocks_unique_raw_mail_then_preserves_approved_attachments_and_resumes_prefetch(
) {
    let dir = tempfile::tempdir().unwrap();
    let guard = GuardCore::new_with_key(
        dir.path().join("guard.db").to_string_lossy().into_owned(),
        Sha256::digest(b"fixture vault").into(),
    )
    .unwrap();
    let path = dir.path().join("mail.db").to_string_lossy().into_owned();
    let old_file = || {
        let db = Connection::open(&path).unwrap();
        let key = Zeroizing::new(guard.provision_store_key("mail").unwrap());
        cipher::apply_cipher(&db, "standard", &key).unwrap();
        db
    };
    {
        let db = old_file();
        schema::apply_generic(&db).unwrap();
        db.execute("INSERT INTO oc_meta VALUES('cryptoProfile','standard')", [])
            .unwrap();
        legacy_cache(&db);
        identify_raw_mail(&db);
    }
    for _ in 0..2 {
        let shell = OfflineCore::for_shell(guard.clone());
        let reason = shell
            .open_store("mail".into(), path.clone(), "standard".into())
            .unwrap_err();
        assert!(reason.to_string().contains("protected preservation"));
        assert!(!shell.is_open("mail".into()));
        assert!(shell.attachment_offset("mail", HELLO, 5).is_err());
        assert!(shell
            .query("mail".into(), "SELECT * FROM messages".into(), "[]".into())
            .is_err());
    }
    {
        let db = old_file();
        assert_eq!(
            count(&db, "SELECT COUNT(*) FROM oc_recovery_blob_chunks"),
            2
        );
        assert_eq!(
            count(
                &db,
                "SELECT COUNT(*) FROM recovery_artifact_items WHERE role='raw'"
            ),
            1
        );
        assert_eq!(
            count(
                &db,
                "SELECT COUNT(*) FROM action_queue WHERE payload='unsent'"
            ),
            1
        );
        // Simulate an independently verified shared attachment in this fixture.
        // Production never invents evidence to clear a preservation hold.
        identify_attachment(&db);
    }
    let fresh = hex::encode(Sha256::digest(b"new attachment"));
    {
        let shell = OfflineCore::for_shell(guard.clone());
        shell
            .open_store("mail".into(), path.clone(), "standard".into())
            .unwrap();
        assert_eq!(shell.attachment_offset("mail", HELLO, 5).unwrap(), None);
        assert_eq!(
            shell
                .append_attachment("mail", &fresh, 14, 0, b"new ")
                .unwrap(),
            4
        );
        assert!(shell
            .open_store("mail".into(), path.clone(), "smx".into())
            .is_err());
    }
    let shell = OfflineCore::for_shell(guard.clone());
    shell
        .open_store("mail".into(), path, "standard".into())
        .unwrap();
    assert_eq!(shell.attachment_offset("mail", HELLO, 5).unwrap(), None);
    assert_eq!(
        shell.attachment_offset("mail", &fresh, 14).unwrap(),
        Some(4)
    );
    assert_eq!(
        shell
            .append_attachment("mail", &fresh, 14, 4, b"attachment")
            .unwrap(),
        14
    );
    assert_eq!(shell.attachment_offset("mail", &fresh, 14).unwrap(), None);
    assert_eq!(
        shell
            .query(
                "mail".into(),
                "SELECT payload FROM action_queue".into(),
                "[]".into()
            )
            .unwrap(),
        r#"[{"payload":"unsent"}]"#
    );
}
