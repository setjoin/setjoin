use capability_session::{normalize_profile, CapabilitySession, SessionError};
use guard_core::securestore::fake::FakeSecureStore;
use sha2::{Digest, Sha256};

fn paths(dir: &tempfile::TempDir) -> (String, String) {
    (
        dir.path().join("guard.db").to_string_lossy().into_owned(),
        dir.path().join("mail.db").to_string_lossy().into_owned(),
    )
}

#[test]
fn unlock_matrix_is_fail_closed_and_replaces_derived_engine() {
    let dir = tempfile::tempdir().unwrap();
    let (guard_path, mail_path) = paths(&dir);
    let store = FakeSecureStore::new();
    let wrong_store = FakeSecureStore::new();
    let mut initialized = CapabilitySession::default();
    assert!(initialized
        .open_keystore(guard_path.clone(), &store, "open")
        .unwrap());
    drop(initialized);
    let mut session = CapabilitySession::default();

    assert!(session
        .open_keystore(guard_path.clone(), &wrong_store, "open")
        .is_err());
    assert!(!session.is_unlocked());
    assert!(!session.unscoped_vault_is_wiped());
    assert_eq!(session.secure_get("missing".into()).unwrap(), None);
    assert!(matches!(
        session.secure_set("key".into(), "value".into()),
        Err(SessionError::Locked)
    ));

    assert!(session
        .open_keystore(guard_path.clone(), &store, "open")
        .unwrap());
    session.open_store("mail".into(), mail_path, None).unwrap();
    let first = session.offline_core().unwrap();
    assert!(session
        .open_keystore(guard_path.clone(), &store, "open")
        .unwrap());
    let second = session.offline_core().unwrap();
    assert!(!std::sync::Arc::ptr_eq(&first, &second));
    assert!(!session.is_store_open("mail".into()).unwrap());
    assert!(session
        .open_keystore(guard_path, &wrong_store, "open")
        .is_err());
    assert!(!session.is_unlocked());
    assert!(!session.unscoped_vault_is_wiped());
    assert_eq!(session.secure_get("missing".into()).unwrap(), None);
}

#[test]
fn wiping_an_open_vault_blocks_guard_and_offline_access() {
    for cache_offline in [false, true] {
        let mut session = CapabilitySession::default();
        session
            .open_keystore(":memory:".into(), &FakeSecureStore::new(), "open")
            .unwrap();
        assert!(session.is_unlocked());
        assert!(!session.unscoped_vault_is_wiped());
        if cache_offline {
            session.offline_core().unwrap();
        }
        session.guard_core().unwrap().mark_wiped().unwrap();

        assert!(session.unscoped_vault_is_wiped());
        assert!(!session.is_unlocked());
        assert!(session.guard_core_if_unlocked().is_none());
        assert!(matches!(session.guard_core(), Err(SessionError::Locked)));
        assert_eq!(session.secure_get("k".into()).unwrap(), None);
        assert!(matches!(session.offline_core(), Err(SessionError::Locked)));

        session
            .open_keystore(":memory:".into(), &FakeSecureStore::new(), "replace")
            .unwrap();
        assert!(session.is_unlocked());
        assert!(!session.unscoped_vault_is_wiped());
    }
}

#[test]
fn secure_kv_preserves_locked_null_and_error_semantics() {
    let dir = tempfile::tempdir().unwrap();
    let (guard_path, _) = paths(&dir);
    let store = FakeSecureStore::new();
    let mut session = CapabilitySession::default();

    assert_eq!(session.secure_get("k".into()).unwrap(), None);
    assert!(matches!(
        session.secure_remove("k".into()),
        Err(SessionError::Locked)
    ));
    assert!(session.open_keystore(guard_path, &store, "open").unwrap());
    assert_eq!(session.secure_get("k".into()).unwrap(), None);
    session.secure_set("k".into(), "v".into()).unwrap();
    assert_eq!(session.secure_get("k".into()).unwrap(), Some("v".into()));
    session.secure_remove("k".into()).unwrap();
    assert_eq!(session.secure_get("k".into()).unwrap(), None);
}

#[test]
fn every_engine_and_attachment_operation_rejects_while_locked() {
    let mut session = CapabilitySession::default();
    assert!(matches!(session.offline_core(), Err(SessionError::Locked)));
    assert!(matches!(
        session.open_store("mail".into(), "unused".into(), None),
        Err(SessionError::Locked)
    ));
    assert!(matches!(
        session.is_store_open("mail".into()),
        Err(SessionError::Locked)
    ));
    assert!(matches!(
        session.exec("mail".into(), "SELECT 1".into(), "[]".into()),
        Err(SessionError::Locked)
    ));
    assert!(matches!(
        session.query("mail".into(), "SELECT 1".into(), "[]".into()),
        Err(SessionError::Locked)
    ));
    assert!(matches!(
        session.wipe_store("mail".into()),
        Err(SessionError::Locked)
    ));
    assert!(matches!(
        session.attachment_offset(&"00".repeat(32), 1),
        Err(SessionError::Locked)
    ));
    assert!(matches!(
        session.append_attachment(&"00".repeat(32), 1, 0, &[1]),
        Err(SessionError::Locked)
    ));
}

#[test]
fn profile_open_query_and_wipe_are_session_owned() {
    assert_eq!(normalize_profile(None), "standard");
    assert_eq!(normalize_profile(Some("")), "standard");
    assert_eq!(normalize_profile(Some("SMx")), "smx");
    assert_eq!(normalize_profile(Some("smx")), "smx");
    assert_eq!(normalize_profile(Some("future")), "future");

    let dir = tempfile::tempdir().unwrap();
    let (guard_path, mail_path) = paths(&dir);
    let store = FakeSecureStore::new();
    let mut session = CapabilitySession::default();
    assert!(session.open_keystore(guard_path, &store, "open").unwrap());
    session
        .open_store("mail".into(), mail_path.clone(), None)
        .unwrap();

    session
        .exec(
            "mail".into(),
            "INSERT INTO meta_mail(key,value) VALUES('sample',?)".into(),
            r#"["one"]"#.into(),
        )
        .unwrap();
    let rows: serde_json::Value = serde_json::from_str(
        &session
            .query(
                "mail".into(),
                "SELECT value FROM meta_mail WHERE key='sample'".into(),
                "[]".into(),
            )
            .unwrap(),
    )
    .unwrap();
    assert_eq!(rows[0]["value"], "one");
    assert!(session.is_store_open("mail".into()).unwrap());
    session.wipe_store("mail".into()).unwrap();
    assert!(!session.is_store_open("mail".into()).unwrap());
    assert!(!std::path::Path::new(&mail_path).exists());
}

#[test]
fn attachment_streaming_delegates_without_exposing_keys_or_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let (guard_path, mail_path) = paths(&dir);
    let store = FakeSecureStore::new();
    let mut session = CapabilitySession::default();
    session.open_keystore(guard_path, &store, "open").unwrap();
    session.open_store("mail".into(), mail_path, None).unwrap();
    let bytes = b"bounded attachment payload";
    let size = bytes.len() as u64;
    let sha = hex::encode(Sha256::digest(bytes));
    assert_eq!(session.attachment_offset(&sha, size).unwrap(), Some(0));
    assert_eq!(
        session
            .append_attachment(&sha, size, 0, &bytes[..4])
            .unwrap(),
        4
    );
    assert_eq!(session.attachment_offset(&sha, size).unwrap(), Some(4));
    assert!(session
        .append_attachment(&sha, size, 4, &vec![0; 262145])
        .is_err());
    assert_eq!(
        session
            .append_attachment(&sha, size, 4, &bytes[4..])
            .unwrap(),
        size
    );
    assert_eq!(session.attachment_offset(&sha, size).unwrap(), None);
    assert!(session
        .query(
            "mail".into(),
            "SELECT bytes FROM oc_attachment_chunks".into(),
            "[]".into()
        )
        .is_err());
}

// ARCH-042 #777. The bridge cannot expose legacy bytes, even before the
// renderer has had a chance to ask for migration.
#[test]
fn mail_is_available_only_after_bundled_cutover_and_native_bytes_stay_private() {
    let dir = tempfile::tempdir().unwrap();
    let (guard_path, mail_path) = paths(&dir);
    let store = FakeSecureStore::new();
    let mut session = CapabilitySession::default();
    session
        .open_keystore(guard_path.clone(), &store, "open")
        .unwrap();
    session
        .open_store("mail".into(), mail_path.clone(), None)
        .unwrap();
    let query =
        |s: &mut CapabilitySession, sql: &str| s.query("mail".into(), sql.into(), "[]".into());
    assert_eq!(
        query(
            &mut session,
            "SELECT value FROM meta_mail WHERE key='schema_version'"
        )
        .unwrap(),
        r#"[{"value":"3"}]"#
    );
    assert!(query(&mut session, "SELECT hex(bytes) FROM oc_attachment_chunks").is_err());
    assert!(query(&mut session, "SELECT bytes FROM main.OC_ATTACHMENT_PARTS").is_err());
    assert!(session
        .exec(
            "mail".into(),
            "DELETE FROM oc_attachments".into(),
            "[]".into()
        )
        .is_err());
    assert!(session
        .transaction_batch(
            "mail".into(),
            r#"[{"sql":"DELETE FROM oc_attachment_parts"}]"#.into(),
            r#"{"maxStatements":5,"maxParamBytes":100}"#.into()
        )
        .is_err());
    assert!(session
        .exec("mail".into(), "DROP TABLE messages".into(), "[]".into())
        .is_err());
    assert!(session
        .offline_core()
        .unwrap()
        .exec_schema_init("mail".into(), "CREATE TABLE other(a)".into())
        .is_err());
    session
        .exec(
            "mail".into(),
            "INSERT INTO messages_fts(id,body) VALUES ('1','ordinary')".into(),
            "[]".into(),
        )
        .unwrap();
    assert_eq!(
        query(
            &mut session,
            "SELECT id FROM messages_fts WHERE messages_fts MATCH 'ordinary'"
        )
        .unwrap(),
        r#"[{"id":"1"}]"#
    );
    session
        .exec(
            "mail".into(),
            "UPDATE meta_mail SET value='9' WHERE key='schema_version'".into(),
            "[]".into(),
        )
        .unwrap();
    session.open_keystore(guard_path, &store, "reopen").unwrap();
    assert!(session.open_store("mail".into(), mail_path, None).is_err());
    assert!(!session.is_store_open("mail".into()).unwrap());
    assert!(query(&mut session, "SELECT value FROM meta_mail").is_err());
}

#[test]
fn retired_device_values_are_removed_only_on_unlock_and_do_not_return_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mail) = paths(&dir);
    let store = FakeSecureStore::new();
    let mut session = CapabilitySession::default();
    session.open_keystore(path.clone(), &store, "test").unwrap();
    let obsolete = [
        "recovery_device_id_v1",
        "continuity-token:7",
        "continuity-token:12",
    ];
    let unrelated = [
        "mam:device_id",
        "meet-capture:consent",
        "continuity-token:",
        "recovery_device_id_v10",
        "prefix:continuity-token:7",
    ];
    let guard = session.guard_core().unwrap();
    for name in obsolete.into_iter().chain(unrelated) {
        guard.meta_set(name.into(), "preserved".into()).unwrap();
    }
    assert!(session
        .open_keystore(path.clone(), &FakeSecureStore::new(), "denied")
        .is_err());
    assert!(guard.meta_get(obsolete[0].into()).unwrap().is_some());
    drop(guard);
    // First launch stops after vault cleanup. Mail migration resumes on the next.
    for launch in 0..2 {
        session.open_keystore(path.clone(), &store, "ok").unwrap();
        for name in obsolete {
            assert_eq!(
                session.guard_core().unwrap().meta_get(name.into()).unwrap(),
                None
            );
            assert!(session
                .secure_set(name.into(), "must not recreate".into())
                .is_err());
        }
        for name in unrelated {
            assert_eq!(
                session.secure_get(name.into()).unwrap().as_deref(),
                Some("preserved")
            );
        }
        if launch == 1 {
            session
                .open_store("mail".into(), mail.clone(), None)
                .unwrap();
        }
    }
}
