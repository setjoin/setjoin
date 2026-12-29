use guard_core::securestore::platform_secure_store;
use guard_core::{GuardCore, GuardError, KeyTier, MamPolicy, SecureStore, SecureStoreError};
use rusqlite::Connection;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};
use tempfile::TempDir;
use zeroize::Zeroizing;

// One vault per fixture. Only the alias and tier travel through SQLite.
// Keep the root in memory and reject any unexpected re-provisioning.
#[derive(Default)]
struct TestStore {
    root: OnceLock<Zeroizing<[u8; 32]>>,
    attempts: Mutex<Vec<KeyTier>>,
    next_error: Mutex<Option<SecureStoreError>>,
    reenroll_during_unwrap: Mutex<Option<Arc<GuardCore>>>,
}

impl TestStore {
    fn take_attempts(&self) -> Vec<KeyTier> {
        std::mem::take(&mut *self.attempts.lock().unwrap())
    }

    fn fail_next(&self, error: SecureStoreError) {
        *self.next_error.lock().unwrap() = Some(error);
    }
}

impl SecureStore for TestStore {
    fn wrap(
        &self,
        alias: &str,
        key: &[u8; 32],
        tier: KeyTier,
    ) -> Result<Vec<u8>, SecureStoreError> {
        let root = self.root.get_or_init(|| Zeroizing::new(*key));
        assert!(**root == *key, "vault root was replaced");
        Ok(format!("{alias}:{}", tier.as_tag()).into_bytes())
    }

    fn unwrap(
        &self,
        alias: &str,
        blob: &[u8],
        tier: KeyTier,
        _reason: &str,
    ) -> Result<[u8; 32], SecureStoreError> {
        self.attempts.lock().unwrap().push(tier);
        assert!(blob == format!("{alias}:{}", tier.as_tag()).as_bytes());
        if let Some(vault) = self.reenroll_during_unwrap.lock().unwrap().take() {
            vault.set_unlock_tier(self, KeyTier::Biometric).unwrap();
        }
        if let Some(error) = self.next_error.lock().unwrap().take() {
            return Err(error);
        }
        Ok(**self.root.get().expect("vault was provisioned"))
    }

    fn clear(&self, _alias: &str) -> Result<(), SecureStoreError> {
        panic!("opening a vault must never clear its provider")
    }

    fn available(&self, _tier: KeyTier) -> bool {
        true
    }
}

fn provision(dir: &TempDir, store: &TestStore) -> (String, Arc<GuardCore>) {
    let db = dir.path().join("vault.db").to_str().unwrap().to_owned();
    let vault = GuardCore::new_with_keystore(db.clone(), store, "create").unwrap();
    vault.meta_set("probe".into(), "original".into()).unwrap();
    (db, vault)
}

fn assert_probe(vault: &GuardCore) {
    assert_eq!(
        vault.meta_get("probe".into()).unwrap().as_deref(),
        Some("original")
    );
}

fn metadata(db: &str) -> BTreeMap<String, String> {
    let conn = Connection::open(db).unwrap();
    let mut stmt = conn.prepare("SELECT key, value FROM meta").unwrap();
    let rows = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap();
    rows.collect::<rusqlite::Result<_>>().unwrap()
}

fn refused_open(db: &str, store: &dyn SecureStore) -> GuardError {
    let before = metadata(db);
    let error = GuardCore::new_with_keystore(db.into(), store, "reopen")
        .err()
        .expect("vault must stay closed");
    assert!(metadata(db) == before, "failed open changed vault metadata");
    error
}

#[test]
fn device_fallback_cannot_remove_a_concurrent_biometric_reenrollment() {
    let dir = tempfile::tempdir().unwrap();
    let store = TestStore::default();
    let (db, vault) = provision(&dir, &store);
    vault.set_unlock_tier(&store, KeyTier::Biometric).unwrap();
    let original = metadata(&db);
    Connection::open(&db)
        .unwrap()
        .execute("DELETE FROM meta WHERE key='kek_bio_wrapped'", [])
        .unwrap();
    *store.reenroll_during_unwrap.lock().unwrap() = Some(vault);

    assert!(matches!(
        GuardCore::new_with_keystore(db.clone(), &store, "recover"),
        Err(GuardError::Crypto(message)) if message == "vault metadata changed"
    ));
    assert_eq!(store.take_attempts(), [KeyTier::DeviceUnlock]);
    assert!(metadata(&db) == original);
    let reopened = GuardCore::new_with_keystore(db, &store, "retry").unwrap();
    assert_eq!(store.take_attempts(), [KeyTier::Biometric]);
    assert_probe(&reopened);
}

#[test]
fn biometric_invalidation_recovers_once_and_policy_stays_in_memory() {
    let dir = tempfile::tempdir().unwrap();
    let store = TestStore::default();
    let (db, vault) = provision(&dir, &store);
    assert_eq!(metadata(&db)["kek_tier"], "device");
    vault.store_mam_policy(MamPolicy {
        policy_version: 7,
        ..MamPolicy::default()
    });
    assert_eq!(vault.get_mam_policy().unwrap().policy_version, 7);
    vault.set_unlock_tier(&store, KeyTier::Biometric).unwrap();
    drop(vault);

    store.fail_next(SecureStoreError::Invalidated);
    let recovered = GuardCore::new_with_keystore(db.clone(), &store, "recover").unwrap();
    assert_eq!(
        store.take_attempts(),
        [KeyTier::Biometric, KeyTier::DeviceUnlock]
    );
    assert!(recovered.took_device_fallback());
    assert!(recovered.get_mam_policy().is_none());
    assert_probe(&recovered);
    drop(recovered);

    let rows = metadata(&db);
    assert_eq!(rows["kek_tier"], "device");
    assert!(!rows.contains_key("kek_bio_wrapped"));
    let reopened = GuardCore::new_with_keystore(db, &store, "reopen").unwrap();
    assert_eq!(store.take_attempts(), [KeyTier::DeviceUnlock]);
    assert!(!reopened.took_device_fallback());
    assert_probe(&reopened);
}

#[test]
fn domain_vault_refuses_unsupported_platform_provider_without_device_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let store = TestStore::default();
    let (db, vault) = provision(&dir, &store);
    vault.set_unlock_tier(&store, KeyTier::Biometric).unwrap();
    vault.set_unlock_tier(&store, KeyTier::DomainSso).unwrap();
    assert!(matches!(
        vault.set_unlock_tier(&store, KeyTier::Biometric),
        Err(GuardError::Crypto(message)) if message == "no device recovery wrap"
    ));
    drop(vault);

    let rows = metadata(&db);
    assert_eq!(rows["kek_tier"], "domain");
    assert!(rows.contains_key("kek_domain_wrapped"));
    assert!(!rows.contains_key("kek_wrapped"));
    assert!(!rows.contains_key("kek_bio_wrapped"));

    // All current desktop backends reject this tier before any OS key access.
    assert!(!platform_secure_store().available(KeyTier::DomainSso));
    assert!(matches!(
        GuardCore::open_keystore(db.clone(), "reopen"),
        Err(GuardError::SecureStoreUnavailable)
    ));
    assert!(metadata(&db) == rows);

    store.fail_next(SecureStoreError::Unavailable);
    assert!(matches!(
        refused_open(&db, &store),
        GuardError::SecureStoreUnavailable
    ));
    assert_eq!(store.take_attempts(), [KeyTier::DomainSso]);
    let reopened = GuardCore::new_with_keystore(db, &store, "reopen").unwrap();
    assert_eq!(store.take_attempts(), [KeyTier::DomainSso]);
    assert!(!reopened.took_device_fallback());
    assert_probe(&reopened);
}

#[test]
fn open_handle_cannot_rewrap_with_a_missing_or_invalid_alias() {
    let dir = tempfile::tempdir().unwrap();
    let store = TestStore::default();
    let (db, vault) = provision(&dir, &store);
    let conn = Connection::open(&db).unwrap();
    for mutation in [
        "DELETE FROM meta WHERE key='vault_id'",
        "INSERT INTO meta (key,value) VALUES ('vault_id','bad')",
    ] {
        assert_eq!(conn.execute(mutation, []).unwrap(), 1);
        let before = metadata(&db);
        assert!(matches!(
            vault.set_unlock_tier(&store, KeyTier::DeviceUnlock),
            Err(GuardError::Crypto(_))
        ));
        assert!(metadata(&db) == before);
    }
    let replacement = TestStore::default();
    GuardCore::reprovision(db.clone(), &replacement).unwrap();
    GuardCore::new_with_keystore(db, &replacement, "open").unwrap();
}

#[test]
fn malformed_tier_and_wrap_are_refused_before_provider_access() {
    let dir = tempfile::tempdir().unwrap();
    let store = TestStore::default();
    let (db, vault) = provision(&dir, &store);
    drop(vault);

    let original = metadata(&db);
    let conn = Connection::open(&db).unwrap();
    let truncated = "abc";
    let decode_error = hex::decode(truncated).unwrap_err().to_string();
    for (slot, value, expected) in [
        ("kek_tier", "unknown", "bad kek_tier"),
        ("kek_tier", "domain", "domain tier without domain wrap"),
        ("vault_id", "", "bad vault alias"),
        ("kek_wrapped", "", "empty key wrap"),
        ("kek_wrapped", truncated, decode_error.as_str()),
    ] {
        let update = "UPDATE meta SET value = ?1 WHERE key = ?2";
        assert_eq!(conn.execute(update, [value, slot]).unwrap(), 1);
        assert!(matches!(
            refused_open(&db, &store),
            GuardError::Crypto(message) if message == expected
        ));
        assert!(store.take_attempts().is_empty());
        assert_eq!(
            conn.execute(update, [original[slot].as_str(), slot])
                .unwrap(),
            1
        );
    }
    drop(conn);
    let reopened = GuardCore::new_with_keystore(db, &store, "reopen").unwrap();
    assert_probe(&reopened);
}

#[test]
fn conflicting_wraps_block_reopen_before_provider_access() {
    let dir = tempfile::tempdir().unwrap();
    let store = TestStore::default();
    let (db, vault) = provision(&dir, &store);
    vault.set_unlock_tier(&store, KeyTier::Biometric).unwrap();
    let conn = Connection::open(&db).unwrap();
    let domain = hex::encode(format!("{}:domain", vault.vault_alias().unwrap()));
    conn.execute("UPDATE meta SET value='device' WHERE key='kek_tier'", [])
        .unwrap();
    assert!(matches!(refused_open(&db, &store), GuardError::Crypto(_)));
    assert!(store.take_attempts().is_empty());

    conn.execute(
        "INSERT INTO meta VALUES ('kek_domain_wrapped',?1)",
        [domain],
    )
    .unwrap();
    for tag in ["biometric", "domain"] {
        conn.execute("UPDATE meta SET value=?1 WHERE key='kek_tier'", [tag])
            .unwrap();
        assert!(matches!(refused_open(&db, &store), GuardError::Crypto(_)));
        assert!(store.take_attempts().is_empty());

        let before = metadata(&db);
        let unused = TestStore::default();
        assert!(matches!(
            vault.set_unlock_tier(&unused, KeyTier::Biometric),
            Err(GuardError::Crypto(message)) if message == "conflicting key wraps"
        ));
        assert!(unused.root.get().is_none());
        assert!(metadata(&db) == before);
    }
}

#[test]
fn biometric_enrollment_rolls_back_if_a_domain_wrap_appears_at_commit() {
    let dir = tempfile::tempdir().unwrap();
    let store = TestStore::default();
    let (db, vault) = provision(&dir, &store);
    let before = metadata(&db);
    let conn = Connection::open(&db).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER add_domain AFTER INSERT ON meta WHEN NEW.key='kek_bio_wrapped'
         BEGIN INSERT INTO meta VALUES ('kek_domain_wrapped','01'); END;",
    )
    .unwrap();
    assert!(matches!(
        vault.set_unlock_tier(&store, KeyTier::Biometric),
        Err(GuardError::Crypto(message)) if message == "conflicting key wraps"
    ));
    assert!(metadata(&db) == before);
    assert_probe(&GuardCore::new_with_keystore(db, &store, "reopen").unwrap());
    assert_eq!(store.take_attempts(), [KeyTier::DeviceUnlock]);
}

#[test]
fn biometric_enrollment_and_reopen_require_a_decodable_device_wrap() {
    let dir = tempfile::tempdir().unwrap();
    let store = TestStore::default();
    let (db, vault) = provision(&dir, &store);
    vault.set_unlock_tier(&store, KeyTier::Biometric).unwrap();
    let conn = Connection::open(&db).unwrap();
    let original = metadata(&db);
    let replace = "INSERT OR REPLACE INTO meta (key,value) VALUES ('kek_wrapped',?1)";
    for invalid in [None, Some(""), Some("abc"), Some("zz")] {
        if let Some(encoded) = invalid {
            conn.execute(replace, [encoded]).unwrap();
        } else {
            conn.execute("DELETE FROM meta WHERE key='kek_wrapped'", [])
                .unwrap();
        }
        let before = metadata(&db);
        let unused = TestStore::default();
        assert!(matches!(
            vault.set_unlock_tier(&unused, KeyTier::Biometric),
            Err(GuardError::Crypto(_))
        ));
        assert!(unused.root.get().is_none());
        assert!(metadata(&db) == before);
        assert!(matches!(refused_open(&db, &store), GuardError::Crypto(_)));
        assert!(store.take_attempts().is_empty());
    }
    conn.execute(replace, [original["kek_wrapped"].as_str()])
        .unwrap();
    let reopened = GuardCore::new_with_keystore(db, &store, "retry").unwrap();
    assert_eq!(store.take_attempts(), [KeyTier::Biometric]);
    assert_probe(&reopened);
}

#[test]
fn malformed_wipe_latch_stays_closed_until_explicit_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let store = TestStore::default();
    let (db, vault) = provision(&dir, &store);
    vault.mark_wiped().unwrap();
    let conn = Connection::open(&db).unwrap();
    conn.execute("UPDATE meta SET value=X'31' WHERE key='wiped'", [])
        .unwrap();
    assert!(matches!(
        GuardCore::new_with_key(db.clone(), rand::random()),
        Err(GuardError::Wiped)
    ));
    assert!(matches!(
        GuardCore::new_with_keystore(db, &store, "open"),
        Err(GuardError::Wiped)
    ));
    assert!(store.take_attempts().is_empty());
    vault.clear_wiped().unwrap();
    assert!(!vault.is_wiped());
}

#[test]
fn missing_metadata_cannot_turn_a_reopen_into_first_run() {
    let dir = tempfile::tempdir().unwrap();
    let store = TestStore::default();
    let (db, vault) = provision(&dir, &store);
    drop(vault);
    let original = metadata(&db);
    let conn = Connection::open(&db).unwrap();
    for slot in ["kek_tier", "vault_id", "kek_wrapped"] {
        let removed = conn
            .execute("DELETE FROM meta WHERE key=?1", [slot])
            .unwrap();
        assert_eq!(removed, 1);
        assert!(matches!(
            refused_open(&db, &store),
            GuardError::Crypto(message) if message == "incomplete vault metadata"
        ));
        assert!(store.take_attempts().is_empty());
        conn.execute(
            "INSERT INTO meta (key,value) VALUES (?1,?2)",
            [slot, original[slot].as_str()],
        )
        .unwrap();
    }
    let reopened = GuardCore::new_with_keystore(db, &store, "retry").unwrap();
    assert_probe(&reopened);
}

#[test]
fn surviving_wrap_prevents_stale_handle_writes_without_tier_and_sentinel() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("vault.db").to_str().unwrap().to_owned();
    let stale = GuardCore::new_with_key(db.clone(), rand::random()).unwrap();
    let store = TestStore::default();
    let vault = GuardCore::reprovision(db.clone(), &store).unwrap();
    vault.meta_set("probe".into(), "original".into()).unwrap();
    let conn = Connection::open(&db).unwrap();
    assert_eq!(
        conn.execute("DELETE FROM meta WHERE key IN ('kek_tier','kek_check')", [])
            .unwrap(),
        2
    );
    let before = metadata(&db);
    assert!(before.contains_key("kek_wrapped"));
    assert!(matches!(
        stale.meta_delete("probe".into()),
        Err(GuardError::Crypto(_))
    ));
    assert!(matches!(stale.mark_wiped(), Err(GuardError::Crypto(_))));
    assert!(metadata(&db) == before);
}

#[test]
fn tier_cleanup_failure_rolls_back_the_entire_transition() {
    let dir = tempfile::tempdir().unwrap();
    let store = TestStore::default();
    let (db, vault) = provision(&dir, &store);
    vault.set_unlock_tier(&store, KeyTier::Biometric).unwrap();
    let original = metadata(&db);
    let conn = Connection::open(&db).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER keep_bio BEFORE DELETE ON meta WHEN OLD.key='kek_bio_wrapped'
         BEGIN SELECT RAISE(ABORT, 'fixture'); END;",
    )
    .unwrap();
    for tier in [KeyTier::DeviceUnlock, KeyTier::DomainSso] {
        assert!(matches!(
            vault.set_unlock_tier(&store, tier),
            Err(GuardError::Database(_))
        ));
        assert!(metadata(&db) == original);
    }
    drop(vault);
    store.fail_next(SecureStoreError::Invalidated);
    assert!(matches!(refused_open(&db, &store), GuardError::Database(_)));
    assert_eq!(
        store.take_attempts(),
        [KeyTier::Biometric, KeyTier::DeviceUnlock]
    );
    let reopened = GuardCore::new_with_keystore(db, &store, "retry").unwrap();
    assert_probe(&reopened);
}

#[test]
fn missing_or_corrupt_sentinel_blocks_persistent_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let store = TestStore::default();
    let (db, vault) = provision(&dir, &store);
    vault.set_unlock_tier(&store, KeyTier::Biometric).unwrap();
    drop(vault);

    let conn = Connection::open(&db).unwrap();
    for mutation in [
        // Valid ciphertext under the right key, but the wrong plaintext.
        "UPDATE meta SET value = (SELECT value FROM meta WHERE key = 'ss:probe')
         WHERE key = 'kek_check'",
        "UPDATE meta SET value = 'broken!' WHERE key = 'kek_check'",
        "DELETE FROM meta WHERE key = 'kek_check'",
    ] {
        assert_eq!(conn.execute(mutation, []).unwrap(), 1);
        store.fail_next(SecureStoreError::Unavailable);
        assert!(matches!(
            refused_open(&db, &store),
            GuardError::Crypto(message) if message == "keystore key mismatch"
        ));
        assert_eq!(
            store.take_attempts(),
            [KeyTier::Biometric, KeyTier::DeviceUnlock]
        );
    }
}

#[test]
fn cancellation_and_backend_failure_never_downgrade_or_expose_diagnostics() {
    let dir = tempfile::tempdir().unwrap();
    let store = TestStore::default();
    let (db, vault) = provision(&dir, &store);
    vault.set_unlock_tier(&store, KeyTier::Biometric).unwrap();
    drop(vault);

    store.fail_next(SecureStoreError::Cancelled);
    assert!(matches!(
        refused_open(&db, &store),
        GuardError::BiometricCancelled
    ));
    assert_eq!(store.take_attempts(), [KeyTier::Biometric]);

    let failure = SecureStoreError::Failed("fixture diagnostic marker".into());
    assert!(failure.to_string() == "secure store backend error");
    assert!(format!("{failure:?}") == "secure store backend error");
    store.fail_next(failure);
    let error = refused_open(&db, &store);
    assert_eq!(store.take_attempts(), [KeyTier::Biometric]);
    assert!(
        matches!(&error, GuardError::Crypto(message) if message == "secure store backend error")
    );
    assert!(error.to_string() == "crypto: secure store backend error");
    assert!(format!("{error:?}") == r#"Crypto("secure store backend error")"#);

    let reopened = GuardCore::new_with_keystore(db, &store, "retry").unwrap();
    assert_eq!(store.take_attempts(), [KeyTier::Biometric]);
    assert_probe(&reopened);
}
