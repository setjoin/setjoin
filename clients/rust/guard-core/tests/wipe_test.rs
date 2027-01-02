use guard_core::GuardCore;

// Remote wipe must IRREVERSIBLY destroy the vault secrets AND latch durably
// across a reopen — a force-quit + relaunch must not resurrect access.
//
// Regression guard for the C2 MAM wipe bug: mark_wiped() must irreversibly
// destroy the vault secrets AND persist the durable 'wiped' latch across a
// reopen so a force-quit + relaunch cannot resurrect access.
#[test]
fn test_remote_wipe_destroys_secrets_and_is_durable() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("guard.db").to_string_lossy().to_string();

    // ── Populate secrets, then wipe ──
    {
        let core = GuardCore::new_with_key(db_path.clone(), [0x42u8; 32]).unwrap();
        core.add_totp_account(
            "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Example".to_string(),
        )
        .unwrap();
        core.meta_set("ss:mam:hmac_secret".to_string(), "super-secret".to_string())
            .unwrap();
        let pk = core.get_or_create_ecdh_public_key().unwrap();
        assert!(!pk.is_empty());

        assert_eq!(core.list_accounts().unwrap().len(), 1);
        assert_eq!(
            core.meta_get("ss:mam:hmac_secret".to_string()).unwrap(),
            Some("super-secret".to_string())
        );
        assert!(!core.is_wiped());

        core.mark_wiped().expect("mark_wiped");

        // Secrets are gone immediately and the latch is set.
        assert!(
            core.is_wiped(),
            "is_wiped must be true right after mark_wiped"
        );
        assert!(
            core.list_accounts().unwrap().is_empty(),
            "TOTP seeds must be destroyed by the wipe"
        );
        assert_eq!(
            core.meta_get("ss:mam:hmac_secret".to_string()).unwrap(),
            None,
            "secure-store secret must be destroyed by the wipe"
        );
    } // drop → simulate app exit / force-quit

    // ── Reopen the SAME db: Model M refuses with GuardError::Wiped, secrets stay gone ──
    assert!(
        matches!(
            GuardCore::new_with_key(db_path.clone(), [0x42u8; 32]),
            Err(guard_core::GuardError::Wiped)
        ),
        "wipe latch must refuse reopen (a force-quit must not defeat the wipe)"
    );
    {
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        let totp_count: i64 = raw
            .query_row("SELECT COUNT(*) FROM totp_accounts", [], |r| r.get(0))
            .unwrap();
        let ss_count: i64 = raw
            .query_row("SELECT COUNT(*) FROM meta WHERE key LIKE 'ss:%'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(totp_count, 0, "secrets must stay gone after wipe");
        assert_eq!(ss_count, 0, "secure-store rows must stay gone after wipe");
        raw.execute("DELETE FROM meta WHERE key='wiped'", [])
            .unwrap();
    }

    // ── After clearing the wipe latch on re-enrolment, reopen succeeds cleanly ──
    {
        let core = GuardCore::new_with_key(db_path, [0x42u8; 32]).unwrap();
        assert!(!core.is_wiped(), "a cleared latch must survive a reopen");
        assert!(core.list_accounts().unwrap().is_empty());
    }
}

// A logical DELETE on a WAL SQLite DB leaves the ciphertext on free pages and in
// the -wal until overwritten, so a disk image taken after a "remote wipe" could
// recover it. mark_wiped must scrub it: secure_delete zeroes the freed rows,
// VACUUM rebuilds the file, and wal_checkpoint(TRUNCATE) drops the -wal frames.
// This asserts the actual at-rest seed ciphertext bytes are gone from the file.
#[test]
fn test_wipe_scrubs_ciphertext_from_disk() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("guard.db").to_string_lossy().to_string();

    let seed_blob: Vec<u8> = {
        let core = GuardCore::new_with_key(db_path.clone(), [0x42u8; 32]).unwrap();
        core.add_totp_account(
            "otpauth://totp/Bank:alice@bank.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Bank".to_string(),
        )
        .unwrap();
        core.meta_set("ss:probe".to_string(), "secret-store-marker".to_string())
            .unwrap();
        // Capture the encrypted seed exactly as stored — these bytes must not survive.
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        // SQLite permits a NULL key in this TEXT PRIMARY KEY rowid table.
        raw.execute(
            "INSERT INTO meta (key,value) SELECT NULL,seed_enc FROM totp_accounts",
            [],
        )
        .unwrap();
        raw.query_row("SELECT seed_enc FROM totp_accounts LIMIT 1", [], |r| {
            r.get(0)
        })
        .unwrap()
    };
    assert!(seed_blob.len() >= 28, "seed ciphertext must be nonce+ct");

    {
        let core = GuardCore::new_with_key(db_path.clone(), [0x42u8; 32]).unwrap();
        core.mark_wiped().expect("mark_wiped");
    } // drop → close the connection

    let mut disk = std::fs::read(&db_path).unwrap();
    for ext in ["-wal", "-shm"] {
        if let Ok(extra) = std::fs::read(format!("{db_path}{ext}")) {
            disk.extend(extra);
        }
    }
    let survived = disk
        .windows(seed_blob.len())
        .any(|w| w == seed_blob.as_slice());
    assert!(
        !survived,
        "encrypted TOTP seed must be scrubbed from disk after wipe (secure_delete + VACUUM + WAL truncate)"
    );
}
