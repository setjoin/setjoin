use guard_core::{GuardCore, PushApprovalAssertion};

#[test]
fn test_guard_core_new_and_list_accounts() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("guard.db").to_string_lossy().to_string();

    let core = GuardCore::new_with_key(db_path, [0x42u8; 32])
        .expect("GuardCore::new_with_key should succeed");

    // On a fresh DB, list_accounts should return an empty vector
    let accounts = core.list_accounts().expect("list_accounts");
    assert!(accounts.is_empty(), "fresh DB should have 0 accounts");

    // get_or_create_ecdh_public_key should return a non-empty DER
    let pk_der = core
        .get_or_create_ecdh_public_key()
        .expect("get_or_create_ecdh_public_key");
    assert!(!pk_der.is_empty(), "public key DER must not be empty");
}

// The registration key the device POSTs to /auth/device/register must be the
// raw 65-byte uncompressed SEC1 point (0x04‖X‖Y) hex, NOT the SPKI/DER that
// get_or_create_ecdh_public_key returns — the server's EncryptECIES parses it
// with ecdh.P256().NewPublicKey (raw-65 only) and does no DER→raw65 conversion.
#[test]
fn test_push_registration_public_key_is_raw65_sec1() {
    use p256::pkcs8::DecodePublicKey;

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("guard.db").to_string_lossy().to_string();
    let core = GuardCore::new_with_key(db_path, [0x42u8; 32]).unwrap();

    let hex1 = core.push_registration_public_key_hex().unwrap();
    let raw = (0..hex1.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex1[i..i + 2], 16).unwrap())
        .collect::<Vec<u8>>();

    assert_eq!(raw.len(), 65, "must be a raw 65-byte SEC1 point");
    assert_eq!(raw[0], 0x04, "must be uncompressed (0x04 prefix)");

    // The raw-65 form must describe the SAME key the DER getter returns, and be
    // a valid P-256 point the server's ecdh.P256().NewPublicKey would accept.
    let from_raw = p256::PublicKey::from_sec1_bytes(&raw).expect("valid uncompressed point");
    let from_der =
        p256::PublicKey::from_public_key_der(&core.get_or_create_ecdh_public_key().unwrap())
            .unwrap();
    assert_eq!(
        from_raw, from_der,
        "raw65 and DER must be the same public key"
    );

    // Stable across calls (same persisted private key).
    assert_eq!(hex1, core.push_registration_public_key_hex().unwrap());
}

#[test]
fn test_push_approval_accepts_one_closed_assertion_record() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("guard.db").to_string_lossy().to_string();
    let core = GuardCore::new_with_key(db_path, [0x42u8; 32]).unwrap();
    let assertion = PushApprovalAssertion {
        nonce: "nonce-1".to_string(),
        code: "123456".to_string(),
        device_id: 7,
        user_id: 11,
        session_id: "session-1".to_string(),
        issued_at: 1_700_000_000,
        expires_at: 1_700_000_120,
    };

    let missing_key = core.sign_push_approval(assertion.clone()).unwrap_err();
    assert!(missing_key.to_string().contains("no push device key"));

    core.get_or_create_ecdh_public_key().unwrap();
    let signature = core.sign_push_approval(assertion).unwrap();
    assert_eq!(URL_SAFE_NO_PAD.decode(signature).unwrap().len(), 64);
}

#[test]
fn test_secure_store_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("guard.db").to_string_lossy().to_string();

    let core = GuardCore::new_with_key(db_path, [0x42u8; 32])
        .expect("GuardCore::new_with_key should succeed");

    // Absent key returns None.
    assert_eq!(core.meta_get("token".to_string()).unwrap(), None);

    // Set then get round-trips.
    core.meta_set("token".to_string(), "abc123".to_string())
        .unwrap();
    assert_eq!(
        core.meta_get("token".to_string()).unwrap(),
        Some("abc123".to_string())
    );

    // Overwrite.
    core.meta_set("token".to_string(), "xyz789".to_string())
        .unwrap();
    assert_eq!(
        core.meta_get("token".to_string()).unwrap(),
        Some("xyz789".to_string())
    );

    // Delete clears it.
    core.meta_delete("token".to_string()).unwrap();
    assert_eq!(core.meta_get("token".to_string()).unwrap(), None);
}

#[test]
fn test_secure_store_does_not_collide_with_internal_meta() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("guard.db").to_string_lossy().to_string();

    let core = GuardCore::new_with_key(db_path, [0x42u8; 32])
        .expect("GuardCore::new_with_key should succeed");

    // Establish the ECDH key (writes meta 'ecdh_sk_enc') and a secure-store value.
    let pk1 = core.get_or_create_ecdh_public_key().unwrap();
    core.meta_set("kdf_params".to_string(), "user-value".to_string())
        .unwrap();

    // The user's 'kdf_params' secure-store entry is namespaced and must NOT
    // clobber the internal KDF params or the ECDH key.
    assert_eq!(
        core.meta_get("kdf_params".to_string()).unwrap(),
        Some("user-value".to_string())
    );
    let pk2 = core.get_or_create_ecdh_public_key().unwrap();
    assert_eq!(pk1, pk2, "ECDH key must survive secure-store writes");
}

// The vault is a plaintext SQLite file; metadata must be column-encrypted so an
// attacker with the file can't enumerate which services a user holds 2FA for.
#[test]
fn test_totp_metadata_encrypted_at_rest() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("guard.db").to_string_lossy().to_string();

    let core = GuardCore::new_with_key(db_path.clone(), [0x42u8; 32]).unwrap();
    core.add_totp_account(
        "otpauth://totp/AcmeBankXYZ:alice@example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=AcmeBankXYZ".to_string(),
    )
    .unwrap();

    // The API still returns cleartext label/issuer.
    let accts = core.list_accounts().unwrap();
    assert_eq!(accts.len(), 1);
    assert_eq!(accts[0].issuer, "AcmeBankXYZ");
    assert_eq!(accts[0].label, "AcmeBankXYZ:alice@example.com");
    drop(core);

    // ...but the cleartext issuer must NOT appear anywhere in the raw file/WAL.
    let mut disk = std::fs::read(&db_path).unwrap();
    for ext in ["-wal", "-shm"] {
        if let Ok(extra) = std::fs::read(format!("{db_path}{ext}")) {
            disk.extend(extra);
        }
    }
    assert!(
        !disk.windows(11).any(|w| w == b"AcmeBankXYZ"),
        "issuer must be column-encrypted at rest, not cleartext"
    );
}
