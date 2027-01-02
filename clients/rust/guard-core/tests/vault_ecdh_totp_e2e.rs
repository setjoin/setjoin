use guard_core::offline_posture_guard::{
    Access, Actor, Attestation, Binding, Denial, Live, OfflinePostureGuard, Platform, Policy,
};
use guard_core::{db::store, GuardCore, GuardError};
use hkdf::Hkdf;
use p256::elliptic_curve::{sec1::ToSec1Point, Generate};
use p256::{PublicKey, SecretKey};
use sha2::Sha256;
use totp_rs::{Algorithm, TOTP};

fn authenticator() -> TOTP {
    TOTP::new(
        Algorithm::SHA256,
        8,
        1,
        45,
        rand::random::<[u8; 32]>().to_vec(),
        Some("Fixture".into()),
        "device".into(),
    )
    .unwrap()
}

// Send to the public point a native device would actually register. The store
// helper emits the same nonce || ciphertext || tag suffix as the push wire.
fn push_payload(registration: &str, message: &[u8]) -> Vec<u8> {
    let point = hex::decode(registration).unwrap();
    assert_eq!(point.len(), 65);
    assert_eq!(point[0], 4);
    let recipient = PublicKey::from_sec1_bytes(&point).unwrap();
    let ephemeral = SecretKey::generate();
    let shared = p256::ecdh::diffie_hellman(ephemeral.to_nonzero_scalar(), recipient.as_affine());
    let mut key = [0; 32];
    Hkdf::<Sha256>::new(None, shared.raw_secret_bytes())
        .expand(b"push-challenge", &mut key)
        .unwrap();
    let mut wire = ephemeral
        .public_key()
        .to_sec1_point(false)
        .as_bytes()
        .to_vec();
    wire.extend(store::encrypt(&key, message).unwrap());
    wire
}

#[test]
fn wrong_root_cannot_read_accounts_or_replace_the_persisted_push_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db").to_string_lossy().into_owned();
    let root = rand::random();
    let vault = GuardCore::new_with_key(path.clone(), root).unwrap();
    let totp = authenticator();
    let id = vault.add_totp_account(totp.get_url()).unwrap();
    let registration = vault.push_registration_public_key_hex().unwrap();
    let payload = push_payload(&registration, b"fixture");
    vault
        .meta_set("ecdh_sk_enc".into(), "marker".into())
        .unwrap();
    let mail = vault.provision_store_key("mail").unwrap();
    assert!(mail != vault.provision_store_key("drive").unwrap());
    drop(vault);

    // The raw-key constructor skips the keystore sentinel. Each encrypted
    // read must still fail, including the lazy get-or-create path.
    let wrong = GuardCore::new_with_key(path.clone(), rand::random()).unwrap();
    assert!(matches!(wrong.list_accounts(), Err(GuardError::Crypto(_))));
    assert!(matches!(
        wrong.generate_totp(id.clone()),
        Err(GuardError::Crypto(_))
    ));
    assert!(matches!(
        wrong.meta_get("ecdh_sk_enc".into()),
        Err(GuardError::Crypto(_))
    ));
    assert!(matches!(
        wrong.get_or_create_ecdh_public_key(),
        Err(GuardError::Crypto(_))
    ));
    drop(wrong);

    let reopened = GuardCore::new_with_key(path, root).unwrap();
    assert!(mail == reopened.provision_store_key("mail").unwrap());
    assert_eq!(
        reopened.push_registration_public_key_hex().unwrap(),
        registration
    );
    assert_eq!(reopened.decrypt_push_challenge(payload).unwrap(), "fixture");
    assert_eq!(
        reopened.meta_get("ecdh_sk_enc".into()).unwrap().as_deref(),
        Some("marker")
    );
    let accounts = reopened.list_accounts().unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].id, id);
    assert_eq!(accounts[0].label, "Fixture:device");
    let generated = reopened.generate_totp(id).unwrap();
    assert_eq!(generated.period, 45);
    assert!(generated.valid_until > 0);
    assert_eq!(generated.valid_until % 45, 0);
    // Sample the reported interval so a rollover during the test is harmless.
    assert!(generated.code == totp.generate((generated.valid_until - 1) as u64));
}

#[test]
fn wrong_root_cannot_mutate_or_wipe_an_unwrapped_vault() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db").to_string_lossy().into_owned();
    let vault = GuardCore::new_with_key(path.clone(), rand::random()).unwrap();
    let wrong = GuardCore::new_with_key(path, rand::random()).unwrap();

    vault.meta_set("probe".into(), "original".into()).unwrap();
    assert!(matches!(
        wrong.meta_set("probe".into(), "replacement".into()),
        Err(GuardError::Crypto(_))
    ));
    assert!(matches!(
        wrong.meta_delete("probe".into()),
        Err(GuardError::Crypto(_))
    ));
    assert_eq!(
        vault.meta_get("probe".into()).unwrap().as_deref(),
        Some("original")
    );
    vault.meta_delete("probe".into()).unwrap();
    assert!(matches!(
        wrong.provision_store_key("mail"),
        Err(GuardError::Crypto(_))
    ));

    let id = vault.add_totp_account(authenticator().get_url()).unwrap();
    assert!(matches!(
        wrong.remove_account(id.clone()),
        Err(GuardError::Crypto(_))
    ));
    vault.generate_totp(id.clone()).unwrap();
    vault.remove_account(id).unwrap();

    let registration = vault.push_registration_public_key_hex().unwrap();
    assert!(matches!(wrong.mark_wiped(), Err(GuardError::Crypto(_))));
    assert!(!vault.is_wiped());
    assert_eq!(
        vault.push_registration_public_key_hex().unwrap(),
        registration
    );
}

#[test]
fn failed_first_write_does_not_pin_the_raw_root() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db").to_string_lossy().into_owned();
    let first = GuardCore::new_with_key(path.clone(), rand::random()).unwrap();
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER reject_value BEFORE INSERT ON meta WHEN NEW.key='ss:probe'
         BEGIN SELECT RAISE(ABORT, 'fixture'); END;",
    )
    .unwrap();
    assert!(matches!(
        first.meta_set("probe".into(), "value".into()),
        Err(GuardError::Database(_))
    ));
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM meta", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0);
    let second = GuardCore::new_with_key(path, rand::random()).unwrap();
    second.get_or_create_ecdh_public_key().unwrap();
    assert!(matches!(first.mark_wiped(), Err(GuardError::Crypto(_))));
}

#[test]
fn mixed_raw_roots_cannot_claim_or_wipe_legacy_values() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db").to_string_lossy().into_owned();
    let roots = [rand::random(), rand::random()];
    let conn = rusqlite::Connection::open(&path).unwrap();
    guard_core::db::schema::apply_migrations(&conn).unwrap();
    store::meta_set(&conn, &roots[0], "first", "one").unwrap();
    store::meta_set(&conn, &roots[1], "second", "two").unwrap();
    for root in roots {
        let vault = GuardCore::new_with_key(path.clone(), root).unwrap();
        assert!(matches!(
            vault.meta_set("probe".into(), "replacement".into()),
            Err(GuardError::Crypto(_))
        ));
        assert!(matches!(vault.mark_wiped(), Err(GuardError::Crypto(_))));
    }
    for (root, name, value) in [(roots[0], "first", "one"), (roots[1], "second", "two")] {
        assert_eq!(
            store::meta_get(&conn, &root, name).unwrap().as_deref(),
            Some(value)
        );
    }
}

#[test]
fn legacy_vault_checks_each_encrypted_column_before_claim_or_wipe() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db").to_string_lossy().into_owned();
    let root = rand::random();
    let other = rand::random();
    let vault = GuardCore::new_with_key(path.clone(), root).unwrap();
    let conn = rusqlite::Connection::open(path).unwrap();
    let populate = |foreign: Option<&str>| {
        let key = |field: &str| {
            if Some(field) == foreign {
                &other
            } else {
                &root
            }
        };
        conn.execute(
            "INSERT OR REPLACE INTO totp_accounts (id,label,issuer,seed_enc,uri_enc)
             VALUES ('account',?1,?2,?3,?4)",
            rusqlite::params![
                store::enc_text(&root, "label").unwrap(),
                store::enc_text(key("issuer"), "issuer").unwrap(),
                store::encrypt(key("seed_enc"), b"seed").unwrap(),
                store::encrypt(key("uri_enc"), b"uri").unwrap(),
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO vault_items (id,kind,data_enc) VALUES ('item',?1,?2)",
            rusqlite::params![
                store::enc_text(key("kind"), "kind").unwrap(),
                store::encrypt(&root, b"data").unwrap(),
            ],
        )
        .unwrap();
    };
    for field in ["issuer", "seed_enc", "uri_enc", "kind"] {
        populate(Some(field));
        assert!(matches!(
            vault.provision_store_key("mail"),
            Err(GuardError::Crypto(_))
        ));
        assert!(matches!(vault.mark_wiped(), Err(GuardError::Crypto(_))));
    }
    populate(None);
    vault.provision_store_key("mail").unwrap();
    assert_eq!(vault.list_accounts().unwrap().len(), 1);
}

#[test]
fn malformed_storage_types_are_neither_absent_nor_replaceable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db").to_string_lossy().into_owned();
    let vault = GuardCore::new_with_key(path.clone(), rand::random()).unwrap();
    let id = vault.add_totp_account(authenticator().get_url()).unwrap();
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute_batch(
        "INSERT INTO meta (key,value) VALUES ('ecdh_sk_enc','bad'), ('ss:probe',X'FF');
         UPDATE totp_accounts SET uri_enc='bad';",
    )
    .unwrap();
    assert!(matches!(
        vault.get_or_create_ecdh_public_key(),
        Err(GuardError::Database(_))
    ));
    let stored: String = conn
        .query_row("SELECT value FROM meta WHERE key='ecdh_sk_enc'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(stored, "bad");
    assert!(matches!(
        vault.meta_get("probe".into()),
        Err(GuardError::Database(_))
    ));
    assert!(matches!(
        vault.generate_totp(id),
        Err(GuardError::Database(_))
    ));
}

#[test]
fn wipe_latch_blocks_surviving_secrets_on_an_open_handle() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db").to_string_lossy().into_owned();
    let vault = GuardCore::new_with_key(path.clone(), rand::random()).unwrap();
    let id = vault.add_totp_account(authenticator().get_url()).unwrap();
    vault.meta_set("probe".into(), "marker".into()).unwrap();
    let wire = push_payload(
        &vault.push_registration_public_key_hex().unwrap(),
        b"fixture",
    );
    let assertion = guard_core::PushApprovalAssertion {
        nonce: "fixture".into(),
        code: "123456".into(),
        device_id: 7,
        user_id: 11,
        session_id: "session-1".into(),
        issued_at: 100,
        expires_at: 200,
    };
    vault.sign_push_approval(assertion.clone()).unwrap();
    assert_eq!(
        vault.decrypt_push_challenge(wire.clone()).unwrap(),
        "fixture"
    );

    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute("INSERT INTO meta (key,value) VALUES ('wiped',X'00')", [])
        .unwrap();
    assert!(vault.is_wiped());
    assert!(vault.meta_get("probe".into()).unwrap().is_none());
    assert!(vault.list_accounts().unwrap().is_empty());
    assert!(matches!(vault.generate_totp(id), Err(GuardError::NotFound)));
    assert!(matches!(
        vault.decrypt_push_challenge(wire),
        Err(GuardError::Crypto(_))
    ));
    assert!(matches!(
        vault.sign_push_approval(assertion),
        Err(GuardError::Wiped)
    ));
    assert!(matches!(vault.clear_wiped(), Err(GuardError::Wiped)));
    assert!(vault.is_wiped());
    vault.mark_wiped().unwrap();
    vault.clear_wiped().unwrap();
    assert!(!vault.is_wiped());
    assert!(vault.meta_get("probe".into()).unwrap().is_none());
}

#[test]
fn wipe_failure_preserves_factors_and_retry_closes_open_handles() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db").to_string_lossy().into_owned();
    let root = rand::random();
    let vault = GuardCore::new_with_key(path.clone(), root).unwrap();
    let other = GuardCore::new_with_key(path.clone(), root).unwrap();
    let uri = authenticator().get_url();
    let id = vault.add_totp_account(uri.clone()).unwrap();
    let registration = vault.push_registration_public_key_hex().unwrap();
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER reject_latch BEFORE INSERT ON meta WHEN NEW.key='wiped'
         BEGIN SELECT RAISE(ABORT, 'fixture'); END;",
    )
    .unwrap();
    assert!(matches!(vault.mark_wiped(), Err(GuardError::Database(_))));
    assert!(!vault.is_wiped());
    vault.generate_totp(id).unwrap();
    assert_eq!(
        vault.push_registration_public_key_hex().unwrap(),
        registration
    );
    conn.execute_batch("DROP TRIGGER reject_latch").unwrap();
    vault.mark_wiped().unwrap();
    for handle in [&vault, &other] {
        assert!(handle.is_wiped());
        assert!(matches!(
            handle.provision_store_key("mail"),
            Err(GuardError::Wiped)
        ));
        assert!(matches!(
            handle.add_totp_account(uri.clone()),
            Err(GuardError::Wiped)
        ));
        assert!(matches!(
            handle.meta_set("probe".into(), "value".into()),
            Err(GuardError::Wiped)
        ));
        assert!(matches!(
            handle.get_or_create_ecdh_public_key(),
            Err(GuardError::Wiped)
        ));
    }
    vault.mark_wiped().unwrap();
    assert!(vault.list_accounts().unwrap().is_empty());
    assert!(vault.meta_get("probe".into()).unwrap().is_none());
}

#[test]
fn push_rejects_a_different_recipient_truncation_and_a_modified_tag() {
    let vault = GuardCore::new_with_key(":memory:".into(), rand::random()).unwrap();
    let other = GuardCore::new_with_key(":memory:".into(), rand::random()).unwrap();
    let registration = vault.push_registration_public_key_hex().unwrap();
    let wire = push_payload(&registration, b"fixture");
    other.get_or_create_ecdh_public_key().unwrap();
    assert!(matches!(
        other.decrypt_push_challenge(wire.clone()),
        Err(GuardError::Crypto(_))
    ));
    let mut modified = wire.clone();
    *modified.last_mut().unwrap() ^= 1;
    for invalid in [wire[..65 + 12 + 15].to_vec(), modified] {
        assert!(matches!(
            vault.decrypt_push_challenge(invalid),
            Err(GuardError::Crypto(_))
        ));
    }
    assert_eq!(vault.decrypt_push_challenge(wire).unwrap(), "fixture");
}

#[test]
fn wipe_removes_both_factors_and_blocks_reopen_even_with_the_original_root() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db").to_string_lossy().into_owned();
    let root = rand::random();
    let vault = GuardCore::new_with_key(path.clone(), root).unwrap();
    let id = vault.add_totp_account(authenticator().get_url()).unwrap();
    let wire = push_payload(
        &vault.push_registration_public_key_hex().unwrap(),
        b"fixture",
    );
    vault.generate_totp(id.clone()).unwrap();
    assert_eq!(
        vault.decrypt_push_challenge(wire.clone()).unwrap(),
        "fixture"
    );

    vault.mark_wiped().unwrap();
    assert!(vault.is_wiped());
    assert!(vault.list_accounts().unwrap().is_empty());
    assert!(matches!(vault.generate_totp(id), Err(GuardError::NotFound)));
    assert!(matches!(
        vault.decrypt_push_challenge(wire),
        Err(GuardError::Crypto(_))
    ));
    drop(vault);
    assert!(matches!(
        GuardCore::new_with_key(path, root),
        Err(GuardError::Wiped)
    ));
}

const BINDING: Binding = Binding {
    tenant_id: 1,
    owner: 2,
    user_generation: 3,
    device_id: 4,
    enrollment_id: 5,
    enrollment_generation: 6,
    profile_id: 7,
    profile_generation: 8,
    platform: Platform::Windows,
    session_id: [9; 16],
};

fn live(checked_at: i64) -> Live {
    Live {
        binding: BINDING,
        checked_at,
        account_enabled: true,
        enrollment_active: true,
        profile_enabled: true,
        session_revoked: false,
        revocation_watermark: 0,
        password_changed_at: None,
    }
}

fn check(
    guard: &mut OfflinePostureGuard,
    access: Access,
    now: i64,
    authority: Option<Live>,
) -> Result<(), Denial> {
    let actor = Actor {
        tenant_id: Some(BINDING.tenant_id),
        owner: BINDING.owner,
        generation: BINDING.user_generation,
        session_id: BINDING.session_id,
        direct: true,
    };
    let policy = Policy {
        binding: BINDING,
        min_os_version: [12, 0, 0, 0],
        attestation_ttl_secs: 30,
        offline_grace_secs: 10,
    };
    let proof = Attestation {
        binding: BINDING,
        attested_at: 100,
        os_version: policy.min_os_version,
        encrypted: true,
        screen_lock_enabled: true,
        compromised: false,
    };
    guard.evaluate(actor, authority, Some(policy), Some(proof), access, now)
}

#[test]
fn missing_seed_cannot_create_an_account_or_replace_an_existing_one() {
    let vault = GuardCore::new_with_key(":memory:".into(), rand::random()).unwrap();
    let id = vault.add_totp_account(authenticator().get_url()).unwrap();
    assert!(matches!(
        vault.add_totp_account("otpauth://totp/Fixture:device".into()),
        Err(GuardError::InvalidUri(_))
    ));
    let accounts = vault.list_accounts().unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].id, id);
    vault.generate_totp(id).unwrap();
}

#[test]
fn offline_account_removal_requires_live_authority_and_unexpired_grace() {
    let vault = GuardCore::new_with_key(":memory:".into(), rand::random()).unwrap();
    let id = vault.add_totp_account(authenticator().get_url()).unwrap();
    let mut guard = OfflinePostureGuard::new(BINDING, 100, 200).unwrap();

    // Model the host checking each operation before dispatching to GuardCore.
    let remove = |guard: &mut OfflinePostureGuard, now, authority| {
        check(guard, Access::Offline, now, authority)
            .map(|()| vault.remove_account(id.clone()).unwrap())
    };
    assert_eq!(
        remove(&mut guard, 100, Some(live(100))),
        Err(Denial::OfflineExpired)
    );
    check(&mut guard, Access::Online, 100, Some(live(100))).unwrap();
    let mut foreign = live(103);
    foreign.binding.enrollment_generation += 1;
    for (now, authority, denial) in [
        (101, None, Denial::Unavailable),
        (102, Some(live(101)), Denial::Unavailable),
        (103, Some(foreign), Denial::BindingMismatch),
        (110, Some(live(110)), Denial::OfflineExpired),
        (109, Some(live(109)), Denial::InvalidClock),
    ] {
        assert_eq!(remove(&mut guard, now, authority), Err(denial));
    }
    vault.generate_totp(id.clone()).unwrap();
    check(&mut guard, Access::Online, 111, Some(live(111))).unwrap();
    remove(&mut guard, 120, Some(live(120))).unwrap();
    assert!(matches!(vault.generate_totp(id), Err(GuardError::NotFound)));
}

#[test]
fn fresh_authority_cannot_extend_attestation_lifetime() {
    let mut guard = OfflinePostureGuard::new(BINDING, 100, 200).unwrap();
    check(&mut guard, Access::Online, 128, Some(live(128))).unwrap();
    check(&mut guard, Access::Offline, 129, Some(live(129))).unwrap();
    for access in [Access::Offline, Access::Online] {
        assert_eq!(
            check(&mut guard, access, 130, Some(live(130))),
            Err(Denial::InvalidAttestation)
        );
    }
}

#[test]
fn revocation_survives_a_clean_retry_and_online_refresh() {
    let mut guard = OfflinePostureGuard::new(BINDING, 100, 200).unwrap();
    check(&mut guard, Access::Online, 100, Some(live(100))).unwrap();
    check(&mut guard, Access::Offline, 101, Some(live(101))).unwrap();
    let mut revoked = live(101);
    revoked.session_revoked = true;
    assert_eq!(
        check(&mut guard, Access::Offline, 101, Some(revoked)),
        Err(Denial::Revoked)
    );
    for access in [Access::Offline, Access::Online] {
        assert_eq!(
            check(&mut guard, access, 102, Some(live(102))),
            Err(Denial::Revoked)
        );
    }
}
