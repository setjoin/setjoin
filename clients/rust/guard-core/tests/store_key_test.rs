use guard_core::{GuardCore, GuardError};

#[test]
fn first_store_key_pins_the_root_across_handles_and_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("guard.db").to_string_lossy().into_owned();
    let root = rand::random();
    let owner = GuardCore::new_with_key(path.clone(), root).unwrap();
    let other = GuardCore::new_with_key(path.clone(), rand::random()).unwrap();

    let mail = owner.provision_store_key("mail").unwrap();
    assert!(matches!(
        other.provision_store_key("mail"),
        Err(GuardError::Crypto(_))
    ));
    assert!(matches!(other.mark_wiped(), Err(GuardError::Crypto(_))));
    drop(other);
    drop(owner);

    let reopened = GuardCore::new_with_key(path, root).unwrap();
    assert!(mail == reopened.provision_store_key("mail").unwrap());
}

#[test]
fn test_provision_store_key_deterministic_and_distinct() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("guard.db").to_string_lossy().to_string();
    let gc = GuardCore::new_with_key(db_path, [0x42u8; 32]).expect("open guard");

    let k_mail = gc.provision_store_key("mail").expect("mail key");
    let k_drive = gc.provision_store_key("drive").expect("drive key");

    assert_eq!(k_mail.len(), 32, "key must be 32 bytes");
    assert_eq!(k_drive.len(), 32, "key must be 32 bytes");
    assert_ne!(
        k_mail, k_drive,
        "distinct app_keys must yield distinct store keys"
    );

    // Deterministic: same app_key → same derived key.
    let k_mail2 = gc.provision_store_key("mail").expect("mail key again");
    assert_eq!(k_mail, k_mail2, "provision must be deterministic");
}
