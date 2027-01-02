use guard_core::totp::parser::parse_otpauth_uri;

#[test]
fn test_parse_otpauth_uri_label() {
    // Base32 secret must be >= 128 bits (16 bytes, ~26 base32 chars).
    // JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP = 32 base32 chars = 160 bits.
    let uri = "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Example";
    let parsed = parse_otpauth_uri(uri).expect("should parse valid URI");
    assert_eq!(parsed.label, "Example:alice@example.com");
    assert_eq!(parsed.issuer, "Example");
}

#[test]
fn generation_enforces_the_minimum_seed_length_after_construction() {
    use guard_core::{totp::engine, GuardError};

    let mut totp = totp_rs::TOTP::new(
        totp_rs::Algorithm::SHA256,
        6,
        1,
        30,
        rand::random::<[u8; 16]>().to_vec(),
        None,
        "fixture".into(),
    )
    .unwrap();
    assert!(engine::generate(&totp).is_ok());
    for len in [15, 0] {
        totp.secret.truncate(len);
        assert!(matches!(
            engine::generate(&totp),
            Err(GuardError::InvalidUri(_))
        ));
    }
}

#[test]
fn invalid_periods_are_rejected_before_storage_and_generation() {
    use guard_core::{totp::engine, GuardCore, GuardError};

    let vault = GuardCore::new_with_key(":memory:".into(), rand::random()).unwrap();
    let mut totp = totp_rs::TOTP::new(
        totp_rs::Algorithm::SHA256,
        6,
        1,
        30,
        rand::random::<[u8; 32]>().to_vec(),
        None,
        "fixture".into(),
    )
    .unwrap();
    let uri = format!("otpauth://totp/fixture?secret={}", totp.get_secret_base32());
    for step in [0, u64::from(u32::MAX) + 1, u64::MAX] {
        assert!(matches!(
            vault.add_totp_account(format!("{uri}&period={step}")),
            Err(GuardError::InvalidUri(_))
        ));
        totp.step = step;
        assert!(matches!(
            engine::generate(&totp),
            Err(GuardError::InvalidUri(_))
        ));
    }
    assert!(vault.list_accounts().unwrap().is_empty());
    totp.step = u64::from(u32::MAX);
    assert_eq!(engine::generate(&totp).unwrap().period, u32::MAX);
    totp.digits = usize::MAX;
    assert!(matches!(
        engine::generate(&totp),
        Err(GuardError::InvalidUri(_))
    ));
}
