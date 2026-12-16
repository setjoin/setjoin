//! Stored password formats through the public verification API.
use setjoin_authz::password::{hash, standard_upgrade, verify};
use setjoin_config_secret::CryptoProfile;

#[test]
fn supported_storage_profiles_round_trip_and_reject_mismatches() {
    for profile in [
        CryptoProfile::Standard,
        CryptoProfile::Smx,
        CryptoProfile::Hybrid,
    ] {
        let stored = hash("fixture-password", profile).unwrap();
        let prefix = if matches!(profile, CryptoProfile::Standard) {
            "$2a$10$"
        } else {
            "$sm3$100000$"
        };
        assert!(stored.starts_with(prefix));
        assert!(verify(&stored, "fixture-password"));
        assert!(!verify(&stored, "not-the-fixture"));
        assert!(standard_upgrade(&stored, "fixture-password").is_none());
    }
}

#[test]
fn malformed_and_incomplete_storage_is_refused() {
    for stored in [
        "",
        "invalid",
        "$sm3$0$YQ$YQ",
        "$sm3$1$$YQ",
        "$sm3$1$YQ$",
        "$sm3$1$YQ",
        "$sm3$1$?$YQ",
    ] {
        assert!(!verify(stored, "fixture-password"));
    }
}

#[test]
fn existing_low_work_factors_upgrade_to_the_standard_cost() {
    use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
    let plain = "fixture-password";
    let bcrypt = bcrypt::hash(plain, 4).unwrap();
    let mut derived = [0u8; 32];
    let salt = b"stored-format-test";
    pbkdf2::pbkdf2_hmac::<sm3::Sm3>(plain.as_bytes(), salt, 1000, &mut derived);
    let sm3 = [
        "",
        "sm3",
        "1000",
        &STANDARD_NO_PAD.encode(salt),
        &STANDARD_NO_PAD.encode(derived),
    ]
    .join("$");
    for old in [bcrypt, sm3] {
        assert!(verify(&old, plain));
        let replaced = standard_upgrade(&old, plain).unwrap();
        assert!(replaced.starts_with("$2a$10$"));
        assert!(verify(&replaced, plain));
    }
}
