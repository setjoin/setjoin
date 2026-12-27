#![forbid(unsafe_code)]

use serde_json::json;
use setjoin_config_secret::{
    keyring_from_lookup, ConfigSecretCodec, ConfigSecretError, ConfigSecretKeyring,
};

const ACTIVE: &str = "IDENTITY_CONFIG_SECRET_KEY";
const FALLBACK: &str = "DB_ENCRYPTION_KEY";
const VERSION: &str = "IDENTITY_CONFIG_SECRET_KEY_VERSION";
const RETIRING: &str = "IDENTITY_CONFIG_SECRET_RETIRING_KEYS";
const PROFILE: &str = "CRYPTO_ALGORITHM_PROFILE";
const FIELD: &str = "ldap_sync_token";

fn keyring(settings: &[(&str, &str)]) -> Result<ConfigSecretKeyring, ConfigSecretError> {
    keyring_from_lookup("example.org", |name| {
        settings
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.to_string())
    })
}

fn codec(settings: &[(&str, &str)]) -> Result<ConfigSecretCodec, ConfigSecretError> {
    ConfigSecretCodec::new(keyring(settings)?)
}

fn assert_redacted(error: &ConfigSecretError, marker: &str) {
    for text in [
        error.to_string(),
        format!("{error:?}"),
        format!("{error:#?}"),
    ] {
        assert!(!text.contains(marker), "diagnostic exposed input material");
        assert!(!text.contains(&format!("{:?}", marker.as_bytes())));
    }
}

#[test]
fn debug_output_is_independent_of_active_and_retiring_material() {
    let diagnostics = |active: &str, old: &str| {
        let retiring = json!({"1": old}).to_string();
        let keys = keyring(&[(VERSION, "2"), (ACTIVE, active), (RETIRING, &retiring)]).unwrap();
        let ring_debug = format!("{keys:?} {keys:#?}");
        let codec = ConfigSecretCodec::new(keys).unwrap();
        let codec_debug = format!("{codec:?} {codec:#?}");
        assert!(ring_debug.contains("retiring_versions"));
        assert!(codec_debug.contains("active_version"));
        (ring_debug, codec_debug)
    };
    let baseline = diagnostics(&"a".repeat(32), &"b".repeat(16));
    assert!(baseline == diagnostics(&"c".repeat(40), &"d".repeat(24)));
}

#[test]
fn missing_empty_and_short_keys_fail_before_use() {
    for settings in [
        &[][..],
        &[(ACTIVE, ""), (FALLBACK, "")],
        &[(FALLBACK, "short")],
    ] {
        assert!(matches!(
            codec(settings),
            Err(ConfigSecretError::Keyring(_))
        ));
    }

    let fallback = "f".repeat(32);
    let reader = codec(&[(ACTIVE, ""), (FALLBACK, &fallback)]).unwrap();
    let record = codec(&[(ACTIVE, &fallback)])
        .unwrap()
        .encrypt(FIELD, b"42")
        .unwrap();
    assert_eq!(reader.decrypt(FIELD, &record).unwrap(), b"42");

    for (profile, minimum) in [("standard", 32), ("hybrid", 32), ("smx", 16)] {
        let key = "k".repeat(minimum);
        let short = &key[..minimum - 1];
        // A nonempty but undersized explicit key must never trigger fallback.
        let error =
            codec(&[(PROFILE, profile), (ACTIVE, short), (FALLBACK, &fallback)]).unwrap_err();
        assert!(matches!(error, ConfigSecretError::Keyring(_)));
        assert_redacted(&error, short);
        codec(&[(PROFILE, profile), (ACTIVE, &key)]).unwrap();
    }
}

#[test]
fn invalid_retiring_configuration_rejects_the_entire_keyring() {
    let active = "a".repeat(32);
    let old = "r".repeat(16);
    for raw in [
        format!(r#"{{"2":"{old}""#),
        format!(r#"{{"2":"{old}","2":"{old}"}}"#),
        format!(r#"{{"2":"{old}","3":null}}"#),
        format!(r#"{{"02":"{old}"}}"#),
        json!({"1": old}).to_string(),
        json!({"2": old, "3": ""}).to_string(),
        json!({"2": old, "3": "s".repeat(15)}).to_string(),
    ] {
        let error = codec(&[(ACTIVE, &active), (RETIRING, &raw)]).unwrap_err();
        assert!(matches!(error, ConfigSecretError::Keyring(_)));
        assert_redacted(&error, &old);
        assert_redacted(&error, &active);
    }
}

#[test]
fn authenticated_invalid_json_is_rejected_without_echoing_plaintext() {
    let codec = codec(&[(ACTIVE, &"m".repeat(32))]).unwrap();
    let marker = "invalid-json-canary";
    let record = codec.encrypt(FIELD, marker.as_bytes()).unwrap();
    let error = codec.decrypt(FIELD, &record).unwrap_err();
    assert!(matches!(error, ConfigSecretError::InvalidPlaintext { .. }));
    assert_redacted(&error, marker);
}

#[test]
fn rotation_reads_old_records_and_reseals_only_with_the_new_key() {
    let old = "o".repeat(16);
    let new = "n".repeat(32);
    let original = codec(&[(PROFILE, "smx"), (ACTIVE, &old)]).unwrap();
    let value = br#"{"enabled":true}"#;
    let before = original.encrypt(FIELD, value).unwrap();

    let retiring = json!({"1": old}).to_string();
    let rotating = codec(&[(VERSION, "2"), (ACTIVE, &new), (RETIRING, &retiring)]).unwrap();
    assert_eq!(rotating.active_version(), 2);
    let recovered = rotating.decrypt(FIELD, &before).unwrap();
    assert_eq!(recovered, value);
    let after = rotating.encrypt(FIELD, &recovered).unwrap();
    assert!(matches!(
        original.decrypt(FIELD, &after),
        Err(ConfigSecretError::UnavailableKeyVersion { version: 2, .. })
    ));

    let current = codec(&[(VERSION, "2"), (ACTIVE, &new)]).unwrap();
    assert_eq!(current.decrypt(FIELD, &after).unwrap(), value);
    assert!(matches!(
        current.decrypt(FIELD, &before),
        Err(ConfigSecretError::UnavailableKeyVersion { version: 1, .. })
    ));
}
