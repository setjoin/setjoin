//! Exercise the stored EK01 format, source bindings and key rotation at the codec boundary.
use super::*;
use serde_json::json;

fn codec(profile: CryptoProfile, version: u32, key: &str) -> ConfigSecretCodec {
    ConfigSecretCodec::new(ConfigSecretKeyring {
        deployment_id: "dep-1".into(),
        active_version: version,
        active_key: key.as_bytes().to_vec(),
        active_profile: profile,
        retiring_keys: BTreeMap::new(),
    })
    .unwrap()
}

const KEY: &str = "0123456789abcdef0123456789abcdef";

#[test]
fn random_nonce_round_trip_both_profiles_and_unique_nonces() {
    for profile in [
        CryptoProfile::Standard,
        CryptoProfile::Smx,
        CryptoProfile::Hybrid,
    ] {
        let c = codec(profile, 2, KEY);
        let a = c.encrypt("ad_sync_bind_password_enc", br#""pw""#).unwrap();
        let b = c.encrypt("ad_sync_bind_password_enc", br#""pw""#).unwrap();
        assert_ne!(a, b, "nonce must be fresh per seal");
        assert_eq!(
            c.decrypt("ad_sync_bind_password_enc", &a).unwrap(),
            br#""pw""#
        );
        assert!(is_config_secret_envelope(&a));
        let record: Value = serde_json::from_slice(&a).unwrap();
        assert_eq!(record["keyVersion"], 2);
        assert_eq!(record["sourceKey"], "legacy:ad");
        // The plaintext `"pw"` would leak as a raw JSON value or an escaped string; base64
        // ciphertext can end in `pw` right before its closing quote, so `pw"` alone is not a leak.
        let text = String::from_utf8(a).unwrap();
        assert!(!text.contains(r#""pw""#) && !text.contains(r#"\"pw\""#));
    }
}

#[test]
fn decrypt_fails_closed_on_every_truncation() {
    let c = codec(CryptoProfile::Smx, 1, KEY);
    let stored = c.encrypt("tls_key", br#"{"k":"v"}"#).unwrap();
    let record: Value = serde_json::from_slice(&stored).unwrap();
    let sealed = RAW_URL
        .decode(record["ciphertext"].as_str().unwrap())
        .unwrap();
    for cut in 0..sealed.len() {
        let mut m = record.clone();
        m["ciphertext"] = json!(RAW_URL.encode(&sealed[..cut]));
        assert!(
            c.decrypt("tls_key", m.to_string().as_bytes()).is_err(),
            "cut {cut}"
        );
    }
    for at in 0..sealed.len() {
        let mut bad = sealed.clone();
        bad[at] ^= 1;
        let mut m = record.clone();
        m["ciphertext"] = json!(RAW_URL.encode(&bad));
        assert!(
            c.decrypt("tls_key", m.to_string().as_bytes()).is_err(),
            "flip {at}"
        );
    }
}

#[test]
fn config_key_and_deployment_are_bound() {
    let c = codec(CryptoProfile::Standard, 1, KEY);
    let stored = c.encrypt("identity_source.a", b"\"x\"").unwrap();
    assert!(c.decrypt("identity_source.b", &stored).is_err());
    let other = ConfigSecretCodec::new(ConfigSecretKeyring {
        deployment_id: "dep-2".into(),
        active_version: 1,
        active_key: KEY.as_bytes().to_vec(),
        active_profile: CryptoProfile::Standard,
        retiring_keys: BTreeMap::new(),
    })
    .unwrap();
    assert!(matches!(
        other.decrypt("identity_source.a", &stored),
        Err(ConfigSecretError::Decrypt { .. })
    ));
}

#[test]
fn nul_delimiters_are_rejected_in_config_bindings() -> Result<(), ConfigSecretError> {
    let mut invalid = ring();
    invalid.deployment_id = "dep\0marker".into();
    assert!(matches!(
        ConfigSecretCodec::new(invalid),
        Err(ConfigSecretError::Keyring(message)) if !message.contains("marker")
    ));

    let codec = ConfigSecretCodec::new(ring())?;
    let stored = codec.encrypt("tls_key", b"1")?;
    for name in ["tls_key\0marker", "identity_source.a\0marker"] {
        for result in [codec.encrypt(name, b"1"), codec.decrypt(name, &stored)] {
            assert_eq!(
                result,
                Err(ConfigSecretError::SourceMismatch {
                    config_key: "[REDACTED]".into(),
                })
            );
        }
    }
    Ok(())
}

#[test]
fn source_keys_follow_configuration_families() {
    assert_eq!(source_key("ad_sync_x"), "legacy:ad");
    assert_eq!(source_key("ldap_sync_x"), "legacy:ldap");
    assert_eq!(source_key("tls_x"), "legacy:tls");
    assert_eq!(source_key("identity_source.abc"), "abc");
    assert_eq!(source_key("identity_source."), "");
    assert_eq!(source_key("assist.api_key"), "legacy:system");
}

#[test]
fn debug_output_never_shows_keys() {
    let k = ConfigSecretKeyring {
        deployment_id: "d".into(),
        active_version: 1,
        active_key: b"super-secret-key-material-0123456789".to_vec(),
        active_profile: CryptoProfile::Standard,
        retiring_keys: BTreeMap::from([(7, b"retiring-secret-material-0123".to_vec())]),
    };
    let text = format!("{k:?}");
    assert!(!text.contains("secret"), "{text}");
    let c = ConfigSecretCodec::new(k).unwrap();
    assert!(!format!("{c:?}").contains("secret"));
}

#[test]
fn deployment_is_trimmed_before_binding() {
    let a = codec(CryptoProfile::Standard, 1, KEY);
    let padded = ConfigSecretCodec::new(ConfigSecretKeyring {
        deployment_id: "  dep-1\t".into(),
        active_version: 1,
        active_key: KEY.as_bytes().to_vec(),
        active_profile: CryptoProfile::Standard,
        retiring_keys: BTreeMap::new(),
    })
    .unwrap();
    let stored = a.encrypt("tls_x", b"1").unwrap();
    assert_eq!(padded.decrypt("tls_x", &stored).unwrap(), b"1");
}

#[test]
fn keyring_from_lookup_validates_startup_configuration() {
    let env = |pairs: &'static [(&'static str, &'static str)]| {
        move |name: &str| {
            pairs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.to_string())
        }
    };
    // Falls back to DB_ENCRYPTION_KEY, version 1, standard profile.
    let k = keyring_from_lookup("dep", env(&[("DB_ENCRYPTION_KEY", KEY)])).unwrap();
    assert_eq!(k.active_version, 1);
    assert_eq!(k.active_key, KEY.as_bytes());
    assert_eq!(k.active_profile, CryptoProfile::Standard);
    // A dedicated key and version win; the profile is read.
    let k = keyring_from_lookup(
        "dep",
        env(&[
            ("DB_ENCRYPTION_KEY", "ignored-ignored-ignored-ignored-0"),
            ("IDENTITY_CONFIG_SECRET_KEY", "0123456789abcdef"),
            ("IDENTITY_CONFIG_SECRET_KEY_VERSION", "4"),
            ("CRYPTO_ALGORITHM_PROFILE", "smx"),
            (
                "IDENTITY_CONFIG_SECRET_RETIRING_KEYS",
                r#"{"3":"retiring-config-secret-key-v3"}"#,
            ),
        ]),
    )
    .unwrap();
    assert_eq!(
        (k.active_version, k.active_key.as_slice()),
        (4, &b"0123456789abcdef"[..])
    );
    assert_eq!(k.active_profile, CryptoProfile::Smx);
    assert!(k.retiring_keys.contains_key(&3));
    // Invalid versions fail before a key is used.
    for bad in [
        "0",
        "-1",
        "abc",
        "",
        "1.5",
        "0x1",
        "010",
        "4294967296",
        " 1",
    ] {
        let got = keyring_from_lookup("dep", |name| match name {
            "IDENTITY_CONFIG_SECRET_KEY_VERSION" => Some(bad.to_owned()),
            "DB_ENCRYPTION_KEY" => Some(KEY.to_owned()),
            _ => None,
        });
        assert_eq!(
            got.unwrap_err().to_string(),
            "identity connector secret key version must be positive",
            "{bad:?}"
        );
    }
    assert!(
        keyring_from_lookup("dep", |n| (n == "CRYPTO_ALGORITHM_PROFILE")
            .then(|| "bogus".to_owned()))
        .is_err()
    );
    let e = keyring_from_lookup("dep", |n| match n {
        "DB_ENCRYPTION_KEY" => Some(KEY.to_owned()),
        "IDENTITY_CONFIG_SECRET_RETIRING_KEYS" => Some("{".to_owned()),
        _ => None,
    })
    .unwrap_err();
    assert_eq!(
        e.to_string(),
        "parse identity connector retiring keyring: identity config secret retiring keys must be a JSON object"
    );
    // No key at all is refused by the codec (too short), never accepted.
    let none = keyring_from_lookup("dep", |_| None).unwrap();
    assert!(ConfigSecretCodec::new(none).is_err());
}

#[test]
fn non_unicode_settings_never_select_defaults_or_expose_input() {
    for invalid in [
        "CRYPTO_ALGORITHM_PROFILE",
        "IDENTITY_CONFIG_SECRET_KEY_VERSION",
        "IDENTITY_CONFIG_SECRET_KEY",
        "DB_ENCRYPTION_KEY",
        "IDENTITY_CONFIG_SECRET_RETIRING_KEYS",
    ] {
        let error = load_keyring("dep", |name| match name {
            _ if name == invalid => Err(VarError::NotUnicode("input-marker".into())),
            "DB_ENCRYPTION_KEY" => Ok(KEY.to_owned()),
            _ => Err(VarError::NotPresent),
        })
        .unwrap_err();
        assert_eq!(
            error,
            ConfigSecretError::Keyring(format!("{invalid} must be valid Unicode"))
        );
    }
    // A valid dedicated key does not consult the fallback.
    let keys = load_keyring("dep", |name| match name {
        "IDENTITY_CONFIG_SECRET_KEY" => Ok(KEY.to_owned()),
        "DB_ENCRYPTION_KEY" => Err(VarError::NotUnicode("unused".into())),
        _ => Err(VarError::NotPresent),
    })
    .unwrap();
    ConfigSecretCodec::new(keys).unwrap();
}

#[test]
fn duplicate_retiring_version_spellings_are_refused() {
    assert!(
        parse_retiring_keys(r#"{"1":"aaaaaaaaaaaaaaaaaaaa","01":"bbbbbbbbbbbbbbbbbbbb"}"#).is_err()
    );
}

#[test]
fn public_column_wrappers_round_trip_and_reject_wrong_master() {
    for profile in [CryptoProfile::Standard, CryptoProfile::Smx] {
        let sealed = crate::seal_column(b"hook-secret", b"master-a", profile).unwrap();
        assert_eq!(&sealed[..4], b"EK01");
        assert_eq!(
            crate::open_column(&sealed, b"master-a").unwrap(),
            b"hook-secret"
        );
        assert!(crate::open_column(&sealed, b"master-b").is_err());
        assert_ne!(
            sealed,
            crate::seal_column(b"hook-secret", b"master-a", profile).unwrap()
        );
    }
}

#[test]
fn gcm_payload_limit_excludes_the_tag_and_cannot_wrap() {
    let maximum = 68_719_476_704u64;
    for length in [0, maximum - 1, maximum] {
        assert_eq!(envelope::check_gcm_size(length), Ok(()));
    }
    for length in [maximum + 1, u64::MAX] {
        assert_eq!(
            envelope::check_gcm_size(length),
            Err(EnvelopeError("envelope: GCM payload too large".into()))
        );
    }
}

#[test]
fn column_wrappers_reject_missing_master_before_encryption_or_authentication() {
    let missing = EnvelopeError("cryptokey: missing master key".into());
    for profile in [
        CryptoProfile::Standard,
        CryptoProfile::Hybrid,
        CryptoProfile::Smx,
    ] {
        assert_eq!(seal_column(b"x", b"", profile), Err(missing.clone()));
        let frame = seal_column(b"x", KEY.as_bytes(), profile).unwrap();
        assert_eq!(open_column(&frame, b""), Err(missing.clone()));
    }
}

#[test]
fn stored_records_use_literal_json_source_names() {
    let key = "identity_source.a&b<c>\u{2028}x\u{2029}";
    let engine = codec(CryptoProfile::Standard, 1, KEY);
    let stored = engine.encrypt(key, br#"{"value":1}"#).unwrap();
    assert!(std::str::from_utf8(&stored)
        .unwrap()
        .contains("a&b<c>\u{2028}x\u{2029}"));
    assert_eq!(engine.decrypt(key, &stored).unwrap(), br#"{"value":1}"#);
}

#[test]
fn conflicting_discriminators_route_to_strict_decryption_in_either_order() {
    let c = codec(CryptoProfile::Standard, 1, KEY);
    let key = "tls_key";
    let stored = c.encrypt(key, b"1").unwrap();
    let raw = std::str::from_utf8(&stored).unwrap();
    let fields = &raw[1..raw.len() - 1];
    let nested = format!("{}0{}", "[".repeat(128), "]".repeat(128));
    for duplicate in [
        r#""format":"other""#,
        r#""\u0076ersion":2"#,
        r#""format":null"#,
        r#""version":true"#,
        r#""version":-1"#,
        r#""version":1.0"#,
        r#""version":1e400"#,
        r#""format":1e400"#,
        &format!(r#""format":{nested}"#),
        &format!(r#""version":{{"ignored":{nested}}}"#),
    ] {
        for record in [
            format!("{{{fields},{duplicate}}}"),
            format!("{{{duplicate},{fields}}}"),
        ] {
            assert!(is_config_secret_envelope(record.as_bytes()));
            assert!(matches!(
                c.decrypt(key, record.as_bytes()),
                Err(ConfigSecretError::NotEnvelope { .. })
            ));
        }
    }
    for other in [
        r#"{"format":"setjoin-config-secret","version":2}"#,
        r#"{"format":"other","version":1}"#,
        r#"{"format":["setjoin-config-secret"],"version":1}"#,
        r#"{"format":"setjoin-config-secret","version":{"version":1}}"#,
        r#"{"format":"setjoin-config-secret","version":1.0}"#,
        r#"{"format":"setjoin-config-secret","version":1e400}"#,
        r#"{"format":1e400,"version":1}"#,
        r#"{"format":"setjoin-config-secret","nested":{"version":1}}"#,
        r#"{"format":"setjoin-config-secret","version":1} {}"#,
    ] {
        assert!(!is_config_secret_envelope(other.as_bytes()));
    }
}

#[test]
fn unpaired_surrogates_in_field_names_cannot_hide_an_envelope() -> Result<(), ConfigSecretError> {
    let c = codec(CryptoProfile::Standard, 1, KEY);
    let stored = c.encrypt("tls_key", b"1")?;
    let record = std::str::from_utf8(&stored).unwrap();
    let fields = &record[1..record.len() - 1];
    for extra in [r#""\ud800":0"#, r#""other\udfff":0"#] {
        for raw in [
            format!("{{{extra},{fields}}}"),
            format!("{{{fields},{extra}}}"),
        ] {
            assert!(is_config_secret_envelope(raw.as_bytes()));
            assert!(matches!(
                c.decrypt("tls_key", raw.as_bytes()),
                Err(ConfigSecretError::NotEnvelope { .. })
            ));
        }
    }
    Ok(())
}

#[test]
fn discriminator_scan_requires_one_complete_object() {
    let fields = r#""\u0066ormat" : "setjoin-config-\u0073ecret" , "\u0076ersion" : 1"#;
    let record = format!(" \n{{\t{fields}\r}}\n");
    assert!(is_config_secret_envelope(record.as_bytes()));
    for invalid in [
        format!("{{{fields}"),
        format!("{{{fields},}}"),
        format!("{{{fields} \"extra\":0}}"),
        format!("{{{fields},\"extra\" 0}}"),
        format!("{{{fields},true:0}}"),
        format!(r#"{{{fields},"\uZZZZ":0}}"#),
        format!("{{{fields}}}\x0c"),
    ] {
        assert!(!is_config_secret_envelope(invalid.as_bytes()));
    }
}

#[test]
fn deeply_nested_payload_still_routes_to_strict_decryption() {
    let c = codec(CryptoProfile::Standard, 1, KEY);
    let payload = format!("{}0{}", "[".repeat(128), "]".repeat(128));
    let fields = r#""format":"setjoin-config-secret","version":1"#;
    for raw in [
        format!(r#"{{"ciphertext":{payload},{fields}}}"#),
        format!(r#"{{{fields},"ciphertext":{payload}}}"#),
    ] {
        assert!(is_config_secret_envelope(raw.as_bytes()));
        assert!(matches!(
            c.decrypt("tls_key", raw.as_bytes()),
            Err(ConfigSecretError::NotEnvelope { .. })
        ));
    }
}

#[test]
fn invalid_base64_diagnostics_omit_input_bytes_and_offsets() {
    let c = codec(CryptoProfile::Standard, 1, KEY);
    let diagnostics = |ciphertext: &str| {
        let record = json!({
            "format": ENVELOPE_FORMAT,
            "version": ENVELOPE_VERSION,
            "keyVersion": 1,
            "sourceKey": "legacy:tls",
            "ciphertext": ciphertext,
        });
        let error = c
            .decrypt("tls_key", record.to_string().as_bytes())
            .unwrap_err();
        assert!(matches!(
            error,
            ConfigSecretError::InvalidCiphertextEncoding { .. }
        ));
        format!("{error} {error:?} {error:#?}")
    };
    assert!(diagnostics("!AAA") == diagnostics("AA?A"));
}

#[test]
fn stored_config_requires_unambiguous_fields_and_base64() {
    let c = codec(CryptoProfile::Standard, 1, KEY);
    let key = "tls_key";
    let data = c.encrypt(key, br#""sample""#).unwrap();
    let raw = std::str::from_utf8(&data).unwrap();
    let duplicate = format!(r#"{{"version":2,{}"#, &raw[1..]);
    assert!(matches!(
        c.decrypt(key, duplicate.as_bytes()),
        Err(ConfigSecretError::NotEnvelope { .. })
    ));
    let mut record: Value = serde_json::from_slice(&data).unwrap();
    let encoded = record["ciphertext"].as_str().unwrap().to_owned();
    for invalid in [
        format!("{encoded}\n"),
        format!("{encoded}="),
        "!".to_owned(),
    ] {
        record["ciphertext"] = json!(invalid);
        assert!(matches!(
            c.decrypt(key, record.to_string().as_bytes()),
            Err(ConfigSecretError::InvalidCiphertextEncoding { .. })
        ));
    }
}

#[test]
fn retiring_versions_are_unique_positive_decimals() {
    for raw in [
        "null",
        "[]",
        r#"{"1":null}"#,
        r#"{"1":"x","1":"y"}"#,
        r#"{"1":12}"#,
        r#"{"0":"x"}"#,
        r#"{"-1":"x"}"#,
        r#"{"1":"x"} []"#,
        r#"{"01":"x"}"#,
        r#"{"+1":"x"}"#,
        r#"{"4294967296":"x"}"#,
        r#"{"invalid":"x"}"#,
        r#"{"":"x"}"#,
    ] {
        assert!(
            parse_retiring_keys(raw).is_err(),
            "invalid retiring key map was accepted"
        );
    }
    for empty in ["", "   ", "{}"] {
        assert!(parse_retiring_keys(empty).unwrap().is_empty());
    }
    assert_eq!(
        parse_retiring_keys(r#"{"1":"a","4294967295":"b"}"#).unwrap(),
        BTreeMap::from([(1, vec![b'a']), (u32::MAX, vec![b'b'])])
    );
}

#[test]
fn record_layout_and_authenticated_context_cover_each_source_and_profile() {
    let plain = br#"{"value":"demo"}"#;
    for (profile, alg, len) in [
        (CryptoProfile::Standard, 0, 32),
        (CryptoProfile::Smx, 1, 16),
        (CryptoProfile::Hybrid, 0, 32),
    ] {
        let c = codec(profile, 7, KEY);
        let reader = codec(
            if alg == 0 {
                CryptoProfile::Smx
            } else {
                CryptoProfile::Standard
            },
            7,
            KEY,
        );
        for (name, source) in [
            ("ad_sync_bind_password_enc", "legacy:ad"),
            ("ldap_sync_bind_password_enc", "legacy:ldap"),
            ("tls_private_key", "legacy:tls"),
            ("identity_source.src-42", "src-42"),
            ("identity_source.a&b<c>", "a&b<c>"),
            ("assist.api_key", "legacy:system"),
        ] {
            let stored = c.encrypt(name, plain).unwrap();
            let obj: Value = serde_json::from_slice(&stored).unwrap();
            assert_eq!(obj.as_object().unwrap().len(), 5);
            assert_eq!(obj["format"], "setjoin-config-secret");
            assert_eq!(obj["version"], 1);
            assert_eq!(obj["keyVersion"], 7);
            assert_eq!(obj["sourceKey"], source);
            let sealed = RAW_URL.decode(obj["ciphertext"].as_str().unwrap()).unwrap();
            assert_eq!(
                &sealed[..13],
                &[b'E', b'K', b'0', b'1', alg, 0, 0, 0, len, 0, 0, 0, 12]
            );
            assert_eq!(sealed.len(), 13 + 12 + plain.len() + 16);
            let aad = format!("setjoin-system-config-v1\0dep-1\0{source}\0{name}\0{}", 7);
            assert_eq!(
                envelope::open(&sealed, KEY.as_bytes(), aad.as_bytes()).unwrap(),
                plain
            );
            assert!(crate::open_column(&sealed, KEY.as_bytes()).is_err());
            assert_eq!(reader.decrypt(name, &stored).unwrap(), plain);
        }
    }
}
fn ring() -> ConfigSecretKeyring {
    ConfigSecretKeyring {
        deployment_id: "dep-1".into(),
        active_version: 7,
        active_profile: CryptoProfile::Standard,
        active_key: KEY.as_bytes().to_vec(),
        retiring_keys: BTreeMap::new(),
    }
}
#[test]
fn old_records_require_the_configured_retiring_key_and_original_context() {
    let c = codec(CryptoProfile::Smx, 6, KEY);
    let name = "tls_key";
    let data = c.encrypt(name, b"true").unwrap();
    let open = |v: ConfigSecretKeyring| ConfigSecretCodec::new(v).unwrap().decrypt(name, &data);
    for version in [5, 8] {
        let mut k = ring();
        k.retiring_keys.insert(version, KEY.as_bytes().to_vec());
        assert!(matches!(
            open(k),
            Err(ConfigSecretError::UnavailableKeyVersion { version: 6, .. })
        ));
    }
    let mut wrong = ring();
    wrong.retiring_keys.insert(6, vec![9; 32]);
    assert!(matches!(
        open(wrong),
        Err(ConfigSecretError::Decrypt { .. })
    ));
    let mut k = ring();
    k.retiring_keys.insert(6, KEY.as_bytes().to_vec());
    assert_eq!(open(k).unwrap(), b"true");
    let active = ConfigSecretCodec::new(ring()).unwrap();
    let mut record: Value = serde_json::from_slice(&data).unwrap();
    record["keyVersion"] = json!(7);
    assert!(matches!(
        active.decrypt(name, record.to_string().as_bytes()),
        Err(ConfigSecretError::Decrypt { .. })
    ));
    assert!(matches!(
        c.decrypt("tls_cert", &data),
        Err(ConfigSecretError::Decrypt { .. })
    ));
    assert!(matches!(
        c.decrypt("ad_sync_x", &data),
        Err(ConfigSecretError::SourceMismatch { .. })
    ));
    record["sourceKey"] = json!("legacy:ad");
    record["keyVersion"] = json!(6);
    assert!(matches!(
        c.decrypt("ad_sync_x", record.to_string().as_bytes()),
        Err(ConfigSecretError::Decrypt { .. })
    ));
    for profile in [CryptoProfile::Standard, CryptoProfile::Smx] {
        let stored = codec(profile, 7, KEY).encrypt(name, b"null").unwrap();
        let mut k = ring();
        k.active_key = vec![9; 32];
        assert!(matches!(
            ConfigSecretCodec::new(k).unwrap().decrypt(name, &stored),
            Err(ConfigSecretError::Decrypt { .. })
        ));
    }
}
#[test]
fn codec_checks_key_sizes_version_and_deployment_boundaries() {
    for (profile, minimum) in [
        (CryptoProfile::Standard, 32),
        (CryptoProfile::Hybrid, 32),
        (CryptoProfile::Smx, 16),
    ] {
        for length in [minimum - 1, minimum] {
            let mut k = ring();
            k.active_profile = profile;
            k.active_key = vec![7; length];
            assert_eq!(ConfigSecretCodec::new(k).is_ok(), length == minimum);
        }
    }
    for (version, length, valid) in [
        (0, 32, false),
        (7, 32, false),
        (6, 15, false),
        (6, 16, true),
    ] {
        let mut k = ring();
        k.retiring_keys.insert(version, vec![5; length]);
        assert_eq!(ConfigSecretCodec::new(k).is_ok(), valid);
    }
    for (id, valid) in [
        ("   ".into(), false),
        ("x".repeat(255), true),
        ("x".repeat(256), false),
    ] {
        let mut k = ring();
        k.deployment_id = id;
        assert_eq!(ConfigSecretCodec::new(k).is_ok(), valid);
    }
    let mut k = ring();
    k.active_version = 0;
    assert!(ConfigSecretCodec::new(k).is_err());
}
#[test]
fn authenticated_plaintext_requires_unique_json_fields() {
    let codec = ConfigSecretCodec::new(ring()).unwrap();
    let key = "tls_key";
    for plain in [
        r#"{"value":1,"value":2}"#,
        r#"[{"value":1,"\u0076alue":2}]"#,
    ] {
        let stored = codec.encrypt(key, plain.as_bytes()).unwrap();
        assert_eq!(
            codec.decrypt(key, &stored),
            Err(ConfigSecretError::InvalidPlaintext {
                config_key: key.into(),
            })
        );
    }
    let plain = br#"[{"value":1},{"value":2}]"#;
    let stored = codec.encrypt(key, plain).unwrap();
    assert_eq!(codec.decrypt(key, &stored).unwrap(), plain);
}

#[test]
fn stored_value_shape_and_version_are_checked_before_use() {
    let c = ConfigSecretCodec::new(ring()).unwrap();
    let key = "assist.api_key";
    for raw in ["x", "null", "{}", r#""x""#, "[]"] {
        assert!(matches!(
            c.decrypt(key, raw.as_bytes()),
            Err(ConfigSecretError::NotEnvelope { .. })
        ));
    }
    let d = c.encrypt(key, b"1").unwrap();
    let source: Value = serde_json::from_slice(&d).unwrap();
    for (field, value) in [
        ("version", json!("1")),
        ("keyVersion", json!(-1)),
        ("ciphertext", Value::Null),
        ("sourceKey", json!([])),
        ("extra", json!(1)),
    ] {
        let mut record = source.clone();
        record[field] = value;
        assert!(matches!(
            c.decrypt(key, record.to_string().as_bytes()),
            Err(ConfigSecretError::NotEnvelope { .. })
        ));
    }
    for (field, value) in [("version", json!(2)), ("format", json!("other"))] {
        let mut record = source.clone();
        record[field] = value;
        assert!(matches!(
            c.decrypt(key, record.to_string().as_bytes()),
            Err(ConfigSecretError::UnsupportedFormat { .. })
        ));
    }
    let mut incomplete = source;
    incomplete.as_object_mut().unwrap().remove("ciphertext");
    let raw = incomplete.to_string();
    assert!(is_config_secret_envelope(raw.as_bytes()));
    assert!(matches!(
        c.decrypt(key, raw.as_bytes()),
        Err(ConfigSecretError::NotEnvelope { .. })
    ));
    let bad = c.encrypt(key, b"malformed").unwrap();
    assert!(matches!(
        c.decrypt(key, &bad),
        Err(ConfigSecretError::InvalidPlaintext { .. })
    ));
}
#[test]
fn column_headers_and_authenticated_bytes_are_strict() {
    let master = KEY.as_bytes();
    for profile in [CryptoProfile::Standard, CryptoProfile::Smx] {
        let original = crate::seal_column(b"sample", master, profile).unwrap();
        for pos in 0..original.len() {
            let mut data = original.clone();
            data[pos] ^= 1;
            assert!(
                crate::open_column(&data, master).is_err(),
                "altered byte {pos}"
            );
        }
        for len in [0u32, 5, 16, 24, 32, 8192] {
            if len as usize == profile.key_len() {
                continue;
            }
            let mut data = original.clone();
            data[5..9].copy_from_slice(&len.to_be_bytes());
            assert!(
                crate::open_column(&data, master).is_err(),
                "invalid length {len}"
            );
        }
        assert!(crate::open_column(&original[..20], master).is_err());
        assert!(envelope::open(&original, master, b"other").is_err());
    }
}

// EK01 (config-secret DOX, #760) stores the algorithm at byte 4 and the
// big-endian nonce length at bytes 11..13. Check the full stored record so
// a generic authentication failure cannot satisfy a header rejection.
fn check_decrypt_header_error(change: impl Fn(&mut [u8]), expected: &str) {
    use ring::rand::{SecureRandom, SystemRandom};

    const FIELD: &str = "ad_sync_bind_password_enc";
    const MARKER: &str = "synthetic-plaintext-marker";
    let plain = serde_json::to_vec(&json!({"value": MARKER})).unwrap();
    for profile in [CryptoProfile::Standard, CryptoProfile::Smx] {
        let mut random = [0u8; 32];
        SystemRandom::new().fill(&mut random).unwrap();
        let master = RAW_URL.encode(random);
        let codec = codec(profile, 1, &master);
        let stored = codec.encrypt(FIELD, &plain).unwrap();
        let check_original = || {
            assert!(
                matches!(codec.decrypt(FIELD, &stored), Ok(value) if value == plain),
                "{profile:?} original record did not round trip"
            );
        };
        check_original();

        let mut record: Value = serde_json::from_slice(&stored).unwrap();
        let mut sealed = RAW_URL
            .decode(record["ciphertext"].as_str().unwrap())
            .unwrap();
        assert!(sealed.starts_with(b"EK01") && sealed.len() >= 13);
        change(&mut sealed[..13]);
        record["ciphertext"] = json!(RAW_URL.encode(sealed));
        let altered = serde_json::to_vec(&record).unwrap();
        let Err(error) = codec.decrypt(FIELD, &altered) else {
            panic!("{profile:?} accepted a malformed EK01 header");
        };
        assert!(
            matches!(&error, ConfigSecretError::Decrypt { config_key, cause }
                if config_key == FIELD && cause.to_string() == expected),
            "{profile:?} incorrect EK01 rejection"
        );
        let message = error.to_string();
        assert!(message == format!("decrypt config secret \"{FIELD}\": {expected}"));
        for text in [message, format!("{error:?}")] {
            assert!(!text.contains(&master) && !text.contains(MARKER));
        }
        check_original();
    }
}

#[test]
fn decrypt_rejects_aes_128_header_before_authentication() {
    check_decrypt_header_error(
        |header| {
            header[4] = 0;
            header[5..9].copy_from_slice(&16u32.to_be_bytes());
        },
        "envelope: cipher init failed: crypto/aes: invalid key size 16",
    );
}

#[test]
fn decrypt_rejects_unknown_algorithm_tag() {
    check_decrypt_header_error(|header| header[4] = 7, "envelope: unknown algorithm tag 7");
}

#[test]
fn decrypt_rejects_kyber_algorithm_tag() {
    check_decrypt_header_error(|header| header[4] = 2, "envelope: unknown algorithm tag 2");
}

#[test]
fn decrypt_rejects_nonce_length_16() {
    check_decrypt_header_error(
        |header| header[11..13].copy_from_slice(&16u16.to_be_bytes()),
        "envelope: nonce length 16 != required 12",
    );
}
