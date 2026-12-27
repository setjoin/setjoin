#![forbid(unsafe_code)]

use serde_json::{json, Value};
use setjoin_config_secret::CryptoProfile;
use setjoin_platform::{
    config,
    features::{self, Overrides},
    http::webhooks::valid_webhook_url,
    system::{self, ReleaseStatusPaths},
    webhook::CloudEvent,
    webhook_secret::{sign, SecretCodec},
    webhooks,
};
use setjoin_schema::BUILD_VERSION;

#[test]
fn registered_opt_ins_are_distinct_from_unknown_or_malformed_keys() {
    for key in [
        "feature.meet",
        "feature.meet_recording",
        "feature.meet_captions",
        "feature.notes",
        "feature.office_editing",
        "feature.drive_emergency_access",
        "feature.federation",
        "feature.guest_accounts",
        features::SOD_MODE_KEY,
    ] {
        assert!(features::valid_key(key), "{key}");
        assert_eq!(features::lookup(key), Some(false), "{key}");
    }
    assert_eq!(features::lookup("feature.drive"), Some(true));
    assert!(features::valid_key("feature.unregistered_example"));
    assert_eq!(features::lookup("feature.unregistered_example"), None);
    for key in [
        "feature",
        "feature..meet",
        "feature.Meet",
        "feature.1meet",
        "feature.meet ",
    ] {
        assert!(!features::valid_key(key), "{key}");
    }
    let limit = format!("feature.{}", "a".repeat(120));
    assert!(features::valid_key(&limit));
    assert!(!features::valid_key(&format!("{limit}a")));
}

#[test]
fn gateway_pins_require_explicit_directory_opt_in() {
    assert_eq!(features::lookup("feature.kerberos"), Some(true));
    assert_eq!(features::lookup("feature.ad_sync"), Some(true));
    let absent = Overrides {
        kerberos: false,
        ad_sync: false,
        dnssec: true,
    };
    assert_eq!(Overrides::from_env(&|_| None), absent);
    assert_eq!(Overrides::from_env(&|_| Some(String::new())), absent);
    let pins = Overrides::from_env(&|name| match name {
        "KERBEROS_ENABLED" => Some("TRUE".into()),
        "AD_SYNC_ENABLED" => Some("yes".into()),
        "DNSSEC_ENABLED" => Some("0".into()),
        _ => None,
    });
    assert_eq!(
        pins,
        Overrides {
            kerberos: true,
            ad_sync: false,
            dnssec: false
        }
    );
}

#[tokio::test]
async fn release_status_discards_missing_corrupt_and_mismatched_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let paths = ReleaseStatusPaths {
        status: dir.path().join("status.json"),
        channel: dir.path().join("channel"),
    };
    let unknown = json!({
        "version": BUILD_VERSION,
        "stagedVersion": null,
        "advisory": {"status":"unknown", "latestVersion":null, "publishedAt":null, "expiresAt":null}
    });
    async fn read(paths: &ReleaseStatusPaths) -> Value {
        serde_json::from_str(&system::version(paths).await).unwrap()
    }
    assert_eq!(read(&paths).await, unknown);
    std::fs::write(&paths.channel, "community\n").unwrap();
    std::fs::write(&paths.status, "{").unwrap();
    assert_eq!(read(&paths).await, unknown);

    let mut evidence = json!({
        "runningVersion": BUILD_VERSION,
        "stagedVersion": "2099.1.0",
        "stagedManifestSha256": "a".repeat(64),
        "stagedExpiresAt": "2099-01-01T00:00:00Z",
        "advisory": {
            "channel":"community", "latestVersion":"2099.1.0",
            "publishedAt":"2020-01-01T00:00:00Z", "expiresAt":"2099-01-01T00:00:00Z"
        }
    });
    std::fs::write(&paths.status, evidence.to_string()).unwrap();
    let live = read(&paths).await;
    assert_eq!(live["stagedVersion"], "2099.1.0");
    assert_eq!(live["advisory"]["status"], "update_available");

    evidence["runningVersion"] = json!("2000.1.0");
    std::fs::write(&paths.status, evidence.to_string()).unwrap();
    assert_eq!(read(&paths).await, unknown);
}

#[test]
fn legal_hold_config_requires_a_complete_supported_json_boolean_or_string() {
    let key = "worm_legal_hold_enabled";
    assert!(config::WRITABLE.contains(&key));
    for raw in ["true", "false", r#""TrUe""#, r#""0""#, r#""1""#] {
        assert!(config::valid_value(key, raw), "{raw}");
    }
    for raw in [
        "",
        "1",
        "0",
        "null",
        "[]",
        "{}",
        r#""yes""#,
        r#"" true ""#,
        "true false",
    ] {
        assert!(!config::valid_value(key, raw), "{raw}");
    }
}

#[test]
fn signature_binds_the_exact_marshaled_event_and_timestamp() {
    let body = CloudEvent::with_raw_data(
        "evt_1",
        "mailserver/gateway",
        "mail.received",
        "2023-11-14T22:13:20Z",
        Some(r#"{"id": 9007199254740993}"#),
    )
    .marshal();
    let key = "k".repeat(32);
    let now = 1_700_000_000;
    // Independent HMAC-SHA256 vector over the timestamp, dot and compact CloudEvent.
    let expected =
        "v1,t=1700000000,sig=990d4ac84a9601eaa76be9a24ba3d9233cbe5ba53b31b1e5104935982091ba20";
    assert_eq!(sign(body.as_bytes(), &key, now).unwrap(), expected);
    assert!(sign(body.as_bytes(), &key[..31], now).is_err());
    assert_ne!(
        sign(
            body.replace("9007199254740993", "9007199254740992")
                .as_bytes(),
            &key,
            now
        )
        .unwrap(),
        expected
    );
}

#[test]
fn webhook_url_guard_rejects_reserved_destinations_and_malformed_urls() {
    assert!(valid_webhook_url("https://hooks.example.org/events"));
    for url in [
        "http://192.0.2.1/events",
        "https://198.51.100.8:8443/events",
        "https://203.0.113.9/events",
        "https://hooks.example.org@192.0.2.1/events",
        "ftp://hooks.example.org/events",
        "https://hooks.example.org/%zz",
        "/events",
    ] {
        assert!(!valid_webhook_url(url), "{url}");
    }
}

#[test]
fn webhook_creation_rejects_invalid_scope_and_event_selections() {
    let url = "https://hooks.example.org/events";
    let events = ["mail.received".to_owned()];
    assert_eq!(webhooks::create_refusal(url, &events, "self"), Ok(()));
    assert_eq!(
        webhooks::create_refusal(url, &events, "all"),
        Err("scope must be self or organization")
    );
    assert_eq!(
        webhooks::create_refusal(url, &[], "self"),
        Err("url and eventTypes required")
    );
    assert_eq!(
        webhooks::create_refusal(url, &["mail.unknown".into()], "self"),
        Err("unknown event type")
    );
    assert_eq!(
        webhooks::create_refusal(
            url,
            &["mail.received".into(), "mail.received".into()],
            "organization"
        ),
        Err("duplicate event type")
    );
}

#[test]
fn webhook_creation_requires_a_codec_and_recoverable_signing_key() {
    let events = ["mail.received".to_owned()];
    let missing = SecretCodec::new(&[], CryptoProfile::Standard);
    assert!(matches!(
        webhooks::prepare_create(&missing, &events),
        Err(webhooks::Failure::Detail("secret sealing failed"))
    ));
    let codec = SecretCodec::new(&[42; 32], CryptoProfile::Standard);
    let Ok(created) = webhooks::prepare_create(&codec, &events) else {
        panic!("could not prepare webhook");
    };
    let recovered = codec.open(&created.sealed, &created.key_id).unwrap();
    assert_eq!(recovered.len(), 64);
    assert!(recovered == created.secret);
    assert!(codec.open(&created.sealed, "v2").is_err());
    let mut damaged = created.sealed;
    *damaged.last_mut().unwrap() ^= 1;
    assert!(codec.open(&damaged, &created.key_id).is_err());
}
