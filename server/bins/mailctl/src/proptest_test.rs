use proptest::prelude::*;
use proptest::test_runner::RngSeed;
use serde_json::Value;

use crate::{
    offline,
    package::{authenticate, roots, Advisory, Release},
};

fn cfg() -> ProptestConfig {
    ProptestConfig {
        cases: 128,
        max_shrink_iters: 1024,
        failure_persistence: None,
        rng_seed: RngSeed::Fixed(0x5E71_0778_0000_0002),
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(cfg())]

    #[test]
    fn package_document_parsers_never_panic_on_arbitrary_bytes(
        raw in proptest::collection::vec(any::<u8>(), 0..512),
        sig in proptest::collection::vec(any::<u8>(), 0..512),
        isolated in any::<bool>(),
    ) {
        let _ = offline::strict::<Value>(&raw);
        if let Ok(release) = offline::strict::<Release>(&raw) {
            let _ = release.validate(isolated);
        }
        let _ = offline::strict::<Advisory>(&raw);
        if let Ok(trust) = roots(&raw, isolated) {
            let _ = authenticate(&trust, &raw, &sig);
        }
    }

    #[test]
    fn strict_json_rejects_duplicate_keys_and_trailing_tokens(
        key in "[a-z_]{1,16}",
        first in -1000i64..1000,
        second in -1000i64..1000,
        trailer in "[a-z0-9{}\\[\\]]{1,8}",
    ) {
        let dup = format!(r#"{{"{key}":{first},"{key}":{second}}}"#);
        prop_assert!(offline::strict::<Value>(dup.as_bytes()).is_err());

        let with_trailer = format!(r#"{{"{key}":{first}}} {trailer}"#);
        prop_assert!(offline::strict::<Value>(with_trailer.as_bytes()).is_err());
    }

    #[test]
    fn roots_rejects_test_only_keys_outside_isolation(
        key_bytes_a in proptest::array::uniform32(any::<u8>()),
        key_bytes_b in proptest::array::uniform32(any::<u8>()),
    ) {
        prop_assume!(key_bytes_a != key_bytes_b);
        use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
        let doc = serde_json::json!({
            "schema_version": 1,
            "purpose": "release",
            "keys": [
                {
                    "id": "signer-a",
                    "algorithm": "ed25519",
                    "public_key": STANDARD_NO_PAD.encode(key_bytes_a),
                    "test_only": true,
                },
                {
                    "id": "signer-b",
                    "algorithm": "ed25519",
                    "public_key": STANDARD_NO_PAD.encode(key_bytes_b),
                    "test_only": false,
                }
            ]
        });
        let raw = serde_json::to_vec(&doc).unwrap();
        prop_assert!(roots(&raw, false).is_err());
        prop_assert!(roots(&raw, true).is_ok());
    }
}
