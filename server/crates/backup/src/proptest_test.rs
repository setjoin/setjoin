use proptest::prelude::*;
use proptest::test_runner::RngSeed;

use crate::recovery::{self, Envelope, Manifest, UniqueConfig};

fn cfg() -> ProptestConfig {
    ProptestConfig {
        cases: 128,
        max_shrink_iters: 1024,
        failure_persistence: None,
        rng_seed: RngSeed::Fixed(0x5E71_0778_0000_0001),
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(cfg())]

    #[test]
    fn recovery_parsers_never_panic_on_arbitrary_input(
        raw_bytes in proptest::collection::vec(any::<u8>(), 0..512),
        raw_text in "\\PC{0,96}",
    ) {
        let _ = recovery::uuid(&raw_text);
        let _ = recovery::instant(&raw_text);
        if let Ok(env) = serde_json::from_slice::<Envelope>(&raw_bytes) {
            let _ = recovery::validate(&env.manifest);
        }
        if let Ok(m) = serde_json::from_slice::<Manifest>(&raw_bytes) {
            let _ = recovery::validate(&m);
        }
        let _ = serde_json::from_slice::<UniqueConfig>(&raw_bytes);
    }

    #[test]
    fn recovery_uuid_rejects_non_canonical_shapes(s in "[0-9a-fA-F-]{0,40}") {
        let valid = s.len() == 36
            && s != "00000000-0000-0000-0000-000000000000"
            && s.bytes().enumerate().all(|(i, c)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    c == b'-'
                } else {
                    c.is_ascii_digit() || (b'a'..=b'f').contains(&c)
                }
            });
        prop_assert_eq!(recovery::uuid(&s), valid);
    }

    #[test]
    fn recovery_config_rejects_duplicate_keys_and_unencrypted_secrets(
        key in "[a-z.]{1,24}",
        encrypted in any::<bool>(),
    ) {
        let single = format!(r#"{{"{key}":{{"value":"true","encrypted":{encrypted}}}}}"#);
        let single_ok = !encrypted;
        prop_assert_eq!(serde_json::from_str::<UniqueConfig>(&single).is_ok(), single_ok);

        let dup = format!(
            r#"{{"{key}":{{"value":"1","encrypted":false}},"{key}":{{"value":"2","encrypted":false}}}}"#
        );
        prop_assert!(serde_json::from_str::<UniqueConfig>(&dup).is_err());
    }
}
