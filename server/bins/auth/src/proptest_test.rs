use proptest::prelude::*;
use proptest::test_runner::RngSeed;

use crate::dpop::{forwarded_proto_token, sanitized_forwarded_host};
use crate::rp::cookie_value;
use setjoin_boot::AuthPath;
use setjoin_identity::issuance::form;

fn cfg() -> ProptestConfig {
    ProptestConfig {
        cases: 256,
        max_shrink_iters: 1024,
        failure_persistence: None,
        rng_seed: RngSeed::Fixed(0x5E71_0713_0000_0008),
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(cfg())]

    #[test]
    fn auth_http_parsers_never_panic_on_arbitrary_strings(
        raw in "\\PC{0,256}",
        cookie_name in "[a-zA-Z0-9_-]{1,16}",
        cookie_val in "[a-zA-Z0-9._-]{1,32}",
    ) {
        for path in [&raw, &format!("/auth//{raw}/")] {
            if let AuthPath::Public(normalized) = AuthPath::classify(path) {
                prop_assert!(normalized.starts_with('/'));
                if normalized.len() > 1 {
                    prop_assert!(!normalized.ends_with('/'));
                }
                prop_assert!(!normalized.contains("//"));
                prop_assert!(!normalized.split('/').any(|part| matches!(part, "." | "..")));
            }
        }

        let _ = forwarded_proto_token(&raw);
        let _ = sanitized_forwarded_host(&raw);
        if let Ok(fields) = form(raw.as_bytes()) {
            let encoded = form_urlencoded::Serializer::new(String::new())
                .extend_pairs(&fields)
                .finish();
            prop_assert_eq!(form(encoded.as_bytes()), Ok(fields));
        }

        let mut headers = hyper::HeaderMap::new();
        if let Ok(hv) = hyper::header::HeaderValue::from_str(&format!("{cookie_name}={cookie_val}; other=1")) {
            headers.insert("cookie", hv);
            prop_assert_eq!(cookie_value(&headers, &cookie_name), Some(cookie_val));
        }
    }

    #[test]
    fn forwarded_host_rejects_path_traversal_slashes_and_delimiters(
        prefix in "[a-zA-Z0-9-]{1,12}",
        bad in prop_oneof![Just("/"), Just("\\"), Just("@"), Just("?"), Just("#"), Just(".."), Just(" "), Just(",")],
        suffix in "[a-zA-Z0-9-]{1,12}",
    ) {
        let injected = format!("{prefix}{bad}{suffix}");
        prop_assert_eq!(sanitized_forwarded_host(&injected), None);
    }
}
