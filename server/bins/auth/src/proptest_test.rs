use proptest::prelude::*;
use proptest::test_runner::RngSeed;

use crate::authority::normalize_path;
use crate::dpop::{forwarded_proto_token, sanitized_forwarded_host};
use crate::oidc::{form_error, valid_form};
use crate::rp::cookie_value;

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
        let normalized = normalize_path(&raw);
        if normalized.len() > 1 {
            prop_assert!(!normalized.ends_with('/'));
        }
        prop_assert!(!normalized.contains("//"));

        let _ = forwarded_proto_token(&raw);
        let _ = sanitized_forwarded_host(&raw);
        let _ = form_error(&raw);
        let filtered = valid_form(&raw);
        for part in filtered.split('&').filter(|p| !p.is_empty()) {
            prop_assert_eq!(form_error(part), None);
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
