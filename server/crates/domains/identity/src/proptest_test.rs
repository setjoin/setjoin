use proptest::prelude::*;
use proptest::test_runner::RngSeed;

use crate::oidc::{query_response, redirect_error, valid_origins, Client, CodeCipher};
use crate::saml_acs::{parse_pins, process, time, xml, Expect};

fn cfg() -> ProptestConfig {
    ProptestConfig {
        cases: 256,
        max_shrink_iters: 1024,
        failure_persistence: None,
        rng_seed: RngSeed::Fixed(0x5E71_0713_0000_0007),
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(cfg())]

    #[test]
    fn saml_parsers_never_panic_on_arbitrary_inputs(
        raw in proptest::collection::vec(any::<u8>(), 0..512),
        text in "\\PC{0,256}",
    ) {
        let expect = Expect {
            idp_entity_id: "https://idp.example/saml",
            audiences: &["https://sp.example/saml".to_owned()],
            acs_url: "https://sp.example/auth/saml/acs",
            in_response_to: None,
            now: 1_700_000_000,
        };
        let _ = xml::parse(&text);
        let _ = parse_pins(&text);
        let _ = time(&text);
        let _ = process(&raw, &[], &expect);
    }

    #[test]
    fn saml_xml_refuses_dtd_comments_duplicate_ids_and_excess_depth(
        tag in "[a-zA-Z][a-zA-Z0-9]{0,12}",
        id_val in "[a-zA-Z0-9_-]{1,16}",
        extra_depth in 1usize..=8,
    ) {
        let with_dtd = format!("<!DOCTYPE {tag}><{tag}/>");
        prop_assert!(xml::parse(&with_dtd).is_err());

        let with_comment = format!("<{tag}><!-- split --></{tag}>");
        let doc = xml::parse(&with_comment).expect("commented XML parses structurally");
        prop_assert!(xml::refuse_comments(&doc).is_err());

        let with_pi = format!("<{tag}><?pi data?></{tag}>");
        let doc_pi = xml::parse(&with_pi).expect("PI XML parses structurally");
        prop_assert!(xml::refuse_comments(&doc_pi).is_err());

        let dup_ids = format!("<{tag} ID=\"{id_val}\"><child Id=\"{id_val}\"/></{tag}>");
        let doc_ids = xml::parse(&dup_ids).expect("dup-ID XML parses structurally");
        prop_assert!(xml::ids(&doc_ids).is_err());

        // Depth > MAX_DEPTH (32) must be rejected fail-closed.
        let depth = xml::MAX_DEPTH + extra_depth;
        let mut deep = String::new();
        for _ in 0..=depth {
            deep.push('<');
            deep.push_str(&tag);
            deep.push('>');
        }
        for _ in 0..=depth {
            deep.push_str("</");
            deep.push_str(&tag);
            deep.push('>');
        }
        prop_assert!(xml::parse(&deep).is_err());
    }

    #[test]
    fn oidc_parsers_and_code_cipher_round_trip_and_reject_tampering(
        secret in proptest::collection::vec(any::<u8>(), 1..64),
        plain in "\\PC{0,256}",
        raw_query in "\\PC{0,256}",
        k in "[a-zA-Z0-9_-]{1,16}",
        v in "[a-zA-Z0-9._-]{1,32}",
    ) {
        let _ = crate::issuance::form(raw_query.as_bytes());
        let _ = valid_origins(&raw_query);
        let uri = query_response("https://rp.example/cb", &[(&k, &v)], false);
        prop_assert!(uri.starts_with("https://rp.example/cb?"));

        let client = Client {
            id: "c1".into(),
            redirects: vec!["https://rp.example/cb".into()],
            scopes: vec!["openid".into()],
            grants: vec!["authorization_code".into()],
            public: false,
        };
        prop_assert_eq!(redirect_error(&client, "https://rp.example/cb", "code"), None);
        prop_assert!(redirect_error(&client, &raw_query, "code").is_some() || raw_query == "https://rp.example/cb");

        let cipher = CodeCipher::new(&secret).expect("non-empty secret builds CodeCipher");
        let token = cipher.encrypt(&plain).expect("encrypt succeeds");
        prop_assert_eq!(cipher.decrypt(&token), Some(plain));

        // Corrupting the ciphertext/tag segment must fail AEAD verification.
        let mut tampered = token.clone();
        let last = tampered.pop().unwrap_or('A');
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        prop_assert_eq!(cipher.decrypt(&tampered), None);
    }
}
mod fuzz_regressions {
    use super::*;

    #[test]
    fn saml_doctype_and_empty_keys_fail_closed() {
        let expect = Expect {
            idp_entity_id: "https://idp.example/saml",
            audiences: &["https://sp.example/saml".to_owned()],
            acs_url: "https://sp.example/auth/saml/acs",
            in_response_to: None,
            now: 1_700_000_000,
        };
        assert!(xml::parse("<!DOCTYPE foo><foo/>").is_err());
        assert!(process(b"<Response/>", &[], &expect).is_err());
    }
}
