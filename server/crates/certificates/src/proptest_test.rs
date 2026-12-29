use proptest::prelude::*;
use proptest::test_runner::RngSeed;

use crate::{
    certificate, encode_pem, fingerprint, first_certificate_dates, first_certificate_email,
    first_certificate_encrypt_capable, first_pem_bytes, parse_chain, validate_chain, ChainError,
};

fn cfg() -> ProptestConfig {
    ProptestConfig {
        cases: 256,
        max_shrink_iters: 1024,
        failure_persistence: None,
        rng_seed: RngSeed::Fixed(0x5E71_0713_0000_0003),
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(cfg())]

    #[test]
    fn certificates_parsers_never_panic_on_arbitrary_bytes(
        raw in proptest::collection::vec(any::<u8>(), 0..512),
        now in any::<i64>(),
    ) {
        let _ = certificate::parse(&raw);
        let _ = certificate::accepts_der(&raw);
        let _ = first_certificate_dates(&raw);
        let _ = first_certificate_encrypt_capable(&raw);
        let _ = first_certificate_email(&raw);
        let _ = first_pem_bytes(&raw);
        let _ = parse_chain(&raw);
        let _ = validate_chain(&raw, now);
    }

    #[test]
    fn pem_armor_round_trips_arbitrary_payload_bytes(
        payload in proptest::collection::vec(any::<u8>(), 0..256),
        prefix in prop_oneof![Just(String::new()), "[a-zA-Z0-9 \r\n]{0,32}\n"],
    ) {
        let pem = format!("{prefix}{}", encode_pem(&payload));
        prop_assert_eq!(first_pem_bytes(pem.as_bytes()), Some(payload));
    }

    #[test]
    fn pem_armor_ignores_begin_marker_not_at_line_start(
        payload in proptest::collection::vec(any::<u8>(), 1..64),
        inline_prefix in "[a-zA-Z0-9]{1,8}",
    ) {
        let pem = format!("{inline_prefix}{}", encode_pem(&payload));
        prop_assert_eq!(first_pem_bytes(pem.as_bytes()), None);
    }

    #[test]
    fn non_sequence_der_inside_pem_is_rejected_fail_closed(
        first_byte in 0u8..=255u8,
        rest in proptest::collection::vec(any::<u8>(), 0..128),
    ) {
        prop_assume!(first_byte != 0x30);
        let mut bad_der = Vec::with_capacity(1 + rest.len());
        bad_der.push(first_byte);
        bad_der.extend_from_slice(&rest);
        let pem = encode_pem(&bad_der);
        prop_assert!(certificate::parse(&bad_der).is_err());
        prop_assert!(!certificate::accepts_der(&bad_der));
        prop_assert_eq!(parse_chain(pem.as_bytes()), Err(ChainError::Invalid));
        prop_assert_eq!(first_certificate_dates(pem.as_bytes()), None);
        prop_assert!(!first_certificate_encrypt_capable(pem.as_bytes()));
    }

    #[test]
    fn fingerprint_is_always_64_lowercase_hex_digits(raw in proptest::collection::vec(any::<u8>(), 0..512)) {
        let fp = fingerprint(&raw);
        prop_assert_eq!(fp.len(), 64);
        prop_assert!(fp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    }
}
mod fuzz_regressions {
    use super::*;

    #[test]
    fn pem_retry_after_unmatched_end_requires_a_line_start() {
        let inline = format!("\n-----END {}", encode_pem(b"inline"));
        assert_eq!(first_pem_bytes(inline.as_bytes()), None);

        let recovered = format!("{inline}{}", encode_pem(b"next"));
        assert_eq!(
            first_pem_bytes(recovered.as_bytes()),
            Some(b"next".to_vec())
        );
    }

    #[test]
    fn pem_header_scan_stops_before_unmatched_end_with_colon() {
        for header in ["", "Name: value\n"] {
            let malformed = format!("-----BEGIN A-----\n{header}-----END B:C-----\n");
            assert_eq!(first_pem_bytes(malformed.as_bytes()), None);

            let recovered = format!("{malformed}{}", encode_pem(b"next"));
            assert_eq!(
                first_pem_bytes(recovered.as_bytes()),
                Some(b"next".to_vec())
            );
        }
    }

    #[test]
    fn truncated_der_and_empty_pem_fail_closed() {
        assert!(certificate::parse(b"\x30\x00").is_err());
        assert_eq!(parse_chain(b""), Err(ChainError::Invalid));
    }
}
