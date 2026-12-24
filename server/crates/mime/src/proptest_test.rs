use base64::Engine as _;
use proptest::prelude::*;
use proptest::test_runner::RngSeed;

use crate::{
    decode_charset, decode_quoted_printable, decode_transfer_encoding, decode_word, extract_addr,
    extract_body_html, extract_body_text, extract_header, parse_address, parse_address_list,
    parse_address_list_raw, parse_content_disposition, parse_from, parse_http_time,
    parse_media_type, rewrite_parts, unfold_headers, walk_parts, WalkError,
};

fn cfg() -> ProptestConfig {
    ProptestConfig {
        cases: 256,
        max_shrink_iters: 1024,
        failure_persistence: None,
        rng_seed: RngSeed::Fixed(0x5E71_0713_0000_0002),
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(cfg())]

    #[test]
    fn mime_parsers_never_panic_on_arbitrary_bytes(
        raw in proptest::collection::vec(any::<u8>(), 0..512),
        ct in proptest::collection::vec(any::<u8>(), 0..128),
        hdr_name in "[a-zA-Z0-9-]{1,24}",
    ) {
        let _ = unfold_headers(&raw);
        let _ = extract_header(&raw, &hdr_name);
        let _ = extract_addr(&raw);
        let _ = parse_from(&raw);
        let _ = parse_address(&raw);
        let _ = parse_address_list_raw(&raw);
        let _ = parse_address_list(&raw);
        let _ = decode_transfer_encoding(&raw, &ct);
        let _ = decode_quoted_printable(&raw);
        let _ = extract_body_text(&raw);
        let _ = extract_body_html(&raw);
        let _ = parse_media_type(&ct);
        let _ = parse_content_disposition(&ct);
        let _ = decode_word(&raw);
        let _ = decode_charset(&raw, &ct);
        let _ = parse_http_time(&raw);
        let _ = walk_parts(&ct, &raw, &mut |_, _| {});
        let _ = rewrite_parts(&ct, &raw, &mut |_, _| None);
    }

    #[test]
    fn invalid_address_bytes_cannot_turn_into_real_recipients(
        bytes in proptest::collection::vec(any::<u8>(),0..128),
    ){
        let value:serde_json::Value=serde_json::from_str(&parse_address_list(&bytes)).unwrap();
        prop_assert!(value.is_array());
        if std::str::from_utf8(&bytes).is_err(){
            prop_assert_eq!(value,serde_json::json!([]));
            prop_assert!(parse_address(&bytes).is_err());
        }
    }

    #[test]
    fn rfc2047_base64_word_round_trips_utf8(text in "\\PC{1,64}") {
        let encoded = base64::engine::general_purpose::STANDARD.encode(text.as_bytes());
        let word = format!("=?UTF-8?B?{encoded}?=");
        let decoded = decode_word(word.as_bytes()).expect("valid RFC 2047 B-word decodes");
        prop_assert_eq!(decoded, text.as_bytes());
    }

    #[test]
    fn base64_transfer_encoding_round_trips_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        let encoded = base64::engine::general_purpose::STANDARD.encode(&bytes);
        let folded=encoded.as_bytes().chunks(76).collect::<Vec<_>>().join(&b"\r\n"[..]);
        let decoded = decode_transfer_encoding(&folded, b"base64").unwrap();
        prop_assert_eq!(decoded, bytes);
    }

    #[test]
    fn quoted_printable_round_trips_opaque_bytes(bytes in proptest::collection::vec(any::<u8>(),0..256)) {
        let encoded=crate::TransferEncoding::QuotedPrintable.encode(&bytes);
        let decoded=decode_quoted_printable(&encoded).unwrap();
        prop_assert_eq!(decoded,bytes);
    }

    #[test]
    fn media_type_normalizes_type_and_param_keys_lowercase(
        major in "[a-zA-Z][a-zA-Z0-9-]{0,12}",
        minor in "[a-zA-Z][a-zA-Z0-9.+_-]{0,12}",
        pkey in "[a-zA-Z][a-zA-Z0-9-]{0,12}",
        pval in "[a-zA-Z0-9._-]{1,16}",
    ) {
        let header = format!(" {major}/{minor} ; {pkey}={pval} ");
        let (mt, params) = parse_media_type(header.as_bytes()).expect("valid media type");
        let expected_mt = format!("{}/{}", major.to_ascii_lowercase(), minor.to_ascii_lowercase());
        prop_assert_eq!(mt.as_slice(), expected_mt.as_bytes());
        prop_assert_eq!(
            params.get(pkey.to_ascii_lowercase().as_bytes()).map(Vec::as_slice),
            Some(pval.as_bytes())
        );

        let canonical = format!("{expected_mt}; {}={pval}", pkey.to_ascii_lowercase());
        let (mt2, params2) = parse_media_type(canonical.as_bytes()).expect("canonical re-parses");
        prop_assert_eq!(mt2, mt);
        prop_assert_eq!(params2, params);
    }

    #[test]
    fn multipart_walk_and_identity_rewrite_preserve_leaf_and_reject_excess_depth(
        leaf in "[a-zA-Z0-9 ,.!]{0,64}",
        boundary in "[a-zA-Z0-9]{8,16}",
    ) {
        let ct = format!("multipart/mixed; boundary={boundary}");
        let body = format!(
            "--{boundary}\r\nContent-Type: text/plain\r\n\r\n{leaf}\r\n--{boundary}--\r\n"
        );
        let mut seen = Vec::new();
        walk_parts(ct.as_bytes(), body.as_bytes(), &mut |_, b| seen.push(b.to_vec()))
            .expect("valid single-part multipart");
        prop_assert_eq!(seen, vec![leaf.as_bytes().to_vec()]);

        let rewritten = rewrite_parts(ct.as_bytes(), body.as_bytes(), &mut |_, _| None)
            .expect("identity rewrite succeeds");
        prop_assert_eq!(rewritten, body.as_bytes());

        // Nesting beyond MAX_NESTING (20) must fail closed with WalkError.
        let mut nested = body;
        for i in 0..22 {
            let b = format!("b{i}_{boundary}");
            nested = format!("--{b}\r\nContent-Type: multipart/mixed; boundary={}\r\n\r\n{nested}\r\n--{b}--\r\n",
                if i == 0 { boundary.clone() } else { format!("b{}_{boundary}", i - 1) });
        }
        let outer_ct = format!("multipart/mixed; boundary=b21_{boundary}");
        prop_assert_eq!(
            walk_parts(outer_ct.as_bytes(), nested.as_bytes(), &mut |_, _| {}),
            Err(WalkError)
        );
    }

    #[test]
    fn office_preflight_never_panics_and_preserves_safety_invariants(
        raw in proptest::collection::vec(any::<u8>(), 0..2048),
        name in "[a-z0-9_-]{1,16}\\.(docx|xlsx|pptx|docm|xlsm|pptm|dotx|xltx|potx|doc|xls|ppt|odt|ods|odp|rtf|csv|zip|bin|txt)",
    ) {
        use sha2::{Digest, Sha256};

        use crate::office::{
            assess_office_open_with_limits, AdmissionOutcome, FallbackPath, Integrity,
            OfficePreflightLimits, OfficePreflightRequest, OriginalLocator, PermissionFacts,
            PermissionState,
        };
        let digest: String = Sha256::digest(&raw)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let original = OriginalLocator {
            space_id: 1,
            node_id: 2,
            version_id: 3,
            content_sha256: digest,
        };
        let request = OfficePreflightRequest {
            original: &original,
            display_name: &name,
            declared_mime: None,
            declared_size: None,
            bytes: &raw,
            permissions: PermissionFacts {
                read: PermissionState::Allowed,
                download: PermissionState::Allowed,
                edit: PermissionState::Allowed,
            },
        };
        let limits = OfficePreflightLimits {
            max_input_bytes: 2048,
            max_zip_entries: 16,
            max_zip_decompressed_bytes: 4096,
            max_zip_compression_ratio: 10,
        };
        let report = assess_office_open_with_limits(&request, &limits);

        prop_assert_eq!(report.original, original);
        prop_assert_eq!(report.writeback.base_version_id, 3);
        prop_assert!(!report.writeback.overwrite_original);
        prop_assert_eq!(
            report.writeback.permitted,
            report.outcome == AdmissionOutcome::Editable
        );
        prop_assert!(!report.reasons.is_empty() || report.outcome == AdmissionOutcome::Editable);
        match report.outcome {
            AdmissionOutcome::Editable => {
                prop_assert_eq!(report.integrity, Integrity::Verified);
                prop_assert!(report.active_content.is_empty());
                prop_assert!(report.protection.is_empty());
                prop_assert!(report.reasons.is_empty());
                prop_assert!(report.fallbacks.is_empty());
                prop_assert_eq!(report.permissions.edit, PermissionState::Allowed);
            }
            AdmissionOutcome::ReadOnly => {
                prop_assert_eq!(report.integrity, Integrity::Verified);
                prop_assert!(!report.protection.is_empty());
                prop_assert!(
                    report.fallbacks
                        == vec![
                            FallbackPath::ViewReadOnly,
                            FallbackPath::DownloadOriginal,
                            FallbackPath::OpenExternally
                        ]
                );
            }
            AdmissionOutcome::ExternalRequired => {
                prop_assert_eq!(
                    report.fallbacks,
                    vec![
                        FallbackPath::DownloadOriginal,
                        FallbackPath::OpenExternally
                    ]
                );
            }
            AdmissionOutcome::Blocked => {
                prop_assert!(report.fallbacks.is_empty());
            }
        }
    }
}
mod fuzz_regressions {
    use super::*;

    #[test]
    fn empty_and_nul_inputs_fail_closed_without_panic() {
        assert!(parse_address(b"").is_err());
        assert!(parse_address(b"\x00").is_err());
        assert!(parse_media_type(b"").is_err());
    }
}
