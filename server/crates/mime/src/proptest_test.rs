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
        let _ = crate::checked_header(&raw, &hdr_name);
        let _ = crate::rewrite_text_parts(&raw, &mut |_, _| Ok(None));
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
    use crate::{checked_header, header_value, rewrite_text_parts, RewriteError, WordError};

    #[test]
    fn empty_and_nul_inputs_fail_closed_without_panic() {
        assert!(parse_address(b"").is_err());
        assert!(parse_address(b"\x00").is_err());
        assert!(parse_media_type(b"").is_err());
    }

    #[test]
    fn unfold_headers_resets_field_state_on_blank_line() {
        assert_eq!(
            unfold_headers(b"From: a@example.test\n\n cont"),
            b"From: a@example.test"
        );
        assert_eq!(
            unfold_headers(b"Auto-Submitted: auto-replied\r\n\r\n\tevil"),
            b"Auto-Submitted: auto-replied"
        );
        for eol in ["\n", "\r\n"] {
            let body = "From: body@example.test\r\nContent-ID: <body@example.test>";
            assert!(unfold_headers(format!("{eol}{body}").as_bytes()).is_empty());
            let wire = format!("Subject: one{eol}\ttwo{eol}{eol}{body}");
            let fields = unfold_headers(wire.as_bytes());
            assert_eq!(fields, b"Subject: one two");
            assert!(header_value(&fields, "From").is_empty());
            assert!(header_value(&fields, "Content-ID").is_empty());
        }
    }

    #[test]
    fn encoded_words_cannot_supply_mailboxes() {
        let word = "=?UTF-8?Q?ghost=40example.test?=";
        for name in ["fRoM", "Sender", "Reply-To", "To", "Cc", "Bcc"] {
            let wire = format!("{name}: {word}\r\n\r\n");
            assert_eq!(extract_header(wire.as_bytes(), name), word.as_bytes());
            assert_eq!(
                checked_header(wire.as_bytes(), name),
                Err(WordError::Invalid)
            );
            let fields = crate::ImportFields::parse(wire.as_bytes());
            assert!(fields.from_addr.is_empty() && fields.from_name.is_empty());
            assert_eq!(fields.to_json, "[]");
            assert_eq!(fields.cc_json, "[]");
            assert_eq!(fields.bcc_json, "[]");
        }
        let wire = format!("From: {word} <real@example.test>\r\n\r\n");
        let fields = crate::ImportFields::parse(wire.as_bytes());
        assert_eq!(fields.from_addr, b"real@example.test");
        assert_eq!(fields.from_name, b"ghost@example.test");
    }

    #[test]
    fn display_name_joins_check_markers_across_encoded_words() {
        let words = "=?UTF-8?Q?Al?= \t=?US-ASCII?B?aWNl?=";
        let nested = "=?UTF-8?Q?=3D?= =?UTF-8?Q?=3FUTF-8=3FQ=3Fagain=3F=3D?=";
        for address in [
            format!("Dr {words} <a@example.test>"),
            format!("a@example.test (Dr {words})"),
        ] {
            assert_eq!(parse_from(address.as_bytes()).0, b"Dr Alice");
            assert!(parse_address(address.replace(words, nested).as_bytes()).is_err());
        }
    }

    #[test]
    fn single_words_enforce_wire_length_and_reject_malformed_or_hidden_controls() {
        let valid = format!("=?UTF-8?Q?{}?=", "a".repeat(63));
        assert_eq!(valid.len(), 75);
        let message = format!("Subject: {valid}\r\n\r\n");
        assert_eq!(
            checked_header(message.as_bytes(), "Subject"),
            Ok(vec![b'a'; 63])
        );
        let address = format!("{valid} <a@example.test>");
        assert_eq!(parse_from(address.as_bytes()).0, vec![b'a'; 63]);

        let long = format!("=?UTF-8?Q?{}?=", "a".repeat(64));
        let address = format!("{long} <a@example.test>");
        assert!(parse_address(address.as_bytes()).is_err());
        for word in [
            long.as_str(),
            "=?UTF-8?Q?a?b?=",
            "=?UTF-8?Q?bad=A?=",
            "=?UTF-8?B?YR==?=",
            "=?UTF-8?B?AA==?=",
            "=?ISO-8859-1?Q?=0D?=",
            "=?US-ASCII?Q?=0A?=",
            "=?UTF-8?Q?=3D=3Fhidden?=",
        ] {
            let message = format!("Subject: {word}\r\n\r\n");
            assert_eq!(
                checked_header(message.as_bytes(), "Subject"),
                Err(WordError::Invalid),
                "{word}"
            );
            assert_eq!(
                extract_header(message.as_bytes(), "Subject"),
                word.as_bytes()
            );

            let run = format!("=?UTF-8?Q?ok?= {word}");
            let message = format!("Subject: {run}\r\n\r\n");
            assert_eq!(
                checked_header(message.as_bytes(), "Subject"),
                Ok(run.into_bytes())
            );
        }
        let payload = "a".repeat(crate::header_folding_abuse_guard::MAX_FIELD_BYTES);
        let word = format!("=?UTF-8?Q?{payload}?=");
        assert_eq!(decode_word(word.as_bytes()), Err(WordError::Invalid));
    }

    #[test]
    fn physical_header_controls_fail_before_trimming_but_body_bytes_are_opaque() {
        for value in ["a\0b", "a\rb", "end\r", "one\r\n \rtwo"] {
            let wire = format!("Subject: {value}\r\n\r\ntext");
            assert_eq!(
                checked_header(wire.as_bytes(), "Subject"),
                Err(WordError::Invalid)
            );
            assert_eq!(
                rewrite_text_parts(wire.as_bytes(), &mut |_, _| Ok(None)),
                Err(RewriteError::Headers)
            );
            let part = format!("--b\r\nX-Value: {value}\r\n\r\ntext\r\n--b--");
            assert_rejected_part(part.as_bytes());
        }
        let wire = b"Subject: one\r\n\ttwo\r\n\r\nbody\0\rbytes";
        assert_eq!(checked_header(wire, "Subject"), Ok(b"one two".to_vec()));
        assert_eq!(
            rewrite_text_parts(wire, &mut |_, _| Ok(None)),
            Ok(wire.to_vec())
        );
        assert_eq!(extract_header(b"Subject: a\0b\r\n\r\n", "Subject"), b"a\0b");
        assert_eq!(checked_header(b"\r\nSubject: a\0b", "Subject"), Ok(vec![]));
    }

    #[test]
    fn oversized_header_block_is_never_partially_selected() {
        let limit = crate::header_folding_abuse_guard::MAX_HEADER_BYTES;
        let prefix = "Subject: keep\nX: ";
        let mut headers = format!("{prefix}{}\n", "a".repeat(limit - prefix.len() - 1));
        let message = format!("{headers}\nbody");
        assert_eq!(header_value(message.as_bytes(), "Subject"), b"keep");
        headers.insert(headers.len() - 1, 'a');
        headers.push_str("\nbody");
        assert_eq!(
            checked_header(headers.as_bytes(), "Subject"),
            Err(WordError::Invalid)
        );
        assert!(header_value(headers.as_bytes(), "Subject").is_empty());
        assert!(extract_body_text(headers.as_bytes()).is_empty());
    }

    const MIXED: &[u8] = b"multipart/mixed; boundary=b";

    #[test]
    fn folded_parameters_preserve_literal_boundary_and_filename_whitespace() {
        use crate::nested_multipart_depth_guard::{inspect, Policy};

        let header = "cOnTeNt-TyPe: multipart/mixed;\r\n boundary=\"a\r\n  b\"\r\n\r\n";
        let body = "--a  b\r\nContent-Type: text/plain\r\n\r\ntext\r\n--a  b--";
        let wire = format!("{header}{body}");
        assert_eq!(extract_body_text(wire.as_bytes()), b"text");
        assert!(inspect(wire.as_bytes(), Policy::MAX).is_ok());
        assert_eq!(
            rewrite_text_parts(wire.as_bytes(), &mut |_, _| Ok(None)),
            Ok(wire.as_bytes().to_vec())
        );
        let wrong = format!("{header}{}", body.replace("a  b", "a b"));
        assert!(extract_body_text(wrong.as_bytes()).is_empty());
        assert!(inspect(wrong.as_bytes(), Policy::MAX).is_err());
        assert_eq!(
            rewrite_text_parts(wrong.as_bytes(), &mut |_, _| Ok(None)),
            Err(RewriteError::Multipart)
        );
        let disposition = b"Content-Disposition: attachment\r\n ; filename=\"a\r\n  b.txt\"";
        assert_eq!(
            header_value(disposition, "Content-Disposition"),
            b"attachment ; filename=\"a  b.txt\""
        );
    }

    #[test]
    fn missing_part_type_defaults_follow_the_immediate_parent() {
        let wire = concat!(
            "Content-Type: multipart/Digest; boundary=d\r\n\r\n",
            "--d\r\n\r\nSubject: embedded\r\n\r\noriginal\r\n",
            "--d\r\nContent-Type: multipart/mixed; boundary=m\r\n\r\n",
            "--m\r\n\r\nplain\r\n--m--\r\n",
            "--d\r\nContent-Type: text/plain\r\n\r\nexplicit\r\n--d--"
        );
        assert_eq!(extract_body_text(wire.as_bytes()), b"plain");
        let mut visits = Vec::new();
        let result = rewrite_text_parts(wire.as_bytes(), &mut |_, bytes| {
            visits.push(bytes.to_vec());
            Ok(Some(b"edited".to_vec()))
        });
        assert_eq!(visits, [b"plain".as_slice(), b"explicit"]);
        let expected = wire.replace("\r\nplain\r\n", "\r\nedited\r\n");
        assert_eq!(
            result,
            Ok(expected.replace("explicit", "edited").into_bytes())
        );
    }

    fn assert_rejected_part(body: &[u8]) {
        let mut visits = 0;
        assert_eq!(
            walk_parts(MIXED, body, &mut |_, _| visits += 1),
            Err(WalkError)
        );
        assert_eq!(visits, 0);
    }

    #[test]
    fn duplicate_content_ids_fail_within_an_entity_and_across_nested_parts() {
        let fields = "Content-ID: <a@example.test>\r\ncontent-id: <b@example.test>";
        assert!(header_value(fields.as_bytes(), "Content-ID").is_empty());
        assert_eq!(
            checked_header(fields.as_bytes(), "Content-ID"),
            Err(WordError::Invalid)
        );
        assert_rejected_part(format!("--b\r\n{fields}\r\n\r\ntext\r\n--b--").as_bytes());

        let valid = concat!(
            "Content-ID: <root@example.test>\r\n",
            "Content-Type: multipart/mixed; boundary=b\r\n\r\n",
            "--b\r\nContent-ID: <first@example.test>\r\nContent-Type: text/plain\r\n\r\nearly\r\n",
            "--b\r\nContent-ID: <group@example.test>\r\n",
            "Content-Type: multipart/related; boundary=c\r\n\r\n",
            "--c\r\nContent-ID:\r\n <last@example.test>\r\nContent-Type: image/png\r\n\r\n",
            "opaque\r\n--c--\r\n--b--\r\n"
        );
        assert_eq!(extract_body_text(valid.as_bytes()), b"early");
        for duplicate in ["ROOT", "First", "group"] {
            let wire = valid.replace("last@", &format!("{duplicate}@"));
            assert!(extract_body_text(wire.as_bytes()).is_empty());
            assert_eq!(
                rewrite_text_parts(wire.as_bytes(), &mut |_, _| Ok(Some(b"edited".to_vec()))),
                Err(RewriteError::Multipart)
            );
        }
        assert_eq!(
            rewrite_text_parts(valid.as_bytes(), &mut |_, _| Ok(None)),
            Ok(valid.as_bytes().to_vec())
        );
    }

    #[test]
    fn malformed_or_encoded_content_ids_cannot_alias_a_literal_id() {
        let id = format!(
            "<{}@{}.{}.{}>",
            "a".repeat(64),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(id.len(), 256);
        let exact = format!("Content-ID: {id}");
        assert_eq!(header_value(exact.as_bytes(), "Content-ID"), id.as_bytes());
        let over = exact.replace('>', "e>");
        for fields in [
            "Content-ID:",
            over.as_str(),
            "Content-ID: <a@example.test>\r\ncOnTeNt-Id : <b@example.test>",
            "Content-ID:\r\n =?UTF-8?Q?=3Ca=40example.test=3E?=",
        ] {
            assert!(extract_header(fields.as_bytes(), "content-id").is_empty());
            assert_eq!(
                checked_header(fields.as_bytes(), "Content-ID"),
                Err(WordError::Invalid)
            );
            let part = format!("--b\r\n{fields}\r\n\r\ntext\r\n--b--");
            assert_rejected_part(part.as_bytes());
        }
    }

    #[test]
    fn ambiguous_mime_declarations_fail_at_root_and_in_nested_parts() {
        for declaration in [
            "Content-Type: \t",
            "Content-Transfer-Encoding: \t",
            "Content-Transfer-Encoding : base64",
            "Content-Type: text/plain\r\ncontent-type: multipart/mixed; boundary=c",
            "Content-Transfer-Encoding: 7bit\r\ncontent-transfer-encoding: base64",
            "Content-Type: multipart/mixed; boundary=c\r\nContent-Transfer-Encoding: base64",
        ] {
            let entity = format!(
                "{declaration}\r\n\r\n--c\r\nContent-Type: text/plain\r\n\r\ntext\r\n--c--"
            );
            assert!(extract_body_text(entity.as_bytes()).is_empty());
            let mut visits = 0;
            let result = rewrite_text_parts(entity.as_bytes(), &mut |_, _| {
                visits += 1;
                Ok(None)
            });
            assert_eq!(result, Err(RewriteError::Headers));
            assert_eq!(visits, 0);
            assert_rejected_part(format!("--b\r\n{entity}\r\n--b--").as_bytes());
        }
    }

    #[test]
    fn mixed_line_endings_cannot_hide_a_sibling() {
        // Neither side of an LF delimiter can switch to CRLF.
        let lf_part = "--b\nContent-ID: <a@example.test>\n\ntext";
        let lf_wire = format!("{lf_part}\r\n{lf_part}\n--b--");
        assert_rejected_part(lf_wire.as_bytes());
        assert_rejected_part(b"--b\n\ntext\r\n--b--");
        assert_rejected_part(b"preamble\n--b\r\n\r\ntext\r\n--b--");
        assert_rejected_part(b"--b--\n--b\n\ntext\n--b--");
        assert_rejected_part(b"--b\nContent-Type: text/plain\n\ntext\n--b\r\nContent-Type: text/plain\r\n\r\ntext\r\n--b--");
        // In a CRLF message, a bare-LF delimiter line stays literal payload text
        // (matches corpus vector mp-lf-boundary-in-crlf-body).
        let crlf_wire = "--b\r\nContent-Type: text/plain\r\n\r\nsafe\n--b--\r\nstill part\r\n--b--";
        let mut leaves = 0;
        let ok = rewrite_parts(MIXED, crlf_wire.as_bytes(), &mut |_, bytes| {
            leaves += 1;
            assert_eq!(bytes, b"safe\n--b--\r\nstill part");
            None
        });
        assert_eq!(ok, Ok(crlf_wire.as_bytes().to_vec()));
        assert_eq!(leaves, 1);
    }

    #[test]
    fn replacements_cannot_split_a_leaf_or_close_an_ancestor() {
        let wire = b"--b\r\nContent-Type: multipart/mixed; boundary=c\r\n\r\n\
                     --c\r\n\r\ntext\r\n--c--\r\n--b--";
        for replacement in [
            "first\r\n--c\r\n\r\nsecond",
            "first\r\n--c--",
            "first\r\n--b--\t",
        ] {
            assert_eq!(
                rewrite_parts(MIXED, wire, &mut |_, _| Some(
                    replacement.as_bytes().to_vec()
                )),
                Err(WalkError)
            );
        }
        let safe = b"inline --b--\r\n--case";
        let result = rewrite_parts(MIXED, wire, &mut |_, _| Some(safe.to_vec())).unwrap();
        let mut parts = Vec::new();
        walk_parts(MIXED, &result, &mut |_, part| parts.push(part.to_vec())).unwrap();
        assert_eq!(parts, [safe]);
    }

    #[test]
    fn filling_empty_nested_leaf_keeps_the_closing_delimiter_on_its_own_line() {
        for eol in ["\r\n", "\n"] {
            let head = format!(
                "--b{eol}Content-Type: multipart/mixed; boundary=c{eol}{eol}\
                 --c{eol}Content-Type: text/plain{eol}{eol}"
            );
            let tail = format!("--c--{eol}--b--");
            for gap in ["", eol] {
                let wire = format!("{head}{gap}{tail}");
                let result = rewrite_parts(MIXED, wire.as_bytes(), &mut |_, bytes| {
                    assert!(bytes.is_empty());
                    Some(b"filled".to_vec())
                });
                assert_eq!(result, Ok(format!("{head}filled{eol}{tail}").into_bytes()));
                assert_eq!(
                    rewrite_parts(MIXED, wire.as_bytes(), &mut |_, _| Some(Vec::new())),
                    Ok(wire.into_bytes())
                );
            }
        }
    }

    #[test]
    fn multipart_limits_count_all_openings_across_containers() {
        let leaf = "--c\r\nContent-Type: text/plain\r\n\r\nx\r\n";
        let nested = "--b\r\nContent-Type: multipart/mixed; boundary=c\r\n\r\n";
        // Root and nested container consume two of 4096 entity slots.
        let wire = format!("{nested}{}--c--\r\n--b--", leaf.repeat(4094));
        let mut count = 0;
        assert_eq!(
            walk_parts(MIXED, wire.as_bytes(), &mut |_, _| count += 1),
            Ok(())
        );
        assert_eq!(count, 4094);
        let excess = format!("{nested}{}--c--\r\n--b--", leaf.repeat(4095));
        assert_rejected_part(excess.as_bytes());
    }

    #[test]
    fn boundary_length_and_depth_are_inclusive() {
        for (size, expected) in [(70, Ok(())), (71, Err(WalkError))] {
            let token = "b".repeat(size);
            let media = format!("multipart/mixed; boundary={token}");
            let body = format!("--{token}\r\n\r\nx\r\n--{token}--");
            assert_eq!(
                walk_parts(media.as_bytes(), body.as_bytes(), &mut |_, _| {}),
                expected
            );
        }
        let mut body = String::from("--b0\r\nContent-Type: text/plain\r\n\r\nx\r\n--b0--");
        for level in 1..=20 {
            body = format!(
                "--b{level}\r\nContent-Type: multipart/mixed; boundary=b{}\r\n\r\n\
                 {body}\r\n--b{level}--",
                level - 1
            );
            if level >= 19 {
                let media = format!("multipart/mixed; boundary=b{level}");
                let mut seen = Vec::new();
                let result = walk_parts(media.as_bytes(), body.as_bytes(), &mut |_, part| {
                    seen.push(part.to_vec());
                });
                if level == 19 {
                    assert_eq!(result, Ok(()));
                    assert_eq!(seen, [b"x"]);
                } else {
                    assert_eq!(result, Err(WalkError));
                    assert!(seen.is_empty());
                }
            }
        }
    }
}
