use base64::Engine as _;
use proptest::prelude::*;
use proptest::test_runner::RngSeed;
use std::sync::Arc;
use tokio::io::BufReader;
use tokio::sync::Semaphore;

use crate::framing::{command, data, long_line, DataError, Line};
use crate::mail_auth::relaxed_aligned;
use crate::outbound::tlsrpt::{classify_tls_error, parse_tlsrpt_txt};
use crate::proxy_address_lookup::{LookupError, ProxyAddressLookup};
use crate::smime::{
    decode_enveloped_der, is_signed_message, parse_cert_pem, parse_decrypt_candidate,
};

fn cfg() -> ProptestConfig {
    ProptestConfig {
        cases: 256,
        max_shrink_iters: 1024,
        failure_persistence: None,
        rng_seed: RngSeed::Fixed(0x5E71_0713_0000_0006),
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(cfg())]

    #[test]
    fn proxy_lookup_enforces_scope_and_target_boundaries(
        target in prop_oneof![
            any::<String>(),
            "[ -~]{0,300}",
            "/cn=[a-zA-Z]{1,1050}",
            "(smtp:)?[aA]lias@example[.]org",
        ],
        local in "[a-zA-Z]{1,32}",
    ) {
        const PRIMARY: &str = "primary@example.org";
        let entries = [("SMTP", PRIMARY), ("smtp", "alias@example.org")];
        let rows = [(7, 11, Some(PRIMARY), entries.into_iter())];
        // Even a permissive DN resolver must never see padded or ambiguous targets.
        let lookup = ProxyAddressLookup::build(7, rows.into_iter(), || {
            Ok(|_, _: &str| Ok(Some(11)))
        })
        .map_err(|_| TestCaseError::fail("valid proxy snapshot rejected"))?;
        prop_assert_eq!(lookup.resolve(8, &target), Err(LookupError::InvalidTenant));
        let result = lookup.resolve(7, &target);
        if target.len() > 1024 + "X500:".len() {
            prop_assert_eq!(result, Err(LookupError::LimitExceeded));
        } else if target.is_empty()
            || target.trim_ascii() != target
            || !target.bytes().all(|b| (0x20..=0x7e).contains(&b))
        {
            prop_assert_eq!(result, Err(LookupError::InvalidTarget));
        } else if target.eq_ignore_ascii_case("alias@example.org")
            || target.eq_ignore_ascii_case("smtp:alias@example.org")
        {
            prop_assert_eq!(result, Ok(Some(PRIMARY)));
        }
        let ambiguous = format!("/cn={local}@example.org");
        prop_assert_eq!(lookup.resolve(7, &ambiguous), Err(LookupError::Ambiguous));
        for padded in [format!(" {ambiguous}"), format!("{ambiguous} ")] {
            prop_assert_eq!(lookup.resolve(7, &padded), Err(LookupError::InvalidTarget));
        }
    }

    #[test]
    fn proxy_rcpt_never_uses_the_decoded_dn_to_authorize_a_wire_domain(
        label in "[a-zA-Z]{1,20}",
        local in "[a-zA-Z0-9]{1,96}",
        foreign in any::<bool>(),
        stale in any::<bool>(),
        owner in 1i64..=i64::MAX,
    ) {
        use crate::accepted_domains::{AcceptedDomain, DomainKind};
        use crate::accepted_domains_router::{AcceptedDomainsRouter, DomainRule};
        use crate::proxy_rcpt::{Binding, Error, ProxyRcptRouter, RcptRoute};
        use setjoin_contracts::ids::Generation;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let live = Binding { tenant_id: 7, listener_id: 1, generation: Generation(2) };
        let rules = [DomainRule {
            domain: AcceptedDomain {
                tenant_id: 7,
                pattern: "*.shared.example",
                kind: DomainKind::InternalRelay,
                connector_id: None,
            },
            enabled: true,
        }];
        let primary = "current@local.shared.example";
        let rows = [(7, owner, Some(primary), [("SMTP", primary)].into_iter())];
        let calls = AtomicUsize::new(0);
        let directory = ProxyAddressLookup::build(7, rows.into_iter(), || {
            Ok(|_, _: &str| {
                calls.fetch_add(1, Ordering::Relaxed);
                Ok(Some(owner))
            })
        }).map_err(|_| TestCaseError::fail("valid directory rejected"))?;
        let router = ProxyRcptRouter::new(
            live, AcceptedDomainsRouter::new(&rules, &[]), directory,
        ).map_err(|_| TestCaseError::fail("valid binding rejected"))?;
        let suffix = if foreign { "shared.example.foreign" } else { "SHARED.example" };
        let target = format!("IMCEAEX-_cn={local}@{label}.{suffix}");
        let current = if stale { Binding { generation: Generation(3), ..live } } else { live };
        let result = router.route(current, &target, None);
        if stale {
            prop_assert_eq!(result, Err(Error::InvalidBinding));
        } else if foreign {
            prop_assert!(result.is_err());
        } else {
            prop_assert_eq!(result, Ok(RcptRoute::Local { owner, primary }));
        }
        prop_assert_eq!(calls.load(Ordering::Relaxed), usize::from(!foreign && !stale));
    }

    #[test]
    fn proxy_rcpt_allows_only_necessary_printable_imceaex_escapes(
        byte in any::<u8>(),
        lower in any::<bool>(),
    ) {
        use crate::proxy_address_lookup::rcpt_domain;
        let hex = if lower { format!("{byte:02x}") } else { format!("{byte:02X}") };
        let target = format!("IMCEAEX-_o=Org_cn=A+{hex}B@example.org");
        let canonical = (0x20..=0x7e).contains(&byte)
            && !byte.is_ascii_alphanumeric()
            && !matches!(byte, b'=' | b'-' | b'/');
        prop_assert_eq!(rcpt_domain(&target).is_ok(), canonical);
    }

    #[test]
    fn esmtp_parameters_and_sasl_handle_arbitrary_text(text in ".{0,256}") {
        use crate::{envelope::Envelope, framing::Transfer, oauth::Bearer};
        let mail = Envelope::mail(&format!("FROM:<sender@example.test> {text}")).unwrap_or_default();
        let _ = mail.rcpt(&format!("TO:<recipient@example.test> {text}"));
        let _ = Envelope::mail(&format!("FROM:<{text}> SMTPUTF8"));
        let _ = Bearer::parse("XOAUTH2", text.as_bytes());
        let _ = Bearer::parse("OAUTHBEARER", text.as_bytes());
        if let Ok(Transfer::Bdat { size, last }) = Transfer::parse("BDAT", &text, &mail, None) {
            prop_assert!(size <= mail.size.unwrap_or(crate::framing::MAX_MESSAGE));
            prop_assert!(size > 0 || last);
        }
    }

    #[test]
    fn smtp_framing_command_and_data_never_panic_on_arbitrary_bytes(
        raw in proptest::collection::vec(any::<u8>(), 0..1100),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("current-thread tokio runtime");
        let sem = Arc::new(Semaphore::new(4));
        rt.block_on(async {
            let mut slice: &[u8] = &raw;
            let mut reader = BufReader::new(&mut slice);
            if let Ok(Line::Command(line)) = command(&mut reader).await {
                assert!(line.len() <= 4096);
                assert!(!line.contains(['\r','\n','\0']));
                assert!(raw.starts_with(format!("{line}\r\n").as_bytes()));
            }
            let mut slice2: &[u8] = &raw;
            let mut reader2 = BufReader::new(&mut slice2);
            let _ = data(&mut reader2, sem).await;
        });

        let has_overlong = raw.split_inclusive(|&b| b == b'\n').any(|line| {
            let limit = match line {
                [.., b'\r', b'\n'] => 1000,
                [.., b'\n'] => 999,
                _ => 998,
            };
            line.len() > limit
        });
        prop_assert_eq!(long_line(&raw).is_some(), has_overlong);
    }

    #[test]
    fn smtp_data_dot_unstuffing_round_trips_and_rejects_bare_lf_smuggling(
        lines in proptest::collection::vec("[a-zA-Z0-9 .]{0,64}", 0..16),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("current-thread tokio runtime");
        let sem = Arc::new(Semaphore::new(4));

        // Build canonical CRLF-delimited message and dot-stuffed wire representation.
        let mut expected = Vec::new();
        let mut wire = Vec::new();
        for line in &lines {
            expected.extend_from_slice(line.as_bytes());
            expected.extend_from_slice(b"\r\n");
            if line.starts_with('.') {
                wire.push(b'.');
            }
            wire.extend_from_slice(line.as_bytes());
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b".\r\n");

        let parsed = rt.block_on(async {
            let mut slice: &[u8] = &wire;
            let mut reader = BufReader::new(&mut slice);
            data(&mut reader, sem.clone()).await
        });
        let body = match parsed {
            Ok(body) => body,
            Err(_) => return Err(TestCaseError::fail("valid dot-stuffed DATA must succeed")),
        };
        prop_assert_eq!(body.bytes, expected);

        // Bare-LF smuggling (<LF>.<CR><LF> and <LF>.<LF>) must fail closed with DataError::BareLf.
        for smuggle in [b"hello\n.\r\n".as_slice(), b"hello\n.\n".as_slice()] {
            let res = rt.block_on(async {
                let mut slice: &[u8] = smuggle;
                let mut reader = BufReader::new(&mut slice);
                data(&mut reader, sem.clone()).await
            });
            prop_assert!(matches!(res, Err(DataError::BareLf)));
        }

        // Truncated DATA without terminator must fail with DataError::Io (never silent delivery).
        let truncated = b"Subject: partial\r\n\r\nbody";
        let eof_res = rt.block_on(async {
            let mut slice: &[u8] = truncated;
            let mut reader = BufReader::new(&mut slice);
            data(&mut reader, sem).await
        });
        prop_assert!(matches!(eof_res, Err(DataError::Io)));
    }

    #[test]
    fn smtp_smime_and_policy_parsers_never_panic_and_decode_enveloped_der(
        raw in proptest::collection::vec(any::<u8>(), 0..256),
        text in "\\PC{0,128}",
        first_byte in 0u8..=255u8,
        rest in proptest::collection::vec(any::<u8>(), 0..128),
        rua in "[a-zA-Z0-9:/._@-]{1,48}",
        suffix in "[a-zA-Z0-9]{1,8}",
    ) {
        let _ = is_signed_message(&raw);
        let _ = decode_enveloped_der(&raw);
        let _ = parse_cert_pem(&text);
        let _ = parse_decrypt_candidate(&text, &text);
        let _ = parse_tlsrpt_txt(&text);
        let _ = classify_tls_error(Some(&text));
        let _ = relaxed_aligned(&text, &text);

        // Base64-wrapped CMS inside MIME must decode back to exact DER bytes.
        let mut der = Vec::with_capacity(1 + rest.len());
        der.push(first_byte);
        der.extend_from_slice(&rest);
        let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
        let mime = format!("Content-Type: application/pkcs7-mime\r\n\r\n{b64}\r\n");
        prop_assert_eq!(decode_enveloped_der(mime.as_bytes()), Ok(der));

        // TLSRPT version tag must match exact v=TLSRPTv1.
        let good_txt = format!("v=TLSRPTv1; rua={rua}");
        prop_assert_eq!(parse_tlsrpt_txt(&good_txt), Some(rua.clone()));
        let bad_txt = format!("v=TLSRPTv1{suffix}; rua={rua}");
        prop_assert_eq!(parse_tlsrpt_txt(&bad_txt), None);
    }
}
mod fuzz_regressions {
    use super::*;

    #[test]
    fn truncated_cms_der_and_unsigned_mime_fail_closed() {
        assert!(!is_signed_message(b""));
        assert!(decode_enveloped_der(b"").is_err());
        assert!(crate::smime::decrypt_multi(b"\x30\x03\x02\x01\x00", &[]).is_err());
    }
}
