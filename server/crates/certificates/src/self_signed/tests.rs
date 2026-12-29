use super::*;
use p256::{
    ecdsa::signature::Verifier,
    pkcs8::{DecodePrivateKey, DecodePublicKey},
};
use x509_parser::{
    certification_request::X509CertificationRequest,
    extensions::{GeneralName, ParsedExtension},
    pem::parse_x509_pem,
    prelude::{FromDer, X509Version},
};

fn leaf() -> CertificateParams<'static> {
    let mut params = CertificateParams::new(1_700_000_001, 1_731_536_002);
    params.common_name = Some("Mail Service");
    params
}

fn check_pem(pem: &str, label: &str, der: &[u8]) {
    assert!(!pem.contains('\r'));
    let (rest, decoded) = parse_x509_pem(pem.as_bytes()).unwrap();
    assert!(rest.is_empty());
    assert_eq!(decoded.label, label);
    assert!(decoded.contents == der);
}

fn check_round_trip(params: &CertificateParams<'_>, result: &GeneratedCertificate) {
    check_pem(
        &result.certificate_pem,
        "CERTIFICATE",
        &result.certificate_der,
    );
    check_pem(&result.csr_pem, "CERTIFICATE REQUEST", &result.csr_der);
    check_pem(
        result.private_key_pem(),
        "PRIVATE KEY",
        result.private_key_der(),
    );
    assert_eq!(
        format!("{result:?}"),
        "GeneratedCertificate { private_key: \"[REDACTED]\", .. }"
    );

    let cert = crate::certificate::parse(&result.certificate_der).unwrap();
    let (rest, csr) = X509CertificationRequest::from_der(&result.csr_der).unwrap();
    assert!(rest.is_empty());
    let info = &csr.certification_request_info;
    assert_eq!(cert.version(), X509Version::V3);
    assert_eq!(info.version, X509Version::V1);
    assert_eq!(cert.issuer(), cert.subject());
    assert_eq!(cert.subject(), &info.subject);
    assert_eq!(cert.public_key(), &info.subject_pki);
    assert_eq!(cert.validity().not_before.timestamp(), params.not_before);
    assert_eq!(cert.validity().not_after.timestamp(), params.not_after);
    assert_eq!(cert.tbs_certificate.signature, cert.signature_algorithm);
    assert_eq!(cert.signature_algorithm, csr.signature_algorithm);
    assert!(cert.signature_algorithm.parameters.is_none());
    assert_eq!(info.attributes().len(), 1);
    assert!(csr
        .requested_extensions()
        .unwrap()
        .eq(cert.extensions().iter().map(|ext| ext.parsed_extension())));

    let spki = cert.public_key().raw;
    let signed = [
        (
            cert.tbs_certificate.as_ref(),
            cert.signature_value.data.as_ref(),
        ),
        (info.raw, csr.signature_value.data.as_ref()),
    ];
    match params.curve {
        Curve::P256 => {
            use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
            assert_eq!(
                cert.signature_algorithm.algorithm.to_id_string(),
                "1.2.840.10045.4.3.2"
            );
            let public = VerifyingKey::from_public_key_der(spki).unwrap();
            let key = SigningKey::from_pkcs8_der(result.private_key_der()).unwrap();
            assert_eq!(key.verifying_key(), &public);
            for (body, bytes) in signed {
                let signature = Signature::from_der(bytes).unwrap();
                public.verify(body, &signature).unwrap();
                assert!(public.verify(&body[1..], &signature).is_err());
            }
        }
        Curve::P384 => {
            use p384::ecdsa::{Signature, SigningKey, VerifyingKey};
            assert_eq!(
                cert.signature_algorithm.algorithm.to_id_string(),
                "1.2.840.10045.4.3.3"
            );
            let public = VerifyingKey::from_public_key_der(spki).unwrap();
            let key = SigningKey::from_pkcs8_der(result.private_key_der()).unwrap();
            assert_eq!(key.verifying_key(), &public);
            for (body, bytes) in signed {
                let signature = Signature::from_der(bytes).unwrap();
                public.verify(body, &signature).unwrap();
                assert!(public.verify(&body[1..], &signature).is_err());
            }
        }
    }
}

#[test]
fn both_curves_sign_matching_leaf_and_request() {
    assert_eq!(leaf().curve, Curve::P256);
    for curve in [Curve::P256, Curve::P384] {
        let mut params = leaf();
        params.curve = curve;
        params.serial = Some([0xff; 16]);
        params.dns_names = &["mail.example.test", "*.example.test"];
        params.ip_addresses = &["192.0.2.1", "2001:db8::1"];
        let result = generate(&params).unwrap();
        check_round_trip(&params, &result);
        let cert = crate::certificate::parse(&result.certificate_der).unwrap();
        assert_eq!(
            crate::certificate::common_name(cert.subject()),
            "Mail Service"
        );
        assert_eq!(cert.raw_serial(), &i128::MAX.to_be_bytes());
        let basic = cert.basic_constraints().unwrap().unwrap();
        assert!(basic.critical && !basic.value.ca);
        let ku = cert.key_usage().unwrap().unwrap();
        assert!(ku.critical && ku.value.digital_signature());
        assert_eq!(ku.value.flags, 1);
        let eku = cert.extended_key_usage().unwrap().unwrap();
        assert!(!eku.critical && eku.value.server_auth && eku.value.client_auth);
        let san = cert.subject_alternative_name().unwrap().unwrap();
        assert!(!san.critical);
        assert_eq!(
            san.value.general_names,
            [
                GeneralName::DNSName("mail.example.test"),
                GeneralName::DNSName("*.example.test"),
                GeneralName::IPAddress(&[192, 0, 2, 1]),
                GeneralName::IPAddress(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            ]
        );
    }
}

#[test]
fn ca_has_cert_sign_and_key_identifier_without_leaf_usages() {
    let mut params = leaf();
    params.is_ca = true;
    params.not_before = 1;
    params.not_after = 1 + 3650 * 86_400;
    params.serial = Some(128u128.to_be_bytes());
    let result = generate(&params).unwrap();
    check_round_trip(&params, &result);
    let cert = crate::certificate::parse(&result.certificate_der).unwrap();
    assert_eq!(cert.raw_serial(), &[0, 128]);
    let basic = cert.basic_constraints().unwrap().unwrap();
    assert!(basic.critical && basic.value.ca);
    let ku = cert.key_usage().unwrap().unwrap();
    assert!(ku.critical && ku.value.key_cert_sign());
    assert_eq!(ku.value.flags, 1 << 5);
    assert!(cert.extended_key_usage().unwrap().is_none());
    assert!(cert.subject_alternative_name().unwrap().is_none());
    assert!(cert.extensions().iter().any(|ext| matches!(
        ext.parsed_extension(),
        ParsedExtension::SubjectKeyIdentifier(id) if id.0 == &Sha256::digest(cert.public_key().raw)[..]
    )));
}

#[test]
fn san_only_crosses_utc_time_cutover_and_uses_fresh_keys_and_serials() {
    let mut params = CertificateParams::new(2_524_607_999, 2_524_608_000);
    params.ip_addresses = &["2001:db8::1"];
    let first = generate(&params).unwrap();
    let second = generate(&params).unwrap();
    check_round_trip(&params, &first);
    let cert = crate::certificate::parse(&first.certificate_der).unwrap();
    let other = crate::certificate::parse(&second.certificate_der).unwrap();
    assert_ne!(cert.public_key(), other.public_key());
    assert_ne!(cert.raw_serial(), other.raw_serial());
    assert!((1..=16).contains(&cert.raw_serial().len()));
    assert!(cert.raw_serial()[0] < 128 && cert.raw_serial().iter().any(|b| *b != 0));
    assert!(cert.subject().iter_common_name().next().is_none());
    assert!(cert.issuer().iter_attributes().next().is_some());
    assert!(cert.subject_alternative_name().unwrap().unwrap().critical);
    let times = b"\x17\x0d491231235959Z\x18\x0f20500101000000Z";
    assert!(cert
        .tbs_certificate
        .as_ref()
        .windows(times.len())
        .any(|w| w == times));
}

#[test]
fn dns_only_accepts_253_octets_and_last_generalized_time() {
    let name = format!("{}a", "a.".repeat(126));
    let names = [name.as_str()];
    let mut params = CertificateParams::new(253_402_300_798, 253_402_300_799);
    params.dns_names = &names;
    let result = generate(&params).unwrap();
    check_round_trip(&params, &result);
    let cert = crate::certificate::parse(&result.certificate_der).unwrap();
    let san = cert.subject_alternative_name().unwrap().unwrap();
    assert!(san.critical);
    assert_eq!(san.value.general_names, [GeneralName::DNSName(&name)]);
}

#[test]
fn rejects_invalid_or_unrepresentable_windows_without_overflow() {
    for (start, end) in [
        (i64::MIN, i64::MAX),
        (-1, 1),
        (0, 1),
        (1, 0),
        (1, -1),
        (1, 1),
        (2, 1),
        (1, 3650 * 86_400 + 2),
        (253_402_300_799, 253_402_300_800),
        (i64::MAX - 1, i64::MAX),
    ] {
        let mut params = leaf();
        params.not_before = start;
        params.not_after = end;
        assert_eq!(
            generate(&params).unwrap_err(),
            GenerationError::InvalidValidity
        );
    }
}

#[test]
fn rejects_empty_identity_invalid_cn_and_excess_names() {
    let mut params = CertificateParams::new(1, 2);
    assert_eq!(
        generate(&params).unwrap_err(),
        GenerationError::MissingIdentity
    );
    params.dns_names = &["mail.example.test"];
    for cn in [
        "",
        "  ",
        " leading",
        "trailing ",
        "a\0b",
        "a\nb",
        &"a".repeat(65),
    ] {
        params.common_name = Some(cn);
        assert_eq!(
            generate(&params).unwrap_err(),
            GenerationError::InvalidCommonName
        );
    }
    let mut params = leaf();
    params.dns_names = &["mail.example.test"; MAX_SANS];
    params.ip_addresses = &["192.0.2.1"];
    assert_eq!(
        generate(&params).unwrap_err(),
        GenerationError::TooManyNames
    );
}

#[test]
fn dns_wildcards_require_at_least_two_suffix_labels() {
    assert!(!valid_dns("*.com"));
    assert!(!valid_dns("*.test"));
    assert!(valid_dns("*.example.com"));
    assert!(valid_dns("localhost"));
}

#[test]
fn dns_sans_reject_hexadecimal_ipv4_aliases() {
    assert!(valid_dns("0xc0.example.test"));
    for alias in ["0xC0000201", "0Xc0.0.2.1", "192.0.2.0x1", "*.0xc0.0.2.1"] {
        let mut params = leaf();
        let names = [alias];
        params.dns_names = &names;
        assert_eq!(
            generate(&params).unwrap_err(),
            GenerationError::InvalidDnsName
        );
    }
}

#[test]
fn rejects_malformed_sans_even_with_valid_identity() {
    for name in [
        "",
        ".",
        "a..test",
        ".test",
        "test.",
        "-a.test",
        "a-.test",
        "a_b.test",
        "a b",
        "a\0b",
        "é.test",
        "192.0.2.1",
        "999.0.2.1",
        "::1",
        "*",
        "a.*.test",
        "*a.test",
        &"a".repeat(64),
        &format!("{}ab", "a.".repeat(126)),
    ] {
        let mut params = leaf();
        let names = ["good.test", name];
        params.dns_names = &names;
        assert_eq!(
            generate(&params).unwrap_err(),
            GenerationError::InvalidDnsName
        );
    }
    for ip in [
        "",
        "bad.test",
        "192.0.2.256",
        "192.0.2.1:80",
        " 192.0.2.1",
        "::g",
        "[::1]",
        "fe80::1%1",
    ] {
        let mut params = leaf();
        let addresses = ["192.0.2.1", ip];
        params.ip_addresses = &addresses;
        assert_eq!(
            generate(&params).unwrap_err(),
            GenerationError::InvalidIpAddress
        );
    }
}

#[test]
fn rejects_serial_zero_after_masking() {
    for value in [0u128, 1 << 127] {
        let mut params = leaf();
        params.serial = Some(value.to_be_bytes());
        assert_eq!(
            generate(&params).unwrap_err(),
            GenerationError::InvalidSerial
        );
    }
}
