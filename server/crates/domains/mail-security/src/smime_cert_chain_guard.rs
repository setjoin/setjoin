//! S/MIME policy for a leaf-first PKIX path, excluding the local trust anchor.
//! The trusted verifier owns signatures, path building, constraints, recipient-domain
//! trust and OCSP authentication. Supply its complete ordered evidence for this
//! attempt, never results from message headers. Parsing alone grants no trust.
#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};
use x509_parser::{
    asn1_rs::oid, certificate::X509Certificate, extensions::GeneralName, oid_registry as ids,
    public_key::PublicKey, signature_algorithm::RsaSsaPssParams, x509::AlgorithmIdentifier,
};

pub const MAX_CHAIN_DEPTH: usize = 8;
pub const MAX_CERT_DER_BYTES: usize = 64 * 1024;
pub const MAX_CHAIN_DER_BYTES: usize = 256 * 1024;
const MAX_SAN_NAMES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Purpose {
    Sign,
    Encrypt,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum OcspPolicy {
    #[default]
    HardFail,
    /// Tolerate missing or unknown status and stale good responses only.
    SoftFail,
}

/// Authenticated result for this certificate and issuer. Times are Unix seconds.
#[derive(Clone, Copy)]
pub enum Ocsp {
    Missing,
    Unknown,
    Revoked,
    Good { this_update: i64, next_update: i64 },
}

/// From one successful path verification. Supply an empty slice on failure.
/// The verifier must retain known revocations across retries and cache expiry.
#[derive(Clone, Copy)]
pub struct VerifiedCertificate {
    pub der_sha256: [u8; 32],
    pub ocsp: Ocsp,
}

/// Closed reasons only. Never return addresses, fingerprints or parser diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidTime,
    InvalidMailbox,
    InvalidDepth,
    DerLimit,
    UntrustedPath,
    InvalidCertificate,
    WeakOrUnsupportedSignature,
    WeakOrUnsupportedKey,
    NotYetValid,
    Expired,
    WrongKeyUsage,
    MissingEmailProtection,
    MailboxMismatch,
    Revoked,
    OcspUnavailable,
    OcspNotCurrent,
}

/// Check the exact DER path against the verifier's evidence and a trusted clock.
/// Every entry, including each intermediate, is subject to the same OCSP floor.
pub fn evaluate(
    chain: &[&[u8]],
    verified_path: &[VerifiedCertificate],
    mailbox: &str,
    purpose: Purpose,
    policy: OcspPolicy,
    now: i64,
) -> Result<(), Denial> {
    if now < 0 {
        return Err(Denial::InvalidTime);
    }
    if !valid_mailbox(mailbox) {
        return Err(Denial::InvalidMailbox);
    }
    check_path(chain, verified_path)?;
    let mut issuer = None;
    for (der, proof) in chain.iter().zip(verified_path) {
        let cert = crate::certificate::parse(der).map_err(|_| Denial::InvalidCertificate)?;
        check_certificate(&cert, now)?;
        check_usage(&cert, issuer, purpose, mailbox)?;
        check_ocsp(proof.ocsp, policy, now)?;
        issuer = Some(cert.tbs_certificate.issuer.as_raw());
    }
    Ok(())
}

fn check_path(chain: &[&[u8]], verified_path: &[VerifiedCertificate]) -> Result<(), Denial> {
    if !(1..=MAX_CHAIN_DEPTH).contains(&chain.len()) {
        return Err(Denial::InvalidDepth);
    }
    let mut total = 0usize;
    for der in chain {
        if !(1..=MAX_CERT_DER_BYTES).contains(&der.len()) {
            return Err(Denial::DerLimit);
        }
        total = total
            .checked_add(der.len())
            .filter(|&bytes| bytes <= MAX_CHAIN_DER_BYTES)
            .ok_or(Denial::DerLimit)?;
    }
    if verified_path.len() != chain.len() {
        return Err(Denial::UntrustedPath);
    }
    for (index, (der, proof)) in chain.iter().zip(verified_path).enumerate() {
        let digest: [u8; 32] = Sha256::digest(der).into();
        if digest != proof.der_sha256
            || verified_path
                .iter()
                .take(index)
                .any(|p| p.der_sha256 == digest)
        {
            return Err(Denial::UntrustedPath);
        }
    }
    // A known revocation takes precedence over any stale or unavailable status.
    if verified_path
        .iter()
        .any(|p| matches!(p.ocsp, Ocsp::Revoked))
    {
        return Err(Denial::Revoked);
    }
    Ok(())
}

fn check_usage(
    cert: &X509Certificate<'_>,
    issuer: Option<&[u8]>,
    purpose: Purpose,
    mailbox: &str,
) -> Result<(), Denial> {
    let usage = cert
        .key_usage()
        .map_err(|_| Denial::InvalidCertificate)?
        .ok_or(Denial::WrongKeyUsage)?
        .value;
    let eku = cert
        .extended_key_usage()
        .map_err(|_| Denial::InvalidCertificate)?;
    if let Some(expected) = issuer {
        if expected != cert.subject().as_raw() || !cert.is_ca() || !usage.key_cert_sign() {
            return Err(Denial::UntrustedPath);
        }
        if eku.is_some_and(|ext| !ext.value.email_protection) {
            return Err(Denial::MissingEmailProtection);
        }
    } else {
        let capable = match purpose {
            Purpose::Sign => usage.digital_signature(),
            Purpose::Encrypt => {
                usage.key_encipherment()
                    && cert.public_key().algorithm.algorithm == ids::OID_PKCS1_RSAENCRYPTION
            }
        };
        if cert.is_ca() || usage.key_cert_sign() || !capable {
            return Err(Denial::WrongKeyUsage);
        }
        if !eku.is_some_and(|ext| ext.value.email_protection) {
            return Err(Denial::MissingEmailProtection);
        }
        check_san(cert, mailbox)?;
    }
    Ok(())
}

fn check_ocsp(status: Ocsp, policy: OcspPolicy, now: i64) -> Result<(), Denial> {
    match status {
        Ocsp::Revoked => Err(Denial::Revoked),
        Ocsp::Missing | Ocsp::Unknown if policy == OcspPolicy::HardFail => {
            Err(Denial::OcspUnavailable)
        }
        Ocsp::Missing | Ocsp::Unknown => Ok(()),
        Ocsp::Good {
            this_update,
            next_update,
        } => {
            if this_update < 0
                || this_update > now
                || next_update <= this_update
                || (policy == OcspPolicy::HardFail && now >= next_update)
            {
                return Err(Denial::OcspNotCurrent);
            }
            Ok(())
        }
    }
}

fn check_certificate(cert: &X509Certificate<'_>, now: i64) -> Result<(), Denial> {
    if cert.signature_value.unused_bits != 0
        || cert.signature_value.data.is_empty()
        || cert.public_key().subject_public_key.unused_bits != 0
        || cert.extensions().iter().any(|ext| {
            let parsed = ext.parsed_extension();
            parsed.error().is_some() || (ext.critical && parsed.unsupported())
        })
    {
        return Err(Denial::InvalidCertificate);
    }
    let start = cert.validity().not_before.timestamp();
    let end = cert.validity().not_after.timestamp();
    if start >= end {
        return Err(Denial::InvalidCertificate);
    }
    if now < start {
        return Err(Denial::NotYetValid);
    }
    if now >= end {
        return Err(Denial::Expired);
    }
    // The shared parser checks that the inner and outer algorithms agree.
    if !strong_signature(&cert.signature_algorithm) {
        return Err(Denial::WeakOrUnsupportedSignature);
    }
    let key = cert.public_key();
    let strong = match key.parsed().map_err(|_| Denial::InvalidCertificate)? {
        PublicKey::RSA(rsa) => {
            strong_modulus(rsa.modulus) && rsa.try_exponent().is_ok_and(|e| e >= 3 && e & 1 != 0)
        }
        PublicKey::EC(point) => point.key_size() >= 256,
        _ => key.algorithm.algorithm == ids::OID_SIG_ED25519,
    };
    if !strong {
        return Err(Denial::WeakOrUnsupportedKey);
    }
    Ok(())
}

fn strong_modulus(modulus: &[u8]) -> bool {
    // DER's sign octet does not count towards the 2048 significant bits.
    let n = modulus.strip_prefix(&[0]).unwrap_or(modulus);
    (n.len() > 256 || (n.len() == 256 && n.first().is_some_and(|b| b & 0x80 != 0)))
        && n.last().is_some_and(|b| b & 1 != 0)
}

fn strong_signature(alg: &AlgorithmIdentifier<'_>) -> bool {
    if alg.algorithm == ids::OID_PKCS1_RSASSAPSS {
        // Both the message and MGF1 digests default to SHA-1 in RFC 4055.
        let Some(pss) = alg
            .parameters
            .as_ref()
            .and_then(|p| RsaSsaPssParams::try_from(p).ok())
        else {
            return false;
        };
        let hash = pss.hash_algorithm_oid();
        return [
            ids::OID_NIST_HASH_SHA256,
            ids::OID_NIST_HASH_SHA384,
            ids::OID_NIST_HASH_SHA512,
        ]
        .contains(hash)
            && pss.trailer_field() == 1
            && pss.salt_length() > 0
            && pss
                .mask_gen_algorithm()
                .is_ok_and(|mgf| mgf.mgf == oid! {1.2.840.113549.1.1.8} && mgf.hash == *hash);
    }
    [
        ids::OID_PKCS1_SHA256WITHRSA,
        ids::OID_PKCS1_SHA384WITHRSA,
        ids::OID_PKCS1_SHA512WITHRSA,
        ids::OID_SIG_ECDSA_WITH_SHA256,
        ids::OID_SIG_ECDSA_WITH_SHA384,
        ids::OID_SIG_ECDSA_WITH_SHA512,
        ids::OID_SIG_ED25519,
    ]
    .contains(&alg.algorithm)
}

fn check_san(cert: &X509Certificate<'_>, mailbox: &str) -> Result<(), Denial> {
    let san = cert
        .subject_alternative_name()
        .map_err(|_| Denial::InvalidCertificate)?
        .ok_or(Denial::MailboxMismatch)?;
    if san.value.general_names.len() > MAX_SAN_NAMES {
        return Err(Denial::InvalidCertificate);
    }
    let mut matched = false;
    for name in &san.value.general_names {
        match name {
            GeneralName::RFC822Name(email) => {
                if !valid_mailbox(email) {
                    return Err(Denial::InvalidCertificate);
                }
                // ASCII lowercase comparison includes the entire local part.
                matched |= email.eq_ignore_ascii_case(mailbox);
            }
            GeneralName::Invalid(..) => return Err(Denial::InvalidCertificate),
            _ => {}
        }
    }
    if !matched {
        return Err(Denial::MailboxMismatch);
    }
    Ok(())
}

// Bare ASCII dot-atom and DNS labels only. Never trim or strip plus tags.
fn valid_mailbox(value: &str) -> bool {
    if value.len() > 254 || !value.is_ascii() {
        return false;
    }
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && matches!(url::Host::parse(domain), Ok(url::Host::Domain(_)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    const START: i64 = 1_800_000_000;
    const NOW: i64 = 1_900_000_000;
    const END: i64 = 2_000_000_000;
    const MAILBOX: &str = "ALICE@example.TEST";
    const GOOD: Ocsp = Ocsp::Good {
        this_update: START,
        next_update: END,
    };

    // Public RSA leaf and P-256 intermediate. Simulate only the external path
    // and OCSP verifier so field mutations exercise the actual DER policy.
    fn leaf() -> Vec<u8> {
        STANDARD
            .decode(concat!(
                "MIICMzCCAdqgAwIBAgIBAjAKBggqhkjOPQQDAjARMQ8wDQYDVQQDEwZJc3N1ZXIw",
                "HhcNMjcwMTE1MDgwMDAwWhcNMzMwNTE4MDMzMzIwWjAPMQ0wCwYDVQQDEwRMZWFm",
                "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwGa5miiaGRNOhQGVHDNQ",
                "wVBRrqGNNM8qfr3BYRd0yYnWsQOlCCurAicwqB2PPbuQ/CETcHE3fI1yH321kkFX",
                "qBwmqVi1nHq4rvPl5mBDeQwq2c5+UdPTT/O0jfd9OG/91Z+oNkiWOcMJX635TRRi",
                "S1RRmzTcRQdGLXrk/uFU8YGXb7ciS27ZDS9ADleaBzy+XJkdBospM6tZq2XhI3CL",
                "el4v57Cdpwm1pVPm/HwzZTODnTOy25PBkvnwrZUsCoLigfO2GjWc6cUDqTdmc7wY",
                "tuC8o0Tqb0yHuVHmc98JKwj0dSJSe5FcUrcjOnOuVJCiGM0w0zSs0qDWRivNCb5p",
                "2QIDAQABo1owWDAOBgNVHQ8BAf8EBAMCBaAwEwYDVR0lBAwwCgYIKwYBBQUHAwQw",
                "MQYDVR0RBCowKIESb3RoZXJAZXhhbXBsZS50ZXN0gRJBbGljZUBFeGFtcGxlLnRl",
                "c3QwCgYIKoZIzj0EAwIDRwAwRAIgdv68k+NwUxjMASHjIXrHkhk86EX2UR6WnhAi",
                "BpTH73ICIFsOL3Tgw7q7Vlcw0Qfm/aTfzcd6r2FbV03UeEL3dMWh",
            ))
            .unwrap()
    }

    fn issuer() -> Vec<u8> {
        STANDARD
            .decode(concat!(
                "MIIB9TCB3qADAgECAgEBMA0GCSqGSIb3DQEBCwUAMA8xDTALBgNVBAMTBFJvb3Qw",
                "HhcNMjcwMTE1MDgwMDAwWhcNMzMwNTE4MDMzMzIwWjARMQ8wDQYDVQQDEwZJc3N1",
                "ZXIwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAS/S5aHP5ll9m/3r8+nSu37tPun",
                "YQqWWQYZA1meT1p9WK34bWryVY1OBNrZinRXj1+UnQ3Rj/uezqqZlCuCnD/QoyYw",
                "JDASBgNVHRMBAf8ECDAGAQH/AgEAMA4GA1UdDwEB/wQEAwICBDANBgkqhkiG9w0B",
                "AQsFAAOCAQEAcgAfs72DYSVXzCVbCtG12zVoPu5khE6wNmHT2H+E8MU+hqmdTUJA",
                "5Bqr1E4haJ2ss85q5ilv24bsC2KxX0GJbl9uvNQ1LlkTkikjNhtGzGp5GCNCQVPV",
                "1anjc9N4TWWo9j8SIrL81W7wX96VWSPwgwPSe4zBygSyYlsQA8S3bJA4e3T2Jv+a",
                "h2IG+kSk4o/MxL6BrWkizKVYccKZH8wDcPc2G/7eyMyZzAgyL5p/mG1TwRn50zck",
                "uWVJ7/jBbuSQmmKYjGeCZyCf06TCozOMjusko+xycSoKbLS9lrjlMHyKuxwe4MCV",
                "do/AlQatDR+crRO/05CfqMO+6+t/Aljn9w==",
            ))
            .unwrap()
    }

    fn proof(der: &[u8], ocsp: Ocsp) -> VerifiedCertificate {
        VerifiedCertificate {
            der_sha256: Sha256::digest(der).into(),
            ocsp,
        }
    }

    fn check(chain: &[&[u8]], purpose: Purpose, now: i64) -> Result<(), Denial> {
        let path: Vec<_> = chain.iter().map(|der| proof(der, GOOD)).collect();
        evaluate(chain, &path, MAILBOX, purpose, OcspPolicy::default(), now)
    }

    fn replace(der: &mut [u8], from: &[u8], to: &[u8]) {
        let start = der.windows(from.len()).position(|s| s == from).unwrap();
        der[start..start + from.len()].copy_from_slice(to);
    }

    #[test]
    fn accepts_both_purposes_and_checks_half_open_validity_throughout_path() {
        let (leaf, mut ca) = (leaf(), issuer());
        for purpose in [Purpose::Sign, Purpose::Encrypt] {
            let path: &[&[u8]] = &[&leaf, &ca];
            assert_eq!(check(path, purpose, -1), Err(Denial::InvalidTime));
            assert_eq!(check(path, purpose, START - 1), Err(Denial::NotYetValid));
            assert_eq!(check(path, purpose, START), Ok(()));
            assert_eq!(check(path, purpose, END - 1), Ok(()));
            assert_eq!(check(path, purpose, END), Err(Denial::Expired));
            assert_eq!(check(path, purpose, i64::MAX), Err(Denial::Expired));
        }
        replace(&mut ca, b"330518033320Z", b"300101000000Z");
        assert_eq!(
            check(&[&leaf, &ca], Purpose::Sign, NOW),
            Err(Denial::Expired)
        );
    }

    #[test]
    fn depth_and_byte_caps_precede_evidence_and_der_parsing() {
        let full = vec![0; MAX_CERT_DER_BYTES];
        let over = vec![0; MAX_CERT_DER_BYTES + 1];
        let admit = |path: &[&[u8]]| check_path(path, &[]);
        assert_eq!(admit(&[]), Err(Denial::InvalidDepth));
        assert_eq!(
            admit(&[b"x".as_slice(); MAX_CHAIN_DEPTH + 1]),
            Err(Denial::InvalidDepth)
        );
        assert_eq!(
            admit(&[b"x".as_slice(); MAX_CHAIN_DEPTH]),
            Err(Denial::UntrustedPath)
        );
        assert_eq!(admit(&[b""]), Err(Denial::DerLimit));
        assert_eq!(admit(&[&over]), Err(Denial::DerLimit));
        assert_eq!(
            admit(&[&full, &full, &full, &full]),
            Err(Denial::UntrustedPath)
        );
        assert_eq!(
            admit(&[&full, &full, &full, &full, b"x"]),
            Err(Denial::DerLimit)
        );
    }

    #[test]
    fn requires_complete_ordered_verifier_binding_and_valid_issuer() {
        let (mut leaf, mut ca) = (leaf(), issuer());
        let path: &[&[u8]] = &[&leaf, &ca];
        let (a, b) = (proof(&leaf, GOOD), proof(&ca, GOOD));
        for evidence in [&[a][..], &[b, a], &[a, a], &[a, b, b]] {
            assert_eq!(check_path(path, evidence), Err(Denial::UntrustedPath));
        }
        assert_eq!(
            check(&[&leaf, &leaf], Purpose::Sign, NOW),
            Err(Denial::UntrustedPath)
        );
        replace(&mut ca, b"Issuer", b"Signer");
        assert_eq!(
            check(&[&leaf, &ca], Purpose::Sign, NOW),
            Err(Denial::UntrustedPath)
        );
        leaf.push(0);
        assert_eq!(
            check(&[&leaf], Purpose::Sign, NOW),
            Err(Denial::InvalidCertificate)
        );
    }

    #[test]
    fn only_bare_ascii_rfc822_names_match_and_errors_are_redacted() {
        let mut leaf = leaf();
        let admit = |email| {
            evaluate(
                &[&leaf],
                &[proof(&leaf, GOOD)],
                email,
                Purpose::Sign,
                OcspPolicy::HardFail,
                NOW,
            )
        };
        assert_eq!(admit("OTHER@example.test"), Ok(()));
        assert_eq!(admit(MAILBOX), Ok(()));
        let reason = admit("private@example.test").unwrap_err();
        assert_eq!(format!("{reason:?}"), "MailboxMismatch");
        assert_eq!(
            admit("alice+tag@example.test"),
            Err(Denial::MailboxMismatch)
        );
        for address in [
            " alice@example.test",
            "alice@example.test\n",
            "a\tb@example.test",
            "a@b@c",
            "a..b@example.test",
            "alice@0x7f000001",
            "alice@xn--a.test",
            "alice@-example.test",
            "a\u{202e}@example.test",
            "alice@exam\u{ad}ple.test",
            "alice@example.test.",
        ] {
            assert_eq!(admit(address), Err(Denial::InvalidMailbox));
        }
        // A DNS SAN with the same bytes is not an email identity.
        replace(&mut leaf, b"\x81\x12Alice", b"\x82\x12Alice");
        assert_eq!(
            check(&[&leaf], Purpose::Sign, NOW),
            Err(Denial::MailboxMismatch)
        );
    }

    #[test]
    fn malformed_sibling_san_cannot_hide_behind_a_match() {
        let mut der = leaf();
        replace(&mut der, b"Alice@", b"Alic\r@");
        assert_eq!(
            evaluate(
                &[&der],
                &[proof(&der, GOOD)],
                "other@example.test",
                Purpose::Sign,
                OcspPolicy::HardFail,
                NOW,
            ),
            Err(Denial::InvalidCertificate)
        );
    }

    #[test]
    fn requires_explicit_email_eku_and_purpose_specific_key_usage() {
        for (from, to) in [
            (&[5, 5, 7, 3, 4][..], &[5, 5, 7, 3, 1][..]),
            (&[0x55, 0x1d, 37], &[0x55, 0x1d, 100]),
        ] {
            let mut der = leaf();
            replace(&mut der, from, to);
            assert_eq!(
                check(&[&der], Purpose::Sign, NOW),
                Err(Denial::MissingEmailProtection)
            );
        }
        for (bits, allowed, denied) in [
            ([7, 0x80], Purpose::Sign, Purpose::Encrypt),
            ([5, 0x20], Purpose::Encrypt, Purpose::Sign),
        ] {
            let mut der = leaf();
            replace(&mut der, &[3, 2, 5, 0xa0], &[3, 2, bits[0], bits[1]]);
            assert_eq!(check(&[&der], allowed, NOW), Ok(()));
            assert_eq!(check(&[&der], denied, NOW), Err(Denial::WrongKeyUsage));
        }
        let mut ca = issuer();
        replace(&mut ca, &[3, 2, 2, 4], &[3, 2, 7, 0x80]);
        assert_eq!(
            check(&[&leaf(), &ca], Purpose::Sign, NOW),
            Err(Denial::UntrustedPath)
        );
    }

    #[test]
    fn rejects_md5_sha1_and_unrecognized_signatures_even_on_intermediates() {
        for suffix in [4, 5, 99] {
            let mut ca = issuer();
            // Change both inner and outer sha256WithRSAEncryption identifiers.
            for _ in 0..2 {
                replace(
                    &mut ca,
                    &[0xf7, 0x0d, 1, 1, 11],
                    &[0xf7, 0x0d, 1, 1, suffix],
                );
            }
            assert_eq!(
                check(&[&leaf(), &ca], Purpose::Sign, NOW),
                Err(Denial::WeakOrUnsupportedSignature)
            );
        }
    }

    #[test]
    fn pss_requires_explicit_strong_message_and_mask_digests() {
        use x509_parser::asn1_rs::{Any, Tag};

        let hash = b"\xa0\x0f\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00";
        let mask = b"\xa1\x1c\x30\x1a\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x08\
                     \x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00";
        let accepts = |params: &[u8]| {
            strong_signature(&AlgorithmIdentifier::new(
                ids::OID_PKCS1_RSASSAPSS,
                Some(Any::from_tag_and_data(Tag::Sequence, params)),
            ))
        };
        assert!(!accepts(&[]));
        assert!(!accepts(hash));
        assert!(!accepts(mask));
        assert!(accepts(&[hash.as_slice(), mask].concat()));
    }

    #[test]
    fn rsa_floor_counts_significant_bits() {
        let mut modulus = [0xff; 257];
        modulus[0] = 0;
        assert!(strong_modulus(&modulus));
        modulus[1] = 0x7f;
        assert!(!strong_modulus(&modulus));
        assert!(!strong_modulus(&[0x7f; 256]));
        assert!(!strong_modulus(&[0x7f; 128]));
    }

    #[test]
    fn hard_fail_requires_current_positive_ocsp_for_each_certificate() {
        let (leaf, ca) = (leaf(), issuer());
        let admit = |a, b, policy| {
            evaluate(
                &[&leaf, &ca],
                &[proof(&leaf, a), proof(&ca, b)],
                MAILBOX,
                Purpose::Sign,
                policy,
                NOW,
            )
        };
        let stale = Ocsp::Good {
            this_update: START,
            next_update: NOW,
        };
        for (status, reason) in [
            (Ocsp::Missing, Denial::OcspUnavailable),
            (Ocsp::Unknown, Denial::OcspUnavailable),
            (stale, Denial::OcspNotCurrent),
        ] {
            assert_eq!(admit(GOOD, status, OcspPolicy::default()), Err(reason));
            assert_eq!(admit(status, GOOD, OcspPolicy::HardFail), Err(reason));
            assert_eq!(admit(status, GOOD, OcspPolicy::SoftFail), Ok(()));
        }
        for policy in [OcspPolicy::HardFail, OcspPolicy::SoftFail] {
            assert_eq!(admit(Ocsp::Revoked, GOOD, policy), Err(Denial::Revoked));
            assert_eq!(admit(stale, Ocsp::Revoked, policy), Err(Denial::Revoked));
            for (this_update, next_update) in [(-1, END), (NOW + 1, END), (NOW, NOW), (NOW, START)]
            {
                let invalid = Ocsp::Good {
                    this_update,
                    next_update,
                };
                assert_eq!(admit(invalid, GOOD, policy), Err(Denial::OcspNotCurrent));
            }
        }
    }
}
