//! Point-in-time policy for S/MIME and the signer of a PDF protected by a
//! PdfSet outer envelope. This does not open the envelope or alter signed bytes.
//!
//! The caller authenticates the path, identity and signatures in the correct
//! tenant, verifies CRL scope and coverage or OCSP responder authority and
//! CertID, and supplies the latest evidence for that issuance. Never use
//! peer-reported status or omit a conflicting result. The caller retains
//! revocations and prevents rollback across evaluations.
//!
//! All times are whole UTC Unix seconds. Both windows include their start
//! and exclude their end. No clock skew or missing nextUpdate is accepted.
//! Age since thisUpdate is capped at 30 days for CRLs and 10 days for OCSP.

use crate::{
    ca_chain_depth_guard as path, crl_delta_freshness_guard as crl,
    ocsp_staple_freshness_guard as ocsp, x509_eku_purpose_pin_guard as leaf,
    x509_key_len_rsa_floor_guard as key,
};
use der::{
    asn1::{AnyRef, ObjectIdentifier},
    Decode, Reader, SliceReader, Tag, Tagged,
};
use sha2::{Digest, Sha256};
use x509_parser::{
    asn1_rs::oid, certificate::X509Certificate, extensions::ParsedExtension, oid_registry as ids,
    x509::X509Version,
};

pub use crate::ocsp_staple_freshness_guard::Status;

const MAX_UNIX_SECS: i64 = 253_402_300_799; // Last second of year 9999.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Purpose {
    /// emailProtection with digitalSignature and optional contentCommitment.
    SmimeSigning,
    /// emailProtection with RSA keyEncipherment or EC keyAgreement.
    SmimeEncryption,
    /// RFC 9336 documentSigning with digitalSignature and optional contentCommitment.
    PdfSetOuterEnvelopeSigning,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Source {
    Crl,
    Ocsp { produced_at: i64 },
}

/// One authenticated result. Bind it to the complete DER of the leaf checked
/// by the revocation verifier, independently of the leaf passed to evaluate.
#[derive(Clone, Copy)]
pub struct Evidence {
    pub leaf_sha256: [u8; 32],
    pub source: Source,
    pub status: Status,
    pub this_update: i64,
    pub next_update: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidClock,
    Certificate(path::Denial),
    Usage(leaf::Denial),
    MissingEvidence,
    AmbiguousEvidence,
    LeafMismatch,
    Revoked,
    UnknownStatus,
    InvalidUpdateWindow,
    FutureEvidence,
    StaleEvidence,
}

/// Require a current end-entity certificate with one explicit EKU and
/// critical KeyUsage for the operation. Supply one CRL, one OCSP result,
/// or both. Each must be good and current within its source's age limit.
pub fn evaluate(
    purpose: Purpose,
    leaf_der: &[u8],
    evidence: &[Evidence],
    now: i64,
) -> Result<(), Denial> {
    if !(0..=MAX_UNIX_SECS).contains(&now) {
        return Err(Denial::InvalidClock);
    }
    match evidence {
        [] => return Err(Denial::MissingEvidence),
        [_] => {}
        [a, b]
            if matches!(
                (a.source, b.source),
                (Source::Crl, Source::Ocsp { .. }) | (Source::Ocsp { .. }, Source::Crl)
            ) => {}
        _ => return Err(Denial::AmbiguousEvidence),
    }

    check_leaf(purpose, leaf_der, now)?;
    let fingerprint: [u8; 32] = Sha256::digest(leaf_der).into();
    if evidence.iter().any(|item| item.leaf_sha256 != fingerprint) {
        return Err(Denial::LeafMismatch);
    }
    // A terminal verdict takes precedence even if its timestamps are missing.
    if evidence.iter().any(|item| item.status == Status::Revoked) {
        return Err(Denial::Revoked);
    }
    if evidence.iter().any(|item| item.status != Status::Good) {
        return Err(Denial::UnknownStatus);
    }
    evidence.iter().try_for_each(|item| item.check_window(now))
}

fn check_leaf(purpose: Purpose, leaf_der: &[u8], now: i64) -> Result<(), Denial> {
    let invalid = Denial::Certificate(path::Denial::InvalidCertificate);
    if !(1..=path::MAX_CERT_DER_BYTES).contains(&leaf_der.len()) {
        return Err(invalid);
    }
    let cert = crate::certificate::parse(leaf_der).map_err(|_| invalid)?;
    if !(1..=20).contains(&cert.raw_serial().len()) || cert.raw_serial() == [0] {
        return Err(invalid);
    }
    let dates = cert.validity();
    if dates.not_before.to_datetime().nanosecond() != 0
        || dates.not_after.to_datetime().nanosecond() != 0
        || dates.not_after.timestamp() > MAX_UNIX_SECS
    {
        return Err(Denial::Certificate(path::Denial::InvalidWindow));
    }
    path::check_profile(&cert, now).map_err(Denial::Certificate)?;
    // The generic path check includes notAfter. S/MIME chain policy excludes it.
    if now >= dates.not_after.timestamp() {
        return Err(Denial::Certificate(path::Denial::Expired));
    }
    key::check_spki(cert.public_key().raw, key::Policy::STRICT)
        .map_err(|_| Denial::Certificate(path::Denial::WeakOrUnsupportedKey))?;
    let policy = leaf::Policy { max_ekus: 1 };
    match purpose {
        Purpose::SmimeSigning => leaf::check_extensions(&cert, leaf::Purpose::SmimeSigning, policy),
        Purpose::SmimeEncryption => {
            leaf::check_extensions(&cert, leaf::Purpose::SmimeEncryption, policy)
        }
        Purpose::PdfSetOuterEnvelopeSigning => check_document_signing(&cert),
    }
    .map_err(Denial::Usage)
}

// The shared profile and strict SPKI checks above already require a valid
// RSA or EC key. Keep the PDF-specific purpose local to this policy.
fn check_document_signing(cert: &X509Certificate<'_>) -> Result<(), leaf::Denial> {
    use leaf::Denial::*;
    if cert.version() != X509Version::V3
        || cert
            .extensions()
            .iter()
            .any(|ext| match ext.parsed_extension() {
                ParsedExtension::ParseError { .. } | ParsedExtension::Unparsed => true,
                ParsedExtension::UnsupportedExtension { .. } => ext.critical,
                _ => false,
            })
    {
        return Err(InvalidCertificate);
    }
    // Canonical leaf BasicConstraints omits DEFAULT FALSE and pathLenConstraint.
    cert.get_extension_unique(&ids::OID_X509_EXT_BASIC_CONSTRAINTS)
        .map_err(|_| BasicConstraints)?
        .filter(|ext| ext.value == b"\x30\x00")
        .ok_or(BasicConstraints)?;
    // Only digitalSignature or digitalSignature with contentCommitment,
    // including the canonical DER BIT STRING length and unused-bit count.
    cert.get_extension_unique(&ids::OID_X509_EXT_KEY_USAGE)
        .map_err(|_| KeyUsage)?
        .filter(|ext| {
            ext.critical && matches!(ext.value, b"\x03\x02\x07\x80" | b"\x03\x02\x06\xc0")
        })
        .ok_or(KeyUsage)?;
    let eku = cert
        .get_extension_unique(&ids::OID_X509_EXT_EXTENDED_KEY_USAGE)
        .map_err(|_| ExtendedKeyUsage)?
        .ok_or(ExtendedKeyUsage)?;
    // Read the original sequence so duplicate OIDs cannot collapse into one.
    let sequence = AnyRef::from_der(eku.value).map_err(|_| ExtendedKeyUsage)?;
    if sequence.tag() != Tag::Sequence {
        return Err(ExtendedKeyUsage);
    }
    let mut reader = SliceReader::new(sequence.value()).map_err(|_| ExtendedKeyUsage)?;
    let id: ObjectIdentifier =
        ObjectIdentifier::decode(&mut reader).map_err(|_| ExtendedKeyUsage)?;
    if !reader.is_finished() {
        return Err(TooManyEkus);
    }
    if id.as_bytes() == oid!(raw 2.5.29.37.0) {
        return Err(AnyExtendedKeyUsage);
    }
    if id.as_bytes() != oid!(raw 1.3.6.1.5.5.7.3.36) {
        return Err(PurposeMismatch);
    }
    Ok(())
}

impl Evidence {
    fn check_window(&self, now: i64) -> Result<(), Denial> {
        let start = self.this_update;
        let end = self.next_update.ok_or(Denial::InvalidUpdateWindow)?;
        if start < 0 || start >= end || end > MAX_UNIX_SECS {
            return Err(Denial::InvalidUpdateWindow);
        }
        let max_age = match self.source {
            Source::Crl => crl::MAX_AGE_SECS,
            Source::Ocsp { produced_at } => {
                if !(start..end).contains(&produced_at) {
                    return Err(Denial::InvalidUpdateWindow);
                }
                if produced_at > now {
                    return Err(Denial::FutureEvidence);
                }
                ocsp::MAX_AGE_SECS
            }
        };
        if now < start {
            return Err(Denial::FutureEvidence);
        }
        // Both operands are bounded nonnegative Unix seconds.
        if now >= end || now - start > max_age {
            return Err(Denial::StaleEvidence);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Denial::*, Purpose::*, *};
    use der::{
        asn1::{BitStringRef, UintRef},
        Encode, TagNumber,
    };
    use p256::pkcs8::EncodePublicKey;

    const EMAIL: &str = "1.3.6.1.5.5.7.3.4";
    const DOCUMENT: &str = "1.3.6.1.5.5.7.3.36";
    const SIGN: &[u8] = b"\x03\x02\x07\x80";
    const COMMIT: &[u8] = b"\x03\x02\x06\xc0";
    const ENCIPHER: &[u8] = b"\x03\x02\x05\x20";
    const AGREEMENT: &[u8] = b"\x03\x02\x03\x08";
    const NOW: i64 = 1_577_836_800; // 2020-01-01 UTC
    const END: i64 = 1_893_456_000; // 2030-01-01 UTC

    fn tagged(tag: Tag, value: &[u8]) -> Vec<u8> {
        AnyRef::new(tag, value).unwrap().to_der().unwrap()
    }

    fn seq(fields: &[&[u8]]) -> Vec<u8> {
        tagged(Tag::Sequence, &fields.concat())
    }

    fn id(value: &str) -> Vec<u8> {
        ObjectIdentifier::new(value).unwrap().to_der().unwrap()
    }

    fn ext(oid: &str, critical: bool, value: &[u8]) -> Vec<u8> {
        let flag: &[u8] = if critical { b"\x01\x01\xff" } else { &[] };
        seq(&[&id(oid), flag, &tagged(Tag::OctetString, value)])
    }

    fn rsa_spki() -> Vec<u8> {
        let modulus = UintRef::new(&[0xff; 256]).unwrap().to_der().unwrap();
        let key = seq(&[&modulus, &65537u32.to_der().unwrap()]);
        seq(&[
            &seq(&[&id("1.2.840.113549.1.1.1"), b"\x05\x00"]),
            &BitStringRef::from_bytes(&key).unwrap().to_der().unwrap(),
        ])
    }

    // Synthetic v3 leaf with fixed dates and a placeholder issuer signature.
    fn synthetic_leaf(spki: &[u8], serial: &[u8], extensions: &[&[u8]]) -> Vec<u8> {
        let signature = seq(&[&id("1.2.840.113549.1.1.11"), b"\x05\x00"]);
        let name = seq(&[&tagged(Tag::Set, &seq(&[&id("2.5.4.3"), b"\x0c\x04test"]))]);
        let tbs = seq(&[
            b"\xa0\x03\x02\x01\x02",
            &tagged(Tag::Integer, serial),
            &signature,
            &name,
            &seq(&[b"\x17\x0d700101000000Z", b"\x17\x0d300101000000Z"]),
            &name,
            spki,
            &tagged(
                Tag::ContextSpecific {
                    constructed: true,
                    number: TagNumber(3),
                },
                &seq(extensions),
            ),
        ]);
        seq(&[&tbs, &signature, b"\x03\x02\x00\x01"])
    }

    fn cert_with(spki: &[u8], serial: &[u8], ku: &[u8], purposes: &[&str]) -> Vec<u8> {
        let oids: Vec<u8> = purposes.iter().flat_map(|s| id(s)).collect();
        synthetic_leaf(
            spki,
            serial,
            &[
                &ext("2.5.29.19", true, b"\x30\x00"),
                &ext("2.5.29.15", true, ku),
                &ext("2.5.29.37", false, &tagged(Tag::Sequence, &oids)),
            ],
        )
    }

    fn cert(ku: &[u8], purposes: &[&str]) -> Vec<u8> {
        cert_with(&rsa_spki(), &[1], ku, purposes)
    }

    fn crl_at(der: &[u8], start: i64) -> Evidence {
        Evidence {
            leaf_sha256: Sha256::digest(der).into(),
            source: Source::Crl,
            status: Status::Good,
            this_update: start,
            next_update: Some(start + 60),
        }
    }

    fn ocsp_at(der: &[u8], start: i64) -> Evidence {
        Evidence {
            source: Source::Ocsp { produced_at: start },
            ..crl_at(der, start)
        }
    }

    #[test]
    fn exact_usage_and_eku_for_each_operation_with_either_or_both_sources() {
        for (purpose, usage, eku) in [
            (SmimeSigning, SIGN, EMAIL),
            (SmimeSigning, COMMIT, EMAIL),
            (SmimeEncryption, ENCIPHER, EMAIL),
            (PdfSetOuterEnvelopeSigning, SIGN, DOCUMENT),
            (PdfSetOuterEnvelopeSigning, COMMIT, DOCUMENT),
        ] {
            let der = cert(usage, &[eku]);
            let crl = crl_at(&der, NOW);
            let ocsp = ocsp_at(&der, NOW);
            for results in [&[crl][..], &[ocsp], &[crl, ocsp], &[ocsp, crl]] {
                assert_eq!(evaluate(purpose, &der, results, NOW), Ok(()));
            }
            for other in [SmimeSigning, SmimeEncryption, PdfSetOuterEnvelopeSigning] {
                if purpose != other {
                    assert!(matches!(evaluate(other, &der, &[crl], NOW), Err(Usage(_))));
                }
            }
        }
    }

    #[test]
    fn smime_encryption_requires_key_agreement_for_ec_only() {
        let ec = p256::SecretKey::from_slice(&[1; 32])
            .unwrap()
            .public_key()
            .to_public_key_der()
            .unwrap();
        let der = cert_with(ec.as_bytes(), &[1], AGREEMENT, &[EMAIL]);
        let crl = crl_at(&der, NOW);
        assert_eq!(evaluate(SmimeEncryption, &der, &[crl], NOW), Ok(()));
        assert_eq!(
            evaluate(SmimeSigning, &der, &[crl], NOW),
            Err(Usage(leaf::Denial::KeyUsage))
        );
        for invalid in [
            cert_with(ec.as_bytes(), &[1], ENCIPHER, &[EMAIL]),
            cert(AGREEMENT, &[EMAIL]),
        ] {
            assert_eq!(
                evaluate(SmimeEncryption, &invalid, &[crl_at(&invalid, NOW)], NOW),
                Err(Usage(leaf::Denial::KeyUsage))
            );
        }
    }

    #[test]
    fn serial_must_be_nonzero_and_at_most_twenty_octets() {
        let check = |serial: &[u8]| {
            let der = cert_with(&rsa_spki(), serial, SIGN, &[EMAIL]);
            assert_eq!(
                crate::certificate::parse(&der).unwrap().raw_serial(),
                serial
            );
            evaluate(SmimeSigning, &der, &[crl_at(&der, NOW)], NOW)
        };
        let invalid = Err(Certificate(path::Denial::InvalidCertificate));
        assert_eq!(check(&[0]), invalid);
        assert_eq!(check(&[1; 20]), Ok(()));
        assert_eq!(check(&[1; 21]), invalid);
    }

    #[test]
    fn document_signing_requires_explicit_leaf_constraints_critical_usage_and_eku() {
        use leaf::Denial::{BasicConstraints, ExtendedKeyUsage, InvalidCertificate, KeyUsage};

        let basic = ext("2.5.29.19", true, b"\x30\x00");
        let ca = ext("2.5.29.19", true, b"\x30\x03\x01\x01\xff");
        let signing = ext("2.5.29.15", true, SIGN);
        let optional = ext("2.5.29.15", false, SIGN);
        let document = ext("2.5.29.37", false, &seq(&[&id(DOCUMENT)]));
        let unknown = ext("1.2.3.4", true, b"\x05\x00");
        let reject = |extensions: &[&[u8]], denial| {
            let der = synthetic_leaf(&rsa_spki(), &[1], extensions);
            assert_eq!(
                evaluate(PdfSetOuterEnvelopeSigning, &der, &[crl_at(&der, NOW)], NOW),
                Err(Usage(denial))
            );
        };
        reject(&[&signing, &document], BasicConstraints);
        reject(&[&ca, &signing, &document], BasicConstraints);
        reject(&[&basic, &document], KeyUsage);
        reject(&[&basic, &optional, &document], KeyUsage);
        reject(&[&basic, &signing], ExtendedKeyUsage);
        reject(&[&basic, &signing, &document, &unknown], InvalidCertificate);
    }

    #[test]
    fn ambiguous_or_unrelated_purposes_and_excess_key_bits_are_rejected() {
        for ekus in [
            &[][..],
            &["2.5.29.37.0"],
            &["1.3.6.1.5.5.7.3.3"],
            &[EMAIL, EMAIL],
            &[DOCUMENT, DOCUMENT],
            &[DOCUMENT, EMAIL],
        ] {
            let der = cert(SIGN, ekus);
            for purpose in [SmimeSigning, PdfSetOuterEnvelopeSigning] {
                assert!(evaluate(purpose, &der, &[crl_at(&der, NOW)], NOW).is_err());
            }
        }
        for bits in [
            b"\x03\x02\x05\xa0",
            b"\x03\x02\x02\x84",
            b"\x03\x02\x06\x40",
        ] {
            for (purpose, eku) in [
                (SmimeSigning, EMAIL),
                (PdfSetOuterEnvelopeSigning, DOCUMENT),
            ] {
                let der = cert(bits, &[eku]);
                assert_eq!(
                    evaluate(purpose, &der, &[crl_at(&der, NOW)], NOW),
                    Err(Usage(leaf::Denial::KeyUsage))
                );
            }
        }
    }

    // Shift the synthetic leaf's notBefore without changing DER lengths.
    fn issued_in(year: &[u8; 2]) -> Vec<u8> {
        let mut der = cert(SIGN, &[EMAIL]);
        let offset = der.windows(13).position(|w| w == b"700101000000Z").unwrap();
        der[offset..offset + 2].copy_from_slice(year);
        der
    }

    #[test]
    fn only_the_start_of_the_certificate_window_is_inclusive() {
        let der = issued_in(b"20");
        for (now, expected) in [
            (NOW - 1, Err(Certificate(path::Denial::NotYetValid))),
            (NOW, Ok(())),
            (END - 1, Ok(())),
            (END, Err(Certificate(path::Denial::Expired))),
            (END + 1, Err(Certificate(path::Denial::Expired))),
        ] {
            assert_eq!(
                evaluate(SmimeSigning, &der, &[crl_at(&der, now)], now),
                expected
            );
        }
        for year in [b"30", b"31", b"69"] {
            let der = issued_in(year);
            assert_eq!(
                evaluate(SmimeSigning, &der, &[crl_at(&der, NOW)], NOW),
                Err(Certificate(path::Denial::InvalidWindow))
            );
        }
    }

    #[test]
    fn invalid_clocks_and_empty_trailing_or_oversized_der_fail_closed() {
        let der = cert(SIGN, &[EMAIL]);
        let good = crl_at(&der, NOW);
        for now in [i64::MIN, -1, MAX_UNIX_SECS + 1, i64::MAX] {
            assert_eq!(
                evaluate(SmimeSigning, &der, &[good], now),
                Err(InvalidClock)
            );
        }
        let mut trailing = der;
        trailing.push(0);
        for bad in [
            vec![],
            vec![0x30],
            trailing,
            vec![0; path::MAX_CERT_DER_BYTES + 1],
        ] {
            assert_eq!(
                evaluate(SmimeSigning, &bad, &[good], NOW),
                Err(Certificate(path::Denial::InvalidCertificate))
            );
        }
    }

    #[test]
    fn missing_duplicate_excess_or_unbound_results_never_authorize() {
        let der = cert(SIGN, &[EMAIL]);
        let crl = crl_at(&der, NOW);
        let ocsp = ocsp_at(&der, NOW);
        let check = |items: &[Evidence]| evaluate(SmimeSigning, &der, items, NOW);
        assert_eq!(check(&[]), Err(MissingEvidence));
        assert_eq!(check(&[crl, crl]), Err(AmbiguousEvidence));
        assert_eq!(
            check(&[ocsp, ocsp_at(&der, NOW - 1)]),
            Err(AmbiguousEvidence)
        );
        assert_eq!(check(&[crl, ocsp, crl]), Err(AmbiguousEvidence));
        let other = ocsp_at(&cert(COMMIT, &[EMAIL]), NOW);
        assert_eq!(check(&[crl, other]), Err(LeafMismatch));
        assert_eq!(
            check(&[Evidence {
                leaf_sha256: [0; 32],
                ..crl
            }]),
            Err(LeafMismatch)
        );
    }

    #[test]
    fn no_fallback_from_revoked_unknown_or_expired_evidence() {
        let der = cert(SIGN, &[DOCUMENT]);
        let crl = crl_at(&der, NOW);
        let ocsp = ocsp_at(&der, NOW);
        let check = |items: &[Evidence]| evaluate(PdfSetOuterEnvelopeSigning, &der, items, NOW);
        for (item, good) in [(crl, ocsp), (ocsp, crl)] {
            for (status, denial) in [(Status::Revoked, Revoked), (Status::Unknown, UnknownStatus)] {
                let bad = Evidence {
                    status,
                    next_update: None,
                    ..item
                };
                assert_eq!(check(&[bad]), Err(denial));
                assert_eq!(check(&[good, bad]), Err(denial));
                assert_eq!(check(&[bad, good]), Err(denial));
            }
        }
        assert_eq!(check(&[crl, ocsp_at(&der, NOW - 60)]), Err(StaleEvidence));
        assert_eq!(check(&[ocsp, crl_at(&der, NOW - 60)]), Err(StaleEvidence));
    }

    #[test]
    fn repeated_checks_depend_only_on_the_supplied_time_and_evidence() {
        let der = cert(SIGN, &[EMAIL]);
        let crl = crl_at(&der, 0);
        let ocsp = ocsp_at(&der, 0);
        let revoked = Evidence {
            status: Status::Revoked,
            ..crl
        };
        let unknown = Evidence {
            status: Status::Unknown,
            ..ocsp
        };
        for _ in 0..2 {
            assert_eq!(evaluate(SmimeSigning, &der, &[crl, ocsp], 0), Ok(()));
            assert_eq!(
                evaluate(SmimeSigning, &der, &[unknown, revoked], 0),
                Err(Revoked)
            );
            assert_eq!(
                evaluate(SmimeSigning, &der, &[revoked, unknown], 0),
                Err(Revoked)
            );
            assert_eq!(
                evaluate(SmimeSigning, &der, &[crl, ocsp], 60),
                Err(StaleEvidence)
            );
        }
    }

    #[test]
    fn both_sources_require_ordered_bounded_signed_updates() {
        let der = cert(ENCIPHER, &[EMAIL]);
        for item in [crl_at(&der, NOW), ocsp_at(&der, NOW)] {
            let check = |now| evaluate(SmimeEncryption, &der, &[item], now);
            assert_eq!(check(NOW - 1), Err(FutureEvidence));
            assert_eq!(check(NOW), Ok(()));
            assert_eq!(check(NOW + 59), Ok(()));
            assert_eq!(check(NOW + 60), Err(StaleEvidence));
            for (this_update, next_update) in [
                (NOW, None),
                (NOW, Some(NOW)),
                (NOW, Some(NOW - 1)),
                (-1, Some(NOW + 1)),
                (i64::MIN, Some(i64::MAX)),
                (NOW, Some(MAX_UNIX_SECS + 1)),
            ] {
                let bad = Evidence {
                    this_update,
                    next_update,
                    ..item
                };
                assert_eq!(
                    evaluate(SmimeEncryption, &der, &[bad], NOW),
                    Err(InvalidUpdateWindow)
                );
            }
        }
    }

    #[test]
    fn ocsp_production_must_be_within_the_window_and_not_in_the_future() {
        let der = cert(SIGN, &[EMAIL]);
        for (produced_at, expected) in [
            (NOW - 1, Err(InvalidUpdateWindow)),
            (NOW, Ok(())),
            (NOW + 1, Ok(())),
            (NOW + 2, Err(FutureEvidence)),
            (NOW + 60, Err(InvalidUpdateWindow)),
            (i64::MAX, Err(InvalidUpdateWindow)),
        ] {
            let item = Evidence {
                source: Source::Ocsp { produced_at },
                ..crl_at(&der, NOW)
            };
            assert_eq!(evaluate(SmimeSigning, &der, &[item], NOW + 1), expected);
        }
    }

    #[test]
    fn each_age_limit_applies_even_with_a_distant_next_update() {
        let der = cert(SIGN, &[EMAIL]);
        for (item, limit) in [
            (crl_at(&der, NOW), 30 * 86_400),
            (ocsp_at(&der, NOW), 10 * 86_400),
        ] {
            let item = Evidence {
                next_update: Some(MAX_UNIX_SECS),
                ..item
            };
            let check = |now| evaluate(SmimeSigning, &der, &[item], now);
            assert_eq!(check(NOW + limit), Ok(()));
            assert_eq!(check(NOW + limit + 1), Err(StaleEvidence));
            assert_eq!(check(NOW + limit), Ok(()));
        }
    }
}
