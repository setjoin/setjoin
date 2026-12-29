//! Additional CA policy for a leaf-first DER path ending in an authorized anchor.
//! The caller selects the trust store in authenticated scope, verifies signatures
//! and performs PKIX purpose, name, critical extension and revocation checks.
//! Passing this guard alone grants no trust. All times are Unix seconds.
//!
//! This profile requires byte-identical issuer/subject Names and critical
//! BasicConstraints on every issuer, including the anchor. The depth limit
//! counts all intervening CAs, even self-issued certificates.
#![forbid(unsafe_code)]

use der::{
    asn1::{AnyRef, UintRef},
    Decode,
};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::fmt;
use x509_parser::{
    asn1_rs::oid,
    certificate::X509Certificate,
    oid_registry as ids,
    signature_algorithm::RsaSsaPssParams,
    x509::{AlgorithmIdentifier, SubjectPublicKeyInfo},
};

pub const MAX_CHAIN_LEN: usize = 16;
pub const MAX_CERT_DER_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    /// Total certificates including both endpoints, from 2 through MAX_CHAIN_LEN.
    pub max_chain_len: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidDigest,
    AnchorMismatch,
    Revoked,
    UnknownStatus,
    InvalidClock,
    InvalidPolicy,
    InvalidLength,
    InvalidCertificate,
    InvalidWindow,
    NotYetValid,
    Expired,
    InvalidLeaf,
    InvalidIssuer,
    PathLengthExceeded,
    Cycle,
    WeakOrUnsupportedSignature,
    WeakOrUnsupportedKey,
    AllocationFailed,
}

/// SHA-256 of the complete anchor DER, provisioned independently of the peer.
#[derive(Clone, Eq, PartialEq)]
pub struct Anchor(CtOutput<Sha256>);

impl Anchor {
    pub fn new(sha256: [u8; 32]) -> Result<Self, Denial> {
        Ok(Self(nonzero(sha256)?))
    }
}

impl fmt::Debug for Anchor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Anchor([redacted])")
    }
}

fn nonzero(bytes: [u8; 32]) -> Result<CtOutput<Sha256>, Denial> {
    let digest = CtOutput::new(bytes.into());
    if digest == CtOutput::new([0; 32].into()) {
        return Err(Denial::InvalidDigest);
    }
    Ok(digest)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AnchorStatus {
    Good,
    Unknown,
    Revoked,
}

/// Authenticated trust-store evidence from the same scope as the guard.
#[derive(Debug)]
pub struct AnchorEvidence {
    pub anchor: Anchor,
    pub status: AnchorStatus,
}

/// Retain one guard per trust scope and anchor across policy changes. The caller
/// serializes checks and persists revocations across process restarts.
#[derive(Debug)]
pub struct CaChainDepthGuard {
    expected: Anchor,
    revoked: bool,
}

impl CaChainDepthGuard {
    pub fn new(expected: Anchor) -> Self {
        Self {
            expected,
            revoked: false,
        }
    }

    /// Supply revocation evidence even when the path is missing or malformed.
    pub fn check(
        &mut self,
        evidence: &AnchorEvidence,
        chain: &[&[u8]],
        policy: Policy,
        now: i64,
    ) -> Result<(), Denial> {
        if self.revoked {
            return Err(Denial::Revoked);
        }
        if evidence.anchor != self.expected {
            return Err(Denial::AnchorMismatch);
        }
        match evidence.status {
            AnchorStatus::Revoked => {
                self.revoked = true;
                return Err(Denial::Revoked);
            }
            AnchorStatus::Unknown => return Err(Denial::UnknownStatus),
            AnchorStatus::Good => {}
        }
        if now < 0 {
            return Err(Denial::InvalidClock);
        }
        if !(2..=MAX_CHAIN_LEN).contains(&policy.max_chain_len) {
            return Err(Denial::InvalidPolicy);
        }
        if !(2..=policy.max_chain_len).contains(&chain.len()) {
            return Err(Denial::InvalidLength);
        }

        let mut seen = Vec::new();
        seen.try_reserve_exact(chain.len())
            .map_err(|_| Denial::AllocationFailed)?;
        let mut issuer_name = None;
        for (index, &der) in chain.iter().enumerate() {
            if !(1..=MAX_CERT_DER_BYTES).contains(&der.len()) {
                return Err(Denial::InvalidCertificate);
            }
            let cert = crate::certificate::parse(der).map_err(|_| Denial::InvalidCertificate)?;
            let fingerprint = nonzero(Sha256::digest(der).into())?;
            let spki = nonzero(Sha256::digest(cert.public_key().raw).into())?;
            if seen
                .iter()
                .any(|(prior, key)| (prior == &fingerprint) | (key == &spki))
            {
                return Err(Denial::Cycle);
            }
            seen.push((fingerprint, spki));
            check_profile(&cert, now)?;
            if let Some(name) = issuer_name {
                if cert.subject().as_raw() != name {
                    return Err(Denial::InvalidIssuer);
                }
            }
            // Only the leaf has no CA count. Its immediate issuer has zero.
            check_constraints(&cert, index.checked_sub(1))?;
            issuer_name = Some(cert.tbs_certificate.issuer.as_raw());
        }
        if seen.last().is_none_or(|(last, _)| *last != self.expected.0) {
            return Err(Denial::AnchorMismatch);
        }
        Ok(())
    }
}

pub(crate) fn check_constraints(
    cert: &X509Certificate<'_>,
    ca_below: Option<usize>,
) -> Result<(), Denial> {
    // Decode the entire extension. A malformed constraint must never look
    // like an absent (unlimited) pathLenConstraint.
    let extension = cert
        .get_extension_unique(&ids::OID_X509_EXT_BASIC_CONSTRAINTS)
        .map_err(|_| Denial::InvalidCertificate)?;
    let (ca, limit) = match extension {
        None => (None, None),
        Some(ext) => AnyRef::from_der(ext.value)
            .and_then(|seq| {
                seq.sequence(|r| Ok((Option::<bool>::decode(r)?, Option::<u32>::decode(r)?)))
            })
            .map_err(|_| Denial::InvalidCertificate)?,
    };
    let usage = crate::certificate::key_usage(cert).map_err(|_| Denial::InvalidCertificate)?;
    let Some(depth) = ca_below else {
        if ca.is_some() || limit.is_some() || usage.is_some_and(|u| u.key_cert_sign()) {
            return Err(Denial::InvalidLeaf);
        }
        return Ok(());
    };
    if ca != Some(true)
        || !extension.is_some_and(|ext| ext.critical)
        || usage.is_some_and(|u| !u.key_cert_sign())
    {
        return Err(Denial::InvalidIssuer);
    }
    let depth = u32::try_from(depth).map_err(|_| Denial::PathLengthExceeded)?;
    if limit.is_some_and(|max| depth > max) {
        return Err(Denial::PathLengthExceeded);
    }
    Ok(())
}

pub(crate) fn check_profile(cert: &X509Certificate<'_>, now: i64) -> Result<(), Denial> {
    if cert.issuer().iter_attributes().next().is_none()
        || cert.signature_value.unused_bits != 0
        || cert.signature_value.data.is_empty()
        || cert.public_key().subject_public_key.unused_bits != 0
    {
        return Err(Denial::InvalidCertificate);
    }
    let start = cert.validity().not_before.timestamp();
    let end = cert.validity().not_after.timestamp();
    if start < 0 || end <= start {
        return Err(Denial::InvalidWindow);
    }
    if now < start {
        return Err(Denial::NotYetValid);
    }
    if now > end {
        return Err(Denial::Expired);
    }
    if !strong_signature(&cert.signature_algorithm) {
        return Err(Denial::WeakOrUnsupportedSignature);
    }
    if !strong_key(cert.public_key()) {
        return Err(Denial::WeakOrUnsupportedKey);
    }
    Ok(())
}

// Match the hybrid trust profile. The shared parser validates EC points,
// the RSA AlgorithmIdentifier and agreement of both signature identifiers.
fn strong_key(spki: &SubjectPublicKeyInfo<'_>) -> bool {
    let algorithm = &spki.algorithm;
    if algorithm.algorithm == ids::OID_PKCS1_RSAENCRYPTION {
        let Ok((modulus, exponent)) = AnyRef::from_der(&spki.subject_public_key.data)
            .and_then(|seq| seq.sequence(|r| Ok((UintRef::decode(r)?, u64::decode(r)?))))
        else {
            return false;
        };
        // UintRef strips the DER sign octet. Require 2048 significant bits.
        let n = modulus.as_bytes();
        return (n.len() > 256 || (n.len() == 256 && n.first().is_some_and(|b| b & 0x80 != 0)))
            && n.last().is_some_and(|b| b & 1 != 0)
            && exponent >= 3
            && exponent & 1 != 0;
    }
    algorithm.algorithm == ids::OID_KEY_TYPE_EC_PUBLIC_KEY
        && algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.as_oid().ok())
            .is_some_and(|curve| {
                [
                    ids::OID_EC_P256,
                    ids::OID_NIST_EC_P384,
                    ids::OID_NIST_EC_P521,
                ]
                .contains(&curve)
            })
}

fn strong_signature(algorithm: &AlgorithmIdentifier<'_>) -> bool {
    if algorithm.algorithm == ids::OID_PKCS1_RSASSAPSS {
        // RFC 4055 defaults either omitted digest to SHA-1.
        let Some(pss) = algorithm
            .parameters
            .as_ref()
            .and_then(|p| RsaSsaPssParams::try_from(p).ok())
        else {
            return false;
        };
        let hash = pss.hash_algorithm_oid();
        return pss.trailer_field() == 1
            && pss.salt_length() > 0
            && [
                ids::OID_NIST_HASH_SHA256,
                ids::OID_NIST_HASH_SHA384,
                ids::OID_NIST_HASH_SHA512,
            ]
            .contains(hash)
            && pss
                .mask_gen_algorithm()
                .is_ok_and(|mask| mask.mgf == oid! {1.2.840.113549.1.1.8} && mask.hash == *hash);
    }
    crate::key_usage_constraint_guard::sha2_rsa_pkcs1_or_ecdsa(algorithm)
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::{
        asn1::{BitStringRef, ObjectIdentifier},
        Encode, Tag, TagNumber,
    };
    use p256::elliptic_curve::sec1::ToSec1Point;

    const POLICY: Policy = Policy {
        max_chain_len: MAX_CHAIN_LEN,
    };
    const START: i64 = 1_672_531_200;
    const END: i64 = 1_704_067_200;
    const BEFORE: &[u8] = b"\x17\x0d230101000000Z";
    const AFTER: &[u8] = b"\x17\x0d240101000000Z";

    // Synthetic profile fixtures. Signature proof belongs to the PKIX verifier.
    fn tagged(tag: Tag, bytes: &[u8]) -> Vec<u8> {
        AnyRef::new(tag, bytes).unwrap().to_der().unwrap()
    }

    fn seq(parts: &[&[u8]]) -> Vec<u8> {
        tagged(Tag::Sequence, &parts.concat())
    }

    fn explicit(number: u32, value: &[u8]) -> Vec<u8> {
        tagged(
            Tag::ContextSpecific {
                constructed: true,
                number: TagNumber(number),
            },
            value,
        )
    }

    fn id(value: &str) -> Vec<u8> {
        ObjectIdentifier::new(value).unwrap().to_der().unwrap()
    }

    fn bits(bytes: &[u8]) -> Vec<u8> {
        BitStringRef::from_bytes(bytes).unwrap().to_der().unwrap()
    }

    fn rsa(modulus: &[u8]) -> Vec<u8> {
        let algorithm = seq(&[&id("1.2.840.113549.1.1.1"), b"\x05\x00"]);
        let n = UintRef::new(modulus).unwrap().to_der().unwrap();
        seq(&[&algorithm, &bits(&seq(&[&n, &65537u32.to_der().unwrap()]))])
    }

    fn name(value: u8) -> Vec<u8> {
        let cn = tagged(Tag::Utf8String, value.to_string().as_bytes());
        seq(&[&tagged(Tag::Set, &seq(&[&id("2.5.4.3"), &cn]))])
    }

    fn extension(oid: &str, data: &[u8]) -> Vec<u8> {
        seq(&[
            &id(oid),
            &true.to_der().unwrap(),
            &tagged(Tag::OctetString, data),
        ])
    }

    fn ca(limit: Option<u32>) -> Vec<u8> {
        let limit = limit.to_der().unwrap();
        extension("2.5.29.19", &seq(&[&true.to_der().unwrap(), &limit]))
    }

    #[derive(Clone)]
    struct Fixture {
        subject: u8,
        issuer: u8,
        signature: Vec<u8>,
        spki: Vec<u8>,
        dates: Vec<u8>,
        extensions: Vec<u8>,
    }

    impl Fixture {
        fn der(&self) -> Vec<u8> {
            self.der_with_tails(&[], &[], &[])
        }

        fn der_with_tails(&self, ext_tail: &[u8], tbs_tail: &[u8], cert_tail: &[u8]) -> Vec<u8> {
            let mut extensions = seq(&[&self.extensions]);
            extensions.extend_from_slice(ext_tail);
            let tbs = seq(&[
                &explicit(0, &2u8.to_der().unwrap()),
                &self.subject.to_der().unwrap(),
                &self.signature,
                &name(self.issuer),
                &self.dates,
                &name(self.subject),
                &self.spki,
                &explicit(3, &extensions),
                tbs_tail,
            ]);
            seq(&[&tbs, &self.signature, &bits(&[1]), cert_tail])
        }
    }

    fn path(len: u8) -> Vec<Fixture> {
        (1..=len)
            .map(|subject| {
                let mut modulus = [0xff; 256];
                modulus[1] = subject;
                Fixture {
                    subject,
                    issuer: (subject + 1).min(len),
                    signature: seq(&[&id("1.2.840.113549.1.1.11"), b"\x05\x00"]),
                    spki: rsa(&modulus),
                    dates: seq(&[BEFORE, AFTER]),
                    extensions: if subject == 1 {
                        extension("2.5.29.19", &seq(&[]))
                    } else {
                        ca(Some(u32::from(subject - 2)))
                    },
                }
            })
            .collect()
    }

    fn direct_path() -> [Vec<u8>; 2] {
        let chain = path(2);
        [chain[0].der(), chain[1].der()]
    }

    fn evidence(der: &[u8]) -> AnchorEvidence {
        AnchorEvidence {
            anchor: Anchor::new(Sha256::digest(der).into()).unwrap(),
            status: AnchorStatus::Good,
        }
    }

    fn check(path: &[Fixture], now: i64) -> Result<(), Denial> {
        let certs: Vec<_> = path.iter().map(Fixture::der).collect();
        let chain: Vec<_> = certs.iter().map(Vec::as_slice).collect();
        let good = evidence(chain.last().unwrap());
        CaChainDepthGuard::new(good.anchor.clone()).check(&good, &chain, POLICY, now)
    }

    #[test]
    fn each_limit_counts_only_subordinate_cas_and_cannot_be_relaxed_below() {
        assert_eq!(check(&path(2), START), Ok(()));
        let mut chain = path(5);
        assert_eq!(check(&chain, START), Ok(()));
        for index in 2..chain.len() {
            chain[index].extensions = ca(Some(u32::try_from(index - 2).unwrap()));
            assert_eq!(check(&chain, START), Err(Denial::PathLengthExceeded));
            chain[index].extensions = ca(None);
            assert_eq!(check(&chain, START), Ok(()));
        }
        chain[1].extensions = ca(Some(10));
        chain[2].extensions = ca(Some(0));
        assert_eq!(check(&chain, START), Err(Denial::PathLengthExceeded));
    }

    #[test]
    fn a_self_issued_intermediate_still_consumes_the_local_depth_budget() {
        let mut chain = path(3);
        chain[0].issuer = 3;
        chain[1].subject = 3;
        assert_eq!(check(&chain, START), Ok(()));
        chain[2].extensions = ca(Some(0));
        assert_eq!(check(&chain, START), Err(Denial::PathLengthExceeded));
    }

    #[test]
    fn require_ca_issuers_and_an_end_entity_leaf() {
        let leaf = extension("2.5.29.19", &seq(&[]));
        let digital_signature = extension("2.5.29.15", &bits(&[0x80]));
        let key_cert_sign = extension("2.5.29.15", &bits(&[0x04]));
        for index in [1, 2] {
            let mut chain = path(3);
            for invalid in [
                key_cert_sign.clone(),
                leaf.clone(),
                seq(&[
                    &id("2.5.29.19"),
                    &tagged(Tag::OctetString, &seq(&[&true.to_der().unwrap()])),
                ]),
                [ca(None), digital_signature.clone()].concat(),
            ] {
                chain[index].extensions = invalid;
                assert_eq!(check(&chain, START), Err(Denial::InvalidIssuer));
            }
            chain[index].extensions = [ca(None), key_cert_sign.clone()].concat();
            assert_eq!(check(&chain, START), Ok(()));
        }
        for invalid in [
            ca(None),
            key_cert_sign,
            extension("2.5.29.19", &seq(&[&0u8.to_der().unwrap()])),
        ] {
            let mut chain = path(2);
            chain[0].extensions = invalid;
            assert_eq!(check(&chain, START), Err(Denial::InvalidLeaf));
        }
    }

    #[test]
    fn key_usage_must_be_one_complete_bit_string_at_every_depth() {
        for index in 0..3 {
            let mut chain = path(3);
            let usage = if index == 0 {
                b"\x03\x02\x05\x20"
            } else {
                b"\x03\x02\x02\x04"
            };
            let original = chain[index].extensions.clone();
            chain[index]
                .extensions
                .extend(extension("2.5.29.15", usage));
            assert_eq!(check(&chain, START), Ok(()));
            for invalid in [usage.repeat(2), vec![3, 3, 6, usage[3], 0x40]] {
                chain[index].extensions = original.clone();
                chain[index]
                    .extensions
                    .extend(extension("2.5.29.15", &invalid));
                assert_eq!(check(&chain, START), Err(Denial::InvalidCertificate));
            }
        }
    }

    #[test]
    fn recipient_key_usage_distinguishes_absence_from_malformed_data() {
        let mut chain = path(2);
        let capable = |leaf: &Fixture| {
            crate::first_certificate_encrypt_capable(crate::encode_pem(&leaf.der()).as_bytes())
        };
        assert!(capable(&chain[0]));
        for (usage, expected) in [
            (&b"\x03\x02\x05\x20"[..], true),
            (b"\x03\x02\x07\x80", false),
            (b"\x03\x02\x05\x20\x05\x00", false),
            (b"\x03\x03\x06\x20\x40", false),
        ] {
            chain[0].extensions = extension("2.5.29.15", usage);
            assert_eq!(capable(&chain[0]), expected);
        }
    }

    #[test]
    fn leaf_basic_constraints_must_omit_default_false() {
        let mut chain = path(2);
        assert_eq!(check(&chain, START), Ok(()));
        chain[0].extensions = extension("2.5.29.19", &seq(&[&false.to_der().unwrap()]));
        assert_eq!(check(&chain, START), Err(Denial::InvalidLeaf));
    }

    #[test]
    fn malformed_constraints_are_never_unlimited() {
        for extensions in [
            [ca(None), ca(Some(0))].concat(),
            extension(
                "2.5.29.19",
                &seq(&[&true.to_der().unwrap(), &(-1i32).to_der().unwrap()]),
            ),
            extension("2.5.29.19", &seq(&[&true.to_der().unwrap(), b"\x05\x00"])),
            extension(
                "2.5.29.19",
                &[seq(&[&true.to_der().unwrap()]), vec![0]].concat(),
            ),
        ] {
            let mut chain = path(3);
            chain[1].extensions = extensions;
            assert_eq!(check(&chain, START), Err(Denial::InvalidCertificate));
        }
    }

    #[test]
    fn reject_broken_links_exact_duplicates_and_cross_signed_keys() {
        let mut chain = path(4);
        chain[1].issuer = 4;
        assert_eq!(check(&chain, START), Err(Denial::InvalidIssuer));
        let mut chain = path(4);
        chain[3] = chain[1].clone();
        assert_eq!(check(&chain, START), Err(Denial::Cycle));
        for (first, last) in [(0, 1), (1, 3), (0, 3)] {
            let mut chain = path(4);
            chain[last].spki = chain[first].spki.clone();
            assert_eq!(check(&chain, START), Err(Denial::Cycle));
        }
    }

    #[test]
    fn enforce_signature_and_significant_rsa_bits_at_every_position() {
        let mut too_small = [0xff; 256];
        too_small[0] = 0x7f;
        for index in 0..3 {
            let mut chain = path(3);
            chain[index].spki = rsa(&too_small);
            assert_eq!(check(&chain, START), Err(Denial::WeakOrUnsupportedKey));
            let mut chain = path(3);
            for oid in [
                "1.2.840.113549.1.1.4",
                "1.2.840.113549.1.1.5",
                "1.2.840.10045.4.1",
                "1.2.3.4",
            ] {
                chain[index].signature = seq(&[&id(oid)]);
                assert_eq!(
                    check(&chain, START),
                    Err(Denial::WeakOrUnsupportedSignature)
                );
            }
        }
    }

    #[test]
    fn signature_parameters_are_checked_at_every_depth() {
        let rsa = id("1.2.840.113549.1.1.11");
        let ec = id("1.2.840.10045.4.3.2");
        for index in 0..3 {
            let mut chain = path(3);
            for algorithm in [seq(&[&rsa]), seq(&[&rsa, b"\x05\x00"]), seq(&[&ec])] {
                chain[index].signature = algorithm;
                assert_eq!(check(&chain, START), Ok(()));
            }
            for algorithm in [seq(&[&rsa, b"\x02\x01\x01"]), seq(&[&ec, b"\x05\x00"])] {
                chain[index].signature = algorithm;
                assert_eq!(
                    check(&chain, START),
                    Err(Denial::WeakOrUnsupportedSignature)
                );
            }
        }
    }

    #[test]
    fn pss_must_override_both_sha1_defaults() {
        let mut chain = path(2);
        let pss = id("1.2.840.113549.1.1.10");
        let sha256 = seq(&[&id("2.16.840.1.101.3.4.2.1"), b"\x05\x00"]);
        let hash = explicit(0, &sha256);
        let mask = explicit(1, &seq(&[&id("1.2.840.113549.1.1.8"), &sha256]));
        for params in [seq(&[]), seq(&[&hash]), seq(&[&mask])] {
            chain[0].signature = seq(&[&pss, &params]);
            assert_eq!(
                check(&chain, START),
                Err(Denial::WeakOrUnsupportedSignature)
            );
        }
        chain[0].signature = seq(&[&pss, &seq(&[&hash, &mask])]);
        assert_eq!(check(&chain, START), Ok(()));
    }

    #[test]
    fn only_known_strong_curves_are_admitted() {
        let mut chain = path(2);
        let ec = |curve: &str, point: &[u8]| {
            seq(&[&seq(&[&id("1.2.840.10045.2.1"), &id(curve)]), &bits(point)])
        };
        let key = p256::SecretKey::from_slice(&[1; 32]).unwrap().public_key();
        let point = key.to_sec1_point(false);
        chain[0].spki = ec("1.2.840.10045.3.1.7", point.as_bytes());
        assert_eq!(check(&chain, START), Ok(()));
        chain[0].spki = ec("1.2.3.4", point.as_bytes());
        assert_eq!(check(&chain, START), Err(Denial::InvalidCertificate));
        let weak = p224::SecretKey::from_slice(&[1; 28]).unwrap().public_key();
        chain[0].spki = ec("1.3.132.0.33", weak.to_sec1_point(false).as_bytes());
        assert_eq!(check(&chain, START), Err(Denial::WeakOrUnsupportedKey));
    }

    #[test]
    fn validity_requires_exactly_two_whole_second_utc_times() {
        let mut chain = path(2);
        let after = tagged(Tag::GeneralizedTime, b"20500101000000Z");
        chain[0].dates = seq(&[BEFORE, &after]);
        assert_eq!(check(&chain, START), Ok(()));
        for dates in [
            seq(&[BEFORE, AFTER, &after]),
            seq(&[&tagged(Tag::UtcTime, b"2301010000Z"), AFTER]),
            seq(&[BEFORE, &tagged(Tag::GeneralizedTime, b"20500101000000.5Z")]),
        ] {
            chain[0].dates = dates;
            assert_eq!(check(&chain, START), Err(Denial::InvalidCertificate));
        }
    }

    #[test]
    fn certificate_wrappers_reject_unconsumed_fields() {
        let chain = path(2);
        let leaf = &chain[0];
        let extensions = seq(&[&leaf.extensions]);
        assert!(crate::certificate::accepts_der(&leaf.der()));
        for invalid in [
            leaf.der_with_tails(&extensions, &[], &[]),
            leaf.der_with_tails(&[], &explicit(3, &extensions), &[]),
            leaf.der_with_tails(&[], &[], &bits(&[1])),
        ] {
            assert!(!crate::certificate::accepts_der(&invalid));
        }
    }

    #[test]
    fn san_requires_one_extension_value_and_one_general_names_sequence() {
        let mut chain = path(2);
        let san = seq(&[b"\x82\x0cmail.example"]);
        chain[0].extensions = extension("2.5.29.17", &san);
        assert_eq!(check(&chain, START), Ok(()));
        let value = tagged(Tag::OctetString, &san);
        for malformed in [
            extension("2.5.29.17", &san.repeat(2)),
            seq(&[&id("2.5.29.17"), &value, &value]),
        ] {
            chain[0].extensions = malformed;
            assert_eq!(check(&chain, START), Err(Denial::InvalidCertificate));
        }
    }

    #[test]
    fn validity_is_inclusive_and_ordered_for_every_certificate() {
        let chain = path(3);
        for (now, result) in [
            (i64::MIN, Err(Denial::InvalidClock)),
            (0, Err(Denial::NotYetValid)),
            (START - 1, Err(Denial::NotYetValid)),
            (START, Ok(())),
            (END, Ok(())),
            (END + 1, Err(Denial::Expired)),
            (i64::MAX, Err(Denial::Expired)),
        ] {
            assert_eq!(check(&chain, now), result);
        }
        for index in 0..3 {
            let mut chain = path(3);
            for dates in [
                seq(&[AFTER, BEFORE]),
                seq(&[BEFORE, BEFORE]),
                seq(&[b"\x17\x0d691231235959Z", AFTER]),
            ] {
                chain[index].dates = dates;
                assert_eq!(check(&chain, START), Err(Denial::InvalidWindow));
            }
            let middle = b"\x17\x0d230601000000Z";
            chain[index].dates = seq(&[middle, AFTER]);
            assert_eq!(check(&chain, START), Err(Denial::NotYetValid));
            chain[index].dates = seq(&[BEFORE, middle]);
            assert_eq!(check(&chain, END), Err(Denial::Expired));
        }
    }

    #[test]
    fn policy_and_inputs_are_bounded_without_clamping_or_truncating() {
        let max = u8::try_from(MAX_CHAIN_LEN).unwrap();
        assert_eq!(check(&path(max), START), Ok(()));
        assert_eq!(check(&path(max + 1), START), Err(Denial::InvalidLength));
        let [leaf, root] = direct_path();
        let good = evidence(&root);
        let mut guard = CaChainDepthGuard::new(good.anchor.clone());
        let chain = [leaf.as_slice(), root.as_slice()];
        for max_chain_len in [0, 1, MAX_CHAIN_LEN + 1, usize::MAX] {
            assert_eq!(
                guard.check(&good, &chain, Policy { max_chain_len }, START),
                Err(Denial::InvalidPolicy)
            );
        }
        let direct = Policy { max_chain_len: 2 };
        assert_eq!(guard.check(&good, &chain, direct, START), Ok(()));
        for bad in [&[][..], &chain[..1], &[&leaf[..], &root[..], &root[..]]] {
            assert_eq!(
                guard.check(&good, bad, direct, START),
                Err(Denial::InvalidLength)
            );
        }
        for bad in [vec![], vec![0; MAX_CERT_DER_BYTES + 1], leaf.repeat(2)] {
            assert_eq!(
                guard.check(&good, &[&bad, &root], direct, START),
                Err(Denial::InvalidCertificate)
            );
        }
    }

    #[test]
    fn matching_revocation_precedes_every_nonterminal_check() {
        let [leaf, root] = direct_path();
        let chain = [leaf.as_slice(), root.as_slice()];
        let good = evidence(&root);
        let revoked = AnchorEvidence {
            anchor: good.anchor.clone(),
            status: AnchorStatus::Revoked,
        };
        let invalid = Policy { max_chain_len: 0 };
        for (now, policy, presented) in [
            (START, POLICY, &chain[..]),
            (-1, POLICY, &chain[..]),
            (START, invalid, &chain[..]),
            (i64::MAX, POLICY, &chain[..]),
            (-1, invalid, &[][..]),
        ] {
            let mut guard = CaChainDepthGuard::new(good.anchor.clone());
            assert_eq!(guard.check(&good, &chain, POLICY, START), Ok(()));
            assert_eq!(
                guard.check(&revoked, presented, policy, now),
                Err(Denial::Revoked)
            );
            assert_eq!(
                guard.check(&evidence(&leaf), &[], invalid, -1),
                Err(Denial::Revoked)
            );
            assert_eq!(
                guard.check(&good, &chain, POLICY, START),
                Err(Denial::Revoked)
            );
        }
    }

    #[test]
    fn foreign_revocation_cannot_poison_or_authorize_and_unknown_fails_closed() {
        let [leaf, root] = direct_path();
        let chain = [leaf.as_slice(), root.as_slice()];
        let good = evidence(&root);
        let mut guard = CaChainDepthGuard::new(good.anchor.clone());
        let mut other = evidence(&leaf);
        for status in [AnchorStatus::Good, AnchorStatus::Revoked] {
            other.status = status;
            assert_eq!(
                guard.check(&other, &chain, POLICY, START),
                Err(Denial::AnchorMismatch)
            );
        }
        let unknown = AnchorEvidence {
            anchor: good.anchor.clone(),
            status: AnchorStatus::Unknown,
        };
        assert_eq!(
            guard.check(&unknown, &chain, POLICY, START),
            Err(Denial::UnknownStatus)
        );
        let mut changed = path(2);
        changed[1].extensions = ca(None);
        assert_eq!(
            guard.check(&good, &[&leaf, &changed[1].der()], POLICY, START),
            Err(Denial::AnchorMismatch)
        );
        assert_eq!(guard.check(&good, &chain, POLICY, START), Ok(()));
    }

    #[test]
    fn no_placeholder_pins_or_identifying_diagnostics() {
        assert_eq!(Anchor::new([0; 32]), Err(Denial::InvalidDigest));
        let good = evidence(&path(2)[1].der());
        assert_eq!(
            format!("{good:?}"),
            "AnchorEvidence { anchor: Anchor([redacted]), status: Good }"
        );
        let guard = CaChainDepthGuard::new(good.anchor);
        assert_eq!(
            format!("{guard:?}"),
            "CaChainDepthGuard { expected: Anchor([redacted]), revoked: false }"
        );
    }
}
