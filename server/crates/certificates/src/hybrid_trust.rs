//! Exchange hybrid certificate pin policy. Provision pins from trusted metadata.
//! Callers must authenticate the protocol issuer and verify proof of possession
//! of the pinned key (e.g. signed token or TLS handshake). Signature verification,
//! PKIX path validation and TLS hostname checks belong to the caller.
#![forbid(unsafe_code)]

use der::{
    asn1::{AnyRef, UintRef},
    Decode,
};
use sha2::{Digest, Sha256};
use x509_parser::{
    asn1_rs::oid,
    certificate::X509Certificate,
    oid_registry as ids,
    signature_algorithm::RsaSsaPssParams,
    x509::{AlgorithmIdentifier, SubjectPublicKeyInfo},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Purpose {
    Federation,
    OAuth,
    SmtpTls,
}

/// Exact, case-sensitive protocol identity. Select the policy from trusted
/// tenant and purpose context independently of the presented issuer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding<'a> {
    pub tenant_id: &'a str,
    pub issuer: &'a str,
    pub purpose: Purpose,
}

/// The complete DER issuer Name and at least one SHA-256 digest. When both
/// digests are configured, the same certificate must match both. An SPKI-only
/// pin intentionally admits reissuance under the same issuer and key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CertificatePins<'a> {
    pub issuer_der: &'a [u8],
    pub thumbprint_sha256: Option<[u8; 32]>,
    pub spki_sha256: Option<[u8; 32]>,
}

/// The retiring pin is eligible only during this inclusive Unix-second window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rollover<'a> {
    pub previous: CertificatePins<'a>,
    pub not_before: i64,
    pub not_after: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrustPolicy<'a> {
    pub binding: Binding<'a>,
    pub current: CertificatePins<'a>,
    pub rollover: Option<Rollover<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MatchedPin {
    Current,
    Previous,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrustError {
    BindingMismatch,
    EmptyPins,
    InvalidRollover,
    InvalidCertificate,
    NotYetValid,
    Expired,
    WeakOrUnsupportedKey,
    WeakOrUnsupportedSignature,
    PinMismatch,
    OutsideGraceWindow,
}

impl std::fmt::Display for TrustError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "hybrid certificate trust check failed ({self:?})")
    }
}

impl std::error::Error for TrustError {}

impl<'a> CertificatePins<'a> {
    /// Extract both pins for provisioning. Parsing alone confers no trust.
    pub fn from_der(der: &'a [u8]) -> Result<Self, TrustError> {
        let cert = crate::certificate::parse(der).map_err(|_| TrustError::InvalidCertificate)?;
        Ok(Self::extract(&cert))
    }

    fn extract(cert: &X509Certificate<'a>) -> Self {
        Self {
            issuer_der: cert.tbs_certificate.issuer.as_raw(),
            thumbprint_sha256: Some(Sha256::digest(cert.as_raw()).into()),
            spki_sha256: Some(Sha256::digest(cert.public_key().raw).into()),
        }
    }

    fn validate(&self) -> Result<(), TrustError> {
        if self.thumbprint_sha256.is_none() && self.spki_sha256.is_none() {
            return Err(TrustError::EmptyPins);
        }
        if self.issuer_der.is_empty() {
            return Err(TrustError::BindingMismatch);
        }
        Ok(())
    }

    fn matches(&self, actual: &CertificatePins<'_>) -> bool {
        self.issuer_der == actual.issuer_der
            && (self.thumbprint_sha256.is_none()
                || self.thumbprint_sha256 == actual.thumbprint_sha256)
            && (self.spki_sha256.is_none() || self.spki_sha256 == actual.spki_sha256)
    }
}

impl TrustPolicy<'_> {
    /// Evaluate one DER certificate at `now` (Unix seconds). Grace never
    /// extends the presented certificate's own validity interval.
    pub fn verify(
        &self,
        presented: Binding<'_>,
        der: &[u8],
        now: i64,
    ) -> Result<MatchedPin, TrustError> {
        if self.binding != presented
            || [presented.tenant_id, presented.issuer]
                .into_iter()
                .any(|s| s.is_empty() || s.trim() != s || s.chars().any(char::is_control))
        {
            return Err(TrustError::BindingMismatch);
        }
        self.current.validate()?;
        if let Some(grace) = self.rollover {
            grace.previous.validate()?;
            if grace.not_before > grace.not_after {
                return Err(TrustError::InvalidRollover);
            }
        }

        // The shared profile consumes the entire DER, checks inner/outer
        // signature identifiers for equality and validates named EC points.
        let cert = crate::certificate::parse(der).map_err(|_| TrustError::InvalidCertificate)?;
        if cert.issuer().iter_attributes().next().is_none()
            || cert.signature_value.unused_bits != 0
            || cert.signature_value.data.is_empty()
            || cert.public_key().subject_public_key.unused_bits != 0
        {
            return Err(TrustError::InvalidCertificate);
        }
        if now < cert.validity().not_before.timestamp() {
            return Err(TrustError::NotYetValid);
        }
        if now > cert.validity().not_after.timestamp() {
            return Err(TrustError::Expired);
        }
        if !strong_signature(&cert.signature_algorithm) {
            return Err(TrustError::WeakOrUnsupportedSignature);
        }
        if !strong_key(cert.public_key()) {
            return Err(TrustError::WeakOrUnsupportedKey);
        }

        let actual = CertificatePins::extract(&cert);
        if self.current.matches(&actual) {
            return Ok(MatchedPin::Current);
        }
        if let Some(grace) = self.rollover.filter(|g| g.previous.matches(&actual)) {
            if !(grace.not_before..=grace.not_after).contains(&now) {
                return Err(TrustError::OutsideGraceWindow);
            }
            return Ok(MatchedPin::Previous);
        }
        Err(TrustError::PinMismatch)
    }
}

fn strong_key(spki: &SubjectPublicKeyInfo<'_>) -> bool {
    let algorithm = &spki.algorithm;
    if algorithm.algorithm == ids::OID_PKCS1_RSAENCRYPTION {
        return strong_rsa(&spki.subject_public_key.data);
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

fn strong_rsa(key: &[u8]) -> bool {
    let Ok((modulus, exponent)) = AnyRef::from_der(key)
        .and_then(|seq| seq.sequence(|r| Ok((UintRef::decode(r)?, u64::decode(r)?))))
    else {
        return false;
    };
    // UintRef removes the DER sign octet. A 256-byte magnitude can still
    // have fewer than 2048 significant bits.
    let n = modulus.as_bytes();
    let large_enough =
        n.len() > 256 || (n.len() == 256 && n.first().is_some_and(|b| b & 0x80 != 0));
    large_enough && n.last().is_some_and(|b| b & 1 != 0) && exponent >= 3 && exponent & 1 != 0
}

fn strong_signature(algorithm: &AlgorithmIdentifier<'_>) -> bool {
    if algorithm.algorithm == ids::OID_PKCS1_RSASSAPSS {
        // RFC 4055 defaults both the message and MGF1 digests to SHA-1.
        let Some(pss) = algorithm
            .parameters
            .as_ref()
            .and_then(|p| RsaSsaPssParams::try_from(p).ok())
        else {
            return false;
        };
        let hashes = [
            ids::OID_NIST_HASH_SHA256,
            ids::OID_NIST_HASH_SHA384,
            ids::OID_NIST_HASH_SHA512,
        ];
        return pss.trailer_field() == 1
            && pss.salt_length() > 0
            && hashes.contains(pss.hash_algorithm_oid())
            && pss.mask_gen_algorithm().is_ok_and(|mgf| {
                mgf.mgf == oid! {1.2.840.113549.1.1.8} && mgf.hash == *pss.hash_algorithm_oid()
            });
    }
    crate::key_usage_constraint_guard::sha2_rsa_pkcs1_or_ecdsa(algorithm)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::self_signed::{generate, CertificateParams, Curve};
    use der::{
        asn1::{BitStringRef, ObjectIdentifier},
        Encode, Tag,
    };
    use p256::elliptic_curve::sec1::ToSec1Point;

    const NOW: i64 = 1_700_000_000;
    const BINDING: Binding<'_> = Binding {
        tenant_id: "tenant-a",
        issuer: "https://issuer.example/tenant-a",
        purpose: Purpose::OAuth,
    };

    fn leaf(name: &str, curve: Curve) -> Vec<u8> {
        let mut params = CertificateParams::new(NOW - 10, NOW + 10);
        params.common_name = Some(name);
        params.curve = curve;
        generate(&params).unwrap().certificate_der
    }

    fn policy(der: &[u8]) -> TrustPolicy<'_> {
        TrustPolicy {
            binding: BINDING,
            current: CertificatePins::from_der(der).unwrap(),
            rollover: None,
        }
    }

    #[test]
    fn pins_cover_exact_der_and_full_spki() {
        let der = leaf("Mail", Curve::P256);
        let cert = crate::certificate::parse(&der).unwrap();
        let mut trust = policy(&der);
        let pins = trust.current;
        assert_eq!(pins.thumbprint_sha256, Some(Sha256::digest(&der).into()));
        assert_eq!(
            pins.spki_sha256,
            Some(Sha256::digest(cert.public_key().raw).into())
        );
        for (thumbprint, spki) in [
            (pins.thumbprint_sha256, None),
            (None, pins.spki_sha256),
            (pins.thumbprint_sha256, pins.spki_sha256),
        ] {
            trust.current.thumbprint_sha256 = thumbprint;
            trust.current.spki_sha256 = spki;
            assert_eq!(trust.verify(BINDING, &der, NOW), Ok(MatchedPin::Current));
        }
        for (thumbprint, spki) in [
            (Some([0; 32]), pins.spki_sha256),
            (pins.thumbprint_sha256, Some([0; 32])),
            (
                None,
                Some(Sha256::digest(&cert.public_key().subject_public_key.data).into()),
            ),
            (pins.spki_sha256, None),
        ] {
            trust.current.thumbprint_sha256 = thumbprint;
            trust.current.spki_sha256 = spki;
            assert_eq!(
                trust.verify(BINDING, &der, NOW),
                Err(TrustError::PinMismatch)
            );
        }
    }

    #[test]
    fn exact_tenant_protocol_issuer_and_certificate_issuer_are_required() {
        let der = leaf("Mail", Curve::P384);
        let other = leaf("Other", Curve::P384);
        let mut trust = policy(&der);
        for purpose in [Purpose::Federation, Purpose::SmtpTls, Purpose::OAuth] {
            let scoped = TrustPolicy {
                binding: Binding { purpose, ..BINDING },
                ..trust
            };
            assert_eq!(
                scoped.verify(scoped.binding, &der, NOW),
                Ok(MatchedPin::Current)
            );
        }
        for presented in [
            Binding {
                tenant_id: "tenant-b",
                ..BINDING
            },
            Binding {
                issuer: "https://issuer.example/Tenant-a",
                ..BINDING
            },
            Binding {
                issuer: "https://issuer.example/tenant-a/",
                ..BINDING
            },
            Binding {
                purpose: Purpose::Federation,
                ..BINDING
            },
        ] {
            assert_eq!(
                trust.verify(presented, &der, NOW),
                Err(TrustError::BindingMismatch)
            );
        }
        for invalid in ["", " ", "issuer\n"] {
            trust.binding.issuer = invalid;
            assert_eq!(
                trust.verify(trust.binding, &der, NOW),
                Err(TrustError::BindingMismatch)
            );
        }
        trust.binding = BINDING;
        trust.current.thumbprint_sha256 = None;
        trust.current.issuer_der = policy(&other).current.issuer_der;
        assert_eq!(
            trust.verify(BINDING, &der, NOW),
            Err(TrustError::PinMismatch)
        );
    }

    #[test]
    fn rollover_intersects_grace_with_certificate_validity() {
        let new = leaf("New", Curve::P384);
        let old = leaf("Old", Curve::P256);
        let mut trust = policy(&new);
        let grace = Rollover {
            previous: policy(&old).current,
            not_before: NOW - 2,
            not_after: NOW + 2,
        };
        trust.rollover = Some(grace);
        for now in [NOW - 2, NOW, NOW + 2] {
            assert_eq!(trust.verify(BINDING, &old, now), Ok(MatchedPin::Previous));
            assert_eq!(trust.verify(BINDING, &new, now), Ok(MatchedPin::Current));
        }
        for now in [NOW - 10, NOW + 10] {
            assert_eq!(
                trust.verify(BINDING, &old, now),
                Err(TrustError::OutsideGraceWindow)
            );
            assert_eq!(trust.verify(BINDING, &new, now), Ok(MatchedPin::Current));
        }
        trust.rollover = Some(Rollover {
            not_before: NOW - 20,
            not_after: NOW + 20,
            ..grace
        });
        for der in [&old, &new] {
            assert_eq!(
                trust.verify(BINDING, der, NOW - 11),
                Err(TrustError::NotYetValid)
            );
            assert_eq!(
                trust.verify(BINDING, der, NOW + 11),
                Err(TrustError::Expired)
            );
        }
        trust.rollover = Some(Rollover {
            not_after: NOW - 3,
            ..grace
        });
        assert_eq!(
            trust.verify(BINDING, &new, NOW),
            Err(TrustError::InvalidRollover)
        );
    }

    #[test]
    fn empty_pin_sets_fail_even_when_the_other_slot_matches() {
        let der = leaf("Mail", Curve::P256);
        let mut trust = policy(&der);
        let empty = CertificatePins {
            issuer_der: trust.current.issuer_der,
            thumbprint_sha256: None,
            spki_sha256: None,
        };
        trust.rollover = Some(Rollover {
            previous: empty,
            not_before: NOW - 1,
            not_after: NOW + 1,
        });
        assert_eq!(trust.verify(BINDING, &der, NOW), Err(TrustError::EmptyPins));
        trust.rollover.as_mut().unwrap().previous = trust.current;
        trust.current = empty;
        assert_eq!(trust.verify(BINDING, &der, NOW), Err(TrustError::EmptyPins));
        trust.rollover = None;
        assert_eq!(trust.verify(BINDING, &der, NOW), Err(TrustError::EmptyPins));
    }

    #[test]
    fn malformed_or_concatenated_certificates_fail_closed() {
        let der = leaf("Mail", Curve::P256);
        let trust = policy(&der);
        for bad in [&[][..], &der[..der.len() - 1], &der.repeat(2)] {
            assert_eq!(
                trust.verify(BINDING, bad, NOW),
                Err(TrustError::InvalidCertificate)
            );
        }
    }

    // Synthetic X.509 profile fixtures. The signature bytes are placeholders
    // because these tests exercise algorithm selection, not signature proof.
    fn seq(fields: &[&[u8]]) -> Vec<u8> {
        AnyRef::new(Tag::Sequence, &fields.concat())
            .unwrap()
            .to_der()
            .unwrap()
    }

    fn id(oid: &str) -> Vec<u8> {
        ObjectIdentifier::new(oid).unwrap().to_der().unwrap()
    }

    fn bits(data: &[u8]) -> Vec<u8> {
        BitStringRef::from_bytes(data).unwrap().to_der().unwrap()
    }

    fn fixture(serial: u8, spki: &[u8], signature: &[u8]) -> Vec<u8> {
        let name = b"\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04Mail";
        let dates = seq(&[b"\x17\x0d230101000000Z", b"\x17\x0d240101000000Z"]);
        let tbs = seq(&[
            &serial.to_der().unwrap(),
            signature,
            name,
            &dates,
            name,
            spki,
        ]);
        seq(&[&tbs, signature, &bits(&[1])])
    }

    fn profile(spki: &[u8], signature: &[u8]) -> Result<MatchedPin, TrustError> {
        let der = fixture(1, spki, signature);
        policy(&der).verify(BINDING, &der, NOW)
    }

    fn rsa_spki(modulus: &[u8]) -> Vec<u8> {
        let algorithm = seq(&[&id("1.2.840.113549.1.1.1"), b"\x05\x00"]);
        let n = UintRef::new(modulus).unwrap().to_der().unwrap();
        let key = seq(&[&n, &65537u32.to_der().unwrap()]);
        seq(&[&algorithm, &bits(&key)])
    }

    #[test]
    fn pin_extraction_requires_whole_octets_for_public_keys() {
        let signature = seq(&[&id("1.2.840.113549.1.1.11"), b"\x05\x00"]);
        for algorithm in ["1.3.101.112", "1.3.101.110"] {
            let alg = seq(&[&id(algorithm)]);
            let key = [0x42; 32];
            let valid = fixture(1, &seq(&[&alg, &bits(&key)]), &signature);
            assert!(CertificatePins::from_der(&valid).is_ok());
            let partial = BitStringRef::new(1, &key).unwrap().to_der().unwrap();
            let der = fixture(1, &seq(&[&alg, &partial]), &signature);
            assert_eq!(
                CertificatePins::from_der(&der),
                Err(TrustError::InvalidCertificate)
            );
        }
    }

    #[test]
    fn pin_extraction_rejects_trailing_fields_in_public_keys() {
        let signature = seq(&[&id("1.2.840.113549.1.1.11"), b"\x05\x00"]);
        let rsa = id("1.2.840.113549.1.1.1");
        let algorithm = seq(&[&rsa, b"\x05\x00"]);
        let n = UintRef::new(&[0xff; 256]).unwrap().to_der().unwrap();
        let e = 65537u32.to_der().unwrap();
        let key = seq(&[&n, &e]);
        let cert = |spki: &[u8]| fixture(1, spki, &signature);
        let valid = cert(&seq(&[&algorithm, &bits(&key)]));
        assert!(CertificatePins::from_der(&valid).is_ok());
        assert!(crate::first_certificate_encrypt_capable(
            crate::encode_pem(&valid).as_bytes()
        ));
        for spki in [
            seq(&[&seq(&[&rsa, b"\x05\x00\x05\x00"]), &bits(&key)]),
            seq(&[&algorithm, &bits(&key), &e]),
            seq(&[&algorithm, &bits(&seq(&[&n, &e, &e]))]),
            seq(&[&algorithm, &bits(&[key, e].concat())]),
        ] {
            let der = cert(&spki);
            assert_eq!(
                CertificatePins::from_der(&der),
                Err(TrustError::InvalidCertificate)
            );
            assert!(!crate::first_certificate_encrypt_capable(
                crate::encode_pem(&der).as_bytes()
            ));
        }
    }

    #[test]
    fn dsa_parameters_and_public_value_must_be_consumed_exactly() {
        let signature = seq(&[&id("1.2.840.113549.1.1.11"), b"\x05\x00"]);
        let dsa = id("1.2.840.10040.4.1");
        let params = b"\x02\x01\x17\x02\x01\x0b\x02\x01\x02";
        let y = b"\x02\x01\x04";
        let accepts = |params: &[u8], key: &[u8]| {
            let spki = seq(&[&seq(&[&dsa, &seq(&[params])]), &bits(key)]);
            crate::certificate::accepts_der(&fixture(1, &spki, &signature))
        };
        assert!(accepts(params, y));
        assert!(!accepts(&[params.as_slice(), y].concat(), y));
        assert!(!accepts(params, &y.repeat(2)));
    }

    #[test]
    fn reissuance_requires_an_explicit_spki_only_pin_in_one_slot() {
        let signature = seq(&[&id("1.2.840.113549.1.1.11"), b"\x05\x00"]);
        let old_key = rsa_spki(&[0xff; 256]);
        let original = fixture(1, &old_key, &signature);
        let renewed = fixture(2, &old_key, &signature);
        let current = fixture(3, &rsa_spki(&[0xfd; 256]), &signature);
        let mut trust = policy(&current);
        let mut grace = Rollover {
            previous: policy(&original).current,
            not_before: NOW - 1,
            not_after: NOW + 1,
        };
        trust.rollover = Some(grace);
        assert_eq!(
            trust.verify(BINDING, &renewed, NOW),
            Err(TrustError::PinMismatch)
        );
        grace.previous.thumbprint_sha256 = None;
        trust.rollover = Some(grace);
        assert_eq!(
            trust.verify(BINDING, &renewed, NOW),
            Ok(MatchedPin::Previous)
        );
        assert_eq!(
            trust.verify(BINDING, &renewed, NOW + 2),
            Err(TrustError::OutsideGraceWindow)
        );
        let other_tenant = Binding {
            tenant_id: "tenant-b",
            ..BINDING
        };
        assert_eq!(
            trust.verify(other_tenant, &renewed, NOW),
            Err(TrustError::BindingMismatch)
        );
    }

    #[test]
    fn rsa_floor_counts_significant_bits_and_ec_rejects_p224() {
        let signature = seq(&[&id("1.2.840.113549.1.1.11"), b"\x05\x00"]);
        let mut n = [0xff; 256];
        assert_eq!(profile(&rsa_spki(&n), &signature), Ok(MatchedPin::Current));
        n[0] = 0x7f;
        for weak in [&n[..], &n[..128]] {
            assert_eq!(
                profile(&rsa_spki(weak), &signature),
                Err(TrustError::WeakOrUnsupportedKey)
            );
        }
        let key = p224::SecretKey::from_slice(&[1; 28]).unwrap().public_key();
        let algorithm = seq(&[&id("1.2.840.10045.2.1"), &id("1.3.132.0.33")]);
        let spki = seq(&[&algorithm, &bits(key.to_sec1_point(false).as_bytes())]);
        assert_eq!(
            profile(&spki, &signature),
            Err(TrustError::WeakOrUnsupportedKey)
        );
    }

    #[test]
    fn matching_pins_still_require_valid_signature_parameters() {
        let spki = rsa_spki(&[0xff; 256]);
        for suffix in [2, 3, 4] {
            let ec = id(&format!("1.2.840.10045.4.3.{suffix}"));
            assert_eq!(profile(&spki, &seq(&[&ec])), Ok(MatchedPin::Current));
            assert_eq!(
                profile(&spki, &seq(&[&ec, b"\x05\x00"])),
                Err(TrustError::WeakOrUnsupportedSignature)
            );
        }
        let rsa = id("1.2.840.113549.1.1.12");
        assert_eq!(
            profile(&spki, &seq(&[&rsa, b"\x02\x01\x01"])),
            Err(TrustError::WeakOrUnsupportedSignature)
        );
    }

    #[test]
    fn matching_pins_cannot_admit_weak_or_unknown_signatures() {
        let spki = rsa_spki(&[0xff; 256]);
        for oid in [
            "1.2.840.113549.1.1.4", // MD5 with RSA
            "1.2.840.113549.1.1.5", // SHA-1 with RSA
            "1.2.840.10045.4.1",    // ECDSA with SHA-1
            "1.2.3.4",
        ] {
            assert_eq!(
                profile(&spki, &seq(&[&id(oid)])),
                Err(TrustError::WeakOrUnsupportedSignature)
            );
        }
        let pss = id("1.2.840.113549.1.1.10");
        let sha256 = seq(&[&id("2.16.840.1.101.3.4.2.1"), b"\x05\x00"]);
        let hash = [b"\xa0\x0f".as_slice(), &sha256].concat();
        let mgf = seq(&[&id("1.2.840.113549.1.1.8"), &sha256]);
        let mask = [b"\xa1\x1c".as_slice(), &mgf].concat();
        let sha384 = seq(&[&id("2.16.840.1.101.3.4.2.2"), b"\x05\x00"]);
        let other_hash = [b"\xa0\x0f".as_slice(), &sha384].concat();
        let zero_salt = b"\xa2\x03\x02\x01\x00";
        for params in [
            seq(&[]),
            seq(&[&hash]),
            seq(&[&mask]),
            seq(&[&other_hash, &mask]),
            seq(&[&hash, &mask, zero_salt]),
        ] {
            assert_eq!(
                profile(&spki, &seq(&[&pss, &params])),
                Err(TrustError::WeakOrUnsupportedSignature)
            );
        }
        assert_eq!(
            profile(&spki, &seq(&[&pss, &seq(&[&hash, &mask])])),
            Ok(MatchedPin::Current)
        );
    }
}
