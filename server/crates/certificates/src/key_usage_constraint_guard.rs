//! Strict, single-purpose TLS certificate constraints. Apply to the same leaf-first
//! DER path used for PKIX verification. Callers still verify signatures, trust,
//! revocation, name constraints and the expected peer identity.
#![forbid(unsafe_code)]

use der::{
    asn1::{AnyRef, BitStringRef, ObjectIdentifier, UintRef},
    Decode, Reader, Tag, TagNumber, Tagged,
};
use std::collections::HashSet;
use x509_parser::{
    asn1_rs::oid,
    certificate::X509Certificate,
    extensions::ParsedExtension,
    oid_registry as ids,
    signature_algorithm::RsaSsaPssParams,
    x509::{AlgorithmIdentifier, SubjectPublicKeyInfo, X509Version},
};

const MAX_CERTIFICATES: usize = 16;
const MAX_DER_BYTES: usize = 64 * 1024;
const MAX_SANS: usize = 256;
const MAX_DNS_BYTES: usize = 253;
const LEAF_LIFETIME: i64 = 398 * 86_400;
const CA_LIFETIME: i64 = 3650 * 86_400;

/// Select from the trusted TLS role, independently of the peer's extensions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Purpose {
    ServerAuth,
    ClientAuth,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConstraintError {
    InvalidClock,
    InvalidChain,
    InvalidCertificate,
    InvalidValidity,
    NotYetValid,
    Expired,
    WeakOrUnsupportedKey,
    WeakOrUnsupportedSignature,
    BasicConstraints,
    PathLength,
    KeyUsage,
    ExtendedKeyUsage,
    SubjectAlternativeName,
    UnsupportedCriticalExtension,
}

impl std::fmt::Display for ConstraintError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "certificate constraints failed ({self:?})")
    }
}

impl std::error::Error for ConstraintError {}

/// Check one leaf and up to 15 issuing CAs, each at most 64 KiB. The window is
/// inclusive in Unix seconds, with fixed duration ceilings of 398 days for the
/// leaf and 3,650 days for each CA. Adjacent issuer/subject DER must match.
/// A leaf needs exactly the requested EKU and 1–256 distinct canonical DNS SANs.
pub fn validate_chain(chain: &[&[u8]], purpose: Purpose, now: i64) -> Result<(), ConstraintError> {
    use ConstraintError::*;
    if now < 0 {
        return Err(InvalidClock);
    }
    if !(1..=MAX_CERTIFICATES).contains(&chain.len())
        || chain
            .iter()
            .any(|der| !(1..=MAX_DER_BYTES).contains(&der.len()))
    {
        return Err(InvalidChain);
    }

    let mut issuer = None;
    let mut subordinate_cas = 0u32;
    for (index, &der) in chain.iter().enumerate() {
        let cert = crate::certificate::parse(der).map_err(|_| InvalidCertificate)?;
        if cert.version() != X509Version::V3
            || cert.issuer().iter_attributes().next().is_none()
            || cert.signature_value.unused_bits != 0
            || cert.signature_value.data.is_empty()
            || cert.public_key().subject_public_key.unused_bits != 0
        {
            return Err(InvalidCertificate);
        }
        let ca = index != 0;
        if issuer.is_some_and(|name| name != cert.subject().as_raw())
            || chain.iter().take(index).any(|previous| *previous == der)
        {
            return Err(InvalidChain);
        }
        let validity = cert.validity();
        let start = validity.not_before.timestamp();
        let end = validity.not_after.timestamp();
        let ceiling = if ca { CA_LIFETIME } else { LEAF_LIFETIME };
        if start < 0
            || validity.not_before.to_datetime().nanosecond() != 0
            || validity.not_after.to_datetime().nanosecond() != 0
            || !end
                .checked_sub(start)
                .is_some_and(|d| (1..=ceiling).contains(&d))
        {
            return Err(InvalidValidity);
        }
        if now < start {
            return Err(NotYetValid);
        }
        if now > end {
            return Err(Expired);
        }
        if !strong_signature(&cert.signature_algorithm) {
            return Err(WeakOrUnsupportedSignature);
        }
        if !strong_key(cert.public_key()) {
            return Err(WeakOrUnsupportedKey);
        }
        check_extensions(&cert, purpose, ca, subordinate_cas)?;

        // RFC 5280 §4.2.1.9 excludes the leaf and self-issued intermediates.
        if ca && cert.subject().as_raw() != cert.issuer().as_raw() {
            subordinate_cas = subordinate_cas.checked_add(1).ok_or(PathLength)?;
        }
        issuer = Some(cert.tbs_certificate.issuer.as_raw());
    }
    Ok(())
}

fn check_extensions(
    cert: &X509Certificate<'_>,
    purpose: Purpose,
    ca: bool,
    subordinate_cas: u32,
) -> Result<(), ConstraintError> {
    use ConstraintError::*;
    let mut basic = false;
    let mut usage = false;
    let mut eku = false;
    let mut san = false;
    // The shared parser rejects duplicate extension OIDs. Check complete DER
    // values too, since decoded flags can hide duplicates or trailing data.
    for ext in cert.extensions() {
        match ext.parsed_extension() {
            ParsedExtension::BasicConstraints(_) => {
                let (flag, limit) = AnyRef::from_der(ext.value)
                    .and_then(|seq| {
                        seq.sequence(|r| {
                            Ok((Option::<bool>::decode(r)?, Option::<u32>::decode(r)?))
                        })
                    })
                    .map_err(|_| BasicConstraints)?;
                // DER omits the DEFAULT FALSE cA field.
                if flag != ca.then_some(true) || (ca && !ext.critical) {
                    return Err(BasicConstraints);
                }
                if limit.is_some_and(|limit| !ca || subordinate_cas > limit) {
                    return Err(PathLength);
                }
                basic = true;
            }
            ParsedExtension::KeyUsage(_) => {
                let bits = BitStringRef::from_der(ext.value).map_err(|_| KeyUsage)?;
                let rsa = cert.public_key().algorithm.algorithm == ids::OID_PKCS1_RSAENCRYPTION;
                // Canonical named bits, including exact unused-bit counts.
                usage = ext.critical
                    && match (ca, bits.raw_bytes(), bits.unused_bits()) {
                        (true, [0x04], 2) | (true, [0x06], 1) => true, // keyCertSign [+ cRLSign]
                        (false, [0x80], 7) => true,                    // digitalSignature
                        (false, [0xa0], 5) => rsa && purpose == Purpose::ServerAuth, // + keyEncipherment
                        _ => false,
                    };
            }
            ParsedExtension::ExtendedKeyUsage(_) => {
                let expected = match purpose {
                    Purpose::ServerAuth => oid!(raw 1.3.6.1.5.5.7.3.1),
                    Purpose::ClientAuth => oid!(raw 1.3.6.1.5.5.7.3.2),
                };
                let actual: ObjectIdentifier = AnyRef::from_der(ext.value)
                    .and_then(|seq| seq.sequence(ObjectIdentifier::decode))
                    .map_err(|_| ExtendedKeyUsage)?;
                if actual.as_bytes() != expected {
                    return Err(ExtendedKeyUsage);
                }
                eku = true;
            }
            ParsedExtension::SubjectAlternativeName(names) => {
                if (!ext.critical && cert.subject().iter_attributes().next().is_none())
                    || !valid_sans(ext.value, names.general_names.len())
                {
                    return Err(SubjectAlternativeName);
                }
                san = true;
            }
            ParsedExtension::ParseError { .. } | ParsedExtension::Unparsed => {
                return Err(InvalidCertificate);
            }
            _ if ext.critical => return Err(UnsupportedCriticalExtension),
            _ => {}
        }
    }
    if !basic {
        return Err(BasicConstraints);
    }
    if !usage {
        return Err(KeyUsage);
    }
    if !ca && !eku {
        return Err(ExtendedKeyUsage);
    }
    if !ca && !san {
        return Err(SubjectAlternativeName);
    }
    Ok(())
}

fn valid_sans(value: &[u8], count: usize) -> bool {
    let mut seen = HashSet::new();
    if !(1..=MAX_SANS).contains(&count) || seen.try_reserve(count).is_err() {
        return false;
    }
    let dns = Tag::ContextSpecific {
        constructed: false,
        number: TagNumber(2),
    };
    AnyRef::from_der(value)
        .and_then(|seq| {
            seq.sequence(|r| {
                while !r.is_finished() {
                    let name = AnyRef::decode(r)?;
                    if seen.len() >= count
                        || name.tag() != dns
                        || !std::str::from_utf8(name.value()).is_ok_and(canonical_dns)
                        || !seen.insert(name.value())
                    {
                        return Ok(false);
                    }
                }
                Ok(seen.len() == count)
            })
        })
        .unwrap_or(false)
}

fn canonical_dns(name: &str) -> bool {
    // Lowercase ASCII LDH excludes controls, invisible characters and URL syntax
    // before IDNA can normalize anything. Wildcards and IP literals are excluded.
    if name.len() > MAX_DNS_BYTES
        || !name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
    {
        return false;
    }
    let Some((_, last)) = name.rsplit_once('.') else {
        return false;
    };
    if last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return false;
    }
    // authz's HTTPS validator uses the same special-host parser as url::Host::parse.
    const SCHEME: &str = "https://";
    let mut url = String::new();
    if url.try_reserve_exact(SCHEME.len() + MAX_DNS_BYTES).is_err() {
        return false;
    }
    url.push_str(SCHEME);
    url.push_str(name);
    setjoin_authz::ssrf::valid_url(&url)
}

fn strong_key(spki: &SubjectPublicKeyInfo<'_>) -> bool {
    // The shared profile validates the actual EC point on the named curve.
    if spki.algorithm.algorithm == ids::OID_KEY_TYPE_EC_PUBLIC_KEY {
        return spki
            .algorithm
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
            });
    }
    if spki.algorithm.algorithm != ids::OID_PKCS1_RSAENCRYPTION {
        return false;
    }
    let Ok((modulus, exponent)) = AnyRef::from_der(&spki.subject_public_key.data)
        .and_then(|seq| seq.sequence(|r| Ok((UintRef::decode(r)?, u64::decode(r)?))))
    else {
        return false;
    };
    // Count significant bits after removal of the positive INTEGER sign octet.
    let n = modulus.as_bytes();
    (n.len() > 256 || (n.len() == 256 && n.first().is_some_and(|b| b & 0x80 != 0)))
        && n.last().is_some_and(|b| b & 1 != 0)
        && exponent >= 3
        && exponent & 1 != 0
}

fn strong_signature(algorithm: &AlgorithmIdentifier<'_>) -> bool {
    if algorithm.algorithm == ids::OID_PKCS1_RSASSAPSS {
        // Omitted PSS hash or MGF parameters default to SHA-1.
        let Some(pss) = algorithm
            .parameters
            .as_ref()
            .and_then(|p| RsaSsaPssParams::try_from(p).ok())
        else {
            return false;
        };
        return pss.trailer_field() == 1
            && pss.salt_length() > 0
            && [
                ids::OID_NIST_HASH_SHA256,
                ids::OID_NIST_HASH_SHA384,
                ids::OID_NIST_HASH_SHA512,
            ]
            .contains(pss.hash_algorithm_oid())
            && pss.mask_gen_algorithm().is_ok_and(|mgf| {
                mgf.mgf == oid! {1.2.840.113549.1.1.8} && mgf.hash == *pss.hash_algorithm_oid()
            });
    }
    sha2_rsa_pkcs1_or_ecdsa(algorithm)
}

// RFC 4055 §5 permits absent or NULL parameters on receipt for RSA.
// RFC 5758 §3.2 requires absent parameters for ECDSA.
pub(crate) fn sha2_rsa_pkcs1_or_ecdsa(algorithm: &AlgorithmIdentifier<'_>) -> bool {
    if [
        ids::OID_PKCS1_SHA256WITHRSA,
        ids::OID_PKCS1_SHA384WITHRSA,
        ids::OID_PKCS1_SHA512WITHRSA,
    ]
    .contains(&algorithm.algorithm)
    {
        return algorithm
            .parameters
            .as_ref()
            .is_none_or(|p| p.as_null().is_ok());
    }
    algorithm.parameters.is_none()
        && [
            ids::OID_SIG_ECDSA_WITH_SHA256,
            ids::OID_SIG_ECDSA_WITH_SHA384,
            ids::OID_SIG_ECDSA_WITH_SHA512,
        ]
        .contains(&algorithm.algorithm)
}

#[cfg(test)]
mod tests {
    use super::{ConstraintError::*, Purpose::*, *};
    use der::{asn1::UtcTime, Encode};
    use p256::elliptic_curve::sec1::ToSec1Point;
    use std::time::Duration;

    const NOW: i64 = 1_700_000_000;
    const SERVER: &str = "1.3.6.1.5.5.7.3.1";
    const CLIENT: &str = "1.3.6.1.5.5.7.3.2";

    fn tagged(tag: Tag, value: &[u8]) -> Vec<u8> {
        AnyRef::new(tag, value).unwrap().to_der().unwrap()
    }

    fn context(n: u32, constructed: bool, value: &[u8]) -> Vec<u8> {
        tagged(
            Tag::ContextSpecific {
                constructed,
                number: TagNumber(n),
            },
            value,
        )
    }

    fn seq(fields: &[&[u8]]) -> Vec<u8> {
        tagged(Tag::Sequence, &fields.concat())
    }

    fn id(oid: &str) -> Vec<u8> {
        ObjectIdentifier::new(oid).unwrap().to_der().unwrap()
    }

    fn bits(data: &[u8]) -> Vec<u8> {
        BitStringRef::from_bytes(data).unwrap().to_der().unwrap()
    }

    fn rsa(n: &[u8]) -> Vec<u8> {
        let n = UintRef::new(n).unwrap().to_der().unwrap();
        let key = seq(&[&n, &65537u32.to_der().unwrap()]);
        seq(&[
            &seq(&[&id("1.2.840.113549.1.1.1"), b"\x05\x00"]),
            &bits(&key),
        ])
    }

    fn ext(oid: &str, critical: bool, data: &[u8]) -> Vec<u8> {
        let flag = if critical {
            true.to_der().unwrap()
        } else {
            vec![]
        };
        seq(&[&id(oid), &flag, &tagged(Tag::OctetString, data)])
    }

    fn usage(value: u8, critical: bool) -> Vec<u8> {
        let ku = BitStringRef::new(value.trailing_zeros() as u8, &[value])
            .unwrap()
            .to_der()
            .unwrap();
        ext("2.5.29.15", critical, &ku)
    }

    fn eku(oids: &[&str]) -> Vec<u8> {
        let data: Vec<_> = oids.iter().flat_map(|s| id(s)).collect();
        ext("2.5.29.37", false, &tagged(Tag::Sequence, &data))
    }

    fn sans(names: &[&str]) -> Vec<u8> {
        let data: Vec<_> = names
            .iter()
            .flat_map(|s| context(2, false, s.as_bytes()))
            .collect();
        ext("2.5.29.17", false, &tagged(Tag::Sequence, &data))
    }

    fn name(cn: &str) -> Vec<u8> {
        let attribute = seq(&[&id("2.5.4.3"), &tagged(Tag::Utf8String, cn.as_bytes())]);
        seq(&[&tagged(Tag::Set, &attribute)])
    }

    fn time(seconds: i64) -> Vec<u8> {
        UtcTime::from_unix_duration(Duration::from_secs(seconds as u64))
            .unwrap()
            .to_der()
            .unwrap()
    }

    // Synthetic DER with placeholder signature bytes for constraint checks.
    struct Fixture {
        subject: &'static str,
        issuer: &'static str,
        start: i64,
        end: i64,
        spki: Vec<u8>,
        signature: Vec<u8>,
        basic: Vec<u8>,
        usage: Vec<u8>,
        eku: Vec<u8>,
        san: Vec<u8>,
    }

    fn leaf() -> Fixture {
        Fixture {
            subject: "Leaf",
            issuer: "Issuer",
            start: NOW,
            end: NOW + LEAF_LIFETIME,
            spki: rsa(&[0xff; 256]),
            signature: seq(&[&id("1.2.840.113549.1.1.11"), b"\x05\x00"]),
            basic: ext("2.5.29.19", true, &seq(&[])),
            usage: usage(0x80, true),
            eku: eku(&[SERVER]),
            san: sans(&["mail.example", "xn--bcher-kva.example"]),
        }
    }

    fn ca(subject: &'static str, issuer: &'static str, limit: u32) -> Fixture {
        let bc = seq(&[&true.to_der().unwrap(), &limit.to_der().unwrap()]);
        Fixture {
            subject,
            issuer,
            end: NOW + CA_LIFETIME,
            basic: ext("2.5.29.19", true, &bc),
            usage: usage(0x06, true),
            eku: vec![],
            san: vec![],
            ..leaf()
        }
    }

    impl Fixture {
        fn der(&self) -> Vec<u8> {
            let extensions = seq(&[&self.basic, &self.usage, &self.eku, &self.san]);
            let tbs = seq(&[
                &context(0, true, &2u8.to_der().unwrap()),
                &123456789u32.to_der().unwrap(),
                &self.signature,
                &name(self.issuer),
                &seq(&[&time(self.start), &time(self.end)]),
                &name(self.subject),
                &self.spki,
                &context(3, true, &extensions),
            ]);
            seq(&[&tbs, &self.signature, &bits(&[1])])
        }
    }

    fn check(f: &Fixture) -> Result<(), ConstraintError> {
        validate_chain(&[&f.der()], ServerAuth, NOW)
    }

    #[test]
    fn exact_tls_purpose_is_required() {
        let mut f = leaf();
        assert_eq!(check(&f), Ok(()));
        assert_eq!(
            validate_chain(&[&f.der()], ClientAuth, NOW),
            Err(ExtendedKeyUsage)
        );
        f.eku = eku(&[CLIENT]);
        assert_eq!(validate_chain(&[&f.der()], ClientAuth, NOW), Ok(()));
        for value in [
            vec![],
            eku(&[CLIENT]),
            eku(&[SERVER, CLIENT]),
            eku(&[SERVER, SERVER]),
            eku(&["2.5.29.37.0"]),
            eku(&[SERVER, "1.2.3.4"]),
        ] {
            f.eku = value;
            assert_eq!(check(&f), Err(ExtendedKeyUsage));
        }
    }

    #[test]
    fn basic_constraints_and_critical_usage_bind_each_role() {
        let mut f = leaf();
        for ku in [
            vec![],
            usage(0x80, false),
            usage(0x84, true),
            usage(0x82, true),
            usage(0x20, true),
        ] {
            f.usage = ku;
            assert_eq!(check(&f), Err(KeyUsage));
        }
        f.usage = usage(0xa0, true);
        assert_eq!(check(&f), Ok(()));
        f.basic.clear();
        assert_eq!(check(&f), Err(BasicConstraints));
        f.basic = ext("2.5.29.19", true, &seq(&[&0u8.to_der().unwrap()]));
        assert_eq!(check(&f), Err(PathLength));
        let mut issuer = ca("Issuer", "Issuer", 0);
        f.basic = issuer.basic.clone();
        assert_eq!(check(&f), Err(BasicConstraints));
        let der = leaf().der();
        issuer.usage = usage(0x80, true);
        assert_eq!(
            validate_chain(&[&der, &issuer.der()], ServerAuth, NOW),
            Err(KeyUsage)
        );
        issuer.usage = usage(0x04, true);
        issuer.basic = ext("2.5.29.19", false, &seq(&[&true.to_der().unwrap()]));
        assert_eq!(
            validate_chain(&[&der, &issuer.der()], ServerAuth, NOW),
            Err(BasicConstraints)
        );
    }

    #[test]
    fn path_length_counts_only_non_self_issued_intermediates() {
        let der = leaf().der();
        let issuer = ca("Issuer", "Root", 0).der();
        let root = ca("Root", "Root", 0).der();
        assert_eq!(validate_chain(&[&der, &issuer], ServerAuth, NOW), Ok(()));
        assert_eq!(
            validate_chain(&[&der, &issuer, &root], ServerAuth, NOW),
            Err(PathLength)
        );
        let root_one = ca("Root", "Root", 1).der();
        let rollover = ca("Issuer", "Issuer", 0).der();
        assert_eq!(
            validate_chain(&[&der, &rollover, &issuer, &root_one], ServerAuth, NOW),
            Ok(())
        );
        assert_eq!(
            validate_chain(&[&der, &root], ServerAuth, NOW),
            Err(InvalidChain)
        );
        assert_eq!(
            validate_chain(&[&der, &rollover, &rollover], ServerAuth, NOW),
            Err(InvalidChain)
        );
    }

    #[test]
    fn validity_boundaries_are_inclusive_and_never_clamped() {
        let mut f = leaf();
        let der = f.der();
        assert_eq!(validate_chain(&[&der], ServerAuth, f.end), Ok(()));
        assert_eq!(validate_chain(&[&der], ServerAuth, f.end + 1), Err(Expired));
        assert_eq!(
            validate_chain(&[&der], ServerAuth, NOW - 1),
            Err(NotYetValid)
        );
        for end in [NOW, NOW - 1, NOW + 398 * 86_400 + 1] {
            f.end = end;
            assert_eq!(check(&f), Err(InvalidValidity));
        }
        let mut issuer = ca("Issuer", "Issuer", 0);
        issuer.end += 1;
        assert_eq!(
            validate_chain(&[&der, &issuer.der()], ServerAuth, NOW),
            Err(InvalidValidity)
        );
    }

    #[test]
    fn significant_rsa_bits_and_named_curves_are_checked() {
        let mut f = leaf();
        f.spki = rsa(&[0x7f; 256]);
        assert_eq!(check(&f), Err(WeakOrUnsupportedKey));
        f.spki = rsa(&[0xff; 128]);
        assert_eq!(check(&f), Err(WeakOrUnsupportedKey));
        let weak = p224::SecretKey::from_slice(&[1; 28]).unwrap().public_key();
        let ec = |curve: &str, point: &[u8]| {
            seq(&[&seq(&[&id("1.2.840.10045.2.1"), &id(curve)]), &bits(point)])
        };
        f.spki = ec("1.3.132.0.33", weak.to_sec1_point(false).as_bytes());
        assert_eq!(check(&f), Err(WeakOrUnsupportedKey));
        let key = p256::SecretKey::from_slice(&[1; 32]).unwrap().public_key();
        f.spki = ec("1.2.840.10045.3.1.7", key.to_sec1_point(false).as_bytes());
        f.signature = seq(&[&id("1.2.840.10045.4.3.2")]);
        assert_eq!(check(&f), Ok(()));
        f.usage = usage(0xa0, true);
        assert_eq!(check(&f), Err(KeyUsage));
    }

    #[test]
    fn weak_and_unknown_signatures_including_pss_defaults_are_blocked() {
        let mut f = leaf();
        for alg in [
            "1.2.840.113549.1.1.4",
            "1.2.840.113549.1.1.5",
            "1.2.840.10045.4.1",
            "1.2.3.4",
        ] {
            f.signature = seq(&[&id(alg)]);
            assert_eq!(check(&f), Err(WeakOrUnsupportedSignature));
        }
        f.signature = seq(&[&id("1.2.840.113549.1.1.10"), &seq(&[])]);
        assert_eq!(check(&f), Err(WeakOrUnsupportedSignature));
    }

    #[test]
    fn dns_only_no_aliases_or_invisible_characters() {
        for name in [
            "",
            "local",
            "a..example",
            "a.example.",
            "-a.example",
            "a-.example",
            "A.example",
            "*.example",
            "a_b.example",
            "xn--a.example",
            "%61.example",
            "a.example:443",
            "8.8.8.8",
            "0x8.0x8",
            "a.123",
            "a.0x",
            "a.example/path",
            "a@b.example",
        ] {
            assert!(!canonical_dns(name));
        }
        for ch in [
            '\0',
            '\t',
            '\n',
            '\u{7f}',
            '\u{85}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            assert!(!canonical_dns(&format!("a{ch}.example")));
        }
        assert!(!canonical_dns(&format!("{}.example", "a".repeat(64))));
        let mut f = leaf();
        for san in [
            vec![],
            sans(&[]),
            sans(&["a.example", "a.example"]),
            sans(&["a.example", "b.\nexample"]),
            ext("2.5.29.17", false, &seq(&[&context(7, false, &[8; 4])])),
        ] {
            f.san = san;
            assert_eq!(check(&f), Err(SubjectAlternativeName));
        }
    }

    #[test]
    fn no_trailing_extension_data_or_unknown_critical_extensions() {
        let mut f = leaf();
        f.eku = ext(
            "2.5.29.37",
            false,
            &[seq(&[&id(SERVER)]), id(CLIENT)].concat(),
        );
        assert_eq!(check(&f), Err(ExtendedKeyUsage));
        f.eku = eku(&[SERVER]);
        f.usage = ext("2.5.29.15", true, b"\x03\x02\x07\x80\x05\x00");
        assert_eq!(check(&f), Err(KeyUsage));
        f.usage = usage(0x80, true);
        f.usage.extend(ext("1.2.3.4", true, b"\x05\x00"));
        assert_eq!(check(&f), Err(UnsupportedCriticalExtension));
        f.usage = usage(0x80, true).repeat(2);
        assert_eq!(check(&f), Err(InvalidCertificate));
    }

    #[test]
    fn san_limits_are_enforced_without_truncation() {
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert!(canonical_dns(&longest));
        assert!(!canonical_dns(&format!("{longest}b")));
        let names: Vec<_> = (0..=MAX_SANS).map(|n| format!("n{n}.example")).collect();
        let mut entries: Vec<_> = names.iter().map(String::as_str).collect();
        let mut f = leaf();
        f.san = sans(&entries);
        assert_eq!(check(&f), Err(SubjectAlternativeName));
        entries.pop();
        f.san = sans(&entries);
        assert_eq!(check(&f), Ok(()));
    }

    #[test]
    fn bounded_input_and_redacted_errors() {
        assert_eq!(validate_chain(&[], ServerAuth, -1), Err(InvalidClock));
        assert_eq!(validate_chain(&[], ServerAuth, NOW), Err(InvalidChain));
        assert_eq!(
            validate_chain(&[b"x".as_slice(); MAX_CERTIFICATES + 1], ServerAuth, NOW),
            Err(InvalidChain)
        );
        assert_eq!(
            validate_chain(&[&vec![0; MAX_DER_BYTES + 1]], ServerAuth, NOW),
            Err(InvalidChain)
        );
        let mut f = leaf();
        assert_eq!(
            validate_chain(&[&f.der().repeat(2)], ServerAuth, NOW),
            Err(InvalidCertificate)
        );
        f.san = sans(&["Private.example"]);
        let err = check(&f).unwrap_err();
        assert_eq!(format!("{err:?}"), "SubjectAlternativeName");
        assert_eq!(
            err.to_string(),
            "certificate constraints failed (SubjectAlternativeName)"
        );
    }
}
