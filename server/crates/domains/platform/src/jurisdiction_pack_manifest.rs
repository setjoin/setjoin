//! Offline JurisdictionPack admission for ARCH-049 §4 (#1961–1963).
//!
//! The detached signature covers one whole bundle by digest. Decode each field
//! exactly once, rejecting duplicate and unknown fields at the transport boundary.
//! The host supplies trust and the installed version for the selected jurisdiction.
//! Keep the checked bytes immutable through installation.

use serde::{Deserialize, Serialize};
use setjoin_config_secret::artifact_signing::{
    deserialize_signing_algorithm, PublicKey, SigningAlgorithm, SigningKey,
};
use std::cmp::Ordering;
use std::str::FromStr;

const MAX_UTC_SECOND: i64 = 253_402_300_799; // 9999-12-31T23:59:59Z
const MAX_VERSION_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    Jurisdiction,
    Version,
    NotNewer,
    Validity,
    Provenance,
    Digest,
    Signature,
    EmptyBundle,
    DigestMismatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Jurisdiction {
    CN,
    US,
    EU,
}

impl FromStr for Jurisdiction {
    type Err = Rejection;

    fn from_str(code: &str) -> Result<Self, Self::Err> {
        match code {
            "CN" => Ok(Self::CN),
            "US" => Ok(Self::US),
            "EU" => Ok(Self::EU),
            _ => Err(Rejection::Jurisdiction),
        }
    }
}

impl Jurisdiction {
    pub fn code(self) -> &'static str {
        match self {
            Self::CN => "CN",
            Self::US => "US",
            Self::EU => "EU",
        }
    }
}

/// Signed declaration for all contents. The license applies to the pack,
/// and the reference identifies the public specification used to author it.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance<'a> {
    pub clean_room: bool,
    pub license: &'a str,
    pub reference: &'a str,
}

impl Provenance<'_> {
    fn validate(self, jurisdiction: Jurisdiction) -> Result<(), Rejection> {
        // Closed vocabularies exclude copyleft expressions, Odoo addon names
        // (including l10n_*), paths and disguised identifiers in either field.
        let permitted = matches!(
            self.license,
            "MIT" | "Apache-2.0" | "PolyForm-Noncommercial-1.0.0"
        );
        let cited = match jurisdiction {
            Jurisdiction::CN => matches!(self.reference, "PRC-VAT-Law" | "CAS"),
            Jurisdiction::US => matches!(self.reference, "IRS-1099" | "Wayfair-2018"),
            Jurisdiction::EU => matches!(self.reference, "2006/112/EC" | "EN-16931"),
        };
        if !self.clean_room || !permitted || !cited {
            return Err(Rejection::Provenance);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JurisdictionPack<'a> {
    #[serde(
        default,
        deserialize_with = "deserialize_signing_algorithm",
        skip_serializing_if = "Option::is_none"
    )]
    pub signing_algorithm: Option<SigningAlgorithm>,
    pub jurisdiction: Jurisdiction,
    pub version: &'a str,
    /// Exactly 64 lowercase hexadecimal digits, with no prefix.
    pub bundle_sha256: &'a str,
    #[serde(borrow)]
    pub provenance: Provenance<'a>,
    /// Unix seconds in UTC. The start is inclusive and the end exclusive.
    pub valid_from_utc: i64,
    pub expires_at_utc: i64,
}

#[derive(Clone, Copy, Debug)]
pub struct Policy<'a> {
    pub jurisdiction: Jurisdiction,
    /// Use None only for a confirmed first installation.
    pub installed_version: Option<&'a str>,
    pub now_utc: i64,
}

/// Resolve the jurisdiction's key independently of the pack. Return None for
/// unavailable, ambiguous or revoked keys, or if hashing fails.
pub trait Verifier {
    fn trusted_key(&self, jurisdiction: Jurisdiction) -> Option<PublicKey>;

    fn sha256(&self, bundle: &[u8]) -> Option<[u8; 32]>;
}

impl JurisdictionPack<'_> {
    fn check_fields(&self) -> Result<(Version<'_>, [u8; 32]), Rejection> {
        let version = parse_version(self.version)?;
        let digest = parse_digest(self.bundle_sha256)?;
        self.provenance.validate(self.jurisdiction)?;
        if self.valid_from_utc < 0
            || self.valid_from_utc >= self.expires_at_utc
            || self.expires_at_utc > MAX_UTC_SECOND
        {
            return Err(Rejection::Validity);
        }
        Ok((version, digest))
    }

    /// Untagged v1 is Ed25519. Tagged v2 includes the algorithm immediately
    /// after the domain line. The final LF is part of both messages.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, Rejection> {
        self.check_fields()?;
        Ok(self.encode())
    }

    pub fn sign(&self, key: &SigningKey) -> Result<Vec<u8>, Rejection> {
        if self.algorithm() != key.algorithm() {
            return Err(Rejection::Signature);
        }
        key.sign(&self.signing_bytes()?)
            .map_err(|_| Rejection::Signature)
    }

    fn algorithm(&self) -> SigningAlgorithm {
        self.signing_algorithm.unwrap_or(SigningAlgorithm::Ed25519)
    }

    fn encode(&self) -> Vec<u8> {
        let header = match self.signing_algorithm {
            None => "setjoin.jurisdiction-pack.v1".to_owned(),
            Some(algorithm) => {
                format!("setjoin.jurisdiction-pack.v2\nsigning_algorithm={algorithm}")
            }
        };
        format!(
            "{header}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
            self.jurisdiction.code(),
            self.version,
            self.bundle_sha256,
            self.provenance.clean_room,
            self.provenance.license,
            self.provenance.reference,
            self.valid_from_utc,
            self.expires_at_utc,
        )
        .into_bytes()
    }

    /// Check a first installation or a strictly newer upgrade. Authenticate
    /// the bounded manifest before hashing the potentially large bundle.
    pub fn validate(
        &self,
        policy: Policy<'_>,
        bundle: &[u8],
        signature: &[u8],
        verifier: &dyn Verifier,
    ) -> Result<(), Rejection> {
        if self.jurisdiction != policy.jurisdiction {
            return Err(Rejection::Jurisdiction);
        }
        let (version, expected) = self.check_fields()?;
        if !(self.valid_from_utc..self.expires_at_utc).contains(&policy.now_utc) {
            return Err(Rejection::Validity);
        }
        if let Some(installed) = policy.installed_version {
            if version <= parse_version(installed)? {
                return Err(Rejection::NotNewer);
            }
        }
        if bundle.is_empty() {
            return Err(Rejection::EmptyBundle);
        }
        let algorithm = self.algorithm();
        if signature.len() != algorithm.signature_len() || signature.iter().all(|b| *b == 0) {
            return Err(Rejection::Signature);
        }
        let key = verifier
            .trusted_key(self.jurisdiction)
            .filter(|key| key.algorithm() == algorithm)
            .ok_or(Rejection::Signature)?;
        key.verify(&self.encode(), signature)
            .map_err(|_| Rejection::Signature)?;
        if verifier.sha256(bundle) != Some(expected) {
            return Err(Rejection::DigestMismatch);
        }
        Ok(())
    }
}

fn parse_digest(hex: &str) -> Result<[u8; 32], Rejection> {
    fn nibble(byte: u8) -> Result<u8, Rejection> {
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            _ => Err(Rejection::Digest),
        }
    }

    let mut digest = [0; 32];
    if hex.len() != digest.len() * 2 {
        return Err(Rejection::Digest);
    }
    for (byte, &[high, low]) in digest.iter_mut().zip(hex.as_bytes().as_chunks::<2>().0) {
        *byte = (nibble(high)? << 4) | nibble(low)?;
    }
    if digest == [0; 32] {
        return Err(Rejection::Digest);
    }
    Ok(digest)
}

// Ordered as specified by SemVer 2.0. Numeric identifiers precede text,
// shorter matching prefixes sort first, and releases follow prereleases.
#[derive(Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Identifier<'a> {
    Number(u64),
    Text(&'a str),
}

#[derive(Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Stage<'a> {
    Prerelease(Vec<Identifier<'a>>),
    Release,
}

#[derive(Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Version<'a> {
    core: [u64; 3],
    stage: Stage<'a>,
}

fn number(text: &str) -> Result<u64, Rejection> {
    if (text.len() > 1 && text.starts_with('0')) || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Rejection::Version);
    }
    text.parse().map_err(|_| Rejection::Version)
}

fn valid_identifier(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn prerelease_id(text: &str) -> Result<Identifier<'_>, Rejection> {
    if !valid_identifier(text) {
        return Err(Rejection::Version);
    }
    if text.bytes().all(|b| b.is_ascii_digit()) {
        number(text).map(Identifier::Number)
    } else {
        Ok(Identifier::Text(text))
    }
}

fn parse_version(text: &str) -> Result<Version<'_>, Rejection> {
    if text.is_empty() || text.len() > MAX_VERSION_BYTES {
        return Err(Rejection::Version);
    }
    let version = match text.split_once('+') {
        Some((version, build)) if build.split('.').all(valid_identifier) => version,
        Some(_) => return Err(Rejection::Version),
        None => text,
    };
    let (core, stage) = match version.split_once('-') {
        Some((core, pre)) => {
            let ids = pre
                .split('.')
                .map(prerelease_id)
                .collect::<Result<_, _>>()?;
            (core, Stage::Prerelease(ids))
        }
        None => (version, Stage::Release),
    };
    let mut parts = core.split('.');
    let mut core = [0; 3];
    for part in &mut core {
        *part = number(parts.next().ok_or(Rejection::Version)?)?;
    }
    if parts.next().is_some() {
        return Err(Rejection::Version);
    }
    Ok(Version { core, stage })
}

/// Compare SemVer precedence. Validate build metadata but ignore it for
/// ordering. Versions are bounded to 256 bytes and ordered numbers to u64.
pub fn compare_semver(left: &str, right: &str) -> Result<Ordering, Rejection> {
    Ok(parse_version(left)?.cmp(&parse_version(right)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    use std::sync::LazyLock;

    static PUBLISHER: LazyLock<SigningKey> =
        LazyLock::new(|| SigningKey::from_ed25519_seed(&[7; 32]).unwrap());
    static SIGNATURE: LazyLock<Vec<u8>> = LazyLock::new(|| PUBLISHER.sign(MESSAGE).unwrap());
    const PACK: JurisdictionPack<'static> = JurisdictionPack {
        signing_algorithm: None,
        jurisdiction: Jurisdiction::CN,
        version: "1.10.0+001",
        bundle_sha256: SHA256_ABC,
        provenance: Provenance {
            clean_room: true,
            license: "PolyForm-Noncommercial-1.0.0",
            reference: "PRC-VAT-Law",
        },
        valid_from_utc: 100,
        expires_at_utc: 200,
    };
    const POLICY: Policy<'static> = Policy {
        jurisdiction: Jurisdiction::CN,
        installed_version: Some("1.9.0"),
        now_utc: 100,
    };

    // Pin the complete input to the host adapter independently of encode().
    const MESSAGE: &[u8] = b"setjoin.jurisdiction-pack.v1\nCN\n1.10.0+001\n\
        ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n\
        true\nPolyForm-Noncommercial-1.0.0\nPRC-VAT-Law\n100\n200\n";

    struct Fixture(Jurisdiction);

    impl Verifier for Fixture {
        fn trusted_key(&self, jurisdiction: Jurisdiction) -> Option<PublicKey> {
            (jurisdiction == self.0).then(|| PUBLISHER.public_key())
        }

        fn sha256(&self, bundle: &[u8]) -> Option<[u8; 32]> {
            match bundle {
                b"abc" => Some([
                    186, 120, 22, 191, 143, 1, 207, 234, 65, 65, 64, 222, 93, 174, 34, 35, 176, 3,
                    97, 163, 150, 23, 122, 156, 180, 16, 255, 97, 242, 0, 21, 173,
                ]),
                b"changed" => Some([1; 32]),
                _ => None,
            }
        }
    }

    const TRUST: Fixture = Fixture(Jurisdiction::CN);

    #[test]
    fn deterministic_signed_upgrade() -> Result<(), Rejection> {
        for _ in 0..2 {
            assert_eq!(PACK.signing_bytes()?, MESSAGE);
            PACK.validate(POLICY, b"abc", &SIGNATURE, &TRUST)?;
        }
        Ok(())
    }

    #[test]
    fn first_install_is_scoped_to_one_jurisdiction() -> Result<(), Rejection> {
        for (code, reference, license) in [
            ("CN", "CAS", "MIT"),
            ("US", "IRS-1099", "Apache-2.0"),
            ("US", "Wayfair-2018", "Apache-2.0"),
            ("EU", "2006/112/EC", "MIT"),
            ("EU", "EN-16931", "MIT"),
        ] {
            let jurisdiction = code.parse::<Jurisdiction>()?;
            assert_eq!(jurisdiction.code(), code);
            let pack = JurisdictionPack {
                jurisdiction,
                provenance: Provenance {
                    reference,
                    license,
                    clean_room: true,
                },
                ..PACK
            };
            let policy = Policy {
                jurisdiction,
                installed_version: None,
                ..POLICY
            };
            let signature = pack.sign(&PUBLISHER)?;
            pack.validate(policy, b"abc", &signature, &Fixture(jurisdiction))?;
        }
        for code in ["", "cn", "Eu", "US ", " CN", "UK", "CN\0", "CN/US"] {
            assert_eq!(code.parse::<Jurisdiction>(), Err(Rejection::Jurisdiction));
        }
        let wrong = Policy {
            jurisdiction: Jurisdiction::US,
            ..POLICY
        };
        assert_eq!(
            PACK.validate(wrong, b"abc", &SIGNATURE, &TRUST),
            Err(Rejection::Jurisdiction)
        );
        Ok(())
    }

    #[test]
    fn signature_is_required_and_binds_each_field() {
        for signature in [&[][..], &[7; 63], &[7; 65], &[0; 64], &[8; 64]] {
            assert_eq!(
                PACK.validate(POLICY, b"abc", signature, &TRUST),
                Err(Rejection::Signature)
            );
        }
        let reference = Provenance {
            reference: "CAS",
            ..PACK.provenance
        };
        let license = Provenance {
            license: "MIT",
            ..PACK.provenance
        };
        for pack in [
            JurisdictionPack {
                version: "1.10.0+002",
                ..PACK
            },
            JurisdictionPack {
                valid_from_utc: 99,
                ..PACK
            },
            JurisdictionPack {
                expires_at_utc: 201,
                ..PACK
            },
            JurisdictionPack {
                provenance: reference,
                ..PACK
            },
            JurisdictionPack {
                provenance: license,
                ..PACK
            },
            JurisdictionPack {
                bundle_sha256: "a52d159f262b2c6ddb724a61840befc36eb30c88877a4030b65cbe86298449c9",
                ..PACK
            },
        ] {
            assert_eq!(
                pack.validate(POLICY, b"abc", &SIGNATURE, &TRUST),
                Err(Rejection::Signature)
            );
        }
    }

    #[test]
    fn exact_digest_and_complete_nonempty_bundle_required() {
        for digest in [
            String::new(),
            "a".repeat(63),
            "b".repeat(65),
            "0".repeat(64),
            SHA256_ABC.to_ascii_uppercase(),
            format!("sha256:{SHA256_ABC}"),
            format!("{}g", "a".repeat(63)),
            format!("{} ", "a".repeat(63)),
            "é".repeat(32),
        ] {
            let pack = JurisdictionPack {
                bundle_sha256: &digest,
                ..PACK
            };
            assert_eq!(pack.signing_bytes(), Err(Rejection::Digest));
            assert_eq!(
                pack.validate(POLICY, b"abc", &SIGNATURE, &TRUST),
                Err(Rejection::Digest),
                "{digest:?}"
            );
        }
        assert_eq!(
            PACK.validate(POLICY, b"", &SIGNATURE, &TRUST),
            Err(Rejection::EmptyBundle)
        );
        for bundle in [b"changed".as_slice(), b"unavailable"] {
            assert_eq!(
                PACK.validate(POLICY, bundle, &SIGNATURE, &TRUST),
                Err(Rejection::DigestMismatch)
            );
        }
    }

    #[test]
    fn requires_clean_room_declaration_license_and_local_public_reference() {
        let check = |provenance| {
            let pack = JurisdictionPack { provenance, ..PACK };
            assert_eq!(
                pack.validate(POLICY, b"abc", &SIGNATURE, &TRUST),
                Err(Rejection::Provenance)
            );
        };
        check(Provenance {
            clean_room: false,
            ..PACK.provenance
        });
        for license in [
            "",
            "LGPL",
            "LGPL-3.0-only",
            "GPL",
            "AGPL",
            "agpl-3.0",
            "MIT OR GPL-2.0",
            "MIT\n",
            "unknown",
        ] {
            check(Provenance {
                license,
                ..PACK.provenance
            });
        }
        for reference in [
            "",
            "IRS-1099",
            concat!("l10n", "_cn"),
            concat!("L10N", "_US"),
            concat!("odoo", ".addons.account"),
            concat!("addons/l10n", "_eu"),
            "Odoo",
            "CAS\nodoo",
            "CAS\0",
        ] {
            check(Provenance {
                reference,
                ..PACK.provenance
            });
        }
    }

    #[test]
    fn validity_is_half_open_and_bounded() {
        for now_utc in [i64::MIN, 99, 100, 199, 200, i64::MAX] {
            let policy = Policy { now_utc, ..POLICY };
            let expected = match now_utc {
                100 | 199 => Ok(()),
                _ => Err(Rejection::Validity),
            };
            assert_eq!(PACK.validate(policy, b"abc", &SIGNATURE, &TRUST), expected);
        }
        for (valid_from_utc, expires_at_utc) in [(-1, 200), (100, 100), (101, 100), (0, i64::MAX)] {
            let pack = JurisdictionPack {
                valid_from_utc,
                expires_at_utc,
                ..PACK
            };
            assert_eq!(pack.signing_bytes(), Err(Rejection::Validity));
        }
    }

    #[test]
    fn semver_precedence_and_build_metadata() {
        let ordered = [
            "0.0.0",
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
            "1.0.1",
            "1.9.0",
            "1.10.0",
            "2.0.0",
            "18446744073709551615.0.0",
        ];
        for (i, a) in ordered.iter().enumerate() {
            for (j, b) in ordered.iter().enumerate() {
                assert_eq!(compare_semver(a, b), Ok(i.cmp(&j)));
            }
        }
        assert_eq!(
            compare_semver("1.2.3-rc-1+01.a", "1.2.3-rc-1"),
            Ok(Ordering::Equal)
        );
        for installed in [PACK.version, "1.10.0+000", "1.10.1", "2.0.0-rc.1"] {
            let policy = Policy {
                installed_version: Some(installed),
                ..POLICY
            };
            assert_eq!(
                PACK.validate(policy, b"abc", &SIGNATURE, &TRUST),
                Err(Rejection::NotNewer)
            );
        }
    }

    #[test]
    fn malformed_or_overflowing_versions_fail_on_either_side() {
        let limit = format!("1.0.0+{}", "x".repeat(MAX_VERSION_BYTES - 6));
        assert_eq!(compare_semver(&limit, "1.0.0"), Ok(Ordering::Equal));
        let oversized = format!("{limit}x");
        for version in [
            "",
            "1",
            "1.2",
            ".1.2",
            "1..2",
            "1.2.3.4",
            "v1.2.3",
            "01.2.3",
            "1.02.3",
            "1.2.03",
            "1.2.3-",
            "1.2.3-01",
            "1.2.3-a..b",
            "1.2.3+",
            "1.2.3+a+1",
            "1.2.3+x.",
            "1.2.3\n",
            " 1.2.3",
            "1.2.3-ß",
            "1.2.3+a_b",
            "18446744073709551616.0.0",
            "1.2.3-18446744073709551616",
            &oversized,
        ] {
            let pack = JurisdictionPack { version, ..PACK };
            assert_eq!(pack.signing_bytes(), Err(Rejection::Version), "{version:?}");
            let policy = Policy {
                installed_version: Some(version),
                ..POLICY
            };
            assert_eq!(
                PACK.validate(policy, b"abc", &SIGNATURE, &TRUST),
                Err(Rejection::Version),
                "{version:?}"
            );
        }
    }
}
