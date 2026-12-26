//! Strict DANE-required SMTP policy (RFC 7672). Evaluate before MAIL, including
//! on retries and pooled connections. Every error defers this MX and forbids
//! plaintext retry. Even authenticated absence cannot release a DANE requirement.
//!
//! The caller binds the DNSSEC-validated MX and complete _25._tcp TLSA answer
//! to the same peer and attempt. Only trust AD from a local validating resolver
//! or over an authenticated channel. This module performs no network I/O.
//!
//! Require both Secure status and AD to bind the validator verdict to the
//! answer. Accept only DANE-TA and DANE-EE. A single unsupported or
//! malformed record defers the whole answer, even alongside a usable match,
//! so a partially understood rollover cannot silently weaken the policy.
#![forbid(unsafe_code)]

use sha2::{Digest, Sha256, Sha512};
use x509_parser::{certificate::X509CertificateParser, nom::Parser};

pub const MAX_RECORDS: usize = 32;
pub const MAX_VERIFIED_ANCHORS: usize = 8;
pub const MAX_CERTIFICATE_BYTES: usize = 64 * 1024;
/// DNS RDLENGTH includes the three one-octet TLSA fields.
pub const MAX_ASSOCIATION_BYTES: usize = u16::MAX as usize - 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Dnssec {
    Secure,
    Unsigned,
    Bogus,
    /// Includes resolver errors, truncation and unknown validation status.
    Indeterminate,
}

#[derive(Clone, Copy)]
pub struct TlsaAnswer<'a> {
    pub dnssec: Dnssec,
    pub authenticated_data: bool,
    pub records: &'a [TlsaRecord<'a>],
}

/// Decoded TLSA fields with contiguous, case-insensitive ASCII hex.
#[derive(Clone, Copy)]
pub struct TlsaRecord<'a> {
    pub usage: u8,
    pub selector: u8,
    pub matching: u8,
    pub association_hex: &'a str,
}

/// Evidence from a completed TLS handshake with proof of key possession.
/// Supply only non-leaf anchors to which the verifier validated this exact
/// leaf's chain, validity and SMTP reference identity. Never pass the raw
/// server-supplied chain or the local trust store as verified anchors.
#[derive(Clone, Copy)]
pub struct TlsPeer<'a> {
    pub leaf_der: &'a [u8],
    pub verified_anchors: &'a [&'a [u8]],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Matched {
    DaneEe,
    DaneTa,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    DnssecRequired,
    NoRecords,
    TooManyRecords,
    InvalidUsage,
    InvalidSelector,
    InvalidMatching,
    InvalidAssociation,
    TlsRequired,
    TooManyAnchors,
    InvalidCertificate,
    Mismatch,
}

impl TlsaRecord<'_> {
    /// Validate syntax only. This grants no permission to deliver.
    pub fn validate(&self) -> Result<(), Denial> {
        if !matches!(self.usage, 2 | 3) {
            return Err(Denial::InvalidUsage);
        }
        if !matches!(self.selector, 0 | 1) {
            return Err(Denial::InvalidSelector);
        }
        let len = self.association_hex.len();
        let valid_length = match self.matching {
            0 => (2..=2 * MAX_ASSOCIATION_BYTES).contains(&len) && len.is_multiple_of(2),
            1 => len == 64,
            2 => len == 128,
            _ => return Err(Denial::InvalidMatching),
        };
        if !valid_length || !self.association_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Denial::InvalidAssociation);
        }
        Ok(())
    }

    fn matches(&self, der: &[u8], spki: &[u8]) -> bool {
        let selected = match self.selector {
            0 => der,
            1 => spki,
            _ => return false,
        };
        match self.matching {
            0 => hex_matches(self.association_hex, selected),
            1 => hex_matches(self.association_hex, &Sha256::digest(selected)),
            2 => hex_matches(self.association_hex, &Sha512::digest(selected)),
            _ => false,
        }
    }
}

// Compare public association data without allocating a decoded copy.
fn hex_matches(hex: &str, bytes: &[u8]) -> bool {
    let nibbles = bytes.iter().flat_map(|&b| [b >> 4, b & 0x0f]);
    hex.chars()
        .map(|c| c.to_digit(16))
        .eq(nibbles.map(|n| Some(u32::from(n))))
}

fn matches_certificate(records: &[TlsaRecord<'_>], usage: u8, der: &[u8]) -> Result<bool, Denial> {
    if !(1..=MAX_CERTIFICATE_BYTES).contains(&der.len()) {
        return Err(Denial::InvalidCertificate);
    }
    let (rest, cert) = X509CertificateParser::new()
        // Only the original DER and SPKI bytes are needed for association
        // matching. Extension and path validation belong to the TLS verifier.
        .with_deep_parse_extensions(false)
        .parse(der)
        .map_err(|_| Denial::InvalidCertificate)?;
    if !rest.is_empty() {
        return Err(Denial::InvalidCertificate);
    }
    Ok(records.iter().any(|record| {
        // RFC 7671 digest agility is per usage/selector pair. Exact
        // associations remain eligible alongside the strongest digest.
        let superseded = record.matching == 1
            && records.iter().any(|other| {
                other.usage == usage && other.selector == record.selector && other.matching == 2
            });
        record.usage == usage && !superseded && record.matches(der, cert.public_key().raw)
    }))
}

/// Only a match admits this TLS session. Pass None for absent or failed TLS.
/// This strict profile rejects an entire malformed or unsupported RRset,
/// while allowing multiple valid pins for rollover.
pub fn evaluate(answer: TlsaAnswer<'_>, peer: Option<TlsPeer<'_>>) -> Result<Matched, Denial> {
    if answer.dnssec != Dnssec::Secure || !answer.authenticated_data {
        return Err(Denial::DnssecRequired);
    }
    let records = answer.records;
    if records.is_empty() {
        return Err(Denial::NoRecords);
    }
    if records.len() > MAX_RECORDS {
        return Err(Denial::TooManyRecords);
    }
    for record in records {
        record.validate()?;
    }

    let peer = peer.ok_or(Denial::TlsRequired)?;
    if peer.verified_anchors.len() > MAX_VERIFIED_ANCHORS {
        return Err(Denial::TooManyAnchors);
    }
    // Check every supplied certificate even after a match. A malformed
    // anchor must not become admissible just by changing the chain order.
    let leaf_matches = matches_certificate(records, 3, peer.leaf_der)?;
    let mut anchor_matches = false;
    for &anchor in peer.verified_anchors {
        if anchor == peer.leaf_der {
            return Err(Denial::InvalidCertificate);
        }
        anchor_matches |= matches_certificate(records, 2, anchor)?;
    }
    if leaf_matches {
        Ok(Matched::DaneEe)
    } else if anchor_matches {
        Ok(Matched::DaneTa)
    } else {
        Err(Denial::Mismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    // Public DER fixtures from tls and exchange_smime_facade. Path validation
    // is simulated. These fixed vectors cover the entire certificate and SPKI.
    const CERT: &str = concat!(
        "MIIBvTCCAWOgAwIBAgIUeTsVydbKk2JhFxxWUH2SpAhMa9kwCgYIKoZIzj0EAwIw",
        "MzEXMBUGA1UECgwOU2V0am9pbiBPcmFjbGUxGDAWBgNVBAMMD3Rscy1vcmFjbGUu",
        "dGVzdDAgFw0yNjExMDMxMjU4MzBaGA8yMDk1MDQxNTEyNTgzMFowMzEXMBUGA1UE",
        "CgwOU2V0am9pbiBPcmFjbGUxGDAWBgNVBAMMD3Rscy1vcmFjbGUudGVzdDBZMBMG",
        "ByqGSM49AgEGCCqGSM49AwEHA0IABFme8wfeFa3l6j63tPkbzV70HdtDxb1KVfhg",
        "QJYT8wRJB5xrpb8Gp9WJ3ivSJUKecfUrx/t5ABoLihU6g5a01xqjUzBRMB0GA1Ud",
        "DgQWBBRLDw9lvjbFwf8EVrrNPbuqx0F4hTAfBgNVHSMEGDAWgBRLDw9lvjbFwf8E",
        "VrrNPbuqx0F4hTAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIBGi",
        "SxI25ek6TMsn9qbHXjo6zsaEggo4Trl2UcNxx4obAiEA7D/adTkpQAambjZr/GEv",
        "3szZWVRFwOqP6f4Iq3S89i8=",
    );
    const OTHER_LEAF: &str = concat!(
        "MIIDBjCCAe6gAwIBAgIBATANBgkqhkiG9w0BAQsFADAPMQ0wCwYDVQQDDARUZXN0",
        "MB4XDTI2MTIyNjE2NTExOFoXDTM2MTIyMzE2NTExOFowDzENMAsGA1UEAwwEVGVz",
        "dDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAL/5uG639hT1YnpmcKsL",
        "usOYDBFkFigu1g2wCP7jMHWZzYPW5JE995iE9I13A5ljoZPeNhpOXZXH6df3tUlw",
        "3CRb4i5vEWPbMjVGJCtMd9ptMSncSu2HTWfRcASJbnIe4Z3Dx0ApkGSghxa1NVjJ",
        "sdGtzrxz2N+o3lRrt7RFPe19Z5O5R0n9LJgveJIZU3FOePxCSfD4Yw/oOqBs2ofc",
        "t1h+CU1/qTnIQeDrGrcBMpoZFXT0CCMoTBG0lkYOvnyIMi9LZNKvkMpuCNUJxAev",
        "bCgCNOQsgAMa7XmUCGR1Xg+uyK3GO2bFLSpePS7eAY9czoKfLkepuNUHToUcHEZz",
        "isUCAwEAAaNtMGswDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCBaAwEwYDVR0l",
        "BAwwCgYIKwYBBQUHAwQwNgYDVR0RBC8wLYETc2VuZGVyQGV4YW1wbGUudGVzdIEW",
        "cmVjaXBpZW50QGV4YW1wbGUudGVzdDANBgkqhkiG9w0BAQsFAAOCAQEAWp/EtOPl",
        "ZefTiU7SmkHydYNXxM22VS8BD0qJTdU6pT0CIuKhcAd7mhfweQy8S7RoMBX5Knte",
        "H1llkJ7K5qWJW52ajI8X4of/4RdNQ/wZik1p9XIVWzdLL6/AdSvf03UtGj+Z7XiL",
        "iobkKFjkeejVqT3yasCVl+9aiOzDy1kg3UsbOd9+qz7IwAra4nfkeiI7+UA8ld2q",
        "zar0G0ZHTOGQ4GgZOszlKs/u+AgS1BHTw/dNVocmrtateEF9XuQ78/N3vU0EvJ/r",
        "0InXp26tbnFNdil4PoAHFdZmXcWiibburAOX0EF+H7ebcD1qJi2S5AyKNsgNtrUU",
        "McjkjFBcFe4Jtw==",
    );
    const CERT_SHA256: &str = "19418cd8099855337127aca232e2ef6f793a5228431d70110697516c1fbe65d2";
    const CERT_SHA512: &str = concat!(
        "583723384DB9C37B842D9C7027228105C9DEA96CE456E6D2D553DDA1697BA0C8",
        "C0A00CA9F1BF34E155C533D938AC54311FEE4F2E3BDB8F37DF1D636B79012E37",
    );
    const SPKI: &str = concat!(
        "3059301306072A8648CE3D020106082A8648CE3D03010703420004599EF307DE",
        "15ADE5EA3EB7B4F91BCD5EF41DDB43C5BD4A55F860409613F30449079C6BA5BF",
        "06A7D589DE2BD225429E71F52BC7FB79001A0B8A153A8396B4D71A",
    );
    const SPKI_SHA256: &str = "B641D8678710BFCE63D23168B444878B3EC4706F68C67FB98FF2BF99638867E5";
    const SPKI_SHA512: &str = concat!(
        "9BFF2EA2C00E70DCFDAE8DECFE52BF7CFF0EA08297B7F9DD621845186F1B8938",
        "365FB5FF1401A32D3803DDA45C77684FAC446DDAE3A844A9BAE8EC99CBF5435E",
    );
    const PIN: TlsaRecord<'static> = TlsaRecord {
        usage: 3,
        selector: 1,
        matching: 1,
        association_hex: SPKI_SHA256,
    };

    fn secure<'a>(records: &'a [TlsaRecord<'a>]) -> TlsaAnswer<'a> {
        TlsaAnswer {
            dnssec: Dnssec::Secure,
            authenticated_data: true,
            records,
        }
    }

    fn tls(leaf_der: &[u8]) -> TlsPeer<'_> {
        TlsPeer {
            leaf_der,
            verified_anchors: &[],
        }
    }

    #[test]
    fn ad_and_secure_validation_are_both_mandatory_even_for_a_matching_pin() {
        let cert = STANDARD.decode(CERT).unwrap();
        for dnssec in [
            Dnssec::Secure,
            Dnssec::Unsigned,
            Dnssec::Bogus,
            Dnssec::Indeterminate,
        ] {
            for authenticated_data in [false, true] {
                let answer = TlsaAnswer {
                    dnssec,
                    authenticated_data,
                    records: &[PIN],
                };
                if dnssec == Dnssec::Secure && authenticated_data {
                    assert_eq!(evaluate(answer, Some(tls(&cert))), Ok(Matched::DaneEe));
                    assert_eq!(evaluate(answer, None), Err(Denial::TlsRequired));
                } else {
                    assert_eq!(
                        evaluate(answer, Some(tls(&cert))),
                        Err(Denial::DnssecRequired)
                    );
                    assert_eq!(evaluate(answer, None), Err(Denial::DnssecRequired));
                }
            }
        }
        assert_eq!(evaluate(secure(&[]), None), Err(Denial::NoRecords));
    }

    #[test]
    fn every_matching_type_binds_the_selected_bytes_and_certificate_role() {
        let cert = STANDARD.decode(CERT).unwrap();
        let other = STANDARD.decode(OTHER_LEAF).unwrap();
        let anchored = TlsPeer {
            leaf_der: &other,
            verified_anchors: &[&cert],
        };
        let exact = cert.iter().map(|b| format!("{b:02x}")).collect::<String>();
        for (selector, matching, association_hex) in [
            (0, 0, exact.as_str()),
            (0, 1, CERT_SHA256),
            (0, 2, CERT_SHA512),
            (1, 0, SPKI),
            (1, 1, SPKI_SHA256),
            (1, 2, SPKI_SHA512),
        ] {
            let ee = TlsaRecord {
                usage: 3,
                selector,
                matching,
                association_hex,
            };
            let ta = TlsaRecord { usage: 2, ..ee };
            let wrong = TlsaRecord {
                selector: selector ^ 1,
                ..ee
            };
            assert_eq!(
                evaluate(secure(&[ee]), Some(tls(&cert))),
                Ok(Matched::DaneEe)
            );
            assert_eq!(evaluate(secure(&[ta]), Some(anchored)), Ok(Matched::DaneTa));
            assert_eq!(
                evaluate(secure(&[wrong]), Some(tls(&cert))),
                Err(Denial::Mismatch)
            );
            assert_eq!(
                evaluate(secure(&[ee]), Some(anchored)),
                Err(Denial::Mismatch)
            );
            assert_eq!(
                evaluate(secure(&[ta]), Some(tls(&cert))),
                Err(Denial::Mismatch)
            );
            assert_eq!(
                evaluate(secure(&[ta]), Some(tls(&other))),
                Err(Denial::Mismatch)
            );
        }
    }

    #[test]
    fn invalid_fields_cannot_hide_behind_a_matching_record() {
        let cert = STANDARD.decode(CERT).unwrap();
        for (bad, reason) in [
            (TlsaRecord { usage: 0, ..PIN }, Denial::InvalidUsage),
            (TlsaRecord { usage: 1, ..PIN }, Denial::InvalidUsage),
            (TlsaRecord { usage: 4, ..PIN }, Denial::InvalidUsage),
            (TlsaRecord { selector: 2, ..PIN }, Denial::InvalidSelector),
            (TlsaRecord { matching: 3, ..PIN }, Denial::InvalidMatching),
            (
                TlsaRecord {
                    association_hex: "",
                    ..PIN
                },
                Denial::InvalidAssociation,
            ),
        ] {
            for records in [[PIN, bad], [bad, PIN]] {
                assert_eq!(evaluate(secure(&records), Some(tls(&cert))), Err(reason));
            }
        }
    }

    #[test]
    fn exact_and_digest_lengths_and_hex_alphabet_are_strict() {
        fn validate(matching: u8, association_hex: &str) -> Result<(), Denial> {
            TlsaRecord {
                matching,
                association_hex,
                ..PIN
            }
            .validate()
        }
        let invalid = Err(Denial::InvalidAssociation);
        for bad in [
            "", "0", "aBb", "a ", "0x00", "0g", "00\n0", "\0f", "é", "ＦＦ",
        ] {
            assert_eq!(validate(0, bad), invalid);
        }
        assert_eq!(validate(0, "aF"), Ok(()));
        assert_eq!(validate(0, &"ff".repeat(MAX_ASSOCIATION_BYTES)), Ok(()));
        assert_eq!(
            validate(0, &"ff".repeat(MAX_ASSOCIATION_BYTES + 1)),
            invalid
        );
        for (matching, bytes) in [(1, 32), (2, 64)] {
            assert_eq!(validate(matching, &"aa".repeat(bytes - 1)), invalid);
            assert_eq!(validate(matching, &"aa".repeat(bytes)), Ok(()));
            assert_eq!(validate(matching, &"aa".repeat(bytes + 1)), invalid);
            assert_eq!(validate(matching, &"gg".repeat(bytes)), invalid);
        }
    }

    #[test]
    fn rollover_accepts_alternatives_without_digest_downgrade() {
        let cert = STANDARD.decode(CERT).unwrap();
        let peer = Some(tls(&cert));
        let stale = TlsaRecord {
            association_hex: CERT_SHA256,
            ..PIN
        };
        let stronger = TlsaRecord {
            matching: 2,
            association_hex: CERT_SHA512,
            ..PIN
        };
        assert_eq!(evaluate(secure(&[stale, PIN]), peer), Ok(Matched::DaneEe));
        for records in [[PIN, stronger], [stronger, PIN]] {
            assert_eq!(evaluate(secure(&records), peer), Err(Denial::Mismatch));
        }
        for independent in [
            TlsaRecord {
                usage: 2,
                ..stronger
            },
            TlsaRecord {
                selector: 0,
                association_hex: SPKI_SHA512,
                ..stronger
            },
        ] {
            assert_eq!(
                evaluate(secure(&[PIN, independent]), peer),
                Ok(Matched::DaneEe)
            );
        }
        let exact = TlsaRecord {
            matching: 0,
            association_hex: SPKI,
            ..PIN
        };
        assert_eq!(
            evaluate(secure(&[stronger, exact]), peer),
            Ok(Matched::DaneEe)
        );
    }

    #[test]
    fn a_match_cannot_mask_malformed_anchor_evidence() {
        let cert = STANDARD.decode(CERT).unwrap();
        let other = STANDARD.decode(OTHER_LEAF).unwrap();
        let ta = TlsaRecord { usage: 2, ..PIN };
        let bad = b"invalid".as_slice();
        for anchors in [[cert.as_slice(), bad], [bad, cert.as_slice()]] {
            let peer = TlsPeer {
                leaf_der: &other,
                verified_anchors: &anchors,
            };
            assert_eq!(
                evaluate(secure(&[ta]), Some(peer)),
                Err(Denial::InvalidCertificate)
            );
        }
        let peer = TlsPeer {
            leaf_der: &cert,
            verified_anchors: &[bad],
        };
        assert_eq!(
            evaluate(secure(&[PIN]), Some(peer)),
            Err(Denial::InvalidCertificate)
        );
    }

    #[test]
    fn malformed_or_excessive_evidence_is_rejected() {
        let cert = STANDARD.decode(CERT).unwrap();
        let mut trailing = cert.clone();
        trailing.push(0);
        for bad in [
            vec![],
            vec![0x30, 0],
            trailing,
            vec![0; MAX_CERTIFICATE_BYTES + 1],
        ] {
            assert_eq!(
                evaluate(secure(&[PIN]), Some(tls(&bad))),
                Err(Denial::InvalidCertificate)
            );
        }
        let peer = tls(&cert);
        assert_eq!(
            evaluate(secure(&[PIN; MAX_RECORDS]), Some(peer)),
            Ok(Matched::DaneEe)
        );
        assert_eq!(
            evaluate(secure(&[PIN; MAX_RECORDS + 1]), Some(peer)),
            Err(Denial::TooManyRecords)
        );
        let ta = TlsaRecord { usage: 2, ..PIN };
        let duplicate = TlsPeer {
            verified_anchors: &[&cert],
            ..peer
        };
        assert_eq!(
            evaluate(secure(&[ta]), Some(duplicate)),
            Err(Denial::InvalidCertificate)
        );
        let too_many = TlsPeer {
            verified_anchors: &[cert.as_slice(); MAX_VERIFIED_ANCHORS + 1],
            ..peer
        };
        assert_eq!(
            evaluate(secure(&[PIN]), Some(too_many)),
            Err(Denial::TooManyAnchors)
        );
    }
}
