//! RFC 2045 preflight for one MIME entity on a known SMTP transport.
//! Pass the original, CRLF-framed part before unfolding or decoding. Run
//! separately for each child. This guard never rewrites a declaration to
//! make a part appear safe for a less capable transport.
//!
//! The shared smuggling guard owns singleton checks, the five exact CTE
//! tokens, composite restrictions and validation of the actual wire body.
//! Its strict profile forbids encoded `multipart/*` and `message/*` bodies,
//! including message/rfc822 and message/global. Missing CTE means 7bit.
#![forbid(unsafe_code)]

use crate::header_dup_critical_guard as headers;
use crate::transfer_enc_smuggle_guard as transfer;

pub use transfer::Encoding;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Inclusive wire octets, including headers, blank separator and body.
    pub max_part_bytes: usize,
    /// Require ASCII wire headers and 7bit, base64 or quoted-printable bodies.
    /// Keep enabled unless the transport permits both 8bit and binary.
    pub seven_bit_only: bool,
}

impl Policy {
    pub const MAX: Self = Self {
        max_part_bytes: crate::journal_envelope::MAX_ORIGINAL_BYTES,
        seven_bit_only: false,
    };
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            seven_bit_only: true,
            ..Self::MAX
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    PartTooLarge,
    Headers(headers::Error),
    Transfer(transfer::Error),
    SevenBitRequired,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MIME transfer preflight failed ({self:?})")
    }
}

impl std::error::Error for Error {}

/// Check a complete wire part. An absent Content-Type defaults to text/plain.
pub fn inspect(raw: &[u8], policy: Policy) -> Result<Encoding, Error> {
    inspect_entity(raw, policy, false)
}

/// A direct child of multipart/digest defaults to message/rfc822, even if
/// the sender omitted Content-Type. An explicit media type still wins.
pub fn inspect_digest_part(raw: &[u8], policy: Policy) -> Result<Encoding, Error> {
    inspect_entity(raw, policy, true)
}

fn inspect_entity(raw: &[u8], policy: Policy, digest_part: bool) -> Result<Encoding, Error> {
    if !(1..=Policy::MAX.max_part_bytes).contains(&policy.max_part_bytes) {
        return Err(Error::InvalidPolicy);
    }
    if raw.len() > policy.max_part_bytes {
        return Err(Error::PartTooLarge);
    }

    // The shared checks borrow the part and use try_reserve for bounded
    // scratch buffers. Never copy or decode a whole part to test its size.
    headers::inspect(raw, headers::Policy::MAX).map_err(Error::Headers)?;
    // The header check proves a separator within the header budget. The
    // transfer guard checks body octets separately, so only scan headers here.
    if policy.seven_bit_only
        && raw
            .split_inclusive(|&b| b == b'\n')
            .take_while(|&line| line != b"\r\n")
            .any(|line| !line.is_ascii())
    {
        return Err(Error::SevenBitRequired);
    }

    let encoding = if digest_part {
        transfer::inspect_digest_part(raw, transfer::Policy::MAX)
    } else {
        transfer::inspect(raw, transfer::Policy::MAX)
    }
    .map_err(Error::Transfer)?;

    // An ASCII sample does not make an 8bit or binary declaration safe.
    match encoding {
        Encoding::EightBit | Encoding::Binary if policy.seven_bit_only => {
            Err(Error::SevenBitRequired)
        }
        _ => Ok(encoding),
    }
}

#[cfg(test)]
mod tests {
    use super::{Encoding::*, *};
    use crate::header_folding_abuse_guard::HeaderError;
    use proptest::{prelude::*, test_runner::RngSeed};

    fn part(token: &str, body: &[u8]) -> Vec<u8> {
        let mut raw = format!("Content-Transfer-Encoding: {token}\r\n\r\n").into_bytes();
        raw.extend_from_slice(body);
        raw
    }

    #[test]
    fn exact_tokens_and_transport_floor_are_independent_of_sample_bytes() {
        for (token, encoding) in [
            ("7bIt", SevenBit),
            ("8BIT", EightBit),
            ("bINary", Binary),
            ("QUOTED-printable", QuotedPrintable),
            ("baSe64", Base64),
        ] {
            let raw = part(&format!("\r\n\t{token}\t "), b"YWJj");
            assert_eq!(inspect(&raw, Policy::MAX), Ok(encoding));
            let expected = match encoding {
                EightBit | Binary => Err(Error::SevenBitRequired),
                _ => Ok(encoding),
            };
            assert_eq!(inspect(&raw, Policy::default()), expected);
        }
        for token in [
            "",
            " \t",
            "x-uuencode",
            "x-base64",
            "unknown",
            "base64url",
            "base64; charset=utf-8",
            "7bit;",
            "base64,7bit",
            "8bit (safe)",
            "\"binary\"",
            "base\r\n 64",
            "quoted_printable",
            "=?us-ascii?Q?7bit?=",
        ] {
            assert_eq!(
                inspect(&part(token, b""), Policy::MAX),
                Err(Error::Transfer(transfer::Error::InvalidEncoding))
            );
        }
    }

    #[test]
    fn seven_bit_transport_requires_ascii_wire_headers() {
        let raw = "Subject: text\r\n\tcafé\r\n\r\nASCII";
        assert_eq!(
            inspect(raw.as_bytes(), Policy::default()),
            Err(Error::SevenBitRequired)
        );
        assert_eq!(inspect(raw.as_bytes(), Policy::MAX), Ok(SevenBit));
        let encoded = b"Subject: =?utf-8?Q?caf=C3=A9?=\r\n\r\nASCII";
        assert_eq!(inspect(encoded, Policy::default()), Ok(SevenBit));
    }

    #[test]
    fn missing_cte_is_seven_bit_and_the_body_cannot_supply_a_header() {
        let raw = b"Received: one\r\nReceived: two\r\n\r\nContent-Transfer-Encoding: binary";
        assert_eq!(inspect(raw, Policy::default()), Ok(SevenBit));
        assert_eq!(
            inspect(b"X: x\r\n\r\n\x80", Policy::MAX),
            Err(Error::Transfer(transfer::Error::InvalidIdentity))
        );
    }

    #[test]
    fn duplicate_and_disguised_fields_fail_before_first_match_lookup() {
        for fields in [
            "Content-Transfer-Encoding: 7bit\r\ncontent-transfer-encoding: 7BIT",
            "Content-Transfer-Encoding:\r\n\tbinary\r\nX: x\r\nCONTENT-TRANSFER-ENCODING: 7bit",
            "Content-Type: text/plain\r\ncontent-type: message/global",
        ] {
            let raw = format!("{fields}\r\n\r\n");
            assert_eq!(
                inspect(raw.as_bytes(), Policy::default()),
                Err(Error::Headers(headers::Error::Headers(
                    HeaderError::DuplicateSingleton
                )))
            );
        }
        for fields in [
            "Content-Transfer-Encoding : binary",
            "X: a\r\n\tContent-Transfer-Encoding: binary",
            "X: a\nContent-Transfer-Encoding: binary",
            "Content-Type: message /global",
            "Content-Type: text/plain; x=1; X=2",
            "Content-Type: text/plain; name*=utf-8''%E2%80%AE",
        ] {
            let raw = format!("{fields}\r\n\r\n");
            assert!(inspect(raw.as_bytes(), Policy::MAX).is_err());
        }
    }

    #[test]
    fn encoded_containers_include_implicit_digest_children() {
        for token in ["base64", "quoted-printable"] {
            let raw = part(token, b"YWJj");
            let blocked = Err(Error::Transfer(transfer::Error::EncodedContainer));
            assert_eq!(inspect_digest_part(&raw, Policy::MAX), blocked);
            for kind in [
                "MuLtIpArT/mixed;\r\n\tboundary=x",
                "multipart/x-future",
                "MESSAGE/rfc822",
                "message/Global; x=y",
            ] {
                let mut entity = format!("Content-Type:\r\n {kind}\r\n").into_bytes();
                entity.extend_from_slice(&raw);
                assert_eq!(inspect(&entity, Policy::MAX), blocked);
            }
            let mut leaf =
                b"Content-Type: application/message; name=\"message/rfc822\"\r\n".to_vec();
            leaf.extend_from_slice(&raw);
            assert_eq!(
                inspect_digest_part(&leaf, Policy::MAX),
                inspect(&raw, Policy::MAX)
            );
        }
        let raw = b"Content-Type: message/global\r\nContent-Transfer-Encoding: 8bit\r\n\r\n";
        assert_eq!(inspect(raw, Policy::MAX), Ok(EightBit));
        assert_eq!(
            inspect(raw, Policy::default()),
            Err(Error::SevenBitRequired)
        );
    }

    #[test]
    fn unsafe_text_is_rejected_even_outside_the_transfer_field() {
        let valid = "Subject: café\t東京\r\n\tmore\r\nContent-Transfer-Encoding:\t7bit\r\n\r\n";
        assert_eq!(inspect(valid.as_bytes(), Policy::MAX), Ok(SevenBit));
        for c in ('\0'..='\u{1f}')
            .filter(|&c| c != '\t')
            .chain('\u{7f}'..='\u{9f}')
            .chain([
                '\u{a0}',
                '\u{34f}',
                '\u{61c}',
                '\u{115f}',
                '\u{1160}',
                '\u{200b}',
                '\u{202e}',
                '\u{2066}',
                '\u{3000}',
                '\u{3164}',
                '\u{fe00}',
                '\u{fe0f}',
                '\u{feff}',
                '\u{ffa0}',
                '\u{e0100}',
                '\u{e01ef}',
            ])
        {
            let raw = format!("X: first\r\n\tmore{c}text\r\n\r\n");
            assert!(inspect(raw.as_bytes(), Policy::MAX).is_err());
            assert!(inspect(&part(&format!("7bit{c}"), b""), Policy::MAX).is_err());
        }
    }

    #[test]
    fn validates_wire_bodies_without_downgrading_decoded_octets() {
        for (token, bad) in [
            ("7bit", b"\xff".as_slice()),
            ("8bit", b"\0"),
            ("base64", b"YQ==YQ=="),
            ("base64", b"YR=="),
            ("quoted-printable", b"x=\r\n"),
            ("quoted-printable", b"\xff"),
        ] {
            assert!(inspect(&part(token, bad), Policy::MAX).is_err());
        }
        assert_eq!(inspect(&part("binary", b"\0\xff"), Policy::MAX), Ok(Binary));
        assert_eq!(inspect(&part("8bit", b"\xff"), Policy::MAX), Ok(EightBit));
        assert_eq!(
            inspect(&part("base64", b"/w=="), Policy::default()),
            Ok(Base64)
        );
        assert_eq!(
            inspect(&part("quoted-printable", b"=FF"), Policy::default()),
            Ok(QuotedPrintable)
        );
    }

    #[test]
    fn inclusive_wire_budget_precedes_parsing_and_never_clamps_policy() {
        let raw = part("base64", b"YQ==\r\n");
        let mut policy = Policy {
            max_part_bytes: raw.len(),
            ..Policy::default()
        };
        assert_eq!(inspect(&raw, policy), Ok(Base64));
        policy.max_part_bytes -= 1;
        assert_eq!(inspect(&raw, policy), Err(Error::PartTooLarge));
        for limit in [0, Policy::MAX.max_part_bytes + 1, usize::MAX] {
            policy.max_part_bytes = limit;
            assert_eq!(inspect(&raw, policy), Err(Error::InvalidPolicy));
            assert_eq!(inspect_digest_part(b"", policy), Err(Error::InvalidPolicy));
        }
    }

    #[test]
    fn diagnostics_never_echo_headers_tokens_or_body() {
        for token in ["private-token", "base64", "binary", "7bit"] {
            let raw = format!("Subject: private-subject\r\nContent-Transfer-Encoding: {token}\r\n\r\nprivate-body!");
            let verdict = inspect(raw.as_bytes(), Policy::default());
            assert!(!format!("{verdict:?}").contains("private"));
            if let Err(error) = verdict {
                assert!(!error.to_string().contains("private"));
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_0000_0081),
            ..ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_bytes_never_bypass_the_floor(body in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = inspect(&body, Policy::default());
            for token in ["7bit", "8bit", "binary", "base64", "quoted-printable"] {
                let raw = part(token, &body);
                let relaxed = inspect(&raw, Policy::MAX);
                let strict = inspect(&raw, Policy::default());
                if matches!(relaxed, Ok(EightBit | Binary)) {
                    prop_assert_eq!(strict, Err(Error::SevenBitRequired));
                } else {
                    prop_assert_eq!(strict, relaxed);
                    if strict.is_ok() {
                        prop_assert!(body.is_ascii());
                    }
                }
            }
        }
    }
}
