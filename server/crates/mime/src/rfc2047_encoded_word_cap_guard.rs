//! Bounded RFC 2047 preflight for one unfolded, unstructured field value.
//! Inspect original bytes once. Only aggregate counts or a fixed error escape.
#![forbid(unsafe_code)]

use base64::{engine::general_purpose::STANDARD, Engine};

pub use crate::encoded_word_charset_guard::{Report, MAX_WORD_BYTES};
use crate::header_folding_abuse_guard::{validate_unfolded_value, MAX_FIELD_BYTES};

/// Preserve provenance at the call site. An assembled RFC 2231 value can be
/// byte-for-byte identical to an encoded word and must never be decoded again.
pub enum Input<'a> {
    UnfoldedHeader(&'a [u8]),
    Rfc2231Parameter(&'a [u8]),
}

/// Inclusive per-field limits. Each must be positive and at most [Policy::MAX].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_words: usize,
    /// Entire wire word, including charset, encoding and delimiters.
    pub max_word_bytes: usize,
    /// UTF-8 after conversion, including literal text and retained whitespace.
    pub max_decoded_bytes: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_words: 256,
        max_word_bytes: MAX_WORD_BYTES,
        max_decoded_bytes: MAX_FIELD_BYTES,
    };

    fn validate(self) -> Result<(), Error> {
        if !(1..=Self::MAX.max_words).contains(&self.max_words)
            || !(1..=Self::MAX.max_word_bytes).contains(&self.max_word_bytes)
            || !(1..=Self::MAX.max_decoded_bytes).contains(&self.max_decoded_bytes)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(())
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self::MAX
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    ParameterInput,
    FieldTooLarge,
    WordLimit,
    WordTooLong,
    DecodedBytesLimit,
    InvalidWord,
    UnsupportedCharset,
    InvalidBase64,
    InvalidQ,
    InvalidText,
    NestedWord,
    Allocation,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RFC 2047 preflight failed ({self:?})")
    }
}

impl std::error::Error for Error {}

/// Encoded words must occupy whole SP/HTAB-delimited tokens. Never fall
/// back to literal text for malformed or unsupported encoded words.
pub fn inspect(input: Input<'_>, policy: Policy) -> Result<Report, Error> {
    policy.validate()?;
    let Input::UnfoldedHeader(value) = input else {
        return Err(Error::ParameterInput);
    };
    if value.len() > MAX_FIELD_BYTES {
        return Err(Error::FieldTooLarge);
    }
    let mut rest = std::str::from_utf8(value).map_err(|_| Error::InvalidText)?;
    validate_text(rest)?;

    let mut report = Report::default();
    let mut run = Vec::new();
    let mut scratch = [0; MAX_WORD_BYTES];
    while !rest.is_empty() {
        let end = rest.find([' ', '\t']).unwrap_or(rest.len());
        let (token, tail) = rest.split_at_checked(end).ok_or(Error::InvalidWord)?;
        rest = tail.trim_start_matches([' ', '\t']);
        if token.starts_with("=?") {
            report.words = report
                .words
                .checked_add(1)
                .filter(|&n| n <= policy.max_words)
                .ok_or(Error::WordLimit)?;
            if token.len() > policy.max_word_bytes {
                return Err(Error::WordTooLong);
            }
            let (octets, size) = decode(token, &mut scratch)?;
            charge(&mut report, size, policy)?;
            run.try_reserve(octets.len())
                .map_err(|_| Error::Allocation)?;
            run.extend_from_slice(octets);
            // RFC 2047 §6.2 elides whitespace only between adjacent words.
            if rest.starts_with("=?") {
                continue;
            }
            validate_run(&run)?;
            run.clear();
        } else {
            if token.contains("=?") {
                return Err(Error::InvalidWord);
            }
            charge(&mut report, token.len(), policy)?;
        }
        let gap = tail
            .len()
            .checked_sub(rest.len())
            .ok_or(Error::InvalidWord)?;
        charge(&mut report, gap, policy)?;
    }
    Ok(report)
}

fn charge(report: &mut Report, bytes: usize, policy: Policy) -> Result<(), Error> {
    report.decoded_bytes = report
        .decoded_bytes
        .checked_add(bytes)
        .filter(|&n| n <= policy.max_decoded_bytes)
        .ok_or(Error::DecodedBytesLimit)?;
    Ok(())
}

fn validate_text(text: &str) -> Result<(), Error> {
    validate_unfolded_value(text).map_err(|_| Error::InvalidText)?;
    if text.chars().any(|c| !c.is_ascii() && c.is_whitespace()) {
        return Err(Error::InvalidText);
    }
    Ok(())
}

// Check the transfer octets together, including UTF-8 hidden in Latin-1
// across word boundaries. Never interpret a reconstructed marker again.
fn validate_run(run: &[u8]) -> Result<(), Error> {
    if run.windows(2).any(|pair| pair == b"=?") {
        return Err(Error::NestedWord);
    }
    for chunk in run.utf8_chunks() {
        validate_text(chunk.valid())?;
    }
    Ok(())
}

// Each word must independently encode complete characters (RFC 2047 §5).
// Keep the original octets for the run check and charge their UTF-8 size.
fn decode<'a>(
    token: &str,
    scratch: &'a mut [u8; MAX_WORD_BYTES],
) -> Result<(&'a [u8], usize), Error> {
    let inner = token
        .strip_prefix("=?")
        .and_then(|s| s.strip_suffix("?="))
        .ok_or(Error::InvalidWord)?;
    let (charset, rest) = inner.split_once('?').ok_or(Error::InvalidWord)?;
    let (encoding, payload) = rest.split_once('?').ok_or(Error::InvalidWord)?;
    if charset.is_empty() || payload.is_empty() || payload.contains('?') {
        return Err(Error::InvalidWord);
    }
    let latin1 = charset.eq_ignore_ascii_case("ISO-8859-1");
    let ascii = charset.eq_ignore_ascii_case("US-ASCII");
    if !latin1 && !ascii && !charset.eq_ignore_ascii_case("UTF-8") {
        return Err(Error::UnsupportedCharset);
    }
    let len = match encoding {
        "B" | "b" => STANDARD
            .decode_slice(payload, scratch)
            .map_err(|_| Error::InvalidBase64)?,
        "Q" | "q" => decode_q(payload, scratch)?,
        _ => return Err(Error::InvalidWord),
    };
    let octets = scratch.get(..len).ok_or(Error::InvalidWord)?;
    if latin1 {
        // Direct mapping preserves C1 controls for rejection.
        let mut size = 0usize;
        for &byte in octets {
            let c = char::from(byte);
            validate_text(c.encode_utf8(&mut [0; 4]))?;
            size = size
                .checked_add(c.len_utf8())
                .ok_or(Error::DecodedBytesLimit)?;
        }
        return Ok((octets, size));
    }
    if ascii && !octets.is_ascii() {
        return Err(Error::InvalidText);
    }
    std::str::from_utf8(octets).map_err(|_| Error::InvalidText)?;
    Ok((octets, len))
}

fn decode_q(payload: &str, scratch: &mut [u8]) -> Result<usize, Error> {
    let mut input = payload.bytes();
    let mut len = 0usize;
    while let Some(byte) = input.next() {
        let decoded = match byte {
            b'_' => b' ',
            b'=' => {
                let mut hex = || {
                    input
                        .next()
                        .and_then(|b| char::from(b).to_digit(16))
                        .ok_or(Error::InvalidQ)
                };
                u8::try_from((hex()? << 4) | hex()?).map_err(|_| Error::InvalidQ)?
            }
            b if b.is_ascii_graphic() => b,
            _ => return Err(Error::InvalidQ),
        };
        *scratch.get_mut(len).ok_or(Error::InvalidQ)? = decoded;
        len = len.checked_add(1).ok_or(Error::InvalidQ)?;
    }
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::{Error::*, Input::UnfoldedHeader, *};
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    fn check(value: &str) -> Result<Report, Error> {
        inspect(UnfoldedHeader(value.as_bytes()), Policy::default())
    }

    #[test]
    fn invalid_limits_are_rejected_before_reading_the_field() {
        let max = Policy::MAX;
        for policy in [
            Policy {
                max_words: 0,
                ..max
            },
            Policy {
                max_words: max.max_words + 1,
                ..max
            },
            Policy {
                max_word_bytes: 0,
                ..max
            },
            Policy {
                max_word_bytes: 76,
                ..max
            },
            Policy {
                max_decoded_bytes: 0,
                ..max
            },
            Policy {
                max_decoded_bytes: MAX_FIELD_BYTES + 1,
                ..max
            },
            Policy {
                max_decoded_bytes: usize::MAX,
                ..max
            },
        ] {
            assert_eq!(inspect(UnfoldedHeader(b"\xff"), policy), Err(InvalidPolicy));
        }
    }

    #[test]
    fn count_is_per_field_and_checked_before_decoding_the_excess_word() {
        let policy = Policy {
            max_words: 1,
            ..Policy::MAX
        };
        for extra in ["=?UTF-8?Q?b?=", "=?UTF-8?B?!!!?="] {
            let field = format!("=?UTF-8?Q?a?= plain {extra}");
            assert_eq!(
                inspect(UnfoldedHeader(field.as_bytes()), policy),
                Err(WordLimit)
            );
        }
        let limit = Policy::MAX.max_words;
        let words = vec!["=?UTF-8?Q?a?="; limit].join("\t ");
        assert_eq!(
            check(&words),
            Ok(Report {
                words: limit,
                decoded_bytes: limit
            })
        );
        assert_eq!(check(&format!("{words} =?UTF-8?Q?a?=")), Err(WordLimit));
    }

    #[test]
    fn wire_caps_include_all_delimiters_and_precede_conversion() {
        let word = format!("=?UTF-8?Q?{}?=", "x".repeat(63));
        assert_eq!(word.len(), 75);
        assert_eq!(check(&word).unwrap().decoded_bytes, 63);
        let smaller = Policy {
            max_word_bytes: 74,
            ..Policy::MAX
        };
        assert_eq!(
            inspect(UnfoldedHeader(word.as_bytes()), smaller),
            Err(WordTooLong)
        );
        assert_eq!(check(&word.replace("?=", "x?=")), Err(WordTooLong));
        assert_eq!(
            check(&"x".repeat(MAX_FIELD_BYTES)).unwrap().decoded_bytes,
            MAX_FIELD_BYTES
        );
        assert_eq!(check(&" ".repeat(MAX_FIELD_BYTES + 1)), Err(FieldTooLarge));
    }

    #[test]
    fn decoded_budget_includes_utf8_expansion_literals_and_retained_whitespace() {
        let raw = "\t名 =?uS-AsCiI?q?A_B=5F?= \t =?UTF-8?B?w6k=?=  =?iso-8859-1?b?6Q==?= x\t";
        let size = "\t名 A B_éé x\t".len();
        let with_limit = |max_decoded_bytes| {
            inspect(
                UnfoldedHeader(raw.as_bytes()),
                Policy {
                    max_decoded_bytes,
                    ..Policy::MAX
                },
            )
        };
        assert_eq!(
            with_limit(size),
            Ok(Report {
                words: 3,
                decoded_bytes: size
            })
        );
        assert_eq!(with_limit(size - 1), Err(DecodedBytesLimit));
        let expanding = format!("=?ISO-8859-1?B?{}?= ", STANDARD.encode([0xe9; 42])).repeat(200);
        assert!(expanding.len() <= MAX_FIELD_BYTES);
        assert_eq!(check(&expanding), Err(DecodedBytesLimit));
        assert_eq!(check(""), Ok(Report::default()));
        assert_eq!(check(" \t ").unwrap().decoded_bytes, 3);
        assert_eq!(check("=?UTF-8?Q?=09?=").unwrap().decoded_bytes, 1);
    }

    #[test]
    fn only_exact_charset_names_and_complete_characters_are_allowed() {
        for label in [
            "UTF-7",
            "UTF7",
            "UTF8",
            "UTF-8*en",
            "ASCII",
            "latin1",
            "windows-1252",
            "ISO-2022-JP",
        ] {
            assert_eq!(
                check(&format!("ok =?{label}?Q?a?=")),
                Err(UnsupportedCharset)
            );
        }
        for field in [
            "=?US-ASCII?B?w6k=?=",
            "=?UTF-8?B?/w==?=",
            "=?UTF-8?Q?=C0=8D?=",
            "=?UTF-8?Q?=C3?= =?UTF-8?Q?=A9?=",
            "=?ISO-8859-1?Q?=85?=",
            "=?ISO-8859-1?Q?=A0?=",
            "=?ISO-8859-1?Q?=EF=BB?= =?ISO-8859-1?Q?=BF?=",
        ] {
            assert_eq!(check(field), Err(InvalidText));
        }
        assert_eq!(
            inspect(UnfoldedHeader(b"\xff"), Policy::MAX),
            Err(InvalidText)
        );
    }

    #[test]
    fn malformed_words_never_fall_back_to_literal_text() {
        for token in [
            "=?",
            "=??Q?a?=",
            "=?UTF-8?X?a?=",
            "=?UTF-8?Q??=",
            "=?UTF-8?Q?a?b?=",
            "=?UTF-8?Q?a b?=",
            "=?UTF-8?Q?é?=",
            "=?UTF-8?Q?a?",
            "x=?UTF-8?Q?a?=",
            "=?UTF-8?Q?a?=x",
            "=?UTF-8?Q?a?==?UTF-8?Q?b?=",
        ] {
            assert!(check(&format!("ok {token} end")).is_err());
        }
        for bad in ["=0", "=ZZ", "=+1", "x="] {
            assert_eq!(check(&format!("=?UTF-8?Q?{bad}?=")), Err(InvalidQ));
        }
        for bad in ["YQ", "YQ=", "YR==", "YQ==YQ==", "YQ-_"] {
            assert_eq!(check(&format!("=?UTF-8?B?{bad}?=")), Err(InvalidBase64));
        }
    }

    #[test]
    fn rejects_injection_and_invisibles_in_literal_and_encoded_text() {
        let controls = ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}');
        for c in controls.filter(|&c| c != '\t').chain([
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{202f}',
            '\u{2066}',
            '\u{2069}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ]) {
            let text = format!("a{c}b");
            assert_eq!(check(&text), Err(InvalidText));
            assert_eq!(
                check(&format!("=?UTF-8?B?{}?=", STANDARD.encode(text))),
                Err(InvalidText)
            );
        }
        for q in ["=0D=0ABcc=3A", "=00", "=0C", "=E2=80=AE", "=EF=B8=8F"] {
            assert_eq!(check(&format!("=?UTF-8?Q?{q}?=")), Err(InvalidText));
        }
    }

    #[test]
    fn preserves_parameter_provenance_and_rejects_nested_words() {
        let field = b"attachment; filename*0*=UTF-8''%3D%3FUTF-8; filename*1*=%3FQ%3Fa%3F%3D";
        let (_, params) = crate::parse_content_disposition(field).unwrap();
        let name = params.get(b"filename".as_slice()).unwrap();
        assert_eq!(name, b"=?UTF-8?Q?a?=");
        assert_eq!(
            inspect(Input::Rfc2231Parameter(name), Policy::MAX),
            Err(ParameterInput)
        );
        assert_eq!(
            check(&format!("=?UTF-8?B?{}?=", STANDARD.encode(name))),
            Err(NestedWord)
        );
        assert_eq!(
            check("=?US-ASCII?Q?=3D?= \t =?UTF-8?B?Pw==?="),
            Err(NestedWord)
        );
        assert_eq!(check("=?UTF-8?Q?=3D?= x =?UTF-8?Q?=3F?=").unwrap().words, 2);
    }

    #[test]
    fn diagnostics_never_echo_raw_or_decoded_contents() {
        let encoded = STANDARD.encode("private-subject");
        let raw = format!("sender@example.test =?UTF-8?B?{encoded}?=");
        let report = check(&raw).unwrap();
        let error = check(&format!("{raw} =?private-charset?Q?a?=")).unwrap_err();
        let diagnostics = format!("{report:?} {error:?} {error}");
        for marker in [
            "sender@example.test",
            "private-subject",
            &encoded,
            "private-charset",
        ] {
            assert!(!diagnostics.contains(marker));
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_0000_070B),
            ..ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_values_and_capped_runs(
            bytes in proptest::collection::vec(any::<u8>(), 1..=45),
            words in 1usize..=12,
            max_words in 1usize..=12,
            max_decoded_bytes in 1usize..=256,
        ) {
            let policy = Policy { max_words, max_decoded_bytes, ..Policy::MAX };
            let _ = inspect(UnfoldedHeader(&bytes), policy);
            let word = format!("=?UTF-8?B?{}?=", STANDARD.encode(&bytes));
            let field = vec![word; words].join(" \t ");
            let result = inspect(UnfoldedHeader(field.as_bytes()), policy);
            let valid = std::str::from_utf8(&bytes).is_ok_and(|s| {
                validate_text(s).is_ok() && !s.repeat(words).contains("=?")
            });
            let size = bytes.len() * words;
            prop_assert_eq!(result.is_ok(), valid && words <= max_words && size <= max_decoded_bytes);
            if let Ok(report) = result {
                prop_assert_eq!(report, Report { words, decoded_bytes: size });
            }
        }
    }
}
