//! Strict RFC 2047 preflight for an unfolded, unstructured header value.
//! Accept only UTF-8, US-ASCII and ISO-8859-1, matched case-insensitively.
//! Reject any remaining `=?` marker after one decoding pass.
//!
//! Supply original field bytes only. MIME parameters (including RFC 2231
//! continuations) belong to the media parser and must never pass through here.
//! Only counts and fixed error categories leave this module.
#![forbid(unsafe_code)]

use base64::{engine::general_purpose::STANDARD, Engine};

use crate::header_folding_abuse_guard::{validate_unfolded_value, MAX_FIELD_BYTES};

/// RFC 2047 section 2 includes both delimiters, the charset and the encoding.
pub const MAX_WORD_BYTES: usize = 75;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Inclusive UTF-8 size after conversion, including literal text and
    /// retained whitespace. Must be positive and at most [MAX_FIELD_BYTES].
    pub max_decoded_bytes: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_decoded_bytes: MAX_FIELD_BYTES,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Report {
    pub words: usize,
    pub decoded_bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    FieldTooLarge,
    WordTooLong,
    InvalidWord,
    UnsupportedCharset,
    InvalidBase64,
    InvalidQ,
    InvalidText,
    NestedWord,
    DecodedBytesLimit,
    Allocation,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "encoded-word validation failed ({self:?})")
    }
}

impl std::error::Error for Error {}

impl Report {
    fn charge(&mut self, bytes: usize, policy: Policy) -> Result<(), Error> {
        self.decoded_bytes = self
            .decoded_bytes
            .checked_add(bytes)
            .filter(|&total| total <= policy.max_decoded_bytes)
            .ok_or(Error::DecodedBytesLimit)?;
        Ok(())
    }
}

/// Inspect one field. Encoded words must occupy complete SP/HTAB-delimited
/// tokens. An apparent encoded word never falls back to literal text.
pub fn inspect(value: &[u8], policy: Policy) -> Result<Report, Error> {
    if !(1..=MAX_FIELD_BYTES).contains(&policy.max_decoded_bytes) {
        return Err(Error::InvalidPolicy);
    }
    if value.len() > MAX_FIELD_BYTES {
        return Err(Error::FieldTooLarge);
    }
    let mut rest = std::str::from_utf8(value).map_err(|_| Error::InvalidText)?;
    validate_unfolded_value(rest).map_err(|_| Error::InvalidText)?;

    let mut report = Report::default();
    let mut run = Vec::new();
    let mut scratch = [0; MAX_WORD_BYTES];
    while !rest.is_empty() {
        let end = rest.find([' ', '\t']).unwrap_or(rest.len());
        let (token, tail) = rest.split_at_checked(end).ok_or(Error::InvalidWord)?;
        rest = tail.trim_start_matches([' ', '\t']);
        if token.starts_with("=?") {
            let (octets, size) = decode_word(token.as_bytes(), &mut scratch)?;
            report.charge(size, policy)?;
            report.words = report.words.checked_add(1).ok_or(Error::FieldTooLarge)?;
            run.try_reserve(octets.len())
                .map_err(|_| Error::Allocation)?;
            run.extend_from_slice(octets);
            // RFC 2047 section 6.2 discards whitespace only between words.
            if rest.starts_with("=?") {
                continue;
            }
            validate_run(&run)?;
            run.clear();
        } else {
            if token.contains("=?") {
                return Err(Error::InvalidWord);
            }
            report.charge(token.len(), policy)?;
        }
        let whitespace = tail
            .len()
            .checked_sub(rest.len())
            .ok_or(Error::InvalidWord)?;
        report.charge(whitespace, policy)?;
    }
    Ok(report)
}

/// Require exactly one encoded word, with no surrounding text or whitespace.
pub fn validate_word(word: &[u8]) -> Result<(), Error> {
    let mut scratch = [0; MAX_WORD_BYTES];
    let (octets, _) = decode_word(word, &mut scratch)?;
    validate_run(octets)
}

// A second pass over adjacent words must never discover another encoded
// word. Also check UTF-8 hidden in Latin-1 octets, even across word breaks
// or next to bytes that would make the whole sequence invalid UTF-8.
fn validate_run(octets: &[u8]) -> Result<(), Error> {
    if octets.windows(2).any(|pair| pair == b"=?") {
        return Err(Error::NestedWord);
    }
    for chunk in octets.utf8_chunks() {
        validate_unfolded_value(chunk.valid()).map_err(|_| Error::InvalidText)?;
    }
    Ok(())
}

// Return transfer octets for the run check and their actual UTF-8 size.
// Each word must independently encode complete characters (RFC 2047 §5).
fn decode_word<'a>(
    word: &[u8],
    scratch: &'a mut [u8; MAX_WORD_BYTES],
) -> Result<(&'a [u8], usize), Error> {
    if word.len() > MAX_WORD_BYTES {
        return Err(Error::WordTooLong);
    }
    let inner = std::str::from_utf8(word)
        .map_err(|_| Error::InvalidWord)?
        .strip_prefix("=?")
        .and_then(|s| s.strip_suffix("?="))
        .ok_or(Error::InvalidWord)?;
    let (charset, rest) = inner.split_once('?').ok_or(Error::InvalidWord)?;
    let (encoding, payload) = rest.split_once('?').ok_or(Error::InvalidWord)?;
    if charset.is_empty() || payload.is_empty() || payload.contains('?') {
        return Err(Error::InvalidWord);
    }
    let latin1 = charset.eq_ignore_ascii_case("iso-8859-1");
    let ascii = charset.eq_ignore_ascii_case("us-ascii");
    if !latin1 && !ascii && !charset.eq_ignore_ascii_case("utf-8") {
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
        // ISO-8859-1 maps directly to U+0000..U+00FF, including C1 controls.
        let mut size = 0usize;
        for &byte in octets {
            let c = char::from(byte);
            validate_unfolded_value(c.encode_utf8(&mut [0; 4])).map_err(|_| Error::InvalidText)?;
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
    use super::{Error::*, *};
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    fn check(value: &str) -> Result<Report, Error> {
        inspect(value.as_bytes(), Policy::default())
    }

    #[test]
    fn mixed_field_counts_utf8_and_preserves_only_significant_whitespace() {
        let field =
            "\tRe: 名  =?Us-Ascii?q?A_B=5F?= \t =?utf-8?b?w6k=?=  =?ISO-8859-1?Q?=E9?= end\t";
        assert_eq!(
            check(field),
            Ok(Report {
                words: 3,
                decoded_bytes: "\tRe: 名  A B_éé end\t".len(),
            })
        );
        let mut scratch = [0; MAX_WORD_BYTES];
        assert_eq!(
            decode_word(b"=?UTF-8?Q?A_B=5f=3F=3D?=", &mut scratch),
            Ok((b"A B_?=".as_slice(), 6))
        );
        assert_eq!(validate_word(b"=?UTF-8?B?5pel5pys6Kqe?="), Ok(()));
        assert_eq!(check(""), Ok(Report::default()));
        assert_eq!(check("a\tb").unwrap().decoded_bytes, 3);
    }

    #[test]
    fn length_includes_the_whole_word() {
        let exact = format!("=?utf-8?Q?{}?=", "a".repeat(63));
        let over = format!("=?utf-8?Q?{}?=", "a".repeat(64));
        assert_eq!(exact.len(), 75);
        assert_eq!(validate_word(exact.as_bytes()), Ok(()));
        assert_eq!(check(&exact).unwrap().decoded_bytes, 63);
        assert_eq!(validate_word(over.as_bytes()), Err(WordTooLong));
        assert_eq!(check(&format!("ok {over}")), Err(WordTooLong));
    }

    #[test]
    fn rejects_charset_aliases_extensions_and_stateful_encodings() {
        for label in [
            "UTF-7",
            "uTf7",
            "SCSU",
            "hz-GB-2312",
            "ISO-2022-JP",
            "UTF-16",
            "UTF8",
            "ASCII",
            "latin1",
            "UTF-8*en",
            "utf-8.",
            "x-private",
        ] {
            assert_eq!(
                check(&format!("ok =?{label}?B?YQ==?=")),
                Err(UnsupportedCharset)
            );
        }
    }

    #[test]
    fn malformed_candidates_cannot_fall_back_to_literal_text() {
        for word in [
            "=?",
            "=??Q?a?=",
            "=?UTF-8??a?=",
            "=?UTF-8?X?a?=",
            "=?UTF-8?QQ?a?=",
            "=?UTF-8?Q??=",
            "=?UTF-8?B??=",
            "=?UTF-8?Q?a?",
            "=?UTF-8?Q?a?b?=",
            "=?UTF-8?Q?a b?=",
            "=?UTF-8?Q?a\tb?=",
            "=?UTF-8?Q?é?=",
            "prefix=?UTF-8?Q?a?=",
            "=?UTF-8?Q?a?=suffix",
            "=?UTF-8?Q?a?==?UTF-8?Q?b?=",
        ] {
            assert!(validate_word(word.as_bytes()).is_err());
            assert!(check(&format!("literal {word} tail")).is_err());
        }
        assert!(validate_word(b"plain").is_err());
        assert!(validate_word(b" =?UTF-8?Q?a?= ").is_err());
    }

    #[test]
    fn base64_requires_standard_alphabet_canonical_padding_and_zero_pad_bits() {
        for payload in [
            "A", "YQ", "YQ=", "YQ===", "Y=Q=", "YQ==YQ==", "====", "YR==", "YWJ=", "YQ-_", "Y Q==",
        ] {
            let word = format!("=?utf-8?B?{payload}?=");
            assert_eq!(validate_word(word.as_bytes()), Err(InvalidBase64));
        }
        for payload in ["YQ==", "YWI=", "YWJj"] {
            assert_eq!(
                check(&format!("=?US-ASCII?B?{payload}?=")).unwrap().words,
                1
            );
        }
    }

    #[test]
    fn q_requires_two_hex_digits_without_body_soft_breaks() {
        for payload in ["=", "a=0", "==", "a=XX", "=+1", "=0Z", "A=\r\nB", "a=20="] {
            let word = format!("=?utf-8?Q?{payload}?=");
            assert_eq!(validate_word(word.as_bytes()), Err(InvalidQ));
        }
    }

    #[test]
    fn charset_validation_precedes_any_concatenation() {
        for value in [
            "=?us-ascii?B?w6k=?=",
            "=?us-ascii?Q?=FF?=",
            "=?UTF-8?Q?=C0=8D?=",
            "=?UTF-8?Q?=ED=A0=80?=",
            "=?utf-8?B?/w==?=",
            "=?UTF-8?Q?=F4=90=80=80?=",
            "=?UTF-8?Q?=C3?= =?UTF-8?Q?=A9?=",
            "=?ISO-8859-1?Q?=85?=",
            "=?ISO-8859-1?Q?=AD?=",
            "=?ISO-8859-1?Q?=E9=EF=BB?= =?ISO-8859-1?Q?=BF?=",
        ] {
            assert_eq!(check(value), Err(InvalidText));
        }
        assert_eq!(inspect(b"plain\xff", Policy::default()), Err(InvalidText));
    }

    #[test]
    fn rejects_controls_bidi_and_invisible_text_before_and_after_decoding() {
        let controls = ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}');
        for c in controls.filter(|&c| c != '\t').chain([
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
            '\u{2066}',
            '\u{2069}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e0fff}',
        ]) {
            let text = format!("a{c}b");
            let word = format!("=?utf-8?B?{}?=", STANDARD.encode(&text));
            assert_eq!(check(&text), Err(InvalidText));
            assert_eq!(check(&word), Err(InvalidText));
            assert_eq!(validate_word(word.as_bytes()), Err(InvalidText));
        }
        for payload in ["a=00b", "=0D=0ABcc=3A", "=E2=80=AE", "=EF=B8=8F"] {
            assert_eq!(check(&format!("=?UTF-8?Q?{payload}?=")), Err(InvalidText));
        }
        assert_eq!(check("=?UTF-8?Q?a=09b?=").unwrap().decoded_bytes, 3);
    }

    #[test]
    fn never_reinterprets_nested_words_even_across_adjacent_words() {
        let inner = "=?UTF-8?Q?again?=";
        let outer = format!("=?UTF-8?B?{}?=", STANDARD.encode(inner));
        assert_eq!(validate_word(outer.as_bytes()), Err(NestedWord));
        assert_eq!(
            check("=?UTF-8?Q?=3D=3FUTF-8=3FQ=3Fagain=3F=3D?="),
            Err(NestedWord)
        );
        assert_eq!(
            check("=?US-ASCII?B?PQ==?= \t =?UTF-8?Q?=3FUTF-8=3FQ=3Fagain=3F=3D?="),
            Err(NestedWord)
        );
        assert!(check("=?UTF-8?Q?=3D?= plain =?UTF-8?Q?=3F?=").is_ok());
    }

    #[test]
    fn rfc2231_escapes_and_encoded_words_stay_in_separate_parsers() {
        let parameter = "filename*=UTF-8''%3D%3FUTF-8%3FQ%3Fagain%3F%3D";
        assert_eq!(check(parameter).unwrap().words, 0);
        assert!(validate_word(parameter.as_bytes()).is_err());
        let disposition = format!("attachment; {parameter}");
        let (_, params) = crate::parse_content_disposition(disposition.as_bytes()).unwrap();
        assert_eq!(
            params.get(b"filename".as_slice()).unwrap(),
            b"=?UTF-8?Q?again?="
        );
    }

    #[test]
    fn charges_decoded_bytes_after_latin1_expansion_and_rejects_invalid_policy_first() {
        let field = b"x =?ISO-8859-1?B?6Q==?= \t =?utf-8?Q?y?=";
        let with_limit = |max_decoded_bytes| inspect(field, Policy { max_decoded_bytes });
        assert_eq!(
            with_limit(5),
            Ok(Report {
                words: 2,
                decoded_bytes: 5
            })
        );
        assert_eq!(with_limit(4), Err(DecodedBytesLimit));
        for max_decoded_bytes in [0, MAX_FIELD_BYTES + 1, usize::MAX] {
            assert_eq!(
                inspect(b"\xff", Policy { max_decoded_bytes }),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(
            check(&"a".repeat(MAX_FIELD_BYTES)).unwrap().decoded_bytes,
            MAX_FIELD_BYTES
        );
        assert_eq!(check(&"a".repeat(MAX_FIELD_BYTES + 1)), Err(FieldTooLarge));
        let word = format!("=?ISO-8859-1?B?{}?= ", STANDARD.encode([0xe9; 42]));
        let many = word.repeat(200);
        assert!(many.len() <= MAX_FIELD_BYTES);
        assert_eq!(check(&many), Err(DecodedBytesLimit));
    }

    #[test]
    fn reports_and_errors_never_echo_values() {
        let report = check("private-marker =?UTF-8?Q?private-marker?=").unwrap();
        assert!(!format!("{report:?}").contains("private-marker"));
        for value in [
            "=?private-marker?Q?a?=",
            "=?UTF-8?B?private-marker?=",
            "private-marker\r\n",
        ] {
            let error = check(value).unwrap_err();
            assert!(!format!("{error:?} {error}").contains("private-marker"));
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_0000_0062),
            ..ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_octets_and_canonical_b_words(
            bytes in proptest::collection::vec(any::<u8>(), 1..=45)
        ) {
            let _ = inspect(&bytes, Policy::default());
            let _ = validate_word(&bytes);
            let word = format!("=?UTF-8?B?{}?=", STANDARD.encode(&bytes));
            let valid = std::str::from_utf8(&bytes).is_ok_and(|s| {
                validate_unfolded_value(s).is_ok() && !s.contains("=?")
            });
            prop_assert_eq!(validate_word(word.as_bytes()).is_ok(), valid);
            prop_assert_eq!(check(&word).is_ok(), valid);
        }
    }
}
