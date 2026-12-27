//! Screen one original, unstructured MIME field value at decoding depth one.
//! Only UTF-8, US-ASCII and ISO-8859-1 are supported. Each word must encode
//! complete characters. A marker reconstructed across words is also nested.
//! Keep parameter provenance even after RFC 2231 continuation assembly.
#![forbid(unsafe_code)]

use crate::mime_encoded_word_len_guard as words;
use base64::{engine::general_purpose::STANDARD, Engine};

pub use words::{Error as WordError, Input, Policy, Report, MAX_WORD_BYTES};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidTime,
    Word(WordError),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidTime => f.write_str("invalid MIME inspection time"),
            Self::Word(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

/// Inspect at a nonnegative Unix time. No clock or field data is retained.
/// The inclusive word count and UTF-8 byte budgets apply to the whole field.
/// Wire HTAB is legal whitespace, but no decoded word may introduce a C0.
pub fn inspect(input: Input<'_>, policy: Policy, now: i64) -> Result<Report, Error> {
    if now < 0 {
        return Err(Error::InvalidTime);
    }
    let wire = match &input {
        Input::UnfoldedHeader(value) | Input::FoldedHeader(value) => *value,
        Input::Parameter(_) | Input::Rfc2231Parameter(_) => {
            return Err(Error::Word(WordError::ParameterInput));
        }
    };

    // The shared guard checks placement, strict B/Q syntax, charset and
    // per-word UTF-8 (including surrogate rejection). It uses try_reserve
    // for bounded adjacent runs and checks them before discarding the bytes.
    let report = words::inspect(input, policy).map_err(Error::Word)?;
    if report.words != 0 {
        reject_encoded_tabs(wire).map_err(Error::Word)?;
    }
    Ok(report)
}

// The shared header validator permits HTAB and returns counts only. Check
// this last control on the original tokens, never by reparsing decoded text.
// All three allowed charsets encode HTAB as the single octet 0x09.
fn reject_encoded_tabs(wire: &[u8]) -> Result<(), WordError> {
    let mut scratch = [0; MAX_WORD_BYTES];
    for token in wire.split(u8::is_ascii_whitespace) {
        if !token.starts_with(b"=?") {
            continue;
        }
        let mut parts = token.split(|&byte| byte == b'?');
        let encoding = parts.nth(2).ok_or(WordError::InvalidWord)?;
        let payload = parts.next().ok_or(WordError::InvalidWord)?;
        let has_tab = match encoding {
            b"Q" | b"q" => payload.windows(3).any(|escape| escape == b"=09"),
            b"B" | b"b" => {
                let len = STANDARD
                    .decode_slice(payload, &mut scratch)
                    .map_err(|_| WordError::InvalidBase64)?;
                scratch
                    .get(..len)
                    .ok_or(WordError::InvalidBase64)?
                    .contains(&b'\t')
            }
            _ => return Err(WordError::InvalidWord),
        };
        if has_tab {
            return Err(WordError::InvalidText);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Error::Word, Input::*, WordError::*, *};
    use proptest::{prelude::*, test_runner::RngSeed};

    fn check(field: &str) -> Result<Report, Error> {
        inspect(UnfoldedHeader(field.as_bytes()), Policy::MAX, 0)
    }

    #[test]
    fn checks_time_without_retaining_any_state() {
        for now in [i64::MIN, -1] {
            assert_eq!(
                inspect(UnfoldedHeader(b"\xff"), Policy::MAX, now),
                Err(Error::InvalidTime)
            );
        }
        for now in [i64::MAX, 0] {
            assert_eq!(
                inspect(UnfoldedHeader(b""), Policy::MAX, now),
                Ok(Report::default())
            );
        }
    }

    #[test]
    fn exact_wire_and_field_budgets() {
        let word = format!("=?UTF-8?Q?{}?=", "A".repeat(63));
        assert_eq!(word.len(), 75);
        assert_eq!(
            check(&word),
            Ok(Report {
                words: 1,
                decoded_bytes: 63
            })
        );
        assert_eq!(check(&word.replace("?=", "A?=")), Err(Word(WordTooLong)));

        let raw = "名 =?uS-AsCiI?q?A_B?=\r\n\t=?utf-8?B?8J+YgA==?= =?ISO-8859-1?Q?=E9?= x";
        let size = "名 A B😀é x".len();
        let limited = |max_words, max_decoded_bytes| {
            inspect(
                FoldedHeader(raw.as_bytes()),
                Policy {
                    max_words,
                    max_decoded_bytes,
                },
                0,
            )
        };
        assert_eq!(
            limited(3, size),
            Ok(Report {
                words: 3,
                decoded_bytes: size
            })
        );
        assert_eq!(limited(2, size), Err(Word(WordLimit)));
        assert_eq!(limited(3, size - 1), Err(Word(DecodedBytesLimit)));
        for invalid in [0, usize::MAX] {
            assert_eq!(limited(invalid, size), Err(Word(InvalidPolicy)));
            assert_eq!(limited(3, invalid), Err(Word(InvalidPolicy)));
        }
        let limit = Policy::MAX.max_words;
        let run = vec!["=?UTF-8?B?YQ==?="; limit].join(" ");
        assert_eq!(
            check(&run),
            Ok(Report {
                words: limit,
                decoded_bytes: limit
            })
        );
        assert_eq!(check(&format!("{run} =?UTF-8?Q?b?=")), Err(Word(WordLimit)));
        assert_eq!(
            check(&" ".repeat(crate::header_folding_abuse_guard::MAX_FIELD_BYTES + 1)),
            Err(Word(FieldTooLarge))
        );
    }

    #[test]
    fn refuses_ambiguous_labels_and_malformed_words() {
        for name in [
            "utf-7",
            "HZ-GB-2312",
            "UTF8",
            "ASCII",
            "latin1",
            "UTF-16LE",
            "utf-8*en",
        ] {
            assert_eq!(
                check(&format!("=?{name}?Q?a?=")),
                Err(Word(UnsupportedCharset))
            );
        }
        for payload in ["YQ", "YQ=", "YQ===", "YR==", "YQ==YQ==", "AA-_"] {
            assert_eq!(
                check(&format!("=?UTF-8?B?{payload}?=")),
                Err(Word(InvalidBase64))
            );
        }
        for payload in ["=", "=1", "=XZ", "a==", "=+9", "é"] {
            assert_eq!(
                check(&format!("=?UTF-8?Q?{payload}?=")),
                Err(Word(InvalidQ))
            );
        }
        for field in [
            "=?",
            "=?UTF-8?Q?a?",
            "=?UTF-8?Q??=",
            "=?UTF-8?Q?x=?UTF-8?Q?y?=?=",
            "=?UTF-8?Q?x?==?UTF-8?Q?y?=",
            "prefix=?UTF-8?Q?a?=",
            "=?UTF-8?X?a?=",
            "=?US-ASCII?Q?=FF?=",
        ] {
            assert!(check(field).is_err());
        }
    }

    #[test]
    fn each_word_must_encode_complete_unicode_scalars() {
        for field in [
            "=?UTF-8?Q?=ED=A0=80?=",
            "=?UTF-8?B?7b+/?=",
            "=?UTF-8?Q?=ED=A0=BD?= =?UTF-8?Q?=ED=B8=80?=",
            "=?UTF-8?Q?=F0=9F?= =?UTF-8?Q?=98=80?=",
            "=?UTF-8?Q?=C0=80?=",
        ] {
            assert_eq!(check(field), Err(Word(InvalidText)));
        }
    }

    #[test]
    fn refuses_nested_markers_and_preserves_parameter_provenance() {
        let token = b"=?UTF-8?Q?a?=";
        assert_eq!(
            check(&format!("=?UTF-8?B?{}?=", STANDARD.encode(token))),
            Err(Word(NestedWord))
        );
        assert_eq!(
            inspect(
                FoldedHeader(b"=?US-ASCII?Q?=3D?=\r\n =?UTF-8?B?Pw==?="),
                Policy::MAX,
                0
            ),
            Err(Word(NestedWord))
        );
        let raw = b"attachment; filename*0*=UTF-8''%3D; filename*1*=%3FUTF-8%3FQ%3Fa%3F%3D";
        for input in [
            UnfoldedHeader(raw),
            Parameter(token),
            Rfc2231Parameter(token),
            Rfc2231Parameter(b"\xff"),
        ] {
            assert_eq!(inspect(input, Policy::MAX, 0), Err(Word(ParameterInput)));
        }
    }

    #[test]
    fn rejects_decoded_controls_and_invisibles() {
        for c in ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}').chain([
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
        ]) {
            let payload = STANDARD.encode(format!("a{c}b"));
            assert_eq!(
                check(&format!("=?UTF-8?b?{payload}?=")),
                Err(Word(InvalidText))
            );
        }
        for escape in ["=09", "=0C", "=85", "=A0"] {
            assert_eq!(
                check(&format!("=?ISO-8859-1?q?x{escape}y?=")),
                Err(Word(InvalidText))
            );
        }
        assert_eq!(
            inspect(
                FoldedHeader(b"=?UTF-8?B?YQ==?=\r\n\t=?US-ASCII?B?CQ==?="),
                Policy::MAX,
                0
            ),
            Err(Word(InvalidText))
        );
        assert!(check("=?UTF-8?Q?=3D09?=\t=?UTF-8?B?YQ==?=").is_ok());
    }

    #[test]
    fn diagnostics_are_counts_and_fixed_categories_only() {
        let payload = STANDARD.encode("private-text");
        let field = format!("private-value =?UTF-8?B?{payload}?=");
        let report = check(&field).unwrap();
        let error = check(&format!("{field} =?private-label?Q?a?=")).unwrap_err();
        let rendered = format!("{report:?} {error:?} {error}");
        for marker in ["private-text", "private-value", "private-label", &payload] {
            assert!(!rendered.contains(marker));
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x2047_0075_0001_0009),
            ..ProptestConfig::default()
        })]

        #[test]
        fn q_and_b_agree_on_arbitrary_octets(bytes in proptest::collection::vec(any::<u8>(), 1..=21)) {
            let q: String = bytes.iter().map(|b| format!("={b:02X}")).collect();
            let b = STANDARD.encode(&bytes);
            prop_assert_eq!(check(&format!("=?UTF-8?Q?{q}?=")), check(&format!("=?UTF-8?B?{b}?=")));
        }
    }
}
