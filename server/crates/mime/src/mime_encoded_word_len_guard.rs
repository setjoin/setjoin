//! RFC 2047 preflight for one original, unstructured field value after the colon.
//! Check placement before decoding. Only aggregate counts or fixed errors escape.
//! Raw header framing and physical line limits belong to the wire guard.
#![forbid(unsafe_code)]

use crate::header_folding_abuse_guard::MAX_FIELD_BYTES;
use crate::rfc2047_encoded_word_cap_guard as words;
pub use words::{Error, Report, MAX_WORD_BYTES};

/// Preserve provenance. An assembled RFC 2231 parameter can look exactly like
/// a valid word. Neither raw nor decoded parameters enter the word decoder.
pub enum Input<'a> {
    UnfoldedHeader(&'a [u8]),
    /// Only adjacent encoded words may be separated by CRLF followed by WSP.
    FoldedHeader(&'a [u8]),
    Parameter(&'a [u8]),
    Rfc2231Parameter(&'a [u8]),
}

/// Inclusive, positive limits per logical field. The wire limit is always
/// [MAX_WORD_BYTES], including the delimiters, charset and encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_words: usize,
    /// UTF-8 bytes including literal text and retained spaces and tabs.
    pub max_decoded_bytes: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_words: words::Policy::MAX.max_words,
        max_decoded_bytes: words::Policy::MAX.max_decoded_bytes,
    };

    fn checked(self) -> Result<words::Policy, Error> {
        if !(1..=Self::MAX.max_words).contains(&self.max_words)
            || !(1..=Self::MAX.max_decoded_bytes).contains(&self.max_decoded_bytes)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(words::Policy {
            max_words: self.max_words,
            max_word_bytes: MAX_WORD_BYTES,
            max_decoded_bytes: self.max_decoded_bytes,
        })
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self::MAX
    }
}

/// Accept only UTF-8, US-ASCII and ISO-8859-1 with strict B or Q payloads.
/// The shared decoder checks complete characters per word and checks the
/// entire adjacent run for hidden controls and reconstructed word markers.
pub fn inspect(input: Input<'_>, policy: Policy) -> Result<Report, Error> {
    let policy = policy.checked()?;
    let (value, allow_folds) = match input {
        Input::UnfoldedHeader(value) => (value, false),
        Input::FoldedHeader(value) => (value, true),
        Input::Parameter(_) | Input::Rfc2231Parameter(_) => return Err(Error::ParameterInput),
    };
    if value.len() > MAX_FIELD_BYTES {
        return Err(Error::FieldTooLarge);
    }
    let text = std::str::from_utf8(value).map_err(|_| Error::InvalidText)?;
    let unfolded;
    let field = if allow_folds && text.contains("\r\n") {
        unfolded = unfold_adjacent(text)?;
        unfolded.as_str()
    } else {
        text
    };
    check_placement(field)?;
    words::inspect(words::Input::UnfoldedHeader(field.as_bytes()), policy)
}

// Remove only CRLF. Preserve WSP for the shared decoder to enforce token
// boundaries and elide it only after validating both sides of each fold.
fn unfold_adjacent(text: &str) -> Result<String, Error> {
    let mut field = String::new();
    field
        .try_reserve(text.len())
        .map_err(|_| Error::Allocation)?;
    let mut lines = text.split("\r\n");
    let mut previous = lines.next().ok_or(Error::InvalidWord)?;
    field.push_str(previous);
    for line in lines {
        let left = previous.trim_end_matches([' ', '\t']);
        let last = left.rsplit([' ', '\t']).next().ok_or(Error::InvalidWord)?;
        if !last.starts_with("=?")
            || !last.ends_with("?=")
            || !line.starts_with([' ', '\t'])
            || !line.trim_start_matches([' ', '\t']).starts_with("=?")
        {
            return Err(Error::InvalidWord);
        }
        field.push_str(line);
        previous = line;
    }
    Ok(field)
}

// Encoded words are opaque here. In particular, Base64 padding and Q text
// containing quotes or semicolons must never change the surrounding syntax.
fn check_placement(field: &str) -> Result<(), Error> {
    let mut quoted = false;
    let mut after_semicolon = false;
    let mut parameter_value = false;
    let mut extended_name = false;
    for token in field.split([' ', '\t']).filter(|s| !s.is_empty()) {
        if token.starts_with("=?") {
            if quoted {
                return Err(Error::InvalidWord);
            }
            if parameter_value {
                return Err(Error::ParameterInput);
            }
            extended_name = false;
            continue;
        }
        if token.contains("=?") {
            return Err(Error::InvalidWord);
        }
        let extended = token.contains("*=") || (extended_name && token.starts_with('='));
        extended_name = token.ends_with('*');
        let mut chars = token.chars();
        while let Some(c) = chars.next() {
            match c {
                '"' => quoted = !quoted,
                '\\' if quoted => {
                    // A quoted-pair may escape a quote, a backslash or WSP.
                    // Refuse escaped '=' followed by raw or escaped '?' too.
                    if chars.next() == Some('=') && chars.as_str().starts_with("\\?") {
                        return Err(Error::InvalidWord);
                    }
                }
                '=' if quoted && chars.as_str().starts_with("\\?") => {
                    return Err(Error::InvalidWord);
                }
                ';' if !quoted => after_semicolon = true,
                '=' if !quoted => {
                    // Also refuse extended/continued parameter syntax before
                    // any percent decoding could reconstruct an apparent word.
                    if after_semicolon || extended {
                        return Err(Error::ParameterInput);
                    }
                    // A detached assignment may have comments or whitespace
                    // before the value. Do not reset at the next literal.
                    parameter_value |= chars.as_str().is_empty() || chars.as_str().starts_with('(');
                }
                _ => {}
            }
        }
    }
    if quoted {
        return Err(Error::InvalidWord);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Error::*, Input::*, *};
    use base64::{engine::general_purpose::STANDARD, Engine};
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    fn check(text: &str) -> Result<Report, Error> {
        inspect(UnfoldedHeader(text.as_bytes()), Policy::default())
    }

    fn folded(text: &str) -> Result<Report, Error> {
        inspect(FoldedHeader(text.as_bytes()), Policy::MAX)
    }

    #[test]
    fn entire_wire_word_is_limited_to_75_octets() {
        let word = format!("=?UTF-8?Q?{}?=", "A".repeat(63));
        assert_eq!(word.len(), 75);
        assert_eq!(
            check(&word),
            Ok(Report {
                words: 1,
                decoded_bytes: 63
            })
        );
        let long = word.replace("?=", "A?=");
        assert_eq!(check(&long), Err(WordTooLong));
        assert_eq!(folded(&format!("{word}\r\n {long}")), Err(WordTooLong));
        // A short decoded value cannot excuse excess wire bytes.
        let b = format!("=?UTF-8?B?{}?=", STANDARD.encode([b'x'; 46]));
        assert_eq!(b.len(), 76);
        assert_eq!(check(&b), Err(WordTooLong));
    }

    #[test]
    fn only_whole_words_accept_folding_and_elide_whitespace() {
        let field =
            "\t名 =?uS-AsCiI?q?A_B=5F?= \t\r\n \t=?utf-8?b?w6k=?=\r\n =?ISO-8859-1?Q?=E9?= x\t";
        let size = "\t名 A B_éé x\t".len();
        let with_limits = |max_words, max_decoded_bytes| {
            inspect(
                FoldedHeader(field.as_bytes()),
                Policy {
                    max_words,
                    max_decoded_bytes,
                },
            )
        };
        assert_eq!(
            with_limits(3, size),
            Ok(Report {
                words: 3,
                decoded_bytes: size
            })
        );
        assert_eq!(with_limits(2, size), Err(WordLimit));
        assert_eq!(with_limits(3, size - 1), Err(DecodedBytesLimit));
        assert!(check(field).is_err());
        assert_eq!(check(""), Ok(Report::default()));
        assert_eq!(check("\tplain\t").unwrap().decoded_bytes, 7);
        assert_eq!(check("=?UTF-8?Q?=09?=").unwrap().decoded_bytes, 1);
    }

    #[test]
    fn reject_invalid_framing_split_words_and_hidden_markers() {
        for field in [
            "=?UTF-8?Q?a?==?UTF-8?Q?b?=",
            "=?UTF-8?Q?a?=\r\n=?UTF-8?Q?b?=",
            "=?UTF-8?Q?a?=\r =?UTF-8?Q?b?=",
            "=?UTF-8?Q?a?=\n =?UTF-8?Q?b?=",
            "=?UTF-8?Q?a?=\r\n \r\n =?UTF-8?Q?b?=",
            "=?UTF-8?Q?a?=\r\n Bcc: x",
            "literal?=\r\n =?UTF-8?Q?b?=",
            "=?UTF-8?Q?a\r\n b?=",
            "=?UTF-8?Q?=C3?=\r\n =?UTF-8?Q?=A9?=",
            "=?UTF-8?Q?a?=\r\n =?UTF-8?Q?b?=\r\n",
            "=?UTF-8?Q?a?=\r\n =?UTF-8?Q?b?=suffix",
        ] {
            assert!(folded(field).is_err());
        }
        assert_eq!(
            folded("=?US-ASCII?Q?=3D?=\r\n\t=?UTF-8?B?Pw==?="),
            Err(NestedWord)
        );
        assert_eq!(
            folded("=?ISO-8859-1?Q?=EF=BB?=\r\n =?ISO-8859-1?B?vw==?="),
            Err(InvalidText)
        );
    }

    #[test]
    fn enforce_inclusive_limits_before_decoding() {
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
                max_decoded_bytes: 0,
                ..max
            },
            Policy {
                max_decoded_bytes: max.max_decoded_bytes + 1,
                ..max
            },
            Policy {
                max_decoded_bytes: usize::MAX,
                ..max
            },
        ] {
            assert_eq!(inspect(FoldedHeader(b"\xff"), policy), Err(InvalidPolicy));
        }
        let field = vec!["=?UTF-8?B?YQ==?="; max.max_words].join("\r\n ");
        assert_eq!(folded(&field).unwrap().words, max.max_words);
        assert_eq!(
            folded(&format!("{field} next =?UTF-8?B?!!?=")),
            Err(WordLimit)
        );
        assert_eq!(
            check(&"x".repeat(MAX_FIELD_BYTES)).unwrap().decoded_bytes,
            MAX_FIELD_BYTES
        );
        assert_eq!(folded(&"\r\n ".repeat(MAX_FIELD_BYTES)), Err(FieldTooLarge));
    }

    #[test]
    fn reject_charset_aliases_invalid_octets_and_malformed_transfers() {
        for name in [
            "UTF-7", "utf7", "EBCDIC", "IBM037", "utf8", "UTF-8*en", "unknown",
        ] {
            assert_eq!(check(&format!("=?{name}?Q?a?=")), Err(UnsupportedCharset));
        }
        for payload in ["YQ", "YQ=", "YR==", "YQ==YQ==", "AA-_", "!!!!"] {
            assert_eq!(check(&format!("=?UTF-8?B?{payload}?=")), Err(InvalidBase64));
        }
        for payload in ["=", "=0", "=+1", "=GG", "é"] {
            assert_eq!(check(&format!("=?UTF-8?Q?{payload}?=")), Err(InvalidQ));
        }
        for word in [
            "=?UTF-8?X?a?=",
            "=?UTF-8?Q??=",
            "=?UTF-8?Q?a?b?=",
            "=?UTF-8?Q?a b?=",
            "=?UTF-8?B?YQ\t==?=",
            "=?UTF-8?Q?x",
            "=?UTF-8?B?/w==?=",
            "=?US-ASCII?Q?=E9?=",
            "=?ISO-8859-1?Q?=80?=",
            "=?UTF-8?Q?=00?=",
            "=?UTF-8?Q?=0D=0A?=",
            "=?UTF-8?Q?=0C?=",
        ] {
            assert!(check(word).is_err());
        }
    }

    #[test]
    fn check_literal_and_decoded_controls_fillers_and_invisibles() {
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
            let text = format!("x{c}y");
            assert_eq!(check(&text), Err(InvalidText));
            assert_eq!(
                check(&format!("=?UTF-8?B?{}?=", STANDARD.encode(text))),
                Err(InvalidText)
            );
        }
    }

    #[test]
    fn quoted_pairs_and_payload_punctuation_do_not_change_context() {
        for field in [
            r#""=?UTF-8?Q?a?=""#,
            r#""before =?UTF-8?Q?a?= after""#,
            r#""before \" =?UTF-8?B?YQ==?= after""#,
            r#""before =\?UTF-8?Q?a?= after""#,
            r#""before \=\?UTF-8?Q?a?= after""#,
            r#""before \\\=\?UTF-8?Q?a?= after""#,
            r#""unfinished =?UTF-8?Q?a?="#,
            r#"prefix=?UTF-8?Q?a?="#,
        ] {
            assert_eq!(check(field), Err(InvalidWord));
        }
        assert_eq!(
            folded("\" text =?UTF-8?Q?a?=\r\n =?UTF-8?Q?b?= \" "),
            Err(InvalidWord)
        );
        let field = r#""a; b=c \\" =?UTF-8?Q?";?= =?UTF-8?B?YQ==?= =?UTF-8?Q?b?="#;
        assert_eq!(check(field).unwrap().words, 3);
    }

    #[test]
    fn neither_raw_nor_reassembled_parameters_are_word_input() {
        for field in [
            "attachment; filename==?UTF-8?Q?a?=",
            "text/plain; name = \t=?UTF-8?B?!!?=",
            "filename= =?UTF-8?Q?a?=",
            "filename = (comment) =?UTF-8?Q?a?=",
            "filename=(comment) =?UTF-8?Q?a?=",
            "filename* = UTF-8''%3D%3FUTF-8%3FQ%3Fa%3F%3D",
            r#"attachment; filename="a =?UTF-8?Q?b?= c""#,
            "attachment; filename*=UTF-8''%3D%3FUTF-8%3FQ%3Fa%3F%3D",
        ] {
            assert!(check(field).is_err());
        }
        let field = "attachment; filename*0*=UTF-8''%3D; filename*1*=%3FUTF-8%3FQ%3Fa%3F%3D";
        assert_eq!(check(field), Err(ParameterInput));
        let (_, params) = crate::parse_content_disposition(field.as_bytes()).unwrap();
        let name = params.get(b"filename".as_slice()).unwrap();
        assert_eq!(name, b"=?UTF-8?Q?a?=");
        for input in [
            Parameter(name),
            Rfc2231Parameter(name),
            Rfc2231Parameter(b"\xff"),
        ] {
            assert_eq!(inspect(input, Policy::MAX), Err(ParameterInput));
        }
    }

    #[test]
    fn diagnostics_only_expose_counts_and_categories() {
        let encoded = STANDARD.encode("private-text");
        let field = format!("private-value =?UTF-8?B?{encoded}?=");
        let report = check(&field).unwrap();
        let error = folded(&format!("{field}\r\n =?private-label?Q?a?=")).unwrap_err();
        let diagnostics = format!("{report:?} {error:?} {error}");
        for value in ["private-value", "private-label", "private-text", &encoded] {
            assert!(!diagnostics.contains(value));
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_2047_0075_0001),
            ..ProptestConfig::default()
        })]

        #[test]
        fn folds_preserve_run_checks_and_accounting(
            bytes in proptest::collection::vec(any::<u8>(), 1..=45),
            gap in "[ \t]{1,8}",
            max_words in 1usize..=3,
            max_decoded_bytes in 1usize..=96,
        ) {
            let policy = Policy { max_words, max_decoded_bytes };
            let _ = inspect(FoldedHeader(&bytes), policy);
            let word = format!("=?UTF-8?B?{}?=", STANDARD.encode(bytes));
            let raw = format!("{word}\r\n{gap}{word}");
            let flat = format!("{word}{gap}{word}");
            prop_assert_eq!(inspect(FoldedHeader(raw.as_bytes()), policy),
                inspect(UnfoldedHeader(flat.as_bytes()), policy));
        }
    }
}
