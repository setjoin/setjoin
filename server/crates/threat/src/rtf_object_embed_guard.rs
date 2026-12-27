//! Preflight for one complete, transfer-decoded RTF attachment. The caller
//! selects the authorized attachment and limits, bounds the read and refuses
//! partial input. A pass neither authorizes a fetch nor clears quarantine.
//! This conservative subset accepts ASCII source (including RTF Unicode
//! controls) and length-delimited binary runs. Hex escapes are refused even
//! in visible text. Field instructions are always blocked. Only direct
//! hyperlinks with one literal ASCII HTTPS target are eligible.
#![forbid(unsafe_code)]

use crate::url_detonation_quota_guard::MAX_URL_BYTES;
use reqwest::Url;

pub const MAX_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_DEPTH: usize = 128;
pub const MAX_CONTROL_WORDS: usize = 65_536;
pub const MAX_BIN_BYTES: usize = 1024 * 1024;
const WORD_BYTES: usize = 32;

/// Positive, inclusive budgets. The root group and its RTF version word
/// each count once. All binary runs share one budget across groups.
#[derive(Clone, Copy)]
pub struct Limits {
    pub max_bytes: usize,
    pub max_depth: usize,
    pub max_control_words: usize,
    pub max_bin_bytes: usize,
}

/// Internal diagnostics only. No attachment metadata, text or parser errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidLimits,
    ByteLimit,
    DepthLimit,
    ControlWordLimit,
    BinaryLimit,
    Capacity,
    MalformedRtf,
    Obfuscation,
    EmbeddedObject,
    FieldInstruction,
    Dde,
    UnsafeHyperlink,
}

/// Inspect raw bytes without normalizing line endings or expanding escapes.
pub fn inspect(bytes: &[u8], limits: Limits) -> Result<(), Denial> {
    if !(1..=MAX_BYTES).contains(&limits.max_bytes)
        || !(1..=MAX_DEPTH).contains(&limits.max_depth)
        || !(1..=MAX_CONTROL_WORDS).contains(&limits.max_control_words)
        || !(1..=MAX_BIN_BYTES).contains(&limits.max_bin_bytes)
    {
        return Err(Denial::InvalidLimits);
    }
    if bytes.len() > limits.max_bytes {
        return Err(Denial::ByteLimit);
    }
    let mut rest = bytes.strip_prefix(br"{\rtf1").ok_or(Denial::MalformedRtf)?;
    if rest.first().is_some_and(u8::is_ascii_digit) {
        return Err(Denial::MalformedRtf);
    }
    let mut depth = 1usize;
    let mut words = limits
        .max_control_words
        .checked_sub(1)
        .ok_or(Denial::ControlWordLimit)?;
    let mut binary = limits.max_bin_bytes;
    let mut word = Vec::new();
    word.try_reserve_exact(WORD_BYTES)
        .map_err(|_| Denial::Capacity)?;

    while let Some((&byte, tail)) = rest.split_first() {
        rest = tail;
        match byte {
            b'{' => {
                depth = depth.checked_add(1).ok_or(Denial::DepthLimit)?;
                if depth > limits.max_depth {
                    return Err(Denial::DepthLimit);
                }
            }
            b'}' => {
                depth = depth.checked_sub(1).ok_or(Denial::MalformedRtf)?;
                if depth == 0 {
                    return if rest
                        .iter()
                        .all(|b| matches!(b, b' ' | b'\r' | b'\n' | b'\t'))
                    {
                        Ok(())
                    } else {
                        Err(Denial::MalformedRtf)
                    };
                }
            }
            b'\\' => {
                let (&symbol, after) = rest.split_first().ok_or(Denial::MalformedRtf)?;
                match symbol {
                    // Control symbols are a single byte, even in ignorable
                    // destinations. Never skip the destination itself.
                    b'\\' | b'{' | b'}' | b'*' | b'~' | b'-' | b'_' | b':' | b'|' => rest = after,
                    b'\'' => return Err(Denial::Obfuscation),
                    b'a'..=b'z' | b'A'..=b'Z' => {
                        words = words.checked_sub(1).ok_or(Denial::ControlWordLimit)?;
                        rest = control(rest, &mut word, &mut binary)?;
                    }
                    _ => return Err(Denial::MalformedRtf),
                }
            }
            b' '..=b'~' | b'\r' | b'\n' | b'\t' => {}
            _ => return Err(Denial::Obfuscation),
        }
    }
    Err(Denial::MalformedRtf)
}

fn control<'a>(
    input: &'a [u8],
    word: &mut Vec<u8>,
    binary: &mut usize,
) -> Result<&'a [u8], Denial> {
    word.clear();
    for &byte in input.iter().take_while(|b| b.is_ascii_alphabetic()) {
        if word.len() >= WORD_BYTES {
            return Err(Denial::MalformedRtf);
        }
        word.push(byte.to_ascii_lowercase());
    }
    let tail = input.get(word.len()..).ok_or(Denial::MalformedRtf)?;
    match word.as_slice() {
        // Include object modifiers and destinations even without an enclosing object.
        [b'o', b'b', b'j', ..] => return Err(Denial::EmbeddedObject),
        b"fldinst" => return Err(Denial::FieldInstruction),
        b"dde" | b"ddeauto" => return Err(Denial::Dde),
        b"hyperlink" => return hyperlink(tail),
        b"rtf" => return Err(Denial::MalformedRtf),
        _ => {}
    }

    // Some readers discard CR/LF before tokenization. Refuse a split
    // sensitive name without rejecting ordinary lines following e.g. \par.
    if matches!(tail.first(), Some(b'\r' | b'\n')) && split_sensitive_word(input, word) {
        return Err(Denial::Obfuscation);
    }
    let (number, rest) = parameter(tail)?;
    if word != b"bin" {
        if !number.is_empty() && number.parse::<i32>().is_err() {
            return Err(Denial::MalformedRtf);
        }
        return Ok(rest);
    }
    // Only canonical syntax may turn off tokenization. Consume exactly one
    // delimiter space, then the declared bytes, including any braces or NULs.
    if number.starts_with('-') || number.is_empty() || !input.starts_with(b"bin") {
        return Err(Denial::MalformedRtf);
    }
    let size = number.parse::<usize>().map_err(|_| Denial::BinaryLimit)?;
    *binary = binary.checked_sub(size).ok_or(Denial::BinaryLimit)?;
    rest.strip_prefix(b" ")
        .and_then(|data| data.get(size..))
        .ok_or(Denial::MalformedRtf)
}

fn split_sensitive_word(input: &[u8], prefix: &[u8]) -> bool {
    let joined = input
        .iter()
        .filter(|&&b| !matches!(b, b'\r' | b'\n'))
        .map(u8::to_ascii_lowercase);
    [b"obj".as_slice(), b"fldinst", b"dde", b"hyperlink", b"bin"]
        .iter()
        .any(|name| {
            name.starts_with(prefix) && joined.clone().take(name.len()).eq(name.iter().copied())
        })
}

// RTF numeric parameters have at most ten decimal digits plus an optional minus.
fn parameter(tail: &[u8]) -> Result<(&str, &[u8]), Denial> {
    let negative = tail.starts_with(b"-");
    let digits = tail.strip_prefix(b"-").unwrap_or(tail);
    let count = digits
        .iter()
        .take(11)
        .take_while(|b| b.is_ascii_digit())
        .count();
    if count > 10 || (negative && count == 0) {
        return Err(Denial::MalformedRtf);
    }
    let length = count
        .checked_add(usize::from(negative))
        .ok_or(Denial::MalformedRtf)?;
    let (number, rest) = tail.split_at_checked(length).ok_or(Denial::MalformedRtf)?;
    let number = std::str::from_utf8(number).map_err(|_| Denial::MalformedRtf)?;
    Ok((number, rest))
}

// A direct hyperlink must have one literal target through the end of its
// group. No switches, concatenated groups, escapes or field evaluation.
fn hyperlink(input: &[u8]) -> Result<&[u8], Denial> {
    let end = input
        .iter()
        .position(|&b| b == b'}')
        .ok_or(Denial::MalformedRtf)?;
    let (value, tail) = input.split_at_checked(end).ok_or(Denial::MalformedRtf)?;
    let value = std::str::from_utf8(value).map_err(|_| Denial::UnsafeHyperlink)?;
    let target = value.trim_matches(' ');
    let raw = if let Some(quoted) = target.strip_prefix('"') {
        quoted.strip_suffix('"').ok_or(Denial::UnsafeHyperlink)?
    } else {
        target
    };
    if raw.len() > MAX_URL_BYTES
        || !raw.bytes().all(|b| b.is_ascii_graphic())
        || raw.contains(['\\', '"', '<', '>', '^', '`', '{', '|', '}'])
    {
        return Err(Denial::UnsafeHyperlink);
    }
    let (scheme, rest) = raw.split_once("://").ok_or(Denial::UnsafeHyperlink)?;
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .ok_or(Denial::UnsafeHyperlink)?;
    if !scheme.eq_ignore_ascii_case("https")
        || authority.is_empty()
        || authority.contains(['@', '%'])
        || authority.ends_with(':')
    {
        return Err(Denial::UnsafeHyperlink);
    }
    // Permit escapes for printable ASCII other than backslash. Never
    // feed decoded bytes back into either the RTF or URL tokenizer.
    for escape in raw.split('%').skip(1) {
        let pair = escape.get(..2).ok_or(Denial::UnsafeHyperlink)?;
        let byte = u8::from_str_radix(pair, 16).map_err(|_| Denial::UnsafeHyperlink)?;
        if !(b' '..=b'~').contains(&byte) || byte == b'\\' {
            return Err(Denial::UnsafeHyperlink);
        }
    }
    // reqwest re-exports url::Url. HTTPS uses the url::Host::parse special
    // host parser. Compare before and after to reject legacy IPv4 spellings.
    let url = Url::parse(raw).map_err(|_| Denial::UnsafeHyperlink)?;
    let host = url.host_str().ok_or(Denial::UnsafeHyperlink)?;
    if !host.starts_with('[') {
        let original = authority
            .split_once(':')
            .map_or(authority, |(name, _)| name);
        if !host.eq_ignore_ascii_case(original)
            || host.len() > 253
            || host.split('.').any(|label| {
                !(1..=63).contains(&label.len())
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(Denial::UnsafeHyperlink);
        }
    }
    Ok(tail)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        max_bytes: MAX_BYTES,
        max_depth: MAX_DEPTH,
        max_control_words: MAX_CONTROL_WORDS,
        max_bin_bytes: MAX_BIN_BYTES,
    };

    #[test]
    fn checks_each_limit_before_reading_the_attachment() {
        let invalid_limits: [fn(usize) -> usize; 3] = [|_| 0, |max| max + 1, |_| usize::MAX];
        for invalid in invalid_limits {
            for limits in [
                Limits {
                    max_bytes: invalid(MAX_BYTES),
                    ..LIMITS
                },
                Limits {
                    max_depth: invalid(MAX_DEPTH),
                    ..LIMITS
                },
                Limits {
                    max_control_words: invalid(MAX_CONTROL_WORDS),
                    ..LIMITS
                },
                Limits {
                    max_bin_bytes: invalid(MAX_BIN_BYTES),
                    ..LIMITS
                },
            ] {
                assert_eq!(inspect(b"\xff", limits), Err(Denial::InvalidLimits));
            }
        }
    }

    #[test]
    fn counts_the_root_header_and_original_bytes_but_not_escaped_syntax() {
        let bytes = br"{\rtf1 \{\\object\}\~\*\-\_}";
        let limits = Limits {
            max_bytes: bytes.len(),
            max_depth: 1,
            max_control_words: 1,
            ..LIMITS
        };
        assert_eq!(inspect(bytes, limits), Ok(()));
        assert_eq!(inspect(br"{\rtf1 {\b}}", limits), Err(Denial::DepthLimit));
        assert_eq!(
            inspect(br"{\rtf1\ansi}", limits),
            Err(Denial::ControlWordLimit)
        );
        assert_eq!(
            inspect(
                bytes,
                Limits {
                    max_bytes: bytes.len() - 1,
                    ..limits
                }
            ),
            Err(Denial::ByteLimit)
        );
        assert_eq!(
            inspect(
                b"{\\rtf1}\r\n",
                Limits {
                    max_bytes: 7,
                    ..limits
                }
            ),
            Err(Denial::ByteLimit)
        );
    }

    #[test]
    fn budgets_are_shared_across_siblings_and_ignorable_groups() {
        let bytes = br"{\rtf1\ansi{\*\unknown\b1 text}{\u-101?}\par}";
        let limits = Limits {
            max_depth: 2,
            max_control_words: 6,
            ..LIMITS
        };
        assert_eq!(inspect(bytes, limits), Ok(()));
        assert_eq!(
            inspect(
                bytes,
                Limits {
                    max_control_words: 5,
                    ..limits
                }
            ),
            Err(Denial::ControlWordLimit)
        );
        for depth in [MAX_DEPTH, MAX_DEPTH + 1] {
            let input = format!(r"{{\rtf1{}{}", "{".repeat(depth - 1), "}".repeat(depth));
            let expected = if depth == MAX_DEPTH {
                Ok(())
            } else {
                Err(Denial::DepthLimit)
            };
            assert_eq!(inspect(input.as_bytes(), LIMITS), expected);
        }
    }

    #[test]
    fn refuses_objects_and_field_instructions_even_in_ignored_destinations() {
        for word in [
            "object", "OBJDATA", "ObjOcx", "oBjClAsS", "objemb", "objlink",
        ] {
            let input = format!(r"{{\rtf1{{\*\ignored{{\{word}1 x}}}}}}");
            assert_eq!(
                inspect(input.as_bytes(), LIMITS),
                Err(Denial::EmbeddedObject)
            );
        }
        for input in [br"{\rtf1\dde x}".as_slice(), br"{\rtf1{\*\DdEaUtO0 x}}"] {
            assert_eq!(inspect(input, LIMITS), Err(Denial::Dde));
        }
        assert_eq!(
            inspect(
                br#"{\rtf1{\field{\*\FlDiNsT HYPERLINK "https://example.test/"}}}"#,
                LIMITS
            ),
            Err(Denial::FieldInstruction)
        );
    }

    #[test]
    fn meets_the_control_word_ceiling_without_allocating_per_word() {
        let mut input = String::from(r"{\rtf1");
        input.push_str(&r"\b".repeat(MAX_CONTROL_WORDS - 1));
        input.push('}');
        assert_eq!(inspect(input.as_bytes(), LIMITS), Ok(()));
        input.pop();
        input.push_str(r"\b}");
        assert_eq!(
            inspect(input.as_bytes(), LIMITS),
            Err(Denial::ControlWordLimit)
        );
    }

    #[test]
    fn refuses_hex_escapes_and_split_controls() {
        for input in [
            br"{\rtf1 \'5cobject}".as_slice(),
            br"{\rtf1 \o\'62ject}",
            br"{\rtf1 \fld\'69nst}",
            br"{\rtf1 \'xx}",
            br"{\rtf1 \'}",
            b"{\\rtf1 \\d\r\nde}",
            b"{\\rtf1 \\fl\rd\nin\r\nst}",
            b"{\\rtf1 \\f\0ldinst}",
            b"{\\rtf1 \x0c}",
        ] {
            assert_eq!(inspect(input, LIMITS), Err(Denial::Obfuscation));
        }
    }

    #[test]
    fn requires_one_complete_root_and_well_formed_controls() {
        for input in [
            b"".as_slice(),
            b"{}",
            br"{\rtf}",
            br"{\rtf12}",
            br"{\rtf1{\rtf1}}",
            br"{\rtf1",
            br"{\rtf1{a}",
            br"{\rtf1}}",
            br"{\rtf1\}",
            br"{\rtf1}{}",
            br"{\rtf1}x",
            br"{\rtf1\",
            br"{\rtf1\b-}",
            br"{\rtf1\fs2147483648}",
            br"{\rtf1\abcdefghijklmnopqrstuvwxyzabcdefg}",
        ] {
            assert_eq!(inspect(input, LIMITS), Err(Denial::MalformedRtf));
        }
        assert_eq!(inspect(b"{\\rtf1\\ansi\r\n{\\b text}}\r\n", LIMITS), Ok(()));
        assert_eq!(
            inspect(b"{\\rtf1\\ansi\r\nFirst\\par\r\nSecond}", LIMITS),
            Ok(())
        );
    }

    #[test]
    fn binary_data_is_opaque_only_within_its_exact_declared_length() {
        let input = b"{\\rtf1{\\bin4 }\0\\{}\\bin2 \xffx}";
        let limits = Limits {
            max_bin_bytes: 6,
            ..LIMITS
        };
        assert_eq!(inspect(input, limits), Ok(()));
        assert_eq!(
            inspect(
                input,
                Limits {
                    max_bin_bytes: 5,
                    ..limits
                }
            ),
            Err(Denial::BinaryLimit)
        );
        assert_eq!(inspect(br"{\rtf1\bin7 }", limits), Err(Denial::BinaryLimit));
        assert_eq!(
            inspect(br"{\rtf1\bin1  \object}", limits),
            Err(Denial::EmbeddedObject)
        );
        assert_eq!(inspect(br"{\rtf1\bin0 \dde}", limits), Err(Denial::Dde));
    }

    #[test]
    fn malformed_binary_cannot_hide_a_missing_brace_or_overflow_a_length() {
        for input in [
            br"{\rtf1\bin }".as_slice(),
            br"{\rtf1\bin-1 x}",
            br"{\rtf1\bin+1 x}",
            br"{\rtf1\bin1x}",
            br"{\rtf1\bin1 }",
            br"{\rtf1\bin5 xy}",
            br"{\rtf1\BIN1 x}",
            br"{\rtf1\bin18446744073709551616 }",
        ] {
            assert_eq!(inspect(input, LIMITS), Err(Denial::MalformedRtf));
        }
        assert_eq!(
            inspect(br"{\rtf1\bin9999999999 }", LIMITS),
            Err(Denial::BinaryLimit)
        );
    }

    #[test]
    fn accepts_only_a_single_literal_https_target_and_resumes_scanning() {
        for input in [
            br#"{\rtf1{\HyPeRlInK "HTTPS://Example.test:443/a%20b?q=x#n" }}"#.as_slice(),
            br"{\rtf1\hyperlink https://192.0.2.1/}",
            br"{\rtf1{\hyperlink https://[2001:db8::1]/}text}",
        ] {
            assert_eq!(inspect(input, LIMITS), Ok(()));
        }
        assert_eq!(
            inspect(br"{\rtf1{\hyperlink https://example.test/}\dde}", LIMITS),
            Err(Denial::Dde)
        );
        for target in [
            "",
            "http://example.test",
            "file:///doc",
            "javascript:x",
            "data:text/plain,x",
            "ms-msdt:x",
            "shell:x",
            "mailto:a@example.test",
            "//example.test",
            "https:///example.test",
            "https://@example.test",
            "https://example.test@other.test",
            "https://0xc0000201/",
            "https://192.0.2.01/",
            "https://192.513/",
            "https://example..test",
            "https://example.test/%",
            "https://example.test/%2Z",
            "https://example.test/%0c",
            "https://example.test/%5C",
            "https://example.test/%EF%B8%8F",
            "https://example.test/\t",
            "https://example.test/\u{3164}",
            r"https://example.test/\object",
            r"https://example.test/{x",
            r"https://example.test/\'5c",
            r#""https://example.test/" "file:///doc""#,
            r#""https://example.test/"#,
        ] {
            let input = format!(r"{{\rtf1\hyperlink {target}}}");
            assert_eq!(
                inspect(input.as_bytes(), LIMITS),
                Err(Denial::UnsafeHyperlink)
            );
        }
    }

    #[test]
    fn errors_have_no_document_or_target_data() {
        let result = inspect(
            br"{\rtf1 confidential.rtf \hyperlink file:///private}",
            LIMITS,
        );
        assert_eq!(format!("{result:?}"), "Err(UnsafeHyperlink)");
    }

    #[test]
    fn every_truncation_of_a_nested_document_fails_closed() {
        let input = br#"{\rtf1{\bin3 }{} }{\hyperlink "https://example.test"}\par}"#;
        assert_eq!(inspect(input, LIMITS), Ok(()));
        for end in 0..input.len() {
            assert!(inspect(&input[..end], LIMITS).is_err());
        }
    }

    #[test]
    fn bounds_the_target_before_url_parsing() {
        let prefix = "https://example.test/";
        let url = format!("{prefix}{}", "a".repeat(MAX_URL_BYTES - prefix.len()));
        let exact = format!(r"{{\rtf1\hyperlink {url}}}");
        let over = format!(r"{{\rtf1\hyperlink {url}a}}");
        assert_eq!(inspect(exact.as_bytes(), LIMITS), Ok(()));
        assert_eq!(
            inspect(over.as_bytes(), LIMITS),
            Err(Denial::UnsafeHyperlink)
        );
    }
}
