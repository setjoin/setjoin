//! Strict preflight for one unfolded MIME field value, without its name or colon.
//! Like the media parser, accept ASCII wire syntax and RFC 2231 UTF-8 or
//! US-ASCII extensions. Neither success nor failure carries header data.
#![forbid(unsafe_code)]

use crate::header_folding_abuse_guard::{validate_unfolded_value, MAX_FIELD_BYTES};

/// Count every assignment, including each continuation separately.
pub const MAX_PARAMETERS: usize = 64;
/// Base attribute name, excluding RFC 2231 suffixes.
pub const MAX_NAME_BYTES: usize = 64;
pub const MAX_SEGMENTS: usize = 16;
/// Wire bytes per numbered segment, including escapes and any charset prefix.
pub const MAX_SEGMENT_BYTES: usize = 1024;
/// Limit standalone wire values and each fully assembled value.
pub const MAX_VALUE_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    FieldTooLarge,
    TooManyParameters,
    NameTooLong,
    SegmentTooLarge,
    ValueTooLarge,
    InvalidSyntax,
    InvalidQuote,
    InvalidContinuation,
    DuplicateParameter,
    InvalidEncoding,
    UnsupportedCharset,
    InvalidValue,
    Allocation,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MIME parameter validation failed ({self:?})")
    }
}

impl std::error::Error for Error {}

/// Require a type/subtype and validate all parameters, including body charset.
pub fn validate_content_type(input: &[u8]) -> Result<(), Error> {
    let (kind, rest) = field(input)?;
    let (major, minor) = kind.split_once('/').ok_or(Error::InvalidSyntax)?;
    if !token(major) || !token(minor) {
        return Err(Error::InvalidSyntax);
    }
    parameters(rest)
}

/// Require a single disposition token and validate all parameters.
pub fn validate_content_disposition(input: &[u8]) -> Result<(), Error> {
    let (kind, rest) = field(input)?;
    if !token(kind) {
        return Err(Error::InvalidSyntax);
    }
    parameters(rest)
}

fn field(input: &[u8]) -> Result<(&str, &str), Error> {
    if input.len() > MAX_FIELD_BYTES {
        return Err(Error::FieldTooLarge);
    }
    if input
        .iter()
        .any(|&b| !b.is_ascii() || (b.is_ascii_control() && b != b'\t'))
    {
        return Err(Error::InvalidValue);
    }
    let text = std::str::from_utf8(input).map_err(|_| Error::InvalidValue)?;
    let (kind, rest) = text
        .split_at_checked(text.find(';').unwrap_or(text.len()))
        .ok_or(Error::InvalidSyntax)?;
    Ok((kind.trim_ascii(), rest))
}

fn token_char(b: u8) -> bool {
    b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?=".contains(&b)
}

fn token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(token_char)
}

fn attribute_char(b: u8) -> bool {
    token_char(b) && !matches!(b, b'*' | b'\'' | b'%')
}

struct Part<'a> {
    name: &'a str,
    index: Option<usize>,
    encoded: bool,
    value: &'a str,
}

fn parameters(mut rest: &str) -> Result<(), Error> {
    let mut parts = Vec::new();
    while !rest.is_empty() {
        if parts.len() >= MAX_PARAMETERS {
            return Err(Error::TooManyParameters);
        }
        let assignment = rest.strip_prefix(';').ok_or(Error::InvalidSyntax)?;
        let (key, raw) = assignment.split_once('=').ok_or(Error::InvalidSyntax)?;
        let (name, index, encoded) = attribute(key.trim_ascii())?;
        let (value, tail) = take_value(raw.trim_ascii_start(), encoded)?;
        if index.is_some() && value.len() > MAX_SEGMENT_BYTES {
            return Err(Error::SegmentTooLarge);
        }
        if value.len() > MAX_VALUE_BYTES {
            return Err(Error::ValueTooLarge);
        }
        parts.try_reserve(1).map_err(|_| Error::Allocation)?;
        parts.push(Part {
            name,
            index,
            encoded,
            value,
        });
        rest = tail.trim_ascii_start();
    }

    // RFC 2231 allows reordering. Sort borrowed pieces by base name and
    // numeric index, never allocating a table sized by a sender's index.
    parts.sort_unstable_by(|a, b| {
        a.name
            .as_bytes()
            .iter()
            .map(u8::to_ascii_lowercase)
            .cmp(b.name.as_bytes().iter().map(u8::to_ascii_lowercase))
            .then(a.index.cmp(&b.index))
    });
    let mut decoded = Vec::new();
    for group in parts.chunk_by(|a, b| a.name.eq_ignore_ascii_case(b.name)) {
        decoded.clear();
        validate_group(group, &mut decoded)?;
    }
    Ok(())
}

fn attribute(key: &str) -> Result<(&str, Option<usize>, bool), Error> {
    let (name, suffix) = key
        .split_once('*')
        .map_or((key, None), |(n, s)| (n, Some(s)));
    if name.is_empty() || !name.bytes().all(attribute_char) {
        return Err(Error::InvalidSyntax);
    }
    if name.len() > MAX_NAME_BYTES {
        return Err(Error::NameTooLong);
    }
    let Some(suffix) = suffix else {
        return Ok((name, None, false));
    };
    if suffix.is_empty() {
        return Ok((name, None, true));
    }
    let digits = suffix.strip_suffix('*').unwrap_or(suffix);
    if !digits.bytes().all(|b| b.is_ascii_digit()) || (digits.len() > 1 && digits.starts_with('0'))
    {
        return Err(Error::InvalidContinuation);
    }
    let index = digits
        .parse::<usize>()
        .map_err(|_| Error::InvalidContinuation)?;
    if index >= MAX_SEGMENTS {
        return Err(Error::InvalidContinuation);
    }
    Ok((name, Some(index), suffix.ends_with('*')))
}

fn take_value(raw: &str, encoded: bool) -> Result<(&str, &str), Error> {
    if let Some(inner) = raw.strip_prefix('"') {
        if encoded {
            return Err(Error::InvalidEncoding);
        }
        // Keep the escapes in the wire budget. Only the two characters
        // requiring a quoted-pair are admitted by this strict profile.
        let mut bytes = inner.bytes().enumerate();
        while let Some((pos, byte)) = bytes.next() {
            match byte {
                b'"' => {
                    let (value, tail) = inner.split_at_checked(pos).ok_or(Error::InvalidQuote)?;
                    return Ok((value, tail.strip_prefix('"').ok_or(Error::InvalidQuote)?));
                }
                b'\\' if !matches!(bytes.next(), Some((_, b'"' | b'\\'))) => {
                    return Err(Error::InvalidQuote);
                }
                _ => {}
            }
        }
        return Err(Error::InvalidQuote);
    }
    let len = raw.bytes().take_while(|&b| token_char(b)).count();
    if len == 0 {
        return Err(Error::InvalidSyntax);
    }
    raw.split_at_checked(len).ok_or(Error::InvalidSyntax)
}

fn validate_group(parts: &[Part<'_>], decoded: &mut Vec<u8>) -> Result<(), Error> {
    let first = parts.first().ok_or(Error::InvalidSyntax)?;
    if first.index.is_none() && parts.len() != 1 {
        return Err(Error::DuplicateParameter);
    }
    let mut ascii_only = false;
    for (expected, part) in parts.iter().enumerate() {
        if let Some(index) = part.index {
            if index < expected {
                return Err(Error::DuplicateParameter);
            }
            if index != expected || part.value.is_empty() || (part.encoded && !first.encoded) {
                return Err(Error::InvalidContinuation);
            }
        }
        let mut value = part.value;
        if expected == 0 && part.encoded {
            let (charset, rest) = value.split_once('\'').ok_or(Error::InvalidEncoding)?;
            let (language, payload) = rest.split_once('\'').ok_or(Error::InvalidEncoding)?;
            ascii_only = charset.eq_ignore_ascii_case("us-ascii");
            if !ascii_only && !charset.eq_ignore_ascii_case("utf-8") {
                return Err(Error::UnsupportedCharset);
            }
            if !valid_language(language) || payload.is_empty() {
                return Err(Error::InvalidEncoding);
            }
            value = payload;
        }
        append(decoded, value, part.encoded)?;
    }

    // A UTF-8 scalar may straddle segments, but a %HH escape may not.
    if ascii_only && !decoded.is_ascii() {
        return Err(Error::InvalidEncoding);
    }
    let text = std::str::from_utf8(decoded).map_err(|_| Error::InvalidEncoding)?;
    validate_unfolded_value(text).map_err(|_| Error::InvalidValue)?;
    // HTAB is legal on the unfolded wire. The media parser rejects
    // control characters in reconstructed RFC 2231 values.
    if (first.encoded || first.index.is_some()) && text.contains('\t') {
        return Err(Error::InvalidValue);
    }
    if first.name.eq_ignore_ascii_case("charset")
        && (!token(text) || encoding_rs::Encoding::for_label_no_replacement(decoded).is_none())
    {
        return Err(Error::UnsupportedCharset);
    }
    Ok(())
}

fn valid_language(tag: &str) -> bool {
    tag.is_empty()
        || tag.split('-').enumerate().all(|(i, subtag)| {
            (1..=8).contains(&subtag.len())
                && subtag
                    .bytes()
                    .all(|b| b.is_ascii_alphabetic() || (i != 0 && b.is_ascii_digit()))
        })
}

fn append(out: &mut Vec<u8>, value: &str, encoded: bool) -> Result<(), Error> {
    // Neither percent decoding nor quoted-pair removal expands the input.
    out.try_reserve(value.len())
        .map_err(|_| Error::Allocation)?;
    let mut bytes = value.bytes();
    while let Some(b) = bytes.next() {
        if out.len() >= MAX_VALUE_BYTES {
            return Err(Error::ValueTooLarge);
        }
        let byte = match b {
            b'%' if encoded => {
                let hi = hex(bytes.next())?;
                let lo = hex(bytes.next())?;
                (hi << 4) | lo
            }
            _ if encoded && !attribute_char(b) => return Err(Error::InvalidEncoding),
            b'\\' => bytes.next().ok_or(Error::InvalidQuote)?,
            _ => b,
        };
        out.push(byte);
    }
    Ok(())
}

fn hex(byte: Option<u8>) -> Result<u8, Error> {
    byte.and_then(|b| char::from(b).to_digit(16))
        .and_then(|n| u8::try_from(n).ok())
        .ok_or(Error::InvalidEncoding)
}

#[cfg(test)]
mod tests {
    use super::{Error::*, *};
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    #[test]
    fn field_grammar_and_horizontal_whitespace() {
        assert_eq!(
            validate_content_type(b"\tText/Plain \t;\tCHARSET\t= \"UTF-8\"\t"),
            Ok(())
        );
        assert_eq!(validate_content_disposition(b" Inline\t"), Ok(()));
        assert_eq!(
            validate_content_disposition(b"attachment; x=\"one\ttwo\""),
            Ok(())
        );
        for raw in [
            "",
            "/plain",
            "text/",
            "text/ plain",
            "text/a/b",
            "attachment",
            "text/plain;",
        ] {
            assert_eq!(validate_content_type(raw.as_bytes()), Err(InvalidSyntax));
        }
        for raw in [
            "",
            "text/plain",
            "inline x",
            "inline; ;x=y",
            "inline; x=",
            "inline; =x",
            "inline; a b=x",
            "inline;x=a y=b",
            "inline; x=a=b",
            "inline; x=a,b",
        ] {
            assert_eq!(
                validate_content_disposition(raw.as_bytes()),
                Err(InvalidSyntax)
            );
        }
    }

    #[test]
    fn quoted_separators_cannot_hide_a_real_duplicate() {
        let field = br#"attachment; filename="a; filename=\"b\"; c=\\"; size=1"#;
        assert_eq!(validate_content_disposition(field), Ok(()));
        let mut duplicate = field.to_vec();
        duplicate.extend_from_slice(b"; FileName=other");
        assert_eq!(
            validate_content_disposition(&duplicate),
            Err(DuplicateParameter)
        );
        for raw in [
            r#"inline; x="unclosed"#,
            r#"inline; x="ends\"#,
            r#"inline; x="escaped\""#,
            r#"inline; x="bad\q""#,
            r#"inline; x="a"tail"#,
            r#"inline; x="a""b""#,
            r#"inline; x=un\quoted"#,
            r#"inline; x*="utf-8''abc""#,
        ] {
            assert!(validate_content_disposition(raw.as_bytes()).is_err());
        }
    }

    #[test]
    fn duplicates_and_conflicting_representations_fail_in_both_headers() {
        for suffix in [
            "boundary=x; BOUNDARY=x",
            "CharSet=utf-8; charset=us-ascii",
            "filename=x; FILENAME*=utf-8''y",
            "filename*=utf-8''x; FileName*=us-ascii''x",
            "X*0=a; x=b",
            "X*=utf-8''a; x*0*=utf-8''a",
            "x*0*=utf-8''a; X*0=b",
            "x*1=z; X*0=y; x*1=y",
        ] {
            assert_eq!(
                validate_content_type(format!("text/plain; {suffix}").as_bytes()),
                Err(DuplicateParameter)
            );
            assert_eq!(
                validate_content_disposition(format!("inline; {suffix}").as_bytes()),
                Err(DuplicateParameter)
            );
        }
    }

    #[test]
    fn reorder_and_join_before_validating_utf8_and_charset() {
        assert_eq!(
            validate_content_disposition(
                b"attachment; name*1*=%82%ac; size=2; NAME*0*=UtF-8'en-US'%e2; name*2=\" a.txt\""
            ),
            Ok(())
        );
        for value in ["US-ASCII", "iso-8859-1", "windows-1252", "utf-8"] {
            assert_eq!(
                validate_content_type(format!("text/plain;charset={value}").as_bytes()),
                Ok(())
            );
        }
        assert_eq!(
            validate_content_type(b"text/plain; charset*1=8; CHARSET*0=utf-"),
            Ok(())
        );
        assert_eq!(
            validate_content_type(b"text/plain; charset*=us-ascii''utf%2D8"),
            Ok(())
        );
        for suffix in [
            "charset=unknown-label",
            "charset=replacement",
            "charset=\"utf-8 \"",
            "charset=\"\"",
            "charset*0=utf; charset*1=-99",
            "CHARSET*=utf-8''bad%2Dlabel",
            "name*=bogus'en'abc",
            "name*0*=''abc",
        ] {
            assert_eq!(
                validate_content_type(format!("text/plain; {suffix}").as_bytes()),
                Err(UnsupportedCharset)
            );
        }
    }

    #[test]
    fn no_sparse_indices_or_noncanonical_suffixes() {
        for suffix in [
            "*0=a",
            "a**=x",
            "a*00=x",
            "a*01=x",
            "a*+0=x",
            "a*-1=x",
            "a*0**=x",
            "a*0x=x",
            "a*18446744073709551616=x",
            "a*1=x",
            "a*0=x; A*2=z",
            "a*0=x; a*1*=%41",
            "a*0=\"\"; a*1=x",
        ] {
            assert!(validate_content_type(format!("text/plain; {suffix}").as_bytes()).is_err());
        }
    }

    #[test]
    fn percent_escapes_are_local_to_encoded_segments() {
        assert_eq!(validate_content_disposition(b"inline; name=100%"), Ok(()));
        for suffix in [
            "x*=utf-8",
            "x*=utf-8'en",
            "x*=utf-8''",
            "x*=utf-8'en--GB'x",
            "x*=utf-8'en_US'x",
            "x*=utf-8''a'b",
            "x*=utf-8''a*b",
            "x*=utf-8''%",
            "x*=utf-8''%0",
            "x*=utf-8''%gg",
            "x*=utf-8''%+a",
            "x*=us-ascii''%c3%a9",
            "x*=utf-8''%ff",
            "x*=utf-8''%c0%80",
            "x*0*=utf-8''%c; x*1*=3%a9",
            "x*0*=utf-8''a; x*1*=utf-8''b",
        ] {
            assert_eq!(
                validate_content_disposition(format!("inline; {suffix}").as_bytes()),
                Err(InvalidEncoding)
            );
        }
    }

    #[test]
    fn controls_and_invisibles_are_rejected_even_across_segments() {
        for c in ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}').chain([
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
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
            if c != '\t' {
                let plain = format!("inline; x=\"a{c}b\"");
                assert_eq!(
                    validate_content_disposition(plain.as_bytes()),
                    Err(InvalidValue)
                );
            }
            let mut bytes = [0; 4];
            let encoded = c.encode_utf8(&mut bytes).as_bytes();
            let mut field = format!("inline; x*0*=utf-8''a%{:02X}; X*1*=", encoded[0]);
            for byte in &encoded[1..] {
                field.push_str(&format!("%{byte:02X}"));
            }
            field.push('b');
            assert_eq!(
                validate_content_disposition(field.as_bytes()),
                Err(InvalidValue)
            );
        }
        assert_eq!(
            validate_content_type(b"text/plain\r\n ; x=y"),
            Err(InvalidValue)
        );
        assert_eq!(
            validate_content_disposition(b"inline; x=\"\xff\""),
            Err(InvalidValue)
        );
    }

    #[test]
    fn inclusive_limits_charge_wire_bytes_and_every_assignment() {
        let mut field = "inline".to_owned();
        field.push_str(&" ".repeat(MAX_FIELD_BYTES - field.len()));
        assert_eq!(validate_content_disposition(field.as_bytes()), Ok(()));
        field.push(' ');
        assert_eq!(
            validate_content_disposition(field.as_bytes()),
            Err(FieldTooLarge)
        );

        let mut field = "inline".to_owned();
        for i in 0..MAX_SEGMENTS {
            field.push_str(&format!("; x*{i}=a"));
        }
        assert_eq!(validate_content_disposition(field.as_bytes()), Ok(()));
        let too_many = format!("{field}; x*{MAX_SEGMENTS}=a");
        assert_eq!(
            validate_content_disposition(too_many.as_bytes()),
            Err(InvalidContinuation)
        );
        for i in MAX_SEGMENTS..MAX_PARAMETERS {
            field.push_str(&format!("; x{i}=a"));
        }
        assert_eq!(validate_content_disposition(field.as_bytes()), Ok(()));
        field.push_str("; y=b");
        assert_eq!(
            validate_content_disposition(field.as_bytes()),
            Err(TooManyParameters)
        );

        let name = "x".repeat(MAX_NAME_BYTES);
        assert_eq!(
            validate_content_type(format!("a/b; {name}=z").as_bytes()),
            Ok(())
        );
        assert_eq!(
            validate_content_type(format!("a/b; {name}x=z").as_bytes()),
            Err(NameTooLong)
        );
    }

    #[test]
    fn limit_values_before_and_after_decoding() {
        let mut single = format!("a/b; x={}", "a".repeat(MAX_VALUE_BYTES));
        assert_eq!(validate_content_type(single.as_bytes()), Ok(()));
        single.push('a');
        assert_eq!(validate_content_type(single.as_bytes()), Err(ValueTooLarge));

        let mut segment = format!(
            "a/b; x*0*=utf-8''{}",
            "%41".repeat((MAX_SEGMENT_BYTES - 7) / 3)
        );
        assert_eq!(validate_content_type(segment.as_bytes()), Ok(()));
        segment.push('a');
        assert_eq!(
            validate_content_type(segment.as_bytes()),
            Err(SegmentTooLarge)
        );

        let mut joined = "a/b".to_owned();
        for i in 0..MAX_VALUE_BYTES / MAX_SEGMENT_BYTES {
            joined.push_str(&format!("; x*{i}={}", "a".repeat(MAX_SEGMENT_BYTES)));
        }
        assert_eq!(validate_content_type(joined.as_bytes()), Ok(()));
        joined.push_str("; x*4=b");
        assert_eq!(validate_content_type(joined.as_bytes()), Err(ValueTooLarge));
    }

    #[test]
    fn errors_do_not_retain_or_print_header_data() {
        let result = validate_content_disposition(
            b"attachment; private-marker*=private-label''private-value",
        );
        let error = result.unwrap_err();
        assert_eq!(error, UnsupportedCharset);
        assert!(!format!("{result:?} {error}").contains("private"));
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_0000_0061),
            ..ProptestConfig::default()
        })]

        #[test]
        fn admitted_values_are_accepted_by_the_media_parser(
            raw in proptest::collection::vec(any::<u8>(), 0..512),
            params in r"[A-Za-z0-9%*;'= \\]{0,80}",
        ) {
            let _ = validate_content_type(&raw);
            let _ = validate_content_disposition(&raw);
            let input = format!("text/plain; x={params}");
            if validate_content_type(input.as_bytes()).is_ok() {
                prop_assert!(crate::parse_media_type(input.as_bytes()).is_ok());
            }
            let input = format!("attachment; x=\"{params}\"");
            if validate_content_disposition(input.as_bytes()).is_ok() {
                prop_assert!(crate::parse_content_disposition(input.as_bytes()).is_ok());
            }
        }
    }
}
