//! Preflight one unfolded, undecoded MIME field value (after the colon).
//! Accept a plain value, a single extended value or an all-extended series
//! starting at zero. Reject ambiguous representations and nested encodings.
//! Only counts leave the guard. Filename and file type policy still apply.
#![forbid(unsafe_code)]

use crate::content_type_param_guard as mime;
use crate::header_folding_abuse_guard::{validate_unfolded_value, MAX_FIELD_BYTES};

/// Inclusive limits. Both must be positive and at most [Policy::MAX].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Numbered pieces per parameter.
    pub max_segments: usize,
    /// Total UTF-8 bytes across all parameter values in the field.
    pub max_decoded_bytes: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_segments: mime::MAX_SEGMENTS,
        max_decoded_bytes: mime::MAX_VALUE_BYTES,
    };

    fn validate(self) -> Result<(), Error> {
        if !(1..=Self::MAX.max_segments).contains(&self.max_segments)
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

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Report {
    pub assignments: usize,
    pub parameters: usize,
    pub decoded_bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    FieldTooLarge,
    TooManyParameters,
    InvalidSyntax,
    DuplicateParameter,
    InvalidContinuation,
    TooManySegments,
    UnsupportedCharset,
    InvalidEncoding,
    UnsafeValue,
    DecodedBytesLimit,
    Allocation,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RFC 2231 parameter rejected ({self:?})")
    }
}

impl std::error::Error for Error {}

/// Check a Content-Type value, including any explicit charset declaration.
pub fn inspect_content_type(input: &[u8], policy: Policy) -> Result<Report, Error> {
    inspect(input, policy, |kind| {
        kind.split_once('/')
            .is_some_and(|(major, minor)| token(major) && token(minor))
    })
}

/// Check a Content-Disposition value. Reject duplicate fields upstream.
pub fn inspect_content_disposition(input: &[u8], policy: Policy) -> Result<Report, Error> {
    inspect(input, policy, token)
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

fn inspect(input: &[u8], policy: Policy, valid_kind: fn(&str) -> bool) -> Result<Report, Error> {
    policy.validate()?;
    if input.len() > MAX_FIELD_BYTES {
        return Err(Error::FieldTooLarge);
    }
    // Never consume a path separator as a quoted-pair escape. With escapes
    // excluded, a semicolon splits assignments only outside double quotes.
    if input
        .iter()
        .any(|&b| !b.is_ascii() || b == b'\\' || (b.is_ascii_control() && b != b'\t'))
    {
        return Err(Error::UnsafeValue);
    }
    let field = std::str::from_utf8(input).map_err(|_| Error::InvalidSyntax)?;
    let mut quoted = false;
    let mut items = field.split(|c| {
        if c == '"' {
            quoted = !quoted;
        }
        c == ';' && !quoted
    });
    if !items
        .next()
        .is_some_and(|kind| valid_kind(kind.trim_ascii()))
    {
        return Err(Error::InvalidSyntax);
    }
    let mut parts = Vec::new();
    for item in items {
        if parts.len() >= mime::MAX_PARAMETERS {
            return Err(Error::TooManyParameters);
        }
        let part = parse_part(item, policy.max_segments)?;
        parts.try_reserve(1).map_err(|_| Error::Allocation)?;
        parts.push(part);
    }

    // Sort borrowed pieces numerically within each case-insensitive name.
    // A sender's index never determines an allocation or a loop bound.
    parts.sort_unstable_by(|a, b| {
        a.name
            .bytes()
            .map(|b| b.to_ascii_lowercase())
            .cmp(b.name.bytes().map(|b| b.to_ascii_lowercase()))
            .then(a.index.cmp(&b.index))
    });
    let mut report = Report {
        assignments: parts.len(),
        ..Report::default()
    };
    let mut decoded = Vec::new();
    let mut saw_filename = false;
    for group in parts.chunk_by(|a, b| a.name.eq_ignore_ascii_case(b.name)) {
        let (first, rest) = group.split_first().ok_or(Error::InvalidSyntax)?;
        if first.name.eq_ignore_ascii_case("filename") || first.name.eq_ignore_ascii_case("name") {
            if saw_filename {
                return Err(Error::DuplicateParameter);
            }
            saw_filename = true;
        }
        let remaining = policy
            .max_decoded_bytes
            .checked_sub(report.decoded_bytes)
            .ok_or(Error::DecodedBytesLimit)?;
        decoded.clear();
        let value = assemble(first, rest, &mut decoded, remaining)?;
        validate_value(value)?;
        if first.name.eq_ignore_ascii_case("charset") {
            charset(value)?;
        }
        report.decoded_bytes = report
            .decoded_bytes
            .checked_add(value.len())
            .ok_or(Error::DecodedBytesLimit)?;
        report.parameters = report
            .parameters
            .checked_add(1)
            .ok_or(Error::TooManyParameters)?;
    }
    Ok(report)
}

struct Part<'a> {
    name: &'a str,
    index: Option<usize>,
    extended: bool,
    value: &'a str,
}

fn parse_part(item: &str, max_segments: usize) -> Result<Part<'_>, Error> {
    let (key, raw) = item.split_once('=').ok_or(Error::InvalidSyntax)?;
    let key = key.trim_ascii();
    let (name, suffix) = key
        .split_once('*')
        .map_or((key, None), |(n, s)| (n, Some(s)));
    if name.is_empty() || name.len() > mime::MAX_NAME_BYTES || !name.bytes().all(attribute_char) {
        return Err(Error::InvalidSyntax);
    }
    let index = match suffix {
        None | Some("") => None,
        Some(s) => {
            let digits = s.strip_suffix('*').ok_or(Error::InvalidContinuation)?;
            if !digits.bytes().all(|b| b.is_ascii_digit())
                || (digits.len() > 1 && digits.starts_with('0'))
            {
                return Err(Error::InvalidContinuation);
            }
            let n = digits
                .parse::<usize>()
                .map_err(|_| Error::InvalidContinuation)?;
            if n >= max_segments {
                return Err(Error::TooManySegments);
            }
            Some(n)
        }
    };
    let raw = raw.trim_ascii();
    let value = if suffix.is_none() && raw.starts_with('"') {
        raw.strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .filter(|s| !s.contains('"'))
            .ok_or(Error::InvalidSyntax)?
    } else if token(raw) {
        raw
    } else {
        return Err(Error::InvalidSyntax);
    };
    if value.is_empty() {
        return Err(Error::InvalidSyntax);
    }
    Ok(Part {
        name,
        index,
        extended: suffix.is_some(),
        value,
    })
}

#[derive(Clone, Copy)]
enum Charset {
    Utf8,
    Ascii,
    Latin1,
}

fn charset(label: &str) -> Result<Charset, Error> {
    if label.eq_ignore_ascii_case("utf-8") {
        Ok(Charset::Utf8)
    } else if label.eq_ignore_ascii_case("us-ascii") {
        Ok(Charset::Ascii)
    } else if label.eq_ignore_ascii_case("iso-8859-1") {
        Ok(Charset::Latin1)
    } else {
        Err(Error::UnsupportedCharset)
    }
}

fn prefix(value: &str) -> Result<(Charset, &str), Error> {
    let (label, rest) = value.split_once('\'').ok_or(Error::InvalidEncoding)?;
    let (language, payload) = rest.split_once('\'').ok_or(Error::InvalidEncoding)?;
    if payload.is_empty()
        || (!language.is_empty()
            && !language.split('-').enumerate().all(|(i, part)| {
                (1..=8).contains(&part.len())
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphabetic() || (i != 0 && b.is_ascii_digit()))
            }))
    {
        return Err(Error::InvalidEncoding);
    }
    Ok((charset(label)?, payload))
}

fn assemble<'a>(
    first: &Part<'a>,
    rest: &[Part<'a>],
    decoded: &'a mut Vec<u8>,
    limit: usize,
) -> Result<&'a str, Error> {
    match first.index {
        None if !rest.is_empty() => return Err(Error::DuplicateParameter),
        None if !first.extended => {
            if first.value.len() > limit {
                return Err(Error::DecodedBytesLimit);
            }
            return Ok(first.value);
        }
        None => {}
        Some(0) if !rest.is_empty() => {
            for (expected, part) in (1..).zip(rest) {
                let index = part.index.ok_or(Error::DuplicateParameter)?;
                if index < expected {
                    return Err(Error::DuplicateParameter);
                }
                if index != expected {
                    return Err(Error::InvalidContinuation);
                }
            }
        }
        // A single extended assignment uses name*, never a lone name*0*.
        Some(_) => return Err(Error::InvalidContinuation),
    }
    let (encoding, payload) = prefix(first.value)?;
    append(decoded, payload, encoding, limit)?;
    for part in rest {
        append(decoded, part.value, encoding, limit)?;
    }
    // A UTF-8 scalar can cross a segment boundary. A %HH triplet cannot.
    std::str::from_utf8(decoded).map_err(|_| Error::InvalidEncoding)
}

fn hex(byte: Option<u8>) -> Result<u8, Error> {
    byte.and_then(|b| char::from(b).to_digit(16))
        .and_then(|n| u8::try_from(n).ok())
        .ok_or(Error::InvalidEncoding)
}

fn append(out: &mut Vec<u8>, payload: &str, encoding: Charset, limit: usize) -> Result<(), Error> {
    let mut bytes = payload.bytes();
    while let Some(b) = bytes.next() {
        let byte = match b {
            b'%' => (hex(bytes.next())? << 4) | hex(bytes.next())?,
            _ if attribute_char(b) => b,
            _ => return Err(Error::InvalidEncoding),
        };
        // Direct Latin-1 mapping preserves C1 controls for rejection.
        let mut scratch = [0; 4];
        let octets = match encoding {
            Charset::Ascii if !byte.is_ascii() => return Err(Error::InvalidEncoding),
            Charset::Latin1 => char::from(byte).encode_utf8(&mut scratch).as_bytes(),
            _ => std::slice::from_ref(&byte),
        };
        if out
            .len()
            .checked_add(octets.len())
            .is_none_or(|n| n > limit)
        {
            return Err(Error::DecodedBytesLimit);
        }
        out.try_reserve(octets.len())
            .map_err(|_| Error::Allocation)?;
        out.extend_from_slice(octets);
    }
    Ok(())
}

fn validate_value(value: &str) -> Result<(), Error> {
    validate_unfolded_value(value).map_err(|_| Error::UnsafeValue)?;
    // Refuse apparent RFC 2047 words and residual escapes even when their
    // delimiters came from different segments. Never decode a second time.
    if value.contains("=?")
        || value.as_bytes().windows(3).any(
            |w| matches!(w, [b'%', hi, lo] if hi.is_ascii_hexdigit() && lo.is_ascii_hexdigit()),
        )
        || value.chars().any(|c| {
            (c.is_whitespace() && c != ' ')
                || matches!(
                    c,
                    '/' | '\\'
                        | ':'
                        | '"'
                        | '\u{2044}'
                        | '\u{2215}'
                        | '\u{2216}'
                        | '\u{29f5}'
                        | '\u{29f8}'
                        | '\u{fe68}'
                        | '\u{ff0f}'
                        | '\u{ff3c}'
                )
        })
    {
        return Err(Error::UnsafeValue);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Error::*, *};
    use proptest::{prelude::*, test_runner::RngSeed};
    use std::fmt::Write;

    fn disposition(field: &str) -> Result<Report, Error> {
        inspect_content_disposition(field.as_bytes(), Policy::default())
    }

    fn escaped(bytes: &[u8]) -> String {
        let mut wire = String::new();
        for byte in bytes {
            write!(wire, "%{byte:02X}").unwrap();
        }
        wire
    }

    #[test]
    fn assembles_by_numeric_index_before_utf8_validation() {
        assert_eq!(
            disposition("\tattachment;\tFileName*1*=%a9%20; size=12; FILENAME*0*=UtF-8'en-US'caf%C3; filename*2*=Q1.pdf"),
            Ok(Report { assignments: 4, parameters: 2, decoded_bytes: "café Q1.pdf".len() + 2 })
        );
        let mut field = String::from("text/plain");
        for i in (0..Policy::MAX.max_segments).rev() {
            let part = match i {
                0 => "UTF-8''a",
                9 => "%E2",
                10 => "%82",
                11 => "%AC",
                _ => "a",
            };
            write!(field, "; x*{i}*={part}").unwrap();
        }
        assert_eq!(
            inspect_content_type(field.as_bytes(), Policy::MAX),
            Ok(Report {
                assignments: Policy::MAX.max_segments,
                parameters: 1,
                decoded_bytes: Policy::MAX.max_segments
            })
        );
    }

    #[test]
    fn field_grammar_keeps_quoted_separators_and_wire_tabs() {
        assert_eq!(disposition(" Inline\t"), Ok(Report::default()));
        assert_eq!(
            inspect_content_type(
                b"text/plain\t;\tname = \"a; b=c\"; charset = US-ASCII",
                Policy::MAX
            ),
            Ok(Report {
                assignments: 2,
                parameters: 2,
                decoded_bytes: 14
            })
        );
        assert!(inspect_content_type(b"inline; name=x", Policy::MAX).is_err());
        assert!(inspect_content_type(b"text/plain; charset=windows-1252", Policy::MAX).is_err());
        assert!(inspect_content_disposition(b"inline; x=\xff", Policy::MAX).is_err());
        for field in [
            "",
            "text/plain",
            "inline;",
            "inline; =a",
            "inline; x=",
            "inline; x=\"\"",
            "inline; x=y z",
            "inline; x=\"a\"tail",
            "inline; x=\"a\"\"b\"",
            "inline; x=\"bad; x=y",
            "inline; x*=\"UTF-8''a\"",
            "inline; n%61me=a",
            "inline; x=a\r\n\t; y=b",
            "inline; x=\x0ca",
            "inline; x=\"a\tb\"",
        ] {
            assert!(disposition(field).is_err());
        }
    }

    #[test]
    fn no_alias_precedence_or_sparse_noncanonical_indices() {
        for suffix in [
            "x=a; X=a",
            "x*=utf-8''a; X*=utf-8''a",
            "filename=a; FILENAME*=utf-8''a",
            "name*=utf-8''a; Filename=b",
            "x*0*=utf-8''a; X=b; x*1*=c",
            "x*1*=b; X*=utf-8''a; x*0*=utf-8''a",
            "x*0*=utf-8''a; X*0*=utf-8''a",
            "x*0*=utf-8''a; X*1*=b; x*1*=c",
        ] {
            assert_eq!(
                disposition(&format!("inline; {suffix}")),
                Err(DuplicateParameter)
            );
        }
        for suffix in [
            "x*0*=utf-8''a",
            "x*1*=utf-8''a; x*2*=b",
            "x*0*=utf-8''a; x*2*=b",
            "x*0*=utf-8''a; x*1=b",
            "x*0=a; x*1*=b",
            "x*0=a; x*1=b",
            "x*00*=utf-8''a; x*1*=b",
            "x*0*=utf-8''a; x*01*=b",
            "x*+0*=utf-8''a; x*1*=b",
            "x*-1*=a",
            "x**=b",
            "x*0**=a",
            "x*999999999999999999999999999999999999999999*=b",
        ] {
            assert!(disposition(&format!("inline; {suffix}")).is_err());
        }
    }

    #[test]
    fn strict_charset_language_and_segment_local_escapes() {
        for (wire, expected) in [
            ("iSo-8859-1'fr'caf%E9", "café"),
            ("US-ascii''a+b%20%25", "a+b %"),
            ("utf-8'zh-Hant'%E6%96%87", "文"),
        ] {
            let item = format!("x*={wire}");
            let part = parse_part(&item, 1).unwrap();
            let mut decoded = Vec::new();
            assert_eq!(
                assemble(&part, &[], &mut decoded, expected.len()),
                Ok(expected)
            );
        }
        for label in [
            "",
            "utf8",
            "ascii",
            "utf-16",
            "latin1",
            "windows-1252",
            "utf-8x",
        ] {
            assert_eq!(
                disposition(&format!("inline; x*={label}''ok")),
                Err(UnsupportedCharset)
            );
        }
        for wire in [
            "no-prefix",
            "utf-8'abc",
            "utf-8''",
            "utf-8'en--US'x",
            "utf-8'0'x",
            "utf-8'en'one'two",
            "utf-8''%",
            "utf-8''%A",
            "utf-8''%+1",
            "utf-8''%g0",
            "utf-8''%0x",
            "utf-8''%FF",
            "utf-8''%C0%AF",
            "utf-8''%ED%A0%80",
            "utf-8''%E2%82",
            "us-ascii''%80",
            "us-ascii''%C3%A9",
        ] {
            assert!(disposition(&format!("inline; x*={wire}")).is_err());
        }
        for field in [
            "inline; x*0*=utf-8''%c; x*1*=3%A9",
            "inline; x*0*=utf-8''a; x*1*=utf-8''b",
            "inline; x*0*=us-ascii''a; x*1*=%FF",
        ] {
            assert_eq!(disposition(field), Err(InvalidEncoding));
        }
    }

    #[test]
    fn no_nested_decoding_or_path_separators() {
        for suffix in [
            "x=\"=?utf-8?Q?ok?=\"",
            "x*=utf-8''%3D%3Futf-8%3FQ%3Fok%3F%3D",
            "x*1*=%3Futf-8%3FB%3FYQ%3D%3D%3F%3D; X*0*=utf-8''%3d",
            "x*=utf-8''%252F",
            "x*0*=utf-8''%25; x*2*=d; X*1*=0",
            "x=\"%00\"",
            "x=\"dir/file\"",
            r#"x="dir\file""#,
            "x*=us-ascii''a%2fb",
            "x*=iso-8859-1''%5C",
            "x*=utf-8''c%3Afile",
            "x*=utf-8''%EF%BC%8F",
            "x*1*=%88%95; x*0*=utf-8''%E2",
        ] {
            assert_eq!(disposition(&format!("inline; {suffix}")), Err(UnsafeValue));
        }
        assert!(disposition("inline; a=\"=\"; b=\"?\"; c=50%").is_ok());
    }

    #[test]
    fn controls_blanks_and_invisible_scalars_fail_even_across_segments() {
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}',
                '\u{ad}',
                '\u{34f}',
                '\u{61c}',
                '\u{115f}',
                '\u{1160}',
                '\u{180e}',
                '\u{200b}',
                '\u{200d}',
                '\u{200f}',
                '\u{2028}',
                '\u{202e}',
                '\u{205f}',
                '\u{2066}',
                '\u{2069}',
                '\u{2800}',
                '\u{3000}',
                '\u{3164}',
                '\u{feff}',
                '\u{ffa0}',
                '\u{e0001}',
            ])
        {
            let mut buf = [0; 4];
            let bytes = c.encode_utf8(&mut buf).as_bytes();
            let (head, tail) = bytes.split_at(1);
            let field = format!(
                "inline; x*0*=utf-8''a{}; x*1*={}b",
                escaped(head),
                escaped(tail)
            );
            assert_eq!(disposition(&field), Err(UnsafeValue));
        }
        for b in 0x80..=0x9f {
            assert_eq!(
                disposition(&format!("inline; x*=iso-8859-1''%{b:X}")),
                Err(UnsafeValue)
            );
        }
    }

    #[test]
    fn rejects_invalid_limits_before_input_and_charges_final_utf8_bytes() {
        for n in [0, Policy::MAX.max_segments + 1, usize::MAX] {
            let policy = Policy {
                max_segments: n,
                ..Policy::MAX
            };
            assert_eq!(
                inspect_content_disposition(b"\0", policy),
                Err(InvalidPolicy)
            );
        }
        for n in [0, Policy::MAX.max_decoded_bytes + 1, usize::MAX] {
            let policy = Policy {
                max_decoded_bytes: n,
                ..Policy::MAX
            };
            assert_eq!(inspect_content_type(b"\0", policy), Err(InvalidPolicy));
        }
        let policy = Policy {
            max_segments: 2,
            max_decoded_bytes: 4,
        };
        let field = b"inline; a=x; b*1*=%E9; b*0*=iso-8859-1''%61";
        assert_eq!(
            inspect_content_disposition(field, policy),
            Ok(Report {
                assignments: 3,
                parameters: 2,
                decoded_bytes: 4
            })
        );
        assert_eq!(
            inspect_content_disposition(
                field,
                Policy {
                    max_segments: 1,
                    ..policy
                }
            ),
            Err(TooManySegments)
        );
        assert_eq!(
            inspect_content_disposition(
                field,
                Policy {
                    max_decoded_bytes: 3,
                    ..policy
                }
            ),
            Err(DecodedBytesLimit)
        );
        assert_eq!(
            inspect_content_disposition(b"inline; x=12345", policy),
            Err(DecodedBytesLimit)
        );
        let exact = format!(
            "inline; x*=utf-8''{}",
            "%41".repeat(Policy::MAX.max_decoded_bytes)
        );
        assert!(disposition(&exact).is_ok());
        assert_eq!(disposition(&format!("{exact}a")), Err(DecodedBytesLimit));
    }

    #[test]
    fn wire_budgets_and_diagnostics_are_independent_of_values() {
        let exact = format!("i{}", " ".repeat(MAX_FIELD_BYTES - 1));
        assert!(disposition(&exact).is_ok());
        assert_eq!(disposition(&format!("{exact} ")), Err(FieldTooLarge));
        let mut field = String::from("inline");
        for i in 0..mime::MAX_PARAMETERS {
            write!(field, "; x{i}=z").unwrap();
        }
        assert!(disposition(&field).is_ok());
        assert_eq!(
            disposition(&format!("{field}; extra=z")),
            Err(TooManyParameters)
        );
        let ok = disposition("inline; filename*=utf-8''private_marker.pdf").unwrap();
        assert!(!format!("{ok:?}").contains("private_marker"));
        for field in [
            "inline; filename*=utf-8''private_marker%00",
            "inline; private_marker*=private_marker''x",
            "inline; filename=private_marker; filename=other",
        ] {
            let err = disposition(field).unwrap_err();
            assert!(!format!("{err:?} {err}").contains("private_marker"));
            assert!(std::error::Error::source(&err).is_none());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_2231_0000_0076),
            ..ProptestConfig::default()
        })]

        #[test]
        fn segmentation_preserves_single_decode_result(
            bytes in prop_oneof![
                prop::collection::vec(any::<u8>(), 2..80),
                "[a-zA-Z0-9é文 +.]{2,40}".prop_map(String::into_bytes),
            ],
            split in 1usize..80
        ) {
            let (a, b) = bytes.split_at(split.min(bytes.len() - 1));
            let single = disposition(&format!("inline; x*=utf-8''{}", escaped(&bytes)));
            let series = disposition(&format!("inline; X*1*={}; x*0*=utf-8''{}", escaped(b), escaped(a)));
            prop_assert_eq!(series.map(|r| r.decoded_bytes), single.map(|r| r.decoded_bytes));
        }
    }
}
