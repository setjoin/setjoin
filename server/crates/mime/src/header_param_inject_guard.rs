//! Injection preflight for one unfolded, undecoded MIME field value.
//! Supply the bytes after the colon. Reject duplicate fields upstream.
//! Only counts and fixed error categories leave this module.
//!
//! RFC 2047 encoded words have no place in MIME parameters. Reject an
//! apparent word even across continuations, without invoking a word decoder.
//! Also reject residual percent escapes and lone numbered parts. A single
//! extended value must use the unnumbered `name*` form.
#![forbid(unsafe_code)]

use crate::content_type_param_guard as mime;
use crate::header_folding_abuse_guard::MAX_FIELD_BYTES;

/// Inclusive limits. Each must be positive and no greater than [Policy::MAX].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Count every assignment, including each numbered part.
    pub max_params: usize,
    /// Total wire value bytes per base name, excluding surrounding quotes
    /// but including charset, language and percent escapes.
    pub max_param_bytes: usize,
    /// Numbered parts per base name.
    pub max_continuation_parts: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_params: mime::MAX_PARAMETERS,
        max_param_bytes: mime::MAX_VALUE_BYTES,
        max_continuation_parts: mime::MAX_SEGMENTS,
    };

    fn validate(self) -> Result<(), Error> {
        if !(1..=Self::MAX.max_params).contains(&self.max_params)
            || !(1..=Self::MAX.max_param_bytes).contains(&self.max_param_bytes)
            || !(1..=Self::MAX.max_continuation_parts).contains(&self.max_continuation_parts)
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
    /// Wire assignments before joining continuations.
    pub assignments: usize,
    /// Distinct case-insensitive base names.
    pub parameters: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    Parameter(mime::Error),
    TooManyParameters,
    ParameterTooLarge,
    TooManyParts,
    IncompleteContinuation,
    UnsafeValue,
    Allocation,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MIME header parameter rejected ({self:?})")
    }
}

impl std::error::Error for Error {}

/// Check a Content-Type field, including type/subtype and charset syntax.
pub fn inspect_content_type(input: &[u8], policy: Policy) -> Result<Report, Error> {
    inspect(input, policy, mime::validate_content_type)
}

/// Check a Content-Disposition field. Filename and file type policy still apply.
pub fn inspect_content_disposition(input: &[u8], policy: Policy) -> Result<Report, Error> {
    inspect(input, policy, mime::validate_content_disposition)
}

struct Part<'a> {
    name: &'a str,
    index: Option<usize>,
    encoded: bool,
    value: &'a str,
}

fn inspect(
    input: &[u8],
    policy: Policy,
    validate: fn(&[u8]) -> Result<(), mime::Error>,
) -> Result<Report, Error> {
    policy.validate()?;
    if input.len() > MAX_FIELD_BYTES {
        return Err(Error::Parameter(mime::Error::FieldTooLarge));
    }
    // Never discard a separator via quoted-pair processing.
    if input.contains(&b'\\') {
        return Err(Error::UnsafeValue);
    }
    let field = std::str::from_utf8(input).map_err(|_| Error::UnsafeValue)?;

    // No quoted pairs remain possible, so only unquoted semicolons split
    // assignments. Borrow the original wire values to charge escapes in full.
    let mut quoted = false;
    let assignments = field.split(|c| {
        if c == '"' {
            quoted = !quoted;
        }
        c == ';' && !quoted
    });
    let mut parts = Vec::new();
    for assignment in assignments.skip(1) {
        if parts.len() >= policy.max_params {
            return Err(Error::TooManyParameters);
        }
        let (key, raw) = assignment.split_once('=').ok_or(Error::UnsafeValue)?;
        let key = key.trim_ascii();
        let value = raw.trim_ascii();
        let value = match value.strip_prefix('"') {
            Some(inner) => inner.strip_suffix('"').ok_or(Error::UnsafeValue)?,
            None => value,
        };
        if value.len() > policy.max_param_bytes {
            return Err(Error::ParameterTooLarge);
        }
        let (name, suffix) = key.split_once('*').unwrap_or((key, ""));
        let index = if suffix.is_empty() {
            None
        } else {
            let digits = suffix.strip_suffix('*').unwrap_or(suffix);
            let index = digits.parse::<usize>().map_err(|_| Error::UnsafeValue)?;
            if index >= policy.max_continuation_parts {
                return Err(Error::TooManyParts);
            }
            Some(index)
        };
        parts.try_reserve(1).map_err(|_| Error::Allocation)?;
        parts.push(Part {
            name,
            index,
            encoded: key.ends_with('*'),
            value,
        });
    }

    // RFC 2231 permits reordering. Never size an allocation from an index.
    parts.sort_unstable_by(|a, b| {
        a.name
            .bytes()
            .map(|b| b.to_ascii_lowercase())
            .cmp(b.name.bytes().map(|b| b.to_ascii_lowercase()))
            .then(a.index.cmp(&b.index))
    });
    let mut report = Report {
        assignments: parts.len(),
        parameters: 0,
    };
    for group in parts.chunk_by(|a, b| a.name.eq_ignore_ascii_case(b.name)) {
        if matches!(group, [part] if part.index.is_some()) {
            return Err(Error::IncompleteContinuation);
        }
        check_value(group, policy.max_param_bytes)?;
        report.parameters = report
            .parameters
            .checked_add(1)
            .ok_or(Error::TooManyParameters)?;
    }
    // Only assemble values after enforcing the caller's budgets. The shared
    // validator owns ASCII grammar, duplicate/conflict detection, contiguous
    // indices and Unicode checks on the fully assembled value.
    validate(input).map_err(Error::Parameter)?;
    Ok(report)
}

fn check_value(parts: &[Part<'_>], mut remaining: usize) -> Result<(), Error> {
    // Scan the original octets with two bytes of lookbehind. A marker may
    // span parts, but an escape belongs entirely to one encoded part.
    let mut previous = [0; 2];
    for part in parts {
        remaining = remaining
            .checked_sub(part.value.len())
            .ok_or(Error::ParameterTooLarge)?;
        let mut wire = part.value;
        if part.encoded && part.index.is_none_or(|index| index == 0) {
            wire = wire.splitn(3, '\'').nth(2).ok_or(Error::UnsafeValue)?;
        }
        let mut bytes = wire.as_bytes();
        while let Some((&first, rest)) = bytes.split_first() {
            bytes = rest;
            let byte = if part.encoded && first == b'%' {
                let (escape, tail) = rest.split_at_checked(2).ok_or(Error::UnsafeValue)?;
                bytes = tail;
                let hex = std::str::from_utf8(escape).map_err(|_| Error::UnsafeValue)?;
                u8::from_str_radix(hex, 16).map_err(|_| Error::UnsafeValue)?
            } else {
                first
            };
            let [older, last] = previous;
            if matches!(byte, b'\\' | b'"')
                || (last == b'=' && byte == b'?')
                || (older == b'%' && last.is_ascii_hexdigit() && byte.is_ascii_hexdigit())
            {
                return Err(Error::UnsafeValue);
            }
            previous = [last, byte];
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    fn disposition(field: &str) -> Result<Report, Error> {
        inspect_content_disposition(field.as_bytes(), Policy::default())
    }

    #[test]
    fn field_grammar_and_quoted_separators() {
        assert_eq!(disposition("\tInline "), Ok(Report::default()));
        assert_eq!(
            inspect_content_type(
                b" Text/Plain\t;\tcharset = UTF-8; x-id=\"100%; a=b\tc\"",
                Policy::default()
            ),
            Ok(Report {
                assignments: 2,
                parameters: 2
            })
        );
        assert!(inspect_content_type(b"attachment; x=y", Policy::MAX).is_err());
        assert!(disposition("text/plain; x=y").is_err());
        for field in [
            "",
            "; x=y",
            "inline;",
            "inline; ;x=y",
            "inline; =x",
            "inline; a b=c",
            "inline; x@y=z",
            "inline; x%41=z",
            "inline; a/b=c",
            "inline; x=y z=a",
            "inline; x=",
            "inline; café=x",
            "inline; x=a,b",
            "inline; x=\"a\"tail",
            "inline; x=\"unclosed; y=1",
            "inline; x=\"a\"\"b\"",
            "inline; x*= \"utf-8''a\"",
        ] {
            assert!(disposition(field).is_err());
        }
    }

    #[test]
    fn no_precedence_between_duplicate_representations() {
        for suffix in [
            "name=x; NAME=x",
            "name=x; Name*=utf-8''y",
            "NAME*=us-ascii''x; name=x",
            "name*=utf-8''x; NAME*=utf-8''x",
            "name*0=x; name*1=y; NAME=z",
            "Name*=utf-8''z; name*0=x; name*1=y",
            "name*0*=utf-8''x; NAME*0=y",
            "name*1=y; NAME*0=x; name*1=z",
            "name=\"one; two=x\"; NAME=y",
        ] {
            let expected = Err(Error::Parameter(mime::Error::DuplicateParameter));
            assert_eq!(disposition(&format!("attachment; {suffix}")), expected);
            assert_eq!(
                inspect_content_type(format!("a/b; {suffix}").as_bytes(), Policy::MAX),
                expected
            );
        }
    }

    #[test]
    fn join_in_numeric_order_before_checking_unicode() {
        let field =
            "attachment; NAME*1*=%82%AC; size=1; name*0*=UTF-8'en-GB'%E2; Name*2=\" a.txt\"";
        assert_eq!(
            disposition(field),
            Ok(Report {
                assignments: 4,
                parameters: 2
            })
        );
        assert!(disposition("inline; a*=us-ascii''100%25").is_ok());
        for suffix in [
            "name*0*=utf-8''x",
            "name*0=x",
            "name*1=x",
            "name*0=x; name*2=y",
            "name*00=x; name*1=y",
            "name**=x",
            "name*+0=x",
            "name*0**=x",
            "name*999999999999999999999999=x",
            "name*0=x; name*1*=%41",
            "name*0*=utf-8''%c; name*1*=3%a9",
            "name*=utf-8'en--US'abc",
            "name*=utf-8''%GG",
            "name*=utf-8''%ff",
            "name*=utf-8''%0",
            "name*=us-ascii''%C3%A9",
            "name*=unknown''x",
            "name*=no-prefix",
        ] {
            assert!(disposition(&format!("inline; {suffix}")).is_err());
        }
    }

    #[test]
    fn never_interpret_parameters_as_encoded_words_or_nested_escapes() {
        for suffix in [
            "x=\"=?utf-8?Q?ok?=\"",
            "x*=utf-8''%3D%3Futf-8%3FQ%3Fok%3F%3D",
            "x*1*=%3Futf-8%3FB%3FYQ%3D%3D%3F%3D; X*0*=utf-8''%3d",
            "x*0*=utf-8''prefix%3D; x*1=\"?utf-8?Q?ok?=\"",
            "x*1=\"?utf-8?Q?ok?=\"; X*0=\"=\"",
            "x*=utf-8''%250D%250A",
            "x*0*=utf-8''%25; x*2=d; X*1=0",
            "x=\"%00\"",
        ] {
            assert_eq!(
                disposition(&format!("inline; {suffix}")),
                Err(Error::UnsafeValue)
            );
        }
        assert!(disposition("inline; a=\"=\"; b=\"?\"; c=50%").is_ok());
    }

    #[test]
    fn reject_raw_and_escaped_smuggling() {
        for field in [
            "inline\r\n\t; x=y",
            "inline; x=a\nX: y",
            "inline; x=\"a\rb\"",
            "inline; x=\"a\0b\"",
            r#"inline; x="a\\b""#,
            r#"inline; x="a\"; y=b""#,
            r"inline; x=dir\file",
            "inline; x*=utf-8''a%5cb",
            "inline; x*=utf-8''%22",
            "inline; x*=utf-8''%0D%0A",
            "inline; x*=utf-8''%00",
        ] {
            assert!(disposition(field).is_err());
        }
        assert!(inspect_content_disposition(b"inline; x=\xff", Policy::MAX).is_err());
    }

    #[test]
    fn reject_controls_and_invisibles_across_parts() {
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
                assert!(disposition(&format!("inline; x=\"a{c}b\"")).is_err());
            }
            let mut field = String::from("inline; x*0*=utf-8''a");
            for (i, byte) in c.encode_utf8(&mut [0; 4]).bytes().enumerate() {
                field.push_str(&format!("%{byte:02X}"));
                if i == 0 {
                    field.push_str("; X*1*=");
                }
            }
            field.push('b');
            assert_eq!(
                disposition(&field),
                Err(Error::Parameter(mime::Error::InvalidValue))
            );
        }
    }

    #[test]
    fn policy_is_checked_before_input_and_never_clamped() {
        for n in [0, usize::MAX] {
            for policy in [
                Policy {
                    max_params: n,
                    ..Policy::MAX
                },
                Policy {
                    max_param_bytes: n,
                    ..Policy::MAX
                },
                Policy {
                    max_continuation_parts: n,
                    ..Policy::MAX
                },
            ] {
                assert_eq!(
                    inspect_content_type(b"\0", policy),
                    Err(Error::InvalidPolicy)
                );
                assert_eq!(
                    inspect_content_disposition(b"inline", policy),
                    Err(Error::InvalidPolicy)
                );
            }
        }
        let oversized = vec![b' '; MAX_FIELD_BYTES + 1];
        assert_eq!(
            inspect_content_type(&oversized, Policy::MAX),
            Err(Error::Parameter(mime::Error::FieldTooLarge))
        );
    }

    #[test]
    fn limits_are_inclusive_and_count_original_wire_bytes() {
        let policy = Policy {
            max_params: 3,
            max_param_bytes: 11,
            max_continuation_parts: 2,
        };
        let check = |field: &str| inspect_content_disposition(field.as_bytes(), policy);
        assert!(check("inline; x*1=b; y=\"a;b\"; X*0*=utf-8''%41").is_ok());
        assert_eq!(
            check("inline; x*1=bc; X*0*=utf-8''%41"),
            Err(Error::ParameterTooLarge)
        );
        assert_eq!(
            check("inline; x=\"123456789012\""),
            Err(Error::ParameterTooLarge)
        );
        assert_eq!(
            check("inline; x*0=a; x*1=b; y=c; z=d"),
            Err(Error::TooManyParameters)
        );
        assert_eq!(
            check("inline; x*2=a; X*0=b; x*1=c"),
            Err(Error::TooManyParts)
        );
    }

    #[test]
    fn enforce_tighter_limits_before_assembly() {
        let policy = Policy {
            max_param_bytes: 9,
            ..Policy::MAX
        };
        let field = b"inline; x*0*=utf-8''a; X*1*=%00";
        assert_eq!(
            inspect_content_disposition(field, policy),
            Err(Error::ParameterTooLarge)
        );
        assert_eq!(
            inspect_content_disposition(field, Policy::MAX),
            Err(Error::Parameter(mime::Error::InvalidValue))
        );
    }

    #[test]
    fn diagnostics_and_reports_do_not_echo_input() {
        let ok = disposition("private-kind; private-key=private-value; filename=private-file");
        let error =
            disposition("private-kind; private-key*=private-label''private-value").unwrap_err();
        assert!(ok.is_ok());
        assert!(!format!("{ok:?} {error:?} {error}").contains("private"));
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_0000_0067),
            ..ProptestConfig::default()
        })]

        #[test]
        fn accepted_counts_agree_with_media_parser(
            raw in proptest::collection::vec(any::<u8>(), 0..512),
            value in r#"[a-zA-Z0-9%*;'=? "]{0,80}"#,
        ) {
            let _ = inspect_content_type(&raw, Policy::MAX);
            let _ = inspect_content_disposition(&raw, Policy::MAX);
            let field = format!("inline; x=\"{value}\"; y*1=b; Y*0=a");
            if let Ok(report) = disposition(&field) {
                let parsed = crate::parse_content_disposition(field.as_bytes());
                prop_assert_eq!(parsed.map(|(_, params)| params.len()), Ok(report.parameters));
                prop_assert!(report.parameters <= report.assignments);
                prop_assert!(report.assignments <= Policy::MAX.max_params);
            }
        }
    }
}
