//! Charset preflight for one text leaf. Supply the original unfolded Content-Type
//! value after the colon and the body after transfer decoding. Check singleton
//! headers upstream. Only counts or fixed error categories leave this module.
//!
//! Match canonical labels with ASCII case folding only. Never sniff, repair,
//! strip a BOM, or feed RFC 2231 parameter bytes to an RFC 2047 decoder.
#![forbid(unsafe_code)]

use crate::header_folding_abuse_guard::MAX_FIELD_BYTES;
use crate::header_param_inject_guard as params;
use crate::journal_envelope::MAX_ORIGINAL_BYTES;

/// Positive, inclusive limits up to [Policy::MAX].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_field_bytes: usize,
    /// Count every assignment, including each RFC 2231 segment.
    pub max_params: usize,
    /// Combined wire value bytes per name, including prefixes and escapes.
    pub max_param_bytes: usize,
    /// Octets after transfer decoding, before charset conversion.
    pub max_body_bytes: usize,
    /// UTF-8 octets after charset conversion.
    pub max_decoded_bytes: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_field_bytes: MAX_FIELD_BYTES,
        max_params: params::Policy::MAX.max_params,
        max_param_bytes: params::Policy::MAX.max_param_bytes,
        max_body_bytes: MAX_ORIGINAL_BYTES,
        max_decoded_bytes: MAX_ORIGINAL_BYTES,
    };

    fn validate(self) -> Result<(), Error> {
        let max = Self::MAX;
        for (limit, ceiling) in [
            (self.max_field_bytes, max.max_field_bytes),
            (self.max_params, max.max_params),
            (self.max_param_bytes, max.max_param_bytes),
            (self.max_body_bytes, max.max_body_bytes),
            (self.max_decoded_bytes, max.max_decoded_bytes),
        ] {
            if !(1..=ceiling).contains(&limit) {
                return Err(Error::InvalidPolicy);
            }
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
pub struct Report {
    pub assignments: usize,
    pub decoded_bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    InvalidTime,
    FieldTooLarge,
    BodyTooLarge,
    Parameters(params::Error),
    UnsupportedCharset,
    InvalidBody,
    DecodedBytesLimit,
    Allocation,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MIME charset rejected ({self:?})")
    }
}

impl std::error::Error for Error {}

/// Check one leaf at a nonnegative Unix timestamp. Missing charset defaults
/// to US-ASCII only for text/plain. No time or message state is retained.
pub fn inspect(
    content_type: &[u8],
    body: &[u8],
    now: i64,
    policy: Policy,
) -> Result<Report, Error> {
    policy.validate()?;
    if now < 0 {
        return Err(Error::InvalidTime);
    }
    if content_type.len() > policy.max_field_bytes {
        return Err(Error::FieldTooLarge);
    }
    if body.len() > policy.max_body_bytes {
        return Err(Error::BodyTooLarge);
    }
    let limits = params::Policy {
        max_params: policy.max_params,
        max_param_bytes: policy.max_param_bytes,
        ..params::Policy::MAX
    };
    // Enforce duplicates, contiguous indices, wire budgets and nested markers
    // before reading any declaration. Only parse the original field.
    let checked = params::inspect_content_type(content_type, limits).map_err(Error::Parameters)?;
    let field = std::str::from_utf8(content_type).map_err(|_| Error::UnsupportedCharset)?;
    let charset = declaration(field)?;
    let decoded_bytes = charset.validate_body(body, policy.max_decoded_bytes)?;
    Ok(Report {
        assignments: checked.assignments,
        decoded_bytes,
    })
}

enum Charset {
    Utf8,
    Ascii,
    Latin1,
    Windows1252,
}

impl Charset {
    // The media parser accepts many aliases. Never grant admission based on
    // decoder availability, including for UTF-7 and stateful ISO-2022 forms.
    fn canonical(label: &[u8]) -> Result<Self, Error> {
        if label.eq_ignore_ascii_case(b"utf-8") {
            Ok(Self::Utf8)
        } else if label.eq_ignore_ascii_case(b"us-ascii") {
            Ok(Self::Ascii)
        } else if label.eq_ignore_ascii_case(b"iso-8859-1") {
            Ok(Self::Latin1)
        } else if label.eq_ignore_ascii_case(b"windows-1252") {
            Ok(Self::Windows1252)
        } else {
            Err(Error::UnsupportedCharset)
        }
    }

    fn validate_body(self, body: &[u8], limit: usize) -> Result<usize, Error> {
        // None of these encodings can shrink on conversion to UTF-8.
        if body.len() > limit {
            return Err(Error::DecodedBytesLimit);
        }
        match self {
            Self::Utf8 => {
                std::str::from_utf8(body).map_err(|_| Error::InvalidBody)?;
                Ok(body.len())
            }
            Self::Ascii if body.is_ascii() => Ok(body.len()),
            Self::Ascii => Err(Error::InvalidBody),
            Self::Latin1 | Self::Windows1252 => {
                // The shared decoder maps Latin-1 to Windows-1252. Exclude
                // their disagreement range for Latin-1 and the five undefined
                // code points for Windows-1252.
                let mut decoder = encoding_rs::WINDOWS_1252.new_decoder_without_bom_handling();
                let mut scratch = [0; 4096];
                let mut total = 0usize;
                let mut chunks = body.chunks(1024).peekable();
                while let Some(chunk) = chunks.next() {
                    if chunk.iter().any(|&b| match self {
                        Self::Latin1 => (0x80..=0x9f).contains(&b),
                        _ => matches!(b, 0x81 | 0x8d | 0x8f | 0x90 | 0x9d),
                    }) {
                        return Err(Error::InvalidBody);
                    }
                    let (status, read, written) = decoder.decode_to_utf8_without_replacement(
                        chunk,
                        &mut scratch,
                        chunks.peek().is_none(),
                    );
                    if status != encoding_rs::DecoderResult::InputEmpty || read != chunk.len() {
                        return Err(Error::InvalidBody);
                    }
                    total = total
                        .checked_add(written)
                        .filter(|&n| n <= limit)
                        .ok_or(Error::DecodedBytesLimit)?;
                }
                Ok(total)
            }
        }
    }
}

// The shared preflight has excluded quoted pairs, invalid escapes, duplicate
// forms and gaps. Borrow only charset fragments so no parameter map or body
// copy is needed. A sender's segment number never sizes an allocation.
fn declaration(field: &str) -> Result<Charset, Error> {
    let mut quoted = false;
    let mut items = field.split(|c| {
        if c == '"' {
            quoted = !quoted;
        }
        c == ';' && !quoted
    });
    let kind = items.next().ok_or(Error::UnsupportedCharset)?.trim_ascii();
    let mut parts = Vec::new();
    for item in items {
        let (key, value) = item.split_once('=').ok_or(Error::UnsupportedCharset)?;
        let key = key.trim_ascii();
        let (name, suffix) = key.split_once('*').unwrap_or((key, ""));
        if !name.eq_ignore_ascii_case("charset") {
            continue;
        }
        let value = value.trim_ascii().trim_matches('"');
        if !key.contains('*') {
            return Charset::canonical(value.as_bytes());
        }
        let encoded = key.ends_with('*');
        let index = if suffix.is_empty() {
            0
        } else {
            suffix
                .trim_end_matches('*')
                .parse::<usize>()
                .map_err(|_| Error::UnsupportedCharset)?
        };
        parts.try_reserve(1).map_err(|_| Error::Allocation)?;
        parts.push((index, encoded, value));
    }
    if parts.is_empty() && kind.eq_ignore_ascii_case("text/plain") {
        return Ok(Charset::Ascii);
    }

    parts.sort_unstable_by_key(|part| part.0);
    let mut label = Vec::new();
    for (index, encoded, mut value) in parts {
        if encoded && index == 0 {
            value = value
                .splitn(3, '\'')
                .nth(2)
                .ok_or(Error::UnsupportedCharset)?;
        }
        label
            .try_reserve(value.len())
            .map_err(|_| Error::Allocation)?;
        let mut bytes = value.bytes();
        while let Some(byte) = bytes.next() {
            let octet = if encoded && byte == b'%' {
                let mut hex = || {
                    bytes
                        .next()
                        .and_then(|b| char::from(b).to_digit(16))
                        .and_then(|d| u8::try_from(d).ok())
                        .ok_or(Error::UnsupportedCharset)
                };
                (hex()? << 4) | hex()?
            } else {
                byte
            };
            label.push(octet);
        }
    }
    Charset::canonical(&label)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    fn check(field: &str, body: &[u8]) -> Result<Report, Error> {
        inspect(field.as_bytes(), body, 0, Policy::default())
    }

    #[test]
    fn canonical_labels_and_ascii_default() {
        for (field, body, decoded_bytes) in [
            ("text/plain; CHARSET = \"UtF-8\"", "雪".as_bytes(), 3),
            ("text/html; charset=US-ASCII", b"abc", 3),
            ("text/plain; charset=iso-8859-1", b"\xe9", 2),
            ("text/plain; charset=Windows-1252", b"\x80", 3),
            ("text/plain; charset=utf-8", b"", 0),
        ] {
            assert_eq!(
                check(field, body),
                Ok(Report {
                    assignments: 1,
                    decoded_bytes
                })
            );
            assert_eq!(
                crate::decode_charset(body, field.as_bytes()).len(),
                decoded_bytes
            );
        }
        assert!(check("Text/Plain", b"abc").is_ok());
        assert_eq!(check("text/plain", b"\xff"), Err(Error::InvalidBody));
        assert_eq!(check("text/html", b"abc"), Err(Error::UnsupportedCharset));
        assert_eq!(
            check("text/plain; charset=us-ascii", b"\x80"),
            Err(Error::InvalidBody)
        );
        assert_eq!(
            check("text/plain; charset=iso-8859-1", b"\x80"),
            Err(Error::InvalidBody)
        );
        for byte in [0x81, 0x8d, 0x8f, 0x90, 0x9d] {
            assert_eq!(
                check("text/plain; charset=windows-1252", &[byte]),
                Err(Error::InvalidBody)
            );
        }
    }

    #[test]
    fn no_aliases_or_stateful_encodings_even_for_ascii_bodies() {
        for label in [
            "utf-7",
            "UtF-7-IMAP",
            "unicode-1-1-utf-7",
            "iso-2022-jp",
            "ISO-2022-JP-2",
            "iso-2022-kr",
            "hz-gb-2312",
            "cesu-8",
            "mutf-8",
            "utf-16le",
            "utf8",
            "latin1",
            "ascii",
            "cp1252",
            "shift_jis",
            "windows-1251",
            "utf_8",
            "utf-8 ",
            " UTF-8",
            "",
            "unknown",
        ] {
            let field = format!("text/plain; charset=\"{label}\"");
            assert!(check(&field, b"abc").is_err());
        }
        for suffix in [
            "charset*=utf-8''utf%2D7",
            "charset*1=jp;CHARSET*0=iso-2022-",
            "charset*=utf-7''utf-8",
            "charset=utf-8; name*=iso-2022-jp''abc",
        ] {
            assert!(check(&format!("text/plain; {suffix}"), b"").is_err());
        }
    }

    #[test]
    fn reject_duplicates_before_selecting_a_value() {
        for suffix in [
            "charset=utf-8; Charset=us-ascii",
            "charset=utf-8; CHARSET=UTF-8",
            "charset*=utf-8''utf-8; charset=windows-1252",
            "charset=utf-8; charset*0=us-; charset*1=ascii",
            "charset*0=utf; charset*1=-8; CHARSET*1=-7",
            "charset*0=utf; charset*2=-8",
            "charset*999999999999999999999999999=utf-8",
            "charset=\"utf-8\"junk",
            "charset=utf-8\r\nContent-Type: text/html",
        ] {
            assert!(check(&format!("text/plain; {suffix}"), b"").is_err());
        }
        assert!(check("text/plain; x=\"a; charset=utf-7\"; charset=utf-8", b"ok").is_ok());
    }

    #[test]
    fn assemble_once_in_numeric_order_and_never_decode_words() {
        for suffix in [
            "charset*=us-ascii''utf%2d8",
            "charset*1*=%38; CHARSET*0*=utf-8'en'UtF%2D",
            "charset*1=\"-8\"; charset*0=utf",
        ] {
            let field = format!("text/plain; {suffix}");
            assert!(check(&field, "雪".as_bytes()).is_ok());
            assert_eq!(check(&field, b"\xff"), Err(Error::InvalidBody));
        }
        for suffix in [
            "charset=\"=?utf-8?Q?utf-8?=\"",
            "charset*=utf-8''%3D%3Futf-8%3FQ%3Futf-8%3F%3D",
            "charset*=utf-8''utf%252d8",
            "charset=utf-8; x*0*=utf-8''%3D; x*1*=%3Futf-8%3FQ%3Fx%3F%3D",
            "charset*=utf-8''utf%2",
            "charset*=utf-8''%c0%af",
            "charset*=utf-8''%ed%a0%80",
        ] {
            assert!(check(&format!("text/plain; {suffix}"), b"ok").is_err());
        }
    }

    #[test]
    fn controls_and_invisibles_fail_raw_and_percent_encoded() {
        for c in ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}').chain([
            '\u{a0}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{202f}',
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
            let field = format!("text/plain; charset=\"utf-8{c}\"");
            assert!(check(&field, b"").is_err());
            let mut field = String::from("text/plain; charset*=utf-8''utf-8");
            for b in c.to_string().bytes() {
                use std::fmt::Write;
                write!(field, "%{b:02X}").unwrap();
            }
            assert!(check(&field, b"").is_err());
        }
        assert!(check("text/plain; charset=\u{c}utf-8", b"").is_err());
    }

    #[test]
    fn reject_overlong_surrogate_truncated_and_out_of_range_utf8() {
        for body in [
            b"\xc0\x80".as_slice(),
            b"\xc0\xaf",
            b"\xe0\x80\xaf",
            b"\xf0\x80\x80\xaf",
            b"\xed\xa0\x80",
            b"\xed\xbf\xbf",
            b"\xed\xa0\x80\xed\xb0\x80",
            b"\xf4\x90\x80\x80",
            b"\x80",
            b"ok\xe2\x82",
            b"\xff",
        ] {
            assert_eq!(
                check("text/plain; charset=utf-8", body),
                Err(Error::InvalidBody)
            );
        }
        assert!(check("text/plain; charset=utf-8", "\u{10ffff}".as_bytes()).is_ok());
    }

    #[test]
    fn inclusive_limits_charge_wire_assignments_and_utf8_expansion() {
        let field = b"text/plain; charset*0=windows-; charset*1=1252";
        let body = [0x80; 1025];
        let exact = Policy {
            max_field_bytes: field.len(),
            max_params: 2,
            max_param_bytes: 12,
            max_body_bytes: body.len(),
            max_decoded_bytes: 3075,
        };
        let run = |policy| inspect(field, &body, 1, policy);
        assert_eq!(
            run(exact),
            Ok(Report {
                assignments: 2,
                decoded_bytes: 3075
            })
        );
        assert_eq!(
            run(Policy {
                max_field_bytes: field.len() - 1,
                ..exact
            }),
            Err(Error::FieldTooLarge)
        );
        assert_eq!(
            run(Policy {
                max_params: 1,
                ..exact
            }),
            Err(Error::Parameters(params::Error::TooManyParameters))
        );
        assert_eq!(
            run(Policy {
                max_param_bytes: 11,
                ..exact
            }),
            Err(Error::Parameters(params::Error::ParameterTooLarge))
        );
        assert_eq!(
            run(Policy {
                max_body_bytes: 1024,
                ..exact
            }),
            Err(Error::BodyTooLarge)
        );
        assert_eq!(
            run(Policy {
                max_decoded_bytes: 3074,
                ..exact
            }),
            Err(Error::DecodedBytesLimit)
        );
    }

    #[test]
    fn invalid_limits_and_time_fail_without_affecting_subsequent_checks() {
        let max = Policy::MAX;
        for bad in [0, usize::MAX] {
            for policy in [
                Policy {
                    max_params: bad,
                    ..max
                },
                Policy {
                    max_param_bytes: bad,
                    ..max
                },
                Policy {
                    max_field_bytes: bad,
                    ..max
                },
                Policy {
                    max_body_bytes: bad,
                    ..max
                },
                Policy {
                    max_decoded_bytes: bad,
                    ..max
                },
            ] {
                assert_eq!(
                    inspect(b"text/plain", b"", i64::MAX, policy),
                    Err(Error::InvalidPolicy)
                );
            }
        }
        for now in [i64::MIN, -1] {
            assert_eq!(
                inspect(b"text/plain", b"", now, max),
                Err(Error::InvalidTime)
            );
        }
        assert!(inspect(b"text/plain", b"", 0, max).is_ok());
    }

    #[test]
    fn reports_and_diagnostics_are_content_free() {
        let field = "text/plain; x=private-field; charset=utf-8";
        let report = check(field, b"private-body").unwrap();
        let invalid = check(field, b"private-body\xff").unwrap_err();
        let label = check("text/plain; charset=private-label", b"").unwrap_err();
        let rendered = format!("{report:?} {invalid:?} {invalid} {label:?} {label}");
        assert!(!rendered.contains("private"));
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_0000_089A),
            ..ProptestConfig::default()
        })]

        #[test]
        fn untrusted_fields_and_strict_utf8(
            field in proptest::collection::vec(any::<u8>(), 0..256),
            body in proptest::collection::vec(any::<u8>(), 0..128),
        ) {
            let _ = inspect(&field, &body, 0, Policy::MAX);
            let result = check("text/plain; charset*=utf-8''utf%2D8", &body);
            prop_assert_eq!(result.is_ok(), std::str::from_utf8(&body).is_ok());
        }
    }
}
