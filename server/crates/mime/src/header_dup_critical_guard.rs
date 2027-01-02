//! RFC 5322 §3.6 singleton preflight before first-match lookup. Inspect each
//! MIME entity separately. No field is required by the uniqueness check.
//! The shared wire guard owns the singleton list and case-insensitive matching.
//! Values stay encoded. Only the logical field count or a fixed error escapes.
#![forbid(unsafe_code)]

use crate::header_folding_abuse_guard::{self as wire, HeaderError};

/// Inclusive limits. Reject zero and values above [Policy::MAX].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Includes repeated trace and extension fields, excludes continuations.
    pub max_headers: usize,
    /// Per field, excluding the colon.
    pub max_header_name_bytes: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_headers: wire::MAX_FIELDS,
        max_header_name_bytes: wire::MAX_LINE_BYTES - 1,
    };

    fn validate(self) -> Result<(), Error> {
        if !(1..=Self::MAX.max_headers).contains(&self.max_headers)
            || !(1..=Self::MAX.max_header_name_bytes).contains(&self.max_header_name_bytes)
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
    NameTooLong,
    Headers(HeaderError),
    Allocation,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MIME header preflight failed ({self:?})")
    }
}

impl std::error::Error for Error {}

fn check_name(name: &str, policy: Policy) -> Result<(), Error> {
    if name.len() > policy.max_header_name_bytes {
        return Err(Error::NameTooLong);
    }
    // RFC 5322 ftext. Never trim a name or let it supply its own delimiter.
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':') {
        return Err(Error::Headers(HeaderError::InvalidName));
    }
    Ok(())
}

fn check_text(text: &str) -> Result<(), Error> {
    // Reject an ambiguous second separator, but preserve colons within values.
    if text.trim_start_matches([' ', '\t']).starts_with(':')
        || text.chars().any(|c| !c.is_ascii() && c.is_whitespace())
    {
        return Err(Error::Headers(HeaderError::InvalidValue));
    }
    Ok(())
}

/// Inspect a raw message with a nonempty CRLF-terminated header section and
/// blank separator. The body is opaque, including any header-like text.
pub fn inspect(raw: &[u8], policy: Policy) -> Result<usize, Error> {
    policy.validate()?;
    wire::validate_headers(raw).map_err(Error::Headers)?;

    // The shared check proves a bounded separator exists before this pass.
    let mut count = 0usize;
    for line in raw.split_inclusive(|&b| b == b'\n') {
        let line = line
            .strip_suffix(b"\r\n")
            .ok_or(Error::Headers(HeaderError::InvalidFraming))?;
        if line.is_empty() {
            return Ok(count);
        }
        let text =
            std::str::from_utf8(line).map_err(|_| Error::Headers(HeaderError::InvalidValue))?;
        if text.starts_with([' ', '\t']) {
            check_text(text)?;
        } else {
            count = count
                .checked_add(1)
                .filter(|&n| n <= policy.max_headers)
                .ok_or(Error::Headers(HeaderError::TooManyFields))?;
            let (name, value) = text
                .split_once(':')
                .ok_or(Error::Headers(HeaderError::InvalidName))?;
            check_name(name, policy)?;
            check_text(value)?;
        }
    }
    Err(Error::Headers(HeaderError::InvalidFraming))
}

/// Inspect ordered, already unfolded (name, value) pairs before serialization.
/// Preserve every occurrence and the exact name. Never pass a deduplicated map.
/// Use [inspect] on untrusted wire input before unfolding can obscure framing.
pub fn inspect_unfolded(fields: &[(&str, &str)], policy: Policy) -> Result<usize, Error> {
    policy.validate()?;
    if fields.len() > policy.max_headers {
        return Err(Error::Headers(HeaderError::TooManyFields));
    }

    // Reuse the wire singleton check with empty values. This keeps the list
    // authoritative without copying sensitive values or imposing a physical
    // line limit on an unfolded field. Charge the real values separately.
    let mut names = Vec::new();
    let mut remaining = wire::MAX_HEADER_BYTES;
    for &(name, value) in fields {
        check_name(name, policy)?;
        let overhead = name
            .len()
            .checked_add(b":\r\n".len())
            .ok_or(Error::NameTooLong)?;
        let size = overhead
            .checked_add(value.len())
            .filter(|&n| n <= wire::MAX_FIELD_BYTES)
            .ok_or(Error::Headers(HeaderError::FieldTooLarge))?;
        remaining = remaining
            .checked_sub(size)
            .ok_or(Error::Headers(HeaderError::HeadersTooLarge))?;
        wire::validate_unfolded_value(value).map_err(Error::Headers)?;
        check_text(value)?;
        names.try_reserve(overhead).map_err(|_| Error::Allocation)?;
        names.extend_from_slice(name.as_bytes());
        names.extend_from_slice(b":\r\n");
    }
    names.try_reserve(2).map_err(|_| Error::Allocation)?;
    names.extend_from_slice(b"\r\n");
    wire::validate_headers(&names).map_err(Error::Headers)?;
    Ok(fields.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const SINGLETONS: [&str; 15] = [
        "From",
        "Sender",
        "Reply-To",
        "To",
        "Cc",
        "Bcc",
        "Message-ID",
        "In-Reply-To",
        "References",
        "Subject",
        "Date",
        "MIME-Version",
        "Content-ID",
        "Content-Type",
        "Content-Transfer-Encoding",
    ];

    #[test]
    fn each_singleton_is_independent_and_case_insensitive() {
        let fields = SINGLETONS.map(|name| (name, ""));
        assert_eq!(inspect_unfolded(&fields, Policy::MAX), Ok(15));
        for name in SINGLETONS {
            let other = name.to_ascii_uppercase();
            let lower = name.to_ascii_lowercase();
            let pairs = [
                (lower.as_str(), ""),
                ("Received", "trace"),
                (&other, "second"),
            ];
            let raw =
                format!("{lower}:\r\nReceived: trace\r\n continued\r\n{other}: second\r\n\r\n");
            let duplicate = Err(Error::Headers(HeaderError::DuplicateSingleton));
            assert_eq!(inspect_unfolded(&pairs, Policy::MAX), duplicate);
            assert_eq!(inspect(raw.as_bytes(), Policy::MAX), duplicate);
        }
    }

    #[test]
    fn counts_logical_fields_and_ignores_the_body() {
        let raw = concat!(
            "Received: first\r\nreceived: second\r\n",
            "Subject:\tcafé 東京\r\n\tmore text: hello\tworld\r\n",
            "X-From: one\r\nX-From: two\r\nFrom:\r\n\r\n",
            "From: body\nSubject: body\r"
        );
        let mut policy = Policy {
            max_headers: 6,
            max_header_name_bytes: 8,
        };
        assert_eq!(inspect(raw.as_bytes(), policy), Ok(6));
        policy.max_headers = 5;
        assert_eq!(
            inspect(raw.as_bytes(), policy),
            Err(Error::Headers(HeaderError::TooManyFields))
        );
        assert_eq!(
            inspect_unfolded(
                &[
                    ("Received", "a"),
                    ("received", "b"),
                    ("X-From", "c"),
                    ("x-from", "d"),
                    ("Subject", "\tcafé 東京 Re: hello\tworld")
                ],
                policy
            ),
            Ok(5)
        );
    }

    #[test]
    fn rejects_ambiguous_framing_and_hidden_fields() {
        for raw in [
            b"".as_slice(),
            b"\r\n",
            b"X: no separator\r\n",
            b"X: a\n\n",
            b"X: a\rFrom: hidden\r\n\r\n",
            b"X: a\nFrom: hidden\r\n\r\n",
            b"X: a\r\n From: hidden\r\n\r\n",
            b"X: a\r\n\tFrom \t: hidden\r\n\r\n",
            b"X: a\r\n\t:hidden\r\n\r\n",
            b"X: \xff\r\n\r\n",
            b"From:: hidden\r\n\r\n",
            b"From: \t: hidden\r\n\r\n",
        ] {
            assert!(inspect(raw, Policy::MAX).is_err());
        }
        for name in [
            "",
            " From",
            "From ",
            "Fr om",
            "From\t",
            "\tFrom",
            "Fröm",
            "Fr\r\nom",
            "Fr\u{200b}om",
        ] {
            assert!(inspect(format!("{name}: x\r\n\r\n").as_bytes(), Policy::MAX).is_err());
            assert!(inspect_unfolded(&[(name, "x")], Policy::MAX).is_err());
        }
        for name in [":From", "Fr:om", "From:", "X: From"] {
            assert_eq!(
                inspect_unfolded(&[(name, "x")], Policy::MAX),
                Err(Error::Headers(HeaderError::InvalidName))
            );
        }
        for value in [
            "a\rFrom: b",
            "a\nFrom: b",
            "a\r\nFrom: b",
            "a\r\n b",
            "a\r\n\r\n",
        ] {
            assert_eq!(
                inspect_unfolded(&[("X", value)], Policy::MAX),
                Err(Error::Headers(HeaderError::InvalidValue))
            );
        }
    }

    #[test]
    fn rejects_controls_whitespace_and_invisibles_even_in_extension_fields() {
        let controls = ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}');
        for c in controls.filter(|&c| c != '\t').chain([
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{2003}',
            '\u{200b}',
            '\u{200d}',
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
            let value = format!("a{c}b");
            assert!(inspect_unfolded(&[("X", &value)], Policy::MAX).is_err());
            for prefix in ["X: ", "X: a\r\n\t"] {
                assert!(
                    inspect(format!("{prefix}{value}\r\n\r\n").as_bytes(), Policy::MAX).is_err()
                );
            }
        }
    }

    #[test]
    fn validates_policy_before_input_and_never_clamps() {
        for max_headers in [0, Policy::MAX.max_headers + 1, usize::MAX] {
            let policy = Policy {
                max_headers,
                ..Policy::MAX
            };
            assert_eq!(inspect(b"", policy), Err(Error::InvalidPolicy));
            assert_eq!(inspect_unfolded(&[], policy), Err(Error::InvalidPolicy));
        }
        for max_header_name_bytes in [0, Policy::MAX.max_header_name_bytes + 1, usize::MAX] {
            let policy = Policy {
                max_header_name_bytes,
                ..Policy::MAX
            };
            assert_eq!(inspect(b"", policy), Err(Error::InvalidPolicy));
            assert_eq!(inspect_unfolded(&[], policy), Err(Error::InvalidPolicy));
        }
    }

    #[test]
    fn inclusive_limits_cover_repeats_names_and_unfolded_bytes() {
        let policy = Policy {
            max_headers: 1,
            max_header_name_bytes: 1,
        };
        assert_eq!(inspect(b"X:\r\n\r\n", policy), Ok(1));
        assert_eq!(inspect(b"XX:\r\n\r\n", policy), Err(Error::NameTooLong));
        assert_eq!(
            inspect_unfolded(&[("XX", "")], policy),
            Err(Error::NameTooLong)
        );

        let max = Policy::default();
        let name = "X".repeat(max.max_header_name_bytes);
        let raw = format!("{name}:\r\n").repeat(max.max_headers);
        assert_eq!(
            inspect(format!("{raw}\r\n").as_bytes(), max),
            Ok(max.max_headers)
        );
        assert_eq!(
            inspect(format!("{raw}X:\r\n\r\n").as_bytes(), max),
            Err(Error::Headers(HeaderError::TooManyFields))
        );
        let mut fields = vec![(name.as_str(), ""); max.max_headers];
        assert_eq!(inspect_unfolded(&fields, max), Ok(max.max_headers));
        fields.push(("X", ""));
        assert_eq!(
            inspect_unfolded(&fields, max),
            Err(Error::Headers(HeaderError::TooManyFields))
        );

        let value = "v".repeat(wire::MAX_FIELD_BYTES - b"X:\r\n".len());
        let mut full = vec![("X", value.as_str()); wire::MAX_HEADER_BYTES / wire::MAX_FIELD_BYTES];
        assert_eq!(inspect_unfolded(&full, max), Ok(full.len()));
        full.push(("X", ""));
        assert_eq!(
            inspect_unfolded(&full, max),
            Err(Error::Headers(HeaderError::HeadersTooLarge))
        );
        assert_eq!(
            inspect_unfolded(&[("XX", &value)], max),
            Err(Error::Headers(HeaderError::FieldTooLarge))
        );
    }

    #[test]
    fn diagnostics_never_echo_names_values_or_addresses() {
        let raw = b"From: private@example.invalid\r\nFROM: private-marker\r\n\r\n";
        let duplicate = inspect(raw, Policy::MAX).unwrap_err();
        let invalid =
            inspect_unfolded(&[("private:name", "private-marker")], Policy::MAX).unwrap_err();
        for error in [duplicate, invalid] {
            let text = format!("{error:?} {error}");
            assert!(!text.contains("private"));
            assert!(!text.contains('@'));
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_0000_0074),
            ..ProptestConfig::default()
        })]

        #[test]
        fn unfolded_and_wire_agree_for_single_line_fields(
            name in "[!-9;-~]{1,32}",
            value in "[^\r\n]{0,64}",
            body in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            let mut raw = format!("{name}:{value}\r\n\r\n").into_bytes();
            raw.extend_from_slice(&body);
            prop_assert_eq!(
                inspect(&raw, Policy::MAX),
                inspect_unfolded(&[(&name, &value)], Policy::MAX)
            );
        }
    }
}
