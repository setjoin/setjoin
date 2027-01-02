//! Strict wire checks before MIME unfolding or first-match field lookup.
//! Neither the result nor the diagnostics retain any message data.
#![forbid(unsafe_code)]

/// Physical octets excluding CRLF (RFC 5322 section 2.1.1).
pub const MAX_LINE_BYTES: usize = 998;
/// Match the SMTP ARC and Received header budgets. Count logical fields.
pub const MAX_FIELDS: usize = 256;
/// Include the name, colon, continuations and every terminating CRLF.
pub const MAX_FIELD_BYTES: usize = 16 * 1024;
/// Exclude the empty separator line and the body.
pub const MAX_HEADER_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeaderError {
    InvalidFraming,
    LineTooLong,
    TooManyFields,
    FieldTooLarge,
    HeadersTooLarge,
    InvalidName,
    InvalidValue,
    InvalidFold,
    DuplicateSingleton,
}

impl std::fmt::Display for HeaderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidFraming => "invalid header framing",
            Self::LineTooLong => "header line exceeds octet limit",
            Self::TooManyFields => "too many header fields",
            Self::FieldTooLarge => "header field exceeds byte limit",
            Self::HeadersTooLarge => "header block exceeds byte limit",
            Self::InvalidName => "invalid header field name",
            Self::InvalidValue => "invalid header field value",
            Self::InvalidFold => "invalid header continuation",
            Self::DuplicateSingleton => "duplicate singleton header",
        })
    }
}

impl std::error::Error for HeaderError {}

fn valid_name(name: &str) -> bool {
    // The caller split at the first colon, leaving RFC 5322 ftext only.
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_graphic())
}

fn forbidden(c: char) -> bool {
    // C0/DEL/C1 except HTAB, format controls (including bidi), Unicode
    // line breaks, blank fillers and default-ignorable code points.
    (c.is_control() && c != '\t')
        || matches!(
            c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
                | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}' | '\u{1160}'
                | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
                | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

/// Check a single unfolded UTF-8 value, including after encoded-word decoding.
/// Horizontal tabs are legal. CR and LF are never legal at this boundary.
pub fn validate_unfolded_value(value: &str) -> Result<(), HeaderError> {
    if value.len() > MAX_FIELD_BYTES {
        return Err(HeaderError::FieldTooLarge);
    }
    if value.chars().any(forbidden) {
        return Err(HeaderError::InvalidValue);
    }
    Ok(())
}

/// Check a nonempty, CRLF-terminated header section of a raw message.
/// Require the blank separator and leave all subsequent bytes opaque.
/// Ordinary folds retain their leading space or tab when unfolded. Reject
/// whitespace-only folds and apparent fields hidden behind indentation.
/// This checks wire text only. Check decoded values separately before reuse.
pub fn validate_headers(message: &[u8]) -> Result<(), HeaderError> {
    use HeaderError::*;

    let mut singletons = [
        ("From", false),
        ("Sender", false),
        ("Reply-To", false),
        ("To", false),
        ("Cc", false),
        ("Bcc", false),
        ("Subject", false),
        ("Date", false),
        ("Message-ID", false),
        ("In-Reply-To", false),
        ("References", false),
        ("MIME-Version", false),
        ("Content-ID", false),
        ("Content-Type", false),
        ("Content-Transfer-Encoding", false),
    ];
    let mut fields_left = MAX_FIELDS;
    let mut bytes_left = MAX_HEADER_BYTES;
    let mut field_left = 0usize;
    // Bound the search even when the message has no line endings.
    let window = message.get(..MAX_HEADER_BYTES + 2).unwrap_or(message);
    for wire in window.split_inclusive(|&b| b == b'\n') {
        if wire == b"\r\n" {
            return if fields_left == MAX_FIELDS {
                Err(InvalidFraming)
            } else {
                Ok(())
            };
        }
        bytes_left = bytes_left.checked_sub(wire.len()).ok_or(HeadersTooLarge)?;
        let line = wire.strip_suffix(b"\r\n").ok_or(InvalidFraming)?;
        if line.len() > MAX_LINE_BYTES {
            return Err(LineTooLong);
        }
        if line.contains(&b'\r') {
            return Err(InvalidFraming);
        }
        let text = std::str::from_utf8(line).map_err(|_| InvalidValue)?;
        let value = if text.starts_with([' ', '\t']) {
            let content = text.trim_start();
            if fields_left == MAX_FIELDS
                || content.is_empty()
                || content
                    .split_once(':')
                    .is_some_and(|(name, _)| valid_name(name.trim_end()))
            {
                return Err(InvalidFold);
            }
            text
        } else {
            fields_left = fields_left.checked_sub(1).ok_or(TooManyFields)?;
            field_left = MAX_FIELD_BYTES;
            let (name, value) = text.split_once(':').ok_or(InvalidName)?;
            if !valid_name(name) {
                return Err(InvalidName);
            }
            for (singleton, seen) in &mut singletons {
                if name.eq_ignore_ascii_case(singleton) && std::mem::replace(seen, true) {
                    return Err(DuplicateSingleton);
                }
            }
            value
        };
        field_left = field_left.checked_sub(wire.len()).ok_or(FieldTooLarge)?;
        validate_unfolded_value(value)?;
    }
    Err(InvalidFraming)
}

#[cfg(test)]
mod tests {
    use super::{HeaderError::*, *};
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    #[test]
    fn accepts_utf8_tabs_repeated_trace_fields_and_ordinary_folds() {
        let message = concat!(
            "Received: first\r\n",
            "Received: second\r\n",
            "Subject: café\t東京\r\n",
            " more words\r\n",
            "\tand\ttabs\r\n",
            "X-Empty:\r\n\r\n"
        );
        assert_eq!(validate_headers(message.as_bytes()), Ok(()));
        assert_eq!(validate_unfolded_value("café\t東京 more words"), Ok(()));
        assert_eq!(validate_unfolded_value("a\r\n b"), Err(InvalidValue));
    }

    #[test]
    fn requires_unambiguous_crlf_framing() {
        for raw in [
            b"".as_slice(),
            b"\r\nFrom: hidden\r\n\r\n",
            b"X: missing separator\r\n",
            b"X: truncated\r",
            b"X: bare\rFrom: hidden\r\n\r\n",
            b"X: bare\nFrom: hidden\r\n\r\n",
            b"X: doubled\r\r\n\r\n",
            b"X: mixed\r\n\n",
            b"X: lf\n\nbody",
        ] {
            assert_eq!(validate_headers(raw), Err(InvalidFraming));
        }
    }

    #[test]
    fn rejects_invalid_names_and_ambiguous_folds() {
        for line in [": value", "missing", "From : x", "X\tY: x", "Fröm: a"] {
            assert_eq!(
                validate_headers(format!("{line}\r\n\r\n").as_bytes()),
                Err(InvalidName)
            );
        }
        for lines in [
            " orphan",
            "\torphan",
            "X: a\r\n \t",
            "X: a\r\n \r\n next",
            "X: a\r\n\t From: hidden",
            "X: a\r\n Subject \t: hidden",
            "X: a\r\n valid\r\n\tX-Other: hidden",
        ] {
            assert_eq!(
                validate_headers(format!("{lines}\r\n\r\n").as_bytes()),
                Err(InvalidFold)
            );
        }
    }

    #[test]
    fn singletons_are_case_insensitive_even_across_folds() {
        let fields =
            "From: a\r\nSender: b\r\nSubject:\r\n continued\r\nDate: d\r\nMessage-ID: e\r\n";
        assert_eq!(validate_headers(format!("{fields}\r\n").as_bytes()), Ok(()));
        for name in ["fROM", "sENder", "SUBJECT", "date", "Message-Id"] {
            let message = format!("{fields}{name}: private-marker\r\n\r\n");
            let error = validate_headers(message.as_bytes()).unwrap_err();
            assert_eq!(error, DuplicateSingleton);
            assert!(!format!("{error:?} {error}").contains("private-marker"));
        }
    }

    #[test]
    fn rejects_controls_formatting_and_invalid_utf8_on_every_line() {
        let controls = ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}');
        for c in controls.filter(|&c| c != '\t').chain([
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200d}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2060}',
            '\u{2067}',
            '\u{2069}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{e0001}',
            '\u{e0100}',
        ]) {
            assert_eq!(
                validate_unfolded_value(&format!("a{c}b")),
                Err(InvalidValue)
            );
            for prefix in ["X: ", "X: ok\r\n\t"] {
                assert!(validate_headers(format!("{prefix}a{c}b\r\n\r\n").as_bytes()).is_err());
            }
        }
        assert_eq!(validate_headers(b"X: \x85\r\n\r\n"), Err(InvalidValue));
        assert_eq!(
            validate_headers(b"X: ok\r\n \xff\r\n\r\n"),
            Err(InvalidValue)
        );
    }

    #[test]
    fn counts_octets_including_names_and_indentation_but_excluding_crlf() {
        for (prefix, width) in [("X:", 2), ("X: a\r\n\t", 1)] {
            let line = format!("{prefix}{}é", "a".repeat(998 - width - 2));
            assert_eq!(
                validate_headers(format!("{line}\r\n\r\n").as_bytes()),
                Ok(())
            );
            assert_eq!(
                validate_headers(format!("{line}a\r\n\r\n").as_bytes()),
                Err(LineTooLong)
            );
        }
    }

    #[test]
    fn counts_fields_once_and_charges_all_fold_bytes_before_unfolding() {
        let fields = "X: a\r\n b\r\n".repeat(MAX_FIELDS);
        assert_eq!(validate_headers(format!("{fields}\r\n").as_bytes()), Ok(()));
        assert_eq!(
            validate_headers(format!("{fields}X:\r\n\r\n").as_bytes()),
            Err(TooManyFields)
        );

        let field = format!("X:{}\r\n", "\r\n x".repeat((MAX_FIELD_BYTES - 4) / 4));
        assert_eq!(field.len(), MAX_FIELD_BYTES);
        assert_eq!(validate_headers(format!("{field}\r\n").as_bytes()), Ok(()));
        // Split each full field into two without changing its wire size.
        // This isolates the total budget from the per-field limit.
        let pair = field.replacen("\r\n x", "\r\nY:", 1);
        let mut block = pair.repeat(MAX_HEADER_BYTES / MAX_FIELD_BYTES);
        assert_eq!(block.len(), MAX_HEADER_BYTES);
        assert_eq!(validate_headers(format!("{block}\r\n").as_bytes()), Ok(()));
        let extra = field.replacen("X:", "X:a", 1);
        assert_eq!(
            validate_headers(format!("{extra}\r\n").as_bytes()),
            Err(FieldTooLarge)
        );
        block.insert(block.len() - 2, 'x');
        assert_eq!(
            validate_headers(format!("{block}\r\n").as_bytes()),
            Err(HeadersTooLarge)
        );
        assert_eq!(
            validate_unfolded_value(&"a".repeat(MAX_FIELD_BYTES + 1)),
            Err(FieldTooLarge)
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_0000_0058),
            ..ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_body_bytes_cannot_supply_fields_or_change_the_verdict(
            bytes in proptest::collection::vec(any::<u8>(), 0..512)
        ) {
            let _ = validate_headers(&bytes);
            let mut message = b"From: a\r\n\r\nFrom: b\n\xff\0".to_vec();
            message.extend_from_slice(&bytes);
            prop_assert_eq!(validate_headers(&message), Ok(()));
        }
    }
}
