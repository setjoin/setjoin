//! Tag one decoded, unfolded Subject for an authorized transport rule.
//! Apply all rules before folding for the wire. A sender can supply the same
//! text, so an existing tag is never proof of a prior policy decision.
#![forbid(unsafe_code)]

pub use crate::transport_actions::Placement;
use std::fmt::Write;

const FIELD: &str = "Subject: ";
/// Includes any padding supplied by the rule.
pub const MAX_TAG_BYTES: usize = 128;
/// Keep the decoded field admissible to the transport header policy.
pub const MAX_SUBJECT_BYTES: usize = crate::header_stamp_guard::MAX_LINE_BYTES - FIELD.len();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Inserted,
    AlreadyPresent,
}

/// No message or rule content in diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidTag,
    TagTooLong,
    InvalidSubject,
    SubjectTooLong,
    Allocation,
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}'
        )
}

fn validate_subject(subject: &str) -> Result<(), Error> {
    if subject.len() > MAX_SUBJECT_BYTES {
        return Err(Error::SubjectTooLong);
    }
    if subject.chars().any(|c| c != '\t' && forbidden(c)) {
        return Err(Error::InvalidSubject);
    }
    Ok(())
}

/// Ignore outer tag padding. Match a complete, case-sensitive tag at the
/// requested edge, allowing RFC 5322 spaces and tabs around it. Preserve all
/// original subject bytes and add a space only where needed for separation.
/// Any failure leaves the subject unchanged.
pub fn apply(subject: &mut String, tag: &str, placement: Placement) -> Result<Outcome, Error> {
    if tag.len() > MAX_TAG_BYTES {
        return Err(Error::TagTooLong);
    }
    if tag.chars().any(forbidden) {
        return Err(Error::InvalidTag);
    }
    let tag = tag.trim();
    if tag.is_empty() {
        return Err(Error::InvalidTag);
    }
    validate_subject(subject)?;

    let wsp = [' ', '\t'];
    let trimmed = subject.trim_matches(wsp);
    let (present, separated) = match placement {
        Placement::Prepend => (
            trimmed
                .strip_prefix(tag)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(wsp)),
            subject.starts_with(wsp),
        ),
        Placement::Append => (
            trimmed
                .strip_suffix(tag)
                .is_some_and(|rest| rest.is_empty() || rest.ends_with(wsp)),
            subject.ends_with(wsp),
        ),
    };
    if present {
        return Ok(Outcome::AlreadyPresent);
    }

    let space = !subject.is_empty() && !separated;
    let added = tag
        .len()
        .checked_add(usize::from(space))
        .ok_or(Error::SubjectTooLong)?;
    if subject
        .len()
        .checked_add(added)
        .ok_or(Error::SubjectTooLong)?
        > MAX_SUBJECT_BYTES
    {
        return Err(Error::SubjectTooLong);
    }
    subject
        .try_reserve_exact(added)
        .map_err(|_| Error::Allocation)?;
    match placement {
        Placement::Prepend => {
            if space {
                subject.insert(0, ' ');
            }
            subject.insert_str(0, tag);
        }
        Placement::Append => {
            if space {
                subject.push(' ');
            }
            subject.push_str(tag);
        }
    }
    Ok(Outcome::Inserted)
}

/// Serialize the complete Subject field without a terminating CRLF.
/// Encode the entire value when folding so the whitespace between adjacent
/// encoded words can be discarded without losing any original whitespace.
/// Escape literal encoded-word introducers to prevent a second interpretation.
pub fn fold_subject(subject: &str) -> Result<String, Error> {
    // RFC 2047 sections 2 and 5. Each continuation starts with one space,
    // leaving at most 75 bytes for a complete encoded word.
    const LINE: usize = 76;
    const OPEN: &str = "=?UTF-8?Q?";
    const CLOSE: &str = "?=";
    validate_subject(subject)?;
    let mut out = String::new();
    out.try_reserve(LINE).map_err(|_| Error::Allocation)?;
    out.push_str(FIELD);
    if subject.is_ascii()
        && subject.len() <= LINE - FIELD.len()
        && !subject.contains("=?")
        && subject.trim_ascii() == subject
    {
        out.push_str(subject);
        return Ok(out);
    }

    out.push_str(OPEN);
    let mut remaining = LINE - FIELD.len() - OPEN.len() - CLOSE.len();
    for c in subject.chars() {
        // Keep each UTF-8 scalar and all its =XX escapes in the same word.
        let escape = c != ' ' && (!c.is_ascii_graphic() || matches!(c, '=' | '?' | '_'));
        let width = if escape {
            c.len_utf8().checked_mul(3).ok_or(Error::SubjectTooLong)?
        } else {
            1
        };
        if width > remaining {
            out.push_str(CLOSE);
            out.try_reserve(2 + LINE).map_err(|_| Error::Allocation)?;
            out.push_str("\r\n ");
            out.push_str(OPEN);
            remaining = LINE - 1 - OPEN.len() - CLOSE.len();
        }
        remaining = remaining.checked_sub(width).ok_or(Error::SubjectTooLong)?;
        if escape {
            for byte in c.encode_utf8(&mut [0; 4]).bytes() {
                write!(out, "={byte:02X}").map_err(|_| Error::Allocation)?;
            }
        } else {
            out.push(if c == ' ' { '_' } else { c });
        }
    }
    out.push_str(CLOSE);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Outcome::{AlreadyPresent, Inserted};
    use Placement::{Append, Prepend};

    #[test]
    fn retries_preserve_original_spacing_and_only_match_the_requested_edge() {
        for (placement, original, expected) in [
            (Prepend, "", "[EXT]"),
            (Append, "", "[EXT]"),
            (Prepend, "a\tb", "[EXT] a\tb"),
            (Append, "a\tb", "a\tb [EXT]"),
            (Prepend, "\t a", "[EXT]\t a"),
            (Append, "a  ", "a  [EXT]"),
            (Prepend, "a [EXT]", "[EXT] a [EXT]"),
            (Append, "[EXT] a", "[EXT] a [EXT]"),
            (Prepend, "a [EXT] b", "[EXT] a [EXT] b"),
            (Append, "[ext]", "[ext] [EXT]"),
        ] {
            let mut subject = original.to_owned();
            assert_eq!(apply(&mut subject, " [EXT] ", placement), Ok(Inserted));
            for _ in 0..3 {
                assert_eq!(apply(&mut subject, "[EXT]", placement), Ok(AlreadyPresent));
            }
            assert!(subject == expected);
        }
        for placement in [Prepend, Append] {
            let mut subject = "\t[EXT]\ta\t[EXT] ".to_owned();
            let original = subject.clone();
            assert_eq!(apply(&mut subject, "[EXT]", placement), Ok(AlreadyPresent));
            assert!(subject == original);
        }
    }

    #[test]
    fn partial_words_do_not_suppress_a_tag() {
        let mut subject = "EXTERNAL TEXT".to_owned();
        assert_eq!(apply(&mut subject, "EXT", Prepend), Ok(Inserted));
        assert_eq!(apply(&mut subject, "EXT", Append), Ok(Inserted));
        assert!(subject == "EXT EXTERNAL TEXT EXT");
    }

    #[test]
    fn validates_before_trimming_or_skipping_with_content_free_errors() {
        for tag in ["", "   ", "\u{a0}\u{3000}", "\tX", "X\tY", "X\n"] {
            let mut subject = "X private".to_owned();
            assert_eq!(apply(&mut subject, tag, Prepend), Err(Error::InvalidTag));
        }
        for control in [
            "\r",
            "\n",
            "\r\n Bcc:",
            "\r\n\t",
            "\0",
            "\u{7f}",
            "\u{85}",
            "\u{ad}",
            "\u{34f}",
            "\u{61c}",
            "\u{180e}",
            "\u{200b}",
            "\u{200e}",
            "\u{200f}",
            "\u{2028}",
            "\u{2029}",
            "\u{202a}",
            "\u{202e}",
            "\u{2066}",
            "\u{2069}",
            "\u{feff}",
            "\u{e0001}",
            "\u{e007f}",
        ] {
            let tag = format!("X{control}private");
            let original = format!("X {tag} X");
            for placement in [Prepend, Append] {
                let mut subject = original.clone();
                let result = apply(&mut subject, "X", placement);
                assert_eq!(result, Err(Error::InvalidSubject));
                assert_eq!(format!("{result:?}"), "Err(InvalidSubject)");
                assert!(subject == original);
                assert_eq!(fold_subject(&subject).err(), Some(Error::InvalidSubject));
                let mut valid = "X private X".to_owned();
                let result = apply(&mut valid, &tag, placement);
                assert_eq!(result, Err(Error::InvalidTag));
                assert_eq!(format!("{result:?}"), "Err(InvalidTag)");
            }
        }
    }

    #[test]
    fn utf8_caps_include_tag_padding_and_required_separator_and_never_truncate() {
        let tag = "é".repeat(MAX_TAG_BYTES / 2);
        for placement in [Prepend, Append] {
            let mut subject = "x".repeat(MAX_SUBJECT_BYTES - tag.len() - 1);
            assert_eq!(apply(&mut subject, &tag, placement), Ok(Inserted));
            assert_eq!(subject.len(), MAX_SUBJECT_BYTES);
            assert_eq!(apply(&mut subject, &tag, placement), Ok(AlreadyPresent));
            let padded = format!("{tag} ");
            assert_eq!(
                apply(&mut subject, &padded, placement),
                Err(Error::TagTooLong)
            );

            let mut over = "x".repeat(MAX_SUBJECT_BYTES - tag.len());
            let original = over.clone();
            assert_eq!(
                apply(&mut over, &tag, placement),
                Err(Error::SubjectTooLong)
            );
            assert!(over == original);

            subject.push('x');
            assert_eq!(
                apply(&mut subject, &tag, placement),
                Err(Error::SubjectTooLong)
            );
            assert_eq!(fold_subject(&subject).err(), Some(Error::SubjectTooLong));
        }
    }

    #[test]
    fn short_ascii_is_plain_and_encoded_word_syntax_is_literal() -> Result<(), Error> {
        assert!(fold_subject("a\tb")? == "Subject: a\tb");
        assert!(fold_subject("=?UTF-8?Q?x?=")? == "Subject: =?UTF-8?Q?=3D=3FUTF-8=3FQ=3Fx=3F=3D?=");
        assert!(fold_subject("é _?\t=")? == "Subject: =?UTF-8?Q?=C3=A9_=5F=3F=09=3D?=");
        Ok(())
    }

    #[test]
    fn folds_only_between_independently_decodable_words() -> Result<(), Error> {
        for original in [
            "a".repeat(MAX_SUBJECT_BYTES),
            "=".repeat(MAX_SUBJECT_BYTES),
            "🦀多é _?\t".repeat(70),
            format!("{}🦀{}", "x".repeat(54), "é".repeat(60)),
        ] {
            let field = fold_subject(&original)?;
            assert!(field.contains("\r\n "));
            let mut decoded = String::new();
            for (index, line) in field.split("\r\n").enumerate() {
                assert!(line.len() <= 76);
                let prefix = if index == 0 { "Subject: " } else { " " };
                let word = line.strip_prefix(prefix).unwrap();
                assert!(word.len() <= 75 && word.bytes().all(|b| b.is_ascii_graphic()));
                let payload = word
                    .strip_prefix("=?UTF-8?Q?")
                    .unwrap()
                    .strip_suffix("?=")
                    .unwrap();
                assert!(!payload.is_empty() && !payload.contains('?'));
                let mut chars = payload.chars();
                let mut bytes = Vec::new();
                while let Some(c) = chars.next() {
                    bytes.push(match c {
                        '_' => b' ',
                        '=' => {
                            let hi = chars.next().unwrap().to_digit(16).unwrap();
                            let lo = chars.next().unwrap().to_digit(16).unwrap();
                            (hi * 16 + lo) as u8
                        }
                        _ => c as u8,
                    });
                }
                decoded.push_str(std::str::from_utf8(&bytes).unwrap());
            }
            assert!(decoded == original);
        }
        Ok(())
    }
}
