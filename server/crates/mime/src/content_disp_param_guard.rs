//! RFC 2183 preflight for one MIME entity. Run separately on each part,
//! before any first-match lookup. Absence and a disposition without a filename
//! are both legal. No header text or filename leaves this module.
//!
//! Use the strict parameter profile (including RFC 2231 continuations). Reject
//! encoded-word markers even when assembled from fragments. This check does
//! not determine the actual file type or authorize opening an attachment.
#![forbid(unsafe_code)]

use crate::attachment_filename_guard::{self as filename, FilenameError};
use crate::header_dup_critical_guard as headers;
use crate::header_param_inject_guard as params;

const FIELD: &str = "Content-Disposition";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Inclusive decoded UTF-8 byte limit. The shared basename guard also
    /// enforces its independent Unicode scalar limit.
    pub max_filename_bytes: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_filename_bytes: filename::MAX_FILENAME_BYTES,
    };

    fn validate(self) -> Result<(), Error> {
        if !(1..=Self::MAX.max_filename_bytes).contains(&self.max_filename_bytes) {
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
pub enum Disposition {
    Inline,
    Attachment,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    Headers(headers::Error),
    DuplicateDisposition,
    FieldTooLarge,
    InvalidDisposition,
    Parameters(params::Error),
    Filename(FilenameError),
    Allocation,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MIME disposition rejected ({self:?})")
    }
}

impl std::error::Error for Error {}

/// Inspect a nonempty block of CRLF-framed headers including the blank separator.
/// The shared header check bounds the scan and rejects disguised folds.
/// Body bytes, including the headers of child entities, remain opaque.
pub fn inspect(raw: &[u8], policy: Policy) -> Result<Option<Disposition>, Error> {
    policy.validate()?;
    headers::inspect(raw, headers::Policy::MAX).map_err(Error::Headers)?;

    // Content-Disposition is not in the shared singleton list. Unfold only
    // this field, preserving the leading SP/HTAB of every continuation.
    let mut value = None;
    let mut collecting = false;
    for wire in raw.split_inclusive(|&b| b == b'\n') {
        let line = wire
            .strip_suffix(b"\r\n")
            .ok_or(Error::InvalidDisposition)?;
        if line.is_empty() {
            break;
        }
        let line = std::str::from_utf8(line).map_err(|_| Error::InvalidDisposition)?;
        let part = if line.starts_with([' ', '\t']) {
            if !collecting {
                continue;
            }
            line
        } else {
            let (name, first) = line.split_once(':').ok_or(Error::InvalidDisposition)?;
            collecting = name.eq_ignore_ascii_case(FIELD);
            if !collecting {
                continue;
            }
            if value.is_some() {
                return Err(Error::DuplicateDisposition);
            }
            first
        };
        let field = value.get_or_insert_with(String::new);
        if field
            .len()
            .checked_add(part.len())
            .is_none_or(|n| n > filename::MAX_HEADER_BYTES)
        {
            return Err(Error::FieldTooLarge);
        }
        field
            .try_reserve(part.len())
            .map_err(|_| Error::Allocation)?;
        field.push_str(part);
    }
    value.as_deref().map(|v| check(v, policy)).transpose()
}

/// Inspect a nonempty list of unfolded, still-encoded fields in wire order. Preserve
/// every occurrence. A map or a first-match value cannot prove uniqueness.
pub fn inspect_unfolded(
    fields: &[(&str, &str)],
    policy: Policy,
) -> Result<Option<Disposition>, Error> {
    policy.validate()?;
    headers::inspect_unfolded(fields, headers::Policy::MAX).map_err(Error::Headers)?;
    let mut values = fields
        .iter()
        .filter_map(|&(name, value)| name.eq_ignore_ascii_case(FIELD).then_some(value));
    let first = values.next();
    if values.next().is_some() {
        return Err(Error::DuplicateDisposition);
    }
    first.map(|v| check(v, policy)).transpose()
}

fn check(value: &str, policy: Policy) -> Result<Disposition, Error> {
    if value.len() > filename::MAX_HEADER_BYTES {
        return Err(Error::FieldTooLarge);
    }
    // Check duplicate representations and encoded-word markers before
    // reading the normalized keys. Only parse the original wire bytes.
    let wire = value.as_bytes();
    params::inspect_content_disposition(wire, params::Policy::MAX).map_err(Error::Parameters)?;
    let (kind, parameters) =
        crate::parse_content_disposition(wire).map_err(|_| Error::InvalidDisposition)?;
    let disposition = match kind.as_slice() {
        b"inline" => Disposition::Inline,
        b"attachment" => Disposition::Attachment,
        _ => return Err(Error::InvalidDisposition),
    };

    // RFC 2231 assembly is final. Never pass these bytes to a word decoder.
    // Match the attachment guard's legacy 'name' alias and require agreement.
    let mut selected = None;
    for (key, bytes) in &parameters {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| Error::Parameters(params::Error::UnsafeValue))?;
        if text.chars().any(|c| !c.is_ascii() && c.is_whitespace()) {
            return Err(Error::Parameters(params::Error::UnsafeValue));
        }
        if matches!(key.as_slice(), b"filename" | b"name") {
            if text.len() > policy.max_filename_bytes {
                return Err(Error::Filename(FilenameError::TooLong));
            }
            filename::validate_attachment_filename(text).map_err(Error::Filename)?;
            if selected.replace(text).is_some_and(|other| other != text) {
                return Err(Error::Filename(FilenameError::ConflictingNames));
            }
        }
    }
    Ok(disposition)
}

#[cfg(test)]
mod tests {
    use super::{Disposition::*, *};
    use proptest::{prelude::*, test_runner::RngSeed};

    fn field(value: &str) -> Result<Option<Disposition>, Error> {
        inspect_unfolded(&[(FIELD, value)], Policy::default())
    }

    #[test]
    fn exact_tokens_optional_names_and_quoted_delimiters() {
        assert!(inspect_unfolded(&[], Policy::MAX).is_err());
        assert_eq!(inspect_unfolded(&[("X-Test", "a")], Policy::MAX), Ok(None));
        assert_eq!(field("\tInLiNe \t"), Ok(Some(Inline)));
        assert_eq!(field("ATTACHMENT; size=12"), Ok(Some(Attachment)));
        assert_eq!(
            field("attachment; name=a; filename*=UTF-8''%61"),
            Ok(Some(Attachment))
        );
        assert_eq!(
            field("inline;\tFileName = \"Q1; filename=archive.tar.gz\""),
            Ok(Some(Inline))
        );
        for value in [
            "",
            " ",
            "attached",
            "inlineX",
            "x-attachment",
            "inline attachment",
            "form-data",
            "attachment, inline",
            "inline/other",
            "\"inline\"",
            "inline;",
            "inline; filename=",
            "inline; filename=\"\"",
            "inline; filename=\"a",
        ] {
            assert!(field(value).is_err());
        }
    }

    #[test]
    fn uniqueness_is_per_entity_and_precedes_parameter_parsing() {
        let parent = b"Content-Disposition: inline\r\n\r\n";
        let child = b"content-disposition:\tAttachment;\r\n\tfilename=a.txt\r\n\r\n\xff";
        let message = [parent.as_slice(), child].concat();
        assert_eq!(inspect(&message, Policy::MAX), Ok(Some(Inline)));
        assert_eq!(inspect(child, Policy::MAX), Ok(Some(Attachment)));
        let body_only = [b"X-Content-Disposition: value\r\n\r\n".as_slice(), child].concat();
        assert_eq!(inspect(&body_only, Policy::MAX), Ok(None));

        for first in ["inline", "attachment", "", "inline; filename="] {
            let raw = format!(
                "Content-Disposition: {first}\r\nX: a\r\n b\r\ncOnTeNt-DisPosition: inline\r\n\r\n"
            );
            assert_eq!(
                inspect(raw.as_bytes(), Policy::MAX),
                Err(Error::DuplicateDisposition)
            );
            assert_eq!(
                inspect_unfolded(
                    &[(FIELD, first), ("content-disposition", "inline")],
                    Policy::MAX
                ),
                Err(Error::DuplicateDisposition)
            );
        }
    }

    #[test]
    fn framing_and_folds_cannot_hide_fields_or_remove_filename_bytes() {
        for raw in [
            "Content-Disposition: inline\n\n",
            "Content-Disposition: inline\r\n",
            "Content-Disposition : inline\r\n\r\n",
            "X: x\r\n\tContent-Disposition: inline\r\n\r\n",
            "Content-Disposition: inline\r\n Content-Disposition: inline\r\n\r\n",
            "Content-Disposition: inline;\r\n filename=\"a\r\n\tb\"\r\n\r\n",
            "Content-Disposition: attachment;\r\n filename=bad.pdf.exe\r\n\r\n",
        ] {
            assert!(inspect(raw.as_bytes(), Policy::MAX).is_err());
        }
        let raw = b"Content-Disposition: inline; filename=\"a\r\n  b\"\r\n\r\n";
        assert_eq!(
            inspect(
                raw,
                Policy {
                    max_filename_bytes: 4
                }
            ),
            Ok(Some(Inline))
        );
        assert_eq!(
            inspect(
                raw,
                Policy {
                    max_filename_bytes: 3
                }
            ),
            Err(Error::Filename(FilenameError::TooLong))
        );
    }

    #[test]
    fn reject_duplicate_ambiguous_and_malformed_parameters() {
        for params in [
            "filename=a; FILENAME=a",
            "filename=a; filename*=UTF-8''a",
            "filename*=UTF-8''a; Filename=b",
            "filename*=utf-8''a; FILENAME*=utf-8''b",
            "filename*1=b; filename*0=a; filename=ab",
            "filename*0*=utf-8''a; FILENAME*1=b; filename*=utf-8''ab",
            "filename*0=a; filename*0*=utf-8''b",
            "filename*0=a; filename*2=c",
            "filename*18446744073709551616=z",
            "filename*=unknown''abc",
            "filename*=utf-8''%FF",
            "filename*=utf-8''bad%0",
            "x*=utf-8''a%C2%A0b",
            "filename=a; name=b",
            "x=\"a; filename=ok\"; filename=b; filename=c",
        ] {
            assert!(field(&format!("attachment; {params}")).is_err());
        }
    }

    #[test]
    fn never_decode_an_extended_value_as_an_encoded_word() {
        // A second pass would turn each of the first two values into safe 'a'.
        for params in [
            "filename*=UTF-8''%3D%3Futf-8%3FQ%3Fa%3F%3D",
            "filename*1*=%3Futf-8%3FB%3FYQ%3D%3D%3F%3D; filename*0*=utf-8''%3D",
            "filename=\"=?utf-8?Q?a?=\"",
            "filename*=utf-8''a%252Fb",
        ] {
            assert_eq!(
                field(&format!("attachment; {params}")),
                Err(Error::Parameters(params::Error::UnsafeValue))
            );
        }
    }

    #[test]
    fn reject_paths_devices_and_disguised_executables_after_assembly() {
        for name in [
            "dir/file",
            r"dir\file",
            "a..b",
            "a:b",
            "cOn",
            "nul.pdf",
            "AUX .txt",
            "PRN",
            "a.pdf.ExE",
            "a.Js.txt",
            "a.jpg.scr",
            "a.txt.cmd ",
            "a\tb",
        ] {
            assert!(field(&format!("inline; filename=\"{name}\"")).is_err());
        }
        for prefix in ["coM", "LpT"] {
            for n in 1..=9 {
                assert_eq!(
                    field(&format!("attachment; filename={prefix}{n}.txt")),
                    Err(Error::Filename(FilenameError::ReservedDevice))
                );
            }
        }
        for params in [
            "filename*=utf-8''a%2Fb",
            "filename*=utf-8''a%5Cb",
            "filename*1*=%2eb; filename*0*=utf-8''a%2e",
            "filename*=us-ascii''%43oN.txt",
            "filename*0*=utf-8''a.pdf%2e; filename*1=EXE",
            "name*=utf-8''a.pdf.exe",
        ] {
            assert!(field(&format!("attachment; {params}")).is_err());
        }
        assert_eq!(
            field("attachment; filename=com10.tar.gz"),
            Ok(Some(Attachment))
        );
    }

    #[test]
    fn reject_controls_invisible_text_and_non_ascii_spaces() {
        use std::fmt::Write as _;
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}', '\u{ad}', '\u{34f}', '\u{61c}', '\u{115f}', '\u{1160}', '\u{200b}',
                '\u{200f}', '\u{2028}', '\u{202e}', '\u{202f}', '\u{2066}', '\u{2069}', '\u{3000}',
                '\u{3164}', '\u{feff}', '\u{ffa0}',
            ])
        {
            assert!(field(&format!("inline; filename=\"a{c}b\"")).is_err());
            let mut wire = String::from("attachment; filename*=UTF-8''a");
            for b in c.encode_utf8(&mut [0; 4]).bytes() {
                write!(wire, "%{b:02X}").unwrap();
            }
            wire.push('b');
            assert!(field(&wire).is_err());
        }
    }

    #[test]
    fn policy_is_checked_first_and_counts_decoded_utf8_bytes_inclusively() {
        for max_filename_bytes in [0, filename::MAX_FILENAME_BYTES + 1, usize::MAX] {
            let policy = Policy { max_filename_bytes };
            assert_eq!(inspect(b"invalid", policy), Err(Error::InvalidPolicy));
            assert_eq!(inspect_unfolded(&[], policy), Err(Error::InvalidPolicy));
        }
        let fields = [(
            FIELD,
            "inline; FILENAME*1*=%82%ac; filename*0*=UTF-8'en'%E2",
        )];
        assert_eq!(
            inspect_unfolded(
                &fields,
                Policy {
                    max_filename_bytes: 3
                }
            ),
            Ok(Some(Inline))
        );
        assert_eq!(
            inspect_unfolded(
                &fields,
                Policy {
                    max_filename_bytes: 2
                }
            ),
            Err(Error::Filename(FilenameError::TooLong))
        );
        let exact = format!("attachment; filename*=utf-8''{}", "%E2%82%AC".repeat(85));
        assert_eq!(field(&exact), Ok(Some(Attachment)));
        assert_eq!(
            field(&format!("{exact}a")),
            Err(Error::Filename(FilenameError::TooLong))
        );
        let mut padded = "inline".to_owned();
        padded.push_str(&" ".repeat(filename::MAX_HEADER_BYTES - padded.len()));
        assert_eq!(field(&padded), Ok(Some(Inline)));
        padded.push(' ');
        assert_eq!(field(&padded), Err(Error::FieldTooLarge));
    }

    #[test]
    fn diagnostics_and_successes_retain_no_input() {
        for value in [
            "private_marker",
            "inline; filename=private_marker",
            "inline; filename=private_marker.pdf.exe",
            "attachment; filename*=private_marker''x",
        ] {
            let result = field(value);
            assert!(!format!("{result:?}").contains("private_marker"));
            if let Err(error) = result {
                assert!(!error.to_string().contains("private_marker"));
                assert!(std::error::Error::source(&error).is_none());
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_0000_0077),
            ..ProptestConfig::default()
        })]

        #[test]
        fn folded_and_unfolded_fields_agree(
            suffix in r#"[a-zA-Z0-9.;%=*'?" /\\]{0,80}"#,
            max_filename_bytes in 1..=filename::MAX_FILENAME_BYTES,
        ) {
            let policy = Policy { max_filename_bytes };
            let raw = format!("Content-Disposition: inline;\r\n\tfilename=\"{suffix}\"\r\n\r\n");
            let value = format!(" inline;\tfilename=\"{suffix}\"");
            prop_assert_eq!(
                inspect(raw.as_bytes(), policy),
                inspect_unfolded(&[(FIELD, &value)], policy)
            );
        }
    }
}
