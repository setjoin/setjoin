//! Preflight one complete, decoded text/plain leaf, including the MIME default.
//! Legacy inline attachments bypass MIME part and filename checks. Reject the
//! opener alone, irrespective of sender authentication, mode, name or trailer.
//! Never extract a legacy file or trust a size declared inside the body.
#![forbid(unsafe_code)]

use crate::attachment_filename_guard::{validate_attachment_filename, FilenameError};
use crate::header_folding_abuse_guard::{validate_unfolded_value, MAX_FIELD_BYTES};

/// Positive, inclusive limits. Count line endings in the byte budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_body_bytes: usize,
    pub max_scanned_lines: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_body_bytes: crate::journal_envelope::MAX_ORIGINAL_BYTES,
        max_scanned_lines: 1_000_000,
    };

    fn validate(self) -> Result<(), Error> {
        if !(1..=Self::MAX.max_body_bytes).contains(&self.max_body_bytes)
            || !(1..=Self::MAX.max_scanned_lines).contains(&self.max_scanned_lines)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(())
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_body_bytes: 1 << 20,
            max_scanned_lines: 16_384,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    pub body_bytes: usize,
    pub scanned_lines: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    BodyBytesLimit,
    LineLimit,
    InvalidText,
    UnsafeFilename,
    DangerousExtension,
    Uuencode,
    Yenc,
    BinHex,
    Allocation,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MIME plain text rejected ({self:?})")
    }
}

impl std::error::Error for Error {}

/// Pass untrimmed UTF-8 after successful transfer and charset decoding.
/// Reject duplicate or conflicting filename/name parameters upstream. Supply
/// the final decoded basename, or None only when no name was supplied.
/// CRLF and LF terminate lines. A final unterminated line counts once.
pub fn inspect(
    body: &[u8],
    decoded_filename: Option<&str>,
    policy: Policy,
) -> Result<Report, Error> {
    policy.validate()?;
    if body.len() > policy.max_body_bytes {
        return Err(Error::BodyBytesLimit);
    }
    if let Some(name) = decoded_filename {
        check_filename(name)?;
    }

    let mut prefix = Vec::new();
    let mut report = Report {
        body_bytes: 0,
        scanned_lines: 0,
    };
    for wire in body
        .split_inclusive(|&byte| byte == b'\n')
        .take(policy.max_scanned_lines)
    {
        report.scanned_lines = report
            .scanned_lines
            .checked_add(1)
            .ok_or(Error::LineLimit)?;
        report.body_bytes = report
            .body_bytes
            .checked_add(wire.len())
            .ok_or(Error::BodyBytesLimit)?;
        let line = wire
            .strip_suffix(b"\r\n")
            .or_else(|| wire.strip_suffix(b"\n"))
            .unwrap_or(wire);
        let text = std::str::from_utf8(line).map_err(|_| Error::InvalidText)?;
        check_text(text)?;
        check_opener(text, &mut prefix)?;
    }
    // Never search for the end of a line beyond the budget.
    if report.body_bytes != body.len() {
        return Err(Error::LineLimit);
    }
    Ok(report)
}

fn check_filename(name: &str) -> Result<(), Error> {
    // An RFC 2231 result is final. Never run a word decoder on it.
    validate_attachment_filename(name).map_err(|error| match error {
        FilenameError::DisguisedExecutable => Error::DangerousExtension,
        _ => Error::UnsafeFilename,
    })?;
    // The shared basename guard catches double extensions but deliberately
    // leaves single extensions to the caller's file type policy.
    const BLOCKED: [&str; 7] = ["exe", "scr", "lnk", "ps1", "bat", "hta", "iso"];
    if name.rsplit_once('.').is_some_and(|(_, ext)| {
        BLOCKED
            .iter()
            .any(|bad| ext.trim().eq_ignore_ascii_case(bad))
    }) {
        return Err(Error::DangerousExtension);
    }
    Ok(())
}

// Reuse the shared control, bidi and invisible-character checks without
// imposing a header length limit on a long transfer-decoded body line.
fn check_text(mut text: &str) -> Result<(), Error> {
    while !text.is_empty() {
        let (chunk, rest) = text
            .split_at_checked(text.floor_char_boundary(MAX_FIELD_BYTES))
            .ok_or(Error::InvalidText)?;
        validate_unfolded_value(chunk).map_err(|_| Error::InvalidText)?;
        if chunk.chars().any(|c| !c.is_ascii() && c.is_whitespace()) {
            return Err(Error::InvalidText);
        }
        text = rest;
    }
    Ok(())
}

fn check_opener(line: &str, prefix: &mut Vec<u8>) -> Result<(), Error> {
    const BINHEX: &[u8] = b"(this file must be converted with binhex";
    // Clients can unquote replies and remove space stuffing. Fold ASCII
    // case and runs of SP/HTAB only in a bounded recognition prefix.
    let line = line.trim_start_matches([' ', '\t', '>']);
    if !matches!(line.as_bytes().first(), Some(b'b' | b'B' | b'=' | b'(')) {
        return Ok(());
    }
    prefix.clear();
    prefix
        .try_reserve(BINHEX.len())
        .map_err(|_| Error::Allocation)?;
    for byte in line.bytes() {
        let byte = match byte {
            b' ' | b'\t' if prefix.last() == Some(&b' ') => continue,
            b' ' | b'\t' => b' ',
            _ => byte.to_ascii_lowercase(),
        };
        prefix.push(byte);
        if prefix.len() == BINHEX.len() {
            break;
        }
    }
    // Accept no numeric mode, even if truncated or signed. Some readers
    // also treat two spaces after "begin" as an omitted mode.
    if prefix.starts_with(b"begin-base64")
        || prefix.strip_prefix(b"begin ").is_some_and(|tail| {
            matches!(tail, [b'0'..=b'9', ..] | [b'+' | b'-', b'0'..=b'9', ..])
                || line.as_bytes().get(5..7) == Some(b"  ")
        })
    {
        return Err(Error::Uuencode);
    }
    if prefix.starts_with(b"=ybegin") {
        return Err(Error::Yenc);
    }
    if prefix.starts_with(BINHEX) {
        return Err(Error::BinHex);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Error::*, *};
    use proptest::{prelude::*, test_runner::RngSeed};

    #[test]
    fn accepts_empty_text_and_mentions_in_prose() {
        for (text, lines) in [
            ("", 0),
            ("\n", 1),
            ("\r\n\nlast", 3),
            ("Begin here.\tRésumé 中文\r\n", 1),
            (
                "Beginning 644 examples\nWe discussed begin 644 and =ybegin.",
                2,
            ),
            ("(This file must be converted with another program)", 1),
        ] {
            assert_eq!(
                inspect(text.as_bytes(), Some("账单.v2.pdf"), Policy::default()),
                Ok(Report {
                    body_bytes: text.len(),
                    scanned_lines: lines
                })
            );
        }
    }

    #[test]
    fn rejects_openers_without_requiring_a_payload_or_trailer() {
        for (line, error) in [
            ("begin 644 report.exe\r\n#0V%T\r\n_\r\nend\r\n", Uuencode),
            ("begin 600 notes.txt", Uuencode),
            (" >\t> BeGiN\t  0755\tfile with spaces.scr", Uuencode),
            ("begin 644", Uuencode),
            ("BEGIN +644 example", Uuencode),
            ("begin  missing-mode.exe", Uuencode),
            ("begin-base64 644 file.iso", Uuencode),
            ("=ybegin", Yenc),
            ("=ybegin line=128 size=0 name=file.lnk\n\x01", Yenc),
            (
                "\t=YBEGIN part=1 total=2 line=128 size=999999999999999999999",
                Yenc,
            ),
            (
                "(This file must be converted with BinHex 4.0)\r\n:!!!!",
                BinHex,
            ),
            ("> (THIS\tfile  must be converted with bInHeX", BinHex),
        ] {
            let body = format!("intro\r\n\n{line}");
            for name in [None, Some("ordinary.txt")] {
                assert_eq!(inspect(body.as_bytes(), name, Policy::MAX), Err(error));
            }
        }
    }

    #[test]
    fn inspects_transfer_decoded_text_before_any_trimming() {
        let decoded =
            crate::decode_quoted_printable(b"intro\r\n=3Dybe=\r\ngin line=3D128").unwrap();
        assert_eq!(inspect(&decoded, None, Policy::MAX), Err(Yenc));
        let decoded = crate::decode_transfer_encoding(b"YmVnaW4gNjQ0IHg=", b"base64").unwrap();
        assert_eq!(inspect(&decoded, None, Policy::MAX), Err(Uuencode));
    }

    #[test]
    fn rejects_invalid_policy_before_inspecting_any_input() {
        let max = Policy::MAX;
        for n in [0, max.max_body_bytes + 1, usize::MAX] {
            let policy = Policy {
                max_body_bytes: n,
                ..max
            };
            assert_eq!(inspect(b"", None, policy), Err(InvalidPolicy));
        }
        for n in [0, max.max_scanned_lines + 1, usize::MAX] {
            let policy = Policy {
                max_scanned_lines: n,
                ..max
            };
            assert_eq!(inspect(b"x", Some("bad.exe"), policy), Err(InvalidPolicy));
        }
    }

    #[test]
    fn charges_all_octets_and_never_accepts_a_partial_scan() {
        let policy = Policy {
            max_body_bytes: 5,
            max_scanned_lines: 2,
        };
        assert_eq!(
            inspect(b"a\r\nbb", None, policy),
            Ok(Report {
                body_bytes: 5,
                scanned_lines: 2
            })
        );
        assert_eq!(inspect(b"a\r\nbb\n", None, policy), Err(BodyBytesLimit));
        assert_eq!(inspect(b"\n\n\n", None, policy), Err(LineLimit));
        assert_eq!(inspect(b"\n\nx", None, policy), Err(LineLimit));
        let lines = Policy {
            max_body_bytes: 128,
            ..policy
        };
        assert_eq!(inspect(b"\n=ybegin", None, lines), Err(Yenc));
        assert_eq!(inspect(b"\n\n=ybegin", None, lines), Err(LineLimit));
        let long = format!("{}文\nbegin 644 x", "a".repeat(MAX_FIELD_BYTES - 1));
        assert_eq!(inspect(long.as_bytes(), None, Policy::MAX), Err(Uuencode));
    }

    #[test]
    fn checks_final_names_independently_of_the_body() {
        for ext in ["eXe", "SCR", "lnk", "Ps1", "bat", "HTA", "iso"] {
            for name in [
                format!("a.{ext}"),
                format!("a.{ext}.txt"),
                format!("a.pdf.{ext}"),
            ] {
                assert_eq!(
                    inspect(b"", Some(&name), Policy::MAX),
                    Err(DangerousExtension)
                );
            }
        }
        for name in [
            "",
            "a.exe ",
            "a.exe.",
            "a\t.txt",
            "a%2eexe",
            "=?UTF-8?Q?a.txt?=",
        ] {
            assert_eq!(inspect(b"", Some(name), Policy::MAX), Err(UnsafeFilename));
        }
        let name = crate::attachment_filename_guard::attachment_filename(
            Some(b"inline;\tfilename*=UTF-8''bill%2E%65xe"),
            None,
        )
        .unwrap();
        assert_eq!(
            inspect(b"hello", Some(&name), Policy::MAX),
            Err(DangerousExtension)
        );
    }

    #[test]
    fn rejects_hidden_text_and_ambiguous_framing() {
        for c in [
            '\0',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{034f}',
            '\u{061c}',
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
        ] {
            let name = format!("report{c}.txt");
            assert_eq!(
                inspect(b"note", Some(&name), Policy::MAX),
                Err(UnsafeFilename)
            );
            let body = format!("be{c}gin 644 a.txt");
            assert_eq!(
                inspect(body.as_bytes(), None, Policy::MAX),
                Err(InvalidText)
            );
        }
        for text in [
            b"\xff".as_slice(),
            b"\xe2\x80",
            b"\r",
            b"x\r=ybegin",
            b"\r\r\n",
        ] {
            assert_eq!(inspect(text, None, Policy::MAX), Err(InvalidText));
        }
    }

    #[test]
    fn diagnostics_never_include_input() {
        let body = b"Subject: private-header\r\n\r\nprivate-body";
        for verdict in [
            inspect(body, Some("private-file.txt"), Policy::MAX),
            inspect(body, Some("private-file.exe"), Policy::MAX),
            inspect(b"begin 644 private-name", None, Policy::MAX),
        ] {
            assert!(!format!("{verdict:?}").contains("private"));
            if let Err(error) = verdict {
                assert!(!error.to_string().contains("private"));
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0086_0000_0001),
            ..ProptestConfig::default()
        })]

        #[test]
        fn arbitrary_input_never_panics_or_hides_a_later_opener(
            mut body in proptest::collection::vec(any::<u8>(), 0..512)
        ) {
            if let Ok(report) = inspect(&body, None, Policy::MAX) {
                prop_assert_eq!(report.body_bytes, body.len());
                let text = std::str::from_utf8(&body).unwrap();
                prop_assert_eq!(report.scanned_lines, text.lines().count());
            }
            body.extend_from_slice(b"\n> begin 644 x.txt");
            prop_assert!(inspect(&body, None, Policy::MAX).is_err());
        }
    }
}
