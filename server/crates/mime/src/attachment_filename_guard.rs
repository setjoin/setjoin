//! Validate a single attachment basename without repairing or truncating it.
//! Use the returned text verbatim. Further decoding, normalization or path
//! processing would invalidate the checks. This does not assess file content.
#![forbid(unsafe_code)]

use crate::{decode_word, parse_content_disposition, parse_media_type};
use std::fmt;

/// Maximum size of each unfolded MIME field before parameter parsing.
pub const MAX_HEADER_BYTES: usize = 4096;
pub const MAX_FILENAME_BYTES: usize = 255;
/// Count Unicode scalar values independently of the UTF-8 byte limit.
pub const MAX_FILENAME_CHARS: usize = 128;

/// Diagnostics deliberately carry no header bytes, filenames or decoder errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FilenameError {
    InvalidHeader,
    MissingFilename,
    ConflictingNames,
    InvalidEncoding,
    TooLong,
    UnsafeName,
    ReservedDevice,
    DisguisedExecutable,
    Allocation,
}

impl fmt::Display for FilenameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidHeader => "invalid attachment header",
            Self::MissingFilename => "missing attachment filename",
            Self::ConflictingNames => "conflicting attachment filenames",
            Self::InvalidEncoding => "invalid attachment filename encoding",
            Self::TooLong => "attachment metadata exceeds length limit",
            Self::UnsafeName => "unsafe attachment filename",
            Self::ReservedDevice => "reserved device name",
            Self::DisguisedExecutable => "disguised executable extension",
            Self::Allocation => "attachment metadata allocation failed",
        })
    }
}

impl std::error::Error for FilenameError {}

fn rfc2231_param_flags(field: &[u8]) -> (bool, bool) {
    let (mut ext_filename, mut ext_name) = (false, false);
    let mut in_quotes = false;
    let mut i = 0;
    while i < field.len() {
        let b = field[i];
        if b == b'"' {
            in_quotes = !in_quotes;
        } else if !in_quotes && b == b';' {
            let rest = field[i + 1..].trim_ascii_start();
            if let Some(eq) = rest.iter().position(|&c| c == b'=') {
                let name = rest[..eq].trim_ascii();
                if let Some(star) = name.iter().position(|&c| c == b'*') {
                    let base = &name[..star];
                    if base.eq_ignore_ascii_case(b"filename") {
                        ext_filename = true;
                    } else if base.eq_ignore_ascii_case(b"name") {
                        ext_name = true;
                    }
                }
            }
        }
        i += 1;
    }
    (ext_filename, ext_name)
}

/// Supply the unique, unfolded values of Content-Disposition and Content-Type
/// for one part. Reject duplicate header fields upstream. A missing field is
/// distinct from a malformed one. Every supplied filename or name must agree
/// exactly after RFC 2231 assembly and legacy RFC 2047 decoding.
pub fn attachment_filename(
    content_disposition: Option<&[u8]>,
    content_type: Option<&[u8]>,
) -> Result<String, FilenameError> {
    let mut selected = None;
    for (field, parse) in [
        (
            content_disposition,
            parse_content_disposition as fn(&[u8]) -> _,
        ),
        (content_type, parse_media_type),
    ] {
        let Some(field) = field else { continue };
        if field.len() > MAX_HEADER_BYTES {
            return Err(FilenameError::TooLong);
        }
        // Quoted-pair processing would silently consume a Windows separator.
        if field.contains(&b'\\') {
            return Err(FilenameError::InvalidHeader);
        }
        let (ext_filename, ext_name) = rfc2231_param_flags(field);
        let (_, mut params) = parse(field).map_err(|_| FilenameError::InvalidHeader)?;
        for (key, is_ext) in [
            (b"filename".as_slice(), ext_filename),
            (b"name".as_slice(), ext_name),
        ] {
            if let Some(raw) = params.remove(key) {
                let name = if is_ext {
                    // RFC 2231 extended parameters must never be RFC 2047 decoded.
                    String::from_utf8(raw).map_err(|_| FilenameError::InvalidEncoding)?
                } else {
                    decode_filename(raw)?
                };
                validate_attachment_filename(&name)?;
                if selected.as_ref().is_some_and(|other| other != &name) {
                    return Err(FilenameError::ConflictingNames);
                }
                selected = Some(name);
            }
        }
    }
    selected.ok_or(FilenameError::MissingFilename)
}

fn decode_filename(raw: Vec<u8>) -> Result<String, FilenameError> {
    use FilenameError::InvalidEncoding;
    if !raw.starts_with(b"=?") {
        return String::from_utf8(raw).map_err(|_| InvalidEncoding);
    }
    // Only accept complete words. Ignore linear whitespace between adjacent
    // words, never inside a decoded word or at the edges of the filename.
    if !raw.ends_with(b"?=") {
        return Err(InvalidEncoding);
    }
    let mut decoded = String::new();
    decoded
        .try_reserve_exact(MAX_FILENAME_BYTES)
        .map_err(|_| FilenameError::Allocation)?;
    for word in raw
        .split(|b| matches!(b, b' ' | b'\t'))
        .filter(|w| !w.is_empty())
    {
        if word.len() > 75 {
            return Err(InvalidEncoding);
        }
        let bytes = decode_word(word).map_err(|_| InvalidEncoding)?;
        if decoded
            .len()
            .checked_add(bytes.len())
            .is_none_or(|n| n > MAX_FILENAME_BYTES)
        {
            return Err(FilenameError::TooLong);
        }
        decoded.push_str(std::str::from_utf8(&bytes).map_err(|_| InvalidEncoding)?);
    }
    Ok(decoded)
}

/// Check an already decoded name. Never strip directory components, hidden
/// characters or trailing whitespace to turn a rejected input into a new name.
/// The extension check targets disguises only. A single executable extension
/// still needs the caller's separate file type policy.
pub fn validate_attachment_filename(name: &str) -> Result<(), FilenameError> {
    if name.len() > MAX_FILENAME_BYTES || name.chars().count() > MAX_FILENAME_CHARS {
        return Err(FilenameError::TooLong);
    }
    if name.is_empty()
        || name.starts_with(['.', ' '])
        || name.ends_with(['.', ' '])
        || name.contains("..")
        || name.chars().any(forbidden)
        // Reject residual escapes, including double-encoded path separators.
        || name.as_bytes().windows(3).any(|w| {
            matches!(w, [b'%', hi, lo] if hi.is_ascii_hexdigit() && lo.is_ascii_hexdigit())
        })
    {
        return Err(FilenameError::UnsafeName);
    }
    let (stem, suffixes) = name.split_once('.').unwrap_or((name, ""));
    if reserved_device(stem.trim_end()) {
        return Err(FilenameError::ReservedDevice);
    }
    // Check both directions, including executable suffixes under a decoy.
    if suffixes.contains('.') && suffixes.split('.').any(executable_extension) {
        return Err(FilenameError::DisguisedExecutable);
    }
    Ok(())
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(c,
            '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*'
            | '\u{2044}' | '\u{2215}' | '\u{2216}' | '\u{29f5}' | '\u{29f8}'
            | '\u{fe68}' | '\u{ff0f}' | '\u{ff3c}' | '\u{2024}' | '\u{fe52}' | '\u{ff0e}'
            // Format controls, default ignorables, blank fillers and tags.
            | '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}'
            | '\u{06dd}' | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}'
            | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

fn reserved_device(stem: &str) -> bool {
    if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
        .iter()
        .any(|device| stem.eq_ignore_ascii_case(device))
    {
        return true;
    }
    stem.split_at_checked(3).is_some_and(|(prefix, digit)| {
        (prefix.eq_ignore_ascii_case("COM") || prefix.eq_ignore_ascii_case("LPT"))
            && (matches!(digit.as_bytes(), [b'0'..=b'9']) || matches!(digit, "¹" | "²" | "³"))
    })
}

fn executable_extension(part: &str) -> bool {
    const BLOCKED: &[&str] = &[
        "exe",
        "dll",
        "com",
        "scr",
        "pif",
        "cpl",
        "msi",
        "msp",
        "mst",
        "bat",
        "cmd",
        "ps1",
        "psm1",
        "psd1",
        "vbs",
        "vbe",
        "js",
        "jse",
        "mjs",
        "wsf",
        "wsh",
        "hta",
        "lnk",
        "url",
        "reg",
        "inf",
        "jar",
        "jnlp",
        "sh",
        "bash",
        "zsh",
        "csh",
        "ksh",
        "py",
        "pl",
        "rb",
        "php",
        "app",
        "dmg",
        "pkg",
        "apk",
        "ipa",
        "elf",
        "bin",
        "run",
        "so",
        "wasm",
        "html",
        "htm",
        "xhtml",
        "mht",
        "mhtml",
        "chm",
        "svg",
        "docm",
        "dotm",
        "xlsm",
        "xlam",
        "xll",
        "pptm",
        "ppsm",
        "potm",
        "cjs",
        "sct",
        "scf",
        "ws",
        "wsc",
        "ps1xml",
        "ps2",
        "pyw",
        "vb",
        "vba",
        "deb",
        "rpm",
        "dylib",
        "sys",
        "drv",
        "iso",
        "img",
        "cab",
        "vhd",
        "vhdx",
        "msix",
        "appx",
        "desktop",
        "command",
        "application",
        "gadget",
        "msc",
        "msixbundle",
        "appxbundle",
    ];
    let ext = part.trim();
    BLOCKED
        .iter()
        .any(|blocked| ext.eq_ignore_ascii_case(blocked))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::{prelude::*, test_runner::RngSeed};

    fn disposition(field: &str) -> Result<String, FilenameError> {
        attachment_filename(Some(field.as_bytes()), None)
    }

    #[test]
    fn preserves_safe_names_and_agreeing_aliases() {
        assert_eq!(
            attachment_filename(
                Some(b"attachment;\tFileName*1*=%A9%20Q1.pdf; filename*0*=UTF-8'en'caf%C3"),
                Some(b"application/pdf; NAME=\"=?ISO-8859-1?Q?caf=E9_Q1.pdf?=\""),
            )
            .as_deref(),
            Ok("café Q1.pdf")
        );
        assert_eq!(
            attachment_filename(None, Some(b"text/plain; name*=utf-8''%E6%96%87.txt")).as_deref(),
            Ok("文.txt")
        );
        assert_eq!(
            disposition("inline; filename=\"=?us-ascii?B?cmVwb3J0?= \t=?UTF-8?Q?_Q1.pdf?=\"")
                .as_deref(),
            Ok("report Q1.pdf")
        );
        assert_eq!(
            disposition("attachment; filename=\"Q1; 100% complete.txt\"").as_deref(),
            Ok("Q1; 100% complete.txt")
        );
        for name in [
            "notes",
            "résumé.txt",
            "归档.tar.gz",
            "report.v2.pdf",
            "com10.txt",
            "setup.exe",
        ] {
            assert_eq!(validate_attachment_filename(name), Ok(()));
        }
    }

    #[test]
    fn rejects_missing_duplicate_and_conflicting_parameters() {
        assert_eq!(
            attachment_filename(None, None),
            Err(FilenameError::MissingFilename)
        );
        assert_eq!(disposition("inline"), Err(FilenameError::MissingFilename));
        for field in [
            "attachment; filename=\"\"",
            "attachment; filename=a; Filename=b",
            "attachment; filename=a; filename=a",
            "attachment; name=a; NAME*=utf-8''b",
            "attachment; filename=a; filename*=utf-8''b",
            "attachment; filename*0=a; filename*0*=utf-8''a",
            "attachment; filename*0=a; filename*2=b",
            "attachment; filename=a; name=b",
        ] {
            assert!(disposition(field).is_err());
        }
        for kind in [
            b"text/plain; name*=utf-8''A.txt".as_slice(),
            b"text/plain; filename=b.txt",
            b"text/plain; name=\"=?UTF-8?Q?b.txt?=\"",
        ] {
            assert_eq!(
                attachment_filename(Some(b"attachment; filename=a.txt"), Some(kind)),
                Err(FilenameError::ConflictingNames)
            );
        }
        for kind in [
            b"text/plain; name=a; name=b".as_slice(),
            b"text/plain; name*=utf-8''%00",
            b"",
        ] {
            assert!(attachment_filename(Some(b"attachment; filename=a.txt"), Some(kind)).is_err());
        }
    }

    #[test]
    fn rejects_separators_before_unquoting_and_after_decoding() {
        for field in [
            r#"attachment; filename="dir\report.pdf""#,
            r#"attachment; filename="dir/report.pdf""#,
            "attachment; filename*=utf-8''%2e%2E%2Freport.pdf",
            "attachment; filename*=utf-8''dir%5Creport.pdf",
            "attachment; filename*=utf-8''dir%252freport.pdf",
            "attachment; filename*0*=utf-8''a%2e; filename*1*=%2eb",
            "attachment; filename=\"=?utf-8?Q?dir=5Creport.pdf?=\"",
            "attachment; filename=\"=?utf-8?B?Li4v?=\"",
            "attachment; filename=\"=?utf-8?Q?a.?= =?utf-8?Q?.b?=\"",
        ] {
            assert!(disposition(field).is_err());
        }
    }

    #[test]
    fn malformed_and_unsupported_encodings_never_fall_back_to_literal_text() {
        for field in [
            "attachment; filename=ok\r\nX-Header: anything",
            "attachment; filename*=utf-8''bad%0",
            "attachment; filename*=utf-8''%ff",
            "attachment; filename*=us-ascii''%C3%A9",
            "attachment; filename*=unknown''ok",
            "attachment; filename=\"=?utf-8?B?!!!!?=\"",
            "attachment; filename=\"=?utf-8?Q?bad=ZZ?=\"",
            "attachment; filename=\"=?utf-8?Q?=FF?=\"",
            "attachment; filename=\"=?unknown?Q?ok?=\"",
            "attachment; filename=\"=?utf-8?Q?ok?=.pdf\"",
            "attachment; filename=\"prefix =?utf-8?Q?ok?=\"",
            "attachment; filename=\"=?utf-8?Q?ok?= \"",
        ] {
            assert!(disposition(field).is_err());
        }
        assert!(disposition(&format!(
            "attachment; filename=\"=?utf-8?Q?{}?=\"",
            "a".repeat(64)
        ))
        .is_err());
        assert!(attachment_filename(Some(b"attachment; filename=\"\xff\""), None).is_err());
    }

    #[test]
    fn rejects_controls_bidi_fillers_and_invisible_characters() {
        for c in ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}').chain([
            '\u{ad}',
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{1160}',
            '\u{180e}',
            '\u{200b}',
            '\u{200d}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202a}',
            '\u{202e}',
            '\u{2060}',
            '\u{2066}',
            '\u{2069}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0001}',
            '\u{e0061}',
            '\u{e007f}',
            '\u{e0100}',
            '\u{e0fff}',
        ]) {
            assert_eq!(
                validate_attachment_filename(&format!("a{c}b.txt")),
                Err(FilenameError::UnsafeName)
            );
        }
        for field in [
            "attachment; filename=\"a\tb\"",
            "attachment; filename*=utf-8''a%00.txt",
            "attachment; filename*=utf-8''a%E2%80%AEfdp.exe",
            "attachment; filename=\"=?utf-8?Q?a=00.txt?=\"",
            "attachment; filename=\"=?utf-8?Q?a=E2=80=AEfdp.exe?=\"",
            "attachment; filename=\"=?iso-8859-1?Q?a=85.txt?=\"",
        ] {
            assert!(disposition(field).is_err());
        }
    }

    #[test]
    fn rejects_unsafe_components_and_windows_device_aliases() {
        for name in [
            "",
            " ",
            ".",
            "..",
            "a..b",
            "a/b",
            "a\\b",
            "a:b",
            "a.",
            "a ",
            "a\u{a0}",
            "a\u{ff0f}b",
        ] {
            assert_eq!(
                validate_attachment_filename(name),
                Err(FilenameError::UnsafeName)
            );
        }
        for name in [
            "CoN",
            "prn.pdf",
            "NUL .txt",
            "AUX",
            "CONIN$",
            "conout$.txt",
            "lpt².zip",
            "com¹",
        ] {
            assert_eq!(
                validate_attachment_filename(name),
                Err(FilenameError::ReservedDevice)
            );
        }
        for n in 1..=9 {
            for prefix in ["CoM", "lpt"] {
                assert_eq!(
                    validate_attachment_filename(&format!("{prefix}{n}.txt")),
                    Err(FilenameError::ReservedDevice)
                );
            }
        }
    }

    #[test]
    fn checks_all_extensions_after_reassembly() {
        for name in [
            "invoice.pdf.exe",
            "a.jpg.SCR",
            "a.doc. PS1",
            "a.lnk.pdf",
            "a.JS .v2.pdf",
            "a.txt.cmd",
        ] {
            assert_eq!(
                validate_attachment_filename(name),
                Err(FilenameError::DisguisedExecutable)
            );
        }
        for field in [
            "attachment; filename*0*=utf-8''a.pdf%2E; filename*1*=ExE",
            "attachment; filename=\"=?utf-8?Q?a.pdf?= =?utf-8?Q?=2Eexe?=\"",
            "attachment; filename=invoice.pdf.htm",
            "attachment; filename=invoice.pdf.chm",
        ] {
            assert_eq!(disposition(field), Err(FilenameError::DisguisedExecutable));
        }
        assert_eq!(
            disposition("attachment; filename*=UTF-8''%3D%3FUTF-8%3FB%3Fc2V0dXAuZXhl%3F%3D"),
            Err(FilenameError::UnsafeName)
        );
    }

    #[test]
    fn enforces_independent_limits_including_decoded_output() {
        let header = "attachment; filename=a";
        let exact = format!("{header}{}", " ".repeat(MAX_HEADER_BYTES - header.len()));
        assert_eq!(disposition(&exact).as_deref(), Ok("a"));
        assert_eq!(
            disposition(&format!("{exact} ")),
            Err(FilenameError::TooLong)
        );
        let exact = "文".repeat(85);
        assert_eq!(exact.len(), MAX_FILENAME_BYTES);
        assert_eq!(validate_attachment_filename(&exact), Ok(()));
        assert_eq!(
            validate_attachment_filename(&format!("{exact}a")),
            Err(FilenameError::TooLong)
        );
        assert_eq!(
            validate_attachment_filename(&"a".repeat(MAX_FILENAME_CHARS)),
            Ok(())
        );
        assert_eq!(
            validate_attachment_filename(&"a".repeat(MAX_FILENAME_CHARS + 1)),
            Err(FilenameError::TooLong)
        );
        let word = format!("=?iso-8859-1?Q?{}?=", "=E9".repeat(18));
        let words = vec![word; 8].join(" ");
        assert_eq!(
            disposition(&format!("attachment; filename=\"{words}\"")),
            Err(FilenameError::TooLong)
        );
    }

    #[test]
    fn errors_never_echo_input() {
        for field in [
            "attachment; filename=private_marker.pdf.exe",
            "attachment; filename=private_marker; name=other",
            "attachment; filename*=utf-8''private_marker%00",
            "attachment; filename=\"=?unknown?Q?private_marker?=\"",
        ] {
            let error = disposition(field).unwrap_err();
            assert!(!format!("{error} {error:?}").contains("private_marker"));
            assert!(std::error::Error::source(&error).is_none());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_0000_0060),
            ..ProptestConfig::default()
        })]

        #[test]
        fn rfc2231_round_trips_only_safe_basenames(name in "x.{0,140}") {
            use std::fmt::Write as _;
            let mut field = String::from("attachment; filename*=UTF-8''");
            for byte in name.bytes() {
                write!(field, "%{byte:02X}").unwrap();
            }
            let result = disposition(&field);
            let expected = validate_attachment_filename(&name).ok().map(|()| name.as_str());
            prop_assert_eq!(result.as_deref().ok(), expected);
        }
    }
}
