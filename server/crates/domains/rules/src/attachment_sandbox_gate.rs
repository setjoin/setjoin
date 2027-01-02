//! Offline transport screening for one decoded attachment. Admission permits
//! sandbox inspection only. It never authorizes delivery or executes an action.
//! Supported candidates are PDF, PNG, JPEG, GIF, plain UTF-8 text and inspected
//! ZIPs. A ZIP signature alone cannot establish the safety of an Office file.
//!
//! Supply measurements from a bounded server inspection of the same immutable
//! object. Never use sender sizes or unchecked ZIP directory declarations.
//! Withhold ZIP evidence on encryption, truncation, unsafe paths, unsupported
//! entries or any failure to inspect the entire archive.
#![forbid(unsafe_code)]

// Match the Office preflight input, entry, output and ratio ceilings. Enforce
// the ratio even for small entries and share budgets across the entire tree.
pub const MAX_ATTACHMENT_BYTES: u64 = 20 << 20;
pub const MAX_EXPANDED_BYTES: u64 = 32 << 20;
pub const MAX_ZIP_ENTRIES: usize = 256;
pub const MAX_EXPANSION_RATIO: u64 = 100;
/// The outer ZIP counts as level one.
pub const MAX_ZIP_DEPTH: u8 = 3;
pub const PREFIX_BYTES: usize = 512;
const MAX_NAME_BYTES: usize = 255;
const MAX_MIME_BYTES: usize = 127;

#[derive(Clone, Copy)]
pub struct Attachment<'a> {
    /// Decoded basename, including the extension.
    pub filename: &'a str,
    /// Bare media type, resolved by the inspector for ZIP members.
    pub mime_type: &'a str,
    pub size_bytes: u64,
    /// First PREFIX_BYTES decoded bytes or the entire shorter file.
    pub prefix: &'a [u8],
    pub zip: Option<ZipInspection<'a>>,
}

#[derive(Clone, Copy)]
pub struct ZipInspection<'a> {
    /// Independently verified count of direct file entries.
    pub entry_count: usize,
    pub entries: &'a [ZipEntry<'a>],
}

#[derive(Clone, Copy)]
pub struct ZipEntry<'a> {
    pub compressed_bytes: u64,
    /// The decoded member, including its own inspection if it is a ZIP.
    pub file: Attachment<'a>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum Decision {
    AdmitToSandbox,
    Quarantine(Reason),
}

/// First failure in archive order. No filenames, MIME strings or bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Oversize,
    InvalidFilename,
    BidiControl,
    DoubleExtension,
    InvalidEvidence,
    Executable,
    MacroCapable,
    UnsupportedType,
    TypeMismatch,
    InvalidArchive,
    ArchiveDepth,
    EntryLimit,
    ExpansionRatio,
    ExpandedSize,
}

/// Apply the transport rule's inclusive byte limit to the decoded attachment.
/// As in DLP replay, zero disables only the rule cap. The sandbox ceiling
/// always applies. Archive members consume a separate expanded-byte budget.
pub fn screen(file: &Attachment<'_>, max_attachment_bytes: u64) -> Decision {
    if file.size_bytes > MAX_ATTACHMENT_BYTES
        || (max_attachment_bytes != 0 && file.size_bytes > max_attachment_bytes)
    {
        return Decision::Quarantine(Reason::Oversize);
    }
    let mut budget = Budget {
        entries_left: MAX_ZIP_ENTRIES,
        bytes_left: MAX_EXPANDED_BYTES,
    };
    match budget.inspect(file, 0) {
        Ok(()) => Decision::AdmitToSandbox,
        Err(reason) => Decision::Quarantine(reason),
    }
}

struct Budget {
    entries_left: usize,
    bytes_left: u64,
}

impl Budget {
    fn inspect(&mut self, file: &Attachment<'_>, depth: u8) -> Result<(), Reason> {
        let kind = checked_type(file)?;
        let zip = match (kind, file.zip) {
            (Kind::Zip, Some(zip)) => zip,
            (Kind::Zip, None) | (_, Some(_)) => return Err(Reason::InvalidArchive),
            (_, None) => return Ok(()),
        };
        let depth = depth
            .checked_add(1)
            .filter(|&level| level <= MAX_ZIP_DEPTH)
            .ok_or(Reason::ArchiveDepth)?;
        if zip.entry_count == 0 || zip.entry_count != zip.entries.len() {
            return Err(Reason::InvalidArchive);
        }
        self.entries_left = self
            .entries_left
            .checked_sub(zip.entry_count)
            .ok_or(Reason::EntryLimit)?;

        // Even an ordinary ZIP needs an end record and both local and
        // central headers for each entry. Extra fields only reduce space.
        let mut remaining = file
            .size_bytes
            .checked_sub(22)
            .ok_or(Reason::InvalidArchive)?;
        for entry in zip.entries {
            remaining = remaining
                .checked_sub(30 + 46)
                .and_then(|n| n.checked_sub(entry.compressed_bytes))
                .ok_or(Reason::InvalidArchive)?;
            check_ratio(entry.compressed_bytes, entry.file.size_bytes)?;
            let before = self.bytes_left;
            self.bytes_left = self
                .bytes_left
                .checked_sub(entry.file.size_bytes)
                .ok_or(Reason::ExpandedSize)?;
            self.inspect(&entry.file, depth)?;
            // Charge all descendants to this entry too. Otherwise ratios can
            // multiply across levels or be diluted by unrelated siblings.
            if entry.file.zip.is_some() {
                let expanded = before
                    .checked_sub(self.bytes_left)
                    .ok_or(Reason::InvalidArchive)?;
                check_ratio(entry.compressed_bytes, expanded)?;
            }
        }
        Ok(())
    }
}

fn check_ratio(compressed: u64, expanded: u64) -> Result<(), Reason> {
    if compressed == 0 || expanded == 0 {
        return Err(Reason::InvalidArchive);
    }
    let limit = compressed
        .checked_mul(MAX_EXPANSION_RATIO)
        .ok_or(Reason::InvalidArchive)?;
    if expanded > limit {
        return Err(Reason::ExpansionRatio);
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Pdf,
    Png,
    Jpeg,
    Gif,
    Text,
    Zip,
    Executable,
    MacroCapable,
    Unknown,
}

fn extension_kind(ext: &str) -> Kind {
    match ext {
        "pdf" => Kind::Pdf,
        "png" => Kind::Png,
        "jpg" | "jpeg" => Kind::Jpeg,
        "gif" => Kind::Gif,
        "txt" => Kind::Text,
        "zip" => Kind::Zip,
        "exe" | "com" | "dll" | "scr" | "pif" | "cpl" | "msi" | "msp" | "bat" | "cmd" | "ps1"
        | "vbs" | "vbe" | "js" | "jse" | "wsf" | "hta" | "lnk" | "jar" | "sh" | "elf" | "wasm" => {
            Kind::Executable
        }
        "docm" | "dotm" | "xlsm" | "xltm" | "xlam" | "xlsb" | "pptm" | "potm" | "ppam" | "ppsm"
        | "sldm" | "doc" | "dot" | "xls" | "xlt" | "xla" | "ppt" | "pps" => Kind::MacroCapable,
        _ => Kind::Unknown,
    }
}

fn filename_kind(name: &str) -> Result<Kind, Reason> {
    if name.is_empty() || name.len() > MAX_NAME_BYTES {
        return Err(Reason::InvalidFilename);
    }
    if name.contains(['\u{061c}', '\u{200e}', '\u{200f}'])
        || name.contains(|c| matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
    {
        return Err(Reason::BidiControl);
    }
    if name.contains([
        '/', '\\', ':', '\u{00ad}', '\u{200b}', '\u{200c}', '\u{200d}', '\u{2028}', '\u{2029}',
        '\u{2060}', '\u{feff}',
    ]) || name.contains(char::is_control)
    {
        return Err(Reason::InvalidFilename);
    }
    let lower = name.to_ascii_lowercase();
    let (stem, ext) = lower.rsplit_once('.').ok_or(Reason::InvalidFilename)?;
    if ext.is_empty() || !ext.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(Reason::InvalidFilename);
    }
    // Allow dotted stems such as "report.v2" but reject a hidden recognized
    // suffix anywhere in the stem, including before an innocuous final type.
    for (index, part) in stem.split('.').enumerate() {
        if part.is_empty() || part.trim() != part {
            return Err(Reason::InvalidFilename);
        }
        if index != 0
            && (extension_kind(part) != Kind::Unknown
                || matches!(part, "docx" | "xlsx" | "pptx" | "csv" | "rtf" | "html"))
        {
            return Err(Reason::DoubleExtension);
        }
    }
    Ok(extension_kind(ext))
}

fn mime_kind(mime: &str) -> Kind {
    match mime {
        "application/pdf" => Kind::Pdf,
        "image/png" => Kind::Png,
        "image/jpeg" => Kind::Jpeg,
        "image/gif" => Kind::Gif,
        "text/plain" => Kind::Text,
        "application/zip" | "application/x-zip-compressed" => Kind::Zip,
        "application/x-msdownload"
        | "application/x-msdos-program"
        | "application/x-dosexec"
        | "application/vnd.microsoft.portable-executable"
        | "application/x-executable"
        | "application/x-sh"
        | "application/javascript"
        | "text/javascript"
        | "application/java-archive"
        | "application/wasm" => Kind::Executable,
        "application/msword"
        | "application/vnd.ms-excel"
        | "application/vnd.ms-powerpoint"
        | "application/vnd.ms-office.vbaproject" => Kind::MacroCapable,
        _ if mime.contains("macroenabled") => Kind::MacroCapable,
        _ => Kind::Unknown,
    }
}

fn magic_kind(bytes: &[u8], remaining: usize) -> Kind {
    match bytes {
        [b'M', b'Z', ..]
        | [0x7f, b'E', b'L', b'F', ..]
        | [0xfe, 0xed, 0xfa, 0xce | 0xcf, ..]
        | [0xce | 0xcf, 0xfa, 0xed, 0xfe, ..]
        | [0xca, 0xfe, 0xba, 0xbe | 0xbf, ..]
        | [0xbe | 0xbf, 0xba, 0xfe, 0xca, ..]
        | [0, b'a', b's', b'm', ..] => Kind::Executable,
        [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, ..] => Kind::MacroCapable,
        [b'P', b'K', 3, 4, ..] => Kind::Zip,
        [b'%', b'P', b'D', b'F', b'-', ..] => Kind::Pdf,
        [0x89, b'P', b'N', b'G', 13, 10, 26, 10, ..] => Kind::Png,
        [0xff, 0xd8, 0xff, ..] => Kind::Jpeg,
        [b'G', b'I', b'F', b'8', b'7' | b'9', b'a', ..] => Kind::Gif,
        _ => text_kind(bytes, remaining),
    }
}

fn text_kind(bytes: &[u8], remaining: usize) -> Kind {
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    // Only the prefix boundary may split a code point, never the end of file.
    let text = match std::str::from_utf8(bytes) {
        Ok(text) => Some(text),
        Err(error) if error.error_len().is_none() => {
            let (prefix, partial) = bytes.split_at(error.valid_up_to());
            let Some(lead) = partial.first() else {
                return Kind::Unknown;
            };
            if partial.len() + remaining < lead.leading_ones() as usize {
                return Kind::Unknown;
            }
            std::str::from_utf8(prefix).ok()
        }
        Err(_) => None,
    };
    let Some(text) = text else {
        return Kind::Unknown;
    };
    let start = text.trim_start();
    if start.starts_with("#!") {
        Kind::Executable
    } else if start.is_empty()
        || start.starts_with('<')
        || text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
    {
        Kind::Unknown
    } else {
        Kind::Text
    }
}

fn checked_type(file: &Attachment<'_>) -> Result<Kind, Reason> {
    let ext = filename_kind(file.filename)?;
    let size = usize::try_from(file.size_bytes).map_err(|_| Reason::InvalidEvidence)?;
    if size == 0
        || file.prefix.len() != size.min(PREFIX_BYTES)
        || file.mime_type.is_empty()
        || file.mime_type.len() > MAX_MIME_BYTES
    {
        return Err(Reason::InvalidEvidence);
    }
    let mime = mime_kind(&file.mime_type.to_ascii_lowercase());
    let magic = magic_kind(file.prefix, size - file.prefix.len());
    // Any active signal wins, even if the two other signals agree.
    let signals = [ext, mime, magic];
    if signals.contains(&Kind::Executable) {
        return Err(Reason::Executable);
    }
    if signals.contains(&Kind::MacroCapable) {
        return Err(Reason::MacroCapable);
    }
    if signals.contains(&Kind::Unknown) {
        return Err(Reason::UnsupportedType);
    }
    if ext != mime || mime != magic {
        return Err(Reason::TypeMismatch);
    }
    Ok(ext)
}

#[cfg(test)]
mod tests {
    use super::Decision::*;
    use super::Reason::*;
    use super::*;

    fn file<'a>(filename: &'a str, mime_type: &'a str, prefix: &'a [u8]) -> Attachment<'a> {
        Attachment {
            filename,
            mime_type,
            size_bytes: prefix.len() as u64,
            prefix,
            zip: None,
        }
    }

    fn text(size_bytes: u64) -> Attachment<'static> {
        Attachment {
            size_bytes,
            ..file("note.txt", "text/plain", &[b'a'; PREFIX_BYTES])
        }
    }

    fn entry(file: Attachment<'_>, compressed_bytes: u64) -> ZipEntry<'_> {
        ZipEntry {
            compressed_bytes,
            file,
        }
    }

    fn zip<'a>(entries: &'a [ZipEntry<'a>]) -> Attachment<'a> {
        const PREFIX: [u8; PREFIX_BYTES] = {
            let mut bytes = [0; PREFIX_BYTES];
            bytes[0] = b'P';
            bytes[1] = b'K';
            bytes[2] = 3;
            bytes[3] = 4;
            bytes
        };
        Attachment {
            size_bytes: 1024,
            zip: Some(ZipInspection {
                entry_count: entries.len(),
                entries,
            }),
            ..file("files.zip", "application/zip", &PREFIX)
        }
    }

    #[test]
    fn only_consistent_supported_types_reach_the_sandbox() {
        for attachment in [
            file("résumé.v2.PDF", "Application/PDF", b"%PDF-1.7"),
            file("photo.jpeg", "image/jpeg", b"\xff\xd8\xff\xe0"),
            file("sample.png", "image/png", b"\x89PNG\r\n\x1a\n"),
            file("image.gif", "image/gif", b"GIF89a"),
            file("notes.txt", "text/plain", b"hello\r\n"),
        ] {
            assert_eq!(screen(&attachment, 0), AdmitToSandbox);
        }
        for attachment in [
            file("note.txt", "application/pdf", b"%PDF-1.7"),
            file("note.pdf", "text/plain", b"%PDF-1.7"),
            file("note.pdf", "application/pdf", b"PK\x03\x04"),
        ] {
            assert_eq!(screen(&attachment, 0), Quarantine(TypeMismatch));
        }
        for attachment in [
            file("note.bin", "application/octet-stream", b"%PDF-1.7"),
            file("note.txt", "text/plain", b"abc\0def"),
            file("note.txt", "text/plain", b"\xff\xfe"),
            file("note.txt", "text/plain\r\n", b"abc"),
            file("note.zip", "application/zip", b"PK\x05\x06"),
        ] {
            assert_eq!(screen(&attachment, 0), Quarantine(UnsupportedType));
        }
    }

    #[test]
    fn incomplete_utf8_is_only_accepted_at_a_prefix_boundary() {
        let mut prefix = [b'a'; PREFIX_BYTES];
        prefix[PREFIX_BYTES - 1] = 0xc3;
        let whole = file("note.txt", "text/plain", &prefix);
        assert_eq!(screen(&whole, 0), Quarantine(UnsupportedType));
        assert_eq!(
            screen(
                &Attachment {
                    size_bytes: 513,
                    ..whole
                },
                0
            ),
            AdmitToSandbox
        );
        prefix[PREFIX_BYTES - 1] = 0xff;
        assert_eq!(
            screen(
                &Attachment {
                    prefix: &prefix,
                    ..text(513)
                },
                0
            ),
            Quarantine(UnsupportedType)
        );
    }

    #[test]
    fn split_utf8_must_fit_in_the_measured_file() {
        let mut prefix = [b'a'; PREFIX_BYTES];
        prefix[PREFIX_BYTES - 2..].copy_from_slice(&[0xf0, 0x9f]);
        let mut attachment = file("note.txt", "text/plain", &prefix);
        attachment.size_bytes += 1;
        assert_eq!(screen(&attachment, 0), Quarantine(UnsupportedType));
        attachment.size_bytes += 1;
        assert_eq!(screen(&attachment, 0), AdmitToSandbox);
    }

    #[test]
    fn disguised_suffixes_and_direction_controls_are_never_normalized_away() {
        for name in [
            "bill.PdF.ExE",
            "bill.ExE.pdf",
            "x.docx.v2.scr",
            "x.XLSM.txt",
        ] {
            assert_eq!(
                screen(&file(name, "text/plain", b"abc"), 0),
                Quarantine(DoubleExtension)
            );
        }
        for name in ["invoice\u{202e}fdp.exe", "\u{2066}a.txt", "a\u{200f}.txt"] {
            assert_eq!(
                screen(&file(name, "text/plain", b"abc"), 0),
                Quarantine(BidiControl)
            );
        }
        for name in [
            "",
            ".txt",
            "a..txt",
            "a.txt ",
            "a.txt.",
            "a\0.txt",
            "a:b.txt",
            "a.exe .txt",
            "../a.txt",
            "a\\b.txt",
            "a.e\u{200b}xe.txt",
            "a.e\u{200c}xe.txt",
            "a.e\u{200d}xe.txt",
            "a.e\u{2060}xe.txt",
            "a.e\u{00ad}xe.txt",
            &"a".repeat(256),
        ] {
            assert_eq!(
                screen(&file(name, "text/plain", b"abc"), 0),
                Quarantine(InvalidFilename)
            );
        }
    }

    #[test]
    fn executable_evidence_from_any_channel_overrides_other_signals() {
        for attachment in [
            file("bill.scr", "application/pdf", b"%PDF-1.7"),
            file("bill.pdf", "APPLICATION/X-MSDOWNLOAD", b"%PDF-1.7"),
            file("bill.pdf", "application/pdf", b"MZ"),
            file("bill.txt", "text/plain", b"\x7fELF"),
            file("bill.txt", "text/plain", b"\xef\xbb\xbf #!/bin/sh"),
            file("app.exe", "application/x-msdownload", b"MZ"),
        ] {
            assert_eq!(screen(&attachment, 0), Quarantine(Executable));
        }
    }

    #[test]
    fn macro_signals_override_benign_mime_name_or_zip_signature() {
        for attachment in [
            file("budget.XLSM", "application/zip", b"PK\x03\x04"),
            file("letter.docm", "application/pdf", b"%PDF-1.7"),
            file(
                "letter.docx",
                "application/vnd.ms-word.document.macroEnabled.12",
                b"PK\x03\x04",
            ),
            file(
                "slides.zip",
                "application/vnd.ms-powerpoint.presentation.macroEnabled.12",
                b"PK\x03\x04",
            ),
            file(
                "photo.png",
                "image/png",
                b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
            ),
        ] {
            assert_eq!(screen(&attachment, 0), Quarantine(MacroCapable));
        }
    }

    #[test]
    fn missing_inconsistent_or_excessive_evidence_fails_closed() {
        for attachment in [
            file("a.txt", "text/plain", b""),
            file("a.txt", "", b"hello"),
            file("a.txt", &"x".repeat(128), b"hello"),
            file("a.txt", "text/plain", &[b'a'; PREFIX_BYTES + 1]),
            text(1),
            Attachment {
                size_bytes: 900,
                ..file("a.pdf", "application/pdf", b"%PDF-")
            },
        ] {
            assert_eq!(screen(&attachment, 0), Quarantine(InvalidEvidence));
        }
    }

    #[test]
    fn rule_and_hard_caps_are_inclusive_and_cannot_be_widened() {
        assert_eq!(screen(&text(1024), 1024), AdmitToSandbox);
        assert_eq!(screen(&text(1025), 1024), Quarantine(Oversize));
        assert_eq!(screen(&text(MAX_ATTACHMENT_BYTES), 0), AdmitToSandbox);
        for cap in [0, u64::MAX] {
            assert_eq!(
                screen(&text(MAX_ATTACHMENT_BYTES + 1), cap),
                Quarantine(Oversize)
            );
            assert_eq!(screen(&text(u64::MAX), cap), Quarantine(Oversize));
        }
    }

    #[test]
    fn missing_partial_or_impossible_zip_measurements_are_quarantined() {
        let entries = [entry(text(1024), 100)];
        let archive = zip(&entries);
        for attachment in [
            zip(&[]),
            Attachment {
                zip: None,
                ..archive
            },
            Attachment {
                zip: archive.zip,
                ..text(1024)
            },
            Attachment {
                zip: Some(ZipInspection {
                    entry_count: 2,
                    entries: &entries,
                }),
                ..archive
            },
            zip(&[entry(text(1024), 0)]),
            zip(&[entry(text(1024), u64::MAX)]),
            zip(&[entry(text(1024), 512), entry(text(1024), 512)]),
            zip(&[entry(
                Attachment {
                    zip: None,
                    ..archive
                },
                200,
            )]),
        ] {
            assert_eq!(screen(&attachment, 0), Quarantine(InvalidArchive));
        }
    }

    #[test]
    fn depth_is_derived_and_every_member_is_screened() {
        let first = [entry(text(1024), 200)];
        let second = [entry(zip(&first), 200)];
        let third = [entry(zip(&second), 200)];
        let fourth = [entry(zip(&third), 200)];
        assert_eq!(screen(&zip(&third), 0), AdmitToSandbox);
        assert_eq!(screen(&zip(&fourth), 0), Quarantine(ArchiveDepth));
        let mixed = [
            entry(text(1024), 200),
            entry(file("a.txt", "text/plain", b"MZ"), 2),
        ];
        assert_eq!(
            screen(&zip(&[entry(zip(&mixed), 200)]), 0),
            Quarantine(Executable)
        );
    }

    #[test]
    fn exact_ratios_include_nested_work_and_resist_sibling_dilution() {
        assert_eq!(screen(&zip(&[entry(text(10_000), 100)]), 0), AdmitToSandbox);
        for size in [10_001, u64::MAX] {
            assert_eq!(
                screen(&zip(&[entry(text(size), 100)]), 0),
                Quarantine(ExpansionRatio)
            );
        }
        let inner = [entry(text(10_000), 100)];
        let outer = [entry(zip(&inner), 100), entry(text(1024), 500)];
        assert_eq!(screen(&zip(&outer), 0), Quarantine(ExpansionRatio));
    }

    #[test]
    fn entry_and_expansion_budgets_are_shared_across_branches() {
        let members = [entry(text(1024), 100); MAX_ZIP_ENTRIES];
        let full = Attachment {
            size_bytes: 64 << 10,
            ..zip(&members)
        };
        assert_eq!(screen(&full, 0), AdmitToSandbox);
        assert_eq!(screen(&zip(&[entry(full, 800)]), 0), Quarantine(EntryLimit));

        let half = entry(text(MAX_EXPANDED_BYTES / 2), 1 << 20);
        let exact = [half, half];
        let over = [half, entry(text(MAX_EXPANDED_BYTES / 2 + 1), 1 << 20)];
        let archive = Attachment {
            size_bytes: 3 << 20,
            ..zip(&exact)
        };
        assert_eq!(screen(&archive, 0), AdmitToSandbox);
        assert_eq!(
            screen(
                &Attachment {
                    size_bytes: 3 << 20,
                    ..zip(&over)
                },
                0
            ),
            Quarantine(ExpandedSize)
        );
    }
}
