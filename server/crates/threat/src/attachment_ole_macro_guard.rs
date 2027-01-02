//! Offline preflight for one immutable Office attachment. The trusted extractor
//! validates ZIP/CFB structure and XML, resolves the content type of every part,
//! and supplies the complete decoded inventory, including unreferenced parts.
//! Enforce these limits during extraction too. Never substitute a partial scan,
//! raw compressed bytes or sender-provided evidence. A pass authorizes neither
//! network access nor delivery.
//!
//! Accept legacy DOC/XLS/PPT or their standard non-macro OOXML counterparts.
//! Treat macro-enabled main types as active even without a named project.
#![forbid(unsafe_code)]

use crate::url_detonation_quota_guard::MAX_URL_BYTES;
use reqwest::Url;
use std::collections::HashSet;

pub const MAX_PARTS: usize = 1_024;
pub const MAX_BYTES: usize = 32 << 20;
pub const MAX_RECORDS: usize = 65_536;
const MAX_NAME: usize = 1_024;
const RELS: &str = "application/vnd.openxmlformats-package.relationships+xml";
const OFFICE_DOCUMENT_TYPES: &[&str] = &[
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument",
    "http://purl.oclc.org/ooxml/officeDocument/relationships/officeDocument",
];

/// Positive inclusive server limits. Charge each path and content type plus
/// the larger of the expanded part size and its decoded record bytes.
#[derive(Clone, Copy)]
pub struct Limits {
    pub max_parts: usize,
    pub max_bytes: usize,
}

pub struct Attachment<'a> {
    /// Decoded basename and parsed MIME essence, without parameters.
    pub filename: &'a str,
    pub mime: &'a str,
    /// First eight unmodified bytes of the transfer-decoded attachment.
    pub prefix: &'a [u8],
    pub scan: Scan<'a>,
}

#[derive(Clone, Copy)]
pub enum Scan<'a> {
    /// Count independently from the archive or compound directory.
    Complete {
        part_count: usize,
        parts: &'a [Part<'a>],
    },
    /// Includes encryption, unsupported content, ambiguity and partial reads.
    Unscannable,
}

#[derive(Clone, Copy)]
pub struct Part<'a> {
    /// Decoded package path or storage/stream path, relative to the root.
    pub name: &'a str,
    /// Absent only for CFB streams and the package content type manifest.
    pub content_type: Option<&'a str>,
    pub expanded_bytes: usize,
    pub records: &'a [Record<'a>],
}

/// Decoded once by the format reader. Preserve original case and whitespace.
/// Supply all records, including alternate content and nonstandard paths.
#[derive(Clone, Copy)]
pub enum Record<'a> {
    /// Relationship Type, optional TargetMode and Target after XML decoding.
    Relationship {
        kind: &'a str,
        target_mode: Option<&'a str>,
        target: &'a str,
    },
    /// Complete logical field code, formula or defined name expression.
    /// Join split runs and decode binary formula tokens before submission.
    Instruction(&'a str),
    /// Link and sheet element local names, including binary equivalents.
    /// Resolve template references to their Relationship record in the
    /// corresponding .rels part. An unresolved reference cannot pass.
    Element(&'a str),
}

/// Fixed diagnostics only. Keep all input and parser errors out of logs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidLimits,
    PartLimit,
    ByteLimit,
    RecordLimit,
    Capacity,
    Unscannable,
    InvalidInventory,
    TypeMismatch,
    DisguisedMacro,
    Macro,
    Dde,
    UnsafeRelationship,
}

struct Format {
    extension: &'static str,
    mime: &'static str,
    main: &'static str,
    main_type: Option<&'static str>,
}

const FORMATS: &[Format] = &[
    Format {
        extension: "doc",
        mime: "application/msword",
        main: "WordDocument",
        main_type: None,
    },
    Format {
        extension: "xls",
        mime: "application/vnd.ms-excel",
        main: "Workbook",
        main_type: None,
    },
    Format {
        extension: "ppt",
        mime: "application/vnd.ms-powerpoint",
        main: "PowerPoint Document",
        main_type: None,
    },
    Format {
        extension: "docx",
        mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        main: "word/document.xml",
        main_type: Some(
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
        ),
    },
    Format {
        extension: "xlsx",
        mime: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        main: "xl/workbook.xml",
        main_type: Some(
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
        ),
    },
    Format {
        extension: "pptx",
        mime: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        main: "ppt/presentation.xml",
        main_type: Some(
            "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
        ),
    },
    Format {
        extension: "docm",
        mime: "application/vnd.ms-word.document.macroEnabled.12",
        main: "word/document.xml",
        main_type: Some("application/vnd.ms-word.document.macroEnabled.main+xml"),
    },
    Format {
        extension: "xlsm",
        mime: "application/vnd.ms-excel.sheet.macroEnabled.12",
        main: "xl/workbook.xml",
        main_type: Some("application/vnd.ms-excel.sheet.macroEnabled.main+xml"),
    },
    Format {
        extension: "pptm",
        mime: "application/vnd.ms-powerpoint.presentation.macroEnabled.12",
        main: "ppt/presentation.xml",
        main_type: Some("application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml"),
    },
];

fn format(file: &Attachment<'_>) -> Result<&'static Format, Denial> {
    if file.filename.len() > 255
        || file.mime.len() > 255
        || file.filename.contains(['/', '\\', ':'])
        || file.filename.chars().any(forbidden)
    {
        return Err(Denial::TypeMismatch);
    }
    let (stem, ext) = file.filename.rsplit_once('.').ok_or(Denial::TypeMismatch)?;
    let format = FORMATS
        .iter()
        .find(|f| {
            !stem.trim().is_empty()
                && ext.eq_ignore_ascii_case(f.extension)
                && file.mime.eq_ignore_ascii_case(f.mime)
        })
        .ok_or(Denial::TypeMismatch)?;
    match (format.main_type, file.prefix) {
        (None, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") => {}
        (Some(_), [b'P', b'K', 3, 4, _, _, lo, hi]) => {
            // ZIP encryption, strong encryption and masked header bits.
            if u16::from_le_bytes([*lo, *hi]) & 0x2041 != 0 {
                return Err(Denial::Unscannable);
            }
        }
        _ => return Err(Denial::TypeMismatch),
    }
    Ok(format)
}

/// Reject before allocating or parsing URLs if any aggregate budget fails.
pub fn inspect(limits: Limits, file: &Attachment<'_>) -> Result<(), Denial> {
    if !(1..=MAX_PARTS).contains(&limits.max_parts) || !(1..=MAX_BYTES).contains(&limits.max_bytes)
    {
        return Err(Denial::InvalidLimits);
    }
    let Scan::Complete { part_count, parts } = file.scan else {
        return Err(Denial::Unscannable);
    };
    if part_count > limits.max_parts || parts.len() > limits.max_parts {
        return Err(Denial::PartLimit);
    }
    if part_count != parts.len() || parts.is_empty() {
        return Err(Denial::InvalidInventory);
    }
    let format = format(file)?;
    check_budget(parts, limits.max_bytes)?;
    let mut names = HashSet::new();
    names
        .try_reserve(parts.len())
        .map_err(|_| Denial::Capacity)?;
    let mut main = false;
    let mut root_link = false;
    for part in parts {
        let name = part_name(part.name)?;
        let rels = name.ends_with(".rels");
        main |= format.check_part(part, &name, rels)?;
        for &record in part.records {
            match record {
                Record::Relationship {
                    kind,
                    target_mode,
                    target,
                } if rels => {
                    let local = check_relationship(kind, target_mode, target)?;
                    check_indicator(local, format)?;
                    if local.eq_ignore_ascii_case("officeDocument") {
                        let path = target.strip_prefix('/').unwrap_or(target);
                        if root_link
                            || name != "_rels/.rels"
                            || !OFFICE_DOCUMENT_TYPES.contains(&kind)
                            || !path.eq_ignore_ascii_case(format.main)
                        {
                            return Err(Denial::TypeMismatch);
                        }
                        root_link = true;
                    }
                }
                Record::Element(local) if !rels => {
                    if local.eq_ignore_ascii_case("attachedTemplate") {
                        return Err(Denial::UnsafeRelationship);
                    }
                    check_indicator(local, format)?;
                }
                Record::Instruction(text) if !rels => check_instruction(text)?,
                _ => return Err(Denial::InvalidInventory),
            }
        }
        if !names.insert(name) {
            return Err(Denial::InvalidInventory);
        }
    }
    if !main
        || (format.main_type.is_some() && (!names.contains("[content_types].xml") || !root_link))
    {
        return Err(Denial::InvalidInventory);
    }
    Ok(())
}

fn check_budget(parts: &[Part<'_>], mut remaining: usize) -> Result<(), Denial> {
    let mut records = MAX_RECORDS;
    for part in parts {
        records = records
            .checked_sub(part.records.len())
            .ok_or(Denial::RecordLimit)?;
        let mime = part.content_type.unwrap_or_default();
        if part.name.len() > MAX_NAME || mime.len() > 255 {
            return Err(Denial::InvalidInventory);
        }
        remaining = remaining
            .checked_sub(part.name.len())
            .and_then(|n| n.checked_sub(mime.len()))
            .ok_or(Denial::ByteLimit)?;
        let mut decoded = 0usize;
        for record in part.records {
            let size = match record {
                Record::Instruction(text) | Record::Element(text) => text.len(),
                Record::Relationship {
                    kind,
                    target_mode,
                    target,
                } => kind
                    .len()
                    .checked_add(target_mode.unwrap_or_default().len())
                    .and_then(|n| n.checked_add(target.len()))
                    .ok_or(Denial::ByteLimit)?,
            };
            decoded = decoded.checked_add(size).ok_or(Denial::ByteLimit)?;
        }
        remaining = remaining
            .checked_sub(part.expanded_bytes.max(decoded))
            .ok_or(Denial::ByteLimit)?;
        if part.expanded_bytes == 0 && !part.records.is_empty() {
            return Err(Denial::InvalidInventory);
        }
    }
    Ok(())
}

fn part_name(raw: &str) -> Result<String, Denial> {
    if !raw.is_ascii()
        || raw.chars().any(forbidden)
        || raw.contains(['\\', ':', '%', '?', '#'])
        || raw
            .split('/')
            .any(|s| s.is_empty() || s.trim() != s || s.ends_with('.'))
    {
        return Err(Denial::InvalidInventory);
    }
    let mut name = String::new();
    name.try_reserve_exact(raw.len())
        .map_err(|_| Denial::Capacity)?;
    name.push_str(raw);
    name.make_ascii_lowercase();
    Ok(name)
}

fn valid_type(mime: &str) -> bool {
    let token = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    };
    mime.split_once('/')
        .is_some_and(|(a, b)| token(a) && token(b))
}

impl Format {
    // Return whether this is the main part. Reject a second family or
    // a main content type hidden under a different path.
    fn check_part(&self, part: &Part<'_>, name: &str, rels: bool) -> Result<bool, Denial> {
        let mime = part.content_type.unwrap_or_default();
        let macro_file = name.rsplit_once('.').is_some_and(|(_, ext)| {
            matches!(
                ext,
                "docm"
                    | "dotm"
                    | "xlsm"
                    | "xltm"
                    | "xlam"
                    | "xlsb"
                    | "pptm"
                    | "potm"
                    | "ppam"
                    | "ppsm"
                    | "sldm"
            )
        });
        if macro_file || is_macro(name) || is_macro(mime) {
            return Err(self.macro_denial());
        }
        let manifest = name == "[content_types].xml";
        if self.main_type.is_none() {
            if part.content_type.is_some() || rels || manifest {
                return Err(Denial::TypeMismatch);
            }
        } else if manifest {
            if part.expanded_bytes == 0 || part.content_type.is_some() || !part.records.is_empty() {
                return Err(Denial::InvalidInventory);
            }
        } else if !valid_type(mime)
            || rels != mime.eq_ignore_ascii_case(RELS)
            || (rels && part.records.is_empty())
        {
            return Err(Denial::InvalidInventory);
        }
        if name.eq_ignore_ascii_case(self.main) {
            if part.expanded_bytes == 0
                || self
                    .main_type
                    .is_some_and(|ty| !ty.eq_ignore_ascii_case(mime))
            {
                return Err(Denial::TypeMismatch);
            }
            return Ok(true);
        }
        if FORMATS.iter().any(|f| {
            f.main.eq_ignore_ascii_case(name)
                || f.main_type.is_some_and(|ty| ty.eq_ignore_ascii_case(mime))
        }) {
            return Err(Denial::TypeMismatch);
        }
        Ok(false)
    }

    fn macro_denial(&self) -> Denial {
        if self.main_type.is_some() && self.extension.ends_with('x') {
            Denial::DisguisedMacro
        } else {
            Denial::Macro
        }
    }
}

fn is_macro(value: &str) -> bool {
    [
        "vbaproject",
        "_vba_project",
        "vbadata",
        "macroenabled",
        "macrosheet",
        "xlmmacro",
    ]
    .iter()
    .any(|marker| {
        value
            .as_bytes()
            .windows(marker.len())
            .any(|w| w.eq_ignore_ascii_case(marker.as_bytes()))
    }) || value
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|s| s.eq_ignore_ascii_case("vba") || s.eq_ignore_ascii_case("xlm"))
}

fn check_indicator(local: &str, format: &Format) -> Result<(), Denial> {
    if local.is_empty()
        || local.len() > 255
        || !local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
    {
        return Err(Denial::InvalidInventory);
    }
    if is_macro(local) {
        return Err(format.macro_denial());
    }
    if dde_name(local) {
        return Err(Denial::Dde);
    }
    Ok(())
}

fn dde_name(name: &str) -> bool {
    [
        "dde",
        "ddeauto",
        "ddeLink",
        "dde-link",
        "ddeItem",
        "ddeService",
        "ddeTopic",
    ]
    .iter()
    .any(|s| name.eq_ignore_ascii_case(s))
}

fn check_instruction(text: &str) -> Result<(), Denial> {
    if text.trim_ascii().is_empty()
        || text
            .chars()
            .any(|c| !matches!(c, '\r' | '\n' | '\t') && forbidden(c))
    {
        return Err(Denial::Unscannable);
    }
    // Reject the service|topic!item separator even without a literal DDE
    // function. Match words, so ordinary names such as Hidden remain usable.
    if text.contains('|')
        || text
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(dde_name)
    {
        return Err(Denial::Dde);
    }
    Ok(())
}

fn check_relationship<'a>(
    kind: &'a str,
    mode: Option<&str>,
    target: &str,
) -> Result<&'a str, Denial> {
    use Denial::UnsafeRelationship;
    if kind.is_empty()
        || kind.len() > MAX_NAME
        || !kind.bytes().all(|b| b.is_ascii_graphic())
        || kind.contains(['%', '\\', '?', '#'])
        || target.is_empty()
        || target.len() > MAX_URL_BYTES
        || !target.bytes().all(|b| b.is_ascii_graphic())
        || target.contains(['\\', '"', '<', '>', '^', '`', '|', '{', '}'])
    {
        return Err(UnsafeRelationship);
    }
    check_escapes(target)?;
    let local = kind.rsplit(['/', ':']).next().ok_or(UnsafeRelationship)?;
    match mode {
        Some(value) if value.eq_ignore_ascii_case("External") => https_domain(target)?,
        None | Some("Internal")
            if !local.eq_ignore_ascii_case("attachedTemplate")
                && !target.starts_with("//")
                && !target.contains(':') => {}
        _ => return Err(UnsafeRelationship),
    }
    Ok(local)
}

// Validate percent-encoded UTF-8 once, before URL normalization. Encoded
// delimiters and nested escapes must never turn an internal path into a URI.
fn check_escapes(raw: &str) -> Result<(), Denial> {
    use Denial::UnsafeRelationship;
    let Some((_, tail)) = raw.split_once('%') else {
        return Ok(());
    };
    let mut decoded = Vec::new();
    decoded
        .try_reserve_exact(tail.len())
        .map_err(|_| Denial::Capacity)?;
    for part in tail.split('%') {
        let (pair, rest) = part.split_at_checked(2).ok_or(UnsafeRelationship)?;
        if !pair.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(UnsafeRelationship);
        }
        let byte = u8::from_str_radix(pair, 16).map_err(|_| UnsafeRelationship)?;
        if matches!(byte, b'%' | b'\\' | b'/' | b':') {
            return Err(UnsafeRelationship);
        }
        decoded.push(byte);
        decoded.extend_from_slice(rest.as_bytes());
    }
    if std::str::from_utf8(&decoded)
        .map_err(|_| UnsafeRelationship)?
        .chars()
        .any(forbidden)
    {
        return Err(UnsafeRelationship);
    }
    Ok(())
}

fn https_domain(raw: &str) -> Result<(), Denial> {
    use Denial::UnsafeRelationship;
    let (scheme, rest) = raw.split_once("://").ok_or(UnsafeRelationship)?;
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .ok_or(UnsafeRelationship)?;
    // Empty userinfo and extra slashes can disappear during normalization.
    if !scheme.eq_ignore_ascii_case("https")
        || authority.is_empty()
        || authority.contains(['@', '%'])
        || authority.ends_with(':')
    {
        return Err(UnsafeRelationship);
    }
    // reqwest re-exports url::Url. For HTTPS, the special host parser is
    // the same as url::Host::parse. domain() excludes IPv6 and all IPv4
    // spellings, including integer, octal, hex and shortened forms.
    let url = Url::parse(raw).map_err(|_| UnsafeRelationship)?;
    let host = url.domain().ok_or(UnsafeRelationship)?;
    if url.as_str().len() > MAX_URL_BYTES
        || url.port() == Some(0)
        || !host.contains('.')
        || host.len() > 253
        || host.split('.').any(|s| {
            !(1..=63).contains(&s.len())
                || s.starts_with('-')
                || s.ends_with('-')
                || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(UnsafeRelationship);
    }
    Ok(())
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
            | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        max_parts: MAX_PARTS,
        max_bytes: MAX_BYTES,
    };
    const ZIP: &[u8] = b"PK\x03\x04\x14\x00\x00\x00";
    const OLE: &[u8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1";
    const DOCX: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
    const WORD: Part<'static> = Part {
        name: "WordDocument",
        content_type: None,
        expanded_bytes: 512,
        records: &[],
    };
    const MANIFEST: Part<'static> = Part {
        name: "[Content_Types].xml",
        ..WORD
    };
    const ROOT: Part<'static> = Part {
        name: "_rels/.rels",
        content_type: Some(RELS),
        records: &[Record::Relationship {
            kind:
                "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument",
            target_mode: None,
            target: "word/document.xml",
        }],
        ..WORD
    };
    const MAIN: Part<'static> = Part {
        name: "word/document.xml",
        content_type: Some(
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
        ),
        ..WORD
    };
    const TEMPLATE: &str =
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate";

    fn docx<'a>(parts: &'a [Part<'a>]) -> Attachment<'a> {
        Attachment {
            filename: "report.DoCX",
            mime: DOCX,
            prefix: ZIP,
            scan: Scan::Complete {
                part_count: parts.len(),
                parts,
            },
        }
    }

    fn ole<'a>(parts: &'a [Part<'a>]) -> Attachment<'a> {
        Attachment {
            filename: "report.doc",
            mime: "Application/MSWord",
            prefix: OLE,
            ..docx(parts)
        }
    }

    fn extra(part: Part<'_>) -> Result<(), Denial> {
        inspect(LIMITS, &docx(&[MANIFEST, ROOT, MAIN, part]))
    }

    fn relationship(kind: &str, target_mode: Option<&str>, target: &str) -> Result<(), Denial> {
        extra(Part {
            name: "word/_rels/settings.xml.rels",
            records: &[Record::Relationship {
                kind,
                target_mode,
                target,
            }],
            ..ROOT
        })
    }

    #[test]
    fn main_stream_and_package_must_agree_with_name_mime_and_magic() {
        let clean = &[MANIFEST, ROOT, MAIN];
        assert_eq!(inspect(LIMITS, &docx(clean)), Ok(()));
        assert_eq!(inspect(LIMITS, &ole(&[WORD])), Ok(()));
        for file in [
            Attachment {
                filename: "report.xlsx",
                ..docx(clean)
            },
            Attachment {
                filename: "report.docx.exe",
                ..docx(clean)
            },
            Attachment {
                filename: "report\u{202e}.docx",
                ..docx(clean)
            },
            Attachment {
                mime: "application/zip",
                ..docx(clean)
            },
            Attachment {
                prefix: OLE,
                ..docx(clean)
            },
            Attachment {
                prefix: ZIP,
                ..ole(&[WORD])
            },
            Attachment {
                prefix: b"PK\x03\x04",
                ..docx(clean)
            },
            Attachment {
                prefix: b"PK\x05\x06\0\0\0\0",
                ..docx(clean)
            },
        ] {
            assert_eq!(inspect(LIMITS, &file), Err(Denial::TypeMismatch));
        }
        let sheet = Part {
            name: "xl/workbook.xml",
            ..MAIN
        };
        assert_eq!(extra(sheet), Err(Denial::TypeMismatch));
        let book = Part {
            name: "Workbook",
            ..WORD
        };
        assert_eq!(inspect(LIMITS, &ole(&[book])), Err(Denial::TypeMismatch));
        let other = Part {
            content_type: Some("application/xml"),
            ..MAIN
        };
        assert_eq!(
            inspect(LIMITS, &docx(&[MANIFEST, ROOT, other])),
            Err(Denial::TypeMismatch)
        );
    }

    #[test]
    fn root_relationship_requires_the_full_ooxml_type_uri() {
        for kind in [
            "officeDocument",
            "urn:example:officeDocument",
            "https://example.org/relationships/officeDocument",
            "http://purl.oclc.org/ooxml/officeDocument/relationships/officedocument",
        ] {
            let records = &[Record::Relationship {
                kind,
                target_mode: None,
                target: "word/document.xml",
            }];
            let parts = [MANIFEST, Part { records, ..ROOT }, MAIN];
            assert_eq!(inspect(LIMITS, &docx(&parts)), Err(Denial::TypeMismatch));
        }
    }

    #[test]
    fn spreadsheet_and_presentation_use_their_own_main_parts() {
        for (filename, mime, path, ty) in [
            ("book.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xl/workbook.xml", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"),
            ("slides.pptx", "application/vnd.openxmlformats-officedocument.presentationml.presentation", "ppt/presentation.xml", "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"),
        ] {
            let records = &[Record::Relationship {
                kind: "http://purl.oclc.org/ooxml/officeDocument/relationships/officeDocument",
                target_mode: Some("Internal"),
                target: path,
            }];
            let main = Part {name: path, content_type: Some(ty), ..MAIN};
            let parts = [main, MANIFEST, Part { records, ..ROOT }];
            assert_eq!(inspect(LIMITS, &Attachment { filename, mime, ..docx(&parts) }), Ok(()));
            assert_eq!(inspect(LIMITS, &docx(&parts)), Err(Denial::TypeMismatch));
        }
    }

    #[test]
    fn reject_incomplete_encrypted_or_ambiguous_evidence() {
        for scan in [
            Scan::Unscannable,
            Scan::Complete {
                part_count: 0,
                parts: &[],
            },
            Scan::Complete {
                part_count: 4,
                parts: &[MANIFEST, ROOT, MAIN],
            },
        ] {
            assert!(inspect(LIMITS, &Attachment { scan, ..docx(&[]) }).is_err());
        }
        for prefix in [
            b"PK\x03\x04\x14\0\x01\0",
            b"PK\x03\x04\x14\0\x40\0",
            b"PK\x03\x04\x14\0\0\x20",
        ] {
            assert_eq!(
                inspect(
                    LIMITS,
                    &Attachment {
                        prefix,
                        ..docx(&[MANIFEST, ROOT, MAIN])
                    }
                ),
                Err(Denial::Unscannable)
            );
        }
        for parts in [[MANIFEST, MAIN], [MANIFEST, ROOT], [MAIN, ROOT]] {
            assert_eq!(
                inspect(LIMITS, &docx(&parts)),
                Err(Denial::InvalidInventory)
            );
        }
        for name in [
            "WORD/Document.xml",
            "../word/document.xml",
            "word/%76baProject.bin",
            "word\\file",
            "word/\u{034f}file",
        ] {
            assert_eq!(extra(Part { name, ..MAIN }), Err(Denial::InvalidInventory));
        }
        assert_eq!(
            extra(Part {
                name: "word/blob.bin",
                content_type: Some("application/octet-stream"),
                records: ROOT.records,
                ..WORD
            }),
            Err(Denial::InvalidInventory)
        );
    }

    #[test]
    fn macros_detected_by_path_type_element_and_relationship_even_when_renamed() {
        for name in [
            "_VbA_PROJECT",
            "Macros/VBA/dir",
            "_VBA_PROJECT_CUR/PROJECT",
            "XLM",
        ] {
            assert_eq!(
                inspect(LIMITS, &ole(&[WORD, Part { name, ..WORD }])),
                Err(Denial::Macro)
            );
        }
        for name in [
            "word/VbaProject.BIN",
            "word/embeddings/report.DoCm",
            "xl/macrosheets/sheet1.xml",
            "xl/xlm/hidden",
            "x.xlm",
        ] {
            assert_eq!(
                extra(Part {
                    name,
                    content_type: Some("application/octet-stream"),
                    ..WORD
                }),
                Err(Denial::DisguisedMacro)
            );
        }
        for mime in [
            "application/vnd.ms-office.vbaProject",
            "application/vnd.ms-excel.intlmacrosheet+xml",
            "application/vnd.ms-word.document.macroEnabled.main+xml",
        ] {
            assert_eq!(
                extra(Part {
                    name: "word/data.bin",
                    content_type: Some(mime),
                    ..WORD
                }),
                Err(Denial::DisguisedMacro)
            );
        }
        assert_eq!(
            relationship("urn:office/vbaProject", None, "hidden.bin"),
            Err(Denial::DisguisedMacro)
        );
        assert_eq!(
            inspect(
                LIMITS,
                &ole(&[Part {
                    records: &[Record::Element("xlm")],
                    ..WORD
                }])
            ),
            Err(Denial::Macro)
        );
        let macro_main = Part {
            content_type: Some("application/vnd.ms-word.document.macroEnabled.main+xml"),
            ..MAIN
        };
        let parts = &[MANIFEST, ROOT, macro_main];
        assert_eq!(inspect(LIMITS, &docx(parts)), Err(Denial::DisguisedMacro));
        let docm = Attachment {
            filename: "report.docm",
            mime: "application/vnd.ms-word.document.macroEnabled.12",
            ..docx(parts)
        };
        assert_eq!(inspect(LIMITS, &docm), Err(Denial::Macro));
    }

    #[test]
    fn fields_formulas_and_dde_link_elements_in_both_containers() {
        for record in [
            Record::Instruction(" { DdEaUtO  service topic item }"),
            Record::Instruction("=DdE(\"service\", \"topic\", \"item\")"),
            Record::Instruction("=service|'topic'!item"),
            Record::Instruction("\tDDE\tservice topic item"),
            Record::Element("dDeLiNk"),
            Record::Element("ddeItem"),
        ] {
            let records = &[Record::Instruction("=SUM(Hidden, A1)"), record];
            assert_eq!(
                inspect(LIMITS, &ole(&[Part { records, ..WORD }])),
                Err(Denial::Dde)
            );
            assert_eq!(
                inspect(LIMITS, &docx(&[MANIFEST, ROOT, Part { records, ..MAIN }])),
                Err(Denial::Dde)
            );
        }
        assert_eq!(check_instruction("=SUM(Hidden, A1)"), Ok(()));
        assert_eq!(check_instruction("D\u{200b}DE"), Err(Denial::Unscannable));
    }

    #[test]
    fn inspect_every_external_link_and_require_explicit_https_for_templates() {
        for kind in [TEMPLATE, "hyperlink"] {
            for target in [
                "HTTPS://Docs.Example.org:443/a%20b.dotx?name=a@b",
                "https://docs.example.org/%E6%96%87",
            ] {
                assert_eq!(relationship(kind, Some("eXtErNaL"), target), Ok(()));
            }
            for target in [
                "",
                "https:///example.org",
                "http://example.org/",
                "file:///example.dotm",
                "//example.org/x",
                r"\\example.org\share",
                "https://@example.org/",
                "https://a:b@example.org/",
                "https://a%40example.org/",
                "https://example.org:/",
                "https://example..org/",
                "https://example.org\\@other.org",
                "https://192.0.2.1/",
                "https://[2001:db8::1]/",
                "https://192.1/",
                "https://3221225985/",
                "https://0300.0.2.1/",
                "https://0xc0000201/",
                "https://%31%39%32.0.2.1/",
                "https://192.0.2.1./",
            ] {
                assert_eq!(
                    relationship(kind, Some("External"), target),
                    Err(Denial::UnsafeRelationship)
                );
            }
        }
        assert_eq!(relationship("image", None, "../media/diagram.png"), Ok(()));
        for mode in [None, Some("Internal"), Some(" External"), Some("")] {
            assert_eq!(
                relationship(TEMPLATE, mode, "local.dotx"),
                Err(Denial::UnsafeRelationship)
            );
            for target in [
                "//example.org",
                "http://example.org",
                "file%3a/x",
                "%2f%2fexample.org",
            ] {
                assert_eq!(
                    relationship("image", mode, target),
                    Err(Denial::UnsafeRelationship)
                );
            }
        }
    }

    #[test]
    fn a_safe_first_link_cannot_hide_an_unresolved_or_unsafe_template() {
        let standalone = Part {
            records: &[Record::Element("attachedTemplate")],
            ..MAIN
        };
        assert_eq!(
            inspect(LIMITS, &docx(&[MANIFEST, ROOT, standalone])),
            Err(Denial::UnsafeRelationship)
        );
        let records = &[
            Record::Relationship {
                kind: "image",
                target_mode: None,
                target: "../media/image.png",
            },
            Record::Relationship {
                kind: TEMPLATE,
                target_mode: Some("External"),
                target: "https://[::1]/template",
            },
        ];
        assert_eq!(
            extra(Part {
                name: "word/_rels/settings.xml.rels",
                records,
                ..ROOT
            }),
            Err(Denial::UnsafeRelationship)
        );
        let base = "https://example.org/";
        let mut exact = format!("{base}{}", "a".repeat(MAX_URL_BYTES - base.len()));
        assert_eq!(relationship(TEMPLATE, Some("External"), &exact), Ok(()));
        exact.push('a');
        assert_eq!(
            relationship(TEMPLATE, Some("External"), &exact),
            Err(Denial::UnsafeRelationship)
        );
    }

    #[test]
    fn invisible_or_malformed_targets_never_reach_normalization() {
        for value in [
            "\0",
            "\t",
            "\n",
            "\r",
            "\u{c}",
            "\u{85}",
            "\u{9f}",
            "\u{ad}",
            "\u{a0}",
            "\u{34f}",
            "\u{115f}",
            "\u{1160}",
            "\u{3164}",
            "\u{ffa0}",
            "\u{200d}",
            "\u{202e}",
            "\u{2066}",
            "\u{fe00}",
            "\u{fe0f}",
            "\u{e0100}",
            "\u{e01ef}",
            "%0C",
            "%C2%80",
            "%E2%80%AE",
            "%E1%85%9F",
            "%EF%B8%8F",
            "%F3%A0%84%80",
            "%250a",
            "%",
            "%0",
            "%zz",
            "%ff",
        ] {
            let external = format!("https://example.org/a{value}b");
            assert_eq!(
                relationship(TEMPLATE, Some("External"), &external),
                Err(Denial::UnsafeRelationship)
            );
            assert_eq!(
                relationship("image", None, &format!("a{value}b")),
                Err(Denial::UnsafeRelationship)
            );
        }
    }

    #[test]
    fn inclusive_budgets_never_clamp_truncate_or_wrap() {
        let data = Part {
            name: "Data",
            expanded_bytes: 1,
            records: &[Record::Instruction("SUM(A1)")],
            ..WORD
        };
        let parts = [WORD, data];
        let file = ole(&parts);
        let exact = Limits {
            max_parts: 2,
            max_bytes: WORD.name.len() + 512 + 4 + 7,
        };
        assert_eq!(inspect(exact, &file), Ok(()));
        assert_eq!(
            inspect(
                Limits {
                    max_parts: 1,
                    ..exact
                },
                &file
            ),
            Err(Denial::PartLimit)
        );
        assert_eq!(
            inspect(
                Limits {
                    max_bytes: exact.max_bytes - 1,
                    ..exact
                },
                &file
            ),
            Err(Denial::ByteLimit)
        );
        for max_parts in [0, MAX_PARTS + 1, usize::MAX] {
            assert_eq!(
                inspect(
                    Limits {
                        max_parts,
                        ..LIMITS
                    },
                    &file
                ),
                Err(Denial::InvalidLimits)
            );
        }
        for max_bytes in [0, MAX_BYTES + 1, usize::MAX] {
            assert_eq!(
                inspect(
                    Limits {
                        max_bytes,
                        ..LIMITS
                    },
                    &file
                ),
                Err(Denial::InvalidLimits)
            );
        }
        assert_eq!(
            inspect(
                LIMITS,
                &ole(&[Part {
                    expanded_bytes: usize::MAX,
                    ..WORD
                }])
            ),
            Err(Denial::ByteLimit)
        );
        let many = vec![Record::Element("link"); MAX_RECORDS + 1];
        assert_eq!(
            inspect(
                LIMITS,
                &ole(&[Part {
                    records: &many,
                    ..WORD
                }])
            ),
            Err(Denial::RecordLimit)
        );
    }

    #[test]
    fn output_has_only_fixed_diagnostics() {
        let file = Attachment {
            filename: "private-name.docx",
            ..docx(&[
                MANIFEST,
                ROOT,
                Part {
                    records: &[Record::Instruction("private-body DDE")],
                    ..MAIN
                },
            ])
        };
        assert_eq!(format!("{:?}", inspect(LIMITS, &file)), "Err(Dde)");
        assert_eq!(
            format!(
                "{:?}",
                relationship(TEMPLATE, Some("External"), "http://example.org/private")
            ),
            "Err(UnsafeRelationship)"
        );
    }
}
