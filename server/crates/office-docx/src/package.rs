//! Bounded ZIP/package inspection for the narrow DOCX slice.
//!
//! This module decides whether a package is inside the explicitly supported
//! part, relationship, settings and content-type set. Anything outside it is a
//! read-only reason, not an edit attempt and not a rewrite.

use std::collections::BTreeSet;
use std::io::{Cursor, Read};

use roxmltree::{Document as XmlDocument, Node, ParsingOptions};
use zip::result::ZipError;
use zip::ZipArchive;

use crate::error::{push_reason, OpenError, ReadOnlyReason};
use crate::Limits;

pub(crate) const WML_NS: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
pub(crate) const DOCUMENT_PART: &str = "word/document.xml";
pub(crate) const CONTENT_TYPES_PART: &str = "[Content_Types].xml";
pub(crate) const PACKAGE_RELS_PART: &str = "_rels/.rels";
pub(crate) const DOCUMENT_RELS_PART: &str = "word/_rels/document.xml.rels";
pub(crate) const SETTINGS_PART: &str = "word/settings.xml";

pub(crate) const CONTENT_TYPES_NS: &str =
    "http://schemas.openxmlformats.org/package/2006/content-types";
pub(crate) const PACKAGE_RELS_NS: &str =
    "http://schemas.openxmlformats.org/package/2006/relationships";
pub(crate) const NORMAL_DOCUMENT_TYPE: &str =
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml";

pub(crate) const OFFICE_DOCUMENT_REL: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument";
pub(crate) const CORE_PROPERTIES_REL: &str =
    "http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties";
pub(crate) const EXTENDED_PROPERTIES_REL: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties";
pub(crate) const CUSTOM_PROPERTIES_REL: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/custom-properties";

const PACKAGE_REL_TYPES: &[&str] = &[
    OFFICE_DOCUMENT_REL,
    CORE_PROPERTIES_REL,
    EXTENDED_PROPERTIES_REL,
    CUSTOM_PROPERTIES_REL,
];

pub(crate) const DOCUMENT_REL_TYPES: &[&str] = &[
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles",
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/stylesWithEffects",
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/settings",
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/webSettings",
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/fontTable",
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme",
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering",
];

/// Entries that are either inert metadata or formatting parts this slice can
/// carry through untouched. Everything else is a read-only reason.
const ALLOWED_PARTS: &[&str] = &[
    CONTENT_TYPES_PART,
    PACKAGE_RELS_PART,
    "docProps/core.xml",
    "docProps/app.xml",
    "docProps/custom.xml",
    DOCUMENT_PART,
    DOCUMENT_RELS_PART,
    "word/styles.xml",
    "word/stylesWithEffects.xml",
    SETTINGS_PART,
    "word/webSettings.xml",
    "word/fontTable.xml",
    "word/numbering.xml",
    "word/theme/theme1.xml",
];

/// Result of package inspection. `document_xml` is read only when package
/// checks found no read-only reason.
pub(crate) struct PackageInspection {
    pub(crate) reasons: Vec<ReadOnlyReason>,
    pub(crate) document_xml: Option<Vec<u8>>,
    pub(crate) styles_xml: Option<Vec<u8>>,
}

/// Parse an XML part with DTDs disabled and a node limit.
pub(crate) fn parse_xml<'a>(part: &str, text: &'a str) -> Result<XmlDocument<'a>, OpenError> {
    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: 1_000_000,
        ..ParsingOptions::default()
    };
    XmlDocument::parse_with_options(text, options).map_err(|error| OpenError::InvalidXml {
        part: part.to_string(),
        detail: error.to_string(),
    })
}

fn part_text<'a>(part: &str, bytes: &'a [u8]) -> Result<&'a str, OpenError> {
    std::str::from_utf8(bytes).map_err(|_| OpenError::InvalidXml {
        part: part.to_string(),
        detail: "part is not valid UTF-8".to_string(),
    })
}

fn zip_error(error: ZipError) -> String {
    error.to_string()
}

// A ZIP64 directory can accompany ordinary (non-sentinel) EOCD counts.
// Only follow a locator whose record ends exactly at the locator itself.
fn zip64_entry_count(before_eocd: &[u8], search_budget: &mut usize) -> Option<usize> {
    let (data, locator) = before_eocd.split_last_chunk::<20>()?;
    if !locator.starts_with(b"PK\x06\x07") {
        return None;
    }
    let offset = u64::from_le_bytes(locator[8..16].try_into().ok()?);
    // The locator offset is relative to the archive after any SFX prefix.
    // Extensible data can put the record more than 56 bytes before the locator.
    let tail = data.get(usize::try_from(offset).ok()?..)?;
    let candidates = tail.windows(56);
    // Locator lookalikes in a comment must not cause repeated full-file scans.
    if candidates.len() > *search_budget {
        return Some(usize::MAX);
    }
    *search_budget -= candidates.len();
    let mut count = None;
    for (archive_offset, record) in candidates.enumerate() {
        if !record.starts_with(b"PK\x06\x06") {
            continue;
        }
        let size = u64::from_le_bytes(record[4..12].try_into().ok()?);
        if size != (tail.len() - archive_offset - 12) as u64 {
            continue;
        }
        let on_disk = u64::from_le_bytes(record[24..32].try_into().ok()?);
        let total = u64::from_le_bytes(record[32..40].try_into().ok()?);
        count = count.max(Some(on_disk.max(total)));
    }
    count.map(|n| usize::try_from(n).unwrap_or(usize::MAX))
}

/// Pre-read the EOCD entry count so a huge central directory is rejected
/// before the ZIP reader allocates its entry table. A ZIP64 marker (`0xFFFF`)
/// is treated as over the limit because any package that needs ZIP64 entry
/// counts is far outside this slice.
pub(crate) fn declared_entry_count(bytes: &[u8]) -> Option<usize> {
    let start = bytes.len().saturating_sub(65_557);
    let mut pos = bytes.len();
    let mut declared = None;
    let mut fallback = None;
    let mut search_budget = bytes.len();
    while pos > start {
        pos -= 1;
        if pos + 22 <= bytes.len() && bytes[pos..pos + 4] == *b"PK\x05\x06" {
            let on_disk = u16::from_le_bytes([bytes[pos + 8], bytes[pos + 9]]);
            let total = u16::from_le_bytes([bytes[pos + 10], bytes[pos + 11]]);
            let count = usize::from(on_disk.max(total));
            let count = if count == 0xFFFF { usize::MAX } else { count };
            let zip64 = zip64_entry_count(&bytes[..pos], &mut search_budget);
            let count = count.max(zip64.unwrap_or(0));
            let comment = u16::from_le_bytes([bytes[pos + 20], bytes[pos + 21]]) as usize;
            if bytes.len() - pos - 22 == comment {
                // A second plausible record in the comment must never lower the bound.
                declared = declared.max(Some(count));
            }
            fallback.get_or_insert(count);
        }
    }
    declared.or(fallback)
}

pub(crate) fn validate_entry_name(name: &str) -> Result<(), OpenError> {
    if name.is_empty()
        || name.len() > 512
        || name.contains('\0')
        || name.contains('\\')
        || name.starts_with('/')
        || matches!(name.as_bytes(), [b'A'..=b'Z' | b'a'..=b'z', b':', ..])
        || name
            .split('/')
            .any(|component| component == ".." || component == ".")
    {
        return Err(OpenError::UnsafeEntryName(name.to_string()));
    }
    Ok(())
}

pub(crate) fn is_allowed_entry(name: &str) -> bool {
    if ALLOWED_PARTS.contains(&name) {
        return true;
    }
    name.ends_with('/') && ALLOWED_PARTS.iter().any(|part| part.starts_with(name))
}

pub(crate) fn vba_part(lower: &str) -> bool {
    lower.contains("vbaproject")
        || lower.contains("vbadata")
        || lower.contains("/vba")
        || lower.starts_with("vba")
}

fn entry_read_only_reason(name: &str) -> Option<ReadOnlyReason> {
    if is_allowed_entry(name) {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    if vba_part(&lower) || lower.contains("activex") {
        return Some(ReadOnlyReason::MacroEnabled(name.to_string()));
    }
    Some(ReadOnlyReason::UnsupportedPart(name.to_string()))
}

/// Shared actual-decompressed-bytes budget for every part read during one
/// package inspection. Central-directory sizes can be forged, so each bounded
/// read consumes its real decompressed length from the same package budget.
pub(crate) struct DecompressionBudget {
    remaining: u64,
    limit: u64,
}

impl DecompressionBudget {
    pub(crate) fn new(limit: usize) -> Self {
        let limit = limit as u64;
        Self {
            remaining: limit,
            limit,
        }
    }

    pub(crate) fn read_part(
        &mut self,
        archive: &mut ZipArchive<Cursor<&[u8]>>,
        name: &str,
        part_limit: usize,
    ) -> Result<Option<Vec<u8>>, OpenError> {
        let file = match archive.by_name(name) {
            Ok(file) => file,
            Err(ZipError::FileNotFound) => return Ok(None),
            Err(error) => {
                return Err(OpenError::InvalidZip(format!(
                    "could not open part {name}: {}",
                    zip_error(error)
                )))
            }
        };
        if file.encrypted() {
            return Err(OpenError::EncryptedEntry(name.to_string()));
        }
        let remaining = usize::try_from(self.remaining).unwrap_or(usize::MAX);
        let allowed = remaining.min(part_limit);
        let mut limited = file.take(allowed.saturating_add(1) as u64);
        let mut bytes = Vec::new();
        limited.read_to_end(&mut bytes).map_err(|error| {
            OpenError::InvalidZip(format!("could not read part {name}: {error}"))
        })?;
        if bytes.len() > allowed {
            if bytes.len() > part_limit {
                return Err(OpenError::PartTooLarge {
                    part: name.to_string(),
                    bytes: bytes.len(),
                    limit: part_limit,
                });
            }
            let consumed = self.limit.saturating_sub(self.remaining);
            return Err(OpenError::TotalUncompressedTooLarge {
                bytes: consumed.saturating_add(bytes.len() as u64),
                limit: self.limit,
            });
        }
        self.remaining = self.remaining.saturating_sub(bytes.len() as u64);
        Ok(Some(bytes))
    }
}

/// Keep editor-specific part and relationship exceptions out of the shared lists.
pub(crate) enum InspectionMode<'a> {
    Body,
    Toc,
    Flow(&'a mut BTreeSet<String>),
}

const HEADER_FOOTER_RELS: &[&str] = &[
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/header",
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer",
];

fn header_footer_part(name: &str) -> bool {
    name.strip_prefix("word/header")
        .or_else(|| name.strip_prefix("word/footer"))
        .and_then(|file| file.strip_suffix(".xml"))
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

// Check the complete chain from sectPr through document relationships to
// the matching hdr/ftr root, including inherited and shared bindings.
fn valid_toc_stories(
    document: &[u8],
    settings: Option<&[u8]>,
    relationships: Option<&[u8]>,
    parts: &[(String, Vec<u8>)],
) -> Result<bool, OpenError> {
    let mut stories = Vec::with_capacity(parts.len());
    for (name, data) in parts {
        stories.push((name.as_str(), part_text(name, data)?));
    }
    if crate::header_footer_sections::resolve(
        part_text(DOCUMENT_PART, document)?,
        settings.map(|s| part_text(SETTINGS_PART, s)).transpose()?,
        relationships
            .map(|s| part_text(DOCUMENT_RELS_PART, s))
            .transpose()?,
        &stories,
    )
    .is_err()
    {
        return Ok(false);
    }
    // The binding resolver leaves field instructions opaque. Only page
    // counters may be carried through without evaluating or rewriting them.
    for (name, text) in stories {
        if !passive_story(&parse_xml(name, text)?) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn page_field(code: &str) -> bool {
    let mut words = code.split_ascii_whitespace();
    let Some(field) = words.next() else {
        return false;
    };
    if !["PAGE", "NUMPAGES", "SECTIONPAGES"]
        .iter()
        .any(|name| field.eq_ignore_ascii_case(name))
    {
        return false;
    }
    while let Some(switch) = words.next() {
        let Some(format) = words.next() else {
            return false;
        };
        if switch != r"\*" || !format.bytes().all(|b| b.is_ascii_alphabetic()) {
            return false;
        }
    }
    true
}

fn passive_story(doc: &XmlDocument<'_>) -> bool {
    let mut instruction = String::new();
    let mut in_field = false;
    let mut separated = false;
    for node in doc.descendants().filter(Node::is_element) {
        if node.tag_name().namespace() != Some(WML_NS) {
            return false;
        }
        match node.tag_name().name() {
            "fldSimple"
                if !in_field && node.attribute((WML_NS, "instr")).is_some_and(page_field) => {}
            "fldChar" => match node.attribute((WML_NS, "fldCharType")) {
                Some("begin") if !in_field => {
                    in_field = true;
                    separated = false;
                    instruction.clear();
                }
                Some("separate") if in_field && !separated => separated = true,
                Some("end") if in_field && page_field(&instruction) => in_field = false,
                _ => return false,
            },
            "instrText" => {
                if !in_field || separated {
                    return false;
                }
                for text in node
                    .children()
                    .filter(Node::is_text)
                    .filter_map(|n| n.text())
                {
                    if instruction.len() + text.len() > crate::toc::MAX_INSTRUCTION_BYTES {
                        return false;
                    }
                    instruction.push_str(text);
                }
            }
            "hdr" | "ftr" | "p" | "pPr" | "pStyle" | "jc" | "ind" | "spacing" | "tabs" | "tab"
            | "keepNext" | "keepLines" | "widowControl" | "r" | "rPr" | "rStyle" | "rFonts"
            | "b" | "i" | "u" | "strike" | "color" | "highlight" | "sz" | "szCs" | "lang"
            | "noProof" | "proofErr" | "t" | "br" | "cr" | "sdt" | "sdtPr" | "sdtEndPr"
            | "sdtContent" | "id" | "docPartObj" | "docPartGallery" | "docPartUnique" => {}
            _ => return false,
        }
    }
    !in_field
}

fn image_part(name: &str) -> bool {
    name.strip_prefix("word/media/").is_some_and(|file| {
        !file.contains('/')
            && file.rsplit_once('.').is_some_and(|(stem, extension)| {
                !stem.is_empty()
                    && matches!(
                        extension.to_ascii_lowercase().as_str(),
                        "png" | "jpg" | "jpeg" | "gif" | "bmp" | "tif" | "tiff"
                    )
            })
    })
}

pub(crate) fn open_archive<'a>(
    bytes: &'a [u8],
    limits: &Limits,
) -> Result<ZipArchive<Cursor<&'a [u8]>>, OpenError> {
    if bytes.len() > limits.max_package_bytes {
        return Err(OpenError::PackageTooLarge {
            bytes: bytes.len(),
            limit: limits.max_package_bytes,
        });
    }
    if let Some(declared) = declared_entry_count(bytes) {
        if declared > limits.max_entries {
            return Err(OpenError::TooManyEntries {
                declared,
                limit: limits.max_entries,
            });
        }
    }
    let archive = ZipArchive::new(Cursor::new(bytes))
        .map_err(|error| OpenError::InvalidZip(zip_error(error)))?;
    // `ZipArchive`'s index keeps one entry per name, so check the raw central
    // directory flag explicitly instead of relying on the index loop below.
    if archive.has_duplicate_names() {
        return Err(OpenError::DuplicateEntry(
            "central directory contains duplicate entry names".to_string(),
        ));
    }
    if archive.len() > limits.max_entries {
        return Err(OpenError::TooManyEntries {
            declared: archive.len(),
            limit: limits.max_entries,
        });
    }

    Ok(archive)
}

pub(crate) type CheckedArchive<'a> = (ZipArchive<Cursor<&'a [u8]>>, BTreeSet<String>);

/// Validate the ZIP envelope before applying an editor's part policy.
pub(crate) fn checked_archive<'a>(
    bytes: &'a [u8],
    limits: &Limits,
) -> Result<CheckedArchive<'a>, OpenError> {
    let mut archive = open_archive(bytes, limits)?;
    let mut names = BTreeSet::new();
    let mut declared_total: u64 = 0;
    for index in 0..archive.len() {
        let file = archive.by_index_raw(index).map_err(|error| {
            OpenError::InvalidZip(format!("entry {index}: {}", zip_error(error)))
        })?;
        let name = match file.name() {
            Ok(name) => name.into_owned(),
            Err(_) => {
                return Err(OpenError::UnsafeEntryName(format!(
                    "entry {index} has a non-UTF-8 name"
                )))
            }
        };
        validate_entry_name(&name)?;
        if file.encrypted() {
            return Err(OpenError::EncryptedEntry(name));
        }
        if !names.insert(name.clone()) {
            return Err(OpenError::DuplicateEntry(name));
        }
        declared_total = declared_total.checked_add(file.size()).ok_or(
            OpenError::TotalUncompressedTooLarge {
                bytes: u64::MAX,
                limit: limits.max_total_uncompressed_bytes as u64,
            },
        )?;
        if declared_total > limits.max_total_uncompressed_bytes as u64 {
            return Err(OpenError::TotalUncompressedTooLarge {
                bytes: declared_total,
                limit: limits.max_total_uncompressed_bytes as u64,
            });
        }
    }

    for required in [CONTENT_TYPES_PART, PACKAGE_RELS_PART, DOCUMENT_PART] {
        if !names.contains(required) {
            return Err(OpenError::MissingPart(required.to_string()));
        }
    }

    Ok((archive, names))
}

/// TOC edits preserve validated headers and footers. Only the mixed-body
/// editor opts in to internal raster image relationships.
pub(crate) fn inspect(
    bytes: &[u8],
    limits: &Limits,
    mode: InspectionMode<'_>,
) -> Result<PackageInspection, OpenError> {
    let toc = matches!(mode, InspectionMode::Toc);
    let images = match mode {
        InspectionMode::Flow(images) => Some(images),
        _ => None,
    };
    let (mut archive, names) = checked_archive(bytes, limits)?;
    if archive
        .has_overlapping_entries()
        .map_err(|error| OpenError::InvalidZip(error.to_string()))?
    {
        return Err(OpenError::InvalidZip("overlapping entries".into()));
    }
    let mut reasons = Vec::new();
    let mut stories = Vec::new();
    let mut part_names = BTreeSet::new();
    for name in archive.file_names() {
        let name = name.map_err(|error| OpenError::InvalidZip(zip_error(error)))?;
        if !part_names.insert(name.to_ascii_lowercase()) {
            return Err(OpenError::DuplicateEntry(name.into_owned()));
        }
        if toc && header_footer_part(&name) {
            stories.push(name.into_owned());
            continue;
        }
        if images.is_some() && (name == "word/media/" || image_part(&name)) {
            continue;
        }
        if let Some(reason) = entry_read_only_reason(&name) {
            push_reason(&mut reasons, reason);
        }
    }

    // Every part read draws from one shared actual-bytes budget.
    let mut budget = DecompressionBudget::new(limits.max_total_uncompressed_bytes);
    {
        let content_types = budget
            .read_part(&mut archive, CONTENT_TYPES_PART, usize::MAX)?
            .ok_or_else(|| OpenError::MissingPart(CONTENT_TYPES_PART.to_string()))?;
        let doc = parse_xml(
            CONTENT_TYPES_PART,
            part_text(CONTENT_TYPES_PART, &content_types)?,
        )?;
        inspect_content_types(&doc, &mut reasons)?;
    }

    {
        let package_rels = budget
            .read_part(&mut archive, PACKAGE_RELS_PART, usize::MAX)?
            .ok_or_else(|| OpenError::MissingPart(PACKAGE_RELS_PART.to_string()))?;
        inspect_relationships(
            PACKAGE_RELS_PART,
            part_text(PACKAGE_RELS_PART, &package_rels)?,
            &names,
            PACKAGE_REL_TYPES,
            &mut reasons,
            None,
        )?;
    }

    let document_rels = budget.read_part(&mut archive, DOCUMENT_RELS_PART, usize::MAX)?;
    if let Some(rels) = document_rels.as_deref() {
        let toc_types =
            (!stories.is_empty()).then(|| [DOCUMENT_REL_TYPES, HEADER_FOOTER_RELS].concat());
        inspect_relationships(
            DOCUMENT_RELS_PART,
            part_text(DOCUMENT_RELS_PART, rels)?,
            &names,
            toc_types.as_deref().unwrap_or(DOCUMENT_REL_TYPES),
            &mut reasons,
            images,
        )?;
    }
    let story_rels = document_rels.filter(|_| !stories.is_empty());

    let settings = budget.read_part(&mut archive, SETTINGS_PART, usize::MAX)?;
    if let Some(data) = settings.as_deref() {
        let doc = parse_xml(SETTINGS_PART, part_text(SETTINGS_PART, data)?)?;
        inspect_settings(&doc, &mut reasons)?;
    }
    let story_settings = settings.filter(|_| !stories.is_empty());

    let mut document_xml = if reasons.is_empty() {
        budget.read_part(&mut archive, DOCUMENT_PART, limits.max_document_xml_bytes)?
    } else {
        None
    };
    if let Some(xml) = document_xml.as_deref().filter(|_| !stories.is_empty()) {
        let mut parts = Vec::with_capacity(stories.len());
        for name in stories {
            let data = budget
                .read_part(&mut archive, &name, limits.max_document_xml_bytes)?
                .ok_or_else(|| OpenError::MissingPart(name.clone()))?;
            parts.push((name, data));
        }
        if !valid_toc_stories(
            xml,
            story_settings.as_deref(),
            story_rels.as_deref(),
            &parts,
        )? {
            push_reason(
                &mut reasons,
                ReadOnlyReason::UnsupportedStructure("invalid or unsupported header/footer".into()),
            );
            document_xml = None;
        }
    }
    // Body, Flow and TOC all need the style sheet to distinguish hidden
    // runs. Charge it to the same actual-byte budget as the document.
    let styles_xml = if reasons.is_empty() {
        budget.read_part(
            &mut archive,
            "word/styles.xml",
            limits.max_document_xml_bytes,
        )?
    } else {
        None
    };
    Ok(PackageInspection {
        reasons,
        document_xml,
        styles_xml,
    })
}

// roxmltree's bare attribute lookup matches the local name in any namespace.
// OPC binding attributes must be unqualified, even on prefixed elements.
pub(crate) fn qualified_binding(node: Node<'_, '_>, names: &[&str]) -> bool {
    node.attributes()
        .any(|attr| attr.namespace().is_some() && names.contains(&attr.name()))
}

pub(crate) fn inspect_content_types(
    document: &XmlDocument<'_>,
    reasons: &mut Vec<ReadOnlyReason>,
) -> Result<(), OpenError> {
    let root = document.root_element();
    if root.tag_name().namespace() != Some(CONTENT_TYPES_NS) || root.tag_name().name() != "Types" {
        return Err(OpenError::InvalidXml {
            part: CONTENT_TYPES_PART.to_string(),
            detail: "root element is not a content-types Types element".to_string(),
        });
    }
    let mut defaults = BTreeSet::new();
    let mut overrides = BTreeSet::new();
    let mut main_type = None;
    for child in root.children().filter(Node::is_element) {
        if child.tag_name().namespace() != Some(CONTENT_TYPES_NS) {
            continue;
        }
        if qualified_binding(child, &["PartName", "ContentType", "Extension"]) {
            return Err(OpenError::InvalidXml {
                part: CONTENT_TYPES_PART.into(),
                detail: "content type attributes must be unqualified".into(),
            });
        }
        let (part_name, content_type) = match child.tag_name().name() {
            "Override" => (
                child.attribute("PartName").unwrap_or(""),
                child.attribute("ContentType").unwrap_or(""),
            ),
            "Default" => (
                child.attribute("Extension").unwrap_or(""),
                child.attribute("ContentType").unwrap_or(""),
            ),
            _ => continue,
        };
        let lower = content_type.to_ascii_lowercase();
        let executable = lower.contains("macroenabled")
            || lower.contains("vbaproject")
            || lower.contains("activex");
        if executable {
            push_reason(
                reasons,
                ReadOnlyReason::MacroEnabled(format!(
                    "[Content_Types].xml: {part_name} declares {content_type}"
                )),
            );
        }
        if child.tag_name().name() == "Override" {
            let part = part_name
                .strip_prefix('/')
                .filter(|name| {
                    validate_entry_name(name).is_ok()
                        && !name.ends_with('/')
                        && !name.contains("//")
                        && !content_type.trim().is_empty()
                })
                .ok_or_else(|| OpenError::InvalidXml {
                    part: CONTENT_TYPES_PART.into(),
                    detail: "Override requires an absolute PartName and a ContentType".into(),
                })?;
            // OPC part names compare without regard to ASCII case. Check all
            // declarations before using the main type, regardless of order.
            if !overrides.insert(part.to_ascii_lowercase()) {
                return Err(OpenError::InvalidXml {
                    part: CONTENT_TYPES_PART.into(),
                    detail: format!("duplicate Override for {part_name}"),
                });
            }
            if part == DOCUMENT_PART {
                main_type = Some(content_type);
            }
        } else if part_name.trim().is_empty() || content_type.trim().is_empty() {
            return Err(OpenError::InvalidXml {
                part: CONTENT_TYPES_PART.into(),
                detail: "Default requires an Extension and a ContentType".into(),
            });
        } else if !defaults.insert(part_name.to_ascii_lowercase()) {
            return Err(OpenError::InvalidXml {
                part: CONTENT_TYPES_PART.into(),
                detail: format!("duplicate Default for {part_name}"),
            });
        }
    }
    let Some(main_type) = main_type else {
        return Err(OpenError::NotWordDocument(
            "missing main content type override for /word/document.xml".to_string(),
        ));
    };
    if main_type == NORMAL_DOCUMENT_TYPE {
        return Ok(());
    }
    let lower = main_type.to_ascii_lowercase();
    if lower.contains("macroenabled") || lower.contains("vbaproject") || lower.contains("activex") {
        push_reason(
            reasons,
            ReadOnlyReason::MacroEnabled(format!(
                "[Content_Types].xml: main content type {main_type}"
            )),
        );
        return Ok(());
    }
    if lower.contains("wordprocessingml") && lower.ends_with(".main+xml") {
        push_reason(
            reasons,
            ReadOnlyReason::UnsupportedContentType(main_type.into()),
        );
        return Ok(());
    }
    Err(OpenError::NotWordDocument(format!(
        "main content type is {main_type}"
    )))
}

fn inspect_relationships(
    rels_part: &str,
    text: &str,
    entries: &BTreeSet<String>,
    allowed_types: &[&str],
    reasons: &mut Vec<ReadOnlyReason>,
    mut images: Option<&mut BTreeSet<String>>,
) -> Result<(), OpenError> {
    let document = parse_xml(rels_part, text)?;
    let package = rels_part == PACKAGE_RELS_PART;
    let mut main_count = 0;
    let mut ids = BTreeSet::new();
    let root = document.root_element();
    if root.tag_name().namespace() != Some(PACKAGE_RELS_NS)
        || root.tag_name().name() != "Relationships"
    {
        return Err(OpenError::InvalidXml {
            part: rels_part.to_string(),
            detail: "root element is not a package relationships element".to_string(),
        });
    }
    for child in root.children().filter(Node::is_element) {
        if child.tag_name().namespace() != Some(PACKAGE_RELS_NS)
            || child.tag_name().name() != "Relationship"
        {
            push_reason(
                reasons,
                ReadOnlyReason::UnsupportedStructure(format!(
                    "{rels_part}: unexpected relationship element {}",
                    child.tag_name().name()
                )),
            );
            continue;
        }
        if qualified_binding(child, &["Id", "Type", "Target", "TargetMode"]) {
            push_reason(
                reasons,
                ReadOnlyReason::UnsupportedStructure(format!(
                    "{rels_part}: relationship attributes must be unqualified"
                )),
            );
            continue;
        }
        let Some(rel_type) = child.attribute("Type") else {
            return Err(OpenError::InvalidXml {
                part: rels_part.to_string(),
                detail: "relationship without Type".to_string(),
            });
        };
        let Some(target) = child.attribute("Target") else {
            return Err(OpenError::InvalidXml {
                part: rels_part.to_string(),
                detail: "relationship without Target".to_string(),
            });
        };
        let mode = child.attribute("TargetMode");
        if mode.is_some_and(|mode| mode.eq_ignore_ascii_case("External")) {
            push_reason(
                reasons,
                ReadOnlyReason::ExternalRelationship(format!(
                    "{rels_part}: {rel_type} -> {target}"
                )),
            );
            continue;
        }
        if mode.is_some_and(|mode| !mode.eq_ignore_ascii_case("Internal")) {
            push_reason(
                reasons,
                ReadOnlyReason::UnsupportedStructure(format!(
                    "{rels_part}: unknown TargetMode {mode:?} on {rel_type}"
                )),
            );
            continue;
        }
        let id = child.attribute("Id").unwrap_or_default();
        if id.is_empty()
            || id.contains(char::is_whitespace)
            || ((package || images.is_some()) && id.len() > 256)
            || !ids.insert(id)
        {
            if !package && images.is_some() {
                return Err(OpenError::InvalidDocument(
                    "invalid or duplicate relationship Id".into(),
                ));
            }
            push_reason(
                reasons,
                ReadOnlyReason::UnsupportedStructure(format!(
                    "{rels_part}: invalid or duplicate relationship Id"
                )),
            );
        }
        let image = images.is_some()
            && rel_type
                == "http://schemas.openxmlformats.org/officeDocument/2006/relationships/image";
        if !image && !allowed_types.contains(&rel_type) {
            let lower = rel_type.to_ascii_lowercase();
            if lower.contains("vba") || lower.contains("activex") || lower.contains("macro") {
                push_reason(
                    reasons,
                    ReadOnlyReason::MacroEnabled(format!("{rels_part}: {rel_type} -> {target}")),
                );
            } else {
                push_reason(
                    reasons,
                    ReadOnlyReason::UnsupportedRelationship(format!(
                        "{rels_part}: {rel_type} -> {target}"
                    )),
                );
            }
            continue;
        }
        let Some(resolved) = resolve_relationship_target(rels_part, target) else {
            push_reason(
                reasons,
                ReadOnlyReason::UnsupportedStructure(format!(
                    "{rels_part}: unsafe or external relationship target {target:?}"
                )),
            );
            continue;
        };
        let expected = match rel_type.rsplit('/').next() {
            Some("styles") => Some("word/styles.xml"),
            Some("settings") => Some(SETTINGS_PART),
            Some("numbering") => Some("word/numbering.xml"),
            _ => None,
        };
        if expected.is_some_and(|part| resolved != part) {
            push_reason(
                reasons,
                ReadOnlyReason::UnsupportedStructure(format!(
                    "{rels_part}: unexpected target for {rel_type}: {resolved}"
                )),
            );
        }
        if package && rel_type == OFFICE_DOCUMENT_REL {
            main_count += 1;
            if resolved != DOCUMENT_PART {
                push_reason(
                    reasons,
                    ReadOnlyReason::UnsupportedStructure(format!(
                        "{rels_part}: officeDocument must target {DOCUMENT_PART}, found {resolved}"
                    )),
                );
            }
        }
        if package && header_footer_part(&resolved) {
            push_reason(
                reasons,
                ReadOnlyReason::UnsupportedRelationship(format!(
                    "{rels_part}: {rel_type} -> {target}"
                )),
            );
            continue;
        }
        if image {
            if let Some(set) = &mut images {
                if !image_part(&resolved) || set.len() >= crate::flow::MAX_IMAGES {
                    return Err(OpenError::InvalidDocument(
                        "unsupported image relationship".into(),
                    ));
                }
                set.insert(id.to_owned());
            }
        }
        if !entries.contains(&resolved) {
            push_reason(
                reasons,
                ReadOnlyReason::UnsupportedStructure(format!(
                    "{rels_part}: relationship target {resolved} is missing"
                )),
            );
        }
    }
    if package && main_count != 1 {
        push_reason(
            reasons,
            ReadOnlyReason::UnsupportedStructure(format!(
                "{rels_part}: expected exactly one internal officeDocument relationship"
            )),
        );
    }
    Ok(())
}

/// An OPC relationship part names its source directory and file. Only the
/// package itself has an empty source filename.
pub(crate) fn relationship_source(part: &str) -> Option<(&str, &str)> {
    if part == PACKAGE_RELS_PART {
        return Some(("", ""));
    }
    let (dir, file) = if let Some(file) = part.strip_prefix("_rels/") {
        ("", file)
    } else {
        let (dir, file) = part.rsplit_once("/_rels/")?;
        if dir
            .split('/')
            .any(|s| s.is_empty() || s.eq_ignore_ascii_case("_rels"))
        {
            return None;
        }
        (dir, file)
    };
    let name = file.strip_suffix(".rels")?;
    if name.is_empty() || name.contains('/') || name.to_ascii_lowercase().ends_with(".rels") {
        return None;
    }
    Some((dir, name))
}

pub(crate) fn resolve_relationship_target(rels_part: &str, target: &str) -> Option<String> {
    let (base, _) = relationship_source(rels_part)?;
    let target = target.trim();
    if target.contains("//")
        || target.contains(['\\', ':', '#'])
        || matches!(target.rsplit('/').next(), Some("" | "." | ".."))
    {
        return None;
    }
    let relative = if let Some(stripped) = target.strip_prefix('/') {
        stripped.to_string()
    } else if base.is_empty() {
        target.to_string()
    } else {
        format!("{base}/{target}")
    };
    let mut components: Vec<&str> = Vec::new();
    for component in relative.split('/') {
        match component {
            "." => {}
            ".." => {
                components.pop()?;
            }
            other => components.push(other),
        }
    }
    if components.is_empty() {
        return None;
    }
    Some(components.join("/"))
}

pub(crate) fn inspect_settings(
    document: &XmlDocument<'_>,
    reasons: &mut Vec<ReadOnlyReason>,
) -> Result<(), OpenError> {
    let root = document.root_element();
    if root.tag_name().namespace() != Some(WML_NS) || root.tag_name().name() != "settings" {
        return Err(OpenError::InvalidXml {
            part: SETTINGS_PART.to_string(),
            detail: "root element is not a WordprocessingML settings element".to_string(),
        });
    }
    // We cannot predict which compatibility branch a reader will select.
    // Honor restrictions in both mc:Choice and mc:Fallback.
    for child in root.descendants().filter(Node::is_element) {
        if child.tag_name().namespace() != Some(WML_NS) {
            continue;
        }
        match child.tag_name().name() {
            "trackRevisions" if on_off(child) => {
                push_reason(
                    reasons,
                    ReadOnlyReason::TrackedChanges(
                        "word/settings.xml: w:trackRevisions is enabled".to_string(),
                    ),
                );
            }
            "documentProtection" => {
                let enforced = child
                    .attribute((WML_NS, "enforcement"))
                    .is_none_or(|value| !is_false_value(value));
                if enforced {
                    push_reason(
                        reasons,
                        ReadOnlyReason::EditingRestriction(
                            "word/settings.xml: w:documentProtection is enforced".to_string(),
                        ),
                    );
                }
            }
            "writeProtection" => {
                push_reason(
                    reasons,
                    ReadOnlyReason::EditingRestriction(
                        "word/settings.xml: w:writeProtection is present".to_string(),
                    ),
                );
            }
            "readOnlyRecommended" if on_off(child) => {
                push_reason(
                    reasons,
                    ReadOnlyReason::EditingRestriction(
                        "word/settings.xml: w:readOnlyRecommended is enabled".to_string(),
                    ),
                );
            }
            _ => {}
        }
    }
    Ok(())
}

fn on_off(node: Node<'_, '_>) -> bool {
    node.attribute((WML_NS, "val"))
        .is_none_or(|value| !is_false_value(value))
}

pub(crate) fn is_false_value(value: &str) -> bool {
    value.eq_ignore_ascii_case("false") || value == "0" || value.eq_ignore_ascii_case("off")
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};

    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    use super::*;
    use crate::toc::{Engine, Error};

    #[test]
    fn relationship_targets_use_the_source_directory() {
        assert_eq!(
            resolve_relationship_target("_rels/custom.xml.rels", "media/a.png").as_deref(),
            Some("media/a.png")
        );
        assert_eq!(
            resolve_relationship_target("_rels/custom.xml.rels", "../a"),
            None
        );
        for target in ["media/a.png", "/media/a.png"] {
            assert_eq!(
                resolve_relationship_target("word/document.xml.rels", target),
                None
            );
        }
    }

    fn archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let options = SimpleFileOptions::default();
            for (name, bytes) in entries {
                writer.start_file(*name, options).expect("start entry");
                writer.write_all(bytes).expect("write entry");
            }
            writer.finish().expect("finish zip");
        }
        cursor.into_inner()
    }

    const SECTION: &str = "<w:sectPr><w:headerReference w:type='default' r:id='h'/>\
        <w:footerReference w:type='default' r:id='f'/></w:sectPr>";
    const PAGE: &str = "<w:p><w:r><w:fldChar w:fldCharType='begin'/></w:r>\
        <w:r><w:instrText> PAGE </w:instrText></w:r>\
        <w:r><w:fldChar w:fldCharType='separate'/></w:r><w:r><w:t>1</w:t></w:r>\
        <w:r><w:fldChar w:fldCharType='end'/></w:r></w:p>";
    const FOOTER_LINK: &str = "Id='f' Target='footer1.xml'";

    fn toc_package(footer_link: &str, footer: &str) -> Vec<u8> {
        let rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        let mime = "application/vnd.openxmlformats-officedocument.wordprocessingml";
        let types = format!(
            "<Types xmlns='{CONTENT_TYPES_NS}'>
                <Default Extension='rels' ContentType='application/vnd.openxmlformats-package.relationships+xml'/>
                <Override PartName='/{DOCUMENT_PART}' ContentType='{NORMAL_DOCUMENT_TYPE}'/>
                <Override PartName='/word/header12.xml' ContentType='{mime}.header+xml'/>
                <Override PartName='/word/footer1.xml' ContentType='{mime}.footer+xml'/>
            </Types>"
        );
        let root = format!(
            "<Relationships xmlns='{PACKAGE_RELS_NS}'>
                <Relationship Id='main' Type='{OFFICE_DOCUMENT_REL}' Target='{DOCUMENT_PART}'/>
            </Relationships>"
        );
        let links = format!(
            "<Relationships xmlns='{PACKAGE_RELS_NS}'>
                <Relationship Type='{rel}/header' Id='h' Target='/word/header12.xml' TargetMode='Internal'/>
                <Relationship Type='{rel}/footer' {footer_link}/>
            </Relationships>"
        );
        let document = format!(
            "<w:document xmlns:w='{WML_NS}' xmlns:r='{rel}'><w:body>
                <w:p><w:r><w:fldChar w:fldCharType='begin'/></w:r>
                    <w:r><w:instrText> TOC </w:instrText></w:r>
                    <w:r><w:fldChar w:fldCharType='separate'/></w:r>
                    <w:r><w:t>Stale</w:t></w:r><w:r><w:fldChar w:fldCharType='end'/></w:r></w:p>
                <w:p><w:pPr><w:pStyle w:val='Heading1'/></w:pPr><w:r><w:t>Chapter</w:t></w:r></w:p>
                {SECTION}</w:body></w:document>"
        );
        let header = format!("<w:hdr xmlns:w='{WML_NS}'><w:p/></w:hdr>");
        let footer = format!("<w:ftr xmlns:w='{WML_NS}'>{footer}</w:ftr>");
        archive(&[
            (CONTENT_TYPES_PART, types.as_bytes()),
            (PACKAGE_RELS_PART, root.as_bytes()),
            (DOCUMENT_RELS_PART, links.as_bytes()),
            (DOCUMENT_PART, document.as_bytes()),
            ("word/header12.xml", header.as_bytes()),
            ("word/footer1.xml", footer.as_bytes()),
        ])
    }

    #[test]
    fn toc_refresh_preserves_section_links_and_page_field() -> Result<(), Error> {
        let input = toc_package(FOOTER_LINK, PAGE);
        let engine = Engine::default();
        let result = engine.refresh(&input)?;
        assert_eq!(result.report.fields[0].entries[0].text, "Chapter");
        assert_eq!(engine.inspect(&result.docx)?, result.report);
        let read = |bytes: &[u8], name: &str| {
            let mut zip = ZipArchive::new(Cursor::new(bytes)).expect("valid package");
            let mut text = String::new();
            zip.by_name(name)
                .expect("part")
                .read_to_string(&mut text)
                .expect("XML");
            text
        };
        for name in [DOCUMENT_RELS_PART, "word/header12.xml", "word/footer1.xml"] {
            assert_eq!(read(&input, name), read(&result.docx, name));
        }
        let saved = read(&result.docx, DOCUMENT_PART);
        assert!(saved.contains(SECTION));
        assert!(!saved.contains("Stale"));

        let mut images = BTreeSet::new();
        for mode in [InspectionMode::Body, InspectionMode::Flow(&mut images)] {
            let checked = inspect(&input, &Limits::default(), mode).map_err(Error::Open)?;
            assert!(checked.document_xml.is_none());
            assert!(checked
                .reasons
                .iter()
                .any(|r| matches!(r, ReadOnlyReason::UnsupportedPart(_))));
        }
        Ok(())
    }

    #[test]
    fn toc_accepts_simple_and_split_page_counters() -> Result<(), Error> {
        let split = PAGE.replace(
            "PAGE",
            r"PA</w:instrText></w:r><w:r><w:instrText>GE \* MERGEFORMAT",
        );
        let simple = "<w:p><w:fldSimple w:instr=' NUMPAGES '/></w:p>";
        Engine::default().refresh(&toc_package(FOOTER_LINK, &format!("{split}{simple}")))?;
        Ok(())
    }

    #[test]
    fn toc_rejects_invalid_footer_bindings_and_non_page_fields() {
        for link in [
            "Id='f' Target='footer1.xml' TargetMode='External'",
            "Id='f' Target='../word/footer1.xml'",
            "Id='f' Target='header12.xml'",
            "Id='f' Target='footer2.xml'",
            "Id='h' Target='footer1.xml'",
            "Id='other' Target='footer1.xml'",
        ] {
            assert!(matches!(
                Engine::default().refresh(&toc_package(link, PAGE)),
                Err(Error::ReadOnly(_))
            ));
        }
        for field in [
            PAGE.replace("PAGE", "INCLUDETEXT"),
            PAGE.replace(
                "PAGE",
                "PAGE</w:instrText></w:r><w:r><w:instrText>REF target",
            ),
            "<w:p><w:fldSimple w:instr='LINK'/></w:p>".to_owned(),
        ] {
            assert!(matches!(
                Engine::default().refresh(&toc_package(FOOTER_LINK, &field)),
                Err(Error::ReadOnly(_))
            ));
        }
    }

    #[test]
    fn zip_entry_limit_checks_both_directory_counts() {
        let mut bytes = archive(&[("a", b"x")]);
        let end = bytes.len() - 22;
        let limits = Limits {
            max_entries: 1,
            ..Limits::default()
        };
        for (on_disk, total) in [(2u16, 1u16), (1, 2)] {
            bytes[end + 8..end + 10].copy_from_slice(&on_disk.to_le_bytes());
            bytes[end + 10..end + 12].copy_from_slice(&total.to_le_bytes());
            assert!(matches!(
                open_archive(&bytes, &limits),
                Err(OpenError::TooManyEntries {
                    declared: 2,
                    limit: 1
                })
            ));
        }
    }

    fn zip64_archive(extension: &[u8]) -> (Vec<u8>, usize) {
        let mut bytes = archive(&[("a", b"x"), ("b", b"y")]);
        let mut classic = bytes.split_off(bytes.len() - 22);
        let offset = bytes.len() as u64;
        bytes.extend_from_slice(b"PK\x06\x06");
        bytes.extend_from_slice(&(44 + extension.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&[45, 0, 45, 0]);
        bytes.extend_from_slice(&[0; 8]);
        let counts = bytes.len();
        bytes.extend_from_slice(&[0; 16]);
        for field in [&classic[12..16], &classic[16..20]] {
            bytes.extend_from_slice(field);
            bytes.extend_from_slice(&[0; 4]);
        }
        bytes.extend_from_slice(extension);
        bytes.extend_from_slice(b"PK\x06\x07");
        bytes.extend_from_slice(&[0; 4]);
        bytes.extend_from_slice(&offset.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        classic[8..12].copy_from_slice(&[1, 0, 1, 0]);
        bytes.extend_from_slice(&classic);
        (bytes, counts)
    }

    #[test]
    fn zip64_counts_cannot_be_masked_by_smaller_classic_counts() {
        let (mut bytes, counts) = zip64_archive(&[]);
        let limits = Limits {
            max_entries: 1,
            ..Limits::default()
        };
        for (on_disk, total, expected) in [(2u64, 2u64, 2), (2, 1, 2), (1, 65_537, 65_537)] {
            bytes[counts..counts + 8].copy_from_slice(&on_disk.to_le_bytes());
            bytes[counts + 8..counts + 16].copy_from_slice(&total.to_le_bytes());
            assert_eq!(declared_entry_count(&bytes), Some(expected));
            assert!(matches!(
                open_archive(&bytes, &limits),
                Err(OpenError::TooManyEntries { declared, .. }) if declared == expected
            ));
        }
    }

    #[test]
    fn zip64_counts_respect_archive_relative_offsets_after_sfx_prefix() {
        for extension in [b"".as_slice(), b"\x01\x00\x00\x00\x00\x00"] {
            let (bytes, counts) = zip64_archive(extension);
            let prefix = b"MZ-SFX";
            let mut prefixed = [prefix.as_slice(), bytes.as_slice()].concat();
            let counts = prefix.len() + counts;
            prefixed[counts..counts + 8].copy_from_slice(&2u64.to_le_bytes());
            prefixed[counts + 8..counts + 16].copy_from_slice(&2u64.to_le_bytes());
            assert_eq!(declared_entry_count(&prefixed), Some(2));

            prefixed[counts + 8..counts + 16].copy_from_slice(&65_537u64.to_le_bytes());
            assert_eq!(declared_entry_count(&prefixed), Some(65_537));
            assert!(matches!(
                open_archive(&prefixed, &Limits::default()),
                Err(OpenError::TooManyEntries {
                    declared: 65_537,
                    ..
                })
            ));
        }
    }

    #[test]
    fn zip_comments_cannot_lower_the_declared_entry_count() {
        let mut bytes = archive(&[("a", b"x"), ("b", b"y")]);
        let end = bytes.len();
        let mut comment = [0u8; 23];
        comment[..4].copy_from_slice(b"PK\x05\x06");
        let limits = Limits {
            max_entries: 1,
            ..Limits::default()
        };
        for length in [22u16, 23] {
            bytes.truncate(end);
            bytes[end - 2..].copy_from_slice(&length.to_le_bytes());
            bytes.extend_from_slice(&comment[..usize::from(length)]);
            assert_eq!(declared_entry_count(&bytes), Some(2));
            assert!(matches!(
                open_archive(&bytes, &limits),
                Err(OpenError::TooManyEntries { declared: 2, .. })
            ));
        }
    }

    #[test]
    fn decompression_budget_is_shared_across_part_reads() {
        let first = [b'a'; 50];
        let second = [b'b'; 50];
        let bytes = archive(&[("first", &first), ("second", &second)]);
        let mut archive =
            zip::ZipArchive::new(Cursor::new(bytes.as_slice())).expect("valid test archive");
        let mut budget = DecompressionBudget::new(80);
        let read = budget
            .read_part(&mut archive, "first", usize::MAX)
            .expect("first read is within budget")
            .expect("first part exists");
        assert_eq!(read.len(), 50);
        assert_eq!(budget.remaining, 30);
        let second_read = budget.read_part(&mut archive, "second", usize::MAX);
        assert!(
            matches!(
                second_read,
                Err(OpenError::TotalUncompressedTooLarge { .. })
            ),
            "second read must consume the shared remaining budget, got {second_read:?}"
        );
        assert_eq!(budget.remaining, 30);
    }
}
