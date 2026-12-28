//! B01/C01/D01 Stage B (#993, #994, #996). Verify a no-edit export in memory.
//! ZIP ordering and compression may change. Every named part must retain its
//! exact expanded content, including relationships, formula XML and caches.
//! The profile requires P01 and engine admission, canonical ASCII part names,
//! stored or deflated files and no binary .bin parts or data descriptors.
//! No Office process, formula evaluation, visual comparison or storage write.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::io::{Cursor, Read};

use setjoin_contracts::ids::{Digest, Generation};
use setjoin_mime::office::{
    assess_office_open, AdmissionOutcome, Integrity, OfficeFamily, OfficePreflightRequest,
    OriginalLocator, PermissionFacts, PermissionState, MAX_PREFLIGHT_INPUT_BYTES,
    MAX_ZIP_COMPRESSION_RATIO, MAX_ZIP_DECOMPRESSED_BYTES, MAX_ZIP_ENTRIES,
};
use setjoin_spreadsheet::Workbook;
use sha2::{Digest as _, Sha256};
use zip::{CompressionMethod, ZipArchive};

use crate::docx_drive_handoff_guard::VersionScope;
use crate::offline::Owner;
use crate::{docx_handoff, pptx_handoff, xlsx_handoff, Launch};

const MAX_PART_BYTES: u64 = 8 * 1024 * 1024;
const MAX_NAME_BYTES: usize = 256;

/// Capture from the authenticated account and immutable Drive selection.
/// The generation is the positive P02 session fence.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Pin {
    pub owner: Owner,
    pub version: VersionScope,
    pub generation: Generation,
    pub family: OfficeFamily,
    pub source_sha256: Digest,
}

impl fmt::Debug for Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pin")
            .field("family", &self.family)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Denied,
    DigestMismatch,
    Limit,
    InvalidArchive,
    UnsafePackage,
    PartSetChanged,
    ContentChanged,
    UnsupportedStructure,
}

/// Counts describe this pair only. Success grants no permission to publish.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Evidence {
    pub family: OfficeFamily,
    pub parts: usize,
    pub expanded_bytes: u64,
    /// Explicit XLSX formula cells seen by C01. Cache correctness is untested.
    pub formula_cells: Option<usize>,
}

/// Pass a fresh grant only for confirmed read and edit access to the exact pin
/// in the active tenant and account. Use None on revocation or uncertainty.
/// Obtain the candidate digest independently from the exporter before readback.
pub fn verify(
    pin: Pin,
    live_grant: Option<Pin>,
    launch: &Launch,
    original: &[u8],
    candidate: &[u8],
    candidate_sha256: Digest,
) -> Result<Evidence, Error> {
    let (name, mime) = authorize(pin, live_grant, launch)?;
    if original.len().max(candidate.len()) > MAX_PREFLIGHT_INPUT_BYTES {
        return Err(Error::Limit);
    }
    let source_hash = crate::token_hash_bytes(original);
    let output_hash = crate::token_hash_bytes(candidate);
    if launch.get("size").and_then(|v| v.as_u64()) != Some(original.len() as u64)
        || launch.get("contentSha256").and_then(|v| v.as_str()) != Some(source_hash.as_str())
        || Digest::from_hex(&source_hash) != Ok(pin.source_sha256)
        || Digest::from_hex(&output_hash) != Ok(candidate_sha256)
    {
        return Err(Error::DigestMismatch);
    }

    let source = inventory(original)?;
    let output = inventory(candidate)?;
    if !source.keys().eq(output.keys()) {
        return Err(Error::PartSetChanged);
    }
    if source != output {
        return Err(Error::ContentChanged);
    }

    // The same parts can have very different ZIP envelopes. Require both to
    // pass P01 and reopen under the corresponding engine's supported profile.
    let inspect = |bytes: &[u8], content_sha256| {
        let report = assess_office_open(&OfficePreflightRequest {
            original: &OriginalLocator {
                space_id: pin.version.space_id.get(),
                node_id: pin.version.file_id.get(),
                version_id: pin.version.version_id.get(),
                content_sha256,
            },
            display_name: name,
            declared_mime: Some(mime),
            declared_size: Some(bytes.len() as u64),
            bytes,
            permissions: PermissionFacts {
                read: PermissionState::Allowed,
                edit: PermissionState::Allowed,
                download: PermissionState::Unknown,
            },
        });
        if report.outcome != AdmissionOutcome::Editable
            || report.integrity != Integrity::Verified
            || report.format.family != Some(pin.family)
            || !report.active_content.is_empty()
        {
            return Err(Error::UnsafePackage);
        }
        reopen(pin.family, bytes, &source)
    };
    let formula_cells = inspect(original, source_hash)?;
    if inspect(candidate, output_hash)? != formula_cells {
        return Err(Error::ContentChanged);
    }
    Ok(Evidence {
        family: pin.family,
        parts: source.len(),
        expanded_bytes: source.values().map(|part| part.size).sum(),
        formula_cells,
    })
}

fn authorize(
    pin: Pin,
    live_grant: Option<Pin>,
    launch: &Launch,
) -> Result<(&str, &'static str), Error> {
    let version = pin.version;
    let (extension, mime) = match pin.family {
        OfficeFamily::Word => ("docx", docx_handoff::MIME),
        OfficeFamily::Sheet => ("xlsx", xlsx_handoff::CONTENT_TYPE),
        OfficeFamily::Presentation => ("pptx", pptx_handoff::CONTENT_TYPE),
    };
    let number = |key: &str| launch.get(key).and_then(|v| v.as_i64());
    let field = |key: &str| launch.get(key).and_then(|v| v.as_str());
    if live_grant != Some(pin)
        || version.tenant_id <= 0
        || pin.generation.0 == 0
        || launch.actor_user_id() != Some(pin.owner.user_id)
        || launch.get("canWrite").and_then(|v| v.as_bool()) != Some(true)
        || number("spaceId") != Some(version.space_id.get())
        || number("fileNodeId") != Some(version.file_id.get())
        || number("versionId") != Some(version.version_id.get())
        || number("fenceGeneration").and_then(|n| u64::try_from(n).ok()) != Some(pin.generation.0)
        || field("contentType") != Some(mime)
    {
        return Err(Error::Denied);
    }
    let name = field("name")
        .filter(|s| {
            s.len() <= MAX_NAME_BYTES
                && !s.contains(['/', '\\', ':'])
                && !s.chars().any(char::is_control)
                && s.rsplit_once('.').is_some_and(|(stem, ext)| {
                    !stem.trim().is_empty() && ext.eq_ignore_ascii_case(extension)
                })
        })
        .ok_or(Error::Denied)?;
    Ok((name, mime))
}

#[derive(PartialEq, Eq)]
struct Part {
    size: u64,
    crc32: u32,
    sha256: Digest,
}

type Inventory = BTreeMap<String, Part>;

fn digest(bytes: &[u8]) -> Digest {
    Digest(Sha256::digest(bytes).into())
}

fn reopen(family: OfficeFamily, bytes: &[u8], parts: &Inventory) -> Result<Option<usize>, Error> {
    match family {
        OfficeFamily::Word => {
            if !setjoin_office_docx::Document::open(bytes).is_ok_and(|doc| doc.is_editable()) {
                return Err(Error::UnsupportedStructure);
            }
        }
        OfficeFamily::Presentation => {
            if setjoin_presentation_format::open(bytes.to_vec())
                .into_editable()
                .is_none()
            {
                return Err(Error::UnsupportedStructure);
            }
        }
        OfficeFamily::Sheet => {
            let mut limits = xlsx_handoff::LIMITS;
            // As in the XLSX handoff, bound cloning one shared string across all cells.
            if let Some(strings) = parts.get("xl/sharedStrings.xml") {
                let largest =
                    (strings.size as usize).clamp(1, 3 * setjoin_spreadsheet::MAX_TEXT_UNITS);
                limits.max_cells = limits.max_cells.min(64 * 1024 * 1024 / largest);
            }
            let book = Workbook::from_bytes_with_limits(bytes, &limits)
                .map_err(|_| Error::UnsupportedStructure)?;
            let formulas = book
                .sheets()
                .iter()
                .flat_map(setjoin_spreadsheet::Sheet::cells)
                .filter(|(_, cell)| cell.is_formula())
                .count();
            return Ok(Some(formulas));
        }
    }
    Ok(None)
}

// Restrict the envelope to single-disk, comment-free classic ZIP. Check the
// directory bound before asking the ZIP reader to allocate its entry table.
fn archive(bytes: &[u8]) -> Result<ZipArchive<Cursor<&[u8]>>, Error> {
    let end = &bytes[bytes.len().saturating_sub(22)..];
    if end.len() != 22
        || !bytes.starts_with(b"PK\x03\x04")
        || !end.starts_with(b"PK\x05\x06\0\0\0\0")
        || end[8..10] != end[10..12]
        || end[20..] != [0, 0]
    {
        return Err(Error::InvalidArchive);
    }
    let count = usize::from(u16::from_le_bytes([end[10], end[11]]));
    if count > MAX_ZIP_ENTRIES {
        return Err(Error::Limit);
    }
    let directory_size = u32::from_le_bytes([end[12], end[13], end[14], end[15]]);
    let directory_offset = u32::from_le_bytes([end[16], end[17], end[18], end[19]]);
    if u64::from(directory_offset) + u64::from(directory_size) != (bytes.len() - 22) as u64
        || bytes[bytes.len().saturating_sub(42)..].starts_with(b"PK\x06\x07")
    {
        return Err(Error::InvalidArchive);
    }
    let mut zip = ZipArchive::new(Cursor::new(bytes)).map_err(|_| Error::InvalidArchive)?;
    if count == 0
        || zip.len() != count
        || zip.offset() != 0
        || zip.central_directory_start() != u64::from(directory_offset)
    {
        return Err(Error::InvalidArchive);
    }
    zip.validate_header_consistency()
        .map_err(|_| Error::InvalidArchive)?;
    Ok(zip)
}

fn check_name(name: &str) -> Result<(), Error> {
    if name.len() > MAX_NAME_BYTES
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-[]".contains(&b))
        || name
            .split('/')
            .any(|part| part.is_empty() || part.ends_with('.'))
    {
        return Err(Error::InvalidArchive);
    }
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".bin")
        || [
            "vbaproject",
            "vbadata",
            "activex",
            "macrosheet",
            "macroenabled",
        ]
        .into_iter()
        .any(|marker| lower.contains(marker))
    {
        return Err(Error::UnsafePackage);
    }
    Ok(())
}

fn charge(remaining: &mut u64, size: u64, compressed: u64) -> Result<(), Error> {
    if size > MAX_PART_BYTES || size > compressed.saturating_mul(MAX_ZIP_COMPRESSION_RATIO) {
        return Err(Error::Limit);
    }
    *remaining = remaining.checked_sub(size).ok_or(Error::Limit)?;
    Ok(())
}

fn inventory(bytes: &[u8]) -> Result<Inventory, Error> {
    let mut zip = archive(bytes)?;
    let mut remaining = MAX_ZIP_DECOMPRESSED_BYTES;
    let mut parts = Inventory::new();
    for index in 0..zip.len() {
        let file = zip.by_index(index).map_err(|_| Error::InvalidArchive)?;
        if !file.is_file()
            || file.encrypted()
            || file.flags().is_using_data_descriptor()
            || !matches!(
                file.compression(),
                CompressionMethod::Stored | CompressionMethod::Deflated
            )
        {
            return Err(Error::InvalidArchive);
        }
        let name = file.name().map_err(|_| Error::InvalidArchive)?;
        if name.as_bytes() != file.name_raw() {
            return Err(Error::InvalidArchive);
        }
        check_name(&name)?;
        let name = name.into_owned();
        let size = file.size();
        let crc32 = file.crc32();
        charge(&mut remaining, size, file.compressed_size())?;
        // Read through EOF for zip's CRC check, including unreferenced parts.
        // A forged short size cannot cause unbounded inflation.
        let mut data = Vec::new();
        file.take(size + 1)
            .read_to_end(&mut data)
            .map_err(|_| Error::InvalidArchive)?;
        if data.len() as u64 != size {
            return Err(Error::InvalidArchive);
        }
        if data.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
            return Err(Error::UnsafePackage);
        }
        let part = Part {
            size,
            crc32,
            sha256: digest(&data),
        };
        if parts.insert(name, part).is_some() {
            return Err(Error::InvalidArchive);
        }
    }
    Ok(parts)
}

#[cfg(test)]
mod tests;
