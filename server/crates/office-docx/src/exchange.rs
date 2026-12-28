//! B16 in-memory exchange. Call [plan], show [Plan::preview], then [Plan::execute].
//! A preservation result is opaque, potentially active input. Never launch it.

mod package;
mod text;

use std::collections::BTreeSet;

use crate::{mail_merge::sha256_hex, Document, Limits};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Docx,
    Docm,
    BinaryDoc,
    Rtf,
    Odt,
    EncryptedPackage,
    RightsManaged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    Import,
    ConvertToCopy,
    PreserveOriginal,
}

/// Effective handling of the requested operation. No automatic fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    ExactDocx,
    PlainTextToDocx,
    OpaqueOriginal,
    Refused,
}

/// Independent indicators, including combinations such as signed DOCM.
/// These describe evidence, never signature validity or permission to edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Finding {
    Encrypted,
    RightsManaged,
    EditingRestriction,
    Signature,
    MacroEnabled,
    Vba,
    ActiveX,
    Dde,
    ExternalTemplate,
    ExternalLink,
    EmbeddedObject,
    Script,
    UnsupportedStructure,
    OpaqueBinary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fidelity {
    NotDetected,
    Retained,
    Dropped,
    OriginalOnly,
    Unknown,
}

/// Projected differences for import and conversion. Preservation always retains
/// every byte. Protection and active content are reported independently.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preview {
    pub format: Format,
    pub fonts: Fidelity,
    pub fields: Fidelity,
    pub content_controls: Fidelity,
    pub findings: BTreeSet<Finding>,
    pub original_sha256: String,
    pub original_id: String,
}

impl Preview {
    pub fn policy(&self, choice: Disposition) -> Policy {
        if choice == Disposition::PreserveOriginal {
            Policy::OpaqueOriginal
        } else if !self.findings.is_empty() {
            Policy::Refused
        } else {
            match self.format {
                Format::Docx => Policy::ExactDocx,
                Format::Odt | Format::Rtf => Policy::PlainTextToDocx,
                _ => Policy::Refused,
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    pub source: Preview,
    pub requested: Disposition,
    pub applied: Policy,
    pub copy_sha256: Option<String>,
}

pub enum Output<'a> {
    Imported(Box<Document>),
    Converted(Vec<u8>),
    Preserved(&'a [u8]),
    Refused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExchangeError {
    UnknownFormat,
    InvalidPackage,
    InvalidXml,
    InvalidRtf,
    LimitExceeded,
    InvalidDocument,
}

impl std::fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "document exchange failed ({self:?})")
    }
}

impl std::error::Error for ExchangeError {}

/// Private state binds the choice to the exact immutable input and inspection.
pub struct Plan<'a> {
    original: &'a [u8],
    preview: Preview,
    candidate: Candidate,
}

enum Candidate {
    Native(Box<Document>),
    Text(Vec<String>),
    Unavailable,
}

impl<'a> Plan<'a> {
    pub fn preview(&self) -> &Preview {
        &self.preview
    }

    pub fn execute(self, choice: Disposition) -> Result<(Receipt, Output<'a>), ExchangeError> {
        let mut receipt = Receipt {
            requested: choice,
            applied: self.preview.policy(choice),
            source: self.preview,
            copy_sha256: None,
        };
        let output = match receipt.applied {
            Policy::OpaqueOriginal => Output::Preserved(self.original),
            Policy::Refused => Output::Refused,
            _ => {
                let document = match self.candidate {
                    Candidate::Native(doc) => doc,
                    Candidate::Text(paragraphs) => Box::new(text::to_docx(&paragraphs)?),
                    Candidate::Unavailable => return Err(ExchangeError::InvalidDocument),
                };
                if choice == Disposition::Import {
                    Output::Imported(document)
                } else {
                    let copy = document
                        .save()
                        .map_err(|_| ExchangeError::InvalidDocument)?;
                    receipt.copy_sha256 = Some(sha256_hex(&copy));
                    Output::Converted(copy)
                }
            }
        };
        Ok((receipt, output))
    }
}

/// Reproduce the export and compare the entire receipt and payload. This checks
/// consistency, including the back-reference, even if a digest field was replaced.
/// It does not authenticate the person who supplied the receipt.
pub fn verify_copy(original: &[u8], exported: &[u8], receipt: &Receipt) -> bool {
    if exported.len() > Limits::default().max_package_bytes {
        return false;
    }
    matches!(
        plan(original).and_then(|p| p.execute(Disposition::ConvertToCopy)),
        Ok((expected, Output::Converted(bytes))) if expected == *receipt && bytes == exported
    )
}

#[derive(Default)]
struct Inspection {
    findings: BTreeSet<Finding>,
    fonts: bool,
    fields: bool,
    controls: bool,
    paragraphs: Vec<String>,
    breaks: usize,
}

const CFB: &[u8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1";
const MAX_DEPTH: usize = 64;

fn cfb_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes.as_chunks::<4>().0[offset / 4])
}

/// Follow only the allocation metadata needed for the directory stream.
/// Taking each sector once bounds traversal and rejects cycles and overlap.
fn compound_directory(bytes: &[u8]) -> Result<Vec<Option<&[u8; 128]>>, ExchangeError> {
    let size = match bytes.get(26..32) {
        Some([3, 0, 0xfe, 0xff, 9, 0]) => 512,
        Some([4, 0, 0xfe, 0xff, 12, 0]) => 4096,
        _ => return Err(ExchangeError::InvalidPackage),
    };
    let data = bytes.get(size..).ok_or(ExchangeError::InvalidPackage)?;
    if !data.len().is_multiple_of(size) {
        return Err(ExchangeError::InvalidPackage);
    }
    let mut sectors: Vec<_> = data.chunks_exact(size).map(Some).collect();
    let mut take_sector = |id: u32| {
        sectors
            .get_mut(id as usize)
            .and_then(Option::take)
            .ok_or(ExchangeError::InvalidPackage)
    };

    // The first 109 FAT sector IDs live in the header. Each additional
    // DIFAT sector reserves its last word for the next DIFAT sector ID.
    let mut ids = &bytes[76..512];
    let mut next = cfb_u32(bytes, 68);
    let mut fat = Vec::new();
    for _ in 0..cfb_u32(bytes, 44) {
        if ids.is_empty() {
            let block = take_sector(next)?;
            ids = &block[..size - 4];
            next = cfb_u32(block, size - 4);
        }
        fat.push(take_sector(cfb_u32(ids, 0))?);
        ids = &ids[4..];
    }

    let mut entries = Vec::new();
    let mut id = cfb_u32(bytes, 48);
    let per_sector = size / 4;
    while id != 0xffff_fffe {
        let block = take_sector(id)?;
        entries.extend(block.as_chunks::<128>().0.iter().map(Some));
        let table = fat
            .get(id as usize / per_sector)
            .ok_or(ExchangeError::InvalidPackage)?;
        id = cfb_u32(table, 4 * (id as usize % per_sector));
    }
    Ok(entries)
}

fn compound_name(entry: &[u8; 128]) -> Result<String, ExchangeError> {
    let len = usize::from(u16::from_le_bytes([entry[64], entry[65]]));
    if !(4..=64).contains(&len) || !len.is_multiple_of(2) || entry[len - 2..len] != [0, 0] {
        return Err(ExchangeError::InvalidPackage);
    }
    let units: Vec<_> = entry[..len - 2]
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_le_bytes)
        .collect();
    if units.contains(&0) {
        return Err(ExchangeError::InvalidPackage);
    }
    String::from_utf16(&units).map_err(|_| ExchangeError::InvalidPackage)
}

#[derive(Clone, Copy)]
enum CompoundEntry {
    RootStream,
    NestedStream,
    Storage,
}

fn compound_names(
    bytes: &[u8],
    mut visit: impl FnMut(&str, CompoundEntry),
) -> Result<(), ExchangeError> {
    if bytes.len() < 512 {
        // Legacy marker-only inputs encode a NUL-separated ASCII or UTF-16LE
        // list after the magic. Never use this fallback for a full header.
        let payload = &bytes[CFB.len()..];
        let (pairs, tail) = payload.as_chunks::<2>();
        let names = if tail.is_empty() && pairs.iter().all(|pair| pair[1] == 0) {
            pairs.iter().map(|pair| char::from(pair[0])).collect()
        } else {
            String::from_utf8(payload.to_vec()).map_err(|_| ExchangeError::UnknownFormat)?
        };
        for name in names.split_terminator('\0') {
            if name.is_empty()
                || name.len() > 31
                || !name.is_ascii()
                || name.contains(char::is_control)
            {
                return Err(ExchangeError::UnknownFormat);
            }
            visit(name, CompoundEntry::RootStream);
        }
        return Ok(());
    }

    // Only entries reachable through the root's child and sibling trees
    // describe live objects. Never follow a document stream's data offsets.
    let mut entries = compound_directory(bytes)?;
    let mut pending = vec![(0, false)];
    while let Some((id, nested)) = pending.pop() {
        if id == u32::MAX {
            continue;
        }
        let entry = entries
            .get_mut(id as usize)
            .and_then(Option::take)
            .ok_or(ExchangeError::InvalidPackage)?;
        if id == 0 {
            if entry[66] != 5 {
                return Err(ExchangeError::InvalidPackage);
            }
            pending.push((cfb_u32(entry, 76), false));
            continue;
        }
        pending.push((cfb_u32(entry, 68), nested));
        pending.push((cfb_u32(entry, 72), nested));
        let kind = match entry[66] {
            1 => {
                pending.push((cfb_u32(entry, 76), true));
                CompoundEntry::Storage
            }
            2 if nested => CompoundEntry::NestedStream,
            2 => CompoundEntry::RootStream,
            _ => return Err(ExchangeError::InvalidPackage),
        };
        visit(&compound_name(entry)?, kind);
    }
    Ok(())
}

fn compound(bytes: &[u8], info: &mut Inspection) -> Result<Format, ExchangeError> {
    use CompoundEntry::{NestedStream, RootStream};

    info.findings.insert(Finding::OpaqueBinary);
    let mut word = false;
    compound_names(bytes, |name, kind| {
        let name = name.to_ascii_lowercase();
        match (kind, name.as_str()) {
            (RootStream, "worddocument") => word = true,
            (RootStream, "encryptedpackage" | "encryptioninfo") => {
                info.findings.insert(Finding::Encrypted);
            }
            (RootStream | NestedStream, "drmencrypteddataspace") => {
                info.findings.insert(Finding::RightsManaged);
            }
            _ => {}
        }
        for (marker, finding) in [
            ("vba", Finding::Vba),
            ("macros", Finding::MacroEnabled),
            ("activex", Finding::ActiveX),
            ("digitalsignature", Finding::Signature),
            ("dde", Finding::Dde),
        ] {
            if name.contains(marker) {
                info.findings.insert(finding);
            }
        }
    })?;
    if info.findings.contains(&Finding::RightsManaged) {
        Ok(Format::RightsManaged)
    } else if info.findings.contains(&Finding::Encrypted) {
        Ok(Format::EncryptedPackage)
    } else if word {
        Ok(Format::BinaryDoc)
    } else {
        Err(ExchangeError::UnknownFormat)
    }
}

/// Inspect bytes without filesystem, network, password or execution callbacks.
pub fn plan(original: &[u8]) -> Result<Plan<'_>, ExchangeError> {
    let limits = Limits::default();
    if original.len() > limits.max_package_bytes {
        return Err(ExchangeError::LimitExceeded);
    }
    let mut info = Inspection::default();
    let format = if original.starts_with(CFB) {
        compound(original, &mut info)?
    } else if original.starts_with(b"PK\x03\x04") {
        package::inspect(original, &limits, &mut info)?
    } else if original.starts_with(br"{\rtf") {
        text::rtf(original, &mut info)?;
        Format::Rtf
    } else {
        return Err(ExchangeError::UnknownFormat);
    };

    let candidate = if !info.findings.is_empty() {
        Candidate::Unavailable
    } else if format == Format::Docx {
        let doc = Document::open(original).map_err(|_| ExchangeError::InvalidDocument)?;
        if doc.is_editable() {
            Candidate::Native(Box::new(doc))
        } else {
            info.findings.insert(Finding::UnsupportedStructure);
            Candidate::Unavailable
        }
    } else {
        Candidate::Text(info.paragraphs)
    };

    let fidelity = |present: bool| {
        if info.findings.contains(&Finding::OpaqueBinary)
            || info.findings.contains(&Finding::Encrypted)
            || info.findings.contains(&Finding::RightsManaged)
        {
            Fidelity::Unknown
        } else if !present {
            Fidelity::NotDetected
        } else if !info.findings.is_empty() {
            Fidelity::OriginalOnly
        } else if format == Format::Docx {
            Fidelity::Retained
        } else {
            Fidelity::Dropped
        }
    };
    let original_sha256 = sha256_hex(original);
    let preview = Preview {
        format,
        fonts: fidelity(info.fonts),
        fields: fidelity(info.fields),
        content_controls: fidelity(info.controls),
        findings: info.findings,
        original_id: format!("sha256:{original_sha256}"),
        original_sha256,
    };
    Ok(Plan {
        original,
        preview,
        candidate,
    })
}

#[cfg(test)]
mod compound_tests {
    use super::*;

    const END: u32 = 0xffff_fffe;

    fn put(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn entry(bytes: &mut [u8], name: &str, kind: u8) {
        let text: Vec<_> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        bytes[..text.len()].copy_from_slice(&text);
        bytes[64] = (text.len() + 2) as u8;
        bytes[66] = kind;
        bytes[67] = 1;
        bytes[68..80].fill(0xff);
        put(bytes, 116, END);
    }

    // A 4096-byte WordDocument stream sits between two directory sectors.
    fn binary_doc(size: usize, sibling: &str) -> Vec<u8> {
        let last = 2 + 4096 / size;
        let mut bytes = vec![0; (last + 2) * size];
        bytes[..8].copy_from_slice(CFB);
        bytes[24] = 0x3e;
        bytes[26] = if size == 512 { 3 } else { 4 };
        bytes[28..32].copy_from_slice(&[0xfe, 0xff, size.trailing_zeros() as u8, 0]);
        bytes[32] = 6;
        if size == 4096 {
            put(&mut bytes, 40, 2);
        }
        put(&mut bytes, 44, 1);
        put(&mut bytes, 48, 1);
        put(&mut bytes, 56, 4096);
        put(&mut bytes, 60, END);
        put(&mut bytes, 68, END);
        bytes[80..512].fill(0xff);

        let fat = &mut bytes[size..2 * size];
        fat.fill(0xff);
        put(fat, 0, 0xffff_fffd);
        put(fat, 4, last as u32);
        for id in 2..last - 1 {
            put(fat, id * 4, (id + 1) as u32);
        }
        put(fat, (last - 1) * 4, END);
        put(fat, last * 4, END);

        let directory = &mut bytes[2 * size..3 * size];
        entry(directory, "Root Entry", 5);
        put(directory, 76, 1);
        entry(&mut directory[128..], "WordDocument", 2);
        put(directory, 128 + 72, (size / 128) as u32);
        put(directory, 128 + 116, 2);
        put(directory, 128 + 120, 4096);
        entry(&mut bytes[(last + 1) * size..], sibling, 2);
        bytes
    }

    #[test]
    fn body_text_and_unlinked_names_do_not_protect_binary_word() {
        for size in [512, 4096] {
            let mut bytes = binary_doc(size, "EncryptedPackageNotes");
            entry(&mut bytes[2 * size + 256..], "EncryptionInfo", 2);
            let body = &mut bytes[3 * size..3 * size + 4096];
            let text = "Discuss EncryptedPackage, EncryptionInfo and DRMEncryptedDataSpace.";
            body[..text.len()].copy_from_slice(text.as_bytes());
            let wide: Vec<_> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
            body[256..256 + wide.len()].copy_from_slice(&wide);

            let action = plan(&bytes).unwrap();
            let preview = action.preview();
            assert_eq!(preview.format, Format::BinaryDoc);
            assert_eq!(preview.findings, BTreeSet::from([Finding::OpaqueBinary]));
            assert_eq!(preview.policy(Disposition::Import), Policy::Refused);
            assert_eq!(preview.policy(Disposition::ConvertToCopy), Policy::Refused);
            let (_, output) = action.execute(Disposition::PreserveOriginal).unwrap();
            assert!(matches!(output, Output::Preserved(data) if data == bytes));
        }
    }

    #[test]
    fn linked_protection_streams_take_precedence_over_word() {
        for name in ["EncryptedPackage", "eNCRYPTIONiNFO"] {
            let mut bytes = binary_doc(512, name);
            let encrypted = plan(&bytes).unwrap();
            assert_eq!(encrypted.preview().format, Format::EncryptedPackage);
            assert!(encrypted.preview().findings.contains(&Finding::Encrypted));

            let directory = &mut bytes[1024..1536];
            entry(&mut directory[256..], "DataSpaceInfo", 1);
            entry(&mut directory[384..], "DRMEncryptedDataSpace", 2);
            put(directory, 128 + 68, 2);
            put(directory, 256 + 76, 3);
            let managed = plan(&bytes).unwrap();
            assert_eq!(managed.preview().format, Format::RightsManaged);
            assert!(managed.preview().findings.contains(&Finding::Encrypted));
            assert!(managed.preview().findings.contains(&Finding::RightsManaged));
        }
    }

    #[test]
    fn corrupt_directory_links_and_names_fail_closed() {
        for (offset, value) in [
            (512 + 4, 1),              // directory sector cycle
            (1024 + 128 + 72, 1),      // sibling cycle
            (1024 + 76, u32::MAX - 1), // out-of-range child
        ] {
            let mut bytes = binary_doc(512, "EncryptedPackage");
            put(&mut bytes, offset, value);
            assert_eq!(plan(&bytes).err(), Some(ExchangeError::InvalidPackage));
        }
        let mut bytes = binary_doc(512, "EncryptedPackage");
        bytes[1024 + 128 + 64] = 65;
        assert_eq!(plan(&bytes).err(), Some(ExchangeError::InvalidPackage));
    }
}
