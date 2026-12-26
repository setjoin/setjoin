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

/// Sniff CFB stream-name markers only. Even a plausible WordDocument stream
/// is insufficient evidence for safe text extraction from binary Word.
fn compound(bytes: &[u8], info: &mut Inspection) -> Result<Format, ExchangeError> {
    // Recognize ASCII fixture markers and UTF-16LE directory names. False
    // positives can only add restrictions. Never follow FAT or stream offsets.
    let names: String = bytes
        .iter()
        .filter(|&&b| b != 0)
        .map(|b| char::from(b.to_ascii_lowercase()))
        .collect();
    info.findings.insert(Finding::OpaqueBinary);
    for (marker, finding) in [
        ("encryptedpackage", Finding::Encrypted),
        ("encryptioninfo", Finding::Encrypted),
        ("drmencrypteddataspace", Finding::RightsManaged),
        ("vba", Finding::Vba),
        ("macros", Finding::MacroEnabled),
        ("activex", Finding::ActiveX),
        ("digitalsignature", Finding::Signature),
        ("dde", Finding::Dde),
    ] {
        if names.contains(marker) {
            info.findings.insert(finding);
        }
    }
    if info.findings.contains(&Finding::RightsManaged) {
        Ok(Format::RightsManaged)
    } else if info.findings.contains(&Finding::Encrypted) {
        Ok(Format::EncryptedPackage)
    } else if names.contains("worddocument") {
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
