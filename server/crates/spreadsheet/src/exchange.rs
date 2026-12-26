//! Read-only workbook exchange (#1030). Nothing here opens an editable model,
//! evaluates formulas, follows links, authenticates signatures or decrypts data.
//! A conversion request is never authorization to export an unchecked copy.

mod legacy;
mod package;
mod xml;

use std::collections::{BTreeMap, BTreeSet};

use crate::sha256::{hex_lower, Sha256};
use crate::{Error, Result};

/// Inputs above this bound remain with the caller and are never hashed or parsed.
pub const MAX_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Format {
    #[default]
    Unknown,
    Xlsx,
    Xlsm,
    Xlsb,
    Xls,
    Ods,
    /// The inner workbook format is deliberately unknown.
    Encrypted,
}

/// Independent evidence. For example a signed XLSB can also contain VBA.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Risk {
    UnknownFormat,
    ConflictingFormats,
    Malformed,
    LimitExceeded,
    LegacyBinary,
    BinaryWorkbook,
    MacroEnabled,
    OpenDocument,
    EncryptedPackage,
    EncryptionInfo,
    EncryptedEntry,
    RightsManagement,
    DigitalSignature,
    Vba,
    Xlm,
    ActiveX,
    Dde,
    ExternalLink,
    EmbeddedObject,
    OpaquePart,
    UnsupportedEditRange,
    UnsupportedProtection,
}

/// The exact part path binds sheet-local coordinates to their source.
/// Changes to sheet relationships and all other parts are checked separately.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Boundary {
    pub part: String,
    pub protection: Protection,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Protection {
    FileSharing {
        read_only_recommended: bool,
        settings: Settings,
    },
    Workbook(Settings),
    Sheet(Settings),
    HiddenSheet {
        name: String,
        sheet_id: u32,
        very_hidden: bool,
    },
    HiddenRow(u32),
    HiddenColumns {
        first: u32,
        last: u32,
    },
    DefaultRowsHidden,
    HiddenName {
        name: String,
        local_sheet_id: Option<u32>,
    },
    EditRange {
        name: String,
        sqref: String,
        settings: Settings,
    },
}

/// Explicit Boolean attributes retain their original polarity. The complete
/// element fingerprint covers omitted defaults, credentials and ACL changes
/// without exposing password verifiers or security descriptors in the report.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Settings {
    pub flags: BTreeMap<String, bool>,
    pub element_sha256: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Inspection {
    pub format: Format,
    pub byte_len: usize,
    pub sha256: String,
    pub risks: BTreeSet<Risk>,
    pub boundaries: BTreeSet<Boundary>,
    parts: BTreeMap<String, String>,
}

/// A plan lists everything that would require preservation. Verification
/// additionally compares the actual proposed package against the source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FidelityReport {
    pub source: Format,
    pub source_sha256: String,
    pub target: Format,
    pub source_risks: BTreeSet<Risk>,
    pub cross_format: bool,
    pub boundaries_at_risk: BTreeSet<Boundary>,
}

/// The immutable source is retained even on malformed or opaque input.
pub struct Exchange<'a> {
    original: &'a [u8],
    inspection: Inspection,
}

pub struct Verification<'a> {
    pub plan: FidelityReport,
    pub candidate: Inspection,
    pub missing_or_changed: BTreeSet<Boundary>,
    pub added_or_changed: BTreeSet<Boundary>,
    pub changed_parts: BTreeSet<String>,
    approved: Option<&'a [u8]>,
}

impl<'a> Verification<'a> {
    /// Includes removed signatures, rights-management and encryption evidence.
    /// Absence from an incomplete scan cannot prove that a feature is absent.
    pub fn missing_risks(&self) -> impl Iterator<Item = Risk> + '_ {
        self.plan
            .source_risks
            .difference(&self.candidate.risks)
            .copied()
    }

    pub fn added_risks(&self) -> impl Iterator<Item = Risk> + '_ {
        self.candidate
            .risks
            .difference(&self.plan.source_risks)
            .copied()
    }

    /// Only the exact bytes checked by verify_copy can be released here.
    pub fn verified_copy(&self) -> Option<&'a [u8]> {
        self.approved
    }
}

fn digest(bytes: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(bytes);
    hex_lower(&hash.finalize())
}

/// Inspect by content. A failed scan produces a preservation-only receipt
/// with partial findings. Only an oversized input fails before a receipt.
pub fn inspect(bytes: &[u8]) -> Result<Exchange<'_>> {
    if bytes.len() > MAX_BYTES {
        return Err(Error::LimitExceeded("exchange source bytes".into()));
    }
    let mut inspection = Inspection {
        byte_len: bytes.len(),
        sha256: digest(bytes),
        ..Inspection::default()
    };
    let scan = if bytes.starts_with(b"PK") {
        package::scan(bytes, &mut inspection)
    } else {
        legacy::scan(bytes, &mut inspection)
    };
    if let Err(risk) = scan {
        inspection.risks.insert(risk);
    }
    if inspection.format == Format::Unknown {
        inspection.risks.insert(Risk::UnknownFormat);
    }
    Ok(Exchange {
        original: bytes,
        inspection,
    })
}

impl<'a> Exchange<'a> {
    pub fn inspection(&self) -> &Inspection {
        &self.inspection
    }

    /// Preservation path, including signed, protected and encrypted originals.
    pub fn original(&self) -> &'a [u8] {
        self.original
    }

    pub fn verify_original(&self, bytes: &[u8]) -> bool {
        bytes == self.original && digest(bytes) == self.inspection.sha256
    }

    pub fn plan(&self, target: Format) -> FidelityReport {
        let source = &self.inspection;
        FidelityReport {
            source: source.format,
            source_sha256: source.sha256.clone(),
            target,
            source_risks: source.risks.clone(),
            cross_format: source.format != target,
            boundaries_at_risk: source.boundaries.clone(),
        }
    }

    /// Reinspect independent bytes. Exact preservation of every member is
    /// stronger than comparing known flags alone (styles, scope, ordering,
    /// unknown extensions and sheet remapping can also affect protection).
    pub fn verify_copy<'b>(&self, target: Format, bytes: &'b [u8]) -> Result<Verification<'b>> {
        let plan = self.plan(target);
        let candidate = inspect(bytes)?.inspection;
        let source = &self.inspection;
        let missing_or_changed: BTreeSet<_> = source
            .boundaries
            .difference(&candidate.boundaries)
            .cloned()
            .collect();
        let added_or_changed: BTreeSet<_> = candidate
            .boundaries
            .difference(&source.boundaries)
            .cloned()
            .collect();
        let changed_parts: BTreeSet<_> = source
            .parts
            .keys()
            .chain(candidate.parts.keys())
            .filter(|part| source.parts.get(*part) != candidate.parts.get(*part))
            .cloned()
            .collect();
        let approved = plan.permits_verification()
            && candidate.format == target
            && candidate.risks.is_empty()
            && missing_or_changed.is_empty()
            && added_or_changed.is_empty()
            && changed_parts.is_empty();
        Ok(Verification {
            plan,
            candidate,
            missing_or_changed,
            added_or_changed,
            changed_parts,
            approved: approved.then_some(bytes),
        })
    }
}

impl FidelityReport {
    /// Only lossless XLSX repackaging is eligible for a subsequent byte check.
    pub fn permits_verification(&self) -> bool {
        self.source == Format::Xlsx && self.target == Format::Xlsx && self.source_risks.is_empty()
    }
}
