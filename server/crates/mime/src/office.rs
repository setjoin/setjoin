//! Pure, bounded Office Open XML preflight for "can this file be opened/edited?".
//!
//! This module inspects bytes only. It has no storage, database, network or
//! credential access, never mutates the original and never grants authority.
//! The caller supplies the exact original locator/digest and its current
//! permission facts (`read`, `download`, `edit`); the returned report is an
//! advisory preflight that the owning reducer or launch path must re-check
//! against live authority immediately before any write.
//!
//! Candidate scope (`P01`, #992): editable OOXML (`.docx`, `.xlsx`, `.pptx`)
//! plus conservative recognition of macro-enabled/template variants, legacy
//! OLE2 Office, OpenDocument, RTF and CSV. The latter groups are reported as
//! `external_required`; this module does not claim those formats can be edited
//! in place or opened by a local editor.
//!
//! Safety posture:
//! - bounded input bytes, ZIP entries, decompressed bytes and compression
//!   ratio (defaults mirror the search extractor's verified bounds);
//! - encrypted, corrupt/truncated, mismatched, activity-bearing or
//!   over-limit content is never `editable`;
//! - locator coordinates/digest, declared MIME shape and content/structure are
//!   validated before any editable classification;
//! - macros, macrosheets/VBA data, ActiveX, OLE embeddings, external
//!   links/templates/data, altChunk, Office web extensions/task panes, custom UI
//!   and macro-enabled packages/extensions are reported with their evidence,
//!   including active relationship types on non-standard part paths;
//! - enforced or recommended read-only protection (documents, workbooks,
//!   worksheets, chart/dialog/macro sheets, settings, custom properties or
//!   presentation modify verifiers) is reported conservatively as `read_only`;
//! - writeback is permitted only for a verified editable OOXML file and always
//!   targets a new version based on the supplied original version; this module
//!   never authorizes overwriting the original.
//!
//! Word field instructions require external handling without evaluation.
//! Known uncovered items: arbitrary embedded formats, legacy OLE2 or ODF protection details,
//! digital signatures, full OOXML schema validation, real Office/external-app
//! re-open evidence, and any wiring into `/office/choices`, launch, local-open,
//! preview or search.

use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Read};

use quick_xml::events::{attributes::Attributes, BytesDecl, BytesRef, BytesStart, Event};
use quick_xml::Reader as XmlReader;
use serde::Serialize;
use sha2::{Digest, Sha256};
use zip::result::ZipError;
use zip::ZipArchive;

/// Version tag for the report shape and decision semantics.
pub const PREFLIGHT_CONTRACT: &str = "setjoin.office.preflight/v1";

/// Candidate input bound for an in-process byte scan. Matches the search
/// extractor's `MAX_EXTRACT_INPUT_BYTES` (20 MiB) so the first candidate has
/// one verified envelope; the product owner must approve any widening.
pub const MAX_PREFLIGHT_INPUT_BYTES: usize = 20 * 1024 * 1024;

/// Candidate ZIP directory bound, shared with the search extractor.
pub const MAX_ZIP_ENTRIES: usize = 256;

/// Candidate decompressed ZIP bound, shared with the search extractor.
pub const MAX_ZIP_DECOMPRESSED_BYTES: u64 = 32 * 1024 * 1024;

/// Candidate ZIP compression-ratio bound, shared with the search extractor.
pub const MAX_ZIP_COMPRESSION_RATIO: u64 = 100;

/// The ratio check applies to entries larger than this, matching the search
/// extractor's small-XML boilerplate allowance.
const ZIP_COMPRESSION_RATIO_MIN_BYTES: u64 = 64 * 1024;

const OLE2_MAGIC: &[u8] = &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

const WORD_TRANSITIONAL: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
const WORD_STRICT: &str = "http://purl.oclc.org/ooxml/wordprocessingml/main";
const SHEET_TRANSITIONAL: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
const SHEET_STRICT: &str = "http://purl.oclc.org/ooxml/spreadsheetml/main";
const PRESENTATION_TRANSITIONAL: &str =
    "http://schemas.openxmlformats.org/presentationml/2006/main";
const PRESENTATION_STRICT: &str = "http://purl.oclc.org/ooxml/presentationml/main";
const OPC_CONTENT_TYPES: &str = "http://schemas.openxmlformats.org/package/2006/content-types";
const OPC_RELATIONSHIPS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";

/// Office document family (`word`, `sheet`, `presentation`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OfficeFamily {
    Word,
    Sheet,
    Presentation,
}

impl OfficeFamily {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Word => "word",
            Self::Sheet => "sheet",
            Self::Presentation => "presentation",
        }
    }
}

/// A caller-supplied authorization fact. This module never derives it from
/// file metadata, feature switches, filenames or guessed ownership.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionState {
    Allowed,
    Denied,
    Unknown,
}

/// Permission facts for the exact original being assessed.
///
/// - `read`: live permission to inspect the original (metadata/content read).
/// - `download`: live permission to receive a copy of the original bytes;
///   required for `download_original`/`open_externally` fallbacks.
/// - `edit`: live permission to create a new version based on the original.
///
/// `Unknown` is never treated as granted. `Default` is intentionally all
/// `Unknown` so a caller cannot forget to supply authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PermissionFacts {
    #[serde(deserialize_with = "permission_string")]
    pub read: PermissionState,
    #[serde(deserialize_with = "permission_string")]
    pub download: PermissionState,
    #[serde(deserialize_with = "permission_string")]
    pub edit: PermissionState,
}

// Serde also accepts externally tagged unit variants such as {"allowed":null}.
fn permission_string<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<PermissionState, D::Error> {
    use serde::{de::IntoDeserializer, Deserialize};
    PermissionState::deserialize(String::deserialize(decoder)?.into_deserializer())
}

impl Default for PermissionFacts {
    fn default() -> Self {
        Self {
            read: PermissionState::Unknown,
            download: PermissionState::Unknown,
            edit: PermissionState::Unknown,
        }
    }
}

/// Stable locator of the immutable original this preflight applies to. It is
/// echoed unchanged in the report; the report itself never changes the
/// original's bytes or version. All three ids must be positive and
/// `content_sha256` must be exactly 64 ASCII hex digits (case-insensitive, no
/// surrounding whitespace), otherwise preflight blocks before inspecting
/// content.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OriginalLocator {
    pub space_id: i64,
    pub node_id: i64,
    pub version_id: i64,
    /// SHA-256 recorded for the exact original version. Callers must supply
    /// the recorded digest, never a digest computed from the bytes being
    /// checked (otherwise the binding check is vacuous).
    pub content_sha256: String,
}

/// Inputs for [`assess_office_open`].
pub struct OfficePreflightRequest<'a> {
    pub original: &'a OriginalLocator,
    /// Display name used to derive the filename expectation. The detected
    /// format comes from bytes; the name is never trusted as format authority.
    pub display_name: &'a str,
    pub declared_mime: Option<&'a str>,
    pub declared_size: Option<u64>,
    pub bytes: &'a [u8],
    pub permissions: PermissionFacts,
}

/// Bounds for one preflight scan. The defaults are candidate values; tests use
/// small values to exercise each limit without allocating large inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfficePreflightLimits {
    pub max_input_bytes: usize,
    pub max_zip_entries: usize,
    pub max_zip_decompressed_bytes: u64,
    pub max_zip_compression_ratio: u64,
}

impl Default for OfficePreflightLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: MAX_PREFLIGHT_INPUT_BYTES,
            max_zip_entries: MAX_ZIP_ENTRIES,
            max_zip_decompressed_bytes: MAX_ZIP_DECOMPRESSED_BYTES,
            max_zip_compression_ratio: MAX_ZIP_COMPRESSION_RATIO,
        }
    }
}

/// The support/fallback classification. `ExternalRequired` means "do not
/// activate here; use an authorized external path" (including input too large
/// to inspect in-process); `Blocked` means "do not open or overwrite; resolve
/// the identity/mismatch/corruption/ZIP-limit problem first".
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionOutcome {
    Editable,
    ReadOnly,
    ExternalRequired,
    Blocked,
}

/// Result of the byte-integrity checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Integrity {
    NotInspected,
    Verified,
    Unsupported,
    Encrypted,
    Corrupt,
    LimitExceeded,
    IdentityMismatch,
}

/// Detected top-level container, independent of the filename extension.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerKind {
    #[default]
    Unknown,
    Ooxml,
    OpenDocument,
    Zip,
    Ole2,
    Ole2Encrypted,
    Rtf,
    Csv,
    Text,
}

/// Detected OOXML namespace generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OoxmlVersion {
    Transitional,
    Strict,
}

/// Content-derived format facts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct FormatReport {
    pub container: ContainerKind,
    pub family: Option<OfficeFamily>,
    pub ooxml_version: Option<OoxmlVersion>,
    pub main_part: Option<String>,
    pub content_type: Option<String>,
}

/// Protection markers found in the package. The candidate treats every marker
/// as a read-only signal (conservative; an owner may later distinguish
/// advisory "mark as final" from enforced protection).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionKind {
    EditRestricted,
    PasswordToModify,
    ReadOnlyRecommended,
    MarkedAsFinal,
    WorkbookStructureLocked,
    SheetProtected,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectionFinding {
    pub kind: ProtectionKind,
    pub part: String,
}

/// Executable/active package features. Presence sends the preflight to
/// `external_required`; it is never activated by this module.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActiveContentKind {
    Macro,
    MacroEnabledPackage,
    MacroEnabledName,
    ActiveX,
    OleEmbedding,
    ExternalReference,
    AltChunk,
    WordField,
    WebExtension,
    CustomUi,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveContentFinding {
    pub kind: ActiveContentKind,
    pub evidence: String,
}

/// Non-editing paths offered by the preflight. These are suggestions only:
/// the caller must still perform its own authorized action. A fallback that
/// needs original bytes is only listed when `download` is `Allowed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackPath {
    /// Open the verified content in a read-only in-app view.
    ViewReadOnly,
    /// Download an exact copy of the original, subject to the caller's live
    /// download authority.
    DownloadOriginal,
    /// Hand an exact, non-authority copy to an approved external application;
    /// never pass Drive/WOPI tokens or renderer-controlled paths.
    OpenExternally,
}

/// Why the outcome was chosen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionReason {
    ReadPermissionDenied,
    ReadPermissionUnknown,
    EditPermissionDenied,
    EditPermissionUnknown,
    DownloadPermissionDenied,
    DownloadPermissionUnknown,
    InvalidOriginalLocator,
    InvalidOriginalDigest,
    ContentDigestMismatch,
    DeclaredSizeMismatch,
    InputTooLarge,
    ZipTooManyEntries,
    ZipDecompressedLimitExceeded,
    ZipCompressionRatioExceeded,
    ZipUnsafeEntryName,
    ZipDuplicateEntry,
    ZipCorrupt,
    Encrypted,
    CorruptContent,
    MissingRequiredPart,
    InvalidXml,
    ContentTypeMismatch,
    UnsupportedOoxmlVersion,
    UnsupportedOoxmlVariant,
    FormatMismatch,
    UnsupportedFormat,
    LegacyBinaryRequiresExternalApplication,
    OpenDocumentRequiresExternalApplication,
    RtfRequiresExternalApplication,
    CsvRequiresExternalApplication,
    ActiveContentPresent,
    ProtectionPresent,
}

/// Save guidance derived from the preflight. `permitted` is true only for
/// `Editable`; `overwrite_original` is always false. A real save must still
/// re-check live authority in the owning reducer and write a new Drive version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WritebackPolicy {
    pub permitted: bool,
    pub overwrite_original: bool,
    pub base_version_id: i64,
}

/// Full preflight result. `original` is echoed; `actual_*` describe the bytes
/// inspected (not merely filename/declared metadata).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OfficePreflightReport {
    pub contract: &'static str,
    pub original: OriginalLocator,
    pub display_name: String,
    pub actual_bytes: u64,
    pub actual_sha256: Option<String>,
    pub declared_mime: Option<String>,
    pub declared_size: Option<u64>,
    pub declared_family: Option<OfficeFamily>,
    pub format: FormatReport,
    pub integrity: Integrity,
    pub protection: Vec<ProtectionFinding>,
    pub active_content: Vec<ActiveContentFinding>,
    pub permissions: PermissionFacts,
    pub outcome: AdmissionOutcome,
    pub reasons: Vec<AdmissionReason>,
    pub fallbacks: Vec<FallbackPath>,
    pub writeback: WritebackPolicy,
}

/// Assess one original with the candidate default limits.
#[must_use]
pub fn assess_office_open(request: &OfficePreflightRequest<'_>) -> OfficePreflightReport {
    assess_office_open_with_limits(request, &OfficePreflightLimits::default())
}

/// Assess one original with explicit limits. Server paths should call
/// [`assess_office_open`]; this entry point exists for bounded tests and for a
/// future caller whose approved limits differ.
#[must_use]
pub fn assess_office_open_with_limits(
    request: &OfficePreflightRequest<'_>,
    limits: &OfficePreflightLimits,
) -> OfficePreflightReport {
    let mut report = base_report(request);

    match request.permissions.read {
        PermissionState::Denied => {
            return finalize(
                report,
                blocked(
                    Integrity::NotInspected,
                    AdmissionReason::ReadPermissionDenied,
                ),
            );
        }
        PermissionState::Unknown => {
            return finalize(
                report,
                blocked(
                    Integrity::NotInspected,
                    AdmissionReason::ReadPermissionUnknown,
                ),
            );
        }
        PermissionState::Allowed => {}
    }

    if request.original.space_id <= 0
        || request.original.node_id <= 0
        || request.original.version_id <= 0
    {
        return finalize(
            report,
            blocked(
                Integrity::IdentityMismatch,
                AdmissionReason::InvalidOriginalLocator,
            ),
        );
    }

    if let Some(declared) = request.declared_size {
        if declared != report.actual_bytes {
            return finalize(
                report,
                blocked(
                    Integrity::IdentityMismatch,
                    AdmissionReason::DeclaredSizeMismatch,
                ),
            );
        }
    }

    let expected_digest = request.original.content_sha256.as_str();
    if !is_sha256_hex(expected_digest) {
        return finalize(
            report,
            blocked(
                Integrity::IdentityMismatch,
                AdmissionReason::InvalidOriginalDigest,
            ),
        );
    }
    if request.bytes.len() > limits.max_input_bytes {
        return finalize(
            report,
            external(
                Integrity::LimitExceeded,
                vec![AdmissionReason::InputTooLarge],
            ),
        );
    }
    let actual_digest = sha256_hex(request.bytes);
    report.actual_sha256 = Some(actual_digest.clone());
    if !actual_digest.eq_ignore_ascii_case(expected_digest) {
        return finalize(
            report,
            blocked(
                Integrity::IdentityMismatch,
                AdmissionReason::ContentDigestMismatch,
            ),
        );
    }

    let inspected = inspect_content(request, limits);
    finalize(report, inspected)
}

fn base_report(request: &OfficePreflightRequest<'_>) -> OfficePreflightReport {
    let declared_family = extension_expectation(request.display_name).map(|e| e.family);
    OfficePreflightReport {
        contract: PREFLIGHT_CONTRACT,
        original: request.original.clone(),
        display_name: clip(request.display_name, 255),
        actual_bytes: request.bytes.len() as u64,
        actual_sha256: None,
        declared_mime: request.declared_mime.map(|m| clip(m.trim(), 200)),
        declared_size: request.declared_size,
        declared_family,
        format: FormatReport::default(),
        integrity: Integrity::NotInspected,
        protection: Vec::new(),
        active_content: Vec::new(),
        permissions: request.permissions,
        outcome: AdmissionOutcome::Blocked,
        reasons: Vec::new(),
        fallbacks: Vec::new(),
        writeback: WritebackPolicy {
            permitted: false,
            overwrite_original: false,
            base_version_id: request.original.version_id,
        },
    }
}

fn finalize(mut report: OfficePreflightReport, inspected: Inspected) -> OfficePreflightReport {
    report.format = inspected.format;
    report.integrity = inspected.integrity;
    report.protection = inspected.protection;
    report.active_content = inspected.active_content;
    report.outcome = inspected.outcome;
    report.reasons = inspected.reasons;
    report.fallbacks = fallback_paths(inspected.outcome, report.permissions.download);
    report.writeback = WritebackPolicy {
        permitted: inspected.outcome == AdmissionOutcome::Editable,
        overwrite_original: false,
        base_version_id: report.original.version_id,
    };
    if inspected.outcome == AdmissionOutcome::ExternalRequired {
        match report.permissions.download {
            PermissionState::Denied => {
                report
                    .reasons
                    .push(AdmissionReason::DownloadPermissionDenied);
            }
            PermissionState::Unknown => {
                report
                    .reasons
                    .push(AdmissionReason::DownloadPermissionUnknown);
            }
            PermissionState::Allowed => {}
        }
    }
    report
}

fn fallback_paths(outcome: AdmissionOutcome, download: PermissionState) -> Vec<FallbackPath> {
    let can_take_copy = download == PermissionState::Allowed;
    match outcome {
        AdmissionOutcome::ReadOnly => {
            let mut out = vec![FallbackPath::ViewReadOnly];
            if can_take_copy {
                out.push(FallbackPath::DownloadOriginal);
                out.push(FallbackPath::OpenExternally);
            }
            out
        }
        AdmissionOutcome::ExternalRequired if can_take_copy => {
            vec![FallbackPath::DownloadOriginal, FallbackPath::OpenExternally]
        }
        _ => Vec::new(),
    }
}

// ── Internal inspection result ─────────────────────────────────────────────

struct Inspected {
    format: FormatReport,
    integrity: Integrity,
    protection: Vec<ProtectionFinding>,
    active_content: Vec<ActiveContentFinding>,
    outcome: AdmissionOutcome,
    reasons: Vec<AdmissionReason>,
}

struct InspectionFields {
    integrity: Integrity,
    protection: Vec<ProtectionFinding>,
    active_content: Vec<ActiveContentFinding>,
    outcome: AdmissionOutcome,
    reasons: Vec<AdmissionReason>,
}

fn blocked(integrity: Integrity, reason: AdmissionReason) -> Inspected {
    Inspected {
        format: FormatReport::default(),
        integrity,
        protection: Vec::new(),
        active_content: Vec::new(),
        outcome: AdmissionOutcome::Blocked,
        reasons: vec![reason],
    }
}

fn external(integrity: Integrity, reasons: Vec<AdmissionReason>) -> Inspected {
    Inspected {
        format: FormatReport::default(),
        integrity,
        protection: Vec::new(),
        active_content: Vec::new(),
        outcome: AdmissionOutcome::ExternalRequired,
        reasons,
    }
}

/// Early stop while parsing. `Encrypted` maps to an external-required outcome;
/// a `Blocked` stop never leads to an editable/writeback result.
enum Stop {
    Encrypted,
    Blocked {
        integrity: Integrity,
        reason: AdmissionReason,
    },
    External {
        integrity: Integrity,
        reasons: Vec<AdmissionReason>,
    },
}

impl Stop {
    fn into_inspected(self, format: FormatReport) -> Inspected {
        match self {
            Self::Encrypted => Inspected {
                format,
                integrity: Integrity::Encrypted,
                protection: Vec::new(),
                active_content: Vec::new(),
                outcome: AdmissionOutcome::ExternalRequired,
                reasons: vec![AdmissionReason::Encrypted],
            },
            Self::Blocked { integrity, reason } => Inspected {
                format,
                integrity,
                protection: Vec::new(),
                active_content: Vec::new(),
                outcome: AdmissionOutcome::Blocked,
                reasons: vec![reason],
            },
            Self::External { integrity, reasons } => Inspected {
                format,
                integrity,
                protection: Vec::new(),
                active_content: Vec::new(),
                outcome: AdmissionOutcome::ExternalRequired,
                reasons,
            },
        }
    }
}

impl From<PartReadError> for Stop {
    fn from(value: PartReadError) -> Self {
        match value {
            PartReadError::Encrypted => Self::Encrypted,
            PartReadError::Limit(reason) => Self::Blocked {
                integrity: Integrity::LimitExceeded,
                reason,
            },
            PartReadError::Corrupt => Self::Blocked {
                integrity: Integrity::Corrupt,
                reason: AdmissionReason::CorruptContent,
            },
            PartReadError::Missing => Self::Blocked {
                integrity: Integrity::Corrupt,
                reason: AdmissionReason::MissingRequiredPart,
            },
        }
    }
}

// ── Filename / MIME expectations ───────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExpectedShape {
    Ooxml,
    MacroOoxml,
    LegacyOle2,
    OpenDocument,
    Rtf,
    Csv,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ExtensionExpectation {
    family: OfficeFamily,
    shape: ExpectedShape,
    extension: &'static str,
    editable: bool,
}

fn extension_expectation(name: &str) -> Option<ExtensionExpectation> {
    let ext = file_extension(name)?;
    let expectation = match ext.as_str() {
        "docx" => (OfficeFamily::Word, ExpectedShape::Ooxml, "docx"),
        "docm" => (OfficeFamily::Word, ExpectedShape::MacroOoxml, "docm"),
        "dotm" => (OfficeFamily::Word, ExpectedShape::MacroOoxml, "dotm"),
        "dotx" => (OfficeFamily::Word, ExpectedShape::Ooxml, "dotx"),
        "doc" => (OfficeFamily::Word, ExpectedShape::LegacyOle2, "doc"),
        "odt" => (OfficeFamily::Word, ExpectedShape::OpenDocument, "odt"),
        "rtf" => (OfficeFamily::Word, ExpectedShape::Rtf, "rtf"),
        "xlsx" => (OfficeFamily::Sheet, ExpectedShape::Ooxml, "xlsx"),
        "xlsm" => (OfficeFamily::Sheet, ExpectedShape::MacroOoxml, "xlsm"),
        "xltm" => (OfficeFamily::Sheet, ExpectedShape::MacroOoxml, "xltm"),
        "xltx" => (OfficeFamily::Sheet, ExpectedShape::Ooxml, "xltx"),
        "xls" => (OfficeFamily::Sheet, ExpectedShape::LegacyOle2, "xls"),
        "ods" => (OfficeFamily::Sheet, ExpectedShape::OpenDocument, "ods"),
        "csv" => (OfficeFamily::Sheet, ExpectedShape::Csv, "csv"),
        "pptx" => (OfficeFamily::Presentation, ExpectedShape::Ooxml, "pptx"),
        "pptm" => (
            OfficeFamily::Presentation,
            ExpectedShape::MacroOoxml,
            "pptm",
        ),
        "potm" => (
            OfficeFamily::Presentation,
            ExpectedShape::MacroOoxml,
            "potm",
        ),
        "ppsm" => (
            OfficeFamily::Presentation,
            ExpectedShape::MacroOoxml,
            "ppsm",
        ),
        "potx" => (OfficeFamily::Presentation, ExpectedShape::Ooxml, "potx"),
        "ppsx" => (OfficeFamily::Presentation, ExpectedShape::Ooxml, "ppsx"),
        "ppt" => (OfficeFamily::Presentation, ExpectedShape::LegacyOle2, "ppt"),
        "odp" => (
            OfficeFamily::Presentation,
            ExpectedShape::OpenDocument,
            "odp",
        ),
        _ => return None,
    };
    Some(ExtensionExpectation {
        family: expectation.0,
        shape: expectation.1,
        extension: expectation.2,
        editable: matches!(ext.as_str(), "docx" | "xlsx" | "pptx"),
    })
}

fn file_extension(name: &str) -> Option<String> {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let (stem, ext) = base.rsplit_once('.')?;
    if stem.is_empty() {
        return None;
    }
    let ext = ext.trim().to_ascii_lowercase();
    if ext.is_empty() {
        None
    } else {
        Some(ext)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MimeHint {
    Generic,
    Other,
    Format {
        family: OfficeFamily,
        shape: ExpectedShape,
    },
}

fn media_type_base(raw: &str) -> &str {
    raw.split_once(';').map_or(raw, |(base, _)| base).trim()
}

fn mime_hint(declared: Option<&str>) -> Option<MimeHint> {
    let base = media_type_base(declared?).to_ascii_lowercase();
    if matches!(
        base.as_str(),
        "application/octet-stream"
            | "binary/octet-stream"
            | "application/zip"
            | "application/x-zip"
            | "application/x-zip-compressed"
            | "application/x-ole-storage"
            | "application/x-cfb"
    ) {
        return Some(MimeHint::Generic);
    }
    let format = |family, shape| Some(MimeHint::Format { family, shape });
    use ExpectedShape::{Csv, LegacyOle2, MacroOoxml, Ooxml, OpenDocument, Rtf};
    use OfficeFamily::{Presentation, Sheet, Word};
    match base.as_str() {
        "application/rtf" | "text/rtf" => format(Word, Rtf),
        "text/csv" | "application/csv" => format(Sheet, Csv),
        "application/msword" => format(Word, LegacyOle2),
        "application/vnd.ms-excel" => format(Sheet, LegacyOle2),
        "application/vnd.ms-powerpoint" => format(Presentation, LegacyOle2),
        "application/vnd.oasis.opendocument.text" => format(Word, OpenDocument),
        "application/vnd.oasis.opendocument.spreadsheet" => format(Sheet, OpenDocument),
        "application/vnd.oasis.opendocument.presentation" => format(Presentation, OpenDocument),
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        | "application/vnd.openxmlformats-officedocument.wordprocessingml.template" => {
            format(Word, Ooxml)
        }
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        | "application/vnd.openxmlformats-officedocument.spreadsheetml.template" => {
            format(Sheet, Ooxml)
        }
        "application/vnd.openxmlformats-officedocument.presentationml.presentation"
        | "application/vnd.openxmlformats-officedocument.presentationml.template"
        | "application/vnd.openxmlformats-officedocument.presentationml.slideshow" => {
            format(Presentation, Ooxml)
        }
        "application/vnd.ms-word.document.macroenabled.12"
        | "application/vnd.ms-word.template.macroenabled.12" => format(Word, MacroOoxml),
        "application/vnd.ms-excel.sheet.macroenabled.12"
        | "application/vnd.ms-excel.template.macroenabled.12" => format(Sheet, MacroOoxml),
        "application/vnd.ms-powerpoint.presentation.macroenabled.12"
        | "application/vnd.ms-powerpoint.template.macroenabled.12"
        | "application/vnd.ms-powerpoint.slideshow.macroenabled.12" => {
            format(Presentation, MacroOoxml)
        }
        _ => Some(MimeHint::Other),
    }
}

fn mime_shape_matches(
    declared: ExpectedShape,
    actual: ExpectedShape,
    family: OfficeFamily,
) -> bool {
    if declared == actual {
        return true;
    }
    match (declared, actual) {
        (ExpectedShape::LegacyOle2, ExpectedShape::Rtf) if family == OfficeFamily::Word => true,
        (ExpectedShape::LegacyOle2, ExpectedShape::Csv) if family == OfficeFamily::Sheet => true,
        _ => false,
    }
}

fn ensure_declared_mime(
    hint: Option<MimeHint>,
    family: OfficeFamily,
    actual_shape: ExpectedShape,
) -> Result<(), Stop> {
    match hint {
        None | Some(MimeHint::Generic) => Ok(()),
        Some(MimeHint::Format {
            family: declared_family,
            shape: declared_shape,
        }) if declared_family == family
            && mime_shape_matches(declared_shape, actual_shape, family) =>
        {
            Ok(())
        }
        Some(_) => Err(Stop::Blocked {
            integrity: Integrity::Corrupt,
            reason: AdmissionReason::FormatMismatch,
        }),
    }
}

// ── Top-level content inspection ───────────────────────────────────────────

fn inspect_content(
    request: &OfficePreflightRequest<'_>,
    limits: &OfficePreflightLimits,
) -> Inspected {
    let mut format = FormatReport::default();
    let ext = extension_expectation(request.display_name);
    let hint = mime_hint(request.declared_mime);
    let fields = match inspect_content_inner(
        request.bytes,
        ext,
        hint,
        request.permissions.edit,
        limits,
        &mut format,
    ) {
        Ok(mut fields) => {
            fields.protection.sort();
            fields.protection.dedup();
            fields.active_content.sort();
            fields.active_content.dedup();
            fields
        }
        Err(stop) => return stop.into_inspected(format),
    };
    Inspected {
        format,
        integrity: fields.integrity,
        protection: fields.protection,
        active_content: fields.active_content,
        outcome: fields.outcome,
        reasons: fields.reasons,
    }
}

fn inspect_content_inner(
    bytes: &[u8],
    ext: Option<ExtensionExpectation>,
    hint: Option<MimeHint>,
    edit: PermissionState,
    limits: &OfficePreflightLimits,
    format: &mut FormatReport,
) -> Result<InspectionFields, Stop> {
    if is_ole2(bytes) {
        return inspect_ole2(bytes, ext, hint, format);
    }
    if looks_like_zip(bytes) {
        return inspect_zip(bytes, ext, hint, edit, limits, format);
    }
    if looks_like_rtf(bytes) {
        return inspect_rtf(ext, hint, format);
    }
    inspect_plain(bytes, ext, hint, format)
}

fn inspect_plain(
    bytes: &[u8],
    ext: Option<ExtensionExpectation>,
    hint: Option<MimeHint>,
    format: &mut FormatReport,
) -> Result<InspectionFields, Stop> {
    let Some(expectation) = ext else {
        format.container = ContainerKind::Text;
        return Err(Stop::External {
            integrity: Integrity::Unsupported,
            reasons: vec![AdmissionReason::UnsupportedFormat],
        });
    };
    if expectation.shape == ExpectedShape::Csv {
        ensure_declared_mime(hint, expectation.family, ExpectedShape::Csv)?;
        if bytes.contains(&0) {
            return Err(Stop::Blocked {
                integrity: Integrity::Corrupt,
                reason: AdmissionReason::FormatMismatch,
            });
        }
        format.container = ContainerKind::Csv;
        format.family = Some(OfficeFamily::Sheet);
        return Err(Stop::External {
            integrity: Integrity::Unsupported,
            reasons: vec![AdmissionReason::CsvRequiresExternalApplication],
        });
    }
    Err(Stop::Blocked {
        integrity: Integrity::Corrupt,
        reason: AdmissionReason::FormatMismatch,
    })
}

fn inspect_rtf(
    ext: Option<ExtensionExpectation>,
    hint: Option<MimeHint>,
    format: &mut FormatReport,
) -> Result<InspectionFields, Stop> {
    format.container = ContainerKind::Rtf;
    format.family = Some(OfficeFamily::Word);
    ensure_declared_mime(hint, OfficeFamily::Word, ExpectedShape::Rtf)?;
    match ext {
        Some(expectation)
            if expectation.family == OfficeFamily::Word
                && matches!(
                    expectation.shape,
                    ExpectedShape::Rtf | ExpectedShape::LegacyOle2
                ) =>
        {
            Err(Stop::External {
                integrity: Integrity::Unsupported,
                reasons: vec![AdmissionReason::RtfRequiresExternalApplication],
            })
        }
        Some(_) => Err(Stop::Blocked {
            integrity: Integrity::Corrupt,
            reason: AdmissionReason::FormatMismatch,
        }),
        None => Err(Stop::External {
            integrity: Integrity::Unsupported,
            reasons: vec![AdmissionReason::RtfRequiresExternalApplication],
        }),
    }
}

fn inspect_ole2(
    bytes: &[u8],
    ext: Option<ExtensionExpectation>,
    hint: Option<MimeHint>,
    format: &mut FormatReport,
) -> Result<InspectionFields, Stop> {
    let encrypted = contains_ascii(bytes, b"EncryptedPackage")
        || contains_ascii(bytes, b"EncryptionInfo")
        || contains_utf16le(bytes, "EncryptedPackage")
        || contains_utf16le(bytes, "EncryptionInfo");
    if encrypted {
        format.container = ContainerKind::Ole2Encrypted;
        return Err(Stop::Encrypted);
    }
    format.container = ContainerKind::Ole2;
    let Some(expectation) = ext else {
        return Err(Stop::External {
            integrity: Integrity::Unsupported,
            reasons: vec![AdmissionReason::UnsupportedFormat],
        });
    };
    ensure_declared_mime(hint, expectation.family, ExpectedShape::LegacyOle2)?;
    if expectation.shape == ExpectedShape::LegacyOle2 {
        return Err(Stop::External {
            integrity: Integrity::Unsupported,
            reasons: vec![AdmissionReason::LegacyBinaryRequiresExternalApplication],
        });
    }
    Err(Stop::Blocked {
        integrity: Integrity::Corrupt,
        reason: AdmissionReason::FormatMismatch,
    })
}

fn inspect_zip(
    bytes: &[u8],
    ext: Option<ExtensionExpectation>,
    hint: Option<MimeHint>,
    edit: PermissionState,
    limits: &OfficePreflightLimits,
    format: &mut FormatReport,
) -> Result<InspectionFields, Stop> {
    if bytes.len() >= 8 && bytes.starts_with(b"PK\x03\x04") {
        let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
        if flags & 0x0001 != 0 {
            format.container = ContainerKind::Zip;
            return Err(Stop::Encrypted);
        }
    }
    if let Some(count) = zip_eocd_entry_count(bytes) {
        if count > limits.max_zip_entries {
            format.container = ContainerKind::Zip;
            return Err(Stop::Blocked {
                integrity: Integrity::LimitExceeded,
                reason: AdmissionReason::ZipTooManyEntries,
            });
        }
    }
    let mut archive = match ZipArchive::new(Cursor::new(bytes)) {
        Ok(archive) => archive,
        Err(ZipError::UnsupportedArchive(message))
            if message.to_ascii_lowercase().contains("password")
                || message.to_ascii_lowercase().contains("encrypt") =>
        {
            format.container = ContainerKind::Zip;
            return Err(Stop::Encrypted);
        }
        Err(_) => {
            format.container = ContainerKind::Zip;
            return Err(Stop::Blocked {
                integrity: Integrity::Corrupt,
                reason: AdmissionReason::ZipCorrupt,
            });
        }
    };
    if archive.len() > limits.max_zip_entries {
        format.container = ContainerKind::Zip;
        return Err(Stop::Blocked {
            integrity: Integrity::LimitExceeded,
            reason: AdmissionReason::ZipTooManyEntries,
        });
    }
    if archive.has_duplicate_names() {
        format.container = ContainerKind::Zip;
        return Err(Stop::Blocked {
            integrity: Integrity::Corrupt,
            reason: AdmissionReason::ZipDuplicateEntry,
        });
    }

    let mut names: Vec<String> = Vec::with_capacity(archive.len());
    let mut seen: HashSet<String> = HashSet::with_capacity(archive.len());
    let mut seen_lower: HashSet<String> = HashSet::with_capacity(archive.len());
    let mut declared_total: u64 = 0;
    for index in 0..archive.len() {
        let raw = match archive.by_index_raw(index) {
            Ok(raw) => raw,
            Err(_) => {
                format.container = ContainerKind::Zip;
                return Err(Stop::Blocked {
                    integrity: Integrity::Corrupt,
                    reason: AdmissionReason::ZipCorrupt,
                });
            }
        };
        if raw.encrypted() {
            format.container = ContainerKind::Zip;
            return Err(Stop::Encrypted);
        }
        let size = raw.size();
        let compressed = raw.compressed_size();
        declared_total = declared_total.saturating_add(size);
        if declared_total > limits.max_zip_decompressed_bytes {
            format.container = ContainerKind::Zip;
            return Err(Stop::Blocked {
                integrity: Integrity::LimitExceeded,
                reason: AdmissionReason::ZipDecompressedLimitExceeded,
            });
        }
        if size > ZIP_COMPRESSION_RATIO_MIN_BYTES
            && (compressed == 0
                || size > compressed.saturating_mul(limits.max_zip_compression_ratio))
        {
            format.container = ContainerKind::Zip;
            return Err(Stop::Blocked {
                integrity: Integrity::LimitExceeded,
                reason: AdmissionReason::ZipCompressionRatioExceeded,
            });
        }
        let name = match raw.name() {
            Ok(name) => name.into_owned(),
            Err(_) => {
                format.container = ContainerKind::Zip;
                return Err(Stop::Blocked {
                    integrity: Integrity::Corrupt,
                    reason: AdmissionReason::ZipCorrupt,
                });
            }
        };
        if !valid_entry_name(&name) {
            format.container = ContainerKind::Zip;
            return Err(Stop::Blocked {
                integrity: Integrity::Corrupt,
                reason: AdmissionReason::ZipUnsafeEntryName,
            });
        }
        if !seen.insert(name.clone()) {
            format.container = ContainerKind::Zip;
            return Err(Stop::Blocked {
                integrity: Integrity::Corrupt,
                reason: AdmissionReason::ZipDuplicateEntry,
            });
        }
        if !seen_lower.insert(name.to_ascii_lowercase()) {
            format.container = ContainerKind::Zip;
            return Err(Stop::Blocked {
                integrity: Integrity::Corrupt,
                reason: AdmissionReason::ZipDuplicateEntry,
            });
        }
        names.push(name);
    }

    // Verify every declared entry once (CRC, size and actual decompressed
    // bytes) before trusting any structure. Without this, a corrupt slide or
    // shared-string part that no metadata scan reads could pass as "verified".
    let mut verify_remaining = limits.max_zip_decompressed_bytes;
    for name in &names {
        let _ = read_part(&mut archive, name, &mut verify_remaining, limits)?;
    }

    let mut remaining = limits.max_zip_decompressed_bytes;
    let has_manifest = has_entry(&names, "meta-inf/manifest.xml");
    let has_content = has_entry(&names, "content.xml");
    let has_mimetype = has_entry(&names, "mimetype");
    let has_content_types = has_entry(&names, "[content_types].xml");
    let has_root_rels = has_entry(&names, "_rels/.rels");
    let odf_markers = has_manifest || has_content || has_mimetype;
    let ooxml_markers = has_content_types || has_root_rels;

    if odf_markers && ooxml_markers {
        format.container = ContainerKind::Zip;
        return Err(Stop::Blocked {
            integrity: Integrity::Corrupt,
            reason: AdmissionReason::FormatMismatch,
        });
    }
    if odf_markers {
        return inspect_odf(
            &mut archive,
            &names,
            ext,
            hint,
            limits,
            &mut remaining,
            format,
        );
    }
    if !has_content_types || !has_root_rels {
        format.container = ContainerKind::Zip;
        return match ext.map(|e| e.shape) {
            Some(ExpectedShape::Ooxml | ExpectedShape::MacroOoxml) => Err(Stop::Blocked {
                integrity: Integrity::Corrupt,
                reason: AdmissionReason::MissingRequiredPart,
            }),
            Some(_) => Err(Stop::Blocked {
                integrity: Integrity::Corrupt,
                reason: AdmissionReason::FormatMismatch,
            }),
            None => Err(Stop::External {
                integrity: Integrity::Unsupported,
                reasons: vec![AdmissionReason::UnsupportedFormat],
            }),
        };
    }
    inspect_ooxml(
        &mut archive,
        &names,
        ext,
        hint,
        edit,
        limits,
        &mut remaining,
        format,
    )
}

fn inspect_odf(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    names: &[String],
    ext: Option<ExtensionExpectation>,
    hint: Option<MimeHint>,
    limits: &OfficePreflightLimits,
    remaining: &mut u64,
    format: &mut FormatReport,
) -> Result<InspectionFields, Stop> {
    format.container = ContainerKind::OpenDocument;
    if let Some(manifest_name) = find_entry(names, "meta-inf/manifest.xml") {
        let manifest = read_part(archive, manifest_name, remaining, limits)?;
        if contains_ignore_ascii_case(&manifest, b"encryption-data") {
            return Err(Stop::Encrypted);
        }
    }
    let mut family = None;
    if let Some(mimetype_name) = find_entry(names, "mimetype") {
        let mimetype = read_part(archive, mimetype_name, remaining, limits)?;
        let text = String::from_utf8_lossy(&mimetype)
            .trim()
            .to_ascii_lowercase();
        family = odf_family_from_mimetype(&text);
        format.content_type = Some(clip(&text, 160));
    }
    format.family = family;
    let Some(expectation) = ext else {
        return Err(Stop::External {
            integrity: Integrity::Unsupported,
            reasons: vec![AdmissionReason::OpenDocumentRequiresExternalApplication],
        });
    };
    if expectation.shape != ExpectedShape::OpenDocument {
        return Err(Stop::Blocked {
            integrity: Integrity::Corrupt,
            reason: AdmissionReason::FormatMismatch,
        });
    }
    ensure_declared_mime(
        hint,
        family.unwrap_or(expectation.family),
        ExpectedShape::OpenDocument,
    )?;
    if let Some(detected) = family {
        if detected != expectation.family {
            return Err(Stop::Blocked {
                integrity: Integrity::Corrupt,
                reason: AdmissionReason::FormatMismatch,
            });
        }
    }
    Err(Stop::External {
        integrity: Integrity::Unsupported,
        reasons: vec![AdmissionReason::OpenDocumentRequiresExternalApplication],
    })
}

fn odf_family_from_mimetype(mimetype: &str) -> Option<OfficeFamily> {
    if mimetype.contains("opendocument.text") {
        Some(OfficeFamily::Word)
    } else if mimetype.contains("opendocument.spreadsheet") {
        Some(OfficeFamily::Sheet)
    } else if mimetype.contains("opendocument.presentation") {
        Some(OfficeFamily::Presentation)
    } else {
        None
    }
}

// ── OOXML inspection ───────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OoxmlVariant {
    Document,
    Template,
    Slideshow,
    MacroEnabled,
}

#[allow(clippy::too_many_arguments)]
fn inspect_ooxml(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    names: &[String],
    ext: Option<ExtensionExpectation>,
    hint: Option<MimeHint>,
    edit: PermissionState,
    limits: &OfficePreflightLimits,
    remaining: &mut u64,
    format: &mut FormatReport,
) -> Result<InspectionFields, Stop> {
    let content_types_name = find_entry(names, "[content_types].xml").ok_or(Stop::Blocked {
        integrity: Integrity::Corrupt,
        reason: AdmissionReason::MissingRequiredPart,
    })?;
    let content_types_bytes = read_part(archive, content_types_name, remaining, limits)?;
    let content_types = parse_content_types(&content_types_bytes).map_err(|_| Stop::Blocked {
        integrity: Integrity::Corrupt,
        reason: AdmissionReason::InvalidXml,
    })?;

    let rels_name = find_entry(names, "_rels/.rels").ok_or(Stop::Blocked {
        integrity: Integrity::Corrupt,
        reason: AdmissionReason::MissingRequiredPart,
    })?;
    let rels_bytes = read_part(archive, rels_name, remaining, limits)?;
    let target_raw = office_document_target(&rels_bytes)
        .map_err(|_| Stop::Blocked {
            integrity: Integrity::Corrupt,
            reason: AdmissionReason::InvalidXml,
        })?
        .ok_or(Stop::Blocked {
            integrity: Integrity::Corrupt,
            reason: AdmissionReason::MissingRequiredPart,
        })?;
    let target_key = normalize_part_target(&target_raw).ok_or(Stop::Blocked {
        integrity: Integrity::Corrupt,
        reason: AdmissionReason::CorruptContent,
    })?;
    let main_name = find_entry(names, &target_key)
        .ok_or(Stop::Blocked {
            integrity: Integrity::Corrupt,
            reason: AdmissionReason::MissingRequiredPart,
        })?
        .to_owned();
    let content_type = content_types
        .content_type_for(&target_key)
        .ok_or(Stop::Blocked {
            integrity: Integrity::Corrupt,
            reason: AdmissionReason::ContentTypeMismatch,
        })?;
    let main_bytes = read_part(archive, &main_name, remaining, limits)?;
    let (family, version) = match parse_ooxml_root(&main_bytes) {
        Ok(found) => found,
        Err(RootError::InvalidXml) => {
            return Err(Stop::Blocked {
                integrity: Integrity::Corrupt,
                reason: AdmissionReason::InvalidXml,
            });
        }
        Err(RootError::UnsupportedVersion) => {
            return Err(Stop::External {
                integrity: Integrity::Unsupported,
                reasons: vec![AdmissionReason::UnsupportedOoxmlVersion],
            });
        }
        Err(RootError::Corrupt) => {
            return Err(Stop::Blocked {
                integrity: Integrity::Corrupt,
                reason: AdmissionReason::CorruptContent,
            });
        }
    };
    let (content_type_family, variant) =
        classify_main_content_type(&content_type).ok_or(Stop::Blocked {
            integrity: Integrity::Corrupt,
            reason: AdmissionReason::ContentTypeMismatch,
        })?;
    if content_type_family != family {
        return Err(Stop::Blocked {
            integrity: Integrity::Corrupt,
            reason: AdmissionReason::ContentTypeMismatch,
        });
    }

    format.container = ContainerKind::Ooxml;
    format.family = Some(family);
    format.ooxml_version = Some(version);
    format.main_part = Some(main_name.clone());
    format.content_type = Some(clip(&content_type, 160));

    let Some(expectation) = ext else {
        return Err(Stop::Blocked {
            integrity: Integrity::Corrupt,
            reason: AdmissionReason::FormatMismatch,
        });
    };
    if !matches!(
        expectation.shape,
        ExpectedShape::Ooxml | ExpectedShape::MacroOoxml
    ) || expectation.family != family
    {
        return Err(Stop::Blocked {
            integrity: Integrity::Corrupt,
            reason: AdmissionReason::FormatMismatch,
        });
    }
    let actual_shape = if variant == OoxmlVariant::MacroEnabled {
        ExpectedShape::MacroOoxml
    } else {
        ExpectedShape::Ooxml
    };
    ensure_declared_mime(hint, family, actual_shape)?;

    let mut protection = Vec::new();
    let mut active = Vec::new();

    scan_content_types_active(&content_types, &mut active);
    scan_names_active(names, &mut active);
    if expectation.shape == ExpectedShape::MacroOoxml {
        active.push(ActiveContentFinding {
            kind: ActiveContentKind::MacroEnabledName,
            evidence: format!("extension: .{}", expectation.extension),
        });
    }
    scan_document_xml(
        &main_bytes,
        family,
        &main_name,
        &mut protection,
        &mut active,
    )
    .map_err(|_| Stop::Blocked {
        integrity: Integrity::Corrupt,
        reason: AdmissionReason::InvalidXml,
    })?;

    if family == OfficeFamily::Word {
        let mut word_parts: Vec<String> = names
            .iter()
            .filter(|name| *name != &main_name)
            .filter(|name| {
                let lower = name.to_ascii_lowercase();
                (lower.starts_with("word/") && lower.ends_with(".xml"))
                    || lower.ends_with("/settings.xml")
                    || content_types
                        .content_type_for(&lower)
                        .is_some_and(|content_type| {
                            content_type.contains("wordprocessingml.settings")
                                || (content_type.contains("wordprocessingml.")
                                    && media_type_base(&content_type).ends_with("+xml"))
                        })
            })
            .cloned()
            .collect();
        word_parts.sort();
        for name in word_parts {
            let bytes = read_part(archive, &name, remaining, limits)?;
            scan_document_xml(&bytes, family, &name, &mut protection, &mut active).map_err(
                |_| Stop::Blocked {
                    integrity: Integrity::Corrupt,
                    reason: AdmissionReason::InvalidXml,
                },
            )?;
        }
    }
    if family == OfficeFamily::Sheet {
        let mut sheet_parts: Vec<String> = names
            .iter()
            .filter(|name| {
                let lower = name.to_ascii_lowercase();
                let by_path = (lower.starts_with("xl/worksheets/")
                    || lower.starts_with("xl/chartsheets/")
                    || lower.starts_with("xl/dialogsheets/")
                    || lower.starts_with("xl/macrosheets/"))
                    && lower.ends_with(".xml");
                let by_content_type =
                    content_types
                        .content_type_for(&lower)
                        .is_some_and(|content_type| {
                            content_type.contains("worksheet")
                                || content_type.contains("chartsheet")
                                || content_type.contains("dialogsheet")
                                || content_type.contains("macrosheet")
                        });
                by_path || by_content_type
            })
            .cloned()
            .collect();
        sheet_parts.sort();
        sheet_parts.dedup();
        for sheet_part in sheet_parts {
            let bytes = read_part(archive, &sheet_part, remaining, limits)?;
            scan_sheet_protection(&bytes, &sheet_part, &mut protection).map_err(|_| {
                Stop::Blocked {
                    integrity: Integrity::Corrupt,
                    reason: AdmissionReason::InvalidXml,
                }
            })?;
        }
    }
    let mut custom_parts: Vec<String> = names
        .iter()
        .filter(|name| {
            let lower = name.to_ascii_lowercase();
            lower == "docprops/custom.xml"
                || content_types
                    .content_type_for(&lower)
                    .is_some_and(|content_type| {
                        content_type.contains("custom-properties")
                            || content_type.contains("customproperties")
                    })
        })
        .cloned()
        .collect();
    custom_parts.sort();
    custom_parts.dedup();
    for custom_name in custom_parts {
        let custom = read_part(archive, &custom_name, remaining, limits)?;
        scan_custom_properties(&custom, &custom_name, &mut protection).map_err(|_| {
            Stop::Blocked {
                integrity: Integrity::Corrupt,
                reason: AdmissionReason::InvalidXml,
            }
        })?;
    }
    scan_rels_xml(&rels_bytes, rels_name, &mut active).map_err(|_| Stop::Blocked {
        integrity: Integrity::Corrupt,
        reason: AdmissionReason::InvalidXml,
    })?;
    let mut rel_names: Vec<String> = names
        .iter()
        .filter(|name| {
            name.to_ascii_lowercase().ends_with(".rels") && !name.eq_ignore_ascii_case(rels_name)
        })
        .cloned()
        .collect();
    rel_names.sort();
    for rel_name in rel_names {
        let bytes = read_part(archive, &rel_name, remaining, limits)?;
        scan_rels_xml(&bytes, &rel_name, &mut active).map_err(|_| Stop::Blocked {
            integrity: Integrity::Corrupt,
            reason: AdmissionReason::InvalidXml,
        })?;
    }

    protection.sort();
    protection.dedup();
    active.sort();
    active.dedup();

    let mut reasons = Vec::new();
    let mut outcome = AdmissionOutcome::Editable;
    if !active.is_empty() {
        reasons.push(AdmissionReason::ActiveContentPresent);
        outcome = AdmissionOutcome::ExternalRequired;
    }
    if variant != OoxmlVariant::Document || !expectation.editable {
        reasons.push(AdmissionReason::UnsupportedOoxmlVariant);
        outcome = AdmissionOutcome::ExternalRequired;
    }
    if outcome == AdmissionOutcome::Editable {
        if !protection.is_empty() {
            outcome = AdmissionOutcome::ReadOnly;
            reasons.push(AdmissionReason::ProtectionPresent);
        }
        match edit {
            PermissionState::Allowed => {}
            PermissionState::Denied => {
                reasons.push(AdmissionReason::EditPermissionDenied);
                if outcome == AdmissionOutcome::Editable {
                    outcome = AdmissionOutcome::ReadOnly;
                }
            }
            PermissionState::Unknown => {
                reasons.push(AdmissionReason::EditPermissionUnknown);
                if outcome == AdmissionOutcome::Editable {
                    outcome = AdmissionOutcome::ReadOnly;
                }
            }
        }
    }
    let integrity = if variant == OoxmlVariant::Document && expectation.editable {
        Integrity::Verified
    } else {
        Integrity::Unsupported
    };
    Ok(InspectionFields {
        integrity,
        protection,
        active_content: active,
        outcome,
        reasons,
    })
}

// ── XML parsers and scans ──────────────────────────────────────────────────

#[derive(Default)]
struct ContentTypes {
    overrides: HashMap<String, String>,
    defaults: HashMap<String, String>,
}

impl ContentTypes {
    fn content_type_for(&self, part_key: &str) -> Option<String> {
        let key = part_key.trim().trim_start_matches('/').to_ascii_lowercase();
        if let Some(found) = self.overrides.get(&key) {
            return Some(found.clone());
        }
        let ext = key.rsplit_once('.').map_or("", |(_, ext)| ext);
        self.defaults.get(ext).cloned()
    }
}

fn local_name(raw: &[u8]) -> &[u8] {
    match raw.iter().rposition(|&byte| byte == b':') {
        Some(position) => &raw[position + 1..],
        None => raw,
    }
}

fn attributes(element: &BytesStart<'_>) -> Result<HashMap<String, String>, ()> {
    read_attributes(element, &[])
}

fn relationship_attributes(element: &BytesStart<'_>) -> Result<HashMap<String, String>, ()> {
    read_attributes(element, &["Id", "Type", "Target", "TargetMode"])
}

fn read_attributes(
    element: &BytesStart<'_>,
    exact_names: &[&str],
) -> Result<HashMap<String, String>, ()> {
    let mut out = HashMap::new();
    for attribute in element.attributes() {
        let attribute = attribute.map_err(|_| ())?;
        let key = std::str::from_utf8(local_name(attribute.key.as_ref())).map_err(|_| ())?;
        // Resolve numeric/predefined XML character references before any
        // classification; malformed references fail closed. quick-xml 0.41
        // keeps `unescape_value()` as a deprecated alias of `normalized_value`.
        #[allow(deprecated)]
        let value = attribute.unescape_value().map_err(|_| ())?;
        let raw = attribute.key.as_ref();
        if raw == b"xmlns" || raw.starts_with(b"xmlns:") {
            continue;
        }
        if exact_names
            .iter()
            .any(|name| key.eq_ignore_ascii_case(name) && raw != name.as_bytes())
        {
            return Err(());
        }
        if out
            .insert(key.to_ascii_lowercase(), value.into_owned())
            .is_some()
        {
            return Err(());
        }
    }
    Ok(out)
}

fn reference_value(reference: &BytesRef<'_>) -> Result<String, ()> {
    if let Some(ch) = reference.resolve_char_ref().map_err(|_| ())? {
        return Ok(ch.to_string());
    }
    let name = reference.decode().map_err(|_| ())?;
    quick_xml::escape::resolve_xml_entity(&name)
        .map(str::to_owned)
        .ok_or(())
}

fn attr<'a>(attrs: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    attrs.get(name).map(String::as_str)
}

fn truthy(value: Option<&str>) -> bool {
    match value {
        Some(value) => matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "on" | "yes"
        ),
        None => false,
    }
}

fn walk_elements(
    xml: &[u8],
    mut visit: impl FnMut(&[u8], &BytesStart<'_>) -> Result<(), ()>,
) -> Result<(), ()> {
    walk_xml(xml, |event, _| {
        if let Event::Start(element) | Event::Empty(element) = event {
            visit(local_name(element.name().as_ref()), element)?;
        }
        Ok(())
    })
}

fn validate_declaration(decl: &BytesDecl<'_>) -> Result<(), ()> {
    // xml_version checks only the first attribute. Check the optional
    // encoding and standalone attributes in document order as well.
    decl.xml_version().map_err(|_| ())?;
    let raw = std::str::from_utf8(decl).map_err(|_| ())?;
    // quick-xml accepts adjacent attributes. Declaration values cannot
    // contain quotes, so each closing quote must precede whitespace or EOF.
    for tail in raw.split(['"', '\'']).skip(2).step_by(2) {
        if !tail.is_empty() && !tail.starts_with([' ', '\t', '\r', '\n']) {
            return Err(());
        }
    }
    for (index, attribute) in Attributes::new(raw, "xml".len()).enumerate() {
        let attribute = attribute.map_err(|_| ())?;
        let value = attribute.value.as_ref();
        match attribute.key.as_ref() {
            b"version" if index == 0 => {}
            b"encoding"
                if index == 1
                    && value.first().is_some_and(u8::is_ascii_alphabetic)
                    && value
                        .iter()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b)) => {}
            b"standalone" if matches!(value, b"yes" | b"no") => {}
            _ => return Err(()),
        }
    }
    Ok(())
}

fn walk_xml(
    xml: &[u8],
    mut visit: impl FnMut(&Event<'_>, usize) -> Result<(), ()>,
) -> Result<(), ()> {
    let source = std::str::from_utf8(xml).map_err(|_| ())?;
    if source.chars().any(|ch| {
        (ch < ' ' && !matches!(ch, '\t' | '\r' | '\n')) || matches!(ch, '\u{fffe}' | '\u{ffff}')
    }) {
        return Err(());
    }
    let mut reader = XmlReader::from_reader(xml);
    let mut depth: usize = 0;
    let mut saw_root = false;
    let mut first_event = true;
    loop {
        let event = reader.read_event().map_err(|_| ())?;
        let depth_before = depth;
        match &event {
            Event::Decl(decl) if first_event => validate_declaration(decl)?,
            Event::Decl(_) | Event::DocType(_) => return Err(()),
            Event::PI(pi) if pi.target().eq_ignore_ascii_case(b"xml") => return Err(()),
            Event::Start(_) | Event::Empty(_) if depth == 0 && saw_root => return Err(()),
            Event::Text(text) if depth == 0 => {
                let bytes: &[u8] = text.as_ref();
                if !bytes.iter().all(u8::is_ascii_whitespace) {
                    return Err(());
                }
            }
            Event::CData(_) | Event::GeneralRef(_) if depth == 0 => return Err(()),
            Event::Start(_) => {
                saw_root = true;
                depth += 1;
            }
            Event::Empty(_) => saw_root = true,
            Event::End(_) => depth = depth.checked_sub(1).ok_or(())?,
            Event::GeneralRef(reference) => {
                reference_value(reference)?;
            }
            Event::Eof => return (depth == 0 && saw_root).then_some(()).ok_or(()),
            _ => {}
        }
        // Attribute parsing is lazy, including on elements the visitor ignores.
        if let Event::Start(element) | Event::Empty(element) = &event {
            for attribute in element.attributes() {
                let attribute = attribute.map_err(|_| ())?;
                if attribute.value.contains(&b'<') {
                    return Err(());
                }
                // Use the same quick-xml compatibility alias as attributes().
                #[allow(deprecated)]
                let _ = attribute.unescape_value().map_err(|_| ())?;
            }
        }
        visit(&event, depth_before)?;
        first_event = false;
    }
}

fn namespace_binding(name: &[u8]) -> Result<String, ()> {
    match std::str::from_utf8(name).map_err(|_| ())?.split_once(':') {
        Some(("" | "xml" | "xmlns", _)) => Err(()),
        Some((prefix, tail)) if !tail.contains(':') => Ok(format!("xmlns:{prefix}")),
        Some(_) => Err(()),
        None => Ok("xmlns".to_owned()),
    }
}

fn walk_opc_entries(
    xml: &[u8],
    root: &[u8],
    namespace: &str,
    mut visit: impl FnMut(&[u8], &BytesStart<'_>) -> Result<(), ()>,
) -> Result<(), ()> {
    let mut root_bindings = HashSet::new();
    walk_xml(xml, |event, depth| {
        let (Event::Start(element) | Event::Empty(element)) = event else {
            // OPC metadata has element-only content, apart from XML whitespace.
            let whitespace = |bytes: &[u8]| bytes.iter().all(|b| b" \t\r\n".contains(b));
            let valid = match event {
                Event::Text(text) => whitespace(text.as_ref()),
                Event::CData(data) => whitespace(data.as_ref()),
                Event::GeneralRef(reference) => whitespace(reference_value(reference)?.as_bytes()),
                _ => true,
            };
            return valid.then_some(()).ok_or(());
        };
        let name = element.name();
        let local = local_name(name.as_ref());
        if depth > 1 || (depth == 0 && local != root) {
            return Err(());
        }
        let binding = namespace_binding(name.as_ref())?;
        let mut bound = root_bindings.contains(binding.as_bytes());
        for attribute in element.attributes() {
            let attribute = attribute.map_err(|_| ())?;
            let key = attribute.key.as_ref();
            if key != b"xmlns" && !key.starts_with(b"xmlns:") {
                continue;
            }
            #[allow(deprecated)]
            let matches = attribute.unescape_value().map_err(|_| ())? == namespace;
            if depth == 0 && matches {
                root_bindings.insert(key.to_vec());
            }
            if key == binding.as_bytes() {
                bound = matches;
            }
        }
        if !bound {
            return Err(());
        }
        if depth == 1 {
            visit(local, element)?;
        }
        Ok(())
    })
}

fn parse_content_types(xml: &[u8]) -> Result<ContentTypes, ()> {
    let mut content_types = ContentTypes::default();
    walk_opc_entries(xml, b"Types", OPC_CONTENT_TYPES, |local, element| {
        if local == b"Override" {
            let attrs = read_attributes(element, &["PartName", "ContentType"])?;
            let part = attr(&attrs, "partname").ok_or(())?;
            let content_type = attr(&attrs, "contenttype").ok_or(())?;
            let key = part
                .trim()
                .strip_prefix('/')
                .ok_or(())?
                .to_ascii_lowercase();
            if key.split('/').any(|s| matches!(s, "" | "." | ".."))
                || content_types
                    .overrides
                    .insert(key, content_type.trim().to_ascii_lowercase())
                    .is_some()
            {
                return Err(());
            }
        } else if local == b"Default" {
            let attrs = read_attributes(element, &["Extension", "ContentType"])?;
            let extension = attr(&attrs, "extension").ok_or(())?;
            let content_type = attr(&attrs, "contenttype").ok_or(())?;
            let key = extension
                .trim()
                .trim_start_matches('.')
                .to_ascii_lowercase();
            if key.is_empty()
                || content_types
                    .defaults
                    .insert(key, content_type.trim().to_ascii_lowercase())
                    .is_some()
            {
                return Err(());
            }
        } else {
            return Err(());
        }
        Ok(())
    })?;
    Ok(content_types)
}

fn walk_relationships(
    xml: &[u8],
    mut visit: impl FnMut(&BytesStart<'_>) -> Result<(), ()>,
) -> Result<(), ()> {
    walk_opc_entries(
        xml,
        b"Relationships",
        OPC_RELATIONSHIPS,
        |local, element| {
            if local != b"Relationship" {
                return Err(());
            }
            visit(element)
        },
    )
}

fn office_document_target(xml: &[u8]) -> Result<Option<String>, ()> {
    let mut target: Option<String> = None;
    walk_relationships(xml, |element| {
        let attrs = relationship_attributes(element)?;
        let relationship_type = attr(&attrs, "type").ok_or(())?;
        if !matches!(
            relationship_type,
            "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"
                | "http://purl.oclc.org/ooxml/officeDocument/relationships/officeDocument"
        ) {
            return Ok(());
        }
        match attr(&attrs, "targetmode") {
            None | Some("Internal") => {}
            Some("External") => return Ok(()),
            _ => return Err(()),
        }
        let value = attr(&attrs, "target").ok_or(())?.trim();
        if value.is_empty() || target.is_some() {
            return Err(());
        }
        target = Some(value.to_owned());
        Ok(())
    })?;
    Ok(target)
}

fn normalize_part_target(raw: &str) -> Option<String> {
    let mut value = raw.trim();
    if let Some(rest) = value.strip_prefix('/') {
        value = rest;
    }
    while let Some(rest) = value.strip_prefix("./") {
        value = rest;
    }
    if value.is_empty() || value.ends_with("/.") || value.contains('\\') || value.contains('\0') {
        return None;
    }
    let mut parts = Vec::new();
    for segment in value.split('/') {
        if segment == "." {
            continue;
        }
        if segment.is_empty() || segment == ".." {
            return None;
        }
        parts.push(segment);
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/").to_ascii_lowercase())
}

enum RootError {
    InvalidXml,
    UnsupportedVersion,
    Corrupt,
}

fn parse_ooxml_root(xml: &[u8]) -> Result<(OfficeFamily, OoxmlVersion), RootError> {
    const NAMESPACES: [(&str, OfficeFamily, OoxmlVersion); 6] = [
        (
            WORD_TRANSITIONAL,
            OfficeFamily::Word,
            OoxmlVersion::Transitional,
        ),
        (WORD_STRICT, OfficeFamily::Word, OoxmlVersion::Strict),
        (
            SHEET_TRANSITIONAL,
            OfficeFamily::Sheet,
            OoxmlVersion::Transitional,
        ),
        (SHEET_STRICT, OfficeFamily::Sheet, OoxmlVersion::Strict),
        (
            PRESENTATION_TRANSITIONAL,
            OfficeFamily::Presentation,
            OoxmlVersion::Transitional,
        ),
        (
            PRESENTATION_STRICT,
            OfficeFamily::Presentation,
            OoxmlVersion::Strict,
        ),
    ];
    let mut reader = XmlReader::from_reader(xml);
    let mut buffer = Vec::new();
    loop {
        match reader.read_event_into(&mut buffer) {
            Ok(Event::Start(element)) | Ok(Event::Empty(element)) => {
                let qname = element.name();
                let local = local_name(qname.as_ref());
                // Only the declaration binding the root QName identifies its format.
                let binding =
                    namespace_binding(qname.as_ref()).map_err(|_| RootError::InvalidXml)?;
                let mut detected = None;
                for attribute in element.attributes() {
                    let attribute = attribute.map_err(|_| RootError::InvalidXml)?;
                    #[allow(deprecated)]
                    let value = attribute
                        .unescape_value()
                        .map_err(|_| RootError::InvalidXml)?;
                    if attribute.key.as_ref() == binding.as_bytes() {
                        detected = NAMESPACES
                            .iter()
                            .copied()
                            .find(|(uri, _, _)| *uri == value.as_ref());
                    }
                }
                let Some((_, family, version)) = detected else {
                    return Err(RootError::UnsupportedVersion);
                };
                let expected_local: &[u8] = match family {
                    OfficeFamily::Word => b"document",
                    OfficeFamily::Sheet => b"workbook",
                    OfficeFamily::Presentation => b"presentation",
                };
                if local != expected_local {
                    return Err(RootError::Corrupt);
                }
                return Ok((family, version));
            }
            Ok(Event::DocType(_)) => return Err(RootError::InvalidXml),
            Ok(Event::Eof) => return Err(RootError::InvalidXml),
            Err(_) => return Err(RootError::InvalidXml),
            _ => {}
        }
        buffer.clear();
    }
}

fn classify_main_content_type(content_type: &str) -> Option<(OfficeFamily, OoxmlVariant)> {
    use OfficeFamily::{Presentation, Sheet, Word};
    use OoxmlVariant::{Document, MacroEnabled, Slideshow, Template};

    // ContentTypes normalizes overrides and defaults to lowercase.
    Some(match media_type_base(content_type) {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml" => {
            (Word, Document)
        }
        "application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml" => {
            (Word, Template)
        }
        "application/vnd.ms-word.document.macroenabled.main+xml"
        | "application/vnd.ms-word.template.macroenabledtemplate.main+xml" => (Word, MacroEnabled),
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml" => {
            (Sheet, Document)
        }
        "application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml" => {
            (Sheet, Template)
        }
        "application/vnd.ms-excel.sheet.macroenabled.main+xml"
        | "application/vnd.ms-excel.template.macroenabled.main+xml" => (Sheet, MacroEnabled),
        "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml" => {
            (Presentation, Document)
        }
        "application/vnd.openxmlformats-officedocument.presentationml.template.main+xml" => {
            (Presentation, Template)
        }
        "application/vnd.openxmlformats-officedocument.presentationml.slideshow.main+xml" => {
            (Presentation, Slideshow)
        }
        "application/vnd.ms-powerpoint.presentation.macroenabled.main+xml"
        | "application/vnd.ms-powerpoint.template.macroenabled.main+xml"
        | "application/vnd.ms-powerpoint.slideshow.macroenabled.main+xml" => {
            (Presentation, MacroEnabled)
        }
        _ => return None,
    })
}

// ── Active-content and protection scans ────────────────────────────────────

fn scan_content_types_active(content_types: &ContentTypes, active: &mut Vec<ActiveContentFinding>) {
    let all = content_types
        .overrides
        .values()
        .chain(content_types.defaults.values());
    for content_type in all {
        let lower = content_type.to_ascii_lowercase();
        let evidence = clip(&format!("[Content_Types].xml: {content_type}"), 160);
        if lower.contains("macroenabled") {
            active.push(ActiveContentFinding {
                kind: ActiveContentKind::MacroEnabledPackage,
                evidence: evidence.clone(),
            });
        }
        if lower.contains("vbaproject") {
            active.push(ActiveContentFinding {
                kind: ActiveContentKind::Macro,
                evidence: evidence.clone(),
            });
        }
        if lower.contains("macrosheet") || lower.contains("vbadata") {
            active.push(ActiveContentFinding {
                kind: ActiveContentKind::Macro,
                evidence: evidence.clone(),
            });
        }
        if lower.contains("activex") {
            active.push(ActiveContentFinding {
                kind: ActiveContentKind::ActiveX,
                evidence: evidence.clone(),
            });
        }
        if lower.contains("oleobject") || lower.contains("officedocument.package") {
            active.push(ActiveContentFinding {
                kind: ActiveContentKind::OleEmbedding,
                evidence: evidence.clone(),
            });
        }
        if lower.contains("externallink")
            || lower.contains("connections+xml")
            || lower.contains("querytable")
            || lower.contains("webquery")
            || lower.contains("externaldata")
        {
            active.push(ActiveContentFinding {
                kind: ActiveContentKind::ExternalReference,
                evidence: evidence.clone(),
            });
        }
        if lower.contains("webextension") || lower.contains("taskpane") {
            active.push(ActiveContentFinding {
                kind: ActiveContentKind::WebExtension,
                evidence: evidence.clone(),
            });
        }
        if lower.contains("customui") {
            active.push(ActiveContentFinding {
                kind: ActiveContentKind::CustomUi,
                evidence,
            });
        }
    }
}

fn scan_names_active(names: &[String], active: &mut Vec<ActiveContentFinding>) {
    for name in names {
        let lower = name.to_ascii_lowercase();
        let base = lower.rsplit('/').next().unwrap_or(&lower);
        let evidence = clip(name, 160);
        if base.ends_with("vbaproject.bin")
            || base.starts_with("vbadata")
            || lower.contains("/macrosheets/")
            || lower.starts_with("macrosheets/")
        {
            active.push(ActiveContentFinding {
                kind: ActiveContentKind::Macro,
                evidence: evidence.clone(),
            });
        }
        if lower.contains("/activex/") || lower.starts_with("activex/") {
            active.push(ActiveContentFinding {
                kind: ActiveContentKind::ActiveX,
                evidence: evidence.clone(),
            });
        }
        if lower.contains("/embeddings/") || lower.starts_with("embeddings/") {
            active.push(ActiveContentFinding {
                kind: ActiveContentKind::OleEmbedding,
                evidence: evidence.clone(),
            });
        }
        if lower.contains("/externallinks/")
            || lower == "xl/connections.xml"
            || lower.starts_with("xl/querytables/")
            || lower.starts_with("xl/webqueries/")
        {
            active.push(ActiveContentFinding {
                kind: ActiveContentKind::ExternalReference,
                evidence: evidence.clone(),
            });
        }
        if lower.contains("/webextensions/")
            || lower.starts_with("webextensions/")
            || lower.contains("/taskpanes/")
            || lower.starts_with("taskpanes/")
            || base.starts_with("webextension")
            || base.starts_with("taskpane")
        {
            active.push(ActiveContentFinding {
                kind: ActiveContentKind::WebExtension,
                evidence: evidence.clone(),
            });
        }
        if lower.contains("/customui/")
            || lower.starts_with("customui/")
            || base.starts_with("customui")
        {
            active.push(ActiveContentFinding {
                kind: ActiveContentKind::CustomUi,
                evidence,
            });
        }
    }
}

fn scan_document_xml(
    xml: &[u8],
    family: OfficeFamily,
    part: &str,
    protection: &mut Vec<ProtectionFinding>,
    active: &mut Vec<ActiveContentFinding>,
) -> Result<(), ()> {
    // Instructions can span runs, hyperlinks and revisions. Never evaluate or
    // echo their text. Bound repeated evidence to one finding per kind and part.
    let mut markers = std::collections::BTreeSet::new();
    walk_elements(xml, |local, element| {
        let marker = match (family, local) {
            (_, b"altChunk") => Some(ActiveContentKind::AltChunk),
            (OfficeFamily::Word, b"fldSimple" | b"instrText" | b"delInstrText" | b"fldChar") => {
                Some(ActiveContentKind::WordField)
            }
            (OfficeFamily::Word, b"object" | b"objectEmbed" | b"objectLink" | b"OLEObject") => {
                Some(ActiveContentKind::OleEmbedding)
            }
            (OfficeFamily::Word, b"control") => Some(ActiveContentKind::ActiveX),
            _ => None,
        };
        if let Some(kind) = marker {
            markers.insert(kind);
            return Ok(());
        }
        match family {
            OfficeFamily::Word => scan_word_protection_element(local, element, part, protection)?,
            OfficeFamily::Sheet => {
                scan_workbook_protection_element(local, element, part, protection)?
            }
            OfficeFamily::Presentation => {
                scan_presentation_protection_element(local, element, part, protection)?;
            }
        }
        Ok(())
    })?;
    active.extend(markers.into_iter().map(|kind| ActiveContentFinding {
        kind,
        evidence: clip(part, 160),
    }));
    Ok(())
}

fn scan_word_protection_element(
    local: &[u8],
    element: &BytesStart<'_>,
    part: &str,
    protection: &mut Vec<ProtectionFinding>,
) -> Result<(), ()> {
    if local == b"documentProtection" {
        let attrs = attributes(element)?;
        if truthy(attr(&attrs, "enforcement")) {
            protection.push(ProtectionFinding {
                kind: ProtectionKind::EditRestricted,
                part: clip(part, 160),
            });
        }
    } else if local == b"writeProtection" {
        let attrs = attributes(element)?;
        // ISO/IEC 29500-1 §17.15.1.95 CT_WriteProtection uses `w:recommended`.
        // Retain the `readOnlyRecommended` attribute spelling only as a
        // compatibility check for earlier candidate fixtures; real Word files
        // express the standalone advice with `<w:readOnlyRecommended/>`.
        if truthy(attr(&attrs, "recommended")) || truthy(attr(&attrs, "readonlyrecommended")) {
            protection.push(ProtectionFinding {
                kind: ProtectionKind::ReadOnlyRecommended,
                part: clip(part, 160),
            });
        }
        let password = attr(&attrs, "hash").is_some_and(|hash| !hash.trim().is_empty())
            || attr(&attrs, "hashvalue").is_some_and(|value| !value.trim().is_empty())
            || attr(&attrs, "algorithmname").is_some_and(|value| !value.trim().is_empty());
        if password {
            protection.push(ProtectionFinding {
                kind: ProtectionKind::PasswordToModify,
                part: clip(part, 160),
            });
        }
    } else if local == b"readOnlyRecommended" {
        let attrs = attributes(element)?;
        // Defensive standalone marker requested by the review; CT_OnOff
        // semantics mean an omitted `w:val` defaults to true.
        let enabled = match attr(&attrs, "val") {
            Some(value) => truthy(Some(value)),
            None => true,
        };
        if enabled {
            protection.push(ProtectionFinding {
                kind: ProtectionKind::ReadOnlyRecommended,
                part: clip(part, 160),
            });
        }
    }
    Ok(())
}

fn scan_workbook_protection_element(
    local: &[u8],
    element: &BytesStart<'_>,
    part: &str,
    protection: &mut Vec<ProtectionFinding>,
) -> Result<(), ()> {
    if local == b"fileSharing" {
        let attrs = attributes(element)?;
        if truthy(attr(&attrs, "readonlyrecommended")) {
            protection.push(ProtectionFinding {
                kind: ProtectionKind::ReadOnlyRecommended,
                part: clip(part, 160),
            });
        }
        let password = attr(&attrs, "reservationpassword")
            .is_some_and(|value| !value.trim().is_empty())
            || attr(&attrs, "hashvalue").is_some_and(|value| !value.trim().is_empty());
        if password {
            protection.push(ProtectionFinding {
                kind: ProtectionKind::PasswordToModify,
                part: clip(part, 160),
            });
        }
    } else if local == b"workbookProtection" {
        let attrs = attributes(element)?;
        let lock_structure = truthy(attr(&attrs, "lockstructure"));
        let lock_windows = truthy(attr(&attrs, "lockwindows"));
        let lock_revision = truthy(attr(&attrs, "lockrevision"));
        let password = [
            "workbookpassword",
            "workbookhashvalue",
            "revisionspassword",
            "revisionshashvalue",
        ]
        .iter()
        .any(|name| attr(&attrs, name).is_some_and(|value| !value.trim().is_empty()));
        if lock_structure || lock_windows || lock_revision || password {
            protection.push(ProtectionFinding {
                kind: ProtectionKind::WorkbookStructureLocked,
                part: clip(part, 160),
            });
        }
    }
    Ok(())
}

fn scan_presentation_protection_element(
    local: &[u8],
    element: &BytesStart<'_>,
    part: &str,
    protection: &mut Vec<ProtectionFinding>,
) -> Result<(), ()> {
    if local == b"modifyVerifier" {
        let _ = attributes(element)?;
        protection.push(ProtectionFinding {
            kind: ProtectionKind::PasswordToModify,
            part: clip(part, 160),
        });
    }
    Ok(())
}

fn scan_sheet_protection(
    xml: &[u8],
    part: &str,
    protection: &mut Vec<ProtectionFinding>,
) -> Result<(), ()> {
    walk_elements(xml, |local, element| {
        if local != b"sheetProtection" {
            return Ok(());
        }
        let attrs = attributes(element)?;
        let sheet_protected = match attr(&attrs, "sheet") {
            Some(value) => truthy(Some(value)),
            None => true,
        };
        let objects = truthy(attr(&attrs, "objects"));
        let scenarios = truthy(attr(&attrs, "scenarios"));
        let chart = truthy(attr(&attrs, "chart"));
        let content = truthy(attr(&attrs, "content"));
        let password = ["password", "hashvalue"]
            .iter()
            .any(|name| attr(&attrs, name).is_some_and(|value| !value.trim().is_empty()));
        if !(sheet_protected || objects || scenarios || chart || content || password) {
            return Ok(());
        }
        protection.push(ProtectionFinding {
            kind: ProtectionKind::SheetProtected,
            part: clip(part, 160),
        });
        Ok(())
    })
}

fn scan_custom_properties(
    xml: &[u8],
    part: &str,
    protection: &mut Vec<ProtectionFinding>,
) -> Result<(), ()> {
    let mut in_mark_as_final = false;
    let mut in_bool = false;
    let mut bool_text = String::new();
    let mut found = false;
    walk_xml(xml, |event, _| {
        match event {
            Event::Start(element) => {
                let qname = element.name();
                let local = local_name(qname.as_ref());
                if local == b"property" {
                    let attrs = attributes(element)?;
                    in_mark_as_final = attr(&attrs, "name") == Some("_MarkAsFinal");
                    in_bool = false;
                    bool_text.clear();
                } else if local == b"bool" && in_mark_as_final {
                    in_bool = true;
                    bool_text.clear();
                }
            }
            Event::Empty(element) => {
                let qname = element.name();
                let local = local_name(qname.as_ref());
                if local == b"property" {
                    // Validate attributes, but a self-closing property has no
                    // value and must not leak `_MarkAsFinal` state.
                    let _ = attributes(element)?;
                }
            }
            Event::Text(text) if in_bool => {
                if let Ok(value) = text.decode() {
                    bool_text.push_str(&value);
                }
            }
            Event::CData(data) if in_bool => {
                if let Ok(value) = std::str::from_utf8(data.as_ref()) {
                    bool_text.push_str(value);
                }
            }
            Event::GeneralRef(reference) if in_bool => {
                bool_text.push_str(&reference_value(reference)?);
            }
            Event::End(element) => {
                let qname = element.name();
                let local = local_name(qname.as_ref());
                if local == b"bool" && in_bool {
                    in_bool = false;
                    if truthy(Some(bool_text.trim())) {
                        found = true;
                    }
                    bool_text.clear();
                } else if local == b"property" {
                    in_mark_as_final = false;
                    in_bool = false;
                    bool_text.clear();
                }
            }
            _ => {}
        }
        Ok(())
    })?;
    if found {
        protection.push(ProtectionFinding {
            kind: ProtectionKind::MarkedAsFinal,
            part: clip(part, 160),
        });
    }
    Ok(())
}

fn relationship_active_kind(suffix: &str) -> Option<ActiveContentKind> {
    if suffix.contains("vbaproject") || suffix.contains("vbadata") || suffix.contains("macrosheet")
    {
        Some(ActiveContentKind::Macro)
    } else if suffix == "afchunk" {
        Some(ActiveContentKind::AltChunk)
    } else if suffix == "control" || suffix.contains("activex") {
        Some(ActiveContentKind::ActiveX)
    } else if suffix.contains("oleobject") || suffix == "package" || suffix.contains("embedding") {
        Some(ActiveContentKind::OleEmbedding)
    } else if suffix.contains("externallink")
        || suffix.contains("querytable")
        || suffix.contains("webquery")
        || suffix.contains("externaldata")
        || suffix == "connections"
        || suffix == "attachedtemplate"
    {
        Some(ActiveContentKind::ExternalReference)
    } else if suffix.contains("webextension") || suffix.contains("taskpane") {
        Some(ActiveContentKind::WebExtension)
    } else if suffix == "extensibility" || suffix.contains("customui") {
        Some(ActiveContentKind::CustomUi)
    } else {
        None
    }
}

fn scan_rels_xml(xml: &[u8], part: &str, active: &mut Vec<ActiveContentFinding>) -> Result<(), ()> {
    let mut ids = HashSet::new();
    walk_relationships(xml, |element| {
        let attrs = relationship_attributes(element)?;
        let id = attr(&attrs, "id").ok_or(())?.trim();
        let relationship_type = attr(&attrs, "type").ok_or(())?.trim();
        let target = attr(&attrs, "target").ok_or(())?.trim();
        let mode = attr(&attrs, "targetmode").unwrap_or("Internal");
        if id.is_empty()
            || !ids.insert(id.to_owned())
            || relationship_type.is_empty()
            || target.is_empty()
            || !matches!(mode, "Internal" | "External")
        {
            return Err(());
        }
        if mode == "Internal" {
            // OPC internal references cannot supply a URI scheme or authority.
            let first = target.split(['/', '?', '#']).next().unwrap_or_default();
            if first.contains(':') || target.starts_with("//") || target.contains('\\') {
                return Err(());
            }
        }
        let suffix = relationship_type
            .rsplit('/')
            .next()
            .unwrap_or(relationship_type)
            .to_ascii_lowercase();
        if let Some(kind) = relationship_active_kind(&suffix) {
            active.push(ActiveContentFinding {
                kind,
                evidence: clip(&format!("{part} ({suffix})"), 160),
            });
            return Ok(());
        }
        if mode == "Internal" {
            return Ok(());
        }
        if matches!(
            relationship_type.rsplit_once('/'),
            Some((
                "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
                    | "http://purl.oclc.org/ooxml/officeDocument/relationships",
                "hyperlink" | "image" | "audio" | "video" | "media"
            )) | Some((
                "http://schemas.microsoft.com/office/2007/relationships",
                "media"
            ))
        ) {
            return Ok(());
        }
        let label = if suffix.is_empty() {
            "external".to_owned()
        } else {
            suffix
        };
        active.push(ActiveContentFinding {
            kind: ActiveContentKind::ExternalReference,
            evidence: clip(&format!("{part} ({label})"), 160),
        });
        Ok(())
    })
}

// ── ZIP helpers ────────────────────────────────────────────────────────────

enum PartReadError {
    Encrypted,
    Limit(AdmissionReason),
    Corrupt,
    Missing,
}

fn is_ole2(bytes: &[u8]) -> bool {
    bytes.len() >= OLE2_MAGIC.len() && &bytes[..OLE2_MAGIC.len()] == OLE2_MAGIC
}

fn looks_like_zip(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x07\x08")
}

fn looks_like_rtf(bytes: &[u8]) -> bool {
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let first = bytes
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .map_or(&[][..], |position| &bytes[position..]);
    first.starts_with(b"{\\rtf")
}

fn valid_entry_name(name: &str) -> bool {
    if name.is_empty() || name.starts_with('/') || name.contains('\\') || name.contains('\0') {
        return false;
    }
    name.strip_suffix('/')
        .unwrap_or(name)
        .split('/')
        .all(|segment| !matches!(segment, "" | "." | ".."))
}

fn find_entry<'a>(names: &'a [String], key_lower: &str) -> Option<&'a str> {
    names
        .iter()
        .find(|name| name.eq_ignore_ascii_case(key_lower))
        .map(String::as_str)
}

fn has_entry(names: &[String], key_lower: &str) -> bool {
    find_entry(names, key_lower).is_some()
}

/// Inspect the last 22 + 65,535 bytes for the EOCD directory count before
/// `ZipArchive::new` allocates an attacker-sized directory. A ZIP64 sentinel is
/// treated as over the candidate entry bound (256 entries cannot need it).
fn zip_eocd_entry_count(bytes: &[u8]) -> Option<usize> {
    const EOCD_MIN_LEN: usize = 22;
    const MAX_EOCD_SCAN: usize = EOCD_MIN_LEN + 65_535;
    if bytes.len() < EOCD_MIN_LEN {
        return None;
    }
    let start = bytes.len().saturating_sub(MAX_EOCD_SCAN);
    let mut position = bytes.len() - EOCD_MIN_LEN;
    loop {
        if &bytes[position..position + 4] == b"PK\x05\x06" {
            let comment_len =
                u16::from_le_bytes([bytes[position + 20], bytes[position + 21]]) as usize;
            if position
                .saturating_add(EOCD_MIN_LEN)
                .saturating_add(comment_len)
                == bytes.len()
            {
                let disk_entries =
                    u16::from_le_bytes([bytes[position + 8], bytes[position + 9]]) as usize;
                let total_entries =
                    u16::from_le_bytes([bytes[position + 10], bytes[position + 11]]) as usize;
                let count = disk_entries.max(total_entries);
                if count == 0xFFFF {
                    return Some(usize::MAX);
                }
                return Some(count);
            }
        }
        if position == start {
            break;
        }
        position -= 1;
    }
    None
}

fn read_part(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    name: &str,
    remaining: &mut u64,
    limits: &OfficePreflightLimits,
) -> Result<Vec<u8>, PartReadError> {
    let file = match archive.by_name(name) {
        Ok(file) => file,
        Err(ZipError::UnsupportedArchive(message))
            if message.to_ascii_lowercase().contains("password")
                || message.to_ascii_lowercase().contains("encrypt") =>
        {
            return Err(PartReadError::Encrypted);
        }
        Err(ZipError::FileNotFound) => return Err(PartReadError::Missing),
        Err(_) => return Err(PartReadError::Corrupt),
    };
    if file.encrypted() {
        return Err(PartReadError::Encrypted);
    }
    let declared = file.size();
    let compressed = file.compressed_size();
    if declared > *remaining {
        return Err(PartReadError::Limit(
            AdmissionReason::ZipDecompressedLimitExceeded,
        ));
    }
    if declared > ZIP_COMPRESSION_RATIO_MIN_BYTES
        && (compressed == 0
            || declared > compressed.saturating_mul(limits.max_zip_compression_ratio))
    {
        return Err(PartReadError::Limit(
            AdmissionReason::ZipCompressionRatioExceeded,
        ));
    }
    let limit = remaining.saturating_add(1);
    let mut limited = file.take(limit);
    let mut buffer = Vec::new();
    if limited.read_to_end(&mut buffer).is_err() {
        return Err(PartReadError::Corrupt);
    }
    if buffer.len() as u64 > *remaining {
        return Err(PartReadError::Limit(
            AdmissionReason::ZipDecompressedLimitExceeded,
        ));
    }
    if buffer.len() as u64 != declared {
        return Err(PartReadError::Corrupt);
    }
    if buffer.len() as u64 > ZIP_COMPRESSION_RATIO_MIN_BYTES
        && (compressed == 0
            || (buffer.len() as u64) > compressed.saturating_mul(limits.max_zip_compression_ratio))
    {
        return Err(PartReadError::Limit(
            AdmissionReason::ZipCompressionRatioExceeded,
        ));
    }
    *remaining = remaining.saturating_sub(buffer.len() as u64);
    Ok(buffer)
}

// ── Small shared helpers ───────────────────────────────────────────────────

fn contains_ascii(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn contains_utf16le(haystack: &[u8], needle: &str) -> bool {
    let mut encoded = Vec::with_capacity(needle.len() * 2);
    for unit in needle.encode_utf16() {
        encoded.extend_from_slice(&unit.to_le_bytes());
    }
    contains_ascii(haystack, &encoded)
}

fn contains_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn clip(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}

#[cfg(test)]
mod unit_tests {
    use super::{file_extension, is_sha256_hex, normalize_part_target};

    #[test]
    fn extension_and_target_helpers_are_strict_and_case_insensitive() {
        assert_eq!(file_extension("Report.DOCX").as_deref(), Some("docx"));
        assert_eq!(file_extension(".docx"), None);
        assert_eq!(file_extension("archive.tar.gz").as_deref(), Some("gz"));
        assert_eq!(file_extension("no-extension"), None);
        assert_eq!(
            normalize_part_target("/word/document.xml").as_deref(),
            Some("word/document.xml")
        );
        assert_eq!(normalize_part_target("../escape.xml"), None);
        assert_eq!(normalize_part_target("word\\document.xml"), None);
        assert!(is_sha256_hex(&"a".repeat(64)));
        assert!(!is_sha256_hex(&"z".repeat(64)));
        assert!(is_sha256_hex(&"A".repeat(64)));
    }
}
