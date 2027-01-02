//! B10 (#1131): pure-library per-recipient mail-merge generation of independent
//! DOCX files, `CleanCopy` PDFs, and editable email draft payloads.
//!
//! This module builds directly on B01 [`Document`], B04 [`ReviewDocument`],
//! B08 [`export_document_pdf`],
//! and B09 [`DataTable`] / [`MergeMapping`]. It performs **no** outbound email
//! delivery (sending belongs to B11/B12), opens no network sockets, touches no
//! database or filesystem paths, and adds zero external crate dependencies.
//!
//! Hard invariants:
//!
//! * **One row -> one independent DOCX + one `CleanCopy` PDF + one draft.**
//!   Each generated item binds `(template_sha256, data_source_sha256,
//!   row_index, attachment_digests)` so cross-row, stale-template, or
//!   stale-data-source mixing fails closed.
//! * **`CleanCopy` PDF isolation.** Per-recipient PDFs always use
//!   [`PdfMarkupMode::CleanCopy`]; requesting [`PdfMarkupMode::WithMarkup`] is
//!   rejected fail-closed. When the template is a B04 [`ReviewDocument`], every
//!   revision, deleted/moved-from span, comment, author, timestamp, and format
//!   snapshot is stripped before placeholder substitution, DOCX building, and
//!   PDF rendering.
//! * **Mismatch refusal & surgical retry.** Template/data-source digest drift,
//!   bad/mismatched emails, missing merge fields, invalid attachment digests or
//!   references, and output budget violations fail closed with structured
//!   diagnostics. [`retry_failed_rows`] re-runs **only** `Failed` rows and
//!   preserves already-succeeded and user-modified rows bit-for-bit without
//!   regeneration or duplication.
//! * **User-edited draft protection.** Once edited through
//!   [`apply_user_draft_edit`] (or if its `content_sha256` integrity hash no
//!   longer matches), a draft is marked protected and subsequent merge runs or
//!   retries report [`BatchRowStatus::SkippedUserModified`] without modifying
//!   the draft.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{Cursor, Write};

use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::export_pdf::{export_document_pdf, PdfExportOptions, PdfMarkupMode};
use crate::mail_merge::preview::{parse_template, TemplatePart};
use crate::mail_merge::{
    sha256_hex, DataTable, MailMergeError, MergeMapping, PreviewOutcome, RowDiagnostic,
};
use crate::package::{parse_xml, WML_NS};
use crate::review::ReviewDocument;
use crate::Document;

pub(super) const MAX_FILENAME_BYTES: usize = 255;
pub(super) const MAX_CONTENT_TYPE_BYTES: usize = 255;

/// Default bounded output limits for one per-recipient generation batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchOutputLimits {
    /// Maximum number of source rows allowed in one batch.
    pub max_rows: usize,
    /// Maximum combined byte size (`docx + pdf + draft text`) per row.
    pub max_artifact_bytes_per_row: usize,
    /// Maximum cumulative combined byte size across the entire batch.
    pub max_total_batch_bytes: usize,
    /// Maximum number of attachments allowed on one recipient draft.
    pub max_attachments_per_row: usize,
}

impl Default for BatchOutputLimits {
    fn default() -> Self {
        Self {
            max_rows: 1_000,
            max_artifact_bytes_per_row: 4 * 1024 * 1024,
            max_total_batch_bytes: 64 * 1024 * 1024,
            max_attachments_per_row: 32,
        }
    }
}

/// Verified attachment metadata embedded in a [`MailMergeDraft`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailMergeAttachment {
    /// Safe basename without directory separators or traversal components.
    pub filename: String,
    /// Media type header value (no CR/LF/control bytes).
    pub content_type: String,
    /// Exact byte size of the attachment payload.
    pub byte_len: usize,
    /// Lower-case 64-character SHA-256 hex digest of the attachment bytes.
    pub sha256: String,
}

impl MailMergeAttachment {
    /// Construct and verify attachment metadata from raw attachment bytes.
    pub fn from_bytes(
        filename: impl Into<String>,
        content_type: impl Into<String>,
        bytes: &[u8],
    ) -> Result<Self, BatchConfigError> {
        let filename = filename.into();
        let content_type = content_type.into();
        validate_attachment_filename(&filename)?;
        validate_content_type(&content_type)?;
        Ok(Self {
            filename,
            content_type,
            byte_len: bytes.len(),
            sha256: sha256_hex(bytes),
        })
    }

    /// Construct and validate attachment metadata from an existing digest.
    pub fn from_digest(
        filename: impl Into<String>,
        content_type: impl Into<String>,
        byte_len: usize,
        sha256: impl Into<String>,
    ) -> Result<Self, BatchConfigError> {
        let filename = filename.into();
        let content_type = content_type.into();
        let sha256 = sha256.into();
        validate_attachment_filename(&filename)?;
        validate_content_type(&content_type)?;
        validate_sha256_hex(&sha256, "attachment sha256")?;
        Ok(Self {
            filename,
            content_type,
            byte_len,
            sha256,
        })
    }
}

/// Caller-supplied attachment input with optional expected digest pinning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailMergeAttachmentSpec {
    /// Safe basename attached to the recipient draft.
    pub filename: String,
    /// Media type (e.g., `application/pdf`).
    pub content_type: String,
    /// Exact payload bytes used to compute and verify SHA-256.
    pub bytes: Vec<u8>,
    /// Optional pinned SHA-256 digest. If supplied and different from `bytes`,
    /// generation fails closed with [`BatchRowError::InvalidAttachment`].
    pub expected_sha256: Option<String>,
}

impl MailMergeAttachmentSpec {
    /// Build a spec from payload bytes without a separate expected digest.
    pub fn from_bytes(
        filename: impl Into<String>,
        content_type: impl Into<String>,
        bytes: Vec<u8>,
    ) -> Self {
        Self {
            filename: filename.into(),
            content_type: content_type.into(),
            bytes,
            expected_sha256: None,
        }
    }

    /// Pin an expected SHA-256 digest that must match `bytes`.
    pub fn with_expected_sha256(mut self, expected_sha256: impl Into<String>) -> Self {
        self.expected_sha256 = Some(expected_sha256.into());
        self
    }

    fn verify(&self) -> Result<MailMergeAttachment, BatchRowError> {
        let attachment =
            MailMergeAttachment::from_bytes(&self.filename, &self.content_type, &self.bytes)
                .map_err(|err| BatchRowError::InvalidAttachment {
                    detail: err.to_string(),
                })?;
        if let Some(expected) = &self.expected_sha256 {
            validate_sha256_hex(expected, "expected attachment sha256").map_err(|err| {
                BatchRowError::InvalidAttachment {
                    detail: err.to_string(),
                }
            })?;
            if attachment.sha256 != *expected {
                return Err(BatchRowError::InvalidAttachment {
                    detail: format!(
                        "attachment {:?} sha256 mismatch: expected {expected}, got {}",
                        self.filename, attachment.sha256
                    ),
                });
            }
        }
        Ok(attachment)
    }
}

/// Generated binary artifact with its lower-case SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedArtifact {
    /// Independent artifact bytes (`.docx` or `%PDF-1.5`).
    pub bytes: Vec<u8>,
    /// Lower-case 64-character SHA-256 hex digest of `bytes`.
    pub sha256: String,
}

impl GeneratedArtifact {
    fn from_bytes(bytes: Vec<u8>) -> Self {
        let sha256 = sha256_hex(&bytes);
        Self { bytes, sha256 }
    }
}

/// Structured editable email draft bound to one template version, data source
/// version, row index, and verified attachment list. Zero outbound sending.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailMergeDraft {
    /// Validated recipient email address.
    pub recipient_email: String,
    /// Rendered or user-edited email subject line.
    pub subject: String,
    /// Rendered or user-edited plain-text email body.
    pub body_text: String,
    /// Verified attachments with safe filenames and SHA-256 digests.
    pub attachments: Vec<MailMergeAttachment>,
    /// SHA-256 version of the source template.
    pub template_sha256: String,
    /// SHA-256 version of the source CSV/XLSX table.
    pub data_source_sha256: String,
    /// SHA-256 content digest of the parsed [`DataTable`] at generation time
    /// (immutable across user edits).
    pub source_content_sha256: String,
    /// SHA-256 manifest digest of the batch configuration that created this
    /// draft (immutable across user edits).
    pub config_sha256: String,
    /// 1-based source row index from the data table.
    pub row_index: usize,
    /// Monotonically incremented draft version (starts at `1`).
    pub draft_version: u32,
    /// Deterministic integrity hash over draft identity, version, modification
    /// flag, config digest, and editable contents.
    pub content_sha256: String,
    /// True once a user has edited this draft via [`apply_user_draft_edit`].
    pub user_modified: bool,
}

impl MailMergeDraft {
    /// Compute the deterministic length-prefixed SHA-256 digest covering all
    /// bound identity fields, `config_sha256`, `draft_version`,
    /// `user_modified`, and editable draft content.
    pub fn compute_content_sha256(&self) -> String {
        let mut buf = Vec::new();
        push_lp_str(&mut buf, &self.recipient_email);
        push_lp_str(&mut buf, &self.subject);
        push_lp_str(&mut buf, &self.body_text);
        push_lp_str(&mut buf, &self.template_sha256);
        push_lp_str(&mut buf, &self.data_source_sha256);
        push_lp_str(&mut buf, &self.source_content_sha256);
        push_lp_str(&mut buf, &self.config_sha256);
        buf.extend_from_slice(&(self.row_index as u64).to_be_bytes());
        buf.extend_from_slice(&self.draft_version.to_be_bytes());
        buf.push(u8::from(self.user_modified));
        buf.extend_from_slice(&(self.attachments.len() as u64).to_be_bytes());
        for attachment in &self.attachments {
            push_lp_str(&mut buf, &attachment.filename);
            push_lp_str(&mut buf, &attachment.content_type);
            buf.extend_from_slice(&(attachment.byte_len as u64).to_be_bytes());
            push_lp_str(&mut buf, &attachment.sha256);
        }
        sha256_hex(&buf)
    }

    /// True if this draft was edited by a user, has `draft_version > 1`,
    /// **or** its content hash no longer matches
    /// [`Self::compute_content_sha256`], preventing any silent overwrite by
    /// subsequent merge runs or retries (even if `user_modified` was cleared).
    pub fn is_protected_from_overwrite(&self) -> bool {
        self.user_modified
            || self.draft_version > 1
            || self.content_sha256 != self.compute_content_sha256()
    }

    /// Verify strict binding against expected template, data source, and row.
    pub fn verify_binding(
        &self,
        expected_template_sha256: &str,
        expected_data_source_sha256: &str,
        expected_row_index: usize,
    ) -> Result<(), BatchError> {
        if self.template_sha256 != expected_template_sha256 {
            return Err(BatchError::RowBindingMismatch {
                row_index: self.row_index,
                detail: format!(
                    "draft template_sha256 mismatch: expected {expected_template_sha256}, got {}",
                    self.template_sha256
                ),
            });
        }
        if self.data_source_sha256 != expected_data_source_sha256 {
            return Err(BatchError::RowBindingMismatch {
                row_index: self.row_index,
                detail: format!(
                    "draft data_source_sha256 mismatch: expected {expected_data_source_sha256}, got {}",
                    self.data_source_sha256
                ),
            });
        }
        if self.row_index != expected_row_index {
            return Err(BatchError::RowBindingMismatch {
                row_index: self.row_index,
                detail: format!(
                    "draft row_index mismatch: expected {expected_row_index}, got {}",
                    self.row_index
                ),
            });
        }
        Ok(())
    }
}

/// Explicit user edit applied to an existing [`MailMergeDraft`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DraftUserEdit {
    /// Updated subject line, if modified.
    pub subject: Option<String>,
    /// Updated plain-text body, if modified.
    pub body_text: Option<String>,
    /// Replacement attachment list, if modified.
    pub attachments: Option<Vec<MailMergeAttachment>>,
}

/// Apply a user edit to a draft, bump `draft_version`, mark
/// `user_modified = true`, and recompute `content_sha256`.
///
/// The draft's bound `recipient_email`, `template_sha256`,
/// `data_source_sha256`, and `row_index` remain immutable.
pub fn apply_user_draft_edit(
    draft: &mut MailMergeDraft,
    edit: DraftUserEdit,
) -> Result<(), BatchConfigError> {
    if let Some(subject) = &edit.subject {
        validate_subject_line(subject)?;
    }
    if let Some(attachments) = &edit.attachments {
        validate_attachment_list(attachments)?;
    }
    let next_version = draft
        .draft_version
        .checked_add(1)
        .ok_or_else(|| BatchConfigError::InvalidConfig("draft_version overflow".to_string()))?;

    if let Some(subject) = edit.subject {
        draft.subject = subject;
    }
    if let Some(body_text) = edit.body_text {
        draft.body_text = body_text;
    }
    if let Some(attachments) = edit.attachments {
        draft.attachments = attachments;
    }
    draft.draft_version = next_version;
    draft.user_modified = true;
    draft.content_sha256 = draft.compute_content_sha256();
    Ok(())
}

/// Per-recipient generated package: independent DOCX, `CleanCopy` PDF, and
/// editable draft bound to the same template, data source, and row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedRecipientItem {
    /// 1-based source row index.
    pub row_index: usize,
    /// Validated recipient email address.
    pub recipient_email: String,
    /// SHA-256 digest of the source template.
    pub template_sha256: String,
    /// SHA-256 digest of the source data table.
    pub data_source_sha256: String,
    /// Independent, validly reopenable `.docx` artifact.
    pub docx: GeneratedArtifact,
    /// Independent `CleanCopy` `%PDF-1.5` artifact.
    pub pdf: GeneratedArtifact,
    /// Structured editable email draft bound to the same row/versions.
    pub draft: MailMergeDraft,
}

/// Lifecycle outcome for one row in a generation or retry batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchRowStatus {
    /// Freshly generated in this run.
    Generated,
    /// Rejected fail-closed with one or more structured diagnostics.
    Failed,
    /// Preserved untouched because the draft was user-modified or tampered.
    SkippedUserModified,
    /// Preserved identically from a prior successful run (no regeneration).
    SkippedAlreadySucceeded,
}

/// Structured per-row failure reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchRowError {
    /// Validation diagnostic reported by the B09 preview layer.
    PreviewDiagnostic(RowDiagnostic),
    /// A placeholder referenced in the DOCX or subject template is absent.
    MissingMergeField { placeholder: String },
    /// Rendering merged text into the DOCX template failed (for example,
    /// placeholder spans mixed run styles).
    TemplateRenderError { detail: String },
    /// Rendering the subject line failed validation.
    SubjectRenderError { detail: String },
    /// Exporting the `CleanCopy` PDF failed.
    PdfExportError { detail: String },
    /// An attachment reference, filename, media type, or digest was invalid.
    InvalidAttachment { detail: String },
    /// Recipient email mismatch between mapping/row checks.
    EmailMismatch { expected: String, actual: String },
    /// Combined output bytes exceeded the configured per-row or batch budget.
    OutputBudgetExceeded { bytes: usize, limit: usize },
    /// Existing draft content hash no longer matched `content_sha256`.
    CorruptedOrTamperedDraft { row_index: usize },
}

impl fmt::Display for BatchRowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PreviewDiagnostic(diag) => write!(f, "row diagnostic: {}", diag.code()),
            Self::MissingMergeField { placeholder } => {
                write!(f, "missing merge field {placeholder:?}")
            }
            Self::TemplateRenderError { detail } => {
                write!(f, "template render error: {detail}")
            }
            Self::SubjectRenderError { detail } => write!(f, "subject render error: {detail}"),
            Self::PdfExportError { detail } => write!(f, "PDF export error: {detail}"),
            Self::InvalidAttachment { detail } => write!(f, "invalid attachment: {detail}"),
            Self::EmailMismatch { expected, actual } => {
                write!(
                    f,
                    "recipient email mismatch: expected {expected:?}, got {actual:?}"
                )
            }
            Self::OutputBudgetExceeded { bytes, limit } => {
                write!(f, "output budget exceeded: {bytes} bytes > limit {limit}")
            }
            Self::CorruptedOrTamperedDraft { row_index } => {
                write!(f, "draft for row {row_index} failed integrity verification")
            }
        }
    }
}

/// Outcome recorded for one source row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchRowResult {
    /// 1-based source row index.
    pub row_index: usize,
    /// Status produced by this run.
    pub status: BatchRowStatus,
    /// Attempt number (starts at `1`; incremented only when a failed row is
    /// retried).
    pub attempt: u32,
    /// Generated or preserved artifacts and draft, when available.
    pub item: Option<GeneratedRecipientItem>,
    /// Diagnostics explaining a failure or tamper protection skip.
    pub errors: Vec<BatchRowError>,
}

/// Complete batch output returned by [`generate_batch`] and
/// [`retry_failed_rows`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailMergeBatchResult {
    /// SHA-256 digest of the template used for this batch.
    pub template_sha256: String,
    /// SHA-256 digest of the data source used for this batch.
    pub data_source_sha256: String,
    /// Deterministic SHA-256 digest covering the in-memory table schema and all
    /// cell values/formula statuses (prevents post-parse `table.rows` mutation
    /// under an unchanged `table.version`).
    pub source_content_sha256: String,
    /// Deterministic SHA-256 manifest digest binding recipient email column,
    /// field mappings, subject/body templates, template digest, and common /
    /// catalog attachment definitions & digests.
    pub config_sha256: String,
    /// Per-row immutable artifact binding digests (`row_index -> sha256` over
    /// `row_index`, `recipient_email`, `docx.sha256`, `pdf.sha256`) used to
    /// detect cross-row swaps on retry without blocking user draft edits.
    pub artifact_digests: BTreeMap<usize, String>,
    /// Deterministic seal over `(template_sha256, data_source_sha256,
    /// source_content_sha256, config_sha256)` and every row's immutable
    /// generation facts `(row_index, status, attempt, has_item,
    /// recipient_email, docx_sha256, pdf_sha256)`. Intentionally excludes
    /// mutable draft fields so [`apply_user_draft_edit`] between
    /// [`generate_batch`] and [`retry_failed_rows`] succeeds cleanly.
    pub batch_state_sha256: String,
    /// Results in source row order (one entry per row; zero duplicates).
    pub rows: Vec<BatchRowResult>,
    /// Summed byte size of all generated/preserved artifacts and draft text.
    pub total_output_bytes: usize,
}

impl MailMergeBatchResult {
    /// Number of rows freshly generated in this run.
    pub fn generated_count(&self) -> usize {
        self.rows
            .iter()
            .filter(|row| row.status == BatchRowStatus::Generated)
            .count()
    }

    /// Number of rows that failed in this run.
    pub fn failed_count(&self) -> usize {
        self.rows
            .iter()
            .filter(|row| row.status == BatchRowStatus::Failed)
            .count()
    }

    /// Number of rows skipped because their draft was user-modified or tampered.
    pub fn skipped_user_modified_count(&self) -> usize {
        self.rows
            .iter()
            .filter(|row| row.status == BatchRowStatus::SkippedUserModified)
            .count()
    }

    /// Number of rows preserved identically from a prior successful run.
    pub fn skipped_already_succeeded_count(&self) -> usize {
        self.rows
            .iter()
            .filter(|row| row.status == BatchRowStatus::SkippedAlreadySucceeded)
            .count()
    }
}

/// Configuration validation error returned before batch generation starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchConfigError {
    /// DOCX template could not be opened or is read-only.
    InvalidTemplate(String),
    /// Template placeholder syntax is invalid.
    MalformedTemplate(MailMergeError),
    /// Caller attempted to request a non-`CleanCopy` PDF markup mode.
    MarkupModeNotAllowed,
    /// Attachment metadata failed validation.
    InvalidAttachment(String),
    /// General batch configuration error.
    InvalidConfig(String),
}

impl fmt::Display for BatchConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTemplate(detail) => write!(f, "invalid template: {detail}"),
            Self::MalformedTemplate(err) => write!(f, "malformed template: {err}"),
            Self::MarkupModeNotAllowed => write!(
                f,
                "per-recipient mail-merge PDF export requires PdfMarkupMode::CleanCopy"
            ),
            Self::InvalidAttachment(detail) => write!(f, "invalid attachment: {detail}"),
            Self::InvalidConfig(detail) => write!(f, "invalid batch configuration: {detail}"),
        }
    }
}

impl std::error::Error for BatchConfigError {}

/// Batch-level fail-closed error (drift, budget, duplicate row, binding).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchError {
    /// Configuration or template error.
    Config(BatchConfigError),
    /// Template SHA-256 differs from the caller's or previous batch's pinned version.
    TemplateVersionDrift { expected: String, actual: String },
    /// Data-source SHA-256 differs from the caller's or previous batch's pinned version.
    DataSourceVersionDrift { expected: String, actual: String },
    /// Configuration manifest SHA-256 differs from the previous batch on retry.
    ConfigDrift { expected: String, actual: String },
    /// Source table row count exceeds [`BatchOutputLimits::max_rows`].
    RowCountExceeded { rows: usize, limit: usize },
    /// Preserved items exceeded per-row or cumulative batch output budgets.
    OutputBudgetExceeded { bytes: usize, limit: usize },
    /// Duplicate `row_index` encountered in input table or previous batch.
    DuplicateRowIndex { row_index: usize },
    /// Preserved artifact/draft binding did not match the batch versions.
    RowBindingMismatch { row_index: usize, detail: String },
}

impl fmt::Display for BatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(err) => write!(f, "{err}"),
            Self::TemplateVersionDrift { expected, actual } => {
                write!(
                    f,
                    "template version drift: expected {expected}, got {actual}"
                )
            }
            Self::DataSourceVersionDrift { expected, actual } => {
                write!(
                    f,
                    "data source version drift: expected {expected}, got {actual}"
                )
            }
            Self::ConfigDrift { expected, actual } => {
                write!(
                    f,
                    "batch configuration drift: expected {expected}, got {actual}"
                )
            }
            Self::RowCountExceeded { rows, limit } => {
                write!(f, "batch row count {rows} exceeds limit {limit}")
            }
            Self::OutputBudgetExceeded { bytes, limit } => {
                write!(
                    f,
                    "batch output budget exceeded: {bytes} bytes > limit {limit}"
                )
            }
            Self::DuplicateRowIndex { row_index } => {
                write!(f, "duplicate row_index {row_index}")
            }
            Self::RowBindingMismatch { row_index, detail } => {
                write!(f, "row {row_index} binding mismatch: {detail}")
            }
        }
    }
}

impl std::error::Error for BatchError {}

impl From<BatchConfigError> for BatchError {
    fn from(err: BatchConfigError) -> Self {
        Self::Config(err)
    }
}

#[derive(Debug, Clone)]
enum TemplateSource {
    Docx(Document),
    Review { paragraph_layout: Vec<String> },
}

// Review properties can contain arbitrary Word elements. Only copy the direct
// layout properties understood by pagination, never unrelated nodes, nested
// content or revision metadata. The review model already canonicalizes to w:.
fn accepted_layout_xml(properties: &str) -> Result<String, BatchConfigError> {
    if properties.is_empty() {
        return Ok(String::new());
    }
    let xml = format!(r#"<w:pPr xmlns:w="{WML_NS}">{properties}</w:pPr>"#);
    let parsed = parse_xml("word/document.xml#pPr", &xml)
        .map_err(|err| BatchConfigError::InvalidTemplate(err.to_string()))?;
    let mut layout = String::new();
    for child in parsed
        .root_element()
        .children()
        .filter(roxmltree::Node::is_element)
    {
        let name = child.tag_name().name();
        let attrs: &[&str] = match name {
            "keepNext" | "keepLines" | "pageBreakBefore" | "widowControl" | "kinsoku" | "jc" => {
                &["val"]
            }
            "spacing" => &["before", "after", "line", "lineRule"],
            "ind" => &["left", "start", "right", "end", "firstLine", "hanging"],
            _ => continue,
        };
        if layout.is_empty() {
            layout.push_str("<w:pPr>");
        }
        layout.push_str("<w:");
        layout.push_str(name);
        for attr in child.attributes().filter(|a| attrs.contains(&a.name())) {
            layout.push_str(" w:");
            layout.push_str(attr.name());
            layout.push_str("=\"");
            crate::model::push_escaped_attr(&mut layout, attr.value());
            layout.push('"');
        }
        layout.push_str("/>");
    }
    if !layout.is_empty() {
        layout.push_str("</w:pPr>");
    }
    Ok(layout)
}

/// Validated Word template ready for per-recipient generation.
#[derive(Debug, Clone)]
pub struct MailMergeTemplate {
    source: TemplateSource,
    template_sha256: String,
    paragraph_parts: Vec<Vec<TemplatePart>>,
}

impl MailMergeTemplate {
    /// Load and validate an editable B01 DOCX template package.
    pub fn from_docx_bytes(bytes: &[u8]) -> Result<Self, BatchConfigError> {
        let document = Document::open(bytes)
            .map_err(|err| BatchConfigError::InvalidTemplate(err.to_string()))?;
        if !document.is_editable() {
            return Err(BatchConfigError::InvalidTemplate(
                "DOCX template is read-only".to_string(),
            ));
        }
        let template_sha256 = sha256_hex(bytes);
        let paragraphs = document
            .paragraphs()
            .ok_or_else(|| BatchConfigError::InvalidTemplate("missing body model".to_string()))?;
        let mut paragraph_parts = Vec::with_capacity(paragraphs.len());
        for paragraph in paragraphs {
            let parts =
                parse_template(&paragraph.text()).map_err(BatchConfigError::MalformedTemplate)?;
            paragraph_parts.push(parts);
        }
        Ok(Self {
            source: TemplateSource::Docx(document),
            template_sha256,
            paragraph_parts,
        })
    }

    /// Load and validate a B04 [`ReviewDocument`] template.
    ///
    /// The template digest binds the canonical OOXML fragments (including
    /// pending revisions/comments so any template change triggers drift
    /// detection). When generating per-recipient outputs, revisions and
    /// comments are accepted/stripped on an isolated clone before merge and
    /// `CleanCopy` PDF export, so hidden markup can never leak.
    pub fn from_review_document(review: &ReviewDocument) -> Result<Self, BatchConfigError> {
        let fragments = review
            .to_ooxml_fragments()
            .map_err(|err| BatchConfigError::InvalidTemplate(err.to_string()))?;
        let mut hash_input = Vec::new();
        push_lp_str(&mut hash_input, &fragments.document_xml);
        push_lp_str(&mut hash_input, &fragments.comments_xml);
        push_lp_str(&mut hash_input, &fragments.comments_extended_xml);
        let template_sha256 = sha256_hex(&hash_input);

        let mut accepted = review.clone();
        accepted.accept_all();
        let mut paragraph_layout = Vec::with_capacity(accepted.paragraph_count());
        let mut paragraph_parts = Vec::with_capacity(accepted.paragraph_count());
        for idx in 0..accepted.paragraph_count() {
            let text = accepted
                .raw_paragraph_text(idx)
                .map_err(|err| BatchConfigError::InvalidTemplate(err.to_string()))?;
            let parts = parse_template(&text).map_err(BatchConfigError::MalformedTemplate)?;
            let properties = accepted
                .paragraph_properties(idx)
                .map_err(|err| BatchConfigError::InvalidTemplate(err.to_string()))?;
            paragraph_layout.push(accepted_layout_xml(properties)?);
            paragraph_parts.push(parts);
        }
        Ok(Self {
            source: TemplateSource::Review { paragraph_layout },
            template_sha256,
            paragraph_parts,
        })
    }

    /// Deterministic SHA-256 hex digest identifying this exact template version.
    pub fn template_sha256(&self) -> &str {
        &self.template_sha256
    }
}

/// Configuration for one per-recipient generation or retry batch.
#[derive(Debug, Clone)]
pub struct BatchGenerationConfig {
    /// Optional pinned template SHA-256. Any mismatch fails closed with
    /// [`BatchError::TemplateVersionDrift`].
    pub expected_template_sha256: Option<String>,
    /// Optional pinned data-source SHA-256. Any mismatch fails closed with
    /// [`BatchError::DataSourceVersionDrift`].
    pub expected_data_source_sha256: Option<String>,
    /// Required pinned digest of the parsed [`DataTable`] schema and cell
    /// values (computed via [`compute_data_table_content_sha256`]). Prevents
    /// post-parse cell mutation under an unchanged `table.version`.
    pub expected_source_content_sha256: String,
    /// Email draft subject template supporting `{{placeholder}}` syntax.
    pub subject_template: String,
    /// Shared B09 mapping supplying recipient email, field definitions, and
    /// draft body text.
    pub body_mapping: MergeMapping,
    /// PDF export options. `markup_mode` **must** be
    /// [`PdfMarkupMode::CleanCopy`] or generation fails closed.
    pub pdf_options: PdfExportOptions,
    /// Attachments verified and attached to every recipient draft.
    pub common_attachments: Vec<MailMergeAttachmentSpec>,
    /// Optional data-table column holding comma-separated attachment IDs to
    /// resolve from `attachment_catalog`.
    pub attachment_column: Option<String>,
    /// Catalog of per-recipient attachments keyed by attachment ID.
    pub attachment_catalog: BTreeMap<String, MailMergeAttachmentSpec>,
    /// Bounded output limits protecting against unbounded batch generation.
    pub limits: BatchOutputLimits,
}

impl BatchGenerationConfig {
    /// Create a default `CleanCopy` configuration for the given subject
    /// template and body mapping.
    pub fn new(subject_template: impl Into<String>, body_mapping: MergeMapping) -> Self {
        Self {
            expected_template_sha256: None,
            expected_data_source_sha256: None,
            expected_source_content_sha256: String::new(),
            subject_template: subject_template.into(),
            body_mapping,
            pdf_options: PdfExportOptions::default(),
            common_attachments: Vec::new(),
            attachment_column: None,
            attachment_catalog: BTreeMap::new(),
            limits: BatchOutputLimits::default(),
        }
    }
}

/// Generate one independent DOCX, one `CleanCopy` PDF, and one editable draft
/// per row in `table`.
///
/// Any row whose entry in `existing_drafts` is user-modified or fails its
/// `content_sha256` integrity check is reported as
/// [`BatchRowStatus::SkippedUserModified`] and `existing_drafts` is never
/// mutated.
pub fn generate_batch(
    template: &MailMergeTemplate,
    table: &DataTable,
    config: &BatchGenerationConfig,
    existing_drafts: &BTreeMap<usize, MailMergeDraft>,
) -> Result<MailMergeBatchResult, BatchError> {
    let (subject_parts, source_content_sha256) = validate_batch_inputs(template, table, config)?;
    let table_row_ids: BTreeSet<usize> = table.rows.iter().map(|r| r.row_index).collect();
    for key in existing_drafts.keys() {
        if !table_row_ids.contains(key) {
            return Err(BatchError::RowBindingMismatch {
                row_index: *key,
                detail: "existing draft key is absent from data table".to_string(),
            });
        }
    }
    let config_sha256 = compute_config_sha256(template, config);
    let previews = config.body_mapping.preview_batch(table);
    let mut rows = Vec::with_capacity(table.rows.len());
    let mut artifact_digests = BTreeMap::new();
    let mut total_output_bytes = 0usize;

    for (row, preview_outcome) in table.rows.iter().zip(previews) {
        if let Some(existing) = existing_drafts.get(&row.row_index) {
            if existing.row_index != row.row_index {
                return Err(BatchError::RowBindingMismatch {
                    row_index: row.row_index,
                    detail: format!(
                        "existing draft keyed at row {} carries row_index {}",
                        row.row_index, existing.row_index
                    ),
                });
            }
            if existing.template_sha256 != template.template_sha256 {
                return Err(BatchError::RowBindingMismatch {
                    row_index: row.row_index,
                    detail: format!(
                        "existing draft template_sha256 mismatch: expected {}, got {}",
                        template.template_sha256, existing.template_sha256
                    ),
                });
            }
            if existing.data_source_sha256 != table.version.as_str() {
                return Err(BatchError::RowBindingMismatch {
                    row_index: row.row_index,
                    detail: format!(
                        "existing draft data_source_sha256 mismatch: expected {}, got {}",
                        table.version.as_str(),
                        existing.data_source_sha256
                    ),
                });
            }
            if existing.source_content_sha256 != source_content_sha256 {
                return Err(BatchError::RowBindingMismatch {
                    row_index: row.row_index,
                    detail: format!(
                        "existing draft source_content_sha256 mismatch: expected {source_content_sha256}, got {}",
                        existing.source_content_sha256
                    ),
                });
            }
            if existing.config_sha256 != config_sha256 {
                return Err(BatchError::RowBindingMismatch {
                    row_index: row.row_index,
                    detail: format!(
                        "existing draft config_sha256 mismatch: expected {config_sha256}, got {}",
                        existing.config_sha256
                    ),
                });
            }
            let row_email = match &preview_outcome {
                PreviewOutcome::Preview(preview) => preview.recipient.clone(),
                PreviewOutcome::Blocked { .. } => table
                    .header_index(config.body_mapping.recipient_column())
                    .and_then(|col_idx| row.cells.get(col_idx))
                    .and_then(|cell| cell.display_text())
                    .ok_or_else(|| BatchError::RowBindingMismatch {
                        row_index: row.row_index,
                        detail: "cannot resolve row recipient email to verify existing draft"
                            .to_string(),
                    })?,
            };
            if !existing.recipient_email.eq_ignore_ascii_case(&row_email) {
                return Err(BatchError::RowBindingMismatch {
                    row_index: row.row_index,
                    detail: format!(
                        "existing draft recipient_email {:?} does not match row {:?}",
                        existing.recipient_email, row_email
                    ),
                });
            }
            if existing.attachments.len() > config.limits.max_attachments_per_row {
                return Err(BatchError::OutputBudgetExceeded {
                    bytes: existing.attachments.len(),
                    limit: config.limits.max_attachments_per_row,
                });
            }
            if existing.is_protected_from_overwrite() {
                let mut errors = Vec::new();
                if !existing.user_modified {
                    errors.push(BatchRowError::CorruptedOrTamperedDraft {
                        row_index: row.row_index,
                    });
                }
                rows.push(BatchRowResult {
                    row_index: row.row_index,
                    status: BatchRowStatus::SkippedUserModified,
                    attempt: 1,
                    item: None,
                    errors,
                });
                continue;
            }
        }
        let row_result = generate_single_row(
            template,
            table,
            config,
            &source_content_sha256,
            &config_sha256,
            &subject_parts,
            row,
            preview_outcome,
            1,
            total_output_bytes,
        );
        if let Some(item) = &row_result.item {
            artifact_digests.insert(row.row_index, compute_item_artifact_digest(item));
            total_output_bytes = total_output_bytes.saturating_add(item_byte_size(item));
        }
        rows.push(row_result);
    }

    let batch_state_sha256 = compute_batch_state_sha256(
        &template.template_sha256,
        table.version.as_str(),
        &source_content_sha256,
        &config_sha256,
        &rows,
    );
    Ok(MailMergeBatchResult {
        template_sha256: template.template_sha256.clone(),
        data_source_sha256: table.version.as_str().to_string(),
        source_content_sha256,
        config_sha256,
        artifact_digests,
        batch_state_sha256,
        rows,
        total_output_bytes,
    })
}

/// Surgically retry **only** `Failed` rows from `previous`.
///
/// Rows that previously succeeded or were user-modified/tampered are preserved
/// bit-for-bit without regeneration or duplication. Template, data-source,
/// source-content, and configuration digests must match `previous`, and
/// `previous.rows` must cover the exact same row set as `table.rows` (no
/// absent or orphan rows), or the call fails closed before any work.
pub fn retry_failed_rows(
    previous: &MailMergeBatchResult,
    template: &MailMergeTemplate,
    table: &DataTable,
    config: &BatchGenerationConfig,
) -> Result<MailMergeBatchResult, BatchError> {
    if previous.template_sha256 != template.template_sha256 {
        return Err(BatchError::TemplateVersionDrift {
            expected: previous.template_sha256.clone(),
            actual: template.template_sha256.clone(),
        });
    }
    if previous.data_source_sha256 != table.version.as_str() {
        return Err(BatchError::DataSourceVersionDrift {
            expected: previous.data_source_sha256.clone(),
            actual: table.version.as_str().to_string(),
        });
    }
    let (subject_parts, source_content_sha256) = validate_batch_inputs(template, table, config)?;
    if previous.source_content_sha256 != source_content_sha256 {
        return Err(BatchError::DataSourceVersionDrift {
            expected: previous.source_content_sha256.clone(),
            actual: source_content_sha256,
        });
    }
    let config_sha256 = compute_config_sha256(template, config);
    if previous.config_sha256 != config_sha256 {
        return Err(BatchError::ConfigDrift {
            expected: previous.config_sha256.clone(),
            actual: config_sha256,
        });
    }
    let table_by_row: BTreeMap<usize, &crate::mail_merge::DataRow> =
        table.rows.iter().map(|row| (row.row_index, row)).collect();

    let mut previous_by_row: BTreeMap<usize, &BatchRowResult> = BTreeMap::new();
    for prev in &previous.rows {
        if previous_by_row.insert(prev.row_index, prev).is_some() {
            return Err(BatchError::DuplicateRowIndex {
                row_index: prev.row_index,
            });
        }
        if !table_by_row.contains_key(&prev.row_index) {
            return Err(BatchError::RowBindingMismatch {
                row_index: prev.row_index,
                detail: "previous batch contains orphan row absent from data table".to_string(),
            });
        }
    }
    for row in &table.rows {
        if !previous_by_row.contains_key(&row.row_index) {
            return Err(BatchError::RowBindingMismatch {
                row_index: row.row_index,
                detail: "table row is absent from previous batch".to_string(),
            });
        }
    }

    for &row_index in previous.artifact_digests.keys() {
        if !previous_by_row.contains_key(&row_index) {
            return Err(BatchError::RowBindingMismatch {
                row_index,
                detail: "artifact manifest contains an orphan row".to_string(),
            });
        }
    }

    let expected_batch_state = compute_batch_state_sha256(
        &previous.template_sha256,
        &previous.data_source_sha256,
        &previous.source_content_sha256,
        &previous.config_sha256,
        &previous.rows,
    );
    if previous.batch_state_sha256 != expected_batch_state {
        return Err(BatchError::RowBindingMismatch {
            row_index: 0,
            detail: "previous batch state integrity digest mismatch".to_string(),
        });
    }

    let previews = config.body_mapping.preview_batch(table);
    let preview_by_row: BTreeMap<usize, &PreviewOutcome> = table
        .rows
        .iter()
        .zip(previews.iter())
        .map(|(row, outcome)| (row.row_index, outcome))
        .collect();

    let mut total_output_bytes = 0usize;
    let mut artifact_digests = BTreeMap::new();
    // Verify and budget preserved rows upfront before regenerating any failed row.
    for prev in &previous.rows {
        if prev.status == BatchRowStatus::Failed {
            if prev.item.is_some() {
                return Err(BatchError::RowBindingMismatch {
                    row_index: prev.row_index,
                    detail: "failed row must not carry a generated item".to_string(),
                });
            }
            if previous.artifact_digests.contains_key(&prev.row_index) {
                return Err(BatchError::RowBindingMismatch {
                    row_index: prev.row_index,
                    detail: "failed row must not carry an artifact manifest digest".to_string(),
                });
            }
            continue;
        }
        let is_succeeded = matches!(
            prev.status,
            BatchRowStatus::Generated | BatchRowStatus::SkippedAlreadySucceeded
        );
        if is_succeeded && prev.item.is_none() {
            return Err(BatchError::RowBindingMismatch {
                row_index: prev.row_index,
                detail: "succeeded row is missing generated item".to_string(),
            });
        }
        if prev.status == BatchRowStatus::SkippedUserModified
            && prev.item.is_none()
            && previous.artifact_digests.contains_key(&prev.row_index)
        {
            return Err(BatchError::RowBindingMismatch {
                row_index: prev.row_index,
                detail: "skipped user-modified row with no item must not carry an artifact manifest digest".to_string(),
            });
        }
        let preview = preview_by_row
            .get(&prev.row_index)
            .copied()
            .ok_or_else(|| BatchError::RowBindingMismatch {
                row_index: prev.row_index,
                detail: "preserved row preview is missing".to_string(),
            })?;
        let preview_data = match preview {
            PreviewOutcome::Preview(data) => data,
            PreviewOutcome::Blocked { .. } => {
                return Err(BatchError::RowBindingMismatch {
                    row_index: prev.row_index,
                    detail: "preserved row preview is blocked".to_string(),
                });
            }
        };
        if let Some(item) = &prev.item {
            let row = table_by_row.get(&prev.row_index).ok_or_else(|| {
                BatchError::RowBindingMismatch {
                    row_index: prev.row_index,
                    detail: "orphan preserved row".to_string(),
                }
            })?;
            verify_item_binding(
                item,
                &template.template_sha256,
                table.version.as_str(),
                &source_content_sha256,
                &config_sha256,
                prev.row_index,
                table,
                row,
                config,
                &subject_parts,
                preview_data,
                previous
                    .artifact_digests
                    .get(&prev.row_index)
                    .map(String::as_str),
            )?;
            let row_bytes = item_byte_size(item);
            if row_bytes > config.limits.max_artifact_bytes_per_row {
                return Err(BatchError::OutputBudgetExceeded {
                    bytes: row_bytes,
                    limit: config.limits.max_artifact_bytes_per_row,
                });
            }
            let next_total = total_output_bytes.checked_add(row_bytes).ok_or(
                BatchError::OutputBudgetExceeded {
                    bytes: usize::MAX,
                    limit: config.limits.max_total_batch_bytes,
                },
            )?;
            if next_total > config.limits.max_total_batch_bytes {
                return Err(BatchError::OutputBudgetExceeded {
                    bytes: next_total,
                    limit: config.limits.max_total_batch_bytes,
                });
            }
            total_output_bytes = next_total;
            artifact_digests.insert(prev.row_index, compute_item_artifact_digest(item));
        }
    }

    let mut rows = Vec::with_capacity(table.rows.len());

    for (row, preview_outcome) in table.rows.iter().zip(previews) {
        let prev =
            previous_by_row
                .get(&row.row_index)
                .ok_or_else(|| BatchError::RowBindingMismatch {
                    row_index: row.row_index,
                    detail: "table row is absent from previous batch".to_string(),
                })?;
        if let Some(item) = &prev.item {
            if item.draft.is_protected_from_overwrite() {
                let mut errors = Vec::new();
                if !item.draft.user_modified {
                    errors.push(BatchRowError::CorruptedOrTamperedDraft {
                        row_index: row.row_index,
                    });
                }
                rows.push(BatchRowResult {
                    row_index: row.row_index,
                    status: BatchRowStatus::SkippedUserModified,
                    attempt: prev.attempt,
                    item: Some(item.clone()),
                    errors,
                });
                continue;
            }
        }
        match prev.status {
            BatchRowStatus::Generated | BatchRowStatus::SkippedAlreadySucceeded => {
                rows.push(BatchRowResult {
                    row_index: row.row_index,
                    status: BatchRowStatus::SkippedAlreadySucceeded,
                    attempt: prev.attempt,
                    item: prev.item.clone(),
                    errors: Vec::new(),
                });
            }
            BatchRowStatus::SkippedUserModified => {
                rows.push(BatchRowResult {
                    row_index: row.row_index,
                    status: BatchRowStatus::SkippedUserModified,
                    attempt: prev.attempt,
                    item: prev.item.clone(),
                    errors: prev.errors.clone(),
                });
            }
            BatchRowStatus::Failed => {
                let next_attempt = prev.attempt.saturating_add(1);
                let retried = generate_single_row(
                    template,
                    table,
                    config,
                    &source_content_sha256,
                    &config_sha256,
                    &subject_parts,
                    row,
                    preview_outcome,
                    next_attempt,
                    total_output_bytes,
                );
                if let Some(item) = &retried.item {
                    artifact_digests.insert(row.row_index, compute_item_artifact_digest(item));
                    total_output_bytes = total_output_bytes.saturating_add(item_byte_size(item));
                }
                rows.push(retried);
            }
        }
    }

    let batch_state_sha256 = compute_batch_state_sha256(
        &template.template_sha256,
        table.version.as_str(),
        &source_content_sha256,
        &config_sha256,
        &rows,
    );
    Ok(MailMergeBatchResult {
        template_sha256: template.template_sha256.clone(),
        data_source_sha256: table.version.as_str().to_string(),
        source_content_sha256,
        config_sha256,
        artifact_digests,
        batch_state_sha256,
        rows,
        total_output_bytes,
    })
}

fn validate_batch_inputs(
    template: &MailMergeTemplate,
    table: &DataTable,
    config: &BatchGenerationConfig,
) -> Result<(Vec<TemplatePart>, String), BatchError> {
    if !matches!(config.pdf_options.markup_mode, PdfMarkupMode::CleanCopy) {
        return Err(BatchConfigError::MarkupModeNotAllowed.into());
    }
    if let Some(expected) = &config.expected_template_sha256 {
        if template.template_sha256 != *expected {
            return Err(BatchError::TemplateVersionDrift {
                expected: expected.clone(),
                actual: template.template_sha256.clone(),
            });
        }
    }
    if let Some(expected) = &config.expected_data_source_sha256 {
        if table.version.as_str() != expected {
            return Err(BatchError::DataSourceVersionDrift {
                expected: expected.clone(),
                actual: table.version.as_str().to_string(),
            });
        }
    }
    if table.rows.len() > config.limits.max_rows {
        return Err(BatchError::RowCountExceeded {
            rows: table.rows.len(),
            limit: config.limits.max_rows,
        });
    }
    let mut seen_rows = BTreeSet::new();
    for row in &table.rows {
        if !seen_rows.insert(row.row_index) {
            return Err(BatchError::DuplicateRowIndex {
                row_index: row.row_index,
            });
        }
    }
    let subject_parts =
        parse_template(&config.subject_template).map_err(BatchConfigError::MalformedTemplate)?;
    let source_content_sha256 = compute_source_content_sha256(table);
    if config.expected_source_content_sha256 != source_content_sha256 {
        return Err(BatchError::DataSourceVersionDrift {
            expected: config.expected_source_content_sha256.clone(),
            actual: source_content_sha256,
        });
    }
    Ok((subject_parts, source_content_sha256))
}

#[allow(clippy::too_many_arguments)]
fn generate_single_row(
    template: &MailMergeTemplate,
    table: &DataTable,
    config: &BatchGenerationConfig,
    source_content_sha256: &str,
    config_sha256: &str,
    subject_parts: &[TemplatePart],
    row: &crate::mail_merge::DataRow,
    preview_outcome: PreviewOutcome,
    attempt: u32,
    used_batch_bytes: usize,
) -> BatchRowResult {
    let preview = match preview_outcome {
        PreviewOutcome::Preview(preview) => preview,
        PreviewOutcome::Blocked { diagnostics, .. } => {
            return BatchRowResult {
                row_index: row.row_index,
                status: BatchRowStatus::Failed,
                attempt,
                item: None,
                errors: diagnostics
                    .into_iter()
                    .map(BatchRowError::PreviewDiagnostic)
                    .collect(),
            };
        }
    };

    // Double-check recipient email binding directly against the raw row cell.
    if let Some(col_idx) = table.header_index(config.body_mapping.recipient_column()) {
        if let Some(raw_email) = row.cells.get(col_idx).and_then(|c| c.display_text()) {
            if raw_email != preview.recipient {
                return failed_row(
                    row.row_index,
                    attempt,
                    BatchRowError::EmailMismatch {
                        expected: preview.recipient,
                        actual: raw_email,
                    },
                );
            }
        }
    }

    let remaining_batch_bytes = config
        .limits
        .max_total_batch_bytes
        .saturating_sub(used_batch_bytes);
    let effective_row_limit = config
        .limits
        .max_artifact_bytes_per_row
        .min(remaining_batch_bytes);
    if used_batch_bytes >= config.limits.max_total_batch_bytes {
        return failed_row(
            row.row_index,
            attempt,
            BatchRowError::OutputBudgetExceeded {
                bytes: used_batch_bytes,
                limit: config.limits.max_total_batch_bytes,
            },
        );
    }
    if preview.rendered.len() > effective_row_limit {
        let limit = if preview.rendered.len() > config.limits.max_artifact_bytes_per_row {
            config.limits.max_artifact_bytes_per_row
        } else {
            config.limits.max_total_batch_bytes
        };
        let bytes = if limit == config.limits.max_artifact_bytes_per_row {
            preview.rendered.len()
        } else {
            used_batch_bytes.saturating_add(preview.rendered.len())
        };
        return failed_row(
            row.row_index,
            attempt,
            BatchRowError::OutputBudgetExceeded { bytes, limit },
        );
    }
    let subject_max_bytes = effective_row_limit.saturating_sub(preview.rendered.len());

    let mut errors = Vec::new();
    let subject = match render_single_pass(subject_parts, &preview.fields, subject_max_bytes) {
        Ok(rendered) => {
            if let Err(err) = validate_subject_line(&rendered) {
                errors.push(BatchRowError::SubjectRenderError {
                    detail: err.to_string(),
                });
                String::new()
            } else {
                rendered
            }
        }
        Err(RenderSinglePassError::MissingField(placeholder)) => {
            errors.push(BatchRowError::MissingMergeField { placeholder });
            String::new()
        }
        Err(RenderSinglePassError::BudgetExceeded { bytes, .. }) => {
            let row_text_bytes = bytes.saturating_add(preview.rendered.len());
            let (reported_bytes, reported_limit) =
                if row_text_bytes > config.limits.max_artifact_bytes_per_row {
                    (row_text_bytes, config.limits.max_artifact_bytes_per_row)
                } else {
                    (
                        used_batch_bytes.saturating_add(row_text_bytes),
                        config.limits.max_total_batch_bytes,
                    )
                };
            return failed_row(
                row.row_index,
                attempt,
                BatchRowError::OutputBudgetExceeded {
                    bytes: reported_bytes,
                    limit: reported_limit,
                },
            );
        }
    };

    let attachments = match resolve_row_attachments(table, row, config) {
        Ok(list) => list,
        Err(err) => {
            errors.push(err);
            Vec::new()
        }
    };

    for parts in &template.paragraph_parts {
        for part in parts {
            if let TemplatePart::Placeholder(name) = part {
                if !preview.fields.contains_key(name.as_str()) {
                    let err = BatchRowError::MissingMergeField {
                        placeholder: name.clone(),
                    };
                    if !errors.contains(&err) {
                        errors.push(err);
                    }
                }
            }
        }
    }

    if !errors.is_empty() {
        return BatchRowResult {
            row_index: row.row_index,
            status: BatchRowStatus::Failed,
            attempt,
            item: None,
            errors,
        };
    }

    let draft_text_bytes = subject.len().saturating_add(preview.rendered.len());
    if draft_text_bytes > config.limits.max_artifact_bytes_per_row {
        return failed_row(
            row.row_index,
            attempt,
            BatchRowError::OutputBudgetExceeded {
                bytes: draft_text_bytes,
                limit: config.limits.max_artifact_bytes_per_row,
            },
        );
    }
    if draft_text_bytes > remaining_batch_bytes {
        return failed_row(
            row.row_index,
            attempt,
            BatchRowError::OutputBudgetExceeded {
                bytes: used_batch_bytes.saturating_add(draft_text_bytes),
                limit: config.limits.max_total_batch_bytes,
            },
        );
    }

    let (docx_bytes, pdf_bytes) =
        match render_docx_and_clean_pdf(template, &preview.fields, &config.pdf_options) {
            Ok(pair) => pair,
            Err(err) => return failed_row(row.row_index, attempt, err),
        };

    let docx = GeneratedArtifact::from_bytes(docx_bytes);
    let pdf = GeneratedArtifact::from_bytes(pdf_bytes);
    let mut draft = MailMergeDraft {
        recipient_email: preview.recipient.clone(),
        subject,
        body_text: preview.rendered,
        attachments,
        template_sha256: template.template_sha256.clone(),
        data_source_sha256: table.version.as_str().to_string(),
        source_content_sha256: source_content_sha256.to_string(),
        config_sha256: config_sha256.to_string(),
        row_index: row.row_index,
        draft_version: 1,
        content_sha256: String::new(),
        user_modified: false,
    };
    draft.content_sha256 = draft.compute_content_sha256();

    let item = GeneratedRecipientItem {
        row_index: row.row_index,
        recipient_email: preview.recipient,
        template_sha256: template.template_sha256.clone(),
        data_source_sha256: table.version.as_str().to_string(),
        docx,
        pdf,
        draft,
    };

    let row_bytes = item_byte_size(&item);
    if row_bytes > config.limits.max_artifact_bytes_per_row {
        return failed_row(
            row.row_index,
            attempt,
            BatchRowError::OutputBudgetExceeded {
                bytes: row_bytes,
                limit: config.limits.max_artifact_bytes_per_row,
            },
        );
    }
    let next_total = match used_batch_bytes.checked_add(row_bytes) {
        Some(total) => total,
        None => {
            return failed_row(
                row.row_index,
                attempt,
                BatchRowError::OutputBudgetExceeded {
                    bytes: usize::MAX,
                    limit: config.limits.max_total_batch_bytes,
                },
            );
        }
    };
    if next_total > config.limits.max_total_batch_bytes {
        return failed_row(
            row.row_index,
            attempt,
            BatchRowError::OutputBudgetExceeded {
                bytes: next_total,
                limit: config.limits.max_total_batch_bytes,
            },
        );
    }

    BatchRowResult {
        row_index: row.row_index,
        status: BatchRowStatus::Generated,
        attempt,
        item: Some(item),
        errors: Vec::new(),
    }
}

fn failed_row(row_index: usize, attempt: u32, err: BatchRowError) -> BatchRowResult {
    BatchRowResult {
        row_index,
        status: BatchRowStatus::Failed,
        attempt,
        item: None,
        errors: vec![err],
    }
}

fn render_docx_and_clean_pdf(
    template: &MailMergeTemplate,
    fields: &BTreeMap<String, String>,
    pdf_options: &PdfExportOptions,
) -> Result<(Vec<u8>, Vec<u8>), BatchRowError> {
    let mut clean_pdf_options = pdf_options.clone();
    clean_pdf_options.markup_mode = PdfMarkupMode::CleanCopy;
    let max_doc_xml_bytes = crate::Limits::default().max_document_xml_bytes;
    let mut remaining_doc_bytes = max_doc_xml_bytes;

    let (docx_bytes, doc) = match &template.source {
        TemplateSource::Docx(base_doc) => {
            let mut doc = base_doc.clone();
            let para_count = doc.paragraphs().map_or(0, <[crate::Paragraph]>::len);
            for p_idx in 0..para_count {
                let Some(para) = doc.paragraphs().and_then(|p| p.get(p_idx)) else {
                    break;
                };
                let para_text = para.text();
                if !para_text.contains("{{") {
                    remaining_doc_bytes = remaining_doc_bytes.saturating_sub(para_text.len());
                    continue;
                }
                let expected_parts = template.paragraph_parts.get(p_idx).ok_or_else(|| {
                    BatchRowError::TemplateRenderError {
                        detail: format!("paragraph {p_idx} missing parsed template"),
                    }
                })?;
                let runs = para.runs();
                // Keep individual runs whenever possible. Word can split a placeholder
                // anywhere, including between the two opening braces. Retry only across
                // adjacent runs with byte-identical properties, as in set_paragraph_text.
                let groups = parse_run_groups(runs.chunks(1), expected_parts)
                    .or_else(|| {
                        parse_run_groups(
                            runs.chunk_by(|a, b| a.rpr_raw == b.rpr_raw),
                            expected_parts,
                        )
                    })
                    .ok_or_else(|| BatchRowError::TemplateRenderError {
                        detail: crate::EditError::MixedRunStyles { paragraph: p_idx }.to_string(),
                    })?;

                let whole_paragraph = groups.len() == 1;
                for group in groups {
                    match group.parts.as_slice() {
                        [] => continue,
                        [TemplatePart::Literal(text)] => {
                            remaining_doc_bytes = remaining_doc_bytes.saturating_sub(text.len());
                            continue;
                        }
                        _ => {}
                    }
                    let merged = render_single_pass(&group.parts, fields, remaining_doc_bytes)
                        .map_err(|err| err.into_row_error(max_doc_xml_bytes))?;
                    remaining_doc_bytes = remaining_doc_bytes.saturating_sub(merged.len());
                    let edit = if whole_paragraph {
                        doc.set_paragraph_text(p_idx, &merged)
                    } else {
                        // Retain run indices and raw properties for the other groups.
                        group.runs.enumerate().try_for_each(|(offset, r_idx)| {
                            let text = if offset == 0 { merged.as_str() } else { "" };
                            doc.set_run_text(p_idx, r_idx, text)
                        })
                    };
                    edit.map_err(|err| BatchRowError::TemplateRenderError {
                        detail: err.to_string(),
                    })?;
                }
            }
            let docx_bytes = doc
                .save()
                .map_err(|err| BatchRowError::TemplateRenderError {
                    detail: err.to_string(),
                })?;
            (docx_bytes, doc)
        }
        TemplateSource::Review { paragraph_layout } => {
            let mut merged_paragraphs = Vec::with_capacity(paragraph_layout.len());
            for (p_idx, layout) in paragraph_layout.iter().enumerate() {
                let parts = template.paragraph_parts.get(p_idx).ok_or_else(|| {
                    BatchRowError::TemplateRenderError {
                        detail: format!("paragraph {p_idx} missing parsed template"),
                    }
                })?;
                remaining_doc_bytes =
                    remaining_doc_bytes
                        .checked_sub(layout.len())
                        .ok_or_else(|| BatchRowError::OutputBudgetExceeded {
                            bytes: (max_doc_xml_bytes - remaining_doc_bytes)
                                .saturating_add(layout.len()),
                            limit: max_doc_xml_bytes,
                        })?;
                let merged = render_single_pass(parts, fields, remaining_doc_bytes)
                    .map_err(|err| err.into_row_error(max_doc_xml_bytes))?;
                remaining_doc_bytes = remaining_doc_bytes.saturating_sub(merged.len());
                merged_paragraphs.push((merged, layout.as_str()));
            }
            let docx_bytes = build_minimal_docx(&merged_paragraphs, max_doc_xml_bytes)?;
            // Paginate the exact clean copy, including accepted paragraph
            // formatting and normalized breaks, before applying page ranges.
            let doc =
                Document::open(&docx_bytes).map_err(|err| BatchRowError::TemplateRenderError {
                    detail: err.to_string(),
                })?;
            (docx_bytes, doc)
        }
    };
    let pdf_result = export_document_pdf(&doc, &clean_pdf_options).map_err(|err| {
        BatchRowError::PdfExportError {
            detail: err.to_string(),
        }
    })?;
    Ok((docx_bytes, pdf_result.bytes))
}

enum RenderSinglePassError {
    MissingField(String),
    BudgetExceeded { bytes: usize, limit: usize },
}

impl RenderSinglePassError {
    fn into_row_error(self, full_limit: usize) -> BatchRowError {
        match self {
            Self::MissingField(placeholder) => BatchRowError::MissingMergeField { placeholder },
            Self::BudgetExceeded { bytes, limit } => {
                let used = full_limit.saturating_sub(limit);
                BatchRowError::OutputBudgetExceeded {
                    bytes: used.saturating_add(bytes),
                    limit: full_limit,
                }
            }
        }
    }
}

struct RunGroup {
    runs: std::ops::Range<usize>,
    parts: Vec<TemplatePart>,
}

fn parse_run_groups<'a>(
    groups: impl Iterator<Item = &'a [crate::Run]>,
    expected_parts: &[TemplatePart],
) -> Option<Vec<RunGroup>> {
    let mut parsed = Vec::new();
    let mut flattened = Vec::new();
    let mut start = 0;
    for group in groups {
        let text: String = group.iter().map(crate::Run::text).collect();
        let parts = parse_template(&text).ok()?;
        flattened.extend(parts.iter().cloned());
        let end = start + group.len();
        parsed.push(RunGroup {
            runs: start..end,
            parts,
        });
        start = end;
    }
    // Two separately valid literals can still hide a split opening delimiter.
    (coalesce_template_parts(flattened) == expected_parts).then_some(parsed)
}

fn coalesce_template_parts(parts: impl IntoIterator<Item = TemplatePart>) -> Vec<TemplatePart> {
    let mut out: Vec<TemplatePart> = Vec::new();
    for part in parts {
        match part {
            TemplatePart::Literal(text) => {
                if text.is_empty() {
                    continue;
                }
                if let Some(TemplatePart::Literal(prev)) = out.last_mut() {
                    prev.push_str(&text);
                } else {
                    out.push(TemplatePart::Literal(text));
                }
            }
            placeholder @ TemplatePart::Placeholder(_) => out.push(placeholder),
        }
    }
    out
}

fn render_single_pass(
    parts: &[TemplatePart],
    fields: &BTreeMap<String, String>,
    max_bytes: usize,
) -> Result<String, RenderSinglePassError> {
    let mut exact_len = 0usize;
    for part in parts {
        let piece_len = match part {
            TemplatePart::Literal(text) => text.len(),
            TemplatePart::Placeholder(name) => fields
                .get(name.as_str())
                .ok_or_else(|| RenderSinglePassError::MissingField(name.clone()))?
                .len(),
        };
        exact_len =
            exact_len
                .checked_add(piece_len)
                .ok_or(RenderSinglePassError::BudgetExceeded {
                    bytes: usize::MAX,
                    limit: max_bytes,
                })?;
        if exact_len > max_bytes {
            return Err(RenderSinglePassError::BudgetExceeded {
                bytes: exact_len,
                limit: max_bytes,
            });
        }
    }
    let mut out = String::with_capacity(exact_len);
    for part in parts {
        match part {
            TemplatePart::Literal(text) => out.push_str(text),
            TemplatePart::Placeholder(name) => {
                if let Some(value) = fields.get(name.as_str()) {
                    out.push_str(value);
                }
            }
        }
    }
    Ok(out)
}

fn resolve_row_attachments(
    table: &DataTable,
    row: &crate::mail_merge::DataRow,
    config: &BatchGenerationConfig,
) -> Result<Vec<MailMergeAttachment>, BatchRowError> {
    let mut resolved = Vec::new();
    let mut seen_names = BTreeSet::new();

    for spec in &config.common_attachments {
        let attachment = spec.verify()?;
        if !seen_names.insert(attachment.filename.clone()) {
            return Err(BatchRowError::InvalidAttachment {
                detail: format!("duplicate attachment filename {:?}", attachment.filename),
            });
        }
        resolved.push(attachment);
    }

    if let Some(column) = &config.attachment_column {
        let col_idx =
            table
                .header_index(column)
                .ok_or_else(|| BatchRowError::InvalidAttachment {
                    detail: format!("attachment column {column:?} not found in data table"),
                })?;
        if let Some(raw_value) = row.cells.get(col_idx).and_then(|cell| cell.display_text()) {
            for token in raw_value.split(',') {
                let key = token.trim();
                if key.is_empty() {
                    continue;
                }
                let spec = config.attachment_catalog.get(key).ok_or_else(|| {
                    BatchRowError::InvalidAttachment {
                        detail: format!("unknown attachment reference {key:?}"),
                    }
                })?;
                let attachment = spec.verify()?;
                if !seen_names.insert(attachment.filename.clone()) {
                    return Err(BatchRowError::InvalidAttachment {
                        detail: format!("duplicate attachment filename {:?}", attachment.filename),
                    });
                }
                resolved.push(attachment);
            }
        }
    }

    if resolved.len() > config.limits.max_attachments_per_row {
        return Err(BatchRowError::InvalidAttachment {
            detail: format!(
                "row attachment count {} exceeds limit {}",
                resolved.len(),
                config.limits.max_attachments_per_row
            ),
        });
    }

    Ok(resolved)
}

#[allow(clippy::too_many_arguments)]
fn verify_item_binding(
    item: &GeneratedRecipientItem,
    expected_template_sha256: &str,
    expected_data_source_sha256: &str,
    expected_source_content_sha256: &str,
    expected_config_sha256: &str,
    expected_row_index: usize,
    table: &DataTable,
    row: &crate::mail_merge::DataRow,
    config: &BatchGenerationConfig,
    subject_parts: &[TemplatePart],
    preview: &crate::mail_merge::RecipientPreview,
    expected_artifact_digest: Option<&str>,
) -> Result<(), BatchError> {
    if item.row_index != expected_row_index
        || item.template_sha256 != expected_template_sha256
        || item.data_source_sha256 != expected_data_source_sha256
    {
        return Err(BatchError::RowBindingMismatch {
            row_index: item.row_index,
            detail: "preserved item provenance does not match batch".to_string(),
        });
    }
    if item.recipient_email != item.draft.recipient_email {
        return Err(BatchError::RowBindingMismatch {
            row_index: item.row_index,
            detail: format!(
                "item recipient_email {:?} does not match draft recipient_email {:?}",
                item.recipient_email, item.draft.recipient_email
            ),
        });
    }
    let col_idx = table
        .header_index(config.body_mapping.recipient_column())
        .ok_or_else(|| BatchError::RowBindingMismatch {
            row_index: item.row_index,
            detail: format!(
                "recipient column {:?} is missing from data table",
                config.body_mapping.recipient_column()
            ),
        })?;
    let row_email = row
        .cells
        .get(col_idx)
        .and_then(|c| c.display_text())
        .ok_or_else(|| BatchError::RowBindingMismatch {
            row_index: item.row_index,
            detail: "recipient email cell is missing from preserved row".to_string(),
        })?;
    if row_email != item.recipient_email {
        return Err(BatchError::RowBindingMismatch {
            row_index: item.row_index,
            detail: format!(
                "preserved recipient_email {:?} does not match table row {:?}",
                item.recipient_email, row_email
            ),
        });
    }
    let actual_docx_sha = sha256_hex(&item.docx.bytes);
    if item.docx.sha256 != actual_docx_sha {
        return Err(BatchError::RowBindingMismatch {
            row_index: item.row_index,
            detail: format!(
                "preserved docx sha256 mismatch: recorded {}, actual {actual_docx_sha}",
                item.docx.sha256
            ),
        });
    }
    let actual_pdf_sha = sha256_hex(&item.pdf.bytes);
    if item.pdf.sha256 != actual_pdf_sha {
        return Err(BatchError::RowBindingMismatch {
            row_index: item.row_index,
            detail: format!(
                "preserved pdf sha256 mismatch: recorded {}, actual {actual_pdf_sha}",
                item.pdf.sha256
            ),
        });
    }
    let actual_artifact_digest = compute_item_artifact_digest(item);
    match expected_artifact_digest {
        Some(expected) if expected == actual_artifact_digest => {}
        Some(_) | None => {
            return Err(BatchError::RowBindingMismatch {
                row_index: item.row_index,
                detail: "preserved artifact manifest digest mismatch".to_string(),
            });
        }
    }
    validate_attachment_list(&item.draft.attachments).map_err(|err| {
        BatchError::RowBindingMismatch {
            row_index: item.row_index,
            detail: err.to_string(),
        }
    })?;
    if item.draft.attachments.len() > config.limits.max_attachments_per_row {
        return Err(BatchError::OutputBudgetExceeded {
            bytes: item.draft.attachments.len(),
            limit: config.limits.max_attachments_per_row,
        });
    }
    item.draft.verify_binding(
        expected_template_sha256,
        expected_data_source_sha256,
        expected_row_index,
    )?;
    if item.draft.source_content_sha256 != expected_source_content_sha256 {
        return Err(BatchError::RowBindingMismatch {
            row_index: item.row_index,
            detail: format!(
                "preserved draft source_content_sha256 mismatch: expected {expected_source_content_sha256}, got {}",
                item.draft.source_content_sha256
            ),
        });
    }
    if item.draft.config_sha256 != expected_config_sha256 {
        return Err(BatchError::RowBindingMismatch {
            row_index: item.row_index,
            detail: format!(
                "preserved draft config_sha256 mismatch: expected {expected_config_sha256}, got {}",
                item.draft.config_sha256
            ),
        });
    }
    if !item.draft.is_protected_from_overwrite() {
        let expected_subject =
            render_single_pass(subject_parts, &preview.fields, item.draft.subject.len()).map_err(
                |err| BatchError::RowBindingMismatch {
                    row_index: item.row_index,
                    detail: format!(
                        "cannot verify preserved subject: {}",
                        err.into_row_error(item.draft.subject.len())
                    ),
                },
            )?;
        if item.draft.subject != expected_subject {
            return Err(BatchError::RowBindingMismatch {
                row_index: item.row_index,
                detail: "preserved draft subject does not match configured subject template"
                    .to_string(),
            });
        }
        if item.draft.body_text != preview.rendered {
            return Err(BatchError::RowBindingMismatch {
                row_index: item.row_index,
                detail: "preserved draft body_text does not match configured body mapping"
                    .to_string(),
            });
        }
        let expected_attachments = resolve_row_attachments(table, row, config).map_err(|err| {
            BatchError::RowBindingMismatch {
                row_index: item.row_index,
                detail: format!("cannot verify preserved attachments: {err}"),
            }
        })?;
        if item.draft.attachments != expected_attachments {
            return Err(BatchError::RowBindingMismatch {
                row_index: item.row_index,
                detail: "preserved draft attachments do not match resolved row attachments"
                    .to_string(),
            });
        }
    }
    Ok(())
}

/// Compute the deterministic SHA-256 content digest over a parsed
/// [`DataTable`]'s metadata, headers, and every row's typed cell values and
/// formula statuses. Callers pass this as
/// [`BatchGenerationConfig::expected_source_content_sha256`] so post-parse cell
/// mutation under an unchanged `table.version` fails closed on initial
/// generation as well as retry.
pub fn compute_data_table_content_sha256(table: &DataTable) -> String {
    compute_source_content_sha256(table)
}

fn compute_source_content_sha256(table: &DataTable) -> String {
    let mut buf = Vec::new();
    push_lp_str(&mut buf, table.format.label());
    push_lp_str(&mut buf, table.encoding.label());
    match &table.sheet {
        Some(sheet) => {
            buf.push(1);
            push_lp_str(&mut buf, sheet);
        }
        None => buf.push(0),
    }
    buf.extend_from_slice(&(table.headers.len() as u64).to_be_bytes());
    for header in &table.headers {
        push_lp_str(&mut buf, header);
    }
    buf.extend_from_slice(&(table.rows.len() as u64).to_be_bytes());
    for row in &table.rows {
        buf.extend_from_slice(&(row.row_index as u64).to_be_bytes());
        buf.extend_from_slice(&(row.cells.len() as u64).to_be_bytes());
        for cell in &row.cells {
            match &cell.value {
                crate::mail_merge::CellValue::Text(s) => {
                    buf.push(1);
                    push_lp_str(&mut buf, s);
                }
                crate::mail_merge::CellValue::Number { raw } => {
                    buf.push(2);
                    push_lp_str(&mut buf, raw);
                }
                crate::mail_merge::CellValue::Boolean(b) => {
                    buf.push(3);
                    buf.push(u8::from(*b));
                }
                crate::mail_merge::CellValue::Date {
                    serial,
                    iso,
                    system,
                } => {
                    buf.push(4);
                    match serial {
                        Some(s) => {
                            buf.push(1);
                            push_lp_str(&mut buf, s);
                        }
                        None => buf.push(0),
                    }
                    push_lp_str(&mut buf, iso);
                    match system {
                        Some(sys) => {
                            buf.push(1);
                            push_lp_str(&mut buf, sys.label());
                        }
                        None => buf.push(0),
                    }
                }
                crate::mail_merge::CellValue::Error(code) => {
                    buf.push(5);
                    push_lp_str(&mut buf, code);
                }
                crate::mail_merge::CellValue::Empty => {
                    buf.push(6);
                }
            }
            match &cell.formula {
                crate::mail_merge::FormulaStatus::Literal => buf.push(1),
                crate::mail_merge::FormulaStatus::ConfirmedValue { formula, value } => {
                    buf.push(2);
                    push_lp_str(&mut buf, formula);
                    push_lp_str(&mut buf, value);
                }
                crate::mail_merge::FormulaStatus::UnconfirmedFormula { formula, reason } => {
                    buf.push(3);
                    push_lp_str(&mut buf, formula);
                    push_lp_str(&mut buf, reason);
                }
                crate::mail_merge::FormulaStatus::FormulaError { formula, code } => {
                    buf.push(4);
                    push_lp_str(&mut buf, formula);
                    push_lp_str(&mut buf, code);
                }
            }
        }
    }
    sha256_hex(&buf)
}

pub(super) fn compute_item_artifact_digest(item: &GeneratedRecipientItem) -> String {
    let mut buf = Vec::new();
    buf.extend_from_slice(&(item.row_index as u64).to_be_bytes());
    push_lp_str(&mut buf, &item.recipient_email);
    push_lp_str(&mut buf, &item.docx.sha256);
    push_lp_str(&mut buf, &item.pdf.sha256);
    sha256_hex(&buf)
}

fn compute_config_sha256(template: &MailMergeTemplate, config: &BatchGenerationConfig) -> String {
    let mut buf = Vec::new();
    push_lp_str(&mut buf, &template.template_sha256);
    push_lp_str(&mut buf, config.body_mapping.recipient_column());
    push_lp_str(&mut buf, config.body_mapping.template());
    buf.extend_from_slice(&(config.body_mapping.fields().len() as u64).to_be_bytes());
    for field in config.body_mapping.fields() {
        push_lp_str(&mut buf, &field.placeholder);
        push_lp_str(&mut buf, &field.column);
        buf.push(u8::from(field.required));
    }
    push_lp_str(&mut buf, &config.subject_template);
    // Bind PDF export options deterministically so layout/title/link/page drift fails closed.
    let pdf_debug = format!(
        "{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}",
        config.pdf_options.markup_mode,
        config.pdf_options.title,
        config.pdf_options.auto_detect_links,
        config.pdf_options.hyperlinks,
        config.pdf_options.page_selection,
        config.pdf_options.section,
        config.pdf_options.layout_config
    );
    push_lp_str(&mut buf, &pdf_debug);
    push_lp_str(&mut buf, &format!("{:?}", config.pdf_options.metrics));
    buf.extend_from_slice(&(config.common_attachments.len() as u64).to_be_bytes());
    for spec in &config.common_attachments {
        push_attachment_spec_digest(&mut buf, spec);
    }
    match &config.attachment_column {
        Some(col) => {
            buf.push(1);
            push_lp_str(&mut buf, col);
        }
        None => buf.push(0),
    }
    buf.extend_from_slice(&(config.attachment_catalog.len() as u64).to_be_bytes());
    for (key, spec) in &config.attachment_catalog {
        push_lp_str(&mut buf, key);
        push_attachment_spec_digest(&mut buf, spec);
    }
    sha256_hex(&buf)
}

fn push_attachment_spec_digest(buf: &mut Vec<u8>, spec: &MailMergeAttachmentSpec) {
    push_lp_str(buf, &spec.filename);
    push_lp_str(buf, &spec.content_type);
    buf.extend_from_slice(&(spec.bytes.len() as u64).to_be_bytes());
    push_lp_str(buf, &sha256_hex(&spec.bytes));
    match &spec.expected_sha256 {
        Some(expected) => {
            buf.push(1);
            push_lp_str(buf, expected);
        }
        None => buf.push(0),
    }
}

pub(super) fn compute_batch_state_sha256(
    template_sha256: &str,
    data_source_sha256: &str,
    source_content_sha256: &str,
    config_sha256: &str,
    rows: &[BatchRowResult],
) -> String {
    let mut buf = Vec::new();
    push_lp_str(&mut buf, template_sha256);
    push_lp_str(&mut buf, data_source_sha256);
    push_lp_str(&mut buf, source_content_sha256);
    push_lp_str(&mut buf, config_sha256);
    buf.extend_from_slice(&(rows.len() as u64).to_be_bytes());
    for row in rows {
        buf.extend_from_slice(&(row.row_index as u64).to_be_bytes());
        let status_tag: u8 = match row.status {
            BatchRowStatus::Generated => 1,
            BatchRowStatus::Failed => 2,
            BatchRowStatus::SkippedUserModified => 3,
            BatchRowStatus::SkippedAlreadySucceeded => 4,
        };
        buf.push(status_tag);
        buf.extend_from_slice(&row.attempt.to_be_bytes());
        match &row.item {
            Some(item) => {
                buf.push(1);
                push_lp_str(&mut buf, &item.recipient_email);
                push_lp_str(&mut buf, &item.docx.sha256);
                push_lp_str(&mut buf, &item.pdf.sha256);
            }
            None => buf.push(0),
        }
    }
    sha256_hex(&buf)
}

pub(super) fn item_byte_size(item: &GeneratedRecipientItem) -> usize {
    let attachment_meta_bytes = item.draft.attachments.iter().fold(0usize, |acc, att| {
        acc.saturating_add(att.filename.len())
            .saturating_add(att.content_type.len())
    });
    item.docx
        .bytes
        .len()
        .saturating_add(item.pdf.bytes.len())
        .saturating_add(item.draft.subject.len())
        .saturating_add(item.draft.body_text.len())
        .saturating_add(attachment_meta_bytes)
}

fn build_minimal_docx(
    paragraphs: &[(impl AsRef<str>, &str)],
    max_document_xml_bytes: usize,
) -> Result<Vec<u8>, BatchRowError> {
    let prefix = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<w:document xmlns:w=\"{WML_NS}\"><w:body>"
    );
    const SUFFIX: &str = "</w:body></w:document>";
    let framing_len = prefix.len().saturating_add(SUFFIX.len());
    if framing_len > max_document_xml_bytes {
        return Err(BatchRowError::OutputBudgetExceeded {
            bytes: framing_len,
            limit: max_document_xml_bytes,
        });
    }
    let body_budget = max_document_xml_bytes - framing_len;
    let mut body = String::new();
    for (para, layout) in paragraphs {
        let projected = body
            .len()
            .saturating_add("<w:p><w:r></w:r></w:p>".len())
            .saturating_add(layout.len());
        if projected > body_budget {
            return Err(BatchRowError::OutputBudgetExceeded {
                bytes: framing_len.saturating_add(projected),
                limit: max_document_xml_bytes,
            });
        }
        body.push_str("<w:p>");
        body.push_str(layout);
        body.push_str("<w:r>");
        let normalized = para.as_ref().replace("\r\n", "\n").replace('\r', "\n");
        let mut segment = String::new();
        for ch in normalized.chars() {
            match ch {
                '\t' => {
                    flush_xml_text_run_bounded(
                        &mut body,
                        &mut segment,
                        body_budget,
                        framing_len,
                        max_document_xml_bytes,
                    )?;
                    if body.len().saturating_add("<w:tab/>".len()) > body_budget {
                        return Err(BatchRowError::OutputBudgetExceeded {
                            bytes: framing_len
                                .saturating_add(body.len())
                                .saturating_add("<w:tab/>".len()),
                            limit: max_document_xml_bytes,
                        });
                    }
                    body.push_str("<w:tab/>");
                }
                '\n' => {
                    flush_xml_text_run_bounded(
                        &mut body,
                        &mut segment,
                        body_budget,
                        framing_len,
                        max_document_xml_bytes,
                    )?;
                    if body.len().saturating_add("<w:br/>".len()) > body_budget {
                        return Err(BatchRowError::OutputBudgetExceeded {
                            bytes: framing_len
                                .saturating_add(body.len())
                                .saturating_add("<w:br/>".len()),
                            limit: max_document_xml_bytes,
                        });
                    }
                    body.push_str("<w:br/>");
                }
                c => segment.push(c),
            }
        }
        flush_xml_text_run_bounded(
            &mut body,
            &mut segment,
            body_budget,
            framing_len,
            max_document_xml_bytes,
        )?;
        if body.len().saturating_add("</w:r></w:p>".len()) > body_budget {
            return Err(BatchRowError::OutputBudgetExceeded {
                bytes: framing_len
                    .saturating_add(body.len())
                    .saturating_add("</w:r></w:p>".len()),
                limit: max_document_xml_bytes,
            });
        }
        body.push_str("</w:r></w:p>");
    }

    let document_xml = format!("{prefix}{body}{SUFFIX}");
    if document_xml.len() > max_document_xml_bytes {
        return Err(BatchRowError::OutputBudgetExceeded {
            bytes: document_xml.len(),
            limit: max_document_xml_bytes,
        });
    }

    const CONTENT_TYPES: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
<Default Extension=\"xml\" ContentType=\"application/xml\"/>\
<Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>\
<Override PartName=\"/word/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml\"/>\
<Override PartName=\"/word/settings.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml\"/>\
</Types>";

    const PACKAGE_RELS: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/>\
</Relationships>";

    const DOC_RELS: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/>\
<Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/settings\" Target=\"settings.xml\"/>\
</Relationships>";

    let styles_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<w:styles xmlns:w=\"{WML_NS}\"/>"
    );
    let settings_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<w:settings xmlns:w=\"{WML_NS}\"/>"
    );

    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        let parts: [(&str, &[u8]); 6] = [
            ("[Content_Types].xml", CONTENT_TYPES.as_bytes()),
            ("_rels/.rels", PACKAGE_RELS.as_bytes()),
            ("word/_rels/document.xml.rels", DOC_RELS.as_bytes()),
            ("word/styles.xml", styles_xml.as_bytes()),
            ("word/settings.xml", settings_xml.as_bytes()),
            ("word/document.xml", document_xml.as_bytes()),
        ];
        for (name, bytes) in parts {
            writer
                .start_file(name, options)
                .map_err(|err| BatchRowError::TemplateRenderError {
                    detail: err.to_string(),
                })?;
            writer
                .write_all(bytes)
                .map_err(|err| BatchRowError::TemplateRenderError {
                    detail: err.to_string(),
                })?;
        }
        writer
            .finish()
            .map_err(|err| BatchRowError::TemplateRenderError {
                detail: err.to_string(),
            })?;
    }
    Ok(cursor.into_inner())
}

fn flush_xml_text_run_bounded(
    body: &mut String,
    segment: &mut String,
    body_budget: usize,
    framing_len: usize,
    max_document_xml_bytes: usize,
) -> Result<(), BatchRowError> {
    if segment.is_empty() {
        return Ok(());
    }
    const OPEN: &str = "<w:t xml:space=\"preserve\">";
    const CLOSE: &str = "</w:t>";
    let mut escaped_len = OPEN.len().saturating_add(CLOSE.len());
    for ch in segment.chars() {
        let add = match ch {
            '&' => 5,
            '<' | '>' => 4,
            other => other.len_utf8(),
        };
        escaped_len = escaped_len.saturating_add(add);
    }
    let projected = body.len().saturating_add(escaped_len);
    if projected > body_budget {
        return Err(BatchRowError::OutputBudgetExceeded {
            bytes: framing_len.saturating_add(projected),
            limit: max_document_xml_bytes,
        });
    }
    body.push_str(OPEN);
    for ch in segment.drain(..) {
        match ch {
            '&' => body.push_str("&amp;"),
            '<' => body.push_str("&lt;"),
            '>' => body.push_str("&gt;"),
            other => body.push(other),
        }
    }
    body.push_str(CLOSE);
    Ok(())
}

pub(super) fn push_lp_str(out: &mut Vec<u8>, value: &str) {
    out.extend_from_slice(&(value.len() as u64).to_be_bytes());
    out.extend_from_slice(value.as_bytes());
}

fn validate_attachment_filename(filename: &str) -> Result<(), BatchConfigError> {
    if filename.is_empty()
        || filename.len() > MAX_FILENAME_BYTES
        || filename != filename.trim()
        || filename == "."
        || filename == ".."
        || filename
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '/' | '\\' | ':'))
    {
        return Err(BatchConfigError::InvalidAttachment(format!(
            "unsafe attachment filename {filename:?}"
        )));
    }
    Ok(())
}

fn validate_content_type(content_type: &str) -> Result<(), BatchConfigError> {
    let is_token = |s: &str| {
        !s.is_empty()
            && s.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'!' | b'#' | b'$' | b'&' | b'-' | b'^' | b'_' | b'.' | b'+'
                    )
            })
    };
    let valid_mime = content_type
        .split_once('/')
        .is_some_and(|(main, sub)| !sub.contains('/') && is_token(main) && is_token(sub));
    if content_type.is_empty()
        || content_type.len() > MAX_CONTENT_TYPE_BYTES
        || content_type != content_type.trim()
        || content_type.chars().any(char::is_control)
        || !valid_mime
    {
        return Err(BatchConfigError::InvalidAttachment(format!(
            "invalid attachment content_type {content_type:?}"
        )));
    }
    Ok(())
}

pub(super) fn validate_sha256_hex(digest: &str, label: &str) -> Result<(), BatchConfigError> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(BatchConfigError::InvalidAttachment(format!(
            "{label} must be 64 lower-case hex characters, got {digest:?}"
        )));
    }
    Ok(())
}

pub(super) fn validate_subject_line(subject: &str) -> Result<(), BatchConfigError> {
    if subject.chars().any(|ch| matches!(ch, '\r' | '\n' | '\0')) {
        return Err(BatchConfigError::InvalidConfig(
            "email subject must not contain CR, LF, or NUL".to_string(),
        ));
    }
    Ok(())
}

pub(super) fn validate_attachment_list(
    attachments: &[MailMergeAttachment],
) -> Result<(), BatchConfigError> {
    let mut seen = BTreeSet::new();
    for attachment in attachments {
        validate_attachment_filename(&attachment.filename)?;
        validate_content_type(&attachment.content_type)?;
        validate_sha256_hex(&attachment.sha256, "attachment sha256")?;
        if !seen.insert(attachment.filename.as_str()) {
            return Err(BatchConfigError::InvalidAttachment(format!(
                "duplicate attachment filename {:?}",
                attachment.filename
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        apply_user_draft_edit, build_minimal_docx, validate_attachment_filename,
        validate_content_type, validate_sha256_hex, validate_subject_line, BatchConfigError,
        BatchError, BatchRowError, DraftUserEdit, MailMergeAttachment, MailMergeDraft,
        MailMergeTemplate,
    };
    use crate::mail_merge::{sha256_hex, MergeMapping};
    use crate::Document;

    #[test]
    fn validators_and_error_display_cover_branches() {
        assert!(validate_attachment_filename("invoice.pdf").is_ok());
        assert!(validate_attachment_filename("").is_err());
        assert!(validate_attachment_filename("..").is_err());
        assert!(validate_attachment_filename("a/b.pdf").is_err());
        assert!(validate_attachment_filename("a\\b.pdf").is_err());
        assert!(validate_attachment_filename("c:file.pdf").is_err());
        assert!(validate_attachment_filename(" file.pdf").is_err());
        assert!(validate_content_type("application/pdf").is_ok());
        assert!(validate_content_type("").is_err());
        assert!(validate_content_type("text/plain\r\n").is_err());
        assert!(validate_content_type("not-a-mime").is_err());
        assert!(validate_content_type("text/plain/extra").is_err());
        assert!(validate_content_type(&format!("text/{}", "a".repeat(255))).is_err());
        let good_hex = sha256_hex(b"ok");
        assert!(validate_sha256_hex(&good_hex, "digest").is_ok());
        assert!(validate_sha256_hex("BAD", "digest").is_err());
        assert!(validate_sha256_hex(&good_hex.to_uppercase(), "digest").is_err());
        assert!(validate_subject_line("Hello world").is_ok());
        assert!(validate_subject_line("Line1\nLine2").is_err());

        let mapping_err = MergeMapping::new("{{unclosed", "email", vec![]).unwrap_err();
        let config_errs = [
            BatchConfigError::InvalidTemplate("ro".to_string()),
            BatchConfigError::MalformedTemplate(mapping_err),
            BatchConfigError::MarkupModeNotAllowed,
            BatchConfigError::InvalidAttachment("bad".to_string()),
            BatchConfigError::InvalidConfig("cfg".to_string()),
        ];
        for err in &config_errs {
            assert!(!err.to_string().is_empty());
        }

        let batch_errs = [
            BatchError::Config(BatchConfigError::MarkupModeNotAllowed),
            BatchError::TemplateVersionDrift {
                expected: "a".to_string(),
                actual: "b".to_string(),
            },
            BatchError::DataSourceVersionDrift {
                expected: "a".to_string(),
                actual: "b".to_string(),
            },
            BatchError::ConfigDrift {
                expected: "a".to_string(),
                actual: "b".to_string(),
            },
            BatchError::RowCountExceeded { rows: 5, limit: 2 },
            BatchError::OutputBudgetExceeded { bytes: 9, limit: 4 },
            BatchError::DuplicateRowIndex { row_index: 3 },
            BatchError::RowBindingMismatch {
                row_index: 3,
                detail: "mismatch".to_string(),
            },
        ];
        for err in &batch_errs {
            assert!(!err.to_string().is_empty());
        }

        let row_errs = [
            BatchRowError::PreviewDiagnostic(crate::mail_merge::RowDiagnostic::ForeignRow {
                row_index: 2,
            }),
            BatchRowError::MissingMergeField {
                placeholder: "x".to_string(),
            },
            BatchRowError::TemplateRenderError {
                detail: "r".to_string(),
            },
            BatchRowError::SubjectRenderError {
                detail: "s".to_string(),
            },
            BatchRowError::PdfExportError {
                detail: "p".to_string(),
            },
            BatchRowError::InvalidAttachment {
                detail: "a".to_string(),
            },
            BatchRowError::EmailMismatch {
                expected: "a@example.com".to_string(),
                actual: "b@example.com".to_string(),
            },
            BatchRowError::OutputBudgetExceeded {
                bytes: 10,
                limit: 5,
            },
            BatchRowError::CorruptedOrTamperedDraft { row_index: 2 },
        ];
        for err in &row_errs {
            assert!(!err.to_string().is_empty());
        }
    }

    #[test]
    fn minimal_docx_handles_tabs_breaks_and_xml_escaping() {
        let bytes = build_minimal_docx(
            &[("A & B <C> > D\tE\nF\r\nG", "")],
            crate::Limits::default().max_document_xml_bytes,
        )
        .expect("minimal docx");
        let doc = Document::open(&bytes).expect("open minimal docx");
        assert!(doc.is_editable());
        let text = doc.paragraphs().expect("paras")[0].text();
        assert_eq!(text, "A & B <C> > D\tE\nF\nG");
    }

    #[test]
    fn review_paragraph_layout_counts_toward_exact_xml_byte_limit() {
        let layout = "<w:pPr><w:pageBreakBefore/></w:pPr>";
        let paragraphs = [("A&你", layout), ("", layout)];
        let exact = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<w:document xmlns:w=\"{}\"><w:body>\
<w:p>{layout}<w:r><w:t xml:space=\"preserve\">A&amp;你</w:t></w:r></w:p>\
<w:p>{layout}<w:r></w:r></w:p></w:body></w:document>",
            super::WML_NS
        )
        .len();
        let bytes = build_minimal_docx(&paragraphs, exact).expect("fits exactly");
        assert!(Document::open(&bytes).expect("reopen at cap").is_editable());
        assert_eq!(
            build_minimal_docx(&paragraphs, exact - 1),
            Err(BatchRowError::OutputBudgetExceeded {
                bytes: exact,
                limit: exact - 1
            })
        );
    }

    #[test]
    fn draft_edit_and_binding_checks() {
        let att = MailMergeAttachment::from_digest(
            "terms.pdf",
            "application/pdf",
            12,
            sha256_hex(b"terms-bytes"),
        )
        .expect("attachment");
        let mut draft = MailMergeDraft {
            recipient_email: "alice@example.com".to_string(),
            subject: "Subj".to_string(),
            body_text: "Body".to_string(),
            attachments: vec![att.clone()],
            template_sha256: sha256_hex(b"tpl"),
            data_source_sha256: sha256_hex(b"data"),
            source_content_sha256: sha256_hex(b"src"),
            config_sha256: sha256_hex(b"cfg"),
            row_index: 2,
            draft_version: 1,
            content_sha256: String::new(),
            user_modified: false,
        };
        draft.content_sha256 = draft.compute_content_sha256();
        assert!(!draft.is_protected_from_overwrite());
        assert!(draft
            .verify_binding(&sha256_hex(b"tpl"), &sha256_hex(b"data"), 2)
            .is_ok());
        assert!(draft
            .verify_binding(&sha256_hex(b"other"), &sha256_hex(b"data"), 2)
            .is_err());
        assert!(draft
            .verify_binding(&sha256_hex(b"tpl"), &sha256_hex(b"other"), 2)
            .is_err());
        assert!(draft
            .verify_binding(&sha256_hex(b"tpl"), &sha256_hex(b"data"), 9)
            .is_err());

        let dup_err = apply_user_draft_edit(
            &mut draft,
            DraftUserEdit {
                subject: None,
                body_text: None,
                attachments: Some(vec![att.clone(), att]),
            },
        )
        .unwrap_err();
        assert!(matches!(dup_err, BatchConfigError::InvalidAttachment(_)));

        draft.draft_version = u32::MAX;
        let overflow = apply_user_draft_edit(&mut draft, DraftUserEdit::default()).unwrap_err();
        assert!(matches!(overflow, BatchConfigError::InvalidConfig(_)));

        draft.draft_version = 1;
        apply_user_draft_edit(
            &mut draft,
            DraftUserEdit {
                subject: Some("Custom".to_string()),
                body_text: Some("Edited".to_string()),
                attachments: Some(vec![]),
            },
        )
        .expect("edit ok");
        assert!(draft.user_modified);
        assert_eq!(draft.draft_version, 2);
        assert!(draft.is_protected_from_overwrite());
    }

    #[test]
    fn template_rejects_malformed_or_invalid_docx() {
        assert!(MailMergeTemplate::from_docx_bytes(b"not-a-zip").is_err());
        let bad_docx = build_minimal_docx(
            &[("Hello {{unclosed", "")],
            crate::Limits::default().max_document_xml_bytes,
        )
        .expect("docx");
        assert!(matches!(
            MailMergeTemplate::from_docx_bytes(&bad_docx),
            Err(BatchConfigError::MalformedTemplate(_))
        ));
    }

    #[test]
    fn split_placeholder_keeps_the_bold_greeting_separate() {
        use crate::{CsvOptions, FieldMapping, RunDraft, RunStyle, SourceEncoding};

        let bytes =
            build_minimal_docx(&[("", "")], crate::Limits::default().max_document_xml_bytes)
                .expect("empty paragraph");
        let mut doc = Document::open(&bytes).expect("open template");
        let bold = RunStyle {
            bold: true,
            ..RunStyle::default()
        };
        doc.set_paragraph_runs(
            0,
            &[
                RunDraft::styled("Dear ", bold.clone()),
                RunDraft::plain("{{Na"),
                RunDraft::plain("me}}"),
            ],
        )
        .expect("style greeting");
        let template = MailMergeTemplate::from_docx_bytes(&doc.save().expect("save template"))
            .expect("parse split placeholder");
        let table = crate::parse_csv(
            b"Email,Name\nada@example.org,Ada\nben@example.org,{{Other}}\n",
            &CsvOptions::with_encoding(SourceEncoding::Utf8),
        )
        .expect("recipients");
        let mapping = MergeMapping::new(
            "Dear {{Name}}",
            "Email",
            vec![FieldMapping::new("Name", "Name", true)],
        )
        .expect("name mapping");
        let mut config = super::BatchGenerationConfig::new("Greeting", mapping);
        config.expected_source_content_sha256 = super::compute_data_table_content_sha256(&table);
        let batch = super::generate_batch(&template, &table, &config, &Default::default())
            .expect("generate greetings");

        assert_eq!(batch.generated_count(), 2);
        for (row, name) in batch.rows.iter().zip(["Ada", "{{Other}}"]) {
            let item = row.item.as_ref().expect("recipient output");
            let output = Document::open(&item.docx.bytes).expect("reopen greeting");
            let paragraph = &output.paragraphs().expect("editable output")[0];
            assert_eq!(paragraph.text(), format!("Dear {name}"));
            let runs = paragraph.runs();
            assert_eq!(runs[0].text(), "Dear ");
            assert_eq!(runs[0].style(), &bold);
            assert_eq!(runs[1].text(), name);
            assert_eq!(runs[1].style(), &RunStyle::default());
        }
    }

    #[test]
    fn attachment_spec_verify_and_render_edge_paths() {
        let bad_name = super::MailMergeAttachmentSpec::from_bytes(
            "../evil.pdf",
            "application/pdf",
            b"x".to_vec(),
        );
        assert!(matches!(
            bad_name.verify(),
            Err(BatchRowError::InvalidAttachment { .. })
        ));

        let bad_expected =
            super::MailMergeAttachmentSpec::from_bytes("ok.pdf", "application/pdf", b"x".to_vec())
                .with_expected_sha256("NOT_HEX");
        assert!(matches!(
            bad_expected.verify(),
            Err(BatchRowError::InvalidAttachment { .. })
        ));

        let bad_ctype =
            MailMergeAttachment::from_digest("ok.pdf", "bad\ntype", 1, sha256_hex(b"x"));
        assert!(matches!(
            bad_ctype,
            Err(BatchConfigError::InvalidAttachment(_))
        ));

        let bad_digest = MailMergeAttachment::from_digest("ok.pdf", "application/pdf", 1, "short");
        assert!(matches!(
            bad_digest,
            Err(BatchConfigError::InvalidAttachment(_))
        ));

        let bad_subject_edit = MailMergeDraft {
            recipient_email: "a@example.com".to_string(),
            subject: "Ok".to_string(),
            body_text: "Body".to_string(),
            attachments: Vec::new(),
            template_sha256: sha256_hex(b"t"),
            data_source_sha256: sha256_hex(b"d"),
            source_content_sha256: sha256_hex(b"s"),
            config_sha256: sha256_hex(b"c"),
            row_index: 2,
            draft_version: 1,
            content_sha256: String::new(),
            user_modified: false,
        };
        let mut draft = bad_subject_edit;
        assert!(matches!(
            apply_user_draft_edit(
                &mut draft,
                DraftUserEdit {
                    subject: Some("bad\r\nheader".to_string()),
                    body_text: None,
                    attachments: None,
                },
            ),
            Err(BatchConfigError::InvalidConfig(_))
        ));

        // Cover Review template with plain paragraph (no placeholders) and missing placeholder error.
        let review =
            crate::review::ReviewDocument::from_paragraphs(["Static clause.", "Hi {{missing}}."])
                .expect("review");
        let tpl = MailMergeTemplate::from_review_document(&review).expect("review tpl");
        let empty_fields = std::collections::BTreeMap::new();
        let err = super::render_docx_and_clean_pdf(
            &tpl,
            &empty_fields,
            &crate::PdfExportOptions::default(),
        )
        .unwrap_err();
        assert!(matches!(err, BatchRowError::MissingMergeField { .. }));

        // Cover run-scoped DOCX template missing placeholder error & cross-run uniform missing placeholder.
        let run_docx = build_minimal_docx(
            &[("Hi {{missing}}", "")],
            crate::Limits::default().max_document_xml_bytes,
        )
        .expect("docx");
        let run_tpl = MailMergeTemplate::from_docx_bytes(&run_docx).expect("tpl");
        let err = super::render_docx_and_clean_pdf(
            &run_tpl,
            &empty_fields,
            &crate::PdfExportOptions::default(),
        )
        .unwrap_err();
        assert!(matches!(err, BatchRowError::MissingMergeField { .. }));

        // Cover build_minimal_docx XML byte cap fail-closed rejection (framing, body, tab, br, close).
        let framing = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<w:document xmlns:w=\"{}\"><w:body></w:body></w:document>",
            super::WML_NS
        )
        .len();
        assert!(matches!(
            build_minimal_docx(&[("hello", "")], framing - 1),
            Err(BatchRowError::OutputBudgetExceeded { .. })
        ));
        assert!(matches!(
            build_minimal_docx(&[("hello world", "")], framing + 10),
            Err(BatchRowError::OutputBudgetExceeded { .. })
        ));
        // "<w:p><w:r>" (10) + "<w:t xml:space=\"preserve\">a</w:t>" (33) = 43; "<w:tab/>" = 8 -> 51
        assert!(matches!(
            build_minimal_docx(&[("a\tb", "")], framing + 45),
            Err(BatchRowError::OutputBudgetExceeded { .. })
        ));
        assert!(matches!(
            build_minimal_docx(&[("a\nb", "")], framing + 45),
            Err(BatchRowError::OutputBudgetExceeded { .. })
        ));
        assert!(matches!(
            build_minimal_docx(&[("a&<b>", "")], framing + 30),
            Err(BatchRowError::OutputBudgetExceeded { .. })
        ));
        // Empty paragraph: "<w:p><w:r>" (10) + "</w:r></w:p>" (11) = 21 -> fail at framing + 20? Needs >= 21 for start check.
        assert!(matches!(
            build_minimal_docx(&[("a", ""), ("", "")], framing + 58),
            Err(BatchRowError::OutputBudgetExceeded { .. })
        ));

        // Cover generate_single_row pre-DOCX budget short-circuits (batch full, body > remaining, subject > remaining).
        let table = crate::mail_merge::parse_csv(
            b"email,N\na@example.com,HelloWorld\n",
            &crate::mail_merge::CsvOptions::with_encoding(crate::mail_merge::SourceEncoding::Utf8),
        )
        .expect("csv");
        let mapping = MergeMapping::new(
            "Body {{n}}",
            "email",
            vec![crate::mail_merge::FieldMapping::new("n", "N", true)],
        )
        .expect("mapping");
        let tpl_bytes = build_minimal_docx(
            &[("Hi {{n}}", "")],
            crate::Limits::default().max_document_xml_bytes,
        )
        .expect("tpl");
        let tpl = MailMergeTemplate::from_docx_bytes(&tpl_bytes).expect("tpl");
        let previews = mapping.preview_batch(&table);
        let subj_parts = crate::mail_merge::preview::parse_template("Subj {{n}}").expect("subj");
        let mut cfg = super::BatchGenerationConfig::new("Subj {{n}}", mapping.clone());
        cfg.expected_source_content_sha256 = super::compute_data_table_content_sha256(&table);
        cfg.limits.max_total_batch_bytes = 10;
        let res_full = super::generate_single_row(
            &tpl,
            &table,
            &cfg,
            &cfg.expected_source_content_sha256,
            "cfg",
            &subj_parts,
            &table.rows[0],
            previews[0].clone(),
            1,
            10,
        );
        assert!(matches!(
            res_full.errors.as_slice(),
            [BatchRowError::OutputBudgetExceeded { .. }]
        ));
        cfg.limits.max_total_batch_bytes = 20;
        cfg.limits.max_artifact_bytes_per_row = 100;
        let res_body_rem = super::generate_single_row(
            &tpl,
            &table,
            &cfg,
            &cfg.expected_source_content_sha256,
            "cfg",
            &subj_parts,
            &table.rows[0],
            previews[0].clone(),
            1,
            10,
        );
        assert!(matches!(
            res_body_rem.errors.as_slice(),
            [BatchRowError::OutputBudgetExceeded { .. }]
        ));
        cfg.limits.max_total_batch_bytes = 28;
        let res_subj_rem = super::generate_single_row(
            &tpl,
            &table,
            &cfg,
            &cfg.expected_source_content_sha256,
            "cfg",
            &subj_parts,
            &table.rows[0],
            previews[0].clone(),
            1,
            10,
        );
        assert!(matches!(
            res_subj_rem.errors.as_slice(),
            [BatchRowError::OutputBudgetExceeded { .. }]
        ));

        // Cover RenderSinglePassError::into_row_error & budget overflow path.
        let missing_err =
            super::RenderSinglePassError::MissingField("x".to_string()).into_row_error(100);
        assert!(matches!(
            missing_err,
            BatchRowError::MissingMergeField { .. }
        ));
        let budget_err = super::RenderSinglePassError::BudgetExceeded {
            bytes: 20,
            limit: 10,
        }
        .into_row_error(100);
        assert!(matches!(
            budget_err,
            BatchRowError::OutputBudgetExceeded {
                bytes: 110,
                limit: 100
            }
        ));

        // Cover compute_config_sha256 with pinned common attachment digest.
        let mapping = MergeMapping::new(
            "Hi {{n}}",
            "email",
            vec![crate::mail_merge::FieldMapping::new("n", "N", true)],
        )
        .expect("mapping");
        let mut cfg = super::BatchGenerationConfig::new("S", mapping);
        cfg.common_attachments.push(
            super::MailMergeAttachmentSpec::from_bytes("a.txt", "text/plain", b"abc".to_vec())
                .with_expected_sha256(sha256_hex(b"abc")),
        );
        let d1 = super::compute_config_sha256(&run_tpl, &cfg);
        cfg.common_attachments[0].expected_sha256 = None;
        let d2 = super::compute_config_sha256(&run_tpl, &cfg);
        assert_ne!(d1, d2);

        // Cover compute_source_content_sha256 across all CellValue & FormulaStatus variants.
        let mut rich_table = crate::mail_merge::DataTable {
            format: crate::mail_merge::DataSourceFormat::Xlsx,
            version: crate::mail_merge::DataVersion::from_bytes(b"v"),
            encoding: crate::mail_merge::SourceEncoding::Utf8Bom,
            sheet: Some("Sheet1".to_string()),
            headers: vec!["A".to_string(), "B".to_string()],
            rows: vec![crate::mail_merge::DataRow {
                row_index: 2,
                cells: vec![
                    crate::mail_merge::Cell {
                        value: crate::mail_merge::CellValue::Number {
                            raw: "12.5".to_string(),
                        },
                        formula: crate::mail_merge::FormulaStatus::ConfirmedValue {
                            formula: "SUM(1,11.5)".to_string(),
                            value: "12.5".to_string(),
                        },
                    },
                    crate::mail_merge::Cell {
                        value: crate::mail_merge::CellValue::Boolean(true),
                        formula: crate::mail_merge::FormulaStatus::UnconfirmedFormula {
                            formula: "TRUE()".to_string(),
                            reason: "stale".to_string(),
                        },
                    },
                    crate::mail_merge::Cell {
                        value: crate::mail_merge::CellValue::Date {
                            serial: Some("45458".to_string()),
                            iso: "2024-06-15".to_string(),
                            system: Some(crate::mail_merge::DateSystem::Excel1900),
                        },
                        formula: crate::mail_merge::FormulaStatus::FormulaError {
                            formula: "1/0".to_string(),
                            code: "#DIV/0!".to_string(),
                        },
                    },
                    crate::mail_merge::Cell {
                        value: crate::mail_merge::CellValue::Date {
                            serial: None,
                            iso: "2024-06-15".to_string(),
                            system: None,
                        },
                        formula: crate::mail_merge::FormulaStatus::Literal,
                    },
                    crate::mail_merge::Cell {
                        value: crate::mail_merge::CellValue::Error("#REF!".to_string()),
                        formula: crate::mail_merge::FormulaStatus::Literal,
                    },
                    crate::mail_merge::Cell::empty(),
                ],
            }],
        };
        let s1 = super::compute_source_content_sha256(&rich_table);
        rich_table.rows[0].cells[0].value = crate::mail_merge::CellValue::Number {
            raw: "12.6".to_string(),
        };
        let s2 = super::compute_source_content_sha256(&rich_table);
        assert_ne!(s1, s2);

        // Cover item_byte_size & Display for RowBindingMismatch.
        let msg = BatchError::RowBindingMismatch {
            row_index: 7,
            detail: "bad".to_string(),
        }
        .to_string();
        assert!(msg.contains("7"));
    }

    #[test]
    fn verify_item_binding_and_retry_invariant_branches() {
        let table = crate::mail_merge::parse_csv(
            b"email,N\nalice@example.com,Alice\n",
            &crate::mail_merge::CsvOptions::with_encoding(crate::mail_merge::SourceEncoding::Utf8),
        )
        .expect("csv");
        let mapping = MergeMapping::new(
            "Hi {{n}}",
            "email",
            vec![crate::mail_merge::FieldMapping::new("n", "N", true)],
        )
        .expect("mapping");
        let tpl_bytes = build_minimal_docx(
            &[("Hi {{n}}", "")],
            crate::Limits::default().max_document_xml_bytes,
        )
        .expect("docx");
        let tpl = MailMergeTemplate::from_docx_bytes(&tpl_bytes).expect("tpl");
        let mut cfg = super::BatchGenerationConfig::new("Subj {{n}}", mapping.clone());
        cfg.expected_source_content_sha256 = super::compute_data_table_content_sha256(&table);

        let batch = super::generate_batch(&tpl, &table, &cfg, &std::collections::BTreeMap::new())
            .expect("batch");
        let base_item = batch.rows[0].item.as_ref().expect("item").clone();
        let preview = match &mapping.preview_batch(&table)[0] {
            crate::mail_merge::PreviewOutcome::Preview(p) => p.clone(),
            _ => panic!("expected preview"),
        };
        let subj_parts = crate::mail_merge::preview::parse_template("Subj {{n}}").expect("subj");
        let src_sha = batch.source_content_sha256.as_str();
        let cfg_sha = batch.config_sha256.as_str();
        let digest = batch
            .artifact_digests
            .get(&base_item.row_index)
            .map(String::as_str);

        let check = |item: &super::GeneratedRecipientItem,
                     tbl: &crate::mail_merge::DataTable,
                     row: &crate::mail_merge::DataRow,
                     dig: Option<&str>| {
            super::verify_item_binding(
                item,
                tpl.template_sha256(),
                tbl.version.as_str(),
                src_sha,
                cfg_sha,
                base_item.row_index,
                tbl,
                row,
                &cfg,
                &subj_parts,
                &preview,
                dig,
            )
        };
        assert!(check(&base_item, &table, &table.rows[0], digest).is_ok());

        let mut bad_email_pair = base_item.clone();
        bad_email_pair.recipient_email = "other@example.com".to_string();
        assert!(check(&bad_email_pair, &table, &table.rows[0], digest).is_err());

        let mut bad_row_email = base_item.clone();
        bad_row_email.recipient_email = "other@example.com".to_string();
        bad_row_email.draft.recipient_email = "other@example.com".to_string();
        assert!(check(&bad_row_email, &table, &table.rows[0], digest).is_err());

        let mut no_email_col = table.clone();
        no_email_col.headers[0] = "Other".to_string();
        assert!(check(&base_item, &no_email_col, &no_email_col.rows[0], digest).is_err());

        let mut no_email_cell = table.clone();
        no_email_cell.rows[0].cells[0] = crate::mail_merge::Cell::empty();
        assert!(check(&base_item, &no_email_cell, &no_email_cell.rows[0], digest).is_err());

        let mut bad_docx = base_item.clone();
        bad_docx.docx.sha256 = "0".repeat(64);
        assert!(check(&bad_docx, &table, &table.rows[0], digest).is_err());

        let mut bad_pdf = base_item.clone();
        bad_pdf.pdf.sha256 = "0".repeat(64);
        assert!(check(&bad_pdf, &table, &table.rows[0], digest).is_err());

        assert!(check(&base_item, &table, &table.rows[0], None).is_err());

        let mut bad_att = base_item.clone();
        bad_att.draft.attachments.push(MailMergeAttachment {
            filename: "../bad".to_string(),
            content_type: "text/plain".to_string(),
            byte_len: 1,
            sha256: sha256_hex(b"x"),
        });
        assert!(check(&bad_att, &table, &table.rows[0], digest).is_err());

        let mut bad_src = base_item.clone();
        bad_src.draft.source_content_sha256 = "0".repeat(64);
        bad_src.draft.content_sha256 = bad_src.draft.compute_content_sha256();
        assert!(check(&bad_src, &table, &table.rows[0], digest).is_err());

        let mut bad_subj = base_item.clone();
        bad_subj.draft.subject = "WRONG".to_string();
        bad_subj.draft.content_sha256 = bad_subj.draft.compute_content_sha256();
        assert!(check(&bad_subj, &table, &table.rows[0], digest).is_err());

        let mut bad_body = base_item.clone();
        bad_body.draft.body_text = "WRONG".to_string();
        bad_body.draft.content_sha256 = bad_body.draft.compute_content_sha256();
        assert!(check(&bad_body, &table, &table.rows[0], digest).is_err());

        // Exercise resealed retry_failed_rows invariant checks (failed w/ item, failed w/ digest,
        // succeeded w/o item, skipped w/o item w/ digest).
        let mut failed_item = batch.clone();
        failed_item.rows[0].status = super::BatchRowStatus::Failed;
        failed_item.batch_state_sha256 = super::compute_batch_state_sha256(
            &failed_item.template_sha256,
            &failed_item.data_source_sha256,
            &failed_item.source_content_sha256,
            &failed_item.config_sha256,
            &failed_item.rows,
        );
        assert!(super::retry_failed_rows(&failed_item, &tpl, &table, &cfg).is_err());

        let mut failed_dig = batch.clone();
        failed_dig.rows[0].status = super::BatchRowStatus::Failed;
        failed_dig.rows[0].item = None;
        failed_dig.batch_state_sha256 = super::compute_batch_state_sha256(
            &failed_dig.template_sha256,
            &failed_dig.data_source_sha256,
            &failed_dig.source_content_sha256,
            &failed_dig.config_sha256,
            &failed_dig.rows,
        );
        assert!(super::retry_failed_rows(&failed_dig, &tpl, &table, &cfg).is_err());

        let mut succ_none = batch.clone();
        succ_none.rows[0].item = None;
        succ_none.batch_state_sha256 = super::compute_batch_state_sha256(
            &succ_none.template_sha256,
            &succ_none.data_source_sha256,
            &succ_none.source_content_sha256,
            &succ_none.config_sha256,
            &succ_none.rows,
        );
        assert!(super::retry_failed_rows(&succ_none, &tpl, &table, &cfg).is_err());

        let mut skip_dig = batch.clone();
        skip_dig.rows[0].status = super::BatchRowStatus::SkippedUserModified;
        skip_dig.rows[0].item = None;
        skip_dig.batch_state_sha256 = super::compute_batch_state_sha256(
            &skip_dig.template_sha256,
            &skip_dig.data_source_sha256,
            &skip_dig.source_content_sha256,
            &skip_dig.config_sha256,
            &skip_dig.rows,
        );
        assert!(super::retry_failed_rows(&skip_dig, &tpl, &table, &cfg).is_err());
    }
}
