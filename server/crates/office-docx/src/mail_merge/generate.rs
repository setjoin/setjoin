//! B10 (#1131): pure-library per-recipient mail-merge generation of independent
//! DOCX files, `CleanCopy` PDFs, and editable email draft payloads.
//!
//! This module builds directly on B01 [`Document`], B02 [`LayoutDocument`],
//! B04 [`ReviewDocument`], B08 [`export_document_pdf`] / [`export_review_pdf`],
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

use crate::export_pdf::{export_document_pdf, export_review_pdf, PdfExportOptions, PdfMarkupMode};
use crate::mail_merge::preview::{parse_template, TemplatePart};
use crate::mail_merge::{
    sha256_hex, DataTable, MailMergeError, MergeMapping, PreviewOutcome, RowDiagnostic,
};
use crate::review::ReviewDocument;
use crate::Document;

const WML_NS: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
const MAX_FILENAME_BYTES: usize = 255;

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
    /// 1-based source row index from the data table.
    pub row_index: usize,
    /// Monotonically incremented draft version (starts at `1`).
    pub draft_version: u32,
    /// Deterministic integrity hash over draft identity and editable contents.
    pub content_sha256: String,
    /// True once a user has edited this draft via [`apply_user_draft_edit`].
    pub user_modified: bool,
}

impl MailMergeDraft {
    /// Compute the deterministic length-prefixed SHA-256 digest covering all
    /// bound identity fields and editable draft content.
    pub fn compute_content_sha256(&self) -> String {
        let mut buf = Vec::new();
        push_lp_str(&mut buf, &self.recipient_email);
        push_lp_str(&mut buf, &self.subject);
        push_lp_str(&mut buf, &self.body_text);
        push_lp_str(&mut buf, &self.template_sha256);
        push_lp_str(&mut buf, &self.data_source_sha256);
        buf.extend_from_slice(&(self.row_index as u64).to_be_bytes());
        buf.extend_from_slice(&(self.attachments.len() as u64).to_be_bytes());
        for attachment in &self.attachments {
            push_lp_str(&mut buf, &attachment.filename);
            push_lp_str(&mut buf, &attachment.content_type);
            buf.extend_from_slice(&(attachment.byte_len as u64).to_be_bytes());
            push_lp_str(&mut buf, &attachment.sha256);
        }
        sha256_hex(&buf)
    }

    /// True if this draft was edited by a user **or** its content hash no
    /// longer matches [`Self::compute_content_sha256`], preventing any silent
    /// overwrite by subsequent merge runs or retries.
    pub fn is_protected_from_overwrite(&self) -> bool {
        self.user_modified || self.content_sha256 != self.compute_content_sha256()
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
    /// Source table row count exceeds [`BatchOutputLimits::max_rows`].
    RowCountExceeded { rows: usize, limit: usize },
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
            Self::RowCountExceeded { rows, limit } => {
                write!(f, "batch row count {rows} exceeds limit {limit}")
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
    Review { accepted_paragraphs: Vec<String> },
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
        let mut accepted_paragraphs = Vec::with_capacity(accepted.paragraph_count());
        let mut paragraph_parts = Vec::with_capacity(accepted.paragraph_count());
        for idx in 0..accepted.paragraph_count() {
            let text = accepted
                .raw_paragraph_text(idx)
                .map_err(|err| BatchConfigError::InvalidTemplate(err.to_string()))?;
            let parts = parse_template(&text).map_err(BatchConfigError::MalformedTemplate)?;
            accepted_paragraphs.push(text);
            paragraph_parts.push(parts);
        }
        Ok(Self {
            source: TemplateSource::Review {
                accepted_paragraphs,
            },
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
    let subject_parts = validate_batch_inputs(template, table, config)?;
    let previews = config.body_mapping.preview_batch(table);
    let mut rows = Vec::with_capacity(table.rows.len());
    let mut total_output_bytes = 0usize;

    for (row, preview_outcome) in table.rows.iter().zip(previews) {
        if let Some(existing) = existing_drafts.get(&row.row_index) {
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
            &subject_parts,
            row,
            preview_outcome,
            1,
            total_output_bytes,
        );
        if let Some(item) = &row_result.item {
            total_output_bytes = total_output_bytes.saturating_add(item_byte_size(item));
        }
        rows.push(row_result);
    }

    Ok(MailMergeBatchResult {
        template_sha256: template.template_sha256.clone(),
        data_source_sha256: table.version.as_str().to_string(),
        rows,
        total_output_bytes,
    })
}

/// Surgically retry **only** `Failed` rows from `previous`.
///
/// Rows that previously succeeded or were user-modified/tampered are preserved
/// bit-for-bit without regeneration or duplication. Template and data-source
/// digests must match `previous` or the call fails closed before any work.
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
    let subject_parts = validate_batch_inputs(template, table, config)?;

    let mut previous_by_row: BTreeMap<usize, &BatchRowResult> = BTreeMap::new();
    for prev in &previous.rows {
        if previous_by_row.insert(prev.row_index, prev).is_some() {
            return Err(BatchError::DuplicateRowIndex {
                row_index: prev.row_index,
            });
        }
    }

    let mut total_output_bytes = 0usize;
    // Account for preserved rows upfront so retried rows honor the full batch budget.
    for prev in &previous.rows {
        let is_preserved = prev.status != BatchRowStatus::Failed
            || prev
                .item
                .as_ref()
                .is_some_and(|item| item.draft.is_protected_from_overwrite());
        if is_preserved {
            if let Some(item) = &prev.item {
                verify_item_binding(
                    item,
                    &template.template_sha256,
                    table.version.as_str(),
                    prev.row_index,
                )?;
                total_output_bytes = total_output_bytes.saturating_add(item_byte_size(item));
            }
        }
    }

    let previews = config.body_mapping.preview_batch(table);
    let mut rows = Vec::with_capacity(table.rows.len());

    for (row, preview_outcome) in table.rows.iter().zip(previews) {
        if let Some(prev) = previous_by_row.get(&row.row_index) {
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
                    continue;
                }
                BatchRowStatus::SkippedUserModified => {
                    rows.push(BatchRowResult {
                        row_index: row.row_index,
                        status: BatchRowStatus::SkippedUserModified,
                        attempt: prev.attempt,
                        item: prev.item.clone(),
                        errors: prev.errors.clone(),
                    });
                    continue;
                }
                BatchRowStatus::Failed => {
                    let next_attempt = prev.attempt.saturating_add(1);
                    let retried = generate_single_row(
                        template,
                        table,
                        config,
                        &subject_parts,
                        row,
                        preview_outcome,
                        next_attempt,
                        total_output_bytes,
                    );
                    if let Some(item) = &retried.item {
                        total_output_bytes =
                            total_output_bytes.saturating_add(item_byte_size(item));
                    }
                    rows.push(retried);
                    continue;
                }
            }
        }
        let generated = generate_single_row(
            template,
            table,
            config,
            &subject_parts,
            row,
            preview_outcome,
            1,
            total_output_bytes,
        );
        if let Some(item) = &generated.item {
            total_output_bytes = total_output_bytes.saturating_add(item_byte_size(item));
        }
        rows.push(generated);
    }

    Ok(MailMergeBatchResult {
        template_sha256: template.template_sha256.clone(),
        data_source_sha256: table.version.as_str().to_string(),
        rows,
        total_output_bytes,
    })
}

fn validate_batch_inputs(
    template: &MailMergeTemplate,
    table: &DataTable,
    config: &BatchGenerationConfig,
) -> Result<Vec<TemplatePart>, BatchError> {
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
    Ok(subject_parts)
}

#[allow(clippy::too_many_arguments)]
fn generate_single_row(
    template: &MailMergeTemplate,
    table: &DataTable,
    config: &BatchGenerationConfig,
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

    let mut errors = Vec::new();
    let subject = match render_single_pass(subject_parts, &preview.fields) {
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
        Err(placeholder) => {
            errors.push(BatchRowError::MissingMergeField { placeholder });
            String::new()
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

    match &template.source {
        TemplateSource::Docx(base_doc) => {
            let mut doc = base_doc.clone();
            let para_count = doc.paragraphs().map_or(0, <[crate::Paragraph]>::len);
            for p_idx in 0..para_count {
                let Some(para) = doc.paragraphs().and_then(|p| p.get(p_idx)) else {
                    break;
                };
                let para_text = para.text();
                if !para_text.contains("{{") {
                    continue;
                }
                let run_texts: Vec<String> = para.runs().iter().map(crate::Run::text).collect();
                let mut all_run_scoped = true;
                let mut merged_runs = Vec::with_capacity(run_texts.len());
                for run_text in &run_texts {
                    if !run_text.contains("{{") {
                        merged_runs.push(None);
                        continue;
                    }
                    match parse_template(run_text) {
                        Ok(run_parts) => {
                            let merged =
                                render_single_pass(&run_parts, fields).map_err(|name| {
                                    BatchRowError::MissingMergeField { placeholder: name }
                                })?;
                            merged_runs.push(Some(merged));
                        }
                        Err(_) => {
                            all_run_scoped = false;
                            break;
                        }
                    }
                }
                if all_run_scoped {
                    for (r_idx, merged_opt) in merged_runs.into_iter().enumerate() {
                        if let Some(merged) = merged_opt {
                            doc.set_run_text(p_idx, r_idx, &merged).map_err(|err| {
                                BatchRowError::TemplateRenderError {
                                    detail: err.to_string(),
                                }
                            })?;
                        }
                    }
                } else {
                    let parts = template.paragraph_parts.get(p_idx).ok_or_else(|| {
                        BatchRowError::TemplateRenderError {
                            detail: format!("paragraph {p_idx} missing parsed template"),
                        }
                    })?;
                    let merged = render_single_pass(parts, fields)
                        .map_err(|name| BatchRowError::MissingMergeField { placeholder: name })?;
                    doc.set_paragraph_text(p_idx, &merged).map_err(|err| {
                        BatchRowError::TemplateRenderError {
                            detail: err.to_string(),
                        }
                    })?;
                }
            }
            let docx_bytes = doc
                .save()
                .map_err(|err| BatchRowError::TemplateRenderError {
                    detail: err.to_string(),
                })?;
            let pdf_result = export_document_pdf(&doc, &clean_pdf_options).map_err(|err| {
                BatchRowError::PdfExportError {
                    detail: err.to_string(),
                }
            })?;
            Ok((docx_bytes, pdf_result.bytes))
        }
        TemplateSource::Review {
            accepted_paragraphs,
        } => {
            let mut merged_paragraphs = Vec::with_capacity(accepted_paragraphs.len());
            for (p_idx, raw_text) in accepted_paragraphs.iter().enumerate() {
                if !raw_text.contains("{{") {
                    merged_paragraphs.push(raw_text.clone());
                    continue;
                }
                let parts = template.paragraph_parts.get(p_idx).ok_or_else(|| {
                    BatchRowError::TemplateRenderError {
                        detail: format!("paragraph {p_idx} missing parsed template"),
                    }
                })?;
                let merged = render_single_pass(parts, fields)
                    .map_err(|name| BatchRowError::MissingMergeField { placeholder: name })?;
                merged_paragraphs.push(merged);
            }
            let clean_review =
                ReviewDocument::from_paragraphs(merged_paragraphs.iter().map(String::as_str))
                    .map_err(|err| BatchRowError::TemplateRenderError {
                        detail: err.to_string(),
                    })?;
            let pdf_result =
                export_review_pdf(&clean_review, &clean_pdf_options).map_err(|err| {
                    BatchRowError::PdfExportError {
                        detail: err.to_string(),
                    }
                })?;
            let docx_bytes = build_minimal_docx(&merged_paragraphs)?;
            Ok((docx_bytes, pdf_result.bytes))
        }
    }
}

fn render_single_pass(
    parts: &[TemplatePart],
    fields: &BTreeMap<String, String>,
) -> Result<String, String> {
    let mut out = String::new();
    for part in parts {
        match part {
            TemplatePart::Literal(text) => out.push_str(text),
            TemplatePart::Placeholder(name) => {
                let value = fields.get(name.as_str()).ok_or_else(|| name.clone())?;
                out.push_str(value);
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

fn verify_item_binding(
    item: &GeneratedRecipientItem,
    expected_template_sha256: &str,
    expected_data_source_sha256: &str,
    expected_row_index: usize,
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
    item.draft.verify_binding(
        expected_template_sha256,
        expected_data_source_sha256,
        expected_row_index,
    )?;
    Ok(())
}

fn item_byte_size(item: &GeneratedRecipientItem) -> usize {
    item.docx
        .bytes
        .len()
        .saturating_add(item.pdf.bytes.len())
        .saturating_add(item.draft.subject.len())
        .saturating_add(item.draft.body_text.len())
}

fn build_minimal_docx(paragraphs: &[String]) -> Result<Vec<u8>, BatchRowError> {
    let mut body = String::new();
    for para in paragraphs {
        body.push_str("<w:p><w:r>");
        let normalized = para.replace("\r\n", "\n").replace('\r', "\n");
        let mut segment = String::new();
        for ch in normalized.chars() {
            match ch {
                '\t' => {
                    flush_xml_text_run(&mut body, &mut segment);
                    body.push_str("<w:tab/>");
                }
                '\n' => {
                    flush_xml_text_run(&mut body, &mut segment);
                    body.push_str("<w:br/>");
                }
                c => segment.push(c),
            }
        }
        flush_xml_text_run(&mut body, &mut segment);
        body.push_str("</w:r></w:p>");
    }

    let document_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
<w:document xmlns:w=\"{WML_NS}\"><w:body>{body}</w:body></w:document>"
    );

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

fn flush_xml_text_run(body: &mut String, segment: &mut String) {
    if segment.is_empty() {
        return;
    }
    body.push_str("<w:t xml:space=\"preserve\">");
    for ch in segment.drain(..) {
        match ch {
            '&' => body.push_str("&amp;"),
            '<' => body.push_str("&lt;"),
            '>' => body.push_str("&gt;"),
            other => body.push(other),
        }
    }
    body.push_str("</w:t>");
}

fn push_lp_str(out: &mut Vec<u8>, value: &str) {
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
    if content_type.is_empty()
        || content_type != content_type.trim()
        || content_type.chars().any(char::is_control)
    {
        return Err(BatchConfigError::InvalidAttachment(format!(
            "invalid attachment content_type {content_type:?}"
        )));
    }
    Ok(())
}

fn validate_sha256_hex(digest: &str, label: &str) -> Result<(), BatchConfigError> {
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

fn validate_subject_line(subject: &str) -> Result<(), BatchConfigError> {
    if subject.chars().any(|ch| matches!(ch, '\r' | '\n' | '\0')) {
        return Err(BatchConfigError::InvalidConfig(
            "email subject must not contain CR, LF, or NUL".to_string(),
        ));
    }
    Ok(())
}

fn validate_attachment_list(attachments: &[MailMergeAttachment]) -> Result<(), BatchConfigError> {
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
            BatchError::RowCountExceeded { rows: 5, limit: 2 },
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
        let bytes =
            build_minimal_docx(&["A & B <C> > D\tE\nF\r\nG".to_string()]).expect("minimal docx");
        let doc = Document::open(&bytes).expect("open minimal docx");
        assert!(doc.is_editable());
        let text = doc.paragraphs().expect("paras")[0].text();
        assert_eq!(text, "A & B <C> > D\tE\nF\nG");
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
        let bad_docx = build_minimal_docx(&["Hello {{unclosed".to_string()]).expect("docx");
        assert!(matches!(
            MailMergeTemplate::from_docx_bytes(&bad_docx),
            Err(BatchConfigError::MalformedTemplate(_))
        ));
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
        let run_docx = build_minimal_docx(&["Hi {{missing}}".to_string()]).expect("docx");
        let run_tpl = MailMergeTemplate::from_docx_bytes(&run_docx).expect("tpl");
        let err = super::render_docx_and_clean_pdf(
            &run_tpl,
            &empty_fields,
            &crate::PdfExportOptions::default(),
        )
        .unwrap_err();
        assert!(matches!(err, BatchRowError::MissingMergeField { .. }));

        // Cover item_byte_size & Display for RowBindingMismatch.
        let msg = BatchError::RowBindingMismatch {
            row_index: 7,
            detail: "bad".to_string(),
        }
        .to_string();
        assert!(msg.contains("7"));
    }
}
