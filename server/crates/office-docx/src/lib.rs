//! First narrow, independently verifiable Setjoin DOCX slice (B01 / #993).
//!
//! B01 [`Document`] edits **only** the explicitly supported body subset described
//! below. It is a pure library: no authentication, database, migrations,
//! Drive authority, feature toggle, deployment or runtime wiring. The accepted
//! direction is ADR-043: Setjoin owns document semantics, generic libraries
//! may supply ZIP/XML primitives, and content whose preservation cannot be
//! shown stays read-only.
//!
//! # Supported subset
//!
//! * A `word/document.xml` root `w:document` with exactly one `w:body`.
//! * Body children: `w:p` paragraphs and an optional final `w:sectPr`.
//! * Paragraph children: optional leading `w:pPr` (whitelisted formatting
//!   properties only; lists, frames, tracked changes and paragraph-level
//!   section breaks are read-only because they are outside this slice), then
//!   `w:r` runs.
//! * Run children: optional leading `w:rPr`, then `w:t` text, `w:tab`, plain
//!   `w:br` (no attributes) and `w:cr`.
//! * The root must bind WordprocessingML to an explicit XML prefix, as Word
//!   writes `w:`. A default-namespace-only root is read-only because
//!   WordprocessingML attributes would be unqualified; a default namespace
//!   root that also declares a non-empty prefix bound to the namespace is
//!   accepted and generated content uses that prefix.
//! * `w:t` may carry `xml:space="preserve"`; significant leading/trailing
//!   whitespace without it is read-only because its interpretation is
//!   ambiguous. Spaces, U+3000, non-breaking spaces and other text characters
//!   round-trip as text. Editing accepts `\t` (written as `w:tab`), `\n`
//!   (written as `w:br`) and normalizes `\r\n`/`\r` to a break.
//! * `w:pPr` and `w:rPr` are preserved as raw validated XML fragments, so
//!   paragraph style ids, run style ids, bold/italic/underline/colour/size,
//!   font slots and properties this crate does not interpret survive edits.
//! * Structure can be edited as well as text: [`Document::insert_paragraph`] /
//!   [`Document::delete_paragraph`], [`Document::insert_run`] /
//!   [`Document::delete_run`], and [`Document::set_paragraph_runs`] for
//!   explicit mixed-format rewrites. New paragraphs expose only a `w:pStyle`
//!   reference ([`ParagraphFormat`]). New runs accept [`RunDraft`]s: plain,
//!   [`RunFormat::Keep`] to copy a sibling run's raw `w:rPr` losslessly, or
//!   [`RunFormat::Styled`] to render the exposed [`RunStyle`] subset. Existing
//!   runs, raw `w:pPr`/`w:rPr`, adjacent separators and a final `w:sectPr` are
//!   preserved; separators carrying comments or processing instructions are
//!   never duplicated or dropped by structural edits.
//! * Package parts outside the allowlisted metadata/styles/theme/settings set,
//!   macro or template content, tracked changes, editing restrictions,
//!   external/unsupported relationships and any non-whitelisted body,
//!   paragraph or run element make the document read-only **before** an edit
//!   or save is possible.
//!
//! # Save semantics
//!
//! [`Document::save`] returns an independent DOCX copy as bytes. An unedited
//! document saves to the exact input bytes. After edits, only
//! `word/document.xml` is rebuilt; untouched paragraphs, separators,
//! `w:sectPr` and all other ZIP entries are preserved. Other entries are
//! raw-copied with their compressed bytes and metadata (except that a rebuilt
//! `word/document.xml` keeps its compression method/time/permissions but not
//! entry-local comments/extra fields). [`Document::save_as_new_file`] writes
//! such bytes to a destination that must not exist; it refuses to overwrite
//! the original or any other existing path.
//!
//! The input `&[u8]` is never modified. Read-only documents reject both edits
//! and saves; rejected edits leave the in-memory model unchanged; rejected
//! saves produce no output and leave the input and destination untouched.
//!
//! # Explicitly not covered or verified
//!
//! Paragraph or run moves/reordering, style-definition/theme edits, changes to
//! an existing paragraph's properties or an existing run's formatting (replace
//! runs with explicit or kept formatting instead), and non-body parts remain
//! outside this slice. The opt-in [`flow`] editor handles tables and images.
//! [`complex_objects`] inventories complex objects and permits bounded
//! label and text edits on independently verified DOCX copies.
//! For B01 [`Document`], tables, images/drawings, headers/footers,
//! footnotes/endnotes, comments, hyperlinks, fields, content controls,
//! bookmarks, lists/numbering, tracked revisions, text boxes, equations,
//! embedded objects, macros, custom XML, pagination/layout elements, font
//! shaping, print and spreadsheet/presentation formats open read-only where
//! they appear in the DOCX package subset. The separate layout engine below
//! does not change that package contract. This crate does **not** claim native
//! Microsoft Word / Office LTSC 2024 reopen or rendering qualification; that
//! real-machine comparison remains unverified and requires separately approved
//! isolation. No runtime or Drive version integration is wired here.
//!
//! # B02 deterministic pagination layout engine
//!
//! The [`pagination`] module adds a separate, pure fixed-font layout engine
//! (issue `#1024`, unblocking Word layout work). It accepts an explicit
//! [`pagination::LayoutDocument`] built from editable body paragraphs
//! ([`pagination::LayoutDocument::from_document`]) or authored directly, plus a
//! caller-supplied [`pagination::FontMetricsTable`]. It implements CJK/Latin
//! mixed line breaking with Kinsoku shori, line/paragraph spacing, indents,
//! widow/orphan control, keep-with-next/keep-lines-together, multi-section
//! page size/orientation/margins, distinct first/even/odd headers and footers,
//! and continuous or section-restarted page numbering with dynamic page/total
//! fields. Requested font families absent from the metric table emit a
//! structured [`pagination::MissingFont`] diagnostic and use an explicit
//! fallback; pagination never inserts a manual page break instead. This module
//! is not wired into runtime services and does not change the B01 package
//! edit/read-only contract (header/footer parts, section-break paragraphs and
//! manual page breaks in DOCX remain read-only for edits).
//!
//! # Heading navigation and TOCs (B05 / #1070)
//!
//! [`toc::Engine`] inspects, inserts and refreshes complex table-of-contents
//! fields on independent DOCX copies, using B02 for displayed page numbers.
//! Locked results are preserved and reported. This API leaves the B01
//! [`Document`] read-only rules in force.
//!
//! # Templates and long documents (B14 / #1073)
//!
//! [`templates::TemplateDocument`] provides independent style resolution,
//! template preview, atomic changes and undo over bounded DOCX/DOTX packages.
//! Its list, section and control model is separate from B01 and pagination.
//!
//! # Mail merge (B09 / #1026, B10 / #1131, B11 / #1160, B12 / #1172)
//!
//! [`mail_merge`] adds a pure-library CSV/XLSX data-table reader, one shared
//! placeholder mapping and isolated per-recipient previews with provenance
//! (explicit encoding, SHA-256 content version, selected worksheet), leading
//! zero/date preservation, strict per-row diagnostics and fail-closed formula
//! status (B09), plus per-recipient independent DOCX, `CleanCopy` PDF and
//! protected editable draft generation with surgical failed-row-only retries
//! (B10), batch approval (B11) and synthetic delivery (B12).
//! There is no UI wiring, outbound email, SMTP or runtime integration.
//! Native Word/Excel/Outlook Classic LTSC 2024 comparison remains unverified.
//!
//! # Contract PDF export (B08 / #1072)
//!
//! [`export_pdf`] adds a pure-Rust, zero-new-dependency PDF 1.4 exporter over
//! B01 [`Document`], B02 [`pagination::LayoutDocument`] and B04
//! [`review::ReviewDocument`]. It supports [`PdfMarkupMode::CleanCopy`] (which
//! strips deleted/moved-from text, comments, author names, timestamps, revision
//! IDs and markup metadata before pagination/rendering) vs
//! [`PdfMarkupMode::WithMarkup`] (margin change bars, callouts and
//! `/Subtype /Text` annotations for selected revisions/comments without
//! shifting body pagination), strict 1-based page ranges, WinAnsi Helvetica plus
//! Type0/CIDFontType0 `UniGB-UTF16-H` + `/ToUnicode` Unicode/CJK text, and
//! strictly validated `http`/`https`/`mailto` clickable `/Link` annotations.

#![forbid(unsafe_code)]

pub mod bookmark_ref_guard;
pub mod bookmark_ref_integrity;
pub mod branch_merge;
pub mod captions;
pub mod comment_anchor_guard;
pub mod comment_threads;
pub mod comments_part_guard;
pub mod complex_objects;
pub mod content_control_guard;
pub mod custom_xml_part_guard;
pub mod drawing_rel_guard;
mod error;
pub mod exchange;
pub mod export_pdf;
pub mod flow;
pub mod font_table_part_guard;
pub mod footnote_integrity_guard;
pub mod footnote_ref_guard;
pub mod footnote_ref_integrity;
pub mod footnotes_part_guard;
pub mod header_footer_guard;
pub mod header_footer_sections;
pub mod hyperlink_scheme_guard;
pub mod hyperlinks_rel_guard;
pub mod ltsc_2024_roundtrip;
pub mod macro_activex_guard;
pub mod mail_merge;
pub mod mail_merge_eval;
pub mod mail_merge_sanitizer;
pub mod media_embed_budget_guard;
mod model;
pub mod numbering_depth_cap;
pub mod numbering_list_plan;
pub mod numbering_part_guard;
mod package;
pub mod pagination;
pub mod redline_review_gate;
pub mod references;
pub mod review;
pub mod review_pipeline;
pub mod revision_id_guard;
mod save;
pub mod sections_part_guard;
pub mod settings_part_guard;
pub mod structural_guard;
pub mod style_cascade;
pub mod style_cascade_guard;
pub mod style_inheritance_cap;
pub mod styles_part_guard;
pub mod table_cell_merge;
pub mod table_nesting_guard;
pub mod templates;
pub mod theme_part_guard;
pub mod three_way_merge;
pub mod toc;
pub mod toc_footnote_plan;
pub mod tracked_changes;
pub mod tracked_changes_guard;
mod wordml;
pub mod wordset_compat_gate;

#[cfg(test)]
mod proptest_test;

use std::path::Path;

pub use error::{EditError, OpenError, ReadOnlyReason, SaveCopyError, SaveError};
pub use export_pdf::{
    export_document_pdf, export_layout_pdf, export_review_pdf, validate_hyperlink_uri,
    CommentFilter, MarkupOptions, PageRange, PdfExportError, PdfExportOptions, PdfExportResult,
    PdfHyperlink, PdfMarkupMode, PdfPageSelection,
};
pub use mail_merge::{
    apply_user_draft_edit, compute_data_table_content_sha256, generate_batch, parse_csv,
    parse_xlsx, retry_failed_rows, BatchConfigError, BatchError, BatchGenerationConfig,
    BatchOutputLimits, BatchRowError, BatchRowResult, BatchRowStatus, CsvOptions, DataSourceFormat,
    DataTable, DataVersion, DraftUserEdit, FieldMapping, FormulaPolicy, FormulaStatus,
    GeneratedArtifact, GeneratedRecipientItem, MailMergeAttachment, MailMergeAttachmentSpec,
    MailMergeBatchResult, MailMergeDraft, MailMergeError, MailMergeTemplate, MergeMapping,
    PreviewOutcome, RecipientPreview, RowDiagnostic, SourceEncoding, XlsxOptions,
};
pub use model::{Paragraph, ParagraphFormat, Run, RunDraft, RunFonts, RunFormat, RunStyle};

use model::{parse_edit_text, EditableDocument};
use package::DOCUMENT_PART;

/// Resource bounds applied when opening and saving a package.
///
/// The defaults are intentionally small for a first slice. Callers may use
/// [`Document::open_with_limits`] to tighten them (tests do); the same limits
/// govern edited document XML and the written package size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// Maximum compressed input size and maximum produced package size.
    pub max_package_bytes: usize,
    /// Maximum number of ZIP entries.
    pub max_entries: usize,
    /// Maximum summed declared uncompressed size of all entries; also the
    /// shared budget for actual decompressed bytes read while inspecting parts.
    pub max_total_uncompressed_bytes: usize,
    /// Maximum size of `word/document.xml`, read or rendered.
    pub max_document_xml_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_package_bytes: 32 * 1024 * 1024,
            max_entries: 512,
            max_total_uncompressed_bytes: 64 * 1024 * 1024,
            max_document_xml_bytes: 8 * 1024 * 1024,
        }
    }
}

/// An opened DOCX document: either editable within the narrow subset, or
/// read-only with the complete set of reasons that kept it out of the subset.
///
/// A read-only document exposes no paragraph model: callers must show the
/// reasons and keep the original rather than displaying a partial body as if
/// it were complete.
#[derive(Debug, Clone)]
pub struct Document {
    original: Vec<u8>,
    limits: Limits,
    reasons: Vec<ReadOnlyReason>,
    editable: Option<EditableDocument>,
}

impl Document {
    /// Open bytes as a DOCX using [`Limits::default`].
    pub fn open(bytes: &[u8]) -> Result<Self, OpenError> {
        Self::open_with_limits(bytes, &Limits::default())
    }

    /// Open bytes as a DOCX with explicit resource bounds.
    pub fn open_with_limits(bytes: &[u8], limits: &Limits) -> Result<Self, OpenError> {
        let inspection = package::inspect(bytes, limits, package::InspectionMode::Body)?;
        if !inspection.reasons.is_empty() {
            return Ok(Self {
                original: bytes.to_vec(),
                limits: limits.clone(),
                reasons: inspection.reasons,
                editable: None,
            });
        }
        let document_xml = inspection
            .document_xml
            .ok_or_else(|| OpenError::MissingPart(DOCUMENT_PART.to_string()))?;
        let text = std::str::from_utf8(&document_xml).map_err(|_| OpenError::DocumentXmlNotUtf8)?;
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let parsed = wordml::parse_document_xml(text)?;
        if !parsed.reasons.is_empty() {
            return Ok(Self {
                original: bytes.to_vec(),
                limits: limits.clone(),
                reasons: parsed.reasons,
                editable: None,
            });
        }
        let editable = parsed.editable.ok_or_else(|| {
            OpenError::InvalidDocument("no editable body model produced".to_string())
        })?;
        Ok(Self {
            original: bytes.to_vec(),
            limits: limits.clone(),
            reasons: Vec::new(),
            editable: Some(editable),
        })
    }

    /// True only when every content check is inside the supported subset.
    pub fn is_editable(&self) -> bool {
        self.editable.is_some()
    }

    /// Reasons the document is read-only; empty for editable documents.
    pub fn read_only_reasons(&self) -> &[ReadOnlyReason] {
        &self.reasons
    }

    /// Paragraphs of an editable document, or `None` for a read-only one.
    pub fn paragraphs(&self) -> Option<&[Paragraph]> {
        self.editable
            .as_ref()
            .map(|document| document.paragraphs.as_slice())
    }

    /// Whether any text or structural edit has been applied since opening.
    ///
    /// Set by [`set_run_text`](Self::set_run_text),
    /// [`set_paragraph_text`](Self::set_paragraph_text), and the structural
    /// insert, delete and rewrite methods; freshly opened and read-only
    /// documents report `false`.
    pub fn is_modified(&self) -> bool {
        self.editable
            .as_ref()
            .is_some_and(|document| document.changed)
    }

    /// Replace one run's text, preserving its raw `w:rPr` and the raw
    /// paragraph/run start tags. `\n` becomes `w:br`, `\t` becomes `w:tab`.
    ///
    /// The edit is atomic: every error returns with the model unchanged.
    pub fn set_run_text(
        &mut self,
        paragraph: usize,
        run: usize,
        text: &str,
    ) -> Result<(), EditError> {
        self.ensure_editable()?;
        let items = parse_edit_text(text)?;
        let Some(editable) = self.editable.as_mut() else {
            return Err(EditError::ReadOnly {
                reasons: self.reasons.clone(),
            });
        };
        let paragraph_count = editable.paragraphs.len();
        let target =
            editable
                .paragraphs
                .get_mut(paragraph)
                .ok_or(EditError::ParagraphOutOfRange {
                    index: paragraph,
                    count: paragraph_count,
                })?;
        let run_count = target.runs.len();
        let target_run = target.runs.get_mut(run).ok_or(EditError::RunOutOfRange {
            paragraph,
            index: run,
            count: run_count,
        })?;
        target_run.items = items;
        target_run.dirty = true;
        target.dirty = true;
        editable.changed = true;
        Ok(())
    }

    /// Replace a whole paragraph's text while preserving formatting.
    ///
    /// * An empty paragraph gains one unstyled run.
    /// * A one-run paragraph updates that run and keeps its `w:rPr`.
    /// * A paragraph whose runs all carry byte-identical raw `w:rPr` is
    ///   collapsed into its first run with that formatting (visually
    ///   identical).
    /// * A paragraph with differently formatted runs returns
    ///   [`EditError::MixedRunStyles`] and is left unchanged; edit those runs
    ///   individually with [`Document::set_run_text`] so no style is silently
    ///   flattened.
    ///
    /// The edit is atomic: every error returns with the model unchanged.
    pub fn set_paragraph_text(&mut self, paragraph: usize, text: &str) -> Result<(), EditError> {
        self.ensure_editable()?;
        let items = parse_edit_text(text)?;
        let Some(editable) = self.editable.as_mut() else {
            return Err(EditError::ReadOnly {
                reasons: self.reasons.clone(),
            });
        };
        let w_prefix = editable.w_prefix.clone();
        let paragraph_count = editable.paragraphs.len();
        let target =
            editable
                .paragraphs
                .get_mut(paragraph)
                .ok_or(EditError::ParagraphOutOfRange {
                    index: paragraph,
                    count: paragraph_count,
                })?;
        match target.runs.len() {
            0 => {
                target.runs.push(Run::new_unstyled(&w_prefix, items));
                target.dirty = true;
            }
            1 => {
                let target_run = target
                    .runs
                    .first_mut()
                    .ok_or(EditError::MixedRunStyles { paragraph })?;
                target_run.items = items;
                target_run.dirty = true;
                target.dirty = true;
            }
            _ => {
                let first_rpr = target
                    .runs
                    .first()
                    .map(|run| run.rpr_raw.clone())
                    .ok_or(EditError::MixedRunStyles { paragraph })?;
                if target.runs.iter().any(|run| run.rpr_raw != first_rpr) {
                    return Err(EditError::MixedRunStyles { paragraph });
                }
                let mut first = target
                    .runs
                    .first()
                    .cloned()
                    .ok_or(EditError::MixedRunStyles { paragraph })?;
                first.items = items;
                first.dirty = true;
                target.runs.clear();
                target.runs.push(first);
                target.dirty = true;
            }
        }
        editable.changed = true;
        Ok(())
    }

    /// Insert a new paragraph before `index`; `index == paragraphs().len()`
    /// appends after the last paragraph and before the final `w:sectPr`.
    ///
    /// The paragraph is authored from `runs` and the exposed `format`. Every
    /// existing paragraph, separator, `w:sectPr` and the document head/tail
    /// keep their raw bytes. `RunFormat::Keep` is rejected because a new
    /// paragraph has no original runs to copy formatting from. An adjacent
    /// pure-whitespace separator is reused for readability; separators that
    /// carry comments or processing instructions are never duplicated.
    ///
    /// The edit is atomic: every error returns with the model unchanged.
    pub fn insert_paragraph(
        &mut self,
        index: usize,
        runs: &[RunDraft],
        format: &ParagraphFormat,
    ) -> Result<(), EditError> {
        self.editable_mut()?.insert_paragraph(index, runs, format)
    }

    /// Delete the paragraph at `index` together with its separator.
    ///
    /// The final `w:sectPr` is kept. Deleting the last remaining paragraph
    /// leaves an editable body with zero paragraphs, which can be saved and
    /// edited again.
    ///
    /// The edit is atomic: every error returns with the model unchanged.
    pub fn delete_paragraph(&mut self, index: usize) -> Result<(), EditError> {
        self.editable_mut()?.delete_paragraph(index)
    }

    /// Insert one run at `run_index` within `paragraph`; `run_index ==
    /// runs().len()` appends after the last run.
    ///
    /// `RunFormat::Keep` indexes the paragraph's existing runs as they were
    /// before this edit, so a new run can copy a sibling run's raw `w:rPr`.
    /// Existing runs and the paragraph's raw `w:pPr` and start tag are
    /// preserved.
    ///
    /// The edit is atomic: every error returns with the model unchanged.
    pub fn insert_run(
        &mut self,
        paragraph: usize,
        run_index: usize,
        draft: &RunDraft,
    ) -> Result<(), EditError> {
        self.editable_mut()?.insert_run(paragraph, run_index, draft)
    }

    /// Delete the run at `run_index` within `paragraph`.
    ///
    /// A paragraph may be left with zero runs; it stays editable, and a later
    /// insert/rewrite can add runs again.
    ///
    /// The edit is atomic: every error returns with the model unchanged.
    pub fn delete_run(&mut self, paragraph: usize, run_index: usize) -> Result<(), EditError> {
        self.editable_mut()?.delete_run(paragraph, run_index)
    }

    /// Replace all runs of a paragraph while keeping its raw `w:pPr` and raw
    /// paragraph start tag. This is the explicit mixed-format path:
    ///
    /// * [`RunFormat::Keep`] copies the raw `w:rPr` of the paragraph's original
    ///   run at that index, losslessly preserving properties `RunStyle` does
    ///   not expose (`w:lang`, `w:szCs`, ...). Indices refer to the runs before
    ///   this edit and may be reused.
    /// * [`RunFormat::Plain`] writes no `w:rPr`.
    /// * [`RunFormat::Styled`] writes a fresh `w:rPr` rendered only from the
    ///   exposed [`RunStyle`] subset.
    ///
    /// Passing an empty slice clears the paragraph to zero runs. Unlike
    /// [`set_paragraph_text`](Self::set_paragraph_text), this method never
    /// guesses run boundaries or formatting: every written run is named by the
    /// caller. The edit is atomic: every error leaves the original runs
    /// unchanged.
    pub fn set_paragraph_runs(
        &mut self,
        paragraph: usize,
        runs: &[RunDraft],
    ) -> Result<(), EditError> {
        self.editable_mut()?.set_paragraph_runs(paragraph, runs)
    }

    /// Produce an independent DOCX copy.
    ///
    /// A document with no edits returns the exact input bytes. A read-only
    /// document cannot be saved. Edited output is rejected if its rendered
    /// `word/document.xml` or final package exceeds the configured limits.
    /// This method never mutates the input or any file.
    pub fn save(&self) -> Result<Vec<u8>, SaveError> {
        let Some(editable) = self.editable.as_ref() else {
            return Err(SaveError::ReadOnly {
                reasons: self.reasons.clone(),
            });
        };
        if !editable.changed {
            return Ok(self.original.clone());
        }
        let document_xml = editable.render();
        if document_xml.len() > self.limits.max_document_xml_bytes {
            return Err(SaveError::DocumentTooLarge {
                bytes: document_xml.len(),
                limit: self.limits.max_document_xml_bytes,
            });
        }
        save::rewrite_package(&self.original, document_xml.as_bytes(), &self.limits)
    }

    /// Save an independent copy to a **new** destination path.
    ///
    /// The destination must not exist. Saving over the original, or over any
    /// other existing file, is refused with [`SaveCopyError::DestinationExists`]
    /// before any write. A file created by a failed write is removed. The
    /// original file and any pre-existing destination are never modified.
    pub fn save_as_new_file(&self, destination: &Path) -> Result<usize, SaveCopyError> {
        save::save_as_new_file(self, destination)
    }

    fn ensure_editable(&self) -> Result<(), EditError> {
        if self.editable.is_none() {
            return Err(EditError::ReadOnly {
                reasons: self.reasons.clone(),
            });
        }
        Ok(())
    }

    fn editable_mut(&mut self) -> Result<&mut EditableDocument, EditError> {
        match self.editable.as_mut() {
            Some(editable) => Ok(editable),
            None => Err(EditError::ReadOnly {
                reasons: self.reasons.clone(),
            }),
        }
    }
}
