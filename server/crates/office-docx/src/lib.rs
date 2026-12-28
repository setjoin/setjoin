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
//!   Direct `w:vanish` keeps edited text in the DOCX while excluding it from
//!   run and paragraph text, pagination and PDF export.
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

use std::collections::BTreeSet;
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
use package::{DOCUMENT_PART, WML_NS};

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

impl EditableDocument {
    // RunStyle omits w:vanish, and empty visible runs also have no items.
    // Resolve just the requested properties in their original namespace scopes
    // before a Keep draft can replace or shift its source run.
    fn hidden_runs(
        &self,
        paragraph: usize,
        indices: impl IntoIterator<Item = usize>,
    ) -> Result<BTreeSet<usize>, EditError> {
        let target = self
            .paragraphs
            .get(paragraph)
            .ok_or(EditError::ParagraphOutOfRange {
                index: paragraph,
                count: self.paragraphs.len(),
            })?;
        // The literal local name only narrows the search. The XML parser
        // resolves aliases, scoped declarations and qualified on/off values.
        let candidates: BTreeSet<_> = indices
            .into_iter()
            .filter(|&index| {
                target
                    .runs
                    .get(index)
                    .and_then(|run| run.rpr_raw.as_deref())
                    .is_some_and(|raw| raw.contains("vanish"))
            })
            .collect();
        if candidates.is_empty() {
            return Ok(candidates);
        }
        let mut xml = self.head.clone();
        xml.push_str(&target.open_tag);
        for &index in &candidates {
            let run = &target.runs[index];
            xml.push_str(&run.open_tag);
            if let Some(properties) = &run.rpr_raw {
                xml.push_str(properties);
            }
            xml.push_str(&format!("</{}>", run.qname));
        }
        xml.push_str(&format!("</{}>", target.qname));
        xml.push_str(&self.tail);

        let invalid = || EditError::InvalidRunStyle { field: "vanish" };
        let parsed = package::parse_xml(DOCUMENT_PART, &xml).map_err(|_| invalid())?;
        let paragraph = parsed
            .root_element()
            .children()
            .find(|node| node.has_tag_name((WML_NS, "body")))
            .and_then(|body| {
                body.children()
                    .find(|node| node.has_tag_name((WML_NS, "p")))
            })
            .ok_or_else(invalid)?;
        let mut runs = paragraph
            .children()
            .filter(|n| n.has_tag_name((WML_NS, "r")));
        let mut hidden = BTreeSet::new();
        for index in candidates {
            let properties = runs
                .next()
                .and_then(|run| run.children().find(|n| n.has_tag_name((WML_NS, "rPr"))))
                .ok_or_else(invalid)?;
            if properties.children().any(|node| {
                node.has_tag_name((WML_NS, "vanish"))
                    && node
                        .attribute((WML_NS, "val"))
                        .is_none_or(|value| !package::is_false_value(value))
            }) {
                hidden.insert(index);
            }
        }
        Ok(hidden)
    }
}

impl Run {
    // Match the parser's representation of a hidden run. Materialize the
    // replacement XML before dropping the items consumed by text and layout.
    fn store_hidden_text(&mut self, w_prefix: &str) {
        self.raw = self.render(w_prefix);
        self.items = Vec::new();
        self.dirty = false;
    }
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
        let editable = self.editable_mut()?;
        let items = parse_edit_text(text)?;
        let hidden = editable.hidden_runs(paragraph, [run])?;
        let target = &mut editable.paragraphs[paragraph];
        let run_count = target.runs.len();
        let target_run = target.runs.get_mut(run).ok_or(EditError::RunOutOfRange {
            paragraph,
            index: run,
            count: run_count,
        })?;
        target_run.items = items;
        target_run.dirty = true;
        if hidden.contains(&run) {
            target_run.store_hidden_text(&editable.w_prefix);
        }
        target.dirty = true;
        editable.changed = true;
        Ok(())
    }

    /// Replace a whole paragraph's text while preserving formatting.
    ///
    /// * An empty paragraph gains one unstyled run.
    /// * A one-run paragraph updates that run and keeps its `w:rPr`.
    /// * Runs with byte-identical raw `w:rPr` and the same visibility collapse
    ///   into the first run with that formatting.
    /// * A paragraph with differently formatted runs returns
    ///   [`EditError::MixedRunStyles`] and is left unchanged; edit those runs
    ///   individually with [`Document::set_run_text`] so no style is silently
    ///   flattened.
    ///
    /// The edit is atomic: every error returns with the model unchanged.
    pub fn set_paragraph_text(&mut self, paragraph: usize, text: &str) -> Result<(), EditError> {
        let editable = self.editable_mut()?;
        let items = parse_edit_text(text)?;
        let Some(target) = editable.paragraphs.get(paragraph) else {
            return Err(EditError::ParagraphOutOfRange {
                index: paragraph,
                count: editable.paragraphs.len(),
            });
        };
        if target
            .runs
            .windows(2)
            .any(|pair| pair[0].rpr_raw != pair[1].rpr_raw)
        {
            return Err(EditError::MixedRunStyles { paragraph });
        }
        let hidden = editable.hidden_runs(paragraph, 0..target.runs.len())?;
        if !hidden.is_empty() && hidden.len() != target.runs.len() {
            return Err(EditError::MixedRunStyles { paragraph });
        }
        let target = &mut editable.paragraphs[paragraph];
        if let Some(first) = target.runs.first_mut() {
            first.items = items;
            first.dirty = true;
            if !hidden.is_empty() {
                first.store_hidden_text(&editable.w_prefix);
            }
            target.runs.truncate(1);
        } else {
            target
                .runs
                .push(Run::new_unstyled(&editable.w_prefix, items));
        }
        target.dirty = true;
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
        let editable = self.editable_mut()?;
        let hidden = match draft.format {
            RunFormat::Keep(index) => !editable.hidden_runs(paragraph, [index])?.is_empty(),
            _ => false,
        };
        editable.insert_run(paragraph, run_index, draft)?;
        if hidden {
            editable.paragraphs[paragraph].runs[run_index].store_hidden_text(&editable.w_prefix);
        }
        Ok(())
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
        let editable = self.editable_mut()?;
        let sources = runs.iter().filter_map(|draft| match draft.format {
            RunFormat::Keep(index) => Some(index),
            _ => None,
        });
        let hidden = editable.hidden_runs(paragraph, sources)?;
        editable.set_paragraph_runs(paragraph, runs)?;
        if hidden.is_empty() {
            return Ok(());
        }
        for (run, draft) in editable.paragraphs[paragraph].runs.iter_mut().zip(runs) {
            if matches!(draft.format, RunFormat::Keep(index) if hidden.contains(&index)) {
                run.store_hidden_text(&editable.w_prefix);
            }
        }
        Ok(())
    }

    /// Produce an independent DOCX copy.
    ///
    /// A document with no edits returns the exact input bytes. A read-only
    /// document cannot be saved. Edited output is rejected if its rendered
    /// `word/document.xml` exceeds the parser's node budget or if the XML or
    /// final package exceeds the configured byte limits.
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
        package::parse_xml(DOCUMENT_PART, &document_xml)
            .map_err(|error| SaveError::Package(error.to_string()))?;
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

    fn editable_mut(&mut self) -> Result<&mut EditableDocument, EditError> {
        match self.editable.as_mut() {
            Some(editable) => Ok(editable),
            None => Err(EditError::ReadOnly {
                reasons: self.reasons.clone(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};

    use zip::write::SimpleFileOptions;

    use super::*;
    use crate::pagination::LayoutDocument;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn open_body(body: &str) -> TestResult<Document> {
        let types = format!(
            "<Types xmlns='{}'><Override PartName='/{DOCUMENT_PART}' ContentType='{}'/></Types>",
            package::CONTENT_TYPES_NS,
            package::NORMAL_DOCUMENT_TYPE,
        );
        let rels = format!(
            "<Relationships xmlns='{}'>\
             <Relationship Id='r1' Type='{}' Target='{DOCUMENT_PART}'/></Relationships>",
            package::PACKAGE_RELS_NS,
            package::OFFICE_DOCUMENT_REL,
        );
        let xml = format!("<w:document xmlns:w='{WML_NS}'><w:body>{body}</w:body></w:document>");
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, part) in [
            (package::CONTENT_TYPES_PART, types),
            (package::PACKAGE_RELS_PART, rels),
            (DOCUMENT_PART, xml),
        ] {
            zip.start_file(name, SimpleFileOptions::default())?;
            zip.write_all(part.as_bytes())?;
        }
        Ok(Document::open(&zip.finish()?.into_inner())?)
    }

    #[test]
    fn hidden_run_edits_and_kept_drafts_stay_out_of_layout_and_clean_pdf() -> TestResult {
        let mut doc = open_body(&format!(
            "<w:p><w:r><w:t>Public</w:t></w:r>\
             <w:r xmlns:x='{WML_NS}'><w:rPr><x:vanish/></w:rPr></w:r></w:p>"
        ))?;
        let options = PdfExportOptions::default();
        let expected = export_document_pdf(&doc, &options)?;
        doc.set_run_text(0, 1, "first\tedit\nline")?;
        assert_eq!(export_document_pdf(&doc, &options)?, expected);
        doc.insert_run(0, 0, &RunDraft::keep("inserted", 1))?;
        assert_eq!(doc.paragraphs().ok_or("editable")?[0].text(), "Public");
        let copy = Document::open(&doc.save()?)?;
        let runs = copy.paragraphs().ok_or("editable copy")?[0].runs();
        assert!(runs[0].raw.contains("inserted"));
        assert!(runs[2].raw.contains("first"));
        assert!(runs[2].raw.contains("<w:tab/>"));
        assert!(runs[2].raw.contains("<w:br/>"));

        doc.set_paragraph_runs(
            0,
            &[
                RunDraft::plain("Public"),
                RunDraft::keep("second", 0),
                RunDraft::keep("third", 0),
            ],
        )?;
        let reopened = Document::open(&doc.save()?)?;
        let runs = reopened.paragraphs().ok_or("editable rewrite")?[0].runs();
        assert!(runs[1].raw.contains("second"));
        assert!(runs[2].raw.contains("third"));
        assert_eq!(
            LayoutDocument::from_document(&doc, options.section.clone())?,
            LayoutDocument::from_document(&reopened, options.section.clone())?
        );
        assert_eq!(export_document_pdf(&doc, &options)?, expected);
        Ok(())
    }

    #[test]
    fn paragraph_replacement_preserves_hidden_text_through_collapse_and_reedit() -> TestResult {
        let hidden = "<w:r><w:rPr><w:vanish/></w:rPr><w:t>old</w:t></w:r>";
        let mut doc = open_body(&format!("<w:p>{hidden}{hidden}</w:p>"))?;
        for text in ["collapsed", "replaced"] {
            doc.set_paragraph_text(0, text)?;
            let runs = doc.paragraphs().ok_or("editable")?[0].runs();
            assert_eq!(runs.len(), 1);
            assert_eq!(runs[0].text(), "");
            let reopened = Document::open(&doc.save()?)?;
            let paragraph = &reopened.paragraphs().ok_or("editable copy")?[0];
            assert_eq!(paragraph.text(), "");
            assert!(paragraph.runs()[0].raw.contains(text));
        }
        Ok(())
    }

    #[test]
    fn vanish_uses_scoped_names_and_explicit_off_values() -> TestResult {
        let mut doc = open_body(&format!(
            "<w:p xmlns:x='{WML_NS}'>\
             <w:r xmlns:x='urn:other'><w:rPr><x:vanish/></w:rPr></w:r>\
             <w:r><w:rPr><x:vanish/></w:rPr></w:r></w:p>\
             <w:p><w:r><w:rPr><w:vanish w:val='off'/></w:rPr></w:r></w:p>"
        ))?;
        assert_eq!(
            doc.set_paragraph_text(0, "mixed"),
            Err(EditError::MixedRunStyles { paragraph: 0 })
        );
        assert!(!doc.is_modified());
        doc.set_run_text(0, 0, "visible")?;
        doc.set_run_text(0, 1, "hidden")?;
        doc.set_paragraph_text(1, "shown")?;
        doc.insert_run(1, 1, &RunDraft::keep(" too", 0))?;
        let reopened = Document::open(&doc.save()?)?;
        for current in [&doc, &reopened] {
            let paragraphs = current.paragraphs().ok_or("editable")?;
            assert_eq!(paragraphs[0].text(), "visible");
            assert_eq!(paragraphs[1].text(), "shown too");
        }
        Ok(())
    }

    #[test]
    fn save_rejects_breaks_over_the_xml_node_limit_and_allows_retry() -> TestResult {
        let mut doc = open_body("<w:p><w:r/></w:p>")?;
        doc.set_run_text(0, 0, &"\n".repeat(1_000_000))?;
        assert!(matches!(
            doc.save(),
            Err(SaveError::Package(detail)) if detail.contains(DOCUMENT_PART)
        ));
        assert_eq!(
            doc.paragraphs().ok_or("editable")?[0].text().len(),
            1_000_000
        );
        doc.set_run_text(0, 0, "retry\nok")?;
        let reopened = Document::open(&doc.save()?)?;
        assert_eq!(
            reopened.paragraphs().ok_or("editable copy")?[0].text(),
            "retry\nok"
        );
        Ok(())
    }
}
