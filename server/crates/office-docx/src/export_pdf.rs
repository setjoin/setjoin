//! B08 contract PDF exporter (`#1072`): Clean Copy vs With Markup.
//!
//! This module is a pure-Rust, zero-new-dependency PDF 1.5 writer built on top
//! of the B02 deterministic pagination engine ([`crate::pagination`]) and the
//! B04 review model ([`crate::review`]). It has no filesystem, network,
//! database, authentication or runtime side effects: every entry point borrows
//! its input immutably (`&`) so a failed export never mutates the caller's
//! document and can always be retried cleanly.
//!
//! # Clean Copy isolation guarantee
//!
//! [`PdfMarkupMode::CleanCopy`] clones and accepts the review document before
//! pagination, drops every comment, reply, revision record, deleted/moved-from
//! text span, author name, timestamp and formatting snapshot, and only passes
//! accepted text and supported paragraph layout properties into pagination.
//! The output emits zero markup callouts, zero `/Subtype /Text` annotations, zero XMP
//! metadata, a minimal `/Info` dictionary (no `/Author`, `/Subject` or
//! `/Keywords`), and a `/ToUnicode` CMap containing only glyphs actually drawn
//! on the exported pages.
//!
//! # Encoding and font boundary
//!
//! Standard-14 Helvetica Type1 fonts (`/F1`-`/F4`) handle ASCII/WinAnsi text
//! natively with explicit width metrics. Non-WinAnsi text (Chinese, Japanese,
//! Korean, full-width punctuation and other Unicode scalar values) is emitted
//! through a Type0 composite font (`/F5`, `/BaseFont /STSong-Light`,
//! `/Encoding /UniGB-UTF16-H`, `/Subtype /CIDFontType0`,
//! `/CIDSystemInfo Adobe-GB1-4`, `/DW 1000`) in PDF 1.5 paired with a minimal
//! per-export `/ToUnicode` CMap covering only emitted glyphs so text remains
//! selectable and extractable in standard PDF readers without adding external
//! crates or font binaries. Visual font substitution depends on host PDF viewer
//! CJK fonts and is **not** embedded font subsetting; native Microsoft Word /
//! LTSC 2024 viewer comparison remains unverified.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::package::{parse_xml, WML_NS};
use crate::pagination::engine::{advance_glyph, ResolutionContext};
use crate::pagination::linebreak::is_combining_kana_mark;
use crate::pagination::{
    FontMetricsTable, Layout, LayoutConfig, LayoutDiagnostic, LayoutDocument, LayoutError,
    LayoutParagraph, PageLayout, PlacedLine, Section,
};
use crate::review::{CommentId, ReviewDocument, ReviewError, RevisionId, RevisionKind};
use crate::{Document, RunStyle};

const TWIPS_PER_POINT: f64 = 20.0;
const CHROME_FONT_PT: f64 = 8.5;
const CALLOUT_FONT_PT: f64 = 6.5;
const CALLOUT_LINE_HEIGHT_PT: f64 = 8.0;
const MAX_XREF_OFFSET: usize = 9_999_999_999;
const MAX_CMAP_BLOCK_ENTRIES: usize = 100;

/// Inclusive 1-based page range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageRange {
    /// First page (1-based, must be `>= 1`).
    pub start: usize,
    /// Last page (1-based, must be `>= start`).
    pub end: usize,
}

impl PageRange {
    /// A single 1-based page.
    pub const fn single(page: usize) -> Self {
        Self {
            start: page,
            end: page,
        }
    }

    /// An inclusive 1-based page range `[start, end]`.
    pub const fn range(start: usize, end: usize) -> Self {
        Self { start, end }
    }
}

/// Which 1-based pages of the paginated document to emit.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PdfPageSelection {
    /// Export every laid-out page in document order.
    #[default]
    All,
    /// Export explicit 1-based page ranges (validated against total pages,
    /// deduplicated in ascending order).
    Ranges(Vec<PageRange>),
}

impl PdfPageSelection {
    /// Parse a comma-separated 1-based selection such as `"1"`, `"1-3"`, or
    /// `"1-3,5"`. Empty strings, zero indices, reversed ranges and malformed
    /// tokens fail with [`PdfExportError::InvalidPageRange`].
    pub fn parse(spec: &str) -> Result<Self, PdfExportError> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err(PdfExportError::InvalidPageRange {
                detail: "page selection must not be empty".to_string(),
            });
        }
        let mut ranges = Vec::new();
        for part in trimmed.split(',') {
            let token = part.trim();
            if token.is_empty() {
                return Err(PdfExportError::InvalidPageRange {
                    detail: format!("empty segment in page selection {spec:?}"),
                });
            }
            if let Some((start_raw, end_raw)) = token.split_once('-') {
                if end_raw.contains('-') {
                    return Err(PdfExportError::InvalidPageRange {
                        detail: format!("malformed page range {token:?}"),
                    });
                }
                let start = parse_positive_page(start_raw.trim(), token)?;
                let end = parse_positive_page(end_raw.trim(), token)?;
                if start > end {
                    return Err(PdfExportError::InvalidPageRange {
                        detail: format!("reversed page range {start}-{end}"),
                    });
                }
                ranges.push(PageRange { start, end });
            } else {
                let page = parse_positive_page(token, token)?;
                ranges.push(PageRange::single(page));
            }
        }
        Ok(Self::Ranges(ranges))
    }

    fn resolve(&self, total_pages: usize) -> Result<Vec<usize>, PdfExportError> {
        if total_pages == 0 {
            return Err(PdfExportError::InvalidPageRange {
                detail: "document laid out to zero pages".to_string(),
            });
        }
        match self {
            Self::All => Ok((1..=total_pages).collect()),
            Self::Ranges(ranges) => {
                if ranges.is_empty() {
                    return Err(PdfExportError::InvalidPageRange {
                        detail: "page selection contains no ranges".to_string(),
                    });
                }
                let mut selected = BTreeSet::new();
                for range in ranges {
                    if range.start == 0 || range.end == 0 {
                        return Err(PdfExportError::InvalidPageRange {
                            detail: "page numbers are 1-based and must be at least 1".to_string(),
                        });
                    }
                    if range.start > range.end {
                        return Err(PdfExportError::InvalidPageRange {
                            detail: format!("reversed page range {}-{}", range.start, range.end),
                        });
                    }
                    if range.end > total_pages {
                        return Err(PdfExportError::InvalidPageRange {
                            detail: format!(
                                "page {} is out of bounds (document has {total_pages} pages)",
                                range.end
                            ),
                        });
                    }
                    for page in range.start..=range.end {
                        selected.insert(page);
                    }
                }
                Ok(selected.into_iter().collect())
            }
        }
    }
}

fn parse_positive_page(raw: &str, token: &str) -> Result<usize, PdfExportError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PdfExportError::InvalidPageRange {
            detail: format!("invalid page number in {token:?}"),
        });
    }
    let page = raw
        .parse::<usize>()
        .map_err(|_| PdfExportError::InvalidPageRange {
            detail: format!("page number overflow in {token:?}"),
        })?;
    if page == 0 {
        return Err(PdfExportError::InvalidPageRange {
            detail: "page numbers are 1-based and must be at least 1".to_string(),
        });
    }
    Ok(page)
}

/// Which comments to include when exporting in [`PdfMarkupMode::WithMarkup`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum CommentFilter {
    /// Include all comments and threaded replies.
    #[default]
    All,
    /// Include only unresolved comments/threads.
    UnresolvedOnly,
    /// Include only comments whose exact IDs are listed.
    Selected(BTreeSet<CommentId>),
    /// Include no comments.
    None,
}

impl CommentFilter {
    fn includes(&self, id: CommentId, resolved: bool) -> bool {
        match self {
            Self::All => true,
            Self::UnresolvedOnly => !resolved,
            Self::Selected(ids) => ids.contains(&id),
            Self::None => false,
        }
    }
}

/// Fine-grained visibility filter for [`PdfMarkupMode::WithMarkup`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarkupOptions {
    /// Whether tracked revisions (insert/delete/move/format) are rendered as
    /// callouts, change bars and `/Subtype /Text` annotations.
    pub include_revisions: bool,
    /// Optional allowlist of visible revision IDs. `None` shows all revisions
    /// when `include_revisions` is true; `Some(ids)` hides every revision not
    /// in `ids` so hidden revisions never leak.
    pub revision_ids: Option<BTreeSet<RevisionId>>,
    /// Filter selecting which comments are emitted.
    pub comments: CommentFilter,
}

impl Default for MarkupOptions {
    fn default() -> Self {
        Self {
            include_revisions: true,
            revision_ids: None,
            comments: CommentFilter::All,
        }
    }
}

impl MarkupOptions {
    /// Show all tracked revisions and all comments.
    pub fn all() -> Self {
        Self::default()
    }

    /// Show all tracked revisions and only the selected comment IDs.
    pub fn with_selected_comments(comment_ids: impl IntoIterator<Item = CommentId>) -> Self {
        Self {
            comments: CommentFilter::Selected(comment_ids.into_iter().collect()),
            ..Self::default()
        }
    }

    fn includes_revision(&self, id: RevisionId) -> bool {
        if !self.include_revisions {
            return false;
        }
        match &self.revision_ids {
            Some(ids) => ids.contains(&id),
            None => true,
        }
    }
}

/// Export visibility mode: clean accepted contract vs marked-up review copy.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PdfMarkupMode {
    /// Accepted/clean contract view. Strips all deleted/moved-from text,
    /// comment bodies, reviewer authors, timestamps, revision IDs, formatting
    /// change snapshots, change bars and markup annotations before rendering.
    #[default]
    CleanCopy,
    /// Renders accepted body layout identically to `CleanCopy` plus visible
    /// margin change bars, callouts and `/Subtype /Text` annotations for
    /// selected revisions and comments without disturbing body pagination.
    WithMarkup(MarkupOptions),
}

/// Explicit clickable hyperlink anchored to a visible substring in one
/// rendered paragraph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdfHyperlink {
    /// Zero-based paragraph index.
    pub paragraph_index: usize,
    /// Visible link text to match across runs and soft wraps in that paragraph.
    pub text: String,
    /// Target URI (strictly validated: `http://`, `https://`, or `mailto:`).
    pub uri: String,
}

/// Options controlling PDF export layout, markup visibility, page selection
/// and safe hyperlinks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdfExportOptions {
    /// Section geometry, paper size, orientation, margins and headers/footers.
    pub section: Section,
    /// Deterministic font metrics table used by the B02 pagination engine.
    pub metrics: FontMetricsTable,
    /// Pagination configuration (default font size, families, fallback, tabs).
    pub layout_config: LayoutConfig,
    /// Clean copy vs markup view.
    pub markup_mode: PdfMarkupMode,
    /// Which 1-based pages to emit.
    pub page_selection: PdfPageSelection,
    /// Optional document title placed in `/Info /Title`. Never populated with
    /// reviewer/revision data automatically.
    pub title: Option<String>,
    /// Automatically detect safe `http://`, `https://` and `mailto:` links in
    /// rendered body lines.
    pub auto_detect_links: bool,
    /// Explicit hyperlinks validated strictly before PDF emission.
    pub hyperlinks: Vec<PdfHyperlink>,
}

impl Default for PdfExportOptions {
    fn default() -> Self {
        Self {
            section: Section::a4(),
            metrics: FontMetricsTable::synthetic(),
            layout_config: LayoutConfig::default(),
            markup_mode: PdfMarkupMode::CleanCopy,
            page_selection: PdfPageSelection::All,
            title: None,
            auto_detect_links: true,
            hyperlinks: Vec::new(),
        }
    }
}

/// Export output bytes and deterministic summary metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdfExportResult {
    /// Complete `%PDF-1.5` bytes.
    pub bytes: Vec<u8>,
    /// Total laid-out pages of the full document prior to page-range filtering.
    pub total_pages: usize,
    /// 1-based page numbers emitted in `bytes`.
    pub exported_pages: Vec<usize>,
    /// Markup mode applied to produce this PDF.
    pub markup_mode: PdfMarkupMode,
    /// Number of clickable `/Subtype /Link` annotations emitted.
    pub hyperlink_count: usize,
    /// Number of `/Subtype /Text` review annotations emitted (always `0` for
    /// [`PdfMarkupMode::CleanCopy`]).
    pub markup_annotation_count: usize,
    /// True when the Type0/CIDFontType0 Unicode font (`/F5` + `/ToUnicode`)
    /// was emitted because exported text contained non-WinAnsi characters.
    pub used_unicode_font: bool,
    /// Structured pagination diagnostics (such as missing fonts measured with
    /// fallback).
    pub diagnostics: Vec<LayoutDiagnostic>,
}

/// Structured error returned when PDF export cannot complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PdfExportError {
    /// B02 layout failure (including read-only B01 documents).
    Layout(LayoutError),
    /// Invalid, empty, zero-based, reversed or out-of-bounds page selection.
    InvalidPageRange {
        /// Human-readable explanation.
        detail: String,
    },
    /// Explicit hyperlink URI failed strict scheme or safety validation.
    UnsafeHyperlinkUri {
        /// Rejected URI string.
        uri: String,
        /// Why it was rejected.
        detail: String,
    },
    /// Failure inspecting review annotations or tracked changes.
    Review(ReviewError),
    /// Internal PDF writer failure or limit violation.
    Pdf(String),
}

impl fmt::Display for PdfExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Layout(err) => write!(f, "PDF layout error: {err}"),
            Self::InvalidPageRange { detail } => write!(f, "invalid PDF page range: {detail}"),
            Self::UnsafeHyperlinkUri { uri, detail } => {
                write!(f, "unsafe PDF hyperlink URI {uri:?}: {detail}")
            }
            Self::Review(err) => write!(f, "PDF review error: {err}"),
            Self::Pdf(detail) => write!(f, "PDF writer error: {detail}"),
        }
    }
}

impl std::error::Error for PdfExportError {}

impl From<LayoutError> for PdfExportError {
    fn from(err: LayoutError) -> Self {
        Self::Layout(err)
    }
}

impl From<ReviewError> for PdfExportError {
    fn from(err: ReviewError) -> Self {
        Self::Review(err)
    }
}

/// Export an editable B01 [`Document`] to PDF bytes without mutating it.
///
/// Read-only documents fail cleanly with [`PdfExportError::Layout`] wrapping
/// [`LayoutError::ReadOnlyDocument`] and remain unchanged for retry.
pub fn export_document_pdf(
    document: &Document,
    options: &PdfExportOptions,
) -> Result<PdfExportResult, PdfExportError> {
    let layout_doc = LayoutDocument::from_document(document, options.section.clone())?;
    export_layout_with_markup(&layout_doc, &[], options)
}

/// Export a B02 [`LayoutDocument`] directly to PDF bytes without mutating it.
///
/// Preserves all sections, orientations, margins, headers/footers and page
/// numbering configured on `layout_doc`.
pub fn export_layout_pdf(
    layout_doc: &LayoutDocument,
    options: &PdfExportOptions,
) -> Result<PdfExportResult, PdfExportError> {
    export_layout_with_markup(layout_doc, &[], options)
}

/// Export a B04 [`ReviewDocument`] to PDF bytes without mutating it.
///
/// In [`PdfMarkupMode::CleanCopy`], the function clones and accepts all
/// revisions and drops every comment, author, timestamp, revision ID,
/// deleted/moved-from text span and formatting snapshot before constructing
/// the [`LayoutDocument`], so private review data never enters pagination or
/// PDF emission.
///
/// In [`PdfMarkupMode::WithMarkup`], the body is laid out from the exact same
/// accepted text (preserving identical page counts, line wraps, headers,
/// footers and page numbers), while selected revisions and comments are
/// rendered as margin change bars, compact callouts and `/Subtype /Text`
/// annotations in strict reading order.
pub fn export_review_pdf(
    review: &ReviewDocument,
    options: &PdfExportOptions,
) -> Result<PdfExportResult, PdfExportError> {
    // Always validate explicit hyperlinks upfront before any work.
    for link in &options.hyperlinks {
        let _ = validate_hyperlink_uri(&link.uri)?;
    }
    let mut accepted = review.clone();
    accepted.accept_all();
    let mut layout_doc = LayoutDocument::new(options.section.clone());
    for idx in 0..accepted.paragraph_count() {
        let mut paragraph = LayoutParagraph::text(accepted.raw_paragraph_text(idx)?);
        let properties = accepted.paragraph_properties(idx)?;
        if !properties.is_empty() {
            // Review stores the canonical children of the current w:pPr.
            let xml = format!(r#"<w:pPr xmlns:w="{WML_NS}">{properties}</w:pPr>"#);
            let parsed = parse_xml("word/document.xml#pPr", &xml).map_err(|_| {
                ReviewError::InvalidFormatting("invalid accepted paragraph properties".into())
            })?;
            crate::pagination::apply_properties(&mut paragraph, parsed.root_element());
        }
        layout_doc.append_paragraph(paragraph);
    }

    let markup_entries = match &options.markup_mode {
        PdfMarkupMode::CleanCopy => Vec::new(),
        PdfMarkupMode::WithMarkup(markup_opts) => {
            collect_markup_entries(review, &accepted, markup_opts)?
        }
    };
    drop(accepted);

    export_layout_with_markup(&layout_doc, &markup_entries, options)
}

#[derive(Debug, Clone)]
enum MarkupKind {
    Insert,
    Delete,
    Move,
    FormatChange,
    Comment,
    Reply { parent_id: CommentId },
}

impl MarkupKind {
    fn tag(&self) -> &'static str {
        match self {
            Self::Insert => "INS",
            Self::Delete => "DEL",
            Self::Move => "MOVE",
            Self::FormatChange => "FMT",
            Self::Comment => "CMT",
            Self::Reply { .. } => "REPLY",
        }
    }

    fn subject(&self) -> &'static str {
        match self {
            Self::Insert => "Insert",
            Self::Delete => "Delete",
            Self::Move => "Move",
            Self::FormatChange => "FormatChange",
            Self::Comment => "Comment",
            Self::Reply { .. } => "Reply",
        }
    }

    fn rgb(&self) -> (f64, f64, f64) {
        match self {
            Self::Insert => (0.10, 0.35, 0.75),
            Self::Delete => (0.78, 0.12, 0.12),
            Self::Move => (0.05, 0.50, 0.45),
            Self::FormatChange => (0.50, 0.25, 0.68),
            Self::Comment | Self::Reply { .. } => (0.85, 0.55, 0.05),
        }
    }
}

#[derive(Debug, Clone)]
struct MarkupEntry {
    paragraph_index: usize,
    char_offset: usize,
    id: u32,
    kind: MarkupKind,
    author: String,
    timestamp_utc: String,
    text: String,
    resolved: bool,
}

impl MarkupEntry {
    fn formatted_callout(&self) -> String {
        let label = match self.kind {
            MarkupKind::Reply { parent_id } => format!("[REPLY #{}->#{}]", self.id, parent_id),
            _ => format!("[{} #{}]", self.kind.tag(), self.id),
        };
        let status = if self.resolved { " [resolved]" } else { "" };
        format!(
            "{label} {} ({}){status}: {}",
            self.author,
            self.timestamp_utc,
            collapse_newlines(&self.text)
        )
    }

    fn annotation_contents(&self) -> String {
        let label = match self.kind {
            MarkupKind::Reply { parent_id } => format!("[REPLY #{}->#{}]", self.id, parent_id),
            _ => format!("[{} #{}]", self.kind.tag(), self.id),
        };
        let status = if self.resolved { " [resolved]" } else { "" };
        format!("{label}{status} {}", self.text)
    }
}

fn collapse_newlines(text: &str) -> String {
    text.replace("\r\n", " ").replace(['\r', '\n', '\t'], " ")
}

#[derive(Debug, Clone)]
struct ExcludedRevisionSpan {
    paragraph: usize,
    start: usize,
    end: usize,
    kind: RevisionKind,
}

fn slice_chars_excluding_hidden(
    text: &str,
    paragraph: usize,
    start: usize,
    end: usize,
    own_kind: RevisionKind,
    excluded: &[ExcludedRevisionSpan],
) -> String {
    let len = end.saturating_sub(start);
    let mut hidden = vec![false; len];
    for ex in excluded {
        if ex.paragraph != paragraph {
            continue;
        }
        let strictly_nested =
            ex.start >= start && ex.end <= end && (ex.start > start || ex.end < end);
        let equal_opposite = ex.start == start
            && ex.end == end
            && matches!(
                (own_kind, ex.kind),
                (RevisionKind::Insert, RevisionKind::Delete)
                    | (RevisionKind::Delete, RevisionKind::Insert)
            );
        if strictly_nested || equal_opposite {
            let h_start = ex.start.max(start) - start;
            let h_end = ex.end.min(end) - start;
            for flag in &mut hidden[h_start..h_end] {
                *flag = true;
            }
        }
    }
    text.chars()
        .skip(start)
        .take(len)
        .enumerate()
        .filter_map(|(offset, ch)| if hidden[offset] { None } else { Some(ch) })
        .collect()
}

fn raw_to_accepted_char_offset(raw_offset: usize, removed_flags: &[bool]) -> usize {
    let limit = raw_offset.min(removed_flags.len());
    removed_flags[..limit]
        .iter()
        .filter(|&&removed| !removed)
        .count()
}

fn build_removed_char_flags(review: &ReviewDocument) -> Result<Vec<Vec<bool>>, PdfExportError> {
    let mut flags: Vec<Vec<bool>> = Vec::with_capacity(review.paragraph_count());
    for idx in 0..review.paragraph_count() {
        // Keep hard breaks in accepted offsets unless the revision removes them.
        flags.push(vec![false; review.raw_paragraph_text(idx)?.chars().count()]);
    }
    for rev in review.revisions() {
        match rev.kind() {
            RevisionKind::Delete => {
                let span = review.revision_span(rev.id())?;
                if let Some(p_flags) = flags.get_mut(span.paragraph) {
                    let end = span.end.min(p_flags.len());
                    for flag in &mut p_flags[span.start.min(end)..end] {
                        *flag = true;
                    }
                }
            }
            RevisionKind::Move => {
                let mv = review.move_range(rev.id())?;
                if let Some(p_flags) = flags.get_mut(mv.source.paragraph) {
                    let end = mv.source.end.min(p_flags.len());
                    for flag in &mut p_flags[mv.source.start.min(end)..end] {
                        *flag = true;
                    }
                }
            }
            RevisionKind::Insert | RevisionKind::FormatChange => {}
        }
    }
    Ok(flags)
}

fn collect_markup_entries(
    review: &ReviewDocument,
    accepted: &ReviewDocument,
    options: &MarkupOptions,
) -> Result<Vec<MarkupEntry>, PdfExportError> {
    let removed_flags = build_removed_char_flags(review)?;
    let mut excluded_spans: Vec<ExcludedRevisionSpan> = Vec::new();
    for rev in review.revisions() {
        if matches!(rev.kind(), RevisionKind::Insert | RevisionKind::Delete)
            && !options.includes_revision(rev.id())
        {
            let span = review.revision_span(rev.id())?;
            excluded_spans.push(ExcludedRevisionSpan {
                paragraph: span.paragraph,
                start: span.start,
                end: span.end,
                kind: rev.kind(),
            });
        }
    }

    let mut entries = Vec::new();
    if options.include_revisions {
        for rev in review.revisions() {
            if !options.includes_revision(rev.id()) {
                continue;
            }
            match rev.kind() {
                RevisionKind::Insert | RevisionKind::Delete => {
                    let span = review.revision_span(rev.id())?;
                    let raw = review.raw_paragraph_text(span.paragraph)?;
                    let text = slice_chars_excluding_hidden(
                        &raw,
                        span.paragraph,
                        span.start,
                        span.end,
                        rev.kind(),
                        &excluded_spans,
                    );
                    let accepted_offset = removed_flags
                        .get(span.paragraph)
                        .map(|f| raw_to_accepted_char_offset(span.start, f))
                        .unwrap_or(span.start);
                    entries.push(MarkupEntry {
                        paragraph_index: span.paragraph,
                        char_offset: accepted_offset,
                        id: rev.id(),
                        kind: if rev.kind() == RevisionKind::Insert {
                            MarkupKind::Insert
                        } else {
                            MarkupKind::Delete
                        },
                        author: rev.author().as_str().to_string(),
                        timestamp_utc: rev.timestamp_utc().as_str().to_string(),
                        text,
                        resolved: false,
                    });
                }
                RevisionKind::Move => {
                    let mv = review.move_range(rev.id())?;
                    let raw_src = review.raw_paragraph_text(mv.source.paragraph)?;
                    let filtered_text = slice_chars_excluding_hidden(
                        &raw_src,
                        mv.source.paragraph,
                        mv.source.start,
                        mv.source.end,
                        RevisionKind::Move,
                        &excluded_spans,
                    );
                    let accepted_offset = removed_flags
                        .get(mv.destination.paragraph)
                        .map(|f| raw_to_accepted_char_offset(mv.destination.start, f))
                        .unwrap_or(mv.destination.start);
                    entries.push(MarkupEntry {
                        paragraph_index: mv.destination.paragraph,
                        char_offset: accepted_offset,
                        id: rev.id(),
                        kind: MarkupKind::Move,
                        author: rev.author().as_str().to_string(),
                        timestamp_utc: rev.timestamp_utc().as_str().to_string(),
                        text: format!("{filtered_text} (from p{})", mv.source.paragraph),
                        resolved: false,
                    });
                }
                RevisionKind::FormatChange => {
                    let span = review.revision_span(rev.id())?;
                    let scope = rev
                        .format_change_scope()
                        .map(|s| format!("{s:?}"))
                        .unwrap_or_else(|| "Format".to_string());
                    let accepted_offset = removed_flags
                        .get(span.paragraph)
                        .map(|f| raw_to_accepted_char_offset(span.start, f))
                        .unwrap_or(span.start);
                    entries.push(MarkupEntry {
                        paragraph_index: span.paragraph,
                        char_offset: accepted_offset,
                        id: rev.id(),
                        kind: MarkupKind::FormatChange,
                        author: rev.author().as_str().to_string(),
                        timestamp_utc: rev.timestamp_utc().as_str().to_string(),
                        text: format!("{scope} p{}[{}..{}]", span.paragraph, span.start, span.end),
                        resolved: false,
                    });
                }
            }
        }
    }

    // Acceptance relocates thread roots (including their replies) on moves.
    // These offsets already account for deletions and include hard breaks.
    for comment in accepted.comments() {
        if !options
            .comments
            .includes(comment.id(), comment.is_resolved())
        {
            continue;
        }
        let anchor = accepted.comment_anchor(comment.id())?;
        let kind = match comment.parent_id() {
            Some(parent_id) => MarkupKind::Reply { parent_id },
            None => MarkupKind::Comment,
        };
        entries.push(MarkupEntry {
            paragraph_index: anchor.paragraph,
            char_offset: anchor.start,
            id: comment.id(),
            kind,
            author: comment.author().as_str().to_string(),
            timestamp_utc: comment.timestamp_utc().as_str().to_string(),
            text: comment.body().to_string(),
            resolved: comment.is_resolved(),
        });
    }

    entries.sort_by_key(|entry| (entry.paragraph_index, entry.char_offset, entry.id));
    Ok(entries)
}

#[derive(Debug, Clone, Copy)]
struct PlacedLineAnchor {
    page_index: usize,
    line_index_on_page: usize,
    byte_start: usize,
    char_start: usize,
    y_twips: i32,
    height_twips: i32,
}

#[derive(Debug, Clone)]
struct AnchoredMarkup<'a> {
    entry: &'a MarkupEntry,
    line_index_on_page: Option<usize>,
    anchor_y_twips: Option<i32>,
    anchor_height_twips: Option<i32>,
}

fn build_paragraph_line_spans(doc: &LayoutDocument, layout: &Layout) -> Vec<Vec<PlacedLineAnchor>> {
    let mut spans = Vec::with_capacity(doc.paragraphs().len());
    let mut placed = layout
        .pages
        .iter()
        .flat_map(|page| page.lines.iter().enumerate());
    for (paragraph, placement) in doc.paragraphs().iter().zip(&layout.paragraphs) {
        // Placed text omits hard breaks. Consume one only at its actual
        // source position, never at a soft wrap or a page boundary alone.
        let mut breaks = paragraph
            .runs
            .iter()
            .flat_map(|run| run.text.bytes())
            .enumerate()
            .filter_map(|(i, byte)| (byte == b'\n').then_some(i))
            .peekable();
        let mut lines = Vec::with_capacity(placement.line_count);
        let (mut byte_start, mut char_start) = (0, 0);
        for (line_index_on_page, line) in placed.by_ref().take(placement.line_count) {
            lines.push(PlacedLineAnchor {
                page_index: line.page_index,
                line_index_on_page,
                byte_start,
                char_start,
                y_twips: line.y_twips,
                height_twips: line.height_twips,
            });
            byte_start += line.text.len();
            char_start += line.text.chars().count();
            if breaks.next_if_eq(&byte_start).is_some() {
                byte_start += 1;
                char_start += 1;
            }
        }
        spans.push(lines);
    }
    spans
}

fn resolve_markup_anchor<'a>(
    entry: &'a MarkupEntry,
    line_spans: &[Vec<PlacedLineAnchor>],
) -> (usize, AnchoredMarkup<'a>) {
    if let Some(lines) = line_spans.get(entry.paragraph_index) {
        // Each hard break belongs to the line it terminates. A collapsed
        // anchor at an empty line's start (even at paragraph end) owns that
        // line, while a soft-wrap boundary belongs to the following line.
        let end = lines.partition_point(|line| line.char_start <= entry.char_offset);
        if let Some(matched) = lines[..end].last() {
            return (
                matched.page_index,
                AnchoredMarkup {
                    entry,
                    line_index_on_page: Some(matched.line_index_on_page),
                    anchor_y_twips: Some(matched.y_twips),
                    anchor_height_twips: Some(matched.height_twips),
                },
            );
        }
    }
    (
        0,
        AnchoredMarkup {
            entry,
            line_index_on_page: None,
            anchor_y_twips: None,
            anchor_height_twips: None,
        },
    )
}

struct BodyLayout<'a> {
    lines: Vec<Vec<PlacedLineAnchor>>,
    // Exclusive run ends in the same source scalar coordinates as lines.
    runs: Vec<Vec<(usize, &'a RunStyle)>>,
    metrics: ResolutionContext<'a>,
    config: &'a LayoutConfig,
}

impl<'a> BodyLayout<'a> {
    fn new(doc: &'a LayoutDocument, layout: &Layout, options: &'a PdfExportOptions) -> Self {
        let runs = doc
            .paragraphs()
            .iter()
            .map(|paragraph| {
                let mut end = 0;
                paragraph
                    .runs
                    .iter()
                    .map(|run| {
                        end += run.text.chars().count();
                        (end, &run.style)
                    })
                    .collect()
            })
            .collect();
        Self {
            lines: build_paragraph_line_spans(doc, layout),
            runs,
            metrics: ResolutionContext::new(&options.metrics, &options.layout_config),
            config: &options.layout_config,
        }
    }

    fn position_line(&mut self, line: &PlacedLine) -> Vec<TextSpan> {
        // Seek by the full layout so page selection never restarts a paragraph.
        let start = self.lines[line.paragraph_index][line.line_index].char_start;
        let runs = &self.runs[line.paragraph_index];
        let mut index = runs.partition_point(|&(end, _)| end <= start);
        let x = f64::from(line.x_twips) / TWIPS_PER_POINT;
        let mut advance_twips = 0;
        let mut previous_metrics = None;
        position_text(&line.text, x, |offset, ch, _| {
            while runs[index].0 <= start + offset {
                index += 1;
            }
            let style = runs[index].1;
            let half_points = style
                .size_half_points
                .filter(|&size| size > 0)
                .unwrap_or(self.config.default_font_size_half_points);
            let font = TextFont {
                pt: f64::from(half_points) / 2.0,
                bold: style.bold,
                italic: style.italic,
            };
            let (mut glyph, metrics) =
                self.metrics
                    .measure_with_metrics(line.paragraph_index, index, ch, style);
            // A single PDF scale would average the advances of distinct
            // families sharing one face. Compare immutable table entries so
            // runs using the same fallback can still share a text span.
            let metrics_changed = previous_metrics
                .replace(metrics)
                .is_some_and(|previous| !std::ptr::eq(previous, metrics));
            advance_twips = advance_glyph(
                &mut glyph,
                advance_twips,
                self.config.default_tab_stop_twips,
            );
            let width = f64::from(glyph.advance_twips) / TWIPS_PER_POINT;
            (font, width, metrics_changed)
        })
    }
}

fn export_layout_with_markup(
    layout_doc: &LayoutDocument,
    markup_entries: &[MarkupEntry],
    options: &PdfExportOptions,
) -> Result<PdfExportResult, PdfExportError> {
    // Validate explicit hyperlinks before layout/export so failures are atomic.
    let mut validated_links: BTreeMap<usize, Vec<(&str, String)>> = BTreeMap::new();
    for link in &options.hyperlinks {
        if link.text.is_empty() {
            return Err(PdfExportError::UnsafeHyperlinkUri {
                uri: link.uri.clone(),
                detail: "hyperlink visible text must not be empty".to_string(),
            });
        }
        let safe_uri = validate_hyperlink_uri(&link.uri)?;
        validated_links
            .entry(link.paragraph_index)
            .or_default()
            .push((&link.text, safe_uri));
    }

    let links: Vec<_> = layout_doc
        .paragraphs()
        .iter()
        .enumerate()
        .map(|(index, paragraph)| {
            let explicit = validated_links
                .get(&index)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            collect_paragraph_links(paragraph, options.auto_detect_links, explicit)
        })
        .collect();
    let layout: Layout = layout_doc.layout(&options.metrics, &options.layout_config)?;
    let total_pages = layout.page_count();
    let exported_pages = options.page_selection.resolve(total_pages)?;
    let mut body = BodyLayout::new(layout_doc, &layout, options);
    let tab_stop_pt = options.layout_config.default_tab_stop_twips.max(1) as f64 / TWIPS_PER_POINT;

    // Group markup entries by their exact owning 0-based page index.
    let mut markup_by_page: BTreeMap<usize, Vec<AnchoredMarkup<'_>>> = BTreeMap::new();
    for entry in markup_entries {
        let (page_idx, anchored) = resolve_markup_anchor(entry, &body.lines);
        markup_by_page.entry(page_idx).or_default().push(anchored);
    }

    let mut unicode_glyphs: BTreeSet<char> = BTreeSet::new();
    let mut rendered_pages: Vec<RenderedPage> = Vec::with_capacity(exported_pages.len());
    let mut hyperlink_count = 0usize;
    let mut markup_annotation_count = 0usize;

    for &page_num in &exported_pages {
        let page_idx = page_num - 1;
        let page = &layout.pages[page_idx];
        let page_markup = markup_by_page
            .get(&page_idx)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let (rendered, overflow) = render_page(
            page,
            &mut body,
            tab_stop_pt,
            &links,
            page_markup,
            &mut unicode_glyphs,
        );
        hyperlink_count += rendered.hyperlink_count;
        markup_annotation_count += rendered.markup_annotation_count;
        rendered_pages.push(rendered);

        // Emit printable continuation page(s) for any markup callout lines that
        // did not fit in the originating page's margin/strip area.
        if !overflow.is_empty() {
            rendered_pages.extend(render_continuation_markup_pages(
                page,
                &overflow,
                tab_stop_pt,
                &mut unicode_glyphs,
            )?);
        }
    }

    let used_unicode_font = !unicode_glyphs.is_empty();
    let bytes = build_pdf_document(&rendered_pages, options.title.as_deref(), &unicode_glyphs)?;

    Ok(PdfExportResult {
        bytes,
        total_pages,
        exported_pages,
        markup_mode: options.markup_mode.clone(),
        hyperlink_count,
        markup_annotation_count,
        used_unicode_font,
        diagnostics: layout.diagnostics,
    })
}

/// Strictly validate and ASCII-normalize a hyperlink URI.
///
/// Only `http://`, `https://`, and `mailto:` (ASCII case-insensitive) are
/// permitted. Control characters and spaces are rejected; non-ASCII UTF-8 bytes
/// are percent-encoded so the emitted PDF `/URI (...)` string is strictly safe
/// printable ASCII.
pub fn validate_hyperlink_uri(uri: &str) -> Result<String, PdfExportError> {
    if uri.is_empty() {
        return Err(PdfExportError::UnsafeHyperlinkUri {
            uri: uri.to_string(),
            detail: "URI must not be empty".to_string(),
        });
    }
    for byte in uri.bytes() {
        if byte < 0x20 || byte == 0x7F || byte == b' ' {
            return Err(PdfExportError::UnsafeHyperlinkUri {
                uri: uri.to_string(),
                detail: format!("URI contains forbidden byte 0x{byte:02X}"),
            });
        }
    }
    let lower = uri.to_ascii_lowercase();
    if let Some(rest) = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
    {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() {
            return Err(PdfExportError::UnsafeHyperlinkUri {
                uri: uri.to_string(),
                detail: "HTTP(S) URI must include a non-empty host".to_string(),
            });
        }
    } else if let Some(rest) = lower.strip_prefix("mailto:") {
        let addr = rest.split('?').next().unwrap_or("");
        let mut parts = addr.split('@');
        let local = parts.next().unwrap_or("");
        let domain = parts.next().unwrap_or("");
        if local.is_empty() || domain.is_empty() || parts.next().is_some() || domain.contains('/') {
            return Err(PdfExportError::UnsafeHyperlinkUri {
                uri: uri.to_string(),
                detail: "mailto URI must contain a valid address".to_string(),
            });
        }
    } else {
        let scheme = uri.split(':').next().unwrap_or(uri);
        return Err(PdfExportError::UnsafeHyperlinkUri {
            uri: uri.to_string(),
            detail: format!(
                "disallowed URI scheme {scheme:?}; only http, https and mailto are allowed"
            ),
        });
    }
    Ok(percent_encode_non_ascii(uri))
}

fn percent_encode_non_ascii(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if (0x21..=0x7E).contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[derive(Debug, Clone)]
enum PdfAnnotation {
    Link {
        rect: [f64; 4],
        uri: String,
    },
    TextNote {
        rect: [f64; 4],
        rgb: (f64, f64, f64),
        author: String,
        subject: String,
        contents: String,
        pdf_date: String,
    },
}

struct RenderedPage {
    width_pt: f64,
    height_pt: f64,
    content: Vec<u8>,
    annotations: Vec<PdfAnnotation>,
    hyperlink_count: usize,
    markup_annotation_count: usize,
}

struct OverflowCallout {
    rgb: (f64, f64, f64),
    text: String,
}

fn render_page(
    page: &PageLayout,
    body: &mut BodyLayout<'_>,
    tab_stop_pt: f64,
    links: &[Vec<ParagraphLink>],
    markup_entries: &[AnchoredMarkup<'_>],
    unicode_glyphs: &mut BTreeSet<char>,
) -> (RenderedPage, Vec<OverflowCallout>) {
    let width_pt = page.page_size.width_twips as f64 / TWIPS_PER_POINT;
    let height_pt = page.page_size.height_twips as f64 / TWIPS_PER_POINT;
    let body_left_pt = page.body_rect.x_twips as f64 / TWIPS_PER_POINT;
    let body_right_pt =
        (page.body_rect.x_twips + page.body_rect.width_twips) as f64 / TWIPS_PER_POINT;
    let body_bottom_pt =
        height_pt - (page.body_rect.y_twips + page.body_rect.height_twips) as f64 / TWIPS_PER_POINT;

    let mut content: Vec<u8> = Vec::with_capacity(1024);
    let mut annotations: Vec<PdfAnnotation> = Vec::new();
    let mut overflow_callouts: Vec<OverflowCallout> = Vec::new();
    let mut hyperlink_count = 0usize;
    let mut markup_annotation_count = 0usize;

    // 1. Header (reading order: top).
    if let Some(header) = &page.header {
        if !header.text.is_empty() {
            let x = header.rect.x_twips as f64 / TWIPS_PER_POINT;
            let baseline =
                height_pt - (header.rect.y_twips as f64 / TWIPS_PER_POINT) - CHROME_FONT_PT;
            content.extend_from_slice(b"0 g\n");
            emit_mixed_text_run(
                &mut content,
                &header.text,
                x,
                baseline,
                CHROME_FONT_PT,
                tab_stop_pt,
                unicode_glyphs,
            );
        }
    }

    // 2. Body lines in strict top-to-bottom reading order.
    for line in &page.lines {
        let spans = body.position_line(line);
        let baseline_pt = height_pt - line.baseline_y_twips as f64 / TWIPS_PER_POINT;
        if !spans.is_empty() {
            content.extend_from_slice(b"0 g\n");
            for span in &spans {
                span.emit(&mut content, &line.text, baseline_pt, unicode_glyphs);
            }
        }

        // Intersect logical links with this line, even on a partial page selection.
        let start = body.lines[line.paragraph_index][line.line_index].byte_start;
        let paragraph_links = &links[line.paragraph_index];
        let first = paragraph_links.partition_point(|link| link.end <= start);
        for link in paragraph_links[first..]
            .iter()
            .take_while(|link| link.start < start + line.text.len())
        {
            let Some(rect) = span_rect(
                &line.text,
                link.start.saturating_sub(start),
                (link.end - start).min(line.text.len()),
                &spans,
                baseline_pt,
                width_pt,
                height_pt,
            ) else {
                continue;
            };
            // Subtle underline visual cue for clickable link.
            content.extend_from_slice(b"q\n0.5 w\n0.05 0.30 0.72 RG\n");
            push_num(&mut content, rect[0]);
            content.push(b' ');
            push_num(&mut content, baseline_pt - 1.2);
            content.extend_from_slice(b" m ");
            push_num(&mut content, rect[2]);
            content.push(b' ');
            push_num(&mut content, baseline_pt - 1.2);
            content.extend_from_slice(b" l S\nQ\n");
            annotations.push(PdfAnnotation::Link {
                rect,
                uri: link.uri.clone(),
            });
            hyperlink_count += 1;
        }
    }

    // 3. Markup layer (empty in CleanCopy — impossible to leak).
    if !markup_entries.is_empty() {
        let bar_x = (body_left_pt - 8.0).max(4.0);
        for anchored in markup_entries {
            let (r, g, b) = anchored.entry.kind.rgb();
            if let (Some(y_twips), Some(h_twips)) =
                (anchored.anchor_y_twips, anchored.anchor_height_twips)
            {
                let top_y = height_pt - y_twips as f64 / TWIPS_PER_POINT;
                let line_h = h_twips as f64 / TWIPS_PER_POINT;
                content.extend_from_slice(b"q\n2 w\n");
                push_rgb(&mut content, r, g, b, true);
                push_num(&mut content, bar_x);
                content.push(b' ');
                push_num(&mut content, top_y - line_h);
                content.extend_from_slice(b" m ");
                push_num(&mut content, bar_x);
                content.push(b' ');
                push_num(&mut content, top_y);
                content.extend_from_slice(b" l S\nQ\n");
            }
        }

        // Render compact readable markup callouts in right margin when wide
        // enough, otherwise in a clean strip below body without touching body
        // pagination. Any lines that do not fit overflow to printable
        // continuation page(s).
        let right_margin_pt = width_pt - body_right_pt;
        let footer_top_pt = page
            .footer
            .as_ref()
            .map(|f| height_pt - f.rect.y_twips as f64 / TWIPS_PER_POINT)
            .unwrap_or(18.0);
        let (box_x, box_width, mut cursor_y) = if right_margin_pt >= 110.0 {
            let x = body_right_pt + 8.0;
            let w = width_pt - x - 6.0;
            let top = height_pt - page.body_rect.y_twips as f64 / TWIPS_PER_POINT;
            (x, w, top - CALLOUT_FONT_PT)
        } else {
            let x = body_left_pt;
            let w = body_right_pt - body_left_pt;
            let strip_top = body_bottom_pt - 4.0;
            if strip_top - CALLOUT_FONT_PT >= footer_top_pt + 2.0 {
                content.extend_from_slice(b"q\n0.4 w\n0.70 0.70 0.70 RG\n");
                push_num(&mut content, x);
                content.push(b' ');
                push_num(&mut content, strip_top);
                content.extend_from_slice(b" m ");
                push_num(&mut content, x + w);
                content.push(b' ');
                push_num(&mut content, strip_top);
                content.extend_from_slice(b" l S\nQ\n");
            }
            (x, w, strip_top - CALLOUT_FONT_PT)
        };

        let width = box_width - 8.0;
        for (idx, anchored) in markup_entries.iter().enumerate() {
            let entry = anchored.entry;
            let (r, g, b) = entry.kind.rgb();
            let callout = entry.formatted_callout();
            let mut remaining = callout.as_str();
            let callout_top = cursor_y;
            while cursor_y >= footer_top_pt + 2.0 {
                let Some(line) = take_callout_line(&mut remaining, width, CALLOUT_FONT_PT) else {
                    break;
                };
                content.extend_from_slice(b"q\n");
                push_rgb(&mut content, r, g, b, false);
                emit_mixed_text_run(
                    &mut content,
                    line,
                    box_x + 4.0,
                    cursor_y,
                    CALLOUT_FONT_PT,
                    tab_stop_pt,
                    unicode_glyphs,
                );
                content.extend_from_slice(b"Q\n");
                cursor_y -= CALLOUT_LINE_HEIGHT_PT;
            }
            if cursor_y < callout_top {
                content.extend_from_slice(b"q\n1.2 w\n");
                push_rgb(&mut content, r, g, b, true);
                push_num(&mut content, box_x);
                content.push(b' ');
                push_num(
                    &mut content,
                    (cursor_y + CALLOUT_LINE_HEIGHT_PT - 2.0).max(footer_top_pt),
                );
                content.extend_from_slice(b" m ");
                push_num(&mut content, box_x);
                content.push(b' ');
                push_num(&mut content, callout_top + CALLOUT_FONT_PT);
                content.extend_from_slice(b" l S\nQ\n");
            }
            if !remaining.is_empty() {
                overflow_callouts.push(OverflowCallout {
                    rgb: (r, g, b),
                    text: remaining.to_owned(),
                });
            }
            cursor_y -= 2.5;

            // Always attach structured printable PDF /Text annotation anchored
            // near the exact owning line.
            let anchor_y = anchored
                .anchor_y_twips
                .or_else(|| {
                    anchored
                        .line_index_on_page
                        .and_then(|i| page.lines.get(i))
                        .map(|l| l.y_twips)
                })
                .map(|y| height_pt - y as f64 / TWIPS_PER_POINT)
                .unwrap_or(height_pt - 36.0 - (idx as f64 * 16.0));
            let annot_x = (body_right_pt + 2.0).min(width_pt - 18.0).max(2.0);
            let annot_y = (anchor_y - 14.0).clamp(2.0, (height_pt - 18.0).max(2.0));
            annotations.push(PdfAnnotation::TextNote {
                rect: [annot_x, annot_y, annot_x + 14.0, annot_y + 14.0],
                rgb: (r, g, b),
                author: entry.author.clone(),
                subject: entry.kind.subject().to_string(),
                contents: entry.annotation_contents(),
                pdf_date: rfc3339_to_pdf_date(&entry.timestamp_utc),
            });
            markup_annotation_count += 1;
        }
    }

    // 4. Footer (reading order: bottom).
    if let Some(footer) = &page.footer {
        if !footer.text.is_empty() {
            let x = footer.rect.x_twips as f64 / TWIPS_PER_POINT;
            let baseline =
                height_pt - (footer.rect.y_twips as f64 / TWIPS_PER_POINT) - CHROME_FONT_PT;
            content.extend_from_slice(b"0 g\n");
            emit_mixed_text_run(
                &mut content,
                &footer.text,
                x,
                baseline,
                CHROME_FONT_PT,
                tab_stop_pt,
                unicode_glyphs,
            );
        }
    }

    (
        RenderedPage {
            width_pt,
            height_pt,
            content,
            annotations,
            hyperlink_count,
            markup_annotation_count,
        },
        overflow_callouts,
    )
}

fn render_continuation_markup_pages(
    origin: &PageLayout,
    overflow: &[OverflowCallout],
    tab_stop_pt: f64,
    unicode_glyphs: &mut BTreeSet<char>,
) -> Result<Vec<RenderedPage>, PdfExportError> {
    let width_pt = origin.page_size.width_twips as f64 / TWIPS_PER_POINT;
    let height_pt = origin.page_size.height_twips as f64 / TWIPS_PER_POINT;
    // Keep room for markup even on custom paper or with a large body indent.
    let left_pt = (origin.body_rect.x_twips as f64 / TWIPS_PER_POINT)
        .max(36.0)
        .min(width_pt / 4.0);
    let right_pt = width_pt - 36.0_f64.min(width_pt / 4.0);
    let text_x = left_pt + 6.0;
    let top_pt = height_pt - (height_pt / 4.0).clamp(CHROME_FONT_PT, 40.0);
    let bottom_pt = (height_pt / 4.0).clamp(2.0, 36.0);
    let line_h = 10.5;
    let font_pt = 8.0;

    let mut pages = Vec::new();
    let mut part = 1usize;
    let mut content: Vec<u8> = Vec::new();

    let no_space = || PdfExportError::Pdf("page too small for printable review markup".into());
    let start_page = |part_num: usize, out: &mut Vec<u8>, glyphs: &mut BTreeSet<char>| {
        out.clear();
        let hdr = format!(
            "Markup Continuation - Page {} (part {part_num})",
            origin.displayed_number
        );
        out.extend_from_slice(b"0.25 g\n");
        let mut remaining = hdr.as_str();
        let mut y = top_pt;
        while !remaining.is_empty() {
            let line = take_callout_line(&mut remaining, right_pt - left_pt, CHROME_FONT_PT)
                .ok_or_else(no_space)?;
            emit_mixed_text_run(out, line, left_pt, y, CHROME_FONT_PT, tab_stop_pt, glyphs);
            y -= line_h;
        }
        y -= 7.5;
        if y < bottom_pt {
            return Err(no_space());
        }
        Ok(y)
    };

    let mut cursor_y = start_page(part, &mut content, unicode_glyphs)?;

    for item in overflow {
        let (r, g, b) = item.rgb;
        let mut remaining = item.text.as_str();
        while !remaining.is_empty() {
            let line = take_callout_line(&mut remaining, right_pt - text_x, font_pt)
                .ok_or_else(no_space)?;
            if cursor_y < bottom_pt {
                pages.push(RenderedPage {
                    width_pt,
                    height_pt,
                    content: std::mem::take(&mut content),
                    annotations: Vec::new(),
                    hyperlink_count: 0,
                    markup_annotation_count: 0,
                });
                part += 1;
                cursor_y = start_page(part, &mut content, unicode_glyphs)?;
            }
            content.extend_from_slice(b"q\n1.2 w\n");
            push_rgb(&mut content, r, g, b, true);
            push_num(&mut content, left_pt);
            content.push(b' ');
            push_num(&mut content, cursor_y - 2.0);
            content.extend_from_slice(b" m ");
            push_num(&mut content, left_pt);
            content.push(b' ');
            push_num(&mut content, cursor_y + font_pt);
            content.extend_from_slice(b" l S\n");
            push_rgb(&mut content, r, g, b, false);
            emit_mixed_text_run(
                &mut content,
                line,
                text_x,
                cursor_y,
                font_pt,
                tab_stop_pt,
                unicode_glyphs,
            );
            content.extend_from_slice(b"Q\n");
            cursor_y -= line_h;
        }
        cursor_y -= 4.0;
    }

    if !content.is_empty() {
        pages.push(RenderedPage {
            width_pt,
            height_pt,
            content,
            annotations: Vec::new(),
            hyperlink_count: 0,
            markup_annotation_count: 0,
        });
    }
    Ok(pages)
}

// Callout text already has tabs and newlines collapsed. Consume only the
// prefix that fits, leaving the suffix intact for a different region or font.
fn take_callout_line<'a>(text: &mut &'a str, width_pt: f64, font_pt: f64) -> Option<&'a str> {
    let font = TextFont::regular(font_pt);
    let mut used = 0.0;
    let mut end = 0;
    for (start, ch) in text.char_indices() {
        if ch >= ' ' && ch != '\x7F' {
            used += font.width(ch);
        }
        if used > width_pt {
            break;
        }
        end = start + ch.len_utf8();
    }
    if end == 0 {
        return None;
    }
    let (line, rest) = text.split_at(end);
    *text = rest;
    Some(line)
}

fn rfc3339_to_pdf_date(ts: &str) -> String {
    let digits: String = ts.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() >= 14 {
        format!("D:{}Z", &digits[..14])
    } else {
        format!("D:{digits}Z")
    }
}

// Sorted, disjoint UTF-8 byte ranges in the source paragraph.
struct ParagraphLink {
    start: usize,
    end: usize,
    uri: String,
}

fn collect_paragraph_links(
    paragraph: &LayoutParagraph,
    auto_detect: bool,
    explicit: &[(&str, String)],
) -> Vec<ParagraphLink> {
    let mut links = Vec::new();
    if !auto_detect && explicit.is_empty() {
        return links;
    }
    let text: String = paragraph.runs.iter().map(|run| run.text.as_str()).collect();
    let mut offset = 0;
    // A hard break ends a match and occupies one source byte.
    for hard_line in text.split('\n') {
        let mut labels = BTreeMap::new();
        for (label, uri) in explicit {
            for (start, _) in hard_line.match_indices(*label) {
                let end = start + label.len();
                if !overlaps_label(&labels, start, end) {
                    labels.insert(start, (end, uri.as_str()));
                }
            }
        }
        if auto_detect {
            for (start, end, raw_uri) in detect_safe_uris(hard_line) {
                if overlaps_label(&labels, start, end) {
                    continue;
                }
                if let Ok(uri) = validate_hyperlink_uri(&raw_uri) {
                    links.push(ParagraphLink {
                        start: offset + start,
                        end: offset + end,
                        uri,
                    });
                }
            }
        }
        for (start, (end, uri)) in labels {
            links.push(ParagraphLink {
                start: offset + start,
                end: offset + end,
                uri: uri.to_owned(),
            });
        }
        offset += hard_line.len() + 1;
    }
    if !explicit.is_empty() {
        links.sort_unstable_by_key(|link| link.start);
    }
    links
}

fn overlaps_label(labels: &BTreeMap<usize, (usize, &str)>, start: usize, end: usize) -> bool {
    labels
        .range(..end)
        .next_back()
        .is_some_and(|(_, &(label_end, _))| label_end > start)
}

fn scheme_prefix_len(bytes: &[u8]) -> Option<usize> {
    if bytes
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"https://"))
    {
        Some(8)
    } else if bytes
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"http://") || p.eq_ignore_ascii_case(b"mailto:"))
    {
        Some(7)
    } else {
        None
    }
}

fn detect_safe_uris(text: &str) -> Vec<(usize, usize, String)> {
    let mut results = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let prefix_len = scheme_prefix_len(&bytes[i..]);
        if let Some(plen) = prefix_len {
            // Ensure scheme starts at a token boundary (not e.g. `myhttps://`).
            let at_boundary = i == 0
                || !text[..i]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric());
            if at_boundary {
                let mut end = i + plen;
                let mut trimmed_end = end;
                let mut open_parens = 0usize;
                while end < bytes.len() {
                    let ch = text[end..].chars().next().unwrap_or(' ');
                    if ch.is_whitespace()
                        || (ch as u32) < 0x20
                        || ch == '\x7F'
                        || matches!(
                            ch,
                            '<' | '>'
                                | '"'
                                | '\''
                                | '{'
                                | '}'
                                | '|'
                                | '\\'
                                | '^'
                                | '`'
                                | '。'
                                | '，'
                                | '；'
                                | '：'
                                | '！'
                                | '？'
                                | '）'
                                | '】'
                                | '」'
                                | '』'
                                | '》'
                                | '、'
                        )
                    {
                        break;
                    }
                    end += ch.len_utf8();
                    // Track the last non-prose boundary as we scan. Only
                    // openings inside this URI can pair with a final ')'.
                    match ch {
                        '(' => open_parens += 1,
                        ')' if open_parens > 0 => open_parens -= 1,
                        '.' | ',' | ';' | ':' | '!' | '?' | ')' | ']' => continue,
                        _ => {}
                    }
                    trimmed_end = end;
                }
                if trimmed_end > i + plen {
                    results.push((i, trimmed_end, text[i..trimmed_end].to_string()));
                }
                i = end.max(i + 1);
                continue;
            }
        }
        let step = text[i..].chars().next().map(char::len_utf8).unwrap_or(1);
        i += step;
    }
    results
}

fn span_rect(
    line_text: &str,
    start_byte: usize,
    end_byte: usize,
    spans: &[TextSpan],
    baseline_pt: f64,
    page_width_pt: f64,
    page_height_pt: f64,
) -> Option<[f64; 4]> {
    let first = spans.partition_point(|span| span.end <= start_byte);
    let last = spans.partition_point(|span| span.start < end_byte);
    let covered = &spans[first..last];
    // A match consisting solely of skipped controls has no visible target.
    let left = covered.first()?.x_at(line_text, start_byte);
    let right = covered.last()?.x_at(line_text, end_byte);
    let font_pt = covered.iter().map(|s| s.font.pt).fold(0.0, f64::max);
    let llx = left.clamp(0.0, page_width_pt);
    // Padding a short label can put the next glyph inside two links.
    let urx = right.clamp(0.0, page_width_pt);
    if urx <= llx {
        return None;
    }
    let lly = (baseline_pt - font_pt * 0.25).clamp(0.0, page_height_pt);
    let ury = (baseline_pt + font_pt * 0.90).clamp((lly + 1.0).min(page_height_pt), page_height_pt);
    Some([llx, lly, urx, ury])
}

#[derive(Clone, Copy, PartialEq)]
struct TextFont {
    pt: f64,
    bold: bool,
    italic: bool,
}

impl TextFont {
    fn regular(pt: f64) -> Self {
        Self {
            pt,
            bold: false,
            italic: false,
        }
    }

    fn width(self, ch: char) -> f64 {
        if is_combining_kana_mark(ch) {
            return 0.0;
        }
        let units = winansi_byte(ch).map_or(1000, |b| helvetica_width_units(b, self.bold));
        f64::from(units) * self.pt / 1000.0
    }

    fn key(self, unicode: bool) -> &'static str {
        match (unicode, self.bold, self.italic) {
            (true, _, _) => "F5",
            (false, false, false) => "F1",
            (false, true, false) => "F2",
            (false, false, true) => "F3",
            (false, true, true) => "F4",
        }
    }
}

// A contiguous byte range of a placed line with one PDF font and encoding.
struct TextSpan {
    start: usize,
    end: usize,
    font: TextFont,
    unicode: bool,
    x_pt: f64,
    width_pt: f64,
    natural_pt: f64,
    // A leading mark may follow a base in a differently sized span.
    previous_cell_pt: f64,
}

impl TextSpan {
    // Fit the PDF font's explicit widths to the advance measured by B02
    // without changing the point size or moving the shared baseline.
    fn scale(&self) -> f64 {
        // A style change can put only non-advancing marks in this span.
        if self.natural_pt == 0.0 {
            1.0
        } else {
            self.width_pt / self.natural_pt
        }
    }

    fn x_at(&self, text: &str, byte: usize) -> f64 {
        let prefix = &text[self.start..byte.clamp(self.start, self.end)];
        self.x_pt + prefix.chars().map(|ch| self.font.width(ch)).sum::<f64>() * self.scale()
    }

    fn emit(&self, out: &mut Vec<u8>, text: &str, baseline: f64, glyphs: &mut BTreeSet<char>) {
        let text = &text[self.start..self.end];
        // F5 has no separate bold or oblique face. Confine the synthetic
        // stroke and slant to this span so later text retains its own style.
        let stroke = self.unicode && self.font.bold;
        if stroke {
            out.extend_from_slice(b"q\n");
            push_num(out, self.font.pt * 0.025);
            out.extend_from_slice(b" w\n");
        }
        out.extend_from_slice(b"BT\n/");
        out.extend_from_slice(self.font.key(self.unicode).as_bytes());
        out.push(b' ');
        push_num(out, self.font.pt);
        out.extend_from_slice(b" Tf\n");
        if stroke {
            out.extend_from_slice(b"2 Tr\n");
        }
        let slant = self.unicode && self.font.italic;
        if self.width_pt == self.natural_pt && !slant {
            out.extend_from_slice(b"1 0 0 1 ");
        } else {
            let slant = if slant { "0.2" } else { "0" };
            out.extend_from_slice(format!("{:.9} 0 {slant} 1 ", self.scale()).as_bytes());
        }
        push_num(out, self.x_pt);
        out.push(b' ');
        push_num(out, baseline);
        if self.unicode && text.contains(is_combining_kana_mark) {
            glyphs.extend(text.chars());
            self.emit_kana_marks(out, text);
        } else if self.unicode {
            out.extend_from_slice(b" Tm <");
            glyphs.extend(text.chars());
            for unit in text.encode_utf16() {
                out.extend_from_slice(format!("{unit:04X}").as_bytes());
            }
            out.extend_from_slice(b"> Tj\n");
        } else {
            out.extend_from_slice(b" Tm (");
            let bytes: Vec<_> = text.chars().filter_map(winansi_byte).collect();
            push_pdf_literal(out, &bytes);
            out.extend_from_slice(b") Tj\n");
        }
        out.extend_from_slice(b"ET\n");
        if stroke {
            out.extend_from_slice(b"Q\n");
        }
    }

    fn emit_kana_marks(&self, out: &mut Vec<u8>, text: &str) {
        // F5's /DW is 1000 even for marks. Back up to the base cell, draw
        // the mark, then cancel the balance of its advance. TJ adjustments
        // are in thousandths of this span's scaled em.
        let cell_pt = self.font.pt * self.scale();
        let mut back = if cell_pt > 0.0 {
            1000.0 * self.previous_cell_pt / cell_pt
        } else {
            0.0
        };
        out.extend_from_slice(b" Tm [<");
        for ch in text.chars() {
            let mark = is_combining_kana_mark(ch);
            if mark && back != 0.0 {
                out.extend_from_slice(b"> ");
                push_num(out, back);
                out.extend_from_slice(b" <");
            }
            for unit in ch.encode_utf16(&mut [0; 2]) {
                out.extend_from_slice(format!("{unit:04X}").as_bytes());
            }
            if !mark {
                back = 1000.0;
            } else if back != 1000.0 {
                out.extend_from_slice(b"> ");
                push_num(out, 1000.0 - back);
                out.extend_from_slice(b" <");
            }
        }
        out.extend_from_slice(b">] TJ\n");
    }
}

fn position_text(
    text: &str,
    x_pt: f64,
    mut measure: impl FnMut(usize, char, f64) -> (TextFont, f64, bool),
) -> Vec<TextSpan> {
    let mut spans: Vec<TextSpan> = Vec::new();
    let mut advance = 0.0;
    let mut previous_cell_pt = 0.0;
    for (offset, (start, ch)) in text.char_indices().enumerate() {
        if (ch < ' ' && ch != '\t') || ch == '\x7F' {
            continue;
        }
        let (font, width, metrics_changed) = measure(offset, ch, advance);
        if ch == '\t' {
            previous_cell_pt = 0.0;
            advance += width;
            continue;
        }
        let unicode = winansi_byte(ch).is_none();
        let end = start + ch.len_utf8();
        if let Some(span) = spans.last_mut().filter(|s| {
            !metrics_changed && s.end == start && s.font == font && s.unicode == unicode
        }) {
            span.end = end;
            span.width_pt += width;
            span.natural_pt += font.width(ch);
        } else {
            spans.push(TextSpan {
                start,
                end,
                font,
                unicode,
                x_pt: x_pt + advance,
                width_pt: width,
                natural_pt: font.width(ch),
                previous_cell_pt,
            });
        }
        if !is_combining_kana_mark(ch) {
            previous_cell_pt = width;
        }
        advance += width;
    }
    spans
}

/// Headers, footers and callouts use the PDF font's own advances.
fn emit_mixed_text_run(
    out: &mut Vec<u8>,
    text: &str,
    x_pt: f64,
    baseline_pt: f64,
    font_pt: f64,
    tab_stop_pt: f64,
    unicode_glyphs: &mut BTreeSet<char>,
) {
    let font = TextFont::regular(font_pt);
    for span in position_text(text, x_pt, |_, ch, advance| {
        let width = if ch == '\t' {
            ((advance / tab_stop_pt).floor() + 1.0) * tab_stop_pt - advance
        } else {
            font.width(ch)
        };
        (font, width, false)
    }) {
        span.emit(out, text, baseline_pt, unicode_glyphs);
    }
}

fn build_pdf_document(
    pages: &[RenderedPage],
    title: Option<&str>,
    unicode_glyphs: &BTreeSet<char>,
) -> Result<Vec<u8>, PdfExportError> {
    if pages.is_empty() {
        return Err(PdfExportError::Pdf(
            "a PDF document requires at least one page".to_string(),
        ));
    }

    let has_unicode = !unicode_glyphs.is_empty();
    let mut objects: Vec<Vec<u8>> = vec![
        // Object 1: Catalog (fixed id 1, Pages fixed id 2).
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        // Object 2: Pages (placeholder filled below).
        Vec::new(),
        // Objects 3..=6: standard-14 Helvetica family.
        type1_font_object("Helvetica", false),
        type1_font_object("Helvetica-Bold", true),
        type1_font_object("Helvetica-Oblique", false),
        type1_font_object("Helvetica-BoldOblique", true),
        // Object 7: minimal /Info dictionary (NO Author/Subject/Keywords).
        build_info_object(title),
    ];
    const INFO_OBJ: usize = 7;

    // Optional objects 8..=11: Type0 composite font + CIDFontType0 + Descriptor + ToUnicode CMap.
    let unicode_font_obj = if has_unicode {
        let f5_id = objects.len() + 1;
        let cid_id = f5_id + 1;
        let desc_id = f5_id + 2;
        let cmap_id = f5_id + 3;
        objects.push(
            format!(
                "<< /Type /Font /Subtype /Type0 /BaseFont /STSong-Light \
                 /Encoding /UniGB-UTF16-H /DescendantFonts [{cid_id} 0 R] \
                 /ToUnicode {cmap_id} 0 R >>"
            )
            .into_bytes(),
        );
        objects.push(
            format!(
                "<< /Type /Font /Subtype /CIDFontType0 /BaseFont /STSong-Light \
                 /CIDSystemInfo << /Registry (Adobe) /Ordering (GB1) /Supplement 4 >> \
                 /FontDescriptor {desc_id} 0 R /DW 1000 >>"
            )
            .into_bytes(),
        );
        objects.push(
            b"<< /Type /FontDescriptor /FontName /STSong-Light /Flags 4 \
              /FontBBox [0 -120 1000 880] /ItalicAngle 0 /Ascent 880 /Descent -120 \
              /CapHeight 760 /StemV 80 >>"
                .to_vec(),
        );
        let cmap = build_to_unicode_cmap(unicode_glyphs);
        let mut cmap_obj = Vec::with_capacity(cmap.len() + 64);
        cmap_obj.extend_from_slice(format!("<< /Length {} >>\nstream\n", cmap.len()).as_bytes());
        cmap_obj.extend_from_slice(&cmap);
        cmap_obj.extend_from_slice(b"\nendstream");
        objects.push(cmap_obj);
        Some(f5_id)
    } else {
        None
    };

    let mut page_kids: Vec<String> = Vec::with_capacity(pages.len());
    for page in pages {
        let page_obj_id = objects.len() + 1;
        let content_obj_id = page_obj_id + 1;
        page_kids.push(format!("{page_obj_id} 0 R"));

        let mut annot_refs: Vec<String> = Vec::with_capacity(page.annotations.len());
        let first_annot_id = content_obj_id + 1;
        for idx in 0..page.annotations.len() {
            annot_refs.push(format!("{} 0 R", first_annot_id + idx));
        }

        let font_resources = match unicode_font_obj {
            Some(f5) => format!("/F1 3 0 R /F2 4 0 R /F3 5 0 R /F4 6 0 R /F5 {f5} 0 R"),
            None => "/F1 3 0 R /F2 4 0 R /F3 5 0 R /F4 6 0 R".to_string(),
        };
        let annots_entry = if annot_refs.is_empty() {
            String::new()
        } else {
            format!(" /Annots [{}]", annot_refs.join(" "))
        };
        let page_dict = format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {:.3} {:.3}] \
             /Resources << /Font << {font_resources} >> >> \
             /Contents {content_obj_id} 0 R{annots_entry} >>",
            page.width_pt, page.height_pt
        );
        objects.push(page_dict.into_bytes());

        let mut stream = Vec::with_capacity(page.content.len() + 64);
        stream.extend_from_slice(
            format!("<< /Length {} >>\nstream\n", page.content.len()).as_bytes(),
        );
        stream.extend_from_slice(&page.content);
        stream.extend_from_slice(b"\nendstream");
        objects.push(stream);

        for annot in &page.annotations {
            objects.push(build_annotation_object(annot));
        }
    }

    objects[1] = format!(
        "<< /Type /Pages /Kids [{}] /Count {} >>",
        page_kids.join(" "),
        pages.len()
    )
    .into_bytes();

    // Serialize PDF with exact byte offsets in xref table.
    let mut out: Vec<u8> = Vec::with_capacity(4096);
    out.extend_from_slice(b"%PDF-1.5\n%\xE2\xE3\xCF\xD3\n");
    let mut offsets: Vec<usize> = Vec::with_capacity(objects.len() + 1);
    offsets.push(0);
    for (index, object) in objects.iter().enumerate() {
        let obj_num = index + 1;
        offsets.push(out.len());
        out.extend_from_slice(format!("{obj_num} 0 obj\n").as_bytes());
        out.extend_from_slice(object);
        out.extend_from_slice(b"\nendobj\n");
    }

    let xref_offset = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for &offset in offsets.iter().skip(1) {
        if offset > MAX_XREF_OFFSET {
            return Err(PdfExportError::Pdf(
                "PDF exceeds 10-digit xref offset range".to_string(),
            ));
        }
        out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R /Info {INFO_OBJ} 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    Ok(out)
}

fn build_info_object(title: Option<&str>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"<< /Producer ");
    push_pdf_text_string(&mut out, "Setjoin DOCX PDF Exporter");
    if let Some(title) = title {
        out.extend_from_slice(b" /Title ");
        push_pdf_text_string(&mut out, title);
    }
    out.extend_from_slice(b" >>");
    out
}

fn build_annotation_object(annot: &PdfAnnotation) -> Vec<u8> {
    let mut out = Vec::new();
    match annot {
        PdfAnnotation::Link { rect, uri } => {
            out.extend_from_slice(
                format!(
                    "<< /Type /Annot /Subtype /Link /Rect [{:.3} {:.3} {:.3} {:.3}] \
                     /Border [0 0 0] /A << /S /URI /URI (",
                    rect[0], rect[1], rect[2], rect[3]
                )
                .as_bytes(),
            );
            push_pdf_literal(&mut out, uri.as_bytes());
            out.extend_from_slice(b") >> >>");
        }
        PdfAnnotation::TextNote {
            rect,
            rgb,
            author,
            subject,
            contents,
            pdf_date,
        } => {
            out.extend_from_slice(
                format!(
                    "<< /Type /Annot /Subtype /Text /Name /Comment /F 4 \
                     /Rect [{:.3} {:.3} {:.3} {:.3}] /C [{:.3} {:.3} {:.3}] /T ",
                    rect[0], rect[1], rect[2], rect[3], rgb.0, rgb.1, rgb.2
                )
                .as_bytes(),
            );
            push_pdf_text_string(&mut out, author);
            out.extend_from_slice(b" /Subj ");
            push_pdf_text_string(&mut out, subject);
            out.extend_from_slice(b" /Contents ");
            push_pdf_text_string(&mut out, contents);
            out.extend_from_slice(b" /M (");
            push_pdf_literal(&mut out, pdf_date.as_bytes());
            out.extend_from_slice(b") >>");
        }
    }
    out
}

fn build_to_unicode_cmap(glyphs: &BTreeSet<char>) -> Vec<u8> {
    let mut bmp: Vec<u16> = Vec::new();
    let mut non_bmp: Vec<[u16; 2]> = Vec::new();
    let mut utf16 = [0u16; 2];
    for &ch in glyphs {
        let encoded = ch.encode_utf16(&mut utf16);
        if encoded.len() == 1 {
            bmp.push(encoded[0]);
        } else if encoded.len() == 2 {
            non_bmp.push([encoded[0], encoded[1]]);
        }
    }

    let mut out = String::new();
    out.push_str("/CIDInit /ProcSet findresource begin\n");
    out.push_str("12 dict begin\n");
    out.push_str("begincmap\n");
    out.push_str("/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n");
    out.push_str("/CMapName /Adobe-Identity-UCS def\n");
    out.push_str("/CMapType 2 def\n");
    if non_bmp.is_empty() {
        out.push_str("1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n");
    } else {
        // Non-overlapping prefix codespaces for 2-byte BMP and 4-byte UTF-16BE surrogate pairs.
        out.push_str("3 begincodespacerange\n");
        out.push_str("<0000> <D7FF>\n");
        out.push_str("<E000> <FFFF>\n");
        out.push_str("<D800DC00> <DBFFDFFF>\n");
        out.push_str("endcodespacerange\n");
    }
    for chunk in bmp.chunks(MAX_CMAP_BLOCK_ENTRIES) {
        out.push_str(&format!("{} beginbfchar\n", chunk.len()));
        for &unit in chunk {
            out.push_str(&format!("<{unit:04X}> <{unit:04X}>\n"));
        }
        out.push_str("endbfchar\n");
    }
    for chunk in non_bmp.chunks(MAX_CMAP_BLOCK_ENTRIES) {
        out.push_str(&format!("{} beginbfchar\n", chunk.len()));
        for &[hi, lo] in chunk {
            out.push_str(&format!("<{hi:04X}{lo:04X}> <{hi:04X}{lo:04X}>\n"));
        }
        out.push_str("endbfchar\n");
    }
    out.push_str("endcmap\n");
    out.push_str("CMapName currentdict /CMap defineresource pop\n");
    out.push_str("end\n");
    out.push_str("end");
    out.into_bytes()
}

fn type1_font_object(base_font: &str, bold: bool) -> Vec<u8> {
    let widths: Vec<String> = (32u16..=255)
        .map(|byte| helvetica_width_units(byte as u8, bold).to_string())
        .collect();
    format!(
        "<< /Type /Font /Subtype /Type1 /BaseFont /{base_font} /Encoding /WinAnsiEncoding \
         /FirstChar 32 /LastChar 255 /Widths [{}] >>",
        widths.join(" ")
    )
    .into_bytes()
}

fn push_pdf_text_string(out: &mut Vec<u8>, text: &str) {
    let printable_ascii = text.chars().all(|c| (' '..='~').contains(&c));
    if printable_ascii {
        out.push(b'(');
        push_pdf_literal(out, text.as_bytes());
        out.push(b')');
    } else {
        out.extend_from_slice(b"<FEFF");
        for unit in text.encode_utf16() {
            out.extend_from_slice(format!("{unit:04X}").as_bytes());
        }
        out.push(b'>');
    }
}

fn push_pdf_literal(out: &mut Vec<u8>, bytes: &[u8]) {
    for &byte in bytes {
        match byte {
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'(' => out.extend_from_slice(b"\\("),
            b')' => out.extend_from_slice(b"\\)"),
            0x20..=0x7E => out.push(byte),
            _ => out.extend_from_slice(format!("\\{byte:03o}").as_bytes()),
        }
    }
}

fn push_num(out: &mut Vec<u8>, value: f64) {
    let normalized = if value.abs() < 0.0005 { 0.0 } else { value };
    out.extend_from_slice(format!("{normalized:.3}").as_bytes());
}

fn push_rgb(out: &mut Vec<u8>, r: f64, g: f64, b: f64, stroke: bool) {
    let op = if stroke { " RG\n" } else { " rg\n" };
    out.extend_from_slice(format!("{r:.3} {g:.3} {b:.3}{op}").as_bytes());
}

/// Map a Unicode scalar value to Windows-1252 (WinAnsiEncoding), or `None` if
/// it must be emitted through the Unicode/CJK Type0 font.
fn winansi_byte(ch: char) -> Option<u8> {
    let code = u32::from(ch);
    if (0x20..=0x7E).contains(&code) || (0xA0..=0xFF).contains(&code) {
        return Some(code as u8);
    }
    match ch {
        '\u{20AC}' => Some(0x80),
        '\u{201A}' => Some(0x82),
        '\u{0192}' => Some(0x83),
        '\u{201E}' => Some(0x84),
        '\u{2026}' => Some(0x85),
        '\u{2020}' => Some(0x86),
        '\u{2021}' => Some(0x87),
        '\u{02C6}' => Some(0x88),
        '\u{2030}' => Some(0x89),
        '\u{0160}' => Some(0x8A),
        '\u{2039}' => Some(0x8B),
        '\u{0152}' => Some(0x8C),
        '\u{017D}' => Some(0x8E),
        '\u{2018}' => Some(0x91),
        '\u{2019}' => Some(0x92),
        '\u{201C}' => Some(0x93),
        '\u{201D}' => Some(0x94),
        '\u{2022}' => Some(0x95),
        '\u{2013}' => Some(0x96),
        '\u{2014}' => Some(0x97),
        '\u{02DC}' => Some(0x98),
        '\u{2122}' => Some(0x99),
        '\u{0161}' => Some(0x9A),
        '\u{203A}' => Some(0x9B),
        '\u{0153}' => Some(0x9C),
        '\u{017E}' => Some(0x9E),
        '\u{0178}' => Some(0x9F),
        _ => None,
    }
}

/// Standard Helvetica / Helvetica-Bold glyph advance width in 1/1000 em.
fn helvetica_width_units(byte: u8, bold: bool) -> u16 {
    let regular = match byte {
        b' ' | b'i' | b'j' | b'l' | b'.' | b',' | b':' | b';' | b'!' | b'|' | b'\'' => 278,
        b'I' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b't' | b'f' | b'r' => 333,
        b'-' | b'/' | b'\\' | b'"' => 333,
        b'c' | b'k' | b's' | b'v' | b'x' | b'y' | b'z' | b'J' => 500,
        b'm' => 833,
        b'w' => 722,
        b'M' => 833,
        b'W' => 944,
        b'G' | b'O' | b'Q' => 778,
        b'C' | b'D' | b'H' | b'N' | b'R' | b'U' => 722,
        b'A' | b'B' | b'E' | b'K' | b'P' | b'S' | b'V' | b'X' | b'Y' => 667,
        b'F' | b'T' | b'Z' | b'L' => 611,
        b'@' => 1015,
        b'%' => 889,
        b'&' => 667,
        _ => 556,
    };
    if bold {
        (regular as u32 * 105 / 100) as u16
    } else {
        regular
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pagination::{LayoutRun, Margins};
    use crate::review::Attribution;

    fn reviewer(id: u32) -> Attribution {
        Attribution::parse(id, "Reviewer", "2024-06-15T09:00:00Z").expect("attribution")
    }

    #[test]
    fn mixed_sizes_share_a_baseline_and_use_paginated_advances_for_links() {
        let mut doc = LayoutDocument::new(Section::letter());
        let mut heading = LayoutRun::plain("Head").with_size_half_points(48);
        heading.style.bold = true;
        let body = LayoutRun::plain("body").with_size_half_points(20);
        let mut tail = LayoutRun::plain("\tend");
        tail.style.italic = true;
        doc.append_paragraph(LayoutParagraph::new(vec![heading, body, tail]));
        let options = PdfExportOptions {
            layout_config: LayoutConfig::default().with_default_tab_stop_twips(720),
            hyperlinks: vec![PdfHyperlink {
                paragraph_index: 0,
                text: "body".into(),
                uri: "https://example.org".into(),
            }],
            ..PdfExportOptions::default()
        };
        let result = export_layout_pdf(&doc, &options).expect("mixed layout");
        let pdf = String::from_utf8_lossy(&result.bytes);
        // Synthetic advances are 48 pt for Head and 20 pt for body. The
        // tab stop is relative to the line origin, including preceding runs.
        for (font, position, natural, advance) in [
            ("/F2 24.000 Tf", "72.000 700.800 Tm (Head) Tj", 60.168, 48.0),
            ("/F1 10.000 Tf", "120.000 700.800 Tm (body) Tj", 21.68, 20.0),
        ] {
            let matrix = pdf
                .split_once(font)
                .expect("run font")
                .1
                .trim_start()
                .lines()
                .next()
                .expect("run matrix");
            assert!(matrix.ends_with(position));
            let scale: f64 = matrix
                .split_whitespace()
                .next()
                .expect("scale")
                .parse()
                .expect("number");
            assert!((scale * natural - advance).abs() < 0.001);
        }
        assert!(pdf.contains("/F3 10.500 Tf"));
        assert!(pdf.contains("144.000 700.800 Tm (end) Tj"));
        assert!(pdf.contains("/Subtype /Link /Rect [120.000 698.300 140.000 709.800]"));
    }

    #[test]
    fn kana_cells_match_pdf_text_and_link_positions_across_runs_and_tabs() {
        for (base, mark, composed, spacing) in [
            ('か', '\u{3099}', 'が', '\u{309b}'),
            ('ハ', '\u{309a}', 'パ', '\u{309c}'),
        ] {
            for (prefix, split, cells) in [
                (format!("{base}{mark}"), false, 1),
                (format!("{base}{mark}"), true, 1),
                (composed.to_string(), false, 1),
                (format!("{base}{spacing}"), false, 2),
                (format!("{base}{spacing}"), true, 2),
            ] {
                let mut doc = LayoutDocument::new(Section::letter());
                let mut runs = Vec::new();
                if split {
                    let mut accent = if cells == 1 {
                        LayoutRun::plain(mark.to_string()).with_size_half_points(10)
                    } else {
                        LayoutRun::plain(spacing.to_string())
                    };
                    accent.style.bold = true;
                    runs.push(LayoutRun::plain(base.to_string()));
                    runs.push(accent);
                } else {
                    runs.push(LayoutRun::plain(&prefix));
                }
                runs.push(LayoutRun::plain("次\t終"));
                doc.append_paragraph(LayoutParagraph::new(runs));
                let options = PdfExportOptions {
                    layout_config: LayoutConfig::default()
                        .with_default_font_size_half_points(20)
                        .with_default_tab_stop_twips(600),
                    hyperlinks: vec![PdfHyperlink {
                        paragraph_index: 0,
                        text: "次".into(),
                        uri: "https://example.org/next".into(),
                    }],
                    ..PdfExportOptions::default()
                };
                let layout = doc
                    .layout(&options.metrics, &options.layout_config)
                    .expect("layout");
                let line = &layout.pages[0].lines[0];
                let tab = if cells == 1 { 30 } else { 60 };
                assert_eq!(line.width_twips, (tab + 10) * 20);
                let mut body = BodyLayout::new(&doc, &layout, &options);
                let spans = body.position_line(line);
                if !split {
                    assert_eq!(spans.len(), 2);
                    assert_eq!(
                        spans[0].x_at(&line.text, prefix.len()),
                        f64::from(72 + cells * 10)
                    );
                }
                let result = export_layout_pdf(&doc, &options).expect("kana PDF");
                let pdf = String::from_utf8_lossy(&result.bytes);
                assert_eq!(result.hyperlink_count, 1);
                assert!(pdf.contains(&format!("{}.000 711.200 Tm <7D42> Tj", 72 + tab)));
                let x = 72 + cells * 10;
                assert!(pdf.contains(&format!(
                    "/Subtype /Link /Rect [{x}.000 708.700 {}.000 720.200]",
                    x + 10
                )));
                if prefix.ends_with(mark) {
                    let code = mark as u32;
                    assert!(pdf.contains(&format!("<{code:04X}> <{code:04X}>")));
                    let draw = if split {
                        format!("82.000 711.200 Tm [<> 2000.000 <{code:04X}> -1000.000 <>] TJ")
                    } else {
                        format!(
                            "72.000 711.200 Tm [<{:04X}> 1000.000 <{code:04X}6B21>] TJ",
                            base as u32
                        )
                    };
                    assert!(pdf.contains(&draw));
                } else {
                    assert!(!pdf.contains("] TJ"));
                }
                assert!(!pdf.contains("NaN"));
            }
        }
    }

    #[test]
    fn kana_at_an_exact_fractional_point_tab_stop_advance_to_the_next_stop() {
        use crate::pagination::{synthetic_cjk_metrics, SYNTHETIC_CJK_FONT};

        let mut doc = LayoutDocument::new(Section::letter());
        doc.append_paragraph(LayoutParagraph::text("かかか\u{3099}\t終"));
        let mut options = PdfExportOptions {
            layout_config: LayoutConfig::default()
                .with_default_font_size_half_points(20)
                .with_default_tab_stop_twips(612),
            ..PdfExportOptions::default()
        };
        // 3 * 204 twips is exactly one stop, while 3 * 10.2 pt can round down.
        options.metrics.insert(
            SYNTHETIC_CJK_FONT,
            synthetic_cjk_metrics().with_glyph('か', 1020),
        );
        let layout = doc
            .layout(&options.metrics, &options.layout_config)
            .expect("layout");
        assert_eq!(layout.pages[0].lines[0].width_twips, 1424);
        let result = export_layout_pdf(&doc, &options).expect("PDF");
        assert!(String::from_utf8_lossy(&result.bytes).contains("133.200 711.200 Tm <7D42> Tj"));
    }

    #[test]
    fn auto_link_keeps_nested_parentheses_but_excludes_prose_from_the_rectangle() {
        let mut doc = LayoutDocument::new(Section::letter());
        doc.append_paragraph(LayoutParagraph::new(vec![
            LayoutRun::plain("参https://e.org/x("),
            LayoutRun::plain("y(z))"),
            LayoutRun::plain(")).,?!").with_size_half_points(18),
        ]));
        let options = PdfExportOptions {
            layout_config: LayoutConfig::default().with_default_font_size_half_points(20),
            ..PdfExportOptions::default()
        };
        let result = export_layout_pdf(&doc, &options).expect("auto link");
        let pdf = String::from_utf8_lossy(&result.bytes);
        assert_eq!(result.hyperlink_count, 1);
        // 10 pt for the leading CJK cell, then 19 regular and two narrow
        // Latin characters. The smaller punctuation run starts at 182 pt.
        assert!(pdf.contains("/Subtype /Link /Rect [82.000 708.700 182.000 720.200]"));
        assert!(pdf.contains(r"/URI (https://e.org/x\(y\(z\)\))"));
        assert!(pdf.contains(r"182.000 711.200 Tm (\)\).,?!) Tj"));
        assert_eq!(
            result.bytes,
            export_layout_pdf(&doc, &options).expect("repeat").bytes
        );
    }

    #[test]
    fn wrapped_url_uses_the_complete_target_on_each_selected_page() {
        // A 100 by 15 pt body fits the host and slash, then the path on page 2.
        let section = Section::letter().with_margins(Margins::new(7770, 5120, 7770, 5120));
        let mut doc = LayoutDocument::new(section);
        doc.append_paragraph(
            LayoutParagraph::new(vec![
                LayoutRun::plain("https://exam"),
                LayoutRun::plain("ple.org/合同\nnext"),
            ])
            .with_widow_orphan_control(false),
        );
        let mut options = PdfExportOptions {
            layout_config: LayoutConfig::default().with_default_font_size_half_points(20),
            ..PdfExportOptions::default()
        };
        let target = "/URI (https://example.org/%E5%90%88%E5%90%8C)";
        let full = export_layout_pdf(&doc, &options).expect("full");
        let pdf = String::from_utf8_lossy(&full.bytes);
        assert!(pdf.contains("(https://example.org/) Tj"));
        assert_eq!(full.hyperlink_count, 2);
        assert_eq!(pdf.matches(target).count(), 2);

        options.page_selection = PdfPageSelection::Ranges(vec![PageRange::single(2)]);
        let selected = export_layout_pdf(&doc, &options).expect("path only");
        let pdf = String::from_utf8_lossy(&selected.bytes);
        assert_eq!(selected.hyperlink_count, 1);
        assert!(pdf.contains(target));
        assert!(pdf.contains("/Subtype /Link /Rect [256.000 392.200 276.000 403.700]"));
    }

    #[test]
    fn explicit_label_rectangles_exclude_surrounding_text_after_a_hard_break() {
        let section = Section::letter().with_margins(Margins::new(1440, 5520, 1440, 5520));
        let mut doc = LayoutDocument::new(section);
        let mut terms = LayoutRun::plain("terms");
        terms.style.bold = true;
        doc.append_paragraph(LayoutParagraph::new(vec![
            LayoutRun::plain("中\n前"),
            LayoutRun::plain("contract "),
            terms,
            LayoutRun::plain(" end"),
        ]));
        let options = PdfExportOptions {
            layout_config: LayoutConfig::default().with_default_font_size_half_points(20),
            hyperlinks: vec![PdfHyperlink {
                paragraph_index: 0,
                text: "contract terms".into(),
                uri: "https://example.org/terms".into(),
            }],
            auto_detect_links: false,
            ..PdfExportOptions::default()
        };
        let result = export_layout_pdf(&doc, &options).expect("label");
        let pdf = String::from_utf8_lossy(&result.bytes);
        assert_eq!(result.hyperlink_count, 2);
        assert_eq!(pdf.matches("/URI (https://example.org/terms)").count(), 2);
        assert!(pdf.contains("/Subtype /Link /Rect [286.000 698.700 328.500 710.200]"));
        assert!(pdf.contains("/Subtype /Link /Rect [276.000 688.700 304.000 700.200]"));
    }

    #[test]
    fn explicit_label_suppresses_the_entire_overlapping_auto_link() {
        let paragraph = LayoutParagraph::text("https://example.org/terms\nhttps://example.org/");
        let links = collect_paragraph_links(
            &paragraph,
            true,
            &[("terms", "https://example.org/other".into())],
        );
        assert_eq!(links.len(), 2);
        assert_eq!(links[0].uri, "https://example.org/other");
        assert_eq!(links[1].uri, "https://example.org/");
    }

    #[test]
    fn wide_comments_fit_each_print_region_without_losing_text() {
        let mut review = ReviewDocument::from_text("body").expect("review");
        let comment = "W".repeat(2000);
        review
            .add_comment(reviewer(1), &comment, 0, 0, 4)
            .expect("comment");
        // Helvetica W advances 6.136 pt in a callout and 7.552 pt on continuation.
        // The strip has 460 pt, the side margin 98 pt and continuation 498 pt.
        for (right, max_inline) in [(1440, 74), (2400, 15)] {
            let options = PdfExportOptions {
                section: Section::letter().with_margins(Margins::new(1440, right, 1440, 1440)),
                markup_mode: PdfMarkupMode::WithMarkup(MarkupOptions::all()),
                ..PdfExportOptions::default()
            };
            let result = export_review_pdf(&review, &options).expect("printable markup");
            let pdf = String::from_utf8_lossy(&result.bytes);
            let mut printed = 0;
            let mut longest = [0usize; 2];
            let mut region = 0;
            for line in pdf.lines() {
                if line == "/F1 8.000 Tf" {
                    region = 1;
                }
                if let Some((_, text)) = line.split_once(" Tm (") {
                    let count = text.matches('W').count();
                    printed += count;
                    longest[region] = longest[region].max(count);
                }
            }
            assert_eq!(longest, [max_inline, 65]);
            assert_eq!(printed, comment.len());
        }
    }

    #[test]
    fn impossible_continuation_geometry_fails_closed() {
        use crate::pagination::{Orientation, PaperSize};

        let mut review = ReviewDocument::from_text("x").expect("review");
        review
            .add_comment(reviewer(1), "Too wide", 0, 0, 1)
            .expect("comment");
        let paper = PaperSize::Custom {
            width_twips: 200,
            height_twips: 800,
        };
        let options = PdfExportOptions {
            section: Section::new(paper, Orientation::Portrait)
                .with_margins(Margins::all(0))
                .with_header_footer_heights(0, 0)
                .with_header_footer_distances(0, 0),
            markup_mode: PdfMarkupMode::WithMarkup(MarkupOptions::all()),
            ..PdfExportOptions::default()
        };
        assert!(matches!(
            export_review_pdf(&review, &options),
            Err(PdfExportError::Pdf(_))
        ));
    }

    #[test]
    fn callout_wrap_preserves_unicode_when_the_first_glyph_cannot_fit() {
        let mut text = "i合𠀀";
        assert_eq!(take_callout_line(&mut text, 8.0, 6.5), Some("i"));
        assert_eq!(take_callout_line(&mut text, 6.0, 6.5), None);
        assert_eq!(take_callout_line(&mut text, 16.0, 8.0), Some("合𠀀"));
        assert!(text.is_empty());
    }

    #[test]
    fn wrapped_runs_keep_their_styles_when_only_the_second_page_is_selected() {
        // A 50 by 35 pt body fits the hard-broken prefix and the heading.
        // The description wraps automatically and starts the next page.
        let section = Section::letter().with_margins(Margins::new(7570, 5620, 7570, 5620));
        let mut doc = LayoutDocument::new(section);
        let mut heading = LayoutRun::plain("Head ").with_size_half_points(48);
        heading.style.bold = true;
        heading.style.italic = true;
        doc.append_paragraph(
            LayoutParagraph::new(vec![
                LayoutRun::plain("中\n").with_size_half_points(20),
                heading,
                LayoutRun::plain("bodybody").with_size_half_points(20),
            ])
            .with_widow_orphan_control(false),
        );
        let full = export_layout_pdf(&doc, &PdfExportOptions::default()).expect("full");
        assert_eq!(full.total_pages, 2);
        let pdf = String::from_utf8_lossy(&full.bytes);
        assert!(pdf.contains("/F5 10.000 Tf"));
        assert!(pdf.contains("/F4 24.000 Tf"));
        let options = PdfExportOptions {
            page_selection: PdfPageSelection::Ranges(vec![PageRange::single(2)]),
            ..PdfExportOptions::default()
        };
        let page = export_layout_pdf(&doc, &options).expect("second page");
        let pdf = String::from_utf8_lossy(&page.bytes);
        assert!(pdf.contains("/F1 10.000 Tf"));
        assert!(pdf.contains("(bodybody) Tj"));
        assert!(!pdf.contains("24.000 Tf"));
        assert!(!page.used_unicode_font);
    }

    #[test]
    fn collapsed_review_anchors_distinguish_empty_lines_after_multibyte_wraps() {
        // Two 10 pt CJK cells per line, two lines per page. Accepting the
        // three deletions leaves page 2 empty and the final line empty.
        let mut review = ReviewDocument::from_text("前𠀀甲乙\nx\ny\n末尾\nz").expect("review");
        for (id, offset, body) in [
            (1, 2, "wrapped"),
            (2, 4, "terminator"),
            (3, 5, "first empty"),
            (4, 7, "second empty"),
            (5, 9, "following"),
            (6, 12, "trailing"),
        ] {
            review
                .add_comment(reviewer(id), body, 0, offset, offset + 1)
                .expect("comment");
        }
        for (id, offset) in [(7, 5), (8, 7), (9, 12)] {
            review
                .track_deletion(0, offset, offset + 1, reviewer(id))
                .expect("delete");
        }
        let before = review.clone();
        let mut options = PdfExportOptions {
            section: Section::letter().with_margins(Margins::new(7720, 5920, 7720, 5920)),
            layout_config: LayoutConfig::default().with_default_font_size_half_points(20),
            ..PdfExportOptions::default()
        };
        let clean = export_review_pdf(&review, &options).expect("clean");
        assert_eq!(clean.total_pages, 3);
        assert_eq!(clean.markup_annotation_count, 0);
        assert!(!String::from_utf8_lossy(&clean.bytes).contains("Reviewer"));
        options.markup_mode = PdfMarkupMode::WithMarkup(MarkupOptions::all());
        let all = export_review_pdf(&review, &options).expect("all markup");
        assert_eq!(all.total_pages, clean.total_pages);
        assert_eq!(all.markup_annotation_count, 9);

        let top = "/Rect [318.000 392.000 332.000 406.000]";
        let bottom = "/Rect [318.000 382.000 332.000 396.000]";
        for (page, expected) in [
            (
                1,
                vec![
                    (bottom, "[CMT #1] wrapped"),
                    (bottom, "[CMT #2] terminator"),
                ],
            ),
            (
                2,
                vec![
                    (top, "[CMT #3] first empty"),
                    (top, "[DEL #7] x"),
                    (bottom, "[CMT #4] second empty"),
                    (bottom, "[DEL #8] y"),
                ],
            ),
            (
                3,
                vec![
                    (top, "[CMT #5] following"),
                    (bottom, "[CMT #6] trailing"),
                    (bottom, "[DEL #9] z"),
                ],
            ),
        ] {
            options.page_selection = PdfPageSelection::Ranges(vec![PageRange::single(page)]);
            let result = export_review_pdf(&review, &options).expect("selected page");
            assert_eq!(result.markup_annotation_count, expected.len());
            let pdf = String::from_utf8_lossy(&result.bytes);
            let notes: Vec<_> = pdf
                .lines()
                .filter(|line| line.contains("/Subtype /Text "))
                .collect();
            assert_eq!(notes.len(), expected.len());
            for (note, (rect, label)) in notes.into_iter().zip(expected) {
                assert!(note.contains(rect) && note.contains(label), "{note}");
            }
            if page == 2 {
                assert!(!result.used_unicode_font);
                assert!(!pdf.contains("wrapped") && !pdf.contains("following"));
                assert_eq!(
                    result.bytes,
                    export_review_pdf(&review, &options).expect("repeat").bytes
                );
            }
        }
        assert_eq!(review, before);
    }

    #[test]
    fn accepted_paragraph_break_applies_to_both_export_modes_and_reject_restores_layout() {
        let mut review = ReviewDocument::from_paragraphs(["one", "two"]).expect("review");
        review
            .track_paragraph_format_change(1, "<w:pageBreakBefore/>", reviewer(1))
            .expect("track page break");
        let before = review.clone();
        let clean = export_review_pdf(&review, &PdfExportOptions::default()).expect("clean");
        assert_eq!(clean.total_pages, 2);
        let pdf = String::from_utf8_lossy(&clean.bytes);
        assert!(pdf
            .split("/Type /Page ")
            .nth(2)
            .is_some_and(|p| p.contains("(two) Tj")));
        assert!(!pdf.contains("Reviewer"));
        let options = PdfExportOptions {
            markup_mode: PdfMarkupMode::WithMarkup(MarkupOptions::all()),
            ..PdfExportOptions::default()
        };
        let marked = export_review_pdf(&review, &options).expect("marked");
        assert_eq!(marked.exported_pages, clean.exported_pages);
        assert_eq!(marked.markup_annotation_count, 1);
        assert_eq!(review, before);
        review.reject_all();
        let rejected = export_review_pdf(&review, &PdfExportOptions::default()).expect("rejected");
        assert_eq!(rejected.total_pages, 1);
    }

    #[test]
    fn moved_thread_follows_accepted_destination_even_when_revisions_are_hidden() {
        let mut review = ReviewDocument::from_paragraphs(["abXYZcd", "dest"]).expect("review");
        review
            .add_comment(reviewer(10), "whole", 0, 2, 5)
            .expect("root");
        review
            .reply_to_comment(10, reviewer(11), "response")
            .expect("reply");
        review
            .add_comment(reviewer(12), "partial", 0, 1, 3)
            .expect("partial");
        review
            .track_move(0, 2, 5, 1, 4, reviewer(20))
            .expect("move");
        review
            .track_paragraph_format_change(1, "<w:pageBreakBefore/>", reviewer(21))
            .expect("page break");
        let markup = MarkupOptions {
            include_revisions: false,
            ..MarkupOptions::default()
        };
        let mut accepted = review.clone();
        accepted.accept_all();
        let entries = collect_markup_entries(&review, &accepted, &markup).expect("anchors");
        assert_eq!(
            entries
                .iter()
                .map(|e| (e.id, e.paragraph_index, e.char_offset))
                .collect::<Vec<_>>(),
            [(12, 0, 1), (10, 1, 4), (11, 1, 4)]
        );
        let mut options = PdfExportOptions {
            markup_mode: PdfMarkupMode::WithMarkup(markup),
            page_selection: PdfPageSelection::Ranges(vec![PageRange::single(1)]),
            ..PdfExportOptions::default()
        };
        let source = export_review_pdf(&review, &options).expect("source");
        assert_eq!(source.markup_annotation_count, 1);
        let pdf = String::from_utf8_lossy(&source.bytes);
        assert!(pdf.contains("(abcd) Tj") && pdf.contains("partial"));
        assert!(!pdf.contains("whole") && !pdf.contains("response"));
        options.page_selection = PdfPageSelection::Ranges(vec![PageRange::single(2)]);
        let dest = export_review_pdf(&review, &options).expect("destination");
        assert_eq!(dest.markup_annotation_count, 2);
        let pdf = String::from_utf8_lossy(&dest.bytes);
        assert!(pdf.contains("(destXYZ) Tj") && !pdf.contains("partial"));
        assert!(pdf.contains("[CMT #10] whole") && pdf.contains("[REPLY #11->#10] response"));
    }

    #[test]
    fn page_selection_parses_and_validates_bounds() {
        let sel = PdfPageSelection::parse("1-3, 5, 2").expect("valid range");
        assert_eq!(sel.resolve(6).expect("in bounds"), vec![1, 2, 3, 5]);
        assert_eq!(
            PdfPageSelection::All.resolve(3).expect("all pages"),
            vec![1, 2, 3]
        );
        for bad in ["", "   ", "0", "1-0", "4-2", "1,,3", "1-2-3", "abc", "1-"] {
            assert!(
                PdfPageSelection::parse(bad).is_err(),
                "expected error for {bad:?}"
            );
        }
        assert!(PdfPageSelection::Ranges(vec![]).resolve(3).is_err());
        assert!(PdfPageSelection::Ranges(vec![PageRange::single(0)])
            .resolve(3)
            .is_err());
        assert!(PdfPageSelection::Ranges(vec![PageRange::range(3, 1)])
            .resolve(3)
            .is_err());
        assert!(PdfPageSelection::parse("1-5").unwrap().resolve(4).is_err());
        assert!(PdfPageSelection::All.resolve(0).is_err());
    }

    #[test]
    fn hyperlink_validation_rejects_unsafe_schemes_and_control_bytes() {
        assert_eq!(
            validate_hyperlink_uri("https://example.com/a(b)").expect("valid https"),
            "https://example.com/a(b)"
        );
        assert_eq!(
            validate_hyperlink_uri("http://example.com").expect("valid http"),
            "http://example.com"
        );
        assert_eq!(
            validate_hyperlink_uri("mailto:legal@example.com").expect("valid mailto"),
            "mailto:legal@example.com"
        );
        assert_eq!(
            validate_hyperlink_uri("https://example.com/合同").expect("percent-encoded"),
            "https://example.com/%E5%90%88%E5%90%8C"
        );
        for bad in [
            "",
            "javascript:alert(1)",
            "JAVASCRIPT:alert(1)",
            "data:text/html,<script>",
            "file:///etc/passwd",
            "vbscript:msgbox(1)",
            "ftp://example.com/a",
            "https://",
            "https://example.com/a\nb",
            "https://example.com/a b",
            "mailto:not-an-address",
            "mailto:a@b@c.com",
            "mailto:a@b/c",
        ] {
            assert!(
                validate_hyperlink_uri(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn winansi_and_pdf_escaping_handle_special_chars() {
        assert_eq!(winansi_byte('A'), Some(b'A'));
        assert_eq!(winansi_byte('€'), Some(0x80));
        assert_eq!(winansi_byte('—'), Some(0x97));
        assert_eq!(winansi_byte('合'), None);
        assert_eq!(winansi_byte('😀'), None);

        let mut escaped = Vec::new();
        push_pdf_literal(&mut escaped, b"a(b)\\c\x01");
        assert_eq!(escaped, b"a\\(b\\)\\\\c\\001");

        let mut ascii_str = Vec::new();
        push_pdf_text_string(&mut ascii_str, "Safe (text)");
        assert_eq!(ascii_str, b"(Safe \\(text\\))");

        let mut uni_str = Vec::new();
        push_pdf_text_string(&mut uni_str, "合同");
        assert_eq!(uni_str, b"<FEFF5408540C>");
    }

    #[test]
    fn to_unicode_cmap_handles_bmp_and_supplementary_planes() {
        let mut glyphs = BTreeSet::new();
        glyphs.insert('中');
        glyphs.insert('文');
        glyphs.insert('\u{20000}');
        let cmap = String::from_utf8(build_to_unicode_cmap(&glyphs)).expect("utf8 cmap");
        assert!(cmap.contains("<0000> <D7FF>"));
        assert!(cmap.contains("<E000> <FFFF>"));
        assert!(cmap.contains("<D800DC00> <DBFFDFFF>"));
        assert!(cmap.contains("<4E2D> <4E2D>"));
        assert!(cmap.contains("<6587> <6587>"));
        assert!(cmap.contains("<D840DC00> <D840DC00>"));
    }

    #[test]
    fn uri_trimming_counts_only_literal_openings_inside_the_candidate() {
        for (input, target) in [
            ("(https://e.org/wiki/A_(B)).", "https://e.org/wiki/A_(B)"),
            ("https://e.org/a(b(c)))!?", "https://e.org/a(b(c))"),
            ("https://e.org/名(前)。", "https://e.org/名(前)"),
            ("http://e.org/x(a)/b()]", "http://e.org/x(a)/b()"),
            ("(http://e.org/%28)),", "http://e.org/%28"),
            ("mailto:hi@example.org).", "mailto:hi@example.org"),
            ("https://e.org/a)?b=(x).", "https://e.org/a)?b=(x)"),
        ] {
            let found = detect_safe_uris(input);
            assert_eq!(found.len(), 1, "{input}");
            let (start, end, uri) = &found[0];
            assert_eq!(&input[*start..*end], target);
            assert_eq!(uri, target);
        }
        assert!(detect_safe_uris("https://)).").is_empty());
    }

    #[test]
    fn detect_safe_uris_ignores_unsafe_schemes_and_strips_trailing_punctuation() {
        let text = "See https://example.com/terms, http://a.example/x. Mail mailto:hi@example.com) not myhttps://fake javascript:alert(1)";
        let found = detect_safe_uris(text);
        let uris: Vec<&str> = found.iter().map(|(_, _, u)| u.as_str()).collect();
        assert_eq!(
            uris,
            vec![
                "https://example.com/terms",
                "http://a.example/x",
                "mailto:hi@example.com"
            ]
        );
    }

    #[test]
    fn rfc3339_to_pdf_date_formats_standard_and_short() {
        assert_eq!(
            rfc3339_to_pdf_date("2024-06-15T14:30:45.123Z"),
            "D:20240615143045Z"
        );
        assert_eq!(rfc3339_to_pdf_date("2024"), "D:2024Z");
    }

    #[test]
    fn error_display_and_conversions_and_cp1252_table_are_covered() {
        let layout_err = PdfExportError::from(LayoutError::NoSections);
        assert!(layout_err.to_string().contains("PDF layout error"));
        let rev_err = PdfExportError::from(ReviewError::EmptyCommentBody);
        assert!(rev_err.to_string().contains("PDF review error"));
        let range_err = PdfExportError::InvalidPageRange {
            detail: "bad".to_string(),
        };
        assert!(range_err.to_string().contains("invalid PDF page range"));
        let uri_err = PdfExportError::UnsafeHyperlinkUri {
            uri: "ftp://x".to_string(),
            detail: "nope".to_string(),
        };
        assert!(uri_err.to_string().contains("unsafe PDF hyperlink URI"));
        let pdf_err = PdfExportError::Pdf("empty".to_string());
        assert!(pdf_err.to_string().contains("PDF writer error"));
        assert!(build_pdf_document(&[], None, &BTreeSet::new()).is_err());

        for (ch, expected) in [
            ('\u{20AC}', 0x80),
            ('\u{201A}', 0x82),
            ('\u{0192}', 0x83),
            ('\u{201E}', 0x84),
            ('\u{2026}', 0x85),
            ('\u{2020}', 0x86),
            ('\u{2021}', 0x87),
            ('\u{02C6}', 0x88),
            ('\u{2030}', 0x89),
            ('\u{0160}', 0x8A),
            ('\u{2039}', 0x8B),
            ('\u{0152}', 0x8C),
            ('\u{017D}', 0x8E),
            ('\u{2018}', 0x91),
            ('\u{2019}', 0x92),
            ('\u{201C}', 0x93),
            ('\u{201D}', 0x94),
            ('\u{2022}', 0x95),
            ('\u{2013}', 0x96),
            ('\u{2014}', 0x97),
            ('\u{02DC}', 0x98),
            ('\u{2122}', 0x99),
            ('\u{0161}', 0x9A),
            ('\u{203A}', 0x9B),
            ('\u{0153}', 0x9C),
            ('\u{017E}', 0x9E),
            ('\u{0178}', 0x9F),
        ] {
            assert_eq!(winansi_byte(ch), Some(expected), "char U+{:04X}", ch as u32);
        }
        let mut out = Vec::new();
        emit_mixed_text_run(
            &mut out,
            "a\t中",
            0.0,
            0.0,
            10.0,
            21.0,
            &mut BTreeSet::new(),
        );
        assert!(String::from_utf8_lossy(&out).contains("21.000 0.000 Tm <4E2D>"));
        assert!(parse_positive_page("999999999999999999999999999999", "big").is_err());
    }

    #[test]
    fn detect_safe_uris_captures_non_ascii_and_handles_large_whitespace_linearly() {
        let non_ascii = "参见https://example.com/合同。下一个";
        let found = detect_safe_uris(non_ascii);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].2, "https://example.com/合同");

        let large = format!("{} https://example.com/ok", " ".repeat(200 * 1024));
        let found_large = detect_safe_uris(&large);
        assert_eq!(found_large.len(), 1);
        assert_eq!(found_large[0].2, "https://example.com/ok");
    }
}
