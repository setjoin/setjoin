//! B02 Stage A. Reflow a scoped synthetic contract and check a captured preview.
//! The host owns read authorization, revision identity and ordered paragraph IDs.
//! All measurements use the DOCX engine's fixed synthetic fonts and integer twips.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use setjoin_office_docx::pagination::{
    FontMetricsTable, HeaderFooterSegment, Layout, LayoutConfig, LayoutDocument, LayoutError,
    LayoutRun, LineSpacing, PageStartCause, Section,
};
use setjoin_office_docx::PageRange;

use crate::coauthor::{DocumentId, ParagraphId};

const MAX_SECTIONS: usize = 16;
const MAX_PARAGRAPHS: usize = 512;
const MAX_RUNS: usize = 2_048;
const MAX_BODY_BYTES: usize = 32_768;
const MAX_PARAGRAPH_BYTES: usize = 2_048;
const MAX_TEMPLATE_BYTES: usize = 256;
const MAX_SEGMENTS: usize = 32;
const MAX_METADATA_BYTES: usize = 128;
const MAX_TWIPS: i32 = 100_000;
const MAX_PAGES: usize = 512;

/// Advance the revision on every content, font or section edit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: u64,
    pub document: DocumentId,
    pub revision: u64,
}

pub struct Snapshot<'a> {
    pub scope: Scope,
    pub document: &'a LayoutDocument,
    pub paragraph_ids: &'a [ParagraphId],
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    ScopeMismatch,
    Limit,
    InvalidParagraphIds,
    InvalidText,
    InvalidFormat,
    ManualBreak,
    Layout(LayoutError),
    InvalidPrintRange,
    PageCount,
    PageMismatch { physical_page: usize },
    ParagraphPlacement,
    FontDiagnostics,
    MissingFonts,
}

/// Immutable full-document preview. Page ranges are physical, inclusive and
/// one-based even when a section restarts the displayed number.
#[derive(Debug)]
pub struct Plan {
    scope: Scope,
    paragraph_ids: Vec<ParagraphId>,
    layout: Layout,
    print_range: PageRange,
}

impl Plan {
    /// Includes all pages and per-run missing font diagnostics, even outside
    /// the print range. Fallback previews remain available for inspection.
    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    pub fn print_range(&self) -> PageRange {
        self.print_range
    }

    pub fn paragraph_range(&self, id: ParagraphId) -> Option<PageRange> {
        let index = self
            .paragraph_ids
            .iter()
            .position(|candidate| *candidate == id)?;
        let (first, last) = self.layout.paragraph_page_range(index)?;
        Some(PageRange::range(
            first.checked_add(1)?,
            last.checked_add(1)?,
        ))
    }

    /// Compare the entire capture, including line text, widths, baselines,
    /// break causes and rendered fields. A match is synthetic evidence only.
    pub fn verify(
        &self,
        scope: Scope,
        paragraph_ids: &[ParagraphId],
        captured: &Layout,
        print_range: PageRange,
    ) -> Result<(), Error> {
        if scope != self.scope {
            return Err(Error::ScopeMismatch);
        }
        if paragraph_ids != self.paragraph_ids.as_slice() {
            return Err(Error::InvalidParagraphIds);
        }
        if print_range != self.print_range {
            return Err(Error::InvalidPrintRange);
        }
        if captured.page_count() != self.layout.page_count() {
            return Err(Error::PageCount);
        }
        // Only walk the bounded plan. Derived equality on vectors and strings
        // rejects unequal lengths before comparing their contents.
        for (expected, actual) in self.layout.pages.iter().zip(&captured.pages) {
            if actual.start_cause == PageStartCause::PageBreakBefore {
                return Err(Error::ManualBreak);
            }
            if expected != actual {
                return Err(Error::PageMismatch {
                    physical_page: expected.index.checked_add(1).ok_or(Error::Limit)?,
                });
            }
        }
        if captured.paragraphs != self.layout.paragraphs {
            return Err(Error::ParagraphPlacement);
        }
        if captured.diagnostics != self.layout.diagnostics {
            return Err(Error::FontDiagnostics);
        }
        if self.layout.has_missing_fonts() {
            return Err(Error::MissingFonts);
        }
        Ok(())
    }
}

/// Supply the live scope separately from the decoded document. Recompute all
/// page fields before resolving the requested range (None selects all pages).
pub fn plan(
    active: Scope,
    source: Snapshot<'_>,
    requested: Option<PageRange>,
) -> Result<Plan, Error> {
    if active != source.scope
        || active.tenant_id == 0
        || active.document.epoch.0 == 0
        || active.revision == 0
    {
        return Err(Error::ScopeMismatch);
    }
    validate(&source)?;
    let layout = source
        .document
        .layout(&FontMetricsTable::synthetic(), &LayoutConfig::default())
        .map_err(Error::Layout)?;
    let count = layout.page_count();
    if !(1..=MAX_PAGES).contains(&count) {
        return Err(Error::Limit);
    }
    let print_range = requested.unwrap_or(PageRange::range(1, count));
    if print_range.start == 0 || print_range.start > print_range.end || print_range.end > count {
        return Err(Error::InvalidPrintRange);
    }
    Ok(Plan {
        scope: active,
        paragraph_ids: source.paragraph_ids.to_vec(),
        layout,
        print_range,
    })
}

fn validate(source: &Snapshot<'_>) -> Result<(), Error> {
    let sections = source.document.sections();
    let paragraphs = source.document.paragraphs();
    if sections.len() > MAX_SECTIONS || paragraphs.len() > MAX_PARAGRAPHS {
        return Err(Error::Limit);
    }
    let mut seen = BTreeSet::new();
    if paragraphs.is_empty()
        || source.paragraph_ids.len() != paragraphs.len()
        || source
            .paragraph_ids
            .iter()
            .any(|id| id.0 == 0 || !seen.insert(*id))
    {
        return Err(Error::InvalidParagraphIds);
    }
    for section in sections {
        validate_section(section)?;
    }

    // Each paragraph emits at most one line per input byte plus one empty
    // line. Each page consumes a line, except for at most one per empty section.
    let mut body_left = MAX_BODY_BYTES;
    let mut runs_left = MAX_RUNS;
    for paragraph in paragraphs {
        // Reject even a redundant explicit break at the top of a page.
        if paragraph.page_break_before {
            return Err(Error::ManualBreak);
        }
        let spacing_too_large = match paragraph.line_spacing {
            LineSpacing::Percent(percent) => percent > 1_000,
            LineSpacing::ExactTwips(n) | LineSpacing::AtLeastTwips(n) => n > MAX_TWIPS,
        };
        if spacing_too_large
            || paragraph.spacing_before_twips > MAX_TWIPS
            || paragraph.spacing_after_twips > MAX_TWIPS
            || [
                paragraph.left_indent_twips,
                paragraph.right_indent_twips,
                paragraph.first_line_indent_twips,
            ]
            .iter()
            .any(|n| !(-MAX_TWIPS..=MAX_TWIPS).contains(n))
        {
            return Err(Error::InvalidFormat);
        }
        runs_left = runs_left
            .checked_sub(paragraph.runs.len())
            .ok_or(Error::Limit)?;
        let mut paragraph_left = MAX_PARAGRAPH_BYTES;
        for run in &paragraph.runs {
            body_left = body_left.checked_sub(run.text.len()).ok_or(Error::Limit)?;
            paragraph_left = paragraph_left
                .checked_sub(run.text.len())
                .ok_or(Error::Limit)?;
            validate_run(run)?;
        }
    }
    Ok(())
}

// Body and paragraph byte budgets have already been charged.
fn validate_run(run: &LayoutRun) -> Result<(), Error> {
    for c in run.text.chars() {
        match c {
            '\u{c}' => return Err(Error::ManualBreak),
            '\n' | '\t' => (),
            _ if c.is_control() => return Err(Error::InvalidText),
            _ => (),
        }
    }
    let style = &run.style;
    if style
        .size_half_points
        .is_some_and(|size| !(1..=1_638).contains(&size))
    {
        return Err(Error::InvalidFormat);
    }
    for value in [
        &style.fonts.ascii,
        &style.fonts.h_ansi,
        &style.fonts.east_asia,
        &style.fonts.complex_script,
        &style.run_style,
        &style.color,
    ]
    .into_iter()
    .flatten()
    {
        if value.len() > MAX_METADATA_BYTES {
            return Err(Error::Limit);
        }
        if value.trim().is_empty() || value.chars().any(char::is_control) {
            return Err(Error::InvalidText);
        }
    }
    Ok(())
}

fn validate_section(section: &Section) -> Result<(), Error> {
    let size = section.page_dimensions();
    if size.width_twips > MAX_TWIPS || size.height_twips > MAX_TWIPS {
        return Err(Error::InvalidFormat);
    }
    for binding in [&section.headers, &section.footers] {
        for content in [&binding.odd, &binding.even, &binding.first]
            .into_iter()
            .flatten()
        {
            if content.segments().len() > MAX_SEGMENTS {
                return Err(Error::Limit);
            }
            let mut remaining = MAX_TEMPLATE_BYTES;
            for segment in content.segments() {
                match segment {
                    HeaderFooterSegment::Text(text) => {
                        remaining = remaining.checked_sub(text.len()).ok_or(Error::Limit)?;
                        if text.chars().any(char::is_control) {
                            return Err(Error::InvalidText);
                        }
                    }
                    // Each rendered page field is a decimal u32.
                    HeaderFooterSegment::Field(_) => {
                        remaining = remaining.checked_sub(10).ok_or(Error::Limit)?;
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
