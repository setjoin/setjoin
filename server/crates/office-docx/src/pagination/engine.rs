//! Deterministic fixed-font pagination engine.
//!
//! The engine measures styled characters with an explicit [`FontMetricsTable`],
//! breaks CJK/Latin mixed text with Kinsoku rules, applies line/paragraph
//! spacing, indents, widow/orphan control, keep-with-next and
//! keep-lines-together, flows lines across sections/pages, and renders
//! header/footer page fields from the final page plan. Every calculation is
//! integer twips arithmetic in deterministic iteration order: the same
//! document, metrics, config and sections always produce identical pages, line
//! breaks and paragraph-to-page mappings.

use std::collections::BTreeSet;
use std::fmt;

use crate::error::ReadOnlyReason;
use crate::pagination::diagnostics::{LayoutDiagnostic, MissingFont};
use crate::pagination::document::{Alignment, LayoutDocument, LayoutParagraph, LineSpacing};
use crate::pagination::font::{FontMetrics, FontMetricsTable, FontSlot, BUILTIN_FALLBACK_LABEL};
use crate::pagination::linebreak::{
    choose_line_end, is_combining_kana_mark, is_east_asian_wide, line_text, trimmed_width, Glyph,
};
use crate::pagination::section::{
    HeaderFooterBinding, HeaderFooterContent, HeaderFooterVariant, Margins, Orientation,
    PageDimensions, PageFieldValues, PageNumberStart, Section,
};
use crate::RunStyle;

/// Default configuration for the pagination engine. Defaults use the built-in
/// synthetic Latin/CJK metric families and 10.5 pt (21 half-point) text, so a
/// [`FontMetricsTable::synthetic`] table renders with zero diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutConfig {
    /// Font size in half-points used when a run has no explicit positive size.
    pub default_font_size_half_points: u32,
    /// Latin font family requested when a run's `ascii`/`hAnsi` slots are
    /// unset.
    pub default_latin_font: String,
    /// East Asian font family requested for wide CJK characters when a run's
    /// `eastAsia` slot is unset.
    pub default_east_asian_font: String,
    /// Optional configured fallback family used when a requested family is
    /// absent. It must exist in the metric table to take effect; otherwise the
    /// built-in synthetic fallback is used. Missing fonts are always reported
    /// as diagnostics regardless of fallback.
    pub fallback_font: Option<String>,
    /// Interval between default tab stops, measured from each visual line's origin.
    pub default_tab_stop_twips: i32,
}

impl Default for LayoutConfig {
    fn default() -> Self {
        Self {
            default_font_size_half_points: 21,
            default_latin_font: crate::pagination::font::SYNTHETIC_LATIN_FONT.to_string(),
            default_east_asian_font: crate::pagination::font::SYNTHETIC_CJK_FONT.to_string(),
            fallback_font: None,
            default_tab_stop_twips: 420,
        }
    }
}

impl LayoutConfig {
    /// Use explicit default Latin and East Asian families.
    pub fn with_default_fonts(latin: impl Into<String>, east_asian: impl Into<String>) -> Self {
        Self {
            default_latin_font: latin.into(),
            default_east_asian_font: east_asian.into(),
            ..Self::default()
        }
    }

    /// Set the fallback half-point font size used when a run leaves size unset.
    pub fn with_default_font_size_half_points(mut self, size_half_points: u32) -> Self {
        self.default_font_size_half_points = size_half_points;
        self
    }

    /// Set the configured fallback family.
    pub fn with_fallback_font(mut self, family: impl Into<String>) -> Self {
        self.fallback_font = Some(family.into());
        self
    }

    /// Set the default tab stop interval in twips.
    pub fn with_default_tab_stop_twips(mut self, twips: i32) -> Self {
        self.default_tab_stop_twips = twips;
        self
    }
}

/// Axis-aligned rectangle in twips, measured from the page's top-left corner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    /// Left edge.
    pub x_twips: i32,
    /// Top edge.
    pub y_twips: i32,
    /// Width.
    pub width_twips: i32,
    /// Height.
    pub height_twips: i32,
}

/// One wrapped or hard-broken line placed on a page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacedLine {
    /// Zero-based paragraph index in the layout document.
    pub paragraph_index: usize,
    /// Zero-based line index within that paragraph.
    pub line_index: usize,
    /// Zero-based page index in [`Layout::pages`].
    pub page_index: usize,
    /// Line text (including trailing spaces that remained on the line).
    pub text: String,
    /// Left edge after indentation and alignment.
    pub x_twips: i32,
    /// Top edge in page coordinates.
    pub y_twips: i32,
    /// Measured line width excluding trailing spaces.
    pub width_twips: i32,
    /// Line box height after line spacing.
    pub height_twips: i32,
    /// Baseline position in page coordinates.
    pub baseline_y_twips: i32,
}

/// Rendered header or footer box on a page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderFooterLayout {
    /// Binding slot selected for this page.
    pub variant: HeaderFooterVariant,
    /// Rendered text after resolving page fields.
    pub text: String,
    /// Header/footer box geometry in page coordinates.
    pub rect: Rect,
}

/// Why a page started where it did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageStartCause {
    /// First page of the document.
    DocumentStart,
    /// Automatic flow break because the next line did not fit.
    Flow,
    /// New section forced a page.
    SectionBreak,
    /// Explicit `page_break_before` on the first paragraph line.
    PageBreakBefore,
}

/// Result of laying out one section within a page sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageLayout {
    /// Zero-based global page index.
    pub index: usize,
    /// Zero-based section index that owns this page.
    pub section_index: usize,
    /// Displayed page number, which may restart at zero.
    pub displayed_number: u32,
    /// One-based page position within the owning section.
    pub section_page_number: u32,
    /// Physical page dimensions after orientation.
    pub page_size: PageDimensions,
    /// Orientation used to resolve the page.
    pub orientation: Orientation,
    /// Margins used for this section.
    pub margins: Margins,
    /// Body content rectangle after margins, header and footer reservations.
    pub body_rect: Rect,
    /// Rendered header, when the selected binding has content.
    pub header: Option<HeaderFooterLayout>,
    /// Rendered footer, when the selected binding has content.
    pub footer: Option<HeaderFooterLayout>,
    /// Why this page started.
    pub start_cause: PageStartCause,
    /// Lines placed on this page in top-to-bottom order.
    pub lines: Vec<PlacedLine>,
}

impl PageLayout {
    /// Text of each placed line in order.
    pub fn lines_text(&self) -> Vec<String> {
        self.lines.iter().map(|line| line.text.clone()).collect()
    }

    /// Page text with lines joined by newlines.
    pub fn text(&self) -> String {
        self.lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Placement of one paragraph in the final page plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParagraphPlacement {
    /// Zero-based paragraph index in the layout document.
    pub paragraph_index: usize,
    /// Zero-based section index.
    pub section_index: usize,
    /// Zero-based index of the first page containing one of its lines.
    pub first_page_index: usize,
    /// Zero-based index of the last page containing one of its lines.
    pub last_page_index: usize,
    /// Total laid-out lines (including wrapped and hard-broken lines).
    pub line_count: usize,
}

/// Complete deterministic layout result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    /// Pages in document order.
    pub pages: Vec<PageLayout>,
    /// Placement of every paragraph, indexed by paragraph index.
    pub paragraphs: Vec<ParagraphPlacement>,
    /// Structured diagnostics in deterministic order.
    pub diagnostics: Vec<LayoutDiagnostic>,
}

impl Layout {
    /// Number of pages in the layout. A non-empty document always has at least
    /// one page per section.
    pub fn page_count(&self) -> usize {
        self.pages.len()
    }

    /// First page index containing a paragraph's lines.
    pub fn paragraph_first_page(&self, paragraph_index: usize) -> Option<usize> {
        self.paragraphs
            .get(paragraph_index)
            .map(|placement| placement.first_page_index)
    }

    /// Inclusive page-index range `(first, last)` for a paragraph.
    pub fn paragraph_page_range(&self, paragraph_index: usize) -> Option<(usize, usize)> {
        self.paragraphs
            .get(paragraph_index)
            .map(|placement| (placement.first_page_index, placement.last_page_index))
    }

    /// All placed lines belonging to one paragraph, in reading order.
    pub fn lines_for_paragraph(&self, paragraph_index: usize) -> Vec<&PlacedLine> {
        let mut lines = Vec::new();
        for page in &self.pages {
            for line in &page.lines {
                if line.paragraph_index == paragraph_index {
                    lines.push(line);
                }
            }
        }
        lines
    }

    /// Diagnostic iterator filtered to missing fonts.
    pub fn missing_fonts(&self) -> impl Iterator<Item = &MissingFont> {
        self.diagnostics
            .iter()
            .filter_map(LayoutDiagnostic::missing_font)
    }

    /// Whether any missing-font diagnostic was emitted.
    pub fn has_missing_fonts(&self) -> bool {
        self.missing_fonts().next().is_some()
    }

    /// Page texts in page order.
    pub fn text_by_page(&self) -> Vec<String> {
        self.pages.iter().map(PageLayout::text).collect()
    }
}

/// Why laying out a document failed. Missing fonts are diagnostics, not
/// errors; geometry, configuration and read-only-document issues fail here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayoutError {
    /// A document must contain at least one section.
    NoSections,
    /// A B01 document was read-only, so it exposed no paragraph model.
    ReadOnlyDocument {
        /// Read-only reasons from the source document.
        reasons: Vec<ReadOnlyReason>,
    },
    /// Layout configuration is invalid (for example a zero font size or tab
    /// stop).
    InvalidConfig {
        /// Explanation.
        detail: String,
    },
    /// Section geometry or numbering is invalid.
    InvalidSection {
        /// Zero-based section index.
        section_index: usize,
        /// Explanation.
        detail: String,
    },
    /// Paragraph formatting is invalid or leaves no horizontal line width.
    InvalidParagraph {
        /// Zero-based paragraph index.
        paragraph_index: usize,
        /// Explanation.
        detail: String,
    },
}

impl fmt::Display for LayoutError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSections => formatter.write_str("layout document has no sections"),
            Self::ReadOnlyDocument { reasons } => write!(
                formatter,
                "read-only document exposes no paragraph model: {}",
                reasons
                    .iter()
                    .map(ReadOnlyReason::to_string)
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
            Self::InvalidConfig { detail } => write!(formatter, "invalid layout config: {detail}"),
            Self::InvalidSection {
                section_index,
                detail,
            } => write!(
                formatter,
                "invalid layout section {section_index}: {detail}"
            ),
            Self::InvalidParagraph {
                paragraph_index,
                detail,
            } => write!(
                formatter,
                "invalid layout paragraph {paragraph_index}: {detail}"
            ),
        }
    }
}

impl std::error::Error for LayoutError {}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct MissingFontKey {
    paragraph_index: usize,
    run_index: usize,
    slot: FontSlot,
    family: String,
}

pub(crate) struct ResolutionContext<'a> {
    table: &'a FontMetricsTable,
    config: &'a LayoutConfig,
    missing_seen: BTreeSet<MissingFontKey>,
    pub(crate) diagnostics: Vec<LayoutDiagnostic>,
}

impl<'a> ResolutionContext<'a> {
    pub(crate) fn new(table: &'a FontMetricsTable, config: &'a LayoutConfig) -> Self {
        Self {
            table,
            config,
            missing_seen: BTreeSet::new(),
            diagnostics: Vec::new(),
        }
    }

    pub(crate) fn measure(
        &mut self,
        paragraph_index: usize,
        run_index: usize,
        character: char,
        style: &RunStyle,
    ) -> Glyph {
        self.measure_with_metrics(paragraph_index, run_index, character, style)
            .0
    }

    /// Return the table entry used for measurement, including any fallback.
    pub(crate) fn measure_with_metrics(
        &mut self,
        paragraph_index: usize,
        run_index: usize,
        character: char,
        style: &RunStyle,
    ) -> (Glyph, &'a FontMetrics) {
        let wide = is_east_asian_wide(character);
        let (slot, family) = select_font_family(style, wide, self.config);
        let fallback_label = match &self.config.fallback_font {
            Some(name) if self.table.contains(name) => name.clone(),
            _ => BUILTIN_FALLBACK_LABEL.to_string(),
        };
        let exists = self.table.contains(&family);
        if !exists {
            let key = MissingFontKey {
                paragraph_index,
                run_index,
                slot,
                family: family.clone(),
            };
            if self.missing_seen.insert(key) {
                self.diagnostics
                    .push(LayoutDiagnostic::MissingFont(MissingFont {
                        paragraph_index,
                        run_index,
                        slot,
                        family: family.clone(),
                        fallback: fallback_label,
                    }));
            }
        }
        let configured_fallback = self
            .config
            .fallback_font
            .as_deref()
            .filter(|name| self.table.contains(name));
        let metrics = if exists {
            self.table.get(&family)
        } else if let Some(name) = configured_fallback {
            self.table.get(name)
        } else {
            None
        }
        .unwrap_or_else(|| self.table.builtin_fallback(wide));

        let size_half_points = style
            .size_half_points
            .filter(|size| *size > 0)
            .unwrap_or(self.config.default_font_size_half_points);
        let advance_twips = if character == '\t' {
            // The interval is also the maximum advance. The actual advance
            // depends on where the visual line starts after wrapping.
            self.config.default_tab_stop_twips
        } else if is_combining_kana_mark(character) {
            // Retain the run's vertical metrics, but share the base cell in
            // every consumer, including tab resolution and PDF placement.
            0
        } else {
            scale_units(
                metrics.glyph_advance(character),
                size_half_points,
                metrics.units_per_em,
            )
        };
        let glyph = Glyph {
            ch: character,
            advance_twips,
            ascent_twips: scale_units(metrics.ascent, size_half_points, metrics.units_per_em),
            descent_twips: scale_units(metrics.descent, size_half_points, metrics.units_per_em),
            line_gap_twips: scale_units(metrics.line_gap, size_half_points, metrics.units_per_em),
            is_space: matches!(character, ' ' | '\t' | '\u{3000}'),
            is_wide: wide,
        };
        (glyph, metrics)
    }
}

fn select_font_family(style: &RunStyle, wide: bool, config: &LayoutConfig) -> (FontSlot, String) {
    if wide {
        let family = style
            .fonts
            .east_asia
            .clone()
            .unwrap_or_else(|| config.default_east_asian_font.clone());
        (FontSlot::EastAsia, family)
    } else if let Some(family) = &style.fonts.ascii {
        (FontSlot::Ascii, family.clone())
    } else if let Some(family) = &style.fonts.h_ansi {
        (FontSlot::HighAnsi, family.clone())
    } else {
        (FontSlot::Ascii, config.default_latin_font.clone())
    }
}

/// Convert font design units to twips using deterministic ceiling arithmetic.
fn scale_units(units: u32, size_half_points: u32, units_per_em: u32) -> i32 {
    let size_twips = i128::from(size_half_points) * 10;
    let units = i128::from(units);
    let denominator = i128::from(units_per_em.max(1));
    let value = (size_twips * units + denominator - 1) / denominator;
    clamp_i32_i128(value)
}

fn clamp_i32_i128(value: i128) -> i32 {
    if value > i128::from(i32::MAX) {
        i32::MAX
    } else if value < i128::from(i32::MIN) {
        i32::MIN
    } else {
        value as i32
    }
}

fn clamp_i32(value: i64) -> i32 {
    clamp_i32_i128(i128::from(value))
}

#[derive(Debug, Clone)]
struct LineBox {
    paragraph_index: usize,
    line_index: usize,
    text: String,
    width_twips: i32,
    x_twips: i32,
    ascent_twips: i32,
    height_twips: i32,
    is_first_in_paragraph: bool,
    is_last_in_paragraph: bool,
    paragraph_line_count: usize,
    keep_with_next: bool,
    keep_lines_together: bool,
    widow_orphan_control: bool,
    page_break_before: bool,
    spacing_before_twips: i32,
    spacing_after_twips: i32,
}

impl LineBox {
    fn gap_before(&self, previous: &Self) -> i64 {
        if self.is_first_in_paragraph && previous.is_last_in_paragraph {
            i64::from(previous.spacing_after_twips.max(self.spacing_before_twips))
        } else {
            0
        }
    }

    fn finish_paragraph_metadata(&mut self, line_index: usize, line_count: usize) {
        self.line_index = line_index;
        self.is_first_in_paragraph = line_index == 0;
        self.is_last_in_paragraph = line_index + 1 == line_count;
        self.paragraph_line_count = line_count;
    }
}

pub(crate) struct SectionGeometry {
    page_size: PageDimensions,
    orientation: Orientation,
    margins: Margins,
    pub(crate) body_rect: Rect,
}

pub(crate) fn default_line_metrics(
    table: &FontMetricsTable,
    config: &LayoutConfig,
) -> (i32, i32, i64) {
    let configured_fallback = config
        .fallback_font
        .as_deref()
        .filter(|name| table.contains(name));
    let metrics = table
        .get(&config.default_latin_font)
        .or_else(|| configured_fallback.and_then(|name| table.get(name)))
        .unwrap_or_else(|| table.builtin_fallback(false));
    let size_half_points = config.default_font_size_half_points;
    let ascent = scale_units(metrics.ascent, size_half_points, metrics.units_per_em);
    let descent = scale_units(metrics.descent, size_half_points, metrics.units_per_em);
    let gap = scale_units(metrics.line_gap, size_half_points, metrics.units_per_em);
    let natural = i64::from(ascent)
        .saturating_add(i64::from(descent))
        .saturating_add(i64::from(gap));
    (ascent, descent, natural)
}

pub(crate) fn apply_line_spacing(
    natural_height: i64,
    spacing: LineSpacing,
    paragraph_index: usize,
) -> Result<i32, LayoutError> {
    let computed: i128 = match spacing {
        LineSpacing::Percent(percent) => {
            if percent == 0 {
                return Err(LayoutError::InvalidParagraph {
                    paragraph_index,
                    detail: "line spacing percent must be greater than zero".to_string(),
                });
            }
            (i128::from(natural_height) * i128::from(percent) + 99) / 100
        }
        LineSpacing::AtLeastTwips(twips) => {
            if twips < 0 {
                return Err(LayoutError::InvalidParagraph {
                    paragraph_index,
                    detail: "line spacing at-least twips must not be negative".to_string(),
                });
            }
            i128::from(natural_height).max(i128::from(twips))
        }
        LineSpacing::ExactTwips(twips) => {
            if twips <= 0 {
                return Err(LayoutError::InvalidParagraph {
                    paragraph_index,
                    detail: "exact line spacing must be greater than zero twips".to_string(),
                });
            }
            i128::from(twips)
        }
    };
    Ok(clamp_i32_i128(computed.max(1)))
}

pub(crate) fn compute_line_x(
    paragraph: &LayoutParagraph,
    body_left_twips: i64,
    body_width_twips: i64,
    is_first_visual_line: bool,
    line_width_twips: i64,
) -> i32 {
    let first_line_indent = if is_first_visual_line {
        i64::from(paragraph.first_line_indent_twips)
    } else {
        0
    };
    let available = body_width_twips
        - i64::from(paragraph.left_indent_twips)
        - i64::from(paragraph.right_indent_twips)
        - first_line_indent;
    let left = body_left_twips + i64::from(paragraph.left_indent_twips) + first_line_indent;
    let offset = match paragraph.alignment {
        Alignment::Left | Alignment::Justified => 0,
        Alignment::Center => (available - line_width_twips) / 2,
        Alignment::Right => available - line_width_twips,
    };
    clamp_i32(left + offset)
}

// Body text and PDF placement must resolve tab stops in integer twips.
pub(crate) fn advance_glyph(glyph: &mut Glyph, x: i64, interval: i32) -> i64 {
    if glyph.ch == '\t' {
        glyph.advance_twips = interval - (x % i64::from(interval)) as i32;
    }
    x.saturating_add(i64::from(glyph.advance_twips))
}

fn choose_visual_line_end(
    glyphs: &mut [Glyph],
    available: i64,
    kinsoku: bool,
    tab_interval: Option<i32>,
) -> usize {
    let wrap = |line: &[Glyph]| {
        let mut end = choose_line_end(line, 0, available, kinsoku);
        // An oversized glyph or Kinsoku extension can stop before hanging
        // spaces. Keep them and any attached marks on this line so they
        // cannot create a whitespace-only continuation page.
        while end < line.len() && (line[end].is_space || is_combining_kana_mark(line[end].ch)) {
            end += 1;
        }
        end
    };
    let Some(interval) = tab_interval else {
        return wrap(glyphs);
    };
    let mut x = 0i64;
    let mut advance = |glyph: &mut Glyph| {
        x = advance_glyph(glyph, x, interval);
        x
    };

    // Resolve only the prefix the breaker measures. Tabs beyond the chosen
    // break will be measured again from the next visual line's origin.
    let overflow = glyphs.iter_mut().position(|glyph| {
        advance(glyph) > available && !glyph.is_space && !is_combining_kana_mark(glyph.ch)
    });
    let end = wrap(glyphs);
    // Kinsoku can extend past the first overflowing glyph.
    if let Some(index) = overflow {
        for glyph in glyphs[..end].iter_mut().skip(index + 1) {
            advance(glyph);
        }
    }
    end
}

fn build_paragraph_lines(
    paragraph_index: usize,
    paragraph: &LayoutParagraph,
    body_left_twips: i32,
    body_width_twips: i32,
    context: &mut ResolutionContext<'_>,
) -> Result<Vec<LineBox>, LayoutError> {
    if paragraph.spacing_before_twips < 0 || paragraph.spacing_after_twips < 0 {
        return Err(LayoutError::InvalidParagraph {
            paragraph_index,
            detail: "paragraph spacing before/after must not be negative".to_string(),
        });
    }
    match paragraph.line_spacing {
        LineSpacing::Percent(0) => {
            return Err(LayoutError::InvalidParagraph {
                paragraph_index,
                detail: "line spacing percent must be greater than zero".to_string(),
            })
        }
        LineSpacing::ExactTwips(twips) if twips <= 0 => {
            return Err(LayoutError::InvalidParagraph {
                paragraph_index,
                detail: "exact line spacing must be greater than zero twips".to_string(),
            })
        }
        LineSpacing::AtLeastTwips(twips) if twips < 0 => {
            return Err(LayoutError::InvalidParagraph {
                paragraph_index,
                detail: "line spacing at-least twips must not be negative".to_string(),
            })
        }
        _ => {}
    }

    let body_left = i64::from(body_left_twips);
    let body_width = i64::from(body_width_twips);
    let base_width = body_width
        - i64::from(paragraph.left_indent_twips)
        - i64::from(paragraph.right_indent_twips);
    let first_width = base_width - i64::from(paragraph.first_line_indent_twips);
    if base_width <= 0 || first_width <= 0 {
        return Err(LayoutError::InvalidParagraph {
            paragraph_index,
            detail: format!(
                "indents leave no horizontal line width (subsequent {base_width}, first {first_width})"
            ),
        });
    }

    let mut hard_lines: Vec<Vec<Glyph>> = Vec::new();
    let mut current: Vec<Glyph> = Vec::new();
    for (run_index, run) in paragraph.runs.iter().enumerate() {
        for character in run.text.chars() {
            if character == '\n' {
                hard_lines.push(std::mem::take(&mut current));
            } else {
                current.push(context.measure(paragraph_index, run_index, character, &run.style));
            }
        }
    }
    hard_lines.push(current);

    let (empty_ascent, _empty_descent, empty_natural) =
        default_line_metrics(context.table, context.config);
    let mut lines: Vec<LineBox> = Vec::new();
    let mut is_first_visual_line = true;

    for mut hard_line in hard_lines {
        if hard_line.is_empty() {
            let height =
                apply_line_spacing(empty_natural, paragraph.line_spacing, paragraph_index)?;
            let x = compute_line_x(paragraph, body_left, body_width, is_first_visual_line, 0);
            lines.push(LineBox {
                paragraph_index,
                line_index: 0,
                text: String::new(),
                width_twips: 0,
                x_twips: x,
                ascent_twips: empty_ascent,
                height_twips: height,
                is_first_in_paragraph: false,
                is_last_in_paragraph: false,
                paragraph_line_count: 0,
                keep_with_next: paragraph.keep_with_next,
                keep_lines_together: paragraph.keep_lines_together,
                widow_orphan_control: paragraph.widow_orphan_control,
                page_break_before: paragraph.page_break_before,
                spacing_before_twips: paragraph.spacing_before_twips,
                spacing_after_twips: paragraph.spacing_after_twips,
            });
            is_first_visual_line = false;
            continue;
        }
        let tab_interval = hard_line
            .iter()
            .any(|glyph| glyph.ch == '\t')
            .then_some(context.config.default_tab_stop_twips);
        let mut start = 0usize;
        while start < hard_line.len() {
            let available = if is_first_visual_line {
                first_width
            } else {
                base_width
            };
            let chosen = start
                + choose_visual_line_end(
                    &mut hard_line[start..],
                    available,
                    paragraph.kinsoku,
                    tab_interval,
                );
            let end = chosen.max(start + 1).min(hard_line.len());
            let raw_width = trimmed_width(&hard_line, start, end);
            let text = line_text(&hard_line, start, end);
            let mut ascent = 0i32;
            let mut descent = 0i32;
            let mut gap = 0i32;
            for glyph in &hard_line[start..end] {
                ascent = ascent.max(glyph.ascent_twips);
                descent = descent.max(glyph.descent_twips);
                gap = gap.max(glyph.line_gap_twips);
            }
            let natural = i64::from(ascent)
                .saturating_add(i64::from(descent))
                .saturating_add(i64::from(gap));
            let height = apply_line_spacing(natural, paragraph.line_spacing, paragraph_index)?;
            let x = compute_line_x(
                paragraph,
                body_left,
                body_width,
                is_first_visual_line,
                raw_width,
            );
            lines.push(LineBox {
                paragraph_index,
                line_index: 0,
                text,
                width_twips: clamp_i32(raw_width),
                x_twips: x,
                ascent_twips: ascent,
                height_twips: height,
                is_first_in_paragraph: false,
                is_last_in_paragraph: false,
                paragraph_line_count: 0,
                keep_with_next: paragraph.keep_with_next,
                keep_lines_together: paragraph.keep_lines_together,
                widow_orphan_control: paragraph.widow_orphan_control,
                page_break_before: paragraph.page_break_before,
                spacing_before_twips: paragraph.spacing_before_twips,
                spacing_after_twips: paragraph.spacing_after_twips,
            });
            start = end;
            is_first_visual_line = false;
        }
    }

    let line_count = lines.len().max(1);
    for (line_index, line) in lines.iter_mut().enumerate() {
        line.finish_paragraph_metadata(line_index, line_count);
    }
    Ok(lines)
}

/// Per-section suffix feasibility for widow/orphan control.
///
/// `suffix_feasible[index]` is true when the remaining lines of the paragraph
/// containing `index` can be split across pages so every fragment has at least
/// two lines and fits `body_height`. Each paragraph is processed once with a
/// forward sliding window for the furthest fitting fragment from every start
/// plus a backward reachability scan, giving `O(P)` time and memory across a
/// paragraph. Line heights are at least one twip after `apply_line_spacing`,
/// so the sliding window advances monotonically.
fn precompute_suffix_feasibility(lines: &[LineBox], body_height: i64) -> Vec<bool> {
    let mut suffix_feasible = vec![false; lines.len()];
    let mut block_start = 0usize;
    while block_start < lines.len() {
        let paragraph_index = lines[block_start].paragraph_index;
        let mut block_end = block_start + 1;
        while block_end < lines.len() && lines[block_end].paragraph_index == paragraph_index {
            block_end += 1;
        }
        let count = block_end - block_start;
        if count >= 2 {
            // `max_end[offset]` is the exclusive end of the furthest fragment
            // starting at `offset` whose summed height fits `body_height`.
            let mut max_end = vec![0usize; count];
            let mut right = 0usize;
            let mut used = 0i64;
            for left in 0..count {
                if right < left {
                    right = left;
                    used = 0;
                }
                while right < count {
                    let next =
                        used.saturating_add(i64::from(lines[block_start + right].height_twips));
                    if next > body_height {
                        break;
                    }
                    used = next;
                    right += 1;
                }
                max_end[left] = right;
                if right > left {
                    used = used.saturating_sub(i64::from(lines[block_start + left].height_twips));
                }
            }
            // Position `count` is the reachable end of the paragraph.
            // `next_true[offset]` is the smallest reachable position at or
            // after `offset`, so a feasible fragment exists exactly when that
            // position is within `max_end[offset]`.
            let mut next_true = vec![usize::MAX; count + 2];
            next_true[count] = count;
            for offset in (0..count).rev() {
                let reachable = offset + 2 <= count && {
                    let candidate = next_true[offset + 2];
                    candidate != usize::MAX && candidate <= max_end[offset]
                };
                suffix_feasible[block_start + offset] = reachable;
                next_true[offset] = if reachable {
                    offset
                } else {
                    next_true[offset + 1]
                };
            }
        }
        block_start = block_end;
    }
    suffix_feasible
}

fn break_allowed(lines: &[LineBox], suffix_feasible: &[bool], cursor: usize, index: usize) -> bool {
    let previous = &lines[index];
    let next = &lines[index + 1];
    if !next.is_first_in_paragraph {
        if next.keep_lines_together {
            return false;
        }
        if next.widow_orphan_control {
            // Count the fragment of this paragraph already placed on the
            // current page; cumulative paragraph line count would miss a
            // single-line continuation fragment.
            let fragment_start = cursor.max(index.saturating_sub(previous.line_index));
            let lines_on_page = index + 1 - fragment_start;
            let lines_after = next.paragraph_line_count.saturating_sub(next.line_index);
            if lines_on_page < 2 || lines_after < 2 {
                return false;
            }
            if !suffix_feasible[index + 1] {
                return false;
            }
        }
        return true;
    }
    if next.page_break_before {
        return true;
    }
    !previous.keep_with_next
}

fn select_page_end(
    lines: &[LineBox],
    suffix_feasible: &[bool],
    cursor: usize,
    body_height: i64,
) -> usize {
    let total = lines.len();
    let mut used = 0i64;
    let mut max_fitting = cursor;
    for index in cursor..total {
        if index > cursor {
            let line = &lines[index];
            if line.is_first_in_paragraph && line.page_break_before {
                return index;
            }
            used = used.saturating_add(line.gap_before(&lines[index - 1]));
        }
        let height = i64::from(lines[index].height_twips);
        if used.saturating_add(height) > body_height {
            if index == cursor {
                return cursor + 1;
            }
            break;
        }
        used += height;
        max_fitting = index + 1;
    }
    if max_fitting == total {
        return total;
    }
    if max_fitting <= cursor {
        return (cursor + 1).min(total);
    }
    for end in (cursor + 1..=max_fitting).rev() {
        if break_allowed(lines, suffix_feasible, cursor, end - 1) {
            return end;
        }
    }
    max_fitting
}

pub(crate) fn validate_section(
    section: &Section,
    section_index: usize,
) -> Result<SectionGeometry, LayoutError> {
    let page_size = section.page_dimensions();
    if page_size.width_twips <= 0 || page_size.height_twips <= 0 {
        return Err(LayoutError::InvalidSection {
            section_index,
            detail: format!(
                "page dimensions must be positive ({} x {} twips)",
                page_size.width_twips, page_size.height_twips
            ),
        });
    }
    let margins = section.margins;
    if margins.top_twips < 0
        || margins.right_twips < 0
        || margins.bottom_twips < 0
        || margins.left_twips < 0
    {
        return Err(LayoutError::InvalidSection {
            section_index,
            detail: "page margins must not be negative".to_string(),
        });
    }
    if section.header_distance_twips < 0
        || section.footer_distance_twips < 0
        || section.header_height_twips < 0
        || section.footer_height_twips < 0
    {
        return Err(LayoutError::InvalidSection {
            section_index,
            detail: "header/footer distances and heights must not be negative".to_string(),
        });
    }
    let page_width = i64::from(page_size.width_twips);
    let page_height = i64::from(page_size.height_twips);
    let content_left = i64::from(margins.left_twips);
    let content_width = page_width - i64::from(margins.left_twips) - i64::from(margins.right_twips);
    if content_width <= 0 {
        return Err(LayoutError::InvalidSection {
            section_index,
            detail: "left/right margins leave no body width".to_string(),
        });
    }
    let header_bottom =
        i64::from(section.header_distance_twips) + i64::from(section.header_height_twips);
    let footer_top = page_height
        - i64::from(section.footer_distance_twips)
        - i64::from(section.footer_height_twips);
    let body_top = i64::from(margins.top_twips).max(header_bottom);
    let body_bottom = (page_height - i64::from(margins.bottom_twips)).min(footer_top);
    let body_height = body_bottom - body_top;
    if body_height <= 0 {
        return Err(LayoutError::InvalidSection {
            section_index,
            detail: format!(
                "margins/header/footer leave no body height (top {body_top}, bottom {body_bottom})"
            ),
        });
    }
    Ok(SectionGeometry {
        page_size,
        orientation: section.orientation,
        margins,
        body_rect: Rect {
            x_twips: clamp_i32(content_left),
            y_twips: clamp_i32(body_top),
            width_twips: clamp_i32(content_width),
            height_twips: clamp_i32(body_height),
        },
    })
}

fn select_binding<'a>(
    binding: &'a HeaderFooterBinding,
    section: &Section,
    page_number: u32,
    section_page_number: u32,
) -> Option<(HeaderFooterVariant, &'a HeaderFooterContent)> {
    if section_page_number == 1 && section.different_first_page {
        return binding
            .first
            .as_ref()
            .map(|content| (HeaderFooterVariant::First, content));
    }
    if section.different_odd_even && page_number.is_multiple_of(2) {
        return binding
            .even
            .as_ref()
            .map(|content| (HeaderFooterVariant::Even, content));
    }
    binding
        .odd
        .as_ref()
        .map(|content| (HeaderFooterVariant::Odd, content))
}

pub(crate) fn layout_document(
    document: &LayoutDocument,
    table: &FontMetricsTable,
    config: &LayoutConfig,
) -> Result<Layout, LayoutError> {
    if config.default_font_size_half_points == 0 {
        return Err(LayoutError::InvalidConfig {
            detail: "default font size must be greater than zero half-points".to_string(),
        });
    }
    if config.default_tab_stop_twips <= 0 {
        return Err(LayoutError::InvalidConfig {
            detail: "default tab stop must be greater than zero twips".to_string(),
        });
    }
    let sections = document.sections();
    if sections.is_empty() {
        return Err(LayoutError::NoSections);
    }

    let mut context = ResolutionContext::new(table, config);
    let mut pages: Vec<PageLayout> = Vec::new();
    let mut placements: Vec<Option<ParagraphPlacement>> = vec![None; document.paragraphs().len()];
    let mut section_page_counts: Vec<u32> = Vec::with_capacity(sections.len());
    let mut next_page_number: Option<u32> = None;
    let mut paragraph_cursor = 0usize;
    let assigned_sections = document.paragraph_sections();

    for (section_index, section) in sections.iter().enumerate() {
        let geometry = validate_section(section, section_index)?;
        let start_number = match section.page_numbering.start {
            PageNumberStart::Continue => next_page_number.unwrap_or(1),
            PageNumberStart::StartAt(start) => start,
        };

        let section_start_paragraph = paragraph_cursor;
        while paragraph_cursor < assigned_sections.len()
            && assigned_sections[paragraph_cursor] == section_index
        {
            paragraph_cursor += 1;
        }
        let mut section_lines: Vec<LineBox> = Vec::new();
        for paragraph_index in section_start_paragraph..paragraph_cursor {
            let paragraph = &document.paragraphs()[paragraph_index];
            let lines = build_paragraph_lines(
                paragraph_index,
                paragraph,
                geometry.body_rect.x_twips,
                geometry.body_rect.width_twips,
                &mut context,
            )?;
            section_lines.extend(lines);
        }

        let body_top = i64::from(geometry.body_rect.y_twips);
        let body_height = i64::from(geometry.body_rect.height_twips);
        let suffix_feasible = precompute_suffix_feasibility(&section_lines, body_height);
        let mut cursor = 0usize;
        let mut section_ordinal: u32 = 0;
        loop {
            if cursor >= section_lines.len() && section_ordinal > 0 {
                break;
            }
            let (end, start_cause) = if section_lines.is_empty() {
                (0usize, section_start_cause(section_index))
            } else {
                let end = select_page_end(&section_lines, &suffix_feasible, cursor, body_height);
                let cause = if cursor == 0 {
                    section_start_cause(section_index)
                } else if section_lines[cursor].is_first_in_paragraph
                    && section_lines[cursor].page_break_before
                {
                    PageStartCause::PageBreakBefore
                } else {
                    PageStartCause::Flow
                };
                (end, cause)
            };
            let displayed_number = start_number.checked_add(section_ordinal).ok_or_else(|| {
                LayoutError::InvalidSection {
                    section_index,
                    detail: "page number overflow in section".to_string(),
                }
            })?;
            let section_page_number = section_ordinal.saturating_add(1);
            let page_index = pages.len();
            let mut placed_lines = Vec::with_capacity(end.saturating_sub(cursor));
            let mut y = body_top;
            for index in cursor..end {
                let line = &section_lines[index];
                if index > cursor {
                    y = y.saturating_add(line.gap_before(&section_lines[index - 1]));
                }
                let baseline = y.saturating_add(i64::from(line.ascent_twips));
                placed_lines.push(PlacedLine {
                    paragraph_index: line.paragraph_index,
                    line_index: line.line_index,
                    page_index,
                    text: line.text.clone(),
                    x_twips: line.x_twips,
                    y_twips: clamp_i32(y),
                    width_twips: line.width_twips,
                    height_twips: line.height_twips,
                    baseline_y_twips: clamp_i32(baseline),
                });
                let placement = &mut placements[line.paragraph_index];
                match placement {
                    Some(existing) => {
                        existing.last_page_index = page_index;
                        existing.line_count = existing.line_count.saturating_add(1);
                    }
                    None => {
                        *placement = Some(ParagraphPlacement {
                            paragraph_index: line.paragraph_index,
                            section_index,
                            first_page_index: page_index,
                            last_page_index: page_index,
                            line_count: 1,
                        });
                    }
                }
                y = y.saturating_add(i64::from(line.height_twips));
            }
            pages.push(PageLayout {
                index: page_index,
                section_index,
                displayed_number,
                section_page_number,
                page_size: geometry.page_size,
                orientation: geometry.orientation,
                margins: geometry.margins,
                body_rect: geometry.body_rect,
                header: None,
                footer: None,
                start_cause,
                lines: placed_lines,
            });
            section_ordinal = section_ordinal.saturating_add(1);
            if section_lines.is_empty() {
                break;
            }
            cursor = end;
            if cursor >= section_lines.len() {
                break;
            }
        }
        section_page_counts.push(section_ordinal);
        if sections
            .get(section_index + 1)
            .is_some_and(|next| next.page_numbering.start == PageNumberStart::Continue)
        {
            next_page_number =
                Some(start_number.checked_add(section_ordinal).ok_or_else(|| {
                    LayoutError::InvalidSection {
                        section_index,
                        detail: "page number overflow after section".to_string(),
                    }
                })?);
        }
    }

    let mut paragraph_placements = Vec::with_capacity(placements.len());
    for (paragraph_index, placement) in placements.into_iter().enumerate() {
        let placement = placement.ok_or_else(|| LayoutError::InvalidParagraph {
            paragraph_index,
            detail: "paragraph was not placed on any page".to_string(),
        })?;
        paragraph_placements.push(placement);
    }

    let total_pages = u32::try_from(pages.len()).unwrap_or(u32::MAX);
    for page in &mut pages {
        let section_index = page.section_index;
        let section = &sections[section_index];
        let section_pages = section_page_counts.get(section_index).copied().unwrap_or(0);
        let values = PageFieldValues {
            page_number: page.displayed_number,
            total_pages,
            section_page_number: page.section_page_number,
            section_pages,
        };
        let page_size = section.page_dimensions();
        let header_rect = header_footer_rect(section, page_size, true);
        let footer_rect = header_footer_rect(section, page_size, false);
        let header = select_binding(
            &section.headers,
            section,
            values.page_number,
            values.section_page_number,
        )
        .map(|(variant, content)| HeaderFooterLayout {
            variant,
            text: content.render(&values),
            rect: header_rect,
        });
        let footer = select_binding(
            &section.footers,
            section,
            values.page_number,
            values.section_page_number,
        )
        .map(|(variant, content)| HeaderFooterLayout {
            variant,
            text: content.render(&values),
            rect: footer_rect,
        });
        page.header = header;
        page.footer = footer;
    }

    Ok(Layout {
        pages,
        paragraphs: paragraph_placements,
        diagnostics: context.diagnostics,
    })
}

fn section_start_cause(section_index: usize) -> PageStartCause {
    if section_index == 0 {
        PageStartCause::DocumentStart
    } else {
        PageStartCause::SectionBreak
    }
}

fn header_footer_rect(section: &Section, page_size: PageDimensions, is_header: bool) -> Rect {
    let page_width = i64::from(page_size.width_twips);
    let content_left = i64::from(section.margins.left_twips);
    let content_width =
        page_width - i64::from(section.margins.left_twips) - i64::from(section.margins.right_twips);
    if is_header {
        Rect {
            x_twips: clamp_i32(content_left),
            y_twips: section.header_distance_twips,
            width_twips: clamp_i32(content_width.max(0)),
            height_twips: section.header_height_twips,
        }
    } else {
        let footer_top = i64::from(page_size.height_twips)
            - i64::from(section.footer_distance_twips)
            - i64::from(section.footer_height_twips);
        Rect {
            x_twips: clamp_i32(content_left),
            y_twips: clamp_i32(footer_top),
            width_twips: clamp_i32(content_width.max(0)),
            height_twips: section.footer_height_twips,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pagination::document::{LayoutDocument, LayoutParagraph, LineSpacing};
    use crate::pagination::font::FontMetricsTable;
    use crate::pagination::section::{
        HeaderFooterBinding, HeaderFooterContent, PageField, PageNumbering, PaperSize, Section,
    };

    #[test]
    fn scale_units_uses_ceiling_and_saturates() {
        assert_eq!(scale_units(500, 24, 1000), 120);
        assert_eq!(scale_units(1, 24, 1000), 1);
        assert_eq!(scale_units(u32::MAX, u32::MAX, 1), i32::MAX);
        assert_eq!(clamp_i32(i64::MAX), i32::MAX);
        assert_eq!(clamp_i32(i64::MIN), i32::MIN);
    }

    #[test]
    fn invalid_configuration_and_geometry_are_reported() {
        let metrics = FontMetricsTable::synthetic();
        let doc = LayoutDocument::new(Section::a4());
        assert_eq!(
            doc.layout(
                &metrics,
                &LayoutConfig {
                    default_font_size_half_points: 0,
                    ..LayoutConfig::default()
                }
            ),
            Err(LayoutError::InvalidConfig {
                detail: "default font size must be greater than zero half-points".to_string()
            })
        );
        assert_eq!(
            doc.layout(
                &metrics,
                &LayoutConfig {
                    default_tab_stop_twips: 0,
                    ..LayoutConfig::default()
                }
            ),
            Err(LayoutError::InvalidConfig {
                detail: "default tab stop must be greater than zero twips".to_string()
            })
        );
        let mut section = Section::a4();
        section.margins = Margins::all(100_000);
        let doc = LayoutDocument::new(section);
        assert!(matches!(
            doc.layout(&metrics, &LayoutConfig::default()),
            Err(LayoutError::InvalidSection {
                section_index: 0,
                ..
            })
        ));
        let mut section = Section::a4();
        section.page_numbering = PageNumbering::start_at(u32::MAX);
        let mut doc = LayoutDocument::new(section);
        doc.append_paragraph(LayoutParagraph::text("first"));
        doc.append_paragraph(LayoutParagraph::text("overflow").with_page_break_before(true));
        assert!(matches!(
            doc.layout(&metrics, &LayoutConfig::default()),
            Err(LayoutError::InvalidSection {
                section_index: 0,
                ..
            })
        ));
        let mut section = Section::a4();
        section.margins = Margins::new(-1, 0, 0, 0);
        assert!(matches!(
            LayoutDocument::new(section).layout(&metrics, &LayoutConfig::default()),
            Err(LayoutError::InvalidSection {
                section_index: 0,
                ..
            })
        ));
        let mut section = Section::a4();
        section.header_distance_twips = -1;
        assert!(matches!(
            LayoutDocument::new(section).layout(&metrics, &LayoutConfig::default()),
            Err(LayoutError::InvalidSection {
                section_index: 0,
                ..
            })
        ));
        let mut section = Section::a4();
        section.margins = Margins::default();
        section.paper_size = crate::pagination::section::PaperSize::Custom {
            width_twips: 0,
            height_twips: 100,
        };
        assert!(matches!(
            LayoutDocument::new(section).layout(&metrics, &LayoutConfig::default()),
            Err(LayoutError::InvalidSection {
                section_index: 0,
                ..
            })
        ));
        let mut doc = LayoutDocument::new(Section::a4());
        doc.append_paragraph(LayoutParagraph::text("x").with_spacing(-1, 0));
        assert!(matches!(
            doc.layout(&metrics, &LayoutConfig::default()),
            Err(LayoutError::InvalidParagraph {
                paragraph_index: 0,
                ..
            })
        ));
        let mut doc = LayoutDocument::new(Section::a4());
        doc.append_paragraph(LayoutParagraph::text("x").with_line_spacing(LineSpacing::Percent(0)));
        assert!(matches!(
            doc.layout(&metrics, &LayoutConfig::default()),
            Err(LayoutError::InvalidParagraph {
                paragraph_index: 0,
                ..
            })
        ));
        let mut doc = LayoutDocument::new(Section::a4());
        doc.append_paragraph(
            LayoutParagraph::text("x").with_line_spacing(LineSpacing::ExactTwips(0)),
        );
        assert!(matches!(
            doc.layout(&metrics, &LayoutConfig::default()),
            Err(LayoutError::InvalidParagraph {
                paragraph_index: 0,
                ..
            })
        ));
        let mut doc = LayoutDocument::new(Section::a4());
        doc.append_paragraph(
            LayoutParagraph::text("x").with_line_spacing(LineSpacing::AtLeastTwips(-1)),
        );
        assert!(matches!(
            doc.layout(&metrics, &LayoutConfig::default()),
            Err(LayoutError::InvalidParagraph {
                paragraph_index: 0,
                ..
            })
        ));
        let mut doc = LayoutDocument::new(Section::a4());
        doc.append_paragraph(LayoutParagraph::text("x").with_indents(20000, 0, 0));
        assert!(matches!(
            doc.layout(&metrics, &LayoutConfig::default()),
            Err(LayoutError::InvalidParagraph {
                paragraph_index: 0,
                ..
            })
        ));
    }

    fn portrait_page(width_twips: i32, height_twips: i32) -> Section {
        Section::new(
            PaperSize::Custom {
                width_twips,
                height_twips,
            },
            Orientation::Portrait,
        )
        .with_margins(Margins::all(0))
        .with_header_footer_distances(0, 0)
        .with_header_footer_heights(0, 0)
    }

    #[test]
    fn paragraph_gap_uses_larger_spacing_for_fit_and_placement() {
        for (after, before) in [(240, 240), (120, 240), (240, 120)] {
            let mut doc = LayoutDocument::new(portrait_page(600, 640));
            let line = LayoutParagraph::text("x").with_line_spacing(LineSpacing::ExactTwips(200));
            doc.append_paragraph(line.clone().with_spacing(500, after));
            doc.append_paragraph(line.with_spacing(before, 500));
            let layout = doc
                .layout(&FontMetricsTable::synthetic(), &LayoutConfig::default())
                .expect("two lines and one gap exactly fit");
            assert_eq!(layout.page_count(), 1);
            assert_eq!(layout.pages[0].lines[0].y_twips, 0);
            assert_eq!(layout.pages[0].lines[1].y_twips, 440);
        }
    }

    #[test]
    fn tabs_use_the_next_stop_from_each_visual_line_origin() {
        let mut doc = LayoutDocument::new(portrait_page(1260, 1800));
        doc.append_paragraph(LayoutParagraph::text("甲乙丙丁\t戊\n甲\t乙").with_indents(0, 630, 0));
        doc.append_paragraph(LayoutParagraph::text("甲乙\t丙\n甲\t\t乙\n甲\t"));
        let layout = doc
            .layout(&FontMetricsTable::synthetic(), &LayoutConfig::default())
            .expect("tabbed CJK layout");
        let lines = &layout.pages[0].lines;
        assert_eq!(lines[0].text, "甲乙丙");
        assert_eq!(lines[1].text, "丁\t戊");
        assert_eq!(lines[1].width_twips, 630);
        assert_eq!(lines[2].width_twips, 630);
        assert_eq!(lines[3].width_twips, 1050);
        assert_eq!(lines[4].width_twips, 1050);
        assert_eq!(lines[5].width_twips, 210);
    }

    #[test]
    fn combining_kana_share_the_base_cell_before_tabs_across_runs() {
        use crate::pagination::LayoutRun;

        let config = LayoutConfig::default();
        let metrics = FontMetricsTable::synthetic();
        for (base, mark, composed) in [('か', '\u{3099}', "が"), ('ハ', '\u{309a}', "パ")] {
            let mut doc = LayoutDocument::new(portrait_page(630, 1800));
            doc.append_paragraph(LayoutParagraph::new(vec![
                LayoutRun::plain(base.to_string()),
                LayoutRun::plain(mark.to_string()).with_size_half_points(32),
                LayoutRun::plain(format!("\t次\n{base}{mark}\t次\n{composed}\t次")),
            ]));
            let layout = doc.layout(&metrics, &config).expect("kana layout");
            let lines = &layout.pages[0].lines;
            assert_eq!(lines.len(), 3);
            assert!(lines.iter().all(|line| line.width_twips == 630));
            assert_eq!(lines[0].text, format!("{base}{mark}\t次"));
            assert_eq!(lines[0].text, lines[1].text);
            assert!(lines[0].height_twips > lines[1].height_twips);
            assert_eq!(layout, doc.layout(&metrics, &config).expect("repeat"));
        }

        let mut doc = LayoutDocument::new(portrait_page(1050, 1800));
        doc.append_paragraph(LayoutParagraph::text("か\u{309b}\t次\nハ\u{309c}\t次"));
        let layout = doc.layout(&metrics, &config).expect("spacing marks");
        assert_eq!(layout.pages[0].lines.len(), 2);
        assert!(layout.pages[0]
            .lines
            .iter()
            .all(|line| line.width_twips == 1050));
    }

    #[test]
    fn kinsoku_overflow_resolves_tabs_beyond_the_first_oversized_glyph() {
        let mut doc = LayoutDocument::new(portrait_page(200, 800));
        doc.append_paragraph(LayoutParagraph::text("（\t甲"));
        let config = LayoutConfig::default().with_default_tab_stop_twips(500);
        let layout = doc
            .layout(&FontMetricsTable::synthetic(), &config)
            .expect("opening punctuation stays with its text");
        let line = &layout.pages[0].lines[0];
        assert_eq!(line.text, "（\t甲");
        assert_eq!(line.width_twips, 710);
    }

    #[test]
    fn zero_restart_preserves_one_based_section_pages_and_continuation() {
        let section = Section::a4()
            .with_page_numbering(PageNumbering::start_at(0))
            .with_different_first_page(true)
            .with_footers(
                HeaderFooterBinding::new()
                    .with_odd(HeaderFooterContent::field(PageField::PageNumber)),
            );
        let mut doc = LayoutDocument::new(section);
        doc.append_paragraph(LayoutParagraph::text("cover"));
        doc.append_paragraph(LayoutParagraph::text("one").with_page_break_before(true));
        doc.append_paragraph(LayoutParagraph::text("two").with_page_break_before(true));
        doc.push_section(Section::a4());
        let layout = doc
            .layout(&FontMetricsTable::synthetic(), &LayoutConfig::default())
            .expect("zero-based displayed numbers");
        let numbers: Vec<_> = layout
            .pages
            .iter()
            .map(|page| (page.displayed_number, page.section_page_number))
            .collect();
        assert_eq!(numbers, [(0, 1), (1, 2), (2, 3), (3, 1)]);
        assert!(layout.pages[0].footer.is_none());
        assert_eq!(layout.pages[1].footer.as_ref().expect("footer").text, "1");
    }

    #[test]
    fn empty_section_and_empty_document_produce_pages() {
        let metrics = FontMetricsTable::synthetic();
        let doc = LayoutDocument::new(Section::a4());
        let layout = doc
            .layout(&metrics, &LayoutConfig::default())
            .expect("empty layout");
        assert_eq!(layout.pages.len(), 1);
        assert_eq!(layout.pages[0].displayed_number, 1);
        assert_eq!(layout.pages[0].start_cause, PageStartCause::DocumentStart);
        assert!(layout.pages[0].lines.is_empty());
        assert!(layout.paragraphs.is_empty());
        assert!(!layout.has_missing_fonts());

        let mut doc = LayoutDocument::new(Section::a4());
        doc.push_section(Section::letter());
        let layout = doc
            .layout(&metrics, &LayoutConfig::default())
            .expect("two blank sections");
        assert_eq!(layout.pages.len(), 2);
        assert_eq!(layout.pages[1].start_cause, PageStartCause::SectionBreak);
        assert_eq!(layout.pages[1].displayed_number, 2);
        assert_eq!(layout.pages[1].section_page_number, 1);
    }

    #[test]
    fn helper_geometry_and_binding_selection_behave() {
        let section = Section::a4()
            .with_different_first_page(true)
            .with_different_odd_even(true)
            .with_headers(
                HeaderFooterBinding::new()
                    .with_odd(HeaderFooterContent::text("odd"))
                    .with_even(HeaderFooterContent::text("even"))
                    .with_first(HeaderFooterContent::text("first")),
            );
        assert_eq!(
            select_binding(&section.headers, &section, 1, 1).map(|(variant, content)| (
                variant,
                content.render(&PageFieldValues {
                    page_number: 1,
                    total_pages: 1,
                    section_page_number: 1,
                    section_pages: 1
                })
            )),
            Some((HeaderFooterVariant::First, "first".to_string()))
        );
        assert_eq!(
            select_binding(&section.headers, &section, 2, 2).map(|(variant, _)| variant),
            Some(HeaderFooterVariant::Even)
        );
        assert_eq!(
            select_binding(&section.headers, &section, 3, 3).map(|(variant, _)| variant),
            Some(HeaderFooterVariant::Odd)
        );
        let plain = Section::a4();
        assert!(select_binding(&plain.headers, &plain, 1, 1).is_none());
        let binding =
            HeaderFooterBinding::new().with_odd(HeaderFooterContent::field(PageField::PageNumber));
        assert_eq!(
            select_binding(&binding, &plain, 2, 2).map(|(variant, _)| variant),
            Some(HeaderFooterVariant::Odd)
        );
        let distinct = Section::a4()
            .with_different_first_page(true)
            .with_different_odd_even(true)
            .with_headers(HeaderFooterBinding::new().with_odd(HeaderFooterContent::text("odd")));
        assert!(select_binding(&distinct.headers, &distinct, 1, 1).is_none());
        assert!(select_binding(&distinct.headers, &distinct, 2, 2).is_none());
        assert_eq!(
            select_binding(&distinct.headers, &distinct, 3, 3).map(|(variant, _)| variant),
            Some(HeaderFooterVariant::Odd)
        );
        let first_only = Section::a4()
            .with_different_first_page(true)
            .with_headers(HeaderFooterBinding::new().with_odd(HeaderFooterContent::text("odd")));
        assert!(select_binding(&first_only.headers, &first_only, 1, 1).is_none());
        assert_eq!(
            select_binding(&first_only.headers, &first_only, 2, 2).map(|(variant, _)| variant),
            Some(HeaderFooterVariant::Odd)
        );
        let rect = header_footer_rect(&plain, plain.page_dimensions(), true);
        assert_eq!(rect.x_twips, 1440);
        assert_eq!(rect.y_twips, 720);
        assert_eq!(rect.width_twips, 11906 - 2880);
        assert_eq!(rect.height_twips, 720);
    }

    #[test]
    fn precomputed_suffix_feasibility_matches_dp_semantics() {
        fn reference_feasibility(
            lines: &[LineBox],
            start: usize,
            end: usize,
            body_height: i64,
        ) -> bool {
            let count = end.saturating_sub(start);
            if count < 2 {
                return false;
            }
            let mut reachable = vec![false; count + 1];
            reachable[0] = true;
            for offset in 0..count {
                if !reachable[offset] {
                    continue;
                }
                let mut used = 0i64;
                for index in offset..count {
                    used = used.saturating_add(i64::from(lines[start + index].height_twips));
                    if used > body_height {
                        break;
                    }
                    if index + 1 - offset >= 2 {
                        reachable[index + 1] = true;
                    }
                }
            }
            reachable[count]
        }

        fn line(
            paragraph_index: usize,
            line_index: usize,
            line_count: usize,
            height_twips: i32,
        ) -> LineBox {
            LineBox {
                paragraph_index,
                line_index,
                text: String::new(),
                width_twips: 0,
                x_twips: 0,
                ascent_twips: 0,
                height_twips,
                is_first_in_paragraph: line_index == 0,
                is_last_in_paragraph: line_index + 1 == line_count,
                paragraph_line_count: line_count,
                keep_with_next: false,
                keep_lines_together: false,
                widow_orphan_control: true,
                page_break_before: false,
                spacing_before_twips: 0,
                spacing_after_twips: 0,
            }
        }

        let patterns: &[&[i32]] = &[
            &[300, 300, 300, 300, 300, 500],
            &[100, 100, 100, 100, 100],
            &[1, 1, 1, 1, 1, 1, 1],
            &[250, 50, 400, 100, 350, 75],
            &[600, 600],
        ];
        for pattern in patterns {
            let lines: Vec<LineBox> = pattern
                .iter()
                .enumerate()
                .map(|(index, &height)| line(0, index, pattern.len(), height))
                .collect();
            for body_height in 1..=1200i64 {
                let suffix = precompute_suffix_feasibility(&lines, body_height);
                for (start, &actual) in suffix.iter().enumerate() {
                    assert_eq!(
                        actual,
                        reference_feasibility(&lines, start, lines.len(), body_height),
                        "pattern {pattern:?} start {start} body_height {body_height}"
                    );
                }
            }
        }

        let mut lines: Vec<LineBox> = [300, 300, 300, 300]
            .into_iter()
            .enumerate()
            .map(|(index, height)| line(0, index, 4, height))
            .collect();
        lines.extend(
            [400, 400, 400]
                .into_iter()
                .enumerate()
                .map(|(index, height)| line(1, index, 3, height)),
        );
        assert_eq!(
            precompute_suffix_feasibility(&lines, 800),
            vec![true, false, true, false, false, true, false]
        );
    }
}
