//! Layout input model: paragraphs, runs, paragraph formatting and editable
//! document structure.
//!
//! This is the B02 semantic input to the deterministic pagination engine. It
//! can be authored directly (for tests and synthetic contracts) or built from
//! the editable B01 body paragraphs with [`LayoutDocument::from_document`].
//! Paragraph insertion/deletion updates the in-memory model; calling
//! [`LayoutDocument::layout`] afterwards recomputes the full deterministic
//! layout from scratch, so pagination follows every edit automatically.

use std::fmt;

use roxmltree::Node;

use crate::package::{self, WML_NS};
use crate::pagination::engine::{layout_document, Layout, LayoutConfig, LayoutError};
use crate::pagination::font::FontMetricsTable;
use crate::pagination::section::Section;
use crate::{Document, Paragraph, Run, RunStyle};

/// Vertical line spacing rule for a paragraph.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineSpacing {
    /// Proportional spacing where `100` is single spacing (`w:lineRule="auto"`
    /// with `w:line="240"`).
    Percent(u32),
    /// At least the natural font line height, or this many twips.
    AtLeastTwips(i32),
    /// Exactly this many twips.
    ExactTwips(i32),
}

impl LineSpacing {
    /// Single spacing (100%).
    pub const fn single() -> Self {
        Self::Percent(100)
    }

    /// Proportional spacing in percent (`150` is 1.5 lines).
    pub const fn multiple_percent(percent: u32) -> Self {
        Self::Percent(percent)
    }

    /// One-and-a-half line spacing.
    pub const fn one_and_a_half() -> Self {
        Self::Percent(150)
    }

    /// Double line spacing.
    pub const fn double() -> Self {
        Self::Percent(200)
    }

    /// Minimum line height in twips.
    pub const fn at_least_twips(twips: i32) -> Self {
        Self::AtLeastTwips(twips)
    }

    /// Exact line height in twips.
    pub const fn exactly_twips(twips: i32) -> Self {
        Self::ExactTwips(twips)
    }
}

impl Default for LineSpacing {
    fn default() -> Self {
        Self::single()
    }
}

/// Horizontal paragraph alignment. Justified lines are laid out with the same
/// geometry as left-aligned lines (spaces are not expanded).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Alignment {
    /// Flush left.
    #[default]
    Left,
    /// Centered in the available line width.
    Center,
    /// Flush right.
    Right,
    /// Both margins (wrapping identical to left; geometry stays left).
    Justified,
}

/// One run of text with explicit run formatting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutRun {
    /// Run text. `\t` advances by the configured default tab stop; `\n` forces
    /// a soft line break within the paragraph.
    pub text: String,
    /// Run formatting subset used for font family and size selection.
    pub style: RunStyle,
}

impl LayoutRun {
    /// Construct a run from text and formatting.
    pub fn new(text: impl Into<String>, style: RunStyle) -> Self {
        Self {
            text: text.into(),
            style,
        }
    }

    /// An unstyled run.
    pub fn plain(text: impl Into<String>) -> Self {
        Self::new(text, RunStyle::default())
    }

    /// Convert a B01 body run, preserving its exposed formatting.
    pub fn from_docx_run(run: &Run) -> Self {
        Self {
            text: run.text(),
            style: run.style().clone(),
        }
    }

    /// Replace the run formatting.
    pub fn with_style(mut self, style: RunStyle) -> Self {
        self.style = style;
        self
    }

    /// Set one font slot and return `self`.
    pub fn with_font_slot(
        mut self,
        slot: crate::pagination::FontSlot,
        family: impl Into<String>,
    ) -> Self {
        let family = Some(family.into());
        match slot {
            crate::pagination::FontSlot::Ascii => self.style.fonts.ascii = family,
            crate::pagination::FontSlot::HighAnsi => self.style.fonts.h_ansi = family,
            crate::pagination::FontSlot::EastAsia => self.style.fonts.east_asia = family,
            crate::pagination::FontSlot::ComplexScript => self.style.fonts.complex_script = family,
        }
        self
    }

    /// Set both Latin font slots (`ascii`/`hAnsi`) to `family`.
    pub fn with_latin_font(mut self, family: impl Into<String>) -> Self {
        let family = family.into();
        self.style.fonts.ascii = Some(family.clone());
        self.style.fonts.h_ansi = Some(family);
        self
    }

    /// Set the East Asian font slot to `family`.
    pub fn with_east_asian_font(mut self, family: impl Into<String>) -> Self {
        self.style.fonts.east_asia = Some(family.into());
        self
    }

    /// Set the font size in half-points.
    pub fn with_size_half_points(mut self, size_half_points: u32) -> Self {
        self.style.size_half_points = Some(size_half_points);
        self
    }
}

/// One paragraph with text runs and pagination formatting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutParagraph {
    /// Runs in document order.
    pub runs: Vec<LayoutRun>,
    /// Space before the paragraph in twips. Suppressed at the top of a page.
    pub spacing_before_twips: i32,
    /// Space after the paragraph in twips. Dropped when the paragraph ends a
    /// page.
    pub spacing_after_twips: i32,
    /// Left indent relative to the body content rectangle.
    pub left_indent_twips: i32,
    /// Right indent relative to the body content rectangle.
    pub right_indent_twips: i32,
    /// First-line indent relative to the left indent (negative is a hanging
    /// indent).
    pub first_line_indent_twips: i32,
    /// Line spacing rule.
    pub line_spacing: LineSpacing,
    /// Horizontal alignment.
    pub alignment: Alignment,
    /// Keep this paragraph's last line on the same page as the next
    /// paragraph's first line.
    pub keep_with_next: bool,
    /// Keep every line of this paragraph on one page.
    pub keep_lines_together: bool,
    /// Prevent a single-line head or tail when the paragraph splits.
    pub widow_orphan_control: bool,
    /// Start this paragraph on a new page when it does not already start one.
    /// This is the only explicit paragraph-level page break; the engine never
    /// synthesizes one because of a diagnostic.
    pub page_break_before: bool,
    /// Apply Kinsoku shori to CJK line breaking.
    pub kinsoku: bool,
}

impl LayoutParagraph {
    /// An empty paragraph with default formatting.
    pub fn new(runs: Vec<LayoutRun>) -> Self {
        Self {
            runs,
            spacing_before_twips: 0,
            spacing_after_twips: 0,
            left_indent_twips: 0,
            right_indent_twips: 0,
            first_line_indent_twips: 0,
            line_spacing: LineSpacing::single(),
            alignment: Alignment::Left,
            keep_with_next: false,
            keep_lines_together: false,
            widow_orphan_control: true,
            page_break_before: false,
            kinsoku: true,
        }
    }

    /// A one-run unstyled paragraph.
    pub fn text(text: impl Into<String>) -> Self {
        Self::new(vec![LayoutRun::plain(text)])
    }

    /// Build from a B01 body paragraph, preserving run text/formatting and the
    /// allowlisted paragraph properties (`spacing`, `ind`, `keepNext`,
    /// `keepLines`, `widowControl`, `pageBreakBefore`, `jc`, `kinsoku`).
    pub fn from_docx_paragraph(paragraph: &Paragraph) -> Self {
        let runs = paragraph
            .runs()
            .iter()
            .map(LayoutRun::from_docx_run)
            .collect();
        let mut layout = Self::new(runs);
        if let Some(ppr_raw) = paragraph.ppr_raw.as_deref() {
            apply_docx_paragraph_properties(&mut layout, ppr_raw);
        }
        layout
    }

    /// Set paragraph spacing before/after in twips.
    pub fn with_spacing(mut self, before_twips: i32, after_twips: i32) -> Self {
        self.spacing_before_twips = before_twips;
        self.spacing_after_twips = after_twips;
        self
    }

    /// Set left/right indents and first-line indent in twips.
    pub fn with_indents(
        mut self,
        left_twips: i32,
        right_twips: i32,
        first_line_twips: i32,
    ) -> Self {
        self.left_indent_twips = left_twips;
        self.right_indent_twips = right_twips;
        self.first_line_indent_twips = first_line_twips;
        self
    }

    /// Set the line spacing rule.
    pub fn with_line_spacing(mut self, line_spacing: LineSpacing) -> Self {
        self.line_spacing = line_spacing;
        self
    }

    /// Set horizontal alignment.
    pub fn with_alignment(mut self, alignment: Alignment) -> Self {
        self.alignment = alignment;
        self
    }

    /// Set keep-with-next.
    pub fn with_keep_with_next(mut self, enabled: bool) -> Self {
        self.keep_with_next = enabled;
        self
    }

    /// Set keep-lines-together.
    pub fn with_keep_lines_together(mut self, enabled: bool) -> Self {
        self.keep_lines_together = enabled;
        self
    }

    /// Set widow/orphan control.
    pub fn with_widow_orphan_control(mut self, enabled: bool) -> Self {
        self.widow_orphan_control = enabled;
        self
    }

    /// Set an explicit page break before this paragraph.
    pub fn with_page_break_before(mut self, enabled: bool) -> Self {
        self.page_break_before = enabled;
        self
    }

    /// Set Kinsoku shori for this paragraph.
    pub fn with_kinsoku(mut self, enabled: bool) -> Self {
        self.kinsoku = enabled;
        self
    }
}

impl Default for LayoutParagraph {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

fn apply_docx_paragraph_properties(paragraph: &mut LayoutParagraph, ppr_raw: &str) {
    let wrapped = format!("<w:pprWrapper xmlns:w=\"{WML_NS}\">{ppr_raw}</w:pprWrapper>");
    let Ok(document) = package::parse_xml("word/document.xml#pPr", &wrapped) else {
        return;
    };
    let Some(ppr) = document
        .root_element()
        .children()
        .find(|node| is_wml(node, "pPr"))
    else {
        return;
    };
    apply_properties(paragraph, ppr);
}

pub(crate) fn apply_properties(paragraph: &mut LayoutParagraph, ppr: Node<'_, '_>) {
    for child in ppr.children().filter(Node::is_element) {
        if child.tag_name().namespace() != Some(WML_NS) {
            continue;
        }
        match child.tag_name().name() {
            "keepNext" => paragraph.keep_with_next = on_off(child),
            "keepLines" => paragraph.keep_lines_together = on_off(child),
            "widowControl" => paragraph.widow_orphan_control = on_off(child),
            "pageBreakBefore" => paragraph.page_break_before = on_off(child),
            "kinsoku" => paragraph.kinsoku = on_off(child),
            "spacing" => parse_spacing(paragraph, child),
            "ind" => parse_indent(paragraph, child),
            "jc" => {
                paragraph.alignment = match wml_attr(child, "val") {
                    Some("center") => Alignment::Center,
                    Some("right") | Some("end") => Alignment::Right,
                    Some("both") | Some("distribute") => Alignment::Justified,
                    _ => Alignment::Left,
                };
            }
            _ => {}
        }
    }
}

fn is_wml(node: &Node<'_, '_>, local: &str) -> bool {
    node.is_element()
        && node.tag_name().namespace() == Some(WML_NS)
        && node.tag_name().name() == local
}

fn wml_attr<'a>(node: Node<'a, '_>, name: &str) -> Option<&'a str> {
    node.attribute((WML_NS, name))
}

fn on_off(node: Node<'_, '_>) -> bool {
    wml_attr(node, "val").is_none_or(|value| !package::is_false_value(value))
}

fn parse_spacing(paragraph: &mut LayoutParagraph, node: Node<'_, '_>) {
    if let Some(before) = wml_attr(node, "before").and_then(|value| value.parse::<i32>().ok()) {
        paragraph.spacing_before_twips = before.max(0);
    }
    if let Some(after) = wml_attr(node, "after").and_then(|value| value.parse::<i32>().ok()) {
        paragraph.spacing_after_twips = after.max(0);
    }
    let line = wml_attr(node, "line")
        .and_then(|value| value.parse::<i32>().ok())
        .unwrap_or(0)
        .max(0);
    let rule = wml_attr(node, "lineRule").unwrap_or("auto");
    paragraph.line_spacing = match rule {
        "exact" if line > 0 => LineSpacing::ExactTwips(line),
        "atLeast" if line >= 0 => LineSpacing::AtLeastTwips(line),
        "auto" if line > 0 => {
            let percent = (line as i64 * 100 + 120) / 240;
            let percent = u32::try_from(percent.max(1)).unwrap_or(100);
            LineSpacing::Percent(percent)
        }
        _ => LineSpacing::single(),
    };
}

fn parse_indent(paragraph: &mut LayoutParagraph, node: Node<'_, '_>) {
    if let Some(left) = wml_attr(node, "left")
        .or_else(|| wml_attr(node, "start"))
        .and_then(|value| value.parse::<i32>().ok())
    {
        paragraph.left_indent_twips = left;
    }
    if let Some(right) = wml_attr(node, "right")
        .or_else(|| wml_attr(node, "end"))
        .and_then(|value| value.parse::<i32>().ok())
    {
        paragraph.right_indent_twips = right;
    }
    if let Some(first_line) =
        wml_attr(node, "firstLine").and_then(|value| value.parse::<i32>().ok())
    {
        paragraph.first_line_indent_twips = first_line;
    }
    if let Some(hanging) = wml_attr(node, "hanging").and_then(|value| value.parse::<i32>().ok()) {
        paragraph.first_line_indent_twips = -hanging.max(0);
    }
}

/// Failure while editing a [`LayoutDocument`]. Failed edits are atomic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocumentEditError {
    /// No paragraph exists at the requested index.
    ParagraphOutOfRange {
        /// Requested zero-based paragraph index.
        index: usize,
        /// Current paragraph count.
        count: usize,
    },
    /// No section exists at the requested index.
    SectionOutOfRange {
        /// Requested zero-based section index.
        index: usize,
        /// Current section count.
        count: usize,
    },
    /// A paragraph would be assigned to a section out of document order.
    SectionOrder {
        /// Insertion position of the offending paragraph.
        paragraph_index: usize,
        /// Requested section index.
        section_index: usize,
        /// Section of the preceding paragraph, when one exists.
        previous_section: Option<usize>,
        /// Section of the following paragraph, when one exists.
        next_section: Option<usize>,
    },
}

impl fmt::Display for DocumentEditError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ParagraphOutOfRange { index, count } => {
                write!(
                    formatter,
                    "paragraph index {index} is out of range (count {count})"
                )
            }
            Self::SectionOutOfRange { index, count } => {
                write!(formatter, "section index {index} is out of range (count {count})")
            }
            Self::SectionOrder {
                paragraph_index,
                section_index,
                previous_section,
                next_section,
            } => write!(
                formatter,
                "paragraph {paragraph_index} cannot be placed in section {section_index} (previous {previous_section:?}, next {next_section:?})"
            ),
        }
    }
}

impl std::error::Error for DocumentEditError {}

/// Editable multi-section document input for the pagination engine.
///
/// Paragraph indices are global across sections and stable for the current
/// model. Section indices stored per paragraph remain nondecreasing; a section
/// break starts a new page, and a section with no paragraphs still occupies one
/// blank page. Inserting or deleting a paragraph mutates the model; calling
/// [`layout`](Self::layout) recomputes pages, line breaks and page fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutDocument {
    sections: Vec<Section>,
    paragraphs: Vec<LayoutParagraph>,
    paragraph_sections: Vec<usize>,
}

impl LayoutDocument {
    /// A document with one section and zero paragraphs.
    pub fn new(section: Section) -> Self {
        Self {
            sections: vec![section],
            paragraphs: Vec::new(),
            paragraph_sections: Vec::new(),
        }
    }

    /// A document with explicit sections and zero paragraphs. At least one
    /// section is required.
    pub fn with_sections(sections: Vec<Section>) -> Result<Self, LayoutError> {
        if sections.is_empty() {
            return Err(LayoutError::NoSections);
        }
        Ok(Self {
            sections,
            paragraphs: Vec::new(),
            paragraph_sections: Vec::new(),
        })
    }

    /// Build from the editable body paragraphs of a B01 [`Document`]. A
    /// read-only B01 document exposes no paragraph model and is refused with
    /// [`LayoutError::ReadOnlyDocument`].
    pub fn from_document(document: &Document, section: Section) -> Result<Self, LayoutError> {
        let Some(paragraphs) = document.paragraphs() else {
            return Err(LayoutError::ReadOnlyDocument {
                reasons: document.read_only_reasons().to_vec(),
            });
        };
        let mut layout = Self::new(section);
        for paragraph in paragraphs {
            layout.append_paragraph(LayoutParagraph::from_docx_paragraph(paragraph));
        }
        Ok(layout)
    }

    /// Append a section and return its zero-based index.
    pub fn push_section(&mut self, section: Section) -> usize {
        self.sections.push(section);
        self.sections.len() - 1
    }

    /// Sections in document order.
    pub fn sections(&self) -> &[Section] {
        &self.sections
    }

    /// Mutable sections in document order.
    pub fn sections_mut(&mut self) -> &mut [Section] {
        &mut self.sections
    }

    /// Paragraphs in document order.
    pub fn paragraphs(&self) -> &[LayoutParagraph] {
        &self.paragraphs
    }

    /// Mutable paragraph by index.
    pub fn paragraph_mut(&mut self, index: usize) -> Option<&mut LayoutParagraph> {
        self.paragraphs.get_mut(index)
    }

    /// Section index assigned to a paragraph.
    pub fn paragraph_section(&self, index: usize) -> Option<usize> {
        self.paragraph_sections.get(index).copied()
    }

    /// Append one paragraph to the final section.
    pub fn append_paragraph(&mut self, paragraph: LayoutParagraph) {
        let section = self.sections.len().saturating_sub(1);
        self.paragraphs.push(paragraph);
        self.paragraph_sections.push(section);
    }

    /// Append one paragraph to an explicit section. The assignment must not
    /// move backwards relative to the previous paragraph.
    pub fn append_paragraph_in_section(
        &mut self,
        section_index: usize,
        paragraph: LayoutParagraph,
    ) -> Result<(), DocumentEditError> {
        if section_index >= self.sections.len() {
            return Err(DocumentEditError::SectionOutOfRange {
                index: section_index,
                count: self.sections.len(),
            });
        }
        let previous_section = self.paragraph_sections.last().copied();
        if previous_section.is_some_and(|previous| section_index < previous) {
            return Err(DocumentEditError::SectionOrder {
                paragraph_index: self.paragraphs.len(),
                section_index,
                previous_section,
                next_section: None,
            });
        }
        self.paragraphs.push(paragraph);
        self.paragraph_sections.push(section_index);
        Ok(())
    }

    /// Insert one paragraph before `index` (`index == paragraphs().len()`
    /// appends). The inserted paragraph inherits the section of the paragraph
    /// currently at `index`; when appending it joins the final paragraph's
    /// section, or the first section when the document has no paragraphs yet.
    pub fn insert_paragraph(
        &mut self,
        index: usize,
        paragraph: LayoutParagraph,
    ) -> Result<(), DocumentEditError> {
        let count = self.paragraphs.len();
        if index > count {
            return Err(DocumentEditError::ParagraphOutOfRange { index, count });
        }
        let section = if index < count {
            self.paragraph_sections[index]
        } else if let Some(last) = self.paragraph_sections.last() {
            *last
        } else {
            0
        };
        self.insert_paragraph_in_section(index, section, paragraph)
    }

    /// Insert one paragraph before `index` in an explicit section, preserving
    /// nondecreasing section order.
    pub fn insert_paragraph_in_section(
        &mut self,
        index: usize,
        section_index: usize,
        paragraph: LayoutParagraph,
    ) -> Result<(), DocumentEditError> {
        let count = self.paragraphs.len();
        if index > count {
            return Err(DocumentEditError::ParagraphOutOfRange { index, count });
        }
        if section_index >= self.sections.len() {
            return Err(DocumentEditError::SectionOutOfRange {
                index: section_index,
                count: self.sections.len(),
            });
        }
        let previous_section = if index > 0 {
            Some(self.paragraph_sections[index - 1])
        } else {
            None
        };
        let next_section = if index < count {
            Some(self.paragraph_sections[index])
        } else {
            None
        };
        let out_of_order = previous_section.is_some_and(|previous| section_index < previous)
            || next_section.is_some_and(|next| section_index > next);
        if out_of_order {
            return Err(DocumentEditError::SectionOrder {
                paragraph_index: index,
                section_index,
                previous_section,
                next_section,
            });
        }
        self.paragraphs.insert(index, paragraph);
        self.paragraph_sections.insert(index, section_index);
        Ok(())
    }

    /// Delete the paragraph at `index`, returning it. Section order of the
    /// remaining paragraphs is unchanged.
    pub fn delete_paragraph(&mut self, index: usize) -> Result<LayoutParagraph, DocumentEditError> {
        let count = self.paragraphs.len();
        if index >= count {
            return Err(DocumentEditError::ParagraphOutOfRange { index, count });
        }
        self.paragraph_sections.remove(index);
        Ok(self.paragraphs.remove(index))
    }

    /// Compute a complete deterministic layout using `metrics` and `config`.
    pub fn layout(
        &self,
        metrics: &FontMetricsTable,
        config: &LayoutConfig,
    ) -> Result<Layout, LayoutError> {
        layout_document(self, metrics, config)
    }

    pub(crate) fn paragraph_sections(&self) -> &[usize] {
        &self.paragraph_sections
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pagination::section::Section;

    #[test]
    fn paragraph_builders_set_formatting_and_line_spacing() {
        let paragraph = LayoutParagraph::text("hello")
            .with_spacing(100, 200)
            .with_indents(300, 400, -150)
            .with_line_spacing(LineSpacing::one_and_a_half())
            .with_alignment(Alignment::Center)
            .with_keep_with_next(true)
            .with_keep_lines_together(true)
            .with_widow_orphan_control(false)
            .with_page_break_before(true)
            .with_kinsoku(false);
        assert_eq!(paragraph.spacing_before_twips, 100);
        assert_eq!(paragraph.spacing_after_twips, 200);
        assert_eq!(paragraph.left_indent_twips, 300);
        assert_eq!(paragraph.right_indent_twips, 400);
        assert_eq!(paragraph.first_line_indent_twips, -150);
        assert_eq!(paragraph.line_spacing, LineSpacing::Percent(150));
        assert_eq!(paragraph.alignment, Alignment::Center);
        assert!(paragraph.keep_with_next);
        assert!(paragraph.keep_lines_together);
        assert!(!paragraph.widow_orphan_control);
        assert!(paragraph.page_break_before);
        assert!(!paragraph.kinsoku);
        assert_eq!(LineSpacing::double(), LineSpacing::Percent(200));
        assert_eq!(
            LineSpacing::at_least_twips(300),
            LineSpacing::AtLeastTwips(300)
        );
        assert_eq!(
            LineSpacing::exactly_twips(300),
            LineSpacing::ExactTwips(300)
        );
    }

    #[test]
    fn run_builders_choose_font_slots() {
        let run = LayoutRun::plain("text")
            .with_latin_font("Calibri")
            .with_east_asian_font("SimSun")
            .with_size_half_points(24);
        assert_eq!(run.style.fonts.ascii.as_deref(), Some("Calibri"));
        assert_eq!(run.style.fonts.h_ansi.as_deref(), Some("Calibri"));
        assert_eq!(run.style.fonts.east_asia.as_deref(), Some("SimSun"));
        assert_eq!(run.style.size_half_points, Some(24));
        let run = LayoutRun::plain("x").with_font_slot(
            crate::pagination::FontSlot::ComplexScript,
            "Arabic Typesetting",
        );
        assert_eq!(
            run.style.fonts.complex_script.as_deref(),
            Some("Arabic Typesetting")
        );
    }

    #[test]
    fn layout_document_edits_keep_section_order_and_bounds() {
        let mut document = LayoutDocument::new(Section::a4());
        assert_eq!(
            document.append_paragraph_in_section(1, LayoutParagraph::text("x")),
            Err(DocumentEditError::SectionOutOfRange { index: 1, count: 1 })
        );
        document.append_paragraph(LayoutParagraph::text("zero"));
        let second = document.push_section(Section::letter());
        assert_eq!(second, 1);
        document
            .append_paragraph_in_section(1, LayoutParagraph::text("one"))
            .expect("in-order section append");
        assert_eq!(
            document.append_paragraph_in_section(0, LayoutParagraph::text("bad")),
            Err(DocumentEditError::SectionOrder {
                paragraph_index: 2,
                section_index: 0,
                previous_section: Some(1),
                next_section: None,
            })
        );
        document
            .insert_paragraph(1, LayoutParagraph::text("middle"))
            .expect("insert inherits section");
        document
            .insert_paragraph_in_section(3, 0, LayoutParagraph::text("late-in-section-0"))
            .expect_err("cannot place section 0 after section 1");
        assert_eq!(
            document.delete_paragraph(9),
            Err(DocumentEditError::ParagraphOutOfRange { index: 9, count: 3 })
        );
        let removed = document
            .delete_paragraph(1)
            .expect("delete middle paragraph");
        assert_eq!(removed.runs[0].text, "middle");
        let texts: Vec<String> = document
            .paragraphs()
            .iter()
            .map(|paragraph| paragraph.runs[0].text.clone())
            .collect();
        assert_eq!(texts, vec!["zero", "one"]);
        assert_eq!(document.paragraph_section(0), Some(0));
        assert_eq!(document.paragraph_section(1), Some(1));
        assert_eq!(document.paragraph_section(2), None);
        assert!(document.paragraph_mut(0).is_some());
        assert!(document.paragraph_mut(2).is_none());
        assert_eq!(document.sections().len(), 2);
        assert_eq!(document.sections_mut().len(), 2);
        assert_eq!(
            LayoutDocument::with_sections(Vec::new()),
            Err(LayoutError::NoSections)
        );
    }
}
