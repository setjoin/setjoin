//! Layout input model: paragraphs, runs, paragraph formatting and editable
//! document structure.
//!
//! This is the B02 semantic input to the deterministic pagination engine. It
//! can be authored directly (for tests and synthetic contracts) or built from
//! the editable B01 body paragraphs with [`LayoutDocument::from_document`].
//! Paragraph insertion/deletion updates the in-memory model; calling
//! [`LayoutDocument::layout`] afterwards recomputes the full deterministic
//! layout from scratch, so pagination follows every edit automatically.

use std::collections::BTreeMap;
use std::fmt;

use roxmltree::Node;

use crate::package::{self, WML_NS};
use crate::pagination::engine::{layout_document, Layout, LayoutConfig, LayoutError};
use crate::pagination::font::FontMetricsTable;
use crate::pagination::section::Section;
use crate::style_cascade::{Error as StyleError, Kind, StyleCascade, Value};
use crate::style_inheritance_cap::MAX_EXPANDED_PROPERTY_BYTES;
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

    /// Build from a detached B01 paragraph, preserving direct formatting and the
    /// allowlisted paragraph properties (`spacing`, `ind`, `keepNext`,
    /// `keepLines`, `widowControl`, `pageBreakBefore`, `jc`, `kinsoku`).
    /// Use [`LayoutDocument::from_document`] for the full namespace and style context.
    pub fn from_docx_paragraph(paragraph: &Paragraph) -> Self {
        let runs = paragraph
            .runs()
            .iter()
            .filter(|run| !run.hidden)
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
    // B01 only retains a pPr whose expanded name was WordprocessingML.
    // For a detached paragraph that name is the binding we can recover.
    let Some((_, name)) = crate::model::opening_tag(ppr_raw) else {
        return;
    };
    let declaration = match name.split_once(':') {
        Some((prefix, _)) => format!("xmlns:{prefix}"),
        None => "xmlns".into(),
    };
    let wrapped = format!("<root {declaration}=\"{WML_NS}\">{ppr_raw}</root>");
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
    apply_direct_properties(paragraph, ppr, &LayoutStyle::default());
}

fn apply_direct_properties(
    paragraph: &mut LayoutParagraph,
    ppr: Node<'_, '_>,
    inherited: &LayoutStyle<'_>,
) {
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
            "spacing" => parse_spacing(paragraph, |name| {
                wml_attr(child, name).or(match name {
                    "line" => inherited.line,
                    "lineRule" => inherited.line_rule,
                    _ => None,
                })
            }),
            "ind" => parse_indent(paragraph, |name| wml_attr(child, name)),
            "jc" => paragraph.alignment = alignment(wml_attr(child, "val")),
            _ => {}
        }
    }
}

fn alignment(value: Option<&str>) -> Alignment {
    match value {
        Some("center") => Alignment::Center,
        Some("right") | Some("end") => Alignment::Right,
        Some("both") | Some("distribute") => Alignment::Justified,
        _ => Alignment::Left,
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

fn parse_spacing<'a>(paragraph: &mut LayoutParagraph, attr: impl Fn(&str) -> Option<&'a str>) {
    if let Some(before) = attr("before").and_then(|value| value.parse::<i32>().ok()) {
        paragraph.spacing_before_twips = before.max(0);
    }
    if let Some(after) = attr("after").and_then(|value| value.parse::<i32>().ok()) {
        paragraph.spacing_after_twips = after.max(0);
    }
    let line = attr("line")
        .and_then(|value| value.parse::<i32>().ok())
        .unwrap_or(0)
        .max(0);
    let rule = attr("lineRule").unwrap_or("auto");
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

fn parse_indent<'a>(paragraph: &mut LayoutParagraph, attr: impl Fn(&str) -> Option<&'a str>) {
    if let Some(left) = attr("left")
        .or_else(|| attr("start"))
        .and_then(|value| value.parse::<i32>().ok())
    {
        paragraph.left_indent_twips = left;
    }
    if let Some(right) = attr("right")
        .or_else(|| attr("end"))
        .and_then(|value| value.parse::<i32>().ok())
    {
        paragraph.right_indent_twips = right;
    }
    if let Some(first_line) = attr("firstLine").and_then(|value| value.parse::<i32>().ok()) {
        paragraph.first_line_indent_twips = first_line;
    }
    if let Some(hanging) = attr("hanging").and_then(|value| value.parse::<i32>().ok()) {
        paragraph.first_line_indent_twips = -hanging.max(0);
    }
}

// Keep the resolved layout fields once per style. Retaining whole property
// maps would duplicate unrelated fields for every descendant of a large style.
#[derive(Clone, Default)]
struct LayoutStyle<'a> {
    paragraph: LayoutParagraph,
    line: Option<&'a str>,
    line_rule: Option<&'a str>,
    size: Option<u32>,
    fonts: [Option<&'a str>; 4],
}

impl<'a> LayoutStyle<'a> {
    fn resolve<'doc>(
        sheet: Option<&'a StyleCascade>,
        cache: &mut BTreeMap<Option<&'doc str>, Self>,
        kind: Kind,
        id: Option<&'doc str>,
    ) -> Result<Self, LayoutError> {
        let Some(sheet) = sheet else {
            return Ok(Self::default());
        };
        if let Some(style) = cache.get(&id) {
            return Ok(style.clone());
        }
        let properties = match sheet.resolve(kind, id) {
            Ok(properties) => properties,
            Err(StyleError::Missing { .. }) => return Ok(Self::default()),
            Err(_) => return Err(invalid_styles()),
        };
        let get = |key: &str| {
            let property = properties.get(key)?;
            // Run defaults already sit below the paragraph style. Only
            // character style declarations can override that layer.
            if kind == Kind::Character && property.source.is_none() {
                return None;
            }
            match property.value {
                Value::Set(value) => Some(value),
                Value::Unset => None,
            }
        };
        let mut style = Self {
            size: get("rPr.sz").and_then(|s| s.parse().ok()),
            fonts: [
                get("rPr.rFonts.ascii"),
                get("rPr.rFonts.hAnsi"),
                get("rPr.rFonts.eastAsia"),
                get("rPr.rFonts.cs"),
            ],
            ..Self::default()
        };
        if kind == Kind::Paragraph {
            style.line = get("pPr.spacing.line");
            style.line_rule = get("pPr.spacing.lineRule");
            let p = &mut style.paragraph;
            for (key, flag) in [
                ("pPr.keepNext", &mut p.keep_with_next),
                ("pPr.keepLines", &mut p.keep_lines_together),
                ("pPr.widowControl", &mut p.widow_orphan_control),
                ("pPr.pageBreakBefore", &mut p.page_break_before),
                ("pPr.kinsoku", &mut p.kinsoku),
            ] {
                if let Some(value) = properties.get(key) {
                    *flag = value.value != Value::Unset;
                }
            }
            p.alignment = alignment(get("pPr.jc"));
            parse_spacing(p, |name| get(&format!("pPr.spacing.{name}")));
            parse_indent(p, |name| get(&format!("pPr.ind.{name}")));
        }
        cache.insert(id, style.clone());
        Ok(style)
    }

    fn inherit_font(
        &self,
        character: &Self,
        style: &mut RunStyle,
        remaining: &mut usize,
    ) -> Result<(), LayoutError> {
        style.size_half_points = style.size_half_points.or(character.size).or(self.size);
        let slots = [
            &mut style.fonts.ascii,
            &mut style.fonts.h_ansi,
            &mut style.fonts.east_asia,
            &mut style.fonts.complex_script,
        ];
        for (index, slot) in slots.into_iter().enumerate() {
            if slot.is_some() {
                continue;
            }
            if let Some(family) = character.fonts[index].or(self.fonts[index]) {
                *remaining = remaining
                    .checked_sub(family.len())
                    .ok_or_else(invalid_styles)?;
                *slot = Some(family.to_owned());
            }
        }
        Ok(())
    }
}

fn invalid_styles() -> LayoutError {
    LayoutError::InvalidConfig {
        detail: "invalid or oversized DOCX styles".into(),
    }
}

fn layout_styles(document: &Document) -> Result<Option<StyleCascade>, LayoutError> {
    // Only synthetic documents lack a package. Document::open rejects empty input.
    if document.original.is_empty() {
        return Ok(None);
    }
    // The style-aware inspection shares the document's actual decompression
    // budget across the body, metadata and optional style sheet.
    let parts = package::inspect(
        &document.original,
        &document.limits,
        package::InspectionMode::Toc,
    )
    .map_err(|_| invalid_styles())?;
    if !parts.reasons.is_empty() {
        return Err(LayoutError::ReadOnlyDocument {
            reasons: parts.reasons,
        });
    }
    let Some(bytes) = parts.styles_xml.as_deref() else {
        return Ok(None);
    };
    let xml = std::str::from_utf8(bytes).map_err(|_| invalid_styles())?;
    match StyleCascade::parse(xml) {
        Ok(sheet) => Ok(Some(sheet)),
        // B01 also accepts incomplete sheets (e.g. a reference to an
        // absent Normal). Do not apply a partially resolved cascade.
        Err(StyleError::Missing { .. }) => Ok(None),
        Err(_) => Err(invalid_styles()),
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

    /// Build from a B01 [`Document`], resolving paragraph properties and run
    /// fonts before applying direct formatting. Read-only documents are
    /// refused with [`LayoutError::ReadOnlyDocument`].
    pub fn from_document(document: &Document, section: Section) -> Result<Self, LayoutError> {
        let Some(editable) = document.editable.as_ref() else {
            return Err(LayoutError::ReadOnlyDocument {
                reasons: document.read_only_reasons().to_vec(),
            });
        };
        let sheet = layout_styles(document)?;
        let invalid_body = || LayoutError::InvalidConfig {
            detail: "invalid DOCX body for pagination".into(),
        };
        // Retain the exact document/body/paragraph namespace scopes in a
        // single parse. Only copy properties, never reserialize edited text
        // or pair live paragraphs with stale indices in the original ZIP.
        let mut xml = editable.head.clone();
        for paragraph in &editable.paragraphs {
            if let Some(ppr) = &paragraph.ppr_raw {
                xml.push_str(&paragraph.open_tag);
                xml.push_str(ppr);
                xml.push_str("</");
                xml.push_str(&paragraph.qname);
                xml.push('>');
            }
        }
        xml.push_str(&editable.tail);
        let parsed =
            package::parse_xml(package::DOCUMENT_PART, &xml).map_err(|_| invalid_body())?;
        let body = parsed
            .root_element()
            .children()
            .find(|n| is_wml(n, "body"))
            .ok_or_else(invalid_body)?;
        let mut nodes = body.children().filter(|n| is_wml(n, "p"));
        let mut paragraph_styles = BTreeMap::new();
        let mut character_styles = BTreeMap::new();
        let mut remaining = MAX_EXPANDED_PROPERTY_BYTES;
        let mut layout = Self::new(section);
        for paragraph in &editable.paragraphs {
            let inherited = LayoutStyle::resolve(
                sheet.as_ref(),
                &mut paragraph_styles,
                Kind::Paragraph,
                paragraph.style_id(),
            )?;
            let mut formatted = inherited.paragraph.clone();
            if paragraph.ppr_raw.is_some() {
                let ppr = nodes
                    .next()
                    .and_then(|node| node.children().find(|n| is_wml(n, "pPr")))
                    .ok_or_else(invalid_body)?;
                apply_direct_properties(&mut formatted, ppr, &inherited);
            }
            // Resolve visibility at open/edit time. Hidden font properties
            // must not affect line metrics or enter the PDF's glyph set.
            for run in paragraph.runs().iter().filter(|run| !run.hidden) {
                let character = LayoutStyle::resolve(
                    sheet.as_ref(),
                    &mut character_styles,
                    Kind::Character,
                    run.style().run_style.as_deref(),
                )?;
                let mut converted = LayoutRun::from_docx_run(run);
                inherited.inherit_font(&character, &mut converted.style, &mut remaining)?;
                formatted.runs.push(converted);
            }
            layout.append_paragraph(formatted);
        }
        if nodes.next().is_some() {
            return Err(invalid_body());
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

    fn body_document(xml: &str, styles: &str) -> Document {
        use std::io::{Cursor, Write};
        use zip::write::SimpleFileOptions;

        let types = format!(
            "<Types xmlns='{}'><Override PartName='/word/document.xml' ContentType='{}'/></Types>",
            package::CONTENT_TYPES_NS,
            package::NORMAL_DOCUMENT_TYPE,
        );
        let rels = format!(
            "<Relationships xmlns='{}'><Relationship Id='r1' Type='{}' Target='word/document.xml'/></Relationships>",
            package::PACKAGE_RELS_NS,
            package::OFFICE_DOCUMENT_REL,
        );
        let styles = format!("<w:styles xmlns:w='{WML_NS}'>{styles}</w:styles>");
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, part) in [
            (package::CONTENT_TYPES_PART, types.as_str()),
            (package::PACKAGE_RELS_PART, rels.as_str()),
            (package::DOCUMENT_PART, xml),
            ("word/styles.xml", styles.as_str()),
        ] {
            zip.start_file(name, SimpleFileOptions::default())
                .expect("part");
            zip.write_all(part.as_bytes()).expect("write part");
        }
        Document::open(&zip.finish().expect("package").into_inner()).expect("open DOCX")
    }

    #[test]
    fn layout_styles_accepts_absent_package_but_rejects_malformed_bytes() {
        assert!(Document::open(&[]).is_err());
        let xml = format!("<w:document xmlns:w='{WML_NS}'><w:body><w:p/></w:body></w:document>");
        let mut doc = body_document(&xml, "");
        doc.original.clear();
        assert!(matches!(layout_styles(&doc), Ok(None)));

        doc.original.push(0);
        assert!(matches!(
            layout_styles(&doc),
            Err(LayoutError::InvalidConfig { .. })
        ));
    }

    #[test]
    fn inherited_break_keep_and_font_reach_pagination_and_pdf_after_edits() {
        let styles = "<w:docDefaults><w:rPrDefault><w:rPr><w:sz w:val='20'/></w:rPr></w:rPrDefault></w:docDefaults>
            <w:style w:type='paragraph' w:styleId='Derived'><w:basedOn w:val='Base'/></w:style>
            <w:style w:type='paragraph' w:styleId='Base'>
              <w:pPr><w:pageBreakBefore/><w:keepNext/><w:spacing w:line='420' w:lineRule='exact'/></w:pPr>
              <w:rPr><w:sz w:val='36'/></w:rPr>
            </w:style>
            <w:style w:type='character' w:styleId='Small'><w:rPr><w:sz w:val='16'/></w:rPr></w:style>";
        let xml = format!(
            "<x:document xmlns:x='{WML_NS}'><x:body>
            <x:p><x:pPr><x:pStyle x:val='Derived'/></x:pPr><x:r><x:t>Title</x:t></x:r></x:p>
            <x:p><x:pPr><x:pStyle x:val='Derived'/><x:pageBreakBefore x:val='off'/>
              <x:keepNext x:val='0'/><x:spacing x:after='40'/></x:pPr>
              <x:r><x:rPr><x:rStyle x:val='Small'/></x:rPr><x:t>Small</x:t></x:r>
              <x:r><x:rPr><x:rStyle x:val='Small'/><x:sz x:val='22'/></x:rPr><x:t>Direct</x:t></x:r>
            </x:p></x:body></x:document>"
        );
        let mut doc = body_document(&xml, styles);
        doc.insert_paragraph(
            0,
            &[crate::RunDraft::plain("Intro")],
            &crate::ParagraphFormat::default(),
        )
        .expect("insert before styled paragraph");
        let layout = LayoutDocument::from_document(&doc, Section::a4()).expect("convert");
        let paragraphs = layout.paragraphs();
        assert_eq!(paragraphs[0].runs[0].style.size_half_points, Some(20));
        assert!(paragraphs[1].page_break_before && paragraphs[1].keep_with_next);
        assert_eq!(paragraphs[1].runs[0].style.size_half_points, Some(36));
        assert!(!paragraphs[2].page_break_before && !paragraphs[2].keep_with_next);
        assert_eq!(paragraphs[2].line_spacing, LineSpacing::ExactTwips(420));
        assert_eq!(paragraphs[2].spacing_after_twips, 40);
        assert_eq!(paragraphs[2].runs[0].style.size_half_points, Some(16));
        assert_eq!(paragraphs[2].runs[1].style.size_half_points, Some(22));
        let pdf =
            crate::export_document_pdf(&doc, &crate::PdfExportOptions::default()).expect("PDF");
        assert_eq!(pdf.total_pages, 2);
        assert!(String::from_utf8_lossy(&pdf.bytes).contains("/F1 18.000 Tf"));
    }

    #[test]
    fn paragraph_prefixes_preserve_page_breaks_and_qualified_attributes() {
        let xml = format!(
            "<w:document xmlns:w='{WML_NS}'><w:body>
            <w:p><w:r><w:t>A</w:t></w:r></w:p>
            <w:p><w:pPr><w:pageBreakBefore/><w:spacing w:before='80'/></w:pPr>
            <w:r><w:t>B</w:t></w:r></w:p></w:body></w:document>"
        );
        let canonical = body_document(&xml, "");
        let expected = LayoutDocument::from_document(&canonical, Section::a4()).expect("canonical");
        assert!(expected.paragraphs()[1].page_break_before);
        assert_eq!(expected.paragraphs()[1].spacing_before_twips, 80);
        let alternate = xml.replace("xmlns:w=", "xmlns:x=").replace("w:", "x:");
        let doc = body_document(&alternate, "");
        let detached = LayoutParagraph::from_docx_paragraph(&doc.paragraphs().expect("body")[1]);
        assert_eq!(detached, expected.paragraphs()[1]);
        let mixed = alternate
            .replace("<x:body>", &format!("<x:body xmlns:y='{WML_NS}'>"))
            .replace("x:before=", "y:before=");
        let default_ns = format!(
            "<document xmlns='{WML_NS}' xmlns:x='{WML_NS}'><body>
             <p><r><t>A</t></r></p>
             <p><pPr><pageBreakBefore/><spacing x:before='80'/></pPr>
             <r><t>B</t></r></p></body></document>"
        );
        for document in [
            doc,
            body_document(&mixed, ""),
            body_document(&default_ns, ""),
        ] {
            let converted =
                LayoutDocument::from_document(&document, Section::a4()).expect("convert");
            assert_eq!(converted, expected);
            let pages = converted
                .layout(&FontMetricsTable::synthetic(), &LayoutConfig::default())
                .expect("layout");
            assert_eq!(pages.page_count(), 2);
        }
    }

    #[test]
    fn incomplete_sheet_keeps_direct_formatting_but_cycles_fail() {
        let xml = format!(
            "<w:document xmlns:w='{WML_NS}'><w:body><w:p><w:pPr>
            <w:pStyle w:val='Body'/><w:keepNext/></w:pPr></w:p></w:body></w:document>"
        );
        let missing = "<w:style w:styleId='Body'><w:basedOn w:val='Normal'/></w:style>";
        let doc = body_document(&xml, missing);
        let layout = LayoutDocument::from_document(&doc, Section::a4()).expect("direct formatting");
        assert!(layout.paragraphs()[0].keep_with_next);
        let cyclic = body_document(&xml, &missing.replace("Normal", "Body"));
        assert!(matches!(
            LayoutDocument::from_document(&cyclic, Section::a4()),
            Err(LayoutError::InvalidConfig { .. })
        ));
    }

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
