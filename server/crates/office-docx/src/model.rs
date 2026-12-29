//! In-memory body model for the explicitly supported WordprocessingML subset.
//!
//! Paragraph properties and run properties are kept as raw, validated XML
//! fragments so an edit never has to understand or reserialize formatting it
//! does not own. Only text and its exposed whitespace nodes are rewritten.

use std::sync::Arc;

use crate::error::{EditError, OpenError, SaveError};
use crate::style_cascade::Visibility;

/// Which run formatting properties this slice understands well enough to
/// expose to callers. The raw `w:rPr` fragment is also preserved verbatim and
/// may carry properties not enumerated here (language, spacing, effects).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RunStyle {
    /// `w:rStyle w:val` character style id, if present.
    pub run_style: Option<String>,
    /// `w:b` on/off (absent means off).
    pub bold: bool,
    /// `w:i` on/off (absent means off).
    pub italic: bool,
    /// `w:u` is present and its value is not `none`.
    pub underline: bool,
    /// `w:strike` on/off.
    pub strike: bool,
    /// `w:color w:val`, e.g. `1F3864` or the lowercase `auto` keyword.
    pub color: Option<String>,
    /// `w:sz w:val` in half-points.
    pub size_half_points: Option<u32>,
    /// Explicit font slots from `w:rFonts`.
    pub fonts: RunFonts,
}

/// Font slots exposed from `w:rFonts`. Absent slots stay `None`; the raw
/// `w:rPr` fragment still preserves every other attribute.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RunFonts {
    /// `w:rFonts w:ascii`.
    pub ascii: Option<String>,
    /// `w:rFonts w:hAnsi`.
    pub h_ansi: Option<String>,
    /// `w:rFonts w:eastAsia`.
    pub east_asia: Option<String>,
    /// `w:rFonts w:cs`.
    pub complex_script: Option<String>,
}

/// How a run written by a structural edit is formatted.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum RunFormat {
    /// Create an unstyled run with no `w:rPr`.
    #[default]
    Plain,
    /// Copy the raw `w:rPr` of the paragraph's original run at this index
    /// together with its run-local namespace declarations.
    ///
    /// Indices refer to the runs as they were before the edit, and preserve
    /// every raw property, including ones [`RunStyle`] does not expose. A new
    /// paragraph has no original runs, so `Keep` is rejected there.
    Keep(usize),
    /// Write a fresh `w:rPr` rendered from the exposed [`RunStyle`] subset.
    Styled(RunStyle),
}

/// Text and formatting for one run created or replaced by a structural edit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunDraft {
    /// Text; `\t` becomes `w:tab`, `\n` becomes `w:br`, `\r\n`/`\r` normalize
    /// to a break, exactly like [`Document::set_run_text`](crate::Document::set_run_text).
    pub text: String,
    /// Formatting choice for the written run.
    pub format: RunFormat,
}

impl RunDraft {
    /// An unstyled run draft with no `w:rPr`.
    pub fn plain(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            format: RunFormat::Plain,
        }
    }

    /// A run draft that copies the raw `w:rPr` of the paragraph's original run
    /// at `original_run` (lossless, including properties `RunStyle` omits).
    pub fn keep(text: impl Into<String>, original_run: usize) -> Self {
        Self {
            text: text.into(),
            format: RunFormat::Keep(original_run),
        }
    }

    /// A run draft whose `w:rPr` is rendered from explicit exposed formatting.
    pub fn styled(text: impl Into<String>, style: RunStyle) -> Self {
        Self {
            text: text.into(),
            format: RunFormat::Styled(style),
        }
    }
}

/// Paragraph formatting for a paragraph inserted by
/// [`Document::insert_paragraph`](crate::Document::insert_paragraph).
///
/// Only the paragraph style reference is exposed; spacing, indentation and
/// other properties come from the referenced style, the document defaults or
/// stay unset. A style id is written verbatim (XML-escaped). Display and
/// layout resolve supported properties against `word/styles.xml`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParagraphFormat {
    /// `w:pStyle w:val` of the new paragraph; `None` leaves its default style.
    pub style_id: Option<String>,
}

impl ParagraphFormat {
    /// A paragraph that references the named paragraph style.
    pub fn styled(style_id: impl Into<String>) -> Self {
        Self {
            style_id: Some(style_id.into()),
        }
    }
}

/// One exposed whitespace or text item inside a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RunItem {
    /// Text characters belonging to one `w:t` element.
    Text(String),
    /// A `w:tab` element, exposed as `\t`.
    Tab,
    /// A plain `w:br` or `w:cr` soft line break, exposed as `\n`.
    Break,
}

impl RunItem {
    pub(crate) fn push_text(&self, out: &mut String) {
        match self {
            Self::Text(text) => out.push_str(text),
            Self::Tab => out.push('\t'),
            Self::Break => out.push('\n'),
        }
    }
}

/// A run whose content is limited to text, tabs and plain soft line breaks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub(crate) open_tag: String,
    pub(crate) qname: String,
    pub(crate) rpr_raw: Option<String>,
    // Items remain intact for lossless editing even when display omits them.
    pub(crate) hidden: bool,
    pub(crate) items: Vec<RunItem>,
    pub(crate) style: RunStyle,
    pub(crate) raw: String,
    pub(crate) dirty: bool,
}

impl Run {
    /// Visible text of the run. A `w:tab` is returned as `\t`; a plain `w:br`/`w:cr`
    /// is returned as `\n`.
    pub fn text(&self) -> String {
        let mut out = String::new();
        if self.hidden {
            return out;
        }
        for item in &self.items {
            item.push_text(&mut out);
        }
        out
    }

    /// Parsed summary of the explicit run formatting. The raw `w:rPr` is
    /// preserved separately on save, including properties not listed here.
    pub fn style(&self) -> &RunStyle {
        &self.style
    }

    pub(crate) fn new_unstyled(w_prefix: &str, items: Vec<RunItem>) -> Self {
        let qname = qualified(w_prefix, "r");
        Self {
            open_tag: format!("<{qname}>"),
            qname,
            rpr_raw: None,
            hidden: false,
            items,
            style: RunStyle::default(),
            raw: String::new(),
            dirty: true,
        }
    }

    /// Build one run for a structural edit from a caller draft.
    ///
    /// `originals` are the paragraph's runs before the edit (empty for a new
    /// paragraph); `paragraph` is only used to report out-of-range `Keep`
    /// indices. Text and style validation happen before any caller mutation.
    pub(crate) fn from_draft(
        w_prefix: &str,
        draft: &RunDraft,
        originals: &[Run],
        paragraph: Option<usize>,
        visibility: Option<&Visibility>,
        paragraph_style: Option<&str>,
    ) -> Result<Self, EditError> {
        let items = parse_edit_text(&draft.text)?;
        let qname = qualified(w_prefix, "r");
        let mut open_tag = format!("<{qname}");
        let (rpr_raw, style, hidden) = match &draft.format {
            RunFormat::Plain => (
                None,
                RunStyle::default(),
                inherited_hidden(visibility, paragraph_style, None)?,
            ),
            RunFormat::Keep(index) => {
                let Some(original) = originals.get(*index) else {
                    return Err(EditError::KeepRunOutOfRange {
                        paragraph,
                        index: *index,
                        count: originals.len(),
                    });
                };
                if original.rpr_raw.is_some() {
                    original.push_namespace_declarations(&mut open_tag)?;
                }
                (
                    original.rpr_raw.clone(),
                    original.style.clone(),
                    original.hidden,
                )
            }
            RunFormat::Styled(style) => (
                Some(render_run_style(w_prefix, style)?),
                style.clone(),
                inherited_hidden(visibility, paragraph_style, style.run_style.as_deref())?,
            ),
        };
        open_tag.push('>');
        Ok(Self {
            open_tag,
            qname,
            rpr_raw,
            hidden,
            items,
            style,
            raw: String::new(),
            dirty: true,
        })
    }

    /// Siblings share paragraph bindings, but identical raw properties can
    /// use different run-local namespaces, even for properties absent from RunStyle.
    pub(crate) fn can_collapse_with(&self, other: &Self) -> Result<bool, EditError> {
        if self.rpr_raw != other.rpr_raw || self.hidden != other.hidden {
            return Ok(false);
        }
        if self.rpr_raw.is_none() || self.open_tag == other.open_tag {
            return Ok(true);
        }
        let mut left = String::new();
        let mut right = String::new();
        self.push_namespace_declarations(&mut left)?;
        other.push_namespace_declarations(&mut right)?;
        Ok(left == right)
    }

    /// The copied properties inherit the same paragraph bindings, but may
    /// also depend on declarations on this run. Skip unrelated attributes
    /// such as w:rsidR, consuming whole quoted values in the validated tag.
    fn push_namespace_declarations(&self, out: &mut String) -> Result<(), EditError> {
        let invalid = || EditError::InvalidRunStyle { field: "xmlns" };
        let mut attrs = self
            .open_tag
            .get(1 + self.qname.len()..)
            .ok_or_else(invalid)?;
        while let Some((name, value)) = attrs.split_once('=') {
            let mut chars = value.trim_start().chars();
            let quote = chars
                .next()
                .filter(|c| matches!(c, '\'' | '"'))
                .ok_or_else(invalid)?;
            let (_, rest) = chars.as_str().split_once(quote).ok_or_else(invalid)?;
            let name = name.trim();
            if name == "xmlns" || name.starts_with("xmlns:") {
                out.push_str(&attrs[..attrs.len() - rest.len()]);
            }
            attrs = rest;
        }
        Ok(())
    }

    pub(crate) fn render(&self, w_prefix: &str) -> String {
        let mut out = String::new();
        self.write_xml(w_prefix, &mut |s| out.push_str(s));
        out
    }

    fn write_xml(&self, w_prefix: &str, push: &mut impl FnMut(&str)) {
        if !self.dirty {
            push(&self.raw);
            return;
        }
        push(&self.open_tag);
        if let Some(rpr) = &self.rpr_raw {
            push(rpr);
        }
        let colon = if w_prefix.is_empty() { "" } else { ":" };
        for item in &self.items {
            push("<");
            push(w_prefix);
            push(colon);
            match item {
                RunItem::Text(text) => {
                    push("t xml:space=\"preserve\">");
                    emit_escaped_text(text, push);
                    push("</");
                    push(w_prefix);
                    push(colon);
                    push("t>");
                }
                RunItem::Tab => push("tab/>"),
                RunItem::Break => push("br/>"),
            }
        }
        push("</");
        push(&self.qname);
        push(">");
    }
}

pub(crate) fn inherited_hidden(
    visibility: Option<&Visibility>,
    paragraph: Option<&str>,
    character: Option<&str>,
) -> Result<bool, EditError> {
    visibility
        .ok_or("invalid visibility styles")
        .and_then(|sheet| sheet.hidden(paragraph, character, None, false))
        .map_err(|_| EditError::InvalidRunStyle { field: "vanish" })
}

/// One body paragraph with its raw paragraph properties and its runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paragraph {
    pub(crate) open_tag: String,
    pub(crate) qname: String,
    pub(crate) ppr_raw: Option<String>,
    pub(crate) style_id: Option<String>,
    pub(crate) runs: Vec<Run>,
    pub(crate) raw: String,
    pub(crate) dirty: bool,
}

impl Paragraph {
    /// Runs in document order.
    pub fn runs(&self) -> &[Run] {
        &self.runs
    }

    /// Visible runs concatenated, with tabs as `\t` and plain soft
    /// breaks as `\n`.
    pub fn text(&self) -> String {
        let mut out = String::new();
        for run in self.runs.iter().filter(|run| !run.hidden) {
            for item in &run.items {
                item.push_text(&mut out);
            }
        }
        out
    }

    /// `w:pStyle w:val` from `w:pPr`, when present.
    pub fn style_id(&self) -> Option<&str> {
        self.style_id.as_deref()
    }

    /// Author a new paragraph from caller drafts and exposed paragraph
    /// formatting. `RunFormat::Keep` is refused because a new paragraph has no
    /// original runs.
    pub(crate) fn from_drafts(
        w_prefix: &str,
        runs: &[RunDraft],
        format: &ParagraphFormat,
        visibility: Option<&Visibility>,
    ) -> Result<Self, EditError> {
        let ppr_raw = match &format.style_id {
            None => None,
            Some(style_id) => {
                if !is_attr_safe(style_id) {
                    return Err(EditError::InvalidParagraphStyle { field: "style_id" });
                }
                let ppr_name = qualified(w_prefix, "pPr");
                let pstyle_name = qualified(w_prefix, "pStyle");
                let val_name = qualified(w_prefix, "val");
                let mut ppr = format!("<{ppr_name}><{pstyle_name} {val_name}=\"");
                push_escaped_attr(&mut ppr, style_id);
                ppr.push_str("\"/></");
                ppr.push_str(&ppr_name);
                ppr.push('>');
                Some(ppr)
            }
        };
        let mut built = Vec::with_capacity(runs.len());
        for draft in runs {
            built.push(Run::from_draft(
                w_prefix,
                draft,
                &[],
                None,
                visibility,
                format.style_id.as_deref(),
            )?);
        }
        let qname = qualified(w_prefix, "p");
        Ok(Self {
            open_tag: format!("<{qname}>"),
            qname,
            ppr_raw,
            style_id: format.style_id.clone(),
            runs: built,
            raw: String::new(),
            dirty: true,
        })
    }

    fn write_xml(&self, w_prefix: &str, push: &mut impl FnMut(&str)) {
        if !self.dirty {
            push(&self.raw);
            return;
        }
        push(&self.open_tag);
        if let Some(ppr) = &self.ppr_raw {
            push(ppr);
        }
        for run in &self.runs {
            run.write_xml(w_prefix, push);
        }
        push("</");
        push(&self.qname);
        push(">");
    }
}

/// Editable body state: the exact XML before/after the paragraph list, the
/// raw separators between paragraphs, and the parsed paragraphs themselves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EditableDocument {
    // An opaque style part can survive an empty body. No run can be read
    // or authored until its visibility is known.
    // Cloned mail merge documents share this immutable index.
    pub(crate) visibility: Option<Arc<Visibility>>,
    pub(crate) w_prefix: String,
    pub(crate) head: String,
    pub(crate) prefixes: Vec<String>,
    pub(crate) paragraphs: Vec<Paragraph>,
    pub(crate) tail: String,
    pub(crate) changed: bool,
}

impl EditableDocument {
    /// Insert one authored paragraph at `index` (`index == len()` appends
    /// before the final `w:sectPr`, which stays in the raw tail).
    pub(crate) fn insert_paragraph(
        &mut self,
        index: usize,
        runs: &[RunDraft],
        format: &ParagraphFormat,
    ) -> Result<(), EditError> {
        let count = self.paragraphs.len();
        if index > count {
            return Err(EditError::ParagraphInsertOutOfRange { index, count });
        }
        let paragraph =
            Paragraph::from_drafts(&self.w_prefix, runs, format, self.visibility.as_deref())?;
        let separator = insertion_separator(&self.prefixes, index);
        self.prefixes.insert(index, separator);
        self.paragraphs.insert(index, paragraph);
        self.changed = true;
        Ok(())
    }

    /// Delete one paragraph. Pure-whitespace layout in its separator is
    /// removed with it; a separator carrying comments or processing
    /// instructions is kept by merging it into the following separator (or
    /// into the tail after the last paragraph) so no non-paragraph content is
    /// dropped. The final `w:sectPr` lives in `tail` and is never removed.
    pub(crate) fn delete_paragraph(&mut self, index: usize) -> Result<(), EditError> {
        let count = self.paragraphs.len();
        if index >= count {
            return Err(EditError::ParagraphOutOfRange { index, count });
        }
        self.paragraphs.remove(index);
        let separator = self.prefixes.remove(index);
        if !separator.trim().is_empty() {
            if index < self.prefixes.len() {
                let following = &mut self.prefixes[index];
                *following = format!("{separator}{following}");
            } else {
                self.tail = format!("{separator}{}", self.tail);
            }
        }
        self.changed = true;
        Ok(())
    }

    /// Insert one authored run at `run_index` (`run_index == len()` appends).
    pub(crate) fn insert_run(
        &mut self,
        paragraph: usize,
        run_index: usize,
        draft: &RunDraft,
    ) -> Result<(), EditError> {
        let paragraph_count = self.paragraphs.len();
        let w_prefix = self.w_prefix.clone();
        let target = self
            .paragraphs
            .get_mut(paragraph)
            .ok_or(EditError::ParagraphOutOfRange {
                index: paragraph,
                count: paragraph_count,
            })?;
        let count = target.runs.len();
        if run_index > count {
            return Err(EditError::RunInsertOutOfRange {
                paragraph,
                index: run_index,
                count,
            });
        }
        let run = Run::from_draft(
            &w_prefix,
            draft,
            &target.runs,
            Some(paragraph),
            self.visibility.as_deref(),
            target.style_id(),
        )?;
        target.runs.insert(run_index, run);
        target.dirty = true;
        self.changed = true;
        Ok(())
    }

    /// Delete one run. A paragraph may be left with zero runs and stays
    /// editable.
    pub(crate) fn delete_run(
        &mut self,
        paragraph: usize,
        run_index: usize,
    ) -> Result<(), EditError> {
        let paragraph_count = self.paragraphs.len();
        let target = self
            .paragraphs
            .get_mut(paragraph)
            .ok_or(EditError::ParagraphOutOfRange {
                index: paragraph,
                count: paragraph_count,
            })?;
        let count = target.runs.len();
        if run_index >= count {
            return Err(EditError::RunOutOfRange {
                paragraph,
                index: run_index,
                count,
            });
        }
        target.runs.remove(run_index);
        target.dirty = true;
        self.changed = true;
        Ok(())
    }

    /// Replace all runs of one paragraph, keeping its raw `w:pPr` and start
    /// tag. Runs are built completely before the model is mutated, so every
    /// error is atomic.
    pub(crate) fn set_paragraph_runs(
        &mut self,
        paragraph: usize,
        runs: &[RunDraft],
    ) -> Result<(), EditError> {
        let paragraph_count = self.paragraphs.len();
        let w_prefix = self.w_prefix.clone();
        let target = self
            .paragraphs
            .get_mut(paragraph)
            .ok_or(EditError::ParagraphOutOfRange {
                index: paragraph,
                count: paragraph_count,
            })?;
        let mut built = Vec::with_capacity(runs.len());
        for draft in runs {
            built.push(Run::from_draft(
                &w_prefix,
                draft,
                &target.runs,
                Some(paragraph),
                self.visibility.as_deref(),
                target.style_id(),
            )?);
        }
        target.runs = built;
        target.dirty = true;
        self.changed = true;
        Ok(())
    }

    fn write_xml(&self, mut push: impl FnMut(&str)) {
        push(&self.head);
        for (index, paragraph) in self.paragraphs.iter().enumerate() {
            if let Some(prefix) = self.prefixes.get(index) {
                push(prefix);
            }
            paragraph.write_xml(&self.w_prefix, &mut push);
        }
        push(&self.tail);
    }

    pub(crate) fn render(&self, limit: usize) -> Result<String, SaveError> {
        // A source prefix can be repeated for every edited tab or break.
        // Count the exact expansion before allocating the output.
        let mut bytes = 0usize;
        self.write_xml(|s| bytes = bytes.saturating_add(s.len()));
        if bytes > limit || bytes > isize::MAX as usize {
            return Err(SaveError::DocumentTooLarge { bytes, limit });
        }
        let mut out = String::with_capacity(bytes);
        self.write_xml(|s| out.push_str(s));
        Ok(out)
    }
}

/// Separator placed before a newly inserted paragraph. Reuse the adjacent raw
/// separator only when it is pure whitespace: a separator may contain
/// comments or processing instructions, and those must not be duplicated onto
/// the new paragraph. Otherwise fall back to a single newline.
fn insertion_separator(prefixes: &[String], index: usize) -> String {
    let candidate = if index < prefixes.len() {
        prefixes.get(index)
    } else {
        prefixes.last()
    };
    match candidate {
        Some(prefix) if prefix.trim().is_empty() => prefix.clone(),
        _ => "\n".to_string(),
    }
}

pub(crate) fn qualified(w_prefix: &str, local: &str) -> String {
    if w_prefix.is_empty() {
        local.to_string()
    } else {
        format!("{w_prefix}:{local}")
    }
}

/// Text replacement syntax: `\n` becomes a `w:br`, `\t` becomes a `w:tab`, and
/// `\r\n`/`\r` are normalized to `\n`. Every other character becomes `w:t`
/// text. Rejects characters XML 1.0 cannot carry.
pub(crate) fn parse_edit_text(text: &str) -> Result<Vec<RunItem>, EditError> {
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    for character in normalized.chars() {
        if !is_valid_xml_char(character) {
            return Err(EditError::InvalidXmlCharacter { character });
        }
    }
    let mut items = Vec::new();
    let mut buffer = String::new();
    for character in normalized.chars() {
        match character {
            '\n' => {
                if !buffer.is_empty() {
                    items.push(RunItem::Text(std::mem::take(&mut buffer)));
                }
                items.push(RunItem::Break);
            }
            '\t' => {
                if !buffer.is_empty() {
                    items.push(RunItem::Text(std::mem::take(&mut buffer)));
                }
                items.push(RunItem::Tab);
            }
            _ => buffer.push(character),
        }
    }
    if !buffer.is_empty() {
        items.push(RunItem::Text(buffer));
    }
    Ok(items)
}

fn is_valid_xml_char(character: char) -> bool {
    matches!(
        character,
        '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}'
    )
}

pub(crate) fn push_escaped_text(out: &mut String, text: &str) {
    emit_escaped_text(text, &mut |s| out.push_str(s));
}

fn emit_escaped_text(text: &str, push: &mut impl FnMut(&str)) {
    let mut start = 0;
    for (index, ch) in text.match_indices(['&', '<', '>']) {
        push(&text[start..index]);
        push(match ch {
            "&" => "&amp;",
            "<" => "&lt;",
            _ => "&gt;",
        });
        start = index + ch.len();
    }
    push(&text[start..]);
}

/// Escape a value written inside a double-quoted XML attribute.
pub(crate) fn push_escaped_attr(out: &mut String, text: &str) {
    for character in text.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(character),
        }
    }
}

/// Values this slice writes into XML attributes must survive XML attribute
/// normalization unchanged: non-empty, no surrounding whitespace, no
/// tab/newline/CR and only XML 1.0 characters.
pub(crate) fn is_attr_safe(value: &str) -> bool {
    !value.is_empty()
        && value.trim() == value
        && value.chars().all(|character| {
            !matches!(character, '\t' | '\n' | '\r') && is_valid_xml_char(character)
        })
}

fn push_empty_element(out: &mut String, w_prefix: &str, local: &str) {
    out.push('<');
    out.push_str(&qualified(w_prefix, local));
    out.push_str("/>");
}

fn push_valued_empty_element(out: &mut String, w_prefix: &str, local: &str, value: &str) {
    out.push('<');
    out.push_str(&qualified(w_prefix, local));
    out.push(' ');
    out.push_str(&qualified(w_prefix, "val"));
    out.push_str("=\"");
    push_escaped_attr(out, value);
    out.push_str("\"/>");
}

/// Render a fresh, schema-ordered `w:rPr` from the exposed [`RunStyle`]
/// subset. Unsupported values are rejected instead of emitting invalid
/// WordprocessingML; callers that need lossless copying of unexposed raw
/// properties use [`RunFormat::Keep`].
fn render_run_style(w_prefix: &str, style: &RunStyle) -> Result<String, EditError> {
    if let Some(value) = &style.run_style {
        if !is_attr_safe(value) {
            return Err(EditError::InvalidRunStyle { field: "run_style" });
        }
    }
    for (field, value) in [
        ("fonts.ascii", &style.fonts.ascii),
        ("fonts.h_ansi", &style.fonts.h_ansi),
        ("fonts.east_asia", &style.fonts.east_asia),
        ("fonts.complex_script", &style.fonts.complex_script),
    ] {
        if let Some(value) = value {
            if !is_attr_safe(value) {
                return Err(EditError::InvalidRunStyle { field });
            }
        }
    }
    if let Some(color) = &style.color {
        // ECMA-376 `ST_HexColorAuto` spells the automatic keyword exactly
        // `auto`; `AUTO` is not a valid `ST_HexColorAuto` value.
        let valid = color == "auto"
            || (color.len() == 6 && color.bytes().all(|byte| byte.is_ascii_hexdigit()));
        if !valid {
            return Err(EditError::InvalidRunStyle { field: "color" });
        }
    }
    if let Some(size) = style.size_half_points {
        if !(1..=1638).contains(&size) {
            return Err(EditError::InvalidRunStyle {
                field: "size_half_points",
            });
        }
    }

    let mut out = String::new();
    let rpr = qualified(w_prefix, "rPr");
    out.push('<');
    out.push_str(&rpr);
    out.push('>');
    if let Some(value) = &style.run_style {
        push_valued_empty_element(&mut out, w_prefix, "rStyle", value);
    }
    let fonts = &style.fonts;
    let has_fonts = fonts.ascii.is_some()
        || fonts.h_ansi.is_some()
        || fonts.east_asia.is_some()
        || fonts.complex_script.is_some();
    if has_fonts {
        out.push('<');
        out.push_str(&qualified(w_prefix, "rFonts"));
        for (local, value) in [
            ("ascii", &fonts.ascii),
            ("hAnsi", &fonts.h_ansi),
            ("eastAsia", &fonts.east_asia),
            ("cs", &fonts.complex_script),
        ] {
            if let Some(value) = value {
                out.push(' ');
                out.push_str(&qualified(w_prefix, local));
                out.push_str("=\"");
                push_escaped_attr(&mut out, value);
                out.push('"');
            }
        }
        out.push_str("/>");
    }
    if style.bold {
        push_empty_element(&mut out, w_prefix, "b");
    }
    if style.italic {
        push_empty_element(&mut out, w_prefix, "i");
    }
    if style.strike {
        push_empty_element(&mut out, w_prefix, "strike");
    }
    if let Some(color) = &style.color {
        push_valued_empty_element(&mut out, w_prefix, "color", color);
    }
    if let Some(size) = style.size_half_points {
        push_valued_empty_element(&mut out, w_prefix, "sz", &size.to_string());
    }
    if style.underline {
        push_valued_empty_element(&mut out, w_prefix, "u", "single");
    }
    out.push_str("</");
    out.push_str(&rpr);
    out.push('>');
    Ok(out)
}

/// Slice up to the first unquoted `>`, which may also occur inside attribute values.
pub(crate) fn tag_header(raw: &str) -> Option<&str> {
    let mut quote = 0u8;
    for (index, byte) in raw.bytes().enumerate() {
        if quote != 0 {
            if byte == quote {
                quote = 0;
            }
        } else if byte == b'\'' || byte == b'"' {
            quote = byte;
        } else if byte == b'>' {
            return Some(&raw[..index]);
        }
    }
    None
}

/// Locate the opening tag of a raw element slice and normalize a self-closing
/// tag into an explicit opening tag. Returns `(open_tag, qname)` where `qname`
/// includes any namespace prefix, e.g. `w:p`.
pub(crate) fn opening_tag(raw: &str) -> Option<(String, String)> {
    if !raw.starts_with('<') {
        return None;
    }
    let before = tag_header(raw)?;
    let self_closing = before.trim_end().ends_with('/');
    let opening = if self_closing {
        let without_slash = before.trim_end().strip_suffix('/')?;
        format!("{}>", without_slash.trim_end())
    } else {
        raw[..=before.len()].to_string()
    };
    let qname = opening[1..]
        .split(|c: char| c.is_whitespace() || c == '>' || c == '/')
        .next()?
        .to_string();
    if qname.is_empty() {
        return None;
    }
    Some((opening, qname))
}

/// Small helper used by the parser for structurally impossible short slices.
pub(crate) fn invalid_document(detail: impl Into<String>) -> OpenError {
    OpenError::InvalidDocument(detail.into())
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};

    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    use crate::package::{
        CONTENT_TYPES_NS, CONTENT_TYPES_PART, DOCUMENT_PART, NORMAL_DOCUMENT_TYPE,
        OFFICE_DOCUMENT_REL, PACKAGE_RELS_NS, PACKAGE_RELS_PART, WML_NS,
    };
    use crate::{Document, RunDraft};

    #[test]
    fn expanded_prefix_is_counted_before_buffering_oversized_run_xml() {
        let prefix = "p".repeat(4096);
        let xml = format!(
            "<{prefix}:document xmlns:{prefix}='{WML_NS}' xmlns:w='{WML_NS}'>\
             <w:body><w:p></w:p></w:body></{prefix}:document>"
        );
        let mut doc = crate::wordml::parse_document_xml(&xml, Ok(super::Visibility::default()))
            .expect("valid XML")
            .editable
            .expect("editable");
        let count = 4096;
        let draft = RunDraft::plain("\t\n".repeat(count));
        doc.insert_run(0, 0, &draft).expect("insert run");
        let limit = xml.len();
        let bytes = limit
            + format!("<{prefix}:r></{prefix}:r>").len()
            + count * format!("<{prefix}:tab/><{prefix}:br/>").len();
        doc.write_xml(|fragment| assert!(fragment.len() <= limit));
        assert_eq!(
            doc.render(limit),
            Err(crate::SaveError::DocumentTooLarge { bytes, limit })
        );
        doc.set_paragraph_runs(0, &[RunDraft::plain("é<&>")])
            .expect("retry");
        let run = format!(
            "<{prefix}:r><{prefix}:t xml:space=\"preserve\">é&lt;&amp;&gt;</{prefix}:t></{prefix}:r>"
        );
        let expected = xml.replace("</w:p>", &format!("{run}</w:p>"));
        assert_eq!(doc.render(expected.len()), Ok(expected));
    }

    #[test]
    fn keep_roundtrips_run_local_namespaces() -> Result<(), Box<dyn std::error::Error>> {
        let properties = "<w:rPr><x:b/></w:rPr>";
        let xml = format!(
            r#"<w:document xmlns:w="{WML_NS}"><w:body><w:p>
                <w:r w:rsidR="00AA0001" xmlns:x="{WML_NS}">{properties}<w:t>old</w:t></w:r>
                <w:r w:hint="> xmlns:x='urn:other'" xmlns = '{WML_NS}' xmlns:x = "{WML_NS}">
                    <w:rPr><i x:val="1"/></w:rPr><w:t>second</w:t>
                </w:r>
            </w:p></w:body></w:document>"#
        );
        let types = format!(
            r#"<Types xmlns="{CONTENT_TYPES_NS}">
                <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
                <Override PartName="/{DOCUMENT_PART}" ContentType="{NORMAL_DOCUMENT_TYPE}"/>
            </Types>"#
        );
        let rels = format!(
            r#"<Relationships xmlns="{PACKAGE_RELS_NS}">
                <Relationship Id="rId1" Type="{OFFICE_DOCUMENT_REL}" Target="{DOCUMENT_PART}"/>
            </Relationships>"#
        );
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        for (name, part) in [
            (CONTENT_TYPES_PART, types),
            (PACKAGE_RELS_PART, rels),
            (DOCUMENT_PART, xml),
        ] {
            zip.start_file(name, SimpleFileOptions::default())?;
            zip.write_all(part.as_bytes())?;
        }
        let mut doc = Document::open(&zip.finish()?.into_inner())?;
        doc.set_paragraph_runs(0, &[RunDraft::keep("new", 0), RunDraft::keep("next", 1)])?;
        doc.insert_run(0, 2, &RunDraft::keep("copy", 0))?;
        let reopened = Document::open(&doc.save()?)?;
        let runs = reopened.paragraphs().expect("editable copy")[0].runs();
        assert_eq!(runs.len(), 3);
        assert_eq!(runs[0].text(), "new");
        assert_eq!(runs[2].text(), "copy");
        for run in [&runs[0], &runs[2]] {
            assert!(run.style().bold);
            assert_eq!(run.rpr_raw.as_deref(), Some(properties));
            assert!(!run.open_tag.contains("rsidR"));
        }
        assert!(runs[1].style().italic);
        assert!(!runs[1].open_tag.contains("hint"));
        Ok(())
    }
}
