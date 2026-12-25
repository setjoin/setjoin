//! Deterministic, pure-library text layout and diagnostics for the D02
//! mixed Chinese/English typography slice ([#1032]).
//!
//! This module owns three concerns that sit on top of the font cascade in
//! [`crate::master_theme`]:
//!
//! 1. **Script segmentation.** Text is split into deterministic Latin, East
//!    Asian and Complex Script runs, and each run takes its family from the
//!    per-script [`ResolvedFontSet`] supplied by the inheritance resolver.
//! 2. **Font availability.** Requested families are checked against an
//!    explicit caller-supplied [`FontCatalog`]. A syntactically invalid family
//!    remains `invalid-font`; a syntactically valid family absent from the
//!    catalog produces a structured `missing-font` diagnostic and a
//!    deterministic fallback family.
//! 3. **Line wrapping and overflow.** Wrapping and box measurement use fixed
//!    integer EMU arithmetic (no floating point), and wrapped text that exceeds
//!    the placeholder width or height produces a structured `text-overflow`
//!    warning.
//!
//! The module performs no I/O and never mutates the presentation model.

use std::collections::BTreeSet;

use crate::master_theme::{
    diag, validate_font_family, Diagnostic, DiagnosticCode, FontScript, FontSet, Geometry,
    InheritanceEngine, ObjectId, ResolvedFontSet, SlideId,
};

/// Default font size for elements without an explicit text size (18 pt, in
/// hundredths of a point).
pub const DEFAULT_TEXT_SIZE_HUNDREDTHS_PT: u32 = 1_800;

/// Fixed-point EMU per point (12700) divided by hundredths of a point.
const EMU_PER_HUNDREDTH_PT: u128 = 127;
/// Line height as a fraction of the em square: `6/5` = 1.2 em.
const LINE_HEIGHT_NUMERATOR: u128 = 6;
const LINE_HEIGHT_DENOMINATOR: u128 = 5;

/// Explicit set of font families installed on the rendering host, plus
/// deterministic fallbacks per script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FontCatalog {
    families: BTreeSet<String>,
    fallbacks: FontSet,
}

impl Default for FontCatalog {
    fn default() -> Self {
        Self {
            families: BTreeSet::new(),
            fallbacks: FontSet::new("Arial", "Microsoft YaHei", "Arial"),
        }
    }
}

impl FontCatalog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an available family to the catalog.
    pub fn with_family(mut self, family: impl Into<String>) -> Self {
        self.families.insert(family.into());
        self
    }

    /// Add an available family in place.
    pub fn insert(&mut self, family: impl Into<String>) {
        self.families.insert(family.into());
    }

    /// Override the deterministic fallback family used for `script`.
    pub fn with_fallback(mut self, script: FontScript, family: impl Into<String>) -> Self {
        *self.fallbacks.family_mut(script) = family.into();
        self
    }

    pub fn contains(&self, family: &str) -> bool {
        self.families.contains(family)
    }

    pub fn is_empty(&self) -> bool {
        self.families.is_empty()
    }

    pub fn families(&self) -> impl Iterator<Item = &str> {
        self.families.iter().map(String::as_str)
    }

    /// Deterministic fallback for `script`: the configured fallback when it is
    /// available (or the catalog is empty), otherwise the lexicographically
    /// first available family.
    pub fn fallback_family(&self, script: FontScript) -> String {
        let preferred = self.fallbacks.family(script);
        if self.families.is_empty() || self.families.contains(preferred) {
            preferred.to_owned()
        } else {
            self.families
                .iter()
                .next()
                .cloned()
                .unwrap_or_else(|| preferred.to_owned())
        }
    }
}

/// One contiguous run of text that resolves to a single font script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTextRun {
    pub text: String,
    pub script: FontScript,
    pub family: String,
}

/// One wrapped line with its measured width and script runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedLine {
    pub text: String,
    pub width_emu: i64,
    pub runs: Vec<ResolvedTextRun>,
}

/// Complete deterministic layout of one text box.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextLayout {
    /// Fallback-resolved fonts actually used for measurement.
    pub fonts: ResolvedFontSet,
    /// Script runs of the original unwrapped text.
    pub runs: Vec<ResolvedTextRun>,
    pub lines: Vec<WrappedLine>,
    pub line_height_emu: i64,
    pub required_width_emu: i64,
    pub required_height_emu: i64,
    pub box_width_emu: i64,
    pub box_height_emu: i64,
    pub overflow: bool,
    /// Sorted, deduplicated `missing-font` and `text-overflow` diagnostics.
    pub diagnostics: Vec<Diagnostic>,
}

/// True for wide East Asian characters (CJK ideographs, kana, Hangul,
/// full-width forms and CJK punctuation). Neutral characters are measured as
/// half-width Latin advances.
fn is_wide_east_asian(c: char) -> bool {
    let code = u32::from(c);
    matches!(
        code,
        0x1100..=0x11FF
            | 0x2E80..=0x2EFF
            | 0x3000..=0x303F
            | 0x3040..=0x309F
            | 0x30A0..=0x30FF
            | 0x3100..=0x312F
            | 0x3130..=0x318F
            | 0x31A0..=0x31BF
            | 0x31F0..=0x31FF
            | 0x3200..=0x32FF
            | 0x3300..=0x33FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xA960..=0xA97F
            | 0xAC00..=0xD7AF
            | 0xF900..=0xFAFF
            | 0xFE30..=0xFE4F
            | 0xFF00..=0xFFEF
            | 0x20000..=0x2FA1F
    )
}

fn is_complex_script(c: char) -> bool {
    let code = u32::from(c);
    matches!(
        code,
        0x0590..=0x05FF
            | 0x0600..=0x06FF
            | 0x0700..=0x074F
            | 0x0750..=0x077F
            | 0x0780..=0x07BF
            | 0x07C0..=0x07FF
            | 0x08A0..=0x08FF
            | 0x0900..=0x097F
            | 0x0980..=0x09FF
            | 0x0A00..=0x0A7F
            | 0x0A80..=0x0AFF
            | 0x0B00..=0x0B7F
            | 0x0B80..=0x0BFF
            | 0x0C00..=0x0C7F
            | 0x0C80..=0x0CFF
            | 0x0D00..=0x0D7F
            | 0x0D80..=0x0DFF
            | 0x0E00..=0x0E7F
            | 0x0E80..=0x0EFF
            | 0x0F00..=0x0FFF
            | 0x1000..=0x109F
            | 0x10A0..=0x10FF
            | 0x1200..=0x137F
            | 0x1780..=0x17FF
            | 0xFB50..=0xFDFF
            | 0xFE70..=0xFEFF
    )
}

/// Classify one character as an explicit script, or `None` for neutral
/// punctuation/whitespace/digits that attach to the surrounding run.
pub fn classify_script(c: char) -> Option<FontScript> {
    if is_wide_east_asian(c) {
        Some(FontScript::EastAsian)
    } else if is_complex_script(c) {
        Some(FontScript::ComplexScript)
    } else if c.is_alphabetic() {
        Some(FontScript::Latin)
    } else {
        None
    }
}

fn script_of(c: char, current: Option<FontScript>) -> FontScript {
    classify_script(c).or(current).unwrap_or(FontScript::Latin)
}

/// Split text into contiguous script runs, resolving each run's family from
/// the supplied [`ResolvedFontSet`]. Neutral characters attach to the current
/// run; a run may be empty only if `text` is empty.
pub fn segment_script_runs(text: &str, fonts: &ResolvedFontSet) -> Vec<ResolvedTextRun> {
    let mut runs: Vec<ResolvedTextRun> = Vec::new();
    let mut current_text = String::new();
    let mut current_script: Option<FontScript> = None;
    for c in text.chars() {
        let script = script_of(c, current_script);
        if current_script.is_some_and(|active| active != script) && !current_text.is_empty() {
            let active = current_script.unwrap_or(FontScript::Latin);
            runs.push(ResolvedTextRun {
                text: std::mem::take(&mut current_text),
                script: active,
                family: fonts.family(active).to_owned(),
            });
        }
        current_script = Some(script);
        current_text.push(c);
    }
    if let Some(active) = current_script {
        if !current_text.is_empty() {
            runs.push(ResolvedTextRun {
                text: current_text,
                script: active,
                family: fonts.family(active).to_owned(),
            });
        }
    }
    runs
}

/// Resolve each requested script's family against `catalog`, returning the
/// effective font set (with deterministic fallbacks) and any `missing-font`
/// diagnostics. Syntactically invalid requested or fallback families are
/// `invalid-font` errors instead, keeping syntax validation distinct from
/// availability.
pub fn resolve_font_availability(
    fonts: &ResolvedFontSet,
    catalog: &FontCatalog,
) -> Result<(ResolvedFontSet, Vec<Diagnostic>), Diagnostic> {
    let mut resolved = FontSet::new("", "", "");
    let mut diagnostics = Vec::new();
    for script in FontScript::ALL {
        let requested = fonts.family(script);
        validate_font_family(requested).map_err(|detail| {
            diag(
                DiagnosticCode::InvalidFont,
                format!(
                    "{} font family {requested:?} is invalid: {detail}",
                    script.as_str()
                ),
            )
        })?;
        let family = if catalog.contains(requested) {
            requested.to_owned()
        } else {
            let fallback = catalog.fallback_family(script);
            validate_font_family(&fallback).map_err(|detail| {
                diag(
                    DiagnosticCode::InvalidFont,
                    format!(
                        "{} fallback font family {fallback:?} is invalid: {detail}",
                        script.as_str()
                    ),
                )
            })?;
            diagnostics.push(diag(
                DiagnosticCode::MissingFont,
                format!(
                    "font family {requested:?} for {} is unavailable in the font catalog; using fallback {fallback:?}",
                    script.as_str()
                ),
            ));
            fallback
        };
        *resolved.family_mut(script) = family;
    }
    diagnostics.sort();
    diagnostics.dedup();
    Ok((
        ResolvedFontSet {
            latin: resolved.latin,
            east_asian: resolved.east_asian,
            complex_script: resolved.complex_script,
        },
        diagnostics,
    ))
}

fn char_width_emu(c: char, em_emu: u128) -> u128 {
    if is_wide_east_asian(c) {
        em_emu
    } else {
        em_emu.div_ceil(2)
    }
}

fn to_i64_saturating(value: u128) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// Whitespace that is a legal soft line-break opportunity. U+00A0 is
/// whitespace in Unicode but glues its neighbours as a non-breaking space, so
/// it is measured and carried inside narrow tokens instead.
fn is_breakable_space(c: char) -> bool {
    c.is_whitespace() && c != '\u{00A0}'
}

fn wrap_paragraph(
    paragraph: &str,
    em_emu: u128,
    max_width: u128,
    lines: &mut Vec<WrappedLine>,
    fonts: &ResolvedFontSet,
) {
    let chars: Vec<char> = paragraph.chars().collect();
    let mut current = String::new();
    let mut current_width: u128 = 0;
    let mut index = 0usize;
    let line_start = lines.len();

    let push_line =
        |lines: &mut Vec<WrappedLine>, current: &mut String, current_width: &mut u128| {
            let text = std::mem::take(current);
            let runs = segment_script_runs(&text, fonts);
            lines.push(WrappedLine {
                text,
                width_emu: to_i64_saturating(*current_width),
                runs,
            });
            *current_width = 0;
        };
    while index < chars.len() {
        let c = chars[index];
        if is_breakable_space(c) {
            // Breakable whitespace (including `\t`) advances by its measured
            // width and is discarded when it would start a wrapped line.
            let width = char_width_emu(c, em_emu);
            if current_width > 0 && current_width.saturating_add(width) > max_width {
                // Wrap before the space; a leading space on the new line is
                // discarded so wrapped lines never start with break whitespace.
                push_line(lines, &mut current, &mut current_width);
            } else {
                current.push(c);
                current_width = current_width.saturating_add(width);
            }
            index += 1;
        } else if is_wide_east_asian(c) {
            let width = char_width_emu(c, em_emu);
            if current_width > 0 && current_width.saturating_add(width) > max_width {
                push_line(lines, &mut current, &mut current_width);
            }
            current.push(c);
            current_width = current_width.saturating_add(width);
            index += 1;
        } else {
            // Contiguous narrow token: keep Latin/Complex Script words together
            // when possible and fall back to per-character breaks only when a
            // single word cannot fit the box width. U+00A0 is included here as
            // a non-breaking glue character, and every iteration advances
            // `index` because the outer branch already excluded breakable
            // whitespace and wide East Asian characters.
            let start = index;
            while index < chars.len() {
                let next = chars[index];
                if is_breakable_space(next) || is_wide_east_asian(next) {
                    break;
                }
                index += 1;
            }
            let word: String = chars[start..index].iter().collect();
            let word_width: u128 = chars[start..index]
                .iter()
                .map(|&ch| char_width_emu(ch, em_emu))
                .sum();
            if current_width > 0 && current_width.saturating_add(word_width) > max_width {
                push_line(lines, &mut current, &mut current_width);
            }
            if word_width <= max_width {
                current.push_str(&word);
                current_width = current_width.saturating_add(word_width);
            } else {
                for ch in word.chars() {
                    let width = char_width_emu(ch, em_emu);
                    if current_width > 0 && current_width.saturating_add(width) > max_width {
                        push_line(lines, &mut current, &mut current_width);
                    }
                    current.push(ch);
                    current_width = current_width.saturating_add(width);
                }
            }
        }
    }
    if !current.is_empty() || lines.len() == line_start {
        push_line(lines, &mut current, &mut current_width);
    }
}

/// Deterministically wrap `text` to `geometry`'s box and emit structured
/// `missing-font` (with fallback applied) and `text-overflow` diagnostics.
pub fn layout_text(
    text: &str,
    fonts: &ResolvedFontSet,
    size_hundredths_pt: u32,
    geometry: Geometry,
    catalog: &FontCatalog,
) -> Result<TextLayout, Diagnostic> {
    geometry.validate()?;
    if size_hundredths_pt == 0 {
        return Err(diag(
            DiagnosticCode::InvalidTextStyle,
            "font size must be greater than zero",
        ));
    }
    let (resolved_fonts, mut diagnostics) = resolve_font_availability(fonts, catalog)?;
    let em_emu = u128::from(size_hundredths_pt) * EMU_PER_HUNDREDTH_PT;
    let line_height = em_emu * LINE_HEIGHT_NUMERATOR / LINE_HEIGHT_DENOMINATOR;
    let box_width = geometry.width.max(0) as u128;
    let box_height = geometry.height.max(0) as u128;

    let runs = segment_script_runs(text, &resolved_fonts);
    let mut lines: Vec<WrappedLine> = Vec::new();
    if !text.is_empty() {
        for paragraph in text.split('\n') {
            // Strip the carriage return of CRLF; the paragraph break itself is
            // represented by the split above.
            let paragraph = paragraph.strip_suffix('\r').unwrap_or(paragraph);
            wrap_paragraph(paragraph, em_emu, box_width, &mut lines, &resolved_fonts);
        }
    }
    let required_width = lines
        .iter()
        .map(|line| line.width_emu.max(0) as u128)
        .max()
        .unwrap_or(0);
    let required_height = (lines.len() as u128).saturating_mul(line_height);
    let overflow = required_width > box_width || required_height > box_height;
    if overflow {
        diagnostics.push(diag(
            DiagnosticCode::TextOverflow,
            format!(
                "wrapped text requires {}x{} EMU but placeholder box is {}x{} EMU",
                to_i64_saturating(required_width),
                to_i64_saturating(required_height),
                geometry.width,
                geometry.height
            ),
        ));
    }
    diagnostics.sort();
    diagnostics.dedup();
    Ok(TextLayout {
        fonts: resolved_fonts,
        runs,
        lines,
        line_height_emu: to_i64_saturating(line_height),
        required_width_emu: to_i64_saturating(required_width),
        required_height_emu: to_i64_saturating(required_height),
        box_width_emu: geometry.width,
        box_height_emu: geometry.height,
        overflow,
        diagnostics,
    })
}

impl InheritanceEngine {
    /// Resolve an element's inherited fonts, geometry and text size and lay
    /// out `text` against them using `catalog` for availability checks.
    pub fn layout_element(
        &self,
        slide: SlideId,
        element: ObjectId,
        text: &str,
        catalog: &FontCatalog,
    ) -> Result<TextLayout, Diagnostic> {
        let resolved = self.resolve_element(slide, element)?;
        let size = resolved
            .size_hundredths_pt
            .unwrap_or(DEFAULT_TEXT_SIZE_HUNDREDTHS_PT);
        layout_text(text, &resolved.fonts, size, resolved.geometry, catalog)
    }
}
