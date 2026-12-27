//! Deterministic font metrics for the fixed-font pagination engine (B02).
//!
//! Layout never guesses platform font widths and never touches system fonts:
//! callers supply a [`FontMetricsTable`] either built programmatically, parsed
//! from a small deterministic metric-table text format, or initialized with the
//! built-in synthetic Latin/CJK metrics. A requested family that is absent from
//! the table produces a structured [`MissingFont`](crate::pagination::MissingFont)
//! diagnostic and is measured with an explicit documented fallback; it never
//! triggers a synthesized manual page break.

use std::collections::BTreeMap;
use std::fmt;

/// Built-in deterministic proportional Latin metric family name.
pub const SYNTHETIC_LATIN_FONT: &str = "SyntheticLatin";
/// Built-in deterministic full-width CJK metric family name.
pub const SYNTHETIC_CJK_FONT: &str = "SyntheticCjk";
/// Label reported as the fallback when no configured fallback family exists.
pub const BUILTIN_FALLBACK_LABEL: &str = "<built-in synthetic fallback>";

/// Built-in synthetic Latin font metrics. Every advance is in 1/1000 em:
/// regular letters and digits are 500, narrow punctuation/letters are 250,
/// wide Latin letters `M`/`W`/`m`/`w` are 800, and spaces are 250.
pub fn synthetic_latin_metrics() -> FontMetrics {
    let mut metrics = FontMetrics::new(1000, 800, 200, 0, 500);
    for (character, advance) in [
        (' ', 250),
        ('\u{00a0}', 250),
        ('i', 250),
        ('l', 250),
        ('I', 250),
        ('1', 250),
        ('.', 250),
        (',', 250),
        (':', 250),
        (';', 250),
        ('!', 250),
        ('|', 250),
        ('\'', 250),
        ('m', 800),
        ('w', 800),
        ('M', 800),
        ('W', 800),
    ] {
        metrics = metrics.with_glyph(character, advance);
    }
    metrics
}

/// Built-in synthetic CJK font metrics: every glyph is a fixed full-width
/// 1 em advance with 0.88 em ascent and 0.12 em descent at 1000 units/em.
pub fn synthetic_cjk_metrics() -> FontMetrics {
    FontMetrics::new(1000, 880, 120, 0, 1000)
}

/// A single font metric record.
///
/// `advance` values are in font design units. Layout converts them to twips
/// (1/20 pt) with deterministic integer ceiling arithmetic:
/// `ceil(units * size_twips / units_per_em)`, where
/// `size_twips = size_half_points * 10`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FontMetrics {
    /// Design units per em. Zero is normalized to 1 by [`FontMetrics::new`] and
    /// rejected by [`FontMetricsTable::parse`].
    pub units_per_em: u32,
    /// Ascent above the baseline in font design units.
    pub ascent: u32,
    /// Descent below the baseline in font design units.
    pub descent: u32,
    /// Additional line gap in font design units.
    pub line_gap: u32,
    /// Advance used for characters absent from the explicit glyph map.
    pub default_advance: u32,
    glyphs: BTreeMap<char, u32>,
}

impl FontMetrics {
    /// Build a metric record. `units_per_em == 0` is normalized to `1` so
    /// arithmetic is always defined and deterministic.
    pub fn new(
        units_per_em: u32,
        ascent: u32,
        descent: u32,
        line_gap: u32,
        default_advance: u32,
    ) -> Self {
        Self {
            units_per_em: units_per_em.max(1),
            ascent,
            descent,
            line_gap,
            default_advance,
            glyphs: BTreeMap::new(),
        }
    }

    /// Add one explicit character advance in font design units.
    pub fn with_glyph(mut self, character: char, advance: u32) -> Self {
        self.glyphs.insert(character, advance);
        self
    }

    /// Add several explicit character advances in font design units.
    pub fn with_glyphs<I>(mut self, glyphs: I) -> Self
    where
        I: IntoIterator<Item = (char, u32)>,
    {
        for (character, advance) in glyphs {
            self.glyphs.insert(character, advance);
        }
        self
    }

    /// Advance of `character` in font design units.
    pub fn glyph_advance(&self, character: char) -> u32 {
        self.glyphs
            .get(&character)
            .copied()
            .unwrap_or(self.default_advance)
    }

    /// Explicit glyph advances, ordered by character.
    pub fn glyphs(&self) -> &BTreeMap<char, u32> {
        &self.glyphs
    }
}

impl Default for FontMetrics {
    fn default() -> Self {
        synthetic_latin_metrics()
    }
}

/// Named font slot used when selecting a family from run formatting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FontSlot {
    /// `w:rFonts w:ascii` (also the default for Latin text when unset).
    Ascii,
    /// `w:rFonts w:hAnsi`.
    HighAnsi,
    /// `w:rFonts w:eastAsia`.
    EastAsia,
    /// `w:rFonts w:cs` (reserved; the current engine selects Latin/CJK slots).
    ComplexScript,
}

impl FontSlot {
    /// Stable machine-readable slot name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ascii => "ascii",
            Self::HighAnsi => "h_ansi",
            Self::EastAsia => "east_asia",
            Self::ComplexScript => "complex_script",
        }
    }
}

impl fmt::Display for FontSlot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A caller-supplied or parsed table of fixed font metrics.
///
/// Lookup is ordered (`BTreeMap`), so layout output is independent of
/// insertion/hash order. The table always carries built-in synthetic fallback
/// metrics for missing families, but a missing lookup is **not** silent: the
/// layout engine records a [`MissingFont`](crate::pagination::MissingFont)
/// diagnostic for every absent requested family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FontMetricsTable {
    fonts: BTreeMap<String, FontMetrics>,
    fallback_latin: FontMetrics,
    fallback_cjk: FontMetrics,
}

impl Default for FontMetricsTable {
    fn default() -> Self {
        Self::new()
    }
}

impl FontMetricsTable {
    /// An empty table. Lookups fall back to built-in synthetic metrics.
    pub fn new() -> Self {
        Self {
            fonts: BTreeMap::new(),
            fallback_latin: synthetic_latin_metrics(),
            fallback_cjk: synthetic_cjk_metrics(),
        }
    }

    /// A table containing [`SYNTHETIC_LATIN_FONT`] and
    /// [`SYNTHETIC_CJK_FONT`].
    pub fn synthetic() -> Self {
        let mut table = Self::new();
        table.insert(SYNTHETIC_LATIN_FONT, synthetic_latin_metrics());
        table.insert(SYNTHETIC_CJK_FONT, synthetic_cjk_metrics());
        table
    }

    /// Insert or replace a named family's metrics.
    pub fn insert(
        &mut self,
        family: impl Into<String>,
        metrics: FontMetrics,
    ) -> Option<FontMetrics> {
        self.fonts.insert(family.into(), metrics)
    }

    /// Look up a family's metrics by exact name.
    pub fn get(&self, family: &str) -> Option<&FontMetrics> {
        self.fonts.get(family)
    }

    /// Whether an exact family name is loaded.
    pub fn contains(&self, family: &str) -> bool {
        self.fonts.contains_key(family)
    }

    /// Loaded family names in deterministic byte order.
    pub fn family_names(&self) -> impl Iterator<Item = &str> {
        self.fonts.keys().map(String::as_str)
    }

    /// Built-in fallback metrics for a character class. `wide_cjk` selects the
    /// synthetic full-width metrics; otherwise synthetic Latin metrics apply.
    pub fn builtin_fallback(&self, wide_cjk: bool) -> &FontMetrics {
        if wide_cjk {
            &self.fallback_cjk
        } else {
            &self.fallback_latin
        }
    }

    /// Parse a deterministic metric-table text format:
    ///
    /// ```text
    /// # comment / blank lines ignored
    /// font Calibri units 1000 ascent 800 descent 200 gap 0 default 500
    /// glyph Calibri U+4E00 1000
    /// ```
    ///
    /// `font` declares a family with all five required key/value pairs
    /// (`units`, `ascent`, `descent`, `gap`, `default`) in any order, but no
    /// unknown or duplicate keys. `glyph` adds one character advance and must
    /// name an already-declared family; the character token is `U+XXXX`
    /// (1–6 hex digits). Errors carry the 1-based line number.
    pub fn parse(table_text: &str) -> Result<Self, FontTableError> {
        let mut table = Self::new();
        for (line_index, raw_line) in table_text.lines().enumerate() {
            let line_number = line_index + 1;
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let tokens: Vec<&str> = line.split_whitespace().collect();
            let Some(head) = tokens.first().copied() else {
                continue;
            };
            match head {
                "font" => parse_font_line(&mut table, &tokens, line_number)?,
                "glyph" => parse_glyph_line(&mut table, &tokens, line_number)?,
                other => {
                    return Err(FontTableError {
                        line: line_number,
                        detail: format!("unknown directive {other:?}"),
                    })
                }
            }
        }
        Ok(table)
    }
}

fn parse_font_line(
    table: &mut FontMetricsTable,
    tokens: &[&str],
    line: usize,
) -> Result<(), FontTableError> {
    if tokens.len() < 4 || !(tokens.len() - 2).is_multiple_of(2) {
        return Err(FontTableError {
            line,
            detail: "font directive needs a family and key/value pairs".to_string(),
        });
    }
    let family = tokens[1];
    if family.is_empty() {
        return Err(FontTableError {
            line,
            detail: "font family name is empty".to_string(),
        });
    }
    let mut units: Option<u32> = None;
    let mut ascent: Option<u32> = None;
    let mut descent: Option<u32> = None;
    let mut gap: Option<u32> = None;
    let mut default: Option<u32> = None;
    for pair in tokens[2..].as_chunks::<2>().0 {
        let key = pair[0];
        let value = pair[1];
        let parsed = parse_u32(value, line, key)?;
        let slot = match key {
            "units" => &mut units,
            "ascent" => &mut ascent,
            "descent" => &mut descent,
            "gap" => &mut gap,
            "default" => &mut default,
            other => {
                return Err(FontTableError {
                    line,
                    detail: format!("unknown font key {other:?}"),
                })
            }
        };
        if slot.replace(parsed).is_some() {
            return Err(FontTableError {
                line,
                detail: format!("duplicate font key {key:?}"),
            });
        }
    }
    let Some(units) = units else {
        return Err(FontTableError {
            line,
            detail: "font directive is missing key \"units\"".to_string(),
        });
    };
    let Some(ascent) = ascent else {
        return Err(FontTableError {
            line,
            detail: "font directive is missing key \"ascent\"".to_string(),
        });
    };
    let Some(descent) = descent else {
        return Err(FontTableError {
            line,
            detail: "font directive is missing key \"descent\"".to_string(),
        });
    };
    let Some(gap) = gap else {
        return Err(FontTableError {
            line,
            detail: "font directive is missing key \"gap\"".to_string(),
        });
    };
    let Some(default) = default else {
        return Err(FontTableError {
            line,
            detail: "font directive is missing key \"default\"".to_string(),
        });
    };
    if units == 0 {
        return Err(FontTableError {
            line,
            detail: "font units_per_em must be greater than zero".to_string(),
        });
    }
    table.insert(
        family.to_string(),
        FontMetrics {
            units_per_em: units,
            ascent,
            descent,
            line_gap: gap,
            default_advance: default,
            glyphs: BTreeMap::new(),
        },
    );
    Ok(())
}

fn parse_glyph_line(
    table: &mut FontMetricsTable,
    tokens: &[&str],
    line: usize,
) -> Result<(), FontTableError> {
    let [_, family, codepoint, advance] = tokens else {
        return Err(FontTableError {
            line,
            detail: "glyph directive is: glyph <family> U+<hex> <advance>".to_string(),
        });
    };
    let character = parse_codepoint(codepoint, line)?;
    let advance = parse_u32(advance, line, "advance")?;
    let Some(metrics) = table.fonts.get_mut(*family) else {
        return Err(FontTableError {
            line,
            detail: format!("glyph references undeclared font {family:?}"),
        });
    };
    metrics.glyphs.insert(character, advance);
    Ok(())
}

fn parse_u32(token: &str, line: usize, label: &str) -> Result<u32, FontTableError> {
    token.parse::<u32>().map_err(|_| FontTableError {
        line,
        detail: format!("{label} is not a valid unsigned integer: {token:?}"),
    })
}

fn parse_codepoint(token: &str, line: usize) -> Result<char, FontTableError> {
    let Some(hex) = token
        .strip_prefix("U+")
        .or_else(|| token.strip_prefix("u+"))
    else {
        return Err(FontTableError {
            line,
            detail: format!("codepoint must use U+HEX form: {token:?}"),
        });
    };
    if hex.is_empty() || hex.len() > 6 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(FontTableError {
            line,
            detail: format!("invalid codepoint token: {token:?}"),
        });
    }
    let value = u32::from_str_radix(hex, 16).map_err(|_| FontTableError {
        line,
        detail: format!("invalid codepoint token: {token:?}"),
    })?;
    char::from_u32(value).ok_or_else(|| FontTableError {
        line,
        detail: format!("codepoint U+{value:X} is not a Unicode scalar value"),
    })
}

/// Failure while parsing a metric-table text document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FontTableError {
    /// 1-based line number of the offending directive.
    pub line: usize,
    /// Human-readable explanation.
    pub detail: String,
}

impl fmt::Display for FontTableError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "invalid font metric table at line {}: {}",
            self.line, self.detail
        )
    }
}

impl std::error::Error for FontTableError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_metrics_are_fixed_and_distinct() {
        let latin = synthetic_latin_metrics();
        assert_eq!(latin.units_per_em, 1000);
        assert_eq!(latin.glyph_advance('A'), 500);
        assert_eq!(latin.glyph_advance('i'), 250);
        assert_eq!(latin.glyph_advance('W'), 800);
        assert_eq!(latin.glyph_advance(' '), 250);
        assert_eq!(latin.glyph_advance('中'), 500);

        let cjk = synthetic_cjk_metrics();
        assert_eq!(cjk.units_per_em, 1000);
        assert_eq!(cjk.glyph_advance('中'), 1000);
        assert_eq!(cjk.ascent, 880);
        assert_eq!(cjk.descent, 120);

        let table = FontMetricsTable::synthetic();
        assert!(table.contains(SYNTHETIC_LATIN_FONT));
        assert!(table.contains(SYNTHETIC_CJK_FONT));
        assert_eq!(table.family_names().count(), 2);
        assert_eq!(table.builtin_fallback(true).default_advance, 1000);
        assert_eq!(table.builtin_fallback(false).default_advance, 500);
    }

    #[test]
    fn metric_table_parses_fonts_and_glyphs() {
        let table = FontMetricsTable::parse(
            "# comment\n\
             \n\
             font Calibri units 1000 ascent 800 descent 200 gap 0 default 500\n\
             glyph Calibri U+0041 600\n\
             glyph Calibri u+4E2D 1000\n\
             font SimSun default 1000 units 2048 ascent 1638 descent 410 gap 0\n\
             glyph SimSun U+4E2D 2048\n",
        )
        .expect("valid metric table");
        let calibri = table.get("Calibri").expect("Calibri loaded");
        assert_eq!(calibri.glyph_advance('A'), 600);
        assert_eq!(calibri.glyph_advance('中'), 1000);
        assert_eq!(calibri.glyph_advance('Z'), 500);
        let simsun = table.get("SimSun").expect("SimSun loaded");
        assert_eq!(simsun.units_per_em, 2048);
        assert_eq!(simsun.glyph_advance('中'), 2048);
        assert_eq!(simsun.glyph_advance('A'), 1000);
    }

    #[test]
    fn metric_table_rejects_malformed_directives_with_line_numbers() {
        for (text, expected_line, needle) in [
            ("bogus", 1, "unknown directive"),
            (
                "font Calibri units 0 ascent 1 descent 1 gap 0 default 1",
                1,
                "greater than zero",
            ),
            (
                "font Calibri units 1000 ascent 1 descent 1 gap 0 default 1 default 2",
                1,
                "duplicate",
            ),
            (
                "font Calibri units 10 ascent 1 descent 1 gap 0",
                1,
                "missing key",
            ),
            ("glyph Calibri U+0041 500", 1, "undeclared"),
            (
                "font Calibri units 10 ascent 1 descent 1 gap 0 default 5\nglyph Calibri U+ZZ 5",
                2,
                "invalid codepoint",
            ),
            (
                "font Calibri units 10 ascent 1 descent 1 gap 0 default 5\nglyph Calibri U+D800 5",
                2,
                "not a Unicode scalar",
            ),
            (
                "font Calibri units x ascent 1 descent 1 gap 0 default 5",
                1,
                "unsigned integer",
            ),
            (
                "font Calibri units 10 ascent 1 descent 1 gap 0 wat 5",
                1,
                "unknown font key",
            ),
        ] {
            let error = FontMetricsTable::parse(text).expect_err("malformed table must fail");
            assert_eq!(error.line, expected_line, "{text:?}");
            assert!(error.detail.contains(needle), "{text:?}: {error}");
        }
    }

    #[test]
    fn zero_units_per_em_is_normalized_in_constructor() {
        let metrics = FontMetrics::new(0, 1, 1, 0, 1);
        assert_eq!(metrics.units_per_em, 1);
    }
}
