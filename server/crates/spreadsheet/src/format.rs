//! Explicitly supported cell-format vocabulary and built-in number formats.

/// One RGB colour. XLSX stores ARGB hex; alpha is not interpreted here and is
/// always written as `FF`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Rgb(pub [u8; 3]);

impl Rgb {
    /// Construct an RGB colour.
    pub const fn new(red: u8, green: u8, blue: u8) -> Self {
        Self([red, green, blue])
    }

    /// Parse `RRGGBB` or `AARRGGBB`; the last six hex digits are the colour.
    pub fn from_hex(text: &str) -> Option<Self> {
        if !matches!(text.len(), 6 | 8) || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        let hex = &text[text.len() - 6..];
        let mut channels = [0u8; 3];
        for (index, channel) in channels.iter_mut().enumerate() {
            let start = index * 2;
            *channel = u8::from_str_radix(hex.get(start..start + 2)?, 16).ok()?;
        }
        Some(Self(channels))
    }

    /// Render as an opaque ARGB value (`FFRRGGBB`).
    pub fn to_argb_hex(self) -> String {
        let [red, green, blue] = self.0;
        format!("FF{red:02X}{green:02X}{blue:02X}")
    }
}

/// Supported horizontal alignment values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HorizontalAlignment {
    /// Left aligned.
    Left,
    /// Centred.
    Center,
    /// Right aligned.
    Right,
    /// Justified.
    Justify,
    /// Centred across the selection.
    CenterContinuous,
    /// Distributed.
    Distributed,
    /// Filled across the selection.
    Fill,
}

impl HorizontalAlignment {
    /// XLSX attribute spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Left => "left",
            Self::Center => "center",
            Self::Right => "right",
            Self::Justify => "justify",
            Self::CenterContinuous => "centerContinuous",
            Self::Distributed => "distributed",
            Self::Fill => "fill",
        }
    }

    /// Parse an XLSX `horizontal` attribute.
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "left" => Some(Self::Left),
            "center" => Some(Self::Center),
            "right" => Some(Self::Right),
            "justify" => Some(Self::Justify),
            "centerContinuous" => Some(Self::CenterContinuous),
            "distributed" => Some(Self::Distributed),
            "fill" => Some(Self::Fill),
            _ => None,
        }
    }
}

/// Supported vertical alignment values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VerticalAlignment {
    /// Top aligned.
    Top,
    /// Centred.
    Center,
    /// Bottom aligned.
    Bottom,
    /// Justified.
    Justify,
    /// Distributed.
    Distributed,
}

impl VerticalAlignment {
    /// XLSX attribute spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Top => "top",
            Self::Center => "center",
            Self::Bottom => "bottom",
            Self::Justify => "justify",
            Self::Distributed => "distributed",
        }
    }

    /// Parse an XLSX `vertical` attribute.
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "top" => Some(Self::Top),
            "center" => Some(Self::Center),
            "bottom" => Some(Self::Bottom),
            "justify" => Some(Self::Justify),
            "distributed" => Some(Self::Distributed),
            _ => None,
        }
    }
}

/// A full format requested for a cell.
///
/// This is the *settable* vocabulary of the C01 slice: a number format plus
/// single-underline font attributes, a solid RGB fill and alignment. Existing
/// styles that use other XLSX formatting survive untouched by style index;
/// re-applying this struct intentionally describes only these attributes.
#[derive(Clone, Debug, PartialEq)]
pub struct CellFormat {
    /// Excel number format code; `General` is the default.
    pub number_format: String,
    /// Bold font.
    pub bold: bool,
    /// Italic font.
    pub italic: bool,
    /// Single underline.
    pub underline: bool,
    /// Font family name; `None` keeps the workbook default font family.
    pub font_name: Option<String>,
    /// Font size in points; `None` keeps the default font size.
    pub font_size: Option<f64>,
    /// Font colour RGB; `None` lets the default font colour apply.
    pub font_color: Option<Rgb>,
    /// Solid fill RGB; `None` leaves the cell unfilled.
    pub fill_color: Option<Rgb>,
    /// Horizontal alignment; `None` is the general alignment.
    pub horizontal: Option<HorizontalAlignment>,
    /// Vertical alignment; `None` is the default alignment.
    pub vertical: Option<VerticalAlignment>,
    /// Wrap text within the cell.
    pub wrap_text: bool,
}

impl Default for CellFormat {
    fn default() -> Self {
        Self {
            number_format: "General".to_owned(),
            bold: false,
            italic: false,
            underline: false,
            font_name: None,
            font_size: None,
            font_color: None,
            fill_color: None,
            horizontal: None,
            vertical: None,
            wrap_text: false,
        }
    }
}

impl CellFormat {
    /// The General format with no font, fill or alignment overrides.
    pub fn general() -> Self {
        Self::default()
    }

    /// A format consisting only of a number format code.
    pub fn number_format(code: impl Into<String>) -> Self {
        Self::default().with_number_format(code)
    }

    /// Replace the number format code.
    pub fn with_number_format(mut self, code: impl Into<String>) -> Self {
        self.number_format = code.into();
        self
    }

    /// Make the font bold.
    pub fn with_bold(mut self) -> Self {
        self.bold = true;
        self
    }

    /// Make the font italic.
    pub fn with_italic(mut self) -> Self {
        self.italic = true;
        self
    }

    /// Underline the font (single).
    pub fn with_underline(mut self) -> Self {
        self.underline = true;
        self
    }

    /// Set the font family name.
    pub fn with_font_name(mut self, name: impl Into<String>) -> Self {
        self.font_name = Some(name.into());
        self
    }

    /// Set the font size in points.
    pub fn with_font_size(mut self, size: f64) -> Self {
        self.font_size = Some(size);
        self
    }

    /// Set the font colour.
    pub fn with_font_color(mut self, color: Rgb) -> Self {
        self.font_color = Some(color);
        self
    }

    /// Set a solid fill colour.
    pub fn with_fill_color(mut self, color: Rgb) -> Self {
        self.fill_color = Some(color);
        self
    }

    /// Set horizontal alignment.
    pub fn with_horizontal(mut self, alignment: HorizontalAlignment) -> Self {
        self.horizontal = Some(alignment);
        self
    }

    /// Set vertical alignment.
    pub fn with_vertical(mut self, alignment: VerticalAlignment) -> Self {
        self.vertical = Some(alignment);
        self
    }

    /// Wrap text.
    pub fn with_wrap_text(mut self) -> Self {
        self.wrap_text = true;
        self
    }
}

/// Parsed font properties used for style resolution and safe reuse. Fonts
/// carrying properties this slice does not interpret are marked unmatchable so
/// appending a requested format never silently adopts strikethrough etc.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct FontDesc {
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
    pub name: Option<String>,
    pub size: Option<f64>,
    pub color: Option<Rgb>,
    pub matchable: bool,
}

/// Parsed fill properties. Only solid RGB fills participate in the view.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct FillDesc {
    pub solid_rgb: Option<Rgb>,
    pub matchable: bool,
}

/// Built-in number format codes for the ids the slice writes or classifies.
pub(crate) fn builtin_format_code(id: u32) -> Option<&'static str> {
    let code = match id {
        0 => "General",
        1 => "0",
        2 => "0.00",
        3 => "#,##0",
        4 => "#,##0.00",
        5 => "$#,##0_);($#,##0)",
        6 => "$#,##0_);[Red]($#,##0)",
        7 => "$#,##0.00_);($#,##0.00)",
        8 => "$#,##0.00_);[Red]($#,##0.00)",
        9 => "0%",
        10 => "0.00%",
        11 => "0.00E+00",
        12 => "# ?/?",
        13 => "# ??/??",
        14 => "mm-dd-yy",
        15 => "d-mmm-yy",
        16 => "d-mmm",
        17 => "mmm-yy",
        18 => "h:mm AM/PM",
        19 => "h:mm:ss AM/PM",
        20 => "h:mm",
        21 => "h:mm:ss",
        22 => "m/d/yy h:mm",
        27 => "[$-404]e/m/d",
        28 => "[$-404]e\"年\"m\"月\"d\"日\"",
        29 => "[$-404]e\"年\"m\"月\"d\"日\"",
        30 => "m/d/yy",
        31 => "yyyy\"年\"m\"月\"d\"日\"",
        32 => "h\"时\"mm\"分\"",
        33 => "h\"时\"mm\"分\"ss\"秒\"",
        34 => "上午/下午h\"时\"mm\"分\"",
        35 => "上午/下午h\"时\"mm\"分\"ss\"秒\"",
        36 => "[$-404]e/m/d",
        37 => "#,##0 ;(#,##0)",
        38 => "#,##0 ;[Red](#,##0)",
        39 => "#,##0.00;(#,##0.00)",
        40 => "#,##0.00;[Red](#,##0.00)",
        41 => "_(* #,##0_);_(* (#,##0);_(* \"-\"_);_(@_)",
        42 => "_($* #,##0_);_($* (#,##0);_($* \"-\"_);_(@_)",
        43 => "_(* #,##0.00_);_(* (#,##0.00);_(* \"-\"??_);_(@_)",
        44 => "_($* #,##0.00_);_($* (#,##0.00);_($* \"-\"??_);_(@_)",
        45 => "mm:ss",
        46 => "[h]:mm:ss",
        47 => "mmss.0",
        48 => "##0.0E+0",
        49 => "@",
        50 => "[$-404]e/m/d",
        51 => "[$-404]e\"年\"m\"月\"d\"日\"",
        52 => "yyyy\"年\"m\"月\"",
        53 => "m\"月\"d\"日\"",
        54 => "m\"月\"d\"日\"",
        55 => "上午/下午h\"时\"mm\"分\"",
        56 => "上午/下午h\"时\"mm\"分\"ss\"秒\"",
        57 => "yyyy\"年\"m\"月\"",
        58 => "m\"月\"d\"日\"",
        _ => return None,
    };
    Some(code)
}

/// True when a number format code displays a calendar date (with or without a
/// time component). Time-only formats such as `hh:mm` return `false`, so their
/// numeric values stay numbers instead of being misreported as dates.
pub fn is_date_format_code(code: &str) -> bool {
    let mut chars = code.chars().peekable();
    let mut after_hour = false;
    let mut pending_month = false;
    while let Some(character) = chars.next() {
        let field = match character.to_ascii_lowercase() {
            '"' => {
                // Quoted literal: `""` is an escaped quote inside it.
                loop {
                    match chars.next() {
                        Some('"') => {
                            if chars.peek() == Some(&'"') {
                                chars.next();
                            } else {
                                break;
                            }
                        }
                        Some(_) => {}
                        None => break,
                    }
                }
                continue;
            }
            '\\' | '_' | '*' => {
                // Escaped/ignored literal character.
                chars.next();
                continue;
            }
            '[' => {
                // Colour, condition, locale or elapsed-time section.
                let mut content = String::new();
                loop {
                    match chars.next() {
                        Some(']') => break,
                        Some(inner) => content.push(inner.to_ascii_lowercase()),
                        None => return pending_month,
                    }
                }
                match content.chars().next() {
                    Some(unit @ ('h' | 's')) if content.chars().all(|c| c == unit) => unit,
                    _ => continue,
                }
            }
            'y' | 'd' => return true,
            'a' if chars
                .clone()
                .take(4)
                .map(|c| c.to_ascii_lowercase())
                .eq("m/pm".chars()) =>
            {
                chars.nth(3);
                'a'
            }
            'm' => {
                let mut width = 1usize;
                while chars.next_if(|c| c.eq_ignore_ascii_case(&'m')).is_some() {
                    width += 1;
                }
                if width >= 3 {
                    return true;
                }
                'm'
            }
            field @ ('h' | 's' | ';') => field,
            _ => continue,
        };
        // Short m fields are minutes only after hours or before seconds.
        if pending_month && field != 's' {
            return true;
        }
        pending_month = field == 'm' && !after_hour;
        after_hour = field == 'h';
    }
    pending_month
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn date_format_classification_covers_dates_times_and_numbers() {
        for code in [
            "yyyy-mm-dd",
            "mm-dd-yy",
            "d-mmm-yy",
            "m/d/yy h:mm",
            "yyyy\"年\"m\"月\"d\"日\"",
            "mmmm",
        ] {
            assert!(is_date_format_code(code), "{code:?} must be a date format");
        }
        for code in [
            "General",
            "0",
            "0.00",
            "#,##0.00",
            "0.00%",
            "0.00E+00",
            "hh:mm",
            "h:mm:ss",
            "[h]:mm:ss",
            "mm:ss",
            "@",
            "0.00 \"days\"",
            "0.00\\d",
        ] {
            assert!(
                !is_date_format_code(code),
                "{code:?} must not be a date format"
            );
        }
    }

    #[test]
    fn month_names_remain_calendar_fields_alongside_time() {
        for code in ["mmm hh:mm", "MMMM h:mm AM/PM", "hh:mm Mmm"] {
            assert!(is_date_format_code(code), "{code}");
        }
        for code in [r#""mmm" hh:mm"#, r"\mmm:ss", "[h]:mm:ss", "mmss.0"] {
            assert!(!is_date_format_code(code), "{code}");
        }
    }

    #[test]
    fn short_month_fields_use_neighboring_time_fields_in_the_same_section() {
        for code in ["mm hh:mm", "m h:mm AM/PM", "hh:mm:ss mm", "mm;ss", "hh;mm"] {
            assert!(is_date_format_code(code), "{code}");
        }
        for code in ["h:mm AM/PM", "hh:mm:ss am/pm", "[hh]:mm", "mm:ss", "mmss.0"] {
            assert!(!is_date_format_code(code), "{code}");
        }
    }

    #[test]
    fn elapsed_hours_and_seconds_disambiguate_minutes_at_any_width() {
        for code in ["[hhh]:mm", "mm:[sss]", "[HhHH]:m", "m:[SsSs]", "mm:[ss]"] {
            assert!(!is_date_format_code(code), "{code}");
        }
        for code in ["[hhs]:mm", "mm:[ssh]", "mm:[sss", "[hhh]:mmm", "mm;[sss]"] {
            assert!(is_date_format_code(code), "{code}");
        }
    }

    #[test]
    fn rgb_hex_round_trip() {
        assert_eq!(Rgb::from_hex("FFEEEEEE"), Some(Rgb::new(0xEE, 0xEE, 0xEE)));
        assert_eq!(Rgb::from_hex("00FF00"), Some(Rgb::new(0, 255, 0)));
        assert_eq!(Rgb::from_hex("00FF0000"), Some(Rgb::new(255, 0, 0)));
        assert_eq!(Rgb::from_hex("xyz"), None);
        assert_eq!(Rgb::new(0x12, 0x34, 0xAB).to_argb_hex(), "FF1234AB");
    }

    #[test]
    fn rgb_rejects_non_hex_alpha_and_channels() {
        for text in ["€12345", "GG112233", "+10000", "FF00+100"] {
            assert_eq!(Rgb::from_hex(text), None, "{text:?}");
        }
        assert_eq!(Rgb::from_hex("ffaAbBcC"), Some(Rgb::new(0xaa, 0xbb, 0xcc)));
    }

    #[test]
    fn alignment_spellings_round_trip_and_unknown_values_are_rejected() {
        let horizontals = [
            (HorizontalAlignment::Left, "left"),
            (HorizontalAlignment::Center, "center"),
            (HorizontalAlignment::Right, "right"),
            (HorizontalAlignment::Justify, "justify"),
            (HorizontalAlignment::CenterContinuous, "centerContinuous"),
            (HorizontalAlignment::Distributed, "distributed"),
            (HorizontalAlignment::Fill, "fill"),
        ];
        for (value, spelling) in horizontals {
            assert_eq!(value.as_str(), spelling);
            assert_eq!(HorizontalAlignment::parse(spelling), Some(value));
        }
        assert_eq!(HorizontalAlignment::parse("centre"), None);
        assert_eq!(HorizontalAlignment::parse(""), None);

        let verticals = [
            (VerticalAlignment::Top, "top"),
            (VerticalAlignment::Center, "center"),
            (VerticalAlignment::Bottom, "bottom"),
            (VerticalAlignment::Justify, "justify"),
            (VerticalAlignment::Distributed, "distributed"),
        ];
        for (value, spelling) in verticals {
            assert_eq!(value.as_str(), spelling);
            assert_eq!(VerticalAlignment::parse(spelling), Some(value));
        }
        assert_eq!(VerticalAlignment::parse("middle"), None);
        assert_eq!(VerticalAlignment::parse(""), None);
    }

    #[test]
    fn builtin_format_codes_cover_every_mapped_id_and_reject_unknown_ids() {
        assert_eq!(builtin_format_code(0), Some("General"));
        assert_eq!(builtin_format_code(1), Some("0"));
        assert_eq!(builtin_format_code(2), Some("0.00"));
        assert_eq!(builtin_format_code(3), Some("#,##0"));
        assert_eq!(builtin_format_code(4), Some("#,##0.00"));
        assert_eq!(builtin_format_code(14), Some("mm-dd-yy"));
        assert_eq!(builtin_format_code(22), Some("m/d/yy h:mm"));
        assert_eq!(
            builtin_format_code(28),
            Some("[$-404]e\"年\"m\"月\"d\"日\"")
        );
        assert_eq!(
            builtin_format_code(29),
            Some("[$-404]e\"年\"m\"月\"d\"日\"")
        );
        assert_eq!(builtin_format_code(31), Some("yyyy\"年\"m\"月\"d\"日\""));
        assert_eq!(builtin_format_code(32), Some("h\"时\"mm\"分\""));
        assert_eq!(builtin_format_code(33), Some("h\"时\"mm\"分\"ss\"秒\""));
        assert_eq!(builtin_format_code(34), Some("上午/下午h\"时\"mm\"分\""));
        assert_eq!(
            builtin_format_code(35),
            Some("上午/下午h\"时\"mm\"分\"ss\"秒\"")
        );
        assert_eq!(builtin_format_code(50), Some("[$-404]e/m/d"));
        assert_eq!(
            builtin_format_code(51),
            Some("[$-404]e\"年\"m\"月\"d\"日\"")
        );
        assert_eq!(builtin_format_code(52), Some("yyyy\"年\"m\"月\""));
        assert_eq!(builtin_format_code(53), Some("m\"月\"d\"日\""));
        assert_eq!(builtin_format_code(54), Some("m\"月\"d\"日\""));
        assert_eq!(builtin_format_code(55), Some("上午/下午h\"时\"mm\"分\""));
        assert_eq!(
            builtin_format_code(56),
            Some("上午/下午h\"时\"mm\"分\"ss\"秒\"")
        );
        assert_eq!(builtin_format_code(57), Some("yyyy\"年\"m\"月\""));
        assert_eq!(builtin_format_code(58), Some("m\"月\"d\"日\""));
        for id in (0..=22u32).chain(27..=58) {
            assert!(
                builtin_format_code(id).is_some(),
                "id {id} should be a known built-in"
            );
        }
        for id in [23u32, 24, 25, 26, 59, 60, 163, 164, u32::MAX] {
            assert_eq!(builtin_format_code(id), None, "id {id} is unknown");
        }
    }

    #[test]
    fn date_format_classification_handles_quotes_escapes_and_brackets() {
        // Escaped double quote inside a quoted literal.
        assert!(is_date_format_code("\"a\"\"b\"yyyy"));
        assert!(!is_date_format_code("\"a\"\"b\""));
        // Unterminated quoted literal is consumed to the end.
        assert!(!is_date_format_code("\"unterminated"));
        // Escaped/ignored characters do not contribute tokens.
        assert!(!is_date_format_code("\\d0"));
        assert!(!is_date_format_code("_d0"));
        assert!(!is_date_format_code("*d0"));
        assert!(is_date_format_code("\\dyyyy"));
        // Bracket sections: elapsed time marks a time token; colour/condition
        // sections do not, so a month token can still classify as a date.
        assert!(!is_date_format_code("[h]"));
        assert!(!is_date_format_code("[mm]:ss"));
        assert!(!is_date_format_code("[ss]"));
        assert!(is_date_format_code("[Red]mm"));
        assert!(is_date_format_code("[]mm"));
        assert!(!is_date_format_code("[]"));
        // A date token wins over a time token, and time wins over month.
        assert!(is_date_format_code("yyyy hh:mm"));
        assert!(!is_date_format_code("[h]:mm:ss"));
    }
}
