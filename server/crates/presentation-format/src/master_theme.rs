//! Pure, deterministic PowerPoint slide master, theme and layout inheritance
//! engine for [#1032](https://github.com/setjoin/setjoin/issues/1032).
//!
//! The module is self-contained and has no database, runtime, network or
//! file-system dependency. It models the three-level PowerPoint cascade:
//!
//! 1. [`SlideMaster`] carries the theme reference, background, placeholders
//!    and default text styles;
//! 2. [`SlideLayout`] overrides the master background and placeholders;
//! 3. [`Slide`] and its [`SlideElement`]s carry explicit slide-level overrides.
//!
//! Resolution is computed from the live model on every call, so updating a
//! [`Theme`], replacing a master theme, or editing a master/layout property
//! propagates immediately to every inheriting slide while explicit
//! slide-level overrides stay intact. Broken layout, master or theme
//! references, unresolved placeholder bindings, mismatched placeholder kinds
//! and duplicate placeholder IDs always produce an explicit [`Diagnostic`];
//! the engine never silently falls back or corrupts inheritance.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub use crate::model::{ObjectId, PlaceholderKind, PlaceholderRef, SlideId};
use crate::theme_color_resolve::{apply_transforms, ColorTransform as DrawingTransform};

/// OOXML percentage transform values use thousandths of a percent:
/// `100_000` is 100%.
const MAX_TRANSFORM_VALUE: u32 = 100_000;

// ---------------------------------------------------------------------------
// Identities
// ---------------------------------------------------------------------------

/// Stable theme identity inside one [`InheritanceEngine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ThemeId(pub u32);

impl ThemeId {
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl fmt::Display for ThemeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// Stable slide-master identity inside one [`InheritanceEngine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MasterId(pub u32);

impl MasterId {
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl fmt::Display for MasterId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// Stable slide-layout identity inside one [`InheritanceEngine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LayoutId(pub u32);

impl LayoutId {
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl fmt::Display for LayoutId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// Placeholder identifier (`p:ph/@idx`) unique within one master or layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlaceholderId(pub u32);

impl PlaceholderId {
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl fmt::Display for PlaceholderId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

impl PlaceholderRef {
    /// Bind by `idx` only; the role is resolved from the layout placeholder.
    pub const fn by_idx(idx: u32) -> Self {
        Self {
            kind: None,
            idx: Some(idx),
        }
    }

    /// Bind by role only; the layout must expose exactly one placeholder of
    /// that role.
    pub const fn by_kind(kind: PlaceholderKind) -> Self {
        Self {
            kind: Some(kind),
            idx: None,
        }
    }

    /// Bind by both role and `idx`; the role must match the layout placeholder.
    pub const fn exact(kind: PlaceholderKind, idx: u32) -> Self {
        Self {
            kind: Some(kind),
            idx: Some(idx),
        }
    }
}

// ---------------------------------------------------------------------------
// Diagnostics
// ---------------------------------------------------------------------------

/// Machine-stable diagnostic codes for validation and resolution failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DiagnosticCode {
    UnknownTheme,
    UnknownMaster,
    UnknownLayout,
    UnknownSlide,
    UnknownElement,
    DuplicateTheme,
    DuplicateMaster,
    DuplicateLayout,
    DuplicateSlide,
    DuplicatePlaceholderId,
    DuplicateElementId,
    BrokenMasterTheme,
    BrokenLayoutMaster,
    BrokenSlideLayout,
    UnresolvedLayoutPlaceholder,
    UnresolvedPlaceholder,
    AmbiguousPlaceholderBinding,
    PlaceholderKindMismatch,
    MissingGeometry,
    InvalidGeometry,
    InvalidColor,
    InvalidFont,
    MissingFont,
    TextOverflow,
    InvalidTextStyle,
    InvalidTheme,
}

impl DiagnosticCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownTheme => "unknown-theme",
            Self::UnknownMaster => "unknown-master",
            Self::UnknownLayout => "unknown-layout",
            Self::UnknownSlide => "unknown-slide",
            Self::UnknownElement => "unknown-element",
            Self::DuplicateTheme => "duplicate-theme",
            Self::DuplicateMaster => "duplicate-master",
            Self::DuplicateLayout => "duplicate-layout",
            Self::DuplicateSlide => "duplicate-slide",
            Self::DuplicatePlaceholderId => "duplicate-placeholder-id",
            Self::DuplicateElementId => "duplicate-element-id",
            Self::BrokenMasterTheme => "broken-master-theme",
            Self::BrokenLayoutMaster => "broken-layout-master",
            Self::BrokenSlideLayout => "broken-slide-layout",
            Self::UnresolvedLayoutPlaceholder => "unresolved-layout-placeholder",
            Self::UnresolvedPlaceholder => "unresolved-placeholder",
            Self::AmbiguousPlaceholderBinding => "ambiguous-placeholder-binding",
            Self::PlaceholderKindMismatch => "placeholder-kind-mismatch",
            Self::MissingGeometry => "missing-geometry",
            Self::InvalidGeometry => "invalid-geometry",
            Self::InvalidColor => "invalid-color",
            Self::InvalidFont => "invalid-font",
            Self::MissingFont => "missing-font",
            Self::TextOverflow => "text-overflow",
            Self::InvalidTextStyle => "invalid-text-style",
            Self::InvalidTheme => "invalid-theme",
        }
    }
}

impl fmt::Display for DiagnosticCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Explicit, deterministic diagnostic. `detail` is diagnostic text for a
/// human or log, never an instruction.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Diagnostic {
    pub code: DiagnosticCode,
    pub detail: String,
}

impl Diagnostic {
    pub fn new(code: DiagnosticCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for Diagnostic {}

pub(crate) fn diag(code: DiagnosticCode, detail: impl Into<String>) -> Diagnostic {
    Diagnostic::new(code, detail)
}

fn finish_validation(mut diagnostics: Vec<Diagnostic>) -> Result<(), Vec<Diagnostic>> {
    diagnostics.sort();
    diagnostics.dedup();
    if diagnostics.is_empty() {
        Ok(())
    } else {
        Err(diagnostics)
    }
}

fn first_diagnostic(mut diagnostics: Vec<Diagnostic>) -> Result<(), Diagnostic> {
    diagnostics.sort();
    diagnostics.dedup();
    match diagnostics.into_iter().next() {
        Some(diagnostic) => Err(diagnostic),
        None => Ok(()),
    }
}

fn duplicate_placeholder_master_detail(master: MasterId, placeholder: PlaceholderId) -> String {
    format!("master {master} defines duplicate placeholder id {placeholder}")
}

fn duplicate_placeholder_layout_detail(layout: LayoutId, placeholder: PlaceholderId) -> String {
    format!("layout {layout} defines duplicate placeholder id {placeholder}")
}

fn broken_master_theme_diagnostic(master: MasterId, theme: ThemeId) -> Diagnostic {
    diag(
        DiagnosticCode::BrokenMasterTheme,
        format!("master {master} references missing theme {theme}"),
    )
}

fn broken_layout_master_diagnostic(layout: LayoutId, master: MasterId) -> Diagnostic {
    diag(
        DiagnosticCode::BrokenLayoutMaster,
        format!("layout {layout} references missing master {master}"),
    )
}

fn broken_slide_layout_diagnostic(slide: SlideId, layout: LayoutId) -> Diagnostic {
    diag(
        DiagnosticCode::BrokenSlideLayout,
        format!("slide {slide} references missing layout {layout}"),
    )
}

// ---------------------------------------------------------------------------
// Colors
// ---------------------------------------------------------------------------

/// RGB color without opacity, used by theme schemes and explicit color refs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RgbColor {
    pub red: u8,
    pub green: u8,
    pub blue: u8,
}

impl RgbColor {
    pub const BLACK: Self = Self::new(0, 0, 0);
    pub const WHITE: Self = Self::new(255, 255, 255);

    pub const fn new(red: u8, green: u8, blue: u8) -> Self {
        Self { red, green, blue }
    }

    /// Parse `RRGGBB` or `#RRGGBB` (ASCII hex, case-insensitive).
    pub fn parse_hex(raw: &str) -> Result<Self, Diagnostic> {
        let hex = raw.strip_prefix('#').unwrap_or(raw);
        let bytes = hex.as_bytes();
        if bytes.len() != 6 {
            return Err(diag(
                DiagnosticCode::InvalidColor,
                format!(
                    "invalid RGB hex color {raw:?}: expected exactly 6 hex digits, got {} bytes",
                    bytes.len()
                ),
            ));
        }
        let mut nibbles = [0_u8; 6];
        for (slot, byte) in nibbles.iter_mut().zip(bytes.iter().copied()) {
            match byte {
                b'0'..=b'9' => *slot = byte - b'0',
                b'a'..=b'f' => *slot = byte - b'a' + 10,
                b'A'..=b'F' => *slot = byte - b'A' + 10,
                _ => {
                    return Err(diag(
                        DiagnosticCode::InvalidColor,
                        format!(
                            "invalid RGB hex color {raw:?}: byte 0x{byte:02x} is not a hex digit"
                        ),
                    ));
                }
            }
        }
        Ok(Self::new(
            (nibbles[0] << 4) | nibbles[1],
            (nibbles[2] << 4) | nibbles[3],
            (nibbles[4] << 4) | nibbles[5],
        ))
    }

    /// Uppercase `RRGGBB` without a leading `#`.
    pub fn to_hex(self) -> String {
        format!("{:02X}{:02X}{:02X}", self.red, self.green, self.blue)
    }
}

impl fmt::Display for RgbColor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "#{}", self.to_hex())
    }
}

/// Fully resolved color with opacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResolvedColor {
    pub red: u8,
    pub green: u8,
    pub blue: u8,
    pub alpha: u8,
}

impl ResolvedColor {
    pub const fn new(red: u8, green: u8, blue: u8, alpha: u8) -> Self {
        Self {
            red,
            green,
            blue,
            alpha,
        }
    }

    pub const fn opaque(color: RgbColor) -> Self {
        Self::new(color.red, color.green, color.blue, 255)
    }

    pub const fn to_rgb(self) -> RgbColor {
        RgbColor::new(self.red, self.green, self.blue)
    }

    pub fn to_hex_rgb(self) -> String {
        self.to_rgb().to_hex()
    }

    pub const fn is_opaque(self) -> bool {
        self.alpha == 255
    }
}

impl From<RgbColor> for ResolvedColor {
    fn from(color: RgbColor) -> Self {
        Self::opaque(color)
    }
}

/// One ordered DrawingML color transform. Values are in thousandths of a
/// percent. Tint, shade and opacity are bounded by `0..=100_000`. HSL
/// percentages are signed and clamp the resulting component after each step.
///
/// Semantics follow ECMA-376 Part 1 DrawingML:
///
/// * `a:tint` (`Tint`): linear blend toward white. `100_000` leaves the base
///   color unchanged (100% of the input color) and `0` yields white.
/// * `a:shade` (`Shade`): linear scale toward black. `100_000` leaves the base
///   color unchanged and `0` yields black.
/// * `a:alpha` (`Alpha`): sets opacity directly to the specified percentage
///   (`0` transparent, `100_000` fully opaque), replacing earlier alpha rather
///   than scaling it.
/// * `a:alphaMod` (`AlphaMod`): multiplicatively scales the current opacity
///   (`0` transparent, `100_000` unchanged).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ColorTransform {
    /// Linear blend toward white (`0` = white, `100_000` = unchanged).
    Tint(u32),
    /// Linear scale toward black (`0` = black, `100_000` = unchanged).
    Shade(u32),
    /// Direct opacity (`0` = transparent, `100_000` = fully opaque). Mirrors
    /// ECMA-376 `a:alpha`.
    Alpha(u32),
    /// Multiplicative opacity scale (`0` = transparent, `100_000` = unchanged).
    /// Mirrors ECMA-376 `a:alphaMod`.
    AlphaMod(u32),
    /// Multiply HSL lightness by this percentage.
    LumMod(i32),
    /// Add this percentage to HSL lightness.
    LumOff(i32),
    /// Multiply HSL saturation by this percentage.
    SatMod(i32),
}

impl ColorTransform {
    /// Raw 32-bit representation. For signed HSL values use the variant's
    /// `i32` payload to read the percentage directly.
    pub const fn raw(self) -> u32 {
        match self {
            Self::Tint(value) | Self::Shade(value) | Self::Alpha(value) | Self::AlphaMod(value) => {
                value
            }
            Self::LumMod(value) | Self::LumOff(value) | Self::SatMod(value) => {
                value.cast_unsigned()
            }
        }
    }

    fn validate(self) -> Result<(), Diagnostic> {
        let (name, value) = match self {
            Self::Tint(value) => ("tint", value),
            Self::Shade(value) => ("shade", value),
            Self::Alpha(value) => ("alpha", value),
            Self::AlphaMod(value) => ("alphaMod", value),
            Self::LumMod(_) | Self::LumOff(_) | Self::SatMod(_) => return Ok(()),
        };
        if value > MAX_TRANSFORM_VALUE {
            Err(diag(
                DiagnosticCode::InvalidColor,
                format!("{name} color transform value {value} exceeds {MAX_TRANSFORM_VALUE}"),
            ))
        } else {
            Ok(())
        }
    }
}

/// Theme color slot name from the DrawingML color scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ThemeColorSlot {
    Dk1,
    Lt1,
    Dk2,
    Lt2,
    Accent1,
    Accent2,
    Accent3,
    Accent4,
    Accent5,
    Accent6,
    Hlink,
    FolHlink,
}

impl ThemeColorSlot {
    pub const ALL: [Self; 12] = [
        Self::Dk1,
        Self::Lt1,
        Self::Dk2,
        Self::Lt2,
        Self::Accent1,
        Self::Accent2,
        Self::Accent3,
        Self::Accent4,
        Self::Accent5,
        Self::Accent6,
        Self::Hlink,
        Self::FolHlink,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dk1 => "dk1",
            Self::Lt1 => "lt1",
            Self::Dk2 => "dk2",
            Self::Lt2 => "lt2",
            Self::Accent1 => "accent1",
            Self::Accent2 => "accent2",
            Self::Accent3 => "accent3",
            Self::Accent4 => "accent4",
            Self::Accent5 => "accent5",
            Self::Accent6 => "accent6",
            Self::Hlink => "hlink",
            Self::FolHlink => "folHlink",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Some(match raw {
            "dk1" => Self::Dk1,
            "lt1" => Self::Lt1,
            "dk2" => Self::Dk2,
            "lt2" => Self::Lt2,
            "accent1" => Self::Accent1,
            "accent2" => Self::Accent2,
            "accent3" => Self::Accent3,
            "accent4" => Self::Accent4,
            "accent5" => Self::Accent5,
            "accent6" => Self::Accent6,
            "hlink" => Self::Hlink,
            "folHlink" => Self::FolHlink,
            _ => return None,
        })
    }
}

impl fmt::Display for ThemeColorSlot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Base source for a [`ColorRef`]: a theme scheme slot or an explicit color.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ColorSource {
    Scheme(ThemeColorSlot),
    Rgb(RgbColor),
}

/// A theme-slot or explicit RGB color with ordered HSL, tint, shade and opacity
/// transforms. Resolution always uses the owning master's current theme.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColorRef {
    pub source: ColorSource,
    pub transforms: Vec<ColorTransform>,
}

impl ColorRef {
    pub fn scheme(slot: ThemeColorSlot) -> Self {
        Self {
            source: ColorSource::Scheme(slot),
            transforms: Vec::new(),
        }
    }

    pub fn from_rgb(color: RgbColor) -> Self {
        Self {
            source: ColorSource::Rgb(color),
            transforms: Vec::new(),
        }
    }

    pub fn rgb(red: u8, green: u8, blue: u8) -> Self {
        Self::from_rgb(RgbColor::new(red, green, blue))
    }

    pub fn with_transform(mut self, transform: ColorTransform) -> Self {
        self.transforms.push(transform);
        self
    }

    pub fn tint(self, value: u32) -> Self {
        self.with_transform(ColorTransform::Tint(value))
    }

    pub fn shade(self, value: u32) -> Self {
        self.with_transform(ColorTransform::Shade(value))
    }

    pub fn alpha(self, value: u32) -> Self {
        self.with_transform(ColorTransform::Alpha(value))
    }

    pub fn alpha_mod(self, value: u32) -> Self {
        self.with_transform(ColorTransform::AlphaMod(value))
    }
}

/// The twelve DrawingML theme color slots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColorScheme {
    pub dk1: RgbColor,
    pub lt1: RgbColor,
    pub dk2: RgbColor,
    pub lt2: RgbColor,
    pub accent1: RgbColor,
    pub accent2: RgbColor,
    pub accent3: RgbColor,
    pub accent4: RgbColor,
    pub accent5: RgbColor,
    pub accent6: RgbColor,
    pub hlink: RgbColor,
    pub fol_hlink: RgbColor,
}

impl ColorScheme {
    /// Build a scheme from twelve colors in [`ThemeColorSlot::ALL`] order:
    /// `dk1, lt1, dk2, lt2, accent1..accent6, hlink, folHlink`.
    pub fn from_array(slots: [RgbColor; 12]) -> Self {
        let [dk1, lt1, dk2, lt2, accent1, accent2, accent3, accent4, accent5, accent6, hlink, fol_hlink] =
            slots;
        Self {
            dk1,
            lt1,
            dk2,
            lt2,
            accent1,
            accent2,
            accent3,
            accent4,
            accent5,
            accent6,
            hlink,
            fol_hlink,
        }
    }

    /// Return the twelve slots in [`ThemeColorSlot::ALL`] order.
    pub fn to_array(&self) -> [RgbColor; 12] {
        ThemeColorSlot::ALL.map(|slot| self.get(slot))
    }

    pub const fn get(&self, slot: ThemeColorSlot) -> RgbColor {
        match slot {
            ThemeColorSlot::Dk1 => self.dk1,
            ThemeColorSlot::Lt1 => self.lt1,
            ThemeColorSlot::Dk2 => self.dk2,
            ThemeColorSlot::Lt2 => self.lt2,
            ThemeColorSlot::Accent1 => self.accent1,
            ThemeColorSlot::Accent2 => self.accent2,
            ThemeColorSlot::Accent3 => self.accent3,
            ThemeColorSlot::Accent4 => self.accent4,
            ThemeColorSlot::Accent5 => self.accent5,
            ThemeColorSlot::Accent6 => self.accent6,
            ThemeColorSlot::Hlink => self.hlink,
            ThemeColorSlot::FolHlink => self.fol_hlink,
        }
    }

    pub fn set(&mut self, slot: ThemeColorSlot, color: RgbColor) {
        match slot {
            ThemeColorSlot::Dk1 => self.dk1 = color,
            ThemeColorSlot::Lt1 => self.lt1 = color,
            ThemeColorSlot::Dk2 => self.dk2 = color,
            ThemeColorSlot::Lt2 => self.lt2 = color,
            ThemeColorSlot::Accent1 => self.accent1 = color,
            ThemeColorSlot::Accent2 => self.accent2 = color,
            ThemeColorSlot::Accent3 => self.accent3 = color,
            ThemeColorSlot::Accent4 => self.accent4 = color,
            ThemeColorSlot::Accent5 => self.accent5 = color,
            ThemeColorSlot::Accent6 => self.accent6 = color,
            ThemeColorSlot::Hlink => self.hlink = color,
            ThemeColorSlot::FolHlink => self.fol_hlink = color,
        }
    }
}

// ---------------------------------------------------------------------------
// Fonts
// ---------------------------------------------------------------------------

/// Script bucket for a font family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FontScript {
    Latin,
    EastAsian,
    ComplexScript,
}

impl FontScript {
    pub const ALL: [Self; 3] = [Self::Latin, Self::EastAsian, Self::ComplexScript];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Latin => "latin",
            Self::EastAsian => "ea",
            Self::ComplexScript => "cs",
        }
    }
}

/// Major (heading) or minor (body) font role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FontRole {
    Major,
    Minor,
}

impl FontRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Major => "major",
            Self::Minor => "minor",
        }
    }
}

/// Latin, East Asian and Complex Script families for one font role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FontSet {
    pub latin: String,
    pub east_asian: String,
    pub complex_script: String,
}

impl FontSet {
    pub fn new(
        latin: impl Into<String>,
        east_asian: impl Into<String>,
        complex_script: impl Into<String>,
    ) -> Self {
        Self {
            latin: latin.into(),
            east_asian: east_asian.into(),
            complex_script: complex_script.into(),
        }
    }

    pub fn family(&self, script: FontScript) -> &str {
        match script {
            FontScript::Latin => &self.latin,
            FontScript::EastAsian => &self.east_asian,
            FontScript::ComplexScript => &self.complex_script,
        }
    }

    pub fn family_mut(&mut self, script: FontScript) -> &mut String {
        match script {
            FontScript::Latin => &mut self.latin,
            FontScript::EastAsian => &mut self.east_asian,
            FontScript::ComplexScript => &mut self.complex_script,
        }
    }
}

/// Major and minor font sets of a theme.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FontScheme {
    pub major: FontSet,
    pub minor: FontSet,
}

impl FontScheme {
    pub fn new(major: FontSet, minor: FontSet) -> Self {
        Self { major, minor }
    }

    pub fn font_set(&self, role: FontRole) -> &FontSet {
        match role {
            FontRole::Major => &self.major,
            FontRole::Minor => &self.minor,
        }
    }

    pub fn font_set_mut(&mut self, role: FontRole) -> &mut FontSet {
        match role {
            FontRole::Major => &mut self.major,
            FontRole::Minor => &mut self.minor,
        }
    }

    pub fn family(&self, role: FontRole, script: FontScript) -> &str {
        self.font_set(role).family(script)
    }
}

/// A font chosen by a text style: a theme role or an explicit family name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FontChoice {
    Theme(FontRole),
    Named(String),
}

impl FontChoice {
    pub const fn major() -> Self {
        Self::Theme(FontRole::Major)
    }

    pub const fn minor() -> Self {
        Self::Theme(FontRole::Minor)
    }

    pub fn named(family: impl Into<String>) -> Self {
        Self::Named(family.into())
    }
}

/// Independent per-script font overrides. Each unset script continues to
/// inherit from the parent layout, master, master default style or theme.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FontOverride {
    pub latin: Option<FontChoice>,
    pub east_asian: Option<FontChoice>,
    pub complex_script: Option<FontChoice>,
}

impl FontOverride {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_latin(mut self, font: FontChoice) -> Self {
        self.latin = Some(font);
        self
    }

    pub fn with_east_asian(mut self, font: FontChoice) -> Self {
        self.east_asian = Some(font);
        self
    }

    pub fn with_complex_script(mut self, font: FontChoice) -> Self {
        self.complex_script = Some(font);
        self
    }

    pub fn get(&self, script: FontScript) -> Option<&FontChoice> {
        match script {
            FontScript::Latin => self.latin.as_ref(),
            FontScript::EastAsian => self.east_asian.as_ref(),
            FontScript::ComplexScript => self.complex_script.as_ref(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.latin.is_none() && self.east_asian.is_none() && self.complex_script.is_none()
    }
}

fn validate_text_identifier(kind: &str, value: &str, max_chars: usize) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("{kind} is empty"));
    }
    if value.trim() != value {
        return Err(format!("{kind} has leading or trailing whitespace"));
    }
    if value.chars().count() > max_chars {
        return Err(format!("{kind} exceeds {max_chars} characters"));
    }
    if value.chars().any(char::is_control) {
        return Err(format!("{kind} contains a control character"));
    }
    Ok(())
}

pub(crate) fn validate_font_family(family: &str) -> Result<(), String> {
    validate_text_identifier("font family", family, 128)
}

fn validate_named_font(family: &str) -> Result<(), Diagnostic> {
    validate_font_family(family).map_err(|detail| {
        diag(
            DiagnosticCode::InvalidFont,
            format!("named font family {family:?} is invalid: {detail}"),
        )
    })
}

/// Complete theme: color scheme plus major/minor font scheme.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Theme {
    pub id: ThemeId,
    pub name: String,
    pub color_scheme: ColorScheme,
    pub font_scheme: FontScheme,
}

impl Theme {
    pub fn new(
        id: ThemeId,
        name: impl Into<String>,
        color_scheme: ColorScheme,
        font_scheme: FontScheme,
    ) -> Self {
        Self {
            id,
            name: name.into(),
            color_scheme,
            font_scheme,
        }
    }

    /// Deterministic validation of theme name and every major/minor Latin,
    /// East Asian and Complex Script font family.
    pub fn validate(&self) -> Result<(), Vec<Diagnostic>> {
        let mut diagnostics = Vec::new();
        if let Err(detail) = validate_text_identifier("theme name", &self.name, 128) {
            diagnostics.push(diag(
                DiagnosticCode::InvalidTheme,
                format!("theme {}: {detail}", self.id),
            ));
        }
        for role in [FontRole::Major, FontRole::Minor] {
            for script in FontScript::ALL {
                let family = self.font_scheme.family(role, script);
                if let Err(detail) = validate_font_family(family) {
                    diagnostics.push(diag(
                        DiagnosticCode::InvalidFont,
                        format!(
                            "theme {} {} {} font family {family:?} is invalid: {detail}",
                            self.id,
                            role.as_str(),
                            script.as_str()
                        ),
                    ));
                }
            }
        }
        finish_validation(diagnostics)
    }

    /// Resolve a theme-slot or explicit RGB color and its ordered transforms.
    pub fn resolve_color(&self, color: &ColorRef) -> Result<ResolvedColor, Diagnostic> {
        let base = match color.source {
            ColorSource::Scheme(slot) => self.color_scheme.get(slot),
            ColorSource::Rgb(rgb) => rgb,
        };
        let mut resolved = ResolvedColor::opaque(base);
        let mut hsl = Vec::new();
        for &transform in &color.transforms {
            transform.validate()?;
            match transform {
                ColorTransform::LumMod(value) => hsl.push(DrawingTransform::LumMod(value)),
                ColorTransform::LumOff(value) => hsl.push(DrawingTransform::LumOff(value)),
                ColorTransform::SatMod(value) => hsl.push(DrawingTransform::SatMod(value)),
                ColorTransform::Alpha(value) => resolved.alpha = alpha_channel(value),
                ColorTransform::AlphaMod(value) => {
                    resolved.alpha = scale_channel(resolved.alpha, value);
                }
                ColorTransform::Tint(value) | ColorTransform::Shade(value) => {
                    if value == MAX_TRANSFORM_VALUE {
                        continue;
                    }
                    flush_hsl(&mut resolved, &mut hsl);
                    let blend = if matches!(transform, ColorTransform::Tint(_)) {
                        tint_channel
                    } else {
                        scale_channel
                    };
                    resolved.red = blend(resolved.red, value);
                    resolved.green = blend(resolved.green, value);
                    resolved.blue = blend(resolved.blue, value);
                }
            }
        }
        flush_hsl(&mut resolved, &mut hsl);
        Ok(resolved)
    }

    /// Resolve and validate one font role/script family from the theme.
    pub fn font_family(&self, role: FontRole, script: FontScript) -> Result<&str, Diagnostic> {
        let family = self.font_scheme.family(role, script);
        validate_font_family(family).map_err(|detail| {
            diag(
                DiagnosticCode::InvalidFont,
                format!(
                    "theme {} {} {} font family {family:?} is invalid: {detail}",
                    self.id,
                    role.as_str(),
                    script.as_str()
                ),
            )
        })?;
        Ok(family)
    }
}

// Keep consecutive HSL operations at full precision through opacity changes.
// Only a nonidentity byte blend or the final result needs rounded RGB.
fn flush_hsl(color: &mut ResolvedColor, transforms: &mut Vec<DrawingTransform>) {
    if !transforms.is_empty() {
        *color = ResolvedColor {
            alpha: color.alpha,
            ..apply_transforms(color.to_rgb(), transforms)
        };
        transforms.clear();
    }
}

/// ECMA-376 `a:tint`: `100_000` is unchanged and `0` is white.
fn tint_channel(channel: u8, value: u32) -> u8 {
    let base = u64::from(channel);
    let numerator = base * u64::from(value)
        + 255 * u64::from(MAX_TRANSFORM_VALUE - value)
        + u64::from(MAX_TRANSFORM_VALUE / 2);
    (numerator / u64::from(MAX_TRANSFORM_VALUE)) as u8
}

/// ECMA-376 `a:alpha`: sets opacity directly from a percentage.
fn alpha_channel(value: u32) -> u8 {
    let numerator = value * 255 + MAX_TRANSFORM_VALUE / 2;
    (numerator / MAX_TRANSFORM_VALUE) as u8
}

fn scale_channel(channel: u8, value: u32) -> u8 {
    let numerator = u32::from(channel) * value + MAX_TRANSFORM_VALUE / 2;
    (numerator / MAX_TRANSFORM_VALUE) as u8
}

// ---------------------------------------------------------------------------
// Text styles, backgrounds and geometry
// ---------------------------------------------------------------------------

/// Default text-style bucket selected by placeholder role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TextStyleSlot {
    Title,
    Body,
    Other,
}

impl TextStyleSlot {
    pub const ALL: [Self; 3] = [Self::Title, Self::Body, Self::Other];

    pub const fn for_placeholder(kind: PlaceholderKind) -> Self {
        match kind {
            PlaceholderKind::Title | PlaceholderKind::CenteredTitle => Self::Title,
            PlaceholderKind::Body | PlaceholderKind::Subtitle | PlaceholderKind::Object => {
                Self::Body
            }
            PlaceholderKind::Date
            | PlaceholderKind::Footer
            | PlaceholderKind::SlideNumber
            | PlaceholderKind::Header => Self::Other,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Title => "title",
            Self::Body => "body",
            Self::Other => "other",
        }
    }
}

/// Sparse text style; every field is an optional override.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TextStyle {
    pub color: Option<ColorRef>,
    /// Convenience override applied to all three scripts at this level. A
    /// per-script entry in [`TextStyle::font_overrides`] wins for its script.
    pub font: Option<FontChoice>,
    /// Independent Latin / East Asian / Complex Script overrides.
    pub font_overrides: FontOverride,
    pub bold: Option<bool>,
    pub italic: Option<bool>,
    pub size_hundredths_pt: Option<u32>,
}

impl TextStyle {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_color(mut self, color: ColorRef) -> Self {
        self.color = Some(color);
        self
    }

    pub fn with_font(mut self, font: FontChoice) -> Self {
        self.font = Some(font);
        self
    }

    pub fn with_font_overrides(mut self, overrides: FontOverride) -> Self {
        self.font_overrides = overrides;
        self
    }

    pub fn with_latin_font(mut self, font: FontChoice) -> Self {
        self.font_overrides.latin = Some(font);
        self
    }

    pub fn with_east_asian_font(mut self, font: FontChoice) -> Self {
        self.font_overrides.east_asian = Some(font);
        self
    }

    pub fn with_complex_script_font(mut self, font: FontChoice) -> Self {
        self.font_overrides.complex_script = Some(font);
        self
    }

    /// The font choice this style explicitly sets for `script`, preferring a
    /// per-script override over the all-script convenience field.
    pub fn font_for_script(&self, script: FontScript) -> Option<&FontChoice> {
        self.font_overrides.get(script).or(self.font.as_ref())
    }

    pub fn with_bold(mut self, bold: bool) -> Self {
        self.bold = Some(bold);
        self
    }

    pub fn with_italic(mut self, italic: bool) -> Self {
        self.italic = Some(italic);
        self
    }

    pub fn with_size_hundredths_pt(mut self, size: u32) -> Self {
        self.size_hundredths_pt = Some(size);
        self
    }
}

/// Master default text styles for title, body and other roles.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DefaultTextStyles {
    pub title: TextStyle,
    pub body: TextStyle,
    pub other: TextStyle,
}

impl DefaultTextStyles {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, slot: TextStyleSlot) -> &TextStyle {
        match slot {
            TextStyleSlot::Title => &self.title,
            TextStyleSlot::Body => &self.body,
            TextStyleSlot::Other => &self.other,
        }
    }

    pub fn get_mut(&mut self, slot: TextStyleSlot) -> &mut TextStyle {
        match slot {
            TextStyleSlot::Title => &mut self.title,
            TextStyleSlot::Body => &mut self.body,
            TextStyleSlot::Other => &mut self.other,
        }
    }
}

/// Solid background color reference. An `Option<Background>` of `None` means
/// inherit from the next level of the cascade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Background {
    pub color: ColorRef,
}

impl Background {
    pub fn solid(color: ColorRef) -> Self {
        Self { color }
    }
}

impl From<ColorRef> for Background {
    fn from(color: ColorRef) -> Self {
        Self::solid(color)
    }
}

/// Placeholder or shape geometry in EMUs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Geometry {
    pub x: i64,
    pub y: i64,
    pub width: i64,
    pub height: i64,
}

impl Geometry {
    pub const fn new(x: i64, y: i64, width: i64, height: i64) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    pub fn validate(&self) -> Result<(), Diagnostic> {
        if self.width < 0 || self.height < 0 {
            return Err(diag(
                DiagnosticCode::InvalidGeometry,
                format!(
                    "geometry width and height must be non-negative (got {}x{})",
                    self.width, self.height
                ),
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Master, layout and slide hierarchy
// ---------------------------------------------------------------------------

/// Placeholder defined by a slide master.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasterPlaceholder {
    pub id: PlaceholderId,
    pub kind: PlaceholderKind,
    pub geometry: Geometry,
    pub text_style: TextStyle,
    pub hidden: Option<bool>,
}

impl MasterPlaceholder {
    pub fn new(id: PlaceholderId, kind: PlaceholderKind, geometry: Geometry) -> Self {
        Self {
            id,
            kind,
            geometry,
            text_style: TextStyle::new(),
            hidden: None,
        }
    }

    pub fn with_text_style(mut self, text_style: TextStyle) -> Self {
        self.text_style = text_style;
        self
    }

    pub fn with_hidden(mut self, hidden: bool) -> Self {
        self.hidden = Some(hidden);
        self
    }
}

/// Placeholder defined by a layout. It must match a master placeholder with
/// the same [`PlaceholderId`] and [`PlaceholderKind`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutPlaceholder {
    pub id: PlaceholderId,
    pub kind: PlaceholderKind,
    pub geometry: Option<Geometry>,
    pub text_style: TextStyle,
    pub hidden: Option<bool>,
}

impl LayoutPlaceholder {
    pub fn new(id: PlaceholderId, kind: PlaceholderKind) -> Self {
        Self {
            id,
            kind,
            geometry: None,
            text_style: TextStyle::new(),
            hidden: None,
        }
    }

    pub fn with_geometry(mut self, geometry: Geometry) -> Self {
        self.geometry = Some(geometry);
        self
    }

    pub fn with_text_style(mut self, text_style: TextStyle) -> Self {
        self.text_style = text_style;
        self
    }

    pub fn with_hidden(mut self, hidden: bool) -> Self {
        self.hidden = Some(hidden);
        self
    }
}

/// Slide master root of one inheritance tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlideMaster {
    pub id: MasterId,
    pub name: String,
    pub theme: ThemeId,
    pub background: Option<Background>,
    pub placeholders: Vec<MasterPlaceholder>,
    pub default_text_styles: DefaultTextStyles,
}

impl SlideMaster {
    pub fn new(id: MasterId, name: impl Into<String>, theme: ThemeId) -> Self {
        Self {
            id,
            name: name.into(),
            theme,
            background: None,
            placeholders: Vec::new(),
            default_text_styles: DefaultTextStyles::new(),
        }
    }

    pub fn with_background(mut self, background: Background) -> Self {
        self.background = Some(background);
        self
    }

    pub fn with_placeholder(mut self, placeholder: MasterPlaceholder) -> Self {
        self.placeholders.push(placeholder);
        self
    }

    pub fn with_default_text_styles(mut self, styles: DefaultTextStyles) -> Self {
        self.default_text_styles = styles;
        self
    }
}

/// Slide layout child of one slide master.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlideLayout {
    pub id: LayoutId,
    pub name: String,
    pub master: MasterId,
    pub background: Option<Background>,
    pub placeholders: Vec<LayoutPlaceholder>,
}

impl SlideLayout {
    pub fn new(id: LayoutId, name: impl Into<String>, master: MasterId) -> Self {
        Self {
            id,
            name: name.into(),
            master,
            background: None,
            placeholders: Vec::new(),
        }
    }

    pub fn with_background(mut self, background: Background) -> Self {
        self.background = Some(background);
        self
    }

    pub fn with_placeholder(mut self, placeholder: LayoutPlaceholder) -> Self {
        self.placeholders.push(placeholder);
        self
    }
}

/// Shape or text box on a slide. `placeholder` binds it to a layout
/// placeholder; `text_style`, `geometry` and `hidden` are explicit
/// slide-level overrides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlideElement {
    pub id: ObjectId,
    pub name: String,
    pub placeholder: Option<PlaceholderRef>,
    pub geometry: Option<Geometry>,
    pub text_style: TextStyle,
    pub hidden: Option<bool>,
}

impl SlideElement {
    pub fn new(id: ObjectId, name: impl Into<String>) -> Self {
        Self {
            id,
            name: name.into(),
            placeholder: None,
            geometry: None,
            text_style: TextStyle::new(),
            hidden: None,
        }
    }

    pub fn with_placeholder(mut self, placeholder: PlaceholderRef) -> Self {
        self.placeholder = Some(placeholder);
        self
    }

    pub fn with_geometry(mut self, geometry: Geometry) -> Self {
        self.geometry = Some(geometry);
        self
    }

    pub fn with_text_style(mut self, text_style: TextStyle) -> Self {
        self.text_style = text_style;
        self
    }

    pub fn with_color(mut self, color: ColorRef) -> Self {
        self.text_style.color = Some(color);
        self
    }

    pub fn with_font(mut self, font: FontChoice) -> Self {
        self.text_style.font = Some(font);
        self
    }

    pub fn with_font_overrides(mut self, overrides: FontOverride) -> Self {
        self.text_style.font_overrides = overrides;
        self
    }

    pub fn with_latin_font(mut self, font: FontChoice) -> Self {
        self.text_style.font_overrides.latin = Some(font);
        self
    }

    pub fn with_east_asian_font(mut self, font: FontChoice) -> Self {
        self.text_style.font_overrides.east_asian = Some(font);
        self
    }

    pub fn with_complex_script_font(mut self, font: FontChoice) -> Self {
        self.text_style.font_overrides.complex_script = Some(font);
        self
    }

    pub fn with_hidden(mut self, hidden: bool) -> Self {
        self.hidden = Some(hidden);
        self
    }
}

/// Slide node in one inheritance tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slide {
    pub id: SlideId,
    pub name: String,
    pub layout: LayoutId,
    pub background: Option<Background>,
    pub hidden: bool,
    pub elements: Vec<SlideElement>,
}

impl Slide {
    pub fn new(id: SlideId, name: impl Into<String>, layout: LayoutId) -> Self {
        Self {
            id,
            name: name.into(),
            layout,
            background: None,
            hidden: false,
            elements: Vec::new(),
        }
    }

    pub fn with_background(mut self, background: Background) -> Self {
        self.background = Some(background);
        self
    }

    pub fn with_hidden(mut self, hidden: bool) -> Self {
        self.hidden = hidden;
        self
    }

    pub fn with_element(mut self, element: SlideElement) -> Self {
        self.elements.push(element);
        self
    }
}

// ---------------------------------------------------------------------------
// Resolved values
// ---------------------------------------------------------------------------

/// Which level of the cascade supplied an effective value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionSource {
    Slide,
    SlideElement,
    Layout,
    LayoutPlaceholder,
    Master,
    MasterPlaceholder,
    MasterDefaultStyle,
    ThemeDefault,
    Default,
}

impl ResolutionSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Slide => "slide",
            Self::SlideElement => "slide-element",
            Self::Layout => "layout",
            Self::LayoutPlaceholder => "layout-placeholder",
            Self::Master => "master",
            Self::MasterPlaceholder => "master-placeholder",
            Self::MasterDefaultStyle => "master-default-style",
            Self::ThemeDefault => "theme-default",
            Self::Default => "default",
        }
    }
}

/// Effective background after applying slide → layout → master → white.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedBackground {
    pub color: ResolvedColor,
    pub source: ResolutionSource,
}

/// Effective font family for one script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedFont {
    pub family: String,
    pub script: FontScript,
    pub source: ResolutionSource,
}

/// Effective font families for all three scripts after independent per-script
/// cascade resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedFontSet {
    pub latin: String,
    pub east_asian: String,
    pub complex_script: String,
}

impl ResolvedFontSet {
    pub fn family(&self, script: FontScript) -> &str {
        match script {
            FontScript::Latin => &self.latin,
            FontScript::EastAsian => &self.east_asian,
            FontScript::ComplexScript => &self.complex_script,
        }
    }
}

/// Per-script provenance for a resolved font set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FontSources {
    pub latin: ResolutionSource,
    pub east_asian: ResolutionSource,
    pub complex_script: ResolutionSource,
}

impl FontSources {
    pub const fn get(self, script: FontScript) -> ResolutionSource {
        match script {
            FontScript::Latin => self.latin,
            FontScript::EastAsian => self.east_asian,
            FontScript::ComplexScript => self.complex_script,
        }
    }

    pub const fn uniform(source: ResolutionSource) -> Self {
        Self {
            latin: source,
            east_asian: source,
            complex_script: source,
        }
    }
}

/// Effective geometry with its provenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedGeometry {
    pub geometry: Geometry,
    pub source: ResolutionSource,
}

/// Effective element visibility with its provenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedVisibility {
    pub visible: bool,
    pub source: ResolutionSource,
}

/// Complete effective resolution for one slide element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedElement {
    pub slide: SlideId,
    pub element: ObjectId,
    pub placeholder: Option<PlaceholderId>,
    pub color: ResolvedColor,
    pub color_source: ResolutionSource,
    pub fonts: ResolvedFontSet,
    /// Source for the Latin script, kept for compatibility with the original
    /// single-source API. Use `font_sources` for per-script provenance.
    pub font_source: ResolutionSource,
    /// Per-script provenance for the independent font cascade.
    pub font_sources: FontSources,
    pub geometry: Geometry,
    pub geometry_source: ResolutionSource,
    pub visible: bool,
    pub visibility_source: ResolutionSource,
    pub bold: bool,
    pub bold_source: ResolutionSource,
    pub italic: bool,
    pub italic_source: ResolutionSource,
    pub size_hundredths_pt: Option<u32>,
    pub size_source: ResolutionSource,
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

/// Deterministic store and resolver for themes, masters, layouts and slides.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InheritanceEngine {
    themes: BTreeMap<ThemeId, Theme>,
    masters: BTreeMap<MasterId, SlideMaster>,
    layouts: BTreeMap<LayoutId, SlideLayout>,
    slides: BTreeMap<SlideId, Slide>,
}

struct SlideChain<'a> {
    slide: &'a Slide,
    layout: &'a SlideLayout,
    master: &'a SlideMaster,
    theme: &'a Theme,
}

struct ElementContext<'a> {
    chain: SlideChain<'a>,
    element: &'a SlideElement,
    layout_placeholder: Option<&'a LayoutPlaceholder>,
    master_placeholder: Option<&'a MasterPlaceholder>,
}

impl InheritanceEngine {
    pub fn new() -> Self {
        Self::default()
    }

    // -- Maps and insertions -------------------------------------------------

    pub fn theme(&self, id: ThemeId) -> Option<&Theme> {
        self.themes.get(&id)
    }

    pub fn theme_mut(&mut self, id: ThemeId) -> Option<&mut Theme> {
        self.themes.get_mut(&id)
    }

    pub fn master(&self, id: MasterId) -> Option<&SlideMaster> {
        self.masters.get(&id)
    }

    pub fn master_mut(&mut self, id: MasterId) -> Option<&mut SlideMaster> {
        self.masters.get_mut(&id)
    }

    pub fn layout(&self, id: LayoutId) -> Option<&SlideLayout> {
        self.layouts.get(&id)
    }

    pub fn layout_mut(&mut self, id: LayoutId) -> Option<&mut SlideLayout> {
        self.layouts.get_mut(&id)
    }

    pub fn slide(&self, id: SlideId) -> Option<&Slide> {
        self.slides.get(&id)
    }

    pub fn slide_mut(&mut self, id: SlideId) -> Option<&mut Slide> {
        self.slides.get_mut(&id)
    }

    pub fn insert_theme(&mut self, theme: Theme) -> Result<(), Diagnostic> {
        if self.themes.contains_key(&theme.id) {
            return Err(diag(
                DiagnosticCode::DuplicateTheme,
                format!("theme {} already exists", theme.id),
            ));
        }
        if let Err(diagnostics) = theme.validate() {
            return first_diagnostic(diagnostics);
        }
        self.themes.insert(theme.id, theme);
        Ok(())
    }

    pub fn insert_master(&mut self, master: SlideMaster) -> Result<(), Diagnostic> {
        if self.masters.contains_key(&master.id) {
            return Err(diag(
                DiagnosticCode::DuplicateMaster,
                format!("master {} already exists", master.id),
            ));
        }
        let mut diagnostics = validate_master_definition(&master);
        if !self.themes.contains_key(&master.theme) {
            diagnostics.push(broken_master_theme_diagnostic(master.id, master.theme));
        }
        first_diagnostic(diagnostics)?;
        self.masters.insert(master.id, master);
        Ok(())
    }

    pub fn insert_layout(&mut self, layout: SlideLayout) -> Result<(), Diagnostic> {
        if self.layouts.contains_key(&layout.id) {
            return Err(diag(
                DiagnosticCode::DuplicateLayout,
                format!("layout {} already exists", layout.id),
            ));
        }
        let master = self.masters.get(&layout.master);
        let mut diagnostics = validate_layout_definition(&layout, master);
        if master.is_none() {
            diagnostics.push(broken_layout_master_diagnostic(layout.id, layout.master));
        }
        first_diagnostic(diagnostics)?;
        self.layouts.insert(layout.id, layout);
        Ok(())
    }

    pub fn insert_slide(&mut self, slide: Slide) -> Result<(), Diagnostic> {
        if self.slides.contains_key(&slide.id) {
            return Err(diag(
                DiagnosticCode::DuplicateSlide,
                format!("slide {} already exists", slide.id),
            ));
        }
        let layout = self.layouts.get(&slide.layout);
        let mut diagnostics = validate_slide_definition(&slide, layout);
        if layout.is_none() {
            diagnostics.push(broken_slide_layout_diagnostic(slide.id, slide.layout));
        }
        first_diagnostic(diagnostics)?;
        self.slides.insert(slide.id, slide);
        Ok(())
    }

    // -- Mutation API --------------------------------------------------------

    /// Replace an existing theme; every master referencing it inherits the
    /// new colors and fonts immediately.
    pub fn replace_theme(&mut self, theme: Theme) -> Result<(), Diagnostic> {
        if !self.themes.contains_key(&theme.id) {
            return Err(diag(
                DiagnosticCode::UnknownTheme,
                format!("theme {} does not exist", theme.id),
            ));
        }
        if let Err(diagnostics) = theme.validate() {
            return first_diagnostic(diagnostics);
        }
        self.themes.insert(theme.id, theme);
        Ok(())
    }

    /// Point a master at another existing theme, swapping all inherited theme
    /// colors and fonts for that master's subtree.
    pub fn set_master_theme(
        &mut self,
        master_id: MasterId,
        theme_id: ThemeId,
    ) -> Result<(), Diagnostic> {
        if !self.themes.contains_key(&theme_id) {
            return Err(diag(
                DiagnosticCode::UnknownTheme,
                format!("theme {theme_id} does not exist"),
            ));
        }
        let master = self.masters.get_mut(&master_id).ok_or_else(|| {
            diag(
                DiagnosticCode::UnknownMaster,
                format!("master {master_id} does not exist"),
            )
        })?;
        master.theme = theme_id;
        Ok(())
    }

    pub fn set_theme_color(
        &mut self,
        theme_id: ThemeId,
        slot: ThemeColorSlot,
        color: RgbColor,
    ) -> Result<(), Diagnostic> {
        let theme = self.themes.get_mut(&theme_id).ok_or_else(|| {
            diag(
                DiagnosticCode::UnknownTheme,
                format!("theme {theme_id} does not exist"),
            )
        })?;
        theme.color_scheme.set(slot, color);
        Ok(())
    }

    pub fn set_theme_font_family(
        &mut self,
        theme_id: ThemeId,
        role: FontRole,
        script: FontScript,
        family: impl Into<String>,
    ) -> Result<(), Diagnostic> {
        let family = family.into();
        validate_font_family(&family).map_err(|detail| {
            diag(
                DiagnosticCode::InvalidFont,
                format!(
                    "theme {theme_id} {} {} font family {family:?} is invalid: {detail}",
                    role.as_str(),
                    script.as_str()
                ),
            )
        })?;
        let theme = self.themes.get_mut(&theme_id).ok_or_else(|| {
            diag(
                DiagnosticCode::UnknownTheme,
                format!("theme {theme_id} does not exist"),
            )
        })?;
        *theme.font_scheme.font_set_mut(role).family_mut(script) = family;
        Ok(())
    }

    pub fn set_master_background(
        &mut self,
        master_id: MasterId,
        background: Option<Background>,
    ) -> Result<(), Diagnostic> {
        validate_optional_background(background.as_ref(), "master")?;
        let master = self.masters.get_mut(&master_id).ok_or_else(|| {
            diag(
                DiagnosticCode::UnknownMaster,
                format!("master {master_id} does not exist"),
            )
        })?;
        master.background = background;
        Ok(())
    }

    pub fn set_layout_background(
        &mut self,
        layout_id: LayoutId,
        background: Option<Background>,
    ) -> Result<(), Diagnostic> {
        validate_optional_background(background.as_ref(), "layout")?;
        let layout = self.layouts.get_mut(&layout_id).ok_or_else(|| {
            diag(
                DiagnosticCode::UnknownLayout,
                format!("layout {layout_id} does not exist"),
            )
        })?;
        layout.background = background;
        Ok(())
    }

    pub fn set_slide_background(
        &mut self,
        slide_id: SlideId,
        background: Option<Background>,
    ) -> Result<(), Diagnostic> {
        validate_optional_background(background.as_ref(), "slide")?;
        let slide = self.slides.get_mut(&slide_id).ok_or_else(|| {
            diag(
                DiagnosticCode::UnknownSlide,
                format!("slide {slide_id} does not exist"),
            )
        })?;
        slide.background = background;
        Ok(())
    }

    pub fn set_slide_hidden(&mut self, slide_id: SlideId, hidden: bool) -> Result<(), Diagnostic> {
        let slide = self.slides.get_mut(&slide_id).ok_or_else(|| {
            diag(
                DiagnosticCode::UnknownSlide,
                format!("slide {slide_id} does not exist"),
            )
        })?;
        slide.hidden = hidden;
        Ok(())
    }

    // -- Validation ----------------------------------------------------------

    /// Deterministic validation of the whole model. Diagnostics are sorted and
    /// deduplicated; an empty result means every reference and placeholder
    /// cascade resolves.
    pub fn validate(&self) -> Result<(), Vec<Diagnostic>> {
        let mut diagnostics = Vec::new();
        for theme in self.themes.values() {
            if let Err(mut theme_diagnostics) = theme.validate() {
                diagnostics.append(&mut theme_diagnostics);
            }
        }
        for master in self.masters.values() {
            diagnostics.extend(validate_master_definition(master));
            if !self.themes.contains_key(&master.theme) {
                diagnostics.push(broken_master_theme_diagnostic(master.id, master.theme));
            }
        }
        for layout in self.layouts.values() {
            diagnostics.extend(validate_layout_definition(
                layout,
                self.masters.get(&layout.master),
            ));
            if !self.masters.contains_key(&layout.master) {
                diagnostics.push(broken_layout_master_diagnostic(layout.id, layout.master));
            }
        }
        for slide in self.slides.values() {
            diagnostics.extend(validate_slide_definition(
                slide,
                self.layouts.get(&slide.layout),
            ));
            if !self.layouts.contains_key(&slide.layout) {
                diagnostics.push(broken_slide_layout_diagnostic(slide.id, slide.layout));
            }
        }
        finish_validation(diagnostics)
    }

    // -- Resolution API ------------------------------------------------------

    /// Resolve the effective color of a slide element.
    pub fn resolve_color(
        &self,
        slide: SlideId,
        element: ObjectId,
    ) -> Result<ResolvedColor, Diagnostic> {
        let context = self.element_context(slide, element)?;
        let (color, _) = resolve_color_chain(&context)?;
        Ok(color)
    }

    /// Resolve the effective font family for one script.
    pub fn resolve_font(
        &self,
        slide: SlideId,
        element: ObjectId,
        script: FontScript,
    ) -> Result<ResolvedFont, Diagnostic> {
        let context = self.element_context(slide, element)?;
        let (choice, source) = resolve_font_chain(&context, script);
        let family = resolve_font_family(context.chain.theme, &choice, script)?;
        Ok(ResolvedFont {
            family,
            script,
            source,
        })
    }

    /// Resolve the effective slide background (slide → layout → master →
    /// opaque white).
    pub fn resolve_background(&self, slide_id: SlideId) -> Result<ResolvedBackground, Diagnostic> {
        let chain = self.slide_chain(slide_id)?;
        if let Some(background) = &chain.slide.background {
            return Ok(ResolvedBackground {
                color: chain.theme.resolve_color(&background.color)?,
                source: ResolutionSource::Slide,
            });
        }
        if let Some(background) = &chain.layout.background {
            return Ok(ResolvedBackground {
                color: chain.theme.resolve_color(&background.color)?,
                source: ResolutionSource::Layout,
            });
        }
        if let Some(background) = &chain.master.background {
            return Ok(ResolvedBackground {
                color: chain.theme.resolve_color(&background.color)?,
                source: ResolutionSource::Master,
            });
        }
        Ok(ResolvedBackground {
            color: ResolvedColor::opaque(RgbColor::WHITE),
            source: ResolutionSource::Default,
        })
    }

    /// Resolve effective geometry for a slide element. Placeholder-bound
    /// elements inherit slide element → layout placeholder → master
    /// placeholder geometry; ordinary elements require explicit geometry.
    pub fn resolve_geometry(
        &self,
        slide: SlideId,
        element: ObjectId,
    ) -> Result<ResolvedGeometry, Diagnostic> {
        let context = self.element_context(slide, element)?;
        resolve_geometry_chain(&context, slide, element)
    }

    /// Explicit alias for placeholder geometry resolution.
    pub fn resolve_placeholder_geometry(
        &self,
        slide: SlideId,
        element: ObjectId,
    ) -> Result<ResolvedGeometry, Diagnostic> {
        self.resolve_geometry(slide, element)
    }

    /// Resolve effective visibility for one slide element, taking the slide's
    /// own hidden flag into account.
    pub fn resolve_visibility(
        &self,
        slide: SlideId,
        element: ObjectId,
    ) -> Result<ResolvedVisibility, Diagnostic> {
        let context = self.element_context(slide, element)?;
        Ok(resolve_visibility_chain(&context))
    }

    /// Resolve every effective property of one slide element in one pass.
    pub fn resolve_element(
        &self,
        slide: SlideId,
        element: ObjectId,
    ) -> Result<ResolvedElement, Diagnostic> {
        let context = self.element_context(slide, element)?;
        let (color, color_source) = resolve_color_chain(&context)?;
        let (fonts, font_sources) = resolve_font_set(context.chain.theme, &context)?;
        let geometry = resolve_geometry_chain(&context, slide, element)?;
        let visibility = resolve_visibility_chain(&context);
        let slot = context.style_slot();
        let default_style = context.chain.master.default_text_styles.get(slot);
        let (bold, bold_source) = cascade_bool(
            context.element.text_style.bold,
            context
                .layout_placeholder
                .and_then(|placeholder| placeholder.text_style.bold),
            context
                .master_placeholder
                .and_then(|placeholder| placeholder.text_style.bold),
            default_style.bold,
            false,
        );
        let (italic, italic_source) = cascade_bool(
            context.element.text_style.italic,
            context
                .layout_placeholder
                .and_then(|placeholder| placeholder.text_style.italic),
            context
                .master_placeholder
                .and_then(|placeholder| placeholder.text_style.italic),
            default_style.italic,
            false,
        );
        let (size_hundredths_pt, size_source) = cascade_size(
            context.element.text_style.size_hundredths_pt,
            context
                .layout_placeholder
                .and_then(|placeholder| placeholder.text_style.size_hundredths_pt),
            context
                .master_placeholder
                .and_then(|placeholder| placeholder.text_style.size_hundredths_pt),
            default_style.size_hundredths_pt,
        );
        Ok(ResolvedElement {
            slide,
            element,
            placeholder: context.layout_placeholder.map(|placeholder| placeholder.id),
            color,
            color_source,
            fonts,
            font_source: font_sources.latin,
            font_sources,
            geometry: geometry.geometry,
            geometry_source: geometry.source,
            visible: visibility.visible,
            visibility_source: visibility.source,
            bold,
            bold_source,
            italic,
            italic_source,
            size_hundredths_pt,
            size_source,
        })
    }

    // -- Context resolution --------------------------------------------------

    fn slide_chain(&self, slide_id: SlideId) -> Result<SlideChain<'_>, Diagnostic> {
        let slide = self.slides.get(&slide_id).ok_or_else(|| {
            diag(
                DiagnosticCode::UnknownSlide,
                format!("slide {slide_id} does not exist"),
            )
        })?;
        let layout = self
            .layouts
            .get(&slide.layout)
            .ok_or_else(|| broken_slide_layout_diagnostic(slide_id, slide.layout))?;
        let master = self
            .masters
            .get(&layout.master)
            .ok_or_else(|| broken_layout_master_diagnostic(layout.id, layout.master))?;
        let theme = self
            .themes
            .get(&master.theme)
            .ok_or_else(|| broken_master_theme_diagnostic(master.id, master.theme))?;
        Ok(SlideChain {
            slide,
            layout,
            master,
            theme,
        })
    }

    fn element_context(
        &self,
        slide_id: SlideId,
        element_id: ObjectId,
    ) -> Result<ElementContext<'_>, Diagnostic> {
        let chain = self.slide_chain(slide_id)?;
        let mut matches = chain
            .slide
            .elements
            .iter()
            .filter(|candidate| candidate.id == element_id);
        let element = matches.next().ok_or_else(|| {
            diag(
                DiagnosticCode::UnknownElement,
                format!("slide {slide_id} has no element {element_id}"),
            )
        })?;
        if matches.next().is_some() {
            return Err(diag(
                DiagnosticCode::DuplicateElementId,
                format!("slide {slide_id} defines duplicate element id {element_id}"),
            ));
        }
        let (layout_placeholder, master_placeholder) = match element.placeholder {
            Some(reference) => {
                let layout_placeholder = resolve_layout_placeholder_binding(
                    chain.layout,
                    slide_id,
                    element_id,
                    reference,
                )?;
                let master_placeholder =
                    find_master_placeholder(chain.master, chain.layout.id, layout_placeholder)?;
                (Some(layout_placeholder), Some(master_placeholder))
            }
            None => (None, None),
        };
        Ok(ElementContext {
            chain,
            element,
            layout_placeholder,
            master_placeholder,
        })
    }
}

impl ElementContext<'_> {
    fn style_slot(&self) -> TextStyleSlot {
        match self.layout_placeholder {
            Some(placeholder) => TextStyleSlot::for_placeholder(placeholder.kind),
            None => TextStyleSlot::Other,
        }
    }
}

// ---------------------------------------------------------------------------
// Cascade helpers
// ---------------------------------------------------------------------------

fn resolve_color_chain(
    context: &ElementContext<'_>,
) -> Result<(ResolvedColor, ResolutionSource), Diagnostic> {
    let candidate = context
        .element
        .text_style
        .color
        .as_ref()
        .map(|color| (color, ResolutionSource::SlideElement))
        .or_else(|| {
            context
                .layout_placeholder
                .and_then(|placeholder| placeholder.text_style.color.as_ref())
                .map(|color| (color, ResolutionSource::LayoutPlaceholder))
        })
        .or_else(|| {
            context
                .master_placeholder
                .and_then(|placeholder| placeholder.text_style.color.as_ref())
                .map(|color| (color, ResolutionSource::MasterPlaceholder))
        })
        .or_else(|| {
            context
                .chain
                .master
                .default_text_styles
                .get(context.style_slot())
                .color
                .as_ref()
                .map(|color| (color, ResolutionSource::MasterDefaultStyle))
        });
    match candidate {
        Some((color, source)) => Ok((context.chain.theme.resolve_color(color)?, source)),
        None => Ok((
            context
                .chain
                .theme
                .resolve_color(&ColorRef::scheme(ThemeColorSlot::Dk1))?,
            ResolutionSource::ThemeDefault,
        )),
    }
}

fn resolve_font_chain(
    context: &ElementContext<'_>,
    script: FontScript,
) -> (FontChoice, ResolutionSource) {
    let candidate = context
        .element
        .text_style
        .font_for_script(script)
        .cloned()
        .map(|font| (font, ResolutionSource::SlideElement))
        .or_else(|| {
            context
                .layout_placeholder
                .and_then(|placeholder| placeholder.text_style.font_for_script(script).cloned())
                .map(|font| (font, ResolutionSource::LayoutPlaceholder))
        })
        .or_else(|| {
            context
                .master_placeholder
                .and_then(|placeholder| placeholder.text_style.font_for_script(script).cloned())
                .map(|font| (font, ResolutionSource::MasterPlaceholder))
        })
        .or_else(|| {
            context
                .chain
                .master
                .default_text_styles
                .get(context.style_slot())
                .font_for_script(script)
                .cloned()
                .map(|font| (font, ResolutionSource::MasterDefaultStyle))
        });
    match candidate {
        Some(candidate) => candidate,
        None => {
            let role = match context
                .layout_placeholder
                .map(|placeholder| placeholder.kind)
            {
                Some(PlaceholderKind::Title | PlaceholderKind::CenteredTitle) => FontRole::Major,
                _ => FontRole::Minor,
            };
            (FontChoice::Theme(role), ResolutionSource::ThemeDefault)
        }
    }
}

fn resolve_font_family(
    theme: &Theme,
    choice: &FontChoice,
    script: FontScript,
) -> Result<String, Diagnostic> {
    match choice {
        FontChoice::Theme(role) => Ok(theme.font_family(*role, script)?.to_owned()),
        FontChoice::Named(family) => {
            validate_named_font(family)?;
            Ok(family.clone())
        }
    }
}

fn resolve_font_set(
    theme: &Theme,
    context: &ElementContext<'_>,
) -> Result<(ResolvedFontSet, FontSources), Diagnostic> {
    let latin_choice = resolve_font_chain(context, FontScript::Latin);
    let east_asian_choice = resolve_font_chain(context, FontScript::EastAsian);
    let complex_script_choice = resolve_font_chain(context, FontScript::ComplexScript);
    let latin = resolve_font_family(theme, &latin_choice.0, FontScript::Latin)?;
    let east_asian = resolve_font_family(theme, &east_asian_choice.0, FontScript::EastAsian)?;
    let complex_script =
        resolve_font_family(theme, &complex_script_choice.0, FontScript::ComplexScript)?;
    Ok((
        ResolvedFontSet {
            latin,
            east_asian,
            complex_script,
        },
        FontSources {
            latin: latin_choice.1,
            east_asian: east_asian_choice.1,
            complex_script: complex_script_choice.1,
        },
    ))
}

fn resolve_geometry_chain(
    context: &ElementContext<'_>,
    slide: SlideId,
    element: ObjectId,
) -> Result<ResolvedGeometry, Diagnostic> {
    if let Some(geometry) = context.element.geometry {
        geometry.validate().map_err(|diagnostic| {
            diag(
                diagnostic.code,
                format!("slide {slide} element {element}: {}", diagnostic.detail),
            )
        })?;
        return Ok(ResolvedGeometry {
            geometry,
            source: ResolutionSource::SlideElement,
        });
    }
    if let Some(geometry) = context
        .layout_placeholder
        .and_then(|placeholder| placeholder.geometry)
    {
        geometry.validate().map_err(|diagnostic| {
            diag(
                diagnostic.code,
                format!("slide {slide} element {element}: {}", diagnostic.detail),
            )
        })?;
        return Ok(ResolvedGeometry {
            geometry,
            source: ResolutionSource::LayoutPlaceholder,
        });
    }
    if let Some(placeholder) = context.master_placeholder {
        let geometry = placeholder.geometry;
        geometry.validate().map_err(|diagnostic| {
            diag(
                diagnostic.code,
                format!("slide {slide} element {element}: {}", diagnostic.detail),
            )
        })?;
        return Ok(ResolvedGeometry {
            geometry,
            source: ResolutionSource::MasterPlaceholder,
        });
    }
    Err(diag(
        DiagnosticCode::MissingGeometry,
        format!(
            "slide {slide} element {element} has no explicit geometry and is not bound to a layout placeholder"
        ),
    ))
}

fn resolve_visibility_chain(context: &ElementContext<'_>) -> ResolvedVisibility {
    if context.chain.slide.hidden {
        return ResolvedVisibility {
            visible: false,
            source: ResolutionSource::Slide,
        };
    }
    let (hidden, source) = cascade_bool(
        context.element.hidden,
        context
            .layout_placeholder
            .and_then(|placeholder| placeholder.hidden),
        context
            .master_placeholder
            .and_then(|placeholder| placeholder.hidden),
        None,
        false,
    );
    ResolvedVisibility {
        visible: !hidden,
        source,
    }
}

fn cascade_bool(
    element: Option<bool>,
    layout: Option<bool>,
    master: Option<bool>,
    default_style: Option<bool>,
    default_value: bool,
) -> (bool, ResolutionSource) {
    if let Some(value) = element {
        return (value, ResolutionSource::SlideElement);
    }
    if let Some(value) = layout {
        return (value, ResolutionSource::LayoutPlaceholder);
    }
    if let Some(value) = master {
        return (value, ResolutionSource::MasterPlaceholder);
    }
    if let Some(value) = default_style {
        return (value, ResolutionSource::MasterDefaultStyle);
    }
    (default_value, ResolutionSource::Default)
}

fn cascade_size(
    element: Option<u32>,
    layout: Option<u32>,
    master: Option<u32>,
    default_style: Option<u32>,
) -> (Option<u32>, ResolutionSource) {
    if let Some(value) = element {
        return (Some(value), ResolutionSource::SlideElement);
    }
    if let Some(value) = layout {
        return (Some(value), ResolutionSource::LayoutPlaceholder);
    }
    if let Some(value) = master {
        return (Some(value), ResolutionSource::MasterPlaceholder);
    }
    if let Some(value) = default_style {
        return (Some(value), ResolutionSource::MasterDefaultStyle);
    }
    (None, ResolutionSource::Default)
}

// ---------------------------------------------------------------------------
// Reference resolution helpers
// ---------------------------------------------------------------------------

fn resolve_layout_placeholder_binding(
    layout: &SlideLayout,
    slide_id: SlideId,
    element_id: ObjectId,
    reference: PlaceholderRef,
) -> Result<&LayoutPlaceholder, Diagnostic> {
    match (reference.idx, reference.kind) {
        (Some(idx), expected_kind) => {
            let id = PlaceholderId(idx);
            let mut matches = layout
                .placeholders
                .iter()
                .filter(|placeholder| placeholder.id == id);
            let first = matches.next().ok_or_else(|| {
                diag(
                    DiagnosticCode::UnresolvedPlaceholder,
                    format!(
                        "slide {slide_id} element {element_id} binds placeholder idx {idx}, which layout {} does not define",
                        layout.id
                    ),
                )
            })?;
            if matches.next().is_some() {
                return Err(diag(
                    DiagnosticCode::DuplicatePlaceholderId,
                    duplicate_placeholder_layout_detail(layout.id, id),
                ));
            }
            if let Some(kind) = expected_kind {
                if first.kind != kind {
                    return Err(diag(
                        DiagnosticCode::PlaceholderKindMismatch,
                        format!(
                            "slide {slide_id} element {element_id} binds placeholder idx {idx} as {}, but layout {} defines it as {}",
                            kind.as_str(),
                            layout.id,
                            first.kind.as_str()
                        ),
                    ));
                }
            }
            Ok(first)
        }
        (None, Some(kind)) => {
            let mut matches = layout
                .placeholders
                .iter()
                .filter(|placeholder| placeholder.kind == kind);
            let first = matches.next().ok_or_else(|| {
                diag(
                    DiagnosticCode::UnresolvedPlaceholder,
                    format!(
                        "slide {slide_id} element {element_id} binds placeholder kind {}, which layout {} does not define",
                        kind.as_str(),
                        layout.id
                    ),
                )
            })?;
            if layout
                .placeholders
                .iter()
                .filter(|placeholder| placeholder.id == first.id)
                .count()
                > 1
            {
                return Err(diag(
                    DiagnosticCode::DuplicatePlaceholderId,
                    duplicate_placeholder_layout_detail(layout.id, first.id),
                ));
            }
            if let Some(second) = matches.next() {
                return Err(diag(
                    DiagnosticCode::AmbiguousPlaceholderBinding,
                    format!(
                        "slide {slide_id} element {element_id} binds placeholder kind {} without idx, but layout {} defines multiple such placeholders (ids {} and {})",
                        kind.as_str(),
                        layout.id,
                        first.id,
                        second.id
                    ),
                ));
            }
            Ok(first)
        }
        (None, None) => Err(diag(
            DiagnosticCode::UnresolvedPlaceholder,
            format!(
                "slide {slide_id} element {element_id} has an empty placeholder binding (neither idx nor type)"
            ),
        )),
    }
}

fn find_master_placeholder<'a>(
    master: &'a SlideMaster,
    layout_id: LayoutId,
    layout_placeholder: &LayoutPlaceholder,
) -> Result<&'a MasterPlaceholder, Diagnostic> {
    let mut matches = master
        .placeholders
        .iter()
        .filter(|placeholder| placeholder.id == layout_placeholder.id);
    let first = matches.next().ok_or_else(|| {
        diag(
            DiagnosticCode::UnresolvedLayoutPlaceholder,
            format!(
                "layout {layout_id} placeholder {} has no matching master placeholder in master {}",
                layout_placeholder.id, master.id
            ),
        )
    })?;
    if matches.next().is_some() {
        return Err(diag(
            DiagnosticCode::DuplicatePlaceholderId,
            duplicate_placeholder_master_detail(master.id, layout_placeholder.id),
        ));
    }
    if first.kind != layout_placeholder.kind {
        return Err(diag(
            DiagnosticCode::PlaceholderKindMismatch,
            format!(
                "layout {layout_id} placeholder {} is {}, but master {} defines it as {}",
                layout_placeholder.id,
                layout_placeholder.kind.as_str(),
                master.id,
                first.kind.as_str()
            ),
        ));
    }
    Ok(first)
}

// ---------------------------------------------------------------------------
// Definition validation
// ---------------------------------------------------------------------------

fn color_ref_diagnostics(color: &ColorRef, context: &str) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for transform in &color.transforms {
        if let Err(error) = transform.validate() {
            diagnostics.push(diag(error.code, format!("{context}: {}", error.detail)));
        }
    }
    diagnostics
}

fn validate_optional_background(
    background: Option<&Background>,
    context: &str,
) -> Result<(), Diagnostic> {
    if let Some(background) = background {
        let scope = format!("{context} background");
        if let Some(diagnostic) = color_ref_diagnostics(&background.color, &scope)
            .into_iter()
            .next()
        {
            return Err(diagnostic);
        }
    }
    Ok(())
}

fn background_diagnostics(background: Option<&Background>, context: &str) -> Vec<Diagnostic> {
    match background {
        Some(background) => color_ref_diagnostics(&background.color, context),
        None => Vec::new(),
    }
}

fn text_style_diagnostics(style: &TextStyle, context: &str) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    if let Some(color) = &style.color {
        diagnostics.extend(color_ref_diagnostics(color, context));
    }
    let mut font_choices: Vec<(&str, &FontChoice)> = Vec::new();
    if let Some(font) = &style.font {
        font_choices.push(("all", font));
    }
    for script in FontScript::ALL {
        if let Some(font) = style.font_overrides.get(script) {
            font_choices.push((script.as_str(), font));
        }
    }
    for (label, choice) in font_choices {
        if let FontChoice::Named(family) = choice {
            if let Err(detail) = validate_font_family(family) {
                diagnostics.push(diag(
                    DiagnosticCode::InvalidFont,
                    format!("{context}: named {label} font family {family:?} is invalid: {detail}"),
                ));
            }
        }
    }
    if style.size_hundredths_pt == Some(0) {
        diagnostics.push(diag(
            DiagnosticCode::InvalidTextStyle,
            format!("{context}: font size must be greater than zero"),
        ));
    }
    diagnostics
}

fn geometry_diagnostics(geometry: &Geometry, context: &str) -> Vec<Diagnostic> {
    match geometry.validate() {
        Ok(()) => Vec::new(),
        Err(diagnostic) => vec![diag(
            diagnostic.code,
            format!("{context}: {}", diagnostic.detail),
        )],
    }
}

fn validate_master_definition(master: &SlideMaster) -> Vec<Diagnostic> {
    let mut diagnostics = background_diagnostics(
        master.background.as_ref(),
        &format!("master {} background", master.id),
    );
    let mut seen = BTreeSet::new();
    for placeholder in &master.placeholders {
        let context = format!("master {} placeholder {}", master.id, placeholder.id);
        if !seen.insert(placeholder.id) {
            diagnostics.push(diag(
                DiagnosticCode::DuplicatePlaceholderId,
                duplicate_placeholder_master_detail(master.id, placeholder.id),
            ));
        }
        diagnostics.extend(geometry_diagnostics(&placeholder.geometry, &context));
        diagnostics.extend(text_style_diagnostics(&placeholder.text_style, &context));
    }
    for slot in TextStyleSlot::ALL {
        diagnostics.extend(text_style_diagnostics(
            master.default_text_styles.get(slot),
            &format!("master {} default {} style", master.id, slot.as_str()),
        ));
    }
    diagnostics
}

fn validate_layout_definition(
    layout: &SlideLayout,
    master: Option<&SlideMaster>,
) -> Vec<Diagnostic> {
    let mut diagnostics = background_diagnostics(
        layout.background.as_ref(),
        &format!("layout {} background", layout.id),
    );
    let mut seen = BTreeSet::new();
    for placeholder in &layout.placeholders {
        let context = format!("layout {} placeholder {}", layout.id, placeholder.id);
        if !seen.insert(placeholder.id) {
            diagnostics.push(diag(
                DiagnosticCode::DuplicatePlaceholderId,
                duplicate_placeholder_layout_detail(layout.id, placeholder.id),
            ));
        }
        if let Some(geometry) = &placeholder.geometry {
            diagnostics.extend(geometry_diagnostics(geometry, &context));
        }
        diagnostics.extend(text_style_diagnostics(&placeholder.text_style, &context));
        if let Some(master) = master {
            match find_master_placeholder(master, layout.id, placeholder) {
                Ok(_) => {}
                Err(diagnostic) => diagnostics.push(diagnostic),
            }
        }
    }
    diagnostics
}

fn validate_slide_definition(slide: &Slide, layout: Option<&SlideLayout>) -> Vec<Diagnostic> {
    let mut diagnostics = background_diagnostics(
        slide.background.as_ref(),
        &format!("slide {} background", slide.id),
    );
    let mut seen = BTreeSet::new();
    let mut occupied = BTreeSet::new();
    for element in &slide.elements {
        let context = format!("slide {} element {}", slide.id, element.id);
        if !seen.insert(element.id) {
            diagnostics.push(diag(
                DiagnosticCode::DuplicateElementId,
                format!(
                    "slide {} defines duplicate element id {}",
                    slide.id, element.id
                ),
            ));
        }
        if let Some(geometry) = &element.geometry {
            diagnostics.extend(geometry_diagnostics(geometry, &context));
        }
        diagnostics.extend(text_style_diagnostics(&element.text_style, &context));
        if element.placeholder.is_none() && element.geometry.is_none() {
            diagnostics.push(diag(
                DiagnosticCode::MissingGeometry,
                format!(
                    "slide {} element {} has no explicit geometry and is not bound to a layout placeholder",
                    slide.id, element.id
                ),
            ));
        }
        if let (Some(reference), Some(layout)) = (element.placeholder, layout) {
            match resolve_layout_placeholder_binding(layout, slide.id, element.id, reference) {
                Ok(slot) if !occupied.insert(slot.id) => diagnostics.push(diag(
                    DiagnosticCode::DuplicatePlaceholderId,
                    format!(
                        "{context} reuses occupied placeholder id {} on layout {}",
                        slot.id, layout.id
                    ),
                )),
                Ok(_) => {}
                Err(diagnostic) => diagnostics.push(diagnostic),
            }
        }
    }
    diagnostics
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::master_package::extract_engine;
    use crate::tests::fixture::{Fixture, LAYOUT_PART, MASTER_PART, SLIDE_IDS, THEME_PART};
    use crate::EditError;

    #[test]
    fn tint_shade_and_alpha_use_deterministic_rounding() {
        let base = RgbColor::new(100, 50, 200);
        let theme = test_theme();
        let tinted = theme
            .resolve_color(&ColorRef::from_rgb(base).tint(40_000))
            .expect("valid tint");
        assert_eq!(tinted, ResolvedColor::new(193, 173, 233, 255));
        let shaded = theme
            .resolve_color(&ColorRef::from_rgb(base).shade(50_000))
            .expect("valid shade");
        assert_eq!(shaded, ResolvedColor::new(50, 25, 100, 255));
        let alpha = theme
            .resolve_color(&ColorRef::from_rgb(base).alpha(50_000))
            .expect("valid alpha");
        assert_eq!(alpha, ResolvedColor::new(100, 50, 200, 128));
    }

    #[test]
    fn transform_order_is_preserved() {
        let theme = test_theme();
        let color = ColorRef::rgb(100, 100, 100).tint(50_000).shade(50_000);
        let resolved = theme.resolve_color(&color).expect("ordered transforms");
        assert_eq!(resolved.to_rgb(), RgbColor::new(89, 89, 89));
    }

    #[test]
    fn identity_blends_and_opacity_keep_pending_hsl_precision() {
        // Each offset alone is less than half a byte. Together they round to one.
        let color = ColorRef::scheme(ThemeColorSlot::Dk1)
            .with_transform(ColorTransform::LumOff(150))
            .tint(100_000)
            .alpha(50_000)
            .shade(100_000)
            .with_transform(ColorTransform::LumOff(150));
        assert_eq!(
            test_theme().resolve_color(&color),
            Ok(ResolvedColor::new(1, 1, 1, 128))
        );
    }

    fn layout_with_transforms(transforms: &str) -> Fixture {
        let mut deck = Fixture::standard();
        deck.replace(
            LAYOUT_PART,
            "<p:spTree>",
            &format!(
                r#"<p:bg><p:bgPr><a:solidFill>
                <a:schemeClr val="accent1">{transforms}</a:schemeClr>
                </a:solidFill></p:bgPr></p:bg><p:spTree>"#
            ),
        );
        deck
    }

    #[test]
    fn layout_background_applies_scheme_hsl_before_byte_blends() {
        let mut deck = layout_with_transforms(
            r#"<a:lumMod val="150000"/><a:lumOff val="-20000"/><a:satMod val="160000"/>
            <a:tint val="50000"/><a:shade val="50000"/>"#,
        );
        deck.replace(THEME_PART, r#"val="2563EB""#, r#"val="3C78B4""#);
        let engine = extract_engine(&deck.entries).expect("layout with a scheme background");
        // Lightness moves from 120 to 180 to 129 in byte units. At 80%
        // saturation the HSL group rounds to (28, 129, 230) before tint.
        assert_eq!(
            engine.resolve_background(SlideId(SLIDE_IDS[0])),
            Ok(ResolvedBackground {
                source: ResolutionSource::Layout,
                color: ResolvedColor::new(71, 96, 122, 255),
            })
        );
    }

    #[test]
    fn layout_rejects_missing_malformed_and_overflowing_hsl_values() {
        for (name, attribute) in [
            ("lumMod", ""),
            ("lumOff", r#" val="-2147483649""#),
            ("satMod", r#" val="NaN""#),
        ] {
            let deck = layout_with_transforms(&format!("<a:{name}{attribute}/>"));
            assert_eq!(
                extract_engine(&deck.entries).expect_err("invalid layout transform"),
                EditError::InvalidEdit(format!(
                    "a:{name} color transform has missing or invalid val"
                ))
            );
        }
    }

    #[test]
    fn extraction_rejects_each_missing_theme_slot_even_when_unused() {
        let mut deck = Fixture::standard();
        let xml = deck.text(THEME_PART);
        for slot in ThemeColorSlot::ALL {
            let (before, rest) = xml.split_once(&format!("<a:{slot}>")).expect("slot");
            let (_, after) = rest.split_once(&format!("</a:{slot}>")).expect("slot end");
            deck.set(THEME_PART, format!("{before}{after}"));
            assert_eq!(
                extract_engine(&deck.entries).expect_err("incomplete color scheme"),
                EditError::InvalidEdit(format!("{THEME_PART}: a:clrScheme is missing {slot}"))
            );
        }
    }

    #[test]
    fn malformed_theme_master_and_layout_xml_identifies_the_broken_part() {
        for (part, end) in [
            (THEME_PART, "</a:clrScheme>"),
            (MASTER_PART, "</p:bgRef>"),
            (LAYOUT_PART, "</p:spTree>"),
        ] {
            let mut deck = Fixture::standard();
            deck.replace(part, end, "");
            let error = extract_engine(&deck.entries).expect_err("mismatched XML tags");
            assert!(
                matches!(&error, EditError::Integrity(detail)
                    if detail.starts_with(&format!("malformed-xml: {part}: "))),
                "{error:?}"
            );
        }
    }

    #[test]
    fn invalid_transform_and_font_are_diagnosed() {
        let theme = test_theme();
        for value in [100_001, u32::MAX] {
            for transform in [ColorTransform::Tint(value), ColorTransform::Shade(value)] {
                let color = ColorRef::rgb(0, 0, 0).with_transform(transform);
                let error = theme.resolve_color(&color).expect_err("out of range blend");
                assert_eq!(error.code, DiagnosticCode::InvalidColor);
            }
        }

        let mut invalid = test_theme();
        invalid.font_scheme.major.latin = " ".to_owned();
        let diagnostics = invalid.validate().expect_err("blank font");
        assert!(diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == DiagnosticCode::InvalidFont));
    }

    #[test]
    fn hex_parsing_is_strict() {
        assert_eq!(
            RgbColor::parse_hex("#0A1b2C").expect("valid hex"),
            RgbColor::new(10, 27, 44)
        );
        assert_eq!(
            RgbColor::parse_hex("FFFFFF").expect("valid hex").to_hex(),
            "FFFFFF"
        );
        assert!(RgbColor::parse_hex("#12345").is_err());
        assert!(RgbColor::parse_hex("#GGGGGG").is_err());
        assert!(RgbColor::parse_hex("é12345").is_err());
    }

    fn test_theme() -> Theme {
        Theme::new(
            ThemeId(1),
            "Office",
            ColorScheme::from_array([
                RgbColor::BLACK,
                RgbColor::WHITE,
                RgbColor::new(0x1F, 0x49, 0x7D),
                RgbColor::new(0xEE, 0xEC, 0xE1),
                RgbColor::new(0x44, 0x72, 0xC4),
                RgbColor::new(0xED, 0x7D, 0x31),
                RgbColor::new(0xA5, 0xA5, 0xA5),
                RgbColor::new(0xFF, 0xC0, 0x00),
                RgbColor::new(0x5B, 0x9B, 0xD5),
                RgbColor::new(0x70, 0xAD, 0x47),
                RgbColor::new(0x05, 0x63, 0xC1),
                RgbColor::new(0x95, 0x4F, 0x72),
            ]),
            FontScheme::new(
                FontSet::new("Calibri Light", "Microsoft YaHei Light", "Arial"),
                FontSet::new("Calibri", "Microsoft YaHei", "Arial"),
            ),
        )
    }
}
