//! D05 (#1104) slide transition model, strict validation, OOXML round-trip
//! parsing/serialization, and verbatim unknown-effect preservation.
//!
//! Slide transitions are strictly separate from object-level animations
//! (`p:timing`) and from Morph
//! (`p159:morph`, which is preserved verbatim as [`TransitionEffect::Unknown`]).
//! Unknown `<p:transition>` elements, unknown attributes, extension children,
//! and `<mc:AlternateContent>` blocks wrapping transitions are NEVER rewritten
//! to `fade` or discarded on round-trip.

use std::collections::BTreeSet;
use std::fmt;

use roxmltree::Node;

use crate::complex_transition::{
    check_transition_bounds, ComplexTransition, MAX_ATTRIBUTE_BYTES, MAX_TRANSITION_BYTES,
};
use crate::model::{ro, ReadOnlyCode, ReadOnlyReason};
use crate::ooxml::{
    element_children, element_label, has_non_whitespace_text, is_el, parse_xml, splice,
    xml_escape_attr, xml_valid_text, MC_NS, P14_NS, P159_NS, P15_NS, PM_NS, R_NS,
};
use crate::spatial::{PaperPreset, SpatialTransition, TransitionCapability};

/// Upper bound on explicit transition duration (`p14:dur`, milliseconds).
pub const MAX_TRANSITION_DURATION_MS: u32 = 600_000;
/// Upper bound on auto-advance delay (`advTm`, milliseconds).
pub const MAX_ADVANCE_AFTER_MS: u32 = 86_400_000;
/// Default PowerPoint wheel spoke count when `spokes` is omitted.
pub const DEFAULT_WHEEL_SPOKES: u8 = 4;

/// Validation or XML error when authoring or splicing a slide transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransitionError {
    InvalidDurationMs(u32),
    InvalidAdvanceAfterMs(u32),
    InvalidWheelSpokes(u8),
    EmptySoundRelId,
    InvalidSoundRelId(String),
    InvalidSoundName(String),
    EmptyUnknownXml,
    InvalidUnknownXml(String),
    UnknownOverwriteRefused,
}

impl fmt::Display for TransitionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDurationMs(value) => write!(
                formatter,
                "transition duration {value}ms must be between 1 and {MAX_TRANSITION_DURATION_MS}"
            ),
            Self::InvalidAdvanceAfterMs(value) => write!(
                formatter,
                "transition auto-advance delay {value}ms must be at most {MAX_ADVANCE_AFTER_MS}"
            ),
            Self::InvalidWheelSpokes(value) => {
                write!(formatter, "wheel spokes {value} must be between 1 and 8")
            }
            Self::EmptySoundRelId => {
                formatter.write_str("start-sound relationship id must not be empty")
            }
            Self::InvalidSoundRelId(detail) => {
                write!(formatter, "invalid start-sound relationship id: {detail}")
            }
            Self::InvalidSoundName(detail) => {
                write!(formatter, "invalid start-sound name: {detail}")
            }
            Self::EmptyUnknownXml => {
                formatter.write_str("unknown transition raw XML must not be empty")
            }
            Self::InvalidUnknownXml(detail) => {
                write!(formatter, "invalid unknown transition XML: {detail}")
            }
            Self::UnknownOverwriteRefused => formatter.write_str(
                "cannot overwrite unknown transition without explicit replace; original XML preserved verbatim",
            ),
        }
    }
}

impl std::error::Error for TransitionError {}

/// OOXML `ST_TransitionSpeed` (`p:transition/@spd`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransitionSpeed {
    Slow,
    Medium,
    Fast,
}

impl TransitionSpeed {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Slow => "slow",
            Self::Medium => "med",
            Self::Fast => "fast",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "slow" => Some(Self::Slow),
            "med" => Some(Self::Medium),
            "fast" => Some(Self::Fast),
            _ => None,
        }
    }

    /// Deterministic default duration in milliseconds when `p14:dur` is absent.
    /// These library values are for pure timeline playback; native PowerPoint
    /// LTSC 2024 timing remains unverified.
    pub const fn default_duration_ms(self) -> u32 {
        match self {
            Self::Slow => 1_000,
            Self::Medium => 700,
            Self::Fast => 500,
        }
    }
}

/// Cardinal side direction (`l`/`r`/`u`/`d`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CardinalDirection {
    Left,
    Right,
    Up,
    Down,
}

impl CardinalDirection {
    pub const ALL: [Self; 4] = [Self::Left, Self::Right, Self::Up, Self::Down];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Left => "l",
            Self::Right => "r",
            Self::Up => "u",
            Self::Down => "d",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "l" => Some(Self::Left),
            "r" => Some(Self::Right),
            "u" => Some(Self::Up),
            "d" => Some(Self::Down),
            _ => None,
        }
    }
}

/// Diagonal corner direction (`lu`/`ru`/`ld`/`rd`) for `p:strips`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OrdinalDirection {
    LeftUp,
    RightUp,
    LeftDown,
    RightDown,
}

impl OrdinalDirection {
    pub const ALL: [Self; 4] = [Self::LeftUp, Self::RightUp, Self::LeftDown, Self::RightDown];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LeftUp => "lu",
            Self::RightUp => "ru",
            Self::LeftDown => "ld",
            Self::RightDown => "rd",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "lu" => Some(Self::LeftUp),
            "ru" => Some(Self::RightUp),
            "ld" => Some(Self::LeftDown),
            "rd" => Some(Self::RightDown),
            _ => None,
        }
    }
}

/// Eight-way direction (`l`/`r`/`u`/`d`/`lu`/`ru`/`ld`/`rd`) for `p:cover` and
/// `p:pull` (Uncover).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EightDirection {
    Left,
    Right,
    Up,
    Down,
    LeftUp,
    RightUp,
    LeftDown,
    RightDown,
}

impl EightDirection {
    pub const ALL: [Self; 8] = [
        Self::Left,
        Self::Right,
        Self::Up,
        Self::Down,
        Self::LeftUp,
        Self::RightUp,
        Self::LeftDown,
        Self::RightDown,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Left => "l",
            Self::Right => "r",
            Self::Up => "u",
            Self::Down => "d",
            Self::LeftUp => "lu",
            Self::RightUp => "ru",
            Self::LeftDown => "ld",
            Self::RightDown => "rd",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "l" => Some(Self::Left),
            "r" => Some(Self::Right),
            "u" => Some(Self::Up),
            "d" => Some(Self::Down),
            "lu" => Some(Self::LeftUp),
            "ru" => Some(Self::RightUp),
            "ld" => Some(Self::LeftDown),
            "rd" => Some(Self::RightDown),
            _ => None,
        }
    }
}

/// Orientation (`horz`/`vert`) for `p:split`, `p:blinds`, `p:checker`,
/// `p:comb` and `p:randomBar`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransitionOrientation {
    Horizontal,
    Vertical,
}

impl TransitionOrientation {
    pub const ALL: [Self; 2] = [Self::Horizontal, Self::Vertical];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Horizontal => "horz",
            Self::Vertical => "vert",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "horz" => Some(Self::Horizontal),
            "vert" => Some(Self::Vertical),
            _ => None,
        }
    }
}

/// In/out direction for `p:split`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SplitDirection {
    In,
    Out,
}

impl SplitDirection {
    pub const ALL: [Self; 2] = [Self::In, Self::Out];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::In => "in",
            Self::Out => "out",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "in" => Some(Self::In),
            "out" => Some(Self::Out),
            _ => None,
        }
    }
}

/// Left/right direction for `p14:reveal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RevealDirection {
    Left,
    Right,
}

impl RevealDirection {
    pub const ALL: [Self; 2] = [Self::Left, Self::Right];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Left => "l",
            Self::Right => "r",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "l" => Some(Self::Left),
            "r" => Some(Self::Right),
            _ => None,
        }
    }
}

/// Per-slide transition effect.
///
/// [`TransitionEffect::Unknown`] preserves unrecognized OOXML transition
/// elements, `<mc:AlternateContent>` wrappers, extension namespaces (`p14`,
/// `p159`, custom), and unknown attributes **verbatim** so they are never
/// silently rewritten to `fade`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransitionEffect {
    None,
    Fade {
        thru_blk: bool,
    },
    Push {
        dir: CardinalDirection,
    },
    Wipe {
        dir: CardinalDirection,
    },
    Split {
        orient: TransitionOrientation,
        dir: SplitDirection,
    },
    Cut {
        thru_blk: bool,
    },
    Cover {
        dir: EightDirection,
    },
    Uncover {
        dir: EightDirection,
    },
    Reveal {
        dir: RevealDirection,
        thru_blk: bool,
    },
    Dissolve,
    Blinds {
        orient: TransitionOrientation,
    },
    Checker {
        orient: TransitionOrientation,
    },
    Comb {
        orient: TransitionOrientation,
    },
    Strips {
        dir: OrdinalDirection,
    },
    RandomBar {
        orient: TransitionOrientation,
    },
    Wedge,
    Newsflash,
    Texture(crate::TextureEffect),
    Circle,
    Diamond,
    Plus,
    WheelReverse {
        spokes: u8,
    },
    Wheel {
        spokes: u8,
    },
    Spatial(SpatialTransition),
    Complex(ComplexTransition),
    Unknown {
        raw_xml: String,
        namespace_hints: Vec<String>,
    },
}

impl TransitionEffect {
    /// Stable human-readable label for timeline events and diagnostics.
    pub const fn label(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Fade { .. } => "fade",
            Self::Push { .. } => "push",
            Self::Wipe { .. } => "wipe",
            Self::Split { .. } => "split",
            Self::Cut { .. } => "cut",
            Self::Cover { .. } => "cover",
            Self::Uncover { .. } => "uncover",
            Self::Reveal { .. } => "reveal",
            Self::Dissolve => "dissolve",
            Self::Blinds { .. } => "blinds",
            Self::Checker { .. } => "checker",
            Self::Comb { .. } => "comb",
            Self::Strips { .. } => "strips",
            Self::RandomBar { .. } => "randomBar",
            Self::Wedge => "wedge",
            Self::Newsflash => "newsflash",
            Self::Texture(texture) => texture.label(),
            Self::Circle => "circle",
            Self::Diamond => "diamond",
            Self::Plus => "plus",
            Self::WheelReverse { .. } => "wheelReverse",
            Self::Wheel { .. } => "wheel",
            Self::Spatial(effect) => effect.label(),
            Self::Complex(effect) => effect.label(),
            Self::Unknown { .. } => "unknown",
        }
    }

    pub const fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown { .. })
    }

    pub const fn required_capability(&self) -> TransitionCapability {
        match self {
            Self::Spatial(effect) if effect.fixed_background() => {
                TransitionCapability::DynamicContent
            }
            Self::Spatial(_) => TransitionCapability::Perspective3d,
            Self::Unknown { .. } => TransitionCapability::Unsupported,
            _ => TransitionCapability::Basic,
        }
    }

    fn fallback_through_black(&self) -> bool {
        matches!(self, Self::Reveal { thru_blk: true, .. })
    }

    pub(crate) const fn extension_ns(&self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Complex(ComplexTransition::Newsflash | ComplexTransition::Random) => None,
            Self::Complex(
                ComplexTransition::Fracture
                | ComplexTransition::Crush
                | ComplexTransition::Curtains
                | ComplexTransition::FallOver
                | ComplexTransition::Wind,
            ) => Some(("p15", P15_NS)),
            Self::Texture(texture) if texture.is_preset() => Some(("p15", P15_NS)),
            Self::Spatial(SpatialTransition::Preset { .. }) => Some(("p15", P15_NS)),
            Self::Reveal { .. }
            | Self::Texture(_)
            | Self::WheelReverse { .. }
            | Self::Complex(_)
            | Self::Spatial(_) => Some(("p14", P14_NS)),
            _ => None,
        }
    }
}

/// Canonical metadata entry for one supported basic/directional slide
/// transition variant per ECMA-376 Part 1 §19.5 and MS-PPTX `p14`.
///
/// Consumed by inventory verification (e.g., D14) to ensure every direction,
/// orientation, and `thruBlk` option is enumerated and round-trips faithfully.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionVariantDescriptor {
    /// Human-readable family label (matches [`TransitionEffect::label`]).
    pub family: &'static str,
    /// Exact canonical OOXML element tag (e.g. `"p:cover"`, `"p:pull"`, `"p14:reveal"`).
    pub ooxml_element: &'static str,
    /// XML namespace URI owning `ooxml_element`.
    pub namespace_uri: &'static str,
    /// Unique variant key within `family` describing direction/orientation/`thruBlk`.
    pub variant_key: &'static str,
    /// Whether this variant matches the OOXML default when attributes are omitted.
    pub is_default: bool,
    /// Whether this variant passes through a black backdrop (`thruBlk="1"`).
    pub thru_blk: bool,
    /// Concrete transition effect representing this catalog item.
    pub effect: TransitionEffect,
}

/// Enumerate every supported D06 basic and spatial-direction slide transition
/// variant with its canonical OOXML element, namespace, direction/parameters,
/// and `thru_blk` flag.
///
/// Covers `None`, `Cut`, `Fade`, `Push`, `Wipe`, `Split`, `Reveal`
/// (`p14:reveal`), `Cover` (`p:cover`), `Uncover` (`p:pull`), `Dissolve`,
/// `Blinds`, `Checker`, `Comb`, `Strips`, and `RandomBar` (50 variants total).
pub fn basic_transition_variant_catalog() -> Vec<TransitionVariantDescriptor> {
    let mut catalog = Vec::with_capacity(50);

    catalog.push(TransitionVariantDescriptor {
        family: "none",
        ooxml_element: "p:transition",
        namespace_uri: PM_NS,
        variant_key: "none",
        is_default: true,
        thru_blk: false,
        effect: TransitionEffect::None,
    });

    for thru_blk in [false, true] {
        catalog.push(TransitionVariantDescriptor {
            family: "cut",
            ooxml_element: "p:cut",
            namespace_uri: PM_NS,
            variant_key: if thru_blk { "thruBlk" } else { "default" },
            is_default: !thru_blk,
            thru_blk,
            effect: TransitionEffect::Cut { thru_blk },
        });
    }

    for thru_blk in [false, true] {
        catalog.push(TransitionVariantDescriptor {
            family: "fade",
            ooxml_element: "p:fade",
            namespace_uri: PM_NS,
            variant_key: if thru_blk { "thruBlk" } else { "smooth" },
            is_default: !thru_blk,
            thru_blk,
            effect: TransitionEffect::Fade { thru_blk },
        });
    }

    for dir in CardinalDirection::ALL {
        catalog.push(TransitionVariantDescriptor {
            family: "push",
            ooxml_element: "p:push",
            namespace_uri: PM_NS,
            variant_key: dir.as_str(),
            is_default: dir == CardinalDirection::Left,
            thru_blk: false,
            effect: TransitionEffect::Push { dir },
        });
    }

    for dir in CardinalDirection::ALL {
        catalog.push(TransitionVariantDescriptor {
            family: "wipe",
            ooxml_element: "p:wipe",
            namespace_uri: PM_NS,
            variant_key: dir.as_str(),
            is_default: dir == CardinalDirection::Left,
            thru_blk: false,
            effect: TransitionEffect::Wipe { dir },
        });
    }

    for orient in TransitionOrientation::ALL {
        for dir in [SplitDirection::Out, SplitDirection::In] {
            let variant_key = match (orient, dir) {
                (TransitionOrientation::Horizontal, SplitDirection::Out) => "horz-out",
                (TransitionOrientation::Horizontal, SplitDirection::In) => "horz-in",
                (TransitionOrientation::Vertical, SplitDirection::Out) => "vert-out",
                (TransitionOrientation::Vertical, SplitDirection::In) => "vert-in",
            };
            catalog.push(TransitionVariantDescriptor {
                family: "split",
                ooxml_element: "p:split",
                namespace_uri: PM_NS,
                variant_key,
                is_default: orient == TransitionOrientation::Horizontal
                    && dir == SplitDirection::Out,
                thru_blk: false,
                effect: TransitionEffect::Split { orient, dir },
            });
        }
    }

    for dir in RevealDirection::ALL {
        for thru_blk in [false, true] {
            let variant_key = match (dir, thru_blk) {
                (RevealDirection::Left, false) => "l",
                (RevealDirection::Left, true) => "l-thruBlk",
                (RevealDirection::Right, false) => "r",
                (RevealDirection::Right, true) => "r-thruBlk",
            };
            catalog.push(TransitionVariantDescriptor {
                family: "reveal",
                ooxml_element: "p14:reveal",
                namespace_uri: P14_NS,
                variant_key,
                is_default: dir == RevealDirection::Left && !thru_blk,
                thru_blk,
                effect: TransitionEffect::Reveal { dir, thru_blk },
            });
        }
    }

    for dir in EightDirection::ALL {
        catalog.push(TransitionVariantDescriptor {
            family: "cover",
            ooxml_element: "p:cover",
            namespace_uri: PM_NS,
            variant_key: dir.as_str(),
            is_default: dir == EightDirection::Left,
            thru_blk: false,
            effect: TransitionEffect::Cover { dir },
        });
    }

    for dir in EightDirection::ALL {
        catalog.push(TransitionVariantDescriptor {
            family: "uncover",
            ooxml_element: "p:pull",
            namespace_uri: PM_NS,
            variant_key: dir.as_str(),
            is_default: dir == EightDirection::Left,
            thru_blk: false,
            effect: TransitionEffect::Uncover { dir },
        });
    }

    catalog.push(TransitionVariantDescriptor {
        family: "dissolve",
        ooxml_element: "p:dissolve",
        namespace_uri: PM_NS,
        variant_key: "default",
        is_default: true,
        thru_blk: false,
        effect: TransitionEffect::Dissolve,
    });

    for orient in TransitionOrientation::ALL {
        catalog.push(TransitionVariantDescriptor {
            family: "blinds",
            ooxml_element: "p:blinds",
            namespace_uri: PM_NS,
            variant_key: orient.as_str(),
            is_default: orient == TransitionOrientation::Horizontal,
            thru_blk: false,
            effect: TransitionEffect::Blinds { orient },
        });
    }

    for orient in TransitionOrientation::ALL {
        catalog.push(TransitionVariantDescriptor {
            family: "checker",
            ooxml_element: "p:checker",
            namespace_uri: PM_NS,
            variant_key: orient.as_str(),
            is_default: orient == TransitionOrientation::Horizontal,
            thru_blk: false,
            effect: TransitionEffect::Checker { orient },
        });
    }

    for orient in TransitionOrientation::ALL {
        catalog.push(TransitionVariantDescriptor {
            family: "comb",
            ooxml_element: "p:comb",
            namespace_uri: PM_NS,
            variant_key: orient.as_str(),
            is_default: orient == TransitionOrientation::Horizontal,
            thru_blk: false,
            effect: TransitionEffect::Comb { orient },
        });
    }

    for dir in OrdinalDirection::ALL {
        catalog.push(TransitionVariantDescriptor {
            family: "strips",
            ooxml_element: "p:strips",
            namespace_uri: PM_NS,
            variant_key: dir.as_str(),
            is_default: dir == OrdinalDirection::LeftUp,
            thru_blk: false,
            effect: TransitionEffect::Strips { dir },
        });
    }

    for orient in TransitionOrientation::ALL {
        catalog.push(TransitionVariantDescriptor {
            family: "randomBar",
            ooxml_element: "p:randomBar",
            namespace_uri: PM_NS,
            variant_key: orient.as_str(),
            is_default: orient == TransitionOrientation::Horizontal,
            thru_blk: false,
            effect: TransitionEffect::RandomBar { orient },
        });
    }

    catalog
}

/// Sound action attached to a slide transition (`p:transition/p:sndAc`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SoundAction {
    #[default]
    None,
    StopPreviousSound,
    StartSound {
        rel_id: String,
        name: Option<String>,
        loop_sound: bool,
    },
}

impl SoundAction {
    pub fn validate(&self) -> Result<(), TransitionError> {
        match self {
            Self::None | Self::StopPreviousSound => Ok(()),
            Self::StartSound { rel_id, name, .. } => {
                if rel_id.len() > MAX_ATTRIBUTE_BYTES {
                    return Err(TransitionError::InvalidSoundRelId(
                        "exceeds 4096 bytes".to_owned(),
                    ));
                }
                if rel_id.trim().is_empty() {
                    return Err(TransitionError::EmptySoundRelId);
                }
                if !xml_valid_text(rel_id) {
                    return Err(TransitionError::InvalidSoundRelId(
                        "contains characters XML 1.0 cannot represent".to_owned(),
                    ));
                }
                if let Some(name) = name {
                    if name.len() > MAX_ATTRIBUTE_BYTES {
                        return Err(TransitionError::InvalidSoundName(
                            "exceeds 4096 bytes".to_owned(),
                        ));
                    }
                    if !xml_valid_text(name) {
                        return Err(TransitionError::InvalidSoundName(
                            "contains characters XML 1.0 cannot represent".to_owned(),
                        ));
                    }
                }
                Ok(())
            }
        }
    }
}

/// Complete per-slide transition configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlideTransition {
    pub effect: TransitionEffect,
    pub speed: Option<TransitionSpeed>,
    pub duration_ms: Option<u32>,
    pub sound: SoundAction,
    pub advance_on_click: bool,
    pub advance_after_ms: Option<u32>,
}

impl Default for SlideTransition {
    fn default() -> Self {
        Self::none()
    }
}

impl SlideTransition {
    /// Explicit "no transition effect" configuration.
    pub const fn none() -> Self {
        Self {
            effect: TransitionEffect::None,
            speed: None,
            duration_ms: None,
            sound: SoundAction::None,
            advance_on_click: true,
            advance_after_ms: None,
        }
    }

    /// Shared mask and complex effects have identical OOXML. Use the same
    /// representation here as on reopen, independent of the source catalog.
    pub const fn new(effect: TransitionEffect) -> Self {
        Self {
            effect: match effect {
                TransitionEffect::Complex(complex) => {
                    // Only this Copy payload can reach here. Consume the enum
                    // explicitly because const evaluation cannot drop its
                    // other variants (notably Unknown, which owns XML).
                    std::mem::forget(effect);
                    complex.into_effect()
                }
                other => other,
            },
            speed: None,
            duration_ms: None,
            sound: SoundAction::None,
            advance_on_click: true,
            advance_after_ms: None,
        }
    }

    pub const fn with_speed(mut self, speed: TransitionSpeed) -> Self {
        self.speed = Some(speed);
        self
    }

    pub const fn with_duration_ms(mut self, duration_ms: u32) -> Self {
        self.duration_ms = Some(duration_ms);
        self
    }

    pub fn with_sound(mut self, sound: SoundAction) -> Self {
        self.sound = sound;
        self
    }

    pub const fn with_advance_on_click(mut self, advance_on_click: bool) -> Self {
        self.advance_on_click = advance_on_click;
        self
    }

    pub const fn with_advance_after_ms(mut self, delay_ms: u32) -> Self {
        self.advance_after_ms = Some(delay_ms);
        self
    }

    pub const fn is_unknown(&self) -> bool {
        self.effect.is_unknown()
    }

    /// Effective speed per ECMA-376 (`spd` defaults to `"fast"` when omitted).
    pub const fn effective_speed(&self) -> TransitionSpeed {
        match self.speed {
            Some(speed) => speed,
            None => TransitionSpeed::Fast,
        }
    }

    /// Effective transition duration in milliseconds for timeline playback.
    ///
    /// Without an explicit `p14:dur`, only `None` and a plain cut are
    /// instantaneous. A cut through black needs the speed-based interval
    /// between its outgoing and incoming frames.
    pub const fn effective_duration_ms(&self) -> u32 {
        if let Some(duration) = self.duration_ms {
            return duration;
        }
        match self.effect {
            TransitionEffect::None | TransitionEffect::Cut { thru_blk: false } => 0,
            _ => self.effective_speed().default_duration_ms(),
        }
    }

    pub fn validate(&self) -> Result<(), TransitionError> {
        self.validate_in_slide(None)
    }

    fn validate_in_slide(&self, root: Option<Node<'_, '_>>) -> Result<(), TransitionError> {
        if let Some(duration) = self.duration_ms {
            if duration == 0 || duration > MAX_TRANSITION_DURATION_MS {
                return Err(TransitionError::InvalidDurationMs(duration));
            }
        }
        if let Some(delay) = self.advance_after_ms {
            if delay > MAX_ADVANCE_AFTER_MS {
                return Err(TransitionError::InvalidAdvanceAfterMs(delay));
            }
        }
        if let TransitionEffect::Wheel { spokes } | TransitionEffect::WheelReverse { spokes } =
            self.effect
        {
            if !(1..=8).contains(&spokes) {
                return Err(TransitionError::InvalidWheelSpokes(spokes));
            }
        }
        if let TransitionEffect::Unknown { raw_xml, .. } = &self.effect {
            // Opaque XML is written verbatim. Check what the reader will recover
            // even on insertion or explicit replacement with different XML.
            let parsed = parse_unknown_raw_xml(raw_xml, root)?;
            if parsed.speed != self.speed
                || parsed.duration_ms != self.duration_ms
                || parsed.advance_on_click != self.advance_on_click
                || parsed.advance_after_ms != self.advance_after_ms
                || parsed.sound != self.sound
            {
                return Err(TransitionError::InvalidUnknownXml(
                    "timing or sound fields do not match the unknown transition XML".to_owned(),
                ));
            }
            return Ok(());
        }
        self.sound.validate()
    }

    /// Serialize to canonical OOXML markup.
    ///
    /// For [`TransitionEffect::Unknown`], returns `raw_xml` **verbatim** so no
    /// attribute, namespace, child element or `<mc:AlternateContent>` block is
    /// ever lost or rewritten to `fade`. Timing and sound must match the XML.
    pub fn to_xml(&self) -> Result<String, TransitionError> {
        self.validate()?;
        self.to_xml_with_namespaces(|_, _| false)
    }

    /// Serialize extension transitions wrapped in `mc:AlternateContent`
    /// with a `mc:Choice` requiring the owning p14 or p15 namespace.
    /// The choice carries the exact transition and the compatibility fallback uses
    /// `<p:fade/>` (preserving `thruBlk`, speed, advance settings and sound).
    ///
    /// Standard transitions and [`TransitionEffect::Unknown`] return the same
    /// output as [`Self::to_xml`].
    pub fn to_alternate_content_xml(&self) -> Result<String, TransitionError> {
        let Some((prefix, uri)) = self.effect.extension_ns() else {
            return self.to_xml();
        };
        self.validate()?;
        // Both branches inherit p from the wrapper, regardless of the slide's prefix.
        let choice_xml = self.to_xml_with_namespaces(|_, ns| ns == PM_NS || ns == uri)?;
        let fallback_xml = self
            .compatibility_fade()
            .to_xml_with_namespaces(|_, ns| ns == PM_NS)?;
        Ok(format!(
            "<mc:AlternateContent xmlns:mc=\"{MC_NS}\" xmlns:p=\"{PM_NS}\"><mc:Choice xmlns:{prefix}=\"{uri}\" Requires=\"{prefix}\">{choice_xml}</mc:Choice><mc:Fallback>{fallback_xml}</mc:Fallback></mc:AlternateContent>"
        ))
    }

    fn compatibility_fade(&self) -> Self {
        Self {
            effect: TransitionEffect::Fade {
                thru_blk: self.effect.fallback_through_black(),
            },
            speed: self.speed,
            duration_ms: None,
            sound: self.sound.clone(),
            advance_on_click: self.advance_on_click,
            advance_after_ms: self.advance_after_ms,
        }
    }

    fn to_xml_with_namespaces(
        &self,
        declares: impl Fn(&str, &str) -> bool,
    ) -> Result<String, TransitionError> {
        let extension = self.effect.extension_ns().map(|(_, uri)| uri);
        let needs_p14 = self.duration_ms.is_some() || extension == Some(P14_NS);

        let mut attrs = String::new();
        if !declares("p", PM_NS) {
            attrs.push_str(&format!(" xmlns:p=\"{PM_NS}\""));
        }
        if needs_p14 && !declares("p14", P14_NS) {
            attrs.push_str(&format!(" xmlns:p14=\"{P14_NS}\""));
        }
        if extension == Some(P15_NS) && !declares("p15", P15_NS) {
            attrs.push_str(&format!(" xmlns:p15=\"{P15_NS}\""));
        }
        if let Some(speed) = self.speed {
            attrs.push_str(&format!(" spd=\"{}\"", speed.as_str()));
        }
        attrs.push_str(&format!(
            " advClick=\"{}\"",
            if self.advance_on_click { "1" } else { "0" }
        ));
        if let Some(delay) = self.advance_after_ms {
            attrs.push_str(&format!(" advTm=\"{delay}\""));
        }
        if let Some(duration) = self.duration_ms {
            attrs.push_str(&format!(" p14:dur=\"{duration}\""));
        }

        let mut children = String::new();
        match &self.effect {
            TransitionEffect::None => {}
            TransitionEffect::Spatial(effect) => children.push_str(&effect.xml()),
            TransitionEffect::Fade { thru_blk } => {
                if *thru_blk {
                    children.push_str("<p:fade thruBlk=\"1\"/>");
                } else {
                    children.push_str("<p:fade/>");
                }
            }
            TransitionEffect::Push { dir } => {
                children.push_str(&format!("<p:push dir=\"{}\"/>", dir.as_str()));
            }
            TransitionEffect::Wipe { dir } => {
                children.push_str(&format!("<p:wipe dir=\"{}\"/>", dir.as_str()));
            }
            TransitionEffect::Split { orient, dir } => {
                children.push_str(&format!(
                    "<p:split orient=\"{}\" dir=\"{}\"/>",
                    orient.as_str(),
                    dir.as_str()
                ));
            }
            TransitionEffect::Cut { thru_blk } => {
                if *thru_blk {
                    children.push_str("<p:cut thruBlk=\"1\"/>");
                } else {
                    children.push_str("<p:cut/>");
                }
            }
            TransitionEffect::Cover { dir } => {
                children.push_str(&format!("<p:cover dir=\"{}\"/>", dir.as_str()));
            }
            TransitionEffect::Uncover { dir } => {
                children.push_str(&format!("<p:pull dir=\"{}\"/>", dir.as_str()));
            }
            TransitionEffect::Reveal { dir, thru_blk } => {
                children.push_str(&format!(
                    "<p14:reveal dir=\"{}\" thruBlk=\"{}\"/>",
                    dir.as_str(),
                    if *thru_blk { "1" } else { "0" }
                ));
            }
            TransitionEffect::Dissolve => children.push_str("<p:dissolve/>"),
            TransitionEffect::Blinds { orient } => {
                children.push_str(&format!("<p:blinds dir=\"{}\"/>", orient.as_str()));
            }
            TransitionEffect::Checker { orient } => {
                children.push_str(&format!("<p:checker dir=\"{}\"/>", orient.as_str()));
            }
            TransitionEffect::Comb { orient } => {
                children.push_str(&format!("<p:comb dir=\"{}\"/>", orient.as_str()));
            }
            TransitionEffect::Strips { dir } => {
                children.push_str(&format!("<p:strips dir=\"{}\"/>", dir.as_str()));
            }
            TransitionEffect::RandomBar { orient } => {
                children.push_str(&format!("<p:randomBar dir=\"{}\"/>", orient.as_str()));
            }
            TransitionEffect::Wedge => children.push_str("<p:wedge/>"),
            TransitionEffect::Newsflash => children.push_str("<p:newsflash/>"),
            TransitionEffect::Texture(texture) => texture.append_xml(&mut children),
            TransitionEffect::Circle => children.push_str("<p:circle/>"),
            TransitionEffect::Diamond => children.push_str("<p:diamond/>"),
            TransitionEffect::Plus => children.push_str("<p:plus/>"),
            TransitionEffect::WheelReverse { spokes } => {
                children.push_str(&format!("<p14:wheelReverse spokes=\"{spokes}\"/>"));
            }
            TransitionEffect::Wheel { spokes } => {
                children.push_str(&format!("<p:wheel spokes=\"{spokes}\"/>"));
            }
            TransitionEffect::Complex(effect) => effect.append_xml(&mut children),
            TransitionEffect::Unknown { raw_xml, .. } => return Ok(raw_xml.clone()),
        }

        match &self.sound {
            SoundAction::None => {}
            SoundAction::StopPreviousSound => {
                children.push_str("<p:sndAc><p:endSnd/></p:sndAc>");
            }
            SoundAction::StartSound {
                rel_id,
                name,
                loop_sound,
            } => {
                let loop_attr = if *loop_sound { " loop=\"1\"" } else { "" };
                let r_ns_attr = if !declares("r", R_NS) {
                    format!(" xmlns:r=\"{R_NS}\"")
                } else {
                    String::new()
                };
                let name_attr = match name {
                    Some(name) => format!(" name=\"{}\"", sound_attribute(name)),
                    None => String::new(),
                };
                children.push_str(&format!(
                    "<p:sndAc><p:stSnd{loop_attr}><p:snd{r_ns_attr} r:embed=\"{}\"{name_attr}/></p:stSnd></p:sndAc>",
                    sound_attribute(rel_id)
                ));
            }
        }

        if children.is_empty() {
            Ok(format!("<p:transition{attrs}/>"))
        } else {
            Ok(format!("<p:transition{attrs}>{children}</p:transition>"))
        }
    }
}

// Literal XML attribute whitespace is normalized to spaces on reopen.
fn sound_attribute(value: &str) -> String {
    xml_escape_attr(value)
        .replace('\t', "&#9;")
        .replace('\n', "&#10;")
        .replace('\r', "&#13;")
}

pub(crate) fn parse_bool(raw: &str) -> Option<bool> {
    match raw {
        "1" | "true" | "on" => Some(true),
        "0" | "false" | "off" => Some(false),
        _ => None,
    }
}

fn collect_namespace_hints(node: Node<'_, '_>) -> Vec<String> {
    let mut hints = BTreeSet::new();
    for desc in node.descendants() {
        if desc.is_element() {
            if let Some(ns) = desc.tag_name().namespace() {
                if ns != PM_NS {
                    hints.insert(ns);
                }
            }
            for attr in desc.attributes() {
                if let Some(ns) = attr.namespace() {
                    if ns != "http://www.w3.org/2000/xmlns/" {
                        hints.insert(ns);
                    }
                }
            }
        }
    }
    hints.into_iter().map(str::to_owned).collect()
}

pub(crate) fn is_only_known_attrs(node: Node<'_, '_>, allowed: &[(&str, Option<&str>)]) -> bool {
    if node.attributes().len() > allowed.len() {
        return false;
    }
    for attr in node.attributes() {
        let limit = if matches!(attr.name(), "embed" | "name" | "Requires") {
            MAX_ATTRIBUTE_BYTES
        } else {
            32
        };
        if attr.value().len() > limit {
            return false;
        }
        let found = allowed
            .iter()
            .any(|(name, ns)| attr.name() == *name && attr.namespace() == *ns);
        if !found {
            return false;
        }
    }
    true
}

fn parse_effect(node: Node<'_, '_>) -> Option<TransitionEffect> {
    if !element_children(node).is_empty() || has_non_whitespace_text(node) {
        return None;
    }
    // Effect parameters are short tokens. Preserve oversized input as unknown.
    if node.attributes().len() > 3 || node.attributes().any(|a| a.value().len() > 32) {
        return None;
    }
    let ns = node.tag_name().namespace()?;
    let local = node.tag_name().name();
    match (ns, local) {
        (PM_NS, "fade") => {
            if !is_only_known_attrs(node, &[("thruBlk", None)]) {
                return None;
            }
            let thru_blk = match node.attribute("thruBlk") {
                None => false,
                Some(raw) => parse_bool(raw)?,
            };
            Some(TransitionEffect::Fade { thru_blk })
        }
        (PM_NS, "cut") => {
            if !is_only_known_attrs(node, &[("thruBlk", None)]) {
                return None;
            }
            let thru_blk = match node.attribute("thruBlk") {
                None => false,
                Some(raw) => parse_bool(raw)?,
            };
            Some(TransitionEffect::Cut { thru_blk })
        }
        (PM_NS, "push") => {
            if !is_only_known_attrs(node, &[("dir", None)]) {
                return None;
            }
            let dir = match node.attribute("dir") {
                None => CardinalDirection::Left,
                Some(raw) => CardinalDirection::parse(raw)?,
            };
            Some(TransitionEffect::Push { dir })
        }
        (PM_NS, "wipe") => {
            if !is_only_known_attrs(node, &[("dir", None)]) {
                return None;
            }
            let dir = match node.attribute("dir") {
                None => CardinalDirection::Left,
                Some(raw) => CardinalDirection::parse(raw)?,
            };
            Some(TransitionEffect::Wipe { dir })
        }
        (PM_NS, "split") => {
            if !is_only_known_attrs(node, &[("orient", None), ("dir", None)]) {
                return None;
            }
            let orient = match node.attribute("orient") {
                None => TransitionOrientation::Horizontal,
                Some(raw) => TransitionOrientation::parse(raw)?,
            };
            let dir = match node.attribute("dir") {
                None => SplitDirection::Out,
                Some(raw) => SplitDirection::parse(raw)?,
            };
            Some(TransitionEffect::Split { orient, dir })
        }
        (PM_NS, "cover") => {
            if !is_only_known_attrs(node, &[("dir", None)]) {
                return None;
            }
            let dir = match node.attribute("dir") {
                None => EightDirection::Left,
                Some(raw) => EightDirection::parse(raw)?,
            };
            Some(TransitionEffect::Cover { dir })
        }
        (PM_NS, "pull") => {
            if !is_only_known_attrs(node, &[("dir", None)]) {
                return None;
            }
            let dir = match node.attribute("dir") {
                None => EightDirection::Left,
                Some(raw) => EightDirection::parse(raw)?,
            };
            Some(TransitionEffect::Uncover { dir })
        }
        (P14_NS, "reveal") => {
            if !is_only_known_attrs(node, &[("dir", None), ("thruBlk", None)]) {
                return None;
            }
            let dir = match node.attribute("dir") {
                None => RevealDirection::Left,
                Some(raw) => RevealDirection::parse(raw)?,
            };
            let thru_blk = match node.attribute("thruBlk") {
                None => false,
                Some(raw) => parse_bool(raw)?,
            };
            Some(TransitionEffect::Reveal { dir, thru_blk })
        }
        (PM_NS, "dissolve") => is_only_known_attrs(node, &[]).then_some(TransitionEffect::Dissolve),
        (PM_NS, "blinds" | "checker" | "comb" | "randomBar") => {
            if !is_only_known_attrs(node, &[("dir", None)]) {
                return None;
            }
            // Accept the author-facing spelling while emitting canonical horz.
            let orient = match node.attribute("dir") {
                None | Some("horiz") => TransitionOrientation::Horizontal,
                Some(raw) => TransitionOrientation::parse(raw)?,
            };
            Some(match local {
                "blinds" => TransitionEffect::Blinds { orient },
                "checker" => TransitionEffect::Checker { orient },
                "comb" => TransitionEffect::Comb { orient },
                _ => TransitionEffect::RandomBar { orient },
            })
        }
        (PM_NS, "strips") => {
            if !is_only_known_attrs(node, &[("dir", None)]) {
                return None;
            }
            let dir = match node.attribute("dir") {
                // ECMA-376 Part 1 §19.5.79 (`CT_CornerDirectionTransition`): default is `lu`.
                None => OrdinalDirection::LeftUp,
                Some(raw) => OrdinalDirection::parse(raw)?,
            };
            Some(TransitionEffect::Strips { dir })
        }
        (PM_NS, "wedge") => is_only_known_attrs(node, &[]).then_some(TransitionEffect::Wedge),
        (PM_NS, "newsflash") => {
            is_only_known_attrs(node, &[]).then_some(TransitionEffect::Newsflash)
        }
        (PM_NS, "circle") => is_only_known_attrs(node, &[]).then_some(TransitionEffect::Circle),
        (PM_NS, "diamond") => is_only_known_attrs(node, &[]).then_some(TransitionEffect::Diamond),
        (PM_NS, "plus") => is_only_known_attrs(node, &[]).then_some(TransitionEffect::Plus),
        (PM_NS, "wheel") | (P14_NS, "wheelReverse") => {
            if !is_only_known_attrs(node, &[("spokes", None)]) {
                return None;
            }
            let spokes = match node.attribute("spokes") {
                None => DEFAULT_WHEEL_SPOKES,
                Some(raw) => {
                    let parsed = raw.parse::<u8>().ok()?;
                    if !(1..=8).contains(&parsed) {
                        return None;
                    }
                    parsed
                }
            };
            Some(if ns == P14_NS {
                TransitionEffect::WheelReverse { spokes }
            } else {
                TransitionEffect::Wheel { spokes }
            })
        }
        (PM_NS, "random") => is_only_known_attrs(node, &[])
            .then_some(TransitionEffect::Complex(ComplexTransition::Random)),
        (P14_NS, "flash") => is_only_known_attrs(node, &[])
            .then_some(TransitionEffect::Complex(ComplexTransition::Flash)),
        (P14_NS, "warp") if is_only_known_attrs(node, &[("dir", None)]) => {
            Some(TransitionEffect::Complex(ComplexTransition::Warp {
                dir: SplitDirection::parse(node.attribute("dir").unwrap_or("out"))?,
            }))
        }
        (P14_NS, _) => crate::TextureEffect::parse_p14(node)
            .map(TransitionEffect::Texture)
            .or_else(|| SpatialTransition::parse(node).map(TransitionEffect::Spatial)),
        (P15_NS, "prstTrans") => parse_preset(node),
        _ => None,
    }
}

fn parse_preset(node: Node<'_, '_>) -> Option<TransitionEffect> {
    let spatial = SpatialTransition::parse(node)?;
    // The spatial writer supplies both axes even at the default. Their
    // presence distinguishes the shared presets, regardless of boolean spelling.
    if node.has_attribute("invX") && node.has_attribute("invY") {
        return Some(TransitionEffect::Spatial(spatial));
    }
    if let SpatialTransition::Preset {
        preset,
        inv_x: false,
        inv_y: false,
    } = spatial
    {
        return Some(match preset {
            PaperPreset::Fracture => TransitionEffect::Texture(crate::TextureEffect::Fracture),
            PaperPreset::Crush => TransitionEffect::Texture(crate::TextureEffect::Crush),
            PaperPreset::Curtains => TransitionEffect::Texture(crate::TextureEffect::Curtains),
            PaperPreset::FallOver => TransitionEffect::Complex(ComplexTransition::FallOver),
            PaperPreset::Wind => TransitionEffect::Complex(ComplexTransition::Wind),
            _ => TransitionEffect::Spatial(spatial),
        });
    }
    Some(TransitionEffect::Spatial(spatial))
}

fn parse_sound_action(node: Node<'_, '_>) -> Option<SoundAction> {
    if !is_only_known_attrs(node, &[]) || has_non_whitespace_text(node) {
        return None;
    }
    let kids = element_children(node);
    if kids.is_empty() {
        return Some(SoundAction::None);
    }
    if kids.len() != 1 {
        return None;
    }
    let child = kids[0];
    if is_el(child, PM_NS, "endSnd") {
        if !is_only_known_attrs(child, &[])
            || !element_children(child).is_empty()
            || has_non_whitespace_text(child)
        {
            return None;
        }
        return Some(SoundAction::StopPreviousSound);
    }
    if is_el(child, PM_NS, "stSnd") {
        if !is_only_known_attrs(child, &[("loop", None)]) || has_non_whitespace_text(child) {
            return None;
        }
        let loop_sound = match child.attribute("loop") {
            None => false,
            Some(raw) => parse_bool(raw)?,
        };
        let snd_kids = element_children(child);
        if snd_kids.len() != 1 || !is_el(snd_kids[0], PM_NS, "snd") {
            return None;
        }
        let snd = snd_kids[0];
        if !is_only_known_attrs(snd, &[("embed", Some(R_NS)), ("name", None)])
            || !element_children(snd).is_empty()
            || has_non_whitespace_text(snd)
        {
            return None;
        }
        let rel_id = snd.attribute((R_NS, "embed"))?.to_owned();
        if rel_id.trim().is_empty() {
            return None;
        }
        let name = snd.attribute("name").map(str::to_owned);
        return Some(SoundAction::StartSound {
            rel_id,
            name,
            loop_sound,
        });
    }
    None
}

fn parse_transition_metadata(
    node: Node<'_, '_>,
) -> (
    Option<TransitionSpeed>,
    Option<u32>,
    bool,
    Option<u32>,
    SoundAction,
    bool,
) {
    let mut is_unknown = false;
    if !is_only_known_attrs(
        node,
        &[
            ("spd", None),
            ("advClick", None),
            ("advTm", None),
            ("dur", Some(P14_NS)),
        ],
    ) {
        is_unknown = true;
    }

    let speed = match node.attribute("spd") {
        None => None,
        Some(raw) => match TransitionSpeed::parse(raw) {
            Some(speed) => Some(speed),
            None => {
                is_unknown = true;
                None
            }
        },
    };
    let advance_on_click = match node.attribute("advClick") {
        None => true,
        Some(raw) => match parse_bool(raw) {
            Some(val) => val,
            None => {
                is_unknown = true;
                true
            }
        },
    };
    let advance_after_ms = match node.attribute("advTm") {
        None => None,
        Some(raw) => match raw
            .parse::<u32>()
            .ok()
            .filter(|v| *v <= MAX_ADVANCE_AFTER_MS)
        {
            Some(val) => Some(val),
            None => {
                is_unknown = true;
                None
            }
        },
    };
    let duration_ms = match node.attribute((P14_NS, "dur")) {
        None => None,
        Some(raw) => match raw
            .parse::<u32>()
            .ok()
            .filter(|v| *v > 0 && *v <= MAX_TRANSITION_DURATION_MS)
        {
            Some(val) => Some(val),
            None => {
                is_unknown = true;
                None
            }
        },
    };

    let mut sound = SoundAction::None;
    let mut saw_sound = false;
    for child in element_children(node) {
        if is_el(child, PM_NS, "sndAc") {
            if saw_sound {
                is_unknown = true;
            } else {
                saw_sound = true;
                match parse_sound_action(child) {
                    Some(parsed) => sound = parsed,
                    None => is_unknown = true,
                }
            }
        }
    }

    (
        speed,
        duration_ms,
        advance_on_click,
        advance_after_ms,
        sound,
        is_unknown,
    )
}

/// Parse a direct `<p:transition>` element from a slide.
///
/// Any unknown effect element, unknown attribute, extra child element, or
/// unrecognized option is preserved **verbatim** in
/// [`TransitionEffect::Unknown`].
pub(crate) fn parse_transition_element(
    node: Node<'_, '_>,
    xml: &str,
    part: &str,
) -> Result<SlideTransition, ReadOnlyReason> {
    check_transition_bounds(node, part)?;
    let raw_xml = xml
        .get(node.range())
        .ok_or_else(|| {
            ro(
                ReadOnlyCode::UnsupportedSlide,
                format!("{part}: p:transition byte range vanished"),
            )
        })?
        .to_owned();

    let (speed, duration_ms, advance_on_click, advance_after_ms, sound, mut is_unknown) =
        parse_transition_metadata(node);
    if has_non_whitespace_text(node) {
        is_unknown = true;
    }

    let mut effect: Option<TransitionEffect> = None;
    for child in element_children(node) {
        if is_el(child, PM_NS, "sndAc") {
            continue;
        }
        if effect.is_some() {
            is_unknown = true;
            break;
        }
        match parse_effect(child) {
            Some(parsed) => effect = Some(parsed),
            None => {
                is_unknown = true;
                break;
            }
        }
    }

    let final_effect = if is_unknown {
        TransitionEffect::Unknown {
            raw_xml,
            namespace_hints: collect_namespace_hints(node),
        }
    } else {
        effect.unwrap_or(TransitionEffect::None)
    };

    Ok(SlideTransition {
        effect: final_effect,
        speed,
        duration_ms,
        sound,
        advance_on_click,
        advance_after_ms,
    })
}

fn validate_alternate_content_branches<'a, 'input>(
    node: Node<'a, 'input>,
    part: &str,
) -> Result<Node<'a, 'input>, ReadOnlyReason> {
    if has_non_whitespace_text(node) {
        return Err(ro(
            ReadOnlyCode::UnsupportedSlide,
            format!("{part}: mc:AlternateContent contains mixed text"),
        ));
    }
    let mut primary_transition = None;
    for branch in node.children().filter(Node::is_element) {
        if !(is_el(branch, MC_NS, "Choice") || is_el(branch, MC_NS, "Fallback")) {
            return Err(ro(
                ReadOnlyCode::UnsupportedSlide,
                format!(
                    "{part}: mc:AlternateContent child {} is outside the transition slice",
                    element_label(branch)
                ),
            ));
        }
        if has_non_whitespace_text(branch) {
            return Err(ro(
                ReadOnlyCode::UnsupportedSlide,
                format!("{part}: mc:AlternateContent branch contains mixed text"),
            ));
        }
        let branch_kids = element_children(branch);
        if branch_kids.len() != 1 || !is_el(branch_kids[0], PM_NS, "transition") {
            return Err(ro(
                ReadOnlyCode::UnsupportedSlide,
                format!("{part}: mc:AlternateContent branch must wrap exactly one p:transition"),
            ));
        }
        primary_transition.get_or_insert(branch_kids[0]);
    }
    primary_transition.ok_or_else(|| {
        ro(
            ReadOnlyCode::UnsupportedSlide,
            format!("{part}: mc:AlternateContent must contain transition branches"),
        )
    })
}

pub(crate) struct TransitionChoice<'a, 'input> {
    pub transition: Node<'a, 'input>,
    // Only Morph understands p159. D05 reads the selected timing metadata
    // but must keep the entire wrapper opaque, even for a familiar child.
    pub requires_morph: bool,
}

// Resolve Requires in each Choice's own namespace context. D05 and Morph
// must agree on the first eligible branch. All branches are validated first.
pub(crate) fn supported_choice<'a, 'input>(
    node: Node<'a, 'input>,
) -> Option<TransitionChoice<'a, 'input>> {
    if !is_only_known_attrs(node, &[]) {
        return None;
    }
    let mut selected = None;
    let mut saw_fallback = false;
    for branch in node.children().filter(Node::is_element) {
        if saw_fallback {
            return None;
        }
        if is_el(branch, MC_NS, "Fallback") {
            if !is_only_known_attrs(branch, &[]) {
                return None;
            }
            saw_fallback = true;
            continue;
        }
        if !is_only_known_attrs(branch, &[("Requires", None)]) {
            return None;
        }
        let requires = branch.attribute("Requires")?.trim_ascii();
        if requires.is_empty() {
            return None;
        }
        if selected.is_some() {
            continue;
        }
        let mut requires_morph = false;
        let supported = requires.split_ascii_whitespace().all(|prefix| {
            match branch.lookup_namespace_uri(Some(prefix)) {
                Some(PM_NS | P14_NS | P15_NS) => true,
                Some(P159_NS) => {
                    requires_morph = true;
                    true
                }
                _ => false,
            }
        });
        if supported {
            selected = Some(TransitionChoice {
                transition: branch.first_element_child()?,
                requires_morph,
            });
        }
    }
    selected
}

/// Parse an `<mc:AlternateContent>` block directly under `p:sld`.
///
/// Only admitted when every `mc:Choice` / `mc:Fallback` branch contains solely
/// a single `<p:transition>` element (no smuggled `p:timing`, `p:pic`, etc.).
///
/// Play the first choice whose required namespaces are understood. If no
/// choice qualifies or its transition is opaque, preserve the entire wrapper
/// as [`TransitionEffect::Unknown`] without substituting a compatibility fade.
pub(crate) fn parse_alternate_content_transition(
    node: Node<'_, '_>,
    xml: &str,
    part: &str,
) -> Result<SlideTransition, ReadOnlyReason> {
    check_transition_bounds(node, part)?;
    let primary_transition = validate_alternate_content_branches(node, part)?;

    let selected = supported_choice(node);
    let node_to_read = selected
        .as_ref()
        .map_or(primary_transition, |choice| choice.transition);
    let mut transition = parse_transition_element(node_to_read, xml, part)?;
    if selected.is_some_and(|choice| !choice.requires_morph) && !transition.is_unknown() {
        return Ok(transition);
    }

    let raw_xml = xml
        .get(node.range())
        .ok_or_else(|| {
            ro(
                ReadOnlyCode::UnsupportedSlide,
                format!("{part}: mc:AlternateContent byte range vanished"),
            )
        })?
        .to_owned();

    transition.effect = TransitionEffect::Unknown {
        raw_xml,
        namespace_hints: collect_namespace_hints(node),
    };
    Ok(transition)
}

fn find_transition_node<'a, 'input>(root: Node<'a, 'input>) -> Option<Node<'a, 'input>> {
    element_children(root)
        .into_iter()
        .find(|node| is_el(*node, PM_NS, "transition") || is_el(*node, MC_NS, "AlternateContent"))
}

fn parse_wrapped_unknown(raw_xml: &str, decls: &str) -> Result<SlideTransition, TransitionError> {
    let wrapped = format!("<_sj_wrap {decls}>{raw_xml}</_sj_wrap>");
    let doc = parse_xml("transition", &wrapped)
        .map_err(|reason| TransitionError::InvalidUnknownXml(reason.detail))?;
    let wrapper = doc.root_element();
    if has_non_whitespace_text(wrapper) {
        return Err(TransitionError::InvalidUnknownXml(
            "unknown transition XML must not contain stray text outside the element".to_owned(),
        ));
    }
    let kids = element_children(wrapper);
    if kids.len() != 1 {
        return Err(TransitionError::InvalidUnknownXml(
            "unknown transition XML must contain exactly one root element".to_owned(),
        ));
    }
    parse_transition_node(kids[0], &wrapped)
}

fn parse_unknown_raw_xml(
    raw_xml: &str,
    root: Option<Node<'_, '_>>,
) -> Result<SlideTransition, TransitionError> {
    if raw_xml.len() > MAX_TRANSITION_BYTES {
        return Err(TransitionError::InvalidUnknownXml(
            "transition too large".into(),
        ));
    }
    if raw_xml.trim().is_empty() {
        return Err(TransitionError::EmptyUnknownXml);
    }
    if let Some(root) = root {
        return parse_wrapped_unknown(raw_xml, &root_ns_decls(root));
    }
    match parse_xml("transition", raw_xml) {
        Ok(doc) => parse_transition_node(doc.root_element(), raw_xml),
        Err(reason) if reason.detail.contains("unknown namespace prefix") => {
            // Verbatim slices extracted from a slide may inherit xmlns:*
            // declarations from the enclosing `<p:sld>`. Re-validate with
            // standard PresentationML/compatibility prefixes bound.
            let decls = format!(
                "xmlns:p=\"{PM_NS}\" xmlns:r=\"{R_NS}\" xmlns:p14=\"{P14_NS}\" \
                 xmlns:p15=\"{}\" xmlns:p159=\"{}\" xmlns:mc=\"{MC_NS}\"",
                crate::ooxml::P15_NS,
                crate::ooxml::P159_NS
            );
            parse_wrapped_unknown(raw_xml, &decls)
        }
        Err(reason) => Err(TransitionError::InvalidUnknownXml(reason.detail)),
    }
}

fn root_ns_decls(root: Node<'_, '_>) -> String {
    let mut out = String::new();
    for ns in root.namespaces() {
        let escaped = xml_escape_attr(ns.uri());
        match ns.name() {
            Some(prefix) => out.push_str(&format!(" xmlns:{prefix}=\"{escaped}\"")),
            None => out.push_str(&format!(" xmlns=\"{escaped}\"")),
        }
    }
    out
}

// Playback only needs the selected branch. Ordinary edits may replace the
// entire wrapper only when the writer can reproduce its compatibility path.
fn can_rewrite_transition(node: Node<'_, '_>, xml: &str, parsed: &SlideTransition) -> bool {
    if is_el(node, PM_NS, "transition") {
        return !parsed.is_unknown();
    }
    let Some((_, uri)) = parsed.effect.extension_ns() else {
        return false;
    };
    let branches = element_children(node);
    let [choice, fallback] = branches.as_slice() else {
        return false;
    };
    if !is_el(*fallback, MC_NS, "Fallback")
        || choice.lookup_namespace_uri(choice.attribute("Requires")) != Some(uri)
    {
        return false;
    }
    let Some(child) = fallback.first_element_child() else {
        return false;
    };
    parse_transition_element(child, xml, "slide")
        .is_ok_and(|compat| compat == parsed.compatibility_fade())
}

fn parse_transition_node(
    node: Node<'_, '_>,
    xml: &str,
) -> Result<SlideTransition, TransitionError> {
    if is_el(node, MC_NS, "AlternateContent") {
        parse_alternate_content_transition(node, xml, "slide")
    } else if is_el(node, PM_NS, "transition") {
        parse_transition_element(node, xml, "slide")
    } else {
        return Err(TransitionError::InvalidUnknownXml(
            "unknown transition root must be p:transition or mc:AlternateContent".to_owned(),
        ));
    }
    .map_err(|reason| TransitionError::InvalidUnknownXml(reason.detail))
}

/// Set or replace a slide's transition XML. Replacing an unknown transition
/// or a wrapper with branches the writer cannot reproduce requires opt-in.
pub(crate) fn splice_slide_transition(
    xml: &str,
    transition: &SlideTransition,
    allow_overwrite_unknown: bool,
) -> Result<String, TransitionError> {
    let doc = parse_xml("slide", xml)
        .map_err(|reason| TransitionError::InvalidUnknownXml(reason.detail))?;
    let root = doc.root_element();
    if !is_el(root, PM_NS, "sld") {
        return Err(TransitionError::InvalidUnknownXml(
            "slide root is not p:sld".to_owned(),
        ));
    }
    transition.validate_in_slide(Some(root))?;

    let existing = find_transition_node(root);
    let slide_markup = |wrapped| {
        if transition.effect.extension_ns().is_some()
            && (wrapped
                || matches!(
                    transition.effect,
                    TransitionEffect::Spatial(_)
                        | TransitionEffect::Texture(_)
                        | TransitionEffect::WheelReverse { .. }
                ))
        {
            transition.to_alternate_content_xml()
        } else {
            transition.to_xml_with_namespaces(|prefix, uri| {
                root.lookup_namespace_uri(Some(prefix)) == Some(uri)
            })
        }
    };
    if let Some(node) = existing {
        let existing_raw = xml.get(node.range()).ok_or_else(|| {
            TransitionError::InvalidUnknownXml("existing transition range vanished".to_owned())
        })?;
        if let TransitionEffect::Unknown { raw_xml, .. } = &transition.effect {
            if existing_raw == raw_xml.as_str() {
                return Ok(xml.to_owned());
            }
        }
        if !allow_overwrite_unknown {
            let parsed = parse_transition_node(node, xml)?;
            if !can_rewrite_transition(node, xml, &parsed) {
                if &parsed == transition {
                    return Ok(xml.to_owned());
                }
                return Err(TransitionError::UnknownOverwriteRefused);
            }
        }
        let markup = slide_markup(is_el(node, MC_NS, "AlternateContent"))?;
        if existing_raw == markup {
            return Ok(xml.to_owned());
        }
        return splice(xml, node.range().start, node.range().end, &markup).ok_or_else(|| {
            TransitionError::InvalidUnknownXml("could not splice transition element".to_owned())
        });
    }

    let markup = slide_markup(false)?;
    let root_slice = xml
        .get(root.range())
        .ok_or_else(|| TransitionError::InvalidUnknownXml("p:sld range vanished".to_owned()))?;
    let close_offset = root_slice
        .rfind("</")
        .ok_or_else(|| TransitionError::InvalidUnknownXml("p:sld has no closing tag".to_owned()))?;
    let insert_at = root.range().start + close_offset;
    splice(xml, insert_at, insert_at, &markup).ok_or_else(|| {
        TransitionError::InvalidUnknownXml("could not insert transition element".to_owned())
    })
}

/// Removing an opaque transition or noncanonical wrapper requires opt-in.
pub(crate) fn remove_slide_transition(
    xml: &str,
    allow_remove_unknown: bool,
) -> Result<String, TransitionError> {
    let doc = parse_xml("slide", xml)
        .map_err(|reason| TransitionError::InvalidUnknownXml(reason.detail))?;
    let root = doc.root_element();
    let Some(node) = find_transition_node(root) else {
        return Ok(xml.to_owned());
    };
    if !allow_remove_unknown {
        let parsed = parse_transition_node(node, xml)?;
        if !can_rewrite_transition(node, xml, &parsed) {
            return Err(TransitionError::UnknownOverwriteRefused);
        }
    }
    splice(xml, node.range().start, node.range().end, "").ok_or_else(|| {
        TransitionError::InvalidUnknownXml("could not remove transition element".to_owned())
    })
}

#[cfg(test)]
mod playback_tests {
    use super::*;
    use crate::{
        FocusTarget, SlideId, SlideshowController, SlideshowDeck, SlideshowSlide,
        TransitionTimeline,
    };

    fn slide(markup: &str) -> String {
        format!(
            r#"<p:sld xmlns:p="{PM_NS}" xmlns:mc="{MC_NS}" xmlns:p14="{P14_NS}" xmlns:p15="{P15_NS}">{markup}</p:sld>"#
        )
    }

    fn read(xml: &str) -> SlideTransition {
        let doc = parse_xml("slide", xml).expect("slide XML");
        let node = find_transition_node(doc.root_element()).expect("transition");
        parse_transition_node(node, xml).expect("valid transition")
    }

    #[test]
    fn morph_metadata_must_match_on_insert_and_explicit_replacement() {
        use crate::morph::MorphMode;

        let empty = slide("");
        let original = MorphMode::Objects.transition();
        let existing = splice_slide_transition(&empty, &original, false).expect("insert Morph");
        let incoming = MorphMode::Words.transition();
        for edited in [
            incoming.clone().with_speed(TransitionSpeed::Slow),
            incoming.clone().with_duration_ms(900),
            incoming.clone().with_advance_on_click(false),
            incoming.clone().with_advance_after_ms(0),
            incoming.clone().with_sound(SoundAction::StopPreviousSound),
        ] {
            assert!(matches!(
                edited.to_xml(),
                Err(TransitionError::InvalidUnknownXml(_))
            ));
            for (xml, replace) in [(&empty, false), (&existing, true)] {
                assert!(matches!(
                    splice_slide_transition(xml, &edited, replace),
                    Err(TransitionError::InvalidUnknownXml(_))
                ));
            }
        }
        let replaced = splice_slide_transition(&existing, &incoming, true).expect("replace Morph");
        assert_eq!(replaced, slide(&incoming.to_xml().expect("verbatim Morph")));
    }

    #[test]
    fn opaque_metadata_uses_the_destination_namespace_bindings() {
        let xml = format!(
            r#"<sld xmlns="{PM_NS}" xmlns:t="{P14_NS}" xmlns:m="{}" xmlns:rel="{R_NS}"></sld>"#,
            crate::ooxml::P159_NS
        );
        let raw = r#"<transition t:dur="750" advClick="0"><m:morph option="byWord"/><sndAc><stSnd><snd rel:embed="rId2"/></stSnd></sndAc></transition>"#;
        let expected = xml.replace("</sld>", &format!("{raw}</sld>"));
        let incoming = read(&expected);
        assert!(incoming.is_unknown());
        assert_eq!(incoming.duration_ms, Some(750));
        assert!(matches!(&incoming.sound, SoundAction::StartSound { .. }));
        assert_eq!(
            splice_slide_transition(&xml, &incoming, false).expect("inherited bindings"),
            expected
        );
        for uri in [P14_NS, R_NS] {
            let rebound = xml.replace(uri, "urn:other");
            assert!(matches!(
                splice_slide_transition(&rebound, &incoming, false),
                Err(TransitionError::InvalidUnknownXml(_))
            ));
        }
    }

    #[test]
    fn authored_transitions_bind_p_locally_when_needed() {
        for xml in [
            format!(r#"<sld xmlns="{PM_NS}"><cSld/></sld>"#),
            format!(r#"<s:sld xmlns:s="{PM_NS}"><s:cSld/></s:sld>"#),
            format!(r#"<s:sld xmlns:s="{PM_NS}" xmlns:p="urn:other"><s:cSld/></s:sld>"#),
            slide("<p:cSld/>"),
        ] {
            let fade = SlideTransition::new(TransitionEffect::Fade { thru_blk: false })
                .with_sound(SoundAction::StopPreviousSound);
            let updated = splice_slide_transition(&xml, &fade, false).expect("insert fade");
            assert_eq!(read(&updated), fade);
            assert_eq!(updated.matches(&format!(r#"xmlns:p="{PM_NS}""#)).count(), 1);

            let wheel = SlideTransition::new(TransitionEffect::WheelReverse { spokes: 4 });
            let wrapped = splice_slide_transition(&updated, &wheel, false).expect("wrap wheel");
            assert_eq!(read(&wrapped), wheel);
            let cleared = splice_slide_transition(&wrapped, &SlideTransition::none(), false)
                .expect("write empty transition");
            assert_eq!(read(&cleared), SlideTransition::none());
        }
    }

    #[test]
    fn standard_fade_in_choice_uses_extension_duration_and_preserves_wrapper() {
        let xml = slide(
            r#"<mc:AlternateContent>
            <mc:Choice Requires="p14"><p:transition p14:dur="1200"><p:fade/></p:transition></mc:Choice>
            <mc:Fallback><p:transition><p:fade/></p:transition></mc:Fallback>
        </mc:AlternateContent>"#,
        );
        let transition = read(&xml);
        assert_eq!(
            transition.effect,
            TransitionEffect::Fade { thru_blk: false }
        );
        let item = SlideshowSlide::new(SlideId(256), false, vec![], "")
            .with_transition(transition.clone());
        let controller =
            SlideshowController::new(SlideshowDeck::new(vec![item]), FocusTarget::new("slides"));
        controller.preflight_transitions().expect("basic fade");
        let mut preview = controller.preview_transition(0).expect("preview");
        preview.advance_ms(600);
        assert_eq!(preview.progress_fraction(), 0.5);
        assert_eq!(
            splice_slide_transition(&xml, &transition, false).expect("no-op"),
            xml
        );
        assert_eq!(
            remove_slide_transition(&xml, false),
            Err(TransitionError::UnknownOverwriteRefused)
        );
        assert_eq!(
            splice_slide_transition(&xml, &SlideTransition::none(), false),
            Err(TransitionError::UnknownOverwriteRefused)
        );
    }

    #[test]
    fn first_choice_requires_every_namespace_in_scope() {
        let xml = slide(&format!(
            r#"<mc:AlternateContent xmlns:ext="{P14_NS}">
            <mc:Choice xmlns:ext="urn:future" Requires="p15 ext"><p:transition><p:cut/></p:transition></mc:Choice>
            <mc:Choice Requires="ext p15"><p:transition ext:dur="850" advClick="0"><p:wipe/></p:transition></mc:Choice>
            <mc:Choice Requires="p14"><p:transition><p:fade/></p:transition></mc:Choice>
            <mc:Fallback><p:transition><p:circle/></p:transition></mc:Fallback>
        </mc:AlternateContent>"#
        ));
        assert_eq!(
            read(&xml),
            SlideTransition::new(TransitionEffect::Wipe {
                dir: CardinalDirection::Left
            })
            .with_duration_ms(850)
            .with_advance_on_click(false)
        );
        assert!(read(&xml.replace("p:wipe", "p:future")).is_unknown());
        assert!(read(&xml.replace(P14_NS, "urn:unsupported")).is_unknown());
        let invalid = xml.replace("<mc:Fallback>", "<mc:Fallback><p:timing/>");
        let doc = parse_xml("slide", &invalid).expect("well-formed XML");
        let node = find_transition_node(doc.root_element()).expect("wrapper");
        assert!(parse_alternate_content_transition(node, &invalid, "slide").is_err());
    }

    #[test]
    fn explicit_false_preset_axes_always_use_the_spatial_renderer() {
        for preset in [
            PaperPreset::Curtains,
            PaperPreset::Crush,
            PaperPreset::Fracture,
            PaperPreset::Wind,
            PaperPreset::FallOver,
        ] {
            for (x, y) in [("0", "0"), ("false", "false"), ("0", "false"), ("off", "0")] {
                let xml = slide(&format!(
                    r#"<p:transition><p15:prstTrans prst="{}" invX="{x}" invY="{y}"/></p:transition>"#,
                    preset.as_str()
                ));
                let effect = read(&xml).effect;
                assert_eq!(
                    effect,
                    TransitionEffect::Spatial(SpatialTransition::Preset {
                        preset,
                        inv_x: false,
                        inv_y: false
                    })
                );
                assert_eq!(
                    effect.required_capability(),
                    TransitionCapability::Perspective3d
                );
            }
        }
    }

    #[test]
    fn cut_through_black_has_an_intermediate_frame_without_explicit_duration() {
        let cut = read(&slide(
            r#"<p:transition><p:cut thruBlk="1"/></p:transition>"#,
        ));
        let (mut timeline, _) = TransitionTimeline::start_preview(SlideId(256), Some(&cut));
        timeline.advance_ms(TransitionSpeed::Fast.default_duration_ms() / 2);
        let frame = timeline.frame_descriptor(&cut.effect);
        assert_eq!(frame.black_backdrop_opacity, 1.0);
        assert!(!frame.outgoing.visible && !frame.incoming.visible);
        assert_eq!(cut.with_duration_ms(75).effective_duration_ms(), 75);
        assert_eq!(
            read(&slide("<p:transition><p:cut/></p:transition>")).effective_duration_ms(),
            0
        );
    }
}
