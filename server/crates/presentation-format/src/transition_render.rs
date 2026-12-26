//! D06 (#1141) deterministic slide-transition keyframe, occlusion, and
//! black-frame compositing model.
//!
//! Pure mathematical descriptor for any normalized progress `t ∈ [0.0, 1.0]`
//! (clamped and `NaN`-safe, zero panics). Strictly models slide transitions
//! ([`TransitionLayerKind::SlideTransition`]) — never object-level animations.
//!
//! Direction vectors follow ECMA-376 Part 1 §19.7.50 / §19.7.46
//! direction-of-motion semantics:
//! - `l`: moves left `(-1, 0)` (enters from right edge `+1`, exits left `-1`)
//! - `r`: moves right `(+1, 0)` (enters from left edge `-1`, exits right `+1`)
//! - `u`: moves up `(0, -1)` (enters from bottom edge `+1`, exits top `-1`)
//! - `d`: moves down `(0, +1)` (enters from top edge `-1`, exits bottom `+1`)
//! - `lu`, `ru`, `ld`, `rd`: corresponding diagonal combinations.

use crate::slideshow::TransitionLayerKind;
use crate::spatial::SpatialTransition;
use crate::transition::{
    CardinalDirection, EightDirection, OrdinalDirection, RevealDirection, SplitDirection,
    TransitionEffect, TransitionOrientation,
};

/// Gentle horizontal drift fraction (8% of slide width) for `p14:reveal`.
const REVEAL_DRIFT: f64 = 0.08;

/// Normalized rectangular clipping region in slide coordinates `[0.0, 1.0]`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NormalizedRect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl NormalizedRect {
    /// Full unclipped slide region `(0, 0, 1, 1)`.
    pub const FULL: Self = Self {
        x: 0.0,
        y: 0.0,
        width: 1.0,
        height: 1.0,
    };

    /// Empty fully-clipped region `(0, 0, 0, 0)`.
    pub const EMPTY: Self = Self {
        x: 0.0,
        y: 0.0,
        width: 0.0,
        height: 0.0,
    };

    pub fn is_full(self) -> bool {
        self.x == 0.0 && self.y == 0.0 && self.width == 1.0 && self.height == 1.0
    }

    pub fn is_empty(self) -> bool {
        self.width <= 0.0 || self.height <= 0.0
    }
}

/// Compositing state for one slide layer (outgoing or incoming) at a single
/// normalized transition progress `t ∈ [0.0, 1.0]`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SlideLayerFrame {
    pub visible: bool,
    pub opacity: f64,
    /// Horizontal offset in slide-width units (`0.0` centered, `-1.0` left, `+1.0` right).
    pub offset_x: f64,
    /// Vertical offset in slide-height units (`0.0` centered, `-1.0` top, `+1.0` bottom).
    pub offset_y: f64,
    pub clip_rect: NormalizedRect,
    /// Relative stacking order; higher `z_index` renders on top.
    pub z_index: i32,
}

impl SlideLayerFrame {
    pub(crate) const fn stationary(visible: bool, opacity: f64, z_index: i32) -> Self {
        Self {
            visible,
            opacity,
            offset_x: 0.0,
            offset_y: 0.0,
            clip_rect: NormalizedRect::FULL,
            z_index,
        }
    }

    pub(crate) const fn hidden(z_index: i32) -> Self {
        Self {
            visible: false,
            opacity: 0.0,
            offset_x: 0.0,
            offset_y: 0.0,
            clip_rect: NormalizedRect::FULL,
            z_index,
        }
    }
}

/// Direction, corner, or spoke discriminator for patterned/radial mask
/// effects (`uses_pattern_mask == true`) so distinct variants within the same
/// family yield distinct, reproducible [`TransitionFrameDescriptor`] values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransitionPatternParam {
    Complex(crate::ComplexTransition),
    Orientation(TransitionOrientation),
    Corner(OrdinalDirection),
    WheelSpokes(u8),
    Texture(crate::TextureEffect),
}

/// Deterministic compositing descriptor for a slide transition at normalized
/// progress `t ∈ [0.0, 1.0]`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TransitionFrameDescriptor {
    /// Clamped progress in `[0.0, 1.0]` (`NaN` maps safely to `0.0`).
    pub progress: f64,
    /// Always [`TransitionLayerKind::SlideTransition`].
    pub layer: TransitionLayerKind,
    /// Effect family label matching [`TransitionEffect::label`].
    pub effect_label: &'static str,
    /// For these frames the projected facets replace planar offsets and clips.
    pub spatial: Option<SpatialTransition>,
    pub outgoing: SlideLayerFrame,
    pub incoming: SlideLayerFrame,
    /// Solid black backdrop opacity (`0.0..=1.0`). Reaches `1.0` when
    /// `thru_blk == true` transitions pass through full black.
    pub black_backdrop_opacity: f64,
    /// `true` for patterned/multi-region mask effects (`dissolve`, `blinds`,
    /// `checker`, `comb`, `strips`, `randomBar`, `circle`, `diamond`, `plus`,
    /// `wheel`, `wedge`, `newsflash`, textures) whose full visual mask decomposes into sub-regions beyond a
    /// single rectangle.
    /// Use [`Self::composite_pattern`] for these frames. Incoming opacity
    /// represents fallback fade progress, never a second alpha multiplier.
    pub uses_pattern_mask: bool,
    /// Optional direction/orientation/spoke parameter for patterned and radial
    /// mask effects; `None` for non-parameterized or non-patterned effects.
    pub pattern_param: Option<TransitionPatternParam>,
}

/// Clamp arbitrary progress values into `[0.0, 1.0]`.
///
/// `NaN` and negative values map to `0.0` (normalized positive zero); values
/// above `1.0` (including `+∞`) map to `1.0`.
pub fn clamp_progress(raw: f64) -> f64 {
    if raw.is_nan() {
        return 0.0;
    }
    let clamped = raw.clamp(0.0, 1.0);
    if clamped == 0.0 {
        0.0
    } else {
        clamped
    }
}

fn norm_zero(value: f64) -> f64 {
    if value == 0.0 {
        0.0
    } else {
        value
    }
}

pub(crate) const fn cardinal_vector(dir: CardinalDirection) -> (f64, f64) {
    match dir {
        CardinalDirection::Left => (-1.0, 0.0),
        CardinalDirection::Right => (1.0, 0.0),
        CardinalDirection::Up => (0.0, -1.0),
        CardinalDirection::Down => (0.0, 1.0),
    }
}

const fn eight_vector(dir: EightDirection) -> (f64, f64) {
    match dir {
        EightDirection::Left => (-1.0, 0.0),
        EightDirection::Right => (1.0, 0.0),
        EightDirection::Up => (0.0, -1.0),
        EightDirection::Down => (0.0, 1.0),
        EightDirection::LeftUp => (-1.0, -1.0),
        EightDirection::RightUp => (1.0, -1.0),
        EightDirection::LeftDown => (-1.0, 1.0),
        EightDirection::RightDown => (1.0, 1.0),
    }
}

pub(crate) const fn reveal_sign(dir: RevealDirection) -> f64 {
    match dir {
        RevealDirection::Left => -1.0,
        RevealDirection::Right => 1.0,
    }
}

fn cross_fade_layers(t: f64) -> (SlideLayerFrame, SlideLayerFrame, f64) {
    // Source-over compositing: keep outgoing fully opaque underneath while
    // ramping incoming opacity from 0.0 -> 1.0 so there is zero backdrop
    // darkening at midpoint (t * incoming + (1 - t) * outgoing).
    let outgoing = SlideLayerFrame::stationary(t < 1.0, 1.0, 0);
    let incoming = SlideLayerFrame::stationary(t > 0.0, t, 1);
    (outgoing, incoming, 0.0)
}

fn fade_through_black_layers(t: f64) -> (SlideLayerFrame, SlideLayerFrame, f64) {
    // Keep the solid black backdrop opaque underneath (`1.0`) so composited
    // opacity stays `1.0` throughout (no partial-alpha backdrop bleed at
    // `t = 0.25` / `0.75`).
    if t <= 0.5 {
        let local = t * 2.0;
        let out_opacity = 1.0 - local;
        let outgoing = SlideLayerFrame::stationary(out_opacity > 0.0, out_opacity, 0);
        let incoming = SlideLayerFrame::hidden(1);
        (outgoing, incoming, 1.0)
    } else {
        let local = (t - 0.5) * 2.0;
        let outgoing = SlideLayerFrame::hidden(0);
        let incoming = SlideLayerFrame::stationary(local > 0.0, local, 1);
        (outgoing, incoming, 1.0)
    }
}

fn wipe_clip_rect(dir: CardinalDirection, t: f64) -> NormalizedRect {
    if t <= 0.0 {
        return NormalizedRect::EMPTY;
    }
    if t >= 1.0 {
        return NormalizedRect::FULL;
    }
    match dir {
        CardinalDirection::Left => NormalizedRect {
            x: 1.0 - t,
            y: 0.0,
            width: t,
            height: 1.0,
        },
        CardinalDirection::Right => NormalizedRect {
            x: 0.0,
            y: 0.0,
            width: t,
            height: 1.0,
        },
        CardinalDirection::Up => NormalizedRect {
            x: 0.0,
            y: 1.0 - t,
            width: 1.0,
            height: t,
        },
        CardinalDirection::Down => NormalizedRect {
            x: 0.0,
            y: 0.0,
            width: 1.0,
            height: t,
        },
    }
}

fn split_layers(
    orient: TransitionOrientation,
    dir: SplitDirection,
    t: f64,
) -> (SlideLayerFrame, SlideLayerFrame) {
    match dir {
        SplitDirection::Out => {
            let incoming_clip = match orient {
                TransitionOrientation::Horizontal => {
                    if t <= 0.0 {
                        NormalizedRect::EMPTY
                    } else if t >= 1.0 {
                        NormalizedRect::FULL
                    } else {
                        NormalizedRect {
                            x: 0.0,
                            y: 0.5 - 0.5 * t,
                            width: 1.0,
                            height: t,
                        }
                    }
                }
                TransitionOrientation::Vertical => {
                    if t <= 0.0 {
                        NormalizedRect::EMPTY
                    } else if t >= 1.0 {
                        NormalizedRect::FULL
                    } else {
                        NormalizedRect {
                            x: 0.5 - 0.5 * t,
                            y: 0.0,
                            width: t,
                            height: 1.0,
                        }
                    }
                }
            };
            let outgoing = SlideLayerFrame::stationary(t < 1.0, 1.0, 0);
            let incoming = SlideLayerFrame {
                visible: t > 0.0,
                opacity: 1.0,
                offset_x: 0.0,
                offset_y: 0.0,
                clip_rect: incoming_clip,
                z_index: 1,
            };
            (outgoing, incoming)
        }
        SplitDirection::In => {
            let outgoing_clip = match orient {
                TransitionOrientation::Horizontal => {
                    if t <= 0.0 {
                        NormalizedRect::FULL
                    } else if t >= 1.0 {
                        NormalizedRect::EMPTY
                    } else {
                        NormalizedRect {
                            x: 0.0,
                            y: 0.5 * t,
                            width: 1.0,
                            height: 1.0 - t,
                        }
                    }
                }
                TransitionOrientation::Vertical => {
                    if t <= 0.0 {
                        NormalizedRect::FULL
                    } else if t >= 1.0 {
                        NormalizedRect::EMPTY
                    } else {
                        NormalizedRect {
                            x: 0.5 * t,
                            y: 0.0,
                            width: 1.0 - t,
                            height: 1.0,
                        }
                    }
                }
            };
            let outgoing = SlideLayerFrame {
                visible: t < 1.0,
                opacity: 1.0,
                offset_x: 0.0,
                offset_y: 0.0,
                clip_rect: outgoing_clip,
                z_index: 1,
            };
            let incoming = SlideLayerFrame::stationary(t > 0.0, 1.0, 0);
            (outgoing, incoming)
        }
    }
}

/// Evaluate deterministic compositing state for `effect` at progress `raw_t`.
///
/// `raw_t` is safely clamped to `[0.0, 1.0]` (`NaN` maps to `0.0`). This
/// function never panics.
///
/// Note on [`TransitionEffect::Unknown`]: because unknown OOXML markup is
/// preserved verbatim on round-trip and its visual shader is out of scope, this
/// pure render helper falls back to a safe neutral cross-fade without altering
/// the underlying XML.
pub fn evaluate_transition_frame(
    effect: &TransitionEffect,
    raw_t: f64,
) -> TransitionFrameDescriptor {
    let t = clamp_progress(raw_t);
    let mut uses_pattern_mask = false;
    let mut pattern_param = None;
    let mut spatial = None;

    let (outgoing, incoming, black_backdrop_opacity) = match effect {
        TransitionEffect::Spatial(item) => {
            spatial = Some(*item);
            item.layers(t)
        }
        TransitionEffect::None => (
            SlideLayerFrame::hidden(0),
            SlideLayerFrame::stationary(true, 1.0, 1),
            0.0,
        ),
        TransitionEffect::Cut { thru_blk: false } => {
            if t < 0.5 {
                (
                    SlideLayerFrame::stationary(true, 1.0, 0),
                    SlideLayerFrame::hidden(1),
                    0.0,
                )
            } else {
                (
                    SlideLayerFrame::hidden(0),
                    SlideLayerFrame::stationary(true, 1.0, 1),
                    0.0,
                )
            }
        }
        TransitionEffect::Cut { thru_blk: true } => {
            if t <= 0.0 {
                (
                    SlideLayerFrame::stationary(true, 1.0, 0),
                    SlideLayerFrame::hidden(1),
                    0.0,
                )
            } else if t >= 1.0 {
                (
                    SlideLayerFrame::hidden(0),
                    SlideLayerFrame::stationary(true, 1.0, 1),
                    0.0,
                )
            } else {
                (SlideLayerFrame::hidden(0), SlideLayerFrame::hidden(1), 1.0)
            }
        }
        TransitionEffect::Fade { thru_blk: false } => cross_fade_layers(t),
        TransitionEffect::Fade { thru_blk: true } => fade_through_black_layers(t),
        TransitionEffect::Push { dir } => {
            let (dx, dy) = cardinal_vector(*dir);
            let outgoing = SlideLayerFrame {
                visible: t < 1.0,
                opacity: 1.0,
                offset_x: norm_zero(dx * t),
                offset_y: norm_zero(dy * t),
                clip_rect: NormalizedRect::FULL,
                z_index: 0,
            };
            let incoming = SlideLayerFrame {
                visible: t > 0.0,
                opacity: 1.0,
                offset_x: norm_zero(-dx * (1.0 - t)),
                offset_y: norm_zero(-dy * (1.0 - t)),
                clip_rect: NormalizedRect::FULL,
                z_index: 1,
            };
            (outgoing, incoming, 0.0)
        }
        TransitionEffect::Wipe { dir } => {
            let outgoing = SlideLayerFrame::stationary(t < 1.0, 1.0, 0);
            let incoming = SlideLayerFrame {
                visible: t > 0.0,
                opacity: 1.0,
                offset_x: 0.0,
                offset_y: 0.0,
                clip_rect: wipe_clip_rect(*dir, t),
                z_index: 1,
            };
            (outgoing, incoming, 0.0)
        }
        TransitionEffect::Split { orient, dir } => {
            let (outgoing, incoming) = split_layers(*orient, *dir, t);
            (outgoing, incoming, 0.0)
        }
        TransitionEffect::Cover { dir } => {
            let (dx, dy) = eight_vector(*dir);
            // Incoming slides OVER stationary outgoing.
            let outgoing = SlideLayerFrame::stationary(t < 1.0, 1.0, 0);
            let incoming = SlideLayerFrame {
                visible: t > 0.0,
                opacity: 1.0,
                offset_x: norm_zero(-dx * (1.0 - t)),
                offset_y: norm_zero(-dy * (1.0 - t)),
                clip_rect: NormalizedRect::FULL,
                z_index: 1,
            };
            (outgoing, incoming, 0.0)
        }
        TransitionEffect::Uncover { dir } => {
            let (dx, dy) = eight_vector(*dir);
            // Outgoing slides OFF revealing stationary incoming underneath.
            let outgoing = SlideLayerFrame {
                visible: t < 1.0,
                opacity: 1.0,
                offset_x: norm_zero(dx * t),
                offset_y: norm_zero(dy * t),
                clip_rect: NormalizedRect::FULL,
                z_index: 1,
            };
            let incoming = SlideLayerFrame::stationary(t > 0.0, 1.0, 0);
            (outgoing, incoming, 0.0)
        }
        TransitionEffect::Reveal { dir, thru_blk } => {
            let dx = reveal_sign(*dir);
            if !*thru_blk {
                // Full-viewport stationary opaque incoming underneath; outgoing
                // sits above it, fading out while sliding smoothly in `dir`.
                // Total composited opacity stays 1.0 everywhere across the
                // viewport (including the strip uncovered by outgoing's drift).
                let outgoing = SlideLayerFrame {
                    visible: t < 1.0,
                    opacity: 1.0 - t,
                    offset_x: norm_zero(dx * REVEAL_DRIFT * t),
                    offset_y: 0.0,
                    clip_rect: NormalizedRect::FULL,
                    z_index: 1,
                };
                let incoming = SlideLayerFrame::stationary(t > 0.0, 1.0, 0);
                (outgoing, incoming, 0.0)
            } else if t <= 0.5 {
                let local = t * 2.0;
                let out_opacity = 1.0 - local;
                let outgoing = SlideLayerFrame {
                    visible: out_opacity > 0.0,
                    opacity: out_opacity,
                    offset_x: norm_zero(dx * REVEAL_DRIFT * local),
                    offset_y: 0.0,
                    clip_rect: NormalizedRect::FULL,
                    z_index: 0,
                };
                let incoming = SlideLayerFrame::hidden(1);
                (outgoing, incoming, 1.0)
            } else {
                let local = (t - 0.5) * 2.0;
                let outgoing = SlideLayerFrame::hidden(0);
                let incoming = SlideLayerFrame {
                    visible: local > 0.0,
                    opacity: local,
                    offset_x: norm_zero(-dx * REVEAL_DRIFT * (1.0 - local)),
                    offset_y: 0.0,
                    clip_rect: NormalizedRect::FULL,
                    z_index: 1,
                };
                (outgoing, incoming, 1.0)
            }
        }
        TransitionEffect::Dissolve
        | TransitionEffect::Blinds { .. }
        | TransitionEffect::Checker { .. }
        | TransitionEffect::Comb { .. }
        | TransitionEffect::Strips { .. }
        | TransitionEffect::RandomBar { .. }
        | TransitionEffect::Texture(_)
        | TransitionEffect::Wedge
        | TransitionEffect::Newsflash
        | TransitionEffect::Circle
        | TransitionEffect::Diamond
        | TransitionEffect::Plus
        | TransitionEffect::WheelReverse { .. }
        | TransitionEffect::Wheel { .. } => {
            uses_pattern_mask = true;
            pattern_param = match effect {
                TransitionEffect::Blinds { orient }
                | TransitionEffect::Checker { orient }
                | TransitionEffect::Comb { orient }
                | TransitionEffect::RandomBar { orient } => {
                    Some(TransitionPatternParam::Orientation(*orient))
                }
                TransitionEffect::Texture(effect) => Some(TransitionPatternParam::Texture(*effect)),
                TransitionEffect::Strips { dir } => Some(TransitionPatternParam::Corner(*dir)),
                TransitionEffect::Wheel { spokes } | TransitionEffect::WheelReverse { spokes } => {
                    Some(TransitionPatternParam::WheelSpokes((*spokes).clamp(1, 8)))
                }
                _ => None,
            };
            let outgoing = SlideLayerFrame::stationary(t < 1.0, 1.0, 0);
            let incoming = SlideLayerFrame::stationary(t > 0.0, t, 1);
            (outgoing, incoming, 0.0)
        }
        TransitionEffect::Complex(effect) => {
            uses_pattern_mask = t > 0.0 && t < 1.0;
            pattern_param = uses_pattern_mask.then_some(TransitionPatternParam::Complex(*effect));
            // The sampler selects a single opaque source at every pixel.
            (
                SlideLayerFrame::stationary(t < 1.0, 1.0, 0),
                SlideLayerFrame::stationary(t > 0.0, 1.0, 1),
                0.0,
            )
        }
        TransitionEffect::Unknown { .. } => cross_fade_layers(t),
    };

    TransitionFrameDescriptor {
        progress: t,
        layer: TransitionLayerKind::SlideTransition,
        effect_label: effect.label(),
        spatial,
        outgoing,
        incoming,
        black_backdrop_opacity,
        uses_pattern_mask,
        pattern_param,
    }
}

/// Evaluate canonical `[start (0.0), mid (0.5), end (1.0)]` keyframes for
/// `effect`.
pub fn evaluate_transition_keyframes(effect: &TransitionEffect) -> [TransitionFrameDescriptor; 3] {
    [
        evaluate_transition_frame(effect, 0.0),
        evaluate_transition_frame(effect, 0.5),
        evaluate_transition_frame(effect, 1.0),
    ]
}
