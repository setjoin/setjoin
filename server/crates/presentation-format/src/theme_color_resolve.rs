//! Resolve DrawingML scheme colors from an already decoded theme and color map.
//! Transform order is significant. RGB and opacity are rounded to bytes only
//! after the last transform.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use crate::master_theme::{ColorScheme, ResolvedColor, RgbColor, ThemeColorSlot};

/// Effective `clrMap` attributes, including any layout or slide overrides.
pub type ColorMap<'a> = BTreeMap<&'a str, &'a str>;

/// DrawingML values in thousandths of a percent (`100_000` means 100%).
/// Offsets can be negative and modulation can exceed 100%. Each operation
/// clamps the resulting component to its valid range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ColorTransform {
    LumMod(i32),
    LumOff(i32),
    /// Fraction of the input retained when mixing with white in linear RGB.
    Tint(i32),
    /// Fraction of the input retained when mixing with black in linear RGB.
    Shade(i32),
    SatMod(i32),
    /// Replace opacity, leaving the unpremultiplied color intact.
    Alpha(i32),
}

impl ColorTransform {
    /// Decode a DrawingML element's local name and integer `val` attribute.
    pub fn parse(name: &str, value: i32) -> Option<Self> {
        Some(match name {
            "lumMod" => Self::LumMod(value),
            "lumOff" => Self::LumOff(value),
            "tint" => Self::Tint(value),
            "shade" => Self::Shade(value),
            "satMod" => Self::SatMod(value),
            "alpha" => Self::Alpha(value),
            _ => return None,
        })
    }
}

/// Follow aliases until a concrete scheme slot is reached, then apply its
/// mapping once. The target is a theme color even if it is also a map key.
pub fn resolve_slot(name: &str, map: &ColorMap<'_>) -> Option<ThemeColorSlot> {
    let mut current = name;
    // A chain longer than the number of explicit mappings revisits a key.
    for _ in 0..=map.len() {
        let Some(&target) = map.get(current) else {
            return match current {
                "bg1" => Some(ThemeColorSlot::Lt1),
                "tx1" => Some(ThemeColorSlot::Dk1),
                "bg2" => Some(ThemeColorSlot::Lt2),
                "tx2" => Some(ThemeColorSlot::Dk2),
                _ => ThemeColorSlot::parse(current),
            };
        };
        if ThemeColorSlot::parse(current).is_some() {
            return ThemeColorSlot::parse(target);
        }
        current = target;
    }
    None
}

/// Resolve a `schemeClr` name and its transforms in document order.
pub fn resolve_theme_color(
    scheme: &ColorScheme,
    map: &ColorMap<'_>,
    name: &str,
    transforms: &[ColorTransform],
) -> Option<ResolvedColor> {
    let slot = resolve_slot(name, map)?;
    Some(apply_transforms(scheme.get(slot), transforms))
}

fn unit(value: f64) -> f64 {
    if value.is_nan() {
        0.0
    } else {
        value.clamp(0.0, 1.0)
    }
}

/// Decode one normalized sRGB channel to linear light (IEC 61966-2-1).
pub fn srgb_to_linear(channel: f64) -> f64 {
    let c = unit(channel);
    if c <= 0.04045 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

/// Encode one normalized linear-light channel as sRGB (IEC 61966-2-1).
pub fn linear_to_srgb(channel: f64) -> f64 {
    let c = unit(channel);
    if c <= 0.0031308 {
        12.92 * c
    } else if c == 1.0 {
        1.0
    } else {
        1.055 * c.powf(1.0 / 2.4) - 0.055
    }
}

fn channels(color: RgbColor) -> [f64; 3] {
    [color.red, color.green, color.blue].map(|c| f64::from(c) / 255.0)
}

fn byte(value: f64) -> u8 {
    (unit(value) * 255.0).round() as u8
}

// None of the requested transforms rotate hue. Store the relative positions
// of the three channels within the chroma interval instead of a hue angle.
struct Hsl {
    hue: [f64; 3],
    saturation: f64,
    // Keep fractional byte units so half-byte ties survive HSL subtraction.
    lightness: f64,
}

impl Hsl {
    fn from_srgb(rgb: [f64; 3]) -> Self {
        let rgb = rgb.map(|c| c * 255.0);
        let [r, g, b] = rgb;
        let min = r.min(g).min(b);
        let max = r.max(g).max(b);
        let lightness = (min + max) / 2.0;
        let chroma = max - min;
        let max_chroma = 2.0 * lightness.min(255.0 - lightness);
        if chroma == 0.0 || max_chroma == 0.0 {
            return Self {
                hue: [0.0; 3],
                saturation: 0.0,
                lightness,
            };
        }
        Self {
            hue: rgb.map(|c| (c - min) / chroma),
            saturation: unit(chroma / max_chroma),
            lightness,
        }
    }

    fn to_srgb(&self) -> [f64; 3] {
        let chroma = 2.0 * self.lightness.min(255.0 - self.lightness) * self.saturation;
        self.hue
            .map(|h| unit((self.lightness + (h - 0.5) * chroma) / 255.0))
    }

    fn mix_linear(&mut self, keep: f64, target: f64) {
        let keep = unit(keep);
        if keep == 1.0 {
            return;
        }
        let added = (1.0 - keep) * target;
        let rgb = self
            .to_srgb()
            .map(|c| linear_to_srgb(srgb_to_linear(c) * keep + added));
        *self = Self::from_srgb(rgb);
    }
}

/// Apply transforms to an opaque sRGB color. Lightness and saturation use
/// HSL over gamma-encoded sRGB. Tint and shade operate in linear light.
pub fn apply_transforms(base: RgbColor, transforms: &[ColorTransform]) -> ResolvedColor {
    let mut color = Hsl::from_srgb(channels(base));
    let mut alpha = 1.0;
    let percent = |value: i32| f64::from(value) / 100_000.0;
    for &transform in transforms {
        match transform {
            ColorTransform::LumMod(v) => {
                color.lightness = (color.lightness * f64::from(v) / 100_000.0).clamp(0.0, 255.0);
            }
            ColorTransform::LumOff(v) => {
                let offset = 255.0 * f64::from(v) / 100_000.0;
                color.lightness = (color.lightness + offset).clamp(0.0, 255.0);
            }
            ColorTransform::SatMod(v) => color.saturation = unit(color.saturation * percent(v)),
            ColorTransform::Alpha(v) => alpha = unit(percent(v)),
            ColorTransform::Tint(v) => color.mix_linear(percent(v), 1.0),
            ColorTransform::Shade(v) => color.mix_linear(percent(v), 0.0),
        }
    }
    let [red, green, blue] = color.to_srgb().map(byte);
    ResolvedColor::new(red, green, blue, byte(alpha))
}

/// WCAG 2.1 relative luminance of an opaque sRGB color.
pub fn relative_luminance(color: RgbColor) -> f64 {
    let [r, g, b] = channels(color).map(srgb_to_linear);
    0.2126 * r + 0.7152 * g + 0.0722 * b
}

/// WCAG 2.1 contrast ratio in [1, 21]. Supply colors after compositing.
pub fn contrast_ratio(a: RgbColor, b: RgbColor) -> f64 {
    let a = relative_luminance(a);
    let b = relative_luminance(b);
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

/// WCAG 2.1 AA for normal text, using the unrounded contrast ratio.
pub fn meets_aa(text: RgbColor, background: RgbColor) -> bool {
    contrast_ratio(text, background) >= 4.5
}

/// WCAG 2.1 AA for large text, using the unrounded contrast ratio.
pub fn meets_aa_large_text(text: RgbColor, background: RgbColor) -> bool {
    contrast_ratio(text, background) >= 3.0
}

#[cfg(test)]
mod tests {
    use super::ColorTransform::{Alpha, LumMod, LumOff, SatMod, Shade, Tint};
    use super::*;

    const RED: RgbColor = RgbColor::new(255, 0, 0);

    fn close(actual: f64, expected: f64) {
        assert!((actual - expected).abs() < 1e-12, "{actual} != {expected}");
    }

    #[test]
    fn resolves_all_slots_and_default_text_and_background_aliases() {
        let map = ColorMap::new();
        let mut scheme = ColorScheme::from_array([RgbColor::BLACK; 12]);
        for (slot, value) in ThemeColorSlot::ALL.into_iter().zip(1_u8..) {
            scheme.set(slot, RgbColor::new(value, 12, 34));
        }
        for (slot, value) in ThemeColorSlot::ALL.into_iter().zip(1_u8..) {
            assert_eq!(
                resolve_theme_color(&scheme, &map, slot.as_str(), &[]),
                Some(ResolvedColor::new(value, 12, 34, 255))
            );
        }
        for (name, slot) in [
            ("tx1", ThemeColorSlot::Dk1),
            ("bg1", ThemeColorSlot::Lt1),
            ("tx2", ThemeColorSlot::Dk2),
            ("bg2", ThemeColorSlot::Lt2),
        ] {
            assert_eq!(resolve_slot(name, &map), Some(slot));
        }
        assert_eq!(resolve_slot("folhlink", &map), None);
    }

    #[test]
    fn follows_overrides_and_accepts_explicit_slot_identity() {
        let mut scheme = ColorScheme::from_array([RgbColor::BLACK; 12]);
        scheme.accent6 = RED;
        let map = ColorMap::from([
            ("tx1", "accent1"),
            ("accent1", "accent6"),
            ("accent6", "accent6"),
        ]);
        assert_eq!(resolve_slot("accent6", &map), Some(ThemeColorSlot::Accent6));
        assert_eq!(
            resolve_theme_color(&scheme, &map, "tx1", &[LumMod(50_000), Alpha(50_000)]),
            Some(ResolvedColor::new(128, 0, 0, 128))
        );
        let chain = ColorMap::from([("bg1", "tx2"), ("tx2", "folHlink")]);
        assert_eq!(resolve_slot("bg1", &chain), Some(ThemeColorSlot::FolHlink));
    }

    #[test]
    fn accent_swap_resolves_both_theme_colors() {
        let mut scheme = ColorScheme::from_array([RgbColor::BLACK; 12]);
        scheme.accent1 = RED;
        scheme.accent2 = RgbColor::WHITE;
        let map = ColorMap::from([("accent1", "accent2"), ("accent2", "accent1")]);
        assert_eq!(
            resolve_theme_color(&scheme, &map, "accent1", &[]),
            Some(ResolvedColor::opaque(RgbColor::WHITE))
        );
        assert_eq!(
            resolve_theme_color(&scheme, &map, "accent2", &[]),
            Some(ResolvedColor::opaque(RED))
        );
    }

    #[test]
    fn rejects_alias_cycles_and_missing_targets_without_falling_back() {
        let map = ColorMap::from([
            ("tx1", "tx2"),
            ("tx2", "tx1"),
            ("bg1", "bg1"),
            ("hlink", "unknown"),
        ]);
        for name in ["tx1", "tx2", "bg1", "hlink", "unknown"] {
            assert_eq!(resolve_slot(name, &map), None);
        }
        assert_eq!(resolve_slot("dk1", &map), Some(ThemeColorSlot::Dk1));
    }

    #[test]
    fn missing_scheme_slots_stay_unresolved_even_with_a_white_tint() {
        let scheme = ColorScheme::from_array([RED; 12]);
        let map = ColorMap::from([("bg1", "accent7"), ("accent1", "missing")]);
        for name in ["accent7", "bg1", "accent1", "phClr", ""] {
            assert_eq!(resolve_theme_color(&scheme, &map, name, &[Tint(0)]), None);
        }
    }

    #[test]
    fn decodes_drawingml_transform_names_exactly() {
        for (name, transform) in [
            ("lumMod", LumMod(42)),
            ("lumOff", LumOff(42)),
            ("tint", Tint(42)),
            ("shade", Shade(42)),
            ("satMod", SatMod(42)),
            ("alpha", Alpha(42)),
        ] {
            assert_eq!(ColorTransform::parse(name, 42), Some(transform));
        }
        assert_eq!(ColorTransform::parse("alphaMod", 42), None);
    }

    #[test]
    fn hsl_operations_preserve_hue_and_clamp_each_step() {
        assert_eq!(
            apply_transforms(RED, &[LumMod(50_000), LumOff(25_000)]).to_rgb(),
            RED
        );
        assert_eq!(
            apply_transforms(RED, &[LumOff(25_000), LumMod(50_000)]).to_rgb(),
            RgbColor::new(191, 0, 0)
        );
        assert_eq!(
            apply_transforms(RED, &[LumOff(-25_000)]).to_rgb(),
            RgbColor::new(128, 0, 0)
        );
        let blue = RgbColor::new(0, 100, 200);
        assert_eq!(
            apply_transforms(blue, &[SatMod(50_000)]).to_rgb(),
            RgbColor::new(50, 100, 150)
        );
        assert_eq!(
            apply_transforms(blue, &[SatMod(200_000), SatMod(50_000)]),
            apply_transforms(blue, &[SatMod(50_000)])
        );
        assert_eq!(
            apply_transforms(blue, &[SatMod(0), LumMod(150_000)]).to_rgb(),
            RgbColor::new(150, 150, 150)
        );
        assert_eq!(
            apply_transforms(RgbColor::WHITE, &[LumOff(i32::MAX), LumMod(50_000)]).to_rgb(),
            RgbColor::new(128, 128, 128)
        );
    }

    #[test]
    fn lightness_half_bytes_round_up_on_both_sides_of_red() {
        for (offset, [r, g, b]) in [
            (44_999, [255, 229, 229]),
            (45_000, [255, 230, 230]),
            (-45_000, [26, 0, 0]),
            (-45_001, [25, 0, 0]),
        ] {
            assert_eq!(
                apply_transforms(RED, &[LumOff(offset)]),
                ResolvedColor::new(r, g, b, 255)
            );
        }
    }

    #[test]
    fn repeated_lightness_steps_just_below_a_tie_round_down() {
        // Each pair reduces the distance to 50% by a factor of 50,000.
        let mut ops = vec![LumOff(48_000)];
        for _ in 0..3 {
            ops.extend([LumMod(2), LumOff(49_999)]);
        }
        assert_eq!(
            apply_transforms(RgbColor::BLACK, &ops),
            ResolvedColor::new(127, 127, 127, 255)
        );
    }

    #[test]
    fn signed_hsl_extremes_clamp_before_the_next_operation() {
        // Moving back from either lightness limit must recover the red hue.
        for low in [LumMod(i32::MIN), LumOff(i32::MIN)] {
            assert_eq!(
                apply_transforms(RED, &[low, LumOff(20_000)]),
                ResolvedColor::new(102, 0, 0, 255)
            );
        }
        for high in [LumMod(i32::MAX), LumOff(i32::MAX)] {
            assert_eq!(
                apply_transforms(RED, &[high, LumOff(-20_000)]),
                ResolvedColor::new(255, 153, 153, 255)
            );
        }

        // Lightness is 120/255 and saturation starts at 50%.
        let blue = RgbColor::new(60, 120, 180);
        for (ops, [r, g, b]) in [
            ([SatMod(i32::MIN), SatMod(-100_000)], [120, 120, 120]),
            ([SatMod(i32::MAX), SatMod(50_000)], [60, 120, 180]),
            ([SatMod(150_000), LumMod(150_000)], [124, 180, 236]),
        ] {
            assert_eq!(
                apply_transforms(blue, &ops),
                ResolvedColor::new(r, g, b, 255),
                "{ops:?}"
            );
        }
    }

    #[test]
    fn tint_and_shade_clamp_the_retained_fraction_before_mixing() {
        let base = RgbColor::new(30, 120, 210);
        for (op, expected) in [
            (Tint(i32::MIN), RgbColor::WHITE),
            (Shade(i32::MIN), RgbColor::BLACK),
            (Tint(100_001), base),
            (Shade(100_001), base),
            (Tint(i32::MAX), base),
            (Shade(i32::MAX), base),
        ] {
            assert_eq!(apply_transforms(base, &[op]).to_rgb(), expected, "{op:?}");
        }
    }

    #[test]
    fn tint_and_shade_mix_linear_light_in_order() {
        assert_eq!(
            apply_transforms(RED, &[Tint(50_000)]).to_rgb(),
            RgbColor::new(255, 188, 188)
        );
        assert_eq!(
            apply_transforms(RED, &[Tint(50_000), Shade(50_000)]).to_rgb(),
            RgbColor::new(188, 137, 137)
        );
        assert_eq!(
            apply_transforms(RED, &[Shade(50_000), Tint(50_000)]).to_rgb(),
            RgbColor::new(225, 188, 188)
        );
        assert_eq!(apply_transforms(RED, &[Tint(0)]).to_rgb(), RgbColor::WHITE);
        assert_eq!(
            apply_transforms(RED, &[Shade(-1)]).to_rgb(),
            RgbColor::BLACK
        );
        assert_eq!(
            apply_transforms(RED, &[Tint(i32::MAX), Shade(100_000)]).to_rgb(),
            RED
        );
    }

    #[test]
    fn alpha_replaces_opacity_and_color_math_keeps_full_precision() {
        assert_eq!(
            apply_transforms(RED, &[Alpha(0), Shade(50_000), Alpha(25_000), SatMod(0)]),
            ResolvedColor::new(94, 94, 94, 64)
        );
        assert_eq!(apply_transforms(RED, &[Alpha(i32::MIN)]).alpha, 0);
        assert_eq!(apply_transforms(RED, &[Alpha(i32::MAX)]).alpha, 255);
        assert_eq!(
            apply_transforms(RgbColor::BLACK, &[LumOff(150), LumOff(150)]).to_rgb(),
            RgbColor::new(1, 1, 1)
        );
    }

    #[test]
    fn srgb_transfer_uses_both_linear_segments_and_round_trips_bytes() {
        close(srgb_to_linear(0.04045), 0.04045 / 12.92);
        close(linear_to_srgb(0.0031308), 0.0031308 * 12.92);
        close(srgb_to_linear(0.5), 0.21404114048223255);
        close(linear_to_srgb(0.5), 0.7353569830524495);
        for c in 0..=255_u8 {
            let encoded = f64::from(c) / 255.0;
            close(linear_to_srgb(srgb_to_linear(encoded)), encoded);
        }
        assert_eq!(srgb_to_linear(-1.0), 0.0);
        assert_eq!(linear_to_srgb(f64::INFINITY), 1.0);
        assert_eq!(srgb_to_linear(f64::NAN), 0.0);
    }

    #[test]
    fn wcag_uses_linear_luminance_and_unrounded_thresholds() {
        let white = RgbColor::WHITE;
        close(relative_luminance(RED), 0.2126);
        close(relative_luminance(RgbColor::new(0, 255, 0)), 0.7152);
        close(relative_luminance(RgbColor::new(0, 0, 255)), 0.0722);
        close(contrast_ratio(RgbColor::BLACK, white), 21.0);
        close(contrast_ratio(RED, RED), 1.0);
        close(contrast_ratio(RED, white), contrast_ratio(white, RED));
        let gray = |v| RgbColor::new(v, v, v);
        assert!(meets_aa(gray(118), white));
        assert!(!meets_aa(gray(119), white));
        assert!(meets_aa_large_text(gray(148), white));
        close(contrast_ratio(gray(149), white), 2.9953461357088114);
        assert!(!meets_aa_large_text(gray(149), white));
    }
}
