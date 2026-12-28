//! D07 pixel-center sampling. No retained framebuffer, particle lists or notes.
use crate::{
    clamp_progress, CardinalDirection, GlitterPattern, OrdinalDirection, ShredPattern,
    SplitDirection, TextureEffect, TransitionFrameDescriptor, TransitionOrientation,
    TransitionPatternParam,
};
use std::f64::consts::TAU;

/// Straight-alpha, row-major audience RGBA over this slide's own opaque RGB background.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlideSurface<'a> {
    pub pixels: &'a [[u8; 4]],
    pub background: [u8; 3],
}

impl SlideSurface<'_> {
    fn opaque(self, index: usize) -> [u8; 4] {
        let mut pixel = self.pixels[index];
        let alpha = u32::from(pixel[3]);
        for (channel, bg) in pixel.iter_mut().zip(self.background) {
            *channel =
                ((u32::from(*channel) * alpha + u32::from(bg) * (255 - alpha) + 127) / 255) as u8;
        }
        pixel[3] = 255;
        pixel
    }
}

fn pattern_pixel_count(width: usize, height: usize) -> Option<usize> {
    if !(1..=8192).contains(&width) || !(1..=8192).contains(&height) {
        return None;
    }
    let count = width * height;
    (count <= 16 * 1024 * 1024).then_some(count)
}

impl TransitionFrameDescriptor {
    /// Composite a binary pattern mask into caller-owned RGBA. Returns false
    /// without writing for non-patterns, invalid dimensions or mismatched buffers.
    /// Maximum 8192 per axis and 16 Mi pixels. Both endpoints select a whole page.
    pub fn composite_pattern(
        &self,
        width: usize,
        height: usize,
        outgoing: SlideSurface<'_>,
        incoming: SlideSurface<'_>,
        output: &mut [[u8; 4]],
    ) -> bool {
        let Some(count) = pattern_pixel_count(width, height) else {
            return false;
        };
        if !self.uses_pattern_mask
            || [output.len(), outgoing.pixels.len(), incoming.pixels.len()] != [count; 3]
        {
            return false;
        }
        // A complex catalog descriptor can also name a D07 mask. Resolve
        // it once, and refuse effects which have only an RGB sampler.
        let mut mask = *self;
        if let Some(TransitionPatternParam::Complex(effect)) = self.pattern_param {
            mask.pattern_param = match effect.into_effect() {
                crate::TransitionEffect::Texture(texture) => {
                    Some(TransitionPatternParam::Texture(texture))
                }
                crate::TransitionEffect::Newsflash => None,
                _ => return false,
            };
        }
        let t = clamp_progress(self.progress);
        let (w, h) = (width as f64, height as f64);
        // Normalize the aspect once so scaled pixel centers do not drift
        // across tile boundaries during multiplication by canvas dimensions.
        let aspect = (w / w.max(h), h / w.max(h));
        let angle = TAU * 2.0 * (1.0 - t * 2.0).max(0.0);
        let (sin, cos) = angle.sin_cos();
        for (i, pixel) in output.iter_mut().enumerate() {
            let x = ((i % width) as f64 + 0.5) / w;
            let y = ((i / width) as f64 + 0.5) / h;
            *pixel = if t >= 1.0 {
                incoming.opaque(i)
            } else if t <= 0.0 {
                outgoing.opaque(i)
            } else if self.effect_label == "newsflash" {
                // Rotate within an expanding inscribed disk, then open to
                // the page corners after the spin. Inverse-map the zoom.
                let (dx, dy) = ((x - 0.5) * w, (y - 0.5) * h);
                let radius = t.min(0.5) * w.min(h) * 0.5 + (t - 0.5).max(0.0) * w.hypot(h);
                let sx = (cos * dx + sin * dy) / (t * w) + 0.5;
                let sy = (cos * dy - sin * dx) / (t * h) + 0.5;
                if dx.hypot(dy) <= radius && (0.0..1.0).contains(&sx) && (0.0..1.0).contains(&sy) {
                    let row = ((sy * h) as usize).min(height - 1);
                    let col = ((sx * w) as usize).min(width - 1);
                    incoming.opaque(row * width + col)
                } else {
                    outgoing.opaque(i)
                }
            } else if t >= threshold(&mask, x, y, aspect.0, aspect.1) {
                incoming.opaque(i)
            } else {
                outgoing.opaque(i)
            };
        }
        true
    }
}

// Fixed-seed integer mixer. Cell keys depend only on slide coordinates.
fn noise(x: i32, y: i32) -> f64 {
    let mut n =
        (x as u32).wrapping_mul(0x9e3779b9) ^ (y as u32).wrapping_mul(0x85ebca6b) ^ 0xd071_ab35;
    n = (n ^ (n >> 16)).wrapping_mul(0x7feb352d);
    n = (n ^ (n >> 15)).wrapping_mul(0x846ca68b);
    f64::from(n ^ (n >> 16)) / 4294967296.0
}

fn directed(dir: CardinalDirection, x: f64, y: f64) -> f64 {
    match dir {
        CardinalDirection::Left => 1.0 - x,
        CardinalDirection::Right => x,
        CardinalDirection::Up => 1.0 - y,
        CardinalDirection::Down => y,
    }
}

fn corner(dir: OrdinalDirection, x: f64, y: f64) -> (f64, f64) {
    match dir {
        OrdinalDirection::LeftUp => (1.0 - x, 1.0 - y),
        OrdinalDirection::RightUp => (x, 1.0 - y),
        OrdinalDirection::LeftDown => (1.0 - x, y),
        OrdinalDirection::RightDown => (x, y),
    }
}

// Nearest point of two staggered rectangular lattices gives regular hexagons.
fn hex_cell(x: f64, y: f64) -> (i32, i32) {
    let period = 3.0_f64.sqrt();
    let nearest = |shift: f64| {
        let cx = (x - shift).round() + shift;
        let cy = (y / period - shift).round() + shift;
        (
            (cx - x).powi(2) + (cy * period - y).powi(2),
            ((cx * 2.0) as i32, (cy * 2.0) as i32),
        )
    };
    let a = nearest(0.0);
    let b = nearest(0.5);
    if a.0 < b.0 {
        a.1
    } else {
        b.1
    }
}

// Each slide location has one arrival time independent of progress. This
// makes seeking reversible and prevents holes from opening behind a reveal.
fn threshold(frame: &TransitionFrameDescriptor, x: f64, y: f64, w: f64, h: f64) -> f64 {
    use TransitionPatternParam::*;
    let (dx, dy) = (2.0 * x - 1.0, 2.0 * y - 1.0);
    let (px, py) = (dx * w, dy * h);
    let radial = || px.hypot(py) / w.hypot(h);
    let angle = || px.atan2(-py).rem_euclid(TAU) / TAU;
    // At most 128 cells along the longer edge, independent of resolution.
    let grid = |n: f64| (x * w * n, y * h * n);
    match (frame.effect_label, frame.pattern_param) {
        (family, Some(Orientation(orient))) => {
            let (along, across) = if orient == TransitionOrientation::Horizontal {
                (x, y)
            } else {
                (y, x)
            };
            match family {
                "blinds" => (across * 8.0).fract(),
                "checker" => (along * 5.0 + (across * 8.0).floor() * 0.5).fract(),
                "comb" => {
                    if ((across * 12.0) as u32).is_multiple_of(2) {
                        along
                    } else {
                        1.0 - along
                    }
                }
                _ => noise((across * 64.0) as i32, 0),
            }
        }
        ("strips", Some(Corner(dir))) => {
            let (u, v) = corner(dir, x, y);
            (u * 12.0 + (v * 12.0).floor()) / 23.0
        }
        ("dissolve", _) => {
            let (u, v) = grid(128.0);
            noise(u as i32, v as i32)
        }
        ("circle", _) => radial(),
        ("diamond", _) => (dx.abs() + dy.abs()) * 0.5,
        ("plus", _) => dx.abs().min(dy.abs()),
        ("wedge", _) => (angle() - 0.5).abs().mul_add(-2.0, 1.0),
        ("wheelReverse", Some(WheelSpokes(n))) => {
            ((1.0 - angle()) * f64::from(n.clamp(1, 8))).fract()
        }
        ("wheel", Some(WheelSpokes(n))) => (angle() * f64::from(n.clamp(1, 8))).fract(),
        (_, Some(Texture(effect))) => {
            let (u, v) = grid(32.0);
            match effect {
                TextureEffect::Shred { pattern, dir } => {
                    let row = if pattern == ShredPattern::Strip {
                        0
                    } else {
                        v as i32
                    };
                    let delay = 0.55 * noise(u as i32, row) + 0.45 * y;
                    if dir == SplitDirection::In {
                        1.0 - delay
                    } else {
                        delay
                    }
                }
                TextureEffect::Honeycomb => {
                    let (a, b) = hex_cell(u * 0.5, v * 0.5);
                    noise(a, b)
                }
                TextureEffect::Glitter { pattern, dir } => {
                    let (a, b) = match pattern {
                        GlitterPattern::Hexagon => hex_cell(u * 2.0, v * 2.0),
                        GlitterPattern::Diamond => (
                            ((u + v) * 2.0).floor() as i32,
                            ((u - v) * 2.0).floor() as i32,
                        ),
                    };
                    0.62 * directed(dir, x, y) + 0.38 * noise(a, b)
                }
                TextureEffect::Ripple { origin } => {
                    let r = if let Some(dir) = origin {
                        let (a, b) = corner(dir, x, y);
                        ((1.0 - a) * w).hypot((1.0 - b) * h) / w.hypot(h)
                    } else {
                        radial()
                    };
                    r + 0.065 * (r * TAU * 7.0).sin() * (4.0 * r * (1.0 - r))
                }
                TextureEffect::Vortex { dir } => {
                    0.42 * directed(dir, x, y) + 0.58 * (angle() * 4.0 + radial() * 2.0).fract()
                }
                TextureEffect::Fracture => noise((angle() * 23.0) as i32, (radial() * 6.0) as i32),
                TextureEffect::Crush => 0.65 * y + 0.35 * noise(u as i32, (v * 0.4) as i32),
                TextureEffect::Curtains => dx.abs() * (1.0 - 0.35 * y) + 0.35 * y,
            }
        }
        _ => 1.0,
    }
}

#[test]
fn pattern_pixel_limit_includes_exactly_16_mi_pixels() {
    assert_eq!(pattern_pixel_count(8192, 2048), Some(16 * 1024 * 1024));
    assert_eq!(pattern_pixel_count(8192, 2049), None);
}
