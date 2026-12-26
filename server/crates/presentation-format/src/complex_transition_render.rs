//! Bounded inverse mapping for opaque slide rasters. Each sample depends
//! only on the variant, seed, position and absolute progress. Seeking or
//! dropping a frame never requires replaying particles or clearing a buffer.

use std::f64::consts::{FRAC_PI_2, PI, TAU};
use std::fmt;

use crate::{
    clamp_progress, CardinalDirection, ComplexTransition, GlitterPattern, OrdinalDirection,
    RippleOrigin, ShredPattern, SplitDirection, TransitionFrameDescriptor, TransitionPatternParam,
};

pub const MAX_TRANSITION_SIDE: usize = 4096;
const DEFAULT_SEED: u32 = 0x493b_09ad;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidTransitionCanvas;

impl fmt::Display for InvalidTransitionCanvas {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "expected three equal RGB canvases with each side in 1..={MAX_TRANSITION_SIDE}"
        )
    }
}

impl std::error::Error for InvalidTransitionCanvas {}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ComplexTransitionFrame {
    effect: ComplexTransition,
    t: f64,
    seed: u32,
}

impl ComplexTransition {
    pub fn frame(self, progress: f64) -> ComplexTransitionFrame {
        ComplexTransitionFrame {
            effect: self,
            t: clamp_progress(progress),
            seed: DEFAULT_SEED,
        }
    }
}

impl TransitionFrameDescriptor {
    /// The live sampler exists only between endpoints. At either endpoint
    /// the ordinary stationary layer is the entire frame.
    pub fn complex_frame(&self) -> Option<ComplexTransitionFrame> {
        if !(self.progress > 0.0 && self.progress < 1.0) {
            return None;
        }
        let effect = match self.pattern_param {
            Some(TransitionPatternParam::Complex(effect)) => effect,
            Some(TransitionPatternParam::Texture(texture)) => texture.into(),
            None if self.effect_label == "newsflash" => ComplexTransition::Newsflash,
            _ => return None,
        };
        Some(effect.frame(self.progress))
    }
}

// Source coordinates in slide units. Positive highlights interpolate to
// white, negative shading to black. Neither operation changes coverage.
struct Sample {
    incoming: bool,
    u: f64,
    v: f64,
    light: f64,
}

impl Sample {
    fn at(incoming: bool, u: f64, v: f64) -> Self {
        Self {
            incoming,
            u,
            v,
            light: 0.0,
        }
    }

    fn lit(mut self, light: f64) -> Self {
        self.light = light;
        self
    }
}

impl ComplexTransitionFrame {
    /// Override the reproducible preview/playback seed for a whole sequence.
    pub fn with_seed(mut self, seed: u32) -> Self {
        self.seed = seed;
        self
    }

    /// Render packed row-major RGB. Validate all sizes before writing any
    /// pixel. No scratch allocation, timers or references survive this call.
    pub fn render_rgb(
        self,
        width: usize,
        height: usize,
        outgoing: &[[u8; 3]],
        incoming: &[[u8; 3]],
        output: &mut [[u8; 3]],
    ) -> Result<(), InvalidTransitionCanvas> {
        if !(1..=MAX_TRANSITION_SIDE).contains(&width)
            || !(1..=MAX_TRANSITION_SIDE).contains(&height)
            || [outgoing.len(), incoming.len(), output.len()] != [width * height; 3]
        {
            return Err(InvalidTransitionCanvas);
        }
        if self.t == 0.0 || self.t == 1.0 {
            output.copy_from_slice(if self.t == 0.0 { outgoing } else { incoming });
            return Ok(());
        }

        let effect = if self.effect == ComplexTransition::Random {
            match self.seed % 4 {
                0 => ComplexTransition::Honeycomb,
                1 => ComplexTransition::Fracture,
                2 => ComplexTransition::Curtains,
                _ => ComplexTransition::Ripple {
                    origin: RippleOrigin::Center,
                },
            }
        } else {
            self.effect
        };
        for (index, pixel) in output.iter_mut().enumerate() {
            let x = ((index % width) as f64 + 0.5) / width as f64;
            let y = ((index / width) as f64 + 0.5) / height as f64;
            let sample = self.sample(effect, x, y);
            let col = ((sample.u * width as f64) as usize).min(width - 1);
            let row = ((sample.v * height as f64) as usize).min(height - 1);
            let source = if sample.incoming { incoming } else { outgoing };
            let color = source[row * width + col];
            *pixel = if sample.light == 0.0 {
                color
            } else {
                color.map(|channel| {
                    (f64::from(channel) * (1.0 - sample.light.abs())
                        + 255.0 * sample.light.max(0.0))
                    .round() as u8
                })
            };
        }
        Ok(())
    }

    fn sample(self, effect: ComplexTransition, x: f64, y: f64) -> Sample {
        use ComplexTransition::*;
        let t = self.t;
        let dx = x - 0.5;
        let dy = y - 0.5;
        let incoming = Sample::at(true, x, y);
        match effect {
            Ripple { origin } => {
                let (cx, cy) = match origin {
                    RippleOrigin::Center => (0.5, 0.5),
                    RippleOrigin::Corner(OrdinalDirection::LeftUp) => (0.0, 0.0),
                    RippleOrigin::Corner(OrdinalDirection::RightUp) => (1.0, 0.0),
                    RippleOrigin::Corner(OrdinalDirection::LeftDown) => (0.0, 1.0),
                    RippleOrigin::Corner(OrdinalDirection::RightDown) => (1.0, 1.0),
                };
                let r = (x - cx).hypot(y - cy);
                let radius = if origin == RippleOrigin::Center {
                    0.5
                } else {
                    1.0
                };
                let wave = r / (radius * std::f64::consts::SQRT_2) - t;
                let shift = 0.035
                    * (wave * 60.0).sin()
                    * (1.0 - 5.0 * wave.abs()).max(0.0)
                    * (PI * t).sin()
                    / r.max(0.02);
                Sample::at(wave < 0.0, x + (x - cx) * shift, y + (y - cy) * shift)
            }
            Vortex { dir } => {
                let angle = TAU * (PI * t).sin() * (1.0 - 1.6 * dx.hypot(dy)).max(0.0).powi(2);
                let (s, c) = angle.sin_cos();
                let u = 0.5 + c * dx - s * dy;
                let v = 0.5 + s * dx + c * dy;
                Sample::at(sweep(dir, u, v) < t, u, v)
            }
            Shred { pattern, dir } => {
                let rows = if pattern == ShredPattern::Strip {
                    1.0
                } else {
                    14.0
                };
                let col = (x * 32.0).floor();
                let row = (y * rows).floor();
                let jitter = noise(self.seed, col, row);
                let distance = ((col + 0.5) / 16.0 - 1.0).abs();
                let order = if dir == SplitDirection::Out {
                    distance
                } else {
                    1.0 - distance
                };
                let phase = (t - 0.56 * order - 0.22 * jitter).max(0.0) / 0.22;
                if (y * rows).fract() < phase * phase {
                    incoming
                } else {
                    Sample::at(false, x, y - phase * phase / rows)
                }
            }
            Fracture => {
                // Split each pane into two triangular shards. Each has its
                // own release delay, gravity and lateral impulse.
                let (u, v) = (x * 12.0, y * 8.0);
                let half = f64::from(u.fract() + v.fract() > 1.0);
                let jitter = noise(self.seed, 2.0 * u.floor() + half, v.floor());
                let age = ((t - 0.68 * jitter) / 0.32).max(0.0);
                let offset = v.fract() + u.fract() - half;
                if offset < age * age {
                    incoming
                } else {
                    Sample::at(false, x - (jitter - 0.5) * age / 8.0, y - age * age / 8.0)
                        .lit(-0.3 * age)
                }
            }
            Crush => {
                let fold = (x * 56.0 + y * 31.0).sin() * (PI * t).sin();
                let scale = (1.0 - t) * (1.0 + fold * 0.15);
                if dx.abs().max(dy.abs()) > 0.5 * scale {
                    incoming
                } else {
                    Sample::at(false, 0.5 + dx / scale, 0.5 + dy / scale).lit(fold * 0.35)
                }
            }
            FallOver => {
                // Perspective projection of a plane hinged at the bottom.
                let tilt = t * FRAC_PI_2;
                let height = tilt.cos() / (1.0 + tilt.sin());
                if y < 1.0 - height {
                    incoming
                } else {
                    let depth = (1.0 - y) / (tilt.cos() - (1.0 - y) * tilt.sin());
                    let u = 0.5 + dx * (1.0 + depth * tilt.sin());
                    if (0.0..=1.0).contains(&u) {
                        Sample::at(false, u, 1.0 - depth).lit(-0.35 * t)
                    } else {
                        incoming
                    }
                }
            }
            Curtains => {
                let gap = t + 0.16 * (PI * t).sin() * dy;
                if 2.0 * dx.abs() < gap {
                    incoming
                } else {
                    let u = (x - if dx > 0.0 { gap } else { 0.0 }) / (1.0 - gap);
                    Sample::at(false, u, y).lit(0.35 * t * (u * TAU * 16.0).sin())
                }
            }
            Wind => {
                let gust = noise(self.seed, (y * 32.0).floor(), 0.0);
                let shift = t + 0.22 * (PI * t).sin() * (gust - 0.5);
                if x < shift {
                    incoming
                } else {
                    Sample::at(false, x - shift, y)
                }
            }
            Glitter { pattern, dir } => {
                let (col, row, edge) = match pattern {
                    GlitterPattern::Diamond => {
                        let u = x * 16.0 + y * 9.0;
                        let v = x * 16.0 - y * 9.0;
                        (
                            u.round(),
                            v.round(),
                            2.0 * (u - u.round()).abs().max((v - v.round()).abs()),
                        )
                    }
                    GlitterPattern::Hexagon => hex_cell(x, y),
                };
                let jitter = noise(self.seed, col, row);
                let phase = (t - 0.66 * sweep(dir, x, y) - 0.22 * jitter) / 0.12;
                Sample::at(phase > edge, x, y).lit((1.0 - 5.0 * (phase - edge).abs()).max(0.0))
            }
            Honeycomb => {
                let (col, row, edge) = hex_cell(x, y);
                let age = (t - 0.6 * noise(self.seed, col, row)) / 0.4;
                Sample::at(edge > 1.0 - age, x, y)
            }
            Flash => Sample::at(t >= 0.5, x, y).lit(1.0 - (2.0 * t - 1.0).abs()),
            Warp { dir } => {
                let r = 2.0 * dx.abs().max(dy.abs());
                let outward = dir == SplitDirection::Out;
                let scale = 1.0 + (if outward { -0.45 } else { 0.45 }) * (PI * t).sin() * (1.0 - r);
                Sample::at(
                    if outward { r < t } else { r > 1.0 - t },
                    0.5 + dx * scale,
                    0.5 + dy * scale,
                )
            }
            Newsflash => {
                let (s, c) = (TAU * 2.0 * t).sin_cos();
                let u = 0.5 + (dx * c - dy * s) / t;
                let v = 0.5 + (dx * s + dy * c) / t;
                if (0.0..=1.0).contains(&u) && (0.0..=1.0).contains(&v) {
                    Sample::at(true, u, v)
                } else {
                    Sample::at(false, x, y)
                }
            }
            // Resolved once per frame before sampling.
            Random => incoming,
        }
    }
}

fn sweep(dir: CardinalDirection, x: f64, y: f64) -> f64 {
    match dir {
        CardinalDirection::Left => 1.0 - x,
        CardinalDirection::Right => x,
        CardinalDirection::Up => 1.0 - y,
        CardinalDirection::Down => y,
    }
}

// Two staggered lattices give a regular hexagonal Voronoi tiling. Return
// the closest site and normalized distance to its six faces (edge = 1).
fn hex_cell(x: f64, y: f64) -> (f64, f64, f64) {
    let (x, y) = (x * 24.0, y * 14.0);
    let h = 3.0_f64.sqrt();
    let site = |offset: f64| {
        let u = (x - offset).round() + offset;
        let v = (y / h - offset).round() + offset;
        let dx = (x - u).abs();
        let dy = (y - h * v).abs();
        (u * 2.0, v * 2.0, (2.0 * dx).max(dx + h * dy))
    };
    let a = site(0.0);
    let b = site(0.5);
    if a.2 < b.2 {
        a
    } else {
        b
    }
}

// Coordinate hash: no mutable PRNG, grid allocations or dependence on
// canvas size. Lattice coordinates are small signed integers.
fn noise(seed: u32, col: f64, row: f64) -> f64 {
    let mut n = seed
        ^ (col as i32 as u32).wrapping_mul(0x9e37_79b1)
        ^ (row as i32 as u32).wrapping_mul(0x85eb_ca77);
    n = (n ^ (n >> 16)).wrapping_mul(0x7feb_352d);
    n = (n ^ (n >> 15)).wrapping_mul(0x846c_a68b);
    f64::from(n ^ (n >> 16)) / (f64::from(u32::MAX) + 1.0)
}
