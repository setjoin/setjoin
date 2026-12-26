//! Stateless textured surface projection. Positions and UVs are normalized to
//! the slide. Depth is measured along the longest canvas dimension.
use std::f64::consts::{FRAC_PI_2, PI, TAU};

use crate::spatial::{PaperPreset, PrismKind, SpatialTransition};
use crate::transition::{SplitDirection, TransitionOrientation};
use crate::transition_render::{
    cardinal_vector, clamp_progress, reveal_sign, SlideLayerFrame, TransitionFrameDescriptor,
};

const MAX_SIDE: usize = 8192;
const MAX_PIXELS: usize = 4096 * 2160;
const PAPER_GRID: (usize, usize) = (16, 12);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpatialRenderError {
    NotSpatial,
    InvalidCanvas,
    InvalidSurface,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ProjectedVertex {
    pub x: f64,
    pub y: f64,
    /// Reciprocal homogeneous w, larger values are nearer the viewer.
    pub inv_w: f64,
    pub u: f64,
    pub v: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SpatialLayer {
    pub incoming: bool,
    pub opacity: f64,
    /// Clockwise texture corners TL, TR, BR, BL. Triangulate on TL-BR.
    pub facets: Vec<[ProjectedVertex; 4]>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SpatialFrame {
    width: usize,
    height: usize,
    fixed_background: bool,
    layers: Vec<SpatialLayer>,
}

/// Opaque background and straight-alpha foreground in original object paint
/// order. Both are row-major, full-canvas audience surfaces.
#[derive(Clone, Copy, Debug)]
pub struct SlideSurface<'a> {
    pub background: &'a [[u8; 3]],
    pub foreground: &'a [[u8; 4]],
}

impl SpatialTransition {
    pub(crate) fn layers(self, t: f64) -> (SlideLayerFrame, SlideLayerFrame, f64) {
        use SlideLayerFrame as Layer;
        if t == 0.0 {
            return (Layer::stationary(true, 1.0, 0), Layer::hidden(1), 0.0);
        }
        if t == 1.0 {
            return (Layer::hidden(0), Layer::stationary(true, 1.0, 1), 0.0);
        }
        let (out_front, out_alpha, in_alpha) = match self {
            Self::Flip(_) => (t < 0.5, f64::from(t < 0.5), f64::from(t >= 0.5)),
            Self::Doors(_) | Self::Window(_) | Self::Preset { .. } => (true, 1.0, 1.0),
            Self::Flythrough {
                dir: SplitDirection::In,
                ..
            } => (true, 1.0 - t, t),
            Self::Flythrough {
                dir: SplitDirection::Out,
                ..
            } => (false, 1.0 - t, t),
            _ => (t < 0.5, 1.0, 1.0),
        };
        (
            Layer::stationary(out_alpha > 0.0, out_alpha, i32::from(out_front)),
            Layer::stationary(in_alpha > 0.0, in_alpha, i32::from(!out_front)),
            if self.fixed_background() { 0.0 } else { 1.0 },
        )
    }

    fn grid(self, incoming: bool) -> (usize, usize) {
        match self {
            Self::Preset { .. } if !incoming => PAPER_GRID,
            Self::Doors(orientation) | Self::Window(orientation) if !incoming => {
                match orientation {
                    TransitionOrientation::Horizontal => (2, 1),
                    TransitionOrientation::Vertical => (1, 2),
                }
            }
            _ => (1, 1),
        }
    }
}

impl TransitionFrameDescriptor {
    /// Compute an independent snapshot, including the exact identity at both
    /// endpoints. A seek never depends on a previous frame or its depth buffer.
    pub fn project_spatial(
        &self,
        width: usize,
        height: usize,
    ) -> Result<SpatialFrame, SpatialRenderError> {
        let effect = self.spatial.ok_or(SpatialRenderError::NotSpatial)?;
        if width == 0
            || height == 0
            || width > MAX_SIDE
            || height > MAX_SIDE
            || width * height > MAX_PIXELS
        {
            return Err(SpatialRenderError::InvalidCanvas);
        }
        let t = clamp_progress(self.progress);
        let active = t > 0.0 && t < 1.0;
        let longest = width.max(height) as f64;
        let (out, inc, _) = effect.layers(t);
        let mut order = [(false, out), (true, inc)];
        order.sort_by_key(|(_, layer)| layer.z_index);
        let mut layers = Vec::with_capacity(2);
        for (incoming, layer) in order {
            if !layer.visible {
                continue;
            }
            let (cols, rows) = if active {
                effect.grid(incoming)
            } else {
                (1, 1)
            };
            let mut facets = Vec::with_capacity(cols * rows);
            for row in 0..rows {
                for col in 0..cols {
                    let pose = Pose {
                        t,
                        incoming,
                        center: (
                            (col as f64 + 0.5) / cols as f64 - 0.5,
                            (row as f64 + 0.5) / rows as f64 - 0.5,
                        ),
                        width: width as f64 / longest,
                        height: height as f64 / longest,
                    };
                    let facet = [(0, 0), (1, 0), (1, 1), (0, 1)].map(|(i, j)| {
                        let u = (col + i) as f64 / cols as f64;
                        let v = (row + j) as f64 / rows as f64;
                        let (x, y, z) = if active {
                            pose.transform(effect, u - 0.5, v - 0.5)
                        } else {
                            (u - 0.5, v - 0.5, 0.0)
                        };
                        // Camera distance 3. Near/far bounds keep w positive
                        // even on extreme aspect ratios and folded back faces.
                        let inv_w = 3.0 / (3.0 - z.clamp(-1.5, 1.5));
                        ProjectedVertex {
                            x: 0.5 + x * inv_w,
                            y: 0.5 + y * inv_w,
                            inv_w,
                            u,
                            v,
                        }
                    });
                    facets.push(facet);
                }
            }
            layers.push(SpatialLayer {
                incoming,
                opacity: layer.opacity,
                facets,
            });
        }
        Ok(SpatialFrame {
            width,
            height,
            fixed_background: active && effect.fixed_background(),
            layers,
        })
    }
}

struct Pose {
    t: f64,
    incoming: bool,
    center: (f64, f64),
    width: f64,
    height: f64,
}

impl Pose {
    fn transform(&self, effect: SpatialTransition, x: f64, y: f64) -> (f64, f64, f64) {
        use SpatialTransition::*;
        let t = self.t;
        // q measures distance from this face's resting pose.
        let q = if self.incoming { 1.0 - t } else { t };
        let travel = if self.incoming { -q } else { q };
        let wave = (PI * t).sin();
        match effect {
            Flip(dir) => {
                let (s, c) = (PI * travel).sin_cos();
                (x * c, y, -reveal_sign(dir) * x * s * self.width)
            }
            Switch(dir) => {
                let scale = 1.0 - 0.45 * q;
                (
                    x * scale + reveal_sign(dir) * 0.36 * wave * travel.signum(),
                    y * scale,
                    -q,
                )
            }
            Pan(dir) => {
                let (dx, dy) = cardinal_vector(dir);
                (x + dx * travel, y + dy * travel, 0.0)
            }
            Prism { kind, dir } => {
                // Adjacent quarter-turn faces share both the screen edge and
                // depth at the hinge. Inversion puts the hinge behind the faces.
                let (dx, dy) = cardinal_vector(dir);
                let a = x * dx + y * dy;
                let (s, c) = (FRAC_PI_2 * travel).sin_cos();
                let shift = a * (c - 1.0) + 0.5 * s;
                let depth = if matches!(kind, PrismKind::Box | PrismKind::Orbit) {
                    a * s + 0.5 * s.abs() - 0.5 * wave
                } else {
                    -a * s - 0.5 * s.abs()
                };
                (
                    x + dx * shift,
                    y + dy * shift,
                    depth * (dx.abs() * self.width + dy.abs() * self.height),
                )
            }
            Doors(_) | Window(_) if self.incoming => (x, y, 0.0),
            Doors(dir) | Window(dir) => {
                let horizontal = dir == TransitionOrientation::Horizontal;
                let (a, span) = if horizontal {
                    (x, self.width)
                } else {
                    (y, self.height)
                };
                let (s, c) = (FRAC_PI_2 * t).sin_cos();
                let panel = if horizontal {
                    self.center.0
                } else {
                    self.center.1
                }
                .signum();
                let hinge = panel * 0.5;
                let (moved, depth) = if matches!(effect, Doors(_)) {
                    (hinge + (a - hinge) * c, (a - hinge).abs() * s * span)
                } else {
                    (
                        hinge + (a - hinge) * c + panel * 0.25 * t,
                        -(a - hinge).abs() * s * span,
                    )
                };
                if horizontal {
                    (moved, y, depth)
                } else {
                    (x, moved, depth)
                }
            }
            Gallery(dir) => {
                let sign = reveal_sign(dir);
                let (s, c) = (FRAC_PI_2 * travel).sin_cos();
                (
                    x * c + sign * 0.85 * s,
                    y,
                    (-sign * x * s - 0.6 * q) * self.width,
                )
            }
            Conveyor(dir) => {
                let sign = reveal_sign(dir);
                (
                    x + sign * 1.6 * travel,
                    y + 0.22 * wave,
                    -q + sign * x * travel * self.width,
                )
            }
            Ferris(dir) => {
                let angle = PI * travel;
                let (s, c) = angle.sin_cos();
                (
                    x + reveal_sign(dir) * 0.56 * s,
                    y + 0.72 * (1.0 - c),
                    -0.6 * q,
                )
            }
            Flythrough { dir, bounce } => {
                let mut zoom = if dir == SplitDirection::In {
                    travel
                } else {
                    -travel
                };
                if bounce && self.incoming {
                    // Cross the resting plane once, then settle with zero velocity.
                    zoom *= q * (2.65 * q - 1.65);
                }
                let scale = if zoom > 0.0 {
                    1.0 + zoom
                } else {
                    1.0 + 0.75 * zoom
                };
                (x * scale, y * scale, zoom)
            }
            Preset { .. } if self.incoming => (x, y, 0.0),
            Preset {
                preset,
                inv_x,
                inv_y,
            } => {
                let sx = if inv_x { -1.0 } else { 1.0 };
                let sy = if inv_y { -1.0 } else { 1.0 };
                let center = (sx * self.center.0, sy * self.center.1);
                let (px, py, z) = paper(preset, t, 0.5 + sx * x, 0.5 + sy * y, center);
                let span = if preset == PaperPreset::FallOver {
                    self.height
                } else {
                    self.width
                };
                (sx * (px - 0.5), sy * (py - 0.5), z * span)
            }
        }
    }
}

// Paper in unit texture space. Reflect the deformation, never the source UVs.
fn paper(preset: PaperPreset, t: f64, u: f64, v: f64, center: (f64, f64)) -> (f64, f64, f64) {
    use PaperPreset::*;
    let wave = (PI * t).sin();
    let panel = center.0.signum();
    match preset {
        FallOver => {
            // Accelerate around the bottom edge, with a slight sideways lean.
            let (s, c) = (FRAC_PI_2 * t * t).sin_cos();
            let height = 1.0 - v;
            (u + 0.12 * height * s, 1.0 - height * c, height * s)
        }
        Curtains => {
            // The two leaves share a center UV but gather at opposite edges.
            let gather = t + 0.12 * wave * (v + 0.25 * panel);
            let pleat = (TAU * 4.0 * u).cos() * wave;
            (
                u + (0.5 + 0.5 * panel - u) * gather,
                v + 0.04 * pleat * v,
                0.14 * pleat,
            )
        }
        Fracture => {
            // Keep each shard rigid. Its grid center determines its spin,
            // lateral impulse and depth without a random seed or extra mesh.
            let (cx, cy) = center;
            let impulse = (37.0 * cx + 19.0 * cy).sin();
            let (s, c) = (TAU * impulse * t).sin_cos();
            let dx = u - 0.5 - cx;
            let dy = v - 0.5 - cy;
            (
                0.5 + cx + dx * c - dy * s + t * (cx + 0.25 * impulse),
                0.5 + cy + dx * s + dy * c + 1.6 * t * t + 0.25 * impulse * t,
                0.6 * impulse * t,
            )
        }
        Crush => {
            // Crumple toward an off-center pinch, then drop below the slide.
            let crease = (TAU * (4.0 * u + v)).cos() * (TAU * 3.0 * v).sin() * wave;
            (
                u + (0.42 - u) * t + 0.07 * crease,
                v + (0.55 - v) * t + 0.75 * t * t * t - 0.09 * crease,
                0.32 * crease,
            )
        }
        PageCurlSingle | PageCurlDouble => {
            let edge = 1.0 - 2.0 * t;
            let double = preset == PageCurlDouble;
            // Split the two leaves at the gutter. Each owns a distinct
            // position for the shared center UV as it lifts off the page.
            let a = if double {
                1.0 - (2.0 * u - 1.0).abs()
            } else {
                u
            };
            let bend =
                (a - edge + 0.12 * wave * v + if double { 0.08 * wave * panel } else { 0.0 })
                    .max(0.0);
            // Cylindrical bend followed by a flat, reversed page back.
            let angle = (bend * 6.0).min(PI);
            let tail = bend - angle / 6.0;
            let rolled = a - bend + angle.sin() / 6.0 - tail;
            let x = if double {
                0.5 + panel * 0.5 * (1.0 - rolled)
            } else {
                rolled
            };
            (x, v - 0.14 * wave * bend, (1.0 - angle.cos()) / 6.0)
        }
        PeelOff => {
            let bend = (u + v - 2.0 + 2.1 * t).max(0.0);
            (u - bend, v - bend, 0.32 * (bend * PI).sin())
        }
        Origami => {
            let crease = (u - v).abs() + (u + v - 1.0).abs();
            (
                u * (1.0 - t) + 0.5 * t + 0.18 * wave * (1.0 - crease),
                v * (1.0 - t) - 0.4 * t * t,
                crease * wave * 0.45,
            )
        }
        Airplane => {
            let wing = (v - 0.5).abs();
            (
                u + 1.5 * t * t * t - 0.45 * wing * wave,
                0.5 + (v - 0.5) * (1.0 - t) - 0.25 * t,
                wing * (1.0 - u) * wave,
            )
        }
        Drape => {
            let pleat = (TAU * 5.0 * u).sin() * wave;
            (u * (1.0 - t), v + 0.22 * wave * u * u, 0.12 * pleat)
        }
        Wind => {
            let gust = (TAU * (v - t)).sin() * wave;
            (u + 1.2 * t + 0.18 * gust, v + 0.12 * u * wave, 0.2 * gust)
        }
        Prestige => {
            let (s, c) = (TAU * t).sin_cos();
            (
                0.5 + (u - 0.5) * c * (1.0 - t),
                v - 1.2 * t * t + 0.2 * u * wave,
                (u - 0.5) * s,
            )
        }
    }
}

impl SpatialFrame {
    /// In source-over paint order, back to front.
    pub fn layers(&self) -> &[SpatialLayer] {
        &self.layers
    }

    pub fn fixed_background(&self) -> bool {
        self.fixed_background
    }

    /// Reference CPU compositor. For content-only motion the outgoing
    /// background stays at its original pixel coordinates until completion.
    /// Resolve each surface's self-occlusion before blending it exactly once.
    pub fn render(
        &self,
        outgoing: SlideSurface<'_>,
        incoming: SlideSurface<'_>,
    ) -> Result<Vec<[u8; 3]>, SpatialRenderError> {
        let len = self.width * self.height;
        for layer in &self.layers {
            let slide = if layer.incoming { incoming } else { outgoing };
            if slide.background.len() != len || slide.foreground.len() != len {
                return Err(SpatialRenderError::InvalidSurface);
            }
        }
        let mut pixels = if self.fixed_background {
            outgoing.background.to_vec()
        } else {
            vec![[0; 3]; len]
        };
        let mut hits = vec![Hit::default(); len];
        for layer in &self.layers {
            let slide = if layer.incoming { incoming } else { outgoing };
            hits.fill(Hit::default());
            for &[a, b, c, d] in &layer.facets {
                self.triangle(&mut hits, [a, b, c]);
                self.triangle(&mut hits, [a, c, d]);
            }
            for (dst, hit) in pixels.iter_mut().zip(&hits) {
                if hit.depth == 0.0 {
                    continue;
                }
                let src = hit.source as usize;
                let fg = slide.foreground[src];
                let alpha = f64::from(fg[3]) / 255.0;
                for channel in 0..3 {
                    let base = if self.fixed_background {
                        dst[channel]
                    } else {
                        slide.background[src][channel]
                    };
                    let color = alpha * f64::from(fg[channel]) + (1.0 - alpha) * f64::from(base);
                    dst[channel] = (layer.opacity * color
                        + (1.0 - layer.opacity) * f64::from(dst[channel]))
                    .round() as u8;
                }
            }
        }
        Ok(pixels)
    }

    // Edge functions accept both windings, including a turned paper back.
    // Clip the raster loop before indexing and skip edge-on triangles.
    fn triangle(&self, hits: &mut [Hit], vertices: [ProjectedVertex; 3]) {
        let w = self.width as f64;
        let h = self.height as f64;
        let [a, b, c] = vertices.map(|p| ProjectedVertex {
            x: p.x * w,
            y: p.y * h,
            ..p
        });
        let edge = |p: ProjectedVertex, q: ProjectedVertex, x: f64, y: f64| {
            (q.x - p.x) * (y - p.y) - (q.y - p.y) * (x - p.x)
        };
        let area = edge(a, b, c.x, c.y);
        if area.abs() < 1e-10 {
            return;
        }
        let left = a.x.min(b.x).min(c.x).max(0.0) as usize;
        let right = a.x.max(b.x).max(c.x).ceil().min(w) as usize;
        let top = a.y.min(b.y).min(c.y).max(0.0) as usize;
        let bottom = a.y.max(b.y).max(c.y).ceil().min(h) as usize;
        for row in top..bottom {
            for col in left..right {
                let x = col as f64 + 0.5;
                let y = row as f64 + 0.5;
                let i = edge(b, c, x, y) / area;
                let j = edge(c, a, x, y) / area;
                let k = 1.0 - i - j;
                if i.min(j).min(k) < -1e-9 {
                    continue;
                }
                // Perspective-correct barycentric texture coordinates.
                let (i, j, k) = (i * a.inv_w, j * b.inv_w, k * c.inv_w);
                let depth = i + j + k;
                let hit = &mut hits[row * self.width + col];
                if depth as f32 <= hit.depth {
                    continue;
                }
                let u = (i * a.u + j * b.u + k * c.u) / depth;
                let v = (i * a.v + j * b.v + k * c.v) / depth;
                let col = ((u * w) as usize).min(self.width - 1);
                let row = ((v * h) as usize).min(self.height - 1);
                *hit = Hit {
                    depth: depth as f32,
                    source: (row * self.width + col) as u32,
                };
            }
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Hit {
    depth: f32,
    source: u32,
}
