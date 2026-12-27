//! Bounded absolute slide coordinates. A segment takes an equal share of the duration.
use super::AnimationError;

pub const MAX_PATH_BYTES: usize = 4096;
pub const MAX_PATH_SEGMENTS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MotionPoint {
    pub x: f64,
    pub y: f64,
}

impl MotionPoint {
    fn lerp(self, to: Self, t: f64) -> Self {
        Self {
            x: self.x + (to.x - self.x) * t,
            y: self.y + (to.y - self.y) * t,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Segment {
    Line(MotionPoint),
    Cubic(MotionPoint, MotionPoint, MotionPoint),
}

/// A validated M, one or more L/C commands and optional closing Z and OOXML E.
/// The original path is retained for lossless attribute round trips.
#[derive(Debug, Clone, PartialEq)]
pub struct MotionPath {
    path: String,
    start: MotionPoint,
    segments: Vec<Segment>,
}

// Construction rejects non-finite coordinates and fields are private.
impl Eq for MotionPath {}

struct Cursor<'a>(&'a str);

impl Cursor<'_> {
    fn command(&mut self) -> Option<char> {
        let mut chars = self.0.trim_start().chars();
        let cmd = chars.next()?;
        self.0 = chars.as_str();
        Some(cmd)
    }

    fn coordinate(&mut self, first: bool) -> Option<f64> {
        let mut input = self.0.trim_start();
        if !first {
            if let Some(rest) = input.strip_prefix(',') {
                input = rest.trim_start();
            } else if input.len() == self.0.len() {
                return None;
            }
        }
        let n = input
            .bytes()
            .take_while(|b| b.is_ascii_digit() || *b == b'.')
            .count();
        let value = input.get(..n)?.parse::<f64>().ok()?;
        self.0 = input.get(n..)?;
        (0.0..=1.0).contains(&value).then_some(value)
    }

    fn point(&mut self, first: bool) -> Result<MotionPoint, AnimationError> {
        Ok(MotionPoint {
            x: self.coordinate(first).ok_or(AnimationError::InvalidPath)?,
            y: self.coordinate(false).ok_or(AnimationError::InvalidPath)?,
        })
    }
}

impl MotionPath {
    pub fn parse(path: &str) -> Result<Self, AnimationError> {
        if path.len() > MAX_PATH_BYTES || !path.is_ascii() || !crate::ooxml::xml_valid_text(path) {
            return Err(AnimationError::InvalidPath);
        }
        let mut input = Cursor(path);
        if input.command() != Some('M') {
            return Err(AnimationError::InvalidPath);
        }
        let start = input.point(true)?;
        let mut segments = Vec::new();
        let mut closed = false;
        while let Some(cmd) = input.command() {
            if cmd == 'E' && input.0.trim().is_empty() {
                break;
            }
            if closed || segments.len() >= MAX_PATH_SEGMENTS {
                return Err(AnimationError::InvalidPath);
            }
            segments.push(match cmd {
                'L' => Segment::Line(input.point(true)?),
                'C' => Segment::Cubic(input.point(true)?, input.point(false)?, input.point(false)?),
                'Z' if !segments.is_empty() => {
                    closed = true;
                    Segment::Line(start)
                }
                _ => return Err(AnimationError::InvalidPath),
            });
        }
        if segments.is_empty() {
            return Err(AnimationError::InvalidPath);
        }
        Ok(Self {
            path: path.replace(['\t', '\r', '\n'], " "),
            start,
            segments,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.path
    }

    /// Sample a normalized point using de Casteljau interpolation for cubic segments.
    pub fn sample(&self, progress: f64) -> MotionPoint {
        let position = if progress.is_nan() {
            0.0
        } else {
            progress.clamp(0.0, 1.0)
        } * self.segments.len() as f64;
        let mut from = self.start;
        for (index, segment) in self.segments.iter().enumerate() {
            let t = position - index as f64;
            from = match *segment {
                Segment::Line(to) if t < 1.0 => return from.lerp(to, t),
                Segment::Cubic(a, b, to) if t < 1.0 => {
                    let mid = a.lerp(b, t);
                    return from
                        .lerp(a, t)
                        .lerp(mid, t)
                        .lerp(mid.lerp(b.lerp(to, t), t), t);
                }
                Segment::Line(to) | Segment::Cubic(_, _, to) => to,
            };
        }
        from
    }
}
