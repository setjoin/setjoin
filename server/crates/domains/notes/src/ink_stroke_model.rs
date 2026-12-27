//! Opt-in, owner-private ink snapshots. Stroke order is paint order, and point
//! order is the pen path. Neither the input nor the snapshot is a page body.
#![forbid(unsafe_code)]

pub use crate::ink::{Point, Tool, MAX_POINTS_PER_STROKE, MAX_STROKES, MAX_TOTAL_POINTS};
use sha2::{Digest, Sha256};

pub const MAX_CANVAS_SIDE: f64 = 16_384.0;
pub const ALLOWED_WIDTHS: [f32; 4] = [1.0, 2.0, 4.0, 8.0];

/// Explicit opt-in at the call site. The caller must independently verify
/// ownership and consent before accessing or persisting private ink.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnerOnly;

/// Stable v1 palette tags. Arbitrary CSS and user-defined colors are excluded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum InkColor {
    Black = 1,
    Blue = 2,
    Red = 3,
    Green = 4,
    Yellow = 5,
}

#[derive(Clone, Copy)]
pub struct InkStroke<'a> {
    pub tool: Tool,
    pub color: InkColor,
    pub width: f32,
    pub points: &'a [Point],
}

/// Coordinates are measured from the top left, including both canvas edges.
/// An empty canvas represents a cleared drawing. A single point draws a dot.
pub struct InkCanvas<'a> {
    pub scope: OwnerOnly,
    pub width: f64,
    pub height: f64,
    pub strokes: &'a [InkStroke<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InkError {
    InvalidDimensions,
    StrokeLimit,
    EmptyStroke,
    PointLimit,
    InvalidWidth,
    InvalidCoordinate,
    InvalidPressure,
    InvalidTimestamp,
    AllocationFailed,
}

/// Immutable, validated private snapshot with no shared document conversion.
pub struct CanonicalCanvas {
    pub scope: OwnerOnly,
    bytes: Vec<u8>,
    timestamps_ms: Option<Vec<i64>>,
}

impl CanonicalCanvas {
    /// V1 geometry only. Capture timing is separate from the drawing identity.
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// One timestamp per point in paint and path order, if supplied at capture.
    pub fn timestamps_ms(&self) -> Option<&[i64]> {
        self.timestamps_ms.as_deref()
    }

    pub fn sha256(&self) -> [u8; 32] {
        Sha256::digest(&self.bytes).into()
    }
}

impl InkCanvas<'_> {
    /// V1 uses big-endian f64 dimensions, u32 counts, one-byte tool and color
    /// tags, then f32 width and (x, y, pressure) samples. Counts precede each
    /// variable-length sequence. Signed zeros encode identically.
    pub fn canonicalize(&self) -> Result<CanonicalCanvas, InkError> {
        self.encode(None)
    }

    /// Supply one nonnegative millisecond timestamp per point, flattened in
    /// stroke order. Timing never reorders points or changes the v1 digest.
    pub fn canonicalize_with_timestamps(
        &self,
        timestamps_ms: &[i64],
    ) -> Result<CanonicalCanvas, InkError> {
        self.encode(Some(timestamps_ms))
    }

    // Check every count before scanning samples or allocating a snapshot.
    fn checked_point_count(&self) -> Result<usize, InkError> {
        for side in [self.width, self.height] {
            if !side.is_finite() || side <= 0.0 || side > MAX_CANVAS_SIDE {
                return Err(InkError::InvalidDimensions);
            }
        }
        if self.strokes.len() > MAX_STROKES {
            return Err(InkError::StrokeLimit);
        }
        let mut total = 0usize;
        for stroke in self.strokes {
            let len = stroke.points.len();
            if len == 0 {
                return Err(InkError::EmptyStroke);
            }
            if len > MAX_POINTS_PER_STROKE {
                return Err(InkError::PointLimit);
            }
            total = total
                .checked_add(len)
                .filter(|&n| n <= MAX_TOTAL_POINTS)
                .ok_or(InkError::PointLimit)?;
        }
        Ok(total)
    }

    fn encode(&self, timestamps_ms: Option<&[i64]>) -> Result<CanonicalCanvas, InkError> {
        let total = self.checked_point_count()?;
        let count = u32::try_from(self.strokes.len()).map_err(|_| InkError::StrokeLimit)?;
        let timestamps_ms = if let Some(times) = timestamps_ms {
            if times.len() != total || times.iter().any(|&ms| ms < 0) {
                return Err(InkError::InvalidTimestamp);
            }
            let mut owned = Vec::new();
            owned
                .try_reserve_exact(total)
                .map_err(|_| InkError::AllocationFailed)?;
            owned.extend_from_slice(times);
            Some(owned)
        } else {
            None
        };

        const PREFIX: &[u8] = b"setjoin-notes-owner-ink-v1\0";
        // With the checked limits, the header, stroke records and samples
        // together occupy less than 2 MiB even on a full canvas.
        let size = PREFIX.len() + 20 + 10 * self.strokes.len() + 12 * total;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(size)
            .map_err(|_| InkError::AllocationFailed)?;
        bytes.extend_from_slice(PREFIX);
        bytes.extend_from_slice(&self.width.to_be_bytes());
        bytes.extend_from_slice(&self.height.to_be_bytes());
        bytes.extend_from_slice(&count.to_be_bytes());

        for stroke in self.strokes {
            if !stroke.width.is_finite() || !ALLOWED_WIDTHS.contains(&stroke.width) {
                return Err(InkError::InvalidWidth);
            }
            let tool = match stroke.tool {
                Tool::Pen => 1,
                Tool::Pencil => 2,
                Tool::Highlighter => 3,
            };
            let points = u32::try_from(stroke.points.len()).map_err(|_| InkError::PointLimit)?;
            bytes.extend_from_slice(&[tool, stroke.color as u8]);
            bytes.extend_from_slice(&stroke.width.to_be_bytes());
            bytes.extend_from_slice(&points.to_be_bytes());
            for point in stroke.points {
                if !point.x.is_finite()
                    || !point.y.is_finite()
                    || !(0.0..=self.width).contains(&f64::from(point.x))
                    || !(0.0..=self.height).contains(&f64::from(point.y))
                {
                    return Err(InkError::InvalidCoordinate);
                }
                if !point.pressure.is_finite() || !(0.0..=1.0).contains(&point.pressure) {
                    return Err(InkError::InvalidPressure);
                }
                for sample in [point.x, point.y, point.pressure] {
                    let value = if sample == 0.0 { 0.0 } else { sample };
                    bytes.extend_from_slice(&value.to_be_bytes());
                }
            }
        }
        Ok(CanonicalCanvas {
            scope: self.scope,
            bytes,
            timestamps_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOT: Point = Point {
        x: 0.0,
        y: 1.0,
        pressure: 0.5,
    };
    const PEN: InkStroke<'static> = InkStroke {
        tool: Tool::Pen,
        color: InkColor::Black,
        width: 2.0,
        points: &[DOT],
    };

    fn canvas<'a>(strokes: &'a [InkStroke<'a>]) -> InkCanvas<'a> {
        InkCanvas {
            scope: OwnerOnly,
            width: 640.0,
            height: 480.0,
            strokes,
        }
    }

    fn snapshot(strokes: &[InkStroke<'_>]) -> CanonicalCanvas {
        canvas(strokes).canonicalize().unwrap()
    }

    fn point_error(point: Point) -> Option<InkError> {
        canvas(&[InkStroke {
            points: &[point],
            ..PEN
        }])
        .canonicalize()
        .err()
    }

    #[test]
    fn owner_snapshot_has_stable_v1_digest() {
        let ink = snapshot(&[PEN]);
        assert_eq!(ink.scope, OwnerOnly);
        assert_eq!(
            ink.sha256(),
            [
                0x1c, 0x44, 0x0a, 0x9d, 0xe9, 0x47, 0x82, 0x81, 0x46, 0xdb, 0x94, 0xfa, 0xfa, 0x66,
                0x78, 0x87, 0x67, 0x1a, 0xb6, 0x37, 0xe1, 0xd8, 0x17, 0x79, 0x59, 0x74, 0x31, 0x58,
                0x4a, 0x72, 0x89, 0x82,
            ]
        );
    }

    #[test]
    fn signed_zero_is_canonical_for_every_sample() {
        let origin = |zero| Point {
            x: zero,
            y: zero,
            pressure: zero,
        };
        let draw = |point| {
            snapshot(&[InkStroke {
                points: &[point],
                ..PEN
            }])
        };
        assert_eq!(
            draw(origin(0.0)).canonical_bytes(),
            draw(origin(-0.0)).canonical_bytes()
        );
    }

    #[test]
    fn styles_geometry_and_order_affect_the_digest() {
        let blue = InkStroke {
            color: InkColor::Blue,
            ..PEN
        };
        let second = Point { x: 1.0, ..DOT };
        let digest = snapshot(&[PEN]).sha256();
        for changed in [
            blue,
            InkStroke {
                tool: Tool::Pencil,
                ..PEN
            },
            InkStroke {
                tool: Tool::Highlighter,
                ..PEN
            },
            InkStroke { width: 4.0, ..PEN },
            InkStroke {
                points: &[second],
                ..PEN
            },
            InkStroke {
                points: &[Point {
                    pressure: 1.0,
                    ..DOT
                }],
                ..PEN
            },
        ] {
            assert_ne!(snapshot(&[changed]).sha256(), digest);
        }
        let mut resized = canvas(&[PEN]);
        resized.width = 641.0;
        assert_ne!(resized.canonicalize().unwrap().sha256(), digest);
        assert_ne!(
            snapshot(&[PEN, blue]).sha256(),
            snapshot(&[blue, PEN]).sha256()
        );
        let path = |points: &[Point]| snapshot(&[InkStroke { points, ..PEN }]).sha256();
        assert_ne!(path(&[DOT, second]), path(&[second, DOT]));
    }

    #[test]
    fn rejects_invalid_dimensions_and_samples_without_clamping() {
        for side in [
            0.0,
            -1.0,
            16_385.0,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
        ] {
            for (width, height) in [(side, 1.0), (1.0, side)] {
                let invalid = InkCanvas {
                    width,
                    height,
                    ..canvas(&[])
                };
                assert_eq!(
                    invalid.canonicalize().err(),
                    Some(InkError::InvalidDimensions)
                );
            }
        }
        for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -0.01, 641.0] {
            assert_eq!(
                point_error(Point { x: bad, ..DOT }),
                Some(InkError::InvalidCoordinate)
            );
            assert_eq!(
                point_error(Point { y: bad, ..DOT }),
                Some(InkError::InvalidCoordinate)
            );
            assert_eq!(
                point_error(Point {
                    pressure: bad,
                    ..DOT
                }),
                Some(InkError::InvalidPressure)
            );
        }
        assert_eq!(
            point_error(Point { y: 480.01, ..DOT }),
            Some(InkError::InvalidCoordinate)
        );
        assert_eq!(
            point_error(Point {
                x: 640.0,
                y: 480.0,
                pressure: 1.0
            }),
            None
        );
    }

    #[test]
    fn widths_are_discrete() {
        for width in ALLOWED_WIDTHS {
            assert!(canvas(&[InkStroke { width, ..PEN }]).canonicalize().is_ok());
        }
        for width in [
            0.0,
            -1.0,
            1.5,
            9.0,
            f32::NAN,
            f32::INFINITY,
            f32::NEG_INFINITY,
        ] {
            let invalid = InkStroke { width, ..PEN };
            assert_eq!(
                canvas(&[invalid]).canonicalize().err(),
                Some(InkError::InvalidWidth)
            );
        }
    }

    #[test]
    fn enforces_stroke_and_point_budgets_including_the_canvas_total() {
        assert!(canvas(&[]).canonicalize().is_ok());
        let mut strokes = vec![PEN; MAX_STROKES];
        assert!(canvas(&strokes).canonicalize().is_ok());
        strokes.push(PEN);
        assert_eq!(
            canvas(&strokes).canonicalize().err(),
            Some(InkError::StrokeLimit)
        );

        let mut points = Vec::new();
        let draw = |points: &[Point]| canvas(&[InkStroke { points, ..PEN }]).canonicalize();
        assert_eq!(draw(&points).err(), Some(InkError::EmptyStroke));
        points.resize(MAX_POINTS_PER_STROKE, DOT);
        let full = InkStroke {
            points: &points,
            ..PEN
        };
        let mut drawing = vec![full; MAX_TOTAL_POINTS / MAX_POINTS_PER_STROKE];
        assert!(canvas(&drawing).canonicalize().is_ok());
        drawing.push(PEN);
        assert_eq!(
            canvas(&drawing).canonicalize().err(),
            Some(InkError::PointLimit)
        );
        points.push(DOT);
        assert_eq!(draw(&points).err(), Some(InkError::PointLimit));
    }

    #[test]
    fn checks_all_counts_before_reading_the_first_sample() {
        let invalid = InkStroke {
            points: &[Point { x: f32::NAN, ..DOT }],
            ..PEN
        };
        let full = vec![DOT; MAX_POINTS_PER_STROKE];
        let path = InkStroke {
            points: &full,
            ..PEN
        };
        let mut strokes = vec![path; MAX_TOTAL_POINTS / MAX_POINTS_PER_STROKE];
        strokes.insert(0, invalid);
        assert_eq!(
            canvas(&strokes).canonicalize().err(),
            Some(InkError::PointLimit)
        );
        strokes.resize(MAX_STROKES + 1, PEN);
        assert_eq!(
            canvas(&strokes).canonicalize().err(),
            Some(InkError::StrokeLimit)
        );
    }

    #[test]
    fn timestamps_must_cover_every_point_and_preserve_v1_geometry() -> Result<(), InkError> {
        let path = InkStroke {
            points: &[DOT, Point { x: 2.5, ..DOT }],
            ..PEN
        };
        let strokes = [path, PEN];
        let drawing = canvas(&strokes);
        let plain = drawing.canonicalize()?;
        assert_eq!(plain.timestamps_ms(), None);
        let times = [0, 12, i64::MAX];
        let timed = drawing.canonicalize_with_timestamps(&times)?;
        assert_eq!(timed.timestamps_ms(), Some(times.as_slice()));
        assert_eq!(timed.canonical_bytes(), plain.canonical_bytes());
        assert_eq!(timed.sha256(), plain.sha256());

        for bad in [
            &[0, 12][..],
            &[0, 12, 13, 14],
            &[0, 12, -1],
            &[i64::MIN, 0, 1],
        ] {
            assert_eq!(
                drawing.canonicalize_with_timestamps(bad).err(),
                Some(InkError::InvalidTimestamp)
            );
        }
        Ok(())
    }

    #[test]
    fn timed_capture_rejects_invalid_final_samples() {
        for (last, expected) in [
            (Point { x: f32::NAN, ..DOT }, InkError::InvalidCoordinate),
            (
                Point {
                    y: f32::INFINITY,
                    ..DOT
                },
                InkError::InvalidCoordinate,
            ),
            (
                Point {
                    pressure: -f32::MIN_POSITIVE,
                    ..DOT
                },
                InkError::InvalidPressure,
            ),
        ] {
            let path = InkStroke {
                points: &[DOT, last],
                ..PEN
            };
            assert_eq!(
                canvas(&[PEN, path])
                    .canonicalize_with_timestamps(&[0, 1, 2])
                    .err(),
                Some(expected)
            );
        }
    }

    #[test]
    fn ocr_updates_preserve_every_vector_stroke() -> Result<(), crate::ink::InkError> {
        use crate::ink::{Drawing, InkItem, Original, RecognitionFailure, SearchTarget, Stroke};

        let mut drawing = Drawing::default();
        drawing.capture(Stroke {
            id: 8,
            sequence: 1,
            tool: Tool::Pencil,
            points: vec![
                DOT,
                Point {
                    x: 2.5,
                    y: 3.0,
                    pressure: 0.875,
                },
                DOT,
            ],
        })?;
        drawing.capture(Stroke {
            id: 3,
            sequence: 2,
            tool: Tool::Pen,
            points: vec![DOT],
        })?;
        let geometry = |strokes: &[Stroke]| {
            let paths: Vec<_> = strokes
                .iter()
                .map(|stroke| InkStroke {
                    tool: stroke.tool,
                    points: &stroke.points,
                    ..PEN
                })
                .collect();
            snapshot(&paths)
        };
        let before = geometry(drawing.replay());
        let original = Original::Ink(drawing.replay().to_vec());
        let mut item = InkItem::from_drawing(SearchTarget::PrivateOriginal([1; 16]), drawing)?;
        let digest = item.sha256();
        let check = |item: &InkItem, text: &str| {
            assert_eq!(item.searchable_text(), Some(text));
            assert_eq!(item.original(), &original);
            assert_eq!(item.sha256(), digest);
            if let Original::Ink(strokes) = item.original() {
                assert_eq!(
                    geometry(strokes).canonical_bytes(),
                    before.canonical_bytes()
                );
            }
        };

        item.recognize("lnk", 0.7, "ocr")?;
        check(&item, "lnk");
        item.correct("Ink")?;
        check(&item, "Ink");
        item.recognition_failed(RecognitionFailure::Timeout);
        check(&item, "Ink");
        item.recognize("retry", 0.9, "ocr")?;
        check(&item, "Ink");
        assert_eq!(
            item.recognize("", 0.9, "ocr"),
            Err(crate::ink::InkError::InvalidText)
        );
        check(&item, "Ink");
        Ok(())
    }
}
