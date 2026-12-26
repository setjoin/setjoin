//! In-memory ink capture and recognition. A recognition item owns a frozen
//! source so edits to a drawing cannot silently change what was recognized.
#![forbid(unsafe_code)]

use crate::canonical::{normalize_search_query, NotesError, SEARCH_TEXT_BYTES_MAX};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use unicode_normalization::UnicodeNormalization;

/// Includes retired IDs, so repeated erasure cannot grow history without bound.
pub const MAX_STROKES: usize = 4096;
pub const MAX_POINTS_PER_STROKE: usize = 8192;
pub const MAX_TOTAL_POINTS: usize = 131_072;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InkError {
    EmptySource,
    StrokeLimit,
    PointLimit,
    DuplicateId,
    OutOfOrder,
    InvalidCoordinate,
    InvalidPressure,
    NoMatch,
    AmbiguousBounds,
    InvalidConfidence,
    InvalidText,
    InvalidProvenance,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Tool {
    Pen = 1,
    Pencil = 2,
    Highlighter = 3,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Point {
    pub x: f32,
    pub y: f32,
    pub pressure: f32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Stroke {
    pub id: u64,
    pub sequence: u64,
    pub tool: Tool,
    pub points: Vec<Point>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Bounds {
    pub min_x: f32,
    pub min_y: f32,
    pub max_x: f32,
    pub max_y: f32,
}

impl Stroke {
    pub fn bounds(&self) -> Option<Bounds> {
        let (first, rest) = self.points.split_first()?;
        let mut bounds = Bounds {
            min_x: first.x,
            min_y: first.y,
            max_x: first.x,
            max_y: first.y,
        };
        for point in rest {
            bounds.min_x = bounds.min_x.min(point.x);
            bounds.min_y = bounds.min_y.min(point.y);
            bounds.max_x = bounds.max_x.max(point.x);
            bounds.max_y = bounds.max_y.max(point.y);
        }
        Some(bounds)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum EraseTarget {
    Id(u64),
    ExactBounds(Bounds),
}

#[derive(Default)]
pub struct Drawing {
    strokes: Vec<Stroke>,
    used_ids: BTreeSet<u64>,
    last_sequence: Option<u64>,
    point_count: usize,
}

impl Drawing {
    /// Sequence numbers may have gaps. Erasing never rewinds the sequence or
    /// releases an ID for a delayed undo to target again.
    pub fn capture(&mut self, stroke: Stroke) -> Result<(), InkError> {
        if self.used_ids.len() >= MAX_STROKES {
            return Err(InkError::StrokeLimit);
        }
        if self
            .last_sequence
            .is_some_and(|last| stroke.sequence <= last)
        {
            return Err(InkError::OutOfOrder);
        }
        if stroke.points.is_empty() {
            return Err(InkError::EmptySource);
        }
        if stroke.points.len() > MAX_POINTS_PER_STROKE
            || stroke.points.len() > MAX_TOTAL_POINTS - self.point_count
        {
            return Err(InkError::PointLimit);
        }
        for point in &stroke.points {
            if !point.x.is_finite() || !point.y.is_finite() {
                return Err(InkError::InvalidCoordinate);
            }
            if !(0.0..=1.0).contains(&point.pressure) {
                return Err(InkError::InvalidPressure);
            }
        }
        if !self.used_ids.insert(stroke.id) {
            return Err(InkError::DuplicateId);
        }
        self.last_sequence = Some(stroke.sequence);
        self.point_count += stroke.points.len();
        self.strokes.push(stroke);
        Ok(())
    }

    pub fn replay(&self) -> &[Stroke] {
        &self.strokes
    }

    /// Undo one stroke by ID or erase one unique, exact bounding box.
    pub fn erase(&mut self, target: EraseTarget) -> Result<Stroke, InkError> {
        let mut matches = self
            .strokes
            .iter()
            .enumerate()
            .filter(|(_, stroke)| match target {
                EraseTarget::Id(id) => stroke.id == id,
                EraseTarget::ExactBounds(bounds) => stroke.bounds() == Some(bounds),
            });
        let (index, _) = matches.next().ok_or(InkError::NoMatch)?;
        if matches.next().is_some() {
            return Err(InkError::AmbiguousBounds);
        }
        let removed = self.strokes.remove(index);
        self.point_count -= removed.points.len();
        Ok(removed)
    }
}

/// UUIDs identify the specific original, copy or mail reference to authorize.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SearchTarget {
    PrivateOriginal([u8; 16]),
    SharedCopy([u8; 16]),
    EmailReference([u8; 16]),
}

#[derive(Debug, PartialEq)]
pub enum Original {
    Ink(Vec<Stroke>),
    Image(Vec<u8>),
}

// Versioned, big-endian encoding. Counts frame variable-length runs and the
// IEEE-754 bytes preserve each pressure sample, including signed zero.
fn ink_digest(strokes: &[Stroke]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"setjoin-notes-ink-v1\0");
    hash.update((strokes.len() as u64).to_be_bytes());
    for stroke in strokes {
        hash.update(stroke.id.to_be_bytes());
        hash.update(stroke.sequence.to_be_bytes());
        hash.update([stroke.tool as u8]);
        hash.update((stroke.points.len() as u64).to_be_bytes());
        for point in &stroke.points {
            hash.update(point.x.to_be_bytes());
            hash.update(point.y.to_be_bytes());
            hash.update(point.pressure.to_be_bytes());
        }
    }
    hash.finalize().into()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecognitionFailure {
    EngineError,
    Timeout,
}

#[derive(Debug, PartialEq)]
pub enum RecognitionStatus {
    Pending,
    Recognized {
        text: String,
        confidence: f32,
        provenance: String,
    },
    RecognitionFailed(RecognitionFailure),
}

pub struct InkItem {
    target: SearchTarget,
    original: Original,
    sha256: [u8; 32],
    status: RecognitionStatus,
    correction: Option<String>,
}

impl InkItem {
    pub fn from_drawing(target: SearchTarget, drawing: Drawing) -> Result<Self, InkError> {
        if drawing.strokes.is_empty() {
            return Err(InkError::EmptySource);
        }
        let sha256 = ink_digest(&drawing.strokes);
        Ok(Self::new(target, Original::Ink(drawing.strokes), sha256))
    }

    pub fn from_image(target: SearchTarget, bytes: Vec<u8>) -> Result<Self, InkError> {
        if bytes.is_empty() {
            return Err(InkError::EmptySource);
        }
        let sha256 = Sha256::digest(&bytes).into();
        Ok(Self::new(target, Original::Image(bytes), sha256))
    }

    fn new(target: SearchTarget, original: Original, sha256: [u8; 32]) -> Self {
        Self {
            target,
            original,
            sha256,
            status: RecognitionStatus::Pending,
            correction: None,
        }
    }

    pub fn original(&self) -> &Original {
        &self.original
    }

    pub fn sha256(&self) -> [u8; 32] {
        self.sha256
    }

    pub fn status(&self) -> &RecognitionStatus {
        &self.status
    }

    pub fn recognize(
        &mut self,
        text: &str,
        confidence: f32,
        provenance: &str,
    ) -> Result<(), InkError> {
        if !(0.0..=1.0).contains(&confidence) {
            return Err(InkError::InvalidConfidence);
        }
        if provenance.len() > 256 || provenance.trim().is_empty() || provenance.contains('\0') {
            return Err(InkError::InvalidProvenance);
        }
        self.status = RecognitionStatus::Recognized {
            text: validated_text(text)?,
            confidence,
            provenance: provenance.to_owned(),
        };
        Ok(())
    }

    pub fn recognition_failed(&mut self, reason: RecognitionFailure) {
        self.status = RecognitionStatus::RecognitionFailed(reason);
    }

    /// A user transcription takes precedence even if a later OCR retry fails.
    pub fn correct(&mut self, text: &str) -> Result<(), InkError> {
        self.correction = Some(validated_text(text)?);
        Ok(())
    }

    pub fn searchable_text(&self) -> Option<&str> {
        self.correction.as_deref().or(match &self.status {
            RecognitionStatus::Recognized { text, .. } => Some(text.as_str()),
            _ => None,
        })
    }
}

fn validated_text(text: &str) -> Result<String, InkError> {
    if text.len() > SEARCH_TEXT_BYTES_MAX || text.trim().is_empty() || text.contains('\0') {
        return Err(InkError::InvalidText);
    }
    Ok(text.to_owned())
}

fn search_key(text: &str) -> String {
    text.nfc().collect::<String>().to_lowercase()
}

/// Bind `can_read` to the verified caller and resolve current rights for the
/// exact target, including both note and mail access for an email reference.
/// Deny on lookup failure. No text or match information goes to the resolver.
pub fn search(
    items: &[InkItem],
    query: &str,
    mut can_read: impl FnMut(SearchTarget) -> bool,
) -> Result<Vec<SearchTarget>, NotesError> {
    let needle = search_key(&normalize_search_query(query)?);
    Ok(items
        .iter()
        .filter(|item| can_read(item.target))
        .filter(|item| {
            item.searchable_text()
                .is_some_and(|text| search_key(text).contains(&needle))
        })
        .map(|item| item.target)
        .collect())
}
