//! Read-only embedded media inspection and a device-independent slideshow clock.
//! Call [`inspect`] and surface its diagnostics before starting the controller.
//! No network, files, decoder, wall clock or package writer is involved.
#![forbid(unsafe_code)]

mod codec;
mod package;
mod playback;
mod timing;

use std::collections::BTreeMap;

use crate::{ObjectId, ReadOnlyReason, SlideId};
pub use playback::{MediaController, PlaybackError};

pub const MAX_MEDIA_ITEMS: usize = 256;
pub const MAX_MEDIA_PART_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_TRIM_MS: u64 = 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MediaId {
    pub slide: SlideId,
    pub object: ObjectId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    PcmWav,
    AacLc,
    H264 { aac_lc_audio: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    OnEnter,
    OnClick(Option<ObjectId>),
}

/// Times are absolute source milliseconds. The end is exclusive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaClip {
    pub relationship_id: String,
    pub part: String,
    pub mime: String,
    pub codec: Codec,
    pub duration_ms: u64,
    pub start_ms: u64,
    pub end_ms: u64,
    pub looping: bool,
    /// Includes the slide on which the clip starts.
    pub slide_span: u32,
    /// OOXML fixed percentage, 0..=100_000.
    pub volume: u32,
    pub muted: bool,
    pub start: Start,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaError {
    Package(ReadOnlyReason),
    InvalidPresentation,
    InvalidRelationship,
    ExternalOrLinked,
    MissingPart(String),
    MissingContentType,
    UnknownCodec,
    UnknownClip,
    Unplayable,
    InvalidTiming,
    InvalidTrim,
    PartTooLarge,
    TooManyItems,
}

impl From<ReadOnlyReason> for MediaError {
    fn from(reason: ReadOnlyReason) -> Self {
        Self::Package(reason)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaDiagnostic {
    /// Absent for structural errors that block the entire deck.
    pub id: Option<MediaId>,
    pub error: MediaError,
}

/// Only validated clips are exposed. Multiple shapes can share one payload.
pub struct MediaDeck<'a> {
    original: &'a [u8],
    slides: Vec<SlideId>,
    clips: BTreeMap<MediaId, MediaClip>,
    parts: BTreeMap<String, Vec<u8>>,
    diagnostics: Vec<MediaDiagnostic>,
}

pub fn inspect(original: &[u8]) -> MediaDeck<'_> {
    let mut deck = MediaDeck {
        original,
        slides: Vec::new(),
        clips: BTreeMap::new(),
        parts: BTreeMap::new(),
        diagnostics: Vec::new(),
    };
    if let Err(error) = package::read(&mut deck) {
        deck.slides.clear();
        deck.clips.clear();
        deck.parts.clear();
        deck.diagnostics.push(MediaDiagnostic { id: None, error });
    }
    deck
}

impl<'a> MediaDeck<'a> {
    pub fn original_bytes(&self) -> &'a [u8] {
        self.original
    }

    pub fn diagnostics(&self) -> &[MediaDiagnostic] {
        &self.diagnostics
    }

    pub fn slides(&self) -> &[SlideId] {
        &self.slides
    }

    pub fn clips(&self) -> &BTreeMap<MediaId, MediaClip> {
        &self.clips
    }

    /// Adjust the playback window in memory. Neither the package nor its
    /// compressed or decompressed media bytes are rewritten.
    pub fn set_trim(&mut self, id: MediaId, start_ms: u64, end_ms: u64) -> Result<(), MediaError> {
        let clip = self.clips.get_mut(&id).ok_or(MediaError::UnknownClip)?;
        (clip.start_ms, clip.end_ms) = timing::window(start_ms, end_ms, clip.duration_ms)?;
        Ok(())
    }

    pub fn payload(&self, id: MediaId) -> Option<&[u8]> {
        self.parts
            .get(&self.clips.get(&id)?.part)
            .map(Vec::as_slice)
    }

    pub fn controller(&self) -> MediaController<'_> {
        MediaController::new(&self.slides, &self.clips)
    }
}
