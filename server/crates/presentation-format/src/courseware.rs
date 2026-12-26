//! Offline courseware for a caller-supplied slideshow projection.
//!
//! The host owns microphone access and media storage. This module accepts only
//! explicit permission decisions and hashes borrowed audio, never retaining it.
//! All inputs remain borrowed during export, including the original package.

mod captions;
mod export;

use std::collections::BTreeMap;

use crate::{model::sha256_hex, SlideId, SlideshowDeck};

pub use captions::*;
pub use export::*;

pub const MAX_SLIDES: usize = 256;
pub const MAX_SLIDE_MS: u32 = 3_600_000;
pub const MAX_COURSE_MS: u32 = 86_400_000;
pub const MAX_MEDIA_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_RECORDING_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RecordingPermission {
    #[default]
    Missing,
    Denied,
    Revoked,
    Granted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordingError {
    Refused(RecordingPermission),
    InvalidDeck,
    UnavailableSlide(SlideId),
    AlreadyRecording,
    NoMatchingSession,
    InvalidMedia,
}

impl RecordingPermission {
    fn require_grant(self) -> Result<(), RecordingError> {
        if self != Self::Granted {
            return Err(RecordingError::Refused(self));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Narration {
    pub sha256: String,
    pub bytes: usize,
    pub duration_ms: u32,
}

/// A recording is attached only after a second explicit permission check.
/// A failed take leaves the session and any previous take intact.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recordings {
    active: Option<SlideId>,
    tracks: BTreeMap<SlideId, Narration>,
}

impl Recordings {
    pub fn active(&self) -> Option<SlideId> {
        self.active
    }

    pub fn track(&self, slide: SlideId) -> Option<&Narration> {
        self.tracks.get(&slide)
    }
}

pub struct Courseware<'a> {
    original: &'a [u8],
    deck: &'a SlideshowDeck,
    recordings: Recordings,
}

impl<'a> Courseware<'a> {
    pub fn new(original: &'a [u8], deck: &'a SlideshowDeck) -> Self {
        Self {
            original,
            deck,
            recordings: Recordings::default(),
        }
    }

    pub fn recordings(&self) -> &Recordings {
        &self.recordings
    }

    pub fn start_recording(
        &mut self,
        slide: SlideId,
        permission: RecordingPermission,
    ) -> Result<(), RecordingError> {
        permission.require_grant()?;
        if self.recordings.active.is_some() {
            return Err(RecordingError::AlreadyRecording);
        }
        if self.deck.len() > MAX_SLIDES {
            return Err(RecordingError::InvalidDeck);
        }
        let mut matches = self.deck.slides().iter().filter(|s| s.id == slide);
        if matches.next().is_none_or(|s| s.hidden) || matches.next().is_some() {
            return Err(RecordingError::UnavailableSlide(slide));
        }
        self.recordings.active = Some(slide);
        Ok(())
    }

    pub fn cancel_recording(&mut self) {
        self.recordings.active = None;
    }

    pub fn attach_recording(
        &mut self,
        slide: SlideId,
        permission: RecordingPermission,
        audio: &[u8],
        duration_ms: u32,
    ) -> Result<(), RecordingError> {
        permission.require_grant()?;
        if self.recordings.active != Some(slide) {
            return Err(RecordingError::NoMatchingSession);
        }
        if !(1..=MAX_RECORDING_BYTES).contains(&audio.len())
            || !(1..=MAX_SLIDE_MS).contains(&duration_ms)
        {
            return Err(RecordingError::InvalidMedia);
        }
        let track = Narration {
            sha256: sha256_hex(audio),
            bytes: audio.len(),
            duration_ms,
        };
        self.recordings.tracks.insert(slide, track);
        self.recordings.active = None;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rehearsal {
    pub slide: SlideId,
    pub duration_ms: u32,
    pub tracks: Vec<CaptionTrack>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExportOptions {
    pub include_speaker_notes: bool,
    /// Required only when referencing recorded audio. Capped at MAX_MEDIA_BYTES.
    pub media_budget_bytes: Option<usize>,
}
