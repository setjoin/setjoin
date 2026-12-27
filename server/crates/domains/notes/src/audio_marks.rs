//! Synthetic recording timeline. Only captured audio advances the end of the
//! recording. A saved link contains neither source text nor a permission grant.
#![forbid(unsafe_code)]

use std::collections::{btree_map::Entry, BTreeMap};
use std::fmt;

pub type MediaId = [u8; 16];

/// Each ID identifies a single note anchor within its own permission scope.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum NoteAnchor {
    PrivateOriginal([u8; 16]),
    SharedCopy([u8; 16]),
    EmailReference([u8; 16]),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MediaState {
    Playable,
    Missing,
    Revoked,
}

/// Trusted, current decisions for the actor and intended share destination.
/// Resolve mail text only when both the note and its source are readable.
pub trait Access {
    fn visible_text(&self, anchor: NoteAnchor) -> Option<&str>;
    fn media_state(&self, media: MediaId) -> MediaState;

    fn has_recording_consent(&self, _media: MediaId) -> bool {
        false
    }

    fn has_sharing_consent(&self, _media: MediaId) -> bool {
        false
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AudioError {
    RecordingConsentRequired,
    SharingConsentRequired,
    MediaMissing,
    MediaRevoked,
    Paused,
    DurationOverflow,
    OutOfRange,
    NoteUnavailable,
    AlreadyMarked,
}

impl fmt::Display for AudioError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::RecordingConsentRequired => "recording consent required",
            Self::SharingConsentRequired => "sharing consent required",
            Self::MediaMissing => "recording missing",
            Self::MediaRevoked => "recording access revoked",
            Self::Paused => "recording paused",
            Self::DurationOverflow => "recording duration overflow",
            Self::OutOfRange => "position beyond recording end",
            Self::NoteUnavailable => "note or mark unavailable",
            Self::AlreadyMarked => "note anchor already marked",
        })
    }
}

impl std::error::Error for AudioError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VisibleMark<'a> {
    pub anchor: NoteAnchor,
    pub text: &'a str,
    pub offset_ms: u64,
    pub playback: MediaState,
}

/// In-memory snapshot. The playback cursor and active capture never persist.
pub struct SavedRecording {
    media: MediaId,
    duration_ms: u64,
    marks: BTreeMap<NoteAnchor, u64>,
}

impl SavedRecording {
    /// Opening notes does not require access to the recording.
    pub fn reopen(self) -> Recording {
        Recording {
            saved: self,
            position_ms: 0,
            capturing: false,
        }
    }
}

pub struct Recording {
    saved: SavedRecording,
    position_ms: u64,
    capturing: bool,
}

impl Recording {
    pub fn start(media: MediaId, access: &impl Access) -> Result<Self, AudioError> {
        let mut recording = SavedRecording {
            media,
            duration_ms: 0,
            marks: BTreeMap::new(),
        }
        .reopen();
        recording.resume(access)?;
        Ok(recording)
    }

    pub fn close(self) -> SavedRecording {
        self.saved
    }

    pub fn duration_ms(&self) -> u64 {
        self.saved.duration_ms
    }

    pub fn position_ms(&self) -> u64 {
        self.position_ms
    }

    fn require_media(&self, access: &impl Access) -> Result<(), AudioError> {
        match access.media_state(self.saved.media) {
            MediaState::Playable => Ok(()),
            MediaState::Missing => Err(AudioError::MediaMissing),
            MediaState::Revoked => Err(AudioError::MediaRevoked),
        }
    }

    fn require_recording_consent(&self, access: &impl Access) -> Result<(), AudioError> {
        if !access.has_recording_consent(self.saved.media) {
            return Err(AudioError::RecordingConsentRequired);
        }
        self.require_media(access)
    }

    pub fn pause(&mut self) {
        self.capturing = false;
    }

    /// Append at the recorded end even after reviewing an earlier mark.
    pub fn resume(&mut self, access: &impl Access) -> Result<(), AudioError> {
        self.pause();
        self.require_recording_consent(access)?;
        self.position_ms = self.duration_ms();
        self.capturing = true;
        Ok(())
    }

    /// Accept a chunk's media duration, excluding any time spent paused.
    /// Loss of consent or access requires an explicit resume before more audio.
    pub fn capture(&mut self, chunk_ms: u64, access: &impl Access) -> Result<(), AudioError> {
        if !self.capturing {
            return Err(AudioError::Paused);
        }
        if let Err(error) = self.require_recording_consent(access) {
            self.pause();
            return Err(error);
        }
        let end = self
            .duration_ms()
            .checked_add(chunk_ms)
            .ok_or(AudioError::DurationOverflow)?;
        self.saved.duration_ms = end;
        self.position_ms = end;
        Ok(())
    }

    pub fn mark(&mut self, anchor: NoteAnchor, access: &impl Access) -> Result<(), AudioError> {
        if access.visible_text(anchor).is_none() {
            return Err(AudioError::NoteUnavailable);
        }
        self.require_media(access)?;
        let Entry::Vacant(slot) = self.saved.marks.entry(anchor) else {
            return Err(AudioError::AlreadyMarked);
        };
        slot.insert(self.position_ms);
        Ok(())
    }

    /// Chronological order with stable anchor ordering for simultaneous marks.
    pub fn visible_marks<'a>(&self, access: &'a impl Access) -> Vec<VisibleMark<'a>> {
        let playback = access.media_state(self.saved.media);
        let mut marks = Vec::new();
        for (&anchor, &offset_ms) in &self.saved.marks {
            if let Some(text) = access.visible_text(anchor) {
                marks.push(VisibleMark {
                    anchor,
                    text,
                    offset_ms,
                    playback,
                });
            }
        }
        marks.sort_by_key(|mark| mark.offset_ms);
        marks
    }

    /// A successful seek pauses capture without truncating recorded audio.
    pub fn seek(&mut self, offset_ms: u64, access: &impl Access) -> Result<(), AudioError> {
        self.require_media(access)?;
        if offset_ms > self.duration_ms() {
            return Err(AudioError::OutOfRange);
        }
        self.pause();
        self.position_ms = offset_ms;
        Ok(())
    }

    pub fn seek_to_note(
        &mut self,
        anchor: NoteAnchor,
        access: &impl Access,
    ) -> Result<u64, AudioError> {
        if access.visible_text(anchor).is_none() {
            return Err(AudioError::NoteUnavailable);
        }
        let &offset_ms = self
            .saved
            .marks
            .get(&anchor)
            .ok_or(AudioError::NoteUnavailable)?;
        self.seek(offset_ms, access)?;
        Ok(offset_ms)
    }

    /// Plan a media-only share. No note text, references or access grants transfer.
    pub fn share(&self, access: &impl Access) -> Result<MediaId, AudioError> {
        if !access.has_sharing_consent(self.saved.media) {
            return Err(AudioError::SharingConsentRequired);
        }
        self.require_media(access)?;
        Ok(self.saved.media)
    }
}
