//! E09 in-memory block bookmarks. Supply the authenticated actor and a fresh,
//! independently authorized page snapshot on every operation. A bookmark
//! grants no access to the page or media.
#![forbid(unsafe_code)]

use crate::attach_quota_guard::Scope;
use crate::audio_marks::MediaId;
use crate::hierarchy_cycle_guard::OwnerScope;
use std::collections::{BTreeMap, BTreeSet};

/// Original media coordinates, independent of the current playback window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timestamp {
    pub recording_id: MediaId,
    pub recording_sha256: [u8; 32],
    pub offset_ms: u64,
}

/// A non-destructive edit retaining this interval of the original recording.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Trim {
    pub start_ms: u64,
    pub duration_ms: u64,
}

/// Digest and full duration must come from the verified audio payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Recording {
    pub scope: Scope,
    pub recording_id: MediaId,
    pub recording_sha256: [u8; 32],
    pub duration_ms: u64,
    pub deleted: bool,
    pub trim: Option<Trim>,
}

/// Live block IDs and accessible recording facts for exactly one note.
pub struct NoteSnapshot {
    pub scope: Scope,
    pub block_ids: BTreeSet<u64>,
    pub recordings: BTreeMap<MediaId, Recording>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrokenAnchor {
    ScopeMismatch,
    MissingBlock,
    AlreadyBound,
    NotBound,
    MissingRecording,
    DeletedRecording,
    RecordingChanged,
    InvalidDuration,
    InvalidTrim,
    OutOfBounds,
    TrimmedOut,
    DriftExceeded,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Playback {
    pub timestamp: Timestamp,
    pub playback_ms: u64,
    pub duration_ms: u64,
}

/// Identify the media actually playing, even when another clip has the
/// same duration or the same bytes. Position is relative to the trim start.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SeekObservation {
    pub recording_id: MediaId,
    pub recording_sha256: [u8; 32],
    pub playback_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockState {
    pub block_id: u64,
    pub anchor: Result<Playback, BrokenAnchor>,
}

/// One immutable timestamp per block, in binding order. Only the projection
/// changes on edit, so even a broken bookmark retains its original slot.
pub struct NoteAnchors {
    scope: Scope,
    anchors: Vec<(u64, Timestamp)>,
}

impl NoteAnchors {
    pub fn new(scope: Scope) -> Self {
        Self {
            scope,
            anchors: Vec::new(),
        }
    }

    fn check_scope(&self, actor: OwnerScope, note: &NoteSnapshot) -> Result<(), BrokenAnchor> {
        if actor.tenant <= 0
            || actor.owner <= 0
            || actor != self.scope.owner
            || self.scope.page_id == [0; 16]
            || self.scope.notebook_id == [0; 16]
            || self.scope != note.scope
        {
            return Err(BrokenAnchor::ScopeMismatch);
        }
        Ok(())
    }

    fn timestamp(&self, block_id: u64) -> Option<Timestamp> {
        self.anchors
            .iter()
            .find(|(id, _)| *id == block_id)
            .map(|(_, timestamp)| *timestamp)
    }

    /// Reject a stale selection before inserting anything. A later bind
    /// cannot overwrite a block's timestamp, even if playback is broken.
    pub fn bind(
        &mut self,
        actor: OwnerScope,
        note: &NoteSnapshot,
        block_id: u64,
        timestamp: Timestamp,
    ) -> Result<Playback, BrokenAnchor> {
        self.check_scope(actor, note)?;
        let playback = note.resolve(block_id, timestamp)?;
        if self.timestamp(block_id).is_some() {
            return Err(BrokenAnchor::AlreadyBound);
        }
        self.anchors.push((block_id, timestamp));
        Ok(playback)
    }

    /// Reject the wrong page before exposing any block IDs. Within the page,
    /// report failures individually without sorting, dropping or retiming peers.
    pub fn revalidate(
        &self,
        actor: OwnerScope,
        note: &NoteSnapshot,
    ) -> Result<Vec<BlockState>, BrokenAnchor> {
        self.check_scope(actor, note)?;
        Ok(self
            .anchors
            .iter()
            .map(|&(block_id, timestamp)| BlockState {
                block_id,
                anchor: note.resolve(block_id, timestamp),
            })
            .collect())
    }

    /// Compare a seek result on the current playback clock with the projected
    /// mark. Return absolute drift in milliseconds within the inclusive limit.
    pub fn validate_drift(
        &self,
        actor: OwnerScope,
        note: &NoteSnapshot,
        block_id: u64,
        observed: SeekObservation,
        tolerance_ms: u64,
    ) -> Result<u64, BrokenAnchor> {
        self.check_scope(actor, note)?;
        let timestamp = self.timestamp(block_id).ok_or(BrokenAnchor::NotBound)?;
        let playback = note.resolve(block_id, timestamp)?;
        if observed.recording_id != timestamp.recording_id {
            return Err(BrokenAnchor::ScopeMismatch);
        }
        if observed.recording_sha256 != timestamp.recording_sha256 {
            return Err(BrokenAnchor::RecordingChanged);
        }
        if observed.playback_ms > playback.duration_ms {
            return Err(BrokenAnchor::OutOfBounds);
        }
        let drift = playback.playback_ms.abs_diff(observed.playback_ms);
        if drift > tolerance_ms {
            return Err(BrokenAnchor::DriftExceeded);
        }
        Ok(drift)
    }
}

impl NoteSnapshot {
    fn resolve(&self, block_id: u64, timestamp: Timestamp) -> Result<Playback, BrokenAnchor> {
        if block_id == 0 || !self.block_ids.contains(&block_id) {
            return Err(BrokenAnchor::MissingBlock);
        }
        let recording = self
            .recordings
            .get(&timestamp.recording_id)
            .ok_or(BrokenAnchor::MissingRecording)?;
        if recording.scope != self.scope
            || recording.recording_id == [0; 16]
            || recording.recording_id != timestamp.recording_id
        {
            return Err(BrokenAnchor::ScopeMismatch);
        }
        if recording.deleted {
            return Err(BrokenAnchor::DeletedRecording);
        }
        if recording.recording_sha256 != timestamp.recording_sha256 {
            return Err(BrokenAnchor::RecordingChanged);
        }
        if recording.duration_ms == 0 {
            return Err(BrokenAnchor::InvalidDuration);
        }
        if timestamp.offset_ms > recording.duration_ms {
            return Err(BrokenAnchor::OutOfBounds);
        }

        // Like audio_marks::Recording::seek, allow the exact recorded end.
        let window = recording.trim.unwrap_or(Trim {
            start_ms: 0,
            duration_ms: recording.duration_ms,
        });
        if window.duration_ms == 0
            || window
                .start_ms
                .checked_add(window.duration_ms)
                .is_none_or(|end| end > recording.duration_ms)
        {
            return Err(BrokenAnchor::InvalidTrim);
        }
        let playback_ms = timestamp
            .offset_ms
            .checked_sub(window.start_ms)
            .filter(|&ms| ms <= window.duration_ms)
            .ok_or(BrokenAnchor::TrimmedOut)?;
        Ok(Playback {
            timestamp,
            playback_ms,
            duration_ms: window.duration_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use BrokenAnchor::*;

    const ACTOR: OwnerScope = OwnerScope {
        tenant: 1,
        owner: 2,
    };
    const PAGE: Scope = Scope {
        owner: ACTOR,
        notebook_id: [3; 16],
        page_id: [4; 16],
    };
    const AUDIO: Recording = Recording {
        scope: PAGE,
        recording_id: [5; 16],
        recording_sha256: [6; 32],
        duration_ms: 100,
        deleted: false,
        trim: None,
    };

    fn snapshot(recording: Recording) -> NoteSnapshot {
        NoteSnapshot {
            scope: PAGE,
            block_ids: BTreeSet::from([1, 2, 3, 4, 5]),
            recordings: BTreeMap::from([(AUDIO.recording_id, recording)]),
        }
    }

    fn at(offset_ms: u64) -> Timestamp {
        Timestamp {
            recording_id: AUDIO.recording_id,
            recording_sha256: AUDIO.recording_sha256,
            offset_ms,
        }
    }

    fn seek(playback_ms: u64) -> SeekObservation {
        SeekObservation {
            recording_id: AUDIO.recording_id,
            recording_sha256: AUDIO.recording_sha256,
            playback_ms,
        }
    }

    #[test]
    fn bind_checks_block_and_inclusive_bounds_without_overwriting() -> Result<(), BrokenAnchor> {
        let note = snapshot(AUDIO);
        let mut marks = NoteAnchors::new(PAGE);
        assert_eq!(marks.bind(ACTOR, &note, 6, at(0)), Err(MissingBlock));
        assert_eq!(marks.bind(ACTOR, &note, 1, at(101)), Err(OutOfBounds));
        assert_eq!(marks.bind(ACTOR, &note, 1, at(0))?.playback_ms, 0);
        assert_eq!(marks.bind(ACTOR, &note, 2, at(100))?.playback_ms, 100);
        assert_eq!(marks.bind(ACTOR, &note, 1, at(99)), Err(AlreadyBound));
        assert_eq!(marks.validate_drift(ACTOR, &note, 1, seek(0), 0), Ok(0));
        assert_eq!(marks.revalidate(ACTOR, &note)?.len(), 2);
        Ok(())
    }

    #[test]
    fn actor_note_and_recording_scopes_are_independent() -> Result<(), BrokenAnchor> {
        let mut marks = NoteAnchors::new(PAGE);
        let note = snapshot(AUDIO);
        marks.bind(ACTOR, &note, 1, at(5))?;
        for actor in [
            OwnerScope { tenant: 9, ..ACTOR },
            OwnerScope { owner: 9, ..ACTOR },
        ] {
            assert_eq!(marks.bind(actor, &note, 2, at(5)), Err(ScopeMismatch));
            assert_eq!(marks.revalidate(actor, &note), Err(ScopeMismatch));
            assert_eq!(
                marks.validate_drift(actor, &note, 1, seek(5), 0),
                Err(ScopeMismatch)
            );
            let foreign = snapshot(Recording {
                scope: Scope {
                    owner: actor,
                    ..PAGE
                },
                deleted: true,
                ..AUDIO
            });
            assert_eq!(marks.bind(ACTOR, &foreign, 2, at(5)), Err(ScopeMismatch));
        }
        for scope in [
            Scope {
                notebook_id: [7; 16],
                ..PAGE
            },
            Scope {
                page_id: [7; 16],
                ..PAGE
            },
        ] {
            let mut other = snapshot(Recording { scope, ..AUDIO });
            assert_eq!(marks.bind(ACTOR, &other, 2, at(5)), Err(ScopeMismatch));
            other.scope = scope;
            assert_eq!(marks.bind(ACTOR, &other, 2, at(5)), Err(ScopeMismatch));
            assert_eq!(marks.revalidate(ACTOR, &other), Err(ScopeMismatch));
        }
        Ok(())
    }

    #[test]
    fn stale_or_unavailable_media_breaks_both_new_and_saved_marks() -> Result<(), BrokenAnchor> {
        let mut marks = NoteAnchors::new(PAGE);
        marks.bind(ACTOR, &snapshot(AUDIO), 1, at(5))?;
        let mut missing = snapshot(AUDIO);
        missing.recordings.clear();
        for (note, reason) in [
            (missing, MissingRecording),
            (
                snapshot(Recording {
                    deleted: true,
                    ..AUDIO
                }),
                DeletedRecording,
            ),
            (
                snapshot(Recording {
                    recording_id: [7; 16],
                    ..AUDIO
                }),
                ScopeMismatch,
            ),
            (
                snapshot(Recording {
                    recording_sha256: [7; 32],
                    ..AUDIO
                }),
                RecordingChanged,
            ),
            (
                snapshot(Recording {
                    duration_ms: 0,
                    ..AUDIO
                }),
                InvalidDuration,
            ),
            (
                snapshot(Recording {
                    duration_ms: 4,
                    ..AUDIO
                }),
                OutOfBounds,
            ),
        ] {
            assert_eq!(marks.bind(ACTOR, &note, 2, at(5)), Err(reason));
            assert_eq!(
                marks.validate_drift(ACTOR, &note, 1, seek(5), 0),
                Err(reason)
            );
            assert_eq!(
                marks.revalidate(ACTOR, &note)?,
                [BlockState {
                    block_id: 1,
                    anchor: Err(reason),
                }]
            );
        }
        Ok(())
    }

    #[test]
    fn edits_preserve_order_ties_and_unrelated_recordings() -> Result<(), BrokenAnchor> {
        let mut marks = NoteAnchors::new(PAGE);
        let mut note = snapshot(AUDIO);
        let other = Recording {
            recording_id: [8; 16],
            ..AUDIO
        };
        note.recordings.insert(other.recording_id, other);
        let peer = Timestamp {
            recording_id: other.recording_id,
            ..at(10)
        };
        for (id, timestamp) in [
            (4, at(81)),
            (2, peer),
            (3, at(20)),
            (1, at(20)),
            (5, at(80)),
        ] {
            marks.bind(ACTOR, &note, id, timestamp)?;
        }
        let original = marks.revalidate(ACTOR, &note)?;
        let edited = Recording {
            trim: Some(Trim {
                start_ms: 20,
                duration_ms: 60,
            }),
            ..AUDIO
        };
        note.recordings.insert(AUDIO.recording_id, edited);
        note.block_ids.remove(&3);
        let states = marks.revalidate(ACTOR, &note)?;
        let positions: Vec<_> = states
            .iter()
            .map(|s| (s.block_id, s.anchor.map(|p| (p.timestamp, p.playback_ms))))
            .collect();
        assert_eq!(
            positions,
            [
                (4, Err(TrimmedOut)),
                (2, Ok((peer, 10))),
                (3, Err(MissingBlock)),
                (1, Ok((at(20), 0))),
                (5, Ok((at(80), 60))),
            ]
        );
        assert_eq!(marks.validate_drift(ACTOR, &note, 5, seek(60), 0), Ok(0));
        assert_eq!(
            marks.validate_drift(ACTOR, &note, 5, seek(61), 1),
            Err(OutOfBounds)
        );
        note.block_ids.insert(3);
        note.recordings.insert(AUDIO.recording_id, AUDIO);
        assert_eq!(marks.revalidate(ACTOR, &note)?, original);
        Ok(())
    }

    #[test]
    fn trim_never_wraps_or_clamps() {
        let mut marks = NoteAnchors::new(PAGE);
        for (start_ms, duration_ms, reason) in [
            (0, 0, InvalidTrim),
            (99, 2, InvalidTrim),
            (1, u64::MAX, InvalidTrim),
            (1, 99, TrimmedOut),
        ] {
            let note = snapshot(Recording {
                trim: Some(Trim {
                    start_ms,
                    duration_ms,
                }),
                ..AUDIO
            });
            assert_eq!(marks.bind(ACTOR, &note, 1, at(0)), Err(reason));
        }
    }

    #[test]
    fn equal_positions_do_not_mask_a_different_recording() -> Result<(), BrokenAnchor> {
        let mut marks = NoteAnchors::new(PAGE);
        let note = snapshot(AUDIO);
        marks.bind(ACTOR, &note, 1, at(50))?;
        let other = SeekObservation {
            recording_id: [8; 16],
            ..seek(50)
        };
        let replaced = SeekObservation {
            recording_sha256: [9; 32],
            ..seek(50)
        };
        assert_eq!(
            marks.validate_drift(ACTOR, &note, 1, other, 0),
            Err(ScopeMismatch)
        );
        assert_eq!(
            marks.validate_drift(ACTOR, &note, 1, replaced, 0),
            Err(RecordingChanged)
        );
        Ok(())
    }

    #[test]
    fn drift_is_symmetric_and_safe_at_both_integer_extremes() -> Result<(), BrokenAnchor> {
        let mut marks = NoteAnchors::new(PAGE);
        let note = snapshot(Recording {
            duration_ms: u64::MAX,
            ..AUDIO
        });
        marks.bind(ACTOR, &note, 1, at(50))?;
        for observed in [seek(45), seek(55)] {
            assert_eq!(marks.validate_drift(ACTOR, &note, 1, observed, 5), Ok(5));
            assert_eq!(
                marks.validate_drift(ACTOR, &note, 1, observed, 4),
                Err(DriftExceeded)
            );
        }
        marks.bind(ACTOR, &note, 2, at(u64::MAX))?;
        assert_eq!(
            marks.validate_drift(ACTOR, &note, 2, seek(0), u64::MAX),
            Ok(u64::MAX)
        );
        assert_eq!(
            marks.validate_drift(ACTOR, &note, 3, seek(0), 0),
            Err(NotBound)
        );
        Ok(())
    }
}
