#![forbid(unsafe_code)]

use setjoin_notes::audio_marks::{
    Access, AudioError, MediaId, MediaState, NoteAnchor, Recording, VisibleMark,
};
use std::collections::BTreeMap;

const MEDIA: MediaId = [9; 16];
// Equal ID bytes in different scopes must never imply equal permissions.
const PRIVATE: NoteAnchor = NoteAnchor::PrivateOriginal([1; 16]);
const COPY: NoteAnchor = NoteAnchor::SharedCopy([1; 16]);
const MAIL: NoteAnchor = NoteAnchor::EmailReference([1; 16]);

struct Grants {
    record: bool,
    share: bool,
    media: MediaState,
    notes: BTreeMap<NoteAnchor, &'static str>,
}

impl Access for Grants {
    fn visible_text(&self, anchor: NoteAnchor) -> Option<&str> {
        self.notes.get(&anchor).copied()
    }

    fn media_state(&self, media: MediaId) -> MediaState {
        assert_eq!(media, MEDIA);
        self.media
    }

    fn has_recording_consent(&self, media: MediaId) -> bool {
        media == MEDIA && self.record
    }

    fn has_sharing_consent(&self, media: MediaId) -> bool {
        media == MEDIA && self.share
    }
}

fn recorder() -> Grants {
    Grants {
        record: true,
        share: false,
        media: MediaState::Playable,
        notes: BTreeMap::from([(PRIVATE, "Outline"), (COPY, "Decision"), (MAIL, "Agenda")]),
    }
}

#[test]
fn recording_and_sharing_require_independent_current_consent() -> Result<(), AudioError> {
    let mut grants = recorder();
    let no_recording = AudioError::RecordingConsentRequired;
    let no_sharing = AudioError::SharingConsentRequired;
    assert!(matches!(
        Recording::start([8; 16], &grants),
        Err(AudioError::RecordingConsentRequired)
    ));
    let mut audio = Recording::start(MEDIA, &grants)?;
    audio.capture(100, &grants)?;
    assert_eq!(audio.share(&grants), Err(no_sharing));

    grants.record = false;
    grants.share = true;
    assert!(matches!(
        Recording::start(MEDIA, &grants),
        Err(AudioError::RecordingConsentRequired)
    ));
    assert_eq!(audio.capture(50, &grants), Err(no_recording));
    assert_eq!(audio.capture(50, &grants), Err(AudioError::Paused));
    assert_eq!(audio.resume(&grants), Err(no_recording));
    assert_eq!(audio.share(&grants)?, MEDIA);
    grants.record = true;
    grants.share = false;
    assert_eq!(audio.capture(50, &grants), Err(AudioError::Paused));
    assert_eq!((audio.position_ms(), audio.duration_ms()), (100, 100));
    audio.resume(&grants)?;
    audio.capture(25, &grants)?;
    assert_eq!(audio.duration_ms(), 125);
    assert_eq!(audio.share(&grants), Err(no_sharing));
    Ok(())
}

#[test]
fn three_marks_survive_pause_seek_append_and_reopen() -> Result<(), AudioError> {
    let mut grants = recorder();
    let mut audio = Recording::start(MEDIA, &grants)?;
    audio.capture(1_250, &grants)?;
    audio.mark(PRIVATE, &grants)?;
    audio.pause();
    assert_eq!(audio.capture(60_000, &grants), Err(AudioError::Paused));
    assert_eq!(audio.position_ms(), 1_250);
    audio.resume(&grants)?;
    audio.capture(750, &grants)?;
    audio.mark(COPY, &grants)?;
    audio.seek(300, &grants)?;
    audio.mark(MAIL, &grants)?;
    assert_eq!(audio.capture(1, &grants), Err(AudioError::Paused));
    audio.resume(&grants)?;
    audio.capture(500, &grants)?;
    assert_eq!(audio.duration_ms(), 2_500);

    let expected = [(MAIL, 300), (PRIVATE, 1_250), (COPY, 2_000)];
    let marks = audio.visible_marks(&grants);
    let actual: Vec<_> = marks.iter().map(|m| (m.anchor, m.offset_ms)).collect();
    assert_eq!(actual, expected);
    for (anchor, offset) in expected {
        assert_eq!(audio.seek_to_note(anchor, &grants)?, offset);
        assert_eq!(audio.position_ms(), offset);
    }
    audio.resume(&grants)?;
    let mut reopened = audio.close().reopen();
    assert_eq!(reopened.position_ms(), 0);
    assert_eq!(reopened.duration_ms(), 2_500);
    assert_eq!(reopened.visible_marks(&grants), marks);
    assert_eq!(reopened.capture(1, &grants), Err(AudioError::Paused));
    grants.record = false;
    assert_eq!(
        reopened.resume(&grants),
        Err(AudioError::RecordingConsentRequired)
    );
    for (anchor, offset) in expected.into_iter().rev() {
        assert_eq!(reopened.seek_to_note(anchor, &grants)?, offset);
        assert_eq!(reopened.position_ms(), offset);
    }
    Ok(())
}

#[test]
fn unavailable_media_preserves_visible_notes_but_blocks_use() -> Result<(), AudioError> {
    for (state, error) in [
        (MediaState::Missing, AudioError::MediaMissing),
        (MediaState::Revoked, AudioError::MediaRevoked),
    ] {
        let mut grants = recorder();
        grants.share = true;
        let mut audio = Recording::start(MEDIA, &grants)?;
        audio.capture(400, &grants)?;
        audio.mark(PRIVATE, &grants)?;
        audio.mark(MAIL, &grants)?;
        grants.media = state;
        grants.notes.remove(&MAIL);
        assert_eq!(audio.capture(5, &grants), Err(error));
        assert_eq!(audio.seek(0, &grants), Err(error));
        assert_eq!(audio.position_ms(), 400);
        let mut reopened = audio.close().reopen();
        assert_eq!(
            reopened.visible_marks(&grants),
            [VisibleMark {
                anchor: PRIVATE,
                text: "Outline",
                offset_ms: 400,
                playback: state,
            }]
        );
        assert_eq!(reopened.seek_to_note(PRIVATE, &grants), Err(error));
        assert_eq!(reopened.position_ms(), 0);
        assert_eq!(reopened.share(&grants), Err(error));
        assert_eq!(reopened.resume(&grants), Err(error));
        grants.media = MediaState::Playable;
        assert_eq!(reopened.seek_to_note(PRIVATE, &grants)?, 400);
        assert_eq!(reopened.visible_marks(&grants)[0].playback, grants.media);
    }
    Ok(())
}

#[test]
fn simultaneous_marks_resolve_only_currently_visible_sources() -> Result<(), AudioError> {
    let mut grants = recorder();
    let mut audio = Recording::start(MEDIA, &grants)?;
    for anchor in [MAIL, COPY, PRIVATE] {
        audio.mark(anchor, &grants)?;
    }
    audio.capture(50, &grants)?;
    assert_eq!(audio.mark(MAIL, &grants), Err(AudioError::AlreadyMarked));
    let mut reopened = audio.close().reopen();
    let marks = reopened.visible_marks(&grants);
    let order: Vec<_> = marks.iter().map(|m| m.anchor).collect();
    assert_eq!(order, [PRIVATE, COPY, MAIL]);
    for allowed in [PRIVATE, COPY, MAIL] {
        grants.notes = BTreeMap::from([(allowed, "Edited")]);
        let visible = reopened.visible_marks(&grants);
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].anchor, allowed);
        assert_eq!(visible[0].text, "Edited");
        assert_eq!(reopened.seek_to_note(allowed, &grants)?, 0);
        for denied in [PRIVATE, COPY, MAIL].into_iter().filter(|&a| a != allowed) {
            assert_eq!(
                reopened.seek_to_note(denied, &grants),
                Err(AudioError::NoteUnavailable)
            );
            assert_eq!(
                reopened.mark(denied, &grants),
                Err(AudioError::NoteUnavailable)
            );
        }
    }
    Ok(())
}

#[test]
fn invalid_offsets_do_not_wrap_or_move_the_cursor() -> Result<(), AudioError> {
    let grants = recorder();
    let mut audio = Recording::start(MEDIA, &grants)?;
    assert_eq!(audio.seek(1, &grants), Err(AudioError::OutOfRange));
    assert_eq!(audio.position_ms(), 0);
    assert_eq!(
        audio.seek_to_note(PRIVATE, &grants),
        Err(AudioError::NoteUnavailable)
    );
    audio.capture(u64::MAX, &grants)?;
    audio.mark(PRIVATE, &grants)?;
    assert_eq!(audio.capture(1, &grants), Err(AudioError::DurationOverflow));
    assert_eq!(audio.duration_ms(), u64::MAX);
    assert_eq!(audio.position_ms(), u64::MAX);
    audio.seek(0, &grants)?;
    assert_eq!(audio.seek_to_note(PRIVATE, &grants)?, u64::MAX);
    Ok(())
}
