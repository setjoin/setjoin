//! D05 (#1104) transition settings from an in-memory PPTX through slideshow playback.

use std::time::Duration;

use fixture::{Fixture, SLIDE_IDS};
use setjoin_presentation_format::{
    open, EditError, FocusTarget, PresentationDocument, SlideId, SlideTransition,
    SlideshowController, SlideshowError, SoundAction, TransitionAudioCue, TransitionCancelReason,
    TransitionCapability, TransitionEffect, TransitionError, TransitionEvent, TransitionLayerKind,
    TransitionPlaybackMode, TransitionPlaybackStatus, TransitionSpeed, MAX_ADVANCE_AFTER_MS,
    MAX_TRANSITION_DURATION_MS,
};

#[path = "../src/tests/fixture.rs"]
#[allow(dead_code)]
mod fixture;

// The shared fixture uses the crate's private ZIP writer in unit tests.
mod archive {
    use std::io::{Cursor, Write};

    pub type Entries = std::collections::BTreeMap<String, Vec<u8>>;

    pub fn write_archive(entries: &Entries) -> zip::result::ZipResult<Vec<u8>> {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in entries {
            zip.start_file(name.as_str(), zip::write::SimpleFileOptions::default())?;
            zip.write_all(data)?;
        }
        Ok(zip.finish()?.into_inner())
    }
}

// Slide 2 is hidden in the standard deck.
const FIRST: SlideId = SlideId(SLIDE_IDS[0]);
const THIRD: SlideId = SlideId(SLIDE_IDS[2]);
const LAST: SlideId = SlideId(SLIDE_IDS[3]);

fn editable(bytes: Vec<u8>) -> PresentationDocument {
    open(bytes).into_editable().expect("editable test deck")
}

fn controller(doc: &PresentationDocument) -> SlideshowController {
    SlideshowController::from_snapshot(&doc.snapshot(), FocusTarget::new("slides"))
}

fn timed_fade() -> SlideTransition {
    SlideTransition::new(TransitionEffect::Fade { thru_blk: true })
        .with_speed(TransitionSpeed::Slow)
        .with_duration_ms(240)
        .with_advance_on_click(false)
        .with_advance_after_ms(80)
        .with_sound(SoundAction::StartSound {
            rel_id: "rId42".into(),
            name: Some("Bell & \"chime\"\tA".into()),
            loop_sound: true,
        })
}

#[test]
fn reopened_fade_stops_audio_when_the_next_visible_slide_starts() {
    let mut deck = Fixture::standard();
    deck.replace(
        "ppt/slides/slide3.xml",
        "</p:sld>",
        r#"<p:transition spd="slow"><p:cut/><p:sndAc><p:endSnd/></p:sndAc></p:transition></p:sld>"#,
    );
    let mut doc = editable(deck.bytes());
    doc.set_slide_transition(FIRST, timed_fade()).unwrap();
    let saved = editable(doc.to_bytes().unwrap());
    assert_eq!(saved.slide_transition(FIRST).unwrap(), Some(timed_fade()));

    let mut show = controller(&saved);
    let mut preview = show.preview_transition(0).unwrap();
    assert_eq!(preview.state().mode, TransitionPlaybackMode::Preview);
    assert!(show.transition_state().is_clean());
    let start = show.enter_fullscreen().unwrap();
    assert_eq!(
        start.transition_events,
        [
            TransitionEvent::TransitionStarted {
                mode: TransitionPlaybackMode::ActualPlayback,
                layer: TransitionLayerKind::SlideTransition,
                slide_id: FIRST,
                effect_label: "fade",
                duration_ms: 240,
            },
            TransitionEvent::SoundCueTriggered {
                slide_id: FIRST,
                cue: TransitionAudioCue::Start {
                    rel_id: "rId42".into(),
                    name: Some("Bell & \"chime\"\tA".into()),
                    loop_sound: true,
                },
            },
        ]
    );

    // A single tick crosses the effect boundary with 79 ms left for the timer.
    let before = show.tick(Duration::from_millis(319));
    assert_eq!(
        before.transition_events,
        [
            TransitionEvent::TransitionProgressed {
                slide_id: FIRST,
                elapsed_ms: 240,
                duration_ms: 240,
                progress_per_mille: 1_000,
            },
            TransitionEvent::TransitionCompleted {
                slide_id: FIRST,
                layer: TransitionLayerKind::SlideTransition,
            },
            TransitionEvent::AutoAdvanceArmed {
                slide_id: FIRST,
                delay_ms: 80,
            },
        ]
    );
    assert_eq!(preview.advance_ms(319), (before.transition_events, false));
    assert_eq!(
        before.transition_state.status,
        TransitionPlaybackStatus::Completed {
            slide_id: FIRST,
            auto_advance_armed_ms: Some(80),
            auto_advance_elapsed_ms: 79,
        }
    );
    assert_eq!(
        before.transition_state.active_sound.unwrap().slide_id,
        FIRST
    );
    assert_eq!(show.manual_click().unwrap().current_slide, Some(0));
    let due = TransitionEvent::AutoAdvanceTriggered { from_slide: FIRST };
    assert_eq!(preview.advance_ms(1), (vec![due.clone()], true));
    let next = show.tick(Duration::from_millis(1));
    assert_eq!(show.current_slide_id(), Some(THIRD));
    assert_eq!(
        next.transition_events,
        [
            due,
            TransitionEvent::PreviousSoundStopped {
                from_slide: Some(FIRST),
            },
            TransitionEvent::TransitionStarted {
                mode: TransitionPlaybackMode::ActualPlayback,
                layer: TransitionLayerKind::SlideTransition,
                slide_id: THIRD,
                effect_label: "cut",
                duration_ms: 0,
            },
            TransitionEvent::SoundCueTriggered {
                slide_id: THIRD,
                cue: TransitionAudioCue::StopPrevious,
            },
            TransitionEvent::TransitionCompleted {
                slide_id: THIRD,
                layer: TransitionLayerKind::SlideTransition,
            },
        ]
    );
    assert_eq!(next.transition_state.active_sound, None);
    assert_eq!(show.tick(Duration::from_secs(2)).current_slide, Some(2));
    show.manual_click().unwrap();
    assert_eq!(show.current_slide_id(), Some(LAST));
}

#[test]
fn cancelling_an_automatic_fade_stops_the_loop_and_starts_a_full_delay() {
    let mut doc = editable(Fixture::standard().bytes());
    doc.set_slide_transition(FIRST, timed_fade()).unwrap();
    let mut show = controller(&editable(doc.to_bytes().unwrap()));
    show.enter_fullscreen().unwrap();
    show.tick(Duration::from_millis(239));
    let click = show.manual_click().unwrap();
    assert_eq!(
        click.transition_events,
        [
            TransitionEvent::TransitionCancelled {
                slide_id: FIRST,
                reason: TransitionCancelReason::ManualClick,
            },
            TransitionEvent::SoundStopped {
                slide_id: Some(FIRST),
                reason: TransitionCancelReason::ManualClick,
            },
            TransitionEvent::AutoAdvanceArmed {
                slide_id: FIRST,
                delay_ms: 80,
            },
        ]
    );
    assert_eq!(click.transition_state.active_sound, None);
    assert_eq!(show.tick(Duration::from_millis(79)).current_slide, Some(0));
    assert_eq!(show.tick(Duration::from_millis(1)).current_slide, Some(2));
    assert!(show.exit_fullscreen().unwrap().transition_state.is_clean());
}

#[test]
fn zero_delay_follows_speed_defaults_and_an_explicit_cut_duration() {
    let mut doc = editable(Fixture::standard().bytes());
    let dissolve = SlideTransition::new(TransitionEffect::Dissolve)
        .with_speed(TransitionSpeed::Medium)
        .with_advance_after_ms(0);
    let cut = SlideTransition::new(TransitionEffect::Cut { thru_blk: false })
        .with_duration_ms(25)
        .with_advance_after_ms(0);
    doc.set_slide_transition(FIRST, dissolve).unwrap();
    doc.set_slide_transition(THIRD, cut).unwrap();
    let mut show = controller(&editable(doc.to_bytes().unwrap()));
    show.enter_fullscreen().unwrap();
    // Medium takes 700 ms. The remaining 24 ms belong to the cut.
    let tick = show.tick(Duration::from_millis(724));
    assert_eq!(
        tick.transition_state.status,
        TransitionPlaybackStatus::Active {
            slide_id: THIRD,
            elapsed_ms: 24,
            duration_ms: 25,
            progress_per_mille: 960,
        }
    );
    show.tick(Duration::from_millis(1));
    assert_eq!(show.current_slide_id(), Some(LAST));
}

#[test]
fn rejected_settings_preserve_the_redo_of_a_single_bulk_revision() {
    let mut doc = editable(Fixture::standard().bytes());
    doc.set_slide_transition(FIRST, timed_fade()).unwrap();
    let before = doc.to_bytes().unwrap();
    let all = SlideTransition::none()
        .with_duration_ms(MAX_TRANSITION_DURATION_MS)
        .with_advance_after_ms(MAX_ADVANCE_AFTER_MS)
        .with_sound(SoundAction::StopPreviousSound);
    assert_eq!(doc.apply_transition_to_all(all.clone()), Ok(4));
    assert_eq!(doc.apply_transition_to_all(all.clone()), Ok(0));
    assert!(doc.undo());
    assert_eq!(doc.to_bytes().unwrap(), before);

    let long = MAX_TRANSITION_DURATION_MS + 1;
    let late = MAX_ADVANCE_AFTER_MS + 1;
    for (invalid, error) in [
        (
            timed_fade().with_duration_ms(0),
            TransitionError::InvalidDurationMs(0),
        ),
        (
            timed_fade().with_duration_ms(long),
            TransitionError::InvalidDurationMs(long),
        ),
        (
            timed_fade().with_advance_after_ms(late),
            TransitionError::InvalidAdvanceAfterMs(late),
        ),
        (
            timed_fade().with_sound(SoundAction::StartSound {
                rel_id: "  ".into(),
                name: None,
                loop_sound: false,
            }),
            TransitionError::EmptySoundRelId,
        ),
    ] {
        assert_eq!(invalid.validate(), Err(error.clone()));
        let refusal = EditError::InvalidEdit(error.to_string());
        assert_eq!(
            doc.set_slide_transition(FIRST, invalid.clone()),
            Err(refusal.clone())
        );
        assert_eq!(doc.apply_transition_to_all(invalid), Err(refusal));
        assert_eq!(doc.revision(), 1);
        assert_eq!(doc.to_bytes().unwrap(), before);
    }
    assert!(doc.redo());
    let saved = editable(doc.to_bytes().unwrap());
    for id in SLIDE_IDS {
        assert_eq!(
            saved.slide_transition(SlideId(id)).unwrap().as_ref(),
            Some(&all)
        );
    }
}

#[test]
fn unsupported_sound_or_timing_survives_failed_bulk_edits_and_replacement_undo() {
    for raw in [
        r#"<p:transition advTm="86400001"><p:fade/></p:transition>"#,
        r#"<p:transition><p:fade/><p:sndAc><p:stSnd loop="maybe"><p:snd r:embed="rId7"/></p:stSnd></p:sndAc></p:transition>"#,
    ] {
        let mut deck = Fixture::standard();
        deck.replace(
            "ppt/slides/slide3.xml",
            "</p:sld>",
            &format!("{raw}</p:sld>"),
        );
        let mut doc = editable(deck.bytes());
        let before = doc.to_bytes().unwrap();
        let mut show = controller(&doc);
        assert_eq!(
            show.enter_fullscreen().unwrap_err(),
            SlideshowError::UnsupportedCapability {
                index: 2,
                effect: "unknown",
                required: TransitionCapability::Unsupported,
            }
        );
        assert!(show.transition_state().is_clean());
        assert!(matches!(
            doc.set_slide_transition(THIRD, timed_fade()),
            Err(EditError::InvalidEdit(_))
        ));
        assert!(matches!(
            doc.apply_transition_to_all(timed_fade()),
            Err(EditError::InvalidEdit(_))
        ));
        assert!(matches!(
            doc.clear_slide_transition(THIRD),
            Err(EditError::InvalidEdit(_))
        ));
        assert_eq!(doc.revision(), 0);
        assert_eq!(doc.to_bytes().unwrap(), before);

        doc.replace_slide_transition(THIRD, timed_fade()).unwrap();
        controller(&doc).preflight_transitions().unwrap();
        assert!(doc.undo());
        let restored = editable(doc.to_bytes().unwrap());
        let transition = restored.slide_transition(THIRD).unwrap().unwrap();
        assert!(
            matches!(transition.effect, TransitionEffect::Unknown { raw_xml, .. } if raw_xml == raw)
        );
    }
}
