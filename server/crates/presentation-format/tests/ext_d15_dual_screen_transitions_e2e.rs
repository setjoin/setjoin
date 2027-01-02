//! D15 (#1165) synthetic frame and transition traces. Physical displays and native
//! playback require separate evidence.

use std::collections::BTreeMap;
use std::time::Duration;

use setjoin_presentation_format::{
    ltsc_2024_transitions::{verify_dual_screen, PlaybackError},
    presenter_notes_isolator::{project_audience, ProjectionError, ProjectionRole},
    AudienceContent, AudienceSlide, DisplayEvent, DisplayId, FocusTarget, OutputLayout,
    ShieldReason, SlideId, SlidePreview, SlideTransition, SlideshowController, SlideshowDeck,
    SlideshowError, SlideshowSlide, SlideshowTransition, SoundAction, TransitionAudioCue,
    TransitionCancelReason, TransitionCapability, TransitionEffect, TransitionEvent,
    TransitionLayerKind, TransitionPlaybackMode, TransitionPlaybackStatus,
};

const DESK: DisplayId = DisplayId(41);
const SCREEN: DisplayId = DisplayId(17);
const OPEN: SlideId = SlideId(310);
const CLOSE: SlideId = SlideId(280);

fn deck(delay_ms: u32) -> SlideshowDeck {
    deck_with_close_sound(delay_ms, SoundAction::None)
}

fn deck_with_close_sound(delay_ms: u32, sound: SoundAction) -> SlideshowDeck {
    let fade = SlideTransition::new(TransitionEffect::Fade { thru_blk: false })
        .with_duration_ms(100)
        .with_advance_on_click(false)
        .with_advance_after_ms(delay_ms)
        .with_sound(SoundAction::StartSound {
            rel_id: "rId7".into(),
            name: None,
            loop_sound: true,
        });
    SlideshowDeck::new(vec![
        SlideshowSlide::new(OPEN, false, vec!["North".into()], "Welcome guests")
            .with_transition(fade),
        SlideshowSlide::new(SlideId(290), true, vec!["Draft".into()], "Skip figures"),
        SlideshowSlide::new(CLOSE, false, vec!["Star".into()], "Invite questions").with_transition(
            SlideTransition::new(TransitionEffect::Dissolve)
                .with_duration_ms(200)
                .with_sound(sound),
        ),
    ])
}

fn controller(deck: &SlideshowDeck) -> SlideshowController {
    let mut show = SlideshowController::new(deck.clone(), FocusTarget::new("editor"));
    for display in [DESK, SCREEN] {
        show.handle_display_event(DisplayEvent::DisplayAttached {
            display,
            primary: display == DESK,
        });
    }
    show
}

fn verify(deck: &SlideshowDeck, trace: &[SlideshowTransition]) -> Result<(), PlaybackError> {
    verify_dual_screen(deck, DESK, SCREEN, trace)
}

#[test]
fn fractional_ticks_arm_the_delay_then_carry_only_excess_time_to_the_next_visible_slide() {
    // A loop crosses silent slides. Author an explicit stop on the destination
    // so this trace also checks its order relative to the dissolve.
    let source = deck_with_close_sound(25, SoundAction::StopPreviousSound);
    let mut show = controller(&source);
    let start = show.enter_fullscreen().unwrap();
    let presenter = &start.presenter_frames[0];
    assert_eq!(presenter.speaker_notes().as_str(), "Welcome guests");
    assert_eq!(
        presenter.next_slide_preview(),
        Some(&SlidePreview {
            index: 2,
            slide_id: CLOSE,
            lines: vec!["Star".into()],
        })
    );
    assert_eq!(
        start.audience_frames[0].slide(),
        Some(&AudienceSlide {
            index: 0,
            slide_id: OPEN,
            lines: vec!["North".into()],
        })
    );

    let before = show.tick(Duration::from_micros(99_999));
    assert_eq!(
        before.transition_state.status,
        TransitionPlaybackStatus::Active {
            slide_id: OPEN,
            elapsed_ms: 99,
            duration_ms: 100,
            progress_per_mille: 990,
        }
    );
    let finish = show.tick(Duration::from_micros(1));
    assert_eq!(
        finish.transition_events,
        [
            TransitionEvent::TransitionProgressed {
                slide_id: OPEN,
                elapsed_ms: 100,
                duration_ms: 100,
                progress_per_mille: 1000,
            },
            TransitionEvent::TransitionCompleted {
                slide_id: OPEN,
                layer: TransitionLayerKind::SlideTransition,
            },
            TransitionEvent::AutoAdvanceArmed {
                slide_id: OPEN,
                delay_ms: 25,
            },
        ]
    );
    let waiting = show.tick(Duration::from_millis(24));
    assert_eq!(
        waiting.transition_state.status,
        TransitionPlaybackStatus::Completed {
            slide_id: OPEN,
            auto_advance_armed_ms: Some(25),
            auto_advance_elapsed_ms: 24,
        }
    );
    let sound = waiting.transition_state.active_sound.as_ref().unwrap();
    assert_eq!(sound.slide_id, OPEN);
    assert!(sound.loop_sound);
    for update in [&before, &finish, &waiting] {
        assert!(update.audience_frames.is_empty());
        assert_eq!(update.presenter_frames.len(), 1);
        assert_eq!(update.presenter_frames[0].timer(), update.timer);
    }

    let next = show.tick(Duration::from_millis(2));
    assert_eq!(
        next.transition_events,
        [
            TransitionEvent::AutoAdvanceTriggered { from_slide: OPEN },
            TransitionEvent::PreviousSoundStopped {
                from_slide: Some(OPEN)
            },
            TransitionEvent::TransitionStarted {
                mode: TransitionPlaybackMode::ActualPlayback,
                layer: TransitionLayerKind::SlideTransition,
                slide_id: CLOSE,
                effect_label: "dissolve",
                duration_ms: 200,
            },
            TransitionEvent::SoundCueTriggered {
                slide_id: CLOSE,
                cue: TransitionAudioCue::StopPrevious,
            },
            TransitionEvent::TransitionProgressed {
                slide_id: CLOSE,
                elapsed_ms: 1,
                duration_ms: 200,
                progress_per_mille: 5,
            },
        ]
    );
    assert_eq!(show.outgoing_slide_id(), Some(OPEN));
    assert_eq!(next.current_slide, Some(2));
    assert!(next.transition_state.active_sound.is_none());
    assert_eq!(next.presenter_frames[0].next_slide_preview(), None);
    assert_eq!(
        next.presenter_frames[0].timer().elapsed(),
        Duration::from_millis(126)
    );
    assert_eq!(
        verify(&source, &[start, before, finish, waiting, next]),
        Ok(())
    );
}

#[test]
fn silent_auto_advance_keeps_the_original_loop_until_cancellation() {
    // Same slide order and timing, but the destination has no sound action.
    let source = deck(25);
    let mut show = controller(&source);
    let start = show.enter_fullscreen().unwrap();
    let waiting = show.tick(Duration::from_micros(124_999));
    let sound = waiting.transition_state.active_sound.as_ref().unwrap();
    assert_eq!(sound.slide_id, OPEN);
    assert!(sound.loop_sound);
    let next = show.tick(Duration::from_micros(1_001));
    assert_eq!(next.transition_state.active_sound.as_ref(), Some(sound));
    assert_eq!(
        next.transition_events,
        [
            TransitionEvent::AutoAdvanceTriggered { from_slide: OPEN },
            TransitionEvent::TransitionStarted {
                mode: TransitionPlaybackMode::ActualPlayback,
                layer: TransitionLayerKind::SlideTransition,
                slide_id: CLOSE,
                effect_label: "dissolve",
                duration_ms: 200,
            },
            TransitionEvent::TransitionProgressed {
                slide_id: CLOSE,
                elapsed_ms: 1,
                duration_ms: 200,
                progress_per_mille: 5,
            },
        ]
    );
    let cancelled = show.cancel_transition().unwrap();
    assert_eq!(
        cancelled.transition_events,
        [
            TransitionEvent::TransitionCancelled {
                slide_id: CLOSE,
                reason: TransitionCancelReason::ExplicitCancel,
            },
            TransitionEvent::SoundStopped {
                slide_id: Some(OPEN),
                reason: TransitionCancelReason::ExplicitCancel,
            },
        ]
    );
    assert!(cancelled.transition_state.is_clean());
    assert_eq!(verify(&source, &[start, waiting, next, cancelled]), Ok(()));
}

#[test]
fn seeking_to_the_endpoint_stops_audio_and_defers_zero_delay_until_the_next_tick() {
    let source = deck(0);
    let mut show = controller(&source);
    let start = show.enter_fullscreen().unwrap();
    let paused = show.pause_timer().unwrap();
    let mut preview = show.preview_transition(0).unwrap();
    assert_eq!(preview.state().mode, TransitionPlaybackMode::Preview);
    let expected = preview.seek_ms(u32::MAX);
    assert_eq!(show.transition_state(), start.transition_state);
    let seek = show.seek_transition(u32::MAX).unwrap();
    assert!(seek.is_empty());
    assert_eq!(seek.transition_events, expected);
    assert_eq!(
        seek.transition_events.first(),
        Some(&TransitionEvent::SoundStopped {
            slide_id: Some(OPEN),
            reason: TransitionCancelReason::Seek,
        })
    );
    assert!(seek.transition_state.active_sound.is_none());
    assert_eq!(
        seek.transition_state.status,
        TransitionPlaybackStatus::Completed {
            slide_id: OPEN,
            auto_advance_armed_ms: Some(0),
            auto_advance_elapsed_ms: 0,
        }
    );
    let advance = show.tick(Duration::ZERO);
    assert_eq!(advance.current_slide, Some(2));
    assert_eq!(advance.timer, paused.timer);
    let done = show.tick(Duration::from_millis(200));
    assert!(done.is_empty());
    assert_eq!(done.timer, paused.timer);
    assert_eq!(
        done.transition_state.status,
        TransitionPlaybackStatus::Completed {
            slide_id: CLOSE,
            auto_advance_armed_ms: None,
            auto_advance_elapsed_ms: 0,
        }
    );
    assert_eq!(show.outgoing_slide_id(), None);
    assert_eq!(
        verify(&source, &[start, paused, seek, advance, done]),
        Ok(())
    );
}

#[test]
fn primary_swap_shields_both_outputs_across_auto_advance_until_explicit_confirmation() {
    let source = deck(25);
    let mut show = controller(&source);
    let start = show.enter_fullscreen().unwrap();
    let swap = show.handle_display_event(DisplayEvent::PrimaryDisplaySwapped {
        new_primary: SCREEN,
    });
    assert!(swap.presenter_frames.is_empty());
    assert_eq!(swap.audience_frames.len(), 2);
    for (frame, display) in swap.audience_frames.iter().zip([SCREEN, DESK]) {
        assert_eq!(frame.destination().id(), display);
        assert_eq!(
            frame.content(),
            &AudienceContent::Blank(ShieldReason::PrimaryDisplaySwapped)
        );
    }
    assert_eq!(verify(&source, &[start, swap]), Err(PlaybackError::Display));
    assert_eq!(
        show.confirm_presenter_display(DisplayId(99)),
        Err(SlideshowError::DisplayNotAttached {
            display: DisplayId(99)
        })
    );
    let advanced = show.tick(Duration::from_millis(125));
    assert_eq!(advanced.current_slide, Some(2));
    assert!(advanced.is_empty());
    assert_eq!(
        advanced.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::PrimaryDisplaySwapped
        }
    );

    let rebound = show.confirm_presenter_display(DESK).unwrap();
    assert_eq!(rebound.audience_frames.len(), 2);
    let blank = &rebound.audience_frames[0];
    let public = &rebound.audience_frames[1];
    assert_eq!(blank.destination().id(), SCREEN);
    assert_eq!(
        blank.content(),
        &AudienceContent::Blank(ShieldReason::DisplayRebind)
    );
    assert_eq!(public.destination().id(), SCREEN);
    assert_eq!(public.sequence(), blank.sequence() + 1);
    assert_eq!(
        public.slide(),
        Some(&AudienceSlide {
            index: 2,
            slide_id: CLOSE,
            lines: vec!["Star".into()],
        })
    );
    assert_eq!(rebound.presenter_frames.len(), 1);
    let private = &rebound.presenter_frames[0];
    assert_eq!(private.destination().id(), DESK);
    assert_eq!(private.speaker_notes().as_str(), "Invite questions");
    assert_eq!(private.current_slide(), public.slide().unwrap());
    assert_eq!(private.timer().elapsed(), Duration::from_millis(125));
}

#[test]
fn cancellation_preserves_click_policy_and_exit_clears_the_restarted_loop() {
    let source = deck(25);
    let mut show = controller(&source);
    let start = show.enter_fullscreen().unwrap();
    assert_eq!(
        show.jump_to(1),
        Err(SlideshowError::SlideHidden { index: 1 })
    );
    assert_eq!(show.transition_state(), start.transition_state);
    let cancelled = show.cancel_transition().unwrap();
    assert_eq!(
        cancelled.transition_events,
        [
            TransitionEvent::TransitionCancelled {
                slide_id: OPEN,
                reason: TransitionCancelReason::ExplicitCancel,
            },
            TransitionEvent::SoundStopped {
                slide_id: Some(OPEN),
                reason: TransitionCancelReason::ExplicitCancel,
            },
        ]
    );
    assert!(cancelled.transition_state.is_clean());
    assert!(!cancelled.transition_state.advance_on_click);
    assert_eq!(show.current_transition_frame(), None);
    let click = show.manual_click().unwrap();
    assert!(click.is_empty());
    let later = show.tick(Duration::from_secs(1));
    assert_eq!(later.current_slide, Some(0));
    assert!(later.transition_state.is_clean());
    let forward = show.next_slide().unwrap();
    let back = show.previous_slide().unwrap();
    assert_eq!(show.outgoing_slide_id(), Some(CLOSE));
    assert!(back.transition_state.active_sound.is_some());
    assert_eq!(
        back.transition_state.active_sound,
        start.transition_state.active_sound
    );
    assert_eq!(
        verify(&source, &[start, cancelled, click, later, forward, back]),
        Ok(())
    );

    let exit = show.exit_fullscreen().unwrap();
    assert!(exit.transition_state.is_clean());
    assert!(exit.transition_state.advance_on_click);
    assert_eq!(show.outgoing_slide_id(), None);
    assert_eq!(exit.focus_restored, Some(FocusTarget::new("editor")));
    assert!(exit.presenter_frames.is_empty());
    assert_eq!(
        exit.audience_frames[0].content(),
        &AudienceContent::Blank(ShieldReason::ExitedSlideshow)
    );
    assert_eq!(show.exit_fullscreen(), Err(SlideshowError::NotPresenting));
}

#[test]
fn matching_frame_numbers_cannot_join_two_fullscreen_sessions() {
    let source = deck(25);
    let mut first = controller(&source);
    let start = first.enter_fullscreen().unwrap();
    let tick = first.tick(Duration::from_millis(1));
    let mut reused = controller(&source);
    reused.enter_fullscreen().unwrap();
    reused.exit_fullscreen().unwrap();
    let restart = reused.enter_fullscreen().unwrap();
    assert_eq!(
        restart.audience_frames[0].sequence(),
        tick.presenter_frames[0].sequence() + 1
    );
    assert_ne!(
        start.presenter_frames[0].metadata().session_serial,
        restart.presenter_frames[0].metadata().session_serial
    );
    assert_eq!(verify(&source, std::slice::from_ref(&restart)), Ok(()));
    assert_eq!(
        verify(&source, &[start, tick, restart]),
        Err(PlaybackError::Sequence)
    );
}

#[test]
fn presenter_only_update_must_preview_the_exact_next_visible_slide() {
    let source = deck(25);
    let mut show = controller(&source);
    let elapsed = Duration::from_millis(1);
    let trace = [
        show.enter_fullscreen().unwrap(),
        show.tick(elapsed),
        show.next_slide().unwrap(),
    ];
    assert!(trace[1].audience_frames.is_empty());
    assert_eq!(verify(&source, &trace), Ok(()));

    let mut renamed = source.slides().to_vec();
    renamed[2].lines = vec!["Revised closing title".into()];
    let mut replaced = source.slides().to_vec();
    replaced[2].id = SlideId(281);
    let mut moved = source.slides().to_vec();
    moved.remove(1);
    let mut revealed = source.slides().to_vec();
    revealed[1].hidden = false;
    let mut missing = source.slides().to_vec();
    missing[2].hidden = true;
    for slides in [renamed, replaced, moved, revealed, missing] {
        let mut other = controller(&SlideshowDeck::new(slides));
        other.enter_fullscreen().unwrap();
        let mut mixed = trace.clone();
        mixed[1].presenter_frames = other.tick(elapsed).presenter_frames;
        assert_eq!(verify(&source, &mixed), Err(PlaybackError::Presenter));
    }
}

#[test]
fn last_visible_slide_rejects_a_preview_of_a_hidden_continuation() {
    let mut slides = deck(25).slides().to_vec();
    slides.push(SlideshowSlide::new(
        SlideId(320),
        true,
        vec!["Appendix".into()],
        "Backup material",
    ));
    let source = SlideshowDeck::new(slides.clone());
    let mut show = controller(&source);
    let mut trace = [show.enter_fullscreen().unwrap(), show.next_slide().unwrap()];
    assert_eq!(trace[1].presenter_frames[0].next_slide_preview(), None);
    assert_eq!(verify(&source, &trace), Ok(()));

    slides[3].hidden = false;
    let mut other = controller(&SlideshowDeck::new(slides));
    other.enter_fullscreen().unwrap();
    trace[1].presenter_frames = other.next_slide().unwrap().presenter_frames;
    assert_eq!(verify(&source, &trace), Err(PlaybackError::Presenter));
}

#[test]
fn trace_requires_both_frames_on_advance_and_checks_hidden_notes_across_public_slides() {
    let mut source = deck(25);
    let mut show = controller(&source);
    let trace = [
        show.enter_fullscreen().unwrap(),
        show.tick(Duration::from_millis(125)),
    ];
    assert_eq!(verify(&source, &trace), Ok(()));
    assert_eq!(verify(&source, &[]), Err(PlaybackError::MissingFrame));
    assert_eq!(
        verify_dual_screen(&source, SCREEN, DESK, &trace),
        Err(PlaybackError::Display)
    );
    let mut revised = source.slides().to_vec();
    revised[2].lines = vec!["Updated title".into()];
    assert_eq!(
        verify(&SlideshowDeck::new(revised), &trace),
        Err(PlaybackError::Audience)
    );
    let mut missing = trace.clone();
    missing[1].audience_frames.clear();
    assert_eq!(verify(&source, &missing), Err(PlaybackError::MissingFrame));
    let mut missing = trace.clone();
    missing[1].presenter_frames.clear();
    assert_eq!(verify(&source, &missing), Err(PlaybackError::MissingFrame));

    source.set_speaker_notes(2, "Revised closing cue").unwrap();
    assert_eq!(verify(&source, &trace), Err(PlaybackError::Presenter));
    source.set_speaker_notes(2, "Invite questions").unwrap();
    // The only change is now on a hidden slide. Neither visible line alone
    // contains the note, but concatenating the two would expose it.
    source.set_speaker_notes(1, "NorthStar").unwrap();
    assert_eq!(
        project_audience(ProjectionRole::Audience, &source, &BTreeMap::new(), 64),
        Err(ProjectionError::PrivateTextCollision)
    );
    assert!(verify(&source, &trace).is_err());
}

#[test]
fn opaque_effect_blocks_preview_and_only_blocks_entry_when_reachable() {
    let opaque = SlideTransition::new(TransitionEffect::Unknown {
        raw_xml: "<p:transition><p:future/></p:transition>".into(),
        namespace_hints: Vec::new(),
    });
    let mut source = deck(25);
    source
        .set_slide_transition(1, Some(opaque.clone()))
        .unwrap();
    let hidden = controller(&source);
    assert_eq!(hidden.preflight_transitions(), Ok(()));
    let refusal = |index| SlideshowError::UnsupportedCapability {
        index,
        effect: "unknown",
        required: TransitionCapability::Unsupported,
    };
    assert_eq!(hidden.preview_transition(1), Err(refusal(1)));
    source.set_slide_transition(2, Some(opaque)).unwrap();
    let mut blocked = controller(&source);
    assert_eq!(blocked.preflight_transitions(), Err(refusal(2)));
    assert_eq!(blocked.enter_fullscreen(), Err(refusal(2)));
    assert_eq!(blocked.output_layout(), OutputLayout::Inactive);
    assert_eq!(blocked.focus_restoration().captured, None);
    assert_eq!(blocked.current_index(), None);
    assert!(!blocked.timer().is_running());
    assert!(blocked.transition_state().is_clean());
}
