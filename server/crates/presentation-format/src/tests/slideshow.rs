//! Slideshow state machine and dual-screen privacy isolation tests.
//! Every audience frame emitted by every transition is scanned for the
//! synthetic canary speaker notes.
use std::time::Duration;

use crate::tests::standard_deck;
use crate::{
    AudienceContent, AudienceDisplay, AudienceFrame, DisplayEvent, DisplayId, ExitReason,
    FocusTarget, KeyboardCommand, OutputLayout, PresentationKey, PresenterDisplay, ShieldReason,
    SlideId, SlideshowController, SlideshowDeck, SlideshowError, SlideshowPhase, SlideshowSlide,
    SlideshowTransition,
};

const CANARY: &str = "SECRET-CANARY-NOTES-XYZ";
const P: DisplayId = DisplayId(1);
const A: DisplayId = DisplayId(2);
const B: DisplayId = DisplayId(3);

fn slide(id: u32, hidden: bool, title: &str) -> SlideshowSlide {
    SlideshowSlide::new(
        SlideId(id),
        hidden,
        vec![title.to_owned(), format!("public body {id}")],
        format!("{CANARY}-{id}"),
    )
}

/// 0 visible, 1 hidden, 2 hidden, 3 visible, 4 visible, 5 hidden.
fn deck() -> SlideshowDeck {
    SlideshowDeck::new(vec![
        slide(256, false, "Slide 0"),
        slide(257, true, "Slide 1"),
        slide(258, true, "Slide 2"),
        slide(259, false, "Slide 3"),
        slide(260, false, "Slide 4"),
        slide(261, true, "Slide 5"),
    ])
}

fn new_controller() -> SlideshowController {
    SlideshowController::new(deck(), FocusTarget::new("deck-launcher"))
}

fn assert_no_canary(frames: &[AudienceFrame]) {
    let deck = deck();
    for frame in frames {
        let debug = format!("{frame:?}");
        assert!(
            !debug.contains(CANARY),
            "speaker-notes canary leaked into an audience frame: {debug}"
        );
        assert!(
            !debug.contains("SpeakerNotes"),
            "audience frame exposes a notes field: {debug}"
        );
        if let AudienceContent::Slide(slide) = frame.content() {
            let expected = deck
                .slide(slide.index)
                .expect("audience frame slide index must address the deck");
            assert_eq!(
                slide.slide_id, expected.id,
                "audience frame must show the expected current slide identity"
            );
            assert_eq!(
                slide.lines, expected.lines,
                "audience lines must exactly match the current public slide lines \
                 (no extra lines, next-slide preview or speaker notes)"
            );
            for line in &slide.lines {
                assert!(!line.contains(CANARY), "canary appeared in public lines");
            }
        }
    }
}

fn assert_sequence_monotonic(transition: &SlideshowTransition) {
    let mut last = 0u64;
    for frame in &transition.audience_frames {
        assert!(frame.sequence() > last, "audience frame sequence must rise");
        last = frame.sequence();
    }
    for frame in &transition.presenter_frames {
        assert!(
            frame.sequence() > last,
            "presenter frame sequence must rise"
        );
        last = frame.sequence();
    }
}

fn setup_dual(controller: &mut SlideshowController) {
    let attached = controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: P,
        primary: true,
    });
    assert!(attached.is_empty());
    assert_eq!(attached.layout, OutputLayout::Inactive);
    let attached = controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: A,
        primary: false,
    });
    assert!(attached.is_empty());
    assert_eq!(attached.layout, OutputLayout::Inactive);
}

fn enter_dual(controller: &mut SlideshowController) -> SlideshowTransition {
    setup_dual(controller);
    controller.enter_fullscreen().expect("enter fullscreen")
}

#[test]
fn deck_projects_snapshot_and_notes_are_bounds_checked() {
    let document = standard_deck();
    let snapshot = document.snapshot();
    let mut deck = SlideshowDeck::from_snapshot(&snapshot);
    assert_eq!(deck.len(), snapshot.slides.len());
    assert!(!deck.is_empty());
    for (index, slide) in snapshot.slides.iter().enumerate() {
        let projected = deck.slide(index).expect("projected slide");
        assert_eq!(projected.id, slide.id);
        assert_eq!(projected.hidden, slide.hidden);
        assert_eq!(projected.notes.as_str(), "");
        assert!(projected.notes.is_empty());
        assert!(!projected.lines.is_empty());
    }
    deck.set_speaker_notes(0, CANARY).expect("notes update");
    assert_eq!(deck.slide(0).expect("slide").notes.as_str(), CANARY);
    assert_eq!(
        deck.set_speaker_notes(deck.len(), CANARY),
        Err(SlideshowError::SlideIndexOutOfRange {
            index: deck.len(),
            slides: deck.len(),
        })
    );
}

#[test]
fn enter_fullscreen_emits_typed_frames_and_captures_focus() {
    let mut controller = new_controller();
    let transition = enter_dual(&mut controller);
    assert_eq!(transition.phase, SlideshowPhase::Fullscreen);
    assert_eq!(
        transition.layout,
        OutputLayout::DualScreen {
            presenter: PresenterDisplay::new(P),
            audience: AudienceDisplay::new(A),
        }
    );
    assert_eq!(transition.current_slide, Some(0));
    assert!(transition.focus_restored.is_none());
    assert!(transition.exit_reason.is_none());
    assert_eq!(transition.audience_frames.len(), 1);
    assert_eq!(transition.presenter_frames.len(), 1);

    let audience_frame = &transition.audience_frames[0];
    assert_eq!(audience_frame.destination(), AudienceDisplay::new(A));
    let audience_slide = audience_frame.slide().expect("visible slide frame");
    assert_eq!(audience_slide.index, 0);
    assert_eq!(audience_slide.slide_id, SlideId(256));
    assert_eq!(audience_slide.lines[0], "Slide 0");
    assert_no_canary(&transition.audience_frames);
    assert_sequence_monotonic(&transition);

    let presenter_frame = &transition.presenter_frames[0];
    assert_eq!(presenter_frame.destination(), PresenterDisplay::new(P));
    assert_eq!(presenter_frame.current_slide().index, 0);
    assert_eq!(
        presenter_frame.speaker_notes().as_str(),
        format!("{CANARY}-256")
    );
    assert!(format!("{presenter_frame:?}").contains(CANARY));
    assert_eq!(
        presenter_frame
            .next_slide_preview()
            .map(|preview| preview.index),
        Some(3)
    );
    assert_eq!(presenter_frame.timer().elapsed(), Duration::ZERO);
    assert!(presenter_frame.timer().is_running());
    assert_eq!(presenter_frame.metadata().session_serial, 1);
    assert!(presenter_frame.metadata().fullscreen);
    assert_eq!(
        presenter_frame.metadata().audience_display,
        Some(AudienceDisplay::new(A))
    );
    assert!(presenter_frame.sequence() > audience_frame.sequence());

    let focus = controller.focus_restoration();
    assert_eq!(focus.captured, Some(FocusTarget::new("deck-launcher")));
    assert!(focus.last_restored.is_none());
    assert_eq!(
        controller.enter_fullscreen(),
        Err(SlideshowError::AlreadyPresenting)
    );
}

#[test]
fn next_and_previous_skip_hidden_slides_and_resolve_preview() {
    let mut controller = new_controller();
    let _ = enter_dual(&mut controller);
    assert_eq!(controller.next_preview_index(), Some(3));

    let next = controller.next_slide().expect("next");
    assert_eq!(next.current_slide, Some(3));
    assert_eq!(next.audience_frames[0].slide().expect("slide").index, 3);
    assert_eq!(
        next.presenter_frames[0]
            .next_slide_preview()
            .map(|preview| preview.index),
        Some(4)
    );
    assert_eq!(controller.next_preview_index(), Some(4));
    assert_no_canary(&next.audience_frames);
    assert_sequence_monotonic(&next);

    let next = controller.next_slide().expect("next visible");
    assert_eq!(next.current_slide, Some(4));
    assert!(next.presenter_frames[0].next_slide_preview().is_none());
    assert_eq!(controller.next_preview_index(), None);

    let at_end = controller.next_slide().expect("end of show");
    assert_eq!(at_end.phase, SlideshowPhase::EndOfShow);
    assert_eq!(at_end.current_slide, None);
    assert_eq!(at_end.audience_frames.len(), 1);
    assert_eq!(
        at_end.audience_frames[0].destination(),
        AudienceDisplay::new(A)
    );
    assert_eq!(
        at_end.audience_frames[0].content(),
        &AudienceContent::Blank(ShieldReason::EndOfShow)
    );
    assert!(at_end.presenter_frames.is_empty());
    assert!(at_end.focus_restored.is_none());
    assert_no_canary(&at_end.audience_frames);

    let last = controller
        .previous_slide()
        .expect("return from end of show");
    assert_eq!(last.phase, SlideshowPhase::Fullscreen);
    assert_eq!(last.current_slide, Some(4));
    assert_eq!(last.audience_frames[0].slide().expect("slide").index, 4);
    assert_no_canary(&last.audience_frames);

    let previous = controller.previous_slide().expect("previous");
    assert_eq!(previous.current_slide, Some(3));
    assert_eq!(previous.audience_frames[0].slide().expect("slide").index, 3);
    assert_eq!(controller.next_preview_index(), Some(4));
    assert_no_canary(&previous.audience_frames);

    let previous = controller.previous_slide().expect("previous skips hidden");
    assert_eq!(previous.current_slide, Some(0));
    assert_eq!(previous.audience_frames[0].slide().expect("slide").index, 0);
    assert_no_canary(&previous.audience_frames);

    let at_start = controller.previous_slide().expect("previous clamps");
    assert!(at_start.is_empty());
    assert_eq!(at_start.current_slide, Some(0));
}

#[test]
fn jump_to_is_bounds_checked_and_refuses_hidden_slides() {
    let mut controller = new_controller();
    let _ = enter_dual(&mut controller);

    assert_eq!(
        controller.jump_to(6),
        Err(SlideshowError::SlideIndexOutOfRange {
            index: 6,
            slides: 6,
        })
    );
    assert_eq!(
        controller.jump_to(1),
        Err(SlideshowError::SlideHidden { index: 1 })
    );
    assert_eq!(
        controller.jump_to(2),
        Err(SlideshowError::SlideHidden { index: 2 })
    );
    assert_eq!(
        controller.jump_to(5),
        Err(SlideshowError::SlideHidden { index: 5 })
    );
    assert_eq!(controller.current_index(), Some(0));

    let jump = controller.jump_to(3).expect("visible jump");
    assert_eq!(jump.current_slide, Some(3));
    assert_eq!(jump.audience_frames[0].slide().expect("slide").index, 3);
    assert_eq!(
        jump.presenter_frames[0].speaker_notes().as_str(),
        format!("{CANARY}-259")
    );
    assert_no_canary(&jump.audience_frames);

    let same = controller.jump_to(3).expect("same-slide noop");
    assert!(same.is_empty());
    assert_eq!(same.current_slide, Some(3));

    let first = controller.first_slide().expect("first visible");
    assert_eq!(first.current_slide, Some(0));
    assert_eq!(first.audience_frames[0].slide().expect("slide").index, 0);
    let last = controller.last_slide().expect("last visible");
    assert_eq!(last.current_slide, Some(4));
    assert_eq!(last.audience_frames[0].slide().expect("slide").index, 4);
    assert_no_canary(&last.audience_frames);

    let mut idle = new_controller();
    assert_eq!(idle.jump_to(0), Err(SlideshowError::NotPresenting));
    assert_eq!(idle.next_slide(), Err(SlideshowError::NotPresenting));
    assert_eq!(idle.previous_slide(), Err(SlideshowError::NotPresenting));
    assert_eq!(idle.first_slide(), Err(SlideshowError::NotPresenting));
    assert_eq!(idle.last_slide(), Err(SlideshowError::NotPresenting));
    assert_eq!(idle.exit_fullscreen(), Err(SlideshowError::NotPresenting));
    assert_eq!(idle.pause_timer(), Err(SlideshowError::NotPresenting));
    assert_eq!(idle.resume_timer(), Err(SlideshowError::NotPresenting));
    assert_eq!(idle.toggle_timer(), Err(SlideshowError::NotPresenting));
    assert_eq!(idle.reset_timer(), Err(SlideshowError::NotPresenting));
}

#[test]
fn decks_without_visible_slides_refuse_fullscreen() {
    let empty = SlideshowDeck::new(Vec::new());
    let mut controller = SlideshowController::new(empty, FocusTarget::new("launcher"));
    assert_eq!(
        controller.enter_fullscreen(),
        Err(SlideshowError::NoVisibleSlides)
    );
    assert!(!controller.is_presenting());

    let hidden = SlideshowDeck::new(vec![
        slide(256, true, "Hidden 0"),
        slide(257, true, "Hidden 1"),
    ]);
    let mut controller = SlideshowController::new(hidden, FocusTarget::new("launcher"));
    assert_eq!(
        controller.enter_fullscreen(),
        Err(SlideshowError::NoVisibleSlides)
    );
    assert!(!controller.is_presenting());
}

#[test]
fn keyboard_keys_map_to_commands_and_drive_the_session() {
    assert_eq!(
        PresentationKey::F5.command(),
        KeyboardCommand::EnterFullscreen
    );
    assert_eq!(PresentationKey::Escape.command(), KeyboardCommand::Escape);
    assert_eq!(
        PresentationKey::ArrowRight.command(),
        KeyboardCommand::NextSlide
    );
    assert_eq!(
        PresentationKey::ArrowLeft.command(),
        KeyboardCommand::PreviousSlide
    );
    assert_eq!(PresentationKey::Space.command(), KeyboardCommand::NextSlide);
    assert_eq!(
        PresentationKey::PageDown.command(),
        KeyboardCommand::NextSlide
    );
    assert_eq!(
        PresentationKey::PageUp.command(),
        KeyboardCommand::PreviousSlide
    );
    assert_eq!(PresentationKey::Home.command(), KeyboardCommand::FirstSlide);
    assert_eq!(PresentationKey::End.command(), KeyboardCommand::LastSlide);
    assert_eq!(PresentationKey::P.command(), KeyboardCommand::PreviousSlide);
    assert_eq!(PresentationKey::R.command(), KeyboardCommand::ResetTimer);

    let mut controller = new_controller();
    setup_dual(&mut controller);
    let enter = controller
        .handle_key(PresentationKey::F5)
        .expect("F5 enters");
    assert_eq!(enter.phase, SlideshowPhase::Fullscreen);
    assert_eq!(enter.current_slide, Some(0));

    let next = controller
        .handle_key(PresentationKey::ArrowRight)
        .expect("next");
    assert_eq!(next.current_slide, Some(3));
    let next = controller
        .handle_key(PresentationKey::Space)
        .expect("space next");
    assert_eq!(next.current_slide, Some(4));
    let previous = controller
        .handle_key(PresentationKey::ArrowLeft)
        .expect("left previous");
    assert_eq!(previous.current_slide, Some(3));
    let first = controller.handle_key(PresentationKey::Home).expect("home");
    assert_eq!(first.current_slide, Some(0));
    let last = controller.handle_key(PresentationKey::End).expect("end");
    assert_eq!(last.current_slide, Some(4));
    let previous = controller
        .handle_key(PresentationKey::PageUp)
        .expect("page up");
    assert_eq!(previous.current_slide, Some(3));
    let next = controller
        .handle_key(PresentationKey::PageDown)
        .expect("page down");
    assert_eq!(next.current_slide, Some(4));

    let previous = controller.handle_key(PresentationKey::P).expect("previous");
    assert_eq!(previous.current_slide, Some(3));
    assert!(previous.timer.is_running());
    assert_no_canary(&previous.audience_frames);

    let paused = controller
        .handle_command(KeyboardCommand::ToggleTimerPause)
        .expect("pause");
    assert!(paused.timer.is_paused());
    let ticked = controller.tick(Duration::from_secs(3));
    assert_eq!(ticked.timer.elapsed(), Duration::ZERO);
    assert!(ticked.presenter_frames.is_empty());
    let resumed = controller
        .handle_command(KeyboardCommand::ToggleTimerPause)
        .expect("resume");
    assert!(resumed.timer.is_running());
    let ticked = controller.tick(Duration::from_secs(2));
    assert_eq!(ticked.timer.elapsed(), Duration::from_secs(2));
    assert_eq!(ticked.presenter_frames.len(), 1);
    assert_eq!(
        ticked.presenter_frames[0].timer().elapsed(),
        Duration::from_secs(2)
    );
    let reset = controller.handle_key(PresentationKey::R).expect("reset");
    assert_eq!(reset.timer.elapsed(), Duration::ZERO);
    assert_eq!(reset.presenter_frames.len(), 1);

    let jump = controller
        .handle_command(KeyboardCommand::JumpToSlide(4))
        .expect("jump command");
    assert_eq!(jump.current_slide, Some(4));
    assert_eq!(
        controller.handle_command(KeyboardCommand::JumpToSlide(9)),
        Err(SlideshowError::SlideIndexOutOfRange {
            index: 9,
            slides: 6
        })
    );
    assert_no_canary(&jump.audience_frames);

    let escape = controller
        .handle_key(PresentationKey::Escape)
        .expect("escape exits");
    assert_eq!(escape.phase, SlideshowPhase::Idle);
    assert_eq!(escape.exit_reason, Some(ExitReason::Escape));
    assert_eq!(
        escape.focus_restored,
        Some(FocusTarget::new("deck-launcher"))
    );
    assert_no_canary(&escape.audience_frames);
    assert!(escape.audience_frames.iter().all(|frame| matches!(
        frame.content(),
        AudienceContent::Blank(ShieldReason::ExitedSlideshow)
    )));
    assert_eq!(
        controller.handle_key(PresentationKey::Escape),
        Err(SlideshowError::NotPresenting)
    );
}

#[test]
fn focus_restoration_tracks_exit_escape_and_cancel_once() {
    let mut controller = new_controller();
    setup_dual(&mut controller);
    controller.set_focus_target(FocusTarget::new("first-launcher"));

    let enter = controller.enter_fullscreen().expect("enter");
    assert!(enter.focus_restored.is_none());
    assert_eq!(
        controller.focus_restoration().captured,
        Some(FocusTarget::new("first-launcher"))
    );
    controller.set_focus_target(FocusTarget::new("second-launcher"));
    let escape = controller
        .handle_command(KeyboardCommand::Escape)
        .expect("escape");
    assert_eq!(escape.exit_reason, Some(ExitReason::Escape));
    assert_eq!(
        escape.focus_restored,
        Some(FocusTarget::new("first-launcher"))
    );
    assert_eq!(
        controller.focus_restoration().last_restored,
        Some(FocusTarget::new("first-launcher"))
    );
    assert_eq!(controller.focus_restoration().captured, None);

    let enter = controller.enter_fullscreen().expect("re-enter");
    assert!(enter.focus_restored.is_none());
    assert_eq!(
        controller.focus_restoration().captured,
        Some(FocusTarget::new("second-launcher"))
    );
    let cancelled = controller.cancel().expect("cancel");
    assert_eq!(cancelled.exit_reason, Some(ExitReason::Cancelled));
    assert_eq!(
        cancelled.focus_restored,
        Some(FocusTarget::new("second-launcher"))
    );
    assert_eq!(
        controller.focus_restoration().last_restored,
        Some(FocusTarget::new("second-launcher"))
    );
    assert_eq!(
        controller.exit_fullscreen(),
        Err(SlideshowError::NotPresenting)
    );
    assert_eq!(
        controller.focus_restoration().last_restored,
        Some(FocusTarget::new("second-launcher"))
    );

    let _ = controller.enter_fullscreen().expect("third enter");
    let exited = controller
        .handle_command(KeyboardCommand::Exit)
        .expect("exit command");
    assert_eq!(exited.exit_reason, Some(ExitReason::ExitRequested));
    assert_eq!(
        exited.focus_restored,
        Some(FocusTarget::new("second-launcher"))
    );
}

#[test]
fn timer_elapsed_pause_resume_reset_and_new_session_reset() {
    let mut controller = new_controller();
    let enter = enter_dual(&mut controller);
    assert_eq!(enter.timer.elapsed(), Duration::ZERO);
    assert!(enter.timer.is_running());

    let tick = controller.tick(Duration::from_millis(1500));
    assert_eq!(tick.timer.elapsed(), Duration::from_millis(1500));
    assert!(tick.timer.is_running());
    assert_eq!(tick.presenter_frames.len(), 1);
    assert_eq!(
        tick.presenter_frames[0].timer().elapsed(),
        Duration::from_millis(1500)
    );
    assert!(tick.audience_frames.is_empty());
    assert_eq!(
        tick.presenter_frames[0].speaker_notes().as_str(),
        format!("{CANARY}-256")
    );

    let zero_tick = controller.tick(Duration::ZERO);
    assert!(zero_tick.is_empty());

    let paused = controller.pause_timer().expect("pause");
    assert!(paused.timer.is_paused());
    assert_eq!(paused.timer.elapsed(), Duration::from_millis(1500));
    assert_eq!(paused.presenter_frames.len(), 1);
    let stalled = controller.tick(Duration::from_secs(9));
    assert_eq!(stalled.timer.elapsed(), Duration::from_millis(1500));
    assert!(stalled.presenter_frames.is_empty());

    let resumed = controller.resume_timer().expect("resume");
    assert!(resumed.timer.is_running());
    assert_eq!(resumed.presenter_frames.len(), 1);
    let tick = controller.tick(Duration::from_millis(500));
    assert_eq!(tick.timer.elapsed(), Duration::from_secs(2));

    let toggled = controller.toggle_timer().expect("toggle");
    assert!(toggled.timer.is_paused());
    let toggled = controller.toggle_timer().expect("toggle back");
    assert!(toggled.timer.is_running());

    let reset = controller.reset_timer().expect("reset");
    assert_eq!(reset.timer.elapsed(), Duration::ZERO);
    assert!(reset.timer.is_running());
    assert_eq!(reset.presenter_frames.len(), 1);
    let reset_again = controller.reset_timer().expect("reset noop");
    assert!(reset_again.presenter_frames.is_empty());

    let _ = controller.tick(Duration::from_secs(4));
    let exited = controller.exit_fullscreen().expect("exit");
    assert!(exited.timer.is_paused());
    assert_eq!(exited.timer.elapsed(), Duration::from_secs(4));
    let reentered = controller.enter_fullscreen().expect("re-enter");
    assert_eq!(reentered.timer.elapsed(), Duration::ZERO);
    assert!(reentered.timer.is_running());
    assert_eq!(reentered.presenter_frames[0].metadata().session_serial, 2);
}

#[test]
fn single_screen_fallback_never_renders_presenter_view_on_audience_surface() {
    let mut controller = new_controller();
    controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: P,
        primary: true,
    });
    let enter = controller.enter_fullscreen().expect("enter single screen");
    assert_eq!(
        enter.layout,
        OutputLayout::SingleScreenAudienceOnly {
            audience: AudienceDisplay::new(P),
        }
    );
    assert_eq!(enter.audience_frames.len(), 1);
    assert_eq!(
        enter.audience_frames[0].destination(),
        AudienceDisplay::new(P)
    );
    assert_eq!(enter.audience_frames[0].slide().expect("slide").index, 0);
    assert!(enter.presenter_frames.is_empty());
    assert_no_canary(&enter.audience_frames);

    let next = controller.next_slide().expect("next single");
    assert!(next.presenter_frames.is_empty());
    assert_eq!(next.audience_frames[0].slide().expect("slide").index, 3);
    assert_no_canary(&next.audience_frames);

    let tick = controller.tick(Duration::from_secs(2));
    assert_eq!(tick.timer.elapsed(), Duration::from_secs(2));
    assert!(tick.audience_frames.is_empty());
    assert!(tick.presenter_frames.is_empty());
    let paused = controller.pause_timer().expect("pause single");
    assert!(paused.presenter_frames.is_empty());

    // Attaching the projector must not promote the sole audience display to
    // presenter: every display is shielded until explicit confirmation.
    let attached = controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: A,
        primary: false,
    });
    assert_eq!(
        attached.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::PrimaryDisplaySwapped,
        }
    );
    assert!(attached.presenter_frames.is_empty());
    assert_eq!(attached.audience_frames.len(), 2);
    assert_eq!(
        attached.audience_frames[0].content(),
        &AudienceContent::Blank(ShieldReason::DisplayAttached)
    );
    assert_eq!(
        attached.audience_frames[0].destination(),
        AudienceDisplay::new(P)
    );
    assert_eq!(
        attached.audience_frames[1].content(),
        &AudienceContent::Blank(ShieldReason::PrimaryDisplaySwapped)
    );
    assert_eq!(
        attached.audience_frames[1].destination(),
        AudienceDisplay::new(A)
    );
    assert!(controller
        .display_topology()
        .is_presenter_confirmation_required());
    assert_no_canary(&attached.audience_frames);

    let confirmed = controller
        .confirm_presenter_display(P)
        .expect("confirm P as presenter");
    assert_eq!(
        confirmed.layout,
        OutputLayout::DualScreen {
            presenter: PresenterDisplay::new(P),
            audience: AudienceDisplay::new(A),
        }
    );
    assert_eq!(confirmed.audience_frames.len(), 2);
    assert_eq!(
        confirmed.audience_frames[0].content(),
        &AudienceContent::Blank(ShieldReason::DisplayRebind)
    );
    assert_eq!(
        confirmed.audience_frames[0].destination(),
        AudienceDisplay::new(A)
    );
    assert_eq!(
        confirmed.audience_frames[1].slide().expect("slide").index,
        3
    );
    assert_eq!(
        confirmed.audience_frames[1].destination(),
        AudienceDisplay::new(A)
    );
    assert_eq!(confirmed.presenter_frames.len(), 1);
    assert_eq!(
        confirmed.presenter_frames[0].destination(),
        PresenterDisplay::new(P)
    );
    assert!(format!("{:?}", confirmed.presenter_frames[0]).contains(CANARY));
    assert_no_canary(&confirmed.audience_frames);

    // Detaching the projector returns to single screen. The old presenter
    // display becomes the audience display, so it is blanked before the slide.
    let detached = controller.handle_display_event(DisplayEvent::DisplayDetached { display: A });
    assert_eq!(
        detached.layout,
        OutputLayout::SingleScreenAudienceOnly {
            audience: AudienceDisplay::new(P),
        }
    );
    assert!(detached.presenter_frames.is_empty());
    assert_eq!(
        detached.audience_frames[0].content(),
        &AudienceContent::Blank(ShieldReason::DisplayDetached)
    );
    assert_eq!(
        detached.audience_frames[0].destination(),
        AudienceDisplay::new(A)
    );
    assert_eq!(
        detached.audience_frames[1].content(),
        &AudienceContent::Blank(ShieldReason::DisplayRebind)
    );
    assert_eq!(
        detached.audience_frames[1].destination(),
        AudienceDisplay::new(P)
    );
    assert_eq!(detached.audience_frames[2].slide().expect("slide").index, 3);
    assert_eq!(
        detached.audience_frames[2].destination(),
        AudienceDisplay::new(P)
    );
    assert_no_canary(&detached.audience_frames);
    assert_eq!(controller.output_layout(), detached.layout);
}

#[test]
fn detaching_primary_shields_until_primary_swap_resolves() {
    let mut controller = new_controller();
    let _ = enter_dual(&mut controller);
    let detached = controller.handle_display_event(DisplayEvent::DisplayDetached { display: P });
    assert_eq!(
        detached.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::MissingPrimary,
        }
    );
    assert!(detached.presenter_frames.is_empty());
    assert!(!detached.audience_frames.is_empty());
    assert!(detached
        .audience_frames
        .iter()
        .all(|frame| frame.is_blank()));
    assert_eq!(
        detached.audience_frames[0].destination(),
        AudienceDisplay::new(A)
    );
    assert_eq!(
        detached.audience_frames[0].content(),
        &AudienceContent::Blank(ShieldReason::DisplayDetached)
    );
    assert_no_canary(&detached.audience_frames);
    assert!(!controller.display_topology().is_attached(P));
    assert_eq!(controller.display_topology().primary_display(), None);

    // Navigation while shielded changes internal position without rendering.
    let hidden_next = controller.next_slide().expect("next while shielded");
    assert_eq!(hidden_next.current_slide, Some(3));
    assert!(hidden_next.is_empty());

    let swapped =
        controller.handle_display_event(DisplayEvent::PrimaryDisplaySwapped { new_primary: A });
    assert_eq!(
        swapped.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::PrimaryDisplaySwapped,
        }
    );
    assert!(swapped.presenter_frames.is_empty());
    assert_eq!(swapped.audience_frames.len(), 1);
    assert_eq!(
        swapped.audience_frames[0].content(),
        &AudienceContent::Blank(ShieldReason::PrimaryDisplaySwapped)
    );
    assert_eq!(
        swapped.audience_frames[0].destination(),
        AudienceDisplay::new(A)
    );
    assert!(controller
        .display_topology()
        .is_presenter_confirmation_required());
    assert_no_canary(&swapped.audience_frames);

    let resolved = controller
        .confirm_presenter_display(A)
        .expect("confirm sole display");
    assert_eq!(
        resolved.layout,
        OutputLayout::SingleScreenAudienceOnly {
            audience: AudienceDisplay::new(A),
        }
    );
    assert!(resolved.presenter_frames.is_empty());
    assert_eq!(
        resolved.audience_frames[0].content(),
        &AudienceContent::Blank(ShieldReason::DisplayRebind)
    );
    assert_eq!(
        resolved.audience_frames[0].destination(),
        AudienceDisplay::new(A)
    );
    assert_eq!(resolved.audience_frames[1].slide().expect("slide").index, 3);
    assert_no_canary(&resolved.audience_frames);
}

#[test]
fn p1_primary_swap_to_former_audience_never_emits_presenter_frame_without_confirmation() {
    let mut controller = new_controller();
    let enter = enter_dual(&mut controller);
    assert_eq!(enter.presenter_frames.len(), 1);
    assert_eq!(
        enter.presenter_frames[0].destination(),
        PresenterDisplay::new(P)
    );

    // The former audience projector becomes primary. That must never promote it
    // to the presenter surface: every display is blanked and no presenter
    // frame is emitted.
    let swapped =
        controller.handle_display_event(DisplayEvent::PrimaryDisplaySwapped { new_primary: A });
    assert_eq!(
        swapped.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::PrimaryDisplaySwapped,
        }
    );
    assert!(swapped.presenter_frames.is_empty());
    assert_eq!(swapped.audience_frames.len(), 2);
    assert_eq!(
        swapped.audience_frames[0].content(),
        &AudienceContent::Blank(ShieldReason::PrimaryDisplaySwapped)
    );
    assert_eq!(
        swapped.audience_frames[0].destination(),
        AudienceDisplay::new(A)
    );
    assert_eq!(
        swapped.audience_frames[1].content(),
        &AudienceContent::Blank(ShieldReason::PrimaryDisplaySwapped)
    );
    assert_eq!(
        swapped.audience_frames[1].destination(),
        AudienceDisplay::new(P)
    );
    assert!(swapped.audience_frames.iter().all(AudienceFrame::is_blank));
    assert_no_canary(&swapped.audience_frames);
    assert!(!format!("{swapped:?}").contains(CANARY));
    assert!(controller
        .display_topology()
        .is_presenter_confirmation_required());

    // Even later navigation, timer ticks and unrelated valid topology events
    // keep suppressing presenter output until explicit confirmation.
    let next = controller.next_slide().expect("next while unconfirmed");
    assert_eq!(next.current_slide, Some(3));
    assert!(next.is_empty());
    let tick = controller.tick(Duration::from_secs(2));
    assert!(tick.presenter_frames.is_empty());
    assert!(tick.audience_frames.is_empty());

    let attached = controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: B,
        primary: false,
    });
    assert_eq!(
        attached.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::PrimaryDisplaySwapped,
        }
    );
    assert!(attached.presenter_frames.is_empty());
    assert!(attached.audience_frames.iter().all(AudienceFrame::is_blank));
    let destinations: Vec<DisplayId> = attached
        .audience_frames
        .iter()
        .map(|frame| frame.destination().id())
        .collect();
    assert!(destinations.contains(&P));
    assert!(destinations.contains(&A));
    assert!(destinations.contains(&B));
    assert_no_canary(&attached.audience_frames);

    let detached_b = controller.handle_display_event(DisplayEvent::DisplayDetached { display: B });
    assert_eq!(
        detached_b.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::PrimaryDisplaySwapped,
        }
    );
    assert!(detached_b.presenter_frames.is_empty());
    assert!(detached_b
        .audience_frames
        .iter()
        .all(AudienceFrame::is_blank));
    assert_no_canary(&detached_b.audience_frames);
    assert!(controller
        .display_topology()
        .is_presenter_confirmation_required());

    assert_eq!(
        controller.confirm_presenter_display(B),
        Err(SlideshowError::DisplayNotAttached { display: B })
    );
    assert!(controller
        .display_topology()
        .is_presenter_confirmation_required());

    // Only explicit confirmation of the private display resumes presenter
    // output, rebinding P as the audience display first.
    let confirmed = controller
        .confirm_presenter_display(A)
        .expect("confirm A as presenter");
    assert_eq!(
        confirmed.layout,
        OutputLayout::DualScreen {
            presenter: PresenterDisplay::new(A),
            audience: AudienceDisplay::new(P),
        }
    );
    assert_eq!(confirmed.audience_frames.len(), 2);
    assert_eq!(
        confirmed.audience_frames[0].content(),
        &AudienceContent::Blank(ShieldReason::DisplayRebind)
    );
    assert_eq!(
        confirmed.audience_frames[0].destination(),
        AudienceDisplay::new(P)
    );
    assert_eq!(
        confirmed.audience_frames[1].slide().expect("slide").index,
        3
    );
    assert_eq!(
        confirmed.audience_frames[1].destination(),
        AudienceDisplay::new(P)
    );
    assert_eq!(confirmed.presenter_frames.len(), 1);
    assert_eq!(
        confirmed.presenter_frames[0].destination(),
        PresenterDisplay::new(A)
    );
    assert!(format!("{:?}", confirmed.presenter_frames[0]).contains(CANARY));
    assert_no_canary(&confirmed.audience_frames);
    assert!(!controller
        .display_topology()
        .is_presenter_confirmation_required());

    let after = controller
        .confirm_presenter_display(P)
        .expect("explicit reassignment to P");
    assert_eq!(
        after.layout,
        OutputLayout::DualScreen {
            presenter: PresenterDisplay::new(P),
            audience: AudienceDisplay::new(A),
        }
    );
    assert_eq!(after.audience_frames.len(), 3);
    assert_eq!(
        after.audience_frames[0].content(),
        &AudienceContent::Blank(ShieldReason::DisplayRebind)
    );
    assert_eq!(
        after.audience_frames[0].destination(),
        AudienceDisplay::new(P)
    );
    assert_eq!(
        after.audience_frames[1].content(),
        &AudienceContent::Blank(ShieldReason::DisplayRebind)
    );
    assert_eq!(
        after.audience_frames[1].destination(),
        AudienceDisplay::new(A)
    );
    assert_eq!(after.audience_frames[2].slide().expect("slide").index, 3);
    assert_eq!(
        after.audience_frames[2].destination(),
        AudienceDisplay::new(A)
    );
    assert_eq!(after.presenter_frames.len(), 1);
    assert_eq!(
        after.presenter_frames[0].destination(),
        PresenterDisplay::new(P)
    );
    assert_no_canary(&after.audience_frames);

    controller.exit_fullscreen().expect("exit");
    assert_eq!(
        controller.confirm_presenter_display(P),
        Err(SlideshowError::NotPresenting)
    );
}

#[test]
fn p1_conflicting_primary_attach_retains_third_display_and_stays_shielded_until_detached() {
    let mut controller = new_controller();
    let _ = enter_dual(&mut controller);
    assert_eq!(
        controller.display_topology().attached_displays(),
        vec![P, A]
    );

    let conflict = controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: B,
        primary: true,
    });
    assert_eq!(
        conflict.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::DisplayAmbiguity,
        }
    );
    assert!(conflict.presenter_frames.is_empty());
    assert_eq!(
        controller.display_topology().attached_displays(),
        vec![P, A, B]
    );
    assert!(controller.display_topology().is_attached(B));
    assert_eq!(controller.display_topology().primary_display(), Some(P));
    assert!(controller.display_topology().is_ambiguous_event());
    assert_eq!(conflict.audience_frames.len(), 3);
    assert!(conflict.audience_frames.iter().all(AudienceFrame::is_blank));
    let destinations: Vec<DisplayId> = conflict
        .audience_frames
        .iter()
        .map(|frame| frame.destination().id())
        .collect();
    assert!(destinations.contains(&P));
    assert!(destinations.contains(&A));
    assert!(destinations.contains(&B));
    assert_no_canary(&conflict.audience_frames);

    // Unrelated navigation and valid detaches must not clear the sticky
    // conflict or resume presenter output while the conflicting display B is
    // still physically attached.
    let next = controller.next_slide().expect("next while shielded");
    assert_eq!(next.current_slide, Some(3));
    assert!(next.is_empty());
    assert!(controller.display_topology().is_ambiguous_event());

    let unrelated_detach =
        controller.handle_display_event(DisplayEvent::DisplayDetached { display: A });
    assert_eq!(
        unrelated_detach.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::DisplayAmbiguity,
        }
    );
    assert!(unrelated_detach.presenter_frames.is_empty());
    assert!(unrelated_detach
        .audience_frames
        .iter()
        .all(AudienceFrame::is_blank));
    let destinations: Vec<DisplayId> = unrelated_detach
        .audience_frames
        .iter()
        .map(|frame| frame.destination().id())
        .collect();
    assert!(destinations.contains(&P));
    assert!(destinations.contains(&B));
    assert!(controller.display_topology().is_attached(B));
    assert!(controller.display_topology().is_ambiguous_event());
    assert_no_canary(&unrelated_detach.audience_frames);

    // Detaching the conflicting display genuinely resolves the ambiguity.
    let detached_b = controller.handle_display_event(DisplayEvent::DisplayDetached { display: B });
    assert_eq!(
        detached_b.layout,
        OutputLayout::SingleScreenAudienceOnly {
            audience: AudienceDisplay::new(P),
        }
    );
    assert!(detached_b.presenter_frames.is_empty());
    assert_eq!(
        detached_b.audience_frames[0].content(),
        &AudienceContent::Blank(ShieldReason::DisplayRebind)
    );
    assert_eq!(
        detached_b.audience_frames[0].destination(),
        AudienceDisplay::new(P)
    );
    assert_eq!(
        detached_b.audience_frames[1].slide().expect("slide").index,
        3
    );
    assert!(!controller.display_topology().is_ambiguous_event());
    assert!(!controller.display_topology().is_attached(B));
    assert_no_canary(&detached_b.audience_frames);

    let reattached = controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: A,
        primary: false,
    });
    assert_eq!(
        reattached.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::PrimaryDisplaySwapped,
        }
    );
    assert!(reattached.presenter_frames.is_empty());
    assert!(reattached
        .audience_frames
        .iter()
        .all(AudienceFrame::is_blank));
    assert!(controller
        .display_topology()
        .is_presenter_confirmation_required());
    assert_no_canary(&reattached.audience_frames);

    // P served audience-only output while alone, so its old authorization was
    // revoked and reattaching A requires explicit fresh confirmation.
    let confirmed = controller
        .confirm_presenter_display(P)
        .expect("confirm P as presenter");
    assert_eq!(
        confirmed.layout,
        OutputLayout::DualScreen {
            presenter: PresenterDisplay::new(P),
            audience: AudienceDisplay::new(A),
        }
    );
    assert_eq!(confirmed.presenter_frames.len(), 1);
    assert_eq!(
        confirmed.presenter_frames[0].destination(),
        PresenterDisplay::new(P)
    );
    assert_no_canary(&confirmed.audience_frames);

    // A conflicting-primary reconnect is likewise retained and shielded.
    let mut controller = new_controller();
    let _ = enter_dual(&mut controller);
    let reconnect_conflict = controller.handle_display_event(DisplayEvent::DisplayReconnected {
        display: B,
        primary: true,
    });
    assert_eq!(
        reconnect_conflict.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::DisplayAmbiguity,
        }
    );
    assert!(reconnect_conflict.presenter_frames.is_empty());
    assert!(controller.display_topology().is_attached(B));
    assert_eq!(
        controller.display_topology().attached_displays(),
        vec![P, A, B]
    );
    let destinations: Vec<DisplayId> = reconnect_conflict
        .audience_frames
        .iter()
        .map(|frame| frame.destination().id())
        .collect();
    assert!(destinations.contains(&P));
    assert!(destinations.contains(&A));
    assert!(destinations.contains(&B));
    assert_no_canary(&reconnect_conflict.audience_frames);
}

#[test]
fn p1_audience_reattach_as_primary_stays_sticky_shielded_across_unrelated_events() {
    for event in [
        DisplayEvent::DisplayAttached {
            display: A,
            primary: true,
        },
        DisplayEvent::DisplayReconnected {
            display: A,
            primary: true,
        },
    ] {
        let mut controller = new_controller();
        let _ = enter_dual(&mut controller);

        let conflict = controller.handle_display_event(event);
        assert_eq!(
            conflict.layout,
            OutputLayout::Shielded {
                reason: ShieldReason::DisplayAmbiguity,
            }
        );
        assert!(conflict.presenter_frames.is_empty());
        assert!(conflict.audience_frames.iter().all(AudienceFrame::is_blank));
        assert!(controller.display_topology().is_ambiguous_event());
        assert_eq!(controller.display_topology().primary_display(), Some(P));
        assert_no_canary(&conflict.audience_frames);

        let attached_b = controller.handle_display_event(DisplayEvent::DisplayAttached {
            display: B,
            primary: false,
        });
        assert_eq!(
            attached_b.layout,
            OutputLayout::Shielded {
                reason: ShieldReason::DisplayAmbiguity,
            }
        );
        assert!(attached_b.presenter_frames.is_empty());
        assert!(attached_b
            .audience_frames
            .iter()
            .all(AudienceFrame::is_blank));
        assert!(controller.display_topology().is_ambiguous_event());
        assert!(controller.display_topology().is_attached(B));
        assert_no_canary(&attached_b.audience_frames);

        let detached_b =
            controller.handle_display_event(DisplayEvent::DisplayDetached { display: B });
        assert_eq!(
            detached_b.layout,
            OutputLayout::Shielded {
                reason: ShieldReason::DisplayAmbiguity,
            }
        );
        assert!(detached_b.presenter_frames.is_empty());
        assert!(detached_b
            .audience_frames
            .iter()
            .all(AudienceFrame::is_blank));
        assert!(controller.display_topology().is_ambiguous_event());
        assert!(!controller.display_topology().is_attached(B));
        assert_no_canary(&detached_b.audience_frames);
    }
}

#[test]
fn p1_primary_reattach_as_audience_stays_sticky_shielded_across_unrelated_events() {
    for event in [
        DisplayEvent::DisplayAttached {
            display: P,
            primary: false,
        },
        DisplayEvent::DisplayReconnected {
            display: P,
            primary: false,
        },
    ] {
        let mut controller = new_controller();
        let _ = enter_dual(&mut controller);

        let conflict = controller.handle_display_event(event);
        assert_eq!(
            conflict.layout,
            OutputLayout::Shielded {
                reason: ShieldReason::DisplayAmbiguity,
            }
        );
        assert!(conflict.presenter_frames.is_empty());
        assert!(conflict.audience_frames.iter().all(AudienceFrame::is_blank));
        assert!(controller.display_topology().is_ambiguous_event());
        assert_eq!(controller.display_topology().primary_display(), Some(P));
        assert_no_canary(&conflict.audience_frames);

        let attached_b = controller.handle_display_event(DisplayEvent::DisplayAttached {
            display: B,
            primary: false,
        });
        assert_eq!(
            attached_b.layout,
            OutputLayout::Shielded {
                reason: ShieldReason::DisplayAmbiguity,
            }
        );
        assert!(attached_b.presenter_frames.is_empty());
        assert!(attached_b
            .audience_frames
            .iter()
            .all(AudienceFrame::is_blank));
        assert!(controller.display_topology().is_ambiguous_event());
        assert!(controller.display_topology().is_attached(B));
        assert_no_canary(&attached_b.audience_frames);

        let detached_b =
            controller.handle_display_event(DisplayEvent::DisplayDetached { display: B });
        assert_eq!(
            detached_b.layout,
            OutputLayout::Shielded {
                reason: ShieldReason::DisplayAmbiguity,
            }
        );
        assert!(detached_b.presenter_frames.is_empty());
        assert!(detached_b
            .audience_frames
            .iter()
            .all(AudienceFrame::is_blank));
        assert!(controller.display_topology().is_ambiguous_event());
        assert!(!controller.display_topology().is_attached(B));
        assert_no_canary(&detached_b.audience_frames);
    }
}

#[test]
fn reconnect_after_detach_shields_then_rebind_and_ambiguity_shields_all() {
    let mut controller = new_controller();
    let _ = enter_dual(&mut controller);
    controller.handle_display_event(DisplayEvent::DisplayDetached { display: A });
    let reconnected = controller.handle_display_event(DisplayEvent::DisplayReconnected {
        display: A,
        primary: false,
    });
    assert_eq!(
        reconnected.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::PrimaryDisplaySwapped,
        }
    );
    assert!(reconnected.presenter_frames.is_empty());
    assert_eq!(reconnected.audience_frames.len(), 2);
    assert_eq!(
        reconnected.audience_frames[0].content(),
        &AudienceContent::Blank(ShieldReason::DisplayReconnected)
    );
    assert_eq!(
        reconnected.audience_frames[0].destination(),
        AudienceDisplay::new(P)
    );
    assert_eq!(
        reconnected.audience_frames[1].content(),
        &AudienceContent::Blank(ShieldReason::PrimaryDisplaySwapped)
    );
    assert_eq!(
        reconnected.audience_frames[1].destination(),
        AudienceDisplay::new(A)
    );
    assert!(controller
        .display_topology()
        .is_presenter_confirmation_required());
    assert_no_canary(&reconnected.audience_frames);

    // Detaching the audience display made P sole-primary audience output, so
    // its confirmation was revoked; returning to dual-screen needs a fresh
    // explicit confirmation before any presenter frame.
    let confirmed = controller
        .confirm_presenter_display(P)
        .expect("fresh confirmation of P");
    assert_eq!(
        confirmed.layout,
        OutputLayout::DualScreen {
            presenter: PresenterDisplay::new(P),
            audience: AudienceDisplay::new(A),
        }
    );
    assert_eq!(confirmed.audience_frames.len(), 2);
    assert_eq!(
        confirmed.audience_frames[0].content(),
        &AudienceContent::Blank(ShieldReason::DisplayRebind)
    );
    assert_eq!(
        confirmed.audience_frames[0].destination(),
        AudienceDisplay::new(A)
    );
    assert_eq!(
        confirmed.audience_frames[1].slide().expect("slide").index,
        0
    );
    assert_eq!(confirmed.presenter_frames.len(), 1);
    assert_eq!(
        confirmed.presenter_frames[0].destination(),
        PresenterDisplay::new(P)
    );
    assert_no_canary(&confirmed.audience_frames);

    // Reconnecting an already-attached display is ambiguous: shield every
    // attached display and emit no presenter frame until resolution.
    let ambiguous = controller.handle_display_event(DisplayEvent::DisplayReconnected {
        display: A,
        primary: false,
    });
    assert_eq!(
        ambiguous.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::DisplayAmbiguity,
        }
    );
    assert!(ambiguous.presenter_frames.is_empty());
    assert!(!ambiguous.audience_frames.is_empty());
    assert!(ambiguous
        .audience_frames
        .iter()
        .all(|frame| frame.is_blank()));
    assert_eq!(
        ambiguous.audience_frames[0].content(),
        &AudienceContent::Blank(ShieldReason::DisplayAmbiguity)
    );
    assert!(controller.display_topology().is_ambiguous_event());
    assert_no_canary(&ambiguous.audience_frames);

    let swapped =
        controller.handle_display_event(DisplayEvent::PrimaryDisplaySwapped { new_primary: P });
    assert_eq!(
        swapped.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::PrimaryDisplaySwapped,
        }
    );
    assert!(swapped.presenter_frames.is_empty());
    assert!(!controller.display_topology().is_ambiguous_event());
    assert!(swapped.audience_frames.iter().all(AudienceFrame::is_blank));
    assert_no_canary(&swapped.audience_frames);

    let resolved = controller
        .confirm_presenter_display(P)
        .expect("confirm P as presenter");
    assert_eq!(
        resolved.layout,
        OutputLayout::DualScreen {
            presenter: PresenterDisplay::new(P),
            audience: AudienceDisplay::new(A),
        }
    );
    assert_eq!(
        resolved.audience_frames[0].content(),
        &AudienceContent::Blank(ShieldReason::DisplayRebind)
    );
    assert_eq!(
        resolved.audience_frames[0].destination(),
        AudienceDisplay::new(A)
    );
    assert_eq!(resolved.audience_frames[1].slide().expect("slide").index, 0);
    assert_eq!(resolved.presenter_frames.len(), 1);
    assert_eq!(
        resolved.presenter_frames[0].destination(),
        PresenterDisplay::new(P)
    );
    assert!(!controller.display_topology().is_ambiguous_event());
    assert_no_canary(&resolved.audience_frames);
}

#[test]
fn ambiguous_events_and_multiple_audience_displays_shield_only() {
    // Duplicate attach/reconnect is ambiguous: every attached display is
    // blanked and no presenter frame is emitted until a valid event resolves.
    let mut controller = new_controller();
    let _ = enter_dual(&mut controller);
    let duplicate = controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: A,
        primary: false,
    });
    assert_eq!(
        duplicate.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::DisplayAmbiguity,
        }
    );
    assert!(duplicate.presenter_frames.is_empty());
    assert!(duplicate
        .audience_frames
        .iter()
        .all(|frame| frame.is_blank()));
    let destinations: Vec<DisplayId> = duplicate
        .audience_frames
        .iter()
        .map(|frame| frame.destination().id())
        .collect();
    assert!(destinations.contains(&P));
    assert!(destinations.contains(&A));
    assert!(controller.display_topology().is_ambiguous_event());
    assert_no_canary(&duplicate.audience_frames);

    let resolved = controller.handle_display_event(DisplayEvent::DisplayDetached { display: A });
    assert_eq!(
        resolved.layout,
        OutputLayout::SingleScreenAudienceOnly {
            audience: AudienceDisplay::new(P),
        }
    );
    assert!(resolved.presenter_frames.is_empty());
    assert_no_canary(&resolved.audience_frames);

    // Unknown detach and unknown swap are ambiguous too.
    let mut controller = new_controller();
    let _ = enter_dual(&mut controller);
    let unknown_detach = controller.handle_display_event(DisplayEvent::DisplayDetached {
        display: DisplayId(99),
    });
    assert_eq!(
        unknown_detach.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::DisplayAmbiguity,
        }
    );
    assert!(unknown_detach.presenter_frames.is_empty());
    assert!(unknown_detach
        .audience_frames
        .iter()
        .all(|frame| frame.is_blank()));
    let destinations: Vec<DisplayId> = unknown_detach
        .audience_frames
        .iter()
        .map(|frame| frame.destination().id())
        .collect();
    assert!(destinations.contains(&P));
    assert!(destinations.contains(&A));
    assert_no_canary(&unknown_detach.audience_frames);
    let resolved = controller.handle_display_event(DisplayEvent::DisplayDetached { display: A });
    assert_eq!(
        resolved.layout,
        OutputLayout::SingleScreenAudienceOnly {
            audience: AudienceDisplay::new(P),
        }
    );
    assert!(!controller.display_topology().is_ambiguous_event());
    assert_no_canary(&resolved.audience_frames);

    let mut controller = new_controller();
    let _ = enter_dual(&mut controller);
    let unknown_swap = controller.handle_display_event(DisplayEvent::PrimaryDisplaySwapped {
        new_primary: DisplayId(99),
    });
    assert_eq!(
        unknown_swap.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::DisplayAmbiguity,
        }
    );
    assert!(unknown_swap.presenter_frames.is_empty());
    assert!(unknown_swap
        .audience_frames
        .iter()
        .all(AudienceFrame::is_blank));
    assert!(controller
        .display_topology()
        .is_presenter_confirmation_required());
    assert_no_canary(&unknown_swap.audience_frames);
    let confirmed = controller
        .confirm_presenter_display(P)
        .expect("explicit confirmation resolves the unknown swap");
    assert_eq!(
        confirmed.layout,
        OutputLayout::DualScreen {
            presenter: PresenterDisplay::new(P),
            audience: AudienceDisplay::new(A),
        }
    );
    assert_eq!(confirmed.presenter_frames.len(), 1);
    assert_no_canary(&confirmed.audience_frames);

    // A third display makes audience selection ambiguous; every attached
    // surface is blanked, including the newly attached one.
    let mut controller = new_controller();
    let _ = enter_dual(&mut controller);
    let multiple = controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: B,
        primary: false,
    });
    assert_eq!(
        multiple.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::MultipleAudienceDisplays,
        }
    );
    assert!(multiple.presenter_frames.is_empty());
    assert!(multiple
        .audience_frames
        .iter()
        .all(|frame| frame.is_blank()));
    let destinations: Vec<DisplayId> = multiple
        .audience_frames
        .iter()
        .map(|frame| frame.destination().id())
        .collect();
    assert!(destinations.contains(&P));
    assert!(destinations.contains(&A));
    assert!(destinations.contains(&B));
    assert_no_canary(&multiple.audience_frames);

    let resolved = controller.handle_display_event(DisplayEvent::DisplayDetached { display: B });
    assert_eq!(
        resolved.layout,
        OutputLayout::DualScreen {
            presenter: PresenterDisplay::new(P),
            audience: AudienceDisplay::new(A),
        }
    );
    assert_eq!(
        resolved.audience_frames[0].content(),
        &AudienceContent::Blank(ShieldReason::DisplayRebind)
    );
    assert_no_canary(&resolved.audience_frames);
}

#[test]
fn zero_displays_shields_until_attach_and_exit_emits_audience_blank() {
    let mut controller = new_controller();
    let enter = controller
        .enter_fullscreen()
        .expect("enter without displays");
    assert_eq!(
        enter.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::NoDisplays,
        }
    );
    assert!(enter.is_empty());
    assert_eq!(enter.current_slide, Some(0));
    assert!(controller.output_layout() != OutputLayout::Inactive);

    let attached = controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: P,
        primary: true,
    });
    assert_eq!(
        attached.layout,
        OutputLayout::SingleScreenAudienceOnly {
            audience: AudienceDisplay::new(P),
        }
    );
    assert!(attached.presenter_frames.is_empty());
    assert_eq!(
        attached.audience_frames[0].content(),
        &AudienceContent::Blank(ShieldReason::DisplayRebind)
    );
    assert_eq!(attached.audience_frames[1].slide().expect("slide").index, 0);
    assert_no_canary(&attached.audience_frames);

    let exited = controller.exit_fullscreen().expect("exit");
    assert_eq!(exited.layout, OutputLayout::Inactive);
    assert_eq!(exited.phase, SlideshowPhase::Idle);
    assert_eq!(exited.current_slide, None);
    assert_eq!(exited.exit_reason, Some(ExitReason::ExitRequested));
    assert!(exited.presenter_frames.is_empty());
    assert_eq!(exited.audience_frames.len(), 1);
    assert_eq!(
        exited.audience_frames[0].content(),
        &AudienceContent::Blank(ShieldReason::ExitedSlideshow)
    );
    assert_eq!(
        exited.audience_frames[0].destination(),
        AudienceDisplay::new(P)
    );
    assert_no_canary(&exited.audience_frames);

    // Idle display events still update topology but emit nothing.
    let idle_attach = controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: A,
        primary: false,
    });
    assert!(idle_attach.is_empty());
    assert_eq!(idle_attach.layout, OutputLayout::Inactive);
    assert_eq!(
        controller.display_topology().attached_displays(),
        vec![P, A]
    );
}

#[test]
fn p1_zero_to_one_to_two_displays_requires_presenter_confirmation() {
    let mut controller = new_controller();
    let enter = controller
        .enter_fullscreen()
        .expect("enter without displays");
    assert_eq!(
        enter.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::NoDisplays,
        }
    );
    assert!(enter.is_empty());

    // Projector A attaches during the active slideshow as sole primary. It is
    // the single-screen audience surface, never an implicit presenter.
    let attached_a = controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: A,
        primary: true,
    });
    assert_eq!(
        attached_a.layout,
        OutputLayout::SingleScreenAudienceOnly {
            audience: AudienceDisplay::new(A),
        }
    );
    assert!(attached_a.presenter_frames.is_empty());
    assert!(!controller
        .display_topology()
        .is_presenter_confirmation_required());
    assert_no_canary(&attached_a.audience_frames);
    let next_a = controller
        .next_slide()
        .expect("next on sole audience display");
    assert_eq!(next_a.audience_frames[0].slide().expect("slide").index, 3);
    assert!(next_a.presenter_frames.is_empty());
    assert_no_canary(&next_a.audience_frames);

    // Laptop P attaches as secondary. A previously served audience output, so
    // promotion is refused and every display is blank with no private frames.
    let attached_p = controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: P,
        primary: false,
    });
    assert_eq!(
        attached_p.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::PrimaryDisplaySwapped,
        }
    );
    assert!(attached_p.presenter_frames.is_empty());
    assert_eq!(attached_p.audience_frames.len(), 2);
    assert!(attached_p
        .audience_frames
        .iter()
        .all(AudienceFrame::is_blank));
    let destinations: Vec<DisplayId> = attached_p
        .audience_frames
        .iter()
        .map(|frame| frame.destination().id())
        .collect();
    assert!(destinations.contains(&A));
    assert!(destinations.contains(&P));
    assert!(controller
        .display_topology()
        .is_presenter_confirmation_required());
    assert_no_canary(&attached_p.audience_frames);
    assert!(!format!("{attached_p:?}").contains(CANARY));

    // Timer progress stays shielded with zero private frames.
    let tick = controller.tick(Duration::from_secs(2));
    assert!(tick.is_empty());

    // Explicit confirmation of P routes private frames to P only and public
    // audience frames to A only.
    let confirmed = controller
        .confirm_presenter_display(P)
        .expect("confirm P as presenter");
    assert_eq!(
        confirmed.layout,
        OutputLayout::DualScreen {
            presenter: PresenterDisplay::new(P),
            audience: AudienceDisplay::new(A),
        }
    );
    assert_eq!(confirmed.presenter_frames.len(), 1);
    assert_eq!(
        confirmed.presenter_frames[0].destination(),
        PresenterDisplay::new(P)
    );
    assert_eq!(
        confirmed.presenter_frames[0].speaker_notes().as_str(),
        format!("{CANARY}-259")
    );
    assert_eq!(
        confirmed.presenter_frames[0]
            .next_slide_preview()
            .map(|preview| preview.index),
        Some(4)
    );
    assert_ne!(confirmed.presenter_frames[0].destination().id(), A);
    assert!(confirmed
        .audience_frames
        .iter()
        .all(|frame| frame.destination().id() == A));
    assert!(confirmed
        .audience_frames
        .iter()
        .any(|frame| frame.slide().is_some()));
    assert_no_canary(&confirmed.audience_frames);
    assert!(!controller
        .display_topology()
        .is_presenter_confirmation_required());

    let next = controller.next_slide().expect("next confirmed");
    assert_eq!(next.presenter_frames.len(), 1);
    assert_eq!(
        next.presenter_frames[0].destination(),
        PresenterDisplay::new(P)
    );
    assert_eq!(
        next.presenter_frames[0].speaker_notes().as_str(),
        format!("{CANARY}-260")
    );
    assert!(next
        .audience_frames
        .iter()
        .all(|frame| frame.destination().id() == A));
    assert_no_canary(&next.audience_frames);
}

#[test]
fn exit_from_shielded_topology_blanks_every_attached_display() {
    let mut controller = new_controller();
    let _ = enter_dual(&mut controller);
    controller.handle_display_event(DisplayEvent::DisplayDetached { display: P });
    assert_eq!(
        controller.output_layout(),
        OutputLayout::Shielded {
            reason: ShieldReason::MissingPrimary,
        }
    );

    let exited = controller.exit_fullscreen().expect("exit shielded");
    assert_eq!(exited.layout, OutputLayout::Inactive);
    assert_eq!(exited.phase, SlideshowPhase::Idle);
    assert_eq!(exited.exit_reason, Some(ExitReason::ExitRequested));
    assert_eq!(
        exited.focus_restored,
        Some(FocusTarget::new("deck-launcher"))
    );
    assert_eq!(exited.audience_frames.len(), 1);
    assert_eq!(
        exited.audience_frames[0].destination(),
        AudienceDisplay::new(A)
    );
    assert_eq!(
        exited.audience_frames[0].content(),
        &AudienceContent::Blank(ShieldReason::ExitedSlideshow)
    );
    assert!(exited.presenter_frames.is_empty());
    assert_no_canary(&exited.audience_frames);
}

#[test]
fn p1_detach_all_reconnect_reversed_enumeration_requires_confirmation() {
    let mut controller = new_controller();
    let enter = enter_dual(&mut controller);
    assert_eq!(enter.presenter_frames.len(), 1);
    assert_eq!(
        enter.presenter_frames[0].destination(),
        PresenterDisplay::new(P)
    );

    let detached_p = controller.handle_display_event(DisplayEvent::DisplayDetached { display: P });
    assert_eq!(
        detached_p.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::MissingPrimary,
        }
    );
    assert!(detached_p.presenter_frames.is_empty());
    assert_no_canary(&detached_p.audience_frames);

    let detached_a = controller.handle_display_event(DisplayEvent::DisplayDetached { display: A });
    assert_eq!(
        detached_a.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::NoDisplays,
        }
    );
    assert!(detached_a.presenter_frames.is_empty());
    assert_no_canary(&detached_a.audience_frames);

    // Reversed enumeration: former audience A reconnects as primary before P.
    // A must never become the presenter surface automatically.
    let reconnect_a = controller.handle_display_event(DisplayEvent::DisplayReconnected {
        display: A,
        primary: true,
    });
    assert_eq!(
        reconnect_a.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::PrimaryDisplaySwapped,
        }
    );
    assert!(reconnect_a.presenter_frames.is_empty());
    assert!(reconnect_a
        .audience_frames
        .iter()
        .all(AudienceFrame::is_blank));
    assert!(controller
        .display_topology()
        .is_presenter_confirmation_required());
    assert_no_canary(&reconnect_a.audience_frames);

    let reconnect_p = controller.handle_display_event(DisplayEvent::DisplayReconnected {
        display: P,
        primary: false,
    });
    assert_eq!(
        reconnect_p.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::PrimaryDisplaySwapped,
        }
    );
    assert!(reconnect_p.presenter_frames.is_empty());
    assert!(reconnect_p
        .audience_frames
        .iter()
        .all(AudienceFrame::is_blank));
    assert_eq!(controller.display_topology().primary_display(), Some(A));
    assert!(controller
        .display_topology()
        .is_presenter_confirmation_required());
    assert_no_canary(&reconnect_p.audience_frames);

    // Navigation and timer updates stay shielded until explicit confirmation.
    let next = controller.next_slide().expect("next while unconfirmed");
    assert!(next.is_empty());
    let tick = controller.tick(Duration::from_secs(1));
    assert!(tick.presenter_frames.is_empty());
    assert!(tick.audience_frames.is_empty());

    let confirmed = controller
        .confirm_presenter_display(P)
        .expect("confirm P as presenter");
    assert_eq!(
        confirmed.layout,
        OutputLayout::DualScreen {
            presenter: PresenterDisplay::new(P),
            audience: AudienceDisplay::new(A),
        }
    );
    assert_eq!(confirmed.presenter_frames.len(), 1);
    assert_eq!(
        confirmed.presenter_frames[0].destination(),
        PresenterDisplay::new(P)
    );
    assert!(!controller
        .display_topology()
        .is_presenter_confirmation_required());
    assert_no_canary(&confirmed.audience_frames);
}

#[test]
fn p1_primary_detach_unconfirmed_replacement_requires_confirmation() {
    for event in [
        DisplayEvent::DisplayAttached {
            display: B,
            primary: true,
        },
        DisplayEvent::DisplayReconnected {
            display: B,
            primary: true,
        },
    ] {
        let mut controller = new_controller();
        let enter = enter_dual(&mut controller);
        assert_eq!(
            enter.presenter_frames[0].destination(),
            PresenterDisplay::new(P)
        );

        let detached =
            controller.handle_display_event(DisplayEvent::DisplayDetached { display: P });
        assert_eq!(
            detached.layout,
            OutputLayout::Shielded {
                reason: ShieldReason::MissingPrimary,
            }
        );
        assert!(detached.presenter_frames.is_empty());
        assert_no_canary(&detached.audience_frames);

        // With P detached, an unconfirmed replacement primary B must be
        // shielded rather than promoted to the presenter surface.
        let replacement = controller.handle_display_event(event);
        assert_eq!(
            replacement.layout,
            OutputLayout::Shielded {
                reason: ShieldReason::PrimaryDisplaySwapped,
            }
        );
        assert!(replacement.presenter_frames.is_empty());
        assert!(replacement
            .audience_frames
            .iter()
            .all(AudienceFrame::is_blank));
        let destinations: Vec<DisplayId> = replacement
            .audience_frames
            .iter()
            .map(|frame| frame.destination().id())
            .collect();
        assert!(destinations.contains(&A));
        assert!(destinations.contains(&B));
        assert!(controller.display_topology().is_attached(B));
        assert_eq!(controller.display_topology().primary_display(), Some(B));
        assert!(controller
            .display_topology()
            .is_presenter_confirmation_required());
        assert_no_canary(&replacement.audience_frames);

        let next = controller.next_slide().expect("next while unconfirmed");
        assert!(next.is_empty());
        let tick = controller.tick(Duration::from_secs(1));
        assert!(tick.presenter_frames.is_empty());
        assert!(tick.audience_frames.is_empty());

        let confirmed = controller
            .confirm_presenter_display(B)
            .expect("confirm B as presenter");
        assert_eq!(
            confirmed.layout,
            OutputLayout::DualScreen {
                presenter: PresenterDisplay::new(B),
                audience: AudienceDisplay::new(A),
            }
        );
        assert_eq!(confirmed.presenter_frames.len(), 1);
        assert_eq!(
            confirmed.presenter_frames[0].destination(),
            PresenterDisplay::new(B)
        );
        assert_no_canary(&confirmed.audience_frames);
    }
}

#[test]
fn p1_pre_session_primary_conflict_never_confirms_presenter() {
    let mut controller = new_controller();
    controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: A,
        primary: true,
    });
    let conflict = controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: P,
        primary: true,
    });
    assert_eq!(conflict.layout, OutputLayout::Inactive);
    assert!(controller.display_topology().is_ambiguous_event());

    let enter = controller.enter_fullscreen().expect("enter shielded");
    assert_eq!(
        enter.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::DisplayAmbiguity,
        }
    );
    assert!(enter.presenter_frames.is_empty());
    assert_no_canary(&enter.audience_frames);

    let detached = controller.handle_display_event(DisplayEvent::DisplayDetached { display: P });
    assert_eq!(
        detached.layout,
        OutputLayout::SingleScreenAudienceOnly {
            audience: AudienceDisplay::new(A),
        }
    );
    assert!(detached.presenter_frames.is_empty());
    assert_no_canary(&detached.audience_frames);

    let reattached = controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: P,
        primary: false,
    });
    assert_eq!(
        reattached.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::PrimaryDisplaySwapped,
        }
    );
    assert!(reattached.presenter_frames.is_empty());
    assert!(reattached
        .presenter_frames
        .iter()
        .all(|frame| frame.destination().id() != A));
    assert!(controller
        .display_topology()
        .is_presenter_confirmation_required());
    assert_no_canary(&reattached.audience_frames);
}

#[test]
fn p1_three_display_conflict_never_auto_promotes_dual_screen() {
    let mut controller = new_controller();
    controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: A,
        primary: true,
    });
    controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: B,
        primary: false,
    });
    let conflict = controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: P,
        primary: true,
    });
    assert_eq!(conflict.layout, OutputLayout::Inactive);
    assert!(controller.display_topology().is_ambiguous_event());

    let enter = controller.enter_fullscreen().expect("enter shielded");
    assert_eq!(
        enter.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::DisplayAmbiguity,
        }
    );
    assert!(enter.presenter_frames.is_empty());
    assert_no_canary(&enter.audience_frames);

    let detached = controller.handle_display_event(DisplayEvent::DisplayDetached { display: P });
    assert_eq!(
        detached.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::PrimaryDisplaySwapped,
        }
    );
    assert!(detached.presenter_frames.is_empty());
    assert!(controller
        .display_topology()
        .is_presenter_confirmation_required());
    assert_no_canary(&detached.audience_frames);
}

#[test]
fn p1_dual_screen_detach_swap_confirm_single_screen_never_arms_presenter() {
    let mut controller = new_controller();
    let _ = enter_dual(&mut controller);

    let detached_p = controller.handle_display_event(DisplayEvent::DisplayDetached { display: P });
    assert!(detached_p.presenter_frames.is_empty());

    let swapped =
        controller.handle_display_event(DisplayEvent::PrimaryDisplaySwapped { new_primary: A });
    assert_eq!(
        swapped.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::PrimaryDisplaySwapped,
        }
    );
    assert!(swapped.presenter_frames.is_empty());

    let confirmed = controller
        .confirm_presenter_display(A)
        .expect("confirm sole remaining display");
    assert_eq!(
        confirmed.layout,
        OutputLayout::SingleScreenAudienceOnly {
            audience: AudienceDisplay::new(A),
        }
    );
    assert!(confirmed.presenter_frames.is_empty());
    assert_no_canary(&confirmed.audience_frames);

    // Reconnecting the former presenter as a second display must not arm the
    // single-screen display as a presenter without explicit confirmation.
    let reconnected_p = controller.handle_display_event(DisplayEvent::DisplayReconnected {
        display: P,
        primary: false,
    });
    assert_eq!(
        reconnected_p.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::PrimaryDisplaySwapped,
        }
    );
    assert!(controller
        .display_topology()
        .is_presenter_confirmation_required());
    assert!(
        reconnected_p.presenter_frames.is_empty(),
        "single-screen confirmation must not emit a presenter frame to A"
    );
    assert!(reconnected_p
        .presenter_frames
        .iter()
        .all(|frame| frame.destination().id() != A));
    assert_no_canary(&reconnected_p.audience_frames);
}

#[test]
fn p1_single_screen_confirmation_never_arms_presenter_after_reattach() {
    let mut controller = new_controller();
    controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: A,
        primary: true,
    });
    let enter = controller.enter_fullscreen().expect("enter single screen");
    assert_eq!(
        enter.layout,
        OutputLayout::SingleScreenAudienceOnly {
            audience: AudienceDisplay::new(A),
        }
    );
    assert!(enter.presenter_frames.is_empty());

    let attached_p = controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: P,
        primary: false,
    });
    assert_eq!(
        attached_p.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::PrimaryDisplaySwapped,
        }
    );
    assert!(attached_p.presenter_frames.is_empty());

    let detached_p = controller.handle_display_event(DisplayEvent::DisplayDetached { display: P });
    assert!(detached_p.presenter_frames.is_empty());

    let confirmed = controller
        .confirm_presenter_display(A)
        .expect("confirm sole display");
    assert_eq!(
        confirmed.layout,
        OutputLayout::SingleScreenAudienceOnly {
            audience: AudienceDisplay::new(A),
        }
    );
    assert!(confirmed.presenter_frames.is_empty());
    assert_no_canary(&confirmed.audience_frames);

    let reattached_p = controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: P,
        primary: false,
    });
    assert_eq!(
        reattached_p.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::PrimaryDisplaySwapped,
        }
    );
    assert!(controller
        .display_topology()
        .is_presenter_confirmation_required());
    assert!(
        reattached_p.presenter_frames.is_empty(),
        "single-screen confirmation must not emit a presenter frame to A"
    );
    assert!(reattached_p
        .presenter_frames
        .iter()
        .all(|frame| frame.destination().id() != A));
    assert_no_canary(&reattached_p.audience_frames);
}

#[test]
fn p1_three_display_confirmation_never_auto_promotes_after_detach() {
    let mut controller = new_controller();
    controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: P,
        primary: true,
    });
    controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: A,
        primary: false,
    });
    controller.handle_display_event(DisplayEvent::DisplayAttached {
        display: B,
        primary: false,
    });
    let enter = controller
        .enter_fullscreen()
        .expect("enter three-display shielded");
    assert_eq!(
        enter.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::MultipleAudienceDisplays,
        }
    );
    assert!(enter.presenter_frames.is_empty());

    let confirmed = controller
        .confirm_presenter_display(A)
        .expect("confirm A among three displays");
    assert_eq!(
        confirmed.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::MultipleAudienceDisplays,
        }
    );
    assert!(confirmed.presenter_frames.is_empty());
    assert_eq!(controller.display_topology().primary_display(), Some(A));
    assert_no_canary(&confirmed.audience_frames);

    let detached_third =
        controller.handle_display_event(DisplayEvent::DisplayDetached { display: B });
    assert_eq!(
        detached_third.layout,
        OutputLayout::Shielded {
            reason: ShieldReason::PrimaryDisplaySwapped,
        }
    );
    assert!(detached_third.presenter_frames.is_empty());
    assert!(controller
        .display_topology()
        .is_presenter_confirmation_required());
    assert_no_canary(&detached_third.audience_frames);
}

#[test]
fn p1_detach_both_reconnect_sole_primary_clears_presenter_authorization() {
    for detach_order in [[P, A], [A, P]] {
        let mut controller = new_controller();
        let enter = enter_dual(&mut controller);
        assert_eq!(enter.presenter_frames.len(), 1);
        assert_eq!(
            enter.presenter_frames[0].destination().id(),
            P,
            "pre-present dual topology starts with P confirmed as presenter"
        );

        let first = controller.handle_display_event(DisplayEvent::DisplayDetached {
            display: detach_order[0],
        });
        assert!(first.presenter_frames.is_empty());
        assert_no_canary(&first.audience_frames);
        let second = controller.handle_display_event(DisplayEvent::DisplayDetached {
            display: detach_order[1],
        });
        assert!(second.presenter_frames.is_empty());
        assert_no_canary(&second.audience_frames);
        assert!(controller.display_topology().attached_displays().is_empty());

        // Former presenter P reconnects alone as sole primary. It is
        // audience-only and its old confirmed authorization must be revoked.
        let reconnect = controller.handle_display_event(DisplayEvent::DisplayReconnected {
            display: P,
            primary: true,
        });
        assert_eq!(
            reconnect.layout,
            OutputLayout::SingleScreenAudienceOnly {
                audience: AudienceDisplay::new(P),
            }
        );
        assert!(reconnect.presenter_frames.is_empty());
        assert!(!format!("{reconnect:?}").contains(CANARY));
        assert!(reconnect
            .audience_frames
            .iter()
            .all(|frame| frame.destination().id() == P));
        assert!(reconnect
            .audience_frames
            .iter()
            .any(|frame| frame.slide().is_some()));
        assert_no_canary(&reconnect.audience_frames);
        assert!(!controller
            .display_topology()
            .is_presenter_confirmation_required());

        // Attaching secondary display B/C while P is the sole-primary audience
        // surface stays shielded: no presenter notes may reach P until fresh
        // explicit confirmation.
        let attach_secondary = controller.handle_display_event(DisplayEvent::DisplayAttached {
            display: B,
            primary: false,
        });
        assert_eq!(
            attach_secondary.layout,
            OutputLayout::Shielded {
                reason: ShieldReason::PrimaryDisplaySwapped,
            }
        );
        assert!(attach_secondary.presenter_frames.is_empty());
        assert!(!format!("{attach_secondary:?}").contains(CANARY));
        assert!(attach_secondary
            .audience_frames
            .iter()
            .all(AudienceFrame::is_blank));
        assert!(attach_secondary
            .audience_frames
            .iter()
            .any(|frame| frame.destination().id() == P));
        assert!(attach_secondary
            .audience_frames
            .iter()
            .any(|frame| frame.destination().id() == B));
        assert_no_canary(&attach_secondary.audience_frames);
        assert!(controller
            .display_topology()
            .is_presenter_confirmation_required());

        let next = controller.next_slide().expect("next while shielded");
        assert!(next.is_empty());
        let tick = controller.tick(Duration::from_secs(2));
        assert!(tick.presenter_frames.is_empty());
        assert!(tick.audience_frames.is_empty());

        // Only explicit fresh confirmation restores presenter output.
        let confirmed = controller
            .confirm_presenter_display(P)
            .expect("fresh confirmation of P");
        assert_eq!(
            confirmed.layout,
            OutputLayout::DualScreen {
                presenter: PresenterDisplay::new(P),
                audience: AudienceDisplay::new(B),
            }
        );
        assert_eq!(confirmed.presenter_frames.len(), 1);
        assert_eq!(
            confirmed.presenter_frames[0].destination(),
            PresenterDisplay::new(P)
        );
        assert!(format!("{:?}", confirmed.presenter_frames[0]).contains(CANARY));
        assert!(confirmed
            .audience_frames
            .iter()
            .all(|frame| frame.destination().id() == B));
        assert_no_canary(&confirmed.audience_frames);
    }
}
