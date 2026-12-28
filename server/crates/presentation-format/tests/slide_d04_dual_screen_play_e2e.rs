//! D04 (#1034) slideshow playback and display routing through the public format API.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use setjoin_presentation_format::{
    presenter_notes_isolator::{project_audience, ProjectionError, ProjectionRole},
    AudienceContent, AudienceDisplay, AudienceFrame, AudienceSlide, DisplayEvent, DisplayId,
    ExitReason, FocusTarget, KeyboardCommand, OutputLayout, PresentationKey, PresenterDisplay,
    ShieldReason, SlideId, SlidePreview, SlideTransition, SlideshowController, SlideshowDeck,
    SlideshowError, SlideshowPhase, SlideshowSlide, SlideshowTransition,
};

const LAPTOP: DisplayId = DisplayId(42);
const PROJECTOR: DisplayId = DisplayId(7);
const EXTRA: DisplayId = DisplayId(19);

fn deck() -> SlideshowDeck {
    SlideshowDeck::new(vec![
        SlideshowSlide::new(SlideId(256), true, vec!["Setup".into()], "Check audio"),
        SlideshowSlide::new(SlideId(301), false, vec!["Agenda".into()], "Welcome guests"),
        SlideshowSlide::new(SlideId(302), true, vec!["Draft".into()], "Skip figures"),
        SlideshowSlide::new(
            SlideId(270),
            false,
            vec!["Questions".into()],
            "Invite panel",
        ),
        SlideshowSlide::new(SlideId(271), true, vec!["Appendix".into()], "Backup only"),
    ])
}

fn dual_screen(deck: SlideshowDeck) -> SlideshowController {
    let mut show = SlideshowController::new(deck, FocusTarget::new("editor"));
    for (display, primary) in [(PROJECTOR, false), (LAPTOP, true)] {
        let attached =
            show.handle_display_event(DisplayEvent::DisplayAttached { display, primary });
        assert_eq!(attached.layout, OutputLayout::Inactive);
        assert!(attached.is_empty());
    }
    show
}

fn assert_blank(frame: &AudienceFrame, display: DisplayId, reason: ShieldReason) {
    assert_eq!(frame.destination().id(), display);
    assert_eq!(frame.content(), &AudienceContent::Blank(reason));
}

fn assert_blanked(step: &SlideshowTransition, displays: &[DisplayId]) {
    assert!(step.presenter_frames.is_empty());
    assert_eq!(step.audience_frames.len(), displays.len());
    let mut targets = BTreeSet::new();
    for frame in &step.audience_frames {
        assert!(frame.is_blank());
        assert!(targets.insert(frame.destination().id()));
    }
    assert_eq!(targets, displays.iter().copied().collect::<BTreeSet<_>>());
}

fn assert_shielded(step: &SlideshowTransition, reason: ShieldReason, displays: &[DisplayId]) {
    assert_eq!(step.layout, OutputLayout::Shielded { reason });
    assert_blanked(step, displays);
}

fn assert_dual(step: &SlideshowTransition, expected: &AudienceSlide, notes: &str) {
    let audience = AudienceDisplay::new(PROJECTOR);
    let presenter = PresenterDisplay::new(LAPTOP);
    assert_eq!(
        step.layout,
        OutputLayout::DualScreen {
            presenter,
            audience
        }
    );
    assert_eq!(step.current_slide, Some(expected.index));
    let public = step.audience_frames.last().unwrap();
    assert_eq!(public.destination(), audience);
    assert_eq!(public.slide(), Some(expected));
    assert_eq!(step.presenter_frames.len(), 1);
    let private = &step.presenter_frames[0];
    assert!(public.sequence() < private.sequence());
    assert_eq!(private.destination(), presenter);
    assert_eq!(private.current_slide(), expected);
    assert_eq!(private.speaker_notes().as_str(), notes);
    assert_eq!(private.timer(), step.timer);
    assert!(private.metadata().fullscreen);
    assert_eq!(private.metadata().audience_display, Some(audience));
}

fn assert_rebound(step: &SlideshowTransition, expected: &AudienceSlide, notes: &str) {
    assert_eq!(step.audience_frames.len(), 2);
    let blank = &step.audience_frames[0];
    assert_blank(blank, PROJECTOR, ShieldReason::DisplayRebind);
    assert!(blank.sequence() < step.audience_frames[1].sequence());
    assert_dual(step, expected, notes);
}

fn opening() -> AudienceSlide {
    AudienceSlide {
        index: 1,
        slide_id: SlideId(301),
        lines: vec!["Agenda".into()],
    }
}

fn closing() -> AudienceSlide {
    AudienceSlide {
        index: 3,
        slide_id: SlideId(270),
        lines: vec!["Questions".into()],
    }
}

#[test]
fn decks_without_visible_slides_leave_focus_and_outputs_idle() {
    let hidden = SlideshowSlide::new(SlideId(256), true, vec!["Draft".into()], "Backup only");
    for deck in [SlideshowDeck::default(), SlideshowDeck::new(vec![hidden])] {
        let mut show = dual_screen(deck);
        assert_eq!(
            show.enter_fullscreen(),
            Err(SlideshowError::NoVisibleSlides)
        );
        assert_eq!(show.output_layout(), OutputLayout::Inactive);
        assert_eq!(show.focus_restoration().captured, None);
        assert_eq!(show.current_index(), None);
        assert!(show.timer().is_paused());
        assert!(show.tick(Duration::from_secs(1)).is_empty());
        assert_eq!(show.next_slide(), Err(SlideshowError::NotPresenting));
    }
}

#[test]
fn playback_preserves_source_positions_and_only_projects_visible_text() {
    let deck = deck();
    let budget = "Agenda".len() + "Questions".len();
    let project =
        |bytes| project_audience(ProjectionRole::Audience, &deck, &BTreeMap::new(), bytes);
    assert_eq!(project(budget - 1), Err(ProjectionError::OutputLimit));
    // Public projections use dense indices. Keyboard jumps use source positions.
    assert_eq!(
        project(budget).unwrap(),
        [
            AudienceSlide {
                index: 0,
                ..opening()
            },
            AudienceSlide {
                index: 1,
                ..closing()
            },
        ]
    );

    let mut show = dual_screen(deck);
    let start = show.handle_key(PresentationKey::F5).unwrap();
    assert_eq!(start.phase, SlideshowPhase::Fullscreen);
    assert_eq!(start.audience_frames.len(), 1);
    assert_dual(&start, &opening(), "Welcome guests");
    assert_eq!(
        start.presenter_frames[0].next_slide_preview(),
        Some(&SlidePreview {
            index: 3,
            slide_id: SlideId(270),
            lines: vec!["Questions".into()],
        })
    );
    assert!(show
        .handle_key(PresentationKey::ArrowLeft)
        .unwrap()
        .is_empty());
    for index in [0, 2, 4] {
        assert_eq!(
            show.handle_command(KeyboardCommand::JumpToSlide(index)),
            Err(SlideshowError::SlideHidden { index })
        );
    }
    for index in [5, usize::MAX] {
        assert_eq!(
            show.jump_to(index),
            Err(SlideshowError::SlideIndexOutOfRange { index, slides: 5 })
        );
    }
    assert_eq!(show.current_slide_id(), Some(SlideId(301)));
    assert_eq!(show.next_preview_index(), Some(3));
    assert_eq!(show.transition_state(), start.transition_state);

    let end = show.handle_key(PresentationKey::ArrowRight).unwrap();
    assert_eq!(end.audience_frames.len(), 1);
    assert_dual(&end, &closing(), "Invite panel");
    assert_eq!(end.presenter_frames[0].next_slide_preview(), None);
    let blank = show.handle_key(PresentationKey::Space).unwrap();
    assert_eq!(blank.phase, SlideshowPhase::EndOfShow);
    assert_eq!(blank.current_slide, None);
    assert_eq!(show.current_index(), None);
    assert_eq!(blank.focus_restored, None);
    assert_blanked(&blank, &[PROJECTOR]);
    assert_blank(
        &blank.audience_frames[0],
        PROJECTOR,
        ShieldReason::EndOfShow,
    );
    let last = show.handle_key(PresentationKey::P).unwrap();
    assert_eq!(last.phase, SlideshowPhase::Fullscreen);
    assert!(last.timer.is_running());
    assert_dual(&last, &closing(), "Invite panel");
    let back = show.handle_key(PresentationKey::PageUp).unwrap();
    assert_eq!(back.audience_frames.len(), 1);
    assert_dual(&back, &opening(), "Welcome guests");
}

#[test]
fn presenter_clock_pauses_and_escape_restores_the_original_focus_once() {
    let mut show = dual_screen(deck());
    let start = show.enter_fullscreen().unwrap();
    let serial = start.presenter_frames[0].metadata().session_serial;
    show.set_focus_target(FocusTarget::new("sorter"));
    let elapsed = Duration::from_millis(1250);
    let tick = show.tick(elapsed);
    assert!(tick.audience_frames.is_empty());
    assert_eq!(tick.presenter_frames.len(), 1);
    assert_eq!(tick.presenter_frames[0].destination().id(), LAPTOP);
    assert_eq!(tick.presenter_frames[0].timer().elapsed(), elapsed);
    let paused = show
        .handle_command(KeyboardCommand::ToggleTimerPause)
        .unwrap();
    assert!(paused.timer.is_paused());
    assert!(show.tick(Duration::from_secs(15)).is_empty());
    assert_eq!(show.timer().elapsed(), elapsed);
    assert!(show
        .handle_command(KeyboardCommand::ToggleTimerPause)
        .unwrap()
        .timer
        .is_running());
    assert_eq!(show.tick(elapsed).timer.elapsed(), elapsed + elapsed);

    let exit = show.handle_key(PresentationKey::Escape).unwrap();
    assert_eq!(exit.exit_reason, Some(ExitReason::Escape));
    assert_eq!(exit.focus_restored, Some(FocusTarget::new("editor")));
    assert_eq!(exit.layout, OutputLayout::Inactive);
    assert_eq!(exit.phase, SlideshowPhase::Idle);
    assert_eq!(exit.current_slide, None);
    assert!(exit.transition_state.is_clean());
    assert!(exit.timer.is_paused());
    assert!(exit.presenter_frames.is_empty());
    assert_eq!(exit.audience_frames.len(), 1);
    assert_blank(
        &exit.audience_frames[0],
        PROJECTOR,
        ShieldReason::ExitedSlideshow,
    );
    assert_eq!(show.exit_fullscreen(), Err(SlideshowError::NotPresenting));
    assert!(show.tick(elapsed).is_empty());

    let restart = show.enter_fullscreen().unwrap();
    assert!(restart.timer.is_running());
    assert_eq!(restart.timer.elapsed(), Duration::ZERO);
    assert!(restart.presenter_frames[0].metadata().session_serial > serial);
    assert_eq!(
        show.cancel().unwrap().focus_restored,
        Some(FocusTarget::new("sorter"))
    );
}

#[test]
fn unplugging_the_projector_revokes_private_output_through_timed_advance() {
    let mut deck = deck();
    deck.set_slide_transition(1, Some(SlideTransition::none().with_advance_after_ms(100)))
        .unwrap();
    let mut show = dual_screen(deck);
    let start = show.enter_fullscreen().unwrap();
    assert_dual(&start, &opening(), "Welcome guests");
    let fallback = show.handle_display_event(DisplayEvent::DisplayDetached { display: PROJECTOR });
    assert_eq!(
        fallback.layout,
        OutputLayout::SingleScreenAudienceOnly {
            audience: AudienceDisplay::new(LAPTOP)
        }
    );
    assert!(fallback.presenter_frames.is_empty());
    let frames = &fallback.audience_frames;
    assert_eq!(frames.len(), 3);
    assert_blank(&frames[0], PROJECTOR, ShieldReason::DisplayDetached);
    assert_blank(&frames[1], LAPTOP, ShieldReason::DisplayRebind);
    assert_eq!(frames[2].destination().id(), LAPTOP);
    assert_eq!(frames[2].slide(), Some(&opening()));
    assert!(frames.windows(2).all(|w| w[0].sequence() < w[1].sequence()));
    assert!(show.tick(Duration::from_millis(99)).is_empty());
    assert_eq!(show.current_index(), Some(1));

    let reconnect = show.handle_display_event(DisplayEvent::DisplayReconnected {
        display: PROJECTOR,
        primary: false,
    });
    assert_shielded(
        &reconnect,
        ShieldReason::PrimaryDisplaySwapped,
        &[LAPTOP, PROJECTOR],
    );
    assert_blank(
        &reconnect.audience_frames[0],
        LAPTOP,
        ShieldReason::DisplayReconnected,
    );
    let advance = show.tick(Duration::from_millis(1));
    assert!(advance.is_empty());
    assert_eq!(advance.current_slide, Some(3));
    let confirmed = show.confirm_presenter_display(LAPTOP).unwrap();
    assert_rebound(&confirmed, &closing(), "Invite panel");
    assert_eq!(confirmed.timer.elapsed(), Duration::from_millis(100));
}

#[test]
fn primary_swap_stays_shielded_across_escape_and_restart_until_confirmed() {
    let mut show = dual_screen(deck());
    let start = show.enter_fullscreen().unwrap();
    assert_dual(&start, &opening(), "Welcome guests");
    let swap = show.handle_display_event(DisplayEvent::PrimaryDisplaySwapped {
        new_primary: PROJECTOR,
    });
    let both = [PROJECTOR, LAPTOP];
    assert_shielded(&swap, ShieldReason::PrimaryDisplaySwapped, &both);
    assert_blank(
        &swap.audience_frames[0],
        PROJECTOR,
        ShieldReason::PrimaryDisplaySwapped,
    );
    let exit = show.handle_key(PresentationKey::Escape).unwrap();
    assert_blanked(&exit, &both);
    for frame in &exit.audience_frames {
        assert_eq!(
            frame.content(),
            &AudienceContent::Blank(ShieldReason::ExitedSlideshow)
        );
    }
    let restart = show.handle_key(PresentationKey::F5).unwrap();
    assert_shielded(&restart, ShieldReason::PrimaryDisplaySwapped, &both);
    assert_eq!(
        show.confirm_presenter_display(EXTRA),
        Err(SlideshowError::DisplayNotAttached { display: EXTRA })
    );
    assert!(show.display_topology().is_presenter_confirmation_required());
    assert!(show.handle_key(PresentationKey::End).unwrap().is_empty());
    assert!(show.tick(Duration::from_secs(1)).is_empty());
    let recovered = show.confirm_presenter_display(LAPTOP).unwrap();
    assert_rebound(&recovered, &closing(), "Invite panel");
}

#[test]
fn losing_both_displays_does_not_promote_the_returning_projector() {
    let mut show = dual_screen(deck());
    show.enter_fullscreen().unwrap();
    let orphan = show.handle_display_event(DisplayEvent::DisplayDetached { display: LAPTOP });
    assert_shielded(&orphan, ShieldReason::MissingPrimary, &[PROJECTOR]);
    let offline = show.handle_display_event(DisplayEvent::DisplayDetached { display: PROJECTOR });
    assert_shielded(&offline, ShieldReason::NoDisplays, &[]);
    let next = show.next_slide().unwrap();
    assert_eq!(next.current_slide, Some(3));
    assert!(next.is_empty());

    let projector = show.handle_display_event(DisplayEvent::DisplayReconnected {
        display: PROJECTOR,
        primary: true,
    });
    assert_shielded(
        &projector,
        ShieldReason::PrimaryDisplaySwapped,
        &[PROJECTOR],
    );
    let pair = show.handle_display_event(DisplayEvent::DisplayReconnected {
        display: LAPTOP,
        primary: false,
    });
    assert_shielded(
        &pair,
        ShieldReason::PrimaryDisplaySwapped,
        &[PROJECTOR, LAPTOP],
    );
    let confirmed = show.confirm_presenter_display(LAPTOP).unwrap();
    assert_rebound(&confirmed, &closing(), "Invite panel");
}

#[test]
fn confirmation_with_three_displays_cannot_preapprove_a_later_pair() {
    let mut show = dual_screen(deck());
    show.enter_fullscreen().unwrap();
    let attached = show.handle_display_event(DisplayEvent::DisplayAttached {
        display: EXTRA,
        primary: false,
    });
    let all = [LAPTOP, PROJECTOR, EXTRA];
    assert_shielded(&attached, ShieldReason::MultipleAudienceDisplays, &all);
    assert_blank(
        &attached.audience_frames[0],
        PROJECTOR,
        ShieldReason::DisplayAttached,
    );
    let ambiguous = show.confirm_presenter_display(LAPTOP).unwrap();
    assert_shielded(&ambiguous, ShieldReason::MultipleAudienceDisplays, &all);
    let pair = show.handle_display_event(DisplayEvent::DisplayDetached { display: EXTRA });
    assert_shielded(
        &pair,
        ShieldReason::PrimaryDisplaySwapped,
        &[LAPTOP, PROJECTOR],
    );
    let confirmed = show.confirm_presenter_display(LAPTOP).unwrap();
    assert_rebound(&confirmed, &opening(), "Welcome guests");
}
