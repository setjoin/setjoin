//! Rehearse a saved deck and compare its presenter, audience and print outputs.

use std::time::Duration;

use setjoin_presentation_format::{
    courseware::{Check, Courseware, ExportOptions, Issue, Rehearsal},
    evaluate_transition_frame,
    notes_handout::{extract_speaker_notes, plan_handouts, Orientation, MAX_NOTES_BYTES},
    open,
    speaker_coach_metrics::{
        analyze_deck, CoachError, CoachOptions, Pacing, ReadingLevel, Warning,
    },
    ComplexTransition, DisplayEvent, DisplayId, FocusTarget, ObjectId, OrdinalDirection,
    PaperPreset, RippleOrigin, SlideId, SlideTransition, SlideshowController, SlideshowDeck,
    SlideshowError, SpatialTransition, TransitionCapabilities, TransitionCapability,
    TransitionEffect,
};

// The shared synthetic package needs a ZIP writer, private in the library.
#[path = "../src/tests/fixture.rs"]
#[allow(dead_code)]
mod fixture;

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

const INTRO: SlideId = SlideId(256);
const HIDDEN: SlideId = SlideId(257);
const BUDGET: SlideId = SlideId(258);
const CLOSE: SlideId = SlideId(259);
const PAPER: SpatialTransition = SpatialTransition::Preset {
    preset: PaperPreset::Wind,
    inv_x: false,
    inv_y: false,
};
const RIPPLE: ComplexTransition = ComplexTransition::Ripple {
    origin: RippleOrigin::Corner(OrdinalDirection::RightDown),
};
const SCRIPT: &str = "PrivateCue UM\nwe’ll 嗯";

fn rehearsal_deck() -> (Vec<u8>, SlideshowDeck) {
    let mut doc = open(fixture::Fixture::standard().bytes())
        .into_editable()
        .unwrap();
    // Both Wind presets use the same name. Only the spatial one writes both axes.
    let wind = SlideTransition::new(TransitionEffect::Complex(ComplexTransition::Wind))
        .with_duration_ms(400)
        .with_advance_after_ms(1_500);
    doc.set_slide_transition(INTRO, wind).unwrap();
    doc.set_slide_transition(
        BUDGET,
        SlideTransition::new(TransitionEffect::Spatial(PAPER)).with_duration_ms(600),
    )
    .unwrap();
    doc.set_slide_transition(
        CLOSE,
        SlideTransition::new(TransitionEffect::Complex(RIPPLE)).with_duration_ms(200),
    )
    .unwrap();
    // The closing slide already has seven body words. Public fillers affect density only.
    let title = format!("{}Next Steps", "um ".repeat(22));
    doc.set_paragraph_text(CLOSE, ObjectId(2), 0, &title)
        .unwrap();
    let saved = doc.to_bytes().unwrap();
    let snapshot = open(saved.clone()).into_editable().unwrap().snapshot();
    let mut deck = SlideshowDeck::from_snapshot(&snapshot);

    // The editable package and the presenter's notes are decoded separately.
    let notes = extract_speaker_notes(
        r#"<p:notes xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"
            xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
            <p:cSld><p:spTree>
              <p:sp><p:nvSpPr><p:nvPr><p:ph type="hdr"/></p:nvPr></p:nvSpPr>
                <p:txBody><a:p><a:r><a:t>HeaderCue uh</a:t></a:r></a:p></p:txBody></p:sp>
              <p:sp><p:nvSpPr><p:nvPr><p:ph type="body"/></p:nvPr></p:nvSpPr>
                <p:txBody><a:p><a:r><a:t>PrivateCue U&#x202E;M</a:t></a:r><a:br/>
                  <a:fld><a:t>we’ll 嗯</a:t></a:fld></a:p></p:txBody></p:sp>
            </p:spTree></p:cSld></p:notes>"#,
    )
    .unwrap();
    assert_eq!(notes.as_str(), SCRIPT);
    deck.set_speaker_notes(0, notes).unwrap();
    deck.set_speaker_notes(1, "HiddenCue uh").unwrap();
    deck.set_speaker_notes(2, "BudgetCue").unwrap();
    (saved, deck)
}

fn controller(deck: SlideshowDeck) -> SlideshowController {
    SlideshowController::with_transition_capabilities(
        deck,
        FocusTarget::new("slides"),
        TransitionCapabilities {
            perspective_3d: true,
            separate_background: false,
        },
    )
}

fn timing(slide: SlideId) -> Rehearsal {
    Rehearsal {
        slide,
        duration_ms: 1_500,
        tracks: Vec::new(),
    }
}

fn with_notes() -> ExportOptions {
    ExportOptions {
        include_speaker_notes: true,
        ..ExportOptions::default()
    }
}

#[test]
fn wind_presets_require_distinct_renderers_across_auto_advance() {
    let (_, deck) = rehearsal_deck();
    assert!(!deck.transition_inventory().blocks_group_pass());
    let mut basic = SlideshowController::new(deck.clone(), FocusTarget::new("slides"));
    assert_eq!(
        basic.enter_fullscreen(),
        Err(SlideshowError::UnsupportedCapability {
            index: 2,
            effect: "wind",
            required: TransitionCapability::Perspective3d,
        })
    );
    assert!(!basic.is_presenting());
    assert!(basic.transition_state().is_clean());

    let mut show = controller(deck);
    let mut preview = show.preview_transition(0).unwrap();
    preview.advance_ms(200);
    show.enter_fullscreen().unwrap();
    show.tick(Duration::from_millis(200));
    let frame = show.current_transition_frame().unwrap();
    assert_eq!(
        frame,
        preview.frame_descriptor(&TransitionEffect::Complex(ComplexTransition::Wind))
    );
    assert_eq!(frame.spatial, None);
    let mut pixels = [[0; 3]; 4];
    let outgoing = [20, 40, 60];
    let incoming = [90, 80, 70];
    frame
        .complex_frame()
        .unwrap()
        .render_rgb(4, 1, &[outgoing; 4], &[incoming; 4], &mut pixels)
        .unwrap();
    assert_eq!(pixels, [incoming, incoming, outgoing, outgoing]);

    // Finish the effect before charging the 1,500 ms speaking budget.
    show.tick(Duration::from_millis(1_699));
    assert_eq!(show.current_slide_id(), Some(INTRO));
    show.tick(Duration::from_millis(301));
    assert_eq!(show.outgoing_slide_id(), Some(INTRO));
    assert_eq!(show.current_slide_id(), Some(BUDGET));
    let paper = show.current_transition_frame().unwrap();
    assert_eq!(
        paper,
        evaluate_transition_frame(&TransitionEffect::Spatial(PAPER), 0.5)
    );
    assert!(paper.complex_frame().is_none());
    assert_eq!(paper.project_spatial(32, 24).unwrap().layers().len(), 2);

    show.next_slide().unwrap();
    show.tick(Duration::from_millis(100));
    let ripple = show.current_transition_frame().unwrap();
    assert_eq!(ripple.complex_frame(), Some(RIPPLE.frame(0.5)));
    assert_eq!(ripple.spatial, None);
    show.cancel_transition().unwrap();
    assert_eq!(show.outgoing_slide_id(), None);
    assert!(show.current_transition_frame().is_none());
}

#[test]
fn coach_uses_sanitized_notes_and_public_density_in_visible_order() {
    let (_, deck) = rehearsal_deck();
    let options = CoachOptions {
        target_wpm: 120,
        min_slide_ms: 2_000,
        max_slide_ms: 3_000,
        reading_level: ReadingLevel::Easy,
    };
    let summary = analyze_deck(&deck, options).unwrap();
    let [intro, budget, close] = summary.slides.as_slice() else {
        panic!("expected three visible slides");
    };
    assert_eq!(
        [intro.slide, budget.slide, close.slide],
        [INTRO, BUDGET, CLOSE]
    );
    assert_eq!(
        intro.pacing,
        Pacing {
            note_words: 4,
            budget_ms: 1_500,
            word_budget: 3,
            estimated_ms: 2_000,
            required_wpm: 160,
        }
    );
    assert_eq!(intro.warnings, [Warning::OverBudget, Warning::FillerWords]);
    assert_eq!(intro.filler_words, 2);
    assert_eq!(budget.warnings, [Warning::TooShort]);
    assert_eq!(close.visible_words, 31);
    assert_eq!(close.warnings, [Warning::MissingNotes, Warning::DenseSlide]);
    assert_eq!(summary.filler_words, 2);
    assert_eq!(
        summary.pacing,
        Pacing {
            note_words: 5,
            budget_ms: 7_500,
            word_budget: 15,
            estimated_ms: 2_500,
            required_wpm: 40,
        }
    );
    assert!(!format!("{summary:?}").contains("Cue"));
}

#[test]
fn presenter_notes_stay_off_the_projector_during_auto_advance() {
    let (_, deck) = rehearsal_deck();
    let mut show = controller(deck);
    for (display, primary) in [(DisplayId(1), true), (DisplayId(2), false)] {
        show.handle_display_event(DisplayEvent::DisplayAttached { display, primary });
    }
    let first = show.enter_fullscreen().unwrap();
    let second = show.tick(Duration::from_millis(1_900));
    for (step, index, script) in [(first, 0, SCRIPT), (second, 2, "BudgetCue")] {
        assert_eq!(step.presenter_frames.len(), 1);
        assert_eq!(step.presenter_frames[0].destination().id(), DisplayId(1));
        assert_eq!(step.presenter_frames[0].speaker_notes().as_str(), script);
        assert_eq!(step.audience_frames.len(), 1);
        let frame = &step.audience_frames[0];
        assert_eq!(frame.destination().id(), DisplayId(2));
        let public = frame.slide().unwrap();
        assert_eq!(public.index, index);
        assert_eq!(public.lines, show.deck().slides()[index].lines);
        assert!(!format!("{frame:?}").contains("Cue"));
    }
}

#[test]
fn handouts_follow_coached_slides_and_require_explicit_notes_opt_in() {
    let (saved, deck) = rehearsal_deck();
    let summary = analyze_deck(&deck, CoachOptions::default()).unwrap();
    let ids: Vec<_> = summary.slides.iter().map(|s| s.slide).collect();
    let pages: Vec<_> = plan_handouts(&ids, 2, Orientation::Landscape)
        .unwrap()
        .collect();
    assert_eq!(pages.len(), 2);
    assert_eq!((pages[1].rows, pages[1].columns), (1, 2));
    let slots: Vec<_> = pages
        .iter()
        .flat_map(|p| {
            p.slots
                .iter()
                .map(move |s| (p.page_index, s.row, s.column, s.slide))
        })
        .collect();
    assert_eq!(
        slots,
        [(0, 0, 0, INTRO), (0, 0, 1, BUDGET), (1, 0, 0, CLOSE)]
    );

    let times: Vec<_> = ids.into_iter().map(timing).collect();
    let course = Courseware::new(&saved, &deck);
    let public = course.export(&times, ExportOptions::default()).unwrap();
    let private = course.export(&times, with_notes()).unwrap();
    for handout in [&public.handouts, &private.handouts] {
        assert!(handout.contains("Quarterly Plan"));
        assert!(handout.contains("Budget"));
        assert!(handout.contains("Next Steps"));
        for excluded in ["Agenda", "HiddenCue", "HeaderCue"] {
            assert!(!handout.contains(excluded));
        }
    }
    for excluded in ["Speaker notes", "PrivateCue", "we’ll", "BudgetCue"] {
        assert!(!public.handouts.contains(excluded));
    }
    assert!(private.handouts.contains(SCRIPT));
    assert!(private.handouts.contains("BudgetCue"));
}

#[test]
fn hidden_notes_remain_subject_to_handout_privacy_and_coach_limits() {
    let (saved, mut deck) = rehearsal_deck();
    deck.set_speaker_notes(1, "Rehearsal 1500 ms").unwrap();
    let times = [INTRO, BUDGET, CLOSE].map(timing);
    let checks = Courseware::new(&saved, &deck)
        .export(&times, with_notes())
        .unwrap_err();
    assert_eq!(checks.video_manifest, Check::Ready { items: 3 });
    assert_eq!(checks.handouts, Check::Failed(Issue::NotesCollision));
    assert_eq!(checks.pdf, Check::NotRun);

    deck.set_speaker_notes(1, "x".repeat(MAX_NOTES_BYTES + 1))
        .unwrap();
    assert_eq!(
        analyze_deck(&deck, CoachOptions::default()),
        Err(CoachError::TextLimit(HIDDEN))
    );
}
