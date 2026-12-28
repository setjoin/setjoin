//! Deterministic property suites for untrusted PPTX input and edit history.
//! Fixed seed, 256 cases, no failure-persistence files.
use std::collections::BTreeSet;
use std::time::Duration;

use proptest::prelude::*;
use proptest::test_runner::RngSeed;

use crate::tests::fixture::Fixture;
use crate::tests::{entries_of, sha256, stable};
use crate::{
    open, AudienceContent, AudienceFrame, DisplayEvent, DisplayId, EditError, FocusTarget,
    ObjectId, OpenOutcome, OutputLayout, PlaceholderKind, PlaceholderRef, PresentationDocument,
    ShieldReason, SlideId, SlideshowController, SlideshowDeck, SlideshowPhase, SlideshowSlide,
    SlideshowTransition,
};

const SLIDESHOW_CANARY: &str = "SECRET-CANARY-NOTES-XYZ";

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: 256,
        max_shrink_iters: 1024,
        failure_persistence: None,
        rng_seed: RngSeed::Fixed(0x5E71_0713_DEAD_BEEF),
        ..ProptestConfig::default()
    }
}

fn admit(bytes: Vec<u8>) -> Result<PresentationDocument, TestCaseError> {
    match open(bytes) {
        OpenOutcome::Editable(document) => Ok(document),
        OpenOutcome::ReadOnly(read_only) => Err(TestCaseError::fail(format!(
            "synthetic deck was refused read-only: {:?}",
            read_only.reasons()
        ))),
    }
}

fn save(deck: &PresentationDocument) -> Result<Vec<u8>, TestCaseError> {
    deck.to_bytes()
        .map_err(|error| TestCaseError::fail(format!("serialization failed: {error}")))
}

#[derive(Debug, Clone)]
enum Op {
    Add,
    Duplicate(u8),
    Move {
        from: u8,
        to: u8,
    },
    Hide {
        slide: u8,
        hidden: bool,
    },
    Text {
        slide: u8,
        shape: u8,
        paragraph: u8,
        text: String,
    },
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        Just(Op::Add),
        (0u8..12).prop_map(Op::Duplicate),
        (0u8..12, 0u8..12).prop_map(|(from, to)| Op::Move { from, to }),
        (0u8..12, any::<bool>()).prop_map(|(slide, hidden)| Op::Hide { slide, hidden }),
        (
            0u8..12,
            0u8..8,
            0u8..4,
            proptest::collection::vec(any::<char>(), 0..20),
        )
            .prop_map(|(slide, shape, paragraph, chars)| Op::Text {
                slide,
                shape,
                paragraph,
                text: chars.into_iter().collect(),
            }),
    ]
}

#[derive(Debug, Clone)]
enum SlideshowOp {
    Enter,
    Exit,
    Escape,
    Cancel,
    Next,
    Previous,
    First,
    Last,
    Jump(u8),
    PauseTimer,
    ResumeTimer,
    ToggleTimer,
    ResetTimer,
    Tick(u64),
    Attach { display: u8, primary: bool },
    Detach { display: u8 },
    Swap { display: u8 },
    Reconnect { display: u8, primary: bool },
    Confirm { display: u8 },
}

fn slideshow_op() -> impl Strategy<Value = SlideshowOp> {
    prop_oneof![
        Just(SlideshowOp::Enter),
        Just(SlideshowOp::Exit),
        Just(SlideshowOp::Escape),
        Just(SlideshowOp::Cancel),
        Just(SlideshowOp::Next),
        Just(SlideshowOp::Previous),
        Just(SlideshowOp::First),
        Just(SlideshowOp::Last),
        (0u8..10).prop_map(SlideshowOp::Jump),
        Just(SlideshowOp::PauseTimer),
        Just(SlideshowOp::ResumeTimer),
        Just(SlideshowOp::ToggleTimer),
        Just(SlideshowOp::ResetTimer),
        (0u64..5_000).prop_map(SlideshowOp::Tick),
        (0u8..4, any::<bool>())
            .prop_map(|(display, primary)| SlideshowOp::Attach { display, primary }),
        (0u8..4).prop_map(|display| SlideshowOp::Detach { display }),
        (0u8..4).prop_map(|display| SlideshowOp::Swap { display }),
        (0u8..4, any::<bool>())
            .prop_map(|(display, primary)| SlideshowOp::Reconnect { display, primary }),
        (0u8..4).prop_map(|display| SlideshowOp::Confirm { display }),
    ]
}

fn slideshow_deck() -> SlideshowDeck {
    let hidden = [false, true, false, true, false, false];
    let slides = hidden
        .into_iter()
        .enumerate()
        .map(|(index, hidden)| {
            SlideshowSlide::new(
                SlideId(256 + index as u32),
                hidden,
                vec![format!("public line {index}")],
                format!("{SLIDESHOW_CANARY}-{index}"),
            )
        })
        .collect();
    SlideshowDeck::new(slides)
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn accepted_review_mutations_have_a_unique_encoding(
        edits in proptest::collection::vec((0usize..160, any::<u8>()), 1..8)
    ) {
        use crate::review::{Anchor, DeckVersion, Member, ReviewShape, ReviewSlide, Role};
        let member = Member { actor: "Ada", role: Role::Editor };
        let slide = ReviewSlide {
            id: SlideId(256),
            hidden: false,
            shapes: vec![ReviewShape { id: ObjectId(2), text: "Before".into() }],
        };
        let mut deck = DeckVersion::new(member, 0, vec![slide]).unwrap();
        let anchor = Anchor {
            slide: SlideId(256),
            object: Some(ObjectId(2)),
            position: Some((123, 456)),
        };
        deck.add_comment(member, 1, anchor, "Root", "2024-06-15").unwrap();
        deck.reply(member, 1, 0, "Reply", "2024-06-15").unwrap();
        let mut raw = deck.export(member).unwrap();
        for (offset, value) in edits {
            if let Some(byte) = raw.get_mut(offset) {
                *byte = value;
            }
        }
        if let Ok(reopened) = DeckVersion::reopen(member, 2, &raw) {
            prop_assert_eq!(reopened.export(member).unwrap(), raw);
        }
    }

    #[test]
    fn courseware_never_changes_the_opened_package(
        duration_ms in 0u32..=3_600_001,
        collision in any::<bool>(),
    ) {
        use crate::courseware::{Courseware, ExportOptions, Rehearsal, MAX_SLIDE_MS};
        let bytes = Fixture::standard().bytes();
        let before = sha256(&bytes);
        let document = admit(bytes.clone())?;
        let snapshot = document.snapshot();
        let mut deck = SlideshowDeck::from_snapshot(&snapshot);
        let note = if collision { "PDF-PAGES" } else { SLIDESHOW_CANARY };
        prop_assert!(deck.set_speaker_notes(0, note).is_ok());
        let timings = deck.slides().iter().filter(|s| !s.hidden)
            .map(|s| Rehearsal { slide: s.id, duration_ms, tracks: vec![] })
            .collect::<Vec<_>>();
        let course = Courseware::new(document.original_bytes(), &deck);
        let result = course.export(&timings, ExportOptions::default());
        prop_assert_eq!(result.is_ok(), !collision && (1..=MAX_SLIDE_MS).contains(&duration_ms));
        if let Ok(bundle) = result {
            prop_assert_eq!(&bundle.plan.original_sha256, &before);
            let exported = format!("{bundle:?}");
            prop_assert!(!exported.contains(note));
        }
        prop_assert_eq!(document.original_bytes(), bytes.as_slice());
        prop_assert_eq!(sha256(document.original_bytes()), before);
        prop_assert_eq!(document.snapshot(), snapshot);
    }

    #[test]
    fn caption_inputs_round_trip_when_admitted(
        text in proptest::collection::vec(
            prop_oneof![
                any::<char>(),
                prop_oneof![Just('<'), Just('>'), Just('&'), Just(';'), Just('\n'), Just('a'), Just(' '), Just('字')],
            ],
            0..128,
        ),
        start_ms in 0..3_600_000u32,
        duration_ms in 0..120_000u32,
    ) {
        use crate::courseware::{CaptionFormat, Cue};
        let cue = Cue { start_ms, end_ms: start_ms + duration_ms, text: text.into_iter().collect() };
        for format in [CaptionFormat::WebVtt, CaptionFormat::Srt] {
            if let Ok(encoded) = format.format(std::slice::from_ref(&cue)) {
                prop_assert_eq!(format.parse(&encoded), Ok(vec![cue.clone()]));
            }
            let prefix = match format {
                CaptionFormat::Srt => "1\n00:00:00,000 --> 00:00:01,000\n",
                CaptionFormat::WebVtt => "WEBVTT\n\n00:00.000 --> 00:01.000\n",
            };
            for input in [cue.text.clone(), format!("{prefix}{}", cue.text)] {
                if let Ok(parsed) = format.parse(&input) {
                    let encoded = format.format(&parsed).map_err(|e| TestCaseError::fail(format!("{e:?}")))?;
                    prop_assert_eq!(format.parse(&encoded), Ok(parsed));
                }
            }
        }
    }

    #[test]
    fn arbitrary_bytes_never_break_the_seam_and_read_only_keeps_original(
        raw in proptest::collection::vec(any::<u8>(), 0..2048)
    ) {
        let digest = sha256(&raw);
        match open(raw.clone()) {
            OpenOutcome::ReadOnly(read_only) => {
                prop_assert_eq!(read_only.original_bytes(), raw.as_slice());
                prop_assert_eq!(read_only.original_sha256(), digest.as_str());
                prop_assert!(!read_only.reasons().is_empty());
            }
            OpenOutcome::Editable(document) => {
                prop_assert_eq!(document.original_bytes(), raw.as_slice());
                prop_assert_eq!(document.original_sha256(), digest.as_str());
                prop_assert!(document.validate().is_ok());
            }
        }
    }

    #[test]
    fn text_edits_round_trip_or_leave_every_part_unchanged(
        chars in proptest::collection::vec(any::<char>(), 0..48),
    ) {
        let text: String = chars.into_iter().collect();
        let fixture = Fixture::standard();
        let before_entries = fixture.entries.clone();
        let mut deck = admit(fixture.bytes())?;
        let before = deck.snapshot();
        match deck.set_paragraph_text(SlideId(256), ObjectId(2), 0, &text) {
            Ok(()) => {
                let snapshot = deck.snapshot();
                prop_assert_eq!(&snapshot.slides[0].shapes[0].paragraphs[0].text, &text);
                prop_assert_eq!(snapshot.slides[0].shapes[0].id, ObjectId(2));
                prop_assert_eq!(snapshot.slides[0].shapes[0].name.as_str(), "Title 1");
                let saved = save(&deck)?;
                let reopened = admit(saved)?;
                prop_assert_eq!(stable(reopened.snapshot()), stable(snapshot));
                prop_assert!(reopened.validate().is_ok());
            }
            Err(EditError::InvalidText(_)) => {
                prop_assert_eq!(deck.snapshot(), before);
                prop_assert_eq!(entries_of(&deck), before_entries);
                prop_assert!(deck.validate().is_ok());
            }
            Err(other) => return Err(TestCaseError::fail(format!("unexpected edit error: {other}"))),
        }
    }

    #[test]
    fn mixed_run_edits_round_trip_or_leave_every_part_unchanged(
        first in proptest::collection::vec(any::<char>(), 0..24),
        second in proptest::collection::vec(any::<char>(), 0..24),
    ) {
        let first: String = first.into_iter().collect();
        let second: String = second.into_iter().collect();
        let fixture = Fixture::placeholders();
        let before_entries = fixture.entries.clone();
        let mut deck = admit(fixture.bytes())?;
        let before = deck.snapshot();
        match deck.set_paragraph_runs(
            SlideId(256),
            ObjectId(3),
            1,
            &[first.as_str(), second.as_str()],
        ) {
            Ok(()) => {
                let snapshot = deck.snapshot();
                let paragraph = &snapshot.slides[0].shapes[1].paragraphs[1];
                let combined = format!("{first}{second}");
                prop_assert_eq!(paragraph.text.as_str(), combined.as_str());
                prop_assert_eq!(
                    &paragraph.run_texts,
                    &vec![first.clone(), second.clone()]
                );
                prop_assert_eq!(
                    snapshot.slides[0].shapes[1].placeholder,
                    Some(PlaceholderRef {
                        kind: Some(PlaceholderKind::Body),
                        idx: Some(1),
                    })
                );
                prop_assert_eq!(snapshot.slides[0].shapes[1].id, ObjectId(3));
                prop_assert_eq!(
                    snapshot.slides[0].shapes[1].name.as_str(),
                    "Content Placeholder 2"
                );
                let saved = save(&deck)?;
                let reopened = admit(saved)?;
                prop_assert_eq!(stable(reopened.snapshot()), stable(snapshot));
                prop_assert!(reopened.validate().is_ok());
            }
            Err(EditError::InvalidText(_)) => {
                prop_assert_eq!(deck.snapshot(), before);
                prop_assert_eq!(entries_of(&deck), before_entries);
                prop_assert!(deck.validate().is_ok());
            }
            Err(other) => {
                return Err(TestCaseError::fail(format!(
                    "unexpected run edit error: {other}"
                )))
            }
        }
    }

    #[test]
    fn random_edit_sequences_round_trip_and_undo_restores_every_revision(
        ops in proptest::collection::vec(op(), 0..12)
    ) {
        let fixture = Fixture::standard();
        let original_entries = fixture.entries.clone();
        let mut deck = admit(fixture.bytes())?;
        let initial_snapshot = stable(deck.snapshot());
        let mut expected_snapshots = vec![initial_snapshot.clone()];
        let mut expected_entries = vec![original_entries.clone()];

        for operation in ops {
            let snapshot = deck.snapshot();
            let slide_count = snapshot.slides.len();
            prop_assert!(slide_count > 0);
            let before_revision = deck.revision();
            match operation {
                Op::Add => {
                    deck.add_slide()
                        .map_err(|error| TestCaseError::fail(format!("add_slide: {error}")))?;
                }
                Op::Duplicate(selector) => {
                    let index = usize::from(selector) % slide_count;
                    let source = snapshot.slides[index].id;
                    deck.duplicate_slide(source)
                        .map_err(|error| TestCaseError::fail(format!("duplicate_slide: {error}")))?;
                }
                Op::Move { from, to } => {
                    let from = usize::from(from) % slide_count;
                    let to = usize::from(to) % slide_count;
                    deck.move_slide(from, to)
                        .map_err(|error| TestCaseError::fail(format!("move_slide: {error}")))?;
                }
                Op::Hide { slide: selector, hidden } => {
                    let index = usize::from(selector) % slide_count;
                    deck.set_slide_hidden(snapshot.slides[index].id, hidden)
                        .map_err(|error| TestCaseError::fail(format!("set_slide_hidden: {error}")))?;
                }
                Op::Text {
                    slide: slide_selector,
                    shape: shape_selector,
                    paragraph,
                    text,
                } => {
                    let slide_index = usize::from(slide_selector) % slide_count;
                    let slide = &snapshot.slides[slide_index];
                    if !slide.shapes.is_empty() {
                        let shape_index = usize::from(shape_selector) % slide.shapes.len();
                        let _ = deck.set_paragraph_text(
                            slide.id,
                            slide.shapes[shape_index].id,
                            usize::from(paragraph),
                            &text,
                        );
                    }
                }
            }
            prop_assert!(deck.validate().is_ok());
            if deck.revision() != before_revision {
                let saved = save(&deck)?;
                let reopened = admit(saved)?;
                prop_assert_eq!(stable(reopened.snapshot()), stable(deck.snapshot()));
                prop_assert!(reopened.validate().is_ok());
                expected_snapshots.push(stable(deck.snapshot()));
                expected_entries.push(entries_of(&deck));
            }
        }

        while deck.can_undo() {
            prop_assert!(deck.undo());
        }
        prop_assert_eq!(stable(deck.snapshot()), initial_snapshot.clone());
        prop_assert_eq!(entries_of(&deck), original_entries.clone());

        while deck.can_redo() {
            prop_assert!(deck.redo());
        }
        let final_snapshot = expected_snapshots
            .last()
            .cloned()
            .unwrap_or_else(|| initial_snapshot.clone());
        let final_entries = expected_entries
            .last()
            .cloned()
            .unwrap_or_else(|| original_entries.clone());
        prop_assert_eq!(stable(deck.snapshot()), final_snapshot);
        prop_assert_eq!(entries_of(&deck), final_entries);
        prop_assert!(deck.validate().is_ok());
    }

    #[test]
    fn slideshow_command_and_display_event_sequences_never_leak_notes(
        ops in proptest::collection::vec(slideshow_op(), 0..48)
    ) {
        let mut controller = SlideshowController::new(
            slideshow_deck(),
            FocusTarget::new("proptest-launcher"),
        );
        let mut sticky_conflicts: BTreeSet<DisplayId> = BTreeSet::new();
        let mut oracle_attached: BTreeSet<DisplayId> = BTreeSet::new();
        let mut oracle_primary: Option<DisplayId> = None;
        let mut oracle_ambiguous_event = false;
        let mut oracle_confirmation_required = false;
        let mut oracle_confirmed_presenter: Option<DisplayId> = None;
        let mut oracle_audience_displays: BTreeSet<DisplayId> = BTreeSet::new();
        for operation in ops {
            let was_presenting = controller.is_presenting();
            let is_display_event = matches!(
                operation,
                SlideshowOp::Attach { .. }
                    | SlideshowOp::Detach { .. }
                    | SlideshowOp::Swap { .. }
                    | SlideshowOp::Reconnect { .. }
            );
            let is_enter = matches!(operation, SlideshowOp::Enter);
            let attached_before = controller.display_topology().attached_displays();
            let primary_before = controller.display_topology().primary_display();
            let mut attach_display = None;
            let mut conflicting_attach = false;
            match &operation {
                SlideshowOp::Attach { display, primary }
                | SlideshowOp::Reconnect { display, primary } => {
                    let id = DisplayId(u64::from(*display));
                    attach_display = Some(id);
                    if attached_before.contains(&id) {
                        conflicting_attach = *primary != (primary_before == Some(id));
                    } else {
                        conflicting_attach = *primary && primary_before.is_some();
                    }
                }
                _ => {}
            }
            let transition: Option<SlideshowTransition> = match operation {
                SlideshowOp::Enter => controller.enter_fullscreen().ok(),
                SlideshowOp::Exit => controller.exit_fullscreen().ok(),
                SlideshowOp::Escape => controller
                    .handle_command(crate::KeyboardCommand::Escape)
                    .ok(),
                SlideshowOp::Cancel => controller.cancel().ok(),
                SlideshowOp::Next => controller.next_slide().ok(),
                SlideshowOp::Previous => controller.previous_slide().ok(),
                SlideshowOp::First => controller.first_slide().ok(),
                SlideshowOp::Last => controller.last_slide().ok(),
                SlideshowOp::Jump(index) => controller.jump_to(usize::from(index)).ok(),
                SlideshowOp::PauseTimer => controller.pause_timer().ok(),
                SlideshowOp::ResumeTimer => controller.resume_timer().ok(),
                SlideshowOp::ToggleTimer => controller.toggle_timer().ok(),
                SlideshowOp::ResetTimer => controller.reset_timer().ok(),
                SlideshowOp::Tick(millis) => {
                    Some(controller.tick(Duration::from_millis(millis)))
                }
                SlideshowOp::Attach { display, primary } => {
                    Some(controller.handle_display_event(DisplayEvent::DisplayAttached {
                        display: DisplayId(u64::from(display)),
                        primary,
                    }))
                }
                SlideshowOp::Detach { display } => {
                    Some(controller.handle_display_event(DisplayEvent::DisplayDetached {
                        display: DisplayId(u64::from(display)),
                    }))
                }
                SlideshowOp::Swap { display } => Some(controller.handle_display_event(
                    DisplayEvent::PrimaryDisplaySwapped {
                        new_primary: DisplayId(u64::from(display)),
                    },
                )),
                SlideshowOp::Reconnect { display, primary } => Some(
                    controller.handle_display_event(DisplayEvent::DisplayReconnected {
                        display: DisplayId(u64::from(display)),
                        primary,
                    }),
                ),
                SlideshowOp::Confirm { display } => controller
                    .confirm_presenter_display(DisplayId(u64::from(display)))
                    .ok(),
            };
            let Some(transition) = transition else {
                prop_assert!(!is_display_event);
                continue;
            };
            match &operation {
                SlideshowOp::Attach { display, primary }
                | SlideshowOp::Reconnect { display, primary } => {
                    let id = DisplayId(u64::from(*display));
                    let valid = if oracle_attached.insert(id) {
                        if *primary {
                            if oracle_primary.is_some() {
                                sticky_conflicts.insert(id);
                                false
                            } else {
                                oracle_primary = Some(id);
                                if was_presenting {
                                    let seen_attached_audience = oracle_audience_displays
                                        .iter()
                                        .any(|seen| oracle_attached.contains(seen));
                                    let needs_confirmation =
                                        oracle_audience_displays.contains(&id)
                                            || matches!(
                                                oracle_confirmed_presenter,
                                                Some(confirmed) if confirmed != id
                                            )
                                            || (oracle_confirmed_presenter.is_none()
                                                && seen_attached_audience);
                                    if needs_confirmation {
                                        oracle_confirmation_required = true;
                                    } else if oracle_confirmed_presenter.is_none() {
                                        oracle_audience_displays.insert(id);
                                    }
                                }
                                true
                            }
                        } else {
                            if was_presenting {
                                oracle_audience_displays.insert(id);
                            }
                            true
                        }
                    } else {
                        if *primary != (oracle_primary == Some(id)) {
                            sticky_conflicts.insert(id);
                        }
                        false
                    };
                    oracle_ambiguous_event = !valid;
                    if valid
                        && was_presenting
                        && oracle_attached.len() == 2
                        && oracle_primary.is_some()
                        && !oracle_confirmation_required
                        && oracle_confirmed_presenter != oracle_primary
                    {
                        oracle_confirmation_required = true;
                    }
                }
                SlideshowOp::Detach { display } => {
                    let id = DisplayId(u64::from(*display));
                    let valid = if oracle_attached.remove(&id) {
                        if oracle_primary == Some(id) {
                            oracle_primary = None;
                        }
                        sticky_conflicts.remove(&id);
                        if oracle_confirmed_presenter == Some(id) {
                            oracle_confirmed_presenter = None;
                        }
                        true
                    } else {
                        false
                    };
                    oracle_ambiguous_event = !valid;
                    if valid && oracle_attached.len() == 1 {
                        let sole = oracle_attached.iter().next().copied();
                        if sole.is_some()
                            && sole == oracle_primary
                            && oracle_confirmed_presenter == sole
                        {
                            oracle_confirmed_presenter = None;
                        }
                    }
                    if valid
                        && was_presenting
                        && oracle_attached.len() == 2
                        && oracle_primary.is_some()
                        && !oracle_confirmation_required
                        && oracle_confirmed_presenter != oracle_primary
                    {
                        oracle_confirmation_required = true;
                    }
                }
                SlideshowOp::Swap { display } => {
                    let id = DisplayId(u64::from(*display));
                    oracle_confirmation_required = true;
                    let valid = if oracle_attached.contains(&id) {
                        oracle_primary = Some(id);
                        sticky_conflicts.clear();
                        true
                    } else {
                        false
                    };
                    oracle_ambiguous_event = !valid;
                }
                SlideshowOp::Confirm { display } => {
                    let target = DisplayId(u64::from(*display));
                    oracle_primary = Some(target);
                    oracle_ambiguous_event = false;
                    sticky_conflicts.clear();
                    oracle_confirmation_required = false;
                    oracle_confirmed_presenter = if oracle_attached.len() == 2 {
                        Some(target)
                    } else {
                        None
                    };
                    for attached in oracle_attached.clone() {
                        if Some(attached) == oracle_confirmed_presenter {
                            oracle_audience_displays.remove(&attached);
                        } else {
                            oracle_audience_displays.insert(attached);
                        }
                    }
                }
                _ => {}
            }

            let now_presenting = controller.is_presenting();
            if is_enter && now_presenting {
                oracle_confirmed_presenter = if !oracle_confirmation_required
                    && !oracle_ambiguous_event
                    && sticky_conflicts.is_empty()
                    && oracle_attached.len() == 2
                {
                    oracle_primary
                } else {
                    None
                };
                oracle_audience_displays.clear();
                for attached in oracle_attached.clone() {
                    if Some(attached) != oracle_confirmed_presenter {
                        oracle_audience_displays.insert(attached);
                    }
                }
            } else if was_presenting && !now_presenting {
                oracle_confirmed_presenter = None;
                oracle_audience_displays.clear();
            } else if now_presenting {
                if let OutputLayout::SingleScreenAudienceOnly { audience } = &transition.layout {
                    if let Some(confirmed) = oracle_confirmed_presenter {
                        prop_assert_eq!(
                            confirmed,
                            audience.id(),
                            "single-screen output must stay on the confirmed primary display"
                        );
                    } else {
                        oracle_audience_displays.insert(audience.id());
                    }
                }
            }

            if let OutputLayout::DualScreen { presenter, audience } = &transition.layout {
                prop_assert_eq!(
                    oracle_confirmed_presenter,
                    Some(presenter.id()),
                    "dual-screen presenter must be the confirmed presenter display"
                );
                prop_assert!(
                    !oracle_audience_displays.contains(&presenter.id()),
                    "former audience display must not become the presenter without confirmation"
                );
                prop_assert_ne!(presenter.id(), audience.id());
            }

            for frame in &transition.audience_frames {
                let debug = format!("{frame:?}");
                prop_assert!(
                    !debug.contains(SLIDESHOW_CANARY),
                    "canary leaked into an audience frame: {}",
                    debug
                );
                prop_assert!(!debug.contains("SpeakerNotes"));
                if let AudienceContent::Slide(slide) = frame.content() {
                    let current = controller.current_index().ok_or_else(|| {
                        TestCaseError::fail("audience slide frame without current slide")
                    })?;
                    let expected = controller.deck().slide(current).ok_or_else(|| {
                        TestCaseError::fail("current slide index out of range")
                    })?;
                    prop_assert_eq!(
                        slide.index,
                        current,
                        "audience slide frame must show the current slide"
                    );
                    prop_assert_eq!(
                        slide.slide_id,
                        expected.id,
                        "audience slide identity must match the current slide"
                    );
                    prop_assert_eq!(
                        &slide.lines,
                        &expected.lines,
                        "audience lines must exactly match the current public slide lines"
                    );
                    for line in &slide.lines {
                        prop_assert!(!line.contains(SLIDESHOW_CANARY));
                    }
                }
            }

            match &transition.layout {
                OutputLayout::Inactive => {
                    prop_assert!(transition.audience_frames.iter().all(|frame| frame.is_blank()));
                    prop_assert!(transition.presenter_frames.is_empty());
                }
                OutputLayout::DualScreen {
                    presenter,
                    audience,
                } => {
                    prop_assert_ne!(presenter.id(), audience.id());
                    for frame in &transition.audience_frames {
                        if frame.slide().is_some() {
                            prop_assert_eq!(frame.destination().id(), audience.id());
                        }
                    }
                    for frame in &transition.presenter_frames {
                        let destination = frame.destination().id();
                        prop_assert_eq!(
                            oracle_confirmed_presenter,
                            Some(destination),
                            "unconfirmed presenter display received a presenter frame"
                        );
                        prop_assert!(
                            !oracle_audience_displays.contains(&destination),
                            "former audience display received a presenter frame without confirmation"
                        );
                        prop_assert_eq!(frame.destination().id(), presenter.id());
                        let presenter_debug = format!("{frame:?}");
                        prop_assert!(presenter_debug.contains(SLIDESHOW_CANARY));
                        if let Some(index) = transition.current_slide {
                            prop_assert_eq!(frame.current_slide().index, index);
                        }
                    }
                }
                OutputLayout::SingleScreenAudienceOnly { audience } => {
                    prop_assert!(transition.presenter_frames.is_empty());
                    for frame in &transition.audience_frames {
                        if frame.slide().is_some() {
                            prop_assert_eq!(frame.destination().id(), audience.id());
                        }
                    }
                }
                OutputLayout::Shielded { .. } => {
                    prop_assert!(transition.presenter_frames.is_empty());
                    prop_assert!(transition
                        .audience_frames
                        .iter()
                        .all(|frame| frame.is_blank()));
                }
            }

            if let OutputLayout::DualScreen { audience, .. } = &transition.layout {
                oracle_audience_displays.insert(audience.id());
            }

            if is_display_event && was_presenting {
                if let Some(first) = transition.audience_frames.first() {
                    prop_assert!(
                        first.is_blank(),
                        "display topology event must blank audience output first"
                    );
                }
                if matches!(&transition.layout, OutputLayout::Shielded { .. }) {
                    for display in controller.display_topology().attached_displays() {
                        prop_assert!(
                            transition.audience_frames.iter().any(|frame| {
                                frame.destination().id() == display && frame.is_blank()
                            }),
                            "shielded display event must blank every retained display"
                        );
                    }
                }
            }

            if let Some(display) = attach_display {
                prop_assert!(
                    controller.display_topology().is_attached(display),
                    "every attached/reconnected display must be retained"
                );
            }
            if conflicting_attach {
                prop_assert!(
                    controller.display_topology().is_ambiguous_event(),
                    "conflicting-primary attach/reconnect must stay ambiguous"
                );
            }
            if !sticky_conflicts.is_empty() {
                prop_assert!(
                    controller.display_topology().is_ambiguous_event(),
                    "primary conflict must remain sticky while conflicting display is attached"
                );
                prop_assert!(transition.presenter_frames.is_empty());
                if was_presenting && controller.is_presenting() {
                    let ambiguity_shielded = matches!(
                        &transition.layout,
                        OutputLayout::Shielded {
                            reason: ShieldReason::DisplayAmbiguity
                        }
                    );
                    prop_assert!(
                        ambiguity_shielded,
                        "sticky primary conflict must keep the layout shielded"
                    );
                }
            }
            if controller
                .display_topology()
                .is_presenter_confirmation_required()
            {
                prop_assert!(
                    transition.presenter_frames.is_empty(),
                    "unconfirmed presenter display must never receive a presenter frame"
                );
                if was_presenting
                    && controller.is_presenting()
                    && !controller.display_topology().is_ambiguous_event()
                {
                    let confirmation_shielded = matches!(
                        &transition.layout,
                        OutputLayout::Shielded {
                            reason: ShieldReason::PrimaryDisplaySwapped
                        }
                    );
                    prop_assert!(
                        confirmation_shielded,
                        "unconfirmed presenter display must keep the layout shielded"
                    );
                    prop_assert!(transition
                        .audience_frames
                        .iter()
                        .all(AudienceFrame::is_blank));
                }
            }

            if let Some(index) = controller.current_index() {
                prop_assert_eq!(controller.phase(), SlideshowPhase::Fullscreen);
                prop_assert!(now_presenting);
                let slide = controller
                    .deck()
                    .slide(index)
                    .ok_or_else(|| TestCaseError::fail("current slide index out of range"))?;
                prop_assert!(!slide.hidden, "current slide must never be hidden");
            } else if controller.phase() == SlideshowPhase::EndOfShow {
                prop_assert!(now_presenting);
                prop_assert!(transition.audience_frames.iter().all(AudienceFrame::is_blank));
                prop_assert!(transition.presenter_frames.is_empty());
            } else {
                prop_assert_eq!(controller.phase(), SlideshowPhase::Idle);
                prop_assert!(!now_presenting);
            }
        }
    }
}

mod fuzz_regressions {
    use super::*;

    #[test]
    fn next_after_last_keeps_presenting_until_another_advance() {
        let mut controller =
            SlideshowController::new(slideshow_deck(), FocusTarget::new("proptest-launcher"));
        controller.enter_fullscreen().unwrap();
        controller.last_slide().unwrap();
        controller.next_slide().unwrap();
        assert_eq!(controller.phase(), SlideshowPhase::EndOfShow);
        assert_eq!(controller.current_index(), None);
        assert!(controller.is_presenting());

        controller.next_slide().unwrap();
        assert_eq!(controller.phase(), SlideshowPhase::Idle);
        assert!(!controller.is_presenting());
    }
}
