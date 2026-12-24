//! Deterministic property suites for untrusted PPTX input and edit history.
//! Fixed seed, 256 cases, no failure-persistence files.
use proptest::prelude::*;
use proptest::test_runner::RngSeed;

use crate::tests::fixture::Fixture;
use crate::tests::{entries_of, sha256, stable};
use crate::{
    open, EditError, ObjectId, OpenOutcome, PlaceholderKind, PlaceholderRef, PresentationDocument,
    SlideId,
};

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

proptest! {
    #![proptest_config(config())]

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
}
