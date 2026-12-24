use std::collections::BTreeMap;

use crate::tests::fixture::Fixture;
use crate::tests::{editable, entries_of, stable, standard_deck};
use crate::{EditError, ObjectId, PresentationDocument, PresentationSnapshot, SlideId};

fn assert_round_trip(deck: &PresentationDocument) {
    assert!(deck.validate().is_ok(), "current state must validate");
    let reopened = editable(deck.to_bytes().expect("serialize"));
    assert_eq!(stable(reopened.snapshot()), stable(deck.snapshot()));
    assert!(reopened.validate().is_ok());
}

fn record(
    deck: &PresentationDocument,
    snapshots: &mut Vec<PresentationSnapshot>,
    entries: &mut Vec<BTreeMap<String, Vec<u8>>>,
) {
    snapshots.push(stable(deck.snapshot()));
    entries.push(entries_of(deck));
}

#[test]
fn undo_and_redo_restore_relationships_sections_and_exact_part_bytes() {
    let fixture = Fixture::standard();
    let original_entries = fixture.entries.clone();
    let mut deck = editable(fixture.bytes());

    let mut snapshots = Vec::new();
    let mut entry_snapshots = Vec::new();
    record(&deck, &mut snapshots, &mut entry_snapshots);

    deck.set_slide_hidden(SlideId(256), true).expect("hide");
    assert_round_trip(&deck);
    record(&deck, &mut snapshots, &mut entry_snapshots);

    let added = deck.add_slide().expect("add");
    assert_eq!(added, SlideId(260));
    assert_round_trip(&deck);
    record(&deck, &mut snapshots, &mut entry_snapshots);

    deck.set_paragraph_text(added, ObjectId(2), 0, "Added section slide")
        .expect("edit added slide");
    assert_round_trip(&deck);
    record(&deck, &mut snapshots, &mut entry_snapshots);

    let copy = deck.duplicate_slide(SlideId(257)).expect("duplicate");
    assert_eq!(copy, SlideId(261));
    assert_round_trip(&deck);
    record(&deck, &mut snapshots, &mut entry_snapshots);

    deck.set_paragraph_text(copy, ObjectId(2), 0, "Copied agenda")
        .expect("edit copy");
    assert_round_trip(&deck);
    record(&deck, &mut snapshots, &mut entry_snapshots);

    // Current order: [256, 257, 261, 258, 259, 260]; move added slide to 1.
    deck.move_slide(5, 1).expect("move across sections");
    let moved = deck.snapshot();
    let moved_ids: Vec<u32> = moved.slides.iter().map(|slide| slide.id.get()).collect();
    assert_eq!(moved_ids, vec![256, 260, 257, 261, 258, 259]);
    let section_ids: Vec<(String, Vec<u32>)> = moved
        .sections
        .iter()
        .map(|section| {
            (
                section.name.clone(),
                section.slide_ids.iter().map(|id| id.get()).collect(),
            )
        })
        .collect();
    assert_eq!(
        section_ids,
        vec![
            ("Opening".to_owned(), vec![256, 260, 257, 261]),
            ("Review".to_owned(), vec![258, 259]),
        ]
    );
    assert_round_trip(&deck);
    record(&deck, &mut snapshots, &mut entry_snapshots);

    deck.set_paragraph_text(SlideId(258), ObjectId(3), 0, "Plan: 1,250,000 EUR")
        .expect("edit original after move");
    assert_round_trip(&deck);
    record(&deck, &mut snapshots, &mut entry_snapshots);

    deck.set_slide_hidden(SlideId(258), true)
        .expect("hide after move");
    assert_round_trip(&deck);
    record(&deck, &mut snapshots, &mut entry_snapshots);

    let steps = 8usize;
    assert_eq!(deck.revision(), steps as u64);
    assert_eq!(snapshots.len(), steps + 1);

    for expected_index in (0..steps).rev() {
        assert!(deck.undo(), "undo to revision {expected_index}");
        assert_eq!(deck.revision(), expected_index as u64);
        assert_eq!(stable(deck.snapshot()), snapshots[expected_index]);
        assert_eq!(
            entries_of(&deck),
            entry_snapshots[expected_index],
            "undo to revision {expected_index} must restore every part byte"
        );
        assert!(deck.validate().is_ok());
    }
    assert!(!deck.can_undo());
    assert!(!deck.undo());
    assert_eq!(stable(deck.snapshot()), snapshots[0]);
    assert_eq!(entries_of(&deck), original_entries);
    assert!(!deck.original_bytes().is_empty());
    assert!(deck.validate().is_ok());

    for expected_index in 1..=steps {
        assert!(deck.redo(), "redo to revision {expected_index}");
        assert_eq!(deck.revision(), expected_index as u64);
        assert_eq!(stable(deck.snapshot()), snapshots[expected_index]);
        assert_eq!(
            entries_of(&deck),
            entry_snapshots[expected_index],
            "redo to revision {expected_index} must restore every part byte"
        );
        assert!(deck.validate().is_ok());
    }
    assert!(!deck.can_redo());
    assert!(!deck.redo());
    assert_eq!(stable(deck.snapshot()), snapshots[steps]);
    assert_eq!(entries_of(&deck), entry_snapshots[steps]);
}

#[test]
fn new_edit_after_undo_discards_redo_branch_but_failed_edit_keeps_it() {
    let mut deck = standard_deck();
    let added = deck.add_slide().expect("add");
    deck.set_paragraph_text(added, ObjectId(2), 0, "First branch")
        .expect("edit added slide");
    let first_branch_snapshot = stable(deck.snapshot());
    let first_branch_entries = entries_of(&deck);
    assert_eq!(deck.revision(), 2);

    assert!(deck.undo());
    assert_eq!(deck.revision(), 1);
    assert!(deck.can_redo());

    let failed = deck.set_paragraph_text(SlideId(999), ObjectId(2), 0, "x");
    assert_eq!(failed, Err(EditError::UnknownSlide(SlideId(999))));
    assert!(deck.can_redo(), "a failed edit must not truncate redo");
    assert_eq!(deck.revision(), 1);

    let copy = deck.duplicate_slide(SlideId(256)).expect("new branch edit");
    assert_eq!(copy, SlideId(261));
    assert!(
        !deck.can_redo(),
        "a new edit must discard the old redo branch"
    );
    assert!(!deck.redo());
    assert_eq!(deck.revision(), 2);
    let new_branch_snapshot = stable(deck.snapshot());
    assert_ne!(new_branch_snapshot, first_branch_snapshot);
    assert_ne!(entries_of(&deck), first_branch_entries);
    assert!(deck.validate().is_ok());

    assert!(deck.undo());
    assert_eq!(deck.revision(), 1);
    assert!(deck.redo());
    assert_eq!(stable(deck.snapshot()), new_branch_snapshot);
    assert_round_trip(&deck);
}

#[test]
fn no_op_edits_do_not_create_history_revisions() {
    let mut deck = standard_deck();
    assert!(deck.set_slide_hidden(SlideId(257), true).is_ok());
    assert_eq!(deck.revision(), 0);
    assert!(deck.set_slide_hidden(SlideId(256), false).is_ok());
    assert_eq!(deck.revision(), 0);
    assert!(deck.move_slide(1, 1).is_ok());
    assert_eq!(deck.revision(), 0);

    deck.set_paragraph_text(SlideId(256), ObjectId(2), 0, "Same text")
        .expect("first text edit");
    assert_eq!(deck.revision(), 1);
    deck.set_paragraph_text(SlideId(256), ObjectId(2), 0, "Same text")
        .expect("identical text edit is a no-op");
    assert_eq!(deck.revision(), 1);

    deck.set_slide_hidden(SlideId(256), true).expect("hide");
    assert_eq!(deck.revision(), 2);
    deck.set_slide_hidden(SlideId(256), true)
        .expect("identical hide is a no-op");
    assert_eq!(deck.revision(), 2);
    assert!(deck.validate().is_ok());
    assert_round_trip(&deck);
}
