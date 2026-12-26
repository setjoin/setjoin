#![forbid(unsafe_code)]

use setjoin_presentation_format::review::{ReviewError::*, *};
use setjoin_presentation_format::{ObjectId, SlideId};
use sha2::{Digest, Sha256};

const DATE: &str = "2024-06-15";
const OWNER: Member<'_> = Member {
    actor: "Ada",
    role: Role::Owner,
};
const EDITOR: Member<'_> = Member {
    actor: "Bo",
    role: Role::Editor,
};
const READER: Member<'_> = Member {
    actor: "Cy",
    role: Role::ReadOnly,
};
const REMOVED: Member<'_> = Member {
    actor: "Dee",
    role: Role::Removed {
        revoked_at_revision: 10,
    },
};

fn slide(id: u32, text: &str) -> ReviewSlide {
    ReviewSlide {
        id: SlideId(id),
        hidden: false,
        shapes: vec![ReviewShape {
            id: ObjectId(2),
            text: text.into(),
        }],
    }
}

fn anchor(id: u32) -> Anchor {
    Anchor {
        slide: SlideId(id),
        object: Some(ObjectId(2)),
        position: Some((0, 10000)),
    }
}

fn deck(revision: u64) -> DeckVersion {
    DeckVersion::new(
        OWNER,
        revision,
        vec![slide(1, "Draft"), slide(2, "Appendix")],
    )
    .unwrap()
}

fn bytes(deck: &DeckVersion) -> Vec<u8> {
    deck.export(READER).unwrap()
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[test]
fn reopen_preserves_authorship_edits_threads_anchors_and_resolution() {
    let mut a = deck(1);
    a.add_comment(EDITOR, 7, anchor(1), "  你好\n<&>  ", DATE)
        .unwrap();
    let first = a.reply(OWNER, 7, 0, "First", DATE).unwrap();
    assert_eq!(first, 1);
    assert_eq!(a.reply(EDITOR, 7, first, "Nested", DATE), Ok(2));
    a.reply(OWNER, 7, 0, "Sibling", DATE).unwrap();
    a.edit_comment(EDITOR, 7, first, "Revised", "2024-06-16")
        .unwrap();
    a.resolve(OWNER, 7, "2024-06-17").unwrap();
    let whole = Anchor {
        slide: SlideId(2),
        object: None,
        position: None,
    };
    a.add_comment(OWNER, 1, whole, "Whole slide", DATE).unwrap();
    a.edit_slide_text(EDITOR, SlideId(1), ObjectId(2), "Final")
        .unwrap();
    let raw = bytes(&a);
    let reopened = DeckVersion::reopen(READER, 9, &raw).unwrap();
    assert_eq!(bytes(&reopened), raw);
    let view = reopened.read(READER).unwrap();
    assert_eq!(view, a.read(EDITOR).unwrap());
    assert_eq!(view.slides[0].shapes[0].text, "Final");
    assert_eq!(view.threads[&1].anchor, whole);
    let thread = &view.threads[&7];
    assert_eq!(thread.anchor, anchor(1));
    assert_eq!(
        thread.resolved_by,
        Some(Stamp {
            actor: "Ada".into(),
            date: "2024-06-17".into()
        })
    );
    let m = &thread.messages;
    assert_eq!(
        m.iter().map(|c| c.parent).collect::<Vec<_>>(),
        [None, Some(0), Some(1), Some(0)]
    );
    assert_eq!(m[0].text, "  你好\n<&>  ");
    assert_eq!(m[0].author.actor, "Bo");
    assert_eq!(m[1].text, "Revised");
    assert_eq!(
        m[1].author,
        Stamp {
            actor: "Ada".into(),
            date: DATE.into()
        }
    );
    assert_eq!(
        m[1].edited,
        Some(Stamp {
            actor: "Bo".into(),
            date: "2024-06-16".into()
        })
    );
}

#[test]
fn every_write_is_denied_even_on_old_revisions_and_invalid_requests() {
    for revision in [8, 9, 10] {
        let mut a = deck(revision);
        a.add_comment(OWNER, 1, anchor(1), "Note", DATE).unwrap();
        let before = bytes(&a);
        for member in [
            READER,
            REMOVED,
            Member {
                actor: " ",
                ..EDITOR
            },
            Member {
                actor: "bad\nname",
                ..OWNER
            },
        ] {
            assert_eq!(DeckVersion::new(member, 0, vec![]).err(), Some(Denied));
            assert_eq!(
                a.add_comment(member, 2, anchor(1), "Note", DATE),
                Err(Denied)
            );
            assert_eq!(a.reply(member, 1, 0, "Reply", DATE), Err(Denied));
            assert_eq!(a.edit_comment(member, 1, 0, "Edit", DATE), Err(Denied));
            assert_eq!(a.resolve(member, 1, DATE), Err(Denied));
            assert_eq!(
                a.edit_slide_text(member, SlideId(1), ObjectId(2), "Edit"),
                Err(Denied)
            );
            assert_eq!(a.reply(member, 99, 999, "", ""), Err(Denied));
            for choice in [
                Selection::Whole(Source::A),
                Selection::Whole(Source::B),
                Selection::Slides(vec![]),
            ] {
                assert_eq!(
                    select_copy(member, &a, &a, choice, DATE).err(),
                    Some(Denied)
                );
            }
            assert_eq!(bytes(&a), before);
        }
    }
}

#[test]
fn removal_cutoff_checks_both_inputs_before_returning_any_content() {
    let old = deck(9);
    let mut live = deck(8);
    live.add_comment(OWNER, 1, anchor(1), "Earlier", DATE)
        .unwrap();
    let earlier = live.export(REMOVED).unwrap();
    assert_eq!(live.read(REMOVED).unwrap().revision, 9);
    assert!(DeckVersion::reopen(REMOVED, 9, &earlier).is_ok());
    assert!(compare_versions(REMOVED, &old, &live).is_ok());
    assert!(compare_versions(REMOVED, &live, &old).is_ok());
    live.edit_slide_text(EDITOR, SlideId(1), ObjectId(2), "SLIDE-CANARY")
        .unwrap();
    for revision in [10, 11] {
        if revision == 11 {
            live.reply(EDITOR, 1, 0, "COMMENT-CANARY", DATE).unwrap();
        }
        let raw = bytes(&live);
        assert_eq!(live.read(READER).unwrap().revision, revision);
        assert!(compare_versions(READER, &old, &live).is_ok());
        assert_eq!(live.read(REMOVED), Err(Denied));
        assert_eq!(live.export(REMOVED), Err(Denied));
        assert_eq!(
            DeckVersion::reopen(REMOVED, revision, b"bad").err(),
            Some(Denied)
        );
        assert_eq!(
            DeckVersion::reopen(REMOVED, revision, &raw).err(),
            Some(Denied)
        );
        assert_eq!(DeckVersion::reopen(REMOVED, 9, &raw).err(), Some(Denied));
        assert_eq!(DeckVersion::reopen(OWNER, 9, &raw).err(), Some(Denied));
        for (left, right) in [(&live, &old), (&old, &live), (&live, &live)] {
            let result = compare_versions(REMOVED, left, right);
            assert_eq!(result, Err(Denied));
            assert_eq!(format!("{result:?}"), "Err(Denied)");
        }
    }
    assert_eq!(
        deck(0).read(Member {
            actor: "Dee",
            role: Role::Removed {
                revoked_at_revision: 0
            }
        }),
        Err(Denied)
    );
}

fn revisions() -> (DeckVersion, DeckVersion) {
    let mut first = slide(1, "A");
    first.shapes.push(ReviewShape {
        id: ObjectId(3),
        text: "Removed".into(),
    });
    let mut changed = slide(1, "B");
    changed.shapes.push(ReviewShape {
        id: ObjectId(4),
        text: "Added".into(),
    });
    let mut a =
        DeckVersion::new(OWNER, 1, vec![first, slide(2, "Shared"), slide(3, "Old")]).unwrap();
    let mut b = DeckVersion::new(
        EDITOR,
        5,
        vec![slide(2, "Shared"), changed, slide(4, "New")],
    )
    .unwrap();
    for d in [&mut a, &mut b] {
        d.add_comment(OWNER, 1, anchor(1), "Proposal", DATE)
            .unwrap();
        d.add_comment(EDITOR, 2, anchor(2), "Same", DATE).unwrap();
    }
    a.add_comment(EDITOR, 3, anchor(3), "Drop", DATE).unwrap();
    b.add_comment(EDITOR, 4, anchor(4), "Keep", DATE).unwrap();
    b.reply(EDITOR, 1, 0, "Agree", DATE).unwrap();
    b.resolve(OWNER, 1, DATE).unwrap();
    (a, b)
}

#[test]
fn comparison_distinguishes_movement_content_and_discussion() {
    let (a, b) = revisions();
    assert_eq!(
        compare_versions(EDITOR, &a, &a).unwrap(),
        VersionDiff::default()
    );
    let diff = compare_versions(READER, &a, &b).unwrap();
    assert_eq!(
        diff.slides,
        [
            (SlideId(1), Change::Modified),
            (SlideId(3), Change::Removed),
            (SlideId(4), Change::Added)
        ]
        .into()
    );
    assert_eq!(
        diff.reordered,
        [
            Reorder {
                slide: SlideId(1),
                from: 0,
                to: 1
            },
            Reorder {
                slide: SlideId(2),
                from: 1,
                to: 0
            }
        ]
    );
    assert_eq!(
        diff.threads,
        [
            (1, Change::Modified),
            (3, Change::Removed),
            (4, Change::Added)
        ]
        .into()
    );
    assert_eq!(
        diff.shapes,
        [
            (1, 2, Some("A"), Some("B")),
            (1, 3, Some("Removed"), None),
            (1, 4, None, Some("Added")),
            (3, 2, Some("Old"), None),
            (4, 2, None, Some("New"))
        ]
        .map(|(slide, object, before, after)| ShapeDiff {
            slide: SlideId(slide),
            object: ObjectId(object),
            before,
            after,
        })
    );
}

#[test]
fn thread_only_changes_and_cross_slide_object_ids() {
    let mut second = slide(2, "Second");
    second.shapes[0].id = ObjectId(3);
    let mut a = DeckVersion::new(OWNER, 1, vec![slide(1, "First"), second]).unwrap();
    assert_eq!(
        a.add_comment(EDITOR, 1, anchor(2), "Wrong slide", DATE),
        Err(InvalidAnchor)
    );
    a.add_comment(OWNER, 1, anchor(1), "Root", DATE).unwrap();
    let mut b = DeckVersion::reopen(EDITOR, 2, &bytes(&a)).unwrap();
    b.resolve(EDITOR, 1, DATE).unwrap();
    let diff = compare_versions(READER, &a, &b).unwrap();
    assert_eq!(
        diff,
        VersionDiff {
            threads: [(1, Change::Modified)].into(),
            ..VersionDiff::default()
        }
    );
}

#[test]
fn deterministic_copy_receipts_bind_exact_bytes_and_ordered_choices() {
    let (a, b) = revisions();
    let originals = (bytes(&a), bytes(&b));
    for selection in [
        Selection::Whole(Source::A),
        Selection::Whole(Source::B),
        Selection::Slides(vec![(SlideId(4), Source::B), (SlideId(1), Source::A)]),
    ] {
        let choose = || select_copy(EDITOR, &a, &b, selection.clone(), DATE).unwrap();
        let (mut copy, receipt) = choose();
        let (repeat, again) = choose();
        assert_eq!(receipt, again);
        assert_eq!(bytes(&copy), bytes(&repeat));
        assert_eq!(receipt.a_sha256, digest(&originals.0));
        assert_eq!(receipt.b_sha256, digest(&originals.1));
        assert_eq!(receipt.copy_sha256, digest(&bytes(&copy)));
        assert_eq!(receipt.selection, selection);
        assert_eq!(
            receipt.selected_by,
            Stamp {
                actor: "Bo".into(),
                date: DATE.into()
            }
        );
        assert_eq!(receipt.revision, 11);
        let view = copy.read(READER).unwrap();
        assert_eq!(view.revision, 11);
        assert!(DeckVersion::reopen(READER, 11, &bytes(&copy)).is_ok());
        match selection {
            Selection::Whole(source) => {
                let chosen = if source == Source::A { &a } else { &b };
                assert_eq!(
                    compare_versions(OWNER, chosen, &copy).unwrap(),
                    VersionDiff::default()
                );
            }
            Selection::Slides(_) => {
                assert_eq!(
                    view.slides,
                    [
                        b.read(OWNER).unwrap().slides[2].clone(),
                        a.read(OWNER).unwrap().slides[0].clone()
                    ]
                );
                assert_eq!(view.threads.len(), 2);
                assert_eq!(view.threads[&1], a.read(OWNER).unwrap().threads[&1]);
                assert_eq!(view.threads[&4], b.read(OWNER).unwrap().threads[&4]);
            }
        }
        copy.edit_slide_text(OWNER, SlideId(1), ObjectId(2), "Local")
            .unwrap();
        assert_ne!(digest(&bytes(&copy)), receipt.copy_sha256);
        assert_eq!(bytes(&a), originals.0);
        assert_eq!(bytes(&b), originals.1);
    }
}

#[test]
fn invalid_merge_and_revision_exhaustion_are_atomic() {
    let mut a = deck(3);
    let mut b = deck(2);
    a.add_comment(OWNER, 1, anchor(1), "A", DATE).unwrap();
    b.add_comment(EDITOR, 1, anchor(2), "B", DATE).unwrap();
    let before = (bytes(&a), bytes(&b));
    let first = (SlideId(1), Source::A);
    for (picks, error) in [
        (vec![], InvalidSlide),
        (vec![first, (SlideId(1), Source::B)], InvalidSlide),
        (vec![(SlideId(3), Source::B)], InvalidSlide),
        (vec![first, (SlideId(2), Source::B)], InvalidThread),
        (vec![first; MAX_SLIDES + 1], Limit),
    ] {
        assert_eq!(
            select_copy(OWNER, &a, &b, Selection::Slides(picks), DATE).err(),
            Some(error)
        );
    }
    assert_eq!((bytes(&a), bytes(&b)), before);
    let mut full = deck(u64::MAX);
    let original = bytes(&full);
    assert_eq!(
        full.add_comment(OWNER, 1, anchor(1), "A", DATE),
        Err(RevisionOverflow)
    );
    assert_eq!(
        select_copy(OWNER, &full, &b, Selection::Whole(Source::B), DATE).err(),
        Some(RevisionOverflow)
    );
    assert_eq!(bytes(&full), original);
}

#[test]
fn slide_and_shape_limits_apply_before_edits() {
    let build = |slides| DeckVersion::new(OWNER, 0, slides).err();
    assert_eq!(build(vec![slide(0, "")]), Some(InvalidSlide));
    assert_eq!(build(vec![slide(1, ""); MAX_SLIDES + 1]), Some(Limit));
    let mut bad = slide(1, "");
    bad.shapes[0].id = ObjectId(1);
    assert_eq!(build(vec![bad]), Some(InvalidShape));
    let mut duplicate = slide(1, "");
    duplicate.shapes.push(duplicate.shapes[0].clone());
    assert_eq!(build(vec![duplicate.clone()]), Some(InvalidShape));
    duplicate
        .shapes
        .resize(MAX_SHAPES + 1, duplicate.shapes[0].clone());
    assert_eq!(build(vec![duplicate]), Some(Limit));
    let long = "é".repeat(MAX_TEXT_BYTES / 2 + 1);
    assert_eq!(build(vec![slide(1, &long)]), Some(Limit));
    let mut a = deck(1);
    let initial = bytes(&a);
    assert_eq!(
        a.edit_slide_text(EDITOR, SlideId(1), ObjectId(2), &long),
        Err(Limit)
    );
    assert_eq!(
        a.edit_slide_text(EDITOR, SlideId(3), ObjectId(2), ""),
        Err(InvalidSlide)
    );
    assert_eq!(
        a.edit_slide_text(EDITOR, SlideId(1), ObjectId(9), ""),
        Err(InvalidShape)
    );
    assert_eq!(bytes(&a), initial);
}

#[test]
fn bad_anchors_ids_dates_and_messages_leave_no_partial_edits() {
    let mut a = deck(1);
    a.add_comment(OWNER, 1, anchor(1), "Root", "2024-02-29")
        .unwrap();
    let before = bytes(&a);
    for target in [
        anchor(3),
        Anchor {
            object: Some(ObjectId(3)),
            ..anchor(1)
        },
        Anchor {
            position: Some((10001, 0)),
            ..anchor(1)
        },
        Anchor {
            position: Some((0, 10001)),
            ..anchor(1)
        },
    ] {
        assert_eq!(
            a.add_comment(OWNER, 2, target, "Text", DATE),
            Err(InvalidAnchor)
        );
    }
    for id in [0, 1] {
        assert_eq!(
            a.add_comment(OWNER, id, anchor(1), "Text", DATE),
            Err(InvalidThread)
        );
    }
    for date in [
        "",
        "202x-01-01",
        "2024-13-01",
        "2024-04-31",
        "2023-02-29",
        "0000-01-01",
    ] {
        assert_eq!(
            a.edit_comment(EDITOR, 1, 0, "Changed", date),
            Err(InvalidDate)
        );
    }
    let long = "x".repeat(MAX_AUTHOR_BYTES + 1);
    assert_eq!(
        a.resolve(
            Member {
                actor: &long,
                ..EDITOR
            },
            1,
            DATE
        ),
        Err(Denied)
    );
    assert_eq!(a.edit_comment(OWNER, 1, 1, "X", DATE), Err(InvalidMessage));
    assert_eq!(a.reply(EDITOR, 1, 1, "X", DATE), Err(InvalidMessage));
    assert_eq!(a.resolve(EDITOR, 2, DATE), Err(InvalidThread));
    for (text, error) in [
        (" ".into(), InvalidMessage),
        ("é".repeat(MAX_TEXT_BYTES / 2 + 1), Limit),
    ] {
        assert_eq!(a.reply(EDITOR, 1, 0, &text, DATE), Err(error));
        assert_eq!(a.add_comment(OWNER, 2, anchor(1), &text, DATE), Err(error));
        assert_eq!(a.edit_comment(OWNER, 1, 0, &text, DATE), Err(error));
    }
    assert_eq!(bytes(&a), before);
}

#[test]
fn exact_limits_round_trip_but_overflow_is_atomic() {
    let mut a = deck(0);
    let text = "é".repeat(MAX_TEXT_BYTES / 2);
    for id in 1..=MAX_THREADS {
        a.add_comment(EDITOR, id as u32, anchor(1), &text, DATE)
            .unwrap();
    }
    for index in 0..MAX_DEPTH {
        assert_eq!(a.reply(OWNER, 1, index, "Nested", DATE), Ok(index + 1));
    }
    let before = bytes(&a);
    assert_eq!(a.reply(EDITOR, 1, MAX_DEPTH, "Too deep", DATE), Err(Limit));
    assert_eq!(bytes(&a), before);
    for _ in MAX_DEPTH..MAX_REPLIES {
        a.reply(OWNER, 1, 0, &text, DATE).unwrap();
    }
    let full = bytes(&a);
    assert_eq!(a.reply(OWNER, 1, 0, "Full", DATE), Err(Limit));
    assert_eq!(
        a.add_comment(OWNER, 999, anchor(2), "Full", DATE),
        Err(Limit)
    );
    assert_eq!(bytes(&a), full);
    let reopened = DeckVersion::reopen(READER, (MAX_THREADS + MAX_REPLIES) as u64, &full).unwrap();
    assert_eq!(bytes(&reopened), full);
}

#[test]
fn decoder_rejects_truncation_noncanonical_flags_lengths_links_and_anchors() {
    let mut a = DeckVersion::new(OWNER, 0, vec![slide(1, "A")]).unwrap();
    let target = Anchor {
        position: None,
        ..anchor(1)
    };
    a.add_comment(OWNER, 1, target, "Root", DATE).unwrap();
    a.reply(EDITOR, 1, 0, "Reply", DATE).unwrap();
    let raw = bytes(&a);
    let reject = |data: &[u8]| DeckVersion::reopen(READER, 2, data).err();
    for n in 0..raw.len() {
        assert!(reject(&raw[..n]).is_some(), "prefix {n}");
    }
    assert_eq!(reject(&vec![0; MAX_SNAPSHOT_BYTES + 1]), Some(Limit));
    let mut extra = raw.clone();
    extra.push(0);
    assert_eq!(reject(&extra), Some(InvalidSnapshot));
    // SJR1, revision, slide count, slide ID, hidden, shape count, object ID,
    // text length, "A", thread count, key, slide ID, object ID, two flags,
    // message count, then each parent index and author/edit/text fields.
    for (offset, value, error) in [
        (0, 0, InvalidSnapshot),
        (12, 255, Limit),
        (20, 2, InvalidSnapshot),
        (33, 255, InvalidSnapshot),
        (38, 0, InvalidThread),
        (42, 2, InvalidAnchor),
        (46, 3, InvalidAnchor),
        (52, 0, InvalidThread),
        (56, 1, InvalidMessage),
        (90, 0, InvalidMessage),
        (90, 2, InvalidMessage),
    ] {
        let mut corrupted = raw.clone();
        corrupted[offset] = value;
        assert_eq!(reject(&corrupted), Some(error), "offset {offset}");
    }
}
