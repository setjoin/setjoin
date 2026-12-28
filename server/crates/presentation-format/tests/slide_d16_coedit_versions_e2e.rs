//! D16 (#1146) review handoffs through the in-memory snapshot format.

use setjoin_presentation_format::review::{
    compare_versions, select_copy, Anchor, Change, DeckVersion, Member, Reorder, ReviewError,
    ReviewShape, ReviewSlide, Role, Selection, ShapeDiff, Source, Stamp, VersionDiff,
};
use setjoin_presentation_format::{ObjectId, SlideId};
use sha2::{Digest, Sha256};

const OWNER: Member<'_> = Member {
    actor: "Lin",
    role: Role::Owner,
};
const EDITOR: Member<'_> = Member {
    actor: "Sam",
    role: Role::Editor,
};
const READER: Member<'_> = Member {
    actor: "Jo",
    role: Role::ReadOnly,
};
const PLAN: SlideId = SlideId(310);
const COST: SlideId = SlideId(256);
const TITLE: ObjectId = ObjectId(2);
const DATE: &str = "2026-04-10";

fn slide(id: SlideId, title: &str) -> ReviewSlide {
    ReviewSlide {
        id,
        hidden: false,
        shapes: vec![ReviewShape {
            id: TITLE,
            text: title.into(),
        }],
    }
}

fn anchor(slide: SlideId) -> Anchor {
    Anchor {
        slide,
        object: Some(TITLE),
        position: Some((3200, 850)),
    }
}

fn draft() -> DeckVersion {
    DeckVersion::new(OWNER, 10, vec![slide(PLAN, "Plan"), slide(COST, "Cost")]).unwrap()
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[test]
fn successive_handoffs_keep_reply_links_and_separate_discussion_from_slide_edits() {
    let mut proposal = draft();
    proposal
        .add_comment(OWNER, 7, anchor(COST), "Which currency?", DATE)
        .unwrap();
    let initial = proposal.export(OWNER).unwrap();
    let mut response = DeckVersion::reopen(EDITOR, 11, &initial).unwrap();
    assert_eq!(
        response.reply(EDITOR, 7, 1, "Missing parent", DATE),
        Err(ReviewError::InvalidMessage)
    );
    assert_eq!(response.export(EDITOR).unwrap(), initial);

    let reply = response.reply(EDITOR, 7, 0, "Euros", DATE).unwrap();
    assert_eq!(reply, 1);
    let answered = response.export(EDITOR).unwrap();
    let mut revision = DeckVersion::reopen(OWNER, 12, &answered).unwrap();
    revision
        .edit_comment(OWNER, 7, reply, "EUR", "2026-04-11")
        .unwrap();
    assert_eq!(
        revision.reply(OWNER, 7, reply, "Use that in the title", "2026-04-11"),
        Ok(2)
    );
    assert_eq!(
        compare_versions(READER, &proposal, &revision).unwrap(),
        VersionDiff {
            threads: [(7, Change::Modified)].into(),
            ..VersionDiff::default()
        }
    );

    let mut final_deck = DeckVersion::reopen(EDITOR, 14, &revision.export(OWNER).unwrap()).unwrap();
    final_deck
        .edit_slide_text(EDITOR, COST, TITLE, "Cost (EUR)")
        .unwrap();
    final_deck.resolve(EDITOR, 7, "2026-04-12").unwrap();
    let published = final_deck.export(EDITOR).unwrap();
    let reopened = DeckVersion::reopen(READER, 16, &published).unwrap();
    let view = reopened.read(READER).unwrap();
    assert_eq!(
        view.slides,
        [slide(PLAN, "Plan"), slide(COST, "Cost (EUR)")]
    );
    assert_eq!(view.threads.len(), 1);
    let thread = &view.threads[&7];
    assert_eq!(thread.anchor, anchor(COST));
    let [root, answer, follow_up] = thread.messages.as_slice() else {
        panic!("expected the question, answer and follow-up");
    };
    assert_eq!(root, &proposal.read(OWNER).unwrap().threads[&7].messages[0]);
    assert_eq!(answer.parent, Some(0));
    assert_eq!(answer.author.actor, EDITOR.actor);
    assert_eq!(answer.author.date, DATE);
    assert_eq!(answer.text, "EUR");
    assert_eq!(
        answer.edited,
        Some(Stamp {
            actor: OWNER.actor.into(),
            date: "2026-04-11".into(),
        })
    );
    assert_eq!(follow_up.parent, Some(reply));
    assert_eq!(follow_up.text, "Use that in the title");
    assert_eq!(
        thread.resolved_by,
        Some(Stamp {
            actor: EDITOR.actor.into(),
            date: "2026-04-12".into(),
        })
    );
    assert_eq!(reopened.export(READER).unwrap(), published);
    assert_eq!(response.export(EDITOR).unwrap(), answered);
}

#[test]
fn equal_revision_branches_handoff_the_chosen_text_and_discussion_together() {
    let mut base = draft();
    base.add_comment(OWNER, 7, anchor(PLAN), "When?", DATE)
        .unwrap();
    let shared = base.export(OWNER).unwrap();
    let mut a = DeckVersion::reopen(OWNER, 11, &shared).unwrap();
    let mut b = DeckVersion::reopen(EDITOR, 11, &shared).unwrap();
    a.edit_slide_text(OWNER, PLAN, TITLE, "May launch").unwrap();
    a.reply(OWNER, 7, 0, "May", DATE).unwrap();
    a.add_comment(OWNER, 8, anchor(COST), "Estimate", DATE)
        .unwrap();
    b.edit_slide_text(EDITOR, COST, TITLE, "Fixed cost")
        .unwrap();
    b.reply(EDITOR, 7, 0, "June", DATE).unwrap();
    b.add_comment(EDITOR, 8, anchor(COST), "Confirmed", DATE)
        .unwrap();
    let left = a.export(OWNER).unwrap();
    let right = b.export(EDITOR).unwrap();
    assert_eq!(a.read(READER).unwrap().revision, 14);
    assert_eq!(b.read(READER).unwrap().revision, 14);
    let branches = compare_versions(READER, &a, &b).unwrap();
    assert_eq!(
        branches.threads,
        [(7, Change::Modified), (8, Change::Modified)].into()
    );
    assert_eq!(
        branches.shapes,
        [
            ShapeDiff {
                slide: PLAN,
                object: TITLE,
                before: Some("May launch"),
                after: Some("Plan"),
            },
            ShapeDiff {
                slide: COST,
                object: TITLE,
                before: Some("Cost"),
                after: Some("Fixed cost"),
            },
        ]
    );

    // Both branches use the same thread IDs. Only the chosen slide's history travels.
    let picks = Selection::Slides(vec![(COST, Source::B), (PLAN, Source::A)]);
    let (copy, receipt) = select_copy(OWNER, &a, &b, picks.clone(), DATE).unwrap();
    let bytes = copy.export(OWNER).unwrap();
    assert_eq!(receipt.revision, 15);
    assert_eq!(receipt.selection, picks);
    assert_eq!(receipt.selected_by.actor, OWNER.actor);
    assert_eq!(receipt.selected_by.date, DATE);
    assert_eq!(receipt.a_sha256, digest(&left));
    assert_eq!(receipt.b_sha256, digest(&right));
    assert_eq!(receipt.copy_sha256, digest(&bytes));

    let mut next = DeckVersion::reopen(EDITOR, 15, &bytes).unwrap();
    let view = next.read(READER).unwrap();
    assert_eq!(
        view.slides,
        [slide(COST, "Fixed cost"), slide(PLAN, "May launch")]
    );
    assert_eq!(view.threads.len(), 2);
    assert_eq!(view.threads[&7], a.read(READER).unwrap().threads[&7]);
    assert_eq!(view.threads[&8], b.read(READER).unwrap().threads[&8]);
    assert_eq!(
        compare_versions(READER, &a, &next).unwrap(),
        VersionDiff {
            slides: [(COST, Change::Modified)].into(),
            reordered: vec![
                Reorder {
                    slide: PLAN,
                    from: 0,
                    to: 1
                },
                Reorder {
                    slide: COST,
                    from: 1,
                    to: 0
                },
            ],
            shapes: vec![ShapeDiff {
                slide: COST,
                object: TITLE,
                before: Some("Cost"),
                after: Some("Fixed cost"),
            }],
            threads: [(8, Change::Modified)].into(),
        }
    );
    next.resolve(EDITOR, 7, "2026-04-11").unwrap();
    assert_eq!(next.read(READER).unwrap().revision, 16);
    assert_ne!(digest(&next.export(EDITOR).unwrap()), receipt.copy_sha256);
    assert_eq!(copy.export(READER).unwrap(), bytes);
    assert_eq!(a.export(OWNER).unwrap(), left);
    assert_eq!(b.export(EDITOR).unwrap(), right);
}

#[test]
fn conflicting_thread_ids_allow_whole_version_recovery_with_fresh_access_checks() {
    let mut a = draft();
    let mut b = draft();
    a.add_comment(OWNER, 5, anchor(PLAN), "Keep this plan", DATE)
        .unwrap();
    b.add_comment(EDITOR, 5, anchor(COST), "Update cost", DATE)
        .unwrap();
    b.edit_slide_text(EDITOR, COST, TITLE, "New cost").unwrap();
    let left = a.export(OWNER).unwrap();
    let right = b.export(EDITOR).unwrap();
    let picks = Selection::Slides(vec![(PLAN, Source::A), (COST, Source::B)]);
    assert_eq!(
        select_copy(OWNER, &a, &b, picks, DATE).err(),
        Some(ReviewError::InvalidThread)
    );
    assert_eq!(a.export(OWNER).unwrap(), left);
    assert_eq!(b.export(EDITOR).unwrap(), right);

    let choice = Selection::Whole(Source::A);
    assert_eq!(
        select_copy(READER, &a, &b, choice.clone(), DATE).err(),
        Some(ReviewError::Denied)
    );
    let (copy, receipt) = select_copy(OWNER, &a, &b, choice, DATE).unwrap();
    assert_eq!(receipt.revision, 13);
    let saved = copy.export(READER).unwrap();
    assert_eq!(
        DeckVersion::reopen(READER, 13, &left).err(),
        Some(ReviewError::Denied)
    );
    let recovered = DeckVersion::reopen(READER, 13, &saved).unwrap();
    let view = recovered.read(READER).unwrap();
    assert_eq!(view.slides, [slide(PLAN, "Plan"), slide(COST, "Cost")]);
    assert_eq!(view.threads, a.read(READER).unwrap().threads);
    assert_eq!(
        compare_versions(READER, &a, &recovered).unwrap(),
        VersionDiff::default()
    );
    assert_ne!(receipt.a_sha256, receipt.copy_sha256);

    let removed = Member {
        actor: EDITOR.actor,
        role: Role::Removed {
            revoked_at_revision: 13,
        },
    };
    let mut old = DeckVersion::reopen(removed, 12, &right).unwrap();
    assert_eq!(old.export(removed).unwrap(), right);
    assert_eq!(old.resolve(removed, 5, DATE), Err(ReviewError::Denied));
    assert_eq!(old.export(OWNER).unwrap(), right);
    assert_eq!(
        DeckVersion::reopen(removed, 13, &saved).err(),
        Some(ReviewError::Denied)
    );
    assert_eq!(recovered.read(removed), Err(ReviewError::Denied));
    assert_eq!(recovered.export(removed), Err(ReviewError::Denied));
    for (before, after) in [(&old, &recovered), (&recovered, &old)] {
        assert_eq!(
            compare_versions(removed, before, after),
            Err(ReviewError::Denied)
        );
    }
}
