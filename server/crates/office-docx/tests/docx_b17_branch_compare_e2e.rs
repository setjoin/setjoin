//! B17 (#1074) compares independent reviews reopened from B04 OOXML fragments.

use std::cell::Cell;

use setjoin_office_docx::branch_merge::{
    BranchMerge, BranchReadAuthority, MergeError, Resolution, Source, Versions,
};
use setjoin_office_docx::review::{Attribution, ReviewDocument, RevisionKind};

const INPUTS: Versions = Versions {
    base: 20,
    left: 21,
    right: 22,
};

#[derive(Default)]
struct Access {
    checks_until_denial: Cell<Option<usize>>,
}

impl BranchReadAuthority for Access {
    fn can_read_all(&self, versions: Versions) -> bool {
        if versions != INPUTS {
            return false;
        }
        match self.checks_until_denial.get() {
            None => true,
            Some(0) => false,
            Some(n) => {
                self.checks_until_denial.set(Some(n - 1));
                true
            }
        }
    }
}

fn by(id: u32, author: &str) -> Attribution {
    Attribution::parse(id, author, "2026-04-01T12:30:00Z").unwrap()
}

fn reopen(doc: &ReviewDocument) -> ReviewDocument {
    let fragments = doc.to_ooxml_fragments().unwrap();
    ReviewDocument::from_ooxml_fragments(&fragments).unwrap()
}

#[test]
fn deleting_different_occurrences_of_the_same_word_requires_a_choice() {
    let base =
        ReviewDocument::from_paragraphs(["Invoice", "Pay by by Friday", "Draft copy", "End"])
            .unwrap();
    let mut left = base.clone();
    let mut right = base.clone();
    left.track_insertion(0, 7, " #42", by(1, "Ada")).unwrap();
    left.track_deletion(1, 4, 7, by(2, "Ada")).unwrap();
    right.track_deletion(1, 7, 10, by(2, "Ben")).unwrap();
    right.track_deletion(2, 0, 6, by(1, "Ben")).unwrap();

    let access = Access::default();
    let left = reopen(&left);
    let right = reopen(&right);
    let mut draft = BranchMerge::compare(&access, INPUTS, &base, &left, &right).unwrap();
    let rows = draft.read().unwrap();
    assert_eq!(
        rows.iter().map(|row| row.automatic).collect::<Vec<_>>(),
        [
            Some(Source::Left),
            None,
            Some(Source::Right),
            Some(Source::Base)
        ]
    );
    assert_eq!(rows[1].base.accepted_text, "Pay by by Friday");
    assert_eq!(rows[1].left.accepted_text, "Pay by Friday");
    assert_eq!(rows[1].right.accepted_text, "Pay by Friday");
    assert_eq!(draft.confirm(23), Err(MergeError::UnresolvedConflicts));

    draft.resolve(1, Resolution::KeepBoth).unwrap();
    let merged = draft.confirm(23).unwrap();
    assert_eq!(merged.id, 23);
    assert_eq!(merged.inputs, INPUTS);
    assert_eq!(
        merged
            .paragraphs
            .iter()
            .map(|p| (p.base_index, p.source, p.content.accepted_text.as_str()))
            .collect::<Vec<_>>(),
        [
            (0, Some(Source::Left), "Invoice #42"),
            (1, Some(Source::Left), "Pay by Friday"),
            (1, Some(Source::Right), "Pay by Friday"),
            (2, Some(Source::Right), "copy"),
            (3, Some(Source::Base), "End"),
        ]
    );
    for (index, source, author, range) in [
        (1, Source::Left, "Ada", 4..7),
        (2, Source::Right, "Ben", 7..10),
    ] {
        let content = &merged.paragraphs[index].content;
        assert_eq!(content.raw_text, "Pay by by Friday");
        assert_eq!(content.revisions.len(), 1);
        let deletion = &content.revisions[0];
        assert_eq!(deletion.source, source);
        assert_eq!(deletion.range, range);
        assert_eq!(deletion.value.kind(), RevisionKind::Delete);
        assert_eq!(deletion.value.attribution(), &by(2, author));
    }
}

#[test]
fn deleting_a_thread_conflicts_with_replying_even_when_text_is_unchanged() {
    let mut base = ReviewDocument::from_text("Ship on Friday").unwrap();
    base.add_comment(by(1, "Owner"), "Which week?", 0, 8, 14)
        .unwrap();
    let mut left = base.clone();
    let mut right = base.clone();
    left.delete_comment(1).unwrap();
    right
        .reply_to_comment(1, by(2, "Ben"), "Next week")
        .unwrap();
    let access = Access::default();
    let mut draft =
        BranchMerge::compare(&access, INPUTS, &base, &reopen(&left), &reopen(&right)).unwrap();
    assert_eq!(draft.confirm(23), Err(MergeError::UnresolvedConflicts));
    draft.resolve(0, Resolution::KeepRight).unwrap();

    // Revoke between the two checks of a replacement decision.
    access.checks_until_denial.set(Some(1));
    assert_eq!(
        draft.resolve(0, Resolution::KeepLeft),
        Err(MergeError::AccessDenied)
    );
    assert_eq!(draft.confirm(23), Err(MergeError::AccessDenied));
    access.checks_until_denial.set(None);
    assert_eq!(
        draft.read().unwrap()[0].resolution,
        Some(Resolution::KeepRight)
    );
    let retained = draft.confirm(23).unwrap();

    draft.undo(0).unwrap();
    assert_eq!(draft.confirm(24), Err(MergeError::UnresolvedConflicts));
    draft.resolve(0, Resolution::KeepLeft).unwrap();
    let removed = draft.confirm(24).unwrap();
    assert_eq!(removed.paragraphs[0].source, Some(Source::Left));
    assert!(removed.paragraphs[0].content.comments.is_empty());
    assert_eq!(
        removed.paragraphs[0].content.accepted_text,
        "Ship on Friday"
    );

    let thread = &retained.paragraphs[0].content.comments;
    assert_eq!(thread.len(), 2);
    assert_eq!(thread[0].source, Source::Base);
    assert_eq!(thread[0].value.body(), "Which week?");
    assert_eq!(thread[0].range, 8..14);
    assert_eq!(thread[1].source, Source::Right);
    assert_eq!(thread[1].value.parent_id(), Some(1));
    assert_eq!(thread[1].value.body(), "Next week");
    assert_eq!(thread[1].range, 8..14);
}

#[test]
fn accepting_an_inherited_insertion_breaks_lineage_despite_identical_text() {
    let mut base = ReviewDocument::from_text("Total").unwrap();
    base.track_insertion(0, 5, " due", by(1, "Owner")).unwrap();
    let mut left = base.clone();
    left.track_insertion(0, 0, "New ", by(2, "Ada")).unwrap();
    let mut right = base.clone();
    right.track_insertion(0, 9, " now", by(2, "Ben")).unwrap();
    let left = reopen(&left);
    let right = reopen(&right);
    let access = Access::default();
    let mut draft = BranchMerge::compare(&access, INPUTS, &base, &left, &right).unwrap();
    draft.resolve(0, Resolution::KeepLeft).unwrap();
    let merged = draft.confirm(23).unwrap();
    let chosen = &merged.paragraphs[0].content;
    assert_eq!(chosen.accepted_text, "New Total due");
    assert_eq!(chosen.revisions.len(), 2);
    assert_eq!(chosen.revisions[0].source, Source::Base);
    assert_eq!(chosen.revisions[0].range, 9..13);
    assert_eq!(chosen.revisions[1].source, Source::Left);
    assert_eq!(chosen.revisions[1].range, 0..4);

    let mut flattened = right.clone();
    flattened.accept_revision(1).unwrap();
    let flattened = reopen(&flattened);
    assert_eq!(flattened.raw_text(), right.raw_text());
    assert_eq!(flattened.accepted_text(), right.accepted_text());
    assert!(flattened.revision(1).is_none());
    assert_eq!(flattened.revision(2).unwrap(), right.revision(2).unwrap());
    assert!(matches!(
        BranchMerge::compare(&access, INPUTS, &base, &left, &flattened),
        Err(MergeError::DifferentBase)
    ));
}
