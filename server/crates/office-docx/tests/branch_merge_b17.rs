//! Synthetic contract forks. No filesystem, clock, network or runtime grants.
#![forbid(unsafe_code)]

use std::cell::Cell;

use setjoin_office_docx::branch_merge::{
    BranchMerge, BranchReadAuthority, MergeError, Resolution, Source, Versions, MAX_CUSTOM_BYTES,
};
use setjoin_office_docx::review::{Attribution, FormatChangeScope, ReviewDocument, RevisionKind};

const IDS: Versions = Versions {
    base: 10,
    left: 11,
    right: 12,
};

fn by(id: u32, author: &str) -> Attribution {
    Attribution::parse(id, author, "2024-06-15T08:30:00Z").unwrap()
}

struct Grants {
    revoked: Cell<Option<u64>>,
    remaining_checks: Cell<usize>,
}

impl Grants {
    fn live() -> Self {
        Self {
            revoked: Cell::new(None),
            remaining_checks: Cell::new(usize::MAX),
        }
    }
}

impl BranchReadAuthority for Grants {
    fn can_read_all(&self, versions: Versions) -> bool {
        let Some(next) = self.remaining_checks.get().checked_sub(1) else {
            return false;
        };
        self.remaining_checks.set(next);
        versions == IDS
            && !self
                .revoked
                .get()
                .is_some_and(|id| [versions.base, versions.left, versions.right].contains(&id))
    }
}

#[test]
fn three_way_attribution_survives_shifted_anchors_and_source_local_ids() {
    let grants = Grants::live();
    let mut base = ReviewDocument::from_paragraphs(["交付日", "Net 30", "Venue"]).unwrap();
    base.track_insertion(0, 3, "。", by(90, "Owner")).unwrap();
    base.add_comment(by(5, "Owner"), "Which day?", 0, 1, 3)
        .unwrap();
    let mut left = base.clone();
    let mut right = base.clone();
    left.track_insertion(0, 0, "最迟", by(1, "Li")).unwrap();
    left.reply_to_comment(5, by(2, "Li"), "Friday").unwrap();
    right.track_deletion(1, 4, 6, by(1, "Sam")).unwrap();
    right.track_insertion(1, 6, "45", by(2, "Sam")).unwrap();
    right
        .add_comment(by(2, "Sam"), "Extended", 1, 6, 8)
        .unwrap();
    right
        .track_run_format_change(1, 0, 3, "<w:b/>", by(3, "Kim"))
        .unwrap();
    right
        .track_paragraph_format_change(1, "<w:jc w:val=\"right\"/>", by(4, "Kim"))
        .unwrap();
    let originals = (base.clone(), left.clone(), right.clone());
    let mut draft = BranchMerge::compare(&grants, IDS, &base, &left, &right).unwrap();
    let rows = draft.read().unwrap();
    assert_eq!(
        rows.iter().map(|r| r.automatic).collect::<Vec<_>>(),
        [Some(Source::Left), Some(Source::Right), Some(Source::Base)]
    );
    assert_eq!(
        draft.resolve(0, Resolution::KeepRight),
        Err(MergeError::NotConflict)
    );
    let merged = draft.confirm(13).unwrap();
    assert_eq!(merged.id, 13);
    assert_eq!(merged.inputs, IDS);
    assert_eq!(merged.paragraphs.len(), 3);
    let first = &merged.paragraphs[0].content;
    assert_eq!(first, &rows[0].left);
    assert_eq!(first.accepted_text, "最迟交付日。");
    assert_eq!(first.revisions[0].source, Source::Left);
    assert_eq!(first.revisions[0].value.attribution(), &by(1, "Li"));
    assert_eq!(first.revisions[0].value.kind(), RevisionKind::Insert);
    assert_eq!(first.revisions[0].range, 0..2);
    assert_eq!(first.revisions[1].source, Source::Base);
    assert_eq!(first.revisions[1].range, 5..6);
    // B04 orders by ID, so reply 2 precedes its parent 5.
    assert_eq!(first.comments[0].source, Source::Left);
    assert_eq!(first.comments[0].value.parent_id(), Some(5));
    assert_eq!(first.comments[0].value.body(), "Friday");
    assert_eq!(first.comments[1].source, Source::Base);
    assert_eq!(first.comments[1].range, 3..5);
    let second = &merged.paragraphs[1].content;
    assert_eq!(second.raw_text, "Net 3045");
    assert_eq!(second.accepted_text, "Net 45");
    assert!(second.revisions.iter().all(|r| r.source == Source::Right));
    assert_eq!(second.revisions[0].value.attribution(), &by(1, "Sam"));
    assert_eq!(second.revisions[0].value.kind(), RevisionKind::Delete);
    assert_eq!(second.revisions[0].range, 4..6);
    assert_eq!(
        second.revisions[2].value.format_change_scope(),
        Some(FormatChangeScope::Run)
    );
    assert_eq!(second.revisions[2].value.attribution(), &by(3, "Kim"));
    assert_eq!(second.runs[0].properties, "<w:b/>");
    assert_eq!(second.runs[0].range, 0..3);
    assert_eq!(
        second.revisions[3].value.format_change_scope(),
        Some(FormatChangeScope::Paragraph)
    );
    assert_eq!(second.paragraph_properties, "<w:jc w:val=\"right\"/>");
    assert_eq!(second.comments[0].value.attribution(), &by(2, "Sam"));
    assert_eq!(second.comments[0].source, Source::Right);
    assert_eq!(merged.paragraphs[2].content, rows[2].base);
    assert_eq!((base, left, right), originals);
}

#[test]
fn recreated_threads_keep_the_source_of_their_new_anchor() {
    let mut base = ReviewDocument::from_paragraphs(["abc", "def"]).unwrap();
    let thread = |doc: &mut ReviewDocument, paragraph, start| {
        doc.add_comment(by(5, "Owner"), "Review", paragraph, start, start + 1)
            .unwrap();
        doc.reply_to_comment(5, by(7, "Sam"), "OK").unwrap();
    };
    thread(&mut base, 0, 0);
    for (paragraph, start) in [(0, 2), (1, 0)] {
        let mut right = base.clone();
        right.delete_comment(5).unwrap();
        thread(&mut right, paragraph, start);
        let draft = BranchMerge::compare(&Allow, IDS, &base, &base, &right).unwrap();
        let result = draft.confirm(13).unwrap();
        let comments = &result.paragraphs[paragraph].content.comments;
        assert_eq!(comments.len(), 2);
        for item in comments {
            assert_eq!(item.source, Source::Right);
            assert_eq!(item.range, start..start + 1);
        }
    }
}

#[test]
fn nested_insertions_and_overlapping_deletions_keep_exact_raw_spans() {
    let base = ReviewDocument::from_text("abc").unwrap();
    let mut left = base.clone();
    left.track_deletion(0, 0, 2, by(1, "Li")).unwrap();
    left.track_insertion(0, 0, "XY", by(2, "Li")).unwrap();
    left.track_insertion(0, 1, "中", by(3, "Li")).unwrap();
    let mut right = base.clone();
    right.track_deletion(0, 1, 3, by(1, "Sam")).unwrap();
    let mut draft = BranchMerge::compare(&Allow, IDS, &base, &left, &right).unwrap();
    assert_eq!(draft.confirm(13), Err(MergeError::UnresolvedConflicts));
    let rows = draft.read().unwrap();
    assert_eq!(rows[0].left.raw_text, "X中Yabc");
    assert_eq!(rows[0].left.revisions[0].range, 3..5);
    assert_eq!(rows[0].left.revisions[1].range, 0..3);
    assert_eq!(rows[0].left.revisions[2].range, 1..2);
    assert_eq!(rows[0].right.accepted_text, "a");
    draft.resolve(0, Resolution::KeepLeft).unwrap();
    assert_eq!(
        draft.confirm(13).unwrap().paragraphs[0]
            .content
            .accepted_text,
        "X中Yc"
    );
}

#[test]
fn every_conflict_requires_a_choice_and_undo_reopens_it() {
    let grants = Grants::live();
    let base = ReviewDocument::from_paragraphs(["A", "B", "C", "D", "E"]).unwrap();
    let mut left = base.clone();
    let mut right = base.clone();
    for (row, id) in (0..4).zip(1..=4) {
        left.track_insertion(row, 0, "L", by(id, "Li")).unwrap();
        right.track_insertion(row, 0, "R", by(id, "Sam")).unwrap();
    }
    left.add_comment(by(1, "Li"), "left", 2, 0, 1).unwrap();
    right.add_comment(by(1, "Sam"), "right", 2, 0, 1).unwrap();
    right.track_deletion(4, 0, 1, by(5, "Sam")).unwrap();
    let mut draft = BranchMerge::compare(&grants, IDS, &base, &left, &right).unwrap();
    assert_eq!(draft.confirm(13), Err(MergeError::UnresolvedConflicts));
    assert_eq!(draft.undo(5), Err(MergeError::UnknownParagraph));
    draft.resolve(0, Resolution::KeepLeft).unwrap();
    draft.resolve(1, Resolution::KeepRight).unwrap();
    draft.resolve(2, Resolution::KeepBoth).unwrap();
    assert_eq!(draft.confirm(13), Err(MergeError::UnresolvedConflicts));
    draft.resolve(3, Resolution::Custom("协商".into())).unwrap();
    let result = draft.confirm(13).unwrap();
    draft.undo(1).unwrap();
    assert_eq!(draft.confirm(14), Err(MergeError::UnresolvedConflicts));
    draft.resolve(1, Resolution::KeepRight).unwrap();
    assert_eq!(draft.confirm(13).unwrap(), result);
    let rows = &result.paragraphs;
    assert_eq!(
        rows.iter()
            .map(|p| p.content.accepted_text.as_str())
            .collect::<Vec<_>>(),
        ["LA", "RB", "LC", "RC", "协商", ""]
    );
    assert_eq!(
        rows.iter().map(|p| p.base_index).collect::<Vec<_>>(),
        [0, 1, 2, 2, 3, 4]
    );
    assert_eq!(rows[2].content.comments[0].value.body(), "left");
    assert_eq!(rows[3].content.comments[0].value.body(), "right");
    assert_eq!(rows[2].content.revisions[0].source, Source::Left);
    assert_eq!(rows[3].content.revisions[0].source, Source::Right);
    assert_eq!(rows[4].source, None);
    assert!(rows[4].content.revisions.is_empty());
    assert_eq!(rows[5].source, Some(Source::Right));
    assert_eq!(left.accepted_text(), "LA\nLB\nLC\nLD\nE");
    assert_eq!(right.accepted_text(), "RA\nRB\nRC\nRD\n");
}

#[test]
fn same_final_text_cannot_hide_formatting_or_thread_conflicts() {
    let grants = Grants::live();
    let mut base = ReviewDocument::from_paragraphs(["Terms", "Scope"]).unwrap();
    base.add_comment(by(3, "Owner"), "Check", 1, 0, 5).unwrap();
    let mut left = base.clone();
    let mut right = base.clone();
    left.track_run_format_change(0, 0, 2, "<w:i/>", by(1, "Li"))
        .unwrap();
    right
        .track_run_format_change(0, 0, 2, "<w:b/>", by(1, "Sam"))
        .unwrap();
    left.resolve_comment(3).unwrap();
    right.reply_to_comment(3, by(4, "Sam"), "Wait").unwrap();
    let mut draft = BranchMerge::compare(&grants, IDS, &base, &left, &right).unwrap();
    let rows = draft.read().unwrap();
    assert!(rows.iter().all(|row| row.automatic.is_none()));
    assert_eq!(rows[1].left.comments[0].source, Source::Left);
    assert!(rows[1].left.comments[0].value.is_resolved());
    assert_eq!(rows[1].right.comments[1].source, Source::Right);
    draft.resolve(0, Resolution::KeepRight).unwrap();
    assert_eq!(draft.confirm(13), Err(MergeError::UnresolvedConflicts));
    draft.resolve(1, Resolution::KeepLeft).unwrap();
    let merged = draft.confirm(13).unwrap();
    assert_eq!(merged.paragraphs[0].content, rows[0].right);
    assert_eq!(merged.paragraphs[1].content, rows[1].left);
}

#[test]
fn revoked_or_unavailable_grants_hide_content_metadata_and_validation_errors() {
    let grants = Grants::live();
    let mut base = ReviewDocument::from_text("private terms").unwrap();
    base.add_comment(by(4, "Owner"), "private note", 0, 0, 7)
        .unwrap();
    let mut draft = BranchMerge::compare(&grants, IDS, &base, &base, &base).unwrap();
    for id in [IDS.left, IDS.right, IDS.base] {
        grants.revoked.set(Some(id));
        assert!(matches!(
            BranchMerge::compare(&grants, IDS, &base, &ReviewDocument::empty(), &base),
            Err(MergeError::AccessDenied)
        ));
        assert_eq!(draft.read(), Err(MergeError::AccessDenied));
        assert_eq!(
            draft.resolve(99, Resolution::KeepBoth),
            Err(MergeError::AccessDenied)
        );
        assert_eq!(draft.undo(0), Err(MergeError::AccessDenied));
        assert_eq!(draft.confirm(IDS.left), Err(MergeError::AccessDenied));
        assert_eq!(draft.confirm(13), Err(MergeError::AccessDenied));
    }
    grants.revoked.set(None);
    grants.remaining_checks.set(1);
    assert_eq!(draft.read(), Err(MergeError::AccessDenied));
    grants.remaining_checks.set(1);
    assert_eq!(draft.confirm(13), Err(MergeError::AccessDenied));
    grants.remaining_checks.set(1);
    assert!(matches!(
        BranchMerge::compare(&grants, IDS, &base, &base, &base),
        Err(MergeError::AccessDenied)
    ));
}

#[test]
fn custom_limits_and_failed_or_revoked_replacement_are_atomic() {
    let grants = Grants::live();
    let base = ReviewDocument::from_text("term").unwrap();
    let mut branch = base.clone();
    branch.track_insertion(0, 4, "s", by(1, "Li")).unwrap();
    let mut draft = BranchMerge::compare(&grants, IDS, &base, &branch, &branch).unwrap();
    let allowed = "字".repeat(MAX_CUSTOM_BYTES / 3) + "x";
    assert_eq!(allowed.len(), MAX_CUSTOM_BYTES);
    let mut oversized_buffer = String::with_capacity(1024 * 1024);
    oversized_buffer.push_str(&allowed);
    draft
        .resolve(0, Resolution::Custom(oversized_buffer))
        .unwrap();
    assert_eq!(
        draft.resolve(0, Resolution::Custom(format!("{allowed}x"))),
        Err(MergeError::LimitExceeded)
    );
    assert_eq!(
        draft.resolve(0, Resolution::Custom("bad\0".into())),
        Err(MergeError::InvalidCustomText)
    );
    grants.remaining_checks.set(1);
    assert_eq!(draft.undo(0), Err(MergeError::AccessDenied));
    grants.remaining_checks.set(usize::MAX);
    assert_eq!(
        draft.confirm(13).unwrap().paragraphs[0].content.raw_text,
        allowed
    );
}

struct Allow;
impl BranchReadAuthority for Allow {
    fn can_read_all(&self, _: Versions) -> bool {
        true
    }
}

#[test]
fn input_and_output_ids_must_be_distinct() {
    let doc = ReviewDocument::empty();
    for ids in [
        Versions {
            base: IDS.left,
            ..IDS
        },
        Versions {
            base: IDS.right,
            ..IDS
        },
        Versions {
            left: IDS.right,
            ..IDS
        },
    ] {
        assert!(matches!(
            BranchMerge::compare(&Allow, ids, &doc, &doc, &doc),
            Err(MergeError::VersionCollision)
        ));
    }
    let draft = BranchMerge::compare(&Allow, IDS, &doc, &doc, &doc).unwrap();
    for id in [IDS.base, IDS.left, IDS.right] {
        assert_eq!(draft.confirm(id), Err(MergeError::VersionCollision));
    }
    assert!(draft.confirm(13).unwrap().paragraphs.is_empty());
}

#[test]
fn mismatched_text_styles_and_inherited_revisions_fail_closed() {
    let base = ReviewDocument::from_text("abc").unwrap();
    let mut styled = base.clone();
    styled
        .track_run_format_change(0, 0, 2, "<w:i/>", by(1, "Li"))
        .unwrap();
    styled.accept_all();
    for other in [
        ReviewDocument::empty(),
        ReviewDocument::from_text("xyz").unwrap(),
        styled,
    ] {
        assert!(matches!(
            BranchMerge::compare(&Allow, IDS, &base, &base, &other),
            Err(MergeError::DifferentBase)
        ));
    }
    let mut tracked = base.clone();
    tracked.track_deletion(0, 0, 1, by(1, "Owner")).unwrap();
    let mut forged = base.clone();
    forged.track_deletion(0, 1, 2, by(1, "Owner")).unwrap();
    for other in [base, forged] {
        assert!(matches!(
            BranchMerge::compare(&Allow, IDS, &tracked, &other, &tracked),
            Err(MergeError::DifferentBase)
        ));
    }
}

#[test]
fn move_pairs_cannot_be_cut_in_half() {
    let base = ReviewDocument::from_paragraphs(["abc", "def"]).unwrap();
    let mut left = base.clone();
    left.track_move(0, 0, 2, 1, 1, by(1, "Li")).unwrap();
    assert!(matches!(
        BranchMerge::compare(&Allow, IDS, &base, &left, &base),
        Err(MergeError::UnsupportedMove)
    ));
}

fn check_limits(doc: &ReviewDocument, expected: Result<(), MergeError>) {
    assert_eq!(
        BranchMerge::compare(&Allow, IDS, doc, doc, doc).map(|_| ()),
        expected
    );
}

#[test]
fn paragraph_count_length_and_aggregate_scan_limits() {
    check_limits(
        &ReviewDocument::from_paragraphs([""; 1024]).unwrap(),
        Ok(()),
    );
    check_limits(
        &ReviewDocument::from_paragraphs([""; 1025]).unwrap(),
        Err(MergeError::LimitExceeded),
    );
    let long = "a".repeat(4096);
    check_limits(&ReviewDocument::from_text(&long).unwrap(), Ok(()));
    check_limits(
        &ReviewDocument::from_text(&format!("{long}a")).unwrap(),
        Err(MergeError::LimitExceeded),
    );
    let half = "a".repeat(2048);
    check_limits(
        &ReviewDocument::from_paragraphs([&half; 4]).unwrap(),
        Ok(()),
    );
    check_limits(
        &ReviewDocument::from_paragraphs([half.as_str(), &half, &half, &half, "x"]).unwrap(),
        Err(MergeError::LimitExceeded),
    );
}

#[test]
fn annotation_count_and_aggregate_byte_limits() {
    let mut doc = ReviewDocument::from_text("x").unwrap();
    doc.add_comment(by(0, "a"), "root", 0, 0, 1).unwrap();
    for id in 1..512 {
        doc.reply_to_comment(0, by(id, "a"), "x").unwrap();
    }
    check_limits(&doc, Ok(()));
    doc.reply_to_comment(0, by(512, "a"), "x").unwrap();
    check_limits(&doc, Err(MergeError::LimitExceeded));

    // One raw byte, a one-byte author and a twenty-byte timestamp.
    let mut large = ReviewDocument::from_text("x").unwrap();
    large
        .add_comment(by(0, "a"), &"x".repeat(4 * 1024 * 1024 - 22), 0, 0, 1)
        .unwrap();
    check_limits(&large, Ok(()));
    let mut oversized = ReviewDocument::from_text("x").unwrap();
    oversized
        .add_comment(by(0, "a"), &"x".repeat(4 * 1024 * 1024 - 21), 0, 0, 1)
        .unwrap();
    check_limits(&oversized, Err(MergeError::LimitExceeded));
}
