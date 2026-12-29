//! B04 (#1025) review handoffs through the body, comments and extended comments fragments.

use setjoin_office_docx::comment_threads::{self, CommentThreads};
use setjoin_office_docx::review::{
    Attribution, CommentAnchor, ReviewDocument, ReviewError, RevisionKind,
};
use setjoin_office_docx::tracked_changes::{self, TrackedChanges};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn mina(id: u32) -> Attribution {
    Attribution::parse(id, "Mina", "2026-04-02T09:00:00Z").expect("valid draft attribution")
}

fn leo(id: u32) -> Attribution {
    Attribution::parse(id, "Leo", "2026-04-02T10:30:00Z").expect("valid review attribution")
}

fn handoff(document: &ReviewDocument) -> Result<ReviewDocument, ReviewError> {
    let fragments = document.to_ooxml_fragments()?;
    let received = ReviewDocument::from_ooxml_fragments(&fragments)?;
    assert_eq!(&received, document);
    assert_eq!(received.to_ooxml_fragments()?, fragments);
    Ok(received)
}

fn draft() -> Result<ReviewDocument, ReviewError> {
    let mut document = ReviewDocument::from_paragraphs(["Price + VAT", "Total (draft)"])?;
    document.add_comment(
        mina(1),
        "Move VAT to the total?\nCheck price & tax.",
        0,
        8,
        11,
    )?;
    document.track_insertion(0, 0, "Net ", mina(10))?;
    document.track_run_format_change(1, 0, 5, "<w:b/>", mina(11))?;
    handoff(&document)
}

#[test]
fn both_decision_orders_preserve_moved_and_collapsed_threads() -> Result<(), ReviewError> {
    let mut review = draft()?;
    assert_eq!(review.raw_text(), "Net Price + VAT\nTotal (draft)");
    assert_eq!(review.comment_anchor_text(1)?, "VAT");
    review.reply_to_comment(1, leo(2), "Moved to the total.")?;
    review.resolve_comment(2)?;
    review.add_comment(leo(3), "Ready to publish?", 1, 7, 12)?;
    // Move " + VAT" after "(draft)" while both the prefix and draft label are still visible.
    review.track_move(0, 9, 15, 1, 13, leo(20))?;
    review.track_deletion(1, 5, 13, leo(21))?;

    let mut returned = handoff(&review)?;
    assert_eq!(returned.raw_text(), "Net Price + VAT\nTotal (draft) + VAT");
    assert_eq!(returned.accepted_text(), "Net Price\nTotal + VAT");
    assert_eq!(returned.rejected_text(), "Price + VAT\nTotal (draft)");
    assert_eq!(
        returned
            .revisions()
            .map(|revision| (revision.kind(), revision.attribution().clone()))
            .collect::<Vec<_>>(),
        [
            (RevisionKind::Insert, mina(10)),
            (RevisionKind::FormatChange, mina(11)),
            (RevisionKind::Move, leo(20)),
            (RevisionKind::Delete, leo(21)),
        ]
    );
    let root = returned.comment(1).expect("VAT question");
    assert_eq!(root.attribution(), &mina(1));
    assert_eq!(root.body(), "Move VAT to the total?\nCheck price & tax.");
    let reply = returned.comment(2).expect("VAT reply");
    assert_eq!(reply.attribution(), &leo(2));
    assert_eq!(reply.body(), "Moved to the total.");
    assert_eq!(reply.parent_id(), Some(1));
    assert!(root.is_resolved() && reply.is_resolved());
    assert!(!returned.comment(3).expect("draft question").is_resolved());
    assert_eq!(returned.comment_anchor_text(3)?, "draft");
    returned.reopen_comment(1)?;

    let mut accepted_first = handoff(&returned)?;
    let accepted = accepted_first.accept_by_author(leo(20).author())?;
    assert_eq!(accepted.applied(), &[20, 21]);
    assert!(accepted.cascade_removed().is_empty());
    let mut settled = handoff(&accepted_first)?;
    assert_eq!(settled.raw_text(), "Net Price\nTotal + VAT");
    assert_eq!(settled.run_properties_at(1, 0)?, "<w:b/>");
    assert_eq!(settled.revision_count(), 2);
    for id in [10, 11] {
        assert_eq!(settled.revision(id), returned.revision(id));
    }
    let rejected = settled.reject_by_author(mina(10).author())?;
    assert_eq!(rejected.applied(), &[10, 11]);
    assert!(rejected.cascade_removed().is_empty());
    let settled = handoff(&settled)?;
    assert_eq!(settled.raw_text(), "Price\nTotal + VAT");
    assert_eq!(settled.run_properties_at(1, 0)?, "");
    assert_eq!(settled.revision_count(), 0);
    assert_eq!(settled.comment_count(), 3);
    assert!(settled.comments().eq(returned.comments()));
    for id in [1, 2] {
        assert!(!settled.comment(id).expect("reopened thread").is_resolved());
        assert_eq!(settled.comment_anchor_text(id)?, "VAT");
        assert_eq!(
            settled.comment_anchor(id)?,
            CommentAnchor {
                paragraph: 1,
                start: 8,
                end: 11,
            }
        );
    }
    assert_eq!(
        settled.comment_anchor(3)?,
        CommentAnchor {
            paragraph: 1,
            start: 5,
            end: 5,
        }
    );

    // Rejecting the prefix first shifts the move source by four characters.
    returned.reject_by_author(mina(10).author())?;
    let mut rejected_first = handoff(&returned)?;
    assert_eq!(rejected_first.move_range(20)?.source.start, 5);
    assert_eq!(rejected_first.comment_anchor_text(2)?, "VAT");
    rejected_first.accept_by_author(leo(20).author())?;
    assert_eq!(handoff(&rejected_first)?, settled);
    Ok(())
}

#[test]
fn relay_rejects_cross_author_overlap_and_stale_body() -> Result<(), ReviewError> {
    let mut review = draft()?;
    let original = review.to_ooxml_fragments()?;
    assert_eq!(
        review.track_insertion(0, 2, "X", leo(20)),
        Err(ReviewError::OverlappingRevisions {
            first: 10,
            second: 20,
        })
    );
    assert_eq!(review.to_ooxml_fragments()?, original);

    review.reply_to_comment(1, leo(2), "Keep VAT here.")?;
    let mut mixed = review.to_ooxml_fragments()?;
    mixed.document_xml = original.document_xml;
    assert_eq!(
        ReviewDocument::from_ooxml_fragments(&mixed),
        Err(ReviewError::MissingCommentReference(2))
    );

    // The failed edit did not consume the id. An insertion at the boundary is disjoint.
    review.track_insertion(0, 4, "unit ", leo(20))?;
    let mut returned = handoff(&review)?;
    assert_eq!(returned.reject_revision(10)?.applied(), &[10]);
    assert_eq!(returned.raw_text(), "unit Price + VAT\nTotal (draft)");
    assert_eq!(returned.revision(20).expect("unit").attribution(), &leo(20));
    assert_eq!(returned.comment_anchor_text(2)?, "VAT");
    Ok(())
}

fn resume(review: &TrackedChanges) -> Result<TrackedChanges, tracked_changes::Error> {
    let parts = review.to_ooxml_fragments()?;
    let reopened = TrackedChanges::resume(&parts, review.last_revision_id())?;
    assert_eq!(&reopened, review);
    Ok(reopened)
}

fn reviewed_insertion() -> Result<TrackedChanges, tracked_changes::Error> {
    let mut draft = TrackedChanges::from_text("旧AZ")?;
    draft.track_insertion(0, 2, "🌍!", mina(10))?;
    let anchor = CommentAnchor {
        paragraph: 0,
        start: 2,
        end: 4,
    };
    draft.add_comment(mina(16), "Keep the symbol?", anchor)?;

    let mut review = resume(&draft)?;
    assert_eq!(review.document().comment_anchor_text(16)?, "🌍!");
    // The reply sorts before its parent, changing the root's saved paragraph ID.
    review.reply_to_comment(16, leo(7), "Remove it.")?;
    review.track_deletion(0, 0, 1, leo(20))?;
    review.resolve_thread(16)?;
    Ok(review)
}

#[test]
fn reopened_thread_accepts_replies_after_anchor_shifts_and_collapses() -> TestResult {
    let reviewed = reviewed_insertion()?;
    let mut review = resume(&reviewed)?;
    assert_eq!(
        review
            .document()
            .revisions()
            .map(|r| r.attribution().clone())
            .collect::<Vec<_>>(),
        [mina(10), leo(20)]
    );
    assert_eq!(review.accept_revision(20)?.applied(), &[20]);
    let mut shifted = resume(&review)?;
    let doc = shifted.document();
    assert_eq!(doc.raw_text(), "A🌍!Z");
    assert_eq!(doc.revision_count(), 1);
    assert_eq!(doc.revision(10).map(|r| r.attribution()), Some(&mina(10)));
    let anchor = CommentAnchor {
        paragraph: 0,
        start: 1,
        end: 3,
    };
    for id in [16, 7] {
        assert_eq!(doc.comment_anchor(id)?, anchor);
        assert_eq!(doc.comment_anchor_text(id)?, "🌍!");
        assert!(doc.comment(id).expect("resolved member").is_resolved());
    }

    assert_eq!(shifted.reject_revision(10)?.applied(), &[10]);
    let mut collapsed = resume(&shifted)?;
    assert!(collapsed
        .document()
        .comments()
        .eq(reviewed.document().comments()));
    collapsed.reopen_thread(16)?;
    collapsed.reply_to_comment(16, mina(8), "Removed.")?;
    let settled = resume(&collapsed)?;
    let doc = settled.document();
    assert_eq!(doc.raw_text(), "AZ");
    assert_eq!(doc.revision_count(), 0);
    assert_eq!(settled.next_revision_id(), Some(21));
    let threads = CommentThreads::from_ooxml_fragments(&settled.to_ooxml_fragments()?)?;
    assert_eq!(threads.links().len(), 3);
    for (by, parent, body) in [
        (mina(16), None, "Keep the symbol?"),
        (leo(7), Some(16), "Remove it."),
        (mina(8), Some(16), "Removed."),
    ] {
        let id = by.id();
        let comment = doc.comment(id).expect("saved thread member");
        assert_eq!(comment.attribution(), &by);
        assert_eq!(comment.body(), body);
        assert_eq!(threads.link(id)?.parent_id, parent);
        assert_eq!(threads.link(id)?.root_id, 16);
        assert!(!threads.is_resolved(id)?);
        assert_eq!(threads.anchor(id)?, CommentAnchor { end: 1, ..anchor });
        assert_eq!(doc.comment_anchor_text(id)?, "");
    }
    Ok(())
}

#[test]
fn relay_rejects_dangling_ids_even_when_valid_in_another_id_space() -> TestResult {
    let review = reviewed_insertion()?;
    let parts = review.to_ooxml_fragments()?;
    let threads = CommentThreads::from_ooxml_fragments(&parts)?;
    assert_eq!(threads.link(7)?.parent_id, Some(16));

    // Revision 10 cannot supply a comment, and comment 16 cannot supply a paraId.
    let mut bad_reference = parts.clone();
    bad_reference.document_xml = parts.document_xml.replace(
        r#"<w:commentReference w:id="7"/>"#,
        r#"<w:commentReference w:id="10"/>"#,
    );
    let mut bad_parent = parts;
    bad_parent.comments_extended_xml = bad_parent.comments_extended_xml.replace(
        r#"w15:paraIdParent="00000002""#,
        r#"w15:paraIdParent="00000010""#,
    );
    for (bad, error) in [
        (bad_reference, ReviewError::UnknownCommentReference(10)),
        (
            bad_parent,
            ReviewError::DanglingCommentExParent {
                para_id: "00000001".into(),
                parent_para_id: "00000010".into(),
            },
        ),
    ] {
        assert_eq!(
            TrackedChanges::resume(&bad, review.last_revision_id()),
            Err(tracked_changes::Error::Review(error.clone()))
        );
        assert_eq!(
            CommentThreads::from_ooxml_fragments(&bad),
            Err(comment_threads::Error::Review(error))
        );
    }
    Ok(())
}
