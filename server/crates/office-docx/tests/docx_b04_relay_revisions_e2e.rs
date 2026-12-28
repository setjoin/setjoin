//! B04 (#1025) review handoffs through the body, comments and extended comments fragments.

use setjoin_office_docx::review::{
    Attribution, CommentAnchor, ReviewDocument, ReviewError, RevisionKind,
};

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
