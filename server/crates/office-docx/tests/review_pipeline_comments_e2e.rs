//! Review snapshots, their three OOXML fragments and the redline decision gate.

use std::fmt::Write;

use setjoin_office_docx::comment_anchor_guard as anchors;
use setjoin_office_docx::comment_threads::{self, CommentThreads, MAX_THREAD_DEPTH};
use setjoin_office_docx::comments_part_guard as comments;
use setjoin_office_docx::redline_review_gate::{self as gate, Access, Counts};
use setjoin_office_docx::review::{Attribution, CommentAnchor, OoxmlFragments, ReviewError};
use setjoin_office_docx::review_pipeline::{self as pipeline, Edit, ReviewRequest};
use setjoin_office_docx::three_way_merge::{Comment, MergeLimits, Paragraph, Run, Versions};
use setjoin_office_docx::toc_footnote_plan::reindex_notes;
use setjoin_office_docx::tracked_changes::{self, TrackedChanges};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const DATE: &str = "2026-02-03T04:05:06Z";
const WML: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";

fn by(id: u32, author: &str) -> Attribution {
    Attribution::parse(id, author, DATE).expect("valid fixture attribution")
}

fn paragraph() -> Paragraph {
    Paragraph {
        id: 42,
        style_id: None,
        runs: vec![Run {
            id: 5,
            text: "A🌍字".into(),
            style_id: None,
        }],
        comments: vec![Comment {
            attribution: by(0, "Reviewer"),
            body: "Check".into(),
            resolved: false,
        }],
    }
}

fn request(doc: &[Paragraph]) -> ReviewRequest<'_> {
    ReviewRequest {
        versions: Versions {
            base: doc,
            left: doc,
            right: doc,
        },
        limits: MergeLimits::default(),
        styles_xml: r#"<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"/>"#,
        mail: None,
        last_revision_ids: Versions::default(),
        edits: &[],
    }
}

fn open_review() -> TrackedChanges {
    pipeline::process(request(&[paragraph()]))
        .expect("review with one open root")
        .review
}

fn validate_parts(parts: &OoxmlFragments) -> Result<comments::Report, comments::Error> {
    comments::validate_parts(
        &parts.document_xml,
        &parts.comments_xml,
        Some(&parts.comments_extended_xml),
    )
}

#[test]
fn merged_resolution_and_nested_replies_follow_the_edited_paragraph() -> TestResult {
    let base = [paragraph()];
    let mut left = base.clone();
    let note = "Check <total> & tax\n确认";
    left[0].comments[0].body = note.into();
    let mut right = [paragraph(), paragraph()];
    right[0].id = 7;
    right[0].runs[0].text = "Intro".into();
    right[0].comments.clear();
    right[1].comments[0].resolved = true;
    let mut input = request(&base);
    input.versions.left = &left;
    input.versions.right = &right;
    let editor = by(9, "Editor");
    let edits = [Edit::Insert {
        paragraph_id: 42,
        offset: 2,
        text: "&",
        by: &editor,
    }];
    input.edits = &edits;
    let mut review = pipeline::process(input)
        .expect("independent changes")
        .review;
    review.reply_to_comment(0, by(8, "Sam"), "OK")?;
    review.reply_to_comment(8, by(2, "Lee"), "Thanks")?;

    let mut parts = review.to_ooxml_fragments()?;
    assert_eq!(
        validate_parts(&parts)?,
        comments::Report {
            comments: 3,
            text_bytes: note.len() + "OK".len() + "Thanks".len(),
            max_thread_depth: 3,
        }
    );
    let mut threads = CommentThreads::from_ooxml_fragments(&parts)?;
    assert_eq!(threads.link(2)?.parent_id, Some(8));
    assert_eq!(threads.link(2)?.root_id, 0);
    let plan = threads.plan_reply(2, 10, 20)?;
    assert!(plan.done);
    assert_eq!(plan.link.depth, 4);
    assert_eq!(plan.para_id_parent, threads.link(2)?.para_id);
    assert_eq!(
        plan.anchor,
        CommentAnchor {
            paragraph: 1,
            start: 0,
            end: 4
        }
    );
    assert_eq!(threads.links().len(), 3);

    threads.reopen_thread(2)?;
    parts.comments_extended_xml = threads.comments_extended_xml()?;
    let mut resumed = TrackedChanges::resume(&parts, review.last_revision_id())?;
    let doc = resumed.document();
    assert_eq!(doc.accepted_text(), "Intro\nA🌍&字");
    assert_eq!(doc.rejected_text(), "Intro\nA🌍字");
    assert_eq!(doc.comment(0).expect("root").body(), note);
    for id in [0, 8, 2] {
        assert!(!doc.comment(id).expect("thread member").is_resolved());
        assert_eq!(doc.comment_anchor_text(id)?, "A🌍&字");
    }
    let report = gate::evaluate(doc, Access::Editable)?;
    assert_eq!(report.by_author.len(), 2);
    assert_eq!(
        report.totals,
        Counts {
            insertions: 1,
            unresolved_threads: 1,
            ..Counts::default()
        }
    );
    resumed.reject_revision(9)?;
    assert_eq!(resumed.document().comment_anchor_text(2)?, "A🌍字");
    resumed.resolve_thread(8)?;
    assert!(gate::evaluate(resumed.document(), Access::Editable)?.is_clear());
    Ok(())
}

#[test]
fn comments_inside_pending_text_revisions_survive_handoff() -> TestResult {
    let mut review = TrackedChanges::from_text("A字")?;
    review.track_deletion(0, 0, 2, by(1, "Editor"))?;
    review.track_insertion(0, 1, "b🌍c", by(2, "Editor"))?;
    let anchor = CommentAnchor {
        paragraph: 0,
        start: 2,
        end: 3,
    };
    review.add_comment(by(0, "Reviewer"), "Keep?", anchor)?;
    let parts = review.to_ooxml_fragments()?;
    let document = format!(
        r#"<w:document xmlns:w="{WML}">{}</w:document>"#,
        parts.document_xml
    );
    let roots = anchors::validate(&document, Some(&parts.comments_xml))?;
    assert_eq!(roots.comments, 1);
    assert_eq!(validate_parts(&parts)?.comments, 1);

    review.reply_to_comment(0, by(3, "Editor"), "Yes")?;
    let parts = review.to_ooxml_fragments()?;
    assert_eq!(validate_parts(&parts)?.max_thread_depth, 2);
    let threads = CommentThreads::from_ooxml_fragments(&parts)?;
    assert_eq!(threads.anchor(3)?, anchor);
    let mut resumed = TrackedChanges::resume(&parts, review.last_revision_id())?;
    assert_eq!(resumed, review);
    assert_eq!(resumed.document().accepted_text(), "");
    assert_eq!(resumed.document().rejected_text(), "A字");
    resumed.reject_revision(1)?;
    let pending = resumed.to_ooxml_fragments()?;
    assert_eq!(validate_parts(&pending)?.comments, 2);
    let mut reopened = TrackedChanges::resume(&pending, resumed.last_revision_id())?;
    assert_eq!(reopened.document().comment_anchor_text(3)?, "🌍");
    reopened.accept_revision(2)?;
    assert_eq!(reopened.document().raw_text(), "Ab🌍c字");
    assert_eq!(reopened.document().comment_anchor(3)?, anchor);
    Ok(())
}

#[test]
fn renumbering_notes_preserves_comments_and_pending_deletions() -> TestResult {
    let mut review = open_review();
    review.track_deletion(0, 1, 2, by(7, "Editor"))?;
    review.reply_to_comment(0, by(7, "Reviewer"), "Check the globe")?;
    let parts = review.to_ooxml_fragments()?;
    let document = |id| {
        let notes = format!(
            r#"<w:p><w:r><w:footnoteReference w:id="{id}"/><w:endnoteReference w:id="{id}"/></w:r></w:p>"#
        );
        let body = parts
            .document_xml
            .replace("</w:body>", &format!("{notes}</w:body>"));
        format!(r#"<w:document xmlns:w="{WML}">{body}</w:document>"#)
    };
    let definitions = |name: &str, id| {
        format!(
            r#"<w:{name}s xmlns:w="{WML}"><w:{name} w:id="{id}"><w:p><w:r><w:t>{name}</w:t></w:r></w:p></w:{name}></w:{name}s>"#
        )
    };
    let plan = reindex_notes(
        &document(7),
        Some(&definitions("footnote", 7)),
        Some(&definitions("endnote", 7)),
    )?;
    assert_eq!(plan.document_xml, document(1));
    assert_eq!(plan.footnotes_xml, Some(definitions("footnote", 1)));
    assert_eq!(plan.endnotes_xml, Some(definitions("endnote", 1)));
    let report = comments::validate_parts(
        &plan.document_xml,
        &parts.comments_xml,
        Some(&parts.comments_extended_xml),
    )?;
    assert_eq!(report.comments, 2);
    assert_eq!(report.max_thread_depth, 2);
    let again = reindex_notes(
        &plan.document_xml,
        plan.footnotes_xml.as_deref(),
        plan.endnotes_xml.as_deref(),
    )?;
    assert_eq!(again.document_xml, plan.document_xml);
    assert_eq!(again.footnotes_xml, plan.footnotes_xml);
    assert_eq!(again.endnotes_xml, plan.endnotes_xml);
    Ok(())
}

#[test]
fn accepting_a_full_deletion_preserves_a_collapsed_but_required_anchor() -> TestResult {
    let doc = [paragraph()];
    let reviewer = by(1, "Editor");
    let edits = [
        Edit::Delete {
            paragraph_id: 42,
            start: 0,
            end: 3,
            by: &reviewer,
        },
        Edit::Accept(1),
    ];
    let review = pipeline::process(ReviewRequest {
        edits: &edits,
        ..request(&doc)
    })
    .expect("delete all three scalars")
    .review;
    let mut parts = review.to_ooxml_fragments()?;
    let document = format!(
        r#"<w:document xmlns:w="{WML}">{}</w:document>"#,
        parts.document_xml
    );
    assert_eq!(
        anchors::validate(&document, Some(&parts.comments_xml))?.comments,
        1
    );
    assert_eq!(validate_parts(&parts)?.comments, 1);
    let threads = CommentThreads::from_ooxml_fragments(&parts)?;
    assert_eq!(
        threads.anchor(0)?,
        CommentAnchor {
            paragraph: 0,
            start: 0,
            end: 0
        }
    );
    let resumed = TrackedChanges::resume(&parts, review.last_revision_id())?;
    assert_eq!(resumed.next_revision_id(), Some(2));
    assert_eq!(resumed.document().raw_text(), "");
    assert_eq!(
        gate::evaluate(resumed.document(), Access::Editable)?
            .totals
            .unresolved_threads,
        1
    );

    let end = r#"<w:commentRangeEnd w:id="0"/>"#;
    parts.document_xml = parts.document_xml.replace(end, "");
    assert_eq!(validate_parts(&parts), Err(comments::Error::InvalidRange));
    assert_eq!(
        anchors::validate(&document.replace(end, ""), Some(&parts.comments_xml)),
        Err(anchors::Error::InvalidSequence)
    );
    assert_eq!(
        CommentThreads::from_ooxml_fragments(&parts),
        Err(comment_threads::Error::Review(
            ReviewError::MissingCommentRangeEnd(0)
        ))
    );
    Ok(())
}

#[test]
fn a_missing_reply_reference_or_split_resolution_blocks_review() -> TestResult {
    let mut review = open_review();
    review.reply_to_comment(0, by(1, "Sam"), "OK")?;
    let mut parts = review.to_ooxml_fragments()?;
    let mut missing = parts.clone();
    missing.document_xml = missing
        .document_xml
        .replace(r#"<w:r><w:commentReference w:id="1"/></w:r>"#, "");
    assert_eq!(
        CommentThreads::from_ooxml_fragments(&missing),
        Err(comment_threads::Error::Review(
            ReviewError::MissingCommentReference(1)
        ))
    );

    // The root sorts first. A resolved root must never hide an open reply.
    parts.comments_extended_xml =
        parts
            .comments_extended_xml
            .replacen(r#"w15:done="0""#, r#"w15:done="1""#, 1);
    assert_eq!(
        CommentThreads::from_ooxml_fragments(&parts),
        Err(comment_threads::Error::InconsistentDone(1))
    );
    let imported = TrackedChanges::from_ooxml_fragments(&parts)?;
    assert_eq!(
        gate::evaluate(imported.document(), Access::Editable),
        Err(gate::Error::InconsistentThread)
    );
    Ok(())
}

#[test]
fn reply_planning_and_fragment_guards_agree_on_the_last_level() -> TestResult {
    let mut review = open_review();
    let last = u32::try_from(MAX_THREAD_DEPTH - 1)?;
    for id in 1..=last {
        review.reply_to_comment(id - 1, by(id, "Sam"), "OK")?;
    }
    let parts = review.to_ooxml_fragments()?;
    let threads = CommentThreads::from_ooxml_fragments(&parts)?;
    assert_eq!(threads.link(last)?.depth, MAX_THREAD_DEPTH);
    assert_eq!(validate_parts(&parts)?.max_thread_depth, MAX_THREAD_DEPTH);
    assert_eq!(
        threads.plan_reply(last, last + 1, last + 2),
        Err(comment_threads::Error::DepthLimit)
    );
    review.reply_to_comment(last, by(last + 1, "Lee"), "OK")?;
    let deeper = review.to_ooxml_fragments()?;
    assert_eq!(validate_parts(&deeper), Err(comments::Error::ThreadLimit));
    assert_eq!(
        CommentThreads::from_ooxml_fragments(&deeper),
        Err(comment_threads::Error::DepthLimit)
    );
    Ok(())
}

#[test]
fn edit_count_and_comment_work_are_independent_pipeline_limits() -> TestResult {
    let mut doc = [paragraph()];
    let authors: Vec<_> = (1..=u32::try_from(pipeline::MAX_EDITS)?)
        .map(|id| by(id, "Editor"))
        .collect();
    let mut edits: Vec<_> = authors
        .iter()
        .map(|by| Edit::Insert {
            paragraph_id: 42,
            offset: 1,
            text: "x",
            by,
        })
        .collect();
    let review = pipeline::process(ReviewRequest {
        edits: &edits,
        ..request(&doc)
    })
    .expect("exact edit limit")
    .review;
    let resumed = TrackedChanges::from_ooxml_fragments(&review.to_ooxml_fragments()?)?;
    let report = gate::evaluate(resumed.document(), Access::Editable)?;
    assert_eq!(report.totals.insertions, pipeline::MAX_EDITS);
    assert_eq!(report.totals.unresolved_threads, 1);

    edits.push(Edit::Accept(1));
    assert_eq!(
        pipeline::process(ReviewRequest {
            edits: &edits,
            ..request(&doc)
        })
        .unwrap_err(),
        pipeline::Error::Limit("edits")
    );
    edits.pop();
    // The annotation fits on its own but is charged again for every edit.
    doc[0].comments[0].body = "x".repeat(pipeline::MAX_REVIEW_WORK / pipeline::MAX_EDITS);
    let single = pipeline::process(request(&doc)).expect("single annotation");
    validate_parts(&single.review.to_ooxml_fragments()?)?;
    assert_eq!(
        pipeline::process(ReviewRequest {
            edits: &edits,
            ..request(&doc)
        })
        .unwrap_err(),
        pipeline::Error::Limit("review work")
    );
    Ok(())
}

#[test]
fn comment_and_redline_checks_measure_author_names_in_utf8_bytes() -> TestResult {
    let mut doc = [paragraph()];
    let mut name = "é".repeat(gate::MAX_AUTHOR_BYTES / 2);
    doc[0].comments[0].attribution = by(0, &name);
    let at_limit = pipeline::process(request(&doc))
        .expect("valid attribution")
        .review;
    assert_eq!(validate_parts(&at_limit.to_ooxml_fragments()?)?.comments, 1);
    assert_eq!(
        gate::evaluate(at_limit.document(), Access::Editable)?
            .by_author
            .len(),
        1
    );

    name.push('x');
    doc[0].comments[0].attribution = by(0, &name);
    let over = pipeline::process(request(&doc))
        .expect("well-formed attribution")
        .review;
    assert_eq!(
        validate_parts(&over.to_ooxml_fragments()?),
        Err(comments::Error::InvalidAuthor)
    );
    assert_eq!(
        gate::evaluate(over.document(), Access::Editable),
        Err(gate::Error::AuthorTooLong)
    );
    Ok(())
}

#[test]
fn pending_revisions_and_open_roots_share_the_redline_author_limit() -> TestResult {
    // Import an existing backlog in one pass, independent of the per-request edit cap.
    let mut parts = open_review().to_ooxml_fragments()?;
    let mut backlog = String::new();
    for id in 0..gate::MAX_REVISIONS {
        let author = id % gate::MAX_AUTHORS;
        write!(
            backlog,
            r#"<w:ins w:id="{id}" w:author="Editor{author}" w:date="{DATE}"><w:r><w:t>x</w:t></w:r></w:ins>"#
        )?;
    }
    parts.document_xml = parts
        .document_xml
        .replace("</w:p>", &format!("{backlog}</w:p>"));
    let mut review = TrackedChanges::from_ooxml_fragments(&parts)?;
    assert_eq!(
        gate::evaluate(review.document(), Access::Editable),
        Err(gate::Error::AuthorLimit)
    );
    review.resolve_thread(0)?;
    let full = gate::evaluate(review.document(), Access::Editable)?;
    assert_eq!(full.by_author.len(), gate::MAX_AUTHORS);
    assert_eq!(full.totals.insertions, gate::MAX_REVISIONS);
    assert_eq!(
        review.track_insertion(0, 1, "!", by(u32::MAX, "Editor0")),
        Err(tracked_changes::Error::RevisionLimit)
    );
    assert_eq!(gate::evaluate(review.document(), Access::Editable)?, full);

    // The gate must enforce capacity even for a caller using the base review model.
    let mut doc = review.document().clone();
    doc.track_insertion(0, 1, "!", by(u32::MAX, "Editor0"))?;
    assert_eq!(
        gate::evaluate(&doc, Access::Editable),
        Err(gate::Error::RevisionLimit)
    );
    assert_eq!(
        gate::evaluate(&doc, Access::Protected),
        Err(gate::Error::Protected)
    );
    assert_eq!(
        gate::evaluate(&doc, Access::ReadOnly),
        Err(gate::Error::ReadOnly)
    );
    Ok(())
}

#[test]
fn resolved_replies_fill_capacity_without_adding_redline_decisions() -> TestResult {
    let mut review = open_review();
    review.resolve_thread(0)?;
    for id in 1..u32::try_from(gate::MAX_COMMENTS)? {
        review.reply_to_comment(0, by(id, "Sam"), "OK")?;
    }
    let parts = review.to_ooxml_fragments()?;
    assert_eq!(validate_parts(&parts)?.comments, gate::MAX_COMMENTS);
    let threads = CommentThreads::from_ooxml_fragments(&parts)?;
    assert_eq!(
        threads.plan_reply(0, u32::MAX, 0x7fff_ffff),
        Err(comment_threads::Error::CommentLimit)
    );
    assert!(gate::evaluate(review.document(), Access::Editable)?.is_clear());
    assert_eq!(
        review.reply_to_comment(0, by(u32::MAX, "Lee"), "OK"),
        Err(tracked_changes::Error::CommentLimit)
    );
    let mut doc = review.document().clone();
    doc.reply_to_comment(0, by(u32::MAX, "Lee"), "OK")?;
    assert_eq!(
        gate::evaluate(&doc, Access::Editable),
        Err(gate::Error::CommentLimit)
    );
    assert_eq!(
        validate_parts(&doc.to_ooxml_fragments()?),
        Err(comments::Error::CommentLimit)
    );
    Ok(())
}
