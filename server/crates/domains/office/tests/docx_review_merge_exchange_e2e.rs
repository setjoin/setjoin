//! In-memory review, caption and exchange workflows on synthetic DOCX packages.

mod support;

use std::{cell::Cell, num::NonZeroU64};

use setjoin_contracts::ids::{ActorId, Digest, NodeId, SpaceId, VersionId};
use setjoin_office::{
    docx_caption_xref::{
        CaptionEngine, Display, Label, RefId, ReferenceState, Resolved, Verification,
    },
    docx_exchange::{plan, Binding, Choice, Error, Snapshot},
    docx_review_merge::{
        plan_merge, MergeError, MergeInputs, ReviewBranch, ReviewDocument, ReviewScope, Source,
    },
    token_hash_bytes,
};
use setjoin_office_docx::{
    captions::{CaptionDocument, ReferenceKind},
    exchange::{Disposition, Fidelity, Finding, Format, Output, Policy},
    review::{Attribution, RevisionKind},
    Document, Paragraph,
};

fn scope() -> ReviewScope {
    ReviewScope {
        tenant_id: NonZeroU64::MIN,
        space_id: SpaceId::new(3).unwrap(),
        document_id: NodeId::new(4).unwrap(),
        base_revision: VersionId::new(10).unwrap(),
    }
}

fn branch(version: i64, document: &ReviewDocument) -> ReviewBranch<'_> {
    ReviewBranch {
        scope: scope(),
        revision: VersionId::new(version).unwrap(),
        document,
    }
}

fn readable(inputs: MergeInputs) -> bool {
    inputs.scope == scope() && inputs.left_revision.get() == 11 && inputs.right_revision.get() == 12
}

fn by(id: u32, author: &str) -> Attribution {
    Attribution::parse(id, author, "2026-06-01T09:00:00Z").unwrap()
}

fn snapshot(bytes: &[u8], version: i64) -> Snapshot<'_> {
    let scope = scope();
    Snapshot {
        binding: Binding {
            tenant_id: scope.tenant_id,
            actor: ActorId::new(2).unwrap(),
            space: scope.space_id,
            node: scope.document_id,
            version: VersionId::new(version).unwrap(),
            sha256: Digest::from_hex(&token_hash_bytes(bytes)).unwrap(),
        },
        bytes,
    }
}

fn resolved(engine: &CaptionEngine, id: RefId) -> Resolved<'_> {
    let ReferenceState::Resolved(value) = engine.resolve(id).unwrap() else {
        panic!("expected a live caption reference")
    };
    value
}

#[test]
fn independent_reviews_flow_into_an_editable_copy_with_the_original_styles() {
    let bytes = support::package(support::BODY, None);
    let original = snapshot(&bytes, 10);
    let import = plan(original.binding, original).unwrap();
    let (record, output) = import.execute(original.binding, Choice::Import).unwrap();
    assert_eq!(record.original().version, scope().base_revision);
    assert_eq!(record.copy(), None);
    let Output::Imported(mut doc) = output else {
        panic!("expected an editable document")
    };
    let paragraphs = doc.paragraphs().unwrap();
    let base = ReviewDocument::from_paragraphs(paragraphs.iter().map(Paragraph::text)).unwrap();
    let mut left = base.clone();
    let mut right = base.clone();
    left.track_insertion(0, 0, "The ", by(1, "Lin")).unwrap();
    right.track_deletion(1, 0, 2, by(1, "Kai")).unwrap();
    right.add_comment(by(2, "Kai"), "Updated", 1, 2, 9).unwrap();

    let review = plan_merge(
        scope(),
        &base,
        branch(11, &left),
        branch(12, &right),
        readable,
    )
    .unwrap();
    assert!(readable(review.inputs()));
    assert!(review.conflicts().is_empty());
    let rows = review.merged().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].source, Some(Source::Left));
    assert_eq!(
        rows[0].content.revisions[0].value.attribution(),
        &by(1, "Lin")
    );
    assert_eq!(rows[1].source, Some(Source::Right));
    let changed = &rows[1].content;
    assert_eq!(changed.raw_text, "untouched");
    assert_eq!(changed.revisions[0].value.attribution(), &by(1, "Kai"));
    assert_eq!(changed.revisions[0].value.kind(), RevisionKind::Delete);
    assert_eq!(changed.revisions[0].range, 0..2);
    assert_eq!(changed.comments[0].range, 2..9);
    assert_eq!(changed.comments[0].value.body(), "Updated");

    // Apply only the accepted text. The review plan retains the annotations.
    for row in rows {
        doc.set_paragraph_text(row.base_index, &row.content.accepted_text)
            .unwrap();
    }
    let edited = doc.save().unwrap();
    let source = snapshot(&edited, 13);
    let destination = Binding {
        node: NodeId::new(5).unwrap(),
        version: VersionId::new(14).unwrap(),
        ..source.binding
    };
    for (node, version) in [
        (source.binding.node, destination.version),
        (destination.node, source.binding.version),
    ] {
        let export = plan(source.binding, source).unwrap();
        let overwrite = Choice::ConvertToCopy { node, version };
        assert!(matches!(
            export.execute(source.binding, overwrite),
            Err(Error::WouldOverwrite)
        ));
    }
    let export = plan(source.binding, source).unwrap();
    let choice = Choice::ConvertToCopy {
        node: destination.node,
        version: destination.version,
    };
    let (record, output) = export.execute(source.binding, choice).unwrap();
    let Output::Converted(payload) = output else {
        panic!("expected a separate DOCX")
    };
    assert_eq!(record.receipt().applied, Policy::ExactDocx);
    assert_eq!(record.original(), source.binding);
    assert_eq!(record.copy(), Some(destination));
    assert_eq!(payload, edited);
    let observed = Snapshot {
        binding: destination,
        bytes: &payload,
    };
    assert_eq!(record.verify_copy(source, observed), Ok(()));
    assert_eq!(record.verify_copy(source, source), Err(Error::CopyMismatch));
    let substituted = Snapshot {
        bytes: &bytes,
        ..observed
    };
    assert_eq!(
        record.verify_copy(source, substituted),
        Err(Error::CopyMismatch)
    );

    let reopened = Document::open(&payload).unwrap();
    let paragraphs = reopened.paragraphs().unwrap();
    assert_eq!(paragraphs[0].text(), "The original");
    assert!(paragraphs[0].runs()[0].style().bold);
    assert_eq!(paragraphs[1].text(), "touched");
    assert_eq!(
        Document::open(&bytes).unwrap().paragraphs().unwrap()[1].text(),
        "untouched"
    );
}

#[test]
fn reloaded_reviews_with_equal_text_and_diverging_threads_block_partial_merge() {
    let mut base = ReviewDocument::from_paragraphs(["Total", "Draft", "Tax"]).unwrap();
    base.add_comment(by(7, "Owner"), "Included?", 2, 0, 3)
        .unwrap();
    let mut left = base.clone();
    let mut right = base.clone();
    left.track_insertion(0, 5, "s", by(1, "Lin")).unwrap();
    right.track_insertion(0, 5, "s", by(1, "Kai")).unwrap();
    left.track_deletion(1, 0, 5, by(2, "Lin")).unwrap();
    left.resolve_comment(7).unwrap();
    right.reply_to_comment(7, by(8, "Kai"), "Pending").unwrap();
    let left = ReviewDocument::from_ooxml_fragments(&left.to_ooxml_fragments().unwrap()).unwrap();
    let right = ReviewDocument::from_ooxml_fragments(&right.to_ooxml_fragments().unwrap()).unwrap();

    let review = plan_merge(
        scope(),
        &base,
        branch(11, &left),
        branch(12, &right),
        readable,
    )
    .unwrap();
    assert_eq!(review.merged(), Err(MergeError::UnresolvedConflicts));
    let [automatic] = review.automatic() else {
        panic!("expected one automatic edit")
    };
    assert_eq!(automatic.base_index, 1);
    assert_eq!(automatic.content.raw_text, "Draft");
    assert!(automatic.content.accepted_text.is_empty());
    let [title, thread] = review.conflicts() else {
        panic!("expected two conflicts")
    };
    assert_eq!((title.base_index, thread.base_index), (0, 2));
    assert_eq!(title.left.accepted_text, "Totals");
    assert_eq!(title.right.accepted_text, "Totals");
    assert_eq!(title.left.revisions[0].value.attribution(), &by(1, "Lin"));
    assert_eq!(title.right.revisions[0].value.attribution(), &by(1, "Kai"));
    assert!(!thread.base.comments[0].value.is_resolved());
    assert!(thread.left.comments[0].value.is_resolved());
    assert_eq!(thread.right.comments[0].source, Source::Base);
    let reply = &thread.right.comments[1];
    assert_eq!(reply.source, Source::Right);
    assert_eq!(reply.value.parent_id(), Some(7));
    assert_eq!(reply.range, 0..3);
    assert_eq!(reply.value.body(), "Pending");
}

#[test]
fn merge_requires_matching_scope_distinct_descendants_and_live_read_access() {
    let base = ReviewDocument::from_text("Total").unwrap();
    let left = branch(11, &base);
    let right = branch(12, &base);
    let mut foreign = right;
    foreign.scope.space_id = SpaceId::new(99).unwrap();
    assert!(matches!(
        plan_merge(scope(), &base, left, foreign, |_| panic!(
            "foreign scope reached lookup"
        )),
        Err(MergeError::AccessDenied)
    ));
    assert!(matches!(
        plan_merge(scope(), &base, left, left, |_| true),
        Err(MergeError::VersionCollision)
    ));
    let unrelated = ReviewDocument::from_text("Untracked change").unwrap();
    assert!(matches!(
        plan_merge(scope(), &base, left, branch(12, &unrelated), readable),
        Err(MergeError::DifferentBase)
    ));
    // Revoke on the final check, after comparison and snapshot construction.
    let checks = Cell::new(0);
    let result = plan_merge(scope(), &base, left, right, |inputs| {
        assert!(readable(inputs));
        checks.set(checks.get() + 1);
        checks.get() < 4
    });
    assert!(matches!(result, Err(MergeError::AccessDenied)));
    assert_eq!(checks.get(), 4);
}

#[test]
fn signed_package_preservation_requires_the_reviewed_bytes_and_live_version() {
    let bytes = support::package(
        support::BODY,
        Some(("_xmlsignatures/sig1.xml", "<Signature/>")),
    );
    let source = snapshot(&bytes, 13);
    let unsigned = support::package(support::BODY, None);
    let replaced = Snapshot {
        bytes: &unsigned,
        ..source
    };
    assert!(matches!(
        plan(source.binding, replaced),
        Err(Error::OriginalMismatch)
    ));
    let exchange = plan(source.binding, source).unwrap();
    let newer = snapshot(&bytes, 14);
    assert!(matches!(
        exchange.execute(newer.binding, Choice::PreserveOriginal),
        Err(Error::OriginalMismatch)
    ));
    let data = preserve_only(source, Finding::Signature, Fidelity::NotDetected);
    assert_eq!(data, bytes.as_slice());
}

fn preserve_only(source: Snapshot<'_>, finding: Finding, fields: Fidelity) -> &[u8] {
    let exchange = plan(source.binding, source).unwrap();
    let preview = exchange.preview().clone();
    assert_eq!(preview.format, Format::Docx);
    assert_eq!(preview.fields, fields);
    assert!(preview.findings.contains(&finding));
    assert_eq!(preview.original_sha256, token_hash_bytes(source.bytes));

    let convert = Choice::ConvertToCopy {
        node: NodeId::new(5).unwrap(),
        version: VersionId::new(14).unwrap(),
    };
    for choice in [Choice::Import, convert] {
        let attempt = plan(source.binding, source).unwrap();
        let (record, output) = attempt.execute(source.binding, choice).unwrap();
        assert!(matches!(output, Output::Refused));
        assert_eq!(record.receipt().source, preview);
        assert_eq!(record.receipt().applied, Policy::Refused);
        assert_eq!(record.copy(), None);
    }

    let (record, output) = exchange
        .execute(source.binding, Choice::PreserveOriginal)
        .unwrap();
    assert_eq!(record.original(), source.binding);
    assert_eq!(record.receipt().source, preview);
    assert_eq!(record.receipt().requested, Disposition::PreserveOriginal);
    assert_eq!(record.receipt().applied, Policy::OpaqueOriginal);
    assert_eq!(record.receipt().copy_sha256, None);
    assert_eq!(record.verify_copy(source, source), Err(Error::NoCopy));
    let Output::Preserved(data) = output else {
        panic!("expected original bytes")
    };
    assert!(std::ptr::eq(data, source.bytes));
    data
}

#[test]
fn exchange_preserves_renumbered_word_fields_and_their_bookmark_targets() {
    const TABLE: &str = r#"<w:tbl><w:tblGrid><w:gridCol w:w="900"/></w:tblGrid>
        <w:tr><w:tc><w:p><w:r><w:t>Data</w:t></w:r></w:p></w:tc></w:tr></w:tbl>"#;
    let bytes = support::package(&format!("<w:p/>{TABLE}{TABLE}"), None);
    let mut word = CaptionDocument::open(&bytes).unwrap();
    word.insert_caption(1, "Table", "Costs", None).unwrap();
    let bookmark = word.insert_caption(3, "Table", "Tax & fees", None).unwrap();
    word.insert_reference(0, bookmark, ReferenceKind::Object)
        .unwrap();
    word.insert_reference(0, bookmark, ReferenceKind::Text)
        .unwrap();
    let mut engine = CaptionEngine::default();
    engine.insert(0, Label::Table, None, "Costs").unwrap();
    let target = engine.insert(1, Label::Table, None, "Tax & fees").unwrap();
    let number = engine
        .add_reference(target, Display::LabelAndNumber)
        .unwrap();
    let text = engine.add_reference(target, Display::CaptionText).unwrap();
    assert_eq!(resolved(&engine, number).display_text, "Table 2");
    word.move_object(bookmark, 1).unwrap();
    engine.move_object(target, 0, None).unwrap();
    let saved = word.save().unwrap();
    let source = snapshot(&saved, 13);
    let data = preserve_only(
        source,
        Finding::UnsupportedStructure,
        Fidelity::OriginalOnly,
    );

    let reopened = CaptionDocument::open(data).unwrap();
    let engine = CaptionEngine::reload(engine.save()).unwrap();
    let references = reopened.references();
    assert_eq!(references.len(), 2);
    assert_eq!(references, word.references());
    for (reference, (id, kind, expected)) in references.iter().zip([
        (number, ReferenceKind::Object, "Table 1"),
        (text, ReferenceKind::Text, "Tax & fees"),
    ]) {
        assert_eq!(reference.target, bookmark);
        assert_eq!(reference.kind, kind);
        let field = resolved(&engine, id);
        assert_eq!(field.target, target);
        assert_eq!(field.display_text, expected);
        assert_eq!(
            reopened.resolve(reference.target, reference.kind).unwrap(),
            field.display_text
        );
    }
}

#[test]
fn chapter_moves_invalidate_layout_and_reused_numbers_do_not_repair_deleted_links() {
    let mut engine = CaptionEngine::default();
    let other = engine.insert(0, Label::Figure, Some(2), "Map").unwrap();
    let target = engine.insert(0, Label::Figure, Some(1), "Map").unwrap();
    let number = engine
        .add_reference(target, Display::LabelAndNumber)
        .unwrap();
    let text = engine.add_reference(target, Display::CaptionText).unwrap();
    engine.set_page(target, 3).unwrap();
    assert_eq!(engine.caption(other), Some("Figure 2-1"));
    let before = engine.save();
    engine.move_object(target, 1, Some(2)).unwrap();
    let moved = resolved(&engine, number);
    assert_eq!(moved.display_text, "Figure 2-2");
    assert_eq!(moved.page, None);
    assert_eq!(moved.verify(moved).page_matches, None);
    engine.set_page(target, 5).unwrap();
    let stale = Resolved {
        target,
        display_text: "Figure 1-1",
        page: Some(3),
    };
    assert_eq!(
        resolved(&engine, number).verify(stale),
        Verification {
            target_matches: true,
            display_matches: false,
            page_matches: Some(false)
        }
    );
    engine.delete(target).unwrap();
    let mut engine = CaptionEngine::reload(engine.save()).unwrap();
    let replacement = engine.insert(1, Label::Figure, Some(2), "Map").unwrap();
    assert_ne!(replacement, target);
    assert_eq!(engine.caption(replacement), Some("Figure 2-2"));
    let new_text = engine
        .add_reference(replacement, Display::CaptionText)
        .unwrap();
    let engine = CaptionEngine::reload(engine.save()).unwrap();
    for id in [number, text] {
        assert_eq!(
            engine.resolve(id),
            Ok(ReferenceState::BrokenLink { target })
        );
    }
    let prior = CaptionEngine::reload(before).unwrap();
    assert_eq!(resolved(&prior, number).display_text, "Figure 1-1");
    assert_eq!(
        resolved(&prior, text).verify(resolved(&engine, new_text)),
        Verification {
            target_matches: false,
            display_matches: true,
            page_matches: None,
        }
    );
}
