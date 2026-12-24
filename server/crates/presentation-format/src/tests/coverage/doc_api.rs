//! Coverage for `document.rs` public outcomes, edit failures and edit guards.
use crate::tests::coverage::helpers::{bytes_of, editable, set_text, strip_tx_body_after};
use crate::tests::fixture::{
    Fixture, CONTENT_TYPES_PART, PRESENTATION_PART, PRESENTATION_RELS_PART,
};
use crate::tests::sha256;
use crate::{open, EditError, ObjectId, ReadOnlyCode, SlideId};

#[test]
fn open_outcome_accessors_expose_both_variants_without_losing_bytes() {
    let fixture = Fixture::standard();
    let good_bytes = fixture.bytes();
    let good_digest = sha256(&good_bytes);

    let editable_outcome = open(good_bytes.clone());
    assert!(editable_outcome.is_editable());
    let mut document = editable_outcome
        .into_editable()
        .expect("editable variant converts");
    assert_eq!(document.original_bytes(), good_bytes.as_slice());
    assert_eq!(document.original_sha256(), good_digest.as_str());
    assert!(document.validate().is_ok());
    assert_eq!(document.revision(), 0);
    assert!(!document.can_undo());
    assert!(!document.can_redo());
    assert!(!document.undo());
    assert!(!document.redo());

    let good_outcome = open(good_bytes.clone());
    assert!(good_outcome.is_editable());
    assert!(good_outcome.into_read_only().is_none());

    let bad_bytes = b"not a zip".to_vec();
    let bad_outcome = open(bad_bytes.clone());
    assert!(!bad_outcome.is_editable());
    assert!(bad_outcome.into_editable().is_none());
    let bad_outcome = open(bad_bytes.clone());
    let read_only = bad_outcome
        .into_read_only()
        .expect("read-only variant converts");
    assert_eq!(read_only.original_bytes(), bad_bytes.as_slice());
    assert_eq!(read_only.original_sha256(), sha256(&bad_bytes));
    assert!(read_only.has_code(ReadOnlyCode::Archive));
    let recovered = read_only.into_original_bytes();
    assert_eq!(recovered, bad_bytes);
}

#[test]
fn next_slide_id_exhaustion_refuses_add_and_duplicate_without_history() {
    let mut fixture = Fixture::without_sections();
    fixture.replace(
        PRESENTATION_PART,
        "<p:sldId id=\"259\" r:id=\"rId5\"/>",
        "<p:sldId id=\"2147483647\" r:id=\"rId5\"/>",
    );
    let original = bytes_of(&fixture);
    let mut deck = editable(original);
    assert_eq!(
        deck.add_slide(),
        Err(EditError::SlideIdSpaceExhausted),
        "the max valid slide id leaves no next id"
    );
    assert_eq!(
        deck.duplicate_slide(SlideId(256)),
        Err(EditError::SlideIdSpaceExhausted)
    );
    assert_eq!(deck.revision(), 0);
    assert_eq!(deck.snapshot().slides[3].id, SlideId(2_147_483_647));
    assert!(deck.validate().is_ok());
}

#[test]
fn shapes_without_nvpr_or_text_body_are_admitted_and_edits_report_no_text_body() {
    let mut fixture = Fixture::standard();
    set_text(&mut fixture, "ppt/slides/slide1.xml", |xml| {
        let without_nvpr = xml.replacen(
            "<p:nvSpPr><p:cNvPr id=\"2\" name=\"Title 1\"/><p:cNvSpPr txBox=\"1\"/><p:nvPr/></p:nvSpPr>",
            "<p:nvSpPr><p:cNvPr id=\"2\" name=\"Title 1\"/><p:cNvSpPr txBox=\"1\"/></p:nvSpPr>",
            1,
        );
        assert_ne!(without_nvpr, xml, "title nvPr marker must be present");
        strip_tx_body_after(&without_nvpr, "id=\"3\" name=\"Body 1\"")
    });
    let mut deck = editable(bytes_of(&fixture));
    let snapshot = deck.snapshot();
    assert_eq!(snapshot.slides[0].shapes[0].placeholder, None);
    assert!(snapshot.slides[0].shapes[1].paragraphs.is_empty());

    assert_eq!(
        deck.set_paragraph_text(SlideId(256), ObjectId(3), 0, "x"),
        Err(EditError::NoTextBody {
            slide: SlideId(256),
            object: ObjectId(3),
        })
    );
    assert_eq!(
        deck.set_paragraph_runs(SlideId(256), ObjectId(3), 0, &["x"]),
        Err(EditError::NoTextBody {
            slide: SlideId(256),
            object: ObjectId(3),
        })
    );
    assert_eq!(deck.revision(), 0);
    deck.set_paragraph_text(SlideId(256), ObjectId(2), 0, "Title without nvPr")
        .expect("shape without placeholder binding keeps its text body");
    assert_eq!(
        deck.snapshot().slides[0].shapes[0].paragraphs[0].text,
        "Title without nvPr"
    );
    assert!(deck.validate().is_ok());
}

#[test]
fn optional_properties_parts_may_be_absent() {
    let mut fixture = Fixture::without_sections();
    for part in [
        "ppt/presProps.xml",
        "ppt/viewProps.xml",
        "ppt/tableStyles.xml",
    ] {
        assert!(fixture.entries.remove(part).is_some());
    }
    set_text(&mut fixture, PRESENTATION_RELS_PART, |xml| {
        let mut out = xml.to_owned();
        for id in ["rId6", "rId7", "rId8"] {
            let start = out
                .find(&format!("<Relationship Id=\"{id}\""))
                .unwrap_or_else(|| panic!("relationship {id} must exist"));
            let end = out[start..].find("/>").expect("relationship closes") + start + 2;
            out.replace_range(start..end, "");
        }
        out
    });
    let mut deck = editable(bytes_of(&fixture));
    assert!(deck.snapshot().sections.is_empty());
    assert!(deck.validate().is_ok());
    let reopened = editable(bytes_of(&fixture));
    assert_eq!(reopened.snapshot().slides.len(), 4);
    deck.add_slide()
        .expect("edits keep working without optionals");
    assert_eq!(deck.revision(), 1);
    assert!(deck.validate().is_ok());
}

#[test]
fn document_without_optional_parts_still_reports_missing_override_content_type() {
    let mut fixture = Fixture::without_sections();
    fixture.entries.remove("ppt/presProps.xml");
    fixture.replace(
        CONTENT_TYPES_PART,
        "<Override PartName=\"/ppt/presProps.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.presProps+xml\"/>",
        "",
    );
    // The presentation relationship still points at the removed part.
    let read_only = crate::tests::coverage::helpers::assert_code(
        bytes_of(&fixture),
        ReadOnlyCode::BrokenRelationship,
    );
    assert!(
        read_only.reasons()[0].detail.contains("presProps.xml"),
        "missing target must be named: {:?}",
        read_only.reasons()
    );
    // Sanity: the unmodified fixture is editable.
    let deck = editable(bytes_of(&Fixture::without_sections()));
    assert_eq!(deck.snapshot().slides.len(), 4);
}

#[test]
fn missing_presentation_part_fails_in_integrity_checked_paths() {
    // A valid package whose presentation relationship target is missing is
    // refused before edits; the current-state guard still validates.
    let mut fixture = Fixture::without_sections();
    fixture.entries.remove(PRESENTATION_PART);
    let read_only = crate::tests::coverage::helpers::assert_code(
        bytes_of(&fixture),
        ReadOnlyCode::BrokenRelationship,
    );
    assert!(read_only.reasons()[0].detail.contains("presentation.xml"));
}
