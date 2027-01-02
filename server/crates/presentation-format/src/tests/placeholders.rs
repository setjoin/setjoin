//! Synthetic placeholder-bound deck: bindings, empty placeholder paragraphs,
//! mixed-run editing, layout-materialized new slides and association-preserving
//! duplicate/reorder/hide/undo/redo.
use std::collections::BTreeMap;

use crate::tests::fixture::{
    Fixture, APP_PART, CONTENT_TYPES_PART, CORE_PART, LAYOUT_PART, MASTER_PART,
    PLACEHOLDER_SLIDE_IDS, PRESENTATION_PART, PRESENTATION_RELS_PART, THEME_PART,
};
use crate::tests::{editable, entries_of, sha256, stable};
use crate::{
    EditError, ObjectId, ParagraphSnapshot, PlaceholderKind, PlaceholderRef, PresentationSnapshot,
    SlideId,
};

fn ids(snapshot: &PresentationSnapshot) -> Vec<u32> {
    snapshot.slides.iter().map(|slide| slide.id.get()).collect()
}

fn hidden(snapshot: &PresentationSnapshot) -> Vec<bool> {
    snapshot.slides.iter().map(|slide| slide.hidden).collect()
}

fn sections(snapshot: &PresentationSnapshot) -> Vec<(String, Vec<u32>)> {
    snapshot
        .sections
        .iter()
        .map(|section| {
            (
                section.name.clone(),
                section.slide_ids.iter().map(|id| id.get()).collect(),
            )
        })
        .collect()
}

fn title() -> Option<PlaceholderRef> {
    Some(PlaceholderRef {
        kind: Some(PlaceholderKind::Title),
        idx: None,
    })
}

fn body() -> Option<PlaceholderRef> {
    Some(PlaceholderRef {
        kind: Some(PlaceholderKind::Body),
        idx: Some(1),
    })
}

fn text(value: &str) -> Vec<String> {
    vec![value.to_owned()]
}

fn stable_entries(document: &crate::PresentationDocument) -> BTreeMap<String, Vec<u8>> {
    entries_of(document)
}

fn unseen_parts_are_untouched(
    entries: &BTreeMap<String, Vec<u8>>,
    baseline: &BTreeMap<String, Vec<u8>>,
    parts: &[&str],
) {
    for part in parts {
        assert_eq!(
            entries[*part], baseline[*part],
            "{part} must stay byte-identical"
        );
    }
}

#[test]
fn placeholder_deck_opens_with_bindings_and_empty_paragraphs() {
    let fixture = Fixture::placeholders();
    let bytes = fixture.bytes();
    let digest = sha256(&bytes);
    let deck = editable(bytes.clone());
    let snapshot = deck.snapshot();

    assert_eq!(ids(&snapshot), PLACEHOLDER_SLIDE_IDS.to_vec());
    assert_eq!(hidden(&snapshot), vec![false, true, false]);
    assert_eq!(
        sections(&snapshot),
        vec![
            ("Opening".to_owned(), vec![256, 257]),
            ("Closing".to_owned(), vec![258]),
        ]
    );
    assert_eq!(
        snapshot.theme_sha256,
        vec![sha256(&fixture.entries[THEME_PART])]
    );

    let first_title = &snapshot.slides[0].shapes[0];
    assert_eq!(first_title.id, ObjectId(2));
    assert_eq!(first_title.name, "Title 1");
    assert_eq!(first_title.placeholder, title());
    assert_eq!(first_title.paragraphs.len(), 1);
    let title_text: &ParagraphSnapshot = &first_title.paragraphs[0];
    assert_eq!(title_text.text, "Quarterly Plan");
    assert!(title_text.editable);
    assert!(title_text.run_editable);
    assert_eq!(title_text.run_texts, text("Quarterly Plan"));

    let first_body = &snapshot.slides[0].shapes[1];
    assert_eq!(first_body.id, ObjectId(3));
    assert_eq!(first_body.name, "Content Placeholder 2");
    assert_eq!(first_body.placeholder, body());
    assert_eq!(first_body.paragraphs.len(), 2);
    assert_eq!(
        first_body.paragraphs[0].text,
        "Revenue grew 12% year over year."
    );
    assert!(first_body.paragraphs[0].editable);
    assert!(first_body.paragraphs[0].run_editable);
    let mixed = &first_body.paragraphs[1];
    assert_eq!(mixed.text, "Mixed formatting");
    assert!(
        !mixed.editable,
        "set_paragraph_text keeps requiring one simple run"
    );
    assert!(mixed.run_editable);
    assert_eq!(
        mixed.run_texts,
        vec!["Mixed ".to_owned(), "formatting".to_owned()]
    );

    // PowerPoint-style empty placeholders carry no a:r at all. They expose no
    // run text but accept a first run through set_paragraph_text / _runs.
    let hidden_title = &snapshot.slides[1].shapes[0];
    assert_eq!(hidden_title.placeholder, title());
    assert_eq!(hidden_title.paragraphs[0].text, "");
    assert!(hidden_title.paragraphs[0].editable);
    assert!(hidden_title.paragraphs[0].run_editable);
    assert!(hidden_title.paragraphs[0].run_texts.is_empty());
    let hidden_body = &snapshot.slides[1].shapes[1];
    assert_eq!(
        hidden_body.placeholder,
        Some(PlaceholderRef {
            kind: None,
            idx: Some(1),
        }),
        "type may be omitted and inherited from the layout binding"
    );
    assert!(hidden_body.paragraphs[0].editable);
    assert!(hidden_body.paragraphs[0].run_texts.is_empty());

    // Breaks and fields still display text but are outside the run-edit slice.
    let third_body = &snapshot.slides[2].shapes[1];
    assert_eq!(third_body.paragraphs.len(), 3);
    assert!(third_body.paragraphs[0].editable);
    let line_break = &third_body.paragraphs[1];
    assert_eq!(line_break.text, "Line one\nLine two");
    assert!(!line_break.editable);
    assert!(!line_break.run_editable);
    assert!(line_break.run_texts.is_empty());
    let field = &third_body.paragraphs[2];
    assert_eq!(field.text, "3");
    assert!(!field.editable);
    assert!(!field.run_editable);
    assert!(field.run_texts.is_empty());

    assert_eq!(deck.original_bytes(), bytes.as_slice());
    assert_eq!(deck.original_sha256(), digest.as_str());
    assert_eq!(stable_entries(&deck), fixture.entries);
    assert!(deck.validate().is_ok());
}

#[test]
fn empty_placeholder_paragraphs_take_a_first_run_and_keep_bindings() {
    let fixture = Fixture::placeholders();
    let baseline = fixture.entries.clone();
    let mut deck = editable(fixture.bytes());

    deck.set_paragraph_text(SlideId(257), ObjectId(2), 0, "Inserted title")
        .expect("empty title placeholder accepts its first run");
    assert_eq!(deck.revision(), 1);
    let snapshot = deck.snapshot();
    assert_eq!(snapshot.slides[1].shapes[0].placeholder, title());
    assert_eq!(
        snapshot.slides[1].shapes[0].paragraphs[0].text,
        "Inserted title"
    );
    assert!(snapshot.slides[1].shapes[0].paragraphs[0].editable);
    assert_eq!(
        snapshot.slides[1].shapes[0].paragraphs[0].run_texts,
        text("Inserted title")
    );

    let entries = entries_of(&deck);
    let old_xml =
        String::from_utf8(baseline["ppt/slides/slide2.xml"].clone()).expect("UTF-8 fixture");
    let new_xml =
        String::from_utf8(entries["ppt/slides/slide2.xml"].clone()).expect("UTF-8 output");
    let expected = old_xml.replacen(
        "<a:p><a:endParaRPr lang=\"en-US\"/></a:p>",
        "<a:p><a:r><a:t>Inserted title</a:t></a:r><a:endParaRPr lang=\"en-US\"/></a:p>",
        1,
    );
    assert_eq!(
        new_xml, expected,
        "only the first empty paragraph may gain a run; the body stays empty"
    );
    assert!(new_xml.contains("<p:ph type=\"title\"/>"));

    deck.set_paragraph_runs(SlideId(257), ObjectId(3), 0, &["Body text with  spaced  "])
        .expect("empty body placeholder accepts one run");
    assert_eq!(deck.revision(), 2);
    let snapshot = deck.snapshot();
    assert_eq!(
        snapshot.slides[1].shapes[1].placeholder,
        Some(PlaceholderRef {
            kind: None,
            idx: Some(1),
        })
    );
    assert_eq!(
        snapshot.slides[1].shapes[1].paragraphs[0].text,
        "Body text with  spaced  "
    );
    assert_eq!(
        snapshot.slides[1].shapes[1].paragraphs[0].run_texts,
        text("Body text with  spaced  ")
    );
    let entries = entries_of(&deck);
    let new_xml =
        String::from_utf8(entries["ppt/slides/slide2.xml"].clone()).expect("UTF-8 output");
    assert!(new_xml.contains(
        "<a:r><a:t xml:space=\"preserve\">Body text with  spaced  </a:t></a:r><a:endParaRPr lang=\"en-US\"/>"
    ));
    assert!(new_xml.contains("<p:ph idx=\"1\"/>"));

    unseen_parts_are_untouched(
        &entries,
        &baseline,
        &[
            THEME_PART,
            MASTER_PART,
            LAYOUT_PART,
            PRESENTATION_PART,
            PRESENTATION_RELS_PART,
            CONTENT_TYPES_PART,
            CORE_PART,
            APP_PART,
            "ppt/slides/slide1.xml",
            "ppt/slides/slide3.xml",
        ],
    );

    let reopened = editable(deck.to_bytes().expect("serialize"));
    assert_eq!(stable(reopened.snapshot()), stable(deck.snapshot()));
    assert!(reopened.validate().is_ok());
    assert!(deck.validate().is_ok());
}

#[test]
fn empty_paragraph_text_edit_with_empty_string_is_a_no_op() {
    let fixture = Fixture::placeholders();
    let baseline = fixture.entries.clone();
    let mut deck = editable(fixture.bytes());
    let before_snapshot = deck.snapshot();
    for object in [ObjectId(2), ObjectId(3)] {
        deck.set_paragraph_text(SlideId(257), object, 0, "")
            .expect("empty text on an empty paragraph is accepted");
    }
    assert_eq!(deck.revision(), 0);
    assert_eq!(deck.snapshot(), before_snapshot);
    assert_eq!(entries_of(&deck), baseline);
    let xml = String::from_utf8(baseline["ppt/slides/slide2.xml"].clone()).expect("UTF-8");
    assert!(
        !xml.contains("<a:t></a:t>"),
        "an empty paragraph must not gain an empty run: {xml}"
    );
}

#[test]
fn mixed_run_paragraph_edits_preserve_each_run_format() {
    let fixture = Fixture::placeholders();
    let baseline = fixture.entries.clone();
    let mut deck = editable(fixture.bytes());
    let before = deck.snapshot();

    let refused = deck
        .set_paragraph_text(SlideId(256), ObjectId(3), 1, "Whole paragraph")
        .expect_err("set_paragraph_text still refuses multi-run paragraphs");
    assert!(matches!(
        refused,
        EditError::UnsupportedParagraph { slide, object, index: 1, .. }
            if slide == SlideId(256) && object == ObjectId(3)
    ));
    assert_eq!(deck.revision(), 0);
    assert_eq!(deck.snapshot(), before);
    assert_eq!(entries_of(&deck), baseline);

    let first = " 预算 <v2> & ";
    let second = "复核\r\n —  ";
    deck.set_paragraph_runs(SlideId(256), ObjectId(3), 1, &[first, second])
        .expect("both plain runs are rewritten in place");
    assert_eq!(deck.revision(), 1);
    let snapshot = deck.snapshot();
    let shape = &snapshot.slides[0].shapes[1];
    assert_eq!(shape.id, ObjectId(3));
    assert_eq!(shape.name, "Content Placeholder 2");
    assert_eq!(shape.placeholder, body());
    assert_eq!(shape.paragraphs[0].text, "Revenue grew 12% year over year.");
    let mixed = &shape.paragraphs[1];
    assert_eq!(mixed.text, format!("{first}{second}"));
    assert_eq!(mixed.run_texts, vec![first.to_owned(), second.to_owned()]);
    assert!(!mixed.editable);
    assert!(mixed.run_editable);
    assert_eq!(
        snapshot.slides[0].shapes[0].paragraphs[0].text,
        "Quarterly Plan"
    );

    let entries = entries_of(&deck);
    let old_xml =
        String::from_utf8(baseline["ppt/slides/slide1.xml"].clone()).expect("UTF-8 fixture");
    let new_xml =
        String::from_utf8(entries["ppt/slides/slide1.xml"].clone()).expect("UTF-8 output");
    let expected = old_xml
        .replacen(
            "<a:t>Mixed </a:t>",
            "<a:t xml:space=\"preserve\"> 预算 &lt;v2&gt; &amp; </a:t>",
            1,
        )
        .replacen(
            "<a:t>formatting</a:t>",
            "<a:t xml:space=\"preserve\">复核&#13;\n —  </a:t>",
            1,
        );
    assert_eq!(
        new_xml, expected,
        "only the two target a:t elements (and xml:space) may change"
    );
    assert!(new_xml.contains(
        "<a:rPr lang=\"en-US\" sz=\"1800\" i=\"1\" dirty=\"0\"/><a:t xml:space=\"preserve\"> 预算"
    ));
    assert!(new_xml.contains(
        "<a:rPr lang=\"en-US\" sz=\"1800\" b=\"1\" dirty=\"0\"/><a:t xml:space=\"preserve\">复核&#13;\n —  </a:t>"
    ));

    unseen_parts_are_untouched(
        &entries,
        &baseline,
        &[
            THEME_PART,
            MASTER_PART,
            LAYOUT_PART,
            CORE_PART,
            APP_PART,
            PRESENTATION_PART,
            PRESENTATION_RELS_PART,
            CONTENT_TYPES_PART,
            "ppt/slides/slide2.xml",
            "ppt/slides/slide3.xml",
        ],
    );

    // The same method accepts a single-run paragraph; the run format and
    // placeholder binding stay in place.
    deck.set_paragraph_runs(SlideId(256), ObjectId(2), 0, &["Renamed title"])
        .expect("a single plain run is a valid run edit");
    assert_eq!(deck.revision(), 2);
    let snapshot = deck.snapshot();
    assert_eq!(snapshot.slides[0].shapes[0].placeholder, title());
    assert_eq!(
        snapshot.slides[0].shapes[0].paragraphs[0].text,
        "Renamed title"
    );
    assert!(snapshot.slides[0].shapes[0].paragraphs[0].editable);

    let reopened = editable(deck.to_bytes().expect("serialize"));
    assert_eq!(stable(reopened.snapshot()), stable(deck.snapshot()));
    assert!(reopened.validate().is_ok());
    assert!(deck.validate().is_ok());
}

#[test]
fn run_edit_validation_and_noops_never_mutate_state() {
    let fixture = Fixture::placeholders();
    let mut deck = editable(fixture.bytes());
    let before = deck.snapshot();
    let before_entries = entries_of(&deck);

    assert_eq!(
        deck.set_paragraph_runs(SlideId(256), ObjectId(3), 1, &["only one"]),
        Err(EditError::ParagraphRunCountMismatch {
            slide: SlideId(256),
            object: ObjectId(3),
            index: 1,
            expected: 2,
            actual: 1,
        })
    );
    assert_eq!(
        deck.set_paragraph_runs(SlideId(256), ObjectId(3), 1, &["a", "b", "c"]),
        Err(EditError::ParagraphRunCountMismatch {
            slide: SlideId(256),
            object: ObjectId(3),
            index: 1,
            expected: 2,
            actual: 3,
        })
    );
    assert_eq!(
        deck.set_paragraph_runs(SlideId(257), ObjectId(2), 0, &["a", "b"]),
        Err(EditError::ParagraphRunCountMismatch {
            slide: SlideId(257),
            object: ObjectId(2),
            index: 0,
            expected: 1,
            actual: 2,
        }),
        "an empty placeholder accepts exactly one first run"
    );
    let invalid = deck
        .set_paragraph_runs(SlideId(256), ObjectId(3), 1, &["ok", "bad\u{0}"])
        .expect_err("NUL is not XML 1.0 text");
    assert!(matches!(invalid, EditError::InvalidText(_)));
    let invalid_single = deck
        .set_paragraph_runs(SlideId(257), ObjectId(2), 0, &["bad\u{1}"])
        .expect_err("control character is not XML 1.0 text");
    assert!(matches!(invalid_single, EditError::InvalidText(_)));

    let line_break = deck
        .set_paragraph_runs(SlideId(258), ObjectId(3), 1, &["Line one"])
        .expect_err("a:br paragraphs are outside run editing");
    assert!(matches!(
        line_break,
        EditError::UnsupportedParagraph { slide, object, index: 1, .. }
            if slide == SlideId(258) && object == ObjectId(3)
    ));
    let field = deck
        .set_paragraph_runs(SlideId(258), ObjectId(3), 2, &["3"])
        .expect_err("a:fld paragraphs are outside run editing");
    assert!(matches!(field, EditError::UnsupportedParagraph { .. }));
    let field_single = deck
        .set_paragraph_text(SlideId(258), ObjectId(3), 2, "3")
        .expect_err("a:fld paragraphs stay outside single-run editing");
    assert!(matches!(
        field_single,
        EditError::UnsupportedParagraph { .. }
    ));

    assert_eq!(
        deck.set_paragraph_runs(SlideId(999), ObjectId(2), 0, &["x"]),
        Err(EditError::UnknownSlide(SlideId(999)))
    );
    assert_eq!(
        deck.set_paragraph_runs(SlideId(256), ObjectId(99), 0, &["x"]),
        Err(EditError::UnknownObject {
            slide: SlideId(256),
            object: ObjectId(99),
        })
    );
    assert_eq!(
        deck.set_paragraph_runs(SlideId(256), ObjectId(2), 1, &["x"]),
        Err(EditError::ParagraphIndexOutOfRange {
            slide: SlideId(256),
            object: ObjectId(2),
            index: 1,
            paragraphs: 1,
        })
    );
    assert_eq!(
        deck.set_paragraph_runs(SlideId(256), ObjectId(2), 0, &[]),
        Err(EditError::ParagraphRunCountMismatch {
            slide: SlideId(256),
            object: ObjectId(2),
            index: 0,
            expected: 1,
            actual: 0,
        })
    );

    assert_eq!(deck.revision(), 0);
    assert_eq!(deck.snapshot(), before);
    assert_eq!(entries_of(&deck), before_entries);

    // Identical run texts, an empty run list on an empty placeholder and an
    // identical single-run text are all no-ops.
    deck.set_paragraph_runs(SlideId(256), ObjectId(3), 1, &["Mixed ", "formatting"])
        .expect("identical run list is accepted");
    assert_eq!(deck.revision(), 0);
    assert_eq!(entries_of(&deck), before_entries);
    deck.set_paragraph_runs(SlideId(257), ObjectId(2), 0, &[])
        .expect("empty run list on an empty paragraph is a no-op");
    assert_eq!(deck.revision(), 0);
    assert_eq!(entries_of(&deck), before_entries);
    deck.set_paragraph_text(SlideId(256), ObjectId(2), 0, "Quarterly Plan")
        .expect("identical single text is accepted");
    assert_eq!(deck.revision(), 0);
    assert_eq!(entries_of(&deck), before_entries);

    // A failed run edit must not discard the redo branch after undo.
    deck.set_paragraph_text(SlideId(256), ObjectId(2), 0, "Revised")
        .expect("first edit");
    assert_eq!(deck.revision(), 1);
    assert!(deck.undo());
    let failed = deck
        .set_paragraph_runs(SlideId(256), ObjectId(3), 1, &["only one"])
        .expect_err("mismatch after undo");
    assert!(matches!(
        failed,
        EditError::ParagraphRunCountMismatch { .. }
    ));
    assert!(deck.can_redo(), "a failed run edit must keep redo");
    assert!(deck.redo());
    assert_eq!(
        deck.snapshot().slides[0].shapes[0].paragraphs[0].text,
        "Revised"
    );
    assert!(deck.validate().is_ok());
}

#[test]
fn add_slide_materializes_layout_content_placeholders() {
    let fixture = Fixture::placeholders();
    let baseline = fixture.entries.clone();
    let mut deck = editable(fixture.bytes());

    let new_id = deck.add_slide().expect("slide id available");
    assert_eq!(new_id, SlideId(259));
    assert_eq!(deck.revision(), 1);
    let snapshot = deck.snapshot();
    assert_eq!(ids(&snapshot), vec![256, 257, 258, 259]);
    assert_eq!(
        sections(&snapshot),
        vec![
            ("Opening".to_owned(), vec![256, 257]),
            ("Closing".to_owned(), vec![258, 259]),
        ]
    );
    let added = snapshot.slides.last().expect("new slide");
    assert_eq!(added.part, "ppt/slides/slide4.xml");
    assert!(!added.hidden);
    assert_eq!(
        added.shapes.len(),
        2,
        "only content placeholders are cloned: date/footer/slide number are layout chrome"
    );
    assert_eq!(added.shapes[0].id, ObjectId(2));
    assert_eq!(added.shapes[0].name, "Title 1");
    assert_eq!(added.shapes[0].placeholder, title());
    assert_eq!(added.shapes[0].paragraphs[0].text, "");
    assert!(added.shapes[0].paragraphs[0].editable);
    assert_eq!(added.shapes[0].paragraphs[0].run_texts, text(""));
    assert_eq!(added.shapes[1].id, ObjectId(3));
    assert_eq!(added.shapes[1].name, "Content Placeholder 2");
    assert_eq!(added.shapes[1].placeholder, body());
    assert_eq!(added.shapes[1].paragraphs[0].text, "");
    assert!(added.shapes[1].paragraphs[0].editable);
    assert_eq!(added.shapes[1].paragraphs[0].run_texts, text(""));

    let entries = entries_of(&deck);
    let app = std::str::from_utf8(&entries[APP_PART]).expect("UTF-8");
    assert!(app.contains("<Slides>4</Slides>"));
    assert!(app.contains("<HiddenSlides>1</HiddenSlides>"));
    unseen_parts_are_untouched(
        &entries,
        &baseline,
        &[
            THEME_PART,
            MASTER_PART,
            LAYOUT_PART,
            CORE_PART,
            "ppt/presProps.xml",
            "ppt/viewProps.xml",
            "ppt/tableStyles.xml",
            "ppt/slides/slide1.xml",
            "ppt/slides/slide2.xml",
            "ppt/slides/slide3.xml",
        ],
    );
    let new_xml = String::from_utf8(entries["ppt/slides/slide4.xml"].clone()).expect("UTF-8");
    assert!(new_xml.contains("<p:ph type=\"title\"/>"));
    assert!(new_xml.contains("<p:ph type=\"body\" idx=\"1\"/>"));
    assert!(!new_xml.contains("sldNum"));
    assert!(!new_xml.contains("ftr"));
    let new_rels =
        String::from_utf8(entries["ppt/slides/_rels/slide4.xml.rels"].clone()).expect("UTF-8");
    assert!(new_rels.contains("slideLayout1.xml"));
    super::assert_slide_link(&entries, "259", "rId8", "slide4.xml");

    deck.set_paragraph_text(new_id, ObjectId(2), 0, "Plan review")
        .expect("materialized title placeholder is editable");
    deck.set_paragraph_runs(new_id, ObjectId(3), 0, &["Point one"])
        .expect("materialized content placeholder is editable");
    assert_eq!(deck.revision(), 3);
    let snapshot = deck.snapshot();
    assert_eq!(
        snapshot.slides[3].shapes[0].paragraphs[0].text,
        "Plan review"
    );
    assert_eq!(snapshot.slides[3].shapes[1].paragraphs[0].text, "Point one");
    assert_eq!(snapshot.slides[3].shapes[0].placeholder, title());
    assert_eq!(snapshot.slides[3].shapes[1].placeholder, body());
    assert!(deck.validate().is_ok());
    let reopened = editable(deck.to_bytes().expect("serialize"));
    assert_eq!(stable(reopened.snapshot()), stable(deck.snapshot()));
    assert!(reopened.validate().is_ok());
}

#[test]
fn add_slide_falls_back_when_layout_has_no_materializable_text_placeholders() {
    // A picture placeholder cannot be represented by a text-only new slide;
    // the call falls back to the classic single text box instead of cloning a
    // partial or unsupported shape.
    let mut picture_layout = Fixture::placeholders();
    picture_layout.replace(
        LAYOUT_PART,
        "<p:ph type=\"body\" idx=\"1\"/>",
        "<p:ph type=\"pic\" idx=\"1\"/>",
    );
    let mut deck = editable(picture_layout.bytes());
    let new_id = deck.add_slide().expect("add with picture layout");
    assert_eq!(new_id, SlideId(259));
    let snapshot = deck.snapshot();
    let added = snapshot.slides.last().expect("new slide");
    assert_eq!(added.shapes.len(), 1);
    assert_eq!(added.shapes[0].id, ObjectId(2));
    assert_eq!(added.shapes[0].name, "TextBox 1");
    assert_eq!(added.shapes[0].placeholder, None);
    assert_eq!(added.shapes[0].paragraphs[0].text, "");
    assert!(added.shapes[0].paragraphs[0].editable);
    assert!(deck.validate().is_ok());
    let reopened = editable(deck.to_bytes().expect("serialize"));
    assert_eq!(stable(reopened.snapshot()), stable(deck.snapshot()));

    // A layout with only date/footer/slide-number chrome has no content
    // placeholder to materialize, so the same text-box fallback applies.
    let mut chrome_only = Fixture::placeholders();
    chrome_only.replace(LAYOUT_PART, "<p:ph type=\"title\"/>", "<p:ph type=\"dt\"/>");
    chrome_only.replace(
        LAYOUT_PART,
        "<p:ph type=\"body\" idx=\"1\"/>",
        "<p:ph type=\"ftr\" idx=\"1\"/>",
    );
    let mut deck = editable(chrome_only.bytes());
    deck.add_slide().expect("add with chrome-only layout");
    let snapshot = deck.snapshot();
    let added = snapshot.slides.last().expect("new slide");
    assert_eq!(added.shapes.len(), 1);
    assert_eq!(added.shapes[0].name, "TextBox 1");
    assert_eq!(added.shapes[0].placeholder, None);
    assert!(deck.validate().is_ok());
}

#[test]
fn add_slide_preserves_validated_optional_placeholder_attributes() {
    let mut fixture = Fixture::placeholders();
    fixture.replace(
        LAYOUT_PART,
        "<p:ph type=\"title\"/>",
        "<p:ph type=\"title\" orient=\"vert\" sz=\"full\" hasCustomPrompt=\"1\"/>",
    );
    // A layout body placeholder with only `idx` is materialized as an object
    // placeholder (`obj` default) and keeps the binding as written.
    fixture.replace(
        LAYOUT_PART,
        "<p:ph type=\"body\" idx=\"1\"/>",
        "<p:ph idx=\"1\"/>",
    );
    let mut deck = editable(fixture.bytes());
    let new_id = deck.add_slide().expect("add");
    assert_eq!(new_id, SlideId(259));

    let xml = String::from_utf8(entries_of(&deck)["ppt/slides/slide4.xml"].clone()).expect("UTF-8");
    assert!(
        xml.contains("<p:ph type=\"title\" orient=\"vert\" sz=\"full\" hasCustomPrompt=\"1\"/>"),
        "validated optional p:ph attributes must survive materialization: {xml}"
    );
    assert!(xml.contains("<p:ph idx=\"1\"/>"));
    let snapshot = deck.snapshot();
    let added = snapshot.slides.last().expect("new slide");
    assert_eq!(added.shapes.len(), 2);
    assert_eq!(added.shapes[0].placeholder, title());
    assert_eq!(
        added.shapes[1].placeholder,
        Some(PlaceholderRef {
            kind: None,
            idx: Some(1),
        })
    );
    assert_eq!(added.shapes[1].name, "Content Placeholder 2");

    deck.set_paragraph_text(new_id, ObjectId(2), 0, "Optional binding title")
        .expect("title placeholder with optional attributes is editable");
    let reopened = editable(deck.to_bytes().expect("serialize"));
    assert_eq!(stable(reopened.snapshot()), stable(deck.snapshot()));
    assert!(deck.validate().is_ok());
}

#[test]
fn placeholder_deck_duplicate_reorder_hide_and_undo_redo() {
    let fixture = Fixture::placeholders();
    let original_entries = fixture.entries.clone();
    let mut deck = editable(fixture.bytes());
    let initial_snapshot = stable(deck.snapshot());
    let mut snapshots = vec![initial_snapshot.clone()];
    let mut entry_snapshots = vec![original_entries.clone()];

    let copy = deck.duplicate_slide(SlideId(256)).expect("duplicate");
    assert_eq!(copy, SlideId(259));
    let snapshot = deck.snapshot();
    assert_eq!(ids(&snapshot), vec![256, 259, 257, 258]);
    assert_eq!(
        sections(&snapshot),
        vec![
            ("Opening".to_owned(), vec![256, 259, 257]),
            ("Closing".to_owned(), vec![258]),
        ]
    );
    assert_eq!(snapshot.slides[0].shapes, snapshot.slides[1].shapes);
    assert_eq!(snapshot.slides[1].shapes[0].placeholder, title());
    assert_eq!(snapshot.slides[1].shapes[1].placeholder, body());
    let entries = entries_of(&deck);
    assert_eq!(
        entries["ppt/slides/slide4.xml"], original_entries["ppt/slides/slide1.xml"],
        "the duplicated placeholder slide is a byte copy under a new part"
    );
    assert_eq!(
        entries["ppt/slides/slide1.xml"],
        original_entries["ppt/slides/slide1.xml"]
    );
    snapshots.push(stable(snapshot));
    entry_snapshots.push(entries);
    assert!(deck.validate().is_ok());

    deck.set_paragraph_text(copy, ObjectId(2), 0, "Copied placeholder title")
        .expect("edit copy title");
    snapshots.push(stable(deck.snapshot()));
    entry_snapshots.push(entries_of(&deck));
    assert_eq!(deck.revision(), 2);

    deck.set_paragraph_runs(copy, ObjectId(3), 1, &["Copied ", "runs"])
        .expect("edit copy mixed runs");
    snapshots.push(stable(deck.snapshot()));
    entry_snapshots.push(entries_of(&deck));
    assert_eq!(deck.revision(), 3);
    assert_eq!(
        deck.snapshot().slides[0].shapes[1].paragraphs[1].text,
        "Mixed formatting",
        "editing the copy must not change the source"
    );
    assert_eq!(
        deck.snapshot().slides[1].shapes[1].paragraphs[1].run_texts,
        vec!["Copied ".to_owned(), "runs".to_owned()]
    );

    deck.move_slide(1, 2)
        .expect("move copy across the hidden slide");
    let snapshot = deck.snapshot();
    assert_eq!(ids(&snapshot), vec![256, 257, 259, 258]);
    assert_eq!(
        sections(&snapshot),
        vec![
            ("Opening".to_owned(), vec![256, 257, 259]),
            ("Closing".to_owned(), vec![258]),
        ]
    );
    assert_eq!(snapshot.slides[2].shapes[0].placeholder, title());
    assert_eq!(
        snapshot.slides[2].shapes[1].paragraphs[1].run_texts,
        vec!["Copied ".to_owned(), "runs".to_owned()]
    );
    snapshots.push(stable(snapshot));
    entry_snapshots.push(entries_of(&deck));
    assert_eq!(deck.revision(), 4);

    deck.set_slide_hidden(copy, true).expect("hide copy");
    let snapshot = deck.snapshot();
    assert_eq!(hidden(&snapshot), vec![false, true, true, false]);
    snapshots.push(stable(snapshot));
    entry_snapshots.push(entries_of(&deck));
    assert_eq!(deck.revision(), 5);

    let final_entries = entries_of(&deck);
    let app = std::str::from_utf8(&final_entries[APP_PART]).expect("UTF-8");
    assert!(app.contains("<Slides>4</Slides>"));
    assert!(app.contains("<HiddenSlides>2</HiddenSlides>"));
    unseen_parts_are_untouched(
        &final_entries,
        &original_entries,
        &[THEME_PART, MASTER_PART, LAYOUT_PART, CORE_PART],
    );
    let reopened = editable(deck.to_bytes().expect("serialize"));
    assert_eq!(stable(reopened.snapshot()), stable(deck.snapshot()));
    assert!(deck.validate().is_ok());

    for expected_index in (0..5).rev() {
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
    assert_eq!(stable(deck.snapshot()), initial_snapshot);
    assert_eq!(entries_of(&deck), original_entries);
    assert!(!deck.can_undo());

    for expected_index in 1..=5 {
        assert!(deck.redo(), "redo to revision {expected_index}");
        assert_eq!(stable(deck.snapshot()), snapshots[expected_index]);
        assert_eq!(entries_of(&deck), entry_snapshots[expected_index]);
        assert!(deck.validate().is_ok());
    }
    assert!(!deck.can_redo());
    assert_eq!(
        deck.snapshot().slides[2].shapes[1].paragraphs[1].run_texts,
        vec!["Copied ".to_owned(), "runs".to_owned()]
    );
}

#[test]
fn hidden_placeholder_geometry_survives_editing_and_showing_a_copy() {
    use crate::master_theme::{Geometry, ResolutionSource};

    let part = "ppt/slides/slide2.xml";
    let props = r#"<p:spPr><a:xfrm rot="1800000" flipH="1">
        <a:off x="-90000" y="230000"/><a:ext cx="4200000" cy="840000"/>
    </a:xfrm></p:spPr>"#;
    let mut fixture = Fixture::placeholders();
    fixture.replace(part, r#"name="Title 1""#, r#"name="Title 1" hidden="1""#);
    fixture.replace(part, "<p:spPr/>", props);
    let mut deck = editable(fixture.bytes());
    let copy = deck.duplicate_slide(SlideId(257)).expect("copy slide");
    deck.set_paragraph_text(copy, ObjectId(2), 0, "草稿")
        .expect("first run in hidden title");
    deck.set_paragraph_text(copy, ObjectId(3), 0, "Agenda")
        .expect("first run in body");
    deck.set_slide_hidden(copy, false).expect("show copy");
    assert!(deck.undo());
    assert!(deck.snapshot().slides[2].hidden);
    assert!(deck.redo());

    let reopened = editable(deck.to_bytes().expect("save copy"));
    let snapshot = reopened.snapshot();
    let slide = &snapshot.slides[2];
    assert_eq!(slide.id, copy);
    assert!(!slide.hidden);
    assert!(slide.shapes[0].hidden);
    assert_eq!(slide.shapes[0].placeholder, title());
    assert_eq!(slide.shapes[0].paragraphs[0].text, "草稿");
    let resolved = reopened.resolve_slide_element(copy, ObjectId(2)).unwrap();
    assert!(!resolved.visible);
    assert_eq!(resolved.geometry_source, ResolutionSource::SlideElement);
    assert_eq!(
        resolved.geometry,
        Geometry::new(-90_000, 230_000, 4_200_000, 840_000)
    );
    let show = crate::SlideshowDeck::from_snapshot(&snapshot);
    assert_eq!(show.slides()[2].lines, ["Agenda"]);

    let entries = entries_of(&reopened);
    assert_eq!(entries[part], fixture.entries[part]);
    let copied_xml = std::str::from_utf8(&entries[&slide.part]).unwrap();
    assert!(copied_xml.contains(props));
}

#[test]
fn run_edit_handles_self_closing_text_elements() {
    let mut fixture = Fixture::placeholders();
    fixture.replace("ppt/slides/slide1.xml", "<a:t>Mixed </a:t>", "<a:t/>");
    let mut deck = editable(fixture.bytes());
    let snapshot = deck.snapshot();
    assert_eq!(
        snapshot.slides[0].shapes[1].paragraphs[1].run_texts,
        vec![String::new(), "formatting".to_owned()]
    );
    assert!(snapshot.slides[0].shapes[1].paragraphs[1].run_editable);

    deck.set_paragraph_runs(SlideId(256), ObjectId(3), 1, &["now", "changed"])
        .expect("a self-closing a:t is rewritten in place");
    let snapshot = deck.snapshot();
    assert_eq!(
        snapshot.slides[0].shapes[1].paragraphs[1].run_texts,
        vec!["now".to_owned(), "changed".to_owned()]
    );
    assert_eq!(
        snapshot.slides[0].shapes[1].paragraphs[1].text,
        "nowchanged"
    );
    let xml = String::from_utf8(entries_of(&deck)["ppt/slides/slide1.xml"].clone()).expect("UTF-8");
    assert!(
        xml.contains("<a:rPr lang=\"en-US\" sz=\"1800\" i=\"1\" dirty=\"0\"/><a:t>now</a:t></a:r>")
    );

    // Only the first run changes; the unchanged second run is left alone.
    deck.set_paragraph_runs(SlideId(256), ObjectId(3), 1, &["first", "changed"])
        .expect("one run may change while another stays identical");
    let snapshot = deck.snapshot();
    assert_eq!(
        snapshot.slides[0].shapes[1].paragraphs[1].run_texts,
        vec!["first".to_owned(), "changed".to_owned()]
    );
    let xml = String::from_utf8(entries_of(&deck)["ppt/slides/slide1.xml"].clone()).expect("UTF-8");
    assert!(xml.contains("<a:t>first</a:t>"));
    assert!(xml.contains("<a:t>changed</a:t>"));
    let reopened = editable(deck.to_bytes().expect("serialize"));
    assert_eq!(stable(reopened.snapshot()), stable(deck.snapshot()));
    assert!(deck.validate().is_ok());
}

#[test]
fn first_run_insertion_handles_no_end_marker_and_foreign_prefix() {
    // An empty paragraph that only carries a:pPr has no endParaRPr anchor; the
    // first run is appended after the properties.
    let mut fixture = Fixture::placeholders();
    fixture.replace(
        "ppt/slides/slide2.xml",
        "<a:p><a:endParaRPr lang=\"en-US\"/></a:p>",
        "<a:p><a:pPr algn=\"ctr\"/></a:p>",
    );
    let mut deck = editable(fixture.bytes());
    deck.set_paragraph_text(SlideId(257), ObjectId(2), 0, "Centered first run")
        .expect("paragraph without endParaRPr accepts a first run");
    let snapshot = deck.snapshot();
    assert_eq!(
        snapshot.slides[1].shapes[0].paragraphs[0].text,
        "Centered first run"
    );
    let xml = String::from_utf8(entries_of(&deck)["ppt/slides/slide2.xml"].clone()).expect("UTF-8");
    let properties = xml.find("<a:pPr algn=\"ctr\"/>").expect("pPr remains");
    let inserted = xml
        .find("<a:r><a:t>Centered first run</a:t></a:r>")
        .expect("first run inserted");
    assert!(
        properties < inserted,
        "pPr must stay before the inserted run"
    );
    assert!(deck.validate().is_ok());
    let reopened = editable(deck.to_bytes().expect("serialize"));
    assert_eq!(stable(reopened.snapshot()), stable(deck.snapshot()));

    // A producer may bind DrawingML to another prefix; the inserted run must
    // reuse the paragraph's own prefix instead of hardcoding `a:`.
    let mut foreign = Fixture::placeholders();
    let renamed = foreign
        .text("ppt/slides/slide2.xml")
        .replace("xmlns:a=\"", "xmlns:x=\"")
        .replace("<a:", "<x:")
        .replace("</a:", "</x:");
    foreign.set("ppt/slides/slide2.xml", renamed.into_bytes());
    let mut deck = editable(foreign.bytes());
    deck.set_paragraph_text(SlideId(257), ObjectId(2), 0, "Prefixed insertion")
        .expect("foreign DrawingML prefix is reused");
    let xml = String::from_utf8(entries_of(&deck)["ppt/slides/slide2.xml"].clone()).expect("UTF-8");
    assert!(
        xml.contains("<x:r><x:t>Prefixed insertion</x:t></x:r><x:endParaRPr lang=\"en-US\"/>"),
        "inserted run must use the paragraph prefix: {xml}"
    );
    assert_eq!(
        deck.snapshot().slides[1].shapes[0].paragraphs[0].text,
        "Prefixed insertion"
    );
    assert!(deck.validate().is_ok());
    let reopened = editable(deck.to_bytes().expect("serialize"));
    assert_eq!(stable(reopened.snapshot()), stable(deck.snapshot()));
}

#[test]
fn exports_placeholder_evidence_when_requested() {
    let Some(directory) = std::env::var_os("SETJOIN_PPTX_EVIDENCE_DIR") else {
        return;
    };
    let directory = std::path::PathBuf::from(directory);
    std::fs::create_dir_all(&directory).expect("create evidence directory");

    let fixture = Fixture::placeholders();
    let original = fixture.bytes();
    std::fs::write(directory.join("placeholder-original.pptx"), &original)
        .expect("write placeholder fixture");

    let mut deck = editable(original);
    let added = deck.add_slide().expect("add placeholder slide");
    deck.set_paragraph_text(added, ObjectId(2), 0, "Fresh layout slide")
        .expect("edit added title");
    deck.set_paragraph_text(added, ObjectId(3), 0, "First layout point")
        .expect("edit added body");
    let copy = deck
        .duplicate_slide(SlideId(256))
        .expect("duplicate placeholder slide");
    deck.set_paragraph_text(copy, ObjectId(2), 0, "Copied placeholder title")
        .expect("edit copied title");
    deck.set_paragraph_runs(copy, ObjectId(3), 1, &["Copied ", "mixed runs"])
        .expect("edit copied mixed runs");
    deck.move_slide(0, 2).expect("reorder");
    deck.set_slide_hidden(SlideId(258), true).expect("hide");
    deck.set_paragraph_text(
        SlideId(256),
        ObjectId(3),
        0,
        "Revenue grew 15% year over year.",
    )
    .expect("edit original body");
    let edited = deck.to_bytes().expect("serialize");
    std::fs::write(directory.join("placeholder-edited.pptx"), &edited)
        .expect("write edited placeholder deck");
    assert_eq!(
        sha256(deck.original_bytes()),
        deck.original_sha256(),
        "original digest remains available after edits"
    );
    let reopened = editable(edited);
    assert_eq!(stable(reopened.snapshot()), stable(deck.snapshot()));
    assert!(deck.validate().is_ok());
}
