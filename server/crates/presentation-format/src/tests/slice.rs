use crate::tests::fixture::{
    Fixture, APP_PART, CONTENT_TYPES_PART, CORE_PART, LAYOUT_PART, MASTER_PART, PRESENTATION_PART,
    PRESENTATION_RELS_PART, SLIDE_IDS, THEME_PART,
};
use crate::tests::{editable, entries_of, sha256, stable, standard_deck};
use crate::{EditError, ObjectId, PresentationSnapshot, SlideId};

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

type SectionExpectation = (&'static str, Vec<u32>);
type MoveCase = (usize, usize, Vec<u32>, Vec<SectionExpectation>);

#[test]
fn opens_synthetic_deck_with_expected_topology_and_identity() {
    let fixture = Fixture::standard();
    let bytes = fixture.bytes();
    let digest = sha256(&bytes);
    let deck = editable(bytes.clone());
    let snapshot = deck.snapshot();

    assert_eq!(ids(&snapshot), SLIDE_IDS.to_vec());
    assert_eq!(hidden(&snapshot), vec![false, true, false, false]);
    assert_eq!(
        sections(&snapshot),
        vec![
            ("Opening".to_owned(), vec![256, 257]),
            ("Review".to_owned(), vec![258, 259]),
        ]
    );
    assert_eq!(
        snapshot.sections[0].id.as_deref(),
        Some("{11111111-1111-4111-8111-111111111111}")
    );
    assert_eq!(
        snapshot.theme_sha256,
        vec![sha256(&fixture.entries[THEME_PART])]
    );
    assert_eq!(snapshot.slides[0].part, "ppt/slides/slide1.xml");

    let first_shapes: Vec<(u32, &str)> = snapshot.slides[0]
        .shapes
        .iter()
        .map(|shape| (shape.id.get(), shape.name.as_str()))
        .collect();
    assert_eq!(
        first_shapes,
        vec![(2, "Title 1"), (3, "Body 1"), (4, "Note 1")]
    );
    assert_eq!(
        snapshot.slides[0].shapes[0].paragraphs[0].text,
        "Quarterly Plan"
    );
    assert!(snapshot.slides[0].shapes[0].paragraphs[0].editable);
    assert!(!snapshot.slides[0].shapes[2].paragraphs[0].editable);
    assert_eq!(
        snapshot.slides[0].shapes[2].paragraphs[0].text,
        "Mixed formatting"
    );
    assert!(snapshot.slides[0].shapes[2].paragraphs[1].editable);
    assert_eq!(
        snapshot.slides[2].shapes[2].paragraphs[0].text,
        "预算 <草案> & 复核 — Δ 12%"
    );
    assert!(snapshot.slides[2].shapes[2].paragraphs[0].editable);
    assert_eq!(snapshot.revision, 0);
    assert!(!snapshot.can_undo);
    assert!(!snapshot.can_redo);

    assert_eq!(deck.original_bytes(), bytes.as_slice());
    assert_eq!(deck.original_sha256(), digest.as_str());
    assert_eq!(entries_of(&deck), fixture.entries);
    assert_eq!(
        deck.to_bytes().expect("serialize"),
        deck.to_bytes().expect("serialize"),
        "serialization must be deterministic"
    );
    assert!(deck.validate().is_ok());
}

#[test]
fn add_slide_appends_to_last_section_and_round_trips() {
    let fixture = Fixture::standard();
    let baseline = fixture.entries.clone();
    let mut deck = editable(fixture.bytes());

    let new_id = deck.add_slide().expect("slide id available");
    assert_eq!(new_id, SlideId(260));
    assert_eq!(deck.revision(), 1);

    let snapshot = deck.snapshot();
    assert_eq!(ids(&snapshot), vec![256, 257, 258, 259, 260]);
    assert_eq!(
        sections(&snapshot),
        vec![
            ("Opening".to_owned(), vec![256, 257]),
            ("Review".to_owned(), vec![258, 259, 260]),
        ]
    );
    assert!(!snapshot.slides[4].hidden);
    assert_eq!(snapshot.slides[4].part, "ppt/slides/slide5.xml");
    assert_eq!(snapshot.slides[4].shapes.len(), 1);
    assert_eq!(snapshot.slides[4].shapes[0].id, ObjectId(2));
    assert_eq!(snapshot.slides[4].shapes[0].name, "TextBox 1");
    assert_eq!(snapshot.slides[4].shapes[0].paragraphs[0].text, "");
    assert!(snapshot.slides[4].shapes[0].paragraphs[0].editable);

    let entries = entries_of(&deck);
    let app = std::str::from_utf8(&entries[APP_PART]).expect("UTF-8");
    assert!(app.contains("<Slides>5</Slides>"));
    assert!(app.contains("<HiddenSlides>1</HiddenSlides>"));
    for part in [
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
        "ppt/slides/slide4.xml",
    ] {
        assert_eq!(
            entries[part], baseline[part],
            "{part} must be untouched by add_slide"
        );
    }
    super::assert_slide_link(&entries, "260", "rId9", "slide5.xml");
    let new_slide = String::from_utf8(entries["ppt/slides/slide5.xml"].clone()).expect("UTF-8");
    assert!(new_slide.contains("name=\"TextBox 1\""));
    let new_rels =
        String::from_utf8(entries["ppt/slides/_rels/slide5.xml.rels"].clone()).expect("UTF-8");
    assert!(new_rels.contains("slideLayout1.xml"));
    assert!(deck.validate().is_ok());

    deck.set_paragraph_text(new_id, ObjectId(2), 0, "Fresh slide")
        .expect("new slide paragraph is editable");
    assert_eq!(
        deck.snapshot().slides[4].shapes[0].paragraphs[0].text,
        "Fresh slide"
    );
    let reopened = editable(deck.to_bytes().expect("serialize"));
    assert_eq!(stable(reopened.snapshot()), stable(deck.snapshot()));
    assert!(reopened.validate().is_ok());
}

#[test]
fn duplicate_slide_inserts_after_source_and_keeps_source_identity() {
    let fixture = Fixture::standard();
    let baseline = fixture.entries.clone();
    let mut deck = editable(fixture.bytes());
    let baseline_snapshot = deck.snapshot();

    let duplicate_id = deck.duplicate_slide(SlideId(257)).expect("source exists");
    assert_eq!(duplicate_id, SlideId(260));
    let snapshot = deck.snapshot();

    assert_eq!(ids(&snapshot), vec![256, 257, 260, 258, 259]);
    assert_eq!(
        sections(&snapshot),
        vec![
            ("Opening".to_owned(), vec![256, 257, 260]),
            ("Review".to_owned(), vec![258, 259]),
        ]
    );
    assert!(snapshot.slides[2].hidden, "hidden flag belongs to the copy");
    assert_eq!(snapshot.slides[2].part, "ppt/slides/slide5.xml");
    assert_eq!(snapshot.slides[1].id, SlideId(257));
    assert_eq!(snapshot.slides[1].shapes, snapshot.slides[2].shapes);
    assert_eq!(snapshot.slides[1].hidden, snapshot.slides[2].hidden);
    assert_eq!(
        snapshot.slides[0].hidden,
        baseline_snapshot.slides[0].hidden
    );
    assert_eq!(
        snapshot.slides[0].shapes,
        baseline_snapshot.slides[0].shapes
    );
    assert_eq!(snapshot.slides[3].id, SlideId(258));
    assert_eq!(
        snapshot.slides[3].shapes,
        baseline_snapshot.slides[2].shapes
    );

    let entries = entries_of(&deck);
    assert_eq!(
        entries["ppt/slides/slide2.xml"],
        baseline["ppt/slides/slide2.xml"]
    );
    assert_eq!(
        entries["ppt/slides/slide5.xml"],
        baseline["ppt/slides/slide2.xml"]
    );
    assert_eq!(
        entries["ppt/slides/_rels/slide5.xml.rels"],
        baseline["ppt/slides/_rels/slide2.xml.rels"]
    );
    let app = std::str::from_utf8(&entries[APP_PART]).expect("UTF-8");
    assert!(app.contains("<Slides>5</Slides>"));
    assert!(app.contains("<HiddenSlides>2</HiddenSlides>"));
    for part in [
        THEME_PART,
        MASTER_PART,
        LAYOUT_PART,
        CORE_PART,
        "ppt/slides/slide1.xml",
        "ppt/slides/slide3.xml",
        "ppt/slides/slide4.xml",
    ] {
        assert_eq!(
            entries[part], baseline[part],
            "{part} must be untouched by duplicate_slide"
        );
    }
    super::assert_slide_link(&entries, "260", "rId9", "slide5.xml");

    deck.set_paragraph_text(duplicate_id, ObjectId(2), 0, "Copied agenda")
        .expect("copy is editable");
    let after = deck.snapshot();
    assert_eq!(after.slides[1].shapes[0].paragraphs[0].text, "Agenda");
    assert_eq!(
        after.slides[2].shapes[0].paragraphs[0].text,
        "Copied agenda"
    );
    assert_eq!(after.slides[2].shapes[0].id, ObjectId(2));
    assert_eq!(after.slides[2].shapes[0].name, "Title 1");
    assert!(deck.validate().is_ok());

    let reopened = editable(deck.to_bytes().expect("serialize"));
    assert_eq!(stable(reopened.snapshot()), stable(deck.snapshot()));
}

#[test]
fn move_slide_reorders_display_and_sections_without_touching_slide_bytes() {
    let baseline_fixture = Fixture::standard();
    let baseline = baseline_fixture.entries.clone();
    let cases: &[MoveCase] = &[
        (
            0,
            2,
            vec![257, 258, 256, 259],
            vec![("Opening", vec![257]), ("Review", vec![258, 256, 259])],
        ),
        (
            1,
            3,
            vec![256, 258, 259, 257],
            vec![("Opening", vec![256]), ("Review", vec![258, 259, 257])],
        ),
        (
            3,
            0,
            vec![259, 256, 257, 258],
            vec![("Opening", vec![259, 256, 257]), ("Review", vec![258])],
        ),
        (
            2,
            1,
            vec![256, 258, 257, 259],
            vec![("Opening", vec![256, 258, 257]), ("Review", vec![259])],
        ),
        (
            0,
            1,
            vec![257, 256, 258, 259],
            vec![("Opening", vec![257, 256]), ("Review", vec![258, 259])],
        ),
        (
            1,
            0,
            vec![257, 256, 258, 259],
            vec![("Opening", vec![257, 256]), ("Review", vec![258, 259])],
        ),
    ];
    for (from, to, expected_order, expected_sections) in cases {
        let mut deck = editable(baseline_fixture.bytes());
        let original_snapshot = deck.snapshot();
        deck.move_slide(*from, *to).expect("in-range move");
        let snapshot = deck.snapshot();
        assert_eq!(ids(&snapshot), *expected_order, "move {from}->{to}");
        let expected_sections: Vec<(String, Vec<u32>)> = expected_sections
            .iter()
            .map(|(name, ids)| ((*name).to_owned(), ids.clone()))
            .collect();
        assert_eq!(sections(&snapshot), expected_sections, "move {from}->{to}");
        for slide in &snapshot.slides {
            let before = original_snapshot
                .slides
                .iter()
                .find(|candidate| candidate.id == slide.id)
                .expect("slide id is stable");
            assert_eq!(slide.hidden, before.hidden, "hidden flag follows the slide");
            assert_eq!(
                slide.shapes, before.shapes,
                "object identities follow the slide"
            );
            assert_eq!(slide.part, before.part);
        }
        let entries = entries_of(&deck);
        for part in [
            THEME_PART,
            MASTER_PART,
            LAYOUT_PART,
            "ppt/slides/slide1.xml",
            "ppt/slides/slide2.xml",
            "ppt/slides/slide3.xml",
            "ppt/slides/slide4.xml",
        ] {
            assert_eq!(
                entries[part], baseline[part],
                "move {from}->{to} must not alter {part}"
            );
        }
        assert!(deck.validate().is_ok());
        let reopened = editable(deck.to_bytes().expect("serialize"));
        assert_eq!(stable(reopened.snapshot()), stable(deck.snapshot()));
        assert!(reopened.validate().is_ok());
    }
}

#[test]
fn move_indices_are_checked_and_same_index_is_a_noop() {
    let mut deck = standard_deck();
    assert_eq!(
        deck.move_slide(0, 4),
        Err(EditError::SlideIndexOutOfRange { index: 4, len: 4 })
    );
    assert_eq!(
        deck.move_slide(4, 0),
        Err(EditError::SlideIndexOutOfRange { index: 4, len: 4 })
    );
    assert_eq!(deck.revision(), 0);
    assert!(deck.move_slide(2, 2).is_ok());
    assert_eq!(deck.revision(), 0);
    assert_eq!(ids(&deck.snapshot()), SLIDE_IDS.to_vec());
    assert!(deck.validate().is_ok());
}

#[test]
fn deck_without_sections_edits_without_minting_sections() {
    let fixture = Fixture::without_sections();
    let mut deck = editable(fixture.bytes());
    assert!(deck.snapshot().sections.is_empty());
    deck.move_slide(0, 3).expect("in-range move");
    assert_eq!(ids(&deck.snapshot()), vec![257, 258, 259, 256]);
    assert!(deck.snapshot().sections.is_empty());
    let added = deck.add_slide().expect("add");
    assert_eq!(added, SlideId(260));
    assert_eq!(ids(&deck.snapshot()), vec![257, 258, 259, 256, 260]);
    assert!(deck.snapshot().sections.is_empty());
    let duplicate_id = deck.duplicate_slide(SlideId(256)).expect("duplicate");
    assert_eq!(duplicate_id, SlideId(261));
    assert_eq!(ids(&deck.snapshot()), vec![257, 258, 259, 256, 261, 260]);
    assert_eq!(
        deck.duplicate_slide(SlideId(999)).unwrap_err(),
        EditError::UnknownSlide(SlideId(999))
    );
    assert!(deck.validate().is_ok());
    let reopened = editable(deck.to_bytes().expect("serialize"));
    assert_eq!(stable(reopened.snapshot()), stable(deck.snapshot()));
    assert!(reopened.snapshot().sections.is_empty());
}

#[test]
fn hidden_flag_edits_only_the_slide_show_attribute() {
    let fixture = Fixture::standard();
    let baseline = fixture.entries.clone();
    let mut deck = editable(fixture.bytes());

    deck.set_slide_hidden(SlideId(256), true).expect("hide");
    let snapshot = deck.snapshot();
    assert_eq!(hidden(&snapshot), vec![true, true, false, false]);
    let entries = entries_of(&deck);
    let original_xml = String::from_utf8(baseline["ppt/slides/slide1.xml"].clone()).expect("UTF-8");
    let updated_xml = String::from_utf8(entries["ppt/slides/slide1.xml"].clone()).expect("UTF-8");
    let needle = "xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\">";
    let replacement =
        "xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\" show=\"0\">";
    assert_eq!(updated_xml, original_xml.replacen(needle, replacement, 1));
    for part in [
        "ppt/slides/slide2.xml",
        "ppt/slides/slide3.xml",
        "ppt/slides/slide4.xml",
        THEME_PART,
        PRESENTATION_PART,
        LAYOUT_PART,
        MASTER_PART,
    ] {
        assert_eq!(
            entries[part], baseline[part],
            "{part} must be untouched by hiding"
        );
    }

    deck.set_slide_hidden(SlideId(257), false).expect("unhide");
    assert!(!deck.snapshot().slides[1].hidden);
    let entries = entries_of(&deck);
    let slide2 = String::from_utf8(entries["ppt/slides/slide2.xml"].clone()).expect("UTF-8");
    assert!(slide2.contains("show=\"1\""));
    assert!(!slide2.contains("show=\"0\""));

    let snapshot = deck.snapshot();
    assert_eq!(ids(&snapshot), SLIDE_IDS.to_vec());
    assert_eq!(
        sections(&snapshot),
        vec![
            ("Opening".to_owned(), vec![256, 257]),
            ("Review".to_owned(), vec![258, 259]),
        ]
    );
    let reopened = editable(deck.to_bytes().expect("serialize"));
    assert_eq!(stable(reopened.snapshot()), stable(deck.snapshot()));
    assert_eq!(
        hidden(&reopened.snapshot()),
        vec![true, false, false, false]
    );
    assert!(deck.validate().is_ok());
}

#[test]
fn hidden_flag_accepts_boolean_spellings_as_noops() {
    for raw in ["false", "off"] {
        let mut fixture = Fixture::standard();
        fixture.replace(
            "ppt/slides/slide1.xml",
            "<p:sld ",
            &format!("<p:sld show=\"{raw}\" "),
        );
        let mut deck = editable(fixture.bytes());
        assert!(deck.snapshot().slides[0].hidden);
        deck.set_slide_hidden(SlideId(256), true)
            .expect("hidden spelling is a no-op");
        assert_eq!(deck.revision(), 0);
        assert_eq!(
            deck.set_slide_hidden(SlideId(256), true),
            Ok(()),
            "repeating the no-op keeps history unchanged"
        );
        assert_eq!(deck.revision(), 0);
        let entries = entries_of(&deck);
        let xml = String::from_utf8(entries["ppt/slides/slide1.xml"].clone()).expect("UTF-8");
        assert!(
            xml.contains(&format!("show=\"{raw}\"")),
            "equivalent spelling must not be rewritten: {xml}"
        );
        deck.set_slide_hidden(SlideId(256), false)
            .expect("unhide from alternate spelling");
        assert_eq!(deck.revision(), 1);
        assert!(!deck.snapshot().slides[0].hidden);
    }
    for raw in ["true", "on"] {
        let mut fixture = Fixture::standard();
        fixture.replace(
            "ppt/slides/slide2.xml",
            "show=\"0\"",
            &format!("show=\"{raw}\""),
        );
        let mut deck = editable(fixture.bytes());
        assert!(!deck.snapshot().slides[1].hidden);
        deck.set_slide_hidden(SlideId(257), false)
            .expect("visible spelling is a no-op");
        assert_eq!(deck.revision(), 0);
        let entries = entries_of(&deck);
        let xml = String::from_utf8(entries["ppt/slides/slide2.xml"].clone()).expect("UTF-8");
        assert!(
            xml.contains(&format!("show=\"{raw}\"")),
            "equivalent spelling must not be rewritten: {xml}"
        );
        deck.set_slide_hidden(SlideId(257), true)
            .expect("hide from alternate spelling");
        assert_eq!(deck.revision(), 1);
        assert!(deck.snapshot().slides[1].hidden);
    }
}

#[test]
fn max_uint_relationship_id_does_not_hang_and_free_ids_are_reused() {
    let mut fixture = Fixture::standard();
    fixture.replace(
        PRESENTATION_RELS_PART,
        "Id=\"rId8\"",
        "Id=\"rId4294967295\"",
    );
    let mut deck = editable(fixture.bytes());
    assert_eq!(deck.revision(), 0);
    let added = deck.add_slide().expect("a free relationship id remains");
    assert_eq!(added, SlideId(260));
    let copy = deck
        .duplicate_slide(SlideId(256))
        .expect("a second free relationship id remains");
    assert_eq!(copy, SlideId(261));
    let entries = entries_of(&deck);
    let rels = String::from_utf8(entries[PRESENTATION_RELS_PART].clone()).expect("UTF-8");
    assert!(rels.contains("Id=\"rId4294967295\""));
    super::assert_slide_link(&entries, "260", "rId8", "slide5.xml");
    super::assert_slide_link(&entries, "261", "rId9", "slide6.xml");
    let reopened = editable(deck.to_bytes().expect("serialize"));
    assert_eq!(stable(reopened.snapshot()), stable(deck.snapshot()));
    assert!(deck.validate().is_ok());
}

#[test]
fn text_edit_preserves_identity_and_only_rewrites_the_target_run() {
    let fixture = Fixture::standard();
    let baseline = fixture.entries.clone();
    let mut deck = editable(fixture.bytes());
    let before = deck.snapshot();

    deck.set_paragraph_text(SlideId(256), ObjectId(2), 0, "Revised quarterly plan")
        .expect("simple title run is editable");
    let after = deck.snapshot();
    assert_eq!(after.slides[0].shapes[0].id, ObjectId(2));
    assert_eq!(after.slides[0].shapes[0].name, "Title 1");
    assert_eq!(
        after.slides[0].shapes[0].paragraphs[0].text,
        "Revised quarterly plan"
    );
    assert_eq!(after.slides[0].shapes[1..], before.slides[0].shapes[1..]);

    let entries = entries_of(&deck);
    let old_xml = String::from_utf8(baseline["ppt/slides/slide1.xml"].clone()).expect("UTF-8");
    let new_xml = String::from_utf8(entries["ppt/slides/slide1.xml"].clone()).expect("UTF-8");
    assert_eq!(
        new_xml,
        old_xml.replacen(">Quarterly Plan<", ">Revised quarterly plan<", 1),
        "only the target text node may change"
    );
    for part in [
        THEME_PART,
        MASTER_PART,
        LAYOUT_PART,
        PRESENTATION_PART,
        PRESENTATION_RELS_PART,
        CONTENT_TYPES_PART,
        "ppt/slides/slide2.xml",
        "ppt/slides/slide3.xml",
        "ppt/slides/slide4.xml",
    ] {
        assert_eq!(
            entries[part], baseline[part],
            "{part} must be untouched by a text edit"
        );
    }

    deck.set_paragraph_text(SlideId(256), ObjectId(3), 1, "Retention stayed above 92%.")
        .expect("second body paragraph is editable");
    assert_eq!(
        deck.snapshot().slides[0].shapes[1].paragraphs[0].text,
        "Revenue grew 12% year over year."
    );
    assert_eq!(
        deck.snapshot().slides[0].shapes[1].paragraphs[1].text,
        "Retention stayed above 92%."
    );
    assert!(deck.validate().is_ok());
    let reopened = editable(deck.to_bytes().expect("serialize"));
    assert_eq!(stable(reopened.snapshot()), stable(deck.snapshot()));
}

#[test]
fn text_edit_handles_xml_special_characters_unicode_whitespace_and_cr() {
    let mut deck = standard_deck();
    let text = "  预算 <v2> & \"复核\"\n第二行  ";
    deck.set_paragraph_text(SlideId(258), ObjectId(4), 0, text)
        .expect("simple callout run is editable");
    assert_eq!(deck.snapshot().slides[2].shapes[2].paragraphs[0].text, text);
    let xml = String::from_utf8(entries_of(&deck)["ppt/slides/slide3.xml"].clone()).expect("UTF-8");
    assert!(xml.contains("xml:space=\"preserve\""));
    assert!(xml.contains("预算 &lt;v2&gt; &amp; \"复核\""));
    let reopened = editable(deck.to_bytes().expect("serialize"));
    assert_eq!(
        reopened.snapshot().slides[2].shapes[2].paragraphs[0].text,
        text
    );

    let cr_text = "line1\r\nline2\rline3";
    deck.set_paragraph_text(SlideId(256), ObjectId(2), 0, cr_text)
        .expect("CR is representable as a character reference");
    assert_eq!(
        deck.snapshot().slides[0].shapes[0].paragraphs[0].text,
        cr_text
    );
    let xml = String::from_utf8(entries_of(&deck)["ppt/slides/slide1.xml"].clone()).expect("UTF-8");
    assert!(xml.contains("&#13;"));
    let reopened = editable(deck.to_bytes().expect("serialize"));
    assert_eq!(
        reopened.snapshot().slides[0].shapes[0].paragraphs[0].text,
        cr_text
    );

    deck.set_paragraph_text(SlideId(256), ObjectId(3), 0, "")
        .expect("empty text is valid");
    assert_eq!(deck.snapshot().slides[0].shapes[1].paragraphs[0].text, "");
    assert!(deck.snapshot().slides[0].shapes[1].paragraphs[0].editable);
    let reopened = editable(deck.to_bytes().expect("serialize"));
    assert_eq!(
        reopened.snapshot().slides[0].shapes[1].paragraphs[0].text,
        ""
    );
    assert!(deck.validate().is_ok());
}

#[test]
fn text_edit_handles_self_closing_text_and_replaces_xml_space_default() {
    let mut fixture = Fixture::standard();
    fixture.replace(
        "ppt/slides/slide1.xml",
        "<a:t>Quarterly Plan</a:t>",
        "<a:t/>",
    );
    let mut deck = editable(fixture.bytes());
    assert_eq!(deck.snapshot().slides[0].shapes[0].paragraphs[0].text, "");
    assert!(deck.snapshot().slides[0].shapes[0].paragraphs[0].editable);
    deck.set_paragraph_text(SlideId(256), ObjectId(2), 0, "Restored")
        .expect("self-closing a:t is editable");
    assert_eq!(
        deck.snapshot().slides[0].shapes[0].paragraphs[0].text,
        "Restored"
    );
    let reopened = editable(deck.to_bytes().expect("serialize"));
    assert_eq!(stable(reopened.snapshot()), stable(deck.snapshot()));

    let mut fixture = Fixture::standard();
    fixture.replace(
        "ppt/slides/slide1.xml",
        "<a:t>Quarterly Plan</a:t>",
        "<a:t xml:space=\"default\">Quarterly Plan</a:t>",
    );
    let mut deck = editable(fixture.bytes());
    deck.set_paragraph_text(SlideId(256), ObjectId(2), 0, "  padded  ")
        .expect("existing xml:space is upgraded");
    let xml = String::from_utf8(entries_of(&deck)["ppt/slides/slide1.xml"].clone()).expect("UTF-8");
    assert!(xml.contains("<a:t xml:space=\"preserve\">  padded  </a:t>"));
    let reopened = editable(deck.to_bytes().expect("serialize"));
    assert_eq!(
        reopened.snapshot().slides[0].shapes[0].paragraphs[0].text,
        "  padded  "
    );
    assert!(deck.validate().is_ok());
}

#[test]
fn unsupported_edits_fail_without_changing_bytes_or_history() {
    let fixture = Fixture::standard();
    let mut deck = editable(fixture.bytes());
    let before_snapshot = deck.snapshot();
    let before_entries = entries_of(&deck);

    let rich = deck
        .set_paragraph_text(SlideId(256), ObjectId(4), 0, "Changed")
        .unwrap_err();
    assert!(matches!(
        rich,
        EditError::UnsupportedParagraph { slide, object, index: 0, .. }
            if slide == SlideId(256) && object == ObjectId(4)
    ));
    assert_eq!(deck.snapshot(), before_snapshot);
    assert_eq!(deck.revision(), 0);
    assert_eq!(entries_of(&deck), before_entries);

    // The simple tail paragraph of the same shape remains editable.
    deck.set_paragraph_text(SlideId(256), ObjectId(4), 1, "Edited tail")
        .expect("simple tail paragraph is editable");
    let snapshot = deck.snapshot();
    assert_eq!(
        snapshot.slides[0].shapes[2].paragraphs[1].text,
        "Edited tail"
    );
    assert_eq!(
        snapshot.slides[0].shapes[2].paragraphs[0].text,
        "Mixed formatting"
    );

    assert_eq!(
        deck.set_paragraph_text(SlideId(256), ObjectId(99), 0, "x"),
        Err(EditError::UnknownObject {
            slide: SlideId(256),
            object: ObjectId(99),
        })
    );
    assert_eq!(
        deck.set_paragraph_text(SlideId(999), ObjectId(2), 0, "x"),
        Err(EditError::UnknownSlide(SlideId(999)))
    );
    assert_eq!(
        deck.set_paragraph_text(SlideId(256), ObjectId(2), 1, "x"),
        Err(EditError::ParagraphIndexOutOfRange {
            slide: SlideId(256),
            object: ObjectId(2),
            index: 1,
            paragraphs: 1,
        })
    );
    let invalid = deck
        .set_paragraph_text(SlideId(256), ObjectId(2), 0, "bad\u{0}text")
        .unwrap_err();
    assert!(matches!(invalid, EditError::InvalidText(_)));
    let invalid_c1 = deck
        .set_paragraph_text(SlideId(256), ObjectId(2), 0, "bad\u{1}text")
        .unwrap_err();
    assert!(matches!(invalid_c1, EditError::InvalidText(_)));
    assert_eq!(
        deck.snapshot().slides[0].shapes[0].paragraphs[0].text,
        "Quarterly Plan"
    );
    assert!(deck.validate().is_ok());
}

#[test]
fn theme_master_layout_and_core_properties_are_byte_identical_after_all_edits() {
    let fixture = Fixture::standard();
    let baseline = fixture.entries.clone();
    let mut deck = editable(fixture.bytes());

    let new_id = deck.add_slide().expect("add");
    deck.set_paragraph_text(new_id, ObjectId(2), 0, "Added")
        .expect("edit new");
    let copy = deck.duplicate_slide(SlideId(258)).expect("duplicate");
    deck.set_paragraph_text(copy, ObjectId(2), 0, "Copied budget")
        .expect("edit copy");
    deck.move_slide(5, 0).expect("move");
    deck.set_slide_hidden(SlideId(259), true).expect("hide");
    deck.set_paragraph_text(SlideId(258), ObjectId(3), 0, "Plan: 1,250,000 EUR")
        .expect("edit original");

    let entries = entries_of(&deck);
    let app = std::str::from_utf8(&entries[APP_PART]).expect("UTF-8");
    assert!(app.contains("<Slides>6</Slides>"));
    assert!(app.contains("<HiddenSlides>2</HiddenSlides>"));
    for part in [
        THEME_PART,
        MASTER_PART,
        LAYOUT_PART,
        CORE_PART,
        "ppt/presProps.xml",
        "ppt/viewProps.xml",
        "ppt/tableStyles.xml",
        "ppt/slideMasters/_rels/slideMaster1.xml.rels",
        "ppt/slideLayouts/_rels/slideLayout1.xml.rels",
    ] {
        assert_eq!(
            entries[part], baseline[part],
            "{part} must be preserved byte-for-byte"
        );
    }
    for part in ["ppt/slides/slide1.xml", "ppt/slides/slide2.xml"] {
        assert_eq!(
            entries[part], baseline[part],
            "{part} was not edited and must be unchanged"
        );
    }
    let slide4 = String::from_utf8(entries["ppt/slides/slide4.xml"].clone()).expect("UTF-8");
    assert!(slide4.contains("show=\"0\""), "slide 4 was hidden");
    assert_eq!(
        deck.snapshot().theme_sha256,
        vec![sha256(&baseline[THEME_PART])]
    );
    let first = deck.to_bytes().expect("serialize");
    let second = deck.to_bytes().expect("serialize");
    assert_eq!(first, second, "ZIP serialization must be deterministic");
    let reopened = editable(first);
    assert_eq!(stable(reopened.snapshot()), stable(deck.snapshot()));
    assert!(reopened.validate().is_ok());
    assert!(deck.validate().is_ok());
}

#[test]
fn exports_synthetic_evidence_when_requested() {
    let Some(directory) = std::env::var_os("SETJOIN_PPTX_EVIDENCE_DIR") else {
        return;
    };
    let directory = std::path::PathBuf::from(directory);
    std::fs::create_dir_all(&directory).expect("create evidence directory");

    let fixture = Fixture::standard();
    let original = fixture.bytes();
    std::fs::write(directory.join("fixture-original.pptx"), &original)
        .expect("write original fixture");

    let mut deck = editable(original);
    let added = deck.add_slide().expect("add");
    deck.set_paragraph_text(added, ObjectId(2), 0, "Fresh slide from the narrow slice")
        .expect("edit new slide");
    let copy = deck.duplicate_slide(SlideId(257)).expect("duplicate");
    deck.set_paragraph_text(copy, ObjectId(2), 0, "Copied agenda")
        .expect("edit copy");
    deck.move_slide(0, 3).expect("move");
    deck.set_slide_hidden(SlideId(258), true).expect("hide");
    deck.set_paragraph_text(SlideId(259), ObjectId(3), 0, "Publish the reviewed deck.")
        .expect("edit original");
    let edited = deck.to_bytes().expect("serialize");
    std::fs::write(directory.join("edited-slice.pptx"), &edited).expect("write edited deck");
    assert_eq!(
        sha256(deck.original_bytes()),
        deck.original_sha256(),
        "original digest remains available after edits"
    );
    let reopened = editable(edited);
    assert_eq!(stable(reopened.snapshot()), stable(deck.snapshot()));
    assert!(deck.validate().is_ok());
}

#[test]
fn add_reapply_and_duplicate_survive_rebound_package_and_shape_prefixes() {
    use crate::master_theme::{Geometry, PlaceholderId};
    use crate::{PlaceholderKind, PlaceholderRef};
    const FIRST: &str = "ppt/slides/slide1.xml";
    let mut fixture = Fixture::standard();
    fixture.replace(LAYOUT_PART, "</p:spTree>", r#"<p:sp><p:nvSpPr><p:cNvPr id="2" name="Body"/><p:cNvSpPr/><p:nvPr><p:ph type="body" idx="7"/></p:nvPr></p:nvSpPr>
        <p:spPr><a:xfrm><a:off x="40" y="50"/><a:ext cx="600" cy="700"/></a:xfrm></p:spPr></p:sp></p:spTree>"#);
    fixture.replace(FIRST, r#"id="1" name="""#, r#"id="5" name="""#);
    for part in [FIRST, LAYOUT_PART, PRESENTATION_PART] {
        let renamed = fixture
            .text(part)
            .replace("xmlns:p=", r#"xmlns:p="urn:other" xmlns:ppt="#)
            .replace("<p:", "<ppt:")
            .replace("</p:", "</ppt:")
            .replace("xmlns:a=", r#"xmlns:a="urn:other" xmlns:draw="#)
            .replace("<a:", "<draw:")
            .replace("</a:", "</draw:")
            .replace("xmlns:r=", r#"xmlns:r="urn:other" xmlns:rel="#)
            .replace("r:id=", "rel:id=")
            .replace("xmlns:p14=", "xmlns:sec=")
            .replace("p14:", "sec:");
        fixture.set(part, renamed);
    }
    for part in [PRESENTATION_RELS_PART, "ppt/slides/_rels/slide1.xml.rels"] {
        let rels = fixture
            .text(part)
            .replace("xmlns=", r#"xmlns="urn:other" xmlns:pkg="#)
            .replace("<Relationship", "<pkg:Relationship")
            .replace("</Relationships>", "</pkg:Relationships>");
        fixture.set(part, rels);
    }
    let types = fixture
        .text(CONTENT_TYPES_PART)
        .replace("xmlns=", r#"xmlns="urn:other" xmlns:ct="#)
        .replace("<Types", "<ct:Types")
        .replace("<Default", "<ct:Default")
        .replace("<Override", "<ct:Override")
        .replace("</Types>", "</ct:Types>");
    fixture.set(CONTENT_TYPES_PART, types);

    let mut deck = editable(fixture.bytes());
    let added = deck.add_slide().expect("new slide");
    deck.reapply_layout(SlideId(256), LAYOUT_PART)
        .expect("missing placeholder");
    let copy = deck.duplicate_slide(SlideId(256)).expect("copy");
    deck.set_paragraph_text(copy, ObjectId(6), 0, "Rebound")
        .expect("edit copy");
    let entries = entries_of(&deck);
    super::assert_slide_link(&entries, "260", "rId9", "slide5.xml");
    super::assert_slide_link(&entries, "261", "rId10", "slide6.xml");
    assert_eq!(entries[LAYOUT_PART], fixture.entries[LAYOUT_PART]);
    let mut reopened = editable(deck.to_bytes().expect("save"));
    let snapshot = reopened.snapshot();
    assert_eq!(snapshot, stable(deck.snapshot()));
    assert_eq!(snapshot.sections[0].slide_ids[1], copy);
    assert_eq!(snapshot.sections[1].slide_ids.last(), Some(&added));
    assert_eq!(snapshot.slides[0].shapes[3].id, ObjectId(6));
    assert_eq!(snapshot.slides[0].shapes[3].paragraphs[0].text, "");
    assert_eq!(snapshot.slides[1].shapes[3].paragraphs[0].text, "Rebound");
    assert_eq!(
        snapshot.slides[1].shapes[3].placeholder,
        Some(PlaceholderRef::exact(PlaceholderKind::Body, 7))
    );
    for (slide, object) in [
        (SlideId(256), ObjectId(6)),
        (copy, ObjectId(6)),
        (added, ObjectId(2)),
    ] {
        let resolved = reopened
            .resolve_slide_element(slide, object)
            .expect("resolve");
        assert_eq!(resolved.placeholder, Some(PlaceholderId(7)));
        assert_eq!(resolved.geometry, Geometry::new(40, 50, 600, 700));
        reopened.reapply_layout(slide, LAYOUT_PART).expect("repeat");
    }
    assert_eq!(reopened.revision(), 0);
    assert_eq!(entries_of(&reopened), entries);
}
