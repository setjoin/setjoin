//! D01 (#996) edit, save and continue editing a synthetic PresentationML package.

use fixture::{Fixture, APP_PART, CONTENT_TYPES_PART, PRESENTATION_PART, PRESENTATION_RELS_PART};
use setjoin_presentation_format::{
    open, EditError, ObjectId, PresentationDocument, ReadOnlyCode, SlideId,
};
use sha2::{Digest, Sha256};

#[path = "../src/tests/fixture.rs"]
#[allow(dead_code)]
mod fixture;

// Supply the crate-local fixture's ZIP writer and inspect saves independently of open().
mod archive {
    use std::io::{Cursor, Read, Write};

    pub type Entries = std::collections::BTreeMap<String, Vec<u8>>;

    pub fn write_archive(entries: &Entries) -> zip::result::ZipResult<Vec<u8>> {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in entries {
            zip.start_file(name.as_str(), zip::write::SimpleFileOptions::default())?;
            zip.write_all(data)?;
        }
        Ok(zip.finish()?.into_inner())
    }

    pub fn unpack(bytes: &[u8]) -> super::Fixture {
        let mut zip = zip::ZipArchive::new(Cursor::new(bytes)).expect("saved PPTX");
        let mut entries = Entries::new();
        for index in 0..zip.len() {
            let mut file = zip.by_index(index).expect("package part");
            let name = file.name().expect("part name").into_owned();
            let mut data = Vec::new();
            file.read_to_end(&mut data).expect("part payload");
            assert!(entries.insert(name, data).is_none(), "duplicate part");
        }
        super::Fixture { entries }
    }
}

const PRESENTATION_NS: &str = "http://schemas.openxmlformats.org/presentationml/2006/main";
const SECTION_NS: &str = "http://schemas.microsoft.com/office/powerpoint/2010/main";
const PACKAGE_NS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const CONTENT_NS: &str = "http://schemas.openxmlformats.org/package/2006/content-types";
const FIRST: SlideId = SlideId(256);
const TITLE: ObjectId = ObjectId(2);
const BODY: ObjectId = ObjectId(3);

fn editable(bytes: Vec<u8>) -> PresentationDocument {
    open(bytes).into_editable().expect("editable PPTX")
}

fn save_and_reopen(deck: &PresentationDocument) -> PresentationDocument {
    let mut expected = deck.snapshot();
    let saved = deck.to_bytes().expect("save");
    assert_eq!(deck.snapshot(), expected, "save changed edit history");
    let reopened = editable(saved.clone());
    assert_eq!(reopened.original_bytes(), saved.as_slice());
    assert_eq!(reopened.to_bytes().expect("resave"), saved);

    // Only the history cursor and its navigation flags are session-local.
    expected.revision = 0;
    expected.can_undo = false;
    expected.can_redo = false;
    assert_eq!(reopened.snapshot(), expected);
    reopened
}

fn edit_and_save(source: &Fixture) -> PresentationDocument {
    let original = source.bytes();
    let mut deck = editable(original.clone());
    let before = deck.snapshot();

    let added = deck.add_slide().expect("add from layout");
    assert_eq!(added, SlideId(259));
    deck.set_paragraph_text(added, TITLE, 0, "New title")
        .unwrap();
    let copy = deck.duplicate_slide(FIRST).expect("duplicate first slide");
    assert_eq!(copy, SlideId(260));
    assert_eq!(
        deck.snapshot().sections[0].slide_ids,
        [FIRST, copy, SlideId(257)]
    );
    deck.set_paragraph_runs(copy, BODY, 1, &["Revised ", "plan"])
        .unwrap();
    let before_move = deck.to_bytes().unwrap();
    deck.move_slide(1, 3).unwrap();
    deck.set_slide_hidden(SlideId(258), true).unwrap();
    let edited = deck.to_bytes().unwrap();
    assert_eq!(deck.revision(), 6);
    assert!(deck.undo());
    assert!(deck.undo());
    assert_eq!(deck.to_bytes().unwrap(), before_move);
    assert!(deck.redo());
    assert!(deck.redo());
    assert_eq!(deck.to_bytes().unwrap(), edited);

    let reopened = save_and_reopen(&deck);
    assert_eq!(deck.original_bytes(), original.as_slice());
    assert_eq!(
        deck.original_sha256(),
        format!("{:x}", Sha256::digest(&original))
    );
    let after = reopened.snapshot();
    let mut sections = before.sections;
    sections[1].slide_ids.extend([copy, added]);
    assert_eq!(after.sections, sections);
    assert_eq!(after.theme_sha256, before.theme_sha256);
    let [first, second, third, duplicate, new] = after.slides.as_slice() else {
        panic!("expected three original slides, a copy and a new slide");
    };
    assert_eq!(first, &before.slides[0]);
    assert_eq!(second, &before.slides[1]);
    let mut hidden = before.slides[2].clone();
    hidden.hidden = true;
    assert_eq!(third, &hidden);
    assert_eq!(duplicate.id, copy);
    assert!(!duplicate.hidden);
    assert_eq!(duplicate.part, "ppt/slides/slide5.xml");
    let mixed = &duplicate.shapes[1].paragraphs[1];
    assert_eq!(mixed.run_texts, ["Revised ", "plan"]);
    assert!(mixed.run_editable && !mixed.editable);
    assert_eq!(new.id, added);
    assert!(!new.hidden);
    assert_eq!(new.part, "ppt/slides/slide4.xml");
    assert_eq!(new.shapes.len(), 2, "layout chrome must stay on the layout");
    for (shape, template) in new.shapes.iter().zip(&first.shapes) {
        assert_eq!(shape.id, template.id);
        assert_eq!(shape.name, template.name);
        assert_eq!(shape.placeholder, template.placeholder);
        assert!(shape.placeholder.is_some());
    }
    assert_eq!(new.shapes[0].paragraphs[0].text, "New title");
    assert_eq!(new.shapes[1].paragraphs[0].text, "");

    reopened
}

fn xml<'a>(parts: &'a Fixture, name: &str) -> roxmltree::Document<'a> {
    let text = std::str::from_utf8(&parts.entries[name]).expect("UTF-8 package part");
    roxmltree::Document::parse(text).expect("well-formed XML")
}

fn assert_package_parts(source: &Fixture, parts: &Fixture) {
    // Each new slide adds one slide part and one layout relationship part.
    assert_eq!(parts.entries.len(), source.entries.len() + 4);
    for (name, data) in &source.entries {
        if !matches!(
            name.as_str(),
            PRESENTATION_PART
                | PRESENTATION_RELS_PART
                | CONTENT_TYPES_PART
                | APP_PART
                | "ppt/slides/slide3.xml"
        ) {
            assert_eq!(&parts.entries[name], data, "{name}");
        }
    }
    assert_eq!(
        parts.text(APP_PART),
        source
            .text(APP_PART)
            .replace("<Slides>3</Slides>", "<Slides>5</Slides>")
            .replace(
                "<HiddenSlides>1</HiddenSlides>",
                "<HiddenSlides>2</HiddenSlides>"
            )
    );
    const REL_NS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    let manifest = xml(parts, PRESENTATION_PART);
    let rels = xml(parts, PRESENTATION_RELS_PART);
    let types = xml(parts, CONTENT_TYPES_PART);
    for (id, rid, target) in [
        ("259", "rId8", "slides/slide4.xml"),
        ("260", "rId9", "slides/slide5.xml"),
    ] {
        assert!(manifest.descendants().any(|node| {
            node.has_tag_name((PRESENTATION_NS, "sldId"))
                && node.attribute("id") == Some(id)
                && node.attribute((REL_NS, "id")) == Some(rid)
        }));
        assert_eq!(
            manifest
                .descendants()
                .filter(|node| {
                    node.has_tag_name((SECTION_NS, "sldId")) && node.attribute("id") == Some(id)
                })
                .count(),
            1
        );
        assert!(rels.root_element().children().any(|node| {
            node.has_tag_name((PACKAGE_NS, "Relationship"))
                && node.attribute("Id") == Some(rid)
                && node.attribute("Type")
                    == Some(
                        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide",
                    )
                && node.attribute("Target") == Some(target)
        }));
        let part = format!("/ppt/{target}");
        assert!(types.root_element().children().any(|node| {
            node.has_tag_name((CONTENT_NS, "Override"))
                && node.attribute("PartName") == Some(part.as_str())
                && node.attribute("ContentType")
                    == Some(
                        "application/vnd.openxmlformats-officedocument.presentationml.slide+xml",
                    )
        }));
    }
    assert_eq!(
        parts.entries["ppt/slides/_rels/slide5.xml.rels"],
        source.entries["ppt/slides/_rels/slide1.xml.rels"]
    );
    assert!(parts
        .text("ppt/slides/_rels/slide4.xml.rels")
        .contains(r#"Target="../slideLayouts/slideLayout1.xml""#));
    assert_eq!(
        parts.text("ppt/slides/slide3.xml"),
        source
            .text("ppt/slides/slide3.xml")
            .replacen("><p:cSld>", r#" show="0"><p:cSld>"#, 1)
    );
    // Comparing the entire copy also checks run styling, names and placeholder bindings.
    let expected_copy = source
        .text("ppt/slides/slide1.xml")
        .replace(
            "<a:t>Mixed </a:t>",
            r#"<a:t xml:space="preserve">Revised </a:t>"#,
        )
        .replace("<a:t>formatting</a:t>", "<a:t>plan</a:t>");
    assert_eq!(parts.text("ppt/slides/slide5.xml"), expected_copy);
}

#[test]
fn copied_runs_and_layout_placeholders_survive_two_edit_sessions() {
    let source = Fixture::placeholders();
    let mut reopened = edit_and_save(&source);
    let mut parts = archive::unpack(reopened.original_bytes());
    assert_package_parts(&source, &parts);
    let continued = " Continued <Q2> & 预算 ";
    reopened
        .set_paragraph_text(SlideId(260), TITLE, 0, continued)
        .unwrap();
    let final_deck = save_and_reopen(&reopened);
    let final_state = final_deck.snapshot();
    assert_eq!(
        final_state.slides[3].shapes[0].paragraphs[0].text,
        continued
    );
    parts.replace(
        "ppt/slides/slide5.xml",
        "<a:t>Quarterly Plan</a:t>",
        r#"<a:t xml:space="preserve"> Continued &lt;Q2&gt; &amp; 预算 </a:t>"#,
    );
    assert_eq!(
        archive::unpack(final_deck.original_bytes()).entries,
        parts.entries
    );
}

#[test]
fn refused_and_identical_edits_preserve_the_saved_revision_and_duplicate_redo() {
    let mut deck = editable(Fixture::placeholders().bytes());
    deck.set_paragraph_text(SlideId(257), TITLE, 0, "Agenda")
        .unwrap();
    let baseline = deck.to_bytes().unwrap();
    let copy = deck.duplicate_slide(FIRST).unwrap();
    let duplicated = deck.to_bytes().unwrap();
    assert!(deck.undo());
    let pending = deck.snapshot();
    assert!(pending.can_redo);
    assert_eq!(
        deck.set_paragraph_runs(FIRST, BODY, 1, &["flattened"]),
        Err(EditError::ParagraphRunCountMismatch {
            slide: FIRST,
            object: BODY,
            index: 1,
            expected: 2,
            actual: 1,
        })
    );
    assert!(matches!(
        deck.set_paragraph_text(SlideId(258), BODY, 2, "overwrite field"),
        Err(EditError::UnsupportedParagraph { .. })
    ));
    deck.set_paragraph_text(SlideId(257), TITLE, 0, "Agenda")
        .unwrap();
    assert_eq!(deck.snapshot(), pending);
    assert_eq!(deck.to_bytes().unwrap(), baseline);
    let saved = save_and_reopen(&deck);
    assert_eq!(
        saved.snapshot().slides[1].shapes[0].paragraphs[0].text,
        "Agenda"
    );
    assert!(deck.redo());
    assert_eq!(deck.to_bytes().unwrap(), duplicated);
    assert_eq!(save_and_reopen(&deck).snapshot().slides[1].id, copy);
    assert!(deck.undo());
    deck.set_slide_hidden(SlideId(257), false).unwrap();
    assert!(!deck.redo());
    let branch = save_and_reopen(&deck).snapshot();
    assert_eq!(branch.slides.len(), 3);
    assert!(!branch.slides[1].hidden);
}

#[test]
fn missing_section_membership_on_reopen_preserves_the_entire_input() {
    let mut deck = editable(Fixture::placeholders().bytes());
    let added = deck.add_slide().unwrap();
    let mut parts = archive::unpack(&deck.to_bytes().unwrap());
    let id = added.to_string();
    let range = xml(&parts, PRESENTATION_PART)
        .descendants()
        .find(|node| {
            node.has_tag_name((SECTION_NS, "sldId")) && node.attribute("id") == Some(id.as_str())
        })
        .expect("new slide's section membership")
        .range();
    let mut presentation = parts.text(PRESENTATION_PART);
    presentation.replace_range(range, "");
    parts.set(PRESENTATION_PART, presentation);
    let damaged = parts.bytes();
    let recovery = open(damaged.clone())
        .into_read_only()
        .expect("incomplete section");
    assert!(recovery.has_code(ReadOnlyCode::InconsistentSections));
    assert_eq!(
        recovery.original_sha256(),
        format!("{:x}", Sha256::digest(&damaged))
    );
    assert_eq!(recovery.into_original_bytes(), damaged);
}
