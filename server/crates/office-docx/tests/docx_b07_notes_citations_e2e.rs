//! B07 (#1071) note identities and citation results in saved DOCX copies.

mod support;

use setjoin_office_docx::footnote_ref_integrity::{validate, Counts, Error as NoteError};
use setjoin_office_docx::references::{
    CitationStyle::{Apa, Ieee},
    NoteKind::{Endnote, Footnote},
    ReferenceDocument, ReferenceError, Source,
};
use support::{document_text, package_with_body, unzip, WML};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn source(id: &str, author: &str, title: &str) -> Source {
    Source {
        id: id.into(),
        author: author.into(),
        title: title.into(),
        year: "2025".into(),
    }
}

// Open recomputes displays from instructions even when the saved results are stale.
fn saved_text(bytes: &[u8]) -> Vec<String> {
    let xml = document_text(bytes);
    let doc = roxmltree::Document::parse(&xml).expect("saved document XML");
    doc.descendants()
        .filter(|n| n.has_tag_name((WML, "p")))
        .map(|p| {
            let mut text = String::new();
            for n in p
                .descendants()
                .filter(|n| n.tag_name().namespace() == Some(WML))
            {
                match n.tag_name().name() {
                    "t" => text.push_str(n.text().unwrap_or_default()),
                    "br" => text.push('\n'),
                    "tab" => text.push('\t'),
                    _ => {}
                }
            }
            text
        })
        .collect()
}

#[test]
fn note_kinds_renumber_independently_without_changing_citations() -> TestResult {
    let input =
        package_with_body("<w:p/><w:p/><w:p><w:r><w:t>Appendix</w:t></w:r></w:p><w:sectPr/>");
    let mut doc = ReferenceDocument::open(&input)?;
    doc.upsert_source(&source("map", "Li", "Maps & Tides"))?;
    for paragraph in 0..2 {
        doc.insert_citation(paragraph, "map")?;
    }
    doc.insert_bibliography()?;
    doc.insert_note(0, Footnote, "Superseded")?;
    doc.insert_note(0, Endnote, "Survey log")?;
    doc.insert_note(1, Footnote, "Scale")?;
    doc.insert_note(1, Endnote, "Depth")?;
    let original = doc.save()?;
    let mut edited = ReferenceDocument::open(&original)?;
    edited.move_note(1, 2)?;
    edited.delete_note(0)?;
    edited.set_note_text(1, "Depth\t<5 m\r\n潮位 & datum")?;

    let copy = edited.save()?;
    let parts = unzip(&copy);
    assert_eq!(
        validate(
            std::str::from_utf8(&parts["word/document.xml"])?,
            Some(std::str::from_utf8(&parts["word/footnotes.xml"])?),
            Some(std::str::from_utf8(&parts["word/endnotes.xml"])?),
        )?,
        Counts {
            footnotes: 1,
            endnotes: 2,
        }
    );
    let reopened = ReferenceDocument::open(&copy)?;
    assert_eq!(
        reopened
            .notes()
            .iter()
            .map(|n| (n.kind, n.id, n.number, n.paragraph, n.text.as_str()))
            .collect::<Vec<_>>(),
        [
            (Footnote, 1, 1, 1, "Scale"),
            (Endnote, 1, 1, 1, "Depth\t<5 m\n潮位 & datum"),
            (Endnote, 2, 2, 2, "Survey log"),
        ]
    );
    assert_eq!(reopened.citations(), doc.citations());
    assert_eq!(
        saved_text(&copy),
        [
            "(Li, 2025)",
            "(Li, 2025)",
            "Appendix",
            "Li. (2025). Maps & Tides."
        ]
    );
    Ok(())
}

#[test]
fn moving_a_paragraph_forward_renumbers_both_note_kinds_and_grouped_citations() -> TestResult {
    let input = package_with_body(
        r#"<w:p><w:fldSimple w:instr="CITATION map"/></w:p>
           <w:p><w:fldSimple w:instr="CITATION tide \m bay"/></w:p>
           <w:p><w:fldSimple w:instr="CITATION bay \m map"/></w:p>"#,
    );
    let mut doc = ReferenceDocument::open(&input)?;
    doc.set_style(Ieee)?;
    doc.upsert_source(&source("bay", "Ali", "Harbor"))?;
    doc.upsert_source(&source("map", "Li", "Atlas"))?;
    doc.upsert_source(&source("tide", "Zhu", "Tides"))?;
    doc.insert_bibliography()?;
    doc.insert_note(0, Footnote, "Scale")?;
    doc.insert_note(0, Endnote, "Edition")?;
    doc.insert_note(1, Footnote, "Datum")?;
    doc.insert_note(2, Footnote, "Depth")?;
    doc.insert_note(2, Endnote, "Survey")?;

    // The first mention of map shifts from a standalone field to a group member.
    doc.move_paragraph(0, 2)?;
    assert_eq!(
        doc.bibliography()
            .iter()
            .map(|entry| entry.source_id.as_str())
            .collect::<Vec<_>>(),
        ["tide", "bay", "map"]
    );
    let saved = doc.save()?;
    assert_eq!(
        saved_text(&saved),
        [
            "[1]; [2]",
            "[2]; [3]",
            "[3]",
            "[1] Zhu, “Tides,” 2025.\n[2] Ali, “Harbor,” 2025.\n[3] Li, “Atlas,” 2025.",
        ]
    );
    let reopened = ReferenceDocument::open(&saved)?;
    assert_eq!(
        reopened
            .notes()
            .iter()
            .map(|n| (n.kind, n.id, n.number, n.paragraph, n.text.as_str()))
            .collect::<Vec<_>>(),
        [
            (Footnote, 1, 1, 0, "Datum"),
            (Footnote, 2, 2, 1, "Depth"),
            (Endnote, 1, 1, 1, "Survey"),
            (Footnote, 3, 3, 2, "Scale"),
            (Endnote, 2, 2, 2, "Edition"),
        ]
    );
    assert_eq!(
        reopened
            .citations()
            .iter()
            .map(|c| (c.paragraph, c.source_id.as_str(), c.display.as_str()))
            .collect::<Vec<_>>(),
        [
            (0, "tide", "[1]"),
            (0, "bay", "[2]"),
            (1, "bay", "[2]"),
            (1, "map", "[3]"),
            (2, "map", "[3]"),
        ]
    );
    Ok(())
}

#[test]
fn a_definition_in_the_other_note_part_cannot_resolve_a_dangling_reference() {
    let body = r#"<w:p><w:r><w:footnoteReference w:id="7"/></w:r>
        <w:r><w:endnoteReference w:id="7"/></w:r></w:p>"#;
    for (missing, foot_id, end_id) in [(Footnote, 8, 7), (Endnote, 7, 8)] {
        let foot = format!(
            r#"<w:footnotes xmlns:w="{WML}">
                <w:footnote w:id="{foot_id}"><w:p/></w:footnote>
            </w:footnotes>"#
        );
        let end = format!(
            r#"<w:endnotes xmlns:w="{WML}">
                <w:endnote w:id="{end_id}"><w:p/></w:endnote>
            </w:endnotes>"#
        );
        let input = support::package_with_parts(
            body,
            &[
                ("word/footnotes.xml", foot.as_bytes()),
                ("word/endnotes.xml", end.as_bytes()),
            ],
        );
        assert_eq!(
            validate(&document_text(&input), Some(&foot), Some(&end)),
            Err(NoteError::MissingDefinition(missing, 7))
        );
        assert!(matches!(
            ReferenceDocument::open(&input),
            Err(ReferenceError::Invalid(
                "missing or repeated note reference"
            ))
        ));
    }
}

#[test]
fn grouped_citation_rejects_a_trailing_switch_without_a_source_tag() {
    let input = package_with_body(r#"<w:p><w:fldSimple w:instr="CITATION map \m "/></w:p>"#);
    assert!(matches!(
        ReferenceDocument::open(&input),
        Err(ReferenceError::Invalid("missing citation tag"))
    ));
}

#[test]
fn repairing_then_promoting_a_group_member_reorders_the_saved_bibliography() -> TestResult {
    let input = package_with_body(
        r#"<w:p>
            <w:r><w:fldChar w:fldCharType="begin"/></w:r>
            <w:r><w:instrText>CITATION Tide \l 1033 \m ti</w:instrText></w:r>
            <w:r><w:instrText>de \m Tide</w:instrText></w:r>
            <w:r><w:fldChar w:fldCharType="separate"/></w:r>
            <w:r><w:t>old</w:t></w:r><w:r><w:tab/><w:t>label</w:t></w:r>
            <w:r><w:fldChar w:fldCharType="end"/></w:r>
        </w:p>
        <w:p><w:fldSimple w:instr="BIBLIOGRAPHY">
            <w:r><w:t>old</w:t><w:br/><w:t>entries</w:t></w:r>
        </w:fldSimple></w:p><w:sectPr/>"#,
    );
    let mut doc = ReferenceDocument::open(&input)?;
    assert_eq!(doc.save()?, input);
    doc.set_style(Ieee)?;
    doc.upsert_source(&source("tide", "Ali", "Harbor"))?;
    let missing = doc.save()?;
    assert_eq!(
        saved_text(&missing),
        [
            "[Missing source: Tide]; [1]; [Missing source: Tide]",
            "[1] Ali, “Harbor,” 2025.",
        ]
    );
    let mut repaired = ReferenceDocument::open(&missing)?;
    assert_eq!(
        repaired
            .diagnostics()
            .iter()
            .map(|d| (d.citation, d.paragraph, d.source_id.as_str()))
            .collect::<Vec<_>>(),
        [(0, 0, "Tide"), (2, 0, "Tide")]
    );
    repaired.upsert_source(&source("Tide", "Zhu", "Open Sea"))?;
    assert!(repaired.diagnostics().is_empty());
    assert_eq!(
        saved_text(&repaired.save()?),
        [
            "[1]; [2]; [1]",
            "[1] Zhu, “Open Sea,” 2025.\n[2] Ali, “Harbor,” 2025."
        ]
    );

    repaired.delete_citation(0)?;
    let promoted = repaired.save()?;
    assert_eq!(
        saved_text(&promoted),
        [
            "[1]; [2]",
            "[1] Ali, “Harbor,” 2025.\n[2] Zhu, “Open Sea,” 2025."
        ]
    );
    let mut reopened = ReferenceDocument::open(&promoted)?;
    assert_eq!(
        reopened
            .citations()
            .iter()
            .map(|c| (c.source_id.as_str(), c.display.as_str()))
            .collect::<Vec<_>>(),
        [("tide", "[1]"), ("Tide", "[2]")]
    );
    reopened.delete_citation(1)?;
    reopened.delete_citation(0)?;
    let cleared = reopened.save()?;
    assert_eq!(saved_text(&cleared), ["", ""]);
    let mut empty = ReferenceDocument::open(&cleared)?;
    assert!(empty.citations().is_empty());
    assert!(empty.bibliography().is_empty());
    assert_eq!(empty.sources().len(), 2);
    // The empty bibliography field must still be present to pick up a new citation.
    empty.insert_citation(0, "Tide")?;
    assert_eq!(
        saved_text(&empty.save()?),
        ["[1]", "[1] Zhu, “Open Sea,” 2025."]
    );
    Ok(())
}

#[test]
fn oversized_group_result_rolls_back_style_and_all_reference_parts() -> TestResult {
    // The instruction fits easily. Only the expanded APA result exceeds 64 KiB.
    let members = r" \m a".repeat(127);
    let input = package_with_body(&format!(
        r#"<w:p><w:fldSimple w:instr="CITATION a{members}"/></w:p>"#
    ));
    let mut doc = ReferenceDocument::open(&input)?;
    doc.set_style(Ieee)?;
    doc.upsert_source(&source("a", &"A".repeat(512), "Atlas"))?;
    doc.insert_bibliography()?;
    doc.insert_note(0, Footnote, "Scale")?;
    doc.insert_note(0, Endnote, "Survey")?;
    let before = doc.save()?;
    let mut edited = ReferenceDocument::open(&before)?;
    assert_eq!(edited.citations().len(), 128);
    assert!(matches!(edited.set_style(Apa), Err(ReferenceError::Limit)));
    assert_eq!(edited.style(), Ieee);
    assert_eq!(edited.save()?, before);

    edited.upsert_source(&source("a", "Li", "Atlas"))?;
    edited.set_style(Apa)?;
    let after = edited.save()?;
    assert_eq!(
        saved_text(&after),
        [
            ["(Li, 2025)"; 128].join("; "),
            "Li. (2025). Atlas.".to_owned()
        ]
    );
    let reopened = ReferenceDocument::open(&after)?;
    assert_eq!(reopened.style(), Apa);
    assert_eq!(reopened.notes(), doc.notes());
    assert_eq!(reopened.bibliography().len(), 1);
    Ok(())
}
