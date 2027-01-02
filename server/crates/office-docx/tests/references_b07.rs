//! Synthetic DOCX fixtures only. Native Word comparison remains separate.
#![forbid(unsafe_code)]

mod support;

use setjoin_office_docx::references::{
    CitationStyle::{Apa, Ieee, Mla},
    NoteKind::{Endnote, Footnote},
    ReferenceDocument as Doc, ReferenceError, Source,
};
use support::{package_with_body, package_with_parts, unzip, WML};

const FOOT: &str = "word/footnotes.xml";
const END: &str = "word/endnotes.xml";
const STORE: &str = "customXml/item1.xml";
const B: &str = "http://schemas.openxmlformats.org/officeDocument/2006/bibliography";
const BODY: &str = r#"<w:p><w:r><w:t>first</w:t></w:r></w:p>
<w:p><w:pPr><w:sectPr><w:pgNumType w:start="7"/></w:sectPr></w:pPr></w:p>
<!--keep--><w:p><w:r><w:br w:type="page"/><w:t>second</w:t></w:r></w:p>
<w:p/><w:sectPr/>"#;

fn part(bytes: &[u8], name: &str) -> String {
    String::from_utf8(unzip(bytes)[name].clone()).unwrap()
}

fn ids(bytes: &[u8], name: &str, element: &str) -> Vec<i32> {
    let xml = part(bytes, name);
    roxmltree::Document::parse(&xml)
        .unwrap()
        .descendants()
        .filter(|n| n.has_tag_name((WML, element)))
        .map(|n| n.attribute((WML, "id")).unwrap().parse().unwrap())
        .collect()
}

fn source(id: &str, author: &str, title: &str) -> Source {
    Source {
        id: id.into(),
        author: author.into(),
        title: title.into(),
        year: "2024".into(),
    }
}

#[test]
fn cross_page_and_section_move_reorders_both_kinds_and_deletion_cascades() {
    let original = package_with_body(BODY);
    let mut doc = Doc::open(&original).unwrap();
    for (p, k, text) in [
        (2, Footnote, "F2"),
        (2, Endnote, "E2"),
        (0, Endnote, "E1"),
        (0, Footnote, "F1"),
        (3, Footnote, "F3"),
    ] {
        doc.insert_note(p, k, text).unwrap();
    }
    doc.move_paragraph(2, 0).unwrap();
    let saved = doc.save().unwrap();
    assert_eq!(ids(&saved, FOOT, "footnote"), [-1, 0, 1, 2, 3]);
    assert_eq!(ids(&saved, END, "endnote"), [-1, 0, 1, 2]);
    assert_eq!(
        ids(&saved, "word/document.xml", "footnoteReference"),
        [1, 2, 3]
    );
    assert_eq!(ids(&saved, "word/document.xml", "endnoteReference"), [1, 2]);
    let mut reopened = Doc::open(&saved).unwrap();
    assert_eq!(reopened.notes(), doc.notes());
    assert_eq!(
        reopened
            .notes()
            .iter()
            .map(|n| (n.kind, n.number, n.paragraph, n.text.as_str()))
            .collect::<Vec<_>>(),
        [
            (Footnote, 1, 0, "F2"),
            (Endnote, 1, 0, "E2"),
            (Endnote, 2, 1, "E1"),
            (Footnote, 2, 1, "F1"),
            (Footnote, 3, 3, "F3")
        ]
    );
    let xml = part(&saved, "word/document.xml");
    assert!(xml.find("second").unwrap() < xml.find("first").unwrap());
    for raw in [
        "<!--keep-->",
        r#"<w:br w:type="page"/>"#,
        r#"<w:pgNumType w:start="7"/>"#,
    ] {
        assert!(xml.contains(raw));
    }
    reopened.delete_paragraph(0).unwrap();
    reopened.move_note(2, 0).unwrap();
    reopened.delete_note(1).unwrap();
    reopened.set_note_text(1, "  脚注 & <注>  ").unwrap();
    let saved = reopened.save().unwrap();
    assert_eq!(ids(&saved, FOOT, "footnote"), [-1, 0, 1]);
    assert_eq!(ids(&saved, END, "endnote"), [-1, 0, 1]);
    for gone in ["F1", "F2", "F3"] {
        assert!(!part(&saved, FOOT).contains(gone));
    }
    assert!(!part(&saved, END).contains("E2"));
    let reopened = Doc::open(&saved).unwrap();
    assert_eq!(reopened.notes()[1].text, "  脚注 & <注>  ");
    assert_eq!(reopened.save().unwrap(), saved);
    for name in [
        "word/styles.xml",
        "word/settings.xml",
        "_rels/.rels",
        "docProps/core.xml",
    ] {
        assert_eq!(part(&saved, name), part(&original, name));
    }
}

#[test]
fn paragraph_deletion_keeps_whole_bookmarks_and_rejects_either_endpoint(
) -> Result<(), ReferenceError> {
    let start = format!(
        r#"<w:p xmlns:x="{WML}"><x:bookmarkStart x:id="007" x:name="outer"/>
        <w:hyperlink><x:bookmarkStart x:id="8" x:name="first"/></w:hyperlink></w:p>"#
    );
    let middle =
        r#"<w:p><w:bookmarkEnd w:id="08"/><w:bookmarkStart w:id="9" w:name="next"/></w:p>"#;
    let contained = format!(
        r#"<w:p xmlns:x="{WML}"><w:bookmarkStart w:id="0010" w:name="local"/>
        <x:bookmarkStart x:id="11" x:name="inner"/><w:r><w:t>local</w:t></w:r>
        <w:bookmarkEnd w:id="011"/><x:bookmarkEnd x:id="10"/></w:p>"#
    );
    let interior = "<w:p><w:r><w:t>interior</w:t></w:r></w:p>";
    let end = r#"<w:p><w:bookmarkEnd w:id="9"/><w:bookmarkEnd w:id="7"/></w:p>"#;
    let mut doc = Doc::open(&package_with_body(&format!(
        "{start}{middle}{contained}{interior}{end}"
    )))?;
    doc.insert_note(0, Footnote, "retained")?;
    doc.insert_citation(4, "missing")?;
    let before = doc.save()?;
    let mut edited = Doc::open(&before)?;
    for index in [0, 1, 4, 0] {
        assert!(matches!(
            edited.delete_paragraph(index),
            Err(ReferenceError::Unsupported(_))
        ));
        assert_eq!(edited.notes(), doc.notes());
        assert_eq!(edited.citations(), doc.citations());
        assert_eq!(edited.diagnostics(), doc.diagnostics());
        assert_eq!(edited.save()?, before);
    }
    edited.delete_paragraph(3)?;
    edited.delete_paragraph(2)?;
    let saved = edited.save()?;
    assert_eq!(
        part(&saved, "word/document.xml"),
        part(&before, "word/document.xml").replace(&format!("{contained}{interior}"), "")
    );
    let mut reopened = Doc::open(&saved)?;
    assert_eq!(reopened.notes(), edited.notes());
    assert_eq!(reopened.citations()[0].paragraph, 2);
    assert!(reopened.delete_paragraph(2).is_err());
    assert_eq!(reopened.save()?, saved);
    Ok(())
}

#[test]
fn paragraph_moves_cannot_reverse_bookmark_endpoints() -> Result<(), ReferenceError> {
    let start = format!(
        r#"<w:p xmlns:x="{WML}"><w:hyperlink>
        <x:bookmarkStart x:id="007" x:name="a"/></w:hyperlink></w:p>"#
    );
    let end = r#"<w:p><w:bookmarkEnd w:id="7"/></w:p>"#;
    let pair = r#"<w:p><w:bookmarkStart w:id="8" w:name="b"/><w:bookmarkEnd w:id="8"/></w:p>"#;
    let input = package_with_body(&format!("{start}{pair}{end}"));
    let mut doc = Doc::open(&input)?;
    for (from, to) in [(0, 2), (2, 0)] {
        assert!(matches!(
            doc.move_paragraph(from, to),
            Err(ReferenceError::Unsupported(_))
        ));
        assert_eq!(doc.save()?, input);
    }
    doc.move_paragraph(0, 1)?;
    doc.move_paragraph(0, 2)?;
    let saved = doc.save()?;
    assert!(part(&saved, "word/document.xml").contains(&format!("{start}{end}{pair}")));
    assert_eq!(Doc::open(&saved)?.save()?, saved);
    Ok(())
}

#[test]
fn deleting_a_citation_cannot_orphan_a_bookmark() -> Result<(), ReferenceError> {
    let start = r#"<w:bookmarkStart w:id="007" w:name="ref"/>"#;
    let end = r#"<w:bookmarkEnd w:id="7"/>"#;
    for field in [
        r#"<w:fldSimple w:instr="CITATION a">MARK</w:fldSimple>"#,
        r#"<w:r><w:fldChar w:fldCharType="begin"/></w:r>
           <w:r><w:instrText>CITATION a</w:instrText></w:r>
           <w:r><w:fldChar w:fldCharType="separate"/></w:r>MARK
           <w:r><w:fldChar w:fldCharType="end"/></w:r>"#,
    ] {
        for body in [
            format!("{}{end}", field.replace("MARK", start)),
            format!("{start}{}", field.replace("MARK", end)),
        ] {
            let input = package_with_body(&format!("<w:p>{body}</w:p>"));
            let mut doc = Doc::open(&input)?;
            assert!(matches!(
                doc.delete_citation(0),
                Err(ReferenceError::Unsupported(_))
            ));
            assert_eq!(doc.citations()[0].source_id, "a");
            assert_eq!(doc.save()?, input);
        }
        let contained = field.replace("MARK", &format!("{start}{end}"));
        let mut doc = Doc::open(&package_with_body(&format!("<w:p>{contained}</w:p>")))?;
        doc.delete_citation(0)?;
        assert!(doc.citations().is_empty());
        assert!(!part(&doc.save()?, "word/document.xml").contains("bookmark"));
    }
    Ok(())
}

#[test]
fn ambiguous_bookmark_endpoints_cannot_be_deleted() -> Result<(), ReferenceError> {
    for markers in [
        r#"<w:bookmarkStart w:name="no_id"/>"#,
        r#"<w:bookmarkStart w:id="1" w:name="a"/><w:bookmarkStart w:id="01" w:name="b"/>"#,
        r#"<w:bookmarkStart w:id="1" w:name="a"/><w:bookmarkEnd w:id="1"/>"#,
    ] {
        let input = package_with_body(&format!(
            r#"<w:p>{markers}</w:p><w:p><w:bookmarkEnd w:id="001"/></w:p>"#
        ));
        let mut doc = Doc::open(&input)?;
        assert!(doc.delete_paragraph(0).is_err());
        assert_eq!(doc.save()?, input);
    }
    Ok(())
}

#[test]
fn imports_sparse_permuted_notes_and_keeps_custom_separator_and_rich_xml() {
    let body = r#"<w:p><w:r><w:t>stay</w:t><w:footnoteReference w:id="42"/></w:r></w:p><w:p><w:r><w:footnoteReference w:id="1"/></w:r></w:p>"#;
    let separator = r#"<x:footnote x:type="separator" x:id="-1"><x:p><x:r><x:separator/></x:r></x:p></x:footnote>"#;
    let rich = r#"<x:p><x:r><x:rPr><x:b/></x:rPr><x:t>A &amp; B</x:t></x:r></x:p>"#;
    let notes = format!(
        r#"<x:footnotes xmlns:x="{WML}">{separator}<x:footnote x:type="continuationSeparator" x:id="0"/><x:footnote x:id="1"><x:p><x:r><x:t>C</x:t></x:r></x:p></x:footnote><!--x--><x:footnote x:id='42'>{rich}</x:footnote></x:footnotes>"#
    );
    let input = package_with_parts(body, &[(FOOT, notes.as_bytes())]);
    let mut doc = Doc::open(&input).unwrap();
    assert_eq!(doc.save().unwrap(), input);
    assert_eq!(doc.notes()[0].id, 42);
    doc.update_all().unwrap();
    let saved = doc.save().unwrap();
    let xml = part(&saved, FOOT);
    assert!(xml.contains(separator) && xml.contains(rich) && xml.contains("<!--x-->"));
    assert_eq!(ids(&saved, FOOT, "footnote"), [-1, 0, 1, 2]);
    let mut reopened = Doc::open(&saved).unwrap();
    assert_eq!(reopened.notes()[0].text, "A & B");
    assert_eq!(reopened.notes()[1].text, "C");
    reopened.delete_note(0).unwrap();
    reopened.delete_note(0).unwrap();
    let saved = reopened.save().unwrap();
    assert!(part(&saved, "word/document.xml").contains("<w:t>stay</w:t>"));
    assert_eq!(ids(&saved, FOOT, "footnote"), [-1, 0]);
    assert!(Doc::open(&saved).unwrap().notes().is_empty());
}

#[test]
fn saving_notes_reuses_case_equivalent_content_type_overrides() -> Result<(), ReferenceError> {
    let body = r#"<w:p><w:r><w:footnoteReference w:id="1"/></w:r></w:p>"#;
    let notes = format!(
        r#"<w:footnotes xmlns:w="{WML}"><w:footnote w:id="1"><w:p><w:r><w:t>old</w:t></w:r></w:p></w:footnote></w:footnotes>"#
    );
    let types = support::content_types().replace(
        "</Types>",
        r#"<Override PartName="/Word/Footnotes.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footnotes+xml"/></Types>"#,
    );
    let input = package_with_parts(
        body,
        &[
            ("[Content_Types].xml", types.as_bytes()),
            (FOOT, notes.as_bytes()),
        ],
    );
    let mut doc = Doc::open(&input)?;
    doc.set_note_text(0, "new")?;
    let saved = doc.save()?;
    assert_eq!(part(&saved, "[Content_Types].xml"), types);
    assert_eq!(Doc::open(&saved)?.notes()[0].text, "new");
    Ok(())
}

#[test]
fn note_replacement_rejects_uncovered_text_without_renumbering() -> Result<(), ReferenceError> {
    let direct = "<x:p><x:r><x:t>first</x:t></x:r></x:p>";
    let table = "<x:tbl><x:tr><x:tc><x:p><x:r><x:t>cell</x:t></x:r></x:p></x:tc></x:tr></x:tbl>";
    for (name, path) in [("footnote", FOOT), ("endnote", END)] {
        let body = format!(r#"<w:p><w:r><w:{name}Reference w:id="42"/></w:r></w:p>"#);
        for (content, expected) in [
            (format!("{direct}{table}"), "first\ncell"),
            (format!("{table}{direct}"), "cell\nfirst"),
            (table.to_owned(), "cell"),
            (format!("{direct}{direct}"), "first\nfirst"),
            (
                format!("<x:sdt><x:sdtContent>{direct}</x:sdtContent></x:sdt>"),
                "first",
            ),
            (
                format!("{direct}<x:r><x:t>outside</x:t></x:r>"),
                "firstoutside",
            ),
        ] {
            let xml = format!(
                r#"<x:{name}s xmlns:x="{WML}"><x:{name} x:id="42">{content}</x:{name}></x:{name}s>"#
            );
            let input = package_with_parts(&body, &[(path, xml.as_bytes())]);
            let mut doc = Doc::open(&input)?;
            let notes = doc.notes().to_vec();
            assert_eq!(notes[0].text, expected);
            for replacement in ["new", ""] {
                assert!(matches!(
                    doc.set_note_text(0, replacement),
                    Err(ReferenceError::Unsupported(_))
                ));
                assert_eq!(doc.notes(), notes);
                assert_eq!(doc.save()?, input);
            }
        }
    }
    Ok(())
}

#[test]
fn styled_note_replacement_covers_all_runs_in_one_paragraph() -> Result<(), ReferenceError> {
    let style = r#"<x:pPr><x:pStyle x:val="Note"/></x:pPr><x:r><x:endnoteRef/></x:r><x:r><x:rPr><x:b/></x:rPr>"#;
    let xml = format!(
        r#"<x:endnotes xmlns:x="{WML}"><x:endnote x:id="3"><x:p>{style}<x:t>one</x:t><x:tab/></x:r>
        <x:r><x:rPr><x:i/></x:rPr><x:t>two</x:t></x:r></x:p></x:endnote></x:endnotes>"#
    );
    let input = package_with_parts(
        r#"<w:p><w:r><w:endnoteReference w:id="3"/></w:r></w:p>"#,
        &[(END, xml.as_bytes())],
    );
    let mut doc = Doc::open(&input)?;
    assert_eq!(doc.notes()[0].text, "one\ttwo");
    for text in ["A\tB\nC", "Last & final"] {
        doc.set_note_text(0, text)?;
        let saved = doc.save()?;
        let xml = part(&saved, END);
        assert!(xml.contains(style) && xml.contains("<x:rPr><x:i/></x:rPr>"));
        assert!(!xml.contains(">one<") && !xml.contains(">two<"));
        doc = Doc::open(&saved)?;
        assert_eq!(doc.notes()[0].text, text);
        assert_eq!(doc.save()?, saved);
    }
    Ok(())
}

#[test]
fn repeated_citations_change_style_order_and_regenerate_on_reopen() {
    let mut doc = Doc::open(&package_with_body(BODY)).unwrap();
    let mut z = source("Z", "Zhu", "中文 & <Title>");
    let a = source("A", "Ali", "Other");
    doc.upsert_source(&z).unwrap();
    doc.upsert_source(&a).unwrap();
    doc.upsert_source(&source("unused", "T", "Not cited"))
        .unwrap();
    for (p, id) in [(0, "Z"), (2, "A"), (3, "Z")] {
        doc.insert_citation(p, id).unwrap();
    }
    doc.insert_bibliography().unwrap();
    doc.insert_bibliography().unwrap();
    assert_eq!(doc.style(), Apa);
    assert_eq!(doc.bibliography().len(), 2);
    assert_eq!(doc.bibliography()[0].source_id, "A");
    assert_eq!(doc.citations()[2].display, "(Zhu, 2024)");
    let bytes = doc.save().unwrap();
    let xml = part(&bytes, "word/document.xml");
    assert_eq!(xml.matches("BIBLIOGRAPHY").count(), 1);
    assert_eq!(xml.matches("(Zhu, 2024)").count(), 2);
    assert_eq!(
        xml.matches("Zhu. (2024). 中文 &amp; &lt;Title&gt;.")
            .count(),
        1
    );
    assert!(!xml.contains("Not cited"));
    let mut doc = Doc::open(&bytes).unwrap();
    assert_eq!(doc.sources()["Z"], z);
    doc.set_style(Mla).unwrap();
    z.author = "Lee".into();
    z.title = "New title".into();
    doc.upsert_source(&z).unwrap();
    let bytes = doc.save().unwrap();
    let xml = part(&bytes, "word/document.xml");
    assert_eq!(xml.matches("(Lee)").count(), 2);
    assert!(xml.contains("Lee. “New title.” 2024."));
    assert!(!xml.contains("Zhu"));
    let mut doc = Doc::open(&bytes).unwrap();
    assert_eq!(doc.style(), Mla);
    doc.set_style(Ieee).unwrap();
    assert_eq!(
        doc.citations()
            .iter()
            .map(|c| c.display.as_str())
            .collect::<Vec<_>>(),
        ["[1]", "[2]", "[1]"]
    );
    doc.move_paragraph(2, 0).unwrap();
    assert_eq!(doc.bibliography()[0].source_id, "A");
    assert_eq!(doc.citations()[2].display, "[2]");
    doc.delete_citation(0).unwrap();
    let bytes = doc.save().unwrap();
    let reopened = Doc::open(&bytes).unwrap();
    assert_eq!(reopened.style(), Ieee);
    assert_eq!(reopened.bibliography().len(), 1);
    assert_eq!(
        reopened.bibliography()[0].display,
        "[1] Lee, “New title,” 2024."
    );
    assert_eq!(reopened.sources().len(), 3);
    assert_eq!(reopened.citations(), doc.citations());
    assert!(!part(&bytes, "word/document.xml").contains("[2]"));
}

#[test]
fn missing_tags_report_every_occurrence_and_survive_repair_remove_repair() {
    let body = r#"<w:p><w:fldSimple w:instr=" CITATION alpha \m beta \m alpha \l 1033 "/></w:p>
    <w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText>CITA</w:instrText></w:r>
    <w:r><w:instrText>TION "beta" \l 1033</w:instrText></w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r>
    <w:r><w:t>obsolete</w:t></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>"#;
    let input = package_with_body(body);
    let mut doc = Doc::open(&input).unwrap();
    assert_eq!(
        doc.diagnostics()
            .iter()
            .map(|d| (d.citation, d.paragraph, d.source_id.as_str()))
            .collect::<Vec<_>>(),
        [
            (0, 0, "alpha"),
            (1, 0, "beta"),
            (2, 0, "alpha"),
            (3, 1, "beta")
        ]
    );
    doc.upsert_source(&source("alpha", "A", "Alpha")).unwrap();
    assert_eq!(doc.diagnostics().len(), 2);
    doc.insert_bibliography().unwrap();
    let bytes = doc.save().unwrap();
    let xml = part(&bytes, "word/document.xml");
    assert_eq!(xml.matches("[Missing source: beta]").count(), 2);
    assert!(xml.contains(r#"TION "beta" \l 1033"#));
    assert!(!xml.contains("obsolete"));
    let mut reopened = Doc::open(&bytes).unwrap();
    assert_eq!(reopened.diagnostics(), doc.diagnostics());
    reopened
        .upsert_source(&source("beta", "B", "Beta"))
        .unwrap();
    assert!(reopened.diagnostics().is_empty());
    reopened.remove_source("alpha").unwrap();
    let mut again = Doc::open(&reopened.save().unwrap()).unwrap();
    assert_eq!(again.diagnostics().len(), 2);
    assert_eq!(again.citations().len(), 4);
    assert_eq!(again.bibliography().len(), 1);
    again
        .upsert_source(&source("alpha", "A", "Recovered"))
        .unwrap();
    assert!(again.diagnostics().is_empty());
    assert_eq!(again.bibliography().len(), 2);
}

#[test]
fn imported_source_metadata_survives_style_and_title_changes() {
    let names = "<b:Author><b:Author><b:NameList><b:Person><b:Last>Han</b:Last><b:First>Yi</b:First></b:Person></b:NameList></b:Author></b:Author>";
    let store = format!(
        r#"<b:Sources xmlns:b="{B}" SelectedStyle="\IEEE.XSL"><b:Source><b:Tag>abc</b:Tag><b:SourceType>Report</b:SourceType>{names}<b:Title>Old</b:Title><b:Year>2024</b:Year><b:Comments>2024-06-15</b:Comments></b:Source></b:Sources>"#
    );
    let input = package_with_parts(
        r#"<w:p><w:fldSimple w:instr="CITATION abc"/></w:p>"#,
        &[(STORE, store.as_bytes())],
    );
    let mut doc = Doc::open(&input).unwrap();
    assert_eq!(doc.style(), Ieee);
    assert_eq!(doc.sources()["abc"].author, "Yi Han");
    doc.set_style(Apa).unwrap();
    doc.upsert_source(&source("abc", "Yi Han", "Updated"))
        .unwrap();
    let bytes = doc.save().unwrap();
    let xml = part(&bytes, STORE);
    for raw in [
        names,
        "<b:SourceType>Report</b:SourceType>",
        "<b:Comments>2024-06-15</b:Comments>",
        "<b:Title>Updated</b:Title>",
    ] {
        assert!(xml.contains(raw));
    }
    assert_eq!(Doc::open(&bytes).unwrap().style(), Apa);
}

#[test]
fn contributor_roles_survive_source_and_citation_edits() -> Result<(), ReferenceError> {
    let editor = "<b:Editor><b:NameList><b:Person><b:Last>Editor</b:Last></b:Person></b:NameList></b:Editor>";
    let translator = "<b:Translator><b:Corporate>Translator</b:Corporate></b:Translator>";
    let people = "<b:NameList><b:Person><b:Last>Li</b:Last><b:First>Mei</b:First></b:Person><b:Person><b:Last>Ali</b:Last></b:Person></b:NameList>";
    let company = "<b:Corporate>Press</b:Corporate>";
    let nested = format!("<b:Author>{people}</b:Author>");
    for (role, contributor, author) in [
        (editor, "", ""),
        (translator, "", ""),
        (editor, company, "Press"),
        (translator, people, "Mei Li, Ali"),
        (editor, nested.as_str(), "Mei Li, Ali"),
    ] {
        let roles = format!("<b:Author>{role}{contributor}</b:Author>");
        let store = format!(
            r#"<b:Sources xmlns:b="{B}"><b:Source><b:Tag>abc</b:Tag>{roles}
            <b:Title>Atlas</b:Title><b:Year>2024</b:Year></b:Source></b:Sources>"#
        );
        let input = package_with_parts(
            r#"<w:p><w:fldSimple w:instr="CITATION abc"/></w:p><w:p><w:fldSimple w:instr="BIBLIOGRAPHY"/></w:p>"#,
            &[(STORE, store.as_bytes())],
        );
        let mut doc = Doc::open(&input)?;
        assert_eq!(doc.sources()["abc"].author, author);
        assert_eq!(doc.save()?, input);
        doc.upsert_source(&source("abc", author, "Revised"))?;
        let saved = doc.save()?;
        assert!(part(&saved, STORE).contains(&roles));
        let label = if author.is_empty() { "Revised" } else { author };
        assert_eq!(doc.citations()[0].display, format!("({label}, 2024)"));
        let body = part(&saved, "word/document.xml");
        assert!(body.contains(&doc.citations()[0].display));
        assert!(!body.contains("Editor") && !body.contains("Translator"));
        let mut reopened = Doc::open(&saved)?;
        if author.is_empty() {
            for (style, citation, entry) in [
                (Apa, "(Revised, 2024)", "Revised. (2024)."),
                (Mla, "(Revised)", "“Revised.” 2024."),
                (Ieee, "[1]", "[1] “Revised,” 2024."),
            ] {
                reopened.set_style(style)?;
                assert_eq!(reopened.citations()[0].display, citation);
                assert_eq!(reopened.bibliography()[0].display, entry);
                assert!(part(&reopened.save()?, "word/document.xml").contains(entry));
            }
            reopened.set_style(Apa)?;
        }
        let updated = source("abc", "New & Co", "Revised");
        reopened.upsert_source(&updated)?;
        let saved = reopened.save()?;
        assert!(part(&saved, STORE).contains(role));
        let edited = Doc::open(&saved)?;
        assert_eq!(edited.sources()["abc"], updated);
        assert_eq!(edited.citations()[0].display, "(New & Co, 2024)");
        assert_eq!(edited.save()?, saved);
    }
    Ok(())
}

#[test]
fn new_parts_have_unique_internal_links_and_correct_types() {
    let mut parts = support::base_parts();
    parts.retain(|(name, _)| name != "word/_rels/document.xml.rels");
    parts.push((
        "word/document.xml".into(),
        support::wrap_document("<w:p/>").into_bytes(),
    ));
    let mut doc = Doc::open(&support::build_parts(&parts)).unwrap();
    doc.insert_note(0, Footnote, "one").unwrap();
    doc.insert_note(0, Endnote, "two").unwrap();
    doc.upsert_source(&source("a&b", "A", "B")).unwrap();
    doc.insert_citation(0, "a&b").unwrap();
    let bytes = doc.save().unwrap();
    assert_eq!(doc.save().unwrap(), bytes);
    let mut reopened = Doc::open(&bytes).unwrap();
    assert!(reopened.diagnostics().is_empty());
    reopened.insert_note(0, Footnote, "next").unwrap();
    let bytes = reopened.save().unwrap();
    let rels = part(&bytes, "word/_rels/document.xml.rels");
    let types = part(&bytes, "[Content_Types].xml");
    let links = roxmltree::Document::parse(&rels).unwrap();
    let ids = links
        .root_element()
        .children()
        .filter_map(|n| n.attribute("Id"))
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(ids.len(), 3);
    for target in ["footnotes.xml", "endnotes.xml", "../customXml/item1.xml"] {
        assert_eq!(rels.matches(&format!(r#"Target="{target}""#)).count(), 1);
    }
    for name in [FOOT, END, STORE] {
        assert_eq!(types.matches(&format!(r#"PartName="/{name}""#)).count(), 1);
    }
    assert!(types.contains("wordprocessingml.footnotes+xml"));
    assert!(types.contains("wordprocessingml.endnotes+xml"));
}

#[test]
fn invalid_edits_are_atomic_and_limits_apply_to_inputs_and_generated_content() {
    let input = package_with_body(BODY);
    let mut doc = Doc::open(&input).unwrap();
    assert!(doc.insert_note(99, Footnote, "unused").is_err());
    assert!(doc.insert_note(1, Endnote, "a\0b").is_err());
    assert!(doc.insert_citation(0, r#"bad \m code"#).is_err());
    assert!(doc.delete_citation(usize::MAX).is_err());
    assert!(doc.delete_note(0).is_err());
    assert!(doc.move_paragraph(1, 2).is_err());
    assert!(matches!(
        doc.insert_note(0, Footnote, &"a".repeat(65537)),
        Err(ReferenceError::Limit)
    ));
    assert!(doc
        .upsert_source(&source("abc", "Author", &"a".repeat(4097)))
        .is_err());
    assert_eq!(doc.save().unwrap(), input);
    let repeated = r#"<w:fldSimple w:instr="CITATION a"/>"#.repeat(3000);
    let input = package_with_body(&format!("<w:p>{repeated}</w:p>"));
    let mut doc = Doc::open(&input).unwrap();
    assert!(matches!(
        doc.upsert_source(&source("a", &"&".repeat(512), "Title")),
        Err(ReferenceError::Limit)
    ));
    assert_eq!(doc.diagnostics().len(), 3000);
    assert_eq!(doc.save().unwrap(), input);
}

#[test]
fn malformed_ambiguous_protected_and_excessive_documents_fail_closed() {
    let notes = format!(
        r#"<w:footnotes xmlns:w="{WML}"><w:footnote w:id="1"/><w:footnote w:id="1"/></w:footnotes>"#
    );
    assert!(Doc::open(&package_with_parts(BODY, &[(FOOT, notes.as_bytes())])).is_err());
    let protected = support::settings_xml(r#"<w:documentProtection w:enforcement="1"/>"#);
    assert!(Doc::open(&package_with_parts(
        BODY,
        &[("word/settings.xml", protected.as_bytes())]
    ))
    .is_err());
    let dtd = format!(
        r#"<!DOCTYPE b:Sources [<!ENTITY x "bad">]><b:Sources xmlns:b="{B}">&x;</b:Sources>"#
    );
    assert!(Doc::open(&package_with_parts(BODY, &[(STORE, dtd.as_bytes())])).is_err());
    for body in [
        r#"<w:p><w:r><w:footnoteReference w:id="9"/></w:r></w:p>"#.to_owned(),
        r#"<w:p><w:r><w:endnoteReference w:id="0"/></w:r></w:p>"#.into(),
        r#"<w:p><w:fldSimple w:instr="CITATION"/></w:p>"#.into(),
        r#"<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r></w:p>"#.into(),
        format!("{}{}", "<w:p>".repeat(65), "</w:p>".repeat(65)),
        format!(
            "<w:p>{}</w:p>",
            r#"<w:fldSimple w:instr="CITATION a"/>"#.repeat(8193)
        ),
    ] {
        assert!(Doc::open(&package_with_body(&body)).is_err());
    }
}

#[test]
fn rich_marker_and_whitespace_survive_independent_moves_and_edits() {
    let style = r#"<w:rPr><w:rStyle w:val="FootnoteReference"/><w:i/></w:rPr>"#;
    let body = format!(
        r#"<w:p><w:r>{style}<w:t>left behind</w:t><w:footnoteReference w:id="1"/></w:r></w:p><w:p/>"#
    );
    let props = r#"<w:pPr><w:tabs><w:tab w:val="left" w:pos="720"/></w:tabs></w:pPr>"#;
    let notes = format!(
        r#"<w:footnotes xmlns:w="{WML}"><w:footnote w:id="1"><w:p>{props}<w:r><w:footnoteRef/><w:t>old</w:t></w:r></w:p></w:footnote></w:footnotes>"#
    );
    let input = package_with_parts(&body, &[(FOOT, notes.as_bytes())]);
    let mut doc = Doc::open(&input).unwrap();
    assert_eq!(doc.notes()[0].text, "old");
    doc.move_note(0, 1).unwrap();
    doc.set_note_text(0, "x\t y\r\n第二行").unwrap();
    doc.insert_note(0, Endnote, "first\nsecond").unwrap();
    let bytes = doc.save().unwrap();
    let body = part(&bytes, "word/document.xml");
    assert_eq!(body.matches("left behind").count(), 1);
    assert!(body.contains(&format!(
        r#"<w:p><w:r>{style}<w:footnoteReference w:id="1"/></w:r></w:p>"#
    )));
    assert!(part(&bytes, FOOT).contains(props));
    let doc = Doc::open(&bytes).unwrap();
    assert_eq!(doc.notes()[0].text, "first\nsecond");
    assert_eq!(doc.notes()[1].paragraph, 1);
    assert_eq!(doc.notes()[1].text, "x\t y\n第二行");
}

#[test]
fn retarget_and_delete_group_members_preserve_field_formatting_and_switches() {
    let body = r#"<w:p><w:fldSimple w:instr=' CITATION a \l 1033 \m b \m c '>
    <w:bookmarkStart w:id="23" w:name="ref"/><w:r><w:rPr><w:b/></w:rPr><w:t>prior</w:t></w:r><w:bookmarkEnd w:id="23"/>
    </w:fldSimple></w:p><w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r>
    <w:r><w:instrText>CITAT</w:instrText></w:r><w:r><w:instrText>ION absent \l 2052</w:instrText></w:r>
    <w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>prior</w:t></w:r>
    <w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>"#;
    let mut doc = Doc::open(&package_with_body(body)).unwrap();
    doc.upsert_source(&source("known&tag", "Li", "Article"))
        .unwrap();
    doc.set_citation_source(1, "known&tag").unwrap();
    doc.set_citation_source(3, "known&tag").unwrap();
    doc.delete_citation(0).unwrap();
    assert_eq!(doc.diagnostics()[0].source_id, "c");
    doc.delete_citation(1).unwrap();
    let bytes = doc.save().unwrap();
    let xml = part(&bytes, "word/document.xml");
    assert!(!xml.contains("prior"));
    assert!(xml.contains(r#"<w:bookmarkStart w:id="23" w:name="ref"/>"#));
    assert!(xml.contains("<w:rPr><w:b/></w:rPr>"));
    assert!(xml.contains(r"\l 1033") && xml.contains(r"\l 2052"));
    assert_eq!(xml.matches("CITATION known&amp;tag").count(), 2);
    let reopened = Doc::open(&bytes).unwrap();
    assert_eq!(reopened.citations().len(), 2);
    assert!(reopened.diagnostics().is_empty());
}

#[test]
fn source_properties_require_valid_relationships_and_target() -> Result<(), ReferenceError> {
    let store = format!("<b:Sources xmlns:b='{B}'/>");
    let make = |binding: &str, copies: usize, with_props: bool| {
        let link = format!(
            "<Relationship {binding} Target='itemProps1.xml' \
             Type='http://schemas.openxmlformats.org/officeDocument/2006/relationships/customXmlProps'/>"
        );
        let rels = format!(
            "<Relationships xmlns='http://schemas.openxmlformats.org/package/2006/relationships'>\
             {}</Relationships>",
            link.repeat(copies)
        );
        let mut parts = vec![
            (STORE, store.as_bytes()),
            ("customXml/_rels/item1.xml.rels", rels.as_bytes()),
        ];
        if with_props {
            parts.push(("customXml/itemProps1.xml", b"<properties/>"));
        }
        package_with_parts(BODY, &parts)
    };
    let valid = make("Id='props'", 1, true);
    assert_eq!(Doc::open(&valid)?.save()?, valid);
    for input in [
        make("", 1, true),
        make("Id='two words'", 1, true),
        make("Id='props'", 2, true),
        make("Id='props' xmlns:x='urn:other' x:Id='props'", 1, true),
        make("Id='props'", 1, false),
    ] {
        assert!(matches!(
            Doc::open(&input),
            Err(ReferenceError::Unsupported("source relationships"))
        ));
    }
    Ok(())
}

#[test]
fn a_deleted_source_part_reports_every_reference_and_can_be_rebuilt() {
    let mut doc = Doc::open(&package_with_body(BODY)).unwrap();
    doc.upsert_source(&source("lost", "A", "Title")).unwrap();
    doc.insert_citation(0, "lost").unwrap();
    doc.insert_citation(3, "lost").unwrap();
    let mut parts = unzip(&doc.save().unwrap());
    parts.remove(STORE);
    let input = support::build_parts(&parts.into_iter().collect::<Vec<_>>());
    let mut reopened = Doc::open(&input).unwrap();
    assert_eq!(reopened.diagnostics().len(), 2);
    assert_eq!(reopened.save().unwrap(), input);
    reopened.update_all().unwrap();
    let saved = reopened.save().unwrap();
    assert!(unzip(&saved).contains_key(STORE));
    let mut repaired = Doc::open(&saved).unwrap();
    assert_eq!(repaired.diagnostics().len(), 2);
    repaired
        .upsert_source(&source("lost", "A", "Recovered"))
        .unwrap();
    assert!(repaired.diagnostics().is_empty());
    assert_eq!(repaired.bibliography().len(), 1);
}

#[test]
fn grouped_tag_limit_counts_occurrences_not_just_fields() {
    let field = format!(
        r#"<w:fldSimple w:instr=" CITATION a {}"/>"#,
        r" \m a".repeat(255)
    );
    let at_limit = package_with_body(&format!("<w:p>{}</w:p>", field.repeat(32)));
    let doc = Doc::open(&at_limit).unwrap();
    assert_eq!(doc.diagnostics().len(), 8192);
    assert_eq!(doc.diagnostics().last().unwrap().citation, 8191);
    let over_limit = package_with_body(&format!("<w:p>{}</w:p>", field.repeat(33)));
    assert!(matches!(Doc::open(&over_limit), Err(ReferenceError::Limit)));
}
