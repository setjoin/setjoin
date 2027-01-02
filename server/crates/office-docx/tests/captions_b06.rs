//! Synthetic DOCX fixtures only.
mod support;

use proptest::prelude::*;
use proptest::test_runner::RngSeed;
use setjoin_office_docx::captions::{Diagnostic::*, ReferenceKind::*, *};
use setjoin_office_docx::flow::{Block, FlowDocument, FlowError, Fragment};
use setjoin_office_docx::pagination::{
    FontMetricsTable, LayoutConfig, Margins, Orientation, PageNumbering, PaperSize, Section,
};
use std::io::{Cursor, Write};
use zip::{write::SimpleFileOptions, DateTime, ZipWriter};

const HEADING: &str =
    r#"<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Chapter</w:t></w:r></w:p>"#;
const TABLE: &str = r#"<w:tbl><w:tblGrid><w:gridCol w:w="900"/></w:tblGrid><w:tr><w:tc><w:p><w:r><w:t>Sales</w:t></w:r></w:p></w:tc></w:tr></w:tbl>"#;
const BODY: &str = "<w:p><w:r><w:t>See</w:t></w:r></w:p>";
const TITLE: &str = "  销售 <&> \"data\" 'a' 📈  ";

fn picture(id: u32) -> String {
    format!(
        r#"<w:p><w:r><w:drawing xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><wp:inline><wp:extent cx="152400" cy="152400"/><wp:docPr id="{id}" name="Chart{id}"/><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic><pic:blipFill><a:blip r:embed="pic"/></pic:blipFill></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>"#
    )
}

fn package(body: &str) -> Vec<u8> {
    let mut parts = support::base_parts();
    parts[0].1 = support::content_types()
        .replace(
            "</Types>",
            r#"<Default Extension="png" ContentType="image/png"/></Types>"#,
        )
        .into_bytes();
    parts[2].1 = support::document_rels().replace("</Relationships>", r#"<Relationship Id="pic" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/chart.png"/></Relationships>"#).into_bytes();
    parts.push((
        "word/document.xml".into(),
        support::wrap_document(body).into_bytes(),
    ));
    parts.push((
        "word/media/chart.png".into(),
        vec![
            137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1,
            8, 4, 0, 0, 0, 181, 28, 12, 2, 0, 0, 0, 11, 73, 68, 65, 84, 120, 218, 99, 100, 248, 15,
            0, 1, 5, 1, 1, 39, 24, 227, 102, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
        ],
    ));
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default()
        .last_modified_time(DateTime::from_date_and_time(2024, 6, 15, 12, 0, 0).unwrap());
    for (name, bytes) in parts {
        zip.start_file(name, options).unwrap();
        zip.write_all(&bytes).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

fn doc(body: &str) -> CaptionDocument {
    CaptionDocument::from_xml(&support::wrap_document(body)).unwrap()
}

fn section(first: u32) -> Section {
    Section::new(
        PaperSize::Custom {
            width_twips: 2400,
            height_twips: 1100,
        },
        Orientation::Landscape,
    )
    .with_margins(Margins::all(100))
    .with_header_footer_distances(100, 100)
    .with_header_footer_heights(100, 100)
    .with_page_numbering(PageNumbering::start_at(first))
}

#[test]
fn insert_pair_is_atomic_and_uses_package_relationships() {
    let mut empty = doc("");
    let first = empty
        .insert_object(0, TABLE, "Table", "Sales", None)
        .unwrap();
    assert_eq!(empty.resolve(first, Object).unwrap(), "Table 1");
    let mut d = CaptionDocument::open(&package(&format!("{BODY}<w:sectPr/>"))).unwrap();
    let id = d.insert_object(1, TABLE, "Table", "Sales", None).unwrap();
    d.insert_reference(0, id, Object).unwrap();
    let chart = d
        .insert_object(1, &picture(1), "Figure", "Chart", None)
        .unwrap();
    d.insert_object(3, TABLE, "Table", "Other", None).unwrap();
    assert_eq!(d.resolve(id, Object).unwrap(), "Table 2");
    assert_eq!(d.resolve(chart, Object).unwrap(), "Figure 1");
    let xml = d.xml().to_owned();
    d.move_object(chart, 1).unwrap();
    for bad in [
        TABLE.repeat(2),
        BODY.into(),
        picture(1),
        picture(2).replace("embed=\"pic\"", "embed=\"absent\""),
        format!("</w:body><w:body>{TABLE}"),
        "x".repeat(8 * 1024 * 1024),
    ] {
        assert!(d.insert_object(1, &bad, "Table", "Other", None).is_err());
    }
    assert!(d.insert_object(2, TABLE, "Table", "Split", None).is_err());
    assert_eq!(d.xml(), xml);
    let mut again = CaptionDocument::open(&d.save().unwrap()).unwrap();
    assert_eq!(again.xml(), xml);
    again.delete_object(chart).unwrap();
    assert_eq!(again.resolve(id, Object).unwrap(), "Table 2");
}

#[test]
fn figures_keep_identity_across_insertion_move_reopen_and_replacement() {
    let bytes = package(&format!(
        "{BODY}{}{}{}<w:sectPr/>",
        picture(87),
        picture(12),
        picture(9)
    ));
    let mut d = CaptionDocument::open(&bytes).unwrap();
    assert_eq!(FlowDocument::open(&bytes).unwrap().save().unwrap(), bytes);
    assert_eq!(d.save().unwrap(), bytes);
    let original = d.insert_caption(2, "Figure", TITLE, None).unwrap();
    for kind in [Object, Text, PageNumber] {
        d.insert_reference(0, original, kind).unwrap();
    }
    assert_eq!(d.resolve(original, Object).unwrap(), "Figure 1");
    let second = d.insert_caption(1, "Figure", "Other", None).unwrap();
    assert_eq!(d.resolve(original, Object).unwrap(), "Figure 2");
    assert_eq!(d.resolve(original, Text).unwrap(), TITLE);
    assert_eq!(
        d.resolve(original, PageNumber),
        Err(MissingLayout(original))
    );
    assert_eq!(d.index("Figure"), d.captions());
    assert_eq!(d.captions()[0].target, second);
    d.move_object(original, 1).unwrap();
    assert_eq!(d.captions()[0].target, original);
    assert_eq!(d.resolve(original, Object).unwrap(), "Figure 1");
    assert_eq!(d.resolve(second, Object).unwrap(), "Figure 2");
    assert!(d.xml().contains("&lt;&amp;&gt;"));
    assert!(d.xml().contains(r"SEQ Figure \* ARABIC"));
    assert!(d.xml().contains(r"REF _Ref1 \h"));
    assert!(d.xml().contains(r"REF _Ref2 \h"));
    assert!(d.xml().contains(r"PAGEREF _Ref1 \h"));
    assert!(d.xml().contains("[MissingLayout]"));
    assert_eq!(original.bookmark(Object), original.bookmark(PageNumber));
    assert_ne!(original.bookmark_id(Text), original.bookmark_id(Object));
    let copy = d.save().unwrap();
    assert!(FlowDocument::open(&copy).is_err());
    let parts = support::unzip(&copy);
    for (part, raw) in support::unzip(&bytes) {
        if part != "word/document.xml" {
            assert_eq!(parts[&part], raw);
        }
    }
    let mut again = CaptionDocument::open(&copy).unwrap();
    assert_eq!(again.xml(), d.xml());
    assert_eq!(again.references(), d.references());
    assert_eq!(again.captions(), d.captions());
    let Block::Paragraph(anchor) = &again.blocks()[1] else {
        panic!("missing picture")
    };
    assert_eq!(anchor.images[0].id, 12);
    again.delete_object(original).unwrap();
    assert_eq!(again.resolve(second, Object).unwrap(), "Figure 1");
    assert_eq!(
        again
            .xml()
            .matches("Error! Reference source not found.")
            .count(),
        3
    );
    for r in again.references() {
        assert_eq!(r.target, original);
        assert_eq!(
            again.resolve(r.target, r.kind),
            Err(BrokenReference(original))
        );
    }
    again.delete_object(second).unwrap();
    let mut gone = CaptionDocument::open(&again.save().unwrap()).unwrap();
    let replacement = gone.insert_caption(1, "Figure", TITLE, None).unwrap();
    assert_ne!(replacement, original);
    assert_eq!(
        gone.resolve(original, Object),
        Err(BrokenReference(original))
    );
    assert_eq!(gone.resolve(replacement, Object).unwrap(), "Figure 1");
    assert_eq!(gone.references(), again.references());
}

#[test]
fn chapter_restarts_and_label_indexes_follow_the_table_not_its_ordinal() {
    let other = TABLE.replace("Sales", "Costs");
    let mut d = CaptionDocument::open(&package(&format!(
        "<w:p/>{HEADING}{TABLE}{other}{HEADING}{TABLE}{}<w:sectPr/>",
        picture(7)
    )))
    .unwrap();
    let sales = d.insert_caption(2, "Table", "Results", Some(1)).unwrap();
    let costs = d.insert_caption(4, "Table", "Results", Some(1)).unwrap();
    let last = d.insert_caption(7, "Table", "Quarter", Some(1)).unwrap();
    let fig = d.insert_caption(9, "图示_2", "Chart", None).unwrap();
    d.insert_reference(0, costs, Object).unwrap();
    d.insert_reference(0, costs, Text).unwrap();
    assert!(d.xml().contains(r"STYLEREF 1 \s"));
    assert!(d.xml().contains(r"SEQ Table \* ARABIC \s 1"));
    assert_eq!(d.resolve(costs, Object).unwrap(), "Table 1-2");
    assert_eq!(d.resolve(last, Object).unwrap(), "Table 2-1");
    d.move_object(costs, d.blocks().len()).unwrap();
    assert_eq!(d.resolve(costs, Object).unwrap(), "Table 2-2");
    assert_eq!(d.resolve(costs, Text).unwrap(), "Results");
    assert_eq!(d.resolve(fig, Object).unwrap(), "图示_2 1");
    assert_eq!(d.index("图示_2").len(), 1);
    assert!(d.index("Figure").is_empty());
    let snapshot = d.index("Table");
    assert_eq!(
        snapshot.iter().map(|c| c.target).collect::<Vec<_>>(),
        [sales, last, costs]
    );
    assert_eq!(snapshot[2].object_block, 9);
    let Block::Table(t) = &d.blocks()[9] else {
        panic!("missing table")
    };
    assert_eq!(t.rows[0].cells[0].paragraphs[0].runs[0].text, "Costs");
    let mut again = CaptionDocument::open(&d.save().unwrap()).unwrap();
    assert_eq!(again.index("Table"), snapshot);
    assert_eq!(again.references(), d.references());
    again.delete_object(last).unwrap();
    assert_eq!(again.resolve(costs, Object).unwrap(), "Table 2-1");
    assert!(again.xml().contains(">Table 2-1</w:t>"));
    assert_eq!(snapshot[2].sequence, 2);
    again.delete_object(costs).unwrap();
    assert_eq!(again.resolve(costs, Text), Err(BrokenReference(costs)));
    assert_eq!(again.index("Table").len(), 1);
}

#[test]
fn caption_layout_preserves_inherited_visibility_after_reopen() -> Result<(), FlowError> {
    let styles = support::styles_xml().replace(
        "</w:styles>",
        "<w:style w:type='paragraph' w:styleId='Caption'><w:basedOn w:val='Hidden'/></w:style>\
         <w:style w:type='paragraph' w:styleId='Hidden'><w:rPr><w:vanish/></w:rPr></w:style>\
         </w:styles>",
    );
    let bytes = support::package_with_parts(TABLE, &[("word/styles.xml", styles.as_bytes())]);
    let mut doc = CaptionDocument::open(&bytes)?;
    doc.insert_caption(0, "Table", "Hidden label", None)?;
    let mut reopened = CaptionDocument::open(&doc.save()?)?;
    for current in [&mut doc, &mut reopened] {
        assert!(current.xml().contains("Hidden label"));
        let Block::Paragraph(caption) = &current.blocks()[1] else {
            return Err(FlowError::Invalid("missing caption paragraph"));
        };
        assert!(caption.text.runs.is_empty());
        let layout = current.paginate(
            &section(1),
            &FontMetricsTable::synthetic(),
            &LayoutConfig::default(),
        )?;
        let lines: Vec<_> = layout
            .pages
            .iter()
            .flat_map(|page| &page.fragments)
            .filter_map(|fragment| match fragment {
                Fragment::Text { block: 1, line } => Some(line.text.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(lines, [""]);
    }
    Ok(())
}

#[test]
fn page_fields_reflow_with_display_numbers_and_invalidate_on_edit() {
    let bytes = package(&format!("<w:p/>{}{TABLE}<w:sectPr/>", BODY.repeat(10)));
    let mut d = CaptionDocument::open(&bytes).unwrap();
    let id = d.insert_caption(11, "Table", "Rates", None).unwrap();
    d.insert_reference(0, id, PageNumber).unwrap();
    let metrics = FontMetricsTable::synthetic();
    let cfg = LayoutConfig::default();
    let layout = d.paginate(&section(17), &metrics, &cfg).unwrap();
    let index = layout
        .pages
        .iter()
        .position(|p| {
            p.fragments.iter().any(|frag| {
        matches!(frag, Fragment::Text {block: 12, line} if line.text.starts_with("Table"))
    })
        })
        .unwrap();
    assert!(index > 0);
    let expected = 17 + index as u32;
    assert_eq!(d.resolve(id, PageNumber).unwrap(), expected.to_string());
    assert_eq!(d.index("Table")[0].page, Some(expected));
    assert!(d.xml().contains(&format!(">{expected}</w:t>")));
    assert_eq!(d.paginate(&section(17), &metrics, &cfg).unwrap(), layout);
    let copy = d.save().unwrap();
    let mut reopened = CaptionDocument::open(&copy).unwrap();
    assert_eq!(reopened.save().unwrap(), copy);
    assert_eq!(reopened.resolve(id, PageNumber), Err(MissingLayout(id)));
    assert_eq!(
        reopened.paginate(&section(17), &metrics, &cfg).unwrap(),
        layout
    );
    assert!(reopened
        .paginate(&section(u32::MAX), &metrics, &cfg)
        .is_err());
    assert_eq!(reopened.xml(), d.xml());
    reopened.paginate(&section(0), &metrics, &cfg).unwrap();
    assert_eq!(reopened.resolve(id, PageNumber).unwrap(), index.to_string());
    reopened.move_object(id, 0).unwrap();
    assert_eq!(reopened.resolve(id, PageNumber), Err(MissingLayout(id)));
    assert!(reopened.xml().contains("[MissingLayout]"));
    reopened
        .paginate(&Section::default(), &metrics, &cfg)
        .unwrap();
    assert_eq!(reopened.resolve(id, PageNumber).unwrap(), "1");
    assert_eq!(reopened.references()[0].block, 2);
}

#[test]
fn zero_pageref_round_trips_as_a_cache_until_an_edit_requires_layout() {
    let input = package(&format!("<w:p/>{TABLE}<w:sectPr/>"));
    let mut doc = CaptionDocument::open(&input).unwrap();
    let id = doc.insert_caption(1, "Table", "Rates", None).unwrap();
    doc.insert_reference(0, id, PageNumber).unwrap();
    let metrics = FontMetricsTable::synthetic();
    let cfg = LayoutConfig::default();
    let cover = Section::a4().with_page_numbering(PageNumbering::start_at(0));
    doc.paginate(&cover, &metrics, &cfg).unwrap();
    assert_eq!(doc.resolve(id, PageNumber).unwrap(), "0");
    assert_eq!(doc.index("Table")[0].page, Some(0));
    let copy = doc.save().unwrap();
    let xml = support::document_text(&copy);
    let cached = format!(
        r#"<w:fldSimple w:instr="PAGEREF {} \h"><w:r><w:t xml:space="preserve">0</w:t></w:r></w:fldSimple>"#,
        id.bookmark(PageNumber)
    );
    assert!(xml.contains(&cached));
    let mut reopened = CaptionDocument::open(&copy).unwrap();
    assert_eq!(reopened.xml(), xml);
    assert_eq!(reopened.save().unwrap(), copy);
    assert_eq!(reopened.index("Table")[0].page, None);
    assert_eq!(reopened.resolve(id, PageNumber), Err(MissingLayout(id)));

    reopened.move_object(id, 0).unwrap();
    assert!(!reopened.xml().contains(&cached));
    assert!(reopened.xml().contains("[MissingLayout]"));
    let moved = reopened.save().unwrap();
    let mut refreshed = CaptionDocument::open(&moved).unwrap();
    assert_eq!(refreshed.save().unwrap(), moved);
    assert_eq!(refreshed.resolve(id, PageNumber), Err(MissingLayout(id)));
    refreshed.paginate(&cover, &metrics, &cfg).unwrap();
    assert_eq!(refreshed.resolve(id, PageNumber).unwrap(), "0");
    assert!(refreshed.xml().contains(&cached));
    refreshed.paginate(&Section::a4(), &metrics, &cfg).unwrap();
    assert_eq!(refreshed.resolve(id, PageNumber).unwrap(), "1");
    assert!(!refreshed.xml().contains(&cached));
}

#[test]
fn deleting_shared_picture_preserves_neighbor_runs_and_references() {
    let p = picture(5).replace("</w:r>", "<w:t>keep this</w:t></w:r>");
    let mut d = doc(&format!("{p}{TABLE}"));
    let pic = d.insert_caption(0, "Figure", "", None).unwrap();
    let table = d.insert_caption(2, "Table", "", None).unwrap();
    d.insert_reference(0, table, Text).unwrap();
    d.delete_object(pic).unwrap();
    assert!(!d.xml().contains("w:drawing"));
    assert!(d.xml().contains("keep this"));
    assert_eq!(d.references()[0].target, table);
    assert_eq!(d.resolve(table, Text).unwrap(), "");
    assert!(d.save().is_err());
}

#[test]
fn edits_are_atomic_for_invalid_ids_indices_headings_labels_and_text() {
    let mut d = doc(&format!("{BODY}{HEADING}{TABLE}{TABLE}"));
    let id = d.insert_caption(2, "Table", "OK", Some(1)).unwrap();
    let original = d.xml().to_string();
    for (label, text, level) in [
        ("", "", None),
        ("x\"\\h", "", None),
        ("_Ref1", "", None),
        ("Test", "\u{0}", None),
        ("Test", "\r", None),
        ("X", "", Some(0)),
        ("X", "", Some(10)),
        ("X", "", Some(2)),
        ("Table", "", None),
        ("table", "", Some(1)),
        (&"a".repeat(MAX_LABEL_CHARS + 1), "", None),
        ("Test", &"X".repeat(MAX_CAPTION_BYTES + 1), None),
    ] {
        assert!(d.insert_caption(4, label, text, level).is_err());
    }
    for block in [0, 2, 3, usize::MAX] {
        assert!(d.insert_caption(block, "Figure", "", None).is_err());
    }
    for block in [2, 3, usize::MAX] {
        assert!(d.insert_reference(block, id, Object).is_err());
    }
    for block in [0, 3, usize::MAX] {
        assert!(d.move_object(id, block).is_err());
    }
    assert_eq!(d.xml(), original);
    d.delete_object(id).unwrap();
    assert!(d.delete_object(id).is_err());
    assert!(d.insert_reference(0, id, Text).is_err());
    let fresh = d
        .insert_caption(
            2,
            &"表".repeat(MAX_LABEL_CHARS),
            &"x".repeat(MAX_CAPTION_BYTES),
            None,
        )
        .unwrap();
    assert_ne!(fresh, id);
}

#[test]
fn malformed_or_ambiguous_bindings_fail_closed_and_stale_caches_refresh() {
    let mut d = doc(&format!("{BODY}{TABLE}"));
    let id = d.insert_caption(1, "Table", "X", None).unwrap();
    d.insert_reference(0, id, Object).unwrap();
    let xml = d.xml();
    let pair = &xml[xml.find("<w:tbl>").unwrap()..xml.rfind("</w:p>").unwrap() + 6];
    for bad in [
        xml.replace("</w:body>", &format!("{pair}</w:body>")),
        xml.replace("bookmarkEnd w:id=\"1\"", "bookmarkEnd w:id=\"2\""),
        xml.replace("_Ref1", "_Ref0"),
        xml.replace("REF _Ref1", "REF _Ref99999999999999"),
        xml.replace("REF _Ref1", "REF _Ref2147483647"),
        xml.replace("REF _Ref1", "INCLUDETEXT _Ref1"),
        xml.replace("SEQ Table", "SEQ Other"),
        xml.replace("REF _Ref1", "REF other"),
        xml.replace("REF _Ref1", "PAGEREF _Ref2"),
        xml.replace(TABLE, BODY),
        xml.replace(
            "</w:body>",
            "<w:p><w:pPr><w:bookmarkEnd w:id=\"5\"/></w:pPr></w:p></w:body>",
        ),
        support::wrap_document("<w:p><w:fldSimple/></w:p>"),
        support::wrap_document("<w:p><w:bookmarkStart/></w:p>"),
        support::wrap_document(&format!("{}{}", "<w:p>".repeat(65), "</w:p>".repeat(65))),
        "<w:p/>".to_string(),
        "x".repeat(8 * 1024 * 1024 + 1),
    ] {
        assert!(CaptionDocument::from_xml(&bad).is_err());
    }
    let stale = xml
        .replace(">1</w:t>", ">99</w:t>")
        .replace(">Table 1<", ">stale<");
    assert_eq!(CaptionDocument::from_xml(&stale).unwrap().xml(), xml);
    assert!(CaptionDocument::open(&package(
        &picture(5).replace("embed=\"pic\"", "embed=\"other\"")
    ))
    .is_err());
    assert!(CaptionDocument::open(b"bad").is_err());
}

#[test]
fn counts_and_materialized_field_expansion_are_bounded() {
    let body = format!(
        "<w:p>{}</w:p>",
        "<w:bookmarkStart/>".repeat(MAX_BOOKMARKS + 1)
    );
    assert!(matches!(
        CaptionDocument::from_xml(&support::wrap_document(&body)),
        Err(FlowError::Limit("bookmarks"))
    ));
    let mut d = doc(&format!("<w:p/>{TABLE}"));
    let id = d.insert_caption(1, "Table", "x", None).unwrap();
    d.insert_reference(0, id, Text).unwrap();
    let xml = d.xml();
    let field = &xml[xml.find("<w:fldSimple").unwrap()..xml.find("</w:p>").unwrap()];
    let full = xml.replacen(field, &field.repeat(MAX_REFERENCES), 1);
    let mut capped = CaptionDocument::from_xml(&full).unwrap();
    assert!(matches!(
        capped.insert_reference(0, id, Object),
        Err(FlowError::Limit("cross-references"))
    ));
    let over = xml.replacen(field, &field.repeat(MAX_REFERENCES + 1), 1);
    assert!(matches!(
        CaptionDocument::from_xml(&over),
        Err(FlowError::Limit("cross-references"))
    ));
    let expand = full.replace(
        ">x</w:t></w:r><w:bookmarkEnd",
        &format!(
            ">{}</w:t></w:r><w:bookmarkEnd",
            "x".repeat(MAX_CAPTION_BYTES)
        ),
    );
    assert!(matches!(
        CaptionDocument::from_xml(&expand),
        Err(FlowError::Limit("field expansion"))
    ));
}

#[test]
fn existing_bookmarks_reserve_names_and_ids_and_custom_labels_are_escaped() {
    let marks = r#"<w:bookmarkStart w:id="8" w:name="_Ref11"/><w:r><w:t>See</w:t></w:r><w:bookmarkEnd w:id="8"/>"#;
    let mut d = CaptionDocument::open(&package(&format!("<w:p>{marks}</w:p>{TABLE}"))).unwrap();
    let id = d.insert_caption(1, "Map & Chart", "A", None).unwrap();
    assert_eq!(id.bookmark(Object), "_Ref13");
    d.insert_reference(0, id, Object).unwrap();
    d.move_object(id, 0).unwrap();
    assert!(d.xml().contains(marks));
    assert!(d
        .xml()
        .contains(r"SEQ &quot;Map &amp; Chart&quot; \* ARABIC"));
    let again = CaptionDocument::open(&d.save().unwrap()).unwrap();
    assert_eq!(again.resolve(id, Object).unwrap(), "Map & Chart 1");
    assert_eq!(again.xml(), d.xml());
    let xml = d.xml();
    for bad in [
        xml.replace("_Ref11", "_rEF14"),
        xml.replace("id=\"8\"", "id=\"13\""),
        xml.replace("REF _Ref13", "REF _Ref11"),
        xml.replace(marks, &marks.repeat(2)),
        xml.replace(
            marks,
            &format!("{marks}{}", marks.replace("id=\"8\"", "id=\"9\"")),
        ),
        xml.replace("bookmarkEnd w:id=\"8\"", "bookmarkEnd w:id=\"10\""),
        xml.replace(
            "<w:bookmarkEnd w:id=\"8\"/>",
            "</w:p><w:p><w:bookmarkEnd w:id=\"8\"/>",
        ),
        xml.replace(
            "<w:bookmarkEnd w:id=\"8\"/>",
            "<w:bookmarkEnd w:id=\"8\"><w:r/></w:bookmarkEnd>",
        ),
        xml.replace(marks, &format!("<w:pPr>{marks}</w:pPr>")),
    ] {
        assert!(CaptionDocument::from_xml(&bad).is_err());
    }
    let mut exhausted =
        doc(&format!("<w:p>{marks}</w:p>{TABLE}").replace("id=\"8\"", "id=\"2147483646\""));
    assert!(matches!(
        exhausted.insert_caption(1, "Table", "", None),
        Err(FlowError::Limit("bookmark id space"))
    ));
}

#[test]
fn maximum_caption_count_allows_last_target_and_rejects_another() {
    let mut sample = doc(TABLE);
    sample.insert_caption(0, "Table", "A", None).unwrap();
    let xml = sample.xml();
    let caption = &xml[xml.find("<w:p><w:pPr>").unwrap()..xml.rfind("</w:p>").unwrap() + 6];
    let mut body = String::from(TABLE);
    for i in 0..MAX_CAPTIONS {
        body.push_str(TABLE);
        let odd = i * 2 + 1;
        let even = odd + 1;
        body.push_str(
            &caption
                .replace("id=\"1\"", &format!("id=\"{odd}\""))
                .replace("id=\"2\"", &format!("id=\"{even}\""))
                .replace("_Ref1\"", &format!("_Ref{odd}\""))
                .replace("_Ref2\"", &format!("_Ref{even}\"")),
        );
    }
    let mut full = doc(&body);
    assert_eq!(full.captions().len(), MAX_CAPTIONS);
    let last = full.captions().last().unwrap();
    assert_eq!(last.sequence as usize, MAX_CAPTIONS);
    assert_eq!(last.target.bookmark_id(Text) as usize, MAX_BOOKMARKS);
    assert!(matches!(
        full.insert_caption(0, "Table", "", None),
        Err(FlowError::Limit("captions"))
    ));
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        max_shrink_iters: 1024,
        failure_persistence: None,
        rng_seed: RngSeed::Fixed(0xB06_1130),
        ..ProptestConfig::default()
    })]

    #[test]
    fn repeated_moves_preserve_drawing_ids_with_identical_caption_text(
        moves in proptest::collection::vec((0usize..3, 0usize..4), 1..7)
    ) {
        let mut d = doc(BODY);
        let mut order = Vec::new();
        for id in [41, 22, 93] {
            let target = d.insert_object(d.blocks().len(), &picture(id), "Figure", TITLE, None).unwrap();
            d.insert_reference(0, target, Object).unwrap();
            order.push((target, id));
        }
        let references = d.references().to_vec();
        for (from, before) in moves {
            let pair = order.remove(from);
            d.move_object(pair.0, 1 + 2 * before).unwrap();
            order.insert(if before > from { before - 1 } else { before }, pair);
        }
        let again = CaptionDocument::from_xml(d.xml()).unwrap();
        prop_assert_eq!(again.references(), references);
        for (i, (target, id)) in order.into_iter().enumerate() {
            let c = &again.captions()[i];
            prop_assert_eq!(c.target, target);
            prop_assert_eq!(again.resolve(target, Object).unwrap(), format!("Figure {}", i+1));
            let Block::Paragraph(p) = &again.blocks()[c.object_block] else { panic!("missing picture") };
            prop_assert_eq!(p.images[0].id, id);
        }
    }
}
