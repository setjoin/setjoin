//! B06 (#1130) caption and cross-reference round trips in synthetic DOCX packages.

mod support;

use setjoin_office_docx::captions::{
    CaptionDocument, CrossReference, Diagnostic,
    ReferenceKind::{Object, PageNumber, Text},
};
use setjoin_office_docx::flow::{Block, FlowError};
use setjoin_office_docx::pagination::{FontMetricsTable, LayoutConfig, PageNumbering, Section};
use support::{document_text, package_with_parts, unzip, WML};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const HEADING: &str = r#"<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr>
    <w:r><w:t>Results</w:t></w:r></w:p>"#;
const TABLE: &str = r#"<w:tbl><w:tblGrid><w:gridCol w:w="1800"/></w:tblGrid>
    <w:tr><w:tc><w:p><w:r><w:t>Rates</w:t></w:r></w:p></w:tc></w:tr></w:tbl>"#;
const SOURCE: &str = r#"<w:bookmarkStart w:id="0" w:name="Source"/>
    <w:r><w:t>Source</w:t></w:r><w:bookmarkEnd w:id="0"/>"#;

fn picture(id: u32, prefix: &str) -> String {
    format!(
        r#"<w:p>{prefix}<w:r><w:drawing
            xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
            xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"
            xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">
          <wp:inline><wp:extent cx="152400" cy="152400"/><wp:docPr id="{id}" name="Plot{id}"/>
            <a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">
              <pic:pic><pic:blipFill><a:blip r:embed="plot"/></pic:blipFill></pic:pic>
            </a:graphicData></a:graphic>
          </wp:inline></w:drawing></w:r></w:p>"#
    )
}

fn package(body: &str) -> Vec<u8> {
    // Both drawings can reuse the same one-pixel GIF.
    let gif =
        b"GIF89a\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff,\0\0\0\0\x01\0\x01\0\0\x02\x02D\x01\0;";
    let types = support::content_types().replace(
        "</Types>",
        r#"<Default Extension="gif" ContentType="image/gif"/></Types>"#,
    );
    let rels = support::document_rels().replace(
        "</Relationships>",
        r#"<Relationship Id="plot" Target="media/plot.gif"
            Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image"/>
        </Relationships>"#,
    );
    package_with_parts(
        body,
        &[
            ("[Content_Types].xml", types.as_bytes()),
            ("word/_rels/document.xml.rels", rels.as_bytes()),
            ("word/media/plot.gif", gif),
        ],
    )
}

// Inspect the saved fields before open() has a chance to repair their caches.
fn assert_fields(copy: &[u8], expected: &[(&str, &str)]) -> TestResult {
    let xml = document_text(copy);
    let parsed = roxmltree::Document::parse(&xml)?;
    let fields: Vec<_> = parsed
        .descendants()
        .filter(|n| n.has_tag_name((WML, "fldSimple")))
        .map(|field| {
            let result = field.descendants().find(|n| n.has_tag_name((WML, "t")));
            (
                field.attribute((WML, "instr")).expect("field instruction"),
                result.and_then(|n| n.text()).expect("cached field value"),
            )
        })
        .collect();
    assert_eq!(fields.as_slice(), expected);
    Ok(())
}

#[test]
fn chapter_figures_and_global_tables_renumber_independently_after_moves() -> TestResult {
    let plot = picture(17, SOURCE);
    let input = package(&format!(
        "<w:p/>{HEADING}{plot}{TABLE}{HEADING}{TABLE}<w:sectPr/>"
    ));
    let mut doc = CaptionDocument::open(&input)?;
    let figure = doc.insert_caption(2, "Figure", "A & B", Some(1))?;
    let rates = doc.insert_caption(4, "Table", "Rates", None)?;
    let totals = doc.insert_caption(7, "Table", "Totals", None)?;
    let other = doc.insert_object(7, &picture(23, ""), "Figure", "A & B", Some(1))?;
    doc.insert_reference(0, figure, Object)?;
    doc.insert_reference(0, figure, Text)?;
    doc.insert_reference(2, totals, Object)?;
    assert_eq!(doc.resolve(figure, Object).as_deref(), Ok("Figure 1-1"));
    assert_eq!(doc.resolve(totals, Object).as_deref(), Ok("Table 2"));

    doc.move_object(figure, doc.blocks().len())?;
    doc.move_object(totals, doc.index("Table")[0].object_block)?;
    let copy = doc.save()?;
    assert_fields(
        &copy,
        &[
            (r"REF _Ref1 \h", "Figure 2-2"),
            (r"REF _Ref2 \h", "A & B"),
            (r"SEQ Table \* ARABIC", "1"),
            (r"SEQ Table \* ARABIC", "2"),
            (r"STYLEREF 1 \s", "2"),
            (r"SEQ Figure \* ARABIC \s 1", "1"),
            (r"REF _Ref5 \h", "Table 1"),
            (r"STYLEREF 1 \s", "2"),
            (r"SEQ Figure \* ARABIC \s 1", "2"),
        ],
    )?;
    let reopened = CaptionDocument::open(&copy)?;
    assert_eq!(reopened.index("Figure")[0].target, other);
    assert_eq!(reopened.resolve(rates, Object).as_deref(), Ok("Table 2"));
    assert_eq!(
        reopened.resolve(figure, Object).as_deref(),
        Ok("Figure 2-2")
    );
    assert_eq!(
        reopened.references()[2],
        CrossReference {
            block: 9,
            target: totals,
            kind: Object,
        }
    );
    assert!(matches!(&reopened.blocks()[9], Block::Paragraph(p) if p.images[0].id == 17));
    assert_eq!(reopened.save()?, copy);
    Ok(())
}

#[test]
fn forward_and_backward_references_follow_both_labels_through_inverse_moves() -> TestResult {
    let totals_table = TABLE.replace("Rates", "Totals");
    let input = package(&format!(
        "<w:p/>{}{TABLE}{}{totals_table}<w:p/>",
        picture(11, ""),
        picture(22, "")
    ));
    let mut doc = CaptionDocument::open(&input)?;
    let first = doc.insert_caption(1, "Figure", "Plot", None)?;
    let rates = doc.insert_caption(3, "Table", "Rates", None)?;
    let second = doc.insert_caption(5, "Figure", "Plot", None)?;
    let totals = doc.insert_caption(7, "Table", "Totals", None)?;
    for target in [first, rates] {
        doc.insert_reference(0, target, Object)?;
    }
    for target in [second, totals] {
        doc.insert_reference(doc.blocks().len() - 1, target, Object)?;
    }
    let original = doc.xml().to_owned();
    let bindings = doc.references().to_vec();

    doc.move_object(second, doc.index("Figure")[0].object_block)?;
    doc.move_object(rates, doc.blocks().len() - 1)?;
    let moved = doc.save()?;
    assert_fields(
        &moved,
        &[
            (r"REF _Ref1 \h", "Figure 2"),
            (r"REF _Ref3 \h", "Table 2"),
            (r"SEQ Figure \* ARABIC", "1"),
            (r"SEQ Figure \* ARABIC", "2"),
            (r"SEQ Table \* ARABIC", "1"),
            (r"SEQ Table \* ARABIC", "2"),
            (r"REF _Ref5 \h", "Figure 1"),
            (r"REF _Ref7 \h", "Table 1"),
        ],
    )?;
    let mut reopened = CaptionDocument::open(&moved)?;
    assert_eq!(reopened.references(), bindings);
    assert!(matches!(&reopened.blocks()[1], Block::Paragraph(p) if p.images[0].id == 22));
    assert!(matches!(
        &reopened.blocks()[5],
        Block::Table(t) if t.rows[0].cells[0].paragraphs[0].runs[0].text == "Totals"
    ));
    assert_eq!(reopened.save()?, moved);
    reopened.move_object(rates, reopened.index("Table")[0].object_block)?;
    reopened.move_object(second, reopened.index("Table")[1].object_block)?;
    assert_eq!(document_text(&reopened.save()?), original);
    Ok(())
}

#[test]
fn deleted_table_caches_cannot_bind_to_the_table_inheriting_its_number() -> TestResult {
    let input = support::package_with_body(&format!("<w:p/>{TABLE}{TABLE}"));
    let mut doc = CaptionDocument::open(&input)?;
    let deleted = doc.insert_caption(1, "Table", "Rates", None)?;
    let survivor = doc.insert_caption(3, "Table", "Rates", None)?;
    for target in [deleted, survivor] {
        for kind in [Object, Text, PageNumber] {
            doc.insert_reference(0, target, kind)?;
        }
    }
    let metrics = FontMetricsTable::synthetic();
    let config = LayoutConfig::default();
    let section = Section::default().with_page_numbering(PageNumbering::start_at(17));
    doc.paginate(&section, &metrics, &config)?;
    assert_eq!(doc.resolve(deleted, PageNumber).as_deref(), Ok("17"));
    assert_eq!(doc.resolve(survivor, Object).as_deref(), Ok("Table 2"));

    // Simulate a writer removing the first pair without refreshing any field results.
    let mut xml = document_text(&doc.save()?);
    let first = xml.find(TABLE).ok_or("missing first table")?;
    let second = xml.rfind(TABLE).ok_or("missing second table")?;
    assert!(first < second);
    xml.replace_range(first..second, "");
    let stale = package_with_parts("", &[("word/document.xml", xml.as_bytes())]);
    let repaired = CaptionDocument::open(&stale)?.save()?;
    let broken = "Error! Reference source not found.";
    assert_fields(
        &repaired,
        &[
            (r"REF _Ref1 \h", broken),
            (r"REF _Ref2 \h", broken),
            (r"PAGEREF _Ref1 \h", broken),
            (r"REF _Ref3 \h", "Table 1"),
            (r"REF _Ref4 \h", "Rates"),
            (r"PAGEREF _Ref3 \h", "17"),
            (r"SEQ Table \* ARABIC", "1"),
        ],
    )?;
    let reopened = CaptionDocument::open(&repaired)?;
    assert_eq!(reopened.save()?, repaired);
    assert_eq!(reopened.references(), doc.references());
    for kind in [Object, Text, PageNumber] {
        assert_eq!(
            reopened.resolve(deleted, kind),
            Err(Diagnostic::BrokenReference(deleted))
        );
    }
    assert_eq!(
        reopened.resolve(survivor, PageNumber),
        Err(Diagnostic::MissingLayout(survivor))
    );
    doc.delete_object(deleted)?;
    doc.paginate(&section, &metrics, &config)?;
    assert_eq!(doc.xml(), reopened.xml());
    Ok(())
}

#[test]
fn deleting_a_picture_keeps_table_links_in_the_shared_paragraph() -> TestResult {
    let input = package(&format!("<w:p/>{}{TABLE}", picture(31, SOURCE)));
    let mut doc = CaptionDocument::open(&input)?;
    let figure = doc.insert_caption(1, "Figure", "Plot", None)?;
    let table = doc.insert_caption(3, "Table", "Rates", None)?;
    for kind in [Object, Text, PageNumber] {
        doc.insert_reference(0, figure, kind)?;
        doc.insert_reference(1, table, kind)?;
    }
    let metrics = FontMetricsTable::synthetic();
    let config = LayoutConfig::default();
    let section = Section::default().with_page_numbering(PageNumbering::start_at(8));
    doc.paginate(&section, &metrics, &config)?;
    assert_eq!(doc.resolve(figure, PageNumber).as_deref(), Ok("8"));
    assert_eq!(doc.resolve(table, PageNumber).as_deref(), Ok("8"));

    doc.delete_object(figure)?;
    assert_eq!(
        doc.resolve(table, PageNumber),
        Err(Diagnostic::MissingLayout(table))
    );
    let copy = doc.save()?;
    let xml = document_text(&copy);
    assert!(xml.contains(SOURCE));
    assert!(!xml.contains("<w:drawing"));
    assert_eq!(xml.matches("Error! Reference source not found.").count(), 3);
    assert_eq!(xml.matches("[MissingLayout]").count(), 1);
    let parts = unzip(&copy);
    let original = unzip(&input);
    for part in ["word/media/plot.gif", "word/_rels/document.xml.rels"] {
        assert_eq!(parts[part], original[part]);
    }

    let mut reopened = CaptionDocument::open(&copy)?;
    let replacement = reopened.insert_object(2, &picture(32, ""), "Figure", "Plot", None)?;
    assert_ne!(replacement, figure);
    assert_eq!(
        reopened.resolve(replacement, Object).as_deref(),
        Ok("Figure 1")
    );
    let section = Section::default().with_page_numbering(PageNumbering::start_at(24));
    reopened.paginate(&section, &metrics, &config)?;
    assert_eq!(reopened.references().len(), 6);
    for (i, kind) in [Object, Text, PageNumber].into_iter().enumerate() {
        assert_eq!(
            reopened.references()[i],
            CrossReference {
                block: 0,
                target: figure,
                kind
            }
        );
        assert_eq!(
            reopened.resolve(figure, kind),
            Err(Diagnostic::BrokenReference(figure))
        );
        assert_eq!(
            reopened.references()[i + 3],
            CrossReference {
                block: 1,
                target: table,
                kind
            }
        );
    }
    assert_eq!(reopened.resolve(table, Object).as_deref(), Ok("Table 1"));
    assert_eq!(reopened.resolve(table, Text).as_deref(), Ok("Rates"));
    assert_eq!(reopened.resolve(table, PageNumber).as_deref(), Ok("24"));
    let broken = "Error! Reference source not found.";
    assert_fields(
        &reopened.save()?,
        &[
            (r"REF _Ref1 \h", broken),
            (r"REF _Ref2 \h", broken),
            (r"PAGEREF _Ref1 \h", broken),
            (r"REF _Ref3 \h", "Table 1"),
            (r"REF _Ref4 \h", "Rates"),
            (r"PAGEREF _Ref3 \h", "24"),
            (r"SEQ Figure \* ARABIC", "1"),
            (r"SEQ Table \* ARABIC", "1"),
        ],
    )
}

#[test]
fn rejected_chapter_move_preserves_the_paginated_copy_and_reference() -> TestResult {
    let input = package(&format!("<w:p/>{HEADING}{}", picture(42, "")));
    let mut doc = CaptionDocument::open(&input)?;
    let figure = doc.insert_caption(2, "Figure", "Trend", Some(1))?;
    doc.insert_reference(0, figure, PageNumber)?;
    let section = Section::default().with_page_numbering(PageNumbering::start_at(12));
    doc.paginate(
        &section,
        &FontMetricsTable::synthetic(),
        &LayoutConfig::default(),
    )?;
    let copy = doc.save()?;
    assert_fields(
        &copy,
        &[
            (r"PAGEREF _Ref1 \h", "12"),
            (r"STYLEREF 1 \s", "1"),
            (r"SEQ Figure \* ARABIC \s 1", "1"),
        ],
    )?;
    assert!(matches!(
        doc.move_object(figure, 1),
        Err(FlowError::Invalid("missing preceding chapter heading"))
    ));
    assert_eq!(doc.resolve(figure, PageNumber).as_deref(), Ok("12"));
    assert_eq!(doc.save()?, copy);
    let reopened = CaptionDocument::open(&copy)?;
    assert_eq!(
        reopened.resolve(figure, PageNumber),
        Err(Diagnostic::MissingLayout(figure))
    );
    assert_eq!(reopened.save()?, copy);
    Ok(())
}
