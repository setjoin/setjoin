//! Exercise caption edits and the read-only guards on synthetic DOCX parts.

mod support;

use setjoin_office_docx::captions::{
    CaptionDocument, Diagnostic,
    ReferenceKind::{Object, PageNumber, Text},
};
use setjoin_office_docx::flow::FlowError;
use setjoin_office_docx::numbering_list_plan::{Error as ListError, NumberingListPlan};
use setjoin_office_docx::pagination::{FontMetricsTable, LayoutConfig, PageNumbering, Section};
use setjoin_office_docx::{
    bookmark_ref_guard as pairs, bookmark_ref_integrity as integrity, numbering_depth_cap as depth,
    numbering_part_guard,
};
use support::{document_text, package_with_body, wrap_document, WML};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const TABLE: &str = r#"<w:tbl><w:tblGrid><w:gridCol w:w="1800"/></w:tblGrid>
    <w:tr><w:tc><w:p><w:r><w:t>Data</w:t></w:r></w:p></w:tc></w:tr></w:tbl>"#;
const HEADING: &str = r#"<w:p><w:pPr><w:pStyle w:val="Heading9"/></w:pPr>
    <w:r><w:t>Results</w:t></w:r></w:p>"#;

#[test]
fn moving_a_table_across_chapters_refreshes_saved_fields_and_invalidates_layout() -> TestResult {
    let input = package_with_body(&format!("<w:p/>{HEADING}{TABLE}{TABLE}{HEADING}"));
    let mut doc = CaptionDocument::open(&input)?;
    let first = doc.insert_caption(2, "Table", "Baseline", Some(9))?;
    let moved = doc.insert_caption(4, "Table", "A & B", Some(9))?;
    for kind in [Object, Text, PageNumber] {
        doc.insert_reference(0, moved, kind)?;
    }
    assert_eq!(doc.resolve(moved, Object).as_deref(), Ok("Table 1-2"));
    let section = Section::default().with_page_numbering(PageNumbering::start_at(17));
    let metrics = FontMetricsTable::synthetic();
    let config = LayoutConfig::default();
    doc.paginate(&section, &metrics, &config)?;
    assert_eq!(doc.resolve(moved, PageNumber).as_deref(), Ok("17"));

    let before = doc.xml().to_owned();
    assert!(matches!(
        doc.move_object(moved, doc.captions()[0].object_block + 1),
        Err(FlowError::Invalid("cannot split caption pair"))
    ));
    assert_eq!(doc.xml(), before);
    assert_eq!(doc.resolve(moved, PageNumber).as_deref(), Ok("17"));

    doc.move_object(moved, doc.blocks().len())?;
    assert_eq!(doc.resolve(first, Object).as_deref(), Ok("Table 1-1"));
    assert_eq!(doc.resolve(moved, Object).as_deref(), Ok("Table 2-1"));
    assert_eq!(doc.resolve(moved, Text).as_deref(), Ok("A & B"));
    assert_eq!(
        doc.resolve(moved, PageNumber),
        Err(Diagnostic::MissingLayout(moved))
    );
    assert!(doc.xml().contains("[MissingLayout]"));
    doc.paginate(&section, &metrics, &config)?;

    // Inspect the stored caches before reopening can regenerate any fields.
    let copy = doc.save()?;
    let xml = document_text(&copy);
    assert_eq!(pairs::validate(&xml)?.bookmarks, 4);
    let parsed = roxmltree::Document::parse(&xml)?;
    let fields: Vec<_> = parsed
        .descendants()
        .filter(|n| n.has_tag_name((WML, "fldSimple")))
        .map(|field| {
            let instruction = field.attribute((WML, "instr")).expect("field instruction");
            let result = field.descendants().find(|n| n.has_tag_name((WML, "t")));
            (
                instruction,
                result.and_then(|n| n.text()).expect("field result"),
            )
        })
        .collect();
    assert_eq!(
        fields,
        [
            (r"REF _Ref3 \h", "Table 2-1"),
            (r"REF _Ref4 \h", "A & B"),
            (r"PAGEREF _Ref3 \h", "17"),
            (r"STYLEREF 9 \s", "1"),
            (r"SEQ Table \* ARABIC \s 9", "1"),
            (r"STYLEREF 9 \s", "2"),
            (r"SEQ Table \* ARABIC \s 9", "1"),
        ]
    );
    let reopened = CaptionDocument::open(&copy)?;
    assert_eq!(reopened.references(), doc.references());
    assert_eq!(reopened.resolve(moved, Object).as_deref(), Ok("Table 2-1"));
    assert_eq!(
        reopened.resolve(moved, PageNumber),
        Err(Diagnostic::MissingLayout(moved))
    );
    assert_eq!(reopened.save()?, copy);
    Ok(())
}

#[test]
fn dangling_references_keep_their_bookmark_ids_after_reopen() -> TestResult {
    let existing = r#"<w:bookmarkStart w:id="2" w:name="_Ref8"/><w:r><w:t>See</w:t></w:r><w:bookmarkEnd w:id="2"/>"#;
    let input = package_with_body(&format!("<w:p>{existing}</w:p>{TABLE}"));
    let mut doc = CaptionDocument::open(&input)?;
    let old = doc.insert_caption(1, "Table", "Totals", None)?;
    assert_eq!(old.bookmark(Object), "_Ref9");
    assert_eq!(old.bookmark(Text), "_Ref10");
    for kind in [Object, Text, PageNumber] {
        doc.insert_reference(0, old, kind)?;
    }
    let copy = doc.save()?;
    let damaged = document_text(&copy).replace(r#"<w:bookmarkEnd w:id="10"/>"#, "");
    assert_eq!(pairs::validate(&damaged), Err(pairs::Error::MissingEnd));
    assert!(matches!(
        CaptionDocument::from_xml(&damaged),
        Err(FlowError::Invalid("unbalanced bookmarks"))
    ));

    let mut doc = CaptionDocument::open(&copy)?;
    doc.delete_object(old)?;
    let deleted = doc.save()?;
    let xml = document_text(&deleted);
    assert!(xml.contains(existing));
    assert_eq!(pairs::validate(&xml)?.bookmarks, 1);
    // With SEQ gone, only REF and PAGEREF remain in the integrity checker's profile.
    assert_eq!(
        integrity::validate(&xml),
        Err(integrity::Error::MissingTarget)
    );
    assert_eq!(xml.matches("Error! Reference source not found.").count(), 3);

    let mut reopened = CaptionDocument::open(&deleted)?;
    let new = reopened.insert_object(1, TABLE, "Table", "Totals", None)?;
    assert_ne!(new, old);
    assert_eq!(reopened.resolve(new, Object).as_deref(), Ok("Table 1"));
    assert_eq!(reopened.references(), doc.references());
    for kind in [Object, Text, PageNumber] {
        assert_eq!(
            reopened.resolve(old, kind),
            Err(Diagnostic::BrokenReference(old))
        );
    }
    assert_eq!(pairs::validate(reopened.xml())?.bookmarks, 3);
    Ok(())
}

#[test]
fn paired_bookmarks_can_still_have_a_circular_reference() -> TestResult {
    let chain = wrap_document(
        r#"<w:p><w:bookmarkStart w:id="1" w:name="Summary"/>
          <w:fldSimple w:instr="REF Detail \h"/><w:bookmarkEnd w:id="1"/></w:p>
        <w:p><w:bookmarkStart w:id="2" w:name="Detail"/>
          <w:fldSimple w:instr="PAGEREF Source \h"/><w:bookmarkEnd w:id="2"/></w:p>
        <w:p><w:bookmarkStart w:id="3" w:name="Source"/>
          <w:r><w:t>Data</w:t></w:r><w:bookmarkEnd w:id="3"/></w:p>"#,
    );
    assert_eq!(
        integrity::validate(&chain)?,
        integrity::Report {
            bookmarks: 3,
            references: 2,
            max_reference_depth: 2,
        }
    );
    let cycle = chain.replace("PAGEREF Source", "PAGEREF summary");
    assert_eq!(pairs::validate(&cycle)?.bookmarks, 3);
    assert_eq!(
        integrity::validate(&cycle),
        Err(integrity::Error::CircularReference)
    );

    let duplicate = chain.replace(r#"w:name="Source""#, r#"w:name="DETAIL""#);
    assert_eq!(
        pairs::validate(&duplicate),
        Err(pairs::Error::DuplicateName)
    );
    assert_eq!(
        integrity::validate(&duplicate),
        Err(integrity::Error::DuplicateName)
    );
    Ok(())
}

fn numbering() -> String {
    format!(
        r#"<w:numbering xmlns:w="{WML}">
          <w:abstractNum w:abstractNumId="0">
            <w:lvl w:ilvl="0"><w:start w:val="1"/><w:lvlText w:val="%1"/></w:lvl>
            <w:lvl w:ilvl="8"><w:start w:val="1"/><w:lvlText w:val="%1.%9"/></w:lvl>
          </w:abstractNum>
          <w:num w:numId="7"><w:abstractNumId w:val="0"/>
            <w:lvlOverride w:ilvl="8"><w:startOverride w:val="5"/></w:lvlOverride>
          </w:num>
        </w:numbering>"#
    )
}

#[test]
fn caption_save_preserves_ninth_level_numbering_and_its_restart_override() -> TestResult {
    let types = support::content_types().replace(
        "</Types>",
        r#"<Override PartName="/word/numbering.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml"/></Types>"#,
    );
    let rels = support::document_rels().replace(
        "</Relationships>",
        r#"<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering" Target="numbering.xml"/></Relationships>"#,
    );
    let part = numbering();
    let binding = r#"<w:numPr><w:ilvl w:val="8"/><w:numId w:val="7"/></w:numPr>"#;
    let heading = HEADING.replace("</w:pPr>", &format!("{binding}</w:pPr>"));
    let input = support::package_with_parts(
        &format!("{heading}{TABLE}"),
        &[
            ("[Content_Types].xml", types.as_bytes()),
            ("word/_rels/document.xml.rels", rels.as_bytes()),
            ("word/numbering.xml", part.as_bytes()),
        ],
    );
    let mut doc = CaptionDocument::open(&input)?;
    let target = doc.insert_caption(1, "Table", "Results", Some(9))?;
    let copy = doc.save()?;
    let saved = support::unzip(&copy);
    assert_eq!(saved["word/_rels/document.xml.rels"], rels.as_bytes());
    assert_eq!(saved["[Content_Types].xml"], types.as_bytes());
    let xml = std::str::from_utf8(&saved["word/numbering.xml"])?;
    assert_eq!(xml, part);
    assert_eq!(
        depth::validate(xml)?,
        depth::Report {
            lists: 1,
            levels: 2,
            overrides: 1,
            max_level: Some(8),
        }
    );
    assert_eq!(numbering_part_guard::validate(xml)?.max_ilvl, Some(8));
    let mut plan = NumberingListPlan::parse(xml)?;
    // Heading9 displays the list label 1.5; caption chapter numbering follows the level-8 startOverride (5).
    assert_eq!(plan.advance(7, 8)?.text, "1.5");
    let reopened = CaptionDocument::open(&copy)?;
    assert!(reopened.xml().contains(binding));
    assert_eq!(reopened.resolve(target, Object).as_deref(), Ok("Table 5-1"));

    assert_eq!(plan.advance(7, 9), Err(ListError::Invalid("ilvl")));
    assert_eq!(plan.advance(7, 8)?.text, "1.6");
    assert_eq!(plan.advance(7, 0)?.text, "1");
    assert_eq!(plan.advance(7, 0)?.text, "2");
    assert_eq!(plan.advance(7, 8)?.text, "2.5");
    Ok(())
}

#[test]
fn numbering_caps_list_levels_and_xml_nesting_independently() -> TestResult {
    let part = numbering();
    for tag in ["lvl", "lvlOverride"] {
        let invalid = part.replace(
            &format!(r#"<w:{tag} w:ilvl="8""#),
            &format!(r#"<w:{tag} w:ilvl="9""#),
        );
        assert_eq!(depth::validate(&invalid), Err(depth::Error::InvalidLevel));
        assert_eq!(
            numbering_part_guard::validate(&invalid),
            Err(numbering_part_guard::Error::InvalidLevel)
        );
        assert!(matches!(
            NumberingListPlan::parse(&invalid),
            Err(ListError::Invalid("ilvl"))
        ));
    }

    // The root, abstractNum, lvl and empty leaf account for four elements.
    let nested = |count| {
        let open = "<w:rPr>".repeat(count);
        let close = "</w:rPr>".repeat(count);
        part.replacen("</w:lvl>", &format!("{open}<w:b/>{close}</w:lvl>"), 1)
    };
    let limit = depth::MAX_XML_DEPTH - 4;
    assert_eq!(depth::validate(&nested(limit))?, depth::validate(&part)?);
    assert_eq!(
        depth::validate(&nested(limit + 1)),
        Err(depth::Error::Limit)
    );
    Ok(())
}
