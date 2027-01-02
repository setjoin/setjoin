//! B14 (#1073) style resolution and long-document edits on in-memory DOCX copies.

mod support;

use setjoin_office_docx::templates::{Change, Error, Kind, Target, TemplateDocument};
use support::{package_with_parts, unzip, WML};

const STYLES: &str = "word/styles.xml";
const NUMBERING: &str = "word/numbering.xml";

fn sheet(definitions: &str) -> String {
    format!(r#"<w:styles xmlns:w="{WML}">{definitions}</w:styles>"#)
}

const TABLE_BODY: &str = r#"
<w:tbl>
  <w:tblPr><w:tblStyle w:val="Ledger"/><w:tblW w:w="7200" w:type="dxa"/></w:tblPr>
  <w:tr><w:tc>
    <w:p><w:r><w:t>Summary</w:t></w:r></w:p>
    <w:tbl>
      <w:tblPr><w:tblStyle w:val="Detail"/></w:tblPr>
      <w:tr><w:tc>
        <w:p><w:pPr><w:pStyle w:val="Amount"/><w:spacing w:after="45"/></w:pPr>
          <w:sdt>
            <w:sdtPr><w:alias w:val="Subtotal"/><w:lock w:val="contentLocked"/><w:id w:val="17"/></w:sdtPr>
            <w:sdtContent><w:r><w:rPr><w:rStyle w:val="Currency"/></w:rPr><w:t>EUR</w:t></w:r></w:sdtContent>
          </w:sdt>
          <w:r><w:rPr><w:rStyle w:val="Currency"/><w:sz w:val="28"/></w:rPr><w:t>120</w:t></w:r>
          <w:r><w:t>net</w:t></w:r>
        </w:p>
      </w:tc></w:tr>
    </w:tbl>
    <w:p><w:r><w:t>Total</w:t></w:r></w:p>
  </w:tc></w:tr>
</w:tbl>"#;

const TEMPLATE: &str = r#"
<w:docDefaults><w:rPrDefault><w:rPr><w:sz w:val="22"/></w:rPr></w:rPrDefault></w:docDefaults>
<w:style w:type="table" w:styleId="Ledger">
  <w:pPr><w:spacing w:before="60" w:after="80"/></w:pPr>
  <w:rPr><w:b/></w:rPr><w:tblPr><w:tblW w:w="6000" w:type="dxa"/></w:tblPr>
</w:style>
<w:style w:type="table" w:styleId="Detail">
  <w:basedOn w:val="Ledger"/><w:tblPr><w:tblW w:w="3200" w:type="dxa"/></w:tblPr>
</w:style>
<w:style w:type="paragraph" w:styleId="Body" w:default="1">
  <w:pPr><w:spacing w:after="100"/></w:pPr>
</w:style>
<w:style w:type="paragraph" w:styleId="Amount">
  <w:basedOn w:val="Body"/><w:next w:val="Body"/><w:link w:val="Currency"/>
  <w:rPr><w:b/></w:rPr>
</w:style>
<w:style w:type="character" w:styleId="Unit"><w:rPr><w:i/></w:rPr></w:style>
<w:style w:type="character" w:styleId="Currency">
  <w:basedOn w:val="Unit"/><w:link w:val="Amount"/><w:rPr><w:b/><w:color w:val="315A80"/></w:rPr>
</w:style>"#;

#[test]
fn dotx_cascade_respects_nested_tables_and_inline_control_boundaries() -> Result<(), Error> {
    let initial = sheet(
        r#"<w:style w:type="table" w:styleId="Ledger"/>
           <w:style w:type="table" w:styleId="Detail"/>
           <w:style w:type="paragraph" w:styleId="Amount"/>
           <w:style w:type="character" w:styleId="Currency"/>"#,
    );
    let original = package_with_parts(TABLE_BODY, &[(STYLES, initial.as_bytes())]);
    let types = support::content_types().replace("document.main+xml", "template.main+xml");
    let donor = package_with_parts(
        "<w:p><w:r><w:t>Example</w:t></w:r></w:p>",
        &[
            ("[Content_Types].xml", types.as_bytes()),
            (STYLES, sheet(TEMPLATE).as_bytes()),
        ],
    );
    let mut doc = TemplateDocument::open(&original)?;
    let preview = doc.preview(Change::Template(&donor))?;
    assert_eq!(doc.save(), original);
    assert!(!doc.effective(1, Some(0))?.contains_key("rPr.color"));
    assert_eq!(
        preview.styles().chain(Kind::Table, Some("Detail"))?,
        ["Ledger", "Detail"]
    );
    for index in [0, 2] {
        assert_eq!(preview.structure().paragraphs[index].table, Some(0));
        let outer = preview.effective(index, Some(0))?;
        assert_eq!(outer["tblPr.tblW.w"], "7200");
        assert_eq!(outer["pPr.spacing.after"], "100");
        assert_eq!(outer["rPr.b"], "1");
    }
    assert_eq!(preview.structure().paragraphs[1].table, Some(1));
    let plain = preview.effective(1, Some(2))?;
    assert_eq!(plain["tblPr.tblW.w"], "3200");
    assert_eq!(plain["pPr.spacing.before"], "60");
    assert_eq!(plain["pPr.spacing.after"], "45");
    assert_eq!(plain["rPr.b"], "0");
    assert!(!plain.contains_key("rPr.i"));
    let currency = preview.effective(1, Some(0))?;
    assert_eq!(currency["rPr.b"], "1");
    assert_eq!(currency["rPr.i"], "1");
    assert_eq!(currency["rPr.color"], "315A80");
    assert_eq!(currency["rPr.sz"], "22");

    doc.apply(Change::Template(&donor))?;
    let imported = doc.save();
    assert_eq!(imported, preview.save());
    assert_eq!(doc.effective(1, Some(1))?["rPr.b"], "1");
    let mut expected = unzip(&original);
    expected.insert(STYLES.into(), unzip(&donor)[STYLES].clone());
    assert_eq!(unzip(&imported), expected);
    doc.apply(Change::Bold {
        target: Target::Run {
            paragraph: 1,
            run: 1,
        },
        value: false,
    })?;
    let edited = doc.save();
    let reopened = TemplateDocument::open(&edited)?;
    assert_eq!(reopened.effective(1, Some(0))?, currency);
    let amount = reopened.effective(1, Some(1))?;
    assert_eq!(amount["rPr.b"], "0");
    assert_eq!(amount["rPr.sz"], "28");
    assert_eq!(amount["rPr.i"], "1");
    assert_eq!(
        doc.apply(Change::Bold {
            target: Target::Run {
                paragraph: 1,
                run: 0,
            },
            value: false,
        }),
        Err(Error::Locked)
    );
    assert_eq!(doc.save(), edited);
    assert!(doc.undo()?);
    assert_eq!(doc.save(), imported);
    assert!(doc.undo()?);
    assert_eq!(doc.save(), original);
    Ok(())
}

const SECTIONS: usize = 16;
const PAIRS: usize = 64;

fn register() -> Vec<u8> {
    let styles = sheet(
        r#"<w:style w:type="paragraph" w:styleId="Entry">
             <w:pPr><w:numPr><w:numId w:val="7"/></w:numPr></w:pPr>
           </w:style>
           <w:style w:type="paragraph" w:styleId="Note">
             <w:basedOn w:val="Entry"/><w:pPr><w:numPr><w:numId w:val="8"/></w:numPr></w:pPr>
           </w:style>"#,
    );
    let numbering = format!(
        r#"<w:numbering xmlns:w="{WML}" xmlns:w15="http://schemas.microsoft.com/office/word/2012/wordml">
          <w:abstractNum w:abstractNumId="1">
            <w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="decimal"/></w:lvl>
          </w:abstractNum>
          <w:abstractNum w:abstractNumId="2" w15:restartNumberingAfterBreak="1">
            <w:lvl w:ilvl="0"><w:start w:val="3"/><w:numFmt w:val="lowerLetter"/></w:lvl>
          </w:abstractNum>
          <w:num w:numId="7"><w:abstractNumId w:val="1"/></w:num>
          <w:num w:numId="8"><w:abstractNumId w:val="2"/></w:num>
        </w:numbering>"#
    );
    let types = support::content_types().replace(
        "</Types>",
        r#"<Override PartName="/word/numbering.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml"/></Types>"#,
    );
    let rels = support::document_rels().replace(
        "</Relationships>",
        r#"<Relationship Id="lists" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering" Target="numbering.xml"/></Relationships>"#,
    );
    let mut body = String::new();
    for pair in 1..=SECTIONS * PAIRS {
        body.push_str(
            r#"<w:p><w:pPr><w:pStyle w:val="Entry"/></w:pPr><w:r><w:t>Item</w:t></w:r></w:p>"#,
        );
        body.push_str(r#"<w:p><w:pPr><w:pStyle w:val="Note"/>"#);
        if pair.is_multiple_of(PAIRS) && pair < SECTIONS * PAIRS {
            body.push_str(r#"<w:sectPr><w:type w:val="nextPage"/><w:cols w:num="2" w:space="240"/></w:sectPr>"#);
        }
        body.push_str("</w:pPr><w:r><w:t>Note</w:t></w:r></w:p>");
    }
    package_with_parts(
        &body,
        &[
            ("[Content_Types].xml", types.as_bytes()),
            ("word/_rels/document.xml.rels", rels.as_bytes()),
            (STYLES, styles.as_bytes()),
            (NUMBERING, numbering.as_bytes()),
        ],
    )
}

#[test]
fn continuous_and_restarting_lists_survive_materializing_the_final_section() -> Result<(), Error> {
    let original = register();
    let mut doc = TemplateDocument::open(&original)?;
    assert!(doc.structure().sections[SECTIONS - 1].columns.is_none());
    doc.apply(Change::EqualColumns {
        section: SECTIONS - 1,
        count: 3,
        space: 360,
    })?;
    let with_columns = doc.save();
    // The last entry reaches the largest representable counter exactly.
    let first = u32::MAX - (SECTIONS * PAIRS - 1) as u32;
    let renumber = |start| Change::ListStart {
        num_id: 7,
        level: 0,
        start,
    };
    doc.apply(renumber(first))?;
    let numbered = doc.save();
    let reopened = TemplateDocument::open(&numbered)?;
    let model = reopened.structure();
    assert_eq!(model.sections.len(), SECTIONS);
    assert_eq!(model.paragraphs.len(), SECTIONS * PAIRS * 2);
    for (index, section) in model.sections.iter().enumerate() {
        let start = index * PAIRS * 2;
        assert_eq!(section.paragraphs, start..start + PAIRS * 2);
        let columns = section.columns.as_ref().unwrap();
        let expected = if index == SECTIONS - 1 {
            (3, Some(360), None)
        } else {
            (2, Some(240), Some("nextPage"))
        };
        assert_eq!(
            (columns.count, columns.space, section.break_type.as_deref()),
            expected
        );
        let (pairs, remainder) = model.paragraphs[section.paragraphs.clone()].as_chunks::<2>();
        assert!(remainder.is_empty());
        for (offset, pair) in pairs.iter().enumerate() {
            assert_eq!((pair[0].section, pair[1].section), (index, index));
            let entry = pair[0].list.as_ref().unwrap();
            let note = pair[1].list.as_ref().unwrap();
            assert_eq!((entry.num_id, note.num_id), (7, 8));
            assert_eq!(
                entry.counters[0],
                Some(first + (index * PAIRS + offset) as u32)
            );
            assert_eq!(note.counters[0], Some(3 + offset as u32));
        }
    }
    assert_eq!(doc.apply(renumber(first + 1)), Err(Error::Limit("counter")));
    assert_eq!(doc.save(), numbered);
    assert_eq!(doc.structure(), model);
    assert!(doc.undo()?);
    assert_eq!(doc.save(), with_columns);
    assert!(doc.undo()?);
    assert_eq!(doc.save(), original);
    Ok(())
}

#[test]
fn paragraph_limit_counts_cells_in_both_outer_and_nested_tables() -> Result<(), Error> {
    const LIMIT: usize = 65_536;
    let styles = sheet(TEMPLATE);
    let package = |padding| {
        let body = "<w:p/>".repeat(padding) + TABLE_BODY;
        package_with_parts(&body, &[(STYLES, styles.as_bytes())])
    };
    let doc = TemplateDocument::open(&package(LIMIT - 3))?;
    assert_eq!(doc.structure().sections[0].paragraphs, 0..LIMIT);
    assert_eq!(doc.structure().controls[0].id, 17);
    assert_eq!(doc.effective(LIMIT - 2, Some(0))?["rPr.color"], "315A80");
    assert_eq!(doc.effective(LIMIT - 1, Some(0))?["tblPr.tblW.w"], "7200");
    assert_eq!(
        TemplateDocument::open(&package(LIMIT - 2)).unwrap_err(),
        Error::Limit("paragraphs")
    );
    Ok(())
}
