//! B03 (#1069) reflow between a floating figure and an inline figure.

mod support;

use setjoin_office_docx::flow::{FlowDocument, FlowError, FlowLayout, Fragment, Wrap};
use setjoin_office_docx::pagination::{
    FontMetricsTable, LayoutConfig, Margins, Orientation, PaperSize, Section,
};
use std::fmt::Write;

fn illustrated_table() -> Vec<u8> {
    // Two drawings share one embedded image. The float is 600 by 400 twips
    // with 30 twips of right clearance and 20 twips of bottom clearance.
    let graphic = r#"<a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"
        xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">
        <a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">
          <pic:pic>
            <pic:nvPicPr><pic:cNvPr id="0" name="key.gif"/><pic:cNvPicPr/></pic:nvPicPr>
            <pic:blipFill><a:blip r:embed="rId3"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>
            <pic:spPr><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr>
          </pic:pic>
        </a:graphicData></a:graphic>"#;
    let wp = "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing";
    let mut body = format!(
        r#"<w:p><w:r><w:drawing xmlns:wp="{wp}">
          <wp:anchor distR="19050" distB="12700" simplePos="0" relativeHeight="1"
                     behindDoc="0" locked="0" layoutInCell="1" allowOverlap="1">
            <wp:simplePos x="0" y="0"/>
            <wp:positionH relativeFrom="column"><wp:posOffset>0</wp:posOffset></wp:positionH>
            <wp:positionV relativeFrom="paragraph"><wp:posOffset>0</wp:posOffset></wp:positionV>
            <wp:extent cx="381000" cy="254000"/><wp:wrapSquare wrapText="right"/>
            <wp:docPr id="7" name="Key"/>{graphic}
          </wp:anchor></w:drawing><w:t>Key</w:t></w:r></w:p>
        <w:tbl><w:tblGrid><w:gridCol w:w="800"/><w:gridCol w:w="1600"/></w:tblGrid>
          <w:tr><w:trPr><w:tblHeader/></w:trPr>
            <w:tc><w:p><w:r><w:t>ID</w:t></w:r></w:p></w:tc>
            <w:tc><w:p><w:r><w:t>Label</w:t></w:r></w:p></w:tc></w:tr>"#
    );
    for id in 1..=101 {
        write!(
            body,
            "<w:tr><w:tc><w:p><w:r><w:t>{id}</w:t></w:r></w:p></w:tc>\
             <w:tc><w:p><w:r><w:t>Row {id}</w:t></w:r></w:p></w:tc></w:tr>"
        )
        .expect("write table row");
    }
    write!(
        body,
        r#"</w:tbl><w:p><w:r><w:t>A</w:t><w:drawing xmlns:wp="{wp}">
          <wp:inline><wp:extent cx="381000" cy="266700"/>
            <wp:docPr id="8" name="Result"/>{graphic}
          </wp:inline></w:drawing><w:t>B</w:t></w:r></w:p><w:sectPr/>"#
    )
    .expect("write inline figure");

    let types = support::content_types().replace(
        "</Types>",
        r#"<Default Extension="gif" ContentType="image/gif"/></Types>"#,
    );
    let rels = support::document_rels().replace(
        "</Relationships>",
        r#"<Relationship Id="rId3" Target="media/key.gif"
           Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image"/>
           </Relationships>"#,
    );
    let pixel = b"GIF89a\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff\
                  ,\0\0\0\0\x01\0\x01\0\0\x02\x02D\x01\0;";
    support::package_with_parts(
        &body,
        &[
            ("[Content_Types].xml", types.as_bytes()),
            ("word/_rels/document.xml.rels", rels.as_bytes()),
            ("word/media/key.gif", pixel),
        ],
    )
}

fn paginate(doc: &FlowDocument) -> Result<FlowLayout, FlowError> {
    // Six 210-twip lines per page, including the table header.
    let section = Section::new(
        PaperSize::Custom {
            width_twips: 2600,
            height_twips: 1460,
        },
        Orientation::Landscape,
    )
    .with_margins(Margins::all(100))
    .with_header_footer_distances(0, 0)
    .with_header_footer_heights(0, 0);
    doc.layout(
        &section,
        &FontMetricsTable::synthetic(),
        &LayoutConfig::default(),
    )
}

fn assert_inline_figure(fragments: &[Fragment], top: i32) {
    let [Fragment::Text { block: 2, line: a }, Fragment::Image { block: 2, image }, Fragment::Text { block: 2, line: b }] =
        fragments
    else {
        panic!("expected the inline figure between A and B");
    };
    assert_eq!((a.text.as_str(), b.text.as_str()), ("A", "B"));
    assert_eq!((image.id, image.offset, image.wrap), (8, 1, None));
    assert_eq!((image.rect.x_twips, image.rect.width_twips), (205, 600));
    assert_eq!((a.rect.x_twips, b.rect.x_twips), (100, 805));
    for rect in [a.rect, image.rect, b.rect] {
        assert_eq!((rect.y_twips, rect.height_twips), (top, 420));
    }
}

fn assert_split_table(after: &FlowLayout) {
    let [Fragment::Image { block: 0, image }, Fragment::Text { block: 0, line }, ..] =
        after.pages[0].fragments.as_slice()
    else {
        panic!("missing floating key or its label");
    };
    assert_eq!((image.id, image.wrap), (7, Some(Wrap::Square)));
    assert_eq!((image.rect.x_twips, image.rect.y_twips), (100, 100));
    assert_eq!(
        (image.rect.width_twips, image.rect.height_twips),
        (600, 400)
    );
    assert_eq!(line.text, "Key");
    assert_eq!((line.rect.x_twips, line.rect.y_twips), (730, 100));

    let mut next_id = 1;
    for (page, sheet) in after.pages[..21].iter().enumerate() {
        let (rows, top, count) = match page {
            0 => (&sheet.fragments[2..], 520, 4),
            20 => (&sheet.fragments[..], 100, 5),
            _ => (&sheet.fragments[..], 100, 6),
        };
        assert_eq!(rows.len(), count, "page {page}");
        for (slot, fragment) in rows.iter().enumerate() {
            let Fragment::Row(row) = fragment else {
                panic!("unexpected figure or text on page {page} at slot {slot}");
            };
            assert_eq!(row.block, 1);
            assert_eq!(row.rect.y_twips, top + 210 * slot as i32);
            assert_eq!(row.rect.height_twips, 210);
            assert_eq!(row.repeated, page > 0 && slot == 0);
            assert_eq!(row.continues, (page, slot) == (0, 3));
            assert_eq!(row.continued, (page, slot) == (1, 1));
            let [id, label] = row.cells.as_slice() else {
                panic!("expected two columns");
            };
            assert_eq!((id.rect.x_twips, id.rect.width_twips), (100, 800));
            assert_eq!((label.rect.x_twips, label.rect.width_twips), (900, 1600));
            assert_eq!(label.lines.len(), 1);
            if slot == 0 {
                assert_eq!(row.row, 0);
                assert_eq!(id.lines[0].text, "ID");
                assert_eq!(label.lines[0].text, "Label");
            } else if row.continued {
                assert_eq!(row.row, 3);
                assert!(id.lines.is_empty());
                assert_eq!(label.lines[0].text, "Extra");
            } else {
                assert_eq!(row.row, next_id);
                assert_eq!(id.lines.len(), 1);
                assert_eq!(id.lines[0].text, next_id.to_string());
                assert_eq!(label.lines[0].text, format!("Row {next_id}"));
                next_id += 1;
            }
        }
    }
    assert_eq!(next_id, 102);
}

#[test]
fn splitting_row_three_pushes_the_inline_figure_onto_its_own_page() -> Result<(), FlowError> {
    let input = illustrated_table();
    let mut doc = FlowDocument::open(&input)?;
    let before = paginate(&doc)?;
    // Three data rows below the key, nineteen pages of five, then three
    // more rows leave exactly 420 twips for the inline figure.
    assert_eq!(before.pages.len(), 21);
    assert_inline_figure(&before.pages[20].fragments[4..], 940);
    assert_eq!(doc.save()?, input);

    doc.set_cell_text(1, 3, 1, "Row 3\nExtra")?;
    let after = paginate(&doc)?;
    assert_eq!(after.pages.len(), 22);
    assert_split_table(&after);
    assert_inline_figure(&after.pages[21].fragments, 100);

    let saved = doc.save()?;
    let mut reopened = FlowDocument::open(&saved)?;
    assert_eq!(reopened.table(1)?.rows.len(), 102);
    assert_eq!(paginate(&reopened)?, after);
    let parts = support::unzip(&saved);
    let original = support::unzip(&input);
    for name in ["word/media/key.gif", "word/_rels/document.xml.rels"] {
        assert_eq!(parts[name], original[name]);
    }
    reopened.set_cell_text(1, 3, 1, "Row 3")?;
    assert_eq!(paginate(&reopened)?, before);
    Ok(())
}

#[test]
fn moving_the_float_one_twip_keeps_the_header_with_the_first_row() -> Result<(), FlowError> {
    let mut doc = FlowDocument::open(&illustrated_table())?;
    // At a 420-twip offset the float and clearance leave exactly two lines.
    doc.set_anchor_offset(7, 0, 420 * 635)?;
    let exact = paginate(&doc)?;
    let [Fragment::Image { .. }, Fragment::Text { .. }, Fragment::Row(header), Fragment::Row(first)] =
        exact.pages[0].fragments.as_slice()
    else {
        panic!("header and first row should fit below the key");
    };
    assert_eq!((header.row, header.rect.y_twips), (0, 940));
    assert_eq!((first.row, first.rect.y_twips), (1, 1150));

    doc.set_anchor_offset(7, 0, 421 * 635)?;
    let reopened = FlowDocument::open(&doc.save()?)?;
    let shifted = paginate(&reopened)?;
    let [Fragment::Image { image, .. }, Fragment::Text { line, .. }] =
        shifted.pages[0].fragments.as_slice()
    else {
        panic!("a lone header must not remain under the key");
    };
    assert_eq!(image.rect.y_twips, 521);
    assert_eq!((line.rect.x_twips, line.rect.y_twips), (100, 100));
    let [Fragment::Row(header), Fragment::Row(first), ..] = shifted.pages[1].fragments.as_slice()
    else {
        panic!("expected the table to start on the second page");
    };
    assert_eq!(
        (header.row, header.rect.y_twips, header.repeated),
        (0, 100, false)
    );
    assert_eq!((first.row, first.rect.y_twips), (1, 310));
    Ok(())
}
