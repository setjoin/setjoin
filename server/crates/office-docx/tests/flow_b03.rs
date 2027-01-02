//! Synthetic contract layout and independent package handoff.
mod support;

use setjoin_office_docx::flow::*;
use setjoin_office_docx::pagination::{
    FontMetricsTable, LayoutConfig, Margins, Orientation, PaperSize, Rect, Section,
};
use std::io::{Cursor, Write};
use zip::{write::SimpleFileOptions, DateTime, ZipWriter};

const HEAD: &str = "<w:tblHeader/>";
const KEEP: &str = "<w:cantSplit/>";
const START: &str = r#"<w:vMerge w:val="restart"/>"#;
const CONT: &str = "<w:vMerge/>";
const SQUARE: &str = r#"<wp:wrapSquare wrapText="bothSides"/>"#;
const PROP: &str = r#"<wp:docPr id="7" name="Logo" descr="A &amp; B" title="Seal"/>"#;
const REL: &str = r#"<Relationship Id="pic" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/logo.png"/>"#;

fn doc(body: &str) -> String {
    support::wrap_document(body).replace("<w:body>",r#"<w:body xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">"#)
}

fn fixture(body: &str) -> FlowDocument {
    FlowDocument::from_xml(&doc(body)).expect("synthetic document")
}

fn package(body: &str, rel: &str) -> Vec<u8> {
    let mut parts = support::base_parts();
    parts[0].1 = support::content_types()
        .replace(
            "</Types>",
            r#"<Default Extension="png" ContentType="image/png"/></Types>"#,
        )
        .into_bytes();
    parts[2].1 = support::document_rels()
        .replace("</Relationships>", &format!("{rel}</Relationships>"))
        .into_bytes();
    parts.push(("word/document.xml".into(), doc(body).into_bytes()));
    parts.push((
        "word/media/logo.png".into(),
        vec![
            137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1,
            8, 4, 0, 0, 0, 181, 28, 12, 2, 0, 0, 0, 11, 73, 68, 65, 84, 120, 218, 99, 100, 248, 15,
            0, 1, 5, 1, 1, 39, 24, 227, 102, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
        ],
    ));
    let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default().last_modified_time(
        DateTime::from_date_and_time(2024, 6, 15, 12, 0, 0).expect("historical"),
    );
    for (name, bytes) in parts {
        archive.start_file(name, opts).expect("start");
        archive.write_all(&bytes).expect("write");
    }
    archive.finish().expect("docx").into_inner()
}

fn picture(wrap: &str) -> String {
    let graphic = r#"<a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic><pic:nvPicPr><pic:cNvPr id="0" name="logo.png"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:embed="pic"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="381000" cy="266700"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic>"#;
    let extent = r#"<wp:extent cx="381000" cy="266700"/>"#;
    if wrap.is_empty() {
        return format!("<w:drawing><wp:inline>{extent}{PROP}{graphic}</wp:inline></w:drawing>");
    }
    format!(
        r#"<w:drawing><wp:anchor simplePos="0" relativeHeight="9" behindDoc="0" locked="0" layoutInCell="1" allowOverlap="1"><wp:simplePos x="0" y="0"/><wp:positionH relativeFrom="column"><wp:posOffset>0</wp:posOffset></wp:positionH><wp:positionV relativeFrom="paragraph"><wp:posOffset>0</wp:posOffset></wp:positionV>{extent}{wrap}{PROP}{graphic}</wp:anchor></w:drawing>"#
    )
}

fn paragraph(wrap: &str, text: &str) -> String {
    format!("<w:p><w:r>{}<w:t>{text}</w:t></w:r></w:p>", picture(wrap))
}

fn cell(span: usize, merge: &str, text: &str) -> String {
    format!(
        r#"<w:tc><w:tcPr><w:gridSpan w:val="{span}"/>{merge}</w:tcPr><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:tc>"#
    )
}

fn row(flags: &str, text: &str) -> String {
    format!("<w:tr><w:trPr>{flags}</w:trPr>{}</w:tr>", cell(3, "", text))
}

fn merged(merge: &str, value: &str) -> String {
    format!(
        "<w:tr>{}{}</w:tr>",
        cell(2, merge, if merge == START { "group" } else { "" }),
        cell(1, "", value)
    )
}

fn table(rows: &str) -> String {
    format!(
        r#"<w:tbl><w:tblPr><w:tblW w:w="2400" w:type="dxa"/></w:tblPr><w:tblGrid><w:gridCol w:w="600"/><w:gridCol w:w="600"/><w:gridCol w:w="1200"/></w:tblGrid>{rows}</w:tbl>"#
    )
}

fn section(lines: i32) -> Section {
    Section::new(
        PaperSize::Custom {
            width_twips: 2600,
            height_twips: lines * 210 + 400,
        },
        Orientation::Landscape,
    )
    .with_margins(Margins::all(100))
    .with_header_footer_distances(100, 100)
    .with_header_footer_heights(100, 100)
}

fn inside(inner: Rect, outer: Rect) {
    assert!(inner.x_twips >= outer.x_twips && inner.y_twips >= outer.y_twips);
    assert!(inner.width_twips >= 0 && inner.height_twips > 0);
    assert!(inner.x_twips + inner.width_twips <= outer.x_twips + outer.width_twips);
    assert!(inner.y_twips + inner.height_twips <= outer.y_twips + outer.height_twips);
}

fn layout(doc: &FlowDocument, lines: i32) -> FlowLayout {
    let l = doc
        .layout(
            &section(lines),
            &FontMetricsTable::synthetic(),
            &LayoutConfig::default(),
        )
        .expect("layout");
    for page in &l.pages {
        assert!(!page.fragments.is_empty());
        for f in &page.fragments {
            match f {
                Fragment::Text { line, .. } => inside(line.rect, l.body),
                Fragment::Image { image, .. } => inside(image.rect, l.body),
                Fragment::Row(row) => {
                    inside(row.rect, l.body);
                    let mut x = l.body.x_twips;
                    for c in &row.cells {
                        assert_eq!(c.rect.x_twips, x);
                        inside(c.rect, row.rect);
                        x += c.rect.width_twips;
                        for line in &c.lines {
                            inside(line.rect, c.rect);
                        }
                    }
                    assert_eq!(x, l.body.x_twips + l.body.width_twips);
                }
            }
        }
    }
    l
}

fn rows(page: &FlowPage) -> Vec<&RowFragment> {
    page.fragments
        .iter()
        .filter_map(|f| {
            if let Fragment::Row(r) = f {
                Some(r)
            } else {
                None
            }
        })
        .collect()
}

fn images(l: &FlowLayout) -> Vec<(usize, &PlacedImage)> {
    l.pages
        .iter()
        .enumerate()
        .flat_map(|(page, p)| {
            p.fragments.iter().filter_map(move |f| {
                if let Fragment::Image { image, .. } = f {
                    Some((page, image))
                } else {
                    None
                }
            })
        })
        .collect()
}

fn lines(page: &FlowPage) -> Vec<&TextBox> {
    page.fragments
        .iter()
        .filter_map(|f| {
            if let Fragment::Text { line, .. } = f {
                Some(line)
            } else {
                None
            }
        })
        .collect()
}

#[test]
fn boundary_two_rows_shift_anchor_and_reopen_editable_package() {
    let t = table(
        &(row(HEAD, "Header")
            + &row("", "A")
            + &row("", "B")
            + &merged(START, "C")
            + &merged(CONT, "D")),
    );
    let body = format!(
        "{t}{}<w:p><w:r><w:t>End</w:t></w:r></w:p><w:sectPr/>",
        paragraph(SQUARE, "Terms")
    );
    let input = package(&body, REL);
    assert!(!setjoin_office_docx::Document::open(&input)
        .expect("B01")
        .is_editable());
    let mut d = FlowDocument::open(&input).expect("B03");
    assert_eq!(d.save().expect("unchanged"), input);
    let before = layout(&d, 5);
    assert_eq!(images(&before)[0].0, 1);
    d.insert_row(0, 4, &["", "", "X"]).expect("extend merge");
    d.insert_row(0, 5, &["", "", "Y"]).expect("second row");
    d.set_anchor_offset(7, 63500, 63500).expect("shift");
    let after = layout(&d, 5);
    assert_eq!(after.pages.len(), 3);
    assert_eq!(images(&after).len(), 1);
    assert_eq!(images(&after)[0].0, 2);
    assert_eq!(images(&after)[0].1.rect.x_twips, 200);
    assert_eq!(images(&after)[0].1.rect.y_twips, 300);
    assert_eq!(rows(&after.pages[0]).len(), 5);
    let second = rows(&after.pages[1]);
    assert!(second[0].repeated);
    assert_eq!(second[0].cells[0].lines[0].text, "Header");
    assert_eq!(second[0].rect.y_twips, after.body.y_twips);
    assert_eq!(second[1].cells[0].merge, Some(VerticalMerge::Continue));
    assert_eq!(second[1].cells[0].span, 2);
    assert_eq!(second[1].cells[1].lines[0].text, "Y");
    assert_eq!(second[2].cells[1].lines[0].text, "D");
    assert!(matches!(
        &after.pages[2].fragments[..],
        [
            Fragment::Image { block: 1, .. },
            Fragment::Text { block: 1, .. },
            Fragment::Text { block: 2, .. }
        ]
    ));
    assert_eq!(lines(&after.pages[2])[0].text, "Terms");
    assert_eq!(lines(&after.pages[2])[1].text, "End");
    let saved = d.save().expect("copy");
    assert_eq!(saved, d.save().expect("deterministic"));
    let parts = support::unzip(&saved);
    for (name, data) in support::unzip(&input) {
        if name != "word/document.xml" {
            assert_eq!(parts[&name], data);
        }
    }
    let mut reopened = FlowDocument::open(&saved).expect("reopen");
    assert_eq!(layout(&reopened, 5), after);
    let i = reopened.image(7).expect("drawing");
    assert_eq!(
        (&*i.name, i.descr.as_deref(), i.title.as_deref()),
        ("Logo", Some("A & B"), Some("Seal"))
    );
    let anchor = i.anchor.as_ref().expect("float");
    assert_eq!(
        (anchor.wrap, anchor.x_emu, anchor.y_emu),
        (Wrap::Square, 63500, 63500)
    );
    assert_eq!(
        reopened.table(0).expect("table").rows[3].cells[0].merge,
        Some(VerticalMerge::Restart)
    );
    reopened
        .set_cell_text(0, 3, 0, "revised")
        .expect("edit again");
    reopened
        .set_alt_text(7, "new <alt>", "'title'")
        .expect("alt");
    let again = FlowDocument::open(&reopened.save().expect("second copy")).expect("handoff");
    assert_eq!(
        again.image(7).expect("alt").descr.as_deref(),
        Some("new <alt>")
    );
    assert_eq!(
        again.table(0).expect("table").rows[3].cells[0].paragraphs[0].runs[0].text,
        "revised"
    );
}

#[test]
fn inserted_row_moves_the_float_with_its_page_break_paragraph() -> Result<(), FlowError> {
    let grid = table(&(row(HEAD, "H") + &row("", "A") + &row("", "B") + &row("", "C")));
    for forced in [false, true] {
        let mut anchor = paragraph(SQUARE, "Key");
        if forced {
            anchor = anchor.replacen("<w:p>", "<w:p><w:pPr><w:pageBreakBefore/></w:pPr>", 1);
        }
        let input = package(&format!("{grid}{anchor}"), REL);
        let mut doc = FlowDocument::open(&input)?;
        let before = layout(&doc, 4);
        assert_eq!(before.pages.len(), 2);
        assert_eq!(images(&before)[0].0, 1);

        doc.insert_row(0, 3, &["X", "", ""])?;
        let after = layout(&doc, 4);
        let reopened = FlowDocument::open(&doc.save()?)?;
        assert_eq!(reopened.xml().matches(HEAD).count(), 1);
        assert_eq!(reopened.xml().matches("<wp:anchor ").count(), 1);
        assert_eq!(layout(&reopened, 4), after);
        // The repeated header and C leave exactly enough room for the
        // 420-twip float. Only pageBreakBefore should move it again.
        let page = if forced { 2 } else { 1 };
        assert_eq!(after.pages.len(), page + 1);
        let second = rows(&after.pages[1]);
        assert_eq!(second.len(), 2);
        assert_eq!((second[0].row, second[0].repeated), (0, true));
        assert_eq!((second[1].row, second[1].repeated), (4, false));
        assert_eq!(second[1].cells[0].lines[0].text, "C");
        assert_eq!(images(&after).len(), 1);
        let [.., Fragment::Image { block: 1, image }, Fragment::Text { block: 1, line }] =
            after.pages[page].fragments.as_slice()
        else {
            return Err(FlowError::Invalid("expected float and anchor together"));
        };
        assert_eq!((image.id, image.wrap), (7, Some(Wrap::Square)));
        assert_eq!(image.offset, 0);
        let top = after.body.y_twips + if forced { 0 } else { 420 };
        assert_eq!(image.rect.y_twips, top);
        assert_eq!(image.rect.height_twips, 420);
        assert_eq!(line.rect.y_twips, image.rect.y_twips);
        assert_eq!(line.text, "Key");
    }
    Ok(())
}

#[test]
fn invalid_grid_edits_preserve_package_bytes_and_layout() -> Result<(), FlowError> {
    let grid = table(&(row(HEAD, "H") + &merged(START, "A") + &merged(CONT, "B")));
    let body = grid + &paragraph(SQUARE, "Key");
    let input = package(&body, REL);
    let mut doc = FlowDocument::open(&input)?;
    let before = layout(&doc, 4);
    assert!(matches!(
        doc.insert_row(0, 2, &["", "X"]),
        Err(FlowError::Invalid("row index or width"))
    ));
    assert_eq!(doc.save()?, input);
    assert!(matches!(
        doc.insert_row(0, 2, &["", "lost", "X"]),
        Err(FlowError::Invalid("covered cell value"))
    ));
    assert_eq!(doc.save()?, input);
    assert_eq!(layout(&doc, 4), before);

    let malformed = body.replace(r#"w:gridSpan w:val="3""#, r#"w:gridSpan w:val="2""#);
    assert!(matches!(
        FlowDocument::open(&package(&malformed, REL)),
        Err(FlowError::Invalid("incomplete grid"))
    ));
    Ok(())
}

#[test]
fn prefix_headers_only_when_there_is_overflow() {
    let mut d = fixture(&table(
        &(row(HEAD, "A") + &row(HEAD, "B") + &row("", "C") + &row("", "D")),
    ));
    assert_eq!(layout(&d, 4).pages.len(), 1);
    d.insert_row(0, 4, &["1", "2", "3"]).expect("append");
    let l = layout(&d, 4);
    let page = rows(&l.pages[1]);
    assert_eq!(
        page.iter().map(|r| (r.row, r.repeated)).collect::<Vec<_>>(),
        [(0, true), (1, true), (4, false)]
    );
    d.delete_row(0, 4).expect("restore");
    assert_eq!(layout(&d, 4).pages.len(), 1);
    let late =
        table(&(row(r#"<w:tblHeader w:val="0"/>"#, "x") + &row(HEAD, "late") + &row("", "alone")));
    let l = layout(&fixture(&late), 2);
    assert_eq!(rows(&l.pages[1]).len(), 1);
    assert!(!rows(&l.pages[1])[0].repeated);
    let only = fixture(&table(&row(HEAD, "a").repeat(3)));
    assert_eq!(layout(&only, 2).pages.len(), 2);
}

#[test]
fn split_kept_and_oversized_rows_preserve_every_line_once() {
    let text = "a</w:t><w:br/><w:t>b</w:t><w:br/><w:t>c";
    for flags in [KEEP, ""] {
        let t = table(&(row(HEAD, "A") + &row("", "B") + &row(flags, text)));
        let l = layout(&fixture(&t), 4);
        let first = rows(&l.pages[0]);
        let second = rows(&l.pages[1]);
        assert_eq!(first.len(), if flags == KEEP { 2 } else { 3 });
        assert!(second[0].repeated);
        assert_eq!(second[1].continued, flags.is_empty());
        assert_eq!(
            second[1].cells[0].lines.len(),
            if flags == KEEP { 3 } else { 1 }
        );
    }
    let mut d = fixture(&table(&(row(HEAD, "H") + &row(KEEP, "base"))));
    d.set_cell_text(0, 1, 0, "0\n1\n2\n3\n4\n5\n6\n7")
        .expect("long");
    let l = layout(&d, 4);
    assert_eq!(l.pages.len(), 3);
    let mut actual = Vec::new();
    for (index, page) in l.pages.iter().enumerate() {
        let r = rows(page);
        assert_eq!(r[0].repeated, index > 0);
        assert_eq!((r[1].continued, r[1].continues), (index > 0, index < 2));
        actual.extend(r[1].cells[0].lines.iter().map(|s| s.text.as_str()));
    }
    assert_eq!(actual, ["0", "1", "2", "3", "4", "5", "6", "7"]);
    let height = table(&row(r#"<w:cantSplit/><w:trHeight w:val="1900"/>"#, "tall"));
    let l = layout(&fixture(&height), 3);
    assert_eq!(
        l.pages
            .iter()
            .map(|p| rows(p)[0].rect.height_twips)
            .sum::<i32>(),
        1900
    );
    let impossible = table(&(row(HEAD, "h") + &row("", "data")));
    let l = layout(&fixture(&impossible), 1);
    assert_eq!(l.pages.len(), 2);
    assert_eq!(rows(&l.pages[1])[0].row, 1);
}

#[test]
fn promoting_an_inserted_continuation_keeps_only_the_label() -> Result<(), FlowError> {
    let grid = table(&(merged(START, "a") + &merged(CONT, "b")));
    let mut doc = FlowDocument::open(&package(&grid, REL))?;
    doc.insert_row(0, 1, &["", "", "new"])?;
    let mut inserted = FlowDocument::open(&doc.save()?)?;
    inserted.delete_row(0, 0)?;
    let reopened = FlowDocument::open(&inserted.save()?)?;
    let label = &reopened.table(0)?.rows[0].cells[0];
    assert_eq!(label.merge, Some(VerticalMerge::Restart));
    assert_eq!(label.paragraphs.len(), 1);
    assert_eq!(label.paragraphs[0].runs[0].text, "group");
    Ok(())
}

#[test]
fn moving_cell_paragraphs_cannot_drop_inherited_space_preservation() -> Result<(), FlowError> {
    let start = merged(START, "A")
        .replacen("<w:tc>", "<w:tc xml:space='preserve'>", 1)
        .replace("group", " group ");
    let input = support::package_with_body(&table(&(start + &merged(CONT, "B"))));
    let mut doc = FlowDocument::open(&input)?;
    assert!(matches!(
        doc.delete_row(0, 0),
        Err(FlowError::Invalid("row promotion would change XML scope"))
    ));
    assert_eq!(doc.save()?, input);

    let lower = row("", " label ").replace("<w:tr>", "<w:tr xml:space='preserve'>");
    let input = support::package_with_body(&table(&(row("", "top") + &lower)));
    let mut doc = FlowDocument::open(&input)?;
    assert!(matches!(
        doc.merge_vertical(0, 0..2, 0),
        Err(FlowError::Invalid(_))
    ));
    assert_eq!(doc.save()?, input);
    Ok(())
}

#[test]
fn grid_edits_reject_data_loss_and_promote_restart() {
    let mut d = fixture(&table(
        &(merged(START, "a") + &merged(CONT, "b") + &merged(CONT, "c")),
    ));
    let old = d.xml().to_owned();
    assert!(d.insert_row(0, 1, &["lost", "", "d"]).is_err());
    assert!(d.set_cell_text(0, 1, 0, "covered").is_err());
    assert!(d.insert_row(0, 99, &[]).is_err());
    assert!(d.insert_row(0, 3, &["x", "y", "\0"]).is_err());
    assert!(d.split_cell(0, 0, 0).is_err());
    assert!(d.merge_cells(0, 0, 0..2).is_err());
    assert!(d.insert_paragraph(0, &"x".repeat(1_048_577)).is_err());
    assert!(d.save().is_err());
    assert_eq!(d.xml(), old);
    d.delete_row(0, 0).expect("promote");
    let t = d.table(0).expect("table");
    assert_eq!(t.rows[0].cells[0].paragraphs[0].runs[0].text, "group");
    assert_eq!(t.rows[0].cells[0].merge, Some(VerticalMerge::Restart));
    assert_eq!(t.rows[1].cells[0].merge, Some(VerticalMerge::Continue));
    d.insert_row(0, 2, &["x", "y", "z"]).expect("new row");
    d.merge_cells(0, 2, 0..2).expect("horizontal merge");
    assert_eq!(d.table(0).expect("table").rows[2].cells[0].span, 2);
    d.split_cell(0, 2, 0).expect("restore grid");
    let t = d.table(0).expect("table");
    assert_eq!(t.rows[2].cells.len(), 3);
    assert_eq!(t.rows[2].cells[0].paragraphs[1].runs[0].text, "y");
    d.delete_row(0, 1).expect("delete");
    d.delete_row(0, 1).expect("delete");
    assert!(d.delete_row(0, 0).is_err());
    assert!(d.delete_paragraph(0).is_err());
    assert!(d.table(1).is_err());
    assert!(d.image(13).is_err());
}

#[test]
fn tight_wrap_leaves_full_width_below_a_partial_height_polygon() {
    let wrap = r#"<wp:wrapTight wrapText="bothSides"><wp:wrapPolygon edited="1">
        <wp:start x="0" y="0"/><wp:lineTo x="21600" y="0"/>
        <wp:lineTo x="21600" y="10000"/><wp:lineTo x="0" y="10000"/>
        <wp:lineTo x="0" y="0"/></wp:wrapPolygon></wp:wrapTight>"#;
    // At 10 pt each A is 100 twips wide and each line is 200 twips high.
    let body = paragraph(wrap, &"A".repeat(36))
        .replace("<w:r>", r#"<w:r><w:rPr><w:sz w:val="20"/></w:rPr>"#);
    let mut d = fixture(&body);
    d.set_anchor_offset(7, 600 * 635, 0).expect("inset image");
    let l = layout(&d, 4);
    let text = lines(&l.pages[0]);
    assert_eq!(text[0].rect.x_twips, 1300);
    assert_eq!(text[1].rect.x_twips, l.body.x_twips);
    assert_eq!(text[1].rect.width_twips, l.body.width_twips);
    assert_eq!(text.len(), 2);
}

#[test]
fn wrap_modes_reserve_dynamic_width_and_keep_layer_and_outline() {
    let words = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijABCDEFGHIJKLMNO";
    let mut d = fixture(&paragraph(SQUARE, words));
    let l = layout(&d, 5);
    let text = lines(&l.pages[0]);
    assert_eq!(text[0].rect.x_twips, 700);
    assert_eq!(text[1].rect.x_twips, 700);
    assert_eq!(text[2].rect.x_twips, 100);
    assert_eq!(
        text.iter().map(|s| s.text.as_str()).collect::<String>(),
        words
    );
    d.set_wrap(7, Wrap::TopAndBottom, false).expect("above");
    let l = layout(&d, 5);
    assert_eq!(lines(&l.pages[0])[0].rect.y_twips, 620);
    for behind in [true, false] {
        d.set_wrap(7, Wrap::None, behind).expect("layer");
        let l = layout(&d, 5);
        assert_eq!(lines(&l.pages[0])[0].rect.y_twips, 200);
        assert_eq!(lines(&l.pages[0])[0].rect.x_twips, 100);
        let i = images(&l)[0].1;
        assert_eq!(
            (i.wrap, i.behind_doc, i.relative_height),
            (Some(Wrap::None), behind, 9)
        );
    }
    d.set_wrap(7, Wrap::Tight, false).expect("tight");
    let l = layout(&d, 5);
    assert_eq!(lines(&l.pages[0])[0].rect.x_twips, 700);
    let tight = d.xml().replace(r#"x="21600""#, r#"x="10800""#);
    let d2 = FlowDocument::from_xml(&tight).expect("contour");
    let contour = layout(&d2, 5);
    assert_eq!(lines(&contour.pages[0])[0].rect.x_twips, 400);
    d.set_wrap(7, Wrap::Square, false).expect("restore");
    d.set_anchor_offset(7, i32::MAX, i32::MIN)
        .expect("clamp visually");
    let l = layout(&d, 5);
    assert_eq!(images(&l)[0].1.rect.x_twips, 1900);
    assert_eq!(lines(&l.pages[0])[0].rect.x_twips, 100);
    let i = d
        .image(7)
        .expect("picture")
        .anchor
        .as_ref()
        .expect("anchor");
    assert_eq!((i.x_emu, i.y_emu), (i32::MAX, i32::MIN));
}

#[test]
fn inline_images_take_run_space_and_move_with_surrounding_paragraphs() {
    let body = format!(
        "<w:p><w:r><w:t>AB</w:t>{}<w:t>CD</w:t></w:r></w:p><w:p/><w:sectPr/>",
        picture("")
    );
    let mut d = fixture(&body);
    let l = layout(&d, 3);
    assert!(matches!(
        &l.pages[0].fragments[..],
        [
            Fragment::Text { .. },
            Fragment::Image { .. },
            Fragment::Text { .. },
            Fragment::Text { .. }
        ]
    ));
    let image = images(&l)[0].1;
    assert_eq!(
        (
            image.offset,
            image.wrap,
            image.rect.x_twips,
            image.rect.height_twips
        ),
        (2, None, 310, 420)
    );
    assert_eq!(lines(&l.pages[0])[1].rect.x_twips, 910);
    assert!(d.set_anchor_offset(7, 0, 0).is_err());
    assert!(d.set_wrap(7, Wrap::Square, false).is_err());
    assert!(d.delete_paragraph(0).is_err());
    d.insert_paragraph(0, "A\nB").expect("before");
    d.insert_paragraph(3, "C").expect("after");
    assert_eq!(images(&layout(&d, 3))[0].0, 1);
    d.delete_paragraph(3).expect("remove");
    d.delete_paragraph(0).expect("undo");
    assert_eq!(layout(&d, 3), l);
    d.move_image(7, 1).expect("empty paragraph");
    assert_eq!(d.paragraph(1).expect("p").images.len(), 1);
    d.move_image(7, 0).expect("existing paragraph");
    assert_eq!(d.image(7).expect("moved").offset, 4);
    let copy = FlowDocument::from_xml(d.xml()).expect("reopen");
    assert_eq!(images(&layout(&copy, 3)).len(), 1);
}

#[test]
fn moving_a_picture_cannot_rebind_its_transform() -> Result<(), FlowError> {
    let drawing = "http://schemas.openxmlformats.org/drawingml/2006/main";
    let source = paragraph(SQUARE, "A")
        .replace("<w:r>", &format!("<w:r xmlns:x='{drawing}'>"))
        .replace("a:xfrm", "x:xfrm");
    let body = format!("{source}<w:p xmlns:x='urn:other'/><w:p xmlns:x='{drawing}'/>");
    let original = package(&body, REL);
    let mut document = FlowDocument::open(&original)?;
    assert!(matches!(
        document.move_image(7, 1),
        Err(FlowError::Invalid("drawing move would change XML scope"))
    ));
    assert_eq!(document.xml(), doc(&body));
    assert_eq!(document.save()?, original);
    document.move_image(7, 2)?;
    let reopened = FlowDocument::open(&document.save()?)?;
    assert_eq!(reopened.paragraph(2)?.images[0].id, 7);
    Ok(())
}

#[test]
fn mixed_drawing_run_respects_source_order_even_with_shared_offset() {
    let floating = picture("<wp:wrapNone/>");
    let inline = picture("").replace("id=\"7\"", "id=\"8\"");
    let body = format!("<w:p><w:r><w:t>A</w:t>{floating}{inline}<w:t>B</w:t></w:r></w:p>");
    let mut d = fixture(&body);
    let l = layout(&d, 4);
    assert!(
        matches!(&l.pages[0].fragments[..],[Fragment::Text{..},Fragment::Image{image:a,..},Fragment::Image{image:b,..},Fragment::Text{..}] if a.id==7 && b.id==8)
    );
    d.move_image(7, 0).expect("move behind last character");
    let l = layout(&d, 4);
    assert!(
        matches!(&l.pages[0].fragments[..],[Fragment::Text{..},Fragment::Image{image:a,..},Fragment::Text{..},Fragment::Image{image:b,..}] if a.id==8 && b.id==7)
    );
}

#[test]
fn anchor_reflow_clears_tables_and_preserves_optional_properties() {
    let anchor = paragraph(
        r#"<wp:wrapSquare wrapText="right" distL="6350" distR="6350"/>"#,
        "A",
    )
    .replace(r#" descr="A &amp; B" title="Seal""#, "")
    .replace(r#" behindDoc="0""#, "");
    let t = table(&row("", "base"));
    let mut d = fixture(&format!("{t}{anchor}{t}<w:p/>"));
    d.set_alt_text(7, "签名 & 'A'", "title")
        .expect("create alt attributes");
    d.set_wrap(7, Wrap::Square, false)
        .expect("add missing behindDoc");
    assert_eq!(
        d.image(7).expect("alt").descr.as_deref(),
        Some("签名 & 'A'")
    );
    let base = layout(&d, 4);
    assert_eq!(lines(&base.pages[0])[0].rect.x_twips, 710);
    assert_eq!(rows(&base.pages[0])[1].rect.y_twips, 830);
    d.insert_paragraph(0, "before\nextra").expect("push table");
    d.insert_row(3, 0, &["a", "b", "c"]).expect("after picture");
    assert_eq!(images(&layout(&d, 4))[0].0, 1);
    d.delete_paragraph(0).expect("pull table back");
    d.delete_row(2, 0).expect("remove");
    assert_eq!(layout(&d, 4), base);
    d.move_image(7, 3).expect("move to other side of table");
    let shifted = layout(&d, 4);
    assert_eq!(images(&shifted)[0].0, 1);
    d.delete_paragraph(1).expect("delete old anchor");
    let new = d.paragraph(2).expect("moves with paragraph");
    assert_eq!(new.images[0].id, 7);
    assert!(d.set_alt_text(7, "\n", "").is_err());
}

#[test]
fn splitting_a_span_cannot_discard_cell_metadata() -> Result<(), FlowError> {
    for tag in ["w:tcPr", "w:gridSpan"] {
        let body = table(&row("", "A")).replace(
            &format!("<{tag}"),
            &format!("<{tag} xmlns:x='urn:extra' x:marker='keep'"),
        );
        let input = package(&body, REL);
        let mut doc = FlowDocument::open(&input)?;
        assert!(matches!(
            doc.split_cell(0, 0, 0),
            Err(FlowError::Invalid(_))
        ));
        assert_eq!(doc.save()?, input);
        doc.set_cell_text(0, 0, 0, "B")?;
        let reopened = FlowDocument::open(&doc.save()?)?;
        assert!(reopened.xml().contains("x:marker='keep'"));
    }
    Ok(())
}

#[test]
fn malformed_tables_and_adversarial_sizes_fail_closed() {
    let base = table(&row(HEAD, "x"));
    for body in [
        table(&merged(CONT, "bad")),
        table(&(merged(START, "a") + &merged("<w:vMerge val='restart'/>", "b"))),
        table(&format!(
            "<w:tr>{}{}{}</w:tr>",
            cell(1, "<w:hMerge w:val='restart'/>", "A"),
            cell(1, "<w:hMerge/>", ""),
            cell(1, "", "B"),
        )),
        base.replace(HEAD, "<w:gridBefore w:val='1'/>"),
        base.replace(HEAD, "<w:gridAfter w:val='1'/>"),
        base.replace("<w:tblGrid>", &format!("{}<w:tblGrid>", row("", "early"))),
        base.replace("<w:tblPr>", &format!("{}<w:tblPr>", row("", "early"))),
        base.replace("<w:trPr>", "<w:tc><w:p/></w:tc><w:trPr>")
            .replace("w:val=\"3\"", "w:val=\"2\""),
        base.replace("<w:tcPr>", "<w:p/><w:tcPr>"),
        table(&(merged(START, "a") + &row("", "x").replace("</w:tcPr>", "<w:vMerge/></w:tcPr>"))),
        base.replace(HEAD, "<w:tblHeader w:val=\"maybe\"/>"),
        base.replace(HEAD, "<w:tblHeader val='0'/>"),
        base.replace(HEAD, "<w:cantSplit xmlns:x='urn:other' x:val='off'/>"),
        base.replace(HEAD, "<w:tblHeader><w:val>0</w:val></w:tblHeader>"),
        base.replace(HEAD, "<w:tblHeader/><w:tblHeader/>"),
        base.replace("w:val=\"3\"", "w:val=\"0\""),
        base.replace("w:val=\"3\"", "w:val=\"2\""),
        base.replace("w:val=\"3\"", "w:val=\"18446744073709551615\""),
        base.replace("w:w=\"600\"", "w:w=\"0\""),
        base.replace("w:tblGrid", "w:noGrid"),
        base.replace(HEAD, r#"<w:trHeight w:val="10000001"/>"#),
        base.replace(
            "</w:tblGrid>",
            &format!(
                "{}</w:tblGrid>",
                r#"<w:gridCol w:w="5"/>"#.repeat(MAX_COLUMNS)
            ),
        ),
        table(&row("", "x").repeat(MAX_ROWS + 1)),
        table(""),
        "<w:sectPr/><w:p/>".into(),
        "<w:ins/>".into(),
        "<w:p><w:hyperlink/></w:p>".into(),
        "<w:p><w:r><w:br w:type=\"page\"/></w:r></w:p>".into(),
        "<w:p><w:pPr><w:sectPr/></w:pPr></w:p>".into(),
        "<w:p><w:r><w:t><w:p/></w:t></w:r></w:p>".into(),
        format!("<w:p>{}{}</w:p>", "<w:x>".repeat(70), "</w:x>".repeat(70)),
        format!("<w:p><w:r><w:t>{}</w:t></w:r></w:p>", "x".repeat(1_048_577)),
        "<w:p/>".repeat(32_769),
    ] {
        assert!(
            FlowDocument::from_xml(&doc(&body)).is_err(),
            "{}",
            body.len()
        );
    }
    assert!(FlowDocument::from_xml("<invalid>").is_err());
    assert!(FlowDocument::from_xml("<body/>").is_err());
    assert!(FlowDocument::from_xml(&" ".repeat(8 * 1024 * 1024 + 1)).is_err());
    let excessive = fixture(&table(&row(r#"<w:trHeight w:val="10000000"/>"#, "x")));
    assert!(matches!(
        excessive.layout(
            &section(1),
            &FontMetricsTable::synthetic(),
            &LayoutConfig::default()
        ),
        Err(FlowError::Limit("pages"))
    ));
}

#[test]
fn unsupported_images_and_packages_are_never_partially_opened() {
    let p = paragraph(SQUARE, "text");
    for (from, to) in [
        ("wp:anchor", "wp:unknown"),
        ("381000", "0"),
        ("column", "invalid"),
        ("behindDoc=\"0\"", "behindDoc=\"2\""),
        ("simplePos=\"0\"", "simplePos=\"1\""),
        ("wp:wrapSquare", "wp:wrapThrough"),
        ("bothSides", "side"),
        (SQUARE, ""),
        (SQUARE, "<wp:wrapSquare/><wp:wrapNone/>"),
        ("r:embed", "r:link"),
        ("<wp:posOffset>0", "<wp:posOffset>999999999999999"),
        ("<wp:posOffset>0", "<wp:align/><wp:posOffset>0"),
        ("name=\"Logo\"", ""),
        ("id=\"7\"", "id=\"no\""),
        ("a:blip ", "a:other "),
        (SQUARE, "<wp:wrapTight><wp:wrapPolygon/></wp:wrapTight>"),
    ] {
        assert!(
            FlowDocument::from_xml(&doc(&p.replace(from, to))).is_err(),
            "{from}"
        );
    }
    assert!(FlowDocument::from_xml(&doc(&p.repeat(2))).is_err());
    let many = (0..=MAX_IMAGES)
        .map(|id| p.replace("id=\"7\"", &format!("id=\"{id}\"")))
        .collect::<String>();
    assert!(matches!(
        FlowDocument::from_xml(&doc(&many)),
        Err(FlowError::Limit("images"))
    ));
    for rel in [
        "".into(),
        REL.repeat(2),
        REL.replace("media/logo.png", "styles.xml"),
        REL.replace("media/logo.png", "media/missing.png"),
        REL.replace("Target=", r#"TargetMode="External" Target="#),
    ] {
        assert!(FlowDocument::open(&package(&p, &rel)).is_err());
    }
    assert!(FlowDocument::open(b"bad zip").is_err());
}

#[test]
fn vertical_edits_and_text_with_adjacent_picture_remain_editable() {
    let t = table(&row("", "data").repeat(3));
    let mut d = fixture(&format!(
        "{t}<w:p><w:r><w:t>before</w:t>{}<w:t>after</w:t></w:r></w:p>",
        picture("")
    ));
    assert!(d.merge_vertical(0, 0..1, 0).is_err());
    assert!(d.merge_vertical(0, 0..3, 1).is_err());
    d.merge_vertical(0, 0..2, 0).expect("merge");
    assert_eq!(
        d.table(0).expect("table").rows[0].cells[0].paragraphs.len(),
        2
    );
    assert!(d.merge_vertical(0, 0..2, 0).is_err());
    assert!(d.split_vertical(0, 1, 0).is_err());
    d.split_vertical(0, 0, 0).expect("unmerge");
    assert!(!d.xml().contains("vMerge"));
    d.set_text(1, 0, " 中文 & ").expect("text edit");
    d.set_text(1, 1, "<next>").expect("next");
    assert_eq!(d.image(7).expect("drawing").offset, " 中文 & ".len());
    let xml = d.xml().to_owned();
    assert!(d.set_text(1, 1, "\n").is_err());
    assert!(d.set_text(1, 1, "\0").is_err());
    assert_eq!(d.xml(), xml);
    let reopened = FlowDocument::from_xml(&xml).expect("reopen");
    assert_eq!(
        reopened.paragraph(1).expect("p").text.runs[0].text,
        " 中文 & <next>"
    );
    assert_eq!(layout(&d, 4), layout(&reopened, 4));
}

#[test]
fn narrow_gap_uses_next_clear_line_and_huge_images_are_scaled_in_layout_only() {
    let p = paragraph(SQUARE, "abc").replace("381000", "1504950");
    let d = fixture(&p);
    let l = layout(&d, 4);
    assert_eq!(lines(&l.pages[0])[0].rect.y_twips, 620);
    let tall = paragraph("<wp:wrapTopAndBottom/>", "abc").replace("266700", "4294967295");
    let d = fixture(&tall);
    let l = layout(&d, 4);
    assert_eq!(l.pages.len(), 1);
    assert_eq!(images(&l)[0].1.rect.height_twips, 630);
    assert_eq!(d.image(7).expect("image").height_emu, u32::MAX);
    let page = paragraph(r#"<wp:wrapSquare wrapText="left"/>"#, "text")
        .replace("column", "page")
        .replace("paragraph", "margin");
    let l = layout(&fixture(&page), 4);
    assert_eq!(lines(&l.pages[0])[0].rect.y_twips, 620);
}

#[test]
fn hidden_runs_do_not_shift_picture_offsets_or_source_text_indices() {
    let hidden = "<w:r><w:rPr><w:vanish/></w:rPr><w:t>hidden</w:t><w:tab/><w:br/></w:r>";
    let body = format!(
        "<w:p><w:r><w:t>甲</w:t></w:r>{hidden}<w:r>{}<w:t>end</w:t></w:r></w:p>",
        picture("")
    );
    let input = package(&body, REL);
    let mut doc = FlowDocument::open(&input).expect("picture package");
    let expected = layout(&fixture(&body.replace(hidden, "")), 5);
    assert_eq!(layout(&doc, 5), expected);
    assert_eq!(images(&expected)[0].1.offset, "甲".len());
    doc.set_text(0, 1, "longer hidden text")
        .expect("physical index");
    assert_eq!(layout(&doc, 5), expected);
    doc.set_text(0, 2, "tail").expect("following text");
    let saved = doc.save().expect("save");
    let reopened = FlowDocument::open(&saved).expect("reopen");
    assert!(reopened.xml().contains("longer hidden text"));
    assert!(reopened.xml().contains("tail"));
    assert_eq!(layout(&doc, 5), layout(&reopened, 5));
    let concealed = body.replace(
        "<w:r><w:drawing>",
        "<w:r><w:rPr><w:vanish/></w:rPr><w:drawing>",
    );
    assert!(FlowDocument::open(&package(&concealed, REL)).is_err());
}

#[test]
fn raw_copy_rejects_overlapping_media_entries() -> Result<(), FlowError> {
    use setjoin_office_docx::OpenError;

    let outer = "word/media/outer.png";
    let inner = ("word/media/inner.png".to_owned(), vec![1, 2, 3]);
    let name_len = inner.0.len();
    let mut payload = support::raw_stored_zip(std::slice::from_ref(&inner));
    payload.truncate(30 + name_len + inner.1.len());
    let mut parts = support::base_parts();
    parts.insert(0, (outer.into(), payload));
    parts.push(("word/document.xml".into(), doc("<w:p/>").into_bytes()));
    parts.push(inner);
    let mut bytes = support::raw_stored_zip(&parts);
    assert_eq!(FlowDocument::open(&bytes)?.save()?, bytes);

    // Point the last central record at the identical local record inside
    // the first payload. Both names, sizes and CRCs still match.
    let offset = bytes.len() - 22 - name_len - 4;
    bytes[offset..offset + 4].copy_from_slice(&(30 + outer.len() as u32).to_le_bytes());
    assert!(matches!(
        FlowDocument::open(&bytes),
        Err(FlowError::Open(OpenError::InvalidZip(detail))) if detail == "overlapping entries"
    ));
    Ok(())
}

#[test]
fn media_part_names_cannot_differ_only_by_ascii_case() {
    use setjoin_office_docx::OpenError;

    let bytes = support::package_with_parts(
        "<w:p/>",
        &[("word/media/logo.png", b"a"), ("word/media/Logo.PNG", b"b")],
    );
    assert!(matches!(
        FlowDocument::open(&bytes),
        Err(FlowError::Open(OpenError::DuplicateEntry(_)))
    ));
}

#[test]
fn flow_and_toc_keep_image_and_style_admission_separate() {
    use setjoin_office_docx::{captions::CaptionDocument, toc, Document};

    let engine = toc::Engine::default();
    let image = package(&paragraph(SQUARE, "logo"), REL);
    assert!(FlowDocument::open(&image).is_ok());
    assert!(CaptionDocument::open(&image).is_ok());
    assert!(!Document::open(&image).unwrap().is_editable());
    assert!(matches!(
        engine.inspect(&image),
        Err(toc::Error::ReadOnly(_))
    ));

    // B01 and flow preserve this opaque part. TOC cannot infer heading levels from it.
    let opaque = support::package_with_parts("<w:p/>", &[("word/styles.xml", &[0xff])]);
    assert!(Document::open(&opaque).unwrap().is_editable());
    assert!(FlowDocument::open(&opaque).is_ok());
    assert!(CaptionDocument::open(&opaque).is_ok());
    assert!(matches!(
        engine.inspect(&opaque),
        Err(toc::Error::Invalid { .. })
    ));
}

#[test]
fn shared_settings_check_blocks_edits_across_package_readers() {
    use setjoin_office_docx::{captions::CaptionDocument, exchange, templates, toc, Document};

    let settings = support::settings_xml("<w:writeProtection/>");
    let bytes =
        support::package_with_parts("<w:p/>", &[("word/settings.xml", settings.as_bytes())]);
    assert!(!Document::open(&bytes).unwrap().is_editable());
    assert!(matches!(
        FlowDocument::open(&bytes),
        Err(FlowError::ReadOnly(_))
    ));
    assert!(matches!(
        CaptionDocument::open(&bytes),
        Err(FlowError::ReadOnly(_))
    ));
    assert!(matches!(
        toc::Engine::default().inspect(&bytes),
        Err(toc::Error::ReadOnly(_))
    ));
    assert!(matches!(
        templates::TemplateDocument::open(&bytes),
        Err(templates::Error::Locked)
    ));
    let plan = exchange::plan(&bytes).unwrap();
    assert!(plan
        .preview()
        .findings
        .contains(&exchange::Finding::EditingRestriction));
    assert_eq!(
        plan.preview().policy(exchange::Disposition::Import),
        exchange::Policy::Refused
    );
}
