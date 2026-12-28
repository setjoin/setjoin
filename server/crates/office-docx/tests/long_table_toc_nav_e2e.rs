//! DOCX pagination boundaries (#1069) and heading destinations after TOC reflow (#1070).

mod support;

use setjoin_office_docx::flow::{FlowDocument, FlowError, FlowLayout, Fragment, Wrap};
use setjoin_office_docx::pagination::{
    FontMetricsTable, LayoutConfig, Margins, Orientation, PaperSize, Section,
};
use setjoin_office_docx::toc::{Engine, Error as TocError, Problem};
use support::{document_text, package_with_body, package_with_parts, unzip};

type TestResult = Result<(), Box<dyn std::error::Error>>;

// Six 210-twip lines between the margins.
fn paginate(doc: &FlowDocument) -> Result<FlowLayout, FlowError> {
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

fn row(properties: &str, label: &str) -> String {
    format!(
        "<w:tr><w:trPr>{properties}</w:trPr>\
         <w:tc><w:p><w:r><w:t>{label}</w:t></w:r></w:p></w:tc></w:tr>"
    )
}

fn table(rows: &str) -> String {
    format!("<w:tbl><w:tblGrid><w:gridCol w:w='2400'/></w:tblGrid>{rows}</w:tbl>")
}

fn illustrated_register() -> Vec<u8> {
    let mut rows = row("<w:tblHeader/>", "Item");
    for index in 1..=102 {
        rows.push_str(&row("", &format!("Item {index}")));
    }
    // 600 by 400 twips, with 20 twips of clearance before the caption.
    let figure = r#"<w:p><w:r><w:drawing
        xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
        xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"
        xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">
        <wp:anchor simplePos="0" relativeHeight="1" behindDoc="0" locked="0"
                   layoutInCell="1" allowOverlap="1" distB="12700">
          <wp:simplePos x="0" y="0"/>
          <wp:positionH relativeFrom="column"><wp:posOffset>0</wp:posOffset></wp:positionH>
          <wp:positionV relativeFrom="paragraph"><wp:posOffset>0</wp:posOffset></wp:positionV>
          <wp:extent cx="381000" cy="254000"/><wp:wrapTopAndBottom/>
          <wp:docPr id="7" name="Chart"/>
          <a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">
            <pic:pic>
              <pic:nvPicPr><pic:cNvPr id="0" name="chart.gif"/><pic:cNvPicPr/></pic:nvPicPr>
              <pic:blipFill><a:blip r:embed="chart"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>
              <pic:spPr><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr>
            </pic:pic>
          </a:graphicData></a:graphic>
        </wp:anchor></w:drawing><w:t>Figure 1</w:t></w:r></w:p>"#;
    let types = support::content_types().replace(
        "</Types>",
        r#"<Default Extension="gif" ContentType="image/gif"/></Types>"#,
    );
    let rels = support::document_rels().replace(
        "</Relationships>",
        r#"<Relationship Id="chart" Target="media/chart.gif"
           Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image"/>
           </Relationships>"#,
    );
    let pixel = b"GIF89a\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff\
                  ,\0\0\0\0\x01\0\x01\0\0\x02\x02D\x01\0;";
    package_with_parts(
        &format!("{}{figure}<w:sectPr/>", table(&rows)),
        &[
            ("[Content_Types].xml", types.as_bytes()),
            ("word/_rels/document.xml.rels", rels.as_bytes()),
            ("word/media/chart.gif", pixel),
        ],
    )
}

#[test]
fn one_twip_moves_the_figure_and_caption_onto_a_table_free_page() -> TestResult {
    let input = illustrated_register();
    let mut doc = FlowDocument::open(&input)?;
    let before = paginate(&doc)?;
    assert_eq!(before.pages.len(), 21);
    assert_eq!(doc.save()?, input);

    // Twenty pages of five data rows, then a header and two data rows.
    // The final 630 twips fit the picture, clearance and caption exactly.
    doc.set_anchor_offset(7, 0, 635)?;
    let after = paginate(&doc)?;
    assert_eq!(after.pages.len(), 22);
    assert_eq!(before.pages[..20], after.pages[..20]);
    assert_eq!(
        &before.pages[20].fragments[..3],
        after.pages[20].fragments.as_slice()
    );
    for (page, sheet) in after.pages[..21].iter().enumerate() {
        assert_eq!(sheet.fragments.len(), if page == 20 { 3 } else { 6 });
        for (slot, fragment) in sheet.fragments.iter().enumerate() {
            let Fragment::Row(r) = fragment else {
                panic!("unexpected non-table fragment on page {page}");
            };
            assert_eq!(r.block, 0);
            assert_eq!(r.rect.y_twips, 100 + slot as i32 * 210);
            assert_eq!(r.rect.height_twips, 210);
            assert!(!r.continued && !r.continues);
            assert_eq!(r.repeated, slot == 0 && page > 0);
            let index = if slot == 0 { 0 } else { page * 5 + slot };
            assert_eq!(r.row, index);
            let label = if slot == 0 {
                "Item".to_owned()
            } else {
                format!("Item {index}")
            };
            assert_eq!(r.cells[0].lines[0].text, label);
        }
    }
    for (tail, top) in [
        (
            &before.pages[20].fragments[3..],
            before.body.y_twips + 3 * 210,
        ),
        (after.pages[21].fragments.as_slice(), after.body.y_twips + 1),
    ] {
        let [Fragment::Image { block: 1, image }, Fragment::Text { block: 1, line }] = tail else {
            panic!("expected the figure and its caption together");
        };
        assert_eq!((image.id, image.wrap), (7, Some(Wrap::TopAndBottom)));
        assert_eq!((image.rect.y_twips, image.rect.height_twips), (top, 400));
        assert_eq!(line.text, "Figure 1");
        assert_eq!(
            (line.rect.y_twips, line.rect.height_twips),
            (top + 420, 210)
        );
    }

    let saved = doc.save()?;
    let reopened = FlowDocument::open(&saved)?;
    assert_eq!(reopened.table(0)?.rows.len(), 103);
    assert_eq!(
        reopened.image(7)?.anchor.as_ref().expect("anchor").y_emu,
        635
    );
    assert_eq!(paginate(&reopened)?, after);
    let original = unzip(&input);
    let parts = unzip(&saved);
    for name in ["word/media/chart.gif", "word/_rels/document.xml.rels"] {
        assert_eq!(parts[name], original[name]);
    }
    Ok(())
}

#[test]
fn header_group_skips_a_kept_row_then_resumes_on_oversized_row_continuations() -> TestResult {
    let mut rows = row("<w:tblHeader/>", "Register");
    rows += &row("<w:tblHeader/>", "Name");
    rows += &row("", "Intro");
    rows += &row("<w:cantSplit/><w:trHeight w:val='1050'/>", "Kept");
    rows += &row("<w:cantSplit/>", "Details");
    let mut doc = FlowDocument::open(&package_with_body(&table(&rows)))?;
    doc.set_cell_text(0, 4, 0, "A\nB\nC\nD\nE\nF\nG\nH\nI\nJ")?;
    let saved = doc.save()?;
    let layout = paginate(&FlowDocument::open(&saved)?)?;
    assert_eq!(layout.pages.len(), 5);
    let mut details = Vec::new();
    for (page, sheet) in layout.pages.iter().enumerate() {
        let rows: Vec<_> = sheet
            .fragments
            .iter()
            .map(|fragment| match fragment {
                Fragment::Row(r) => r,
                _ => panic!("unexpected fragment in table"),
            })
            .collect();
        let indices: Vec<_> = rows.iter().map(|r| (r.row, r.repeated)).collect();
        match page {
            0 => {
                assert_eq!(indices, [(0, false), (1, false), (2, false)]);
                continue;
            }
            1 => {
                assert_eq!(indices, [(3, false), (4, false)]);
                assert_eq!(rows[0].rect.height_twips, 1050);
                assert!(!rows[0].continued && !rows[0].continues);
            }
            _ => assert_eq!(indices, [(0, true), (1, true), (4, false)]),
        }
        let &part = rows.last().expect("detail row");
        assert_eq!((part.continued, part.continues), (page > 1, page < 4));
        let lines = &part.cells[0].lines;
        assert_eq!(lines.len(), if page == 1 || page == 4 { 1 } else { 4 });
        details.extend(lines.iter().map(|line| line.text.as_str()));
    }
    assert_eq!(details, ["A", "B", "C", "D", "E", "F", "G", "H", "I", "J"]);
    Ok(())
}

#[test]
fn toc_insertion_rejects_a_table_at_its_source_location() -> TestResult {
    let grid = table(&row("", "Item"));
    let input = package_with_body(&format!(
        "<w:p><w:pPr><w:pStyle w:val='Heading1'/></w:pPr><w:r><w:t>Items</w:t></w:r></w:p>{grid}"
    ));
    let doc = FlowDocument::open(&input)?;
    assert_eq!(doc.table(1)?.rows.len(), 1);
    let byte = doc.xml().find("<w:tbl>").expect("table start");
    assert_eq!(
        Engine::default()
            .insert(&input, "TOC")
            .expect_err("unsupported table"),
        TocError::Invalid {
            byte,
            reason: "unsupported body content"
        }
    );
    Ok(())
}

#[test]
fn two_tocs_distinguish_identical_titles_and_page_numbers_across_sections() -> TestResult {
    let input = package_with_body(
        r#"
        <w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Results</w:t></w:r></w:p>
        <w:p><w:pPr><w:outlineLvl w:val="1"/></w:pPr><w:r><w:t>Notes</w:t></w:r></w:p>
        <w:p><w:pPr><w:pStyle w:val="Heading3"/></w:pPr><w:r><w:t>Detail</w:t></w:r></w:p>
        <w:p><w:pPr><w:sectPr/></w:pPr></w:p>
        <w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Results</w:t></w:r></w:p>
        <w:p><w:pPr><w:outlineLvl w:val="9"/></w:pPr><w:r><w:t>Body</w:t></w:r></w:p>
        <w:sectPr><w:pgNumType w:start="1"/></w:sectPr>"#,
    );
    let engine = Engine::default();
    let first = engine.insert(&input, r#"TOC \o "1-2" \u \h"#)?;
    let both = engine.insert(&first.docx, r#"TOC \t "Heading1,4""#)?;
    let report = engine.inspect(&both.docx)?;
    assert_eq!(report, both.report);
    assert!(report.diagnostics.is_empty());
    assert_eq!(report.fields.len(), 2);
    assert_eq!(report.headings.len(), 4);
    let short = &report.fields[0];
    let full = &report.fields[1];
    assert_eq!(short.paragraphs, 0..2);
    assert_eq!(full.paragraphs, 2..5);
    assert_eq!(short.entries.len(), 2);
    assert_eq!(full.entries.len(), 3);
    for (i, (title, level, section, paragraph)) in [
        ("Results", 1, 0, 5),
        ("Notes", 2, 0, 6),
        ("Detail", 3, 0, 7),
        ("Results", 1, 1, 9),
    ]
    .into_iter()
    .enumerate()
    {
        let h = &report.headings[i];
        assert_eq!((h.text.as_str(), h.level), (title, level));
        assert_eq!((h.page_index, h.page_number), (section, 1));
        assert_eq!(report.at(section, paragraph), Some(h));
        assert_eq!(report.at(1 - section, paragraph), None);
        assert_eq!(h.bookmark, first.report.headings[i].bookmark);
        assert_eq!(
            report.by_bookmark(h.bookmark.as_deref().expect("target")),
            Some(h)
        );
    }
    assert_ne!(report.headings[0].bookmark, report.headings[3].bookmark);
    for (entry, index) in full.entries.iter().zip([0, 1, 3]) {
        let h = &report.headings[index];
        assert_eq!(entry.text, h.text);
        assert_eq!(entry.level, Some(h.level));
        assert_eq!(entry.hyperlink, h.bookmark);
        assert_eq!(entry.page_ref, h.bookmark);
        assert_eq!(entry.page_number, Some(1));
    }
    for (entry, index) in short.entries.iter().zip([0, 3]) {
        assert_eq!(entry.level, Some(4));
        assert_eq!(entry.hyperlink, None);
        assert_eq!(entry.page_ref, report.headings[index].bookmark);
    }
    Ok(())
}

#[test]
fn promoting_a_heading_pushes_an_existing_target_across_the_page_boundary() -> TestResult {
    // Four lines per page. The fifth entry pushes D from displayed page 9 to 10.
    let mut body = String::new();
    for title in ["A", "B", "C", "D"] {
        body.push_str(&format!(
            "<w:p><w:pPr><w:pStyle w:val='Heading1'/></w:pPr><w:r><w:t>{title}</w:t></w:r></w:p>"
        ));
    }
    body += r#"<w:p><w:pPr><w:pStyle w:val="Normal"/></w:pPr><w:r><w:t>E</w:t></w:r></w:p>
        <w:sectPr><w:pgSz w:w="4200" w:h="1040" w:orient="landscape"/>
        <w:pgMar w:top="100" w:bottom="100" w:left="100" w:right="100"/>
        <w:pgNumType w:start="8"/></w:sectPr>"#;
    let engine = Engine::default();
    let original = engine.insert(&package_with_body(&body), r#"TOC \o "1-2" \h"#)?;
    let old = original.report.at(0, 7).expect("D before promotion");
    assert_eq!(
        (old.text.as_str(), old.page_index, old.page_number),
        ("D", 1, 9)
    );
    let target = old.bookmark.as_deref().expect("D bookmark");

    // Keep the old field cache while editing only the source paragraphs.
    let xml = document_text(&original.docx)
        .replace(r#"w:val="Normal""#, r#"w:val="Heading2""#)
        .replace("<w:t>D</w:t>", "<w:t>Delta</w:t>");
    let edited = package_with_parts("", &[("word/document.xml", xml.as_bytes())]);
    let result = engine.refresh(&edited)?;
    let [stale] = result.input_diagnostics.as_slice() else {
        panic!("expected one stale title");
    };
    assert_eq!(stale.problem, Problem::StaleEntry);
    assert_eq!(
        (stale.field, stale.paragraph, stale.target.as_deref()),
        (0, 3, Some(target))
    );
    assert!(xml[stale.byte..].starts_with("<w:hyperlink"));
    let report = engine.inspect(&result.docx)?;
    assert_eq!(report, result.report);
    assert!(report.diagnostics.is_empty());
    assert_eq!(report.headings.len(), 5);
    assert_eq!(report.fields.len(), 1);
    assert_eq!(report.fields[0].entries.len(), 5);
    assert_eq!(report.by_bookmark(target), Some(&report.headings[3]));
    for (i, title) in ["A", "B", "C", "Delta", "E"].into_iter().enumerate() {
        let heading = report.at(0, i + 5).expect("heading after TOC");
        let entry = &report.fields[0].entries[i];
        let page = if i < 3 { (1, 9) } else { (2, 10) };
        assert_eq!((heading.page_index, heading.page_number), page);
        assert_eq!(heading.text, title);
        assert_eq!(entry.text, title);
        assert_eq!(entry.level, Some(if i == 4 { 2 } else { 1 }));
        assert_eq!(entry.page_number, Some(page.1));
        assert_eq!(
            report.by_bookmark(entry.page_ref.as_deref().expect("PAGEREF")),
            Some(heading)
        );
        assert_eq!(entry.hyperlink, heading.bookmark);
    }
    let stable = engine.refresh(&result.docx)?;
    assert_eq!(stable.passes, 1);
    assert_eq!(stable.docx, result.docx);
    Ok(())
}
