//! B03 mixed-body pagination and the read-only table and section checks (#1069).

mod support;

use setjoin_office_docx::flow::{FlowDocument, FlowError, Fragment};
use setjoin_office_docx::pagination::{
    FontMetricsTable, HeaderFooterBinding, HeaderFooterContent, LayoutConfig, LayoutDocument,
    Margins, Orientation, PageNumbering, PaperSize, Section,
};
use setjoin_office_docx::{
    header_footer_guard, header_footer_sections, table_nesting_guard as tables,
};
use support::WML;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn table(rows: &str) -> String {
    format!("<w:tbl><w:tblGrid><w:gridCol w:w='2200'/></w:tblGrid>{rows}</w:tbl>")
}

fn single_cell(content: &str) -> String {
    table(&format!("<w:tr><w:tc>{content}</w:tc></w:tr>"))
}

// The two reservations reduce the body from eight synthetic 210-twip lines to four.
fn section() -> Section {
    Section::new(
        PaperSize::Custom {
            width_twips: 2400,
            height_twips: 1880,
        },
        Orientation::Landscape,
    )
    .with_margins(Margins::all(100))
    .with_header_footer_distances(100, 100)
    .with_header_footer_heights(420, 420)
}

#[test]
fn cell_edit_splits_the_row_and_repeats_only_the_visual_header_after_reopen() -> TestResult {
    let grid = table(
        "<w:tr><w:trPr><w:tblHeader/></w:trPr><w:tc><w:p><w:r><w:t>Item</w:t></w:r></w:p></w:tc></w:tr>
         <w:tr><w:tc><w:p><w:r><w:t>A</w:t></w:r></w:p></w:tc></w:tr>",
    );
    let input = support::package_with_body(&format!(
        "<w:p><w:r><w:t>Intro</w:t></w:r></w:p>{grid}<w:p><w:r><w:t>End</w:t></w:r></w:p><w:sectPr/>"
    ));
    let mut doc = FlowDocument::open(&input)?;
    let source = tables::validate(doc.xml())?;
    assert_eq!((source.tables, source.rows, source.grid_slots), (1, 2, 2));
    let fonts = FontMetricsTable::synthetic();
    let config = LayoutConfig::default();
    let page = section();
    assert_eq!(doc.layout(&page, &fonts, &config)?.pages.len(), 1);
    assert_eq!(doc.save()?, input);

    doc.set_cell_text(1, 1, 0, "A\nB\nC\nD")?;
    let layout = doc.layout(&page, &fonts, &config)?;
    assert_eq!((layout.body.y_twips, layout.body.height_twips), (520, 840));
    assert_eq!(layout.pages.len(), 2);
    let [Fragment::Text {
        block: 0,
        line: intro,
    }, Fragment::Row(head), Fragment::Row(start)] = layout.pages[0].fragments.as_slice()
    else {
        panic!("expected introduction, table header and first half of the row");
    };
    let [Fragment::Row(copy), Fragment::Row(finish), Fragment::Text {
        block: 2,
        line: end,
    }] = layout.pages[1].fragments.as_slice()
    else {
        panic!("expected repeated header, row continuation and closing paragraph");
    };
    assert_eq!((intro.text.as_str(), end.text.as_str()), ("Intro", "End"));
    assert_eq!((head.block, head.row, head.repeated), (1, 0, false));
    assert_eq!((copy.block, copy.row, copy.repeated), (1, 0, true));
    assert_eq!(copy.rect.y_twips, layout.body.y_twips);
    assert_eq!(copy.cells[0].lines[0].text, "Item");
    assert_eq!((start.continued, start.continues), (false, true));
    assert_eq!((finish.continued, finish.continues), (true, false));
    for (row, expected) in [(start, ["A", "B"]), (finish, ["C", "D"])] {
        assert_eq!((row.block, row.row, row.repeated), (1, 1, false));
        let lines = &row.cells[0].lines;
        assert_eq!(
            lines.iter().map(|l| l.text.as_str()).collect::<Vec<_>>(),
            expected
        );
    }

    let unreserved = page.clone().with_header_footer_heights(0, 0);
    assert_eq!(doc.layout(&unreserved, &fonts, &config)?.pages.len(), 1);
    let saved = doc.save()?;
    let reopened = FlowDocument::open(&saved)?;
    assert_eq!(tables::validate(reopened.xml())?, source);
    assert_eq!(reopened.xml().matches("Item").count(), 1);
    assert_eq!(reopened.layout(&page, &fonts, &config)?, layout);
    Ok(())
}

#[test]
fn kept_merged_row_uses_its_page_top_height_below_repeated_headers() -> TestResult {
    let fonts = FontMetricsTable::synthetic();
    let config = LayoutConfig::default();
    let page = section();
    // The 840-twip body has 525 left after the header and A. The next
    // row needs its 250-twip gap here, but loses it on a fresh page.
    for (text, minimum, height, repeat) in [
        ("B\nC", 0, 420, true),
        ("B\nC\nD", 0, 630, true),
        ("B\nC", 630, 630, true),
        ("B\nC", 631, 631, false),
    ] {
        let lines = text.replace('\n', "</w:t><w:br/><w:t>");
        let grid = table(&format!(
            "<w:tr><w:trPr><w:tblHeader/></w:trPr>
               <w:tc><w:p><w:r><w:t>Item</w:t></w:r></w:p></w:tc></w:tr>
             <w:tr><w:tc><w:tcPr><w:vMerge w:val='restart'/></w:tcPr>
               <w:p><w:pPr><w:spacing w:lineRule='exact' w:line='105' w:after='250'/></w:pPr>
                 <w:r><w:t>A</w:t></w:r></w:p><w:p><w:r><w:t>{lines}</w:t></w:r></w:p></w:tc></w:tr>
             <w:tr><w:trPr><w:cantSplit/><w:trHeight w:val='{minimum}'/></w:trPr>
               <w:tc><w:tcPr><w:vMerge/></w:tcPr><w:p/></w:tc></w:tr>"
        ));
        let input = support::package_with_body(&format!(
            "{grid}<w:p><w:pPr><w:keepNext/></w:pPr><w:r><w:t>Title</w:t></w:r></w:p>
             <w:p><w:r><w:t>End</w:t></w:r></w:p><w:sectPr/>"
        ));
        let mut doc = FlowDocument::open(&input)?;
        doc.set_text(1, 0, "Next")?;
        let layout = doc.layout(&page, &fonts, &config)?;
        let [first, second, last] = layout.pages.as_slice() else {
            panic!("expected the table on two pages followed by the kept paragraphs");
        };
        let [Fragment::Row(head), Fragment::Row(start)] = first.fragments.as_slice() else {
            panic!("kept row started on the previous page");
        };
        assert_eq!(start.cells[0].lines[0].text, "A");
        let kept = match second.fragments.as_slice() {
            [Fragment::Row(copy), Fragment::Row(row)] if repeat => {
                assert!(copy.repeated);
                assert_eq!(copy.cells, head.cells);
                row
            }
            [Fragment::Row(row)] if !repeat => row,
            _ => panic!("expected the header only when the complete row fits below it"),
        };
        assert_eq!(kept.row, 2);
        assert!(!kept.continued && !kept.continues);
        let lines = &kept.cells[0].lines;
        assert_eq!(lines[0].rect.y_twips, kept.rect.y_twips);
        assert!(lines.iter().map(|l| l.text.as_str()).eq(text.lines()));
        assert_eq!(kept.rect.height_twips, height);
        let [Fragment::Text { line: title, .. }, Fragment::Text { line: end, .. }] =
            last.fragments.as_slice()
        else {
            panic!("expected the heading to stay with the next paragraph");
        };
        assert_eq!((title.text.as_str(), end.text.as_str()), ("Next", "End"));
        let reopened = FlowDocument::open(&doc.save()?)?;
        assert_eq!(reopened.xml().matches("Item").count(), 1);
        assert_eq!(reopened.layout(&page, &fonts, &config)?, layout);
    }
    Ok(())
}

#[test]
fn original_header_does_not_take_an_extra_page_before_a_kept_merge() -> TestResult {
    let grid = table(
        "<w:tr><w:trPr><w:tblHeader/></w:trPr><w:tc><w:tcPr><w:vMerge w:val='restart'/></w:tcPr>
           <w:p><w:pPr><w:spacing w:after='100'/></w:pPr><w:r><w:t>A</w:t></w:r></w:p>
           <w:p><w:r><w:t>B</w:t><w:br/><w:t>C</w:t><w:br/><w:t>D</w:t></w:r></w:p></w:tc></w:tr>
         <w:tr><w:trPr><w:cantSplit/></w:trPr>
           <w:tc><w:tcPr><w:vMerge/></w:tcPr><w:p/></w:tc></w:tr>",
    );
    let input = support::package_with_body(&format!(
        "<w:p><w:r><w:t>Draft</w:t></w:r></w:p>{grid}<w:sectPr/>"
    ));
    let mut doc = FlowDocument::open(&input)?;
    doc.set_text(0, 0, "Intro")?;
    let fonts = FontMetricsTable::synthetic();
    let config = LayoutConfig::default();
    let page = section();
    // A plus B/C/D needs 940 twips including the gap. Only the repeated
    // header and the gap-free row fit together in the 840-twip body.
    let layout = doc.layout(&page, &fonts, &config)?;
    let [first, second] = layout.pages.as_slice() else {
        panic!("expected two pages without a header-only page");
    };
    let [Fragment::Text { line, .. }, Fragment::Row(head)] = first.fragments.as_slice() else {
        panic!("expected the original header below the introduction");
    };
    assert_eq!(line.text, "Intro");
    assert_eq!(head.cells[0].lines[0].text, "A");
    assert!(!head.repeated);
    let [Fragment::Row(copy), Fragment::Row(row)] = second.fragments.as_slice() else {
        panic!("expected the repeated header and intact row");
    };
    assert!(copy.repeated);
    assert_eq!(copy.cells[0].lines[0].text, "A");
    assert!(!row.continued && !row.continues);
    assert_eq!(row.rect.height_twips, 630);
    let lines = &row.cells[0].lines;
    assert!(lines.iter().map(|l| l.text.as_str()).eq(["B", "C", "D"]));
    let reopened = FlowDocument::open(&doc.save()?)?;
    assert_eq!(reopened.xml().matches("<w:tblHeader/>").count(), 1);
    assert_eq!(reopened.layout(&page, &fonts, &config)?, layout);

    // At 940 twips the whole table can move intact, retaining the gap.
    let roomy = page.clone().with_header_footer_heights(370, 370);
    let intact = reopened.layout(&roomy, &fonts, &config)?;
    assert_eq!(intact.pages.len(), 2);
    let [Fragment::Row(head), Fragment::Row(whole)] = intact.pages[1].fragments.as_slice() else {
        panic!("expected the original header and kept row together");
    };
    assert!(!head.repeated);
    assert_eq!(whole.rect.height_twips, 730);
    let first_y = whole.rect.y_twips + 100;
    assert_eq!(whole.cells[0].lines[0].rect.y_twips, first_y);

    // With only 520 twips even the gap-free row is oversized. Each page
    // of the table can still fit its header and one source line.
    let compact = page.with_header_footer_heights(580, 580);
    let split = reopened.layout(&compact, &fonts, &config)?;
    assert_eq!(split.pages.len(), 4);
    for (index, text) in ["B", "C", "D"].into_iter().enumerate() {
        let fragments = &split.pages[index + 1].fragments;
        let [Fragment::Row(header), Fragment::Row(part)] = fragments.as_slice() else {
            panic!("expected a header and one row fragment");
        };
        assert_eq!(header.repeated, index > 0);
        assert_eq!((part.continued, part.continues), (index > 0, index < 2));
        assert_eq!(part.cells[0].lines.len(), 1);
        assert_eq!(part.cells[0].lines[0].text, text);
    }
    Ok(())
}

#[test]
fn resolved_page_slots_and_table_fragments_follow_the_same_restarted_pages() -> TestResult {
    const REL: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    let paragraphs = (1..=9)
        .map(|n| format!("<w:p><w:r><w:t>Line {n}</w:t></w:r></w:p>"))
        .collect::<String>();
    let grid = single_cell(&paragraphs);
    let xml = format!(
        "<w:document xmlns:w='{WML}' xmlns:r='{REL}'><w:body>{grid}
         <w:sectPr><w:headerReference w:type='first' r:id='cover'/>
         <w:headerReference w:type='even' r:id='even'/>
         <w:footerReference w:type='default' r:id='folio'/>
         <w:pgNumType w:start='6'/><w:titlePg/></w:sectPr></w:body></w:document>"
    );
    let rels = format!(
        "<Relationships xmlns='http://schemas.openxmlformats.org/package/2006/relationships'>
         <Relationship Id='cover' Type='{REL}/header' Target='header1.xml'/>
         <Relationship Id='even' Type='{REL}/header' Target='header2.xml'/>
         <Relationship Id='folio' Type='{REL}/footer' Target='footer1.xml'/>
         </Relationships>"
    );
    let cover = format!("<w:hdr xmlns:w='{WML}'><w:p><w:r><w:t>Cover</w:t></w:r></w:p></w:hdr>");
    let even = cover.replace("Cover", "Even");
    let footer = format!("<w:ftr xmlns:w='{WML}'><w:p/></w:ftr>");
    let parts = [
        ("word/header1.xml", cover.as_str()),
        ("word/header2.xml", even.as_str()),
        ("word/footer1.xml", footer.as_str()),
    ];
    let counts = header_footer_guard::validate(&xml, Some(&rels), &parts)?;
    assert_eq!((counts.headers, counts.footers), (2, 1));
    let settings = support::settings_xml("<w:evenAndOddHeaders/>");
    let sections = header_footer_sections::resolve(&xml, Some(&settings), Some(&rels), &parts)?;
    let [slots] = sections.as_slice() else {
        panic!("expected one section");
    };
    let dangling = xml.replace("r:id='folio'", "r:id='missing'");
    assert_eq!(
        header_footer_guard::validate(&dangling, Some(&rels), &parts),
        Err(header_footer_guard::Error::UnmatchedRelationship)
    );
    assert_eq!(
        header_footer_sections::resolve(&dangling, Some(&settings), Some(&rels), &parts),
        Err(header_footer_sections::Error::MissingRelationship(
            "missing".into()
        ))
    );

    // B03 accepts the body separately. The caller supplies geometry and field content.
    assert!(matches!(
        FlowDocument::from_xml(&xml),
        Err(FlowError::Invalid(
            "unsupported revision, section or namespace"
        ))
    ));
    let doc = FlowDocument::from_xml(&support::wrap_document(&grid))?;
    let page = section()
        .with_different_first_page(slots.title_page)
        .with_different_odd_even(slots.even_and_odd_headers)
        .with_page_numbering(PageNumbering::start_at(6))
        .with_headers(
            HeaderFooterBinding::new()
                .with_first(HeaderFooterContent::text("Cover"))
                .with_even(HeaderFooterContent::text("Even")),
        )
        .with_footers(HeaderFooterBinding::new().with_odd(HeaderFooterContent::page_of_total()));
    let fonts = FontMetricsTable::synthetic();
    let config = LayoutConfig::default();
    let flow = doc.layout(&page, &fonts, &config)?;
    // A single full-width cell has the same line budget as its B02 paragraphs.
    let mut text = LayoutDocument::new(page);
    for paragraph in &doc.table(0)?.rows[0].cells[0].paragraphs {
        text.append_paragraph(paragraph.clone());
    }
    let layout = text.layout(&fonts, &config)?;
    assert_eq!((flow.pages.len(), layout.page_count()), (3, 3));
    for (index, page) in layout.pages.iter().enumerate() {
        assert_eq!(page.displayed_number, [6, 7, 8][index]);
        assert_eq!(page.body_rect, flow.body);
        let [Fragment::Row(row)] = flow.pages[index].fragments.as_slice() else {
            panic!("expected a single table fragment on page {index}");
        };
        let lines = &row.cells[0].lines;
        assert_eq!(lines.len(), [4, 4, 1][index]);
        assert_eq!(lines.len(), page.lines.len());
        for (actual, expected) in lines.iter().zip(&page.lines) {
            assert_eq!(actual.text, expected.text);
            assert_eq!(actual.rect.y_twips, expected.y_twips);
        }
        let selected = slots.for_page(page.section_page_number, page.displayed_number)?;
        let header = selected.header.as_ref().map(|b| b.part_name.as_str());
        let footer = selected.footer.as_ref().map(|b| b.part_name.as_str());
        let top = page.header.as_ref().map(|h| h.text.as_str());
        let bottom = page.footer.as_ref().map(|f| f.text.as_str());
        assert_eq!(
            (header, footer, top, bottom),
            [
                (Some("word/header1.xml"), None, Some("Cover"), None),
                (None, Some("word/footer1.xml"), None, Some("7 / 3")),
                (Some("word/header2.xml"), None, Some("Even"), None),
            ][index]
        );
    }
    Ok(())
}

#[test]
fn nesting_preflight_accepts_deeper_tables_than_the_flow_editor() -> TestResult {
    let mut grid = single_cell("<w:p/>");
    for depth in 1..=tables::MAX_TABLE_DEPTH {
        let bytes = support::package_with_body(&grid);
        let report = tables::validate(&support::document_text(&bytes))?;
        assert_eq!(
            (report.tables, report.max_depth, report.cells),
            (depth, depth, depth)
        );
        if depth == 1 {
            assert_eq!(FlowDocument::open(&bytes)?.save()?, bytes);
        } else {
            assert!(matches!(
                FlowDocument::open(&bytes),
                Err(FlowError::Invalid("unsupported child"))
            ));
        }
        grid = single_cell(&format!("{grid}<w:p/>"));
    }
    assert_eq!(
        tables::validate(&support::wrap_document(&grid)),
        Err(tables::Error::Limit("table depth"))
    );
    Ok(())
}
