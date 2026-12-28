//! B02 (#1024) automatic pagination of a bilingual contract across DOCX edits.

mod support;

use setjoin_office_docx::pagination::{
    FontMetricsTable, FontSlot, HeaderFooterBinding, HeaderFooterContent, Layout, LayoutConfig,
    LayoutDiagnostic, LayoutDocument, Margins, MissingFont, Orientation, PageStartCause, PaperSize,
    Section, SYNTHETIC_CJK_FONT,
};
use setjoin_office_docx::Document;
use support::package_with_body;

const DELIVERY: &str = "，乙方应交付货物。";
const WITH_INVOICE: &str = "，乙方应交付货物并附Invoice及装箱单。";

fn contract(east_asia: &str) -> Document {
    // Both punctuation boundaries fall between differently formatted runs.
    let spacing = r#"<w:spacing w:line="240" w:lineRule="exact"/>"#;
    let body = format!(
        r#"<w:p>
            <w:pPr><w:keepNext/>{spacing}</w:pPr>
            <w:r><w:t>条款 Terms</w:t></w:r>
        </w:p>
        <w:p>
            <w:pPr><w:widowControl/><w:kinsoku/>{spacing}</w:pPr>
            <w:r><w:t>甲方以美元（</w:t></w:r>
            <w:r><w:rPr><w:b/></w:rPr><w:t>USD</w:t></w:r>
            <w:r><w:t>）付款</w:t></w:r>
            <w:r><w:rPr><w:rFonts w:eastAsia="{east_asia}"/></w:rPr><w:t>{DELIVERY}</w:t></w:r>
        </w:p>
        <w:p>
            <w:pPr><w:keepNext/>{spacing}</w:pPr>
            <w:r><w:t>甲方 Party A</w:t></w:r>
        </w:p>
        <w:p>
            <w:pPr>{spacing}</w:pPr>
            <w:r><w:t>乙方 Party B</w:t></w:r>
        </w:p>"#
    );
    Document::open(&package_with_body(&body)).expect("open bilingual contract")
}

fn set_delivery(document: &mut Document, text: &str) {
    document
        .set_run_text(1, 3, text)
        .expect("edit delivery run");
}

fn paginate(document: &Document) -> Layout {
    // Six full-width glyphs per line at 10 pt, four 240-twip lines per page.
    let section = Section::new(
        PaperSize::Custom {
            width_twips: 1400,
            height_twips: 1460,
        },
        Orientation::Portrait,
    )
    .with_margins(Margins::all(100))
    .with_header_footer_distances(50, 50)
    .with_header_footer_heights(200, 200)
    .with_footers(HeaderFooterBinding::new().with_odd(HeaderFooterContent::page_of_total()));
    let config = LayoutConfig::default()
        .with_default_font_size_half_points(20)
        .with_fallback_font(SYNTHETIC_CJK_FONT);
    LayoutDocument::from_document(document, section)
        .expect("convert editable contract")
        .layout(&FontMetricsTable::synthetic(), &config)
        .expect("paginate contract")
}

fn assert_pages(layout: &Layout, expected: &[&str]) {
    assert_eq!(layout.text_by_page(), expected);
    assert_eq!(layout.paragraph_page_range(1), Some((0, 1)));
    let last = expected.len() - 1;
    for signature in [2, 3] {
        assert_eq!(layout.paragraph_page_range(signature), Some((last, last)));
    }
    for (index, page) in layout.pages.iter().enumerate() {
        let cause = if index == 0 {
            PageStartCause::DocumentStart
        } else {
            PageStartCause::Flow
        };
        assert_eq!(page.start_cause, cause);
        assert_eq!(
            page.footer.as_ref().expect("page footer").text,
            format!("{} / {}", index + 1, expected.len())
        );
        for (row, line) in page.lines.iter().enumerate() {
            assert_eq!(line.page_index, index);
            assert_eq!(line.y_twips, 250 + 240 * row as i32);
            assert_eq!(line.height_twips, 240);
            assert!(line.width_twips <= page.body_rect.width_twips);
        }
    }
}

#[test]
fn editing_delivery_reflows_the_clause_and_keeps_both_signatures_together() {
    let mut document = contract(SYNTHETIC_CJK_FONT);
    let original = paginate(&document);
    assert!(original.diagnostics.is_empty());
    // A greedy 3+1 split would leave a widow. Kinsoku moves the opening
    // bracket to line two and keeps 款 with the comma across the page turn.
    assert_pages(
        &original,
        &[
            "条款 Terms\n甲方以美元\n（USD）付",
            "款，乙方应交\n付货物。\n甲方 Party A\n乙方 Party B",
        ],
    );
    assert_eq!(original.pages[0].lines[2].width_twips, 900);

    set_delivery(&mut document, WITH_INVOICE);
    let amended = paginate(&document);
    assert!(amended.diagnostics.is_empty());
    // Invoice moves intact to the next line. Only one signature would fit
    // below the clause on page two, so keepNext moves both to page three.
    assert_pages(
        &amended,
        &[
            "条款 Terms\n甲方以美元\n（USD）付\n款，乙方应交",
            "付货物并附\nInvoice及装箱\n单。",
            "甲方 Party A\n乙方 Party B",
        ],
    );
    assert_eq!(amended.pages[1].lines[1].width_twips, 1200);

    let copy = document.save().expect("save amended contract");
    let mut reopened = Document::open(&copy).expect("reopen amended contract");
    assert_eq!(paginate(&reopened), amended);
    set_delivery(&mut reopened, DELIVERY);
    assert_eq!(paginate(&reopened), original);
}

#[test]
fn missing_east_asian_font_reports_one_run_without_changing_page_breaks() {
    let mut document = contract("AbsentHan");
    set_delivery(&mut document, WITH_INVOICE);
    let copy = document.save().expect("save font reference");
    let actual = paginate(&Document::open(&copy).expect("reopen font reference"));

    let mut reference = contract(SYNTHETIC_CJK_FONT);
    set_delivery(&mut reference, WITH_INVOICE);
    let expected = paginate(&reference);
    assert_eq!(expected.page_count(), 3);
    assert!(expected.diagnostics.is_empty());
    assert_eq!(actual.pages, expected.pages);
    assert_eq!(actual.paragraphs, expected.paragraphs);
    assert_eq!(
        actual.diagnostics,
        [LayoutDiagnostic::MissingFont(MissingFont {
            paragraph_index: 1,
            run_index: 3,
            slot: FontSlot::EastAsia,
            family: "AbsentHan".into(),
            fallback: SYNTHETIC_CJK_FONT.into(),
        })]
    );
}
