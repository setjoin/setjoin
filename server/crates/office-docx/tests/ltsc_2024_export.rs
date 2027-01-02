//! Set SETJOIN_EXPORT_LTSC_DOCX to a file path to export the B13 Word fixture.

#![forbid(unsafe_code)]

use std::{env, fs, io, path::PathBuf};

use setjoin_office_docx::export_pdf::{
    export_layout_pdf, PdfExportOptions, PdfMarkupMode, PdfPageSelection,
};
use setjoin_office_docx::ltsc_2024_roundtrip::{relay_review_fixture, verify_roundtrip};
use setjoin_office_docx::pagination::{
    HeaderFooterBinding, HeaderFooterContent, LayoutDocument, LayoutParagraph, LayoutRun, Margins,
    Section,
};

// This ASCII fixture emits one uncompressed content stream per page.
fn page_streams(pdf: &str) -> Vec<&str> {
    pdf.split("/Type /Page ")
        .skip(1)
        .map(|page| {
            let (dictionary, content) = page.split_once("\nstream\n").expect("page stream");
            assert!(dictionary.contains("/MediaBox [0 0 612.000 792.000]"));
            let (stream, _) = content.split_once("\nendstream").expect("end of page");
            assert_eq!(stream.matches("Relay review").count(), 1);
            assert_eq!(stream.matches("Internal draft").count(), 1);
            stream
        })
        .collect()
}

fn assert_page_two_selection(expected: &str) {
    // verify_roundtrip returns only the full proof. Select from the expected
    // clean layout and compare the emitted page with the actual DOCX proof.
    let story = |text: &str| HeaderFooterBinding::new().with_odd(HeaderFooterContent::text(text));
    let section = Section::letter()
        .with_margins(Margins::all(1440))
        .with_header_footer_distances(720, 720)
        .with_headers(story("Relay review"))
        .with_footers(story("Internal draft"));
    let mut layout = LayoutDocument::new(section);
    layout.append_paragraph(LayoutParagraph::text("Review delivery on Friday"));
    let mut heading = LayoutRun::plain("Handoff");
    heading.style.bold = true;
    layout.append_paragraph(LayoutParagraph::new(vec![heading]).with_page_break_before(true));
    layout.append_paragraph(LayoutParagraph::text("Owner | Day"));
    layout.append_paragraph(LayoutParagraph::text("Alex | Friday"));

    let options = PdfExportOptions {
        page_selection: PdfPageSelection::parse("2").expect("select page two"),
        ..PdfExportOptions::default()
    };
    let selected = export_layout_pdf(&layout, &options).expect("export page two");
    assert_eq!(selected.total_pages, 2);
    assert_eq!(selected.exported_pages, [2]);
    let pdf = String::from_utf8_lossy(&selected.bytes);
    assert!(!pdf.contains("delivery"));
    assert_eq!(page_streams(&pdf), [expected]);
}

#[test]
fn relay_review_roundtrip_and_export() -> io::Result<()> {
    let bytes = relay_review_fixture().expect("build the B13 relay review DOCX");

    // The paragraph editor opens tracked changes read-only. The B13 verifier
    // compares every XML part and round-trips the anchored review thread.
    let proof = verify_roundtrip(&bytes).expect("preserve the complete relay review package");
    let repeated = verify_roundtrip(&bytes).expect("repeat the B13 PDF export");
    assert_eq!(proof.bytes, repeated.bytes);
    assert_eq!(proof.total_pages, 2);
    assert_eq!(proof.exported_pages, [1, 2]);
    assert_eq!(proof.markup_mode, PdfMarkupMode::CleanCopy);
    assert_eq!(proof.markup_annotation_count, 0);

    let pdf = String::from_utf8_lossy(&proof.bytes);
    for excluded in ["Monday", "Confirm timing?", "Confirmed."] {
        assert!(!pdf.contains(excluded), "clean proof leaked {excluded}");
    }
    let pages = page_streams(&pdf);
    assert_eq!(pages.len(), 2);
    assert!(pages[0].contains("Review delivery on Friday"));
    assert!(!pages[0].contains("Handoff"));
    assert!(pages[1].contains("Handoff"));
    assert!(pages[1].contains("Owner | Day"));
    assert!(pages[1].contains("Alex | Friday"));
    assert_page_two_selection(pages[1]);

    if let Some(path) = env::var_os("SETJOIN_EXPORT_LTSC_DOCX") {
        let path = PathBuf::from(path);
        fs::write(&path, &bytes)?;
        assert_eq!(fs::read(path)?, bytes, "export changed the DOCX bytes");
    }
    Ok(())
}
