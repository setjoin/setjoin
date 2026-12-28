//! B08 (#1072) contract print boundaries in the emitted PDF.

mod support;

use std::fmt::Write;

use setjoin_office_docx::pagination::{HeaderFooterBinding, HeaderFooterContent, Section};
use setjoin_office_docx::review::{Attribution, ReviewDocument};
use setjoin_office_docx::{
    export_document_pdf, export_review_pdf, Document, MarkupOptions, PdfExportError,
    PdfExportOptions, PdfMarkupMode, PdfPageSelection,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

// Read the writer's literal text operators separately from annotation contents.
fn printed_literals(pdf: &str) -> impl Iterator<Item = &str> {
    pdf.lines().filter_map(|line| {
        let (_, literal) = line.split_once(" Tm (")?;
        literal.strip_suffix(") Tj")
    })
}

#[test]
fn one_twip_less_moves_the_signature_heading_and_link_together() -> TestResult {
    // Letter with one-inch margins fits exactly 36 lines of 18 points.
    let spacing = "<w:spacing w:line='360' w:lineRule='exact'/>";
    let mut body = String::new();
    for n in 1..=34 {
        write!(
            body,
            "<w:p><w:pPr>{spacing}</w:pPr><w:r><w:t>Clause {n}</w:t></w:r></w:p>"
        )?;
    }
    write!(
        body,
        "<w:p><w:pPr><w:keepNext/>{spacing}</w:pPr><w:r><w:t>Acceptance</w:t></w:r></w:p>
         <w:p><w:pPr>{spacing}</w:pPr><w:r><w:t>Sign at https://example.org/sign</w:t></w:r></w:p>"
    )?;
    let source = support::package_with_body(&body);
    let doc = Document::open(&source)?;
    let mut options = PdfExportOptions {
        section: Section::letter().with_footers(
            HeaderFooterBinding::new().with_odd(HeaderFooterContent::page_of_total()),
        ),
        ..PdfExportOptions::default()
    };
    let exact = export_document_pdf(&doc, &options)?;
    assert_eq!(exact.total_pages, 1);
    assert_eq!(exact.hyperlink_count, 1);
    let pdf = String::from_utf8_lossy(&exact.bytes);
    assert!(pdf.contains("/MediaBox [0 0 612.000 792.000]"));
    // The last line starts 90 pt above the bottom, with 8.4 pt Latin ascent.
    assert!(pdf.contains("72.000 81.600 Tm (Sign at https://example.org/sign) Tj"));
    let mut lines = printed_literals(&pdf);
    for n in 1..=34 {
        assert_eq!(
            lines.next().expect("contract clause"),
            format!("Clause {n}")
        );
    }
    assert_eq!(
        lines.collect::<Vec<_>>(),
        ["Acceptance", "Sign at https://example.org/sign", "1 / 1"]
    );

    options.page_selection = PdfPageSelection::parse("2")?;
    assert!(matches!(
        export_document_pdf(&doc, &options),
        Err(PdfExportError::InvalidPageRange { .. })
    ));
    options.section.margins.bottom_twips += 1;
    let signature = export_document_pdf(&doc, &options)?;
    assert_eq!(signature.total_pages, 2);
    assert_eq!(signature.exported_pages, [2]);
    assert_eq!(signature.hyperlink_count, 1);
    let pdf = String::from_utf8_lossy(&signature.bytes);
    assert_eq!(
        printed_literals(&pdf).collect::<Vec<_>>(),
        ["Acceptance", "Sign at https://example.org/sign", "2 / 2"]
    );
    assert!(pdf.contains("/URI (https://example.org/sign)"));

    options.page_selection = PdfPageSelection::parse("1")?;
    let clauses = export_document_pdf(&doc, &options)?;
    assert_eq!(clauses.hyperlink_count, 0);
    let pdf = String::from_utf8_lossy(&clauses.bytes);
    let lines: Vec<_> = printed_literals(&pdf).collect();
    assert_eq!(lines.len(), 35);
    assert_eq!(&lines[33..], ["Clause 34", "1 / 2"]);
    assert!(!pdf.contains("Acceptance"));
    assert!(!pdf.contains("example.org"));
    assert_eq!(doc.save()?, source);
    Ok(())
}

#[test]
fn selected_schedule_keeps_selectable_text_at_the_cmap_block_limit() -> TestResult {
    // Page one fills a 100-entry PDF bfchar block. The annex adds one BMP
    // character, one supplementary character and a repeat from page one.
    let schedule: String = ('\u{4e00}'..='\u{4e63}').collect();
    let doc = Document::open(&support::package_with_body(&format!(
        "<w:p><w:r><w:t>{schedule}</w:t></w:r></w:p>
         <w:p><w:pPr><w:pageBreakBefore/></w:pPr>
           <w:r><w:t>\u{4e64}\u{20000}\u{4e00}</w:t></w:r></w:p>"
    )))?;
    let mut codes = String::new();
    let mut block = String::from("100 beginbfchar\n");
    for unit in schedule.encode_utf16() {
        write!(codes, "{unit:04X}")?;
        writeln!(block, "<{unit:04X}> <{unit:04X}>")?;
    }
    block.push_str("endbfchar\n");

    let mut options = PdfExportOptions::default();
    let full = export_document_pdf(&doc, &options)?;
    assert_eq!(full.exported_pages, [1, 2]);
    let pdf = String::from_utf8_lossy(&full.bytes);
    assert!(pdf.contains(&block));
    assert_eq!(pdf.matches(" beginbfchar").count(), 3);
    assert!(pdf.contains("1 beginbfchar\n<4E64> <4E64>\nendbfchar"));
    assert!(pdf.contains("1 beginbfchar\n<D840DC00> <D840DC00>\nendbfchar"));
    assert!(pdf.contains("Tm <4E64D840DC004E00> Tj"));

    options.page_selection = PdfPageSelection::parse("1")?;
    let selected = export_document_pdf(&doc, &options)?;
    assert_eq!(selected.exported_pages, [1]);
    assert!(selected.used_unicode_font);
    let pdf = String::from_utf8_lossy(&selected.bytes);
    assert!(pdf.contains("/ToUnicode "));
    assert_eq!(pdf.matches(" beginbfchar").count(), 1);
    assert!(pdf.contains(&block));
    assert!(!pdf.contains("<4E64>"));
    assert!(!pdf.contains("D840DC00"));
    let drawn: String = pdf
        .lines()
        .filter_map(|line| line.split_once(" Tm <")?.1.strip_suffix("> Tj"))
        .collect();
    assert_eq!(drawn, codes);
    Ok(())
}

#[test]
fn continuation_preserves_comment_text_without_extending_page_selection() -> TestResult {
    let mut review = ReviewDocument::from_text("Payment due in thirty days.")?;
    let clean = export_review_pdf(&review, &PdfExportOptions::default())?;
    let mut note = String::new();
    for n in 1..=80 {
        write!(note, "Verify installment {n} before signing. ")?;
    }
    let timestamp = "2024-06-15T09:00:00Z";
    review.add_comment(Attribution::parse(7, "Legal", timestamp)?, &note, 0, 0, 7)?;
    review.reply_to_comment(
        7,
        Attribution::parse(8, "Finance", timestamp)?,
        "Internal estimate",
    )?;
    let original = review.clone();
    let mut options = PdfExportOptions {
        markup_mode: PdfMarkupMode::WithMarkup(MarkupOptions::with_selected_comments([7])),
        page_selection: PdfPageSelection::parse("1")?,
        ..PdfExportOptions::default()
    };
    let marked = export_review_pdf(&review, &options)?;
    assert_eq!(marked.total_pages, 1);
    assert_eq!(marked.exported_pages, [1]);
    assert_eq!(marked.markup_annotation_count, 1);
    let pdf = String::from_utf8_lossy(&marked.bytes);
    assert_eq!(pdf.matches("/Type /Page ").count(), 2);
    assert!(pdf.contains("/Subtype /Text /Name /Comment /F 4"));
    assert!(!pdf.contains("Finance"));
    assert!(!pdf.contains("Internal estimate"));

    let mut pages = pdf.split("/Type /Page ").skip(1);
    let mut body = printed_literals(pages.next().expect("contract page"));
    assert_eq!(body.next(), Some("Payment due in thirty days."));
    let mut extra = printed_literals(pages.next().expect("continuation sheet"));
    assert_eq!(
        extra.next(),
        Some(r"Markup Continuation - Page 1 \(part 1\)")
    );
    let first: String = body.collect();
    let rest: String = extra.collect();
    assert!(first.contains("Verify installment 1 "));
    assert!(rest.contains("Verify installment 80 "));
    assert_eq!(
        first + &rest,
        format!(r"[CMT #7] Legal \({timestamp}\): {note}")
    );

    options.page_selection = PdfPageSelection::parse("1-2")?;
    assert!(matches!(
        export_review_pdf(&review, &options),
        Err(PdfExportError::InvalidPageRange { .. })
    ));
    assert_eq!(
        export_review_pdf(&review, &PdfExportOptions::default())?,
        clean
    );
    assert_eq!(review, original);
    Ok(())
}
