//! B08 print geometry for runs that share a PDF face but use different layout metrics.

mod support;

use setjoin_office_docx::pagination::{
    FontMetrics, FontSlot, LayoutConfig, Section, BUILTIN_FALLBACK_LABEL,
};
use setjoin_office_docx::{
    export_document_pdf, Document, PdfExportError, PdfExportOptions, PdfHyperlink, PdfPageSelection,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn selected_styled_runs_keep_configured_fallback_advances() -> TestResult {
    let run = |family: &str, text: &str| {
        format!(
            "<w:r><w:rPr><w:rFonts w:ascii='{family}'/><w:b/><w:i/><w:sz w:val='20'/></w:rPr>
               <w:t>{text}</w:t></w:r>"
        )
    };
    let source = support::package_with_body(&format!(
        "<w:p><w:r><w:rPr><w:rFonts w:eastAsia='SyntheticCjk'/></w:rPr><w:t>序</w:t></w:r></w:p>
         <w:p><w:pPr><w:pageBreakBefore/></w:pPr>{}{}{}{}</w:p>",
        run("SyntheticLatin", "AA"),
        run("Absent", "B"),
        run("Wide", "B"),
        run("SyntheticLatin", "EE"),
    ));
    let doc = Document::open(&source)?;
    let mut options = PdfExportOptions {
        section: Section::letter(),
        layout_config: LayoutConfig::default().with_fallback_font("Wide"),
        hyperlinks: vec![PdfHyperlink {
            paragraph_index: 1,
            text: "BB".into(),
            uri: "https://example.org/terms".into(),
        }],
        ..PdfExportOptions::default()
    };
    options
        .metrics
        .insert("Wide", FontMetrics::new(1000, 800, 200, 0, 1000));

    let full = export_document_pdf(&doc, &options)?;
    assert_eq!(full.exported_pages, [1, 2]);
    assert!(full.used_unicode_font);
    options.page_selection = PdfPageSelection::parse("2,2-2")?;
    let selected = export_document_pdf(&doc, &options)?;
    assert_eq!(selected.exported_pages, [2]);
    assert!(!selected.used_unicode_font);
    for result in [&full, &selected] {
        assert_eq!(result.diagnostics.len(), 1);
        let missing = result.diagnostics[0].missing_font().expect("missing font");
        assert_eq!((missing.paragraph_index, missing.run_index), (1, 1));
        assert_eq!(missing.slot, FontSlot::Ascii);
        assert_eq!(missing.family, "Absent");
        assert_eq!(missing.fallback, "Wide");
        assert_eq!(result.hyperlink_count, 1);
        let pdf = String::from_utf8_lossy(&result.bytes);
        // Both Bs use the same 10 pt advance. The surrounding letters use 5 pt each.
        assert_eq!(pdf.matches("/F4 10.000 Tf").count(), 3);
        assert!(pdf.contains("72.000 712.000 Tm (AA) Tj"));
        assert!(pdf.contains("82.000 712.000 Tm (BB) Tj"));
        assert!(pdf.contains("102.000 712.000 Tm (EE) Tj"));
        assert!(pdf.contains("/Subtype /Link /Rect [82.000 709.500 102.000 721.000]"));
    }

    options.page_selection = PdfPageSelection::parse("3")?;
    assert!(matches!(
        export_document_pdf(&doc, &options),
        Err(PdfExportError::InvalidPageRange { .. })
    ));
    let saved = doc.save()?;
    assert_eq!(saved, source);
    let reopened = Document::open(&saved)?;
    options.page_selection = PdfPageSelection::parse("2")?;
    assert_eq!(export_document_pdf(&reopened, &options)?, selected);
    Ok(())
}

#[test]
fn type0_span_switches_builtin_fallback_inside_one_styled_run() -> TestResult {
    let doc = Document::open(&support::package_with_body(
        "<w:p><w:r><w:rPr><w:rFonts w:ascii='Absent' w:eastAsia='SyntheticCjk'/>
           <w:i/><w:sz w:val='20'/></w:rPr><w:t>甲ΩΩ乙</w:t></w:r></w:p>",
    ))?;
    let options = PdfExportOptions {
        section: Section::letter(),
        hyperlinks: vec![PdfHyperlink {
            paragraph_index: 0,
            text: "ΩΩ".into(),
            uri: "https://example.org/symbols".into(),
        }],
        ..PdfExportOptions::default()
    };
    let result = export_document_pdf(&doc, &options)?;
    assert!(result.used_unicode_font);
    assert_eq!(result.diagnostics.len(), 1);
    let missing = result.diagnostics[0].missing_font().expect("missing font");
    assert_eq!(missing.fallback, BUILTIN_FALLBACK_LABEL);
    let pdf = String::from_utf8_lossy(&result.bytes);
    // All four characters use F5. Only the two Greek letters use half-width metrics.
    assert_eq!(pdf.matches("/F5 10.000 Tf").count(), 3);
    assert!(pdf.contains("72.000 711.200 Tm <7532> Tj"));
    assert!(pdf.contains("0.500000000 0 0.2 1 82.000 711.200 Tm <03A903A9> Tj"));
    assert!(pdf.contains("92.000 711.200 Tm <4E59> Tj"));
    assert!(pdf.contains("/Subtype /Link /Rect [82.000 708.700 92.000 720.200]"));
    Ok(())
}

#[test]
fn adjacent_fallback_links_meet_at_the_printed_glyph_after_reopening() -> TestResult {
    let source = support::package_with_body(
        "<w:p><w:r><w:t>Cover</w:t></w:r></w:p>
         <w:p><w:pPr><w:pageBreakBefore/></w:pPr>
           <w:r><w:rPr><w:rFonts w:ascii='Absent' w:eastAsia='SyntheticCjk'/>
             <w:i/><w:sz w:val='20'/></w:rPr><w:t>甲</w:t></w:r></w:p>",
    );
    let mut doc = Document::open(&source)?;
    doc.set_run_text(1, 0, "Ω甲")?;
    let mut options = PdfExportOptions {
        section: Section::letter(),
        hyperlinks: vec![
            PdfHyperlink {
                paragraph_index: 1,
                text: "Ω".into(),
                uri: "https://example.org/omega".into(),
            },
            PdfHyperlink {
                paragraph_index: 1,
                text: "甲".into(),
                uri: "https://example.org/jia".into(),
            },
        ],
        ..PdfExportOptions::default()
    };
    let full = export_document_pdf(&doc, &options)?;
    assert_eq!(full.exported_pages, [1, 2]);
    let reopened = Document::open(&doc.save()?)?;
    assert_eq!(export_document_pdf(&reopened, &options)?, full);
    options.page_selection = PdfPageSelection::parse("2")?;
    let selected = export_document_pdf(&reopened, &options)?;
    assert_eq!(selected.exported_pages, [2]);
    assert_eq!(export_document_pdf(&doc, &options)?, selected);

    for result in [&full, &selected] {
        let pdf = String::from_utf8_lossy(&result.bytes);
        assert_eq!(result.hyperlink_count, 2);
        assert!(pdf.contains("72.000 711.200 Tm <03A9> Tj"));
        assert!(pdf.contains("77.000 711.200 Tm <7532> Tj"));
        // The 5 pt fallback ends exactly where the 10 pt CJK cell starts.
        for (left, right, path) in [(72, 77, "omega"), (77, 87, "jia")] {
            let rect = format!("/Subtype /Link /Rect [{left}.000 708.700 {right}.000 720.200]");
            let uri = format!("/URI (https://example.org/{path})");
            assert!(pdf
                .lines()
                .any(|line| line.contains(&rect) && line.contains(&uri)));
            assert!(pdf.contains(&format!("{left}.000 710.000 m {right}.000 710.000 l S")));
        }
    }

    // A label with no horizontal extent must not borrow the adjacent link's cell.
    options
        .metrics
        .insert("Absent", FontMetrics::new(1000, 800, 200, 0, 0));
    let collapsed = export_document_pdf(&reopened, &options)?;
    assert_eq!(collapsed.hyperlink_count, 1);
    let pdf = String::from_utf8_lossy(&collapsed.bytes);
    assert!(!pdf.contains("/URI (https://example.org/omega)"));
    assert!(pdf.contains("/URI (https://example.org/jia)"));
    assert!(pdf.contains("/Subtype /Link /Rect [72.000 708.700 82.000 720.200]"));
    Ok(())
}
