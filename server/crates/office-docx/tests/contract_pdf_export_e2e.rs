//! WordSet contract export through the body editor, pagination and PDF writer.
//! The standalone part guards do not grant permission to export a partial body.

mod support;

use setjoin_office_docx::pagination::{HeaderFooterBinding, HeaderFooterContent, LayoutError};
use setjoin_office_docx::review::{Attribution, ReviewDocument};
use setjoin_office_docx::{
    export_document_pdf, export_review_pdf, header_footer_guard as headers,
    media_embed_budget_guard as media, table_nesting_guard as tables, Document, EditError,
    MarkupOptions, PageRange, PdfExportError, PdfExportOptions, PdfMarkupMode, PdfPageSelection,
    SaveError,
};

const CLAUSE: &str = "<w:p><w:r><w:t>Agreement</w:t></w:r></w:p>";
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";

fn contract() -> Vec<u8> {
    support::package_with_body(&format!(
        "{CLAUSE}
         <w:p><w:pPr><w:pageBreakBefore/></w:pPr>
           <w:r><w:t>Exhibit 合同 https://example.org/exhibit</w:t></w:r></w:p>
         <w:p><w:pPr><w:pageBreakBefore/></w:pPr>
           <w:r><w:t>Signatures</w:t></w:r></w:p>"
    ))
}

#[test]
fn selecting_boundary_pages_preserves_numbering_and_omits_exhibit_resources() {
    let bytes = contract();
    assert_eq!(media::inspect(&bytes), Ok(media::Report::default()));
    let doc = Document::open(&bytes).expect("editable contract");
    let mut options = PdfExportOptions::default();
    options.section.footers =
        HeaderFooterBinding::new().with_odd(HeaderFooterContent::page_of_total());
    let full = export_document_pdf(&doc, &options).expect("full contract");
    assert_eq!(full.exported_pages, [1, 2, 3]);
    assert_eq!(full.hyperlink_count, 1);
    assert!(full.used_unicode_font);
    let pdf = String::from_utf8_lossy(&full.bytes);
    assert!(pdf.contains("<5408540C> Tj"));
    assert!(pdf.contains("/URI (https://example.org/exhibit)"));
    assert!(pdf.contains("(2 / 3) Tj"));

    options.page_selection = PdfPageSelection::parse("3, 1, 3").expect("overlapping selection");
    let selected = export_document_pdf(&doc, &options).expect("boundary pages");
    assert_eq!(selected.total_pages, 3);
    assert_eq!(selected.exported_pages, [1, 3]);
    assert_eq!(selected.markup_mode, PdfMarkupMode::CleanCopy);
    assert_eq!(selected.markup_annotation_count, 0);
    assert_eq!(selected.hyperlink_count, 0);
    assert!(!selected.used_unicode_font);
    assert!(selected.bytes.starts_with(b"%PDF-1.5\n"));
    assert!(selected.bytes.ends_with(b"%%EOF\n"));
    let pdf = String::from_utf8_lossy(&selected.bytes);
    let mut pages = pdf.split("/Type /Page ").skip(1);
    let first = pages.next().expect("first page");
    let last = pages.next().expect("last page");
    assert!(pages.next().is_none());
    assert!(first.contains("(Agreement) Tj") && first.contains("(1 / 3) Tj"));
    assert!(last.contains("(Signatures) Tj") && last.contains("(3 / 3) Tj"));
    for omitted in [
        "Exhibit",
        "5408540C",
        "/ToUnicode",
        "/Subtype /Link",
        "example.org",
        "(2 / 3)",
    ] {
        assert!(!pdf.contains(omitted), "omitted exhibit leaked {omitted}");
    }
    assert_eq!(doc.save().expect("unchanged source"), bytes);
}

#[test]
fn invalid_ranges_and_exhausted_body_height_leave_export_retryable() {
    let bytes = contract();
    let doc = Document::open(&bytes).expect("editable contract");
    let options = PdfExportOptions::default();
    let baseline = export_document_pdf(&doc, &options).expect("baseline");
    for ranges in [
        vec![],
        vec![PageRange::single(0)],
        vec![PageRange::range(3, 2)],
        vec![PageRange::single(1), PageRange::range(3, 4)],
        vec![PageRange::single(usize::MAX)],
    ] {
        let invalid = PdfExportOptions {
            page_selection: PdfPageSelection::Ranges(ranges),
            ..options.clone()
        };
        assert!(matches!(
            export_document_pdf(&doc, &invalid),
            Err(PdfExportError::InvalidPageRange { .. })
        ));
    }
    let mut invalid = options.clone();
    let section = &mut invalid.section;
    section.header_height_twips = section.page_dimensions().height_twips
        - section.header_distance_twips
        - section.footer_distance_twips
        - section.footer_height_twips;
    assert!(matches!(
        export_document_pdf(&doc, &invalid),
        Err(PdfExportError::Layout(LayoutError::InvalidSection {
            section_index: 0,
            ..
        }))
    ));
    assert_eq!(
        export_document_pdf(&doc, &options).expect("retry"),
        baseline
    );
    assert!(!doc.is_modified());
    assert_eq!(doc.save().expect("original package"), bytes);
}

#[test]
fn review_page_bounds_follow_the_accepted_contract_in_both_modes() {
    let draft = "Draft clause\n".repeat(100);
    let mut review = ReviewDocument::from_text(&format!("{draft}Agreement")).expect("draft");
    let mut options = PdfExportOptions {
        page_selection: PdfPageSelection::Ranges(vec![PageRange::single(2)]),
        ..PdfExportOptions::default()
    };
    let before = export_review_pdf(&review, &options).expect("second page before deletion");
    assert_eq!(before.exported_pages, [2]);

    let author = Attribution::parse(1, "Reviewer", "2024-06-15T09:00:00Z").expect("author");
    review
        .track_deletion(0, 0, draft.chars().count(), author)
        .expect("remove draft clauses");
    let original = review.clone();
    for mode in [
        PdfMarkupMode::CleanCopy,
        PdfMarkupMode::WithMarkup(MarkupOptions::all()),
    ] {
        options.markup_mode = mode;
        assert!(matches!(
            export_review_pdf(&review, &options),
            Err(PdfExportError::InvalidPageRange { .. })
        ));
    }
    let clean = PdfExportOptions::default();
    let accepted = export_review_pdf(&review, &clean).expect("accepted contract");
    let plain = Document::open(&support::package_with_body(CLAUSE)).expect("plain contract");
    assert_eq!(accepted.total_pages, 1);
    assert_eq!(
        accepted.bytes,
        export_document_pdf(&plain, &clean)
            .expect("plain PDF")
            .bytes
    );
    assert_eq!(review, original);
}

fn assert_read_only(bytes: &[u8], code: &str, detail_prefix: &str) {
    let mut doc = Document::open(bytes).expect("open for read-only fallback");
    assert!(!doc.is_editable());
    assert!(doc.paragraphs().is_none());
    let reasons = doc.read_only_reasons().to_vec();
    assert!(
        reasons
            .iter()
            .any(|r| r.code() == code && r.detail().starts_with(detail_prefix)),
        "missing {code} for {detail_prefix} in {reasons:?}"
    );
    for markup_mode in [
        PdfMarkupMode::CleanCopy,
        PdfMarkupMode::WithMarkup(MarkupOptions::all()),
    ] {
        let options = PdfExportOptions {
            markup_mode,
            page_selection: PdfPageSelection::Ranges(vec![PageRange::single(1)]),
            ..PdfExportOptions::default()
        };
        assert_eq!(
            export_document_pdf(&doc, &options),
            Err(PdfExportError::Layout(LayoutError::ReadOnlyDocument {
                reasons: reasons.clone(),
            }))
        );
    }
    assert_eq!(
        doc.set_paragraph_text(0, "Replacement"),
        Err(EditError::ReadOnly {
            reasons: reasons.clone()
        })
    );
    assert_eq!(doc.save(), Err(SaveError::ReadOnly { reasons }));
    assert!(!doc.is_modified());
}

#[test]
fn matching_header_and_footer_parts_still_require_read_only_fallback() {
    let w = support::WML;
    let rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    let xml = format!(
        "<w:document xmlns:w='{w}' xmlns:r='{rel}'><w:body>{CLAUSE}
           <w:sectPr><w:headerReference w:type='default' r:id='h'/>
             <w:footerReference w:type='default' r:id='f'/></w:sectPr>
         </w:body></w:document>"
    );
    let rels = support::document_rels().replace(
        "</Relationships>",
        &format!(
            "<Relationship Id='h' Type='{rel}/header' Target='header1.xml'/>
             <Relationship Id='f' Type='{rel}/footer' Target='footer1.xml'/></Relationships>"
        ),
    );
    let header = format!("<w:hdr xmlns:w='{w}'><w:p/></w:hdr>");
    let footer = format!("<w:ftr xmlns:w='{w}'><w:p/></w:ftr>");
    let parts = [
        ("word/header1.xml", header.as_str()),
        ("word/footer1.xml", footer.as_str()),
    ];
    assert_eq!(
        headers::validate(&xml, Some(&rels), &parts),
        Ok(headers::Counts {
            headers: 1,
            footers: 1
        })
    );
    assert_eq!(
        headers::validate(&xml, Some(&rels), &parts[..1]),
        Err(headers::Error::UnmatchedPart)
    );
    let bytes = support::package_with_parts(
        "",
        &[
            ("word/document.xml", xml.as_bytes()),
            ("word/_rels/document.xml.rels", rels.as_bytes()),
            ("word/header1.xml", header.as_bytes()),
            ("word/footer1.xml", footer.as_bytes()),
        ],
    );
    assert_eq!(media::inspect(&bytes), Ok(media::Report::default()));
    assert_read_only(&bytes, "unsupported_part", "word/header1.xml");
}

#[test]
fn table_depth_is_inclusive_but_neither_package_can_export_just_the_clause() {
    let cap = tables::MAX_TABLE_DEPTH;
    for depth in [cap, cap + 1] {
        let open = "<w:tbl><w:tblGrid><w:gridCol w:w='720'/></w:tblGrid><w:tr><w:tc>".repeat(depth);
        let close = "<w:p/></w:tc></w:tr></w:tbl>".repeat(depth);
        let bytes = support::package_with_body(&format!("{CLAUSE}{open}{close}"));
        let xml = support::document_text(&bytes);
        if depth == cap {
            assert_eq!(
                tables::validate(&xml),
                Ok(tables::Report {
                    tables: cap,
                    max_depth: cap,
                    max_columns: 1,
                    rows: cap,
                    cells: cap,
                    grid_slots: cap,
                })
            );
        } else {
            assert_eq!(
                tables::validate(&xml),
                Err(tables::Error::Limit("table depth"))
            );
        }
        assert_read_only(&bytes, "unsupported_element", "w:body/w:tbl");
    }
}

fn media_parts() -> Vec<(String, Vec<u8>)> {
    let mut parts = support::base_parts();
    parts.push((
        "word/document.xml".into(),
        support::wrap_document(CLAUSE).into_bytes(),
    ));
    parts
}

#[test]
fn unreferenced_images_consume_the_full_part_budget_and_prevent_partial_export() {
    let mut parts = media_parts();
    for i in 0..media::MAX_MEDIA_PARTS {
        parts.push((format!("word/media/image{i}.png"), PNG.to_vec()));
    }
    let bytes = support::raw_stored_zip(&parts);
    let size = media::MAX_MEDIA_PARTS * PNG.len();
    assert_eq!(
        media::inspect(&bytes),
        Ok(media::Report {
            media_parts: media::MAX_MEDIA_PARTS,
            compressed_media_bytes: size,
            media_bytes: size,
        })
    );
    assert_read_only(&bytes, "unsupported_part", "word/media/");
    parts.push(("word/media/extra.png".into(), PNG.to_vec()));
    let over = support::raw_stored_zip(&parts);
    assert_eq!(media::inspect(&over), Err(media::Error::CountLimit));
    assert_read_only(&over, "unsupported_part", "word/media/");
}

#[test]
fn media_inflation_and_expanded_byte_caps_are_independent() {
    let mut image = PNG.to_vec();
    image.resize(128 * 1024, 0);
    let compressed = support::package_with_parts(CLAUSE, &[("word/media/blank.png", &image)]);
    assert_eq!(
        media::inspect(&compressed),
        Err(media::Error::InflationRatio)
    );
    assert_read_only(&compressed, "unsupported_part", "word/media/blank.png");

    // A varying prefix keeps the large padded parts below the inflation ratio.
    let mut image = PNG.to_vec();
    image.extend(
        (0..=u16::MAX)
            .flat_map(u16::to_le_bytes)
            .cycle()
            .take(512 * 1024),
    );
    image.resize(media::MAX_MEDIA_PART_BYTES + 1, 0);
    let over = support::package_with_parts(CLAUSE, &[("word/media/large.png", &image)]);
    assert_eq!(media::inspect(&over), Err(media::Error::SizeLimit));
    assert_read_only(&over, "unsupported_part", "word/media/large.png");

    image.pop();
    let mut parts = media_parts();
    parts.push(("word/media/first.png".into(), image.clone()));
    parts.push(("word/media/second.png".into(), image));
    let full = support::build_parts(&parts);
    let report = media::inspect(&full).expect("inclusive media limits");
    assert_eq!(report.media_bytes, media::MAX_MEDIA_BYTES);
    assert_read_only(&full, "unsupported_part", "word/media/first.png");
    parts.push(("word/media/extra.png".into(), PNG.to_vec()));
    let over = support::build_parts(&parts);
    assert_eq!(media::inspect(&over), Err(media::Error::SizeLimit));
    assert_read_only(&over, "unsupported_part", "word/media/extra.png");
}
