//! B07 (#1071) reference edits and B08 (#1072) contract disclosures.
//! The review copy below explicitly includes the saved field results and notes.

mod support;

use setjoin_office_docx::footnote_ref_integrity as integrity;
use setjoin_office_docx::pagination::LayoutError;
use setjoin_office_docx::references::{
    CitationStyle,
    NoteKind::{Endnote, Footnote},
    ReferenceDocument, ReferenceError, Source,
};
use setjoin_office_docx::review::{Attribution, ReviewDocument};
use setjoin_office_docx::{
    export_document_pdf, export_review_pdf, Document, MarkupOptions, PdfExportError,
    PdfExportOptions, PdfMarkupMode, ReadOnlyReason,
};
use support::{package_with_body, unzip, WML};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn contract() -> Result<ReferenceDocument, ReferenceError> {
    let bytes = package_with_body(
        r#"<w:p><w:r><w:t xml:space="preserve">Draft Payment </w:t></w:r></w:p>
           <w:p><w:r><w:t xml:space="preserve">Delivery </w:t></w:r></w:p>
           <w:p><w:r><w:t xml:space="preserve">Refunds </w:t></w:r></w:p>
           <w:sectPr/>"#,
    );
    let mut doc = ReferenceDocument::open(&bytes)?;
    for (id, author, title) in [("fees", "Zhu", "Rates & Fees"), ("ship", "Ali", "Freight")] {
        doc.upsert_source(&Source {
            id: id.into(),
            author: author.into(),
            title: title.into(),
            year: "2025".into(),
        })?;
    }
    doc.insert_citation(0, "fees")?;
    doc.insert_citation(1, "ship")?;
    doc.insert_citation(2, "fees")?;
    doc.insert_bibliography()?;
    doc.insert_note(0, Footnote, "Due in 30 days")?;
    doc.insert_note(0, Endnote, "Bank charges")?;
    doc.insert_note(1, Endnote, "验收")?;
    doc.insert_note(2, Footnote, "Return (unused)")?;
    Ok(doc)
}

// Read the actual cached results. Opening a ReferenceDocument recomputes its
// display strings even when a stale field result remains in the package.
fn saved_paragraphs(bytes: &[u8]) -> Vec<String> {
    let parts = unzip(bytes);
    let xml = std::str::from_utf8(&parts["word/document.xml"]).expect("document XML");
    let body = roxmltree::Document::parse(xml).expect("well-formed document");
    body.descendants()
        .filter(|n| n.has_tag_name((WML, "p")))
        .map(|p| {
            let mut line = String::new();
            for n in p.descendants().filter(roxmltree::Node::is_element) {
                match n.tag_name().name() {
                    "t" => line.push_str(n.text().expect("clause or field result")),
                    "br" => line.push('\n'),
                    "footnoteReference" | "endnoteReference" => {
                        let kind = if n.has_tag_name((WML, "footnoteReference")) {
                            "F"
                        } else {
                            "E"
                        };
                        let id = n.attribute((WML, "id")).expect("note id");
                        line.push_str(&format!(" [{kind}{id}]"));
                    }
                    _ => {}
                }
            }
            line
        })
        .collect()
}

#[test]
fn moving_and_deleting_clauses_keeps_note_pairs_and_first_citation_order() -> TestResult {
    let mut doc = contract()?;
    doc.set_style(CitationStyle::Ieee)?;
    doc.move_paragraph(1, 0)?;
    let moved = doc.save()?;
    assert_eq!(
        saved_paragraphs(&moved),
        [
            "Delivery [1] [E1]",
            "Draft Payment [2] [F1] [E2]",
            "Refunds [2] [F2]",
            "[1] Ali, “Freight,” 2025.\n[2] Zhu, “Rates & Fees,” 2025.",
        ]
    );
    let mut reopened = ReferenceDocument::open(&moved)?;
    assert_eq!(reopened.style(), CitationStyle::Ieee);
    assert_eq!(
        reopened
            .notes()
            .iter()
            .map(|n| (n.kind, n.number, n.paragraph, n.text.as_str()))
            .collect::<Vec<_>>(),
        [
            (Endnote, 1, 0, "验收"),
            (Footnote, 1, 1, "Due in 30 days"),
            (Endnote, 2, 1, "Bank charges"),
            (Footnote, 2, 2, "Return (unused)"),
        ]
    );
    reopened.delete_paragraph(0)?;
    let saved = reopened.save()?;
    let parts = unzip(&saved);
    assert_eq!(
        integrity::validate(
            std::str::from_utf8(&parts["word/document.xml"])?,
            Some(std::str::from_utf8(&parts["word/footnotes.xml"])?),
            Some(std::str::from_utf8(&parts["word/endnotes.xml"])?),
        )?,
        integrity::Counts {
            footnotes: 2,
            endnotes: 1
        }
    );
    let final_doc = ReferenceDocument::open(&saved)?;
    assert_eq!(final_doc.notes()[1].text, "Bank charges");
    assert!(final_doc.sources().contains_key("ship"));
    assert_eq!(final_doc.bibliography().len(), 1);
    assert_eq!(final_doc.bibliography()[0].source_id, "fees");
    assert_eq!(
        saved_paragraphs(&saved),
        [
            "Draft Payment [1] [F1] [E1]",
            "Refunds [1] [F2]",
            "[1] Zhu, “Rates & Fees,” 2025.",
        ]
    );
    Ok(())
}

#[test]
fn repairing_a_repeated_source_refreshes_both_fields_without_changing_notes() -> TestResult {
    let mut doc = contract()?;
    let mut fees = doc.sources()["fees"].clone();
    let notes = doc.notes().to_vec();
    doc.remove_source("fees")?;
    let missing = doc.save()?;
    let mut reopened = ReferenceDocument::open(&missing)?;
    assert_eq!(
        reopened
            .diagnostics()
            .iter()
            .map(|d| (d.citation, d.paragraph, d.source_id.as_str()))
            .collect::<Vec<_>>(),
        [(0, 0, "fees"), (2, 2, "fees")]
    );
    assert_eq!(
        saved_paragraphs(&missing),
        [
            "Draft Payment [Missing source: fees] [F1] [E1]",
            "Delivery (Ali, 2025) [E2]",
            "Refunds [Missing source: fees] [F2]",
            "Ali. (2025). Freight.",
        ]
    );
    assert!(matches!(
        reopened.insert_note(99, Endnote, "Orphan"),
        Err(ReferenceError::Index)
    ));
    assert_eq!(reopened.save()?, missing);
    fees.year = "2026".into();
    reopened.upsert_source(&fees)?;
    let repaired = reopened.save()?;
    let restored = ReferenceDocument::open(&repaired)?;
    assert!(restored.diagnostics().is_empty());
    assert_eq!(restored.notes(), notes.as_slice());
    assert_eq!(restored.citations().len(), 3);
    assert_eq!(
        saved_paragraphs(&repaired),
        [
            "Draft Payment (Zhu, 2026) [F1] [E1]",
            "Delivery (Ali, 2025) [E2]",
            "Refunds (Zhu, 2026) [F2]",
            "Ali. (2025). Freight.\nZhu. (2026). Rates & Fees.",
        ]
    );
    Ok(())
}

#[test]
fn body_only_export_refuses_to_silently_drop_reference_parts() -> TestResult {
    let bytes = contract()?.save()?;
    let doc = Document::open(&bytes)?;
    let reasons = doc.read_only_reasons();
    for part in [
        "word/footnotes.xml",
        "word/endnotes.xml",
        "customXml/item1.xml",
    ] {
        assert!(reasons.contains(&ReadOnlyReason::UnsupportedPart(part.into())));
    }
    assert_eq!(
        export_document_pdf(&doc, &PdfExportOptions::default()),
        Err(PdfExportError::Layout(LayoutError::ReadOnlyDocument {
            reasons: reasons.to_vec(),
        }))
    );
    assert_eq!(ReferenceDocument::open(&bytes)?.save()?, bytes);
    Ok(())
}

// The writer emits one positioned text run per Tj line, before any callouts.
fn text_runs(pdf: &str) -> Vec<&str> {
    pdf.lines()
        .filter_map(|line| line.strip_suffix(" Tj"))
        .collect()
}

#[test]
fn clean_contract_keeps_selectable_notes_and_sources_while_removing_review_data() -> TestResult {
    let saved = contract()?.save()?;
    let doc = ReferenceDocument::open(&saved)?;
    let mut paragraphs = saved_paragraphs(&saved);
    for note in doc.notes() {
        let kind = match note.kind {
            Footnote => "F",
            Endnote => "E",
        };
        paragraphs.push(format!("[{kind}{}] {}", note.number, note.text));
    }
    let mut review = ReviewDocument::from_paragraphs(paragraphs)?;
    let reviewer = |id| Attribution::parse(id, "Counsel", "2025-04-10T12:00:00Z");
    review.track_deletion(0, 0, "Draft ".len(), reviewer(1)?)?;
    review.add_comment(reviewer(2)?, "Confirm deadline", 4, 0, 4)?;
    let before = review.clone();
    let clean = export_review_pdf(&review, &PdfExportOptions::default())?;
    assert_eq!(clean.markup_mode, PdfMarkupMode::CleanCopy);
    assert_eq!(clean.exported_pages, [1]);
    assert_eq!(clean.markup_annotation_count, 0);
    assert!(clean.used_unicode_font);
    assert!(clean.bytes.starts_with(b"%PDF-1.5\n"));
    assert!(clean.bytes.ends_with(b"%%EOF\n"));
    let pdf = String::from_utf8_lossy(&clean.bytes);
    let body = text_runs(&pdf);
    let operands: Vec<_> = body
        .iter()
        .map(|line| line.split_once(" Tm ").expect("positioned text").1)
        .collect();
    assert_eq!(
        operands,
        [
            r"(Payment \(Zhu, 2025\) [F1] [E1])",
            r"(Delivery \(Ali, 2025\) [E2])",
            r"(Refunds \(Zhu, 2025\) [F2])",
            r"(Ali. \(2025\). Freight.)",
            r"(Zhu. \(2025\). Rates & Fees.)",
            "([F1] Due in 30 days)",
            "([E1] Bank charges)",
            "([E2] )",
            "<9A8C6536>",
            r"([F2] Return \(unused\))",
        ]
    );
    for mapping in ["/ToUnicode", "<9A8C> <9A8C>", "<6536> <6536>"] {
        assert!(pdf.contains(mapping), "missing {mapping}");
    }
    for private in [
        "Draft",
        "Confirm deadline",
        "Counsel",
        "20250410120000",
        "/Subtype /Text",
    ] {
        assert!(!pdf.contains(private), "clean contract leaked {private}");
    }
    let marked = export_review_pdf(
        &review,
        &PdfExportOptions {
            markup_mode: PdfMarkupMode::WithMarkup(MarkupOptions::all()),
            ..PdfExportOptions::default()
        },
    )?;
    assert_eq!(marked.exported_pages, clean.exported_pages);
    assert_eq!(marked.markup_annotation_count, 2);
    let pdf = String::from_utf8_lossy(&marked.bytes);
    assert!(text_runs(&pdf).starts_with(&body));
    assert!(pdf.contains("/T (Counsel)"));
    assert!(pdf.contains("/M (D:20250410120000Z)"));
    assert!(pdf.contains("/Contents ([DEL #1] Draft )"));
    assert!(pdf.contains("/Contents ([CMT #2] Confirm deadline)"));
    assert_eq!(review, before);
    Ok(())
}
