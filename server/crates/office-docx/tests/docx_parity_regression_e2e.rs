//! Offline WordSet parity checks with synthetic gate evidence.
//! Native Word qualification requires a separate capture.

mod support;

use setjoin_office_docx::export_pdf::{
    export_document_pdf, export_layout_pdf, PdfExportError, PdfExportOptions, PdfExportResult,
    PdfHyperlink, PdfMarkupMode, PdfPageSelection,
};
use setjoin_office_docx::hyperlink_scheme_guard::{
    self as links, validate_hyperlink_target, HyperlinkScheme, MAX_TARGET_BYTES,
};
use setjoin_office_docx::ltsc_2024_roundtrip::{
    self as ltsc, relay_review_fixture, verify_roundtrip, WORD_BUILD,
};
use setjoin_office_docx::pagination::{LayoutDocument, LayoutError, LayoutParagraph, Section};
use setjoin_office_docx::toc_footnote_plan::{
    self as plan, build_outline, reindex_notes, NoteKind::Footnote, TocEntry, TocOptions,
};
use setjoin_office_docx::wordset_compat_gate::{self as gate, Comparison, Evidence, Metric, Usage};
use setjoin_office_docx::Document;

const NOW: i64 = 1_800_000_000;

fn evidence(build: &str) -> Evidence<'_> {
    let exact = Comparison {
        checks: 1,
        baseline_mismatches: 0,
        candidate_mismatches: 0,
    };
    Evidence {
        word_build: build,
        captured_at_utc: NOW,
        usage: Usage {
            xml_bytes: 8192,
            xml_nodes: 300,
            xml_depth: 10,
            styles: 2,
            style_depth: 1,
            expanded_property_bytes: 128,
        },
        macros_disabled: true,
        macro_executions: Some(0),
        page_counts: exact,
        pagination: exact,
        table_structure: exact,
        table_layout: exact,
        style_bindings: exact,
        style_layout: exact,
        toc: exact,
        mail_merge: exact,
        round_trip_xml: exact,
    }
}

// The closed relay package has no notes or heading styles. Its companion
// index names the first body line on each page of the accepted print proof.
fn index_parts(first: i32, second: i32) -> (String, String) {
    let document = support::wrap_document(&format!(
        r#"<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr>
          <w:r><w:t xml:space="preserve">Review delivery on </w:t></w:r>
          <w:del w:id="10"><w:r><w:delText>Monday</w:delText></w:r></w:del>
          <w:ins w:id="11"><w:r><w:t>Friday</w:t></w:r></w:ins>
          <w:r><w:footnoteReference w:id="{first}"/></w:r></w:p>
        <w:p><w:pPr><w:pStyle w:val="Heading2"/></w:pPr>
          <w:r><w:t>Handoff</w:t><w:footnoteReference w:id="{second}"/></w:r></w:p>
        <w:p><w:bookmarkStart w:id="1" w:name="_TOC2"/><w:bookmarkEnd w:id="1"/></w:p>"#
    ));
    let notes = format!(
        r#"<w:footnotes xmlns:w="{}">
          <w:footnote w:id="-1" w:type="separator"/>
          <w:footnote w:id="0" w:type="continuationSeparator"/>
          <w:footnote w:id="{second}"><w:p><w:r><w:t>Owner</w:t></w:r></w:p></w:footnote>
          <w:footnote w:id="{first}"><w:p><w:r><w:t>Day</w:t></w:r></w:p></w:footnote>
        </w:footnotes>"#,
        support::WML
    );
    (document, notes)
}

fn linked_index(entries: &[TocEntry]) -> (LayoutDocument, PdfExportOptions) {
    let mut layout = LayoutDocument::new(Section::letter());
    let mut options = PdfExportOptions::default();
    for entry in entries {
        let uri = format!("https://example.org/résumé#{}", entry.anchor);
        assert_eq!(validate_hyperlink_target(&uri), Ok(HyperlinkScheme::Https));
        layout.append_paragraph(
            LayoutParagraph::text(entry.text.clone()).with_page_break_before(entry.paragraph != 0),
        );
        options.hyperlinks.push(PdfHyperlink {
            paragraph_index: entry.paragraph,
            text: entry.text.clone(),
            uri,
        });
    }
    (layout, options)
}

// This exporter writes each ASCII page's stream and annotations immediately
// after its page dictionary. Check the destination on the same page as its label.
fn compare_index(proof: &PdfExportResult, index: &PdfExportResult) -> Comparison {
    let reference = String::from_utf8_lossy(&proof.bytes);
    let candidate = String::from_utf8_lossy(&index.bytes);
    let mut pages = reference.split("/Type /Page ").skip(1);
    let mut linked = candidate.split("/Type /Page ").skip(1);
    let mut mismatches = 0;
    for (label, anchor) in [("Review delivery on Friday", "_Toc3"), ("Handoff", "_Toc4")] {
        let text = format!("({label}) Tj");
        let target = format!("/URI (https://example.org/r%C3%A9sum%C3%A9#{anchor})");
        assert!(pages.next().expect("relay page").contains(&text));
        let page = linked.next().expect("index page");
        if !page.contains(&text)
            || !page.contains(&target)
            || page.matches("/Subtype /Link").count() != 1
        {
            mismatches += 1;
        }
    }
    assert!(pages.next().is_none());
    assert!(linked.next().is_none());
    Comparison {
        checks: 2,
        baseline_mismatches: 0,
        candidate_mismatches: mismatches,
    }
}

#[test]
fn relay_proof_and_reindexed_navigation_must_agree_page_by_page() {
    let fixture = relay_review_fixture().expect("relay package");
    let proof = verify_roundtrip(&fixture).expect("clean review proof");
    assert_eq!(proof.exported_pages, [1, 2]);
    assert_eq!(proof.markup_mode, PdfMarkupMode::CleanCopy);
    assert_eq!(proof.markup_annotation_count, 0);
    let pdf = String::from_utf8_lossy(&proof.bytes);
    assert!(pdf.contains("(Alex | Friday) Tj"));
    for excluded in ["Monday", "Confirm timing?", "Confirmed.", "/Subtype /Text"] {
        assert!(!pdf.contains(excluded), "review data leaked: {excluded}");
    }

    let (document, notes) = index_parts(2, 1);
    let rewritten = reindex_notes(&document, Some(&notes), None).expect("swap note IDs");
    let (expected_document, expected_notes) = index_parts(1, 2);
    assert_eq!(rewritten.document_xml, expected_document);
    assert_eq!(rewritten.footnotes_xml, Some(expected_notes));
    assert_eq!(
        rewritten
            .assignments
            .iter()
            .map(|a| (a.kind, a.old_id, a.new_id))
            .collect::<Vec<_>>(),
        [(Footnote, 2, 1), (Footnote, 1, 2)]
    );
    let entries = build_outline(&rewritten.document_xml, TocOptions::default()).expect("index");
    assert_eq!(
        entries,
        build_outline(&document, TocOptions::default()).expect("original index")
    );
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].section_number, "1");
    assert_eq!(entries[1].section_number, "1.1");

    let (layout, mut options) = linked_index(&entries);
    let index = export_layout_pdf(&layout, &options).expect("linked index");
    assert_eq!(index.exported_pages, proof.exported_pages);
    assert_eq!(index.hyperlink_count, 2);
    let build = format!("{WORD_BUILD}.20114");
    let mut run = evidence(&build);
    run.page_counts.candidate_mismatches = u32::from(index.total_pages != proof.total_pages);
    run.toc = compare_index(&proof, &index);
    assert_eq!(run.toc.candidate_mismatches, 0);
    assert_eq!(gate::validate(&run, NOW), Ok(()));

    // A valid URI on the wrong heading must fail even with unchanged pagination.
    let [first, second] = options
        .hyperlinks
        .first_chunk_mut::<2>()
        .expect("two links");
    std::mem::swap(&mut first.uri, &mut second.uri);
    let swapped = export_layout_pdf(&layout, &options).expect("swapped targets");
    assert_eq!(swapped.exported_pages, index.exported_pages);
    assert_eq!(swapped.hyperlink_count, 2);
    run.toc = compare_index(&proof, &swapped);
    assert_eq!(run.toc.candidate_mismatches, 2);
    assert_eq!(
        gate::validate(&run, NOW),
        Err(gate::Error::OutOfTolerance(Metric::Toc))
    );
}

#[test]
fn repacking_preserves_the_proof_but_a_changed_deletion_fails_xml_parity() {
    let fixture = relay_review_fixture().expect("relay package");
    let document = Document::open(&fixture).expect("inspect tracked document");
    assert!(matches!(
        export_document_pdf(&document, &PdfExportOptions::default()),
        Err(PdfExportError::Layout(LayoutError::ReadOnlyDocument { .. }))
    ));

    let proof = verify_roundtrip(&fixture).expect("review-aware proof");
    let mut parts: Vec<_> = support::unzip(&fixture).into_iter().collect();
    let compressed = support::package_from_parts(&parts);
    assert_ne!(compressed, fixture);
    assert_eq!(verify_roundtrip(&compressed), Ok(proof));

    let body = parts
        .iter()
        .position(|(name, _)| name == "word/document.xml")
        .expect("document part");
    let xml = String::from_utf8(parts[body].1.clone()).expect("WordprocessingML");
    let build = format!("{WORD_BUILD}.20114");
    let mut run = evidence(&build);
    for (old, new, error) in [
        (
            "Monday",
            "Tuesday",
            ltsc::Error::InvalidPart("word/document.xml"),
        ),
        (r#"w:id="11""#, r#"w:id="10""#, ltsc::Error::Revisions),
    ] {
        parts[body].1 = xml.replacen(old, new, 1).into_bytes();
        let result = verify_roundtrip(&support::package_from_parts(&parts));
        assert_eq!(result, Err(error));
        run.round_trip_xml.candidate_mismatches = u32::from(result.is_err());
        assert_eq!(
            gate::validate(&run, NOW),
            Err(gate::Error::OutOfTolerance(Metric::RoundTripXml))
        );
    }
    assert_eq!(verify_roundtrip(&fixture[..4]), Err(ltsc::Error::Package));
}

#[test]
fn outline_limits_and_broken_note_references_reject_partial_plans() {
    let (document, notes) = index_parts(2, 1);
    let mut options = TocOptions {
        max_depth: 1,
        max_entries: 1,
    };
    let top = build_outline(&document, options).expect("one top-level entry");
    assert_eq!(top.len(), 1);
    assert_eq!(top[0].text, "Review delivery on Friday");
    options.max_depth = 2;
    assert_eq!(
        build_outline(&document, options),
        Err(plan::Error::Limit("TOC entries"))
    );
    for depth in [0, 10] {
        options.max_depth = depth;
        assert_eq!(
            build_outline(&document, options),
            Err(plan::Error::Invalid("max depth"))
        );
    }

    for (first, error) in [
        (0, plan::Error::ReservedReference(Footnote, 0)),
        (1, plan::Error::DuplicateReference(Footnote, 1)),
        (3, plan::Error::OrphanDefinition(Footnote, 2)),
    ] {
        let (broken, _) = index_parts(first, 1);
        assert_eq!(reindex_notes(&broken, Some(&notes), None), Err(error));
    }
    assert_eq!(
        reindex_notes(&document, None, None),
        Err(plan::Error::MissingDefinition(Footnote, 1))
    );
}

#[test]
fn page_selection_filters_links_and_failed_exports_are_retryable() {
    let (document, _) = index_parts(1, 2);
    let entries = build_outline(&document, TocOptions::default()).expect("outline");
    let (layout, mut options) = linked_index(&entries);
    options.page_selection = PdfPageSelection::parse("2,2-2").expect("repeated page two");
    let selected = export_layout_pdf(&layout, &options).expect("selected page");
    assert_eq!(selected.total_pages, 2);
    assert_eq!(selected.exported_pages, [2]);
    assert_eq!(selected.hyperlink_count, 1);
    let pdf = String::from_utf8_lossy(&selected.bytes);
    assert_eq!(pdf.matches("/Subtype /Link").count(), 1);
    assert!(pdf.contains("(Handoff) Tj"));
    assert!(pdf.contains("/URI (https://example.org/r%C3%A9sum%C3%A9#_Toc4)"));
    assert!(!pdf.contains("_Toc3"));
    assert!(!pdf.contains("delivery"));

    for spec in ["0", "2-1", "1,,2"] {
        assert!(matches!(
            PdfPageSelection::parse(spec),
            Err(PdfExportError::InvalidPageRange { .. })
        ));
    }
    let mut invalid = options.clone();
    invalid.page_selection = PdfPageSelection::parse("1-3").expect("well-formed range");
    assert!(matches!(
        export_layout_pdf(&layout, &invalid),
        Err(PdfExportError::InvalidPageRange { .. })
    ));

    // Explicit targets are checked even when their page is omitted.
    for (target, error) in [
        ("ftp://example.org/doc", links::Error::UnsupportedScheme),
        ("https:///missing", links::Error::InvalidAuthority),
        ("mailto:missing", links::Error::InvalidMailbox),
    ] {
        assert_eq!(validate_hyperlink_target(target), Err(error));
        let mut bad_link = options.clone();
        bad_link.hyperlinks[0].uri = target.into();
        assert!(matches!(
            export_layout_pdf(&layout, &bad_link),
            Err(PdfExportError::UnsafeHyperlinkUri { uri, .. }) if uri == target
        ));
    }
    assert_eq!(export_layout_pdf(&layout, &options), Ok(selected));
}

#[test]
fn hyperlink_admission_counts_utf8_bytes_and_rejects_ambiguous_targets() {
    let prefix = "https://example.org/";
    let limit = format!(
        "{prefix}{}é",
        "a".repeat(MAX_TARGET_BYTES - prefix.len() - 2)
    );
    assert_eq!(
        validate_hyperlink_target(&limit),
        Ok(HyperlinkScheme::Https)
    );
    assert_eq!(
        validate_hyperlink_target(&(limit + "x")),
        Err(links::Error::TooLong)
    );
    assert_eq!(
        validate_hyperlink_target("http://example.org"),
        Ok(HyperlinkScheme::Http)
    );
    assert_eq!(
        validate_hyperlink_target("mailto:review@example.org?subject=Day%20two"),
        Ok(HyperlinkScheme::Mailto)
    );
    for (target, error) in [
        ("https://example.org/%2520", links::Error::InvalidEscape),
        ("https://example.org:00080/", links::Error::InvalidAuthority),
        (
            "mailto:review@example.org?cc=other@example.org",
            links::Error::InvalidMailQuery,
        ),
    ] {
        assert_eq!(validate_hyperlink_target(target), Err(error));
    }
}

#[test]
fn parity_requires_fresh_complete_evidence_and_no_layout_regression() {
    let build = format!("{WORD_BUILD}.20114");
    let mut run = evidence(&build);
    run.pagination = Comparison {
        checks: 50,
        baseline_mismatches: 1,
        candidate_mismatches: 1,
    };
    assert_eq!(gate::validate(&run, NOW + gate::MAX_AGE_SECONDS), Ok(()));
    assert_eq!(
        gate::validate(&run, NOW + gate::MAX_AGE_SECONDS + 1),
        Err(gate::Error::StaleCapture)
    );
    assert_eq!(gate::validate(&run, NOW - 1), Err(gate::Error::InvalidTime));
    assert_eq!(
        gate::validate(&evidence(WORD_BUILD), NOW),
        Err(gate::Error::InvalidBuild)
    );

    run.pagination.checks = 49;
    assert_eq!(
        gate::validate(&run, NOW),
        Err(gate::Error::OutOfTolerance(Metric::Pagination))
    );
    run.pagination.checks = 50;
    run.pagination.baseline_mismatches = 0;
    assert_eq!(
        gate::validate(&run, NOW),
        Err(gate::Error::Regression(Metric::Pagination))
    );
    run.pagination.candidate_mismatches = 0;
    for checks in [0, gate::MAX_CHECKS + 1] {
        run.toc.checks = checks;
        assert_eq!(
            gate::validate(&run, NOW),
            Err(gate::Error::InvalidCounts(Metric::Toc))
        );
    }
    run.toc.checks = gate::MAX_CHECKS;
    assert_eq!(gate::validate(&run, NOW), Ok(()));
    for executions in [None, Some(1)] {
        run.macro_executions = executions;
        assert_eq!(gate::validate(&run, NOW), Err(gate::Error::UnsafeMacros));
    }
}
