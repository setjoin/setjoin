//! B10 (#1131) keeps the routing sheet in each DOCX and exports only the pass to PDF.

mod support;

use std::collections::BTreeMap;

use setjoin_office_docx::review::{Attribution, ReviewDocument};
use setjoin_office_docx::{
    apply_user_draft_edit, compute_data_table_content_sha256, export_document_pdf, generate_batch,
    parse_csv, retry_failed_rows, BatchConfigError, BatchError, BatchGenerationConfig,
    BatchRowError, BatchRowStatus, CsvOptions, DataTable, DataVersion, Document, DraftUserEdit,
    FieldMapping, MailMergeAttachment, MailMergeAttachmentSpec, MailMergeTemplate, MarkupOptions,
    MergeMapping, PageRange, PdfMarkupMode, PdfPageSelection, SourceEncoding,
};

fn passes() -> (MailMergeTemplate, DataTable, BatchGenerationConfig) {
    // The opening braces of the pass number are split across two Word runs.
    let package = support::package_with_body(
        "<w:p><w:r><w:t>Route to {{address}}</w:t></w:r></w:p>
         <w:p><w:pPr><w:pageBreakBefore/></w:pPr>
           <w:r><w:t>Pass {</w:t></w:r><w:r><w:t>{code}} for {{name}}</w:t></w:r>
         </w:p>",
    );
    let template = MailMergeTemplate::from_docx_bytes(&package).expect("two-page template");
    let csv = b"Email,Guest,Pass,Extras\n\
                ada@example.org,Ada & Co,0017,map\n\
                ben@example.org,Ben,0042,\"map,guide\"\n\
                cy@example.org,Cy,0098,guide\n";
    let table = parse_csv(csv, &CsvOptions::with_encoding(SourceEncoding::Utf8)).expect("guests");
    let mapping = MergeMapping::new(
        "Hello {{name}}, please bring pass {{code}}.",
        "Email",
        vec![
            FieldMapping::new("address", "Email", true),
            FieldMapping::new("name", "Guest", true),
            FieldMapping::new("code", "Pass", true),
        ],
    )
    .expect("guest fields");
    let mut config = BatchGenerationConfig::new("Entry pass {{code}}", mapping);
    config.expected_template_sha256 = Some(DataVersion::from_bytes(&package).to_string());
    config.expected_data_source_sha256 = Some(DataVersion::from_bytes(csv).to_string());
    config.expected_source_content_sha256 = compute_data_table_content_sha256(&table);
    config.pdf_options.page_selection = PdfPageSelection::Ranges(vec![PageRange::single(2)]);
    config.attachment_column = Some("Extras".into());
    for (key, text) in [("map", "North gate"), ("guide", "Doors open at noon")] {
        config.attachment_catalog.insert(
            key.into(),
            MailMergeAttachmentSpec::from_bytes(
                format!("{key}.txt"),
                "text/plain",
                text.as_bytes().to_vec(),
            ),
        );
    }
    (template, table, config)
}

#[test]
fn each_pass_matches_its_full_document_and_addressed_draft() {
    let (template, table, config) = passes();
    let batch = generate_batch(&template, &table, &config, &BTreeMap::new()).expect("merge");
    let map = MailMergeAttachment::from_bytes("map.txt", "text/plain", b"North gate").expect("map");
    let guide = MailMergeAttachment::from_bytes("guide.txt", "text/plain", b"Doors open at noon")
        .expect("guide");
    let guests = [
        (2, "ada@example.org", "Ada & Co", "0017", vec![map.clone()]),
        (
            3,
            "ben@example.org",
            "Ben",
            "0042",
            vec![map, guide.clone()],
        ),
        (4, "cy@example.org", "Cy", "0098", vec![guide]),
    ];
    assert_eq!(batch.rows.len(), guests.len());
    assert_eq!(batch.artifact_digests.len(), guests.len());
    for (row, (index, email, name, code, extras)) in batch.rows.iter().zip(guests) {
        assert_eq!(row.row_index, index);
        assert_eq!(row.status, BatchRowStatus::Generated, "{:?}", row.errors);
        assert!(row.errors.is_empty());
        assert!(batch.artifact_digests.contains_key(&index));
        let item = row.item.as_ref().expect("recipient output");
        assert_eq!(item.row_index, index);
        assert_eq!(item.recipient_email, email);
        for artifact in [&item.docx, &item.pdf] {
            assert_eq!(
                artifact.sha256,
                DataVersion::from_bytes(&artifact.bytes).as_str()
            );
        }

        let doc = Document::open(&item.docx.bytes).expect("reopen personalized DOCX");
        let pass = format!("Pass {code} for {name}");
        assert_eq!(
            support::paragraph_texts(&doc),
            [format!("Route to {email}"), pass.clone()]
        );
        let export = export_document_pdf(&doc, &config.pdf_options).expect("re-export pass");
        assert_eq!(export.total_pages, 2);
        assert_eq!(export.exported_pages, [2]);
        assert_eq!(export.markup_mode, PdfMarkupMode::CleanCopy);
        assert_eq!(item.pdf.bytes, export.bytes);
        let pdf = String::from_utf8_lossy(&item.pdf.bytes);
        assert!(pdf.starts_with("%PDF-1.5\n") && pdf.ends_with("%%EOF\n"));
        assert_eq!(pdf.matches("/Type /Page ").count(), 1);
        assert_eq!(pdf.matches(" Tj\n").count(), 1);
        assert!(pdf.contains(&format!("({pass}) Tj")));
        assert!(!pdf.contains("Route to") && !pdf.contains("@example.org"));
        assert!(!pdf.contains("/Subtype /Text"));

        let draft = &item.draft;
        draft
            .verify_binding(template.template_sha256(), table.version.as_str(), index)
            .expect("draft belongs to this source row");
        assert_eq!(draft.recipient_email, email);
        assert_eq!(draft.subject, format!("Entry pass {code}"));
        assert_eq!(
            draft.body_text,
            format!("Hello {name}, please bring pass {code}.")
        );
        assert_eq!(draft.attachments, extras);
        assert_eq!(
            draft.source_content_sha256,
            config.expected_source_content_sha256
        );
        assert_eq!(draft.config_sha256, batch.config_sha256);
        assert_eq!(draft.content_sha256, draft.compute_content_sha256());
        assert_eq!(draft.draft_version, 1);
        assert!(!draft.is_protected_from_overwrite());
    }
}

#[test]
fn review_merge_selects_the_same_page_as_the_reopened_accepted_copy() {
    let (_, table, mut config) = passes();
    let mut review = ReviewDocument::from_paragraphs([
        "Route to {{address}}",
        "Pass {{code}} for {{name}}",
        "Doors open at noon",
        "Archive {{code}}",
    ])
    .expect("review");
    let author =
        |id| Attribution::parse(id, "PrivateReviewer", "2024-06-15T09:15:00Z").expect("author");
    // Establish the old version with a break on the instructions and archive.
    review
        .track_paragraph_format_change(
            1,
            r#"<w:pageBreakBefore w:val="off"/><w:spacing w:before="777"/>"#,
            author(1),
        )
        .expect("old pass");
    for i in [2, 3] {
        review
            .track_paragraph_format_change(i, "<w:pageBreakBefore/>", author(i as u32))
            .expect("initial break");
    }
    review.accept_all();
    let old = review.clone();
    // Move one break to the pass. The last static break must remain in place.
    review
        .track_paragraph_format_change(
            1,
            r#"<w:keepLines/><w:pageBreakBefore/><w:spacing w:before="80"/>
               <w:jc w:val="center"/><w:rPr><w:vanish w:val="PrivateData"/></w:rPr>"#,
            author(4),
        )
        .expect("new pass");
    review
        .track_paragraph_format_change(2, r#"<w:pageBreakBefore w:val="0"/>"#, author(5))
        .expect("no break before instructions");
    let before = review.clone();
    let mut accepted = review.clone();
    accepted.accept_all();
    let mut rejected = review.clone();
    rejected.reject_all();
    assert_eq!(rejected, old);

    for (source, show_pass) in [(&review, true), (&accepted, true), (&rejected, false)] {
        let template = MailMergeTemplate::from_review_document(source).expect("review template");
        config.expected_template_sha256 = Some(template.template_sha256().to_owned());
        let batch = generate_batch(&template, &table, &config, &BTreeMap::new()).expect("page two");
        assert_eq!(batch.generated_count(), 3, "{:?}", batch.rows);
        for (row, code) in batch.rows.iter().zip(["0017", "0042", "0098"]) {
            let item = row.item.as_ref().expect("recipient");
            let xml = support::document_text(&item.docx.bytes);
            assert!(
                !xml.contains("Private")
                    && !xml.contains("pPrChange")
                    && !xml.contains("2024-06-15")
            );
            assert_eq!(xml.contains(r#"<w:spacing w:before="80"/>"#), show_pass);
            assert_eq!(xml.contains(r#"<w:spacing w:before="777"/>"#), !show_pass);
            let reopened = Document::open(&item.docx.bytes).expect("reopen full letter");
            assert_eq!(
                support::paragraph_texts(&reopened)[3],
                format!("Archive {code}")
            );
            let selected = export_document_pdf(&reopened, &config.pdf_options).expect("re-export");
            assert_eq!(selected.total_pages, 3);
            assert_eq!(selected.exported_pages, [2]);
            assert_eq!(selected.bytes, item.pdf.bytes);
            let pdf = String::from_utf8_lossy(&item.pdf.bytes);
            assert_eq!(pdf.contains(&format!("Pass {code} for")), show_pass);
            assert!(pdf.contains("Doors open at noon"));
            assert!(
                !pdf.contains("Route to") && !pdf.contains("Archive") && !pdf.contains("Private")
            );
        }
    }
    assert_eq!(review, before);
}

#[test]
fn retry_recovers_only_the_over_limit_guest_and_preserves_manual_edits() {
    let (template, table, mut config) = passes();
    config.limits.max_attachments_per_row = 1;
    let mut batch = generate_batch(&template, &table, &config, &BTreeMap::new()).expect("merge");
    assert_eq!(batch.generated_count(), 2);
    assert_eq!(batch.rows.len(), 3);
    let failed = &batch.rows[1];
    assert_eq!(failed.row_index, 3);
    assert_eq!(failed.status, BatchRowStatus::Failed);
    assert!(matches!(
        failed.errors.as_slice(),
        [BatchRowError::InvalidAttachment { .. }]
    ));
    assert!(failed.item.is_none());
    assert!(!batch.artifact_digests.contains_key(&3));

    let draft = &mut batch.rows[0].item.as_mut().expect("Ada's pass").draft;
    apply_user_draft_edit(
        draft,
        DraftUserEdit {
            body_text: Some("Meet me at the north gate.".into()),
            ..DraftUserEdit::default()
        },
    )
    .expect("edit draft");
    assert_eq!(draft.body_text, "Meet me at the north gate.");
    assert_eq!(draft.draft_version, 2);
    assert!(draft.user_modified);
    assert_eq!(draft.content_sha256, draft.compute_content_sha256());

    config.limits.max_attachments_per_row = 2;
    let mut changed = config.clone();
    changed.pdf_options.page_selection = PdfPageSelection::All;
    assert!(matches!(
        retry_failed_rows(&batch, &template, &table, &changed),
        Err(BatchError::ConfigDrift { .. })
    ));

    let retry =
        retry_failed_rows(&batch, &template, &table, &config).expect("retry with two extras");
    assert_eq!(retry.rows.len(), 3);
    assert_eq!(retry.rows[0].status, BatchRowStatus::SkippedUserModified);
    assert_eq!(
        retry.rows[2].status,
        BatchRowStatus::SkippedAlreadySucceeded
    );
    for i in [0, 2] {
        assert_eq!(retry.rows[i].attempt, 1);
        assert_eq!(retry.rows[i].item, batch.rows[i].item);
    }
    let recovered = &retry.rows[1];
    assert_eq!(recovered.status, BatchRowStatus::Generated);
    assert_eq!(recovered.row_index, 3);
    assert_eq!(recovered.attempt, 2);
    assert!(recovered.errors.is_empty());
    assert_eq!(
        recovered
            .item
            .as_ref()
            .expect("recovered pass")
            .recipient_email,
        "ben@example.org"
    );
    let fresh = generate_batch(&template, &table, &config, &BTreeMap::new()).expect("fresh merge");
    assert_eq!(recovered.item, fresh.rows[1].item);
    assert_eq!(retry.artifact_digests, fresh.artifact_digests);
}

#[test]
fn pdf_failure_leaves_no_partial_documents_or_drafts() {
    let (template, table, mut config) = passes();
    config.pdf_options.page_selection = PdfPageSelection::Ranges(vec![PageRange::single(3)]);
    let batch = generate_batch(&template, &table, &config, &BTreeMap::new()).expect("row results");
    assert_eq!(batch.rows.len(), 3);
    assert_eq!(batch.total_output_bytes, 0);
    assert!(batch.artifact_digests.is_empty());
    for row in batch.rows {
        assert_eq!(row.status, BatchRowStatus::Failed);
        assert!(row.item.is_none());
        assert!(matches!(
            row.errors.as_slice(),
            [BatchRowError::PdfExportError { detail }] if detail.contains("page 3 is out of bounds")
        ));
    }
}

#[test]
fn marked_up_pdf_request_is_rejected_before_generation() {
    let (template, table, mut config) = passes();
    config.pdf_options.markup_mode = PdfMarkupMode::WithMarkup(MarkupOptions::all());
    assert_eq!(
        generate_batch(&template, &table, &config, &BTreeMap::new()),
        Err(BatchError::Config(BatchConfigError::MarkupModeNotAllowed))
    );
}
