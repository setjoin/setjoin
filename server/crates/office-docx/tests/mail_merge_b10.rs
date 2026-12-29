//! B10 (#1131) integration tests: per-recipient independent DOCX, `CleanCopy`
//! PDF, and protected editable email draft generation.
//!
//! All inputs are synthetic with historical timestamps (`2024-06-15`). Zero
//! real email sending, network sockets, DB, or filesystem writes occur.

mod support;

use std::collections::BTreeMap;
use std::io::Read;

use flate2::read::ZlibDecoder;
use setjoin_office_docx::mail_merge::{Cell, DataRow};
use setjoin_office_docx::review::{Attribution, ReviewDocument};
use setjoin_office_docx::{
    apply_user_draft_edit, compute_data_table_content_sha256, generate_batch, parse_csv,
    retry_failed_rows, BatchConfigError, BatchError, BatchGenerationConfig, BatchOutputLimits,
    BatchRowError, BatchRowStatus, CsvOptions, Document, DraftUserEdit, FieldMapping,
    MailMergeAttachment, MailMergeAttachmentSpec, MailMergeDraft, MailMergeTemplate, MarkupOptions,
    MergeMapping, PdfMarkupMode, RowDiagnostic, SourceEncoding,
};

fn cfg_for(
    subject_template: impl Into<String>,
    body_mapping: MergeMapping,
    table: &setjoin_office_docx::DataTable,
) -> BatchGenerationConfig {
    let mut cfg = BatchGenerationConfig::new(subject_template, body_mapping);
    cfg.expected_source_content_sha256 = compute_data_table_content_sha256(table);
    cfg
}

fn pin_table(
    cfg: &BatchGenerationConfig,
    table: &setjoin_office_docx::DataTable,
) -> BatchGenerationConfig {
    let mut pinned = cfg.clone();
    pinned.expected_source_content_sha256 = compute_data_table_content_sha256(table);
    pinned
}

fn make_docx_from_body(body_xml: &str) -> Vec<u8> {
    support::package_with_body(body_xml)
}

fn sha256_of(bytes: &[u8]) -> String {
    // Reuse a generated artifact or compute via attachment helper for exact match.
    MailMergeAttachment::from_bytes("check.bin", "application/octet-stream", bytes)
        .expect("digest helper")
        .sha256
}

fn assert_valid_clean_pdf(bytes: &[u8]) {
    assert!(bytes.starts_with(b"%PDF-1.5\n"), "missing PDF 1.5 header");
    assert!(bytes.ends_with(b"%%EOF\n"), "missing EOF marker");
    let text = String::from_utf8_lossy(bytes);
    assert!(text.contains("startxref\n"), "missing startxref");
    assert!(text.contains("/Type /Catalog"), "missing catalog");
    assert!(
        !text.contains("/Subtype /Text"),
        "CleanCopy PDF must not contain review text annotations"
    );
}

fn pdf_searchable_text(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut cursor = 0usize;
    let marker = b"stream\n";
    let end_marker = b"\nendstream";
    while let Some(rel) = bytes[cursor..]
        .windows(marker.len())
        .position(|w| w == marker)
    {
        let start = cursor + rel + marker.len();
        let header = String::from_utf8_lossy(&bytes[cursor..start]);
        let Some(end_rel) = bytes[start..]
            .windows(end_marker.len())
            .position(|w| w == end_marker)
        else {
            break;
        };
        let payload = &bytes[start..start + end_rel];
        if header.contains("/FlateDecode") {
            let mut decoder = ZlibDecoder::new(payload);
            let mut decoded = Vec::new();
            decoder
                .read_to_end(&mut decoded)
                .expect("decompress stream");
            out.push_str(&String::from_utf8_lossy(&decoded));
        } else {
            out.push_str(&String::from_utf8_lossy(payload));
        }
        out.push('\n');
        cursor = start + end_rel + end_marker.len();
    }
    out.push_str(&String::from_utf8_lossy(bytes));
    out
}

fn sample_body_mapping() -> MergeMapping {
    MergeMapping::new(
        "Hello {{name}}, invoice {{invoice}} dated {{date}} is ready.",
        "email",
        vec![
            FieldMapping::new("name", "Name", true),
            FieldMapping::new("invoice", "Invoice", true),
            FieldMapping::new("date", "Date", true),
        ],
    )
    .expect("valid mapping")
}

fn sample_csv_table() -> setjoin_office_docx::DataTable {
    let csv = b"email,Name,Invoice,Date,Attachment\n\
alice@example.com,Alice,INV-001,2024-06-15,terms\n\
bob@example.com,Bob \xe5\xbc\xa0\xe4\xb8\x89,INV-002,2024-06-16,\"terms,schedule\"\n";
    parse_csv(csv, &CsvOptions::with_encoding(SourceEncoding::Utf8)).expect("valid csv")
}

fn sample_template_docx() -> Vec<u8> {
    make_docx_from_body(
        r#"    <w:p><w:r><w:t xml:space="preserve">Dear {{name}},</w:t></w:r></w:p>
    <w:p><w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">Invoice: {{invoice}}</w:t></w:r><w:r><w:t xml:space="preserve"> on {{date}}</w:t></w:r></w:p>"#,
    )
}

#[test]
fn one_row_generates_one_independent_docx_cleancopy_pdf_and_draft_with_binding() {
    let tpl_bytes = sample_template_docx();
    let template = MailMergeTemplate::from_docx_bytes(&tpl_bytes).expect("template");
    let table = sample_csv_table();

    let terms_bytes = b"Synthetic terms v1 (2024-06-15)".to_vec();
    let schedule_bytes = b"Synthetic schedule v1 (2024-06-15)".to_vec();
    let cover_bytes = b"Synthetic cover v1".to_vec();

    let mut config = cfg_for(
        "Invoice {{invoice}} for {{name}}",
        sample_body_mapping(),
        &table,
    );
    config.expected_template_sha256 = Some(template.template_sha256().to_string());
    config.expected_data_source_sha256 = Some(table.version.as_str().to_string());
    config.common_attachments.push(
        MailMergeAttachmentSpec::from_bytes("cover.txt", "text/plain", cover_bytes.clone())
            .with_expected_sha256(sha256_of(&cover_bytes)),
    );
    config.attachment_column = Some("Attachment".to_string());
    config.attachment_catalog.insert(
        "terms".to_string(),
        MailMergeAttachmentSpec::from_bytes("terms.txt", "text/plain", terms_bytes.clone())
            .with_expected_sha256(sha256_of(&terms_bytes)),
    );
    config.attachment_catalog.insert(
        "schedule".to_string(),
        MailMergeAttachmentSpec::from_bytes("schedule.txt", "text/plain", schedule_bytes.clone())
            .with_expected_sha256(sha256_of(&schedule_bytes)),
    );

    let batch = generate_batch(&template, &table, &config, &BTreeMap::new()).expect("batch ok");
    assert_eq!(batch.generated_count(), 2);
    assert_eq!(batch.failed_count(), 0);
    assert_eq!(batch.skipped_user_modified_count(), 0);
    assert_eq!(batch.skipped_already_succeeded_count(), 0);
    assert_eq!(batch.template_sha256, sha256_of(&tpl_bytes));
    assert_eq!(batch.data_source_sha256, table.version.as_str());

    let row0 = &batch.rows[0];
    let row1 = &batch.rows[1];
    assert_eq!(row0.status, BatchRowStatus::Generated);
    assert_eq!(row0.attempt, 1);
    assert_eq!(row1.status, BatchRowStatus::Generated);
    assert_eq!(row1.attempt, 1);

    let item0 = row0.item.as_ref().expect("item 0");
    let item1 = row1.item.as_ref().expect("item 1");

    // Verify independent artifacts and non-mixing across recipients.
    assert_ne!(item0.docx.sha256, item1.docx.sha256);
    assert_ne!(item0.pdf.sha256, item1.pdf.sha256);
    assert_eq!(item0.docx.sha256, sha256_of(&item0.docx.bytes));
    assert_eq!(item0.pdf.sha256, sha256_of(&item0.pdf.bytes));
    assert_eq!(item1.docx.sha256, sha256_of(&item1.docx.bytes));
    assert_eq!(item1.pdf.sha256, sha256_of(&item1.pdf.bytes));

    // Reopen every generated DOCX and verify merged text + preserved run style.
    let doc0 = Document::open(&item0.docx.bytes).expect("reopen doc 0");
    assert!(doc0.is_editable());
    let paras0 = doc0.paragraphs().expect("paras 0");
    assert_eq!(paras0[0].text(), "Dear Alice,");
    assert_eq!(paras0[1].text(), "Invoice: INV-001 on 2024-06-15");
    assert!(paras0[1].runs()[0].style().bold);

    let doc1 = Document::open(&item1.docx.bytes).expect("reopen doc 1");
    assert!(doc1.is_editable());
    let paras1 = doc1.paragraphs().expect("paras 1");
    assert_eq!(paras1[0].text(), "Dear Bob 张三,");
    assert_eq!(paras1[1].text(), "Invoice: INV-002 on 2024-06-16");

    // Validate CleanCopy PDFs.
    assert_valid_clean_pdf(&item0.pdf.bytes);
    assert_valid_clean_pdf(&item1.pdf.bytes);
    let pdf0_text = pdf_searchable_text(&item0.pdf.bytes);
    assert!(pdf0_text.contains("Alice"));
    assert!(pdf0_text.contains("INV-001"));
    assert!(!pdf0_text.contains("INV-002"));

    // Verify drafts & bindings.
    assert_eq!(item0.draft.recipient_email, "alice@example.com");
    assert_eq!(item0.draft.subject, "Invoice INV-001 for Alice");
    assert_eq!(
        item0.draft.body_text,
        "Hello Alice, invoice INV-001 dated 2024-06-15 is ready."
    );
    assert_eq!(item0.draft.attachments.len(), 2);
    assert_eq!(item0.draft.attachments[0].filename, "cover.txt");
    assert_eq!(item0.draft.attachments[1].filename, "terms.txt");
    assert_eq!(item0.draft.attachments[1].sha256, sha256_of(&terms_bytes));
    assert_eq!(item0.draft.draft_version, 1);
    assert!(!item0.draft.user_modified);
    assert!(!item0.draft.is_protected_from_overwrite());
    assert!(item0
        .draft
        .verify_binding(
            template.template_sha256(),
            table.version.as_str(),
            item0.row_index,
        )
        .is_ok());

    assert_eq!(item1.draft.recipient_email, "bob@example.com");
    assert_eq!(item1.draft.attachments.len(), 3);
    assert_eq!(item1.draft.attachments[2].filename, "schedule.txt");
    assert_eq!(
        item1.draft.attachments[2].sha256,
        sha256_of(&schedule_bytes)
    );
}

#[test]
fn review_template_cleancopy_pdf_and_docx_never_leak_revisions_or_comments() {
    let mut review = ReviewDocument::from_paragraphs([
        "Dear {{name}}, approved amount is {{invoice}}.",
        "Closing note for {{date}}.",
    ])
    .expect("review doc");

    let rev_author = "SECRET_REVIEWER_LEGAL_2024";
    let rev_ts = "2024-06-15T09:15:00Z";
    review
        .track_deletion(
            0,
            15,
            24,
            Attribution::parse(101, rev_author, rev_ts).expect("attr"),
        )
        .expect("delete rev");
    review
        .track_insertion(
            0,
            24,
            "FINAL_SECRET_INS",
            Attribution::parse(102, "INTERNAL_FINANCE_EDITOR", "2024-06-15T09:20:00Z")
                .expect("attr"),
        )
        .expect("insert rev");
    let root = 201u32;
    review
        .add_comment(
            Attribution::parse(root, "COMPLIANCE_OFFICER_X", "2024-06-15T09:25:00Z").expect("attr"),
            "CONFIDENTIAL_COMMENT_BODY_DO_NOT_LEAK",
            0,
            0,
            4,
        )
        .expect("comment");
    review
        .reply_to_comment(
            root,
            Attribution::parse(202, "CFO_PRIVATE_NAME", "2024-06-15T09:30:00Z").expect("attr"),
            "HIDDEN_REPLY_BODY_DO_NOT_LEAK",
        )
        .expect("reply");

    let template = MailMergeTemplate::from_review_document(&review).expect("review template");
    let csv = b"email,Name,Invoice,Date\nalice@example.com,Alice,INV-900,2024-06-15\n";
    let table = parse_csv(csv, &CsvOptions::with_encoding(SourceEncoding::Utf8)).expect("csv");
    let config = cfg_for("Notice {{invoice}}", sample_body_mapping(), &table);

    let batch = generate_batch(&template, &table, &config, &BTreeMap::new()).expect("batch");
    assert_eq!(batch.generated_count(), 1);
    let item = batch.rows[0].item.as_ref().expect("item");

    assert_valid_clean_pdf(&item.pdf.bytes);
    let pdf_text = pdf_searchable_text(&item.pdf.bytes);
    let reopened = Document::open(&item.docx.bytes).expect("reopen clean docx");
    assert!(reopened.is_editable());
    let docx_text = reopened
        .paragraphs()
        .expect("paras")
        .iter()
        .map(setjoin_office_docx::Paragraph::text)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(docx_text.contains("FINAL_SECRET_INS"));
    assert!(docx_text.contains("Alice"));
    assert!(docx_text.contains("INV-900"));

    // Verify ZERO leakage of deleted text, comments, replies, authors, or timestamps.
    for secret in [
        "approved ",
        "CONFIDENTIAL_COMMENT_BODY_DO_NOT_LEAK",
        "HIDDEN_REPLY_BODY_DO_NOT_LEAK",
        rev_author,
        "INTERNAL_FINANCE_EDITOR",
        "COMPLIANCE_OFFICER_X",
        "CFO_PRIVATE_NAME",
        rev_ts,
        "2024-06-15T09:20:00Z",
        "2024-06-15T09:25:00Z",
        "2024-06-15T09:30:00Z",
    ] {
        assert!(
            !pdf_text.contains(secret),
            "CleanCopy PDF leaked secret {secret:?}"
        );
        assert!(
            !docx_text.contains(secret),
            "Clean DOCX leaked secret {secret:?}"
        );
    }

    // Requesting WithMarkup MUST fail closed.
    let mut markup_cfg = cfg_for("Notice {{invoice}}", sample_body_mapping(), &table);
    markup_cfg.pdf_options.markup_mode = PdfMarkupMode::WithMarkup(MarkupOptions::all());
    let err = generate_batch(&template, &table, &markup_cfg, &BTreeMap::new()).unwrap_err();
    assert_eq!(
        err,
        BatchError::Config(BatchConfigError::MarkupModeNotAllowed)
    );
}

#[test]
fn drift_mismatches_and_bad_rows_fail_closed() {
    let tpl_bytes = sample_template_docx();
    let template = MailMergeTemplate::from_docx_bytes(&tpl_bytes).expect("template");
    let table = sample_csv_table();

    // Template version drift.
    let mut cfg = cfg_for("Subj {{invoice}}", sample_body_mapping(), &table);
    cfg.expected_template_sha256 = Some("0".repeat(64));
    assert!(matches!(
        generate_batch(&template, &table, &cfg, &BTreeMap::new()),
        Err(BatchError::TemplateVersionDrift { .. })
    ));

    // Data source version drift.
    let mut cfg = cfg_for("Subj {{invoice}}", sample_body_mapping(), &table);
    cfg.expected_data_source_sha256 = Some("f".repeat(64));
    assert!(matches!(
        generate_batch(&template, &table, &cfg, &BTreeMap::new()),
        Err(BatchError::DataSourceVersionDrift { .. })
    ));

    // Bad email, missing required field, duplicate email, invalid attachment.
    let bad_csv = b"email,Name,Invoice,Date,Attachment\n\
good@example.com,Good,INV-1,2024-06-15,ok\n\
not-an-email,Bad,INV-2,2024-06-15,ok\n\
missing@example.com,,INV-3,2024-06-15,ok\n\
good@example.com,Dup,INV-4,2024-06-15,ok\n\
badatt@example.com,BadAtt,INV-5,2024-06-15,missing_key\n";
    let bad_table =
        parse_csv(bad_csv, &CsvOptions::with_encoding(SourceEncoding::Utf8)).expect("csv");
    let mut cfg = cfg_for("Subj {{invoice}}", sample_body_mapping(), &bad_table);
    cfg.attachment_column = Some("Attachment".to_string());
    cfg.attachment_catalog.insert(
        "ok".to_string(),
        MailMergeAttachmentSpec::from_bytes("ok.txt", "text/plain", b"ok".to_vec()),
    );

    let batch = generate_batch(&template, &bad_table, &cfg, &BTreeMap::new()).expect("batch");
    assert_eq!(batch.generated_count(), 1);
    assert_eq!(batch.failed_count(), 4);
    assert_eq!(batch.rows[0].status, BatchRowStatus::Generated);
    assert!(matches!(
        batch.rows[1].errors.as_slice(),
        [BatchRowError::PreviewDiagnostic(
            RowDiagnostic::InvalidEmailAddress { .. }
        )]
    ));
    assert!(matches!(
        batch.rows[2].errors.as_slice(),
        [BatchRowError::PreviewDiagnostic(
            RowDiagnostic::MissingRequiredValue { .. }
        )]
    ));
    assert!(matches!(
        batch.rows[3].errors.as_slice(),
        [BatchRowError::PreviewDiagnostic(
            RowDiagnostic::DuplicateRecipient { .. }
        )]
    ));
    assert!(matches!(
        batch.rows[4].errors.as_slice(),
        [BatchRowError::InvalidAttachment { .. }]
    ));

    // Missing placeholder in subject and DOCX template.
    let tpl_extra = make_docx_from_body(
        r#"    <w:p><w:r><w:t xml:space="preserve">Extra {{unknown_doc_field}}</w:t></w:r></w:p>"#,
    );
    let tpl_extra = MailMergeTemplate::from_docx_bytes(&tpl_extra).expect("tpl");
    let one_csv = b"email,Name,Invoice,Date\na@example.com,Alice,INV-1,2024-06-15\n";
    let one_table =
        parse_csv(one_csv, &CsvOptions::with_encoding(SourceEncoding::Utf8)).expect("csv");
    let cfg_missing = cfg_for(
        "Subj {{unknown_subj_field}}",
        sample_body_mapping(),
        &one_table,
    );
    let missing_batch =
        generate_batch(&tpl_extra, &one_table, &cfg_missing, &BTreeMap::new()).expect("batch");
    assert_eq!(missing_batch.failed_count(), 1);
    assert!(missing_batch.rows[0]
        .errors
        .contains(&BatchRowError::MissingMergeField {
            placeholder: "unknown_subj_field".to_string(),
        }));
    assert!(missing_batch.rows[0]
        .errors
        .contains(&BatchRowError::MissingMergeField {
            placeholder: "unknown_doc_field".to_string(),
        }));

    // Subject newline injection fails closed.
    let nl_csv = b"email,Name,Invoice,Date\na@example.com,\"Alice\nInjected\",INV-1,2024-06-15\n";
    let nl_table =
        parse_csv(nl_csv, &CsvOptions::with_encoding(SourceEncoding::Utf8)).expect("csv");
    let nl_cfg = cfg_for("Hi {{name}}", sample_body_mapping(), &nl_table);
    let nl_batch = generate_batch(&template, &nl_table, &nl_cfg, &BTreeMap::new()).expect("batch");
    assert_eq!(nl_batch.failed_count(), 1);
    assert!(matches!(
        nl_batch.rows[0].errors.as_slice(),
        [BatchRowError::SubjectRenderError { .. }]
    ));
}

#[test]
fn retry_failed_rows_regenerates_only_failed_and_preserves_succeeded_and_user_edited() {
    let template = MailMergeTemplate::from_docx_bytes(&sample_template_docx()).expect("tpl");
    let csv = b"email,Name,Invoice,Date,Attachment\n\
alice@example.com,Alice,INV-1,2024-06-15,ok\n\
bob@example.com,Bob-with-longer-name-for-budget,INV-2,2024-06-15,ok\n\
carol@example.com,Carol,INV-3,2024-06-15,ok\n";
    let table = parse_csv(csv, &CsvOptions::with_encoding(SourceEncoding::Utf8)).expect("csv");

    let ok_bytes = b"OK attachment".to_vec();
    let mut cfg = cfg_for("Invoice {{invoice}}", sample_body_mapping(), &table);
    cfg.attachment_column = Some("Attachment".to_string());
    cfg.attachment_catalog.insert(
        "ok".to_string(),
        MailMergeAttachmentSpec::from_bytes("ok.txt", "text/plain", ok_bytes.clone()),
    );

    // Measure Alice & Bob row sizes with an unconstrained batch, then cap per-row
    // budget strictly between Alice/Carol and Bob so ONLY Bob (row 3) fails.
    let probe = generate_batch(&template, &table, &cfg, &BTreeMap::new()).expect("probe");
    let alice_size = {
        let item = probe.rows[0].item.as_ref().unwrap();
        let att_meta: usize = item
            .draft
            .attachments
            .iter()
            .map(|a| a.filename.len() + a.content_type.len())
            .sum();
        item.docx.bytes.len()
            + item.pdf.bytes.len()
            + item.draft.subject.len()
            + item.draft.body_text.len()
            + att_meta
    };
    let bob_size = {
        let item = probe.rows[1].item.as_ref().unwrap();
        let att_meta: usize = item
            .draft
            .attachments
            .iter()
            .map(|a| a.filename.len() + a.content_type.len())
            .sum();
        item.docx.bytes.len()
            + item.pdf.bytes.len()
            + item.draft.subject.len()
            + item.draft.body_text.len()
            + att_meta
    };
    assert!(bob_size > alice_size, "Bob row must exceed Alice row size");
    cfg.limits.max_artifact_bytes_per_row = bob_size - 1;

    let mut first = generate_batch(&template, &table, &cfg, &BTreeMap::new()).expect("first batch");
    assert_eq!(first.generated_count(), 2);
    assert_eq!(first.failed_count(), 1);
    assert_eq!(first.rows[0].status, BatchRowStatus::Generated);
    assert_eq!(first.rows[1].status, BatchRowStatus::Failed);
    assert_eq!(first.rows[2].status, BatchRowStatus::Generated);

    let alice_orig = first.rows[0].item.clone().expect("alice item");

    // User manually edits Carol's draft (row 4).
    let carol_item = first.rows[2].item.as_mut().expect("carol item");
    apply_user_draft_edit(
        &mut carol_item.draft,
        DraftUserEdit {
            subject: Some("Carol Custom Subject".to_string()),
            body_text: Some("Carol hand-edited body.".to_string()),
            attachments: None,
        },
    )
    .expect("user edit");
    let carol_edited_snapshot = carol_item.clone();

    // Relax only the transient output limit (keeping config_sha256 identical).
    cfg.limits.max_artifact_bytes_per_row = BatchOutputLimits::default().max_artifact_bytes_per_row;

    // Retry fails closed on template drift.
    let other_tpl = MailMergeTemplate::from_docx_bytes(&make_docx_from_body(
        r#"    <w:p><w:r><w:t>Different</w:t></w:r></w:p>"#,
    ))
    .expect("other tpl");
    assert!(matches!(
        retry_failed_rows(&first, &other_tpl, &table, &cfg),
        Err(BatchError::TemplateVersionDrift { .. })
    ));

    // Retry fails closed on data source drift.
    let other_table = parse_csv(
        b"email,Name,Invoice,Date,Attachment\nx@example.com,X,1,2024-06-15,ok\n",
        &CsvOptions::with_encoding(SourceEncoding::Utf8),
    )
    .expect("other csv");
    assert!(matches!(
        retry_failed_rows(&first, &template, &other_table, &cfg),
        Err(BatchError::DataSourceVersionDrift { .. })
    ));

    // Retry fails closed on config drift (subject, body mapping, or attachments).
    let mut cfg_subj = cfg.clone();
    cfg_subj.subject_template = "Changed {{invoice}}".to_string();
    assert!(matches!(
        retry_failed_rows(&first, &template, &table, &cfg_subj),
        Err(BatchError::ConfigDrift { .. })
    ));

    let mut cfg_body = cfg.clone();
    cfg_body.body_mapping = MergeMapping::new(
        "Different body {{name}}",
        "email",
        sample_body_mapping().fields().to_vec(),
    )
    .expect("mapping");
    assert!(matches!(
        retry_failed_rows(&first, &template, &table, &cfg_body),
        Err(BatchError::ConfigDrift { .. })
    ));

    let mut cfg_att = cfg.clone();
    cfg_att.attachment_catalog.insert(
        "ok".to_string(),
        MailMergeAttachmentSpec::from_bytes("ok.txt", "text/plain", b"CHANGED".to_vec()),
    );
    assert!(matches!(
        retry_failed_rows(&first, &template, &table, &cfg_att),
        Err(BatchError::ConfigDrift { .. })
    ));

    // Retry fails closed if reduced limits cannot fit preserved items.
    let mut cfg_tiny = cfg.clone();
    cfg_tiny.limits.max_artifact_bytes_per_row = 10;
    assert!(matches!(
        retry_failed_rows(&first, &template, &table, &cfg_tiny),
        Err(BatchError::OutputBudgetExceeded { .. })
    ));
    let mut cfg_tiny_total = cfg.clone();
    cfg_tiny_total.limits.max_total_batch_bytes = alice_size;
    assert!(matches!(
        retry_failed_rows(&first, &template, &table, &cfg_tiny_total),
        Err(BatchError::OutputBudgetExceeded { .. })
    ));

    // Retry fails closed on succeeded row with missing item.
    let mut missing_item = first.clone();
    missing_item.rows[0].item = None;
    assert!(matches!(
        retry_failed_rows(&missing_item, &template, &table, &cfg),
        Err(BatchError::RowBindingMismatch { .. })
    ));

    // Retry fails closed on swapped PDFs (even with updated sha256) and corrupted docx sha256.
    let mut swapped = first.clone();
    let carol_pdf = swapped.rows[2].item.as_ref().unwrap().pdf.clone();
    swapped.rows[0].item.as_mut().unwrap().pdf = carol_pdf;
    assert!(matches!(
        retry_failed_rows(&swapped, &template, &table, &cfg),
        Err(BatchError::RowBindingMismatch { .. })
    ));
    let mut bad_docx_sha = first.clone();
    bad_docx_sha.rows[0].item.as_mut().unwrap().docx.sha256 = "0".repeat(64);
    assert!(matches!(
        retry_failed_rows(&bad_docx_sha, &template, &table, &cfg),
        Err(BatchError::RowBindingMismatch { .. })
    ));
    let mut bad_pdf_sha = first.clone();
    bad_pdf_sha.rows[0].item.as_mut().unwrap().pdf.sha256 = "0".repeat(64);
    assert!(matches!(
        retry_failed_rows(&bad_pdf_sha, &template, &table, &cfg),
        Err(BatchError::RowBindingMismatch { .. })
    ));
    let mut bad_email = first.clone();
    bad_email.rows[0].item.as_mut().unwrap().recipient_email = "wrong@example.com".to_string();
    assert!(matches!(
        retry_failed_rows(&bad_email, &template, &table, &cfg),
        Err(BatchError::RowBindingMismatch { .. })
    ));
    let mut bad_row_email = first.clone();
    let alice_row_idx = bad_row_email.rows[0].row_index;
    {
        let item = bad_row_email.rows[0].item.as_mut().unwrap();
        item.recipient_email = "wrong@example.com".to_string();
        item.draft.recipient_email = "wrong@example.com".to_string();
        item.draft.content_sha256 = item.draft.compute_content_sha256();
    }
    bad_row_email.artifact_digests.remove(&alice_row_idx);
    assert!(matches!(
        retry_failed_rows(&bad_row_email, &template, &table, &cfg),
        Err(BatchError::RowBindingMismatch { .. })
    ));
    // Also verify missing manifest digest entry fails closed.
    let mut missing_manifest = first.clone();
    missing_manifest.artifact_digests.remove(&alice_row_idx);
    assert!(matches!(
        retry_failed_rows(&missing_manifest, &template, &table, &cfg),
        Err(BatchError::RowBindingMismatch { .. })
    ));
    let mut orphan_manifest = first.clone();
    orphan_manifest
        .artifact_digests
        .insert(999, first.artifact_digests[&alice_row_idx].clone());
    assert!(matches!(
        retry_failed_rows(&orphan_manifest, &template, &table, &cfg),
        Err(BatchError::RowBindingMismatch { row_index: 999, .. })
    ));
    // Also verify tampered attachment list with recomputed content_sha256 fails closed.
    let mut bad_att = first.clone();
    {
        let item = bad_att.rows[0].item.as_mut().unwrap();
        item.draft.attachments.clear();
        item.draft.content_sha256 = item.draft.compute_content_sha256();
    }
    assert!(matches!(
        retry_failed_rows(&bad_att, &template, &table, &cfg),
        Err(BatchError::RowBindingMismatch { .. })
    ));

    let retried = retry_failed_rows(&first, &template, &table, &cfg).expect("retry ok");
    assert_eq!(retried.rows.len(), 3);
    assert_eq!(retried.generated_count(), 1);
    assert_eq!(retried.failed_count(), 0);
    assert_eq!(retried.skipped_already_succeeded_count(), 1);
    assert_eq!(retried.skipped_user_modified_count(), 1);
    assert_eq!(retried.config_sha256, first.config_sha256);

    // Alice was NOT regenerated: exact same item & attempt == 1.
    assert_eq!(
        retried.rows[0].status,
        BatchRowStatus::SkippedAlreadySucceeded
    );
    assert_eq!(retried.rows[0].attempt, 1);
    assert_eq!(retried.rows[0].item.as_ref().expect("alice"), &alice_orig);

    // Bob WAS retried: attempt == 2, freshly generated.
    assert_eq!(retried.rows[1].status, BatchRowStatus::Generated);
    assert_eq!(retried.rows[1].attempt, 2);
    let bob_item = retried.rows[1].item.as_ref().expect("bob");
    assert_eq!(bob_item.recipient_email, "bob@example.com");
    assert_eq!(bob_item.draft.attachments[0].sha256, sha256_of(&ok_bytes));

    // Carol's user-edited draft was NOT overwritten: bit-for-bit identical.
    assert_eq!(retried.rows[2].status, BatchRowStatus::SkippedUserModified);
    assert_eq!(retried.rows[2].attempt, 1);
    assert_eq!(
        retried.rows[2].item.as_ref().expect("carol"),
        &carol_edited_snapshot
    );

    // Also verify generate_batch rejects mis-keyed existing_drafts and protects
    // standalone user-modified & tampered drafts.
    let mut miskeyed = BTreeMap::new();
    miskeyed.insert(alice_orig.row_index, carol_edited_snapshot.draft.clone());
    assert!(matches!(
        generate_batch(&template, &table, &cfg, &miskeyed),
        Err(BatchError::RowBindingMismatch { .. })
    ));

    let mut existing: BTreeMap<usize, MailMergeDraft> = BTreeMap::new();
    existing.insert(
        carol_edited_snapshot.row_index,
        carol_edited_snapshot.draft.clone(),
    );
    let mut tampered = alice_orig.draft.clone();
    tampered.body_text = "OUT_OF_BAND_EDIT_WITHOUT_FLAG".to_string();
    existing.insert(alice_orig.row_index, tampered.clone());

    let rerun = generate_batch(&template, &table, &cfg, &existing).expect("rerun");
    assert_eq!(rerun.rows[0].status, BatchRowStatus::SkippedUserModified);
    assert!(matches!(
        rerun.rows[0].errors.as_slice(),
        [BatchRowError::CorruptedOrTamperedDraft { .. }]
    ));
    assert_eq!(rerun.rows[1].status, BatchRowStatus::Generated);
    assert_eq!(rerun.rows[2].status, BatchRowStatus::SkippedUserModified);
    assert_eq!(
        existing.get(&carol_edited_snapshot.row_index).unwrap(),
        &carol_edited_snapshot.draft
    );
    assert_eq!(existing.get(&alice_orig.row_index).unwrap(), &tampered);

    // Retry preserves tamper-flagged draft without overwriting it either.
    let mut tampered_batch = first.clone();
    tampered_batch.rows[0]
        .item
        .as_mut()
        .expect("alice")
        .draft
        .body_text = "TAMPERED".to_string();
    let retried_tamper =
        retry_failed_rows(&tampered_batch, &template, &table, &cfg).expect("retry tamper");
    assert_eq!(
        retried_tamper.rows[0].status,
        BatchRowStatus::SkippedUserModified
    );
    assert_eq!(
        retried_tamper.rows[0]
            .item
            .as_ref()
            .unwrap()
            .draft
            .body_text,
        "TAMPERED"
    );
}

#[test]
fn output_budgets_cross_run_placeholders_and_attachment_edge_cases() {
    let table = sample_csv_table();

    // Cross-run placeholder in uniform-styled paragraph succeeds.
    let cross_uniform = make_docx_from_body(
        r#"    <w:p><w:r><w:t xml:space="preserve">Hi {{</w:t></w:r><w:r><w:t xml:space="preserve">name}}!</w:t></w:r></w:p>"#,
    );
    let tpl_uniform = MailMergeTemplate::from_docx_bytes(&cross_uniform).expect("uniform tpl");
    let cfg = cfg_for("Subj {{invoice}}", sample_body_mapping(), &table);
    let ok = generate_batch(&tpl_uniform, &table, &cfg, &BTreeMap::new()).expect("ok");
    assert_eq!(ok.generated_count(), 2);
    let doc = Document::open(&ok.rows[0].item.as_ref().unwrap().docx.bytes).expect("reopen");
    assert_eq!(doc.paragraphs().unwrap()[0].text(), "Hi Alice!");

    // Cross-run placeholder spanning mixed styles fails closed (never flattens style).
    let cross_mixed = make_docx_from_body(
        r#"    <w:p><w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">Hi {{</w:t></w:r><w:r><w:t xml:space="preserve">name}}!</w:t></w:r></w:p>"#,
    );
    let tpl_mixed = MailMergeTemplate::from_docx_bytes(&cross_mixed).expect("mixed tpl");
    let mixed = generate_batch(&tpl_mixed, &table, &cfg, &BTreeMap::new()).expect("batch");
    assert_eq!(mixed.failed_count(), 2);
    assert!(matches!(
        mixed.rows[0].errors.as_slice(),
        [BatchRowError::TemplateRenderError { .. }]
    ));

    // Single-pass safety: value containing `{{invoice}}` is never rescanned.
    let inject_csv = b"email,Name,Invoice,Date\na@example.com,{{invoice}},INV-77,2024-06-15\n";
    let inject_table =
        parse_csv(inject_csv, &CsvOptions::with_encoding(SourceEncoding::Utf8)).expect("csv");
    let inject_res = generate_batch(
        &tpl_uniform,
        &inject_table,
        &pin_table(&cfg, &inject_table),
        &BTreeMap::new(),
    )
    .expect("ok");
    assert_eq!(
        inject_res.rows[0].item.as_ref().unwrap().draft.body_text,
        "Hello {{invoice}}, invoice INV-77 dated 2024-06-15 is ready."
    );
    let inject_doc =
        Document::open(&inject_res.rows[0].item.as_ref().unwrap().docx.bytes).expect("reopen");
    assert_eq!(
        inject_doc.paragraphs().unwrap()[0].text(),
        "Hi {{invoice}}!"
    );

    // Row count limit.
    let mut row_limit_cfg = cfg_for("Subj", sample_body_mapping(), &table);
    row_limit_cfg.limits = BatchOutputLimits {
        max_rows: 1,
        ..BatchOutputLimits::default()
    };
    assert!(matches!(
        generate_batch(&tpl_uniform, &table, &row_limit_cfg, &BTreeMap::new()),
        Err(BatchError::RowCountExceeded { rows: 2, limit: 1 })
    ));

    // Per-row byte limit.
    let mut per_row_cfg = cfg_for("Subj", sample_body_mapping(), &table);
    per_row_cfg.limits.max_artifact_bytes_per_row = 100;
    let per_row_res =
        generate_batch(&tpl_uniform, &table, &per_row_cfg, &BTreeMap::new()).expect("batch");
    assert_eq!(per_row_res.failed_count(), 2);
    assert!(matches!(
        per_row_res.rows[0].errors.as_slice(),
        [BatchRowError::OutputBudgetExceeded { .. }]
    ));

    // Total batch byte limit: row 0 succeeds, row 1 fails.
    let row0_size = ok.rows[0].item.as_ref().unwrap().docx.bytes.len()
        + ok.rows[0].item.as_ref().unwrap().pdf.bytes.len()
        + ok.rows[0].item.as_ref().unwrap().draft.subject.len()
        + ok.rows[0].item.as_ref().unwrap().draft.body_text.len();
    let mut total_cfg = cfg_for("Subj {{invoice}}", sample_body_mapping(), &table);
    total_cfg.limits.max_total_batch_bytes = row0_size;
    let total_res =
        generate_batch(&tpl_uniform, &table, &total_cfg, &BTreeMap::new()).expect("batch");
    assert_eq!(total_res.generated_count(), 1);
    assert_eq!(total_res.failed_count(), 1);
    assert!(matches!(
        total_res.rows[1].errors.as_slice(),
        [BatchRowError::OutputBudgetExceeded { .. }]
    ));

    // Duplicate attachment filename and missing attachment column and attachment limit.
    let mut dup_att_cfg = cfg_for("Subj", sample_body_mapping(), &table);
    dup_att_cfg
        .common_attachments
        .push(MailMergeAttachmentSpec::from_bytes(
            "same.txt",
            "text/plain",
            b"1".to_vec(),
        ));
    dup_att_cfg
        .common_attachments
        .push(MailMergeAttachmentSpec::from_bytes(
            "same.txt",
            "text/plain",
            b"2".to_vec(),
        ));
    let dup_res =
        generate_batch(&tpl_uniform, &table, &dup_att_cfg, &BTreeMap::new()).expect("batch");
    assert_eq!(dup_res.failed_count(), 2);
    assert!(matches!(
        dup_res.rows[0].errors.as_slice(),
        [BatchRowError::InvalidAttachment { .. }]
    ));

    let mut missing_col_cfg = cfg_for("Subj", sample_body_mapping(), &table);
    missing_col_cfg.attachment_column = Some("NoSuchCol".to_string());
    let missing_col_res =
        generate_batch(&tpl_uniform, &table, &missing_col_cfg, &BTreeMap::new()).expect("batch");
    assert!(matches!(
        missing_col_res.rows[0].errors.as_slice(),
        [BatchRowError::InvalidAttachment { .. }]
    ));

    let mut max_att_cfg = cfg_for("Subj", sample_body_mapping(), &table);
    max_att_cfg
        .common_attachments
        .push(MailMergeAttachmentSpec::from_bytes(
            "a.txt",
            "text/plain",
            b"a".to_vec(),
        ));
    max_att_cfg.limits.max_attachments_per_row = 0;
    let max_att_res =
        generate_batch(&tpl_uniform, &table, &max_att_cfg, &BTreeMap::new()).expect("batch");
    assert!(matches!(
        max_att_res.rows[0].errors.as_slice(),
        [BatchRowError::InvalidAttachment { .. }]
    ));

    // Duplicate row_index in table fails closed.
    let mut dup_row_table = table.clone();
    dup_row_table.rows.push(DataRow {
        row_index: table.rows[0].row_index,
        cells: vec![Cell::literal_text("dup@example.com")],
    });
    assert!(matches!(
        generate_batch(&tpl_uniform, &dup_row_table, &cfg, &BTreeMap::new()),
        Err(BatchError::DuplicateRowIndex { .. })
    ));

    // Duplicate row_index in previous batch fails closed during retry.
    let mut dup_prev = ok.clone();
    dup_prev.rows.push(ok.rows[0].clone());
    assert!(matches!(
        retry_failed_rows(&dup_prev, &tpl_uniform, &table, &cfg),
        Err(BatchError::DuplicateRowIndex { .. })
    ));

    // Binding mismatch on preserved item fails closed during retry.
    let mut bad_binding_prev = ok.clone();
    bad_binding_prev.rows[0]
        .item
        .as_mut()
        .unwrap()
        .template_sha256 = "0".repeat(64);
    assert!(matches!(
        retry_failed_rows(&bad_binding_prev, &tpl_uniform, &table, &cfg),
        Err(BatchError::RowBindingMismatch { .. })
    ));
}

#[test]
fn readonly_docx_template_is_refused() {
    let ro_bytes = support::package_with_body(
        r#"    <w:p><w:r><w:t>Tracked</w:t></w:r></w:p><w:p><w:ins w:id="1" w:author="A" w:date="2024-06-15T10:00:00Z"><w:r><w:t>x</w:t></w:r></w:ins></w:p>"#,
    );
    assert!(matches!(
        MailMergeTemplate::from_docx_bytes(&ro_bytes),
        Err(BatchConfigError::InvalidTemplate(_))
    ));
}

#[test]
fn retry_refuses_absent_and_orphan_rows_and_handles_catalog_duplicates() {
    let tpl_bytes = sample_template_docx();
    let template = MailMergeTemplate::from_docx_bytes(&tpl_bytes).expect("tpl");
    let csv = b"email,Name,Invoice,Date,Attachment\n\
alice@example.com,Alice,INV-1,2024-06-15,\"a, ,b\"\n\
bob@example.com,Bob,INV-2,2024-06-15,dup\n";
    let table = parse_csv(csv, &CsvOptions::with_encoding(SourceEncoding::Utf8)).expect("csv");

    let mut cfg = cfg_for("Subj {{invoice}}", sample_body_mapping(), &table);
    cfg.common_attachments
        .push(MailMergeAttachmentSpec::from_bytes(
            "shared.txt",
            "text/plain",
            b"s".to_vec(),
        ));
    cfg.attachment_column = Some("Attachment".to_string());
    cfg.attachment_catalog.insert(
        "a".to_string(),
        MailMergeAttachmentSpec::from_bytes("a.txt", "text/plain", b"a".to_vec()),
    );
    cfg.attachment_catalog.insert(
        "b".to_string(),
        MailMergeAttachmentSpec::from_bytes("b.txt", "text/plain", b"b".to_vec()),
    );
    cfg.attachment_catalog.insert(
        "dup".to_string(),
        MailMergeAttachmentSpec::from_bytes("shared.txt", "text/plain", b"d".to_vec()),
    );

    let batch = generate_batch(&template, &table, &cfg, &BTreeMap::new()).expect("batch");
    assert_eq!(batch.generated_count(), 1);
    assert_eq!(batch.failed_count(), 1);
    assert!(matches!(
        batch.rows[1].errors.as_slice(),
        [BatchRowError::InvalidAttachment { .. }]
    ));

    // Absent table row fails closed (never generated at attempt 1 on retry).
    let mut absent_prev = batch.clone();
    absent_prev.rows.pop();
    assert!(matches!(
        retry_failed_rows(&absent_prev, &template, &table, &cfg),
        Err(BatchError::RowBindingMismatch { .. })
    ));

    // Orphan previous row absent from table fails closed.
    let mut orphan_prev = batch.clone();
    let mut orphan_row = batch.rows[1].clone();
    orphan_row.row_index = 99;
    orphan_prev.rows.push(orphan_row);
    assert!(matches!(
        retry_failed_rows(&orphan_prev, &template, &table, &cfg),
        Err(BatchError::RowBindingMismatch { .. })
    ));

    // Flipping status from Generated -> SkippedUserModified without matching batch_state_sha256
    // fails closed immediately (cannot spoof row state across retries).
    let mut skipped_contradictory = batch.clone();
    skipped_contradictory.rows[0].status = BatchRowStatus::SkippedUserModified;
    skipped_contradictory.rows[0].item = None;
    assert!(matches!(
        retry_failed_rows(&skipped_contradictory, &template, &table, &cfg),
        Err(BatchError::RowBindingMismatch { .. })
    ));

    // Also removing artifact_digests still fails closed because batch_state_sha256 is sealed.
    let mut skipped_prev = skipped_contradictory;
    skipped_prev
        .artifact_digests
        .remove(&skipped_prev.rows[0].row_index);
    assert!(matches!(
        retry_failed_rows(&skipped_prev, &template, &table, &cfg),
        Err(BatchError::RowBindingMismatch { .. })
    ));

    // Review template with a static paragraph + quoted CSV CRLF normalization parity.
    let review = ReviewDocument::from_paragraphs(["Static heading.", "Hello {{name}}."])
        .expect("review doc");
    let r_tpl = MailMergeTemplate::from_review_document(&review).expect("review tpl");
    let crlf_csv = b"email,Name,Invoice,Date,Attachment\n\
alice@example.com,\"Line1\r\nLine2\rLine3\",INV-1,2024-06-15,a\n";
    let crlf_table =
        parse_csv(crlf_csv, &CsvOptions::with_encoding(SourceEncoding::Utf8)).expect("crlf csv");
    let r_batch = generate_batch(
        &r_tpl,
        &crlf_table,
        &pin_table(&cfg, &crlf_table),
        &BTreeMap::new(),
    )
    .expect("r batch");
    assert_eq!(r_batch.generated_count(), 1);
    let reopened = Document::open(&r_batch.rows[0].item.as_ref().unwrap().docx.bytes).expect("doc");
    assert_eq!(
        reopened.paragraphs().unwrap()[1].text(),
        "Hello Line1\nLine2\nLine3."
    );
}

#[test]
fn split_opening_brace_runs_cover_all_four_shapes() {
    let table = sample_csv_table();
    let cfg = cfg_for("Subj {{invoice}}", sample_body_mapping(), &table);

    // (1) Uniform runs: "Hi {" + "{name}}!"
    let s1 = make_docx_from_body(
        r#"    <w:p><w:r><w:t xml:space="preserve">Hi {</w:t></w:r><w:r><w:t xml:space="preserve">{name}}!</w:t></w:r></w:p>"#,
    );
    let t1 = MailMergeTemplate::from_docx_bytes(&s1).expect("s1");
    let r1 = generate_batch(&t1, &table, &cfg, &BTreeMap::new()).expect("r1");
    assert_eq!(r1.generated_count(), 2);
    let d1 = Document::open(&r1.rows[0].item.as_ref().unwrap().docx.bytes).expect("d1");
    assert_eq!(d1.paragraphs().unwrap()[0].text(), "Hi Alice!");

    // (2) Mixed styles: bold "Hi {" + plain "{name}}!" -> fail-closed MixedRunStyles.
    let s2 = make_docx_from_body(
        r#"    <w:p><w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">Hi {</w:t></w:r><w:r><w:t xml:space="preserve">{name}}!</w:t></w:r></w:p>"#,
    );
    let t2 = MailMergeTemplate::from_docx_bytes(&s2).expect("s2");
    let r2 = generate_batch(&t2, &table, &cfg, &BTreeMap::new()).expect("r2");
    assert_eq!(r2.failed_count(), 2);
    assert!(matches!(
        r2.rows[0].errors.as_slice(),
        [BatchRowError::TemplateRenderError { .. }]
    ));

    // (3) Partial + split: "Hi {{name}} {" + "{invoice}}"
    let s3 = make_docx_from_body(
        r#"    <w:p><w:r><w:t xml:space="preserve">Hi {{name}} {</w:t></w:r><w:r><w:t xml:space="preserve">{invoice}}</w:t></w:r></w:p>"#,
    );
    let t3 = MailMergeTemplate::from_docx_bytes(&s3).expect("s3");
    let r3 = generate_batch(&t3, &table, &cfg, &BTreeMap::new()).expect("r3");
    assert_eq!(r3.generated_count(), 2);
    let d3 = Document::open(&r3.rows[0].item.as_ref().unwrap().docx.bytes).expect("d3");
    assert_eq!(d3.paragraphs().unwrap()[0].text(), "Hi Alice INV-001");

    // (4) Empty run between "{" and "{": "Hi {" + "" + "{name}}!"
    let s4 = make_docx_from_body(
        r#"    <w:p><w:r><w:t xml:space="preserve">Hi {</w:t></w:r><w:r><w:t></w:t></w:r><w:r><w:t xml:space="preserve">{name}}!</w:t></w:r></w:p>"#,
    );
    let t4 = MailMergeTemplate::from_docx_bytes(&s4).expect("s4");
    let r4 = generate_batch(&t4, &table, &cfg, &BTreeMap::new()).expect("r4");
    assert_eq!(r4.generated_count(), 2);
    let d4 = Document::open(&r4.rows[0].item.as_ref().unwrap().docx.bytes).expect("d4");
    assert_eq!(d4.paragraphs().unwrap()[0].text(), "Hi Alice!");
}

#[test]
fn repeated_placeholder_amplification_fails_closed_before_allocation() {
    let payload = "A".repeat(20 * 1024);
    let csv = format!("email,Name,Invoice,Date\na@example.com,{payload},INV-1,2024-06-15\n");
    let table = parse_csv(
        csv.as_bytes(),
        &CsvOptions::with_encoding(SourceEncoding::Utf8),
    )
    .expect("csv");

    // Subject template amplification exceeding per-row byte budget.
    let repeated_subject = "{{name}}".repeat(32);
    let tpl = MailMergeTemplate::from_docx_bytes(&sample_template_docx()).expect("tpl");
    let mut subj_cfg = cfg_for(repeated_subject, sample_body_mapping(), &table);
    subj_cfg.limits.max_artifact_bytes_per_row = 64 * 1024;
    let subj_res = generate_batch(&tpl, &table, &subj_cfg, &BTreeMap::new()).expect("batch");
    assert_eq!(subj_res.failed_count(), 1);
    assert!(matches!(
        subj_res.rows[0].errors.as_slice(),
        [BatchRowError::OutputBudgetExceeded { .. }]
    ));

    // Preview body alone exceeding per-row byte budget short-circuits before DOCX/PDF.
    let mut body_cfg = cfg_for("Ok", sample_body_mapping(), &table);
    body_cfg.limits.max_artifact_bytes_per_row = 1024;
    let body_res = generate_batch(&tpl, &table, &body_cfg, &BTreeMap::new()).expect("batch");
    assert_eq!(body_res.failed_count(), 1);
    assert!(matches!(
        body_res.rows[0].errors.as_slice(),
        [BatchRowError::OutputBudgetExceeded { .. }]
    ));

    // DOCX template amplification exceeding 8 MiB max_document_xml_bytes (450 * 20 KiB = 9 MiB).
    let repeated_para = "{{name}}".repeat(450);
    let big_docx = make_docx_from_body(&format!(
        r#"    <w:p><w:r><w:t xml:space="preserve">{repeated_para}</w:t></w:r></w:p>"#
    ));
    let big_tpl = MailMergeTemplate::from_docx_bytes(&big_docx).expect("big docx tpl");
    let big_cfg = cfg_for("Ok", sample_body_mapping(), &table);
    let big_res = generate_batch(&big_tpl, &table, &big_cfg, &BTreeMap::new()).expect("batch");
    assert_eq!(big_res.failed_count(), 1);
    assert!(matches!(
        big_res.rows[0].errors.as_slice(),
        [BatchRowError::OutputBudgetExceeded { .. }]
    ));

    // Review template amplification exceeding 8 MiB max_document_xml_bytes.
    let big_review = ReviewDocument::from_paragraphs([repeated_para.as_str()]).expect("review");
    let big_r_tpl = MailMergeTemplate::from_review_document(&big_review).expect("big r tpl");
    let big_r_res = generate_batch(&big_r_tpl, &table, &big_cfg, &BTreeMap::new()).expect("batch");
    assert_eq!(big_r_res.failed_count(), 1);
    assert!(matches!(
        big_r_res.rows[0].errors.as_slice(),
        [BatchRowError::OutputBudgetExceeded { .. }]
    ));
}

#[test]
fn v3_retry_and_existing_draft_binding_hardening() {
    let tpl_bytes = sample_template_docx();
    let template = MailMergeTemplate::from_docx_bytes(&tpl_bytes).expect("tpl");
    let csv = b"email,Name,Invoice,Date,Attachment\n\
alice@example.com,Alice,INV-1,2024-06-15,ok\n\
bob@example.com,Bob,INV-2,2024-06-15,missing_ref\n";
    let table = parse_csv(csv, &CsvOptions::with_encoding(SourceEncoding::Utf8)).expect("csv");
    let mut cfg = cfg_for("Subj {{invoice}}", sample_body_mapping(), &table);
    cfg.attachment_column = Some("Attachment".to_string());
    cfg.attachment_catalog.insert(
        "ok".to_string(),
        MailMergeAttachmentSpec::from_bytes("ok.txt", "text/plain", b"ok".to_vec()),
    );

    let batch = generate_batch(&template, &table, &cfg, &BTreeMap::new()).expect("batch");
    assert_eq!(batch.generated_count(), 1);
    assert_eq!(batch.failed_count(), 1);
    let alice_item = batch.rows[0].item.as_ref().unwrap().clone();

    // 1. Cross-configuration unmodified draft substitution (subject & body) rejected on retry.
    let mut bad_subj = batch.clone();
    {
        let item = bad_subj.rows[0].item.as_mut().unwrap();
        item.draft.subject = "OTHER_CONFIG_SUBJECT".to_string();
        item.draft.content_sha256 = item.draft.compute_content_sha256();
    }
    assert!(matches!(
        retry_failed_rows(&bad_subj, &template, &table, &cfg),
        Err(BatchError::RowBindingMismatch { .. })
    ));

    let mut bad_body = batch.clone();
    {
        let item = bad_body.rows[0].item.as_mut().unwrap();
        item.draft.body_text = "OTHER_CONFIG_BODY".to_string();
        item.draft.content_sha256 = item.draft.compute_content_sha256();
    }
    assert!(matches!(
        retry_failed_rows(&bad_body, &template, &table, &cfg),
        Err(BatchError::RowBindingMismatch { .. })
    ));

    // 2. Mismatched cross-recipient / cross-source / cross-template existing_drafts rejected in generate_batch.
    let mut bad_tpl_draft = alice_item.draft.clone();
    bad_tpl_draft.template_sha256 = "0".repeat(64);
    bad_tpl_draft.content_sha256 = bad_tpl_draft.compute_content_sha256();
    let mut ex = BTreeMap::new();
    ex.insert(alice_item.row_index, bad_tpl_draft);
    assert!(matches!(
        generate_batch(&template, &table, &cfg, &ex),
        Err(BatchError::RowBindingMismatch { .. })
    ));

    let mut bad_src_draft = alice_item.draft.clone();
    bad_src_draft.data_source_sha256 = "f".repeat(64);
    bad_src_draft.content_sha256 = bad_src_draft.compute_content_sha256();
    ex.clear();
    ex.insert(alice_item.row_index, bad_src_draft);
    assert!(matches!(
        generate_batch(&template, &table, &cfg, &ex),
        Err(BatchError::RowBindingMismatch { .. })
    ));

    let mut bad_rcpt_draft = alice_item.draft.clone();
    bad_rcpt_draft.recipient_email = "evil@example.com".to_string();
    bad_rcpt_draft.content_sha256 = bad_rcpt_draft.compute_content_sha256();
    ex.clear();
    ex.insert(alice_item.row_index, bad_rcpt_draft);
    assert!(matches!(
        generate_batch(&template, &table, &cfg, &ex),
        Err(BatchError::RowBindingMismatch { .. })
    ));

    // 3. Mutated table cell values under unchanged table.version rejected on retry.
    let mut mutated_table = table.clone();
    mutated_table.rows[0].cells[1] = Cell::literal_text("Mallory");
    assert_eq!(mutated_table.version, table.version);
    assert!(matches!(
        retry_failed_rows(&batch, &template, &mutated_table, &cfg),
        Err(BatchError::DataSourceVersionDrift { .. })
    ));

    // 4. Contradictory Failed row carrying item: Some(...) OR artifact_digests entry rejected.
    let mut failed_with_item = batch.clone();
    failed_with_item.rows[1].item = Some(alice_item.clone());
    assert!(matches!(
        retry_failed_rows(&failed_with_item, &template, &table, &cfg),
        Err(BatchError::RowBindingMismatch { .. })
    ));

    let mut failed_with_digest = batch.clone();
    failed_with_digest
        .artifact_digests
        .insert(failed_with_digest.rows[1].row_index, "a".repeat(64));
    assert!(matches!(
        retry_failed_rows(&failed_with_digest, &template, &table, &cfg),
        Err(BatchError::RowBindingMismatch { .. })
    ));

    // 5. PDF export option drift rejected with ConfigDrift.
    let mut pdf_drift_cfg = cfg.clone();
    pdf_drift_cfg.pdf_options.title = Some("Changed Title".to_string());
    assert!(matches!(
        retry_failed_rows(&batch, &template, &table, &pdf_drift_cfg),
        Err(BatchError::ConfigDrift { .. })
    ));

    // 6. Protected draft exceeding max_attachments_per_row rejected on retry.
    let mut too_many_att_batch = batch.clone();
    let att_extra = MailMergeAttachment::from_bytes("extra.txt", "text/plain", b"x").expect("att");
    apply_user_draft_edit(
        &mut too_many_att_batch.rows[0].item.as_mut().unwrap().draft,
        DraftUserEdit {
            subject: Some("Edited".to_string()),
            body_text: None,
            attachments: Some(vec![alice_item.draft.attachments[0].clone(), att_extra]),
        },
    )
    .expect("edit");
    let mut tight_att_cfg = cfg.clone();
    tight_att_cfg.limits.max_attachments_per_row = 1;
    assert!(matches!(
        retry_failed_rows(&too_many_att_batch, &template, &table, &tight_att_cfg),
        Err(BatchError::OutputBudgetExceeded { .. })
    ));

    // Also verify generate_batch rejects existing_draft exceeding max_attachments_per_row.
    ex.clear();
    ex.insert(
        alice_item.row_index,
        too_many_att_batch.rows[0]
            .item
            .as_ref()
            .unwrap()
            .draft
            .clone(),
    );
    assert!(matches!(
        generate_batch(&template, &table, &tight_att_cfg, &ex),
        Err(BatchError::OutputBudgetExceeded { .. })
    ));
}

#[test]
fn v4_source_content_draft_tamper_and_config_binding_hardening() {
    let tpl_bytes = sample_template_docx();
    let template = MailMergeTemplate::from_docx_bytes(&tpl_bytes).expect("tpl");
    let csv = b"email,Name,Invoice,Date,Attachment\n\
alice@example.com,Alice,INV-1,2024-06-15,ok\n\
bob@example.com,Bob,INV-2,2024-06-15,missing_ref\n";
    let table = parse_csv(csv, &CsvOptions::with_encoding(SourceEncoding::Utf8)).expect("csv");
    let mut cfg = cfg_for("Subj {{invoice}}", sample_body_mapping(), &table);
    cfg.attachment_column = Some("Attachment".to_string());
    cfg.attachment_catalog.insert(
        "ok".to_string(),
        MailMergeAttachmentSpec::from_bytes("ok.txt", "text/plain", b"ok".to_vec()),
    );

    // P1 #1: mutated cell BEFORE initial generate_batch under unchanged table.version fails closed.
    let mut mutated_table = table.clone();
    mutated_table.rows[0].cells[1] = Cell::literal_text("Mallory");
    assert_eq!(mutated_table.version, table.version);
    assert!(matches!(
        generate_batch(&template, &mutated_table, &cfg, &BTreeMap::new()),
        Err(BatchError::DataSourceVersionDrift { .. })
    ));

    let batch = generate_batch(&template, &table, &cfg, &BTreeMap::new()).expect("batch");
    let mut edited = batch.rows[0].item.as_ref().unwrap().draft.clone();
    apply_user_draft_edit(
        &mut edited,
        DraftUserEdit {
            subject: Some("Alice Manual Subject".to_string()),
            body_text: None,
            attachments: None,
        },
    )
    .expect("edit");
    assert!(edited.user_modified);
    assert_eq!(edited.draft_version, 2);

    // P1 #2: clearing user_modified = false on a v2 draft stays protected (draft_version > 1 AND hash).
    let mut cleared_flag = edited.clone();
    cleared_flag.user_modified = false;
    assert!(cleared_flag.is_protected_from_overwrite());
    // Even if someone recomputes content_sha256 after clearing user_modified, draft_version > 1 protects it.
    cleared_flag.content_sha256 = cleared_flag.compute_content_sha256();
    assert!(cleared_flag.is_protected_from_overwrite());
    // And clearing user_modified without recomputing content_sha256 fails hash even if draft_version is reset to 1.
    let mut reset_v1_stale_hash = edited.clone();
    reset_v1_stale_hash.user_modified = false;
    reset_v1_stale_hash.draft_version = 1;
    assert!(reset_v1_stale_hash.is_protected_from_overwrite());

    // P1 #3: cross-batch protected draft with different config_sha256 rejected in BOTH
    // generate_batch (existing_drafts) and retry_failed_rows (verify_item_binding).
    let mut wrong_cfg_draft = edited.clone();
    wrong_cfg_draft.config_sha256 = "0".repeat(64);
    wrong_cfg_draft.content_sha256 = wrong_cfg_draft.compute_content_sha256();

    let mut ex = BTreeMap::new();
    ex.insert(wrong_cfg_draft.row_index, wrong_cfg_draft.clone());
    assert!(matches!(
        generate_batch(&template, &table, &cfg, &ex),
        Err(BatchError::RowBindingMismatch { .. })
    ));

    let mut bad_retry_batch = batch.clone();
    bad_retry_batch.rows[0].item.as_mut().unwrap().draft = wrong_cfg_draft;
    assert!(matches!(
        retry_failed_rows(&bad_retry_batch, &template, &table, &cfg),
        Err(BatchError::RowBindingMismatch { .. })
    ));
}

#[test]
fn v5_batch_state_seal_draft_source_content_and_orphan_keys() {
    let tpl_bytes = sample_template_docx();
    let template = MailMergeTemplate::from_docx_bytes(&tpl_bytes).expect("tpl");
    let csv = b"email,Name,Invoice,Date,Attachment\n\
alice@example.com,Alice,INV-1,2024-06-15,ok\n\
bob@example.com,Bob,INV-2,2024-06-15,missing_ref\n";
    let table = parse_csv(csv, &CsvOptions::with_encoding(SourceEncoding::Utf8)).expect("csv");
    let mut cfg = cfg_for("Subj {{invoice}}", sample_body_mapping(), &table);
    cfg.attachment_column = Some("Attachment".to_string());
    cfg.attachment_catalog.insert(
        "ok".to_string(),
        MailMergeAttachmentSpec::from_bytes("ok.txt", "text/plain", b"ok".to_vec()),
    );

    // 1. retry_failed_rows enforces caller expected_source_content_sha256 pin too.
    let mut batch = generate_batch(&template, &table, &cfg, &BTreeMap::new()).expect("batch");
    let mut bad_pin_cfg = cfg.clone();
    bad_pin_cfg.expected_source_content_sha256 = "0".repeat(64);
    assert!(matches!(
        retry_failed_rows(&batch, &template, &table, &bad_pin_cfg),
        Err(BatchError::DataSourceVersionDrift { .. })
    ));

    // 2. Legitimate apply_user_draft_edit between generate_batch and retry_failed_rows PASSES
    //    batch_state_sha256 verification cleanly.
    apply_user_draft_edit(
        &mut batch.rows[0].item.as_mut().unwrap().draft,
        DraftUserEdit {
            subject: Some("Alice Edited Subject".to_string()),
            body_text: Some("Alice edited body.".to_string()),
            attachments: None,
        },
    )
    .expect("edit");
    let retried_after_edit =
        retry_failed_rows(&batch, &template, &table, &cfg).expect("retry passes after user edit");
    assert_eq!(
        retried_after_edit.rows[0].status,
        BatchRowStatus::SkippedUserModified
    );
    assert_eq!(
        retried_after_edit.rows[0]
            .item
            .as_ref()
            .unwrap()
            .draft
            .subject,
        "Alice Edited Subject"
    );

    // 3. Flipping status or attempt without updating batch_state_sha256 fails closed.
    let mut flipped_status = batch.clone();
    flipped_status.rows[0].status = BatchRowStatus::Failed;
    flipped_status.rows[0].item = None;
    flipped_status
        .artifact_digests
        .remove(&flipped_status.rows[0].row_index);
    assert!(matches!(
        retry_failed_rows(&flipped_status, &template, &table, &cfg),
        Err(BatchError::RowBindingMismatch { .. })
    ));

    // 4. Draft source_content_sha256 mismatch rejected in both generate_batch and retry_failed_rows.
    let mut wrong_src_content = batch.rows[0].item.as_ref().unwrap().draft.clone();
    wrong_src_content.source_content_sha256 = "f".repeat(64);
    wrong_src_content.content_sha256 = wrong_src_content.compute_content_sha256();
    let mut ex = BTreeMap::new();
    ex.insert(wrong_src_content.row_index, wrong_src_content.clone());
    assert!(matches!(
        generate_batch(&template, &table, &cfg, &ex),
        Err(BatchError::RowBindingMismatch { .. })
    ));

    let mut bad_retry_src = batch.clone();
    bad_retry_src.rows[0].item.as_mut().unwrap().draft = wrong_src_content;
    assert!(matches!(
        retry_failed_rows(&bad_retry_src, &template, &table, &cfg),
        Err(BatchError::RowBindingMismatch { .. })
    ));

    // 5. Orphan key in existing_drafts absent from table.rows fails closed in generate_batch.
    let mut orphan_draft = batch.rows[0].item.as_ref().unwrap().draft.clone();
    orphan_draft.row_index = 999;
    orphan_draft.content_sha256 = orphan_draft.compute_content_sha256();
    ex.clear();
    ex.insert(999, orphan_draft);
    assert!(matches!(
        generate_batch(&template, &table, &cfg, &ex),
        Err(BatchError::RowBindingMismatch { row_index: 999, .. })
    ));

    // 6. Malformed or oversized content_type rejected.
    assert!(MailMergeAttachment::from_bytes("a.bin", "not-a-mime", b"x").is_err());
    assert!(
        MailMergeAttachment::from_bytes("a.bin", format!("text/{}", "x".repeat(255)), b"x")
            .is_err()
    );
}
