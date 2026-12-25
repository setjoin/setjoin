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
    apply_user_draft_edit, generate_batch, parse_csv, retry_failed_rows, BatchConfigError,
    BatchError, BatchGenerationConfig, BatchOutputLimits, BatchRowError, BatchRowStatus,
    CsvOptions, Document, DraftUserEdit, FieldMapping, MailMergeAttachment,
    MailMergeAttachmentSpec, MailMergeDraft, MailMergeTemplate, MarkupOptions, MergeMapping,
    PdfMarkupMode, RowDiagnostic, SourceEncoding,
};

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

    let mut config =
        BatchGenerationConfig::new("Invoice {{invoice}} for {{name}}", sample_body_mapping());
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
    let config = BatchGenerationConfig::new("Notice {{invoice}}", sample_body_mapping());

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
    let mut markup_cfg = BatchGenerationConfig::new("Notice {{invoice}}", sample_body_mapping());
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
    let mut cfg = BatchGenerationConfig::new("Subj {{invoice}}", sample_body_mapping());
    cfg.expected_template_sha256 = Some("0".repeat(64));
    assert!(matches!(
        generate_batch(&template, &table, &cfg, &BTreeMap::new()),
        Err(BatchError::TemplateVersionDrift { .. })
    ));

    // Data source version drift.
    let mut cfg = BatchGenerationConfig::new("Subj {{invoice}}", sample_body_mapping());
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
    let mut cfg = BatchGenerationConfig::new("Subj {{invoice}}", sample_body_mapping());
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
    let cfg_missing =
        BatchGenerationConfig::new("Subj {{unknown_subj_field}}", sample_body_mapping());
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
    let nl_cfg = BatchGenerationConfig::new("Hi {{name}}", sample_body_mapping());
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
bob@example.com,Bob,INV-2,2024-06-15,flaky\n\
carol@example.com,Carol,INV-3,2024-06-15,ok\n";
    let table = parse_csv(csv, &CsvOptions::with_encoding(SourceEncoding::Utf8)).expect("csv");

    let ok_bytes = b"OK attachment".to_vec();
    let flaky_bytes = b"Fixed attachment bytes".to_vec();
    let mut cfg = BatchGenerationConfig::new("Invoice {{invoice}}", sample_body_mapping());
    cfg.attachment_column = Some("Attachment".to_string());
    cfg.attachment_catalog.insert(
        "ok".to_string(),
        MailMergeAttachmentSpec::from_bytes("ok.txt", "text/plain", ok_bytes.clone()),
    );
    // Deliberately wrong pinned digest causes ONLY Bob (row 3) to fail.
    cfg.attachment_catalog.insert(
        "flaky".to_string(),
        MailMergeAttachmentSpec::from_bytes("flaky.txt", "text/plain", flaky_bytes.clone())
            .with_expected_sha256("a".repeat(64)),
    );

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

    // Fix the flaky attachment digest and retry ONLY failed rows.
    cfg.attachment_catalog.insert(
        "flaky".to_string(),
        MailMergeAttachmentSpec::from_bytes("flaky.txt", "text/plain", flaky_bytes.clone())
            .with_expected_sha256(sha256_of(&flaky_bytes)),
    );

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

    let retried = retry_failed_rows(&first, &template, &table, &cfg).expect("retry ok");
    assert_eq!(retried.rows.len(), 3);
    assert_eq!(retried.generated_count(), 1);
    assert_eq!(retried.failed_count(), 0);
    assert_eq!(retried.skipped_already_succeeded_count(), 1);
    assert_eq!(retried.skipped_user_modified_count(), 1);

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
    assert_eq!(
        bob_item.draft.attachments[0].sha256,
        sha256_of(&flaky_bytes)
    );

    // Carol's user-edited draft was NOT overwritten: bit-for-bit identical.
    assert_eq!(retried.rows[2].status, BatchRowStatus::SkippedUserModified);
    assert_eq!(retried.rows[2].attempt, 1);
    assert_eq!(
        retried.rows[2].item.as_ref().expect("carol"),
        &carol_edited_snapshot
    );

    // Also verify generate_batch protects standalone user-modified & tampered drafts.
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
    let cfg = BatchGenerationConfig::new("Subj {{invoice}}", sample_body_mapping());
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
    let inject_res =
        generate_batch(&tpl_uniform, &inject_table, &cfg, &BTreeMap::new()).expect("ok");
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
    let mut row_limit_cfg = BatchGenerationConfig::new("Subj", sample_body_mapping());
    row_limit_cfg.limits = BatchOutputLimits {
        max_rows: 1,
        ..BatchOutputLimits::default()
    };
    assert!(matches!(
        generate_batch(&tpl_uniform, &table, &row_limit_cfg, &BTreeMap::new()),
        Err(BatchError::RowCountExceeded { rows: 2, limit: 1 })
    ));

    // Per-row byte limit.
    let mut per_row_cfg = BatchGenerationConfig::new("Subj", sample_body_mapping());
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
    let mut total_cfg = BatchGenerationConfig::new("Subj {{invoice}}", sample_body_mapping());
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
    let mut dup_att_cfg = BatchGenerationConfig::new("Subj", sample_body_mapping());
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

    let mut missing_col_cfg = BatchGenerationConfig::new("Subj", sample_body_mapping());
    missing_col_cfg.attachment_column = Some("NoSuchCol".to_string());
    let missing_col_res =
        generate_batch(&tpl_uniform, &table, &missing_col_cfg, &BTreeMap::new()).expect("batch");
    assert!(matches!(
        missing_col_res.rows[0].errors.as_slice(),
        [BatchRowError::InvalidAttachment { .. }]
    ));

    let mut max_att_cfg = BatchGenerationConfig::new("Subj", sample_body_mapping());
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
fn retry_handles_missing_and_skipped_rows_and_catalog_duplicates() {
    let tpl_bytes = sample_template_docx();
    let template = MailMergeTemplate::from_docx_bytes(&tpl_bytes).expect("tpl");
    let csv = b"email,Name,Invoice,Date,Attachment\n\
alice@example.com,Alice,INV-1,2024-06-15,\"a, ,b\"\n\
bob@example.com,Bob,INV-2,2024-06-15,dup\n";
    let table = parse_csv(csv, &CsvOptions::with_encoding(SourceEncoding::Utf8)).expect("csv");

    let mut cfg = BatchGenerationConfig::new("Subj {{invoice}}", sample_body_mapping());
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

    // Retry when row 0 is SkippedUserModified (without item) and row 1 is absent from previous.
    let mut prev = batch.clone();
    prev.rows[0].status = BatchRowStatus::SkippedUserModified;
    prev.rows[0].item = None;
    prev.rows.pop();
    cfg.attachment_catalog.insert(
        "dup".to_string(),
        MailMergeAttachmentSpec::from_bytes("unique.txt", "text/plain", b"u".to_vec()),
    );
    let retried = retry_failed_rows(&prev, &template, &table, &cfg).expect("retry");
    assert_eq!(retried.rows[0].status, BatchRowStatus::SkippedUserModified);
    assert!(retried.rows[0].item.is_none());
    assert_eq!(retried.rows[1].status, BatchRowStatus::Generated);
    assert_eq!(retried.rows[1].attempt, 1);

    // Review template with a static paragraph containing no placeholders.
    let review = ReviewDocument::from_paragraphs(["Static heading.", "Hello {{name}}."])
        .expect("review doc");
    let r_tpl = MailMergeTemplate::from_review_document(&review).expect("review tpl");
    let r_batch = generate_batch(&r_tpl, &table, &cfg, &BTreeMap::new()).expect("r batch");
    assert_eq!(r_batch.generated_count(), 2);
}
