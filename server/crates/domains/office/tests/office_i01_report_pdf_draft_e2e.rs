//! I01 (#1178) binds a personal PDF draft to an approved Office workbook version.

use setjoin_contracts::ids::{ActorId, Digest, NodeId, SpaceId, VersionId};
use setjoin_office::{
    token_hash_bytes,
    xlsx_drive_handoff_guard::{DriveHead, FileScope, FormulaCache, Handoff, WriteGrant},
    xlsx_handoff::CONTENT_TYPE,
};
use setjoin_spreadsheet::{
    monthly_report::{MonthlyReportError as Error, MonthlyReportRequest, MonthlyReportStore},
    print_pdf::{CellRange, PrintSettings, SourceBinding},
    CellAddr, CellValue, ExcelDate, Workbook,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn workbook(daily_rate: f64) -> TestResult<Vec<u8>> {
    let mut book = Workbook::with_sheet_name("Usage")?;
    for (cell, label) in [("A1", "Daily"), ("A2", "Total"), ("C1", "Internal")] {
        book.set_cell_value(0, CellAddr::from_a1(cell)?, CellValue::Text(label.into()))?;
    }
    book.set_cell_value(0, CellAddr::from_a1("B1")?, CellValue::Number(daily_rate))?;
    book.set_formula(0, CellAddr::from_a1("B2")?, "B1*DAY(TODAY())")?;
    // The saved calculation predates the approved month end by one day.
    book.set_local_clock(Some(ExcelDate::from_ymd(2026, 4, 29)?));
    book.recalculate()?;
    Ok(book.to_bytes()?)
}

fn approved_report(xlsx: &[u8]) -> TestResult<MonthlyReportRequest> {
    let grant = WriteGrant {
        file: FileScope {
            tenant_id: 1,
            space_id: SpaceId::new(2).unwrap(),
            file_node_id: NodeId::new(3).unwrap(),
        },
        actor_id: ActorId::new(4).unwrap(),
        epoch: 5,
    };
    let base = VersionId::new(40).unwrap();
    let mut head = DriveHead::new(grant.file, base).unwrap();
    let handoff = Handoff {
        grant,
        base_version_id: base,
        filename: "Usage.xlsx",
        content_type: CONTENT_TYPE,
        sha256: Digest::from_hex(&token_hash_bytes(xlsx)).unwrap(),
        byte_len: xlsx.len(),
        formula_cache: FormulaCache::Stale,
    };
    let saved = head
        .validate_and_advance(Some(grant), VersionId::new(42).unwrap(), handoff, xlsx)
        .expect("accept the pinned workbook");
    let source = SourceBinding {
        revision: Some(saved.version_id().decimal()),
        label: Some(saved.handoff().filename.into()),
        sha256: token_hash_bytes(saved.bytes()),
    };
    Ok(MonthlyReportRequest {
        as_of: "2026-04-30".into(),
        recipients: vec!["finance@example.test".into(), "review@example.test".into()],
        print: PrintSettings {
            sheet_name: Some("Usage".into()),
            area: Some(CellRange::parse("A1:B2")?),
            row_breaks: vec![2],
            source_binding: Some(source.clone()),
            ..PrintSettings::default()
        },
        source,
        expected_totals: [(CellAddr::from_a1("B2")?, 750.0)].into(),
        expected_pages: 2,
    })
}

#[test]
fn month_end_recalculates_one_pdf_for_the_entire_recipient_list() -> TestResult {
    let xlsx = workbook(25.0)?;
    let approved = approved_report(&xlsx)?;
    let total = CellAddr::from_a1("B2")?;
    assert_eq!(
        Workbook::from_bytes(&xlsx)?.effective_value(0, total),
        Some(&CellValue::Number(725.0))
    );

    let mut store = MonthlyReportStore::default();
    let draft = store.prepare(&xlsx, &approved)?;
    assert_eq!(draft.source, approved.source);
    assert_eq!(draft.as_of, "2026-04-30");
    assert_eq!(draft.message.subject, "Monthly report 2026-04");
    assert_eq!(draft.message.recipients, approved.recipients);
    assert_eq!(draft.totals[&total], 750.0);
    assert_eq!(draft.pages, 2);
    assert!(!draft.send_allowed);
    assert_eq!(draft.pdf_sha256, token_hash_bytes(&draft.pdf_bytes));
    let pdf = String::from_utf8_lossy(&draft.pdf_bytes);
    assert!(pdf.starts_with("%PDF-1.4"));
    assert_eq!(pdf.matches("%%EOF").count(), 1);
    assert!(pdf.contains("/Count 2"));
    assert!(pdf.contains(&format!(
        "setjoin-source-sha256:{};setjoin-source-revision:42",
        token_hash_bytes(&xlsx)
    )));
    assert!(pdf.contains("(Daily) Tj"));
    assert_eq!(pdf.matches("(750) Tj").count(), 1);
    assert!(!pdf.contains("(725) Tj"));
    assert!(!pdf.contains("TODAY"));
    assert!(!pdf.contains("Internal"));

    let key = draft.idempotency_key.clone();
    let attachment = draft.pdf_bytes.clone();
    let retry = store.prepare(&xlsx, &approved)?;
    assert_eq!(retry.idempotency_key, key);
    assert_eq!(retry.pdf_bytes, attachment);
    assert_eq!(store.draft_count(), 1);
    Ok(())
}

#[test]
fn mismatched_approvals_publish_nothing_and_retries_recheck_the_pin() -> TestResult {
    let xlsx = workbook(25.0)?;
    let approved = approved_report(&xlsx)?;
    let mut store = MonthlyReportStore::default();
    let mut duplicate = approved.clone();
    duplicate.recipients.push("Finance@example.test".into());
    assert!(matches!(
        store.prepare(&xlsx, &duplicate),
        Err(Error::InvalidRecipients)
    ));

    let mut stale = approved.clone();
    stale.source.revision = Some("40".into());
    assert!(matches!(
        store.prepare(&xlsx, &stale),
        Err(Error::SourceMismatch)
    ));

    let total = CellAddr::from_a1("B2")?;
    let mut cached = approved.clone();
    cached.expected_totals.insert(total, 725.0);
    assert!(matches!(
        store.prepare(&xlsx, &cached),
        Err(Error::TotalMismatch(cell)) if cell == total
    ));
    let mut wrong_pages = approved.clone();
    wrong_pages.expected_pages = 1;
    assert!(matches!(
        store.prepare(&xlsx, &wrong_pages),
        Err(Error::PageMismatch {
            expected: 1,
            actual: 2
        })
    ));
    assert_eq!(store.draft_count(), 0);

    let key = store.prepare(&xlsx, &approved)?.idempotency_key.clone();
    let changed = workbook(26.0)?;
    assert!(matches!(
        store.prepare(&changed, &approved),
        Err(Error::SourceMismatch)
    ));
    assert_eq!(store.draft_count(), 1);
    assert_eq!(store.get(&key).unwrap().source, approved.source);
    Ok(())
}

#[test]
fn retry_preserves_personal_edits_and_respects_deletion() -> TestResult {
    let xlsx = workbook(25.0)?;
    let approved = approved_report(&xlsx)?;
    let mut store = MonthlyReportStore::default();
    let key = store.prepare(&xlsx, &approved)?.idempotency_key.clone();
    store.edit(&key)?.body = "Please review the April usage.".into();
    assert!(matches!(
        store.prepare(&xlsx, &approved),
        Err(Error::DraftModified)
    ));
    let edited = store.get(&key).unwrap();
    assert_eq!(edited.message.body, "Please review the April usage.");
    assert!(!edited.send_allowed);
    assert_eq!(store.draft_count(), 1);

    store.mark_deleted(&key)?;
    assert!(matches!(
        store.prepare(&xlsx, &approved),
        Err(Error::DraftDeleted)
    ));
    assert!(store.get(&key).is_none());
    assert_eq!(store.draft_count(), 0);
    Ok(())
}
