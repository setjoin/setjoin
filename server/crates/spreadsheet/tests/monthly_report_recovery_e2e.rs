//! Simulate a caller losing each acknowledgement while the personal store survives.
mod support;

use setjoin_spreadsheet::{
    monthly_report::{MonthlyReportError as Error, MonthlyReportRequest, MonthlyReportStore},
    monthly_report_recovery::{Access, Approval, RunInputs, RunState},
    print_pdf::{export_workbook_pdf, sha256_hex, CellRange, PrintSettings, SourceBinding},
    CellValue::{Number, Text},
    ExcelDate, Workbook,
};
use support::a1;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn february_close() -> TestResult<(Vec<u8>, MonthlyReportRequest)> {
    let mut book = Workbook::with_sheet_name("Fees")?;
    for (cell, label) in [
        ("A1", "Item"),
        ("B1", "Amount"),
        ("A2", "Accrued"),
        ("A3", "Total"),
        ("C1", "Working inputs"),
    ] {
        book.set_cell_value(0, a1(cell), Text(label.into()))?;
    }
    book.set_cell_value(0, a1("C2"), Number(10.0))?;
    book.set_cell_value(0, a1("C3"), Number(15.0))?;
    book.set_formula(0, a1("B2"), "C2*DAY(TODAY())")?;
    book.set_formula(0, a1("B3"), "B2+C3")?;
    // Save yesterday's calculated values so accepting the XLSX cache would be observable.
    book.set_local_clock(Some(ExcelDate::from_ymd(2024, 2, 28)?));
    book.recalculate()?;
    let xlsx = book.to_bytes()?;
    let report = MonthlyReportRequest {
        source: SourceBinding {
            label: Some("Fees.xlsx".into()),
            revision: Some("close-7".into()),
            sha256: sha256_hex(&xlsx),
        },
        as_of: "2024-02-29".into(),
        recipients: vec!["finance@example.test".into(), "review@example.test".into()],
        print: PrintSettings {
            sheet_name: Some("Fees".into()),
            area: Some(CellRange::parse("A1:B3")?),
            repeat_rows: Some((1, 1)),
            row_breaks: vec![3],
            ..PrintSettings::default()
        },
        expected_totals: [(a1("B2"), 290.0), (a1("B3"), 305.0)].into(),
        expected_pages: 2,
    };
    Ok((xlsx, report))
}

fn inputs<'a>(xlsx: &'a [u8], report: &'a MonthlyReportRequest) -> RunInputs<'a> {
    RunInputs {
        xlsx,
        report,
        actor_id: "reviewer",
        policy_revision: "personal-v1",
        access: Access::Current,
        approval: Approval::PersonalDraft,
        expected_pdf_sha256: None,
    }
}

#[test]
fn lost_acknowledgements_recover_the_approved_leap_day_pdf_exactly_once() -> TestResult {
    let (xlsx, report) = february_close()?;
    let mut values = Workbook::from_bytes(&xlsx)?;
    assert_eq!(values.effective_value(0, a1("B3")), Some(&Number(295.0)));

    // Render the hand-calculated result directly, independently of both report paths.
    for (&cell, &amount) in &report.expected_totals {
        values.set_cell_value(0, cell, Number(amount))?;
    }
    let settings = PrintSettings {
        source_binding: Some(report.source.clone()),
        ..report.print.clone()
    };
    let expected = export_workbook_pdf(&values, &settings)?;
    let digest = sha256_hex(&expected.bytes);
    let sha256 = digest.as_str();
    let approved = RunInputs {
        expected_pdf_sha256: Some(sha256),
        ..inputs(&xlsx, &report)
    };
    let mut store = MonthlyReportStore::default();
    let key = approved.start(&mut store)?;
    for checkpoint in [
        RunState::Bound,
        RunState::SourceAdmitted,
        RunState::PdfExported { sha256 },
        RunState::ArtifactAttached { sha256 },
    ] {
        assert_eq!(approved.start(&mut store)?, key);
        assert_eq!(approved.read_back(&store, &key)?, checkpoint);
        assert!(store.get(&key).is_none());
        assert_eq!(store.draft_count(), 0);
        approved.resume(&mut store, &key)?;
    }

    // The final acknowledgement was lost too. A retry must find the published draft.
    assert_eq!(approved.start(&mut store)?, key);
    let draft = store.get(&key).ok_or("missing confirmed draft")?;
    assert_eq!(
        approved.read_back(&store, &key)?,
        RunState::Confirmed(draft)
    );
    assert_eq!(draft.idempotency_key, key);
    assert_eq!(draft.source, report.source);
    assert_eq!(draft.as_of, report.as_of);
    assert_eq!(draft.message.subject, "Monthly report 2024-02");
    assert_eq!(draft.message.recipients, report.recipients);
    assert!(!draft.send_allowed);
    assert_eq!(draft.totals, report.expected_totals);
    assert_eq!(draft.pages, 2);
    assert_eq!(draft.pdf_sha256, sha256);
    assert_eq!(draft.pdf_bytes, expected.bytes);
    let pdf = String::from_utf8_lossy(&draft.pdf_bytes);
    assert!(pdf.starts_with("%PDF-1.4") && pdf.ends_with("%%EOF\n"));
    assert!(pdf.contains(&report.source.sha256));
    assert_eq!(pdf.matches("(Amount) Tj").count(), 2);
    assert!(pdf.contains("(290) Tj") && pdf.contains("(305) Tj"));
    assert!(!pdf.contains("Working inputs") && !pdf.contains("TODAY"));

    let RunState::Confirmed(replay) = approved.resume(&mut store, &key)? else {
        return Err("retry did not return the confirmed draft".into());
    };
    assert_eq!(replay.pdf_bytes, expected.bytes);
    assert_eq!(store.draft_count(), 1);
    Ok(())
}

#[test]
fn identical_pdf_bytes_do_not_merge_separate_recipient_approvals() -> TestResult {
    let (xlsx, report) = february_close()?;
    let mut reordered = report.clone();
    reordered.recipients.reverse();
    let first = inputs(&xlsx, &report);
    let second = inputs(&xlsx, &reordered);
    let mut store = MonthlyReportStore::default();
    let first_key = first.start(&mut store)?;
    let second_key = second.start(&mut store)?;
    assert_ne!(first_key, second_key);
    for _ in 0..3 {
        first.resume(&mut store, &first_key)?;
        second.resume(&mut store, &second_key)?;
    }
    assert_eq!(store.draft_count(), 0);
    assert!(matches!(
        second.resume(&mut store, &first_key),
        Err(Error::NewRunRequired)
    ));
    let revoked = RunInputs {
        access: Access::PermissionRevoked,
        ..first
    };
    assert!(matches!(
        revoked.resume(&mut store, &first_key),
        Err(Error::PermissionRevoked)
    ));

    let RunState::Confirmed(other) = second.resume(&mut store, &second_key)? else {
        return Err("second approval did not publish".into());
    };
    assert_eq!(other.message.recipients, reordered.recipients);
    let bytes = other.pdf_bytes.clone();
    let digest = sha256_hex(&bytes);
    store.mark_deleted(&second_key)?;
    assert!(matches!(second.start(&mut store), Err(Error::DraftDeleted)));
    assert_eq!(
        first.read_back(&store, &first_key)?,
        RunState::ArtifactAttached { sha256: &digest }
    );
    let RunState::Confirmed(draft) = first.resume(&mut store, &first_key)? else {
        return Err("first approval did not recover".into());
    };
    assert_eq!(draft.message.recipients, report.recipients);
    assert_eq!(draft.pdf_bytes, bytes);
    assert!(!draft.send_allowed);
    assert!(store.get(&second_key).is_none());
    assert_eq!(store.draft_count(), 1);
    Ok(())
}

#[test]
fn a_correct_total_cannot_authorize_a_different_page_layout_on_retry() -> TestResult {
    let (xlsx, report) = february_close()?;
    let mut reference = MonthlyReportStore::default();
    let original_digest = reference.prepare(&xlsx, &report)?.pdf_sha256.clone();
    let mut revised = report.clone();
    revised.print.repeat_rows = None;
    let revised_pdf = reference.prepare(&xlsx, &revised)?;
    assert_eq!(revised_pdf.pages, report.expected_pages);
    assert_eq!(revised_pdf.totals, report.expected_totals);
    assert_ne!(revised_pdf.pdf_sha256, original_digest);

    let stale = RunInputs {
        expected_pdf_sha256: Some(&original_digest),
        ..inputs(&xlsx, &revised)
    };
    let mut store = MonthlyReportStore::default();
    let key = stale.start(&mut store)?;
    assert_eq!(stale.resume(&mut store, &key)?, RunState::SourceAdmitted);
    for _ in 0..2 {
        assert!(matches!(
            stale.resume(&mut store, &key),
            Err(Error::PdfMismatch)
        ));
        assert_eq!(stale.start(&mut store)?, key);
        assert_eq!(stale.read_back(&store, &key)?, RunState::SourceAdmitted);
        assert!(store.get(&key).is_none());
    }
    let corrected = RunInputs {
        expected_pdf_sha256: Some(&revised_pdf.pdf_sha256),
        ..stale
    };
    assert!(matches!(
        corrected.resume(&mut store, &key),
        Err(Error::NewRunRequired)
    ));
    assert_eq!(store.draft_count(), 0);
    let new_key = corrected.start(&mut store)?;
    assert_ne!(new_key, key);
    for _ in 0..4 {
        corrected.resume(&mut store, &new_key)?;
    }
    let draft = store.get(&new_key).ok_or("missing revised draft")?;
    assert_eq!(draft.pdf_bytes, revised_pdf.pdf_bytes);
    assert_eq!(store.draft_count(), 1);
    assert_eq!(stale.read_back(&store, &key)?, RunState::SourceAdmitted);
    Ok(())
}

#[test]
fn a_run_id_alone_cannot_recover_or_recreate_a_lost_store() -> TestResult {
    let (xlsx, report) = february_close()?;
    let input = inputs(&xlsx, &report);
    let key = {
        let mut store = MonthlyReportStore::default();
        let key = input.start(&mut store)?;
        input.resume(&mut store, &key)?;
        assert!(matches!(
            input.resume(&mut store, &key)?,
            RunState::PdfExported { .. }
        ));
        key
    };
    let mut empty = MonthlyReportStore::default();
    assert!(matches!(
        input.read_back(&empty, &key),
        Err(Error::UnknownRun)
    ));
    assert!(matches!(
        input.resume(&mut empty, &key),
        Err(Error::UnknownRun)
    ));
    assert_eq!(empty.draft_count(), 0);
    assert_eq!(input.start(&mut empty)?, key);
    assert_eq!(input.read_back(&empty, &key)?, RunState::Bound);
    Ok(())
}
