#![forbid(unsafe_code)]

mod support;

use setjoin_spreadsheet::{
    monthly_report::{MonthlyReportError as Error, MonthlyReportRequest, MonthlyReportStore},
    monthly_report_recovery::{Access, Approval, RunInputs, RunState},
    print_pdf::{sha256_hex, CellRange, PrintSettings, SourceBinding},
    CellValue, Workbook,
};
use support::a1;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn fixture() -> TestResult<(Vec<u8>, MonthlyReportRequest)> {
    let mut book = Workbook::with_sheet_name("Report")?;
    book.set_cell_value(0, a1("A1"), CellValue::Number(25.0))?;
    book.set_formula(0, a1("A2"), "DAY(TODAY())")?;
    book.set_formula(0, a1("A3"), "A1*A2")?;
    let bytes = book.to_bytes()?;
    let report = MonthlyReportRequest {
        source: SourceBinding {
            label: Some("Accruals.xlsx".into()),
            revision: Some("approved-7".into()),
            sha256: sha256_hex(&bytes),
        },
        as_of: "2024-06-30".into(),
        recipients: vec!["finance@example.test".into(), "review@example.test".into()],
        print: PrintSettings {
            sheet_name: Some("Report".into()),
            area: Some(CellRange::parse("A1:A3")?),
            row_breaks: vec![2],
            ..PrintSettings::default()
        },
        expected_totals: [(a1("A3"), 750.0)].into(),
        expected_pages: 2,
    };
    Ok((bytes, report))
}

fn approved<'a>(
    xlsx: &'a [u8],
    report: &'a MonthlyReportRequest,
    digest: &'a str,
) -> RunInputs<'a> {
    RunInputs {
        xlsx,
        report,
        actor_id: "accountant",
        policy_revision: "personal-v1",
        approval: Approval::PersonalDraft,
        access: Access::Current,
        expected_pdf_sha256: Some(digest),
    }
}

#[test]
fn approved_pages_share_one_pdf_and_one_personal_draft_on_retry() -> TestResult {
    let (xlsx, report) = fixture()?;
    let mut store = MonthlyReportStore::default();
    let draft = store.prepare(&xlsx, &report)?;
    assert_eq!(draft.source, report.source);
    assert_eq!(draft.message.recipients, report.recipients);
    assert_eq!(draft.message.subject, "Monthly report 2024-06");
    assert_eq!(draft.totals, report.expected_totals);
    assert_eq!(draft.pages, 2);
    assert!(!draft.send_allowed);
    let pdf = String::from_utf8_lossy(&draft.pdf_bytes);
    assert!(pdf.starts_with("%PDF-"));
    assert_eq!(pdf.matches("%%EOF").count(), 1);
    assert!(pdf.contains("/Count 2"));
    assert!(pdf.contains("(750) Tj"));
    assert_eq!(draft.pdf_sha256, sha256_hex(&draft.pdf_bytes));
    let key = draft.idempotency_key.clone();
    assert_eq!(store.prepare(&xlsx, &report)?.idempotency_key, key);
    assert_eq!(store.draft_count(), 1);
    Ok(())
}

#[test]
fn interrupted_export_and_attachment_resume_to_the_exact_approved_pdf() -> TestResult {
    let (xlsx, report) = fixture()?;
    let mut reference = MonthlyReportStore::default();
    let expected = reference.prepare(&xlsx, &report)?;
    let sha256 = expected.pdf_sha256.as_str();
    let input = approved(&xlsx, &report, sha256);
    let mut store = MonthlyReportStore::default();
    let key = input.start(&mut store)?;
    assert_ne!(key, expected.idempotency_key);
    assert_eq!(input.resume(&mut store, &key)?, RunState::SourceAdmitted);
    for checkpoint in [
        RunState::PdfExported { sha256 },
        RunState::ArtifactAttached { sha256 },
    ] {
        // Lose the acknowledgement and recover from the retained mailbox.
        input.resume(&mut store, &key)?;
        let retry = approved(&xlsx, &report, sha256);
        assert_eq!(retry.start(&mut store)?, key);
        let expired = RunInputs {
            access: Access::StaleCredential,
            ..retry
        };
        assert!(matches!(
            expired.resume(&mut store, &key),
            Err(Error::StaleCredential)
        ));
        let changed_policy = RunInputs {
            policy_revision: "personal-v2",
            ..retry
        };
        assert!(matches!(
            changed_policy.resume(&mut store, &key),
            Err(Error::NewRunRequired)
        ));
        assert_eq!(retry.read_back(&store, &key)?, checkpoint);
        assert!(store.get(&key).is_none());
        assert_eq!(store.draft_count(), 0);
    }
    for _ in 0..2 {
        let RunState::Confirmed(draft) = input.resume(&mut store, &key)? else {
            return Err("expected the confirmed personal draft".into());
        };
        assert_eq!(draft.idempotency_key, key);
        assert_eq!(draft.message, expected.message);
        assert_eq!(draft.pdf_bytes, expected.pdf_bytes);
        assert_eq!(draft.pdf_sha256, sha256);
        assert!(!draft.send_allowed);
    }
    assert_eq!(store.draft_count(), 1);
    Ok(())
}

#[test]
fn previous_month_pdf_approval_cannot_be_reused_or_removed_during_recovery() -> TestResult {
    let (xlsx, june) = fixture()?;
    let mut july = june.clone();
    july.as_of = "2024-07-31".into();
    july.expected_totals.insert(a1("A3"), 775.0);
    let mut reference = MonthlyReportStore::default();
    let old_digest = reference.prepare(&xlsx, &june)?.pdf_sha256.clone();
    let current = reference.prepare(&xlsx, &july)?;
    assert_ne!(old_digest, current.pdf_sha256);

    let mut store = MonthlyReportStore::default();
    let stale = approved(&xlsx, &july, &old_digest);
    let key = stale.start(&mut store)?;
    assert_eq!(stale.resume(&mut store, &key)?, RunState::SourceAdmitted);
    assert!(matches!(
        stale.resume(&mut store, &key),
        Err(Error::PdfMismatch)
    ));
    let renewed = approved(&xlsx, &july, &current.pdf_sha256);
    for changed in [
        renewed,
        RunInputs {
            expected_pdf_sha256: None,
            ..stale
        },
    ] {
        assert!(matches!(
            changed.read_back(&store, &key),
            Err(Error::NewRunRequired)
        ));
        assert!(matches!(
            changed.resume(&mut store, &key),
            Err(Error::NewRunRequired)
        ));
    }
    assert_eq!(stale.read_back(&store, &key)?, RunState::SourceAdmitted);
    assert_eq!(store.draft_count(), 0);

    let new_key = renewed.start(&mut store)?;
    assert_ne!(new_key, key);
    assert_eq!(renewed.read_back(&store, &new_key)?, RunState::Bound);
    for _ in 0..4 {
        renewed.resume(&mut store, &new_key)?;
    }
    let draft = store.get(&new_key).ok_or("missing July draft")?;
    assert_eq!(draft.pdf_bytes, current.pdf_bytes);
    assert_eq!(draft.message.subject, "Monthly report 2024-07");
    assert_eq!(draft.totals, july.expected_totals);
    assert!(!draft.send_allowed);
    assert_eq!(store.draft_count(), 1);
    assert_eq!(stale.read_back(&store, &key)?, RunState::SourceAdmitted);
    Ok(())
}
