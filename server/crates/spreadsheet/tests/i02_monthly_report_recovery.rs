//! A lost response is simulated by dropping the result and retaining only
//! the caller's approval, run ID and personal mailbox store.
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
    book.set_cell_value(0, a1("A1"), CellValue::Number(2.0))?;
    book.set_formula(0, a1("A2"), "A1*DAY(TODAY())")?;
    let bytes = book.to_bytes()?;
    let report = MonthlyReportRequest {
        source: SourceBinding {
            label: Some("June.xlsx".into()),
            revision: Some("approved-42".into()),
            sha256: sha256_hex(&bytes),
        },
        as_of: "2024-06-15".into(),
        recipients: vec!["one@example.test".into(), "two@example.test".into()],
        print: PrintSettings {
            sheet_name: Some("Report".into()),
            area: Some(CellRange::parse("A1:A2")?),
            ..PrintSettings::default()
        },
        expected_pages: 1,
        expected_totals: [(a1("A2"), 30.0)].into(),
    };
    Ok((bytes, report))
}

fn inputs<'a>(xlsx: &'a [u8], report: &'a MonthlyReportRequest) -> RunInputs<'a> {
    RunInputs {
        xlsx,
        report,
        actor_id: "author",
        policy_revision: "personal-v1",
        access: Access::Current,
        approval: Approval::PersonalDraft,
        expected_pdf_sha256: None,
    }
}

fn advance(
    input: RunInputs<'_>,
    store: &mut MonthlyReportStore,
    key: &str,
    steps: usize,
) -> TestResult {
    for _ in 0..steps {
        input.resume(store, key)?;
    }
    Ok(())
}

#[test]
fn interruption_before_or_after_each_commit_resumes_only_the_missing_steps() -> TestResult {
    let (bytes, report) = fixture()?;
    let mut reference = MonthlyReportStore::default();
    let expected = reference.prepare(&bytes, &report)?;
    let input = RunInputs {
        expected_pdf_sha256: Some(&expected.pdf_sha256),
        ..inputs(&bytes, &report)
    };
    for committed in 0..=4 {
        let mut store = MonthlyReportStore::default();
        let key = input.start(&mut store)?;
        advance(input, &mut store, &key, committed)?;
        assert_eq!(input.start(&mut store)?, key);
        for step in committed..=4 {
            assert_eq!(store.draft_count(), usize::from(step == 4));
            let output = input.read_back(&store, &key)?;
            match step {
                0 => assert_eq!(output, RunState::Bound),
                1 => assert_eq!(output, RunState::SourceAdmitted),
                2 => assert_eq!(
                    output,
                    RunState::PdfExported {
                        sha256: &expected.pdf_sha256
                    }
                ),
                3 => assert_eq!(
                    output,
                    RunState::ArtifactAttached {
                        sha256: &expected.pdf_sha256
                    }
                ),
                _ => {
                    let draft = store.get(&key).ok_or("missing final draft")?;
                    assert_eq!(output, RunState::Confirmed(draft));
                    assert_eq!(draft.idempotency_key, key);
                    assert_eq!(draft.message, expected.message);
                    assert_eq!(draft.pdf_bytes, expected.pdf_bytes);
                    assert_eq!(draft.pdf_sha256, sha256_hex(&draft.pdf_bytes));
                    assert_eq!(draft.totals, report.expected_totals);
                    assert!(!draft.send_allowed);
                    break;
                }
            }
            assert!(store.get(&key).is_none());
            assert!(matches!(store.edit(&key), Err(Error::UnknownDraft)));
            input.resume(&mut store, &key)?;
        }
    }
    Ok(())
}

#[test]
fn draft_write_timeout_returns_the_exact_stored_receipt_without_rebuilding() -> TestResult {
    let (bytes, report) = fixture()?;
    let input = inputs(&bytes, &report);
    let mut store = MonthlyReportStore::default();
    let key = input.start(&mut store)?;
    advance(input, &mut store, &key, 4)?;
    let saved = store.get(&key).ok_or("draft was not committed")?;
    let identity = std::ptr::from_ref(saved);
    let pdf = saved.pdf_bytes.as_ptr();
    for _ in 0..2 {
        let RunState::Confirmed(draft) = input.resume(&mut store, &key)? else {
            return Err("draft replay made new work".into());
        };
        assert_eq!(identity, std::ptr::from_ref(draft));
        assert_eq!(pdf, draft.pdf_bytes.as_ptr());
        assert!(!draft.send_allowed);
    }
    assert_eq!(store.draft_count(), 1);
    Ok(())
}

#[test]
fn changed_approval_requires_explicit_start_and_preserves_the_original_run() -> TestResult {
    let (bytes, report) = fixture()?;
    let input = inputs(&bytes, &report);
    let mut store = MonthlyReportStore::default();
    let key = input.start(&mut store)?;
    advance(input, &mut store, &key, 3)?;
    let mut revision = report.clone();
    revision.source.revision = Some("approved-43".into());
    let mut recipients = report.clone();
    recipients.recipients[0] = "other@example.test".into();
    let mut layout = report.clone();
    layout.print.header_template = Some("June report".into());
    let mut pages = report.clone();
    pages.expected_pages = 2;
    let mut totals = report.clone();
    totals.expected_totals.insert(a1("A2"), 31.0);
    let mut changed_bytes = bytes.clone();
    changed_bytes.push(0);
    let mut new_pin = report.clone();
    new_pin.source.sha256 = sha256_hex(&changed_bytes);
    let digest = "0".repeat(64);
    for changed in [
        inputs(&bytes, &revision),
        inputs(&bytes, &recipients),
        inputs(&bytes, &layout),
        inputs(&bytes, &pages),
        inputs(&bytes, &totals),
        inputs(&changed_bytes, &new_pin),
        RunInputs {
            actor_id: "other",
            ..input
        },
        RunInputs {
            policy_revision: "personal-v2",
            ..input
        },
        RunInputs {
            expected_pdf_sha256: Some(&digest),
            ..input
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
        let new_key = changed.start(&mut store)?;
        assert_ne!(new_key, key);
        assert_eq!(changed.read_back(&store, &new_key)?, RunState::Bound);
    }
    let tampered = inputs(&changed_bytes, &report);
    assert!(matches!(
        tampered.resume(&mut store, &key),
        Err(Error::NewRunRequired)
    ));
    assert!(matches!(
        tampered.start(&mut store),
        Err(Error::SourceMismatch)
    ));
    assert_eq!(store.draft_count(), 0);
    assert!(matches!(
        input.resume(&mut store, &key)?,
        RunState::Confirmed(_)
    ));
    let mut empty = MonthlyReportStore::default();
    assert!(matches!(
        input.resume(&mut empty, &key),
        Err(Error::UnknownRun)
    ));
    Ok(())
}

#[test]
fn invalid_bindings_are_refused_and_access_is_checked_before_the_workbook() -> TestResult {
    let (bytes, report) = fixture()?;
    let input = inputs(&bytes, &report);
    let mut store = MonthlyReportStore::default();
    for invalid in [
        RunInputs {
            actor_id: " ",
            ..input
        },
        RunInputs {
            policy_revision: "",
            ..input
        },
        RunInputs {
            expected_pdf_sha256: Some("invalid"),
            ..input
        },
    ] {
        assert!(matches!(
            invalid.start(&mut store),
            Err(Error::InvalidRunBinding)
        ));
    }

    let denied = RunInputs {
        xlsx: b"wrong workbook",
        access: Access::PermissionRevoked,
        ..input
    };
    assert!(matches!(
        denied.start(&mut store),
        Err(Error::PermissionRevoked)
    ));
    assert!(matches!(
        denied.read_back(&store, "unknown"),
        Err(Error::PermissionRevoked)
    ));
    assert!(matches!(
        denied.resume(&mut store, "unknown"),
        Err(Error::PermissionRevoked)
    ));
    Ok(())
}

#[test]
fn fresh_authority_is_required_even_after_a_lost_final_acknowledgement() -> TestResult {
    let (bytes, report) = fixture()?;
    let input = inputs(&bytes, &report);
    let mut store = MonthlyReportStore::default();
    let key = input.start(&mut store)?;
    for step in 0..=4 {
        for access in [
            Access::StaleCredential,
            Access::ExpiredToken,
            Access::PermissionRevoked,
        ] {
            let denied = RunInputs { access, ..input };
            for error in [
                denied.start(&mut store).err(),
                denied.read_back(&store, &key).err(),
                denied.resume(&mut store, &key).err(),
            ] {
                assert!(matches!(
                    (access, error),
                    (Access::StaleCredential, Some(Error::StaleCredential))
                        | (Access::ExpiredToken, Some(Error::ExpiredToken))
                        | (Access::PermissionRevoked, Some(Error::PermissionRevoked))
                ));
            }
        }
        for approval in [Approval::B11MailMerge, Approval::B12MailMerge] {
            let batch = RunInputs { approval, ..input };
            assert!(matches!(
                batch.start(&mut store),
                Err(Error::BatchApprovalForbidden)
            ));
            assert!(matches!(
                batch.read_back(&store, &key),
                Err(Error::BatchApprovalForbidden)
            ));
            assert!(matches!(
                batch.resume(&mut store, &key),
                Err(Error::BatchApprovalForbidden)
            ));
        }
        assert_eq!(store.draft_count(), usize::from(step == 4));
        assert!(matches!(
            (step, input.read_back(&store, &key)?),
            (0, RunState::Bound)
                | (1, RunState::SourceAdmitted)
                | (2, RunState::PdfExported { .. })
                | (3, RunState::ArtifactAttached { .. })
                | (4, RunState::Confirmed(_))
        ));
        input.resume(&mut store, &key)?;
    }
    Ok(())
}

#[test]
fn edited_or_terminal_drafts_block_recovery_including_repeated_start() -> TestResult {
    let (bytes, report) = fixture()?;
    let input = inputs(&bytes, &report);
    let mut store = MonthlyReportStore::default();
    let key = input.start(&mut store)?;
    advance(input, &mut store, &key, 4)?;
    store.edit(&key)?.body = "My edits".into();
    assert!(matches!(
        input.read_back(&store, &key),
        Err(Error::DraftModified)
    ));
    assert!(matches!(
        input.resume(&mut store, &key),
        Err(Error::DraftModified)
    ));
    assert!(matches!(input.start(&mut store), Err(Error::DraftModified)));
    let edited = store.get(&key).ok_or("lost personal edits")?;
    assert_eq!(edited.message.body, "My edits");
    assert!(!edited.send_allowed);
    store.mark_deleted(&key)?;
    assert!(matches!(
        input.resume(&mut store, &key),
        Err(Error::DraftDeleted)
    ));
    assert!(matches!(input.start(&mut store), Err(Error::DraftDeleted)));
    let mut other = MonthlyReportStore::default();
    let key = input.start(&mut other)?;
    advance(input, &mut other, &key, 4)?;
    other.mark_sent(&key)?;
    assert!(matches!(
        input.resume(&mut other, &key),
        Err(Error::DraftAlreadySent)
    ));
    assert!(matches!(
        input.start(&mut other),
        Err(Error::DraftAlreadySent)
    ));
    assert_eq!(store.draft_count() + other.draft_count(), 0);
    Ok(())
}

#[test]
fn failed_admission_or_pdf_verification_preserves_the_previous_output() -> TestResult {
    let (bytes, report) = fixture()?;
    let mut store = MonthlyReportStore::default();
    let mut invalid = report.clone();
    invalid.source.sha256 = sha256_hex(b"broken");
    let broken = inputs(b"broken", &invalid);
    let key = broken.start(&mut store)?;
    assert!(matches!(
        broken.resume(&mut store, &key),
        Err(Error::Workbook(_))
    ));
    assert_eq!(broken.read_back(&store, &key)?, RunState::Bound);

    let digest = "0".repeat(64);
    let pinned = RunInputs {
        expected_pdf_sha256: Some(&digest),
        ..inputs(&bytes, &report)
    };
    let key = pinned.start(&mut store)?;
    pinned.resume(&mut store, &key)?;
    assert!(matches!(
        pinned.resume(&mut store, &key),
        Err(Error::PdfMismatch)
    ));
    assert_eq!(pinned.read_back(&store, &key)?, RunState::SourceAdmitted);
    assert_eq!(store.draft_count(), 0);
    Ok(())
}
