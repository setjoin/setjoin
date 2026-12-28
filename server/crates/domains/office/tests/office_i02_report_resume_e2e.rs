//! I02 (#1185). Recover a personal report from a pinned Office workbook in memory.

use setjoin_contracts::ids::{ActorId, Digest, NodeId, SpaceId, VersionId};
use setjoin_office::{
    xlsx_drive_handoff_guard::{DriveHead, FileScope, FormulaCache, Handoff, WriteGrant},
    xlsx_handoff::CONTENT_TYPE,
};
use setjoin_spreadsheet::{
    monthly_report::{MonthlyReportError as Error, MonthlyReportRequest, MonthlyReportStore},
    monthly_report_recovery::{Access, Approval, RunInputs, RunState},
    print_pdf::{sha256_hex, CellRange, PrintSettings, SourceBinding},
    CellAddr,
    CellValue::Number,
    ExcelDate, Workbook,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn april_close() -> TestResult<(Vec<u8>, MonthlyReportRequest)> {
    let mut book = Workbook::with_sheet_name("Accruals")?;
    let total = CellAddr::from_a1("A2")?;
    book.set_cell_value(0, CellAddr::from_a1("A1")?, Number(125.0))?;
    book.set_formula(0, total, "A1*DAY(TODAY())")?;
    book.set_local_clock(Some(ExcelDate::from_ymd(2026, 4, 29)?));
    book.recalculate()?;
    let bytes = book.to_bytes()?;
    assert_eq!(
        Workbook::from_bytes(&bytes)?.effective_value(0, total),
        Some(&Number(3625.0))
    );

    let grant = WriteGrant {
        file: FileScope {
            tenant_id: 1,
            space_id: SpaceId::new(2).unwrap(),
            file_node_id: NodeId::new(3).unwrap(),
        },
        actor_id: ActorId::new(4).unwrap(),
        epoch: 5,
    };
    let handoff = Handoff {
        grant,
        base_version_id: VersionId::new(10).unwrap(),
        filename: "Accruals.xlsx",
        content_type: CONTENT_TYPE,
        sha256: Digest::from_hex(&sha256_hex(&bytes)).unwrap(),
        byte_len: bytes.len(),
        formula_cache: FormulaCache::Stale,
    };
    let mut head = DriveHead::new(grant.file, handoff.base_version_id).unwrap();
    let saved = head
        .validate_and_advance(Some(grant), VersionId::new(11).unwrap(), handoff, &bytes)
        .unwrap();
    assert_eq!(saved.handoff().formula_cache, FormulaCache::Stale);
    let report = MonthlyReportRequest {
        source: SourceBinding {
            label: Some(saved.handoff().filename.into()),
            revision: Some(saved.version_id().decimal()),
            sha256: sha256_hex(saved.bytes()),
        },
        as_of: "2026-04-30".into(),
        recipients: vec!["review@example.test".into(), "finance@example.test".into()],
        print: PrintSettings {
            sheet_name: Some("Accruals".into()),
            area: Some(CellRange::parse("A1:A2")?),
            ..PrintSettings::default()
        },
        expected_totals: [(total, 3750.0)].into(),
        expected_pages: 1,
    };
    Ok((bytes, report))
}

fn inputs<'a>(xlsx: &'a [u8], report: &'a MonthlyReportRequest) -> RunInputs<'a> {
    RunInputs {
        xlsx,
        report,
        actor_id: "4",
        policy_revision: "personal-v1",
        access: Access::Current,
        approval: Approval::PersonalDraft,
        expected_pdf_sha256: None,
    }
}

#[test]
fn lost_acknowledgements_recover_one_recalculated_draft() -> TestResult {
    let (bytes, report) = april_close()?;
    let mut reference = MonthlyReportStore::default();
    let expected = reference.prepare(&bytes, &report)?;
    let approved = || RunInputs {
        expected_pdf_sha256: Some(&expected.pdf_sha256),
        ..inputs(&bytes, &report)
    };
    let mut store = MonthlyReportStore::default();
    let run = approved();
    let key = run.start(&mut store)?;
    assert_eq!(run.read_back(&store, &key)?, RunState::Bound);
    assert_eq!(run.resume(&mut store, &key)?, RunState::SourceAdmitted);

    // Lose the export response. Recover the digest solely from the retained store.
    run.resume(&mut store, &key)?;
    let retry = approved();
    assert_eq!(retry.start(&mut store)?, key);
    let RunState::PdfExported { sha256 } = retry.read_back(&store, &key)? else {
        return Err("missing exported PDF".into());
    };
    let digest = sha256.to_owned();
    assert_eq!(digest, expected.pdf_sha256);
    assert_eq!(store.draft_count(), 0);

    retry.resume(&mut store, &key)?;
    let revoked = RunInputs {
        access: Access::PermissionRevoked,
        ..retry
    };
    assert!(matches!(
        revoked.resume(&mut store, &key),
        Err(Error::PermissionRevoked)
    ));
    assert_eq!(
        retry.read_back(&store, &key)?,
        RunState::ArtifactAttached { sha256: &digest }
    );
    assert!(store.get(&key).is_none());
    assert_eq!(store.draft_count(), 0);

    // Confirmation also committed before the caller received a response.
    retry.resume(&mut store, &key)?;
    assert_eq!(retry.start(&mut store)?, key);
    let RunState::Confirmed(draft) = retry.read_back(&store, &key)? else {
        return Err("missing confirmed draft".into());
    };
    assert_eq!(draft.idempotency_key, key);
    assert_eq!(draft.source, report.source);
    assert_eq!(draft.totals, report.expected_totals);
    assert_eq!(draft.pages, 1);
    assert_eq!(draft.message.subject, "Monthly report 2026-04");
    assert_eq!(draft.message.recipients, report.recipients);
    assert!(!draft.send_allowed);
    assert_eq!(draft.pdf_sha256, digest);
    assert_eq!(draft.pdf_bytes, expected.pdf_bytes);
    assert_eq!(sha256_hex(&draft.pdf_bytes), digest);
    let pdf = String::from_utf8_lossy(&draft.pdf_bytes);
    assert!(pdf.starts_with("%PDF-") && pdf.ends_with("%%EOF\n"));
    assert!(pdf.contains("setjoin-source-revision:11"));
    assert!(pdf.contains("(3750) Tj") && !pdf.contains("(3625) Tj"));

    let RunState::Confirmed(replay) = retry.resume(&mut store, &key)? else {
        return Err("retry lost the confirmed draft".into());
    };
    assert_eq!(replay.idempotency_key, key);
    assert_eq!(sha256_hex(&replay.pdf_bytes), digest);
    assert_eq!(store.draft_count(), 1);
    Ok(())
}

#[test]
fn approving_the_cached_total_cannot_bypass_recalculation_on_retry() -> TestResult {
    let (bytes, report) = april_close()?;
    let total = CellAddr::from_a1("A2")?;
    let mut outdated = report.clone();
    outdated.expected_totals.insert(total, 3625.0);
    let run = inputs(&bytes, &outdated);
    let mut store = MonthlyReportStore::default();
    let key = run.start(&mut store)?;
    assert_eq!(run.resume(&mut store, &key)?, RunState::SourceAdmitted);
    for _ in 0..2 {
        assert!(matches!(
            run.resume(&mut store, &key),
            Err(Error::TotalMismatch(cell)) if cell == total
        ));
        assert_eq!(run.read_back(&store, &key)?, RunState::SourceAdmitted);
    }
    let corrected = inputs(&bytes, &report);
    assert!(matches!(
        corrected.resume(&mut store, &key),
        Err(Error::NewRunRequired)
    ));
    assert_ne!(corrected.start(&mut store)?, key);
    assert_eq!(store.draft_count(), 0);
    Ok(())
}

#[test]
fn identical_xlsx_at_a_new_revision_cannot_reuse_the_run_or_pdf_approval() -> TestResult {
    let (bytes, report) = april_close()?;
    let mut store = MonthlyReportStore::default();
    let original = inputs(&bytes, &report);
    let key = original.start(&mut store)?;
    assert_eq!(original.resume(&mut store, &key)?, RunState::SourceAdmitted);
    let RunState::PdfExported { sha256 } = original.resume(&mut store, &key)? else {
        return Err("missing original export".into());
    };
    let digest = sha256.to_owned();

    let mut revised = report.clone();
    revised.source.revision = Some("12".into());
    let changed = inputs(&bytes, &revised);
    assert!(matches!(
        changed.resume(&mut store, &key),
        Err(Error::NewRunRequired)
    ));
    let stale = RunInputs {
        expected_pdf_sha256: Some(&digest),
        ..changed
    };
    let stale_key = stale.start(&mut store)?;
    assert_ne!(stale_key, key);
    assert_eq!(
        stale.resume(&mut store, &stale_key)?,
        RunState::SourceAdmitted
    );
    assert!(matches!(
        stale.resume(&mut store, &stale_key),
        Err(Error::PdfMismatch)
    ));
    assert_eq!(
        stale.read_back(&store, &stale_key)?,
        RunState::SourceAdmitted
    );
    assert!(matches!(
        changed.resume(&mut store, &stale_key),
        Err(Error::NewRunRequired)
    ));
    assert_eq!(
        original.read_back(&store, &key)?,
        RunState::PdfExported { sha256: &digest }
    );
    assert_eq!(store.draft_count(), 0);
    Ok(())
}
