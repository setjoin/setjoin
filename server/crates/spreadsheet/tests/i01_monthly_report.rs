//! Synthetic I01 personal draft. No mail transport or bulk merge API is involved.
mod support;

use setjoin_spreadsheet::{
    charts::{ChartDefinition, ChartRange, ChartSeries, ChartSource, SeriesName},
    monthly_report::{
        MonthlyReportDraft, MonthlyReportError as Error, MonthlyReportRequest, MonthlyReportStore,
        MAX_RECIPIENTS,
    },
    pivot::{PivotDefinition, PivotSource},
    print_pdf::{sha256_hex, CellRange, PrintSettings, SourceBinding},
    CellValue::{Date, Error as CellError, Number, Text},
    ExcelDate, SpillBlockerKind,
    TotalsRowFunction::Sum,
    Workbook,
};
use support::{a1, replace_part_text};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn workbook() -> TestResult<Vec<u8>> {
    let mut book = Workbook::with_sheet_name("Data")?;
    book.add_sheet("Report")?;
    for (addr, value) in [
        ("A1", "Region"),
        ("B1", "Sales"),
        ("C1", "Units"),
        ("A2", "East"),
        ("A3", "West"),
    ] {
        book.set_cell_value(0, a1(addr), Text(value.into()))?;
    }
    book.set_cell_value(0, a1("C2"), Number(3.0))?;
    book.set_cell_value(0, a1("C3"), Number(4.0))?;
    book.set_formula(0, a1("B2"), "C2*10.25")?;
    book.set_formula(0, a1("B3"), "C3*5.5")?;
    let day = ExcelDate::from_ymd(2024, 6, 15)?;
    book.set_local_clock(Some(day));
    book.set_cell_value(1, a1("A1"), Date(day))?;
    book.set_formula(1, a1("B1"), "DAY(TODAY())")?;
    book.set_formula(1, a1("B2"), "ROUND(SUM(Data!B2:B3),2)")?;
    book.set_formula(1, a1("B3"), r#"GETPIVOTDATA("Sales",A5)"#)?;
    book.set_formula(1, a1("B4"), r#"XLOOKUP("East",Data!A2:A3,Data!B2:B3)"#)?;
    for (name, anchor) in [("Revenue", "A5"), ("Unlinked", "A10")] {
        let mut pivot = PivotDefinition::new(
            name,
            PivotSource::Range {
                sheet: "Data".into(),
                start: a1("A1"),
                end: a1("C3"),
            },
            "Report",
            a1(anchor),
        );
        pivot.rows.push("Region".into());
        pivot.values.push(("Sales".into(), Sum));
        book.add_pivot(pivot)?;
    }
    let series = ChartSeries {
        name: SeriesName::Literal("Sales".into()),
        categories: ChartRange::parse("Data!A2:A3")?,
        values: ChartRange::parse("Data!B2:B3")?,
    };
    book.add_chart(ChartDefinition::new(
        "Sales",
        "Report",
        a1("D1"),
        ChartSource::Ranges(vec![series]),
    ))?;
    book.add_chart(ChartDefinition::new(
        "By region",
        "Report",
        a1("D20"),
        ChartSource::Pivot("Revenue".into()),
    ))?;
    book.refresh_pivot("Unlinked")?;
    book.recalculate()?;
    Ok(book.to_bytes()?)
}

fn request(bytes: &[u8]) -> TestResult<MonthlyReportRequest> {
    Ok(MonthlyReportRequest {
        source: SourceBinding {
            revision: Some("approved-42".into()),
            label: Some("June.xlsx".into()),
            sha256: sha256_hex(bytes),
        },
        as_of: "2024-06-15".into(),
        recipients: vec![
            "fin+monthly@example.test".into(),
            "review@example.test".into(),
        ],
        print: PrintSettings {
            sheet_name: Some("Report".into()),
            area: Some(CellRange::parse("A1:B13")?),
            row_breaks: vec![5],
            column_width: 120.0,
            ..PrintSettings::default()
        },
        expected_pages: 2,
        expected_totals: [
            (a1("B1"), 15.0),
            (a1("B2"), 52.75),
            (a1("B3"), 52.75),
            (a1("B4"), 30.75),
            (a1("B6"), 30.75),
            (a1("B7"), 22.0),
            (a1("B8"), 52.75),
            (a1("B13"), 52.75),
        ]
        .into(),
    })
}

fn poison_caches(mut bytes: Vec<u8>) -> Vec<u8> {
    for (part, from) in [
        ("xl/worksheets/sheet1.xml", ">30.75<"),
        ("xl/worksheets/sheet2.xml", ">52.75<"),
        ("xl/charts/chart1.xml", ">30.75<"),
        ("xl/charts/chart2.xml", ">30.75<"),
        ("xl/pivotCache/pivotCacheDefinition1.xml", "30.75"),
    ] {
        bytes = replace_part_text(&bytes, part, |xml| {
            assert!(xml.contains(from), "{part}");
            let poisoned = xml.replace("30.75", "98765").replace("52.75", "98765");
            assert!(
                !poisoned.contains(from) && poisoned.contains("98765"),
                "{part}"
            );
            poisoned
        });
    }
    bytes
}

#[test]
fn poisoned_caches_are_replaced_in_one_bound_pdf_for_all_recipients() -> TestResult {
    let bytes = poison_caches(workbook()?);
    let loaded = Workbook::from_bytes(&bytes)?;
    assert_eq!(loaded.effective_value(0, a1("B2")), Some(&Number(98765.0)));
    assert_eq!(
        loaded.pivot("Revenue").unwrap().imported_display()[&a1("B8")],
        Number(98765.0)
    );
    assert!(loaded
        .charts()
        .iter()
        .all(|chart| chart.current().is_none()));

    let original = bytes.clone();
    let approved = request(&bytes)?;
    let mut store = MonthlyReportStore::default();
    let draft = store.prepare(&bytes, &approved)?;
    assert_june_draft(draft, &approved, "approved-42");
    assert_eq!(store.draft_count(), 1);
    assert_eq!(bytes, original);
    Ok(())
}

fn assert_june_draft(draft: &MonthlyReportDraft, approved: &MonthlyReportRequest, revision: &str) {
    assert_eq!(draft.source, approved.source);
    assert_eq!(draft.source.revision.as_deref(), Some(revision));
    assert_eq!(draft.message.recipients, approved.recipients);
    assert_eq!(draft.message.subject, "Monthly report 2024-06");
    assert_eq!(draft.as_of, "2024-06-15");
    assert_eq!(draft.refreshed_pivots, ["Revenue", "Unlinked"]);
    assert_eq!(draft.refreshed_charts, ["Sales", "By region"]);
    assert_eq!(draft.totals, approved.expected_totals);
    assert_eq!(draft.pages, 2);
    assert_eq!(draft.pdf_sha256, sha256_hex(&draft.pdf_bytes));
    assert!(draft.pdf_bytes.starts_with(b"%PDF-1.4"));
    let pdf = String::from_utf8_lossy(&draft.pdf_bytes);
    assert!(pdf.contains(&format!(
        "setjoin-source-sha256:{};setjoin-source-revision:{revision}",
        approved.source.sha256
    )));
    assert!(pdf.contains("/Count 2"));
    assert!(pdf.contains("(2024-06-15) Tj"));
    assert_eq!(pdf.matches("(52.75) Tj").count(), 4);
    assert_eq!(pdf.matches("(30.75) Tj").count(), 3);
    assert!(
        !pdf.contains("(98765) Tj") && !pdf.contains("GETPIVOTDATA") && !pdf.contains("ROUND(")
    );
    assert!(!draft.send_allowed);
}

#[test]
fn blocked_spill_in_poisoned_report_recovers_one_draft_after_reapproval() -> TestResult {
    let day = ExcelDate::from_ymd(2024, 6, 15)?;
    let open = |bytes: &[u8]| -> TestResult<Workbook> {
        let mut book = Workbook::from_bytes(bytes)?;
        book.set_local_clock(Some(day));
        Ok(book)
    };
    let anchor = a1("A9");
    let follower = a1("B9");
    let assert_live = |book: &Workbook| {
        assert_eq!(book.spill_diagnostic(1, anchor), None);
        assert_eq!(book.spill_range(1, anchor).map(|r| r.end), Some(follower));
        assert_eq!(book.spill_anchor_of(1, follower), Some(anchor));
        assert_eq!(book.effective_value(1, anchor), Some(&Number(100.0)));
        assert_eq!(book.spilled_value(1, follower), Some(&Number(125.0)));
        assert_eq!(book.effective_value(0, a1("B2")), Some(&Number(30.75)));
        assert_eq!(book.effective_value(0, a1("B3")), Some(&Number(22.0)));
        assert_eq!(book.effective_value(1, a1("B2")), Some(&Number(52.75)));
    };
    let assert_blocked = |book: &Workbook| {
        let diag = book.spill_diagnostic(1, anchor).expect("blocked A9");
        assert_eq!(diag.kind, SpillBlockerKind::Occupied);
        assert_eq!(diag.blockers, [follower]);
        assert_eq!(
            book.effective_value(1, anchor),
            Some(&CellError("#SPILL!".into()))
        );
        assert_eq!(book.spill_anchor_of(1, follower), None);
        let literal = book.cell(1, follower).expect("authored B9");
        assert_eq!(literal.value, Number(125.0));
        assert!(literal.formula.is_none());
    };

    let mut book = open(&workbook()?)?;
    book.set_array_formula(1, anchor, "SEQUENCE(1,2,100,25)")?;
    book.recalculate()?;
    assert_live(&book);
    // The literal matches the expected total, so a numeric check alone would pass.
    book.set_cell_value(1, follower, Number(125.0))?;
    book.recalculate_incremental()?;
    assert_blocked(&book);
    // Edits invalidate both pivots. Chart recalculation only refreshes Revenue.
    book.refresh_pivot("Unlinked")?;
    let blocked = poison_caches(book.to_bytes()?);
    let original_blocked = blocked.clone();
    let mut old = request(&blocked)?;
    old.expected_totals.insert(follower, 125.0);

    let mut working = open(&blocked)?;
    assert_eq!(working.effective_value(0, a1("B2")), Some(&Number(98765.0)));
    working.recalculate()?;
    assert_blocked(&working);
    let mut store = MonthlyReportStore::default();
    for _ in 0..2 {
        assert!(matches!(
            store.prepare(&blocked, &old),
            Err(Error::CalculationFailed)
        ));
        assert_eq!(store.draft_count(), 0);
        assert_eq!(blocked, original_blocked);
    }
    let saved = open(&blocked)?;
    assert_eq!(saved.cell(1, follower), working.cell(1, follower));

    working.clear_cell(1, follower)?;
    let mut full = working.clone();
    working.recalculate_incremental()?;
    assert_live(&working);
    full.recalculate()?;
    assert_live(&full);
    working.refresh_pivot("Unlinked")?;
    let recovered = working.to_bytes()?;
    let mut reopened = open(&recovered)?;
    reopened.recalculate()?;
    assert_live(&reopened);

    let recovered = poison_caches(recovered);
    let original_recovered = recovered.clone();
    assert!(matches!(
        store.prepare(&recovered, &old),
        Err(Error::SourceMismatch)
    ));
    assert_eq!(store.draft_count(), 0);
    let mut approved = request(&recovered)?;
    approved.source.revision = Some("approved-43".into());
    approved.expected_totals.insert(follower, 125.0);
    let draft = store.prepare(&recovered, &approved)?;
    assert_june_draft(draft, &approved, "approved-43");
    assert!(String::from_utf8_lossy(&draft.pdf_bytes).contains("(125) Tj"));
    let key = draft.idempotency_key.clone();
    let message = draft.message.clone();
    let attachment = draft.pdf_bytes.clone();
    assert_eq!(store.draft_count(), 1);

    let retry = store.prepare(&recovered, &approved)?;
    assert_eq!(retry.idempotency_key, key);
    assert_eq!(retry.pdf_bytes, attachment);
    assert_eq!(store.draft_count(), 1);
    assert!(matches!(
        store.prepare(&blocked, &old),
        Err(Error::CalculationFailed)
    ));
    let stored = store.get(&key).ok_or("missing reapproved draft")?;
    assert_june_draft(stored, &approved, "approved-43");
    assert_eq!(stored.idempotency_key, key);
    assert_eq!(stored.message, message);
    assert_eq!(stored.pdf_bytes, attachment);
    assert_eq!(store.draft_count(), 1);
    assert_eq!(blocked, original_blocked);
    assert_eq!(recovered, original_recovered);
    Ok(())
}

#[test]
fn identical_retry_borrows_the_same_receipt_and_checks_the_pin_again() -> TestResult {
    let bytes = workbook()?;
    let approved = request(&bytes)?;
    let mut store = MonthlyReportStore::default();
    let draft = store.prepare(&bytes, &approved)?;
    let key = draft.idempotency_key.clone();
    let identity = std::ptr::from_ref(draft);
    let retry = store.prepare(&bytes, &approved)?;
    assert_eq!(identity, std::ptr::from_ref(retry));
    assert_eq!(retry.idempotency_key, key);
    let mut independent = MonthlyReportStore::default();
    assert_eq!(independent.prepare(&bytes, &approved)?, retry);
    let mut changed = bytes.clone();
    changed.push(0);
    assert!(matches!(
        store.prepare(&changed, &approved),
        Err(Error::SourceMismatch)
    ));
    assert_eq!(store.draft_count(), 1);
    assert!(!store.get(&key).unwrap().send_allowed);
    Ok(())
}

#[test]
fn key_binds_approved_inputs_even_when_the_pdf_would_look_identical() -> TestResult {
    let bytes = workbook()?;
    let approved = request(&bytes)?;
    let mut store = MonthlyReportStore::default();
    let key = store.prepare(&bytes, &approved)?.idempotency_key.clone();
    let mut changed = approved.clone();
    changed.source.revision = Some("approved-43".into());
    assert_ne!(store.prepare(&bytes, &changed)?.idempotency_key, key);
    changed = approved.clone();
    changed.as_of = "2024-07-15".into();
    assert_ne!(store.prepare(&bytes, &changed)?.idempotency_key, key);
    changed = approved.clone();
    changed.recipients.reverse();
    assert_ne!(store.prepare(&bytes, &changed)?.idempotency_key, key);
    changed = approved.clone();
    changed.print.max_pages = 3;
    assert_ne!(store.prepare(&bytes, &changed)?.idempotency_key, key);
    assert_eq!(store.draft_count(), 5);
    Ok(())
}

#[test]
fn pivot_feedback_and_hidden_totals_cannot_pass_verification() -> TestResult {
    let bytes = workbook()?;
    let mut store = MonthlyReportStore::default();
    let circular = replace_part_text(&bytes, "xl/worksheets/sheet1.xml", |s| {
        s.replace(
            "C2*10.25",
            "IFERROR(GETPIVOTDATA(&quot;Sales&quot;,Report!A5),0)+1",
        )
    });
    assert!(matches!(
        store.prepare(&circular, &request(&circular)?),
        Err(Error::UnstablePivot)
    ));
    let hidden = replace_part_text(&bytes, "xl/worksheets/sheet2.xml", |s| {
        s.replace(r#"<row r="8""#, r#"<row hidden="1" r="8""#)
    });
    assert!(
        matches!(store.prepare(&hidden, &request(&hidden)?), Err(Error::TotalMismatch(a)) if a == a1("B8"))
    );
    assert_eq!(store.draft_count(), 0);
    Ok(())
}

#[test]
fn spill_followers_are_printed_without_a_pivot_or_chart() -> TestResult {
    let mut book = Workbook::with_sheet_name("Report")?;
    book.set_array_formula(0, a1("A1"), "SEQUENCE(2,1,100,25)")?;
    book.recalculate()?;
    let bytes = book.to_bytes()?;
    let mut approved = request(&bytes)?;
    approved.print.area = Some(CellRange::parse("A1:A2")?);
    approved.print.row_breaks.clear();
    approved.expected_pages = 1;
    approved.expected_totals = [(a1("A2"), 125.0)].into();
    let mut store = MonthlyReportStore::default();
    let draft = store.prepare(&bytes, &approved)?;
    assert!(String::from_utf8_lossy(&draft.pdf_bytes).contains("(125) Tj"));
    assert!(!draft.send_allowed);
    Ok(())
}

#[test]
fn personal_edits_and_terminal_states_are_never_overwritten_or_recreated() -> TestResult {
    let bytes = workbook()?;
    let approved = request(&bytes)?;
    let mut store = MonthlyReportStore::default();
    let key = store.prepare(&bytes, &approved)?.idempotency_key.clone();
    store.edit(&key)?.subject = "My changes".into();
    assert!(matches!(
        store.prepare(&bytes, &approved),
        Err(Error::DraftModified)
    ));
    assert_eq!(store.get(&key).unwrap().message.subject, "My changes");
    assert_eq!(store.draft_count(), 1);
    store.mark_deleted(&key)?;
    assert!(matches!(
        store.prepare(&bytes, &approved),
        Err(Error::DraftDeleted)
    ));
    assert_eq!(store.draft_count(), 0);
    let mut elsewhere = MonthlyReportStore::default();
    assert!(!elsewhere.prepare(&bytes, &approved)?.send_allowed);
    elsewhere.mark_sent(&key)?;
    assert!(matches!(
        elsewhere.prepare(&bytes, &approved),
        Err(Error::DraftAlreadySent)
    ));
    assert_eq!(elsewhere.draft_count(), 0);
    Ok(())
}

#[test]
fn mismatches_and_failed_exports_never_publish_a_draft() -> TestResult {
    let bytes = workbook()?;
    let mut store = MonthlyReportStore::default();
    let mut r = request(&bytes)?;
    r.source.sha256 = "0".repeat(64);
    assert!(matches!(
        store.prepare(&bytes, &r),
        Err(Error::SourceMismatch)
    ));
    r = request(&bytes)?;
    r.print.source_binding = Some(SourceBinding {
        revision: Some("newer".into()),
        ..r.source.clone()
    });
    assert!(matches!(
        store.prepare(&bytes, &r),
        Err(Error::SourceMismatch)
    ));
    r = request(&bytes)?;
    r.expected_totals.insert(a1("B8"), 52.75 + 1e-10);
    assert!(matches!(store.prepare(&bytes, &r), Err(Error::TotalMismatch(a)) if a == a1("B8")));
    r = request(&bytes)?;
    r.expected_pages = 1;
    assert!(matches!(
        store.prepare(&bytes, &r),
        Err(Error::PageMismatch {
            expected: 1,
            actual: 2
        })
    ));
    r = request(&bytes)?;
    r.print.max_printed_cells = 1;
    assert!(matches!(store.prepare(&bytes, &r), Err(Error::Print(_))));
    r = request(&bytes)?;
    r.print.column_width = 10.0;
    assert!(matches!(
        store.prepare(&bytes, &r),
        Err(Error::ClippedOutput)
    ));
    let broken = replace_part_text(&bytes, "xl/worksheets/sheet1.xml", |s| {
        s.replace("C2*10.25", "1/0")
    });
    assert!(matches!(
        store.prepare(&broken, &request(&broken)?),
        Err(Error::CalculationFailed)
    ));
    assert_eq!(store.draft_count(), 0);
    Ok(())
}

#[test]
fn unsafe_or_ambiguous_inputs_fail_closed() -> TestResult {
    let bytes = workbook()?;
    let mut store = MonthlyReportStore::default();
    let mut r = request(&bytes)?;
    for recipients in [
        vec![],
        vec!["".into()],
        vec!["not-an-address".into()],
        vec!["a@example.test\r\nBcc:extra@example.test".into()],
        vec!["a..b@example.test".into()],
        vec!["a@-bad.test".into()],
        vec!["a@example.test".into(), "A@example.test".into()],
        (0..=MAX_RECIPIENTS)
            .map(|i| format!("a{i}@example.test"))
            .collect(),
    ] {
        r.recipients = recipients;
        assert!(matches!(
            store.prepare(&bytes, &r),
            Err(Error::InvalidRecipients)
        ));
    }
    r = request(&bytes)?;
    r.as_of = "2024-02-30".into();
    assert!(matches!(
        store.prepare(&bytes, &r),
        Err(Error::InvalidPeriod)
    ));
    r = request(&bytes)?;
    r.print.area = None;
    assert!(matches!(
        store.prepare(&bytes, &r),
        Err(Error::InvalidSettings)
    ));
    r = request(&bytes)?;
    r.expected_totals.clear();
    assert!(matches!(
        store.prepare(&bytes, &r),
        Err(Error::InvalidSettings)
    ));
    assert_eq!(store.draft_count(), 0);
    Ok(())
}
