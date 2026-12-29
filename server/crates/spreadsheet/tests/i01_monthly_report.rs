//! Synthetic I01 personal draft. No mail transport or bulk merge API is involved.
mod support;

use std::collections::BTreeMap;

use setjoin_spreadsheet::{
    charts::{ChartDefinition, ChartRange, ChartSeries, ChartSource, PlotValue, SeriesName},
    monthly_report::{
        MonthlyReportDraft, MonthlyReportError as Error, MonthlyReportRequest, MonthlyReportStore,
        MAX_RECIPIENTS,
    },
    pivot::{PivotDefinition, PivotSource},
    print_pdf::{sha256_hex, CellRange, PrintSettings, SourceBinding},
    CellAddr,
    CellValue::{self, Date, Error as CellError, Number, Text},
    ExcelDate, RecalcMode, RecalcReport, SpillBlockerKind,
    TotalsRowFunction::Sum,
    Workbook,
};
use support::{a1, replace_part_text, xlsx_entries};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn report_book(b3_formula: &str, pivots: &[(&str, &str)]) -> TestResult<Workbook> {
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
    book.set_formula(1, a1("B3"), b3_formula)?;
    book.set_formula(1, a1("B4"), r#"XLOOKUP("East",Data!A2:A3,Data!B2:B3)"#)?;
    for &(name, anchor) in pivots {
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
    Ok(book)
}

fn workbook() -> TestResult<Vec<u8>> {
    let mut book = report_book(
        r#"GETPIVOTDATA("Sales",A5)"#,
        &[("Revenue", "A5"), ("Unlinked", "A10")],
    )?;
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

fn cache_parts(first_east: f64, east_total: f64, total: f64) -> [(&'static str, String); 5] {
    [
        ("xl/worksheets/sheet1.xml", format!(">{first_east}<")),
        ("xl/worksheets/sheet2.xml", format!(">{total}<")),
        ("xl/charts/chart1.xml", format!(">{first_east}<")),
        ("xl/charts/chart2.xml", format!(">{east_total}<")),
        (
            "xl/pivotCache/pivotCacheDefinition1.xml",
            format!(r#"v="{first_east}""#),
        ),
    ]
}

fn poison_caches(mut bytes: Vec<u8>) -> Vec<u8> {
    for (part, from) in cache_parts(30.75, 30.75, 52.75) {
        bytes = replace_part_text(&bytes, part, |xml| {
            assert!(xml.contains(&from), "{part}");
            xml.replace("30.75", "98765").replace("52.75", "98765")
        });
    }
    bytes
}

fn assert_poisoned(loaded: &Workbook) {
    assert_eq!(loaded.effective_value(0, a1("B2")), Some(&Number(98765.0)));
    assert_eq!(
        loaded.pivot("Revenue").unwrap().imported_display()[&a1("B8")],
        Number(98765.0)
    );
    assert_eq!(loaded.charts().len(), 2);
    assert!(loaded.charts().iter().all(|c| c.current().is_none()));
}

#[test]
fn poisoned_caches_are_replaced_in_one_bound_pdf_for_all_recipients() -> TestResult {
    let bytes = poison_caches(workbook()?);
    assert_poisoned(&Workbook::from_bytes(&bytes)?);
    let original = bytes.clone();
    let approved = request(&bytes)?;
    let mut store = MonthlyReportStore::default();
    let draft = store.prepare(&bytes, &approved)?;
    assert_eq!(draft.source, approved.source);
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
        "setjoin-source-sha256:{};setjoin-source-revision:approved-42",
        sha256_hex(&original)
    )));
    assert!(pdf.contains("/Count 2"));
    assert!(pdf.contains("(2024-06-15) Tj"));
    assert_eq!(pdf.matches("(52.75) Tj").count(), 4);
    assert_eq!(pdf.matches("(30.75) Tj").count(), 3);
    assert!(
        !pdf.contains("(98765) Tj") && !pdf.contains("GETPIVOTDATA") && !pdf.contains("ROUND(")
    );
    assert!(!draft.send_allowed);
    assert_eq!(store.draft_count(), 1);
    assert_eq!(bytes, original);
    Ok(())
}

#[derive(Clone, Copy)]
struct InsertTotals {
    first_east: f64,
    east_total: f64,
    total: f64,
    cents: f64,
}

const INSERTED: InsertTotals = InsertTotals {
    first_east: 30.75,
    east_total: 41.75,
    total: 63.75,
    cents: 6375.0,
};
const EDITED: InsertTotals = InsertTotals {
    first_east: 51.25,
    east_total: 62.25,
    total: 84.25,
    cents: 8425.0,
};

fn assert_inserted_cells(
    book: &Workbook,
    expected: InsertTotals,
    display: &BTreeMap<CellAddr, CellValue>,
) {
    let lookup = r#"XLOOKUP("East",Data!A2:A4,Data!B2:B4)"#;
    for (sheet, addr, formula, amount) in [
        (0, "B2", "C2*10.25", expected.first_east),
        (0, "B3", "C3*5.5", 11.0),
        (0, "B4", "C4*5.5", 22.0),
        (1, "B1", "DAY(TODAY())", 15.0),
        (1, "B2", "ROUND(SUM(Data!B2:B4),2)", expected.total),
        (1, "B3", "ROUND(B2*100,0)", expected.cents),
        (1, "B4", lookup, expected.first_east),
    ] {
        let cell = book.cell(sheet, a1(addr)).unwrap();
        assert_eq!(cell.formula.as_deref(), Some(formula), "{sheet}!{addr}");
        assert_eq!(cell.cached, Some(Number(amount)), "{sheet}!{addr}");
    }
    assert_eq!(
        book.pivot("Revenue").unwrap().definition().source,
        PivotSource::Range {
            sheet: "Data".into(),
            start: a1("A1"),
            end: a1("C4"),
        }
    );
    assert_eq!(display[&a1("B6")], Number(expected.east_total));
    assert_eq!(display[&a1("B7")], Number(22.0));
    assert_eq!(display[&a1("B8")], Number(expected.total));
}

fn assert_current_report(book: &Workbook, expected: InsertTotals) {
    let pivot = book.pivot("Revenue").unwrap().current().unwrap();
    assert_inserted_cells(book, expected, &pivot.display);
    let sales = [
        ("East", expected.first_east),
        ("East", 11.0),
        ("West", 22.0),
    ];
    let grouped = [("East", expected.east_total), ("West", 22.0)];
    for (name, categories, values, points) in [
        ("Sales", "'Data'!$A$2:$A$4", "'Data'!$B$2:$B$4", &sales[..]),
        (
            "By region",
            "'Report'!$A$6:$A$7",
            "'Report'!$B$6:$B$7",
            &grouped[..],
        ),
    ] {
        let chart = book.chart(name).unwrap().current().unwrap();
        assert_eq!(chart.version, pivot.version, "{name}");
        assert_eq!(chart.series.len(), 1, "{name}");
        let series = &chart.series[0];
        assert_eq!(series.category_formula, categories);
        assert_eq!(series.value_formula, values);
        assert_eq!(series.points.len(), points.len(), "{name}");
        for (point, &(category, amount)) in series.points.iter().zip(points) {
            assert_eq!(point.category, category, "{name}");
            assert_eq!(point.value, PlotValue::Number(amount), "{name}");
        }
    }
}

fn check_saved_report(
    book: &Workbook,
    expected: InsertTotals,
    recalculate: fn(&mut Workbook) -> setjoin_spreadsheet::Result<RecalcReport>,
) -> TestResult<Vec<u8>> {
    assert_current_report(book, expected);
    let bytes = book.to_bytes()?;
    let entries = xlsx_entries(&bytes);
    let parts = cache_parts(expected.first_east, expected.east_total, expected.total);
    for (part, value) in parts {
        let xml = std::str::from_utf8(&entries[part])?;
        assert!(xml.contains(&value), "{part} missing {value}");
        assert!(!xml.contains("98765"), "{part}");
    }

    // Inspect saved caches before a calculation can repair them.
    let mut reopened = Workbook::from_bytes(&bytes)?;
    let pivot = reopened.pivot("Revenue").unwrap();
    assert_inserted_cells(&reopened, expected, pivot.imported_display());
    assert!(pivot.current().is_none());
    for name in ["Sales", "By region"] {
        assert!(reopened.chart(name).unwrap().current().is_none());
    }
    assert!(matches!(
        reopened.to_bytes(),
        Err(setjoin_spreadsheet::Error::Conflict(_))
    ));
    reopened.set_local_clock(Some(ExcelDate::from_ymd(2024, 6, 15)?));
    assert_eq!(recalculate(&mut reopened)?.recalculated, 7);
    assert_current_report(&reopened, expected);
    Ok(bytes)
}

fn check_edited_draft(bytes: &[u8]) -> TestResult {
    let original = bytes.to_vec();
    let mut approved = request(bytes)?;
    approved.print.area = Some(CellRange::parse("A1:B8")?);
    approved.expected_totals = [
        (a1("B1"), 15.0),
        (a1("B2"), EDITED.total),
        (a1("B3"), EDITED.cents),
        (a1("B4"), EDITED.first_east),
        (a1("B6"), EDITED.east_total),
        (a1("B7"), 22.0),
        (a1("B8"), 84.24),
    ]
    .into();
    let mut store = MonthlyReportStore::default();
    assert!(matches!(
        store.prepare(bytes, &approved),
        Err(Error::TotalMismatch(addr)) if addr == a1("B8")
    ));
    assert_eq!(store.draft_count(), 0);

    approved.expected_totals.insert(a1("B8"), EDITED.total);
    let draft = store.prepare(bytes, &approved)?;
    assert_eq!(draft.source, approved.source);
    assert_eq!(draft.totals, approved.expected_totals);
    assert_eq!(draft.refreshed_pivots, ["Revenue"]);
    assert_eq!(draft.refreshed_charts, ["Sales", "By region"]);
    assert_eq!(draft.pages, 2);
    assert!(!draft.send_allowed);
    let pdf = String::from_utf8_lossy(&draft.pdf_bytes);
    assert!(pdf.contains(&format!("setjoin-source-sha256:{}", approved.source.sha256)));
    assert!(pdf.contains("/Count 2"));
    assert!(pdf.contains("(2024-06-15) Tj"));
    assert!(pdf.contains("(8425) Tj"));
    assert_eq!(pdf.matches("(84.25) Tj").count(), 2);
    assert!(pdf.contains("(62.25) Tj"));
    assert!(!pdf.contains("(98765) Tj"));
    let key = draft.idempotency_key.clone();
    assert_eq!(store.prepare(bytes, &approved)?.idempotency_key, key);
    assert_eq!(store.draft_count(), 1);
    assert_eq!(bytes, original.as_slice());
    Ok(())
}

#[test]
fn poisoned_monthly_insert_survives_both_recalculation_paths_and_pdf() -> TestResult {
    // Integer cents do not depend on a pivot snapshot from a previous pass.
    let mut source = report_book("ROUND(B2*100,0)", &[("Revenue", "A5")])?;
    source.recalculate()?;
    let bytes = poison_caches(source.to_bytes()?);
    let original = bytes.clone();
    for mode in [RecalcMode::Incremental, RecalcMode::Full] {
        let recalculate = match mode {
            RecalcMode::Incremental => Workbook::recalculate_incremental,
            RecalcMode::Full => Workbook::recalculate,
        };
        let mut book = Workbook::from_bytes(&bytes)?;
        book.set_local_clock(Some(ExcelDate::from_ymd(2024, 6, 15)?));
        assert_poisoned(&book);
        let initial = recalculate(&mut book)?;
        assert_eq!((initial.total_formulas, initial.recalculated), (6, 6));
        assert_eq!(book.effective_value(1, a1("B2")), Some(&Number(52.75)));
        assert_eq!(book.effective_value(1, a1("B3")), Some(&Number(5275.0)));

        book.insert_rows(0, 3, 1)?;
        book.set_cell_value(0, a1("A3"), Text("East".into()))?;
        book.set_cell_value(0, a1("C3"), Number(2.0))?;
        book.set_formula(0, a1("B3"), "C3*5.5")?;
        recalculate(&mut book)?;
        check_saved_report(&book, INSERTED, recalculate)?;

        // Keep the calculated book so this edit exercises the dirty closure.
        book.set_cell_value(0, a1("C2"), Number(5.0))?;
        let edited = recalculate(&mut book)?;
        // Incremental updates Data!B2, volatile Report!B1 and Report!B2:B4.
        let count = match mode {
            RecalcMode::Incremental => 5,
            RecalcMode::Full => 7,
        };
        assert_eq!(edited.recalculated, count, "{mode:?}");
        let saved = check_saved_report(&book, EDITED, recalculate)?;
        check_edited_draft(&saved)?;
    }
    assert_eq!(bytes, original);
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
