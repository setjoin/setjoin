//! X32 (#1174) synthetic monthly report. Local replay cannot establish native parity.

use setjoin_spreadsheet::{
    calculation_guard::{lookup, Status},
    monthly_report::{MonthlyReportError, MonthlyReportRequest, MonthlyReportStore},
    print_pdf::{sha256_hex, CellRange, PrintSettings, SourceBinding},
    CellAddr,
    CellValue::{Error, Number, Text},
    Workbook,
};
use std::collections::BTreeMap;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn a1(address: &str) -> CellAddr {
    CellAddr::from_a1(address).expect("valid fixture address")
}

// Six-place observations from ltsc_2024_oracle. The dated flows span 366 days.
const FINANCE: [(&str, &str, f64); 5] = [
    ("C1", "XIRR(Data!D2:D3,Data!E2:E3)", 0.099714),
    ("C2", "XNPV(10%,Data!D2:D3,Data!E2:E3)", -0.026109),
    ("C3", "RATE(10,-125,1000)", 0.042775),
    ("C4", "NPV(10%,100,100)", 173.553719),
    ("C5", "IRR({-100,60,60})", 0.130662),
];

fn workbook() -> TestResult<Workbook> {
    let mut book = Workbook::with_sheet_name("Data")?;
    let finance = book.add_sheet("Finance")?;
    let report = book.add_sheet("Report")?;
    for (address, value) in [
        ("A2", Text("East".into())),
        ("A3", Text("West".into())),
        ("C2", Number(3.0)),
        ("C3", Number(4.0)),
        ("D2", Number(-100.0)),
        ("D3", Number(110.0)),
        ("E2", Number(45292.0)),
        ("E3", Number(45658.0)),
    ] {
        book.set_cell_value(0, a1(address), value)?;
    }
    book.set_formula(0, a1("B2"), "C2*10.25")?;
    book.set_formula(0, a1("B3"), "C3*5.5")?;
    book.set_cell_value(report, a1("A1"), Text("June 2024".into()))?;
    for (address, formula) in [
        ("B2", "ROUND(SUM(Data!B2:B3),2)"),
        ("B3", r#"_xlfn.XLOOKUP("East",Data!A2:A3,Data!B2:B3)"#),
        ("B4", "_xlfn.LET(_xlpm.total,B2,_xlpm.total-B3)"),
        ("B5", "_xlfn.LAMBDA(_xlpm.sales,_xlpm.sales*100)(B2)"),
    ] {
        book.set_formula(report, a1(address), formula)?;
    }
    for (address, formula, _) in FINANCE {
        book.set_formula(finance, a1(address), formula)?;
        book.set_formula(report, a1(address), &format!("ROUND(Finance!{address},6)"))?;
    }
    Ok(book)
}

fn totals(sales: f64, east: f64, cents: f64) -> BTreeMap<CellAddr, f64> {
    let mut expected = BTreeMap::from([
        (a1("B2"), sales),
        (a1("B3"), east),
        (a1("B4"), 22.0),
        (a1("B5"), cents),
    ]);
    for (address, _, rounded) in FINANCE {
        expected.insert(a1(address), rounded);
    }
    expected
}

fn check_results(book: &Workbook, expected: &BTreeMap<CellAddr, f64>) -> TestResult<Vec<u64>> {
    let report = book.sheet_index("Report").ok_or("missing Report sheet")?;
    let finance = book.sheet_index("Finance").ok_or("missing Finance sheet")?;
    assert_eq!(
        book.effective_value(0, a1("B2")),
        Some(&Number(expected[&a1("B3")]))
    );
    assert_eq!(book.effective_value(0, a1("B3")), Some(&Number(22.0)));
    for (&addr, &amount) in expected {
        assert_eq!(
            book.effective_value(report, addr),
            Some(&Number(amount)),
            "Report!{addr}"
        );
    }
    let mut bits = Vec::new();
    for (address, formula, rounded) in FINANCE {
        let Some(&Number(raw)) = book.effective_value(finance, a1(address)) else {
            return Err(format!("missing numeric cache for {formula}").into());
        };
        // Each fixture has more than six places. Only Report may discard them.
        assert_ne!(raw, rounded, "premature rounding in {formula}");
        // Absolute half-unit only. At a tie the sign determines the accepted endpoint.
        assert!((raw - rounded).abs() <= 0.0000005, "{formula}: {raw}");
        assert_eq!((raw * 1e6).round() / 1e6, rounded, "{formula}: {raw}");
        bits.push(raw.to_bits());
    }
    Ok(bits)
}

#[test]
fn full_incremental_and_reopened_reports_agree_before_and_after_a_unit_edit() -> TestResult {
    let mut book = workbook()?;
    let full = book.recalculate()?;
    assert!(!full.has_cycles());
    assert_eq!((full.total_formulas, full.recalculated), (16, 16));
    let original = totals(52.75, 30.75, 5275.0);
    let raw = check_results(&book, &original)?;
    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    assert_eq!(check_results(&reopened, &original)?, raw);
    assert_eq!(reopened.recalculate_incremental()?.recalculated, 16);
    assert_eq!(check_results(&reopened, &original)?, raw);
    assert_eq!(reopened.recalculate_incremental()?.recalculated, 0);

    reopened.set_cell_value(0, a1("C2"), Number(4.0))?;
    assert_eq!(reopened.evaluate_cell(2, a1("B5"))?, Number(6300.0));
    let incremental = reopened.recalculate_incremental()?;
    assert!(!incremental.has_cycles());
    // Data!B2 and Report!B2:B5, including the unchanged West difference.
    assert_eq!(incremental.recalculated, 5);
    let edited = totals(63.0, 41.0, 6300.0);
    assert_eq!(check_results(&reopened, &edited)?, raw);
    book.set_cell_value(0, a1("C2"), Number(4.0))?;
    assert_eq!(book.recalculate()?, full);
    assert_eq!(check_results(&book, &edited)?, raw);

    // Inspect both saved caches before a fresh calculation can repair them.
    for edited_book in [&reopened, &book] {
        let mut saved = Workbook::from_bytes(&edited_book.to_bytes()?)?;
        assert_eq!(saved.effective_value(0, a1("C2")), Some(&Number(4.0)));
        assert_eq!(check_results(&saved, &edited)?, raw);
        assert_eq!(
            saved.recalculate_incremental()?.recalculated,
            full.total_formulas
        );
        assert_eq!(check_results(&saved, &edited)?, raw);
    }
    Ok(())
}

#[test]
fn signed_decimal_ties_and_their_neighbors_round_across_sheets() -> TestResult {
    let mut book = Workbook::with_sheet_name("Data")?;
    let report = book.add_sheet("Report")?;
    for (tie, digits, lower, upper) in [
        (1.005_f64, 2, 1.0, 1.01),
        (0.0078125, 6, 0.007812, 0.007813),
    ] {
        book.set_formula(report, a1("B2"), &format!("ROUND(Data!A1,{digits})"))?;
        for sign in [1.0, -1.0] {
            for (input, expected) in [
                (tie.next_down(), lower),
                (tie, upper),
                (tie.next_up(), upper),
            ] {
                book.set_cell_value(0, a1("A1"), Number(sign * input))?;
                assert_eq!(book.recalculate_incremental()?.recalculated, 1);
                assert_eq!(
                    book.effective_value(report, a1("B2")),
                    Some(&Number(sign * expected)),
                    "ROUND({},{digits})",
                    sign * input
                );
            }
        }
    }
    Ok(())
}

fn request(bytes: &[u8]) -> TestResult<MonthlyReportRequest> {
    Ok(MonthlyReportRequest {
        source: SourceBinding {
            revision: Some("june-1".into()),
            label: Some("June.xlsx".into()),
            sha256: sha256_hex(bytes),
        },
        as_of: "2024-06-30".into(),
        recipients: vec!["finance@example.test".into()],
        print: PrintSettings {
            sheet_name: Some("Report".into()),
            area: Some(CellRange::parse("A1:C5")?),
            column_width: 120.0,
            ..PrintSettings::default()
        },
        expected_totals: totals(52.75, 30.75, 5275.0),
        expected_pages: 1,
    })
}

#[test]
fn independent_drafts_agree_and_report_totals_have_no_tolerance() -> TestResult {
    let bytes = workbook()?.to_bytes()?;
    let approved = request(&bytes)?;
    let mut first = MonthlyReportStore::default();
    let draft = first.prepare(&bytes, &approved)?;
    assert_eq!(draft.totals, approved.expected_totals);
    assert_eq!(draft.pdf_sha256, sha256_hex(&draft.pdf_bytes));
    assert!(draft.pdf_bytes.starts_with(b"%PDF-"));
    assert!(!draft.send_allowed);

    let mut second = MonthlyReportStore::default();
    for address in ["B2", "C2", "C4"] {
        let addr = a1(address);
        let exact = approved.expected_totals[&addr];
        for wrong in [exact.next_down(), exact.next_up(), f64::NAN, f64::INFINITY] {
            let mut changed = approved.clone();
            changed.expected_totals.insert(addr, wrong);
            assert!(matches!(
                second.prepare(&bytes, &changed),
                Err(MonthlyReportError::TotalMismatch(cell)) if cell == addr
            ));
            assert_eq!(second.draft_count(), 0);
        }
    }
    assert_eq!(second.prepare(&bytes, &approved)?, draft);
    assert_eq!(second.draft_count(), 1);
    Ok(())
}

#[test]
fn precision_limits_apply_even_outside_the_print_area() -> TestResult {
    let mut book = workbook()?;
    let mut store = MonthlyReportStore::default();
    for (limit, expected, digits) in [(-15, 0.0, -16), (15, 30.75, 16)] {
        book.set_formula(1, a1("D1"), &format!("ROUND(Data!B2,{limit})"))?;
        assert_eq!(book.evaluate_cell(1, a1("D1"))?, Number(expected));
        book.set_formula(1, a1("D1"), &format!("ROUND(Data!B2,{digits})"))?;
        assert_eq!(book.evaluate_cell(1, a1("D1"))?, Error("#NUM!".into()));
        let bytes = book.to_bytes()?;
        assert!(matches!(
            store.prepare(&bytes, &request(&bytes)?),
            Err(MonthlyReportError::CalculationFailed)
        ));
        assert_eq!(store.draft_count(), 0);
    }
    Ok(())
}

#[test]
fn sampled_calls_and_numeric_examples_do_not_imply_full_parity() {
    for name in ["XLOOKUP", "LET", "LAMBDA", "XIRR", "RATE", "NPV", "IRR"] {
        let evidence = lookup(name);
        assert!(evidence.recognized, "{name}");
        assert_eq!(evidence.parity, Status::Partial, "{name}");
    }
    for name in ["XNPV", "ROUND", "SUM"] {
        let evidence = lookup(name);
        assert!(evidence.recognized, "{name}");
        assert_eq!(evidence.native_probe, Status::Unverified, "{name}");
        assert_eq!(evidence.parity, Status::Unverified, "{name}");
    }
}
