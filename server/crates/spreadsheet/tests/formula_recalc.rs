//! C02 formula evaluation, dependency-driven incremental recalculation,
//! stale-cache override and cross-sheet round-trip integration tests.
//!
//! Synthetic fixtures and small workbooks built through the public API only.

mod support;

use std::time::{Duration, Instant};

use setjoin_spreadsheet::{CellLocation, CellValue, Error, ExcelDate, Workbook};
use support::{a1, fixture, replace_part_text, xlsx_entries};

#[derive(Clone, Debug, PartialEq)]
struct CellSnapshot {
    sheet_index: usize,
    address: String,
    formula: Option<String>,
    value: CellValue,
    cached: Option<CellValue>,
    style: Option<u32>,
}

fn workbook_snapshot(workbook: &Workbook) -> Vec<CellSnapshot> {
    let mut snapshot = Vec::new();
    for (sheet_index, sheet) in workbook.sheets().iter().enumerate() {
        for (address, cell) in sheet.cells() {
            snapshot.push(CellSnapshot {
                sheet_index,
                address: address.to_a1(),
                formula: cell.formula.clone(),
                value: cell.value.clone(),
                cached: cell.cached.clone(),
                style: cell.style,
            });
        }
    }
    snapshot
}

fn assert_cells_equal(left: &Workbook, right: &Workbook, label: &str) {
    let left_snapshot = workbook_snapshot(left);
    let right_snapshot = workbook_snapshot(right);
    assert_eq!(
        left_snapshot.len(),
        right_snapshot.len(),
        "{label}: cell count differs"
    );
    for (actual, expected) in left_snapshot.iter().zip(right_snapshot.iter()) {
        assert_eq!(
            actual, expected,
            "{label}: mismatch at sheet {} {}",
            actual.sheet_index, actual.address
        );
    }
    // After recalculation, every formula cell's stored cache must equal a
    // fresh cache-free evaluation of the same cell.
    for (sheet_index, sheet) in left.sheets().iter().enumerate() {
        for (address, cell) in sheet.cells() {
            if cell.formula.is_some() {
                let computed = left
                    .evaluate_cell(sheet_index, address)
                    .expect("cell evaluation must succeed");
                assert_eq!(
                    cell.cached.as_ref(),
                    Some(&computed),
                    "{label}: cached result differs from fresh evaluation at sheet \
                     {sheet_index} {address}"
                );
            }
        }
    }
}

fn cached(workbook: &Workbook, sheet_index: usize, address: &str) -> Option<CellValue> {
    workbook
        .cell(sheet_index, a1(address))
        .and_then(|cell| cell.cached.clone())
}

fn cached_number(workbook: &Workbook, sheet_index: usize, address: &str, expected: f64) {
    assert_eq!(
        cached(workbook, sheet_index, address),
        Some(CellValue::Number(expected)),
        "cached number at sheet {sheet_index} {address}"
    );
}

fn cached_text(workbook: &Workbook, sheet_index: usize, address: &str, expected: &str) {
    assert_eq!(
        cached(workbook, sheet_index, address),
        Some(CellValue::Text(expected.to_owned())),
        "cached text at sheet {sheet_index} {address}"
    );
}

fn cached_error(workbook: &Workbook, sheet_index: usize, address: &str, expected: &str) {
    assert_eq!(
        cached(workbook, sheet_index, address),
        Some(CellValue::Error(expected.to_owned())),
        "cached error at sheet {sheet_index} {address}"
    );
}

#[test]
fn formula_precedence_and_coercion_round_trip_through_recalculation() {
    let mut workbook = Workbook::with_sheet_name("Calc").expect("workbook");
    let set_value = |workbook: &mut Workbook, address: &str, value: CellValue| {
        workbook
            .set_cell_value(0, a1(address), value)
            .unwrap_or_else(|error| panic!("set {address}: {error}"));
    };
    set_value(&mut workbook, "A1", CellValue::Number(2.0));
    set_value(&mut workbook, "A2", CellValue::Number(3.0));
    set_value(&mut workbook, "A3", CellValue::Text("4".into()));
    set_value(&mut workbook, "A5", CellValue::Boolean(true));
    set_value(
        &mut workbook,
        "A6",
        CellValue::Date(ExcelDate::from_ymd(2026, 12, 23).expect("date")),
    );
    let formulas = [
        ("B1", "=1+2*3", CellValue::Number(7.0)),
        ("B2", "=(1+2)*3", CellValue::Number(9.0)),
        ("B3", "=-2^2", CellValue::Number(4.0)),
        ("B4", "=2^3^2", CellValue::Number(64.0)),
        ("B5", "=50%", CellValue::Number(0.5)),
        ("B6", "=1+2&3", CellValue::Text("33".into())),
        ("B7", "=1<2", CellValue::Boolean(true)),
        ("B8", "=A3+1", CellValue::Number(5.0)),
        ("B9", "=A1/A2", CellValue::Number(2.0 / 3.0)),
        ("B10", "=A4+1", CellValue::Number(1.0)),
        ("B11", "=A5+1", CellValue::Number(2.0)),
        ("B12", "=1/0", CellValue::Error("#DIV/0!".into())),
        ("B13", "=#N/A", CellValue::Error("#N/A".into())),
        ("B14", "=UNKNOWNFRAME", CellValue::Error("#NAME?".into())),
        ("B15", "=1&TRUE", CellValue::Text("1TRUE".into())),
        ("B16", "=SUM(A1:A3)", CellValue::Number(5.0)),
        ("B17", "=IF(A1>0,10,1/0)", CellValue::Number(10.0)),
        ("B18", "=A6+1", CellValue::Number(46_380.0)),
        ("B19", "=1+", CellValue::Error("#VALUE!".into())),
    ];
    for (address, formula, _) in &formulas {
        workbook
            .set_formula(0, a1(address), formula)
            .unwrap_or_else(|error| panic!("set formula {address}: {error}"));
    }
    // Before recalculation formula cells have no trusted computed result.
    assert_eq!(cached(&workbook, 0, "B1"), None);
    assert_eq!(
        workbook.evaluate_cell(0, a1("B1")).expect("evaluate"),
        CellValue::Number(7.0)
    );
    assert!(
        workbook.evaluate_cell(99, a1("A1")).is_err(),
        "invalid sheet index must be an error"
    );
    let report = workbook.recalculate().expect("recalculate");
    assert_eq!(report.total_formulas, formulas.len());
    assert_eq!(report.recalculated, formulas.len());
    assert_eq!(report.dirty, formulas.len());
    assert!(!report.has_cycles());
    for (address, _, expected) in &formulas {
        assert_eq!(
            cached(&workbook, 0, address),
            Some(expected.clone()),
            "{address}"
        );
    }

    let bytes = workbook
        .to_bytes()
        .expect("serialize recalculated workbook");
    let entries = xlsx_entries(&bytes);
    let sheet = std::str::from_utf8(&entries["xl/worksheets/sheet1.xml"]).expect("utf8");
    assert!(sheet.contains("<c r=\"B1\"><f>1+2*3</f><v>7</v></c>"));
    assert!(sheet.contains("<c r=\"B12\" t=\"e\"><f>1/0</f><v>#DIV/0!</v></c>"));

    let reopened = Workbook::from_bytes(&bytes).expect("reopen recalculated workbook");
    assert_eq!(
        cached(&reopened, 0, "B1"),
        Some(CellValue::Number(7.0)),
        "computed caches are persisted by save"
    );
    let mut reopened_recalc = Workbook::from_bytes(&bytes).expect("reopen for full recalculation");
    let report = reopened_recalc
        .recalculate()
        .expect("full recalc after reopen");
    assert_eq!(report.total_formulas, formulas.len());
    assert_eq!(report.recalculated, formulas.len());
    assert_cells_equal(
        &workbook,
        &reopened_recalc,
        "precedence full vs reopen recalc",
    );
}

#[test]
fn stale_caches_in_grid_fixture_are_ignored_and_incremental_matches_full_and_reopen() {
    let mut workbook =
        Workbook::open(fixture("grid_edit_workbook.xlsx")).expect("open grid fixture");

    // The independent fixture deliberately carries wrong cached results.
    assert_eq!(
        cached(&workbook, 0, "C2"),
        Some(CellValue::Number(40.0)),
        "fixture cache for C2 is deliberately stale (true value is 100)"
    );
    assert_eq!(
        cached(&workbook, 0, "D3"),
        Some(CellValue::Number(14.0)),
        "fixture cache for D3 is deliberately stale (true value is 40)"
    );
    assert_eq!(
        cached(&workbook, 1, "A3"),
        Some(CellValue::Number(40.0)),
        "fixture cache for Data!A3 is deliberately stale (true value is 100)"
    );

    // Evaluation and recalculation ignore the file caches.
    assert_eq!(
        workbook.evaluate_cell(0, a1("C2")).expect("evaluate C2"),
        CellValue::Number(100.0)
    );
    assert_eq!(
        workbook.evaluate_cell(0, a1("D3")).expect("evaluate D3"),
        CellValue::Number(40.0)
    );
    assert_eq!(
        cached(&workbook, 0, "C2"),
        Some(CellValue::Number(40.0)),
        "evaluate_cell must not mutate the cache"
    );

    // The first incremental call on an opened workbook must perform a full
    // calculation (no stale cache may satisfy any formula).
    let first_report = workbook
        .recalculate_incremental()
        .expect("initial incremental recalculation");
    assert_eq!(first_report.total_formulas, 29);
    assert_eq!(first_report.dirty, 29);
    assert_eq!(first_report.recalculated, 29);
    assert!(!first_report.has_cycles());
    cached_number(&workbook, 0, "C2", 100.0);
    cached_number(&workbook, 0, "D3", 40.0);
    cached_number(&workbook, 1, "A3", 100.0);
    cached_number(&workbook, 1, "C1", 210.0);
    cached_text(&workbook, 0, "D4", "Alpha!");
    cached_text(&workbook, 1, "B4", "Grid!A1");

    // Compare incremental vs explicit full recalculation cell by cell.
    let mut full = workbook.clone();
    let full_report = full.recalculate().expect("full recalculation");
    assert_eq!(full_report.total_formulas, 29);
    assert_eq!(full_report.recalculated, 29);
    assert_eq!(full_report.dirty, 29);
    assert!(!full_report.has_cycles());
    assert_cells_equal(&workbook, &full, "grid incremental vs full");

    // Save -> reopen -> recalculate must produce the same cell results.
    let bytes = workbook.to_bytes().expect("serialize recalculated grid");
    let entries = xlsx_entries(&bytes);
    let sheet1 = std::str::from_utf8(&entries["xl/worksheets/sheet1.xml"]).expect("utf8");
    assert!(sheet1.contains("<c r=\"C2\"><f>SUM(B2:B5)</f><v>100</v></c>"));
    assert!(sheet1.contains("<c r=\"D3\"><f>'Data'!B2*2</f><v>40</v></c>"));
    let mut reopened = Workbook::from_bytes(&bytes).expect("reopen computed grid");
    assert_eq!(cached(&reopened, 0, "C2"), Some(CellValue::Number(100.0)));
    // Only the blocked array and its dependent need their extended errors
    // rebuilt. All other cells and caches must round-trip exactly.
    let mut saved = workbook_snapshot(&workbook);
    for address in ["B1", "A6"] {
        let cell = saved
            .iter_mut()
            .find(|cell| cell.sheet_index == 1 && cell.address == address)
            .expect("Data spill error");
        assert_eq!(cell.cached.take(), Some(CellValue::Error("#SPILL!".into())));
        assert_eq!(cached(&reopened, 1, address), None);
        assert!(reopened.is_stale(1, a1(address)));
    }
    assert_eq!(
        saved,
        workbook_snapshot(&reopened),
        "grid serialized caches"
    );
    let metadata = std::str::from_utf8(&entries["xl/workbook.xml"]).expect("workbook XML");
    assert!(metadata.contains(r#"fullCalcOnLoad="1""#));
    let rebuilt = reopened
        .recalculate_incremental()
        .expect("rebuild omitted errors");
    assert_eq!(rebuilt.recalculated, 29);
    assert_cells_equal(&workbook, &reopened, "grid saved vs reopened incremental");
    let mut reopened_recalc = Workbook::from_bytes(&bytes).expect("reopen for recalculation");
    let reopen_report = reopened_recalc
        .recalculate()
        .expect("reopen full recalculation");
    assert_eq!(reopen_report.total_formulas, 29);
    assert_cells_equal(
        &workbook,
        &reopened_recalc,
        "grid incremental vs reopen recalc",
    );

    // Edit one input; incremental recalculation must only evaluate the dirty
    // closure (14 of 29 formulas) while all descendants update.
    workbook
        .set_cell_value(0, a1("B3"), CellValue::Number(200.0))
        .expect("edit B3");
    let report = workbook
        .recalculate_incremental()
        .expect("incremental recalculation after edit");
    assert_eq!(report.total_formulas, 29);
    assert_eq!(report.dirty, 14);
    assert_eq!(report.recalculated, 14);
    assert!(!report.has_cycles());
    cached_number(&workbook, 0, "C2", 280.0);
    cached_number(&workbook, 0, "C3", 210.0);
    cached_number(&workbook, 0, "C4", 240.0);
    cached_number(&workbook, 0, "C6", 280.0);
    cached_number(&workbook, 0, "D3", 400.0);
    cached_number(&workbook, 0, "D5", 240.0);
    cached_number(&workbook, 0, "D7", 240.0);
    assert_eq!(
        cached(&workbook, 0, "E3"),
        Some(CellValue::Text("A1".to_owned())),
        "E3 is a text branch"
    );
    cached_number(&workbook, 1, "A2", 280.0);
    // `Data!B1` is the bare formula `Total` (`'Grid'!$B$2:$B$5`), a 4x1 spill
    // blocked by `Data!B2:B4`, so it evaluates to `#SPILL!` and propagates to `A6`.
    cached_error(&workbook, 1, "B1", "#SPILL!");
    cached_number(&workbook, 1, "B2", 200.0);
    cached_number(&workbook, 1, "C1", 390.0);
    cached_number(&workbook, 1, "A3", 280.0);
    cached_error(&workbook, 1, "A6", "#SPILL!");
    // Untouched clean formula formulas keep their computed caches.
    cached_number(&workbook, 0, "E2", 1.0);
    cached_number(&workbook, 0, "E1", 0.0);

    let mut full_after_edit = workbook.clone();
    let full_after_edit_report = full_after_edit.recalculate().expect("full after edit");
    assert_eq!(full_after_edit_report.total_formulas, 29);
    assert_eq!(full_after_edit_report.recalculated, 29);
    assert_cells_equal(
        &workbook,
        &full_after_edit,
        "grid after edit incremental vs full",
    );
    let bytes_after_edit = workbook.to_bytes().expect("serialize after edit");
    let mut reopened_after_edit =
        Workbook::from_bytes(&bytes_after_edit).expect("reopen after edit");
    let reopen_after_edit_report = reopened_after_edit
        .recalculate()
        .expect("reopen recalc after edit");
    assert_eq!(reopen_after_edit_report.total_formulas, 29);
    assert_cells_equal(
        &workbook,
        &reopened_after_edit,
        "grid after edit incremental vs reopen recalc",
    );

    // A second incremental run with no pending edits recalculates nothing.
    let noop = workbook
        .recalculate_incremental()
        .expect("no-op incremental recalculation");
    assert_eq!(noop.total_formulas, 29);
    assert_eq!(noop.dirty, 0);
    assert_eq!(noop.recalculated, 0);
    assert!(!noop.has_cycles());
}

#[test]
fn poisoned_xlsx_stale_caches_never_override_recalculation_results() {
    let fixture_workbook =
        Workbook::open(fixture("grid_edit_workbook.xlsx")).expect("open grid fixture");
    let mut baseline = fixture_workbook.clone();
    baseline.recalculate().expect("baseline full recalculation");
    let bytes = baseline.to_bytes().expect("baseline bytes");

    let poisoned = replace_part_text(&bytes, "xl/worksheets/sheet1.xml", |xml| {
        xml.replace(
            "<c r=\"C2\"><f>SUM(B2:B5)</f><v>100</v></c>",
            "<c r=\"C2\"><f>SUM(B2:B5)</f><v>999</v></c>",
        )
        .replace(
            "<c r=\"D3\"><f>'Data'!B2*2</f><v>40</v></c>",
            "<c r=\"D3\"><f>'Data'!B2*2</f><v>-7</v></c>",
        )
    });
    let poisoned = replace_part_text(&poisoned, "xl/worksheets/sheet2.xml", |xml| {
        xml.replace(
            "<c r=\"A3\"><f>Grid!C2</f><v>100</v></c>",
            "<c r=\"A3\"><f>Grid!C2</f><v>-5</v></c>",
        )
    });
    assert_ne!(poisoned, bytes, "poisoning must change the package");

    let mut reopened = Workbook::from_bytes(&poisoned).expect("open poisoned package");
    assert_eq!(cached(&reopened, 0, "C2"), Some(CellValue::Number(999.0)));
    assert_eq!(cached(&reopened, 0, "D3"), Some(CellValue::Number(-7.0)));
    assert_eq!(cached(&reopened, 1, "A3"), Some(CellValue::Number(-5.0)));
    assert_eq!(
        reopened.evaluate_cell(0, a1("C2")).expect("evaluate C2"),
        CellValue::Number(100.0)
    );
    assert_eq!(
        reopened.evaluate_cell(0, a1("D3")).expect("evaluate D3"),
        CellValue::Number(40.0)
    );
    assert_eq!(
        reopened
            .evaluate_cell(1, a1("A3"))
            .expect("evaluate Data!A3"),
        CellValue::Number(100.0)
    );
    // The stale caches are still in place until recalculation overwrites them.
    assert_eq!(cached(&reopened, 0, "C2"), Some(CellValue::Number(999.0)));

    let report = reopened
        .recalculate_incremental()
        .expect("incremental recalculation over poisoned caches");
    assert_eq!(report.total_formulas, 29);
    assert_eq!(report.dirty, 29);
    assert_eq!(report.recalculated, 29);
    assert!(!report.has_cycles());
    cached_number(&reopened, 0, "C2", 100.0);
    cached_number(&reopened, 0, "D3", 40.0);
    cached_number(&reopened, 1, "A3", 100.0);
    assert_cells_equal(&baseline, &reopened, "poisoned vs baseline after recalc");

    let repaired_bytes = reopened.to_bytes().expect("serialize repaired package");
    let entries = xlsx_entries(&repaired_bytes);
    let sheet1 = std::str::from_utf8(&entries["xl/worksheets/sheet1.xml"]).expect("utf8");
    assert!(sheet1.contains("<c r=\"C2\"><f>SUM(B2:B5)</f><v>100</v></c>"));
    assert!(!sheet1.contains("<v>999</v>"));
    let sheet2 = std::str::from_utf8(&entries["xl/worksheets/sheet2.xml"]).expect("utf8");
    assert!(sheet2.contains("<c r=\"A3\"><f>Grid!C2</f><v>100</v></c>"));
    assert!(!sheet2.contains("<v>-5</v>"));

    let mut reopened_again =
        Workbook::from_bytes(&repaired_bytes).expect("reopen repaired package");
    let full = reopened_again
        .recalculate()
        .expect("full recalculation of repaired package");
    assert_eq!(full.total_formulas, 29);
    assert_cells_equal(&baseline, &reopened_again, "repaired reopen vs baseline");

    // A clean incremental run after repair has no dirty formulas.
    let noop = reopened_again
        .recalculate_incremental()
        .expect("no-op incremental after repair");
    assert_eq!(noop.recalculated, 0);
    assert_eq!(noop.dirty, 0);
}

#[test]
fn imported_forged_formula_cache_is_never_an_evaluator_input() {
    let mut workbook = Workbook::with_sheet_name("ForgedCache").expect("workbook");
    workbook.set_formula(0, a1("B1"), "=1+1").expect("B1");
    workbook.set_formula(0, a1("A1"), "=B1*10").expect("A1");
    workbook.recalculate().expect("baseline recalc");
    let bytes = workbook.to_bytes().expect("baseline bytes");
    let poisoned = replace_part_text(&bytes, "xl/worksheets/sheet1.xml", |xml| {
        xml.replace(
            "<c r=\"B1\"><f>1+1</f><v>2</v></c>",
            "<c r=\"B1\"><f>1+1</f><v>999</v></c>",
        )
        .replace(
            "<c r=\"A1\"><f>B1*10</f><v>20</v></c>",
            "<c r=\"A1\"><f>B1*10</f><v>7770</v></c>",
        )
    });
    assert_ne!(poisoned, bytes, "poisoning must change the package");

    let evaluate_reopened = Workbook::from_bytes(&poisoned).expect("reopen poisoned package");
    assert_eq!(
        cached(&evaluate_reopened, 0, "B1"),
        Some(CellValue::Number(999.0))
    );
    assert_eq!(
        cached(&evaluate_reopened, 0, "A1"),
        Some(CellValue::Number(7770.0))
    );
    assert_eq!(
        evaluate_reopened
            .evaluate_cell(0, a1("A1"))
            .expect("evaluate A1"),
        CellValue::Number(20.0),
        "evaluate_cell must recompute the dependency instead of reading forged <v>"
    );
    assert_eq!(
        cached(&evaluate_reopened, 0, "B1"),
        Some(CellValue::Number(999.0)),
        "evaluate_cell must not mutate the stored imported cache"
    );

    let mut recalculated = Workbook::from_bytes(&poisoned).expect("reopen for full recalc");
    let report = recalculated.recalculate().expect("full recalc");
    assert_eq!(report.total_formulas, 2);
    assert_eq!(report.recalculated, 2);
    cached_number(&recalculated, 0, "B1", 2.0);
    cached_number(&recalculated, 0, "A1", 20.0);

    let mut incremental = Workbook::from_bytes(&poisoned).expect("reopen for incremental recalc");
    let report = incremental
        .recalculate_incremental()
        .expect("incremental recalc");
    assert_eq!(report.total_formulas, 2);
    assert_eq!(report.dirty, 2);
    assert_eq!(report.recalculated, 2);
    cached_number(&incremental, 0, "B1", 2.0);
    cached_number(&incremental, 0, "A1", 20.0);
}

#[test]
fn monthly_report_insert_rows_compares_incremental_full_and_reopen() {
    let mut workbook = Workbook::with_sheet_name("Summary").expect("workbook");
    workbook.add_sheet("Data Set").expect("Data Set");
    workbook.add_sheet("Notes").expect("Notes");
    workbook
        .set_cell_value(1, a1("A1"), CellValue::Text("Item".into()))
        .expect("A1");
    workbook
        .set_cell_value(1, a1("B1"), CellValue::Text("Amount".into()))
        .expect("B1");
    for (address, amount) in [("B2", 100.0), ("B3", 200.0), ("B4", 300.0)] {
        workbook
            .set_cell_value(1, a1(address), CellValue::Number(amount))
            .expect("amount");
    }
    let summary_formulas = [
        ("A2", "=SUM('Data Set'!$B$2:$B$4)"),
        ("A3", "=ROUND(SUM('Data Set'!$B$2:$B$4)*0.1,2)"),
        ("A4", "=COUNT('Data Set'!$B$2:$B$4)"),
        ("A5", "='Data Set'!$B$2+'Data Set'!$B$3"),
        ("A6", "=IF(A2>0,\"ok\",\"bad\")"),
        ("A7", "=SUM(Revenue)*2"),
    ];
    for (address, formula) in summary_formulas {
        workbook
            .set_formula(0, a1(address), formula)
            .expect("summary formula");
    }
    workbook
        .set_defined_name("Revenue", "'Data Set'!$B$2:$B$4")
        .expect("Revenue name");
    workbook
        .set_formula(2, a1("A1"), "=1+1")
        .expect("Notes formula");
    workbook.recalculate().expect("initial calculation");
    cached_number(&workbook, 0, "A2", 600.0);
    cached_number(&workbook, 0, "A3", 60.0);
    cached_number(&workbook, 0, "A4", 3.0);
    cached_number(&workbook, 0, "A5", 300.0);
    cached_text(&workbook, 0, "A6", "ok");
    cached_number(&workbook, 0, "A7", 1200.0);
    cached_number(&workbook, 2, "A1", 2.0);

    let bytes = workbook.to_bytes().expect("monthly bytes");
    let poisoned = replace_part_text(&bytes, "xl/worksheets/sheet1.xml", |xml| {
        xml.replace(
            "<c r=\"A2\"><f>SUM('Data Set'!$B$2:$B$4)</f><v>600</v></c>",
            "<c r=\"A2\"><f>SUM('Data Set'!$B$2:$B$4)</f><v>99999</v></c>",
        )
        .replace(
            "<c r=\"A3\"><f>ROUND(SUM('Data Set'!$B$2:$B$4)*0.1,2)</f><v>60</v></c>",
            "<c r=\"A3\"><f>ROUND(SUM('Data Set'!$B$2:$B$4)*0.1,2)</f><v>-1</v></c>",
        )
    });
    let poisoned = replace_part_text(&poisoned, "xl/worksheets/sheet3.xml", |xml| {
        xml.replace(
            "<c r=\"A1\"><f>1+1</f><v>2</v></c>",
            "<c r=\"A1\"><f>1+1</f><v>777</v></c>",
        )
    });
    assert_ne!(poisoned, bytes);

    let mut reopened = Workbook::from_bytes(&poisoned).expect("open poisoned monthly report");
    assert_eq!(
        cached(&reopened, 0, "A2"),
        Some(CellValue::Number(99999.0)),
        "stale report cache is loaded"
    );
    assert_eq!(cached(&reopened, 0, "A3"), Some(CellValue::Number(-1.0)));
    assert_eq!(cached(&reopened, 2, "A1"), Some(CellValue::Number(777.0)));
    assert_eq!(
        reopened.evaluate_cell(0, a1("A2")).expect("evaluate A2"),
        CellValue::Number(600.0)
    );
    assert_eq!(
        reopened.evaluate_cell(0, a1("A7")).expect("evaluate A7"),
        CellValue::Number(1200.0)
    );
    assert_eq!(
        reopened.evaluate_cell(2, a1("A1")).expect("evaluate Notes"),
        CellValue::Number(2.0)
    );

    // Change a source cell and insert a row across sheets; formulas are
    // translated and the stale caches must be overwritten by real results.
    reopened
        .set_cell_value(1, a1("B3"), CellValue::Number(300.0))
        .expect("edit Data Set B3");
    reopened
        .insert_rows(1, 3, 1)
        .expect("insert a row into Data Set");
    reopened
        .set_cell_value(1, a1("B3"), CellValue::Number(100.0))
        .expect("new row value");
    assert_eq!(
        reopened
            .cell(0, a1("A2"))
            .and_then(|cell| cell.formula.as_deref()),
        Some("SUM('Data Set'!$B$2:$B$5)")
    );
    assert_eq!(
        reopened
            .cell(0, a1("A3"))
            .and_then(|cell| cell.formula.as_deref()),
        Some("ROUND(SUM('Data Set'!$B$2:$B$5)*0.1,2)")
    );
    assert_eq!(
        reopened
            .cell(0, a1("A4"))
            .and_then(|cell| cell.formula.as_deref()),
        Some("COUNT('Data Set'!$B$2:$B$5)")
    );
    assert_eq!(
        reopened
            .cell(0, a1("A5"))
            .and_then(|cell| cell.formula.as_deref()),
        Some("'Data Set'!$B$2+'Data Set'!$B$4")
    );
    assert_eq!(
        reopened.defined_name("Revenue").expect("Revenue lookup"),
        Some("'Data Set'!$B$2:$B$5".to_owned())
    );

    let report = reopened
        .recalculate_incremental()
        .expect("incremental recalculation after insert");
    assert_eq!(report.total_formulas, 7);
    assert_eq!(report.dirty, 7);
    assert_eq!(report.recalculated, 7);
    assert!(!report.has_cycles());
    cached_number(&reopened, 0, "A2", 800.0);
    cached_number(&reopened, 0, "A3", 80.0);
    cached_number(&reopened, 0, "A4", 4.0);
    cached_number(&reopened, 0, "A5", 400.0);
    cached_text(&reopened, 0, "A6", "ok");
    cached_number(&reopened, 0, "A7", 1600.0);
    cached_number(&reopened, 2, "A1", 2.0);

    let mut full = reopened.clone();
    let full_report = full.recalculate().expect("full recalculation after insert");
    assert_eq!(full_report.total_formulas, 7);
    assert_eq!(full_report.recalculated, 7);
    assert!(!full_report.has_cycles());
    assert_cells_equal(&reopened, &full, "monthly incremental vs full");

    let bytes = reopened.to_bytes().expect("serialize monthly after insert");
    let entries = xlsx_entries(&bytes);
    let summary_xml = std::str::from_utf8(&entries["xl/worksheets/sheet1.xml"]).expect("utf8");
    assert!(summary_xml.contains("<v>800</v>"));
    assert!(!summary_xml.contains("<v>99999</v>"));
    assert!(!summary_xml.contains("<v>-1</v>"));
    let reopened_clean = Workbook::from_bytes(&bytes).expect("reopen monthly after insert");
    assert_cells_equal(&reopened, &reopened_clean, "monthly saved vs reopened");
    let mut reopened_recalc = Workbook::from_bytes(&bytes).expect("reopen monthly recalc");
    let reopen_report = reopened_recalc
        .recalculate()
        .expect("reopen full recalculation");
    assert_eq!(reopen_report.total_formulas, 7);
    assert_cells_equal(
        &reopened,
        &reopened_recalc,
        "monthly incremental vs reopen recalc",
    );

    // A second edit only dirties the six Summary formulas; the independent
    // Notes formula stays clean and keeps its computed result.
    reopened
        .set_cell_value(1, a1("B2"), CellValue::Number(150.0))
        .expect("edit B2");
    let incremental = reopened
        .recalculate_incremental()
        .expect("incremental second edit");
    assert_eq!(incremental.total_formulas, 7);
    assert_eq!(incremental.dirty, 6);
    assert_eq!(incremental.recalculated, 6);
    assert!(!incremental.has_cycles());
    cached_number(&reopened, 0, "A2", 850.0);
    cached_number(&reopened, 0, "A3", 85.0);
    cached_number(&reopened, 0, "A4", 4.0);
    cached_number(&reopened, 0, "A5", 450.0);
    cached_text(&reopened, 0, "A6", "ok");
    cached_number(&reopened, 0, "A7", 1700.0);
    cached_number(&reopened, 2, "A1", 2.0);

    let mut full_second = reopened.clone();
    full_second.recalculate().expect("full second");
    assert_cells_equal(
        &reopened,
        &full_second,
        "monthly second incremental vs full",
    );
    let bytes_second = reopened.to_bytes().expect("serialize second");
    let mut reopened_second = Workbook::from_bytes(&bytes_second).expect("reopen second");
    reopened_second.recalculate().expect("reopen second recalc");
    assert_cells_equal(&reopened, &reopened_second, "monthly second reopen");

    // Inserting a row while the workbook already has computed results dirties
    // the translated formula cells and their transitive dependents, while an
    // unrelated sheet's formula stays clean.
    reopened
        .insert_rows(1, 3, 1)
        .expect("second row insert on Data Set");
    let inserted = reopened
        .recalculate_incremental()
        .expect("incremental after row insert");
    assert_eq!(inserted.total_formulas, 7);
    assert_eq!(inserted.dirty, 6);
    assert_eq!(inserted.recalculated, 6);
    assert!(!inserted.has_cycles());
    assert_eq!(
        reopened
            .cell(0, a1("A2"))
            .and_then(|cell| cell.formula.as_deref()),
        Some("SUM('Data Set'!$B$2:$B$6)")
    );
    assert_eq!(
        reopened
            .cell(0, a1("A5"))
            .and_then(|cell| cell.formula.as_deref()),
        Some("'Data Set'!$B$2+'Data Set'!$B$5")
    );
    assert_eq!(
        reopened.defined_name("Revenue").expect("Revenue lookup"),
        Some("'Data Set'!$B$2:$B$6".to_owned())
    );
    cached_number(&reopened, 0, "A2", 850.0);
    cached_number(&reopened, 0, "A3", 85.0);
    cached_number(&reopened, 0, "A4", 4.0);
    cached_number(&reopened, 0, "A5", 450.0);
    cached_text(&reopened, 0, "A6", "ok");
    cached_number(&reopened, 0, "A7", 1700.0);
    cached_number(&reopened, 2, "A1", 2.0);
    let mut full_third = reopened.clone();
    full_third.recalculate().expect("full third");
    assert_cells_equal(&reopened, &full_third, "monthly third insert vs full");
    let bytes_third = reopened.to_bytes().expect("serialize third");
    let mut reopened_third = Workbook::from_bytes(&bytes_third).expect("reopen third");
    reopened_third.recalculate().expect("reopen third recalc");
    assert_cells_equal(&reopened, &reopened_third, "monthly third insert reopen");
}

#[test]
fn row_and_column_deletions_recalculate_incrementally_with_ref_errors() {
    let mut workbook = Workbook::with_sheet_name("Rows").expect("Rows");
    workbook.add_sheet("Calc").expect("Calc");
    for (address, number) in [("A1", 1.0), ("A2", 2.0), ("A3", 3.0), ("A4", 4.0)] {
        workbook
            .set_cell_value(0, a1(address), CellValue::Number(number))
            .expect("Rows value");
    }
    workbook.set_formula(1, a1("C1"), "=Rows!A3").expect("C1");
    workbook
        .set_formula(1, a1("C2"), "=SUM(Rows!A1:A4)")
        .expect("C2");
    workbook.set_formula(1, a1("C3"), "=Rows!A4").expect("C3");
    workbook.set_formula(1, a1("D1"), "=Calc!C2*2").expect("D1");
    workbook.set_formula(1, a1("E1"), "=1+1").expect("E1");
    workbook.recalculate().expect("initial row recalc");
    cached_number(&workbook, 1, "C1", 3.0);
    cached_number(&workbook, 1, "C2", 10.0);
    cached_number(&workbook, 1, "C3", 4.0);
    cached_number(&workbook, 1, "D1", 20.0);
    cached_number(&workbook, 1, "E1", 2.0);

    // A pending edit seed must move with the deleted-row band before the
    // incremental run.
    workbook
        .set_cell_value(0, a1("A4"), CellValue::Number(40.0))
        .expect("edit A4");
    workbook.delete_rows(0, 3, 1).expect("delete row 3");
    assert_eq!(
        workbook
            .cell(1, a1("C1"))
            .and_then(|cell| cell.formula.as_deref()),
        Some("#REF!")
    );
    assert_eq!(
        workbook
            .cell(1, a1("C2"))
            .and_then(|cell| cell.formula.as_deref()),
        Some("SUM(Rows!A1:A3)")
    );
    assert_eq!(
        workbook
            .cell(1, a1("C3"))
            .and_then(|cell| cell.formula.as_deref()),
        Some("Rows!A3")
    );
    let report = workbook
        .recalculate_incremental()
        .expect("incremental after row delete");
    assert_eq!(report.total_formulas, 5);
    assert_eq!(report.dirty, 4);
    assert_eq!(report.recalculated, 4);
    assert!(!report.has_cycles());
    cached_error(&workbook, 1, "C1", "#REF!");
    cached_number(&workbook, 1, "C2", 43.0);
    cached_number(&workbook, 1, "C3", 40.0);
    cached_number(&workbook, 1, "D1", 86.0);
    cached_number(&workbook, 1, "E1", 2.0);
    let mut full = workbook.clone();
    full.recalculate().expect("full after row delete");
    assert_cells_equal(&workbook, &full, "row delete incremental vs full");
    let bytes = workbook.to_bytes().expect("serialize row delete");
    let mut reopened = Workbook::from_bytes(&bytes).expect("reopen row delete");
    reopened.recalculate().expect("reopen row delete");
    assert_cells_equal(&workbook, &reopened, "row delete reopen");

    // Column deletion follows the same translation, #REF! and dirty rules.
    let mut columns = Workbook::with_sheet_name("Cols").expect("Cols");
    columns.add_sheet("Calc").expect("Calc");
    columns
        .set_cell_value(0, a1("A1"), CellValue::Number(1.0))
        .expect("A1");
    columns
        .set_cell_value(0, a1("B1"), CellValue::Number(2.0))
        .expect("B1");
    columns
        .set_cell_value(0, a1("C1"), CellValue::Number(3.0))
        .expect("C1");
    columns
        .set_formula(1, a1("A1"), "=Cols!B1")
        .expect("Calc A1");
    columns
        .set_formula(1, a1("A2"), "=SUM(Cols!A1:C1)")
        .expect("Calc A2");
    columns
        .set_formula(1, a1("A3"), "=Cols!C1")
        .expect("Calc A3");
    columns.set_formula(1, a1("A4"), "=1+1").expect("Calc A4");
    columns.recalculate().expect("initial column recalc");
    cached_number(&columns, 1, "A1", 2.0);
    cached_number(&columns, 1, "A2", 6.0);
    cached_number(&columns, 1, "A3", 3.0);
    cached_number(&columns, 1, "A4", 2.0);
    columns
        .set_cell_value(0, a1("C1"), CellValue::Number(30.0))
        .expect("edit C1");
    columns.delete_columns(0, 2, 1).expect("delete column B");
    assert_eq!(
        columns
            .cell(1, a1("A1"))
            .and_then(|cell| cell.formula.as_deref()),
        Some("#REF!")
    );
    assert_eq!(
        columns
            .cell(1, a1("A2"))
            .and_then(|cell| cell.formula.as_deref()),
        Some("SUM(Cols!A1:B1)")
    );
    assert_eq!(
        columns
            .cell(1, a1("A3"))
            .and_then(|cell| cell.formula.as_deref()),
        Some("Cols!B1")
    );
    let report = columns
        .recalculate_incremental()
        .expect("incremental after column delete");
    assert_eq!(report.total_formulas, 4);
    assert_eq!(report.dirty, 3);
    assert_eq!(report.recalculated, 3);
    cached_error(&columns, 1, "A1", "#REF!");
    cached_number(&columns, 1, "A2", 31.0);
    cached_number(&columns, 1, "A3", 30.0);
    cached_number(&columns, 1, "A4", 2.0);
    let mut full = columns.clone();
    full.recalculate().expect("full after column delete");
    assert_cells_equal(&columns, &full, "column delete incremental vs full");
    let bytes = columns.to_bytes().expect("serialize column delete");
    let mut reopened = Workbook::from_bytes(&bytes).expect("reopen column delete");
    reopened.recalculate().expect("reopen column delete");
    assert_cells_equal(&columns, &reopened, "column delete reopen");
}

#[test]
fn defined_names_evaluate_update_incrementally_and_validate() {
    let mut workbook = Workbook::with_sheet_name("Names").expect("workbook");
    workbook.add_sheet("Other").expect("Other");
    workbook
        .set_cell_value(0, a1("A1"), CellValue::Number(10.0))
        .expect("A1");
    workbook
        .set_cell_value(0, a1("A2"), CellValue::Number(20.0))
        .expect("A2");
    workbook
        .set_cell_value(1, a1("A1"), CellValue::Number(1.0))
        .expect("Other A1");
    workbook
        .set_cell_value(1, a1("A2"), CellValue::Number(2.0))
        .expect("Other A2");
    workbook
        .set_formula(0, a1("B1"), "=Total")
        .expect("B1 formula");
    let report = workbook.recalculate().expect("initial names recalc");
    assert_eq!(report.total_formulas, 1);
    assert_eq!(report.recalculated, 1);
    cached_error(&workbook, 0, "B1", "#NAME?");

    workbook
        .set_defined_name("Total", "SUM(A1:A2)")
        .expect("set Total");
    let report = workbook
        .recalculate_incremental()
        .expect("incremental after adding name");
    assert_eq!(report.total_formulas, 1);
    assert_eq!(report.dirty, 1);
    assert_eq!(report.recalculated, 1);
    assert!(!report.has_cycles());
    cached_number(&workbook, 0, "B1", 30.0);

    workbook
        .set_defined_name("TOTAL", "SUM(Other!A1:A2)+5")
        .expect("replace Total case-insensitively");
    assert_eq!(
        workbook.defined_names().expect("names"),
        vec![setjoin_spreadsheet::DefinedName {
            name: "Total".to_owned(),
            formula: "SUM(Other!A1:A2)+5".to_owned(),
        }]
    );
    assert_eq!(
        workbook.defined_name("total").expect("lookup"),
        Some("SUM(Other!A1:A2)+5".to_owned())
    );
    let report = workbook
        .recalculate_incremental()
        .expect("incremental after name update");
    assert_eq!(report.total_formulas, 1);
    assert_eq!(report.recalculated, 1);
    cached_number(&workbook, 0, "B1", 8.0);

    // Add an independent formula: only that formula is dirty on the next run.
    workbook
        .set_formula(0, a1("C1"), "=1+2")
        .expect("C1 formula");
    let report = workbook
        .recalculate_incremental()
        .expect("incremental for new formula");
    assert_eq!(report.total_formulas, 2);
    assert_eq!(report.dirty, 1);
    assert_eq!(report.recalculated, 1);
    cached_number(&workbook, 0, "B1", 8.0);
    cached_number(&workbook, 0, "C1", 3.0);

    assert!(workbook.remove_defined_name("TOTAL").expect("remove Total"));
    assert!(!workbook
        .remove_defined_name("Total")
        .expect("remove missing name"));
    let report = workbook
        .recalculate_incremental()
        .expect("incremental after removing name");
    assert_eq!(report.total_formulas, 2);
    assert_eq!(report.dirty, 1);
    assert_eq!(report.recalculated, 1);
    cached_error(&workbook, 0, "B1", "#NAME?");
    cached_number(&workbook, 0, "C1", 3.0);

    let before = workbook.to_bytes().expect("bytes before failed name edits");
    for (name, formula) in [
        ("A1", "1"),
        ("TRUE", "1"),
        ("1bad", "1"),
        ("bad name", "1"),
        ("Ok", "Missing!A1"),
        ("Ok", ""),
        ("Ok", "   "),
    ] {
        let error = workbook
            .set_defined_name(name, formula)
            .expect_err("invalid name edit must be refused");
        assert!(
            error.is_invalid() || error.is_unsupported(),
            "{name:?}/{formula:?}: {error:?}"
        );
    }
    assert_eq!(
        workbook.to_bytes().expect("bytes after failed name edits"),
        before,
        "failed name edits must not mutate the workbook"
    );
    assert!(setjoin_spreadsheet::validate_defined_name("Valid_Name").is_ok());
    workbook
        .set_defined_name("Answer", "42")
        .expect("set Answer");
    assert_eq!(
        workbook.defined_name("ANSWER").expect("Answer lookup"),
        Some("42".to_owned())
    );
    let named_bytes = workbook.to_bytes().expect("serialize defined names");
    let reopened_named = Workbook::from_bytes(&named_bytes).expect("reopen defined names");
    assert_eq!(
        reopened_named
            .defined_name("answer")
            .expect("reopened Answer"),
        Some("42".to_owned())
    );

    // Named ranges from the independent fixtures evaluate without caches.
    let grid = Workbook::open(fixture("grid_edit_workbook.xlsx")).expect("grid fixture");
    assert_eq!(
        grid.defined_name("total").expect("grid Total"),
        Some("'Grid'!$B$2:$B$5".to_owned())
    );
    assert_eq!(
        grid.evaluate_cell(1, a1("B1")).expect("Data B1 bare Total"),
        CellValue::Error("#SPILL!".to_owned()),
        "Total (4x1) at Data!B1 is blocked by Data!B2:B4 and evaluates to #SPILL!"
    );
    assert_eq!(
        grid.evaluate_cell(1, a1("B2")).expect("Data B2 Single"),
        CellValue::Number(20.0)
    );
    assert_eq!(
        grid.evaluate_cell(1, a1("B3")).expect("Data B3 Answer"),
        CellValue::Number(42.0)
    );
    assert_eq!(
        grid.evaluate_cell(1, a1("B4")).expect("Data B4 Label"),
        CellValue::Text("Grid!A1".to_owned())
    );
    let mut named_range = Workbook::with_sheet_name("NamedRange").expect("NamedRange");
    named_range
        .set_cell_value(0, a1("A1"), CellValue::Number(10.0))
        .expect("A1");
    named_range
        .set_cell_value(0, a1("A2"), CellValue::Number(20.0))
        .expect("A2");
    named_range
        .set_defined_name("Range", "A1:A2")
        .expect("Range name");
    named_range
        .set_formula(0, a1("B1"), "=SUM(Range)")
        .expect("SUM Range");
    named_range
        .set_formula(0, a1("B2"), "=Range")
        .expect("bare Range");
    named_range.recalculate().expect("named range recalc");
    cached_number(&named_range, 0, "B1", 30.0);
    cached_number(&named_range, 0, "B2", 10.0);
    assert_eq!(
        named_range.spilled_value(0, a1("B3")),
        Some(&CellValue::Number(20.0))
    );
    let openpyxl = Workbook::open(fixture("openpyxl_workbook.xlsx")).expect("openpyxl fixture");
    assert_eq!(
        openpyxl.defined_name("Rate").expect("Rate"),
        Some("'Data Set'!$B$2".to_owned())
    );
    assert_eq!(
        openpyxl.evaluate_cell(0, a1("A5")).expect("Rate*2"),
        CellValue::Number(21.0)
    );
    assert_eq!(
        openpyxl.evaluate_cell(0, a1("B5")).expect("cross-sheet"),
        CellValue::Number(21.0)
    );
    assert_eq!(
        openpyxl.evaluate_cell(0, a1("C5")).expect("range sum"),
        CellValue::Number(1234.5)
    );
    assert_eq!(
        openpyxl
            .evaluate_cell(0, a1("D5"))
            .expect("quoted sheet lookup"),
        CellValue::Text("x".to_owned())
    );
    assert_eq!(
        openpyxl
            .evaluate_cell(1, a1("C2"))
            .expect("cross-sheet formula"),
        CellValue::Number(1235.5)
    );
    assert_eq!(
        openpyxl
            .evaluate_cell(2, a1("A2"))
            .expect("cross-sheet formula"),
        CellValue::Number(1234.5)
    );
}

#[test]
fn cycle_detection_is_deterministic_cross_sheet_and_breakable() {
    let mut workbook = Workbook::with_sheet_name("Cycles").expect("workbook");
    workbook.set_formula(0, a1("A1"), "=B1+1").expect("A1");
    workbook.set_formula(0, a1("B1"), "=A1+1").expect("B1");
    workbook.set_formula(0, a1("C1"), "=A1*2").expect("C1");
    workbook.set_formula(0, a1("E1"), "=C1").expect("E1");
    workbook
        .set_cell_value(0, a1("D1"), CellValue::Number(5.0))
        .expect("D1 literal");
    let report = workbook.recalculate().expect("cycle recalculation");
    assert_eq!(report.total_formulas, 4);
    assert_eq!(report.dirty, 4);
    assert_eq!(report.recalculated, 4);
    assert!(report.has_cycles());
    assert_eq!(
        report.cycle_cells,
        vec![
            CellLocation {
                sheet_index: 0,
                address: a1("A1")
            },
            CellLocation {
                sheet_index: 0,
                address: a1("B1")
            },
            CellLocation {
                sheet_index: 0,
                address: a1("C1")
            },
            CellLocation {
                sheet_index: 0,
                address: a1("E1")
            },
        ]
    );
    for address in ["A1", "B1", "C1", "E1"] {
        cached_error(&workbook, 0, address, "#VALUE!");
    }
    assert_eq!(
        workbook.cell(0, a1("D1")).map(|cell| cell.value.clone()),
        Some(CellValue::Number(5.0))
    );
    let snapshot = workbook_snapshot(&workbook);
    let second = workbook.recalculate().expect("second recalculation");
    assert_eq!(second.cycle_cells, report.cycle_cells);
    assert_eq!(workbook_snapshot(&workbook), snapshot);
    assert_eq!(
        workbook.evaluate_cell(0, a1("A1")).expect("evaluate cycle"),
        CellValue::Error("#VALUE!".to_owned())
    );

    // Cycles round-trip through XLSX as deterministic cached error states.
    let bytes = workbook.to_bytes().expect("serialize cycles");
    for (name, data) in xlsx_entries(&bytes) {
        assert!(
            !data
                .windows(b"#CYCLE!".len())
                .any(|window| window == b"#CYCLE!"),
            "saved part {name} must not contain the non-native #CYCLE! literal"
        );
    }
    assert!(!setjoin_spreadsheet::is_supported_error("#CYCLE!"));
    let reopened_cycle = Workbook::from_bytes(&bytes).expect("reopen cycles");
    assert_eq!(workbook_snapshot(&reopened_cycle), snapshot);
    let mut reopened_cycle_recalc = Workbook::from_bytes(&bytes).expect("reopen cycles recalc");
    let reopened_report = reopened_cycle_recalc
        .recalculate()
        .expect("reopen cycle recalc");
    assert!(reopened_report.has_cycles());
    assert_eq!(reopened_report.cycle_cells, report.cycle_cells);

    // Break the cycle: dirty propagation recomputes the full dependency chain.
    workbook
        .set_formula(0, a1("B1"), "=2")
        .expect("break cycle");
    let report = workbook
        .recalculate_incremental()
        .expect("incremental after breaking cycle");
    assert_eq!(report.total_formulas, 4);
    assert_eq!(report.dirty, 4);
    assert_eq!(report.recalculated, 4);
    assert!(!report.has_cycles());
    cached_number(&workbook, 0, "B1", 2.0);
    cached_number(&workbook, 0, "A1", 3.0);
    cached_number(&workbook, 0, "C1", 6.0);
    cached_number(&workbook, 0, "E1", 6.0);

    // A self-reference added afterwards only dirties its own cell.
    workbook
        .set_formula(0, a1("F1"), "=F1+1")
        .expect("self cycle");
    let report = workbook
        .recalculate_incremental()
        .expect("incremental self cycle");
    assert_eq!(report.total_formulas, 5);
    assert_eq!(report.dirty, 1);
    assert_eq!(report.recalculated, 1);
    assert_eq!(
        report.cycle_cells,
        vec![CellLocation {
            sheet_index: 0,
            address: a1("F1")
        }]
    );
    cached_error(&workbook, 0, "F1", "#VALUE!");

    // Cross-sheet cycles are detected too.
    let mut cross = Workbook::with_sheet_name("One").expect("One");
    cross.add_sheet("Two").expect("Two");
    cross.set_formula(0, a1("A1"), "=Two!A1+1").expect("One A1");
    cross.set_formula(1, a1("A1"), "=One!A1+1").expect("Two A1");
    let report = cross.recalculate().expect("cross-sheet cycle");
    assert_eq!(report.total_formulas, 2);
    assert_eq!(report.cycle_cells.len(), 2);
    assert_cells_cycle(&cross, &report.cycle_cells);

    // A cycle through a defined name resolves to a native error and can be broken.
    let mut named_cycle = Workbook::with_sheet_name("NameCycle").expect("NameCycle");
    named_cycle
        .set_defined_name("Loop", "Loop+1")
        .expect("Loop name");
    named_cycle
        .set_formula(0, a1("A1"), "=Loop")
        .expect("Loop formula");
    let report = named_cycle.recalculate().expect("named cycle recalc");
    assert_eq!(report.total_formulas, 1);
    assert_eq!(
        report.cycle_cells,
        vec![CellLocation {
            sheet_index: 0,
            address: a1("A1")
        }]
    );
    cached_error(&named_cycle, 0, "A1", "#VALUE!");
    named_cycle
        .set_defined_name("Loop", "5")
        .expect("break Loop");
    let report = named_cycle
        .recalculate_incremental()
        .expect("named cycle broken");
    assert_eq!(report.dirty, 1);
    assert!(!report.has_cycles());
    cached_number(&named_cycle, 0, "A1", 5.0);
}

fn assert_cells_cycle(workbook: &Workbook, cycle_cells: &[CellLocation]) {
    for location in cycle_cells {
        assert_eq!(
            cached(workbook, location.sheet_index, &location.address.to_a1()),
            Some(CellValue::Error("#VALUE!".to_owned()))
        );
    }
}

#[test]
fn aggregate_functions_treat_single_cell_references_with_reference_rules() {
    let mut workbook = Workbook::with_sheet_name("Aggregates").expect("workbook");
    let set_value = |workbook: &mut Workbook, address: &str, value: CellValue| {
        workbook
            .set_cell_value(0, a1(address), value)
            .unwrap_or_else(|error| panic!("set {address}: {error}"));
    };
    set_value(&mut workbook, "A1", CellValue::Number(10.0));
    set_value(&mut workbook, "A3", CellValue::Number(20.0));
    set_value(&mut workbook, "A4", CellValue::Number(30.0));
    set_value(&mut workbook, "B1", CellValue::Boolean(true));
    set_value(&mut workbook, "C1", CellValue::Text("4".into()));
    set_value(&mut workbook, "D1", CellValue::Error("#DIV/0!".into()));
    set_value(&mut workbook, "E1", CellValue::Text("text".into()));
    let formulas = [
        ("G1", "=AVERAGE(A1,A2)", CellValue::Number(10.0)),
        ("G2", "=AVERAGE(A2)", CellValue::Error("#DIV/0!".into())),
        ("G3", "=AVERAGE(A2,A2)", CellValue::Error("#DIV/0!".into())),
        ("G4", "=SUM(E1)", CellValue::Number(0.0)),
        ("G5", "=SUM(\"text\")", CellValue::Error("#VALUE!".into())),
        ("G6", "=SUM(C1)", CellValue::Number(0.0)),
        ("G7", "=SUM(\"4\")", CellValue::Number(4.0)),
        ("G8", "=SUM(B1)", CellValue::Number(0.0)),
        ("G9", "=SUM(TRUE)", CellValue::Number(1.0)),
        ("G10", "=SUM(A1)", CellValue::Number(10.0)),
        ("G11", "=COUNT(A3:A4,B1,C1)", CellValue::Number(2.0)),
        ("G12", "=COUNT(B1)", CellValue::Number(0.0)),
        ("G13", "=COUNT(TRUE)", CellValue::Number(1.0)),
        ("G14", "=COUNT(C1)", CellValue::Number(0.0)),
        ("G15", "=COUNT(\"4\")", CellValue::Number(1.0)),
        ("G16", "=COUNT(D1)", CellValue::Number(0.0)),
        ("G17", "=COUNT(D1:D2)", CellValue::Number(0.0)),
        ("G18", "=SUM(D1)", CellValue::Error("#DIV/0!".into())),
        ("G19", "=AVERAGE(D1)", CellValue::Error("#DIV/0!".into())),
        ("G20", "=AVERAGE(A1:A1)", CellValue::Number(10.0)),
    ];
    for (address, formula, _) in &formulas {
        workbook
            .set_formula(0, a1(address), formula)
            .unwrap_or_else(|error| panic!("set formula {address}: {error}"));
    }
    let report = workbook.recalculate().expect("aggregate recalculation");
    assert_eq!(report.total_formulas, formulas.len());
    assert_eq!(report.recalculated, formulas.len());
    assert!(!report.has_cycles());
    for (address, _, expected) in &formulas {
        assert_eq!(
            cached(&workbook, 0, address),
            Some(expected.clone()),
            "{address}"
        );
    }
    let mut full = workbook.clone();
    full.recalculate().expect("aggregate full recalculation");
    assert_cells_equal(&workbook, &full, "aggregate incremental vs full");
    let bytes = workbook.to_bytes().expect("aggregate bytes");
    let mut reopened = Workbook::from_bytes(&bytes).expect("reopen aggregates");
    reopened.recalculate().expect("aggregate reopen recalc");
    assert_cells_equal(&workbook, &reopened, "aggregate incremental vs reopen");
}

#[test]
fn whole_column_and_whole_row_refs_recalculate_after_row_and_column_deletes() {
    // Deleting rows changes SUM(Data!A:A) without translating its formula text.
    let mut rows = Workbook::with_sheet_name("Data").expect("Data");
    rows.add_sheet("Calc").expect("Calc");
    for (address, number) in [("A1", 1.0), ("A2", 2.0), ("A3", 3.0)] {
        rows.set_cell_value(0, a1(address), CellValue::Number(number))
            .expect("Data value");
    }
    rows.set_formula(1, a1("A1"), "=SUM(Data!A:A)")
        .expect("whole column formula");
    rows.recalculate().expect("initial whole column recalc");
    cached_number(&rows, 1, "A1", 6.0);
    rows.delete_rows(0, 2, 1).expect("delete row 2");
    assert_eq!(
        rows.cell(1, a1("A1"))
            .and_then(|cell| cell.formula.as_deref()),
        Some("SUM(Data!A:A)"),
        "row delete leaves the whole-column reference text unchanged"
    );
    let report = rows
        .recalculate_incremental()
        .expect("incremental after row delete");
    assert_eq!(report.total_formulas, 1);
    assert_eq!(report.dirty, 1);
    assert_eq!(report.recalculated, 1);
    assert!(!report.has_cycles());
    cached_number(&rows, 1, "A1", 4.0);
    let mut rows_full = rows.clone();
    rows_full.recalculate().expect("full after row delete");
    assert_cells_equal(&rows, &rows_full, "whole column incremental vs full");
    let rows_bytes = rows.to_bytes().expect("whole column bytes");
    let entries = xlsx_entries(&rows_bytes);
    let calc_xml = std::str::from_utf8(&entries["xl/worksheets/sheet2.xml"]).expect("utf8");
    assert!(calc_xml.contains("<f>SUM(Data!A:A)</f><v>4</v>"));
    assert!(!calc_xml.contains("<v>6</v>"));
    let reopened_rows = Workbook::from_bytes(&rows_bytes).expect("reopen whole column");
    assert_cells_equal(&rows, &reopened_rows, "whole column saved vs reopened");
    let mut reopened_rows_recalc =
        Workbook::from_bytes(&rows_bytes).expect("reopen whole column recalc");
    reopened_rows_recalc
        .recalculate()
        .expect("reopen whole column recalc");
    assert_cells_equal(
        &rows,
        &reopened_rows_recalc,
        "whole column incremental vs reopen recalc",
    );

    // Deleting columns changes SUM(Data!1:1) without translating its formula text.
    let mut columns = Workbook::with_sheet_name("Data").expect("Data");
    columns.add_sheet("Calc").expect("Calc");
    for (address, number) in [("A1", 1.0), ("B1", 2.0), ("C1", 3.0)] {
        columns
            .set_cell_value(0, a1(address), CellValue::Number(number))
            .expect("Data value");
    }
    columns
        .set_formula(1, a1("A1"), "=SUM(Data!1:1)")
        .expect("whole row formula");
    columns.recalculate().expect("initial whole row recalc");
    cached_number(&columns, 1, "A1", 6.0);
    columns.delete_columns(0, 2, 1).expect("delete column B");
    assert_eq!(
        columns
            .cell(1, a1("A1"))
            .and_then(|cell| cell.formula.as_deref()),
        Some("SUM(Data!1:1)"),
        "column delete leaves the whole-row reference text unchanged"
    );
    let report = columns
        .recalculate_incremental()
        .expect("incremental after column delete");
    assert_eq!(report.total_formulas, 1);
    assert_eq!(report.dirty, 1);
    assert_eq!(report.recalculated, 1);
    assert!(!report.has_cycles());
    cached_number(&columns, 1, "A1", 4.0);
    let mut columns_full = columns.clone();
    columns_full
        .recalculate()
        .expect("full after column delete");
    assert_cells_equal(&columns, &columns_full, "whole row incremental vs full");
    let columns_bytes = columns.to_bytes().expect("whole row bytes");
    let entries = xlsx_entries(&columns_bytes);
    let calc_xml = std::str::from_utf8(&entries["xl/worksheets/sheet2.xml"]).expect("utf8");
    assert!(calc_xml.contains("<f>SUM(Data!1:1)</f><v>4</v>"));
    assert!(!calc_xml.contains("<v>6</v>"));
    let reopened_columns = Workbook::from_bytes(&columns_bytes).expect("reopen whole row");
    assert_cells_equal(&columns, &reopened_columns, "whole row saved vs reopened");
    let mut reopened_columns_recalc =
        Workbook::from_bytes(&columns_bytes).expect("reopen whole row recalc");
    reopened_columns_recalc
        .recalculate()
        .expect("reopen whole row recalc");
    assert_cells_equal(
        &columns,
        &reopened_columns_recalc,
        "whole row incremental vs reopen recalc",
    );
}

#[test]
fn cycle_downstream_incremental_matches_full_and_recovers_when_broken() {
    let mut workbook = Workbook::with_sheet_name("CycleParity").expect("workbook");
    workbook.set_formula(0, a1("A1"), "=B1+1").expect("A1");
    workbook.set_formula(0, a1("B1"), "=A1+1").expect("B1");
    workbook
        .set_formula(0, a1("C1"), "=IF(D1>0,D1,A1)")
        .expect("C1");
    workbook
        .set_cell_value(0, a1("D1"), CellValue::Number(5.0))
        .expect("D1");
    workbook.set_formula(0, a1("E1"), "=C1+1").expect("E1");
    workbook.set_formula(0, a1("F1"), "=1+1").expect("F1");
    let report = workbook.recalculate().expect("initial cycle recalc");
    assert_eq!(report.total_formulas, 5);
    assert_eq!(
        report.cycle_cells,
        vec![
            CellLocation {
                sheet_index: 0,
                address: a1("A1")
            },
            CellLocation {
                sheet_index: 0,
                address: a1("B1")
            },
            CellLocation {
                sheet_index: 0,
                address: a1("C1")
            },
            CellLocation {
                sheet_index: 0,
                address: a1("E1")
            },
        ]
    );
    for address in ["A1", "B1", "C1", "E1"] {
        cached_error(&workbook, 0, address, "#VALUE!");
    }
    cached_number(&workbook, 0, "F1", 2.0);

    // Editing D1 dirties only C1/E1, which still depend on the clean A1/B1
    // cycle. Incremental recalculation must keep them as cycle errors just like a
    // full recalculation, instead of evaluating the D1 branch.
    workbook
        .set_cell_value(0, a1("D1"), CellValue::Number(7.0))
        .expect("edit D1");
    let report = workbook
        .recalculate_incremental()
        .expect("incremental with clean cycle dependency");
    assert_eq!(report.total_formulas, 5);
    assert_eq!(report.dirty, 2);
    assert_eq!(report.recalculated, 2);
    assert_eq!(
        report.cycle_cells,
        vec![
            CellLocation {
                sheet_index: 0,
                address: a1("C1")
            },
            CellLocation {
                sheet_index: 0,
                address: a1("E1")
            },
        ]
    );
    cached_error(&workbook, 0, "C1", "#VALUE!");
    cached_error(&workbook, 0, "E1", "#VALUE!");
    let mut full = workbook.clone();
    full.recalculate()
        .expect("full with clean cycle dependency");
    assert_cells_equal(&workbook, &full, "cycle downstream incremental vs full");
    let bytes = workbook.to_bytes().expect("cycle parity bytes");
    let reopened_clean = Workbook::from_bytes(&bytes).expect("reopen cycle parity");
    assert_cells_equal(
        &workbook,
        &reopened_clean,
        "cycle downstream incremental vs reopen",
    );
    let mut reopened_recalc = Workbook::from_bytes(&bytes).expect("reopen cycle parity recalc");
    reopened_recalc
        .recalculate()
        .expect("reopen cycle parity recalc");
    assert_cells_equal(
        &workbook,
        &reopened_recalc,
        "cycle downstream incremental vs reopen recalc",
    );

    // Breaking the cycle lets the full dirty chain recover exactly.
    workbook
        .set_formula(0, a1("B1"), "=2")
        .expect("break cycle");
    let report = workbook
        .recalculate_incremental()
        .expect("incremental after breaking cycle");
    assert_eq!(report.total_formulas, 5);
    assert_eq!(report.dirty, 4);
    assert_eq!(report.recalculated, 4);
    assert!(!report.has_cycles());
    cached_number(&workbook, 0, "B1", 2.0);
    cached_number(&workbook, 0, "A1", 3.0);
    cached_number(&workbook, 0, "C1", 7.0);
    cached_number(&workbook, 0, "E1", 8.0);
    cached_number(&workbook, 0, "F1", 2.0);
    let mut recovered_full = workbook.clone();
    recovered_full
        .recalculate()
        .expect("full after breaking cycle");
    assert_cells_equal(
        &workbook,
        &recovered_full,
        "broken cycle incremental vs full",
    );
    let recovered_bytes = workbook.to_bytes().expect("recovered cycle bytes");
    let mut recovered_reopen =
        Workbook::from_bytes(&recovered_bytes).expect("reopen recovered cycle");
    recovered_reopen
        .recalculate()
        .expect("reopen recovered cycle recalc");
    assert_cells_equal(
        &workbook,
        &recovered_reopen,
        "broken cycle incremental vs reopen recalc",
    );
}

#[test]
fn copy_paste_relative_offsets_handle_anchors_ref_errors_and_sheets() {
    let mut workbook = Workbook::with_sheet_name("Copy").expect("workbook");
    workbook.add_sheet("Quoted Sheet").expect("Quoted Sheet");
    workbook
        .set_cell_value(0, a1("A1"), CellValue::Number(1.0))
        .expect("A1");
    workbook
        .set_cell_value(0, a1("B1"), CellValue::Number(2.0))
        .expect("B1");
    workbook
        .set_formula(0, a1("C1"), "=A1+$A$1+$A1+A$1")
        .expect("C1 formula");
    workbook.recalculate().expect("initial copy recalc");
    cached_number(&workbook, 0, "C1", 4.0);

    workbook
        .copy_cells(0, a1("C1"), a1("C1"), 0, a1("D2"))
        .expect("copy C1 to D2");
    assert_eq!(
        workbook
            .cell(0, a1("D2"))
            .and_then(|cell| cell.formula.as_deref()),
        Some("B2+$A$1+$A2+B$1")
    );
    assert_eq!(
        cached(&workbook, 0, "D2"),
        None,
        "copied formula cache is cleared"
    );
    assert_eq!(
        workbook
            .cell(0, a1("C1"))
            .and_then(|cell| cell.cached.clone()),
        Some(CellValue::Number(4.0)),
        "source formula cache is untouched"
    );
    workbook
        .set_cell_value(0, a1("B2"), CellValue::Number(10.0))
        .expect("B2");
    workbook
        .recalculate_incremental()
        .expect("recalc after copy");
    cached_number(&workbook, 0, "D2", 13.0);
    cached_number(&workbook, 0, "C1", 4.0);

    // Shift a relative reference above row 1: it becomes #REF! while the
    // absolute anchor is preserved.
    workbook
        .set_formula(0, a1("C2"), "=A1+$A$1")
        .expect("C2 formula");
    workbook
        .copy_cells(0, a1("C2"), a1("C2"), 0, a1("C1"))
        .expect("copy C2 upward");
    assert_eq!(
        workbook
            .cell(0, a1("C1"))
            .and_then(|cell| cell.formula.as_deref()),
        Some("#REF!+$A$1")
    );
    workbook
        .recalculate_incremental()
        .expect("recalc after #REF! copy");
    cached_error(&workbook, 0, "C1", "#REF!");

    // Cross-sheet copy preserves a quoted sheet qualifier while shifting
    // relative coordinates and keeps the destination sheet's unqualified
    // reference context.
    workbook
        .set_formula(0, a1("C3"), "='Quoted Sheet'!A1")
        .expect("C3 formula");
    workbook
        .set_cell_value(1, a1("A2"), CellValue::Number(42.0))
        .expect("Quoted Sheet A2");
    workbook
        .copy_cells(0, a1("C3"), a1("C3"), 1, a1("C4"))
        .expect("cross-sheet copy");
    assert_eq!(
        workbook
            .cell(1, a1("C4"))
            .and_then(|cell| cell.formula.as_deref()),
        Some("'Quoted Sheet'!A2")
    );
    workbook
        .recalculate_incremental()
        .expect("recalc after cross-sheet copy");
    cached_number(&workbook, 1, "C4", 42.0);

    // Copying a blank source cell clears the destination cell.
    workbook
        .copy_cells(0, a1("Z9"), a1("Z9"), 0, a1("D2"))
        .expect("clear via blank copy");
    assert_eq!(workbook.cell(0, a1("D2")), None);
    workbook
        .recalculate_incremental()
        .expect("recalc after blank copy");

    // Invalid copies are atomic and preserve the model.
    let before = workbook.to_bytes().expect("bytes before rejected copies");
    let reversed = workbook
        .copy_cells(0, a1("B2"), a1("A1"), 0, a1("A1"))
        .expect_err("reversed source range");
    assert!(matches!(reversed, Error::Conflict(_)), "{reversed:?}");
    let overflowing = workbook
        .copy_cells(0, a1("A1"), a1("B2"), 0, a1("XFD1048576"))
        .expect_err("destination past grid");
    assert!(matches!(overflowing, Error::Conflict(_)), "{overflowing:?}");
    assert_eq!(
        workbook.to_bytes().expect("bytes after rejected copies"),
        before
    );

    // Incremental, full and save/reopen results agree after all copies.
    let mut full = workbook.clone();
    full.recalculate().expect("full after copies");
    assert_cells_equal(&workbook, &full, "copy incremental vs full");
    let bytes = workbook.to_bytes().expect("serialize copies");
    let mut reopened = Workbook::from_bytes(&bytes).expect("reopen copies");
    reopened.recalculate().expect("reopen recalc after copies");
    assert_cells_equal(&workbook, &reopened, "copy incremental vs reopen");
}

#[test]
fn sheet_structure_edits_keep_dirty_seeds_and_copy_recalculation_aligned() {
    let mut workbook = Workbook::with_sheet_name("Base").expect("Base");
    workbook.add_sheet("Other").expect("Other");
    workbook
        .set_cell_value(0, a1("A1"), CellValue::Number(5.0))
        .expect("Base A1");
    workbook.set_formula(0, a1("B1"), "=A1+1").expect("Base B1");
    workbook
        .set_formula(1, a1("A1"), "=Base!A1*2")
        .expect("Other A1");
    let report = workbook.recalculate().expect("initial structure recalc");
    assert_eq!(report.total_formulas, 2);
    cached_number(&workbook, 0, "B1", 6.0);
    cached_number(&workbook, 1, "A1", 10.0);

    // Pending dirty seeds follow their sheet when a sheet is inserted before it.
    workbook
        .set_cell_value(0, a1("A1"), CellValue::Number(7.0))
        .expect("edit Base A1 before insert");
    workbook.insert_sheet(0, "Intro").expect("insert Intro");
    assert_eq!(workbook.sheet_index("Base"), Some(1));
    assert_eq!(workbook.sheet_index("Other"), Some(2));
    let report = workbook
        .recalculate_incremental()
        .expect("incremental after sheet insert");
    assert_eq!(report.total_formulas, 2);
    assert_eq!(report.dirty, 2);
    assert_eq!(report.recalculated, 2);
    cached_number(&workbook, 1, "B1", 8.0);
    cached_number(&workbook, 2, "A1", 14.0);

    // Pending dirty seeds are remapped when their sheet is moved.
    workbook.move_sheet(2, 0).expect("move Other to front");
    assert_eq!(workbook.sheet_index("Other"), Some(0));
    assert_eq!(workbook.sheet_index("Base"), Some(2));
    workbook
        .set_cell_value(2, a1("A1"), CellValue::Number(11.0))
        .expect("edit Base A1 before move");
    workbook.move_sheet(2, 0).expect("move Base to front");
    assert_eq!(workbook.sheet_index("Base"), Some(0));
    assert_eq!(workbook.sheet_index("Other"), Some(1));
    let report = workbook
        .recalculate_incremental()
        .expect("incremental after sheet move");
    assert_eq!(report.total_formulas, 2);
    assert_eq!(report.dirty, 2);
    assert_eq!(report.recalculated, 2);
    cached_number(&workbook, 0, "B1", 12.0);
    cached_number(&workbook, 1, "A1", 22.0);

    // Copying a sheet seeds its copied formula cells so their caches are
    // recomputed in the copy's own context.
    let copy_index = workbook.copy_sheet(0, None).expect("copy Base");
    assert_eq!(workbook.sheet_index("Base (2)"), Some(copy_index));
    let report = workbook
        .recalculate_incremental()
        .expect("incremental after sheet copy");
    assert_eq!(report.total_formulas, 3);
    assert_eq!(report.dirty, 1);
    assert_eq!(report.recalculated, 1);
    cached_number(&workbook, copy_index, "B1", 12.0);
    cached_number(&workbook, 0, "B1", 12.0);
    cached_number(&workbook, 2, "A1", 22.0);
    workbook
        .set_cell_value(copy_index, a1("A1"), CellValue::Number(20.0))
        .expect("edit copy A1");
    let report = workbook
        .recalculate_incremental()
        .expect("incremental after copy edit");
    assert_eq!(report.total_formulas, 3);
    assert_eq!(report.dirty, 1);
    assert_eq!(report.recalculated, 1);
    cached_number(&workbook, copy_index, "B1", 21.0);
    cached_number(&workbook, 2, "A1", 22.0);

    let mut full = workbook.clone();
    full.recalculate().expect("full structure recalc");
    assert_cells_equal(&workbook, &full, "structure incremental vs full");
    let bytes = workbook.to_bytes().expect("serialize structure edits");
    let mut reopened = Workbook::from_bytes(&bytes).expect("reopen structure edits");
    reopened.recalculate().expect("reopen structure recalc");
    assert_cells_equal(&workbook, &reopened, "structure incremental vs reopen");
}

#[test]
fn percent_text_coercion_and_concatenation_text_limit_return_value_errors() {
    let mut workbook = Workbook::with_sheet_name("Limits").expect("workbook");
    let long_percent = format!("1{}", "%".repeat(32_766));
    workbook
        .set_cell_value(0, a1("A1"), CellValue::Text(long_percent))
        .expect("A1");
    workbook
        .set_cell_value(0, a1("A2"), CellValue::Text("50%%".to_owned()))
        .expect("A2");
    workbook
        .set_cell_value(0, a1("A3"), CellValue::Text("50%".to_owned()))
        .expect("A3");
    let half = "x".repeat(16_384);
    workbook
        .set_cell_value(0, a1("A4"), CellValue::Text(half.clone()))
        .expect("A4");
    let smaller = "y".repeat(16_383);
    workbook
        .set_cell_value(0, a1("A5"), CellValue::Text(smaller.clone()))
        .expect("A5");
    let emoji = "😀".repeat(16_383);
    workbook
        .set_cell_value(0, a1("A6"), CellValue::Text(emoji.clone()))
        .expect("A6");

    let expected_smaller = CellValue::Text(smaller.repeat(2));
    let formulas = [
        ("B1", "=A1+1", CellValue::Error("#VALUE!".into())),
        ("B2", "=VALUE(A1)", CellValue::Error("#VALUE!".into())),
        ("B3", "=A2+1", CellValue::Error("#VALUE!".into())),
        ("B4", "=VALUE(A2)", CellValue::Error("#VALUE!".into())),
        ("B5", "=A3+1", CellValue::Number(1.5)),
        ("B6", "=VALUE(A3)", CellValue::Number(0.5)),
        ("C1", "=A4&A4", CellValue::Error("#VALUE!".into())),
        ("C2", "=CONCAT(A4,A4)", CellValue::Error("#VALUE!".into())),
        (
            "C3",
            "=CONCATENATE(A4,A4)",
            CellValue::Error("#VALUE!".into()),
        ),
        ("C4", "=A5&A5", expected_smaller.clone()),
        ("C5", "=CONCAT(A5,A5)", expected_smaller.clone()),
        ("C6", "=CONCATENATE(A5,A5)", expected_smaller),
        ("E1", "=A6&\"x\"", CellValue::Text(format!("{emoji}x"))),
        ("E2", "=A6&\"xx\"", CellValue::Error("#VALUE!".into())),
    ];
    for (address, formula, _) in &formulas {
        workbook
            .set_formula(0, a1(address), formula)
            .unwrap_or_else(|error| panic!("set formula {address}: {error}"));
    }
    // A doubling chain must fail once it crosses the limit instead of
    // allocating exponentially larger strings.
    workbook.set_formula(0, a1("D1"), "=A4").expect("D1");
    for row in 2..=30 {
        let formula = format!("=D{}&D{}", row - 1, row - 1);
        workbook
            .set_formula(0, a1(&format!("D{row}")), &formula)
            .unwrap_or_else(|error| panic!("set formula D{row}: {error}"));
    }
    let report = workbook.recalculate().expect("recalculate limits");
    assert_eq!(report.total_formulas, formulas.len() + 30);
    assert!(!report.has_cycles());
    for (address, _, expected) in &formulas {
        assert_eq!(
            cached(&workbook, 0, address),
            Some(expected.clone()),
            "{address}"
        );
    }
    assert_eq!(
        cached(&workbook, 0, "D1"),
        Some(CellValue::Text(half)),
        "D1"
    );
    for row in 2..=30 {
        cached_error(&workbook, 0, &format!("D{row}"), "#VALUE!");
    }
}

#[test]
fn implicit_intersection_follows_moved_callers() -> setjoin_spreadsheet::Result<()> {
    let mut book = Workbook::with_sheet_name("Answers")?;
    book.add_sheet("Source")?;
    for (address, value) in [
        ("A2", 2.),
        ("A3", 3.),
        ("A8", 10.),
        ("B8", 20.),
        ("C8", 30.),
    ] {
        book.set_cell_value(1, a1(address), CellValue::Number(value))?;
    }
    // Only the caller changes. The source range, formula and names stay put.
    book.set_formula(0, a1("B2"), "@Source!$A$2:$A$3")?;
    book.set_defined_name("At_0", "@Source!$A$2:$A$3")?;
    // The same named ranges can be collected once even though the value at
    // each caller is distinct. Re-expanding both sides would exceed the cap.
    for level in 1..=24 {
        let prev = format!("At_{}", level - 1);
        book.set_defined_name(&format!("At_{level}"), &format!("{prev}+{prev}"))?;
    }
    book.set_formula(0, a1("C2"), "At_24")?;
    book.set_formula(0, a1("C3"), "At_24")?;
    book.set_scoped_defined_name("Horizontal", "@Source!$A$8:$C$8", Some(0))?;
    book.set_formula(0, a1("B6"), "Horizontal")?;
    book.set_formula(0, a1("A1"), "5+6")?;
    book.recalculate()?;
    let factor = f64::from(1u32 << 24);
    cached_number(&book, 0, "B2", 2.);
    cached_number(&book, 0, "C2", 2. * factor);
    cached_number(&book, 0, "C3", 3. * factor);
    cached_number(&book, 0, "B6", 20.);

    let compare = |book: &mut Workbook| -> setjoin_spreadsheet::Result<()> {
        let mut full = book.clone();
        full.recalculate()?;
        assert!(!book.is_stale(0, a1("A1")));
        assert_eq!(book.recalculate_incremental()?.recalculated, 4);
        assert_cells_equal(book, &full, "incremental");
        let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
        reopened.recalculate()?;
        assert_cells_equal(book, &reopened, "reopened");
        Ok(())
    };
    book.insert_rows(0, 2, 1)?;
    assert!(book.is_stale(0, a1("B3")));
    assert!(book.is_stale(0, a1("C3")));
    compare(&mut book)?;
    cached_number(&book, 0, "B3", 3.);
    cached_number(&book, 0, "C3", 3. * factor);
    cached_error(&book, 0, "C4", "#VALUE!");
    book.delete_rows(0, 2, 1)?;
    compare(&mut book)?;
    cached_number(&book, 0, "B2", 2.);
    cached_number(&book, 0, "C3", 3. * factor);
    book.insert_columns(0, 2, 1)?;
    compare(&mut book)?;
    cached_number(&book, 0, "C6", 30.);
    book.delete_columns(0, 2, 1)?;
    compare(&mut book)?;
    cached_number(&book, 0, "B6", 20.);
    assert_eq!(book.recalculate_incremental()?.recalculated, 0);
    Ok(())
}

#[test]
fn exponential_defined_name_dags_finish_within_budget_for_eval_recalc_and_grid_edits() {
    let mut workbook = Workbook::with_sheet_name("Dag").expect("workbook");
    workbook.set_defined_name("DAG_0", "1").expect("DAG_0");
    for level in 1..=40 {
        let previous = format!("DAG_{}", level - 1);
        workbook
            .set_defined_name(&format!("DAG_{level}"), &format!("{previous}+{previous}"))
            .unwrap_or_else(|error| panic!("DAG_{level}: {error}"));
    }
    workbook.set_defined_name("WIDE_0", "1").expect("WIDE_0");
    for level in 1..=26 {
        let previous = format!("WIDE_{}", level - 1);
        let arguments = vec![previous.as_str(); 100].join(",");
        workbook
            .set_defined_name(&format!("WIDE_{level}"), &format!("SUM({arguments})"))
            .unwrap_or_else(|error| panic!("WIDE_{level}: {error}"));
    }
    workbook.set_formula(0, a1("B1"), "=DAG_40").expect("B1");
    workbook.set_formula(0, a1("B2"), "=WIDE_26").expect("B2");

    let mut expected_double = 1.0;
    for _ in 0..40 {
        expected_double += expected_double;
    }
    let mut expected_wide = 1.0;
    for _ in 0..26 {
        let mut next = 0.0;
        for _ in 0..100 {
            next += expected_wide;
        }
        expected_wide = next;
    }

    let started = Instant::now();
    assert_eq!(
        workbook
            .evaluate_cell(0, a1("B1"))
            .expect("evaluate DAG_40"),
        CellValue::Number(expected_double)
    );
    assert_eq!(
        workbook
            .evaluate_cell(0, a1("B2"))
            .expect("evaluate WIDE_26"),
        CellValue::Number(expected_wide)
    );
    let report = workbook.recalculate().expect("full DAG recalc");
    assert_eq!(report.total_formulas, 2);
    assert!(!report.has_cycles());
    cached_number(&workbook, 0, "B1", expected_double);
    cached_number(&workbook, 0, "B2", expected_wide);

    workbook
        .set_defined_name("DAG_0", "2")
        .expect("update DAG_0");
    let report = workbook
        .recalculate_incremental()
        .expect("incremental DAG recalc");
    assert_eq!(report.dirty, 1);
    assert_eq!(report.recalculated, 1);
    cached_number(&workbook, 0, "B1", expected_double * 2.0);

    workbook.insert_rows(0, 1, 1).expect("insert row");
    workbook.delete_rows(0, 1, 1).expect("delete row");
    workbook.insert_columns(0, 1, 1).expect("insert column");
    workbook.delete_columns(0, 1, 1).expect("delete column");
    workbook.recalculate().expect("recalc after grid edits");
    cached_number(&workbook, 0, "B1", expected_double * 2.0);
    cached_number(&workbook, 0, "B2", expected_wide);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "defined-name DAG work must finish within one second, took {:?}",
        started.elapsed()
    );
}

#[test]
fn sparse_copy_cells_handles_large_empty_ranges_without_dense_allocation() {
    let mut workbook = Workbook::with_sheet_name("Sparse").expect("workbook");
    workbook
        .set_cell_value(0, a1("A1"), CellValue::Number(1.0))
        .expect("A1");
    let first = setjoin_spreadsheet::CellAddr::new(1, 1).expect("first");
    let last = setjoin_spreadsheet::CellAddr::new(100_000, 1_000).expect("last");
    let started = Instant::now();
    workbook
        .copy_cells(0, first, last, 0, first)
        .expect("large sparse copy");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "large sparse copy must finish quickly, took {:?}",
        started.elapsed()
    );
    assert_eq!(
        workbook.cell(0, a1("A1")).map(|cell| cell.value.clone()),
        Some(CellValue::Number(1.0))
    );
    assert_eq!(workbook.sheets()[0].cell_count(), 1);
}

#[test]
fn unicode_defined_name_case_folding_updates_in_place() {
    let mut workbook = Workbook::with_sheet_name("UnicodeNames").expect("workbook");
    workbook
        .set_defined_name("Résumé", "1")
        .expect("set first spelling");
    workbook
        .set_defined_name("RÉSUMÉ", "2")
        .expect("update Unicode-folded spelling");
    let names = workbook.defined_names().expect("names");
    assert_eq!(names.len(), 1);
    assert_eq!(names[0].name, "Résumé");
    assert_eq!(names[0].formula, "2");
    assert_eq!(
        workbook.defined_name("résumé").expect("lookup"),
        Some("2".to_owned())
    );
    assert!(workbook
        .remove_defined_name("RÉSUMÉ")
        .expect("remove folded spelling"));
    assert!(workbook.defined_names().expect("after remove").is_empty());
}

#[test]
fn upper_and_lower_enforce_the_cell_text_limit() {
    let mut workbook = Workbook::with_sheet_name("CaseLimit").expect("workbook");
    workbook
        .set_cell_value(0, a1("A1"), CellValue::Text("ß".repeat(16_384)))
        .expect("A1");
    workbook
        .set_cell_value(0, a1("A2"), CellValue::Text("İ".repeat(16_384)))
        .expect("A2");
    workbook.set_formula(0, a1("B1"), "=UPPER(A1)").expect("B1");
    workbook.set_formula(0, a1("B2"), "=LOWER(A2)").expect("B2");
    workbook.recalculate().expect("case limit recalc");
    cached_error(&workbook, 0, "B1", "#VALUE!");
    cached_error(&workbook, 0, "B2", "#VALUE!");
}

#[test]
fn deep_distinct_defined_name_chain_reports_depth_exceeded_without_stack_overflow() {
    let mut workbook = Workbook::with_sheet_name("DeepNames").expect("workbook");
    for index in 0..399 {
        workbook
            .set_defined_name(&format!("N_{index}"), &format!("N_{}", index + 1))
            .unwrap_or_else(|error| panic!("N{index}: {error}"));
    }
    workbook.set_defined_name("N_399", "1").expect("N_399");

    // Grid edits expand every defined name even when there are no formulas.
    workbook.insert_rows(0, 1, 1).expect("name-only row insert");
    workbook.delete_rows(0, 1, 1).expect("name-only row delete");

    workbook.set_formula(0, a1("A1"), "=N_0").expect("A1");
    let error = workbook
        .evaluate_cell(0, a1("A1"))
        .expect_err("depth-truncated evaluation must fail closed");
    assert!(matches!(error, Error::LimitExceeded(_)), "{error:?}");
    let error = workbook
        .recalculate_incremental()
        .expect_err("incremental deep chain recalc must fail closed");
    assert!(matches!(error, Error::LimitExceeded(_)), "{error:?}");
    assert!(cached(&workbook, 0, "A1").is_none());

    workbook
        .set_formula(0, a1("A1"), "=N_0+1")
        .expect("A1 formula edit");
    let error = workbook
        .recalculate_incremental()
        .expect_err("incremental deep chain recalc after edit must fail closed");
    assert!(matches!(error, Error::LimitExceeded(_)), "{error:?}");
    assert!(cached(&workbook, 0, "A1").is_none());

    let error = workbook
        .recalculate()
        .expect_err("full deep chain recalc must fail closed");
    assert!(matches!(error, Error::LimitExceeded(_)), "{error:?}");
    assert!(cached(&workbook, 0, "A1").is_none());

    // A grid edit with formulas present rebuilds the graph and name seeds.
    workbook.insert_rows(0, 1, 1).expect("formula row insert");
    workbook.delete_rows(0, 1, 1).expect("formula row delete");
    let error = workbook
        .recalculate()
        .expect_err("recalc after grid edits must fail closed");
    assert!(matches!(error, Error::LimitExceeded(_)), "{error:?}");
    assert!(cached(&workbook, 0, "A1").is_none());
}

#[test]
fn cyclic_defined_name_blocks_formula_and_downstream_dependents() {
    let build = || {
        let mut workbook = Workbook::with_sheet_name("NamedCycleDownstream").expect("workbook");
        workbook
            .set_defined_name("Loop", "Loop+1")
            .expect("Loop name");
        workbook.set_formula(0, a1("A1"), "=Loop").expect("A1");
        workbook
            .set_formula(0, a1("B1"), "=IFERROR(A1,42)")
            .expect("B1");
        workbook
            .set_formula(0, a1("C1"), "=ISERROR(A1)")
            .expect("C1");
        workbook.set_formula(0, a1("D1"), "=COUNT(A1)").expect("D1");
        workbook
    };
    let expected_cycles = vec![
        CellLocation {
            sheet_index: 0,
            address: a1("A1"),
        },
        CellLocation {
            sheet_index: 0,
            address: a1("B1"),
        },
        CellLocation {
            sheet_index: 0,
            address: a1("C1"),
        },
        CellLocation {
            sheet_index: 0,
            address: a1("D1"),
        },
    ];
    let assert_blocked = |workbook: &Workbook, report: &setjoin_spreadsheet::RecalcReport| {
        assert!(report.has_cycles());
        assert_eq!(report.cycle_cells, expected_cycles);
        for address in ["A1", "B1", "C1", "D1"] {
            cached_error(workbook, 0, address, "#VALUE!");
        }
    };

    let mut full = build();
    let report = full.recalculate().expect("full named cycle recalc");
    assert_blocked(&full, &report);
    let mut incremental = build();
    let report = incremental
        .recalculate_incremental()
        .expect("incremental named cycle recalc");
    assert_blocked(&incremental, &report);
    assert_cells_equal(&full, &incremental, "named cycle full vs incremental");
}

#[test]
fn truncated_defined_names_are_not_masked_by_error_handling_functions() {
    let mut workbook = Workbook::with_sheet_name("TruncatedNames").expect("workbook");
    for index in 0..600 {
        workbook
            .set_defined_name(
                &format!("DeepName{index}"),
                &format!("DeepName{}", index + 1),
            )
            .unwrap_or_else(|error| panic!("DeepName{index}: {error}"));
    }
    workbook
        .set_defined_name("DeepName600", "1")
        .expect("DeepName600");
    let formulas = [
        ("A1", "=IFERROR(DeepName300,42)"),
        ("A2", "=ISERROR(DeepName300)"),
        ("A3", "=ISNA(DeepName300)"),
        ("A4", "=ISBLANK(DeepName300)"),
        ("A5", "=COUNTA(DeepName300)"),
    ];
    for (address, formula) in formulas {
        workbook
            .set_formula(0, a1(address), formula)
            .unwrap_or_else(|error| panic!("set formula {address}: {error}"));
    }
    let error = workbook
        .recalculate()
        .expect_err("truncated name recalc must fail closed");
    assert!(matches!(error, Error::LimitExceeded(_)), "{error:?}");
    for (address, _) in formulas {
        assert!(
            cached(&workbook, 0, address).is_none(),
            "{address} must not be cached after a truncated recalculation"
        );
        let error = workbook
            .evaluate_cell(0, a1(address))
            .expect_err("truncated evaluation must fail closed");
        assert!(matches!(error, Error::LimitExceeded(_)), "{error:?}");
    }
}

#[test]
fn deep_caller_expansion_does_not_poison_shallow_defined_name() {
    for (deep, shallow) in [("A1", "A2"), ("Z2", "A1")] {
        let mut workbook = Workbook::with_sheet_name("DepthCachePoison").expect("workbook");
        workbook
            .set_cell_value(0, a1("B1"), CellValue::Number(10.0))
            .expect("B1");
        workbook.set_defined_name("MyName", "B1+1").expect("MyName");
        workbook
            .set_defined_name("DeepName", "MyName")
            .expect("DeepName");
        let deep_formula = format!("={}DeepName", "-".repeat(254));
        workbook
            .set_formula(0, a1(deep), &deep_formula)
            .expect("deep formula");
        workbook
            .set_formula(0, a1(shallow), "=MyName")
            .expect("shallow formula");

        let error = workbook
            .recalculate()
            .expect_err("combined formula and name depth must fail closed");
        assert!(matches!(error, Error::LimitExceeded(_)), "{error:?}");
        assert!(cached(&workbook, 0, deep).is_none());
        assert!(cached(&workbook, 0, shallow).is_none());

        // Removing the deep formula must recover the shallow name without a
        // stale or poisoned cache from the failed run.
        workbook.clear_cell(0, a1(deep)).expect("clear deep cell");
        let report = workbook.recalculate().expect("recalc after deep removal");
        assert!(!report.has_cycles());
        cached_number(&workbook, 0, shallow, 11.0);

        // The B1 -> shallow dependency edge must survive the deep expansion.
        workbook
            .set_cell_value(0, a1("B1"), CellValue::Number(20.0))
            .expect("update B1");
        let report = workbook
            .recalculate_incremental()
            .expect("incremental recalc");
        assert!(!report.has_cycles());
        cached_number(&workbook, 0, shallow, 21.0);
        assert_eq!(
            workbook
                .evaluate_cell(0, a1(shallow))
                .expect("evaluate shallow"),
            CellValue::Number(21.0)
        );
    }
}

#[test]
fn cyclic_dag_names_memoize_linearly_and_report_cycles() {
    let build = || {
        let mut workbook = Workbook::with_sheet_name("CyclicDagNames").expect("workbook");
        workbook.set_defined_name("Loop", "Loop").expect("Loop");
        for level in 0..=25 {
            let formula = if level == 0 {
                "Loop".to_owned()
            } else {
                let previous = format!("DAG_{}", level - 1);
                format!("{previous}+{previous}")
            };
            workbook
                .set_defined_name(&format!("DAG_{level}"), &formula)
                .unwrap_or_else(|error| panic!("DAG_{level}: {error}"));
        }
        workbook.set_formula(0, a1("A1"), "=Loop").expect("A1");
        workbook.set_formula(0, a1("B1"), "=DAG_25").expect("B1");
        workbook
    };
    let expected_cycles = vec![
        CellLocation {
            sheet_index: 0,
            address: a1("A1"),
        },
        CellLocation {
            sheet_index: 0,
            address: a1("B1"),
        },
    ];
    let started = Instant::now();

    let mut workbook = build();
    let report = workbook.recalculate().expect("full cyclic DAG recalc");
    assert_eq!(report.cycle_cells, expected_cycles);
    cached_error(&workbook, 0, "A1", "#VALUE!");
    cached_error(&workbook, 0, "B1", "#VALUE!");

    let mut incremental = build();
    let report = incremental
        .recalculate_incremental()
        .expect("incremental cyclic DAG recalc");
    assert_eq!(report.cycle_cells, expected_cycles);
    cached_error(&incremental, 0, "A1", "#VALUE!");
    cached_error(&incremental, 0, "B1", "#VALUE!");
    assert_cells_equal(&workbook, &incremental, "cyclic DAG full vs incremental");

    let mut edited = build();
    edited.insert_rows(0, 1, 1).expect("insert row");
    edited.delete_rows(0, 1, 1).expect("delete row");
    let report = edited.recalculate().expect("recalc after grid edits");
    assert_eq!(report.cycle_cells, expected_cycles);
    cached_error(&edited, 0, "A1", "#VALUE!");
    cached_error(&edited, 0, "B1", "#VALUE!");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "cyclic DAG names must resolve linearly, took {:?}",
        started.elapsed()
    );
}

#[test]
fn cyclic_sum_dag_names_short_circuit_without_exponential_work() {
    let mut workbook = Workbook::with_sheet_name("CyclicSumDag").expect("workbook");
    workbook.set_defined_name("N_0", "N_0").expect("N_0");
    for level in 1..=25 {
        let previous = format!("N_{}", level - 1);
        workbook
            .set_defined_name(
                &format!("N_{level}"),
                &format!("SUM({previous},{previous})"),
            )
            .unwrap_or_else(|error| panic!("N_{level}: {error}"));
    }
    workbook.set_formula(0, a1("A1"), "=N_25").expect("A1");
    let started = Instant::now();
    let report = workbook.recalculate().expect("full cyclic SUM DAG recalc");
    assert_eq!(report.total_formulas, 1);
    assert_eq!(report.recalculated, 1);
    assert!(report.has_cycles());
    assert_eq!(
        report.cycle_cells,
        vec![CellLocation {
            sheet_index: 0,
            address: a1("A1"),
        }]
    );
    cached_error(&workbook, 0, "A1", "#VALUE!");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "cyclic SUM DAG names must short-circuit linearly, took {:?}",
        started.elapsed()
    );
}

#[test]
fn wide_sum_range_arguments_are_bounded_by_materialized_value_cap() {
    let mut workbook = Workbook::with_sheet_name("WideRangeCap").expect("workbook");
    for row in 1..=100u32 {
        for column in 1..=10u32 {
            let address = format!("{}{}", (b'A' + (column - 1) as u8) as char, row);
            workbook
                .set_cell_value(0, a1(&address), CellValue::Number(1.0))
                .expect("set cell");
        }
    }
    let arguments = vec!["A1:J100"; 1001].join(",");
    workbook
        .set_formula(0, a1("A101"), &format!("=SUM({arguments})"))
        .expect("wide formula");
    let started = Instant::now();
    let error = workbook
        .recalculate()
        .expect_err("wide SUM recalc must fail closed");
    assert!(matches!(error, Error::LimitExceeded(_)), "{error:?}");
    assert!(cached(&workbook, 0, "A101").is_none());
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "wide SUM must fail closed quickly, took {:?}",
        started.elapsed()
    );
}

#[test]
fn budget_exhausted_cell_fails_closed_without_poisoning_siblings() {
    let build = || {
        let mut workbook = Workbook::with_sheet_name("PerCellBudget").expect("workbook");
        workbook
            .set_cell_value(0, a1("Z1"), CellValue::Text("x".repeat(30_000)))
            .expect("Z1");
        let heavy = format!("{}Z1{}", "UPPER(".repeat(100), ")".repeat(100));
        workbook.set_formula(0, a1("A1"), &heavy).expect("A1");
        workbook.set_formula(0, a1("A2"), "=1+1").expect("A2");
        workbook
    };

    let mut workbook = build();
    let error = workbook
        .recalculate()
        .expect_err("one heavy cell must fail recalculation closed");
    assert!(matches!(error, Error::LimitExceeded(_)), "{error:?}");
    assert!(cached(&workbook, 0, "A1").is_none());
    assert!(cached(&workbook, 0, "A2").is_none());

    workbook.clear_cell(0, a1("A1")).expect("clear A1");
    let report = workbook
        .recalculate_incremental()
        .expect("incremental recalc after deleting the heavy cell");
    assert_eq!(report.total_formulas, 1);
    cached_number(&workbook, 0, "A2", 2.0);

    let mut full = build();
    full.recalculate()
        .expect_err("full recalc with the heavy cell must fail closed");
    let mut incremental = build();
    incremental
        .recalculate_incremental()
        .expect_err("incremental recalc with the heavy cell must fail closed");
    for failed in [&full, &incremental] {
        assert!(cached(failed, 0, "A1").is_none());
        assert!(cached(failed, 0, "A2").is_none());
    }
}

#[test]
fn defined_name_cache_byte_exhaustion_fails_recalculation_closed() {
    let mut workbook = Workbook::with_sheet_name("NameCacheFailClosed").expect("workbook");
    let text = "中".repeat(30_000);
    for row in 1..=12u32 {
        workbook
            .set_cell_value(0, a1(&format!("A{row}")), CellValue::Text(text.clone()))
            .expect("set text cell");
    }
    workbook
        .set_defined_name("HeavyBase", "A1:A12")
        .expect("heavy base name");
    for level in 1..=8 {
        let previous = if level == 1 {
            "HeavyBase".to_owned()
        } else {
            format!("HeavyAlias{}", level - 1)
        };
        workbook
            .set_defined_name(&format!("HeavyAlias{level}"), &previous)
            .unwrap_or_else(|error| panic!("HeavyAlias{level}: {error}"));
    }
    workbook
        .set_formula(0, a1("B1"), "=IFERROR(SUM(HeavyAlias8),42)")
        .expect("B1");
    workbook
        .set_formula(0, a1("B2"), "=IFERROR(B1,42)")
        .expect("B2");
    workbook.set_formula(0, a1("B3"), "=1+1").expect("B3");

    let error = workbook
        .recalculate()
        .expect_err("name cache byte exhaustion must fail recalculation closed");
    match &error {
        Error::LimitExceeded(message) => {
            assert!(message.contains("cache byte"), "{message}");
        }
        other => panic!("expected LimitExceeded, got {other:?}"),
    }
    for address in ["B1", "B2", "B3"] {
        assert!(
            cached(&workbook, 0, address).is_none(),
            "{address} must not be cached after cache-byte truncation"
        );
    }
    let error = workbook
        .evaluate_cell(0, a1("B2"))
        .expect_err("cross-cell IFERROR must not mask cache-byte truncation");
    assert!(matches!(error, Error::LimitExceeded(_)), "{error:?}");
}

#[test]
fn combined_formula_and_defined_name_depth_fails_recalculation_closed() {
    let mut workbook = Workbook::with_sheet_name("CombinedDepthFailClosed").expect("workbook");
    let nested = format!("{}1", "-".repeat(150));
    workbook
        .set_defined_name("DeepName", &nested)
        .expect("DeepName");
    let deep_formula = format!("={}DeepName", "-".repeat(150));
    workbook
        .set_formula(0, a1("A1"), &deep_formula)
        .expect("A1");
    workbook
        .set_formula(0, a1("A2"), "=IFERROR(A1,42)")
        .expect("A2");
    workbook
        .set_formula(0, a1("A3"), "=IFERROR(DeepName,42)")
        .expect("A3");

    let error = workbook
        .recalculate()
        .expect_err("combined formula and name depth must fail recalculation closed");
    match &error {
        Error::LimitExceeded(message) => assert!(message.contains("depth"), "{message}"),
        other => panic!("expected LimitExceeded, got {other:?}"),
    }
    for address in ["A1", "A2", "A3"] {
        assert!(
            cached(&workbook, 0, address).is_none(),
            "{address} must not be cached after depth truncation"
        );
    }
    let error = workbook
        .evaluate_cell(0, a1("A2"))
        .expect_err("cross-cell IFERROR must not mask depth truncation");
    assert!(matches!(error, Error::LimitExceeded(_)), "{error:?}");
}

#[test]
fn self_referencing_formula_with_over_depth_name_fails_closed_atomically() {
    let mut workbook = Workbook::with_sheet_name("OverDepthCycle").expect("workbook");
    workbook
        .set_cell_value(0, a1("B1"), CellValue::Number(1.0))
        .expect("B1");
    let nested = format!("{}1", "-".repeat(150));
    workbook
        .set_defined_name("DeepName", &nested)
        .expect("DeepName");
    workbook.set_formula(0, a1("A2"), "=B1+1").expect("A2");
    workbook.recalculate().expect("baseline recalc");
    cached_number(&workbook, 0, "A2", 2.0);

    let self_cycle = format!("=A1+{}DeepName", "-".repeat(150));
    workbook.set_formula(0, a1("A1"), &self_cycle).expect("A1");
    let before = workbook.to_bytes().expect("serialize before failed cycle");
    let error = workbook
        .recalculate_incremental()
        .expect_err("cycle-blocked over-depth formula must fail closed");
    match &error {
        Error::LimitExceeded(message) => assert!(message.contains("depth"), "{message}"),
        other => panic!("expected LimitExceeded, got {other:?}"),
    }
    assert_eq!(
        workbook
            .to_bytes()
            .expect("serialize after failed incremental cycle"),
        before,
        "failed incremental recalculation must not mutate workbook state"
    );
    assert_eq!(
        cached(&workbook, 0, "A2"),
        Some(CellValue::Number(2.0)),
        "existing cache must survive the failed recalculation"
    );
    assert!(
        cached(&workbook, 0, "A1").is_none(),
        "cycle-blocked over-depth formula must not commit #VALUE!"
    );

    let error = workbook
        .recalculate()
        .expect_err("full cycle-blocked over-depth recalculation must fail closed");
    assert!(matches!(error, Error::LimitExceeded(_)), "{error:?}");
    assert_eq!(
        cached(&workbook, 0, "A2"),
        Some(CellValue::Number(2.0)),
        "existing cache must survive the failed full recalculation"
    );
    assert!(
        cached(&workbook, 0, "A1").is_none(),
        "cycle-blocked over-depth formula must not commit #VALUE! on full recalc"
    );
}

#[test]
fn malformed_arity_cycle_calls_propagate_cycle_errors() {
    let mut workbook = Workbook::with_sheet_name("MalformedArityCycle").expect("workbook");
    workbook.set_formula(0, a1("A1"), "=B1+1").expect("A1");
    workbook
        .set_formula(0, a1("B1"), "=IFERROR(ISERROR(A1,1),10)")
        .expect("B1");

    let report = workbook.recalculate().expect("cycle recalc");
    assert!(report.has_cycles());
    assert_eq!(
        report.cycle_cells,
        vec![
            CellLocation {
                sheet_index: 0,
                address: a1("A1"),
            },
            CellLocation {
                sheet_index: 0,
                address: a1("B1"),
            },
        ]
    );
    cached_error(&workbook, 0, "A1", "#VALUE!");
    cached_error(&workbook, 0, "B1", "#VALUE!");
}

fn build_defined_name_ring(sheet_name: &str, length: usize) -> Workbook {
    let mut workbook = Workbook::with_sheet_name(sheet_name).expect("workbook");
    for index in 1..=length {
        let next = if index == length { 1 } else { index + 1 };
        workbook
            .set_defined_name(&format!("Name_{index:03}"), &format!("Name_{next:03}"))
            .unwrap_or_else(|error| panic!("Name_{index:03}: {error}"));
    }
    workbook
}

#[test]
fn cyclic_defined_name_ring_cache_is_order_independent() {
    let build = |first: &str, second: &str| {
        let mut workbook = build_defined_name_ring("NameRing", 129);
        workbook
            .set_formula(0, a1("A1"), &format!("={first}"))
            .expect("A1");
        workbook
            .set_formula(0, a1("A2"), &format!("={second}"))
            .expect("A2");
        workbook
    };
    let expected_cycles = vec![
        CellLocation {
            sheet_index: 0,
            address: a1("A1"),
        },
        CellLocation {
            sheet_index: 0,
            address: a1("A2"),
        },
    ];

    let mut ordering_a = build("Name_001", "Name_002");
    let report_a = ordering_a.recalculate().expect("ordering A recalc");
    let mut ordering_b = build("Name_002", "Name_001");
    let report_b = ordering_b.recalculate().expect("ordering B recalc");

    for (workbook, report) in [(&ordering_a, &report_a), (&ordering_b, &report_b)] {
        assert!(report.has_cycles());
        assert_eq!(report.cycle_cells, expected_cycles);
        for address in ["A1", "A2"] {
            cached_error(workbook, 0, address, "#VALUE!");
        }
    }
    assert_eq!(report_a.cycle_cells, report_b.cycle_cells);
}

#[test]
fn over_depth_defined_name_ring_fails_closed_in_both_orderings() {
    for (first, second) in [("Name_001", "Name_002"), ("Name_002", "Name_001")] {
        let build = || {
            let mut workbook = build_defined_name_ring("DeepNameRing", 260);
            workbook
                .set_formula(0, a1("A1"), &format!("={first}"))
                .expect("A1");
            workbook
                .set_formula(0, a1("A2"), &format!("={second}"))
                .expect("A2");
            workbook
        };

        let mut full = build();
        let error = full
            .recalculate()
            .expect_err("over-depth name ring full recalc must fail closed");
        assert!(matches!(error, Error::LimitExceeded(_)), "{error:?}");
        let mut incremental = build();
        let error = incremental
            .recalculate_incremental()
            .expect_err("over-depth name ring incremental recalc must fail closed");
        assert!(matches!(error, Error::LimitExceeded(_)), "{error:?}");
        for workbook in [&full, &incremental] {
            for address in ["A1", "A2"] {
                assert!(cached(workbook, 0, address).is_none());
            }
        }
    }
}

fn build_diamond_cycle_names(sheet_name: &str, levels: usize) -> Workbook {
    let mut workbook = Workbook::with_sheet_name(sheet_name).expect("workbook");
    for index in 0..levels {
        workbook
            .set_defined_name(
                &format!("N_{index}"),
                &format!("N_{}+N_{}", index + 1, index + 1),
            )
            .unwrap_or_else(|error| panic!("N_{index}: {error}"));
    }
    workbook
        .set_defined_name(&format!("N_{levels}"), "N_0")
        .unwrap_or_else(|error| panic!("N_{levels}: {error}"));
    workbook
}

#[test]
fn cyclic_defined_name_diamond_is_order_independent() {
    let expected_single = vec![CellLocation {
        sheet_index: 0,
        address: a1("A1"),
    }];
    let expected_pair = vec![
        CellLocation {
            sheet_index: 0,
            address: a1("A1"),
        },
        CellLocation {
            sheet_index: 0,
            address: a1("A2"),
        },
    ];

    let mut forward = build_diamond_cycle_names("DiamondCycle", 18);
    forward
        .set_formula(0, a1("A1"), "=N_18+N_0")
        .expect("A1 forward");
    let forward_report = forward.recalculate().expect("forward recalc");

    let mut reversed = build_diamond_cycle_names("DiamondCycle", 18);
    reversed
        .set_formula(0, a1("A1"), "=N_0+N_18")
        .expect("A1 reversed");
    let reversed_report = reversed.recalculate().expect("reversed recalc");

    for (workbook, report) in [(&forward, &forward_report), (&reversed, &reversed_report)] {
        assert!(report.has_cycles());
        assert_eq!(report.cycle_cells, expected_single);
        cached_error(workbook, 0, "A1", "#VALUE!");
    }
    assert_eq!(forward_report.cycle_cells, reversed_report.cycle_cells);

    let mut pair_a = build_diamond_cycle_names("DiamondCyclePair", 18);
    pair_a.set_formula(0, a1("A1"), "=N_18+N_0").expect("A1");
    pair_a.set_formula(0, a1("A2"), "=N_0+N_18").expect("A2");
    let pair_a_report = pair_a.recalculate().expect("pair A recalc");

    let mut pair_b = build_diamond_cycle_names("DiamondCyclePair", 18);
    pair_b.set_formula(0, a1("A1"), "=N_0+N_18").expect("A1");
    pair_b.set_formula(0, a1("A2"), "=N_18+N_0").expect("A2");
    let pair_b_report = pair_b.recalculate().expect("pair B recalc");

    for (workbook, report) in [(&pair_a, &pair_a_report), (&pair_b, &pair_b_report)] {
        assert!(report.has_cycles());
        assert_eq!(report.cycle_cells, expected_pair);
        cached_error(workbook, 0, "A1", "#VALUE!");
        cached_error(workbook, 0, "A2", "#VALUE!");
    }
    assert_eq!(pair_a_report.cycle_cells, pair_b_report.cycle_cells);
}

#[test]
fn local_tainted_name_cache_respects_sibling_stack_overlap() {
    let build = |entry_formula: &str| {
        let mut workbook = Workbook::with_sheet_name("SiblingTaint").expect("workbook");
        workbook
            .set_defined_name("Root", entry_formula)
            .expect("Root");
        workbook.set_defined_name("Left", "Mid").expect("Left");
        workbook.set_defined_name("Right", "Mid+B1").expect("Right");
        workbook
            .set_defined_name("Mid", "Bridge+Root")
            .expect("Mid");
        workbook
            .set_defined_name("Bridge", "Right+C1")
            .expect("Bridge");
        workbook.set_formula(0, a1("A1"), "=Root").expect("A1");
        workbook
            .set_cell_value(0, a1("B1"), CellValue::Number(1.0))
            .expect("B1");
        workbook
            .set_cell_value(0, a1("C1"), CellValue::Number(2.0))
            .expect("C1");
        workbook
    };

    let expected = vec![CellLocation {
        sheet_index: 0,
        address: a1("A1"),
    }];
    let mut left_first = build("Left+Right");
    let left_report = left_first.recalculate().expect("left first recalc");
    let mut right_first = build("Right+Left");
    let right_report = right_first.recalculate().expect("right first recalc");

    for (workbook, report) in [(&left_first, &left_report), (&right_first, &right_report)] {
        assert!(report.has_cycles());
        assert_eq!(report.cycle_cells, expected);
        cached_error(workbook, 0, "A1", "#VALUE!");
    }
}
