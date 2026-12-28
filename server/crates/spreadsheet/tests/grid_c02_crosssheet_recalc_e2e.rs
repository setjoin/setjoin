//! C02 (#1028) cross-sheet dependency selection, cache publication and recovery.

mod support;

use setjoin_spreadsheet::{CalcMode, CellLocation, CellValue, RecalcReport, Result, Workbook};
use support::a1;

const REPORT: usize = 0;
const CALC: usize = 1;
const EAST: usize = 2;
const WEST: usize = 3;
const SUBTOTAL: &str = "SUM('East''s Sales'!$A$1:$A$3)";

fn location(sheet_index: usize, address: &str) -> CellLocation {
    CellLocation {
        sheet_index,
        address: a1(address),
    }
}

fn assert_cached(book: &Workbook, cell: CellLocation, expected: CellValue) {
    assert_eq!(
        book.cell(cell.sheet_index, cell.address)
            .and_then(|c| c.cached.as_ref()),
        Some(&expected),
        "cache at {cell:?}"
    );
}

fn assert_numbers(book: &Workbook, branches: [f64; 3], total: f64) {
    for (address, value) in ["B1", "B2", "B3"].into_iter().zip(branches) {
        assert_cached(book, location(CALC, address), CellValue::Number(value));
    }
    assert_cached(book, location(REPORT, "A1"), CellValue::Number(total));
    assert_cached(book, location(REPORT, "A2"), CellValue::Number(total * 2.0));
}

fn assert_run(report: RecalcReport, expected: usize) {
    assert_eq!(report.total_formulas, 5);
    assert_eq!(report.dirty, expected);
    assert_eq!(report.recalculated, expected);
    assert!(!report.has_cycles(), "{:?}", report.cycle_cells);
}

fn sales_book() -> Result<Workbook> {
    // Consumers precede their inputs in workbook order.
    let mut book = Workbook::with_sheet_name("Report")?;
    assert_eq!(book.add_sheet("Calc")?, CALC);
    assert_eq!(book.add_sheet("East's Sales")?, EAST);
    assert_eq!(book.add_sheet("West")?, WEST);
    for (address, value) in [("A1", 2.0), ("A2", 3.0), ("A3", 5.0)] {
        book.set_cell_value(EAST, a1(address), CellValue::Number(value))?;
    }
    book.set_cell_value(WEST, a1("A2"), CellValue::Number(4.0))?;
    book.set_defined_name("Bonus", "West!$A$2")?;
    book.set_formula(CALC, a1("B1"), SUBTOTAL)?;
    book.set_formula(CALC, a1("B2"), "'East''s Sales'!A2*2")?;
    book.set_formula(CALC, a1("B3"), "Bonus*3")?;
    book.set_formula(REPORT, a1("A1"), "SUM(Calc!B1:B3)")?;
    book.set_formula(REPORT, a1("A2"), "A1*2")?;
    assert_run(book.recalculate()?, 5);
    assert_numbers(&book, [10.0, 6.0, 12.0], 28.0);
    Ok(book)
}

#[test]
fn overlapping_cross_sheet_paths_recalculate_each_consumer_once() -> Result<()> {
    let mut book = sales_book()?;
    book.set_cell_value(EAST, a1("A2"), CellValue::Number(9.0))?;
    // The same address on West feeds B3, which must stay clean and contribute to A1.
    assert_eq!(
        book.dirty_cells()?,
        [
            location(CALC, "B1"),
            location(CALC, "B2"),
            location(REPORT, "A1"),
            location(REPORT, "A2"),
        ]
        .into()
    );
    let mut full = book.clone();
    assert_run(book.recalculate_incremental()?, 4);
    assert_numbers(&book, [16.0, 18.0, 12.0], 46.0);
    assert!(book.dirty_cells()?.is_empty());
    assert_run(book.recalculate_incremental()?, 0);

    assert_run(full.recalculate()?, 5);
    let reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    for (index, sheet) in full.sheets().iter().enumerate() {
        for (address, expected) in sheet.cells() {
            assert_eq!(book.cell(index, address), Some(expected));
            assert_eq!(reopened.cell(index, address), Some(expected));
        }
    }
    Ok(())
}

#[test]
fn rebinding_a_name_removes_the_old_sheet_dependency() -> Result<()> {
    let mut book = sales_book()?;
    book.set_cell_value(EAST, a1("A4"), CellValue::Number(6.0))?;
    assert_run(book.recalculate_incremental()?, 0);

    book.set_defined_name("BONUS", "'East''s Sales'!$A$4")?;
    assert_run(book.recalculate_incremental()?, 3);
    assert_numbers(&book, [10.0, 6.0, 18.0], 34.0);

    book.set_cell_value(WEST, a1("A2"), CellValue::Number(99.0))?;
    assert_run(book.recalculate_incremental()?, 0);
    assert_numbers(&book, [10.0, 6.0, 18.0], 34.0);
    book.set_cell_value(EAST, a1("A4"), CellValue::Number(8.0))?;
    assert_run(book.recalculate_incremental()?, 3);
    assert_numbers(&book, [10.0, 6.0, 24.0], 40.0);
    Ok(())
}

#[test]
fn first_incremental_run_replaces_stale_xlsx_caches_then_selects_by_sheet() -> Result<()> {
    let mut book = sales_book()?;
    book.set_calc_mode(CalcMode::Manual)?;
    book.set_cell_value(EAST, a1("A1"), CellValue::Number(12.0))?;
    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    assert_numbers(&reopened, [10.0, 6.0, 12.0], 28.0);
    assert_eq!(
        reopened.evaluate_cell(REPORT, a1("A2"))?,
        CellValue::Number(76.0)
    );
    assert_cached(&reopened, location(REPORT, "A2"), CellValue::Number(56.0));
    assert_run(reopened.recalculate_incremental()?, 5);
    assert_numbers(&reopened, [20.0, 6.0, 12.0], 38.0);

    reopened.set_cell_value(WEST, a1("A2"), CellValue::Number(5.0))?;
    assert_run(reopened.recalculate_incremental()?, 3);
    assert_numbers(&reopened, [20.0, 6.0, 15.0], 41.0);

    reopened.clear_cell(EAST, a1("A3"))?;
    assert_run(reopened.recalculate_incremental()?, 3);
    assert_numbers(&reopened, [15.0, 6.0, 15.0], 36.0);
    Ok(())
}

#[test]
fn cross_sheet_cycle_and_downstream_error_recover_after_formula_repair() -> Result<()> {
    let mut book = sales_book()?;
    book.set_formula(CALC, a1("B1"), "Report!A1")?;
    let report = book.recalculate_incremental()?;
    let affected = [
        location(REPORT, "A1"),
        location(REPORT, "A2"),
        location(CALC, "B1"),
    ];
    assert_eq!(report.cycle_cells, affected);
    assert_eq!(report.dirty, 3);
    assert_eq!(report.recalculated, 3);
    for cell in affected {
        assert_cached(&book, cell, CellValue::Error("#VALUE!".into()));
    }
    assert_cached(&book, location(CALC, "B2"), CellValue::Number(6.0));
    assert_cached(&book, location(CALC, "B3"), CellValue::Number(12.0));

    book.set_formula(CALC, a1("B1"), SUBTOTAL)?;
    assert_run(book.recalculate_incremental()?, 3);
    assert_numbers(&book, [10.0, 6.0, 12.0], 28.0);
    Ok(())
}
