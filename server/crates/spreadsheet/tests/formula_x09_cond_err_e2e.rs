//! X09 (#1084) branch selection and error recovery across edits and XLSX saves.

mod support;

use setjoin_spreadsheet::{CalcMode, CellValue, Result, Workbook};
use support::a1;
use CellValue::{Boolean, Error, Number, Text};

fn assert_cached(book: &Workbook, address: &str, expected: CellValue) {
    let cell = book.cell(0, a1(address)).expect(address);
    assert_eq!(cell.cached, Some(expected), "{address} {:?}", cell.formula);
}

#[test]
fn manual_reopen_replaces_a_stale_ifs_miss_with_the_selected_error() -> Result<()> {
    let mut book = Workbook::new();
    book.set_calc_mode(CalcMode::Manual)?;
    book.set_cell_value(0, a1("A1"), Number(0.0))?;
    let formulas = [
        ("B1", "_xlfn.IFS(A1=1,1/0,A1=2,12,A1=2,#REF!)"),
        ("C1", r#"_xlfn.IFNA(B1,"missing")"#),
        ("D1", r#"IFERROR(C1,"failed")"#),
    ];
    for (address, formula) in formulas {
        book.set_formula(0, a1(address), formula)?;
    }
    assert_eq!(book.recalculate()?.recalculated, formulas.len());
    book.set_cell_value(0, a1("A1"), Number(1.0))?;

    // Manual save keeps the old display values alongside the new input.
    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    assert_eq!(reopened.calc_mode(), CalcMode::Manual);
    for (address, formula) in formulas {
        let cell = reopened.cell(0, a1(address)).expect(address);
        assert_eq!(cell.formula.as_deref(), Some(formula), "{address}");
        assert!(reopened.is_stale(0, a1(address)), "{address}");
    }
    assert_cached(&reopened, "B1", Error("#N/A".into()));
    assert_cached(&reopened, "C1", Text("missing".into()));
    assert_eq!(reopened.evaluate_cell(0, a1("D1"))?, Text("failed".into()));
    assert_cached(&reopened, "D1", Text("missing".into()));

    let report = reopened.recalculate_incremental()?;
    assert!(!report.has_cycles());
    assert_eq!(report.recalculated, formulas.len());
    assert_cached(&reopened, "B1", Error("#DIV/0!".into()));
    assert_cached(&reopened, "C1", Error("#DIV/0!".into()));
    assert_cached(&reopened, "D1", Text("failed".into()));

    // Both remaining tests match. Only the first result should reach the handlers.
    reopened.set_cell_value(0, a1("A1"), Number(2.0))?;
    assert_eq!(reopened.recalculate_incremental()?.dirty, formulas.len());
    for (address, _) in formulas {
        assert_cached(&reopened, address, Number(12.0));
        assert!(!reopened.is_stale(0, a1(address)), "{address}");
    }
    Ok(())
}

#[test]
fn switch_distinguishes_omitted_empty_and_text_if_results_after_reopen() -> Result<()> {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), Boolean(false))?;
    let cases = [
        ("B1", "IF(A1,1)", Boolean(false), "C1", "logical"),
        ("B2", "IF(A1,1,)", Number(0.0), "C2", "numeric"),
        ("B3", r#"IF(A1,1,"0")"#, Text("0".into()), "C3", "text"),
    ];
    for (address, formula, _, target, _) in &cases {
        book.set_formula(0, a1(address), formula)?;
        let dispatch = format!(
            r#"IFNA(_xlfn.SWITCH({address},0,"numeric",FALSE,"logical","0","text"),"miss")"#
        );
        book.set_formula(0, a1(target), &dispatch)?;
    }
    assert_eq!(book.recalculate()?.recalculated, 6);
    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    for (address, formula, expected, target, label) in &cases {
        let cell = reopened.cell(0, a1(address)).expect(address);
        assert_eq!(cell.formula.as_deref(), Some(*formula));
        assert_cached(&reopened, address, expected.clone());
        assert_cached(&reopened, target, Text((*label).into()));
    }

    reopened.set_cell_value(0, a1("A1"), Boolean(true))?;
    assert_eq!(reopened.recalculate_incremental()?.recalculated, 6);
    for (address, _, _, target, _) in cases {
        assert_cached(&reopened, address, Number(1.0));
        assert_cached(&reopened, target, Text("miss".into()));
    }
    Ok(())
}

#[test]
fn selected_range_fallback_yields_a_scalar_error_and_recovers_on_edit() -> Result<()> {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A2"), Number(11.0))?;
    book.set_cell_value(0, a1("A3"), Number(22.0))?;
    book.set_formula(0, a1("B1"), "IFNA(A1,A2:A3)")?;
    book.set_formula(0, a1("C1"), "IFERROR(A1,A2:A3)")?;
    book.set_formula(0, a1("D1"), "IFERROR(B1,42)")?;

    let invalid = Error("#VALUE!".into());
    let div_zero = Error("#DIV/0!".into());
    for (input, ifna, iferror, outer) in [
        (Number(5.0), Number(5.0), Number(5.0), 5.0),
        (div_zero.clone(), div_zero, invalid.clone(), 42.0),
        (Error("#N/A".into()), invalid.clone(), invalid, 42.0),
        (Number(7.0), Number(7.0), Number(7.0), 7.0),
    ] {
        book.set_cell_value(0, a1("A1"), input)?;
        let report = book.recalculate_incremental()?;
        assert!(!report.has_cycles());
        assert_eq!(report.recalculated, 3);
        assert_cached(&book, "B1", ifna);
        assert_cached(&book, "C1", iferror);
        assert_cached(&book, "D1", Number(outer));
        assert!(book.spill_ranges(0).is_empty());
        for address in ["B1", "C1"] {
            assert!(book.spill_diagnostic(0, a1(address)).is_none());
        }
    }
    Ok(())
}
