//! X25 (#1099) information functions across workbook edits and XLSX round trips.

mod support;

use setjoin_spreadsheet::{CalcMode, CellAddr, CellValue, Result, Workbook};
use support::a1;
use CellValue::{Boolean, Error, Number, Text};

fn check(book: &Workbook, sheet: usize, addr: &str, expected: CellValue) {
    assert_eq!(
        book.effective_value(sheet, a1(addr)),
        Some(&expected),
        "sheet {sheet}, cell {addr}"
    );
}

#[test]
fn error_codes_and_predicates_spill_in_source_order_after_reopen() -> Result<()> {
    let mut book = Workbook::new();
    let errors = [
        ("#REF!", 4.0),
        ("#N/A", 7.0),
        ("#DIV/0!", 2.0),
        ("#GETTING_DATA", 8.0),
        ("#NUM!", 6.0),
        ("#VALUE!", 3.0),
        ("#NULL!", 1.0),
        ("#NAME?", 5.0),
    ];
    for (row, (literal, _)) in (1..).zip(errors) {
        book.set_cell_value(0, CellAddr::new(row, 1)?, Error(literal.into()))?;
    }
    book.set_cell_value(0, a1("A9"), Text("#N/A".into()))?;
    for (addr, formula) in [
        ("B1", "ERROR.TYPE(A1:A9)"),
        ("C1", "ISERROR(A1:A9)"),
        ("D1", "ISERR(A1:A9)"),
        ("E1", "ISNA(A1:A9)"),
    ] {
        book.set_array_formula(0, a1(addr), formula)?;
    }
    assert!(!book.recalculate()?.has_cycles());
    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    assert!(!reopened.recalculate_incremental()?.has_cycles());
    for candidate in [&book, &reopened] {
        for (row, (literal, code)) in (1..).zip(errors) {
            let is_na = literal == "#N/A";
            for (col, expected) in [
                (2, Number(code)),
                (3, Boolean(true)),
                (4, Boolean(!is_na)),
                (5, Boolean(is_na)),
            ] {
                let addr = CellAddr::new(row, col)?;
                assert_eq!(
                    candidate.effective_value(0, addr),
                    Some(&expected),
                    "{addr}"
                );
            }
        }
        check(candidate, 0, "B9", Error("#N/A".into()));
        for addr in ["C9", "D9", "E9"] {
            check(candidate, 0, addr, Boolean(false));
        }
    }

    // The displayed text stays the same, but the range now ends in an error.
    reopened.set_formula(0, a1("A9"), "NA()")?;
    reopened.recalculate_incremental()?;
    check(&reopened, 0, "B9", Number(7.0));
    check(&reopened, 0, "C9", Boolean(true));
    check(&reopened, 0, "D9", Boolean(false));
    check(&reopened, 0, "E9", Boolean(true));
    Ok(())
}

#[test]
fn sheet_positions_and_text_lookups_follow_layout_changes() -> Result<()> {
    let mut book = Workbook::with_sheet_name("Summary")?;
    book.add_sheet("Raw Data")?;
    book.set_active_sheet(1)?;
    for (addr, formula) in [
        ("A1", "SHEET()"),
        ("A2", "_xlfn.SHEET('Raw Data'!B3)"),
        ("A3", r#"SHEET("rAw dAtA")"#),
        ("A4", "SHEETS('Raw Data'!B3:C4)"),
        ("A5", "SHEETS()"),
        ("A6", r#"INFO("NumFile")"#),
        ("A7", r#"SHEET("Archive")"#),
        ("A8", "ERROR.TYPE(A7)"),
    ] {
        book.set_formula(0, a1(addr), formula)?;
    }
    book.recalculate()?;
    check(&book, 0, "A1", Number(1.0));
    check(&book, 0, "A2", Number(2.0));
    check(&book, 0, "A3", Number(2.0));
    check(&book, 0, "A7", Error("#N/A".into()));
    check(&book, 0, "A8", Number(7.0));

    book.move_sheet(1, 0)?;
    book.recalculate_incremental()?;
    check(&book, 1, "A1", Number(2.0));
    check(&book, 1, "A2", Number(1.0));
    check(&book, 1, "A3", Number(1.0));
    check(&book, 1, "A5", Number(2.0));
    check(&book, 1, "A6", Number(2.0));

    book.insert_sheet(1, "Archive")?;
    book.recalculate_incremental()?;
    assert_eq!(book.sheet_index("Summary"), Some(2));
    check(&book, 2, "A1", Number(3.0));
    for addr in ["A2", "A3", "A4"] {
        check(&book, 2, addr, Number(1.0));
    }
    for addr in ["A5", "A6"] {
        check(&book, 2, addr, Number(3.0));
    }
    check(&book, 2, "A7", Number(2.0));
    check(&book, 2, "A8", Error("#N/A".into()));

    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    check(&reopened, 2, "A7", Number(2.0));
    reopened.delete_sheet(1)?;
    reopened.recalculate_incremental()?;
    for addr in ["A1", "A5", "A6"] {
        check(&reopened, 1, addr, Number(2.0));
    }
    check(&reopened, 1, "A7", Error("#N/A".into()));
    check(&reopened, 1, "A8", Number(7.0));
    Ok(())
}

#[test]
fn cell_properties_track_the_upper_left_cell_of_a_sparse_range() -> Result<()> {
    let mut book = Workbook::with_sheet_name("Report")?;
    book.add_sheet("Input")?;
    book.set_formula(1, a1("AB8"), "1/0")?;
    for (addr, formula) in [
        ("A1", r#"CELL("address",Input!AA7:AB8)"#),
        ("A2", r#"CELL("contents",Input!AA7:AB8)"#),
        ("A3", r#"CELL("type",Input!AA7:AB8)"#),
        ("A4", r#"CELL("format",Input!AA7:AB8)"#),
        ("A5", "ISFORMULA(Input!AA7:AB8)"),
        ("A6", "ISREF(Input!AA7:AB8)"),
        ("A7", "TYPE(Input!AA7:AB8)"),
        ("A8", "ISBLANK(Input!AA7)"),
    ] {
        book.set_formula(0, a1(addr), formula)?;
    }
    assert!(!book.recalculate()?.has_cycles());
    check(&book, 0, "A1", Text("$AA$7".into()));
    check(&book, 0, "A2", Number(0.0));
    check(&book, 0, "A3", Text("b".into()));
    check(&book, 0, "A4", Text("G".into()));
    check(&book, 0, "A5", Boolean(false));
    check(&book, 0, "A6", Boolean(true));
    check(&book, 0, "A7", Number(64.0));
    check(&book, 0, "A8", Boolean(true));

    book.set_formula(1, a1("AA7"), "1/4")?;
    book.set_number_format(1, a1("AA7"), "0.00%")?;
    book.recalculate_incremental()?;
    check(&book, 0, "A2", Number(0.25));
    check(&book, 0, "A3", Text("v".into()));
    check(&book, 0, "A4", Text("P2".into()));
    check(&book, 0, "A5", Boolean(true));
    check(&book, 0, "A8", Boolean(false));

    // Replacing the formula with its result changes only formula identity.
    book.set_cell_value(1, a1("AA7"), Number(0.25))?;
    book.recalculate_incremental()?;
    check(&book, 0, "A5", Boolean(false));
    let reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    check(&reopened, 0, "A2", Number(0.25));
    check(&reopened, 0, "A4", Text("P2".into()));
    check(&reopened, 0, "A5", Boolean(false));
    Ok(())
}

#[test]
fn type_predicates_and_numeric_coercion_follow_input_edits() -> Result<()> {
    use CellValue::Boolean as B;

    let mut book = Workbook::new();
    let invalid = Error("#VALUE!".into());
    // Expected results for numeric text, a negative fraction and a logical.
    let cases = [
        ("B1", "TYPE(A1)", Number(2.0), Number(1.0), Number(4.0)),
        ("B2", "N(A1)", Number(0.0), Number(-3.75), Number(1.0)),
        ("B3", "ISTEXT(A1)", B(true), B(false), B(false)),
        ("B4", "ISNONTEXT(A1)", B(false), B(true), B(true)),
        ("B5", "ISNUMBER(A1)", B(false), B(true), B(false)),
        ("B6", "ISLOGICAL(A1)", B(false), B(false), B(true)),
        ("B7", "ISEVEN(A1)", B(true), B(false), invalid.clone()),
        ("B8", "ISODD(A1)", B(false), B(true), invalid),
    ];
    book.set_cell_value(0, a1("A1"), Text("4.75".into()))?;
    for (addr, formula, ..) in &cases {
        book.set_formula(0, a1(addr), formula)?;
    }
    book.recalculate()?;
    for (addr, _, text, ..) in &cases {
        check(&book, 0, addr, text.clone());
    }
    book.set_cell_value(0, a1("A1"), Number(-3.75))?;
    book.recalculate_incremental()?;
    for (addr, _, _, number, _) in &cases {
        check(&book, 0, addr, number.clone());
    }
    book.set_cell_value(0, a1("A1"), Boolean(true))?;
    book.recalculate_incremental()?;
    let reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    for (addr, formula, _, _, logical) in &cases {
        let cell = reopened.cell(0, a1(addr)).expect(addr);
        assert_eq!(cell.formula.as_deref(), Some(*formula), "{addr}");
        assert_eq!(cell.cached.as_ref(), Some(logical), "{formula}");
    }
    Ok(())
}

#[test]
fn info_respects_manual_caches_and_rejects_host_selectors_on_edit() -> Result<()> {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), Text("ReCalc".into()))?;
    book.set_formula(0, a1("B1"), "INFO(A1)")?;
    book.set_formula(0, a1("C1"), "ERROR.TYPE(B1)")?;
    book.set_formula(0, a1("D1"), r#"CELL("filename",A1)"#)?;
    book.recalculate()?;
    book.set_calc_mode(CalcMode::Manual)?;
    assert!(book.is_stale(0, a1("B1")));
    check(&book, 0, "B1", Text("Automatic".into()));
    book.calculate_now()?;
    assert!(!book.is_stale(0, a1("B1")));
    check(&book, 0, "B1", Text("Manual".into()));

    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    assert_eq!(reopened.calc_mode(), CalcMode::Manual);
    check(&reopened, 0, "D1", Text(String::new()));
    reopened.set_calc_mode(CalcMode::AutomaticExceptTables)?;
    check(&reopened, 0, "B1", Text("Automatic".into()));
    for selector in ["Directory", "OSVERSION", "system", "memavail"] {
        reopened.set_cell_value(0, a1("A1"), Text(selector.into()))?;
        check(&reopened, 0, "B1", Error("#VALUE!".into()));
        check(&reopened, 0, "C1", Number(3.0));
        check(&reopened, 0, "D1", Text(String::new()));
    }
    reopened.set_cell_value(0, a1("A1"), Text("numfile".into()))?;
    check(&reopened, 0, "B1", Number(1.0));
    check(&reopened, 0, "C1", Error("#N/A".into()));
    Ok(())
}
