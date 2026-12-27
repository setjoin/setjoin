//! Synthetic X25 workbooks and adversarial formula caches.
mod support;

use setjoin_spreadsheet::{CellAddr, CellValue, ExcelDate, Workbook};
use support::{a1, replace_part_text};
use CellValue::{Boolean as B, Number as N};

fn text(value: &str) -> CellValue {
    CellValue::Text(value.into())
}

fn error(value: &str) -> CellValue {
    CellValue::Error(value.into())
}

fn check(book: &Workbook, sheet: usize, addr: &str, expected: CellValue) {
    let cell = book.cell(sheet, a1(addr)).expect("formula cell");
    assert_eq!(
        cell.cached.as_ref(),
        Some(&expected),
        "{sheet}!{addr} {:?}",
        cell.formula
    );
}

/// Put formulas in column J, leaving inputs and spills to the left.
fn cases(mut book: Workbook, formulas: &[(&str, CellValue)]) {
    let address = |i: usize| CellAddr::new(i as u32 + 1, 10).expect("case address");
    for (i, (formula, _)) in formulas.iter().enumerate() {
        book.set_formula(0, address(i), formula).expect(formula);
    }
    for pass in 0..2 {
        let report = book.recalculate_incremental().expect("calculate");
        assert!(!report.has_cycles(), "{report:?}");
        for (i, (formula, expected)) in formulas.iter().enumerate() {
            let cell = book.cell(0, address(i)).expect("case");
            assert_eq!(cell.formula.as_deref(), Some(*formula));
            assert_eq!(
                cell.cached.as_ref(),
                Some(expected),
                "pass {pass}: {formula}"
            );
        }
        if pass == 0 {
            book = Workbook::from_bytes(&book.to_bytes().expect("serialize")).expect("reopen");
        }
    }
}

#[test]
fn error_codes_and_categories_distinguish_na_and_non_errors() {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), error("#GETTING_DATA"))
        .expect("literal");
    cases(
        book,
        &[
            ("ERROR.TYPE(#NULL!)", N(1.0)),
            ("ERROR.TYPE(1/0)", N(2.0)),
            ("ERROR.TYPE(#VALUE!)", N(3.0)),
            ("ERROR.TYPE(#REF!)", N(4.0)),
            ("ERROR.TYPE(#NAME?)", N(5.0)),
            ("ERROR.TYPE(#NUM!)", N(6.0)),
            ("ERROR.TYPE(NA())", N(7.0)),
            ("ERROR.TYPE(#GETTING_DATA)", N(8.0)),
            ("ERROR.TYPE(A1)", N(8.0)),
            ("ERROR.TYPE(1)", error("#N/A")),
            ("ERROR.TYPE(\"#DIV/0!\")", error("#N/A")),
            ("NA()", error("#N/A")),
            ("ISERR(NA())", B(false)),
            ("ISERR(1/0)", B(true)),
            ("ISERR(A1)", B(true)),
            ("ISERROR(NA())", B(true)),
            ("ISERROR(0)", B(false)),
            ("ISNA(NA())", B(true)),
            ("ISNA(1/0)", B(false)),
            ("ISNONTEXT(NA())", B(true)),
            ("ISNUMBER(1/0)", B(false)),
            ("N(NA())", error("#N/A")),
            ("NA(1)", error("#VALUE!")),
            ("TYPE()", error("#VALUE!")),
            ("ISERR(1,2)", error("#VALUE!")),
            ("IFNA(NA(),42)", N(42.0)),
        ],
    );
}

#[test]
fn blanks_empty_strings_logicals_serials_and_parity() {
    let mut book = Workbook::new();
    book.set_number_format(0, a1("A1"), "0.00")
        .expect("styled blank");
    book.set_formula(0, a1("A2"), "\"\"").expect("empty string");
    book.set_cell_value(0, a1("A3"), B(false)).expect("boolean");
    let date = ExcelDate::from_ymd(2000, 1, 1).expect("date");
    book.set_cell_value(0, a1("A4"), CellValue::Date(date))
        .expect("serial");
    book.set_cell_value(0, a1("A5"), text(""))
        .expect("literal empty string");
    cases(
        book,
        &[
            ("ISBLANK(B1)", B(true)),
            ("ISBLANK(A1)", B(true)),
            ("ISBLANK(A2)", B(false)),
            ("ISBLANK(A5)", B(false)),
            ("ISBLANK(IF(TRUE,,1))", B(false)),
            ("ISBLANK(\"\")", B(false)),
            ("ISTEXT(\"\")", B(true)),
            ("ISTEXT(A2)", B(true)),
            ("ISNONTEXT(\"\")", B(false)),
            ("ISNONTEXT(A1)", B(true)),
            ("ISLOGICAL(A3)", B(true)),
            ("ISLOGICAL(1)", B(false)),
            ("ISNUMBER(\"42\")", B(false)),
            ("ISNUMBER(A4)", B(true)),
            ("ISNUMBER(A3)", B(false)),
            ("ISEVEN(TRUE)", error("#VALUE!")),
            ("ISODD(FALSE())", error("#VALUE!")),
            ("ISODD(A3)", error("#VALUE!")),
            ("ISEVEN(-2.99)", B(true)),
            ("ISODD(-3.8)", B(true)),
            ("ISODD(2.99)", B(false)),
            ("ISEVEN(\"4.9\")", B(true)),
            ("ISODD(1/0)", error("#DIV/0!")),
            ("ISEVEN(\"abc\")", error("#VALUE!")),
            ("TYPE(A1)", N(1.0)),
            ("TYPE(A2)", N(2.0)),
            ("TYPE(A3)", N(4.0)),
            ("TYPE(NA())", N(16.0)),
            ("TYPE({1,2;3,4})", N(64.0)),
            ("TYPE(A1:A5)", N(64.0)),
            ("N(A4)", N(36526.0)),
            ("N(A3)", N(0.0)),
            ("N(TRUE)", N(1.0)),
            ("N(-3.5)", N(-3.5)),
            ("N(\"4\")", N(0.0)),
            ("N(A1)", N(0.0)),
        ],
    );
}

#[test]
fn reference_identity_sheet_names_and_arrays() {
    let mut book = Workbook::with_sheet_name("Home").expect("Home");
    book.add_sheet("Other Data").expect("second sheet");
    book.set_active_sheet(1).expect("other sheet active");
    book.set_formula(1, a1("AA7"), "NA()")
        .expect("error formula");
    book.set_defined_name("Target", "'Other Data'!$AA$7")
        .expect("name");
    book.set_defined_name("Constant", "12").expect("constant");
    book.set_formula(0, a1("A1"), "{1,2}").expect("spill");
    cases(
        book,
        &[
            ("SHEET()", N(1.0)),
            ("SHEETS()", N(2.0)),
            ("SHEET(\"Other Data\")", N(2.0)),
            ("SHEET(\"other data\")", N(2.0)),
            ("SHEET(\"Missing\")", error("#N/A")),
            ("SHEET(#REF!)", error("#REF!")),
            ("SHEETS(#REF!)", error("#REF!")),
            ("_xlfn.SHEET(Target)", N(2.0)),
            ("_xlfn.SHEETS('Other Data'!AA7:AB8)", N(1.0)),
            ("ISFORMULA(12)", error("#VALUE!")),
            ("ISFORMULA({1,2})", error("#VALUE!")),
            ("ISFORMULA(A1+1)", error("#VALUE!")),
            ("_xlfn.ISFORMULA(Target)", B(true)),
            ("ISFORMULA(A9)", B(false)),
            ("ISREF(Target)", B(true)),
            ("ISREF(A9)", B(true)),
            ("ISREF(A1:A3)", B(true)),
            ("ISREF(A1#)", B(true)),
            ("ISREF(A1#+1)", B(false)),
            ("ISREF(IFERROR(A1,0))", B(false)),
            ("ISREF({1,2})", B(false)),
            ("ISREF(\"A1\")", B(false)),
            ("ISREF(Constant)", B(false)),
            ("ISREF(NA())", B(false)),
            ("TYPE(A1#)", N(64.0)),
            ("CELL(\"Address\",Target)", text("$AA$7")),
            ("CELL(\"contents\",Target)", error("#N/A")),
            ("CELL(\"type\",Target)", text("v")),
            ("CELL(\"col\",Target)", N(27.0)),
            ("CELL(\"row\",Target)", N(7.0)),
            ("CELL(\"address\",D7:B3)", text("$B$3")),
            ("CELL(\"contents\",B1)", N(2.0)),
            ("CELL(\"type\",B3:C4)", text("b")),
            ("CELL(\"contents\",A9)", N(0.0)),
            ("CELL(\"format\",A9)", text("G")),
            ("CELL(\"address\",1)", error("#VALUE!")),
        ],
    );
}

#[test]
fn privacy_allowlist_and_formats() {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), text("directory"))
        .expect("selector");
    for (address, code) in [
        ("B1", "0.00"),
        ("B2", "#,##0"),
        ("B3", "0%"),
        ("B4", "0.00E+00"),
        ("B5", "mm-dd-yy"),
        ("B6", "h:mm:ss"),
        ("B7", "$#,##0.00_);[Red]($#,##0.00)"),
    ] {
        book.set_number_format(0, a1(address), code)
            .expect("format");
    }
    cases(
        book,
        &[
            ("CELL(\"filename\",A1)", text("")),
            ("CELL(\"FILENAME\")", text("")),
            ("CELL(\"directory\",A1)", error("#VALUE!")),
            ("CELL(\"type\",A1)", text("l")),
            ("CELL(\"format\",B1)", text("F2")),
            ("CELL(\"format\",B2)", text(",0")),
            ("CELL(\"format\",B3)", text("P0")),
            ("CELL(\"format\",B4)", text("S2")),
            ("CELL(\"format\",B5)", text("D4")),
            ("CELL(\"format\",B6)", text("D8")),
            ("CELL(\"format\",B7)", text("C2-()")),
            ("INFO(A1)", error("#VALUE!")),
            ("INFO(\"OSVERSION\")", error("#VALUE!")),
            ("INFO(\"memavail\")", error("#VALUE!")),
            ("INFO(\"memused\")", error("#VALUE!")),
            ("INFO(\"totmem\")", error("#VALUE!")),
            ("INFO(\"system\")", error("#VALUE!")),
            ("INFO(\"release\")", error("#VALUE!")),
            ("INFO(\"origin\")", error("#VALUE!")),
            ("INFO(\"username\")", error("#VALUE!")),
            ("INFO(\"machine\")", error("#VALUE!")),
            ("INFO(\"recalc\")", text("Automatic")),
            ("INFO(\"numfile\")", N(1.0)),
            ("INFO()", error("#VALUE!")),
        ],
    );
}

#[test]
fn inspecting_overflow_does_not_attach_it_to_an_unrelated_spill_error() {
    let mut book = Workbook::new();
    book.set_formula(0, a1("B1"), "{1,2}").expect("array");
    book.set_cell_value(0, a1("C1"), N(1.0)).expect("blocker");
    book.set_formula(0, a1("D2"), "IF(ISERROR(A:A+1),B1#,0)")
        .expect("inspect overflow");
    book.recalculate().expect("calculate");
    check(&book, 0, "D2", error("#SPILL!"));
    assert!(book.spill_diagnostic(0, a1("D2")).is_none());
}

#[test]
fn file_open_never_exposes_path_or_host_metadata() {
    let mut book = Workbook::new();
    book.set_formula(0, a1("B1"), r#"CELL("filename",A1)"#)
        .expect("filename");
    book.set_formula(0, a1("C1"), r#"INFO("directory")"#)
        .expect("directory");
    book.set_formula(0, a1("D1"), r#"INFO("recalc")"#)
        .expect("recalc");
    let bytes = replace_part_text(
        &book.to_bytes().expect("serialize"),
        "xl/workbook.xml",
        |xml| xml.replace("<calcPr ", r#"<calcPr calcMode="manual" "#),
    );
    let dir = tempfile::tempdir().expect("isolated test folder");
    let path = dir.path().join("private-workbook.xlsx");
    std::fs::write(&path, bytes).expect("write fixture");
    let mut opened = Workbook::open(&path).expect("open from disk");
    opened.recalculate().expect("calculate");
    let copy = dir.path().join("saved.xlsx");
    opened.save_new(&copy).expect("save copy");
    let saved = Workbook::open(&copy).expect("reopen");
    for candidate in [&opened, &saved] {
        check(candidate, 0, "B1", text(""));
        check(candidate, 0, "C1", error("#VALUE!"));
        check(candidate, 0, "D1", text("Manual"));
    }
}

#[test]
fn poisoned_xlsx_and_clean_inputs_agree_after_edit_full_and_reopen() {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), N(3.0)).expect("input");
    let formulas = [
        ("B1", "IF(A1=3,1234,NA())", N(1234.0), error("#N/A")),
        ("C1", "CELL(\"contents\",B1)", N(1234.0), error("#N/A")),
        ("D1", "ERROR.TYPE(C1)", error("#N/A"), N(7.0)),
        ("E1", "ISERR(B1)", B(false), B(false)),
        ("F1", "ISERROR(B1)", B(false), B(true)),
        ("G1", "ISNA(C1)", B(false), B(true)),
        ("H1", "TYPE(B1)", N(1.0), N(16.0)),
        ("I1", "ISNUMBER(B1)", B(true), B(false)),
        ("J1", "N(A1)", N(3.0), N(4.0)),
        ("K1", "ISEVEN(A1)", B(false), B(true)),
        ("L1", "ISODD(A1)", B(true), B(false)),
        ("M1", "CELL(\"filename\",A1)", text(""), text("")),
        (
            "N1",
            "INFO(\"directory\")",
            error("#VALUE!"),
            error("#VALUE!"),
        ),
        ("O1", "ISFORMULA(B1)", B(true), B(true)),
        ("P1", "ISTEXT(B1)", B(false), B(false)),
        ("Q1", "ISNONTEXT(B1)", B(true), B(true)),
        ("R1", "ISBLANK(B1)", B(false), B(false)),
        ("S1", "ISLOGICAL(F1)", B(true), B(true)),
        ("T1", "ISREF(B1)", B(true), B(true)),
        ("U1", "SHEET(B1)", N(1.0), N(1.0)),
        ("V1", "SHEETS(B1)", N(1.0), N(1.0)),
    ];
    for (addr, formula, ..) in &formulas {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    book.recalculate().expect("clean");
    let clean = book.to_bytes().expect("saved XLSX");
    let poisoned = replace_part_text(&clean, "xl/worksheets/sheet1.xml", |xml| {
        xml.replace("<v>1234</v>", "<v>9999</v>")
            .replace("<v>#VALUE!</v>", "<v>#REF!</v>")
            .replace("<v></v>", "<v>forged filename</v>")
    });
    for (bytes, stale) in [(&clean, false), (&poisoned, true)] {
        let mut book = Workbook::from_bytes(bytes).expect("open");
        if stale {
            check(&book, 0, "B1", N(9999.0));
            check(&book, 0, "C1", N(9999.0));
            check(&book, 0, "M1", text("forged filename"));
            check(&book, 0, "N1", error("#REF!"));
        }
        assert_eq!(book.evaluate_cell(0, a1("C1")).expect("fresh"), N(1234.0));
        let report = book.recalculate_incremental().expect("first run");
        assert_eq!(report.recalculated, formulas.len());
        for (addr, _, before, _) in &formulas {
            check(&book, 0, addr, before.clone());
        }
        book.set_cell_value(0, a1("A1"), N(4.0)).expect("edit A1");
        let report = book.recalculate_incremental().expect("dirty closure");
        assert_eq!(report.recalculated, formulas.len() - 1);
        for pass in 0..4 {
            match pass {
                1 => {
                    book.recalculate().expect("full");
                }
                2 => {
                    book = Workbook::from_bytes(&book.to_bytes().expect("save")).expect("reopen");
                }
                3 => {
                    book.recalculate_incremental()
                        .expect("recalculate reopened");
                }
                _ => {}
            }
            for (addr, formula, _, after) in &formulas {
                check(&book, 0, addr, after.clone());
                assert_eq!(
                    book.cell(0, a1(addr)).expect("cell").formula.as_deref(),
                    Some(*formula)
                );
            }
        }
    }
}

#[test]
fn sheet_order_count_format_and_formula_edits_invalidate_metadata() {
    let mut book = Workbook::with_sheet_name("Data").expect("Data");
    book.set_defined_name("CountTabs", "_xlfn.SHEETS()")
        .expect("name");
    for (addr, formula) in [
        ("B1", "SHEET()"),
        ("C1", "CountTabs"),
        ("D1", "INFO(\"numfile\")"),
        ("E1", "SHEET(\"New\")"),
        ("F1", "B1+C1"),
        ("G1", "CELL(\"format\",A1)"),
        ("H1", "ISFORMULA(A1)"),
        ("I1", "CELL(\"row\")"),
    ] {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    book.recalculate().expect("initial");
    check(&book, 0, "E1", error("#N/A"));
    check(&book, 0, "H1", B(false));
    book.insert_sheet(0, "New").expect("insert");
    let pending =
        Workbook::from_bytes(&book.to_bytes().expect("save pending")).expect("open pending");
    assert!(pending.cell(1, a1("C1")).expect("C1").cached.is_none());
    assert_eq!(
        book.recalculate_incremental().expect("insert recalc").dirty,
        5
    );
    check(&book, 1, "B1", N(2.0));
    check(&book, 1, "C1", N(2.0));
    check(&book, 1, "D1", N(2.0));
    check(&book, 1, "E1", N(1.0));
    check(&book, 1, "F1", N(4.0));
    book.move_sheet(1, 0).expect("move");
    book.set_formula(0, a1("A1"), "42").expect("formula");
    book.recalculate_incremental().expect("move recalc");
    check(&book, 0, "F1", N(3.0));
    check(&book, 0, "E1", N(2.0));
    check(&book, 0, "H1", B(true));
    book.set_number_format(0, a1("A1"), "0.00%")
        .expect("reformat");
    let pending =
        Workbook::from_bytes(&book.to_bytes().expect("save pending")).expect("open pending");
    assert!(pending.cell(0, a1("G1")).expect("G1").cached.is_none());
    book.recalculate_incremental().expect("format recalc");
    check(&book, 0, "G1", text("P2"));
    book.insert_rows(0, 1, 1).expect("shift caller");
    book.recalculate_incremental().expect("row recalc");
    check(&book, 0, "I2", N(2.0));
}

#[test]
fn cycle_state_survives_error_inspection_and_recovers() {
    let mut book = Workbook::new();
    book.set_formula(0, a1("A1"), "A1").expect("cycle");
    for (addr, formula) in [
        ("B1", "ERROR.TYPE(A1)"),
        ("C1", "ISERR(A1)"),
        ("D1", "ISERROR(A1)"),
        ("E1", "ISNA(A1)"),
        ("F1", "TYPE(A1)"),
        ("G1", "IFERROR(ISERROR(A1,2),9)"),
    ] {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    let report = book.recalculate().expect("cycle report");
    assert_eq!(report.cycle_cells.len(), 7);
    for cell in report.cycle_cells {
        check(&book, 0, &cell.address.to_a1(), error("#VALUE!"));
    }
    book.set_cell_value(0, a1("A1"), error("#VALUE!"))
        .expect("native error");
    assert!(!book
        .recalculate_incremental()
        .expect("break cycle")
        .has_cycles());
    check(&book, 0, "B1", N(3.0));
    check(&book, 0, "C1", B(true));
    check(&book, 0, "D1", B(true));
    check(&book, 0, "E1", B(false));
    check(&book, 0, "F1", N(16.0));
}
