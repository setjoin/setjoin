//! C15 (#1031) local workbook behavior across edits and XLSX round trips.
//! Catalog classifications describe comparison targets. All results are local.

mod support;

use setjoin_spreadsheet::compat_365::{
    Classification::{AddedIn365, ChangedBehavior, LtscBaseline, PreviewOnly},
    LTSC_2024, MICROSOFT_365,
};
use setjoin_spreadsheet::{CellValue, Result, Workbook};
use support::a1;
use CellValue::{Boolean, Number};

fn text(s: &str) -> CellValue {
    CellValue::Text(s.into())
}

fn error(s: &str) -> CellValue {
    CellValue::Error(s.into())
}

fn check(book: &Workbook, addr: &str, expected: CellValue) {
    assert_eq!(book.effective_value(0, a1(addr)), Some(&expected), "{addr}");
}

fn control_for_changed_function(name: &str) -> &'static str {
    let baseline = LTSC_2024.lookup(name).expect(name);
    let delta = MICROSOFT_365.lookup(name).expect(name);
    assert_eq!(baseline.class, LtscBaseline, "{name}");
    assert_eq!(delta.class, ChangedBehavior, "{name}");
    baseline.formula
}

fn reopen(book: &Workbook) -> Result<Workbook> {
    let mut opened = Workbook::from_bytes(&book.to_bytes()?)?;
    for (addr, cell) in book.sheet(0).expect("worksheet").cells() {
        if cell.is_formula() {
            let saved = opened.cell(0, addr).expect("formula survived save");
            assert_eq!(saved.formula, cell.formula, "{addr}");
        }
    }
    // Extended errors and live spill cells need reconstruction on import.
    assert!(!opened.recalculate()?.has_cycles());
    Ok(opened)
}

#[test]
fn unicode_edits_distinguish_utf16_positions_from_scalar_replacement() -> Result<()> {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), text("ax"))?;
    for (control, probe, name, formula) in [
        ("D1", "E1", "LEN", "LEN(A1)"),
        ("D2", "E2", "MID", "MID(A1,1,1)"),
        ("D3", "E3", "FIND", r#"FIND("x",A1)"#),
        ("D4", "E4", "SEARCH", r#"SEARCH("X",A1)"#),
        ("D5", "E5", "REPLACE", r#"REPLACE(A1,1,1,"y")"#),
    ] {
        book.set_formula(0, a1(control), control_for_changed_function(name))?;
        book.set_formula(0, a1(probe), formula)?;
    }
    book.set_formula(0, a1("F1"), "MID(A1,1,E3-1)")?;
    book.recalculate()?;
    check(&book, "E1", Number(2.0));
    check(&book, "E2", text("a"));
    check(&book, "E3", Number(2.0));
    check(&book, "E4", Number(2.0));
    check(&book, "E5", text("yx"));
    check(&book, "F1", text("a"));

    book.set_cell_value(0, a1("A1"), text("😀x!"))?;
    assert!(!book.recalculate_incremental()?.has_cycles());
    for result in [&book, &reopen(&book)?] {
        check(result, "D1", Number(2.0));
        check(result, "D2", text("b"));
        check(result, "D3", Number(2.0));
        check(result, "D4", Number(2.0));
        check(result, "D5", text("ax"));
        check(result, "E1", Number(4.0));
        check(result, "E2", error("#VALUE!"));
        check(result, "E3", Number(3.0));
        check(result, "E4", Number(3.0));
        check(result, "E5", text("yx!"));
        // FIND supplies the full two-unit width that MID needs for the pair.
        check(result, "F1", text("😀"));
    }
    Ok(())
}

#[test]
fn regex_functions_work_while_lookup_mode_three_refuses_even_with_a_fallback() -> Result<()> {
    let mut book = Workbook::new();
    for (addr, value) in [
        ("A1", Number(2.0)),
        ("A2", Number(4.0)),
        ("B1", text("ab")),
        ("B2", text("cd")),
        ("C1", text("^c")),
        ("C2", Number(3.0)),
    ] {
        book.set_cell_value(0, a1(addr), value)?;
    }
    for (addr, name) in [("D1", "XLOOKUP"), ("D2", "XMATCH")] {
        book.set_formula(0, a1(addr), control_for_changed_function(name))?;
    }
    for (addr, formula) in [
        ("E1", "_xlfn.XLOOKUP(C1,B1:B2,A1:A2,99,C2)"),
        ("E2", "_xlfn.XMATCH(C1,B1:B2,C2)"),
        ("F1", "REGEXTEST(B2,C1)"),
        ("F2", "REGEXEXTRACT(B2,C1)"),
        ("F3", r#"REGEXREPLACE(B2,C1,"z")"#),
    ] {
        book.set_formula(0, a1(addr), formula)?;
    }
    assert!(!book.recalculate()?.has_cycles());
    for result in [&book, &reopen(&book)?] {
        check(result, "D1", Number(4.0));
        check(result, "D2", Number(2.0));
        check(result, "E1", error("#VALUE!"));
        check(result, "E2", error("#VALUE!"));
        check(result, "F1", Boolean(true));
        check(result, "F2", text("c"));
        check(result, "F3", text("zd"));
    }

    // Exact mode treats the pattern literally. Only a genuine miss uses 99.
    book.set_cell_value(0, a1("C2"), Number(0.0))?;
    book.recalculate_incremental()?;
    check(&book, "E1", Number(99.0));
    check(&book, "E2", error("#N/A"));

    // A leading question mark is a wildcard in mode 2 and invalid regex syntax.
    book.set_cell_value(0, a1("C1"), text("?b"))?;
    book.set_cell_value(0, a1("C2"), Number(2.0))?;
    book.recalculate_incremental()?;
    check(&book, "E1", Number(2.0));
    check(&book, "E2", Number(1.0));
    for addr in ["F1", "F2", "F3"] {
        check(&book, addr, error("#VALUE!"));
    }
    Ok(())
}

#[test]
fn merging_catalog_keys_shrinks_both_aggregates_but_keeps_duplicate_source_rows() -> Result<()> {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), Number(2.0))?;
    book.set_cell_value(0, a1("A2"), Number(4.0))?;
    for (addr, name) in [
        ("D1", "GROUPBY"),
        ("G1", "PIVOTBY"),
        ("K1", "TRIMRANGE"),
        ("M1", "PERCENTOF"),
    ] {
        let row = MICROSOFT_365.lookup(name).expect(name);
        assert_eq!(row.class, AddedIn365);
        book.set_formula(0, a1(addr), row.formula)?;
    }
    let preview = MICROSOFT_365.lookup("_xlfn.FORMATNUMBER").expect("preview");
    assert_eq!(preview.class, PreviewOnly);
    book.set_formula(0, a1("N1"), r#"_xlfn.FORMATNUMBER(M1,"0%","en-US")"#)?;
    book.recalculate()?;
    check(&book, "E2", Number(4.0));
    check(&book, "I3", Number(4.0));
    check(&book, "I2", text(""));
    check(&book, "K2", Number(4.0));
    check(&book, "M1", Number(0.5));
    check(&book, "N1", text("50%"));

    book.set_cell_value(0, a1("A2"), Number(2.0))?;
    book.recalculate_incremental()?;
    for result in [&book, &reopen(&book)?] {
        for (addr, shape) in [("D1", (1, 2)), ("G1", (2, 2)), ("K1", (2, 1))] {
            let spill = result.spill_range(0, a1(addr)).expect(addr);
            assert_eq!((spill.rows, spill.cols), shape, "{addr}");
        }
        for addr in ["D1", "G2", "H1", "K1", "K2"] {
            check(result, addr, Number(2.0));
        }
        check(result, "E1", Number(4.0));
        check(result, "H2", Number(4.0));
        for addr in ["D2", "E2", "I1", "I2", "G3", "H3", "I3"] {
            assert_eq!(result.spill_anchor_of(0, a1(addr)), None, "{addr}");
            assert_eq!(result.spilled_value(0, a1(addr)), None, "{addr}");
        }
        check(result, "M1", Number(1.0));
        check(result, "N1", text("100%"));
    }

    book.set_cell_value(0, a1("A2"), Number(0.0))?;
    book.recalculate_incremental()?;
    check(&book, "K2", Number(0.0));
    check(&book, "M1", error("#DIV/0!"));
    check(&book, "N1", error("#DIV/0!"));
    Ok(())
}

#[test]
fn valid_service_arguments_restore_offline_refusal_after_input_errors() -> Result<()> {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), text(" "))?;
    for (addr, name, formula) in [
        ("D1", "DETECTLANGUAGE", "_xlfn.DETECTLANGUAGE(A1)"),
        ("D2", "TRANSLATE", r#"_xlfn.TRANSLATE(A1,"en","fr")"#),
        ("D3", "STOCKHISTORY", "_xlfn.STOCKHISTORY(A1,43000)"),
    ] {
        let row = MICROSOFT_365.lookup(name).expect(name);
        assert_eq!(row.class, AddedIn365);
        assert!(row.requires.service.is_some(), "{name}");
        book.set_formula(0, a1(addr), formula)?;
    }
    book.recalculate()?;
    for addr in ["D1", "D2", "D3"] {
        check(&book, addr, error("#VALUE!"));
    }

    book.set_cell_value(0, a1("A1"), text("SYNTH"))?;
    book.recalculate_incremental()?;
    for result in [&book, &reopen(&book)?] {
        for addr in ["D1", "D2", "D3"] {
            check(result, addr, error("#BLOCKED!"));
        }
    }
    Ok(())
}
