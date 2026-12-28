//! X09 (#1084) conditional evaluation and error propagation through the workbook API.

mod support;

use setjoin_spreadsheet::{
    CancelToken, CellLocation,
    CellValue::{self, Boolean, Number, Text},
    LimitKind, LimitProfile, RecalcError, RecalcMode, Workbook,
};
use support::a1;

fn error(literal: &str) -> CellValue {
    CellValue::Error(literal.into())
}

fn assert_cached(book: &Workbook, addr: &str, expected: CellValue) {
    let cell = book.cell(0, a1(addr)).expect(addr);
    assert_eq!(cell.cached, Some(expected), "{addr} {:?}", cell.formula);
}

#[test]
fn edits_to_a_skipped_branch_invalidate_its_cross_sheet_dependents() {
    let mut book = Workbook::new();
    let inputs = book.add_sheet("Inputs").expect("input sheet");
    book.set_cell_value(inputs, a1("A1"), Number(5.0))
        .expect("input");
    book.set_cell_value(0, a1("A1"), Boolean(false))
        .expect("selector");
    for (addr, formula) in [
        ("B1", "IF(A1,Inputs!A1,7)"),
        ("C1", "_xlfn.IFNA(B1,1/0)"),
        ("D1", "IFERROR(C1,42)"),
        ("E1", "TRUE()"),
    ] {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    assert_eq!(book.recalculate().expect("initial").recalculated, 4);
    assert_cached(&book, "D1", Number(7.0));

    // The first edit changes a dependency without changing the selected value.
    // Once selected, only #N/A evaluates the failing IFNA fallback.
    for (sheet, input, selected, handled, result) in [
        (inputs, error("#N/A"), Number(7.0), Number(7.0), 7.0),
        (0, Boolean(true), error("#N/A"), error("#DIV/0!"), 42.0),
        (inputs, error("#REF!"), error("#REF!"), error("#REF!"), 42.0),
        (inputs, Number(13.0), Number(13.0), Number(13.0), 13.0),
    ] {
        book.set_cell_value(sheet, a1("A1"), input).expect("edit");
        assert_eq!(
            book.evaluate_cell(0, a1("D1")).expect("fresh"),
            Number(result)
        );
        let report = book.recalculate_incremental().expect("propagate edit");
        assert!(!report.has_cycles());
        assert_eq!((report.dirty, report.recalculated), (3, 3));
        assert_cached(&book, "B1", selected);
        assert_cached(&book, "C1", handled);
        assert_cached(&book, "D1", Number(result));
        assert_cached(&book, "E1", Boolean(true));
    }
}

#[test]
fn conditionals_stop_at_a_match_and_logical_functions_propagate_the_first_range_error() {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A2"), error("#REF!"))
        .expect("first error");
    book.set_cell_value(0, a1("A3"), error("#NUM!"))
        .expect("second error");
    for (addr, formula) in [
        ("B1", "IF(A1,11,A2+A3)"),
        ("B2", "_xlfn.IFS(A1,11,A2,1/0,TRUE,A3)"),
        ("B3", "_xlfn.SWITCH(A1,TRUE,11,A2,1/0,A3)"),
        ("C1", "AND(FALSE,A1:A3)"),
        ("C2", "OR(TRUE,A1:A3)"),
        ("C3", "_xlfn.XOR(A1:A3)"),
    ] {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }

    for (input, branch, fold) in [
        (Boolean(true), Number(11.0), error("#REF!")),
        (Boolean(false), error("#REF!"), error("#REF!")),
        (error("#N/A"), error("#N/A"), error("#N/A")),
    ] {
        book.set_cell_value(0, a1("A1"), input).expect("test value");
        let report = book.recalculate_incremental().expect("recalculate");
        assert!(!report.has_cycles());
        assert_eq!(report.recalculated, 6);
        for addr in ["B1", "B2", "B3"] {
            assert_cached(&book, addr, branch.clone());
        }
        for addr in ["C1", "C2", "C3"] {
            assert_cached(&book, addr, fold.clone());
        }
    }
}

#[test]
fn handlers_distinguish_error_cells_from_identical_text_after_xlsx_reopen() {
    let classic = [
        "#NULL!", "#DIV/0!", "#VALUE!", "#REF!", "#NAME?", "#NUM!", "#N/A",
    ];
    let extended = [
        "#GETTING_DATA",
        "#SPILL!",
        "#CALC!",
        "#FIELD!",
        "#BLOCKED!",
        "#UNKNOWN!",
        "#CONNECT!",
        "#BUSY!",
    ];
    let mut book = Workbook::new();
    let mut cases = Vec::new();
    for (index, literal) in classic.into_iter().chain(extended).enumerate() {
        let row = index + 1;
        book.set_cell_value(0, a1(&format!("A{row}")), error(literal))
            .expect(literal);
        book.set_cell_value(0, a1(&format!("B{row}")), Text(literal.into()))
            .expect(literal);
        let ifna = if literal == "#N/A" {
            Number(11.0)
        } else {
            error(literal)
        };
        for (col, formula, expected) in [
            ("C", format!("IFNA(A{row},11)"), ifna),
            ("D", format!("IFERROR(A{row},22)"), Number(22.0)),
            (
                "E",
                format!("IFERROR(IFNA(B{row},11),22)"),
                Text(literal.into()),
            ),
        ] {
            let addr = format!("{col}{row}");
            book.set_formula(0, a1(&addr), &formula).expect(&formula);
            cases.push((addr, formula, expected));
        }
    }
    let report = book.recalculate().expect("compute handlers");
    assert_eq!(report.recalculated, cases.len());
    let bytes = book.to_bytes().expect("save calculated workbook");
    let mut reopened = Workbook::from_bytes(&bytes).expect("reopen");
    for (addr, formula, expected) in &cases {
        assert_cached(&book, addr, expected.clone());
        let cell = reopened.cell(0, a1(addr)).expect(addr);
        assert_eq!(cell.formula.as_deref(), Some(formula.as_str()), "{addr}");
        // Extended errors require rich metadata and are omitted from formula caches.
        let cache = match expected {
            CellValue::Error(code) if extended.contains(&code.as_str()) => None,
            _ => Some(expected),
        };
        assert_eq!(cell.cached.as_ref(), cache, "{addr} {formula}");
    }
    let rebuilt = reopened.recalculate_incremental().expect("rebuild caches");
    assert_eq!(rebuilt.recalculated, cases.len());
    for (addr, _, expected) in cases {
        assert_cached(&reopened, &addr, expected);
    }
}

#[test]
fn an_unselected_cycle_blocks_handlers_until_the_dependency_is_removed() {
    let mut book = Workbook::new();
    for (addr, formula) in [
        ("A1", "IF(FALSE,B1,#VALUE!)"),
        ("B1", "IFERROR(A1,42)"),
        ("C1", "IFNA(B1,99)"),
    ] {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    let report = book.recalculate().expect("report cycle");
    let blocked = ["A1", "B1", "C1"].map(|addr| CellLocation {
        sheet_index: 0,
        address: a1(addr),
    });
    assert_eq!(report.cycle_cells, blocked);
    for addr in ["A1", "B1", "C1"] {
        assert_cached(&book, addr, error("#VALUE!"));
    }

    // A1 displays the same error, now a worksheet value that IFERROR can catch.
    book.set_formula(0, a1("A1"), "IF(FALSE,1/0,#VALUE!)")
        .expect("break cycle");
    let repaired = book.recalculate_incremental().expect("repair");
    assert!(!repaired.has_cycles());
    assert_eq!(repaired.recalculated, 3);
    assert_cached(&book, "A1", error("#VALUE!"));
    assert_cached(&book, "B1", Number(42.0));
    assert_cached(&book, "C1", Number(42.0));
}

#[test]
fn only_the_selected_branch_spends_work_and_handlers_cannot_mask_exhaustion() {
    let mut book = Workbook::new();
    let formula = format!(r#"IFERROR(IF(A1,LEN("{}"),7),99)"#, "x".repeat(1024));
    book.set_formula(0, a1("B1"), &formula)
        .expect("conditional");
    book.set_cell_value(0, a1("A1"), Boolean(false))
        .expect("skip LEN");
    let token = CancelToken::new();
    let profile = LimitProfile::EXCEL_LTSC_2024;
    let skipped = book.recalculate_with_limits(RecalcMode::Full, &profile, &token);
    skipped.result.expect("cheap branch");
    assert_cached(&book, "B1", Number(7.0));

    // Keep the same graph and allow exactly the work used by the cheap path.
    let limited = LimitProfile {
        max_work_units: skipped.telemetry.work_units,
        ..profile
    };
    book.set_cell_value(0, a1("A1"), Boolean(true))
        .expect("select LEN");
    let selected = book.recalculate_with_limits(RecalcMode::Full, &limited, &token);
    assert_eq!(selected.telemetry.evaluations, 1);
    assert!(matches!(
        selected.result,
        Err(RecalcError::LimitExceeded {
            kind: LimitKind::WorkUnits,
            ..
        })
    ));
    assert_cached(&book, "B1", Number(7.0));
    book.recalculate_with_limits(RecalcMode::Full, &profile, &token)
        .result
        .expect("retry with sufficient work");
    assert_cached(&book, "B1", Number(1024.0));
}
