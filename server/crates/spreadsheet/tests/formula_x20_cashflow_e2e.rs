//! X20 (#1094) cash flows and interest through edits, recalculation and XLSX caches.

mod support;

use setjoin_spreadsheet::{CellValue, ExcelDate, Workbook};
use support::a1;
use CellValue::{Boolean, Date, Error, Number as N, Text};

fn error(code: &str) -> CellValue {
    Error(code.to_owned())
}

fn check(book: &Workbook, addr: &str, formula: &str, expected: &CellValue) {
    let cell = book.cell(0, a1(addr)).expect(addr);
    assert_eq!(cell.formula.as_deref(), Some(formula), "{addr}");
    let actual = cell.cached.as_ref().expect(formula);
    match (actual, expected) {
        (N(value), N(target)) => assert!(
            (value - target).abs() <= 1e-10 * target.abs().max(1.0),
            "{addr} {formula} returned {value}, expected {target}"
        ),
        _ => assert_eq!(actual, expected, "{addr} {formula}"),
    }
}

// Each row pins the result before and after one input edit.
fn exercise(
    inputs: &[(&str, CellValue)],
    edit: (&str, CellValue),
    expected_dirty: usize,
    rows: &[(&str, &str, CellValue, CellValue)],
) {
    let mut book = Workbook::new();
    for (addr, value) in inputs {
        book.set_cell_value(0, a1(addr), value.clone()).expect(addr);
    }
    for (addr, formula, _, _) in rows {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    let initial = book.recalculate().expect("initial calculation");
    assert_eq!(initial.recalculated, rows.len());
    assert!(!initial.has_cycles());
    for (addr, formula, before, _) in rows {
        check(&book, addr, formula, before);
    }

    book.set_cell_value(0, a1(edit.0), edit.1).expect(edit.0);
    let report = book.recalculate_incremental().expect("calculate edit");
    assert_eq!(report.dirty, expected_dirty);
    assert_eq!(report.recalculated, expected_dirty);
    assert!(!report.has_cycles());
    for (addr, formula, _, after) in rows {
        check(&book, addr, formula, after);
    }

    let bytes = book.to_bytes().expect("save calculated workbook");
    let mut reopened = Workbook::from_bytes(&bytes).expect("reopen XLSX");
    for (addr, formula, _, _) in rows {
        let saved = reopened.cell(0, a1(addr)).expect(addr);
        assert_eq!(saved.formula.as_deref(), Some(*formula), "{addr}");
        assert_eq!(
            saved.cached.as_ref(),
            book.effective_value(0, a1(addr)),
            "{addr}"
        );
    }
    let full = reopened.recalculate().expect("rebuild from saved inputs");
    assert_eq!(full.recalculated, rows.len());
    assert!(!full.has_cycles());
    for (addr, formula, _, after) in rows {
        check(&reopened, addr, formula, after);
    }
}

#[test]
fn replacing_text_with_numeric_zero_adds_a_discount_period() {
    // Only the numeric zero delays the receipt. A3 and the absent A4 are skipped.
    exercise(
        &[
            ("A1", N(-1000.0)),
            ("A2", Text("0".into())),
            ("A3", Boolean(true)),
            ("A5", N(1210.0)),
        ],
        ("A2", N(0.0)),
        4,
        &[
            ("B1", "NPV(10%,A2:A4,A5)", N(1100.0), N(1000.0)),
            ("B2", "IRR(A1:A5)", N(0.21), N(0.10)),
            ("B3", "MIRR(A1:A5,5%,8%)", N(0.21), N(0.10)),
            ("B4", "A1+NPV(B2,A2:A5)", N(0.0), N(0.0)),
        ],
    );
}

#[test]
fn npv_zero_periods_do_not_overflow_or_hide_input_errors() {
    // X20 discounts the two units at periods 1 and 3, giving 2 + 8
    // (or -2 - 8). Only a nonzero final amount needs the factor 2^1028.
    exercise(
        &[("A1", N(1.0))],
        ("A1", N(0.0)),
        5,
        &[
            (
                "B1",
                "NPV(-50%,{1,0,1},SEQUENCE(1024,1,0,0),A1)",
                error("#NUM!"),
                N(10.0),
            ),
            (
                "B2",
                "NPV(-150%,{1,0,1},SEQUENCE(1024,1,0,0),A1)",
                error("#NUM!"),
                N(-10.0),
            ),
            (
                "B3",
                "NPV(-50%,SEQUENCE(1024,1,0,0),1/A1)",
                error("#NUM!"),
                error("#DIV/0!"),
            ),
            ("B4", "NPV(-1,A1)", error("#DIV/0!"), error("#DIV/0!")),
            ("B5", "IFERROR(B1,0)", N(0.0), N(10.0)),
        ],
    );
}

#[test]
fn modified_return_uses_both_rates_and_propagates_an_input_error() {
    // The outlays cost 100 + 121/1.1^2 = 200 today. The receipts grow to
    // 50*1.2^2 + 194.2 = 266.2 in three periods, a 10% compound return.
    exercise(
        &[
            ("A1", N(-100.0)),
            ("A2", N(50.0)),
            ("A3", N(-121.0)),
            ("A4", N(194.2)),
        ],
        ("A3", error("#N/A")),
        3,
        &[
            ("B1", "MIRR(A1:A4,10%,20%)", N(0.1), error("#N/A")),
            ("B2", "FV(B1,3,0,-200)", N(266.2), error("#N/A")),
            ("B3", "NPV(0,A1:A4)", N(23.2), error("#N/A")),
        ],
    );
}

#[test]
fn moving_an_early_receipt_to_year_end_combines_same_day_cash_flows() {
    // March 15 is 73 days into the investment. At 1.1^5 - 1 annually,
    // the two receipts are each worth 1000 before the date edit.
    let start = ExcelDate::from_ymd(2023, 1, 1).unwrap();
    let early = ExcelDate::from_ymd_hms(2023, 3, 15, 12, 0, 0).unwrap();
    let end = ExcelDate::from_ymd(2024, 1, 1).unwrap();
    exercise(
        &[
            ("A1", N(-2000.0)),
            ("A2", N(1610.51)),
            ("A3", N(1100.0)),
            ("B1", Date(start)),
            ("B2", Date(end)),
            ("B3", Date(early)),
        ],
        ("B3", Date(end)),
        3,
        &[
            ("C1", "XIRR(A1:A3,B1:B3)", N(0.61051), N(0.355255)),
            ("C2", "XNPV(C1,A1:A3,B1:B3)", N(0.0), N(0.0)),
            (
                "C3",
                "XNPV(61.051%,A1:A3,B1:B3)",
                N(0.0),
                N(1100.0 / 1.61051 - 1000.0),
            ),
            ("C4", "NPV(0,A1:A3)", N(710.51), N(710.51)),
        ],
    );
}

#[test]
fn filling_a_missing_dated_amount_recovers_a_negative_annual_return() {
    exercise(
        &[
            ("A1", N(-100.0)),
            ("A3", N(81.0)),
            ("B1", N(40000.0)),
            ("B2", N(40365.0)),
            ("B3", N(40730.0)),
        ],
        ("A2", N(0.0)),
        4,
        &[
            ("C1", "XIRR(A1:A3,B1:B3,-5%)", error("#NUM!"), N(-0.1)),
            ("C2", "XNPV(50%,A1:A3,B1:B3)", error("#NUM!"), N(-64.0)),
            ("C3", "IRR(A1:A3)", N(-0.19), N(-0.1)),
            ("C4", "XNPV(C1,A1:A3,B1:B3)", error("#NUM!"), error("#NUM!")),
        ],
    );
}

#[test]
fn waiving_interest_reprices_the_loan_and_invalidates_cumulative_functions() {
    // The original principal payments are 3000, 3300 and 3630.
    // Periods two and three open with balances of 6930 and 3630.
    exercise(
        &[("A1", N(0.1)), ("A2", N(9930.0))],
        ("A1", N(0.0)),
        10,
        &[
            ("B1", "PMT(A1,3,A2)", N(-3993.0), N(-3310.0)),
            ("B2", "IPMT(A1,2,3,A2)", N(-693.0), N(0.0)),
            ("B3", "PPMT(A1,2,3,A2)", N(-3300.0), N(-3310.0)),
            ("B4", "ISPMT(A1,1,3,A2)", N(-662.0), N(0.0)),
            ("B5", "CUMIPMT(A1,3,A2,2,3,0)", N(-1056.0), error("#NUM!")),
            ("B6", "CUMPRINC(A1,3,A2,2,3,0)", N(-6930.0), error("#NUM!")),
            ("C1", "RATE(3,B1,A2)", N(0.1), N(0.0)),
            ("C2", "NPER(A1,B1,A2)", N(3.0), N(3.0)),
            ("C3", "PV(A1,3,B1)", N(9930.0), N(9930.0)),
            ("C4", "FV(A1,3,B1,A2)", N(0.0), N(0.0)),
        ],
    );
}

#[test]
fn semiannual_rate_edit_updates_the_schedule_and_implied_yield() {
    exercise(
        &[("A1", N(0.2))],
        ("A1", N(0.1)),
        7,
        &[
            ("A2", "A1/2", N(0.1), N(0.05)),
            ("A3", "A1/2", N(0.1), N(0.05)),
            ("B1", "FVSCHEDULE(10000,A2:A3)", N(12100.0), N(11025.0)),
            ("B2", "EFFECT(A1,2)", N(0.21), N(0.1025)),
            ("B3", "NOMINAL(B2,2)", N(0.2), N(0.1)),
            ("C1", "_xlfn.RRI(2,10000,B1)", N(0.1), N(0.05)),
            ("C2", "_xlfn.PDURATION(A2,10000,B1)", N(2.0), N(2.0)),
        ],
    );
}
