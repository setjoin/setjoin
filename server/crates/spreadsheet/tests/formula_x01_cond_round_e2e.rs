//! X01 (#1080) conditional totals and rounding across edits and XLSX reopen.

mod support;

use setjoin_spreadsheet::{CellValue, Workbook};
use support::a1;
use CellValue::{Empty, Error, Number as N, Text};

fn error(literal: &str) -> CellValue {
    Error(literal.into())
}

fn put(book: &mut Workbook, sheet: usize, addr: &str, value: CellValue) {
    book.set_cell_value(sheet, a1(addr), value).expect(addr);
}

// Restore the original input after reopening the edited workbook. This exercises
// both directions of a dependency change, including recovery from saved errors.
fn exercise(
    mut book: Workbook,
    (sheet, input, original, edited): (usize, &str, CellValue, CellValue),
    affected: usize,
    cases: &[(&str, &str, CellValue, CellValue)],
) {
    for (addr, formula, _, _) in cases {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    for (step, value) in [original.clone(), edited, original].into_iter().enumerate() {
        put(&mut book, sheet, input, value);
        let report = if step == 0 {
            book.recalculate().unwrap()
        } else {
            book.recalculate_incremental().unwrap()
        };
        assert!(!report.has_cycles());
        assert_eq!(report.total_formulas, cases.len());
        let expected_count = if step == 0 { cases.len() } else { affected };
        assert_eq!(report.recalculated, expected_count, "step {step}");

        let check = |book: &Workbook, phase: &str| {
            for (addr, formula, before, after) in cases {
                let expected = if step == 1 { after } else { before };
                let cell = book.cell(0, a1(addr)).expect(addr);
                assert_eq!(cell.formula.as_deref(), Some(*formula), "{addr}");
                assert_eq!(
                    cell.cached.as_ref(),
                    Some(expected),
                    "step {step} {phase} {addr} {formula}"
                );
            }
        };
        check(&book, "calculated");
        book = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
        check(&book, "reopened");
        let rebuilt = book.recalculate().unwrap();
        assert!(!rebuilt.has_cycles());
        assert_eq!(rebuilt.recalculated, cases.len());
        check(&book, "rebuilt");
    }
}

#[test]
fn sumif_expands_a_cross_sheet_anchor_in_both_dimensions() {
    let mut book = Workbook::new();
    let ledger = book.add_sheet("Ledger").unwrap();
    for (addr, code) in [("A1", "A*1"), ("B1", "AX1"), ("A2", "a*2"), ("B2", "A*3")] {
        put(&mut book, ledger, addr, Text(code.into()));
    }
    put(&mut book, ledger, "D4", N(10.0));
    put(&mut book, ledger, "E4", N(50.0));
    put(&mut book, ledger, "D5", N(8.0));

    // The escaped star excludes AX1. Only SUMIF expands D4 to D4:E5.
    exercise(
        book,
        (ledger, "E5", N(2.125), N(-3.125)),
        4,
        &[
            (
                "A1",
                r#"SUMIF(Ledger!A1:B2,"a~*?",Ledger!D4)"#,
                N(20.125),
                N(14.875),
            ),
            ("A2", "ROUND(A1,2)", N(20.13), N(14.88)),
            (
                "A3",
                r#"SUMIFS(Ledger!D4:E5,Ledger!A1:B2,"a~*?",Ledger!D4:E5,">0")"#,
                N(20.125),
                N(18.0),
            ),
            ("A4", "MROUND(A3,0.25)", N(20.25), N(18.0)),
            (
                "A5",
                r#"SUMIFS(Ledger!D4,Ledger!A1:B2,"a~*?")"#,
                error("#VALUE!"),
                error("#VALUE!"),
            ),
        ],
    );
}

#[test]
fn threshold_edit_selects_an_error_and_propagates_it_through_rounding() {
    let mut book = Workbook::new();
    for (row, status, units, amount) in [
        (1, "Paid", 2.0, N(-12.375)),
        (2, "PAID", 1.0, error("#N/A")),
        (3, "Hold", 3.0, N(100.0)),
    ] {
        put(&mut book, 0, &format!("A{row}"), Text(status.into()));
        put(&mut book, 0, &format!("B{row}"), N(units));
        put(&mut book, 0, &format!("C{row}"), amount);
    }
    exercise(
        book,
        (0, "D1", N(2.0), N(1.0)),
        5,
        &[
            ("E1", r#"SUMIF(B1:B3,">="&D1,C1)"#, N(87.625), error("#N/A")),
            (
                "E2",
                r#"SUMIFS(C1:C3,A1:A3,"paid",B1:B3,">="&D1)"#,
                N(-12.375),
                error("#N/A"),
            ),
            ("E3", "ROUND(E2,2)", N(-12.38), error("#N/A")),
            ("E4", "ROUNDDOWN(E2,2)", N(-12.37), error("#N/A")),
            ("E5", "ROUNDUP(E2,2)", N(-12.38), error("#N/A")),
        ],
    );
}

#[test]
fn converting_a_blank_to_zero_moves_only_its_amount_between_buckets() {
    let mut book = Workbook::new();
    put(&mut book, 0, "A2", N(0.0));
    put(&mut book, 0, "B1", N(3.0));
    put(&mut book, 0, "B2", N(5.0));
    put(&mut book, 0, "B3", N(11.0));
    exercise(
        book,
        (0, "A1", Empty, N(0.0)),
        5,
        &[
            ("C1", r#"SUMIF(A1:A3,"",B1)"#, N(14.0), N(11.0)),
            ("C2", r#"SUMIFS(B1:B3,A1:A3,"=0")"#, N(5.0), N(8.0)),
            ("C3", r#"SUMIF(A1:A3,"<>0",B1)"#, N(14.0), N(11.0)),
            ("C4", r#"SUMIFS(B1:B3,A1:A3,"<>")"#, N(5.0), N(8.0)),
            ("C5", "SUM(C1:C2)", N(19.0), N(19.0)),
        ],
    );
}

#[test]
fn negative_decimal_tie_and_its_neighbor_toward_zero() {
    exercise(
        Workbook::new(),
        (0, "A1", N(-1.005), N((-1.005_f64).next_up())),
        4,
        &[
            ("B1", "ROUND(A1,2)", N(-1.01), N(-1.0)),
            ("B2", "ROUNDDOWN(A1,2)", N(-1.0), N(-1.0)),
            ("B3", "ROUNDUP(A1,2)", N(-1.01), N(-1.01)),
            ("B4", "MROUND(A1,-0.01)", N(-1.01), N(-1.0)),
        ],
    );
}

#[test]
fn truncated_precision_and_multiple_sign_have_separate_error_rules() {
    exercise(
        Workbook::new(),
        (0, "A1", N(-1.9), N(16.0)),
        5,
        &[
            ("B1", "ROUND(-125,A1)", N(-130.0), error("#NUM!")),
            ("B2", "ROUNDDOWN(-125,A1)", N(-120.0), error("#NUM!")),
            ("B3", "ROUNDUP(-125,A1)", N(-130.0), error("#NUM!")),
            ("B4", "MROUND(125,A1)", error("#NUM!"), N(128.0)),
            ("B5", "MROUND(A1,0)", N(0.0), N(0.0)),
        ],
    );
}

#[test]
fn sparse_products_keep_positions_when_numeric_text_becomes_a_number() {
    let mut book = Workbook::new();
    put(&mut book, 0, "A1", N(2.0));
    put(&mut book, 0, "A4", N(-3.0));
    for (addr, weight) in [("B1", 3.0), ("B2", 4.0), ("B3", 10.0), ("B4", 2.0)] {
        put(&mut book, 0, addr, N(weight));
    }
    exercise(
        book,
        (0, "A2", Text("6".into()), N(6.0)),
        4,
        &[
            ("C1", "SUMPRODUCT(A1:A4,B1:B4)", N(0.0), N(24.0)),
            ("C2", "SUM(A1:A4)", N(-1.0), N(5.0)),
            ("C3", "SUMSQ(A1:A4)", N(13.0), N(49.0)),
            (
                "C4",
                "SUMPRODUCT(A1:A4,B1:B3)",
                error("#VALUE!"),
                error("#VALUE!"),
            ),
        ],
    );
}

#[test]
fn aggregate_options_separate_nested_subtotals_from_errors() {
    let mut book = Workbook::new();
    put(&mut book, 0, "A1", N(2.0));
    put(&mut book, 0, "A2", N(8.0));
    exercise(
        book,
        (0, "A4", N(4.0), error("#DIV/0!")),
        5,
        &[
            ("A3", "SUBTOTAL(9,A1:A2)", N(10.0), N(10.0)),
            ("B1", "SUBTOTAL(109,A1:A4)", N(14.0), error("#DIV/0!")),
            ("B2", "AGGREGATE(9,2,A1:A4)", N(14.0), N(10.0)),
            ("B3", "_xlfn.AGGREGATE(9,6,A1:A4)", N(24.0), N(20.0)),
            ("B4", "AGGREGATE(14,2,A1:A4,2)", N(4.0), N(2.0)),
            ("B5", "AGGREGATE(9,4,A1:A4)", N(24.0), error("#DIV/0!")),
        ],
    );
}
