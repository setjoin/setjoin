//! X15 (#1089) invariants across linked worksheet formulas and XLSX caches.

mod support;

use setjoin_spreadsheet::{CellAddr, CellValue, Workbook};
use support::a1;

fn with_observations(values: impl IntoIterator<Item = f64>) -> Workbook {
    let mut book = Workbook::new();
    for (row, value) in (1..).zip(values) {
        let addr = CellAddr::new(row, 1).expect("observation row");
        book.set_cell_value(0, addr, CellValue::Number(value))
            .expect("observation");
    }
    book
}

fn number(book: &mut Workbook, addr: &str, value: f64) {
    book.set_cell_value(0, a1(addr), CellValue::Number(value))
        .expect(addr);
}

fn formulas(book: &mut Workbook, cells: &[(&str, &str)]) {
    for &(addr, formula) in cells {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
}

fn check_numbers(book: &Workbook, cells: &[(&str, f64)]) {
    for &(addr, expected) in cells {
        let cell = book.cell(0, a1(addr)).expect(addr);
        let formula = cell.formula.as_deref().expect(addr);
        let value = cell.cached.as_ref().expect(formula);
        let CellValue::Number(actual) = value else {
            panic!("{addr} {formula} expected {expected}, got {value:?}");
        };
        assert!(
            (actual - expected).abs() <= 1e-12 * expected.abs().max(1.0),
            "{addr} {formula} expected {expected}, got {actual}"
        );
    }
}

#[test]
fn scaling_by_negative_two_quadruples_variance_and_reverses_ranks() {
    let mut book = with_observations([8.0, 2.0, 0.0, 2.0, 4.0]);
    for row in 1..=5 {
        book.set_formula(0, a1(&format!("B{row}")), &format!("10+E1*A{row}"))
            .expect("scaled score");
    }
    number(&mut book, "E1", 1.0);
    formulas(
        &mut book,
        &[
            ("C1", "VAR.P(B1:B5)"),
            ("C2", "VAR.S(B1:B5)"),
            ("C3", "PERCENTILE.INC(B1:B5,0.75)"),
            ("C4", "PERCENTILE.EXC(B1:B5,0.75)"),
            ("C5", "RANK.EQ(B2,B1:B5)"),
            ("C6", "RANK.AVG(B2,B1:B5)"),
            ("C7", "RANK.AVG(B2,B1:B5,1)"),
            ("C8", "PERCENTRANK.INC(B1:B5,B2)"),
            ("D1", "VAR.P(A1:A5)"),
        ],
    );

    // Adding ten leaves the variance of [0, 2, 2, 4, 8] unchanged.
    book.recalculate().expect("translated scores");
    check_numbers(
        &book,
        &[
            ("D1", 7.36),
            ("C1", 7.36),
            ("C2", 9.2),
            ("C3", 14.0),
            ("C4", 16.0),
            ("C5", 3.0),
            ("C6", 3.5),
            ("C7", 2.5),
            ("C8", 0.25),
        ],
    );

    // Sorted scores are now [-6, 2, 6, 6, 10]. Only D1 is independent of E1.
    number(&mut book, "E1", -2.0);
    let report = book.recalculate_incremental().expect("reversed scores");
    assert!(!report.has_cycles());
    assert_eq!(report.total_formulas, 14);
    assert_eq!(report.recalculated, 13);
    let reversed = [
        ("D1", 7.36),
        ("C1", 29.44),
        ("C2", 36.8),
        ("C3", 6.0),
        ("C4", 8.0),
        ("C5", 2.0),
        ("C6", 2.5),
        ("C7", 3.5),
        ("C8", 0.5),
    ];
    check_numbers(&book, &reversed);
    let bytes = book.to_bytes().expect("save scaled scores");
    let mut reopened = Workbook::from_bytes(&bytes).expect("open scaled scores");
    check_numbers(&reopened, &reversed);
    reopened.recalculate().expect("rebuild from formulas");
    check_numbers(&reopened, &reversed);
}

#[test]
fn percent_rank_inverts_interpolation_but_returns_the_first_position_of_a_tie() {
    let mut book = with_observations([12.0, 0.0, 16.0, 4.0, 8.0]);
    formulas(
        &mut book,
        &[
            ("B1", "PERCENTILE.INC(A1:A5,0.625)"),
            ("B2", "PERCENTILE.EXC(A1:A5,0.625)"),
            ("C1", "PERCENTRANK.INC(A1:A5,B1)"),
            ("C2", "PERCENTRANK.EXC(A1:A5,B2)"),
            ("D1", "RANK.EQ(B1,A1:A5,1)"),
            ("D2", "RANK.AVG(B2,A1:A5,1)"),
        ],
    );
    book.recalculate().expect("interpolated scores");
    check_numbers(
        &book,
        &[("B1", 10.0), ("B2", 11.0), ("C1", 0.625), ("C2", 0.625)],
    );
    for addr in ["D1", "D2"] {
        assert_eq!(
            book.effective_value(0, a1(addr)),
            Some(&CellValue::Error("#N/A".into())),
            "{addr}"
        );
    }

    // Both positions now fall inside the tied interval at ranks 3 and 4.
    number(&mut book, "A1", 8.0);
    book.recalculate_incremental().expect("tied scores");
    check_numbers(
        &book,
        &[
            ("B1", 8.0),
            ("B2", 8.0),
            ("C1", 0.5),
            ("C2", 0.5),
            ("D1", 3.0),
            ("D2", 3.5),
        ],
    );
}

#[test]
fn decimal_percentiles_snap_only_at_the_integer_position() {
    // 0.29 * 100 lands just below 29 in binary64. The large gap makes a
    // one-step position error visible even with the numeric tolerance.
    let mut book = with_observations((1..=101).map(|row| if row <= 29 { -1e12 } else { 0.0 }));
    formulas(
        &mut book,
        &[
            ("B1", "PERCENTILE.INC(A1:A101,0.29)"),
            ("B2", "PERCENTILE.EXC(A2:A100,0.29)"),
            ("B3", "PERCENTILE.INC(A1:A101,0.289)"),
            ("B4", "PERCENTILE.EXC(A2:A100,0.289)"),
            ("C1", "PERCENTRANK.INC(A1:A101,B1,2)"),
            ("C2", "PERCENTRANK.EXC(A2:A100,B2,2)"),
        ],
    );
    book.recalculate().expect("decimal positions");
    check_numbers(
        &book,
        &[
            ("B1", 0.0),
            ("B2", 0.0),
            ("B3", -1e11),
            ("B4", -1e11),
            ("C1", 0.29),
            ("C2", 0.29),
        ],
    );
}

#[test]
fn an_upstream_formula_error_propagates_through_the_sample_and_clears_on_repair() {
    let mut book = Workbook::new();
    number(&mut book, "A1", -3.0);
    number(&mut book, "A3", 5.0);
    number(&mut book, "A4", 9.0);
    number(&mut book, "D1", 0.0);
    formulas(
        &mut book,
        &[
            ("A2", "10/D1"),
            ("B1", "VAR.S(A1:A4)"),
            ("B2", "QUARTILE.INC(A1:A4,2)"),
            ("B3", "RANK.AVG(5,A1:A4)"),
            ("C1", "PERCENTRANK.EXC(A1:A4,B2)"),
        ],
    );
    book.recalculate()
        .expect("calculate with failed observation");
    for addr in ["A2", "B1", "B2", "B3", "C1"] {
        assert_eq!(
            book.effective_value(0, a1(addr)),
            Some(&CellValue::Error("#DIV/0!".into())),
            "{addr}"
        );
    }

    number(&mut book, "D1", 2.0);
    book.recalculate_incremental().expect("repair observation");
    check_numbers(
        &book,
        &[
            ("A2", 5.0),
            ("B1", 76.0 / 3.0),
            ("B2", 5.0),
            ("B3", 2.5),
            ("C1", 0.4),
        ],
    );
}
