//! X15 (#1089) across worksheet edits, incremental recalculation and XLSX caches.

mod support;

use setjoin_spreadsheet::{CellValue, Workbook};
use support::a1;
use CellValue::{Boolean, Error, Number as N, Text};

fn error(literal: &str) -> CellValue {
    Error(literal.into())
}

fn check(book: &Workbook, addr: &str, formula: &str, expected: &CellValue) {
    let actual = book.effective_value(0, a1(addr)).expect(addr);
    match (actual, expected) {
        (N(x), N(y)) => assert!(
            (x - y).abs() <= 1e-12 * y.abs().max(1.0),
            "{formula} expected {y}, got {x}"
        ),
        _ => assert_eq!(actual, expected, "{formula}"),
    }
}

// Each result on the first sheet depends on the edited score, directly or
// through another result. Check the saved caches before rebuilding them.
fn check_edit(
    scores: &[(&str, CellValue)],
    edit: (&str, CellValue),
    cases: &[(&str, &str, CellValue, CellValue)],
) {
    let mut book = Workbook::new();
    let sheet = book.add_sheet("Scores").expect("input sheet");
    for (addr, value) in scores {
        book.set_cell_value(sheet, a1(addr), value.clone())
            .expect(addr);
    }
    for (addr, formula, _, _) in cases {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    let initial = book.recalculate().expect("initial calculation");
    assert_eq!(initial.recalculated, cases.len());
    assert!(!initial.has_cycles());
    for (addr, formula, before, _) in cases {
        check(&book, addr, formula, before);
    }

    book.set_cell_value(sheet, a1(edit.0), edit.1)
        .expect(edit.0);
    let report = book.recalculate_incremental().expect("edited scores");
    assert_eq!(report.recalculated, cases.len());
    assert!(!report.has_cycles());
    for (addr, formula, _, after) in cases {
        check(&book, addr, formula, after);
    }

    let bytes = book.to_bytes().expect("save edited workbook");
    let mut reopened = Workbook::from_bytes(&bytes).expect("reopen workbook");
    for (addr, formula, _, _) in cases {
        let cell = reopened.cell(0, a1(addr)).expect(addr);
        assert_eq!(cell.formula.as_deref(), Some(*formula), "{addr}");
        assert_eq!(
            cell.cached.as_ref(),
            book.effective_value(0, a1(addr)),
            "{formula}"
        );
    }
    reopened.recalculate().expect("rebuild from saved scores");
    for (addr, formula, _, after) in cases {
        check(&reopened, addr, formula, after);
    }
}

#[test]
fn converting_numeric_text_changes_which_scores_count_toward_variance() {
    // A variants see [2, 1, 0, 4] then [2, 1, 6, 4]. A3 stays blank.
    check_edit(
        &[
            ("A1", N(2.0)),
            ("A2", Boolean(true)),
            ("A4", Text("6".into())),
            ("A5", N(4.0)),
        ],
        ("A4", N(6.0)),
        &[
            ("B1", "VAR.S(Scores!A1:A5)", N(2.0), N(4.0)),
            ("B2", "VAR.P(Scores!A1:A5)", N(1.0), N(8.0 / 3.0)),
            ("B3", "VARA(Scores!A1:A5)", N(35.0 / 12.0), N(59.0 / 12.0)),
            ("B4", "VARPA(Scores!A1:A5)", N(35.0 / 16.0), N(59.0 / 16.0)),
            ("B5", "STDEV.S(Scores!A1:A5)", N(2_f64.sqrt()), N(2.0)),
        ],
    );
}

#[test]
fn moving_a_score_above_the_maximum_updates_both_interquartile_ranges() {
    // Sorted scores change from [-8, 4, 12, 20] to [-8, 12, 20, 28].
    check_edit(
        &[
            ("A1", N(20.0)),
            ("A2", N(4.0)),
            ("A3", N(-8.0)),
            ("A4", N(12.0)),
        ],
        ("A2", N(28.0)),
        &[
            ("B1", "QUARTILE.INC(Scores!A1:A4,1)", N(1.0), N(7.0)),
            ("B2", "QUARTILE.EXC(Scores!A1:A4,1)", N(-5.0), N(-3.0)),
            ("B3", "QUARTILE.INC(Scores!A1:A4,3)", N(14.0), N(22.0)),
            ("B4", "QUARTILE.EXC(Scores!A1:A4,3)", N(18.0), N(26.0)),
            ("C1", "B3-B1", N(13.0), N(15.0)),
            ("C2", "B4-B2", N(23.0), N(29.0)),
            ("C3", "PERCENTILE.INC(Scores!A1:A4,0.4)", N(5.6), N(13.6)),
            ("C4", "PERCENTILE.EXC(Scores!A1:A4,0.4)", N(4.0), N(12.0)),
            ("C5", "PERCENTILE.EXC(Scores!A1:A4,0.8)", N(20.0), N(28.0)),
        ],
    );
}

#[test]
fn percent_rank_uses_the_first_tie_then_interpolates_from_the_last() {
    // Moving 12 below both fours shifts their ascending positions from 2-3 to 3-4.
    check_edit(
        &[
            ("A1", N(9.0)),
            ("A2", N(4.0)),
            ("A3", N(1.0)),
            ("A4", N(4.0)),
            ("A5", N(7.0)),
            ("A6", N(12.0)),
        ],
        ("A6", N(1.0)),
        &[
            ("B1", "RANK.EQ(4,Scores!A1:A6)", N(4.0), N(3.0)),
            ("B2", "RANK.AVG(4,Scores!A1:A6,0)", N(4.5), N(3.5)),
            ("B3", "RANK.EQ(4,Scores!A1:A6,1)", N(2.0), N(3.0)),
            ("B4", "RANK.AVG(4,Scores!A1:A6,1)", N(2.5), N(3.5)),
            ("B5", "RANK.EQ(12,Scores!A1:A6)", N(1.0), error("#N/A")),
            ("C1", "PERCENTRANK.INC(Scores!A1:A6,4)", N(0.2), N(0.4)),
            (
                "C2",
                "PERCENTRANK.EXC(Scores!A1:A6,4,4)",
                N(0.1428),
                N(0.2857),
            ),
            ("C3", "PERCENTRANK.INC(Scores!A1:A6,5.5)", N(0.5), N(0.7)),
            ("C4", "PERCENTRANK.EXC(Scores!A1:A6,5.5)", N(0.5), N(0.642)),
            ("D1", "LARGE(Scores!A1:A6,2)", N(9.0), N(7.0)),
            ("D2", "SMALL(Scores!A1:A6,2)", N(4.0), N(1.0)),
        ],
    );
}

#[test]
fn adding_a_second_score_recovers_sample_variance_and_exclusive_percentiles() {
    check_edit(
        &[("A1", N(8.0))],
        ("A2", N(2.0)),
        &[
            ("B1", "VAR.S(Scores!A1:A2)", error("#DIV/0!"), N(18.0)),
            ("B2", "VAR.P(Scores!A1:A2)", N(0.0), N(9.0)),
            (
                "B3",
                "PERCENTILE.EXC(Scores!A1:A2,0.4)",
                error("#NUM!"),
                N(3.2),
            ),
            ("B4", "PERCENTRANK.INC(Scores!A1:A2,8)", N(0.0), N(1.0)),
            ("B5", "PERCENTRANK.EXC(Scores!A1:A2,8)", N(0.5), N(0.666)),
            ("B6", "RANK.AVG(2,Scores!A1:A2)", error("#N/A"), N(2.0)),
            (
                "B7",
                "QUARTILE.EXC(Scores!A1:A2,1)",
                error("#NUM!"),
                error("#NUM!"),
            ),
        ],
    );
}

#[test]
fn interpolation_and_standard_deviation_stay_finite_when_variance_overflows() {
    // After the edit even the distance between the endpoints exceeds f64::MAX.
    check_edit(
        &[("A1", N(1e308)), ("A2", N(1e308))],
        ("A2", N(-1e308)),
        &[
            ("B1", "VAR.P(Scores!A1:A2)", N(0.0), error("#NUM!")),
            ("B2", "STDEV.P(Scores!A1:A2)", N(0.0), N(1e308)),
            (
                "B3",
                "PERCENTILE.INC(Scores!A1:A2,0.75)",
                N(1e308),
                N(5e307),
            ),
            ("B4", "PERCENTRANK.INC(Scores!A1:A2,B3)", N(0.0), N(0.75)),
        ],
    );
}
