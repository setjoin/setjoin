//! X19 (#1093) discrete distributions, probability tables and worksheet errors.

mod support;

use setjoin_spreadsheet::{CellValue, Workbook};
use support::a1;
use CellValue::{Error, Number};

fn evaluate(formula: &str) -> CellValue {
    let mut book = Workbook::new();
    book.set_formula(0, a1("A1"), formula).expect(formula);
    book.evaluate_cell(0, a1("A1")).expect(formula)
}

#[test]
fn binomial_table_propagates_and_recovers_from_an_invalid_probability() {
    let mut book = Workbook::new();
    for (addr, k) in [("A1", 0.0), ("A2", 1.0), ("A3", 2.0), ("A4", 3.0)] {
        book.set_cell_value(0, a1(addr), Number(k)).unwrap();
    }
    book.set_cell_value(0, a1("D1"), Number(0.5)).unwrap();

    // Three trials at p = 1/2 and p = 1/4 have exact masses in eighths and
    // sixty-fourths. C3 finds the first fair-coin count whose CDF reaches C1.
    let cases = [
        ("B1", "BINOM.DIST(A1,3,D1,FALSE)", 0.125, 27.0 / 64.0),
        ("B2", "BINOM.DIST(A2,3,D1,FALSE)", 0.375, 27.0 / 64.0),
        ("B3", "BINOM.DIST(A3,3,D1,FALSE)", 0.375, 9.0 / 64.0),
        ("B4", "BINOM.DIST(A4,3,D1,FALSE)", 0.125, 1.0 / 64.0),
        ("C1", "PROB(A1:A4,B1:B4,0,1)", 0.5, 54.0 / 64.0),
        ("C2", "_xlfn.BINOM.DIST.RANGE(3,D1,0,1)", 0.5, 54.0 / 64.0),
        ("C3", "BINOM.INV(3,0.5,C1)", 1.0, 2.0),
    ];
    for (addr, formula, _, _) in cases {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    assert_eq!(book.recalculate().unwrap().recalculated, cases.len());
    for (addr, formula, initial, _) in cases {
        assert_eq!(
            book.effective_value(0, a1(addr)),
            Some(&Number(initial)),
            "{formula}"
        );
    }

    book.set_cell_value(0, a1("D1"), Number(1.25)).unwrap();
    assert_eq!(
        book.recalculate_incremental().unwrap().recalculated,
        cases.len()
    );
    let mut reopened = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
    for (addr, formula, _, _) in cases {
        let cell = reopened.cell(0, a1(addr)).expect(addr);
        assert_eq!(cell.formula.as_deref(), Some(formula));
        assert_eq!(cell.cached, Some(Error("#NUM!".into())), "{formula}");
    }

    reopened.recalculate().unwrap();
    assert_eq!(
        reopened.evaluate_cell(0, a1("C3")).unwrap(),
        Error("#NUM!".into())
    );
    reopened.set_cell_value(0, a1("D1"), Number(0.25)).unwrap();
    assert_eq!(
        reopened.recalculate_incremental().unwrap().recalculated,
        cases.len()
    );
    for (addr, formula, _, restored) in cases {
        assert_eq!(
            reopened.effective_value(0, a1(addr)),
            Some(&Number(restored)),
            "{formula}"
        );
    }
}

#[test]
fn point_masses_and_inclusive_cdfs_match_small_sample_spaces() {
    let exp_neg_three = (-3.0_f64).exp();
    for (formula, expected) in [
        ("BINOM.DIST(1,3,0.25,FALSE)", 27.0 / 64.0),
        ("BINOM.DIST(1,3,0.25,TRUE)", 54.0 / 64.0),
        ("BINOM.DIST.RANGE(3,0.25,2)", 9.0 / 64.0),
        ("POISSON.DIST(2.75,3,FALSE)", 4.5 * exp_neg_three),
        ("POISSON.DIST(2.75,3,TRUE)", 8.5 * exp_neg_three),
        // Drawing four of seven with five successes gives 10, 20, 5
        // possible samples for k = 2, 3, 4 respectively.
        ("HYPGEOM.DIST(3,4,5,7,FALSE)", 20.0 / 35.0),
        ("HYPGEOM.DIST(3,4,5,7,TRUE)", 30.0 / 35.0),
        // The third success ends the sequence. Zero, one and two failures
        // contribute 16, 36 and 54 parts per 1024.
        ("NEGBINOM.DIST(2,3,0.25,FALSE)", 54.0 / 1024.0),
        ("NEGBINOM.DIST(2,3,0.25,TRUE)", 106.0 / 1024.0),
    ] {
        let result = evaluate(formula);
        let Number(actual) = result else {
            panic!("{formula} returned {result:?}");
        };
        assert!(
            (actual - expected).abs() <= 5e-12 * expected,
            "{formula} returned {actual}, expected {expected}"
        );
    }
}

#[test]
fn discrete_domains_distinguish_endpoints_from_invalid_counts() {
    for (formula, expected) in [
        ("BINOM.DIST.RANGE(3,0,0,1)", 1.0),
        ("BINOM.DIST.RANGE(3,1,0,1)", 0.0),
        ("BINOM.INV(3,0.5,0.5000000000000001)", 2.0),
        ("POISSON.DIST(2,0,FALSE)", 0.0),
        ("POISSON.DIST(2,0,TRUE)", 1.0),
        ("NEGBINOM.DIST(2,3,0,TRUE)", 0.0),
        ("NEGBINOM.DIST(2,3,1,TRUE)", 1.0),
        ("PERMUT(3.9,2.9)", 6.0),
        ("PERMUTATIONA(3.9,2.9)", 9.0),
        ("PERMUTATIONA(3,4)", 81.0),
    ] {
        assert_eq!(evaluate(formula), Number(expected), "{formula}");
    }
    for formula in [
        "BINOM.DIST(4,3,0.25,TRUE)",
        "BINOM.DIST(0,3,-0.01,FALSE)",
        "BINOM.DIST.RANGE(3,0.25,2,1)",
        "BINOM.INV(3,0,0.5)",
        "BINOM.INV(3,1,0.5)",
        "BINOM.INV(3,0.5,0)",
        "BINOM.INV(3,0.5,1)",
        "POISSON.DIST(-0.25,3,FALSE)",
        "POISSON.DIST(2,-0.25,TRUE)",
        "HYPGEOM.DIST(1,4,5,7,TRUE)",
        "HYPGEOM.DIST(5,4,5,7,FALSE)",
        "NEGBINOM.DIST(2,0.9,0.25,FALSE)",
        "NEGBINOM.DIST(2,3,1.01,TRUE)",
        "PERMUT(3,4)",
        "PERMUTATIONA(3,-0.1)",
    ] {
        assert_eq!(evaluate(formula), Error("#NUM!".into()), "{formula}");
    }
}

#[test]
fn prob_checks_unselected_entries_and_the_total_independently() {
    // Within tolerance the selected mass is returned without normalization.
    assert_eq!(
        evaluate("PROB({1,2},{0.5,0.5000000000005},2)"),
        Number(0.5000000000005)
    );
    for formula in [
        "PROB({1,2},{0.5,0.500000000002},1)",
        "PROB({1,2},{0.5,0.499999999998},1)",
        // Both totals pass the tolerance, but the unselected entry is invalid.
        "PROB({1,2},{1,-0.0000000000005},1)",
        "PROB({1,2},{0,1.0000000000005},1)",
    ] {
        assert_eq!(evaluate(formula), Error("#NUM!".into()), "{formula}");
    }
}

#[test]
fn shape_arity_coercion_and_input_errors_keep_their_worksheet_literals() {
    for (formula, error) in [
        ("PROB({1,2},{0.5;0.5},1)", "#N/A"),
        ("PROB({1,2},{1,\"0\"},1)", "#VALUE!"),
        ("PROB({1,2},{1,#DIV/0!},1)", "#DIV/0!"),
        ("PROB({1,2},{0.5,0.5},#REF!)", "#REF!"),
        ("BINOM.DIST(1,3,0.25)", "#VALUE!"),
        ("POISSON.DIST(2,3,\"maybe\")", "#VALUE!"),
        ("NEGBINOM.DIST(2,3,#N/A,TRUE)", "#N/A"),
    ] {
        assert_eq!(evaluate(formula), Error(error.into()), "{formula}");
    }
}
