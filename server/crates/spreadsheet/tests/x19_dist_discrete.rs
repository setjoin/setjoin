//! X19 public workbook tests, with independent numeric and XLSX cache checks.
mod support;

use setjoin_spreadsheet::{CellValue, Workbook};
use support::{a1, replace_part_text};

fn evaluate(formula: &str) -> CellValue {
    let mut book = Workbook::with_sheet_name("Discrete").unwrap();
    book.set_formula(0, a1("A1"), formula).unwrap();
    book.evaluate_cell(0, a1("A1")).unwrap()
}

fn assert_number(actual: &CellValue, expected: f64, formula: &str) {
    let CellValue::Number(number) = actual else {
        panic!("{formula} returned {actual:?}");
    };
    // Relative even for tiny tails, exact for zero and integer results.
    let tolerance = if expected.fract() == 0.0 {
        0.0
    } else {
        5e-12 * expected.abs()
    };
    assert!(
        (number - expected).abs() <= tolerance,
        "{formula} returned {number}, expected {expected}"
    );
}

fn numbers(cases: &[(&str, f64)]) {
    for &(formula, expected) in cases {
        assert_number(&evaluate(formula), expected, formula);
    }
}

#[test]
fn binomial_endpoints_truncation_and_inverse_ties() {
    numbers(&[
        ("binom.dist(0,0,0,FALSE)", 1.0),
        ("BINOM.DIST(0,0,1,TRUE)", 1.0),
        ("BINOM.DIST(1,3,0,0)", 0.0),
        ("BINOM.DIST(1,3,0,1)", 1.0),
        ("BINOM.DIST(2,3,1,TRUE)", 0.0),
        ("BINOM.DIST(3,3,1,FALSE)", 1.0),
        ("BINOM.DIST(2.9,4.9,50%,FALSE)", 0.375),
        ("BINOM.DIST(2,4,0.5,TRUE)", 0.6875),
        ("BINOM.DIST.RANGE(4.9,0.5,1.1)", 0.25),
        ("BINOM.DIST.RANGE(4,0.5,1,)", 0.25),
        ("BINOM.DIST.RANGE(4,0.5,1.9,2.9)", 0.625),
        ("BINOM.DIST.RANGE(4,1,2,4)", 1.0),
        ("BINOM.DIST.RANGE(4,0,1,4)", 0.0),
        ("BINOM.INV(0,0.25,0.5)", 0.0),
        ("BINOM.INV(3.9,0.5,0.9)", 3.0),
        ("BINOM.INV(4,0.5,0.0625)", 0.0),
        ("BINOM.INV(4,0.5,0.6875)", 2.0),
        ("BINOM.INV(4,0.5,0.687500000000001)", 3.0),
        ("BINOM.INV(999,0.5,0.5)", 499.0),
        ("BINOM.INV(1000,0.5,BINOM.DIST(482,1000,0.5,TRUE))", 482.0),
    ]);
    for formula in ["BINOM.INV(3,0,0.9)", "BINOM.INV(3.9,1,0.1)"] {
        assert_eq!(
            evaluate(formula),
            CellValue::Error("#NUM!".into()),
            "{formula}"
        );
    }
}

#[test]
fn negative_fractional_counts_are_rejected_before_truncation() {
    for formula in [
        "BINOM.DIST(-0.5,4,0.5,0)",
        "BINOM.DIST.RANGE(4,0.5,-0.5,2)",
        "BINOM.INV(-0.5,0.5,0.5)",
        "POISSON.DIST(-0.5,1,1)",
        "HYPGEOM.DIST(-0.5,2,2,4,0)",
        "NEGBINOM.DIST(-0.5,2,0.5,0)",
        "PERMUT(4,-0.5)",
        "PERMUT(-0.5,0)",
        "PERMUTATIONA(-0.5,3)",
        "PERMUTATIONA(4,-0.5)",
    ] {
        assert_eq!(
            evaluate(formula),
            CellValue::Error("#NUM!".into()),
            "{formula}"
        );
    }
}

#[test]
fn small_binomial_preserves_extreme_tail_masses() {
    // Exact decimal references from C(50,25) * (p * (1-p))^25.
    numbers(&[
        ("BINOM.DIST(25,50,2e-13,FALSE)", 4.241636097773104e-304),
        ("BINOM.DIST(25,50,1e-13,FALSE)", 1.2641060643743e-311),
    ]);
}

#[test]
fn distributions_and_permutations_obey_support() {
    numbers(&[
        ("POISSON.DIST(0,0,FALSE)", 1.0),
        ("POISSON.DIST(1,0,FALSE)", 0.0),
        ("POISSON.DIST(0,0,TRUE)", 1.0),
        ("POISSON.DIST(2,0,TRUE)", 1.0),
        ("POISSON.DIST(2.9,2,FALSE)", 2.0 * (-2.0_f64).exp()),
        ("POISSON.DIST(2,2,TRUE)", 5.0 * (-2.0_f64).exp()),
        ("HYPGEOM.DIST(2.9,4.8,3.9,5.1,FALSE)", 0.6),
        ("HYPGEOM.DIST(3,4,3,5,TRUE)", 1.0),
        ("HYPGEOM.DIST(1,2,2,4,TRUE)", 5.0 / 6.0),
        ("HYPGEOM.DIST(4,4,4,4,FALSE)", 1.0),
        ("NEGBINOM.DIST(2.9,2.8,0.5,FALSE)", 0.1875),
        ("NEGBINOM.DIST(2,2,0.5,TRUE)", 0.6875),
        ("NEGBINOM.DIST(0,1,0,TRUE)", 0.0),
        ("NEGBINOM.DIST(0,1,1,FALSE)", 1.0),
        ("NEGBINOM.DIST(3,1,1,FALSE)", 0.0),
        ("NEGBINOM.DIST(3,1,1,TRUE)", 1.0),
        ("PERMUT(0,0)", 1.0),
        ("PERMUT(5.7,3.4)", 60.0),
        ("PERMUT(1000,2)", 999_000.0),
        ("PERMUTATIONA(0,0)", 1.0),
        ("PERMUTATIONA(0,3)", 0.0),
        ("PERMUTATIONA(2.7,5.1)", 32.0),
    ]);
}

#[test]
fn large_counts_and_small_tails() {
    // Integer combinations divided by exact powers for binomial cases.
    // Poisson references normalize a high-precision recurrence about k=1000.
    numbers(&[
        ("BINOM.DIST(50,100,0.5,0)", 0.07958923738717875),
        ("BINOM.DIST(500,1000,0.5,0)", 0.0252250181783608),
        ("BINOM.DIST(500,1000,0.5,1)", 0.5126125090891804),
        ("BINOM.DIST(3,1000,0.001,1)", 0.9810731665496396),
        ("BINOM.DIST.RANGE(1000,0.5,495,506)", 0.29550270944007506),
        ("BINOM.DIST.RANGE(1000,0.5,640,660)", 3.316102547230837e-19),
        ("BINOM.DIST.RANGE(1000,0.99,990,1000)", 0.5830408033010982),
        ("BINOM.INV(1000,0.5,0.95)", 526.0),
        ("BINOM.INV(1000,0.5,0.99)", 537.0),
        ("BINOM.DIST(0,1000,0.5,FALSE)", 2.0_f64.powi(-1000)),
        (
            "BINOM.DIST(500000,1000000,0.5,FALSE)",
            0.0007978843613317501,
        ),
        ("BINOM.DIST(10,1E12,0.5,TRUE)", 0.0),
        ("BINOM.INV(1000,0.5,1E-300)", 1.0),
        ("POISSON.DIST(1000,1000,0)", 0.012614611348721499),
        ("POISSON.DIST(1000,1000,1)", 0.5084093671685059),
        ("HYPGEOM.DIST(250,500,500,1000,0)", 0.05042481767316119),
        ("HYPGEOM.DIST(250,500,500,1000,1)", 0.5252124088365806),
        ("NEGBINOM.DIST(1000,1000,0.5,0)", 0.01783901114585432 / 2.0),
        ("NEGBINOM.DIST(999,1000,0.5,1)", 0.5),
    ]);
}

#[test]
fn prob_checks_shape_and_every_probability_even_outside_bounds() {
    numbers(&[
        ("PROB({2,1;3,2},{0.1,0.2;0.3,0.4},2)", 0.5),
        ("PROB({2,1;3,2},{0.1,0.2;0.3,0.4},1,2)", 0.7),
        ("PROB({1,2},{0,1},2,1)", 0.0),
        ("PROB({1,2},{0,1},2)", 1.0),
        ("PROB({1,2},{0,1},2,)", 1.0),
        ("PROB({1,2},{0.5,0.4999999999995},1)", 0.5),
        ("PROB({1,2},{0.5,0.5000000000005},1)", 0.5),
    ]);
    for (formula, error) in [
        ("PROB({1,2},{0.5;0.5},1)", "#N/A"),
        ("PROB({1,2},{1},1)", "#N/A"),
        ("PROB(#REF!,{0.5,0.5},1)", "#REF!"),
        ("PROB(B1:B2,C1:D1,0)", "#N/A"),
        ("PROB(B1:B2,C1:C2,0)", "#VALUE!"),
        ("PROB({1,2},{0.5,0.499999999998},1)", "#NUM!"),
        ("PROB({1,2},{0.5,0.500000000002},1)", "#NUM!"),
        ("PROB({1,2,3},{0.5,-0.1,0.6},1)", "#NUM!"),
        ("PROB({1,2},{0,1.1},1)", "#NUM!"),
        ("PROB({1,2},{1,#DIV/0!},1)", "#DIV/0!"),
        ("PROB({1,2},{1,\"bad\"},1)", "#VALUE!"),
    ] {
        assert_eq!(
            evaluate(formula),
            CellValue::Error(error.into()),
            "{formula}"
        );
    }
}

#[test]
fn domains_arity_errors_and_bounded_work() {
    for formula in [
        "BINOM.DIST(-1,4,0.5,1)",
        "BINOM.DIST(5,4,0.5,1)",
        "BINOM.DIST(0,-1,0.5,1)",
        "BINOM.DIST(0,1,-0.1,1)",
        "BINOM.DIST.RANGE(4,1.1,1)",
        "BINOM.DIST.RANGE(4,0.5,2,1)",
        "BINOM.DIST.RANGE(4,0.5,2,5)",
        "BINOM.INV(4,0.5,0)",
        "BINOM.INV(4,0.5,1)",
        "BINOM.INV(-1,0.5,0.1)",
        "BINOM.INV(4,2,0.5)",
        "POISSON.DIST(-1,1,1)",
        "POISSON.DIST(0,-0.1,1)",
        "HYPGEOM.DIST(0,0,2,4,1)",
        "HYPGEOM.DIST(0,1,0,4,0)",
        "HYPGEOM.DIST(0,1,1,0,1)",
        "HYPGEOM.DIST(1,4,3,5,1)",
        "HYPGEOM.DIST(3,2,3,5,0)",
        "HYPGEOM.DIST(3,3,2,5,1)",
        "HYPGEOM.DIST(1,6,2,5,0)",
        "HYPGEOM.DIST(1,1,6,5,1)",
        "NEGBINOM.DIST(-1,1,0.5,1)",
        "NEGBINOM.DIST(1,0,0.5,1)",
        "NEGBINOM.DIST(1,1,1.1,0)",
        "PERMUT(2,3)",
        "PERMUT(2,-1)",
        "PERMUT(171,171)",
        "PERMUT(1E200,2)",
        "PERMUTATIONA(10,309)",
        "PERMUTATIONA(-2,2)",
        "PERMUTATIONA(1,-1)",
        "PERMUT(1E30,1E30)",
        "BINOM.INV(1E30,0.5,0.2)",
        "POISSON.DIST(1E12,1E12,TRUE)",
    ] {
        assert_eq!(
            evaluate(formula),
            CellValue::Error("#NUM!".into()),
            "{formula}"
        );
    }
    for formula in [
        "PERMUT(1)",
        "PROB(1,1)",
        "BINOM.DIST(1,2,0.5)",
        "BINOM.DIST.RANGE(2,0.5,1,1,1)",
        "POISSON.DIST(1,1,\"bad\")",
        "BINOM.INV(\"bad\",0,0.5)",
        "NEGBINOM.DIST(B1:B2,1,1,1)",
    ] {
        assert_eq!(
            evaluate(formula),
            CellValue::Error("#VALUE!".into()),
            "{formula}"
        );
    }
    assert_eq!(
        evaluate("BINOM.DIST(1,2,#REF!,TRUE)"),
        CellValue::Error("#REF!".into())
    );
}

const FORMULAS: [(&str, &str, f64, f64); 11] = [
    ("C1", "A1+0", 1.0, 2.0),
    ("B1", "_xlfn.BINOM.DIST(C1,4,0.5,FALSE)", 0.25, 0.375),
    ("B2", "BINOM.DIST.RANGE(4,0.5,C1,3)", 0.875, 0.625),
    ("B3", "BINOM.INV(4,0.5,C1/4)", 1.0, 2.0),
    (
        "B4",
        "POISSON.DIST(C1,1,FALSE)",
        0.36787944117144233,
        0.18393972058572117,
    ),
    ("B5", "HYPGEOM.DIST(C1,2,2,4,FALSE)", 4.0 / 6.0, 1.0 / 6.0),
    ("B6", "NEGBINOM.DIST(C1,2,0.5,FALSE)", 0.25, 0.1875),
    ("B7", "PERMUT(4,C1)", 4.0, 12.0),
    ("B8", "PERMUTATIONA(4,C1)", 4.0, 16.0),
    ("B9", "PROB(D1:D3,E1:E3,C1)", 0.125, 0.375),
    ("F1", "PERMUT(7,1)", 7.0, 7.0),
];

fn check_book(book: &Workbook, edited: bool) {
    for (address, formula, initial, changed) in FORMULAS {
        let cell = book.cell(0, a1(address)).unwrap();
        assert_eq!(cell.formula.as_deref(), Some(formula));
        assert_eq!(cell.value, CellValue::Empty);
        let cached = cell.cached.as_ref().unwrap();
        assert_number(cached, if edited { changed } else { initial }, formula);
        assert_eq!(
            &book.evaluate_cell(0, a1(address)).unwrap(),
            cached,
            "{formula}"
        );
    }
    let error = book.cell(0, a1("B10")).unwrap();
    assert_eq!(error.formula.as_deref(), Some("PERMUT(1,C1)"));
    assert_eq!(
        error.cached,
        Some(if edited {
            CellValue::Error("#NUM!".into())
        } else {
            CellValue::Number(1.0)
        })
    );
}

#[test]
fn clean_and_poisoned_caches_edit_incremental_full_and_reopen() {
    let mut book = Workbook::with_sheet_name("Discrete").unwrap();
    for (address, n) in [
        ("A1", 1.0),
        ("D1", 1.0),
        ("D2", 2.0),
        ("D3", 3.0),
        ("E1", 0.125),
        ("E2", 0.375),
        ("E3", 0.5),
    ] {
        book.set_cell_value(0, a1(address), CellValue::Number(n))
            .unwrap();
    }
    for (address, formula, _, _) in FORMULAS {
        book.set_formula(0, a1(address), formula).unwrap();
    }
    book.set_formula(0, a1("B10"), "PERMUT(1,C1)").unwrap();
    let total = FORMULAS.len() + 1;
    assert_eq!(book.recalculate().unwrap().recalculated, total);
    check_book(&book, false);
    let clean = book.to_bytes().unwrap();
    let poisoned = replace_part_text(&clean, "xl/worksheets/sheet1.xml", |xml| {
        let mut output = String::new();
        let mut rest = xml;
        let mut count = 0;
        while let Some((formula, tail)) = rest.split_once("</f><v>") {
            output.push_str(formula);
            output.push_str("</f><v>-999</v>");
            rest = tail.split_once("</v>").unwrap().1;
            count += 1;
        }
        assert_eq!(count, total);
        output.push_str(rest);
        output
    });

    for (bytes, stale) in [(&clean, false), (&poisoned, true)] {
        let mut book = Workbook::from_bytes(bytes).unwrap();
        for (address, formula, initial, _) in FORMULAS {
            if stale {
                assert_eq!(
                    book.cell(0, a1(address)).unwrap().cached,
                    Some(CellValue::Number(-999.0))
                );
            }
            assert_number(
                &book.evaluate_cell(0, a1(address)).unwrap(),
                initial,
                formula,
            );
        }
        assert_eq!(book.recalculate_incremental().unwrap().recalculated, total);
        check_book(&book, false);
        book.set_cell_value(0, a1("A1"), CellValue::Number(2.0))
            .unwrap();
        // F1 has no dependency on A1. Every other formula follows C1.
        assert_eq!(
            book.recalculate_incremental().unwrap().recalculated,
            total - 1
        );
        check_book(&book, true);
        assert_eq!(book.recalculate().unwrap().recalculated, total);
        check_book(&book, true);
        let mut reopened = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
        check_book(&reopened, true);
        assert_eq!(
            reopened.recalculate_incremental().unwrap().recalculated,
            total
        );
        check_book(&reopened, true);
    }
}
