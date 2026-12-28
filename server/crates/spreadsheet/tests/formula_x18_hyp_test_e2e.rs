//! X18 (#1092) significance tests and confidence intervals through worksheet formulas.

mod support;

use setjoin_spreadsheet::{CellValue, Workbook};
use support::a1;

fn cached<'a>(book: &'a Workbook, address: &str) -> &'a CellValue {
    book.cell(0, a1(address))
        .and_then(|cell| cell.cached.as_ref())
        .unwrap_or_else(|| panic!("missing result at {address}"))
}

fn check_number(book: &Workbook, address: &str, expected: f64) {
    let formula = book
        .cell(0, a1(address))
        .unwrap()
        .formula
        .as_deref()
        .unwrap();
    let result = cached(book, address);
    let CellValue::Number(actual) = result else {
        panic!("{address} ({formula}) returned {result:?}, expected {expected}");
    };
    assert!(
        (actual - expected).abs() <= 2e-12 * expected.abs(),
        "{address} ({formula}) returned {actual:e}, expected {expected:e}"
    );
}

fn check_formulas(cases: &[(&str, f64)]) {
    let mut book = Workbook::new();
    for &(formula, expected) in cases {
        book.set_formula(0, a1("A1"), formula).unwrap();
        book.recalculate().unwrap();
        check_number(&book, "A1", expected);
    }
}

#[test]
fn two_sided_tests_agree_with_interval_endpoints_after_alpha_edits() {
    let mut book = Workbook::new();
    for (address, value) in [("A1", 8.0), ("A2", 10.0), ("A3", 10.0), ("A4", 12.0)] {
        book.set_cell_value(0, a1(address), CellValue::Number(value))
            .unwrap();
    }
    // Test a mean of 8. The known sigma is 2 and the sample variance is 8/3.
    let formulas = [
        ("B2", "AVERAGE(A1:A4)"),
        ("B3", "COUNT(A1:A4)"),
        ("B4", "STDEV.S(A1:A4)"),
        ("C1", "2*Z.TEST(A1:A4,8,2)"),
        ("D1", "T.TEST(A1:A4,{8;8;8;8},2,1)"),
        ("C2", "_xlfn.CONFIDENCE.NORM(B1,2,B3)"),
        ("D2", "_xlfn.CONFIDENCE.T(B1,B4,B3)"),
        ("C3", "B2-C2"),
        ("D3", "B2-D2"),
        ("C4", "B2+C2"),
        ("D4", "B2+D2"),
        ("C5", "C1<B1"),
        ("D5", "D1<B1"),
        ("C6", "C3>8"),
        ("D6", "D3>8"),
    ];
    for (address, formula) in formulas {
        book.set_formula(0, a1(address), formula).unwrap();
    }

    // Independent normal and Student (df = 3) quantiles scaled by the standard errors.
    for (alpha, normal, student, reject_z, reject_t) in [
        (0.05, 1.959963984540054, 2.598456527250224, true, false),
        (0.01, 2.575829303548901, 4.7690824809062, false, false),
        (0.10, 1.6448536269514722, 1.9215131981960172, true, true),
    ] {
        book.set_cell_value(0, a1("B1"), CellValue::Number(alpha))
            .unwrap();
        book.recalculate_incremental().unwrap();
        check_number(&book, "C1", 0.04550026389635842);
        check_number(&book, "D1", 0.09172111331157184);
        for (col, margin, reject) in [("C", normal, reject_z), ("D", student, reject_t)] {
            check_number(&book, &format!("{col}2"), margin);
            check_number(&book, &format!("{col}3"), 10.0 - margin);
            check_number(&book, &format!("{col}4"), 10.0 + margin);
            for row in [5, 6] {
                let address = format!("{col}{row}");
                assert_eq!(
                    cached(&book, &address),
                    &CellValue::Boolean(reject),
                    "{address} at alpha {alpha}"
                );
            }
        }
    }

    let check_saved = |saved: &Workbook| {
        for (address, formula) in formulas {
            let cell = saved.cell(0, a1(address)).unwrap();
            assert_eq!(cell.formula.as_deref(), Some(formula), "{address}");
            assert_eq!(cached(saved, address), cached(&book, address), "{address}");
        }
    };
    let mut reopened = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
    check_saved(&reopened);
    reopened.recalculate().unwrap();
    check_saved(&reopened);
}

#[test]
fn paired_test_keeps_sparse_rows_aligned_during_recalculation() {
    let mut book = Workbook::new();
    // B2 and A4 have no partner. A5 must come from the current calculation.
    for (address, value) in [
        ("A1", 10.0),
        ("B1", 9.0),
        ("B2", 100.0),
        ("A3", 21.0),
        ("B3", 19.0),
        ("A4", 100.0),
        ("B5", 27.0),
    ] {
        book.set_cell_value(0, a1(address), CellValue::Number(value))
            .unwrap();
    }
    for (address, formula) in [
        ("A5", "B5+C1"),
        ("D1", "T.TEST(A1:A5,B1:B5,2,1)"),
        ("D2", "_xlfn.T.Test(B1:B5,A1:A5,1.9,1.5)"),
    ] {
        book.set_formula(0, a1(address), formula).unwrap();
    }
    // Differences [1, 2, 3] then [1, 2, 0]. For df = 2 the two-sided
    // probability is 1 - |t| / sqrt(t^2 + 2).
    for (difference, t_squared) in [(3.0, 12.0_f64), (0.0, 3.0)] {
        book.set_cell_value(0, a1("C1"), CellValue::Number(difference))
            .unwrap();
        assert_eq!(book.recalculate_incremental().unwrap().recalculated, 3);
        let p = 1.0 - (t_squared / (t_squared + 2.0)).sqrt();
        check_number(&book, "D1", p);
        check_number(&book, "D2", p / 2.0);
    }
}

#[test]
fn unequal_samples_distinguish_pooled_and_welch_at_five_percent() {
    // Means 2 and 6, variances 1 and 10. Integrating cos(theta)^(df-1)
    // from atan(|t|/sqrt(df)) to pi/2 and normalizing gives the t probabilities.
    // Pooled df = 6, Welch df = 98/19. The F(2,4) CDF at 0.1 is 1 - (20/21)^2.
    check_formulas(&[
        ("T.TEST({1,2,3},{2,4,6,8,10},2,2)", 0.0838646164570126),
        ("T.TEST({1,2,3},{2,4,6,8,10},2,3)", 0.0457758284387948),
        ("F.TEST({1,2,3},{2,4,6,8,10})", 82.0 / 441.0),
        ("F.TEST({2,4,6,8,10},{1,2,3})", 82.0 / 441.0),
    ]);
}

#[test]
fn small_right_tails_and_high_confidence_margins_retain_precision() {
    check_formulas(&[
        // Statistic 100 with (2-1)(3-1) = 2 degrees of freedom.
        (
            "CHISQ.TEST({50,0,25;0,50,25},{25,25,25;25,25,25})",
            (-50.0_f64).exp(),
        ),
        ("Z.TEST({8,10,10,12},8)", 0.00715293921771482),
        ("Z.TEST({8,10,10,12},12,2)", 0.9772498680518208),
        ("CONFIDENCE.NORM(1E-20,2,4.9)", 9.33604484923406),
        // At n = 2 the Student critical value is cot(pi * alpha / 2).
        ("CONFIDENCE.T(1E-20,SQRT(2),2.9)", 6.366197723675814e19),
    ]);
}

#[test]
fn invalid_samples_and_interval_parameters_return_worksheet_errors() {
    let mut book = Workbook::new();
    for (formula, error) in [
        ("CHISQ.TEST({1,2;3,4},{1,2,3,4})", "#N/A"),
        ("CHISQ.TEST({1,2;3,4},{1,2;0,4})", "#DIV/0!"),
        ("F.TEST({3,3,3},{1,2,3})", "#DIV/0!"),
        ("T.TEST({1,2},{2,3},0.9,2)", "#NUM!"),
        ("T.TEST({1,2},{2,3,4},2,1)", "#N/A"),
        ("Z.TEST({3,3,3},2)", "#NUM!"),
        ("Z.TEST({1,#N/A,3},2,1)", "#N/A"),
        ("CONFIDENCE.NORM(1,2,4)", "#NUM!"),
        ("CONFIDENCE.T(0.05,2,1.9)", "#DIV/0!"),
        ("CONFIDENCE.T(0.05,-2,4)", "#NUM!"),
    ] {
        book.set_formula(0, a1("A1"), formula).unwrap();
        assert_eq!(
            book.evaluate_cell(0, a1("A1")).unwrap(),
            CellValue::Error(error.into()),
            "{formula}"
        );
    }
}
