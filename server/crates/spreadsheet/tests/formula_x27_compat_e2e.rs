//! X27 (#1101) legacy worksheet calls, their successors and XLSX caches.

mod support;

use setjoin_spreadsheet::{CellValue, Workbook};
use support::a1;
use CellValue::Number;

fn error(literal: &str) -> CellValue {
    CellValue::Error(literal.into())
}

fn check_round_trip(book: &Workbook, check: impl Fn(&Workbook)) {
    check(book);
    let bytes = book.to_bytes().expect("save calculated workbook");
    let mut reopened = Workbook::from_bytes(&bytes).expect("reopen XLSX");
    check(&reopened);
    let report = reopened.recalculate().expect("rebuild from saved inputs");
    assert!(!report.has_cycles());
    assert_eq!(report.recalculated, report.total_formulas);
    check(&reopened);
}

fn check_number(book: &Workbook, addr: &str, formula: &str, expected: f64) {
    let cell = book.cell(0, a1(addr)).expect(addr);
    assert_eq!(cell.formula.as_deref(), Some(formula), "{addr}");
    let Some(Number(actual)) = cell.cached.as_ref() else {
        panic!(
            "{addr} {formula} expected {expected}, got {:?}",
            cell.cached
        );
    };
    assert!(
        (actual - expected).abs() <= 2e-11 * expected.abs(),
        "{addr} {formula} expected {expected}, got {actual}"
    );
}

#[test]
fn legacy_and_successor_formulas_keep_their_signatures_and_results() {
    let mut book = Workbook::new();
    for (addr, value) in [
        ("A1", 2.0),
        ("A2", 4.0),
        ("A3", 6.0),
        ("A4", 4.0),
        ("B1", 2.0),
        ("B2", 6.0),
        ("B3", 10.0),
    ] {
        book.set_cell_value(0, a1(addr), Number(value)).unwrap();
    }

    // Both columns must independently match the expected value. In particular,
    // the missing cumulative flags and the chosen tails are part of the API.
    let exp_neg_one = (-1.0_f64).exp();
    let cases = [
        ("BETADIST(3,2,1,2,6)", "BETA.DIST(3,2,1,TRUE,2,6)", 0.0625),
        ("BETAINV(0.25,2,1,2,6)", "BETA.INV(0.25,2,1,2,6)", 4.0),
        ("BINOMDIST(2,5,0.5,TRUE)", "BINOM.DIST(2,5,0.5,TRUE)", 0.5),
        ("CRITBINOM(5,0.5,0.6)", "BINOM.INV(5,0.5,0.6)", 3.0),
        ("HYPGEOMDIST(1,2,2,5)", "HYPGEOM.DIST(1,2,2,5,FALSE)", 0.6),
        (
            "NEGBINOMDIST(2,3,0.5)",
            "NEGBINOM.DIST(2,3,0.5,FALSE)",
            0.1875,
        ),
        (
            "POISSON(2,1,FALSE)",
            "POISSON.DIST(2,1,FALSE)",
            exp_neg_one / 2.0,
        ),
        (
            "EXPONDIST(0.5,2,FALSE)",
            "EXPON.DIST(0.5,2,FALSE)",
            2.0 * exp_neg_one,
        ),
        (
            "GAMMADIST(2,2,2,FALSE)",
            "GAMMA.DIST(2,2,2,FALSE)",
            exp_neg_one / 2.0,
        ),
        (
            "GAMMAINV(0.5,1,3)",
            "GAMMA.INV(0.5,1,3)",
            3.0 * 2.0_f64.ln(),
        ),
        (
            "WEIBULL(2,3,2,FALSE)",
            "WEIBULL.DIST(2,3,2,FALSE)",
            1.5 * exp_neg_one,
        ),
        ("LOGNORMDIST(1,0,2)", "LOGNORM.DIST(1,0,2,TRUE)", 0.5),
        (
            "LOGINV(0.5,1,2)",
            "LOGNORM.INV(0.5,1,2)",
            std::f64::consts::E,
        ),
        (
            "NORMDIST(5,3,2,TRUE)",
            "NORM.DIST(5,3,2,TRUE)",
            0.8413447460685429,
        ),
        (
            "NORMINV(0.975,1,2)",
            "NORM.INV(0.975,1,2)",
            4.919927969080108,
        ),
        ("NORMSDIST(-1)", "NORM.S.DIST(-1,TRUE)", 0.15865525393145707),
        ("NORMSINV(0.025)", "NORM.S.INV(0.025)", -1.959963984540054),
        (
            "CONFIDENCE(0.05,3,9)",
            "CONFIDENCE.NORM(0.05,3,9)",
            1.959963984540054,
        ),
        ("CHIDIST(2,2)", "CHISQ.DIST.RT(2,2)", exp_neg_one),
        ("CHIINV(0.25,2)", "CHISQ.INV.RT(0.25,2)", 2.0 * 4.0_f64.ln()),
        ("FDIST(2,2,4)", "F.DIST.RT(2,2,4)", 0.25),
        ("FINV(0.25,2,4)", "F.INV.RT(0.25,2,4)", 2.0),
        ("TDIST(1,1,1)", "T.DIST.RT(1,1)", 0.25),
        ("TDIST(1,1,2)", "T.DIST.2T(1,1)", 0.5),
        ("TINV(0.5,1)", "T.INV.2T(0.5,1)", 1.0),
        (
            "CHITEST(A1:A3,{4;4;4})",
            "CHISQ.TEST(A1:A3,{4;4;4})",
            exp_neg_one,
        ),
        ("FTEST(A1:A3,B1:B3)", "F.TEST(A1:A3,B1:B3)", 0.4),
        // Paired differences 0, -2, -4 give |t| = sqrt(3) with two degrees of freedom.
        (
            "TTEST(A1:A3,B1:B3,2,1)",
            "T.TEST(A1:A3,B1:B3,2,1)",
            1.0 - 0.6_f64.sqrt(),
        ),
        ("ZTEST(A1:A4,3,2)", "Z.TEST(A1:A4,3,2)", 0.15865525393145707),
        (
            "COVAR(A1:A3,B1:B3)",
            "COVARIANCE.P(A1:A3,B1:B3)",
            16.0 / 3.0,
        ),
        ("MODE(A1:A4)", "MODE.SNGL(A1:A4)", 4.0),
        ("PERCENTILE(A1:A4,0.25)", "PERCENTILE.INC(A1:A4,0.25)", 3.5),
        ("QUARTILE(A1:A4,3)", "QUARTILE.INC(A1:A4,3)", 4.5),
        ("PERCENTRANK(A1:A4,4)", "PERCENTRANK.INC(A1:A4,4)", 0.333),
        ("RANK(4,A1:A4)", "RANK.EQ(4,A1:A4)", 2.0),
        ("STDEV(A1:A3)", "STDEV.S(A1:A3)", 2.0),
        ("STDEVP(A1:A3)", "STDEV.P(A1:A3)", (8.0_f64 / 3.0).sqrt()),
        ("VAR(A1:A3)", "VAR.S(A1:A3)", 4.0),
        ("VARP(A1:A3)", "VAR.P(A1:A3)", 8.0 / 3.0),
        ("CEILING(-5.25,-0.5)", "CEILING.MATH(-5.25,0.5,1)", -5.5),
        ("FLOOR(-5.25,-0.5)", "FLOOR.MATH(-5.25,0.5,1)", -5.0),
    ];
    for (row, &(legacy, modern, _)) in (1..).zip(&cases) {
        book.set_formula(0, a1(&format!("C{row}")), legacy).unwrap();
        book.set_formula(0, a1(&format!("D{row}")), modern).unwrap();
    }
    assert_eq!(book.recalculate().unwrap().recalculated, 2 * cases.len());
    check_round_trip(&book, |saved| {
        for (row, &(legacy, modern, expected)) in (1..).zip(&cases) {
            check_number(saved, &format!("C{row}"), legacy, expected);
            check_number(saved, &format!("D{row}"), modern, expected);
        }
    });
}

#[test]
fn paired_statistics_keep_row_alignment_when_a_gap_is_filled() {
    let mut book = Workbook::new();
    let data = book.add_sheet("Data").unwrap();
    // Only rows 1 and 4 are complete. B3 must never be paired with A2.
    for (addr, value) in [
        ("A1", 2.0),
        ("A2", 5.0),
        ("A4", 8.0),
        ("B1", 4.0),
        ("B3", 100.0),
        ("B4", 10.0),
    ] {
        book.set_cell_value(data, a1(addr), Number(value)).unwrap();
    }
    let covariance = "COVAR(Data!A1:A4,Data!B1:B4)";
    let paired = "TTEST(Data!A1:A4,Data!B1:B4,2,1)";
    let deviation = "STDEV(Data!A1:A4)";
    book.set_formula(0, a1("A1"), covariance).unwrap();
    book.set_formula(0, a1("A2"), paired).unwrap();
    book.set_formula(0, a1("A3"), deviation).unwrap();
    assert_eq!(book.recalculate().unwrap().recalculated, 3);
    check_round_trip(&book, |saved| {
        check_number(saved, "A1", covariance, 9.0);
        assert_eq!(saved.effective_value(0, a1("A2")), Some(&error("#DIV/0!")));
        check_number(saved, "A3", deviation, 3.0);
    });

    // Differences change from two identical values to [-2, 0, -2].
    // The paired test now has |t| = 2 with two degrees of freedom.
    book.set_cell_value(data, a1("B2"), Number(5.0)).unwrap();
    assert_eq!(book.recalculate_incremental().unwrap().recalculated, 2);
    check_round_trip(&book, |saved| {
        check_number(saved, "A1", covariance, 6.0);
        check_number(saved, "A2", paired, 1.0 - (2.0_f64 / 3.0).sqrt());
        check_number(saved, "A3", deviation, 3.0);
    });
}

#[test]
fn legacy_calls_reject_successor_arguments_and_preserve_error_types() {
    let mut book = Workbook::new();
    let cases = [
        ("A1", "BETADIST(3,2,1,TRUE,2,6)", "#VALUE!"),
        ("A2", "HYPGEOMDIST(1,2,2,5,FALSE)", "#VALUE!"),
        ("A3", "NEGBINOMDIST(2,3,0.5,FALSE)", "#VALUE!"),
        ("A4", "NORMSDIST(-1,TRUE)", "#VALUE!"),
        ("A5", "CEILING(-5.25,0.5,1)", "#VALUE!"),
        ("A6", "FLOOR(-5.25)", "#VALUE!"),
        ("A7", "TDIST(-1,1,1)", "#NUM!"),
        ("A8", "MODE(2,4,6)", "#N/A"),
        ("A9", "STDEV(4)", "#DIV/0!"),
        ("A10", "VARP(A7:A7)", "#NUM!"),
    ];
    for (addr, formula, _) in cases {
        book.set_formula(0, a1(addr), formula).unwrap();
    }
    assert_eq!(book.recalculate().unwrap().recalculated, cases.len());
    check_round_trip(&book, |saved| {
        for (addr, formula, expected) in cases {
            let cell = saved.cell(0, a1(addr)).expect(addr);
            assert_eq!(cell.formula.as_deref(), Some(formula), "{addr}");
            assert_eq!(cell.cached, Some(error(expected)), "{formula}");
        }
    });
}

#[test]
fn signed_significance_edits_propagate_errors_and_recover() {
    let mut book = Workbook::new();
    for (addr, formula) in [
        ("C1", "CEILING(A1,B1)"),
        ("D1", "FLOOR(A1,B1)"),
        ("E1", "C1-D1"),
        ("F1", "FLOOR(0.29,0.01)"),
        ("G1", "CEILING(0.07,0.01)"),
    ] {
        book.set_formula(0, a1(addr), formula).unwrap();
    }
    book.recalculate().unwrap();
    for (x, step, ceiling, floor, difference) in [
        (-5.25, 0.5, Number(-5.0), Number(-5.5), Number(0.5)),
        (-5.25, -0.5, Number(-5.5), Number(-5.0), Number(-0.5)),
        (5.25, -0.5, error("#NUM!"), error("#NUM!"), error("#NUM!")),
        (5.25, 0.0, Number(0.0), error("#DIV/0!"), error("#DIV/0!")),
        (0.0, 0.0, Number(0.0), Number(0.0), Number(0.0)),
        (5.25, 0.5, Number(5.5), Number(5.0), Number(0.5)),
    ] {
        book.set_cell_value(0, a1("A1"), Number(x)).unwrap();
        book.set_cell_value(0, a1("B1"), Number(step)).unwrap();
        assert_eq!(book.evaluate_cell(0, a1("E1")).unwrap(), difference);
        assert_eq!(book.recalculate_incremental().unwrap().recalculated, 3);
        check_round_trip(&book, |saved| {
            for (addr, expected) in [("C1", &ceiling), ("D1", &floor), ("E1", &difference)] {
                assert_eq!(
                    saved.effective_value(0, a1(addr)),
                    Some(expected),
                    "{addr} x={x} step={step}"
                );
            }
            assert_eq!(saved.effective_value(0, a1("F1")), Some(&Number(0.29)));
            assert_eq!(saved.effective_value(0, a1("G1")), Some(&Number(0.07)));
        });
    }
}
