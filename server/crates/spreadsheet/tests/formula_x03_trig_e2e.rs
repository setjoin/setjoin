//! X03 (#1082) branch choices, reciprocal limits and recovery from domain errors.

mod support;

use std::f64::consts::{FRAC_PI_2, PI};

use setjoin_spreadsheet::CellValue::{Error, Number};
use setjoin_spreadsheet::{CellValue, Workbook};
use support::a1;

fn check(actual: &CellValue, expected: &CellValue, formula: &str) {
    if let (Number(got), Number(want)) = (actual, expected) {
        let tolerance = 1e-15_f64.max(2e-14 * want.abs());
        assert!(
            got.is_finite() && (got - want).abs() <= tolerance,
            "{formula} returned {got}, expected {want} within {tolerance}"
        );
    } else {
        assert_eq!(actual, expected, "{formula}");
    }
}

fn evaluate(formula: &str, expected: CellValue) {
    let mut book = Workbook::new();
    book.set_formula(0, a1("A1"), formula).expect(formula);
    let actual = book.evaluate_cell(0, a1("A1")).expect(formula);
    check(&actual, &expected, formula);
}

#[test]
fn third_quadrant_vector_and_inverse_principal_angles() {
    // The vector (-3, -4) has length 5. The inverse functions select
    // different branches even though they see ratios from the same triangle.
    let acute = 0.927_295_218_001_612_2;
    for (formula, expected) in [
        ("ATAN2(-3,-4)", acute - PI),
        ("SIN(ATAN2(-3,-4))", -4.0 / 5.0),
        ("COS(ATAN2(-3,-4))", -3.0 / 5.0),
        ("TAN(ATAN2(-3,-4))", 4.0 / 3.0),
        ("CSC(ATAN2(-3,-4))", -5.0 / 4.0),
        ("SEC(ATAN2(-3,-4))", -5.0 / 3.0),
        ("COT(ATAN2(-3,-4))", 3.0 / 4.0),
        ("ASIN(-4/5)", -acute),
        ("ACOS(-3/5)", PI - acute),
        ("ATAN(4/3)", acute),
        ("_xlfn.ACOT(-3/4)", PI - acute),
        ("DEGREES(ATAN2(-3,-4))", -126.869_897_645_844_02),
        ("RADIANS(-270)", -3.0 * FRAC_PI_2),
        ("ATAN2(-1,1E-12)", PI - 1e-12),
        ("ATAN2(-1,-1E-12)", -PI + 1e-12),
        ("ATAN2(-1,-0)", PI),
    ] {
        evaluate(formula, Number(expected));
    }
}

#[test]
fn negative_log_three_has_exact_hyperbolic_ratios() {
    // exp(x) = 1/3 and exp(-x) = 3 give independent rational references.
    let ln_three = 3.0_f64.ln();
    for (formula, expected) in [
        ("SINH(-LN(3))", -4.0 / 3.0),
        ("COSH(-LN(3))", 5.0 / 3.0),
        ("TANH(-LN(3))", -4.0 / 5.0),
        ("_xlfn.CSCH(-LN(3))", -3.0 / 4.0),
        ("_xlfn.SECH(-LN(3))", 3.0 / 5.0),
        ("_xlfn.COTH(-LN(3))", -5.0 / 4.0),
        ("ASINH(-4/3)", -ln_three),
        ("ACOSH(5/3)", ln_three),
        ("ATANH(-4/5)", -ln_three),
        ("ACOTH(-5/4)", -ln_three),
    ] {
        evaluate(formula, Number(expected));
    }
}

#[test]
fn prefixed_reciprocals_enforce_the_open_magnitude_limit() {
    // The decimal input rounds to the binary64 neighbour of -2^27 toward zero.
    for (name, inside) in [
        ("COT", 0.846_108_809_849_829_3),
        ("CSC", 1.309_923_706_978_957_8),
        ("SEC", 1.548_174_054_837_519_4),
        ("COTH", -1.0),
        ("CSCH", 0.0),
        ("SECH", 0.0),
    ] {
        evaluate(
            &format!("_xlfn.{name}(-134217727.99999999)"),
            Number(inside),
        );
        for limit in ["-134217728", "134217728"] {
            evaluate(&format!("_xlfn.{name}({limit})"), Error("#NUM!".into()));
        }
    }
}

#[test]
fn nested_calls_preserve_the_first_worksheet_error() {
    for (formula, error) in [
        ("SIN(ACOS(-1.01))", "#NUM!"),
        ("COS(ASIN(1.01))", "#NUM!"),
        ("COSH(ACOSH(-1))", "#NUM!"),
        ("TANH(SINH(1000))", "#NUM!"),
        ("ATAN2(SIN(0),TANH(0))", "#DIV/0!"),
        ("_xlfn.COT(ASIN(0))", "#DIV/0!"),
        ("_xlfn.CSC(ACOS(1))", "#DIV/0!"),
        ("_xlfn.COTH(ATANH(0))", "#DIV/0!"),
        ("_xlfn.CSCH(ACOSH(1))", "#DIV/0!"),
        ("ATAN2(ASIN(2),COT(0))", "#NUM!"),
        ("ATAN2(COT(0),ASIN(2))", "#DIV/0!"),
        ("ATAN2(1,ACOSH(#N/A))", "#N/A"),
        ("SIN(ATAN2(1))", "#VALUE!"),
        (r#"ASINH(COS("bad"))"#, "#VALUE!"),
    ] {
        evaluate(formula, Error(error.into()));
    }
}

#[test]
fn inverse_hyperbolic_domains_switch_across_edits_and_xlsx_reopen() {
    let mut book = Workbook::new();
    let inputs = book.add_sheet("Inputs").unwrap();
    let formulas = [
        ("A1", "ATANH(Inputs!A1)"),
        ("B1", "_xlfn.ACOTH(Inputs!A1)"),
        ("C1", "IFERROR(A1,B1)"),
        ("D1", "SINH(C1)"),
    ];
    for (addr, formula) in formulas {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    book.set_formula(0, a1("E1"), "COS(0)").unwrap();
    book.recalculate().unwrap();

    let log = 3.0_f64.ln();
    let num = || Error("#NUM!".into());
    for (input, expected) in [
        (0.8, [Number(log), num(), Number(log), Number(4.0 / 3.0)]),
        (1.0, [num(), num(), num(), num()]),
        (1.25, [num(), Number(log), Number(log), Number(4.0 / 3.0)]),
        (
            -1.25,
            [num(), Number(-log), Number(-log), Number(-4.0 / 3.0)],
        ),
        (-1.0, [num(), num(), num(), num()]),
        (
            -0.8,
            [Number(-log), num(), Number(-log), Number(-4.0 / 3.0)],
        ),
    ] {
        book.set_cell_value(inputs, a1("A1"), Number(input))
            .unwrap();
        let report = book.recalculate_incremental().unwrap();
        assert_eq!(report.recalculated, formulas.len(), "input {input}");
        let check_snapshot = |snapshot: &Workbook| {
            for ((addr, formula), want) in formulas.into_iter().zip(&expected) {
                let cell = snapshot.cell(0, a1(addr)).expect(addr);
                assert_eq!(cell.formula.as_deref(), Some(formula));
                check(cell.cached.as_ref().expect(addr), want, formula);
            }
        };
        check_snapshot(&book);
        book = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
        check_snapshot(&book);
        assert_eq!(book.recalculate().unwrap().recalculated, formulas.len() + 1);
        check_snapshot(&book);
    }
}
