//! X03 (#1082) circular and hyperbolic formulas across edits and XLSX reloads.

mod support;

use std::f64::consts::{FRAC_PI_6, PI};

use setjoin_spreadsheet::CellValue::{Error, Number, Text};
use setjoin_spreadsheet::{CellValue, Workbook};
use support::a1;

fn check(actual: &CellValue, expected: &CellValue, formula: &str, input: &CellValue) {
    if let (Number(got), Number(want)) = (actual, expected) {
        // A fixed absolute tolerance would let zero pass for a subnormal result.
        assert!(
            got.is_finite() && (got - want).abs() <= 2e-14 * want.abs(),
            "{formula} with A1={input:?} returned {got:e}, expected {want:e}"
        );
    } else {
        assert_eq!(actual, expected, "{formula} with A1={input:?}");
    }
}

fn exercise(inputs: [CellValue; 3], cases: &[(&str, &str, [CellValue; 3])]) {
    let mut book = Workbook::new();
    for &(addr, formula, _) in cases {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    // This independent formula should stay clean on both edits.
    book.set_formula(0, a1("Z1"), "COS(0)").unwrap();

    for (step, input) in inputs.into_iter().enumerate() {
        book.set_cell_value(0, a1("A1"), input.clone()).unwrap();
        let report = book.recalculate_incremental().unwrap();
        let affected = if step == 0 {
            cases.len() + 1
        } else {
            cases.len()
        };
        assert_eq!(report.total_formulas, cases.len() + 1);
        assert_eq!((report.dirty, report.recalculated), (affected, affected));
        assert!(!report.has_cycles());

        let verify = |snapshot: &Workbook| {
            for &(addr, formula, ref expected) in cases {
                let cell = snapshot.cell(0, a1(addr)).expect(addr);
                assert_eq!(cell.formula.as_deref(), Some(formula), "{addr}");
                check(
                    cell.cached.as_ref().expect(addr),
                    &expected[step],
                    formula,
                    &input,
                );
            }
            assert_eq!(
                snapshot.cell(0, a1("Z1")).unwrap().cached,
                Some(Number(1.0))
            );
        };
        verify(&book);
        book = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
        verify(&book);
        assert_eq!(book.recalculate().unwrap().recalculated, cases.len() + 1);
        verify(&book);
    }
}

fn div_zero() -> CellValue {
    Error("#DIV/0!".into())
}

fn num_error() -> CellValue {
    Error("#NUM!".into())
}

#[test]
fn hyperbolic_coordinates_trace_a_unit_circle_across_the_horizontal_axis() {
    // For x = +/-ln(5), (sech(x), tanh(x)) = (5/13, +/-12/13).
    // The 5-12-13 triangle fixes both the angle and all six circular ratios.
    let angle = 1.176_005_207_095_135;
    let log = 1.609_437_912_434_100_3;
    let odd = |x: f64| [Number(x), Number(0.0), Number(-x)];
    let even = |x: f64| [Number(x), Number(1.0), Number(x)];
    let pole = |x: f64| [Number(x), div_zero(), Number(-x)];
    exercise(
        [Number(5.0), Number(1.0), Number(0.2)],
        &[
            ("B1", "LN(A1)", odd(log)),
            ("B2", "_xlfn.SECH(B1)", even(5.0 / 13.0)),
            ("B3", "TANH(B1)", odd(12.0 / 13.0)),
            ("B4", "ATAN2(B2,B3)", odd(angle)),
            ("B5", "DEGREES(B4)", odd(67.380_135_051_959_57)),
            ("C1", "SIN(RADIANS(B5))", odd(12.0 / 13.0)),
            ("C2", "COS(B4)", even(5.0 / 13.0)),
            ("C3", "TAN(B4)", odd(12.0 / 5.0)),
            ("C4", "_xlfn.CSC(B4)", pole(13.0 / 12.0)),
            ("C5", "_xlfn.SEC(B4)", even(13.0 / 5.0)),
            ("C6", "_xlfn.COT(B4)", pole(5.0 / 12.0)),
            ("D1", "ASIN(B3)", odd(angle)),
            (
                "D2",
                "ACOS(B2)",
                [Number(angle), Number(0.0), Number(angle)],
            ),
            ("D3", "ATAN(SINH(B1))", odd(angle)),
            (
                "D4",
                "_xlfn.ACOT(C6)",
                [Number(angle), div_zero(), Number(PI - angle)],
            ),
            ("E1", "ATANH(C1)", odd(log)),
            ("E2", "ACOSH(C5)", [Number(log), Number(0.0), Number(log)]),
            ("E3", "ASINH(C3)", odd(log)),
            ("E4", "_xlfn.ACOTH(C4)", pole(log)),
        ],
    );
}

#[test]
fn reciprocal_fallbacks_retain_subnormal_values_when_sinh_and_cosh_overflow() {
    // At |x| = 711 both reciprocal magnitudes round to 2 * exp(-711).
    let tiny = 3.293_467_350_449_585e-309;
    let scaled = 0.329_346_735_044_958_5;
    exercise(
        [Number(711.0), Number(0.0), Number(-711.0)],
        &[
            ("B1", "SINH(A1)", [num_error(), Number(0.0), num_error()]),
            ("B2", "COSH(A1)", [num_error(), Number(1.0), num_error()]),
            (
                "B3",
                "_xlfn.COTH(A1)",
                [Number(1.0), div_zero(), Number(-1.0)],
            ),
            (
                "C1",
                "IFERROR(1/B1,_xlfn.CSCH(A1))",
                [Number(tiny), div_zero(), Number(-tiny)],
            ),
            (
                "C2",
                "IFERROR(1/B2,_xlfn.SECH(A1))",
                [Number(tiny), Number(1.0), Number(tiny)],
            ),
            (
                "D1",
                "C1*1E308",
                [Number(scaled), div_zero(), Number(-scaled)],
            ),
            (
                "D2",
                "C2*1E308",
                [Number(scaled), Number(1e308), Number(scaled)],
            ),
        ],
    );
}

#[test]
fn reciprocal_overflow_and_exact_zero_have_distinct_errors() {
    let results = || [num_error(), div_zero(), Number(-1e300)];
    exercise(
        [Number(1e-310), Number(0.0), Number(-1e-300)],
        &[
            ("B1", "COT(A1)", results()),
            ("B2", "COTH(A1)", results()),
            ("B3", "CSC(A1)", results()),
            ("B4", "CSCH(A1)", results()),
            (
                "C1",
                "ATAN2(B1,B2)",
                [num_error(), div_zero(), Number(-0.75 * PI)],
            ),
        ],
    );
}

#[test]
fn percentage_text_switches_inverse_domains_after_a_coercion_error() {
    let value_error = || Error("#VALUE!".into());
    exercise(
        [
            Text(" 50% ".into()),
            Text("50%%".into()),
            Text("200%".into()),
        ],
        &[
            (
                "B1",
                "ASIN(A1)",
                [Number(FRAC_PI_6), value_error(), num_error()],
            ),
            (
                "B2",
                "ACOSH(A1)",
                [num_error(), value_error(), Number(1.316_957_896_924_816_6)],
            ),
            (
                "B3",
                "ATANH(A1)",
                [Number(0.5 * 3.0_f64.ln()), value_error(), num_error()],
            ),
            (
                "B4",
                "ACOTH(A1)",
                [num_error(), value_error(), Number(0.5 * 3.0_f64.ln())],
            ),
            (
                "C1",
                "IFERROR(TANH(B3),COTH(B4))",
                [Number(0.5), value_error(), Number(2.0)],
            ),
        ],
    );
}
