//! X02 (#1081) boundary crossings through worksheet edits and XLSX caches.

mod support;

use setjoin_spreadsheet::{CellValue, Workbook};
use support::a1;
use CellValue::{Error, Number as N, Text};

fn num_error() -> CellValue {
    Error("#NUM!".into())
}

fn check(actual: &CellValue, expected: &CellValue, formula: &str, input: f64) {
    assert_eq!(actual, expected, "{formula} with A1={input:e}");
    // CellValue equality alone cannot distinguish the two signs of zero.
    if let N(0.0) = expected {
        assert!(
            matches!(actual, N(n) if n.is_sign_positive()),
            "{formula} returned negative zero with A1={input:e}"
        );
    }
}

// Each formula depends on A1, sometimes via another formula. Cross the
// boundary and come back so an error cached on either side must be cleared.
fn cross_boundary(initial: f64, edited: f64, cases: &[(&str, &str, CellValue, CellValue)]) {
    let mut book = Workbook::new();
    for (addr, formula, _, _) in cases {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }

    for (step, input) in [initial, edited, initial].into_iter().enumerate() {
        book.set_cell_value(0, a1("A1"), N(input)).unwrap();
        let report = if step == 0 {
            book.recalculate().unwrap()
        } else {
            book.recalculate_incremental().unwrap()
        };
        assert!(!report.has_cycles());
        assert_eq!(report.recalculated, cases.len());

        let verify = |workbook: &Workbook| {
            for (addr, formula, before, after) in cases {
                let expected = if step == 1 { after } else { before };
                let cell = workbook.cell(0, a1(addr)).expect(formula);
                assert_eq!(cell.formula.as_deref(), Some(*formula));
                let cached = cell.cached.as_ref().expect(formula);
                check(cached, expected, formula, input);
            }
        };
        verify(&book);
        let mut reopened = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
        verify(&reopened);
        assert_eq!(reopened.recalculate().unwrap().recalculated, cases.len());
        verify(&reopened);
    }
}

#[test]
fn underflowing_ratio_keeps_direction_and_negative_math_mode() {
    cross_boundary(
        1e-300,
        -1e-300,
        &[
            ("B1", "CEILING.PRECISE(A1,-1e300)", N(1e300), N(0.0)),
            ("B2", "FLOOR.PRECISE(A1,-1e300)", N(0.0), N(-1e300)),
            ("B3", "ISO.CEILING(A1,1e300)", N(1e300), N(0.0)),
            (
                "B4",
                "_xlfn.CEILING.MATH(A1,-1e300,-2)",
                N(1e300),
                N(-1e300),
            ),
            ("B5", "_xlfn.FLOOR.MATH(A1,-1e300,-2)", N(0.0), N(0.0)),
            ("B6", "SIGN(A1)", N(1.0), N(-1.0)),
        ],
    );
}

#[test]
fn only_overflow_of_the_final_rounded_multiple_is_an_error() {
    // With a half-unit step even the ratio overflows. With a large step
    // the ratio fits, but the second multiple is outside the finite range.
    cross_boundary(
        0.5,
        1e308,
        &[
            ("B1", "CEILING.MATH(1.7e308,A1)", N(1.7e308), num_error()),
            ("B2", "FLOOR.MATH(-1.7e308,A1)", N(-1.7e308), num_error()),
            ("B3", "ISO.CEILING(-1.7e308,A1)", N(-1.7e308), N(-1e308)),
            ("B4", "FLOOR.PRECISE(1.7e308,A1)", N(1.7e308), N(1e308)),
            ("B5", "QUOTIENT(1.7e308,A1)", num_error(), N(1.0)),
            ("B6", "MOD(1.7e308,A1)", num_error(), N(1.7e308 - 1e308)),
            ("C1", "ABS(B2)", N(1.7e308), num_error()),
            (
                "C2",
                "PRODUCT(A1,PI())",
                N(std::f64::consts::FRAC_PI_2),
                num_error(),
            ),
        ],
    );
}

#[test]
fn adjacent_negative_decimal_is_not_an_exact_multiple() {
    // The next float toward zero leaves a positive remainder of 3 * 2^-55.
    cross_boundary(
        -0.3,
        (-0.3_f64).next_up(),
        &[
            ("B1", "QUOTIENT(A1,-0.1)", N(3.0), N(2.0)),
            ("B2", "MOD(A1,0.1)", N(0.0), N(3.0 * f64::EPSILON / 8.0)),
            ("B3", "CEILING.PRECISE(A1,0.1)", N(-0.3), N(-0.2)),
            ("B4", "FLOOR.MATH(A1,-0.1,1)", N(-0.3), N(-0.2)),
            ("B5", "TRUNC(A1,2)", N(-0.3), N(-0.29)),
            ("C1", "SIGN(B2)", N(0.0), N(1.0)),
        ],
    );
}

#[test]
fn truncation_at_the_outermost_decimal_positions_preserves_subnormals() {
    let smallest = -f64::from_bits(1);
    cross_boundary(
        smallest,
        -f64::MAX,
        &[
            ("B1", "TRUNC(A1,323)", N(0.0), N(-f64::MAX)),
            ("B2", "TRUNC(A1,324)", N(smallest), N(-f64::MAX)),
            ("B3", "TRUNC(A1,-308)", N(0.0), N(-1e308)),
            ("B4", "TRUNC(A1,-309)", N(0.0), N(0.0)),
            ("B5", "INT(A1)", N(-1.0), N(-f64::MAX)),
            ("C1", "SIGN(B2)", N(-1.0), N(-1.0)),
        ],
    );
}

#[test]
fn parity_and_radix_conversion_at_the_last_consecutive_odd_integer() {
    let odd = 9_007_199_254_740_991.0;
    let even = 9_007_199_254_740_992.0;
    cross_boundary(
        odd,
        even,
        &[
            (
                "B1",
                "_xlfn.BASE(A1,16)",
                Text("1FFFFFFFFFFFFF".into()),
                num_error(),
            ),
            ("C1", "_xlfn.DECIMAL(B1,16)", N(odd), num_error()),
            ("B2", "ODD(-A1)", N(-odd), num_error()),
            ("B3", "EVEN(-A1)", N(-even), N(-even)),
            ("B4", "MOD(A1,2)", N(1.0), N(0.0)),
        ],
    );
}

#[test]
fn numeral_transforms_propagate_distinct_length_errors() {
    let padded = Text(format!("{}Z", "0".repeat(254)));
    cross_boundary(
        255.0,
        256.0,
        &[
            ("B1", "BASE(35,36,A1)", padded, num_error()),
            ("C1", "DECIMAL(B1,36)", N(35.0), num_error()),
            ("B2", r#"DECIMAL(REPT("0",A1),2)"#, N(0.0), num_error()),
            (
                "B3",
                "ARABIC(REPT(ROMAN(1000),A1))",
                N(255_000.0),
                Error("#VALUE!".into()),
            ),
        ],
    );
}

#[test]
fn overflow_in_a_referenced_power_reaches_the_range_product() {
    // 2^1023 is finite and its reciprocal is subnormal. At 2^1024
    // the reciprocal still fits, but the positive power overflows.
    let large = f64::from_bits(0x7fe0_0000_0000_0000);
    let tiny = f64::MIN_POSITIVE / 2.0;
    cross_boundary(
        1023.0,
        1024.0,
        &[
            ("B1", "POWER(2,A1)", N(large), num_error()),
            ("B2", "POWER(2,-A1)", N(tiny), N(tiny / 2.0)),
            ("C1", "PRODUCT(B1:B2)", N(1.0), num_error()),
            ("D1", "IFERROR(C1,-1)", N(1.0), N(-1.0)),
        ],
    );
}

#[test]
fn zero_and_negative_inputs_keep_distinct_domain_errors() {
    let div_zero = Error("#DIV/0!".into());
    cross_boundary(
        0.0,
        -1.0,
        &[
            ("B1", "POWER(A1,-1)", div_zero.clone(), N(-1.0)),
            ("B2", "POWER(A1,0)", num_error(), N(1.0)),
            ("B3", "SQRT(A1)", N(0.0), num_error()),
            ("B4", "SQRTPI(A1)", N(0.0), num_error()),
            ("B5", "LOG(1+A1,1)", div_zero, num_error()),
            ("B6", "LN(1+A1)", N(0.0), num_error()),
            ("B7", "LOG10(1+A1)", N(0.0), num_error()),
            ("C1", "EXP(B6)", N(1.0), num_error()),
        ],
    );
}
