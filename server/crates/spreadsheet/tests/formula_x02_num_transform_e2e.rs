//! X02 (#1081) cross-sheet transforms with stale and refreshed XLSX caches.

mod support;

use std::f64::consts::{LN_2, LOG10_2, PI};

use setjoin_spreadsheet::{CalcMode, CellValue, Result, Workbook};
use support::a1;
use CellValue::{Error, Number as N, Text};

fn check(formula: &str, actual: &CellValue, expected: &CellValue) {
    if let (N(got), N(want)) = (actual, expected) {
        if *want == 0.0 {
            assert_eq!(got.to_bits(), 0, "{formula} expected positive zero");
            return;
        }
        let name = formula.split_once('(').unwrap().0;
        if matches!(
            name,
            "EXP" | "LN" | "LOG" | "LOG10" | "POWER" | "SQRT" | "SQRTPI"
        ) {
            assert!(
                (got - want).abs() <= 2e-15 * want.abs(),
                "{formula} gave {got}, expected {want}"
            );
            return;
        }
    }
    assert_eq!(actual, expected, "{formula}");
}

// Each row gives the expected results for the three successive values of Inputs!A1.
// Restore the first input to check recovery from cached errors and type changes.
fn exercise(inputs: [CellValue; 3], rows: &[(&str, &str, [CellValue; 3])]) -> Result<()> {
    let mut book = Workbook::new();
    let source = book.add_sheet("Inputs")?;
    book.set_calc_mode(CalcMode::Manual)?;
    book.set_cell_value(source, a1("A1"), inputs[0].clone())?;
    book.set_formula(0, a1("Z1"), "PI()")?;
    for (address, formula, _) in rows {
        book.set_formula(0, a1(address), formula)?;
    }

    let verify = |book: &Workbook, state: usize| {
        assert_eq!(book.cell(0, a1("Z1")).unwrap().cached, Some(N(PI)));
        for (address, formula, expected) in rows {
            let cell = book.cell(0, a1(address)).expect(address);
            assert_eq!(cell.formula.as_deref(), Some(*formula));
            check(
                formula,
                cell.cached.as_ref().expect(formula),
                &expected[state],
            );
        }
    };

    let total = rows.len() + 1;
    assert_eq!(book.recalculate()?.recalculated, total);
    verify(&book, 0);
    for (before, after) in [(0, 1), (1, 2), (2, 0)] {
        book.set_cell_value(source, a1("A1"), inputs[after].clone())?;
        assert!(!book.is_stale(0, a1("Z1")));

        // Save before calculating. The new input and the old display values coexist.
        let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
        assert_eq!(reopened.calc_mode(), CalcMode::Manual);
        assert_eq!(
            reopened.cell(source, a1("A1")).unwrap().value,
            inputs[after]
        );
        verify(&reopened, before);
        let (address, formula, expected) = rows.last().unwrap();
        assert!(reopened.is_stale(0, a1(address)));
        check(
            formula,
            &reopened.evaluate_cell(0, a1(address))?,
            &expected[after],
        );
        verify(&reopened, before);

        let report = book.recalculate_incremental()?;
        assert!(!report.has_cycles());
        assert_eq!(report.total_formulas, total);
        assert_eq!(
            (report.dirty, report.recalculated),
            (rows.len(), rows.len())
        );
        verify(&book, after);
        assert_eq!(book.recalculate_incremental()?.recalculated, 0);
        verify(&Workbook::from_bytes(&book.to_bytes()?)?, after);

        assert_eq!(reopened.recalculate()?.recalculated, total);
        verify(&reopened, after);
    }
    Ok(())
}

#[test]
fn rounding_uses_absolute_steps_but_remainders_follow_the_divisor() -> Result<()> {
    let div = Error("#DIV/0!".into());
    exercise(
        [N(-2.0), N(0.0), N(2.0)],
        &[
            (
                "B1",
                "_xlfn.ceiling.math(-5.25,Inputs!A1,1)",
                [N(-6.0), N(0.0), N(-6.0)],
            ),
            (
                "B2",
                "FLOOR.MATH(-5.25,Inputs!A1,-1)",
                [N(-4.0), N(0.0), N(-4.0)],
            ),
            (
                "B3",
                "CEILING.PRECISE(-5.25,Inputs!A1)",
                [N(-4.0), N(0.0), N(-4.0)],
            ),
            (
                "B4",
                "FLOOR.PRECISE(-5.25,Inputs!A1)",
                [N(-6.0), N(0.0), N(-6.0)],
            ),
            (
                "B5",
                "ISO.CEILING(5.25,Inputs!A1)",
                [N(6.0), N(0.0), N(6.0)],
            ),
            (
                "B6",
                "QUOTIENT(-5.25,Inputs!A1)",
                [N(2.0), div.clone(), N(-2.0)],
            ),
            (
                "B7",
                "MOD(-5.25,Inputs!A1)",
                [N(-1.25), div.clone(), N(0.75)],
            ),
            ("C1", "SIGN(B7)", [N(-1.0), div, N(1.0)]),
        ],
    )
}

#[test]
fn decimal_step_keeps_both_neighbors_distinct() -> Result<()> {
    // In units of 2^-59, 0.07 is three units above seven copies of 0.01.
    // Its adjacent floats are eight units away in either direction.
    let unit = f64::EPSILON / 128.0;
    let multiple = 0.07_f64;
    exercise(
        [N(multiple.next_down()), N(multiple), N(multiple.next_up())],
        &[
            (
                "B1",
                "FLOOR.PRECISE(Inputs!A1,0.01)",
                [N(0.06), N(0.07), N(0.07)],
            ),
            (
                "B2",
                "CEILING.PRECISE(Inputs!A1,0.01)",
                [N(0.07), N(0.07), N(0.08)],
            ),
            ("B3", "QUOTIENT(Inputs!A1,0.01)", [N(6.0), N(7.0), N(7.0)]),
            ("B4", "TRUNC(Inputs!A1,2)", [N(0.06), N(0.07), N(0.07)]),
            (
                "B5",
                "MOD(Inputs!A1,0.01)",
                [N(0.01 - 5.0 * unit), N(0.0), N(11.0 * unit)],
            ),
        ],
    )
}

#[test]
fn parity_and_truncation_cross_a_negative_odd_integer() -> Result<()> {
    exercise(
        [N(-3.01), N(-3.0), N(-2.99)],
        &[
            ("B1", "INT(Inputs!A1)", [N(-4.0), N(-3.0), N(-3.0)]),
            ("B2", "TRUNC(Inputs!A1)", [N(-3.0), N(-3.0), N(-2.0)]),
            ("B3", "ODD(Inputs!A1)", [N(-5.0), N(-3.0), N(-3.0)]),
            ("B4", "EVEN(ABS(Inputs!A1)+1)", [N(6.0), N(4.0), N(4.0)]),
            ("C1", "PRODUCT(B1:B3)", [N(-60.0), N(-27.0), N(-18.0)]),
        ],
    )
}

#[test]
fn hexadecimal_to_roman_chain_preserves_padding_errors_and_empty_text() -> Result<()> {
    let invalid = Error("#VALUE!".into());
    exercise(
        [N(3999.75), N(4000.0), N(0.0)],
        &[
            (
                "B1",
                "_xlfn.BASE(Inputs!A1,16,4)",
                [
                    Text("0F9F".into()),
                    Text("0FA0".into()),
                    Text("0000".into()),
                ],
            ),
            ("B2", "_xlfn.DECIMAL(B1,16)", [N(3999.0), N(4000.0), N(0.0)]),
            (
                "B3",
                "ROMAN(B2)",
                [
                    Text("MMMCMXCIX".into()),
                    invalid.clone(),
                    Text(String::new()),
                ],
            ),
            ("B4", "ARABIC(B3)", [N(3999.0), invalid, N(0.0)]),
        ],
    )
}

#[test]
fn numeral_parsers_count_padding_before_trimming() -> Result<()> {
    let padded = |spaces| Text(format!("{}iv", " ".repeat(spaces)));
    exercise(
        [padded(253), padded(254), Text(" iv ".into())],
        &[
            (
                "B1",
                "ARABIC(Inputs!A1)",
                [N(4.0), Error("#VALUE!".into()), N(4.0)],
            ),
            (
                "B2",
                "DECIMAL(Inputs!A1,36)",
                [N(679.0), Error("#NUM!".into()), Error("#NUM!".into())],
            ),
            (
                "C1",
                "PRODUCT(B1:B2)",
                [N(2716.0), Error("#VALUE!".into()), Error("#NUM!".into())],
            ),
        ],
    )
}

#[test]
fn logarithm_base_crosses_one_then_zero() -> Result<()> {
    let num = Error("#NUM!".into());
    let div = Error("#DIV/0!".into());
    exercise(
        [N(0.5), N(1.0), N(0.0)],
        &[
            (
                "B1",
                "LOG(8,Inputs!A1)",
                [N(-3.0), div.clone(), num.clone()],
            ),
            ("B2", "LN(Inputs!A1)", [N(-LN_2), N(0.0), num.clone()]),
            ("B3", "LOG10(Inputs!A1)", [N(-LOG10_2), N(0.0), num.clone()]),
            (
                "B4",
                "SQRT(Inputs!A1)",
                [N(std::f64::consts::FRAC_1_SQRT_2), N(1.0), N(0.0)],
            ),
            (
                "B5",
                "SQRTPI(Inputs!A1)",
                [N(1.2533141373155003), N(1.772453850905516), N(0.0)],
            ),
            ("C1", "EXP(B2)", [N(0.5), N(1.0), num.clone()]),
            ("C2", "POWER(2,B1)", [N(0.125), div, num]),
        ],
    )
}

#[test]
fn product_distinguishes_numeric_text_references_from_scalar_arguments() -> Result<()> {
    let missing = Error("#N/A".into());
    exercise(
        [Text("3".into()), N(3.0), missing.clone()],
        &[
            (
                "B1",
                "PRODUCT(Inputs!A1:A2,-2)",
                [N(-2.0), N(-6.0), missing.clone()],
            ),
            (
                "B2",
                r#"PRODUCT(Inputs!A1,"4",TRUE)"#,
                [N(4.0), N(12.0), missing.clone()],
            ),
            (
                "B3",
                "PRODUCT(ABS(Inputs!A1),-2)",
                [N(-6.0), N(-6.0), missing.clone()],
            ),
            ("C1", "PRODUCT(B1:B2)", [N(-8.0), N(-72.0), missing]),
        ],
    )
}
