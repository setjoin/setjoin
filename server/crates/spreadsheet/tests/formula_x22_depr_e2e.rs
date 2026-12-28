//! X22 (#1096) cross-sheet depreciation schedules and fractional dollar quotes.

mod support;

use setjoin_spreadsheet::CellValue::{Error, Number as N};
use setjoin_spreadsheet::{CellValue, Workbook};
use support::a1;

fn num_error() -> CellValue {
    Error("#NUM!".into())
}

fn div_error() -> CellValue {
    Error("#DIV/0!".into())
}

// Each column of expected values corresponds to one successive value of Inputs!A1.
fn exercise<const STEPS: usize>(inputs: [f64; STEPS], rows: &[(&str, &str, [CellValue; STEPS])]) {
    let mut book = Workbook::with_sheet_name("Schedule").unwrap();
    let inputs_sheet = book.add_sheet("Inputs").unwrap();
    // This independent charge must stay outside the dirty closure after the first run.
    book.set_formula(inputs_sheet, a1("B1"), "SLN(900,100,4)")
        .unwrap();
    for (addr, formula, _) in rows {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }

    for (step, input) in inputs.into_iter().enumerate() {
        book.set_cell_value(inputs_sheet, a1("A1"), N(input))
            .unwrap();
        let report = if step == 0 {
            book.recalculate().unwrap()
        } else {
            book.recalculate_incremental().unwrap()
        };
        let affected = rows.len() + usize::from(step == 0);
        assert!(!report.has_cycles());
        assert_eq!(report.dirty, affected, "input {input}");
        assert_eq!(report.recalculated, affected, "input {input}");

        let check = |workbook: &Workbook, phase: &str| {
            assert_eq!(
                workbook.cell(inputs_sheet, a1("B1")).unwrap().cached,
                Some(N(200.0))
            );
            for (addr, formula, expected) in rows {
                let cell = workbook.cell(0, a1(addr)).expect(addr);
                assert_eq!(cell.formula.as_deref(), Some(*formula), "{addr}");
                let actual = cell.cached.as_ref().expect(formula);
                let target = &expected[step];
                let label = format!("{phase} {addr} {formula} with input {input}");
                match (actual, target) {
                    (N(value), N(want)) => assert!(
                        (value - want).abs() <= 1e-10_f64.max(want.abs() * 1e-12),
                        "{label}: expected {want}, got {value}"
                    ),
                    _ => assert_eq!(actual, target, "{label}"),
                }
            }
        };
        check(&book, "calculated");
        let mut saved = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
        check(&saved, "saved cache");
        assert_eq!(saved.recalculate().unwrap().recalculated, rows.len() + 1);
        check(&saved, "rebuilt");
    }
}

#[test]
fn fixed_balance_extra_period_disappears_for_a_full_first_year() {
    // A 50% rate applies to the opening book. Only the first and last charges
    // are prorated, and both month and period truncate before validation.
    exercise(
        [6.9, 12.9, 3.2],
        &[
            (
                "B1",
                "DB(8000,1000,3,1.9,Inputs!A1)",
                [N(2000.0), N(4000.0), N(1000.0)],
            ),
            (
                "B2",
                "DB(8000,1000,3,2,Inputs!A1)",
                [N(3000.0), N(2000.0), N(3500.0)],
            ),
            (
                "B3",
                "DB(8000,1000,3,3,Inputs!A1)",
                [N(1500.0), N(1000.0), N(1750.0)],
            ),
            (
                "B4",
                "DB(8000,1000,3,4.5,Inputs!A1)",
                [N(375.0), num_error(), N(656.25)],
            ),
            (
                "B5",
                "8000-SUM(B1:B4)",
                [N(1125.0), num_error(), N(1093.75)],
            ),
        ],
    );
}

#[test]
fn changing_factor_moves_the_straight_line_switch_inside_a_partial_interval() {
    // With factor 1.5 the last two charges switch to 200 each. Declining
    // balance alone would charge 150 and 93.75 over those same periods.
    exercise(
        [2.0, 0.0, 1.5],
        &[
            (
                "B1",
                "DDB(1024,0,4,4,Inputs!A1)",
                [N(64.0), num_error(), N(93.75)],
            ),
            (
                "B2",
                "VDB(1024,0,4,1.5,3.5,Inputs!A1)",
                [N(320.0), num_error(), N(420.0)],
            ),
            (
                "B3",
                "VDB(1024,0,4,1.5,3.5,Inputs!A1,TRUE)",
                [N(288.0), num_error(), N(316.875)],
            ),
            ("B4", "B2-B3", [N(32.0), num_error(), N(103.125)]),
        ],
    );
}

#[test]
fn changing_day_count_basis_recomputes_first_and_residual_charges() {
    // February 28 to March 31, 2019 spans 30 US or 32 European 30/360 days.
    // Basis 2 (actual/360) is invalid for both methods.
    exercise(
        [0.0, 2.0, 4.0],
        &[
            (
                "B1",
                "AMORLINC(3600,43524,43555,0,0,0.1,Inputs!A1)",
                [N(30.0), num_error(), N(32.0)],
            ),
            (
                "B2",
                "AMORLINC(3600,43524,43555,0,10,0.1,Inputs!A1)",
                [N(330.0), num_error(), N(328.0)],
            ),
            (
                "B3",
                "AMORDEGRC(3600,43524,43555,0,0,0.1,Inputs!A1)",
                [N(75.0), num_error(), N(80.0)],
            ),
            (
                "B4",
                "AMORDEGRC(3600,43524,43555,0,1,0.1,Inputs!A1)",
                [N(881.0), num_error(), N(880.0)],
            ),
        ],
    );
}

#[test]
fn fractional_quotes_propagate_denominator_errors_and_recover_across_digit_widths() {
    // The same .08 suffix means 8/16 or 80/128. Check the signed encoding
    // separately so reciprocal conversion errors cannot cancel each other.
    exercise(
        [16.99, 0.99, -0.5, 128.5],
        &[
            (
                "B1",
                "DOLLARDE(100.08,Inputs!A1)",
                [N(100.5), div_error(), num_error(), N(100.625)],
            ),
            (
                "B2",
                "SLN(B1,0,2)",
                [N(50.25), div_error(), num_error(), N(50.3125)],
            ),
            (
                "B3",
                "SYD(B1,0,2,1)",
                [N(67.0), div_error(), num_error(), N(67.08333333333333)],
            ),
            (
                "B4",
                "DOLLARFR(-12.375,Inputs!A1)",
                [N(-12.06), div_error(), num_error(), N(-12.048)],
            ),
            (
                "B5",
                "DOLLARDE(B4,Inputs!A1)",
                [N(-12.375), div_error(), num_error(), N(-12.375)],
            ),
        ],
    );
}
