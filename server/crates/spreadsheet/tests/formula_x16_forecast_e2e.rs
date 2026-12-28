//! X16 (#1090) regression fits, forecast updates and model limits through the workbook API.

mod support;

use setjoin_spreadsheet::{CellValue, Workbook};
use support::a1;

fn set_number(book: &mut Workbook, addr: &str, value: f64) {
    book.set_cell_value(0, a1(addr), CellValue::Number(value))
        .unwrap();
}

fn calculate(book: &mut Workbook, formulas: &[(&str, &str)]) {
    for &(addr, formula) in formulas {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    assert!(!book.recalculate().unwrap().has_cycles());
}

fn number(book: &Workbook, addr: &str, expected: f64) {
    let value = book.effective_value(0, a1(addr));
    let Some(CellValue::Number(actual)) = value else {
        panic!("{addr} expected {expected}, got {value:?}");
    };
    assert!(
        (actual - expected).abs() <= 1e-10 * expected.abs().max(1.0),
        "{addr} expected {expected}, got {actual}"
    );
}

fn error(book: &Workbook, addr: &str, expected: &str) {
    assert_eq!(
        book.effective_value(0, a1(addr)),
        Some(&CellValue::Error(expected.into())),
        "{addr}"
    );
}

#[test]
fn edited_fit_and_forecast_intervals_survive_xlsx_reopen() {
    let mut book = Workbook::new();
    for (addr, y) in [("A1", 2.0), ("A2", 4.0), ("A3", 6.0), ("A4", 8.0)] {
        set_number(&mut book, addr, y);
    }
    calculate(
        &mut book,
        &[
            ("B1", "SEQUENCE(4)"),
            ("D1", "LINEST(A1:A4,B1#,TRUE,TRUE)"),
            ("F1", "TREND(A1:A4,B1#,{5;6})"),
            ("G1", "FORECAST(5,A1:A4,B1#)"),
            ("G2", "_xlfn.FORECAST.LINEAR(6,A1:A4,B1#)"),
            ("G3", "STEYX(A1:A4,B1#)"),
            ("H1", "FORECAST.ETS(5,A1:A4,B1#,0)"),
            ("H2", "FORECAST.ETS.STAT(A1:A4,B1#,7,0)"),
            ("H3", "FORECAST.ETS.CONFINT(5.00000005,A1:A4,B1#,,0)"),
            ("H4", "FORECAST.ETS.CONFINT(5.0000002,A1:A4,B1#,,0)"),
        ],
    );
    number(&book, "D1", 2.0);
    number(&book, "E1", 0.0);
    error(&book, "D4", "#DIV/0!");
    for addr in ["F1", "G1", "H1"] {
        number(&book, addr, 10.0);
    }
    for addr in ["G3", "H2", "H3", "H4"] {
        number(&book, addr, 0.0);
    }

    set_number(&mut book, "A4", 10.0);
    assert!(!book.recalculate_incremental().unwrap().has_cycles());
    let mut reopened = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
    for addr in ["D1", "G1", "H1", "H4"] {
        assert_eq!(
            reopened.cell(0, a1(addr)).unwrap().cached.as_ref(),
            book.effective_value(0, a1(addr)),
            "saved cache at {addr}"
        );
    }
    assert!(!reopened.recalculate().unwrap().has_cycles());

    // The new line is 2.6x - 1 with residuals 0.4, -0.2, -0.8, 0.6.
    // ETS sees one final innovation of 2. Only the second horizon exceeds
    // the snapping tolerance, adding the squared weight (alpha + beta)^2.
    let rmse = 2.0 / 3.0_f64.sqrt();
    let radius = 1.959963984540054 * rmse;
    for wb in [&book, &reopened] {
        assert_eq!(wb.spill_range(0, a1("D1")).unwrap().to_a1_ref(), "D1:E5");
        assert_eq!(wb.spill_range(0, a1("F1")).unwrap().to_a1_ref(), "F1:F2");
        for (addr, expected) in [
            ("D1", 2.6),
            ("E1", -1.0),
            ("D3", 33.8 / 35.0),
            ("E3", 0.6_f64.sqrt()),
            ("D4", 33.8 / 0.6),
            ("E4", 2.0),
            ("D5", 33.8),
            ("E5", 1.2),
            ("F1", 12.0),
            ("F2", 14.6),
            ("G1", 12.0),
            ("G2", 14.6),
            ("G3", 0.6_f64.sqrt()),
            ("H1", 10.5),
            ("H2", rmse),
            ("H3", radius),
            ("H4", radius * 1.0625_f64.sqrt()),
        ] {
            number(wb, addr, expected);
        }
    }
}

#[test]
fn nonpositive_response_removes_log_fit_and_growth_followers_until_repaired() {
    let mut book = Workbook::new();
    set_number(&mut book, "A1", 24.0);
    calculate(
        &mut book,
        &[
            ("B1", "LOGEST(VSTACK({3;6;12},A1))"),
            ("B2", "GROWTH(VSTACK({3;6;12},A1),,{5,6})"),
        ],
    );
    number(&book, "C1", 1.5);
    number(&book, "C2", 96.0);
    set_number(&mut book, "A1", 0.0);
    book.recalculate_incremental().unwrap();
    for addr in ["B1", "B2"] {
        error(&book, addr, "#NUM!");
        assert!(book.spill_range(0, a1(addr)).is_none());
    }
    for addr in ["C1", "C2"] {
        assert!(book.effective_value(0, a1(addr)).is_none());
    }
    set_number(&mut book, "A1", 24.0);
    book.recalculate_incremental().unwrap();
    number(&book, "B1", 2.0);
    number(&book, "C1", 1.5);
    number(&book, "B2", 48.0);
    number(&book, "C2", 96.0);
}

#[test]
fn sparse_pairs_preserve_alignment_at_the_dense_range_limit() {
    let mut book = Workbook::new();
    // Only the first and last rows are paired, giving y = 10 - 3x.
    for (addr, value) in [
        ("A1", 1.0),
        ("B1", 7.0),
        ("A2", 100.0),
        ("B3", 200.0),
        ("A65536", 4.0),
        ("B65536", -2.0),
    ] {
        set_number(&mut book, addr, value);
    }
    calculate(
        &mut book,
        &[
            ("C1", "FORECAST.LINEAR(5,B1:B65536,A1:A65536)"),
            ("C2", "FORECAST.LINEAR(5,B1:B65537,A1:A65537)"),
            ("C3", "FORECAST.LINEAR(5,B1:B65535,A1:A65536)"),
        ],
    );
    number(&book, "C1", -5.0);
    error(&book, "C2", "#VALUE!");
    error(&book, "C3", "#N/A");
}

#[test]
fn full_rank_fit_accepts_64_predictors_and_rejects_65() {
    let mut book = Workbook::new();
    // With no intercept, the identity matrix gives the response as the
    // coefficient vector. LINEST reverses it and appends a fixed zero.
    calculate(
        &mut book,
        &[
            ("A1", "LINEST(SEQUENCE(64),MUNIT(64),FALSE)"),
            ("A2", "LINEST(SEQUENCE(65),MUNIT(65),FALSE)"),
            ("A3", "LINEST(SEQUENCE(64),MUNIT(64),TRUE)"),
        ],
    );
    assert_eq!(book.spill_range(0, a1("A1")).unwrap().to_a1_ref(), "A1:BM1");
    number(&book, "A1", 64.0);
    number(&book, "BL1", 1.0);
    number(&book, "BM1", 0.0);
    error(&book, "A2", "#NUM!");
    error(&book, "A3", "#DIV/0!");
}

#[test]
fn seasonal_forecasts_measure_fractional_and_maximum_horizons_in_grid_steps() {
    let mut book = Workbook::new();
    // Two cycles with a gain of six per cycle. The timeline step is two.
    calculate(
        &mut book,
        &[
            ("A1", "{10;16;10;16;22;16}"),
            ("B1", "SEQUENCE(6,1,2,2)"),
            ("C1", "FORECAST.ETS.SEASONALITY(A1#,B1#)"),
            ("C2", "FORECAST.ETS.STAT(A1#,B1#,8)"),
            ("C3", "FORECAST.ETS(13,A1#,B1#)"),
            ("C4", "FORECAST.ETS(15,A1#,B1#,3)"),
            ("C5", "FORECAST.ETS(2000012,A1#,B1#,3)"),
            ("C6", "FORECAST.ETS(2000013,A1#,B1#,3)"),
            ("C7", "FORECAST.ETS(12,A1#,B1#,3)"),
            ("C8", "FORECAST.ETS.CONFINT(2000013,A1#,B1#)"),
        ],
    );
    number(&book, "C1", 3.0);
    number(&book, "C2", 2.0);
    number(&book, "C3", 19.0);
    number(&book, "C4", 25.0);
    number(&book, "C5", 2_000_020.0);
    for addr in ["C6", "C7", "C8"] {
        error(&book, addr, "#NUM!");
    }
}

#[test]
fn missing_fraction_counts_distinct_observed_slots_after_aggregation() {
    let mut book = Workbook::new();
    // Averaging the two observations at time 4 restores y = 2x. Moving
    // time 6 onto time 8 increases missing slots from three to four of ten.
    set_number(&mut book, "A1", 6.0);
    calculate(
        &mut book,
        &[(
            "B1",
            "FORECAST.ETS(11,{20;2;4;7;16;18;9;12},VSTACK({10;1;2;4;8;9;4},A1),0)",
        )],
    );
    number(&book, "B1", 22.0);
    set_number(&mut book, "A1", 8.0);
    book.recalculate_incremental().unwrap();
    error(&book, "B1", "#NUM!");
}

#[test]
fn ets_bounds_raw_and_completed_slots_and_requires_two_full_periods() {
    let mut book = Workbook::new();
    calculate(
        &mut book,
        &[
            (
                "A1",
                "FORECAST.ETS(16385,SEQUENCE(16384),SEQUENCE(16384),0)",
            ),
            // One extra duplicate exceeds the raw cap without expanding the grid.
            (
                "A2",
                "FORECAST.ETS(16385,SEQUENCE(16385),VSTACK(SEQUENCE(16384),16384),0)",
            ),
            // One missing slot expands an otherwise admissible input past the cap.
            (
                "A3",
                "FORECAST.ETS(16386,SEQUENCE(16384),VSTACK(SEQUENCE(16383),16385),0)",
            ),
            (
                "A4",
                "FORECAST.ETS(8761,SEQUENCE(8760),SEQUENCE(8760),4380)",
            ),
            (
                "A5",
                "FORECAST.ETS(8760,SEQUENCE(8759),SEQUENCE(8759),4380)",
            ),
            (
                "A6",
                "FORECAST.ETS(8763,SEQUENCE(8762),SEQUENCE(8762),4381)",
            ),
        ],
    );
    number(&book, "A1", 16_385.0);
    number(&book, "A4", 8_761.0);
    for addr in ["A2", "A3", "A5", "A6"] {
        error(&book, addr, "#NUM!");
    }
}
