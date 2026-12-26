//! Synthetic X16 workbooks. Every formula goes through the public recalc and spill paths.
mod support;

use setjoin_spreadsheet::{
    CellAddr, CellValue, DataValidationRule, Error, ValidationErrorStyle, ValidationOperator,
    ValidationType, Workbook,
};
use support::{a1, replace_part_text};

fn book() -> Workbook {
    Workbook::with_sheet_name("Series").unwrap()
}

fn calculate(formula: &str) -> Workbook {
    let mut wb = book();
    wb.set_formula(0, a1("A1"), formula).unwrap();
    wb.recalculate().unwrap();
    wb
}

fn value<'a>(wb: &'a Workbook, cell: &str) -> &'a CellValue {
    wb.effective_value(0, a1(cell))
        .unwrap_or_else(|| panic!("missing {cell}"))
}

fn numeric(wb: &Workbook, cell: &str) -> f64 {
    let v = value(wb, cell);
    let CellValue::Number(x) = v else {
        panic!("{cell} has {v:?} in {:?}", wb.cell(0, a1("A1")))
    };
    *x
}

fn close(actual: f64, expected: f64) {
    assert!(
        (actual - expected).abs() <= 1e-10 * expected.abs().max(1.0),
        "{actual} vs {expected}"
    );
}

fn scalar(formula: &str) -> f64 {
    numeric(&calculate(formula), "A1")
}

fn error(formula: &str, literal: &str) {
    assert_eq!(
        value(&calculate(formula), "A1"),
        &CellValue::Error(literal.into()),
        "{formula}"
    );
}

#[test]
fn paired_statistics_use_matching_positions_and_shifted_means() {
    for (name, expected) in [
        ("CORREL", 0.9_f64.sqrt()),
        ("PEARSON", 0.9_f64.sqrt()),
        ("RSQ", 0.9),
        ("COVARIANCE.P", 1.5),
        ("_xlfn.COVARIANCE.S", 2.0),
        ("SLOPE", 1.2),
        ("INTERCEPT", 0.0),
        ("STEYX", 0.4_f64.sqrt()),
    ] {
        close(
            scalar(&format!("{name}({{1,3,3,5}},{{1,2,3,4}})")),
            expected,
        );
    }
    close(scalar("CORREL({1,2,3},{3,2,1})"), -1.0);
    close(scalar("COVARIANCE.P(5,8)"), 0.0);
    close(scalar(r#"SLOPE({1,"text",7,9},{1,2,TRUE,5})"#), 2.0);
    let mut wb = book();
    for (cell, v) in [
        ("B1", 1.0),
        ("B3", 3.0),
        ("B4", 4.0),
        ("C1", 8.0),
        ("C2", 50.0),
        ("C4", 14.0),
    ] {
        wb.set_cell_value(0, a1(cell), CellValue::Number(v))
            .unwrap();
    }
    wb.set_formula(0, a1("A1"), "SLOPE(C1:C4,B1:B4)").unwrap();
    wb.recalculate().unwrap();
    close(numeric(&wb, "A1"), 2.0);
    let x = "{1000000000001,1000000000002,1000000000003,1000000000004}";
    let y = "{3000000000010,3000000000013,3000000000016,3000000000019}";
    close(scalar(&format!("INTERCEPT({y},{x})")), 7.0);
    close(scalar(&format!("COVARIANCE.S({y},{x})")), 5.0);
    for name in ["FORECAST", "_xlfn.FORECAST.LINEAR"] {
        close(
            scalar(&format!("{name}(1000000000005,{{10,13,16,19}},{x})")),
            22.0,
        );
    }
}

#[test]
fn regression_errors_and_caps() {
    for formula in [
        "PEARSON({1,2},{3,4,5})",
        "COVARIANCE.S({1,2},3)",
        "FORECAST(6,{1,2},{3,4,5})",
        "TREND({1;2;3},{1;2})",
        "LINEST({1,2},{1,2,3})",
        "GROWTH({1;2;3},{0,0;1,0;1,1},{1;2})",
    ] {
        error(formula, "#N/A");
    }
    for formula in [
        "CORREL({},{})",
        r#"SLOPE({"x","y"},{1,2})"#,
        "SLOPE(B1:B3,C1:C3)",
        "COVARIANCE.S(1,2)",
        "RSQ({1,1},{2,3})",
        "FORECAST.LINEAR(2,{3,4},{1,1})",
        "STEYX({1,2},{3,4})",
        "LOGEST({2,4},{1,1})",
        "GROWTH({2})",
        "LINEST({})",
        "LINEST({3;5;7;9},{1,2;2,4;3,6;4,8})",
        "TREND({3;5;7;9},{1,1;2,1;3,1;4,1})",
        "LINEST({1;2;3},{1,2,3;4,5,6;7,8,9})",
    ] {
        error(formula, "#DIV/0!");
    }
    error("LOGEST({1,0,3})", "#NUM!");
    error("GROWTH({1,-1,3})", "#NUM!");
    error("PEARSON({1,#REF!},{1,2})", "#REF!");
    error("SLOPE(1)", "#VALUE!");
    error("FORECAST(1,{1,2},{1,2},3)", "#VALUE!");
    error("TREND({1,2},,B1:B65537)", "#VALUE!");
    error("LINEST(B1:B80,C1:BO80)", "#NUM!");
    let mut wb = book();
    // Materialize a numeric response to reach the QR work bound.
    wb.set_formula(0, a1("A1"), "LINEST(B1:B1024+1,C1:BN1024)")
        .unwrap();
    assert!(matches!(wb.recalculate(), Err(Error::LimitExceeded(_))));
    assert!(wb.cell(0, a1("A1")).unwrap().cached.is_none());
}

#[test]
fn householder_statistics_include_standard_errors_and_padding() {
    // Orthogonal columns of norm 2 and an orthogonal residual (+1,-1,-1,+1).
    let wb = calculate("LINEST({6;8;10;16},{-1,-1;1,-1;-1,1;1,1},TRUE,TRUE)");
    assert_eq!(wb.spill_range(0, a1("A1")).unwrap().to_a1_ref(), "A1:C5");
    for (cell, expected) in [
        ("A1", 3.0),
        ("B1", 2.0),
        ("C1", 10.0),
        ("A2", 1.0),
        ("B2", 1.0),
        ("C2", 1.0),
        ("A3", 52.0 / 56.0),
        ("B3", 2.0),
        ("A4", 6.5),
        ("B4", 1.0),
        ("A5", 52.0),
        ("B5", 4.0),
    ] {
        close(numeric(&wb, cell), expected);
    }
    for cell in ["C3", "C4", "C5"] {
        assert_eq!(value(&wb, cell), &CellValue::Error("#N/A".into()));
    }
    let wb = calculate("LINEST({1,3,3,5},,,TRUE)");
    close(numeric(&wb, "A2"), 0.08_f64.sqrt());
    close(numeric(&wb, "B2"), 0.6_f64.sqrt());
    close(numeric(&wb, "A4"), 18.0);
    let wb = calculate("LINEST({2,4,6},,FALSE,TRUE)");
    close(numeric(&wb, "A1"), 2.0);
    close(numeric(&wb, "B1"), 0.0);
    assert_eq!(value(&wb, "B2"), &CellValue::Error("#N/A".into()));
    close(numeric(&wb, "B4"), 2.0);
    close(numeric(&wb, "A5"), 56.0);
}

#[test]
fn predictions_follow_orientation_and_log_model() {
    let wb = calculate("TREND({6,8,10,16},{-1,1,-1,1;-1,-1,1,1},{2,3;1,2})");
    assert_eq!(wb.spill_range(0, a1("A1")).unwrap().to_a1_ref(), "A1:B1");
    close(numeric(&wb, "A1"), 17.0);
    close(numeric(&wb, "B1"), 22.0);
    let wb = calculate("TREND({1;3;5},,{4,5;6,7})");
    close(numeric(&wb, "B2"), 13.0);
    close(scalar("TREND({2,4,6},,4,FALSE)"), 8.0);
    let wb = calculate("LOGEST({5;10;15;30},{0,0;1,0;0,1;1,1},,TRUE)");
    for (cell, expected) in [
        ("A1", 3.0),
        ("B1", 2.0),
        ("C1", 5.0),
        ("A3", 1.0),
        ("B5", 0.0),
    ] {
        close(numeric(&wb, cell), expected);
    }
    let wb = calculate("GROWTH({5;10;15;30},{0,0;1,0;0,1;1,1},{2,1;1,2})");
    close(numeric(&wb, "A1"), 60.0);
    close(numeric(&wb, "A2"), 90.0);
    close(scalar("GROWTH({2,4,8},,4,FALSE)"), 16.0);
    let wb = calculate("LOGEST({2,4,8},,FALSE)");
    close(numeric(&wb, "B1"), 1.0);
    // Large predictor offset, two scales, and non-orthogonal columns.
    let x = "{1000000000000,0;1000000000001,1;1000000000002,4;1000000000003,9}";
    close(
        scalar(&format!("TREND({{7;11;17;25}},{x},{{1000000000004,16}})")),
        35.0,
    );
}

#[test]
fn single_predictions_work_in_scalar_formulas() {
    close(scalar("ROUND(TREND({1,2,4},,4),2)"), 5.33);
    close(scalar("IF(GROWTH({2,4,8},,4)>15,1,0)"), 1.0);
    assert_eq!(
        value(&calculate("ISERROR(TREND({1,2,3},,4))"), "A1"),
        &CellValue::Boolean(false)
    );
}

#[test]
fn single_predictions_set_data_validation_bounds() {
    let mut wb = book();
    wb.add_data_validation(
        0,
        DataValidationRule {
            sqref: vec![(a1("A1"), a1("A1"))],
            kind: ValidationType::Decimal,
            operator: ValidationOperator::Between,
            error_style: ValidationErrorStyle::Stop,
            allow_blank: false,
            formula1: Some("=TREND({1,2,3},,4)".into()),
            formula2: Some("=GROWTH({2,4,8},,4)".into()),
            error_title: None,
            error_message: None,
            show_error_message: true,
        },
    )
    .unwrap();
    for (input, allowed) in [(3.0, false), (10.0, true), (17.0, false)] {
        let result = wb
            .validate_cell_input(0, a1("A1"), &CellValue::Number(input))
            .unwrap();
        assert_eq!(result.is_allowed(), allowed, "input {input}");
    }
}

#[test]
fn ets_regularization_aggregation_and_seasonality() {
    let series = "{11,8,14,15,12,18,19,16,22},{1,2,3,4,5,6,7,8,9}";
    close(scalar(&format!("FORECAST.ETS.SEASONALITY({series})")), 3.0);
    close(scalar(&format!("_xlfn.FORECAST.ETS(10,{series})")), 23.0);
    close(scalar(&format!("FORECAST.ETS(11,{series},3)")), 20.0);
    close(scalar(&format!("FORECAST.ETS.CONFINT(12,{series})")), 0.0);
    close(scalar("FORECAST.ETS.SEASONALITY({2,4,6,8},{1,2,3,4})"), 1.0);
    close(
        scalar("FORECAST.ETS(7,{10,2,6,8,12},{5,1,3,4,6},0,1)"),
        14.0,
    );
    close(
        scalar("FORECAST.ETS(7,{10,2,6,8,12},{5,1,3,4,6},0,0)"),
        scalar("FORECAST.ETS(7,{2,0,6,8,10,12},{1,2,3,4,5,6},0)"),
    );
    close(scalar("FORECAST.ETS(5,{4,4,4,4},{1,2,3,4})"), 4.0);
    // Three absent slots out of ten, including two consecutive gaps.
    close(
        scalar("FORECAST.ETS(11,{2,4,10,12,14,16,20},{1,2,5,6,7,8,10},0)"),
        22.0,
    );
    close(scalar("FORECAST.ETS(0.4,{2,4,6},{0.1,0.2,0.3},0)"), 8.0);
    for (i, expected) in [11.0, 5.0, 7.0, 23.0, 7.0, 3.0, 35.0]
        .into_iter()
        .enumerate()
    {
        let formula = format!(
            r#"FORECAST.ETS(3,{{2,1,12,4,"x"}},{{2,1,2,2,2}},0,1,{})"#,
            i + 1
        );
        close(scalar(&formula), expected);
    }
}

#[test]
fn ets_metrics_and_confidence_have_known_scale() {
    // Forecast errors 0 and 2. The two seed models tie and the first wins.
    let series = "{1,2,5},{2,4,6}";
    for (i, expected) in [0.2, 0.05, 0.0, 0.5, 0.25, 1.0, 2.0_f64.sqrt(), 2.0]
        .into_iter()
        .enumerate()
    {
        close(
            scalar(&format!("FORECAST.ETS.STAT({series},{},0)", i + 1)),
            expected,
        );
    }
    close(scalar(&format!("FORECAST.ETS(8,{series},0)")), 4.5);
    close(
        scalar(&format!("FORECAST.ETS.CONFINT(8,{series},,0)")),
        1.959963984540054 * 2.0_f64.sqrt(),
    );
    close(
        scalar(&format!("FORECAST.ETS.CONFINT(10,{series},0.5,0)")),
        0.6744897501960817 * (2.0_f64 * (1.0 + 0.25 * 0.25)).sqrt(),
    );
    error(&format!("FORECAST.ETS.CONFINT(8,{series},0)"), "#NUM!");
    close(
        scalar(&format!("FORECAST.ETS.CONFINT(8,{series},0.99,0)")),
        2.5758293035489004 * 2.0_f64.sqrt(),
    );
    let noisy = "{10,20,12,23,14,25,17,28,19,31},{1,2,3,4,5,6,7,8,9,10}";
    let metric = |i| scalar(&format!("FORECAST.ETS.STAT({noisy},{i},2)"));
    let (a, b, g) = (metric(1), metric(2), metric(3));
    assert!((0.0..=1.0).contains(&a) && (0.0..=a).contains(&b) && (0.0..=1.0 - a).contains(&g));
    assert_ne!((a, b, g), (0.2, 0.05, 0.1));
    let rmse = metric(7);
    assert!(rmse >= metric(6) && metric(6) > 0.0);
    let scale = (1.0 + (a + b).powi(2) + (a + 2.0 * b + g).powi(2)).sqrt();
    close(
        scalar(&format!("FORECAST.ETS.CONFINT(13,{noisy},0.95,2)")),
        1.959963984540054 * scale * rmse,
    );
}

#[test]
fn ets_rejects_bad_domains_and_excessive_grids() {
    error("FORECAST.ETS(4,{1,2},{1,2,3})", "#N/A");
    error("FORECAST.ETS(2,{1,2},{1,1})", "#DIV/0!");
    error("FORECAST.ETS.STAT({},{},1)", "#DIV/0!");
    error("FORECAST.ETS(20000,B1:B16385,C1:C16385)", "#NUM!");
    for formula in [
        "FORECAST.ETS(2,{1,2,3},{1,2,3})",
        "FORECAST.ETS(10,{1,2,3},{1,2,8})",
        "FORECAST.ETS(5,{1,2,3},{1,2,3.1})",
        "FORECAST.ETS(5,{1,2,3},{1,2,3},2)",
        "FORECAST.ETS(5,{1,2,3},{1,2,3},4381)",
        "FORECAST.ETS(5,{1,2,3},{1,2,3},0,2)",
        "FORECAST.ETS(5,{1,2,3},{1,2,3},0,1,8)",
        "FORECAST.ETS.CONFINT(3,{1,2},{1,2},1)",
        "FORECAST.ETS.STAT({1,2},{1,2},9)",
        "FORECAST.ETS.SEASONALITY({1,2},{1,2},0.5)",
        "FORECAST.ETS(1e100,{1,2,3},{1,2,3})",
        "FORECAST.ETS.SEASONALITY({1,2,3},{1,2,1e100})",
    ] {
        error(formula, "#NUM!");
    }
}

fn fixture() -> Workbook {
    let mut wb = book();
    for (i, y) in [2.0, 5.0, 7.0, 10.0, 12.0, 15.0].into_iter().enumerate() {
        wb.set_cell_value(
            0,
            CellAddr::new(i as u32 + 1, 1).unwrap(),
            CellValue::Number(y),
        )
        .unwrap();
        wb.set_cell_value(
            0,
            CellAddr::new(i as u32 + 1, 2).unwrap(),
            CellValue::Number(i as f64 + 1.0),
        )
        .unwrap();
    }
    for (cell, formula) in [
        ("C1", "CORREL(A1:A6,B1:B6)"),
        ("C2", "COVARIANCE.P(A1:A6,B1:B6)"),
        ("C3", "COVARIANCE.S(A1:A6,B1:B6)"),
        ("C4", "PEARSON(A1:A6,B1:B6)"),
        ("C5", "RSQ(A1:A6,B1:B6)"),
        ("C6", "INTERCEPT(A1:A6,B1:B6)"),
        ("C7", "SLOPE(A1:A6,B1:B6)"),
        ("C8", "STEYX(A1:A6,B1:B6)"),
        ("D1", "LINEST(A1:A6,B1:B6,,TRUE)"),
        ("F1", "LOGEST(A1:A6,B1:B6,,TRUE)"),
        ("H1", "TREND(A1:A6,B1:B6)"),
        ("I1", "GROWTH(A1:A6,B1:B6)"),
        ("J1", "FORECAST(7,A1:A6,B1:B6)"),
        ("J2", "_xlfn.FORECAST.LINEAR(7,A1:A6,B1:B6)"),
        ("J3", "FORECAST.ETS(7,A1:A6,B1:B6)"),
        ("J4", "FORECAST.ETS.CONFINT(7,A1:A6,B1:B6)"),
        ("J5", "FORECAST.ETS.SEASONALITY(A1:A6,B1:B6)"),
        ("J6", "FORECAST.ETS.STAT(A1:A6,B1:B6,7)"),
        ("J7", "SUM(H1#)+I6+E1+G1"),
        ("J8", "SLOPE(H1#,B1:B6)"),
    ] {
        wb.set_formula(0, a1(cell), formula).unwrap();
    }
    wb.recalculate().unwrap();
    wb
}

fn same_results(a: &Workbook, b: &Workbook) {
    assert_eq!(a.spill_ranges(0), b.spill_ranges(0));
    for row in 1..=8 {
        for col in 1..=10 {
            let cell = CellAddr::new(row, col).unwrap();
            assert_eq!(
                a.effective_value(0, cell),
                b.effective_value(0, cell),
                "{cell:?}"
            );
            assert_eq!(a.cell(0, cell), b.cell(0, cell), "{cell:?}");
        }
    }
}

#[test]
fn clean_and_poisoned_caches_edit_full_recalc_and_reopen() {
    let baseline = fixture();
    assert_eq!(baseline.spill_ranges(0).len(), 4);
    close(numeric(&baseline, "J8"), numeric(&baseline, "C7"));
    let clean = baseline.to_bytes().unwrap();
    let poisoned = replace_part_text(&clean, "xl/worksheets/sheet1.xml", |xml| {
        let mut fragments = xml.split("</f><v>");
        let mut out = fragments.next().unwrap().to_owned();
        let mut count = 0;
        for part in fragments {
            out.push_str("</f><v>-99999</v>");
            out.push_str(part.split_once("</v>").unwrap().1);
            count += 1;
        }
        assert_eq!(count, 20);
        // A bogus cached array follower must not become a blocker on import.
        assert!(out.contains("</c><c r=\"F1\""));
        out.replacen(
            "</c><c r=\"F1\"",
            "</c><c r=\"E1\"><v>-99999</v></c><c r=\"F1\"",
            1,
        )
    });
    for bytes in [&clean, &poisoned] {
        let mut wb = Workbook::from_bytes(bytes).unwrap();
        if bytes == &poisoned {
            assert_eq!(
                wb.cell(0, a1("D1")).unwrap().cached,
                Some(CellValue::Number(-99999.0))
            );
            assert_eq!(
                wb.evaluate_cell(0, a1("J7")).unwrap(),
                *value(&baseline, "J7")
            );
        }
        assert_eq!(wb.recalculate_incremental().unwrap().recalculated, 20);
        same_results(&wb, &baseline);
        wb.set_cell_value(0, a1("A1"), CellValue::Number(4.0))
            .unwrap();
        let mut full = wb.clone();
        assert_eq!(wb.recalculate_incremental().unwrap().recalculated, 20);
        full.recalculate().unwrap();
        assert_ne!(value(&baseline, "J7"), value(&wb, "J7"));
        same_results(&wb, &full);
        let mut reopened = Workbook::from_bytes(&wb.to_bytes().unwrap()).unwrap();
        reopened.recalculate().unwrap();
        same_results(&reopened, &wb);
    }
}

#[test]
fn blocker_recovery_and_failed_fit_remove_ghosts() {
    let mut wb = book();
    wb.set_cell_value(0, a1("B1"), CellValue::Number(42.0))
        .unwrap();
    wb.set_formula(0, a1("A1"), "LINEST({1,2,3})").unwrap();
    wb.recalculate().unwrap();
    assert_eq!(value(&wb, "A1"), &CellValue::Error("#SPILL!".into()));
    wb.clear_cell(0, a1("B1")).unwrap();
    wb.recalculate_incremental().unwrap();
    close(numeric(&wb, "B1"), 0.0);
    wb.set_formula(0, a1("A1"), "LINEST({1,2,3},{1,1,1})")
        .unwrap();
    wb.recalculate_incremental().unwrap();
    assert_eq!(value(&wb, "A1"), &CellValue::Error("#DIV/0!".into()));
    assert!(!wb.is_spilled_cell(0, a1("B1")));
}
