//! Synthetic X03 cases. Fixed mathematical references, not native Excel captures.
#![forbid(unsafe_code)]

mod support;

use std::f64::consts::{FRAC_PI_2, FRAC_PI_3, FRAC_PI_4, FRAC_PI_6, PI};

use setjoin_spreadsheet::{CellValue, Workbook};
use support::{a1, replace_part_text};

fn number(actual: CellValue, expected: f64, label: &str) {
    let CellValue::Number(actual) = actual else {
        panic!("{label}: expected number {expected}, got {actual:?}");
    };
    // Same frozen absolute and relative tolerances for all 23 functions.
    let tolerance = 1e-15_f64.max(2e-14 * expected.abs());
    assert!(
        (actual - expected).abs() <= tolerance,
        "{label}: got {actual}, expected {expected} within {tolerance}"
    );
}

fn eval(formula: &str) -> CellValue {
    let mut book = Workbook::new();
    book.set_formula(0, a1("B1"), formula).expect(formula);
    book.evaluate_cell(0, a1("B1")).expect(formula)
}

fn error(formula: &str, expected: &str) {
    assert_eq!(
        eval(formula),
        CellValue::Error(expected.into()),
        "{formula}"
    );
}

fn cached(book: &Workbook, address: &str) -> CellValue {
    book.cell(0, a1(address))
        .and_then(|cell| cell.cached.clone())
        .expect(address)
}

fn check_chain(book: &Workbook, x: f64, expected: f64) {
    number(cached(book, "B1"), x, "input formula");
    number(cached(book, "C1"), expected, "X03");
    number(cached(book, "D1"), expected + 1.0, "dependent");
    number(cached(book, "E1"), 42.0, "unrelated");
}

fn worksheet_case(name: &str, x: f64, expected: f64, edit: f64, updated: f64) {
    let call = |arg: &str| {
        if name == "ATAN2" {
            format!("{name}({arg},1)")
        } else {
            format!("{name}({arg})")
        }
    };
    error(&format!("{name}()"), "#VALUE!");
    error(&call("1,2"), "#VALUE!");
    error(&call("\"bad\""), "#VALUE!");
    error(&call("A1:A2"), "#VALUE!");
    error(&call("1/0"), "#DIV/0!");
    error(&call("1E308*2"), "#NUM!");
    error(&call("#N/A"), "#N/A");

    let mut source = Workbook::new();
    source
        .set_cell_value(0, a1("A1"), CellValue::Number(x))
        .unwrap();
    source.set_formula(0, a1("B1"), "A1").unwrap();
    source.set_formula(0, a1("C1"), &call("B1")).unwrap();
    source.set_formula(0, a1("D1"), "C1+1").unwrap();
    source.set_formula(0, a1("E1"), "6*7").unwrap();
    let clean = source.to_bytes().unwrap();
    let poisoned = replace_part_text(&clean, "xl/worksheets/sheet1.xml", |xml| {
        assert_eq!(xml.matches("</f>").count(), 4);
        xml.replace("</f>", "</f><v>98765</v>")
    });

    for (bytes, initial) in [
        (&clean, None),
        (&poisoned, Some(CellValue::Number(98765.0))),
    ] {
        let mut book = Workbook::from_bytes(bytes).unwrap();
        for address in ["B1", "C1", "D1", "E1"] {
            assert_eq!(book.cell(0, a1(address)).unwrap().cached, initial);
        }
        number(
            book.evaluate_cell(0, a1("D1")).unwrap(),
            expected + 1.0,
            name,
        );
        assert_eq!(book.recalculate_incremental().unwrap().recalculated, 4);
        check_chain(&book, x, expected);

        book.set_cell_value(0, a1("A1"), CellValue::Number(edit))
            .unwrap();
        let report = book.recalculate_incremental().unwrap();
        assert_eq!(
            (report.dirty, report.recalculated, report.total_formulas),
            (3, 3, 4)
        );
        check_chain(&book, edit, updated);
        assert_eq!(book.recalculate_incremental().unwrap().recalculated, 0);
        assert_eq!(book.recalculate().unwrap().recalculated, 4);
        check_chain(&book, edit, updated);

        let mut reopened = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
        assert_eq!(
            reopened.cell(0, a1("C1")).unwrap().formula,
            Some(call("B1"))
        );
        check_chain(&reopened, edit, updated);
        assert_eq!(reopened.recalculate_incremental().unwrap().recalculated, 4);
        check_chain(&reopened, edit, updated);

        reopened
            .set_cell_value(0, a1("A1"), CellValue::Text("bad".into()))
            .unwrap();
        assert_eq!(reopened.recalculate_incremental().unwrap().recalculated, 3);
        let mut failed = Workbook::from_bytes(&reopened.to_bytes().unwrap()).unwrap();
        for address in ["C1", "D1"] {
            assert_eq!(cached(&failed, address), CellValue::Error("#VALUE!".into()));
        }
        failed.recalculate().unwrap();
        assert_eq!(cached(&failed, "C1"), CellValue::Error("#VALUE!".into()));
    }
}

// Each row runs independently with both cache profiles. Columns are the
// ordinary input/result followed by the edited input/result (ATAN2 fixes y=1).
macro_rules! case {
    ($name:ident, $x:expr, $expected:expr, $edit:expr, $updated:expr) => {
        #[test]
        fn $name() {
            worksheet_case(
                &stringify!($name).to_ascii_uppercase(),
                $x,
                $expected,
                $edit,
                $updated,
            );
        }
    };
}

case!(acos, 0.5, FRAC_PI_3, -1.0, PI);
case!(acosh, 2.0, 1.3169578969248166, 1.0, 0.0);
case!(acot, -1.0, 3.0 * FRAC_PI_4, 0.0, FRAC_PI_2);
case!(acoth, 2.0, 0.5493061443340549, -2.0, -0.5493061443340549);
case!(asin, 0.5, FRAC_PI_6, -1.0, -FRAC_PI_2);
case!(asinh, -1.0, -0.881373587019543, 0.0, 0.0);
case!(atan, 1.0, FRAC_PI_4, -1e100, -FRAC_PI_2);
case!(atan2, 2.0, 0.4636476090008061, 0.0, FRAC_PI_2);
case!(atanh, 0.5, 0.5493061443340549, 0.0, 0.0);
case!(cos, 1.0, 0.5403023058681398, 0.0, 1.0);
case!(cosh, -1.0, 1.5430806348152437, 0.0, 1.0);
case!(cot, 1.0, 0.6420926159343306, 1e-10, 1e10);
case!(coth, 1.0, 1.3130352854993315, -1e-10, -1e10);
case!(csc, 1.0, 1.1883951057781212, -1e-10, -1e10);
case!(csch, 1.0, 0.8509181282393216, 1e-10, 1e10);
case!(degrees, FRAC_PI_2, 90.0, -PI, -180.0);
case!(radians, 90.0, FRAC_PI_2, -180.0, -PI);
case!(sec, 1.0, 1.8508157176809255, 0.0, 1.0);
case!(sech, -1.0, 0.6480542736638855, 0.0, 1.0);
case!(sin, 1.0, 0.8414709848078965, 0.0, 0.0);
case!(sinh, -1.0, -1.1752011936438014, 0.0, 0.0);
case!(tan, 1.0, 1.5574077246549023, 0.0, 0.0);
case!(tanh, 1.0, 0.7615941559557649, -1000.0, -1.0);

#[test]
fn atan2_excel_xy_quadrants_axes_and_errors() {
    for (args, expected) in [
        ("2,1", 0.4636476090008061),
        ("-2,1", 2.677945044588987),
        ("-2,-1", -2.677945044588987),
        ("2,-1", -0.4636476090008061),
        ("1,0", 0.0),
        ("-1,0", PI),
        ("-1,-0", PI),
        ("0,1", FRAC_PI_2),
        ("0,-1", -FRAC_PI_2),
        ("1E-200,-1E-200", -FRAC_PI_4),
    ] {
        number(eval(&format!("ATAN2({args})")), expected, args);
    }
    error("ATAN2(0,0)", "#DIV/0!");
    error("ATAN2(1)", "#VALUE!");
    error("ATAN2(1,\"bad\")", "#VALUE!");
    error("ATAN2(1,#REF!)", "#REF!");
    error("ATAN2(#N/A,#REF!)", "#N/A");
}

#[test]
fn atan2_tracks_y_through_origin_error_and_recovery() {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), CellValue::Number(-1.0))
        .unwrap();
    book.set_formula(0, a1("B1"), "ATAN2(0,A1)").unwrap();
    book.set_formula(0, a1("C1"), "DEGREES(B1)").unwrap();
    book.set_formula(0, a1("D1"), "ATAN2(1,0)").unwrap();
    book.recalculate().unwrap();
    number(cached(&book, "C1"), -90.0, "negative y");

    book.set_cell_value(0, a1("A1"), CellValue::Number(0.0))
        .unwrap();
    assert_eq!(book.recalculate_incremental().unwrap().recalculated, 2);
    let mut reopened = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
    for address in ["B1", "C1"] {
        assert_eq!(
            cached(&reopened, address),
            CellValue::Error("#DIV/0!".into())
        );
    }
    reopened.recalculate_incremental().unwrap();
    reopened
        .set_cell_value(0, a1("A1"), CellValue::Number(1.0))
        .unwrap();
    assert_eq!(reopened.recalculate_incremental().unwrap().recalculated, 2);
    number(cached(&reopened, "C1"), 90.0, "positive y");
}

#[test]
fn inverse_domain_endpoints_and_adjacent_numbers() {
    for (formula, expected) in [
        ("ACOS(1)", 0.0),
        ("ASIN(1)", FRAC_PI_2),
        ("ACOS(0.9999999999999999)", 1.4901161193847656e-8),
        ("ASIN(-0.9999999999999999)", -1.5707963118937354),
        ("ACOSH(1.0000000000000002)", 2.1073424255447017e-8),
        ("ACOTH(1.0000000000000002)", 18.36840028483855),
        ("ACOTH(-1.0000000000000002)", -18.36840028483855),
        ("ATANH(0.9999999999999999)", 18.714973875118524),
        ("ATANH(-0.9999999999999999)", -18.714973875118524),
    ] {
        number(eval(formula), expected, formula);
    }
    for formula in [
        "ACOS(-1.0000000000000002)",
        "ACOS(1.0000000000000002)",
        "ASIN(-1.0000000000000002)",
        "ASIN(1.0000000000000002)",
        "ACOSH(0.9999999999999999)",
        "ACOTH(-1)",
        "ACOTH(0)",
        "ACOTH(1)",
        "ATANH(-1)",
        "ATANH(1)",
        "ATANH(2)",
    ] {
        error(formula, "#NUM!");
    }
}

#[test]
fn reciprocals_distinguish_zero_near_poles_and_overflow() {
    for name in ["COT", "COTH", "CSC", "CSCH"] {
        error(&format!("{name}(-0)"), "#DIV/0!");
        error(&format!("{name}(1E-310)"), "#NUM!");
        for sign in [-1.0, 1.0] {
            number(eval(&format!("{name}({sign}E-16)")), sign * 1e16, name);
        }
    }
    // Binary64 neighbours on either side of pi/2. No epsilon snap to a pole.
    for name in ["TAN", "SEC"] {
        number(
            eval(&format!("{name}(1.5707963267948963)")),
            3530114321217157.5,
            name,
        );
        number(
            eval(&format!("{name}(1.5707963267948968)")),
            -6218431163823738.0,
            name,
        );
    }
}

#[test]
fn reciprocal_input_limits_and_ooxml_names() {
    for (name, inside) in [
        ("COT", 0.3068937771063105),
        ("COTH", 1.0),
        ("CSC", -1.0460324040996902),
        ("CSCH", 0.0),
        ("SEC", -3.408451008562928),
        ("SECH", 0.0),
    ] {
        number(eval(&format!("{name}(134217727)")), inside, name);
        error(&format!("{name}(134217728)"), "#NUM!");
        error(&format!("{name}(-134217728)"), "#NUM!");
    }
    for name in ["ACOT", "ACOTH", "COT", "COTH", "CSC", "CSCH", "SEC", "SECH"] {
        let plain = eval(&format!("{name}(2)"));
        assert!(matches!(plain, CellValue::Number(_)));
        assert_eq!(eval(&format!("_xlfn.{name}(2)")), plain);
    }
    error("_xlfn.SIN(1)", "#NAME?");
    error("UNKNOWN(1/0)", "#NAME?");
}

#[test]
fn extreme_magnitudes_and_nested_error_handling() {
    for formula in ["COSH(1000)", "SINH(-1000)", "DEGREES(1E308)"] {
        error(formula, "#NUM!");
        number(eval(&format!("IFERROR({formula},7)")), 7.0, formula);
    }
    for (formula, expected) in [
        ("ACOSH(1E308)", 709.889355822726),
        ("ASINH(-1E308)", -709.889355822726),
        ("SINH(710)", 1.1169973830808557e308),
        ("COSH(-710)", 1.1169973830808557e308),
        ("CSCH(-711)*1E308", -0.3293467350449585),
        ("SECH(711)*1E308", 0.3293467350449585),
        ("ACOTH(1E300)*1E300", 1.0),
        ("TANH(1E300)", 1.0),
        ("RADIANS(1E308)", 1.7453292519943295e306),
        ("IFERROR(ACOS(2),9)", 9.0),
    ] {
        number(eval(formula), expected, formula);
    }
}

#[test]
fn angle_composition_and_scalar_coercion() {
    for (formula, expected) in [
        ("sIn(RaDiAnS(30))", 0.5),
        ("DEGREES(ACOS(-1))", 180.0),
        ("DEGREES(ATAN2(-1,-1))", -135.0),
        ("ASIN(\" 50% \")", FRAC_PI_6),
        ("ATAN(TRUE)", FRAC_PI_4),
        ("COS(A1)", 1.0),
    ] {
        number(eval(formula), expected, formula);
    }
}
