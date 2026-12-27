//! X02 synthetic worksheet cases. Expected values are independent constants,
//! including the Excel ROMAN example for 499. Native LTSC comparison is pending.
#![forbid(unsafe_code)]

mod support;

use std::f64::consts::{E, PI};

use setjoin_spreadsheet::{CellValue, CellValue::Number, ExcelDate, Workbook};
use support::{a1, replace_part_text};

fn text(value: &str) -> CellValue {
    CellValue::Text(value.into())
}

fn error(literal: &str) -> CellValue {
    CellValue::Error(literal.into())
}

fn check_value(formula: &str, actual: &CellValue, expected: &CellValue) {
    if let (Number(a), Number(0.0)) = (actual, expected) {
        assert!(!a.is_sign_negative(), "{formula}: expected +0, got {a}");
    }
    let name = formula.split('(').next().unwrap();
    // Zero absolute tolerance preserves tiny nonzero values and exact zeros.
    if matches!(
        name,
        "EXP" | "LN" | "LOG" | "LOG10" | "POWER" | "SQRT" | "SQRTPI"
    ) {
        if let (Number(a), Number(b)) = (actual, expected) {
            assert!((a - b).abs() <= 2e-15 * b.abs(), "{formula}: {a} vs {b}");
            return;
        }
    }
    assert_eq!(actual, expected, "{formula}");
}

fn check(formula: &str, expected: CellValue) {
    let mut book = Workbook::new();
    book.set_formula(0, a1("B1"), formula).unwrap();
    let actual = book.evaluate_cell(0, a1("B1")).unwrap();
    check_value(formula, &actual, &expected);
}

#[test]
fn abs() {
    check("ABS(-4.25)", Number(4.25));
    check("ABS(-1e308)", Number(1e308));
    check("ABS(-0)", Number(0.0));
    check("ABS(\"x\")", error("#VALUE!"));
    check("ABS(unknownName)", error("#NAME?"));
}

#[test]
fn arabic() {
    check("ARABIC(\" mmxix \")", Number(2019.0));
    check("ARABIC(\"-IV\")", Number(-4.0));
    check("ARABIC(\"\")", Number(0.0));
    check("ARABIC(\"MMMCMXCIX\")", Number(3999.0));
    check("ARABIC(\"IIII\")", Number(4.0));
    check("ARABIC(\"IIV\")", Number(3.0));
    check("ARABIC(\"MMMM\")", Number(4000.0));
    check("ARABIC(\"CMIC\")", Number(999.0));
    check("ARABIC(\" -iiv \")", Number(-3.0));
    for invalid in ["A", "-", "--I", "M X", "123"] {
        check(&format!("ARABIC(\"{invalid}\")"), error("#VALUE!"));
    }
    check("ARABIC(#N/A)", error("#N/A"));
}

#[test]
fn arabic_counts_raw_input_before_trimming_or_removing_the_sign() {
    check(
        &format!("ARABIC(\"{}\")", "M".repeat(255)),
        Number(255_000.0),
    );
    check(
        &format!("ARABIC(\"-{}\")", "M".repeat(254)),
        Number(-254_000.0),
    );
    check(&format!("ARABIC(\"{}I \")", " ".repeat(253)), Number(1.0));
    for invalid in [
        "M".repeat(256),
        format!("-{}", "I".repeat(255)),
        format!("{}I ", " ".repeat(254)),
        " ".repeat(256),
    ] {
        check(&format!("ARABIC(\"{invalid}\")"), error("#VALUE!"));
    }
}

#[test]
fn numeral_conversions_trim_only_ascii_spaces() {
    for space in ['\t', '\u{a0}'] {
        check(&format!("ARABIC(\"{space}IV\")"), error("#VALUE!"));
        check(&format!("ARABIC(\"IV{space}\")"), error("#VALUE!"));
        check(&format!("DECIMAL(\"{space}FF\",16)"), error("#NUM!"));
    }
    check("DECIMAL(\"FF \",16)", error("#NUM!"));
}

#[test]
fn intermediate_ratio_overflow_preserves_the_finite_input() {
    for name in [
        "CEILING.PRECISE",
        "FLOOR.PRECISE",
        "ISO.CEILING",
        "CEILING.MATH",
        "FLOOR.MATH",
    ] {
        check(&format!("{name}(1e308,0.5)"), Number(1e308));
        check(&format!("{name}(-1e308,0.5)"), Number(-1e308));
    }
    check("FLOOR.PRECISE(1e300,1e-10)", Number(1e300));
    check("CEILING.MATH(1e308,9e307)", error("#NUM!"));
}

#[test]
fn adjacent_binary_values_keep_their_rounding_direction_and_remainder() {
    for step in [0.5, 0.25, 0.125] {
        check(
            &format!("CEILING.PRECISE(1+2^-52,{step})"),
            Number(1.0 + step),
        );
        check(
            &format!("FLOOR.PRECISE(1-2^-53,{step})"),
            Number(1.0 - step),
        );
        check(&format!("MOD(1+2^-52,{step})"), Number(f64::EPSILON));
        check(
            &format!("QUOTIENT(1-2^-53,{step})"),
            Number(1.0 / step - 1.0),
        );
    }
    check("CEILING.PRECISE(0.30000000000000004,0.1)", Number(0.4));
    check("FLOOR.PRECISE(0.29999999999999993,0.1)", Number(0.2));
}

#[test]
fn zero_results_have_a_positive_sign() {
    for formula in [
        "QUOTIENT(-1,3)",
        "MOD(-6,3)",
        "MOD(-9,3)",
        "TRUNC(-0.5)",
        "TRUNC(-0.05,1)",
        "CEILING.MATH(-0.5)",
        "CEILING.PRECISE(-0.5)",
        "ISO.CEILING(-0.5)",
        "FLOOR.MATH(-0.5,1,1)",
        "PRODUCT(-1,0)",
        "INT(-0.0)",
        "SQRT(-0.0)",
        "SQRTPI(-0.0)",
        "POWER(-0.0,3)",
    ] {
        check(formula, Number(0.0));
    }
}

#[test]
fn invalid_arity_precedes_domain_errors_but_cannot_hide_cycles() {
    for formula in [
        "DECIMAL(\"X\",2,1)",
        "ODD(9007199254740992,1)",
        "LOG(0,1,2)",
        "MOD(1,0,2)",
        "QUOTIENT(1,0,2)",
        "POWER(0,-1,2)",
        "MOD(#N/A)",
    ] {
        check(formula, error("#VALUE!"));
    }
    let mut book = Workbook::new();
    book.set_defined_name("Loop", "Loop").unwrap();
    book.set_formula(0, a1("B1"), "IFERROR(MOD(1,0,Loop),42)")
        .unwrap();
    assert!(book.recalculate().unwrap().has_cycles());
    assert_eq!(cached(&book, "B1"), &error("#VALUE!"));
}

#[test]
fn base() {
    check("BASE(255,16,4)", text("00FF"));
    check("BASE(35.9,36.9)", text("Z"));
    check("BASE(0,2)", text("0"));
    check("BASE(9007199254740991,2)", text(&"1".repeat(53)));
    check("BASE(0,2,255)", text(&"0".repeat(255)));
    for args in [
        "-1,2",
        "9007199254740992,2",
        "1,1",
        "1,37",
        "1,2,-1",
        "1,2,256",
    ] {
        check(&format!("BASE({args})"), error("#NUM!"));
    }
    check("BASE(\"A\",16)", error("#VALUE!"));
    check("BASE(1,2,3,4)", error("#VALUE!"));
}

#[test]
fn ceiling_math() {
    check("CEILING.MATH(4.1,2)", Number(6.0));
    check("CEILING.MATH(-4.1,-2)", Number(-4.0));
    check("CEILING.MATH(-4.1,2,-1)", Number(-6.0));
    check("CEILING.MATH(-4.1,,1)", Number(-5.0));
    check("CEILING.MATH(-4,0)", Number(0.0));
    check("CEILING.MATH(1e308,9e307)", error("#NUM!"));
    check("CEILING.MATH(1,2,#REF!)", error("#REF!"));
}

#[test]
fn ceiling_precise() {
    check("CEILING.PRECISE(-4.1,-2)", Number(-4.0));
    check("CEILING.PRECISE(0.07,0.01)", Number(0.07));
    check(
        "CEILING.PRECISE(9007199254740991,2)",
        Number(9_007_199_254_740_992.0),
    );
    check("CEILING.PRECISE(1e-300,1e300)", Number(1e300));
    check("CEILING.PRECISE(5,0)", Number(0.0));
    check("CEILING.PRECISE(1,2,1)", error("#VALUE!"));
}

#[test]
fn decimal() {
    check("DECIMAL(\"  ff\",16)", Number(255.0));
    check("DECIMAL(101,2.5)", Number(5.0));
    check("DECIMAL(\"z\",36)", Number(35.0));
    check(
        "DECIMAL(\"1FFFFFFFFFFFFF\",16)",
        Number(9_007_199_254_740_991.0),
    );
    check(&format!("DECIMAL(\"{}1\",2)", "0".repeat(254)), Number(1.0));
    check(
        &format!("DECIMAL(\"{}\",2)", "0".repeat(256)),
        error("#NUM!"),
    );
    check(
        &format!("DECIMAL(\"{}\",36)", "Z".repeat(255)),
        error("#NUM!"),
    );
    for args in ["\"2\",2", "\"-1\",10", "\"G\",16", "0,1", "0,37"] {
        check(&format!("DECIMAL({args})"), error("#NUM!"));
    }
    check("DECIMAL(\"1\",\"bad\")", error("#VALUE!"));
}

#[test]
fn even() {
    check("EVEN(-2.1)", Number(-4.0));
    check("EVEN(0)", Number(0.0));
    check("EVEN(6)", Number(6.0));
    check("EVEN(1e308)", Number(1e308));
    check("EVEN(\"x\")", error("#VALUE!"));
}

#[test]
fn exp() {
    check("EXP(1)", Number(E));
    check("EXP(0)", Number(1.0));
    check("EXP(-1000)", Number(0.0));
    check("EXP(709)", Number(8.218407461554972e307));
    check("EXP(710)", error("#NUM!"));
    check("IFERROR(EXP(1000),42)", Number(42.0));
}

#[test]
fn floor_math() {
    check("FLOOR.MATH(5,2,-1)", Number(4.0));
    check("FLOOR.MATH(-5,-2)", Number(-6.0));
    check("FLOOR.MATH(-5,2,1)", Number(-4.0));
    check("FLOOR.MATH(-5,0,1)", Number(0.0));
    check("FLOOR.MATH(-1e308,9e307)", error("#NUM!"));
    check("FLOOR.MATH(1,1,\"x\")", error("#VALUE!"));
}

#[test]
fn floor_precise() {
    check("FLOOR.PRECISE(-5,-2)", Number(-6.0));
    check("FLOOR.PRECISE(0.3,0.1)", Number(0.3));
    check(
        "FLOOR.PRECISE(9007199254740991,2)",
        Number(9_007_199_254_740_990.0),
    );
    check("FLOOR.PRECISE(0.299999,0.1)", Number(0.2));
    check("FLOOR.PRECISE(-1e-300,1e300)", Number(-1e300));
    check("FLOOR.PRECISE(3,0)", Number(0.0));
    check("FLOOR.PRECISE(3,#N/A)", error("#N/A"));
}

#[test]
fn int() {
    check("INT(-3.1)", Number(-4.0));
    check("INT(-1e-300)", Number(-1.0));
    check("INT(1e308)", Number(1e308));
    check("INT(A1:A2)", error("#VALUE!"));
}

#[test]
fn iso_ceiling() {
    check("ISO.CEILING(-5.3)", Number(-5.0));
    check("ISO.CEILING(5,-2)", Number(6.0));
    check("ISO.CEILING(5,0)", Number(0.0));
    check("ISO.CEILING(1,\"bad\")", error("#VALUE!"));
    check("ISO.CEILING()", error("#VALUE!"));
}

#[test]
fn ln() {
    check("LN(2)", Number(std::f64::consts::LN_2));
    check("LN(1)", Number(0.0));
    check("LN(1e-300)", Number(-690.7755278982137));
    check("LN(-1)", error("#NUM!"));
    check("LN(0)", error("#NUM!"));
}

#[test]
fn log() {
    check("LOG(8,2)", Number(3.0));
    check("LOG(1000)", Number(3.0));
    check("LOG(4,0.5)", Number(-2.0));
    check("LOG(1,2)", Number(0.0));
    check("LOG(8,1)", error("#DIV/0!"));
    for args in ["0", "-1,2", "1,0", "5,-2"] {
        check(&format!("LOG({args})"), error("#NUM!"));
    }
}

#[test]
fn log10() {
    check("LOG10(1000)", Number(3.0));
    check("LOG10(1e-300)", Number(-300.0));
    check("LOG10(1)", Number(0.0));
    check("LOG10(-1)", error("#NUM!"));
    check("LOG10(0)", error("#NUM!"));
}

#[test]
fn modulo() {
    check("MOD(-7,3)", Number(2.0));
    check("MOD(7,-3)", Number(-2.0));
    check("MOD(-7,-3)", Number(-1.0));
    check("MOD(0.3,0.1)", Number(0.0));
    check("MOD(1e20,3)", Number(1.0));
    check("MOD(8000000000000000,9)", Number(8.0));
    check("MOD(1e308,1e-308)", error("#NUM!"));
    check("MOD(1,0)", error("#DIV/0!"));
}

#[test]
fn odd() {
    check("ODD(-3.2)", Number(-5.0));
    check("ODD(-3)", Number(-3.0));
    check("ODD(0)", Number(1.0));
    check("ODD(9007199254740992)", error("#NUM!"));
    check("ODD(#DIV/0!)", error("#DIV/0!"));
}

#[test]
fn pi() {
    check("PI()", Number(PI));
    check("pi()*0", Number(0.0));
    check("PI(0)", error("#VALUE!"));
    check("PPI()", error("#NAME?"));
}

#[test]
fn power() {
    check("POWER(-2,3)", Number(-8.0));
    check("POWER(2,-3)", Number(0.125));
    check("POWER(2,0)", Number(1.0));
    check("POWER(0,0)", error("#NUM!"));
    check("POWER(0,-2)", error("#DIV/0!"));
    check("POWER(-2,0.5)", error("#NUM!"));
    check("POWER(1e200,2)", error("#NUM!"));
    check("POWER(#N/A,#REF!)", error("#N/A"));
}

#[test]
fn product() {
    check("PRODUCT(2,TRUE,\"3\",-4)", Number(-24.0));
    check("PRODUCT({2,TRUE,\"3\",4})", Number(8.0));
    check("PRODUCT()", Number(0.0));
    check("PRODUCT(A1:A3)", Number(0.0));
    check("PRODUCT(5,0,6)", Number(0.0));
    check("PRODUCT(1e308,2)", error("#NUM!"));
    check("PRODUCT(1,\"bad\")", error("#VALUE!"));
    check("PRODUCT({1,#REF!,#N/A})", error("#REF!"));
    check(
        &format!("PRODUCT({})", vec!["1"; 255].join(",")),
        Number(1.0),
    );
    check(
        &format!("PRODUCT({})", vec!["1"; 256].join(",")),
        error("#VALUE!"),
    );

    let mut book = Workbook::new();
    let date = ExcelDate::from_ymd(2024, 6, 15).unwrap();
    for (addr, value) in [
        ("A1", Number(3.0)),
        ("A2", text("2")),
        ("A3", CellValue::Boolean(false)),
        ("A4", CellValue::Date(date)),
    ] {
        book.set_cell_value(0, a1(addr), value).unwrap();
    }
    book.set_formula(0, a1("B1"), "PRODUCT(A:A,A2,A3)").unwrap();
    book.recalculate().unwrap();
    assert_eq!(cached(&book, "B1"), &Number(3.0 * date.serial()));
    book.set_cell_value(0, a1("A5"), error("#N/A")).unwrap();
    assert_eq!(book.recalculate_incremental().unwrap().recalculated, 1);
    assert_eq!(cached(&book, "B1"), &error("#N/A"));
}

#[test]
fn quotient() {
    check("QUOTIENT(-7,3)", Number(-2.0));
    check("QUOTIENT(7,-3)", Number(-2.0));
    check("QUOTIENT(-1,3)", Number(0.0));
    check("QUOTIENT(0.3,0.1)", Number(3.0));
    check("QUOTIENT(1,0)", error("#DIV/0!"));
    check("QUOTIENT(1e308,1e-308)", error("#NUM!"));
}

#[test]
fn roman() {
    for (form, expected) in ["CDXCIX", "LDVLIV", "XDIX", "VDIV", "ID"]
        .iter()
        .enumerate()
    {
        check(&format!("ROMAN(499,{form})"), text(expected));
        check(&format!("ARABIC(\"{expected}\")"), Number(499.0));
    }
    check("ROMAN(499,TRUE)", text("CDXCIX"));
    check("ROMAN(499,FALSE)", text("ID"));
    check("ROMAN(1)", text("I"));
    check("ROMAN(3999)", text("MMMCMXCIX"));
    check("ROMAN(0)", text(""));
    for args in ["-1", "4000", "1,-1", "1,5", "1,0,1"] {
        check(&format!("ROMAN({args})"), error("#VALUE!"));
    }
}

#[test]
fn sign() {
    check("SIGN(1e308)", Number(1.0));
    check("SIGN(-1e-300)", Number(-1.0));
    check("SIGN(-0)", Number(0.0));
    check("SIGN(\"x\")", error("#VALUE!"));
}

#[test]
fn sqrt() {
    check("SQRT(2)", Number(std::f64::consts::SQRT_2));
    check("SQRT(1e-300)", Number(1e-150));
    check("SQRT(0)", Number(0.0));
    check("SQRT(-1e-300)", error("#NUM!"));
}

#[test]
fn sqrtpi() {
    check("SQRTPI(1)", Number(1.772453850905516));
    check("SQRTPI(0)", Number(0.0));
    check("SQRTPI(-1)", error("#NUM!"));
    check("SQRTPI(1e308)", error("#NUM!"));
}

#[test]
fn trunc() {
    check("TRUNC(-4.9)", Number(-4.0));
    check("TRUNC(-123.45,-1)", Number(-120.0));
    check("TRUNC(-0.299,2.9)", Number(-0.29));
    check("TRUNC(0.29,2)", Number(0.29));
    check("TRUNC(1e308,1000)", Number(1e308));
    check("TRUNC(1e308,-1e308)", Number(0.0));
    check("TRUNC(1e-300,300)", Number(1e-300));
    check("TRUNC(3,\"x\")", error("#VALUE!"));
}

#[test]
fn all_roman_forms_round_trip_for_every_supported_integer() {
    for form in 0..=4 {
        let mut book = Workbook::new();
        for n in 1..=3999 {
            book.set_formula(
                0,
                a1(&format!("A{n}")),
                &format!("ARABIC(ROMAN({n},{form}))"),
            )
            .unwrap();
        }
        assert_eq!(book.recalculate().unwrap().recalculated, 3999);
        for n in 1..=3999 {
            assert_eq!(
                cached(&book, &format!("A{n}")),
                &Number(f64::from(n)),
                "n={n}, form={form}"
            );
        }
    }
}

fn cached<'a>(book: &'a Workbook, addr: &str) -> &'a CellValue {
    book.cell(0, a1(addr)).unwrap().cached.as_ref().unwrap()
}

// B1 is itself a formula so a stale intermediate can corrupt every result.
// Columns of expectations correspond to changing the source A1 from 4 to -9.
fn exercise_recalculation(poison: bool) {
    let cases = [
        ("ABS(B1)", Number(4.0), Number(9.0)),
        ("ARABIC(IF(B1>0,\"IV\",\"IX\"))", Number(4.0), Number(9.0)),
        ("BASE(B1,2)", text("100"), error("#NUM!")),
        ("CEILING.MATH(B1,3,1)", Number(6.0), Number(-9.0)),
        ("CEILING.PRECISE(B1,2)", Number(4.0), Number(-8.0)),
        ("DECIMAL(B1,16)", Number(4.0), error("#NUM!")),
        ("EVEN(B1)", Number(4.0), Number(-10.0)),
        (
            "EXP(B1)",
            Number(54.598150033144236),
            Number(0.00012340980408667956),
        ),
        ("FLOOR.MATH(B1,2,1)", Number(4.0), Number(-8.0)),
        ("FLOOR.PRECISE(B1,2)", Number(4.0), Number(-10.0)),
        ("INT(B1/2)", Number(2.0), Number(-5.0)),
        ("ISO.CEILING(B1,2)", Number(4.0), Number(-8.0)),
        ("LN(B1)", Number(1.3862943611198906), error("#NUM!")),
        ("LOG(B1,2)", Number(2.0), error("#NUM!")),
        ("LOG10(B1)", Number(0.6020599913279624), error("#NUM!")),
        ("MOD(B1,3)", Number(1.0), Number(0.0)),
        ("ODD(B1)", Number(5.0), Number(-9.0)),
        ("PI()*B1", Number(4.0 * PI), Number(-9.0 * PI)),
        ("POWER(B1,2)", Number(16.0), Number(81.0)),
        ("PRODUCT(B1:B2,3)", Number(12.0), Number(-27.0)),
        ("QUOTIENT(26,B1+9)", Number(2.0), error("#DIV/0!")),
        ("ROMAN(B1)", text("IV"), error("#VALUE!")),
        ("SIGN(B1)", Number(1.0), Number(-1.0)),
        ("SQRT(B1)", Number(2.0), error("#NUM!")),
        ("SQRTPI(B1)", Number(3.544907701811032), error("#NUM!")),
        ("TRUNC(B1/2)", Number(2.0), Number(-4.0)),
    ];
    assert_eq!(cases.len(), 26);
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), Number(4.0)).unwrap();
    book.set_formula(0, a1("B1"), "A1*1").unwrap();
    book.set_formula(0, a1("D1"), "PI()").unwrap();
    for (i, (formula, _, _)) in cases.iter().enumerate() {
        book.set_formula(0, a1(&format!("C{}", i + 1)), formula)
            .unwrap();
    }
    let total = cases.len() + 2;
    if poison {
        let bytes = replace_part_text(
            &book.to_bytes().unwrap(),
            "xl/worksheets/sheet1.xml",
            |xml| {
                assert_eq!(xml.matches("</f>").count(), total);
                xml.replace("</f>", "</f><v>888888</v>")
            },
        );
        book = Workbook::from_bytes(&bytes).unwrap();
    }
    for (_, cell) in book
        .active_sheet()
        .unwrap()
        .cells()
        .filter(|(_, c)| c.formula.is_some())
    {
        assert_eq!(cell.cached, poison.then_some(Number(888888.0)));
    }
    assert_eq!(book.evaluate_cell(0, a1("C3")).unwrap(), text("100"));

    for (index, source) in [4.0, -9.0, 4.0].into_iter().enumerate() {
        if index > 0 {
            book.set_cell_value(0, a1("A1"), Number(source)).unwrap();
        }
        let report = book.recalculate_incremental().unwrap();
        let affected = if index == 0 { total } else { total - 1 };
        assert_eq!(report.total_formulas, total);
        assert_eq!((report.dirty, report.recalculated), (affected, affected));
        assert!(!report.has_cycles());
        let verify = |book: &Workbook| {
            assert_eq!(cached(book, "B1"), &Number(source));
            assert_eq!(cached(book, "D1"), &Number(PI));
            for (i, (formula, initial, edited)) in cases.iter().enumerate() {
                let addr = format!("C{}", i + 1);
                assert_eq!(
                    book.cell(0, a1(&addr)).unwrap().formula.as_deref(),
                    Some(*formula)
                );
                check_value(
                    formula,
                    cached(book, &addr),
                    if source > 0.0 { initial } else { edited },
                );
            }
        };
        verify(&book);
        assert_eq!(book.recalculate_incremental().unwrap().recalculated, 0);
        let mut reopened = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
        verify(&reopened);
        assert_eq!(
            reopened.recalculate_incremental().unwrap().recalculated,
            total
        );
        verify(&reopened);
        assert_eq!(book.recalculate().unwrap().recalculated, total);
        verify(&book);
    }
}

#[test]
fn clean_workbook_recalculates_and_reopens() {
    exercise_recalculation(false);
}

#[test]
fn wrong_caches_are_replaced_before_incremental_edits_and_reopen() {
    exercise_recalculation(true);
}

#[test]
fn imported_function_names_and_error_propagation() {
    check("_xlfn.ceiling.math(-5,2,1)", Number(-6.0));
    check("_xlfn.BASE(10,16)", text("A"));
    check("_xlfn.unlisted(1)", error("#NAME?"));
    check("DECIMAL(BASE(255,16),16)", Number(255.0));
    check("LOG(#REF!,#N/A)", error("#REF!"));
    check("BASE(#N/A,2)", error("#N/A"));
    check("TRUNC(#NAME?,1)", error("#NAME?"));
    check("SQRTPI(1,2)", error("#VALUE!"));
    check("IFERROR(SQRTPI(1e308),-1)", Number(-1.0));
}
