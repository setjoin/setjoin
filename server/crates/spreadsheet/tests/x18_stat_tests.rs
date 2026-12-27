//! Public worksheet and XLSX tests for X18. All inputs are synthetic.

mod support;

use setjoin_spreadsheet::{CellValue, Workbook};
use support::{a1, replace_part_text};

fn result(formula: &str) -> CellValue {
    let mut book = Workbook::new();
    book.set_formula(0, a1("D1"), formula).unwrap();
    book.evaluate_cell(0, a1("D1")).unwrap()
}

fn close(value: CellValue, expected: f64, formula: &str) {
    let CellValue::Number(x) = value else {
        panic!("{formula} returned {value:?}, expected {expected}");
    };
    let tolerance = 2e-12 * expected.abs();
    assert!(
        (x - expected).abs() <= tolerance,
        "{formula}: {x:e} vs {expected:e}"
    );
}

// The F(4,6) CDF is the integral of 12u(1-u)^2, u = 4x/(4x+6).
// Chi-square with df=4 has survival exp(-x/2)(1+x/2). For the other
// sample probabilities, integrate the densities independently using
// t = sqrt(df) tan(theta) and F = (d2/d1) tan(theta)^2.
const CASES: &[(&str, f64)] = &[
    ("_xlfn.Chisq.Dist(C1*4,4.9,TRUE)", 0.5939941502901619),
    ("CHISQ.DIST.RT(C1*4,4)", 0.4060058497098381),
    ("CHISQ.INV(C1*0.5939941502901619,4)", 4.0),
    ("CHISQ.INV.RT(C1*0.4060058497098381,4)", 4.0),
    ("CHISQ.TEST(A1:A3,{2;2;4})", 0.7788007830714049),
    ("F.DIST(C1*1.5,4.9,6.5,TRUE)", 0.6875),
    ("F.DIST.RT(C1*1.5,4,6)", 0.3125),
    ("F.INV(C1*0.6875,4,6)", 1.5),
    ("F.INV.RT(C1*0.3125,4,6)", 1.5),
    ("F.TEST(A1:A4,B1:B5)", 0.6220740899919361),
    ("CONFIDENCE.NORM(0.05,C1*2.5,50.7)", 0.6929519121748389),
    ("CONFIDENCE.T(0.05,C1*SQRT(11),11)", 2.228138851986275),
    ("T.DIST(C1*2,10.7,TRUE)", 0.9633059826146298),
    ("T.DIST.2T(C1*2,10)", 0.07338803477074035),
    ("T.DIST.RT(C1*2,10)", 0.036694017385370176),
    ("T.INV(C1*0.025,10)", -2.228138851986275),
    ("T.INV.2T(C1*0.05,10)", 2.228138851986275),
    ("T.TEST(A1:A4,B1:B4,2,1)", 0.018219854743222404),
    ("T.TEST(A1:A4,B1:B5,2,2)", 0.19697412846873372),
    ("T.TEST(A1:A4,B1:B5,2,3)", 0.18176815539659824),
    ("Z.TEST(A1:A4,2)", 0.129111323870784),
    ("Z.TEST(A1:A4,2,3)", 0.12167250457438125),
];

fn workbook(first: f64) -> Workbook {
    let mut book = Workbook::new();
    for (col, values) in [
        ('A', &[first, 2., 4., 8.][..]),
        ('B', &[2., 5., 7., 10., 13.][..]),
    ] {
        for (i, x) in values.iter().enumerate() {
            book.set_cell_value(0, a1(&format!("{col}{}", i + 1)), CellValue::Number(*x))
                .unwrap();
        }
    }
    book.set_formula(0, a1("C1"), "A1*1").unwrap();
    book.set_formula(0, a1("C2"), "T.DIST(0,3,TRUE)").unwrap();
    book.set_formula(0, a1("C3"), "CHISQ.DIST(-C1,2,TRUE)")
        .unwrap();
    for (i, (formula, _)) in CASES.iter().enumerate() {
        book.set_formula(0, a1(&format!("D{}", i + 1)), formula)
            .unwrap();
    }
    book
}

fn compare(book: &Workbook, expected: &Workbook) {
    for (addr, cell) in expected.sheets()[0].cells() {
        let actual = book.cell(0, addr).unwrap();
        assert_eq!(actual.formula, cell.formula, "{addr:?}");
        assert_eq!(actual.value, cell.value, "{addr:?}");
        assert_eq!(actual.cached, cell.cached, "{addr:?}");
    }
}

#[test]
fn clean_and_poisoned_caches_edit_full_and_reopen() {
    let mut baseline = workbook(1.0);
    let bytes = baseline.to_bytes().unwrap();
    let poisoned = replace_part_text(&bytes, "xl/worksheets/sheet1.xml", |xml| {
        assert_eq!(xml.matches("</f>").count(), CASES.len() + 3);
        xml.replace("</f>", "</f><v>-98765</v>")
    });
    baseline.recalculate().unwrap();
    let mut edited = workbook(1.25);
    edited.recalculate().unwrap();
    for (i, &(formula, expected)) in CASES.iter().enumerate() {
        let addr = a1(&format!("D{}", i + 1));
        let cache = baseline.cell(0, addr).unwrap().cached.clone().unwrap();
        close(cache.clone(), expected, formula);
        let next = edited.cell(0, addr).unwrap().cached.clone().unwrap();
        assert!(matches!(next, CellValue::Number(_)), "{formula}");
        assert_ne!(cache, next, "{formula}");
    }
    assert_eq!(
        baseline.cell(0, a1("C3")).unwrap().cached,
        Some(CellValue::Error("#NUM!".into()))
    );
    for (input, stale) in [
        (&bytes, None),
        (&poisoned, Some(CellValue::Number(-98765.0))),
    ] {
        let mut book = Workbook::from_bytes(input).unwrap();
        for (_, cell) in book.sheets()[0]
            .cells()
            .filter(|(_, c)| c.formula.is_some())
        {
            assert_eq!(cell.cached, stale);
        }
        close(
            book.evaluate_cell(0, a1("D1")).unwrap(),
            CASES[0].1,
            CASES[0].0,
        );
        let first = book.recalculate_incremental().unwrap();
        assert_eq!(first.recalculated, CASES.len() + 3);
        compare(&book, &baseline);
        book.set_cell_value(0, a1("A1"), CellValue::Number(1.25))
            .unwrap();
        let report = book.recalculate_incremental().unwrap();
        assert_eq!(report.recalculated, CASES.len() + 2); // C2 stays clean.
        compare(&book, &edited);
        book.recalculate().unwrap();
        compare(&book, &edited);
        let mut reopened = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
        compare(&reopened, &edited);
        reopened.recalculate().unwrap();
        compare(&reopened, &edited);
    }
}

#[test]
fn densities_endpoints_and_small_tails() {
    for (formula, expected) in [
        ("CHISQ.DIST(4,4,FALSE)", 0.1353352832366127),
        ("CHISQ.DIST(0,2,FALSE)", 0.5),
        ("CHISQ.DIST(0,3,FALSE)", 0.0),
        ("CHISQ.INV(0,1)", 0.0),
        ("CHISQ.INV.RT(1,1)", 0.0),
        ("CHISQ.DIST.RT(200,2)", 3.720075976020836e-44),
        ("CHISQ.INV.RT(1E-100,2)", 460.51701859880916),
        ("CHISQ.DIST(100000000,100000000,TRUE)", 0.5000188063194537),
        // Independent integration of the standardized gamma density.
        ("CHISQ.DIST(99900000,100000000,TRUE)", 7.56028505272753e-13),
        ("CHISQ.DIST(100100000,100000000,TRUE)", 0.9999999999992184),
        ("CHISQ.DIST.RT(100100000,100000000)", 7.816251316889679e-13),
        ("F.DIST(1,4,4,TRUE)", 0.5),
        ("F.DIST(1.5,4,6,FALSE)", 0.25),
        ("F.DIST(0,2,4,FALSE)", 1.0),
        ("F.INV(0,3,7)", 0.0),
        ("F.INV.RT(1,3,7)", 0.0),
        ("F.DIST.RT(1E30,2,2)", 1e-30),
        ("T.DIST(-2,10,FALSE)", 0.06114576632121821),
        ("T.DIST.RT(-1,1)", 0.75),
        ("T.DIST.RT(2,1000000000)", 0.0227501320831566),
        ("T.INV(0.5,3)", 0.0),
        ("T.INV.2T(1,3)", 0.0),
        ("T.INV.2T(1E-20,1)", 6.366197723675814e19),
        ("T.INV.2T(1E-200,1)", 6.366197723675814e199),
        ("Z.TEST({10},0,1)", 7.619853024160526e-24),
        ("Z.TEST({-1},0,1)", 0.8413447460685429),
        ("CONFIDENCE.NORM(0.05,1,1)", 1.959963984540054),
    ] {
        close(result(formula), expected, formula);
    }
}

#[test]
fn sample_shapes_coercions_and_symmetry() {
    for (formula, expected) in [
        ("CHISQ.TEST({3,1;3,1},{2,2;2,2})", 0.15729920705028513),
        ("CHISQ.TEST({1,2,4},{2,2,4})", 0.7788007830714049),
        ("CHISQ.TEST({1,2,4},{2,\"skip\",4})", 0.7788007830714049),
        ("F.TEST({2,5,7,10,13},{1,2,4,8})", 0.6220740899919361),
        (
            "F.TEST({1000000000001,1000000000002,1000000000004,1000000000008},{2,5,7,10,13})",
            0.6220740899919361,
        ),
        ("T.TEST({2,5,7,10,13},{1,2,4,8},1,3)", 0.09088407769829912),
        ("Z.TEST({1,TRUE,2,\"noise\",4,8},2)", 0.129111323870784),
        ("Z.TEST({1,2,4,8},2,)", 0.129111323870784),
    ] {
        close(result(formula), expected, formula);
    }
    let mut book = workbook(1.0);
    book.clear_cell(0, a1("A2")).unwrap();
    book.set_formula(0, a1("E1"), "T.TEST(A1:A4,B1:B4,2,1)")
        .unwrap();
    assert_eq!(
        book.evaluate_cell(0, a1("E1")).unwrap(),
        result("T.TEST({1,4,8},{2,7,10},2,1)")
    );
}

#[test]
fn complement_reciprocity_and_inversion() {
    for x in [0.01, 0.5, 1.0, 2.75, 100.0] {
        for formula in [
            format!("CHISQ.DIST({x},5,TRUE)+CHISQ.DIST.RT({x},5)"),
            format!("F.DIST({x},3,8,TRUE)+F.DIST.RT({x},3,8)"),
            format!("F.DIST({x},3,8,TRUE)+F.DIST(1/{x},8,3,TRUE)"),
            format!("T.DIST({x},8,TRUE)+T.DIST.RT({x},8)"),
            format!("T.DIST.2T({x},8)/(2*T.DIST.RT({x},8))"),
        ] {
            close(result(&formula), 1.0, &formula);
        }
    }
    for p in [1e-20, 1e-8, 0.01, 0.25, 0.5, 0.99, 0.9999999] {
        for df in [1, 7, 100, 1000] {
            for formula in [
                format!("CHISQ.DIST(CHISQ.INV({p},{df}),{df},TRUE)"),
                format!("CHISQ.DIST.RT(CHISQ.INV.RT({p},{df}),{df})"),
                format!("F.DIST(F.INV({p},{df},6),{df},6,TRUE)"),
                format!("F.DIST.RT(F.INV.RT({p},6,{df}),6,{df})"),
                format!("T.DIST(T.INV({p},{df}),{df},TRUE)"),
                format!("T.DIST.2T(T.INV.2T({p},{df}),{df})"),
            ] {
                close(result(&formula), p, &formula);
            }
            if p >= 0.01 {
                // Subtract near the median, where both quantiles approach zero
                // and rounding 1-p/2 by one ulp dominates their ratio.
                let formula = format!("T.INV.2T({p},{df})-T.INV(1-{p}/2,{df})");
                let CellValue::Number(delta) = result(&formula) else {
                    panic!("{formula}");
                };
                assert!(delta.abs() <= 2e-12, "{formula}: {delta:e}");
            }
        }
    }
}

#[test]
fn paired_errors_precede_shape_and_selectors() {
    for formula in [
        "T.TEST(#REF!,{1,2},2,1)",
        "T.TEST({1,2},#REF!,2,1)",
        "T.TEST(#REF!,#N/A,0,4)",
        "T.TEST({1,2},#REF!,\"bad\",1)",
    ] {
        assert_eq!(
            result(formula),
            CellValue::Error("#REF!".into()),
            "{formula}"
        );
    }
    let mut book = workbook(1.0);
    book.set_cell_value(0, a1("A1"), CellValue::Error("#REF!".into()))
        .unwrap();
    book.set_formula(0, a1("E1"), "T.TEST(A1,B1:B3,2,1)")
        .unwrap();
    assert_eq!(
        book.evaluate_cell(0, a1("E1")).unwrap(),
        CellValue::Error("#REF!".into())
    );
}

#[test]
fn student_normal_limit() {
    for (formula, expected) in [
        ("T.DIST.RT(2,1E200)", 0.02275013194817921),
        ("T.DIST(0.5,1E308,TRUE)", 0.6914624612740131),
        ("T.DIST(0.5,1E308,FALSE)", 0.3520653267642995),
        ("T.INV.2T(0.05,1E200)", 1.959963984540054),
        ("CONFIDENCE.T(0.05,1,1E200)", 1.959963984540054e-100),
    ] {
        close(result(formula), expected, formula);
    }
}

#[test]
fn fisher_tails_survive_extreme_odds() {
    // At d2=1 the leading right tail is sqrt(2/(pi*x)) times
    // (1 - 1/(4*d1) + O(d1^-2)). Reciprocity gives the left tail.
    for (formula, expected) in [
        ("F.INV.RT(1E-150,1000000000,1)", 6.3661977204927145e299),
        (
            "F.DIST.RT(F.INV.RT(1E-150,1000000000,1),1000000000,1)",
            1e-150,
        ),
        ("F.DIST(1E-308,1,9000000000,TRUE)", 7.978845607807019e-155),
        ("F.DIST(1E-308,1,9000000000,FALSE)", 3.9894228039035095e153),
        ("F.DIST.RT(1E308,9000000000,1)", 7.978845607807019e-155),
        ("F.DIST(0,1,9000000000,TRUE)", 0.0),
    ] {
        close(result(formula), expected, formula);
    }
}

#[test]
fn worksheet_errors_and_arity() {
    for (formula, error) in [
        ("Z.TEST(A1:A3,2)", "#N/A"),
        ("Z.TEST(A1:A3,2,)", "#N/A"),
        ("Z.TEST({\"a\"},1)", "#N/A"),
        ("Z.TEST({\"a\"},1,1)", "#N/A"),
        ("Z.TEST({\"a\"},1,#REF!)", "#REF!"),
        ("Z.TEST({\"a\"},1,\"bad\")", "#VALUE!"),
        ("CHISQ.DIST(0,1,FALSE)", "#NUM!"),
        ("F.DIST(0,1,5,FALSE)", "#NUM!"),
        ("T.INV.2T(1E-310,1)", "#NUM!"),
        ("T.TEST({1,1},{2,2},2,3)", "#DIV/0!"),
        ("F.TEST({1E200,-1E200},{1,2})", "#NUM!"),
        ("CHISQ.DIST(-1,3,TRUE)", "#NUM!"),
        ("CHISQ.DIST.RT(2,0.99)", "#NUM!"),
        ("CHISQ.DIST.RT(2,10000000001)", "#NUM!"),
        ("CHISQ.TEST(#REF!,{1,2})", "#REF!"),
        ("CHISQ.INV(1,2)", "#NUM!"),
        ("CHISQ.INV.RT(0,2)", "#NUM!"),
        ("CHISQ.TEST({1,2},{1;2})", "#N/A"),
        ("CHISQ.TEST({1},{1})", "#N/A"),
        ("CHISQ.TEST(A1,1)", "#N/A"),
        ("CHISQ.TEST({1},{0})", "#DIV/0!"),
        ("CHISQ.TEST({1,2},{0,2})", "#DIV/0!"),
        ("CHISQ.TEST({1,2},{1,-1})", "#DIV/0!"),
        ("F.DIST(-1,2,3,TRUE)", "#NUM!"),
        ("F.DIST.RT(1,2,0)", "#NUM!"),
        ("F.DIST(1,10000000000,2,TRUE)", "#NUM!"),
        ("F.INV(1,3,7)", "#NUM!"),
        ("F.INV.RT(0,3,7)", "#NUM!"),
        ("F.INV.RT(1.1,3,7)", "#NUM!"),
        ("F.TEST({1},{1,2})", "#DIV/0!"),
        ("F.TEST({1,2},{4,4})", "#DIV/0!"),
        ("CONFIDENCE.T(0.01,1,1)", "#DIV/0!"),
        ("CONFIDENCE.NORM(0,1,1)", "#NUM!"),
        ("CONFIDENCE.T(1,1,2)", "#NUM!"),
        ("CONFIDENCE.NORM(0.1,0,2)", "#NUM!"),
        ("CONFIDENCE.NORM(0.1,1,0.9)", "#NUM!"),
        ("T.DIST.2T(-1,2)", "#NUM!"),
        ("T.DIST(1,0,TRUE)", "#NUM!"),
        ("T.INV(0,2)", "#NUM!"),
        ("T.INV(1,2)", "#NUM!"),
        ("T.INV.2T(0,2)", "#NUM!"),
        ("T.INV.2T(1.01,2)", "#NUM!"),
        ("T.TEST({1,2},{1,2},0,1)", "#NUM!"),
        ("T.TEST({1,2},{1,2},2,4)", "#NUM!"),
        ("T.TEST({1,2},{1,2,3},2,1)", "#N/A"),
        ("T.TEST({1,2},{2,3},2,1)", "#DIV/0!"),
        ("Z.TEST({1},1)", "#DIV/0!"),
        ("Z.TEST({1,1},1)", "#NUM!"),
        ("Z.TEST({1,2},1,0)", "#NUM!"),
        ("Z.TEST({1,2},1,-1)", "#NUM!"),
        ("Z.TEST({1,#REF!},1)", "#REF!"),
        ("F.TEST({1,#N/A},{1,2})", "#N/A"),
        ("T.DIST(\"bad\",4,TRUE)", "#VALUE!"),
        ("T.DIST(1,3)", "#VALUE!"),
        ("CHISQ.DIST.RT(1,4,1)", "#VALUE!"),
        ("F.INV(#DIV/0!,4,3)", "#DIV/0!"),
        ("_xlfn.UNKNOWN(1)", "#NAME?"),
    ] {
        assert_eq!(result(formula), CellValue::Error(error.into()), "{formula}");
    }
}
