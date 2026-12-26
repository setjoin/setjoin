//! X17 scalar results and cache independence through the public workbook API.
mod support;

use setjoin_spreadsheet::{CellValue, Workbook};
use std::f64::consts::{E, PI};
use support::{a1, replace_part_text};

fn eval(formula: &str) -> CellValue {
    let mut book = Workbook::with_sheet_name("Distributions").unwrap();
    book.set_formula(0, a1("B1"), formula).unwrap();
    book.evaluate_cell(0, a1("B1")).unwrap()
}

fn number(formula: &str) -> f64 {
    match eval(formula) {
        CellValue::Number(n) => n,
        other => panic!("{formula} returned {other:?}"),
    }
}

fn close(formula: &str, expected: f64) {
    let actual = number(formula);
    assert!(
        (actual - expected).abs() <= 1e-12 * expected.abs().max(1.0),
        "{formula}: {actual} vs {expected}"
    );
}

fn relative(formula: &str, expected: f64) {
    let actual = number(formula);
    assert!(
        (actual / expected - 1.0).abs() <= 1e-12,
        "{formula}: {actual:e} vs {expected:e}"
    );
}

#[test]
fn closed_forms_and_reference_values() {
    for (formula, expected) in [
        // At the midpoint, I_x(a,b) is the fair binomial tail from a to a+b-1.
        ("BETA.DIST(2,8,10,TRUE,1,3)", 0.6854705810546875),
        ("BETA.DIST(0.5,1000,1010,TRUE)", 0.5882698275437275),
        ("BETA.INV(0.6854705810546875,8,10,1,3)", 2.0),
        ("BETA.DIST(0.25,0.5,0.5,TRUE)", 1.0 / 3.0),
        (
            "BETA.DIST(3,2,3,FALSE,2,6)",
            12.0 * 0.25 * 0.75 * 0.75 / 4.0,
        ),
        ("BETA.DIST(0,1,4,FALSE)", 4.0),
        ("BETA.DIST(1,3,1,FALSE)", 3.0),
        ("BETA.DIST(1,2,2,TRUE,,2)", 0.5),
        ("BETA.INV(0.25,1,1,-3)", -2.0),
        ("GAMMA(0.5)", PI.sqrt()),
        ("GAMMA(-0.5)", -2.0 * PI.sqrt()),
        ("GAMMA(-1.5)", 4.0 * PI.sqrt() / 3.0),
        ("GAMMALN(0.5)", 0.5 * PI.ln()),
        ("GAMMALN.PRECISE(10)", 362880.0_f64.ln()),
        ("GAMMA.DIST(0,1,4,FALSE)", 0.25),
        ("GAMMA.DIST(3,2,3,TRUE)", 1.0 - 2.0 / E),
        ("GAMMA.DIST(3,2,3,FALSE)", 1.0 / (3.0 * E)),
        ("GAMMA.DIST(1000,1000,1,TRUE)", 0.5042052441802155),
        ("GAMMA.DIST(1e6,1e6,1,TRUE)", 0.5001329807608725),
        ("GAMMA.INV(0.75,1,2)", 2.0 * 4.0_f64.ln()),
        ("LOGNORM.DIST(1,0,2,FALSE)", 0.5 / (2.0 * PI).sqrt()),
        ("LOGNORM.INV(0.5,1,2)", E),
        ("NORM.DIST(42,40,1.5,TRUE)", 0.9087887802741321),
        ("NORM.INV(0.975,10,2)", 13.919927969080108),
        ("_xlfn.norm.s.dist(-1,TRUE)", 0.15865525393145705),
        ("NORM.S.INV(0.025)", -1.959963984540054),
        ("PHI(0)", 1.0 / (2.0 * PI).sqrt()),
        ("GAUSS(1)", 0.3413447460685429),
        ("EXPON.DIST(0.5,2,1)", 1.0 - 1.0 / E),
        ("EXPON.DIST(0.5,2,0)", 2.0 / E),
        ("FISHER(0.5)", 0.5 * 3.0_f64.ln()),
        ("FISHERINV(1000)", 1.0),
        ("WEIBULL.DIST(2,3,2,TRUE)", 1.0 - 1.0 / E),
        ("WEIBULL.DIST(2,3,2,FALSE)", 1.5 / E),
        ("WEIBULL.DIST(0,1,2,FALSE)", 0.5),
        ("WEIBULL.DIST(0,2,2,FALSE)", 0.0),
    ] {
        close(formula, expected);
    }
}

#[test]
fn distribution_identities_and_tail_accuracy() {
    let mut factorial = 1.0;
    for n in 1..=30 {
        factorial *= f64::from(n);
        close(&format!("GAMMA({n}+1)"), factorial);
    }
    for x in [0.0, 0.01, 0.24, 0.5, 0.875, 0.9999] {
        close(&format!("FISHERINV(FISHER(-{x}))"), -x);
        close(&format!("PHI(-{x})-PHI({x})"), 0.0);
        close(&format!("GAUSS(-{x})-NORM.S.DIST(-{x},TRUE)"), -0.5);
        close(
            &format!("BETA.DIST({x},1.25,3.75,TRUE)+BETA.DIST(1-{x},3.75,1.25,TRUE)"),
            1.0,
        );
    }
    for p in [1e-10, 0.001, 0.02425, 0.25, 0.5, 0.9, 1.0 - 1e-10] {
        for formula in [
            format!("NORM.S.DIST(NORM.S.INV({p}),TRUE)"),
            format!("NORM.DIST(NORM.INV({p},3,0.75),3,0.75,TRUE)"),
            format!("LOGNORM.DIST(LOGNORM.INV({p},2,1.25),2,1.25,TRUE)"),
            format!("BETA.DIST(BETA.INV({p},2.25,4.75),2.25,4.75,TRUE)"),
            format!("BETA.DIST(BETA.INV({p},0.5,3),0.5,3,TRUE)"),
            format!("GAMMA.DIST(GAMMA.INV({p},0.5,3),0.5,3,TRUE)"),
            format!("GAMMA.DIST(GAMMA.INV({p},12.5,2),12.5,2,TRUE)"),
        ] {
            relative(&formula, p);
        }
    }
    relative("NORM.S.INV(1e-10)", -6.361340902404056);
    relative("NORM.S.INV(1-1e-10)", 6.361340889697422);
    relative("NORM.S.DIST(-10,TRUE)", 7.619853024160526e-24);
    relative("NORM.S.DIST(NORM.S.INV(1e-100),TRUE)", 1e-100);
    relative("GAUSS(1e-14)", 1e-14 / (2.0 * PI).sqrt());
    relative(
        "GAMMA.INV(1-1e-10,1,3)",
        -3.0 * (1.0_f64 - (1.0 - 1e-10)).ln(),
    );
    relative("GAMMA.INV(1e-10,1,3)", -3.0 * (-1e-10_f64).ln_1p());
    relative("BETA.INV(1e-10,0.5,1)", 1e-20);
    relative("BETA.INV(0.75,0.01,1)", 0.75_f64.powi(100));
    relative("BETA.DIST(BETA.INV(0.75,0.01,2),0.01,2,TRUE)", 0.75);
    relative(
        "BETA.INV(1-1e-10,1,4)",
        1.0 - (1.0_f64 - (1.0 - 1e-10)).powf(0.25),
    );
    relative("EXPON.DIST(1e-16,2,TRUE)", 2e-16);
    relative("WEIBULL.DIST(1e-8,2,1,TRUE)", 1e-16);
}

#[test]
fn density_matches_seven_point_cdf_derivative() {
    for (name, parameters, x) in [
        ("NORM.S.DIST", "", 0.75),
        ("NORM.DIST", ",1,2", 1.5),
        ("LOGNORM.DIST", ",0,1.25", 2.0),
        ("GAMMA.DIST", ",2.5,1.5", 2.0),
        ("BETA.DIST", ",2,3", 0.375),
        ("EXPON.DIST", ",1.25", 0.5),
        ("WEIBULL.DIST", ",2,3", 1.5),
    ] {
        let h = 1.0 / 512.0;
        let cdf = |t: f64| number(&format!("{name}({t}{parameters},TRUE)"));
        let diff = |k: f64| cdf(x + k * h) - cdf(x - k * h);
        let derivative = (45.0 * diff(1.0) - 9.0 * diff(2.0) + diff(3.0)) / (60.0 * h);
        close(&format!("{name}({x}{parameters},FALSE)"), derivative);
    }
}

#[test]
fn excel_domains_coercion_and_nonfinite_outputs() {
    for p in ["-0.1", "0", "1", "1.1"] {
        for (name, parameters) in [
            ("BETA.INV", ",1,2"),
            ("GAMMA.INV", ",1,2"),
            ("NORM.S.INV", ""),
            ("NORM.INV", ",1,2"),
            ("LOGNORM.INV", ",1,2"),
        ] {
            let formula = format!("{name}({p}{parameters})");
            assert_eq!(
                eval(&formula),
                CellValue::Error("#NUM!".into()),
                "{formula}"
            );
        }
    }
    for formula in [
        "BETA.DIST(-0.1,2,3,TRUE)",
        "BETA.DIST(3,2,3,TRUE,1,2)",
        "BETA.DIST(0,0.5,3,FALSE)",
        "BETA.DIST(0.5,0,3,TRUE)",
        "BETA.INV(0.5,2,-1)",
        "BETA.INV(0.5,2,3,2,2)",
        "BETA.DIST(1,2,3,TRUE,2,1)",
        "GAMMA(0)",
        "GAMMA(-2)",
        "GAMMA(172)",
        "GAMMALN(0)",
        "GAMMALN(-1.5)",
        "GAMMALN.PRECISE(-1)",
        "GAMMA.DIST(-1,2,3,TRUE)",
        "GAMMA.DIST(0,0.5,1,FALSE)",
        "GAMMA.DIST(1,2,0,FALSE)",
        // The lower series reaches its work limit near this enormous mean.
        "GAMMA.DIST(1e12,1e12,1,TRUE)",
        "GAMMA.INV(0.5,-1,3)",
        "GAMMA.INV(0.5,2,0)",
        "NORM.DIST(0,0,-1,TRUE)",
        "NORM.INV(0.5,0,0)",
        "LOGNORM.DIST(0,0,1,TRUE)",
        "LOGNORM.DIST(1,0,0,FALSE)",
        "LOGNORM.INV(0.5,0,-2)",
        "LOGNORM.INV(0.5,1000,1)",
        "EXPON.DIST(0,0,TRUE)",
        "EXPON.DIST(-1,1,TRUE)",
        "FISHER(-1)",
        "FISHER(1)",
        "FISHER(1.01)",
        "WEIBULL.DIST(-1,2,3,TRUE)",
        "WEIBULL.DIST(1,0,3,TRUE)",
        "WEIBULL.DIST(1,2,0,FALSE)",
        "WEIBULL.DIST(0,0.5,1,FALSE)",
    ] {
        assert_eq!(eval(formula), CellValue::Error("#NUM!".into()), "{formula}");
    }
    for formula in [
        "PHI()",
        "NORM.S.DIST(2)",
        "GAMMA(1,2)",
        "BETA.INV(0.2,1,1,0,1,2)",
        "NORM.DIST(\"bad\",0,1,TRUE)",
        "GAUSS(A1:A2)",
        "EXPON.DIST(1,1,\"oops\")",
    ] {
        assert_eq!(
            eval(formula),
            CellValue::Error("#VALUE!".into()),
            "{formula}"
        );
    }
    assert_eq!(
        eval("NORM.DIST(#N/A,0,1,1/0)"),
        CellValue::Error("#N/A".into())
    );
    close("IFERROR(GAMMA(172),7)", 7.0);
    close("GAMMA(\"4\")", 6.0);
}

fn workbook(input: f64) -> Workbook {
    let mut book = Workbook::with_sheet_name("Distributions").unwrap();
    book.set_cell_value(0, a1("A1"), CellValue::Number(input))
        .unwrap();
    let formulas = [
        "_xlfn.BETA.INV(A1,2,3)",
        "BETA.DIST(B1,2,3,TRUE)",
        "GAMMA(A1)",
        "GAMMA.INV(A1,2,3)",
        "GAMMA.DIST(B4,2,3,TRUE)",
        "GAMMALN(A1)",
        "GAMMALN.PRECISE(A1)",
        "LOGNORM.INV(A1,0,1)",
        "LOGNORM.DIST(B8,0,1,TRUE)",
        "NORM.INV(A1,1,2)",
        "NORM.DIST(B10,1,2,TRUE)",
        "NORM.S.INV(A1)",
        "NORM.S.DIST(B12,TRUE)",
        "PHI(B12)",
        "EXPON.DIST(A1,2,FALSE)",
        "FISHER(A1)",
        "FISHERINV(B16)",
        "GAUSS(B12)",
        "WEIBULL.DIST(A1,2,3,TRUE)",
    ];
    for (i, formula) in formulas.iter().enumerate() {
        book.set_formula(0, a1(&format!("B{}", i + 1)), formula)
            .unwrap();
    }
    book.set_formula(0, a1("C1"), "GAMMA(0)").unwrap();
    book.recalculate().unwrap();
    for (addr, cell) in book.sheets()[0].cells() {
        if addr == a1("C1") {
            assert_eq!(cell.cached, Some(CellValue::Error("#NUM!".into())));
        } else if cell.is_formula() {
            assert!(
                matches!(cell.cached, Some(CellValue::Number(_))),
                "{cell:?}"
            );
        }
    }
    book
}

fn same_cells(actual: &Workbook, expected: &Workbook) {
    assert_eq!(
        actual.sheets()[0].cells().collect::<Vec<_>>(),
        expected.sheets()[0].cells().collect::<Vec<_>>()
    );
}

#[test]
fn clean_and_poisoned_import_edit_full_recalc_and_reopen() {
    let original = workbook(0.25);
    let edited = workbook(0.625);
    let clean = original.to_bytes().unwrap();
    let poisoned = replace_part_text(&clean, "xl/worksheets/sheet1.xml", |xml| {
        let mut result = xml.to_owned();
        for (addr, cell) in original.sheets()[0].cells() {
            if let Some(CellValue::Number(n)) = cell.cached {
                let tag = format!("</f><v>{n}</v>");
                assert!(result.contains(&tag), "{addr:?} missing cache");
                result = result.replacen(&tag, "</f><v>-999</v>", 1);
            }
        }
        result.replace("<v>#NUM!</v>", "<v>#REF!</v>")
    });
    let mut forged = Workbook::from_bytes(&poisoned).unwrap();
    assert_eq!(
        forged.cell(0, a1("B1")).unwrap().cached,
        Some(CellValue::Number(-999.0))
    );
    assert_eq!(
        forged.cell(0, a1("C1")).unwrap().cached,
        Some(CellValue::Error("#REF!".into()))
    );
    forged.recalculate().unwrap();
    same_cells(&forged, &original);
    for bytes in [clean, poisoned] {
        let mut book = Workbook::from_bytes(&bytes).unwrap();
        for (addr, cell) in original.sheets()[0].cells().filter(|(_, c)| c.is_formula()) {
            assert_eq!(Some(book.evaluate_cell(0, addr).unwrap()), cell.cached);
        }
        assert_eq!(book.recalculate_incremental().unwrap().recalculated, 20);
        same_cells(&book, &original);
        book.set_cell_value(0, a1("A1"), CellValue::Number(0.625))
            .unwrap();
        assert_eq!(book.recalculate_incremental().unwrap().recalculated, 19);
        same_cells(&book, &edited);
        assert_eq!(book.recalculate().unwrap().recalculated, 20);
        same_cells(&book, &edited);
        let mut reopened = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
        same_cells(&reopened, &edited);
        reopened.recalculate().unwrap();
        same_cells(&reopened, &edited);
    }
}
