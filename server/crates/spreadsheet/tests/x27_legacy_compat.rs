//! Expected values use closed forms and fixed reference quantiles,
//! independent of both the evaluator and the workbook caches.
mod support;

use setjoin_spreadsheet::{CellValue, Workbook};
use support::{a1, replace_part_text};

// Formula, original result, result after editing A1 from 1 to 2.
const CASES: [(&str, f64, f64); 40] = [
    ("BETADIST(A1,2,1,0,4)", 0.0625, 0.25),
    ("BETAINV(A1/4,2,1,2,6)", 4.0, 4.82842712474619),
    ("BINOMDIST(A1,4,0.5,FALSE)", 0.25, 0.375),
    ("CRITBINOM(4,0.5,A1/4)", 1.0, 2.0),
    (
        "EXPONDIST(A1,1,TRUE)",
        0.6321205588285577,
        0.8646647167633873,
    ),
    (
        "GAMMADIST(A1,2,1,TRUE)",
        0.26424111765711533,
        0.5939941502901619,
    ),
    ("GAMMAINV(A1/4,1,2)", 0.5753641449035618, 1.3862943611198906),
    ("HYPGEOMDIST(A1,2,3,6)", 0.6, 0.2),
    ("NEGBINOMDIST(A1,2,0.5)", 0.25, 0.1875),
    ("POISSON(A1,1,TRUE)", 0.7357588823428847, 0.9196986029286058),
    ("LOGINV(A1/4,0,1)", 0.5094162838632775, 1.0),
    ("LOGNORMDIST(A1,0,1)", 0.5, 0.7558914042144173),
    (
        "NORMDIST(A1,1,1,FALSE)",
        0.3989422804014327,
        0.24197072451914337,
    ),
    ("NORMINV(A1/4,2,3)", -0.02346925058824523, 2.0),
    ("NORMSDIST(A1)", 0.8413447460685429, 0.9772498680518208),
    ("NORMSINV(A1/4)", -0.6744897501960817, 0.0),
    (
        "WEIBULL(A1,2,2,TRUE)",
        0.22119921692859512,
        0.6321205588285577,
    ),
    ("CHIDIST(A1,2)", 0.6065306597126334, 0.36787944117144233),
    ("CHIINV(A1/4,2)", 2.772588722239781, 1.3862943611198906),
    (
        "CHITEST(A1:A3,B1:B3)",
        0.4419022095845253,
        0.5674136687970038,
    ),
    (
        "CONFIDENCE(0.05,A1,4)",
        0.979981992270027,
        1.959963984540054,
    ),
    ("FDIST(A1,2,2)", 0.5, 1.0 / 3.0),
    ("FINV(A1/4,2,2)", 3.0, 1.0),
    ("FTEST(A1:A3,B1:B3)", 0.6, 0.25),
    ("TDIST(A1,1,2)", 0.5, 0.2951672353008665),
    ("TINV(A1/4,1)", 2.414213562373095, 1.0),
    (
        "TTEST(A1:A3,B1:B3,2,1)",
        0.05719095841793653,
        0.2254033307585166,
    ),
    ("COVAR(A1:A3,B1:B3)", 1.0, 5.0 / 9.0),
    ("MODE(A1,A1,A3)", 1.0, 2.0),
    ("PERCENTILE(A1:A3,0.25)", 1.5, 2.0),
    ("PERCENTRANK(A1:A3,2)", 0.5, 0.0),
    ("QUARTILE(A1:A3,1)", 1.5, 2.0),
    ("RANK(A1,A1:A3)", 3.0, 2.0),
    ("STDEV(A1:A3)", 1.0, 0.5773502691896258),
    ("STDEVP(A1:A3)", 0.816496580927726, 0.4714045207910317),
    ("VAR(A1:A3)", 1.0, 1.0 / 3.0),
    ("VARP(A1:A3)", 2.0 / 3.0, 2.0 / 9.0),
    ("CEILING(A1,0.75)", 1.5, 2.25),
    ("FLOOR(A1,0.75)", 0.75, 1.5),
    ("ZTEST(A1:A3,2,SQRT(3))", 0.5, 0.36944134018176367),
];

fn check_number(formula: &str, value: &CellValue, expected: f64) {
    let CellValue::Number(n) = value else {
        panic!("{formula}: expected {expected}, got {value:?}")
    };
    let tolerance = if expected == 0.0 {
        1e-14
    } else if expected.abs() < 1e-100 || expected.abs() > 1e100 {
        1e-12 * expected.abs()
    } else {
        2e-11 * expected.abs()
    };
    assert!(
        (n - expected).abs() <= tolerance,
        "{formula}: got {n:e}, expected {expected:e}"
    );
}

fn workbook() -> Workbook {
    let mut book = Workbook::with_sheet_name("X27").unwrap();
    for (address, value) in [
        ("A1", 1.0),
        ("A2", 2.0),
        ("A3", 3.0),
        ("B1", 2.0),
        ("B2", 3.0),
        ("B3", 5.0),
    ] {
        book.set_cell_value(0, a1(address), CellValue::Number(value))
            .unwrap();
    }
    for (i, (formula, _, _)) in CASES.iter().enumerate() {
        book.set_formula(0, a1(&format!("C{}", i + 1)), formula)
            .unwrap();
    }
    book.set_formula(0, a1("D1"), "C1+C40").unwrap();
    book.set_formula(0, a1("D2"), "NORMSDIST(0)").unwrap();
    book
}

fn verify(book: &Workbook, edited: bool) {
    for (i, (formula, before, after)) in CASES.iter().enumerate() {
        let cell = book.cell(0, a1(&format!("C{}", i + 1))).unwrap();
        assert_eq!(cell.formula.as_deref(), Some(*formula));
        check_number(
            formula,
            cell.cached.as_ref().unwrap(),
            if edited { *after } else { *before },
        );
    }
    for (address, expected) in [
        ("D1", if edited { 0.6194413401817637 } else { 0.5625 }),
        ("D2", 0.5),
    ] {
        check_number(
            address,
            book.cell(0, a1(address)).unwrap().cached.as_ref().unwrap(),
            expected,
        );
    }
}

fn edit_and_round_trip(book: &mut Workbook) {
    book.set_cell_value(0, a1("A1"), CellValue::Number(2.0))
        .unwrap();
    let report = book.recalculate_incremental().unwrap();
    assert_eq!(report.recalculated, 41);
    verify(book, true);
    assert_eq!(book.recalculate().unwrap().recalculated, 42);
    verify(book, true);
    let mut reopened = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
    verify(&reopened, true);
    reopened.recalculate().unwrap();
    verify(&reopened, true);
}

#[test]
fn clean_and_forged_caches_recalculate_all_legacy_names() {
    let mut clean = workbook();
    clean.recalculate().unwrap();
    verify(&clean, false);
    let bytes = clean.to_bytes().unwrap();
    edit_and_round_trip(&mut clean);
    let poisoned = replace_part_text(&bytes, "xl/worksheets/sheet1.xml", |xml| {
        let mut result = String::new();
        let mut rest = xml;
        while let Some((head, tail)) = rest.split_once("</f><v>") {
            result.push_str(head);
            result.push_str("</f><v>-777</v>");
            rest = tail.split_once("</v>").unwrap().1;
        }
        result + rest
    });
    for incremental in [false, true] {
        let mut book = Workbook::from_bytes(&poisoned).unwrap();
        for row in 1..=40 {
            assert_eq!(
                book.cell(0, a1(&format!("C{row}"))).unwrap().cached,
                Some(CellValue::Number(-777.0))
            );
        }
        check_number("D1", &book.evaluate_cell(0, a1("D1")).unwrap(), 0.5625);
        let report = if incremental {
            book.recalculate_incremental()
        } else {
            book.recalculate()
        }
        .unwrap();
        assert_eq!(report.recalculated, 42);
        verify(&book, false);
        edit_and_round_trip(&mut book);
    }
}

fn cases(numbers: &[(&str, f64)], errors: &[(&str, &str)]) {
    let mut book = Workbook::with_sheet_name("Cases").unwrap();
    for (i, formula) in numbers
        .iter()
        .map(|p| p.0)
        .chain(errors.iter().map(|p| p.0))
        .enumerate()
    {
        book.set_formula(0, a1(&format!("D{}", i + 1)), formula)
            .unwrap();
    }
    book.recalculate().unwrap();
    let result = |i: usize| {
        book.cell(0, a1(&format!("D{}", i + 1)))
            .unwrap()
            .cached
            .as_ref()
            .unwrap()
    };
    for (i, (formula, expected)) in numbers.iter().enumerate() {
        check_number(formula, result(i), *expected);
    }
    for (i, (formula, expected)) in errors.iter().enumerate() {
        assert_eq!(
            result(numbers.len() + i),
            &CellValue::Error((*expected).into()),
            "{formula}"
        );
    }
}

#[test]
fn rounding_direction_and_zero_significance() {
    cases(
        &[
            ("CEILING(0,0)", 0.0),
            ("FLOOR(0,0)", 0.0),
            ("CEILING(3,0)", 0.0),
            ("CEILING(-3,0)", 0.0),
            ("CEILING(3,2)", 4.0),
            ("FLOOR(3,2)", 2.0),
            ("CEILING(-3,2)", -2.0),
            ("FLOOR(-3,2)", -4.0),
            ("CEILING(-3,-2)", -4.0),
            ("FLOOR(-3,-2)", -2.0),
            ("CEILING(0.14,0.01)", 0.14),
            ("FLOOR(0.3,0.1)", 0.3),
        ],
        &[
            ("CEILING(3,-2)", "#NUM!"),
            ("FLOOR(3,-2)", "#NUM!"),
            ("FLOOR(3,0)", "#DIV/0!"),
            ("FLOOR(-3,0)", "#DIV/0!"),
            ("CEILING(3)", "#VALUE!"),
            ("FLOOR(3,1,2)", "#VALUE!"),
        ],
    );
}

#[test]
fn tails_quantiles_and_truncated_counts() {
    cases(
        &[
            ("BETADIST(0.5,2,3)", 0.6875),
            ("BETAINV(0.6875,2,3)", 0.5),
            ("BETADIST(2,1,1,,4)", 0.5),
            ("BETAINV(0.5,1,1,-1)", 0.0),
            ("BINOMDIST(2.9,4.9,0.5,TRUE)", 0.6875),
            ("BINOMDIST(4,4,1,FALSE)", 1.0),
            ("CRITBINOM(10,0.5,0.75)", 6.0),
            ("EXPONDIST(1,2,FALSE)", 0.2706705664732254),
            ("GAMMADIST(2,3,2,FALSE)", 0.09196986029286058),
            ("GAMMAINV(0.95,2,1)", 4.743864518390578),
            ("NEGBINOMDIST(0,4,1)", 1.0),
            ("POISSON(2.9,2,FALSE)", 0.2706705664732254),
            ("normsdist(-10)", 7.61985302416047e-24),
            ("NORMSINV(1E-20)", -9.262340089798409),
            ("NORMDIST(3,3,2,TRUE)", 0.5),
            ("WEIBULL(2,2,2,FALSE)", 0.36787944117144233),
            ("CHIDIST(100,2.9)", 1.9287498479639178e-22),
            ("CHIINV(0.05,10)", 18.307038053275146),
            ("CHIINV(1,3)", 0.0),
            ("FDIST(1,5,10)", 0.46511942653780025),
            ("FINV(0.05,5,10)", 3.3258345304130112),
            ("TDIST(1,1.9,1)", 0.25),
            ("TDIST(0,5,2)", 1.0),
            ("TINV(0.05,10)", 2.228138851986274),
            ("TINV(1,2)", 0.0),
        ],
        &[
            ("BETADIST(0.5,2,3,TRUE,0,1)", "#VALUE!"),
            ("BETADIST(0.5,2,3,TRUE)", "#NUM!"),
            ("BETAINV(0.3,1,2,3,3)", "#NUM!"),
            ("BINOMDIST(5,4,0.5,1)", "#NUM!"),
            ("CRITBINOM(-1,0.5,0.1)", "#NUM!"),
            ("EXPONDIST(-1,2,1)", "#NUM!"),
            ("GAMMADIST(1,0,2,1)", "#NUM!"),
            ("GAMMAINV(1,1,1)", "#NUM!"),
            ("HYPGEOMDIST(1,2,3,6,TRUE)", "#VALUE!"),
            ("HYPGEOMDIST(0,4,4,5)", "#NUM!"),
            ("NEGBINOMDIST(1,3,0.5,TRUE)", "#VALUE!"),
            ("NEGBINOMDIST(1,0,0.5)", "#NUM!"),
            ("POISSON(-1,2,0)", "#NUM!"),
            ("LOGINV(0.9,1000,2)", "#NUM!"),
            ("LOGNORMDIST(1,0,1,TRUE)", "#VALUE!"),
            ("LOGNORMDIST(0,0,1)", "#NUM!"),
            ("NORMDIST(0,1,0,TRUE)", "#NUM!"),
            ("NORMINV(0,1,1)", "#NUM!"),
            ("NORMSDIST(1,TRUE)", "#VALUE!"),
            ("NORMSINV(1)", "#NUM!"),
            ("WEIBULL(0,0,1,0)", "#NUM!"),
            ("CONFIDENCE(0.05,2,0)", "#NUM!"),
            ("CHIDIST(-1,1)", "#NUM!"),
            ("CHIINV(0,1)", "#NUM!"),
            ("FDIST(1,0,1)", "#NUM!"),
            ("FINV(1.1,1,1)", "#NUM!"),
            ("TDIST(-1,2,1)", "#NUM!"),
            ("TDIST(1,2,3)", "#NUM!"),
            ("TINV(0,2)", "#NUM!"),
            ("NORMSDIST(\"bad\")", "#VALUE!"),
            ("FDIST(#N/A,2,3)", "#N/A"),
        ],
    );
}

#[test]
fn small_probabilities_and_discrete_quantile_boundaries() {
    // P(X=0) = (1-p)^n. For F(2,2m) the right tail is (1+x/m)^(-m).
    cases(
        &[
            ("BINOMDIST(0,200,0.2,TRUE)", 0.8_f64.powi(200)),
            ("FDIST(50,2,200)", 1.5_f64.powi(-100)),
            ("FINV(1.5^-100,2,200)", 50.0),
            ("CRITBINOM(4,0.5,0.3125)", 1.0),
            ("CRITBINOM(4,0.5,0.312500001)", 2.0),
        ],
        &[],
    );
}

#[test]
fn negative_fractions_are_rejected_before_truncation() {
    cases(
        &[("QUARTILE({1,2,3},1.9)", 1.5)],
        &[
            ("BINOMDIST(-0.5,4,0.5,TRUE)", "#NUM!"),
            ("BINOMDIST(0,-0.5,0.5,TRUE)", "#NUM!"),
            ("CRITBINOM(-0.5,0.5,0.5)", "#NUM!"),
            ("HYPGEOMDIST(-0.5,2,3,6)", "#NUM!"),
            ("NEGBINOMDIST(-0.5,2,0.5)", "#NUM!"),
            ("POISSON(-0.5,1,TRUE)", "#NUM!"),
            ("QUARTILE({1,2,3},-0.5)", "#NUM!"),
        ],
    );
}

#[test]
fn extreme_t_and_f_tails_and_quantiles_stay_representable() {
    // With one degree of freedom Student's t is Cauchy. For F(d,1)
    // the leading tail coefficient is sqrt(2/pi) * (1 - 1/(4d) + O(d^-2)).
    let c = (2.0 / std::f64::consts::PI).sqrt() * (1.0 - 1.0 / 4e10);
    cases(
        &[
            ("TDIST(0,1,2)", 1.0),
            ("FDIST(0,2,1)", 1.0),
            ("TDIST(1e160,1,2)", std::f64::consts::FRAC_2_PI * 1e-160),
            ("TINV(1e-160,1)", std::f64::consts::FRAC_2_PI * 1e160),
            ("FDIST(1e308,2,1)", std::f64::consts::FRAC_1_SQRT_2 * 1e-154),
            ("FDIST(1e305,1e10,1)", c / 1e305_f64.sqrt()),
            ("FINV(1e-150,1e10,1)", c * c * 1e300),
        ],
        &[],
    );
}

#[test]
fn subnormal_binomial_cdf_includes_the_mass_at_the_cutoff() {
    // For p = 1 - 2^-40, sum C(53,i) * (2^40-1)^i / 2^2120 for i=0..26.
    cases(
        &[
            ("BINOMDIST(26,53,1-2^-40,TRUE)", 7.5149678494116e-311),
            ("BINOMDIST(26,53,1-2^-40,FALSE)", 7.5149678494053e-311),
            (
                "IF(BINOMDIST(26,53,1-2^-40,TRUE)>=BINOMDIST(26,53,1-2^-40,FALSE),1,0)",
                1.0,
            ),
            ("CRITBINOM(53,1-2^-40,1e-311)", 26.0),
            ("CRITBINOM(53,1-1e-12,1e-310)", 26.0),
        ],
        &[],
    );
}

#[test]
fn critbinom_requires_interior_probabilities() {
    cases(
        &[
            ("BINOMDIST(0,4,0,TRUE)", 1.0),
            ("BINOMDIST(4,4,1,TRUE)", 1.0),
        ],
        &[
            ("CRITBINOM(4,0,0.5)", "#NUM!"),
            ("CRITBINOM(4,1,0.5)", "#NUM!"),
            ("CRITBINOM(4,0.5,0)", "#NUM!"),
            ("CRITBINOM(4,0.5,1)", "#NUM!"),
        ],
    );
}

#[test]
fn ztest_distinguishes_explicit_sigma_from_sample_deviation() {
    cases(
        &[("ZTEST({2},2,1)", 0.5)],
        &[
            ("ZTEST({1,2,3},2,0)", "#NUM!"),
            ("ZTEST({1,2,3},2,-1)", "#NUM!"),
            ("ZTEST({2,2,2},2)", "#DIV/0!"),
            ("ZTEST({2},2)", "#DIV/0!"),
        ],
    );
}

#[test]
fn chitest_requires_numeric_pairs() {
    cases(
        &[("CHITEST({1,2},{1,2})", 1.0)],
        &[
            ("CHITEST(A1:A3,B1:B3)", "#DIV/0!"),
            (r#"CHITEST({"a",TRUE},{FALSE,"b"})"#, "#DIV/0!"),
            (r#"CHITEST({1,"a"},{"b",2})"#, "#DIV/0!"),
        ],
    );
}

#[test]
fn statistical_arrays_ties_and_degenerate_samples() {
    cases(
        &[
            ("RANK(2,{1,2,2,3},1)", 2.0),
            ("MODE(3,2,2,3)", 3.0),
            ("PERCENTRANK({1,2,3,4},2)", 0.333),
            ("PERCENTRANK({0,1,2,3},1.25,2)", 0.41),
            ("PERCENTILE({1,2,3},1)", 3.0),
            ("QUARTILE({1,2,3},0)", 1.0),
            ("VAR(1,TRUE,\"4\")", 3.0),
            ("VARP({1,TRUE,\"4\",3})", 1.0),
            ("STDEVP(42)", 0.0),
            ("COVAR({1,2,\"x\",4},{1,\"x\",5,3})", 1.5),
            ("CHITEST({10,20;20,10},{15,15;15,15})", 0.009823274507519247),
            ("TTEST({1,2,3},{2,3,4},1,2)", 0.1439320673633454),
            ("TTEST({1,2,3},{2,3,4},2,3)", 0.2878641347266908),
            // Unequal sample sizes and variances. Welch df = 32/19.
            ("TTEST({1,2,3},{3,5},2,3)", 0.24818853808401165),
            ("ZTEST({1,2,3},2)", 0.5),
        ],
        &[
            ("RANK(3,{1,2})", "#N/A"),
            ("MODE(1,2,3)", "#N/A"),
            ("PERCENTRANK({1,2},3)", "#N/A"),
            ("PERCENTRANK({1,2},1,0)", "#NUM!"),
            ("PERCENTILE({1,2},2)", "#NUM!"),
            ("QUARTILE({1,2},5)", "#NUM!"),
            ("STDEV(1)", "#DIV/0!"),
            ("VARP(A1:A3)", "#DIV/0!"),
            ("VAR(1,#REF!)", "#REF!"),
            ("STDEVP(\"bad\")", "#VALUE!"),
            ("COVAR({1,2},{1,2,3})", "#N/A"),
            ("COVAR(A1:A3,B1:B3)", "#DIV/0!"),
            ("CHITEST({1,2},{1;2})", "#N/A"),
            ("CHITEST({1,2},{0,1})", "#DIV/0!"),
            ("FTEST({1,1},{2,3})", "#DIV/0!"),
            ("TTEST({1,2},{1,2,3},1,1)", "#N/A"),
            ("TTEST({1,2},{2,3},3,1)", "#NUM!"),
            ("ZTEST(A1:A3,1)", "#N/A"),
        ],
    );
}
