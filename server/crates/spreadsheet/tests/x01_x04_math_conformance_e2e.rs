//! GridSet X01-X04 (#1080-#1083) synthetic worksheet conformance vectors.
//! Each edit exercises linked formulas, saved XLSX caches and a fresh calculation.

mod support;

use std::f64::consts::{FRAC_1_SQRT_2, FRAC_PI_4, LN_2, SQRT_2};

use setjoin_spreadsheet::{CellValue, CellValue::Number, Workbook};
use support::a1;
use Expected::{Error, Exact, Near, Text};

#[derive(Clone, Copy, Debug)]
enum Expected {
    Exact(f64),
    Near(f64),
    Text(&'static str),
    Error(&'static str),
}

impl Expected {
    fn matches(self, actual: Option<&CellValue>) -> bool {
        match (self, actual) {
            (Exact(n), Some(Number(x))) => *x == n,
            // Use the X03 tolerance for transcendental results and large factorials.
            (Near(n), Some(Number(x))) => (x - n).abs() <= 1e-15_f64.max(2e-14 * n.abs()),
            (Text(s), Some(CellValue::Text(x))) | (Error(s), Some(CellValue::Error(x))) => x == s,
            _ => false,
        }
    }
}

fn put(book: &mut Workbook, addr: &str, value: CellValue) {
    book.set_cell_value(0, a1(addr), value).expect(addr);
}

fn reopen(book: &Workbook) -> Workbook {
    Workbook::from_bytes(&book.to_bytes().expect("save XLSX")).expect("reopen XLSX")
}

// Every formula in a vector depends on the edited cell, directly or transitively.
fn exercise(
    mut book: Workbook,
    (input, original, replacement): (&str, CellValue, CellValue),
    cases: &[(&str, &str, Expected, Expected)],
) {
    put(&mut book, input, original.clone());
    for &(addr, formula, _, _) in cases {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    let check = |book: &Workbook, edited: bool, stage: &str| {
        for &(addr, formula, before, after) in cases {
            let cell = book.cell(0, a1(addr)).expect(addr);
            assert_eq!(cell.formula.as_deref(), Some(formula), "{stage} {addr}");
            let expected = if edited { after } else { before };
            let actual = cell.cached.as_ref();
            assert!(
                expected.matches(actual),
                "{stage} {addr} {formula} expected {expected:?}, got {actual:?}"
            );
        }
    };
    let initial = book.recalculate().expect("full calculation");
    assert!(!initial.has_cycles());
    assert_eq!(initial.recalculated, cases.len());
    check(&book, false, "initial");

    put(&mut book, input, replacement);
    let edit = book.recalculate_incremental().expect("input edit");
    assert!(!edit.has_cycles());
    assert_eq!(edit.recalculated, cases.len());
    check(&book, true, "incremental");

    let mut saved = reopen(&book);
    check(&saved, true, "saved cache");
    assert!(!saved.recalculate().expect("rebuild").has_cycles());
    check(&saved, true, "rebuilt");

    put(&mut saved, input, original);
    let restored = saved.recalculate_incremental().expect("restore input");
    assert!(!restored.has_cycles());
    assert_eq!(restored.recalculated, cases.len());
    check(&saved, false, "restored");
}

#[test]
fn conditional_totals_recover_when_the_last_selected_error_is_corrected() {
    let mut book = Workbook::new();
    for (addr, label) in [
        ("A1", "P?"),
        ("A2", "P2"),
        ("A3", "p?"),
        ("A4", "P?"),
        ("A5", "p?"),
    ] {
        put(&mut book, addr, CellValue::Text(label.into()));
    }
    for (addr, n) in [
        ("B1", 0.0),
        ("B2", 2.0),
        ("B3", 0.0),
        ("B4", 2.0),
        ("C1", 1.0),
        ("C3", 4.0),
        ("C4", 8.0),
    ] {
        put(&mut book, addr, Number(n));
    }
    put(&mut book, "C2", CellValue::Error("#N/A".into()));
    // SUMIF expands C1 through C5. The escaped '?' excludes C2, and
    // the absent B5 matches both the blank criterion and "<>0".
    exercise(
        book,
        ("C5", CellValue::Error("#DIV/0!".into()), Number(16.0)),
        &[
            (
                "D1",
                r#"SUMIF(A1:A5,"p~?",C1)"#,
                Error("#DIV/0!"),
                Exact(29.0),
            ),
            (
                "D2",
                r#"SUMIFS(C1:C5,A1:A5,"P~?",B1:B5,"<>0")"#,
                Error("#DIV/0!"),
                Exact(24.0),
            ),
            (
                "D3",
                r#"SUMIF(B1:B5,"",C1:C5)"#,
                Error("#DIV/0!"),
                Exact(16.0),
            ),
            (
                "D4",
                r#"SUMIF(A1:A5,"P?",C1:C5)"#,
                Error("#N/A"),
                Error("#N/A"),
            ),
            ("D5", "AGGREGATE(9,2,C1:C5)", Exact(13.0), Exact(29.0)),
            ("D6", "ROUND(D2/D1,2)", Error("#DIV/0!"), Exact(0.83)),
            (
                "D7",
                r#"SUMIFS(C1:C5,A1:A4,"p~?")"#,
                Error("#VALUE!"),
                Error("#VALUE!"),
            ),
        ],
    );
}

#[test]
fn decimal_ties_and_same_sign_multiples_follow_a_credit_reversal() {
    exercise(
        Workbook::new(),
        ("A1", Number(1.005), Number(-1.005)),
        &[
            ("B1", "ROUND(A1,2)", Exact(1.01), Exact(-1.01)),
            ("B2", "ROUNDDOWN(A1,2)", Exact(1.0), Exact(-1.0)),
            ("B3", "ROUNDUP(A1,2)", Exact(1.01), Exact(-1.01)),
            ("B4", "MROUND(A1,0.01)", Exact(1.01), Error("#NUM!")),
            ("B5", "MROUND(A1,SIGN(A1)*0.01)", Exact(1.01), Exact(-1.01)),
        ],
    );
}

#[test]
fn signed_step_rounding_and_division_use_distinct_directions() {
    exercise(
        Workbook::new(),
        ("A1", Number(-7.5), Number(7.5)),
        &[
            ("B1", "CEILING.MATH(A1,2)", Exact(-6.0), Exact(8.0)),
            ("B2", "_xlfn.CEILING.MATH(A1,2,1)", Exact(-8.0), Exact(8.0)),
            ("B3", "FLOOR.MATH(A1,2)", Exact(-8.0), Exact(6.0)),
            ("B4", "FLOOR.MATH(A1,2,1)", Exact(-6.0), Exact(6.0)),
            ("B5", "ISO.CEILING(A1,-2)", Exact(-6.0), Exact(8.0)),
            ("B6", "CEILING.PRECISE(A1,-2)", Exact(-6.0), Exact(8.0)),
            ("B7", "FLOOR.PRECISE(A1,-2)", Exact(-8.0), Exact(6.0)),
            ("C1", "INT(A1)", Exact(-8.0), Exact(7.0)),
            ("C2", "TRUNC(A1)", Exact(-7.0), Exact(7.0)),
            ("C3", "EVEN(A1)", Exact(-8.0), Exact(8.0)),
            ("C4", "ODD(A1)", Exact(-9.0), Exact(9.0)),
            ("C5", "MOD(A1,-2)", Exact(-1.5), Exact(-0.5)),
            ("C6", "QUOTIENT(A1,-2)", Exact(3.0), Exact(-3.0)),
            ("C7", "ABS(C1-C2)", Exact(1.0), Exact(0.0)),
        ],
    );
}

#[test]
fn zero_changes_numeric_domains_and_preserves_padded_text() {
    exercise(
        Workbook::new(),
        ("A1", Number(16.0), Number(0.0)),
        &[
            ("B1", "BASE(A1,16,4)", Text("0010"), Text("0000")),
            ("B2", "DECIMAL(B1,16)", Exact(16.0), Exact(0.0)),
            ("B3", "ROMAN(B2+4)", Text("XX"), Text("IV")),
            ("B4", "ARABIC(B3)", Exact(20.0), Exact(4.0)),
            ("C1", "SQRT(B2)", Exact(4.0), Exact(0.0)),
            ("C2", "LOG(B2,2)", Exact(4.0), Error("#NUM!")),
            ("C3", "LOG10(B2/16)", Exact(0.0), Error("#NUM!")),
            ("C4", "POWER(B2,-1)", Exact(0.0625), Error("#DIV/0!")),
            ("C5", "POWER(B2,0)", Exact(1.0), Error("#NUM!")),
            ("C6", "MOD(B4,B2)", Exact(4.0), Error("#DIV/0!")),
            ("C7", "QUOTIENT(B4,B2)", Exact(1.0), Error("#DIV/0!")),
            ("C8", "ROUND(SQRTPI(B2),8)", Exact(7.0898154), Exact(0.0)),
        ],
    );
}

#[test]
fn a_quadrant_change_distinguishes_principal_angles_from_atan2() {
    let q = FRAC_PI_4;
    exercise(
        Workbook::new(),
        ("A1", Number(45.0), Number(135.0)),
        &[
            ("B1", "RADIANS(A1)", Near(q), Near(3.0 * q)),
            ("B2", "SIN(B1)", Near(FRAC_1_SQRT_2), Near(FRAC_1_SQRT_2)),
            ("B3", "COS(B1)", Near(FRAC_1_SQRT_2), Near(-FRAC_1_SQRT_2)),
            ("B4", "TAN(B1)", Near(1.0), Near(-1.0)),
            ("B5", "_xlfn.COT(B1)", Near(1.0), Near(-1.0)),
            ("B6", "CSC(B1)", Near(SQRT_2), Near(SQRT_2)),
            ("B7", "SEC(B1)", Near(SQRT_2), Near(-SQRT_2)),
            ("C1", "ASIN(B2)", Near(q), Near(q)),
            ("C2", "ACOS(B3)", Near(q), Near(3.0 * q)),
            ("C3", "ATAN(B4)", Near(q), Near(-q)),
            ("C4", "_xlfn.ACOT(B5)", Near(q), Near(3.0 * q)),
            ("C5", "DEGREES(ATAN2(B3,B2))", Near(45.0), Near(135.0)),
            ("C6", "ROUND(B1*4/PI(),0)", Exact(1.0), Exact(3.0)),
        ],
    );
}

#[test]
fn hyperbolic_reciprocals_at_log_two_and_the_origin() {
    // At ln(2), exp(x) and exp(-x) are 2 and 1/2 respectively.
    exercise(
        Workbook::new(),
        ("A1", Number(2.0), Number(1.0)),
        &[
            ("B1", "LN(A1)", Near(LN_2), Exact(0.0)),
            ("B2", "EXP(-B1)", Near(0.5), Exact(1.0)),
            ("B3", "SINH(B1)", Near(0.75), Exact(0.0)),
            ("B4", "COSH(B1)", Near(1.25), Exact(1.0)),
            ("B5", "TANH(B1)", Near(0.6), Exact(0.0)),
            ("B6", "_xlfn.CSCH(B1)", Near(4.0 / 3.0), Error("#DIV/0!")),
            ("B7", "SECH(B1)", Near(0.8), Exact(1.0)),
            ("B8", "COTH(B1)", Near(5.0 / 3.0), Error("#DIV/0!")),
            ("C1", "ASINH(B3)", Near(LN_2), Exact(0.0)),
            ("C2", "ACOSH(B4)", Near(LN_2), Exact(0.0)),
            ("C3", "ATANH(B5)", Near(LN_2), Exact(0.0)),
            ("C4", "ACOTH(B8)", Near(LN_2), Error("#DIV/0!")),
            ("C5", "ACOTH(A1)", Near(0.5493061443340549), Error("#NUM!")),
            ("C6", "ATAN2(B1,B1)", Near(FRAC_PI_4), Error("#DIV/0!")),
        ],
    );
}

#[test]
fn selection_with_repetition_survives_a_pool_smaller_than_the_draw() {
    exercise(
        Workbook::new(),
        ("A1", Number(5.9), Number(2.9)),
        &[
            ("B1", "COMBIN(A1,3)", Exact(10.0), Error("#NUM!")),
            ("B2", "_xlfn.COMBINA(A1,3)", Exact(35.0), Exact(4.0)),
            ("B3", "FACT(A1)", Exact(120.0), Exact(2.0)),
            ("B4", "FACTDOUBLE(A1)", Exact(15.0), Exact(2.0)),
            ("B5", "MULTINOMIAL(A1,2,1)", Exact(168.0), Exact(30.0)),
            ("B6", "GCD(A1,6)", Exact(1.0), Exact(2.0)),
            ("B7", "LCM(A1,6)", Exact(30.0), Exact(6.0)),
            ("B8", "PRODUCT(B6:B7)", Exact(30.0), Exact(12.0)),
            ("B9", "SERIESSUM(2,0,1,B6:B8)", Exact(181.0), Exact(62.0)),
        ],
    );
}

#[test]
fn paired_statistics_skip_incomplete_pairs_without_compacting_either_range() {
    let mut book = Workbook::new();
    for (addr, n) in [
        ("A1", 2.0),
        ("A3", 4.0),
        ("B1", 3.0),
        ("B2", 10.0),
        ("B4", 9.0),
        ("B5", 5.0),
    ] {
        put(&mut book, addr, Number(n));
    }
    put(&mut book, "A2", CellValue::Text("3".into()));
    // Only rows 1 and 5 have two numbers. A3 still participates in SUMSQ.
    exercise(
        book,
        ("A5", Number(1.0), Number(-2.0)),
        &[
            ("C1", "SUMPRODUCT(A1:A5,B1:B5)", Exact(11.0), Exact(-4.0)),
            ("C2", "SUMX2MY2(A1:A5,B1:B5)", Exact(-29.0), Exact(-26.0)),
            ("C3", "SUMX2PY2(A1:A5,B1:B5)", Exact(39.0), Exact(42.0)),
            ("C4", "SUMXMY2(A1:A5,B1:B5)", Exact(17.0), Exact(50.0)),
            ("C5", "SUMSQ(A1:A5)", Exact(21.0), Exact(24.0)),
            ("C6", "SUBTOTAL(9,A1:A5)", Exact(7.0), Exact(4.0)),
            ("C7", "SUMXMY2(A1:A5,B1:B4)", Error("#N/A"), Error("#N/A")),
            (
                "C8",
                "SUMPRODUCT(A1:A5,B1:B4)",
                Error("#VALUE!"),
                Error("#VALUE!"),
            ),
            ("C9", r#"SUM(A1:A5,"3",TRUE)"#, Exact(11.0), Exact(8.0)),
        ],
    );
}

#[test]
fn one_step_past_each_numeric_limit_yields_a_native_error() {
    exercise(
        Workbook::new(),
        ("A1", Number(0.0), Number(1.0)),
        &[
            ("B1", "ROUND(1.25,15+A1)", Exact(1.25), Error("#NUM!")),
            ("B2", "BASE(255,36+A1)", Text("73"), Error("#NUM!")),
            ("B3", "SECH(134217727+A1)", Exact(0.0), Error("#NUM!")),
            (
                "B4",
                "FACT(170+A1)",
                Near(7.257415615307999e306),
                Error("#NUM!"),
            ),
            (
                "B5",
                "FACTDOUBLE(300+A1)",
                Near(8.154414069380588e307),
                Error("#NUM!"),
            ),
            ("B6", "SUM(MUNIT(100+A1))", Exact(100.0), Error("#NUM!")),
        ],
    );
}

fn check_solution(book: &Workbook, det: f64, inverse: [f64; 4], solution: [f64; 2]) {
    assert_eq!(book.spill_ranges(0).len(), 2);
    for (anchor, end) in [("D1", "E2"), ("G1", "G2")] {
        let spill = book.spill_range(0, a1(anchor)).expect(anchor);
        assert_eq!(spill.end, a1(end), "{anchor}");
    }
    // Binary fractions make every entry and the identity residual exact.
    for (addr, n) in [("C1", det), ("I1", 0.0)]
        .into_iter()
        .chain(["D1", "E1", "D2", "E2"].into_iter().zip(inverse))
        .chain(["G1", "G2"].into_iter().zip(solution))
    {
        assert_eq!(
            book.effective_value(0, a1(addr)),
            Some(&Number(n)),
            "{addr}"
        );
    }
}

#[test]
fn singular_edit_retracts_inverse_and_solution_spills_then_rebuilds_them() {
    let mut book = Workbook::new();
    for (addr, n) in [("A1", 0.0), ("B1", 2.0), ("A2", 1.0), ("B2", 4.0)] {
        put(&mut book, addr, Number(n));
    }
    for (addr, formula) in [
        ("C1", "MDETERM(A1:B2)"),
        ("D1", "MINVERSE(A1:B2)"),
        ("G1", "MMULT(D1#,{6;13})"),
        ("I1", "SUMXMY2(MMULT(A1:B2,D1#),_xlfn.MUNIT(2))"),
    ] {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    // The zero leading coefficient requires a row swap.
    assert!(!book.recalculate().unwrap().has_cycles());
    check_solution(&book, -2.0, [-2.0, 1.0, 0.5, 0.0], [1.0, 3.0]);

    put(&mut book, "A1", Number(0.5));
    assert!(!book.recalculate_incremental().unwrap().has_cycles());
    let check_singular = |book: &Workbook| {
        assert!(book.spill_ranges(0).is_empty());
        assert_eq!(book.effective_value(0, a1("C1")), Some(&Number(0.0)));
        // D1 itself has a numeric error. D1# no longer names a live range.
        for (addr, error) in [("D1", "#NUM!"), ("G1", "#REF!"), ("I1", "#REF!")] {
            assert_eq!(
                book.effective_value(0, a1(addr)),
                Some(&CellValue::Error(error.into())),
                "{addr}"
            );
        }
        for addr in ["E1", "D2", "E2", "G2"] {
            assert_eq!(book.effective_value(0, a1(addr)), None, "{addr}");
        }
    };
    check_singular(&book);
    let mut saved = reopen(&book);
    check_singular(&saved);
    assert!(!saved.recalculate().unwrap().has_cycles());
    check_singular(&saved);

    put(&mut saved, "A1", Number(1.0));
    assert!(!saved.recalculate_incremental().unwrap().has_cycles());
    check_solution(&saved, 2.0, [2.0, -1.0, -0.5, 0.5], [-1.0, 3.5]);
    let mut rebuilt = reopen(&saved);
    assert!(!rebuilt.recalculate().unwrap().has_cycles());
    check_solution(&rebuilt, 2.0, [2.0, -1.0, -0.5, 0.5], [-1.0, 3.5]);
}
