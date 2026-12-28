//! GridSet X14-X25 (#1088-#1099) with X31 grouped averages and proportions.

mod support;

use setjoin_spreadsheet::{CellValue, Workbook};
use support::a1;
use CellValue::{Boolean, Error, Number as N, Text};

fn err(literal: &str) -> CellValue {
    Error(literal.into())
}

fn check(book: &Workbook, addr: &str, formula: &str, expected: &CellValue, phase: &str) {
    let actual = book.effective_value(0, a1(addr)).expect(addr);
    match (actual, expected) {
        (N(value), N(target)) => assert!(
            (value - target).abs() <= 1e-12 * target.abs().max(1.0),
            "{phase} {addr} {formula}: expected {target}, got {value}"
        ),
        _ => assert_eq!(actual, expected, "{phase} {addr} {formula}"),
    }
}

// Each vector gives the cell, formula and typed results before and after one edit.
fn exercise(
    inputs: &[(&str, CellValue)],
    edit: (&str, CellValue),
    vectors: &[(&str, &str, CellValue, CellValue)],
) {
    let mut book = Workbook::new();
    for (addr, value) in inputs {
        book.set_cell_value(0, a1(addr), value.clone()).expect(addr);
    }
    for (addr, formula, _, _) in vectors {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    let initial = book.recalculate().expect("initial calculation");
    assert!(!initial.has_cycles());
    for (addr, formula, before, _) in vectors {
        check(&book, addr, formula, before, "initial");
    }

    book.set_cell_value(0, a1(edit.0), edit.1).expect(edit.0);
    let incremental = book.recalculate_incremental().expect("recalculate edit");
    assert!(!incremental.has_cycles());
    for (addr, formula, _, after) in vectors {
        check(&book, addr, formula, after, "incremental");
    }

    let bytes = book.to_bytes().expect("save edited workbook");
    let mut reopened = Workbook::from_bytes(&bytes).expect("reopen XLSX");
    for (addr, formula, _, _) in vectors {
        let cell = reopened.cell(0, a1(addr)).expect(addr);
        assert_eq!(cell.formula.as_deref(), Some(*formula), "{addr}");
        assert_eq!(
            cell.cached.as_ref(),
            book.effective_value(0, a1(addr)),
            "saved cache {addr} {formula}"
        );
    }
    let rebuilt = reopened.recalculate().expect("rebuild from saved inputs");
    assert!(!rebuilt.has_cycles());
    assert_eq!(rebuilt.recalculated, vectors.len());
    for (addr, formula, _, after) in vectors {
        check(&reopened, addr, formula, after, "rebuilt");
    }
}

#[test]
fn breaking_a_tie_updates_ranks_variance_and_the_frequency_spill() {
    // The inclusive bins <=3, (3,5] and >5 change from [3,1,0] to [2,1,1].
    exercise(
        &[
            ("A1", N(1.0)),
            ("A2", N(3.0)),
            ("A3", N(3.0)),
            ("A4", N(5.0)),
        ],
        ("A3", N(7.0)),
        &[
            ("B1", "_xlfn.MODE.SNGL(A1:A4)", N(3.0), err("#N/A")),
            ("B2", "IFNA(B1,MEDIAN(A1:A4))", N(3.0), N(4.0)),
            ("B3", "RANK.EQ(3,A1:A4)", N(2.0), N(3.0)),
            ("B4", "RANK.AVG(3,A1:A4)", N(2.5), N(3.0)),
            ("B5", "DEVSQ(A1:A4)", N(8.0), N(20.0)),
            ("B6", "VAR.S(A1:A4)", N(8.0 / 3.0), N(20.0 / 3.0)),
            ("B7", "VAR.P(A1:A4)", N(2.0), N(5.0)),
            ("C1", "FREQUENCY(A1:A4,{3,5})", N(3.0), N(2.0)),
            ("D1", "_xlfn.PERCENTOF(C1,C1#)", N(0.75), N(0.5)),
            ("D2", "INDEX(C1#,3,1)", N(0.0), N(1.0)),
            ("D3", "ISNA(B1)", Boolean(false), Boolean(true)),
            ("D4", "ERROR.TYPE(B1)", err("#N/A"), N(7.0)),
        ],
    );
}

#[test]
fn regrouping_preserves_the_grand_mean_when_group_sizes_diverge() {
    // Moving 5 into group 1 leaves three observations there and one in group 2.
    // Averaging the two new means would give 5 instead of the grand mean of 4.
    exercise(
        &[
            ("A1", N(1.0)),
            ("A2", N(1.0)),
            ("A3", N(2.0)),
            ("A4", N(2.0)),
            ("B1", N(1.0)),
            ("B2", N(3.0)),
            ("B3", N(5.0)),
            ("B4", N(7.0)),
        ],
        ("A3", N(1.0)),
        &[
            ("C1", "GROUPBY(A1:A4,B1:B4,AVERAGE,0,1)", N(1.0), N(1.0)),
            ("E1", "INDEX(C1#,1,2)", N(2.0), N(3.0)),
            ("E2", "INDEX(C1#,2,2)", N(6.0), N(7.0)),
            ("E3", "INDEX(C1#,3,2)", N(4.0), N(4.0)),
            ("F1", "AVERAGEIF(A1:A4,1,B1:B4)", N(2.0), N(3.0)),
            ("F2", "COUNTIF(A1:A4,2)", N(2.0), N(1.0)),
            ("F3", "AVERAGE(E1:E2)", N(4.0), N(5.0)),
        ],
    );
}

#[test]
fn restoring_a_numeric_pair_resolves_a_singular_forecast() {
    // With the text row excluded all predictors are 2. Restoring (4,9)
    // gives a fitted line through the group means (2,5) and (4,9).
    exercise(
        &[
            ("A1", N(2.0)),
            ("A2", N(2.0)),
            ("A3", Text("4".into())),
            ("A4", N(2.0)),
            ("B1", N(3.0)),
            ("B2", N(5.0)),
            ("B3", N(9.0)),
            ("B4", N(7.0)),
        ],
        ("A3", N(4.0)),
        &[
            ("C1", "SLOPE(B1:B4,A1:A4)", err("#DIV/0!"), N(2.0)),
            ("C2", "INTERCEPT(B1:B4,A1:A4)", err("#DIV/0!"), N(1.0)),
            (
                "C3",
                "_xlfn.FORECAST.LINEAR(5,B1:B4,A1:A4)",
                err("#DIV/0!"),
                N(11.0),
            ),
            ("C4", "COVARIANCE.S(B1:B4,A1:A4)", N(0.0), N(2.0)),
            ("C5", "IFNA(C3,0)", err("#DIV/0!"), N(11.0)),
            ("C6", "IFERROR(C5,AVERAGE(B1:B4))", N(6.0), N(11.0)),
            ("C7", "CORREL(B1:B3,A1:A4)", err("#N/A"), err("#N/A")),
        ],
    );
}

#[test]
fn balancing_observations_changes_the_chi_square_tail_and_binomial_mass() {
    // Expected counts are all one. The statistic drops from 2 to 0 with
    // two degrees of freedom, where the right tail is exp(-statistic/2).
    exercise(
        &[("A1", N(2.0)), ("A2", N(1.0))],
        ("A1", N(1.0)),
        &[
            ("A3", "2-A1", N(0.0), N(1.0)),
            (
                "B1",
                "CHISQ.TEST(A1:A3,{1;1;1})",
                N((-1.0_f64).exp()),
                N(1.0),
            ),
            (
                "B2",
                "BINOM.DIST(A1,4,0.5,FALSE)",
                N(6.0 / 16.0),
                N(4.0 / 16.0),
            ),
            (
                "B3",
                "BINOM.DIST(A1,4,0.5,TRUE)",
                N(11.0 / 16.0),
                N(5.0 / 16.0),
            ),
            ("B4", "STDEV.S(A1:A3)", N(1.0), N(0.0)),
            (
                "B5",
                "NORM.DIST(A1,1,B4,TRUE)",
                N(0.8413447460685429),
                err("#NUM!"),
            ),
            ("B6", "ERROR.TYPE(B5)", err("#N/A"), N(6.0)),
            ("B7", "IFERROR(B5,B1)", N(0.8413447460685429), N(1.0)),
        ],
    );
}

#[test]
fn correcting_the_initial_outlay_restores_the_discount_rate() {
    // At 25% the single receipt of 125 has a present value of 100.
    exercise(
        &[("A1", N(100.0)), ("A2", N(125.0))],
        ("A1", N(-100.0)),
        &[
            ("B1", "IRR(A1:A2)", err("#NUM!"), N(0.25)),
            ("B2", "NPV(B1,A2)+A1", err("#NUM!"), N(0.0)),
            ("B3", "IFNA(B2,0)", err("#NUM!"), N(0.0)),
            (
                "B4",
                r#"IFERROR(B3,"review")"#,
                Text("review".into()),
                N(0.0),
            ),
            ("B5", "TYPE(B4)", N(2.0), N(1.0)),
            ("B6", "ISERR(B1)", Boolean(true), Boolean(false)),
        ],
    );
}

#[test]
fn advance_payments_remove_first_period_interest_and_preserve_principal() {
    exercise(
        &[("A1", N(0.0))],
        ("A1", N(1.0)),
        &[
            ("B1", "PMT(10%,2,210,0,A1)", N(-121.0), N(-110.0)),
            ("B2", "IPMT(10%,1,2,210,0,A1)", N(-21.0), N(0.0)),
            ("B3", "PPMT(10%,1,2,210,0,A1)", N(-100.0), N(-110.0)),
            ("B4", "CUMIPMT(10%,2,210,1,2,A1)", N(-32.0), N(-10.0)),
            ("B5", "CUMPRINC(10%,2,210,1,2,A1)", N(-210.0), N(-210.0)),
            ("B6", "PV(10%,2,B1,0,A1)", N(210.0), N(210.0)),
        ],
    );
}

#[test]
fn leap_day_settlement_starts_a_new_actual_coupon_period() {
    // Semiannual month-end coupons fall on Feb 29 and Aug 31 in 2024.
    exercise(
        &[("A1", N(28.0))],
        ("A1", N(29.0)),
        &[
            ("B1", "DATE(2024,2,A1)", N(45350.0), N(45351.0)),
            ("B2", "DATE(2024,8,31)", N(45535.0), N(45535.0)),
            ("C1", "COUPNUM(B1,B2,2,1)", N(2.0), N(1.0)),
            ("C2", "COUPDAYBS(B1,B2,2,1)", N(181.0), N(0.0)),
            ("C3", "COUPDAYSNC(B1,B2,2,1)", N(1.0), N(184.0)),
            ("C4", "COUPDAYS(B1,B2,2,1)", N(182.0), N(184.0)),
            ("C5", "COUPDAYS(B1,B2,2,0)", N(180.0), N(180.0)),
        ],
    );
}

#[test]
fn zero_asset_life_distinguishes_division_and_schedule_errors() {
    exercise(
        &[("A1", N(4.0))],
        ("A1", N(0.0)),
        &[
            ("B1", "SLN(1000,200,A1)", N(200.0), err("#DIV/0!")),
            ("B2", "SYD(1000,200,A1,1)", N(320.0), err("#NUM!")),
            ("B3", "DDB(1000,200,A1,1)", N(500.0), err("#NUM!")),
            ("C1", "ERROR.TYPE(B1)", err("#N/A"), N(2.0)),
            ("C2", "ERROR.TYPE(B2)", err("#N/A"), N(6.0)),
            ("C3", "COUNT(B1:B3)", N(3.0), N(0.0)),
            ("C4", "AVERAGE(B1:B3)", N(340.0), err("#DIV/0!")),
            (
                "C5",
                "PERCENTOF(B1,B1:B3)",
                N(200.0 / 1020.0),
                err("#DIV/0!"),
            ),
        ],
    );
}

#[test]
fn signed_binary_overflow_propagates_through_complex_arithmetic() {
    // Negative binary output occupies all ten bits. Positive 512 is out of range.
    exercise(
        &[("A1", N(-3.0))],
        ("A1", N(512.0)),
        &[
            ("B1", "DEC2BIN(A1)", Text("1111111101".into()), err("#NUM!")),
            ("B2", "BIN2DEC(B1)", N(-3.0), err("#NUM!")),
            (
                "B3",
                r#"COMPLEX(B2,4,"j")"#,
                Text("-3+4j".into()),
                err("#NUM!"),
            ),
            ("B4", "IMABS(B3)", N(5.0), err("#NUM!")),
            ("B5", r#"IMDIV(B3,"i")"#, err("#VALUE!"), err("#NUM!")),
            ("B6", "ERROR.TYPE(B5)", N(3.0), N(6.0)),
            ("B7", "ISERROR(B4)", Boolean(false), Boolean(true)),
        ],
    );
}
