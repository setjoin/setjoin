//! X14 (#1088) descriptive statistics and conditional counts across workbook edits.

mod support;

use setjoin_spreadsheet::{CellValue, Workbook};
use support::a1;
use CellValue::{Boolean, Error, Number as N, Text};

fn put(book: &mut Workbook, addr: &str, value: CellValue) {
    book.set_cell_value(0, a1(addr), value).expect(addr);
}

fn check(book: &Workbook, addr: &str, formula: &str, expected: &CellValue, phase: &str) {
    let cell = book.cell(0, a1(addr)).expect(addr);
    assert_eq!(cell.formula.as_deref(), Some(formula), "{phase} {addr}");
    let actual = cell.cached.as_ref().expect(formula);
    match (actual, expected) {
        // An absolute tolerance keeps sub-unit changes visible at large offsets.
        (N(x), N(y)) => assert!(
            (x - y).abs() <= 1e-12,
            "{phase} {addr} {formula} expected {y}, got {x}"
        ),
        _ => assert_eq!(actual, expected, "{phase} {addr} {formula}"),
    }
}

fn check_edit(
    mut book: Workbook,
    edit: (&str, CellValue),
    cases: &[(&str, &str, CellValue, CellValue)],
) {
    for (addr, formula, _, _) in cases {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    assert!(!book.recalculate().unwrap().has_cycles());
    for (addr, formula, before, _) in cases {
        check(&book, addr, formula, before, "initial");
    }

    put(&mut book, edit.0, edit.1);
    assert!(!book.recalculate_incremental().unwrap().has_cycles());
    for (addr, formula, _, after) in cases {
        check(&book, addr, formula, after, "incremental");
    }

    let mut reopened = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
    for (addr, formula, _, after) in cases {
        check(&reopened, addr, formula, after, "saved cache");
    }
    assert!(!reopened.recalculate().unwrap().has_cycles());
    for (addr, formula, _, after) in cases {
        check(&reopened, addr, formula, after, "rebuilt");
    }
}

#[test]
fn translating_a_sample_preserves_deviations_and_shifts_the_trimmed_mean_and_median() {
    let mut book = Workbook::new();
    put(&mut book, "D1", N(0.0));
    for (row, value) in (1..).zip([13.0, 1.0, 0.0, 6.0, 3.0, 2.0]) {
        put(&mut book, &format!("A{row}"), N(value));
        book.set_formula(0, a1(&format!("B{row}")), &format!("A{row}+$D$1"))
            .unwrap();
    }

    // At 2^50 the observations and median are exact, but the mean 25/6
    // loses precision if computed before centering. The sum of squares is 219.
    let shift = 1_125_899_906_842_624.0;
    let devsq = 219.0 - 625.0 / 6.0;
    let avedev = 32.0 / 9.0;
    check_edit(
        book,
        ("D1", N(shift)),
        &[
            ("E1", "MEDIAN(B1:B6)", N(2.5), N(shift + 2.5)),
            ("E2", "TRIMMEAN(B1:B6,50%)", N(3.0), N(shift + 3.0)),
            ("E3", "AVEDEV(B1:B6)", N(avedev), N(avedev)),
            ("E4", "DEVSQ(B1:B6)", N(devsq), N(devsq)),
        ],
    );
}

#[test]
fn replacing_zero_restores_positive_means_and_creates_a_countable_mode() {
    let mut book = Workbook::new();
    for (addr, value) in [("A1", 1.0), ("A2", 4.0), ("A3", 0.0), ("A4", 16.0)] {
        put(&mut book, addr, N(value));
    }
    check_edit(
        book,
        ("A3", N(4.0)),
        &[
            ("B1", "GEOMEAN(A1:A4)", Error("#NUM!".into()), N(4.0)),
            ("B2", "HARMEAN(A1:A4)", Error("#NUM!".into()), N(2.56)),
            ("B3", "MODE.SNGL(A1:A4)", Error("#N/A".into()), N(4.0)),
            ("B4", "COUNTIF(A1:A4,B3)", Error("#N/A".into()), N(2.0)),
            ("B5", "MEDIAN(A1:A4)", N(2.5), N(4.0)),
            (
                "B6",
                "COUNTIF(A1:A4,MODE.MULT(A1:A4))",
                Error("#N/A".into()),
                N(2.0),
            ),
        ],
    );
}

#[test]
fn reversing_the_sign_of_numeric_inputs_exposes_both_a_variant_extrema() {
    let mut book = Workbook::new();
    put(&mut book, "A1", Boolean(true));
    put(&mut book, "A2", Text("8".into()));
    put(&mut book, "A4", N(6.0));
    book.set_formula(0, a1("A5"), "A4/2").unwrap();

    // The A variants include 1 and 0 from A1:A2 and skip the blank at A3.
    // Zero sets the initial minimum and one sets the edited maximum.
    check_edit(
        book,
        ("A4", N(-6.0)),
        &[
            ("B1", "AVERAGE(A1:A5)", N(4.5), N(-4.5)),
            ("B2", "AVERAGEA(A1:A5)", N(2.5), N(-2.0)),
            ("B3", "MIN(A1:A5)", N(3.0), N(-6.0)),
            ("B4", "MINA(A1:A5)", N(0.0), N(-6.0)),
            ("B5", "MAX(A1:A5)", N(6.0), N(-3.0)),
            ("B6", "MAXA(A1:A5)", N(6.0), N(1.0)),
        ],
    );
}

#[test]
fn a_blank_criterion_selects_zero_while_empty_text_selects_blanks() {
    let mut book = Workbook::new();
    put(&mut book, "A1", N(0.0));
    put(&mut book, "A2", Text("0".into()));
    put(&mut book, "A3", Boolean(false));
    book.set_formula(0, a1("A5"), r#""""#).unwrap();
    put(&mut book, "A7", Error("#N/A".into()));
    for (row, amount) in (1..).zip([2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0]) {
        put(&mut book, &format!("B{row}"), N(amount));
    }

    // Initially C1 is absent and matches A1 and A2. Empty text matches
    // A4:A6, including A5 which also contributes to COUNTA.
    check_edit(
        book,
        ("C1", Text(String::new())),
        &[
            ("D1", "COUNT(A1:A7)", N(1.0), N(1.0)),
            ("D2", "COUNTA(A1:A7)", N(5.0), N(5.0)),
            ("D3", "COUNTBLANK(A1:A7)", N(3.0), N(3.0)),
            ("D4", "COUNTIF(A1:A7,C1)", N(2.0), N(3.0)),
            ("D5", r#"COUNTIFS(A1:A7,C1,B1:B7,">2")"#, N(1.0), N(3.0)),
            ("D6", "AVERAGEIF(A1:A7,C1,B1:B7)", N(3.0), N(112.0 / 3.0)),
            ("D7", "AVERAGEIF(A1:A7,C1)", N(0.0), Error("#DIV/0!".into())),
        ],
    );
}

#[test]
fn reordering_conditions_preserves_counts_when_a_new_match_exposes_a_result_error() {
    let mut book = Workbook::new();
    for addr in ["A1", "B1", "A2", "B2", "C2"] {
        put(&mut book, addr, Text("OK".into()));
    }
    for (addr, score) in [
        ("E4", 10.0),
        ("G4", 6.0),
        ("E5", 4.0),
        ("F5", 8.0),
        ("G5", 12.0),
    ] {
        put(&mut book, addr, N(score));
    }
    put(&mut book, "I7", N(14.0));
    put(&mut book, "J7", Error("#N/A".into()));
    put(&mut book, "K7", N(100.0));
    put(&mut book, "I8", N(-4.0));
    put(&mut book, "J8", Text("8".into()));
    put(&mut book, "K8", N(5.0));

    // The three matches include text at J8, so only 14 and -4 contribute.
    // Filling F4 admits the error at J7 without changing the other matches.
    check_edit(
        book,
        ("F4", N(6.0)),
        &[
            (
                "M1",
                r#"COUNTIFS(A1:C2,"ok",E4:G5,">=4",E4:G5,"<12")"#,
                N(3.0),
                N(4.0),
            ),
            (
                "M2",
                r#"COUNTIFS(E4:G5,"<12",E4:G5,">=4",A1:C2,"ok")"#,
                N(3.0),
                N(4.0),
            ),
            (
                "M3",
                r#"AVERAGEIFS(I7:K8,A1:C2,"ok",E4:G5,">=4",E4:G5,"<12")"#,
                N(5.0),
                Error("#N/A".into()),
            ),
            (
                "M4",
                r#"MINIFS(I7:K8,A1:C2,"ok",E4:G5,">=4",E4:G5,"<12")"#,
                N(-4.0),
                Error("#N/A".into()),
            ),
            (
                "M5",
                r#"MAXIFS(I7:K8,A1:C2,"ok",E4:G5,">=4",E4:G5,"<12")"#,
                N(14.0),
                Error("#N/A".into()),
            ),
        ],
    );
}
