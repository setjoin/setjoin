//! X14 (#1088) statistics and conditional aggregates across edits and XLSX saves.

mod support;

use setjoin_spreadsheet::{CellValue, Workbook};
use support::a1;
use CellValue::{Boolean, Empty, Error, Number as N, Text};

fn put(book: &mut Workbook, addr: &str, value: CellValue) {
    book.set_cell_value(0, a1(addr), value).expect(addr);
}

fn check(book: &Workbook, addr: &str, expected: &CellValue, phase: &str) {
    let cell = book.cell(0, a1(addr)).expect(addr);
    let formula = cell.formula.as_deref().expect(addr);
    let actual = book.effective_value(0, a1(addr)).expect(addr);
    match (actual, expected) {
        (N(value), N(target)) => assert!(
            (value - target).abs() <= 1e-12 * target.abs(),
            "{phase} {addr} {formula} expected {target}, got {value}"
        ),
        _ => assert_eq!(actual, expected, "{phase} {addr} {formula}"),
    }
}

// Each formula has independent expectations before and after one input edit.
fn exercise(
    mut book: Workbook,
    edit: (usize, &str, CellValue),
    cases: &[(&str, &str, CellValue, CellValue)],
) {
    for (addr, formula, _, _) in cases {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    assert!(!book.recalculate().unwrap().has_cycles());
    for (addr, _, before, _) in cases {
        check(&book, addr, before, "initial");
    }

    let (sheet, addr, value) = edit;
    book.set_cell_value(sheet, a1(addr), value).expect(addr);
    assert!(!book.recalculate_incremental().unwrap().has_cycles());
    for (addr, _, _, after) in cases {
        check(&book, addr, after, "incremental");
    }

    let mut reopened = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
    for (addr, formula, _, after) in cases {
        let cell = reopened.cell(0, a1(addr)).expect(addr);
        assert_eq!(cell.formula.as_deref(), Some(*formula), "{addr}");
        check(&reopened, addr, after, "saved cache");
    }
    assert!(!reopened.recalculate().unwrap().has_cycles());
    for (addr, _, _, after) in cases {
        check(&reopened, addr, after, "rebuilt");
    }
}

#[test]
fn changing_the_reference_sample_moves_the_median_cutoff_for_another_table() {
    let mut book = Workbook::new();
    let sample = book.add_sheet("Sample").unwrap();
    for (addr, n) in [("A1", 1.), ("A2", 2.), ("A3", 4.), ("A4", 8.), ("A5", 16.)] {
        book.set_cell_value(sample, a1(addr), N(n)).unwrap();
    }
    for (row, label, score, amount) in [
        (1, "A1", 2., 1.),
        (2, "A2", 4., 20.),
        (3, "B1", 5., 90.),
        (4, "a3", 8., -4.),
        (5, "AZZ", 10., 51.),
        (6, "A4", 12., 8.),
    ] {
        put(&mut book, &format!("A{row}"), Text(label.into()));
        put(&mut book, &format!("B{row}"), N(score));
        put(&mut book, &format!("C{row}"), N(amount));
    }

    // Replacing 1 with 32 doubles every sorted observation. The cutoff moves
    // from 4 to 8, dropping A2 while retaining the score exactly on the boundary.
    exercise(
        book,
        (sample, "A1", N(32.)),
        &[
            ("D1", "MEDIAN(Sample!A1:A5)", N(4.), N(8.)),
            ("D2", "AVERAGE(Sample!A1:A5)", N(6.2), N(12.4)),
            ("D3", "AVEDEV(Sample!A1:A5)", N(4.64), N(9.28)),
            ("D4", "DEVSQ(Sample!A1:A5)", N(148.8), N(595.2)),
            ("D5", "TRIMMEAN(Sample!A1:A5,60%)", N(14. / 3.), N(28. / 3.)),
            ("D6", "HARMEAN(Sample!A1:A5)", N(80. / 31.), N(160. / 31.)),
            ("D7", "GEOMEAN(Sample!A1:A5)", N(4.), N(8.)),
            ("E1", r#"COUNTIF(B1:B6,">="&D1)"#, N(5.), N(3.)),
            ("E2", r#"SUMIF(B1:B6,">="&D1)"#, N(39.), N(30.)),
            ("E3", r#"COUNTIFS(A1:A6,"a?",B1:B6,">="&D1)"#, N(3.), N(2.)),
            (
                "E4",
                r#"SUMIFS(C1:C6,A1:A6,"a?",B1:B6,">="&D1)"#,
                N(24.),
                N(4.),
            ),
            (
                "E5",
                r#"AVERAGEIFS(C1:C6,A1:A6,"a?",B1:B6,">="&D1)"#,
                N(8.),
                N(2.),
            ),
            (
                "E6",
                r#"MAXIFS(C1:C6,A1:A6,"a?",B1:B6,">="&D1)"#,
                N(20.),
                N(8.),
            ),
            (
                "E7",
                r#"MINIFS(B1:B6,A1:A6,"a?",B1:B6,">="&D1)"#,
                N(4.),
                N(8.),
            ),
        ],
    );
}

#[test]
fn blank_criteria_align_sparse_rectangles_and_count_overlapping_exclusions_once() {
    let mut book = Workbook::new();
    for addr in ["A1", "B2", "E4", "G4"] {
        put(&mut book, addr, N(0.));
    }
    book.set_formula(0, a1("F5"), r#""""#).unwrap();
    // Powers of two identify each matched position. Both criteria exclude
    // I7. Clearing B2 admits J8 because the corresponding F5 yields empty text.
    for (addr, amount) in [
        ("I7", 1.),
        ("J7", 2.),
        ("K7", 4.),
        ("I8", 8.),
        ("J8", 16.),
        ("K8", 32.),
    ] {
        put(&mut book, addr, N(amount));
    }
    exercise(
        book,
        (0, "B2", Empty),
        &[
            ("M1", "COUNTBLANK(A1:C2)", N(4.), N(5.)),
            ("M2", r#"COUNTIF(A1:C2,"")"#, N(4.), N(5.)),
            ("M3", r#"SUMIF(A1:C2,"",I7)"#, N(46.), N(62.)),
            ("M4", r#"COUNTIFS(A1:C2,"",E4:G5,"=")"#, N(3.), N(4.)),
            ("M5", r#"SUMIFS(I7:K8,A1:C2,"",E4:G5,"=")"#, N(42.), N(58.)),
            (
                "M6",
                r#"AVERAGEIFS(I7:K8,A1:C2,"",E4:G5,"=")"#,
                N(14.),
                N(14.5),
            ),
            (
                "M7",
                r#"AVERAGEIF(A1:C2,"",I7)"#,
                Error("#VALUE!".into()),
                Error("#VALUE!".into()),
            ),
        ],
    );
}

#[test]
fn numeric_text_matches_equality_but_only_numbers_contribute_to_sums() {
    let mut book = Workbook::new();
    put(&mut book, "A1", N(2.));
    put(&mut book, "A2", Text("2".into()));
    put(&mut book, "A3", Boolean(true));
    book.set_formula(0, a1("A5"), r#""""#).unwrap();
    put(&mut book, "A6", N(0.));
    exercise(
        book,
        (0, "A2", N(2.)),
        &[
            ("B1", "COUNT(A1:A6)", N(2.), N(3.)),
            ("B2", "COUNTA(A1:A6)", N(5.), N(5.)),
            ("B3", "COUNTBLANK(A1:A6)", N(2.), N(2.)),
            ("B4", "COUNTIF(A1:A6,2)", N(2.), N(2.)),
            ("B5", r#"COUNTIF(A1:A6,">0")"#, N(1.), N(2.)),
            ("B6", "SUMIF(A1:A6,2)", N(2.), N(4.)),
            ("B7", "AVERAGE(A1:A6)", N(1.), N(4. / 3.)),
            ("B8", "AVERAGEA(A1:A6)", N(0.6), N(1.)),
            ("B9", "MEDIAN(A1:A6)", N(1.), N(2.)),
            ("B10", "MODE.SNGL(A1:A6)", Error("#N/A".into()), N(2.)),
            (
                "B11",
                "GEOMEAN(A1:A6)",
                Error("#NUM!".into()),
                Error("#NUM!".into()),
            ),
            ("C1", "MIN(A2:A3)", N(0.), N(2.)),
            ("C2", "MINA(A2:A3)", N(0.), N(1.)),
            ("C3", "MAX(A2:A3)", N(0.), N(2.)),
            ("C4", "MAXA(A2:A3)", N(1.), N(2.)),
        ],
    );
}

#[test]
fn unescaping_a_wildcard_selects_an_error_without_breaking_the_count() {
    let mut book = Workbook::new();
    for (row, label, amount) in [
        (1, "X?", N(6.)),
        (2, "x?", N(-2.)),
        (3, "X7", Error("#N/A".into())),
        (4, "X70", N(99.)),
    ] {
        put(&mut book, &format!("A{row}"), Text(label.into()));
        put(&mut book, &format!("B{row}"), amount);
    }
    put(&mut book, "C1", Text("x~?".into()));
    exercise(
        book,
        (0, "C1", Text("x?".into())),
        &[
            ("D1", "COUNTIF(A1:A4,C1)", N(2.), N(3.)),
            ("D2", "SUMIF(A1:A4,C1,B1)", N(4.), Error("#N/A".into())),
            (
                "D3",
                "AVERAGEIF(A1:A4,C1,B1:B4)",
                N(2.),
                Error("#N/A".into()),
            ),
            ("D4", r##"COUNTIFS(A1:A4,C1,B1:B4,"#N/A")"##, N(0.), N(1.)),
            ("D5", r#"SUMIFS(B1:B4,A1:A4,C1,B1:B4,">0")"#, N(6.), N(6.)),
        ],
    );
}

#[test]
fn a_new_tied_mode_expands_the_range_seen_by_conditional_aggregates() {
    let mut book = Workbook::new();
    for (i, value) in [9., 5., 9., 5., 3., 7.].into_iter().enumerate() {
        put(&mut book, &format!("A{}", i + 1), N(value));
    }
    // The sorted spill grows from [5, 9] to [3, 5, 9].
    exercise(
        book,
        (0, "A6", N(3.)),
        &[
            ("B1", "_xlfn.MODE.MULT(A1:A6)", N(5.), N(3.)),
            ("C1", "_xlfn.MODE.SNGL(A1:A6)", N(5.), N(3.)),
            ("C2", r#"COUNTIF(B1#,"<9")"#, N(1.), N(2.)),
            ("C3", r#"SUMIF(B1#,"<9")"#, N(5.), N(8.)),
            ("C4", "COUNTBLANK(B1:B3)", N(1.), N(0.)),
            ("C5", "MEDIAN(B1#)", N(7.), N(5.)),
        ],
    );
}
