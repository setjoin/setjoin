//! X04 (#1083) through cross-sheet edits, live matrix spills and XLSX caches.

mod support;

use setjoin_spreadsheet::{CellValue, CellValue::Number, Workbook};
use support::a1;

fn check(book: &Workbook, addr: &str, expected: CellValue) {
    assert_eq!(book.effective_value(0, a1(addr)), Some(&expected), "{addr}");
}

fn reopen(book: &Workbook) -> Workbook {
    Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap()
}

#[test]
fn filling_a_gap_on_another_sheet_updates_counts_and_integer_aggregates() {
    let mut book = Workbook::new();
    let inputs = book.add_sheet("Inputs").unwrap();
    for (addr, value) in [("A1", 4.75), ("A3", 2.25)] {
        book.set_cell_value(inputs, a1(addr), Number(value))
            .unwrap();
    }
    let formulas = [
        ("B1", "COMBIN(Inputs!A1,Inputs!A2)"),
        ("B2", "_xlfn.COMBINA(Inputs!A1,Inputs!A2)"),
        ("B3", "FACT(Inputs!A2)"),
        ("B4", "FACTDOUBLE(Inputs!A2)"),
        ("B5", "GCD(Inputs!A1:A3)"),
        ("B6", "LCM(Inputs!A1:A3)"),
        ("B7", "MULTINOMIAL(Inputs!A1:A3)"),
    ];
    for (addr, formula) in formulas {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    book.set_formula(0, a1("B8"), "FACT(Inputs!A3)").unwrap();
    let check_counts = |book: &Workbook, counts: [f64; 7]| {
        for ((addr, _), count) in formulas.into_iter().zip(counts) {
            check(book, addr, Number(count));
        }
        check(book, "B8", Number(2.0));
    };

    // The missing k acts as zero for scalar arguments and forces the LCM to zero.
    book.recalculate().unwrap();
    check_counts(&book, [1., 1., 1., 1., 2., 0., 15.]);

    book.set_cell_value(inputs, a1("A2"), Number(-2.0)).unwrap();
    let report = book.recalculate_incremental().unwrap();
    assert_eq!((report.recalculated, report.total_formulas), (7, 8));
    let mut saved = reopen(&book);
    for (addr, formula) in formulas {
        assert_eq!(
            saved.cell(0, a1(addr)).unwrap().formula.as_deref(),
            Some(formula)
        );
        for current in [&book, &saved] {
            check(current, addr, CellValue::Error("#NUM!".into()));
        }
    }

    // After truncation the counts are 4, 3 and 2, giving 9! / (4! 3! 2!).
    saved
        .set_cell_value(inputs, a1("A2"), Number(3.875))
        .unwrap();
    saved.recalculate_incremental().unwrap();
    check_counts(&saved, [4., 20., 6., 3., 1., 12., 1260.]);

    // Choosing five from four is possible only with repetition.
    saved
        .set_cell_value(inputs, a1("A2"), Number(5.25))
        .unwrap();
    saved.recalculate_incremental().unwrap();
    check(&saved, "B1", CellValue::Error("#NUM!".into()));
    check(&saved, "B2", Number(56.0));
    check(&saved, "B7", Number(6930.0));

    saved.clear_cell(inputs, a1("A2")).unwrap();
    assert_eq!(saved.recalculate_incremental().unwrap().recalculated, 7);
    check_counts(&saved, [1., 1., 1., 1., 2., 0., 15.]);
}

fn check_matrix(book: &Workbook, middle: f64, solution: f64, series: f64) {
    assert_eq!(book.spill_ranges(0).len(), 2);
    for (anchor, cols, end) in [("E1", 3, "G3"), ("I1", 1, "I3")] {
        let spill = book.spill_range(0, a1(anchor)).expect(anchor);
        assert_eq!((spill.rows, spill.cols, spill.end), (3, cols, a1(end)));
    }
    // The pivots are powers of two, so the inverse and solution are exact.
    for (addr, value) in [
        ("D1", 8.0),
        ("E1", 0.0),
        ("F1", 0.0),
        ("G1", 1.0),
        ("E2", 0.5),
        ("F2", middle),
        ("G2", 0.0),
        ("E3", 0.0),
        ("F3", 0.25),
        ("G3", 0.0),
        ("I1", 3.0),
        ("I2", solution),
        ("I3", 2.0),
        ("K1", 0.0),
        ("K2", series),
    ] {
        check(book, addr, Number(value));
    }
}

#[test]
fn inverse_edit_refreshes_spill_and_subrange_consumers_with_unchanged_anchor() {
    let mut book = Workbook::new();
    for (addr, value) in [
        ("A1", 0.),
        ("B1", 2.),
        ("C1", 2.),
        ("A2", 0.),
        ("B2", 0.),
        ("C2", 4.),
        ("A3", 1.),
        ("B3", 0.),
        ("C3", 0.),
    ] {
        book.set_cell_value(0, a1(addr), Number(value)).unwrap();
    }
    for (addr, formula) in [
        ("D1", "MDETERM(A1:C3)"),
        ("E1", "MINVERSE(A1:C3)"),
        ("I1", "MMULT(E1#,{2;8;3})"),
        ("K1", "SUMXMY2(MMULT(E1#,A1:C3),MUNIT(3))"),
        ("K2", "SERIESSUM(2,1,2,E2:G3)"),
    ] {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    // K2 reads only ghosts. Its nonzero terms are 2/2 + 8*F2 + 512/4.
    book.recalculate().unwrap();
    check_matrix(&book, -0.25, -1.0, 127.0);
    book.set_cell_value(0, a1("C1"), Number(-4.0)).unwrap();
    book.recalculate_incremental().unwrap();
    check_matrix(&book, 0.5, 5.0, 133.0);

    let mut saved = reopen(&book);
    check(&saved, "K2", Number(133.0));
    assert!(saved.is_array_formula(0, a1("E1")));
    assert!(saved.cell(0, a1("F2")).is_none());
    saved.recalculate().unwrap();
    check_matrix(&saved, 0.5, 5.0, 133.0);
}

#[test]
fn paired_sums_preserve_positions_and_propagate_errors_even_opposite_text() {
    let mut book = Workbook::new();
    for (addr, value) in [
        ("A1", Number(3.0)),
        ("B1", CellValue::Text("9".into())),
        ("A2", Number(5.0)),
        ("B2", Number(-2.0)),
        ("D1", Number(-4.0)),
        ("E1", Number(10.0)),
        ("E2", Number(1.0)),
    ] {
        book.set_cell_value(0, a1(addr), value).unwrap();
    }
    for (addr, formula) in [
        ("G1", "SUMX2MY2(A1:B2,D1:E2)"),
        ("G2", "SUMX2PY2(A1:B2,D1:E2)"),
        ("G3", "SUMXMY2(A1:B2,D1:E2)"),
        ("G4", "SERIESSUM(2,-1,1,A1:B2)"),
    ] {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    // Only (3, -4) and (-2, 1) contribute. The series requires every coefficient.
    book.recalculate().unwrap();
    check(&book, "G1", Number(-4.0));
    check(&book, "G2", Number(30.0));
    check(&book, "G3", Number(58.0));
    check(&book, "G4", CellValue::Error("#VALUE!".into()));

    let error = CellValue::Error("#DIV/0!".into());
    book.set_cell_value(0, a1("E1"), error.clone()).unwrap();
    assert_eq!(book.recalculate_incremental().unwrap().recalculated, 3);
    for addr in ["G1", "G2", "G3"] {
        check(&book, addr, error.clone());
    }

    for (addr, value) in [("B1", 2.), ("E1", 10.), ("D2", 2.)] {
        book.set_cell_value(0, a1(addr), Number(value)).unwrap();
    }
    book.recalculate_incremental().unwrap();
    check(&book, "G1", Number(-79.0));
    check(&book, "G2", Number(163.0));
    check(&book, "G3", Number(131.0));
    check(&book, "G4", Number(5.5));
}
