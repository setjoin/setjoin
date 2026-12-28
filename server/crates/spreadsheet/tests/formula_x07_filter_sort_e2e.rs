//! X07 (#1136) dynamic arrays across input edits and XLSX round trips.

mod support;

use setjoin_spreadsheet::{CellAddr, CellValue, SpillBlockerKind, Workbook};
use support::a1;
use CellValue::{Boolean, Error, Number as N, Text};

fn assert_spill<const R: usize, const C: usize>(
    book: &Workbook,
    start: &str,
    expected: [[CellValue; C]; R],
) {
    let anchor = a1(start);
    let range = book.spill_range(0, anchor).expect(start);
    assert_eq!((range.rows, range.cols), (R as u32, C as u32), "{start}");
    for (r, row) in expected.iter().enumerate() {
        for (c, value) in row.iter().enumerate() {
            let addr = CellAddr::new(anchor.row() + r as u32, anchor.column() + c as u32).unwrap();
            assert_eq!(book.effective_value(0, addr), Some(value), "{addr}");
            if addr != anchor {
                assert_eq!(book.spill_anchor_of(0, addr), Some(anchor), "{addr}");
                assert!(book.cell(0, addr).is_none(), "authored follower at {addr}");
            }
        }
    }
}

#[test]
fn filtering_out_the_first_duplicate_changes_casing_and_stable_sort_order() {
    let mut book = Workbook::with_sheet_name("Report").unwrap();
    let input = book.add_sheet("Input").unwrap();
    for (row, name, score) in [
        (1, "Pine", 7.),
        (2, "Ash", 7.),
        (3, "pine", 7.),
        (4, "Oak", 9.),
        (5, "Pine", 3.),
    ] {
        book.set_cell_value(input, a1(&format!("A{row}")), Text(name.into()))
            .unwrap();
        book.set_cell_value(input, a1(&format!("B{row}")), N(score))
            .unwrap();
        book.set_cell_value(input, a1(&format!("C{row}")), Boolean(true))
            .unwrap();
    }
    let formula = "SORT(UNIQUE(FILTER(Input!A1:B5,Input!C1:C5)),2,-1)";
    book.set_formula(0, a1("A1"), formula).unwrap();
    book.set_formula(0, a1("D1"), "SUM(A1#)").unwrap();
    book.set_formula(0, a1("D2"), "B4+1").unwrap();
    book.recalculate().unwrap();
    let record = |name: &str, score| [Text(name.into()), N(score)];
    assert_spill(
        &book,
        "A1",
        [
            record("Oak", 9.),
            record("Pine", 7.),
            record("Ash", 7.),
            record("Pine", 3.),
        ],
    );
    assert_eq!(book.effective_value(0, a1("D1")), Some(&N(26.)));
    assert_eq!(book.effective_value(0, a1("D2")), Some(&N(4.)));

    let mut book = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
    let anchor = book.cell(0, a1("A1")).unwrap();
    assert_eq!(anchor.formula.as_deref(), Some(formula));
    assert_eq!(anchor.cached, Some(Text("Oak".into())));
    book.recalculate().unwrap();
    book.set_cell_value(input, a1("C1"), Boolean(false))
        .unwrap();
    book.recalculate_incremental().unwrap();
    assert_spill(
        &book,
        "A1",
        [
            record("Oak", 9.),
            record("Ash", 7.),
            record("pine", 7.),
            record("Pine", 3.),
        ],
    );

    book.clear_cell(input, a1("C5")).unwrap();
    book.recalculate_incremental().unwrap();
    assert_spill(
        &book,
        "A1",
        [record("Oak", 9.), record("Ash", 7.), record("pine", 7.)],
    );
    for addr in ["A4", "B4"] {
        assert_eq!(book.spill_anchor_of(0, a1(addr)), None);
        assert_eq!(book.effective_value(0, a1(addr)), None);
    }
    assert_eq!(book.effective_value(0, a1("D1")), Some(&N(23.)));
    assert_eq!(book.effective_value(0, a1("D2")), Some(&N(1.)));
}

#[test]
fn removing_one_duplicate_expands_exactly_once_columns_into_a_blocker() {
    let mut book = Workbook::new();
    for addr in ["A1", "B1", "C1", "D1"] {
        book.set_cell_value(0, a1(addr), N(1.)).unwrap();
    }
    // The first and third columns match in both fields. The second only shares the first field.
    book.set_formula(
        0,
        a1("A3"),
        "SORT(UNIQUE(FILTER({10,10,10,40;2,1,2,3},A1:D1),TRUE,TRUE),2,-1,TRUE)",
    )
    .unwrap();
    book.set_formula(0, a1("E3"), "SUM(A3#)").unwrap();
    book.set_cell_value(0, a1("C4"), N(99.)).unwrap();
    book.recalculate().unwrap();
    assert_spill(&book, "A3", [[N(40.), N(10.)], [N(3.), N(1.)]]);
    assert_eq!(book.effective_value(0, a1("E3")), Some(&N(54.)));

    book.set_cell_value(0, a1("C1"), N(0.)).unwrap();
    book.recalculate_incremental().unwrap();
    let diagnostic = book.spill_diagnostic(0, a1("A3")).unwrap();
    assert_eq!(diagnostic.kind, SpillBlockerKind::Occupied);
    assert_eq!((diagnostic.target_rows, diagnostic.target_cols), (2, 3));
    assert_eq!(diagnostic.blockers, [a1("C4")]);
    assert_eq!(book.effective_value(0, a1("C4")), Some(&N(99.)));
    assert!(book.spill_range(0, a1("A3")).is_none());
    for addr in ["A3", "E3"] {
        assert_eq!(
            book.effective_value(0, a1(addr)),
            Some(&Error("#SPILL!".into()))
        );
    }
    for addr in ["B3", "C3", "A4", "B4"] {
        assert_eq!(book.effective_value(0, a1(addr)), None, "{addr}");
    }

    book.clear_cell(0, a1("C4")).unwrap();
    book.recalculate_incremental().unwrap();
    assert!(book.spill_diagnostic(0, a1("A3")).is_none());
    assert_spill(
        &book,
        "A3",
        [[N(40.), N(10.), N(10.)], [N(3.), N(2.), N(1.)]],
    );
    assert_eq!(book.effective_value(0, a1("E3")), Some(&N(66.)));
}

#[test]
fn filter_switches_between_array_fallback_scalar_mask_error_and_vertical_spill() {
    let mut book = Workbook::new();
    book.set_formula(0, a1("C1"), "FILTER({6;2},A1:A2,{4,8})")
        .unwrap();
    book.set_formula(0, a1("F1"), "SUM(C1#)").unwrap();
    book.recalculate().unwrap();
    assert_spill(&book, "C1", [[N(4.), N(8.)]]);
    assert_eq!(book.effective_value(0, a1("F1")), Some(&N(12.)));

    book.set_cell_value(0, a1("A1"), N(-1.)).unwrap();
    book.recalculate_incremental().unwrap();
    assert_eq!(book.effective_value(0, a1("C1")), Some(&N(6.)));
    assert!(book.spill_range(0, a1("C1")).is_none());
    assert_eq!(book.effective_value(0, a1("D1")), None);
    assert_eq!(
        book.effective_value(0, a1("F1")),
        Some(&Error("#REF!".into()))
    );

    // An error later in the mask overrides an earlier match and bypasses the fallback.
    let error = Error("#N/A".into());
    book.set_cell_value(0, a1("A2"), error.clone()).unwrap();
    book.recalculate_incremental().unwrap();
    assert_eq!(book.effective_value(0, a1("C1")), Some(&error));
    assert!(book.spill_range(0, a1("C1")).is_none());

    book.set_cell_value(0, a1("A2"), Boolean(true)).unwrap();
    book.recalculate_incremental().unwrap();
    assert_spill(&book, "C1", [[N(6.)], [N(2.)]]);
    assert_eq!(book.effective_value(0, a1("D1")), None);
    assert_eq!(book.effective_value(0, a1("F1")), Some(&N(8.)));
}

#[test]
fn sort_index_tracks_filtered_width_and_empty_filter_errors_propagate() {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), N(1.)).unwrap();
    book.set_cell_value(0, a1("B1"), N(1.)).unwrap();
    book.set_formula(
        0,
        a1("A3"),
        "SORT(UNIQUE(FILTER({10,3,2;20,1,4;10,3,2},A1:C1)),2)",
    )
    .unwrap();
    book.recalculate().unwrap();
    assert_spill(&book, "A3", [[N(20.), N(1.)], [N(10.), N(3.)]]);

    // One remaining column invalidates the sort index. With none, FILTER fails first.
    for (mask, code) in [("B1", "#VALUE!"), ("A1", "#CALC!")] {
        book.clear_cell(0, a1(mask)).unwrap();
        book.recalculate_incremental().unwrap();
        assert_eq!(book.effective_value(0, a1("A3")), Some(&Error(code.into())));
        assert!(book.spill_range(0, a1("A3")).is_none());
        for addr in ["B3", "A4", "B4"] {
            assert_eq!(book.effective_value(0, a1(addr)), None, "{addr}");
        }
    }

    // The third source column now supplies the second field and reverses the row order.
    book.set_cell_value(0, a1("A1"), N(1.)).unwrap();
    book.set_cell_value(0, a1("C1"), N(1.)).unwrap();
    book.recalculate_incremental().unwrap();
    assert_spill(&book, "A3", [[N(10.), N(2.)], [N(20.), N(4.)]]);
}
