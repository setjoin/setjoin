//! C04 (#1076) spill recovery across edits, competing anchors and XLSX reloads.

mod support;

use setjoin_spreadsheet::{
    CellValue::{Error, Number},
    Result, SpillBlockerKind, Workbook,
};
use support::{a1, xlsx_entries};

fn reopen_sequence(book: &Workbook, expected_ref: &str) -> Result<Workbook> {
    let bytes = book.to_bytes()?;
    let parts = xlsx_entries(&bytes);
    let xml = std::str::from_utf8(&parts["xl/worksheets/sheet1.xml"]).expect("worksheet XML");
    let formula = format!(r#"<f t="array" ref="{expected_ref}">SEQUENCE(2,A1,10,2)</f>"#);
    assert!(xml.contains(&formula), "missing {formula}");
    let reopened = Workbook::from_bytes(&bytes)?;
    assert!(reopened.is_array_formula(0, a1("B2")));
    Ok(reopened)
}

fn assert_full_sequence(book: &Workbook) {
    let anchor = a1("B2");
    assert_eq!(book.spill_diagnostic(0, anchor), None);
    let range = book.spill_range(0, anchor).expect("three-column sequence");
    assert_eq!(range.to_a1_ref(), "B2:D3");
    assert_eq!(book.effective_value(0, anchor), Some(&Number(10.0)));
    for (addr, value) in [
        ("C2", 12.0),
        ("D2", 14.0),
        ("B3", 16.0),
        ("C3", 18.0),
        ("D3", 20.0),
    ] {
        let cell = a1(addr);
        assert!(book.cell(0, cell).is_none(), "authored cell at {addr}");
        assert_eq!(book.spill_anchor_of(0, cell), Some(anchor), "{addr}");
        assert_eq!(book.spilled_value(0, cell), Some(&Number(value)), "{addr}");
    }
    assert_eq!(book.effective_value(1, a1("A1")), Some(&Number(90.0)));
    assert_eq!(book.effective_value(1, a1("A2")), Some(&Number(21.0)));
}

fn assert_formula_blocks_sequence(book: &Workbook) {
    let anchor = a1("B2");
    let diag = book.spill_diagnostic(0, anchor).expect("blocked sequence");
    assert_eq!(diag.kind, SpillBlockerKind::Occupied);
    assert_eq!((diag.target_rows, diag.target_cols), (2, 3));
    assert_eq!(diag.blockers, [a1("D3")]);
    assert!(book.spill_ranges(0).is_empty());
    for addr in ["C2", "D2", "B3", "C3", "D3"] {
        assert_eq!(book.spill_anchor_of(0, a1(addr)), None, "{addr}");
        assert_eq!(book.spilled_value(0, a1(addr)), None, "{addr}");
    }
    let blocker = book.cell(0, a1("D3")).expect("authored formula");
    assert_eq!(blocker.formula.as_deref(), Some("A1*100"));
    assert_eq!(book.effective_value(0, a1("D3")), Some(&Number(300.0)));
    let spill = Error("#SPILL!".into());
    assert_eq!(book.effective_value(0, anchor), Some(&spill));
    assert_eq!(book.effective_value(1, a1("A1")), Some(&spill));
    assert_eq!(book.effective_value(1, a1("A2")), Some(&Number(301.0)));
}

#[test]
fn resizing_around_a_formula_blocker_preserves_it_until_explicitly_cleared() -> Result<()> {
    let mut book = Workbook::with_sheet_name("Data")?;
    book.add_sheet("Report")?;
    book.set_cell_value(0, a1("A1"), Number(3.0))?;
    book.set_array_formula(0, a1("B2"), "SEQUENCE(2,A1,10,2)")?;
    book.set_formula(1, a1("A1"), "SUM(Data!B2#)")?;
    book.set_formula(1, a1("A2"), "Data!D3+1")?;
    book.recalculate()?;
    assert_full_sequence(&book);

    book.set_formula(0, a1("D3"), "A1*100")?;
    book.recalculate_incremental()?;
    assert_formula_blocks_sequence(&book);

    let mut book = reopen_sequence(&book, "B2")?;
    // Extended errors have no XLSX cache. Rebuild the diagnostic from the cells.
    assert_eq!(book.effective_value(0, a1("B2")), None);
    book.recalculate()?;
    assert_formula_blocks_sequence(&book);

    book.set_cell_value(0, a1("A1"), Number(2.0))?;
    book.recalculate_incremental()?;
    assert_eq!(book.spill_diagnostic(0, a1("B2")), None);
    let range = book.spill_range(0, a1("B2")).expect("narrow sequence");
    assert_eq!(range.to_a1_ref(), "B2:C3");
    assert_eq!(book.spilled_value(0, a1("C3")), Some(&Number(16.0)));
    assert_eq!(book.effective_value(0, a1("D2")), None);
    assert_eq!(book.effective_value(0, a1("D3")), Some(&Number(200.0)));
    assert_eq!(book.effective_value(1, a1("A1")), Some(&Number(52.0)));
    assert_eq!(book.effective_value(1, a1("A2")), Some(&Number(201.0)));

    book.set_cell_value(0, a1("A1"), Number(3.0))?;
    book.recalculate_incremental()?;
    assert_formula_blocks_sequence(&book);
    book.clear_cell(0, a1("D3"))?;
    book.recalculate_incremental()?;
    assert_full_sequence(&book);

    let mut reopened = reopen_sequence(&book, "B2:D3")?;
    reopened.recalculate()?;
    assert_full_sequence(&reopened);
    Ok(())
}

#[test]
fn clearing_a_literal_exposes_an_overlap_before_the_crossing_cell_changes_owner() -> Result<()> {
    let mut book = Workbook::new();
    let vertical = a1("C1");
    let horizontal = a1("A2");
    let crossing = a1("C2");
    book.set_array_formula(0, vertical, "{10;20;30}")?;
    book.set_array_formula(0, horizontal, "{1,2,3,4}")?;
    book.set_cell_value(0, a1("D2"), Number(99.0))?;
    book.set_formula(0, a1("F1"), "SUM(A2#)")?;
    book.set_formula(0, a1("F2"), "C2+1")?;
    book.recalculate()?;

    let occupied = book.spill_diagnostic(0, horizontal).expect("literal at D2");
    assert_eq!(occupied.kind, SpillBlockerKind::Occupied);
    assert_eq!(occupied.blockers, [a1("D2")]);
    assert_eq!(book.effective_value(0, a1("D2")), Some(&Number(99.0)));
    assert_eq!(book.spill_anchor_of(0, crossing), Some(vertical));
    assert_eq!(book.effective_value(0, a1("F2")), Some(&Number(21.0)));

    book.clear_cell(0, a1("D2"))?;
    book.recalculate_incremental()?;
    let overlap = book
        .spill_diagnostic(0, horizontal)
        .expect("crossing at C2");
    assert_eq!(overlap.kind, SpillBlockerKind::Overlap);
    assert_eq!(overlap.blockers, [crossing]);
    let spill = Error("#SPILL!".into());
    assert_eq!(book.effective_value(0, horizontal), Some(&spill));
    assert_eq!(book.effective_value(0, a1("F1")), Some(&spill));
    assert_eq!(book.effective_value(0, a1("B2")), None);
    assert_eq!(book.effective_value(0, a1("D2")), None);
    assert_eq!(book.spill_anchor_of(0, crossing), Some(vertical));
    assert_eq!(book.spilled_value(0, crossing), Some(&Number(20.0)));

    // A2 has no formula reference to C1. Releasing C2 must still wake A2.
    book.clear_cell(0, vertical)?;
    book.recalculate_incremental()?;
    assert_eq!(book.spill_diagnostic(0, horizontal), None);
    assert_eq!(book.effective_value(0, a1("C3")), None);
    assert_eq!(book.spill_anchor_of(0, crossing), Some(horizontal));
    assert_eq!(book.spilled_value(0, crossing), Some(&Number(3.0)));
    assert_eq!(book.spilled_value(0, a1("D2")), Some(&Number(4.0)));
    assert_eq!(book.effective_value(0, a1("F1")), Some(&Number(10.0)));
    assert_eq!(book.effective_value(0, a1("F2")), Some(&Number(4.0)));
    Ok(())
}
