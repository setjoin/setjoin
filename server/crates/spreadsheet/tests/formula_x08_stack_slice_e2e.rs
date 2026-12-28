//! X08 (#1137) array bounds through workbook recalculation and XLSX persistence.

mod support;

use setjoin_spreadsheet::{CellAddr, CellValue, Error, Result, SpillBlockerKind, Workbook};
use support::a1;
use CellValue::Number as N;

fn err(code: &str) -> CellValue {
    CellValue::Error(code.into())
}

fn assert_spill<const R: usize, const C: usize>(
    book: &Workbook,
    anchor: CellAddr,
    expected: [[CellValue; C]; R],
) {
    let spill = book.spill_range(0, anchor).expect("multi-cell result");
    assert_eq!((spill.rows, spill.cols), (R as u32, C as u32));
    for (r, row) in expected.iter().enumerate() {
        for (c, value) in row.iter().enumerate() {
            let addr = CellAddr::new(anchor.row() + r as u32, anchor.column() + c as u32).unwrap();
            assert_eq!(book.effective_value(0, addr), Some(value), "{addr:?}");
        }
    }
}

#[test]
fn signed_slices_clamp_take_and_preserve_omitted_axes() -> Result<()> {
    let mut book = Workbook::new();
    book.set_formula(0, a1("A1"), "VSTACK({1,2,3},{4,5,6},{7,8,9})")?;
    book.set_formula(0, a1("E1"), "TAKE(A1#,-2,4)")?;
    book.set_formula(0, a1("E4"), "TAKE(A1#,-4,-2)")?;
    book.set_formula(0, a1("I1"), "DROP(A1#,-1,1)")?;
    book.set_formula(0, a1("I4"), "DROP(A1#,,-2)")?;
    book.set_formula(0, a1("K1"), "TAKE(DROP(A1#,1),,-1)")?;
    book.set_formula(0, a1("K4"), "DROP(A1#,2,-2)+10")?;
    book.recalculate()?;

    assert_spill(
        &book,
        a1("E1"),
        [[N(4.), N(5.), N(6.)], [N(7.), N(8.), N(9.)]],
    );
    assert_spill(
        &book,
        a1("E4"),
        [[N(2.), N(3.)], [N(5.), N(6.)], [N(8.), N(9.)]],
    );
    assert_spill(&book, a1("I1"), [[N(2.), N(3.)], [N(5.), N(6.)]]);
    assert_spill(&book, a1("I4"), [[N(1.)], [N(4.)], [N(7.)]]);
    assert_spill(&book, a1("K1"), [[N(6.)], [N(9.)]]);
    assert_eq!(book.effective_value(0, a1("K4")), Some(&N(17.)));
    assert!(book.spill_range(0, a1("K4")).is_none());
    Ok(())
}

#[test]
fn invalid_counts_and_empty_slices_return_distinct_scalar_errors() -> Result<()> {
    for (formula, code) in [
        ("TAKE({1,2;3,4},0,1)", "#VALUE!"),
        ("DROP({1,2;3,4},1,0)", "#VALUE!"),
        ("TAKE({1,2},,)", "#VALUE!"),
        ("DROP({1,2},,-0.5)", "#VALUE!"),
        ("TAKE({1;2},#REF!)", "#REF!"),
        ("DROP({1,2;3,4},-2,1)", "#CALC!"),
        ("DROP({1,2;3,4},1,3)", "#CALC!"),
        ("WRAPROWS({1;2},0)", "#NUM!"),
        ("WRAPROWS({1,2},-1)", "#NUM!"),
        ("WRAPROWS({1,2},1.5)", "#VALUE!"),
        ("WRAPROWS({1,2;3,4},2)", "#VALUE!"),
        ("WRAPROWS({1,2},#DIV/0!)", "#DIV/0!"),
    ] {
        let mut book = Workbook::new();
        book.set_formula(0, a1("A1"), formula)?;
        book.recalculate()?;
        assert_eq!(
            book.effective_value(0, a1("A1")),
            Some(&err(code)),
            "{formula}"
        );
        assert!(book.spill_ranges(0).is_empty(), "{formula}");
    }
    Ok(())
}

#[test]
fn ragged_stacks_pad_each_block_without_shifting_later_inputs() -> Result<()> {
    let mut book = Workbook::new();
    let formula = "HSTACK(9,VSTACK({1,2},3,{4,5,6}),WRAPROWS({7,8,9},2))";
    book.set_formula(0, a1("A1"), formula)?;
    book.recalculate()?;
    let na = || err("#N/A");
    assert_spill(
        &book,
        a1("A1"),
        [
            [N(9.), N(1.), N(2.), na(), N(7.), N(8.)],
            [na(), N(3.), na(), na(), N(9.), na()],
            [na(), N(4.), N(5.), N(6.), na(), na()],
        ],
    );
    Ok(())
}

#[test]
fn wrap_width_edit_replaces_old_followers_and_updates_dependents_after_reopen() -> Result<()> {
    let mut book = Workbook::new();
    for row in 1..=5 {
        book.set_cell_value(0, CellAddr::new(row, 1)?, N(f64::from(row)))?;
    }
    book.set_cell_value(0, a1("B1"), N(3.))?;
    let formula = "WRAPROWS(VSTACK(DROP(A1:A5,2),TAKE(A1:A5,2)),B1,-1)";
    book.set_formula(0, a1("D1"), formula)?;
    book.set_formula(0, a1("H1"), "F1+10")?;
    book.recalculate()?;
    assert_spill(
        &book,
        a1("D1"),
        [[N(3.), N(4.), N(5.)], [N(1.), N(2.), N(-1.)]],
    );
    assert_eq!(book.effective_value(0, a1("H1")), Some(&N(15.)));

    let mut book = Workbook::from_bytes(&book.to_bytes()?)?;
    book.recalculate()?;
    assert_eq!(book.spilled_value(0, a1("F1")), Some(&N(5.)));
    book.set_cell_value(0, a1("B1"), N(2.))?;
    book.recalculate_incremental()?;
    assert_spill(
        &book,
        a1("D1"),
        [[N(3.), N(4.)], [N(5.), N(1.)], [N(2.), N(-1.)]],
    );
    for old in ["F1", "F2"] {
        assert_eq!(book.spilled_value(0, a1(old)), None);
        assert_eq!(book.spill_anchor_of(0, a1(old)), None);
    }
    assert_eq!(book.effective_value(0, a1("H1")), Some(&N(10.)));
    Ok(())
}

#[test]
fn only_the_final_rectangle_must_fit_the_bottom_right_corner() -> Result<()> {
    let mut book = Workbook::new();
    let anchor = a1("XFC1048575");
    for (formula, shape) in [
        ("HSTACK({1;2},{3;4},{5;6})", (2, 3)),
        ("VSTACK({1,2},{3,4},{5,6})", (3, 2)),
    ] {
        book.set_formula(0, anchor, formula)?;
        book.recalculate()?;
        assert_eq!(book.effective_value(0, anchor), Some(&err("#SPILL!")));
        let diag = book.spill_diagnostic(0, anchor).expect("grid overflow");
        assert_eq!(diag.kind, SpillBlockerKind::Boundary);
        assert_eq!((diag.target_rows, diag.target_cols), shape);
        assert!(book.spill_ranges(0).is_empty());
    }
    book.set_formula(0, anchor, "TAKE(VSTACK({1,2},{3,4},{5,6}),-2)")?;
    book.recalculate_incremental()?;
    assert!(book.spill_diagnostic(0, anchor).is_none());
    assert_spill(&book, anchor, [[N(3.), N(4.)], [N(5.), N(6.)]]);
    Ok(())
}

#[test]
fn dense_limit_counts_padding_even_when_only_one_cell_is_selected() -> Result<()> {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A65536"), N(42.))?;
    book.set_formula(0, a1("D1"), "TAKE(WRAPROWS(A1:A65536,256),-1,-1)")?;
    book.recalculate()?;
    assert_eq!(book.effective_value(0, a1("D1")), Some(&N(42.)));

    // Dirty D1 so a partial recalculation would expose 43 before D2 succeeds.
    book.set_cell_value(0, a1("A65536"), N(43.))?;
    // 256 x 256 fits exactly. Width 257 needs a padded 256th row.
    for expression in [
        "WRAPROWS(A1:A65536,257)",
        "HSTACK(A1:A32769,1)",
        "VSTACK(A1:B32768,1)",
        "TAKE(A1:A65537,65537)",
        "DROP(A1:A65538,1)",
    ] {
        let formula = format!("IFERROR(TAKE({expression},-1,-1),99)");
        book.set_formula(0, a1("D2"), &formula)?;
        assert!(
            matches!(book.recalculate_incremental(), Err(Error::LimitExceeded(_))),
            "{formula}"
        );
        assert_eq!(book.effective_value(0, a1("D1")), Some(&N(42.)));
        assert_eq!(book.effective_value(0, a1("D2")), None);
    }

    book.set_formula(0, a1("D2"), "TAKE(DROP(A1:A65538,2),-3)")?;
    book.recalculate_incremental()?;
    assert_eq!(book.effective_value(0, a1("D1")), Some(&N(43.)));
    assert_spill(&book, a1("D2"), [[N(43.)], [N(0.)], [N(0.)]]);
    Ok(())
}
