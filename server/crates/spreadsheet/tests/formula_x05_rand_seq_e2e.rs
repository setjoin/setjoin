//! X05 (#1135) seeded worksheet replay and generator boundaries.

mod support;

use setjoin_spreadsheet::{CellValue, Result, SpillBlockerKind, Workbook};
use support::a1;

const TWO_POW_53: f64 = 9_007_199_254_740_992.0;

fn number(book: &Workbook, addr: &str) -> f64 {
    match book.effective_value(0, a1(addr)) {
        Some(CellValue::Number(value)) => *value,
        other => panic!("expected a number at {addr}, got {other:?}"),
    }
}

#[test]
fn seeded_draws_wrap_and_replay_through_a_dependent_spill() -> Result<()> {
    let mut book = Workbook::new();
    for (addr, formula) in [
        ("A1", "RAND()"),
        ("B1", "RANDBETWEEN(-2.9,-0.1)"),
        ("C1", "SEQUENCE(2,2,B1,-0.5)"),
        ("E1", "SUM(C1#)"),
        ("F1", "SEQUENCE(2)"),
    ] {
        book.set_formula(0, a1(addr), formula)?;
    }
    book.set_random_seed(u64::MAX);

    // First 53 bits of the A1 draw and the inclusive B1 draw for seeds MAX, 0, 1.
    let draws = [
        (361_665_130_116_531.0, -1.0),
        (7_956_156_453_446_585.0, -2.0),
        (2_304_809_010_949_868.0, -1.0),
    ];
    for (run, (bits, start)) in draws.into_iter().enumerate() {
        let expected = bits / TWO_POW_53;
        // Previewing a volatile formula must leave the next committed draw intact.
        assert_eq!(
            book.evaluate_cell(0, a1("A1"))?,
            CellValue::Number(expected)
        );
        if run == 0 {
            assert_eq!(book.recalculate()?.recalculated, 5);
        } else {
            assert_eq!(book.recalculate_incremental()?.recalculated, 4);
        }
        let draw = number(&book, "A1");
        assert!((0.0..1.0).contains(&draw));
        assert_eq!(draw, expected);
        assert_eq!(number(&book, "B1"), start);
        assert_eq!(
            ["C1", "D1", "C2", "D2"].map(|addr| number(&book, addr)),
            [start, start - 0.5, start - 1.0, start - 1.5]
        );
        assert_eq!(number(&book, "E1"), 4.0 * start - 3.0);
        assert_eq!(number(&book, "F2"), 2.0);
    }

    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    assert_eq!(number(&reopened, "B1"), -1.0);
    reopened.set_random_seed(0);
    reopened.recalculate()?;
    assert_eq!(number(&reopened, "A1"), draws[1].0 / TWO_POW_53);
    assert_eq!(number(&reopened, "B1"), -2.0);
    assert_eq!(number(&reopened, "D2"), -3.5);
    assert_eq!(number(&reopened, "E1"), -11.0);
    Ok(())
}

#[test]
fn randbetween_accepts_exact_integer_limits_and_rejects_the_next_values() -> Result<()> {
    let mut book = Workbook::new();
    book.set_random_seed(17);
    book.set_formula(0, a1("C1"), "RANDBETWEEN(A1,B1)")?;
    let limit = TWO_POW_53;
    // Beyond 2^53 the next representable integer is two units away.
    for (low, high, expected) in [
        (-limit, -limit, CellValue::Number(-limit)),
        (-limit - 2.0, -limit, CellValue::Error("#NUM!".into())),
        (limit, limit, CellValue::Number(limit)),
        (limit, limit + 2.0, CellValue::Error("#NUM!".into())),
        (2.0, 1.0, CellValue::Error("#NUM!".into())),
        (-1.9, -1.1, CellValue::Error("#NUM!".into())),
        (-1.9, -0.1, CellValue::Number(-1.0)),
    ] {
        book.set_cell_value(0, a1("A1"), CellValue::Number(low))?;
        book.set_cell_value(0, a1("B1"), CellValue::Number(high))?;
        book.recalculate_incremental()?;
        assert_eq!(
            book.effective_value(0, a1("C1")),
            Some(&expected),
            "interval [{low}, {high}]"
        );
    }
    Ok(())
}

#[test]
fn sequence_clears_the_previous_spill_on_numeric_or_dimension_errors() -> Result<()> {
    let mut book = Workbook::new();
    book.set_formula(0, a1("B1"), "SEQUENCE(A1,1,0,1e308)")?;
    book.set_cell_value(0, a1("A1"), CellValue::Number(2.0))?;
    book.recalculate()?;
    assert_eq!(number(&book, "B2"), 1e308);

    // Only the third element overflows. Even the finite prefix must disappear.
    for (rows, error) in [
        (3.0, "#NUM!"),
        (0.0, "#VALUE!"),
        (1.5, "#VALUE!"),
        (4_294_967_296.0, "#NUM!"),
    ] {
        book.set_cell_value(0, a1("A1"), CellValue::Number(rows))?;
        book.recalculate_incremental()?;
        assert_eq!(
            book.effective_value(0, a1("B1")),
            Some(&CellValue::Error(error.into())),
            "rows = {rows}"
        );
        assert!(book.spill_range(0, a1("B1")).is_none());
        assert!(book.effective_value(0, a1("B2")).is_none());
        assert!(book.effective_value(0, a1("B3")).is_none());
    }
    book.set_cell_value(0, a1("A1"), CellValue::Number(1.0))?;
    book.recalculate_incremental()?;
    assert_eq!(number(&book, "B1"), 0.0);
    assert!(book.spill_range(0, a1("B1")).is_none());
    Ok(())
}

#[test]
fn sequence_fits_the_grid_corner_and_recovers_after_crossing_either_edge() -> Result<()> {
    let mut book = Workbook::new();
    let anchor = a1("XFC1048575");
    book.set_formula(0, anchor, "SEQUENCE(A1,B1,10,-2)")?;
    for (rows, cols) in [(2_u32, 2_u32), (3, 2), (2, 3), (2, 2)] {
        book.set_cell_value(0, a1("A1"), CellValue::Number(f64::from(rows)))?;
        book.set_cell_value(0, a1("B1"), CellValue::Number(f64::from(cols)))?;
        book.recalculate_incremental()?;
        if (rows, cols) == (2, 2) {
            assert!(book.spill_diagnostic(0, anchor).is_none());
            let range = book.spill_range(0, anchor).expect("exact fit");
            assert_eq!(range.end, a1("XFD1048576"));
            assert_eq!(
                ["XFC1048575", "XFD1048575", "XFC1048576", "XFD1048576"]
                    .map(|addr| number(&book, addr)),
                [10.0, 8.0, 6.0, 4.0]
            );
        } else {
            assert_eq!(
                book.effective_value(0, anchor),
                Some(&CellValue::Error("#SPILL!".into()))
            );
            let diagnostic = book.spill_diagnostic(0, anchor).expect("sheet edge");
            assert_eq!(diagnostic.kind, SpillBlockerKind::Boundary);
            assert_eq!(
                (diagnostic.target_rows, diagnostic.target_cols),
                (rows, cols)
            );
            assert!(book.spill_range(0, anchor).is_none());
            for addr in ["XFD1048575", "XFC1048576", "XFD1048576"] {
                assert!(book.effective_value(0, a1(addr)).is_none(), "{addr}");
            }
        }
    }
    assert_eq!(book.recalculate_incremental()?.recalculated, 0);
    Ok(())
}
