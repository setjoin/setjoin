//! X05 clean workbooks, spill waves and untrusted XLSX results.
mod support;

use setjoin_spreadsheet::{
    pivot::{PivotDefinition, PivotSource},
    CellValue, Error, Result, SpillBlockerKind, TotalsRowFunction, Workbook,
};
use support::{a1, replace_part_text, xlsx_entries};

fn number(book: &Workbook, addr: &str) -> f64 {
    match book.effective_value(0, a1(addr)) {
        Some(CellValue::Number(n)) if n.is_finite() => *n,
        other => panic!("expected a finite number at {addr}, got {other:?}"),
    }
}

fn assert_error(book: &Workbook, addr: &str, error: &str) {
    assert_eq!(
        book.effective_value(0, a1(addr)),
        Some(&CellValue::Error(error.into())),
        "{addr}"
    );
}

fn formulas(cells: &[(&str, &str)]) -> Result<Workbook> {
    let mut book = Workbook::with_sheet_name("Data")?;
    for &(addr, formula) in cells {
        book.set_formula(0, a1(addr), formula)?;
    }
    Ok(book)
}

#[test]
fn unseeded_draws_respect_bounds_on_full_and_incremental_runs() -> Result<()> {
    let mut book = formulas(&[
        ("A1", "rAnD()"),
        ("B1", "RANDARRAY()"),
        ("C1", "RANDBETWEEN(-3.9,2.8)"),
        ("D1", "RANDBETWEEN(-2.1,-1.2)"),
        ("E1", "RANDBETWEEN(4,4)"),
        ("F1", "RANDARRAY(,2,-3.5,-3.5,)"),
        ("H1", "RANDARRAY(2,1,1,1.0000000000000002)"),
        ("I1", "RANDARRAY(2,2,-1e308,1e308,FALSE)"),
        ("K1", "RANDARRAY(4,5,-2,3,TRUE)"),
        ("P1", "RANDARRAY(,,, ,TRUE)"),
    ])?;
    book.recalculate()?;
    for _ in 0..8 {
        for addr in ["A1", "B1"] {
            assert!((0.0..1.0).contains(&number(&book, addr)));
            assert!(book.spill_range(0, a1(addr)).is_none());
        }
        let between = number(&book, "C1");
        assert!(between.fract() == 0.0 && (-3.0..=2.0).contains(&between));
        assert_eq!(number(&book, "D1"), -2.0);
        assert_eq!(number(&book, "E1"), 4.0);
        for addr in ["F1", "G1"] {
            assert_eq!(number(&book, addr), -3.5);
        }
        for addr in ["H1", "H2"] {
            assert_eq!(number(&book, addr), 1.0);
        }
        for addr in ["I1", "J1", "I2", "J2"] {
            assert!((-1e308..1e308).contains(&number(&book, addr)));
        }
        let range = book.spill_range(0, a1("K1")).expect("integer spill");
        assert_eq!((range.rows, range.cols), (4, 5));
        for row in 1..=4 {
            for col in 'K'..='O' {
                let n = number(&book, &format!("{col}{row}"));
                assert!(n.fract() == 0.0 && (-2.0..=3.0).contains(&n));
            }
        }
        assert!(matches!(number(&book, "P1"), 0.0 | 1.0));
        assert_eq!(book.recalculate_incremental()?.recalculated, 10);
    }
    Ok(())
}

#[test]
fn sequence_is_row_major_composable_and_nonvolatile() -> Result<()> {
    let mut book = formulas(&[
        ("A1", "SEQUENCE(3)"),
        ("B1", "_xlfn.SEQUENCE(2,3,5,-2)"),
        ("F1", "SEQUENCE(2,,42,0)"),
        ("G1", "SEQUENCE(3,,,0.1)"),
        ("H1", "SUM(B1#)"),
        ("I1", "SEQUENCE(1,2)*3"),
        ("K1", "SEQUENCE(\"2\",,L1,)"),
        ("XFD1", "SUM(SEQUENCE(1,3))"),
    ])?;
    book.recalculate()?;
    for (addr, expected) in [
        ("A1", 1.),
        ("A2", 2.),
        ("A3", 3.),
        ("B1", 5.),
        ("C1", 3.),
        ("D1", 1.),
        ("B2", -1.),
        ("C2", -3.),
        ("D2", -5.),
        ("F1", 42.),
        ("F2", 42.),
        ("H1", 0.),
        ("I1", 3.),
        ("J1", 6.),
        ("K1", 0.),
        ("K2", 1.),
        ("XFD1", 6.),
    ] {
        assert_eq!(number(&book, addr), expected, "{addr}");
    }
    assert!((number(&book, "G3") - 1.2).abs() <= 1e-12);
    assert_eq!(book.recalculate_incremental()?.recalculated, 0);
    book.set_cell_value(0, a1("L1"), CellValue::Number(9.0))?;
    assert_eq!(book.recalculate_incremental()?.recalculated, 1);
    assert_eq!(number(&book, "K2"), 10.);
    Ok(())
}

#[test]
fn arity_dimensions_domains_and_error_order() -> Result<()> {
    let mut book = Workbook::new();
    for (expr, error) in [
        ("RAND(1)", "#VALUE!"),
        ("RANDBETWEEN(1)", "#VALUE!"),
        ("RANDBETWEEN(,3)", "#VALUE!"),
        ("RANDBETWEEN(3,2)", "#NUM!"),
        ("RANDBETWEEN(1.1,1.9)", "#NUM!"),
        ("RANDBETWEEN(0,1e20)", "#NUM!"),
        ("RANDBETWEEN(1e308*2,3)", "#NUM!"),
        ("RANDBETWEEN(#N/A,1/0)", "#N/A"),
        ("RANDARRAY(0)", "#VALUE!"),
        ("RANDARRAY(1,2.5)", "#VALUE!"),
        ("RANDARRAY(1,1,3,2)", "#NUM!"),
        ("RANDARRAY(1,1,0.1,1,TRUE)", "#NUM!"),
        ("RANDARRAY(1,1,0,2.1,TRUE)", "#NUM!"),
        ("RANDARRAY(1,1,0,1,\"foo\")", "#VALUE!"),
        ("RANDARRAY(1,1,0,1,1,2)", "#VALUE!"),
        ("RANDARRAY(1,1,0,1,#REF!)", "#REF!"),
        ("SEQUENCE()", "#VALUE!"),
        ("SEQUENCE(,2)", "#VALUE!"),
        ("SEQUENCE(2,-1)", "#VALUE!"),
        ("SEQUENCE(2.5)", "#VALUE!"),
        ("SEQUENCE(2,2,1,2,3)", "#VALUE!"),
        ("SEQUENCE(1e100)", "#NUM!"),
        ("SEQUENCE(2,2,1e308,1e308)", "#NUM!"),
        ("SEQUENCE(2,,1,1/0)", "#DIV/0!"),
    ] {
        book.set_formula(0, a1("A1"), expr)?;
        assert_eq!(
            book.evaluate_cell(0, a1("A1"))?,
            CellValue::Error(error.into()),
            "{expr}"
        );
    }
    Ok(())
}

#[test]
fn seeded_no_edit_runs_follow_volatile_names_scopes_and_spill_consumers() -> Result<()> {
    let mut book = formulas(&[
        ("A1", "RAND()"),
        ("B1", "A1*2"),
        ("C1", "B1+1"),
        ("D1", "_xlfn.RANDARRAY(2,2)"),
        ("F1", "SUM(D1#)"),
        ("G1", "E2"),
        ("H1", "AliasDraw"),
        ("I1", "AliasDraw+1"),
        ("J1", "RaNdBeTwEeN(0,1000000)"),
        ("K1", "SEQUENCE(2)"),
        ("L1", "LEN(\"RAND()\")"),
        ("M1", "RAND()-RAND()"),
    ])?;
    book.add_sheet("Other")?;
    book.set_defined_name("Draw", "RAND()")?;
    book.set_defined_name("AliasDraw", "Draw")?;
    book.set_scoped_defined_name("Draw", "42", Some(1))?;
    book.set_formula(1, a1("A1"), "AliasDraw")?;
    book.set_formula(1, a1("B1"), "Data!C1")?;
    book.set_random_seed(456);
    book.recalculate()?;
    let first = ["A1", "D1", "E2", "H1", "I1", "J1"].map(|addr| number(&book, addr));
    assert_ne!(number(&book, "M1"), 0.);
    let mut full = book.clone();
    full.recalculate()?;
    let report = book.recalculate_incremental()?;
    assert_eq!(
        (report.total_formulas, report.dirty, report.recalculated),
        (14, 11, 11)
    );
    for (addr, old) in ["A1", "D1", "E2", "H1", "I1", "J1"].into_iter().zip(first) {
        assert_ne!(number(&book, addr), old, "{addr}");
        assert_eq!(number(&book, addr), number(&full, addr));
    }
    assert_eq!(number(&book, "C1"), 2. * number(&book, "A1") + 1.);
    assert_eq!(
        book.effective_value(1, a1("A1")),
        Some(&CellValue::Number(42.))
    );
    assert_eq!(
        book.effective_value(1, a1("B1")),
        book.effective_value(0, a1("C1"))
    );
    assert_eq!(number(&book, "G1"), number(&book, "E2"));
    let sum = ["D1", "E1", "D2", "E2"]
        .map(|addr| number(&book, addr))
        .iter()
        .sum::<f64>();
    assert!((number(&book, "F1") - sum).abs() <= 1e-12);
    book.set_random_seed(456);
    book.recalculate_incremental()?;
    assert_eq!(
        ["A1", "D1", "E2", "H1", "I1", "J1"].map(|addr| number(&book, addr)),
        first
    );
    Ok(())
}

#[test]
fn random_height_is_stable_across_spill_retries_and_shrinks_cleanly() -> Result<()> {
    let mut control = formulas(&[("A1", "RANDARRAY(RANDBETWEEN(2,5),1,0,1,TRUE)")])?;
    control.set_random_seed(91);
    let mut book = control.clone();
    // A direct follower reference forces a second wave of spill discovery.
    book.set_formula(0, a1("B1"), "A2")?;
    book.set_formula(0, a1("C1"), "A5+1")?;
    let mut seen_rows = std::collections::BTreeSet::new();
    let mut seen_values = std::collections::BTreeSet::new();
    for _ in 0..32 {
        control.recalculate()?;
        book.recalculate_incremental()?;
        let range = book.spill_range(0, a1("A1")).expect("random height");
        assert_eq!(Some(range), control.spill_range(0, a1("A1")));
        seen_rows.insert(range.rows);
        for row in 1..=5 {
            let addr = format!("A{row}");
            if row <= range.rows {
                let draw = number(&book, &addr);
                assert_eq!(draw, number(&control, &addr));
                assert!(matches!(draw, 0.0 | 1.0));
                seen_values.insert(draw as u8);
            } else {
                assert!(book.effective_value(0, a1(&addr)).is_none());
            }
        }
        assert_eq!(number(&book, "B1"), number(&book, "A2"));
        let last = if range.rows == 5 {
            number(&book, "A5")
        } else {
            0.0
        };
        assert_eq!(number(&book, "C1"), last + 1.0);
    }
    assert_eq!(seen_rows, [2, 3, 4, 5].into());
    assert_eq!(seen_values, [0, 1].into());
    Ok(())
}

#[test]
fn spill_blockers_survive_save_and_clear_without_stale_ghosts() -> Result<()> {
    for expr in ["SEQUENCE(2,2,7,0)", "RANDARRAY(2,2,7,7,TRUE)"] {
        let mut book = formulas(&[("A1", expr), ("C1", "SUM(A1#)"), ("D1", "B2+1")])?;
        book.recalculate()?;
        assert_eq!(number(&book, "D1"), 8.);
        book.set_cell_value(0, a1("B2"), CellValue::Number(123.))?;
        book.recalculate_incremental()?;
        assert_error(&book, "A1", "#SPILL!");
        assert_error(&book, "C1", "#SPILL!");
        assert!(book.spilled_value(0, a1("A2")).is_none());
        let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
        reopened.recalculate_incremental()?;
        assert_eq!(
            reopened
                .spill_diagnostic(0, a1("A1"))
                .expect("blocked")
                .kind,
            SpillBlockerKind::Occupied
        );
        assert_eq!(number(&reopened, "B2"), 123.);
        reopened.clear_cell(0, a1("B2"))?;
        reopened.recalculate_incremental()?;
        assert!(reopened.spill_diagnostic(0, a1("A1")).is_none());
        assert_eq!(number(&reopened, "C1"), 28.);
        assert_eq!(number(&reopened, "D1"), 8.);
    }
    Ok(())
}

#[test]
fn boundary_diagnostics_and_atomic_resource_limits() -> Result<()> {
    let mut book = formulas(&[
        ("XFD1", "RANDARRAY(1,2)"),
        ("A2", "SEQUENCE(1048576)"),
        ("A1", "RAND()"),
    ])?;
    book.set_random_seed(17);
    book.recalculate()?;
    for addr in ["XFD1", "A2"] {
        assert_error(&book, addr, "#SPILL!");
        assert_eq!(
            book.spill_diagnostic(0, a1(addr)).expect("edge").kind,
            SpillBlockerKind::Boundary
        );
    }
    let first = number(&book, "A1");
    let mut control = book.clone();
    control.recalculate()?;
    for expr in ["IFERROR(SEQUENCE(65537),1)", "RANDARRAY(257,256)"] {
        book.set_formula(0, a1("B1"), expr)?;
        assert!(matches!(
            book.recalculate_incremental(),
            Err(Error::LimitExceeded(_))
        ));
        assert_eq!(number(&book, "A1"), first);
    }
    book.set_formula(0, a1("B1"), "SUM(SEQUENCE(256,256,,0))")?;
    book.recalculate_incremental()?;
    assert_eq!(number(&book, "A1"), number(&control, "A1"));
    assert_eq!(number(&book, "B1"), 65536.);
    Ok(())
}

#[test]
fn volatile_spill_changes_invalidate_only_affected_pivot_sources() -> Result<()> {
    let mut book = formulas(&[("A2", "RANDARRAY(1,2)"), ("C2", "SEQUENCE(1)")])?;
    book.set_random_seed(5);
    book.add_sheet("Report")?;
    for (name, start, end, anchor) in [("Fixed", "C1", "C2", "A1"), ("Live", "B1", "B2", "E1")] {
        book.set_cell_value(0, a1(start), CellValue::Text("Amount".into()))?;
        let source = PivotSource::Range {
            sheet: "Data".into(),
            start: a1(start),
            end: a1(end),
        };
        let mut definition = PivotDefinition::new(name, source, "Report", a1(anchor));
        definition
            .values
            .push(("Amount".into(), TotalsRowFunction::Sum));
        book.add_pivot(definition)?;
    }
    book.refresh_pivot("Fixed")?;
    book.refresh_pivot("Live")?;
    book.to_bytes()?;
    book.recalculate_incremental()?;
    assert!(book.pivot("Live").expect("volatile source").stale());
    assert!(!book.pivot("Fixed").expect("fixed source").stale());
    assert!(matches!(book.to_bytes(), Err(Error::Conflict(_))));
    Ok(())
}

#[test]
fn volatile_spill_growing_into_pivot_display_blocks_save_until_refresh() -> Result<()> {
    let mut book = Workbook::with_sheet_name("Data")?;
    book.set_cell_value(0, a1("A1"), CellValue::Text("Amount".into()))?;
    book.set_cell_value(0, a1("A2"), CellValue::Number(42.0))?;
    let report = book.add_sheet("Report")?;
    book.set_formula(report, a1("A1"), "RANDARRAY(RANDBETWEEN(1,5),1)")?;
    book.set_random_seed(0); // Report!A1 spills to A2, then A5, then A2.
    let source = PivotSource::Range {
        sheet: "Data".into(),
        start: a1("A1"),
        end: a1("A2"),
    };
    let mut definition = PivotDefinition::new("Summary", source, "Report", a1("A4"));
    definition
        .values
        .push(("Amount".into(), TotalsRowFunction::Sum));
    book.add_pivot(definition)?;
    book.refresh_pivot("Summary")?;
    let pivot = book.pivot("Summary").expect("summary");
    assert!(!pivot.stale());
    assert_eq!(pivot.current().expect("current display").end, a1("B5"));
    assert_eq!(
        book.spill_range(report, a1("A1")).expect("short spill").end,
        a1("A2")
    );
    book.to_bytes()?;

    book.recalculate_incremental()?;
    assert_eq!(
        book.spill_range(report, a1("A1")).expect("grown spill").end,
        a1("A5")
    );
    assert!(book.pivot("Summary").expect("summary").stale());
    assert!(matches!(book.to_bytes(), Err(Error::Conflict(_))));

    book.refresh_pivot("Summary")?;
    let saved = Workbook::from_bytes(&book.to_bytes()?)?;
    let display = saved
        .pivot("Summary")
        .expect("saved summary")
        .imported_display();
    assert_eq!(
        display.get(&a1("A5")),
        Some(&CellValue::Text("Grand Total".into()))
    );
    assert_eq!(display.get(&a1("B5")), Some(&CellValue::Number(42.0)));
    Ok(())
}

#[test]
fn clean_and_forged_xlsx_caches_rebuild_all_four_functions() -> Result<()> {
    let mut book = formulas(&[
        ("A1", "RAND()"),
        ("B1", "RANDBETWEEN(3,8)"),
        ("C1", "_xlfn.RANDARRAY(2,2)"),
        ("E1", "_xlfn.SEQUENCE(2,2,10,-1)"),
        ("G1", "A1+B1+SUM(C1#)+SUM(E1#)"),
    ])?;
    book.set_random_seed(123);
    book.recalculate()?;
    let bytes = book.to_bytes()?;
    let part = "xl/worksheets/sheet1.xml";
    let poisoned = replace_part_text(&bytes, part, |xml| {
        assert!(xml.contains(r#"ref="C1:D2""#));
        assert!(xml.contains(r#"ref="E1:F2""#));
        let mut xml = xml.to_owned();
        for addr in ["A1", "B1", "C1", "E1", "G1"] {
            let value = number(&book, addr);
            xml = xml.replace(&format!("<v>{value}</v>"), "<v>999999</v>");
        }
        assert_eq!(xml.matches("<v>999999</v>").count(), 5);
        xml.replace(
            "</sheetData>",
            r#"<row r="2"><c r="D2"><v>999999</v></c><c r="F2"><v>999999</v></c></row></sheetData>"#,
        )
    });
    for input in [&bytes, &poisoned] {
        let mut reopened = Workbook::from_bytes(input)?;
        if input == &poisoned {
            assert_eq!(number(&reopened, "G1"), 999999.);
        }
        reopened.set_random_seed(123);
        assert_eq!(
            reopened.evaluate_cell(0, a1("G1"))?,
            CellValue::Number(number(&book, "G1"))
        );
        assert_eq!(reopened.recalculate_incremental()?.recalculated, 5);
        for addr in [
            "A1", "B1", "C1", "D1", "C2", "D2", "E1", "F1", "E2", "F2", "G1",
        ] {
            assert_eq!(number(&book, addr), number(&reopened, addr), "{addr}");
        }
        let repaired = reopened.to_bytes()?;
        let parts = xlsx_entries(&repaired);
        let xml = std::str::from_utf8(&parts[part]).expect("worksheet");
        assert!(!xml.contains("<v>999999</v>"));
        assert_eq!(reopened.recalculate_incremental()?.recalculated, 4);
    }
    Ok(())
}
