//! C01 (#994) multi-sheet edits across XLSX save and reopen boundaries.
mod support;

use setjoin_spreadsheet::{
    CellValue::{Number, Text},
    Error, Result, Workbook,
};
use support::a1;

fn planning_book() -> Result<Workbook> {
    let mut book = Workbook::with_sheet_name("Plan")?;
    let summary = book.add_sheet("Summary")?;
    book.set_active_sheet(summary)?;
    let rates = book.insert_sheet(0, "Rates")?;
    assert_eq!(book.active_sheet_index(), 2);

    let plan = book.sheet_index("Plan").expect("original plan");
    book.set_cell_value(rates, a1("B2"), Number(5.0))?;
    book.set_cell_value(plan, a1("A1"), Text("Parts & labor".into()))?;
    book.set_cell_value(plan, a1("A2"), Number(1.0))?;
    book.set_cell_value(plan, a1("B2"), Number(4.0))?;
    book.set_number_format(plan, a1("B2"), "0.00")?;
    book.set_formula(plan, a1("C2"), "=Plan!$B2*Rates!$B$2+A2")?;
    book.set_formula(plan, a1("D2"), "=B2*Rates!$B$2")?;
    book.set_formula(book.active_sheet_index(), a1("A1"), "=Plan!C2")?;
    book.set_defined_name("BaseCost", "Plan!$C$2")?;
    book.recalculate()?;

    let copy = book.copy_sheet(plan, Some("May's Plan"))?;
    assert_eq!(copy, 2);
    assert_eq!(book.active_sheet_index(), 3);
    book.move_sheet(rates, 3)?;
    Ok(book)
}

fn assert_formula(book: &Workbook, sheet: usize, addr: &str, formula: &str, cached: Option<f64>) {
    let cell = book.cell(sheet, a1(addr)).expect("formula cell");
    assert_eq!(cell.formula.as_deref(), Some(formula), "{sheet}!{addr}");
    assert_eq!(cell.cached, cached.map(Number), "{sheet}!{addr}");
}

#[test]
fn copy_and_move_preserve_identity_and_clear_only_rewritten_caches() -> Result<()> {
    let book = Workbook::from_bytes(&planning_book()?.to_bytes()?)?;
    let sheets: Vec<_> = book
        .sheets()
        .iter()
        .map(|s| (s.name(), s.sheet_id()))
        .collect();
    assert_eq!(
        sheets,
        [("Plan", 1), ("May's Plan", 4), ("Summary", 2), ("Rates", 3)]
    );
    assert_eq!(book.active_sheet_index(), 2);
    assert_eq!(book.defined_name("BaseCost")?.as_deref(), Some("Plan!$C$2"));
    assert_formula(&book, 0, "C2", "Plan!$B2*Rates!$B$2+A2", Some(21.0));
    assert_formula(&book, 1, "C2", "'May''s Plan'!$B2*Rates!$B$2+A2", None);
    assert_formula(&book, 1, "D2", "B2*Rates!$B$2", Some(20.0));
    assert_formula(&book, 2, "A1", "Plan!C2", Some(21.0));
    Ok(())
}

#[test]
fn editing_the_copy_translates_only_its_references_and_preserves_the_source() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let source = dir.path().join("plans.xlsx");
    let edited = dir.path().join("revised.xlsx");
    planning_book()?.save_new(&source)?;
    let original = std::fs::read(&source)?;
    let mut book = Workbook::open(&source)?;
    let copy = book.sheet_index("May's Plan").expect("copied plan");
    let summary = book.active_sheet_index();
    book.set_formula(summary, a1("A1"), "=Plan!C2+'May''s Plan'!C2")?;
    book.set_defined_name("MayCost", "'May''s Plan'!$C$2")?;
    book.recalculate()?;
    assert_formula(&book, summary, "A1", "Plan!C2+'May''s Plan'!C2", Some(42.0));

    book.insert_rows(copy, 2, 1)?;
    book.insert_columns(copy, 2, 1)?;
    book.set_cell_value(copy, a1("C3"), Number(7.0))?;
    assert!(matches!(book.save_new(&source), Err(Error::Conflict(_))));
    book.save_new(&edited)?;
    assert_eq!(std::fs::read(&source)?, original);

    let mut reopened = Workbook::open(&edited)?;
    assert_eq!(reopened.cell(copy, a1("B2")), None);
    assert_eq!(reopened.cell(copy, a1("C2")), None);
    for (sheet, addr, units) in [(0, "B2", 4.0), (copy, "C3", 7.0)] {
        assert_eq!(
            reopened.cell(sheet, a1("A1")).expect("label").value,
            Text("Parts & labor".into())
        );
        assert_eq!(
            reopened.cell(sheet, a1(addr)).expect("units").value,
            Number(units)
        );
        assert_eq!(
            reopened
                .cell_format(sheet, a1(addr))
                .expect("units format")
                .number_format,
            "0.00"
        );
    }
    assert_eq!(
        reopened.defined_name("BaseCost")?.as_deref(),
        Some("Plan!$C$2")
    );
    assert_eq!(
        reopened.defined_name("MayCost")?.as_deref(),
        Some("'May''s Plan'!$D$3")
    );
    // A grid edit invalidates even the summary's previously calculated total.
    assert_formula(&reopened, summary, "A1", "Plan!C2+'May''s Plan'!D3", None);
    assert_formula(&reopened, 0, "C2", "Plan!$B2*Rates!$B$2+A2", None);
    reopened.recalculate()?;
    let saved = Workbook::from_bytes(&reopened.to_bytes()?)?;
    assert_formula(&saved, 0, "C2", "Plan!$B2*Rates!$B$2+A2", Some(21.0));
    assert_formula(
        &saved,
        copy,
        "D3",
        "'May''s Plan'!$C3*Rates!$B$2+A3",
        Some(36.0),
    );
    assert_formula(&saved, copy, "E3", "C3*Rates!$B$2", Some(35.0));
    assert_formula(
        &saved,
        summary,
        "A1",
        "Plan!C2+'May''s Plan'!D3",
        Some(57.0),
    );
    Ok(())
}

#[test]
fn rejected_structure_edits_leave_the_reopened_package_unchanged() -> Result<()> {
    let mut book = Workbook::from_bytes(&planning_book()?.to_bytes()?)?;
    let before = book.to_bytes()?;
    assert!(matches!(
        book.copy_sheet(0, Some("SUMMARY")),
        Err(Error::Conflict(_))
    ));
    assert_eq!(book.to_bytes()?, before);
    let rates = book.sheet_index("Rates").expect("referenced rates");
    assert!(matches!(book.delete_sheet(rates), Err(Error::Conflict(_))));
    assert_eq!(book.to_bytes()?, before);
    Ok(())
}
