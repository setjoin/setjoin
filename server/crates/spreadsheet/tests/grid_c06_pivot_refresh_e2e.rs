//! C06 (#1133) internal pivot refresh through the public workbook API.
mod support;

use setjoin_spreadsheet::{
    pivot::{Item, PivotDefinition, PivotSource, PivotTable},
    CellValue::{Empty, Number, Text},
    Error, Result, TotalsRowFunction, Workbook,
};
use support::a1;

const REPORT: &str = "RegionalSales";

fn sales_book() -> Result<Workbook> {
    let mut book = Workbook::with_sheet_name("Sales")?;
    book.add_sheet("Summary")?;
    for (addr, value) in [
        ("A1", Text("Region".into())),
        ("B1", Text("Amount".into())),
        ("A2", Text("East".into())),
        ("B2", Number(10.0)),
        ("A3", Text("West".into())),
        ("B3", Number(7.0)),
        ("A4", Text("East".into())),
        ("D4", Number(3.0)),
    ] {
        book.set_cell_value(0, a1(addr), value)?;
    }
    book.set_formula(0, a1("B4"), "D4*2")?;

    let source = PivotSource::Range {
        sheet: "Sales".into(),
        start: a1("A1"),
        end: a1("B4"),
    };
    let mut definition = PivotDefinition::new(REPORT, source, "Summary", a1("B2"));
    definition.rows.push("Region".into());
    definition.values = vec![("Amount".into(), TotalsRowFunction::Sum)];
    book.add_pivot(definition)?;
    Ok(book)
}

fn report(book: &Workbook) -> &PivotTable {
    book.pivot(REPORT).expect("registered sales pivot")
}

#[test]
fn refresh_recalculates_a_source_formula_after_an_edit_outside_the_range() -> Result<()> {
    let mut book = sales_book()?;
    let pending = report(&book);
    assert!(pending.stale());
    assert_eq!(pending.version(), 0);
    assert!(pending.current().is_none());
    assert!(pending.previous().is_none());

    book.refresh_pivot(REPORT)?;
    let first = report(&book).current().expect("initial refresh").clone();
    let east = (vec![Item::new(Text("East".into()))?], vec![]);
    let west = (vec![Item::new(Text("West".into()))?], vec![]);
    let total = (vec![], vec![]);
    assert_eq!(first.version, 1);
    assert_eq!(first.records[2], [Text("East".into()), Number(6.0)]);
    assert_eq!(first.grid[&east], [Number(16.0)]);
    assert_eq!(first.grid[&west], [Number(7.0)]);
    assert_eq!(first.grid[&total], [Number(23.0)]);
    assert_eq!(first.display[&a1("C5")], Number(23.0));

    book.set_cell_value(0, a1("D4"), Number(8.0))?;
    let stale = report(&book);
    assert!(stale.stale());
    assert!(stale.current().is_none());
    assert_eq!(stale.previous(), Some(&first));
    assert!(matches!(book.to_bytes(), Err(Error::Conflict(_))));

    book.refresh_pivot(REPORT)?;
    let updated = report(&book).current().expect("refreshed sales");
    assert_eq!(updated.version, 2);
    assert_ne!(updated.fingerprint, first.fingerprint);
    assert_eq!(updated.records[2], [Text("East".into()), Number(16.0)]);
    assert_eq!(updated.grid[&east], [Number(26.0)]);
    assert_eq!(updated.grid[&west], [Number(7.0)]);
    assert_eq!(updated.grid[&total], [Number(33.0)]);
    assert_eq!(updated.display[&a1("C5")], Number(33.0));

    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    let imported = report(&reopened);
    assert!(imported.stale());
    assert!(imported.current().is_none());
    assert_eq!(imported.imported_display()[&a1("C5")], Number(33.0));
    assert_eq!(reopened.evaluate_cell(1, a1("C5"))?, Empty);
    reopened.refresh_pivot(REPORT)?;
    let rebuilt = report(&reopened).current().expect("rebuilt sales");
    assert_eq!(rebuilt.version, 3);
    assert_eq!(rebuilt.grid, updated.grid);
    assert_eq!(rebuilt.display, updated.display);
    assert!(report(&reopened).imported_display().is_empty());
    Ok(())
}

#[test]
fn adding_a_region_preserves_the_last_snapshot_until_the_report_can_expand() -> Result<()> {
    let mut book = sales_book()?;
    let note = Text("Reviewed".into());
    book.set_cell_value(1, a1("C6"), note.clone())?;
    book.refresh_pivot(REPORT)?;
    let first = report(&book).current().expect("two regions").clone();
    assert_eq!(first.end, a1("C5"));

    // A third region moves the grand total down into the existing note.
    book.set_cell_value(0, a1("A4"), Text("North".into()))?;
    assert!(matches!(
        book.refresh_pivot(REPORT),
        Err(Error::Conflict(_))
    ));
    let blocked = report(&book);
    assert!(blocked.stale());
    assert!(blocked.current().is_none());
    assert!(blocked.last_error().is_some());
    assert_eq!(blocked.version(), first.version);
    assert_eq!(blocked.previous(), Some(&first));
    assert_eq!(book.evaluate_cell(1, a1("C6"))?, note);

    book.clear_cell(1, a1("C6"))?;
    book.refresh_pivot(REPORT)?;
    let recovered = report(&book);
    assert!(!recovered.stale());
    assert!(recovered.last_error().is_none());
    let expanded = recovered.current().expect("three regions");
    assert_eq!(expanded.version, first.version + 1);
    assert_eq!(expanded.end, a1("C6"));
    assert_eq!(expanded.display[&a1("C3")], Number(10.0));
    assert_eq!(expanded.display[&a1("B4")], Text("North".into()));
    assert_eq!(expanded.display[&a1("C4")], Number(6.0));
    assert_eq!(expanded.display[&a1("C6")], Number(23.0));
    Ok(())
}
