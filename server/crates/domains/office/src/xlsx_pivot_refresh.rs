//! C06 Stage A validation for the internal departmental ledger.
//! The worksheet engine owns item identity, grouping, formula references and
//! rollups. Only a newly calculated, consistent snapshot can finish a refresh.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use setjoin_spreadsheet::{
    pivot::{Grouping, PivotDefinition, PivotSnapshot, PivotSource, PivotTable, Selection},
    CellValue, TotalsRowFunction, Workbook,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PivotError {
    UnknownPivot,
    InvalidDefinition,
    CacheMismatch,
    /// Zero means no successful in-memory refresh, including after import.
    RefreshFailed {
        last_good_revision: u64,
    },
}

fn failed(table: &PivotTable) -> PivotError {
    PivotError::RefreshFailed {
        last_good_revision: table.previous().map_or(0, |s| s.version),
    }
}

/// The C06 ledger allows additional row levels (for example Region) and
/// page filters. The first row level must always subtotal by department.
fn monthly(def: &PivotDefinition) -> bool {
    def.rows.first().is_some_and(|name| name == "Dept")
        && def.columns == ["When"]
        && def.groups.get("When") == Some(&Grouping::Month)
        && !def.groups.contains_key("Dept")
        && matches!(def.values.as_slice(), [(name, TotalsRowFunction::Sum)] if name == "Amount")
        && def.calculated_items.iter().all(|item| item.field == "Dept")
        && !matches!(def.source, PivotSource::Deleted)
}

/// Add and refresh an internal range or table with `Dept` first on rows,
/// `When` grouped by month on columns and one `Sum` of `Amount`. A rejected
/// build leaves the original workbook unchanged, including any namesake.
pub fn build(
    book: &mut Workbook,
    definition: PivotDefinition,
) -> Result<&PivotSnapshot, PivotError> {
    if !monthly(&definition) {
        return Err(PivotError::InvalidDefinition);
    }
    let name = definition.name.clone();
    let mut staged = book.clone();
    staged
        .add_pivot(definition)
        .map_err(|_| PivotError::InvalidDefinition)?;
    publish(book, staged, &name)
}

/// Re-read the complete live source after worksheet edits, including table
/// appends and row deletions. Never use the previous records as inputs.
pub fn refresh<'a>(book: &'a mut Workbook, name: &str) -> Result<&'a PivotSnapshot, PivotError> {
    rebuild(book, name, None)
}

/// Replace the slicers, intersecting them with the existing report filters.
/// An empty map clears slicers. An empty include set selects no records.
pub fn slice<'a>(
    book: &'a mut Workbook,
    name: &str,
    slicers: BTreeMap<String, Selection>,
) -> Result<&'a PivotSnapshot, PivotError> {
    rebuild(book, name, Some(slicers))
}

fn rebuild<'a>(
    book: &'a mut Workbook,
    name: &str,
    slicers: Option<BTreeMap<String, Selection>>,
) -> Result<&'a PivotSnapshot, PivotError> {
    let table = book.pivot(name).ok_or(PivotError::UnknownPivot)?;
    let failure = failed(table);
    if !monthly(table.definition()) {
        return Err(failure);
    }
    let mut definition = table.definition().clone();
    if let Some(slicers) = slicers {
        definition.slicers = slicers;
    }
    // Invalidate the live report first. A failed attempt retains the pending
    // definition and last good history, even if only the Office check fails.
    book.update_pivot(definition).map_err(|_| failure)?;
    let staged = book.clone();
    publish(book, staged, name)
}

fn publish<'a>(
    book: &'a mut Workbook,
    mut staged: Workbook,
    name: &str,
) -> Result<&'a PivotSnapshot, PivotError> {
    let table = staged.pivot(name).ok_or(PivotError::UnknownPivot)?;
    let failure = failed(table);
    let before = table.version();
    staged.refresh_pivot(name).map_err(|_| failure)?;
    let fresh = current(&staged, name).map_err(|_| failure)?;
    // A linked chart may advance the shared revision by more than one.
    if fresh.version <= before {
        return Err(failure);
    }
    *book = staged;
    book.pivot(name)
        .and_then(PivotTable::current)
        .ok_or(failure)
}

/// Compare every part of a supplied cache with the engine's current report,
/// including the calculated items, item dictionaries, records, grid and
/// display references. Matching a revision or fingerprint alone is insufficient.
pub fn validate_cache(
    book: &Workbook,
    name: &str,
    cache: &PivotSnapshot,
) -> Result<(), PivotError> {
    let live = current(book, name)?;
    if cache.version != live.version {
        return Err(PivotError::RefreshFailed {
            last_good_revision: live.version,
        });
    }
    if cache != live {
        return Err(PivotError::CacheMismatch);
    }
    Ok(())
}

fn current<'a>(book: &'a Workbook, name: &str) -> Result<&'a PivotSnapshot, PivotError> {
    let table = book.pivot(name).ok_or(PivotError::UnknownPivot)?;
    let snapshot = table.current().ok_or_else(|| failed(table))?;
    let def = table.definition();
    if !monthly(def)
        || &snapshot.definition != def
        || snapshot.version != table.version()
        || table.fingerprint() != Some(snapshot.fingerprint)
        || !valid_records(book, snapshot)
        || !snapshot.grid.contains_key(&(vec![], vec![]))
        || !snapshot
            .grid
            .values()
            .all(|values| matches!(values.as_slice(), [CellValue::Number(n)] if n.is_finite()))
    {
        return Err(PivotError::CacheMismatch);
    }
    Ok(snapshot)
}

fn valid_records(book: &Workbook, snapshot: &PivotSnapshot) -> bool {
    let rows = match &snapshot.definition.source {
        PivotSource::Range { start, end, .. } => end.row().checked_sub(start.row()),
        PivotSource::Table(name) => book.table_by_name(name).map(|t| t.data_row_count()),
        PivotSource::Deleted => None,
    };
    // A slicer can hide a broken source reference from every visible sum.
    rows.and_then(|n| usize::try_from(n).ok()) == Some(snapshot.records.len())
        && snapshot.fields.iter().any(|field| field == "Amount")
        && snapshot.records.iter().all(|row| {
            row.len() == snapshot.fields.len()
                && !row
                    .iter()
                    .any(|value| matches!(value, CellValue::Error(error) if error == "#REF!"))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_spreadsheet::{
        pivot::{CalculatedItem, Item},
        CellAddr,
        CellValue::{Date, Empty, Number, Text},
        ExcelDate,
    };

    const REPORT: &str = "Monthly";

    fn addr(cell: &str) -> CellAddr {
        CellAddr::from_a1(cell).unwrap()
    }

    fn text(s: &str) -> CellValue {
        Text(s.into())
    }

    fn date(year: i32, month: u32, day: u32) -> CellValue {
        Date(ExcelDate::from_ymd(year, month, day).unwrap())
    }

    fn item(s: &str) -> Item {
        Item::new(text(s)).unwrap()
    }

    fn include(s: &str) -> Selection {
        Selection::Include([item(s)].into())
    }

    fn ledger() -> (Workbook, PivotDefinition) {
        let mut book = Workbook::with_sheet_name("Data").unwrap();
        book.add_sheet("Report").unwrap();
        for (row, values) in (1..).zip([
            ["Dept", "When", "Amount", "Region"].map(text),
            [text("West"), date(2024, 6, 1), Number(10.), text("A")],
            [text("West"), date(2024, 6, 30), Number(5.), text("B")],
            [text("East"), date(2024, 7, 1), Number(20.), text("A")],
            [Empty, date(2024, 7, 2), Number(-2.), text("B")],
        ]) {
            for (col, value) in (1..).zip(values) {
                book.set_cell_value(0, CellAddr::new(row, col).unwrap(), value)
                    .unwrap();
            }
        }
        book.add_table(0, "Ledger", addr("A1"), addr("D5"), 1, 0, true)
            .unwrap();
        let mut def = PivotDefinition::new(
            REPORT,
            PivotSource::Table("Ledger".into()),
            "Report",
            addr("B3"),
        );
        def.rows = vec!["Dept".into(), "Region".into()];
        def.columns.push("When".into());
        def.groups.insert("When".into(), Grouping::Month);
        def.values.push(("Amount".into(), TotalsRowFunction::Sum));
        (book, def)
    }

    fn sum(s: &PivotSnapshot, rows: &[&str], columns: &[&str], expected: f64) {
        let path = |names: &[&str]| names.iter().map(|s| item(s)).collect::<Vec<_>>();
        assert_eq!(s.grid[&(path(rows), path(columns))], [Number(expected)]);
    }

    fn failure(last_good_revision: u64) -> PivotError {
        PivotError::RefreshFailed { last_good_revision }
    }

    #[test]
    fn live_edits_recompute_leaves_both_margins_and_grand_total() {
        let (mut book, def) = ledger();
        let first = build(&mut book, def).unwrap().clone();
        assert_eq!(first.version, 1);
        sum(&first, &["West", "A"], &["2024-06"], 10.);
        sum(&first, &["West"], &["2024-06"], 15.);
        sum(&first, &[], &["2024-07"], 18.);
        sum(&first, &[], &[], 33.);
        book.append_table_row(
            "Ledger",
            &[text("West"), date(2025, 6, 1), Number(4.), text("A")],
        )
        .unwrap();
        assert_eq!(validate_cache(&book, REPORT, &first), Err(failure(1)));
        let added = refresh(&mut book, REPORT).unwrap();
        assert_eq!(added.records.len(), 5);
        sum(added, &["West"], &["2025-06"], 4.);
        sum(added, &["West"], &[], 19.);
        sum(added, &[], &[], 37.);
        assert_eq!(validate_cache(&book, REPORT, &first), Err(failure(2)));

        book.delete_rows(0, 3, 1).unwrap();
        let removed = refresh(&mut book, REPORT).unwrap();
        assert_eq!(removed.records.len(), 4);
        sum(removed, &["West"], &[], 14.);
        sum(removed, &[], &[], 32.);

        book.set_cell_value(0, addr("A2"), text("East")).unwrap();
        book.set_cell_value(0, addr("B2"), date(2024, 7, 10))
            .unwrap();
        book.set_cell_value(0, addr("C2"), Number(7.)).unwrap();
        let updated = refresh(&mut book, REPORT).unwrap();
        assert_eq!(updated.version, 4);
        assert!(!updated.items["When"].contains(&item("2024-06")));
        sum(updated, &["East"], &["2024-07"], 27.);
        sum(updated, &["West"], &[], 4.);
        sum(updated, &[], &["2024-07"], 25.);
        sum(updated, &[], &[], 29.);
    }

    #[test]
    fn blank_bucket_survives_filtering_removal_and_reinsertion() {
        let (mut book, mut def) = ledger();
        def.filters.insert("Region".into(), include("B"));
        book.append_table_row("Ledger", &[text("(blank)"), Empty, Number(8.), text("B")])
            .unwrap();
        let all = build(&mut book, def).unwrap();
        assert!(all.items["Dept"].contains(&item("")));
        assert!(all.items["Dept"].contains(&item("(blank)")));
        sum(all, &["(blank)"], &[""], 8.);
        sum(all, &[], &[], 11.);
        let selected = slice(
            &mut book,
            REPORT,
            [
                ("Dept".into(), include("")),
                ("When".into(), include("2024-07")),
            ]
            .into(),
        )
        .unwrap();
        sum(selected, &[""], &[], -2.);
        sum(selected, &[], &[], -2.);
        assert!(selected.items["Dept"].contains(&item("East")));
        assert!(!selected.available["Dept"].contains(&item("East")));

        book.delete_rows(0, 5, 1).unwrap();
        let empty = refresh(&mut book, REPORT).unwrap();
        assert_eq!(empty.definition.slicers["Dept"], include(""));
        sum(empty, &[], &[], 0.);
        book.append_table_row(
            "Ledger",
            &[text(""), date(2024, 7, 3), Number(6.), text("B")],
        )
        .unwrap();
        sum(refresh(&mut book, REPORT).unwrap(), &[""], &[], 6.);
        let none = Selection::Include(Default::default());
        let empty = slice(&mut book, REPORT, [("Dept".into(), none)].into()).unwrap();
        sum(empty, &[], &[], 0.);
        sum(
            slice(&mut book, REPORT, BTreeMap::new()).unwrap(),
            &[],
            &[],
            19.,
        );
    }

    #[test]
    fn calculated_items_use_live_peers_and_missing_references_block_retry() {
        let (mut book, mut def) = ledger();
        def.calculated_items.push(CalculatedItem {
            field: "Dept".into(),
            name: "Delta".into(),
            formula: "West-East".into(),
        });
        let first = build(&mut book, def).unwrap();
        sum(first, &["Delta"], &[], -5.);
        sum(first, &[], &[], 28.);
        book.set_cell_value(0, addr("C2"), Number(14.)).unwrap();
        let good = refresh(&mut book, REPORT).unwrap().clone();
        sum(&good, &["Delta"], &[], -1.);
        sum(&good, &[], &[], 36.);
        let mut forged = good.clone();
        forged.definition.calculated_items[0].formula = "East-West".into();
        assert_eq!(
            validate_cache(&book, REPORT, &forged),
            Err(PivotError::CacheMismatch)
        );

        book.set_cell_value(0, addr("A4"), text("North")).unwrap();
        assert_eq!(refresh(&mut book, REPORT), Err(failure(2)));
        assert_eq!(slice(&mut book, REPORT, BTreeMap::new()), Err(failure(2)));
        let table = book.pivot(REPORT).unwrap();
        assert!(table.stale() && table.current().is_none());
        assert_eq!(table.previous(), Some(&good));
        assert_eq!(validate_cache(&book, REPORT, &good), Err(failure(2)));
        book.set_cell_value(0, addr("A4"), text("East")).unwrap();
        assert_eq!(refresh(&mut book, REPORT).unwrap().version, 3);
    }

    #[test]
    fn imported_range_requires_live_refresh_and_checks_hidden_references() {
        let (mut book, mut def) = ledger();
        def.source = PivotSource::Range {
            sheet: "Data".into(),
            start: addr("A1"),
            end: addr("D5"),
        };
        def.slicers.insert("Dept".into(), include("West"));
        let saved = build(&mut book, def).unwrap().clone();
        let mut reopened = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
        assert_eq!(validate_cache(&reopened, REPORT, &saved), Err(failure(0)));
        let fresh = refresh(&mut reopened, REPORT).unwrap().clone();
        assert_eq!(fresh.version, 2);
        sum(&fresh, &[], &[], 15.);
        reopened
            .set_cell_value(0, addr("C4"), CellValue::Error("#REF!".into()))
            .unwrap();
        assert_eq!(refresh(&mut reopened, REPORT), Err(failure(2)));
        assert_eq!(reopened.pivot(REPORT).unwrap().previous(), Some(&fresh));
        assert_eq!(validate_cache(&reopened, REPORT, &fresh), Err(failure(2)));
    }

    #[test]
    fn reject_wrong_axes_broken_formulas_and_unplaced_slicers() {
        let (mut book, mut def) = ledger();
        def.groups.insert("When".into(), Grouping::Quarter);
        assert_eq!(
            build(&mut book, def.clone()),
            Err(PivotError::InvalidDefinition)
        );
        def.groups.insert("When".into(), Grouping::Month);
        def.rows.reverse();
        assert_eq!(
            build(&mut book, def.clone()),
            Err(PivotError::InvalidDefinition)
        );
        def.rows.reverse();
        for (name, formula) in [
            ("West", "East"),
            ("Delta", "Delta+East"),
            ("Delta", "Missing"),
        ] {
            let mut broken = def.clone();
            broken.calculated_items.push(CalculatedItem {
                field: "Dept".into(),
                name: name.into(),
                formula: formula.into(),
            });
            assert_eq!(build(&mut book, broken), Err(failure(0)));
            assert!(book.pivot(REPORT).is_none());
        }
        build(&mut book, def).unwrap();
        let invalid = [("Missing".into(), include("East"))].into();
        assert_eq!(slice(&mut book, REPORT, invalid), Err(failure(1)));
        assert!(book.pivot(REPORT).unwrap().current().is_none());
        assert_eq!(
            slice(&mut book, REPORT, BTreeMap::new()).unwrap().version,
            2
        );
    }

    #[test]
    fn reject_same_revision_cache_tampering_and_overflow_without_publication() {
        let (mut book, def) = ledger();
        let good = build(&mut book, def).unwrap().clone();
        assert_eq!(validate_cache(&book, REPORT, &good), Ok(()));
        let mut forged = good.clone();
        forged.records.pop();
        let mismatch = Err(PivotError::CacheMismatch);
        assert_eq!(validate_cache(&book, REPORT, &forged), mismatch);
        forged = good.clone();
        forged.grid.insert((vec![], vec![]), vec![Number(0.)]);
        assert_eq!(validate_cache(&book, REPORT, &forged), mismatch);
        forged = good.clone();
        forged.definition.source = PivotSource::Deleted;
        assert_eq!(validate_cache(&book, REPORT, &forged), mismatch);
        forged = good.clone();
        forged.display.clear();
        assert_eq!(validate_cache(&book, REPORT, &forged), mismatch);

        for cell in ["C2", "C3"] {
            book.set_cell_value(0, addr(cell), Number(f64::MAX))
                .unwrap();
        }
        assert_eq!(refresh(&mut book, REPORT), Err(failure(1)));
        let table = book.pivot(REPORT).unwrap();
        assert_eq!(table.version(), 1);
        assert!(table.current().is_none());
        assert_eq!(table.previous(), Some(&good));
    }
}
