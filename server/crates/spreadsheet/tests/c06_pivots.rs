//! Synthetic monthly ledger and adversarial package checks for C06.
mod support;
use setjoin_spreadsheet::{
    pivot::*,
    CellAddr,
    CellValue::{self, *},
    Error as EngineError, ExcelDate, Result,
    TotalsRowFunction::{Average, Count, CountNums, Custom, Max, Min, Sum},
    Workbook,
};
use support::{a1, replace_part_text, xlsx_entries, zip_bytes};

const TABLE: &str = "xl/pivotTables/pivotTable1.xml";
const CACHE: &str = "xl/pivotCache/pivotCacheDefinition1.xml";
const RECORDS: &str = "xl/pivotCache/pivotCacheRecords1.xml";

fn text(s: &str) -> CellValue {
    Text(s.into())
}
fn item(s: &str) -> Item {
    Item::new(text(s)).expect("text")
}
fn date(month: u32) -> CellValue {
    Date(ExcelDate::from_ymd_hms(2024, month, 15, 12, 0, 0).expect("date"))
}
fn range(end: &str) -> PivotSource {
    PivotSource::Range {
        sheet: "Data".into(),
        start: a1("A1"),
        end: a1(end),
    }
}
fn ledger() -> Result<(Workbook, PivotDefinition)> {
    let mut b = Workbook::with_sheet_name("Data")?;
    b.add_sheet("Report")?;
    for (i, row) in [
        [
            text("Dept"),
            text("When"),
            text("Amount"),
            text("Region"),
            text("Live"),
        ],
        [
            text("West"),
            date(6),
            Number(12.25),
            text("A"),
            Boolean(true),
        ],
        [
            text("West"),
            date(6),
            Number(10.75),
            text("B"),
            Boolean(false),
        ],
        [text("East"), date(7), Number(3.0), text("B"), Boolean(true)],
        [Empty, date(7), Number(-2.0), text("A"), Boolean(true)],
    ]
    .into_iter()
    .enumerate()
    {
        for (j, v) in row.into_iter().enumerate() {
            b.set_cell_value(0, CellAddr::new(i as u32 + 1, j as u32 + 1)?, v)?;
        }
    }
    let mut d = PivotDefinition::new("Monthly", range("E5"), "Report", a1("B3"));
    d.rows = vec!["Dept".into(), "Region".into()];
    d.columns = vec!["When".into()];
    d.pages = vec!["Live".into()];
    d.groups.insert("When".into(), Grouping::Month);
    d.values = vec![("Amount".into(), Sum)];
    Ok((b, d))
}
fn report(b: &Workbook) -> &PivotTable {
    b.pivot("monthly").expect("report")
}
fn current(b: &Workbook) -> &PivotSnapshot {
    report(b).current().expect("fresh")
}
fn total(b: &Workbook) -> &[CellValue] {
    &current(b).grid[&(vec![], vec![])]
}
fn refresh(b: &mut Workbook) -> Result<()> {
    b.refresh_pivot("Monthly")
}
fn stale(b: &Workbook, version: u64) {
    let p = report(b);
    assert!(p.stale() && p.current().is_none());
    assert_eq!(p.version(), version);
    assert!(b.to_bytes().is_err());
}
fn start() -> Result<Workbook> {
    let (mut b, d) = ledger()?;
    b.add_pivot(d)?;
    refresh(&mut b)?;
    Ok(b)
}

#[test]
fn analytics_and_worksheet_share_first_spellings_before_intersecting_filters() -> Result<()> {
    use setjoin_spreadsheet::pivot_aggregator::{aggregate, Aggregation, PivotSpec};

    let mut book = Workbook::with_sheet_name("Data")?;
    book.add_sheet("Report")?;
    let records = [
        vec![text("Été"), text("été"), text("HOLD"), Number(999.)],
        vec![text("ÉTÉ"), text("Été"), text("active"), Number(2.)],
        vec![text("été"), text("ÉTÉ"), text("Active"), Number(3.)],
        vec![text("Été "), text("été"), text("active"), Number(999.)],
        vec![text("ete"), text("été"), text("active"), Number(999.)],
        vec![Empty, text("été"), text("active"), Number(1.)],
        vec![text(""), text("été"), text("active"), Error("#N/A".into())],
        vec![
            Error("#REF!".into()),
            text("ÉTÉ"),
            text("active"),
            Number(7.),
        ],
        vec![text("#REF!"), text("été"), text("active"), Number(999.)],
    ];
    let headers = ["Dept", "Region", "Status", "Amount"].map(text);
    for (row, cells) in std::iter::once(&headers[..])
        .chain(records.iter().map(Vec::as_slice))
        .enumerate()
    {
        for (col, value) in cells.iter().enumerate() {
            book.set_cell_value(
                0,
                CellAddr::new(row as u32 + 1, col as u32 + 1)?,
                value.clone(),
            )?;
        }
    }
    let error = Item::new(Error("#REF!".into()))?;
    let dept = Selection::Include([item("éTé"), item(""), error.clone()].into());
    let region = Selection::Include([item("éTÉ")].into());
    let status = Selection::Exclude([item("hold")].into());
    let spec = PivotSpec {
        rows: vec![0],
        columns: vec![1],
        filters: [(0, dept.clone()), (1, region.clone()), (2, status.clone())].into(),
        values: vec![(3, Aggregation::Sum), (3, Aggregation::Count)],
    };
    let analytics = aggregate(&records, &spec)?;
    assert_eq!(analytics.cells.len(), 3);
    assert_eq!(
        analytics.row_totals[&vec![item("Été")]],
        [Number(5.), Number(2.)]
    );
    assert_eq!(
        analytics.row_totals[&vec![item("")]],
        [Error("#N/A".into()), Number(2.)]
    );
    assert_eq!(analytics.row_totals[&vec![error]], [Number(7.), Number(1.)]);
    assert_eq!(
        analytics.column_totals[&vec![item("été")]],
        [Error("#N/A".into()), Number(5.)]
    );
    assert_eq!(analytics.grand_total, [Error("#N/A".into()), Number(5.)]);

    let mut def = PivotDefinition::new("Monthly", range("D10"), "Report", a1("A1"));
    def.rows.push("Dept".into());
    def.columns.push("Region".into());
    def.pages.push("Status".into());
    def.values = vec![("Amount".into(), Sum), ("Amount".into(), Count)];
    def.filters.insert("Dept".into(), dept);
    def.filters.insert("Region".into(), region);
    def.slicers.insert("Status".into(), status);
    book.add_pivot(def)?;
    for _ in 0..2 {
        refresh(&mut book)?;
        let worksheet = current(&book);
        assert_eq!(worksheet.records[1][0], text("ÉTÉ"));
        assert_eq!(worksheet.records[1][1], text("Été"));
        assert_eq!(aggregate(&worksheet.records, &spec)?, analytics);
        assert_eq!(total(&book), analytics.grand_total.as_slice());
        for (key, value) in &analytics.cells {
            assert_eq!(&worksheet.grid[key], value);
        }
        book = Workbook::from_bytes(&book.to_bytes()?)?;
    }
    Ok(())
}

#[test]
fn subtotals_weighted_averages_slicers_and_empty_selections() -> Result<()> {
    let (mut b, mut d) = ledger()?;
    d.values = [Sum, Count, CountNums, Average, Min, Max]
        .map(|f| ("Amount".to_owned(), f))
        .into();
    b.add_pivot(d.clone())?;
    stale(&b, 0);
    refresh(&mut b)?;
    assert_eq!(total(&b), [24., 4., 4., 6., -2., 12.25].map(Number));
    let s = current(&b);
    assert_eq!(
        s.grid[&(vec![item("West")], vec![])],
        [23., 2., 2., 11.5, 10.75, 12.25].map(Number)
    );
    assert_eq!(s.grid[&(vec![], vec![item("2024-07")])][0], Number(1.));
    assert_eq!(
        s.grid[&(vec![item("West"), item("B")], vec![item("2024-06")])][0],
        Number(10.75)
    );
    assert_eq!(item("").caption(), "(blank)");
    assert_ne!(item(""), item("(blank)"));
    assert_eq!(s.items["Dept"].len(), 3);
    d.filters.insert(
        "Live".into(),
        Selection::Include([Item::new(Boolean(true))?].into()),
    );
    d.filters
        .insert("When".into(), Selection::Exclude([item("2024-06")].into()));
    d.slicers
        .insert("Dept".into(), Selection::Include([item("")].into()));
    b.update_pivot(d.clone())?;
    stale(&b, 1);
    refresh(&mut b)?;
    assert_eq!(total(&b)[0], Number(-2.));
    assert_eq!(
        current(&b).available["Dept"],
        [item("East"), item("")].into()
    );
    let mut reopened = Workbook::from_bytes(&b.to_bytes()?)?;
    assert_eq!(report(&reopened).definition(), &d);
    refresh(&mut reopened)?;
    assert_eq!(current(&reopened).grid, current(&b).grid);
    d.slicers
        .insert("Dept".into(), Selection::Include(Default::default()));
    b.update_pivot(d)?;
    refresh(&mut b)?;
    assert_eq!(
        total(&b),
        [
            Number(0.),
            Number(0.),
            Number(0.),
            Error("#DIV/0!".into()),
            Number(0.),
            Number(0.)
        ]
    );
    Ok(())
}

#[test]
fn getpivotdata_uses_displayed_measures_and_recovers_a_missing_month() -> Result<()> {
    let (mut b, mut d) = ledger()?;
    b.set_calc_mode(setjoin_spreadsheet::CalcMode::Manual)?;
    let caption = |name: &str| PivotFieldFormat {
        caption: Some(name.into()),
        num_fmt_id: None,
    };
    d.values.push(("Amount".into(), Average));
    d.pivot_fields.insert("Amount".into(), caption("Revenue"));
    d.data_fields.insert(0, caption("Net sales"));
    d.filters.insert(
        "When".into(),
        Selection::Include([item("2024-06"), item("2024-08")].into()),
    );
    b.set_cell_value(0, a1("F1"), text("2024-08"))?;
    for (addr, formula) in [
        ("G1", r#"GETPIVOTDATA("Net sales",Report!B3)"#),
        (
            "G2",
            r#"GETPIVOTDATA("Average of Revenue",Report!B3,"When",F1)"#,
        ),
        (
            "G3",
            r#"GETPIVOTDATA("Net sales",Report!B3,"When","2024-07")"#,
        ),
        ("G4", r#"GETPIVOTDATA("Sum of Amount",Report!B3)"#),
        ("G5", r#"GETPIVOTDATA("Amount",Report!B3)"#),
    ] {
        b.set_formula(0, a1(addr), formula)?;
    }
    b.add_pivot(d.clone())?;
    refresh(&mut b)?;
    b.recalculate_incremental()?;
    assert_eq!(current(&b).display[&a1("D4")], text("Net sales"));
    assert_eq!(current(&b).display[&a1("E4")], text("average of Revenue"));
    let missing = Error("#REF!".into());
    assert_eq!(b.effective_value(0, a1("G1")), Some(&Number(23.)));
    assert_eq!(b.effective_value(0, a1("G2")), Some(&missing));
    assert_eq!(b.effective_value(0, a1("G3")), Some(&missing));
    assert_eq!(b.effective_value(0, a1("G4")), Some(&Number(23.)));
    assert_eq!(b.effective_value(0, a1("G5")), Some(&missing));

    let mut b = Workbook::from_bytes(&b.to_bytes()?)?;
    b.recalculate_incremental()?;
    assert_eq!(b.effective_value(0, a1("G1")), Some(&missing));
    b.set_cell_value(0, a1("B3"), date(8))?;
    b.set_cell_value(0, a1("B4"), date(8))?;
    refresh(&mut b)?;
    b.recalculate_incremental()?;
    assert_eq!(b.effective_value(0, a1("G1")), Some(&Number(26.)));
    assert_eq!(b.effective_value(0, a1("G2")), Some(&Number(6.875)));

    // A caption shared by two measures must not select the first one.
    d.data_fields.insert(1, caption("NET SALES"));
    b.update_pivot(d)?;
    refresh(&mut b)?;
    b.recalculate_incremental()?;
    assert_eq!(b.effective_value(0, a1("G1")), Some(&missing));
    Ok(())
}

#[test]
fn structured_rows_append_delete_edit_and_failed_refresh_keep_last_success() -> Result<()> {
    let (mut b, mut d) = ledger()?;
    b.add_table(0, "Ledger", a1("A1"), a1("E6"), 1, 1, true)?;
    b.set_cell_value(0, a1("C6"), Number(7000.))?;
    d.source = PivotSource::Table("Ledger".into());
    b.add_pivot(d.clone())?;
    refresh(&mut b)?;
    assert_eq!(total(&b), [Number(24.)]);
    let first = report(&b).fingerprint();
    b.save_undo_point("append");
    b.append_table_row(
        "Ledger",
        &[
            text("North"),
            date(8),
            Number(4.99),
            text("C"),
            Boolean(true),
        ],
    )?;
    stale(&b, 1);
    refresh(&mut b)?;
    assert!(current(&b).items["When"].contains(&item("2024-08")));
    assert_ne!(report(&b).fingerprint(), first);
    let Number(sum) = total(&b)[0] else {
        panic!("number")
    };
    assert_eq!((sum * 100.).round(), 2899.);
    assert!(b.undo().is_some());
    assert_eq!(report(&b).fingerprint(), first);
    assert_eq!(total(&b), [Number(24.)]);
    assert!(b.redo().is_some());
    b.delete_rows(0, 5, 1)?;
    b.set_cell_value(0, a1("C2"), Number(13.25))?;
    refresh(&mut b)?;
    assert_eq!(current(&b).records.len(), 4);
    assert!(!current(&b).items["Dept"].contains(&item("")));
    let mut b = Workbook::from_bytes(&b.to_bytes()?)?;
    stale(&b, 3);
    refresh(&mut b)?;
    let saved = current(&b).clone();
    b.set_cell_value(0, a1("C1"), text("Renamed"))?;
    assert!(refresh(&mut b).is_err());
    stale(&b, 4);
    assert_eq!(report(&b).previous(), Some(&saved));
    assert!(report(&b).last_error().is_some());
    b.set_cell_value(0, a1("C1"), text("Amount"))?;
    b.recalculate_incremental()?;
    stale(&b, 4);
    refresh(&mut b)?;
    assert!(report(&b).last_error().is_none());
    assert!(b.remove_table("Ledger"));
    assert!(refresh(&mut b).is_err());
    stale(&b, 5);
    Ok(())
}

#[test]
fn range_translates_with_grid_and_loses_deleted_sources() -> Result<()> {
    let mut b = start()?;
    b.insert_rows(0, 3, 1)?;
    b.set_cell_value(0, a1("C3"), Number(2.))?;
    refresh(&mut b)?;
    assert_eq!(total(&b), [Number(26.)]);
    b.delete_rows(0, 3, 1)?;
    b.insert_columns(0, 1, 1)?;
    b.delete_columns(0, 1, 1)?;
    b.insert_rows(1, 1, 1)?;
    b.delete_columns(1, 1, 1)?;
    assert_eq!(report(&b).definition().anchor, a1("A4"));
    refresh(&mut b)?;
    assert_eq!(total(&b), [Number(24.)]);
    for (at, count) in [(1, 1), (1, 5)] {
        let mut copy = b.clone();
        copy.delete_rows(0, at, count)?;
        assert!(refresh(&mut copy).is_err());
        stale(&copy, 3);
    }
    b.delete_columns(0, 3, 1)?;
    assert!(refresh(&mut b).is_err());
    b.delete_sheet(0)?;
    assert!(refresh(&mut b).is_err());
    stale(&b, 3);
    assert!(b.remove_pivot("Monthly"));
    assert!(!b.remove_pivot("Monthly"));
    assert!(b.to_bytes().is_ok());
    Ok(())
}

#[test]
fn exact_types_error_categories_and_nonfinite_arithmetic() -> Result<()> {
    let (mut b, mut d) = ledger()?;
    d.values = [Sum, Count, CountNums, Average, Min, Max]
        .map(|f| ("Amount".to_owned(), f))
        .into();
    b.add_pivot(d)?;
    for (row, value) in [Empty, text(""), Boolean(true), date(6)]
        .into_iter()
        .enumerate()
    {
        b.set_cell_value(0, CellAddr::new(row as u32 + 2, 3)?, value)?;
    }
    refresh(&mut b)?;
    assert_eq!(&total(&b)[1..3], &[Number(3.), Number(1.)]);
    assert_eq!(current(&b).records[3][2], date(6));
    for err in ["#DIV/0!", "#VALUE!", "#REF!", "#NAME?", "#N/A", "#NUM!"] {
        b.set_cell_value(0, a1("C2"), Error(err.into()))?;
        refresh(&mut b)?;
        let mut copy = Workbook::from_bytes(&b.to_bytes()?)?;
        refresh(&mut copy)?;
        for i in [0, 3, 4, 5] {
            assert_eq!(total(&copy)[i], Error(err.into()));
        }
        assert_eq!(total(&copy)[1], Number(4.));
    }
    b.set_cell_value(0, a1("C2"), Number(f64::MAX))?;
    b.set_cell_value(0, a1("C3"), Number(f64::MAX))?;
    refresh(&mut b)?;
    assert_eq!(total(&b)[0], Error("#NUM!".into()));
    assert_eq!(total(&b)[5], Number(f64::MAX));
    assert!(Item::new(Number(f64::NAN)).is_err());
    Ok(())
}

#[test]
fn date_systems_and_numeric_bins() -> Result<()> {
    let (mut b, mut d) = ledger()?;
    assert_eq!(b.serial_day(60.)?, (1900, 2, 29));
    assert!(b.serial_day(-1.).is_err());
    b.set_date_1904(true)?;
    assert_eq!(b.serial_day(0.)?, (1904, 1, 1));
    for row in 2..=5 {
        let Date(day) = date(6) else { panic!("date") };
        b.set_cell_value(0, CellAddr::new(row, 2)?, Number(day.serial() - 1462.))?;
    }
    d.rows = vec!["Amount".into()];
    d.groups.insert(
        "Amount".into(),
        Grouping::Numeric {
            origin: 0.,
            width: 10.,
        },
    );
    b.add_pivot(d.clone())?;
    for (g, expected) in [
        (Grouping::Year, "2024"),
        (Grouping::Quarter, "2024-Q2"),
        (Grouping::Day, "2024-06-15"),
        (Grouping::Hour, "2024-06-15 12"),
        (Grouping::Month, "2024-06"),
    ] {
        d.groups.insert("When".into(), g);
        b.update_pivot(d.clone())?;
        refresh(&mut b)?;
        let mut copy = Workbook::from_bytes(&b.to_bytes()?)?;
        assert!(copy.date_1904());
        refresh(&mut copy)?;
        assert_eq!(current(&copy).items["When"], [item(expected)].into());
        assert_eq!(
            current(&copy).items["Amount"]
                .iter()
                .map(Item::caption)
                .collect::<Vec<_>>(),
            ["-10", "0", "10"]
        );
    }
    b.set_date_1904(false)?;
    b.set_cell_value(0, a1("B2"), text("bad"))?;
    assert!(refresh(&mut b).is_err());
    stale(&b, 5);
    Ok(())
}

#[test]
fn signed_zero_items_and_rounded_hour_buckets() -> Result<()> {
    for zero in [Number(-0.0), Date(ExcelDate::from_serial(-0.0)?)] {
        let positive = match zero {
            Date(_) => Date(ExcelDate::from_serial(0.0)?),
            _ => Number(0.0),
        };
        let key = Item::new(zero)?;
        assert_eq!(key, Item::new(positive)?);
        assert_eq!(key.caption(), "0");
    }
    let (mut b, mut d) = ledger()?;
    d.groups.insert("When".into(), Grouping::Hour);
    let noon = ExcelDate::from_ymd_hms(2024, 6, 15, 12, 0, 0)?.serial();
    for (row, seconds) in [(2, 0.25), (3, 0.75)] {
        b.set_cell_value(0, CellAddr::new(row, 2)?, Number(noon - seconds / 86_400.0))?;
    }
    b.add_pivot(d)?;
    refresh(&mut b)?;
    assert_eq!(
        current(&b).grid[&(vec![], vec![item("2024-06-15 12")])],
        [Number(12.25)]
    );
    assert_eq!(
        current(&b).grid[&(vec![], vec![item("2024-06-15 11")])],
        [Number(10.75)]
    );
    Ok(())
}

#[test]
fn calculated_item_selection_cross_filters_rows_columns_and_pages() -> Result<()> {
    let (mut b, mut d) = ledger()?;
    d.calculated_items.push(CalculatedItem {
        field: "Dept".into(),
        name: "Delta".into(),
        formula: "West-East".into(),
    });
    d.slicers
        .insert("Dept".into(), Selection::Include([item("Delta")].into()));
    b.add_pivot(d.clone())?;
    refresh(&mut b)?;
    let regions = [item("A"), item("B")].into();
    assert_eq!(current(&b).available["Region"], regions);
    assert_eq!(total(&b), [Number(20.)]);

    d.filters
        .insert("Region".into(), Selection::Include([item("A")].into()));
    b.update_pivot(d.clone())?;
    refresh(&mut b)?;
    let s = current(&b);
    assert_eq!(s.available["Region"], regions);
    assert_eq!(s.available["When"], [item("2024-06")].into());
    assert_eq!(s.available["Live"], [Item::new(Boolean(true))?].into());
    assert_eq!(total(&b), [Number(12.25)]);

    d.filters.insert(
        "Live".into(),
        Selection::Include([Item::new(Boolean(false))?].into()),
    );
    b.update_pivot(d)?;
    refresh(&mut b)?;
    assert_eq!(current(&b).available["Region"], [item("B")].into());
    assert!(current(&b).available["When"].is_empty());
    assert_eq!(total(&b), [Number(0.)]);
    Ok(())
}

#[test]
fn calculations_are_linked_validated_and_recomputed_at_each_total() -> Result<()> {
    let (mut b, mut d) = ledger()?;
    d.rows = vec!["Dept".into()];
    d.columns.clear();
    d.groups.clear();
    d.calculated_fields
        .insert("Tax".into(), "Amount*10%".into());
    d.calculated_fields
        .insert("Gross".into(), "Amount+Tax".into());
    d.calculated_fields
        .insert("Rate".into(), "-(Amount-Tax)/Amount".into());
    d.calculated_fields.insert("Bad".into(), "Amount/0".into());
    d.values
        .extend(["Gross", "Rate", "Bad"].map(|s| (s.into(), Sum)));
    d.calculated_items.push(CalculatedItem {
        field: "Dept".into(),
        name: "Delta".into(),
        formula: "West-East".into(),
    });
    b.add_pivot(d.clone())?;
    refresh(&mut b)?;
    assert_eq!(
        current(&b).grid[&(vec![item("Delta")], vec![])][0],
        Number(20.)
    );
    assert_eq!(
        total(&b),
        [
            Number(44.),
            Number(48.4),
            Number(-0.9),
            Error("#DIV/0!".into())
        ]
    );
    let mut copy = Workbook::from_bytes(&b.to_bytes()?)?;
    assert_eq!(report(&copy).definition(), &d);
    refresh(&mut copy)?;
    assert_eq!(total(&copy), total(&b));
    copy.set_cell_value(0, a1("A4"), text("South"))?;
    assert!(refresh(&mut copy).is_err());
    stale(&copy, 2);
    for bad in [
        "Gross",
        "=(",
        "Missing",
        "SUM(Amount)",
        "1/",
        "A1",
        "Amount>1",
    ] {
        let mut broken = d.clone();
        broken.calculated_fields.insert("Tax".into(), bad.into());
        b.update_pivot(broken)?;
        assert!(refresh(&mut b).is_err(), "{bad}");
        stale(&b, 1);
    }
    d.calculated_items[0].formula = "Delta+West".into();
    b.update_pivot(d)?;
    assert!(refresh(&mut b).is_err());
    stale(&b, 1);
    Ok(())
}

#[test]
fn forged_visible_values_never_become_calculation_inputs_and_extensions_survive() -> Result<()> {
    let mut b = start()?;
    b.set_formula(0, a1("C2"), "C3+1.5")?;
    refresh(&mut b)?;
    let bytes = b.to_bytes()?;
    assert_eq!(b.to_bytes()?, bytes);
    let mut changed = replace_part_text(&bytes, "xl/worksheets/sheet1.xml", |s| {
        s.replace("<v>12.25</v>", "<v>900</v>")
    });
    changed = replace_part_text(&changed, CACHE, |s| {
        s.replace("12.25", "777").replace(
            "</pivotCacheDefinition>",
            "<extra xmlns=\"urn:test\"/></pivotCacheDefinition>",
        )
    });
    changed = replace_part_text(&changed, RECORDS, |s| {
        s.replace(
            "</pivotCacheRecords>",
            "<extLst><ext uri=\"other\"/></extLst></pivotCacheRecords>",
        )
    });
    changed = replace_part_text(&changed, TABLE, |s| {
        s.replace(
            "<extLst>",
            "<extLst><ext uri=\"keep\"><z xmlns=\"urn:test\"/></ext>",
        )
    });
    let mut b = Workbook::from_bytes(&changed)?;
    assert_eq!(
        b.cell(0, a1("C2")).and_then(|c| c.cached.clone()),
        Some(Number(900.))
    );
    stale(&b, 2);
    refresh(&mut b)?;
    assert_eq!(total(&b), [Number(24.)]);
    let saved = b.to_bytes()?;
    let files = xlsx_entries(&saved);
    for (part, marker) in [(CACHE, "<extra"), (RECORDS, "other"), (TABLE, "keep")] {
        let xml = std::str::from_utf8(&files[part]).expect("xml");
        assert!(xml.contains(marker));
        assert!(!xml.contains("777\""));
    }
    assert!(Workbook::from_bytes(&saved).is_ok());
    Ok(())
}

#[test]
fn malformed_package_graph_and_cache_are_refused() -> Result<()> {
    let bytes = start()?.to_bytes()?;
    for (part, old, new) in [
        (TABLE, "cacheId=\"1\"", "cacheId=\"9\""),
        (TABLE, "<field x=\"0\"", "<field x=\"99\""),
        (TABLE, "<item x=\"0\"", "<item x=\"99\""),
        (TABLE, "fld=\"2\"", "fld=\"900\""),
        (TABLE, "subtotal=\"sum\"", "subtotal=\"bad\""),
        (TABLE, "kind=\"month\"", "kind=\"bad\""),
        (TABLE, "version=\"1\"", "version=\"not-a-version\""),
        (
            TABLE,
            "<pivotFields count=\"6\"",
            "<pivotFields count=\"5\"",
        ),
        (CACHE, "type=\"worksheet\"", "type=\"external\""),
        (CACHE, "recordCount=\"4\"", "recordCount=\"0\""),
        (CACHE, "par=\"5\"", "par=\"7\""),
        (CACHE, "<n v=\"12.25\"", "<n v=\"NaN\""),
        (CACHE, "<sharedItems ", "<unknown/><sharedItems "),
        (
            CACHE,
            "<cacheField name=\"Amount\"",
            "<cacheField name=\"Dept\"",
        ),
        (CACHE, "r:id=\"rId1\"", "r:id=\"rId9\""),
        (RECORDS, "<x v=\"0\"/>", "<x v=\"400\"/>"),
        (RECORDS, "<r>", "<r><m/>"),
        (RECORDS, "<x v=\"0\"/>", "<e v=\"#CYCLE!\"/>"),
        (RECORDS, "<x v=\"0\"/>", "<b v=\"invalid\"/>"),
        (
            "xl/pivotTables/_rels/pivotTable1.xml.rels",
            "Target=",
            "TargetMode=\"External\" Target=",
        ),
        (
            "xl/pivotCache/_rels/pivotCacheDefinition1.xml.rels",
            "pivotCacheRecords1.xml",
            "pivotCacheRecords9.xml",
        ),
        ("xl/workbook.xml", "cacheId=\"1\"", "cacheId=\"2\""),
        (
            "xl/_rels/workbook.xml.rels",
            "pivotCacheDefinition1.xml",
            "pivotCacheDefinition2.xml",
        ),
        ("[Content_Types].xml", "pivotTable+xml", "other+xml"),
    ] {
        let forged = replace_part_text(&bytes, part, |s| {
            assert!(s.contains(old), "{old}");
            s.replacen(old, new, 1)
        });
        assert!(Workbook::from_bytes(&forged).is_err(), "{part} {new}");
    }
    let mut entries = xlsx_entries(&bytes);
    entries.remove(RECORDS);
    assert!(Workbook::from_bytes(&zip_bytes(&entries, false)).is_err());
    Ok(())
}

#[test]
fn numeric_total_replaces_blank_date_format_on_save() -> Result<()> {
    let mut b = start()?;
    let last = current(&b).end;
    b.set_number_format(1, last, "yyyy-mm-dd")?;
    refresh(&mut b)?;
    let reopened = Workbook::from_bytes(&b.to_bytes()?)?;
    assert_eq!(report(&reopened).imported_display()[&last], Number(24.));
    assert_eq!(
        b.cell_format(1, last)
            .expect("original style")
            .number_format,
        "yyyy-mm-dd"
    );
    Ok(())
}

#[test]
fn numeric_total_replaces_quarantined_date_style_on_save() -> Result<()> {
    let b = start()?;
    let last = current(&b).end;
    let style = b
        .cell(0, a1("B2"))
        .and_then(|c| c.style)
        .expect("date style");
    let bytes = replace_part_text(&b.to_bytes()?, "xl/worksheets/sheet2.xml", |xml| {
        xml.replace(
            &format!(r#"<c r="{last}">"#),
            &format!(r#"<c r="{last}" s="{style}">"#),
        )
    });
    let mut imported = Workbook::from_bytes(&bytes)?;
    assert!(matches!(
        report(&imported).imported_display()[&last],
        Date(_)
    ));
    imported.set_cell_value(0, a1("C4"), Number(4.))?;
    refresh(&mut imported)?;
    let reopened = Workbook::from_bytes(&imported.to_bytes()?)?;
    assert_eq!(report(&reopened).imported_display()[&last], Number(25.));
    Ok(())
}

#[test]
fn report_cells_are_isolated_and_never_overwrite_inputs() -> Result<()> {
    let mut b = start()?;
    let last = current(&b).end;
    assert_eq!(current(&b).display[&last], Number(24.));
    let bytes = replace_part_text(&b.to_bytes()?, "xl/worksheets/sheet2.xml", |s| {
        s.replace("<v>24</v>", "<v>10000</v>")
    });
    let mut copy = Workbook::from_bytes(&bytes)?;
    assert_eq!(report(&copy).imported_display()[&last], Number(10000.));
    assert_eq!(copy.evaluate_cell(1, last)?, Empty);
    refresh(&mut copy)?;
    assert!(report(&copy).imported_display().is_empty());
    assert_eq!(current(&copy).display[&last], Number(24.));
    b.set_cell_value(1, last, text("occupied"))?;
    assert!(refresh(&mut b).is_err());
    stale(&b, 1);
    b.clear_cell(1, last)?;
    b.set_array_formula(1, a1("A3"), "={1,2}")?;
    assert!(refresh(&mut b).is_err());
    b.clear_cell(1, a1("A3"))?;
    let mut d = report(&b).definition().clone();
    d.sheet = "Data".into();
    b.update_pivot(d.clone())?;
    assert!(refresh(&mut b).is_err());
    b.add_table(0, "Ledger", a1("A1"), a1("E5"), 1, 0, false)?;
    assert!(refresh(&mut b).is_err());
    d.anchor = a1("G1");
    b.update_pivot(d.clone())?;
    refresh(&mut b)?;
    d.name = "Other".into();
    b.add_pivot(d.clone())?;
    assert!(b.refresh_pivot("Other").is_err());
    d.anchor = a1("S1");
    b.update_pivot(d)?;
    b.refresh_pivot("Other")?;
    let mut copy = Workbook::from_bytes(&b.to_bytes()?)?;
    assert_eq!(copy.pivot_tables().len(), 2);
    refresh(&mut copy)?;
    assert!(copy.to_bytes().is_err());
    copy.refresh_pivot("Other")?;
    assert_eq!(current(&copy).grid, current(&b).grid);
    assert!(copy.to_bytes().is_ok());
    Ok(())
}

#[test]
fn typed_buckets_raw_dates_and_typed_selections_round_trip() -> Result<()> {
    let (mut b, mut d) = ledger()?;
    d.rows = vec!["Dept".into()];
    d.columns = vec!["When".into(), "Live".into()];
    d.groups.clear();
    d.pages.clear();
    let mut allowed = std::collections::BTreeSet::new();
    let values = [
        Number(1.),
        date(6),
        text("1"),
        Boolean(true),
        Error("#REF!".into()),
        text(""),
    ];
    for (i, v) in values.into_iter().enumerate() {
        b.set_cell_value(0, CellAddr::new(i as u32 + 2, 1)?, v.clone())?;
        allowed.insert(Item::new(v)?);
    }
    b.set_cell_value(0, a1("B6"), Date(ExcelDate::from_serial(45458.123456789)?))?;
    d.source = range("E7");
    d.slicers
        .insert("Dept".into(), Selection::Include(allowed.clone()));
    b.add_pivot(d.clone())?;
    refresh(&mut b)?;
    assert_eq!(current(&b).items["Dept"], allowed);
    let mut reopened = Workbook::from_bytes(&b.to_bytes()?)?;
    assert_eq!(report(&reopened).definition(), &d);
    refresh(&mut reopened)?;
    assert_eq!(current(&reopened).records, current(&b).records);
    assert_eq!(current(&reopened).grid, current(&b).grid);
    assert_eq!(
        current(&b).grid[&(vec![], vec![Item::new(date(6))?])],
        [Number(23.)]
    );
    Ok(())
}

#[test]
fn native_hidden_items_page_selection_and_direct_record_values() -> Result<()> {
    let (mut b, mut d) = ledger()?;
    d.groups.clear();
    d.filters
        .insert("Dept".into(), Selection::Exclude([item("East")].into()));
    b.add_pivot(d)?;
    refresh(&mut b)?;
    let bytes = replace_part_text(&b.to_bytes()?, TABLE, |s| {
        let mut raw = s.to_string();
        let start = raw.find("<extLst>").expect("extension");
        let end = raw.find("</pivotTableDefinition>").expect("end");
        raw.replace_range(start..end, "");
        raw.replace("<pageField fld=", "<pageField item=\"1\" fld=")
    });
    let bytes = replace_part_text(&bytes, RECORDS, |s| {
        s.replacen("<x v=\"0\"/>", "<n v=\"9999\"/>", 1)
    });
    let mut b = Workbook::from_bytes(&bytes)?;
    assert_eq!(report(&b).fingerprint(), None);
    refresh(&mut b)?;
    assert_eq!(total(&b), [Number(10.25)]);
    assert_eq!(report(&b).definition().filters.len(), 2);
    Ok(())
}

#[test]
fn table_without_headers_and_empty_body_ranges() -> Result<()> {
    let (mut b, mut d) = ledger()?;
    b.add_table(0, "Body", a1("A2"), a1("E5"), 0, 0, false)?;
    let mut other = PivotDefinition::new(
        "BodyReport",
        PivotSource::Table("Body".into()),
        "Report",
        a1("K1"),
    );
    other.values.push(("Column3".into(), Sum));
    b.add_pivot(other)?;
    b.refresh_pivot("BodyReport")?;
    assert_eq!(
        b.pivot("BodyReport")
            .expect("body")
            .current()
            .expect("fresh")
            .records
            .len(),
        4
    );
    d.source = range("E1");
    b.add_pivot(d)?;
    refresh(&mut b)?;
    assert_eq!(total(&b), [Number(0.)]);
    let mut copy = Workbook::from_bytes(&b.to_bytes()?)?;
    refresh(&mut copy)?;
    assert!(current(&copy).records.is_empty());
    copy.set_cell_value(0, a1("D1"), text("Dept"))?;
    assert!(refresh(&mut copy).is_err());
    copy.clear_cell(0, a1("D1"))?;
    assert!(refresh(&mut copy).is_err());
    Ok(())
}

#[test]
fn item_and_bucket_cardinality_limits_are_enforced() -> Result<()> {
    let mut b = Workbook::with_sheet_name("Data")?;
    b.add_sheet("Report")?;
    b.set_cell_value(0, a1("A1"), text("Value"))?;
    let mut d = PivotDefinition::new("Monthly", range("A8193"), "Report", a1("A1"));
    d.rows.push("Value".into());
    d.values.push(("Value".into(), Sum));
    d.groups.insert(
        "Value".into(),
        Grouping::Numeric {
            origin: 0.,
            width: 1.,
        },
    );
    for i in 0..=MAX_ITEMS {
        b.set_cell_value(0, CellAddr::new(i as u32 + 2, 1)?, Number(i as f64))?;
    }
    b.add_pivot(d.clone())?;
    refresh(&mut b)?;
    assert_eq!(current(&b).items["Value"].len(), MAX_BUCKETS);
    d.source = range("A8194");
    b.update_pivot(d.clone())?;
    assert!(matches!(
        refresh(&mut b),
        Err(EngineError::LimitExceeded(_))
    ));
    stale(&b, 1);
    d.groups.clear();
    d.source = range("A32770");
    b.update_pivot(d)?;
    assert!(matches!(
        refresh(&mut b),
        Err(EngineError::LimitExceeded(_))
    ));
    stale(&b, 1);
    Ok(())
}

#[test]
fn malformed_and_oversized_metadata_cannot_publish_a_result() -> Result<()> {
    let bytes = start()?.to_bytes()?;
    for (part, old, new) in [
        (CACHE, "2024-06-15T12:00:00", "2024-02-31T12:00:00"),
        (CACHE, "2024-06-15T12:00:00", "garbage"),
        (CACHE, "<fieldGroup base=\"1\">", "<fieldGroup base=\"0\">"),
        (
            CACHE,
            "<discretePr count=\"2\"><x v=\"0\"",
            "<discretePr count=\"2\"><x v=\"2\"",
        ),
        (CACHE, "<worksheetSource ", "<worksheetSource r:id=\"bad\" "),
        (
            CACHE,
            "<cacheField name=\"Dept\"",
            "<cacheField name=\"Dept\" formula=\"\"",
        ),
        (TABLE, "<item x=\"0\"", "<item h=\"1\" x=\"0\""),
        (TABLE, "<location ", "<location/><location "),
        (TABLE, "<pivotFields ", "<filters/><pivotFields "),
        (
            TABLE,
            "<dataField name=",
            "<dataField showDataAs=\"percent\" name=",
        ),
        (TABLE, "<pageField fld=\"4\"", "<pageField fld=\"99\""),
        (TABLE, "<group field=", "<unknown field="),
        (TABLE, "<colFields ", "<colFields xmlns=\"urn:bad\" "),
        (TABLE, "<extLst>", "<extLst/><extLst>"),
        (
            "xl/workbook.xml",
            "<pivotCaches>",
            "<pivotCaches/><pivotCaches>",
        ),
    ] {
        let changed = replace_part_text(&bytes, part, |s| {
            assert!(s.contains(old), "{old}");
            s.replacen(old, new, 1)
        });
        assert!(Workbook::from_bytes(&changed).is_err(), "{new}");
    }
    let version = replace_part_text(&bytes, TABLE, |s| {
        s.replace("version=\"1\"", &format!("version=\"{}\"", u64::MAX))
    });
    let mut b = Workbook::from_bytes(&version)?;
    assert!(refresh(&mut b).is_err());
    stale(&b, u64::MAX);
    let large = replace_part_text(&bytes, RECORDS, |s| {
        format!("{s}{}", " ".repeat(MAX_XML_BYTES))
    });
    assert!(matches!(
        Workbook::from_bytes(&large),
        Err(EngineError::LimitExceeded(_))
    ));
    Ok(())
}

#[test]
fn limits_and_invalid_definitions_fail_closed() -> Result<()> {
    let mut b = start()?;
    let original = report(&b).definition().clone();
    assert!(b.add_pivot(original.clone()).is_err());
    for source in [
        range("E100002"),
        range("EZ2"),
        range("E1048576"),
        PivotSource::Deleted,
        PivotSource::Range {
            sheet: "gone".into(),
            start: a1("A1"),
            end: a1("B1"),
        },
    ] {
        let mut d = original.clone();
        d.source = source;
        b.update_pivot(d)?;
        assert!(refresh(&mut b).is_err());
        stale(&b, 1);
    }
    for i in 0..11 {
        let mut d = original.clone();
        match i {
            0 => d.rows.push("Dept".into()),
            1 => d.sheet = "missing".into(),
            2 => d.values.clear(),
            3 => d.values.push(("missing".into(), Sum)),
            4 => d.values.push(("Amount".into(), Custom)),
            5 => {
                d.groups.insert(
                    "When".into(),
                    Grouping::Numeric {
                        width: 0.,
                        origin: 1.,
                    },
                );
            }
            6 => {
                d.slicers
                    .insert("Amount".into(), Selection::Exclude(Default::default()));
            }
            7 => {
                d.calculated_fields
                    .insert("Deep".into(), format!("{}Amount", "-".repeat(40)));
            }
            8 => {
                d.calculated_fields.insert("Amount".into(), "1".into());
            }
            9 => {
                d.calculated_fields.insert("Long".into(), "1".repeat(513));
            }
            _ => d.calculated_items.push(CalculatedItem {
                field: "Live".into(),
                name: "Missing".into(),
                formula: "1".into(),
            }),
        }
        b.update_pivot(d)?;
        assert!(refresh(&mut b).is_err(), "case {i}");
        stale(&b, 1);
    }
    for i in 1..MAX_PIVOTS {
        let mut d = original.clone();
        d.name = format!("P{i}");
        b.add_pivot(d)?;
    }
    let mut excess = original;
    excess.name = "excess".into();
    assert!(matches!(
        b.add_pivot(excess),
        Err(EngineError::LimitExceeded(_))
    ));
    Ok(())
}
