//! C07 (#1162) keeps individual orders and their regional totals linked to live data.
mod support;

use setjoin_spreadsheet::{
    charts::{
        ChartDefinition, ChartRange, ChartSeries, ChartSource, PlotValue, SeriesName,
        SeriesSnapshot,
    },
    pivot::{PivotDefinition, PivotSource},
    CellAddr,
    CellValue::{Empty, Number, Text},
    Error, Result, TotalsRowFunction, Workbook,
};
use support::{a1, xlsx_entries, zip_bytes};

fn orders() -> Result<Workbook> {
    let mut book = Workbook::with_sheet_name("Orders")?;
    book.add_sheet("Summary")?;
    for (addr, header) in [("A1", "Region"), ("B1", "Units"), ("C1", "Amount")] {
        book.set_cell_value(0, a1(addr), Text(header.into()))?;
    }
    for (row, region, units) in [
        (2, "West", 2.0),
        (3, "East", 3.0),
        (4, "West", 5.0),
        (5, "North", 4.0),
    ] {
        book.set_cell_value(0, CellAddr::new(row, 1)?, Text(region.into()))?;
        book.set_cell_value(0, CellAddr::new(row, 2)?, Number(units))?;
        book.set_formula(0, CellAddr::new(row, 3)?, &format!("B{row}*2"))?;
    }

    let source = PivotSource::Range {
        sheet: "Orders".into(),
        start: a1("A1"),
        end: a1("C5"),
    };
    let mut pivot = PivotDefinition::new("Totals", source, "Summary", a1("A1"));
    pivot.rows.push("Region".into());
    pivot.values.push(("Amount".into(), TotalsRowFunction::Sum));
    book.add_pivot(pivot)?;

    let lines = ChartSeries {
        name: SeriesName::Cell(ChartRange::parse("Orders!C1")?),
        categories: ChartRange::parse("Orders!A2:A5")?,
        values: ChartRange::parse("Orders!C2:C5")?,
    };
    book.add_chart(ChartDefinition::new(
        "By order",
        "Summary",
        a1("D1"),
        ChartSource::Ranges(vec![lines]),
    ))?;
    book.add_chart(ChartDefinition::new(
        "By region",
        "Summary",
        a1("D20"),
        ChartSource::Pivot("Totals".into()),
    ))?;
    Ok(book)
}

fn series<'a>(book: &'a Workbook, chart: &str, version: u64) -> &'a SeriesSnapshot {
    let snapshot = book.chart(chart).unwrap().current().unwrap();
    assert_eq!(snapshot.version, version);
    assert_eq!(snapshot.series.len(), 1);
    &snapshot.series[0]
}

fn assert_points(series: &SeriesSnapshot, expected: &[(&str, f64)]) {
    assert_eq!(series.points.len(), expected.len());
    for (point, &(category, amount)) in series.points.iter().zip(expected) {
        assert_eq!(point.category, category);
        assert_eq!(point.value, PlotValue::Number(amount));
    }
}

fn assert_stale(book: &Workbook) {
    assert!(book.pivot("Totals").unwrap().current().is_none());
    for name in ["By order", "By region"] {
        assert!(book.chart(name).unwrap().current().is_none());
    }
    assert!(matches!(book.to_bytes(), Err(Error::Conflict(_))));
}

#[test]
fn incremental_reopen_replaces_poisoned_formula_pivot_and_chart_caches() -> Result<()> {
    let mut clean = orders()?;
    clean.set_cell_value(0, a1("B2"), Number(6.25))?;
    clean.recalculate()?;
    // The first West order contributes 12.5 to the regional total of 22.5.
    let caches = [
        ("xl/worksheets/sheet1.xml", "<v>12.5</v>"),
        (
            "xl/pivotCache/pivotCacheDefinition1.xml",
            r#"<n v="12.5"/>"#,
        ),
        ("xl/worksheets/sheet2.xml", "<v>22.5</v>"),
        ("xl/charts/chart1.xml", "<c:v>12.5</c:v>"),
        ("xl/charts/chart2.xml", "<c:v>22.5</c:v>"),
    ];
    let mut entries = xlsx_entries(&clean.to_bytes()?);
    for (path, token) in caches {
        let part = entries.get_mut(path).unwrap();
        let xml = std::str::from_utf8(part).unwrap();
        assert_eq!(xml.matches(token).count(), 1, "{path}");
        let poisoned = token
            .replace("12.5", "98765.25")
            .replace("22.5", "98765.25");
        assert_ne!(token, poisoned, "{path}");
        *part = xml.replace(token, &poisoned).into_bytes();
    }

    let mut book = Workbook::from_bytes(&zip_bytes(&entries, false))?;
    assert_stale(&book);
    assert_eq!(book.effective_value(0, a1("C2")), Some(&Number(98765.25)));
    let imported = book.pivot("Totals").unwrap();
    assert_eq!(imported.imported_display()[&a1("B4")], Number(98765.25));
    assert!(imported.previous().is_none());
    assert_eq!(book.evaluate_cell(1, a1("B4"))?, Empty);

    book.recalculate_incremental()?;
    assert_eq!(book.effective_value(0, a1("C2")), Some(&Number(12.5)));
    let pivot = book.pivot("Totals").unwrap();
    assert!(pivot.imported_display().is_empty());
    let fresh = pivot.current().unwrap();
    assert_eq!(fresh.version, 2);
    assert_eq!(fresh.records[0][2], Number(12.5));
    assert_eq!(fresh.display[&a1("B4")], Number(22.5));
    for name in ["By order", "By region"] {
        assert_eq!(series(&book, name, fresh.version), series(&clean, name, 1));
    }
    let saved = xlsx_entries(&book.to_bytes()?);
    for (path, token) in caches {
        let xml = std::str::from_utf8(&saved[path]).unwrap();
        assert!(xml.contains(token), "{path}");
        assert!(!xml.contains("98765.25"), "{path}");
    }
    Ok(())
}

#[test]
fn regrouping_orders_shrinks_only_the_pivot_chart_and_survives_reopen() -> Result<()> {
    let mut book = orders()?;
    book.recalculate()?;
    let pivot = book.pivot("Totals").unwrap().current().unwrap();
    assert_eq!(pivot.version, 1);
    assert_eq!(pivot.display[&a1("B5")], Number(28.0));
    let raw = series(&book, "By order", pivot.version);
    assert_eq!(raw.name, "Amount");
    assert_eq!(raw.category_formula, "'Orders'!$A$2:$A$5");
    assert_eq!(raw.value_formula, "'Orders'!$C$2:$C$5");
    assert_points(
        raw,
        &[("West", 4.0), ("East", 6.0), ("West", 10.0), ("North", 8.0)],
    );
    let grouped = series(&book, "By region", pivot.version);
    assert_eq!(grouped.name, "sum of Amount");
    assert_eq!(grouped.category_formula, "'Summary'!$A$2:$A$4");
    assert_eq!(grouped.value_formula, "'Summary'!$B$2:$B$4");
    assert_points(grouped, &[("East", 6.0), ("North", 8.0), ("West", 14.0)]);

    // Moving the only East order puts the grand total in the old last point's cell.
    book.set_cell_value(0, a1("A3"), Text("West".into()))?;
    assert_stale(&book);
    book.recalculate_incremental()?;
    let pivot = book.pivot("Totals").unwrap().current().unwrap();
    assert_eq!(pivot.version, 2);
    assert_eq!(pivot.display[&a1("B3")], Number(20.0));
    assert_eq!(pivot.display[&a1("B4")], Number(28.0));
    let raw = series(&book, "By order", pivot.version);
    assert_points(
        raw,
        &[("West", 4.0), ("West", 6.0), ("West", 10.0), ("North", 8.0)],
    );
    let grouped = series(&book, "By region", pivot.version);
    assert_eq!(grouped.category_formula, "'Summary'!$A$2:$A$3");
    assert_eq!(grouped.value_formula, "'Summary'!$B$2:$B$3");
    assert_points(grouped, &[("North", 8.0), ("West", 20.0)]);

    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    assert_stale(&reopened);
    for name in ["By order", "By region"] {
        assert_eq!(
            reopened.chart(name).unwrap().definition(),
            book.chart(name).unwrap().definition()
        );
    }
    reopened.set_cell_value(0, a1("B4"), Number(7.0))?;
    reopened.refresh_pivot("Totals")?;
    let pivot = reopened.pivot("Totals").unwrap().current().unwrap();
    assert_eq!(pivot.version, 3);
    assert_eq!(pivot.display[&a1("B3")], Number(24.0));
    assert_eq!(pivot.display[&a1("B4")], Number(32.0));
    assert_points(
        series(&reopened, "By order", pivot.version),
        &[("West", 4.0), ("West", 6.0), ("West", 14.0), ("North", 8.0)],
    );
    assert_points(
        series(&reopened, "By region", pivot.version),
        &[("North", 8.0), ("West", 24.0)],
    );
    Ok(())
}

#[test]
fn only_a_successful_rebind_releases_the_pivot_for_removal() -> Result<()> {
    let mut book = orders()?;
    book.recalculate()?;
    let mut chart = book.chart("By region").unwrap().definition().clone();
    chart.source = ChartSource::Pivot("Missing".into());
    assert!(matches!(
        book.update_chart(chart.clone()),
        Err(Error::Invalid(_))
    ));
    assert!(!book.remove_pivot("Totals"));
    assert_points(
        series(&book, "By region", 1),
        &[("East", 6.0), ("North", 8.0), ("West", 14.0)],
    );

    chart.source = book.chart("By order").unwrap().definition().source.clone();
    book.update_chart(chart)?;
    assert!(book.chart("By region").unwrap().current().is_none());
    assert!(book.remove_pivot("Totals"));
    book.recalculate()?;
    assert_eq!(series(&book, "By region", 2), series(&book, "By order", 2));
    Ok(())
}
