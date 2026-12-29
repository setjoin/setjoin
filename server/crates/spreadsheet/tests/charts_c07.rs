//! Synthetic C07 workbooks, including forged chart caches and damaged links.
mod support;
use setjoin_spreadsheet::{
    charts::*,
    pivot::{Item, PivotDefinition, PivotSource, Selection},
    CellAddr,
    CellValue::{self, Boolean, Date, Empty, Number, Text},
    Error, ExcelDate, Result,
    TotalsRowFunction::Sum,
    Workbook,
};
use support::{a1, replace_part_text, xlsx_entries, zip_bytes};

const CHART: &str = "xl/charts/chart1.xml";
const DRAWING: &str = "xl/drawings/drawing1.xml";
const LINKS: &str = "xl/drawings/_rels/drawing1.xml.rels";
const SHEET: &str = "xl/worksheets/sheet1.xml";
const SHEET_LINKS: &str = "xl/worksheets/_rels/sheet1.xml.rels";
const TYPES: &str = "[Content_Types].xml";

fn text(s: &str) -> CellValue {
    Text(s.into())
}
fn part(bytes: &[u8], path: &str) -> String {
    String::from_utf8(xlsx_entries(bytes).remove(path).unwrap()).unwrap()
}
fn current<'a>(b: &'a Workbook, name: &str) -> &'a ChartSnapshot {
    b.chart(name).unwrap().current().unwrap()
}
fn series() -> Result<ChartSeries> {
    Ok(ChartSeries {
        name: SeriesName::Cell(ChartRange::parse("Data!B1")?),
        categories: ChartRange::parse("Data!A2:A5")?,
        values: ChartRange::parse("Data!B2:B5")?,
    })
}
fn standard() -> Result<ChartDefinition> {
    let mut d = ChartDefinition::new(
        "Revenue",
        "Data",
        a1("F2"),
        ChartSource::Ranges(vec![series()?]),
    );
    d.labels = DataLabels {
        series: true,
        category: true,
        value: true,
    };
    Ok(d)
}
fn data() -> Result<Workbook> {
    let mut b = Workbook::with_sheet_name("Data")?;
    for (i, row) in [
        [text("Dept"), text("Sales"), text("Zone"), text("Units")],
        [text("East"), Number(-3.5), text("A"), Number(1.)],
        [text("West"), Empty, text("A"), Number(2.)],
        [text("East"), Number(0.), text("B"), Number(3.)],
        [text("North"), Empty, text("B"), Number(4.)],
    ]
    .into_iter()
    .enumerate()
    {
        for (j, v) in row.into_iter().enumerate() {
            b.set_cell_value(0, CellAddr::new(i as u32 + 1, j as u32 + 1)?, v)?;
        }
    }
    b.set_formula(0, a1("B5"), "D5*2")?;
    Ok(b)
}
fn ledger() -> Result<Workbook> {
    let mut b = data()?;
    b.add_table(0, "Ledger", a1("A1"), a1("D5"), 1, 0, true)?;
    b.add_sheet("Summary")?;
    let mut p = PivotDefinition::new(
        "Totals",
        PivotSource::Table("Ledger".into()),
        "Summary",
        a1("B2"),
    );
    p.rows = vec!["Dept".into()];
    p.columns = vec!["Zone".into()];
    p.values = vec![("Sales".into(), Sum)];
    b.add_pivot(p)?;
    b.add_chart(standard()?)?;
    let mut d = standard()?;
    d.name = "Report".into();
    d.anchor = a1("F20");
    d.source = ChartSource::Pivot("Totals".into());
    b.add_chart(d)?;
    Ok(b)
}
fn assert_revision(b: &Workbook, version: u64) {
    let p = b.pivot("Totals").unwrap();
    assert_eq!(p.current().unwrap().version, version);
    assert_eq!(p.version(), version);
    for name in ["Revenue", "Report"] {
        assert_eq!(current(b, name).version, version);
    }
}
fn stale(b: &Workbook) {
    assert!(b.charts().iter().all(|c| c.current().is_none()));
    assert!(b.to_bytes().is_err());
}

#[test]
fn visible_rows_blanks_and_labels_are_aligned() -> Result<()> {
    for (empty, policy, xml) in [
        (EmptyCells::Gap, PlotValue::Gap, "gap"),
        (EmptyCells::Zero, PlotValue::Number(0.), "zero"),
        (EmptyCells::Connect, PlotValue::Connect, "span"),
    ] {
        let mut b = data()?;
        let mut d = standard()?;
        d.empty_cells = empty;
        b.add_chart(d.clone())?;
        b.set_row_hidden(0, 4, true)?;
        stale(&b);
        b.recalculate_incremental()?;
        let s = &current(&b, "revenue").series[0];
        assert_eq!(s.name, "Sales");
        assert_eq!(s.points.len(), 3);
        assert_eq!(s.points[0].label.as_deref(), Some("Sales, East, -3.5"));
        assert_eq!(s.points[1].value, policy);
        assert_eq!(s.points[1].label.is_some(), empty == EmptyCells::Zero);
        assert_eq!(s.points[2].index, 3);
        assert_eq!(s.points[2].label.as_deref(), Some("Sales, North, 8"));
        let bytes = b.to_bytes()?;
        let chart = part(&bytes, CHART);
        assert!(chart.contains(&format!(r#"<c:dispBlanksAs val="{xml}"/>"#)));
        assert!(chart.contains("'Data'!$B$2:$B$5"));
        assert!(!chart.contains(r#"<c:pt idx="2""#));
        assert!(part(&bytes, DRAWING).contains("<xdr:graphicFrame"));
        assert!(xlsx_entries(&bytes).keys().all(|p| !p.contains("media")));
        let mut again = Workbook::from_bytes(&bytes)?;
        stale(&again);
        assert_eq!(again.charts()[0].definition(), &d);
        again.recalculate_incremental()?;
        assert_eq!(current(&again, "Revenue").series[0], *s);
        d.plot_visible_only = false;
        d.legend = Legend::Bottom;
        again.update_chart(d.clone())?;
        again.set_cell_value(0, a1("B1"), text("Profit & Loss"))?;
        again.set_cell_value(0, a1("D5"), Number(6.))?;
        again.recalculate_incremental()?;
        let fresh = current(&again, "Revenue").clone();
        assert_eq!(fresh.series[0].points[2].value, PlotValue::Number(0.));
        assert_eq!(
            fresh.series[0].points[3].label.as_deref(),
            Some("Profit & Loss, North, 12")
        );
        again.recalculate()?;
        assert_eq!(current(&again, "Revenue").series, fresh.series);
        let mut opened = Workbook::from_bytes(&again.to_bytes()?)?;
        assert_eq!(opened.charts()[0].definition(), &d);
        opened.set_row_hidden(0, 4, false)?;
        opened.recalculate()?;
        assert_eq!(current(&opened, "Revenue").series, fresh.series);
    }
    Ok(())
}

#[test]
fn date_axis_keeps_fraction_and_workbook_epoch() -> Result<()> {
    let mut b = data()?;
    let mut d = standard()?;
    d.x_axis = AxisType::Date;
    d.legend = Legend::Left;
    b.add_chart(d)?;
    let day = ExcelDate::from_ymd_hms(2024, 6, 15, 12, 0, 0)?;
    b.set_cell_value(0, a1("A2"), Date(day))?;
    b.set_cell_value(0, a1("A3"), Number(60.25))?;
    b.set_cell_value(0, a1("A4"), Empty)?;
    b.set_cell_value(0, a1("A5"), Number(1.))?;
    b.recalculate()?;
    let points = &current(&b, "Revenue").series[0].points;
    assert_eq!(points[0].category, "2024-06-15");
    assert_eq!(points[0].x, Some(day.serial()));
    assert_eq!(points[1].category, "1900-02-29");
    assert_eq!(points[2].x, None);
    assert_eq!(points[3].category, "1900-01-01");
    b.set_date_1904(true)?;
    stale(&b);
    b.set_cell_value(0, a1("A2"), Number(0.))?;
    b.set_cell_value(0, a1("A3"), Number(day.serial() - 1462.))?;
    b.recalculate_incremental()?;
    let bytes = b.to_bytes()?;
    assert!(part(&bytes, CHART).contains("<c:dateAx>"));
    let mut b = Workbook::from_bytes(&bytes)?;
    b.recalculate()?;
    let points = &current(&b, "Revenue").series[0].points;
    assert_eq!(points[0].category, "1904-01-01");
    assert_eq!(points[1].category, "2024-06-15");
    for bad in [Number(-1.), text("invalid")] {
        b.set_cell_value(0, a1("A2"), bad)?;
        assert!(b.recalculate().is_err());
        stale(&b);
    }
    Ok(())
}

#[test]
fn horizontal_xy_spills_and_quoted_sheets() -> Result<()> {
    let mut b = Workbook::with_sheet_name("A!B's & Co")?;
    b.add_sheet("Chart")?;
    b.set_array_formula(0, a1("A1"), "={1,2,3;-2,0,2}")?;
    let s = ChartSeries {
        name: SeriesName::Literal("A < B".into()),
        categories: ChartRange::parse("'A!B''s & Co'!$A$1:$C$1")?,
        values: ChartRange::parse("'A!B''s & Co'!A2:C2")?,
    };
    let mut d = ChartDefinition::new(
        "X & Y",
        "Chart",
        a1("A1"),
        ChartSource::Ranges(vec![s.clone(), s]),
    );
    d.x_axis = AxisType::Value;
    d.legend = Legend::Hidden;
    b.add_chart(d.clone())?;
    b.recalculate()?;
    let bytes = b.to_bytes()?;
    assert!(part(&bytes, CHART).contains("scatterChart"));
    let mut b = Workbook::from_bytes(&bytes)?;
    b.recalculate_incremental()?;
    assert_eq!(b.charts()[0].definition(), &d);
    let p = &current(&b, "X & Y").series[1].points;
    assert_eq!(p[2].x, Some(3.));
    assert_eq!(p[2].value, PlotValue::Number(2.));
    assert_eq!(p[2].label, None);
    Ok(())
}

#[test]
fn single_refresh_publishes_edited_filtered_pivot_and_standard_chart() -> Result<()> {
    let mut b = ledger()?;
    b.refresh_pivot("totals")?;
    assert_revision(&b, 1);
    let report = &current(&b, "Report").series;
    assert_eq!(report.len(), 2);
    assert_eq!(report[0].name, "A / sum of Sales");
    assert_eq!(report[0].points.len(), 3);
    assert_eq!(report[0].points[1].value, PlotValue::Gap);
    assert_eq!(
        report[1].points[1].label.as_deref(),
        Some("B / sum of Sales, North, 8")
    );
    assert_eq!(report[1].value_formula, "'Summary'!$D$4:$D$6");
    b.set_cell_value(0, a1("D5"), Number(12.5))?;
    stale(&b);
    b.recalculate_incremental()?;
    assert_revision(&b, 2);
    assert_eq!(
        current(&b, "Report").series[1].points[1].value,
        PlotValue::Number(25.)
    );
    assert_eq!(
        current(&b, "Revenue").series[0].points[3].value,
        PlotValue::Number(25.)
    );
    let mut d = b.pivot("Totals").unwrap().definition().clone();
    d.filters.insert(
        "Zone".into(),
        Selection::Include([Item::new(text("B"))?].into()),
    );
    b.update_pivot(d.clone())?;
    stale(&b);
    b.refresh_pivot("Totals")?;
    assert_revision(&b, 3);
    let report = current(&b, "Report").series.clone();
    assert_eq!(report.len(), 1);
    assert_eq!(report[0].points.len(), 2);
    assert_eq!(report[0].points[1].value, PlotValue::Number(25.));
    let bytes = b.to_bytes()?;
    let path = "xl/charts/chart2.xml";
    let xml = part(&bytes, path);
    assert!(xml.contains("<c:pivotSource><c:name>'Summary'!Totals"));
    assert!(xml.contains("'Summary'!$C$4:$C$5"));
    let bytes = replace_part_text(&bytes, path, |s| {
        s.replace(">25<", ">999<").replace(">North<", ">wrong<")
    });
    let bytes = replace_part_text(&bytes, SHEET, |s| s.replace(">25<", ">998<"));
    assert!(part(&bytes, path).contains("999"));
    let mut b = Workbook::from_bytes(&bytes)?;
    stale(&b);
    b.recalculate_incremental()?;
    assert_revision(&b, 4);
    assert_eq!(current(&b, "Report").series, report);
    b.set_cell_value(0, a1("D5"), Number(-1.))?;
    b.refresh_pivot("Totals")?;
    assert_revision(&b, 5);
    assert_eq!(
        current(&b, "Report").series[0].points[1].value,
        PlotValue::Number(-2.)
    );
    d.slicers.insert(
        "Zone".into(),
        Selection::Include([Item::new(text("A"))?].into()),
    );
    b.update_pivot(d)?;
    b.recalculate()?;
    assert!(current(&b, "Report").series.is_empty());
    let mut opened = Workbook::from_bytes(&b.to_bytes()?)?;
    opened.refresh_pivot("Totals")?;
    assert_revision(&opened, 7);
    assert!(current(&opened, "Report").series.is_empty());
    Ok(())
}

#[test]
fn quarterly_legend_uses_report_captions_after_formula_edits_and_reopen() -> Result<()> {
    use setjoin_spreadsheet::{
        pivot::{Grouping, PivotFieldFormat},
        TotalsRowFunction::Average,
    };

    let mut book = Workbook::with_sheet_name("Orders")?;
    book.add_sheet("Summary")?;
    for (addr, header) in [
        ("A1", "Date"),
        ("B1", "Units"),
        ("C1", "Sales"),
        ("D1", "Market"),
    ] {
        book.set_cell_value(0, a1(addr), text(header))?;
    }
    for (row, month, units) in [(2, 1, 3.), (3, 3, 5.), (4, 4, 7.)] {
        let day = ExcelDate::from_ymd(2024, month, 15)?;
        book.set_cell_value(0, CellAddr::new(row, 1)?, Date(day))?;
        book.set_cell_value(0, CellAddr::new(row, 2)?, Number(units))?;
        book.set_formula(0, CellAddr::new(row, 3)?, &format!("B{row}*2"))?;
        book.set_cell_value(0, CellAddr::new(row, 4)?, text("West"))?;
    }
    let source = PivotSource::Range {
        sheet: "Orders".into(),
        start: a1("A1"),
        end: a1("D4"),
    };
    let mut pivot = PivotDefinition::new("Totals", source, "Summary", a1("A1"));
    pivot.rows.push("Date".into());
    pivot.groups.insert("Date".into(), Grouping::Quarter);
    pivot.columns.push("Market".into());
    pivot.values = vec![("Sales".into(), Sum), ("Sales".into(), Average)];
    let caption = |name: &str| PivotFieldFormat {
        caption: Some(name.into()),
        num_fmt_id: None,
    };
    pivot
        .pivot_fields
        .insert("Sales".into(), caption("Revenue"));
    pivot.data_fields.insert(0, caption("Net & paid"));
    book.add_pivot(pivot)?;
    let mut chart = ChartDefinition::new(
        "Quarterly",
        "Summary",
        a1("H1"),
        ChartSource::Pivot("Totals".into()),
    );
    chart.legend = Legend::Bottom;
    chart.labels.series = true;
    book.add_chart(chart.clone())?;
    book.recalculate()?;
    let bytes = book.to_bytes()?;
    let xml = part(&bytes, CHART);
    assert!(xml.contains("<c:tx><c:v>West / Net &amp; paid</c:v></c:tx>"));
    assert!(xml.contains("<c:tx><c:v>West / average of Revenue</c:v></c:tx>"));

    let mut book = Workbook::from_bytes(&bytes)?;
    stale(&book);
    book.recalculate_incremental()?;
    let before = &current(&book, "Quarterly").series;
    assert_eq!(before[0].points[0].value, PlotValue::Number(16.));
    book.set_cell_value(0, a1("B3"), Number(9.))?;
    stale(&book);
    book.recalculate_incremental()?;
    let edited = current(&book, "Quarterly").series.clone();

    let mut book = Workbook::from_bytes(&book.to_bytes()?)?;
    stale(&book);
    assert_eq!(book.effective_value(0, a1("C3")), Some(&Number(18.)));
    book.recalculate()?;
    assert_eq!(book.chart("Quarterly").unwrap().definition(), &chart);
    assert_eq!(book.effective_value(0, a1("C3")), Some(&Number(18.)));
    let report = book.pivot("Totals").unwrap().current().unwrap();
    assert_eq!(report.display[&a1("B2")], text("Net & paid"));
    assert_eq!(report.display[&a1("C2")], text("average of Revenue"));
    let snapshot = current(&book, "Quarterly");
    assert_eq!(snapshot.version, report.version);
    assert_eq!(snapshot.series, edited);
    assert_eq!(snapshot.series.len(), 2);
    for (series, name, first) in [
        (&snapshot.series[0], "West / Net & paid", 24.),
        (&snapshot.series[1], "West / average of Revenue", 12.),
    ] {
        assert_eq!(series.name, name);
        assert_eq!(series.points.len(), 2);
        assert_eq!(series.points[0].category, "2024-Q1");
        assert_eq!(series.points[0].value, PlotValue::Number(first));
        assert_eq!(series.points[0].label.as_deref(), Some(name));
        assert_eq!(series.points[1].category, "2024-Q2");
        assert_eq!(series.points[1].value, PlotValue::Number(14.));
    }
    Ok(())
}

#[test]
fn pivot_chart_publishes_the_exact_report_sheet_for_source_and_leaf_runs() -> Result<()> {
    let mut book = ledger()?;
    let sheet = "Été d'Ouest";
    book.add_sheet(sheet)?;
    let mut def = book.pivot("Totals").unwrap().definition().clone();
    def.sheet = "été D'OUEST".into();
    def.rows.push("Zone".into());
    def.columns.clear();
    book.update_pivot(def.clone())?;
    book.refresh_pivot("Totals")?;
    let pivot = book.pivot("Totals").unwrap();
    assert_eq!(pivot.definition().sheet, sheet);
    assert_eq!(pivot.current().unwrap().definition, *pivot.definition());
    let series = current(&book, "Report").series.clone();
    assert_eq!(series.len(), 1);
    assert_eq!(
        series[0].category_formula,
        "('Été d''Ouest'!$C$3:$C$4,'Été d''Ouest'!$C$6,'Été d''Ouest'!$C$8)"
    );
    assert_eq!(
        series[0].value_formula,
        "('Été d''Ouest'!$D$3:$D$4,'Été d''Ouest'!$D$6,'Été d''Ouest'!$D$8)"
    );
    let bytes = book.to_bytes()?;
    let path = "xl/charts/chart2.xml";
    let xml = part(&bytes, path);
    assert!(xml.contains("<c:pivotSource><c:name>'Été d''Ouest'!Totals</c:name>"));
    // A noncanonical qualifier in any of these locations is still refused.
    for suffix in ["Totals", "$C$6", "$D$8"] {
        let original = format!("'Été d''Ouest'!{suffix}");
        let modified = format!("'été D''OUEST'!{suffix}");
        assert!(xml.contains(&original));
        let forged = replace_part_text(&bytes, path, |s| s.replace(&original, &modified));
        assert!(matches!(
            Workbook::from_bytes(&forged),
            Err(Error::Invalid(_))
        ));
    }

    let mut reopened = Workbook::from_bytes(&bytes)?;
    reopened.recalculate_incremental()?;
    assert_eq!(current(&reopened, "Report").series, series);
    def.sheet = "Missing".into();
    reopened.update_pivot(def.clone())?;
    assert!(reopened.refresh_pivot("Totals").is_err());
    stale(&reopened);
    let pivot = reopened.pivot("Totals").unwrap();
    assert_eq!(pivot.previous().unwrap().definition.sheet, sheet);
    assert_eq!(pivot.version(), 2);
    def.sheet = "ÉTÉ D'OUEST".into();
    reopened.update_pivot(def)?;
    reopened.refresh_pivot("Totals")?;
    let mut again = Workbook::from_bytes(&reopened.to_bytes()?)?;
    again.refresh_pivot("Totals")?;
    assert_revision(&again, 4);
    assert_eq!(current(&again, "Report").series, series);
    Ok(())
}

#[test]
fn failed_projection_never_commits_an_intermediate_pivot_or_formula() -> Result<()> {
    let mut b = ledger()?;
    b.recalculate()?;
    assert_revision(&b, 1);
    b.save_undo_point("projection");
    b.set_cell_value(0, a1("D5"), Number(90.))?;
    let mut d = standard()?;
    d.x_axis = AxisType::Date;
    b.update_chart(d)?;
    assert!(b.refresh_pivot("Totals").is_err());
    stale(&b);
    let p = b.pivot("Totals").unwrap();
    assert!(p.last_error().is_some() && p.current().is_none());
    assert_eq!(p.previous().unwrap().version, 1);
    assert_eq!(p.previous().unwrap().display[&a1("D5")], Number(8.));
    assert_eq!(b.cell(0, a1("B5")).unwrap().cached, Some(Number(8.)));
    assert_eq!(b.undo().as_deref(), Some("projection"));
    assert_revision(&b, 1);
    assert!(b.redo().is_some());
    stale(&b);
    b.update_chart(standard()?)?;
    b.recalculate_incremental()?;
    assert_revision(&b, 2);
    assert_eq!(
        current(&b, "Report").series[1].points[1].value,
        PlotValue::Number(180.)
    );
    b.set_cell_value(0, a1("A1"), text("renamed"))?;
    assert!(b.recalculate().is_err());
    stale(&b);
    assert_eq!(b.pivot("Totals").unwrap().version(), 2);
    Ok(())
}

#[test]
fn nested_pivot_omits_subtotals_and_preserves_series_order() -> Result<()> {
    let mut b = ledger()?;
    let mut d = b.pivot("Totals").unwrap().definition().clone();
    d.rows.push("Zone".into());
    d.columns.clear();
    d.values.push(("Units".into(), Sum));
    b.update_pivot(d.clone())?;
    b.set_cell_value(0, a1("A3"), Empty)?;
    b.recalculate()?;
    let s = &current(&b, "Report").series;
    assert_eq!(s.len(), 2);
    assert_eq!(s[1].name, "sum of Units");
    assert_eq!(s[1].points.len(), 4);
    assert_eq!(s[1].points[0].category, "East / A");
    assert_eq!(s[1].points[3].category, "(blank) / A");
    assert_eq!(
        s[1].value_formula,
        "('Summary'!$E$3:$E$4,'Summary'!$E$6,'Summary'!$E$8)"
    );
    let bytes = b.to_bytes()?;
    let mut again = Workbook::from_bytes(&bytes)?;
    again.recalculate()?;
    assert_eq!(&current(&again, "Report").series, s);
    again.set_row_hidden(1, 3, true)?;
    again.refresh_pivot("Totals")?;
    assert_eq!(
        current(&again, "Report").series[0].points[0].category,
        "East / B"
    );
    let mut chart = again.chart("Report").unwrap().definition().clone();
    chart.x_axis = AxisType::Date;
    again.update_chart(chart.clone())?;
    assert!(again.recalculate().is_err());
    d.rows = vec!["Units".into()];
    d.values.truncate(1);
    again.update_pivot(d.clone())?;
    again.set_row_hidden(1, 3, false)?;
    again.recalculate()?;
    assert_eq!(
        current(&again, "Report").series[0].points[0].category,
        "1900-01-01"
    );
    d.rows.clear();
    chart.x_axis = AxisType::Category;
    again.update_chart(chart)?;
    again.update_pivot(d)?;
    again.recalculate()?;
    assert_eq!(
        current(&again, "Report").series[0].points[0].category,
        "Grand Total"
    );
    Ok(())
}

#[test]
fn edits_translate_ranges_or_refuse_broken_links() -> Result<()> {
    let mut b = ledger()?;
    assert!(!b.remove_pivot("Totals"));
    assert!(b.delete_sheet(1).is_err());
    b.insert_rows(0, 3, 1)?;
    b.insert_columns(0, 1, 2)?;
    b.recalculate()?;
    assert_eq!(b.chart("Revenue").unwrap().definition().anchor, a1("H2"));
    let s = &current(&b, "Revenue").series[0];
    assert_eq!(s.value_formula, "'Data'!$D$2:$D$6");
    assert_eq!(s.points[1].value, PlotValue::Gap);
    assert_eq!(s.name, "Sales");
    assert!(b.delete_columns(0, 4, 1).is_err());
    assert_eq!(b.charts()[0].current().unwrap().version, 1);
    b.delete_rows(0, 3, 1)?;
    b.move_sheet(1, 0)?;
    b.recalculate()?;
    let mut b = Workbook::from_bytes(&b.to_bytes()?)?;
    assert!(b.remove_chart("Report"));
    assert!(b.remove_pivot("Totals"));
    let mut def = b.chart("Revenue").unwrap().definition().clone();
    def.sheet = "Summary".into();
    b.update_chart(def)?;
    assert!(b.delete_sheet(1).is_err());
    b.delete_sheet(0)?;
    assert!(b.charts().is_empty());
    Ok(())
}

#[test]
fn booleans_formula_text_and_errors_are_not_blank_cells() -> Result<()> {
    let mut b = data()?;
    b.set_cell_value(0, a1("A2"), Boolean(true))?;
    b.set_cell_value(0, a1("A3"), Boolean(false))?;
    b.set_cell_value(0, a1("A4"), Date(ExcelDate::from_ymd(2024, 6, 15)?))?;
    b.set_formula(0, a1("B2"), "1/0")?;
    b.set_formula(0, a1("B3"), r#"="""#)?;
    let mut def = standard()?;
    def.legend = Legend::Top;
    b.add_chart(def.clone())?;
    b.recalculate()?;
    let mut b = Workbook::from_bytes(&b.to_bytes()?)?;
    assert_eq!(b.charts()[0].definition(), &def);
    b.recalculate_incremental()?;
    let points = &current(&b, "Revenue").series[0].points;
    assert_eq!(points[0].category, "TRUE");
    assert_eq!(points[0].value, PlotValue::Error("#DIV/0!".into()));
    assert_eq!(points[0].label, None);
    assert_eq!(points[1].category, "FALSE");
    assert_eq!(points[1].value, PlotValue::Number(0.));
    assert_eq!(points[2].category, "2024-06-15");
    Ok(())
}

#[test]
fn reject_invalid_ranges_sources_and_excessive_work() -> Result<()> {
    for bad in [
        "A2",
        "[Book]Data!B2",
        "'Bad!A2",
        "Data!B0",
        "Data!B01",
        "Data!A1:B2",
        "Data!A3:A2",
        "Data!C2:B2",
        "Data!A1:Data!A2",
        "Data!A1#",
        "Data!A$2$",
        "Data!A1:A1048576",
        "Data!A1:A2,B4",
        "Data!XFE1",
        "Data!A1+1",
    ] {
        assert!(ChartRange::parse(bad).is_err(), "{bad}");
    }
    let mut b = data()?;
    let mut d = standard()?;
    assert!(b.update_chart(d.clone()).is_err());
    b.add_chart(d.clone())?;
    assert!(b.add_chart(d.clone()).is_err());
    d.name = "Other".into();
    let mut s = series()?;
    s.categories.end = a1("A4");
    let mut missing = series()?;
    missing.values.sheet = "Absent".into();
    let mut title = series()?;
    title.name = SeriesName::Cell(title.values.clone());
    let mut huge = series()?;
    huge.categories.end = a1("A32769");
    huge.values.end = a1("B32769");
    for bad in [
        vec![],
        vec![s],
        vec![missing],
        vec![title],
        vec![huge.clone(), huge],
        vec![series()?; MAX_SERIES + 1],
    ] {
        d.source = ChartSource::Ranges(bad);
        assert!(b.add_chart(d.clone()).is_err());
    }
    d.source = ChartSource::Pivot("Missing".into());
    assert!(b.add_chart(d).is_err());
    assert!(b.set_row_hidden(0, 0, true).is_err());
    assert!(b.set_row_hidden(99, 1, true).is_err());
    b.set_cell_value(0, a1("A2"), text(&"X".repeat(MAX_LABEL_BYTES)))?;
    assert!(matches!(b.recalculate(), Err(Error::LimitExceeded(_))));
    stale(&b);
    for i in 1..MAX_CHARTS {
        let mut d = standard()?;
        d.name = i.to_string();
        b.add_chart(d)?;
    }
    assert!(matches!(
        b.add_chart(standard()?),
        Err(Error::LimitExceeded(_))
    ));
    let mut b = ledger()?;
    let mut d = b.chart("Report").unwrap().definition().clone();
    d.x_axis = AxisType::Value;
    assert!(b.update_chart(d).is_err());
    Ok(())
}

fn reject(bytes: &[u8], path: &str, old: &str, new: &str) {
    assert!(part(bytes, path).contains(old), "{path} lacks {old}");
    let edited = replace_part_text(bytes, path, |s| s.replacen(old, new, 1));
    assert!(
        Workbook::from_bytes(&edited).is_err(),
        "accepted {path}: {new}"
    );
}

#[test]
fn drawing_relationships_and_xml_are_closed_and_bounded() -> Result<()> {
    let mut b = ledger()?;
    b.recalculate()?;
    let bytes = b.to_bytes()?;
    let pivot = "xl/charts/chart2.xml";
    for (path, old, new) in [
        (CHART, "'Data'!$B$2:$B$5", "'[Book]Data'!$B$2:$B$5"),
        (CHART, "'Data'!$B$2:$B$5", "'Data'!$B$5:$B$2"),
        (CHART, "'Data'!$B$2:$B$5", "'Unknown'!$B$2:$B$5"),
        (CHART, "'Data'!$B$2:$B$5", "'Data'!$B$2:$B$4"),
        (CHART, "'Data'!$B$1", "'Data'!$B$1:$B$2"),
        (CHART, r#"ptCount val="4""#, r#"ptCount val="999999""#),
        (CHART, r#"pt idx="0""#, r#"pt idx="9""#),
        (CHART, "</c:pt>", "<c:v>1</c:v></c:pt>"),
        (CHART, "<c:strCache>", "<c:strCache><c:unknown/>"),
        (CHART, "</c:chart>", "<c:extLst/></c:chart>"),
        (CHART, r#"legendPos val="r""#, r#"legendPos val="bad""#),
        (
            CHART,
            r#"dispBlanksAs val="gap""#,
            r#"dispBlanksAs val="bad""#,
        ),
        (
            CHART,
            r#"plotVisOnly val="1""#,
            r#"plotVisOnly val="unknown""#,
        ),
        (CHART, r#"crossAx val="2""#, r#"crossAx val="1""#),
        (CHART, "<c:chartSpace", "<!DOCTYPE chartSpace><c:chartSpace"),
        (pivot, "'Summary'!Totals", "'Other'!Totals"),
        (pivot, "'Summary'!Totals", "'Summary'!Missing"),
        (pivot, "'Summary'!$C$4:$C$6", "'Bad'!$C$4:$C$6"),
        (pivot, "'Summary'!$C$4:$C$6", "'Summary'!$C$4:$C$5"),
        (pivot, "'Summary'!$C$4:$C$6", "'Summary'!$C$4:$D$4"),
        (pivot, "'Summary'!$C$4:$C$6", "('Summary'!$C$4:$C$6)"),
        (SHEET, "rDrawing", "unused"),
        (SHEET, "<drawing ", "<drawing foo=\"1\" "),
        (
            SHEET_LINKS,
            "../drawings/drawing1.xml",
            "../drawings/bad.xml",
        ),
        (DRAWING, "<xdr:row>1<", "<xdr:row>4294967295<"),
        (DRAWING, "rId1", "rId9"),
        (DRAWING, "id=\"2\"", "id=\"1\""),
        (DRAWING, "<xdr:clientData/>", "<xdr:pic/>"),
        (LINKS, "Target=", "TargetMode=\"External\" Target="),
        (LINKS, "rId2", "rId1"),
        (LINKS, "chart2.xml", "chart1.xml"),
        (LINKS, "chart2.xml", "../media/pic.png"),
        (
            LINKS,
            "</Relationships>",
            r#"<Relationship Id="z" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/chart" Target="../charts/chart3.xml"/></Relationships>"#,
        ),
        (TYPES, "drawingml.chart+xml", "drawingml.bad+xml"),
        (
            TYPES,
            "</Types>",
            r#"<Override PartName="/xl/charts/chart2.xml" ContentType="bad"/></Types>"#,
        ),
        (
            TYPES,
            "</Types>",
            r#"<Override PartName="/xl/charts/chart9.xml" ContentType="bad"/></Types>"#,
        ),
    ] {
        reject(&bytes, path, old, new);
    }
    let mut map = xlsx_entries(&bytes);
    map.remove(CHART);
    assert!(Workbook::from_bytes(&zip_bytes(&map, false)).is_err());
    map.insert(CHART.into(), vec![b' '; MAX_XML_BYTES + 1]);
    assert!(matches!(
        Workbook::from_bytes(&zip_bytes(&map, false)),
        Err(Error::LimitExceeded(_))
    ));
    Ok(())
}

#[test]
fn imported_filter_visibility_and_subtotal_use_the_same_rows() -> Result<()> {
    let mut b = data()?;
    b.add_table(0, "Ledger", a1("A1"), a1("D5"), 1, 0, true)?;
    b.set_formula(0, a1("B5"), "SUBTOTAL(109,D2:D4)")?;
    b.set_row_hidden(0, 3, true)?;
    b.add_chart(standard()?)?;
    b.recalculate()?;
    let bytes = b.to_bytes()?;
    let bytes = replace_part_text(&bytes, SHEET, |s| {
        s.replace("hidden=\"1\"", "hidden = 'true'")
    });
    let bytes = replace_part_text(&bytes, "xl/tables/table1.xml", |s| {
        s.replace(
        r#"<autoFilter ref="A1:D5"/>"#,
        r#"<autoFilter ref="A1:D5"><filterColumn colId="0"><filters><filter val="East"/><filter val="North"/></filters></filterColumn></autoFilter>"#)
    });
    assert!(part(&bytes, "xl/tables/table1.xml").contains("filterColumn"));
    let mut opened = Workbook::from_bytes(&bytes)?;
    opened.recalculate_incremental()?;
    let points = &current(&opened, "Revenue").series[0].points;
    assert_eq!(points.len(), 3);
    assert_eq!(points[2].value, PlotValue::Number(4.));
    opened.set_row_hidden(0, 3, false)?;
    opened.recalculate_incremental()?;
    assert_eq!(
        current(&opened, "Revenue").series[0].points[3].value,
        PlotValue::Number(6.)
    );
    reject(&bytes, SHEET, "hidden = 'true'", "hidden='unknown'");
    Ok(())
}

#[test]
fn multiple_reports_and_charts_share_a_revision_after_reopen() -> Result<()> {
    let mut b = ledger()?;
    b.refresh_pivot("Totals")?;
    let mut def = b.pivot("Totals").unwrap().definition().clone();
    def.name = "ByDate".into();
    def.anchor = a1("J1");
    def.rows = vec!["Units".into()];
    def.columns.clear();
    b.add_pivot(def)?;
    let mut chart = ChartDefinition::new(
        "Daily",
        "Summary",
        a1("A20"),
        ChartSource::Pivot("ByDate".into()),
    );
    chart.x_axis = AxisType::Date;
    b.add_chart(chart)?;
    let date = Date(ExcelDate::from_ymd(2024, 6, 15)?);
    b.set_cell_value(0, a1("D5"), date.clone())?;
    b.recalculate()?;
    assert_revision(&b, 2);
    assert_eq!(current(&b, "Daily").version, 2);
    let p = b.pivot("ByDate").unwrap().current().unwrap();
    assert_eq!(p.version, 2);
    assert_eq!(p.display[&a1("J5")], date);
    let bytes = b.to_bytes()?;
    assert!(part(&bytes, "xl/charts/chart3.xml").contains("'Summary'!$J$2:$J$5"));
    let mut opened = Workbook::from_bytes(&bytes)?;
    assert_eq!(
        opened.pivot("ByDate").unwrap().imported_display()[&a1("J5")],
        date
    );
    opened.refresh_pivot("Totals")?;
    assert_revision(&opened, 3);
    assert_eq!(current(&opened, "Daily").version, 3);
    assert_eq!(
        current(&opened, "Daily").series[0].points[3].category,
        "2024-06-15"
    );
    reject(
        &bytes,
        "xl/charts/chart3.xml",
        "'Summary'!$K$2:$K$5",
        "'Summary'!$M$2:$M$5",
    );
    let mut overflow = Workbook::from_bytes(&replace_part_text(
        &bytes,
        "xl/pivotTables/pivotTable1.xml",
        |s| s.replace("version=\"2\"", &format!("version=\"{}\"", u64::MAX)),
    ))?;
    assert!(overflow.recalculate().is_err());
    stale(&overflow);
    Ok(())
}

#[test]
fn workbook_point_and_pivot_series_budgets_count_hidden_data_too() -> Result<()> {
    let mut b = data()?;
    let mut s = series()?;
    s.categories.end = a1("A32769");
    s.values.end = a1("B32769");
    for n in 0..5 {
        b.add_chart(ChartDefinition::new(
            &format!("Chart {n}"),
            "Data",
            a1("F2"),
            ChartSource::Ranges(vec![s.clone()]),
        ))?;
    }
    assert!(matches!(b.recalculate(), Err(Error::LimitExceeded(_))));
    stale(&b);
    let mut b = ledger()?;
    for i in 0..MAX_SERIES {
        b.append_table_row(
            "Ledger",
            &[
                text("East"),
                Number(1.),
                text(&format!("Zone {i}")),
                Number(2.),
            ],
        )?;
    }
    assert!(matches!(
        b.refresh_pivot("Totals"),
        Err(Error::LimitExceeded(_))
    ));
    assert_eq!(b.pivot("Totals").unwrap().version(), 0);
    stale(&b);
    Ok(())
}

#[test]
fn sheet_order_and_missing_caches_do_not_change_chart_bindings() -> Result<()> {
    let mut b = data()?;
    b.add_sheet("A")?;
    b.add_chart(standard()?)?;
    let mut second = standard()?;
    second.sheet = "A".into();
    second.name = "Second".into();
    b.add_chart(second)?;
    b.move_sheet(1, 0)?;
    b.recalculate()?;
    let bytes = b.to_bytes()?;
    let no_cache = replace_part_text(&bytes, CHART, |xml| {
        let mut edited = xml.to_owned();
        for tag in ["strCache", "numCache"] {
            let close = format!("</c:{tag}>");
            while let Some(i) = edited.find(&format!("<c:{tag}>")) {
                let end = edited.find(&close).unwrap() + close.len();
                edited.replace_range(i..end, "");
            }
        }
        edited
    });
    assert!(!part(&no_cache, CHART).contains("Cache"));
    let mut opened = Workbook::from_bytes(&no_cache)?;
    stale(&opened);
    opened.recalculate_incremental()?;
    for (i, expected) in b.charts().iter().enumerate() {
        let chart = &opened.charts()[i];
        assert_eq!(chart.definition(), expected.definition());
        assert_eq!(chart.current(), expected.current());
    }
    Ok(())
}

#[test]
fn chart_xml_limit_is_enforced_while_writing_and_before_inflating() -> Result<()> {
    let mut b = data()?;
    let mut d = standard()?;
    d.labels = DataLabels::default();
    let s = ChartSeries {
        name: SeriesName::Literal("Numbers".into()),
        categories: ChartRange::parse("Data!A1:A26000")?,
        values: ChartRange::parse("Data!E1:E26000")?,
    };
    d.source = ChartSource::Ranges(vec![s]);
    b.add_chart(d)?;
    b.recalculate()?;
    let bytes = b.to_bytes()?;
    let mut map = xlsx_entries(&bytes);
    for i in 2..=6 {
        map.insert(format!("xl/charts/chart{i}.xml"), vec![b' '; MAX_XML_BYTES]);
    }
    assert!(matches!(
        Workbook::from_bytes(&zip_bytes(&map, false)),
        Err(Error::LimitExceeded(_))
    ));
    drop(map);
    for row in 1..=26_000 {
        b.set_cell_value(0, CellAddr::new(row, 5)?, Number(f64::MAX))?;
    }
    b.recalculate()?;
    assert!(matches!(b.to_bytes(), Err(Error::LimitExceeded(_))));
    Ok(())
}

#[test]
fn automatic_visibility_and_sheet_edits_publish_current_charts() -> Result<()> {
    use setjoin_spreadsheet::CalcMode;
    for mode in [CalcMode::Automatic, CalcMode::AutomaticExceptTables] {
        let mut book = data()?;
        book.add_chart(standard()?)?;
        for (addr, expr) in [
            ("E1", "SUBTOTAL(109,D2:D5)"),
            ("E2", "SHEET()"),
            ("E3", "SHEETS()"),
        ] {
            book.set_formula(0, a1(addr), expr)?;
        }
        book.set_calc_mode(mode)?;
        let version = current(&book, "Revenue").version;
        assert_eq!(book.effective_value(0, a1("E1")), Some(&Number(10.)));
        book.set_row_hidden(0, 2, true)?;
        assert_eq!(book.effective_value(0, a1("E1")), Some(&Number(9.)));
        let snapshot = current(&book, "Revenue");
        assert!(snapshot.version > version);
        assert!(snapshot.series[0]
            .points
            .iter()
            .all(|point| point.index != 0));
        book.to_bytes()?;
        book.add_sheet("Last")?;
        assert_eq!(book.effective_value(0, a1("E3")), Some(&Number(2.)));
        book.insert_sheet(0, "First")?;
        assert_eq!(book.effective_value(1, a1("E2")), Some(&Number(2.)));
        assert_eq!(book.effective_value(1, a1("E3")), Some(&Number(3.)));
        let inserted = current(&book, "Revenue").version;
        book.move_sheet(1, 0)?;
        assert_eq!(book.effective_value(0, a1("E2")), Some(&Number(1.)));
        assert!(current(&book, "Revenue").version > inserted);
        book.to_bytes()?;
    }
    Ok(())
}
