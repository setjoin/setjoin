//! GridSet chart and print admission on the same protected worksheet revision.

use setjoin_spreadsheet::chart_axis_bounds::{AxisBounds, AxisScale, ValidatedAxis, MAX_TICKS};
use setjoin_spreadsheet::chart_series_budget::{ChartInput, SeriesInput};
use setjoin_spreadsheet::chart_series_budget_cap::{ChartSeriesBudgetCap, ChartUsage, SheetChart};
use setjoin_spreadsheet::charts::{
    ChartDefinition, ChartRange, ChartSeries, ChartSource, PlotValue, SeriesName,
};
use setjoin_spreadsheet::print_area_cap::{
    admit_print_area, export_checked_pdf, parse_print_area, PrintBudget,
};
use setjoin_spreadsheet::print_pdf::{
    export_workbook_pdf, import_csv_to_workbook, CsvOptions, PrintPdfError, PrintSettings, Scaling,
};
use setjoin_spreadsheet::sheet_protection_policy::{
    CellProtection, Denial, ProtectedRange, ServerAcl, SheetAction, SheetProtection,
    SheetProtectionPolicy, MAX_EDIT_RANGES,
};
use setjoin_spreadsheet::{CellAddr, CellLocation, CellValue, Error, Workbook};

const EDITOR: ServerAcl = ServerAcl {
    read: true,
    edit: true,
};
const TITLE: &str = "Data!B1";
const UNITS: SeriesInput<'static> = SeriesInput {
    categories: "Data!A2:A5",
    values: "Data!B2:B5",
    title_ref: Some(TITLE),
    points_per_position: 1,
    min: 0.0,
    max: 50.0,
};

fn data() -> Result<Workbook, PrintPdfError> {
    let mut book = import_csv_to_workbook(
        b"Day,Units\nMon,10\nTue,0\nWed,50\nThu,40\n",
        &CsvOptions::comma(),
        "Data",
    )?;
    book.set_row_hidden(0, 3, true)?;
    Ok(book)
}

fn proposal<'a>(series: &'a [SeriesInput<'a>]) -> Result<SheetChart<'a>, Error> {
    let bounds = AxisBounds {
        min: 0.0,
        max: 50.0,
        step: 10.0,
    };
    Ok(SheetChart {
        chart: ChartInput {
            axis: ValidatedAxis::new(AxisScale::Linear, bounds)?,
            series,
            has_external_data: false,
        },
        series_argb: &[],
    })
}

fn layout() -> Result<PrintSettings, PrintPdfError> {
    Ok(PrintSettings {
        sheet_name: Some("Data".into()),
        area: Some(parse_print_area("$A$1:$B$5")?),
        repeat_rows: Some((1, 1)),
        row_breaks: vec![4],
        max_pages: 2,
        max_printed_cells: 12,
        ..PrintSettings::default()
    })
}

#[test]
fn granted_edit_refreshes_the_chart_and_printed_values_after_reopen() -> Result<(), PrintPdfError> {
    let mut book = data()?;
    let cap = ChartSeriesBudgetCap {
        max_charts_per_sheet: 1,
        max_series_per_chart: 1,
        max_points_per_sheet: 4,
    };
    let usage = cap.check_sheet(&book, 0, &[proposal(&[UNITS])?])?;
    assert_eq!(usage.plotted_points, 4);
    assert!(book.charts().is_empty());
    let series = ChartSeries {
        name: SeriesName::Cell(ChartRange::parse(TITLE)?),
        categories: ChartRange::parse(UNITS.categories)?,
        values: ChartRange::parse(UNITS.values)?,
    };
    book.add_chart(ChartDefinition::new(
        "Daily",
        "Data",
        CellAddr::from_a1("D2")?,
        ChartSource::Ranges(vec![series]),
    ))?;
    book.recalculate()?;
    let initial = book.charts()[0].current().expect("initial chart");
    assert_eq!(initial.series[0].points[2].value, PlotValue::Number(40.0));

    // The editor checks the decoded policy before writing to the workbook.
    let target = CellLocation {
        sheet_index: 0,
        address: CellAddr::from_a1("B5")?,
    };
    let grants = [ProtectedRange {
        sheet_index: 0,
        first: target.address,
        last: target.address,
        granted: true,
    }];
    let flags = SheetProtection {
        sheet: true,
        objects: true,
        ..SheetProtection::default()
    };
    let policy = SheetProtectionPolicy::new(EDITOR, 0, flags, &grants)?;
    let locked = CellProtection::default();
    let adjacent = CellLocation {
        address: CellAddr::from_a1("B4")?,
        ..target
    };
    assert_eq!(
        policy.cell_capabilities(adjacent, locked).edit,
        Err(Denial::LockedCell)
    );
    assert_eq!(
        policy.check_action(SheetAction::EditObjects),
        Err(Denial::SheetProtection)
    );
    assert_eq!(policy.cell_capabilities(target, locked).edit, Ok(()));
    book.set_cell_value(0, target.address, CellValue::Number(35.0))?;
    assert!(book.charts()[0].current().is_none());
    book.recalculate_incremental()?;
    let refreshed = book.charts()[0].current().expect("updated chart");
    assert_eq!(refreshed.series[0].points[2].value, PlotValue::Number(35.0));

    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    assert!(reopened.charts()[0].current().is_none());
    reopened.recalculate()?;
    let current = reopened.charts()[0].current().expect("refreshed chart");
    assert_eq!(current.series, refreshed.series);
    let points = &current.series[0].points;
    assert_eq!(current.series[0].name, "Units");
    assert_eq!(
        points.iter().map(|p| p.index).collect::<Vec<_>>(),
        [0, 2, 3]
    );
    assert_eq!(points[2].value, PlotValue::Number(35.0));

    let settings = layout()?;
    let pdf = export_checked_pdf(&reopened, 0, &settings)?;
    assert_eq!(pdf.page_count(), 2);
    assert_eq!(pdf.diagnostics.hidden_rows, [3]);
    assert_eq!(pdf.diagnostics.excluded_cells, 2);
    assert_eq!(pdf.diagnostics.printed_cells, 10);
    let content = String::from_utf8_lossy(&pdf.bytes);
    assert_eq!(content.matches("(Units) Tj").count(), 2);
    assert!(content.contains("(35) Tj"));
    assert!(!content.contains("(Tue) Tj"));
    Ok(())
}

#[test]
fn sheet_caps_charge_repeated_ranges_and_reject_overflow() -> Result<(), PrintPdfError> {
    let book = data()?;
    let expanded = SeriesInput {
        points_per_position: 2,
        ..UNITS
    };
    let pair = [UNITS, expanded];
    let charts = [proposal(&pair)?; 2];
    let cap = ChartSeriesBudgetCap {
        max_charts_per_sheet: 2,
        max_series_per_chart: 2,
        max_points_per_sheet: 24,
    };
    assert_eq!(
        cap.check_sheet(&book, 0, &charts)?,
        ChartUsage {
            charts: 2,
            series: 4,
            plotted_points: 24,
        }
    );
    for tighter in [
        ChartSeriesBudgetCap {
            max_charts_per_sheet: 1,
            ..cap
        },
        ChartSeriesBudgetCap {
            max_series_per_chart: 1,
            ..cap
        },
        ChartSeriesBudgetCap {
            max_points_per_sheet: 23,
            ..cap
        },
    ] {
        assert!(matches!(
            tighter.check_sheet(&book, 0, &charts),
            Err(Error::LimitExceeded(_))
        ));
    }
    let overflow = SeriesInput {
        points_per_position: usize::MAX,
        ..UNITS
    };
    assert!(matches!(
        cap.check_sheet(&book, 0, &[charts[0], proposal(&[overflow])?]),
        Err(Error::LimitExceeded(_))
    ));
    let external = SeriesInput {
        values: "[1]Data!B2:B5",
        ..UNITS
    };
    assert!(matches!(
        cap.check_sheet(&book, 0, &[charts[0], proposal(&[external])?]),
        Err(Error::Unsupported(_))
    ));
    assert!(book.charts().is_empty());
    Ok(())
}

#[test]
fn raw_points_and_sheet_admission_agree_on_a_hidden_zero() -> Result<(), PrintPdfError> {
    let book = data()?;
    let mut values = Vec::new();
    for row in 2..=5 {
        let CellValue::Number(value) = book.evaluate_cell(0, CellAddr::new(row, 2)?)? else {
            return Err(PrintPdfError::Invalid("expected numeric units".into()));
        };
        values.push(value);
    }
    assert_eq!(values, [10.0, 0.0, 50.0, 40.0]);
    let bounds = AxisBounds {
        min: 0.0,
        max: f64::from(MAX_TICKS - 1),
        step: 1.0,
    };
    let linear = ValidatedAxis::new(AxisScale::Linear, bounds)?;
    assert_eq!(linear.tick_count(), MAX_TICKS);
    assert!(matches!(
        ValidatedAxis::new(
            AxisScale::Linear,
            AxisBounds {
                max: f64::from(MAX_TICKS),
                ..bounds
            }
        ),
        Err(Error::LimitExceeded(_))
    ));
    let cap = ChartSeriesBudgetCap::default();
    let mut input = proposal(&[UNITS])?;
    input.chart.axis = linear;
    let usage = cap.check_sheet(&book, 0, &[input])?;
    assert_eq!(
        linear.validate_series(&[&values])?[0].len(),
        usage.plotted_points
    );

    let log = ValidatedAxis::new(
        AxisScale::Logarithmic { base: 10.0 },
        AxisBounds {
            min: 1.0,
            max: 100.0,
            step: 1.0,
        },
    )?;
    input.chart.axis = log;
    assert!(matches!(
        log.validate_series(&[&values]),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        cap.check_sheet(&book, 0, &[input]),
        Err(Error::Invalid(_))
    ));
    Ok(())
}

#[test]
fn hidden_break_cannot_bypass_checked_page_or_cell_limits() -> Result<(), PrintPdfError> {
    let book = data()?;
    let settings = PrintSettings {
        row_breaks: vec![3],
        ..layout()?
    };
    // Charge four body rows plus the two copies of the title row.
    assert_eq!(
        admit_print_area(&book, 0, &settings)?,
        PrintBudget {
            pages_down: 2,
            pages_across: 1,
            pages: 2,
            printed_cells: 12,
        }
    );
    let pdf = export_checked_pdf(&book, 0, &settings)?;
    assert_eq!(pdf.page_count(), 1);
    assert_eq!(pdf.diagnostics.printed_cells, 8);
    for tighter in [
        PrintSettings {
            max_pages: 1,
            ..settings.clone()
        },
        PrintSettings {
            max_printed_cells: 11,
            ..settings.clone()
        },
    ] {
        // The renderer alone discards the break on the hidden row.
        assert_eq!(export_workbook_pdf(&book, &tighter)?.page_count(), 1);
        assert!(matches!(
            export_checked_pdf(&book, 0, &tighter),
            Err(PrintPdfError::LimitExceeded(_))
        ));
    }
    let impossible = PrintSettings {
        scaling: Scaling::fit_to_height(1),
        ..settings
    };
    assert!(matches!(
        export_checked_pdf(&book, 0, &impossible),
        Err(PrintPdfError::Layout(_))
    ));
    Ok(())
}

#[test]
fn print_selection_and_edit_grants_stay_on_their_own_sheet() -> Result<(), PrintPdfError> {
    let mut book = data()?;
    let other = book.add_sheet("Other")?;
    let settings = layout()?;
    assert!(matches!(
        export_checked_pdf(&book, other, &settings),
        Err(PrintPdfError::Invalid(_))
    ));
    let area = settings.area.expect("explicit area");
    let grant = ProtectedRange {
        sheet_index: 0,
        first: area.start(),
        last: area.end(),
        granted: true,
    };
    let flags = SheetProtection {
        sheet: true,
        select_locked_cells: true,
        ..SheetProtection::default()
    };
    let target = CellLocation {
        sheet_index: 0,
        address: area.end(),
    };
    let style = CellProtection {
        locked: true,
        hidden: true,
    };
    let grants = [grant];
    let policy = SheetProtectionPolicy::new(EDITOR, 0, flags, &grants)?;
    let caps = policy.cell_capabilities(target, style);
    assert_eq!(caps.read_value, Ok(()));
    assert_eq!(caps.edit, Ok(()));
    assert_eq!(caps.view_formula, Err(Denial::HiddenFormula));
    assert_eq!(caps.select, Err(Denial::SheetProtection));
    let foreign = CellLocation {
        sheet_index: other,
        ..target
    };
    let denied = policy.cell_capabilities(foreign, style);
    assert_eq!(denied.read_value, Err(Denial::WrongSheet));
    assert_eq!(denied.edit, Err(Denial::WrongSheet));
    let viewer = ServerAcl {
        edit: false,
        ..EDITOR
    };
    let read_only = SheetProtectionPolicy::new(viewer, 0, flags, &grants)?;
    assert_eq!(
        read_only.cell_capabilities(target, style).edit,
        Err(Denial::EditAccess)
    );
    let mixed = [
        grant,
        ProtectedRange {
            sheet_index: other,
            ..grant
        },
    ];
    assert!(matches!(
        SheetProtectionPolicy::new(EDITOR, 0, flags, &mixed),
        Err(Error::Invalid(_))
    ));
    Ok(())
}

#[test]
fn last_grid_cell_is_printable_and_only_the_final_grant_unlocks_it() -> Result<(), PrintPdfError> {
    let area = parse_print_area("$XFD$1048576")?;
    let last = CellAddr::new(CellAddr::MAX_ROW, CellAddr::MAX_COLUMN)?;
    assert_eq!((area.start(), area.end()), (last, last));
    for bad in ["XFE1048576", "XFD1048577", "XFD1048576:A1", "Data!B2:B5"] {
        assert!(matches!(
            parse_print_area(bad),
            Err(PrintPdfError::Invalid(_))
        ));
    }
    let flags = SheetProtection {
        sheet: true,
        ..SheetProtection::default()
    };
    let target = CellLocation {
        sheet_index: 0,
        address: last,
    };
    let denied = ProtectedRange {
        sheet_index: 0,
        first: last,
        last,
        granted: false,
    };
    let mut ranges = vec![denied; MAX_EDIT_RANGES - 1];
    let locked = CellProtection::default();
    let policy = SheetProtectionPolicy::new(EDITOR, 0, flags, &ranges)?;
    assert_eq!(
        policy.cell_capabilities(target, locked).edit,
        Err(Denial::LockedCell)
    );
    ranges.push(ProtectedRange {
        granted: true,
        ..denied
    });
    let policy = SheetProtectionPolicy::new(EDITOR, 0, flags, &ranges)?;
    assert_eq!(policy.cell_capabilities(target, locked).edit, Ok(()));
    let mut book = Workbook::new();
    book.set_cell_value(0, last, CellValue::Number(9.0))?;
    let settings = PrintSettings {
        area: Some(area),
        max_pages: 1,
        max_printed_cells: 1,
        ..PrintSettings::default()
    };
    let pdf = export_checked_pdf(&book, 0, &settings)?;
    assert_eq!(pdf.diagnostics.print_area, area);
    assert_eq!(pdf.diagnostics.printed_cells, 1);
    ranges.push(denied);
    assert!(matches!(
        SheetProtectionPolicy::new(EDITOR, 0, flags, &ranges),
        Err(Error::LimitExceeded(_))
    ));
    Ok(())
}
