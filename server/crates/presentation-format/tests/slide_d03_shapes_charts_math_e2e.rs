//! D03 (#1033) mixed-object edits through the in-memory slide registry.

use setjoin_presentation_format::{
    duplicate_slide_objects, Bounds, ChartError, ChartKind, ChartSeries, ConnectorAnchor,
    ConnectorEndpoint, ConnectorObject, ConnectorRouting, ConnectorSide, CopyDetachDiagnostic,
    DetachReason, EditableChart, EditableFormula, EditableTable, FormulaDisplayMode, FormulaError,
    FormulaSyntax, GeometryError, ObjectError, ObjectId, ObjectRegistry, Point, ShapeFill,
    ShapeGeometry, ShapeObject, SlideId, SlideObject, TableError, TableRange,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Panel {
    group: ObjectId,
    label: ObjectId,
    table: ObjectId,
    chart: ObjectId,
    equation: ObjectId,
}

fn speed_slide(id: SlideId) -> TestResult<(ObjectRegistry, Panel)> {
    let mut slide = ObjectRegistry::new(id);
    let label = ShapeObject::new(
        slide.mint_meta("Heading")?,
        ShapeGeometry::Rectangle,
        Bounds::new(10, 10, 300, 30)?,
        ShapeFill::None,
        "Speed",
    );
    let label = slide.insert_object(SlideObject::Shape(label))?;

    let mut table = EditableTable::new(
        slide.mint_meta("Readings")?,
        Bounds::new(10, 50, 130, 80)?,
        2,
        3,
    )?;
    table.edit_cell_text(0, 1, "Trials")?;
    table.merge_cells(TableRange::new(0, 1, 0, 2)?)?;
    table.edit_cell_text(1, 0, "m/s")?;
    table.edit_cell_text(1, 1, "4")?;
    table.edit_cell_text(1, 2, "6")?;
    let table = slide.insert_object(SlideObject::Table(table))?;

    let mut chart = EditableChart::new(
        slide.mint_meta("Plot")?.with_alt_text("Speed by trial"),
        Bounds::new(160, 50, 150, 80)?,
        ChartKind::Column,
        "Speed (m/s)",
        vec!["A".into(), "B".into()],
    );
    chart
        .add_series(ChartSeries::new("Measured", vec![4.0, 6.0]).with_source_ref("Trials!B2:C2"))?;
    chart.add_series(ChartSeries::new("Target", vec![5.0, 5.0]))?;
    let chart = slide.insert_object(SlideObject::Chart(chart))?;

    let mut equation = EditableFormula::new(
        slide.mint_meta("Definition")?,
        Bounds::new(10, 140, 130, 40)?,
        FormulaSyntax::Latex,
        r"v = \frac{d}{t}",
    )?;
    equation.set_display_mode(FormulaDisplayMode::Display);
    equation.set_cached_preview(Some("v = d/t".into()));
    let equation = slide.insert_object(SlideObject::Formula(equation))?;

    let group = slide.group_objects(&[label, table, chart, equation])?;
    slide.reorder_reading_order(&[group, label, equation, table, chart])?;
    Ok((
        slide,
        Panel {
            group,
            label,
            table,
            chart,
            equation,
        },
    ))
}

#[test]
fn copied_panel_can_be_revised_and_duplicated_without_changing_the_source() -> TestResult {
    let (source, panel) = speed_slide(SlideId(256))?;
    let original = source.clone();
    let mut slide = ObjectRegistry::new(SlideId(257));
    let copy = source.copy_selection_to(&[panel.group], &mut slide)?;
    let group = copy.id_map[&panel.group];
    let label = copy.id_map[&panel.label];
    let table = copy.id_map[&panel.table];
    let chart = copy.id_map[&panel.chart];
    let equation = copy.id_map[&panel.equation];
    assert_eq!(slide.root_ids(), [group]);
    assert_eq!(
        slide.z_order_sequence()?,
        [label, table, chart, equation, group]
    );
    assert_eq!(
        slide.reading_order_sequence()?,
        [group, label, equation, table, chart]
    );
    for id in copy.id_map.values() {
        assert!(!source.contains(*id));
    }

    slide.move_by(group, 20, -10)?;
    let Some(SlideObject::Shape(heading)) = slide.get_mut(label) else {
        panic!("missing copied heading");
    };
    heading.geometry = ShapeGeometry::RoundedRectangle;
    heading.fill = ShapeFill::Solid("205080".into());
    heading.text = "Mean speed".into();
    heading.rotation_deg = -5;

    let readings = slide.table_mut(table)?;
    assert_eq!(readings.cell_text(0, 2)?, "Trials");
    readings.split_cell(0, 2)?;
    assert_eq!(readings.cell_text(0, 2)?, "");
    readings.edit_cell_text(0, 1, "A")?;
    readings.edit_cell_text(0, 2, "B")?;
    readings.edit_cell_text(1, 2, "8")?;

    let plot = slide.chart_mut(chart)?;
    let mut measured = plot.series[0].clone();
    measured.values[1] = 8.0;
    plot.update_series(0, measured)?;
    plot.rename_series(0, "Revised")?;
    assert_eq!(
        plot.remove_series(1)?,
        ChartSeries::new("Target", vec![5.0, 5.0])
    );
    plot.add_series(ChartSeries::new("Mean", vec![6.0, 6.0]))?;

    let math = slide.formula_mut(equation)?;
    assert_eq!(math.text, r"v = \frac{d}{t}");
    assert_eq!(math.cached_preview.as_deref(), Some("v = d/t"));
    math.set_text(r"\bar{v} = \frac{4 + 8}{2} = 6")?;
    assert_eq!(math.cached_preview, None);

    let duplicate = duplicate_slide_objects(&mut slide, &[group])?;
    let ids = &duplicate.id_map;
    assert_eq!(slide.root_ids(), [group, ids[&group]]);
    let Some(SlideObject::Group(duplicate_group)) = slide.get(ids[&group]) else {
        panic!("missing duplicated group");
    };
    assert_eq!(duplicate_group.bounds, Bounds::new(30, 0, 300, 170)?);
    assert_eq!(
        duplicate_group.children,
        [ids[&label], ids[&table], ids[&chart], ids[&equation]]
    );
    let Some(SlideObject::Shape(heading)) = slide.get(ids[&label]) else {
        panic!("missing duplicated heading");
    };
    assert_eq!(heading.bounds, Bounds::new(30, 0, 300, 30)?);
    assert_eq!(heading.geometry, ShapeGeometry::RoundedRectangle);
    assert_eq!(heading.fill, ShapeFill::Solid("205080".into()));
    assert_eq!(heading.text, "Mean speed");
    assert_eq!(heading.rotation_deg, -5);

    let readings = slide.table(ids[&table])?;
    assert_eq!(readings.bounds, Bounds::new(30, 40, 130, 80)?);
    assert_eq!(readings.owner_of(0, 2)?, (0, 2));
    assert_eq!(readings.cell_text(0, 1)?, "A");
    assert_eq!(readings.cell_text(0, 2)?, "B");
    assert_eq!(readings.cell_text(1, 2)?, "8");
    let plot = slide.chart(ids[&chart])?;
    assert_eq!(plot.bounds, Bounds::new(180, 40, 150, 80)?);
    assert_eq!(plot.meta.alt_text.as_deref(), Some("Speed by trial"));
    assert_eq!(plot.categories, ["A", "B"]);
    assert_eq!(
        plot.series,
        [
            ChartSeries::new("Revised", vec![4.0, 8.0]).with_source_ref("Trials!B2:C2"),
            ChartSeries::new("Mean", vec![6.0, 6.0]),
        ]
    );
    let math = slide.formula(ids[&equation])?;
    assert_eq!(math.bounds, Bounds::new(30, 130, 130, 40)?);
    assert_eq!(math.syntax, FormulaSyntax::Latex);
    assert_eq!(math.display_mode, FormulaDisplayMode::Display);
    assert_eq!(math.text, r"\bar{v} = \frac{4 + 8}{2} = 6");
    assert_eq!(math.cached_preview, None);
    slide.validate()?;
    assert_eq!(source, original);
    Ok(())
}

#[test]
fn rejected_edits_preserve_the_entire_group_and_cached_equation() -> TestResult {
    let (mut slide, panel) = speed_slide(SlideId(256))?;
    let before = slide.clone();
    // The heading and table translate successfully before the chart overflows.
    assert_eq!(
        slide.move_by(panel.group, i64::MAX - 100, 0),
        Err(ObjectError::Geometry {
            object: Some(panel.chart),
            error: GeometryError::Overflow,
        })
    );
    assert_eq!(slide, before);
    assert_eq!(
        slide.table_mut(panel.table)?.edit_cell_text(0, 2, "B"),
        Err(TableError::CoveredCell { row: 0, col: 2 })
    );
    assert_eq!(slide, before);
    assert_eq!(
        slide
            .chart_mut(panel.chart)?
            .update_series(1, ChartSeries::new("Bad", vec![5.0, f64::NAN])),
        Err(ChartError::InvalidValue {
            series: 1,
            value_index: 1,
        })
    );
    assert_eq!(slide, before);
    assert_eq!(
        slide.formula_mut(panel.equation)?.set_text(" \n\t"),
        Err(FormulaError::EmptyText)
    );
    assert_eq!(slide, before);
    Ok(())
}

#[test]
fn invalid_children_block_group_copy_into_an_existing_slide() -> TestResult {
    let (source, panel) = speed_slide(SlideId(256))?;
    let (mut target, existing) = speed_slide(SlideId(257))?;
    let before = target.clone();
    let mut rejected = |invalid: &ObjectRegistry, expected: ObjectError| {
        assert_eq!(
            invalid.copy_selection_to(&[panel.group], &mut target),
            Err(expected)
        );
        assert_eq!(target, before);
    };

    let mut invalid = source.clone();
    let Some(SlideObject::Shape(shape)) = invalid.get_mut(panel.label) else {
        panic!("missing heading");
    };
    shape.rotation_deg = 361;
    rejected(
        &invalid,
        ObjectError::InvalidRotation {
            object: panel.label,
            degrees: 361,
        },
    );

    let mut invalid = source.clone();
    invalid.table_mut(panel.table)?.cells[2].text = "hidden".into();
    rejected(
        &invalid,
        ObjectError::Table {
            object: panel.table,
            error: TableError::CoveredCellHasText { row: 0, col: 2 },
        },
    );

    let mut invalid = source.clone();
    invalid.chart_mut(panel.chart)?.series[1].values.push(5.0);
    rejected(
        &invalid,
        ObjectError::Chart {
            object: panel.chart,
            error: ChartError::SeriesLengthMismatch {
                series: 1,
                expected: 2,
                actual: 3,
            },
        },
    );

    let mut invalid = source.clone();
    invalid.formula_mut(panel.equation)?.text.clear();
    rejected(
        &invalid,
        ObjectError::Formula {
            object: panel.equation,
            error: FormulaError::EmptyText,
        },
    );

    let copy = source.copy_selection_to(&[panel.group], &mut target)?;
    assert_eq!(target.len(), before.len() + source.len());
    assert_eq!(
        target.root_ids(),
        [existing.group, copy.id_map[&panel.group]]
    );
    target.validate()?;
    Ok(())
}

#[test]
fn partial_copy_detaches_the_omitted_table_at_its_moved_edge() -> TestResult {
    let (mut source, panel) = speed_slide(SlideId(256))?;
    let link = ConnectorObject::new(source.mint_meta("Data link")?, ConnectorRouting::Straight);
    let link = source.insert_object(SlideObject::Connector(link))?;
    source.connect_objects(
        link,
        ConnectorEndpoint::object(source.slide_id(), panel.table, 1),
        ConnectorEndpoint::object(source.slide_id(), panel.chart, 3),
    )?;
    source.move_by(panel.group, 30, 20)?;
    // The target already has a table with the same numeric id as the omitted table.
    let (mut target, existing) = speed_slide(SlideId(257))?;
    assert_eq!(existing.table, panel.table);
    let copy = source.copy_selection_to(&[link, panel.chart], &mut target)?;
    let copied_link = copy.id_map[&link];
    let copied_chart = copy.id_map[&panel.chart];
    assert_eq!(copy.copied_roots, [copied_chart, copied_link]);
    assert_eq!(
        copy.diagnostics,
        [CopyDetachDiagnostic {
            copied_connector: copied_link,
            source_connector: link,
            side: ConnectorSide::Start,
            previous: ConnectorAnchor::Object {
                object: panel.table,
                site_index: 1,
            },
            detached_to: Point::new(170, 110),
            reason: DetachReason::TargetOutsideSelection,
        }]
    );
    let Some(SlideObject::Connector(connector)) = target.get(copied_link) else {
        panic!("missing copied connector");
    };
    assert_eq!(
        connector.start,
        Some(ConnectorAnchor::Free(Point::new(170, 110)))
    );
    assert_eq!(
        connector.end,
        Some(ConnectorAnchor::Object {
            object: copied_chart,
            site_index: 3,
        })
    );
    target.validate()?;
    Ok(())
}
