use super::*;
use crate::pptx_coauthor_policy::DeckScope;
use setjoin_contracts::ids::{NodeId, VersionId};
use setjoin_presentation_format::objects::{
    duplicate_slide_objects, AlignMode, AlignReference, Bounds, ChartError, ChartKind, ChartSeries,
    ConnectorAnchor, ConnectorEndpoint, ConnectorObject, ConnectorRouting, ConnectorSide,
    EditableChart, EditableFormula, EditableTable, FormulaSyntax, Point, ShapeObject, TableRange,
    UnsupportedEmbedded,
};

const A: SlideId = SlideId(256);
const B: SlideId = SlideId(257);

fn version() -> DeckVersion {
    DeckVersion {
        scope: DeckScope {
            tenant_id: 1,
            deck_id: NodeId::new(2).unwrap(),
            source_version: VersionId::new(3).unwrap(),
        },
        revision: 4,
    }
}

fn snapshot(objects: &ObjectRegistry) -> Snapshot<'_> {
    Snapshot {
        version: version(),
        objects,
    }
}

fn request(selection: &[ObjectId]) -> CopyRequest<'_> {
    CopyRequest {
        version: version(),
        source: A,
        target: B,
        selection,
    }
}

fn duplicate(objects: &ObjectRegistry, selection: &[ObjectId]) -> Result<CopyPlan, Error> {
    let copy = CopyRequest {
        target: A,
        ..request(selection)
    };
    plan_copy(copy, snapshot(objects), snapshot(objects))
}

fn bounds(x: i64) -> Bounds {
    Bounds::new(x, 0, 20, 10).unwrap()
}

fn shape(objects: &mut ObjectRegistry, x: i64) -> ObjectId {
    let meta = objects.mint_meta("box").unwrap().with_alt_text("process");
    let shape = ShapeObject::new(
        meta,
        ShapeGeometry::Rectangle,
        bounds(x),
        ShapeFill::None,
        "step",
    );
    objects.insert_object(SlideObject::Shape(shape)).unwrap()
}

fn connect(objects: &mut ObjectRegistry, from: ObjectId, to: ObjectId) -> ObjectId {
    let meta = objects.mint_meta("link").unwrap();
    let link = ConnectorObject::new(meta, ConnectorRouting::Elbow);
    let id = objects.insert_object(SlideObject::Connector(link)).unwrap();
    objects
        .connect_objects(
            id,
            ConnectorEndpoint::object(A, from, 1),
            ConnectorEndpoint::object(A, to, 3),
        )
        .unwrap();
    id
}

fn chart(objects: &mut ObjectRegistry) -> ObjectId {
    let meta = objects.mint_meta("trend").unwrap();
    let mut chart = EditableChart::new(meta, bounds(50), ChartKind::Line, "Q1", vec!["Jan".into()]);
    chart
        .add_series(ChartSeries::new("units", vec![2.5]).with_source_ref("Sheet1!A1"))
        .unwrap();
    objects.insert_object(SlideObject::Chart(chart)).unwrap()
}

#[test]
fn moved_groups_keep_layers_reading_order_and_internal_sites_across_slides() {
    let mut source = ObjectRegistry::new(A);
    let a = shape(&mut source, 0);
    let b = shape(&mut source, 30);
    let c = shape(&mut source, 60);
    source.set_decorative(b, true).unwrap();
    let inner = source.group_objects(&[a, b]).unwrap();
    source.move_by(inner, 10, 5).unwrap();
    source
        .align_objects(&[inner, c], AlignMode::Top, AlignReference::SelectionBounds)
        .unwrap();
    let outer = source.group_objects(&[inner, c]).unwrap();
    let edge = connect(&mut source, b, c);
    source
        .reorder_reading_order(&[outer, c, inner, b, a, edge])
        .unwrap();

    let mut target = ObjectRegistry::new(B);
    let old = shape(&mut target, 120);
    let plan = plan_copy(
        request(&[edge, outer]),
        snapshot(&source),
        snapshot(&target),
    )
    .unwrap();
    let mapped = |id| *plan.report().id_map.get(&id).unwrap();
    let result = plan.target();
    assert_eq!(result.get(old), target.get(old));
    assert_eq!(target.len(), 1);
    assert!(plan
        .report()
        .id_map
        .values()
        .all(|id| !source.contains(*id)));
    assert_eq!(
        result.reading_order_sequence().unwrap(),
        [
            old,
            mapped(outer),
            mapped(c),
            mapped(inner),
            mapped(b),
            mapped(a),
            mapped(edge)
        ]
    );
    let mut layers = vec![old];
    layers.extend(source.z_order_sequence().unwrap().into_iter().map(mapped));
    assert_eq!(result.z_order_sequence().unwrap(), layers);
    assert_eq!(result.get(mapped(a)).unwrap().bounds(), Some(bounds(10)));
    assert_eq!(result.get(mapped(a)).unwrap().alt_text(), Some("process"));
    assert!(result.get(mapped(b)).unwrap().decorative());
    assert!(
        matches!(result.get(mapped(outer)), Some(SlideObject::Group(g))
        if g.children == [mapped(inner), mapped(c)])
    );
    assert!(
        matches!(result.get(mapped(edge)), Some(SlideObject::Connector(link))
        if link.start == Some(ConnectorAnchor::Object { object: mapped(b), site_index: 1 })
        && link.end == Some(ConnectorAnchor::Object { object: mapped(c), site_index: 3 }))
    );

    let mut changed = result.clone();
    changed
        .connect_objects(
            mapped(edge),
            ConnectorEndpoint::object(B, old, 1),
            ConnectorEndpoint::object(B, mapped(c), 3),
        )
        .unwrap();
    assert_eq!(
        plan.verify(snapshot(&changed)),
        Err(Error::Changed(mapped(edge)))
    );
    let mut shifted = result.clone();
    shifted.move_by(old, 1, 0).unwrap();
    assert_eq!(plan.verify(snapshot(&shifted)), Err(Error::Changed(old)));
    let mut raised = result.clone();
    raised.get_mut(mapped(a)).unwrap().meta_mut().z_order = 100;
    assert_eq!(
        plan.verify(snapshot(&raised)),
        Err(Error::Changed(mapped(a)))
    );
}

#[test]
fn partial_selection_reports_the_lost_endpoint_without_mutation() {
    let mut source = ObjectRegistry::new(A);
    let a = shape(&mut source, 0);
    let b = shape(&mut source, 30);
    let edge = connect(&mut source, a, b);
    let before = source.clone();
    assert!(
        matches!(duplicate(&source, &[a, edge]), Err(Error::WouldDetach(d))
        if d.source_connector == edge && d.side == ConnectorSide::End
        && d.detached_to == Point::new(30, 5))
    );
    assert_eq!(source, before);
    if let Some(SlideObject::Connector(link)) = source.get_mut(edge) {
        link.end = None;
    }
    assert_eq!(
        duplicate(&source, &[a, b, edge]).unwrap_err(),
        Error::InvalidObject(edge)
    );
}

#[test]
fn duplicate_keeps_editable_payloads_and_rejects_valid_but_lossy_results() {
    let mut source = ObjectRegistry::new(A);
    let mut table =
        EditableTable::new(source.mint_meta("cells").unwrap(), bounds(0), 2, 2).unwrap();
    table.edit_cell_text(0, 0, "total").unwrap();
    table
        .merge_cells(TableRange::new(0, 0, 0, 1).unwrap())
        .unwrap();
    let grid = source.insert_object(SlideObject::Table(table)).unwrap();
    let plot = chart(&mut source);
    let mut formula = EditableFormula::new(
        source.mint_meta("math").unwrap(),
        bounds(80),
        FormulaSyntax::Latex,
        "x^2",
    )
    .unwrap();
    formula.set_cached_preview(Some("square".into()));
    let math = source.insert_object(SlideObject::Formula(formula)).unwrap();

    let selection = [grid, plot, math];
    let plan = duplicate(&source, &selection).unwrap();
    let mut candidate = source.clone();
    let report = duplicate_slide_objects(&mut candidate, &selection).unwrap();
    assert_eq!(&report, plan.report());
    plan.verify(snapshot(&candidate)).unwrap();
    let [cells, series, equation] = selection.map(|id| *report.id_map.get(&id).unwrap());
    assert_eq!(
        candidate.table(cells).unwrap().owner_of(0, 1).unwrap(),
        (0, 0)
    );
    assert_eq!(
        candidate.chart(series).unwrap().series,
        source.chart(plot).unwrap().series
    );
    assert_eq!(candidate.formula(equation).unwrap().text, "x^2");

    let mut split = candidate.clone();
    split.table_mut(cells).unwrap().split_cell(0, 0).unwrap();
    assert_eq!(plan.verify(snapshot(&split)), Err(Error::Changed(cells)));
    let mut edited = candidate.clone();
    edited
        .chart_mut(series)
        .unwrap()
        .update_series(0, ChartSeries::new("units", vec![4.0]))
        .unwrap();
    assert_eq!(plan.verify(snapshot(&edited)), Err(Error::Changed(series)));
    candidate
        .formula_mut(equation)
        .unwrap()
        .set_text("x^3")
        .unwrap();
    assert!(candidate
        .formula(equation)
        .unwrap()
        .cached_preview
        .is_none());
    assert_eq!(
        plan.verify(snapshot(&candidate)),
        Err(Error::Changed(equation))
    );
    candidate.formula_mut(equation).unwrap().text.clear();
    assert!(matches!(
        plan.verify(snapshot(&candidate)),
        Err(Error::Model(ObjectError::Formula { .. }))
    ));
    split
        .table_mut(cells)
        .unwrap()
        .cells
        .first_mut()
        .unwrap()
        .col_span = usize::MAX;
    assert!(matches!(
        plan.verify(snapshot(&split)),
        Err(Error::Model(ObjectError::Table { .. }))
    ));
}

#[test]
fn embedded_objects_have_explicit_read_only_fallback_and_cannot_disappear() {
    let mut source = ObjectRegistry::new(A);
    let meta = source.mint_meta("legacy").unwrap().with_alt_text("Diagram");
    let embedded = UnsupportedEmbedded::new(
        meta,
        "Legacy.Draw",
        "application/example",
        None,
        "Unsupported format",
    );
    let id = source
        .insert_object(SlideObject::UnsupportedEmbedded(embedded))
        .unwrap();
    let plan = duplicate(&source, &[id]).unwrap();
    let copy = *plan.report().id_map.get(&id).unwrap();
    let notices: Vec<_> = plan.degradations().collect();
    assert!(
        matches!(notices.as_slice(), [notice] if notice.object_id == copy && !notice.editable
        && notice.fallback_alt_text.as_deref() == Some("Diagram") && notice.reason == "Unsupported format")
    );
    assert_eq!(
        plan.verify(snapshot(&source)),
        Err(Error::ObjectCountMismatch)
    );
    let mut changed = plan.target().clone();
    changed.set_alt_text(copy, None).unwrap();
    assert_eq!(plan.verify(snapshot(&changed)), Err(Error::Changed(copy)));
    let mut reordered = plan.target().clone();
    reordered.reorder_reading_order(&[copy, id]).unwrap();
    assert!(matches!(
        plan.verify(snapshot(&reordered)),
        Err(Error::Changed(_))
    ));
    if let Some(SlideObject::UnsupportedEmbedded(item)) = source.get_mut(id) {
        item.reason = "  ".into();
    }
    assert_eq!(
        duplicate(&source, &[id]).unwrap_err(),
        Error::InvalidObject(id)
    );
}

#[test]
fn matching_registry_cannot_legitimize_an_out_of_range_slide_id() {
    for id in [255, 2_147_483_648] {
        let slide = SlideId(id);
        let objects = ObjectRegistry::new(slide);
        assert_eq!(
            snapshot(&objects).check_scope(version(), slide),
            Err(Error::WrongScope)
        );
    }
}

#[test]
fn scope_checks_cover_both_inputs_and_candidate_even_with_colliding_ids() {
    let mut source = ObjectRegistry::new(A);
    let id = shape(&mut source, 0);
    let mut target = ObjectRegistry::new(B);
    assert_eq!(shape(&mut target, 80), id);
    let selection = [id];
    let req = request(&selection);
    let plan = plan_copy(req, snapshot(&source), snapshot(&target)).unwrap();
    let base = version().scope;
    for scope in [
        DeckScope {
            tenant_id: 2,
            ..base
        },
        DeckScope {
            deck_id: NodeId::new(9).unwrap(),
            ..base
        },
        DeckScope {
            source_version: VersionId::new(5).unwrap(),
            ..base
        },
    ] {
        let other = DeckVersion { scope, ..version() };
        let wrong = Snapshot {
            version: other,
            objects: &target,
        };
        assert_eq!(
            plan_copy(req, snapshot(&source), wrong).unwrap_err(),
            Error::WrongScope
        );
        assert_eq!(
            plan.verify(Snapshot {
                objects: plan.target(),
                ..wrong
            }),
            Err(Error::WrongScope)
        );
    }
    let mut stale = snapshot(&source);
    stale.version.revision = 2;
    assert_eq!(
        plan_copy(req, stale, snapshot(&target)).unwrap_err(),
        Error::WrongScope
    );
    assert_eq!(
        plan_copy(req, snapshot(&target), snapshot(&source)).unwrap_err(),
        Error::WrongScope
    );
    let mut conflicting = source.clone();
    conflicting.move_by(id, 1, 0).unwrap();
    assert_eq!(
        plan_copy(
            CopyRequest { target: A, ..req },
            snapshot(&source),
            snapshot(&conflicting)
        )
        .unwrap_err(),
        Error::InconsistentSnapshot
    );
}

#[test]
fn partial_groups_malformed_hierarchy_and_invalid_selections_are_rejected() {
    let mut source = ObjectRegistry::new(A);
    let a = shape(&mut source, 0);
    let b = shape(&mut source, 30);
    let group = source.group_objects(&[a, b]).unwrap();
    assert_eq!(
        duplicate(&source, &[a]).unwrap_err(),
        Error::WouldUngroup(group)
    );
    assert_eq!(
        duplicate(&source, &[a, a]).unwrap_err(),
        Error::Model(ObjectError::DuplicateSelection(a))
    );
    assert_eq!(
        duplicate(&source, &[]).unwrap_err(),
        Error::Model(ObjectError::EmptySelection)
    );
    assert_eq!(
        duplicate(&source, &vec![a; MAX_OBJECTS + 1]).unwrap_err(),
        Error::Limit
    );
    if let Some(SlideObject::Group(g)) = source.get_mut(group) {
        g.children = vec![a, a];
    }
    assert_eq!(
        duplicate(&source, &[group]).unwrap_err(),
        Error::InvalidHierarchy
    );
}

#[test]
fn refuses_invalid_target_text_and_exhausted_layer_space() {
    let mut source = ObjectRegistry::new(A);
    let id = shape(&mut source, 0);
    let mut target = ObjectRegistry::new(B);
    let old = shape(&mut target, 40);
    target.set_alt_text(old, Some("bad\0text".into())).unwrap();
    let selection = [id];
    let req = request(&selection);
    assert_eq!(
        plan_copy(req, snapshot(&source), snapshot(&target)).unwrap_err(),
        Error::InvalidText
    );
    target.set_alt_text(old, None).unwrap();
    target.get_mut(old).unwrap().meta_mut().z_order = u32::MAX;
    assert_eq!(
        plan_copy(req, snapshot(&source), snapshot(&target)).unwrap_err(),
        Error::Model(ObjectError::OrderSpaceExhausted)
    );
}

#[test]
fn rejects_non_finite_points_and_bounds_fields_and_aggregate_work() {
    let mut source = ObjectRegistry::new(A);
    let id = chart(&mut source);
    for invalid in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let series = source.chart_mut(id).unwrap().series.first_mut().unwrap();
        series.values = vec![invalid];
        assert!(matches!(
            duplicate(&source, &[id]),
            Err(Error::Model(ObjectError::Chart {
                error: ChartError::InvalidValue { .. },
                ..
            }))
        ));
    }
    let series = source.chart_mut(id).unwrap().series.first_mut().unwrap();
    series.values = vec![1.0];
    series.source_ref = Some("a".repeat(MAX_FIELD_BYTES));
    duplicate(&source, &[id]).unwrap();
    source
        .set_alt_text(id, Some("b".repeat(MAX_FIELD_BYTES + 1)))
        .unwrap();
    assert_eq!(duplicate(&source, &[id]).unwrap_err(), Error::Limit);
    source.set_alt_text(id, None).unwrap();
    let chart = source.chart_mut(id).unwrap();
    chart.categories = vec![String::new(); MAX_ITEMS / 4];
    chart.series.first_mut().unwrap().values = vec![1.0; MAX_ITEMS / 4];
    // Each input fits. Duplicating both vectors and the series exceeds the cap.
    assert_eq!(duplicate(&source, &[id]).unwrap_err(), Error::Limit);
}
