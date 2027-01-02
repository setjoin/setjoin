use std::collections::BTreeSet;

use setjoin_presentation_format::*;

fn bounds(x: i64, y: i64, w: i64, h: i64) -> Bounds {
    Bounds::new(x, y, w, h).expect("valid bounds")
}

fn insert_shape(reg: &mut ObjectRegistry, name: &str, box_bounds: Bounds) -> ObjectId {
    let meta = reg.mint_meta(name).expect("mint meta");
    let id = meta.id;
    let shape = ShapeObject::new(
        meta,
        ShapeGeometry::Rectangle,
        box_bounds,
        ShapeFill::Solid("336699".to_owned()),
        name,
    );
    reg.insert_object(SlideObject::Shape(shape))
        .expect("insert shape");
    id
}

fn insert_connector(reg: &mut ObjectRegistry, name: &str) -> ObjectId {
    let meta = reg.mint_meta(name).expect("mint meta");
    let id = meta.id;
    let connector = ConnectorObject::new(meta, ConnectorRouting::Straight);
    reg.insert_object(SlideObject::Connector(connector))
        .expect("insert connector");
    id
}

fn shape_bounds(reg: &ObjectRegistry, id: ObjectId) -> Bounds {
    reg.get(id)
        .and_then(SlideObject::bounds)
        .expect("shape bounds")
}

fn transformed_group(
    reg: &mut ObjectRegistry,
    children: &[ObjectId],
    transform: GroupTransform,
) -> Result<ObjectId, ObjectError> {
    let id = reg.group_objects(children)?;
    let Some(SlideObject::Group(group)) = reg.get_mut(id) else {
        return Err(ObjectError::NotAGroup(id));
    };
    group.transform = transform;
    Ok(id)
}

#[test]
fn nested_groups_ungroup_and_cycle_depth_rejections() {
    let slide = SlideId(256);
    let mut reg = ObjectRegistry::new(slide);
    let a = insert_shape(&mut reg, "A", bounds(10, 20, 100, 50));
    let b = insert_shape(&mut reg, "B", bounds(150, 40, 80, 60));
    let c = insert_shape(&mut reg, "C", bounds(300, 10, 70, 30));
    let d = insert_shape(&mut reg, "D", bounds(420, 90, 90, 40));

    let inner_left = reg.group_objects(&[a, b]).expect("group left shapes");
    reg.validate().expect("valid after left group");
    assert_eq!(shape_bounds(&reg, inner_left), bounds(10, 20, 220, 80));

    let inner_right = reg.group_objects(&[c, d]).expect("group right shapes");
    let outer = reg
        .group_objects(&[inner_left, inner_right])
        .expect("group nested groups");
    reg.validate().expect("valid nested groups");
    assert_eq!(shape_bounds(&reg, outer), bounds(10, 10, 500, 120));
    match reg.get(outer) {
        Some(SlideObject::Group(group)) => {
            assert_eq!(group.children.len(), 2);
            assert!(group.children.contains(&inner_left));
            assert!(group.children.contains(&inner_right));
        }
        other => panic!("expected outer group, got {other:?}"),
    }

    let sequence = reg.reading_order_sequence().expect("reading order");
    let outer_pos = sequence
        .iter()
        .position(|id| *id == outer)
        .expect("outer in reading order");
    let inner_left_pos = sequence
        .iter()
        .position(|id| *id == inner_left)
        .expect("inner group in reading order");
    assert!(outer_pos < inner_left_pos);

    let ungrouped_outer = reg.ungroup_object(outer).expect("ungroup outer");
    reg.validate().expect("valid after outer ungroup");
    assert_eq!(ungrouped_outer.promoted_children.len(), 2);
    assert!(reg.root_ids().contains(&inner_left));
    assert!(reg.root_ids().contains(&inner_right));
    assert_eq!(shape_bounds(&reg, inner_left), bounds(10, 20, 220, 80));
    assert_eq!(shape_bounds(&reg, inner_right), bounds(300, 10, 210, 120));

    let ungrouped_inner = reg.ungroup_object(inner_left).expect("ungroup inner group");
    reg.validate().expect("valid after inner ungroup");
    assert_eq!(ungrouped_inner.promoted_children.len(), 2);
    assert_eq!(shape_bounds(&reg, a), bounds(10, 20, 100, 50));
    assert_eq!(shape_bounds(&reg, b), bounds(150, 40, 80, 60));
    assert!(reg.root_ids().contains(&a));
    assert!(reg.root_ids().contains(&b));

    // Self-grouping and missing/non-root members fail closed.
    let mut self_meta = reg.mint_meta("Self").expect("meta");
    self_meta.id = a;
    let error = reg
        .group_objects_with_meta(self_meta, &[a])
        .expect_err("self grouping rejected");
    assert_eq!(error, ObjectError::SelfGrouping(a));
    let error = reg
        .group_objects(&[ObjectId(999)])
        .expect_err("missing object rejected");
    assert_eq!(
        error,
        ObjectError::UnknownObject {
            slide,
            object: ObjectId(999)
        }
    );

    // Manual cycle injection is caught by validation.
    let mut cyclic = ObjectRegistry::new(slide);
    let ca = insert_shape(&mut cyclic, "CA", bounds(0, 0, 10, 10));
    let cb = insert_shape(&mut cyclic, "CB", bounds(20, 0, 10, 10));
    let group = cyclic.group_objects(&[ca, cb]).expect("group");
    match cyclic.get_mut(group) {
        Some(SlideObject::Group(group_object)) => group_object.children.push(group),
        other => panic!("expected group, got {other:?}"),
    }
    assert_eq!(
        cyclic.validate().expect_err("cycle rejected"),
        ObjectError::GroupCycle(group)
    );

    // Nested non-root selection is refused.
    let mut nested = ObjectRegistry::new(slide);
    let na = insert_shape(&mut nested, "NA", bounds(0, 0, 10, 10));
    let nb = insert_shape(&mut nested, "NB", bounds(20, 0, 10, 10));
    let ng = nested.group_objects(&[na, nb]).expect("group");
    assert_eq!(
        nested
            .group_objects(&[na])
            .expect_err("nested child cannot be regrouped as root"),
        ObjectError::ObjectNotRoot(na)
    );
    assert!(nested.contains(ng));

    // Depth limit: build a chain at MAX_GROUP_DEPTH, then one more fails.
    let mut deep = ObjectRegistry::new(slide);
    let mut current = insert_shape(&mut deep, "Deep", bounds(0, 0, 10, 10));
    for index in 0..MAX_GROUP_DEPTH {
        current = deep
            .group_objects(&[current])
            .unwrap_or_else(|error| panic!("group depth {index} failed: {error}"));
        deep.validate().expect("valid depth");
    }
    assert_eq!(
        deep.group_objects(&[current]).expect_err("depth limit"),
        ObjectError::GroupDepthExceeded {
            limit: MAX_GROUP_DEPTH
        }
    );
}

#[test]
fn move_propagation_align_modes_and_checked_overflow() {
    let slide = SlideId(260);
    let mut reg = ObjectRegistry::new(slide);
    let a = insert_shape(&mut reg, "A", bounds(10, 20, 100, 50));
    let b = insert_shape(&mut reg, "B", bounds(200, 300, 60, 100));

    reg.align_objects(
        &[a, b],
        AlignMode::Left,
        AlignReference::Slide {
            width: 1000,
            height: 600,
        },
    )
    .expect("align left");
    assert_eq!(shape_bounds(&reg, a), bounds(0, 20, 100, 50));
    assert_eq!(shape_bounds(&reg, b), bounds(0, 300, 60, 100));

    reg.align_objects(
        &[a, b],
        AlignMode::CenterX,
        AlignReference::Slide {
            width: 1000,
            height: 600,
        },
    )
    .expect("align centerx");
    assert_eq!(shape_bounds(&reg, a), bounds(450, 20, 100, 50));
    assert_eq!(shape_bounds(&reg, b), bounds(470, 300, 60, 100));

    reg.align_objects(
        &[a, b],
        AlignMode::Right,
        AlignReference::Slide {
            width: 1000,
            height: 600,
        },
    )
    .expect("align right");
    assert_eq!(shape_bounds(&reg, a), bounds(900, 20, 100, 50));
    assert_eq!(shape_bounds(&reg, b), bounds(940, 300, 60, 100));

    reg.align_objects(
        &[a, b],
        AlignMode::Top,
        AlignReference::Slide {
            width: 1000,
            height: 600,
        },
    )
    .expect("align top");
    assert_eq!(shape_bounds(&reg, a).y, 0);
    assert_eq!(shape_bounds(&reg, b).y, 0);

    reg.align_objects(
        &[a, b],
        AlignMode::MiddleY,
        AlignReference::Slide {
            width: 1000,
            height: 600,
        },
    )
    .expect("align middley");
    assert_eq!(shape_bounds(&reg, a).y, 275);
    assert_eq!(shape_bounds(&reg, b).y, 250);

    reg.align_objects(
        &[a, b],
        AlignMode::Bottom,
        AlignReference::Slide {
            width: 1000,
            height: 600,
        },
    )
    .expect("align bottom");
    assert_eq!(shape_bounds(&reg, a).y, 550);
    assert_eq!(shape_bounds(&reg, b).y, 500);

    // Selection-bounds alignment uses the union box of the selection.
    reg.move_object(a, 10, 20).expect("move a absolute");
    reg.move_object(b, 200, 300).expect("move b absolute");
    reg.align_objects(&[a, b], AlignMode::Right, AlignReference::SelectionBounds)
        .expect("align right selection");
    assert_eq!(shape_bounds(&reg, a).x, 160);
    assert_eq!(shape_bounds(&reg, b).x, 200);
    reg.move_object(a, 10, 20).expect("reset a");
    reg.move_object(b, 200, 300).expect("reset b");
    reg.align_objects(&[a, b], AlignMode::CenterX, AlignReference::SelectionBounds)
        .expect("align centerx selection");
    assert_eq!(shape_bounds(&reg, a).x, 85);
    assert_eq!(shape_bounds(&reg, b).x, 105);
    reg.align_objects(&[a, b], AlignMode::Bottom, AlignReference::SelectionBounds)
        .expect("align bottom selection");
    assert_eq!(shape_bounds(&reg, a).y, 350);
    assert_eq!(shape_bounds(&reg, b).y, 300);

    // Group move propagates into children and group bounds; moving a child
    // recomputes ancestor group bounds.
    let group = reg.group_objects(&[a, b]).expect("group");
    let before_group = shape_bounds(&reg, group);
    let first_child = match reg.get(group) {
        Some(SlideObject::Group(group_object)) => {
            group_object.children.first().copied().expect("group child")
        }
        other => panic!("expected group, got {other:?}"),
    };
    let child_bounds_before = shape_bounds(&reg, first_child);
    reg.move_by(group, 5, -3).expect("move group");
    assert_eq!(
        shape_bounds(&reg, group),
        bounds(
            before_group.x + 5,
            before_group.y - 3,
            before_group.w,
            before_group.h
        )
    );
    let group_children = match reg.get(group) {
        Some(SlideObject::Group(group_object)) => group_object.children.clone(),
        other => panic!("expected group, got {other:?}"),
    };
    assert_eq!(
        shape_bounds(&reg, group_children[0]),
        bounds(
            child_bounds_before.x + 5,
            child_bounds_before.y - 3,
            child_bounds_before.w,
            child_bounds_before.h,
        )
    );
    reg.move_object(group, 0, 0).expect("move group absolute");
    let group_before_child_move = shape_bounds(&reg, group);
    reg.move_by(a, 400, 0).expect("move child out of group");
    let group_after_child_move = shape_bounds(&reg, group);
    assert!(group_after_child_move.w > group_before_child_move.w);
    reg.validate().expect("valid after nested move");

    // Checked overflow is refused atomically.
    let huge = insert_shape(&mut reg, "Huge", bounds(i64::MAX - 20, 0, 10, 10));
    let snapshot = reg.clone();
    assert_eq!(
        reg.move_by(huge, 100, 0).expect_err("overflow rejected"),
        ObjectError::Geometry {
            object: Some(huge),
            error: GeometryError::Overflow
        }
    );
    assert_eq!(reg, snapshot);

    // Connectors cannot be aligned or moved as geometry-bearing objects.
    let connector = insert_connector(&mut reg, "Straight");
    assert_eq!(
        reg.move_by(connector, 1, 1)
            .expect_err("connector has no bounds"),
        ObjectError::ObjectHasNoGeometry(connector)
    );

    // Invalid rotation fails structural validation.
    match reg.get_mut(a) {
        Some(SlideObject::Shape(shape)) => shape.rotation_deg = 500,
        other => panic!("expected shape, got {other:?}"),
    }
    assert_eq!(
        reg.validate().expect_err("invalid rotation"),
        ObjectError::InvalidRotation {
            object: a,
            degrees: 500
        }
    );
}

#[test]
fn connector_group_moves_require_the_entire_requested_box() -> Result<(), ObjectError> {
    let slide = SlideId(261);
    let mut reg = ObjectRegistry::new(slide);
    let top = insert_shape(&mut reg, "Top", bounds(100, 0, 20, 20));
    let bottom = insert_shape(&mut reg, "Bottom", bounds(100, 100, 20, 20));
    let link = insert_connector(&mut reg, "Pinned");
    reg.connect_objects(
        link,
        ConnectorEndpoint::object(slide, top, 3),
        ConnectorEndpoint::object(slide, bottom, 3),
    )?;
    let group = reg.group_objects(&[link])?;
    let outer = reg.group_objects(&[group])?;
    let before = reg.clone();
    reg.move_by(group, 0, 0)?;
    reg.move_object(outer, 100, 10)?;
    reg.align_objects(&[group], AlignMode::Left, AlignReference::SelectionBounds)?;
    assert_eq!(reg, before);

    let constrained = ObjectError::GroupBoundsMismatch { group };
    assert_eq!(reg.move_by(group, 5, 0), Err(constrained.clone()));
    assert_eq!(reg, before);
    assert_eq!(
        reg.move_object(outer, 100, 11),
        Err(ObjectError::GroupBoundsMismatch { group: outer })
    );
    assert_eq!(reg, before);

    // Moving only the top target puts the left edge at 40 but stretches
    // the vertical link. Both edits must roll back, in either input order.
    let reference = AlignReference::Bounds(bounds(40, 0, 200, 200));
    for ids in [[top, group], [group, top]] {
        assert_eq!(
            reg.align_objects(&ids, AlignMode::Left, reference),
            Err(constrained.clone())
        );
        assert_eq!(reg, before);
    }

    // The link can move if both targets move in the same alignment.
    reg.align_objects(&[group, top, bottom], AlignMode::Left, reference)?;
    assert_eq!(shape_bounds(&reg, group), bounds(40, 10, 0, 100));
    assert_eq!(shape_bounds(&reg, outer), bounds(40, 10, 0, 100));
    assert_eq!(shape_bounds(&reg, top).x, 40);
    assert_eq!(shape_bounds(&reg, bottom).x, 40);

    reg.connect_objects(
        link,
        ConnectorEndpoint::object(slide, top, 3),
        ConnectorEndpoint::free(Point::new(200, 110)),
    )?;
    let mixed = reg.clone();
    assert_eq!(reg.move_by(group, -20, 0), Err(constrained));
    assert_eq!(reg, mixed);
    reg.validate()
}

#[test]
fn connector_binding_cross_slide_rejection_and_detach_on_delete() {
    let slide = SlideId(270);
    let other_slide = SlideId(271);
    let mut reg = ObjectRegistry::new(slide);
    let a = insert_shape(&mut reg, "A", bounds(0, 0, 100, 100));
    let b = insert_shape(&mut reg, "B", bounds(300, 0, 100, 100));
    let connector = insert_connector(&mut reg, "Connector");
    reg.connect_objects(
        connector,
        ConnectorEndpoint::object(slide, a, 1),
        ConnectorEndpoint::object(slide, b, 3),
    )
    .expect("connect same slide");
    reg.validate().expect("connected registry valid");
    match reg.get(connector) {
        Some(SlideObject::Connector(object)) => {
            assert_eq!(
                object.start,
                Some(ConnectorAnchor::Object {
                    object: a,
                    site_index: 1
                })
            );
            assert_eq!(
                object.end,
                Some(ConnectorAnchor::Object {
                    object: b,
                    site_index: 3
                })
            );
        }
        other => panic!("expected connector, got {other:?}"),
    }

    // Cross-slide endpoint rejection even when the numeric target id exists
    // on the connector's slide.
    let error = reg
        .connect_objects(
            connector,
            ConnectorEndpoint::object(other_slide, a, 0),
            ConnectorEndpoint::object(slide, b, 3),
        )
        .expect_err("cross-slide endpoint rejected");
    assert_eq!(
        error,
        ObjectError::CrossSlideAnchor {
            connector,
            expected_slide: slide,
            actual_slide: Some(other_slide),
            target: a,
        }
    );
    assert_eq!(
        reg.connect_objects(
            connector,
            ConnectorEndpoint::object(slide, connector, 0),
            ConnectorEndpoint::free(Point::new(1, 1)),
        )
        .expect_err("self anchor rejected"),
        ObjectError::SelfAnchor { connector }
    );
    let other_connector = insert_connector(&mut reg, "Other");
    assert_eq!(
        reg.connect_objects(
            connector,
            ConnectorEndpoint::object(slide, other_connector, 0),
            ConnectorEndpoint::free(Point::new(1, 1)),
        )
        .expect_err("connector target not connectable"),
        ObjectError::AnchorTargetNotConnectable {
            connector,
            target: other_connector,
        }
    );
    assert_eq!(
        reg.connect_objects(
            connector,
            ConnectorEndpoint::object(slide, a, 9),
            ConnectorEndpoint::free(Point::new(1, 1)),
        )
        .expect_err("invalid site"),
        ObjectError::InvalidAnchorSite {
            connector,
            target: a,
            site_index: 9,
        }
    );
    assert_eq!(
        reg.connect_objects(
            connector,
            ConnectorEndpoint::object(slide, ObjectId(888), 0),
            ConnectorEndpoint::free(Point::new(1, 1)),
        )
        .expect_err("missing endpoint"),
        ObjectError::UnknownObject {
            slide,
            object: ObjectId(888),
        }
    );

    // Removing an endpoint detaches the connector to the absolute site point.
    let removal = reg.remove_object(a).expect("remove endpoint A");
    assert_eq!(removal.removed, vec![a]);
    assert_eq!(removal.detached_anchors.len(), 1);
    let diagnostic = &removal.detached_anchors[0];
    assert_eq!(diagnostic.connector, connector);
    assert_eq!(diagnostic.side, ConnectorSide::Start);
    assert_eq!(
        diagnostic.previous,
        ConnectorAnchor::Object {
            object: a,
            site_index: 1
        }
    );
    assert_eq!(diagnostic.detached_to, Point::new(100, 50));
    assert_eq!(diagnostic.reason, DetachReason::TargetRemoved);
    reg.validate().expect("no dangling refs after delete");
    match reg.get(connector) {
        Some(SlideObject::Connector(object)) => {
            assert_eq!(
                object.start,
                Some(ConnectorAnchor::Free(Point::new(100, 50)))
            );
            assert_eq!(
                object.end,
                Some(ConnectorAnchor::Object {
                    object: b,
                    site_index: 3
                })
            );
        }
        other => panic!("expected connector, got {other:?}"),
    }

    // Ungrouping a group anchored by a connector also detaches explicitly.
    let mut group_reg = ObjectRegistry::new(SlideId(272));
    let s1 = insert_shape(&mut group_reg, "S1", bounds(10, 10, 50, 50));
    let s2 = insert_shape(&mut group_reg, "S2", bounds(80, 10, 50, 50));
    let group = group_reg.group_objects(&[s1, s2]).expect("group");
    let linked = insert_connector(&mut group_reg, "Linked");
    group_reg
        .connect_objects(
            linked,
            ConnectorEndpoint::object(SlideId(272), group, 2),
            ConnectorEndpoint::free(Point::new(200, 200)),
        )
        .expect("anchor to group");
    let report = group_reg.ungroup_object(group).expect("ungroup");
    group_reg.validate().expect("valid after ungroup");
    assert_eq!(report.detached_anchors.len(), 1);
    assert_eq!(
        report.detached_anchors[0].reason,
        DetachReason::TargetUngrouped
    );
    assert_eq!(report.detached_anchors[0].detached_to, Point::new(70, 60));
    match group_reg.get(linked) {
        Some(SlideObject::Connector(object)) => {
            assert_eq!(
                object.start,
                Some(ConnectorAnchor::Free(Point::new(70, 60)))
            );
        }
        other => panic!("expected connector, got {other:?}"),
    }
}

#[test]
fn copy_and_duplicate_preserve_hierarchy_metadata_and_remap_connectors() {
    let source_slide = SlideId(280);
    let target_slide = SlideId(281);
    let mut source = ObjectRegistry::new(source_slide);
    let a = insert_shape(&mut source, "A", bounds(0, 0, 100, 50));
    let b = insert_shape(&mut source, "B", bounds(120, 0, 100, 50));
    let c = insert_shape(&mut source, "C", bounds(700, 0, 50, 50));
    let external = insert_shape(&mut source, "External", bounds(500, 0, 100, 50));
    source
        .set_alt_text(a, Some("Alpha".to_owned()))
        .expect("alt a");
    source
        .set_alt_text(b, Some("Beta".to_owned()))
        .expect("alt b");
    source.set_decorative(b, true).expect("decorative b");
    source
        .set_alt_text(c, Some("Gamma".to_owned()))
        .expect("alt c");
    source
        .set_alt_text(external, Some("External".to_owned()))
        .expect("alt external");

    let inner_group = source.group_objects(&[a, b]).expect("inner group");
    source
        .set_alt_text(inner_group, Some("Inner Group".to_owned()))
        .expect("alt inner group");
    let outer_group = source
        .group_objects(&[inner_group, c])
        .expect("outer group");
    source
        .set_alt_text(outer_group, Some("Outer Group".to_owned()))
        .expect("alt outer group");

    let internal_connector = insert_connector(&mut source, "Internal");
    source
        .connect_objects(
            internal_connector,
            ConnectorEndpoint::object(source_slide, a, 1),
            ConnectorEndpoint::object(source_slide, b, 3),
        )
        .expect("internal connector");
    let external_connector = insert_connector(&mut source, "ExternalLink");
    source
        .connect_objects(
            external_connector,
            ConnectorEndpoint::object(source_slide, b, 0),
            ConnectorEndpoint::object(source_slide, external, 3),
        )
        .expect("external connector");

    let table_meta = source.mint_meta("Table").expect("table meta");
    let table_id = table_meta.id;
    let mut table = EditableTable::new(table_meta, bounds(0, 100, 300, 150), 2, 2).expect("table");
    table.edit_cell_text(0, 0, "Header").expect("table edit");
    source
        .insert_object(SlideObject::Table(table))
        .expect("insert table");

    let chart_meta = source.mint_meta("Chart").expect("chart meta");
    let chart_id = chart_meta.id;
    let mut chart = EditableChart::new(
        chart_meta,
        bounds(400, 100, 300, 200),
        ChartKind::Line,
        "Trend",
        vec!["Q1".to_owned(), "Q2".to_owned()],
    );
    chart
        .add_series(ChartSeries::new("Sales", vec![1.0, 2.0]).with_source_ref("Sheet1!B2:B3"))
        .expect("chart series");
    source
        .insert_object(SlideObject::Chart(chart))
        .expect("insert chart");

    let formula_meta = source.mint_meta("Formula").expect("formula meta");
    let formula_id = formula_meta.id;
    let mut formula = EditableFormula::new(
        formula_meta,
        bounds(0, 300, 200, 80),
        FormulaSyntax::Latex,
        "x^2 + y^2",
    )
    .expect("formula");
    formula.set_display_mode(FormulaDisplayMode::Display);
    formula.set_cached_preview(Some("rendered".to_owned()));
    source
        .insert_object(SlideObject::Formula(formula))
        .expect("insert formula");

    let unsupported_meta = source.mint_meta("Legacy OLE").expect("unsupported meta");
    let unsupported_id = unsupported_meta.id;
    let unsupported = UnsupportedEmbedded::new(
        unsupported_meta.with_alt_text("Legacy alt"),
        "Package",
        "application/vnd.openxmlformats-officedocument.oleObject",
        Some("Fallback text".to_owned()),
        "OLE object is not editable",
    );
    source
        .insert_object(SlideObject::UnsupportedEmbedded(unsupported))
        .expect("insert unsupported");

    let source_before = source.clone();
    let selection: Vec<ObjectId> = source
        .root_ids()
        .into_iter()
        .filter(|id| *id != external)
        .collect();

    let mut target = ObjectRegistry::new(target_slide);
    let existing_meta = ObjectMeta::new(ObjectId(100), "Target Existing");
    target
        .insert_object(SlideObject::Shape(ShapeObject::new(
            existing_meta,
            ShapeGeometry::Ellipse,
            bounds(900, 900, 20, 20),
            ShapeFill::None,
            "existing",
        )))
        .expect("target existing");
    let existing_before = target.get(ObjectId(100)).cloned();

    let report = copy_selection_to_slide(&source, &selection, &mut target).expect("copy");
    assert_eq!(report.source_slide, source_slide);
    assert_eq!(report.target_slide, target_slide);
    assert_eq!(report.id_map.len(), 11);
    assert_eq!(report.diagnostics.len(), 1);
    assert_eq!(source, source_before, "source slide must stay unchanged");
    assert_eq!(target.get(ObjectId(100)).cloned(), existing_before);
    validate_slide_objects(&target).expect("target valid");
    target.validate().expect("target valid method");

    let source_ids: BTreeSet<ObjectId> = source
        .reading_order_sequence()
        .expect("source sequence")
        .into_iter()
        .collect();
    for (&source_id, &fresh_id) in &report.id_map {
        assert_ne!(source_id, fresh_id, "fresh id must differ from source");
        assert!(
            !source_ids.contains(&fresh_id),
            "fresh id {fresh_id} must not equal any source id"
        );
        assert!(target.contains(fresh_id));
    }
    assert_eq!(target.len(), 12);
    let target_ids: BTreeSet<ObjectId> = target
        .reading_order_sequence()
        .expect("target sequence")
        .into_iter()
        .filter(|id| *id != ObjectId(100))
        .collect();
    let mapped_ids: BTreeSet<ObjectId> = report.id_map.values().copied().collect();
    assert_eq!(target_ids, mapped_ids);
    assert!(target_ids.is_disjoint(&source_ids));

    // Group hierarchy, alt text and decorative flags survive the copy.
    let mapped_outer = report.id_map[&outer_group];
    let mapped_inner = report.id_map[&inner_group];
    let mapped_a = report.id_map[&a];
    let mapped_b = report.id_map[&b];
    let mapped_c = report.id_map[&c];
    match target.get(mapped_outer) {
        Some(SlideObject::Group(group)) => {
            assert_eq!(group.meta.alt_text.as_deref(), Some("Outer Group"));
            assert!(group.children.contains(&mapped_inner));
            assert!(group.children.contains(&mapped_c));
        }
        other => panic!("expected copied outer group, got {other:?}"),
    }
    match target.get(mapped_inner) {
        Some(SlideObject::Group(group)) => {
            assert_eq!(group.meta.alt_text.as_deref(), Some("Inner Group"));
            assert_eq!(group.children.len(), 2);
            assert!(group.children.contains(&mapped_a));
            assert!(group.children.contains(&mapped_b));
        }
        other => panic!("expected copied inner group, got {other:?}"),
    }
    assert_eq!(
        target.get(mapped_a).and_then(|object| object.alt_text()),
        Some("Alpha")
    );
    assert_eq!(
        target.get(mapped_b).and_then(|object| object.alt_text()),
        Some("Beta")
    );
    assert!(target
        .get(mapped_b)
        .map(SlideObject::decorative)
        .unwrap_or(false));
    assert!(!target
        .get(mapped_a)
        .map(SlideObject::decorative)
        .unwrap_or(true));

    // Relative z-order and reading order of copied objects are preserved.
    let source_reading: Vec<ObjectId> = source
        .reading_order_sequence()
        .expect("source reading")
        .into_iter()
        .filter(|id| report.id_map.contains_key(id))
        .map(|id| report.id_map[&id])
        .collect();
    let target_reading: Vec<ObjectId> = target
        .reading_order_sequence()
        .expect("target reading")
        .into_iter()
        .filter(|id| mapped_ids.contains(id))
        .collect();
    assert_eq!(source_reading, target_reading);
    let source_z: Vec<ObjectId> = source
        .z_order_sequence()
        .expect("source z")
        .into_iter()
        .filter(|id| report.id_map.contains_key(id))
        .map(|id| report.id_map[&id])
        .collect();
    let target_z: Vec<ObjectId> = target
        .z_order_sequence()
        .expect("target z")
        .into_iter()
        .filter(|id| mapped_ids.contains(id))
        .collect();
    assert_eq!(source_z, target_z);

    // Internal connector anchors remap to target ids; the external endpoint
    // is detached to the original absolute free point with a diagnostic.
    let mapped_internal = report.id_map[&internal_connector];
    match target.get(mapped_internal) {
        Some(SlideObject::Connector(connector)) => {
            assert_eq!(
                connector.start,
                Some(ConnectorAnchor::Object {
                    object: mapped_a,
                    site_index: 1
                })
            );
            assert_eq!(
                connector.end,
                Some(ConnectorAnchor::Object {
                    object: mapped_b,
                    site_index: 3
                })
            );
        }
        other => panic!("expected copied connector, got {other:?}"),
    }
    let mapped_external_connector = report.id_map[&external_connector];
    match target.get(mapped_external_connector) {
        Some(SlideObject::Connector(connector)) => {
            assert_eq!(
                connector.start,
                Some(ConnectorAnchor::Object {
                    object: mapped_b,
                    site_index: 0
                })
            );
            assert_eq!(
                connector.end,
                Some(ConnectorAnchor::Free(Point::new(500, 25)))
            );
        }
        other => panic!("expected copied external connector, got {other:?}"),
    }
    assert_eq!(report.diagnostics.len(), 1);
    let diagnostic = &report.diagnostics[0];
    assert_eq!(diagnostic.copied_connector, mapped_external_connector);
    assert_eq!(diagnostic.source_connector, external_connector);
    assert_eq!(diagnostic.side, ConnectorSide::End);
    assert_eq!(
        diagnostic.previous,
        ConnectorAnchor::Object {
            object: external,
            site_index: 3
        }
    );
    assert_eq!(diagnostic.detached_to, Point::new(500, 25));
    assert_eq!(diagnostic.reason, DetachReason::TargetOutsideSelection);

    // Editable semantic objects and unsupported degradation survive copy.
    let copied_table = target
        .table(report.id_map[&table_id])
        .expect("copied table");
    assert_eq!(copied_table.cell_text(0, 0).expect("cell"), "Header");
    assert_eq!(copied_table.rows, 2);
    assert_eq!(copied_table.cols, 2);
    let copied_chart = target
        .chart(report.id_map[&chart_id])
        .expect("copied chart");
    assert_eq!(copied_chart.title, "Trend");
    assert_eq!(copied_chart.kind, ChartKind::Line);
    assert_eq!(
        copied_chart.categories,
        vec!["Q1".to_owned(), "Q2".to_owned()]
    );
    assert_eq!(copied_chart.series.len(), 1);
    assert_eq!(copied_chart.series[0].name, "Sales");
    assert_eq!(copied_chart.series[0].values, vec![1.0, 2.0]);
    assert_eq!(
        copied_chart.series[0].source_ref.as_deref(),
        Some("Sheet1!B2:B3")
    );
    let copied_formula = target
        .formula(report.id_map[&formula_id])
        .expect("copied formula");
    assert_eq!(copied_formula.text, "x^2 + y^2");
    assert_eq!(copied_formula.syntax, FormulaSyntax::Latex);
    assert_eq!(copied_formula.display_mode, FormulaDisplayMode::Display);
    assert_eq!(copied_formula.cached_preview.as_deref(), Some("rendered"));
    assert!(copied_formula.is_editable());
    let copied_unsupported = target
        .get(report.id_map[&unsupported_id])
        .expect("copied unsupported");
    assert_eq!(copied_unsupported.alt_text(), Some("Legacy alt"));
    let degradation = copied_unsupported
        .degradation_diagnostic()
        .expect("unsupported diagnostic");
    assert_eq!(degradation.object_id, report.id_map[&unsupported_id]);
    assert!(!degradation.editable);
    assert_eq!(
        degradation.fallback_alt_text.as_deref(),
        Some("Fallback text")
    );
    assert_eq!(degradation.prog_id, "Package");

    // In-slide duplication mints fresh ids, remaps internal anchors and
    // detaches the endpoint outside the duplicated selection.
    let mut duplicate_registry = source.clone();
    let duplicate_report = duplicate_slide_objects(
        &mut duplicate_registry,
        &[outer_group, internal_connector, external_connector],
    )
    .expect("duplicate in slide");
    assert_eq!(duplicate_report.id_map.len(), 7);
    duplicate_registry
        .validate()
        .expect("duplicate registry valid");
    let original_ids: BTreeSet<ObjectId> = source_before
        .reading_order_sequence()
        .expect("original sequence")
        .into_iter()
        .collect();
    for (&source_id, &fresh_id) in &duplicate_report.id_map {
        assert_ne!(source_id, fresh_id);
        assert!(!original_ids.contains(&fresh_id));
        assert!(duplicate_registry.contains(fresh_id));
    }
    for original_id in &original_ids {
        assert_eq!(
            duplicate_registry.get(*original_id),
            source_before.get(*original_id),
            "existing objects stay unchanged by in-slide duplication"
        );
    }
    let dup_a = duplicate_report.id_map[&a];
    let dup_b = duplicate_report.id_map[&b];
    match duplicate_registry.get(duplicate_report.id_map[&internal_connector]) {
        Some(SlideObject::Connector(connector)) => {
            assert_eq!(
                connector.start,
                Some(ConnectorAnchor::Object {
                    object: dup_a,
                    site_index: 1
                })
            );
            assert_eq!(
                connector.end,
                Some(ConnectorAnchor::Object {
                    object: dup_b,
                    site_index: 3
                })
            );
        }
        other => panic!("expected duplicated connector, got {other:?}"),
    }
    assert_eq!(duplicate_report.diagnostics.len(), 1);
    assert_eq!(
        duplicate_report.diagnostics[0].reason,
        DetachReason::TargetOutsideSelection
    );

    // Duplicating one shape yields exactly one fresh root-level object.
    let single_report =
        duplicate_slide_objects(&mut duplicate_registry, &[a]).expect("duplicate single shape");
    assert_eq!(single_report.id_map.len(), 1);
    assert_eq!(single_report.copied_roots.len(), 1);
    let single_copy = single_report.id_map[&a];
    assert!(duplicate_registry.root_ids().contains(&single_copy));
    assert_eq!(
        shape_bounds(&duplicate_registry, single_copy),
        shape_bounds(&duplicate_registry, a)
    );
    duplicate_registry
        .validate()
        .expect("valid single duplicate");
}

#[test]
fn partial_copies_compose_omitted_groups_once_before_detaching() -> Result<(), ObjectError> {
    let slide = SlideId(282);
    let mut source = ObjectRegistry::new(slide);
    let shape = insert_shape(&mut source, "Panel", bounds(0, 0, 20, 20));
    let child = source.group_objects(&[shape])?;
    let inside = insert_connector(&mut source, "Internal link");
    source.connect_objects(
        inside,
        ConnectorEndpoint::object(slide, shape, 1),
        ConnectorEndpoint::free(Point::new(20, 10)),
    )?;
    let panel = transformed_group(
        &mut source,
        &[child, inside],
        GroupTransform {
            rotation_deg: 30,
            ..GroupTransform::default()
        },
    )?;
    let omitted = insert_shape(&mut source, "Omitted", bounds(80, 0, 20, 20));
    let link = insert_connector(&mut source, "External link");
    source.connect_objects(
        link,
        ConnectorEndpoint::object(slide, omitted, 0),
        ConnectorEndpoint::free(Point::new(20, 10)),
    )?;
    let turn = transformed_group(
        &mut source,
        &[panel, omitted, link],
        GroupTransform {
            rotation_deg: 90,
            ..GroupTransform::default()
        },
    )?;
    let extent = insert_shape(&mut source, "Extent", bounds(180, 80, 20, 20));
    transformed_group(
        &mut source,
        &[turn, extent],
        GroupTransform {
            flip_horizontal: true,
            ..GroupTransform::default()
        },
    )?;
    let before = source.clone();
    let mut target = ObjectRegistry::new(SlideId(283));
    // Selecting the shape explicitly as well must not promote it twice.
    let copy = source.copy_selection_to(&[shape, link, panel], &mut target)?;
    assert_eq!(source, before);
    let copied_panel = copy.id_map[&panel];
    let copied_link = copy.id_map[&link];
    let copied_shape = copy.id_map[&shape];
    assert_eq!(copy.copied_roots, [copied_panel, copied_link]);
    // The center (10,10) rotates about (50,10) to (50,-30), then
    // reflects about x=100 to (150,-30). The mirror reverses both turns.
    let placed = bounds(140, -40, 20, 20);
    let orientation = GroupTransform {
        rotation_deg: -120,
        flip_horizontal: true,
        flip_vertical: false,
    };
    for id in [copied_panel, copy.id_map[&child], copied_shape] {
        assert_eq!(shape_bounds(&target, id), placed);
    }
    assert_eq!(
        target.get(copied_panel).map(SlideObject::transform),
        Some(orientation)
    );
    assert_eq!(
        target.get(copied_shape).map(SlideObject::transform),
        Some(GroupTransform::default())
    );
    assert!(
        matches!(target.get(copy.id_map[&inside]), Some(SlideObject::Connector(c))
        if c.start == Some(ConnectorAnchor::Object { object: copied_shape, site_index: 1 })
        && c.end == Some(ConnectorAnchor::Free(Point::new(160, -30))))
    );

    // The retained free end crosses the two omitted transforms. The other
    // end is already absolute when it is detached from the omitted shape.
    let detached = Point::new(140, 50);
    assert_eq!(copy.diagnostics.len(), 1);
    assert_eq!(copy.diagnostics[0].copied_connector, copied_link);
    assert_eq!(copy.diagnostics[0].detached_to, detached);
    assert!(
        matches!(target.get(copied_link), Some(SlideObject::Connector(c))
        if c.start == Some(ConnectorAnchor::Free(detached))
        && c.end == Some(ConnectorAnchor::Free(Point::new(150, -20))))
    );
    target.validate()?;

    // Promoting the leaf directly in the same slide produces the same
    // geometry as ungrouping the retained hierarchy on the target.
    let duplicate = duplicate_slide_objects(&mut source, &[shape, link])?;
    let promoted = duplicate.id_map[&shape];
    assert_eq!(shape_bounds(&source, promoted), placed);
    assert_eq!(
        source.get(promoted).map(SlideObject::transform),
        Some(orientation)
    );
    assert_eq!(duplicate.diagnostics[0].detached_to, detached);
    target.ungroup_object(copied_panel)?;
    target.ungroup_object(copy.id_map[&child])?;
    assert_eq!(shape_bounds(&target, copied_shape), placed);
    assert_eq!(
        target.get(copied_shape).map(SlideObject::transform),
        Some(orientation)
    );
    for id in before.reading_order_sequence()? {
        assert_eq!(source.get(id), before.get(id));
    }
    source.validate()?;
    target.validate()
}

#[test]
fn promotion_overflow_rolls_back_both_copy_modes() -> Result<(), ObjectError> {
    let mut source = ObjectRegistry::new(SlideId(284));
    let x = i64::MAX - 100;
    let first = insert_shape(&mut source, "First", bounds(x, 0, 100, 100));
    let last = insert_shape(&mut source, "Last", bounds(x, 400, 100, 100));
    transformed_group(
        &mut source,
        &[first, last],
        GroupTransform {
            rotation_deg: -90,
            ..GroupTransform::default()
        },
    )?;
    let mut target = ObjectRegistry::new(SlideId(285));
    insert_shape(&mut target, "Existing", bounds(0, 0, 10, 10));
    let original = source.clone();
    let existing = target.clone();
    let overflow = ObjectError::Geometry {
        object: Some(last),
        error: GeometryError::Overflow,
    };
    assert_eq!(
        source.copy_selection_to(&[first, last], &mut target),
        Err(overflow.clone())
    );
    assert_eq!(target, existing);
    assert_eq!(source, original);
    assert_eq!(
        duplicate_slide_objects(&mut source, &[first, last]),
        Err(overflow)
    );
    assert_eq!(source, original);
    Ok(())
}

#[test]
fn split_validates_coverage_before_trusting_the_origin() -> Result<(), TableError> {
    let mut table = EditableTable::new(
        ObjectMeta::new(ObjectId(2), "Labels"),
        bounds(0, 0, 300, 20),
        1,
        3,
    )?;
    table.edit_cell_text(0, 0, "Heading")?;
    table.edit_cell_text(0, 1, "Subtitle")?;
    table.edit_cell_text(0, 2, "Independent text")?;
    table.merge_cells(TableRange::new(0, 0, 0, 1)?)?;

    // A forged span claims a neighboring origin without marking it covered.
    table.cells[0].col_span = 3;
    let before = table.clone();
    for col in [0, 1, 2] {
        assert_eq!(
            table.split_cell(0, col),
            Err(TableError::Overlap { row: 0, col: 2 })
        );
        assert_eq!(table, before);
    }
    table.cells[0].col_span = 2;
    table.cells[1].text = "Hidden text".into();
    let hidden = table.clone();
    assert_eq!(
        table.split_cell(0, 1),
        Err(TableError::CoveredCellHasText { row: 0, col: 1 })
    );
    assert_eq!(table, hidden);

    table.cells[1].text.clear();
    table.split_cell(0, 1)?;
    assert_eq!(table.cell_text(0, 0)?, "Heading\nSubtitle");
    assert_eq!(table.cell_text(0, 1)?, "");
    assert_eq!(table.cell_text(0, 2)?, "Independent text");
    table.validate()
}

#[test]
fn table_merge_split_validation_and_copy_preserved() {
    let slide = SlideId(290);
    let mut reg = ObjectRegistry::new(slide);
    let meta = reg.mint_meta("Table").expect("table meta");
    let table_id = meta.id;
    let mut table = EditableTable::new(meta, bounds(0, 0, 300, 300), 3, 3).expect("table");
    table.edit_cell_text(0, 0, "Item").expect("edit origin");
    table.edit_cell_text(0, 1, "Qty").expect("edit cell");
    table.edit_cell_text(2, 2, "Total").expect("edit cell");
    reg.insert_object(SlideObject::Table(table))
        .expect("insert table");
    reg.validate().expect("valid table registry");

    {
        let table = reg.table_mut(table_id).expect("table_mut");
        table
            .merge_cells(TableRange::new(0, 0, 1, 1).expect("range"))
            .expect("merge 2x2");
        table.validate().expect("valid after merge");
        assert_eq!(table.cell_text(0, 0).expect("text"), "Item\nQty");
        assert_eq!(table.cell_text(1, 1).expect("covered text"), "Item\nQty");
        let origin = table.cell(0, 0).expect("origin cell");
        assert_eq!(
            (origin.row_span, origin.col_span, origin.covered),
            (2, 2, false)
        );
        let covered = table.cell(1, 1).expect("covered cell");
        assert_eq!(
            (covered.row_span, covered.col_span, covered.covered),
            (0, 0, true)
        );
        assert!(covered.text.is_empty());
        assert_eq!(
            table
                .edit_cell_text(1, 1, "Illegal")
                .expect_err("covered edit rejected"),
            TableError::CoveredCell { row: 1, col: 1 }
        );
        assert_eq!(
            table
                .merge_cells(TableRange::new(1, 1, 2, 2).expect("range"))
                .expect_err("overlapping merge rejected"),
            TableError::OverlappingMerge { row: 1, col: 1 }
        );
        assert_eq!(
            table
                .merge_cells(TableRange::new(2, 2, 3, 3).expect("range"))
                .expect_err("out of bounds merge rejected"),
            TableError::OutOfBoundsRange {
                range: TableRange::new(2, 2, 3, 3).expect("range")
            }
        );
        let reversed = TableRange {
            start_row: 2,
            start_col: 0,
            end_row: 0,
            end_col: 0,
        };
        assert_eq!(
            table
                .merge_cells(reversed)
                .expect_err("reversed range rejected"),
            TableError::InvalidRange
        );
        table.edit_cell_text(0, 0, "Renamed").expect("edit origin");
        assert_eq!(table.cell_text(0, 0).expect("text"), "Renamed");
    }
    reg.validate().expect("valid after edits");

    {
        let table = reg.table_mut(table_id).expect("table_mut");
        // Splitting through a covered coordinate resolves to the origin.
        table.split_cell(1, 1).expect("split merged cell");
        table.validate().expect("valid after split");
        for row in 0..3 {
            for col in 0..3 {
                let cell = table.cell(row, col).expect("cell");
                assert_eq!((cell.row_span, cell.col_span, cell.covered), (1, 1, false));
            }
        }
        assert_eq!(table.cell_text(0, 0).expect("origin kept text"), "Renamed");
        assert_eq!(table.cell_text(1, 1).expect("split cell empty"), "");
        assert_eq!(
            table.split_cell(1, 1).expect_err("already split"),
            TableError::NotMerged { row: 1, col: 1 }
        );
    }

    // Malformed span grids fail closed on validation.
    let mut invalid_span = reg.table(table_id).expect("table").clone();
    invalid_span.cells[1].covered = true;
    invalid_span.cells[1].row_span = 1;
    invalid_span.cells[1].col_span = 1;
    assert_eq!(
        invalid_span.validate().expect_err("invalid span"),
        TableError::InvalidSpan { row: 0, col: 1 }
    );

    let mut overlapping = reg.table(table_id).expect("table").clone();
    overlapping.cells[0].row_span = 3;
    overlapping.cells[0].col_span = 3;
    assert_eq!(
        overlapping.validate().expect_err("overlap"),
        TableError::Overlap { row: 0, col: 1 }
    );

    let mut out_of_bounds = reg.table(table_id).expect("table").clone();
    out_of_bounds.cells[0].row_span = 4;
    out_of_bounds.cells[0].col_span = 1;
    assert_eq!(
        out_of_bounds.validate().expect_err("span out of bounds"),
        TableError::SpanOutOfBounds { row: 0, col: 0 }
    );

    let mut uncovered = reg.table(table_id).expect("table").clone();
    uncovered.cells[1].covered = true;
    uncovered.cells[1].row_span = 0;
    uncovered.cells[1].col_span = 0;
    uncovered.cells[1].text.clear();
    assert_eq!(
        uncovered.validate().expect_err("uncovered"),
        TableError::InvalidCoverage { row: 0, col: 1 }
    );

    let mut covered_text = reg.table(table_id).expect("table").clone();
    covered_text
        .merge_cells(TableRange::new(0, 0, 0, 1).expect("range"))
        .expect("merge");
    covered_text.cells[1].text = "not allowed".to_owned();
    assert_eq!(
        covered_text.validate().expect_err("covered text"),
        TableError::CoveredCellHasText { row: 0, col: 1 }
    );

    // Copy preserves merged spans and edited text, with fresh ids.
    {
        let table = reg.table_mut(table_id).expect("table_mut");
        table
            .merge_cells(TableRange::new(1, 1, 2, 2).expect("range"))
            .expect("merge for copy");
        table
            .edit_cell_text(1, 1, "Merged block")
            .expect("edit merged origin");
    }
    let source_before = reg.clone();
    let mut target = ObjectRegistry::new(SlideId(291));
    let report = copy_selection_to_slide(&reg, &[table_id], &mut target).expect("copy table");
    assert_eq!(report.id_map.len(), 1);
    assert_eq!(reg, source_before);
    target.validate().expect("copied table valid");
    let copied_id = report.id_map[&table_id];
    let copied = target.table(copied_id).expect("copied table");
    let source_table = reg.table(table_id).expect("source table");
    assert_eq!(copied.cells, source_table.cells);
    assert_eq!(copied.rows, source_table.rows);
    assert_eq!(copied.cols, source_table.cols);
    assert_eq!(copied.cell_text(2, 2).expect("text"), "Merged block");
    {
        let copied = target.table_mut(copied_id).expect("copied table_mut");
        copied
            .edit_cell_text(0, 0, "Target only")
            .expect("edit target copy");
        copied.split_cell(2, 2).expect("split target copy");
    }
    target.validate().expect("target table still valid");
    assert_eq!(
        reg.table(table_id)
            .expect("source")
            .cell_text(0, 0)
            .expect("text"),
        "Renamed"
    );
    assert_eq!(
        reg.table(table_id)
            .expect("source")
            .cell(1, 1)
            .expect("cell")
            .row_span,
        2
    );
    assert!(
        reg.table(table_id)
            .expect("source")
            .cell(2, 2)
            .expect("cell")
            .covered
    );
}

#[test]
fn chart_series_mutations_validation_and_copy_preserved() {
    let slide = SlideId(300);
    let mut reg = ObjectRegistry::new(slide);
    let meta = reg.mint_meta("Chart").expect("chart meta");
    let chart_id = meta.id;
    let mut chart = EditableChart::new(
        meta,
        bounds(0, 0, 400, 300),
        ChartKind::Bar,
        "Revenue",
        vec!["Q1".to_owned(), "Q2".to_owned(), "Q3".to_owned()],
    );
    let sales = chart
        .add_series(ChartSeries::new("Sales", vec![1.5, 2.5, 3.5]).with_source_ref("Sheet1!B2:B4"))
        .expect("add sales");
    assert_eq!(sales, 0);
    let costs = chart
        .add_series(ChartSeries::new("Costs", vec![1.0, 2.0, 0.5]))
        .expect("add costs");
    assert_eq!(costs, 1);
    assert_eq!(
        chart
            .add_series(ChartSeries::new("Bad", vec![1.0, 2.0]))
            .expect_err("length mismatch add"),
        ChartError::SeriesLengthMismatch {
            series: 2,
            expected: 3,
            actual: 2,
        }
    );
    assert_eq!(chart.series.len(), 2);
    assert_eq!(
        chart
            .update_series(0, ChartSeries::new("Short", vec![1.0]))
            .expect_err("length mismatch update"),
        ChartError::SeriesLengthMismatch {
            series: 0,
            expected: 3,
            actual: 1,
        }
    );
    assert_eq!(chart.series[0].name, "Sales");
    chart
        .update_series(1, ChartSeries::new("Costs Q", vec![1.0, 1.5, 0.5]))
        .expect("update series");
    chart.rename_series(0, "Revenue").expect("rename series");
    assert_eq!(chart.series[0].name, "Revenue");
    assert_eq!(chart.series[1].name, "Costs Q");
    assert_eq!(
        chart
            .add_series(ChartSeries::new("Nan", vec![1.0, f64::NAN, 3.0]))
            .expect_err("nan rejected"),
        ChartError::InvalidValue {
            series: 2,
            value_index: 1,
        }
    );
    assert_eq!(
        chart
            .update_series(0, ChartSeries::new("Inf", vec![f64::INFINITY, 2.0, 3.0]))
            .expect_err("infinity rejected"),
        ChartError::InvalidValue {
            series: 0,
            value_index: 0,
        }
    );
    assert_eq!(
        chart
            .set_categories(vec!["Only".to_owned()])
            .expect_err("category mismatch rejected"),
        ChartError::SeriesLengthMismatch {
            series: 0,
            expected: 1,
            actual: 3,
        }
    );
    chart
        .set_categories(vec!["Jan".to_owned(), "Feb".to_owned(), "Mar".to_owned()])
        .expect("set categories");
    let removed = chart.remove_series(1).expect("remove series");
    assert_eq!(removed.name, "Costs Q");
    assert_eq!(chart.series.len(), 1);
    assert_eq!(
        chart.remove_series(9).expect_err("index out of range"),
        ChartError::SeriesIndexOutOfRange { index: 9, count: 1 }
    );
    chart.set_title("Revenue 2026");
    chart.validate().expect("chart valid");
    reg.insert_object(SlideObject::Chart(chart))
        .expect("insert chart");
    reg.validate().expect("registry valid");

    // Invalid chart data injected directly is caught by structural validation.
    let mut invalid = reg.clone();
    match invalid.get_mut(chart_id) {
        Some(SlideObject::Chart(chart)) => chart.series[0].values[0] = f64::NAN,
        other => panic!("expected chart, got {other:?}"),
    }
    assert_eq!(
        invalid.validate().expect_err("invalid chart rejected"),
        ObjectError::Chart {
            object: chart_id,
            error: ChartError::InvalidValue {
                series: 0,
                value_index: 0,
            },
        }
    );

    let source_before = reg.clone();
    let mut target = ObjectRegistry::new(SlideId(301));
    let report = copy_selection_to_slide(&reg, &[chart_id], &mut target).expect("copy chart");
    assert_eq!(report.id_map.len(), 1);
    assert_eq!(reg, source_before);
    target.validate().expect("target chart valid");
    let copied_id = report.id_map[&chart_id];
    let copied = target.chart(copied_id).expect("copied chart").clone();
    let source_chart = reg.chart(chart_id).expect("source chart");
    assert_eq!(copied.kind, source_chart.kind);
    assert_eq!(copied.title, "Revenue 2026");
    assert_eq!(copied.categories, vec!["Jan", "Feb", "Mar"]);
    assert_eq!(copied.series.len(), 1);
    assert_eq!(copied.series[0].name, "Revenue");
    assert_eq!(copied.series[0].values, vec![1.5, 2.5, 3.5]);
    assert_eq!(copied.series[0].source_ref.as_deref(), Some("Sheet1!B2:B4"));
    {
        let target_chart = target.chart_mut(copied_id).expect("target chart");
        target_chart
            .add_series(ChartSeries::new("Added", vec![1.0, 1.0, 1.0]))
            .expect("copied chart remains editable");
        target_chart.set_title("Target title");
    }
    target.validate().expect("target chart still valid");
    assert_eq!(reg.chart(chart_id).expect("source").title, "Revenue 2026");
    assert_eq!(reg.chart(chart_id).expect("source").series.len(), 1);
    assert_eq!(target.chart(copied_id).expect("target").series.len(), 2);
}

#[test]
fn formula_text_edit_validation_and_copy_remains_editable() {
    let slide = SlideId(310);
    let mut reg = ObjectRegistry::new(slide);
    let meta = reg.mint_meta("Formula").expect("formula meta");
    let formula_id = meta.id;
    let mut formula = EditableFormula::new(
        meta,
        bounds(0, 0, 200, 80),
        FormulaSyntax::Latex,
        "E = mc^2",
    )
    .expect("formula");
    formula.set_display_mode(FormulaDisplayMode::Display);
    formula.set_cached_preview(Some("cached".to_owned()));
    reg.insert_object(SlideObject::Formula(formula))
        .expect("insert formula");
    reg.validate().expect("valid formula registry");

    {
        let formula = reg.formula_mut(formula_id).expect("formula_mut");
        assert!(formula.is_editable());
        assert_eq!(
            formula
                .set_text("   ")
                .expect_err("empty formula text rejected"),
            FormulaError::EmptyText
        );
        assert_eq!(formula.text, "E = mc^2");
        assert_eq!(formula.cached_preview.as_deref(), Some("cached"));
        formula
            .set_text("\\frac{1}{2}")
            .expect("edit structured text");
        assert_eq!(formula.text, "\\frac{1}{2}");
        assert_eq!(formula.cached_preview, None);
        assert!(formula.is_editable());
        assert!(formula.set_syntax(FormulaSyntax::Omml));
        formula.set_display_mode(FormulaDisplayMode::Inline);
        formula.set_cached_preview(Some("preview-2".to_owned()));
    }
    reg.validate().expect("valid after formula edits");

    let source_before = reg.clone();
    let mut target = ObjectRegistry::new(SlideId(311));
    let report = copy_selection_to_slide(&reg, &[formula_id], &mut target).expect("copy formula");
    assert_eq!(report.id_map.len(), 1);
    assert_eq!(reg, source_before);
    target.validate().expect("target formula valid");
    let copied_id = report.id_map[&formula_id];
    let copied = target.formula(copied_id).expect("copied formula");
    let math_ns = "http://schemas.openxmlformats.org/officeDocument/2006/math";
    let half_omml = format!(
        "<m:oMath xmlns:m=\"{math_ns}\"><m:f>\
         <m:num><m:r><m:t>1</m:t></m:r></m:num>\
         <m:den><m:r><m:t>2</m:t></m:r></m:den>\
         </m:f></m:oMath>"
    );
    assert_eq!(copied.text, half_omml);
    assert_eq!(copied.syntax, FormulaSyntax::Omml);
    assert_eq!(copied.display_mode, FormulaDisplayMode::Inline);
    assert_eq!(copied.cached_preview.as_deref(), Some("preview-2"));
    assert!(copied.is_editable());
    {
        let target_formula = target.formula_mut(copied_id).expect("target formula");
        assert_eq!(
            target_formula.set_text("\\sum_{i=1}^{n} i"),
            Err(FormulaError::InvalidOmml)
        );
        let edited_omml =
            format!(r#"<m:oMath xmlns:m="{math_ns}"><m:r><m:t>x</m:t></m:r></m:oMath>"#);
        target_formula
            .set_text(&edited_omml)
            .expect("target formula edit");
        assert_eq!(target_formula.text, edited_omml);
        assert!(target_formula.is_editable());
    }
    target.validate().expect("target formula still valid");
    assert_eq!(reg.formula(formula_id).expect("source").text, half_omml);

    // An empty formula injected into the registry fails validation.
    let mut invalid = reg.clone();
    match invalid.get_mut(formula_id) {
        Some(SlideObject::Formula(formula)) => formula.text.clear(),
        other => panic!("expected formula, got {other:?}"),
    }
    assert_eq!(
        invalid.validate().expect_err("empty formula rejected"),
        ObjectError::Formula {
            object: formula_id,
            error: FormulaError::EmptyText,
        }
    );
}

#[test]
fn accessibility_reading_order_and_unsupported_degradation() {
    let slide = SlideId(320);
    let mut reg = ObjectRegistry::new(slide);
    let a = insert_shape(&mut reg, "A", bounds(0, 0, 50, 50));
    let b = insert_shape(&mut reg, "B", bounds(60, 0, 50, 50));
    reg.set_alt_text(a, Some("Accessible shape".to_owned()))
        .expect("alt a");
    reg.set_decorative(b, true).expect("decorative b");

    let legacy_meta = reg.mint_meta("Legacy").expect("legacy meta");
    let legacy_id = legacy_meta.id;
    reg.insert_object(SlideObject::UnsupportedEmbedded(UnsupportedEmbedded::new(
        legacy_meta.with_alt_text("Legacy alt"),
        "Package",
        "application/vnd.ms-package",
        None,
        "OLE compound object is unsupported",
    )))
    .expect("insert legacy");
    let activex_meta = reg.mint_meta("ActiveX").expect("activex meta");
    let activex_id = activex_meta.id;
    reg.insert_object(SlideObject::UnsupportedEmbedded(UnsupportedEmbedded::new(
        activex_meta,
        "Forms.HTML.CommandButton.1",
        "application/vnd.ms-office.activeX",
        Some("Button fallback".to_owned()),
        "ActiveX control is unsupported",
    )))
    .expect("insert activex");
    reg.validate().expect("valid registry");

    let diagnostics = reg.degradation_diagnostics().expect("diagnostics");
    assert_eq!(diagnostics.len(), 2);
    assert_eq!(diagnostics[0].object_id, legacy_id);
    assert_eq!(diagnostics[0].prog_id, "Package");
    assert_eq!(diagnostics[0].content_type, "application/vnd.ms-package");
    assert_eq!(
        diagnostics[0].fallback_alt_text.as_deref(),
        Some("Legacy alt")
    );
    assert_eq!(diagnostics[0].reason, "OLE compound object is unsupported");
    assert!(!diagnostics[0].editable);
    assert_eq!(diagnostics[1].object_id, activex_id);
    assert_eq!(
        diagnostics[1].fallback_alt_text.as_deref(),
        Some("Button fallback")
    );
    assert!(!diagnostics[1].editable);

    // Reading order is a deterministic, duplicate-free permutation.
    let sequence = reg.reading_order_sequence().expect("reading sequence");
    assert_eq!(sequence.len(), reg.len());
    let unique: BTreeSet<ObjectId> = sequence.iter().copied().collect();
    assert_eq!(unique.len(), sequence.len());
    let reversed: Vec<ObjectId> = sequence.iter().rev().copied().collect();
    reg.reorder_reading_order(&reversed)
        .expect("reorder reading order");
    assert_eq!(
        reg.reading_order_sequence().expect("reading sequence"),
        reversed
    );
    for (index, id) in reversed.iter().enumerate() {
        assert_eq!(
            reg.get(*id).expect("object").reading_order(),
            u32::try_from(index).expect("u32")
        );
    }
    assert_eq!(
        reg.reorder_reading_order(&reversed[..2])
            .expect_err("wrong count"),
        ObjectError::ReadingOrderCountMismatch {
            expected: 4,
            actual: 2,
        }
    );
    let mut duplicate_order = reversed.clone();
    duplicate_order[1] = duplicate_order[0];
    let duplicate_value = duplicate_order[0];
    assert_eq!(
        reg.reorder_reading_order(&duplicate_order)
            .expect_err("duplicate in order"),
        ObjectError::DuplicateSelection(duplicate_value)
    );

    // Copying a subset preserves the relative reading order of the subset,
    // including alt-text/decorative flags and unsupported diagnostics.
    let source_before = reg.clone();
    let mut target = ObjectRegistry::new(SlideId(321));
    let report = copy_selection_to_slide(&reg, &[b, a, legacy_id, activex_id], &mut target)
        .expect("copy accessibility objects");
    assert_eq!(report.id_map.len(), 4);
    assert_eq!(reg, source_before);
    target.validate().expect("target valid");
    let source_order: Vec<ObjectId> = reg
        .reading_order_sequence()
        .expect("source order")
        .into_iter()
        .filter(|id| report.id_map.contains_key(id))
        .map(|id| report.id_map[&id])
        .collect();
    let target_order: Vec<ObjectId> = target
        .reading_order_sequence()
        .expect("target order")
        .into_iter()
        .filter(|id| report.id_map.values().any(|mapped| mapped == id))
        .collect();
    assert_eq!(source_order, target_order);
    assert_eq!(
        target
            .get(report.id_map[&a])
            .and_then(SlideObject::alt_text),
        Some("Accessible shape")
    );
    assert!(target
        .get(report.id_map[&b])
        .map(SlideObject::decorative)
        .unwrap_or(false));
    let copied_diagnostics = target
        .degradation_diagnostics()
        .expect("target diagnostics");
    assert_eq!(copied_diagnostics.len(), 2);
    assert_eq!(copied_diagnostics[0].object_id, report.id_map[&activex_id]);
    assert_eq!(
        copied_diagnostics[0].fallback_alt_text.as_deref(),
        Some("Button fallback")
    );
    assert!(!copied_diagnostics[0].editable);
    assert_eq!(copied_diagnostics[1].object_id, report.id_map[&legacy_id]);
    assert_eq!(
        copied_diagnostics[1].fallback_alt_text.as_deref(),
        Some("Legacy alt")
    );
}

#[test]
fn bounded_operation_sequence_keeps_invariants() {
    let source_slide = SlideId(400);
    let target_slide = SlideId(401);
    let mut source = ObjectRegistry::new(source_slide);
    let mut target = ObjectRegistry::new(target_slide);
    for step in 0..8i64 {
        let a = insert_shape(
            &mut source,
            &format!("A{step}"),
            bounds(step * 10, 20, 80, 40),
        );
        let b = insert_shape(
            &mut source,
            &format!("B{step}"),
            bounds(step * 10 + 100, 30, 60, 50),
        );
        source
            .set_alt_text(a, Some(format!("alt-{step}")))
            .expect("alt");
        source.set_decorative(b, step % 2 == 0).expect("decorative");
        let connector = insert_connector(&mut source, &format!("C{step}"));
        source
            .connect_objects(
                connector,
                ConnectorEndpoint::object(source_slide, a, 1),
                ConnectorEndpoint::object(source_slide, b, 3),
            )
            .expect("connect");
        source.validate().expect("valid after connect");

        let group = source.group_objects(&[a, b]).expect("group");
        source.validate().expect("valid after group");
        source.move_by(group, step * 3, -step).expect("move group");
        source.validate().expect("valid after move");
        source
            .align_objects(
                &[group],
                AlignMode::CenterX,
                AlignReference::Slide {
                    width: 1000,
                    height: 600,
                },
            )
            .expect("align");
        source.validate().expect("valid after align");

        let roots = source.root_ids();
        let report = copy_selection_to_slide(&source, &roots, &mut target).expect("copy");
        target.validate().expect("target valid after copy");
        assert_eq!(report.id_map.len(), source.len());
        assert!(report.diagnostics.is_empty());

        let duplicate = duplicate_slide_objects(&mut source, &[group]).expect("duplicate");
        source.validate().expect("valid after duplicate");
        assert_eq!(duplicate.id_map.len(), 3);
        let duplicate_group = duplicate.id_map[&group];
        let ungrouped = source
            .ungroup_object(duplicate_group)
            .expect("ungroup duplicate");
        source.validate().expect("valid after duplicate ungroup");
        assert_eq!(ungrouped.promoted_children.len(), 2);

        let removal = source.remove_object(group).expect("remove group");
        source.validate().expect("valid after group removal");
        assert_eq!(removal.detached_anchors.len(), 2);
        source.remove_object(connector).expect("remove connector");
        source.validate().expect("valid after connector removal");
        for promoted in ungrouped.promoted_children {
            source
                .remove_object(promoted)
                .expect("remove promoted duplicate child");
            source.validate().expect("valid after promoted removal");
        }
        assert!(source.is_empty());
    }
    source.validate().expect("source valid at end");
    target.validate().expect("target valid at end");
    assert_eq!(target.len(), 8 * 4);
}

#[test]
fn table_grid_cap_rejects_oversized_dimensions_before_allocation() {
    let meta = ObjectMeta::new(ObjectId(2), "Oversized Table");
    let table_bounds = bounds(0, 0, 300, 300);
    for (rows, cols) in [
        (1, usize::MAX),
        (usize::MAX, 1),
        (usize::MAX, usize::MAX),
        (MAX_TABLE_CELLS + 1, 1),
        (1, MAX_TABLE_CELLS + 1),
        (MAX_TABLE_CELLS, 2),
    ] {
        assert_eq!(
            EditableTable::new(meta.clone(), table_bounds, rows, cols)
                .expect_err("oversized grid must be rejected"),
            TableError::GridTooLarge,
            "{rows} x {cols} grid must return GridTooLarge"
        );
    }
    let table =
        EditableTable::new(meta, table_bounds, 10, 10).expect("bounded table still constructs");
    table.validate().expect("bounded table validates");
    assert_eq!(table.cells.len(), 100);
}
