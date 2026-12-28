//! C12 (#1163) relationship selection and shared evaluation limits.

use setjoin_spreadsheet::data_model::{
    parse_dax, Aggregate, Cardinality, Column, Context, Definition, Diagnostic, Direction, Expr,
    Field, Item, Kind, ModelError, Operation, Relationship, Table, MAX_CELLS, MAX_DEPTH,
    MAX_FILTERS, MAX_MEASURES,
};
use setjoin_spreadsheet::CellValue;

fn number(value: f64) -> Item {
    Item::new(CellValue::Number(value)).unwrap()
}

fn column(name: &str) -> Column {
    Column {
        name: name.into(),
        kind: Kind::Number,
    }
}

fn deliveries() -> Definition {
    let depot = Field::new("Depot", "id");
    Definition {
        tables: vec![
            Table {
                name: "Depot".into(),
                columns: vec![column("id"), column("fee")],
                primary_key: Some("id".into()),
                rows: vec![
                    vec![number(1.0), number(2.0)],
                    vec![number(2.0), number(5.0)],
                    vec![number(3.0), number(7.0)],
                ],
            },
            Table {
                name: "Parcel".into(),
                columns: vec![column("origin"), column("destination"), column("revenue")],
                primary_key: None,
                rows: vec![
                    vec![number(1.0), number(2.0), number(8.0)],
                    vec![number(1.0), number(2.0), number(6.0)],
                    vec![number(2.0), number(1.0), number(10.0)],
                    vec![number(9.0), number(3.0), number(7.0)],
                    vec![
                        Item::new(CellValue::Empty).unwrap(),
                        number(1.0),
                        number(1.0),
                    ],
                ],
            },
        ],
        relationships: vec![
            Relationship {
                from: depot.clone(),
                to: Field::new("Parcel", "origin"),
                cardinality: Cardinality::OneToMany,
                direction: Direction::Single,
                active: true,
            },
            Relationship {
                from: Field::new("Parcel", "destination"),
                to: depot,
                cardinality: Cardinality::ManyToOne,
                direction: Direction::Both,
                active: false,
            },
        ],
        measures: [
            ("revenue".into(), parse_dax("SUM(Parcel[revenue])").unwrap()),
            (
                "fees".into(),
                Expr::Related {
                    from: "Parcel".into(),
                    field: Field::new("Depot", "fee"),
                    aggregate: Aggregate::Sum,
                },
            ),
            (
                "net".into(),
                Expr::Arithmetic(Operation::Subtract, "revenue".into(), "fees".into()),
            ),
        ]
        .into(),
    }
}

#[test]
fn switching_depot_roles_rebuilds_lookups_and_filters_but_keeps_integrity_findings() {
    let mut data = deliveries();
    let axis = Field::new("Depot", "id");
    let parcel = Context::from([(Field::new("Parcel", "revenue"), number(7.0))]);
    let all = Context::new();
    let measures = ["revenue", "fees", "net"];
    let model = data.validate().unwrap();
    assert_eq!(model.related_path("Parcel", "Depot"), Ok(vec![0]));
    assert_eq!(model.related("Parcel", 3, &axis), Ok(None));
    assert_eq!(model.visible_rows("Depot", &parcel), Ok(vec![0, 1, 2]));
    let origins = model.report(&axis, &measures, &all).unwrap();
    assert_eq!(
        origins.diagnostics,
        [
            Diagnostic::Unmatched {
                relationship: 0,
                row: 3,
                key: number(9.0),
            },
            Diagnostic::Unmatched {
                relationship: 0,
                row: 4,
                key: Item::new(CellValue::Empty).unwrap(),
            },
        ]
    );
    assert_eq!(origins.groups[&number(1.0)]["net"], Some(10.0));
    assert_eq!(origins.groups[&number(2.0)]["net"], Some(5.0));
    assert_eq!(origins.groups[&number(3.0)]["net"], None);
    // Both unmatched parcels contribute revenue only to the independent total.
    assert_eq!(origins.total["revenue"], Some(32.0));
    assert_eq!(origins.total["fees"], Some(9.0));
    assert_eq!(origins.total["net"], Some(23.0));

    data.relationships[0].active = false;
    data.relationships[1].active = true;
    let model = data.validate().unwrap();
    assert_eq!(model.related_path("Parcel", "Depot"), Ok(vec![1]));
    assert_eq!(model.related("Parcel", 3, &axis), Ok(Some(&number(3.0))));
    assert_eq!(model.visible_rows("Depot", &parcel), Ok(vec![2]));
    let destinations = model.report(&axis, &measures, &all).unwrap();
    assert_eq!(destinations.diagnostics, origins.diagnostics);
    assert_eq!(destinations.groups[&number(1.0)]["net"], Some(7.0));
    assert_eq!(destinations.groups[&number(2.0)]["net"], Some(4.0));
    assert_eq!(destinations.groups[&number(3.0)]["net"], Some(0.0));
    assert_eq!(destinations.total["fees"], Some(21.0));
    assert_eq!(destinations.total["net"], Some(11.0));
}

#[test]
fn related_measure_requires_one_unambiguous_active_depot_role() {
    let mut data = deliveries();
    data.relationships[1].active = true;
    data.relationships[1].direction = Direction::Single;
    assert_eq!(
        data.validate().unwrap_err(),
        ModelError::AmbiguousPath {
            from: "Depot".into(),
            to: "Parcel".into(),
        }
    );

    data.relationships[1].direction = Direction::Both;
    assert_eq!(
        data.validate().unwrap_err(),
        ModelError::RelationshipCycle("Depot".into())
    );

    for link in &mut data.relationships {
        link.active = false;
    }
    assert_eq!(
        data.validate().unwrap_err(),
        ModelError::NoRelatedPath {
            from: "Parcel".into(),
            to: "Depot".into(),
        }
    );
}

#[test]
fn inactive_links_count_toward_the_combined_foreign_row_bound() {
    let mut data = deliveries();
    let rows = 10_000;
    data.tables[1].rows = vec![vec![number(1.0), number(2.0), number(8.0)]; rows];
    let inactive = data.relationships[1].clone();
    data.relationships
        .resize(MAX_CELLS / rows, inactive.clone());
    let model = data.validate().unwrap();
    assert_eq!(model.evaluate("fees", &Context::new()), Ok(Some(20_000.0)));

    data.relationships.push(inactive);
    assert_eq!(
        data.validate().unwrap_err(),
        ModelError::Limit("relationship rows")
    );
}

#[test]
fn calculate_and_grouping_charge_only_new_filter_fields() {
    let mut data = deliveries();
    let axis = Field::new("Depot", "id");
    let mut filters = Context::new();
    let depot = &mut data.tables[0];
    for i in 1..MAX_FILTERS {
        let name = format!("flag{i}");
        depot.columns.push(column(&name));
        for row in &mut depot.rows {
            row.push(number(1.0));
        }
        filters.insert(Field::new("Depot", &name), number(1.0));
    }
    data.measures.insert(
        "second".into(),
        Expr::Calculate {
            measure: "revenue".into(),
            overrides: Context::from([(axis.clone(), number(2.0))]),
        },
    );
    let model = data.validate().unwrap();
    filters.insert(axis.clone(), number(1.0));
    let report = model
        .report(&axis, &["revenue", "second"], &filters)
        .unwrap();
    assert_eq!(report.groups.len(), 1);
    assert_eq!(report.groups[&number(1.0)]["revenue"], Some(14.0));
    assert_eq!(report.groups[&number(1.0)]["second"], Some(10.0));

    filters.remove(&axis);
    filters.insert(Field::new("Parcel", "revenue"), number(8.0));
    assert_eq!(model.evaluate("revenue", &filters), Ok(Some(8.0)));
    assert_eq!(
        model.evaluate("second", &filters),
        Err(ModelError::Limit("filters"))
    );
    assert_eq!(
        model.report(&axis, &["revenue"], &filters),
        Err(ModelError::Limit("filters"))
    );
    filters.remove(&Field::new("Depot", "flag1"));
    assert_eq!(model.evaluate("second", &filters), Ok(None));
}

#[test]
fn report_shares_work_across_related_and_direct_measures_and_resets_after_failure() {
    let mut data = deliveries();
    data.tables[0].rows = (1..=550)
        .map(|id| vec![number(id as f64), number(2.0)])
        .collect();
    data.tables[1].rows = (1..=550)
        .flat_map(|id| vec![vec![number(id as f64), number(1.0), number(3.0)]; 4])
        .collect();
    let model = data.validate().unwrap();
    let axis = Field::new("Depot", "id");
    let all = Context::new();
    // Each scan fits alone. Repeating both scans for every depot exceeds the report budget.
    let fees = model.report(&axis, &["fees"], &all).unwrap();
    assert_eq!(fees.groups.len(), 550);
    assert_eq!(fees.total["fees"], Some(4400.0));
    assert_eq!(
        model.report(&axis, &["revenue", "fees"], &all),
        Err(ModelError::Limit("work"))
    );
    let revenue = model.report(&axis, &["revenue"], &all).unwrap();
    assert_eq!(revenue.total["revenue"], Some(6600.0));
    assert_eq!(revenue.groups[&number(550.0)]["revenue"], Some(12.0));
}

#[test]
fn shared_measure_chain_can_reach_the_depth_limit_and_fill_a_report() {
    let mut data = deliveries();
    data.measures.retain(|name, _| name == "fees");
    let mut previous = String::from("fees");
    for level in 1..MAX_DEPTH {
        let name = format!("level{level:02}");
        data.measures.insert(
            name.clone(),
            Expr::Arithmetic(Operation::Add, previous, "fees".into()),
        );
        previous = name;
    }
    for i in data.measures.len()..MAX_MEASURES {
        data.measures
            .insert(format!("extra{i}"), Expr::Constant(i as f64));
    }
    let model = data.validate().unwrap();
    let mut names: Vec<_> = data.measures.keys().map(String::as_str).collect();
    let axis = Field::new("Depot", "id");
    let report = model.report(&axis, &names, &Context::new()).unwrap();
    assert_eq!(report.total.len(), MAX_MEASURES);
    assert_eq!(report.total[&previous], Some(9.0 * MAX_DEPTH as f64));
    assert_eq!(report.groups[&number(3.0)][&previous], None);
    names.push("fees");
    assert_eq!(
        model.report(&axis, &names, &Context::new()),
        Err(ModelError::Limit("report measures"))
    );

    // Replace a leaf so only the depth limit can reject the extra level.
    data.measures.insert(
        format!("extra{MAX_DEPTH}"),
        Expr::Arithmetic(Operation::Add, previous, "fees".into()),
    );
    assert_eq!(
        data.validate().unwrap_err(),
        ModelError::Limit("expression depth")
    );
}
