//! Synthetic C12 model. No workbook caches or external data sources.
mod support;

use setjoin_spreadsheet::data_model::*;
use setjoin_spreadsheet::{CellValue, ExcelDate, Workbook};
use std::collections::BTreeMap;

fn n(value: f64) -> Item {
    Item::new(CellValue::Number(value)).unwrap()
}
fn text(value: &str) -> Item {
    Item::new(CellValue::Text(value.into())).unwrap()
}
fn blank() -> Item {
    Item::new(CellValue::Empty).unwrap()
}
fn yes() -> Item {
    Item::new(CellValue::Boolean(true)).unwrap()
}
fn day() -> Item {
    Item::new(CellValue::Date(ExcelDate::from_ymd(2024, 6, 15).unwrap())).unwrap()
}
fn field(table: &str, column: &str) -> Field {
    Field::new(table, column)
}
fn table(name: &str, columns: &[(&str, Kind)], rows: Vec<Vec<Item>>) -> Table {
    Table {
        name: name.into(),
        columns: columns
            .iter()
            .map(|&(name, kind)| Column {
                name: name.into(),
                kind,
            })
            .collect(),
        primary_key: Some("id".into()),
        rows,
    }
}
fn link(one: &str, many: &str, fk: &str) -> Relationship {
    Relationship {
        from: field(one, "id"),
        to: field(many, fk),
        cardinality: Cardinality::OneToMany,
        active: true,
        direction: Direction::Single,
    }
}
fn arithmetic(op: Operation, left: &str, right: &str) -> Expr {
    Expr::Arithmetic(op, left.into(), right.into())
}
fn region(value: &str) -> Context {
    Context::from([(field("Region", "name"), text(value))])
}
fn sales() -> Definition {
    use Kind::*;
    use Operation::*;
    let tables = vec![
        table(
            "Region",
            &[("id", Number), ("name", Text)],
            vec![
                vec![n(1.), text("West")],
                vec![n(2.), text("East")],
                vec![n(3.), text("North")],
            ],
        ),
        table(
            "Shop",
            &[("id", Number), ("region", Number), ("fee", Number)],
            vec![vec![n(10.), n(1.), n(3.)], vec![n(20.), n(2.), n(2.)]],
        ),
        table(
            "Sale",
            &[
                ("id", Number),
                ("shop", Number),
                ("amount", Number),
                ("day", Date),
                ("paid", Boolean),
            ],
            vec![
                vec![n(11.), n(10.), n(4.), day(), yes()],
                vec![n(12.), n(10.), n(6.), blank(), blank()],
                vec![n(13.), n(20.), n(8.), day(), yes()],
                vec![n(14.), n(90.), n(2.), blank(), blank()],
                vec![n(15.), blank(), blank(), day(), blank()],
            ],
        ),
    ];
    let mut shop = link("Shop", "Sale", "shop");
    std::mem::swap(&mut shop.from, &mut shop.to);
    shop.cardinality = Cardinality::ManyToOne;
    let relationships = vec![link("Region", "Shop", "region"), shop];
    let mut measures = BTreeMap::new();
    for (name, dax) in [
        ("sales", "sum(Sale[amount])"),
        ("avg", " AVERAGE (Sale[amount]) "),
        ("count", "COUNT(Sale[amount])"),
        ("days", "COUNT(Sale[day])"),
        ("paid", "COUNTA(Sale[paid])"),
        ("shops", "DISTINCTCOUNT(Sale[shop])"),
        ("min", "MIN(Sale[amount])"),
        ("max", "MAX(Sale[amount])"),
        ("regions", "COUNTA(Region[name])"),
    ] {
        measures.insert(name.into(), parse_dax(dax).unwrap());
    }
    for (name, expr) in [
        (
            "fees",
            Expr::Related {
                from: "Sale".into(),
                field: field("Shop", "fee"),
                aggregate: Aggregate::Sum,
            },
        ),
        (
            "markets",
            Expr::Related {
                from: "Sale".into(),
                field: field("Region", "name"),
                aggregate: Aggregate::DistinctCount,
            },
        ),
        (
            "east",
            Expr::Calculate {
                measure: "sales".into(),
                overrides: region("East"),
            },
        ),
        ("net", arithmetic(Subtract, "sales", "fees")),
        ("gross", arithmetic(Add, "net", "fees")),
        ("mean", arithmetic(Divide, "gross", "count")),
        ("product", arithmetic(Multiply, "avg", "count")),
        ("zero", Expr::Constant(0.)),
        ("undefined", arithmetic(Divide, "sales", "zero")),
    ] {
        measures.insert(name.into(), expr);
    }
    Definition {
        tables,
        relationships,
        measures,
    }
}

#[test]
fn grouped_report_recalculates_measures_and_grand_totals_from_rows() {
    let mut data = sales();
    let model = data.validate().unwrap();
    assert_eq!(
        model.diagnostics(),
        &[
            Diagnostic::Unmatched {
                relationship: 1,
                row: 3,
                key: n(90.)
            },
            Diagnostic::Unmatched {
                relationship: 1,
                row: 4,
                key: blank()
            },
        ]
    );
    let axis = field("Region", "name");
    let report = model
        .report(
            &axis,
            &["sales", "mean", "east", "fees", "markets"],
            &Context::new(),
        )
        .unwrap();
    assert_eq!(
        report.groups.keys().cloned().collect::<Vec<_>>(),
        [text("East"), text("North"), text("West")]
    );
    let west = &report.groups[&text("West")];
    assert_eq!(report.diagnostics, model.diagnostics());
    assert_eq!(model.visible_rows("Sale", &region("West")), Ok(vec![0, 1]));
    assert_eq!(
        model.visible_rows("Sale", &Context::new()),
        Ok(vec![0, 1, 2, 3, 4])
    );
    assert_eq!(west["sales"], Some(10.));
    assert_eq!(west["mean"], Some(5.));
    assert_eq!(west["fees"], Some(6.));
    assert_eq!(west["east"], Some(8.));
    assert_eq!(west["markets"], Some(1.));
    assert_eq!(report.groups[&text("North")]["sales"], None);
    assert_eq!(report.groups[&text("North")]["mean"], None);
    assert_eq!(report.groups[&text("East")]["sales"], Some(8.));
    assert_eq!(report.total["sales"], Some(20.)); // Includes the orphan.
    assert_eq!(report.total["markets"], Some(3.)); // Includes blank once.
    let ctx = Context::from([(field("Sale", "paid"), yes()), (axis.clone(), text("West"))]);
    assert_eq!(model.evaluate("sales", &ctx), Ok(Some(4.)));
    assert_eq!(model.evaluate("east", &ctx), Ok(Some(8.)));
    assert_eq!(
        model.report(&axis, &["sales"], &ctx).unwrap().groups.len(),
        1
    );
    data.tables[2].rows[0][2] = n(40.);
    let updated = data
        .validate()
        .unwrap()
        .report(&axis, &["sales"], &Context::new())
        .unwrap();
    assert_eq!(updated.total["sales"], Some(56.));
    assert_eq!(updated.groups[&text("West")]["sales"], Some(46.));
    assert_eq!(report.total["sales"], Some(20.));
}

#[test]
fn typed_measures_and_related_resolve_in_lookup_order() {
    let data = sales();
    let model = data.validate().unwrap();
    for (measure, expected) in [
        ("sales", 20.),
        ("avg", 5.),
        ("count", 4.),
        ("paid", 2.),
        ("days", 3.),
        ("shops", 4.),
        ("min", 2.),
        ("max", 8.),
        ("fees", 8.),
        ("net", 12.),
        ("gross", 20.),
        ("mean", 5.),
        ("product", 20.),
    ] {
        assert_eq!(
            model.evaluate(measure, &Context::new()),
            Ok(Some(expected)),
            "{measure}"
        );
    }
    assert_eq!(model.evaluate("undefined", &Context::new()), Ok(None));
    let name = field("Region", "name");
    assert_eq!(model.related_path("Sale", "Region").unwrap(), [1, 0]);
    assert_eq!(model.related("Sale", 2, &name), Ok(Some(&text("East"))));
    for i in [3, 4] {
        assert_eq!(model.related("Sale", i, &name), Ok(None));
    }
    assert_eq!(
        model.related("Sale", 5, &name),
        Err(ModelError::InvalidRow {
            table: "Sale".into(),
            row: 5
        })
    );
    assert!(matches!(
        model.related_path("Region", "Sale"),
        Err(ModelError::NoRelatedPath { .. })
    ));
    assert_eq!(
        model.evaluate("sales", &Context::from([(field("Sale", "day"), day())])),
        Ok(Some(12.))
    );
    assert_eq!(
        model.evaluate("sales", &Context::from([(field("Sale", "day"), blank())])),
        Ok(Some(8.))
    );
}

#[test]
fn backwards_filters_require_both_and_intersect_before_projection() {
    let mut data = sales();
    let mut ctx = Context::from([(field("Sale", "amount"), n(4.))]);
    assert_eq!(
        data.validate().unwrap().evaluate("regions", &ctx),
        Ok(Some(3.))
    );
    for rel in &mut data.relationships {
        rel.direction = Direction::Both;
    }
    let model = data.validate().unwrap();
    assert_eq!(model.evaluate("regions", &ctx), Ok(Some(1.)));
    assert_eq!(model.visible_rows("Region", &ctx), Ok(vec![0]));
    assert!(matches!(
        model.related_path("Region", "Sale"),
        Err(ModelError::NoRelatedPath { .. })
    ));
    assert_eq!(model.evaluate("sales", &region("West")), Ok(Some(10.)));
    ctx.insert(field("Shop", "id"), n(20.));
    assert_eq!(model.evaluate("regions", &ctx), Ok(Some(0.)));
    ctx.clear();
    ctx.insert(field("Sale", "id"), n(14.));
    assert_eq!(model.evaluate("regions", &ctx), Ok(Some(0.)));
    assert_eq!(model.evaluate("sales", &ctx), Ok(Some(2.)));
}

#[test]
fn two_dimensions_intersect_at_the_fact_table_before_filtering_back() {
    let mut data = sales();
    data.tables.push(table(
        "Calendar",
        &[("id", Kind::Date), ("label", Kind::Text)],
        vec![vec![day(), text("2024-06-15")]],
    ));
    data.relationships.push(link("Calendar", "Sale", "day"));
    for rel in &mut data.relationships {
        rel.direction = Direction::Both;
    }
    data.measures.insert(
        "labels".into(),
        parse_dax("COUNT(Calendar[label])").unwrap(),
    );
    let mut ctx = region("West");
    ctx.insert(field("Calendar", "label"), text("2024-06-15"));
    let model = data.validate().unwrap();
    assert_eq!(model.evaluate("sales", &ctx), Ok(Some(4.)));
    assert_eq!(model.evaluate("labels", &ctx), Ok(Some(1.)));
    assert_eq!(model.visible_rows("Sale", &ctx), Ok(vec![0]));
    ctx.insert(field("Sale", "amount"), n(6.));
    assert_eq!(model.evaluate("labels", &ctx), Ok(Some(0.)));
    assert_eq!(model.visible_rows("Region", &ctx), Ok(vec![]));
    assert_eq!(model.evaluate("sales", &ctx), Ok(None));
    let mut extra = link("Region", "Sale", "id");
    extra.direction = Direction::Both;
    data.relationships.push(extra);
    assert!(matches!(
        data.validate(),
        Err(ModelError::RelationshipCycle(_))
    ));
}

#[test]
fn signed_zero_keys_match_but_cannot_coexist_and_blank_is_not_a_key() {
    let mut data = sales();
    data.tables[1].rows[0][0] = n(-0.);
    data.tables[2].rows[0][1] = n(0.);
    let model = data.validate().unwrap();
    assert_eq!(model.visible_rows("Sale", &region("West")), Ok(vec![0]));
    assert_eq!(model.related("Sale", 4, &field("Shop", "fee")), Ok(None));
    data.tables[1].rows[1][0] = n(0.);
    assert_eq!(
        data.validate().unwrap_err(),
        ModelError::DuplicatePrimaryKey {
            field: field("Shop", "id"),
            key: n(0.)
        }
    );
}

#[test]
fn empty_inputs_and_disconnected_models_have_explicit_results() {
    let mut data = sales();
    data.tables[2].rows.clear();
    let model = data.validate().unwrap();
    assert_eq!(
        model.diagnostics(),
        &[
            Diagnostic::EmptyTable("Sale".into()),
            Diagnostic::NoMatches { relationship: 1 }
        ]
    );
    for m in ["sales", "avg", "min", "max", "fees", "net"] {
        assert_eq!(model.evaluate(m, &Context::new()), Ok(None));
    }
    for m in ["count", "paid", "shops"] {
        assert_eq!(model.evaluate(m, &Context::new()), Ok(Some(0.)));
    }
    let mut data = sales();
    data.tables[1].rows.clear();
    let model = data.validate().unwrap();
    assert_eq!(model.evaluate("sales", &Context::new()), Ok(Some(20.)));
    assert_eq!(model.evaluate("sales", &region("West")), Ok(None));
    assert!(model
        .diagnostics()
        .contains(&Diagnostic::NoMatches { relationship: 1 }));
    data.relationships.clear();
    data.measures.retain(|k, _| k == "sales");
    let model = data.validate().unwrap();
    assert!(model
        .diagnostics()
        .contains(&Diagnostic::NoActiveRelationships));
    assert_eq!(model.evaluate("sales", &region("West")), Ok(Some(20.)));
    assert_eq!(
        Definition::default().validate().unwrap().diagnostics(),
        &[Diagnostic::NoActiveRelationships]
    );
}

#[test]
fn inactive_alternates_cycles_and_diamonds() {
    let mut data = sales();
    let mut alt = link("Region", "Sale", "id");
    alt.active = false;
    data.relationships.push(alt);
    assert_eq!(
        data.validate().unwrap().evaluate("sales", &region("West")),
        Ok(Some(10.))
    );
    data.relationships[2].active = true;
    assert_eq!(
        data.validate().unwrap_err(),
        ModelError::AmbiguousPath {
            from: "Region".into(),
            to: "Sale".into()
        }
    );
    data.relationships[2] = link("Sale", "Region", "id");
    assert!(matches!(
        data.validate(),
        Err(ModelError::RelationshipCycle(_))
    ));
    data.relationships.pop();
    data.relationships[0].active = false;
    assert_eq!(
        data.validate().unwrap_err(),
        ModelError::NoRelatedPath {
            from: "Sale".into(),
            to: "Region".into()
        }
    );
    data.measures.remove("markets");
    assert_eq!(
        data.validate().unwrap().evaluate("sales", &region("West")),
        Ok(Some(20.))
    );
    data.relationships[0].active = true;
    data.relationships.push(data.relationships[1].clone());
    assert!(matches!(
        data.validate(),
        Err(ModelError::AmbiguousPath { .. })
    ));
}

#[test]
fn invalid_schema_and_key_failures_retain_exact_locations() {
    fn failure(edit: impl FnOnce(&mut Definition)) -> ModelError {
        let mut data = sales();
        edit(&mut data);
        data.validate().unwrap_err()
    }
    assert_eq!(
        failure(|d| d.tables[0].rows[1][0] = n(1.)),
        ModelError::DuplicatePrimaryKey {
            field: field("Region", "id"),
            key: n(1.)
        }
    );
    assert_eq!(
        failure(|d| d.tables[0].rows[1][0] = blank()),
        ModelError::BlankPrimaryKey {
            field: field("Region", "id"),
            row: 1
        }
    );
    assert_eq!(
        failure(|d| d.tables[0].primary_key = None),
        ModelError::MissingPrimaryKey(field("Region", "id"))
    );
    assert_eq!(
        failure(|d| d.tables[1].rows[0].clear()),
        ModelError::InvalidRow {
            table: "Shop".into(),
            row: 0
        }
    );
    assert_eq!(
        failure(|d| d.tables[1].name = "Sale".into()),
        ModelError::DuplicateName("Sale".into())
    );
    assert_eq!(
        failure(|d| d.tables[1].columns[1].name = "id".into()),
        ModelError::DuplicateName("id".into())
    );
    assert_eq!(
        failure(|d| d.tables[0].columns.clear()),
        ModelError::NoColumns("Region".into())
    );
    assert_eq!(
        failure(|d| d.tables[1].name = " ".into()),
        ModelError::InvalidName
    );
    assert_eq!(
        failure(|d| d.tables[0].primary_key = Some("missing".into())),
        ModelError::UnknownField(field("Region", "missing"))
    );
    assert_eq!(
        failure(|d| d.relationships[0].to.table = "missing".into()),
        ModelError::UnknownTable("missing".into())
    );
    assert_eq!(
        failure(|d| d.relationships[0].to = field("Sale", "day")),
        ModelError::TypeMismatch(field("Sale", "day"))
    );
    assert_eq!(
        failure(|d| d.tables[0].rows[0][0] = text("1")),
        ModelError::TypeMismatch(field("Region", "id"))
    );
    assert_eq!(
        failure(|d| d.tables[0].rows[0][1] = text(&"a".repeat(4097))),
        ModelError::Limit("text")
    );
    assert_eq!(
        failure(|d| d.tables[1].name = "a".repeat(129)),
        ModelError::InvalidName
    );
}

#[test]
fn rejects_bad_measures_even_when_unused_and_checks_every_filter() {
    let mut data = sales();
    let bad = field("Region", "name");
    let model = data.validate().unwrap();
    assert_eq!(
        model.evaluate("sales", &Context::from([(bad.clone(), n(1.))])),
        Err(ModelError::TypeMismatch(bad.clone()))
    );
    assert_eq!(
        model.report(&bad, &["avg", "avg"], &Context::new()),
        Err(ModelError::DuplicateName("avg".into()))
    );
    for (expr, err) in [
        (
            Expr::Aggregate(Aggregate::Sum, bad.clone()),
            ModelError::TypeMismatch(bad),
        ),
        (Expr::Constant(f64::NAN), ModelError::NonFinite),
        (
            arithmetic(Operation::Add, "absent", "sales"),
            ModelError::UnknownMeasure("absent".into()),
        ),
        (
            Expr::Calculate {
                measure: "unused".into(),
                overrides: Context::new(),
            },
            ModelError::MeasureCycle("unused".into()),
        ),
    ] {
        data.measures.insert("unused".into(), expr);
        assert_eq!(data.validate().unwrap_err(), err);
    }
    data.measures
        .insert("unused".into(), Expr::Constant(f64::MAX));
    data.measures.insert(
        "huge".into(),
        arithmetic(Operation::Multiply, "unused", "gross"),
    );
    assert_eq!(
        data.validate().unwrap().evaluate("huge", &Context::new()),
        Err(ModelError::NonFinite)
    );
    data.tables[2].rows[0][2] = n(f64::MAX);
    data.tables[2].rows[1][2] = n(f64::MAX);
    assert_eq!(
        data.validate().unwrap().evaluate("sales", &Context::new()),
        Err(ModelError::NonFinite)
    );
}

#[test]
fn caps_model_size_expression_depth_and_expanded_work() {
    let mut data = sales();
    data.tables.resize(MAX_TABLES + 1, data.tables[0].clone());
    assert_eq!(data.validate().unwrap_err(), ModelError::Limit("tables"));
    let mut data = sales();
    data.tables[0].rows.resize(MAX_ROWS + 1, vec![]);
    assert_eq!(data.validate().unwrap_err(), ModelError::Limit("rows"));
    let mut data = sales();
    data.tables[0].columns.resize(
        MAX_COLUMNS + 1,
        Column {
            name: "c".into(),
            kind: Kind::Number,
        },
    );
    assert_eq!(data.validate().unwrap_err(), ModelError::Limit("columns"));
    let mut data = sales();
    data.relationships
        .resize(MAX_RELATIONSHIPS + 1, data.relationships[0].clone());
    assert_eq!(
        data.validate().unwrap_err(),
        ModelError::Limit("relationships")
    );
    let mut data = Definition::default();
    data.measures.insert("m00".into(), Expr::Constant(1.));
    for i in 1..MAX_DEPTH {
        let tail = format!("m{:02}", i - 1);
        data.measures
            .insert(format!("m{i:02}"), arithmetic(Operation::Add, &tail, &tail));
    }
    assert_eq!(
        data.validate().unwrap().evaluate("m31", &Context::new()),
        Err(ModelError::Limit("work"))
    );
    data.measures
        .insert("m32".into(), arithmetic(Operation::Add, "m31", "m00"));
    assert_eq!(
        data.validate().unwrap_err(),
        ModelError::Limit("expression depth")
    );
    data.measures = (0..=MAX_MEASURES)
        .map(|i| (i.to_string(), Expr::Constant(1.)))
        .collect();
    assert_eq!(data.validate().unwrap_err(), ModelError::Limit("measures"));
    let mut data = sales();
    let filters = (0..=MAX_FILTERS)
        .map(|i| (field("Sale", &i.to_string()), blank()))
        .collect();
    assert_eq!(
        data.validate().unwrap().evaluate("sales", &filters),
        Err(ModelError::Limit("filters"))
    );
    data.tables[0].rows = (0..=MAX_GROUPS)
        .map(|i| vec![n(i as f64), text("same")])
        .collect();
    assert_eq!(
        data.validate()
            .unwrap()
            .report(&field("Region", "id"), &["sales"], &Context::new()),
        Err(ModelError::Limit("groups"))
    );
}

#[test]
fn dax_admission_consumes_the_whole_input_and_receipts_are_raw_sha256() {
    for source in [
        "SUMX(Sale,Sale[amount])",
        "MEDIAN(Sale[amount])",
        "EVALUATE Sale",
        "CALCULATE(SUM(Sale[amount]))",
        "SUM(Sale[amount])+MAX(Sale[id])",
        "SUM(Sale[amount]) trailing",
        "SUM(Sale[amount],1)",
        "SUM(Sale[id] /* ignored */)",
        "SUM([amount])",
        "SUM(Sale[amount])\0",
        "SUM(Sale[amount]) + 1",
        "VAR x=1 RETURN x",
        &"x".repeat(513),
    ] {
        let refusal = parse_dax(source).unwrap_err();
        assert!(matches!(refusal.feature, Feature::UnsupportedDax));
        assert_eq!(refusal.original(), source.as_bytes());
        assert_eq!(refusal.sha256().len(), 64);
    }
    assert_eq!(
        parse_dax("abc").unwrap_err().sha256(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let malformed = open_xlsx(&[]).unwrap_err();
    assert!(Workbook::from_bytes(&[]).unwrap_err().is_invalid());
    assert!(matches!(malformed.feature, Feature::Package(_)));
    assert_eq!(
        malformed.sha256(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn refuses_powerpivot_streams_before_decompression_or_cache_use() {
    let plain = include_bytes!("fixtures/handcrafted_shared_strings.xlsx");
    assert!(open_xlsx(plain).is_ok());
    for part in [
        "xl/model/item.data",
        "/XL/MODEL/item.data",
        "customXml/item1.xml",
        "customXml/powerPivot.bin",
    ] {
        let mut entries = support::xlsx_entries(plain);
        entries.insert(part.into(), b"PowerPivot\0\xff".to_vec());
        let input = support::zip_bytes(&entries, false);
        let original = input.clone();
        let refused = open_xlsx(&input).unwrap_err();
        match &refused.feature {
            Feature::BinaryModel { part: name } if !part.starts_with("custom") => {
                assert_eq!(name, part)
            }
            Feature::CustomXml { part: name } if part.starts_with("custom") => {
                assert_eq!(name, part)
            }
            other => panic!("unclassified {other:?}"),
        }
        assert_eq!(refused.original(), original);
        assert!(std::ptr::eq(refused.original(), input.as_slice()));
        assert_eq!(refused.sha256(), open_xlsx(&original).unwrap_err().sha256());
        assert!(Workbook::from_bytes(&input).unwrap_err().is_unsupported());
        entries.insert(part.into(), vec![0; 5]);
        assert_ne!(
            refused.sha256(),
            open_xlsx(&support::zip_bytes(&entries, false))
                .unwrap_err()
                .sha256()
        );
    }
}
