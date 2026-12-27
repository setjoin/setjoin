#![forbid(unsafe_code)]

//! Only the refreshed table crosses the XLSX boundary. The caller supplies
//! query approvals and rebuilds the read-only model from worksheet values.

use setjoin_spreadsheet::data_model::*;
use setjoin_spreadsheet::power_query::{
    self as pq, Mode, Policy, Query,
    Value::{Integer, Text},
};
use setjoin_spreadsheet::{CellAddr, CellValue, Workbook};

const PLAN: &str = "Target\tSheet1\tA1:C4\n\
Source\tCsv\thttps://example.com/orders\tfinance\tPrivate\t2\n\
Source\tWeb\thttps://example.org/orders\tpartners\tPublic\t1\n\
Column\tid\tInteger\nColumn\tshop\tInteger\nColumn\tamount\tText\n\
Table.TransformColumnTypes\tamount\tInteger";

fn fixture() -> (Query, Policy, pq::MemoryStore) {
    let query = Query::parse(PLAN).unwrap();
    let preview = query.preview(&Policy::default());
    let policy = Policy {
        approved: preview.sources.iter().cloned().collect(),
        allow_cross_boundary: true,
    };
    let snapshot = |rows| {
        Ok(pq::Snapshot {
            revision: 1,
            delta: None,
            table: pq::Table {
                columns: preview.input.to_vec(),
                rows,
            },
        })
    };
    let store = pq::MemoryStore(
        [
            (
                preview.sources[0].clone(),
                snapshot(vec![
                    vec![Integer(1), Integer(10), Text("12".into())],
                    vec![Integer(2), Integer(20), Text("30".into())],
                ]),
            ),
            (
                preview.sources[1].clone(),
                snapshot(vec![vec![Integer(3), Integer(10), Text("6".into())]]),
            ),
        ]
        .into(),
    );
    (query, policy, store)
}

#[test]
fn refresh_and_cache_reopen_require_current_source_and_privacy_approval() {
    let (mut query, policy, store) = fixture();
    let denied = Policy::default();
    let initial = query.to_bytes();
    assert_eq!(
        query.refresh(&denied, &store, Mode::Full, 1),
        Err(pq::RefreshError::Refused(pq::Refusal::UnapprovedSource {
            index: 0
        }))
    );
    assert_eq!(query.to_bytes(), initial);

    query.refresh(&policy, &store, Mode::Full, 2).unwrap();
    assert_eq!(query.cached().unwrap().rows.len(), 3);
    let saved = query.to_bytes();
    let same_boundary_only = Policy {
        approved: policy.approved.clone(),
        allow_cross_boundary: false,
    };
    let first_only = Policy {
        approved: [query.preview(&policy).sources[0].clone()].into(),
        allow_cross_boundary: true,
    };
    for (restricted, reason) in [
        (same_boundary_only, pq::Refusal::PrivacyBoundary),
        (first_only, pq::Refusal::UnapprovedSource { index: 1 }),
    ] {
        assert_eq!(query.preview(&restricted).approval, Err(reason));
        assert_eq!(
            query.refresh(&restricted, &store, Mode::Incremental, 3),
            Err(pq::RefreshError::Refused(reason))
        );
        assert_eq!(query.to_bytes(), saved);
        assert_eq!(Query::reopen(&saved, &restricted).unwrap_err(), reason);
    }
    let restored = Query::reopen(&saved, &policy).unwrap();
    assert!(restored.preview(&policy).reopened);
    assert_eq!(restored.preview(&policy).last_refresh, Some(2));
    assert_eq!(restored.cached(), query.cached());
}

fn addr(row: u32, column: u32) -> CellAddr {
    CellAddr::new(row, column).unwrap()
}

fn refreshed_book() -> Workbook {
    let (mut query, policy, store) = fixture();
    query.refresh(&policy, &store, Mode::Full, 1).unwrap();
    let table = query.cached().unwrap();
    let mut book = Workbook::new();
    for (c, column) in table.columns.iter().enumerate() {
        book.set_cell_value(
            0,
            addr(1, c as u32 + 1),
            CellValue::Text(column.name.clone()),
        )
        .unwrap();
    }
    for (r, row) in table.rows.iter().enumerate() {
        for (c, value) in row.iter().enumerate() {
            let Integer(n) = value else {
                panic!("expected integer output")
            };
            book.set_cell_value(
                0,
                addr(r as u32 + 2, c as u32 + 1),
                CellValue::Number(*n as f64),
            )
            .unwrap();
        }
    }
    book
}

fn number(n: f64) -> Item {
    Item::new(CellValue::Number(n)).unwrap()
}

fn definition(book: &Workbook) -> Definition {
    let cell = |r, c| book.effective_value(0, addr(r, c)).unwrap();
    let sales = Table {
        name: "Sale".into(),
        primary_key: Some("id".into()),
        columns: (1..=3)
            .map(|c| {
                let CellValue::Text(name) = cell(1, c) else {
                    panic!("missing header")
                };
                Column {
                    name: name.clone(),
                    kind: Kind::Number,
                }
            })
            .collect(),
        rows: (2..=4)
            .map(|r| {
                (1..=3)
                    .map(|c| Item::new(cell(r, c).clone()).unwrap())
                    .collect()
            })
            .collect(),
    };
    let shops = Table {
        name: "Shop".into(),
        primary_key: Some("id".into()),
        columns: vec![Column {
            name: "id".into(),
            kind: Kind::Number,
        }],
        rows: vec![vec![number(10.)], vec![number(20.)]],
    };
    Definition {
        tables: vec![shops, sales],
        relationships: vec![Relationship {
            from: Field::new("Shop", "id"),
            to: Field::new("Sale", "shop"),
            cardinality: Cardinality::OneToMany,
            direction: Direction::Single,
            active: true,
        }],
        measures: [
            ("total".into(), parse_dax("SUM(Sale[amount])").unwrap()),
            ("orders".into(), parse_dax("COUNT(Sale[id])").unwrap()),
            (
                "mean".into(),
                Expr::Arithmetic(Operation::Divide, "total".into(), "orders".into()),
            ),
        ]
        .into(),
    }
}

#[test]
fn activating_a_return_path_refuses_the_cycle() {
    let mut data = definition(&refreshed_book());
    data.relationships.push(Relationship {
        from: Field::new("Sale", "id"),
        to: Field::new("Shop", "id"),
        cardinality: Cardinality::OneToMany,
        direction: Direction::Single,
        active: false,
    });
    data.validate().unwrap();
    data.relationships[1].active = true;
    assert_eq!(
        data.validate().unwrap_err(),
        ModelError::RelationshipCycle("Shop".into())
    );
}

fn report(book: &Workbook) -> Report {
    definition(book)
        .validate()
        .unwrap()
        .report(
            &Field::new("Shop", "id"),
            &["total", "orders", "mean"],
            &Context::new(),
        )
        .unwrap()
}

#[test]
fn grouped_measures_recompute_from_round_tripped_query_rows() {
    let book = refreshed_book();
    let before = report(&book);
    assert!(before.diagnostics.is_empty());
    assert_eq!(before.groups[&number(10.)]["total"], Some(18.));
    assert_eq!(before.groups[&number(10.)]["mean"], Some(9.));
    assert_eq!(before.groups[&number(20.)]["mean"], Some(30.));
    assert_eq!(before.total["total"], Some(48.));
    assert_eq!(before.total["mean"], Some(16.));

    let mut reopened = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
    assert_eq!(report(&reopened), before);
    reopened
        .set_cell_value(0, addr(4, 3), CellValue::Number(12.))
        .unwrap();
    let changed = report(&reopened);
    assert_eq!(changed.groups[&number(10.)]["mean"], Some(12.));
    assert_eq!(changed.groups[&number(20.)], before.groups[&number(20.)]);
    assert_eq!(changed.total["mean"], Some(18.));
}
