//! Manual link admission, snapshot refresh and read-only reporting have independent limits.

mod support;

use std::cell::Cell;

use setjoin_spreadsheet::data_model::{self as dm, ModelError};
use setjoin_spreadsheet::external_link_gate::{
    self as links, Entry, Inventory, Policy, RefreshFlags, RefusalReceipt, Source,
};
use setjoin_spreadsheet::power_query::{
    self as pq, Mode, Query, RefreshError, SnapshotProvider, Value,
};
use setjoin_spreadsheet::{CellValue, Error, Workbook};

const BOOK: &str = "https://files.example/sales.xlsx";
const FEED: &str = "https://data.example/sales";

fn manual(source: Source<'_>) -> Entry<'_> {
    Entry {
        source,
        refresh: RefreshFlags::default(),
    }
}

fn complete<'a>(entries: &'a [Entry<'a>]) -> Inventory<'a> {
    Inventory {
        complete: true,
        entries,
    }
}

#[test]
fn mixed_inventory_requires_exact_manual_consent_for_every_entry() {
    let book = Source::Workbook(BOOK);
    let feed = Source::PowerQuery(FEED);
    let trusted = [book, feed];
    let policy = Policy::RequireConsent { trusted: &trusted };
    let entries = [manual(book), manual(feed)];
    let inventory = complete(&entries);
    assert_eq!(
        Policy::default().check(inventory, &trusted),
        Err(RefusalReceipt::BlockedByPolicy { index: 0 })
    );
    assert_eq!(policy.check(inventory, &trusted), Ok(()));
    assert_eq!(
        policy.check(inventory, &[Source::PowerQuery(BOOK), feed]),
        Err(RefusalReceipt::ConsentRequired { index: 0 })
    );
    assert_eq!(
        Policy::RequireConsent { trusted: &[book] }.check(inventory, &trusted),
        Err(RefusalReceipt::UntrustedSource { index: 1 })
    );
    assert_eq!(
        policy.check(
            Inventory {
                complete: false,
                ..inventory
            },
            &trusted
        ),
        Err(RefusalReceipt::IncompleteInventory)
    );

    let mut automatic = manual(feed);
    automatic.refresh.refresh_on_load = true;
    for (entry, reason) in [
        (automatic, RefusalReceipt::AutomaticRefresh { index: 1 }),
        (manual(Source::Dde), RefusalReceipt::Dde { index: 1 }),
        (
            manual(Source::Workbook("http://files.example/sales.xlsx")),
            RefusalReceipt::InvalidTarget { index: 1 },
        ),
        (
            manual(Source::PowerQuery("https://data.example/../sales")),
            RefusalReceipt::InvalidTarget { index: 1 },
        ),
    ] {
        let grants = [book, entry.source];
        assert_eq!(
            Policy::RequireConsent { trusted: &grants }
                .check(complete(&[manual(book), entry]), &grants),
            Err(reason)
        );
    }
}

#[test]
fn repeated_links_and_mixed_connections_consume_separate_budgets() {
    let book = Source::Workbook(BOOK);
    let feed = Source::PowerQuery(FEED);
    let catalog = Source::Odbc("Sales");
    let grants = [book, feed, catalog];
    let policy = Policy::RequireConsent { trusted: &grants };
    let mut entries = vec![manual(book); links::MAX_LINKS];
    entries.extend([manual(feed); links::MAX_CONNECTIONS]);
    assert_eq!(policy.check(complete(&entries), &grants), Ok(()));
    let mut consent: Vec<_> = entries.iter().map(|entry| entry.source).collect();
    assert_eq!(consent.len(), links::MAX_APPROVALS);
    assert_eq!(policy.check(complete(&entries), &consent), Ok(()));
    consent.push(catalog);
    assert_eq!(
        policy.check(complete(&entries), &consent),
        Err(RefusalReceipt::TooManyApprovals)
    );
    entries.push(manual(catalog));
    assert_eq!(
        policy.check(complete(&entries), &grants),
        Err(RefusalReceipt::TooManyConnections)
    );
    *entries.last_mut().unwrap() = manual(book);
    assert_eq!(
        policy.check(complete(&entries), &grants),
        Err(RefusalReceipt::TooManyLinks)
    );
}

#[test]
fn valid_query_fields_can_still_exceed_the_manual_target_limit() {
    let plan = |bytes: usize| {
        let suffix = "x".repeat(bytes - FEED.len());
        format!("Target\tData\tA1:A2\nSource\tWeb\t{FEED}{suffix}\tsales\tPublic\t1\nColumn\tCode\tText")
    };
    for (bytes, expected) in [
        (links::MAX_TARGET_BYTES, Ok(())),
        (
            links::MAX_TARGET_BYTES + 1,
            Err(RefusalReceipt::TargetTooLong { index: 0 }),
        ),
        (
            pq::MAX_STRING,
            Err(RefusalReceipt::TargetTooLong { index: 0 }),
        ),
    ] {
        let query = Query::parse(&plan(bytes)).unwrap();
        let preview = query.preview(&pq::Policy::default());
        let feed = Source::PowerQuery(&preview.sources[0].endpoint);
        assert_eq!(
            Policy::RequireConsent { trusted: &[feed] }.check(complete(&[manual(feed)]), &[feed]),
            expected
        );
    }
    assert_eq!(
        Query::parse(&plan(pq::MAX_STRING + 1)).unwrap_err(),
        pq::Refusal::Limit
    );
}

#[test]
fn manual_consent_does_not_enable_external_relationships_in_xlsx() {
    let book = Source::Workbook(BOOK);
    assert_eq!(
        Policy::RequireConsent { trusted: &[book] }.check(complete(&[manual(book)]), &[book]),
        Ok(())
    );
    let plain = Workbook::new().to_bytes().unwrap();
    dm::open_xlsx(&plain).unwrap();
    let linked = support::replace_part_text(&plain, "xl/_rels/workbook.xml.rels", |xml| {
        xml.replace(
            "</Relationships>",
            &format!(
                r#"<Relationship Id="external" TargetMode="External" Target="{BOOK}"
                Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/externalLink"/>
                </Relationships>"#
            ),
        )
    });
    let refused = dm::open_xlsx(&linked).unwrap_err();
    assert_eq!(refused.original(), linked.as_slice());
    assert!(matches!(
        &refused.feature,
        dm::Feature::Package(Error::Unsupported(reason))
            if reason.contains("external relationship") && !reason.contains(BOOK)
    ));
    assert!(Workbook::from_bytes(&linked).unwrap_err().is_unsupported());
}

fn snapshot(rows: Vec<Vec<Value>>) -> pq::Snapshot {
    pq::Snapshot {
        revision: 1,
        delta: None,
        table: pq::Table {
            columns: vec![pq::Column {
                name: "Code".into(),
                kind: pq::Type::Text,
            }],
            rows,
        },
    }
}

struct CountingStore {
    calls: Cell<usize>,
    store: pq::MemoryStore,
}

impl SnapshotProvider for CountingStore {
    fn snapshot(
        &self,
        source: &pq::Source,
        base: Option<u64>,
    ) -> Result<&pq::Snapshot, pq::Unavailable> {
        self.calls.set(self.calls.get() + 1);
        self.store.snapshot(source, base)
    }
}

#[test]
fn link_consent_cannot_bypass_query_privacy_or_the_model_group_limit() {
    let other = "https://data.example/returns";
    let mut query = Query::parse(&format!(
        "Target\tData\tA1:A10001\n\
         Source\tWeb\t{FEED}\tsales\tPublic\t{}\n\
         Source\tWeb\t{other}\treturns\tPrivate\t1\n\
         Column\tCode\tText",
        dm::MAX_GROUPS
    ))
    .unwrap();
    let mut policy = pq::Policy::default();
    let preview = query.preview(&policy);
    let entries: Vec<_> = preview
        .sources
        .iter()
        .map(|s| manual(Source::PowerQuery(&s.endpoint)))
        .collect();
    let trusted = [Source::PowerQuery(FEED), Source::PowerQuery(other)];
    Policy::RequireConsent { trusted: &trusted }
        .check(complete(&entries), &trusted)
        .unwrap();

    let codes = (0..dm::MAX_GROUPS)
        .map(|i| vec![Value::Text(i.to_string())])
        .collect();
    let first = preview.sources[0].clone();
    let second = preview.sources[1].clone();
    let store = CountingStore {
        calls: Cell::new(0),
        store: pq::MemoryStore(
            [
                (first.clone(), Ok(snapshot(codes))),
                (
                    second.clone(),
                    Ok(snapshot(vec![vec![Value::Text("extra".into())]])),
                ),
            ]
            .into(),
        ),
    };
    policy.approved.insert(first);
    assert_eq!(
        query.refresh(&policy, &store, Mode::Full, 1),
        Err(RefreshError::Refused(pq::Refusal::UnapprovedSource {
            index: 1
        }))
    );
    policy.approved.insert(second);
    assert_eq!(
        query.refresh(&policy, &store, Mode::Full, 2),
        Err(RefreshError::Refused(pq::Refusal::PrivacyBoundary))
    );
    assert_eq!(store.calls.get(), 0);
    assert!(query.cached().is_none());
    policy.allow_cross_boundary = true;
    query.refresh(&policy, &store, Mode::Full, 3).unwrap();
    assert_eq!(store.calls.get(), 2);

    let output = query.cached().unwrap();
    let mut data = dm::Definition {
        tables: vec![dm::Table {
            name: "Sales".into(),
            primary_key: None,
            columns: vec![dm::Column {
                name: output.columns[0].name.clone(),
                kind: dm::Kind::Text,
            }],
            rows: output
                .rows
                .iter()
                .map(|row| {
                    let [Value::Text(code)] = row.as_slice() else {
                        panic!("expected a single text code")
                    };
                    vec![dm::Item::new(CellValue::Text(code.clone())).unwrap()]
                })
                .collect(),
        }],
        measures: [(
            "codes".into(),
            dm::parse_dax("DISTINCTCOUNT(Sales[Code])").unwrap(),
        )]
        .into(),
        ..Default::default()
    };
    let axis = dm::Field::new("Sales", "Code");
    let context = dm::Context::new();
    let model = data.validate().unwrap();
    assert_eq!(
        model.evaluate("codes", &context),
        Ok(Some((dm::MAX_GROUPS + 1) as f64))
    );
    assert_eq!(
        model.report(&axis, &["codes"], &context),
        Err(ModelError::Limit("groups"))
    );
    // An axis-only report isolates the group cap from per-group measure work.
    data.tables[0].rows.pop();
    let report = data
        .validate()
        .unwrap()
        .report(&axis, &[], &context)
        .unwrap();
    assert_eq!(report.groups.len(), dm::MAX_GROUPS);
    assert_eq!(output.rows.len(), dm::MAX_GROUPS + 1);
}

#[test]
fn plan_limits_apply_before_first_n_reduces_the_estimate() {
    let plan = |sources: usize, columns: usize, steps: usize, estimate: usize| {
        let mut text = String::from("Target\tData\tA1:XFD2\n");
        for i in 0..sources {
            let rows = if i == 0 { estimate } else { 1 };
            text.push_str(&format!("Source\tWeb\t{FEED}/{i}\tsales\tPublic\t{rows}\n"));
        }
        for i in 0..columns {
            text.push_str(&format!("Column\tCode{i}\tText\n"));
        }
        text.push_str(&"Table.FirstN\t1\n".repeat(steps));
        text
    };
    let n = pq::MAX_SOURCES;
    let width = pq::MAX_COLUMNS;
    let steps = pq::MAX_STEPS;
    let estimate = pq::MAX_ROWS - (n - 1);
    let query = Query::parse(&plan(n, width, steps, estimate)).unwrap();
    let preview = query.preview(&pq::Policy::default());
    assert_eq!(preview.sources.len(), n);
    assert_eq!(preview.steps.len(), steps);
    assert_eq!(preview.estimated_cells, 2 * width);
    for text in [
        plan(n + 1, width, steps, 1),
        plan(n, width + 1, steps, estimate),
        plan(n, width, steps + 1, estimate),
        plan(n, width, steps, estimate + 1),
    ] {
        assert_eq!(Query::parse(&text).unwrap_err(), pq::Refusal::Limit);
    }

    // Fill a valid plan with text predicates. The optional final LF costs one more byte.
    let mut text = plan(1, 1, 0, 1);
    let filter = "Table.SelectRows\tCode0\t=\t";
    let full = format!("{filter}{}\n", "x".repeat(pq::MAX_STRING));
    while text.len() + full.len() < pq::MAX_PLAN {
        text.push_str(&full);
    }
    text.push_str(filter);
    text.push_str(&"x".repeat(pq::MAX_PLAN - text.len()));
    Query::parse(&text).unwrap();
    text.push('\n');
    assert_eq!(Query::parse(&text).unwrap_err(), pq::Refusal::Limit);
}

#[test]
fn incremental_limits_charge_the_retained_prefix_before_truncation_and_preserve_the_base() {
    let plan = format!(
        "Target\tData\tA1:A2\nSource\tWeb\t{FEED}\tsales\tPublic\t1\n\
         Column\tCode\tText\nTable.FirstN\t1"
    );
    // Text is charged its UTF-8 length plus two bytes, with a 32-byte minimum.
    for (count, length) in [
        (pq::MAX_ROWS, 1),
        (pq::MAX_BYTES / pq::MAX_STRING, pq::MAX_STRING - 2),
    ] {
        let mut query = Query::parse(&plan).unwrap();
        let mut policy = pq::Policy::default();
        let source = query.preview(&policy).sources[0].clone();
        policy.approved.insert(source.clone());
        let row = vec![Value::Text("x".repeat(length))];
        let mut store =
            pq::MemoryStore([(source.clone(), Ok(snapshot(vec![row.clone(); count])))].into());
        query.refresh(&policy, &store, Mode::Full, 10).unwrap();
        assert_eq!(query.cached().unwrap().rows, vec![row]);

        let mut next = snapshot(vec![vec![Value::Text("new".into())]]);
        next.revision = 2;
        next.delta = Some(pq::Delta {
            base: 1,
            keep: count,
        });
        store.0.insert(source.clone(), Ok(next.clone()));
        let stale = pq::Stale {
            reason: pq::Failure::Limit,
            attempted_at: 11,
        };
        let saved = query.cached().cloned();
        assert_eq!(
            query.refresh(&policy, &store, Mode::Incremental, 11),
            Err(RefreshError::Stale(stale))
        );
        assert_eq!(query.cached(), saved.as_ref());
        let preview = query.preview(&policy);
        assert_eq!(preview.last_refresh, Some(10));
        assert_eq!(preview.stale, Some(stale));

        next.delta = Some(pq::Delta { base: 1, keep: 0 });
        store.0.insert(source, Ok(next));
        query
            .refresh(&policy, &store, Mode::Incremental, 12)
            .unwrap();
        assert_eq!(
            query.cached().unwrap().rows,
            vec![vec![Value::Text("new".into())]]
        );
        assert_eq!(query.preview(&policy).stale, None);
        assert_eq!(query.preview(&policy).last_refresh, Some(12));
    }
}

fn numeric_table(name: &str, width: usize, rows: usize) -> dm::Table {
    let item = dm::Item::new(CellValue::Number(1.0)).unwrap();
    dm::Table {
        name: name.into(),
        primary_key: None,
        columns: (0..width)
            .map(|i| dm::Column {
                name: format!("C{i}"),
                kind: dm::Kind::Number,
            })
            .collect(),
        rows: vec![vec![item; width]; rows],
    }
}

#[test]
fn model_rows_and_cells_are_charged_across_tables() {
    let width = dm::MAX_CELLS / dm::MAX_ROWS;
    let mut data = dm::Definition {
        tables: vec![
            numeric_table("History", width, dm::MAX_ROWS - 1),
            numeric_table("Latest", width, 1),
        ],
        measures: [("sum".into(), dm::parse_dax("SUM(History[C0])").unwrap())].into(),
        ..Default::default()
    };
    assert_eq!(
        data.validate()
            .unwrap()
            .evaluate("sum", &dm::Context::new()),
        Ok(Some((dm::MAX_ROWS - 1) as f64))
    );
    data.tables[1] = numeric_table("Latest", width + 1, 1);
    assert_eq!(data.validate().unwrap_err(), ModelError::Limit("cells"));
    data.tables[1] = numeric_table("Latest", 1, 2);
    assert_eq!(data.validate().unwrap_err(), ModelError::Limit("rows"));
}

#[test]
fn shared_measure_dependencies_are_charged_on_each_evaluation() {
    let mut data = dm::Definition {
        tables: vec![numeric_table("Sales", 1, 128)],
        measures: [("base".into(), dm::parse_dax("SUM(Sales[C0])").unwrap())].into(),
        ..Default::default()
    };
    let mut previous = String::from("base");
    for i in 1..dm::MAX_DEPTH {
        let name = format!("double{i}");
        data.measures.insert(
            name.clone(),
            dm::Expr::Arithmetic(dm::Operation::Add, previous.clone(), previous),
        );
        previous = name;
    }
    let model = data.validate().unwrap();
    let context = dm::Context::new();
    assert_eq!(
        model.evaluate(&previous, &context),
        Err(ModelError::Limit("work"))
    );
    assert_eq!(model.evaluate("double1", &context), Ok(Some(256.0)));

    data.measures.insert(
        "extra".into(),
        dm::Expr::Arithmetic(dm::Operation::Add, previous, "base".into()),
    );
    assert_eq!(
        data.validate().unwrap_err(),
        ModelError::Limit("expression depth")
    );
}

#[test]
fn model_schema_and_measure_limits_are_inclusive() {
    let mut data = dm::Definition {
        tables: (0..dm::MAX_TABLES)
            .map(|i| numeric_table(&format!("T{i}"), dm::MAX_COLUMNS, 1))
            .collect(),
        measures: (0..dm::MAX_MEASURES)
            .map(|i| (format!("M{i}"), dm::Expr::Constant(i as f64)))
            .collect(),
        ..Default::default()
    };
    data.tables[0].primary_key = Some("C0".into());
    data.relationships = (0..dm::MAX_RELATIONSHIPS)
        .map(|i| dm::Relationship {
            from: dm::Field::new("T0", "C0"),
            to: dm::Field::new("T1", &format!("C{i}")),
            cardinality: dm::Cardinality::OneToMany,
            direction: dm::Direction::Single,
            active: i == 0,
        })
        .collect();
    let model = data.validate().unwrap();
    let mut filters = dm::Context::new();
    for i in 0..dm::MAX_FILTERS {
        filters.insert(
            dm::Field::new("T1", &format!("C{i}")),
            data.tables[1].rows[0][i].clone(),
        );
    }
    assert_eq!(model.visible_rows("T1", &filters).unwrap(), [0]);
    filters.insert(
        dm::Field::new("T0", "C0"),
        data.tables[0].rows[0][0].clone(),
    );
    assert_eq!(
        model.visible_rows("T1", &filters),
        Err(ModelError::Limit("filters"))
    );

    data.measures
        .insert("extra".into(), dm::Expr::Constant(1.0));
    assert_eq!(data.validate().unwrap_err(), ModelError::Limit("measures"));
    data.measures.remove("extra");
    data.relationships.push(data.relationships[1].clone());
    assert_eq!(
        data.validate().unwrap_err(),
        ModelError::Limit("relationships")
    );
    data.relationships.pop();
    data.tables.push(numeric_table("Extra", 1, 1));
    assert_eq!(data.validate().unwrap_err(), ModelError::Limit("tables"));
    data.tables.pop();
    data.tables[1] = numeric_table("T1", dm::MAX_COLUMNS + 1, 1);
    assert_eq!(data.validate().unwrap_err(), ModelError::Limit("columns"));
}
