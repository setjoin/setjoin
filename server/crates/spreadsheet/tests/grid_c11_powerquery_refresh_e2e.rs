//! C11 (#1134) charges raw snapshots together, then fits the transformed result
//! into the destination. Only a successful refresh advances either source.

use std::cell::RefCell;

use setjoin_spreadsheet::power_query::{
    Column, Delta, Failure, Mode, Policy, Query, RefreshError, Refusal, Snapshot, SnapshotProvider,
    Source, SourceKind, Stale, Table, Type, Unavailable, Value, MAX_BYTES, MAX_ROWS, MAX_STRING,
};

const INPUT: &str = "Target\tReport\tC4:C6\n\
    Source\tCsv\thttps://stock.test/local\tinventory\tOrganizational\t1\n\
    Source\tOData\thttps://stock.test/remote\tpartner\tPublic\t1\n\
    Column\tUnits\tText\n";
const RANK: &str = "Table.TransformColumnTypes\tUnits\tInteger\n\
    Table.SelectRows\tUnits\t>\t0\n\
    Table.Sort\tUnits\tDescending";

fn fixture(steps: &str) -> (Query, Policy) {
    let query = Query::parse(&[INPUT, steps].concat()).unwrap();
    let policy = Policy {
        approved: query
            .preview(&Policy::default())
            .sources
            .iter()
            .cloned()
            .collect(),
        allow_cross_boundary: true,
    };
    (query, policy)
}

fn row(text: &str) -> Vec<Value> {
    vec![Value::Text(text.into())]
}

fn full(revision: u64, rows: Vec<Vec<Value>>) -> Snapshot {
    Snapshot {
        revision,
        delta: None,
        table: Table {
            columns: vec![Column {
                name: "Units".into(),
                kind: Type::Text,
            }],
            rows,
        },
    }
}

fn delta(base: u64, keep: usize, rows: Vec<Vec<Value>>) -> Snapshot {
    Snapshot {
        delta: Some(Delta { base, keep }),
        ..full(base + 1, rows)
    }
}

struct Feed {
    csv: Snapshot,
    odata: Snapshot,
    calls: RefCell<Vec<(SourceKind, Option<u64>)>>,
}

impl Feed {
    fn new(csv: Snapshot, odata: Snapshot) -> Self {
        Self {
            csv,
            odata,
            calls: RefCell::default(),
        }
    }
}

impl SnapshotProvider for Feed {
    fn snapshot(&self, source: &Source, base: Option<u64>) -> Result<&Snapshot, Unavailable> {
        self.calls.borrow_mut().push((source.kind, base));
        match source.kind {
            SourceKind::Csv => Ok(&self.csv),
            SourceKind::OData => Ok(&self.odata),
            SourceKind::Web => Err(Unavailable::Offline),
        }
    }
}

#[test]
fn target_overflow_preserves_both_bases_and_reopen_requires_fresh_snapshots() {
    let (mut query, policy) = fixture(RANK);
    let preview = query.preview(&policy);
    assert_eq!((preview.estimated_rows, preview.estimated_cells), (2, 3));
    assert!(!preview.may_overflow);
    assert!(preview.privacy_warning);

    // C4 is the header. Three raw rows fit only after filtering.
    let initial = Feed::new(full(7, vec![row("0"), row("9")]), full(42, vec![row("12")]));
    query.refresh(&policy, &initial, Mode::Full, 10).unwrap();
    let previous = query.cached().unwrap().clone();
    assert_eq!(
        previous.rows,
        [vec![Value::Integer(12)], vec![Value::Integer(9)]]
    );

    let too_many = Feed::new(delta(7, 1, vec![row("20")]), delta(42, 1, vec![row("3")]));
    let stale = Stale {
        reason: Failure::TargetOverflow,
        attempted_at: 20,
    };
    assert_eq!(
        query.refresh(&policy, &too_many, Mode::Incremental, 20),
        Err(RefreshError::Stale(stale))
    );
    assert_eq!(query.cached(), Some(&previous));
    let saved = query.to_bytes();
    let mut reopened = Query::reopen(&saved, &policy).unwrap();
    let preview = reopened.preview(&policy);
    assert!(preview.reopened);
    assert_eq!(preview.stale, Some(stale));
    assert_eq!(preview.last_refresh, Some(10));
    assert_eq!(reopened.cached(), Some(&previous));

    // Revoking the second source must stop even the first lookup and leave
    // the original failure visible for recovery.
    let first_only = Policy {
        approved: [query.preview(&policy).sources[0].clone()].into(),
        allow_cross_boundary: true,
    };
    let same_boundary = Policy {
        approved: policy.approved.clone(),
        allow_cross_boundary: false,
    };
    let retry = Feed::new(delta(7, 2, vec![]), delta(42, 0, vec![row("15")]));
    for (restricted, denied) in [
        (first_only, Refusal::UnapprovedSource { index: 1 }),
        (same_boundary, Refusal::PrivacyBoundary),
    ] {
        assert_eq!(
            query.refresh(&restricted, &retry, Mode::Incremental, 30),
            Err(RefreshError::Refused(denied))
        );
        assert!(retry.calls.borrow().is_empty());
        assert_eq!(query.to_bytes(), saved);
        assert_eq!(Query::reopen(&saved, &restricted).unwrap_err(), denied);
    }

    query
        .refresh(&policy, &retry, Mode::Incremental, 40)
        .unwrap();
    assert_eq!(
        retry.calls.take(),
        [(SourceKind::Csv, Some(7)), (SourceKind::OData, Some(42))]
    );
    assert_eq!(
        query.cached().unwrap().rows,
        [vec![Value::Integer(15)], vec![Value::Integer(9)]]
    );
    assert_eq!(query.preview(&policy).stale, None);
    assert_eq!(query.preview(&policy).last_refresh, Some(40));

    let replacement = Feed::new(full(8, vec![row("0"), row("9")]), full(43, vec![row("15")]));
    reopened
        .refresh(&policy, &replacement, Mode::Incremental, 40)
        .unwrap();
    assert_eq!(
        replacement.calls.take(),
        [(SourceKind::Csv, None), (SourceKind::OData, None)]
    );
    assert!(!reopened.preview(&policy).reopened);
    assert_eq!(reopened.to_bytes(), query.to_bytes());
}

#[test]
fn reopen_rechecks_header_space_and_the_tightest_first_n_against_saved_rows() {
    let (mut query, policy) = fixture("Table.FirstN\t2\nTable.FirstN\t3");
    let feed = Feed::new(full(7, vec![row("A")]), full(42, vec![row("B"), row("C")]));
    query.refresh(&policy, &feed, Mode::Full, 10).unwrap();
    let saved = query.to_bytes();
    let restored = Query::reopen(&saved, &policy).unwrap();
    assert_eq!(restored.cached().unwrap().rows, [row("A"), row("B")]);

    // Keep the row count and framing valid while narrowing each bound alone.
    let text = String::from_utf8(saved).unwrap();
    for narrowed in [
        text.replace("C4:C6", "C4:C5"),
        text.replace("Table.FirstN\t2", "Table.FirstN\t1"),
    ] {
        assert_eq!(
            Query::reopen(narrowed.as_bytes(), &policy).unwrap_err(),
            Refusal::InvalidCache
        );
    }
}

fn check_raw_limit(prefix: Vec<Vec<Value>>, last: &str, excess: Vec<Vec<Value>>) {
    let (mut query, policy) = fixture("Table.SelectRows\tUnits\t>\tA\nTable.FirstN\t1");
    let keep = prefix.len();
    let initial = Feed::new(full(7, prefix), full(42, vec![row(last)]));
    query.refresh(&policy, &initial, Mode::Full, 10).unwrap();
    assert_eq!(query.cached().unwrap().rows, [row(last)]);

    let over = Feed::new(delta(7, keep, vec![]), delta(42, 0, excess));
    let stale = Stale {
        reason: Failure::Limit,
        attempted_at: 11,
    };
    assert_eq!(
        query.refresh(&policy, &over, Mode::Incremental, 11),
        Err(RefreshError::Stale(stale))
    );
    assert_eq!(query.cached().unwrap().rows, [row(last)]);
    let preview = query.preview(&policy);
    assert_eq!(preview.stale, Some(stale));
    assert_eq!(preview.last_refresh, Some(10));

    let retry = Feed::new(delta(7, keep, vec![]), delta(42, 0, vec![row("Updated")]));
    query
        .refresh(&policy, &retry, Mode::Incremental, 12)
        .unwrap();
    assert_eq!(query.cached().unwrap().rows, [row("Updated")]);
    assert_eq!(query.preview(&policy).stale, None);
    assert_eq!(query.preview(&policy).last_refresh, Some(12));
}

#[test]
fn retained_rows_and_replacement_share_the_row_limit_before_first_n() {
    check_raw_limit(
        vec![row("0"); MAX_ROWS - 1],
        "Stock",
        vec![row("Stock"), row("Extra")],
    );
}

#[test]
fn combined_byte_limit_counts_filtered_rows_and_the_minimum_field_charge() {
    // Each long row costs 4096 bytes including framing. The empty field
    // consumes 32 bytes of the final block, shared with the second source.
    let mut prefix = vec![row(&"0".repeat(4094)); MAX_BYTES / 4096 - 1];
    prefix.push(row(""));
    let last = "Z".repeat(4096 - 32 - 2);
    check_raw_limit(prefix, &last, vec![row(&format!("{last}Z"))]);
}

#[test]
fn field_limit_counts_utf8_bytes_even_when_the_row_would_be_filtered_out() {
    let last = "é".repeat(MAX_STRING / 2);
    let hidden = format!("0{last}");
    check_raw_limit(vec![row("0")], &last, vec![row(&hidden)]);
}
