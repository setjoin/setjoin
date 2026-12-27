#![forbid(unsafe_code)]

use setjoin_spreadsheet::power_query::*;
use std::cell::RefCell;
use Value::{Date, Integer, Logical, Text};

const TARGET: &str = "Target\tSales\tB2:E10001\n";
const CSV: &str = "Source\tCsv\thttps://sales.test/orders\tteam\tPrivate\t4\n";
const WEB: &str = "Source\tWeb\thttps://news.test\tanalyst\tPublic\t5\n";
const SCHEMA: &str =
    "Column\tName\tText\nColumn\tCents\tText\nColumn\tPaid\tLogical\nColumn\tDay\tDate\n";
const STEPS: &str = "Table.SelectColumns\tCents\tName\tDay\tPaid\n\
Table.RenameColumns\tCents\tTotal\n\
Table.TransformColumnTypes\tTotal\tInteger\n\
Table.SelectRows\tTotal\t>\t10\n\
Table.SelectRows\tPaid\t=\ttrue\n\
Table.SelectRows\tDay\t<\t2024-06-16\n\
Table.Sort\tTotal\tDescending\n\
Table.FirstN\t2";

fn plan() -> String {
    [TARGET, CSV, SCHEMA, STEPS].concat()
}

fn policy() -> Policy {
    Policy {
        approved: [Source {
            kind: SourceKind::Csv,
            endpoint: "https://sales.test/orders".into(),
            credential_owner: "team".into(),
            privacy: Privacy::Private,
        }]
        .into(),
        ..Policy::default()
    }
}

fn row(name: &str, cents: &str) -> Vec<Value> {
    vec![
        Text(name.into()),
        Text(cents.into()),
        Logical(true),
        Date("2024-06-15".into()),
    ]
}

fn snapshot() -> Snapshot {
    let mut unpaid = row("late", "999");
    unpaid[2] = Logical(false);
    Snapshot {
        revision: 1,
        delta: None,
        table: Table {
            columns: Query::parse(&plan())
                .unwrap()
                .preview(&policy())
                .input
                .to_vec(),
            rows: vec![
                row("first", "20"),
                row("small", "9"),
                row("second", "20"),
                unpaid,
            ],
        },
    }
}

#[derive(Default)]
struct Store {
    calls: RefCell<Vec<(String, Option<u64>)>>,
    csv: Option<Snapshot>,
    web: Option<Snapshot>,
    revoked: bool,
}

impl SnapshotProvider for Store {
    fn snapshot(&self, source: &Source, base: Option<u64>) -> Result<&Snapshot, Unavailable> {
        self.calls
            .borrow_mut()
            .push((source.endpoint.clone(), base));
        if self.revoked {
            return Err(Unavailable::Revoked);
        }
        match source.kind {
            SourceKind::Csv => &self.csv,
            _ => &self.web,
        }
        .as_ref()
        .ok_or(Unavailable::Offline)
    }
}

fn store(csv: Snapshot) -> Store {
    Store {
        csv: Some(csv),
        ..Store::default()
    }
}

fn refreshed() -> Query {
    let mut q = Query::parse(&plan()).unwrap();
    q.refresh(&policy(), &store(snapshot()), Mode::Full, 100)
        .unwrap();
    q
}

fn reopen(q: &Query, p: &Policy) -> Query {
    let bytes = q.to_bytes();
    let restored = Query::reopen(&bytes, p).unwrap();
    assert_eq!(restored.to_bytes(), bytes);
    assert_eq!(restored.cached(), q.cached());
    assert_eq!(restored.preview(p).last_refresh, q.preview(p).last_refresh);
    assert_eq!(restored.preview(p).stale, q.preview(p).stale);
    restored
}

#[test]
fn preview_is_typed_and_does_not_request_data() {
    let q = Query::parse(&plan()).unwrap();
    assert_eq!(q.definition(), plan());
    let p = q.preview(&policy());
    assert_eq!(p.sources[0], *policy().approved.first().unwrap());
    assert_eq!(
        (p.sheet, p.start.to_string(), p.end.to_string()),
        ("Sales", "B2".into(), "E10001".into())
    );
    assert_eq!(
        (p.estimated_rows, p.estimated_cells, p.previous_rows),
        (2, 12, 0)
    );
    assert!(!p.may_overflow && !p.privacy_warning && !p.reopened);
    assert_eq!(p.approval, Ok(()));
    assert_eq!(p.last_refresh, None);
    assert_eq!(p.steps.len(), 8);
    assert_eq!(p.steps[0], Step::Select(vec![1, 0, 3, 2]));
    assert_eq!(
        p.steps[3],
        Step::Filter {
            column: 0,
            op: Comparison::Greater,
            value: Integer(10)
        }
    );
    assert_eq!(
        p.output[0],
        Column {
            name: "Total".into(),
            kind: Type::Integer
        }
    );
    assert!(reopen(&q, &policy()).cached().is_none());
}

#[test]
fn changed_suffix_recalculates_global_order_and_limit_just_like_full() {
    let mut q = refreshed();
    let expected = |n, name: &str| {
        vec![
            Integer(n),
            Text(name.into()),
            Date("2024-06-15".into()),
            Logical(true),
        ]
    };
    assert_eq!(
        q.cached().unwrap().rows,
        [expected(20, "first"), expected(20, "second")]
    );
    let mut delta = snapshot();
    delta.revision = 2;
    delta.delta = Some(Delta { base: 1, keep: 2 });
    delta.table.rows = vec![row("new", "100")];
    let updates = store(delta);
    q.refresh(&policy(), &updates, Mode::Incremental, 200)
        .unwrap();
    assert_eq!(updates.calls.borrow()[0].1, Some(1));
    assert_eq!(
        q.cached().unwrap().rows,
        [expected(100, "new"), expected(20, "first")]
    );
    let mut full = snapshot();
    full.revision = 2;
    full.table.rows.truncate(2);
    full.table.rows.push(row("new", "100"));
    let all = store(full);
    let mut fresh = Query::parse(&plan()).unwrap();
    fresh.refresh(&policy(), &all, Mode::Full, 200).unwrap();
    assert_eq!(fresh.to_bytes(), q.to_bytes());
    let mut restored = reopen(&q, &policy());
    assert!(restored.preview(&policy()).reopened);
    restored
        .refresh(&policy(), &all, Mode::Incremental, 200)
        .unwrap();
    assert_eq!(all.calls.borrow()[1].1, None);
    assert!(!restored.preview(&policy()).reopened);
    assert_eq!(restored.to_bytes(), q.to_bytes());
}

fn stale(q: &mut Query, input: &Store, reason: Failure) {
    let before = q.cached().cloned();
    let last = q.preview(&policy()).last_refresh;
    let status = Stale {
        reason,
        attempted_at: 150,
    };
    assert_eq!(
        q.refresh(&policy(), input, Mode::Incremental, 150),
        Err(RefreshError::Stale(status))
    );
    assert_eq!(q.cached(), before.as_ref());
    assert_eq!(q.preview(&policy()).last_refresh, last);
    assert_eq!(q.preview(&policy()).stale, Some(status));
    assert!(!reason.recovery().is_empty());
    reopen(q, &policy());
}

#[test]
fn outages_schema_and_cast_failures_are_atomic_and_recoverable() {
    let mut q = refreshed();
    stale(&mut q, &Store::default(), Failure::Offline);
    stale(
        &mut q,
        &Store {
            revoked: true,
            ..store(snapshot())
        },
        Failure::Revoked,
    );
    for change in 0..8 {
        let mut data = snapshot();
        match change {
            0 => {
                data.table.columns.pop();
            }
            1 => data.table.columns[0].name = "Renamed".into(),
            2 => data.table.columns[0].kind = Type::Date,
            3 => data.table.columns.swap(0, 1),
            4 => {
                data.table.rows[0].pop();
            }
            5 => data.table.rows[3][1] = Integer(999),
            6 => data.table.rows[0][3] = Date("2024-02-30".into()),
            _ => data.table.rows[0][0] = Text("bad\tfield".into()),
        }
        stale(&mut q, &store(data), Failure::SchemaDrift);
    }
    for bad in ["abc", "1.1", "9223372036854775808"] {
        let mut data = snapshot();
        data.table.rows.push(row("invalid", bad));
        stale(&mut q, &store(data), Failure::Conversion);
    }
    let recovery = store(snapshot());
    q.refresh(&policy(), &recovery, Mode::Incremental, 210)
        .unwrap();
    assert_eq!(recovery.calls.borrow()[0].1, Some(1));
    assert_eq!(q.preview(&policy()).last_refresh, Some(210));
    assert_eq!(q.preview(&policy()).stale, None);
}

#[test]
fn deltas_require_a_matching_base_and_valid_prefix() {
    let mut q = refreshed();
    for (base, keep, revision) in [(0, 2, 2), (1, 5, 2), (1, 2, 1)] {
        let data = Snapshot {
            revision,
            delta: Some(Delta { base, keep }),
            ..snapshot()
        };
        stale(&mut q, &store(data), Failure::InvalidDelta);
    }
    let delta = store(Snapshot {
        revision: 3,
        delta: Some(Delta { base: 1, keep: 0 }),
        ..snapshot()
    });
    let mut restored = reopen(&q, &policy());
    stale(&mut restored, &delta, Failure::InvalidDelta);
    assert_eq!(delta.calls.borrow()[0].1, None);
}

#[test]
fn privacy_and_approval_are_checked_for_every_source_before_any_lookup() {
    let mut q = Query::parse(&[TARGET, CSV, WEB, SCHEMA].concat()).unwrap();
    let mut p = policy();
    let mut data = Store {
        web: Some(snapshot()),
        ..store(snapshot())
    };
    assert_eq!(
        q.refresh(&p, &data, Mode::Full, 1),
        Err(RefreshError::Refused(Refusal::UnapprovedSource {
            index: 1
        }))
    );
    p.approved.insert(Source {
        kind: SourceKind::Web,
        endpoint: "https://news.test".into(),
        credential_owner: "analyst".into(),
        privacy: Privacy::Public,
    });
    assert!(q.preview(&p).privacy_warning);
    assert_eq!(
        q.refresh(&p, &data, Mode::Full, 2),
        Err(RefreshError::Refused(Refusal::PrivacyBoundary))
    );
    assert!(data.calls.borrow().is_empty());
    p.allow_cross_boundary = true;
    assert!(q.preview(&p).privacy_warning);
    q.refresh(&p, &data, Mode::Full, 3).unwrap();
    assert_eq!(q.cached().unwrap().rows.len(), 8);
    let old = q.to_bytes();
    p.allow_cross_boundary = false;
    assert_eq!(
        Query::reopen(&old, &p).unwrap_err(),
        Refusal::PrivacyBoundary
    );
    assert!(q.refresh(&p, &data, Mode::Full, 4).is_err());
    assert_eq!(q.to_bytes(), old);
    assert_eq!(data.calls.borrow().len(), 2);
    p.allow_cross_boundary = true;
    data.csv.as_mut().unwrap().revision = 5;
    data.web = None;
    assert!(q.refresh(&p, &data, Mode::Incremental, 5).is_err());
    assert_eq!(q.cached(), reopen(&q, &p).cached());
    data.web = Some(snapshot());
    q.refresh(&p, &data, Mode::Incremental, 6).unwrap();
    assert_eq!(data.calls.borrow()[4].1, Some(1));
}

#[test]
fn strict_policy_and_grammar_refuse_unknown_or_dynamic_access() {
    let mut q = refreshed();
    let bytes = q.to_bytes();
    let data = store(snapshot());
    let denied = Policy::default();
    assert_eq!(
        q.refresh(&denied, &data, Mode::Full, 200),
        Err(RefreshError::Refused(Refusal::UnapprovedSource {
            index: 0
        }))
    );
    assert_eq!(q.to_bytes(), bytes);
    for replacement in [
        "http://sales.test/orders",
        "file:///etc",
        "https://user@sales.test",
        "https://sales.test:443",
        "https://sales.test/../x",
        "https://sales.test/%2f",
        "https://sales.test/q?a",
        "https://sales.test#x",
        "https://bad..test",
        "https://localhost",
        "https://-x.test",
        "https://x-.test",
    ] {
        assert_eq!(
            Query::parse(&plan().replace("https://sales.test/orders", replacement)).unwrap_err(),
            Refusal::InvalidEndpoint
        );
    }
    for (old, new) in [
        ("sales.test", "sales.test.evil"),
        ("orders", "other"),
        ("team", "someone"),
        ("Private", "None"),
        ("Private", "Organizational"),
        ("Csv", "OData"),
    ] {
        let mut edited = Query::parse(&plan().replace(old, new)).unwrap();
        assert_eq!(
            edited.refresh(&policy(), &data, Mode::Full, 200),
            Err(RefreshError::Refused(Refusal::UnapprovedSource {
                index: 0
            }))
        );
    }
    for expr in [
        "Expression.Evaluate(code)",
        "Web.Contents(url)",
        "Table.Unknown",
        "let x = 1 in x",
        "Table.SelectRows\tName\tlike\tx",
        "Table.Sort\tName\tDynamic",
        "Table.FirstN\t1\textra",
    ] {
        assert_eq!(
            Query::parse(&format!("{}\n{expr}", plan())).unwrap_err(),
            Refusal::UnsupportedExpression { line: 15 }
        );
    }
    assert!(data.calls.borrow().is_empty());
}

#[test]
fn malformed_metadata_schema_and_step_arguments_fail_preflight() {
    for (old, bad) in [
        ("Target", "Destination"),
        ("Sales", "X?"),
        ("B2:E10001", "A1"),
        ("B2:E10001", "A1:Z0"),
        ("B2:E10001", "A0:B1"),
        ("B2:E10001", "E2:B3"),
        ("B2:E10001", "B2:E1"),
        ("B2:E10001", "B2:D3"),
        ("Csv", "Shell"),
        ("team", ""),
        ("team", " team"),
        ("team", "run()"),
        ("Private", "Secret"),
        ("Private", "Private\r"),
        ("Text", "Number"),
        ("Column\tName", "Column\tCents"),
        ("Column\tName", "Column\tName()"),
        ("4\nColumn", "many\nColumn"),
        ("SelectColumns\tCents", "SelectColumns\tGone"),
        ("RenameColumns\tCents", "RenameColumns\tGone"),
        ("Cents\tTotal", "Cents\tTotal()"),
        ("SelectRows\tTotal", "SelectRows\tGone"),
        ("ColumnTypes\tTotal", "ColumnTypes\tGone"),
        ("ColumnTypes\tTotal\tInteger", "ColumnTypes\tTotal\tUnknown"),
        ("Columns\tCents\tName", "Columns\tCents\tCents"),
        ("Columns\tCents\tTotal", "Columns\tCents\tDay"),
        ("Rows\tPaid\t=\ttrue", "Rows\tPaid\t=\t1"),
        ("2024-06-16", "2024-02-31"),
        ("2024-06-16", "2024-6-16"),
        ("Types\tTotal\tInteger", "Types\tDay\tInteger"),
        ("Sort\tTotal", "Sort\tCents"),
    ] {
        assert_eq!(
            Query::parse(&plan().replace(old, bad)).unwrap_err(),
            Refusal::InvalidPlan,
            "{bad}"
        );
    }
    for input in [
        String::new(),
        TARGET.to_owned(),
        [TARGET, CSV].concat(),
        [TARGET, SCHEMA].concat(),
        [TARGET, CSV, CSV, SCHEMA].concat(),
    ] {
        assert_eq!(Query::parse(&input).unwrap_err(), Refusal::InvalidPlan);
    }
}

#[test]
fn query_limits_check_all_sources_columns_steps_and_fields() {
    let mut text = [TARGET, CSV, SCHEMA].concat();
    text.push_str(&"Table.FirstN\t10000\n".repeat(MAX_STEPS));
    assert_eq!(
        Query::parse(&text).unwrap().preview(&policy()).steps.len(),
        MAX_STEPS
    );
    text.push_str("Table.FirstN\t0");
    let sources: String = (0..=MAX_SOURCES)
        .map(|n| CSV.replace("team", &format!("t{n}")))
        .collect();
    let columns: String = (0..=MAX_COLUMNS)
        .map(|n| format!("Column\tc{n}\tText\n"))
        .collect();
    for input in [
        text,
        "x".repeat(MAX_PLAN + 1),
        plan().replace("team", &"x".repeat(MAX_STRING + 1)),
        [TARGET, &sources, SCHEMA].concat(),
        [TARGET, CSV, &columns].concat(),
        [TARGET, CSV, &WEB.replace("5\n", "10000\n"), SCHEMA].concat(),
        plan().replace("FirstN\t2", "FirstN\t10001"),
        [
            TARGET,
            CSV,
            SCHEMA,
            "Table.SelectColumns",
            &"\tName".repeat(MAX_COLUMNS + 1),
        ]
        .concat(),
    ] {
        assert_eq!(Query::parse(&input).unwrap_err(), Refusal::Limit);
    }
}

#[test]
fn row_column_byte_and_text_budgets_apply_before_filtering() {
    let mut q = refreshed();
    for case in 0..5 {
        let mut s = snapshot();
        match case {
            0 => s.table.rows = vec![row("x", "0"); MAX_ROWS + 1],
            1 => s.table.columns = vec![s.table.columns[0].clone(); MAX_COLUMNS + 1],
            2 => s.table.rows[0] = vec![Text("x".into()); MAX_COLUMNS + 1],
            3 => s.table.rows[0][0] = Text("x".repeat(MAX_STRING + 1)),
            _ => s.table.rows = vec![row(&"x".repeat(MAX_STRING), "1"); MAX_BYTES / MAX_STRING],
        }
        stale(&mut q, &store(s), Failure::Limit);
    }
    let mut s = snapshot();
    s.table.rows = vec![row("x", "1"); MAX_ROWS];
    s.table.rows[0] = row(&"x".repeat(MAX_STRING), "100");
    q.refresh(&policy(), &store(s), Mode::Full, 200).unwrap();
    assert_eq!(reopen(&q, &policy()).cached().unwrap().rows.len(), 1);
    let mut addition = snapshot();
    addition.delta = Some(Delta {
        base: 1,
        keep: MAX_ROWS,
    });
    addition.revision = 2;
    stale(&mut q, &store(addition), Failure::Limit);
}

#[test]
fn ascending_order_text_conversions_and_empty_tables_round_trip() {
    let mut q = Query::parse(
        &[
            TARGET,
            CSV,
            SCHEMA,
            "Table.TransformColumnTypes\tDay\tText\nTable.TransformColumnTypes\tDay\tDate\n\
        Table.TransformColumnTypes\tPaid\tText\nTable.TransformColumnTypes\tPaid\tLogical\n\
        Table.TransformColumnTypes\tCents\tInteger\nTable.TransformColumnTypes\tCents\tText\n\
        Table.Sort\tName\tAscending",
        ]
        .concat(),
    )
    .unwrap();
    let mut s = snapshot();
    s.table.rows = vec![row("é", "-123"), row("", "001"), row("=1+1", "0")];
    q.refresh(&policy(), &store(s), Mode::Full, 10).unwrap();
    assert_eq!(
        q.cached().unwrap().rows,
        [row("", "1"), row("=1+1", "0"), row("é", "-123")]
    );
    reopen(&q, &policy());
    let mut s = snapshot();
    s.table.rows.clear();
    q.refresh(&policy(), &store(s), Mode::Full, 20).unwrap();
    assert!(reopen(&q, &policy()).cached().unwrap().rows.is_empty());
    let mut narrow = Query::parse(&plan().replace("E10001", "E3")).unwrap();
    assert!(narrow.preview(&policy()).may_overflow);
    stale(&mut narrow, &store(snapshot()), Failure::TargetOverflow);
    assert!(narrow.cached().is_none());
}

#[test]
fn reopen_validates_status_size_row_framing_and_data_without_trusting_display_values() {
    let q = refreshed();
    let bytes = q.to_bytes();
    let text = String::from_utf8(bytes.clone()).unwrap();
    let p = policy();
    for (old, new) in [
        ("C11/1", "C11/2"),
        ("100\t2", "100\t3"),
        ("100\t2", "100"),
        ("100\t2", "100\tinvalid"),
        ("100\t2", "invalid\t2"),
        ("100\t2", "100\t2\tinvalid\tdelta"),
        ("\n\t20\t", "\n20\t"),
        ("15\ttrue\n", "15\ttrue\tx\n"),
        ("100\t2", "-\t2"),
        ("100\t2", "100\t0"),
        ("100\t2", "100\t2\t150\tunknown"),
        ("100\t2", "100\t2\t150\toffline\textra"),
        ("100\t2", "100\t2\t150"),
        ("\t20\t", "\tBAD\t"),
        ("first", "first\r"),
        ("2024-06-15", "2024-04-31"),
        ("15\ttrue\n", "15\n"),
        ("Table.FirstN", "Expression.Evaluate"),
    ] {
        assert!(
            Query::reopen(text.replace(old, new).as_bytes(), &p).is_err(),
            "{new}"
        );
    }
    assert_eq!(
        Query::reopen(&bytes[..bytes.len() - 1], &p).unwrap_err(),
        Refusal::InvalidCache
    );
    assert_eq!(
        Query::reopen(&vec![0; MAX_BYTES + MAX_PLAN + 129], &p).unwrap_err(),
        Refusal::Limit
    );
    assert_eq!(
        Query::reopen(
            text.replace("first", &"x".repeat(MAX_STRING + 1))
                .as_bytes(),
            &p
        )
        .unwrap_err(),
        Refusal::Limit
    );
    let mut altered = Query::reopen(text.replace("first", "forged").as_bytes(), &p).unwrap();
    assert_ne!(altered.cached(), q.cached());
    altered
        .refresh(&p, &store(snapshot()), Mode::Incremental, 100)
        .unwrap();
    assert_eq!(altered.to_bytes(), bytes);
}

#[test]
fn memory_store_rechecks_access_and_accepts_same_type_validation() {
    let p = policy();
    let key = p.approved.first().unwrap().clone();
    let mut memory = MemoryStore::default();
    let mut q = Query::parse(&format!(
        "{}\nTable.TransformColumnTypes\tPaid\tLogical",
        plan()
    ))
    .unwrap();
    assert_eq!(memory.snapshot(&key, None), Err(Unavailable::Offline));
    memory.0.insert(key.clone(), Ok(snapshot()));
    q.refresh(&p, &memory, Mode::Full, 1).unwrap();
    let bytes = String::from_utf8(q.to_bytes()).unwrap();
    assert!(!bytes.contains("small"));
    assert_eq!(
        Query::reopen(bytes.replace("1\t2\n", &"0".repeat(150)).as_bytes(), &p).unwrap_err(),
        Refusal::InvalidCache
    );
    let old = q.cached().cloned();
    memory.0.insert(key, Err(Unavailable::Revoked));
    assert!(q.refresh(&p, &memory, Mode::Incremental, 2).is_err());
    assert_eq!(q.cached(), old.as_ref());
    assert_eq!(q.preview(&p).stale.unwrap().reason, Failure::Revoked);
}

#[test]
fn privacy_warning_covers_unclassified_and_mixed_levels() {
    for (left, right, warn) in [
        ("Public", "Public", false),
        ("Organizational", "Organizational", false),
        ("Organizational", "Public", true),
        ("Public", "None", true),
        ("Private", "Private", true),
    ] {
        let plan = [
            TARGET,
            &CSV.replace("Private", left),
            &WEB.replace("Public", right),
            SCHEMA,
        ]
        .concat();
        let q = Query::parse(&plan).unwrap();
        assert_eq!(q.preview(&policy()).privacy_warning, warn);
    }
}
