use super::project;
use serde_json::json;

const EMPTY: [Option<&'static str>; 7] = [None; 7];

#[test]
fn exact_full_job_object() {
    assert_eq!(
        project(
            71,
            "completed",
            Some("imap|ics"),
            [
                Some("4"),
                Some("0"),
                Some("2"),
                Some("1"),
                Some("0"),
                Some("3"),
                Some("1")
            ],
        )
        .ok(),
        Some(json!({
            "projection": "latest", "status": "completed", "id": "71",
            "sources": ["imap", "ics"],
            "progress": {
                "connector": {"items_done": 4, "items_failed": 0, "imported": 2},
                "ics": {"imported": 1, "skipped": 0},
                "vcf": {"imported": 3, "skipped": 1}
            }
        }))
    );
}

#[test]
fn canonical_sources_and_empty_progress() {
    assert_eq!(
        project(
            1,
            "pending",
            Some(" m365 | ews | vcf | ics | imap | imap "),
            EMPTY
        )
        .ok(),
        Some(json!({
            "projection": "latest", "status": "pending", "id": "1",
            "sources": ["imap", "ics", "vcf", "ews", "m365"], "progress": {}
        }))
    );
}

#[test]
fn invalid_or_overlong_source_clears_list() {
    let overlong = format!("imap|ics{}", " ".repeat(121));
    for source in [
        None,
        Some(""),
        Some("imap||ics"),
        Some("imap|smtp"),
        Some("IMAP|ics"),
        Some(overlong.as_str()),
    ] {
        assert_eq!(
            project(2, "completed", source, EMPTY).ok(),
            Some(json!({
                "projection": "latest", "status": "completed", "id": "2",
                "sources": [], "progress": {}
            }))
        );
    }
}

#[test]
fn invalid_counters_keep_valid_siblings() {
    let counters = [
        Some("-1"),
        Some("2"),
        Some("3.5"),
        Some("4"),
        Some("9007199254740992"),
        Some("\"7\""),
        Some("eight"),
    ];
    assert_eq!(
        project(3, "importing", Some("imap"), counters).ok(),
        Some(json!({
            "projection": "latest", "status": "importing", "id": "3",
            "sources": ["imap"],
            "progress": {
                "connector": {"items_failed": 2},
                "ics": {"imported": 4}
            }
        }))
    );
}

#[test]
fn boundary_counts_and_bigint_max_id() {
    let counters = [
        Some("9007199254740991"),
        Some("0"),
        Some("18446744073709551616"),
        Some("[]"),
        Some("{}"),
        Some("+5"),
        Some("1e2"),
    ];
    assert_eq!(
        project(i64::MAX, "paused", None, counters).ok(),
        Some(json!({
            "projection": "latest", "status": "paused", "id": "9223372036854775807",
            "sources": [],
            "progress": {
                "connector": {"items_done": 9_007_199_254_740_991_u64, "items_failed": 0}
            }
        }))
    );
}

#[test]
fn rejects_invalid_ids_and_statuses() {
    for id in [0, -1, i64::MIN] {
        assert!(project(id, "completed", None, EMPTY).is_err());
    }
    for status in ["", "running", "Completed", "unknown"] {
        assert!(project(4, status, None, EMPTY).is_err());
    }
}

#[test]
fn invalid_columns_fail_closed_without_reporting_row_data() {
    let failure = super::decode::<Option<String>, _>(Err("unexpected private row detail"));
    assert_eq!(
        failure,
        Err(setjoin_pg::StatementFailure {
            message: "invalid migration receipt row".into(),
            sqlstate: None,
            hint: None,
        })
    );
    assert_eq!(super::decode::<Option<String>, ()>(Ok(None)), Ok(None));
}
