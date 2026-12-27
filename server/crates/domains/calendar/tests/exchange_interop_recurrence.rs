//! Decoded Outlook-style meeting updates and CalDAV resource preconditions.
#![forbid(unsafe_code)]

use hyper::header::{HeaderMap, HeaderValue, IF_MATCH};
use jiff::{tz::TimeZone, SignedDuration, Timestamp};
use setjoin_calendar::{
    caldav_etag_cas_guard::{
        authorize, Cas, Denial, Method, Policy, Preconditions, Scope, Snapshot, Version, WriteGrant,
    },
    delegate_booking_audit::Actor,
    meeting_series_exceptions::{EventTime, Exception, MeetingSeries},
    recurrence_dst::{DstPolicy, FoldPolicy, GapPolicy, Occurrence, Series},
};

const UID: &str = "weekly-review@example.com";

fn utc(value: &str) -> Timestamp {
    value.parse().unwrap()
}

#[test]
fn detached_move_keeps_original_id_and_stale_replay_cannot_undo_cancellation() {
    let zone = TimeZone::get("America/New_York").unwrap();
    let local = |value: &str| EventTime::Zoned(value.parse().unwrap(), &zone);
    let master = MeetingSeries {
        uid: UID,
        sequence: 1,
        dtstart: "2026-03-02T09:00".parse().unwrap(),
        zone: &zone,
        duration: SignedDuration::from_hours(1),
        rrule: "FREQ=WEEKLY;BYDAY=MO;COUNT=4",
        policy: DstPolicy::default(),
        exdates: &[local("2026-03-23T09:00")],
    };
    let moved = Exception {
        uid: UID,
        sequence: 2,
        recurrence_id: local("2026-03-09T09:00"),
        replacement: Some(local("2026-03-10T11:00")..local("2026-03-10T11:30")),
    };
    let cancelled = Exception {
        uid: UID,
        sequence: 3,
        recurrence_id: EventTime::Utc(utc("2026-03-16T13:00Z")),
        replacement: None,
    };
    let window = utc("2026-03-01T00:00Z")..utc("2026-04-01T00:00Z");
    let merged = master
        .merge(None, &[moved, cancelled], window.clone(), 8)
        .unwrap();
    assert!(merged.orphaned_exceptions.is_empty());
    assert!(merged.orphaned_exdates.is_empty());
    assert_eq!(
        merged.occurrences,
        [
            Occurrence {
                recurrence_id: utc("2026-03-02T14:00Z"),
                start: utc("2026-03-02T14:00Z"),
                end: utc("2026-03-02T15:00Z"),
                overridden: false,
            },
            Occurrence {
                recurrence_id: utc("2026-03-09T13:00Z"),
                start: utc("2026-03-10T15:00Z"),
                end: utc("2026-03-10T15:30Z"),
                overridden: true,
            },
        ]
    );

    // The older update names the cancelled UTC slot using its local TZID.
    let stale = Exception {
        uid: UID,
        sequence: 2,
        recurrence_id: local("2026-03-16T09:00"),
        replacement: Some(local("2026-03-16T10:00")..local("2026-03-16T11:00")),
    };
    assert_eq!(
        master
            .merge(Some(&merged.state), &[stale], window, 8)
            .unwrap(),
        merged
    );
}

#[test]
fn spring_gap_shifts_by_one_hour_or_skips_without_spending_count() {
    let zone = TimeZone::get("America/New_York").unwrap();
    for (gap, second, third) in [
        (
            GapPolicy::ShiftForward,
            "2026-03-08T07:30Z",
            "2026-03-09T06:30Z",
        ),
        (GapPolicy::Skip, "2026-03-09T06:30Z", "2026-03-10T06:30Z"),
    ] {
        let series = Series {
            dtstart: "2026-03-07T02:30".parse().unwrap(),
            zone: &zone,
            duration: SignedDuration::from_hours(1),
            rrule: "FREQ=DAILY;COUNT=3",
            policy: DstPolicy {
                gap,
                ..DstPolicy::default()
            },
            exdates: &[],
            overrides: &[],
        };
        let events = series
            .expand(utc("2026-03-07T00:00Z")..utc("2026-03-12T00:00Z"), 4)
            .unwrap();
        let starts: Vec<_> = events.iter().map(|event| event.start).collect();
        assert_eq!(
            starts,
            [utc("2026-03-07T07:30Z"), utc(second), utc(third)],
            "{gap:?}"
        );
    }
}

#[test]
fn utc_exdate_only_removes_the_selected_side_of_the_autumn_fold() {
    let zone = TimeZone::get("America/New_York").unwrap();
    let first = utc("2026-11-01T05:30Z");
    let second = utc("2026-11-01T06:30Z");
    for fold in [FoldPolicy::First, FoldPolicy::Second] {
        let series = Series {
            dtstart: "2026-10-31T01:30".parse().unwrap(),
            zone: &zone,
            duration: SignedDuration::from_hours(1),
            rrule: "FREQ=DAILY;COUNT=3",
            policy: DstPolicy {
                fold,
                ..DstPolicy::default()
            },
            exdates: &[first],
            overrides: &[],
        };
        let events = series
            .expand(utc("2026-11-01T00:00Z")..utc("2026-11-02T00:00Z"), 3)
            .unwrap();
        match fold {
            FoldPolicy::First => assert!(events.is_empty()),
            FoldPolicy::Second => assert_eq!(
                events,
                [Occurrence {
                    recurrence_id: second,
                    start: second,
                    end: utc("2026-11-01T07:30Z"),
                    overridden: false,
                }]
            ),
        }
    }
}

const HOME: Scope<'static> = Scope {
    tenant_id: 1,
    calendar_id: 17,
    event_uid: UID,
};
const FOREIGN: Scope<'static> = Scope {
    tenant_id: 2,
    ..HOME
};

fn conditional_write(
    method: Method,
    scope: Scope<'static>,
) -> Result<Preconditions<'static>, Denial> {
    let actor = Actor {
        tenant_id: HOME.tenant_id,
        actor_id: 42,
    };
    let grant = WriteGrant {
        actor,
        scope,
        method,
        can_write: true,
        revoked_at: None,
    };
    let mut headers = HeaderMap::new();
    headers.insert(IF_MATCH, HeaderValue::from_static("\"series-v2\""));
    authorize(
        Some(actor),
        scope,
        method,
        Some(grant),
        1_800_000_000,
        Policy::RequireIfMatch,
        &headers,
    )
}

#[test]
fn stale_master_etag_blocks_both_replacement_and_deletion() {
    for method in [Method::Put, Method::Delete] {
        let check = |etag| {
            conditional_write(method, HOME).unwrap().check(Snapshot {
                scope: HOME,
                version: Version::Present(etag),
            })
        };
        let expected = match method {
            Method::Put => Cas::Replace {
                scope: HOME,
                expected_etag: "series-v2",
            },
            Method::Delete => Cas::Delete {
                scope: HOME,
                expected_etag: "series-v2",
            },
        };
        assert!(check("series-v2") == Ok(expected));
        let denial = check("series-v3").err().unwrap();
        assert_eq!(denial, Denial::PreconditionFailed);
        assert_eq!(denial.status(), 412);
    }
}

#[test]
fn matching_uid_calendar_and_etag_cannot_cross_tenants() {
    for method in [Method::Put, Method::Delete] {
        assert!(matches!(
            conditional_write(method, FOREIGN),
            Err(Denial::Forbidden)
        ));
        for version in [Version::Present("series-v2"), Version::Absent] {
            let result = conditional_write(method, HOME).unwrap().check(Snapshot {
                scope: FOREIGN,
                version,
            });
            assert!(matches!(result, Err(Denial::Forbidden)));
        }
    }
}
