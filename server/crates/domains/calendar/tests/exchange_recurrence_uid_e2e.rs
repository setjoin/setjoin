//! Decoded Exchange meetings through iCalendar, Calendar reconciliation and free/busy.

use jiff::{tz::TimeZone, Timestamp};
use setjoin_calendar::{
    delegate_booking_audit::Actor,
    ews_recurrence_fence as fence,
    freebusy_cache_guard::CalendarScope,
    freebusy_sharing_policy::SharingLevel,
    meeting_series_exceptions::{EventTime, Exception, MeetingSeries, ReplayState},
    org_freebusy::BusyStatus,
    recurrence_dst::DstPolicy,
    recurrence_uid_guard::{
        project_free_busy, validate_series, Component, Denial, Detached, Grant, Master, SeriesKey,
        Slot, Snapshot,
    },
};
use setjoin_calendar_format::{
    ews_recurrence_canon::{from_ews, from_ical, EwsSeries, ModifiedOccurrence},
    recurrence_guard::{validate_recurrence, Denial as WireDenial, SeriesScope, Summary},
};
use std::ops::Range;

const KEY: SeriesKey<'static> = SeriesKey {
    calendar: CalendarScope {
        tenant_id: 11,
        owner_mailbox_id: 23,
        calendar_id: 37,
    },
    uid: "Review-Caf\u{e9}@example.org",
};
const TARGET: SeriesScope<'static> = SeriesScope {
    tenant_id: KEY.calendar.tenant_id,
    owner_mailbox_id: KEY.calendar.owner_mailbox_id,
    calendar_id: KEY.calendar.calendar_id,
    generation: 5,
    uid: KEY.uid,
};
const VIEWER: Actor = Actor {
    tenant_id: KEY.calendar.tenant_id,
    actor_id: 41,
};

fn utc(value: &str) -> Timestamp {
    value.parse().unwrap()
}

fn daily(start: &str, end: &str) -> EwsSeries {
    EwsSeries {
        uid: KEY.uid.into(),
        start: start.into(),
        end: Some(end.into()),
        all_day: false,
        recurrence_zone: Some("America/New_York".into()),
        rrule: "FREQ=DAILY;COUNT=4".into(),
        exdates: vec![],
        modified_occurrences: vec![],
    }
}

fn spring() -> EwsSeries {
    let mut meeting = daily("2026-03-07T09:00:00-05:00", "2026-03-07T10:00:00-05:00");
    meeting.exdates.push("2026-03-09T09:00:00-04:00".into());
    meeting.modified_occurrences.push(ModifiedOccurrence {
        original_start: "2026-03-08T09:00:00-04:00".into(),
        start: "2026-03-10T11:00:00-04:00".into(),
        end: Some("2026-03-10T11:30:00-04:00".into()),
    });
    meeting
}

fn component<T>(timing: T, status: BusyStatus) -> Component<'static, T> {
    Component {
        calendar: KEY.calendar,
        timing,
        status,
        subject: "Review",
        attendees: &["member@example.org"],
        body: "Agenda",
    }
}

fn master<'a>(
    input: &'a EwsSeries,
    zone: &'a TimeZone,
    exdates: &'a [EventTime<'a>],
) -> Master<'a> {
    let start = utc(&input.start);
    component(
        MeetingSeries {
            uid: &input.uid,
            sequence: 1,
            dtstart: zone.to_datetime(start),
            zone,
            duration: utc(input.end.as_deref().unwrap()).duration_since(start),
            rrule: &input.rrule,
            policy: DstPolicy::default(),
            exdates,
        },
        BusyStatus::Busy,
    )
}

fn moved(input: &EwsSeries) -> Detached<'_> {
    let change = &input.modified_occurrences[0];
    component(
        Exception {
            uid: &input.uid,
            sequence: 2,
            recurrence_id: EventTime::Utc(utc(&change.original_start)),
            replacement: Some(
                EventTime::Utc(utc(&change.start))
                    ..EventTime::Utc(utc(change.end.as_deref().unwrap())),
            ),
        },
        BusyStatus::Tentative,
    )
}

fn availability(
    viewer: Actor,
    snapshot: Snapshot<'_>,
    window: Range<Timestamp>,
) -> Result<Vec<Slot>, Denial> {
    let grant = Grant {
        viewer,
        series: KEY,
        level: SharingLevel::BusyOnly,
        window: window.clone(),
    };
    project_free_busy(Some(viewer), Some(grant), Some(snapshot), window)
}

#[test]
fn spring_move_round_trips_by_original_start_but_publishes_in_destination_order() {
    let source = from_ews(&spring(), 4).unwrap();
    let payload = source.ical.as_bytes();
    assert_eq!(
        validate_recurrence(Some(TARGET), TARGET, payload),
        Ok(Summary {
            original_starts: 4,
            exdates: 1,
            overrides: 1
        })
    );
    let imported = from_ical(payload, 4).unwrap();
    assert_eq!(imported, source);
    let meeting = &imported.ews;
    assert_eq!(meeting.uid, KEY.uid);
    assert_eq!(meeting.recurrence_zone.as_deref(), Some("America/New_York"));
    let original = utc("2026-03-08T13:00Z");
    let destination = utc("2026-03-10T15:00Z");
    let first = utc("2026-03-07T14:00Z");
    let last = utc("2026-03-10T13:00Z");
    let live: Vec<_> = imported
        .occurrences
        .iter()
        .map(|o| (o.recurrence_id, o.start))
        .collect();
    assert_eq!(
        live,
        [(first, first), (original, destination), (last, last)]
    );

    let zone = TimeZone::get(meeting.recurrence_zone.as_deref().unwrap()).unwrap();
    let dates = [EventTime::Utc(utc(&meeting.exdates[0]))];
    let event = master(meeting, &zone, &dates);
    let changes = [moved(meeting)];
    let snapshot = Snapshot {
        master: &event,
        exceptions: &changes,
    };
    let checked = validate_series(Some(KEY), Some(snapshot)).unwrap();
    assert_eq!(checked.exceptions[&original].timing.uid, KEY.uid);
    assert!(!checked.exceptions.contains_key(&destination));
    assert!(checked.exdates.contains(&utc("2026-03-09T13:00Z")));
    let window = utc("2026-03-07T00:00Z")..utc("2026-03-12T00:00Z");
    assert_eq!(
        availability(VIEWER, snapshot, window).unwrap(),
        [
            Slot {
                window: first..utc("2026-03-07T15:00Z"),
                status: BusyStatus::Busy
            },
            Slot {
                window: last..utc("2026-03-10T14:00Z"),
                status: BusyStatus::Busy
            },
            Slot {
                window: destination..utc("2026-03-10T15:30Z"),
                status: BusyStatus::Tentative
            },
        ]
    );
}

#[test]
fn uid_case_and_unicode_composition_must_match_across_components_and_authority() {
    let source = from_ews(&spring(), 4).unwrap();
    let zone = TimeZone::get(source.ews.recurrence_zone.as_deref().unwrap()).unwrap();
    let dates = [EventTime::Utc(utc(&source.ews.exdates[0]))];
    let event = master(&source.ews, &zone, &dates);
    for alias in [
        "review-Caf\u{e9}@example.org",
        "Review-Cafe\u{301}@example.org",
    ] {
        let split = source.ical.replacen(KEY.uid, alias, 1);
        assert_eq!(
            from_ical(split.as_bytes(), 4),
            Err(WireDenial::InvalidCalendar)
        );
        let rewritten = source.ical.replace(KEY.uid, alias);
        let decoded = from_ical(rewritten.as_bytes(), 4).unwrap();
        assert_eq!(decoded.ews.uid, alias);
        assert_eq!(
            validate_recurrence(Some(TARGET), TARGET, rewritten.as_bytes()),
            Err(WireDenial::AccessDenied)
        );
        let changes = [moved(&decoded.ews)];
        let mixed = Snapshot {
            master: &event,
            exceptions: &changes,
        };
        assert_eq!(
            validate_series(Some(KEY), Some(mixed)).err(),
            Some(Denial::AccessDenied)
        );
    }
}

#[test]
fn exchange_import_rejects_generated_gaps_folds_and_stale_offsets() {
    for input in [
        daily("2026-03-07T02:30:00-05:00", "2026-03-07T03:30:00-05:00"),
        daily("2026-10-31T01:30:00-04:00", "2026-10-31T02:30:00-04:00"),
    ] {
        assert_eq!(from_ews(&input, 4), Err(WireDenial::InvalidTime));
    }
    let mut stale = spring();
    stale.modified_occurrences[0].original_start = "2026-03-08T09:00:00-05:00".into();
    assert_eq!(from_ews(&stale, 4), Err(WireDenial::OrphanInstance));
}

#[test]
fn autumn_cancellation_targets_the_original_local_slot_and_survives_stale_move_replay() {
    let mut input = daily("2026-10-31T09:00:00-04:00", "2026-10-31T10:00:00-04:00");
    input.modified_occurrences.push(ModifiedOccurrence {
        original_start: "2026-11-01T09:00:00-05:00".into(),
        start: "2026-11-01T12:00:00-05:00".into(),
        end: Some("2026-11-01T13:00:00-05:00".into()),
    });
    let imported = from_ews(&input, 4).unwrap();
    // The recurrence-only converter cannot represent a detached cancellation.
    // It must reject this component before it can become a live move again.
    let cancelled_wire = imported
        .ical
        .replace("RECURRENCE-ID:", "STATUS:CANCELLED\r\nRECURRENCE-ID:");
    assert_eq!(
        from_ical(cancelled_wire.as_bytes(), 4),
        Err(WireDenial::InvalidCalendar)
    );
    let zone = TimeZone::get(imported.ews.recurrence_zone.as_deref().unwrap()).unwrap();
    let event = master(&imported.ews, &zone, &[]);
    let change = moved(&imported.ews);
    let original = utc("2026-11-01T14:00Z");
    let window = utc("2026-10-31T00:00Z")..utc("2026-11-05T00:00Z");
    let apply_move = |state: Option<&ReplayState>| {
        event
            .timing
            .merge(
                state,
                std::slice::from_ref(&change.timing),
                window.clone(),
                4,
            )
            .unwrap()
    };
    let before = apply_move(None);
    assert_eq!(before.occurrences[1].recurrence_id, original);
    assert_eq!(before.occurrences[1].start, utc("2026-11-01T17:00Z"));
    let cancel = Exception {
        uid: KEY.uid,
        sequence: 3,
        recurrence_id: EventTime::Zoned("2026-11-01T09:00".parse().unwrap(), &zone),
        replacement: None,
    };
    let cancelled = event
        .timing
        .merge(
            Some(&before.state),
            std::slice::from_ref(&cancel),
            window.clone(),
            4,
        )
        .unwrap();
    assert!(cancelled.orphaned_exceptions.is_empty());
    let saved = cancelled.state.export();
    assert_eq!(saved.uid, KEY.uid);
    let restored = ReplayState::rehydrate(&saved).unwrap();
    let revision = restored.revision(original).unwrap();
    assert_eq!(revision.sequence, 3);
    assert!(revision.replacement.is_none());
    assert_eq!(apply_move(Some(&restored)), cancelled);

    let changes = [component(cancel, BusyStatus::Busy)];
    let snapshot = Snapshot {
        master: &event,
        exceptions: &changes,
    };
    let slots = availability(VIEWER, snapshot, window).unwrap();
    let starts: Vec<_> = slots.iter().map(|slot| slot.window.start).collect();
    assert_eq!(
        starts,
        [
            utc("2026-10-31T13:00Z"),
            utc("2026-11-02T14:00Z"),
            utc("2026-11-03T14:00Z")
        ]
    );
}

#[test]
fn migration_fence_distinguishes_cancellation_from_exdate_with_identical_live_slots() {
    let input = daily("2026-03-07T09:00:00-05:00", "2026-03-07T10:00:00-05:00");
    let exchange = from_ews(&input, 4).unwrap();
    let starts: Vec<_> = exchange
        .occurrences
        .iter()
        .map(|o| o.recurrence_id)
        .collect();
    let zone = TimeZone::get(input.recurrence_zone.as_deref().unwrap()).unwrap();
    let event = master(&input, &zone, &[]);
    let cancel = Exception {
        uid: KEY.uid,
        sequence: 2,
        recurrence_id: EventTime::Zoned("2026-03-08T09:00".parse().unwrap(), &zone),
        replacement: None,
    };
    let window = utc("2026-03-07T00:00Z")..utc("2026-03-12T00:00Z");
    let merged = event.timing.merge(None, &[cancel], window, 4).unwrap();
    let saved = merged.state.export();
    assert_eq!(saved.revisions.len(), 1);
    let (id, revision) = &saved.revisions[0];
    assert_eq!(*id, utc("2026-03-08T13:00Z"));

    let mut flattened = exchange.ews.clone();
    flattened.exdates.push("2026-03-08T13:00:00Z".into());
    let lossy = from_ews(&flattened, 4).unwrap();
    assert!(merged
        .occurrences
        .iter()
        .map(|o| o.start)
        .eq(lossy.occurrences.iter().map(|o| o.start)));

    let scope = fence::Scope {
        calendar: KEY.calendar,
        company_id: 53,
    };
    let version = fence::Version {
        scope,
        run_id: 61,
        holder_id: VIEWER.actor_id,
        fence_epoch: 2,
        authority_epoch: 3,
        checkpoint_digest: [7; 32],
    };
    let live = fence::Fence {
        version,
        uid: KEY.uid,
        authority: fence::Authority::Writable(fence::Writer::Exchange),
        valid_from: utc("2026-03-01T00:00Z"),
        expires_at: utc("2026-03-02T00:00Z"),
        revoked_at: None,
    };
    let key = fence::SeriesKey {
        scope,
        uid: &exchange.ews.uid,
    };
    let source = fence::Series {
        master: key,
        original_starts: &starts,
        exdates: &[],
        detached: &[fence::Detached {
            recurrence_id: fence::Instance {
                master: key,
                original_start: starts[1],
            },
            replacement: None,
        }],
    };
    let compare = |target: fence::Series<'_>| {
        fence::check_write(
            VIEWER,
            Some(live),
            version,
            fence::Writer::Exchange,
            Some(source),
            Some(target),
            live.valid_from,
        )
    };
    let restored = fence::SeriesKey {
        scope,
        uid: &saved.uid,
    };
    let faithful = fence::Series {
        master: restored,
        detached: &[fence::Detached {
            recurrence_id: fence::Instance {
                master: restored,
                original_start: *id,
            },
            replacement: revision.replacement.clone(),
        }],
        ..source
    };
    assert_eq!(compare(faithful), Ok(()));
    let excluded = fence::Instance {
        master: key,
        original_start: utc(&lossy.ews.exdates[0]),
    };
    let target = fence::Series {
        detached: &[],
        exdates: &[excluded],
        ..source
    };
    assert_eq!(compare(target), Err(fence::Denial::FidelityMismatch));
}

#[test]
fn matching_uid_and_mailbox_ids_cannot_authorize_a_cross_tenant_move_or_viewer() {
    let imported = from_ews(&spring(), 4).unwrap();
    let foreign = SeriesScope {
        tenant_id: 12,
        ..TARGET
    };
    assert_eq!(
        validate_recurrence(Some(TARGET), foreign, imported.ical.as_bytes()),
        Err(WireDenial::AccessDenied)
    );
    let meeting = &imported.ews;
    let zone = TimeZone::get(meeting.recurrence_zone.as_deref().unwrap()).unwrap();
    let dates = [EventTime::Utc(utc(&meeting.exdates[0]))];
    let event = master(meeting, &zone, &dates);
    let mut changes = [moved(meeting)];
    let clean = Snapshot {
        master: &event,
        exceptions: &changes,
    };
    // A foreign edit must invalidate even a query covering only the first day.
    let window = utc("2026-03-07T00:00Z")..utc("2026-03-08T00:00Z");
    assert_eq!(
        availability(VIEWER, clean, window.clone()).unwrap().len(),
        1
    );
    let outsider = Actor {
        tenant_id: foreign.tenant_id,
        ..VIEWER
    };
    assert_eq!(
        availability(outsider, clean, window.clone()),
        Err(Denial::AccessDenied)
    );
    changes[0].calendar.tenant_id = foreign.tenant_id;
    let mixed = Snapshot {
        master: &event,
        exceptions: &changes,
    };
    assert_eq!(
        validate_series(Some(KEY), Some(mixed)).err(),
        Some(Denial::AccessDenied)
    );
    assert_eq!(availability(VIEWER, mixed, window), Err(Denial::Incomplete));
}
