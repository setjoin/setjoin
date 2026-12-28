//! Exercise DAV wire formats and calendar domain decisions in memory.

use jiff::{tz::TimeZone, Timestamp};
use serde_json::json;
use setjoin_calendar::{
    http::{caldav::ical, contacts_vcard},
    meeting_series_exceptions::{EventTime, Exception, MeetingSeries, ReplayState, Revision},
    recurrence_dst::{DstPolicy, Occurrence},
    vcard_exchange::{prepare, Choice, Error, Field, ImportPlan, Property, Scope, Snapshot},
};
use setjoin_calendar_format::{parse_component, parse_itip, parse_objects, Event};

fn utc(value: &str) -> Timestamp {
    value.parse().unwrap()
}

fn instant(seconds: i64) -> Timestamp {
    Timestamp::from_second(seconds).unwrap()
}

fn series<'a>(
    event: &'a Event,
    zone: &'a TimeZone,
    exdates: &'a [EventTime<'a>],
) -> MeetingSeries<'a> {
    let start = instant(event.start.unwrap());
    MeetingSeries {
        uid: &event.uid,
        sequence: event.sequence,
        dtstart: zone.to_datetime(start),
        zone,
        duration: instant(event.end.unwrap()).duration_since(start),
        rrule: &event.rrule,
        policy: DstPolicy::default(),
        exdates,
    }
}

// Feed the CalDAV renderer the same interval shape as a known availability result.
fn free_busy(events: &[Occurrence]) -> Vec<String> {
    let intervals: Vec<ical::BusyInterval> = events
        .iter()
        .map(|event| {
            serde_json::from_value(json!({
                "start": event.start.to_string(),
                "end": event.end.to_string(),
                "status": "busy",
            }))
            .unwrap()
        })
        .collect();
    ical::vfreebusy(&intervals)
        .lines()
        .filter(|line| line.starts_with("FREEBUSY"))
        .map(str::to_owned)
        .collect()
}

#[test]
fn spring_gap_shifts_only_one_start_and_exdate_still_spends_count() {
    let event = parse_component(
        "BEGIN:VEVENT\r\nUID:spring\r\n\
         DTSTART;TZID=America/New_York:20260307T023000\r\n\
         DTEND;TZID=America/New_York:20260307T030000\r\n\
         RRULE:FREQ=DAILY;COUNT=4\r\n\
         EXDATE;TZID=America/New_York:20260310T023000\r\nEND:VEVENT\r\n",
    )
    .unwrap();
    let zone = TimeZone::get(&event.timezone).unwrap();
    let exdates: Vec<_> = event
        .exdates
        .iter()
        .map(|&at| EventTime::Utc(instant(at)))
        .collect();
    let master = series(&event, &zone, &exdates);
    let window = utc("2026-03-07T00:00Z")..utc("2026-03-12T00:00Z");
    let result = master.merge(None, &[], window, 4).unwrap();
    assert!(result.orphaned_exdates.is_empty());
    assert_eq!(
        free_busy(&result.occurrences),
        [
            "FREEBUSY;FBTYPE=BUSY:20260307T073000Z/20260307T080000Z",
            "FREEBUSY;FBTYPE=BUSY:20260308T073000Z/20260308T080000Z",
            "FREEBUSY;FBTYPE=BUSY:20260309T063000Z/20260309T070000Z",
        ]
    );
}

#[test]
fn fold_cancellation_survives_restart_and_stale_move_replay() {
    let events = parse_objects(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n\
         BEGIN:VEVENT\r\nUID:fold\r\nSEQUENCE:1\r\n\
         DTSTART;TZID=America/New_York:20261031T013000\r\n\
         DTEND;TZID=America/New_York:20261031T020000\r\n\
         RRULE:FREQ=DAILY;COUNT=3\r\nEND:VEVENT\r\n\
         BEGIN:VEVENT\r\nUID:fold\r\nSEQUENCE:2\r\n\
         RECURRENCE-ID;TZID=America/New_York:20261101T013000\r\n\
         DTSTART:20261101T063000Z\r\nDTEND:20261101T070000Z\r\n\
         END:VEVENT\r\nEND:VCALENDAR\r\n",
    )
    .unwrap();
    let [event, moved] = events.as_slice() else {
        panic!("expected one master and one detached move");
    };
    let zone = TimeZone::get(&event.timezone).unwrap();
    let master = series(event, &zone, &[]);
    assert_eq!((master.sequence, moved.sequence), (1, 2));
    let window = utc("2026-10-31T00:00Z")..utc("2026-11-04T00:00Z");
    let updates = [Exception {
        uid: &moved.uid,
        sequence: moved.sequence,
        recurrence_id: EventTime::Utc(instant(moved.recurrence_id.unwrap())),
        replacement: Some(
            EventTime::Utc(instant(moved.start.unwrap()))
                ..EventTime::Utc(instant(moved.end.unwrap())),
        ),
    }];
    let before = master.merge(None, &updates, window.clone(), 3).unwrap();
    let first = utc("2026-11-01T05:30Z");
    let second = utc("2026-11-01T06:30Z");
    assert_eq!(before.occurrences[1].recurrence_id, first);
    assert_eq!(before.occurrences[1].start, second);
    assert!(master
        .merge(Some(&before.state), &[], first..second, 1)
        .unwrap()
        .occurrences
        .is_empty());

    // Both instants display as 01:30. The cancellation names the original start.
    let (method, notice) = parse_itip(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:CANCEL\r\n\
         BEGIN:VEVENT\r\nUID:fold\r\nSEQUENCE:3\r\nSTATUS:CANCELLED\r\n\
         RECURRENCE-ID:20261101T053000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
    )
    .unwrap();
    assert_eq!(method, "CANCEL");
    assert_eq!(notice.status, "cancelled");
    let cancel = Exception {
        uid: &notice.uid,
        sequence: notice.sequence,
        recurrence_id: EventTime::Utc(instant(notice.recurrence_id.unwrap())),
        replacement: None,
    };
    // Using the destination as the ID would leave the real move intact.
    let wrong_id = Exception {
        recurrence_id: EventTime::Utc(second),
        ..cancel.clone()
    };
    let orphan = master
        .merge(Some(&before.state), &[wrong_id], window.clone(), 3)
        .unwrap();
    assert_eq!(orphan.orphaned_exceptions, [second]);
    assert_eq!(orphan.occurrences, before.occurrences);

    let cancelled = master
        .merge(Some(&before.state), &[cancel], window.clone(), 3)
        .unwrap();
    assert!(cancelled.orphaned_exceptions.is_empty());
    let restored = ReplayState::rehydrate(&cancelled.state.export()).unwrap();
    assert_eq!(
        restored.revision(first),
        Some(&Revision {
            sequence: 3,
            replacement: None,
        })
    );
    assert_eq!(restored.revision(second), None);
    let replay = master.merge(Some(&restored), &updates, window, 3).unwrap();
    assert_eq!(replay, cancelled);
    assert_eq!(
        free_busy(&replay.occurrences),
        [
            "FREEBUSY;FBTYPE=BUSY:20261031T053000Z/20261031T060000Z",
            "FREEBUSY;FBTYPE=BUSY:20261102T063000Z/20261102T070000Z",
        ]
    );
}

#[test]
fn carddav_reimport_requires_the_original_scope_and_exact_uid() {
    let scope = Scope {
        tenant_id: 11,
        mailbox_id: 22,
        book_id: 33,
        contact_id: 44,
    };
    let card = contacts_vcard::parse(
        "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:Review-7\r\n\
         FN:Lee\\, Sam\r\nN:Lee;Sam;;;\r\nTITLE:Editor\r\n\
         NOTE:Internal note\r\nEND:VCARD\r\n",
    )
    .unwrap();
    let source = Snapshot { scope, card: &card };
    let selected = [Field::Name, Field::Title];
    let exchange = prepare(scope, source, &selected).unwrap();
    let mut current = contacts_vcard::parse(exchange.vcard()).unwrap();
    assert_eq!(current.fn_, "Lee, Sam");
    assert_eq!(current.n, ";;;;");
    assert!(current.note.is_empty());
    current.title = "Reviewer".into();
    let decisions = [(Field::Title, Choice::UseIncoming)];
    let target = Snapshot {
        scope,
        card: &current,
    };
    assert_eq!(
        exchange.plan_import(scope, Some(target), &decisions),
        Ok(ImportPlan::Update(
            [(Field::Title, Property::Title("Editor"))].into()
        ))
    );

    for foreign in [
        Scope {
            tenant_id: 12,
            ..scope
        },
        Scope {
            mailbox_id: 23,
            ..scope
        },
        Scope {
            book_id: 34,
            ..scope
        },
        Scope {
            contact_id: 45,
            ..scope
        },
    ] {
        assert!(matches!(
            prepare(foreign, source, &selected),
            Err(Error::ScopeMismatch)
        ));
        let other = Snapshot {
            scope: foreign,
            ..target
        };
        assert_eq!(
            exchange.plan_import(scope, Some(other), &decisions),
            Err(Error::ScopeMismatch)
        );
        assert_eq!(
            exchange.plan_import(foreign, Some(other), &decisions),
            Err(Error::ScopeMismatch)
        );
    }

    current.uid = "review-7".into();
    let renamed = Snapshot {
        scope,
        card: &current,
    };
    assert_eq!(
        exchange.plan_import(scope, Some(renamed), &decisions),
        Err(Error::ScopeMismatch)
    );
}
