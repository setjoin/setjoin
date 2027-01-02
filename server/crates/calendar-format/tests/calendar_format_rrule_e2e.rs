#![forbid(unsafe_code)]

use serde_json::{json, Value};
use setjoin_calendar_format::{
    events_to_json, parse_component, parse_itip, parse_objects, split_and_parse, validate_rrule,
};

fn utc(instant: &str) -> i64 {
    instant.parse::<jiff::Timestamp>().unwrap().as_second()
}

#[test]
fn feed_passes_bounds_to_the_expander_without_materializing_occurrences() {
    // SQL owns expansion. Even a large COUNT must yield just one series here.
    for rule in [
        "FREQ=DAILY;COUNT=2147483647",
        "FREQ=WEEKLY;INTERVAL=2;BYDAY=MO,WE;UNTIL=20260401T090000Z",
    ] {
        let feed = format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:series\r\n\
             DTSTART:20260302T090000Z\r\nRRULE:{rule}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        );
        let (events, errors) = split_and_parse(feed.as_bytes());
        assert_eq!(errors, 0);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].rrule, rule);
        validate_rrule(&events[0].rrule).unwrap();
        let rows: Vec<Value> = serde_json::from_str(&events_to_json(&events)).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["recurrenceRule"], rule);
    }
}

#[test]
fn folded_rules_cannot_hide_unsupported_expansion_parts() {
    for rule in [
        "FREQ=SEC\r\n ONDLY;COUNT=1",
        "FREQ=DAILY;COUNT=3;\r\n\tbyhour=9,10",
        "FREQ=WEEKLY;BYDAY=MO;\r\n freq=DAILY",
    ] {
        let event = parse_component(&format!(
            "BEGIN:VEVENT\r\nUID:bad-rule\r\nRRULE:{rule}\r\nEND:VEVENT\r\n"
        ))
        .unwrap();
        assert!(validate_rrule(&event.rrule).is_err(), "{rule:?}");
    }
}

#[test]
fn spring_gap_and_following_exclusions_use_their_own_offsets() {
    let event = parse_component(
        "BEGIN:VEVENT\r\nUID:spring\r\n\
         DTSTART;TZID=America/New_York:20260307T023000\r\n\
         RRULE:FREQ=DAILY;COUNT=5\r\n\
         EXDATE;TZID=\"America/New_York\":20260308T023000,20260309T023000\r\n\
         EXDATE:20260310T063000Z\r\nEND:VEVENT\r\n",
    )
    .unwrap();
    assert_eq!(event.start, Some(utc("2026-03-07T07:30:00Z")));
    assert_eq!(
        event.exdates,
        [
            utc("2026-03-08T07:30:00Z"), // Gap uses the pre-transition offset.
            utc("2026-03-09T06:30:00Z"),
            utc("2026-03-10T06:30:00Z"),
        ]
    );
}

#[test]
fn moved_instance_keeps_first_fold_instant_as_its_identity() {
    let events = parse_objects(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n\
         BEGIN:VEVENT\r\nUID:fall\r\n\
         DTSTART;TZID=America/New_York:20261031T013000\r\n\
         RRULE:FREQ=DAILY;COUNT=3\r\nEND:VEVENT\r\n\
         BEGIN:VEVENT\r\nUID:fall\r\n\
         RECURRENCE-ID;TZID=America/New_York:20261101T013000\r\n\
         DTSTART;TZID=America/New_York:20261101T023000\r\n\
         SEQUENCE:2\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
    )
    .unwrap();
    let [master, moved] = events.as_slice() else {
        panic!("expected a master and one override");
    };
    assert_eq!(master.uid, "fall");
    assert_eq!(master.recurrence_id, None);
    assert_eq!(master.rrule, "FREQ=DAILY;COUNT=3");
    assert_eq!(moved.uid, master.uid);
    assert_eq!(moved.recurrence_id, Some(utc("2026-11-01T05:30:00Z")));
    assert_eq!(moved.start, Some(utc("2026-11-01T07:30:00Z")));
    assert_eq!(moved.sequence, 2);
    assert!(moved.rrule.is_empty());
}

#[test]
fn instance_cancellation_rejects_ambiguous_or_invalid_ids() {
    let cancel = |id: &str| {
        parse_itip(&format!(
            "BEGIN:VCALENDAR\r\nMETHOD:CANCEL\r\nBEGIN:VEVENT\r\nUID:meeting\r\n\
             RECURRENCE-ID:{id}\r\nSTATUS:CANCELLED\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        ))
    };
    let (method, event) = cancel("20260228T120000Z").unwrap();
    assert_eq!(method, "CANCEL");
    assert_eq!(event.recurrence_id, Some(utc("2026-02-28T12:00:00Z")));
    for invalid in [
        "20260229T120000Z",
        "20260228T120000Z,20260301T120000Z",
        "20260228T120000Z\r\nRECURRENCE-ID:20260301T120000Z",
    ] {
        assert_eq!(cancel(invalid).unwrap_err(), "invalid RECURRENCE-ID");
    }
}

#[test]
fn malformed_components_are_isolated_but_bad_encoding_invalidates_the_feed() {
    assert!(parse_component("BEGIN:VEVENT\r\nUID:unfinished\r\n").is_err());
    let mut feed = b"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:first\r\nEND:VEVENT\r\n\
                     BEGIN:VEVENT\r\nSUMMARY:Missing UID\r\nEND:VEVENT\r\n\
                     BEGIN:VEVENT\r\nUID:last\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        .to_vec();
    let (events, errors) = split_and_parse(&feed);
    assert_eq!(errors, 1);
    assert_eq!(
        events.iter().map(|e| e.uid.as_str()).collect::<Vec<_>>(),
        ["first", "last"]
    );
    feed.push(0xff);
    let (events, errors) = split_and_parse(&feed);
    assert!(events.is_empty());
    assert_eq!(errors, 1);
}

#[test]
fn subscription_json_round_trips_folded_text_and_all_day_boundaries() {
    // The all-day event ends at the next midnight. Its next yearly
    // occurrence is four years later, on the leap day of 2000.
    let event = parse_component(
        "BEGIN:VEVENT\r\nUID:leap@example.org\r\n\
         DTSTART;VALUE=DATE:19960229\r\nDTEND;VALUE=DATE:19960301\r\n\
         SUMMARY:Café\\, \"Plan\r\n\tning\"\r\n\
         DESCRIPTION:One\\nTwo\\; A\\\\B\r\nLOCATION:Room\\, East\r\n\
         STATUS:TENTATIVE\r\nRRULE:FREQ=YEARLY;COUNT=3\r\n\
         EXDATE;VALUE=DATE:20000229\r\nSEQUENCE:4\r\nEND:VEVENT\r\n",
    )
    .unwrap();
    assert_eq!(event.exdates, [utc("2000-02-29T00:00:00Z")]);
    let decoded: Value = serde_json::from_str(&events_to_json(&[event])).unwrap();
    // Subscription JSON deliberately excludes exception and revision metadata.
    assert_eq!(
        decoded,
        json!([{
            "uid": "leap@example.org", "title": "Café, \"Planning\"",
            "description": "One\nTwo; A\\B", "location": "Room, East",
            "start": "1996-02-29T00:00:00Z", "end": "1996-03-01T00:00:00Z",
            "isAllDay": true, "timeZone": "UTC", "status": "tentative",
            "recurrenceRule": "FREQ=YEARLY;COUNT=3"
        }])
    );
}
