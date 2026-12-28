//! Exercise booking previews from HTTP timestamps through local slot generation,
//! recurring conflicts and tenant-scoped room admission.

use jiff::{civil::Weekday, tz::TimeZone, SignedDuration, Timestamp};
use setjoin_calendar::{
    booking_slots::{BookingPage, WorkingHours},
    delegate_booking_audit::Actor,
    org_freebusy::TimeWindow,
    recurrence_dst::{DstPolicy, FoldPolicy, GapPolicy, Series},
    resource_book_window::{evaluate, Admission, Error, Policy},
    resource_booking_itip::ResourceKind,
    room_equipment_buffer::{Reservation, Resource, Snapshot},
    scheduling_engine::SchedulingEngine,
};
use setjoin_http_wire::input::time::parse_time;
use std::ops::Range;

fn at(value: &str) -> Timestamp {
    parse_time(value).expect("valid RFC 3339 fixture")
}

fn span(start: &str, end: &str) -> Range<Timestamp> {
    at(start)..at(end)
}

fn hours(weekday: Weekday, start_minute: u16, end_minute: u16) -> WorkingHours {
    WorkingHours {
        weekday,
        start_minute,
        end_minute,
    }
}

fn page<'a>(zone: &'a TimeZone, working_hours: &'a [WorkingHours]) -> BookingPage<'a> {
    BookingPage {
        zone,
        working_hours,
        duration_minutes: 30,
        buffer_before_minutes: 0,
        buffer_after_minutes: 0,
        min_notice_minutes: 0,
        max_advance_days: 1,
    }
}

fn daily_hold<'a>(zone: &'a TimeZone, local: &str, fold: FoldPolicy) -> Series<'a> {
    Series {
        dtstart: local.parse().unwrap(),
        zone,
        duration: SignedDuration::from_mins(30),
        rrule: "FREQ=DAILY;COUNT=2",
        policy: DstPolicy {
            gap: GapPolicy::ShiftForward,
            fold,
        },
        exdates: &[],
        overrides: &[],
    }
}

#[test]
fn host_midnight_clips_partial_slots_and_checks_both_buffer_edges() {
    let zone = TimeZone::get("Asia/Kathmandu").unwrap();
    let schedule = [hours(Weekday::Monday, 0, 120)];
    let mut page = page(&zone, &schedule);
    page.buffer_before_minutes = 10;
    page.buffer_after_minutes = 5;

    // Monday starts at 18:15 UTC on Sunday. Trim one second from either end.
    let now = at("2026-01-04T18:00:00Z");
    let query = span("2026-01-05T00:00:01+05:45", "2026-01-05T01:59:59+05:45");
    let preview = |busy: &[Range<Timestamp>], limit| {
        SchedulingEngine::new(now, busy)
            .unwrap()
            .available_slots(&page, query.clone(), &[], limit)
            .unwrap()
    };
    let first = span("2026-01-04T18:45:00Z", "2026-01-04T19:15:00Z");
    let second = span("2026-01-04T19:15:00Z", "2026-01-04T19:45:00Z");
    let expected = [first, second];
    assert_eq!(preview(&[], 4), expected);

    let mut left = span("2026-01-04T18:15:00Z", "2026-01-04T18:35:00Z");
    let mut right = span("2026-01-04T19:50:00Z", "2026-01-04T20:15:00Z");
    assert_eq!(preview(&[right.clone(), left.clone()], 4), expected);
    left.end = at("2026-01-04T18:35:01Z");
    right.start = at("2026-01-04T19:49:59Z");
    assert_eq!(preview(&[left], 1), &expected[1..]);
    assert_eq!(preview(&[right], 4), &expected[..1]);
}

#[test]
fn spring_gap_skips_booking_starts_but_shifts_a_recurring_hold() {
    let zone = TimeZone::get("America/New_York").unwrap();
    let schedule = [hours(Weekday::Sunday, 60, 270)];
    let mut page = page(&zone, &schedule);
    page.min_notice_minutes = 22 * 60 + 30;
    let now = at("2026-03-07T03:00:00-05:00");
    let engine = SchedulingEngine::new(now, &[]).unwrap();
    let query = span("2026-03-08T01:00:00-05:00", "2026-03-08T04:30:00-04:00");

    // Notice opens at 01:30 EST. The elapsed 24-hour horizon ends at 04:00 EDT.
    let before = span("2026-03-08T06:30:00Z", "2026-03-08T07:00:00Z");
    let after = span("2026-03-08T07:00:00Z", "2026-03-08T07:30:00Z");
    let last = span("2026-03-08T07:30:00Z", "2026-03-08T08:00:00Z");
    assert_eq!(
        engine
            .available_slots(&page, query.clone(), &[], 8)
            .unwrap(),
        [before.clone(), after, last.clone()]
    );
    let hold = daily_hold(&zone, "2026-03-07T02:00:00", FoldPolicy::First);
    assert_eq!(
        engine.available_slots(&page, query, &[hold], 8).unwrap(),
        [before, last]
    );
}

#[test]
fn fall_fold_never_substitutes_the_second_occurrence_for_a_busy_first() {
    let zone = TimeZone::get("America/New_York").unwrap();
    let schedule = [hours(Weekday::Sunday, 60, 150)];
    let page = page(&zone, &schedule);
    let query = span("2026-11-01T01:00:00-04:00", "2026-11-01T02:30:00-05:00");
    let engine = SchedulingEngine::new(query.start, &[]).unwrap();
    let preview = |fold| {
        let hold = daily_hold(&zone, "2026-10-31T01:30:00", fold);
        engine
            .available_slots(&page, query.clone(), &[hold], 8)
            .unwrap()
    };
    let first = span("2026-11-01T05:00:00Z", "2026-11-01T05:30:00Z");
    let up_to_fold = span("2026-11-01T05:30:00Z", "2026-11-01T06:00:00Z");
    let after = span("2026-11-01T07:00:00Z", "2026-11-01T07:30:00Z");
    assert_eq!(preview(FoldPolicy::First), [first.clone(), after.clone()]);
    assert_eq!(preview(FoldPolicy::Second), [first, up_to_fold, after]);
}

#[test]
fn half_hour_jump_drops_straddling_slots_without_restarting_the_grid() {
    let zone = TimeZone::get("Australia/Lord_Howe").unwrap();
    let schedule = [hours(Weekday::Sunday, 90, 270)];
    let mut page = page(&zone, &schedule);
    page.duration_minutes = 45;
    let query = span("2026-10-04T01:30:00+10:30", "2026-10-04T04:30:00+11:00");
    let engine = SchedulingEngine::new(query.start, &[]).unwrap();

    // 01:30 straddles the jump, 02:15 is missing, and the grid resumes at 03:00.
    assert_eq!(
        engine.available_slots(&page, query, &[], 4).unwrap(),
        [
            span("2026-10-03T16:00:00Z", "2026-10-03T16:45:00Z"),
            span("2026-10-03T16:45:00Z", "2026-10-03T17:30:00Z"),
        ]
    );
}

#[test]
fn room_admission_rejects_other_tenants_even_with_matching_ids_and_times() {
    let zone = TimeZone::get("America/New_York").unwrap();
    let schedule = [hours(Weekday::Sunday, 60, 90)];
    let page = page(&zone, &schedule);
    let query = span("2026-11-01T01:00:00-04:00", "2026-11-01T02:00:00-05:00");
    let now = query.start;
    let slots = SchedulingEngine::new(now, &[])
        .unwrap()
        .available_slots(&page, query, &[], 4)
        .unwrap();
    assert_eq!(
        slots,
        [span("2026-11-01T05:00:00Z", "2026-11-01T05:30:00Z")]
    );

    let actor = Actor {
        tenant_id: 1,
        actor_id: 7,
    };
    let room = Resource {
        tenant_id: 1,
        resource_id: 42,
        kind: ResourceKind::Room,
    };
    let policy = Policy {
        resource: room,
        horizon_days: page.max_advance_days,
        max_duration_minutes: u32::from(page.duration_minutes),
        buffer_minutes: 0,
    };
    let booking = Reservation {
        resource: room,
        window: TimeWindow {
            start: slots[0].start.as_second(),
            end: slots[0].end.as_second(),
        },
    };
    let check = |organizer, proposal, resource, reservations: &[Reservation]| {
        let snapshot = Snapshot {
            resource,
            coverage: booking.window,
            reservations,
        };
        evaluate(
            organizer,
            &policy,
            proposal,
            &snapshot,
            None,
            now.as_second(),
        )
    };
    let outsider = Actor {
        tenant_id: 2,
        ..actor
    };
    let other_room = Resource {
        tenant_id: 2,
        ..room
    };
    let foreign = Reservation {
        resource: other_room,
        ..booking
    };
    assert_eq!(check(actor, booking, room, &[]), Ok(Admission::InPolicy));
    assert_eq!(check(actor, booking, room, &[booking]), Err(Error::Overlap));
    let denied = Err(Error::InvalidScope);
    assert_eq!(check(outsider, booking, room, &[]), denied);
    assert_eq!(check(actor, foreign, room, &[]), denied);
    assert_eq!(check(actor, booking, other_room, &[]), denied);
    assert_eq!(check(actor, booking, room, &[booking, foreign]), denied);
}
