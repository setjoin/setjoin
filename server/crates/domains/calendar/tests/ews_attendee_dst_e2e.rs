//! Follow a decoded EWS exception through iMIP rendering, import and RSVP decisions.

use serde_json::json;
use setjoin_calendar::{
    ical_uid_dedup::{
        plan_import, Component, ComponentKey, Decision as Import, ImportError, Incoming,
        RecurrenceId,
    },
    imip::Imip,
    rsvp_authority_guard::{
        process_reply, Attendee, Decision, Invitation, PartStat, Reply, ReplyAttendee, ReplyError,
        Response,
    },
};
use setjoin_calendar_format::{
    ews_recurrence_canon::{from_ews, EwsSeries, ModifiedOccurrence},
    parse_itip, Event,
};
use setjoin_http_wire::input::time::rfc3339;

const UID: &str = "Daily-Review@example.test";
const OWNER: &str = "organizer@example.test";
const ALICE: &str = "alice@example.test";
const BOB: &str = "bob@example.test";
const CAROL: &str = "carol@example.test";
const CALENDAR: i64 = 17;
const ZONE: &str = "America/New_York";

// Move Sunday's 09:00 meeting back to Saturday at 16:00, across the clock change.
fn daily(first: &str, original: &str, start: &str, end: &str) -> EwsSeries {
    EwsSeries {
        uid: UID.into(),
        start: first.into(),
        end: None,
        all_day: false,
        recurrence_zone: Some(ZONE.into()),
        rrule: "FREQ=DAILY;COUNT=3".into(),
        exdates: vec![],
        modified_occurrences: vec![ModifiedOccurrence {
            original_start: original.into(),
            start: start.into(),
            end: Some(end.into()),
        }],
    }
}

fn spring() -> EwsSeries {
    daily(
        "2026-03-07T09:00:00-05:00",
        "2026-03-08T09:00:00-04:00",
        "2026-03-07T16:00:00-05:00",
        "2026-03-07T16:30:00-05:00",
    )
}

fn autumn() -> EwsSeries {
    daily(
        "2026-10-31T09:00:00-04:00",
        "2026-11-01T09:00:00-05:00",
        "2026-10-31T16:00:00-04:00",
        "2026-10-31T16:30:00-04:00",
    )
}

fn notice(series: &EwsSeries, method: &str, sequence: i32, guests: &[&str]) -> Event {
    // EWS canonicalization owns timing only. The organizer supplies the current roster.
    let canonical = from_ews(series, 3).unwrap();
    let change = &canonical.ews.modified_occurrences[0];
    let payload = json!({
        "method": method,
        "status": if method == "CANCEL" { "cancelled" } else { "confirmed" },
        "sequence": sequence,
        "uid": canonical.ews.uid,
        "timezone": canonical.ews.recurrence_zone,
        "start": change.start,
        "end": change.end,
        "recurrenceId": change.original_start,
        "organizerEmail": OWNER,
        "attendees": guests.iter().map(|email| json!({
            "email": email, "role": "required", "expectReply": true
        })).collect::<Vec<_>>(),
    });
    let mail = Imip::invite(&payload.to_string()).unwrap();
    assert_eq!(mail.from, OWNER);
    assert!(mail
        .recipients
        .iter()
        .map(String::as_str)
        .eq(guests.iter().copied()));
    let mime = mailparse::parse_mail(mail.mime.as_bytes()).unwrap();
    let part = mime
        .subparts
        .iter()
        .find(|p| p.ctype.mimetype == "text/calendar")
        .unwrap();
    let body = part.get_body().unwrap();
    let (decoded, event) = parse_itip(&body).unwrap();
    assert_eq!(decoded, method);
    assert_eq!(event.uid, UID);
    assert_eq!(event.sequence, sequence);
    assert_eq!(event.timezone, ZONE);
    assert_eq!(event.migration["organizer_email"], OWNER);
    assert_eq!(event.attendees.len(), guests.len());
    for (row, &guest) in event.attendees.iter().zip(guests) {
        assert_eq!(row["email"], guest);
        assert_eq!(row["role"], "required");
        assert_eq!(row["expectReply"], true);
    }
    event
}

fn roster(event: &Event) -> Vec<Attendee<'_>> {
    event
        .attendees
        .iter()
        .map(|row| Attendee {
            mailbox: row["email"].as_str().unwrap(),
            delegated_from: None,
            last_reply: None,
        })
        .collect()
}

fn invitation<'a>(event: &'a Event, attendees: &'a [Attendee<'a>]) -> Invitation<'a> {
    Invitation {
        key: ComponentKey {
            calendar_id: CALENDAR,
            uid: &event.uid,
            recurrence_id: Some(RecurrenceId::DateTime(event.recurrence_id.unwrap())),
        },
        organizer: event.migration["organizer_email"].as_str().unwrap(),
        sequence: event.sequence,
        // Use fixed organizer revision times independently of MIME generation time.
        dtstamp: 80 + i64::from(event.sequence) * 10,
        series_cancelled: false,
        instance_cancelled: event.status == "cancelled",
        attendees,
    }
}

fn accept(key: ComponentKey<'_>, sequence: i32) -> Reply<'_> {
    Reply {
        key,
        organizer: OWNER,
        from: ALICE,
        sequence,
        dtstamp: 120,
        attendees: &[ReplyAttendee {
            mailbox: ALICE,
            sent_by: None,
            delegated_from: None,
            partstat: PartStat::Accepted,
        }],
    }
}

#[test]
fn replies_follow_original_start_across_both_dst_transitions() {
    for (series, original, moved) in [
        (spring(), "2026-03-08T13:00:00Z", "2026-03-07T21:00:00Z"),
        (autumn(), "2026-11-01T14:00:00Z", "2026-10-31T20:00:00Z"),
    ] {
        let event = notice(&series, "REQUEST", 2, &[ALICE, BOB]);
        let rows = roster(&event);
        let invite = invitation(&event, &rows);
        let key = ComponentKey {
            calendar_id: CALENDAR,
            uid: UID,
            recurrence_id: Some(RecurrenceId::DateTime(
                rfc3339(original).unwrap().as_second(),
            )),
        };
        assert_eq!(event.start, Some(rfc3339(moved).unwrap().as_second()));
        assert_eq!(invite.key, key);
        let reply = accept(key, 2);
        assert_eq!(
            process_reply(&invite, Some(ALICE), &reply, 150),
            Ok(Decision::Update {
                key,
                attendee: ALICE,
                response: Response {
                    sequence: 2,
                    dtstamp: 120,
                    partstat: PartStat::Accepted
                },
            })
        );
        for recurrence_id in [None, event.start.map(RecurrenceId::DateTime)] {
            let wrong = accept(
                ComponentKey {
                    recurrence_id,
                    ..key
                },
                2,
            );
            assert_eq!(
                process_reply(&invite, Some(ALICE), &wrong, 150),
                Err(ReplyError::KeyMismatch)
            );
        }
    }
}

#[test]
fn revised_roster_rechecks_membership_and_keeps_replay_state_per_attendee() {
    let series = spring();
    let first = notice(&series, "REQUEST", 2, &[ALICE, BOB]);
    let revised = notice(&series, "REQUEST", 3, &[BOB, CAROL]);
    let old_rows = roster(&first);
    let old = invitation(&first, &old_rows);
    let mut rows = roster(&revised);
    let current = invitation(&revised, &rows);
    assert_eq!(old.key, current.key);
    let alice = accept(old.key, 2);
    assert_eq!(
        process_reply(&current, Some(ALICE), &alice, 150),
        Err(ReplyError::NotInvited)
    );
    let bob = Reply {
        from: BOB,
        attendees: &[ReplyAttendee {
            mailbox: BOB,
            ..alice.attendees[0]
        }],
        ..alice
    };
    assert_eq!(
        process_reply(&current, Some(BOB), &bob, 150),
        Ok(Decision::Stale)
    );
    let bob = Reply { sequence: 3, ..bob };
    let accepted = Response {
        sequence: 3,
        dtstamp: 120,
        partstat: PartStat::Accepted,
    };
    assert_eq!(
        process_reply(&current, Some(BOB), &bob, 150),
        Ok(Decision::Update {
            key: old.key,
            attendee: BOB,
            response: accepted
        })
    );

    rows[0].last_reply = Some(accepted);
    let current = invitation(&revised, &rows);
    assert_eq!(
        process_reply(&current, Some(BOB), &bob, 150),
        Ok(Decision::Duplicate)
    );
    // The same timestamp is still a first response for the newly added attendee.
    let carol = Reply {
        from: CAROL,
        attendees: &[ReplyAttendee {
            mailbox: CAROL,
            ..bob.attendees[0]
        }],
        ..bob
    };
    assert_eq!(
        process_reply(&current, Some(CAROL), &carol, 150),
        Ok(Decision::Update {
            key: old.key,
            attendee: CAROL,
            response: accepted
        })
    );
    let decline = Reply {
        attendees: &[ReplyAttendee {
            partstat: PartStat::Declined,
            ..bob.attendees[0]
        }],
        ..bob
    };
    assert_eq!(
        process_reply(&current, Some(BOB), &decline, 150),
        Err(ReplyError::ConflictingReply)
    );
    let newer = Reply {
        dtstamp: 121,
        ..decline
    };
    assert_eq!(
        process_reply(&current, Some(BOB), &newer, 150),
        Ok(Decision::Update {
            key: old.key,
            attendee: BOB,
            response: Response {
                dtstamp: 121,
                partstat: PartStat::Declined,
                ..accepted
            },
        })
    );
}

#[test]
fn attendee_cannot_speak_for_a_peer_or_advance_the_organizer_revision() {
    let event = notice(&autumn(), "REQUEST", 2, &[ALICE, BOB]);
    let rows = roster(&event);
    let invite = invitation(&event, &rows);
    let reply = accept(invite.key, 2);
    assert_eq!(
        process_reply(&invite, Some(BOB), &reply, 150),
        Err(ReplyError::SenderMismatch)
    );
    let check = |message: Reply<'_>| process_reply(&invite, Some(ALICE), &message, 150);
    assert_eq!(
        check(Reply {
            organizer: ALICE,
            ..reply
        }),
        Err(ReplyError::OrganizerMismatch)
    );
    assert_eq!(
        check(Reply {
            sequence: 3,
            ..reply
        }),
        Err(ReplyError::FutureSequence)
    );
    let owner = Reply {
        from: OWNER,
        attendees: &[ReplyAttendee {
            mailbox: OWNER,
            ..reply.attendees[0]
        }],
        ..reply
    };
    assert_eq!(
        process_reply(&invite, Some(OWNER), &owner, 150),
        Err(ReplyError::OrganizerAsAttendee)
    );
}

#[test]
fn only_the_organizer_can_cancel_and_a_late_request_cannot_restore_the_instance() {
    let series = autumn();
    let request = notice(&series, "REQUEST", 2, &[ALICE]);
    let cancel = notice(&series, "CANCEL", 3, &[ALICE]);
    let rows = roster(&request);
    let active = invitation(&request, &rows);
    let cancelled = invitation(&cancel, &rows);
    assert_eq!(cancelled.key, active.key);
    assert!(cancelled.instance_cancelled);
    let stored = Component {
        key: active.key,
        organizer: active.organizer,
        sequence: active.sequence,
        dtstamp: active.dtstamp,
        content_digest: [2; 32],
    };
    let deletion = Component {
        key: cancelled.key,
        organizer: cancelled.organizer,
        sequence: cancelled.sequence,
        dtstamp: cancelled.dtstamp,
        content_digest: [3; 32],
    };
    for organizer in [OWNER, ALICE] {
        let forged = Incoming {
            component: Component {
                organizer,
                ..deletion
            },
            verified_organizer: ALICE,
        };
        assert_eq!(
            plan_import(CALENDAR, &[stored], &[forged]),
            Err(ImportError::OrganizerMismatch)
        );
    }
    let authorized = Incoming {
        component: deletion,
        verified_organizer: OWNER,
    };
    let plan = plan_import(CALENDAR, &[stored], &[authorized]).unwrap();
    assert_eq!(plan[&active.key], Import::Update { incoming_index: 0 });
    let late = Incoming {
        component: stored,
        verified_organizer: OWNER,
    };
    let replay = plan_import(CALENDAR, &[deletion], &[late]).unwrap();
    assert_eq!(replay[&active.key], Import::Stale);

    let reply = accept(active.key, 2);
    let master_cancelled = Invitation {
        series_cancelled: true,
        ..active
    };
    for inactive in [cancelled, master_cancelled] {
        assert_eq!(
            process_reply(&inactive, Some(ALICE), &reply, 150),
            Err(ReplyError::Cancelled)
        );
    }
}
