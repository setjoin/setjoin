//! Pure iTIP decisions for a resource mailbox. The caller authenticates the
//! organizer, resolves canonical addresses and expands timed REQUESTs with
//! complete free/busy evidence (excluding the booking being replaced).
//! Persist the revision and decision together before dispatching any mail.
//! This module neither reserves resources nor sends messages.
#![forbid(unsafe_code)]

use crate::delegate_acl::{CalendarItem, DelegateAcl, MeetingDelivery};
use crate::ical_wire::{escape_text, fold, MailAttendee};
use crate::org_freebusy::TimeWindow;
use crate::room_policy::{
    evaluate_booking, BookingDecision, BookingError, BookingRequest, CalendarProcessing,
    DeclineReason, Occurrence, Organizer,
};
use jiff::Timestamp;

// UTC Unix seconds for calendar years 0001 through 9999.
const VALID_SECONDS: std::ops::RangeInclusive<i64> = -62_135_596_800..=253_402_300_799;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceKind {
    Room,
    Equipment,
}

pub struct ResourcePolicy<'a> {
    pub kind: ResourceKind,
    pub processing: &'a CalendarProcessing,
    pub minimum_lead_minutes: u32,
    /// Resource-local work periods expanded to half-open UTC Unix seconds,
    /// including DST and holidays. None allows all hours. An empty list closes all.
    pub working_hours: Option<&'a [TimeWindow]>,
    pub delegates: Option<&'a DelegateAcl>,
}

/// Trusted scheduling identity. UID is case sensitive. An occurrence update
/// is scoped to its original RECURRENCE-ID, even when DTSTART moves.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BookingKey<'a> {
    pub resource_email: &'a str,
    pub organizer_email: &'a str,
    pub organizer: Organizer,
    pub uid: &'a str,
    pub recurrence_id: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Revision<'a> {
    pub key: BookingKey<'a>,
    pub sequence: i32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Method<'a> {
    Request {
        /// For a series, starts identify the original recurrence instances.
        /// Submit moved instances separately as Single with RECURRENCE-ID.
        booking: BookingRequest<'a>,
        private: bool,
    },
    Cancel,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decline {
    Policy(DeclineReason),
    InsufficientLeadTime,
    OutsideWorkingHours,
    NoEligibleDelegate,
}

/// Excluded indices identify busy occurrences that must remain unbooked,
/// including after approval. Delegate IDs are internal routing data only.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Decision {
    Accepted {
        excluded: Vec<usize>,
    },
    Declined(Decline),
    Tentative {
        excluded: Vec<usize>,
        delegates: Vec<i64>,
    },
    Cancelled,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Transition<'a> {
    pub revision: Revision<'a>,
    pub decision: Decision,
    /// METHOD:REPLY for a REQUEST. A CANCEL releases the reservation silently.
    pub reply: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidMessage,
    MismatchedKey,
    Booking(BookingError),
}

/// Pass `now` in Unix seconds and the last committed revision for this key,
/// including declines and cancellations. For a detached instance, supply the
/// master cancellation instead if it is newer than the instance revision.
/// Equal and older sequences return `Ok(None)` without routing.
/// A newer CANCEL is recorded even if it arrives before the first REQUEST.
pub fn process_itip<'a>(
    policy: &ResourcePolicy<'_>,
    previous: Option<Revision<'_>>,
    revision: Revision<'a>,
    method: Method<'_>,
    now: i64,
) -> Result<Option<Transition<'a>>, Error> {
    let key = revision.key;
    if revision.sequence < 0 || key.uid.trim().is_empty() || key.uid.chars().any(char::is_control) {
        return Err(Error::InvalidMessage);
    }
    // A silent CANCEL must validate the same original slot as a REQUEST.
    if let Some(id) = key.recurrence_id {
        calendar_instant(id)?;
    }
    if let Some(last) = previous {
        let master = BookingKey {
            recurrence_id: None,
            ..key
        };
        if last.key != key && last.key != master {
            return Err(Error::MismatchedKey);
        }
        if revision.sequence <= last.sequence {
            return Ok(None);
        }
    }

    let (decision, slots) = match method {
        Method::Cancel => (Decision::Cancelled, &[][..]),
        Method::Request { booking, private } => {
            let booking = match (key.recurrence_id, booking) {
                (Some(_), BookingRequest::Recurring(_)) => return Err(Error::InvalidMessage),
                (Some(_), BookingRequest::Single(slot)) => {
                    BookingRequest::Recurring(std::slice::from_ref(slot))
                }
                (None, booking) => booking,
            };
            let decision = decide(policy, key.organizer, booking, private, now)?;
            (decision, occurrences(booking))
        }
    };
    let reply = render_reply(revision, policy.kind, &decision, slots, now)?;
    Ok(Some(Transition {
        revision,
        decision,
        reply,
    }))
}

fn occurrences(booking: BookingRequest<'_>) -> &[Occurrence] {
    match booking {
        BookingRequest::Single(slot) => std::slice::from_ref(slot),
        BookingRequest::Recurring(series) => series,
    }
}

fn decide(
    policy: &ResourcePolicy<'_>,
    organizer: Organizer,
    booking: BookingRequest<'_>,
    private: bool,
    now: i64,
) -> Result<Decision, Error> {
    let result =
        evaluate_booking(policy.processing, organizer, now, booking).map_err(Error::Booking)?;
    let (excluded, needs_approval) = match result {
        BookingDecision::Decline(reason) => return Ok(Decision::Declined(Decline::Policy(reason))),
        BookingDecision::Accept { excluded } => (excluded, false),
        BookingDecision::RequestApproval { excluded } => (excluded, true),
    };
    let slots = occurrences(booking);
    let earliest = now
        .checked_add(i64::from(policy.minimum_lead_minutes) * 60)
        .ok_or(Error::Booking(BookingError::TimeOverflow))?;
    if slots.iter().any(|slot| slot.start < earliest) {
        return Ok(Decision::Declined(Decline::InsufficientLeadTime));
    }
    if let Some(hours) = policy.working_hours {
        if !within_hours(slots, hours)? {
            return Ok(Decision::Declined(Decline::OutsideWorkingHours));
        }
    }
    if !needs_approval {
        return Ok(Decision::Accepted { excluded });
    }
    let (Some(acl), Organizer::Internal(actor)) = (policy.delegates, organizer) else {
        return Ok(Decision::Declined(Decline::NoEligibleDelegate));
    };
    let item = CalendarItem {
        created_by: actor.get(),
        is_private: private,
        subject: "",
        body: "",
        location: "",
    };
    let route = acl.route_meeting_request(MeetingDelivery::DelegatesOnly, item, now);
    if route.delegates.is_empty() {
        return Ok(Decision::Declined(Decline::NoEligibleDelegate));
    }
    Ok(Decision::Tentative {
        excluded,
        delegates: route.delegates,
    })
}

// The booking policy has already checked chronological, non-overlapping slots.
// Walk the union of work periods, allowing adjacent shifts but no uncovered gap.
fn within_hours(slots: &[Occurrence], hours: &[TimeWindow]) -> Result<bool, Error> {
    if hours.iter().any(|h| h.start >= h.end) {
        return Err(Error::Booking(BookingError::InvalidPolicy));
    }
    let mut periods = hours.to_vec();
    periods.sort_unstable_by_key(|h| h.start);
    let mut periods = periods.into_iter().peekable();
    let mut covered_until = i64::MIN;
    for slot in slots {
        covered_until = covered_until.max(slot.start);
        while covered_until < slot.end {
            let Some(period) = periods.next_if(|h| h.start <= covered_until) else {
                return Ok(false);
            };
            covered_until = covered_until.max(period.end);
        }
    }
    Ok(true)
}

fn address_line(property: &str, email: &str, status: &str) -> Result<String, Error> {
    MailAttendee {
        email,
        name: "",
        role: "",
        status,
        rsvp: false,
        delegated_from: "",
    }
    .line(property)
    .ok_or(Error::InvalidMessage)
}

fn calendar_instant(seconds: i64) -> Result<Timestamp, Error> {
    if !VALID_SECONDS.contains(&seconds) {
        return Err(Error::InvalidMessage);
    }
    Timestamp::from_second(seconds).map_err(|_| Error::InvalidMessage)
}

fn utc(seconds: i64) -> Result<String, Error> {
    let stamp = calendar_instant(seconds)?;
    jiff::fmt::strtime::format("%Y%m%dT%H%M%SZ", stamp).map_err(|_| Error::InvalidMessage)
}

fn render_reply(
    revision: Revision<'_>,
    kind: ResourceKind,
    decision: &Decision,
    slots: &[Occurrence],
    now: i64,
) -> Result<Option<String>, Error> {
    let organizer = address_line("ORGANIZER", revision.key.organizer_email, "")?;
    let (status, excluded): (_, &[usize]) = match decision {
        Decision::Accepted { excluded } => ("accepted", excluded),
        Decision::Tentative { excluded, .. } => ("tentative", excluded),
        Decision::Declined(_) => ("declined", &[]),
        Decision::Cancelled => {
            address_line("ATTENDEE", revision.key.resource_email, "")?;
            return Ok(None);
        }
    };
    let attendee = match kind {
        ResourceKind::Room => "ATTENDEE;CUTYPE=ROOM",
        ResourceKind::Equipment => "ATTENDEE;CUTYPE=RESOURCE",
    };
    let event = format!(
        "BEGIN:VEVENT\r\nDTSTAMP:{}\r\nSEQUENCE:{}\r\n{}\r\n{}\r\n",
        utc(now)?,
        revision.sequence,
        fold(&format!("UID:{}", escape_text(revision.key.uid))),
        fold(&organizer),
    );
    let mut reply = String::from(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Setjoin//Calendar//EN\r\nMETHOD:REPLY\r\n",
    );
    let mut append = |id: Option<i64>, status: &str| -> Result<(), Error> {
        reply.push_str(&event);
        if let Some(id) = id {
            reply.push_str(&format!("RECURRENCE-ID:{}\r\n", utc(id)?));
        }
        let line = address_line(attendee, revision.key.resource_email, status)?;
        reply.push_str(&fold(&line));
        reply.push_str("\r\nEND:VEVENT\r\n");
        Ok(())
    };
    append(revision.key.recurrence_id, status)?;
    for &index in excluded {
        let slot = slots.get(index).ok_or(Error::InvalidMessage)?;
        append(Some(slot.start), "declined")?;
    }
    reply.push_str("END:VCALENDAR\r\n");
    Ok(Some(reply))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegate_acl::{Delegate, DelegateRole};
    use crate::room_policy::BookingMode;
    use setjoin_contracts::ids::ActorId;
    use BookingRequest::{Recurring, Single};
    use Decision::{Accepted, Declined, Tentative};

    const FREE: Occurrence = Occurrence {
        start: 3600,
        end: 7200,
        conflicts: false,
    };
    const BUSY: Occurrence = Occurrence {
        conflicts: true,
        ..FREE
    };
    const ACCEPT: Decision = Accepted {
        excluded: Vec::new(),
    };

    fn processing() -> CalendarProcessing {
        CalendarProcessing {
            mode: BookingMode::AutoAccept,
            booking_window_days: 1,
            max_duration_minutes: 60,
            allow_recurring: true,
            conflict_percentage_allowed: 50,
            allow_conflicts: false,
            book_in_policy_users: [1].into(),
            request_in_policy_users: [2].into(),
        }
    }

    fn policy(processing: &CalendarProcessing) -> ResourcePolicy<'_> {
        ResourcePolicy {
            kind: ResourceKind::Room,
            processing,
            minimum_lead_minutes: 60,
            working_hours: None,
            delegates: None,
        }
    }

    fn revision(sequence: i32) -> Revision<'static> {
        Revision {
            key: BookingKey {
                resource_email: "a@example.org",
                organizer_email: "b@example.org",
                organizer: Organizer::Internal(ActorId::new(1).unwrap()),
                uid: "a,b;c",
                recurrence_id: None,
            },
            sequence,
        }
    }

    fn request(booking: BookingRequest<'_>) -> Method<'_> {
        Method::Request {
            booking,
            private: false,
        }
    }

    fn book(p: &ResourcePolicy<'_>, booking: BookingRequest<'_>) -> Transition<'static> {
        process_itip(p, None, revision(0), request(booking), 0)
            .unwrap()
            .unwrap()
    }

    #[test]
    fn deterministic_reply_binds_resource_uid_organizer_and_sequence() {
        let config = processing();
        let mut p = policy(&config);
        let accepted = book(&p, Single(&FREE));
        assert_eq!(accepted, book(&p, Single(&FREE)));
        assert_eq!(accepted.decision, ACCEPT);
        assert_eq!(
            accepted.reply.unwrap(),
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Setjoin//Calendar//EN\r\n\
             METHOD:REPLY\r\nBEGIN:VEVENT\r\nDTSTAMP:19700101T000000Z\r\nSEQUENCE:0\r\n\
             UID:a\\,b\\;c\r\nORGANIZER:mailto:b@example.org\r\n\
             ATTENDEE;CUTYPE=ROOM;PARTSTAT=ACCEPTED:mailto:a@example.org\r\n\
             END:VEVENT\r\nEND:VCALENDAR\r\n"
        );
        p.kind = ResourceKind::Equipment;
        let declined = book(&p, Single(&BUSY));
        assert_eq!(
            declined.decision,
            Declined(Decline::Policy(DeclineReason::Conflict))
        );
        assert!(declined
            .reply
            .unwrap()
            .contains("CUTYPE=RESOURCE;PARTSTAT=DECLINED:mailto:a@example.org"));
    }

    #[test]
    fn lead_horizon_and_duration_are_inclusive_to_the_second() {
        let config = processing();
        let p = policy(&config);
        let at = |start| Occurrence {
            start,
            end: start + 3600,
            conflicts: false,
        };
        assert_eq!(book(&p, Recurring(&[FREE, at(86400)])).decision, ACCEPT);
        assert_eq!(
            book(&p, Single(&at(3599))).decision,
            Declined(Decline::InsufficientLeadTime)
        );
        assert_eq!(
            book(&p, Recurring(&[FREE, at(86401)])).decision,
            Declined(Decline::Policy(DeclineReason::OutsideBookingWindow))
        );
        let long = Occurrence { end: 7201, ..FREE };
        assert_eq!(
            book(&p, Single(&long)).decision,
            Declined(Decline::Policy(DeclineReason::TooLong))
        );
    }

    #[test]
    fn work_periods_may_touch_but_must_cover_every_second_of_every_date() {
        let config = processing();
        let mut p = policy(&config);
        let next = Occurrence {
            start: 8000,
            end: 9000,
            ..FREE
        };
        let series = [FREE, next];
        let early = TimeWindow {
            start: 3600,
            end: 5000,
        };
        let late = TimeWindow {
            start: 5000,
            end: 7200,
        };
        let last = TimeWindow {
            start: 8000,
            end: 9000,
        };
        let open = [last, late, early];
        p.working_hours = Some(&open);
        assert_eq!(book(&p, Recurring(&series)).decision, ACCEPT);
        let gap = [
            early,
            TimeWindow {
                start: 5001,
                ..late
            },
            last,
        ];
        let short = [early, late, TimeWindow { end: 8999, ..last }];
        for hours in [&gap[..], &short, &[]] {
            p.working_hours = Some(hours);
            assert_eq!(
                book(&p, Recurring(&series)).decision,
                Declined(Decline::OutsideWorkingHours)
            );
        }
    }

    #[test]
    fn partial_series_declines_busy_instances_without_rounding_the_threshold() {
        let next = Occurrence {
            start: 7200,
            end: 8000,
            ..FREE
        };
        let third = Occurrence {
            start: 8000,
            end: 9000,
            ..FREE
        };
        let mut config = processing();
        let result = book(&policy(&config), Recurring(&[BUSY, next]));
        assert_eq!(result.decision, Accepted { excluded: vec![0] });
        let reply = result.reply.unwrap();
        assert_eq!(reply.matches("BEGIN:VEVENT").count(), 2);
        assert!(reply.contains("PARTSTAT=ACCEPTED"));
        assert!(reply
            .contains("RECURRENCE-ID:19700101T010000Z\r\nATTENDEE;CUTYPE=ROOM;PARTSTAT=DECLINED"));
        config.conflict_percentage_allowed = 33;
        let over = book(&policy(&config), Recurring(&[BUSY, next, third]));
        assert_eq!(
            over.decision,
            Declined(Decline::Policy(DeclineReason::Conflict))
        );
        assert!(!over.reply.unwrap().contains("RECURRENCE-ID"));
    }

    #[test]
    fn approval_routes_only_to_eligible_editors_after_policy_checks() {
        let editor = Delegate {
            actor_id: 9,
            role: DelegateRole::Editor,
            can_view_private_items: true,
            receive_copies_of_meeting_messages: true,
            revoked_at: None,
        };
        let acl = DelegateAcl::new(
            10,
            [
                editor,
                Delegate {
                    actor_id: 4,
                    ..editor
                },
                Delegate {
                    actor_id: 5,
                    revoked_at: Some(0),
                    ..editor
                },
                Delegate {
                    actor_id: 6,
                    can_view_private_items: false,
                    ..editor
                },
                Delegate {
                    actor_id: 7,
                    role: DelegateRole::Reviewer,
                    ..editor
                },
            ],
        )
        .unwrap();
        let config = processing();
        let mut p = policy(&config);
        let mut rev = revision(3);
        rev.key.organizer = Organizer::Internal(ActorId::new(2).unwrap());
        let slots = [
            BUSY,
            Occurrence {
                start: 7200,
                end: 8000,
                ..FREE
            },
        ];
        let method = Method::Request {
            booking: Recurring(&slots),
            private: true,
        };
        let apply = |p: &ResourcePolicy<'_>, method| {
            process_itip(p, None, rev, method, 0).unwrap().unwrap()
        };
        assert_eq!(
            apply(&p, method).decision,
            Declined(Decline::NoEligibleDelegate)
        );
        p.delegates = Some(&acl);
        let result = apply(&p, method);
        assert_eq!(
            result.decision,
            Tentative {
                excluded: vec![0],
                delegates: vec![4, 9]
            }
        );
        assert!(result.reply.unwrap().contains("PARTSTAT=TENTATIVE"));
        assert_eq!(
            apply(&p, request(Single(&BUSY))).decision,
            Declined(Decline::Policy(DeclineReason::Conflict))
        );
        assert_eq!(book(&p, Single(&FREE)).decision, ACCEPT);
    }

    #[test]
    fn manual_approval_is_routed_once_and_cancellation_survives_revocation() {
        let config = CalendarProcessing {
            mode: BookingMode::Manual,
            ..processing()
        };
        let delegate = Delegate {
            actor_id: 8,
            role: DelegateRole::Editor,
            can_view_private_items: false,
            receive_copies_of_meeting_messages: true,
            revoked_at: Some(1),
        };
        let acl = DelegateAcl::new(10, [delegate]).unwrap();
        let p = ResourcePolicy {
            delegates: Some(&acl),
            ..policy(&config)
        };
        let pending = book(&p, Single(&FREE));
        assert_eq!(
            pending.decision,
            Tentative {
                excluded: vec![],
                delegates: vec![8]
            }
        );
        let previous = Some(pending.revision);
        let method = request(Single(&FREE));
        for now in [0, 1] {
            assert_eq!(
                process_itip(&p, previous, revision(0), method, now),
                Ok(None)
            );
        }
        let cancel = process_itip(&p, previous, revision(1), Method::Cancel, 1)
            .unwrap()
            .unwrap();
        assert_eq!(cancel.decision, Decision::Cancelled);
        assert_eq!(cancel.reply, None);
    }

    #[test]
    fn only_newer_sequences_can_replace_a_decision_or_cancellation() {
        let config = processing();
        let p = policy(&config);
        let first = book(&p, Single(&FREE));
        let update = process_itip(
            &p,
            Some(first.revision),
            revision(1),
            request(Single(&BUSY)),
            0,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            update.decision,
            Declined(Decline::Policy(DeclineReason::Conflict))
        );
        let cancelled = process_itip(&p, Some(update.revision), revision(2), Method::Cancel, 0)
            .unwrap()
            .unwrap();
        assert_eq!(cancelled.decision, Decision::Cancelled);
        assert_eq!(cancelled.reply, None);
        assert_eq!(
            process_itip(&p, None, revision(2), Method::Cancel, 0).unwrap(),
            Some(cancelled)
        );
        for seq in 0..=2 {
            for method in [request(Single(&FREE)), Method::Cancel] {
                assert_eq!(
                    process_itip(&p, Some(revision(2)), revision(seq), method, 0),
                    Ok(None)
                );
            }
        }
        let renewed = process_itip(
            &p,
            Some(revision(2)),
            revision(3),
            request(Single(&FREE)),
            0,
        )
        .unwrap()
        .unwrap();
        assert_eq!(renewed.decision, ACCEPT);
        assert!(renewed.reply.unwrap().contains("SEQUENCE:3\r\n"));
    }

    #[test]
    fn cancellation_cannot_cross_resource_organizer_uid_or_instance() {
        let config = processing();
        let p = policy(&config);
        let key = BookingKey {
            recurrence_id: Some(3600),
            ..revision(1).key
        };
        let last = Revision { key, sequence: 1 };
        for other in [
            BookingKey {
                uid: "A,b;c",
                ..key
            },
            BookingKey {
                organizer: Organizer::External,
                ..key
            },
            BookingKey {
                organizer_email: "c@example.org",
                ..key
            },
            BookingKey {
                resource_email: "d@example.org",
                ..key
            },
            BookingKey {
                recurrence_id: Some(7200),
                ..key
            },
            BookingKey {
                recurrence_id: None,
                ..key
            },
        ] {
            let next = Revision {
                key: other,
                sequence: 2,
            };
            assert_eq!(
                process_itip(&p, Some(last), next, Method::Cancel, 0),
                Err(Error::MismatchedKey)
            );
        }
        let moved = Occurrence {
            start: 5400,
            ..FREE
        };
        let method = request(Single(&moved));
        assert_eq!(
            process_itip(&p, Some(revision(2)), last, method, 0),
            Ok(None)
        );
        let result = process_itip(&p, None, last, method, 0).unwrap().unwrap();
        assert!(result
            .reply
            .unwrap()
            .contains("RECURRENCE-ID:19700101T010000Z\r\n"));
    }

    #[test]
    fn maximum_sequence_is_echoed_once_without_incrementing() {
        let config = processing();
        let p = policy(&config);
        let rev = revision(i32::MAX);
        let method = request(Single(&FREE));
        let result = process_itip(&p, Some(revision(i32::MAX - 1)), rev, method, 0)
            .unwrap()
            .unwrap();
        assert_eq!(result.decision, ACCEPT);
        assert!(result.reply.unwrap().contains("SEQUENCE:2147483647\r\n"));
        assert_eq!(
            process_itip(&p, Some(result.revision), rev, method, 0),
            Ok(None)
        );
    }

    #[test]
    fn detached_cancellations_and_replies_require_calendar_instants() {
        let config = processing();
        let p = policy(&config);
        let mut rev = revision(1);
        for id in [
            i64::MIN,
            -62_135_596_801,
            Timestamp::MAX.as_second() + 1,
            253_402_300_800,
            i64::MAX,
        ] {
            rev.key.recurrence_id = Some(id);
            for method in [Method::Cancel, request(Single(&FREE))] {
                assert_eq!(
                    process_itip(&p, None, rev, method, 0),
                    Err(Error::InvalidMessage)
                );
            }
        }
        rev.key.recurrence_id = Some(-1);
        let cancelled = process_itip(&p, None, rev, Method::Cancel, 0)
            .unwrap()
            .unwrap();
        assert_eq!(cancelled.decision, Decision::Cancelled);
        assert_eq!(cancelled.reply, None);
        assert_eq!(
            process_itip(&p, Some(cancelled.revision), rev, request(Single(&FREE)), 0),
            Ok(None)
        );
    }

    #[test]
    fn malformed_inputs_produce_no_transition() {
        let config = processing();
        let p = policy(&config);
        let key = revision(0).key;
        for invalid in [
            BookingKey {
                uid: "a\r\nATTENDEE:x",
                ..key
            },
            BookingKey {
                resource_email: "a@example.org\n",
                ..key
            },
            BookingKey {
                organizer_email: "",
                ..key
            },
            BookingKey {
                organizer_email: "two@@example.test",
                ..key
            },
            BookingKey {
                resource_email: "room..one@example.test",
                ..key
            },
        ] {
            let rev = Revision {
                key: invalid,
                sequence: 0,
            };
            for method in [request(Single(&FREE)), Method::Cancel] {
                assert_eq!(
                    process_itip(&p, None, rev, method, 0),
                    Err(Error::InvalidMessage)
                );
            }
        }
        assert_eq!(
            process_itip(&p, None, revision(-1), Method::Cancel, 0),
            Err(Error::InvalidMessage)
        );
        assert_eq!(
            process_itip(&p, None, revision(0), request(Recurring(&[])), 0),
            Err(Error::Booking(BookingError::EmptySeries))
        );
    }
}
