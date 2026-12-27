#![forbid(unsafe_code)]

use setjoin_calendar::{
    busy_slot_privacy_guard::{Details, Event, Grant, Projection, Snapshot, Viewer, ViewerKind},
    delegate_booking_audit::{Actor, Calendar},
    freebusy_publish_scope_guard::{Denial, Policy, Query},
    freebusy_sharing_policy::SharingLevel,
    ical_uid_dedup::ComponentKey,
    invite_rsvp_scope_guard as rsvp,
    org_freebusy::{BusyStatus, CalendarItem, Sensitivity, TimeWindow},
    rsvp_authority_guard as reply,
};

const CALENDAR: Calendar = Calendar {
    tenant_id: 1,
    owner_id: 21,
    calendar_id: 31,
};
const DELEGATE: Viewer = Viewer {
    actor: Actor {
        tenant_id: 1,
        actor_id: 22,
    },
    kind: ViewerKind::Delegate,
};
const FULL: Grant = Grant {
    calendar: CALENDAR,
    grantee: DELEGATE.actor,
    level: SharingLevel::Full,
    private_read: true,
};
const POLICY: Policy = Policy {
    calendar: CALENDAR,
    level: SharingLevel::Full,
    hide_from_guests: true,
    horizon_seconds: 3600,
    max_slots: 12,
};
const QUERY: Query = Query {
    window: TimeWindow {
        start: 1000,
        end: 4600,
    },
    slot_seconds: 300,
};
const ALICE: &str = "alice@example.org";
const BOB: &str = "bob@example.org";
const MEETING: Event<'static> = Event {
    calendar: CALENDAR,
    item: CalendarItem {
        window: TimeWindow {
            start: 1200,
            end: 2400,
        },
        status: BusyStatus::Busy,
        sensitivity: Sensitivity::Normal,
        subject: Some("Planning"),
        location: Some("Room A"),
    },
    attendees: &[ALICE, BOB],
};
const PRIVATE: Event<'static> = Event {
    calendar: CALENDAR,
    item: CalendarItem {
        window: TimeWindow {
            start: 2100,
            end: 3000,
        },
        status: BusyStatus::Tentative,
        sensitivity: Sensitivity::Private,
        subject: Some("Interview"),
        location: Some("Room B"),
    },
    attendees: &["candidate@example.net"],
};
const BUSY: TimeWindow = TimeWindow {
    start: 1200,
    end: 3000,
};

fn publish(policy: Policy, viewer: Viewer, grant: Grant) -> Result<Projection<'static>, Denial> {
    policy.admit(viewer, grant, 1000, QUERY)?.project(Snapshot {
        calendar: CALENDAR,
        coverage: QUERY.window,
        events: Some(&[PRIVATE, MEETING]),
    })
}

#[test]
fn both_owner_and_grantee_can_restrict_disclosure() {
    for level in [
        SharingLevel::None,
        SharingLevel::BusyOnly,
        SharingLevel::Limited,
    ] {
        for (policy, grant) in [
            (Policy { level, ..POLICY }, FULL),
            (POLICY, Grant { level, ..FULL }),
        ] {
            let result = publish(policy, DELEGATE, grant);
            if level == SharingLevel::None {
                assert_eq!(result, Err(Denial::AccessDenied));
                continue;
            }
            let view = result.unwrap();
            assert_eq!(view.busy(), &[BUSY]);
            if level == SharingLevel::BusyOnly {
                assert!(view.details().is_empty());
            } else {
                assert_eq!(
                    view.details(),
                    &[Details {
                        window: MEETING.item.window,
                        subject: Some("Planning"),
                        location: Some("Room A"),
                        attendees: None,
                    }]
                );
            }
        }
    }
}

#[test]
fn private_read_changes_details_without_exposing_a_boundary_in_busy_time() {
    let masked = publish(
        POLICY,
        DELEGATE,
        Grant {
            private_read: false,
            ..FULL
        },
    )
    .unwrap();
    let visible = publish(POLICY, DELEGATE, FULL).unwrap();
    assert_eq!(masked.busy(), &[BUSY]);
    assert_eq!(visible.busy(), masked.busy());
    let meeting = Details {
        window: MEETING.item.window,
        subject: Some("Planning"),
        location: Some("Room A"),
        attendees: Some(&[ALICE, BOB]),
    };
    assert_eq!(masked.details(), std::slice::from_ref(&meeting));
    assert_eq!(
        visible.details(),
        &[
            meeting,
            Details {
                window: PRIVATE.item.window,
                subject: Some("Interview"),
                location: Some("Room B"),
                attendees: Some(&["candidate@example.net"]),
            }
        ]
    );
}

#[test]
fn matching_actor_ids_do_not_transfer_a_grant_across_tenants() {
    let remote = Actor {
        tenant_id: 2,
        ..DELEGATE.actor
    };
    let external = Viewer {
        actor: remote,
        kind: ViewerKind::External,
    };
    assert_eq!(publish(POLICY, external, FULL), Err(Denial::AccessDenied));

    let shared = Grant {
        grantee: remote,
        ..FULL
    };
    for kind in [ViewerKind::Member, ViewerKind::Delegate] {
        assert_eq!(
            publish(POLICY, Viewer { kind, ..external }, shared),
            Err(Denial::AccessDenied)
        );
    }
    let view = publish(POLICY, external, shared).unwrap();
    assert_eq!(view.busy(), &[BUSY]);
    assert!(view.details().is_empty());
}

#[test]
fn foreign_occurrence_invalidates_the_entire_read_even_if_free() {
    let foreign = Calendar {
        tenant_id: 2,
        ..CALENDAR
    };
    for status in [BusyStatus::Busy, BusyStatus::Free] {
        let rows = [
            MEETING,
            Event {
                calendar: foreign,
                item: CalendarItem {
                    status,
                    ..PRIVATE.item
                },
                ..PRIVATE
            },
        ];
        let admission = POLICY.admit(DELEGATE, FULL, 1000, QUERY).unwrap();
        assert_eq!(
            admission.project(Snapshot {
                calendar: CALENDAR,
                coverage: QUERY.window,
                events: Some(&rows),
            }),
            Err(Denial::Unavailable)
        );
    }
}

#[test]
fn direct_rsvp_binds_actor_claim_and_stored_invitation_to_one_tenant() {
    use rsvp::Denial::{InvalidScope, Unauthorized};
    let caller = rsvp::Caller {
        tenant_id: 1,
        verified_mailbox: ALICE,
    };
    let scope = rsvp::EventScope {
        tenant_id: 1,
        event_id: 42,
    };
    let invite = rsvp::Invitation {
        scope,
        state: rsvp::EventState::Active,
        revision: rsvp::Revision {
            sequence: 3,
            dtstamp: 800,
        },
        allow_propose_new_time: false,
        attendee: ALICE,
        last_response: None,
    };
    let response = rsvp::Response {
        scope,
        attendee: ALICE,
        revision: rsvp::Revision {
            sequence: 3,
            dtstamp: 900,
        },
        action: rsvp::Action::Accept,
        comment: None,
    };
    let authorize = |actor, stored, claim| rsvp::authorize(&actor, Some(&stored), &claim, 1000);
    assert_eq!(authorize(caller, invite, response), Ok(()));
    assert_eq!(
        authorize(
            rsvp::Caller {
                verified_mailbox: BOB,
                ..caller
            },
            invite,
            response
        ),
        Err(Unauthorized)
    );
    assert_eq!(
        authorize(
            caller,
            invite,
            rsvp::Response {
                attendee: BOB,
                ..response
            }
        ),
        Err(Unauthorized)
    );
    assert_eq!(
        authorize(
            caller,
            rsvp::Invitation {
                attendee: BOB,
                ..invite
            },
            response
        ),
        Err(Unauthorized)
    );

    let remote = rsvp::Caller {
        tenant_id: 2,
        ..caller
    };
    assert_eq!(authorize(remote, invite, response), Err(InvalidScope));
    let foreign_scope = rsvp::EventScope {
        tenant_id: 2,
        ..scope
    };
    assert_eq!(
        authorize(
            remote,
            invite,
            rsvp::Response {
                scope: foreign_scope,
                ..response
            }
        ),
        Err(InvalidScope)
    );
}

#[test]
fn seeing_the_roster_does_not_authorize_answering_for_another_attendee() {
    use reply::{process_reply, PartStat, ReplyError};
    let view = publish(POLICY, DELEGATE, FULL).unwrap();
    assert_eq!(view.details()[0].attendees, Some(MEETING.attendees));
    let roster = MEETING
        .attendees
        .iter()
        .map(|&mailbox| reply::Attendee {
            mailbox,
            delegated_from: None,
            last_reply: None,
        })
        .collect::<Vec<_>>();
    let invite = reply::Invitation {
        key: ComponentKey {
            calendar_id: CALENDAR.calendar_id,
            uid: "planning@example.org",
            recurrence_id: None,
        },
        organizer: "owner@example.org",
        sequence: 3,
        dtstamp: 800,
        series_cancelled: false,
        instance_cancelled: false,
        attendees: &roster,
    };
    let claim = reply::ReplyAttendee {
        mailbox: ALICE,
        sent_by: None,
        delegated_from: None,
        partstat: PartStat::Accepted,
    };
    let message = reply::Reply {
        key: invite.key,
        organizer: invite.organizer,
        from: ALICE,
        sequence: 3,
        dtstamp: 900,
        attendees: &[claim],
    };
    assert_eq!(
        process_reply(&invite, Some(ALICE), &message, 1000),
        Ok(reply::Decision::Update {
            key: invite.key,
            attendee: ALICE,
            response: reply::Response {
                sequence: 3,
                dtstamp: 900,
                partstat: PartStat::Accepted
            },
        })
    );
    assert_eq!(
        process_reply(&invite, None, &message, 1000),
        Err(ReplyError::Unauthenticated)
    );
    let forged = reply::Reply {
        from: BOB,
        ..message
    };
    assert_eq!(
        process_reply(&invite, Some(BOB), &forged, 1000),
        Err(ReplyError::SenderMismatch)
    );
    let outsider = "delegate@example.org";
    let uninvited = reply::Reply {
        from: outsider,
        attendees: &[reply::ReplyAttendee {
            mailbox: outsider,
            ..claim
        }],
        ..message
    };
    assert_eq!(
        process_reply(&invite, Some(outsider), &uninvited, 1000),
        Err(ReplyError::NotInvited)
    );
}
