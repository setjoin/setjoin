//! A11 (#1057) offline Classic address book and delegated calendar scenarios.

use jiff::{tz::TimeZone, SignedDuration, Timestamp};
use setjoin_calendar::{
    busy_slot_privacy_guard::{self as privacy, Visibility},
    delegate_acl::{CalendarItem, DelegateRole},
    delegate_booking_audit::{self as booking, Actor},
    delegate_uid_guard::{
        authorize, Candidate, CanonicalKey, Denied, Grant, Lookup, Scope, Viewer,
    },
    freebusy_cache_guard::CalendarScope,
    freebusy_sharing_policy::SharingLevel,
    meeting_series_exceptions::{EventTime, Exception, MeetingSeries},
    org_freebusy::{self, BusyStatus, Sensitivity, TimeWindow},
    recurrence_dst::DstPolicy,
    recurrence_uid_guard::{Component, Detached, Master, Snapshot},
};
use setjoin_http_wire::{
    mapi_http::Frame,
    mapi_nspi::{self as nspi, DirectoryPrincipal, Request, RequestType, Response, Value},
    oab_binpatch,
};

const OWNER: &str = "alex.chen@example.test";
const NAMESAKE: &str = "alex.chen2@example.test";
const SCOPE: Scope = Scope {
    calendar: CalendarScope {
        tenant_id: 7,
        owner_mailbox_id: 101,
        calendar_id: 201,
    },
    owner_id: 11,
    generation: 4,
};
const DELEGATE: Viewer = Viewer {
    actor: Actor {
        tenant_id: 7,
        actor_id: 13,
    },
    mailbox_id: 103,
};
const ATTENDEE: booking::Calendar = booking::Calendar {
    tenant_id: SCOPE.calendar.tenant_id,
    owner_id: SCOPE.owner_id,
    calendar_id: SCOPE.calendar.calendar_id,
};
const UID: &str = "Planning-42@example.test";
const CUTOFF: i64 = 1_800_000_000;

fn frame<T>(body: T) -> Frame<'static, T> {
    Frame {
        body,
        auxiliary: vec![],
    }
}

#[test]
fn classic_resolves_same_name_people_without_disclosing_hidden_or_foreign_rows() {
    let policy = oab_binpatch::Scope {
        tenant_id: DELEGATE.actor.tenant_id,
        abp_id: 23,
    };
    let context = nspi::SessionContext::new(policy.tenant_id, "staff", [1; 16])
        .unwrap()
        .with_principal(DirectoryPrincipal::Active(policy));
    let mut client = nspi::SessionHandle::new(context);
    let mut server = nspi::SessionHandle::new(context);
    let bind = frame(Request::Bind {
        flags: 0,
        state: None,
    });
    let bytes = client.encode_request(context, &bind).unwrap();
    assert_eq!(
        server
            .parse_request(context, RequestType::Bind, &bytes)
            .unwrap(),
        bind
    );
    let bound = frame(Response::Bind {
        error_code: 0,
        server_guid: [2; 16],
    });
    let bytes = server.encode_response(context, &bound).unwrap();
    assert_eq!(client.parse_response(context, &bytes).unwrap(), bound);

    // Request display name and SMTP address. Only the address distinguishes the two people.
    let columns = vec![0x3001_001f, 0x39fe_001f];
    let names = [NAMESAKE, "hidden@example.test", "other@example.test", OWNER];
    let request = frame(Request::ResolveNames {
        reserved: 0,
        state: None,
        columns: Some(columns.clone()),
        names: names.into_iter().map(String::from).collect(),
    });
    let bytes = client.encode_request(context, &request).unwrap();
    assert_eq!(
        server
            .parse_request(context, RequestType::ResolveNames, &bytes)
            .unwrap(),
        request
    );
    let row = |address: &str| nspi::Row {
        tenant_id: policy.tenant_id,
        abp_segment: "staff",
        values: vec![
            Value::Unicode("Alex Chen".into()),
            Value::Unicode(address.into()),
        ],
    };
    let entry = |address, abp_id, hidden_from_gal| {
        Some(nspi::DirectoryEntry {
            abp_id,
            hidden_from_gal,
            row: row(address),
        })
    };
    let candidates = vec![
        entry(NAMESAKE, 23, false),
        entry("hidden@example.test", 23, true),
        entry("other@example.test", 24, false),
        entry(OWNER, 23, false),
    ];
    let reply = server
        .encode_lookup(context, columns.clone(), candidates, 1252)
        .unwrap();
    assert_eq!(
        client.parse_response(context, &reply).unwrap().body,
        Response::ResolveNames {
            error_code: 0,
            code_page: 1252,
            minimal_ids: Some(vec![2, 0, 0, 2]),
            rows: Some(nspi::RowSet {
                columns,
                rows: vec![row(NAMESAKE), row(OWNER)],
            }),
        }
    );

    let revoked = context.with_principal(DirectoryPrincipal::Revoked);
    for current in [revoked, context] {
        assert_eq!(
            server.parse_request(current, RequestType::ResolveNames, &bytes),
            Err(nspi::Error::InvalidSession)
        );
    }
}

#[test]
fn editor_needs_separate_send_on_behalf_and_private_item_permissions() {
    let item = CalendarItem {
        created_by: SCOPE.owner_id,
        is_private: true,
        subject: "Planning",
        body: "Draft agenda",
        location: "Room A",
    };
    let meeting = booking::Booking {
        calendar: ATTENDEE,
        series_id: 42,
        series: booking::Series::Active {
            organizer_id: SCOPE.owner_id,
            item,
        },
    };
    let modify = |send_on_behalf, view_private_items, now| {
        let grant = booking::Grant {
            calendar: ATTENDEE,
            actor_id: DELEGATE.actor.actor_id,
            role: DelegateRole::Editor,
            permissions: booking::Permissions {
                send_on_behalf,
                view_private_items,
            },
            revoked_at: Some(CUTOFF),
        };
        booking::evaluate(
            DELEGATE.actor,
            Some(grant),
            meeting,
            booking::Action::Modify,
            now,
        )
    };
    let allowed = modify(true, true, CUTOFF - 1);
    assert_eq!(allowed.view, booking::View::Details(item));
    assert_eq!(
        allowed.attribution(),
        Some(booking::SendOnBehalf {
            organizer_id: SCOPE.owner_id,
            sent_by_id: DELEGATE.actor.actor_id,
        })
    );
    let masked = modify(true, false, CUTOFF - 1);
    assert_eq!(masked.view, booking::View::BusyOnly);
    assert_eq!(masked.audit().outcome, Err(booking::Denial::PrivateItem));
    assert_eq!(masked.attribution(), None);
    for denied in [modify(false, true, CUTOFF - 1), modify(true, true, CUTOFF)] {
        assert_eq!(denied.view, booking::View::Hidden);
        assert_eq!(denied.audit().outcome, Err(booking::Denial::Unauthorized));
        assert_eq!(denied.attribution(), None);
    }
}

fn utc(value: &str) -> Timestamp {
    value.parse().unwrap()
}

fn component<T>(timing: T) -> Component<'static, T> {
    Component {
        calendar: SCOPE.calendar,
        timing,
        status: BusyStatus::Busy,
        subject: "Planning",
        attendees: &[OWNER, "room-a@example.test"],
        body: "Draft agenda",
    }
}

fn series() -> (Master<'static>, [Detached<'static>; 2]) {
    static UTC: TimeZone = TimeZone::UTC;
    let master = MeetingSeries {
        uid: UID,
        sequence: 1,
        dtstart: "2027-02-01T09:00".parse().unwrap(),
        zone: &UTC,
        duration: SignedDuration::from_hours(1),
        rrule: "FREQ=DAILY;COUNT=3",
        policy: DstPolicy::default(),
        exdates: &[],
    };
    let at = |value| EventTime::Utc(utc(value));
    let moved = Exception {
        uid: UID,
        sequence: 2,
        recurrence_id: at("2027-02-02T09:00Z"),
        replacement: Some(at("2027-02-02T14:00Z")..at("2027-02-02T14:30Z")),
    };
    let cancelled = Exception {
        uid: UID,
        sequence: 2,
        recurrence_id: at("2027-02-03T09:00Z"),
        replacement: None,
    };
    (component(master), [component(moved), component(cancelled)])
}

#[test]
fn private_series_requires_live_access_to_the_exact_calendar_and_original_instance() {
    let (master, exceptions) = series();
    let stored = Candidate {
        scope: SCOPE,
        contains_private_items: true,
        series: Snapshot {
            master: &master,
            exceptions: &exceptions,
        },
    };
    let grant = Grant {
        scope: SCOPE,
        delegate: DELEGATE,
        role: DelegateRole::Reviewer,
        can_view_private_items: true,
        revoked_at: Some(CUTOFF),
        expires_at: None,
    };
    let read = |scope, grants: &[Grant], ids: &[EventTime<'_>], now| {
        let lookup = Lookup {
            uids: &[UID],
            recurrence_ids: ids,
        };
        authorize(Some(DELEGATE), scope, grants, lookup, &[stored], now)
    };
    let key = CanonicalKey {
        scope: SCOPE,
        viewer: DELEGATE,
        uid: UID,
        recurrence_id: None,
    };
    let now = CUTOFF - 1;
    assert_eq!(read(SCOPE, &[grant], &[], now), Ok(key));
    assert_eq!(read(SCOPE, &[], &[], now), Err(Denied));
    let wrong_case = Lookup {
        uids: &["planning-42@example.test"],
        recurrence_ids: &[],
    };
    assert_eq!(
        authorize(Some(DELEGATE), SCOPE, &[grant], wrong_case, &[stored], now),
        Err(Denied)
    );
    // The second Alex Chen has a different mailbox even if the meeting UID matches.
    let mut namesake = SCOPE;
    namesake.owner_id = 12;
    namesake.calendar.owner_mailbox_id = 102;
    assert_eq!(read(namesake, &[grant], &[], now), Err(Denied));
    for original in [utc("2027-02-02T09:00Z"), utc("2027-02-03T09:00Z")] {
        let ids = [EventTime::Utc(original)];
        assert_eq!(
            read(SCOPE, &[grant], &ids, now),
            Ok(CanonicalKey {
                recurrence_id: Some(original),
                ..key
            })
        );
        assert_eq!(read(SCOPE, &[grant], &ids, CUTOFF), Err(Denied));
    }
    let destination = [EventTime::Utc(utc("2027-02-02T14:00Z"))];
    assert_eq!(read(SCOPE, &[grant], &destination, now), Err(Denied));
    let public_only = Grant {
        can_view_private_items: false,
        ..grant
    };
    assert_eq!(read(SCOPE, &[public_only], &[], now), Err(Denied));
    assert_eq!(read(SCOPE, &[grant, public_only], &[], now), Err(Denied));
    let refreshed = Scope {
        generation: SCOPE.generation + 1,
        ..SCOPE
    };
    let regrant = Grant {
        scope: refreshed,
        ..grant
    };
    assert_eq!(read(refreshed, &[regrant], &[], now), Err(Denied));
}

fn window(start: Timestamp, end: Timestamp) -> TimeWindow {
    TimeWindow {
        start: start.as_second(),
        end: end.as_second(),
    }
}

#[test]
fn attendee_and_room_share_effective_times_but_grants_cannot_transfer() {
    let room = booking::Calendar {
        owner_id: 14,
        calendar_id: 204,
        ..ATTENDEE
    };
    let viewer = privacy::Viewer {
        actor: DELEGATE.actor,
        kind: privacy::ViewerKind::Delegate,
    };
    let attendee_grant = privacy::Grant {
        calendar: ATTENDEE,
        grantee: viewer.actor,
        level: SharingLevel::Limited,
        private_read: false,
    };
    let room_grant = privacy::Grant {
        calendar: room,
        level: SharingLevel::BusyOnly,
        ..attendee_grant
    };
    let (master, exceptions) = series();
    let start = utc("2027-02-01T00:00Z");
    let end = utc("2027-02-04T00:00Z");
    let query = window(start, end);
    let updates = exceptions.map(|row| row.timing);
    let merged = master.timing.merge(None, &updates, start..end, 3).unwrap();
    let events = |calendar| {
        merged
            .occurrences
            .iter()
            .map(|event| privacy::Event {
                calendar,
                item: org_freebusy::CalendarItem {
                    window: window(event.start, event.end),
                    status: master.status,
                    sensitivity: Sensitivity::Normal,
                    subject: Some(master.subject),
                    location: Some("Room A"),
                },
                attendees: master.attendees,
            })
            .collect::<Vec<_>>()
    };
    let personal = events(ATTENDEE);
    let resource = events(room);
    let read = |grant, tier, calendar, rows| {
        let snapshot = privacy::Snapshot {
            calendar,
            coverage: query,
            events: Some(rows),
        };
        privacy::project(viewer, grant, tier, query, snapshot)
    };
    let attendee = read(
        attendee_grant,
        Visibility::LimitedDetails,
        ATTENDEE,
        &personal,
    )
    .unwrap();
    let busy = read(room_grant, Visibility::BusyOnly, room, &resource).unwrap();
    let expected = [
        window(utc("2027-02-01T09:00Z"), utc("2027-02-01T10:00Z")),
        window(utc("2027-02-02T14:00Z"), utc("2027-02-02T14:30Z")),
    ];
    assert_eq!(attendee.busy(), &expected);
    assert_eq!(busy.busy(), &expected);
    assert!(busy.details().is_empty());
    assert_eq!(attendee.details().len(), 2);
    for (detail, interval) in attendee.details().iter().zip(expected) {
        assert_eq!(detail.window, interval);
        assert_eq!(detail.subject, Some("Planning"));
        assert_eq!(detail.location, Some("Room A"));
        assert_eq!(detail.attendees, None);
    }
    assert_eq!(
        read(room_grant, Visibility::LimitedDetails, room, &resource),
        Err(privacy::Denial::AccessDenied)
    );
    assert_eq!(
        read(attendee_grant, Visibility::LimitedDetails, room, &resource),
        Err(privacy::Denial::InvalidScope)
    );
}
