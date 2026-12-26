//! CalendarEvent through the mounted JMAP HTTP and WebSocket routes.
#[allow(unused_imports)]
use crate::jmap_family_oracle;

use jmap_family_oracle::{run, verify_journal, Case};
use serde_json::Value;
use setjoin_conformance::harness::BoxError;

const CAP_CALENDARS: &str = "urn:ietf:params:jmap:calendars";

const SEED_OWN_CALENDAR: &str =
    "INSERT INTO calendars (mailbox_id, name, timezone, is_default) VALUES ({a.mailbox}, 'Own Cal', 'UTC', true) RETURNING id";

const SEED_FOREIGN_CALENDAR: &str =
    "INSERT INTO calendars (mailbox_id, name, timezone, is_default) VALUES ({f.mailbox}, 'Foreign Cal', 'UTC', true) RETURNING id";

const SEED_OWN_EVENT: &str =
    "INSERT INTO calendar_events (calendar_id, uid, title, start_at, end_at, status) \
     VALUES ({seed.0}, 'uid-own-1', 'Own event', '2026-11-22T10:00:00Z'::timestamptz, '2026-11-22T11:00:00Z'::timestamptz, 'confirmed') RETURNING id";

const SEED_FOREIGN_EVENT_ON_CAL0: &str =
    "INSERT INTO calendar_events (calendar_id, uid, title, start_at, end_at, status) \
     VALUES ({seed.0}, 'uid-foreign-0', 'Foreign event', '2026-11-22T18:00:00Z'::timestamptz, '2026-11-22T19:00:00Z'::timestamptz, 'confirmed') RETURNING id";

const SEED_FOREIGN_EVENT_ON_CAL1: &str =
    "INSERT INTO calendar_events (calendar_id, uid, title, start_at, end_at, status) \
     VALUES ({seed.1}, 'uid-foreign-1', 'Foreign event', '2026-11-22T18:00:00Z'::timestamptz, '2026-11-22T19:00:00Z'::timestamptz, 'confirmed') RETURNING id";

const SEED_FOREIGN_EVENT_ON_CAL2: &str =
    "INSERT INTO calendar_events (calendar_id, uid, title, start_at, end_at, status) \
     VALUES ({seed.2}, 'uid-foreign-2', 'Foreign event', '2026-11-22T18:00:00Z'::timestamptz, '2026-11-22T19:00:00Z'::timestamptz, 'confirmed') RETURNING id";

const SEED_DELEGATE_FULL: &str =
    "INSERT INTO mailbox_delegates (mailbox_id, user_id, permission, granted_by) \
     VALUES ({f.mailbox}, {a.user}, 'full_access', {f.user})";

const SEED_DELEGATE_CALENDAR: &str =
    "INSERT INTO mailbox_delegates (mailbox_id, user_id, permission, granted_by) \
     VALUES ({f.mailbox}, {a.user}, 'manage_calendar', {f.user})";

const SEED_DENY_CALENDAR_APP: &str =
    "INSERT INTO user_app_entitlements (user_id, app, enabled) VALUES ({a.user}, 'calendar', false)";

const SEED_FOREIGN_EMAIL_PROBE: &str =
    "INSERT INTO calendars (mailbox_id, name, timezone, resource_type, capacity, booking_policy) \
     VALUES ({f.mailbox}, 'MgrEmailProbe', 'UTC', 'room', 4, 'auto-accept') RETURNING id";

const SETUP_RESOURCE_LIST: &[&str] = &[
    r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/resourceList",{"accountId":"{a.mailbox}"},"r0"]]}"#,
];

fn manager_email_var(prior: &[String]) -> Result<Vec<(String, String)>, BoxError> {
    let doc: Value = serde_json::from_str(prior.first().ok_or("missing setup response")?)?;
    let list = doc
        .pointer("/methodResponses/0/1/list")
        .and_then(Value::as_array)
        .ok_or("missing resourceList list array")?;
    for entry in list {
        if entry.get("name").and_then(Value::as_str) == Some("MgrEmailProbe") {
            let email = entry
                .get("email")
                .and_then(Value::as_str)
                .ok_or("missing email on probe resource")?;
            return Ok(vec![("manager_email".to_owned(), email.to_owned())]);
        }
    }
    Err("MgrEmailProbe resource not found".into())
}

// ---------------------------------------------------------------------------
// CalendarEvent/get
// ---------------------------------------------------------------------------

const CALENDAR_EVENT_GET_SUCCESS: Case = Case {
    seed: &[
        SEED_OWN_CALENDAR,
        SEED_OWN_EVENT,
        SEED_FOREIGN_CALENDAR,
        SEED_FOREIGN_EVENT_ON_CAL2,
    ],
    absent: &["Foreign event"],
    ..Case::new(
        "calendar_event",
        "calendar-event-get-success",
        "success",
        "CalendarEvent/get",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/get",{"accountId":"{a.mailbox}","ids":["{seed.1}","{seed.3}"]},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_GET_CROSS_TENANT: Case = Case {
    seed: &[
        SEED_FOREIGN_CALENDAR,
        "INSERT INTO calendar_events (calendar_id, uid, title, start_at, end_at, status) \
         VALUES ({seed.0}, 'uid-ct-1', 'Foreign event', '2026-11-22T18:00:00Z'::timestamptz, '2026-11-22T19:00:00Z'::timestamptz, 'confirmed') RETURNING id",
    ],
    absent: &["{seed.1}", "Foreign event"],
    ..Case::new(
        "calendar_event",
        "calendar-event-get-cross-tenant",
        "cross-tenant",
        "CalendarEvent/get",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/get",{"accountId":"{f.mailbox}","ids":["{seed.1}"]},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_GET_INVALID_INPUT: Case = Case {
    ..Case::new(
        "calendar_event",
        "calendar-event-get-invalid-input",
        "invalid-input",
        "CalendarEvent/get",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/get",{"accountId":"{a.mailbox}","ids":"bad"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_GET_DELEGATE_PERSONAL: Case = Case {
    seed: &[SEED_DELEGATE_FULL],
    ..Case::new(
        "calendar_event",
        "calendar-event-get-delegate-personal",
        "delegate-personal",
        "CalendarEvent/get",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/get",{"accountId":"{f.mailbox}","ids":null},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_GET_ENTITLEMENT_DENIED: Case = Case {
    seed: &[SEED_OWN_CALENDAR, SEED_OWN_EVENT, SEED_DENY_CALENDAR_APP],
    absent: &["{seed.1}", "Own event"],
    ..Case::new(
        "calendar_event",
        "calendar-event-get-entitlement-denied",
        "entitlement-denied",
        "CalendarEvent/get",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/get",{"accountId":"{a.mailbox}","ids":["{seed.1}"]},"c1"]]}"#,
    )
};

// ---------------------------------------------------------------------------
// CalendarEvent/query
// ---------------------------------------------------------------------------

const CALENDAR_EVENT_QUERY_SUCCESS: Case = Case {
    seed: &[
        SEED_OWN_CALENDAR,
        SEED_OWN_EVENT,
        SEED_FOREIGN_CALENDAR,
        SEED_FOREIGN_EVENT_ON_CAL2,
    ],
    absent: &["{seed.3}"],
    ..Case::new(
        "calendar_event",
        "calendar-event-query-success",
        "success",
        "CalendarEvent/query",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/query",{"accountId":"{a.mailbox}","filter":{"after":"2026-11-20T00:00:00Z","before":"2026-11-25T00:00:00Z"},"position":0,"limit":50},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_QUERY_CROSS_TENANT: Case = Case {
    seed: &[SEED_FOREIGN_CALENDAR],
    absent: &["{seed.0}"],
    ..Case::new(
        "calendar_event",
        "calendar-event-query-cross-tenant",
        "cross-tenant",
        "CalendarEvent/query",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/query",{"accountId":"{f.mailbox}"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_QUERY_INVALID_INPUT: Case = Case {
    ..Case::new(
        "calendar_event",
        "calendar-event-query-invalid-input",
        "invalid-input",
        "CalendarEvent/query",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/query",{"accountId":"{a.mailbox}","limit":"bad"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_QUERY_DELEGATE_PERSONAL: Case = Case {
    seed: &[SEED_DELEGATE_FULL],
    ..Case::new(
        "calendar_event",
        "calendar-event-query-delegate-personal",
        "delegate-personal",
        "CalendarEvent/query",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/query",{"accountId":"{f.mailbox}"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_QUERY_ENTITLEMENT_DENIED: Case = Case {
    seed: &[SEED_OWN_CALENDAR, SEED_OWN_EVENT, SEED_DENY_CALENDAR_APP],
    absent: &["{seed.1}"],
    ..Case::new(
        "calendar_event",
        "calendar-event-query-entitlement-denied",
        "entitlement-denied",
        "CalendarEvent/query",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/query",{"accountId":"{a.mailbox}"},"c1"]]}"#,
    )
};

// ---------------------------------------------------------------------------
// CalendarEvent/changes
// ---------------------------------------------------------------------------

const CALENDAR_EVENT_CHANGES_SUCCESS: Case = Case {
    seed: &[
        SEED_OWN_CALENDAR,
        SEED_FOREIGN_CALENDAR,
        SEED_FOREIGN_EVENT_ON_CAL1,
    ],
    setup: &[
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/set",{"accountId":"{a.mailbox}","create":{"d1":{"calendarId":"{seed.0}","uid":"uid-changes-delta","title":"Delta event","start":"2026-11-22T12:00:00Z","end":"2026-11-22T13:00:00Z"}}},"s0"]]}"#,
    ],
    absent: &["{seed.2}"],
    ..Case::new(
        "calendar_event",
        "calendar-event-changes-success",
        "success",
        "CalendarEvent/changes",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/changes",{"accountId":"{a.mailbox}","sinceState":"0"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_CHANGES_CROSS_TENANT: Case = Case {
    seed: &[SEED_FOREIGN_CALENDAR, SEED_FOREIGN_EVENT_ON_CAL0],
    absent: &["{seed.1}"],
    ..Case::new(
        "calendar_event",
        "calendar-event-changes-cross-tenant",
        "cross-tenant",
        "CalendarEvent/changes",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/changes",{"accountId":"{f.mailbox}","sinceState":"0"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_CHANGES_INVALID_INPUT: Case = Case {
    ..Case::new(
        "calendar_event",
        "calendar-event-changes-invalid-input",
        "invalid-input",
        "CalendarEvent/changes",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/changes",{"accountId":"{a.mailbox}","sinceState":123},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_CHANGES_STATE_MISMATCH: Case = Case {
    ..Case::new(
        "calendar_event",
        "calendar-event-changes-state-mismatch",
        "state-mismatch",
        "CalendarEvent/changes",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/changes",{"accountId":"{a.mailbox}","sinceState":"999999"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_CHANGES_DELEGATE_PERSONAL: Case = Case {
    seed: &[SEED_DELEGATE_FULL],
    ..Case::new(
        "calendar_event",
        "calendar-event-changes-delegate-personal",
        "delegate-personal",
        "CalendarEvent/changes",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/changes",{"accountId":"{f.mailbox}","sinceState":"0"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_CHANGES_ENTITLEMENT_DENIED: Case = Case {
    seed: &[SEED_OWN_CALENDAR, SEED_DENY_CALENDAR_APP],
    ..Case::new(
        "calendar_event",
        "calendar-event-changes-entitlement-denied",
        "entitlement-denied",
        "CalendarEvent/changes",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/changes",{"accountId":"{a.mailbox}","sinceState":"0"},"c1"]]}"#,
    )
};

// ---------------------------------------------------------------------------
// CalendarEvent/set
// ---------------------------------------------------------------------------

const CALENDAR_EVENT_SET_SUCCESS: Case = Case {
    seed: &[SEED_OWN_CALENDAR],
    notify: &["calendar:{a.mailbox}"],
    ..Case::new(
        "calendar_event",
        "calendar-event-set-success",
        "success",
        "CalendarEvent/set",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/set",{"accountId":"{a.mailbox}","create":{"c1":{"calendarId":"{seed.0}","uid":"uid-set-create-1","title":"Created meeting","start":"2026-11-22T14:00:00Z","end":"2026-11-22T15:00:00Z","attendees":[{"email":"guest@static.test","name":"Guest","role":"required"}]}}},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_SET_REPEAT: Case = Case {
    repeat: true,
    seed: &[SEED_OWN_CALENDAR, SEED_OWN_EVENT],
    notify: &["calendar:{a.mailbox}"],
    ..Case::new(
        "calendar_event",
        "calendar-event-set-repeat",
        "repeat",
        "CalendarEvent/set",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/set",{"accountId":"{a.mailbox}","update":{"{seed.1}":{"title":"Repeated update","status":"tentative"}}},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_SET_UPDATE_DESTROY: Case = Case {
    seed: &[
        SEED_OWN_CALENDAR,
        SEED_OWN_EVENT,
        "INSERT INTO calendar_events (calendar_id, uid, title, start_at, end_at, status) \
         VALUES ({seed.0}, 'uid-del-1', 'Delete event', '2026-11-22T15:00:00Z'::timestamptz, '2026-11-22T16:00:00Z'::timestamptz, 'confirmed') RETURNING id",
        SEED_FOREIGN_CALENDAR,
        "INSERT INTO calendar_events (calendar_id, uid, title, start_at, end_at, status) \
         VALUES ({seed.3}, 'uid-for-keep', 'Foreign event', '2026-11-22T18:00:00Z'::timestamptz, '2026-11-22T19:00:00Z'::timestamptz, 'confirmed') RETURNING id",
    ],
    absent: &["{seed.4}", "Foreign event"],
    notify: &["calendar:{a.mailbox}"],
    ..Case::new(
        "calendar_event",
        "calendar-event-set-update-destroy",
        "success",
        "CalendarEvent/set",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/set",{"accountId":"{a.mailbox}","update":{"{seed.1}":{"title":"Updated title"}},"destroy":["{seed.2}","bad-id"]},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_SET_CROSS_TENANT: Case = Case {
    seed: &[SEED_FOREIGN_CALENDAR],
    absent: &["{seed.0}"],
    ..Case::new(
        "calendar_event",
        "calendar-event-set-cross-tenant",
        "cross-tenant",
        "CalendarEvent/set",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/set",{"accountId":"{f.mailbox}","create":{"c1":{"calendarId":"{seed.0}","title":"Nope","start":"2026-11-22T10:00:00Z","end":"2026-11-22T11:00:00Z"}}},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_SET_INVALID_INPUT: Case = Case {
    seed: &[SEED_OWN_CALENDAR],
    ..Case::new(
        "calendar_event",
        "calendar-event-set-invalid-input",
        "invalid-input",
        "CalendarEvent/set",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/set",{"accountId":"{a.mailbox}","destroy":"bad"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_SET_DELEGATE_PERSONAL: Case = Case {
    seed: &[SEED_DELEGATE_FULL, SEED_FOREIGN_CALENDAR],
    ..Case::new(
        "calendar_event",
        "calendar-event-set-delegate-personal",
        "delegate-personal",
        "CalendarEvent/set",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/set",{"accountId":"{f.mailbox}","create":{"c1":{"calendarId":"{seed.0}","title":"Delegate nope","start":"2026-11-22T10:00:00Z","end":"2026-11-22T11:00:00Z"}}},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_SET_ENTITLEMENT_DENIED: Case = Case {
    seed: &[SEED_OWN_CALENDAR, SEED_DENY_CALENDAR_APP],
    ..Case::new(
        "calendar_event",
        "calendar-event-set-entitlement-denied",
        "entitlement-denied",
        "CalendarEvent/set",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/set",{"accountId":"{a.mailbox}","create":{"c1":{"calendarId":"{seed.0}","title":"Denied","start":"2026-11-22T10:00:00Z","end":"2026-11-22T11:00:00Z"}}},"c1"]]}"#,
    )
};

// ---------------------------------------------------------------------------
// CalendarEvent/import
// ---------------------------------------------------------------------------

const CALENDAR_EVENT_IMPORT_SUCCESS: Case = Case {
    seed: &[SEED_OWN_CALENDAR],
    ..Case::new(
        "calendar_event",
        "calendar-event-import-success",
        "success",
        "CalendarEvent/import",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/import",{"accountId":"{a.mailbox}","calendarId":"{seed.0}","ics":"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\nBEGIN:VEVENT\r\nUID:ics-import-1@static.test\r\nDTSTART:20261124T090000Z\r\nDTEND:20261124T100000Z\r\nSUMMARY:Imported sync\r\nEND:VEVENT\r\nEND:VCALENDAR","strategy":"skip"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_IMPORT_REPEAT: Case = Case {
    name: "calendar-event-import-repeat",
    kind: "repeat",
    repeat: true,
    notify: &[],
    ..CALENDAR_EVENT_IMPORT_SUCCESS
};
const CALENDAR_EVENT_IMPORT_CROSS_TENANT: Case = Case {
    seed: &[SEED_FOREIGN_CALENDAR],
    absent: &["{seed.0}"],
    ..Case::new(
        "calendar_event",
        "calendar-event-import-cross-tenant",
        "cross-tenant",
        "CalendarEvent/import",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/import",{"accountId":"{f.mailbox}","calendarId":"{seed.0}","ics":"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:x\r\nDTSTART:20261124T090000Z\r\nDTEND:20261124T100000Z\r\nSUMMARY:X\r\nEND:VEVENT\r\nEND:VCALENDAR"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_IMPORT_INVALID_INPUT: Case = Case {
    seed: &[SEED_OWN_CALENDAR],
    ..Case::new(
        "calendar_event",
        "calendar-event-import-invalid-input",
        "invalid-input",
        "CalendarEvent/import",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/import",{"accountId":"{a.mailbox}","calendarId":"{seed.0}","ics":""},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_IMPORT_DELEGATE_PERSONAL: Case = Case {
    seed: &[SEED_DELEGATE_FULL, SEED_FOREIGN_CALENDAR],
    ..Case::new(
        "calendar_event",
        "calendar-event-import-delegate-personal",
        "delegate-personal",
        "CalendarEvent/import",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/import",{"accountId":"{f.mailbox}","calendarId":"{seed.0}","ics":"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:x\r\nDTSTART:20261124T090000Z\r\nDTEND:20261124T100000Z\r\nSUMMARY:X\r\nEND:VEVENT\r\nEND:VCALENDAR"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_IMPORT_ENTITLEMENT_DENIED: Case = Case {
    seed: &[SEED_OWN_CALENDAR, SEED_DENY_CALENDAR_APP],
    ..Case::new(
        "calendar_event",
        "calendar-event-import-entitlement-denied",
        "entitlement-denied",
        "CalendarEvent/import",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/import",{"accountId":"{a.mailbox}","calendarId":"{seed.0}","ics":"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:x\r\nDTSTART:20261124T090000Z\r\nDTEND:20261124T100000Z\r\nSUMMARY:X\r\nEND:VEVENT\r\nEND:VCALENDAR"},"c1"]]}"#,
    )
};

// ---------------------------------------------------------------------------
// CalendarEvent/freeBusy
// The legacy userIds slots here and in queryFreeSlots are mailbox IDs.
// Pair a real busy mailbox with an absent target to pin both states.
// ---------------------------------------------------------------------------

const CALENDAR_EVENT_FREE_BUSY_SUCCESS: Case = Case {
    seed: &[
        SEED_OWN_CALENDAR,
        SEED_OWN_EVENT,
        SEED_FOREIGN_CALENDAR,
        SEED_FOREIGN_EVENT_ON_CAL2,
    ],
    absent: &["18:00:00"],
    ..Case::new(
        "calendar_event",
        "calendar-event-free-busy-success",
        "success",
        "CalendarEvent/freeBusy",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/freeBusy",{"accountId":"{a.mailbox}","userIds":["{a.mailbox}","9223372036854775806"],"start":"2026-11-22T00:00:00Z","end":"2026-11-23T00:00:00Z"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_FREE_BUSY_CROSS_TENANT: Case = Case {
    seed: &[SEED_FOREIGN_CALENDAR],
    absent: &["{seed.0}"],
    ..Case::new(
        "calendar_event",
        "calendar-event-free-busy-cross-tenant",
        "cross-tenant",
        "CalendarEvent/freeBusy",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/freeBusy",{"accountId":"{f.mailbox}","userIds":["{f.mailbox}"],"start":"2026-11-22T00:00:00Z","end":"2026-11-23T00:00:00Z"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_FREE_BUSY_INVALID_INPUT: Case = Case {
    ..Case::new(
        "calendar_event",
        "calendar-event-free-busy-invalid-input",
        "invalid-input",
        "CalendarEvent/freeBusy",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/freeBusy",{"accountId":"{a.mailbox}","userIds":["bad"],"start":"2026-11-22T00:00:00Z","end":"2026-11-23T00:00:00Z"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_FREE_BUSY_DELEGATE_PERSONAL: Case = Case {
    seed: &[SEED_DELEGATE_FULL],
    ..Case::new(
        "calendar_event",
        "calendar-event-free-busy-delegate-personal",
        "delegate-personal",
        "CalendarEvent/freeBusy",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/freeBusy",{"accountId":"{f.mailbox}","userIds":["{f.mailbox}"],"start":"2026-11-22T00:00:00Z","end":"2026-11-23T00:00:00Z"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_FREE_BUSY_ENTITLEMENT_DENIED: Case = Case {
    seed: &[SEED_DENY_CALENDAR_APP],
    ..Case::new(
        "calendar_event",
        "calendar-event-free-busy-entitlement-denied",
        "entitlement-denied",
        "CalendarEvent/freeBusy",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/freeBusy",{"accountId":"{a.mailbox}","userIds":["{a.mailbox}"],"start":"2026-11-22T00:00:00Z","end":"2026-11-23T00:00:00Z"},"c1"]]}"#,
    )
};

// ---------------------------------------------------------------------------
// CalendarEvent/queryFreeSlots
// ---------------------------------------------------------------------------

const CALENDAR_EVENT_QUERY_FREE_SLOTS_SUCCESS: Case = Case {
    seed: &[SEED_OWN_CALENDAR, SEED_OWN_EVENT],
    ..Case::new(
        "calendar_event",
        "calendar-event-query-free-slots-success",
        "success",
        "CalendarEvent/queryFreeSlots",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/queryFreeSlots",{"accountId":"{a.mailbox}","userIds":["{a.mailbox}"],"start":"2020-06-15T00:00:00Z","end":"2020-06-16T00:00:00Z","durationMinutes":30,"maxSlots":5},"c1"]]}"#,
    )
};
// #923 / #899: a client-clipped workday can straddle database midnight.
// Target the real calendar mailbox, distinct from the directory user ID.
const MIDNIGHT_REQUEST: &str = r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/queryFreeSlots",{"accountId":"{a.mailbox}","userIds":["{a.mailbox}"],"start":"2020-06-15T23:45:00Z","end":"2020-06-16T00:15:00Z","durationMinutes":30,"workingStartTime":"00:00","workingEndTime":"24:00","maxSlots":20},"c1"]]}"#;

const CALENDAR_EVENT_QUERY_FREE_SLOTS_MIDNIGHT_ADJACENT: Case = Case {
    seed: &[
        SEED_OWN_CALENDAR,
        "INSERT INTO calendar_events (calendar_id, uid, title, start_at, end_at) VALUES \
         ({seed.0}, 'before', 'Before', '2020-06-15T23:15:00Z', '2020-06-15T23:45:00Z'), \
         ({seed.0}, 'after', 'After', '2020-06-16T00:15:00Z', '2020-06-16T00:45:00Z')",
    ],
    repeat: true,
    ..Case::new(
        "calendar_event",
        "calendar-event-query-free-slots-midnight-adjacent",
        "midnight-adjacent",
        "CalendarEvent/queryFreeSlots",
        MIDNIGHT_REQUEST,
    )
};

const CALENDAR_EVENT_QUERY_FREE_SLOTS_MIDNIGHT_BUSY: Case = Case {
    seed: &[
        SEED_OWN_CALENDAR,
        "INSERT INTO calendar_events (calendar_id, uid, title, start_at, end_at) \
         VALUES ({seed.0}, 'overlap', 'Overlap', '2020-06-16T00:00:00Z', '2020-06-16T00:30:00Z')",
    ],
    repeat: true,
    ..Case::new(
        "calendar_event",
        "calendar-event-query-free-slots-midnight-busy",
        "midnight-busy",
        "CalendarEvent/queryFreeSlots",
        MIDNIGHT_REQUEST,
    )
};

const CALENDAR_EVENT_QUERY_FREE_SLOTS_WORKING_HOURS: Case = Case {
    seed: &[SEED_OWN_CALENDAR],
    repeat: true,
    ..Case::new(
        "calendar_event",
        "calendar-event-query-free-slots-working-hours",
        "working-hours-cutoff",
        "CalendarEvent/queryFreeSlots",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/queryFreeSlots",{"accountId":"{a.mailbox}","userIds":["{a.mailbox}"],"start":"2020-06-15T16:45:00Z","end":"2020-06-15T17:15:00Z","durationMinutes":30,"workingStartTime":"09:00","workingEndTime":"17:00"},"c1"]]}"#,
    )
};

const CALENDAR_EVENT_QUERY_FREE_SLOTS_CROSS_TENANT: Case = Case {
    seed: &[SEED_FOREIGN_CALENDAR],
    absent: &["{seed.0}"],
    ..Case::new(
        "calendar_event",
        "calendar-event-query-free-slots-cross-tenant",
        "cross-tenant",
        "CalendarEvent/queryFreeSlots",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/queryFreeSlots",{"accountId":"{f.mailbox}","userIds":["{f.mailbox}"],"start":"2020-06-15T00:00:00Z","end":"2020-06-16T00:00:00Z"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_QUERY_FREE_SLOTS_INVALID_INPUT: Case = Case {
    ..Case::new(
        "calendar_event",
        "calendar-event-query-free-slots-invalid-input",
        "invalid-input",
        "CalendarEvent/queryFreeSlots",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/queryFreeSlots",{"accountId":"{a.mailbox}","userIds":[],"start":"2020-06-15T00:00:00Z","end":"2020-06-16T00:00:00Z"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_QUERY_FREE_SLOTS_DELEGATE_PERSONAL: Case = Case {
    seed: &[SEED_DELEGATE_FULL],
    ..Case::new(
        "calendar_event",
        "calendar-event-query-free-slots-delegate-personal",
        "delegate-personal",
        "CalendarEvent/queryFreeSlots",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/queryFreeSlots",{"accountId":"{f.mailbox}","userIds":["{f.mailbox}"],"start":"2020-06-15T00:00:00Z","end":"2020-06-16T00:00:00Z"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_QUERY_FREE_SLOTS_ENTITLEMENT_DENIED: Case = Case {
    seed: &[SEED_DENY_CALENDAR_APP],
    ..Case::new(
        "calendar_event",
        "calendar-event-query-free-slots-entitlement-denied",
        "entitlement-denied",
        "CalendarEvent/queryFreeSlots",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/queryFreeSlots",{"accountId":"{a.mailbox}","userIds":["{a.mailbox}"],"start":"2020-06-15T00:00:00Z","end":"2020-06-16T00:00:00Z"},"c1"]]}"#,
    )
};

// ---------------------------------------------------------------------------
// CalendarEvent/rsvp
// ---------------------------------------------------------------------------

const SEED_OWN_ATTENDEE: &str =
    "INSERT INTO event_attendees (event_id, email, name, role, status) \
     SELECT {seed.1}, email, 'Alice', 'required', 'needs-action' FROM mailboxes WHERE id = {a.mailbox} RETURNING id";

const SEED_FOREIGN_ATTENDEE: &str =
    "INSERT INTO event_attendees (event_id, email, name, role, status) \
     SELECT {seed.1}, email, 'Manager', 'required', 'needs-action' FROM mailboxes WHERE id = {f.mailbox} RETURNING id";

const CALENDAR_EVENT_RSVP_SUCCESS: Case = Case {
    seed: &[SEED_OWN_CALENDAR, SEED_OWN_EVENT, SEED_OWN_ATTENDEE],
    notify: &["calendar:{a.mailbox}"],
    ..Case::new(
        "calendar_event",
        "calendar-event-rsvp-success",
        "success",
        "CalendarEvent/rsvp",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/rsvp",{"accountId":"{a.mailbox}","eventId":"{seed.1}","status":"accepted"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_RSVP_REPEAT: Case = Case {
    name: "calendar-event-rsvp-repeat",
    kind: "repeat",
    repeat: true,
    ..CALENDAR_EVENT_RSVP_SUCCESS
};
const CALENDAR_EVENT_RSVP_DELEGATE: Case = Case {
    seed: &[
        SEED_FOREIGN_CALENDAR,
        SEED_FOREIGN_EVENT_ON_CAL0,
        SEED_FOREIGN_ATTENDEE,
        SEED_DELEGATE_CALENDAR,
        SEED_FOREIGN_EMAIL_PROBE,
    ],
    setup: SETUP_RESOURCE_LIST,
    vars: manager_email_var,
    notify: &["calendar:{f.mailbox}"],
    ..Case::new(
        "calendar_event",
        "calendar-event-rsvp-delegate",
        "success",
        "CalendarEvent/rsvp",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/rsvp",{"accountId":"{a.mailbox}","eventId":"{seed.1}","status":"tentative","onBehalfOf":"{var.manager_email}"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_RSVP_CROSS_TENANT: Case = Case {
    seed: &[SEED_FOREIGN_CALENDAR, SEED_FOREIGN_EVENT_ON_CAL0],
    absent: &["{seed.1}"],
    ..Case::new(
        "calendar_event",
        "calendar-event-rsvp-cross-tenant",
        "cross-tenant",
        "CalendarEvent/rsvp",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/rsvp",{"accountId":"{f.mailbox}","eventId":"{seed.1}","status":"accepted"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_RSVP_INVALID_INPUT: Case = Case {
    seed: &[SEED_OWN_CALENDAR, SEED_OWN_EVENT],
    ..Case::new(
        "calendar_event",
        "calendar-event-rsvp-invalid-input",
        "invalid-input",
        "CalendarEvent/rsvp",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/rsvp",{"accountId":"{a.mailbox}","eventId":"{seed.1}","status":"bogus"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_RSVP_DELEGATE_PERSONAL: Case = Case {
    seed: &[
        SEED_DELEGATE_FULL,
        SEED_FOREIGN_CALENDAR,
        "INSERT INTO calendar_events (calendar_id, uid, title, start_at, end_at, status) \
         VALUES ({seed.0}, 'uid-rsvp-dp', 'Foreign event', '2026-11-22T18:00:00Z'::timestamptz, '2026-11-22T19:00:00Z'::timestamptz, 'confirmed') RETURNING id",
    ],
    ..Case::new(
        "calendar_event",
        "calendar-event-rsvp-delegate-personal",
        "delegate-personal",
        "CalendarEvent/rsvp",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/rsvp",{"accountId":"{f.mailbox}","eventId":"{seed.1}","status":"accepted"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_RSVP_ENTITLEMENT_DENIED: Case = Case {
    seed: &[
        SEED_OWN_CALENDAR,
        SEED_OWN_EVENT,
        SEED_OWN_ATTENDEE,
        SEED_DENY_CALENDAR_APP,
    ],
    ..Case::new(
        "calendar_event",
        "calendar-event-rsvp-entitlement-denied",
        "entitlement-denied",
        "CalendarEvent/rsvp",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/rsvp",{"accountId":"{a.mailbox}","eventId":"{seed.1}","status":"accepted"},"c1"]]}"#,
    )
};

// ---------------------------------------------------------------------------
// CalendarEvent/counter
// ---------------------------------------------------------------------------

const SEED_OWN_MEETING_FOR_COUNTER: &str =
    "INSERT INTO calendar_events (calendar_id, uid, title, start_at, end_at, status, is_meeting, organizer_email, organizer_name) \
     VALUES ({seed.0}, 'uid-counter-1', 'Design review', '2026-11-22T10:00:00Z'::timestamptz, '2026-11-22T11:00:00Z'::timestamptz, 'confirmed', true, 'org@static.test', 'Organizer') RETURNING id";

const CALENDAR_EVENT_COUNTER_SUCCESS: Case = Case {
    seed: &[
        SEED_OWN_CALENDAR,
        SEED_OWN_MEETING_FOR_COUNTER,
        SEED_OWN_ATTENDEE,
    ],
    ..Case::new(
        "calendar_event",
        "calendar-event-counter-success",
        "success",
        "CalendarEvent/counter",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/counter",{"accountId":"{a.mailbox}","eventId":"{seed.1}","start":"2026-11-23T14:00:00Z","end":"2026-11-23T15:00:00Z"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_COUNTER_CROSS_TENANT: Case = Case {
    seed: &[SEED_FOREIGN_CALENDAR, SEED_FOREIGN_EVENT_ON_CAL0],
    absent: &["{seed.1}"],
    ..Case::new(
        "calendar_event",
        "calendar-event-counter-cross-tenant",
        "cross-tenant",
        "CalendarEvent/counter",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/counter",{"accountId":"{f.mailbox}","eventId":"{seed.1}","start":"2026-11-23T14:00:00Z","end":"2026-11-23T15:00:00Z"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_COUNTER_INVALID_INPUT: Case = Case {
    seed: &[SEED_OWN_CALENDAR, SEED_OWN_MEETING_FOR_COUNTER],
    ..Case::new(
        "calendar_event",
        "calendar-event-counter-invalid-input",
        "invalid-input",
        "CalendarEvent/counter",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/counter",{"accountId":"{a.mailbox}","eventId":"{seed.1}","start":"","end":""},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_COUNTER_DELEGATE_PERSONAL: Case = Case {
    seed: &[
        SEED_DELEGATE_FULL,
        SEED_FOREIGN_CALENDAR,
        "INSERT INTO calendar_events (calendar_id, uid, title, start_at, end_at, status) \
         VALUES ({seed.0}, 'uid-counter-dp', 'Foreign event', '2026-11-22T18:00:00Z'::timestamptz, '2026-11-22T19:00:00Z'::timestamptz, 'confirmed') RETURNING id",
    ],
    ..Case::new(
        "calendar_event",
        "calendar-event-counter-delegate-personal",
        "delegate-personal",
        "CalendarEvent/counter",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/counter",{"accountId":"{f.mailbox}","eventId":"{seed.1}","start":"2026-11-23T14:00:00Z","end":"2026-11-23T15:00:00Z"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_COUNTER_ENTITLEMENT_DENIED: Case = Case {
    seed: &[
        SEED_OWN_CALENDAR,
        SEED_OWN_MEETING_FOR_COUNTER,
        SEED_OWN_ATTENDEE,
        SEED_DENY_CALENDAR_APP,
    ],
    ..Case::new(
        "calendar_event",
        "calendar-event-counter-entitlement-denied",
        "entitlement-denied",
        "CalendarEvent/counter",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/counter",{"accountId":"{a.mailbox}","eventId":"{seed.1}","start":"2026-11-23T14:00:00Z","end":"2026-11-23T15:00:00Z"},"c1"]]}"#,
    )
};

// ---------------------------------------------------------------------------
// CalendarEvent/getShared
// ---------------------------------------------------------------------------

const CALENDAR_EVENT_GET_SHARED_SUCCESS: Case = Case {
    seed: &[
        SEED_FOREIGN_CALENDAR,
        "INSERT INTO calendar_events (calendar_id, uid, title, start_at, end_at, status, classification) \
         VALUES ({seed.0}, 'uid-shared-pub', 'Shared public event', '2026-11-22T10:00:00Z'::timestamptz, '2026-11-22T11:00:00Z'::timestamptz, 'confirmed', 'PUBLIC') RETURNING id",
        "INSERT INTO calendar_events (calendar_id, uid, title, start_at, end_at, status, classification) \
         VALUES ({seed.0}, 'uid-shared-priv', 'Secret private event', '2026-11-22T12:00:00Z'::timestamptz, '2026-11-22T13:00:00Z'::timestamptz, 'confirmed', 'PRIVATE') RETURNING id",
        "INSERT INTO calendar_acls (calendar_id, user_id, permission) VALUES ({seed.0}, {a.user}, 'read')",
        SEED_FOREIGN_EMAIL_PROBE,
    ],
    setup: SETUP_RESOURCE_LIST,
    vars: manager_email_var,
    absent: &["Secret private event"],
    ..Case::new(
        "calendar_event",
        "calendar-event-get-shared-success",
        "success",
        "CalendarEvent/getShared",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/getShared",{"accountId":"{a.mailbox}","ownerEmail":"{var.manager_email}"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_GET_SHARED_CROSS_TENANT: Case = Case {
    seed: &[SEED_FOREIGN_CALENDAR],
    absent: &["{seed.0}"],
    ..Case::new(
        "calendar_event",
        "calendar-event-get-shared-cross-tenant",
        "cross-tenant",
        "CalendarEvent/getShared",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/getShared",{"accountId":"{f.mailbox}","ownerEmail":"other@static.test"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_GET_SHARED_INVALID_INPUT: Case = Case {
    ..Case::new(
        "calendar_event",
        "calendar-event-get-shared-invalid-input",
        "invalid-input",
        "CalendarEvent/getShared",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/getShared",{"accountId":"{a.mailbox}","ownerEmail":""},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_GET_SHARED_DELEGATE_PERSONAL: Case = Case {
    seed: &[SEED_DELEGATE_FULL],
    ..Case::new(
        "calendar_event",
        "calendar-event-get-shared-delegate-personal",
        "delegate-personal",
        "CalendarEvent/getShared",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/getShared",{"accountId":"{f.mailbox}","ownerEmail":"other@static.test"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_GET_SHARED_ENTITLEMENT_DENIED: Case = Case {
    seed: &[SEED_DENY_CALENDAR_APP],
    ..Case::new(
        "calendar_event",
        "calendar-event-get-shared-entitlement-denied",
        "entitlement-denied",
        "CalendarEvent/getShared",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/getShared",{"accountId":"{a.mailbox}","ownerEmail":"other@static.test"},"c1"]]}"#,
    )
};

// ---------------------------------------------------------------------------
// CalendarEvent/setOccurrence
// ---------------------------------------------------------------------------

const SEED_OWN_RECURRING_MASTER: &str =
    "INSERT INTO calendar_events (calendar_id, uid, title, start_at, end_at, rrule, status) \
     VALUES ({seed.0}, 'uid-rec-1', 'Daily standup', '2026-11-22T10:00:00Z'::timestamptz, '2026-11-22T10:30:00Z'::timestamptz, 'FREQ=DAILY;COUNT=3', 'confirmed') RETURNING id";

// Occurrence edits must advance both event and Calendar journals.
const CALENDAR_EVENT_SET_OCCURRENCE_SUCCESS: Case = Case {
    seed: &[SEED_OWN_CALENDAR, SEED_OWN_RECURRING_MASTER],
    notify: &["calendar:{a.mailbox}"],
    ..Case::new(
        "calendar_event",
        "calendar-event-set-occurrence-success",
        "success",
        "CalendarEvent/setOccurrence",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/setOccurrence",{"accountId":"{a.mailbox}","masterId":"{seed.1}","recurrenceId":"2026-11-23T10:00:00Z","scope":"this","patch":{"title":"Moved standup"}},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_SET_OCCURRENCE_REPEAT: Case = Case {
    repeat: true,
    seed: &[SEED_OWN_CALENDAR, SEED_OWN_RECURRING_MASTER],
    notify: &["calendar:{a.mailbox}"],
    ..Case::new(
        "calendar_event",
        "calendar-event-set-occurrence-repeat",
        "repeat",
        "CalendarEvent/setOccurrence",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/setOccurrence",{"accountId":"{a.mailbox}","masterId":"{seed.1}","recurrenceId":"2026-11-23T10:00:00Z","scope":"series","patch":{"title":"Series standup"}},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_SET_OCCURRENCE_CROSS_TENANT: Case = Case {
    seed: &[
        SEED_FOREIGN_CALENDAR,
        "INSERT INTO calendar_events (calendar_id, uid, title, start_at, end_at, rrule, status) \
         VALUES ({seed.0}, 'uid-rec-ct', 'Foreign recurring', '2026-11-22T10:00:00Z'::timestamptz, '2026-11-22T10:30:00Z'::timestamptz, 'FREQ=DAILY;COUNT=3', 'confirmed') RETURNING id",
    ],
    absent: &["{seed.1}"],
    ..Case::new(
        "calendar_event",
        "calendar-event-set-occurrence-cross-tenant",
        "cross-tenant",
        "CalendarEvent/setOccurrence",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/setOccurrence",{"accountId":"{f.mailbox}","masterId":"{seed.1}","recurrenceId":"2026-11-23T10:00:00Z","scope":"this","patch":{"title":"Nope"}},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_SET_OCCURRENCE_INVALID_INPUT: Case = Case {
    seed: &[SEED_OWN_CALENDAR, SEED_OWN_RECURRING_MASTER],
    ..Case::new(
        "calendar_event",
        "calendar-event-set-occurrence-invalid-input",
        "invalid-input",
        "CalendarEvent/setOccurrence",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/setOccurrence",{"accountId":"{a.mailbox}","masterId":"{seed.1}","recurrenceId":"2026-11-23T10:00:00Z","scope":"bogus","patch":{}},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_SET_OCCURRENCE_DELEGATE_PERSONAL: Case = Case {
    seed: &[
        SEED_DELEGATE_FULL,
        SEED_FOREIGN_CALENDAR,
        "INSERT INTO calendar_events (calendar_id, uid, title, start_at, end_at, rrule, status) \
         VALUES ({seed.0}, 'uid-rec-dp', 'Foreign recurring', '2026-11-22T10:00:00Z'::timestamptz, '2026-11-22T10:30:00Z'::timestamptz, 'FREQ=DAILY;COUNT=3', 'confirmed') RETURNING id",
    ],
    ..Case::new(
        "calendar_event",
        "calendar-event-set-occurrence-delegate-personal",
        "delegate-personal",
        "CalendarEvent/setOccurrence",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/setOccurrence",{"accountId":"{f.mailbox}","masterId":"{seed.1}","recurrenceId":"2026-11-23T10:00:00Z","scope":"this","patch":{"title":"Nope"}},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_SET_OCCURRENCE_ENTITLEMENT_DENIED: Case = Case {
    seed: &[
        SEED_OWN_CALENDAR,
        SEED_OWN_RECURRING_MASTER,
        SEED_DENY_CALENDAR_APP,
    ],
    ..Case::new(
        "calendar_event",
        "calendar-event-set-occurrence-entitlement-denied",
        "entitlement-denied",
        "CalendarEvent/setOccurrence",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/setOccurrence",{"accountId":"{a.mailbox}","masterId":"{seed.1}","recurrenceId":"2026-11-23T10:00:00Z","scope":"this","patch":{"title":"Denied"}},"c1"]]}"#,
    )
};

// ---------------------------------------------------------------------------
// CalendarEvent/resourceList
// ---------------------------------------------------------------------------

const CALENDAR_EVENT_RESOURCE_LIST_SUCCESS: Case = Case {
    seed: &[
        "INSERT INTO calendars (mailbox_id, name, timezone, resource_type, capacity, booking_policy) \
         VALUES ({f.mailbox}, 'Conf Room A', 'UTC', 'room', 8, 'auto-accept') RETURNING id",
    ],
    ..Case::new(
        "calendar_event",
        "calendar-event-resource-list-success",
        "success",
        "CalendarEvent/resourceList",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/resourceList",{"accountId":"{a.mailbox}"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_RESOURCE_LIST_CROSS_TENANT: Case = Case {
    seed: &[SEED_FOREIGN_CALENDAR],
    absent: &["{seed.0}"],
    ..Case::new(
        "calendar_event",
        "calendar-event-resource-list-cross-tenant",
        "cross-tenant",
        "CalendarEvent/resourceList",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/resourceList",{"accountId":"{f.mailbox}"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_RESOURCE_LIST_INVALID_INPUT: Case = Case {
    ..Case::new(
        "calendar_event",
        "calendar-event-resource-list-invalid-input",
        "invalid-input",
        "CalendarEvent/resourceList",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/resourceList",{"accountId":"not-an-id"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_RESOURCE_LIST_DELEGATE_PERSONAL: Case = Case {
    seed: &[SEED_DELEGATE_FULL],
    ..Case::new(
        "calendar_event",
        "calendar-event-resource-list-delegate-personal",
        "delegate-personal",
        "CalendarEvent/resourceList",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/resourceList",{"accountId":"{f.mailbox}"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_RESOURCE_LIST_ENTITLEMENT_DENIED: Case = Case {
    seed: &[SEED_DENY_CALENDAR_APP],
    ..Case::new(
        "calendar_event",
        "calendar-event-resource-list-entitlement-denied",
        "entitlement-denied",
        "CalendarEvent/resourceList",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/resourceList",{"accountId":"{a.mailbox}"},"c1"]]}"#,
    )
};

// ---------------------------------------------------------------------------
// CalendarEvent/sendUpdate
// ---------------------------------------------------------------------------

const SEED_OWN_MEETING_FOR_UPDATE: &str =
    "INSERT INTO calendar_events (calendar_id, uid, title, start_at, end_at, status, is_meeting, organizer_email, organizer_name) \
     SELECT {seed.0}, 'uid-send-upd-1', 'Updated Sync', '2026-11-22T10:00:00Z'::timestamptz, '2026-11-22T11:00:00Z'::timestamptz, 'confirmed', true, email, 'Alice' \
     FROM mailboxes WHERE id = {a.mailbox} RETURNING id";

const SEED_UPDATE_GUEST: &str =
    "INSERT INTO event_attendees (event_id, email, name, role, status) \
     VALUES ({seed.1}, 'guest@static.test', 'Guest', 'required', 'needs-action') RETURNING id";

const CALENDAR_EVENT_SEND_UPDATE_SUCCESS: Case = Case {
    seed: &[
        SEED_OWN_CALENDAR,
        SEED_OWN_MEETING_FOR_UPDATE,
        SEED_UPDATE_GUEST,
    ],
    notify: &["calendar:{a.mailbox}"],
    ..Case::new(
        "calendar_event",
        "calendar-event-send-update-success",
        "success",
        "CalendarEvent/sendUpdate",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/sendUpdate",{"accountId":"{a.mailbox}","eventId":"{seed.1}"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_SEND_UPDATE_REPEAT: Case = Case {
    name: "calendar-event-send-update-repeat",
    kind: "repeat",
    repeat: true,
    ..CALENDAR_EVENT_SEND_UPDATE_SUCCESS
};
const CALENDAR_EVENT_SEND_UPDATE_CROSS_TENANT: Case = Case {
    seed: &[SEED_FOREIGN_CALENDAR, SEED_FOREIGN_EVENT_ON_CAL0],
    absent: &["{seed.1}"],
    ..Case::new(
        "calendar_event",
        "calendar-event-send-update-cross-tenant",
        "cross-tenant",
        "CalendarEvent/sendUpdate",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/sendUpdate",{"accountId":"{f.mailbox}","eventId":"{seed.1}"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_SEND_UPDATE_INVALID_INPUT: Case = Case {
    ..Case::new(
        "calendar_event",
        "calendar-event-send-update-invalid-input",
        "invalid-input",
        "CalendarEvent/sendUpdate",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/sendUpdate",{"accountId":"{a.mailbox}","eventId":"bad"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_SEND_UPDATE_DELEGATE_PERSONAL: Case = Case {
    seed: &[
        SEED_DELEGATE_FULL,
        SEED_FOREIGN_CALENDAR,
        "INSERT INTO calendar_events (calendar_id, uid, title, start_at, end_at, status) \
         VALUES ({seed.0}, 'uid-su-dp', 'Foreign event', '2026-11-22T18:00:00Z'::timestamptz, '2026-11-22T19:00:00Z'::timestamptz, 'confirmed') RETURNING id",
    ],
    ..Case::new(
        "calendar_event",
        "calendar-event-send-update-delegate-personal",
        "delegate-personal",
        "CalendarEvent/sendUpdate",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/sendUpdate",{"accountId":"{f.mailbox}","eventId":"{seed.1}"},"c1"]]}"#,
    )
};
const CALENDAR_EVENT_SEND_UPDATE_ENTITLEMENT_DENIED: Case = Case {
    seed: &[
        SEED_OWN_CALENDAR,
        SEED_OWN_MEETING_FOR_UPDATE,
        SEED_UPDATE_GUEST,
        SEED_DENY_CALENDAR_APP,
    ],
    ..Case::new(
        "calendar_event",
        "calendar-event-send-update-entitlement-denied",
        "entitlement-denied",
        "CalendarEvent/sendUpdate",
        r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/sendUpdate",{"accountId":"{a.mailbox}","eventId":"{seed.1}"},"c1"]]}"#,
    )
};

// #923. Extra IDs are directory principals. This user and their primary
// mailbox intentionally reverse the two numbers of the other real account.
// Their secondary calendar is on a different mailbox and must be excluded.
const AVAILABILITY_PEERS: &[&str] = &[
    SEED_OWN_CALENDAR,
    SEED_FOREIGN_CALENDAR,
    "UPDATE mailboxes SET hidden_from_gal=true WHERE id={a.mailbox}",
    "INSERT INTO users(id,username,domain_id,email,display_name,enabled)
     SELECT {f.mailbox},'availability-'||username,domain_id,'availability-'||email,'HiddenProbe923',true
       FROM users WHERE id={f.user}",
    "INSERT INTO mailboxes(id,user_id,domain_id,email,display_name,type,is_primary)
     SELECT {f.user},id,domain_id,email,display_name,'personal',true FROM users WHERE id={f.mailbox}",
    "INSERT INTO mailboxes(user_id,domain_id,email,display_name,type,is_primary)
     SELECT id,domain_id,'secondary-'||email,display_name,'personal',false FROM users WHERE id={f.mailbox}",
    "INSERT INTO calendars(mailbox_id,name,is_default,resource_type)
     VALUES ({f.user},'HiddenProbe923-calendar',true,'personal') RETURNING id",
    "INSERT INTO calendars(mailbox_id,name,is_default,resource_type)
     SELECT id,'HiddenProbe923-secondary',true,'personal' FROM mailboxes
      WHERE user_id={f.mailbox} AND NOT is_primary RETURNING id",
    "INSERT INTO calendar_events(calendar_id,uid,title,start_at,end_at,status,transp,classification)
     VALUES ({seed.0},'one','HiddenProbe923-self','2020-06-15 08:00Z','2020-06-15 09:15Z','confirmed','OPAQUE','PRIVATE'),
            ({seed.2},'two','HiddenProbe923-peer','2020-06-15 09:15Z','2020-06-15 09:30Z','tentative','TRANSPARENT','CONFIDENTIAL'),
            ({seed.3},'other','HiddenProbe923-other','2020-06-15 08:00Z','2020-06-15 13:00Z','confirmed','OPAQUE','PRIVATE')",
];

macro_rules! availability_request {
    ($args:expr) => {
        concat!(
            r#"{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:calendars"],"methodCalls":[["CalendarEvent/queryAvailability","#,
            $args,
            r#","slot-923"]]}"#
        )
    };
}

const AVAILABILITY_PEER: &str = availability_request!(
    r#"{"accountId":"{a.mailbox}","personIds":["{f.user}"],"windows":[{"start":"2020-06-15T09:45:00Z","end":"2020-06-15T10:15:00Z"}],"durationMinutes":30,"timeZone":"UTC"}"#
);
const AVAILABILITY_SELF: &str = availability_request!(
    r#"{"accountId":"{a.mailbox}","personIds":[],"windows":[{"start":"2020-06-16T07:45:00+08:00","end":"2020-06-16T08:15:00+08:00"}],"durationMinutes":30,"timeZone":"Asia/Shanghai"}"#
);
const AVAILABILITY_OTHER: &str = availability_request!(
    r#"{"accountId":"{f.mailbox}","personIds":[],"windows":[{"start":"2020-06-15T09:45:00Z","end":"2020-06-15T10:15:00Z"}],"durationMinutes":30,"timeZone":"UTC"}"#
);

const fn availability(name: &'static str, kind: &'static str, request: &'static str) -> Case {
    Case::new(
        "calendar_event",
        name,
        kind,
        "CalendarEvent/queryAvailability",
        request,
    )
}

const AVAILABILITY_RANKED: Case = Case {
    seed: AVAILABILITY_PEERS,
    toggles: &[("sharing.defaults", false)],
    absent: &["HiddenProbe923", "PRIVATE", "CONFIDENTIAL"],
    repeat: true,
    ..availability(
        "calendar-availability-ranked",
        "availability-ranked",
        availability_request!(
            r#"{"accountId":"{a.mailbox}","personIds":["{f.mailbox}","{f.user}"],"windows":[{"start":"2020-06-15T09:00:00Z","end":"2020-06-15T10:45:00Z","label":"ignored"}],"durationMinutes":30,"timeZone":"UTC","userIds":["{f.mailbox}"],"actorUserId":"{f.user}","maxSlots":1}"#
        ),
    )
};

const AVAILABILITY_MIXED: Case = Case {
    seed: AVAILABILITY_PEERS,
    toggles: &[("sharing.defaults", false)],
    absent: &["HiddenProbe923", "9223372036854775807", "CONFIDENTIAL"],
    ..availability(
        "calendar-availability-mixed",
        "availability-mixed",
        availability_request!(
            r#"{"accountId":"{a.mailbox}","personIds":["{f.user}",null,"{f.mailbox}","9223372036854775807"],"windows":[{"start":"2020-06-15T09:00:00Z","end":"2020-06-15T10:45:00Z"}],"durationMinutes":30,"timeZone":"UTC"}"#
        ),
    )
};

const AVAILABILITY_SELF_ONLY: Case = Case {
    seed: &[
        SEED_OWN_CALENDAR,
        "UPDATE mailboxes SET hidden_from_gal=true WHERE id={a.mailbox}",
        "INSERT INTO user_app_entitlements(user_id,app,enabled) VALUES ({a.user},'contacts',false)",
    ],
    ..availability(
        "calendar-availability-self",
        "availability-self",
        AVAILABILITY_SELF,
    )
};

const AVAILABILITY_NO_CONTACTS: Case = Case {
    seed: &[
        SEED_OWN_CALENDAR,
        SEED_FOREIGN_CALENDAR,
        "INSERT INTO user_app_entitlements(user_id,app,enabled) VALUES ({a.user},'contacts',false)",
    ],
    ..availability(
        "calendar-availability-no-contacts",
        "availability-unknown",
        AVAILABILITY_PEER,
    )
};
const AVAILABILITY_HIDDEN: Case = Case {
    seed: &[
        SEED_OWN_CALENDAR,
        SEED_FOREIGN_CALENDAR,
        "UPDATE mailboxes SET hidden_from_gal=true WHERE id={f.mailbox}",
    ],
    ..availability(
        "calendar-availability-hidden",
        "availability-unknown",
        AVAILABILITY_PEER,
    )
};
const AVAILABILITY_SUSPENDED: Case = Case {
    toggles: &[("feature.mailbox_lifecycle_retention", true)],
    seed: &[
        SEED_OWN_CALENDAR,
        SEED_FOREIGN_CALENDAR,
        "UPDATE mailbox_lifecycle SET access_state='suspended' WHERE mailbox_id={f.mailbox}",
    ],
    ..availability(
        "calendar-availability-suspended",
        "availability-unknown",
        AVAILABILITY_PEER,
    )
};
const AVAILABILITY_DISABLED: Case = Case {
    seed: &[
        SEED_OWN_CALENDAR,
        SEED_FOREIGN_CALENDAR,
        "INSERT INTO user_app_entitlements(user_id,app,enabled) VALUES ({f.user},'calendar',false)",
    ],
    ..availability(
        "calendar-availability-disabled",
        "availability-unknown",
        AVAILABILITY_PEER,
    )
};
const AVAILABILITY_REVOKED: Case = Case {
    toggles: &[("sharing.defaults", true)],
    seed: &[
        SEED_OWN_CALENDAR, SEED_FOREIGN_CALENDAR,
        "INSERT INTO calendar_acls(calendar_id,user_id,permission) VALUES ({seed.1},{a.user},'freebusy')",
    ],
    setup: &[AVAILABILITY_PEER],
    between: &["DELETE FROM calendar_acls WHERE calendar_id={seed.1} AND user_id={a.user}"],
    ..availability("calendar-availability-revoked", "availability-revoked", AVAILABILITY_PEER)
};
const AVAILABILITY_LATER: Case = Case {
    seed: &[
        SEED_OWN_CALENDAR, SEED_FOREIGN_CALENDAR,
        "INSERT INTO calendar_events(calendar_id,uid,title,start_at,end_at,all_day)
         VALUES ({seed.1},'blocked','HiddenProbe923-away','2020-06-15 00:00Z','2020-06-16 00:00Z',true)",
    ],
    toggles: &[("sharing.defaults", false)],
    ..availability(
        "calendar-availability-later", "availability-later",
        availability_request!(r#"{"accountId":"{a.mailbox}","personIds":["{f.user}"],"windows":[{"start":"2020-06-15T09:00:00Z","end":"2020-06-15T17:00:00Z"},{"start":"2020-06-16T09:45:00Z","end":"2020-06-16T10:15:00Z"}],"durationMinutes":30,"timeZone":"UTC"}"#),
    )
};
const AVAILABILITY_MAX: Case = Case {
    seed: &[SEED_OWN_CALENDAR],
    ..availability(
        "calendar-availability-max",
        "availability-max",
        availability_request!(
            r#"{"accountId":"{a.mailbox}","personIds":[null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null],"windows":[{"start":"2020-06-15T00:00:00Z","end":"2020-06-16T02:00:00Z"},{"start":"2020-06-16T02:00:00Z","end":"2020-06-16T03:30:00Z"},{"start":"2020-06-17T12:00:00Z","end":"2020-06-17T13:30:00Z"},{"start":"2020-06-18T12:00:00Z","end":"2020-06-18T13:30:00Z"},{"start":"2020-06-19T12:00:00Z","end":"2020-06-19T13:30:00Z"},{"start":"2020-06-20T12:00:00Z","end":"2020-06-20T13:30:00Z"},{"start":"2020-06-22T22:30:00Z","end":"2020-06-23T00:00:00Z"}],"durationMinutes":90,"timeZone":"UTC"}"#
        ),
    )
};
const AVAILABILITY_CROSS: Case = availability(
    "calendar-availability-cross",
    "cross-tenant",
    AVAILABILITY_OTHER,
);
const AVAILABILITY_DELEGATE: Case = Case {
    seed: &[SEED_DELEGATE_FULL],
    ..availability(
        "calendar-availability-delegate",
        "delegate-personal",
        AVAILABILITY_OTHER,
    )
};
const AVAILABILITY_DENIED: Case = Case {
    seed: &[SEED_DENY_CALENDAR_APP],
    ..availability(
        "calendar-availability-denied",
        "entitlement-denied",
        AVAILABILITY_SELF,
    )
};
const AVAILABILITY_PREFIX: Case = Case {
    seed: &[SEED_OWN_CALENDAR],
    ..availability(
        "calendar-availability-prefix",
        "availability-prefix",
        availability_request!(
            r#"{"accountId":"{a.mailbox}","personIds":[],"windows":[{"start":"2020-06-16T12:00:00Z","end":"2020-06-16T17:00:00Z"},{"start":"2020-06-17T09:30:00Z","end":"2020-06-17T10:15:00Z"},{"start":"2020-06-18T10:00:00Z","end":"2020-06-18T10:30:00Z"}],"durationMinutes":30,"timeZone":"UTC"}"#
        ),
    )
};

// ---------------------------------------------------------------------------
// Public test selectors
// ---------------------------------------------------------------------------

macro_rules! jmap_test {
    ($name:ident, $case:expr) => {
        #[tokio::test]
        async fn $name() -> Result<(), BoxError> {
            assert_eq!($case.family, "calendar_event");
            assert!($case.request.contains(CAP_CALENDARS));
            run(&$case).await
        }
    };
}

// CalendarEvent/queryAvailability
jmap_test!(
    calendar_event_query_availability_ranked,
    AVAILABILITY_RANKED
);
jmap_test!(calendar_event_query_availability_mixed, AVAILABILITY_MIXED);
jmap_test!(
    calendar_event_query_availability_self_only,
    AVAILABILITY_SELF_ONLY
);
jmap_test!(
    calendar_event_query_availability_no_contacts,
    AVAILABILITY_NO_CONTACTS
);
jmap_test!(
    calendar_event_query_availability_hidden,
    AVAILABILITY_HIDDEN
);
jmap_test!(
    calendar_event_query_availability_suspended,
    AVAILABILITY_SUSPENDED
);
jmap_test!(
    calendar_event_query_availability_disabled,
    AVAILABILITY_DISABLED
);
jmap_test!(
    calendar_event_query_availability_revoked,
    AVAILABILITY_REVOKED
);
jmap_test!(calendar_event_query_availability_later, AVAILABILITY_LATER);
jmap_test!(calendar_event_query_availability_max, AVAILABILITY_MAX);
jmap_test!(
    calendar_event_query_availability_prefix,
    AVAILABILITY_PREFIX
);
jmap_test!(calendar_event_query_availability_cross, AVAILABILITY_CROSS);
jmap_test!(
    calendar_event_query_availability_delegate,
    AVAILABILITY_DELEGATE
);
jmap_test!(
    calendar_event_query_availability_denied,
    AVAILABILITY_DENIED
);

macro_rules! invalid_availability {
    ($test:ident, $args:expr) => {
        jmap_test!(
            $test,
            availability(
                stringify!($test),
                "invalid-input",
                availability_request!($args)
            )
        );
    };
}

macro_rules! invalid_roster {
    ($test:ident, $people:literal) => {
        invalid_availability!($test, concat!(
            r#"{"accountId":"{a.mailbox}","personIds":"#, $people,
            r#","windows":[{"start":"2020-06-15T09:00:00Z","end":"2020-06-15T11:00:00Z"}],"durationMinutes":30,"timeZone":"UTC"}"#
        ));
    };
}

invalid_roster!(calendar_event_query_availability_null_array, "null");
invalid_roster!(calendar_event_query_availability_number, "[17]");
invalid_roster!(calendar_event_query_availability_noncanonical, r#"["001"]"#);
invalid_roster!(
    calendar_event_query_availability_overflow,
    r#"["9223372036854775808"]"#
);
invalid_roster!(calendar_event_query_availability_zero, r#"["0"]"#);
invalid_roster!(
    calendar_event_query_availability_nested,
    r#"[["{f.user}"]]"#
);
invalid_roster!(
    calendar_event_query_availability_duplicate,
    r#"["{f.user}",null,"{f.user}"]"#
);
invalid_roster!(
    calendar_event_query_availability_explicit_self,
    r#"[null,"{a.user}"]"#
);
invalid_roster!(calendar_event_query_availability_too_many_people, "[null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null]");
invalid_availability!(
    calendar_event_query_availability_missing_roster,
    r#"{"accountId":"{a.mailbox}","windows":[{"start":"2020-06-15T09:00:00Z","end":"2020-06-15T10:00:00Z"}],"durationMinutes":30,"timeZone":"UTC"}"#
);
invalid_availability!(
    calendar_event_query_availability_bad_zone,
    r#"{"accountId":"{a.mailbox}","personIds":[],"windows":[{"start":"2020-06-15T09:00:00Z","end":"2020-06-15T10:00:00Z"}],"durationMinutes":30,"timeZone":"HiddenProbe923/Invalid"}"#
);
invalid_availability!(
    calendar_event_query_availability_bad_duration,
    r#"{"accountId":"{a.mailbox}","personIds":[],"windows":[{"start":"2020-06-15T09:00:00Z","end":"2020-06-15T10:00:00Z"}],"durationMinutes":75,"timeZone":"UTC"}"#
);
invalid_availability!(
    calendar_event_query_availability_duration_as_text,
    r#"{"accountId":"{a.mailbox}","personIds":[],"windows":[{"start":"2020-06-15T09:00:00Z","end":"2020-06-15T10:00:00Z"}],"durationMinutes":"30","timeZone":"UTC"}"#
);
invalid_availability!(
    calendar_event_query_availability_empty_windows,
    r#"{"accountId":"{a.mailbox}","personIds":[],"windows":[],"durationMinutes":30,"timeZone":"UTC"}"#
);
invalid_availability!(
    calendar_event_query_availability_missing_offset,
    r#"{"accountId":"{a.mailbox}","personIds":[],"windows":[{"start":"2020-06-15T09:00:00","end":"2020-06-15T10:00:00Z"}],"durationMinutes":30,"timeZone":"UTC"}"#
);
invalid_availability!(
    calendar_event_query_availability_subminute,
    r#"{"accountId":"{a.mailbox}","personIds":[],"windows":[{"start":"2020-06-15T09:00:00.000000001Z","end":"2020-06-15T10:00:00Z"}],"durationMinutes":30,"timeZone":"UTC"}"#
);
invalid_availability!(
    calendar_event_query_availability_long_window,
    r#"{"accountId":"{a.mailbox}","personIds":[],"windows":[{"start":"2020-06-15T09:00:00Z","end":"2020-06-16T11:01:00Z"}],"durationMinutes":30,"timeZone":"UTC"}"#
);
invalid_availability!(
    calendar_event_query_availability_long_page,
    r#"{"accountId":"{a.mailbox}","personIds":[],"windows":[{"start":"2020-06-15T09:00:00Z","end":"2020-06-15T10:00:00Z"},{"start":"2020-06-23T09:00:00Z","end":"2020-06-23T09:01:00Z"}],"durationMinutes":30,"timeZone":"UTC"}"#
);
invalid_availability!(
    calendar_event_query_availability_overlap,
    r#"{"accountId":"{a.mailbox}","personIds":[],"windows":[{"start":"2020-06-15T09:00:00Z","end":"2020-06-15T10:00:00Z"},{"start":"2020-06-15T11:59:00+02:00","end":"2020-06-15T10:30:00Z"}],"durationMinutes":30,"timeZone":"UTC"}"#
);

// CalendarEvent/get
jmap_test!(calendar_event_get_success, CALENDAR_EVENT_GET_SUCCESS);
jmap_test!(
    calendar_event_get_cross_tenant,
    CALENDAR_EVENT_GET_CROSS_TENANT
);
jmap_test!(
    calendar_event_get_invalid_input,
    CALENDAR_EVENT_GET_INVALID_INPUT
);
jmap_test!(
    calendar_event_get_delegate_personal,
    CALENDAR_EVENT_GET_DELEGATE_PERSONAL
);
jmap_test!(
    calendar_event_get_entitlement_denied,
    CALENDAR_EVENT_GET_ENTITLEMENT_DENIED
);

// CalendarEvent/query
jmap_test!(calendar_event_query_success, CALENDAR_EVENT_QUERY_SUCCESS);
jmap_test!(
    calendar_event_query_cross_tenant,
    CALENDAR_EVENT_QUERY_CROSS_TENANT
);
jmap_test!(
    calendar_event_query_invalid_input,
    CALENDAR_EVENT_QUERY_INVALID_INPUT
);
jmap_test!(
    calendar_event_query_delegate_personal,
    CALENDAR_EVENT_QUERY_DELEGATE_PERSONAL
);
jmap_test!(
    calendar_event_query_entitlement_denied,
    CALENDAR_EVENT_QUERY_ENTITLEMENT_DENIED
);

// CalendarEvent/changes
jmap_test!(
    calendar_event_changes_success,
    CALENDAR_EVENT_CHANGES_SUCCESS
);
jmap_test!(
    calendar_event_changes_cross_tenant,
    CALENDAR_EVENT_CHANGES_CROSS_TENANT
);
jmap_test!(
    calendar_event_changes_invalid_input,
    CALENDAR_EVENT_CHANGES_INVALID_INPUT
);
jmap_test!(
    calendar_event_changes_state_mismatch,
    CALENDAR_EVENT_CHANGES_STATE_MISMATCH
);
jmap_test!(
    calendar_event_changes_delegate_personal,
    CALENDAR_EVENT_CHANGES_DELEGATE_PERSONAL
);
jmap_test!(
    calendar_event_changes_entitlement_denied,
    CALENDAR_EVENT_CHANGES_ENTITLEMENT_DENIED
);

// CalendarEvent/set
jmap_test!(calendar_event_set_success, CALENDAR_EVENT_SET_SUCCESS);
jmap_test!(calendar_event_set_repeat, CALENDAR_EVENT_SET_REPEAT);
jmap_test!(
    calendar_event_set_update_destroy,
    CALENDAR_EVENT_SET_UPDATE_DESTROY
);
jmap_test!(
    calendar_event_set_cross_tenant,
    CALENDAR_EVENT_SET_CROSS_TENANT
);
jmap_test!(
    calendar_event_set_invalid_input,
    CALENDAR_EVENT_SET_INVALID_INPUT
);
jmap_test!(
    calendar_event_set_delegate_personal,
    CALENDAR_EVENT_SET_DELEGATE_PERSONAL
);
jmap_test!(
    calendar_event_set_entitlement_denied,
    CALENDAR_EVENT_SET_ENTITLEMENT_DENIED
);

// CalendarEvent/import
jmap_test!(calendar_event_import_success, CALENDAR_EVENT_IMPORT_SUCCESS);
jmap_test!(calendar_event_import_repeat, CALENDAR_EVENT_IMPORT_REPEAT);
jmap_test!(
    calendar_event_import_cross_tenant,
    CALENDAR_EVENT_IMPORT_CROSS_TENANT
);
jmap_test!(
    calendar_event_import_invalid_input,
    CALENDAR_EVENT_IMPORT_INVALID_INPUT
);
jmap_test!(
    calendar_event_import_delegate_personal,
    CALENDAR_EVENT_IMPORT_DELEGATE_PERSONAL
);
jmap_test!(
    calendar_event_import_entitlement_denied,
    CALENDAR_EVENT_IMPORT_ENTITLEMENT_DENIED
);

// CalendarEvent/freeBusy
jmap_test!(
    calendar_event_free_busy_success,
    CALENDAR_EVENT_FREE_BUSY_SUCCESS
);
jmap_test!(
    calendar_event_free_busy_cross_tenant,
    CALENDAR_EVENT_FREE_BUSY_CROSS_TENANT
);
jmap_test!(
    calendar_event_free_busy_invalid_input,
    CALENDAR_EVENT_FREE_BUSY_INVALID_INPUT
);
jmap_test!(
    calendar_event_free_busy_delegate_personal,
    CALENDAR_EVENT_FREE_BUSY_DELEGATE_PERSONAL
);
jmap_test!(
    calendar_event_free_busy_entitlement_denied,
    CALENDAR_EVENT_FREE_BUSY_ENTITLEMENT_DENIED
);

// CalendarEvent/queryFreeSlots
jmap_test!(
    calendar_event_query_free_slots_success,
    CALENDAR_EVENT_QUERY_FREE_SLOTS_SUCCESS
);
jmap_test!(
    calendar_event_query_free_slots_midnight_adjacent,
    CALENDAR_EVENT_QUERY_FREE_SLOTS_MIDNIGHT_ADJACENT
);
jmap_test!(
    calendar_event_query_free_slots_midnight_busy,
    CALENDAR_EVENT_QUERY_FREE_SLOTS_MIDNIGHT_BUSY
);
jmap_test!(
    calendar_event_query_free_slots_working_hours,
    CALENDAR_EVENT_QUERY_FREE_SLOTS_WORKING_HOURS
);
jmap_test!(
    calendar_event_query_free_slots_cross_tenant,
    CALENDAR_EVENT_QUERY_FREE_SLOTS_CROSS_TENANT
);
jmap_test!(
    calendar_event_query_free_slots_invalid_input,
    CALENDAR_EVENT_QUERY_FREE_SLOTS_INVALID_INPUT
);
jmap_test!(
    calendar_event_query_free_slots_delegate_personal,
    CALENDAR_EVENT_QUERY_FREE_SLOTS_DELEGATE_PERSONAL
);
jmap_test!(
    calendar_event_query_free_slots_entitlement_denied,
    CALENDAR_EVENT_QUERY_FREE_SLOTS_ENTITLEMENT_DENIED
);

// CalendarEvent/rsvp
jmap_test!(calendar_event_rsvp_success, CALENDAR_EVENT_RSVP_SUCCESS);
jmap_test!(calendar_event_rsvp_repeat, CALENDAR_EVENT_RSVP_REPEAT);
jmap_test!(calendar_event_rsvp_delegate, CALENDAR_EVENT_RSVP_DELEGATE);
jmap_test!(
    calendar_event_rsvp_cross_tenant,
    CALENDAR_EVENT_RSVP_CROSS_TENANT
);
jmap_test!(
    calendar_event_rsvp_invalid_input,
    CALENDAR_EVENT_RSVP_INVALID_INPUT
);
jmap_test!(
    calendar_event_rsvp_delegate_personal,
    CALENDAR_EVENT_RSVP_DELEGATE_PERSONAL
);
jmap_test!(
    calendar_event_rsvp_entitlement_denied,
    CALENDAR_EVENT_RSVP_ENTITLEMENT_DENIED
);

// CalendarEvent/counter
jmap_test!(
    calendar_event_counter_success,
    CALENDAR_EVENT_COUNTER_SUCCESS
);
jmap_test!(
    calendar_event_counter_cross_tenant,
    CALENDAR_EVENT_COUNTER_CROSS_TENANT
);
jmap_test!(
    calendar_event_counter_invalid_input,
    CALENDAR_EVENT_COUNTER_INVALID_INPUT
);
jmap_test!(
    calendar_event_counter_delegate_personal,
    CALENDAR_EVENT_COUNTER_DELEGATE_PERSONAL
);
jmap_test!(
    calendar_event_counter_entitlement_denied,
    CALENDAR_EVENT_COUNTER_ENTITLEMENT_DENIED
);

// CalendarEvent/getShared
jmap_test!(
    calendar_event_get_shared_success,
    CALENDAR_EVENT_GET_SHARED_SUCCESS
);
jmap_test!(
    calendar_event_get_shared_cross_tenant,
    CALENDAR_EVENT_GET_SHARED_CROSS_TENANT
);
jmap_test!(
    calendar_event_get_shared_invalid_input,
    CALENDAR_EVENT_GET_SHARED_INVALID_INPUT
);
jmap_test!(
    calendar_event_get_shared_delegate_personal,
    CALENDAR_EVENT_GET_SHARED_DELEGATE_PERSONAL
);
jmap_test!(
    calendar_event_get_shared_entitlement_denied,
    CALENDAR_EVENT_GET_SHARED_ENTITLEMENT_DENIED
);

// CalendarEvent/setOccurrence
jmap_test!(
    calendar_event_set_occurrence_success,
    CALENDAR_EVENT_SET_OCCURRENCE_SUCCESS
);
jmap_test!(
    calendar_event_set_occurrence_repeat,
    CALENDAR_EVENT_SET_OCCURRENCE_REPEAT
);
jmap_test!(
    calendar_event_set_occurrence_cross_tenant,
    CALENDAR_EVENT_SET_OCCURRENCE_CROSS_TENANT
);
jmap_test!(
    calendar_event_set_occurrence_invalid_input,
    CALENDAR_EVENT_SET_OCCURRENCE_INVALID_INPUT
);
jmap_test!(
    calendar_event_set_occurrence_delegate_personal,
    CALENDAR_EVENT_SET_OCCURRENCE_DELEGATE_PERSONAL
);
jmap_test!(
    calendar_event_set_occurrence_entitlement_denied,
    CALENDAR_EVENT_SET_OCCURRENCE_ENTITLEMENT_DENIED
);

// CalendarEvent/resourceList
jmap_test!(
    calendar_event_resource_list_success,
    CALENDAR_EVENT_RESOURCE_LIST_SUCCESS
);
jmap_test!(
    calendar_event_resource_list_cross_tenant,
    CALENDAR_EVENT_RESOURCE_LIST_CROSS_TENANT
);
jmap_test!(
    calendar_event_resource_list_invalid_input,
    CALENDAR_EVENT_RESOURCE_LIST_INVALID_INPUT
);
jmap_test!(
    calendar_event_resource_list_delegate_personal,
    CALENDAR_EVENT_RESOURCE_LIST_DELEGATE_PERSONAL
);
jmap_test!(
    calendar_event_resource_list_entitlement_denied,
    CALENDAR_EVENT_RESOURCE_LIST_ENTITLEMENT_DENIED
);

// CalendarEvent/sendUpdate
jmap_test!(
    calendar_event_send_update_success,
    CALENDAR_EVENT_SEND_UPDATE_SUCCESS
);
jmap_test!(
    calendar_event_send_update_repeat,
    CALENDAR_EVENT_SEND_UPDATE_REPEAT
);
jmap_test!(
    calendar_event_send_update_cross_tenant,
    CALENDAR_EVENT_SEND_UPDATE_CROSS_TENANT
);
jmap_test!(
    calendar_event_send_update_invalid_input,
    CALENDAR_EVENT_SEND_UPDATE_INVALID_INPUT
);
jmap_test!(
    calendar_event_send_update_delegate_personal,
    CALENDAR_EVENT_SEND_UPDATE_DELEGATE_PERSONAL
);
jmap_test!(
    calendar_event_send_update_entitlement_denied,
    CALENDAR_EVENT_SEND_UPDATE_ENTITLEMENT_DENIED
);

#[tokio::test]
async fn calendar_event_set_occurrence_advances_rust_journal() {
    verify_journal(
        &CALENDAR_EVENT_SET_OCCURRENCE_SUCCESS,
        &["Calendar", "CalendarEvent"],
    )
    .await
    .unwrap();
}

async fn run_jmap_ics_case<F, Fut>(case_name: &str, body: F) -> Result<(), BoxError>
where
    F: FnOnce(
        std::net::SocketAddr,
        tokio_postgres::Client,
        setjoin_conformance::fixture::Account,
        i64,
        String,
    ) -> Fut,
    Fut: std::future::Future<Output = Result<(), BoxError>>,
{
    use setjoin_conformance::{fixture, harness::Db};
    use setjoin_http_adapters::jmap::{JmapCommands, JmapRoute, JmapServices};
    use setjoin_http_adapters::TrustedProxies;
    use setjoind::{Config, Gateway, RouteTable};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::net::TcpListener;

    let Some(db) = Db::for_case(case_name) else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, case_name).await?;
    let cal_id: i64 = owner
        .query_one(
            "INSERT INTO calendars (mailbox_id, name, timezone, is_default) VALUES ($1, 'Own Cal', 'UTC', true) RETURNING id",
            &[&a.mailbox],
        )
        .await?
        .get(0);
    let services = JmapServices::new(
        crate::common::patient_worker(db.worker.as_deref().ok_or("DB_WORKER_DSN required")?, 4)?,
        "mail.test".into(),
        52428800,
    );
    let denylist = crate::common::loaded_denylist(&db).await?;
    let exec = crate::common::patient_exec(db.app.as_deref().ok_or("DB_APP_DSN required")?, 4)?;
    let worker = Some(crate::common::patient_worker(
        db.worker.as_deref().ok_or("DB_WORKER_DSN required")?,
        1,
    )?);
    let commands = Arc::new(JmapCommands {
        tx_factory: crate::common::tx_factory_with(&exec, &worker),
        services: Some(Arc::new(services)),
        worker,
        exec,
        keys: crate::common::recovery_keys(),
        issuer: "mailserver".into(),
        denylist: Some(denylist),
    });
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: Duration::from_secs(30),
            edge_limit: None,
        },
        RouteTable::default().with(JmapRoute::new(commands)),
    )?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(gateway.serve(listener));
    let token = crate::common::recovery_token(a.user);
    let out = std::panic::AssertUnwindSafe(body(addr, owner, a, cal_id, token));
    let res = futures_util::FutureExt::catch_unwind(out).await;
    server.abort();
    let _ = server.await;
    match res {
        Ok(r) => r,
        Err(p) => std::panic::resume_unwind(p),
    }
}

async fn post_jmap(
    addr: std::net::SocketAddr,
    token: &str,
    payload: &Value,
) -> Result<Value, BoxError> {
    let resp = crate::common::send(
        addr,
        hyper::Request::builder()
            .method("POST")
            .uri("/jmap")
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(crate::common::full(serde_json::to_vec(payload)?))?,
    )
    .await;
    assert_eq!(resp.status().as_u16(), 200);
    let bytes = crate::common::body_bytes(resp).await;
    Ok(serde_json::from_slice(&bytes)?)
}

#[tokio::test]
async fn calendar_event_import_overwrite_bad_rrule_preserves_original() -> Result<(), BoxError> {
    run_jmap_ics_case("ics864-bad", |addr, owner, a, cal_id, token| async move {
        let orig_id: i64 = owner
            .query_one(
                "INSERT INTO calendar_events (calendar_id, uid, title, start_at, end_at, status) \
                 VALUES ($1, 'uid-jmap-bad', 'Original Keep', '2026-12-01T09:00:00Z'::timestamptz, '2026-12-01T10:00:00Z'::timestamptz, 'confirmed') RETURNING id",
                &[&cal_id],
            )
            .await?
            .get(0);
        let pre_state: i64 = owner
            .query_one("SELECT jmap_state FROM calendars WHERE id = $1", &[&cal_id])
            .await?
            .get(0);
        let pre_resync: i64 = owner
            .query_one(
                "SELECT count(*) FROM jmap_changes_journal WHERE mailbox_id = $1 AND datatype = 'CalendarEvent' AND op = 'resync'",
                &[&a.mailbox],
            )
            .await?
            .get(0);
        let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n\
            BEGIN:VEVENT\r\nUID:uid-jmap-bad\r\nDTSTART:20261201T120000Z\r\nDTEND:20261201T130000Z\r\n\
            SUMMARY:Bad RRULE\r\nRRULE:FREQ=DAILY;FREQ=WEEKLY\r\nEND:VEVENT\r\nEND:VCALENDAR";
        let req = serde_json::json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:calendars"],
            "methodCalls": [["CalendarEvent/import", {
                "accountId": a.mailbox.to_string(),
                "calendarId": cal_id.to_string(),
                "ics": ics,
                "strategy": "overwrite"
            }, "c1"]]
        });
        let doc = post_jmap(addr, &token, &req).await?;
        assert_eq!(doc["methodResponses"][0][0], "CalendarEvent/import", "{doc}");
        let body = &doc["methodResponses"][0][1];
        assert_eq!(body["imported"], 0, "{doc}");
        assert_eq!(body["errors"]["0"]["type"], "invalidArguments", "{doc}");
        // Fresh read after COMMIT proves original survived and no resync fired.
        let row = owner
            .query_one(
                "SELECT id, uid, title FROM calendar_events WHERE calendar_id = $1 AND uid = 'uid-jmap-bad'",
                &[&cal_id],
            )
            .await?;
        assert_eq!(row.get::<_, i64>(0), orig_id);
        assert_eq!(row.get::<_, String>(1), "uid-jmap-bad");
        assert_eq!(row.get::<_, String>(2), "Original Keep");
        let post_state: i64 = owner
            .query_one("SELECT jmap_state FROM calendars WHERE id = $1", &[&cal_id])
            .await?
            .get(0);
        let post_resync: i64 = owner
            .query_one(
                "SELECT count(*) FROM jmap_changes_journal WHERE mailbox_id = $1 AND datatype = 'CalendarEvent' AND op = 'resync'",
                &[&a.mailbox],
            )
            .await?
            .get(0);
        assert_eq!(post_state, pre_state);
        assert_eq!(post_resync, pre_resync);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn calendar_event_import_overwrite_mixed_batch() -> Result<(), BoxError> {
    run_jmap_ics_case("ics864-mix", |addr, owner, a, cal_id, token| async move {
        let bad_id: i64 = owner
            .query_one(
                "INSERT INTO calendar_events (calendar_id, uid, title, start_at, end_at, status) \
                 VALUES ($1, 'uid-mix-bad', 'Keep Bad', '2026-12-01T09:00:00Z'::timestamptz, '2026-12-01T10:00:00Z'::timestamptz, 'confirmed') RETURNING id",
                &[&cal_id],
            )
            .await?
            .get(0);
        let ok_id: i64 = owner
            .query_one(
                "INSERT INTO calendar_events (calendar_id, uid, title, start_at, end_at, status) \
                 VALUES ($1, 'uid-mix-ok', 'Old Good', '2026-12-02T09:00:00Z'::timestamptz, '2026-12-02T10:00:00Z'::timestamptz, 'confirmed') RETURNING id",
                &[&cal_id],
            )
            .await?
            .get(0);
        let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n\
            BEGIN:VEVENT\r\nUID:uid-mix-bad\r\nDTSTART:20261201T120000Z\r\nDTEND:20261201T130000Z\r\n\
            SUMMARY:Broken\r\nRRULE:FREQ=DAILY;FREQ=WEEKLY\r\nEND:VEVENT\r\n\
            BEGIN:VEVENT\r\nUID:uid-mix-ok\r\nDTSTART:20261202T120000Z\r\nDTEND:20261202T130000Z\r\n\
            SUMMARY:Replaced Good\r\nEND:VEVENT\r\nEND:VCALENDAR";
        let req = serde_json::json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:calendars"],
            "methodCalls": [["CalendarEvent/import", {
                "accountId": a.mailbox.to_string(),
                "calendarId": cal_id.to_string(),
                "ics": ics,
                "strategy": "overwrite"
            }, "c1"]]
        });
        let doc = post_jmap(addr, &token, &req).await?;
        let body = &doc["methodResponses"][0][1];
        assert_eq!(body["imported"], 1, "{doc}");
        assert!(body["errors"]["0"].is_object(), "{doc}");
        let kept = owner
            .query_one(
                "SELECT id, title FROM calendar_events WHERE calendar_id = $1 AND uid = 'uid-mix-bad'",
                &[&cal_id],
            )
            .await?;
        assert_eq!(kept.get::<_, i64>(0), bad_id);
        assert_eq!(kept.get::<_, String>(1), "Keep Bad");
        let replaced = owner
            .query_one(
                "SELECT id, title FROM calendar_events WHERE calendar_id = $1 AND uid = 'uid-mix-ok'",
                &[&cal_id],
            )
            .await?;
        assert_ne!(replaced.get::<_, i64>(0), ok_id);
        assert_eq!(replaced.get::<_, String>(1), "Replaced Good");
        Ok(())
    })
    .await
}

#[tokio::test]
async fn calendar_event_set_create_ignores_replace_map_property() -> Result<(), BoxError> {
    run_jmap_ics_case("ics864-set", |addr, owner, a, cal_id, token| async move {
        let orig_id: i64 = owner
            .query_one(
                "INSERT INTO calendar_events (calendar_id, uid, title, start_at, end_at, status) \
                 VALUES ($1, 'uid-no-ow', 'Stay Intact', '2026-12-03T09:00:00Z'::timestamptz, '2026-12-03T10:00:00Z'::timestamptz, 'confirmed') RETURNING id",
                &[&cal_id],
            )
            .await?
            .get(0);
        let req = serde_json::json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:calendars"],
            "methodCalls": [["CalendarEvent/set", {
                "accountId": a.mailbox.to_string(),
                "create": {
                    "k1": {
                        "calendarId": cal_id.to_string(),
                        "uid": "uid-no-ow",
                        "title": "Attempt Overwrite",
                        "start": "2026-12-03T12:00:00Z",
                        "end": "2026-12-03T13:00:00Z",
                        "replaceMap": {"calendarId": cal_id, "byUid": {"uid-no-ow": [orig_id]}}
                    }
                }
            }, "c1"]]
        });
        let doc = post_jmap(addr, &token, &req).await?;
        assert!(
            doc["methodResponses"][0][1]["notCreated"]["k1"].is_object(),
            "ordinary create must not overwrite: {doc}"
        );
        let row = owner
            .query_one(
                "SELECT id, title FROM calendar_events WHERE calendar_id = $1 AND uid = 'uid-no-ow'",
                &[&cal_id],
            )
            .await?;
        assert_eq!(row.get::<_, i64>(0), orig_id);
        assert_eq!(row.get::<_, String>(1), "Stay Intact");
        Ok(())
    })
    .await
}
