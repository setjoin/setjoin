# CalDAV requests and verification

## CalDAV HTTP slice (#426)

`src/http/dav_wire.rs` shares DAV mount matching, decoded paths, response
headers, body errors and collection deltas. [HTTP wire](../../http-wire/DOX.md)
escapes XML text. `/caldav/` and `/carddav/` live outside `/api`.
`src/http/caldav/mod.rs` dispatches by HTTP method. DAV uses `DavBasicAuth`,
`authorize_basic_member` and `DavBasicAuth::authenticate_negotiate` with
terminal session admission. Each request uses verified user authority.
Calendar entitlement denial produces 403 and a best-effort audit.

GET selects the owned master. Detached occurrences share its URI.
`src/http/caldav/ical.rs` renders VEVENT, VTODO and stored VJOURNAL, including
all-day values, timezone data and folded UTF-8. Both VEVENT and VTODO
include stored RDATE and EXDATE values. Only a VEVENT with an RRULE
projects detached occurrences. A timed zero-length event omits DTEND.
A moved event keeps its DTSTART zone and original RECURRENCE-ID. When an
end falls in the second occurrence of a repeated local time, GET and REPORT
write DTEND in UTC. An unchanged PUT then preserves the full interval
under the first-occurrence rule in RFC 5545 section 3.3.5.
The projection includes organizer, attendees with explicit RSVP preferences,
resource roles as NON-PARTICIPANT and VTODO priority, completion and due
fields when present. REPORT accepts calendar-query and
calendar-multiget for owned masters. Sync uses `caldav_changes` with the collection owner's mailbox GUC.
Free/busy returns VFREEBUSY for the owned target under the caller's primary
mailbox. The complete interval list must decode before rendering. Foreign
targets return an empty multistatus for free/busy. An explicit unknown
availability result also withholds the CalDAV response element. Only
known coverage can produce VFREEBUSY. Empty PUT time zones persist as UTC.

A calendar-query without a time-range lists masters. A bounded query matches
effective occurrences, including moves, and returns the master URI once.
Supply one increasing pair of UTC `YYYYMMDDTHHMMSSZ` bounds. A single bound or
multiple ranges return 403 with `CALDAV:supported-filter`. An empty, malformed,
equal or reversed pair returns 400. Free/busy also rejects invalid bounds.
GET and DAV properties use the stored master ETag. A missing legacy tag is
omitted from GET and unavailable as a property. [Webcal refresh](DOX.md#contract)
updates the resource tag when an occurrence changes. The gateway test
`webcal_resource_tags_and_report_ranges` checks the resource, stale conditional
deletion and the original, moved and excluded ranges.

GET, PROPFIND and REPORT require complete results. A failed calendar,
event, attendee, detached occurrence, timezone or free/busy read returns
a 500 Problem with the request ID and no event, multistatus or sync token.
A missing event still returns 404 on GET. Multiget ignores missing hrefs.
Sync accepts only a complete change set from the selected mailbox.

PROPFIND lists up to 500 masters unless Depth is `0`. A resource path selects
the master and its overrides. Malformed XML uses allprop. Foreign collections
and resources return an empty multistatus. OPTIONS ignores body and target
ownership. XML input is limited to 1 MiB and iCalendar input to 10 MiB. Problem
responses for oversized bodies use the stripped DAV path and negotiated
language. The tests send the complete oversized bodies.

PUT accepts the advertised VEVENT and VTODO components. A VJOURNAL or other
parsed, unsupported component returns 403 with the DAV
`supported-calendar-component` precondition before any reducer call.
The [shared parser](../../calendar-format/DOX.md) accepts one master with
RRULE or RDATE when exceptions are present. PUT returns 400 for ambiguous
masters, repeated or malformed RECURRENCE-ID, duplicate original instants
after offset conversion, incomplete date lists or invalid attendee roles.
It takes the first VALUE and TZID in either order, including on VEVENT
DTSTART and DTEND. Quoted delimiters remain part of the parameter value.
A missing ROLE means required and NON-PARTICIPANT means resource.
A date-only VTODO uses the all-day projection.

PUT and DELETE use the canonical `jmap_calendar_event_set_*` reducers.
The publication statement checks collection ownership. The transaction uses
user scope. Without a mailbox GUC, `journal_op` skips the invoker's master
write. The worker-owned occurrence reducer runs as `SECURITY DEFINER`.
A changed occurrence journals the master update, any detached row change
and the calendar state bump under the owning mailbox. A no-op occurrence
adds no journal rows. Calendar state and notifications still advance for
the master write. A committed
command must explicitly acknowledge the requested master ID or creation key,
with no per-item failure. Rejection or missing accounting returns a 500
Problem. PUT locks the owned version and reads the current master and detached
rows under the same locks before any mutation. It applies the master,
attendee roster and occurrence patches in one transaction. Before COMMIT
it verifies the saved master, each occurrence receipt, all required exclusions,
the exact detached slots and the final ETag. Unexpected exclusions or any
other failure roll back the entire PUT.
An unsatisfied conditional write returns 412. A conflicting unconditional
write or a replacement that would drop existing exceptions returns 409.
PUT accepts RDATE values, resolves DURATION to an event end or task due
time and preserves task priority, progress and completion time.
An uncertain COMMIT returns 503 without an operation ID.

An unchanged EXDATE without a detached row survives the master update
without an occurrence call. A detached cancellation for the same slot
also preserves it on an RDATE-only task without a duration.
A new exclusion needs a positive occurrence interval.
A moved occurrence requires its detached component on PUT. A bare EXDATE
cannot cancel it. Send the original RECURRENCE-ID with `STATUS:CANCELLED`
to cancel a visible move. PUT returns 409 if a stored or incoming move
would be hidden by the current or replacement projection, including a
VTODO or RDATE-only VEVENT. The [mounted round trips](../../../bins/setjoind/tests/caldav_oracle/roundtrip.rs)
exercise these cases, conditional writes and owner isolation. Run
`cargo test --locked -p setjoind --test caldav -- --test-threads=1 caldav_oracle::roundtrip::`
from `server/` on the disposable database.

`MKCALENDAR` creates one collection directly under the calendar home. It
requires mailbox mutation authority and calls `caldav_create_calendar`.
Success returns 201 and `Location`.
Nested paths return 403. Scheduling POST and HEAD return 405. CalDAV writes
leave the outbound mail queue unchanged. DELETE requires exactly one reducer
row confirming destruction of the requested event with no refusals. Missing
or malformed evidence fails the interactive transaction before commit. The
[destruction test](../../../bins/setjoind/tests/caldav_oracle/mod.rs) corrupts
the result after deletion and verifies event, state and notification rollback.

`CalDavRoute::new` warms the process-local timezone cache. Calendar ID and
TZID jointly identify each definition. Only the request pool reads it under
verified ownership. The shared hub or direct listener receives
`timezone_changed`, replaces the catalog and clears old entries. Shutdown
or last-owner drop stops the task. A failed or incomplete catalog refresh
invalidates cached entries so requests use the verified owner's database view.
Tests cover stale reads before notification, normal and incomplete refreshes
and isolation of a matching TZID in another calendar.

Cut the transport on both sides of COMMIT. Require a 503 with the request
ID, verify both users' state and check the exact durable effect without
replaying the write.

The [live CalDAV tests](../../../tests/conformance/caldav/README.md) include
python-caldav through both the gateway and production executable. They check
the complete XML response, iCalendar bytes, generated DTSTAMP within the
request interval, actual framing, effects and audit. The executable
installs the route from `feature.caldav`, warms the cache and subscribes to
timezone changes. Database fault controls exercise per-item rejections,
missing audit or notifications, and duplicate state increments.
