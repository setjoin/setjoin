# Calendar and DAV over HTTP (F17, #296)

`setjoin-calendar` depends only on foundation crates, and no other family crate
depends on it. Slice 1 (`calendar-booking`, #296) holds the booking pages, the
batch free/busy query and the webcal subscription list/delete/create; slice 2
(`contacts`, #297) is the contacts CSV/vCard import and export; CalDAV/CardDAV
(`dav`, #426/#427) is the third slice of the inventory. CalDAV and CardDAV are ON (#426/#427), completing all F17 HTTP slices.

`src/http` owns booking and subscription requests, contacts, CalDAV and
CardDAV. The gateway installs `TxFactory`, the booking worker store,
object storage, and a subscription kick when the worker is enabled. Worker
ticks live in `src/worker`. Schedules and database connections stay in the
gateway. `cargo test -p setjoin-calendar --test domain_seams` exercises
these interfaces without network access. `http_operations` verifies that
Calendar and Contacts return a 503 Problem with the request ID when
operation-ID generation fails, before starting a command.

## Contract

A subscription refresh replaces the last imported snapshot only for a complete
UTF-8 calendar with balanced component boundaries. A valid empty calendar clears
previous events. Malformed bytes, an HTML response and truncated components
preserve existing rows and record a failed attempt. See the `subscription_sync`
gateway target for both scheduled refresh and immediate refresh.

- Authenticated routes act for the verified token's user and primary mailbox only;
  request fields name targets (`id`, calendar ids) and never grant authority.
  Ownership sits in the same statement as every write (R3).
- A booking page field rejected by a database CHECK constraint returns HTTP 400 through the owner write route.
- Owner page writes call `booking_page_upsert` or `booking_page_delete` in
  one statement. Public booking reducers self-scope by slug or token
  hash on the worker credential. Disabled, unknown and unavailable pages
  return the same 404 Problem.
- Subscribe and unsubscribe use canonical calendar reducers
  (`calendar_subscription_create` / `calendar_subscription_delete` in
  `sql/reducers/calendar_subscriptions.sql`): create inserts the mirrored
  calendar and `calendar_subscriptions` row atomically; delete locks
  mailbox → calendar in canonical order before deleting the owned subscription
  calendar (#205, #481).
- Free/busy requires the caller's primary mailbox and calendar authority.
  `calendar_free_busy_multi` resolves calendar IDs in user then room order.
  The handler preserves one result per input. Known rows have an interval
  array. Unknown rows contain only `state` and null `intervals`. See
  [shared scheduling](../../../../sql/DOX.md#shared-scheduling-v019).
  An unavailable or disabled `feature.caldav` returns a 404 Problem. Entitlement
  denial returns 403 and calls `audit_app_blocked`. Both this endpoint and
  booking use the shared RFC 3339 parser. A malformed timestamp, including a
  decimal comma, returns a 400 Problem before any business write. Free/busy
  requires increasing bounds no more than 366 days apart.
- The verification link, owner heads-up and the confirm iMIP invite are
  built in `src/booking_mail.rs`, stored as content-addressed objects and
  queued with one plain `INSERT` on the worker credential. Confirm sends them
  detached from the request. Public booking rejects unparseable addresses (`400
  invalid email`) and non-RFC3339 start timestamps (`400 invalid start`),
  coalesces omitted/null `answers` to `{}`, and `booking_mail` refuses to store
  or queue empty MIME payloads (#205).
- JMAP and Agent Access both use `src/imip.rs` after the calendar mutation
  commits. The gateway binds `RequestMailQueue` to the verified request
  actor and app credential. The sender must resolve to the actor or a
  mailbox granting `send_as` or `full_access`. Calendar checks the exact
  seven headers and 10 MiB limit, discards invalid recipients, and refuses
  an empty recipient set. Only the content-addressed upload can retry.
  JMAP enqueues once per revision after storage and rechecks shared writes.
  The writer sends as themselves with the owner as ORGANIZER and the writer
  in SENT-BY. Timed invitations render both instants in the named Jiff zone
  for human text and TZID fields. Unrecognized and empty zones display
  UTC instants. RECURRENCE-ID remains UTC. A writer who is an attendee
  remains in the envelope and To header.
- `src/ical_wire.rs` renders organizer and attendee lines for booking and
  iMIP. It strips ASCII controls from parameters and quotes empty values
  and delimiters. A delegated organizer's `SENT-BY` always quotes the
  `mailto:` address. CalDAV and iMIP share the check for a single RRULE
  content line starting with `FREQ`. Booking and CalDAV escape carriage
  returns and fold after 75 content bytes. iMIP drops carriage returns and
  counts the continuation space toward each line's 75-byte limit.
- `POST /calendar/subscriptions` (#298) is ON: the detached first fetch is the
  gateway's `SyncKick` (`crates/http-adapters/src/subscription_sync.rs`), which the
  gateway installs only when that worker runs in Rust; without it the route still
  commits the subscription row and returns 201 without an immediate worker kick.
- The `calendar-subscription-sync` worker (`src/worker/subscription_sync.rs`,
  parser in `setjoin-calendar-format`) runs every 15 minutes with up to
  3 minutes of jitter. It claims 20
  due rows (`FOR UPDATE SKIP LOCKED`, stamped in the claim), uses conditional GET, 5
  redirects each re-validated, 5 MiB cap, reducer plus bookkeeping in one
  transaction. The fetch is SSRF-safe: a resolver that returns public addresses
  only, a literal-address check per hop, no proxy, every failure the one text
  `couldn't reach that URL`. Starts only with `RUST_WORKERS_ON=calendar-subscription-sync`
  with the workers subsystem selected. Zones come from the host
  zoneinfo through `tz-rs`. No
  `Accept-Encoding: gzip` is sent.
- The `booking-expiry` worker (`src/worker/booking_expiry.rs`) runs
  `SELECT booking_expire_due()` every ten minutes on the worker credential; it
  starts only with `RUST_WORKERS_ON=booking-expiry`.

## Contacts slice (`contacts`, #297)

- `src/http/contacts.rs` dispatches `csv-preview`, `csv-import`, `vcf-import`,
  `csv-export` and `vcf-export` under `/api/contacts/import/*` and
  `/api/contacts/export/*`. CSV mapping and projection live in
  `src/http/contacts_csv.rs`. The vCard parser and serializer live in
  `src/http/contacts_vcard.rs`. Statements live in `src/contacts.rs`.
  Exports use [CSV record and formula escaping](../../contracts/DOX.md#csv-records)
  on data rows and keep the header literal. vCard uses the same UTF-8
  line folding as booking and CalDAV.
- The contacts entitlement gate checks every operation. Denial or a failed
  lookup produces 403 and `audit_app_blocked`. Reads verify address-book
  ownership. Each write repeats the verified mailbox predicate.
- Validate multipart fields and uploaded CSV or vCard text as UTF-8 before
  mutation. Require unique field names and a single file. Mapping uses exact
  property names and integer indexes. Each import row runs independently.
  A row failure produces a generic import error. Accepted rows have contact
  journal entries. `notify_contact_state` runs once after a nonempty import
  and bumps the address book state.

## Verification

Run `cargo test --locked -p setjoind --test suite_calendar_mail -- calendar::`
and use the `contacts::` filter for import and export. Use the assigned
disposable database and isolated test pools. Tests send real requests,
including initial and repeated operations. They check responses, both
accounts' full rows, state, journal, audit, notifications, object-store
requests and queued mail where applicable. Booking inputs use a future
Monday. Assertions bind that date to the returned slots, stored appointments
and rendered messages.

Worker tests cover booking expiry and subscription sync against an isolated
feed. `booking_expiry_startup::` and `subscription_sync_startup::` run in
`--test suite_misc`.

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
all-day values, timezone data, folded UTF-8 and detached occurrences.
The projection includes organizer, attendees and VTODO priority, completion
and due fields when present. REPORT accepts calendar-query and
calendar-multiget for owned masters. Sync uses `caldav_changes` with the collection owner's mailbox GUC.
Free/busy returns VFREEBUSY for the owned target under the caller's primary
mailbox. The complete interval list must decode before rendering. Foreign
targets return an empty multistatus for free/busy. An explicit unknown
availability result also withholds the CalDAV response element. Only
known coverage can produce VFREEBUSY. Empty PUT time zones persist as UTC.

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
Recurrence parsing rejects comma RECURRENCE-ID and takes the first VALUE/TZID
parameter. A date-only VTODO uses the all-day projection.

PUT and DELETE use the canonical `jmap_calendar_event_set_*` reducers.
The publication statement checks collection ownership. The transaction uses
user scope. With no mailbox GUC, `journal_op` skips the
mailbox journal. Calendar state and notifications still advance. A committed
command must explicitly acknowledge the requested master ID or creation key,
with no per-item failure. Rejection or missing accounting returns a 500
Problem. No failed master request reconciles detached occurrences. Occurrence
patches remain independent best-effort writes. PUT loads existing detached
occurrences and validates each recurrence ID before changing a series.
Each master or occurrence transaction reads the owned master ETag before
COMMIT. A failed version read rolls back that transaction.
An uncertain COMMIT returns 503 without an operation ID.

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

## CardDAV HTTP slice (#427)

The [CardDAV contract](carddav.DOX.md) covers personal contacts, directory
visibility, serialization, transaction accounting and live-client tests.

## Ownership checks (#512)

- `subscription_count(exec, actor)` counts rows under the caller's user scope.
- `timezone_catalog` returns a calendar ID for the composite cache key.
- `gal_users` exposes a manager's name only when `directory_visible_users`
  includes that manager for the verified caller.
- Coverage includes `bins/setjoind/tests/secfix6.rs`, `caldav` and `carddav`.
