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
UTF-8 calendar with balanced component boundaries and a complete parse. A valid
empty calendar clears previous events. A partial parse, missing exception,
malformed exclusion, invalid attendee role, HTML response or truncated
component leaves the previous events and HTTP validators intact and records
a failed attempt. The structural checks and [shared calendar parser](../../calendar-format/DOX.md)
consume one continuation space or tab. Webcal requires an RRULE for
detached occurrences because subscription storage cannot represent an
RDATE-only series with overrides.

The worker resolves the subscription, URL, owner, calendar and mailbox before
fetching. Each claim advances the subscription's `updated_at` timestamp. The
last claim wins. Only its matching row may commit a failure, a conditional
304 result or a full replacement. A superseded or deleted claim cannot update
events, status or validators. An immediate kick ignores old validators and
keeps the creation-time `last_fetch_at`.

[`calendar_subscription_refresh`](../../../../sql/reducers/calendar_subscription_refresh.sql)
requires the worker credential. It locks mailbox, calendar and subscription
in order. A UID has one master and its live moves share that UID, keyed by
original recurrence instant. Each moved or cancelled slot joins the explicit
EXDATEs. A cancellation has no live detached row. Removed exceptions disappear
on the next full feed. An override-only edit rotates the master ETag. Identical
replays preserve event IDs, tags, timestamps, calendar state and journal.
A changed snapshot advances calendar state and emits one `events_synced`
notification and one CalendarEvent resync marker. The worker commits the
HTTP validators in the same transaction. See the `subscription_sync` gateway
target and [pgTAP](../../../../sql/tests/calendar_subscription_refresh.pg).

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
  in SENT-BY. A writer who is an attendee remains in the envelope and To header.
  From and To quote display names containing RFC 5322 specials independently
  of calendar CN parameters. A comma in a name stays part of one mailbox
  when importing a REQUEST, CANCEL or COUNTER.
  Timed invitations use the named Jiff zone for human text and TZID fields
  and emit a matching `VTIMEZONE` before `VEVENT`. UTC, unrecognized and
  empty zones use UTC instants without `VTIMEZONE`. Timed `RECURRENCE-ID`
  values use UTC. All-day invitations omit `VTIMEZONE` and preserve the
  original civil date in `RECURRENCE-ID;VALUE=DATE`.
- `src/ical_wire.rs` renders organizer and attendee lines for booking and
  iMIP. It strips ASCII controls from parameters and quotes empty values
  and delimiters. A delegated organizer's `SENT-BY` always quotes the
  `mailto:` address. CalDAV and iMIP validate the single-line ASCII RRULE,
  emit its sole supported `FREQ` first and preserve the remaining parts in
  order. Invalid rules are omitted. Booking invitations render both timed
  endpoints in the page's named zone, falling back to UTC for unknown or
  empty zones. All-day dates keep their civil dates. Booking and CalDAV escape carriage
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

- [Contacts](src/http/contacts.rs) handles CSV preview at
  `/api/contacts/import/csv/preview`. Under `/api/contacts/`, POST to
  `import/csv` or `import/vcf` and GET `export/csv` or `export/vcf`.
  CSV mapping and projection live in
  `src/http/contacts_csv.rs`. The vCard parser and serializer live in
  `src/http/contacts_vcard.rs`. Statements live in `src/contacts.rs`.
  Exports use [CSV record and formula escaping](../../contracts/DOX.md#csv-records)
  on data rows and keep the header literal. vCard uses the same UTF-8
  line folding as booking and CalDAV. Unfolding removes one leading space
  or tab per continuation. Split N and ADR at unescaped semicolons and
  CATEGORIES at unescaped commas before decoding text. Escape each field
  separately on export. Imports retain all seven ADR slots. The
  [personal CardDAV API](carddav.DOX.md#personal-addressbook-query)
  additionally writes CATEGORIES and filters by projected vCard values.
- The contacts entitlement gate checks every operation. Denial or a failed
  lookup produces 403 and `audit_app_blocked`. Reads verify address-book
  ownership. Each write repeats the verified mailbox predicate.
- Validate multipart fields and uploaded CSV or vCard text as UTF-8 before
  mutation. Require unique field names and a single file. Mapping uses exact
  property names and integer indexes. Each import row runs independently.
  Accepted rows have contact journal entries. If any row succeeds, the
  handler calls `notify_contact_state` once to advance address book state.
- Bulk vCard import splits a file into `BEGIN:VCARD` / `END:VCARD` blocks.
  Use a bare `BDAY:YYYYMMDD`. With `overwrite`, one unsupported `BDAY`
  rejects the card before replacement, even if another `BDAY` is valid.
  This includes empty, yearless, grouped and parameterized birthdays.
  The HTTP 200 receipt lists the UID in `errors` without incrementing
  `imported` or `skipped`. Other cards can still succeed. Omitting `BDAY`
  allows replacement without a birthday. Other strategies ignore unsupported
  birthdays.

## Personal address book and calendar sync

[A15 Stage A (#1016)](../mail/src/personal_sync.rs) runs in memory as
`setjoin_calendar::personal_sync`. Local comparisons report display and export
differences separately for up to 64 contact groups, recurrence, one reminder
and the original named time zone. Ambiguous or nonexistent starts fail closed.

Supply a fresh scoped device grant and matching protocol for each sync operation.
Removal closes the enrollment session. Divergent stale edits and deletes require
review. A committed tombstone permanently blocks replacement of that item.

The caller owns grant lookup, enrollment rotation and durable state. Remote unit
lane from `server/` runs `cargo test --locked -p setjoin-calendar --lib personal_sync::`.
Live Outlook Classic, native client and server comparisons remain unverified.

### Recurring UID and free/busy isolation (#1564, #1016)

The [in-memory guard](src/recurrence_uid_guard.rs) checks a complete decoded
timed series against a live tenant, owner mailbox, calendar and exact UID.
It keeps the master and detached components, indexing EXDATEs and exceptions
by original UTC start under the master's DST policy. Supply fresh server
authority on each call. Only authorized same-tenant viewers receive clipped
intervals with Free, Busy, Tentative or OOF. Missing or revoked access and
incomplete reads return an error. Protocol handlers and storage are unchanged.

### Classic delegate meeting identities (A11 and EX13-16 Stage B, #1057, #1564)

The [delegate guard](src/delegate_uid_guard.rs) resolves one decoded timed
meeting for a verified member. Supply the current tenant, owner, owner mailbox,
calendar and generation independently of the request. Rotate the generation on
ownership or ACL changes. Each read needs one live calendar grant for the
viewer and their mailbox, plus one complete series. Preserve duplicate lookup
results and property occurrences. Ambiguity, foreign rows, revoked or expired
grants and incomplete reads all deny access. Private items anywhere in the
series require private read permission.

UID bytes stay case-sensitive. The master has no RECURRENCE-ID. Instances use
the original UTC start under the master's DST policy, including moves and
cancellations. The returned key grants no further access. The caller must
protect each read against concurrent revocation. This in-memory check adds
no protocol routes or storage changes.

### EWS recurrence write fence (EX13-16, #1564)

The [preflight](src/ews_recurrence_fence.rs) compares complete source and
target expansions by exact UID and original UTC start. EXDATEs and detached
changes must be unique, disjoint and preserved, including moves and cancellations.
Supply the live tenant, company, mailbox and calendar grant and verified migration
checkpoint on every attempt. Both freezes block writes. The caller rechecks
revocation and version at commit and owns the journal.

## vCard exchange (U05 Stage A #1018)

[Calendar’s in-memory planner](src/vcard_exchange.rs) checks one
tenant, mailbox, address book and contact. A public UID and selected name,
company, title, phone list and caller-verified photo reference round-trip
through the [contacts reader](src/http/contacts_vcard.rs).
Chinese and English previews supply empty labels and photo descriptions.
Private notes stay out. Replacements and clears require per-field choices.

No uploads, image fetches, writes or delivery. Outlook Classic comparison
remains unverified. Focused lane from `server/` is
`cargo test --locked -p setjoin-calendar --lib vcard_exchange::tests`.

## Organization address maps

[U06 Stage A (#1019)](src/org_address_map.rs) lives in
`setjoin-calendar`, the [Contacts owner](#contacts-slice-contacts-297).
The in-memory planner names the approved HTTPS host and discloses whether
it receives the selected postal address or coordinates. Open rechecks the
tenant, member, selection, approved template, connectivity and availability.
Change the selection ID on edits or reselection. Cancellation, offline use
and missing, disabled or unavailable services leave a valid address copyable.

Synthetic unit cases follow the [Webmail contract](../../../../webmail/DOX.md#organization-address-maps-1019).
Live policy, navigation, isolated provider calls and Outlook Classic comparison
remain unverified.

## Verification

Run `cargo test --locked -p setjoind --test suite_calendar_mail -- calendar::`
and use the `contacts::` filter for import and export. The
[overwrite case](../../../bins/setjoind/tests/contacts.rs) checks failed replacements,
mixed results and a leap-day export by the surviving contact ID. Use the assigned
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

The [CalDAV contract](caldav.DOX.md#caldav-http-slice-426) covers request validation,
collection changes, locked recurrence updates, detached occurrence limits,
transaction outcomes and mounted GET-to-PUT tests. The
[round trips](../../../bins/setjoind/tests/caldav_oracle/roundtrip.rs) check
moved occurrences in London across seasons and in New York during the
repeated hour. They compare GET and REPORT with expected wire data, check
stored UTC instants and replay the unchanged GET with its ETag.

## CardDAV HTTP slice (#427)

The [CardDAV contract](carddav.DOX.md) covers personal contacts, directory
visibility, serialization, transaction accounting and live-client tests.

## Ownership checks (#512)

- `subscription_count(exec, actor)` counts rows under the caller's user scope.
- `timezone_catalog` returns a calendar ID for the composite cache key.
- `gal_users` exposes a manager's name only when `directory_visible_users`
  includes that manager for the verified caller.
- Coverage includes `bins/setjoind/tests/secfix6.rs`, `caldav` and `carddav`.
