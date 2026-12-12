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

- Authenticated routes act for the verified token's user and primary mailbox only;
  request fields name targets (`id`, calendar ids) and never grant authority.
  Ownership sits in the same statement as every write (R3).
- A booking page field rejected by a database CHECK constraint returns HTTP 400 through the owner write route.
- Reducers keep the logic. Owner page writes call Go's own `booking_page_upsert` /
  `booking_page_delete` in one receipted statement (Go's whole transaction is that
  one call). The public routes call `booking_page_public_get`, `booking_slots`,
  `booking_create`, `booking_confirm` and `booking_cancel` as one autocommit
  statement on the worker credential, like Go's pool: the reducers self-scope by
  slug and token hash (`feature.booking_pages` OFF, an unknown slug and a disabled
  page all answer the same bare 404).
- Subscribe and unsubscribe use canonical calendar reducers
  (`calendar_subscription_create` / `calendar_subscription_delete` in
  `sql/reducers/calendar_subscriptions.sql`): create inserts the mirrored
  calendar and `calendar_subscriptions` row atomically; delete locks
  mailbox → calendar in canonical order before deleting the owned subscription
  calendar (#205, #481).
- Free/busy calls `calendar_free_busy_multi` on the request credential without a
  tenant GUC with the caller's primary mailbox, resolving email from
  `calendars.mailbox_id` (#205). Go mounted it only while
  `feature.caldav` is on and behind the calendar entitlement; when `feature.caldav`
  is off (or its lookup fails) the adapter returns Go's unregistered 404, and an
  entitlement denial returns Go's 403 plus `audit_app_blocked`.
- Mail: the verification link, owner heads-up and the confirm iMIP invite are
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
  The queue receives one request after successful storage.
- `src/ical_wire.rs` shares address and parameter encoding between the
  mail renderers. Booking and CalDAV escape carriage returns and fold
  after 75 bytes. iMIP drops carriage returns and counts the continuation
  space toward each line's 75-byte limit.
- `POST /calendar/subscriptions` (#298) is ON: the detached first fetch is the
  gateway's `SyncKick` (`crates/http-adapters/src/subscription_sync.rs`), which the
  gateway installs only when that worker runs in Rust; without it the route still
  commits the subscription row and returns 201 without an immediate worker kick.
- The `calendar-subscription-sync` worker (`src/worker/subscription_sync.rs`,
  parser in `setjoin-calendar-format`) ports Go's `calendarsync.Worker`: 15 min + up to 3 min jitter, claim 20
  due rows (`FOR UPDATE SKIP LOCKED`, stamped in the claim), conditional GET, 5
  redirects each re-validated, 5 MiB cap, reducer plus bookkeeping in one
  transaction. The fetch is SSRF-safe: a resolver that returns public addresses
  only, a literal-address check per hop, no proxy, every failure the one text
  `couldn't reach that URL`. Starts only with `RUST_WORKERS_ON=calendar-subscription-sync`
  and `GO_WORKERS_OFF=calendar-subscription-sync`. Zones come from the host
  zoneinfo through `tz-rs`, like Go without embedded tzdata. Divergence: no
  `Accept-Encoding: gzip` is sent.
- The `booking-expiry` worker (`src/worker/booking_expiry.rs`) runs Go's one statement
  `SELECT booking_expire_due()` every ten minutes on the worker credential; it
  starts only with `RUST_WORKERS_ON=booking-expiry` and `GO_WORKERS_OFF=booking-expiry`.

## Contacts slice (`contacts`, #297)

- Routes: `/api/contacts/import/*` and `/api/contacts/export/*` (two `*` inventory
  entries, five commands: `csv-preview`, `csv-import`, `vcf-import`, `csv-export`,
  `vcf-export`). Go dispatches on the path suffix; anything else under the subtree
  is the bare 404 after auth. Adapter `src/http/contacts.rs`; Go's
  `encoding/csv` reader/writer, column mapping and row-to-vCard projection are in
  `src/http/contacts_csv.rs`, vCard parse/split/serialize in `src/http/contacts_vcard.rs`; statements
  in `src/contacts.rs` of this crate.
- The `contacts` entitlement check runs locally (403 plus `audit_app_blocked`
  on denial or lookup failure). The address-book gate (`mailboxes.user_id` = verified user) is a
  separate read as in Go; the verified owner mailbox is then in every write's WHERE.
- Every row is one autocommit reducer call (`rust_contacts_import_write`/`_remove`)
  on the request credential with no tenant GUC and no receipt, like Go's pool:
  partial imports and per-row error text (`row N: ERROR: ... (SQLSTATE ...)`) are
  Go's. The change journal's best-effort write is therefore skipped under forced
  RLS exactly as in Go (imported rows never reach `Contact/changes`; recorded).
- `notify_contact_state` runs once after an import that wrote a row, errors ignored.
- Limits: cells/files with invalid UTF-8 are converted lossily (Go would hand the
  bytes to PostgreSQL, which rejects them); multipart parsing is `multer`'s.

## Oracle

`cargo test -p setjoind --test suite_calendar_mail -- calendar::` replays frozen-Go recordings
(`tests/conformance/calendar/goldens`) with real HTTP, SQL, object-store and NOTIFY
observations and no Go upstream; record with `GOFREE_RECORD_GO_BINARY` and
`GOFREE_GO_SOURCE`. The workers have `--test booking_expiry` (seed plus one tick of
Go's real `Sweeper.Run` through an overlay) and `--test subscription_sync` (real
`calendarsync.Worker` ticks against a feed fixture, `GOFREE_RECORD_SYNC=1` to
record). The `booking_expiry_startup::` and `subscription_sync_startup::`
checks run in `--test suite_misc`.
Case list and Go quirks: [CASES.md](../../../tests/conformance/calendar/CASES.md).
Replay contacts with `cargo test -p setjoind --test suite_calendar_mail -- contacts::`.
The goldens live in
`tests/conformance/contacts/goldens`, cases in [CASES.md](../../../tests/conformance/contacts/CASES.md).

Calendar oracle fixture-day normalization (#446 validation): requests use a future
Monday; request metadata applies the same `<D>` normalization as responses, rows
and mail. Replay and Go verification normalize the historical request-metadata anchor
`2026-11-16` in memory; immutable recordings and every other byte stay checked.

## CalDAV HTTP slice (#426)

CalDAV and CardDAV share mount matching, decoded paths, response headers and
body errors in `src/http/dav_wire.rs`. The native CalDAV adapter is `src/http/caldav/mod.rs`, using direct `hyper::Method`
dispatch (`OPTIONS`, `PROPFIND`, `REPORT`, `MKCALENDAR`, etc., replacing
`dav-server` in `#449`) and frozen-Go wire semantics. The whole `/caldav/` dav inventory entry is
ON; all methods have native dispatch. Qualification lives in `--test caldav`;
[recording contract](../../../tests/conformance/caldav/README.md). DAV roots stay pinned
outside `/api` even for ON entries; the original generic LocalRust fallback
incorrectly overrode that exception. Basic auth is handled natively via
`DavBasicAuth` + `authorize_basic_member` (#355a); `Negotiate` proof is handled
natively via `DavBasicAuth::authenticate_negotiate` (#355b, zero Go hops).

CAL4 isolates stored timezone definitions by calendar ID and TZID (#512).
A matching TZID in another calendar cannot supply this calendar's definition.
The foreign-calendar replay checks that boundary.

GET's first qualified resource case selects the owned master row (detached
occurrences never own a URI). The iCalendar serializer lives in
`src/http/caldav/ical.rs`; generated DTSTAMP is normalized, while all
other bytes and the wire Content-Length are checked. The GET corpus additionally records VEVENT/VTODO/VJOURNAL, all-day values,
IANA timezone output, UTF-8 line folding, and detached-occurrence resources.
Calendar-owned overrides are selected with the same verified user predicate.
Go omits organizer/attendees and VTODO priority/completion/due fields; Rust
retains that projection.

REPORT uses `src/http/caldav/report.rs`: strict namespace/root decoding follows Go's
substring dispatch. Calendar-query filters owned masters; sync-collection calls
`caldav_changes` with its verified collection-owner mailbox GUC. Free/busy calls
`calendar_free_busy` with the caller's primary mailbox and owned target. Go's
ambiguous email projection then suppresses all free/busy principals, so Rust
preserves the empty multistatus. Standard calendar-multiget is rejected with
400 because Go decodes it into the calendar-query root type. Both behaviors
are immutable recorded parity, not accepted divergences.

PROPFIND on a calendar lists up to 500 master resources unless Depth is exactly
`0`; a resource path returns that master alone, with detached overrides in its
calendar-data. Event properties retain Go's empty successful property block for
zero content length and missing resourcetype. Malformed PROPFIND XML uses allprop;
foreign collections/resources produce an empty multistatus. OPTIONS ignores its
body and target ownership, as recorded from Go.

PUT-create calls `jmap_calendar_event_set_create` with the verified user/email
and a collection ownership predicate in the same publishing statement. It uses
the user transaction executor with a F17 receipt, retaining Go's absent mailbox
GUC (and missing CalendarEvent journal rows); an uncertain COMMIT returns 503
with X-Operation-ID. Infrastructure receipts are excluded from domain-effect
snapshots. The basic create oracle binds generated IDs and ETags to the owned
rows, using a high event sequence floor to avoid literal-digit collisions.
PUT updates and occurrence reconciliation use Go's canonical reducers and
independent user-scoped transactions; normal reducer refusals in occurrence
reconciliation remain best effort. Unknown commits always return uncertainty.
After occurrence reconciliation both creates and updates read the stored
master ETag (#302). Shared `setjoin-calendar-format` adds attendee/occurrence fields
without adding them to subscription JSON. DELETE uses `jmap_calendar_event_set_destroy` with the same actor-bound
transaction/receipt and ownership check. `MKCALENDAR` accepts one collection
directly under the calendar home. It requires mailbox mutation authority
and records the `caldav-mkcalendar` receipt with `caldav_create_calendar`.
Success returns 201 and a `Location` for the new ID. Nested paths return 403.
Unsupported scheduling POST and HEAD return Go's bare 405; all advertised
methods have recorded floors. No HTTP CalDAV path in Go enqueues iMIP mail;
Rust preserves the empty queue and the unsupported scheduling POST response.

Input qualification retains Go's 1 MiB XML / 10 MiB calendar limits, stripped
DAV paths and negotiated language on problem replies. Generated oversize inputs
are represented in recordings by length plus SHA-256, while the full bodies
are sent. Encoded route-prefix rejection mirrors Go's raw-path StripPrefix
behavior. Recurrence parsing rejects comma RECURRENCE-ID and takes the first
VALUE/TZID parameter; date-only VTODO input keeps Go's all-day projection.

CalDAV opts into shared terminal session admission and uses the verified user
proof so active mailbox-less guests do not acquire invented mailbox authority.
`check_user_app_entitlement(user,'calendar')` fails closed before every method;
a denial mirrors Go's 403 and independent best-effort `audit_write` routine row.
The denial oracle forces full audit policy, checks actor/IP/action, validates the
checksum format, and masks its generated digest and timestamp.

`CalDavRoute::new` warms the process-local cache. The gateway listens for
`timezone_changed` through the shared hub or its direct listener. Only the
request pool reads definitions. Reload replaces the catalog and clears old
entries. Cache misses fetch `owned_timezone` under the verified user and
calendar. The lifecycle recording checks stale reads before notification and
refreshed bytes afterward. Shutdown or last-owner drop stops the owned task.

`dav::lookup_operation` accepts a fresh verified user context and a code-owned
Create/Update/Occurrence/Delete category. It takes the publisher's actor/operation
lock and checks the actor-hashed F17 receipt under current enabled identity.
`recovery_before_commit` / `recovery_after_commit` cut the real transport at the
COMMIT boundary, require a 503 with operation ID, distinguish absent/committed
under fresh authority, deny another actor, and compare committed effects with
the single-create Go recording. Neither path replays the write.

`real_client_sessions` captures two actual python-caldav 3.7.0 sessions: principal
discovery and configured-calendar CRUD. Permanent replay sends the recorded
requests through the front door, binds owned resource IDs/versioned ETags, checks
each HTTP observation plus final effects/NOTIFY, and requires total Go proxies
zero. Python is needed only for recording; see the CalDAV conformance README.

Production startup snapshots `feature.caldav` to install the route, warms its
cache before accepting connections, and subscribes to timezone changes.
`executable_client_sessions` replays the same immutable client transcript against
the actual gateway executable with shared admission, bundled ON inventory and
no Go mail upstream; all bytes, effects and zero total proxies must match.
The catalog covers each method/REPORT command, standalone row-effect artifacts
extracted from the immutable write observations, twelve status mutants and F17's
CalDAV audit/notification mutants. The disabled entitlement floors deliberately
record successful enforcement (403), including foreign and malformed requests.

## CardDAV HTTP slice (#427)

Child DOX: [CardDAV contract](carddav.DOX.md) — native HTTP methods, personal
contacts and GAL authority, serialization, journal effects and qualification.

## Security fixes (#512, owner-approved 2026-11-05)
- Subscription cap (#423): `subscription_count(exec, actor)` counts in the caller's user scope, so it sees its rows under the RLS-bound credential (Go counted on the unscoped pool, saw 0). Mutant `subscription-cap-unscoped`.
- CalDAV timezone cache (#426/#512): keyed by (calendar, TZID); `timezone_catalog` returns the calendar id. Mutant `caldav-tz-global-key` (golden `propfind-timezone-foreign` re-baselined).
- GAL (#427/#512): `gal_users` shows a manager's name only when the manager is itself in `directory_visible_users` for the caller. Mutant `gal-manager-disclosed`.
- Tests: `bins/setjoind/tests/secfix6.rs`, `scripts/dev/test-secfix6-mutants.py`.

## Contact import text (#760)

Validate multipart fields and uploaded CSV or vCard text as UTF-8 before
mutation. Require unique field names and a single file. Mapping uses exact
property names and integer indexes. A per-row database failure produces a
generic import error. Preserve the existing independent row transactions.
