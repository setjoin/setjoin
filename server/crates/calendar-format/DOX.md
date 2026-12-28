# Shared calendar format (#526)
The shared parser serves iCalendar imports, subscription feeds, migration JSON,
SMTP iTIP and CalDAV. Gateway `ics` re-exports the API.
The public `unfold` helper supplies logical lines to the calendar parsers
and strict EWS validation. One space or tab marks a continuation. Further
whitespace belongs to the value, including whitespace-only continuations.

`parse_component` accepts one import component, including an individual
detached occurrence. `parse_objects` returns the components of one CalDAV
resource in wire order. It requires one master and a matching UID for each
unique original instant. A master with detached components needs RRULE or
RDATE. An exception cannot define its own recurrence. The
[CalDAV writer](../domains/calendar/caldav.DOX.md#caldav-http-slice-426)
checks component types and rejects moves that GET would hide.

Each component needs one nonempty UID without control characters.
RECURRENCE-ID takes one complete instant and cannot repeat. Malformed
EXDATE or RDATE members reject the component. Recurrence parameters use
the first VALUE and TZID. Missing ROLE, REQ-PARTICIPANT and CHAIR map to
required, OPT-PARTICIPANT to optional and NON-PARTICIPANT to resource.
The stored required, optional and resource names are also accepted.
Duplicate, empty and unknown roles reject the component. No role grants
organizer authority.

`parse_itip` requires one supported METHOD, skips VTIMEZONE blocks and
validates every VEVENT using exact component markers. A single event can
represent a master or an individual occurrence. Only REQUEST can carry
multiple events. They must form one recurring series with matching
ORGANIZER and SENT-BY across the master and all exceptions, in any order.
SMTP requires sender authentication for any bundled exceptions and skips
the entire calendar update because its reducer applies one event at a time.
Mail delivery is already committed.

`split_and_parse` validates the complete byte slice as UTF-8 before splitting
components. Invalid text returns no events and one error. Independent
component errors are counted separately. A malformed or repeated
RECURRENCE-ID, orphan exception, duplicate occurrence or ambiguous series
invalidates the whole feed to protect the previous snapshot. Both feeds
and iTIP require exactly one valid instant per RECURRENCE-ID. They reject
commas in the value and the `ZERO_UNIX` sentinel (0001-01-01T00:00:00Z).

Feed parsing and multi-event REQUESTs group VEVENTs by UID. Each recurring
UID has one RRULE master. A plain duplicate UID is allowed in a feed only
when none of its components is recurring. The master's `Event.detached` holds
exceptions sorted by original recurrence instant. A feed master with no exceptions has
`Some(Vec::new())` so a refresh can clear old overrides. Single-event iTIP,
`parse_component` and `parse_objects` leave `detached` unset.
`events_to_json` emits one row per assembled master with `exdates` and
`detached` arrays, including empty arrays. Each exception carries its
original `recurrenceId` independently of its current `start`. These instants
use UTC RFC 3339 strings. Ungrouped events omit the two arrays.

TZID parsing searches the directory named by `ZONEINFO` first, then the system
zoneinfo roots. Supply a TZif directory on hosts without system data. Missing
zones fall back to UTC in the wire parser. The New York gap test expects
02:30 to normalize to 03:30 EDT and the fold test selects the first 01:30
EDT. Both use the pre-transition offset under RFC 5545 section 3.3.5.
Empty TZIDs serialize as UTC. Parse quoted parameters before separating
addresses, strip mailto case-insensitively and retain SENT-BY separately.
iTIP rejects ambiguous organizer, recurrence and sequence fields.

The crate has no database, authentication or calendar authority. Run
`cargo test --locked -p setjoin-calendar-format` for byte and component cases.
SMTP `enabled_imip_*`, the subscription worker and the live `caldav` tests
exercise the consumers.

## Stage B recurrence admission (#1564)

Call [`recurrence_guard::validate_recurrence`](src/recurrence_guard.rs) on
the original UTF-8 bytes of one complete recurring VEVENT resource before
lossy decoding. Supply a fresh server-authorized binding or `None` for
missing or revoked access. The independently resolved target must match its
positive tenant, owner mailbox, calendar and generation and exact UID.
Every component needs the same unescaped UID (up to 1,024 bytes) and a
DTSTART. The result contains counts only. The caller owns authentication,
organizer checks and any transactional revision check. Existing import,
iTIP, CalDAV and `validate_rrule` behavior is unchanged.

The guard accepts bare events or a VCALENDAR wrapper. It allows DATE, UTC
and one named Jiff zone per series. Floating times, unknown zones, embedded
VTIMEZONEs, leap seconds and gaps or folds in explicit or generated starts
fail closed. DATE and timed midnight remain distinct. EXDATEs and detached
RECURRENCE-IDs must each be unique and match original starts. A moved
instance can share its original start with an EXDATE.

[Rule checks](src/recurrence_guard/rule.rs) accept DAILY through YEARLY
with INTERVAL up to 3,660, WKST, BYDAY, BYMONTHDAY, BYMONTH and BYSETPOS.
Require COUNT or inclusive UNTIL within 3,660 days, never both. Cap each
BY list at 64 values, each rule at 4,096 bytes and the original schedule
at 4,096 starts. The scan charges full periods including skipped intervals
against 36,600 civil days and 1,000,000 comparison units. Unsupported
properties and rule parts fail closed. Resource limits are 64 KiB, 2,048
physical lines, 8 KiB per logical line, 256 exclusions and 128 overrides.

Focused verification from `server/` uses
`cargo test --locked -p setjoin-calendar-format --lib recurrence_guard`.

## Why not `calcard` (#459)
Evaluated `calcard = "=0.3.14"` (Stalwart Labs, `Apache-2.0 OR MIT`) and decided **not** to adopt it (as a normal or dev dependency):
- **Unmaintained transitive deps vs `#449` / `server/deny.toml`:** `calcard 0.3.14` has non-optional normal dependencies on `chrono ^0.4.40` (`RUSTSEC-2026-0543`) and `chrono-tz ^0.10.3` (`RUSTSEC-2026-0555`), plus `mail-parser`/`mail-builder`. Because `server/deny.toml` enforces `unmaintained = "all"` across `Cargo.lock` (including dev-dependencies), adopting `calcard` directly blocks `#449` from removing those ignores.
- **Archived upstream / AGPL lock-in:** `stalwartlabs/calcard` is archived and active development moved into the AGPL-3.0 Stalwart monorepo; `0.3.14` will not drop `chrono`/`chrono-tz` or receive security fixes. Forking `0.3.14` to strip those dependencies costs more than maintaining the in-tree parsers and serializers (`calendar-format`, `crates/domains/calendar/src/http/caldav/ical.rs`, `crates/domains/calendar/src/http/contacts_vcard.rs`, hardened by `#210`/`#302`/`#304`).
- **Scope & parity:** JMAP Calendars/Contacts reducers use Setjoin's own JSON schema. RRULE expansion is covered by `sql/tests/calendar_rrule_vectors.pg`. `calendar-format` uses `tz-rs` and was migrated from `chrono` to `jiff` in `#449`.
