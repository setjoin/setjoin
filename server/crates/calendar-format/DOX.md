# Shared calendar format (#526)
The shared parser serves iCalendar imports, subscription feeds, migration JSON,
SMTP iTIP and CalDAV. Gateway `ics` re-exports the API. `parse_itip` rejects
duplicate METHOD, requires exact VEVENT markers and takes the first event.
`split_and_parse` validates the complete byte slice as UTF-8 before splitting
components. Invalid text returns no events and one error. For valid text it
retains independent parse results and counts errors by component.
The public `unfold` helper supplies the logical lines used by `parse_objects`
and strict EWS validation. It joins space and tab continuations before
property checks.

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

## Why not `calcard` (#459)
Evaluated `calcard = "=0.3.14"` (Stalwart Labs, `Apache-2.0 OR MIT`) and decided **not** to adopt it (as a normal or dev dependency):
- **Unmaintained transitive deps vs `#449` / `server/deny.toml`:** `calcard 0.3.14` has non-optional normal dependencies on `chrono ^0.4.40` (`RUSTSEC-2026-0543`) and `chrono-tz ^0.10.3` (`RUSTSEC-2026-0555`), plus `mail-parser`/`mail-builder`. Because `server/deny.toml` enforces `unmaintained = "all"` across `Cargo.lock` (including dev-dependencies), adopting `calcard` directly blocks `#449` from removing those ignores.
- **Archived upstream / AGPL lock-in:** `stalwartlabs/calcard` is archived and active development moved into the AGPL-3.0 Stalwart monorepo; `0.3.14` will not drop `chrono`/`chrono-tz` or receive security fixes. Forking `0.3.14` to strip those dependencies costs more than maintaining the in-tree parsers and serializers (`calendar-format`, `crates/domains/calendar/src/http/caldav/ical.rs`, `crates/domains/calendar/src/http/contacts_vcard.rs`, hardened by `#210`/`#302`/`#304`).
- **Scope & parity:** JMAP Calendars/Contacts reducers use Setjoin's own JSON schema. RRULE expansion is covered by `sql/tests/calendar_rrule_vectors.pg`. `calendar-format` uses `tz-rs` and was migrated from `chrono` to `jiff` in `#449`.
