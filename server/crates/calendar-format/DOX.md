# Shared calendar format (#526)
Pure Go-compatible iCalendar parsing and migration JSON, extracted from the gateway
(plus RFC 5545 `SEQUENCE` parsing in `#302`). Gateway `ics` re-exports its original API. SMTP uses
`parse_itip`: duplicate METHOD fails, exact VEVENT markers and the first event.
No database, authentication or calendar authority lives here. Qualification:
SMTP enabled_imip_* socket/DB Go replays and existing gateway calendar worker/import replays.

## Why not `calcard` (#459)
Evaluated `calcard = "=0.3.14"` (Stalwart Labs, `Apache-2.0 OR MIT`) and decided **not** to adopt it (as a normal or dev dependency):
- **Unmaintained transitive deps vs `#449` / `server/deny.toml`:** `calcard 0.3.14` has non-optional normal dependencies on `chrono ^0.4.40` (`RUSTSEC-2026-0543`) and `chrono-tz ^0.10.3` (`RUSTSEC-2026-0555`), plus `mail-parser`/`mail-builder`. Because `server/deny.toml` enforces `unmaintained = "all"` across `Cargo.lock` (including dev-dependencies), adopting `calcard` directly blocks `#449` from removing those ignores.
- **Archived upstream / AGPL lock-in:** `stalwartlabs/calcard` is archived and active development moved into the AGPL-3.0 Stalwart monorepo; `0.3.14` will not drop `chrono`/`chrono-tz` or receive security fixes. Forking `0.3.14` to strip those dependencies costs more than maintaining the ~2,022 LOC of golden-tested in-tree code (`calendar-format`, `crates/domains/calendar/src/http/caldav/ical.rs`, `crates/domains/calendar/src/http/contacts_vcard.rs`, hardened by `#210`/`#302`/`#304`).
- **Scope & parity:** JMAP Calendars/Contacts reducers use Setjoin's frozen-Go JSON schema rather than RFC 8984/9553 wire conversion; RRULE expansion parity is already covered by `sql/tests/calendar_rrule_vectors.pg`; `calendar-format` uses `tz-rs` and was migrated from `chrono` to `jiff` in `#449`.
