# ADR: ARCH-045 — Single Authority for Tasks, Notes, and Directory Groups

- **Status:** Accepted product architecture direction (pre-GA)
- **Date:** 2026-12-25
- **Authority:** Domain-modeling grill session (`Refs #948`); Notes direction tracked in [`#999`](https://github.com/setjoin/setjoin/issues/999) / [`#998`](https://github.com/setjoin/setjoin/issues/998) with schema proposal `V012` in [PR #1224](https://github.com/setjoin/setjoin/pull/1224) (not yet merged on this baseline commit)

## Context

Three areas have drifted toward split authority or unsafe fallback defaults:

1. **Tasks vs CalDAV `VTODO`:** Webmail reads and writes `public.tasks`, while CalDAV currently reads and writes `VTODO` rows inside `public.calendar_events` (see [`server/crates/domains/calendar/DOX.md`](../../server/crates/domains/calendar/DOX.md) and [`server/crates/domains/calendar/src/http/caldav/write.rs`](../../server/crates/domains/calendar/src/http/caldav/write.rs)).
2. **Notes vs Quick Notes vs `VJOURNAL`:** Introducing a standalone Notes surface risks spawning separate `quick_notes` / `sticky_notes` tables, duplicating mail bodies in email-to-note links, or reviving `calendar_events.component_type = 'VJOURNAL'` as a second notes store.
3. **Group membership:** `public.directory_groups` (`public.directory_group_members`), `public.distribution_groups` (`public.distribution_group_members`), and Conditional Access's `public.user_group_members` in [`sql/dbschema/V001__baseline.sql`](../../sql/dbschema/V001__baseline.sql) represent three potentially diverging membership tables for organization-wide groups.

In addition, offline mail send recovery (`A02`) and unauthorized Free/Busy reads (`A04`) need explicit fail-closed interaction contracts before client UX solidifies.

## Decision

1. **`public.tasks` is the sole authority for user tasks, including CalDAV `VTODO`.**
   - CalDAV `VTODO` reads and writes project onto and mutate `public.tasks`, ending the split where CalDAV stores `VTODO` inside `public.calendar_events`.

2. **`notes_pages` is the sole authority for Notes and Quick Notes (`E01` / `E03`).**
   - Follow the Notes schema direction (`#999` / `#998`; `V012` in [PR #1224](https://github.com/setjoin/setjoin/pull/1224), unmerged at this baseline). Do **not** create separate `quick_notes` or `sticky_notes` tables; Quick Note is a lightweight UI workflow over `notes_pages`.
   - Mail-to-note links use a zero-copy live-authorized reference table (storing no copied email subject, body, or sender).
   - Share one tombstone rule with `A08` (Email-to-Task): the user-owned task or note content remains readable by its owner, while a revoked or deleted source-email reference degrades to an opaque **Source Reference Tombstone** ("associated email inaccessible", disclosing no subject, sender, or identifier).
   - `calendar_events` `VJOURNAL` is unsupported as a write target or strictly a read projection, never a second notes store.

3. **`public.directory_groups` is the sole organization-wide group membership authority.**
   - `public.distribution_groups` (SMTP fan-out, moderation, external-sender rules, SCIM metadata) and Conditional Access policies (replacing standalone membership in `public.user_group_members`) reference `directory_groups.id` rather than maintaining three diverging membership tables.
   - Keep `public.admin_role_groups` (RBAC, Separation of Duties, JIT elevation) and personal `public.contact_groups` strictly separate — they serve distinct security and personal-address-book domains.

4. **Lock fail-closed interaction defaults for offline send and Free/Busy.**
   - **`A02` offline send (`Unconfirmed Send`):** An outgoing message whose submission request loses its connection or response with no verifiable server receipt stops in `Unconfirmed`. The client requires explicit user confirmation to resend or return the message to draft; it never silently auto-resends.
   - **`A04` Free/Busy (`Free/Busy Unknown`):** Unauthorized Free/Busy queries return a distinct fourth state, `Unknown`, never coerced to `Free`. UI renders `Unknown` visually distinct and warns without blocking invite creation.

## Consequences

- Tasks created in Webmail, Email-to-Task (`A08`), and CalDAV clients converge on one table with one sync and audit trail.
- Email-to-Task and Email-to-Note cannot leak revoked email metadata via stale copied snippets.
- Organization-wide membership changes propagate once through `directory_groups` to both mail fan-out and Conditional Access without drift, while RBAC privilege groups stay isolated from ordinary directory membership.
- Removing the chance of duplicate silent sends (`A02`) or false "free" availability slots (`A04`) trades minor user confirmation friction for correctness and privacy.
- Implementation occurs incrementally pre-GA; `notes_pages` / `V012` is not yet present on baseline commit `d3323cedb`.
