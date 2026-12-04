# ADR: ARCH-032 — Unified monotonic delta-sync contract, scope-keyed push wakeups, and shared TypeScript `SyncCoordinator`

- **Status:** Accepted & Implemented (post-Go target architecture; landed in Wave 2, PR `#614`; supersedes `ARCH-008`'s deferral and, per [ARCH-042](ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md), supersedes `ARCH-023` by making `SyncCoordinator` the sole always-on scheduler; preserves `ARCH-009`, `ARCH-012`, `ARCH-020`, and `CONTEXT.md`'s `last_purged_seq` record-floor rule)
- **Date:** 2026-11-22
- **Authority:** Wayfinder map [setjoin/setjoin#520](https://github.com/setjoin/setjoin/issues/520), resolved in [setjoin/setjoin#528](https://github.com/setjoin/setjoin/issues/528)

## Context

Setjoin maintains per-scope change journals — `jmap_changes_journal` (mailbox-scoped: Mail, Tags, Calendar, Contacts, Tasks, and CalDAV/CardDAV via `collection_id`/`resource_uid`) and `drive_changes` + `drive_access_invalidations` (`ARCH-020`, space-scoped) — alongside bounded offline sync steps (`ARCH-023`). Prior to Wave 2 (`#614`), three fractures remained: (1) Chat's `sql/reducers/notify_chat_state.sql` fanned out O(members) `pg_notify` calls inside Postgres write transactions (~1k-member ceiling) while each domain emitted custom JSON push payloads; (2) webmail still did full-reload-on-token (`ARCH-008`) while native shells did incremental `syncDeltaStep`; and (3) IMAP `MODSEQ` and remaining legacy `resync`-sentinel mail paths were not fully aligned onto one state currency.

## Decision

1. **Unify the Sync Contract over three scope-aligned Postgres journal tables (not one physical mega-table).**
   - Keep three tables matching Setjoin's `FORCE RLS` ([ARCH-038](ARCH-038-unconditional-force-rls-capability-tx-two-layer-authz.md)) scope boundaries:
     - **`jmap_changes_journal`** (`mailbox_id`): Mail, Tags, Calendar, Contacts, Tasks, plus CalDAV/CardDAV (`collection_id`, `resource_uid`).
     - **`drive_changes` + `drive_access_invalidations`** (`space_id`): Drive nodes + per-node ACL revocation journal (`ARCH-020`).
     - **`chat_changes`** (`channel_id`): dedicated monotonic `change_seq` strictly separate from `last_purged_seq` (preserving `CONTEXT.md`'s rule that `last_purged_seq` is a compliance record floor, never a replayable cursor; compliance purges emit a `resync` sentinel).
   - Every journal implements the same contract: monotonic `seq`, `created`/`updated`/`destroyed` + revocation reconcile, `resync` sentinel → `BZ011 cannotCalculateChanges`, and bounded group-boundary pagination.
2. **Replace O(members) write-txn push fan-out with one content-free `SyncWakeup` bell per scope.**
   - Mutating transactions emit **one** minimal `{scopeKind, scopeId, seq}` wakeup per mutated scope (`mailbox:<id>`, `space:<id>`, `channel:<id>`), never looping over channel/space members inside Postgres.
   - `setjoind`'s in-process WS/SSE push hub ([ARCH-037](ARCH-037-setjoind-modular-monolith-topology.md)) authorizes every scope subscription on attach via `PolicyGate` ([ARCH-038](ARCH-038-unconditional-force-rls-capability-tx-two-layer-authz.md)) + live domain access, fans out wakeups to connected sockets, and handles a dedicated **`user:<id>` `scope_revoked`** event that immediately detaches the socket's hub subscription and instructs clients to purge local cache for that scope.
3. **Single state currency across JMAP, IMAP, and CalDAV/CardDAV.**
   - No protocol adapter maintains a separate divergent change counter: keep DAV RFC 6578 `sync-collection` on `jmap_changes_journal`, align IMAP `CONDSTORE`/`QRESYNC` (`MODSEQ`) onto `mailboxes.jmap_email_state` + `jmap_changes_journal`, and upgrade remaining legacy NULL-`message_id` callers of `notify_state_change` on hot mail paths to emit precise `(message_id, op)` rows.
4. **Supersede `ARCH-008`'s deferral and (per [ARCH-042](ARCH-042-pre-ga-scope-packaging-and-runtime-simplification.md)) `ARCH-023` with one thin TypeScript `SyncCoordinator`.**
   - Reused by both online webmail (in-memory stores) and Electron desktop (`offline-core` SQLCipher stores), strictly preserving `ARCH-009` (no PIM CRUD/form store factory), `ARCH-012` (native-only app-agnostic SQLCipher; plain browsers stay online-only), and `ARCH-020`.
   - Multiplexes one WS/SSE connection across subscribed scopes (preserving per-consumer debounce), applies server-returned IDs + revocation reconciles as **pure cache coordination** (never re-deriving server filters/sorts in TS), serves as the sole always-on scheduler (bounded step: `AbortSignal`, 64-record / 2 MiB / 5 s budget, `CriticalActivity` abort, and plain `background_sync_allowed` / `attachment_prefetch_max` MDM policy without `ARCH-023`'s `off`/`observe`/`execute` modes or `8/4/1` deficit scheduler), and falls back to full resync on `cannotCalculateChanges` or reconnect gaps.
5. **Mandatory revocation reconciliation and uniform retention across all shared scopes.**
   - Every shared domain (delegated/shared mailboxes, shared calendars, Chat channels, Drive spaces) enforces explicit scope/subtree revocation reconciliation and local cache purge on access loss — never relying on additive full resync to evict revoked data.
   - All three journals share the F7 retention floor (`GREATEST(configured_offline_window_days, 30)` days + per-scope high-water cap, e.g. `50,000` rows). Access-revocation tombstones retain at least as long as the journal floor; any client cursor older than the tombstone floor must execute a full scope-membership reconcile that wipes any locally cached scope no longer authorized.

## Considered options

- **Single physical Postgres changelog table across Mail, Drive, and Chat:** Rejected. Mixes three incompatible `FORCE RLS` scope keys (`mailbox_id`, `space_id`, `channel_id`), bloats indexes, and complicates Drive's per-node ACL filtering (`ARCH-020`).
- **Keep per-member `notify_chat_state` loops inside Postgres write transactions:** Rejected. Holds locks O(members) per message and caps channel size (~1k members) while duplicating fan-out across every domain.
- **Reuse `chat_messages.seq` / `last_purged_seq` as Chat's sync cursor:** Rejected. Violates `CONTEXT.md` (edits re-stamp `seq`; `last_purged_seq` is strictly an eDiscovery/compliance record floor).

## Consequences

- Chat write transactions drop from O(members) `pg_notify` calls to O(1), and all domains share one WS/SSE hub, one revocation-detachment path, and one retention rule.
- Webmail and native shells converge on one incremental `SyncCoordinator` without reviving `mail-core` or breaking `ARCH-012`'s native key custody.
- Coordinates directly with `#529` ([ARCH-033](ARCH-033-durable-workqueue-wakeup-bells-and-blob-mark-sweep-gc.md)) so `SyncWakeup` rides the same zero-payload `pg_notify` wakeup mechanism cleanly.
